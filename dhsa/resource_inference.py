"""Descriptive associations over existing matched traces. No active requests."""

import re
from collections import defaultdict
from urllib.parse import unquote, urlsplit

from .channels import parameters
from .sql_utils import BOILERPLATE_TABLES, classify_operation, event_sql, extract_bindings
from .url_dedup import SPECIAL_PARA, normalize_path

USER_PARAMETERS = ["user_id", "userid"]  # legacy ablation only


def _endpoint(h, special_para, bound_values=()):
    url = h.get("url") or h.get("rel_path") or "/"
    if bound_values:
        # A non-numeric slug can also be a path variable when its decoded
        # value is directly bound in this request. Keep unbound routes intact.
        parsed = urlsplit(url)
        path = "/".join(
            "p1" if unquote(part) in bound_values else part for part in parsed.path.split("/")
        )
        url = parsed._replace(path=path).geturl()
    return h.get("method", "GET").upper(), normalize_path(url, special_para)


def _statements(record):
    for event in record.get("sql_events", record.get("sqls", [])):
        if event:
            yield event_sql(event)


def infer_rbp(
    traces_by_role,
    filter_zero_sql=False,
    *,
    special_para=SPECIAL_PARA,
    boilerplate_tables=BOILERPLATE_TABLES,
):
    """Compute exclusivity before applying the optional SQL coverage filter."""
    roles, active = defaultdict(set), set()
    for role, records in traces_by_role.items():
        for record in records:
            ep = _endpoint(record, special_para)
            roles[ep].add(role)
            if any(
                classify_operation(s, boilerplate_tables) in {"READ", "WRITE"}
                for s in _statements(record)
            ):
                active.add((role, ep))
    exclusive = {role: [] for role in traces_by_role}
    filtered = {role: [] for role in traces_by_role}
    for ep, observed in sorted(roles.items()):
        if len(observed) == 1:
            role = next(iter(observed))
            bucket = filtered if filter_zero_sql and (role, ep) not in active else exclusive
            bucket[role].append(ep)
    return dict(exclusive=exclusive, filtered_out=filtered)


def _associations(trace, special_para, excluded):
    observed = defaultdict(set)
    ambiguous = set()
    for record in trace:
        channels = defaultdict(set)
        for channel, key, value in parameters(record):
            channels[key, value].add(channel)
        bindings = defaultdict(set)
        for sql in _statements(record):
            if classify_operation(sql, excluded) not in {"READ", "WRITE"}:
                continue
            for b in extract_bindings(sql):
                if b.table not in excluded:
                    bindings[b.value].add((b.table, b.column))
        ep = _endpoint(record, special_para, bindings)
        for (key, value), sources in channels.items():
            for table, col in bindings[value]:
                for source in sources:
                    link = (ep, source, key, table, col)
                    observed[link].add(value)
                    if sources & {"path", "query"} and sources & {"form", "json"}:
                        ambiguous.add(link)
    return observed, ambiguous


def infer_ubp(trace_u1, trace_u2, *, special_para=SPECIAL_PARA, boilerplate_tables=BOILERPLATE_TABLES):
    """Report different bound value sets at the same five-part association.

    SQL and HTTP values must coincide within each request, never across an
    entire trace. Counts are descriptive, no concrete identities are exported.
    """
    left, amb1 = _associations(trace_u1, special_para, boilerplate_tables)
    right, amb2 = _associations(trace_u2, special_para, boilerplate_tables)
    out = []
    for link in sorted(left.keys() & right.keys()):
        if left[link] == right[link]:
            continue
        ep, channel, key, table, column = link
        out.append(
            dict(
                endpoint=ep,
                channel=channel,
                param_key=key,
                sql_table=table,
                sql_column=column,
                multi_channel_ambiguity=link in amb1 or link in amb2,
            )
        )
    return out


def infer_ubp_legacy_hardcoded(trace):
    """Original single-trace WHERE-name rule, independent of value binding."""
    names = re.compile(r"\b(?:" + "|".join(USER_PARAMETERS) + r")\b", re.I)
    where = re.compile(
        r"\bwhere\b(.*?)(?:\b(?:group\s+by|order\s+by|limit|having|union)\b|$)", re.I | re.S
    )
    return [
        row
        for row in trace
        if any((m := where.search(sql)) and names.search(m[1]) for sql in _statements(row))
    ]
