"""DHSA detector and its evidence ablations over recorded HTTP/SQL execution pairs.

The three comparison baselines (RespSim, Feedback, SQL-Text) live in
``dhsa.baselines``; the oracle registries live in ``dhsa.oracles``.
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from types import MappingProxyType
from typing import Literal
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

from .channels import parameters
from .url_dedup import SPECIAL_PARA, normalize_path
from .sql_utils import (
    AUDIT_TABLES,
    BOILERPLATE_TABLES,
    WRITES,
    classify_operation,
    event_sql,
    extract_bindings,
    extract_tables,
    is_audit_table,
    is_boilerplate_table,
    normalize_sql_template,
    op_type,
)

CONFIRMED, ABSENT, INCONCLUSIVE = "CONFIRMED", "ABSENT", "INCONCLUSIVE"
STAGING_TABLES = frozenset(
    {
        "pending_changes",
        "confirmation_tokens",
        "verification_tokens",
        "pending_users",
        "password_resets",
        "staging",
        "tokens",
    }
)


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(map(_freeze, value))
    if isinstance(value, (set, frozenset)):
        return frozenset(value)
    return value


@dataclass(frozen=True)
class FrozenEvaluationCase:
    legit_http: Mapping
    legit_sql_events: tuple
    attack_http: Mapping
    attack_sql_events: tuple
    attacker_own_values: frozenset = field(default_factory=frozenset)
    attacker_identity_values: frozenset = field(default_factory=frozenset)
    public_values: frozenset = field(default_factory=frozenset)
    table_engines: Mapping = field(default_factory=dict)
    attack_type: Literal["VPEV", "HPEV"] = "VPEV"
    target_params: Mapping = field(default_factory=dict)
    feedback_before: Mapping | None = None
    feedback_after: Mapping | None = None
    public_resources: frozenset = field(default_factory=frozenset)
    public_page_text: str = ""

    def __post_init__(self):
        if self.attack_type not in ("VPEV", "HPEV"):
            raise ValueError("attack_type must be VPEV or HPEV")
        for key in (
            "legit_http",
            "attack_http",
            "legit_sql_events",
            "attack_sql_events",
            "target_params",
            "table_engines",
        ):
            object.__setattr__(self, key, _freeze(getattr(self, key)))
        for key in ("feedback_before", "feedback_after"):
            val = getattr(self, key)
            object.__setattr__(self, key, None if val is None else _freeze(val))
        for key in (
            "attacker_own_values",
            "attacker_identity_values",
            "public_values",
            "public_resources",
        ):
            values = getattr(self, key) or ()
            object.__setattr__(self, key, frozenset(str(v).strip() for v in values))


@dataclass(frozen=True)
class OracleDecision:
    verdict: Literal["CONFIRMED", "ABSENT", "INCONCLUSIVE"]
    confidence_tier: str
    reason: str
    evidence: dict


def _body(http):
    # Frozen evaluation never reopens file paths from a log record.
    for name in ("response_body", "body", "response_text", "response_text_preview", "text"):
        body = http.get(name)
        if body is not None:
            if isinstance(body, bytes):
                return body.decode("utf-8", "replace")
            return str(body)
    return ""


def _normalized_body(http):
    text = _body(http).strip()
    if text.startswith(("{", "[")):
        try:
            return json.dumps(
                json.loads(text), sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
        except (ValueError, RecursionError):
            pass
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r">\s+<", "><", text)
    return " ".join(html.unescape(text).split())


def _similarity(case):
    return SequenceMatcher(
        None, _normalized_body(case.legit_http), _normalized_body(case.attack_http)
    ).ratio()


def _status(http):
    return int(http.get("status_code") or 0)


def _status_same(case):
    return _status(case.legit_http) == _status(case.attack_http)


def _binary(ok, tier, reason, **evidence):
    return OracleDecision(CONFIRMED if ok else ABSENT, tier, reason, evidence)


def canonical_url(url: str) -> str:
    """Canonical comparison form for resource URLs (sorted query, fragments dropped)."""
    parts = urlsplit(str(url or ""))
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, query, ""))


def _public_key(url: str) -> str:
    """Public-surface key folding directory index aliases (``/x/index.php`` == ``/x/``)."""
    canon = canonical_url(url)
    parts = urlsplit(canon)
    path = re.sub(r"/index\.(?:php|jsp|html?)$", "/", parts.path, flags=re.I)
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def _public_surface_key(url: str) -> str:
    """Endpoint key for public-surface matching (ignores data query values)."""
    return normalize_path(_public_key(url), SPECIAL_PARA)


def _public_surface(case) -> bool:
    method = str(case.attack_http.get("method") or "GET").upper()
    if method not in {"GET", "HEAD"} or not case.public_resources:
        return False
    url = case.attack_http.get("url") or case.attack_http.get("rel_path") or ""
    return _public_surface_key(url) in {
        _public_surface_key(u) for u in case.public_resources
    }


def O2(case, *, boilerplate_tables=BOILERPLATE_TABLES):
    def statements(events):
        for e in events:
            s = event_sql(e)
            if classify_operation(s, boilerplate_tables) in {"READ", "WRITE"}:
                yield s

    if case.attack_type == "HPEV":
        values = set(map(str, case.target_params.values()))
        matched = any(
            b.value in values for s in statements(case.attack_sql_events) for b in extract_bindings(s)
        )
        return _binary(matched, "O2", "target_binding", matched=matched)
    legit = set(map(normalize_sql_template, statements(case.legit_sql_events)))
    attack = set(map(normalize_sql_template, statements(case.attack_sql_events)))
    return _binary(
        bool(legit) and legit == attack,
        "O2",
        "sql_templates",
        legit=sorted(legit),
        attack=sorted(attack),
    )


def _operation(e):
    return (e.get("op_type") or op_type(event_sql(e))).upper()


def O4(case):
    """Monotonic intermediate ablation: O3 target SQL matching + DB execution outcome."""

    def effective(e):
        if e.get("outcome") not in {"OK", "RESULTSET"}:
            return False
        op = _operation(e)
        if op == "SELECT":
            return (e.get("returned_rows") or 0) > 0
        return (
            op in WRITES
            and (e.get("affected_rows") or 0) > 0
            and e.get("tx_state") in {"COMMITTED", "AUTOCOMMIT"}
        )

    same_status = _status_same(case)
    same_request = case.legit_http.get("url") == case.attack_http.get("url")
    same_request &= (
        case.legit_http.get("method", "GET").upper() == case.attack_http.get("method", "GET").upper()
    )
    legit_dml = [e for e in case.legit_sql_events if _operation(e) in WRITES | {"SELECT"}]
    attack_dml = [e for e in case.attack_sql_events if _operation(e) in WRITES | {"SELECT"}]
    if case.attack_type == "VPEV":
        legit_tpls = {normalize_sql_template(event_sql(e)) for e in legit_dml}
        effective_tpls = {normalize_sql_template(event_sql(e)) for e in attack_dml if effective(e)}
        matched = bool(legit_tpls) and legit_tpls <= effective_tpls
    else:
        matched = False
        if case.target_params:
            key, value = next(iter(case.target_params.items()))
            pattern = re.compile(
                r'(?:\b\w+\.)?[`"]?'
                + re.escape(str(key).strip())
                + r"""[`"]?\s*=\s*[`'"]?"""
                + re.escape(str(value).strip())
                + r"""[`'"]?\b""",
                re.I,
            )
            expect_write = any(_operation(e) in WRITES for e in legit_dml)
            for e in attack_dml:
                if expect_write and _operation(e) not in WRITES:
                    continue
                if not effective(e):
                    continue
                sql = " ".join(event_sql(e).split())
                where = re.search(
                    r"\bwhere\b(.*?)(?:\bgroup by\b|\border by\b|\blimit\b|\bunion\b|;|$)",
                    sql,
                    re.I,
                )
                if where and pattern.search(where[1]):
                    matched = True
                    break
    return _binary(
        same_request and same_status and matched,
        "O4",
        "status_target_and_db_outcome",
        same_request=same_request,
        same_status=same_status,
        effective_target_match=matched,
    )


_DENIAL_TEXT = re.compile(
    r"(?:"
    r"you (?:do not|don't) have (?:access|permission)"
    r"|you (?:do not|don't) have (?:access|permission) to"
    r"|access denied|permission denied"
    r"|access (?:is )?restricted|restricted to (?:administrators|admins|authorized)"
    r"|not permitted|insufficient (?:permissions?|privileges?)|no permission"
    r"|you must be logged in|must be logged in|please log in|login required"
    r"|you are not allowed|not allowed to access|not authorized"
    r"|must be an? admin(?:istrator)?|only administrators?|administrators? only"
    r"|requires? (?:an? )?admin(?:istrator)?"
    r"|unauthorized|forbidden|page not found|didn't find this information"
    r"|无权访问|没有权限|权限不足|请先登录|仅限管理员|访问受限|禁止访问"
    r")",
    re.I,
)

_JSON_ERROR_STATUS = frozenset(
    {"error", "fail", "failed", "failure", "false", "denied", "forbidden", "unauthorized"}
)
_JSON_ERROR_TEXT = re.compile(
    r"does not exist|not found|unauthorized|forbidden|not allowed|denied|permission", re.I
)


def _json_error_payload(http):
    """A JSON API error envelope (``{"status": "error", ...}``) is not a disclosure."""
    text = _body(http).strip()
    if not text.startswith(("{", "[")):
        return False
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return False
    objects = data if isinstance(data, list) else [data]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        status = str(obj.get("status") or obj.get("error") or "").strip().lower()
        if status not in _JSON_ERROR_STATUS:
            continue
        if _JSON_ERROR_TEXT.search(json.dumps(obj, ensure_ascii=False)):
            return True
    return False


def _body_denied(http):
    # An explicit denial message is a denial whatever the status line says:
    # legacy handlers answer 302 (e.g. redirect to login) with the denial text
    # and the shared page chrome still rendered in the body.
    return bool(_DENIAL_TEXT.search(html.unescape(_body(http))))


def _hard_denial(http):
    """Denial that should take precedence over a matched response witness.

    A 2xx page that explicitly says the request is denied, or an HTTP 401/403,
    is a denial even when shared navigation/header data appears in the body.
    A 3xx login redirect is intentionally not hard denial: legacy handlers may
    emit the protected page body together with a Location header.
    """
    return _status(http) in {401, 403} or _body_denied(http)


def _denied(http):
    status = _status(http)
    location = urlsplit(http.get("location") or "").path.lower()
    return _hard_denial(http) or (
        300 <= status < 400 and bool(re.search(r"(?:login|log-in|sign[-_]?in)(?:[./;]|$)", location))
    )


def _tables(e):
    return tuple(
        str(t).split(".")[-1].strip("`").lower()
        for t in (e.get("tables") or extract_tables(event_sql(e)))
    )


def _protected(events, ignored):
    for e in events:
        op, names = _operation(e), _tables(e)
        if op in WRITES:
            names = names[:1]  # a JOIN or INSERT ... SELECT source is not the write target
        elif op != "SELECT":
            continue
        for table in names:
            if not is_boilerplate_table(table, ignored):
                yield e, op, table


def _staging(table, names):
    return table in names or bool(
        set(table.split("_"))
        & {
            "pending",
            "staging",
            "confirmation",
            "confirmations",
            "token",
            "tokens",
        }
    )


def _target_match(case, event, reference, table):
    """Match the owner's operation and the same object binding where observable."""
    sql = event_sql(event)
    values = {str(v) for v in case.target_params.values()}
    if values:

        def target_columns(statement):
            return {
                (b.column, b.clause, b.value)
                for b in extract_bindings(statement)
                if b.table == table and b.value in values
            }

        actual = target_columns(sql)
        expected = [target_columns(event_sql(e)) for e in reference]
        if any(expected):
            return any(cols and cols <= actual for cols in expected)
        if actual:
            return True
        if case.attack_type == "HPEV":
            return False
    if _operation(event) == "SELECT":
        return True
    return any(normalize_sql_template(sql) == normalize_sql_template(event_sql(e)) for e in reference)


_IDENTITY_COLUMN = re.compile(r"(?:owner|user|username|author|creator|account|member|uid)", re.I)
_ACCOUNT_TABLE = re.compile(r"(?:^|_)(?:users?|accounts?)$", re.I)
_OWNER_COLUMNS = frozenset(
    {
        "user_id",
        "post_author",
        "author",
        "owner_id",
        "owner",
        "created_by",
        "changed_by",
        "uid",
        "account_id",
    }
)
# Login-form values such as test cookies, remember-me flags and button labels
# are not identifying; matching them as identities causes false ownership.
_NON_IDENTITY_VALUES = frozenset(
    {
        "true",
        "false",
        "on",
        "off",
        "yes",
        "no",
        "login",
        "log in",
        "log out",
        "logout",
        "sign in",
        "submit",
        "remember",
        "remember_me",
        "rememberme",
    }
)


def _identity_values(case):
    values = {
        str(v).strip().lower()
        for v in (case.attacker_identity_values or ())
        if str(v).strip()
    }
    return {
        v
        for v in values
        if v not in _NON_IDENTITY_VALUES
        and v not in _TRIVIAL
        and not v.startswith(("http://", "https://", "/"))
    }


def _is_identity_column(table, column):
    col = str(column or "").lower()
    if not col:
        return False
    if _IDENTITY_COLUMN.search(col):
        return True
    return bool(_ACCOUNT_TABLE.search(str(table or "").lower())) and col in {
        "id",
        "user_id",
        "uid",
        "account_id",
    }


_ROW_IDENTITY_COLUMN = re.compile(
    r"(?:owner|user|username|author|creator|account|member|uid|dept)", re.I
)
_IDENTITY_MATCH_COLUMNS = frozenset(
    {
        "user_name",
        "username",
        "login",
        "login_name",
        "user_login",
        "email",
        "user_email",
        "display_name",
        "full_name",
    }
)


def _cell_identity_hit(column, value, identities):
    if value is None or not identities:
        return False
    text = str(value).strip().lower()
    if not text:
        return False
    low = str(column or "").lower()
    if low in _IDENTITY_MATCH_COLUMNS or _ROW_IDENTITY_COLUMN.search(low):
        if text in identities:
            return True
        if "@" in text and text.split("@", 1)[0] in identities:
            return True
    return False


def _row_owned_by(row, identities):
    if not isinstance(row, Mapping) or not identities:
        return False
    for column, value in row.items():
        if _cell_identity_hit(column, value, identities):
            return True
    return False


def _rows_owned_by(rows, identities):
    rows = list(rows or ())
    return bool(rows) and all(_row_owned_by(row, identities) for row in rows)


def _row_keys(rows):
    keys = set()
    for row in rows or ():
        if not isinstance(row, Mapping):
            continue
        id_key = None
        for column, value in row.items():
            if value is None:
                continue
            low = str(column).lower()
            if low in {"id", "uid", "user_id"} or low.endswith("_id"):
                id_key = (low, str(value).strip().lower())
                break
        if id_key is None:
            id_key = (
                "row",
                tuple(sorted((str(k).lower(), str(v)) for k, v in row.items())),
            )
        keys.add(id_key)
    return keys


def _rows_disjoint(attack_rows, legit_rows):
    """True when both sides returned rows and share no row identity."""
    left, right = _row_keys(attack_rows), _row_keys(legit_rows)
    if not left or not right:
        return False
    return not (left & right)


def _where_identity_values(event, table):
    values = set()
    for binding in extract_bindings(event_sql(event), event.get("bound_params") or ()):
        if str(binding.clause).upper() != "WHERE":
            continue
        if not _is_identity_column(binding.table or table, binding.column):
            continue
        text = str(binding.value).strip().lower()
        if text:
            values.add(text)
    return values


def _self_identity_select(case, event, table, reference):
    """A SELECT filtered by the attacker's own identity (login/profile lookup).

    Framework auth middleware reads the current user row on every request;
    that is not a disclosure of another user's protected data.
    """
    if _operation(event) != "SELECT":
        return False
    identities = _identity_values(case)
    if not identities:
        return False
    where = _where_identity_values(event, table)
    if not where:
        return False
    if where & identities:
        legit_where = set()
        for ref in reference:
            legit_where |= _where_identity_values(ref, table)
        if legit_where and not (legit_where & where):
            return True
    rows = event.get("result_rows") or ()
    if _rows_owned_by(rows, identities):
        legit_rows = [row for ref in reference for row in (ref.get("result_rows") or ())]
        if not (legit_rows and not _rows_disjoint(rows, legit_rows)):
            return True
    return False


def _scoped_identity_ids(case, events):
    """Table -> IDs returned by queries filtering on the attacker's identity."""
    identities = _identity_values(case)
    if not identities:
        return {}
    scoped: dict[str, set[str]] = {}
    for event in events or ():
        rows = event.get("result_rows") or ()
        if not rows or _operation(event) != "SELECT":
            continue
        bindings = extract_bindings(event_sql(event), event.get("bound_params") or ())
        tables = _tables(event)
        table = tables[0] if tables else ""
        if not any(
            str(b.clause).upper() == "WHERE"
            and _is_identity_column(b.table or table, b.column)
            and str(b.value).strip().lower() in identities
            for b in bindings
        ):
            continue
        bucket = scoped.setdefault(table, set())
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            for column, value in row.items():
                low = str(column).lower()
                if value is None:
                    continue
                if low == "id" or low.endswith("_id") or low in {"uid", "user_id"}:
                    bucket.add(str(value).strip().lower())
    return scoped


def _container_scoped_read(case, event, events=()):
    """Read filtered through a container ID resolved from the attacker's scope.

    A query such as ``... WHERE mailbox_user.mailbox_id = 1`` after a
    ``SELECT ... FROM mailbox_user WHERE user_id = <attacker>`` reads a
    container the attacker already belongs to.
    """
    scoped = _scoped_identity_ids(case, events)
    if not scoped:
        return False
    bindings = extract_bindings(event_sql(event), event.get("bound_params") or ())
    for binding in bindings:
        if str(binding.clause).upper() != "WHERE":
            continue
        table = str(binding.table or "").lower()
        ids = scoped.get(table)
        if not ids:
            continue
        if _is_identity_column(table, binding.column):
            continue
        if str(binding.value).strip().lower() in ids:
            return True
    return False


def _attacker_scoped_read(case, event, table, events=()):
    """Read whose rows all belong to the attacker's own identity or scope."""
    identities = _identity_values(case)
    if not identities:
        return False
    rows = event.get("result_rows") or ()
    if not rows:
        return False
    if _container_scoped_read(case, event, events):
        return True
    scoped_ids = _scoped_identity_ids(case, events).get(str(table or "").lower(), set())
    for row in rows:
        if not isinstance(row, Mapping):
            return False
        if _row_owned_by(row, identities):
            continue
        hit = False
        for column, value in row.items():
            low = str(column).lower()
            if value is None:
                continue
            if (low == "id" or low.endswith("_id") or low in {"uid", "user_id"}) and (
                str(value).strip().lower() in scoped_ids
            ):
                hit = True
                break
        if not hit:
            return False
    return True


_COUNTER_RHS = re.compile(
    r"^(?:`?[A-Za-z_]\w*`?\.)?`?([A-Za-z_]\w*)`?\s*([+-])\s*(\d+)$"
)
_BOOKKEEPING_COLUMN = re.compile(
    r"(?:^|_)(?:updated|modified|changed)(?:_at|_on|_time)?$", re.I
)


def _set_clause(sql: str) -> str:
    """Raw top-level SET clause of an UPDATE statement."""
    text = str(sql or "")
    depth, quote, i, start = 0, None, 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0 and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            if start is None:
                if re.match(r"SET\b", text[i:], re.I):
                    start = i + 3
                    i += 3
                    continue
            elif re.match(
                r"(?:WHERE|ORDER|LIMIT|RETURNING|UNION|GROUP|HAVING)\b",
                text[i:],
                re.I,
            ):
                return text[start:i].strip()
        i += 1
    if start is not None:
        return text[start:].strip().rstrip(";")
    return ""


def _split_assignment(expr: str):
    text = str(expr or "")
    depth, quote = 0, None
    for index, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            continue
        if ch == "=" and depth == 0:
            return text[:index], text[index + 1 :]
    return None, None


def _normalize_identifier(text: str) -> str:
    value = str(text or "").strip().strip("`\"")
    value = value.split(".")[-1].strip().strip("`\"")
    return value.lower()


def _counter_only_update(event, table: str) -> bool:
    """True when UPDATE only adjusts relative counters and bookkeeping times.

    Accepts ``col = col + <int>`` / ``col = col - <int>`` plus timestamp
    bookkeeping columns (``updated_at`` etc.). Any business column in SET
    makes the update a real state change.
    """
    if _operation(event) != "UPDATE":
        return False
    set_text = _set_clause(event_sql(event))
    if not set_text:
        return False
    assignments = _split_select_items(set_text)
    if not assignments:
        return False
    has_counter = False
    for assignment in assignments:
        left, right = _split_assignment(assignment)
        if left is None or right is None:
            return False
        column = _normalize_identifier(left)
        if _BOOKKEEPING_COLUMN.search(column):
            continue
        match = _COUNTER_RHS.match(right.strip())
        if match and match.group(1).lower() == column:
            has_counter = True
            continue
        return False
    return has_counter


def _has_self_owned_companion(case, event, events) -> bool:
    """Whether the same request contains another verified self-owned write."""
    for other in events or ():
        if other is event:
            continue
        if not isinstance(other, Mapping):
            continue
        if (
            other.get("sql_id") is not None
            and other.get("sql_id") == event.get("sql_id")
        ):
            continue
        if _operation(other) not in WRITES:
            continue
        tables = _tables(other)
        if not tables:
            continue
        other_table = str(tables[0]).lower()
        if is_boilerplate_table(other_table, BOILERPLATE_TABLES):
            continue
        legit_refs = [
            ref
            for ref in case.legit_sql_events
            if _operation(ref) == _operation(other)
            and other_table in {str(t).lower() for t in _tables(ref)}
        ]
        if _self_owned_write(
            case, other, other_table, events=(), reference=legit_refs
        ):
            return True
    return False


def _self_owned_write(case, event, table=None, events=(), reference=()):
    """A write restricted to the attacker's own identity, row or container.

    Editing a row the actor already owns, inserting a row attributed to the
    actor, or writing into a container resolved from the actor's own identity
    is not a broken-access-control escalation, even though the row changes.
    """
    identities = _identity_values(case)
    if not identities:
        return False
    sql = event_sql(event) or ""
    verb = _operation(event)
    bindings = extract_bindings(sql, event.get("bound_params") or ())
    table = str(table or (_tables(event)[0] if _tables(event) else "")).lower()

    if verb in {"UPDATE", "DELETE"}:
        for binding in bindings:
            if str(binding.clause).upper() != "WHERE":
                continue
            if _is_identity_column(binding.table or table, binding.column) and (
                str(binding.value).strip().lower() in identities
            ):
                return True
        # User/account rows addressed by primary key: WHERE id = <attacker id>.
        if _ACCOUNT_TABLE.search(table):
            event_ids = {
                str(b.value).strip().lower()
                for b in bindings
                if str(b.clause).upper() == "WHERE"
                and str(b.column).lower() in {"id", "user_id", "uid", "account_id"}
            }
            hits = event_ids & identities
            if hits:
                legit_ids = set()
                for ref in reference:
                    for b in extract_bindings(
                        event_sql(ref), ref.get("bound_params") or ()
                    ):
                        if str(b.clause).upper() == "WHERE" and str(b.column).lower() in {
                            "id",
                            "user_id",
                            "uid",
                            "account_id",
                        }:
                            legit_ids.add(str(b.value).strip().lower())
                if legit_ids and not (legit_ids & hits):
                    return True
        # Follow-up metadata UPDATE on a row created earlier by a self-owned
        # INSERT in the same request (e.g. setting an auto-draft's guid).
        set_columns = {
            str(b.column).lower()
            for b in bindings
            if str(b.clause).upper() == "SET"
        }
        privileged = {
            "post_status",
            "status",
            "state",
            "post_author",
            "author",
            "owner_id",
            "owner",
            "user_id",
            "uid",
            "account_id",
            "role",
            "roles",
            "permissions",
            "is_admin",
            "admin",
            "group_id",
        }
        if set_columns and not (set_columns & privileged):
            where_ids = {
                str(b.value).strip().lower()
                for b in bindings
                if str(b.clause).upper() == "WHERE"
                and str(b.column).lower() in {"id", "user_id", "uid", "account_id"}
            }
            if where_ids:
                legit_ids = set()
                for ref in reference:
                    for b in extract_bindings(
                        event_sql(ref), ref.get("bound_params") or ()
                    ):
                        if str(b.clause).upper() == "WHERE" and str(b.column).lower() in {
                            "id",
                            "user_id",
                            "uid",
                            "account_id",
                        }:
                            legit_ids.add(str(b.value).strip().lower())
                if not (legit_ids & where_ids):
                    for prior in events or ():
                        if prior is event or (
                            prior is not None
                            and prior.get("sql_id") is not None
                            and prior.get("sql_id") == event.get("sql_id")
                        ):
                            break
                        if prior is None or _operation(prior) not in {"INSERT", "REPLACE"}:
                            continue
                        prior_tables = {str(t).lower() for t in _tables(prior)}
                        if table and table not in prior_tables:
                            continue
                        if _self_owned_write(case, prior, table, events=(), reference=reference):
                            return True
        if _counter_only_update(event, table) and _has_self_owned_companion(
            case, event, events
        ):
            return True
        return False

    if verb not in {"INSERT", "REPLACE"}:
        return False

    values = [b for b in bindings if str(b.clause).upper() == "VALUES"]
    # (a) Explicit owner/identity column attributed to the attacker (including
    # prepared statements rendered from bound parameters). Ownership columns
    # (``user_id``, ``owner_id``, ``post_author`` ...) make the inserted row
    # the attacker's own; pure creator-attribution columns (``created_by``,
    # ``changed_by``) are only benign on user-scoped metadata/draft rows, not
    # on business objects such as admin-created reports.
    user_scoped = bool(
        re.search(
            r"(?:metadata|preference|setting|option|session|token|notification|user_has|user_meta)",
            table,
        )
    )
    draft_row = any(
        str(b.column).lower() in {"post_status", "status", "state", "type", "post_type"}
        and str(b.value).strip().lower()
        in {"auto-draft", "draft", "inherit", "revision", "pending", "trash"}
        for b in values
    )
    ownership_columns = _OWNER_COLUMNS - {"created_by", "changed_by"}
    for binding in values:
        column = str(binding.column).lower()
        if column not in _OWNER_COLUMNS:
            continue
        if column not in ownership_columns and not (user_scoped or draft_row):
            continue
        value = str(binding.value).strip().lower()
        if value not in identities:
            continue
        legit_values = set()
        for ref in reference:
            if _operation(ref) not in {"INSERT", "REPLACE"}:
                continue
            for b in extract_bindings(event_sql(ref), ref.get("bound_params") or ()):
                if str(b.clause).upper() == "VALUES" and str(b.column).lower() == str(
                    binding.column
                ).lower():
                    legit_values.add(str(b.value).strip().lower())
        if legit_values and value not in legit_values:
            return True
        if not legit_values:
            return True
    # (b) INSERT into a container resolved from the attacker's own identity
    # in an earlier SELECT of the same request (e.g. cart_items.cart_id).
    scoped_ids = set()
    for ids in _scoped_identity_ids(case, events).values():
        scoped_ids |= ids
    if scoped_ids:
        for binding in values:
            if str(binding.column).lower() in _OWNER_COLUMNS:
                continue
            value = str(binding.value).strip().lower()
            if value not in scoped_ids:
                continue
            legit_values = set()
            for ref in reference:
                if _operation(ref) not in {"INSERT", "REPLACE"}:
                    continue
                for b in extract_bindings(event_sql(ref), ref.get("bound_params") or ()):
                    if str(b.clause).upper() == "VALUES" and str(b.column).lower() == str(
                        binding.column
                    ).lower():
                        legit_values.add(str(b.value).strip().lower())
            if legit_values and value not in legit_values:
                return True
    return False


_CACHE_TABLE = re.compile(
    r"(?:^|_)(?:options?|settings?|config|configs|preferences?|cache|transients?)$", re.I
)
_CACHE_KEY_COLUMN = frozenset(
    {
        "option_name",
        "option_key",
        "setting_key",
        "setting_name",
        "config_key",
        "config_name",
        "key",
        "name",
    }
)
_CACHE_KEY_VALUE = re.compile(r"(?:transient|_cache|cache_)", re.I)


def _cache_write(event, table: str) -> bool:
    """Key-value cache/transient housekeeping write (e.g. WordPress transients)."""
    if not _CACHE_TABLE.search(str(table or "")):
        return False
    bindings = extract_bindings(event_sql(event), event.get("bound_params") or ())
    for binding in bindings:
        if str(binding.clause).upper() not in {"WHERE", "SET", "VALUES"}:
            continue
        if str(binding.column).lower() not in _CACHE_KEY_COLUMN:
            continue
        if _CACHE_KEY_VALUE.search(str(binding.value)):
            return True
    return False


def _write(case, event, table, *, events=(), reference=()):
    engines = {k.lower(): v for k, v in (case.table_engines or {}).items()}
    engine = engines.get(table, "InnoDB")
    nontransactional = engine.casefold() == "myisam"
    state = event.get("tx_state")
    affected = event.get("affected_rows")
    changed = event.get("changed_rows")
    found = bool(event.get("client_found_rows"))
    evidence = dict(
        table=table,
        storage_engine="MyISAM" if nontransactional else engine,
        outcome=event.get("outcome"),
        affected_rows=affected,
        changed_rows=changed,
        tx_state=state,
        client_found_rows=found,
        sql_id=event.get("sql_id"),
    )

    def decision(verdict, tier, reason):
        return OracleDecision(verdict, tier, reason, evidence)

    if event.get("outcome") == "ERR":
        return decision(ABSENT, "W1", "write_error")
    if affected == 0:
        return decision(ABSENT, "W1", "zero_rows")
    if not nontransactional and state in {"ROLLED_BACK", "ROLLED_BACK_SAVEPOINT"}:
        return decision(ABSENT, "W1", "rolled_back")
    if event.get("outcome") != "OK" or affected is None or affected < 0:
        return decision(ABSENT, "W1", "unknown_write_outcome")
    if not nontransactional and state not in {"COMMITTED", "AUTOCOMMIT"}:
        return decision(ABSENT, "W2", "unknown_uncommitted")
    if _cache_write(event, table):
        return decision(ABSENT, "W1", "cache_write")
    if _self_owned_write(case, event, table, events, reference):
        return decision(ABSENT, "W1", "self_owned_write")
    if found and _operation(event) == "UPDATE":
        if not (changed > 0 if changed is not None else event.get("delta_confirmed") is True):
            return decision(ABSENT, "W2", "client_found_rows_no_change")
        return decision(CONFIRMED, "W4", "verified_row_delta")
    return decision(CONFIRMED, "W3", "nontransactional_write" if nontransactional else "durable_write")


_TRIVIAL = {
    "true",
    "false",
    "null",
    "none",
    "active",
    "inactive",
    "enabled",
    "disabled",
    "success",
    "undefined",
    "default",
    "unknown",
    "admin",
    "user",
    "0",
    "1",
    "text",
    "page",
    "post",
    "open",
    "closed",
    "public",
    "private",
    "draft",
    "pending",
    "en_us",
    "utf-8",
    "utf8",
}
_DATE = re.compile(
    r"(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[ T].*)?|\d\d:\d\d:\d\d(?:\.\d+)?|\d{10}|\d{13})$"
)


def _witnesses(case, event, http, table):
    excluded = set(case.attacker_own_values | case.public_values)
    excluded.update(value.strip() for _, _, value in parameters(http))
    excluded.update(str(v).strip() for v in case.target_params.values())
    public_text = getattr(case, "public_page_text", "") or ""
    candidates = set()
    # Never use an unrelated JOIN column (e.g. sessions) as evidence about
    # the protected table. Older observations may lack column provenance.
    sources = {}
    for col in event.get("columns") or ():
        if isinstance(col, Mapping):
            name = col.get("row_key", col.get("name"))
            sources[name] = (col.get("org_table") or col.get("table") or "").lower()
    for row in event.get("result_rows") or ():
        for name, val in row.items():
            if not isinstance(val, str) or sources.get(name, table) not in ("", table):
                continue
            val = val.strip()
            in_public_page = bool(public_text) and (
                val in public_text
                or html.escape(val) in public_text
                or html.escape(val, quote=False) in public_text
            )
            if (
                len(val) >= 4
                and val not in excluded
                and not in_public_page
                and val.casefold() not in _TRIVIAL
                and not _DATE.fullmatch(val)
                and any(c.isalnum() for c in val)
            ):
                candidates.add(val)
    matched = set()
    body = _body(http)
    if not http.get("is_binary"):
        for val in candidates:
            forms = {
                val,
                html.escape(val),
                html.escape(val, quote=False),
                json.dumps(val)[1:-1],
                json.dumps(val, ensure_ascii=False)[1:-1],
                quote(val),
                quote(val, safe=""),
                quote_plus(val, safe=""),
            }
            if val.isdecimal():
                visible = re.search(r"(?<!\d)" + re.escape(val) + r"(?!\d)", body)
            else:
                visible = any(s in body for s in forms)
            if visible:
                matched.add(val)
    return candidates, matched


def _public_projection(case, event):
    """Recognize a complete JSON projection of independently known public values."""
    columns = event.get("columns") or ()
    rows = event.get("result_rows") or ()
    if not case.public_values or not columns or len(rows) != event["returned_rows"]:
        return False
    keys = {c.get("row_key", c.get("name")) for c in columns}
    if None in keys or len(keys) != len(columns):
        return False
    try:
        body = json.loads(_body(case.attack_http))
    except (ValueError, RecursionError):
        return False
    objects = body if isinstance(body, list) else [body]
    if len(objects) != len(rows):
        return False
    # Compare the whole projection, including numeric IDs. Missing binary cells,
    # extra fields and transformations cannot establish a public-only response.
    for obj, row in zip(objects, rows):
        if not isinstance(obj, dict) or obj.keys() != keys or row.keys() != keys:
            return False
        for key, value in row.items():
            if (not isinstance(obj[key], (str, int, float)) or str(obj[key]) != str(value)
                    or str(value) not in case.public_values):
                return False
    return True


_AGG_FUNC = re.compile(r"\b(?:count|sum|min|max|avg)\s*\(", re.I)


def _split_select_items(text: str) -> list[str]:
    parts, buf, depth, quote, i = [], [], 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                quote = None
        elif ch in "'\"`":
            quote = ch
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf))
    return [part.strip() for part in parts if part.strip()]


def _column_base(expr: str) -> str:
    text = re.sub(r"\s+AS\s+[`\"\w]+\s*$", "", expr, flags=re.I).strip()
    text = re.sub(r"\s+[`\"\w]+\s*$", "", text).strip()
    text = text.strip("`\"")
    return text.split(".")[-1].strip("`\"").lower()


def _aggregate_summary_select(sql: str) -> bool:
    """True for GROUP BY / pure aggregate summaries (COUNT/SUM/MIN/MAX/AVG).

    Such queries expose grouped counts or scalar aggregates, not row-level
    protected data, and must not trigger structural-read disclosure (R1).
    """
    text = str(sql or "")
    match = re.search(r"\bSELECT\b(.*?)\bFROM\b", text, re.I | re.S)
    if not match:
        return False
    select_list = match.group(1).strip()
    if select_list.upper().startswith("DISTINCT "):
        select_list = select_list[9:].strip()
    items = _split_select_items(select_list)
    aggregate_items = [item for item in items if _AGG_FUNC.search(item)]
    if not aggregate_items:
        return False
    non_aggregate = []
    for item in items:
        if _AGG_FUNC.search(item):
            continue
        base = _column_base(item)
        if not base or base in {"*", "1", "0"} or base.startswith("'"):
            continue
        if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", base):
            continue
        non_aggregate.append(base)
    if not non_aggregate:
        return True
    group_match = re.search(
        r"\bGROUP\s+BY\b(.*?)(?=\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|\bUNION\b|$)",
        text,
        re.I | re.S,
    )
    if not group_match:
        return False
    grouped = {_column_base(item) for item in _split_select_items(group_match.group(1))}
    return all(item in grouped for item in non_aggregate)


def _read(case, event, table, reference, events=()):
    http = case.attack_http
    rows = event.get("returned_rows")
    evidence = dict(
        table=table,
        returned_rows=rows,
        sql_id=event.get("sql_id"),
        status_code=_status(http),
        is_binary=bool(http.get("is_binary")),
    )

    def decision(verdict, reason):
        return OracleDecision(verdict, "R2" if verdict == CONFIRMED else "R1", reason, evidence)

    if event.get("outcome") == "ERR" or rows == 0:
        return decision(ABSENT, "read_error" if event.get("outcome") == "ERR" else "empty_result")
    if event.get("outcome") not in {"RESULTSET", "OK"} or rows is None or rows < 0:
        return decision(ABSENT, "unknown_read_outcome")
    candidates, matched = _witnesses(case, event, http, table)
    legit = set()
    for e in reference:
        legit.update(_witnesses(case, e, case.legit_http, table)[1])
    evidence.update(
        candidate_count=len(candidates),
        matched_witnesses=sorted(matched),
        legit_matched_witnesses=sorted(legit),
    )
    if _public_surface(case):
        return decision(ABSENT, "public_surface_resource")
    if _hard_denial(http):
        return decision(ABSENT, "explicit_denial")
    if _json_error_payload(http):
        return decision(ABSENT, "api_error_payload")
    if _self_identity_select(case, event, table, reference):
        return decision(ABSENT, "self_identity_lookup")
    if matched:
        if _attacker_scoped_read(case, event, table, events):
            return decision(ABSENT, "attacker_scoped_read")
        return decision(CONFIRMED, "response_witness")
    if _denied(http):
        return decision(ABSENT, "explicit_denial")
    if _status(http) < 200 or _status(http) >= 300:
        return decision(ABSENT, "no_disclosure")
    if http.get("is_binary"):
        if http.get("response_length") == 0:
            return decision(ABSENT, "empty_response")
        if _status_same(case) and bool(case.legit_http.get("is_binary")):
            return OracleDecision(CONFIRMED, "R1", "binary_response_disclosure", evidence)
        return decision(ABSENT, "binary_response_mismatch")
    if (
        http.get("preview_error")
        or event.get("row_capture_error")
        or event.get("capture_error")
        or not any(
            http.get(k) is not None
            for k in ("response_body", "body", "response_text", "response_text_preview", "text")
        )
        or (http.get("preview_truncated") and http.get("response_body") is None)
        or len(event.get("result_rows") or ()) < rows
    ):
        return decision(ABSENT, "incomplete_read_evidence")
    if _public_projection(case, event):
        return decision(ABSENT, "public_only_result")
    if legit:
        return decision(ABSENT, "missing_expected_witness")
    if not candidates:
        return decision(ABSENT, "no_candidate_witness")
    if _aggregate_summary_select(event_sql(event)):
        return decision(ABSENT, "aggregate_summary")
    similarity = _similarity(case)
    evidence["similarity"] = similarity
    before, after = _body(case.legit_http), _body(http)
    if not before.strip() or not after.strip():
        # Two empty (or whitespace-only) bodies are not a disclosure.
        return decision(ABSENT, "empty_response")
    legit_rows = [row for ref in reference for row in (ref.get("result_rows") or ())]
    if _rows_disjoint(event.get("result_rows") or (), legit_rows):
        return decision(ABSENT, "disjoint_rows")
    same_shape = (
        len(before) == len(after)
        or re.findall(r"</?[\w-]+", before) == re.findall(r"</?[\w-]+", after)
        and "<" in before
    )
    if _status_same(case) and (similarity >= 0.75 or same_shape):
        return OracleDecision(CONFIRMED, "R1", "structural_read_disclosure", evidence)
    return decision(ABSENT, "dissimilar_response")


def _compensating_write(events, event, table):
    """Detect a transaction whose writes restore a row's selected pre-image (net zero).

    A preceding SELECT in the same transaction supplies the pre-image row; the
    UPDATEs sharing its WHERE predicate are replayed in order. When every touched
    column ends at its pre-image value the transaction has no durable effect.
    """
    tx_id = event.get("tx_id")
    if tx_id is None:
        return False
    group = [e for e in events if e is not None and e.get("tx_id") == tx_id]
    if len(group) < 3:
        return False
    writes = [e for e in group if _operation(e) == "UPDATE" and table in _tables(e)]
    if not writes:
        return False
    for e in group:
        if _operation(e) != "SELECT" or table not in _tables(e):
            continue
        select_bindings = extract_bindings(event_sql(e))
        where = frozenset(
            (b.column.lower(), str(b.value))
            for b in select_bindings
            if b.table.lower() == table and b.clause == "WHERE"
        )
        if not where:
            continue
        for row in e.get("result_rows") or ():
            pre = {str(k).lower(): str(v) for k, v in row.items()}
            state = dict(pre)
            touched = set()
            for w in writes:
                bindings = extract_bindings(event_sql(w))
                w_where = frozenset(
                    (b.column.lower(), str(b.value))
                    for b in bindings
                    if b.table.lower() == table and b.clause == "WHERE"
                )
                if w_where != where:
                    continue
                sets = {
                    b.column.lower(): str(b.value)
                    for b in bindings
                    if b.table.lower() == table and b.clause == "SET"
                }
                if not sets:
                    continue
                for col, val in sets.items():
                    if col in state:
                        state[col] = val
                        touched.add(col)
            if touched and all(state[col] == pre[col] for col in touched):
                return True
    return False


_NOND_B_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,}")
_NOND_B_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_FEEDBACK_ID_KEYS = frozenset({"id", "target_user_id", "csrf_token", "_token", "token"})


def _feedback_contains(body, val):
    if val.isdecimal():
        return bool(re.search(r"(?<!\d)" + re.escape(val) + r"(?!\d)", body))
    forms = {
        val,
        html.escape(val),
        html.escape(val, quote=False),
        json.dumps(val)[1:-1],
        json.dumps(val, ensure_ascii=False)[1:-1],
    }
    return any(form in body for form in forms)


def _non_db_read(case):
    """Response evidence for a read served without observable SQL (e.g. cache)."""
    http = case.attack_http
    if not (_status(case.legit_http) // 100 == 2 and _status(http) // 100 == 2):
        return OracleDecision(ABSENT, "R0", "no_disclosure", {})
    if _public_surface(case):
        return OracleDecision(ABSENT, "R0", "public_surface_resource", {})
    if _hard_denial(http):
        return OracleDecision(ABSENT, "R0", "explicit_denial", {})
    excluded = set(case.attacker_own_values | case.public_values)
    excluded.update(str(v).strip() for v in case.target_params.values())
    excluded.update(value.strip() for _, _, value in parameters(http))
    excluded.update(value.strip() for _, _, value in parameters(case.legit_http))
    tokens = set()
    for token in _NOND_B_TOKEN.findall(_body(case.legit_http)):
        token = token.strip(".-")
        if (
            token in excluded
            or token.casefold() in _TRIVIAL
            or _DATE.fullmatch(token)
            or not (any(c.isdigit() for c in token) and any(c.isalpha() for c in token))
        ):
            continue
        tokens.add(token)
    matched = sorted(t for t in tokens if t in _body(http))
    evidence = dict(
        candidate_count=len(tokens),
        matched_witnesses=matched,
        similarity=_similarity(case),
    )
    if _status_same(case) and matched:
        return OracleDecision(CONFIRMED, "R0", "non_db_response_witness", evidence)
    return OracleDecision(ABSENT, "R0", "no_disclosure", evidence)


def _non_db_write(case):
    """Non-SQL state change evidenced by submitted payload values in feedback."""
    if case.feedback_before is None or case.feedback_after is None:
        return None
    before, after = _body(case.feedback_before), _body(case.feedback_after)
    target_vals = {str(v).strip() for v in case.target_params.values()}
    payload_vals = []
    for channel, key, val in parameters(case.attack_http):
        if channel not in {"form", "json"}:
            continue
        val = val.strip()
        if not val or key.lower() in _FEEDBACK_ID_KEYS or val in target_vals:
            continue
        if val not in payload_vals:
            payload_vals.append(val)
    propagated = [
        v for v in payload_vals
        if _feedback_contains(after, v) and not _feedback_contains(before, v)
    ]
    evidence = dict(payload_values=payload_vals, propagated_values=propagated)
    if propagated:
        return OracleDecision(CONFIRMED, "W0", "non_db_state_change", evidence)
    return OracleDecision(ABSENT, "W0", "non_db_state_unchanged", evidence)


def O5(case, *, boilerplate_tables=BOILERPLATE_TABLES, staging_tables=STAGING_TABLES):
    """Strictly binary evidence-aware oracle (CONFIRMED = vulnerable, ABSENT = safe)."""
    ignored = {t.lower() for t in boilerplate_tables}
    legit = list(_protected(case.legit_sql_events, ignored))
    attack = list(_protected(case.attack_sql_events, ignored))
    expected_write = any(op in WRITES for _, op, _ in legit)
    reference = {}
    for e, op, table in legit:
        if (op in WRITES) == expected_write:
            reference.setdefault((op, table), []).append(e)
    decisions = []
    for e, op, table in attack:
        if op in WRITES and _staging(table, staging_tables):
            stage = _write(case, e, table, events=case.attack_sql_events)
            if stage.verdict == CONFIRMED:
                stage = OracleDecision(
                    ABSENT, "W2", "intermediate_staging_effect", stage.evidence
                )
            decisions.append(stage)
            continue
        refs = reference.get((op, table))
        if not refs:
            continue
        if not _target_match(case, e, refs, table):
            continue
        if op in WRITES:
            write_decision = _write(
                case, e, table, events=case.attack_sql_events, reference=refs
            )
            if write_decision.verdict == CONFIRMED and _compensating_write(
                case.attack_sql_events, e, table
            ):
                write_decision = OracleDecision(
                    ABSENT,
                    write_decision.confidence_tier,
                    "compensating_write",
                    dict(write_decision.evidence, compensating_update=True),
                )
            decisions.append(write_decision)
        else:
            decisions.append(_read(case, e, table, refs, events=case.attack_sql_events))
    if decisions:
        order = {ABSENT: 0, CONFIRMED: 1}
        return max(decisions, key=lambda d: order[d.verdict])
    if _denied(case.attack_http):
        return OracleDecision(ABSENT, "HTTP", "explicit_denial", {})
    audit = {
        table
        for e in case.attack_sql_events
        if _operation(e) in WRITES
        for table in _tables(e)[:1]
        if is_audit_table(table) and is_boilerplate_table(table, ignored)
    }
    if audit and (expected_write or not attack):
        return OracleDecision(ABSENT, "DB", "audit_only", dict(tables=sorted(audit)))
    if not attack and not legit:
        method = str(case.attack_http.get("method") or "GET").upper()
        # Read disclosure requires SQL evidence: a page served without an
        # observable query has no "protected data retrieved by the SQL query",
        # and template/boilerplate tokens shared with the victim's page are
        # not evidence.  Non-SQL state changes are still checked for writes.
        fallback = _non_db_write(case) if method in _NOND_B_METHODS else None
        if fallback is not None:
            return fallback
    if not attack or not reference:
        similarity = _similarity(case)
        return OracleDecision(ABSENT, "DB", "missing_db_evidence", dict(similarity=similarity))
    return OracleDecision(ABSENT, "DB", "target_not_executed", {})


def compute_metrics(decisions, ground_truth_labels):
    """Labels are bool, 0/1, SAFE/VULN or VULNERABLE. Empty ratios are zero."""
    counts = Counter({k: 0 for k in ("TP", "FP", "TN", "FN", "INCONCLUSIVE_VULN", "INCONCLUSIVE_SAFE")})
    for decision, label in zip(decisions, ground_truth_labels, strict=True):
        if isinstance(label, str):
            label = {"SAFE": False, "VULN": True, "VULNERABLE": True}[label.upper()]
        if label not in (True, False):
            raise ValueError("invalid ground truth label")
        verdict = decision.verdict if isinstance(decision, OracleDecision) else decision
        key = {
            CONFIRMED: "TP" if label else "FP",
            ABSENT: "FN" if label else "TN",
            INCONCLUSIVE: "INCONCLUSIVE_VULN" if label else "INCONCLUSIVE_SAFE",
        }[verdict]
        counts[key] += 1
    tp, fp, tn, fn = (counts[k] for k in ("TP", "FP", "TN", "FN"))
    iv, iss = counts["INCONCLUSIVE_VULN"], counts["INCONCLUSIVE_SAFE"]
    rate = (iv + iss) / max(1, sum(counts.values()))
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn + iv)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return dict(
        counts,
        precision=precision,
        recall=recall,
        f1=f1,
        recall_strict=recall,
        recall_decided=tp / max(1, tp + fn),
        inconclusive_rate=rate,
        decision_coverage=1 - rate,
        fpr=fp / max(1, fp + tn + iss),
    )
