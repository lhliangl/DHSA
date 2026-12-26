"""SQL-Text baseline: original DHSA SQL-template comparison.

Faithful SQL-template paradigm (BATMAN / original DHSA ``deal_trace.py``):

* Only successful HTTP responses (``0 < status < 400``) with matching status
  codes are considered.
* VPEV compares normalized non-boilerplate SQL templates between the
  legitimate and attack requests and confirms on template overlap.
* HPEV compares the normalized endpoint/method and checks whether a target
  parameter value appears in the rendered ``WHERE`` clause.

The baseline never inspects database execution outcomes (``affected_rows``,
``changed_rows``, ``tx_outcome``, ``result_rows``) or HTTP response witnesses;
those belong to the evidence-aware DHSA oracle.
"""

import re

from ..oracle import _binary, _protected, _public_surface, _status, _status_same
from ..sql_utils import BOILERPLATE_TABLES, event_sql, normalize_sql_template
from ..url_dedup import SPECIAL_PARA, normalize_path

_IDENT = r"(?:`[^`]+`|\"[^\"]+\"|[A-Za-z_]\w*)"
_WHERE = re.compile(
    r"\bwhere\b(.*?)(?:\bgroup by\b|\border by\b|\blimit\b|\bunion\b|;|$)",
    re.I | re.S,
)


def _valid_status(status):
    return 0 < status < 400


def _endpoint_key(http):
    url = http.get("url") or http.get("rel_path") or ""
    return normalize_path(str(url), SPECIAL_PARA)


def _where_matches_target(case):
    targets = list((case.target_params or {}).items())
    if not targets:
        return False
    statements = [event_sql(e) for e in case.attack_sql_events if e is not None]
    for key, value in targets:
        key = str(key).strip()
        value = str(value).strip()
        if not key or not value:
            continue
        column = rf"(?:{_IDENT}\s*\.\s*)?[`\"]?{re.escape(key)}[`\"]?"
        literal = re.escape(value)
        pattern = re.compile(
            rf"{column}\s*(?:"
            rf"=\s*['\"]?{literal}['\"]?(?![\w])"
            rf"|IN\s*\([^)]*(?<![\w]){literal}(?![\w])[^)]*\)"
            rf")",
            re.I,
        )
        for sql in statements:
            match = _WHERE.search(sql)
            if match and pattern.search(match.group(1)):
                return True
    return False


def sql_text(case, *, boilerplate_tables=BOILERPLATE_TABLES):
    """Original DHSA pipeline (deal_trace.py SQL normalization + detect_vertical/horizontal)."""
    if _public_surface(case):
        return _binary(False, "O3", "public_surface", public_surface=True)
    legit_status = _status(case.legit_http)
    attack_status = _status(case.attack_http)
    valid_status = _valid_status(legit_status) and _valid_status(attack_status)
    same_status = _status_same(case)
    legit_method = str(case.legit_http.get("method") or "GET").upper()
    attack_method = str(case.attack_http.get("method") or "GET").upper()
    same_method = legit_method == attack_method

    if case.attack_type == "VPEV":
        same_request = case.legit_http.get("url") == case.attack_http.get("url")
        ignored = {t.lower() for t in boilerplate_tables}
        legit_templates = {
            normalize_sql_template(event_sql(e))
            for e, _op, _table in _protected(case.legit_sql_events, ignored)
        }
        attack_templates = {
            normalize_sql_template(event_sql(e))
            for e, _op, _table in _protected(case.attack_sql_events, ignored)
        }
        matched = bool(legit_templates) and bool(legit_templates & attack_templates)
        rule = "legacy_sql_set"
    else:
        same_request = _endpoint_key(case.legit_http) == _endpoint_key(case.attack_http)
        matched = _where_matches_target(case)
        rule = "legacy_where"

    return _binary(
        valid_status and same_request and same_method and same_status and matched,
        "O3",
        rule,
        same_request=same_request,
        same_method=same_method,
        same_status=same_status,
        valid_status=valid_status,
        legit_status=legit_status,
        attack_status=attack_status,
        sql_match=matched,
    )
