"""Feedback baseline: payload-aware feedback-driven oracle (BACScan CCS'25 / Ichnia paradigm)."""

import json
import re
from collections import Counter

from ..channels import parameters
from ..oracle import (
    ABSENT,
    OracleDecision,
    _FEEDBACK_ID_KEYS,
    _binary,
    _body,
    _feedback_contains,
    _normalized_body,
    _public_surface,
    _status,
)
from .resp_sim import resp_sim

_WRITE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})

_STATUS_GROUPS = (
    frozenset({"publish", "published", "private", "draft", "pending", "approved", "unapproved", "trash", "auto-draft"}),
    frozenset({"active", "inactive", "enabled", "disabled"}),
    frozenset({"open", "closed", "resolved", "reopened"}),
    frozenset({"public", "hidden", "visible"}),
)
_STATUS_ALIASES = {
    "publish": ("publish", "published"),
    "unpublish": ("unpublish", "unpublished"),
    "approve": ("approve", "approved"),
    "unapprove": ("unapprove", "unapproved"),
    "trash": ("trash", "trashed"),
    "delete": ("delete", "deleted"),
    "archive": ("archive", "archived"),
    "activate": ("activate", "activated"),
    "deactivate": ("deactivate", "deactivated"),
}
_STATUS_TOKENS = frozenset().union(*_STATUS_GROUPS)
_DELETE_ACTION = re.compile(
    r"(?:^|[/?&._=-])(?:delete|remove|destroy|cancel|trash|purge|drop)(?:$|[/?&._=-])",
    re.I,
)


def _json_len(body):
    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return len(parsed) if isinstance(parsed, list) else None


def _status_aliases(value):
    token = value.strip().lower()
    return _STATUS_ALIASES.get(token, (token,))


def _payload_present(body, value):
    if _feedback_contains(body, value):
        return True
    return any(
        alias != value and _token_count(body, alias) > 0
        for alias in _status_aliases(value)
    )


def _token_count(body, token):
    aliases = _status_aliases(token)
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(a) for a in aliases) + r")(?![A-Za-z0-9_])",
        re.I,
    )
    return len(pattern.findall(body or ""))


def _status_changed(before, after, payload):
    for _key, value in payload:
        token = value.strip().lower()
        if token not in _STATUS_TOKENS:
            continue
        group = next((g for g in _STATUS_GROUPS if token in g), None)
        if not group:
            continue
        before_count = _token_count(before, token)
        after_count = _token_count(after, token)
        if after_count <= before_count:
            continue
        for other in group:
            if other == token:
                continue
            if _token_count(before, other) > _token_count(after, other):
                return True
    return False


def _delete_request(case, method):
    if method == "DELETE":
        return True
    http = case.attack_http
    text = " ".join(
        str(part or "")
        for part in (
            http.get("url"),
            http.get("rel_path"),
            http.get("form_params"),
            http.get("json_params"),
            http.get("post_body_raw"),
        )
    )
    return bool(_DELETE_ACTION.search(text))


def _removed(case, before_raw, after_raw, before_status, after_status):
    if before_status < 400 and after_status in {404, 410}:
        return True
    before_len, after_len = _json_len(before_raw), _json_len(after_raw)
    if before_len is not None and after_len is not None and after_len < before_len:
        return True
    markers = {str(v).strip() for v in (case.target_params or {}).values() if str(v).strip()}
    for channel, key, value in parameters(case.attack_http):
        key = str(key).strip().lower()
        value = str(value).strip()
        if value and (key in _FEEDBACK_ID_KEYS or key.endswith("_id") or key == "id"):
            markers.add(value)
    for marker in markers:
        if _feedback_contains(before_raw, marker) and not _feedback_contains(after_raw, marker):
            return True
    return len(_normalized_body(case.feedback_after)) < len(_normalized_body(case.feedback_before))


def feedback(case, threshold=0.75):
    """Faithful payload-aware feedback-driven oracle (BACScan CCS'25 / Ichnia paradigm).

    - For read (non-state-changing) requests without mapped feedback snapshots:
      evaluates response similarity (RespSim).
    - Only successful HTTP responses (``0 < status < 400``) can confirm.
    - For write (state-changing) requests, including GET-based delete/write
      endpoints with mapped feedback snapshots, with a mapped Web feedback page:
      * When write payload values are submitted (INSERT/UPDATE), confirms the
        write if at least one submitted payload value (or its status label)
        newly propagates into the post-attack feedback page (absent before,
        present after), or if a submitted status token replaces another status
        label on the page — filtering benign dynamic UI noise such as
        timestamps, CSRF tokens, or counters.
      * For deletes/cancels without text payload, confirms when the feedback
        resource disappears (HTTP 404/410, shrinking list/body, or target
        marker disappearance).
    - If no UI feedback page is mapped for the target backend state, returns ABSENT.
    """
    if _public_surface(case):
        return OracleDecision(
            ABSENT,
            "Feedback",
            "public_surface",
            dict(public_surface=True, feedback_mapped=False, extra_http_requests=0),
        )
    method = str(case.attack_http.get("method") or "GET").upper()
    legit_status = _status(case.legit_http)
    attack_status = _status(case.attack_http)
    valid_status = 0 < legit_status < 400 and 0 < attack_status < 400
    mapped = case.feedback_before is not None and case.feedback_after is not None
    is_write = method in _WRITE_METHODS

    if not is_write and not mapped:
        res = resp_sim(case, threshold=threshold)
        return OracleDecision(
            res.verdict,
            "Feedback",
            "read_http_similarity",
            dict(res.evidence, feedback_mapped=False, extra_http_requests=0),
        )
    if not valid_status:
        return OracleDecision(
            ABSENT,
            "Feedback",
            "http_error_status",
            dict(
                feedback_mapped=mapped,
                extra_http_requests=0,
                legit_status=legit_status,
                attack_status=attack_status,
            ),
        )
    if not mapped:
        return OracleDecision(
            ABSENT,
            "Feedback",
            "no_mapped_feedback_page",
            dict(feedback_mapped=False, extra_http_requests=0),
        )

    before_raw = _body(case.feedback_before)
    after_raw = _body(case.feedback_after)
    before_status = _status(case.feedback_before)
    after_status = _status(case.feedback_after)

    target_vals = {str(v).strip() for v in (case.target_params or {}).values()}
    payload = []
    payload_vals = []
    allowed_channels = {"form", "json"} if method != "GET" else {"query", "form", "json"}
    for ch, key, val in parameters(case.attack_http):
        if ch not in allowed_channels:
            continue
        val = val.strip()
        if not val or key.lower() in _FEEDBACK_ID_KEYS or val in target_vals:
            continue
        if val not in payload_vals:
            payload_vals.append(val)
            payload.append((key, val))

    propagated = [
        v
        for v in payload_vals
        if _payload_present(after_raw, v) and not _payload_present(before_raw, v)
    ]
    status_changed = _status_changed(before_raw, after_raw, payload)
    is_delete = _delete_request(case, method)
    removed = False
    if is_delete or not payload_vals:
        removed = _removed(case, before_raw, after_raw, before_status, after_status)

    confirmed = bool(propagated) or status_changed or removed
    if propagated:
        reason = "feedback_payload_propagated"
    elif status_changed:
        reason = "feedback_status_changed"
    elif removed:
        reason = "feedback_entry_removed"
    elif payload_vals:
        reason = "feedback_payload_absent"
    else:
        reason = "feedback_state_unchanged"
    return _binary(
        confirmed,
        "Feedback",
        reason,
        feedback_mapped=True,
        extra_http_requests=2,
        before_status=before_status,
        after_status=after_status,
        payload_values=payload_vals,
        propagated_values=propagated,
        status_changed=status_changed,
        removed=removed,
    )
