"""Config-driven live DHSA pipeline.

A live target is described by one JSON config. The pipeline:
  1. logs in every configured actor through the HTTP capture proxy;
  2. sends the configured authorized requests and captures HTTP + SQL slices;
  3. attributes SQL executions to HTTP requests with the DHSA matcher;
  4. infers RBP / UBP resources from the captured traces;
  5. generates VPEV (role-exclusive replay) and HPEV/parameter attacks;
  6. executes the attacks through the proxy and captures the resulting
     HTTP + SQL evidence;
  7. evaluates each attack with the same O1-O5 frozen evaluation rules used by
     the offline pipeline, and writes traces, frozen cases and reports.

Only the JSON config changes between targets. No target-specific code lives here.
"""

from __future__ import annotations

import heapq
import html as html_lib
import json
import posixpath
import re
import subprocess
import time
from collections import defaultdict
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from .channels import parameters
from .ground_truth import is_v2, match_profile, scenario_profile
from .matcher import match_events
from .oracle import (
    FrozenEvaluationCase,
    _public_surface_key,
    canonical_url,
)
from .oracles import INTERNAL_ABLATION_ORACLES, PARADIGM_ORACLES
from .resource_inference import (
    _endpoint,
    infer_rbp,
    infer_ubp,
    infer_ubp_legacy_hardcoded,
)
from .sql_utils import (
    BOILERPLATE_TABLES,
    classify_operation,
    event_sql,
    extract_bindings,
    extract_tables,
)
from .url_dedup import SPECIAL_PARA, benchmark_dedup, normalize_path

DEFAULT_SKIP_PATHS = (
    "login",
    "logout",
    "signin",
    "signout",
    "/auth/",
)


def _resolve(raw: str | Path, base_dir: Path | None) -> Path:
    path = Path(raw)
    if path.is_absolute() or base_dir is None:
        return path
    return (base_dir / path).resolve()


_DEFAULT_DB_SOCKET = "/home/lhl/dhsa/env/mysql_run/mysqld.sock"
_DEFAULT_DB_USER = "root"
_DEFAULT_DB_PASSWORD = "root"


def _database_spec(config: dict) -> dict[str, str] | None:
    raw = config.get("database")
    if not raw:
        return None
    if isinstance(raw, str):
        raw = {"name": raw}
    if not isinstance(raw, dict) or not raw.get("name"):
        raise ValueError("database config must be a database name or object with name")
    return {
        "name": str(raw["name"]),
        "socket": str(raw.get("socket") or _DEFAULT_DB_SOCKET),
        "user": str(raw.get("user") or _DEFAULT_DB_USER),
        "password": str(raw.get("password") if raw.get("password") is not None else _DEFAULT_DB_PASSWORD),
    }


def backup_database(spec: dict[str, str], path: Path) -> None:
    """Dump one application database to *path* using mysqldump."""
    path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "mysqldump",
        f"--socket={spec['socket']}",
        f"--user={spec['user']}",
        f"--password={spec['password']}",
        "--default-character-set=utf8mb4",
        "--add-drop-table",
        "--single-transaction",
        "--skip-lock-tables",
        "--no-tablespaces",
        spec["name"],
    ]
    with path.open("wb") as out:
        result = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise RuntimeError(
            f"mysqldump failed for {spec['name']}: "
            f"{result.stderr.decode('utf-8', 'replace')[:500]}"
        )


def restore_database(spec: dict[str, str], path: Path) -> None:
    """Restore one application database from a mysqldump file."""
    cmd = [
        "mysql",
        f"--socket={spec['socket']}",
        f"--user={spec['user']}",
        f"--password={spec['password']}",
        "--default-character-set=utf8mb4",
        spec["name"],
    ]
    with path.open("rb") as src:
        result = subprocess.run(cmd, stdin=src, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise RuntimeError(
            f"mysql restore failed for {spec['name']}: "
            f"{result.stderr.decode('utf-8', 'replace')[:500]}"
        )


_IDENTIFIER_COLUMN = re.compile(r"^(?:id|[a-z0-9]+_id)$", re.I)


def _db_connection(spec: dict[str, str]):
    import pymysql

    return pymysql.connect(
        unix_socket=spec["socket"],
        user=spec["user"],
        password=spec["password"],
        database=spec["name"],
        autocommit=True,
        charset="utf8mb4",
    )


def _missing_request_ids(spec: dict[str, str], event: dict, boilerplate) -> list[tuple[str, str, str]]:
    """Request-supplied identifier values bound to rows absent from the DB.

    Returns ``(table, column, value)`` triples for identifier-like columns
    (``id`` / ``*_id``) whose bound value is part of the request and has no
    matching row in the currently restored database state.
    """
    values = {str(v).strip() for _c, _k, v in parameters(event)}
    missing: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    try:
        conn = _db_connection(spec)
    except Exception:
        return missing
    try:
        with conn.cursor() as cur:
            for ev in event.get("sql_events") or ():
                for binding in extract_bindings(event_sql(ev)):
                    table = str(getattr(binding, "table", "") or "")
                    column = str(getattr(binding, "column", "") or "")
                    value = str(getattr(binding, "value", "") or "").strip()
                    if not table or table in boilerplate or not _IDENTIFIER_COLUMN.match(column):
                        continue
                    if value not in values:
                        continue
                    key = (table, column, value)
                    if key in seen:
                        continue
                    seen.add(key)
                    if not re.fullmatch(r"[A-Za-z0-9_]+", table) or not re.fullmatch(
                        r"[A-Za-z0-9_]+", column
                    ):
                        continue
                    try:
                        cur.execute(
                            f"SELECT 1 FROM `{table}` WHERE `{column}` = %s LIMIT 1",
                            (value,),
                        )
                        if cur.fetchone() is None:
                            missing.append(key)
                    except Exception:
                        continue
    finally:
        conn.close()
    return missing


def _restore_crawl_created_state(
    db_spec: dict[str, str],
    backup_path: Path,
    post_crawl_path: Path,
    plan: dict,
    boilerplate,
) -> bool:
    """Replay against the attacker's post-crawl snapshot when a replayed
    request targets a row that the actor created during its own crawl.

    Every plan normally starts from the pre-crawl snapshot.  A captured request
    can reference a row created while the attacker crawled (e.g. a draft
    created by an "add new" form); after the restore that row no longer exists
    and the application silently skips the replayed write.  If an identifier in
    the replayed request binds to a missing row in the pre-crawl state and that
    row exists in the attacker's post-crawl snapshot, this plan alone runs in
    the post-crawl snapshot instead.
    """
    if not post_crawl_path.exists():
        return False
    event = plan.get("attacker_record") or plan.get("legit_record")
    if not event:
        return False
    if plan.get("mutation"):
        event = _mutate_event(event, plan["mutation"])
    missing = _missing_request_ids(db_spec, event, boilerplate)
    if not missing:
        return False
    restore_database(db_spec, post_crawl_path)
    remaining = set(_missing_request_ids(db_spec, event, boilerplate))
    if set(missing) - remaining:
        print(
            f"[live] {plan.get('scenario', 'plan')}: replay in {plan['attacker']} "
            "post-crawl state (crawl-created resource)",
            flush=True,
        )
        return True
    restore_database(db_spec, backup_path)
    return False


def _join_url(base: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def _plain(value: Any) -> Any:
    """Convert frozen/mapping containers back to JSON-serializable values."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(v) for v in value)
    return value


def _read_complete(path: Path, offset: int) -> tuple[list[dict], int]:
    """Read newline-terminated JSONL records from *offset* without consuming a partial line."""
    if not path.exists():
        return [], offset
    size = path.stat().st_size
    if size < offset:
        raise RuntimeError(f"Log was truncated or rotated during capture: {path}")
    if size == offset:
        return [], offset
    with path.open("rb") as fh:
        fh.seek(offset)
        raw = fh.read(size - offset)
    parts = raw.split(b"\n")
    if raw.endswith(b"\n"):
        complete, advance = parts[:-1], len(raw)
    else:
        complete, advance = parts[:-1], len(raw) - len(parts[-1])
    rows = []
    for line in complete:
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line.decode("utf-8", "replace")))
        except json.JSONDecodeError:
            continue
    return rows, offset + advance


class LogCapture:
    """Offset-based reader for the shared HTTP + MySQL proxy JSONL logs."""

    def __init__(
        self,
        http_log: Path,
        mysql_log: Path,
        *,
        idle_s: float = 0.15,
        timeout_s: float = 5.0,
        poll_s: float = 0.005,
    ):
        self.http_log = Path(http_log)
        self.mysql_log = Path(mysql_log)
        self.idle_s = idle_s
        self.timeout_s = timeout_s
        self.poll_s = poll_s

    def mark(self) -> tuple[int, int]:
        return (
            self.http_log.stat().st_size if self.http_log.exists() else 0,
            self.mysql_log.stat().st_size if self.mysql_log.exists() else 0,
        )

    def drain(
        self,
        mark: tuple[int, int],
        *,
        settle_s: float | None = None,
    ) -> tuple[list[dict], list[dict]]:
        h_off, m_off = mark
        http_rows: list[dict] = []
        sql_rows: list[dict] = []
        quiet_s = self.idle_s if settle_s is None else max(0.0, float(settle_s))
        max_after_http_s = max(quiet_s * 3.0, self.idle_s * 2.0, 0.3)
        deadline = time.monotonic() + self.timeout_s
        last_activity = time.monotonic()
        http_seen = None
        while time.monotonic() < deadline:
            new_h, h_off = _read_complete(self.http_log, h_off)
            new_m, m_off = _read_complete(self.mysql_log, m_off)
            now = time.monotonic()
            if new_h:
                http_rows.extend(new_h)
                last_activity = now
                if http_seen is None:
                    http_seen = now
            if new_m:
                sql_rows.extend(new_m)
                last_activity = now
            if http_rows and (
                (now - last_activity) >= quiet_s
                or (http_seen is not None and (now - http_seen) >= max_after_http_s)
            ):
                break
            time.sleep(self.poll_s)
        # One final read in case both logs flushed in the last idle window.
        new_h, h_off = _read_complete(self.http_log, h_off)
        new_m, m_off = _read_complete(self.mysql_log, m_off)
        http_rows.extend(new_h)
        sql_rows.extend(new_m)
        return http_rows, sql_rows


_AUTO_STATIC = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|"
    r"pdf|zip|gz|tar|mp3|mp4|avi|webm|json|xml|txt)(?:$)",
    re.I,
)
_AUTO_SKIP = re.compile(
    r"(?:logout|signout|/login(?:$|[/?])|/install|/setup|uninstall)",
    re.I,
)
_AUTO_DESTRUCTIVE_FORM = re.compile(
    r"\b(?:logout|signout|delete|remove|destroy|drop|truncate|install|setup|"
    r"uninstall|import|upload|publish|ban|unban|resetpassword|reset_password|"
    r"changepassword)\b",
    re.I,
)
_AUTO_FORM_AUTH_SKIP = re.compile(r"(?:logout|signout|install|setup|uninstall)", re.I)
_AUTO_TOKEN_FIELD = re.compile(r"(?:token|csrf|nonce|authenticity)", re.I)
_AUTO_JS_CONTEXT = re.compile(
    r"""(?:url|href|action|src|location(?:\.href)?|open)\s*[:=]\s*([^,;\n]+)""",
    re.I,
)
_AUTO_JS_CALL = re.compile(
    r"""(?:\$\.(?:get|post|ajax|getJSON)|\.load|open)\s*\(\s*([^,)\n]+)""",
    re.I,
)
_AUTO_JS_ASSIGN = re.compile(
    r"""(?:(?:var|let|const)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)"""
)
_AUTO_TEMPLATE_NAMED = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_AUTO_TEMPLATE_BRACED = re.compile(r"\$\{[^}]+\}|\{[A-Za-z_][\w.-]*\}")
_AUTO_QUOTED_TEMPLATE = re.compile(
    r"""['"]((?:https?://|/|\?)[^'"\s<>]{0,500}?(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|\$\{[^}]+\}|\{[A-Za-z_][\w.-]*\})[^'"\s<>]{0,500}?)['"]"""
)
_AUTO_JS_CONCAT_SQ = re.compile(
    r"""'((?:\\.|[^'\\]){0,500})'\s*\+\s*([A-Za-z_$][\w$.]*)\s*\+\s*'"""
)
_AUTO_JS_CONCAT_DQ = re.compile(
    r'''"((?:\\.|[^"\\]){0,500})"\s*\+\s*([A-Za-z_$][\w$.]*)\s*\+\s*"'''
)
_AUTO_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_AUTO_TEMPLATE_URLISH = re.compile(r"""^(?:https?://|/|\?)|[?&][\w\[\].%-]+=""")
_AUTO_SCRIPT_MAX_BYTES = 4_000_000
_AUTO_TEMPLATE_MAX = 12
_AUTO_SCRIPT_TAG = re.compile(
    r"""<script\b([^>]*)>(.*?)</script\s*>""",
    re.I | re.S,
)
_AUTO_SCRIPT_SRC = re.compile(
    r"""\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')""",
    re.I,
)
_DATE_QUERY_KEYS = frozenset({"year", "month", "day", "week"})
_NAV_PRIORITY = re.compile(
    r"(?:admin|cadmin|manage|manager|config|setting|dashboard|menu|system|"
    r"permission|groups?|users?|profile|controller=)",
    re.I,
)
_DELETE_PRIORITY = re.compile(
    r"(?:delete|remove|destroy|truncate|delnews|deluser)", re.I
)
_METHOD_OVERRIDE_FIELDS = ("_method", "_http_method", "http_method")
_DIRECT_OWNER_COLS = frozenset(
    {"user", "username", "owner", "owner_username", "author", "created_by", "user_id", "owner_id", "author_id"}
)


def _method_spoof_delete(form: dict) -> bool:
    """True for a form that expresses DELETE through a method-override field.

    Frameworks such as Laravel/Rails submit destructive actions as POST to the
    resource URL with ``_method=DELETE``; the URL itself carries no delete hint.
    """
    fields = form.get("fields") or {}
    if not isinstance(fields, dict):
        return False
    for key, value in fields.items():
        if str(key).lower() not in _METHOD_OVERRIDE_FIELDS:
            continue
        values = value if isinstance(value, (list, tuple)) else [value]
        if any(str(item).strip().upper() == "DELETE" for item in values):
            return True
    return False


def _method_override_only(record: dict) -> bool:
    """POST whose only non-token form field is a method override (a JS modal shell)."""
    if str(record.get("method") or "").upper() != "POST":
        return False
    form = record.get("form_params")
    if not isinstance(form, dict) or not form:
        return False
    rest = [str(key) for key in form if not _AUTO_TOKEN_FIELD.search(str(key))]
    return bool(rest) and all(key.lower() in _METHOD_OVERRIDE_FIELDS for key in rest)


_ACTION_LIKE = re.compile(
    r"(?:^|[_.\[])(?:action\d*|do|op|cmd|mode|status|_status|type|kind|state|"
    r"flag|role|bulk(?:_edit)?|confirm|reset|delete|move|copy|operation|"
    r"event|scope|visible|access|enable\w*|is_\w+)(?:$|[_.\]])"
)


def _action_signature(record: dict) -> tuple:
    """Form/JSON action-like fields of a request, as a stable signature.

    Only the request body channels are considered: query action parameters are
    already part of the normalized endpoint.  Used to match an attacker's own
    recorded request against a privileged actor's request for the same action.
    """
    values: dict[str, set[str]] = defaultdict(set)
    for channel, key, value in parameters(record):
        if channel not in {"form", "json"}:
            continue
        low = str(key).lower()
        if _ACTION_LIKE.search(low):
            values[low].add(str(value))
    return tuple(sorted((k, tuple(sorted(v))) for k, v in values.items()))


_STATUS_ACTION = re.compile(r"(?:^|_)(?:status|state)$", re.I)
# Workflow states an unprivileged author may set; they are not escalations.
_BENIGN_STATUS_VALUES = frozenset({"-1", "0", "", "draft", "pending"})


def _benign_action_variant(signature: tuple) -> bool:
    """True when every status-like field in an action signature is benign."""
    status_fields = [
        (key, values)
        for key, values in signature
        if _STATUS_ACTION.search(str(key))
    ]
    if not status_fields:
        return False
    for _key, values in status_fields:
        if any(str(value).strip().lower() not in _BENIGN_STATUS_VALUES for value in values):
            return False
    return True


def _action_control_key(signatures: list[tuple]) -> str:
    """Pick the varying action-like field (preferring a status selector)."""
    keys = sorted({key for sig in signatures for key, _value in sig})
    varying = [
        key
        for key in keys
        if len({dict(sig).get(key, ()) for sig in signatures}) > 1
    ]
    status_keys = [key for key in keys if _STATUS_ACTION.search(key)]
    control_key = next((key for key in varying if _STATUS_ACTION.search(key)), None)
    if control_key is None:
        control_key = (
            varying[0]
            if varying
            else (status_keys[0] if status_keys else (keys[0] if keys else ""))
        )
    return control_key


def _benign_control_variant(control_key: str, values) -> bool:
    """True when the action's varying status control is a non-privileged state."""
    return bool(
        control_key
        and _STATUS_ACTION.search(control_key)
        and values
        and all(str(value).strip().lower() in _BENIGN_STATUS_VALUES for value in values)
    )


def _login_identity_values(response) -> set[str]:
    """Identity values (e.g. numeric user id) from a JSON login response."""
    try:
        data = response.json()
    except Exception:
        return set()
    if not isinstance(data, dict):
        return set()
    values: set[str] = set()
    for key, value in data.items():
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            continue
        lowered = str(key).lower()
        if lowered in {"user_id", "userid", "uid", "id"} or "user" in lowered:
            text = str(value).strip().lower()
            if text:
                values.add(text)
    return values


_IDENTITY_FORM_KEY = re.compile(
    r"(?:user|login|email|e-mail|uid|account|member|^log$)", re.I
)
_IDENTITY_ROW_COLUMNS = frozenset(
    {
        "id",
        "uid",
        "user_id",
        "userid",
        "user_name",
        "username",
        "login",
        "login_name",
        "user_login",
        "email",
        "user_email",
        "dept_id",
        "dept_name",
        "account_id",
    }
)
# Columns that name the account itself; generic ids (thread_id, customer_id)
# must not make an unrelated row look like the attacker's own row.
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


def _attacker_identity_values(actor: dict) -> set[str]:
    """Lower-cased identity strings of an actor (name and login identity fields).

    Only login fields that name the account (username/login/email/uid) are
    identities; cookies, remember-me flags and button labels are not.
    """
    values: set[str] = set()
    name = str(actor.get("name") or "").strip().lower()
    if name:
        values.add(name)
    login = actor.get("login") or {}
    for form in (login.get("form"), login.get("json")):
        if not isinstance(form, dict):
            continue
        for key, value in form.items():
            if any(tok in str(key).lower() for tok in ("pass", "pwd")):
                continue
            if not _IDENTITY_FORM_KEY.search(str(key)):
                continue
            if isinstance(value, str):
                text = value.strip().lower()
                if text and not text.startswith(("http://", "https://", "/")):
                    values.add(text)
    return values


def _row_matches_identity(row: dict, identity: set[str]) -> bool:
    if not isinstance(row, dict) or not identity:
        return False
    for column, value in row.items():
        if value is None or str(column).lower() not in _IDENTITY_MATCH_COLUMNS:
            continue
        text = str(value).strip().lower()
        if not text:
            continue
        if text in identity:
            return True
        if "@" in text and text.split("@", 1)[0] in identity:
            return True
    return False


_SERIALIZED_USERNAME = re.compile(
    r'"username";s:\d+:"([^"]+)"', re.I
)
_SERIALIZED_ID = re.compile(r'"id";i:(\d+)', re.I)


def _session_identity_ids(value: str, base: set[str]) -> set[str]:
    """User IDs paired with a matching username in serialized session data."""
    if not isinstance(value, str) or "username" not in value.lower():
        return set()
    usernames = {
        match.group(1).strip().lower()
        for match in _SERIALIZED_USERNAME.finditer(value)
    }
    if not usernames & base:
        return set()
    return {match.group(1) for match in _SERIALIZED_ID.finditer(value)}


def _identity_values_from_sql(events, base: set[str]) -> set[str]:
    """Expand identity values from the attacker's own login/self-profile rows.

    Rows whose account columns match a base identity (actor name, login
    username or email) contribute their numeric id, email, username and
    department identifiers, so self-row detection works for keyed lookups.
    Serialized session rows contribute the user ID paired with the actor's
    username (e.g. ``"id";i:2;...;"username";s:5:"alice"``).
    """
    expanded = {str(v).strip().lower() for v in base if str(v).strip()}
    if not expanded:
        return expanded
    base = set(expanded)
    for event in events or ():
        if not isinstance(event, dict):
            continue
        items = event.get("sql_events") if "sql_events" in event else (event,)
        for item in items or ():
            if not isinstance(item, dict):
                continue
            for row in item.get("result_rows") or ():
                if not isinstance(row, dict):
                    continue
                for value in row.values():
                    if isinstance(value, str):
                        expanded.update(_session_identity_ids(value, base))
                if not _row_matches_identity(row, base):
                    continue
                for column, value in row.items():
                    if value is None:
                        continue
                    if str(column).lower() not in _IDENTITY_ROW_COLUMNS:
                        continue
                    text = str(value).strip().lower()
                    if text:
                        expanded.add(text)
    return expanded


def _actor_identity_values(actor: dict, records=(), login_identity=()) -> set[str]:
    base = _attacker_identity_values(actor) | {
        str(v).strip().lower() for v in (login_identity or ()) if str(v).strip()
    }
    return _identity_values_from_sql(records, base)


def _resource_identifiers(record: dict, special_para) -> set[tuple[str, str]]:
    """Numeric resource identifiers carried by a request URL.

    Routing query parameters (``action``, ``controller``, ...) are part of the
    endpoint key and are ignored; ordinary numeric query values and numeric
    path segments identify the concrete resource (e.g. ``project_id=1``).
    """
    parsed = urlsplit(record.get("url") or record.get("rel_path") or "")
    ids: set[tuple[str, str]] = set()
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        low = key.lower()
        if low in special_para:
            continue
        if value.isdigit():
            ids.add((low, value))
    for index, segment in enumerate(parsed.path.split("/")):
        if segment.isdigit():
            ids.add((f"path{index}", segment))
    return ids


def _record_owner_values(record: dict) -> set[str]:
    """Values of owner-like columns in a record's matched SQL result rows."""
    values: set[str] = set()
    for event in record.get("sql_events") or ():
        for row in event.get("result_rows") or ():
            if not isinstance(row, dict):
                continue
            for column, value in row.items():
                if value is None:
                    continue
                if "owner" in str(column).lower():
                    text = str(value).strip().lower()
                    if text:
                        values.add(text)
    return values


def _bootstrap_only_sql(record: dict, bootstrap_sql: set[str], boilerplate) -> bool:
    """True when a record's SQL is only repeated homepage-bootstrap reads."""
    ops = [
        (
            classify_operation(event_sql(ev) or "", boilerplate),
            re.sub(r"\s+", " ", (event_sql(ev) or "").strip()).lower(),
        )
        for ev in (record.get("sql_events") or ())
    ]
    reads = [sq for op, sq in ops if op == "READ"]
    return (
        not any(op == "WRITE" for op, _ in ops)
        and bool(reads)
        and all(sq in bootstrap_sql for sq in reads)
    )


def _direct_owner_row_values(attack_record: dict | None, identity_lc: set[str]) -> set[str]:
    """Values from result rows whose owner-like column names the attacker."""
    values: set[str] = set()
    if not identity_lc:
        return values
    for ev in (attack_record or {}).get("sql_events") or ():
        for rrow in ev.get("result_rows") or ():
            if not isinstance(rrow, dict):
                continue
            if any(
                str(k).lower() in _DIRECT_OWNER_COLS
                and str(v or "").strip().lower() in identity_lc
                for k, v in rrow.items()
            ):
                for value in rrow.values():
                    if value is None:
                        continue
                    text = str(value).strip()
                    if text:
                        values.add(text)
    return values


def _attacker_owned_link_values(trace: list[dict], special_para, boilerplate, identity) -> set[tuple]:
    """(key, table, column, value) links whose row is owned by the attacker.

    A record whose SQL result rows name the attacker in an owner-like column
    describes the attacker's own data; replaying the same resource value is
    not an escalation target.
    """
    if not identity:
        return set()
    owned: set[tuple] = set()
    for record in trace:
        if not (_record_owner_values(record) & identity):
            continue
        try:
            _, channels, bindings = _record_context(record, special_para, boilerplate)
        except Exception:
            continue
        for (key, value), sources in channels.items():
            for table, column in bindings.get(value, ()):
                if table in boilerplate:
                    continue
                owned.add((key, table, column, str(value)))
    return owned


_ROW_IDENTITY_COLUMN = re.compile(
    r"(?:owner|user|username|author|creator|account|member|uid|dept)", re.I
)


def _row_owned_by_identity(row: dict, identity: set[str]) -> bool:
    if not isinstance(row, dict) or not identity:
        return False
    for column, value in row.items():
        if value is None:
            continue
        low = str(column).lower()
        if re.search(r"(?:count|total|num|number)$", low):
            continue
        if low not in _IDENTITY_MATCH_COLUMNS and not _ROW_IDENTITY_COLUMN.search(low):
            continue
        text = str(value).strip().lower()
        if not text:
            continue
        if text in identity:
            return True
        if "@" in text and text.split("@", 1)[0] in identity:
            return True
    return False


_TABLE_PREFIX = re.compile(r"^(?:wp|phpns|phpc|phpoll|sys|php|app)_", re.I)


def _singular_kind(name: str) -> str:
    text = _TABLE_PREFIX.sub("", str(name or "").strip().lower())
    if not text:
        return ""
    if text.endswith("ies") and len(text) > 3:
        return text[:-3] + "y"
    if text.endswith(("ses", "xes", "zes", "ches", "shes")) and len(text) > 3:
        return text[:-2]
    if text.endswith("s") and not text.endswith("ss") and len(text) > 1:
        return text[:-1]
    return text


def _resource_kind_from_column(column: str, table: str = "") -> str:
    col = str(column or "").strip().lower()
    if not col:
        return ""
    if col in {"id", "uid"}:
        return _singular_kind(table) if table else ""
    if col.endswith("_id"):
        return _singular_kind(col[:-3])
    if col in {"post_author", "author", "creator", "owner"}:
        return _singular_kind(table) if table else ""
    return _singular_kind(col)


def _resource_refs(record: dict, special_para) -> set[tuple[str, str]]:
    """Kind-qualified numeric resource references in a request URL.

    Query keys map to their resource kind (``project_id`` -> ``project``);
    path identifiers take the kind of the preceding path segment
    (``/locations/1/printassigned`` -> ``location``).  Generic ``id`` query
    keys fall back to the endpoint stem (``article.php`` -> ``article``).
    """
    parsed = urlsplit(record.get("url") or record.get("rel_path") or "")
    path_segments = parsed.path.split("/")
    stem = ""
    for segment in reversed(path_segments):
        if segment and not segment.isdigit():
            stem = _singular_kind(re.sub(r"\.[A-Za-z0-9]+$", "", segment))
            if stem and stem not in {"index", "home"}:
                break
    refs: set[tuple[str, str]] = set()
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        low = key.lower()
        if low in special_para or not value.isdigit():
            continue
        if low == "id":
            kind = stem
        elif low.endswith("_id"):
            kind = _singular_kind(low[:-3])
        else:
            kind = _singular_kind(low)
        if kind:
            refs.add((kind, value))
    previous = ""
    for segment in path_segments:
        if segment.isdigit():
            if previous and not previous.isdigit():
                kind = _singular_kind(previous)
                if kind:
                    refs.add((kind, segment))
        elif segment:
            previous = segment
    return refs


def _is_membership_table(table: str) -> bool:
    low = str(table or "").lower()
    if low in {"user", "users", "account", "accounts"}:
        return False
    return "_has_" in low or bool(
        re.search(r"_(?:user|users|group|groups|role|roles|member|members)$", low)
    )


def _is_identity_binding_column(column: str) -> bool:
    low = str(column or "").lower()
    return any(
        token in low
        for token in ("user", "owner", "author", "uid", "account", "member", "login", "dept")
    )


def _scoped_has(scoped: dict[str, set[str]], kind: str, value: str) -> bool:
    if not kind:
        return False
    return str(value).strip().lower() in scoped.get(kind, ())


def _top_level_table(sql: str) -> str:
    """Table after the outermost FROM (ignores subqueries in the select list)."""
    text = str(sql or "")
    depth, quote, i = 0, None, 0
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
            match = re.match(r"FROM\b", text[i:], re.I)
            if match:
                rest = text[i + 4 :].lstrip()
                table = re.match(r"`?([A-Za-z_][\w$]*)`?(?:\.[`\w]+)?", rest)
                if table:
                    return table.group(1).lower()
        i += 1
    return ""


def _attacker_scoped_resources(records, identity: set[str]) -> dict[str, set[str]]:
    """Kind -> resource IDs owned by or linked to the attacker's identity.

    Ownership is table/semantic: a row's own primary key is scoped under its
    table kind, membership rows scope their container foreign key (e.g.
    ``project_has_users.project_id``), and rows in containers already scoped
    to the attacker propagate to their own IDs (e.g. tasks in owned projects).
    Reference columns of unrelated tables (a user's ``location_id``) are not
    treated as owned resources.
    """
    if not identity:
        return {}
    scoped: dict[str, set[str]] = defaultdict(set)
    events = []
    for record in records or ():
        events.extend(record.get("sql_events") or ())
    for _ in range(3):
        changed = False
        for event in events:
            rows = event.get("result_rows") or ()
            if not rows:
                continue
            sql = event_sql(event)
            if classify_operation(sql, BOILERPLATE_TABLES) != "READ":
                continue
            bindings = extract_bindings(sql, event.get("bound_params") or ())
            primary = _top_level_table(sql)
            if not primary:
                tables = event.get("tables") or extract_tables(sql) or ()
                primary = str(tables[0]).lower() if tables else ""
            where_self = any(
                str(b.clause).upper() == "WHERE"
                and _is_identity_binding_column(b.column)
                and str(b.value).strip().lower() in identity
                for b in bindings
            )
            for row in rows:
                if not isinstance(row, dict):
                    continue
                row_owned = where_self or _row_owned_by_identity(row, identity)
                if not row_owned:
                    for column, value in row.items():
                        if value is None:
                            continue
                        kind = _resource_kind_from_column(column, primary)
                        if kind and _scoped_has(scoped, kind, value):
                            row_owned = True
                            break
                if not row_owned:
                    continue
                for column, value in row.items():
                    if value is None:
                        continue
                    col = str(column).lower()
                    text = str(value).strip().lower()
                    if not text:
                        continue
                    if col in {"id", "uid"}:
                        kind = _singular_kind(primary)
                        if kind and text not in scoped[kind]:
                            scoped[kind].add(text)
                            changed = True
                    elif col.endswith("_id") and _is_membership_table(primary):
                        kind = _singular_kind(col[:-3])
                        if kind and text not in scoped[kind]:
                            scoped[kind].add(text)
                            changed = True
        if not changed:
            break
    return {kind: values for kind, values in scoped.items() if values}


def _attacker_scoped_ids(records, identity: set[str]) -> set[str]:
    """Flat union of attacker-scoped resource IDs (compatibility helper)."""
    resources = _attacker_scoped_resources(records, identity)
    return set().union(*resources.values()) if resources else set()


def _home_urls(actor: dict, base_url: str) -> list[str]:
    home = actor.get("home", actor.get("homepage", actor.get("home_url")))
    if isinstance(home, str):
        home = [home]
    urls = []
    for raw in home or []:
        raw = str(raw)
        if raw.startswith(("http://", "https://")):
            urls.append(raw)
        elif base_url:
            urls.append(_join_url(base_url, raw))
    return urls


def _public_path_key(url: str) -> str:
    """Path with directory-index aliases folded (``/x/index.php`` -> ``/x/``)."""
    path = urlsplit(str(url or "")).path or "/"
    return re.sub(r"/index\.(?:php|jsp|html?)$", "/", path, flags=re.I)


def _home_endpoint_key(url: str) -> tuple[str, str]:
    """(method-agnostic) URL key for comparing a request with a shared home."""
    parts = urlsplit(str(url or ""))
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return _public_path_key(url), query


def _auto_scope_prefix(homes: list[str], base_url: str) -> str:
    """Infer the application mount prefix from the configured homepage URL(s).

    Homepages often live in a sub-directory (e.g. ``/JsForum/forum/index.jsp``)
    while sibling resources live under the same application mount
    (``/JsForum/servlet/...``).  Use the first path segment as the mount scope,
    unless the homepage is rooted at ``/``.
    """
    base_path = urlsplit(base_url).path.rstrip("/")
    prefixes = []
    for home in homes:
        path = urlsplit(home).path or "/"
        segments = [seg for seg in path.split("/") if seg]
        if not segments or (len(segments) == 1 and not path.endswith("/")):
            # "/" or a single root-level page (e.g. "/index"): not a mount.
            prefixes.append("/")
        else:
            prefixes.append("/" + segments[0] + "/")
    if not prefixes:
        return (base_path or "") + "/" or "/"
    # If all homes are under a common mount use it; otherwise use "/".
    prefix = posixpath.commonpath(prefixes)
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    if not prefix.endswith("/"):
        prefix += "/"
    if prefix == "/" or base_path and not prefix.startswith(base_path.rstrip("/") + "/"):
        return base_path.rstrip("/") + "/" if base_path else "/"
    return prefix


def _auto_allowed_url(url: str, base_url: str, prefix: str) -> bool:
    parts = urlsplit(url)
    base_parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or parts.netloc != base_parts.netloc:
        return False
    path = parts.path or "/"
    if not path.startswith(prefix):
        return False
    if _AUTO_STATIC.search(path) or _AUTO_SKIP.search(path) or _AUTO_SKIP.search(path + "?" + parts.query):
        return False
    if any(ch in (parts.path + parts.query) for ch in ("$", "{", "}")):
        return False
    return True


_CRAWL_ROUTE_PARA = SPECIAL_PARA | frozenset(
    {"page", "view", "op", "cmd", "tab", "section", "module", "step"}
)
_JS_NAV_URL = re.compile(
    r"""(?:location(?:\.href)?\s*=\s*|window\.open\(\s*|location\.(?:assign|replace)\(\s*)['"]([^'"]+)['"]""",
    re.I,
)


def _auto_links(html: str, page_url: str, base_url: str, prefix: str) -> list[str]:
    links: list[str] = []
    seen: set[str] = set()
    soup = BeautifulSoup(html or "", "html.parser")
    raw_candidates: list[str] = []
    for tag, attr in (("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src")):
        for node in soup.find_all(tag):
            value = node.get(attr)
            if value:
                raw_candidates.append(value)
    for meta in soup.find_all("meta"):
        if (meta.get("http-equiv") or "").lower() == "refresh":
            content = meta.get("content") or ""
            match = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", content, re.I)
            if match:
                raw_candidates.append(match.group(1))
    for attr in ("data-url", "data-href", "data-action", "data-src", "formaction"):
        for node in soup.find_all(attrs={attr: True}):
            value = node.get(attr)
            if value:
                raw_candidates.append(str(value))
    for node in soup.find_all(attrs={"onclick": True}):
        onclick = str(node.get("onclick") or "")
        for match in _JS_NAV_URL.finditer(onclick):
            raw_candidates.append(match.group(1))
    for node in soup.find_all(["a"]):
        href = node.get("href") or ""
        if href.lower().startswith("javascript:"):
            js_expr = href.split(":", 1)[1]
            extracted = [m.group(1) for m in _JS_NAV_URL.finditer(js_expr)]
            if extracted:
                raw_candidates.extend(extracted)
            else:
                raw_candidates.append(js_expr)
    for raw in raw_candidates:
        raw = html_lib.unescape(str(raw)).strip()
        if not raw or raw.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
            continue
        url = urljoin(page_url, raw)
        parts = urlsplit(url)
        if not _auto_allowed_url(url, base_url, prefix):
            continue
        cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        key = canonical_url(cleaned)
        if key in seen:
            continue
        seen.add(key)
        links.append(cleaned)
    return links


def _js_trim_expression(expr: str) -> str:
    out: list[str] = []
    quote = None
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(expr):
                out.append(expr[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"', "`"):
                quote = ch
                out.append(ch)
            elif ch in ",;})":
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out).strip()


def _js_split_plus(expr: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote = None
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(expr):
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"', "`"):
                quote = ch
                buf.append(ch)
            elif ch == "+":
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def _js_eval_concat(expr: str, env: dict[str, str]) -> str | None:
    expr = html_lib.unescape(expr).replace("\\/", "/").strip()
    expr = re.sub(r"/\*.*?\*/", "", expr, flags=re.S).strip()
    if not expr or "(" in expr and not expr.startswith(("'", '"', "`")):
        # Keep simple URL expressions only; avoid running arbitrary JS.
        if "(" in expr:
            return None
    parts = _js_split_plus(expr)
    result = ""
    for idx, part in enumerate(parts):
        part = part.strip()
        if not part:
            return None
        m = re.fullmatch(r"""(['"])((?:\\.|(?!\1).)*)\1""", part)
        if m:
            result += m.group(2).replace("\\/", "/").replace("\\'", "'").replace('\\"', '"')
            continue
        if part.startswith("`") and part.endswith("`"):
            inner = part[1:-1]
            inner = re.sub(r"\$\{[^}]*\}", "{id}", inner)
            result += inner
            continue
        if part in env:
            result += env[part]
            continue
        if part.isdigit():
            result += part
            continue
        if re.fullmatch(r"[A-Za-z_$][\w$.]*", part):
            if part == "ctx":
                result += "/"
                continue
            # Unknown variable: only a trailing path variable can be sampled as "1".
            if idx == len(parts) - 1 and result.endswith("/"):
                result += "1"
                continue
            if result.endswith("/"):
                return result
            return None
        if idx == len(parts) - 1 and result.endswith("/"):
            result += "1"
            continue
        return None
    result = result.strip().strip(";")
    return result or None


def _auto_js_env(script_text: str, seed: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(seed or {})
    text = html_lib.unescape(script_text or "").replace("\\/", "/")[:250000]
    for _ in range(4):
        changed = False
        for match in _AUTO_JS_ASSIGN.finditer(text):
            name = match.group(1)
            rhs = match.group(2).strip()
            if len(rhs) > 400:
                continue
            value = _js_eval_concat(rhs, env)
            if value and len(value) < 300 and env.get(name) != value:
                env[name] = value
                changed = True
        if not changed:
            break
    return env


def _auto_js_links(
    script_text: str,
    page_url: str,
    base_url: str,
    prefix: str,
    seed_env: dict[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    text = html_lib.unescape(script_text or "").replace("\\/", "/")[:250000]
    env = _auto_js_env(text, seed_env)
    candidates: list[str] = []
    for pattern in (_AUTO_JS_CONTEXT, _AUTO_JS_CALL):
        for match in pattern.finditer(text):
            value = _js_eval_concat(_js_trim_expression(match.group(1)), env)
            if value:
                candidates.append(value)
    for name, value in env.items():
        if (
            value.startswith("/")
            and len(value) < 300
            and value.count("/") >= 2
            and not any(ch in value for ch in " \"'$")
        ):
            candidates.append(value)
    links: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        value = html_lib.unescape(raw).strip().strip("'\"")
        if not value:
            continue
        value = re.sub(r"\{[^}]+\}", "1", value)
        if value.endswith("/") and len(value) > 1:
            value += "1"
        if value.startswith(("http://", "https://")):
            url = value
        elif value.startswith("/"):
            url = urljoin(base_url.rstrip("/") + "/", value.lstrip("/"))
        elif value.startswith("?") or "/" in value or any(tok in value for tok in (".php", ".jsp", ".do", ".action", ".asp")):
            url = urljoin(page_url, value)
        else:
            continue
        if url.endswith(("/", "#")):
            continue
        if not _auto_allowed_url(url, base_url, prefix):
            continue
        if _AUTO_DESTRUCTIVE_FORM.search(urlsplit(url).path + "?" + urlsplit(url).query):
            continue
        cleaned = urlunsplit((*urlsplit(url)[:4], ""))
        key = canonical_url(cleaned)
        if key in seen:
            continue
        seen.add(key)
        links.append(cleaned)
    return links, env


@lru_cache(maxsize=16)
def _script_template_specs(text: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Extract URL templates with placeholder identifiers from one script body.

    Handles three common shapes:
    - quoted URL strings with named/braced placeholders (``dst_project_id=PROJECT_ID``);
    - string concatenations inside an HTML string literal
      (``'<form action="http://host/account/request-asset/'+ value.id +'" ...>'``);
    - plain JS concatenations with unresolved identifiers
      (``baseUrl + 'api/v1/' + endpoint + '/selectlist'``).
    Each placeholder is emitted as ``{__<ident>__}`` so the caller can resolve
    it against page-local values (``data-*`` attributes, meta tags, crawl ids).
    """
    text = html_lib.unescape(text or "").replace("\\/", "/")
    if len(text) > _AUTO_SCRIPT_MAX_BYTES:
        text = text[:_AUTO_SCRIPT_MAX_BYTES]
    specs: list[tuple[str, tuple[str, ...]]] = []

    def add(template: str, idents: tuple[str, ...] = ()) -> None:
        template = template.strip()
        if not template or len(template) > 2000:
            return
        if not (
            _AUTO_TEMPLATE_URLISH.search(template)
            or "/" in template
            or "?" in template
        ):
            return
        if not (
            idents
            or _AUTO_TEMPLATE_NAMED.search(template)
            or _AUTO_TEMPLATE_BRACED.search(template)
        ):
            return
        specs.append((template, idents))

    for match in _AUTO_QUOTED_TEMPLATE.finditer(text):
        add(match.group(1).replace('\\"', '"').replace("\\'", "'"))

    for pattern in (_AUTO_JS_CONCAT_SQ, _AUTO_JS_CONCAT_DQ):
        for match in pattern.finditer(text):
            head, ident = match.group(1), match.group(2)
            url_match = re.search(
                r"""(?:https?://[^\s"'<>]+|(?<=["'(=\s])/[^\s"'<>]+)$""", head
            )
            if not url_match:
                continue
            add(
                url_match.group(0) + "{__" + ident.replace(".", "_") + "__}",
                (ident,),
            )

    env = _auto_js_env(text[:400000])
    for match in _AUTO_JS_CONTEXT.finditer(text):
        expr = _js_trim_expression(match.group(1))
        if "+" not in expr or "(" in expr or "?" in expr:
            continue
        rebuilt: list[str] = []
        idents: list[str] = []
        ok = True
        for part in _js_split_plus(expr):
            part = part.strip()
            m = _AUTO_STRING_LITERAL.fullmatch(part)
            if m:
                inner = part[1:-1]
                rebuilt.append(
                    inner.replace("\\/", "/").replace("\\'", "'").replace('\\"', '"')
                )
            elif part in env:
                rebuilt.append(env[part])
            elif part.isdigit():
                rebuilt.append(part)
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                rebuilt.append("{__" + part + "__}")
                idents.append(part)
            else:
                ok = False
                break
        if not ok or not idents:
            continue
        add("".join(rebuilt), tuple(idents))

    out: list[tuple[str, tuple[str, ...]]] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for spec in specs:
        if spec in seen:
            continue
        seen.add(spec)
        out.append(spec)
    return tuple(out[:200])


def _auto_template_links(
    html: str,
    script_texts: list[str],
    page_url: str,
    base_url: str,
    prefix: str,
    known_ids: set[str] | None = None,
) -> list[str]:
    """Expand URL templates whose placeholder values come from the page.

    Widget configs often embed a URL template plus the identifier values that
    fill it (e.g. an autocomplete ``data-params`` JSON with ``items`` and
    ``replace``), and scripts build URLs from ``data-<name>`` attributes or
    meta-tag config.  Placeholders are expanded with those candidates or with
    numeric identifiers already observed during the crawl.
    """
    soup = BeautifulSoup(html or "", "html.parser")
    known = sorted(
        (
            str(v)
            for v in (known_ids or ())
            if str(v).isdigit() and int(str(v)) > 0
        ),
        key=lambda v: (len(v), v),
    )[:6]

    data_values: dict[str, list[str]] = defaultdict(list)
    meta_values: dict[str, str] = {}
    for node in soup.find_all(True):
        for attr, value in node.attrs.items():
            if not isinstance(value, str):
                continue
            if attr.startswith("data-") and value.strip():
                data_values[attr[5:].lower()].append(value.strip()[:80])
    for meta in soup.find_all("meta"):
        name = str(meta.get("name") or meta.get("property") or "").strip()
        content = str(meta.get("content") or "").strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", name) and content:
            meta_values[name] = content

    links: list[str] = []
    seen: set[str] = set()

    def emit(value: str) -> bool:
        value = html_lib.unescape(value).strip().strip("'\"")
        if value.startswith(("http://", "https://")):
            url = value
        elif value.startswith("/"):
            url = urljoin(base_url.rstrip("/") + "/", value.lstrip("/"))
        elif value.startswith("?") or "/" in value:
            url = urljoin(page_url, value)
        else:
            return False
        if url.endswith(("/", "#")):
            return False
        if not _auto_allowed_url(url, base_url, prefix):
            return False
        if _AUTO_DESTRUCTIVE_FORM.search(urlsplit(url).path + "?" + urlsplit(url).query):
            return False
        cleaned = urlunsplit((*urlsplit(url)[:4], ""))
        key = canonical_url(cleaned)
        if key in seen:
            return False
        seen.add(key)
        links.append(cleaned)
        return len(links) >= _AUTO_TEMPLATE_MAX

    def variants_for(template: str, spans: list[tuple[int, int, list[str]]]) -> list[str]:
        if not spans:
            return []
        variants = [template]
        for start, end, cands in reversed(spans):
            if not cands:
                return []
            next_variants: list[str] = []
            for base in variants:
                for cand in cands[:8]:
                    next_variants.append(base[:start] + cand + base[end:])
                    if len(next_variants) >= 8:
                        break
                if len(next_variants) >= 8:
                    break
            variants = next_variants
        return variants

    def expand(template: str, spans: list[tuple[int, int, list[str]]]) -> bool:
        for value in variants_for(template, spans):
            if emit(value):
                return True
        return False

    # 1. JSON blobs in HTML attributes (widget configs such as data-params).
    def numeric_keys(value) -> list[str]:
        if isinstance(value, dict):
            return [str(k) for k in value if str(k).isdigit()]
        if isinstance(value, list):
            return [str(x) for x in value if isinstance(x, (str, int)) and str(x).isdigit()]
        return []

    def walk_json(node, inherited: list[str]) -> None:
        if isinstance(node, dict):
            local = list(inherited)
            for key in ("items", "options", "values"):
                local.extend(numeric_keys(node.get(key)))
            for key, value in node.items():
                if isinstance(value, str):
                    if key in {"regex", "placeholder", "name", "defaultValue"}:
                        continue
                    template = html_lib.unescape(value).replace("\\/", "/").strip()
                    if not template or len(template) > 2000:
                        continue
                    if not _AUTO_TEMPLATE_URLISH.search(template):
                        continue
                    spans = [
                        (m.start(), m.end(), local or known or ["1"])
                        for m in _AUTO_TEMPLATE_NAMED.finditer(template)
                    ]
                    spans += [
                        (m.start(), m.end(), local or known or ["1"])
                        for m in _AUTO_TEMPLATE_BRACED.finditer(template)
                    ]
                    spans = sorted(spans, key=lambda s: (s[0], s[1]))
                    if spans and expand(template, spans):
                        return
                elif isinstance(value, (dict, list)):
                    walk_json(value, local)
        elif isinstance(node, list):
            for item in node:
                walk_json(item, inherited)

    for node in soup.find_all(True):
        for attr, value in node.attrs.items():
            if not isinstance(value, str) or len(value) < 8:
                continue
            text = html_lib.unescape(value).strip()
            if text[:1] not in "{[":
                continue
            try:
                parsed = json.loads(text)
            except Exception:
                continue
            walk_json(parsed, [])
            if len(links) >= _AUTO_TEMPLATE_MAX:
                return links

    # 2. Templates extracted from script bodies, resolved per page.
    template_variants: list[list[str]] = []
    for script_text in script_texts:
        for template, idents in _script_template_specs(script_text):
            per_ident: dict[str, list[str]] = {}
            ok = True
            for ident in idents:
                low = ident.split(".")[-1].lower()
                vals = list(data_values.get(low, []))
                if not vals and ident in meta_values:
                    vals = [meta_values[ident]]
                if not vals and low in meta_values:
                    vals = [meta_values[low]]
                if not vals and low.endswith("id"):
                    vals = list(known)
                if not vals:
                    ok = False
                    break
                per_ident[ident.replace(".", "_")] = list(dict.fromkeys(vals))[:8]
            if not ok:
                continue
            spans = []
            for m in _AUTO_TEMPLATE_BRACED.finditer(template):
                name = m.group(0)[1:-1]
                if name.startswith("__") and name.endswith("__"):
                    name = name[2:-2]
                if name in per_ident:
                    spans.append((m.start(), m.end(), per_ident[name]))
            spans = sorted(spans, key=lambda s: (s[0], s[1]))
            if spans:
                template_variants.append(variants_for(template, spans))
    # Interleave expansions across templates so one template (and its list of
    # identifier values) cannot consume the whole per-page link budget.
    round_idx = 0
    while len(links) < _AUTO_TEMPLATE_MAX:
        progressed = False
        for variants in template_variants:
            if round_idx < len(variants):
                progressed = True
                if emit(variants[round_idx]):
                    return links
        if not progressed:
            break
        round_idx += 1
    return links


@lru_cache(maxsize=16)
def _script_form_specs(
    text: str,
) -> tuple[tuple[str, tuple[str, ...], tuple[tuple[str, str], ...], str], ...]:
    """Extract <form> fragments assembled by JS string concatenation.

    Example: ``'<form action="http://host/account/request-asset/'+ value.id
    +'" method="POST"><input type="hidden" name="_token" value="..."></form>'``
    returns (url_template, idents, fields, method) tuples using the same
    ``{__<ident>__}`` placeholder convention as _script_template_specs.
    """
    text = html_lib.unescape(text or "").replace("\\/", "/")
    out: list[tuple[str, tuple[str, ...], tuple[tuple[str, str], ...], str]] = []
    seen: set[tuple] = set()
    for pattern, quote in ((_AUTO_JS_CONCAT_SQ, "'"), (_AUTO_JS_CONCAT_DQ, '"')):
        for match in pattern.finditer(text):
            head = match.group(1).replace("\\/", "/")
            ident = match.group(2)
            chars: list[str] = []
            i = match.end()
            while i < len(text):
                ch = text[i]
                if ch == "\\" and i + 1 < len(text):
                    chars.append(text[i : i + 2])
                    i += 2
                    continue
                if ch == quote:
                    break
                chars.append(ch)
                i += 1
            tail = "".join(chars)
            placeholder = "{__" + ident.replace(".", "_") + "__}"
            fragment = head + placeholder + tail
            if "<form" not in fragment.lower():
                continue
            soup = BeautifulSoup(fragment, "html.parser")
            form = soup.find("form")
            if form is None:
                continue
            method = str(form.get("method") or "GET").upper()
            if method != "POST":
                continue
            action = str(form.get("action") or "")
            if not action or "__" not in action:
                continue
            fields: dict[str, str] = {}
            for control in form.find_all(["input", "textarea"]):
                name = control.get("name")
                kind = (control.get("type") or "text").lower()
                if not name or kind in {"submit", "button", "image", "reset", "file"}:
                    continue
                fields[name] = control.get("value") or ""
            key = (action, (ident,), tuple(fields.items()), method)
            if key in seen:
                continue
            seen.add(key)
            out.append(key)
    return tuple(out[:40])


def _auto_template_forms(
    html: str,
    script_texts: list[str],
    page_url: str,
    base_url: str,
    prefix: str,
    known_ids: set[str] | None = None,
) -> list[dict]:
    """Expand POST form templates assembled in JS into crawl form specs."""
    if not script_texts:
        return []
    soup = BeautifulSoup(html or "", "html.parser")
    known = sorted(
        (
            str(v)
            for v in (known_ids or ())
            if str(v).isdigit() and int(str(v)) > 0
        ),
        key=lambda v: (len(v), v),
    )[:6]
    data_values: dict[str, list[str]] = defaultdict(list)
    meta_values: dict[str, str] = {}
    for node in soup.find_all(True):
        for attr, value in node.attrs.items():
            if isinstance(value, str) and attr.startswith("data-") and value.strip():
                data_values[attr[5:].lower()].append(value.strip()[:80])
    for meta in soup.find_all("meta"):
        name = str(meta.get("name") or meta.get("property") or "").strip()
        content = str(meta.get("content") or "").strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", name) and content:
            meta_values[name] = content

    specs: list[dict] = []
    seen: set[str] = set()
    for script_text in script_texts:
        for template, idents, fields, method in _script_form_specs(script_text):
            per_ident: dict[str, list[str]] = {}
            ok = True
            for ident in idents:
                low = ident.split(".")[-1].lower()
                vals = list(data_values.get(low, []))
                if not vals and ident in meta_values:
                    vals = [meta_values[ident]]
                if not vals and low in meta_values:
                    vals = [meta_values[low]]
                if not vals and low.endswith("id"):
                    vals = list(known)
                if not vals:
                    ok = False
                    break
                per_ident[ident.replace(".", "_")] = list(dict.fromkeys(vals))[:8]
            if not ok:
                continue
            spans = []
            for m in _AUTO_TEMPLATE_BRACED.finditer(template):
                name = m.group(0)[1:-1]
                if name.startswith("__") and name.endswith("__"):
                    name = name[2:-2]
                if name in per_ident:
                    spans.append((m.start(), m.end(), per_ident[name]))
            if not spans:
                continue
            variants = [template]
            for start, end, cands in reversed(sorted(spans, key=lambda s: (s[0], s[1]))):
                next_variants: list[str] = []
                for base in variants:
                    for cand in cands:
                        next_variants.append(base[:start] + cand + base[end:])
                        if len(next_variants) >= 8:
                            break
                    if len(next_variants) >= 8:
                        break
                variants = next_variants
            for value in variants:
                url = html_lib.unescape(value).strip().strip("'\"")
                if url.startswith(("http://", "https://")):
                    pass
                elif url.startswith("/"):
                    url = urljoin(base_url.rstrip("/") + "/", url.lstrip("/"))
                else:
                    url = urljoin(page_url, url)
                if not _auto_allowed_url(url, base_url, prefix):
                    continue
                if _AUTO_DESTRUCTIVE_FORM.search(urlsplit(url).path + "?" + urlsplit(url).query):
                    continue
                cleaned = urlunsplit((*urlsplit(url)[:4], ""))
                if cleaned in seen:
                    continue
                seen.add(cleaned)
                specs.append(
                    {
                        "method": method,
                        "url": cleaned,
                        "fields": dict(fields),
                        "variant": (),
                        "default": False,
                        "action_variant": True,
                    }
                )
                if len(specs) >= _AUTO_TEMPLATE_MAX:
                    return specs
    return specs


def _auto_scripts(html: str, page_url: str, base_url: str) -> tuple[list[str], list[str]]:
    """Return (inline_script_texts, external_script_urls), bounded and same-origin."""
    inline: list[str] = []
    external: list[str] = []
    base_parts = urlsplit(base_url)
    soup = BeautifulSoup(html or "", "html.parser")
    for script in soup.find_all("script"):
        stype = (script.get("type") or "text/javascript").lower()
        if stype and "javascript" not in stype and stype not in {"module", "application/ecmascript"}:
            continue
        src = script.get("src")
        if src:
            url = urljoin(page_url, html_lib.unescape(str(src)).strip())
            parts = urlsplit(url)
            if parts.scheme in ("http", "https") and parts.netloc == base_parts.netloc:
                external.append(url)
        else:
            body = script.string if script.string is not None else script.get_text()
            if body and body.strip():
                inline.append(body[:200000])
    # Inline event handlers and javascript: URLs often contain the only reference
    # to a modal/action URL (e.g. window.location = '?do=comments&id=...').
    for node in soup.find_all(True):
        for attr, value in node.attrs.items():
            if not isinstance(value, str):
                continue
            low = attr.lower()
            if low.startswith("on") and value.strip():
                inline.append(value[:5000])
            elif low in {"href", "src"} and value.lower().startswith("javascript:"):
                inline.append(value.split(":", 1)[1][:5000])
    return inline[:60], external


def _auto_field_value(name: str, kind: str, actor: str, counter: int) -> str:
    low = name.lower()
    if kind == "password" or any(tok in low for tok in ("password", "passwd", "pwd")):
        safe_actor = re.sub(r"[^A-Za-z0-9]", "", actor) or "user"
        return f"Dsha{safe_actor}Pass123!"
    if kind == "email" or "email" in low or "mail" in low:
        return f"dsha_crawl_{actor}_{counter}@example.test"
    if "date" in low or "day" in low:
        return "2026-12-18"
    if "time" in low and "timeout" not in low:
        return "10:00"
    if kind == "number" or any(tok in low for tok in ("price", "voti", "limit", "count", "quota", "num")):
        return "1"
    if kind == "url" or "url" in low or "link" in low:
        return "http://example.test/dsha"
    if any(tok in low for tok in ("email",)):
        return f"dsha_crawl_{actor}_{counter}@example.test"
    base = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_") or "field"
    unique = str(time.time_ns() % 100000000)
    return f"dsha_{base}_{actor}_{counter}_{unique}"[:120]


def _option_value(option) -> str:
    value = option.get("value")
    if value is not None:
        return str(value)
    # Malformed HTML may nest unclosed <option> tags; use only direct text.
    direct = "".join(str(x) for x in option.find_all(string=True, recursive=False)).strip()
    return direct or option.get_text(strip=True)


_DEFAULT_UPLOAD_DIR = Path(__file__).resolve().parent.parent / "configs" / "uploads"


def _load_upload_files(directory: Path | None = None) -> dict[str, str]:
    """Map file suffix -> sample upload path from the uploads directory."""
    base = Path(directory) if directory else _DEFAULT_UPLOAD_DIR
    if not base.is_dir():
        return {}
    return {
        item.suffix.lower(): str(item)
        for item in sorted(base.iterdir())
        if item.is_file() and item.suffix
    }


def _pick_upload_file(
    field: str, accept: str | None, upload_files: dict[str, str] | None
) -> str | None:
    """Choose a sample upload file matching an <input type=file> accept/name hint."""
    if not upload_files:
        return None
    tokens = [t.strip().lower() for t in str(accept or "").split(",") if t.strip()]
    candidates: list[str] = []
    for token in tokens:
        if token.startswith("."):
            if token in upload_files:
                candidates.append(token)
        elif "/" in token:
            if token.startswith("image/"):
                for ext in (".png", ".jpg", ".jpeg", ".gif", ".webp"):
                    if ext in upload_files:
                        candidates.append(ext)
            elif "csv" in token:
                if ".csv" in upload_files:
                    candidates.append(".csv")
            elif "pdf" in token:
                if ".pdf" in upload_files:
                    candidates.append(".pdf")
            elif "zip" in token:
                if ".zip" in upload_files:
                    candidates.append(".zip")
            elif "xml" in token:
                if ".xml" in upload_files:
                    candidates.append(".xml")
            elif token.startswith("text/"):
                if ".txt" in upload_files:
                    candidates.append(".txt")
    if not candidates:
        low = str(field or "").lower()
        name_hints = (
            ("avatar", (".png", ".jpg", ".jpeg")),
            ("image", (".png", ".jpg")),
            ("photo", (".png", ".jpg")),
            ("logo", (".png",)),
            ("icon", (".png",)),
            ("csv", (".csv",)),
            ("pdf", (".pdf",)),
            ("zip", (".zip",)),
            ("xml", (".xml",)),
            ("txt", (".txt",)),
        )
        for key, exts in name_hints:
            if key in low:
                for ext in exts:
                    if ext in upload_files:
                        candidates.append(ext)
                break
    if not candidates:
        candidates = [ext for ext in (".png", ".txt", ".csv", ".pdf") if ext in upload_files]
    if not candidates:
        candidates = sorted(upload_files)
    for ext in candidates:
        if ext in upload_files:
            return upload_files[ext]
    return None


def _auto_form_specs(
    html: str,
    page_url: str,
    base_url: str,
    prefix: str,
    actor: str,
    counter_start: int,
    max_variants: int = 12,
    login_cfg: dict | None = None,
    is_guest: bool = False,
    option_memory: dict | None = None,
    upload_files: dict[str, str] | None = None,
) -> list[dict]:
    specs: list[dict] = []
    form_records: list[tuple] = []
    soup = BeautifulSoup(html or "", "html.parser")
    counter = counter_start
    for form in soup.find_all("form"):
        method = (form.get("method") or "GET").upper()
        if method not in {"GET", "POST"}:
            continue
        raw_action = form.get("action")
        if raw_action is None or not raw_action.strip():
            if method == "GET":
                parts = urlsplit(page_url)
                action_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
            else:
                action_url = page_url
        else:
            action_url = urljoin(page_url, raw_action)
        parts = urlsplit(action_url)
        action_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if len(action_url) > 2000:
            continue
        if not _auto_allowed_url(action_url, base_url, prefix):
            continue
        if _AUTO_FORM_AUTH_SKIP.search(parts.path + "?" + parts.query):
            continue
        inputs = form.find_all(["input", "select", "textarea"])
        file_inputs = [
            node
            for node in inputs
            if node.name == "input" and (node.get("type") or "").lower() == "file"
        ]
        file_fields: dict[str, str] = {}
        if file_inputs:
            for node in file_inputs:
                field_name = node.get("name")
                if not field_name:
                    continue
                chosen = _pick_upload_file(field_name, node.get("accept"), upload_files)
                if chosen:
                    file_fields[field_name] = chosen
            if not file_fields:
                # No sample payload could be matched for this upload form.
                continue
        if any(
            (node.get("type") or "").lower() == "hidden"
            and str(node.get("value", "")).strip().lower() == "null"
            for node in inputs
            if node.name == "input"
        ):
            # Malformed server-rendered forms (e.g. Java null stringify) produce
            # invalid attack requests; skip them.
            continue
        has_password = any(
            (node.get("type") or "").lower() == "password"
            for node in inputs
            if node.name == "input"
        )
        has_identity = any(
            any(tok in (node.get("name") or "").lower() for tok in ("user", "login", "email", "uname", "log"))
            or (node.get("type") or "").lower() == "email"
            for node in inputs
            if node.name == "input"
        )
        if has_password and has_identity and is_guest:
            # Guest remains anonymous: never auto-login or auto-register.
            continue
        login_values = {}
        if login_cfg and has_password:
            configured_url = _join_url(base_url, login_cfg.get("url") or login_cfg.get("page") or "/")
            configured_path = urlsplit(configured_url).path.rstrip("/")
            action_path = (parts.path or "/").rstrip("/")
            login_like = (
                action_path == configured_path
                or bool(re.search(r"(?:login|signin|auth|check|elogin)", action_path, re.I))
            )
            if login_like and isinstance(login_cfg.get("form"), dict):
                login_values = dict(login_cfg["form"])
        fields: dict[str, Any] = {}
        choice_groups: dict[str, list[str]] = {}
        radio_values: dict[str, list[str]] = {}
        radio_checked: dict[str, str] = {}
        checkbox_values: dict[str, list[str]] = {}
        checkbox_checked: dict[str, list[str]] = {}
        for node in inputs:
            name = node.get("name")
            if not name or node.has_attr("disabled"):
                continue
            tag = node.name.lower()
            kind = (node.get("type") or ("text" if tag == "input" else tag)).lower()
            def configured_login_value(field_name: str, field_kind: str):
                if not login_values:
                    return None
                if field_name in login_values:
                    return login_values[field_name]
                low_name = field_name.lower()
                if field_kind == "password":
                    for k, v in login_values.items():
                        if any(tok in k.lower() for tok in ("pass", "pwd")):
                            return v
                if any(tok in low_name for tok in ("user", "login", "email", "uname", "log")):
                    for k, v in login_values.items():
                        if any(tok in k.lower() for tok in ("user", "login", "email", "uname", "log")):
                            return v
                return None

            if tag == "input":
                if kind in {"submit", "button", "image", "reset", "file"}:
                    continue
                if kind == "radio":
                    val = node.get("value", "on")
                    radio_values.setdefault(name, []).append(val)
                    if node.has_attr("checked"):
                        radio_checked[name] = val
                    continue
                if kind == "checkbox":
                    val = node.get("value", "on")
                    if node.has_attr("checked"):
                        checkbox_checked.setdefault(name, []).append(val)
                    else:
                        checkbox_values.setdefault(name, []).append(val)
                    continue
                else:
                    configured = configured_login_value(name, kind) if kind != "hidden" else None
                    if configured is not None:
                        value = configured
                    else:
                        value = node.get("value") or ""
                        if not value:
                            value = _auto_field_value(name, kind, actor, counter)
            elif tag == "textarea":
                value = node.text or ""
                if not value.strip():
                    value = _auto_field_value(name, "text", actor, counter)
            else:  # select
                options = node.find_all("option")
                opts = []
                for opt in options:
                    val = _option_value(opt)
                    if str(val) != "":
                        opts.append(str(val))
                if not opts:
                    continue
                selected = next((o for o in options if o.has_attr("selected")), None)
                value = _option_value(selected) if selected else opts[0]
                option_vals = list(dict.fromkeys(opts))
                if option_memory is not None:
                    # Same endpoint, same field: option values visible to other
                    # roles (e.g. an administrator's status choices) extend the
                    # variant vocabulary of this role's form.
                    mem_key = (parts.path.lower(), name.lower())
                    known = option_memory.setdefault(mem_key, [])
                    for extra in known:
                        if extra not in option_vals:
                            option_vals.append(extra)
                    for val in option_vals:
                        if val not in known:
                            known.append(val)
                if len(option_vals) > 1:
                    choice_groups[name] = option_vals[:8]
            if name in fields:
                existing = fields[name]
                if not isinstance(existing, list):
                    existing = [existing]
                existing.append(value)
                fields[name] = existing
            else:
                fields[name] = value
        for name, vals in radio_values.items():
            if name in fields:
                continue
            unique = list(dict.fromkeys(vals))
            fields[name] = radio_checked.get(name, unique[0])
            if len(unique) > 1:
                choice_groups[name] = unique[:8]
        for name, vals in checkbox_values.items():
            if name in fields or name in checkbox_checked:
                continue
            if name.endswith("[]") and vals:
                fields[name] = vals[0]
            elif name in checkbox_checked:
                fields[name] = checkbox_checked[name][0] if len(checkbox_checked[name]) == 1 else checkbox_checked[name]
        for name, vals in checkbox_checked.items():
            if name not in fields:
                fields[name] = vals[0] if len(vals) == 1 else vals
        if file_fields and checkbox_values:
            # Upload forms often gate matching/import behaviour on option
            # checkboxes (e.g. which fields to match a row against); tick every
            # unchecked one so the action is exercised.
            for name, vals in checkbox_values.items():
                if name not in fields and vals:
                    fields[name] = vals[0]
        # Include the first named submit control so server-side action selection works.
        for control in form.find_all(["input", "button"]):
            kind = (control.get("type") or ("submit" if control.name == "button" else "text")).lower()
            if kind in {"submit", "image"} and control.get("name"):
                fields.setdefault(control["name"], control.get("value") or "Submit")
                break
        if method == "POST" and not fields and checkbox_values:
            # A form whose only inputs are unchecked checkboxes still targets a
            # server action (e.g. per-row delete forms); tick the first box so
            # the action is exercised during crawling.
            name, vals = next(iter(checkbox_values.items()))
            fields[name] = vals[0]
        if method == "POST" and not fields:
            continue
        counter += 1
        variants = [dict(fields)]
        if choice_groups:

            def _action_like(name: str) -> int:
                return 0 if _ACTION_LIKE.search(name.lower()) else 1

            ordered_choices = sorted(
                choice_groups.items(), key=lambda item: _action_like(item[0])
            )
            # Pass 1: single-field variations. Action/status-like fields come
            # first so the bounded variant budget reaches the meaningful
            # choices (e.g. a bulk-action select) instead of being consumed
            # by long value ranges such as months.
            for name, vals in ordered_choices:
                default_val = fields.get(name)
                for val in vals:
                    if len(variants) >= max_variants:
                        break
                    if str(val) == str(default_val):
                        continue
                    variant = dict(fields)
                    variant[name] = val
                    variants.append(variant)
                if len(variants) >= max_variants:
                    break
            # Pass 2: bounded coupled combinations of the top two fields.
            if len(variants) < max_variants and len(ordered_choices) > 1:
                (n1, v1s), (n2, v2s) = ordered_choices[0], ordered_choices[1]
                for v1 in v1s:
                    for v2 in v2s:
                        if len(variants) >= max_variants:
                            break
                        variant = dict(fields)
                        variant[n1] = v1
                        variant[n2] = v2
                        if variant not in variants:
                            variants.append(variant)
                    if len(variants) >= max_variants:
                        break
        form_records.append((method, action_url, fields, variants, choice_groups))
        for vindex, variant in enumerate(variants):
            selected_key = tuple(
                sorted((name, str(variant[name])) for name in choice_groups if name in variant)
            )
            action_variant = vindex > 0 and any(
                _ACTION_LIKE.search(str(name))
                for name in variant
                if str(variant.get(name)) != str(fields.get(name))
            )
            spec = {
                "method": method,
                "url": action_url,
                "fields": variant,
                "variant": selected_key,
                "default": vindex == 0,
                "action_variant": action_variant,
            }
            if file_fields:
                spec["files"] = dict(file_fields)
            specs.append(spec)

    # Coupled multi-form submission: pages that render a list form (checkbox
    # arrays plus an action select) and a separate editor form (e.g. a hidden
    # "bulk edit" table that client-side script moves into the list form)
    # submit both forms' fields together. Generate bounded merged requests so
    # the chosen action reaches the server with the editor fields attached.
    _MERGE_ACTION_VALUES = {"edit", "bulk-edit", "bulkedit", "update", "bulk", "save"}
    _MERGE_CAP = 8
    merged_specs: list[dict] = []
    seen_merged: set[tuple] = set()
    for idx, (method, action_url, fields, variants, choice_groups) in enumerate(form_records):
        if not any(str(name).endswith("[]") for name in fields):
            continue
        action_groups = [
            (name, vals)
            for name, vals in choice_groups.items()
            if re.search(r"(?:action\d*|(?:^|_)do$|op$|cmd$)", name.lower())
        ]
        if not action_groups:
            continue
        action_names = {name for name, _ in action_groups}
        edit_variants = [
            variant
            for variant in variants
            if any(
                str(variant.get(name)).strip().lower() in _MERGE_ACTION_VALUES
                for name in action_names
            )
        ]
        if not edit_variants:
            continue
        for other_idx, (m2, url2, fields2, variants2, _cg2) in enumerate(form_records):
            if other_idx == idx or m2 != method or url2 != action_url:
                continue
            if not variants2 or set(fields2) <= set(fields):
                continue

            def _changed(variant, base):
                return [
                    name
                    for name in base
                    if name in variant and str(variant[name]) != str(base[name])
                ]

            def _control(name: str) -> bool:
                return bool(
                    re.search(
                        r"(?:action\d*|(?:^|_)do$|op$|cmd$|status|_status|bulk|"
                        r"confirm|type|mode)",
                        name.lower(),
                    )
                )

            editor_order = sorted(
                variants2,
                key=lambda v: (
                    0
                    if any(_control(n) for n in _changed(v, fields2))
                    else (1 if _changed(v, fields2) else 2),
                    variants2.index(v),
                ),
            )
            action_order = sorted(
                edit_variants,
                key=lambda v: (len(_changed(v, fields)), variants.index(v)),
            )
            ordered_pairs = [(action_order[0], e) for e in editor_order] + [
                (a, e) for a in action_order[1:] for e in editor_order[:2]
            ]
            for action_variant, editor_variant in ordered_pairs:
                if len(merged_specs) >= _MERGE_CAP:
                    break
                merged = dict(editor_variant)
                merged.update(action_variant)
                key_fields = tuple(
                    sorted(
                        (name, str(merged[name]))
                        for name in set(choice_groups) | set(_cg2)
                        if name in merged
                    )
                )
                marker = (method, action_url, key_fields)
                if marker in seen_merged:
                    continue
                merged_specs.append(
                    {
                        "method": method,
                        "url": action_url,
                        "fields": merged,
                        "variant": key_fields,
                        "default": False,
                        "action_variant": True,
                        "composite": True,
                    }
                )
                seen_merged.add(marker)
        if len(merged_specs) >= _MERGE_CAP:
            break
    # Bulk/list management forms (checkbox arrays plus an action select) express
    # a state-changing server action; many PHP frameworks read request fields
    # regardless of verb, so exercise the same merged fields over POST too.
    post_twins: list[dict] = []
    for merged_spec in merged_specs:
        if merged_spec.get("method") != "GET":
            continue
        post_twins.append(dict(merged_spec, method="POST"))
    specs.extend(merged_specs)
    specs.extend(post_twins)
    return specs


def _default_headers(config_headers: dict | None) -> dict:
    headers = {"Accept-Encoding": "identity", "User-Agent": "DHSA-v2-Live/1.0"}
    headers.update(config_headers or {})
    return headers


class LiveTarget:
    """Thin configuration-driven HTTP client + capture wrapper."""

    def __init__(self, config: dict, base_dir: Path | None = None):
        self.config = config
        self.base_dir = Path(base_dir) if base_dir is not None else None
        target = config.get("target") or {}
        for key in ("base_url", "http_proxy", "http_log", "mysql_log"):
            if not target.get(key):
                raise ValueError(f"Live config target.{key} is required")
        self.target = target
        self.base_url = target["base_url"].rstrip("/")
        self.http_proxy = target["http_proxy"]
        self.timeout = float(target.get("timeout_s", 20))
        self.idle_s = float(target.get("idle_ms", 150)) / 1000.0
        self.crawl_settle_s = min(self.idle_s, float(target.get("crawl_idle_ms", 45)) / 1000.0)
        self.log_timeout = float(target.get("log_timeout_s", 5))
        self.logs = LogCapture(
            _resolve(target["http_log"], base_dir),
            _resolve(target["mysql_log"], base_dir),
            idle_s=self.idle_s,
            timeout_s=self.log_timeout,
        )
        self._last_settled_at = 0.0
        self.matcher_cfg = config.get("matcher") or {}
        self.base_headers = _default_headers(target.get("headers"))
        self.sessions: dict[str, requests.Session] = {}
        self.landing_urls: dict[str, str] = {}
        # Identity values returned by the login response (e.g. a numeric user
        # id), used to recognise records the actor already owns.
        self.login_identity: dict[str, set[str]] = {}
        # Select-option vocabulary shared across actors: (path, field) -> values
        # seen on the same endpoint by any previously crawled actor.
        self.form_option_memory: dict[tuple[str, str], list[str]] = defaultdict(list)

    # --- sessions / login -------------------------------------------------
    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        proxy = {"http": self.http_proxy, "https": self.http_proxy}
        session.proxies.update(proxy)
        session.headers.update(self.base_headers)
        return session

    def _check_login(self, actor: dict, response: requests.Response) -> None:
        success = actor["login"].get("success") or {}
        if "status" in success and response.status_code != int(success["status"]):
            raise RuntimeError(f"Login failed for {actor['name']}: HTTP {response.status_code}")
        if "json_code" in success:
            try:
                body = response.json()
            except ValueError as exc:
                raise RuntimeError(f"Login failed for {actor['name']}: non-JSON response") from exc
            if body.get("code") != success["json_code"]:
                raise RuntimeError(f"Login failed for {actor['name']}: {body}")
        if success.get("url_not_contains") and success["url_not_contains"] in response.url:
            raise RuntimeError(f"Login failed for {actor['name']}: redirected to {response.url}")
        if success.get("body_contains") and success["body_contains"] not in response.text:
            raise RuntimeError(f"Login failed for {actor['name']}: expected body marker missing")
        if success.get("body_not_contains") and success["body_not_contains"] in response.text:
            raise RuntimeError(f"Login failed for {actor['name']}: forbidden body marker present")
        if not success and response.status_code >= 400:
            raise RuntimeError(f"Login failed for {actor['name']}: HTTP {response.status_code}")

    def login(self, actor: dict) -> requests.Session:
        name = actor["name"]
        if name in self.sessions:
            return self.sessions[name]
        session = self._new_session()
        if actor.get("cookie"):
            session.headers["Cookie"] = actor["cookie"]
        if actor.get("headers"):
            session.headers.update(actor["headers"])
        login_cfg = actor.get("login")
        if login_cfg:
            csrf_values: dict[str, str] = {}
            page = login_cfg.get("page")
            if page:
                page_url = _join_url(self.base_url, page)
                page_resp = session.get(page_url, allow_redirects=True, timeout=self.timeout)
                rules = login_cfg.get("csrf")
                if isinstance(rules, dict):
                    rules = [rules]
                for rule in rules or []:
                    match = re.search(rule["regex"], page_resp.text)
                    if not match:
                        raise RuntimeError(f"CSRF token not found for {name} at {page_url}")
                    csrf_values[rule["field"]] = match.group(1)
            method = (login_cfg.get("method") or "POST").upper()
            url = _join_url(self.base_url, login_cfg["url"])
            headers = dict(login_cfg.get("headers") or {})
            form = dict(login_cfg.get("form") or {})
            json_body = deepcopy(login_cfg.get("json"))
            for field, value in csrf_values.items():
                if json_body is not None:
                    json_body[field] = value
                else:
                    form[field] = value
            kwargs: dict[str, Any] = {
                "headers": headers,
                "allow_redirects": login_cfg.get("allow_redirects", True),
                "timeout": self.timeout,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            elif form:
                kwargs["data"] = form
            response = session.request(method, url, **kwargs)
            self._check_login(actor, response)
            self.landing_urls[name] = response.url
            self.login_identity.setdefault(name, set()).update(
                _login_identity_values(response)
            )
        self.sessions[name] = session
        time.sleep(self.idle_s)
        self._last_settled_at = time.monotonic()
        return session

    # --- optional per-request CSRF token refresh --------------------------
    def _csrf_tokens(self, session: requests.Session, rules) -> dict[str, str]:
        rules = [rules] if isinstance(rules, dict) else list(rules or [])
        tokens: dict[str, str] = {}
        for rule in rules:
            page_url = _join_url(self.base_url, rule["page"])
            resp = session.get(page_url, allow_redirects=True, timeout=self.timeout)
            match = re.search(rule["regex"], resp.text)
            if not match:
                raise RuntimeError(f"CSRF token not found at {page_url}")
            tokens[rule["field"]] = match.group(1 if rule.get("group", 1) else 0)
        return tokens

    def _apply_spec_csrf(self, session: requests.Session, spec: dict) -> dict:
        rules = spec.get("csrf")
        if not rules:
            return spec
        spec = deepcopy(spec)
        tokens = self._csrf_tokens(session, rules)
        target = spec.get("csrf_target") or ("json" if spec.get("json") is not None else "form")
        if target == "json":
            spec.setdefault("json", {}).update(tokens)
        elif target == "params":
            spec.setdefault("params", {}).update(tokens)
        else:
            spec.setdefault("form", {}).update(tokens)
        return spec

    def _apply_event_csrf(self, session: requests.Session, event: dict, rules) -> dict:
        if not rules:
            return event
        event = deepcopy(event)
        tokens = self._csrf_tokens(session, rules)
        form = event.get("form_params")
        if not isinstance(form, dict):
            form = {}
        form.update(tokens)
        event["form_params"] = form
        return event

    # --- request construction / capture ----------------------------------
    def _send_spec(self, session: requests.Session, spec: dict) -> requests.Response:
        method = (spec.get("method") or "GET").upper()
        url = _join_url(self.base_url, spec.get("url") or spec.get("path") or "/")
        params = spec.get("params")
        data = spec.get("form", spec.get("data"))
        json_body = spec.get("json")
        headers = dict(spec.get("headers") or {})
        kwargs: dict[str, Any] = {
            "headers": headers,
            "params": params,
            "allow_redirects": spec.get("allow_redirects", False),
            "timeout": self.timeout,
        }
        files = spec.get("files")
        if files:
            opened = []
            try:
                file_kwargs = {}
                for field, fpath in files.items():
                    handle = open(fpath, "rb")
                    opened.append(handle)
                    file_kwargs[field] = (Path(fpath).name, handle)
                if data is not None:
                    kwargs["data"] = data
                kwargs["files"] = file_kwargs
                return session.request(method, url, **kwargs)
            finally:
                for handle in opened:
                    handle.close()
        if json_body is not None:
            kwargs["json"] = json_body
        elif data is not None:
            kwargs["data"] = data
        return session.request(method, url, **kwargs)

    def _send_event(
        self,
        session: requests.Session,
        event: dict,
        mutation: tuple[str, str, str] | None = None,
    ) -> requests.Response:
        mutated = _mutate_event(event, mutation) if mutation else deepcopy(event)
        url = mutated["url"]
        method = (mutated.get("method") or "GET").upper()
        content_type = mutated.get("request_content_type") or ""
        form = mutated.get("form_params") or {}
        json_body = mutated.get("json_params")
        raw = mutated.get("post_body_raw") or ""
        kwargs: dict[str, Any] = {
            "allow_redirects": False,
            "timeout": self.timeout,
        }
        replay_headers: dict[str, str] = {}
        req_headers = mutated.get("request_headers") or {}
        if isinstance(req_headers, dict):
            for hk, hv in req_headers.items():
                if hk.lower() in {"accept", "x-requested-with"} and hv:
                    replay_headers[hk] = str(hv)
        upload_files = mutated.get("_upload_files") or {}
        if method in {"GET", "HEAD", "OPTIONS"}:
            pass
        elif "multipart/form-data" in content_type.lower() and (upload_files or form):
            if upload_files:
                opened = []
                try:
                    file_kwargs = {}
                    for field, fpath in upload_files.items():
                        handle = open(fpath, "rb")
                        opened.append(handle)
                        file_kwargs[field] = (Path(fpath).name, handle)
                    if form:
                        kwargs["data"] = form
                    kwargs["files"] = file_kwargs
                    return session.request(method, url, **kwargs)
                finally:
                    for handle in opened:
                        handle.close()
            kwargs["data"] = raw.encode("utf-8", "replace")
            if content_type:
                replay_headers["Content-Type"] = content_type
        elif json_body is not None and (
            "json" in content_type.lower() or json_body != {}
        ):
            kwargs["json"] = json_body
        elif form or "application/x-www-form-urlencoded" in content_type.lower():
            kwargs["data"] = form
        elif raw:
            kwargs["data"] = raw.encode("utf-8", "replace")
            if content_type:
                replay_headers["Content-Type"] = content_type
        if replay_headers:
            kwargs["headers"] = replay_headers
        return session.request(method, url, **kwargs)

    def send_captured(
        self,
        session: requests.Session,
        sender,
        *,
        expected_method: str | None = None,
        expected_url: str | None = None,
        settle_s: float | None = None,
    ) -> tuple[dict, list[dict], requests.Response]:
        # Avoid double-sleeping when the previous request (or login) just
        # completed a quiet drain; only wait when the channel was not recently settled.
        if self._last_settled_at <= 0.0 or (time.monotonic() - self._last_settled_at) > 2.0:
            time.sleep(self.idle_s)
        mark = self.logs.mark()
        response = sender()
        http_rows, sql_rows = self.logs.drain(mark, settle_s=settle_s)
        self._last_settled_at = time.monotonic()
        if not http_rows:
            raise RuntimeError(
                f"HTTP capture missing for {response.request.method} {response.request.url}; "
                f"check target.http_log and target.http_proxy"
            )
        chosen = None
        for row in http_rows:
            if (
                row.get("method", "").upper() == response.request.method.upper()
                and row.get("url") == response.request.url
                and row.get("status_code") == response.status_code
            ):
                chosen = row
                break
        if chosen is None:
            chosen = http_rows[-1]
        result = match_events([chosen], sql_rows, **self.matcher_cfg)
        record = dict(chosen, sql_events=result.traces[0]["sql_events"])
        return record, sql_rows, response

    # --- collection -------------------------------------------------------
    def collect(self, actor: dict) -> dict[str, Any]:
        session = self.login(actor)
        records: list[dict] = []
        raw_sql: list[dict] = []
        errors: list[dict] = []
        manual_requests = list(actor.get("requests") or [])
        crawl_cfg = dict(self.config.get("crawl") or {})
        crawl_cfg.update(actor.get("crawl") or {})
        crawl_enabled = bool(crawl_cfg.get("enabled", not manual_requests))
        crawl_forms = bool(crawl_cfg.get("forms", True))
        crawl_url_dedup = bool(crawl_cfg.get("url_dedup", True))
        crawl_depth = int(crawl_cfg.get("depth", 5))
        crawl_max_pages = int(crawl_cfg.get("max_pages", 80))
        is_admin_actor = (
            str(actor.get("name", "")).lower() == "admin"
            or str(actor.get("role", "")).lower() == "admin"
        )
        if "max_pages" not in crawl_cfg and is_admin_actor:
            crawl_max_pages = int(crawl_cfg.get("admin_max_pages", 300))
        crawl_max_forms = int(crawl_cfg.get("max_forms", 40))
        if "max_forms" not in crawl_cfg and is_admin_actor:
            crawl_max_forms = int(crawl_cfg.get("admin_max_forms", 80))
        crawl_max_per_endpoint = int(crawl_cfg.get("max_per_endpoint", 4))
        crawl_max_per_date_endpoint = int(crawl_cfg.get("max_per_date_endpoint", 1))
        crawl_max_scripts = int(crawl_cfg.get("max_scripts", 8))
        upload_dir = self.config.get("uploads_dir")
        upload_files = _load_upload_files(
            _resolve(upload_dir, self.base_dir) if upload_dir else None
        )

        homes = actor.get("home", actor.get("homepage", actor.get("home_url")))
        if isinstance(homes, str):
            homes = [homes]
        if not homes:
            homes = [self.landing_urls.get(actor["name"]) or "/"]
        home_urls = [_join_url(self.base_url, str(h)) for h in homes]
        crawl_prefix = crawl_cfg.get("prefix") or _auto_scope_prefix(home_urls, self.base_url)
        if crawl_prefix and not crawl_prefix.endswith("/"):
            crawl_prefix += "/"
        crawl_route_para = _CRAWL_ROUTE_PARA | {
            str(k).lower() for k in (self.config.get("special_para") or ())
        }

        queue: list[tuple[int, int, int, str]] = []
        queued_depth: dict[str, int] = {}
        visited: set[str] = set()
        seen_forms: set[tuple] = set()
        endpoint_queued: dict[str, int] = defaultdict(int)
        scripts_fetched: set[str] = set()
        script_bodies: dict[str, str] = {}
        known_ids: set[str] = set()
        js_env_base: dict[str, str] = {"ctx": "/"}
        stats = {
            "crawled_pages": 0,
            "crawled_forms": 0,
            "form_errors": 0,
        }

        def enqueue(url: str, depth: int, boost: bool = False) -> None:
            if depth > crawl_depth:
                return
            if not _auto_allowed_url(url, self.base_url, crawl_prefix):
                return
            key = canonical_url(url)
            if key in visited:
                return
            previous_depth = queued_depth.get(key)
            if previous_depth is not None and previous_depth <= depth:
                return
            # Include query-parameter names so action shapes like
            # event_form?year&month&day and event_form?eid do not share one
            # crawl quota under the same normalized path.
            parts = urlsplit(url)
            query_pairs = parse_qsl(parts.query, keep_blank_values=True)
            query_keys = tuple(sorted({k.lower() for k, _ in query_pairs}))
            if crawl_url_dedup:
                if previous_depth is None:
                    endpoint_key = (normalize_path(url, crawl_route_para), query_keys)
                    is_date_url = bool(_DATE_QUERY_KEYS.intersection(query_keys))
                    cap = crawl_max_per_date_endpoint if is_date_url else crawl_max_per_endpoint
                    if endpoint_queued[endpoint_key] >= cap:
                        return
                    endpoint_queued[endpoint_key] += 1
                else:
                    # Already queued from a deeper path; keep its endpoint quota
                    # and re-queue it with the shorter depth.
                    is_date_url = bool(_DATE_QUERY_KEYS.intersection(query_keys))
            else:
                is_date_url = False
            queued_depth[key] = depth
            query_count = len(query_pairs)
            dynamic_segments = sum(
                1
                for seg in (unquote(s) for s in parts.path.split("/") if s)
                if _CRAWL_DYNAMIC_SEGMENT.match(seg)
            )
            # Navigation/management pages get top priority; date navigation
            # variants are aggressively deduplicated and deprioritized.
            url_text = parts.path + "?" + parts.query
            is_delete = bool(_DELETE_PRIORITY.search(url_text))
            is_nav = bool(_NAV_PRIORITY.search(url_text)) and not is_date_url and not is_delete
            if is_delete:
                priority_class = 3
            elif is_nav:
                priority_class = 0
            elif is_date_url:
                priority_class = 2
            else:
                priority_class = 1
            complexity = query_count + dynamic_segments
            if boost and not is_delete:
                # Template-derived URLs are concrete variants of a page just
                # crawled; visit them before other pages of the same depth so
                # the page budget does not starve them.
                priority_class = 0
                complexity = -1
            heapq.heappush(queue, (priority_class, depth, complexity, url))

        def record_spec(spec: dict):
            prepared = self._apply_spec_csrf(session, spec)
            record, sql_rows, response = self.send_captured(
                session,
                lambda prepared=prepared: self._send_spec(session, prepared),
                settle_s=self.crawl_settle_s,
            )
            record["_spec"] = spec
            if spec.get("files"):
                record["_upload_files"] = dict(spec["files"])
            records.append(record)
            raw_sql.extend(sql_rows)
            for _channel, _key, value in parameters(record):
                text = str(value)
                if text.isdigit() and len(text) <= 6:
                    known_ids.add(text)
            for segment in record.get("path_segments") or ():
                text = str(segment)
                if text.isdigit() and len(text) <= 6:
                    known_ids.add(text)
            # Observed resource identifiers from the page's own SQL result rows
            # (e.g. model_id=1) give templates valid concrete values instead of
            # sentinel zeros.
            for event in record.get("sql_events") or ():
                for row in event.get("result_rows") or ():
                    if not isinstance(row, dict):
                        continue
                    for column, value in row.items():
                        if value is None:
                            continue
                        low = str(column).lower()
                        if low != "id" and not low.endswith("_id") and low != "uid":
                            continue
                        text = str(value).strip()
                        if text.isdigit() and len(text) <= 6 and int(text) > 0:
                            known_ids.add(text)
            return record, response

        deferred_forms: list[tuple[dict, int]] = []
        composite_forms: list[tuple[dict, int]] = []
        composite_sigs: set[tuple] = set()

        def form_signature(form: dict) -> tuple:
            form_url_key = (
                normalize_path(form["url"], crawl_route_para)
                if crawl_url_dedup
                else canonical_url(form["url"])
            )
            return (
                form["method"],
                form_url_key,
                tuple(sorted(k for k in form["fields"] if not _AUTO_TOKEN_FIELD.search(k))),
                form.get("variant", ()),
            )

        def defer_composite(form: dict, depth: int) -> None:
            # Coupled bulk forms (list + editor submissions, POST twins) and
            # file-upload forms carry their own bounded queue, separate from the
            # delete/action-variant queue.
            signature = form_signature(form)
            if signature in seen_forms or signature in composite_sigs:
                return
            if len(composite_forms) >= crawl_max_forms:
                return
            composite_sigs.add(signature)
            composite_forms.append((form, depth))

        form_limit = crawl_max_forms

        def submit_form(form: dict, depth: int) -> None:
            if stats["crawled_forms"] >= form_limit:
                return
            fields = form["fields"]
            signature = form_signature(form)
            if signature in seen_forms:
                return
            seen_forms.add(signature)
            if form["method"] == "POST":
                spec = {
                    "method": "POST",
                    "path": form["url"],
                    "form": fields,
                    "allow_redirects": False,
                    "_crawl_kind": "form",
                }
                if form.get("files"):
                    spec["files"] = dict(form["files"])
            else:
                spec = {
                    "method": "GET",
                    "path": form["url"],
                    "params": fields,
                    "allow_redirects": False,
                    "_crawl_kind": "form",
                }
            try:
                form_record, form_response = record_spec(spec)
            except Exception as exc:
                stats["form_errors"] += 1
                errors.append(
                    {
                        "index": f"form:{form['method']} {form['url']}",
                        "spec": spec,
                        "stage": "crawl",
                        "error": str(exc),
                    }
                )
                return
            stats["crawled_forms"] += 1
            if form["method"] == "GET":
                form_key = canonical_url(form_record.get("url") or form["url"])
                visited.add(form_key)
                if depth < crawl_depth:
                    process_page(form_record, form_response, depth + 1, allow_forms=True)
            elif depth < crawl_depth:
                # For POST form responses (PRG 3xx redirects or 200 HTML result pages),
                # extract newly reachable links/redirects into the crawl queue without
                # recursively burning form budget inside nested POST chains.
                process_page(form_record, form_response, depth + 1, allow_forms=False)

        def process_page(record, response, depth: int, *, allow_forms: bool = True) -> None:
            if not crawl_enabled or response is None:
                return
            if 300 <= response.status_code < 400:
                location = response.headers.get("Location")
                if location:
                    next_url = urljoin(response.url or record.get("url") or self.base_url, location)
                    enqueue(next_url, depth + 1)
                return
            if not (200 <= response.status_code < 300):
                return
            content_type = (response.headers.get("Content-Type") or "").lower()
            if "html" not in content_type:
                return
            page_url = response.url or record.get("url") or self.base_url
            html = response.text or ""
            for link in _auto_links(html, page_url, self.base_url, crawl_prefix):
                enqueue(link, depth + 1)
            # Inline and same-origin external script URL discovery (AJAX routes,
            # variable-based endpoint construction, redirects).
            inline_scripts, external_scripts = _auto_scripts(html, page_url, self.base_url)
            script_texts = list(inline_scripts)
            for script_url in external_scripts:
                if script_url in scripts_fetched or len(scripts_fetched) >= crawl_max_scripts:
                    continue
                scripts_fetched.add(script_url)
                try:
                    script_resp = session.get(
                        script_url, allow_redirects=False, timeout=min(self.timeout, 5.0)
                    )
                except Exception:
                    continue
                if 200 <= script_resp.status_code < 300:
                    clen = (script_resp.headers.get("Content-Length") or "").strip()
                    body = script_resp.text or ""
                    if len(body) <= _AUTO_SCRIPT_MAX_BYTES and (
                        not clen.isdigit() or int(clen) <= _AUTO_SCRIPT_MAX_BYTES
                    ):
                        script_texts.append(body)
                        script_bodies[script_url] = body
            page_env = dict(js_env_base)
            for script_text in script_texts:
                js_links, page_env = _auto_js_links(
                    script_text, page_url, self.base_url, crawl_prefix, page_env
                )
                for link in js_links:
                    enqueue(link, depth + 1)
            # URL templates whose placeholders resolve against this page
            # (data-params widgets, data-* attributes, meta config, crawl ids).
            template_scripts = list(inline_scripts) + [
                script_bodies[url] for url in external_scripts if url in script_bodies
            ]
            for link in _auto_template_links(
                html, template_scripts, page_url, self.base_url, crawl_prefix, known_ids
            ):
                enqueue(link, depth + 1, boost=True)
            for key in ("ctx", "root", "base", "baseUrl", "rootPath"):
                if key in page_env:
                    js_env_base[key] = page_env[key]
            if not crawl_forms or not allow_forms:
                return
            for form in _auto_form_specs(
                html,
                page_url,
                self.base_url,
                crawl_prefix,
                actor["name"],
                len(records) + 1,
                login_cfg=actor.get("login"),
                is_guest=actor["name"].lower() == "guest" or str(actor.get("role", "")).lower() == "guest",
                option_memory=self.form_option_memory,
                upload_files=upload_files,
            ):
                if form.get("composite", False) or form.get("files"):
                    # Coupled bulk forms (list + editor submissions, POST twins)
                    # and file-upload forms are submitted after the navigation
                    # crawl with their own budget, so the navigation form budget
                    # cannot starve them.
                    defer_composite(form, depth)
                elif (
                    _DELETE_PRIORITY.search(form.get("url") or "")
                    or form.get("action_variant", False)
                    or _method_spoof_delete(form)
                ):
                    # Delete/remove forms (including method-override POSTs such as
                    # `_method=DELETE`) and action/state-changing option variants
                    # (status, enabled, role, ...) can change application state
                    # (e.g. global security settings); submit them only after the
                    # navigation crawl is finished.
                    if len(deferred_forms) < crawl_max_forms:
                        deferred_forms.append((form, depth))
                else:
                    submit_form(form, depth)
            # POST forms assembled inside JS strings (not present as <form> tags
            # in the served HTML) are submitted after the navigation crawl.
            for form in _auto_template_forms(
                html, template_scripts, page_url, self.base_url, crawl_prefix, known_ids
            ):
                if len(deferred_forms) < crawl_max_forms:
                    deferred_forms.append((form, depth))

        # Optional explicit requests (legacy/extra seeds).
        for idx, spec in enumerate(manual_requests):
            try:
                record, response = record_spec(spec)
            except Exception as exc:
                errors.append({"index": idx, "spec": spec, "error": str(exc)})
                continue
            visited.add(canonical_url(record.get("url") or (response.request.url if response else "")))
            if (spec.get("method") or "GET").upper() == "GET":
                process_page(record, response, 0)

        def drain_queue() -> None:
            while queue and stats["crawled_pages"] < crawl_max_pages:
                _priority_class, depth, _complexity, url = heapq.heappop(queue)
                key = canonical_url(url)
                if key in visited:
                    continue
                visited.add(key)
                spec = {
                    "method": "GET",
                    "path": url,
                    "allow_redirects": False,
                    "_crawled": True,
                    "_crawl_depth": depth,
                }
                try:
                    record, response = record_spec(spec)
                except Exception as exc:
                    errors.append(
                        {
                            "index": f"crawl:{url}",
                            "spec": spec,
                            "stage": "crawl",
                            "error": str(exc),
                        }
                    )
                    continue
                stats["crawled_pages"] += 1
                process_page(record, response, depth)

        # Automatic per-actor crawl seeded from the homepage(s), post-login
        # landing URL, and in-scope parent directories (standard index discovery).
        if crawl_enabled:
            for home_url in home_urls:
                enqueue(home_url, 0)
                h_parts = urlsplit(home_url)
                cur_dir = posixpath.dirname(h_parts.path or "/")
                while cur_dir and cur_dir != "/":
                    dir_path = cur_dir if cur_dir.endswith("/") else cur_dir + "/"
                    if dir_path.startswith(crawl_prefix):
                        enqueue(
                            urlunsplit((h_parts.scheme, h_parts.netloc, dir_path, "", "")),
                            1,
                        )
                    parent = posixpath.dirname(cur_dir.rstrip("/"))
                    if parent == cur_dir:
                        break
                    cur_dir = parent
            landing = self.landing_urls.get(actor["name"])
            if landing:
                enqueue(landing, 0)
        drain_queue()

        # Delete/remove forms, action/state-changing option variants and
        # JS-assembled forms are processed only after normal navigation pages
        # and forms, so they cannot corrupt the crawl state early.  Coupled bulk
        # forms (merged list + editor submissions, POST twins) and file-upload
        # forms go first: delete forms submitted afterwards may remove the
        # resources those actions operate on.
        form_limit = stats["crawled_forms"] + crawl_max_forms
        for form, depth in composite_forms:
            if stats["crawled_forms"] >= form_limit:
                break
            submit_form(form, depth)
        drain_queue()

        form_limit = stats["crawled_forms"] + crawl_max_forms
        for form, depth in deferred_forms:
            if stats["crawled_forms"] >= form_limit:
                break
            submit_form(form, depth)
        drain_queue()

        return {
            "records": records,
            "raw_sql": raw_sql,
            "errors": errors,
            "crawled_requests": stats["crawled_pages"] + stats["crawled_forms"],
            "crawled_pages": stats["crawled_pages"],
            "crawled_forms": stats["crawled_forms"],
            "form_errors": stats["form_errors"],
        }


# --- HTTP event mutation / request replay --------------------------------


def _set_nested(obj: Any, key: str, value: Any) -> None:
    parts = key.split(".")
    cur = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict):
            return
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    if isinstance(cur, dict):
        cur[parts[-1]] = value


def _mutate_event(event: dict, mutation: tuple[str, str, str]) -> dict:
    """Return a copy of a recorded proxy HTTP event with one channel parameter changed."""
    channel, key, value = mutation
    event = deepcopy(event)
    url = event["url"]
    parts = urlsplit(url)
    if channel == "path":
        segments = event.get("path_segments")
        if segments is None:
            segments = [unquote(s) for s in parts.path.split("/") if s]
        segments = list(segments)
        try:
            index = int(key)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid path parameter index: {key}") from exc
        if not 0 <= index < len(segments):
            raise ValueError(f"Path parameter index out of range: {key}")
        segments[index] = str(value)
        path = "/" + "/".join(quote(s, safe="") for s in segments)
        if parts.path.endswith("/") and not path.endswith("/"):
            path += "/"
        new_url = urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
        event["url"] = new_url
        event["rel_path"] = path + (("?" + parts.query) if parts.query else "")
        event["path_segments"] = [unquote(s) for s in path.split("/") if s]
    elif channel == "query":
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        changed = False
        new_pairs = []
        for k, v in pairs:
            if k == key:
                new_pairs.append((k, str(value)))
                changed = True
            else:
                new_pairs.append((k, v))
        if not changed:
            new_pairs.append((key, str(value)))
        new_query = urlencode(new_pairs, doseq=True)
        new_url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, ""))
        event["url"] = new_url
        event["rel_path"] = parts.path + (("?" + new_query) if new_query else "")
        q = event.get("query_params")
        if isinstance(q, dict):
            q[key] = str(value)
        else:
            event["query_params"] = dict(new_pairs)
        params = event.get("params")
        if isinstance(params, dict):
            params[key] = str(value)
    elif channel == "form":
        form = event.get("form_params")
        if not isinstance(form, dict):
            form = {}
        if key in form:
            form[key] = str(value)
        else:
            _set_nested(form, key, str(value))
        event["form_params"] = form
        params = event.get("params")
        if isinstance(params, dict):
            params[key] = str(value)
    elif channel == "json":
        body = event.get("json_params")
        if not isinstance(body, dict):
            body = {}
        _set_nested(body, key, str(value))
        event["json_params"] = body
    else:
        raise ValueError(f"Unknown channel: {channel}")
    return event


_NON_FRESHEN_KEYS = frozenset({
    "action", "do", "submit", "submitbtn", "_status", "status", "bulk_edit",
    "confirm", "type", "role", "page", "_token", "_wpnonce", "phpc_token",
    "_wp_http_referer", "submit_form", "time-type", "repeats", "date",
    "start-date", "end-date", "start-time", "end-time", "user",
})


def _freshen_write_replay(
    event: dict,
    legit_sql_events: list[dict],
    tag: str,
    boilerplate,
) -> dict:
    """Append a fresh suffix to free-text form fields on VPEV POST write replays
    so repeated INSERT/UPDATE probes do not self-collide with the legit baseline write."""
    has_write = any(
        classify_operation(event_sql(ev), boilerplate) == "WRITE"
        and event_sql(ev).lstrip().upper().startswith(("INSERT", "UPDATE"))
        for ev in legit_sql_events
    )
    if not has_write:
        return event
    form = event.get("form_params")
    if not isinstance(form, dict) or not form:
        return event
    event = deepcopy(event)
    new_form = dict(event["form_params"])
    for key, val in list(new_form.items()):
        low_key = key.lower()
        if (
            low_key in _NON_FRESHEN_KEYS
            or low_key.startswith(("old_", "original_"))
            or not isinstance(val, str)
        ):
            continue
        stripped = val.strip()
        if (
            len(stripped) < 6
            or stripped.isdigit()
            or stripped.startswith(("/", "http://", "https://"))
            or re.match(r"^\d{4}-\d{2}-\d{2}", stripped)
        ):
            continue
        if "@" in stripped and " " not in stripped:
            local, domain = stripped.split("@", 1)
            new_form[key] = f"{local}_{tag}@{domain}"
        else:
            new_form[key] = f"{stripped}_{tag}"
    event["form_params"] = new_form
    return event


def _exempt_discovered_public(category: str | None, public_resources: list[str] | tuple[str, ...]) -> bool:
    """Non-public role-exclusive endpoints manage entities that may also appear
    on public landing pages; keep automatic landing-page value filtering for
    shared, observed, parameter-constrained, and public-surface routes."""
    return category == "role_exclusive" and not public_resources


def _clean_http(record: dict) -> dict:
    return {
        k: v
        for k, v in record.items()
        if k not in {"sql_events", "_spec", "_upload_files"}
    }


# --- trace analysis helpers ---------------------------------------------


def _record_context(record: dict, special_para, boilerplate) -> tuple[tuple, dict, dict]:
    """Return (endpoint, channels[(key,value)->{channel}], bindings[value]->{(table,col)})."""
    channels: dict[tuple[str, str], set[str]] = defaultdict(set)
    for channel, key, value in parameters(record):
        channels[(key, value)].add(channel)
    bindings: dict[str, set[tuple[str, str]]] = defaultdict(set)
    endpoint_values: set[str] = set()
    for event in record.get("sql_events") or ():
        sql = event_sql(event)
        if classify_operation(sql, boilerplate) not in {"READ", "WRITE"}:
            continue
        for binding in extract_bindings(sql):
            if binding.table in boilerplate:
                continue
            endpoint_values.add(binding.value)
            # Values written via UPDATE ... SET are payload updates, not
            # identifiers selecting a target row (avoids self-settings FPs).
            if str(getattr(binding, "clause", "")).upper() == "SET":
                continue
            bindings[binding.value].add((binding.table, binding.column))
    ep = _endpoint(record, special_para, endpoint_values)
    return ep, channels, bindings


def _associations_with_records(trace: list[dict], special_para, boilerplate):
    """link -> value -> list of (record, record_index, channel, key)."""
    observed: dict[tuple, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for ridx, record in enumerate(trace):
        ep, channels, bindings = _record_context(record, special_para, boilerplate)
        for (key, value), sources in channels.items():
            for table, column in bindings.get(value, ()):
                if table in boilerplate:
                    continue
                for source in sources:
                    link = (ep, source, key, table, column)
                    observed[link][value].append((record, ridx, source, key))
    return observed


def _endpoint_of(record: dict, special_para, boilerplate) -> tuple:
    return _record_context(record, special_para, boilerplate)[0]


def _skip_endpoint(endpoint: tuple, skip_paths) -> bool:
    method, path = endpoint
    text = path.lower()
    return any(token.lower() in text for token in skip_paths)



_PUBLIC_SIDE_EFFECT = re.compile(
    r"(?:logout|delete|remove|reset|confirm|activate|approve|modifica|update|edit|"
    r"add|upload|import|register|login|signin|signout|setup|install)",
    re.I,
)

_CRAWL_STATIC = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|"
    r"pdf|zip|gz|tar|mp3|mp4|avi|webm|json|xml|txt)(?:$)",
    re.I,
)
_CRAWL_ANCHOR = re.compile(
    r"<a\b[^>]*?\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
    re.I,
)
_CRAWL_DYNAMIC_SEGMENT = re.compile(
    r"^(?:[+-]?\d+(?:\.\d+)?|[0-9a-f]{8,}|"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.I,
)


def _crawl_links(response: requests.Response, base_url: str, prefix: str = "/") -> list[str]:
    """Extract safe, static navigational links from a 2xx HTML response.

    The crawler deliberately stays on plain navigation/index GET routes:
    side-effect paths, static assets, query URLs and paths containing dynamic
    object identifiers are skipped so crawling discovers menu/shared pages
    without mining or mutating per-object resources.
    """
    if not (200 <= response.status_code < 300):
        return []
    content_type = (response.headers.get("Content-Type") or "").lower()
    if "text/html" not in content_type:
        return []
    base = response.url or response.request.url or base_url
    base_parts = urlsplit(base_url)
    prefix = prefix or "/"
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    links: list[str] = []
    seen: set[str] = set()
    for match in _CRAWL_ANCHOR.finditer(response.text or ""):
        raw = html_lib.unescape(match.group(1) if match.group(1) is not None else match.group(2) or "")
        raw = raw.strip()
        if not raw or raw.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
            continue
        url = urljoin(base, raw)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or parts.netloc != base_parts.netloc:
            continue
        path = parts.path or "/"
        if not path.startswith(prefix):
            continue
        if _CRAWL_STATIC.search(path) or _PUBLIC_SIDE_EFFECT.search(path):
            continue
        if parts.query:
            continue
        segments = [unquote(seg) for seg in path.split("/") if seg]
        if any(_CRAWL_DYNAMIC_SEGMENT.match(seg) for seg in segments):
            continue
        cleaned = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        key = canonical_url(cleaned)
        if key in seen:
            continue
        seen.add(key)
        links.append(cleaned)
    return links


def _public_prefix(actors: list[dict], base_url: str = "") -> str:
    homes: list[str] = []
    paths = []
    for actor in actors:
        for spec in actor.get("requests") or []:
            if (spec.get("method") or "GET").upper() != "GET":
                continue
            raw = spec.get("path") or spec.get("url") or "/"
            path = urlsplit(raw).path if str(raw).startswith(("http://", "https://")) else str(raw)
            paths.append("/" + path.split("?", 1)[0].lstrip("/"))
        home = actor.get("home", actor.get("homepage", actor.get("home_url")))
        if isinstance(home, str):
            home = [home]
        for raw in home or []:
            raw = str(raw)
            if raw.startswith(("http://", "https://")):
                homes.append(raw)
            elif base_url:
                homes.append(_join_url(base_url, raw))
    if homes and base_url:
        scope = _auto_scope_prefix(homes, base_url)
        if scope and scope != "/":
            return scope
    if not paths:
        return "/"
    prefix = posixpath.commonpath(paths) if len(paths) > 1 else paths[0]
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    if all(not path.endswith("/") for path in paths) and prefix == paths[0]:
        prefix = posixpath.dirname(prefix)
    if not prefix.endswith("/"):
        prefix += "/"
    return prefix


def _attacker_endpoint_response_values(
    actor_records: dict,
    actor_name: str,
    method: str,
    url: str,
    special_para,
    base_url: str,
    cache: dict | None = None,
) -> set[str]:
    """Values the attacker already saw on a benign crawl of this endpoint.

    Only collection/shared read pages without concrete resource IDs are
    considered, so per-object endpoints that were already exploitable in
    the crawl keep their disclosure evidence.
    """
    method = method.upper()
    if method not in {"GET", "HEAD"}:
        return set()
    pseudo = {"url": url, "method": method}
    if _resource_refs(pseudo, special_para):
        return set()
    ep = _endpoint(pseudo, special_para)
    cache_key = (actor_name, ep)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    values: set[str] = set()
    for record in actor_records.get(actor_name, []):
        if str(record.get("method") or "GET").upper() != method:
            continue
        if _endpoint(record, special_para) != ep:
            continue
        try:
            status = int(record.get("status_code") or 0)
        except (TypeError, ValueError):
            continue
        if not (200 <= status < 300) or record.get("is_binary"):
            continue
        body = record.get("response_text_preview") or ""
        if body:
            values.update(_html_text_values(body, base_url))
    if cache is not None:
        cache[cache_key] = values
    return values


def _html_text_values(body: str, base_url: str = "") -> set[str]:
    """Visible text and link/attribute values from an HTML response."""
    values: set[str] = set()
    if not body:
        return values
    try:
        soup = BeautifulSoup(body, "html.parser")
    except Exception:
        return values
    for text in soup.stripped_strings:
        cleaned = html_lib.unescape(str(text)).strip()
        if len(cleaned) >= 3:
            values.add(cleaned)
            for token in re.findall(r"[A-Za-z0-9_@.\-]{3,}", cleaned):
                values.add(token)
    for tag in soup.find_all(True):
        for attr in ("href", "value", "title", "alt", "src"):
            raw = tag.get(attr)
            if not isinstance(raw, str):
                continue
            raw = html_lib.unescape(raw).strip()
            if not raw:
                continue
            values.add(raw)
            if attr in {"href", "src"}:
                try:
                    values.add(urljoin(base_url or "", raw))
                except Exception:
                    pass
                for part in urlsplit(raw).path.split("/"):
                    if len(part) >= 3:
                        values.add(part)
    raw_text = html_lib.unescape(body)
    for match in re.findall(r"[A-Za-z0-9_@.,:/\-]{3,}", raw_text):
        values.add(match)
        for part in match.split("/"):
            if len(part) >= 3:
                values.add(part)
    return values


_FEEDBACK_LOGIN_ERROR = re.compile(
    r"(?:^|[/?&._=#-])"
    r"(?:login|logon|signin|sign-in|sign_in|logout|signout|sign-out|"
    r"auth|error|denied|forbidden|unauthori[sz]ed|permissiondenied|"
    r"access[_-]?denied|not[_-]?found)"
    r"(?:$|[/?&._=#-])",
    re.I,
)
_FEEDBACK_STATIC = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|"
    r"pdf|zip|gz|tar|mp3|mp4|avi|webm)(?:$)",
    re.I,
)
_FEEDBACK_WRITE_ACTION = re.compile(
    r"(?:^|[/?&._=#-])"
    r"(?:delete\w*|remove\w*|destroy\w*|drop\w*|trash\w*|purge\w*|cancel\w*)"
    r"(?:$|[/?&._=#-])",
    re.I,
)
_FEEDBACK_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_feedback_write_plan(plan: dict) -> bool:
    """Whether a plan is a write attack eligible for feedback verification.

    All write-method requests qualify, plus GET requests whose URL/action is a
    delete/write mutation (classic GET delete endpoints).
    """
    method = str(
        plan.get("method")
        or (plan.get("attack_http") or {}).get("method")
        or (plan.get("legit_record") or {}).get("method")
        or "GET"
    ).upper()
    if method in _FEEDBACK_WRITE_METHODS:
        return True
    if method in {"GET", "HEAD"}:
        text = " ".join(
            str(part or "")
            for part in (
                plan.get("mutated_url"),
                (plan.get("legit_record") or {}).get("url"),
                (plan.get("attack_http") or {}).get("url"),
                (plan.get("legit_record") or {}).get("rel_path"),
            )
        )
        return bool(_FEEDBACK_WRITE_ACTION.search(text))
    return False


def _record_location(record: dict):
    value = record.get("location")
    if value:
        return str(value)
    headers = record.get("response_headers") or record.get("headers") or {}
    if isinstance(headers, Mapping):
        for key, val in headers.items():
            if str(key).lower() == "location":
                return str(val)
    return None


def _same_origin(base_url: str, url: str) -> bool:
    base = urlsplit(base_url or "")
    other = urlsplit(url or "")
    return (
        other.scheme in {"http", "https"}
        and base.netloc
        and other.netloc.lower() == base.netloc.lower()
    )


def _feedback_login_error(url: str) -> bool:
    parts = urlsplit(url or "")
    return bool(_FEEDBACK_LOGIN_ERROR.search((parts.path or "") + "?" + (parts.query or "")))


def _record_body(record: dict) -> str:
    for name in ("response_text_preview", "response_body", "body", "response_text", "text"):
        value = record.get(name)
        if value is not None:
            if isinstance(value, bytes):
                return value.decode("utf-8", "replace")
            return str(value)
    return ""


def _record_is_html(record: dict) -> bool:
    content_type = str(record.get("content_type") or "").lower()
    if "html" in content_type:
        return True
    body = _record_body(record).lstrip().lower()
    return (
        body.startswith("<!doctype html")
        or body.startswith("<html")
        or "<body" in body[:4000]
        or "<form" in body[:8000]
        or "<a " in body[:8000]
    )


def _feedback_endpoint_key(url: str, special_para) -> str:
    return normalize_path(str(url or ""), special_para)


def _redirect_feedback_page(legit_record: dict, base_url: str):
    try:
        status = int(legit_record.get("status_code") or 0)
    except (TypeError, ValueError):
        return None
    if not (300 <= status < 400):
        return None
    location = _record_location(legit_record)
    if not location:
        return None
    base = str(legit_record.get("url") or base_url or "")
    resolved = urljoin(base, location)
    if not _same_origin(base_url, resolved):
        return None
    if _feedback_login_error(resolved):
        return None
    if _FEEDBACK_STATIC.search(urlsplit(resolved).path or ""):
        return None
    return resolved


def _form_host_feedback_page(plan: dict, records: list[dict], base_url: str, special_para):
    legit_record = plan.get("legit_record") or {}
    write_url = str(legit_record.get("url") or plan.get("mutated_url") or "")
    if not write_url:
        return None
    write_method = str(
        plan.get("method") or legit_record.get("method") or "GET"
    ).upper()
    endpoint_key = _feedback_endpoint_key(write_url, special_para)
    write_path = urlsplit(write_url).path or "/"
    candidates = []
    for idx, record in enumerate(records):
        if str(record.get("method") or "GET").upper() not in {"GET", "HEAD"}:
            continue
        try:
            status = int(record.get("status_code") or 0)
        except (TypeError, ValueError):
            continue
        if not (0 < status < 400):
            continue
        page_url = str(record.get("url") or "")
        if not page_url or not _same_origin(base_url, page_url):
            continue
        if _feedback_login_error(page_url) or _FEEDBACK_STATIC.search(urlsplit(page_url).path or ""):
            continue
        body = _record_body(record)
        if not body:
            continue
        try:
            soup = BeautifulSoup(body, "html.parser")
        except Exception:
            continue
        form_match = False
        link_match = False
        for form in soup.find_all("form"):
            raw_action = form.get("action")
            action_url = (
                page_url
                if raw_action is None or not str(raw_action).strip()
                else urljoin(page_url, str(raw_action).strip())
            )
            if not _same_origin(base_url, action_url):
                continue
            action_key = _feedback_endpoint_key(action_url, special_para)
            action_path = urlsplit(action_url).path or "/"
            form_method = str(form.get("method") or "GET").upper()
            if action_key == endpoint_key or (
                action_path == write_path
                and (form_method == write_method or write_method in _FEEDBACK_WRITE_METHODS)
            ):
                form_match = True
                break
        if not form_match:
            for tag in soup.find_all(["a", "area"]):
                href = tag.get("href")
                if not isinstance(href, str) or not href.strip():
                    continue
                link_url = urljoin(page_url, href.strip())
                if not _same_origin(base_url, link_url):
                    continue
                if _feedback_endpoint_key(link_url, special_para) == endpoint_key:
                    link_match = True
                    break
        if form_match or link_match:
            candidates.append(
                (
                    0 if form_match else 1,
                    0 if status == 200 else 1,
                    0 if _record_is_html(record) else 1,
                    idx,
                    page_url,
                )
            )
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][4]


def _nearest_module_feedback_page(plan: dict, records: list[dict], base_url: str, special_para):
    legit_record = plan.get("legit_record") or {}
    write_url = str(legit_record.get("url") or plan.get("mutated_url") or "")
    write_path = urlsplit(write_url).path or "/"
    write_segments = [seg for seg in write_path.split("/") if seg]
    write_dir = posixpath.dirname(write_path)
    candidates = []
    for idx, record in enumerate(records):
        if str(record.get("method") or "GET").upper() not in {"GET", "HEAD"}:
            continue
        try:
            status = int(record.get("status_code") or 0)
        except (TypeError, ValueError):
            continue
        if not (0 < status < 400):
            continue
        page_url = str(record.get("url") or "")
        if not page_url or not _same_origin(base_url, page_url):
            continue
        path = urlsplit(page_url).path or "/"
        if _feedback_login_error(page_url) or _FEEDBACK_STATIC.search(path):
            continue
        if not _record_body(record) or not _record_is_html(record):
            continue
        segments = [seg for seg in path.split("/") if seg]
        common = 0
        for left, right in zip(write_segments, segments):
            if left == right:
                common += 1
            else:
                break
        candidate_dir = posixpath.dirname(path)
        same_dir = candidate_dir == write_dir
        ancestor = write_path.startswith(path.rstrip("/") + "/")
        score = (
            0 if status == 200 else 1,
            0 if (same_dir or ancestor) else 1,
            -common,
            len(segments),
            idx,
        )
        candidates.append((score, page_url))
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][1]


def resolve_feedback_page(plan: dict, actor_records, base_url: str, special_para=SPECIAL_PARA):
    """Black-box feedback-page resolver over the legit actor's HTTP crawl trace.

    Priority 1: redirect ``Location`` target of the legitimate request.
    Priority 2: crawled GET page whose form action/link targets the write endpoint.
    Priority 3: nearest same-module/directory GET page in the actor's crawl trace.
    """
    legit_record = plan.get("legit_record") or {}
    actor = str(plan.get("legit_actor") or "")
    if isinstance(actor_records, Mapping):
        records = list(actor_records.get(actor, ()) or ())
    else:
        records = list(actor_records or ())
    url = _redirect_feedback_page(legit_record, base_url)
    if url:
        return url, "redirect_location"
    url = _form_host_feedback_page(plan, records, base_url, special_para)
    if url:
        return url, "form_host"
    url = _nearest_module_feedback_page(plan, records, base_url, special_para)
    if url:
        return url, "nearest_module"
    return None, "unmapped"


def _feedback_snapshot(response: requests.Response) -> dict:
    text = response.text or ""
    return {
        "method": getattr(response.request, "method", "GET") or "GET",
        "url": response.url,
        "status_code": response.status_code,
        "location": response.headers.get("Location"),
        "content_type": response.headers.get("Content-Type", ""),
        "response_headers": dict(response.headers),
        "response_text_preview": text[:65536],
        "response_length": len(text),
        "is_binary": False,
    }


def _fetch_feedback_snapshot(target, session, url: str):
    try:
        response = session.get(url, allow_redirects=True, timeout=target.timeout)
    except Exception as exc:
        print(f"[live] feedback fetch failed for {url}: {exc}", flush=True)
        return None
    return _feedback_snapshot(response)


def discover_public_surface(
    config: dict,
    *,
    values_sink: set[str] | None = None,
    bodies_sink: list[str] | None = None,
) -> set[str]:
    """Crawl links from unauthenticated 2xx pages and return canonical public URLs."""
    target_cfg = config.get("target") or {}
    base_url = str(target_cfg.get("base_url") or "").rstrip("/")
    if not base_url:
        return set()
    surface_cfg = config.get("public_surface") or {}
    if surface_cfg.get("enabled", True) is False:
        return set()
    depth = int(surface_cfg.get("depth", 2))
    max_pages = int(surface_cfg.get("max_pages", 80))
    timeout = float(target_cfg.get("timeout_s", 20))

    actors = config.get("actors") or []
    prefix = _public_prefix(actors, base_url)
    starts = {base_url + "/", base_url + prefix}
    # When every actor shares the same directory-index homepage (e.g.
    # ``/JsForum/forum/index.jsp``) seed its directory alias as well.
    actor_index_homes = []
    for actor in actors:
        paths = [
            urlsplit(url).path or "/" for url in _home_urls(actor, base_url)
        ]
        index = [
            path for path in paths
            if re.search(r"/index\.(?:php|jsp|html?)$", path, re.I)
        ]
        actor_index_homes.append(index[0] if len(index) == 1 and len(paths) == 1 else None)
    if actor_index_homes and all(actor_index_homes) and len(set(actor_index_homes)) == 1:
        starts.add(base_url + _public_path_key(actor_index_homes[0]))
    session = requests.Session()
    session.trust_env = False
    proxy = target_cfg.get("http_proxy")
    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})
    session.headers.update({"Accept-Encoding": "identity", "User-Agent": "DHSA-v2-PublicSurface/1.0"})

    base_netloc = urlsplit(base_url).netloc
    seen: set[str] = set()
    public: set[str] = set()

    def fetch(url):
        """GET following same-origin redirects; return (final_url, response)."""
        current = url
        for _ in range(5):
            try:
                response = session.get(current, allow_redirects=False, timeout=timeout)
            except Exception:
                return None, None
            location = response.headers.get("Location")
            if 300 <= response.status_code < 400 and location:
                nxt = urljoin(current, location)
                parts = urlsplit(nxt)
                if parts.scheme not in ("http", "https") or parts.netloc != base_netloc:
                    return current, response
                current = canonical_url(nxt)
                continue
            return current, response
        return current, response

    queue: list[tuple[str, int]] = [(url, 0) for url in sorted(starts)]
    while queue and len(seen) < max_pages:
        url, link_depth = queue.pop(0)
        key = canonical_url(url)
        if key in seen:
            continue
        seen.add(key)
        final_url, response = fetch(key)
        if response is None:
            continue
        if not (200 <= response.status_code < 300):
            continue
        if "text/html" not in (response.headers.get("Content-Type") or "").lower():
            continue
        final_key = canonical_url(final_url or key)
        seen.add(final_key)
        public.add(final_key)
        if link_depth == 0:
            if values_sink is not None:
                values_sink.update(_html_text_values(response.text, final_key))
            if bodies_sink is not None:
                bodies_sink.append(response.text)
        for raw_href in re.findall(r'(?:href|src)\s*=\s*["\']([^"\']+)["\']', response.text, re.I):
            href = html_lib.unescape(raw_href).strip()
            if href.startswith(("mailto:", "javascript:", "#")):
                continue
            linked = urljoin(final_key, href)
            parts = urlsplit(linked)
            if parts.scheme not in ("http", "https") or parts.netloc != base_netloc:
                continue
            if prefix != "/" and not parts.path.startswith(prefix):
                continue
            if _CRAWL_STATIC.search(parts.path):
                # Static assets are not HTML public resources; skipping them
                # keeps the bounded page budget for reachable HTML pages.
                continue
            linked_key = canonical_url(linked)
            public.add(linked_key)
            if (
                link_depth < depth
                and not _PUBLIC_SIDE_EFFECT.search(parts.path)
                and linked_key not in seen
            ):
                queue.append((linked_key, link_depth + 1))
    return public


# --- main live pipeline ---------------------------------------------------


def load_live_labels(config_path: Path | None) -> dict[str, Any]:
    """Load external evaluation metadata (ground truth) for a live target config.

    A target config lives at ``<dataset>/targets/<target>.json`` and its ground
    truth at ``<dataset>/ground_truth/<target>.json``.  The legacy
    ``<config_dir>/labels/<stem>.json`` layout is still accepted.
    """
    if config_path is None:
        return {}
    candidates = [
        config_path.parent.parent / "ground_truth" / f"{config_path.stem}.json",
        config_path.parent / "labels" / f"{config_path.stem}.json",
    ]
    for path in candidates:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def run_live_pipeline(
    config: dict,
    *,
    base_dir: Path | None = None,
    config_path: Path | None = None,
    collect_only: bool = False,
    reuse_crawl_dir: Path | None = None,
) -> dict[str, Any]:
    from .pipeline import _evaluate_suite, render_markdown, oracle_sha256

    if not config.get("name"):
        raise ValueError("Live config requires a name")
    actors = config.get("actors") or []
    if not actors:
        raise ValueError("Live config requires a non-empty actors list")
    actor_by_name = {}
    for actor in actors:
        if not actor.get("name"):
            raise ValueError("Each actor requires a name")
        if actor["name"] in actor_by_name:
            raise ValueError(f"Duplicate actor name: {actor['name']}")
        actor.setdefault("role", actor["name"])
        actor.setdefault("level", 0)
        is_guest = actor["name"].lower() == "guest" or str(actor.get("role", "")).lower() == "guest"
        if not is_guest and not actor.get("login") and not actor.get("cookie"):
            raise ValueError(
                f"Non-guest actor '{actor['name']}' requires a login/cookie configuration"
            )
        actor_by_name[actor["name"]] = actor

    matcher_cfg = config.get("matcher") or {}
    if config.get("boilerplate_tables") is not None:
        boilerplate = frozenset(t.lower() for t in config["boilerplate_tables"])
    else:
        boilerplate = BOILERPLATE_TABLES | frozenset(
            t.lower() for t in (config.get("extra_boilerplate_tables") or [])
        )
    special_para = frozenset(config.get("special_para") or SPECIAL_PARA)
    attack_cfg = config.get("attack") or {}
    skip_paths = attack_cfg.get("skip_paths") or DEFAULT_SKIP_PATHS
    allowed_methods = {m.upper() for m in (attack_cfg.get("methods") or ["GET", "POST", "PUT", "PATCH", "DELETE"])}
    resource_inference_enabled = bool(attack_cfg.get("resource_inference", True))
    capture_feedback = bool(attack_cfg.get("capture_feedback", True))
    attack_csrf = attack_cfg.get("csrf") or []
    raw_max_cases = attack_cfg.get("max_cases", 200)
    max_cases = None if raw_max_cases is None or int(raw_max_cases) <= 0 else int(raw_max_cases)

    target = LiveTarget(config, base_dir)
    output_dir = _resolve(config.get("output_dir", "results"), base_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    db_spec = _database_spec(config)
    snapshot_dir = Path(reuse_crawl_dir).resolve() if reuse_crawl_dir is not None else output_dir
    backup_path = None
    if db_spec:
        backup_path = snapshot_dir / "db_backup.sql"
        if reuse_crawl_dir is None:
            backup_database(db_spec, backup_path)
            print(
                f"[live] database backup: {db_spec['name']} -> {backup_path}",
                flush=True,
            )
    external_eval = load_live_labels(config_path)
    ground_truth_ids = config.get("ground_truth_ids") or external_eval.get("ground_truth_ids") or {}
    uncovered_ground_truth = (
        config.get("uncovered_ground_truth") or external_eval.get("uncovered_ground_truth") or []
    )
    external_own_values = external_eval.get("own_values") or {}
    for actor in actors:
        if not actor.get("own_values") and external_own_values.get(actor["name"]):
            actor["own_values"] = list(external_own_values[actor["name"]])

    crawl_seconds = 0.0
    per_actor_crawl: dict[str, dict] = {}
    discovered_public_values: set[str] = set()
    discovered_public_bodies: list[str] = []
    if reuse_crawl_dir is not None:
        reuse_traces = snapshot_dir / "traces"
        actor_records = json.loads((reuse_traces / "actor_records.json").read_text(encoding="utf-8"))
        crawl_meta = json.loads((reuse_traces / "crawl_meta.json").read_text(encoding="utf-8"))
        public_surface = set(crawl_meta.get("public_surface") or ())
        discovered_public_values = {
            str(v) for v in (crawl_meta.get("public_values") or ()) if str(v).strip()
        }
        discovered_public_bodies = [
            str(v) for v in (crawl_meta.get("public_bodies") or ()) if str(v)
        ]
        actor_stats = crawl_meta.get("actor_stats") or {}
        crawl_seconds = float(crawl_meta.get("crawl_seconds", 0.0))
        per_actor_crawl = crawl_meta.get("per_actor") or {}
        if backup_path and backup_path.exists():
            restore_database(db_spec, backup_path)
            target.sessions.clear()
        print(
            f"[live] reused crawl traces from {snapshot_dir} (crawl={crawl_seconds:.3f}s)",
            flush=True,
        )
    else:
        public_surface = discover_public_surface(
            config,
            values_sink=discovered_public_values,
            bodies_sink=discovered_public_bodies,
        )
        if backup_path:
            restore_database(db_spec, backup_path)
            target.sessions.clear()

        print(f"[live] collecting traces from {target.base_url}", flush=True)
        actor_results = {}
        actor_records = {}
        actor_stats = {}
        for actor in actors:
            if backup_path:
                restore_database(db_spec, backup_path)
                target.sessions.clear()
            else:
                target.sessions.pop(actor["name"], None)
            t0 = time.perf_counter()
            result = target.collect(actor)
            elapsed = time.perf_counter() - t0
            crawl_seconds += elapsed
            if backup_path:
                backup_database(db_spec, output_dir / f"db_after_{actor['name']}.sql")
                restore_database(db_spec, backup_path)
                target.sessions.clear()
            actor_results[actor["name"]] = result
            actor_records[actor["name"]] = result["records"]
            pairs = sum(len(r["sql_events"]) for r in result["records"])
            matched_ids = {
                sql.get("sql_id")
                for record in result["records"]
                for sql in record["sql_events"]
            }
            per_actor_crawl[actor["name"]] = {
                "seconds": round(elapsed, 3),
                "requests": len(result["records"]),
                "urls": len({r.get("url") for r in result["records"] if r.get("url")}),
                "crawled_pages": int(result.get("crawled_pages", 0)),
                "crawled_forms": int(result.get("crawled_forms", 0)),
            }
            actor_stats[actor["name"]] = {
                "source": "live_proxy",
                "requests": len(result["records"]),
                "crawled_requests": int(result.get("crawled_requests", 0)),
                "matched_pairs": pairs,
                "unattributed_sql": sum(
                    1 for event in result["raw_sql"] if event.get("sql_id") not in matched_ids
                ),
                "ambiguous_sql": 0,
            }
            for err in result["errors"]:
                print(f"[live] warning: {actor['name']} request #{err['index']} failed: {err['error']}", flush=True)
            print(
                f"[live] {actor['name']}: {len(result['records'])} HTTP, {pairs} matched SQL ({elapsed:.2f}s)",
                flush=True,
            )

        # Save raw actor traces for auditing / offline replay / two-phase ablation.
        traces_dir = output_dir / "traces"
        traces_dir.mkdir(parents=True, exist_ok=True)
        for name, result in actor_results.items():
            hp = traces_dir / f"{name}_http.jsonl"
            mp = traces_dir / f"{name}_mysql.jsonl"
            tp = traces_dir / f"{name}_truth.json"
            with hp.open("w", encoding="utf-8") as fh:
                for record in result["records"]:
                    # keep original proxy event fields; drop internal helper keys
                    clean = {k: v for k, v in record.items() if k not in {"sql_events", "_spec"}}
                    fh.write(json.dumps(clean, ensure_ascii=False) + "\n")
            with mp.open("w", encoding="utf-8") as fh:
                for event in result["raw_sql"]:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            truth = [
                [record["req_id"], sql["sql_id"]]
                for record in result["records"]
                for sql in record["sql_events"]
            ]
            tp.write_text(json.dumps(truth, ensure_ascii=False, indent=2), encoding="utf-8")
        (traces_dir / "actor_records.json").write_text(
            json.dumps(_plain(actor_records), ensure_ascii=False), encoding="utf-8"
        )
        all_urls = sorted({
            record.get("url")
            for recs in actor_records.values()
            for record in recs
            if record.get("url")
        })
        crawl_meta = {
            "crawl_seconds": round(crawl_seconds, 3),
            "requests": sum(len(recs) for recs in actor_records.values()),
            "captured_urls": len(all_urls),
            "per_actor": per_actor_crawl,
            "actor_stats": actor_stats,
            "public_surface": sorted(public_surface),
            "public_values": sorted(discovered_public_values),
            "public_bodies": discovered_public_bodies,
        }
        (traces_dir / "crawl_meta.json").write_text(
            json.dumps(crawl_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        if collect_only:
            return crawl_meta

    # Stage 2: URL dedup over collected URLs.
    urls = [
        record.get("url")
        for records in actor_records.values()
        for record in records
        if record.get("url")
    ]
    report: dict[str, Any] = {
        "name": config.get("name", "DHSA Live Run"),
        "mode": "live",
        "target": {
            "base_url": target.base_url,
            "http_proxy": target.http_proxy,
        },
        "oracle_sha256": oracle_sha256(),
        "stages": {"public_surface": {"discovered_urls": len(public_surface)}},
    }
    report["stages"]["attribution"] = actor_stats
    if urls:
        report["stages"]["url_dedup"] = benchmark_dedup(urls, special_para=special_para)

    # Stage 3: RBP and UBP inference (skipped when ablating sensitive resource inference).
    t_inf_start = time.perf_counter()
    if resource_inference_enabled:
        role_traces: dict[str, list[dict]] = defaultdict(list)
        for actor in actors:
            role_traces[actor["role"]].extend(actor_records[actor["name"]])
        rbp = infer_rbp(
            dict(role_traces),
            filter_zero_sql=bool(config.get("filter_zero_sql", False)),
            special_para=special_para,
            boilerplate_tables=boilerplate,
        )
        report["stages"]["rbp"] = rbp

        # pair specs: list of [a, b] or {"actors": [a, b], "attack_type": "..."}
        pair_specs = config.get("peer_pairs")
        if pair_specs is None:
            names = sorted(actor_by_name)
            pair_specs = [
                [a, b]
                for i, a in enumerate(names)
                for b in names[i + 1 :]
                if actor_by_name[a]["role"] == actor_by_name[b]["role"]
            ]
        pairs = []
        for spec in pair_specs:
            if isinstance(spec, dict):
                pair = spec["actors"]
                override = spec.get("attack_type")
            else:
                pair = spec
                override = None
            if len(pair) != 2 or any(p not in actor_by_name for p in pair):
                raise ValueError(f"Invalid peer pair: {spec}")
            if actor_by_name[pair[0]]["role"] != actor_by_name[pair[1]]["role"]:
                continue
            pairs.append((pair[0], pair[1], override))

        assoc_by_actor = {
            actor["name"]: _associations_with_records(
                actor_records[actor["name"]], special_para, boilerplate
            )
            for actor in actors
        }
        ubp_links: list[dict] = []
        legacy_hits = 0
        pair_details = []
        for a, b, _ in pairs:
            links = infer_ubp(
                actor_records[a],
                actor_records[b],
                special_para=special_para,
                boilerplate_tables=boilerplate,
            )
            ubp_links.extend(links)
            legacy_hits += len(infer_ubp_legacy_hardcoded(actor_records[a])) + len(
                infer_ubp_legacy_hardcoded(actor_records[b])
            )
            pair_details.append(
                {
                    "actors": [a, b],
                    "inferred_count": len(links),
                    "inferred_param_keys": sorted({item["param_key"] for item in links}),
                }
            )
        # De-duplicate report links; keep one per five-tuple.
        unique_links = {}
        for link in ubp_links:
            key = tuple(link["endpoint"]) + (link["channel"], link["param_key"], link["sql_table"], link["sql_column"])
            unique_links[key] = link
        ubp_links = list(unique_links.values())
        report["stages"]["ubp"] = {
            "peer_attribution": {
                name: {
                    "source": "live_proxy",
                    "requests": len(actor_records[name]),
                    "matched_pairs": sum(len(r["sql_events"]) for r in actor_records[name]),
                }
                for name in sorted({p for pair in pairs for p in pair[:2]})
            },
            "inferred_associations": ubp_links,
            "inferred_count": len(ubp_links),
            "inferred_param_keys": sorted({item["param_key"] for item in ubp_links}),
            "legacy_hardcoded_matches": legacy_hits,
            "pairs": pair_details,
        }
    else:
        rbp = {"exclusive": {}, "filtered_out": {}}
        pairs = []
        assoc_by_actor = {}
        report["stages"]["rbp"] = rbp
        report["stages"]["ubp"] = {
            "peer_attribution": {},
            "inferred_associations": [],
            "inferred_count": 0,
            "inferred_param_keys": [],
            "legacy_hardcoded_matches": 0,
            "pairs": [],
        }

    # Stage 4: generate attack plans.
    candidates: dict[str, list[dict]] = defaultdict(list)
    seen_plans: set[tuple] = set()

    def add_plan(plan: dict) -> None:
        key = (
            plan["attack_type"],
            plan["attacker"],
            plan["legit_actor"],
            plan["method"],
            plan["mutated_url"],
            plan["channel"],
            plan["param_key"],
            str(plan["target_value"]),
        )
        if key in seen_plans:
            return
        seen_plans.add(key)
        candidates[plan["category"]].append(plan)

    if not resource_inference_enabled:
        seen_naive: set[tuple] = set()
        for owner_actor in sorted(actors, key=lambda a: (-a["level"], a["name"])):
            owner_records = actor_records[owner_actor["name"]]
            attackers_for_owner = [
                a
                for a in actors
                if a["name"] != owner_actor["name"] and a["level"] <= owner_actor["level"]
            ]
            attacker_specs: list[tuple[str, str]] = [
                (
                    a["name"],
                    "HPEV"
                    if (a["role"] == owner_actor["role"] or a["level"] == owner_actor["level"])
                    else "VPEV",
                )
                for a in attackers_for_owner
            ]
            for source in owner_records:
                method = (source.get("method") or "GET").upper()
                if method not in allowed_methods:
                    continue
                ep = _endpoint(source, special_para)
                if _skip_endpoint(ep, skip_paths):
                    continue
                url = source.get("url") or ""
                body_sig = json.dumps(
                    source.get("form_params") or source.get("json_body") or "",
                    sort_keys=True,
                    ensure_ascii=False,
                )
                for attacker_name, attack_type in attacker_specs:
                    dedup_key = (attacker_name, method, canonical_url(url), body_sig)
                    if dedup_key in seen_naive:
                        continue
                    seen_naive.add(dedup_key)
                    candidates["naive_cross_actor_replay"].append(
                        {
                            "attack_type": attack_type,
                            "category": "naive_cross_actor_replay",
                            "attacker": attacker_name,
                            "legit_actor": owner_actor["name"],
                            "legit_record": source,
                            "attacker_record": None,
                            "mutation": None,
                            "method": method,
                            "mutated_url": url,
                            "channel": "",
                            "param_key": "",
                            "target_value": "",
                            "target_params": {},
                        }
                    )

    identity_by_actor = {
        actor["name"]: _actor_identity_values(
            actor,
            actor_records[actor["name"]],
            target.login_identity.get(actor["name"], set()),
        )
        for actor in actors
    }
    scoped_resources_by_actor = {
        name: _attacker_scoped_resources(actor_records[name], identity_by_actor[name])
        for name in actor_by_name
    }

    def _refs_scoped(attacker_name: str, record: dict) -> bool:
        scoped = scoped_resources_by_actor[attacker_name]
        return any(
            _scoped_has(scoped, kind, value)
            for kind, value in _resource_refs(record, special_para)
        )

    # 4a. VPEV: replay role-exclusive endpoints with lower-privilege actors.
    exclusive = rbp.get("exclusive", {}) if resource_inference_enabled else {}
    for owner_role, endpoints in exclusive.items():
        owner_actors = [a for a in actors if a["role"] == owner_role]
        for endpoint in endpoints:
            if _skip_endpoint(endpoint, skip_paths):
                continue
            if endpoint[0] not in allowed_methods:
                continue
            source = None
            owner_actor = None
            fallback = None
            for candidate_actor in owner_actors:
                for record in actor_records[candidate_actor["name"]]:
                    if _endpoint(record, special_para) != endpoint:
                        continue
                    if fallback is None:
                        fallback = (record, candidate_actor)
                    if not _method_override_only(record):
                        source = record
                        owner_actor = candidate_actor
                        break
                if source is not None:
                    break
            if source is None and fallback is not None:
                source, owner_actor = fallback
            if source is None:
                continue
            for attacker in actors:
                if attacker["name"] == owner_actor["name"]:
                    continue
                if attacker["level"] > owner_actor["level"]:
                    continue
                if attacker["role"] == owner_actor["role"]:
                    continue
                if _refs_scoped(attacker["name"], source):
                    # The endpoint addresses a resource the attacker already owns.
                    continue
                add_plan(
                    {
                        "attack_type": "VPEV",
                        "category": "role_exclusive",
                        "attacker": attacker["name"],
                        "legit_actor": owner_actor["name"],
                        "legit_record": source,
                        "attacker_record": None,
                        "mutation": None,
                        "method": source.get("method", "GET").upper(),
                        "mutated_url": source["url"],
                        "channel": "",
                        "param_key": "",
                        "target_value": "",
                        "target_params": {},
                    }
                )
    # 4b. Parameter-constrained attacks from UBP associations.
    for a, b, override in pairs:
        for attacker_name, victim_name in ((a, b), (b, a)):
            attacker = actor_by_name[attacker_name]
            victim = actor_by_name[victim_name]
            if attacker["level"] > victim["level"]:
                continue
            if override:
                attack_type = override
            else:
                attack_type = "VPEV" if attacker["level"] < victim["level"] else "HPEV"
            attacker_assoc = assoc_by_actor[attacker_name]
            victim_assoc = assoc_by_actor[victim_name]
            for link in sorted(set(attacker_assoc) & set(victim_assoc), key=str):
                endpoint, channel, param_key, table, column = link
                if _skip_endpoint(endpoint, skip_paths):
                    continue
                if endpoint[0] not in allowed_methods:
                    continue
                attacker_values = set(attacker_assoc[link])
                victim_values = set(victim_assoc[link])
                targets = sorted(victim_values - attacker_values)
                if not targets:
                    continue
                # locate an attacker-owned record containing this channel parameter
                attacker_candidates = []
                for value, entries in attacker_assoc[link].items():
                    for record, ridx, ch, key in entries:
                        if ch == channel and key == param_key:
                            attacker_candidates.append((record, value))
                if not attacker_candidates:
                    continue
                attacker_record, attacker_value = attacker_candidates[0]
                for target_value in targets:
                    entries = victim_assoc[link].get(target_value) or []
                    if not entries:
                        continue
                    legit_record = entries[0][0]
                    if legit_record is attacker_record:
                        continue
                    mutation = (channel, param_key, str(target_value))
                    mutated = _mutate_event(attacker_record, mutation)
                    add_plan(
                        {
                            "attack_type": attack_type,
                            "category": "parameter_constrained",
                            "attacker": attacker_name,
                            "legit_actor": victim_name,
                            "legit_record": legit_record,
                            "attacker_record": attacker_record,
                            "mutation": mutation,
                            "method": attacker_record.get("method", "GET").upper(),
                            "mutated_url": mutated["url"],
                            "channel": channel,
                            "param_key": param_key,
                            "target_value": str(target_value),
                            "target_params": {column: str(target_value)},
                            "sql_table": table,
                            "sql_column": column,
                        }
                    )

    # 4c. Cross-role replay on shared routes: lower/equal actors that already
    # reach the same route as a higher/other-role actor may still perform an
    # action the privileged actor's request expresses.
    home_keys_by_actor = {
        actor["name"]: {
            _home_endpoint_key(url) for url in _home_urls(actor, target.base_url)
        }
        for actor in actors
    }
    home_bootstrap_sql_by_actor: dict[str, set[str]] = {}
    for name, recs in actor_records.items():
        hkeys = home_keys_by_actor.get(name, set())
        hsql: set[str] = set()
        for rec in recs:
            if (
                str(rec.get("method") or "GET").upper() in {"GET", "HEAD"}
                and 200 <= int(rec.get("status_code") or 0) < 300
                and _home_endpoint_key(rec.get("url") or "") in hkeys
            ):
                for ev in rec.get("sql_events") or ():
                    sql_txt = event_sql(ev)
                    if classify_operation(sql_txt, boilerplate) == "READ":
                        hsql.add(re.sub(r"\s+", " ", sql_txt.strip()).lower())
        home_bootstrap_sql_by_actor[name] = hsql
    for owner_actor in (sorted(actors, key=lambda a: -a["level"]) if resource_inference_enabled else ()):
        owner_records = actor_records[owner_actor["name"]]
        owner_by_endpoint: dict[tuple, list[dict]] = defaultdict(list)
        for record in owner_records:
            owner_by_endpoint[_endpoint(record, special_para)].append(record)
        for attacker in actors:
            if attacker["name"] == owner_actor["name"]:
                continue
            if attacker["role"] == owner_actor["role"]:
                continue
            if attacker["level"] >= owner_actor["level"]:
                continue
            attacker_eps = {
                _endpoint(record, special_para)
                for record in actor_records[attacker["name"]]
            }
            attacker_identity = identity_by_actor[attacker["name"]]
            attacker_scoped = scoped_resources_by_actor[attacker["name"]]
            shared_homes = (
                home_keys_by_actor[attacker["name"]]
                & home_keys_by_actor[owner_actor["name"]]
            )
            seen_shared = set()
            # A guest/anonymous actor cannot discover logged-in-only pages by
            # crawling; it still replays every distinct URL the authenticated
            # roles expose (unauthenticated-access check).
            guest_replay = attacker["role"] == "guest"
            for source in owner_records:
                ep = _endpoint(source, special_para)
                dedupe_key = canonical_url(source.get("url") or "") if guest_replay else ep
                if dedupe_key in seen_shared or (ep not in attacker_eps and not guest_replay):
                    continue
                if ep in set(rbp.get("exclusive", {}).get(owner_actor["role"], ())):
                    continue
                if _skip_endpoint(ep, skip_paths):
                    continue
                if ep[0] not in allowed_methods:
                    continue
                if (
                    ep[0] in {"GET", "HEAD"}
                    and _home_endpoint_key(source.get("url") or "") in shared_homes
                ):
                    # Replaying an actor's own shared homepage is not an escalation.
                    seen_shared.add(dedupe_key)
                    continue
                if not guest_replay and ep[0] in {"GET", "HEAD"}:
                    if _bootstrap_only_sql(
                        source,
                        home_bootstrap_sql_by_actor.get(attacker["name"], set()),
                        boilerplate,
                    ):
                        # A GET whose SQL merely repeats the actor's own homepage
                        # bootstrap queries performs no new observation.
                        seen_shared.add(dedupe_key)
                        continue
                if not guest_replay:
                    # Resources whose SQL result rows name the attacker as owner,
                    # or whose IDs are linked to the attacker's identity, are not
                    # an escalation target: prefer an owner record for another
                    # resource.
                    endpoint_records = owner_by_endpoint.get(ep) or [source]
                    attacker_owned: set[tuple[str, str]] = set()

                    def _candidate_owned(candidate: dict) -> bool:
                        ids = _resource_identifiers(candidate, special_para)
                        if not ids:
                            return False
                        if _record_owner_values(candidate) & attacker_identity:
                            return True
                        return any(
                            _scoped_has(attacker_scoped, kind, value)
                            for kind, value in _resource_refs(candidate, special_para)
                        )

                    for candidate in endpoint_records:
                        if _candidate_owned(candidate):
                            attacker_owned |= _resource_identifiers(candidate, special_para)
                    if attacker_owned:
                        preferred = next(
                            (
                                candidate
                                for candidate in endpoint_records
                                if not (_resource_identifiers(candidate, special_para) & attacker_owned)
                            ),
                            None,
                        )
                        if preferred is None:
                            seen_shared.add(dedupe_key)
                            continue
                        source = preferred
                seen_shared.add(dedupe_key)
                add_plan(
                    {
                        "attack_type": (
                            "HPEV" if attacker["level"] == owner_actor["level"] else "VPEV"
                        ),
                        "category": "shared_route_replay",
                        "attacker": attacker["name"],
                        "legit_actor": owner_actor["name"],
                        "legit_record": source,
                        "attacker_record": None,
                        "mutation": None,
                        "method": source.get("method", "GET").upper(),
                        "mutated_url": source["url"],
                        "channel": "",
                        "param_key": "",
                        "target_value": "",
                        "target_params": {},
                    }
                )

    # 4c'. Attacker-side action replay on shared routes: when the attacker's own
    # recorded request performs the same form action (same action-like fields)
    # as a request the other-role actor made on the same endpoint, the attacker's
    # own record is the replay candidate — it carries the attacker's own resource
    # identifiers (row ids, object ids), which the privileged actor's record does
    # not, and the oracle judges whether the effect is legitimate for the role.
    for owner_actor in (sorted(actors, key=lambda a: -a["level"]) if resource_inference_enabled else ()):
        owner_actions: dict[tuple, list[dict]] = defaultdict(list)
        owner_eps = set()
        for record in actor_records[owner_actor["name"]]:
            ep = _endpoint(record, special_para)
            owner_eps.add(ep)
            sig = _action_signature(record)
            if sig:
                owner_actions[(ep, sig)].append(record)
        if not owner_actions:
            continue
        for attacker in actors:
            if attacker["name"] == owner_actor["name"]:
                continue
            if attacker["role"] == owner_actor["role"]:
                continue
            if attacker["level"] >= owner_actor["level"]:
                continue
            matched: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
            for record in actor_records[attacker["name"]]:
                ep = _endpoint(record, special_para)
                if ep not in owner_eps:
                    continue
                sig = _action_signature(record)
                if not sig:
                    continue
                legit = owner_actions.get((ep, sig))
                if not legit:
                    continue
                if _skip_endpoint(ep, skip_paths) or ep[0] not in allowed_methods:
                    continue
                if _benign_action_variant(sig):
                    # Non-privileged workflow state (e.g. no-change/draft/pending)
                    # is not a privilege escalation.
                    continue
                matched[ep].append((record, legit[0], sig))
            for ep, pairs_for_ep in matched.items():
                # Distinct variants share the endpoint URL; key the plan on the
                # action-like field that varies across them (e.g. a status
                # selector) so each variant survives plan de-duplication.
                control_key = _action_control_key(
                    [sig for _r, _l, sig in pairs_for_ep]
                )
                for record, legit_record, sig in pairs_for_ep:
                    control_values = dict(sig).get(control_key, ())
                    if _benign_control_variant(control_key, control_values):
                        # The attacker's own UI offers this non-privileged
                        # workflow state; it is not a privilege escalation.
                        continue
                    control_value = ",".join(control_values)
                    add_plan(
                        {
                            "attack_type": (
                                "HPEV" if attacker["level"] == owner_actor["level"] else "VPEV"
                            ),
                            "category": "shared_route_replay",
                            "attacker": attacker["name"],
                            "legit_actor": owner_actor["name"],
                            "legit_record": legit_record,
                            "attacker_record": record,
                            "mutation": None,
                            "method": record.get("method", "GET").upper(),
                            "mutated_url": record["url"],
                            "channel": "form",
                            "param_key": control_key,
                            "target_value": control_value,
                            "target_params": {},
                        }
                    )

    # Fair budget: take candidates round-robin across plan categories so a
    # growing generator cannot crowd out later categories at the cap.
    plans: list[dict] = []
    queues = [list(items) for items in candidates.values()]
    positions = [0] * len(queues)
    while (max_cases is None or len(plans) < max_cases) and any(
        pos < len(queue) for pos, queue in zip(positions, queues)
    ):
        for idx, queue in enumerate(queues):
            if max_cases is not None and len(plans) >= max_cases:
                break
            if positions[idx] < len(queue):
                plan = queue[positions[idx]]
                positions[idx] += 1
                plan["scenario"] = f"live_{len(plans) + 1:03d}_{plan['attack_type'].lower()}"
                plans.append(plan)

    raw_attack_vectors = sum(len(items) for items in candidates.values())
    inference_seconds = time.perf_counter() - t_inf_start
    print(
        f"[live] generated {len(plans)} attack plan(s) (raw_candidates={raw_attack_vectors})",
        flush=True,
    )

    # Stage 5: execute attacks and evaluate with frozen oracles.
    t_atk_start = time.perf_counter()
    if backup_path:
        restore_database(db_spec, backup_path)
        target.sessions.clear()
    labels = config.get("labels") or external_eval.get("labels") or {}
    gt_v2 = is_v2(external_eval)
    gt_units = list(external_eval.get("units") or []) if gt_v2 else []
    matched_gt_ids: set[str] = set()
    config_public_values = set(config.get("public_values") or [])
    all_public_values = config_public_values | discovered_public_values
    all_public_page_text = "\n".join(discovered_public_bodies)
    public_surface_keys = {_public_surface_key(u) for u in public_surface}
    table_engines = config.get("table_engines") or {}

    def _visible_sql_values(record: dict) -> set[str]:
        body = record.get("response_text_preview") or record.get("response_body") or ""
        if not body:
            return set()
        body = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        values: set[str] = set()
        for ev in record.get("sql_events") or ():
            for rrow in ev.get("result_rows") or ():
                if not isinstance(rrow, dict):
                    continue
                for value in rrow.values():
                    if value is None:
                        continue
                    text = str(value).strip()
                    if len(text) >= 4 and text in body:
                        values.add(text)
        return values

    home_visible_vals_by_actor: dict[str, set[str]] = {}
    path_resource_vals_by_actor: dict[str, list[tuple]] = {}
    collection_endpoint_visible_vals: dict[tuple[str, tuple], set[str]] = defaultdict(set)
    for name, recs in actor_records.items():
        hkeys = home_keys_by_actor.get(name, set())
        home_vals: set[str] = set()
        path_items: list[tuple] = []
        for rec in recs:
            if str(rec.get("method") or "GET").upper() not in {"GET", "HEAD"}:
                continue
            try:
                status = int(rec.get("status_code") or 0)
            except (TypeError, ValueError):
                continue
            if not (200 <= status < 300):
                continue
            rvals = _visible_sql_values(rec)
            if not rvals:
                continue
            if not _resource_refs(rec, special_para):
                collection_endpoint_visible_vals[
                    (name, _endpoint(rec, special_para))
                ].update(rvals)
            url = rec.get("url") or ""
            if _home_endpoint_key(url) in hkeys:
                home_vals.update(rvals)
            path_items.append(
                (
                    urlsplit(url).path,
                    _endpoint(rec, special_para),
                    _resource_identifiers(rec, special_para),
                    rvals,
                )
            )
        home_visible_vals_by_actor[name] = home_vals
        path_resource_vals_by_actor[name] = path_items

    def own_values_for(name: str, attack_record: dict | None = None) -> set[str]:
        values: set[str] = set()
        actor = actor_by_name.get(name)
        if actor:
            values.update(str(v) for v in (actor.get("own_values") or []))
            login = actor.get("login") or {}
            for field_obj in (login.get("form") or {}, login.get("json") or {}):
                if isinstance(field_obj, dict):
                    for key, value in field_obj.items():
                        if key.lower() in {"password", "passwd", "pwd"}:
                            continue
                        if isinstance(value, (str, int, float)):
                            values.add(str(value).strip())
        for record in actor_records.get(name, []):
            for _, _, value in parameters(record):
                values.add(str(value).strip())
        if attack_record is not None:
            for _, _, value in parameters(attack_record):
                values.add(str(value).strip())
        return {v for v in values if v}

    endpoint_value_cache: dict[tuple[str, tuple], set[str]] = {}
    items = []
    frozen_rows = []
    detections = []
    for plan_idx, plan in enumerate(plans, 1):
        if backup_path:
            restore_database(db_spec, backup_path)
            _restore_crawl_created_state(
                db_spec,
                backup_path,
                snapshot_dir / f"db_after_{plan['attacker']}.sql",
                plan,
                boilerplate,
            )
            target.sessions.clear()
        session = target.login(actor_by_name[plan["attacker"]])
        feedback_url = None
        feedback_source = "unmapped"
        feedback_before = None
        feedback_after = None
        feedback_session = None
        if capture_feedback and _is_feedback_write_plan(plan):
            feedback_url, feedback_source = resolve_feedback_page(
                plan, actor_records, target.base_url, special_para
            )
            legit_actor_name = plan.get("legit_actor")
            if feedback_url and legit_actor_name in actor_by_name:
                try:
                    feedback_session = target.login(actor_by_name[legit_actor_name])
                    feedback_before = _fetch_feedback_snapshot(
                        target, feedback_session, feedback_url
                    )
                except Exception as exc:
                    print(
                        f"[live] feedback setup failed for {plan['scenario']}: {exc}",
                        flush=True,
                    )
                    feedback_session = None
                    feedback_before = None
        try:
            attack_event = plan["attacker_record"] or plan["legit_record"]
            if (
                plan["attack_type"] == "VPEV"
                and plan["mutation"] is None
                and plan["method"] in {"POST", "PUT", "PATCH"}
            ):
                attack_event = _freshen_write_replay(
                    attack_event,
                    list(plan["legit_record"].get("sql_events") or ()),
                    f"r{plan_idx}",
                    boilerplate,
                )
            if attack_csrf and plan["method"] not in {"GET", "HEAD", "OPTIONS"}:
                attack_event = target._apply_event_csrf(session, attack_event, attack_csrf)
            attack_record, raw_sql, _ = target.send_captured(
                session,
                lambda plan=plan, session=session, attack_event=attack_event: target._send_event(
                    session, attack_event, plan["mutation"]
                ),
            )
        except Exception as exc:
            print(f"[live] attack failed for {plan['scenario']}: {exc}", flush=True)
            continue
        if feedback_url and feedback_session is not None and feedback_before is not None:
            feedback_after = _fetch_feedback_snapshot(
                target, feedback_session, feedback_url
            )
        if feedback_before is None or feedback_after is None:
            feedback_before = None
            feedback_after = None
        attack_url = canonical_url(plan["mutated_url"])
        public_resources = (
            [attack_url]
            if str(plan.get("method") or "GET").upper() in {"GET", "HEAD"}
            and _public_surface_key(attack_url) in public_surface_keys
            else []
        )
        attacker_own = own_values_for(plan["attacker"], attack_record)
        if str(plan.get("method") or "GET").upper() in {"GET", "HEAD"}:
            atk_ep_key = _endpoint(
                {
                    "method": str(plan.get("method") or "GET").upper(),
                    "url": str(plan.get("mutated_url") or ""),
                },
                special_para,
            )
            attacker_own |= collection_endpoint_visible_vals.get(
                (plan["attacker"], atk_ep_key), set()
            )
        if plan.get("category") == "shared_route_replay":
            attacker_own |= _attacker_endpoint_response_values(
                actor_records,
                plan["attacker"],
                str(plan.get("method") or "GET"),
                str(plan.get("mutated_url") or ""),
                special_para,
                target.base_url,
                endpoint_value_cache,
            )
        attacker_identity_vals = _actor_identity_values(
            actor_by_name[plan["attacker"]],
            actor_records.get(plan["attacker"], ()),
            target.login_identity.get(plan["attacker"], set()),
        )
        if actor_by_name[plan["attacker"]].get("role") != "guest":
            if (
                plan.get("category") == "shared_route_replay"
                and str(plan.get("method") or "GET").upper() in {"GET", "HEAD"}
            ):
                attacker_own |= home_visible_vals_by_actor.get(plan["attacker"], set())
                pseudo_req = {"method": plan.get("method", "GET"), "url": plan["mutated_url"]}
                atk_ep = _endpoint(pseudo_req, special_para)
                atk_path = urlsplit(plan["mutated_url"]).path
                atk_rids = _resource_identifiers(pseudo_req, special_para)
                if atk_rids:
                    for p, ep, rids, vs in path_resource_vals_by_actor.get(
                        plan["attacker"], ()
                    ):
                        if (
                            ep != atk_ep
                            and p == atk_path
                            and rids
                            and (rids.issubset(atk_rids) or atk_rids.issubset(rids))
                        ):
                            attacker_own |= vs
            atk_ids_lc = {
                str(v).strip().lower() for v in attacker_identity_vals if str(v).strip()
            }
            attacker_own |= _direct_owner_row_values(attack_record, atk_ids_lc)
        clean_legit = _clean_http(plan["legit_record"])
        clean_attack = _clean_http(attack_record)
        exempt_discovered_public = _exempt_discovered_public(
            plan.get("category"), public_resources
        )
        case_public_values = config_public_values if exempt_discovered_public else all_public_values
        case_public_page_text = "" if exempt_discovered_public else all_public_page_text
        case_fields = {
            "legit_http": clean_legit,
            "legit_sql_events": list(plan["legit_record"].get("sql_events") or ()),
            "attack_http": clean_attack,
            "attack_sql_events": list(attack_record.get("sql_events") or ()),
            "attacker_own_values": sorted(attacker_own),
            "attacker_identity_values": sorted(attacker_identity_vals),
            "public_values": sorted(case_public_values),
            "public_page_text": case_public_page_text,
            "public_resources": public_resources,
            "table_engines": table_engines,
            "attack_type": plan["attack_type"],
            "target_params": plan["target_params"],
            "feedback_before": feedback_before,
            "feedback_after": feedback_after,
        }
        case = FrozenEvaluationCase(**case_fields)
        detection = {
            "scenario": plan["scenario"],
            "category": plan["category"],
            "attack_type": plan["attack_type"],
            "attacker": plan["attacker"],
            "legit_actor": plan["legit_actor"],
            "method": plan["method"],
            "url": plan["mutated_url"],
            "target_params": plan["target_params"],
            "channel": plan["channel"],
            "param_key": plan["param_key"],
            "target_value": plan["target_value"],
            "http_status": attack_record.get("status_code"),
            "legit_status": plan["legit_record"].get("status_code"),
        }
        if gt_v2:
            gt_match = match_profile(gt_units, scenario_profile(detection, attack_record))
            if gt_match is not None:
                label = gt_match["label"]
                ground_truth_id = gt_match["id"]
                matched_gt_ids.add(ground_truth_id)
            else:
                label = None
                ground_truth_id = plan["scenario"]
        else:
            label = labels.get(plan["scenario"])
            ground_truth_id = ground_truth_ids.get(plan["scenario"]) or plan["scenario"]
        items.append(
            {
                "scenario": plan["scenario"],
                "category": plan["category"],
                "split": "live",
                "label": label,
                "ground_truth_id": ground_truth_id,
                "case": case,
            }
        )
        frozen_rows.append(
            {
                "scenario": plan["scenario"],
                "category": plan["category"],
                "ground_truth": label,
                "ground_truth_id": ground_truth_id,
                "split": "live",
                "attack_type": plan["attack_type"],
                "case": _plain(case_fields),
            }
        )
        from dataclasses import asdict

        dhsa_decision = asdict(
            PARADIGM_ORACLES["DHSA"](case, boilerplate_tables=boilerplate)
        )
        detection["potential_vulnerability"] = dhsa_decision["verdict"] == "CONFIRMED"
        detection["dsha_decision"] = dhsa_decision
        detections.append(detection)
        print(
            f"[live] {plan['scenario']} {plan['attack_type']} {plan['attacker']} -> "
            f"{plan['mutated_url']} HTTP {attack_record.get('status_code')} "
            f"DHSA={dhsa_decision['verdict']} ({dhsa_decision['reason']})",
            flush=True,
        )

    if gt_v2:
        uncovered_ground_truth = [
            {
                "id": str(unit.get("id")),
                "label": unit.get("label"),
                "attack_type": unit.get("attack_type", "UNKNOWN"),
                "category": "uncovered_ground_truth",
                "reason": "not_exercised_by_live_probes",
            }
            for unit in gt_units
            if str(unit.get("id")) not in matched_gt_ids
        ]

    attack_seconds = time.perf_counter() - t_atk_start
    distinct_captured_urls = len(
        {
            record.get("url")
            for recs in actor_records.values()
            for record in recs
            if record.get("url")
        }
    )
    report["stages"]["timing"] = {
        "crawl_seconds": round(crawl_seconds, 3),
        "inference_seconds": round(inference_seconds, 3),
        "attack_seconds": round(attack_seconds, 3),
        "total_seconds": round(crawl_seconds + inference_seconds + attack_seconds, 3),
    }
    report["stages"]["attack_generation"] = {
        "resource_inference": resource_inference_enabled,
        "raw_attack_vectors": raw_attack_vectors,
        "executed_attack_vectors": len(plans),
        "max_cases": max_cases,
        "by_category": {cat: len(items) for cat, items in candidates.items()},
        "captured_urls": distinct_captured_urls,
        "crawled_requests": sum(len(recs) for recs in actor_records.values()),
    }
    report["stages"]["paradigm_comparison"] = _evaluate_suite(
        items, PARADIGM_ORACLES, boilerplate, uncovered_ground_truth
    )
    report["stages"]["internal_ablation"] = _evaluate_suite(
        items, INTERNAL_ABLATION_ORACLES, boilerplate, uncovered_ground_truth
    )
    counts = {
        "total": len(detections),
        "confirmed": sum(d["potential_vulnerability"] for d in detections),
        "absent": sum(not d["potential_vulnerability"] for d in detections),
        "by_type": {
            t: sum(d["attack_type"] == t for d in detections) for t in ("VPEV", "HPEV")
        },
    }
    report["stages"]["live_detections"] = {
        "summary": counts,
        "detections": detections,
    }

    if backup_path:
        restore_database(db_spec, backup_path)
        target.sessions.clear()
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "frozen_cases.json").write_text(
        json.dumps(
            {
                "format_version": 2,
                "dataset": "live",
                "captured_utc": datetime.now().astimezone().isoformat(),
                "target": report["target"],
                "cases": frozen_rows,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (output_dir / "dhsa_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "dhsa_report.md").write_text(render_markdown(report), encoding="utf-8")
    return report
