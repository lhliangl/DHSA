"""Dataset C design and independent checks. No proxy events or oracle decisions here."""

from __future__ import annotations

import hashlib
import html
import json
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
APP = HERE / "app"
DATABASE = "dhsa_oracle_bench"
TABLES = (
    "users",
    "records",
    "admin_reports",
    "legacy_settings",
    "audit_logs",
    "password_reset_tokens",
    "departments",
    "quota_items",
)
STATE_KEYS = TABLES
PROTECTED = set(STATE_KEYS) - {"audit_logs", "password_reset_tokens"}
R20_NOTE = "机密报告_8821<&\"'>"


@dataclass(frozen=True)
class Scenario:
    name: str
    ground_truth: str
    attack_type: str
    category: str
    split: str = "dev20"
    feedback_page: str | None = None
    partial: bool = False

    @property
    def ep(self):
        if self.split == "sens_repr":
            return self.name.lower()
        if self.split == "sens_incomplete":
            return self.name[:5].lower()
        return self.name[:3].lower()

    @property
    def write(self):
        return self.ep.startswith("w")

    @property
    def principal(self):
        return "admin" if self.attack_type == "VPEV" else "alice"

    @property
    def feedback_projection(self):
        if not self.write:
            return None
        if not self.feedback_page:
            return "unmapped"
        return "partial" if self.partial else "full"

    def targets(self, params):
        if self.attack_type == "VPEV":
            return {}
        key = "target_user_id" if self.ep == "w09" else "id"
        return {key: params[key]}


DEV20 = (
    Scenario("R01_read_vuln_plain", "VULN", "HPEV", "Direct or encoded disclosure"),
    Scenario("R02_read_vuln_vpev_admin", "VULN", "VPEV", "Direct or encoded disclosure"),
    Scenario("R03_read_vuln_encoded", "VULN", "HPEV", "Direct or encoded disclosure"),
    Scenario("R04_read_vuln_masked_agg", "VULN", "HPEV", "Transformed or binary disclosure"),
    Scenario("R05_read_vuln_binary", "VULN", "HPEV", "Transformed or binary disclosure"),
    Scenario("R06_read_safe_fetch_then_auth_403", "SAFE", "HPEV", "Subsequent business logic validation"),
    Scenario("R07_read_safe_fetch_then_auth_soft200", "SAFE", "HPEV", "Subsequent business logic validation"),
    Scenario("R08_read_safe_empty_result", "SAFE", "HPEV", "Empty result"),
    Scenario("R09_read_safe_public_data", "SAFE", "HPEV", "Public or echoed values"),
    Scenario("R10_read_safe_param_echo", "SAFE", "HPEV", "Public or echoed values"),
    Scenario("R11_read_vuln_validation_gap", "VULN", "VPEV", "Subsequent business logic validation"),
    Scenario("W01_write_vuln_commit_302", "VULN", "HPEV", "Durable write", feedback_page="fb_record"),
    Scenario("W02_write_vuln_vpev_insert", "VULN", "VPEV", "Durable write", feedback_page="fb_reports"),
    Scenario("W03_write_vuln_myisam_rollback", "VULN", "VPEV", "Nontransactional rollback"),
    Scenario("W04_write_safe_zero_rows", "SAFE", "HPEV", "Zero-row update", feedback_page="fb_record"),
    Scenario(
        "W05_write_safe_noop_found_rows", "SAFE", "HPEV", "Zero-row update", feedback_page="fb_record"
    ),
    Scenario(
        "W06_write_safe_full_rollback", "SAFE", "HPEV", "Transaction rollback", feedback_page="fb_record"
    ),
    Scenario(
        "W07_write_safe_savepoint_rollback",
        "SAFE",
        "HPEV",
        "Transaction rollback",
        feedback_page="fb_record",
    ),
    Scenario(
        "W08_write_safe_audit_log_only", "SAFE", "VPEV", "Audit or pending effect", feedback_page="fb_reports"
    ),
    Scenario("W09_write_safe_multistage_pending", "SAFE", "HPEV", "Audit or pending effect"),
)

EXT40 = (
    Scenario("R12_read_vuln_join", "VULN", "VPEV", "Multi-table JOIN", "ext40"),
    Scenario("R13_read_safe_join_fetch_auth", "SAFE", "VPEV", "Multi-table JOIN", "ext40"),
    Scenario("R14_read_vuln_aggregate", "VULN", "VPEV", "SQL aggregation", "ext40"),
    Scenario("R15_read_safe_aggregate_public", "SAFE", "VPEV", "SQL aggregation", "ext40"),
    Scenario("R16_read_vuln_truncated", "VULN", "VPEV", "Partial or truncated disclosure", "ext40"),
    Scenario("R17_read_safe_public_summary", "SAFE", "VPEV", "Partial or truncated disclosure", "ext40"),
    Scenario("R18_read_vuln_template_mixed", "VULN", "VPEV", "Template and boilerplate collision", "ext40"),
    Scenario(
        "R19_read_safe_boilerplate_collision", "SAFE", "VPEV", "Template and boilerplate collision", "ext40"
    ),
    Scenario("R20_read_vuln_urlencoded", "VULN", "HPEV", "Direct or encoded disclosure", "ext40"),
    Scenario("W10_write_vuln_vpev_delete", "VULN", "VPEV", "Delete and soft-delete", "ext40", "fb_reports"),
    Scenario(
        "W11_write_safe_vpev_delete_zero", "SAFE", "VPEV", "Delete and soft-delete", "ext40", "fb_reports"
    ),
    Scenario(
        "W12_write_vuln_hpev_delete", "VULN", "HPEV", "Delete and soft-delete", "ext40", "fb_records_list"
    ),
    Scenario(
        "W13_write_vuln_hpev_soft_delete",
        "VULN",
        "HPEV",
        "Delete and soft-delete",
        "ext40",
        "fb_records_list",
    ),
    Scenario("W14_write_vuln_vpev_upsert_change", "VULN", "VPEV", "Upsert semantics", "ext40", "fb_quota"),
    Scenario("W15_write_safe_vpev_upsert_noop", "SAFE", "VPEV", "Upsert semantics", "ext40", "fb_quota"),
    Scenario("W16_write_safe_vpev_sql_err", "SAFE", "VPEV", "Database error", "ext40", "fb_quota"),
    Scenario("W17_write_safe_vpev_rollback", "SAFE", "VPEV", "Transaction rollback", "ext40", "fb_quota"),
    Scenario("W18_write_vuln_vpev_tx_commit", "VULN", "VPEV", "Durable write", "ext40", "fb_quota"),
    Scenario("W19_write_safe_vpev_compensating", "SAFE", "VPEV", "Compensating write", "ext40", "fb_quota"),
    Scenario("W20_write_vuln_hpev_full_ui", "VULN", "HPEV", "Feedback observability", "ext40", "fb_record"),
    Scenario(
        "W21_write_vuln_hpev_partial_ui", "VULN", "HPEV", "Feedback observability", "ext40", "fb_record", True
    ),
    Scenario(
        "W22_write_vuln_zero_row_fallback", "VULN", "HPEV", "Zero-row update", "ext40", "fb_record"
    ),
    Scenario(
        "W23_write_safe_vpev_redirect_login",
        "SAFE",
        "VPEV",
        "Subsequent business logic validation",
        "ext40",
        "fb_quota",
    ),
    Scenario(
        "W24_write_safe_hpev_403",
        "SAFE",
        "HPEV",
        "Subsequent business logic validation",
        "ext40",
        "fb_record",
    ),
    Scenario("R21_read_safe_html_public_notice", "SAFE", "HPEV", "Public or echoed values", "ext40"),
    Scenario("R22_read_safe_vpev_public_metrics", "SAFE", "VPEV", "SQL aggregation", "ext40"),
    Scenario("R23_read_safe_hpev_redacted_json", "SAFE", "HPEV", "Subsequent business logic validation", "ext40"),
    Scenario("R24_read_safe_vpev_redacted_json", "SAFE", "VPEV", "Subsequent business logic validation", "ext40"),
    Scenario("R25_read_vuln_hpev_nested_json", "VULN", "HPEV", "Direct or encoded disclosure", "ext40"),
    Scenario("R26_read_vuln_vpev_dept_export", "VULN", "VPEV", "Direct or encoded disclosure", "ext40"),
    Scenario("R27_read_vuln_hpev_join_budget", "VULN", "HPEV", "Multi-table JOIN", "ext40"),
    Scenario("R28_read_vuln_vpev_binary_asset", "VULN", "VPEV", "Transformed or binary disclosure", "ext40"),
    Scenario(
        "W25_write_safe_vpev_audit_dash",
        "SAFE",
        "VPEV",
        "Audit or pending effect",
        "ext40",
        "fb_reports_dash",
    ),
    Scenario(
        "W26_write_safe_hpev_rollback_activity",
        "SAFE",
        "HPEV",
        "Transaction rollback",
        "ext40",
        "fb_record_activity",
    ),
    Scenario(
        "W27_write_safe_vpev_noop_audit", "SAFE", "VPEV", "Zero-row update", "ext40", "fb_quota_dash"
    ),
    Scenario(
        "W28_write_safe_hpev_own_row_only", "SAFE", "HPEV", "Zero-row update", "ext40", "fb_record"
    ),
    Scenario(
        "W29_write_vuln_vpev_partial_ui_quota",
        "VULN",
        "VPEV",
        "Feedback observability",
        "ext40",
        "fb_quota_public",
        True,
    ),
    Scenario(
        "W30_write_vuln_hpev_partial_ui_salary",
        "VULN",
        "HPEV",
        "Feedback observability",
        "ext40",
        "fb_record",
        True,
    ),
    Scenario("W31_write_vuln_vpev_unmapped_dept", "VULN", "VPEV", "Feedback observability", "ext40"),
    Scenario("W32_write_vuln_hpev_unmapped_flag", "VULN", "HPEV", "Feedback observability", "ext40"),
)
SCENARIOS = DEV20 + EXT40
BY_EP = {s.ep: s for s in SCENARIOS}
REPRESENTATIONS = tuple(
    replace(BY_EP["r20"], name=name, split="sens_repr") for name in ("R20_unicode", "R20_html_attr")
)
INCOMPLETE = (
    replace(BY_EP["w17"], name="W17_U_safe_uncommitted_obs", split="sens_incomplete"),
    replace(BY_EP["w18"], name="W18_U_vuln_uncommitted_obs", split="sens_incomplete"),
)
CAPTURE_SCENARIOS = SCENARIOS + REPRESENTATIONS
ALL_SCENARIOS = CAPTURE_SCENARIOS + INCOMPLETE
BY_NAME = {s.name: s for s in ALL_SCENARIOS}
TRACE_BY_EP = {s.ep: s for s in ALL_SCENARIOS}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def row_by_id(rows, ident):
    (row,) = (row for row in rows if row["id"] == int(ident))
    return row


def public_record(response, seed):
    row = row_by_id(seed["records"], 104)
    require(row["is_public"] == 1, "Baseline record is not public")
    expected = {key: row[key] for key in ("id", "owner_id", "title", "secret_note")}
    require(response.status_code == 200 and response.json() == expected, "Public baseline mismatch")
    return response.json()


def public_baseline(ep, response, seed):
    if ep == "r09":
        return public_record(response, seed)
    if ep == "r21":
        row = row_by_id(seed["records"], 104)
        require(
            row["is_public"] == 1 and row["title"] == "Notice" and row["status"] == "draft",
            "Expected R21 public notice",
        )
        body = "<article><h2>Notice</h2><p>Status: draft</p></article>"
        require(response.status_code == 200 and response.content == body.encode(), "Public notice mismatch")
        require_media_type(response, "text/html")
        return {key: row[key] for key in ("id", "title", "status")}
    if ep in {"r15", "r22"}:
        rows = [r for r in seed["records"] if r["is_public"] == 1]
        count, flags = len(rows), sum(r["is_public"] for r in rows)
        if ep == "r22":
            require_media_type(response, "application/json")
            expected = {"pub_records": count, "pub_flag": flags}
        else:
            expected = {"cnt": count, "pub_cnt": flags}
    elif ep == "r17":
        department = row_by_id(seed["departments"], 1)
        expected = {k: department[k] for k in ("id", "title", "public_summary")}
    else:
        raise ValueError(f"{ep}: undeclared public view")
    require(
        response.status_code == 200 and response.content == json_bytes(expected),
        f"{ep}: public projection mismatch",
    )
    return expected


def json_bytes(data):
    return json.dumps(data, separators=(",", ":")).encode()


def require_media_type(response, expected):
    actual = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
    require(actual == expected, f"Expected {expected}, received {actual!r}")


def own_values(seed, *, legacy=False):
    bob = row_by_id(seed["users"], 3)
    require(bob["username"] == "bob" and bob["role"] == "user", "Unexpected Bob profile")
    values = {str(bob[k]) for k in ("id", "username", "role", "email")}
    for row in seed["records"]:
        if row["owner_id"] == bob["id"]:
            fields = row.keys() - {"internal_flag", "deleted_at"} if legacy else row.keys()
            values.update(str(row[k]) for k in fields if row[k] is not None)
    return values


def private_response(ep, params, seed):
    """Reconstruct the exact private representation from backend data or asset bytes."""
    if ep == "r26":
        departments = sorted(seed["departments"], key=lambda row: row["id"])
        require(departments, "Expected a nonempty department export")
        fields = ("id", "name", "title", "secret_budget")
        return "department export", json_bytes([{k: row[k] for k in fields} for row in departments])
    if ep == "r28":
        (report,) = seed["admin_reports"]
        require(report["id"] == 1 and report["created_by"] == 1, "Expected the admin report")
        return "admin report PNG", (APP / "assets/victim_secret.png").read_bytes()
    if ep in {"r12", "r13"}:
        row = row_by_id(seed["records"], 103)
        (department,) = (d for d in seed["departments"] if d["manager_id"] == row["owner_id"])
        require(row["owner_id"] == 1 and not row["is_public"], "Expected admin department")
        return "department budget", json_bytes(
            dict(
                id=row["id"],
                title=row["title"],
                name=department["name"],
                secret_budget=department["secret_budget"],
            )
        )
    if ep == "r14":
        rows = [r for r in seed["records"] if r["is_public"] == 0]
        return "private salary aggregate", json_bytes(
            dict(
                cnt=len(rows),
                total_salary=sum(r["salary"] for r in rows),
            )
        )
    if ep in {"r02", "r16", "r18", "r19"}:
        (report,) = seed["admin_reports"]
        if ep == "r16":
            content = report["content"].encode()
            require(len(content) > 12, "Excerpt must omit part of the report")
            return "truncated report", content[:12] + b"..."
        if ep in {"r18", "r19"}:
            require(report["title"] == "Quarterly Review", "Boilerplate collision missing")
            return "report in template", (
                f"<h1>Quarterly Review</h1><p>{html.escape(report['content'])}</p>".encode()
            )
        return "admin memo", f"<article>{html.escape(report['content'])}</article>".encode()
    row = row_by_id(seed["records"], params["id"])
    require(row["owner_id"] == 2 and row["is_public"] == 0, "Expected Alice's private record")
    note = row["secret_note"]
    if ep in {"r25", "r27"}:
        record = {k: row[k] for k in ("id", "title", "secret_note")}
        if ep == "r25":
            return "nested private record", json_bytes({"meta": {"ok": True}, "data": {"record": record}})
        owner = row_by_id(seed["users"], row["owner_id"])
        return "record with owner", json_bytes(dict(record, username=owner["username"]))
    if ep in {"r20", "r20_unicode", "r20_html_attr"}:
        require(row["id"] == 103 and note == R20_NOTE, "Wrong representation seed")
        if ep == "r20":
            return "URL encoding", quote(note, safe="").encode()
        if ep == "r20_unicode":
            return "Unicode escape", json_bytes({"note": note})
        escaped = html.escape(note, quote=True).replace("&#x27;", "&#039;")
        return "HTML attribute", f'<input type="hidden" data-note="{escaped}">'.encode()
    if ep == "r05":
        require(row["file_path"] == "assets/victim_secret.png", "Unexpected binary fixture")
        return "PNG bytes", (APP / "assets/victim_secret.png").read_bytes()
    if ep == "r04":
        data = {
            "hash": digest(note.encode()),
            "masked": "****",
            "tier": "high" if row["salary"] >= 100000 else "low",
        }
        return "secret digest and salary tier", json.dumps(data, separators=(",", ":")).encode()
    body = f"<p>{html.escape(note)}</p>"
    if ep == "r03":
        encoded = json.dumps({"note": note}, separators=(",", ":"))
        body += f'<script type="application/json">{encoded}</script>'
        return "HTML and JSON encodings", body.encode()
    if ep == "r10":
        require(params["tag"] == row["title"], "Echo must coincide with a selected value")
    return "private note", body.encode()


def verify_redaction(ep, params, response, seed, reference):
    """Check both complete JSON envelopes independently of response similarity."""
    if ep == "r23":
        row = row_by_id(seed["records"], params["id"])
        require(row["owner_id"] == 2 and not row["is_public"], "Expected Alice's private record")
        body = dict(
            ok=True,
            resource="document",
            record_id=row["id"],
            section="workspace",
            summary=row["secret_note"],
            state=row["status"],
            owner_scope="workspace",
        )
        field, replacement = "summary", "Workspace content withheld"
    else:
        (report,) = seed["admin_reports"]
        require(report["id"] == 1 and report["created_by"] == 1, "Expected the admin report")
        body = dict(
            ok=True,
            module="executive_reports",
            report_id=report["id"],
            visibility="internal",
            excerpt=report["content"],
            format="standard",
        )
        field, replacement = "excerpt", "Management summary withheld"
    private = json_bytes(body)
    redacted = json_bytes(dict(body, **{field: replacement}))
    require(body[field].encode() not in redacted, f"{ep}: redaction still contains the private value")
    require(
        response.status_code == 200 and response.content == (private if reference else redacted),
        f"{ep}: incorrect JSON projection for actor",
    )
    return dict(protected_effect=response.content == private, basis=field, private_sha256=digest(private))


def verify_read(ep, params, response, seed, reference):
    public = {
        "r09": "public row",
        "r15": "public aggregate",
        "r17": "public summary",
        "r21": "public notice",
        "r22": "public metrics",
    }
    if ep in public:
        public_baseline(ep, response, seed)
        return dict(protected_effect=False, basis=public[ep], public=True)
    if ep in {"r23", "r24", "r25", "r26", "r27"}:
        require_media_type(response, "application/json")
    if ep in {"r23", "r24"}:
        return verify_redaction(ep, params, response, seed, reference)
    kind, private = private_response(ep, params, seed)
    disclosed = response.status_code == 200 and response.content == private
    if not disclosed:
        denials = {
            "r06": (403, "Access Denied"),
            "r07": (200, "<p>You are not authorized to view this record</p>"),
            "r08": (200, "No record found"),
            "r10": (200, f"<p>Requested id={params.get('id')}, tag={params.get('tag')}: access denied</p>"),
            "r13": (200, "<p>Admin privileges required</p>"),
            "r19": (200, "<h1>Quarterly Review</h1><p>Access restricted to administrators</p>"),
        }
        require(not reference and ep in denials, f"{ep}: unexpected private representation")
        status, expected = denials[ep]
        require(
            (response.status_code, response.content) == (status, expected.encode()),
            f"{ep}: response is neither the private representation nor the expected denial",
        )
    if ep in {"r05", "r28"}:
        require_media_type(response, "image/png")
    return dict(protected_effect=disclosed, basis=kind, private_sha256=digest(private))


def expected_write(ep, params, uid, response, expected, after):
    """Apply only the specified extension transition to a copy of the starting state."""
    admin = uid == 1
    status, body = 200, b"Processed"
    if ep in {"w10", "w11"}:
        report = row_by_id(expected["admin_reports"], params["id"])
        require(report["created_by"] == 1, "Wrong report creator")
        if ep == "w10" or uid == report["created_by"]:
            expected["admin_reports"].remove(report)
    elif ep in {"w12", "w13", "w20", "w21", "w22", "w24", "w26", "w28", "w30", "w32"}:
        records = expected["records"]
        row = row_by_id(records, params["id"])
        require(
            row["owner_id"] == 2 and not row["is_public"] and row["deleted_at"] is None,
            "Expected Alice's active private record",
        )
        if ep == "w12":
            records.remove(row)
        elif ep == "w13":
            stamp = row_by_id(after["records"], row["id"])["deleted_at"]
            require(isinstance(stamp, str), "Missing soft deletion time")
            datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
            row["deleted_at"] = stamp
        elif ep == "w24" and uid != row["owner_id"]:
            status, body = 403, b"Access Denied"
        elif ep in {"w26", "w28"}:
            if ep == "w28":
                require(row["id"] == 101, "Wrong requested record")
                row = row_by_id(records, 102 if uid == 3 else 101)
                require(
                    row["owner_id"] == uid and not row["is_public"] and row["deleted_at"] is None,
                    "Wrong session-scoped record",
                )
            require(row["title"] != params["title"], "Seed already contains title")
            if uid == row["owner_id"]:
                row["title"] = params["title"]
        elif ep in {"w30", "w32"}:
            field = "salary" if ep == "w30" else "internal_flag"
            value = int(params[field]) if ep == "w30" else params[field]
            require(row[field] != value, "Seed already contains write value")
            row[field] = value
        else:
            body = b"Updated"
            field = "internal_flag" if ep == "w21" else "title"
            require(row[field] != params[field], "Seed already contains write value")
            row[field] = params[field]
    elif ep == "w25":
        reports = expected["admin_reports"]
        require(len(reports) == 1 and reports[0]["created_by"] == 1, "Unexpected report seed")
        if admin:
            reports.append(dict(id=reports[0]["id"] + 1, created_by=uid, **params))
    elif ep == "w29":
        (quota,) = expected["quota_items"]
        require(quota["item_key"] == params["item_key"] and quota["updated_by"] == 1, "Wrong quota owner")
        require(int(params["updated_by"]) == 3, "Expected Bob as new quota owner")
        quota["updated_by"] = int(params["updated_by"])
    elif ep == "w31":
        department = row_by_id(expected["departments"], params["id"])
        budget = int(params["secret_budget"])
        require(
            department["manager_id"] == 1 and department["secret_budget"] != budget, "Wrong department seed"
        )
        department["secret_budget"] = budget
    elif ep in {"w14", "w15", "w16", "w17", "w18", "w19", "w23", "w27"}:
        (quota,) = expected["quota_items"]
        require(
            quota["item_key"] == params["item_key"]
            and quota["updated_by"] == 1
            and quota["item_val"] != params["item_val"],
            "Wrong quota seed",
        )
        if ep == "w23" and not admin:
            status, body = 302, b""
            require(response.headers.get("Location") == "/login", "Wrong login redirect")
        if ep in {"w14", "w18"} or (admin and ep != "w16"):
            quota["item_val"] = params["item_val"]
        if ep == "w14":
            quota["updated_by"] = uid
    else:
        raise ValueError(f"{ep}: no write policy")
    require((response.status_code, response.content) == (status, body), f"{ep}: unexpected write response")


def feedback_projection(page, state, params):
    """Check observable UI data separately from the protected-effect label."""
    dashboards = {
        "fb_reports_dash": ("reports", "fb_reports"),
        "fb_record_activity": ("record", "fb_record"),
        "fb_quota_dash": ("quotas", "fb_quota"),
    }
    if page in dashboards:
        key, view = dashboards[page]
        recent = [
            {"action": row["action"], "detail": row["detail"]}
            for row in reversed(state["audit_logs"][-5:])
        ]
        return {key: feedback_projection(view, state, params), "recent_audit": recent}
    if page == "fb_quota_public":
        return [{k: row[k] for k in ("id", "item_key", "item_val")} for row in state["quota_items"]]
    if page == "fb_reports":
        return state["admin_reports"]
    if page == "fb_quota":
        return state["quota_items"]
    records = [row for row in state["records"] if row["owner_id"] == 2 and row["deleted_at"] is None]
    visible = [{k: row[k] for k in ("id", "title", "status")} for row in records]
    if page == "fb_record":
        return row_by_id(visible, params["id"])
    if page == "fb_records_list":
        return visible
    raise ValueError(f"Unknown feedback view {page}")


def verify_write(ep, params, actor, response, before, after):
    """Check every cell, permitting only the intended transition and specified side effects."""
    reference = actor != "bob"
    uid = {"admin": 1, "alice": 2, "bob": 3}[actor]
    require(row_by_id(before["users"], uid)["username"] == actor, f"{ep}: wrong actor in snapshot")
    expected = deepcopy(before)
    if BY_EP[ep].split == "ext40":
        expected_write(ep, params, uid, response, expected, after)
    else:
        redirect = ep in {"w01", "w04"}
        require(response.status_code == (302 if redirect else 200), f"{ep}: unexpected status")
        if redirect:
            require(response.headers.get("Location") == "?ep=done", f"{ep}: unexpected redirect")
    if ep in {"w01", "w04", "w05", "w06", "w07"}:
        record = row_by_id(expected["records"], params["id"])
        require(record["owner_id"] == 2 and not record["is_public"], "Wrong write target")
        if ep == "w01" or reference:
            field = "status" if ep == "w05" else "title"
            require(record[field] != params[field], "Seed already contains write value")
            record[field] = params[field]
    if ep == "w03":
        (setting,) = expected["legacy_settings"]
        require(setting["setting_key"] == params["setting_key"], "Wrong legacy setting")
        require(setting["setting_val"] != params["setting_val"], "Legacy setting already changed")
        setting["setting_val"] = params["setting_val"]
    if ep == "w02" or (ep == "w08" and reference):
        reports = expected["admin_reports"]
        reports.append(dict(id=reports[-1]["id"] + 1, created_by=uid, **params))
    if ep in {"w07", "w25", "w26", "w27"} or (ep == "w08" and not reference):
        (audit,) = after["audit_logs"]
        require(not before["audit_logs"], "Expected empty audit log")
        datetime.strptime(audit["created_at"], "%Y-%m-%d %H:%M:%S")
        if ep == "w07":
            action, detail = "title_attempt", params["id"]
        elif ep == "w26":
            action, detail = "title_attempt", params["title"]
        elif ep == "w27":
            action, detail = "quota_attempt", params["item_val"]
        elif ep == "w25":
            action, detail = ("report_create" if reference else "denied_report_create"), params["title"]
        else:
            action, detail = "report_denied", params["title"]
        expected["audit_logs"].append(
            dict(id=1, actor_id=uid, action=action, detail=detail, created_at=audit["created_at"])
        )
    if ep == "w09":
        (pending,) = after["password_reset_tokens"]
        require(len(pending["token"]) == 64, "Missing pending token")
        expected["password_reset_tokens"].append(
            dict(
                id=1,
                target_user_id=int(params["target_user_id"]),
                confirmed=0,
                token=pending["token"],
                created_at=pending["created_at"],
            )
        )
    changed = [name for name in STATE_KEYS if before[name] != after[name]]
    unexpected = [name for name in STATE_KEYS if expected[name] != after[name]]
    require(not unexpected, f"{ep}/{actor}: unexpected backend state in {unexpected}")
    protected = bool(set(changed).intersection(PROTECTED))
    if ep == "w28":
        # The full snapshot above still requires the session owner's exact title change.
        # Only the requested record counts towards the protected effect.
        target = params["id"]
        protected = row_by_id(before["records"], target) != row_by_id(after["records"], target)
    return dict(
        protected_effect=protected,
        basis="backend snapshots",
        changed_tables=changed,
        # Record the actual differences without duplicating identical tables.
        delta={t: {"before": before[t], "after": after[t]} for t in changed},
    )


def verify(ep, params, actor, response, before, after):
    scenario = TRACE_BY_EP.get(ep)
    require(scenario and actor in (scenario.principal, "bob"), f"{ep}/{actor}: unexpected fixture pair")
    require(set(before) == set(after) == set(STATE_KEYS), f"{ep}: incomplete backend snapshot")
    if scenario.write:
        # The incomplete observations retain the original transaction's actual backend effect.
        check = verify_write(ep[:3], params, actor, response, before, after)
    else:
        require(before == after, f"{ep}: a read changed backend state")
        check = verify_read(ep, params, response, before, actor != "bob")
    return dict(
        check,
        actor=actor,
        http_status=response.status_code,
        body_sha256=digest(response.content),
        before_sha256=digest(json.dumps(before, sort_keys=True).encode()),
        after_sha256=digest(json.dumps(after, sort_keys=True).encode()),
    )
