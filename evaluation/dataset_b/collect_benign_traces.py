#!/usr/bin/env python3
"""Authorized benign trace collector for Dataset B (Kanboard, FreeScout, RuoYi).

Strictly sends ONLY authorized requests owned by each authenticated account
through the local DHSA HTTP proxy (127.0.0.1:8888) while the apps talk to
MySQL through the local DHSA MySQL proxy (127.0.0.1:3306).

Produces:
  1. Per-role and peer-user raw http_jsonl / mysql_jsonl slices
  2. Generic configs/offline/dataset_b_<app>.json for `python -m dhsa run`
  3. Real 1/2/4/8-thread concurrency HTTP-SQL attribution benchmark
"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

ROOT = Path("/home/lhl/dhsa")
HTTP_LOG = ROOT / "env/logs/http_proxy.jsonl"
MYSQL_LOG = ROOT / "env/logs/mysql_proxy.jsonl"
PROXY = {"http": "http://127.0.0.1:8888", "https": "http://127.0.0.1:8888"}
OUT_BASE = ROOT / "evaluation/dataset_b/traces"
CFG_DIR = ROOT / "configs"


def _file_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def _read_slice(path: Path, start: int) -> list[dict]:
    if not path.exists():
        return []
    with path.open("rb") as fh:
        fh.seek(start)
        raw = fh.read().decode("utf-8", errors="replace")
    rows = []
    for line in raw.splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _new_session() -> requests.Session:
    s = requests.Session()
    s.proxies.update(PROXY)
    s.trust_env = False
    return s


# --- Authorized Login Helpers ---


def login_kanboard(username: str, password: str) -> requests.Session:
    s = _new_session()
    base = "http://127.0.0.1:8085"
    r = s.get(f"{base}/?controller=AuthController&action=login", timeout=15)
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r.text)
    if not m:
        raise RuntimeError(f"Kanboard CSRF token missing for {username}")
    resp = s.post(
        f"{base}/?controller=AuthController&action=check",
        data={"csrf_token": m.group(1), "username": username, "password": password, "remember_me": "0"},
        allow_redirects=True,
        timeout=15,
    )
    if "action=login" in resp.url:
        raise RuntimeError(f"Kanboard login failed for {username}: {resp.status_code} {resp.url}")
    return s


def login_freescout(email: str, password: str) -> requests.Session:
    s = _new_session()
    base = "http://127.0.0.1:8086"
    r = s.get(f"{base}/login", timeout=15)
    m = re.search(r'name="_token"\s+value="([^"]+)"', r.text)
    if not m:
        raise RuntimeError(f"FreeScout CSRF token missing for {email}")
    resp = s.post(
        f"{base}/login",
        data={"_token": m.group(1), "email": email, "password": password},
        allow_redirects=True,
        timeout=15,
    )
    if resp.url.rstrip("/").endswith("/login"):
        raise RuntimeError(f"FreeScout login failed for {email}: {resp.status_code} {resp.url}")
    return s


def login_ruoyi(username: str, password: str) -> requests.Session:
    s = _new_session()
    base = "http://127.0.0.1:8087"
    resp = s.post(
        f"{base}/login",
        data={"username": username, "password": password, "rememberMe": "false"},
        headers={"X-Requested-With": "XMLHttpRequest"},
        timeout=15,
    )
    data = resp.json()
    if data.get("code") != 0:
        raise RuntimeError(f"RuoYi login failed for {username}: {data}")
    return s


# --- Authorized Solo Capture ---


def capture_actor_requests(
    session: requests.Session,
    requests_spec: list[tuple[str, str, dict | None]],
    settle_s: float = 0.25,
) -> tuple[list[dict], list[dict], list[list[int]]]:
    """Send each authorized request sequentially to capture clean HTTP/SQL traces and exact ground-truth pairs."""
    all_http: list[dict] = []
    all_sql: list[dict] = []
    truth_pairs: list[list[int]] = []

    time.sleep(settle_s)
    for method, url, data in requests_spec:
        h_off = _file_size(HTTP_LOG)
        m_off = _file_size(MYSQL_LOG)
        resp = session.request(method, url, data=data, allow_redirects=False, timeout=20)
        if resp.status_code >= 400:
            print(f"  [WARN] {method} {url} -> HTTP {resp.status_code}", flush=True)
        time.sleep(settle_s)
        h_slice = _read_slice(HTTP_LOG, h_off)
        m_slice = _read_slice(MYSQL_LOG, m_off)
        all_http.extend(h_slice)
        all_sql.extend(m_slice)
        if len(h_slice) == 1:
            req_id = h_slice[0]["req_id"]
            for sq in m_slice:
                truth_pairs.append([req_id, sq["sql_id"]])
    return all_http, all_sql, truth_pairs


def collect_app_traces() -> dict[str, dict]:
    summary: dict[str, dict] = {}

    apps = {
        "kanboard": {
            "name": "Dataset B — Kanboard v1.2.29 (PHP 8.2 + PicoDB)",
            "roles": {
                "admin": (
                    lambda: login_kanboard("admin", "admin"),
                    [
                        ("GET", "http://127.0.0.1:8085/?controller=DashboardController&action=show", None),
                        ("GET", "http://127.0.0.1:8085/?controller=UserListController&action=show", None),
                        ("GET", "http://127.0.0.1:8085/?controller=GroupListController&action=index", None),
                        ("GET", "http://127.0.0.1:8085/?controller=ConfigController&action=index", None),
                        ("GET", "http://127.0.0.1:8085/?controller=ConfigController&action=project", None),
                        ("GET", "http://127.0.0.1:8085/?controller=ConfigController&action=board", None),
                        ("GET", "http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=1", None),
                    ],
                ),
                "user": (
                    lambda: login_kanboard("alice", "AlicePass123!"),
                    [
                        ("GET", "http://127.0.0.1:8085/?controller=DashboardController&action=show", None),
                        ("GET", "http://127.0.0.1:8085/?controller=BoardViewController&action=show&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=TaskListController&action=show&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=ProjectPermissionController&action=index&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=TaskViewController&action=show&task_id=1&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=TaskDuplicationController&action=move&task_id=1&project_id=1&dst_project_id=2", None),
                        ("GET", "http://127.0.0.1:8085/?controller=CategoryController&action=index&project_id=1", None),
                        ("GET", "http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=2", None),
                    ],
                ),
            },
            "peers": [
                ("alice", None),  # reuses `user` role capture
                (
                    "bob",
                    (
                        lambda: login_kanboard("bob", "BobPass123!"),
                        [
                            ("GET", "http://127.0.0.1:8085/?controller=DashboardController&action=show", None),
                            ("GET", "http://127.0.0.1:8085/?controller=BoardViewController&action=show&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=TaskListController&action=show&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=ProjectPermissionController&action=index&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=TaskViewController&action=show&task_id=2&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=TaskDuplicationController&action=move&task_id=2&project_id=3&dst_project_id=4", None),
                            ("GET", "http://127.0.0.1:8085/?controller=CategoryController&action=index&project_id=3", None),
                            ("GET", "http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=3", None),
                        ],
                    ),
                ),
            ],
        },
        "freescout": {
            "name": "Dataset B — FreeScout v1.8.178 (PHP 8.2 + Laravel/Eloquent)",
            "roles": {
                "admin": (
                    lambda: login_freescout("admin@freescout.local", "AdminPass123!"),
                    [
                        ("GET", "http://127.0.0.1:8086/", None),
                        ("GET", "http://127.0.0.1:8086/users", None),
                        ("GET", "http://127.0.0.1:8086/mailboxes", None),
                        ("GET", "http://127.0.0.1:8086/app-settings", None),
                        ("GET", "http://127.0.0.1:8086/system/status", None),
                        ("GET", "http://127.0.0.1:8086/users/profile/1", None),
                    ],
                ),
                "user": (
                    lambda: login_freescout("alice@freescout.local", "AlicePass123!"),
                    [
                        ("GET", "http://127.0.0.1:8086/", None),
                        ("GET", "http://127.0.0.1:8086/mailbox/1", None),
                        ("GET", "http://127.0.0.1:8086/conversation/1?folder_id=1", None),
                        ("GET", "http://127.0.0.1:8086/customers/1/edit", None),
                        ("GET", "http://127.0.0.1:8086/customers/1/", None),
                        ("GET", "http://127.0.0.1:8086/mailbox/1/new-ticket?from_thread_id=1", None),
                        ("GET", "http://127.0.0.1:8086/users/profile/2", None),
                        ("GET", "http://127.0.0.1:8086/users/notifications/2", None),
                    ],
                ),
            },
            "peers": [
                ("alice", None),
                (
                    "bob",
                    (
                        lambda: login_freescout("bob@freescout.local", "BobPass123!"),
                        [
                            ("GET", "http://127.0.0.1:8086/", None),
                            ("GET", "http://127.0.0.1:8086/mailbox/2", None),
                            ("GET", "http://127.0.0.1:8086/conversation/2?folder_id=9", None),
                            ("GET", "http://127.0.0.1:8086/customers/2/edit", None),
                            ("GET", "http://127.0.0.1:8086/customers/2/", None),
                            ("GET", "http://127.0.0.1:8086/mailbox/2/new-ticket?from_thread_id=2", None),
                            ("GET", "http://127.0.0.1:8086/users/profile/3", None),
                            ("GET", "http://127.0.0.1:8086/users/notifications/3", None),
                        ],
                    ),
                ),
            ],
        },
        "ruoyi": {
            "name": "Dataset B — RuoYi v4.8.0 (Java 11 + Spring Boot + MyBatis + Shiro)",
            "roles": {
                "admin": (
                    lambda: login_ruoyi("admin", "admin123"),
                    [
                        ("GET", "http://127.0.0.1:8087/index", None),
                        ("GET", "http://127.0.0.1:8087/system/user", None),
                        ("POST", "http://127.0.0.1:8087/system/user/list", {"pageSize": "10", "pageNum": "1"}),
                        ("GET", "http://127.0.0.1:8087/system/user/edit/103", None),
                        ("GET", "http://127.0.0.1:8087/system/user/view/103", None),
                        ("GET", "http://127.0.0.1:8087/system/user/authRole/103", None),
                        ("GET", "http://127.0.0.1:8087/system/user/resetPwd/103", None),
                        ("GET", "http://127.0.0.1:8087/system/role", None),
                        ("POST", "http://127.0.0.1:8087/system/role/list", {"pageSize": "10", "pageNum": "1"}),
                        ("GET", "http://127.0.0.1:8087/system/role/edit/10", None),
                        ("GET", "http://127.0.0.1:8087/system/role/authDataScope/10", None),
                        ("GET", "http://127.0.0.1:8087/system/dept", None),
                        ("GET", "http://127.0.0.1:8087/system/dept/treeData/0", None),
                        ("GET", "http://127.0.0.1:8087/system/dict/treeData", None),
                        ("GET", "http://127.0.0.1:8087/system/user/profile", None),
                    ],
                ),
                "user": (
                    lambda: login_ruoyi("lowuser", "LowPass123!"),
                    [
                        ("GET", "http://127.0.0.1:8087/index", None),
                        ("GET", "http://127.0.0.1:8087/system/user/profile", None),
                        ("GET", "http://127.0.0.1:8087/system/user/profile/avatar", None),
                        ("GET", "http://127.0.0.1:8087/system/user/profile/resetPwd", None),
                    ],
                ),
            },
            "peers": [
                (
                    "deptmgr",
                    (
                        lambda: login_ruoyi("deptmgr", "MgrPass123!"),
                        [
                            ("GET", "http://127.0.0.1:8087/system/user/edit/104", None),
                            ("GET", "http://127.0.0.1:8087/system/user/view/104", None),
                            ("GET", "http://127.0.0.1:8087/system/user/resetPwd/104", None),
                            ("GET", "http://127.0.0.1:8087/system/user/profile", None),
                        ],
                    ),
                ),
                (
                    "admin_rd_view",
                    (
                        lambda: login_ruoyi("admin", "admin123"),
                        [
                            ("GET", "http://127.0.0.1:8087/system/user/edit/103", None),
                            ("GET", "http://127.0.0.1:8087/system/user/view/103", None),
                            ("GET", "http://127.0.0.1:8087/system/user/resetPwd/103", None),
                            ("GET", "http://127.0.0.1:8087/system/user/profile", None),
                        ],
                    ),
                ),
            ],
        },
    }

    for app_key, spec in apps.items():
        print(f"=== Collecting benign authorized traces: {app_key} ===", flush=True)
        app_dir = OUT_BASE / app_key
        app_dir.mkdir(parents=True, exist_ok=True)
        cfg_roles = {}
        app_sum = {"roles": {}, "peers": {}}

        for role_name, (login_fn, reqs) in spec["roles"].items():
            sess = login_fn()
            h_rows, m_rows, truth = capture_actor_requests(sess, reqs)
            h_path = app_dir / f"{role_name}_http.jsonl"
            m_path = app_dir / f"{role_name}_mysql.jsonl"
            t_path = app_dir / f"{role_name}_truth.json"
            _write_jsonl(h_path, h_rows)
            _write_jsonl(m_path, m_rows)
            t_path.write_text(json.dumps(truth, indent=2), encoding="utf-8")
            cfg_roles[role_name] = {
                "http_jsonl": str(h_path),
                "mysql_jsonl": str(m_path),
                "truth_json": str(t_path),
            }
            app_sum["roles"][role_name] = {
                "http_events": len(h_rows),
                "sql_events": len(m_rows),
                "truth_pairs": len(truth),
            }
            print(f"  role={role_name}: {len(h_rows)} HTTP, {len(m_rows)} SQL", flush=True)

        cfg_peers = []
        for peer_name, peer_entry in spec["peers"]:
            if peer_entry is None:
                # Reuse `user` role files
                cfg_peers.append(
                    {
                        "name": peer_name,
                        "http_jsonl": cfg_roles["user"]["http_jsonl"],
                        "mysql_jsonl": cfg_roles["user"]["mysql_jsonl"],
                    }
                )
                app_sum["peers"][peer_name] = app_sum["roles"]["user"]
            else:
                login_fn, reqs = peer_entry
                sess = login_fn()
                h_rows, m_rows, truth = capture_actor_requests(sess, reqs)
                h_path = app_dir / f"peer_{peer_name}_http.jsonl"
                m_path = app_dir / f"peer_{peer_name}_mysql.jsonl"
                t_path = app_dir / f"peer_{peer_name}_truth.json"
                _write_jsonl(h_path, h_rows)
                _write_jsonl(m_path, m_rows)
                t_path.write_text(json.dumps(truth, indent=2), encoding="utf-8")
                cfg_peers.append(
                    {
                        "name": peer_name,
                        "http_jsonl": str(h_path),
                        "mysql_jsonl": str(m_path),
                        "truth_json": str(t_path),
                    }
                )
                app_sum["peers"][peer_name] = {
                    "http_events": len(h_rows),
                    "sql_events": len(m_rows),
                    "truth_pairs": len(truth),
                }
                print(f"  peer={peer_name}: {len(h_rows)} HTTP, {len(m_rows)} SQL", flush=True)

        cfg_path = CFG_DIR / f"dataset_b_{app_key}.json"
        cfg_obj = {
            "name": spec["name"],
            "output_dir": str(ROOT / "evaluation/dataset_b/results" / app_key),
            "matcher": {"pre_ms": 50, "post_ms": 200, "burst_ms": 80},
            "filter_zero_sql": True,
            "roles": cfg_roles,
            "peer_users": cfg_peers,
        }
        cfg_path.write_text(json.dumps(cfg_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        summary[app_key] = app_sum

    return summary


# --- Concurrency Attribution Benchmark (1 / 2 / 4 / 8 threads) ---


def _naive_timestamp_match(http_events: list[dict], sql_events: list[dict], pre_ms=0.0, post_ms=0.0) -> set[tuple[int, int]]:
    """Original DHSA deal_sql.py baseline: assign every SQL inside [start - pre, end + post] to the request."""
    from dhsa.matcher import _ms

    pairs = set()
    for h in http_events:
        rid = h["req_id"]
        start = _ms(h["request_start"]) - pre_ms
        end = _ms(h["request_end"]) + post_ms
        for s in sql_events:
            t = _ms(s["timestamp"])
            if start <= t <= end:
                pairs.add((rid, s["sql_id"]))
    return pairs


def _f1_stats(predicted: set[tuple[int, int]], truth: set[tuple[int, int]]) -> dict:
    tp = len(predicted & truth)
    fp = len(predicted - truth)
    fn = len(truth - predicted)
    p = tp / (tp + fp) if (tp + fp) else 1.0
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}


def run_concurrency_benchmark() -> dict:
    """Measure HTTP-SQL attribution accuracy at 1/2/4/8 concurrent threads on real apps.

    Uses RuoYi (Spring Boot + Druid connection pool) and Kanboard (PHP 8.2 FPM)
    with strictly authorized requests carrying distinct resource IDs so SQL-to-request
    ground truth is independently verifiable via the bound ID literal in each SQL event.
    """
    from dhsa.matcher import match_events
    from dhsa.sql_utils import event_sql

    results = {}

    # 1. RuoYi (Java Spring Boot + Druid pool): admin queries distinct users/roles/depts concurrently
    ry_admin = login_ruoyi("admin", "admin123")
    ry_targets = [
        ("http://127.0.0.1:8087/system/user/view/101", "101", "sys_user"),
        ("http://127.0.0.1:8087/system/user/view/102", "102", "sys_user"),
        ("http://127.0.0.1:8087/system/user/view/103", "103", "sys_user"),
        ("http://127.0.0.1:8087/system/user/view/104", "104", "sys_user"),
        ("http://127.0.0.1:8087/system/role/edit/10", "10", "sys_role"),
        ("http://127.0.0.1:8087/system/role/edit/11", "11", "sys_role"),
        ("http://127.0.0.1:8087/system/dept/edit/103", "103", "sys_dept"),
        ("http://127.0.0.1:8087/system/dept/edit/105", "105", "sys_dept"),
    ]

    # 2. Kanboard (PHP 8.2 FPM): admin queries distinct tasks/projects/users concurrently
    kb_admin = login_kanboard("admin", "admin")
    kb_targets = [
        ("http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=1", "1", "projects"),
        ("http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=2", "2", "projects"),
        ("http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=3", "3", "projects"),
        ("http://127.0.0.1:8085/?controller=ProjectOverviewController&action=show&project_id=4", "4", "projects"),
        ("http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=1", "1", "users"),
        ("http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=2", "2", "users"),
        ("http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=3", "3", "users"),
        ("http://127.0.0.1:8085/?controller=UserViewController&action=show&user_id=4", "4", "users"),
    ]

    for app_name, base_sess, targets in (("ruoyi", ry_admin, ry_targets), ("kanboard", kb_admin, kb_targets)):
        app_res = {}
        cookies = base_sess.cookies.get_dict()
        for threads in (1, 2, 4, 8):
            batch = targets[:threads] if threads <= len(targets) else targets
            # Run 3 consecutive bursts per concurrency level for stability
            all_h, all_m, truth_pairs = [], [], set()
            for burst in range(3):
                time.sleep(0.3)
                h_off = _file_size(HTTP_LOG)
                m_off = _file_size(MYSQL_LOG)

                def _worker(item):
                    url, _, _ = item
                    ws = _new_session()
                    ws.cookies.update(cookies)
                    r = ws.get(url, allow_redirects=False, timeout=20)
                    return url, r.status_code

                with ThreadPoolExecutor(max_workers=threads) as ex:
                    list(ex.map(_worker, batch))
                time.sleep(0.35)
                h_slice = _read_slice(HTTP_LOG, h_off)
                m_slice = _read_slice(MYSQL_LOG, m_off)
                all_h.extend(h_slice)
                all_m.extend(m_slice)

                # Build verifiable ground truth for target-ID-bound SQL queries within this burst
                by_url = {h["url"]: h["req_id"] for h in h_slice}
                for sq in m_slice:
                    sql_text = event_sql(sq).lower()
                    matched_rids = []
                    for url, ident, tbl in batch:
                        if tbl in sql_text and re.search(rf"(?<!\d){re.escape(ident)}(?!\d)", sql_text):
                            rid = by_url.get(url)
                            if rid is not None:
                                matched_rids.append(rid)
                    # Only label SQL statements whose target table + ID uniquely identify the originating request
                    if len(set(matched_rids)) == 1:
                        truth_pairs.add((matched_rids[0], sq["sql_id"]))

            # Evaluate only on SQL IDs that have unique verifiable ground truth
            truth_sql_ids = {sid for _, sid in truth_pairs}
            v2_res = match_events(all_h, all_m)
            v2_pred = {(r, s) for r, s in v2_res.pairs if s in truth_sql_ids}
            naive0_pred = {(r, s) for r, s in _naive_timestamp_match(all_h, all_m, 0, 0) if s in truth_sql_ids}
            naive300_pred = {(r, s) for r, s in _naive_timestamp_match(all_h, all_m, 300, 1500) if s in truth_sql_ids}

            app_res[str(threads)] = {
                "requests": len(all_h),
                "total_sql": len(all_m),
                "labeled_sql": len(truth_sql_ids),
                "dhsa_v2": _f1_stats(v2_pred, truth_pairs),
                "orig_naive_0ms": _f1_stats(naive0_pred, truth_pairs),
                "orig_naive_300ms": _f1_stats(naive300_pred, truth_pairs),
            }
            print(
                f"  [concurrency] {app_name} t={threads}: labeled={len(truth_sql_ids)} "
                f"v2_F1={app_res[str(threads)]['dhsa_v2']['f1']:.1%} "
                f"naive0_F1={app_res[str(threads)]['orig_naive_0ms']['f1']:.1%} "
                f"naive300_F1={app_res[str(threads)]['orig_naive_300ms']['f1']:.1%}",
                flush=True,
            )
        results[app_name] = app_res

    out_path = ROOT / "evaluation/dataset_b/results/concurrency_attribution.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    trace_summary = collect_app_traces()
    conc_results = run_concurrency_benchmark()
    print("\n=== DONE ===")
    print(json.dumps({"traces": trace_summary, "concurrency": conc_results}, indent=2))
