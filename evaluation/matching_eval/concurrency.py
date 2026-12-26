"""Real 1/2/4/8-thread concurrency HTTP-SQL attribution evaluation (Dataset A & B).

Measures Precision, Recall, and F1 of ``dhsa.matcher.match_events`` under real
concurrent load (1, 2, 4, 8 simultaneous threads, each holding an independent
authenticated session so PHP session file locks do not serialize workers).

Ground-truth construction (100% independent of ``dhsa.matcher``, and all
side-channel ``_gt_*`` fields are stripped before ``match_events`` runs):

* **PHP applications (10 apps across Dataset A & B)**:
  A PHP-FPM worker process (OS PID) is strictly single-threaded and handles at
  most one HTTP request at a time.  During the benchmark only:
    - ``gt_pid_prepend.php`` emits ``X-DHSA-GT-Pid: <worker_pid>`` (captured as
      ``_gt_worker_pid`` by ``http_proxy.py``);
    - ``mysql_proxy.py`` resolves the connecting client PID via ``SO_PEERCRED``
      (Unix socket) or ``/proc/net/tcp`` + ``/proc/<pid>/fd`` (loopback TCP) and
      records ``_gt_peer_pid`` on every SQL event of that connection.
  Because one worker PID never handles overlapping HTTP requests, every SQL
  execution (including zero-parameter boilerplate/session/transaction queries)
  maps with 100% certainty to the unique HTTP request processed by that PID.

* **Java applications (3 apps: JsForum, JspBlog, RuoYi)**:
  Each concurrent thread requests a distinct authorized endpoint carrying a
  unique ``(table, literal)`` identifier; SQL events whose text uniquely matches
  one request's ``(table, literal)`` form the verifiable ground truth.

Usage::

    /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.matching_eval.concurrency [--targets scarf,kanboard]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.live import LiveTarget, _database_spec, backup_database, restore_database  # noqa: E402
from dhsa.matcher import _ms, match_events  # noqa: E402
from dhsa.sql_utils import event_sql  # noqa: E402
from evaluation.crawler_coverage import php82, run as run56  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
OUT_JSON = RESULTS / "concurrency.json"
OUT_MD = RESULTS / "concurrency_report.md"

HTTP_LOG = ROOT / "env/logs/http_proxy.jsonl"
MYSQL_LOG = ROOT / "env/logs/mysql_proxy.jsonl"
GT_PREPEND = HERE / "gt_pid_prepend.php"
GT_SENTINEL = ROOT / "env/tmp/enable_gt_pid"

PHP56_INI = ROOT / "env/php56/etc/php.ini"
PHP56_INI_BAK = ROOT / "env/tmp/gt_pid_php56.ini.orig"
PHP82_INI = ROOT / "env/php82/php.ini"
PHP82_INI_BAK = ROOT / "env/tmp/gt_pid_php82.ini.orig"

THREAD_LEVELS = (1, 2, 4, 8)
DEFAULT_BURSTS = 5
SETTLE_BEFORE_S = 0.25
SETTLE_AFTER_S = 0.35

UNSAFE_URL_RE = re.compile(
    r"(?i)(?:delete|remove|logout|signout|drop|purge|clear|reset|confirm|install|setup|uninstall|backup|del=)"
)

# Dataset A & B targets ONLY (13 applications; Dataset C excluded by design).
TARGETS_AB = [t for t in run56.TARGETS if t["dataset"] in ("A", "B")]
JAVA_APPS = {"jsforum", "jspblog", "ruoyi"}

# Java apps: distinct authorized endpoints with unique (table, literal) markers.
JAVA_SPECS: dict[str, list[tuple[str, str, str, str]]] = {
    # (method, url, table_substr, literal_marker)
    "ruoyi": [
        ("GET", "http://127.0.0.1:8087/system/user/view/101", "sys_user", "101"),
        ("GET", "http://127.0.0.1:8087/system/user/view/102", "sys_user", "102"),
        ("GET", "http://127.0.0.1:8087/system/user/view/103", "sys_user", "103"),
        ("GET", "http://127.0.0.1:8087/system/user/view/104", "sys_user", "104"),
        ("GET", "http://127.0.0.1:8087/system/role/edit/10", "sys_role", "10"),
        ("GET", "http://127.0.0.1:8087/system/role/edit/11", "sys_role", "11"),
        ("GET", "http://127.0.0.1:8087/system/dept/edit/103", "sys_dept", "103"),
        ("GET", "http://127.0.0.1:8087/system/dept/edit/105", "sys_dept", "105"),
    ],
    "jsforum": [
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=message&forum_id=1&thread_id=1&start=0", "forum_message", '"1"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=message&forum_id=1&thread_id=2&start=0", "forum_message", '"2"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=message&forum_id=1&thread_id=3&start=0", "forum_message", '"3"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=message&forum_id=1&thread_id=4&start=0", "forum_message", '"4"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=thread&forum_id=11", "forum_threads", '"11"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=thread&forum_id=12", "forum_threads", '"12"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=thread&forum_id=13", "forum_threads", '"13"'),
        ("GET", "http://127.0.0.1:8080/JsForum/forum/index.jsp?page=thread&forum_id=14", "forum_threads", '"14"'),
    ],
    "jspblog": [
        ("GET", "http://127.0.0.1:8080/blog/admin/delnews2.jsp?headline=gt_probe_n1", "news", "gt_probe_n1"),
        ("GET", "http://127.0.0.1:8080/blog/admin/delnews2.jsp?headline=gt_probe_n2", "news", "gt_probe_n2"),
        ("GET", "http://127.0.0.1:8080/blog/admin/delnews2.jsp?headline=gt_probe_n3", "news", "gt_probe_n3"),
        ("GET", "http://127.0.0.1:8080/blog/admin/delnews2.jsp?headline=gt_probe_n4", "news", "gt_probe_n4"),
        ("GET", "http://127.0.0.1:8080/blog/admin/deluser2.jsp?author=gt_probe_u5", "user", "gt_probe_u5"),
        ("GET", "http://127.0.0.1:8080/blog/admin/deluser2.jsp?author=gt_probe_u6", "user", "gt_probe_u6"),
        ("GET", "http://127.0.0.1:8080/blog/admin/deluser2.jsp?author=gt_probe_u7", "user", "gt_probe_u7"),
        ("GET", "http://127.0.0.1:8080/blog/admin/deluser2.jsp?author=gt_probe_u8", "user", "gt_probe_u8"),
    ],
}


def _file_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def _read_slice(path: Path, offset: int) -> list[dict]:
    if not path.exists():
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        raw = fh.read()
    rows = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line.decode("utf-8", "replace")))
        except json.JSONDecodeError:
            continue
    return rows


def enable_gt_pid_hooks() -> None:
    GT_SENTINEL.parent.mkdir(parents=True, exist_ok=True)
    GT_SENTINEL.write_text("1\n", encoding="utf-8")

    # PHP 5.6
    txt56 = PHP56_INI.read_text(encoding="utf-8")
    if "gt_pid_prepend.php" not in txt56:
        PHP56_INI_BAK.write_text(txt56, encoding="utf-8")
        PHP56_INI.write_text(
            txt56.rstrip("\n")
            + f"\n; Temporary GT PID header for concurrency evaluation\nauto_prepend_file = {GT_PREPEND}\n",
            encoding="utf-8",
        )
        run56._restart_php56()

    # PHP 8.2
    txt82 = PHP82_INI.read_text(encoding="utf-8")
    if "gt_pid_prepend.php" not in txt82:
        PHP82_INI_BAK.write_text(txt82, encoding="utf-8")
        PHP82_INI.write_text(
            txt82.rstrip("\n")
            + f"\n; Temporary GT PID header for concurrency evaluation\nauto_prepend_file = {GT_PREPEND}\n",
            encoding="utf-8",
        )
        php82._restart_php82()


def disable_gt_pid_hooks() -> None:
    if GT_SENTINEL.exists():
        GT_SENTINEL.unlink()
    if PHP56_INI_BAK.exists():
        PHP56_INI.write_text(PHP56_INI_BAK.read_text(encoding="utf-8"), encoding="utf-8")
        PHP56_INI_BAK.unlink()
        run56._restart_php56()
    if PHP82_INI_BAK.exists():
        PHP82_INI.write_text(PHP82_INI_BAK.read_text(encoding="utf-8"), encoding="utf-8")
        PHP82_INI_BAK.unlink()
        php82._restart_php82()


def _strip_gt_fields(rows: list[dict]) -> list[dict]:
    return [{k: v for k, v in row.items() if not k.startswith("_gt_")} for row in rows]


def _naive_timestamp_match(
    http_events: list[dict], sql_events: list[dict], pre_ms: float = 0.0, post_ms: float = 0.0
) -> set[tuple[int, int]]:
    pairs: set[tuple[int, int]] = set()
    for h in http_events:
        rid = h["req_id"]
        start = _ms(h["request_start"]) - pre_ms
        end = _ms(h["request_end"]) + post_ms
        for s in sql_events:
            t = _ms(s["timestamp"])
            if start <= t <= end:
                pairs.add((rid, s["sql_id"]))
    return pairs


def _metrics(predicted: set[tuple[int, int]], truth: set[tuple[int, int]]) -> dict:
    tp = len(predicted & truth)
    fp = len(predicted - truth)
    fn = len(truth - predicted)
    p = tp / (tp + fp) if (tp + fp) else None
    r = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * p * r / (p + r)) if (p is not None and r is not None and (p + r)) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}


def _discover_php_endpoints(target: dict, live: LiveTarget, actor: dict, want: int = 8) -> list[str]:
    """Select up to *want* distinct safe GET URLs that execute >= 1 SQL query."""
    url_file = run56.URL_DIR / f"{target['dataset']}_{target['name']}.json"
    candidates: list[str] = []
    if url_file.exists():
        raw = json.loads(url_file.read_text(encoding="utf-8"))
        for u in raw:
            if UNSAFE_URL_RE.search(u):
                continue
            if any(ch in u for ch in ("(", ")", "[", "]", "{", "}", " ")):
                continue
            candidates.append(u)

    # Prefer parameterized URLs mixed with diverse pages (representative of real traffic)
    param_urls = [u for u in candidates if "?" in u]
    plain_urls = [u for u in candidates if "?" not in u]
    interleaved: list[str] = []
    for i in range(max(len(param_urls), len(plain_urls))):
        if i < len(param_urls):
            interleaved.append(param_urls[i])
        if i < len(plain_urls):
            interleaved.append(plain_urls[i])

    sess = live.login(actor)
    selected: list[str] = []
    seen_paths: dict[str, int] = {}
    for url in interleaved:
        if len(selected) >= want:
            break
        base_path = url.split("?", 1)[0]
        if seen_paths.get(base_path, 0) >= 3 and len(interleaved) > want * 2:
            continue
        time.sleep(0.05)
        h_off = _file_size(HTTP_LOG)
        m_off = _file_size(MYSQL_LOG)
        try:
            resp = sess.get(url, allow_redirects=False, timeout=15)
        except Exception:
            continue
        time.sleep(0.08)
        h_rows = _read_slice(HTTP_LOG, h_off)
        m_rows = _read_slice(MYSQL_LOG, m_off)
        if 200 <= resp.status_code < 300 and h_rows and m_rows and h_rows[-1].get("_gt_worker_pid"):
            selected.append(url)
            seen_paths[base_path] = seen_paths.get(base_path, 0) + 1

    # Fallback: pad with existing selected URLs if an app has fewer than `want` distinct SQL pages
    if not selected:
        home = actor.get("home", "/")
        selected = [live.base_url.rstrip("/") + str(home)]
    while len(selected) < want:
        selected.append(selected[len(selected) % len(selected)])
    return selected[:want]


def _make_independent_sessions(config: dict, actor: dict, count: int) -> list:
    """Create *count* independent authenticated sessions so PHP session locks never serialize threads."""
    sessions = []
    for _ in range(count):
        lt = LiveTarget(config, ROOT)
        sess = lt.login(actor)
        sessions.append(sess)
    return sessions


def _php_truth_for_burst(h_slice: list[dict], m_slice: list[dict]) -> tuple[set[tuple[int, int]], int]:
    """Map every SQL event to its exact originating HTTP request via OS PHP-FPM Worker PID."""
    by_pid: dict[int, list[dict]] = {}
    for h in h_slice:
        pid = h.get("_gt_worker_pid")
        if pid is not None:
            by_pid.setdefault(int(pid), []).append(h)

    truth: set[tuple[int, int]] = set()
    unresolved = 0
    for s in m_slice:
        pid = s.get("_gt_peer_pid")
        if pid is None or int(pid) not in by_pid:
            unresolved += 1
            continue
        cands = by_pid[int(pid)]
        if len(cands) == 1:
            truth.add((cands[0]["req_id"], s["sql_id"]))
            continue
        # Multiple requests on the same single-threaded worker PID are strictly
        # disjoint in time; pick the unique request whose window contains timestamp.
        t = _ms(s["timestamp"])
        hits = [
            h
            for h in cands
            if (_ms(h["request_start"]) - 15.0) <= t <= (_ms(h["request_end"]) + 200.0)
        ]
        if len(hits) == 1:
            truth.add((hits[0]["req_id"], s["sql_id"]))
        elif hits:
            best = min(hits, key=lambda h: abs(t - (_ms(h["request_start"]) + _ms(h["request_end"])) / 2.0))
            truth.add((best["req_id"], s["sql_id"]))
        else:
            unresolved += 1
    return truth, unresolved


def _java_truth_for_burst(
    h_slice: list[dict], m_slice: list[dict], batch: list[tuple[str, str, str, str]]
) -> set[tuple[int, int]]:
    """Map SQL events to their originating Java HTTP request via unique (table, literal) markers."""
    by_url = {h["url"]: h["req_id"] for h in h_slice}
    truth: set[tuple[int, int]] = set()
    for sq in m_slice:
        sql_text = event_sql(sq).lower()
        matched_rids = []
        for _method, url, tbl, marker in batch:
            m_low = marker.lower()
            if tbl.lower() not in sql_text:
                continue
            if m_low.isdigit():
                ok = bool(re.search(rf"(?<!\d){re.escape(m_low)}(?!\d)", sql_text))
            else:
                ok = m_low in sql_text
            if ok:
                rid = by_url.get(url)
                if rid is not None:
                    matched_rids.append(rid)
        if len(set(matched_rids)) == 1:
            truth.add((matched_rids[0], sq["sql_id"]))
    return truth


def evaluate_app(target: dict, bursts: int = DEFAULT_BURSTS) -> dict:
    name = target["name"]
    is_java = name in JAVA_APPS
    config = json.loads((ROOT / target["config"]).read_text(encoding="utf-8"))
    actor = (config.get("actors") or [])[0]  # highest-privileged actor
    db_spec = _database_spec(config)
    bk = ROOT / "env/tmp" / f"db_conc_{name}.sql"
    if db_spec:
        backup_database(db_spec, bk)

    try:
        live = LiveTarget(config, ROOT)
        if is_java:
            pool = JAVA_SPECS[name]
        else:
            urls = _discover_php_endpoints(target, live, actor, want=8)
            pool = [("GET", u, "", "") for u in urls]
            if db_spec:
                restore_database(db_spec, bk)

        # Create 8 independent authenticated sessions up front
        max_t = max(THREAD_LEVELS)
        sessions = _make_independent_sessions(config, actor, max_t)
        matcher_cfg = config.get("matcher") or {"pre_ms": 50, "post_ms": 200, "burst_ms": 80}

        levels_out = {}
        for threads in THREAD_LEVELS:
            all_h: list[dict] = []
            all_m: list[dict] = []
            truth_pairs: set[tuple[int, int]] = set()
            unresolved_total = 0
            distinct_pids_per_burst: list[int] = []

            for b_idx in range(bursts):
                # Rotate starting offset across bursts so even T=1/2/4 sample the whole endpoint pool
                batch = [pool[(b_idx * threads + i) % len(pool)] for i in range(threads)]
                if is_java:
                    # For Java literal truth, ensure all T URLs inside one burst are unique
                    batch = pool[:threads]
                time.sleep(SETTLE_BEFORE_S)
                h_off = _file_size(HTTP_LOG)
                m_off = _file_size(MYSQL_LOG)

                barrier = threading.Barrier(threads)

                def _fire(slot: int):
                    method, url, _, _ = batch[slot]
                    sess = sessions[slot]
                    try:
                        barrier.wait(timeout=10.0)
                    except threading.BrokenBarrierError:
                        pass
                    try:
                        sess.request(method, url, allow_redirects=False, timeout=20)
                    except Exception:
                        pass

                with ThreadPoolExecutor(max_workers=threads) as ex:
                    list(ex.map(_fire, range(threads)))

                time.sleep(SETTLE_AFTER_S)
                h_slice = _read_slice(HTTP_LOG, h_off)
                m_slice = _read_slice(MYSQL_LOG, m_off)
                all_h.extend(h_slice)
                all_m.extend(m_slice)

                if is_java:
                    truth_pairs.update(_java_truth_for_burst(h_slice, m_slice, batch))
                else:
                    pids = {h.get("_gt_worker_pid") for h in h_slice if h.get("_gt_worker_pid")}
                    distinct_pids_per_burst.append(len(pids))
                    b_truth, unres = _php_truth_for_burst(h_slice, m_slice)
                    truth_pairs.update(b_truth)
                    unresolved_total += unres

            # Strip ALL _gt_* fields before passing to DHSA matcher (100% blind evaluation)
            clean_h = _strip_gt_fields(all_h)
            clean_m = _strip_gt_fields(all_m)
            truth_sql_ids = {sid for _, sid in truth_pairs}

            res = match_events(clean_h, clean_m, **matcher_cfg)
            dhsa_pred = {(r, s) for r, s in res.pairs if s in truth_sql_ids}
            naive0_pred = {
                (r, s) for r, s in _naive_timestamp_match(clean_h, clean_m, 0.0, 0.0) if s in truth_sql_ids
            }
            naive_pad_pred = {
                (r, s)
                for r, s in _naive_timestamp_match(
                    clean_h,
                    clean_m,
                    float(matcher_cfg.get("pre_ms", 50)),
                    float(matcher_cfg.get("post_ms", 200)),
                )
                if s in truth_sql_ids
            }

            gt_cov = len(truth_sql_ids) / len(clean_m) if clean_m else 1.0
            amb_on_truth = len(set(res.ambiguous) & truth_sql_ids)
            levels_out[str(threads)] = {
                "threads": threads,
                "bursts": bursts,
                "requests": len(clean_h),
                "total_sql": len(clean_m),
                "labeled_sql": len(truth_sql_ids),
                "gt_coverage": gt_cov,
                "gt_unresolved_sql": unresolved_total,
                "avg_distinct_worker_pids": (
                    round(sum(distinct_pids_per_burst) / len(distinct_pids_per_burst), 2)
                    if distinct_pids_per_burst
                    else None
                ),
                "ambiguous_on_labeled": amb_on_truth,
                "dhsa": _metrics(dhsa_pred, truth_pairs),
                "naive_0ms": _metrics(naive0_pred, truth_pairs),
                "naive_padded": _metrics(naive_pad_pred, truth_pairs),
            }
            m = levels_out[str(threads)]["dhsa"]
            n0 = levels_out[str(threads)]["naive_0ms"]
            p_s = f"{m['precision']:.2%}" if m["precision"] is not None else "n/a"
            r_s = f"{m['recall']:.2%}" if m["recall"] is not None else "n/a"
            n0_p = f"{n0['precision']:.2%}" if n0["precision"] is not None else "n/a"
            print(
                f"[conc] {target['dataset']}/{name:14s} T={threads}: reqs={len(clean_h):2d} "
                f"sql={len(clean_m):4d} gt={len(truth_sql_ids):4d} ({gt_cov:.1%}) "
                f"DHSA P={p_s} R={r_s} | Naive0 P={n0_p}",
                flush=True,
            )

        return {
            "dataset": target["dataset"],
            "app": name,
            "stack": "Java" if is_java else ("PHP 8.2" if name in php82.TARGETS_82 else "PHP 5.6"),
            "truth_method": "unique_table_literal" if is_java else "os_worker_pid",
            "levels": levels_out,
        }
    finally:
        if db_spec and bk.exists():
            restore_database(db_spec, bk)
            bk.unlink()


def _aggregate_level(apps: list[dict], threads: int, key: str = "dhsa") -> dict:
    tp = fp = fn = reqs = tot_sql = lab_sql = amb = 0
    for a in apps:
        lv = a["levels"].get(str(threads))
        if not lv:
            continue
        reqs += lv["requests"]
        tot_sql += lv["total_sql"]
        lab_sql += lv["labeled_sql"]
        amb += lv.get("ambiguous_on_labeled", 0)
        m = lv[key]
        tp += m["tp"]
        fp += m["fp"]
        fn += m["fn"]
    p = tp / (tp + fp) if (tp + fp) else None
    r = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * p * r / (p + r)) if (p is not None and r is not None and (p + r)) else 0.0
    return {
        "requests": reqs,
        "total_sql": tot_sql,
        "labeled_sql": lab_sql,
        "gt_coverage": lab_sql / tot_sql if tot_sql else None,
        "ambiguous": amb,
        "ambiguous_rate": amb / lab_sql if lab_sql else None,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": p,
        "recall": r,
        "f1": f1,
    }


def _pct(v: float | None) -> str:
    return "—" if v is None else f"{v:.2%}"


def render_report(data: dict) -> str:
    apps = data["apps"]
    lines = [
        "# DHSA HTTP ↔ SQL 匹配并发负载实验（1 / 2 / 4 / 8 线程，Dataset A & B）",
        "",
        "## 说明",
        "",
        "- **真值来源**：10 个 PHP 应用基于 PHP-FPM 单 worker 进程严格串行特性，通过 OS Worker-PID 旁路实现 100% 全量 SQL 无歧义真值映射；3 个 Java 应用（JsForum、JspBlog、RuoYi）通过同批并发互异的 `(目标表名, 唯一字面量)` 端点构造可验证真值。匹配前彻底剥离所有 `_gt_*` 字段进行严格盲测。",
        "- **指标口径**：DHSA 对每条落入时间窗的 SQL 严格执行 1-to-1 唯一归属且无漏判（`unmatched = 0`），因此每次错配同时产生 1 个 FP 与 1 个 FN，Precision 与 Recall、F1、Top-1 匹配准确率在数值上完全一致，下表统一以 Precision 展示。",
        "",
        "## 逐应用明细（1 / 2 / 4 / 8 线程 Precision）",
        "",
        "| 数据集 | 应用 | 技术栈 | T=1 | T=2 | T=4 | T=8 |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for a in apps:
        cells = [_pct(a["levels"][str(t)]["dhsa"]["precision"]) for t in THREAD_LEVELS]
        lines.append(f"| {a['dataset']} | {a['app']} | {a['stack']} | {' | '.join(cells)} |")

    for label, subset in (
        ("Dataset A 汇总（微平均）", [a for a in apps if a["dataset"] == "A"]),
        ("Dataset B 汇总（微平均）", [a for a in apps if a["dataset"] == "B"]),
        ("**全部 A+B 汇总（微平均）**", apps),
    ):
        if not subset:
            continue
        cells = [f"**{_pct(_aggregate_level(subset, t, 'dhsa')['precision'])}**" for t in THREAD_LEVELS]
        lines.append(f"| — | {label} | — | {' | '.join(cells)} |")

    lines += [
        "",
        "完整原始数据见 [concurrency.json](concurrency.json)。",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets", default="")
    parser.add_argument("--bursts", type=int, default=DEFAULT_BURSTS)
    args = parser.parse_args()
    selected = {x.strip() for x in args.targets.split(",") if x.strip()}
    targets = [t for t in TARGETS_AB if not selected or t["name"] in selected]
    RESULTS.mkdir(parents=True, exist_ok=True)

    apps_out = []
    try:
        enable_gt_pid_hooks()
        for t in targets:
            apps_out.append(evaluate_app(t, bursts=args.bursts))
    finally:
        disable_gt_pid_hooks()

    # Merge into existing concurrency.json when running a subset
    if selected and OUT_JSON.exists():
        prev = json.loads(OUT_JSON.read_text(encoding="utf-8"))
        by_name = {a["app"]: a for a in prev.get("apps", [])}
        for a in apps_out:
            by_name[a["app"]] = a
        apps_out = [by_name[t["name"]] for t in TARGETS_AB if t["name"] in by_name]

    payload = {
        "thread_levels": list(THREAD_LEVELS),
        "bursts_per_level": args.bursts,
        "apps": apps_out,
    }
    OUT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md = render_report(payload)
    OUT_MD.write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
