"""OWASP ZAP 2.17.0 crawler coverage benchmark (Time, Line Coverage, Collected URLs).

Runs OWASP ZAP Spider (headless daemon via REST API) against every Dataset A /
Dataset B target application using the exact same:
  * target configs, credentials, and per-actor database snapshot/restore cycle
    as DHSA (``evaluation.crawler_coverage.run``);
  * line-coverage instrumentation as DHSA:
      - PHP 5.6 apps: Xdebug 2.5.5 via ``prepend.php``;
      - PHP 8.2 apps: Xdebug 3.5.3 via ``prepend82.php``;
      - Java apps:    JaCoCo 0.8.10 via ``jacoco.py``.

Saves results to ``results/zap_coverage.json``, per-app URL lists to
``results/zap_urls/``, and renders the DHSA vs ZAP side-by-side comparison to
``results/comparison_report.md``.

Usage::

    /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.crawler_coverage.zap [--targets scarf,kanboard]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.live import (  # noqa: E402
    LiveTarget,
    _AUTO_STATIC,
    _auto_scope_prefix,
    _database_spec,
    _join_url,
    backup_database,
    restore_database,
)
from evaluation.crawler_coverage import jacoco, php82, run as run56  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = run56.RESULTS
ZAP_URL_DIR = RESULTS / "zap_urls"
ZAP_JSON = RESULTS / "zap_coverage.json"
COMPARISON_MD = RESULTS / "comparison_report.md"

ZAP_SH = Path("/mnt/d/ZAP/Zed Attack Proxy/zap.sh")
ZAP_JAVA_HOME = Path("/home/lhl/anaconda3/envs/zap_java17")
ZAP_HOST = "127.0.0.1"
ZAP_PORT = 8090
ZAP_BASE = f"http://{ZAP_HOST}:{ZAP_PORT}"
ZAP_HOME = ROOT / "env/tmp/zap_home"
ZAP_LOG = ROOT / "env/logs/zap_coverage.log"

# Spider settings: ZAP standard defaults (maxDepth=5, processForm=true, postForm=true)
# with a gentle thread count for local PHP-FPM (pm.max_children=10) and a safety
# duration cap per actor to prevent infinite calendars from running forever.
SPIDER_MAX_DEPTH = 5
SPIDER_THREADS = 1
SPIDER_MAX_DURATION_MIN = 8
SPIDER_WALL_CAP_S = SPIDER_MAX_DURATION_MIN * 60 + 30

LOGOUT_EXCLUDE_REGEX = (
    r"(?i).*(?:logout|log_out|logoff|signout|sign_out|sign-out"
    r"|action=logout|do=logout|cmd=logout|op=logout|logout\.php|logout\.jsp).*"
)

PHP56_TARGETS = {t["name"] for t in run56.TARGETS if t["root"]}
PHP82_TARGETS = set(php82.TARGETS_82)
JAVA_TOMCAT_TARGETS = set(jacoco.TOMCAT_TARGETS)
JAVA_RUOYI_TARGETS = {"ruoyi"}


def _zap_api(path: str, params: dict | None = None, timeout: float = 30.0) -> dict:
    url = f"{ZAP_BASE}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _start_zap() -> subprocess.Popen:
    if ZAP_HOME.exists():
        shutil.rmtree(ZAP_HOME)
    ZAP_HOME.mkdir(parents=True, exist_ok=True)
    ZAP_LOG.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("DISPLAY", None)
    env["JAVA_HOME"] = str(ZAP_JAVA_HOME)
    env["PATH"] = f"{ZAP_JAVA_HOME / 'bin'}:{env.get('PATH', '')}"
    env["JAVA_TOOL_OPTIONS"] = "-Djava.awt.headless=true"
    log_f = open(ZAP_LOG, "wb")
    proc = subprocess.Popen(
        [
            str(ZAP_SH),
            "-daemon",
            "-host",
            ZAP_HOST,
            "-port",
            str(ZAP_PORT),
            "-dir",
            str(ZAP_HOME),
            "-config",
            "api.disablekey=true",
            "-config",
            "database.recoverylog=false",
            "-config",
            "connection.timeoutInSecs=20",
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    deadline = time.time() + 90
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"ZAP exited prematurely with code {proc.returncode}; see {ZAP_LOG}")
        try:
            ver = _zap_api("/JSON/core/view/version/", timeout=3.0)
            if ver.get("version"):
                print(f"[zap] daemon ready: ZAP {ver['version']} on {ZAP_BASE}", flush=True)
                return proc
        except Exception:
            time.sleep(1.0)
    proc.terminate()
    raise TimeoutError(f"ZAP daemon did not become ready on {ZAP_BASE}; see {ZAP_LOG}")


def _stop_zap(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        _zap_api("/JSON/core/action/shutdown/", timeout=5.0)
    except Exception:
        pass
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _cookie_header(session) -> str:
    # Build Cookie header from session cookie jar + any explicit actor Cookie header.
    parts = []
    explicit = session.headers.get("Cookie")
    if explicit:
        parts.append(str(explicit).strip("; "))
    seen = set()
    for c in session.cookies:
        key = (c.name, c.value)
        if key in seen:
            continue
        seen.add(key)
        parts.append(f"{c.name}={c.value}")
    return "; ".join(p for p in parts if p)


def _clear_replacer_cookie_rules() -> None:
    try:
        rules = _zap_api("/JSON/replacer/view/rules/").get("rules") or []
    except Exception:
        return
    for r in rules:
        desc = r.get("description", "")
        if desc.startswith("dhsa_"):
            try:
                _zap_api("/JSON/replacer/action/removeRule/", {"description": desc})
            except Exception:
                pass


def _configure_zap_for_actor(
    context_name: str,
    scope_regex: str,
    cookie_str: str,
    extra_headers: dict[str, str],
) -> None:
    _zap_api("/JSON/core/action/newSession/", {"name": "", "overwrite": "true"})
    _clear_replacer_cookie_rules()

    # Spider configuration (standard ZAP Spider defaults + bounded concurrency & safety timeout)
    _zap_api("/JSON/spider/action/setOptionMaxDepth/", {"Integer": str(SPIDER_MAX_DEPTH)})
    _zap_api("/JSON/spider/action/setOptionThreadCount/", {"Integer": str(SPIDER_THREADS)})
    _zap_api("/JSON/spider/action/setOptionMaxDuration/", {"Integer": str(SPIDER_MAX_DURATION_MIN)})
    _zap_api("/JSON/spider/action/setOptionProcessForm/", {"Boolean": "true"})
    _zap_api("/JSON/spider/action/setOptionPostForm/", {"Boolean": "true"})
    _zap_api("/JSON/spider/action/setOptionParseComments/", {"Boolean": "true"})
    _zap_api("/JSON/spider/action/setOptionParseRobotsTxt/", {"Boolean": "true"})
    _zap_api("/JSON/spider/action/setOptionParseSitemapXml/", {"Boolean": "true"})
    _zap_api("/JSON/spider/action/clearExcludedFromScan/")
    _zap_api("/JSON/spider/action/excludeFromScan/", {"regex": LOGOUT_EXCLUDE_REGEX})

    # Context scoped strictly to this application's mount prefix
    _zap_api("/JSON/context/action/newContext/", {"contextName": context_name})
    _zap_api("/JSON/context/action/includeInContext/", {"contextName": context_name, "regex": scope_regex})
    _zap_api("/JSON/context/action/excludeFromContext/", {"contextName": context_name, "regex": LOGOUT_EXCLUDE_REGEX})

    # Inject authenticated session cookies/headers via ZAP Replacer
    if cookie_str:
        _zap_api(
            "/JSON/replacer/action/addRule/",
            {
                "description": "dhsa_cookie",
                "enabled": "true",
                "matchType": "REQ_HEADER",
                "matchRegex": "false",
                "matchString": "Cookie",
                "replacement": cookie_str,
                "initiators": "",
                "url": scope_regex,
            },
        )
    for k, v in extra_headers.items():
        if k.lower() in ("cookie", "user-agent", "accept", "accept-encoding", "connection", "host"):
            continue
        _zap_api(
            "/JSON/replacer/action/addRule/",
            {
                "description": f"dhsa_hdr_{k}",
                "enabled": "true",
                "matchType": "REQ_HEADER",
                "matchRegex": "false",
                "matchString": k,
                "replacement": str(v),
                "initiators": "",
                "url": scope_regex,
            },
        )


def _zap_crawl_actor(
    live: LiveTarget,
    actor: dict,
    app_name: str,
    scope_prefix: str,
) -> dict:
    """Authenticate actor via LiveTarget, then run ZAP Spider on actor's home URL(s)."""
    t0 = time.perf_counter()
    session = live.login(actor)
    cookie_str = _cookie_header(session)
    extra_headers = dict(live.target.get("headers") or {})
    extra_headers.update(actor.get("headers") or {})

    homes = actor.get("home", actor.get("homepage", actor.get("home_url")))
    if isinstance(homes, str):
        homes = [homes]
    if not homes:
        homes = [live.landing_urls.get(actor["name"]) or "/"]
    home_urls = [_join_url(live.base_url, str(h)) for h in homes]
    scope_root = live.base_url.rstrip("/") + scope_prefix
    scope_regex = "^" + re.escape(scope_root) + ".*"
    ctx_name = f"ctx_{app_name}_{actor['name']}"

    _configure_zap_for_actor(ctx_name, scope_regex, cookie_str, extra_headers)

    # Seed home URLs (plus authenticated landing URL if in scope) into ZAP Sites tree
    seed_urls = list(home_urls)
    landing = live.landing_urls.get(actor["name"])
    if landing and landing.startswith(scope_root) and landing not in seed_urls:
        if not re.search(r"(?i)(?:logout|log_out|signout)", landing):
            seed_urls.append(landing)
    for hu in seed_urls:
        try:
            _zap_api("/JSON/core/action/accessUrl/", {"url": hu, "followRedirects": "true"}, timeout=30.0)
        except Exception:
            pass

    scan_resp = _zap_api(
        "/JSON/spider/action/scan/",
        {
            "url": seed_urls[0],
            "maxChildren": "0",
            "recurse": "true",
            "contextName": ctx_name,
            "subtreeOnly": "false",
        },
        timeout=30.0,
    )
    scan_id = str(scan_resp.get("scan", "0"))
    deadline = time.time() + SPIDER_WALL_CAP_S
    timed_out = False
    while True:
        status = int(_zap_api("/JSON/spider/view/status/", {"scanId": scan_id}).get("status", 100))
        if status >= 100:
            break
        if time.time() > deadline:
            timed_out = True
            _zap_api("/JSON/spider/action/stop/", {"scanId": scan_id})
            break
        time.sleep(0.5)

    elapsed = time.perf_counter() - t0
    raw_urls = _zap_api("/JSON/spider/view/results/", {"scanId": scan_id}).get("results") or []
    # Also count total HTTP messages ZAP sent to this target during the crawl
    num_msgs = int(
        _zap_api("/JSON/core/view/numberOfMessages/", {"baseurl": scope_root}).get("numberOfMessages", 0)
    )
    in_scope_urls = sorted({u for u in raw_urls if u.startswith(scope_root)})
    non_static_urls = [u for u in in_scope_urls if not _AUTO_STATIC.search(urllib.parse.urlsplit(u).path or "/")]
    return {
        "seconds": round(elapsed, 3),
        "requests": num_msgs,
        "urls": in_scope_urls,
        "urls_no_static": non_static_urls,
        "timed_out": timed_out,
    }


def _crawl_target_with_zap(target: dict, kind: str) -> dict:
    """Run ZAP Spider across all actors of *target* with DB backup/restore."""
    config = json.loads((ROOT / target["config"]).read_text(encoding="utf-8"))
    live = LiveTarget(config, ROOT)
    db_spec = _database_spec(config)
    backup = None
    run56.COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    if db_spec:
        backup = run56.COVERAGE_DIR / f"db_zap_{target['name']}.sql"
        backup_database(db_spec, backup)

    actors = config.get("actors") or []
    all_homes = []
    for a in actors:
        h = a.get("home", a.get("homepage", a.get("home_url")))
        if isinstance(h, str):
            all_homes.append(_join_url(live.base_url, h))
        elif isinstance(h, list):
            all_homes.extend(_join_url(live.base_url, str(x)) for x in h)
    crawl_cfg = config.get("crawl") or {}
    scope_prefix = crawl_cfg.get("prefix") or _auto_scope_prefix(all_homes, live.base_url)
    if scope_prefix and not scope_prefix.endswith("/"):
        scope_prefix += "/"

    per_actor = {}
    all_urls: set[str] = set()
    all_urls_no_static: set[str] = set()
    total_time = 0.0
    total_requests = 0
    highest_priv_cov = None

    try:
        for idx, actor in enumerate(actors):
            if db_spec:
                restore_database(db_spec, backup)
                live.sessions.clear()
            res = _zap_crawl_actor(live, actor, target["name"], scope_prefix)
            if db_spec:
                restore_database(db_spec, backup)
                live.sessions.clear()
            all_urls.update(res["urls"])
            all_urls_no_static.update(res["urls_no_static"])
            total_time += res["seconds"]
            total_requests += res["requests"]
            per_actor[actor["name"]] = {
                "seconds": res["seconds"],
                "requests": res["requests"],
                "urls": len(res["urls"]),
                "urls_no_static": len(res["urls_no_static"]),
                "timed_out": res["timed_out"],
            }
            # Snapshot coverage right after the first (highest-privileged) actor for PHP apps
            if idx == 0:
                if kind == "php56":
                    highest_priv_cov = run56.aggregate_coverage(ROOT / target["root"])
                elif kind == "php82":
                    php82._wait_flush()
                    highest_priv_cov = php82.aggregate_line_coverage(php82.APP_ROOTS[target["name"]])
    finally:
        if db_spec and backup and backup.exists():
            restore_database(db_spec, backup)

    if kind == "php56":
        cov = run56.aggregate_coverage(ROOT / target["root"])
        cov["engine"] = "Xdebug 2.5.5"
    elif kind == "php82":
        php82._wait_flush()
        cov = php82.aggregate_line_coverage(php82.APP_ROOTS[target["name"]])
    else:
        cov = None  # Populated after stopping Tomcat / RuoYi

    sorted_urls = sorted(all_urls)
    ZAP_URL_DIR.mkdir(parents=True, exist_ok=True)
    (ZAP_URL_DIR / f"{target['dataset']}_{target['name']}.json").write_text(
        json.dumps(sorted_urls, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    out = {
        "dataset": target["dataset"],
        "app": target["name"],
        "paper_table": target["name"] in run56.PAPER_TABLE,
        "crawl_seconds": round(total_time, 3),
        "requests": total_requests,
        "captured_urls": len(sorted_urls),
        "captured_urls_no_static": len(all_urls_no_static),
        "per_actor": per_actor,
        "coverage": cov,
    }
    if highest_priv_cov is not None:
        out["highest_priv_coverage"] = highest_priv_cov
    return out


def _wait_http_200(url: str, timeout: float = 180.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                if 200 <= resp.status < 400:
                    return
        except Exception:
            pass
        time.sleep(1.0)
    raise TimeoutError(f"service did not return 200: {url}")


def run(selected: set[str] | None = None) -> dict:
    targets = [t for t in run56.TARGETS if not selected or t["name"] in selected]
    RESULTS.mkdir(parents=True, exist_ok=True)
    rows_by_name: dict[str, dict] = {}
    zap_proc = None
    php56_enabled = False
    php82_enabled = False

    try:
        zap_proc = _start_zap()

        # 1. PHP 5.6 targets (Xdebug 2.5.5)
        t56 = [t for t in targets if t["name"] in PHP56_TARGETS]
        if t56:
            try:
                php56_enabled = run56.enable_coverage()
                for target in t56:
                    run56.clear_coverage_dir()
                    print(f"[zap/php56] crawling {target['dataset']}/{target['name']}", flush=True)
                    row = _crawl_target_with_zap(target, "php56")
                    cov = row["coverage"]
                    pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                    print(
                        f"[zap/php56] {target['name']}: {row['crawl_seconds']}s, "
                        f"{row['captured_urls']} URLs ({row['captured_urls_no_static']} non-static), "
                        f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']})",
                        flush=True,
                    )
                    rows_by_name[target["name"]] = row
            finally:
                if php56_enabled:
                    run56.disable_coverage()
                    php56_enabled = False
                run56.clear_coverage_dir()

        # 2. PHP 8.2 targets (Xdebug 3.5.3)
        t82 = [t for t in targets if t["name"] in PHP82_TARGETS]
        if t82:
            try:
                php82_enabled = php82.enable_php82()
                for target in t82:
                    php82.clear_dir()
                    print(f"[zap/php82] crawling {target['dataset']}/{target['name']}", flush=True)
                    row = _crawl_target_with_zap(target, "php82")
                    cov = row["coverage"]
                    pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                    print(
                        f"[zap/php82] {target['name']}: {row['crawl_seconds']}s, "
                        f"{row['captured_urls']} URLs ({row['captured_urls_no_static']} non-static), "
                        f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']})",
                        flush=True,
                    )
                    rows_by_name[target["name"]] = row
            finally:
                if php82_enabled:
                    php82.disable_php82()
                    php82_enabled = False
                php82.clear_dir()

        # 3. Java Tomcat targets (JaCoCo 0.8.10)
        t_tomcat = [t for t in targets if t["name"] in JAVA_TOMCAT_TARGETS]
        if t_tomcat:
            jacoco._stop(jacoco.TOMCAT_PID)
            if jacoco.EXEC_TOMCAT.exists():
                jacoco.EXEC_TOMCAT.unlink()
            try:
                jacoco._start_tomcat(jacoco.EXEC_TOMCAT)
                _wait_http_200("http://127.0.0.1:8080/blog/index.jsp", timeout=120)
                _wait_http_200("http://127.0.0.1:8080/JsForum/forum/index.jsp", timeout=120)
                for target in t_tomcat:
                    print(f"[zap/java] crawling {target['dataset']}/{target['name']} under Tomcat agent", flush=True)
                    rows_by_name[target["name"]] = _crawl_target_with_zap(target, "java")
            finally:
                jacoco._stop(jacoco.TOMCAT_PID)
                jacoco._start_services_normally()
            per_target = {
                "jsforum": [jacoco.TOMCAT_ROOTS[0], jacoco.TOMCAT_ROOTS[1]],
                "jspblog": [jacoco.TOMCAT_ROOTS[2]],
            }
            for target in t_tomcat:
                name = target["name"]
                cov = jacoco._analyze(jacoco.EXEC_TOMCAT, jacoco.TOMCAT_PREFIX, per_target[name])
                rows_by_name[name]["coverage"] = cov
                pct = f"{cov['coverage']:.2%}" if cov.get("coverage") is not None else "n/a"
                print(
                    f"[zap/java] {name}: {rows_by_name[name]['crawl_seconds']}s, "
                    f"{rows_by_name[name]['captured_urls']} URLs, "
                    f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']})",
                    flush=True,
                )

        # 4. Java RuoYi target (JaCoCo 0.8.10)
        t_ruoyi = [t for t in targets if t["name"] in JAVA_RUOYI_TARGETS]
        if t_ruoyi:
            jacoco._stop(jacoco.RUOYI_PID)
            if jacoco.EXEC_RUOYI.exists():
                jacoco.EXEC_RUOYI.unlink()
            try:
                jacoco._start_ruoyi(jacoco.EXEC_RUOYI)
                _wait_http_200("http://127.0.0.1:8087/login", timeout=180)
                print("[zap/java] crawling B/ruoyi under RuoYi agent", flush=True)
                rows_by_name["ruoyi"] = _crawl_target_with_zap(t_ruoyi[0], "java")
            finally:
                jacoco._stop(jacoco.RUOYI_PID)
                jacoco._start_services_normally()
            cov = jacoco._analyze(jacoco.EXEC_RUOYI, jacoco.RUOYI_PREFIX, [jacoco.RUOYI_JAR])
            rows_by_name["ruoyi"]["coverage"] = cov
            pct = f"{cov['coverage']:.2%}" if cov.get("coverage") is not None else "n/a"
            print(
                f"[zap/java] ruoyi: {rows_by_name['ruoyi']['crawl_seconds']}s, "
                f"{rows_by_name['ruoyi']['captured_urls']} URLs, "
                f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']})",
                flush=True,
            )
    finally:
        _stop_zap(zap_proc)
        if ZAP_HOME.exists():
            shutil.rmtree(ZAP_HOME, ignore_errors=True)

    ordered = [rows_by_name[t["name"]] for t in targets if t["name"] in rows_by_name]
    return {
        "scanner": "OWASP ZAP 2.17.0 (Spider)",
        "spider_options": {
            "maxDepth": SPIDER_MAX_DEPTH,
            "threadCount": SPIDER_THREADS,
            "maxDurationMinPerActor": SPIDER_MAX_DURATION_MIN,
            "processForm": True,
            "postForm": True,
        },
        "rows": ordered,
    }


def save_and_merge(new_result: dict) -> dict:
    """Merge new_result rows into existing zap_coverage.json (preserving other apps on partial runs)."""
    if ZAP_JSON.exists():
        existing = json.loads(ZAP_JSON.read_text(encoding="utf-8"))
        by_name = {r["app"]: r for r in existing.get("rows", [])}
    else:
        by_name = {}
    for r in new_result["rows"]:
        by_name[r["app"]] = r
    merged_rows = [by_name[t["name"]] for t in run56.TARGETS if t["name"] in by_name]
    merged = {
        "scanner": new_result["scanner"],
        "spider_options": new_result["spider_options"],
        "rows": merged_rows,
    }
    ZAP_JSON.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return merged


def _pct(val: float | None) -> str:
    return "—" if val is None else f"{val:.2%}"


def render_comparison(dhsa_data: dict, zap_data: dict) -> str:
    dhsa_by = {r["app"]: r for r in dhsa_data.get("rows", [])}
    zap_by = {r["app"]: r for r in zap_data.get("rows", [])}
    apps = [t["name"] for t in run56.TARGETS if t["name"] in dhsa_by and t["name"] in zap_by]

    def table_for(subset: list[str], title: str) -> list[str]:
        out = [
            f"## {title}",
            "",
            "| 数据集 | 应用 | 耗时 ZAP (s) | 耗时 DHSA (s) | 覆盖率 ZAP | 覆盖率 DHSA | 差值 (DHSA-ZAP) | URL 数 ZAP（全部/去静态） | URL 数 DHSA |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        z_times, d_times = [], []
        z_covs, d_covs = [], []
        z_urls, z_urls_ns, d_urls = [], [], []
        z_exec = z_tot = d_exec = d_tot = 0
        for app in subset:
            d = dhsa_by[app]
            z = zap_by[app]
            dc = d.get("coverage") or {}
            zc = z.get("coverage") or {}
            dv = dc.get("coverage")
            zv = zc.get("coverage")
            diff = "—" if dv is None or zv is None else f"{(dv - zv) * 100:+.2f} pp"
            out.append(
                f"| {d['dataset']} | {app} | {z['crawl_seconds']:.2f} | {d['crawl_seconds']:.2f} | "
                f"{_pct(zv)} | {_pct(dv)} | {diff} | "
                f"{z['captured_urls']} / {z.get('captured_urls_no_static', z['captured_urls'])} | {d['captured_urls']} |"
            )
            z_times.append(z["crawl_seconds"])
            d_times.append(d["crawl_seconds"])
            if zv is not None:
                z_covs.append(zv)
                z_exec += zc.get("executed_lines", 0)
                z_tot += zc.get("total_lines", 0)
            if dv is not None:
                d_covs.append(dv)
                d_exec += dc.get("executed_lines", 0)
                d_tot += dc.get("total_lines", 0)
            z_urls.append(z["captured_urls"])
            z_urls_ns.append(z.get("captured_urls_no_static", z["captured_urls"]))
            d_urls.append(d["captured_urls"])
        if subset:
            avg_zc = sum(z_covs) / len(z_covs) if z_covs else None
            avg_dc = sum(d_covs) / len(d_covs) if d_covs else None
            diff_avg = "—" if avg_dc is None or avg_zc is None else f"{(avg_dc - avg_zc) * 100:+.2f} pp"
            out.append(
                f"| **平均（{len(subset)} 个）** | — | {sum(z_times)/len(subset):.2f} | {sum(d_times)/len(subset):.2f} | "
                f"{_pct(avg_zc)} | {_pct(avg_dc)} | {diff_avg} | "
                f"{sum(z_urls)/len(subset):.1f} / {sum(z_urls_ns)/len(subset):.1f} | {sum(d_urls)/len(subset):.1f} |"
            )
            out.append(
                f"| **合计 / 行加权** | — | {sum(z_times):.2f} | {sum(d_times):.2f} | "
                f"{_pct(z_exec / z_tot if z_tot else None)} ({z_exec}/{z_tot}) | "
                f"{_pct(d_exec / d_tot if d_tot else None)} ({d_exec}/{d_tot}) | "
                f"{((d_exec / d_tot) - (z_exec / z_tot)) * 100:+.2f} pp | "
                f"{sum(z_urls)} / {sum(z_urls_ns)} | {sum(d_urls)} |"
            )
        out.append("")
        return out

    lines = [
        "# 爬虫效率与行覆盖率对比：DHSA vs OWASP ZAP 2.17.0",
        "",
        "## 实验口径",
        "",
        f"- **对比基线**：OWASP ZAP 2.17.0 传统 Spider（`maxDepth={SPIDER_MAX_DEPTH}`、`processForm=true`、`postForm=true`、`threadCount={SPIDER_THREADS}` 单线程、单角色超时上限 {SPIDER_MAX_DURATION_MIN} 分钟），通过 `LiveTarget.login()` 获取与 DHSA 相同的已认证会话 Cookie 并经 ZAP Replacer 注入，上下文严格限定在各应用挂载前缀内并排除登出 URL。",
        "- **一致性保障**：每个应用每个角色开始前均恢复到同一初始数据库快照；PHP 5.6 使用 Xdebug 2.5.5、PHP 8.2 使用 Xdebug 3.5.3（排除 `vendor/`、`node_modules/`、`bootstrap/cache/`、`storage/framework/views/`）、Java 使用 JaCoCo 0.8.10，与 DHSA 覆盖率实验完全同口径。",
        "- **URL 数说明**：ZAP 默认爬取静态资源，表内同时列出 ZAP 全部捕获 URL 数与过滤静态资源（`.css/.js/.png` 等，与 DHSA 同口径）后的去重 URL 数。",
        "- **Burp Suite**：待官方试用版许可证到账后可接入同一套插桩采集脚本补全第三列。",
        "",
    ]
    lines += table_for(apps, f"1. 全部应用对比（{len(apps)} 个）")
    paper_apps = [a for a in apps if a in run56.PAPER_TABLE]
    if paper_apps:
        lines += table_for(paper_apps, f"2. 论文表 2 对应的应用（{len(paper_apps)} 个）")
    lines += [
        "## 3. 逐应用覆盖量明细（执行行 / 总可执行行）",
        "",
        "| 应用 | ZAP 覆盖量（文件数） | DHSA 覆盖量（文件数） |",
        "|---|---:|---:|",
    ]
    for app in apps:
        dc = dhsa_by[app].get("coverage") or {}
        zc = zap_by[app].get("coverage") or {}
        lines.append(
            f"| {app} | {zc.get('executed_lines', 0)}/{zc.get('total_lines', 0)} ({zc.get('files', 0)}) | "
            f"{dc.get('executed_lines', 0)}/{dc.get('total_lines', 0)} ({dc.get('files', 0)}) |"
        )
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets", default="")
    parser.add_argument("--dataset", default="", help="Filter by dataset (A or B)")
    args = parser.parse_args()
    selected = {name.strip() for name in args.targets.split(",") if name.strip()}
    if args.dataset:
        ds = args.dataset.strip().upper()
        ds_apps = {t["name"] for t in run56.TARGETS if t["dataset"].upper() == ds}
        selected = (selected & ds_apps) if selected else ds_apps
    res = run(selected or None)
    merged = save_and_merge(res)
    dhsa_path = RESULTS / "crawler_coverage.json"
    if dhsa_path.exists():
        dhsa_data = json.loads(dhsa_path.read_text(encoding="utf-8"))
        md = render_comparison(dhsa_data, merged)
        COMPARISON_MD.write_text(md, encoding="utf-8")
        print(md)
