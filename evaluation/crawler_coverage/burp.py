"""Burp Suite Professional 2026.12.4 crawler coverage benchmark (Time, Line Coverage, Collected URLs).

Runs official Burp Suite Professional (headless via built-in REST API v0.1) in
single-threaded pure-crawl mode against Dataset A and Dataset B (13 applications)
using the exact same:
  * target configs, credentials, and per-actor database snapshot/restore cycle
    as DHSA (``evaluation.crawler_coverage.run``) and OWASP ZAP (``zap.py``);
  * line-coverage instrumentation:
      - PHP 5.6 apps: Xdebug 2.5.5 via ``prepend.php``;
      - PHP 8.2 apps: Xdebug 3.5.3 via ``prepend82.php``;
      - Java apps:    JaCoCo 0.8.10 via ``jacoco.py``.

To keep WSL2 memory usage low and stable (<= 7.6 GiB total RAM), Burp is
launched per actor with ``-Xmx1536m`` and a clean temporary project file that is
removed immediately after each crawl, and non-required backend services (such as
Tomcat / RuoYi during PHP runs) are kept stopped.

Saves results to ``results/burp_coverage.json``, per-app URL lists to
``results/burp_urls/``, and renders the 3-way DHSA vs ZAP vs Burp comparison to
``results/comparison_report.md`` (Dataset A & B only).

Usage::

    /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.crawler_coverage.burp --dataset A
    /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.crawler_coverage.burp --targets events_lister
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
BURP_URL_DIR = RESULTS / "burp_urls"
BURP_JSON = RESULTS / "burp_coverage.json"
ZAP_JSON = RESULTS / "zap_coverage.json"
DHSA_JSON = RESULTS / "crawler_coverage.json"
COMPARISON_MD = RESULTS / "comparison_report.md"

BURP_DIR = ROOT / "env/burpsuite_pro"
BURP_JAVA = BURP_DIR / "jre/bin/java"
BURP_JAR = BURP_DIR / "burpsuite.jar"
BURP_EXTRA_LIBS = BURP_DIR / "extra_libs/usr/lib/x86_64-linux-gnu"
BURP_DATA_DIR = ROOT / "env/tmp/burp_data"
BURP_TMP_DIR = ROOT / "env/tmp/burp_run"
BURP_LOG = ROOT / "env/logs/burp_coverage.log"

BURP_API_HOST = "127.0.0.1"
BURP_API_PORT = 1337
BURP_API_BASE = f"http://{BURP_API_HOST}:{BURP_API_PORT}/v0.1"

UPSTREAM_PROXY_HOST = "127.0.0.1"
UPSTREAM_PROXY_PORT = 18089

# Crawler parameters aligned with DHSA (depth=5, single-threaded) and ZAP (depth=5, threads=1, 8 min cap)
CRAWL_MAX_DEPTH = 5
CRAWL_CONCURRENCY = 1
CRAWL_MAX_DURATION_MIN = 8
CRAWL_WALL_CAP_S = CRAWL_MAX_DURATION_MIN * 60 + 30
BURP_XMX = "1536m"

LOGOUT_EXCLUDE_RE = re.compile(
    r"(?i)(?:logout|log_out|logoff|signout|sign_out|sign-out"
    r"|action=logout|do=logout|cmd=logout|op=logout|logout\.php|logout\.jsp)"
)

# Strictly Dataset A & B (13 apps; Dataset C excluded from coverage comparison)
TARGETS_AB = [t for t in run56.TARGETS if t["dataset"] in ("A", "B")]
PHP56_TARGETS = {t["name"] for t in TARGETS_AB if t["root"]}
PHP82_TARGETS = set(php82.TARGETS_82)
JAVA_TOMCAT_TARGETS = set(jacoco.TOMCAT_TARGETS)
JAVA_RUOYI_TARGETS = {"ruoyi"}


def _mem_avail_mb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except Exception:
        pass
    return -1


def _parse_cookie_str(cookie_str: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (cookie_str or "").split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _merge_cookies(existing_header: str, auth_cookies: dict[str, str]) -> str:
    merged = _parse_cookie_str(existing_header)
    merged.update(auth_cookies)
    return "; ".join(f"{k}={v}" for k, v in merged.items())


def _cookie_dict(session) -> dict[str, str]:
    out = _parse_cookie_str(str(session.headers.get("Cookie") or ""))
    for c in session.cookies:
        out[c.name] = c.value
    return out


class _BurpRecorderProxy:
    """Tiny loopback HTTP proxy for Burp's upstream_proxy.

    Records every exact in-scope URL requested by Burp's crawler, injects the
    actor's authenticated session cookies/headers, blocks logout/out-of-scope
    requests, and cuts off forwarding immediately once crawling finishes.
    """

    def __init__(
        self,
        scope_root: str,
        auth_cookies: dict[str, str],
        extra_headers: dict[str, str],
        host: str = UPSTREAM_PROXY_HOST,
        port: int = UPSTREAM_PROXY_PORT,
    ) -> None:
        self.scope_root = scope_root
        self.scope_parsed = urllib.parse.urlsplit(scope_root)
        self.auth_cookies = dict(auth_cookies)
        self.extra_headers = {
            k: str(v)
            for k, v in extra_headers.items()
            if k.lower() not in ("cookie", "user-agent", "accept", "accept-encoding", "connection", "host")
        }
        self.active = True
        self.lock = threading.Lock()
        self.urls: set[str] = set()
        self.urls_no_static: set[str] = set()
        self.requests = 0
        self.blocked = 0
        self._host = host
        self._port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else None

                # Build full URL from proxy-style request path
                raw_path = self.path
                if raw_path.startswith("http://") or raw_path.startswith("https://"):
                    full_url = raw_path
                    parsed = urllib.parse.urlsplit(full_url)
                else:
                    host_hdr = self.headers.get("Host") or proxy.scope_parsed.netloc
                    full_url = f"http://{host_hdr}{raw_path}"
                    parsed = urllib.parse.urlsplit(full_url)

                # Normalize fragment off
                clean_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))

                if not proxy.active:
                    self._send_simple(503, b"Crawl stopped")
                    return

                # Enforce strict scope & logout exclusion
                if not clean_url.startswith(proxy.scope_root) or LOGOUT_EXCLUDE_RE.search(clean_url):
                    with proxy.lock:
                        proxy.blocked += 1
                    self._send_simple(403, b"Blocked by benchmark scope")
                    return

                # Record exact URL
                is_static = bool(_AUTO_STATIC.search(parsed.path or "/"))
                with proxy.lock:
                    proxy.requests += 1
                    proxy.urls.add(clean_url)
                    if not is_static:
                        proxy.urls_no_static.add(clean_url)

                # Forward to local target with authenticated cookies/headers
                fwd_headers: dict[str, str] = {}
                hop_by_hop = {
                    "proxy-connection",
                    "connection",
                    "keep-alive",
                    "transfer-encoding",
                    "te",
                    "trailer",
                    "upgrade",
                }
                for k, v in self.headers.items():
                    if k.lower() in hop_by_hop:
                        continue
                    fwd_headers[k] = v
                if proxy.auth_cookies:
                    existing_cookie = fwd_headers.pop("Cookie", fwd_headers.pop("cookie", ""))
                    fwd_headers["Cookie"] = _merge_cookies(existing_cookie, proxy.auth_cookies)
                for k, v in proxy.extra_headers.items():
                    fwd_headers[k] = v
                fwd_headers["Connection"] = "close"

                target_host = parsed.hostname or "127.0.0.1"
                target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                req_target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

                conn = None
                try:
                    conn = http.client.HTTPConnection(target_host, target_port, timeout=20)
                    conn.request(self.command, req_target, body=body, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    self.send_response(resp.status, resp.reason)
                    for hk, hv in resp.getheaders():
                        low = hk.lower()
                        if low in ("transfer-encoding", "connection", "keep-alive", "content-length"):
                            continue
                        # Prevent target Set-Cookie from wiping authenticated session cookie in Burp Browser
                        if low == "set-cookie" and proxy.auth_cookies:
                            cname = hv.split("=", 1)[0].strip()
                            if cname in proxy.auth_cookies:
                                continue
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD" and resp_body:
                        self.wfile.write(resp_body)
                except Exception as exc:
                    self._send_simple(502, f"Proxy error: {exc}".encode("utf-8", "replace"))
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass

            def _send_simple(self, code: int, payload: bytes) -> None:
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(payload)
                except Exception:
                    pass

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle
            do_PATCH = _handle
            do_HEAD = _handle
            do_OPTIONS = _handle

            def do_CONNECT(self) -> None:
                self._send_simple(403, b"CONNECT disabled")

        ThreadingHTTPServer.allow_reuse_address = True
        self._server = ThreadingHTTPServer((self._host, self._port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.active = False
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None


def _burp_api(method: str, path: str, payload: dict | None = None, timeout: float = 30.0) -> tuple[int, dict, dict]:
    url = f"{BURP_API_BASE}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", "replace")
        raise RuntimeError(f"Burp API {method} {path} -> HTTP {err.code}: {body}") from err


def _write_burp_configs(run_dir: Path) -> tuple[Path, Path, Path]:
    run_dir.mkdir(parents=True, exist_ok=True)
    user_cfg_path = run_dir / "user_config.json"
    proj_cfg_path = run_dir / "project_config.json"
    proj_file = run_dir / "crawl.burp"

    user_cfg = {
        "user_options": {
            "misc": {
                "api": {
                    "enabled": True,
                    "insecure_mode": True,
                    "listen_mode": "loopback_only",
                    "port": BURP_API_PORT,
                },
                "enable_proxy_interception_at_startup": False,
                "pause_tasks_at_startup_default": False,
                "submit_feedback": False,
            }
        }
    }
    proj_cfg = {
        "project_options": {
            "connections": {
                "upstream_proxy": {
                    "use_user_options": False,
                    "servers": [
                        {
                            "enabled": True,
                            "destination_host": "127.0.0.1",
                            "proxy_host": UPSTREAM_PROXY_HOST,
                            "proxy_port": UPSTREAM_PROXY_PORT,
                            "auth_type": "none",
                        }
                    ],
                }
            },
            "misc": {
                "embedded_browser": {
                    "allow_running_without_sandbox": True,
                    "disable_gpu": True,
                }
            },
            "resource_pools": {
                "default_resource_pool": {
                    "name": "Default resource pool",
                    "auto_backoff": False,
                    "concurrent_request_limit": CRAWL_CONCURRENCY,
                    "concurrent_request_limit_enabled": True,
                    "throttle_interval_enabled": False,
                }
            },
        }
    }
    user_cfg_path.write_text(json.dumps(user_cfg, indent=2), encoding="utf-8")
    proj_cfg_path.write_text(json.dumps(proj_cfg, indent=2), encoding="utf-8")
    return user_cfg_path, proj_cfg_path, proj_file


def _start_burp(run_dir: Path) -> tuple[subprocess.Popen, object]:
    user_cfg, proj_cfg, proj_file = _write_burp_configs(run_dir)
    BURP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    BURP_LOG.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.pop("DISPLAY", None)
    old_ld = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = f"{BURP_EXTRA_LIBS}:{old_ld}" if old_ld else str(BURP_EXTRA_LIBS)

    log_f = open(BURP_LOG, "ab")
    proc = subprocess.Popen(
        [
            str(BURP_JAVA),
            "-Djava.awt.headless=true",
            f"-Xmx{BURP_XMX}",
            "-XX:+UseG1GC",
            "-jar",
            str(BURP_JAR),
            "--disable-auto-update",
            "--disable-extensions",
            f"--data-dir={BURP_DATA_DIR}",
            f"--user-config-file={user_cfg}",
            f"--config-file={proj_cfg}",
            f"--project-file={proj_file}",
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(f"Burp exited prematurely with code {proc.returncode}; see {BURP_LOG}")
        try:
            with urllib.request.urlopen(f"{BURP_API_BASE}/", timeout=2.0) as resp:
                if resp.status == 200:
                    return proc, log_f
        except Exception:
            time.sleep(0.5)
    _stop_burp(proc, log_f, run_dir)
    raise TimeoutError(f"Burp REST API did not become ready on {BURP_API_BASE}; see {BURP_LOG}")


def _stop_burp(proc: subprocess.Popen | None, log_f, run_dir: Path) -> None:
    if proc is not None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
    if log_f is not None:
        try:
            log_f.close()
        except Exception:
            pass
    shutil.rmtree(run_dir, ignore_errors=True)


def _crawl_only_config() -> dict:
    """CustomConfiguration JSON: pure crawl settings (depth=5, 8 min cap, forms on)."""
    return {
        "crawler": {
            "crawl_limits": {
                "maximum_crawl_time": CRAWL_MAX_DURATION_MIN,
                "maximum_request_count": 0,
                "maximum_unique_locations": 1500,
            },
            "crawl_optimization": {
                "crawl_strategy": "normal",
                "crawl_strategy_customized": False,
                "crawl_using_provided_logins_only": False,
                "maximum_link_depth": CRAWL_MAX_DEPTH,
            },
            "error_handling": {
                "consecutive_authentication_failures_before_pausing_task": 0,
                "number_of_follow_up_passes": 1,
                "pause_task_requests_timed_out_count": 0,
                "pause_task_requests_timed_out_percentage": 0,
            },
            "login_functions": {
                "attempt_to_self_register_a_user": False,
                "trigger_login_failures": False,
            },
            "customization": {
                "allow_all_clickables": True,
                "allow_out_of_scope_resources": False,
                "request_robots_txt": True,
                "request_sitemap": True,
                "request_speculative": True,
                "submit_forms": True,
            },
        }
    }


def _burp_crawl_actor(
    live: LiveTarget,
    actor: dict,
    app_name: str,
    scope_prefix: str,
) -> dict:
    """Authenticate actor via LiveTarget, then run a fresh Burp Suite Pro pure-crawl instance."""
    t_login0 = time.perf_counter()
    session = live.login(actor)
    login_elapsed = time.perf_counter() - t_login0
    auth_cookies = _cookie_dict(session)
    extra_headers = dict(live.target.get("headers") or {})
    extra_headers.update(actor.get("headers") or {})

    homes = actor.get("home", actor.get("homepage", actor.get("home_url")))
    if isinstance(homes, str):
        homes = [homes]
    if not homes:
        homes = [live.landing_urls.get(actor["name"]) or "/"]
    home_urls = [_join_url(live.base_url, str(h)) for h in homes]
    scope_root = live.base_url.rstrip("/") + scope_prefix
    parsed_root = urllib.parse.urlsplit(scope_root)

    seed_urls = list(home_urls)
    landing = live.landing_urls.get(actor["name"])
    if landing and landing.startswith(scope_root) and landing not in seed_urls:
        if not LOGOUT_EXCLUDE_RE.search(landing):
            seed_urls.append(landing)

    run_dir = BURP_TMP_DIR / f"{app_name}_{actor['name']}_{int(time.time())}"
    proxy = _BurpRecorderProxy(scope_root, auth_cookies, extra_headers)
    proc = None
    log_f = None
    timed_out = False
    final_status = "unknown"
    metrics: dict = {}

    try:
        proxy.start()
        proc, log_f = _start_burp(run_dir)

        scan_payload = {
            "urls": seed_urls,
            "protocol_option": "specified",
            "scope": {
                "type": "SimpleScope",
                "include": [{"rule": scope_root}],
                "exclude": [],
            },
            "scan_configurations": [
                {
                    "type": "CustomConfiguration",
                    "config": json.dumps(_crawl_only_config()),
                },
                {
                    "type": "NamedConfiguration",
                    "name": "Audit checks - passive",
                },
            ],
        }

        # Wait until Burp finishes loading the temporary project before timing the crawl
        post_deadline = time.time() + 45.0
        while True:
            t_crawl0 = time.perf_counter()
            try:
                _code, hdrs, _body = _burp_api("POST", "/scan", scan_payload, timeout=30.0)
                break
            except RuntimeError as exc:
                if "Project not yet loaded" in str(exc) and time.time() < post_deadline:
                    time.sleep(1.0)
                    continue
                raise
        loc = hdrs.get("location") or ""
        task_id = loc.rstrip("/").split("/")[-1]
        if not task_id:
            raise RuntimeError(f"Burp POST /scan did not return Location header: {hdrs}")

        deadline = time.time() + CRAWL_WALL_CAP_S
        last_activity_ts = t_crawl0
        last_sig = (0, 0, 0)
        done_100_since: float | None = None
        poll_failures = 0
        while True:
            try:
                _sc, _sh, prog = _burp_api("GET", f"/scan/{task_id}?issue_events=0", timeout=30.0)
                poll_failures = 0
            except Exception as exc:
                poll_failures += 1
                if proc.poll() is not None:
                    raise RuntimeError(f"Burp process exited during crawl (rc={proc.returncode})") from exc
                if time.time() > deadline:
                    timed_out = True
                    break
                if poll_failures >= 6:
                    raise
                time.sleep(2.0)
                continue
            final_status = str(prog.get("scan_status", "unknown"))
            metrics = prog.get("scan_metrics") or {}
            now = time.perf_counter()
            sig = (
                int(metrics.get("crawl_requests_made", 0)),
                int(metrics.get("crawl_unique_locations_visited", 0)),
                proxy.requests,
            )
            if sig != last_sig:
                last_sig = sig
                last_activity_ts = now
                done_100_since = None

            if final_status in ("succeeded", "failed"):
                break

            # Burp runs incremental crawl + passive audit; once progress reaches 100%
            # with empty crawl & audit queues and no new crawl activity for 3s, the
            # crawl phase is complete (remaining time is only idle Collaborator polling).
            prog_pct = int(metrics.get("crawl_and_audit_progress", 0))
            c_queued = int(metrics.get("crawl_requests_queued", 0))
            a_waiting = int(metrics.get("audit_queue_items_waiting", 0))
            if prog_pct >= 100 and c_queued == 0 and a_waiting == 0 and sig[0] > 0:
                if done_100_since is None:
                    done_100_since = now
                elif (now - done_100_since) >= 3.0:
                    final_status = "completed_100"
                    break
            else:
                done_100_since = None

            if time.time() > deadline:
                timed_out = True
                break
            time.sleep(0.5)

        crawl_elapsed = (
            max(0.1, last_activity_ts - t_crawl0)
            if final_status == "completed_100"
            else (time.perf_counter() - t_crawl0)
        )
        # Immediately disable forwarding so no post-crawl request touches coverage
        proxy.active = False
    finally:
        proxy.stop()
        _stop_burp(proc, log_f, run_dir)

    total_elapsed = login_elapsed + crawl_elapsed
    return {
        "seconds": round(total_elapsed, 3),
        "crawl_only_seconds": round(crawl_elapsed, 3),
        "requests": proxy.requests,
        "urls": sorted(proxy.urls),
        "urls_no_static": sorted(proxy.urls_no_static),
        "timed_out": timed_out,
        "scan_status": final_status,
        "burp_metrics": {
            "crawl_requests_made": metrics.get("crawl_requests_made", 0),
            "crawl_unique_locations_visited": metrics.get("crawl_unique_locations_visited", 0),
            "crawl_network_errors": metrics.get("crawl_network_errors", 0),
            "audit_requests_made": metrics.get("audit_requests_made", 0),
            "total_elapsed_time": metrics.get("total_elapsed_time", 0),
        },
    }


def _crawl_target_with_burp(target: dict, kind: str) -> dict:
    """Run Burp Suite Pro crawler across all actors of *target* with DB backup/restore."""
    config = json.loads((ROOT / target["config"]).read_text(encoding="utf-8"))
    live = LiveTarget(config, ROOT)
    db_spec = _database_spec(config)
    backup = None
    run56.COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    if db_spec:
        backup = run56.COVERAGE_DIR / f"db_burp_{target['name']}.sql"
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
            res = _burp_crawl_actor(live, actor, target["name"], scope_prefix)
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
                "scan_status": res["scan_status"],
                "burp_metrics": res["burp_metrics"],
            }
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
    BURP_URL_DIR.mkdir(parents=True, exist_ok=True)
    (BURP_URL_DIR / f"{target['dataset']}_{target['name']}.json").write_text(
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


def _ensure_base_services(need_php56: bool = False, need_php82: bool = False) -> None:
    """Start only the lightweight base services needed (never Tomcat/RuoYi until Java stage)."""
    env_dir = ROOT / "env"
    py = "/home/lhl/anaconda3/envs/dhsa/bin/python"

    def _running(pidfile: Path) -> bool:
        if not pidfile.exists():
            return False
        try:
            os.kill(int(pidfile.read_text().strip()), 0)
            return True
        except Exception:
            return False

    # Keep Tomcat & RuoYi stopped to preserve WSL2 RAM during PHP runs
    jacoco._stop(jacoco.TOMCAT_PID)
    jacoco._stop(jacoco.RUOYI_PID)

    if not _running(env_dir / "mysql_run/mysqld.pid"):
        subprocess.Popen(
            ["/usr/sbin/mysqld", f"--defaults-file={env_dir / 'my.cnf'}"],
            stdin=subprocess.DEVNULL,
            stdout=open(env_dir / "logs/mysqld_stdout.log", "ab"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(40):
            rc = subprocess.run(
                ["mysqladmin", f"--socket={env_dir / 'mysql_run/mysqld.sock'}", "-u", "root", "-proot", "ping", "--silent"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            if rc == 0:
                break
            time.sleep(0.5)

    if not _running(env_dir / "tmp/mysql_proxy.pid"):
        p = subprocess.Popen(
            [
                py,
                str(env_dir / "proxies/mysql_proxy.py"),
                "--listen-host", "127.0.0.1",
                "--listen-port", "3306",
                "--unix-socket", str(env_dir / "mysql_run/proxy.sock"),
                "--backend-host", "127.0.0.1",
                "--backend-port", "3307",
                "--log", str(env_dir / "logs/mysql_proxy.log"),
                "--jsonl", str(env_dir / "logs/mysql_proxy.jsonl"),
            ],
            stdin=subprocess.DEVNULL,
            stdout=open(env_dir / "logs/mysql_proxy_stdout.log", "ab"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        (env_dir / "tmp/mysql_proxy.pid").write_text(str(p.pid))
        time.sleep(0.5)

    if not _running(env_dir / "tmp/http_proxy.pid"):
        p = subprocess.Popen(
            [
                py,
                str(env_dir / "proxies/http_proxy.py"),
                "--host", "127.0.0.1",
                "--port", "8888",
                "--out-dir", str(env_dir / "logs/http_capture"),
                "--jsonl", str(env_dir / "logs/http_proxy.jsonl"),
            ],
            stdin=subprocess.DEVNULL,
            stdout=open(env_dir / "logs/http_proxy_stdout.log", "ab"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        (env_dir / "tmp/http_proxy.pid").write_text(str(p.pid))
        time.sleep(0.3)

    if need_php56 and not _running(env_dir / "tmp/php56-fpm.pid"):
        env56 = os.environ.copy()
        env56["LD_LIBRARY_PATH"] = str(env_dir / "php56/lib")
        subprocess.Popen(
            [
                str(env_dir / "php56/sbin/php-fpm"),
                "-c", str(env_dir / "php56/etc/php.ini"),
                "-y", str(env_dir / "php56/etc/php-fpm.conf"),
            ],
            env=env56,
            stdin=subprocess.DEVNULL,
            stdout=open(env_dir / "logs/php56-fpm-stdout.log", "ab"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        time.sleep(0.5)

    if need_php82 and not _running(env_dir / "tmp/php82-fpm.pid"):
        subprocess.Popen(
            [
                str(env_dir / "php82/php-fpm"),
                "-c", str(env_dir / "php82/php.ini"),
                "-y", str(env_dir / "php82/php-fpm.conf"),
            ],
            stdin=subprocess.DEVNULL,
            stdout=open(env_dir / "logs/php82-fpm-stdout.log", "ab"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        time.sleep(0.5)

    if not _running(env_dir / "tmp/nginx.pid"):
        subprocess.run(
            ["/usr/sbin/nginx", "-c", str(env_dir / "nginx.conf"), "-p", str(env_dir)],
            check=True,
        )


def run(selected: set[str] | None = None) -> dict:
    targets = [t for t in TARGETS_AB if not selected or t["name"] in selected]
    RESULTS.mkdir(parents=True, exist_ok=True)
    rows_by_name: dict[str, dict] = {}
    php56_enabled = False
    php82_enabled = False

    # 1. PHP 5.6 targets (Xdebug 2.5.5)
    t56 = [t for t in targets if t["name"] in PHP56_TARGETS]
    if t56:
        _ensure_base_services(need_php56=True, need_php82=False)
        try:
            php56_enabled = run56.enable_coverage()
            for target in t56:
                run56.clear_coverage_dir()
                print(
                    f"[burp/php56] crawling {target['dataset']}/{target['name']} (MemAvail={_mem_avail_mb()}MB)",
                    flush=True,
                )
                row = _crawl_target_with_burp(target, "php56")
                cov = row["coverage"]
                pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                print(
                    f"[burp/php56] {target['name']}: {row['crawl_seconds']}s, "
                    f"{row['captured_urls']} URLs ({row['captured_urls_no_static']} non-static), "
                    f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']}), "
                    f"MemAvail={_mem_avail_mb()}MB",
                    flush=True,
                )
                rows_by_name[target["name"]] = row
                save_and_merge(_pack_result([row]))
        finally:
            if php56_enabled:
                run56.disable_coverage()
                php56_enabled = False
            run56.clear_coverage_dir()

    # 2. PHP 8.2 targets (Xdebug 3.5.3)
    t82 = [t for t in targets if t["name"] in PHP82_TARGETS]
    if t82:
        _ensure_base_services(need_php56=False, need_php82=True)
        try:
            php82_enabled = php82.enable_php82()
            for target in t82:
                php82.clear_dir()
                print(
                    f"[burp/php82] crawling {target['dataset']}/{target['name']} (MemAvail={_mem_avail_mb()}MB)",
                    flush=True,
                )
                row = _crawl_target_with_burp(target, "php82")
                cov = row["coverage"]
                pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                print(
                    f"[burp/php82] {target['name']}: {row['crawl_seconds']}s, "
                    f"{row['captured_urls']} URLs ({row['captured_urls_no_static']} non-static), "
                    f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']}), "
                    f"MemAvail={_mem_avail_mb()}MB",
                    flush=True,
                )
                rows_by_name[target["name"]] = row
                save_and_merge(_pack_result([row]))
        finally:
            if php82_enabled:
                php82.disable_php82()
                php82_enabled = False
            php82.clear_dir()

    # 3. Java Tomcat targets (JaCoCo 0.8.10) — one at a time, clean JaCoCo per app!
    t_tomcat = [t for t in targets if t["name"] in JAVA_TOMCAT_TARGETS]
    if t_tomcat:
        _ensure_base_services(need_php56=False, need_php82=False)
        jacoco._stop(jacoco.TOMCAT_PID)
        if jacoco.EXEC_TOMCAT.exists():
            jacoco.EXEC_TOMCAT.unlink()
        try:
            jacoco._start_tomcat(jacoco.EXEC_TOMCAT)
            _wait_http_200("http://127.0.0.1:8080/blog/index.jsp", timeout=120)
            _wait_http_200("http://127.0.0.1:8080/JsForum/forum/index.jsp", timeout=120)
            for target in t_tomcat:
                print(
                    f"[burp/java] crawling {target['dataset']}/{target['name']} under Tomcat agent "
                    f"(MemAvail={_mem_avail_mb()}MB)",
                    flush=True,
                )
                rows_by_name[target["name"]] = _crawl_target_with_burp(target, "java")
        finally:
            jacoco._stop(jacoco.TOMCAT_PID)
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
                f"[burp/java] {name}: {rows_by_name[name]['crawl_seconds']}s, "
                f"{rows_by_name[name]['captured_urls']} URLs ({rows_by_name[name]['captured_urls_no_static']} non-static), "
                f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']}), MemAvail={_mem_avail_mb()}MB",
                flush=True,
            )
            save_and_merge(_pack_result([rows_by_name[name]]))

    # 4. Java RuoYi target (JaCoCo 0.8.10)
    t_ruoyi = [t for t in targets if t["name"] in JAVA_RUOYI_TARGETS]
    if t_ruoyi:
        _ensure_base_services(need_php56=False, need_php82=False)
        jacoco._stop(jacoco.RUOYI_PID)
        if jacoco.EXEC_RUOYI.exists():
            jacoco.EXEC_RUOYI.unlink()
        try:
            jacoco._start_ruoyi(jacoco.EXEC_RUOYI)
            _wait_http_200("http://127.0.0.1:8087/login", timeout=180)
            time.sleep(1.5)
            print(f"[burp/java] crawling B/ruoyi under RuoYi agent (MemAvail={_mem_avail_mb()}MB)", flush=True)
            rows_by_name["ruoyi"] = _crawl_target_with_burp(t_ruoyi[0], "java")
        finally:
            jacoco._stop(jacoco.RUOYI_PID)
        cov = jacoco._analyze(jacoco.EXEC_RUOYI, jacoco.RUOYI_PREFIX, [jacoco.RUOYI_JAR])
        rows_by_name["ruoyi"]["coverage"] = cov
        pct = f"{cov['coverage']:.2%}" if cov.get("coverage") is not None else "n/a"
        print(
            f"[burp/java] ruoyi: {rows_by_name['ruoyi']['crawl_seconds']}s, "
            f"{rows_by_name['ruoyi']['captured_urls']} URLs ({rows_by_name['ruoyi']['captured_urls_no_static']} non-static), "
            f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']}), MemAvail={_mem_avail_mb()}MB",
            flush=True,
        )
        save_and_merge(_pack_result([rows_by_name["ruoyi"]]))

    ordered = [rows_by_name[t["name"]] for t in targets if t["name"] in rows_by_name]
    return _pack_result(ordered)


def _pack_result(rows: list[dict]) -> dict:
    return {
        "scanner": "Burp Suite Professional 2026.12.4 (Crawler)",
        "crawler_options": {
            "crawlStrategy": "normal",
            "maxLinkDepth": CRAWL_MAX_DEPTH,
            "concurrentRequestLimit": CRAWL_CONCURRENCY,
            "maxCrawlTimeMinPerActor": CRAWL_MAX_DURATION_MIN,
            "submitForms": True,
            "auditDisabled": True,
        },
        "rows": rows,
    }


def save_and_merge(new_result: dict) -> dict:
    if BURP_JSON.exists():
        existing = json.loads(BURP_JSON.read_text(encoding="utf-8"))
        by_name = {r["app"]: r for r in existing.get("rows", [])}
    else:
        by_name = {}
    for r in new_result["rows"]:
        by_name[r["app"]] = r
    merged_rows = [by_name[t["name"]] for t in TARGETS_AB if t["name"] in by_name]
    merged = {
        "scanner": new_result["scanner"],
        "crawler_options": new_result["crawler_options"],
        "rows": merged_rows,
    }
    BURP_JSON.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return merged


def _pct(val: float | None) -> str:
    return "—" if val is None else f"{val:.2%}"


def render_three_way_comparison(dhsa_data: dict, zap_data: dict, burp_data: dict) -> str:
    dhsa_by = {r["app"]: r for r in dhsa_data.get("rows", [])}
    zap_by = {r["app"]: r for r in zap_data.get("rows", [])}
    burp_by = {r["app"]: r for r in burp_data.get("rows", [])}
    apps = [t["name"] for t in TARGETS_AB if t["name"] in dhsa_by and t["name"] in zap_by and t["name"] in burp_by]

    def table_for(subset: list[str], title: str) -> list[str]:
        out = [
            f"## {title}",
            "",
            "| 数据集 | 应用 | 耗时 DHSA (s) | 耗时 ZAP (s) | 耗时 Burp (s) | 覆盖率 DHSA | 覆盖率 ZAP | 覆盖率 Burp | URL 数 DHSA | URL 数 ZAP（全部/去静态） | URL 数 Burp（全部/去静态） |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        dt, zt, bt = [], [], []
        dc_l, zc_l, bc_l = [], [], []
        du, zu, zuns, bu, buns = [], [], [], [], []
        de = dtt = ze = ztt = be = btt = 0
        for app in subset:
            d, z, b = dhsa_by[app], zap_by[app], burp_by[app]
            dc, zc, bc = d.get("coverage") or {}, z.get("coverage") or {}, b.get("coverage") or {}
            dv, zv, bv = dc.get("coverage"), zc.get("coverage"), bc.get("coverage")
            out.append(
                f"| {d['dataset']} | {app} | {d['crawl_seconds']:.2f} | {z['crawl_seconds']:.2f} | {b['crawl_seconds']:.2f} | "
                f"{_pct(dv)} | {_pct(zv)} | {_pct(bv)} | "
                f"{d['captured_urls']} | {z['captured_urls']} / {z.get('captured_urls_no_static', z['captured_urls'])} | "
                f"{b['captured_urls']} / {b.get('captured_urls_no_static', b['captured_urls'])} |"
            )
            dt.append(d["crawl_seconds"]); zt.append(z["crawl_seconds"]); bt.append(b["crawl_seconds"])
            if dv is not None: dc_l.append(dv); de += dc.get("executed_lines", 0); dtt += dc.get("total_lines", 0)
            if zv is not None: zc_l.append(zv); ze += zc.get("executed_lines", 0); ztt += zc.get("total_lines", 0)
            if bv is not None: bc_l.append(bv); be += bc.get("executed_lines", 0); btt += bc.get("total_lines", 0)
            du.append(d["captured_urls"])
            zu.append(z["captured_urls"]); zuns.append(z.get("captured_urls_no_static", z["captured_urls"]))
            bu.append(b["captured_urls"]); buns.append(b.get("captured_urls_no_static", b["captured_urls"]))
        if subset:
            n = len(subset)
            out.append(
                f"| **平均（{n} 个）** | — | {sum(dt)/n:.2f} | {sum(zt)/n:.2f} | {sum(bt)/n:.2f} | "
                f"{_pct(sum(dc_l)/len(dc_l) if dc_l else None)} | {_pct(sum(zc_l)/len(zc_l) if zc_l else None)} | "
                f"{_pct(sum(bc_l)/len(bc_l) if bc_l else None)} | "
                f"{sum(du)/n:.1f} | {sum(zu)/n:.1f} / {sum(zuns)/n:.1f} | {sum(bu)/n:.1f} / {sum(buns)/n:.1f} |"
            )
            out.append(
                f"| **合计 / 行加权** | — | {sum(dt):.2f} | {sum(zt):.2f} | {sum(bt):.2f} | "
                f"{_pct(de/dtt if dtt else None)} | {_pct(ze/ztt if ztt else None)} | {_pct(be/btt if btt else None)} | "
                f"{sum(du)} | {sum(zu)} / {sum(zuns)} | {sum(bu)} / {sum(buns)} |"
            )
        out.append("")
        return out

    lines = [
        "# 爬虫效率与行覆盖率三方对比：DHSA vs OWASP ZAP 2.17.0 vs Burp Suite Professional 2026.12.4",
        "",
        "## 实验口径（Dataset A & B，单线程公平对比）",
        "",
        f"- **DHSA**：单线程动态爬虫（默认最大深度 5）。",
        f"- **OWASP ZAP 2.17.0**：传统 Spider（`maxDepth=5`、`threadCount=1` 单线程、`processForm=true`、`postForm=true`、单角色超时上限 8 分钟）。",
        f"- **Burp Suite Professional 2026.12.4**：官方正版 Crawler（`crawl_strategy=normal`、`maximum_link_depth={CRAWL_MAX_DEPTH}`、`concurrent_request_limit={CRAWL_CONCURRENCY}` 单并发、`submit_forms=true`、单角色超时上限 {CRAWL_MAX_DURATION_MIN} 分钟、关闭全部 Audit 检查仅做纯爬取）。",
        "- **一致性保障**：三者使用完全相同的已认证会话与逐角色数据库快照恢复流程；PHP 5.6 用 Xdebug 2.5.5、PHP 8.2 用 Xdebug 3.5.3、Java 用 JaCoCo 0.8.10 统计行覆盖率。",
        "",
    ]
    lines += table_for(apps, f"1. 已完成应用三方对比（{len(apps)} 个）")
    paper_apps = [a for a in apps if a in run56.PAPER_TABLE]
    if paper_apps:
        lines += table_for(paper_apps, f"2. 论文表 2 对应应用（{len(paper_apps)} 个）")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets", default="")
    parser.add_argument("--dataset", default="", help="Filter by dataset (A or B)")
    args = parser.parse_args()
    selected = {name.strip() for name in args.targets.split(",") if name.strip()}
    if args.dataset:
        ds = args.dataset.strip().upper()
        ds_apps = {t["name"] for t in TARGETS_AB if t["dataset"].upper() == ds}
        selected = (selected & ds_apps) if selected else ds_apps
    res = run(selected or None)
    merged = save_and_merge(res)
    if DHSA_JSON.exists() and ZAP_JSON.exists():
        md = render_three_way_comparison(
            json.loads(DHSA_JSON.read_text(encoding="utf-8")),
            json.loads(ZAP_JSON.read_text(encoding="utf-8")),
            merged,
        )
        COMPARISON_MD.write_text(md, encoding="utf-8")
        print(md)
