"""Staged, low-memory live ablation runner for DHSA on Dataset A + Dataset B (13 apps).

Runs four end-to-end live variants (with Dual Validation ablations extracted from Full DHSA):
  - full                  : Complete DHSA (URL dedup + form filling + HTTP-SQL resource inference + dual validation)
  - wo_url_dedup          : w/o structural URL deduplication
  - wo_form_filling       : w/o automated form filling
  - wo_resource_inference : w/o sensitive resource inference & targeted attack vector generation
                            (reuses `full` crawl traces for exact ceteris-paribus comparison)

Each runtime stack (php56, php82, java) runs in two clean phases:
  Phase 1 (Coverage Crawl) : Xdebug / JaCoCo enabled -> collect_only=True -> exact crawler line coverage
  Phase 2 (Attack Replay)  : Xdebug / JaCoCo disabled -> reuse_crawl_dir -> exact live attack timing & TP/FP/FN

Usage:
  /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.ablation_live.run --stage php56
  /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.ablation_live.run --stage php82
  /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.ablation_live.run --stage java
  /home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.ablation_live.run --stage report
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path("/home/lhl/dhsa")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.live import run_live_pipeline  # noqa: E402
from evaluation.crawler_coverage import burp, jacoco, php82, run as run56  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"

PHP56_APPS = ("events_lister", "phpcalendar", "phpns", "phpoll", "scarf", "wackopicko", "wordpress")
PHP82_APPS = ("freescout", "kanboard", "snipe")
TOMCAT_APPS = ("jsforum", "jspblog")
RUOYI_APPS = ("ruoyi",)
CRAWL_VARIANTS = ("full", "wo_url_dedup", "wo_form_filling")
ATTACK_VARIANTS = ("full", "wo_url_dedup", "wo_form_filling", "wo_resource_inference")

TARGETS_BY_NAME = {t["name"]: t for t in run56.TARGETS if t["dataset"] in ("A", "B")}


def _kill_artisan_queue() -> None:
    """Ensure FreeScout's background queue worker never holds the PHP 8.2 stack.

    Targets only PHP processes running an ``artisan queue:work`` command so an
    unrelated process whose command line merely mentions the pattern is never
    signalled.
    """
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,args="], text=True, stderr=subprocess.DEVNULL
        )
    except Exception:
        out = ""
    for line in out.splitlines():
        line = line.strip()
        if not line or "artisan queue:work" not in line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        pid_s, args = parts
        exe = Path(args.split(None, 1)[0]).name.lower()
        if not exe.startswith("php"):
            continue
        try:
            os.kill(int(pid_s), signal.SIGTERM)
        except Exception:
            pass
    time.sleep(0.2)


def _restore_stale_ini(ini_path: Path, backup_path: Path) -> None:
    """Restore a temporary coverage php.ini backup left by an interrupted run."""
    if backup_path.exists():
        ini_path.write_text(backup_path.read_text(encoding="utf-8"), encoding="utf-8")
        backup_path.unlink()


def _restore_all_php_inis() -> None:
    for ini_path, backup_path in (
        (run56.PHP_INI, run56.PHP_INI_BACKUP),
        (php82.PHP82_INI, php82.PHP82_INI_BACKUP),
    ):
        try:
            _restore_stale_ini(ini_path, backup_path)
        except Exception:
            pass


def _warmup_php82(timeout: float = 60.0) -> None:
    """Fail fast if PHP 8.2 FPM did not bind cleanly for FreeScout / Snipe-IT."""
    urls = ("http://127.0.0.1:8086/login", "http://127.0.0.1:8082/login")
    pending = set(urls)
    last: dict[str, str] = {}
    deadline = time.time() + timeout
    while pending and time.time() < deadline:
        for url in list(pending):
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    if 200 <= resp.status < 400:
                        pending.discard(url)
                    else:
                        last[url] = f"HTTP {resp.status}"
            except Exception as exc:
                last[url] = str(exc)
        if pending:
            time.sleep(0.5)
    if pending:
        raise RuntimeError(f"PHP 8.2 FPM warmup failed for {sorted(pending)}: {last}")


def _stop_pid(pid_path: Path, timeout: float = 20.0) -> None:
    if not pid_path.exists():
        return
    try:
        pid = int(pid_path.read_text().strip())
    except (OSError, ValueError):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)


def _start_php56_only() -> None:
    env56 = os.environ.copy()
    env56["LD_LIBRARY_PATH"] = str(ROOT / "env/php56/lib")
    subprocess.Popen(
        [
            str(ROOT / "env/php56/sbin/php-fpm"),
            "-c", str(ROOT / "env/php56/etc/php.ini"),
            "-y", str(ROOT / "env/php56/etc/php-fpm.conf"),
        ],
        env=env56,
        stdin=subprocess.DEVNULL,
        stdout=open(ROOT / "env/logs/php56-fpm-stdout.log", "ab"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    time.sleep(0.8)


def _start_php82_only() -> None:
    _kill_artisan_queue()
    subprocess.Popen(
        [
            str(ROOT / "env/php82/php-fpm"),
            "-c", str(ROOT / "env/php82/php.ini"),
            "-y", str(ROOT / "env/php82/php-fpm.conf"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=open(ROOT / "env/logs/php82-fpm-stdout.log", "ab"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    time.sleep(0.8)


def _variant_dir(variant: str, app: str) -> Path:
    return RESULTS / variant / app


def _make_config(app: str, variant: str, *, uncapped: bool = False) -> tuple[dict, Path]:
    target = TARGETS_BY_NAME[app]
    cfg_path = ROOT / target["config"]
    cfg = copy.deepcopy(json.loads(cfg_path.read_text(encoding="utf-8")))
    cfg["output_dir"] = str(_variant_dir(variant, app))
    crawl_cfg = dict(cfg.get("crawl") or {})
    attack_cfg = dict(cfg.get("attack") or {})
    if variant == "wo_url_dedup":
        crawl_cfg["url_dedup"] = False
    elif variant == "wo_form_filling":
        crawl_cfg["forms"] = False
    elif variant == "wo_resource_inference":
        attack_cfg["resource_inference"] = False
    if variant != "full":
        # Only the full variant is evaluated with Feedback (dual-validation
        # ablation); DHSA does not use feedback snapshots.
        attack_cfg["capture_feedback"] = False
    if uncapped:
        attack_cfg["max_cases"] = 0
    cfg["crawl"] = crawl_cfg
    cfg["attack"] = attack_cfg
    return cfg, cfg_path


def _crawl_done(variant: str, app: str) -> bool:
    d = _variant_dir(variant, app)
    return (d / "traces/crawl_meta.json").exists() and (d / "coverage.json").exists()


def _attack_done(variant: str, app: str) -> bool:
    return (_variant_dir(variant, app) / "dhsa_report.json").exists()


def _save_coverage(variant: str, app: str, cov: dict | None, engine: str) -> None:
    d = _variant_dir(variant, app)
    d.mkdir(parents=True, exist_ok=True)
    (d / "coverage.json").write_text(
        json.dumps({"engine": engine, "coverage": cov}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _run_attack_variants(
    apps: tuple[str, ...],
    *,
    resume: bool,
    variants: tuple[str, ...] = ATTACK_VARIANTS,
    uncapped: bool = False,
) -> None:
    for app in apps:
        for variant in variants:
            if resume and _attack_done(variant, app):
                print(f"[skip-attack] {variant}/{app} already done", flush=True)
                continue
            reuse_dir = _variant_dir("full" if variant == "wo_resource_inference" else variant, app)
            cfg, cfg_path = _make_config(app, variant, uncapped=uncapped)
            print(
                f"[attack] {variant}/{app} (MemAvail={burp._mem_avail_mb()}MB)",
                flush=True,
            )
            rep = run_live_pipeline(
                cfg,
                base_dir=ROOT,
                config_path=cfg_path,
                reuse_crawl_dir=reuse_dir,
            )
            ag = rep["stages"]["attack_generation"]
            tm = rep["stages"]["timing"]
            pc = rep["stages"]["paradigm_comparison"]
            um = (pc.get("unit_metrics") or pc.get("metrics") or {}).get("DHSA", {})
            print(
                f"[attack-done] {variant}/{app}: raw={ag['raw_attack_vectors']} exec={ag['executed_attack_vectors']} "
                f"crawl={tm['crawl_seconds']}s atk={tm['attack_seconds']}s "
                f"DHSA={um.get('TP')}/{um.get('FP')}/{um.get('FN')} MemAvail={burp._mem_avail_mb()}MB",
                flush=True,
            )


def run_stage_php56(
    *,
    apps: tuple[str, ...] = PHP56_APPS,
    resume: bool = True,
    variants: tuple[str, ...] = ATTACK_VARIANTS,
    uncapped: bool = False,
) -> None:
    print(f"=== Stage PHP 5.6 ({len(apps)} apps) | MemAvail={burp._mem_avail_mb()}MB ===", flush=True)
    _restore_stale_ini(run56.PHP_INI, run56.PHP_INI_BACKUP)
    burp._ensure_base_services(need_php56=False, need_php82=False)
    _stop_pid(ROOT / "env/tmp/php82-fpm.pid")
    _stop_pid(ROOT / "env/tmp/php56-fpm.pid")
    jacoco._stop(jacoco.TOMCAT_PID)
    jacoco._stop(jacoco.RUOYI_PID)

    # Pass 1: Coverage-instrumented trace collection
    need_crawl = any(not (resume and _crawl_done(v, a)) for a in apps for v in CRAWL_VARIANTS)
    if need_crawl:
        ini_text = run56.PHP_INI.read_text(encoding="utf-8")
        if "auto_prepend_file" in ini_text:
            raise RuntimeError("env/php56/etc/php.ini already contains auto_prepend_file")
        run56.PHP_INI_BACKUP.parent.mkdir(parents=True, exist_ok=True)
        run56.PHP_INI_BACKUP.write_text(ini_text, encoding="utf-8")
        try:
            run56.PHP_INI.write_text(
                ini_text.rstrip("\n")
                + "\n; DHSA live ablation coverage (temporary, restored after pass 1)\n"
                + f"auto_prepend_file = {run56.PREPEND}\n",
                encoding="utf-8",
            )
            _start_php56_only()
            for app in apps:
                target = TARGETS_BY_NAME[app]
                for variant in CRAWL_VARIANTS:
                    if resume and _crawl_done(variant, app):
                        print(f"[skip-crawl] php56 {variant}/{app}", flush=True)
                        continue
                    run56.clear_coverage_dir()
                    cfg, cfg_path = _make_config(app, variant, uncapped=uncapped)
                    print(f"[crawl-php56] {variant}/{app} (MemAvail={burp._mem_avail_mb()}MB)", flush=True)
                    meta = run_live_pipeline(
                        cfg, base_dir=ROOT, config_path=cfg_path, collect_only=True
                    )
                    cov = run56.aggregate_coverage(ROOT / target["root"])
                    _save_coverage(variant, app, cov, "Xdebug 2.5.5")
                    pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                    print(
                        f"[crawl-php56-done] {variant}/{app}: {meta['crawl_seconds']}s, "
                        f"{meta['requests']} reqs, {meta['captured_urls']} URLs, cov={pct} "
                        f"({cov['executed_lines']}/{cov['total_lines']})",
                        flush=True,
                    )
        finally:
            _stop_pid(ROOT / "env/tmp/php56-fpm.pid")
            if run56.PHP_INI_BACKUP.exists():
                run56.PHP_INI.write_text(run56.PHP_INI_BACKUP.read_text(encoding="utf-8"), encoding="utf-8")
                run56.PHP_INI_BACKUP.unlink()
            run56.clear_coverage_dir()

    # Pass 2: Uninstrumented live attack replay
    try:
        _start_php56_only()
        _run_attack_variants(apps, resume=resume, variants=variants, uncapped=uncapped)
    finally:
        _stop_pid(ROOT / "env/tmp/php56-fpm.pid")


def run_stage_php82(
    *,
    apps: tuple[str, ...] = PHP82_APPS,
    resume: bool = True,
    variants: tuple[str, ...] = ATTACK_VARIANTS,
    uncapped: bool = False,
) -> None:
    print(f"=== Stage PHP 8.2 ({len(apps)} apps) | MemAvail={burp._mem_avail_mb()}MB ===", flush=True)
    _restore_stale_ini(php82.PHP82_INI, php82.PHP82_INI_BACKUP)
    burp._ensure_base_services(need_php56=False, need_php82=False)
    _stop_pid(ROOT / "env/tmp/php56-fpm.pid")
    _stop_pid(ROOT / "env/tmp/php82-fpm.pid")
    php82._free_port_9082()
    jacoco._stop(jacoco.TOMCAT_PID)
    jacoco._stop(jacoco.RUOYI_PID)

    # Pass 1: Coverage-instrumented trace collection
    need_crawl = any(not (resume and _crawl_done(v, a)) for a in apps for v in CRAWL_VARIANTS)
    if need_crawl:
        ini_text = php82.PHP82_INI.read_text(encoding="utf-8")
        if "auto_prepend_file" in ini_text:
            raise RuntimeError("env/php82/php.ini already contains auto_prepend_file")
        php82.PHP82_INI_BACKUP.parent.mkdir(parents=True, exist_ok=True)
        php82.PHP82_INI_BACKUP.write_text(ini_text, encoding="utf-8")
        try:
            php82.PHP82_INI.write_text(
                ini_text.rstrip("\n")
                + "\n; DHSA live ablation coverage (temporary, restored after pass 1)\n"
                + "xdebug.mode = coverage\n"
                + f"auto_prepend_file = {php82.PREPEND82}\n",
                encoding="utf-8",
            )
            _start_php82_only()
            _warmup_php82()
            for app in apps:
                for variant in CRAWL_VARIANTS:
                    if resume and _crawl_done(variant, app):
                        print(f"[skip-crawl] php82 {variant}/{app}", flush=True)
                        continue
                    php82.clear_dir()
                    cfg, cfg_path = _make_config(app, variant, uncapped=uncapped)
                    print(f"[crawl-php82] {variant}/{app} (MemAvail={burp._mem_avail_mb()}MB)", flush=True)
                    meta = run_live_pipeline(
                        cfg, base_dir=ROOT, config_path=cfg_path, collect_only=True
                    )
                    php82._wait_flush()
                    cov = php82.aggregate_line_coverage(php82.APP_ROOTS[app])
                    _save_coverage(variant, app, cov, "Xdebug 3.5.3")
                    pct = f"{cov['coverage']:.2%}" if cov and cov.get("coverage") is not None else "n/a"
                    print(
                        f"[crawl-php82-done] {variant}/{app}: {meta['crawl_seconds']}s, "
                        f"{meta['requests']} reqs, {meta['captured_urls']} URLs, cov={pct} "
                        f"({cov['executed_lines']}/{cov['total_lines']})",
                        flush=True,
                    )
        finally:
            _stop_pid(ROOT / "env/tmp/php82-fpm.pid")
            _kill_artisan_queue()
            php82._free_port_9082()
            if php82.PHP82_INI_BACKUP.exists():
                php82.PHP82_INI.write_text(php82.PHP82_INI_BACKUP.read_text(encoding="utf-8"), encoding="utf-8")
                php82.PHP82_INI_BACKUP.unlink()
            php82.clear_dir()

    # Pass 2: Uninstrumented live attack replay
    try:
        _start_php82_only()
        _warmup_php82()
        _run_attack_variants(apps, resume=resume, variants=variants, uncapped=uncapped)
    finally:
        _stop_pid(ROOT / "env/tmp/php82-fpm.pid")
        _kill_artisan_queue()
        php82._free_port_9082()


def run_stage_java(
    *,
    apps: tuple[str, ...] = TOMCAT_APPS + RUOYI_APPS,
    resume: bool = True,
    variants: tuple[str, ...] = ATTACK_VARIANTS,
    uncapped: bool = False,
) -> None:
    print(f"=== Stage Java ({len(apps)} apps) | MemAvail={burp._mem_avail_mb()}MB ===", flush=True)
    run56.COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    burp._ensure_base_services(need_php56=False, need_php82=False)
    _stop_pid(ROOT / "env/tmp/php56-fpm.pid")
    _stop_pid(ROOT / "env/tmp/php82-fpm.pid")

    tomcat_sel = tuple(a for a in TOMCAT_APPS if a in apps)
    ruoyi_sel = tuple(a for a in RUOYI_APPS if a in apps)

    # 3a. Tomcat (jsforum, jspblog)
    if tomcat_sel:
        jacoco._stop(jacoco.RUOYI_PID)
        per_target = {
            "jsforum": [jacoco.TOMCAT_ROOTS[0], jacoco.TOMCAT_ROOTS[1]],
            "jspblog": [jacoco.TOMCAT_ROOTS[2]],
        }
        # Pass 1: JaCoCo crawl per variant
        for variant in CRAWL_VARIANTS:
            pending = [a for a in tomcat_sel if not (resume and _crawl_done(variant, a))]
            if not pending:
                print(f"[skip-crawl] tomcat {variant}", flush=True)
                continue
            jacoco._stop(jacoco.TOMCAT_PID)
            if jacoco.EXEC_TOMCAT.exists():
                jacoco.EXEC_TOMCAT.unlink()
            try:
                jacoco._start_tomcat(jacoco.EXEC_TOMCAT)
                for app in pending:
                    cfg, cfg_path = _make_config(app, variant, uncapped=uncapped)
                    print(f"[crawl-tomcat] {variant}/{app} (MemAvail={burp._mem_avail_mb()}MB)", flush=True)
                    meta = run_live_pipeline(
                        cfg, base_dir=ROOT, config_path=cfg_path, collect_only=True
                    )
                    print(
                        f"[crawl-tomcat-done] {variant}/{app}: {meta['crawl_seconds']}s, "
                        f"{meta['requests']} reqs, {meta['captured_urls']} URLs",
                        flush=True,
                    )
            finally:
                jacoco._stop(jacoco.TOMCAT_PID)
            for app in pending:
                cov = jacoco._analyze(jacoco.EXEC_TOMCAT, jacoco.TOMCAT_PREFIX, per_target[app])
                _save_coverage(variant, app, cov, "JaCoCo 0.8.10")
                print(
                    f"[jacoco] {variant}/{app}: {cov['executed_lines']}/{cov['total_lines']} = {cov['coverage']:.2%}",
                    flush=True,
                )
            if jacoco.EXEC_TOMCAT.exists():
                jacoco.EXEC_TOMCAT.unlink()

        # Pass 2: Uninstrumented Tomcat attack replay
        if any(not (resume and _attack_done(v, a)) for a in tomcat_sel for v in variants):
            jacoco._stop(jacoco.TOMCAT_PID)
            try:
                jacoco._start_tomcat(None)
                _run_attack_variants(tomcat_sel, resume=resume, variants=variants, uncapped=uncapped)
            finally:
                jacoco._stop(jacoco.TOMCAT_PID)

    # 3b. RuoYi
    if ruoyi_sel:
        jacoco._stop(jacoco.TOMCAT_PID)
        # Pass 1: JaCoCo crawl per variant
        for variant in CRAWL_VARIANTS:
            if resume and _crawl_done(variant, "ruoyi"):
                print(f"[skip-crawl] ruoyi {variant}", flush=True)
                continue
            jacoco._stop(jacoco.RUOYI_PID)
            if jacoco.EXEC_RUOYI.exists():
                jacoco.EXEC_RUOYI.unlink()
            try:
                jacoco._start_ruoyi(jacoco.EXEC_RUOYI)
                cfg, cfg_path = _make_config("ruoyi", variant, uncapped=uncapped)
                print(f"[crawl-ruoyi] {variant}/ruoyi (MemAvail={burp._mem_avail_mb()}MB)", flush=True)
                meta = run_live_pipeline(
                    cfg, base_dir=ROOT, config_path=cfg_path, collect_only=True
                )
                print(
                    f"[crawl-ruoyi-done] {variant}/ruoyi: {meta['crawl_seconds']}s, "
                    f"{meta['requests']} reqs, {meta['captured_urls']} URLs",
                    flush=True,
                )
            finally:
                jacoco._stop(jacoco.RUOYI_PID)
            cov = jacoco._analyze(jacoco.EXEC_RUOYI, jacoco.RUOYI_PREFIX, [jacoco.RUOYI_JAR])
            _save_coverage(variant, "ruoyi", cov, "JaCoCo 0.8.10")
            print(
                f"[jacoco] {variant}/ruoyi: {cov['executed_lines']}/{cov['total_lines']} = {cov['coverage']:.2%}",
                flush=True,
            )
            if jacoco.EXEC_RUOYI.exists():
                jacoco.EXEC_RUOYI.unlink()

        # Pass 2: Uninstrumented RuoYi attack replay
        if any(not (resume and _attack_done(v, "ruoyi")) for v in variants):
            jacoco._stop(jacoco.RUOYI_PID)
            try:
                jacoco._start_ruoyi(None)
                _run_attack_variants(("ruoyi",), resume=resume, variants=variants, uncapped=uncapped)
            finally:
                jacoco._stop(jacoco.RUOYI_PID)


def stop_all_services() -> None:
    _kill_artisan_queue()
    subprocess.run([str(ROOT / "env/ctl.sh"), "stop"], check=False)
    _kill_artisan_queue()
    _restore_all_php_inis()


def _handle_sigterm(signum, frame):  # pragma: no cover - signal cleanup path
    raise KeyboardInterrupt(f"signal {signum}")


def main() -> None:
    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except Exception:
        pass
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=("php56", "php82", "java", "all", "report"), required=True)
    parser.add_argument("--apps", default="", help="Optional comma-separated subset of apps")
    parser.add_argument("--no-resume", action="store_true")
    parser.add_argument("--keep-services", action="store_true")
    parser.add_argument(
        "--variants",
        default="",
        help="Optional comma-separated subset of variants (default: all)",
    )
    parser.add_argument(
        "--uncapped",
        action="store_true",
        help="Disable the attack plan cap (attack.max_cases = 0)",
    )
    args = parser.parse_args()
    resume = not args.no_resume
    sel = {a.strip() for a in args.apps.split(",") if a.strip()}
    vsel = {v.strip() for v in args.variants.split(",") if v.strip()}
    if vsel:
        unknown = vsel - set(ATTACK_VARIANTS)
        if unknown:
            parser.error(f"unknown variants: {sorted(unknown)}; choose from {ATTACK_VARIANTS}")
    variants = tuple(v for v in ATTACK_VARIANTS if not vsel or v in vsel)
    uncapped = bool(args.uncapped)
    try:
        if args.stage in ("php56", "all"):
            apps = tuple(a for a in PHP56_APPS if not sel or a in sel)
            if apps:
                run_stage_php56(
                    apps=apps, resume=resume, variants=variants, uncapped=uncapped
                )
        if args.stage in ("php82", "all"):
            apps = tuple(a for a in PHP82_APPS if not sel or a in sel)
            if apps:
                run_stage_php82(
                    apps=apps, resume=resume, variants=variants, uncapped=uncapped
                )
        if args.stage in ("java", "all"):
            apps = tuple(a for a in (TOMCAT_APPS + RUOYI_APPS) if not sel or a in sel)
            if apps:
                run_stage_java(
                    apps=apps, resume=resume, variants=variants, uncapped=uncapped
                )
        if args.stage in ("report", "all"):
            from evaluation.ablation_live.report import build_and_write

            build_and_write()
    finally:
        if args.stage != "report" and not args.keep_services:
            stop_all_services()


if __name__ == "__main__":
    main()
