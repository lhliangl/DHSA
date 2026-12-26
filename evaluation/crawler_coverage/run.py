"""Crawler coverage experiment: crawl time, captured URLs and PHP line coverage.

For every Dataset A / Dataset B target application the script runs the DHSA
crawler (``dhsa.live.LiveTarget.collect``, the same code path as the live
pipeline) and records:

  * crawl time: wall-clock seconds of ``collect`` (login + crawl), summed over
    the configured actors;
  * captured URLs: the URLs recorded by the crawler (distinct URL count, request
    count) and the full URL list per application;
  * code coverage: line coverage of the application's PHP source files,
    measured with Xdebug during the crawl.  Xdebug is available for the PHP 5.6
    applications only (scarf, events_lister, phpns, php-calendar, phpoll,
    WordPress, wackopicko); PHP 8.2 and Java applications are reported as not
    instrumented.

The Xdebug collector is enabled by temporarily adding ``auto_prepend_file`` to
``env/php56/etc/php.ini`` and restarting PHP 5.6 FPM; the original file is
restored in a ``finally`` block.

Usage::

    python -m evaluation.crawler_coverage.run [--no-coverage] [--targets a,b,c]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.live import LiveTarget, _database_spec, backup_database, restore_database  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
URL_DIR = RESULTS / "urls"
COVERAGE_DIR = ROOT / "env/tmp/crawler_coverage"
PHP_INI = ROOT / "env/php56/etc/php.ini"
PHP_INI_BACKUP = ROOT / "env/tmp/crawler_coverage_php.ini.orig"
PHP_FPM_PID = ROOT / "env/tmp/php56-fpm.pid"
PREPEND = HERE / "prepend.php"
CTL = ROOT / "env/ctl.sh"

# The 13 live target applications (Dataset A: 8, Dataset B: 5).  ``root`` is
# the application's source directory when its PHP files are served by the
# PHP 5.6 FPM with Xdebug; otherwise coverage cannot be instrumented.
TARGETS = [
    dict(dataset="A", name="events_lister", config="configs/dataset_a/targets/events_lister.json", root="applications/events_lister"),
    dict(dataset="A", name="jsforum", config="configs/dataset_a/targets/jsforum.json", root=None),
    dict(dataset="A", name="jspblog", config="configs/dataset_a/targets/jspblog.json", root=None),
    dict(dataset="A", name="phpcalendar", config="configs/dataset_a/targets/phpcalendar.json", root="applications/php-calendar"),
    dict(dataset="A", name="phpns", config="configs/dataset_a/targets/phpns.json", root="applications/phpns"),
    dict(dataset="A", name="phpoll", config="configs/dataset_a/targets/phpoll.json", root="applications/phpoll"),
    dict(dataset="A", name="scarf", config="configs/dataset_a/targets/scarf.json", root="applications/scarf"),
    dict(dataset="A", name="wackopicko", config="configs/dataset_a/targets/wackopicko.json", root="applications/wackopicko"),
    dict(dataset="B", name="freescout", config="configs/dataset_b/targets/freescout.json", root=None),
    dict(dataset="B", name="kanboard", config="configs/dataset_b/targets/kanboard.json", root=None),
    dict(dataset="B", name="ruoyi", config="configs/dataset_b/targets/ruoyi.json", root=None),
    dict(dataset="B", name="snipe", config="configs/dataset_b/targets/snipe.json", root=None),
    dict(dataset="B", name="wordpress", config="configs/dataset_b/targets/wordpress.json", root="applications/WordPress"),
    dict(dataset="C", name="dataset_c", config="configs/dataset_c/targets/dataset_c.json", root=None),
]
# The ten applications reported in the paper's scanner-coverage table.
PAPER_TABLE = {
    "events_lister", "jsforum", "jspblog", "phpcalendar", "phpns", "phpoll",
    "scarf", "wackopicko", "snipe", "wordpress",
}


def _php56_pid() -> int | None:
    try:
        return int(PHP_FPM_PID.read_text().strip())
    except (OSError, ValueError):
        return None


def _restart_php56():
    pid = _php56_pid()
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
    subprocess.run([str(CTL), "start"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def enable_coverage():
    text = PHP_INI.read_text()
    if "auto_prepend_file" in text:
        return False
    PHP_INI_BACKUP.parent.mkdir(parents=True, exist_ok=True)
    PHP_INI_BACKUP.write_text(text)
    PHP_INI.write_text(
        text.rstrip("\n")
        + "\n; DHSA crawler coverage experiment (temporary, restored after the run)\n"
        + f"auto_prepend_file = {PREPEND}\n"
    )
    _restart_php56()
    return True


def disable_coverage():
    if PHP_INI_BACKUP.exists():
        PHP_INI.write_text(PHP_INI_BACKUP.read_text())
        PHP_INI_BACKUP.unlink()
        _restart_php56()


def clear_coverage_dir():
    if COVERAGE_DIR.exists():
        shutil.rmtree(COVERAGE_DIR)
    COVERAGE_DIR.mkdir(parents=True, exist_ok=True)


def aggregate_coverage(root: Path) -> dict:
    """Union of executed lines over all requests, restricted to *root*."""
    known: dict[str, set[int]] = defaultdict(set)
    executed: dict[str, set[int]] = defaultdict(set)
    prefix = str(root) + os.sep
    for path in sorted(COVERAGE_DIR.glob("req_*.json")):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        for filename, lines in data.items():
            if not filename.startswith(prefix):
                continue
            for line, status in lines.items():
                if status in (1, -1):
                    known[filename].add(int(line))
                if status == 1:
                    executed[filename].add(int(line))
    total = sum(len(lines) for lines in known.values())
    hit = sum(len(executed.get(name, set()) & lines) for name, lines in known.items())
    return dict(
        files=len(known),
        executed_lines=hit,
        total_lines=total,
        coverage=hit / total if total else None,
    )


def crawl(target: dict, coverage: bool) -> dict:
    config = json.loads((ROOT / target["config"]).read_text(encoding="utf-8"))
    live = LiveTarget(config, ROOT)
    db_spec = _database_spec(config)
    backup = None
    if db_spec:
        backup = COVERAGE_DIR / f"db_{target['name']}.sql"
        backup_database(db_spec, backup)
    actors = config.get("actors") or []
    per_actor = {}
    total_time = 0.0
    records = []
    try:
        for actor in actors:
            if db_spec:
                restore_database(db_spec, backup)
                live.sessions.clear()
            start = time.perf_counter()
            result = live.collect(actor)
            elapsed = time.perf_counter() - start
            if db_spec:
                restore_database(db_spec, backup)
                live.sessions.clear()
            actor_records = result.get("records") or []
            records.extend(actor_records)
            per_actor[actor["name"]] = dict(
                seconds=round(elapsed, 3),
                requests=len(actor_records),
                urls=len({r.get("url") for r in actor_records if r.get("url")}),
            )
            total_time += elapsed
    finally:
        if db_spec:
            restore_database(db_spec, backup)
    urls = sorted({r.get("url") for r in records if r.get("url")})
    out = dict(
        dataset=target["dataset"],
        app=target["name"],
        paper_table=target["name"] in PAPER_TABLE,
        crawl_seconds=round(total_time, 3),
        requests=len(records),
        captured_urls=len(urls),
        per_actor=per_actor,
    )
    if coverage and target["root"]:
        out["coverage"] = aggregate_coverage(ROOT / target["root"])
    else:
        out["coverage"] = None
    URL_DIR.mkdir(parents=True, exist_ok=True)
    (URL_DIR / f"{target['dataset']}_{target['name']}.json").write_text(
        json.dumps(urls, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return out


def run(selected=None, coverage=True):
    targets = [t for t in TARGETS if not selected or t["name"] in selected]
    RESULTS.mkdir(parents=True, exist_ok=True)
    rows = []
    enabled = False
    try:
        if coverage:
            enabled = enable_coverage()
        for target in targets:
            clear_coverage_dir()
            print(f"[coverage] crawling {target['dataset']}/{target['name']}", flush=True)
            row = crawl(target, coverage)
            cov = row.get("coverage")
            print(
                f"[coverage] {target['name']}: {row['crawl_seconds']}s, "
                f"{row['captured_urls']} URLs, "
                + (
                    f"coverage {cov['coverage']:.2%} ({cov['executed_lines']}/{cov['total_lines']})"
                    if cov
                    else "coverage n/a"
                ),
                flush=True,
            )
            rows.append(row)
    finally:
        if enabled:
            disable_coverage()
        clear_coverage_dir()
    return dict(rows=rows, php56_coverage_enabled=enabled or bool(coverage))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-coverage", action="store_true")
    parser.add_argument("--targets", default="")
    args = parser.parse_args()
    selected = {name.strip() for name in args.targets.split(",") if name.strip()}
    results = run(selected or None, coverage=not args.no_coverage)
    from .report import render

    (RESULTS / "crawler_coverage.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    report = render(results)
    (RESULTS / "report.md").write_text(report, encoding="utf-8")
    print(report)
