"""Xdebug 3 line coverage for the three PHP 8.2 targets (FreeScout, Kanboard, Snipe-IT).

Temporarily enables ``xdebug.mode = coverage`` and ``auto_prepend_file`` in
``env/php82/php.ini`` and restarts PHP 8.2 FPM while the DHSA crawler
(``evaluation.crawler_coverage.run.crawl``) runs.  The original ``php.ini`` is
restored in a ``finally`` block.

Coverage follows the same line-coverage definition as the PHP 5.6 Xdebug run:
union of executed (status ``1``) vs executable (status ``1`` or ``-1``) lines
across loaded application PHP files under each target's source root, excluding
``vendor/``, ``node_modules/``, ``.git/``, ``bootstrap/cache/``, and compiled
Blade cache ``storage/framework/views/``.

Usage::

    python -m evaluation.crawler_coverage.php82 [--targets freescout,kanboard,snipe]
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

from evaluation.crawler_coverage.run import COVERAGE_DIR, RESULTS, TARGETS, crawl  # noqa: E402

HERE = Path(__file__).resolve().parent
PREPEND82 = HERE / "prepend82.php"
PHP82_INI = ROOT / "env/php82/php.ini"
PHP82_INI_BACKUP = ROOT / "env/tmp/crawler_coverage_php82.ini.orig"
PHP82_FPM_PID = ROOT / "env/tmp/php82-fpm.pid"
COV82_DIR = ROOT / "env/tmp/crawler_coverage82"
CTL = ROOT / "env/ctl.sh"
TARGETS_82 = ("freescout", "kanboard", "snipe", "dataset_c")
APP_ROOTS = {
    "freescout": ROOT / "modern_apps/freescout-1.8.178",
    "kanboard": ROOT / "modern_apps/kanboard-1.2.29",
    "snipe": ROOT / "applications/snipe",
    "dataset_c": ROOT / "evaluation/dataset_c/app",
}
EXCLUDED_PARTS = ("vendor", "node_modules", ".git", "bootstrap/cache", "storage/framework/views")


def _read_pid(path: Path) -> int | None:
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _free_port_9082() -> None:
    """Terminate any orphaned background child process that inherited the FPM listen socket."""
    try:
        out = subprocess.check_output(["ss", "-tlnp"], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return
    import re
    for line in out.splitlines():
        if "127.0.0.1:9082" not in line:
            continue
        for pid_s in set(re.findall(r"pid=(\d+)", line)):
            pid = int(pid_s)
            if pid == os.getpid():
                continue
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    time.sleep(0.3)


def _restart_php82() -> None:
    pid = _read_pid(PHP82_FPM_PID)
    if pid and _alive(pid):
        os.kill(pid, signal.SIGTERM)
        deadline = time.time() + 20
        while time.time() < deadline and _alive(pid):
            time.sleep(0.1)
    _free_port_9082()
    subprocess.run([str(CTL), "start"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def enable_php82() -> bool:
    text = PHP82_INI.read_text()
    if "auto_prepend_file" in text:
        return False
    PHP82_INI_BACKUP.parent.mkdir(parents=True, exist_ok=True)
    PHP82_INI_BACKUP.write_text(text)
    PHP82_INI.write_text(
        text.rstrip("\n")
        + "\n; DHSA crawler line-coverage experiment (temporary, restored after the run)\n"
        + "xdebug.mode = coverage\n"
        + f"auto_prepend_file = {PREPEND82}\n"
    )
    _restart_php82()
    return True


def disable_php82() -> None:
    if PHP82_INI_BACKUP.exists():
        PHP82_INI.write_text(PHP82_INI_BACKUP.read_text())
        PHP82_INI_BACKUP.unlink()
        _restart_php82()


def clear_dir() -> None:
    COVERAGE_DIR.mkdir(parents=True, exist_ok=True)
    if COV82_DIR.exists():
        shutil.rmtree(COV82_DIR)
    COV82_DIR.mkdir(parents=True, exist_ok=True)


def _excluded(path: Path, root: Path) -> bool:
    rel = path.relative_to(root).as_posix()
    return any(rel == part or rel.startswith(part + "/") for part in EXCLUDED_PARTS)


def aggregate_line_coverage(root: Path) -> dict:
    """Union of executed lines over all requests, restricted to *root* (excluding vendor/cache)."""
    known: dict[str, set[int]] = defaultdict(set)
    executed: dict[str, set[int]] = defaultdict(set)
    prefix = str(root) + os.sep
    for path in sorted(COV82_DIR.glob("req_*.json")):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        for filename, lines in data.items():
            if not filename.startswith(prefix) or not isinstance(lines, dict):
                continue
            p = Path(filename)
            if _excluded(p, root):
                continue
            for line, status in lines.items():
                if status in (1, -1):
                    known[filename].add(int(line))
                if status == 1:
                    executed[filename].add(int(line))
    total = sum(len(lines) for lines in known.values())
    hit = sum(len(executed.get(name, set()) & lines) for name, lines in known.items())
    return {
        "engine": "Xdebug 3.5.3",
        "files": len(known),
        "executed_lines": hit,
        "total_lines": total,
        "coverage": hit / total if total else None,
    }


def _wait_flush(quiet_s: float = 0.8, max_s: float = 10.0) -> None:
    """Wait for post-fastcgi_finish_request shutdown handlers to flush JSON files."""
    deadline = time.time() + max_s
    last_count = -1
    stable_since = time.time()
    while time.time() < deadline:
        count = len(list(COV82_DIR.glob("req_*.json")))
        pending = len(list(COV82_DIR.glob("req_*.json.tmp")))
        if count != last_count or pending > 0:
            last_count = count
            stable_since = time.time()
        elif time.time() - stable_since >= quiet_s:
            return
        time.sleep(0.1)


def run(selected: set[str] | None = None) -> dict:
    targets = {t["name"]: t for t in TARGETS}
    names = [n for n in TARGETS_82 if not selected or n in selected]
    rows = {}
    enabled = False
    try:
        enabled = enable_php82()
        for name in names:
            clear_dir()
            print(f"[php82] crawling {name} with Xdebug line coverage", flush=True)
            row = crawl(targets[name], coverage=False)
            _wait_flush()
            row["coverage"] = aggregate_line_coverage(APP_ROOTS[name])
            row["coverage_engine"] = "Xdebug 3.5.3"
            cov = row["coverage"]
            pct = f"{cov['coverage']:.2%}" if cov["coverage"] is not None else "n/a"
            print(
                f"[php82] {name}: {row['crawl_seconds']}s, {row['captured_urls']} URLs, "
                f"coverage {pct} ({cov['executed_lines']}/{cov['total_lines']} lines, {cov['files']} files)",
                flush=True,
            )
            rows[name] = row
    finally:
        if enabled:
            disable_php82()
        clear_dir()
    return rows


def merge_into_results(rows: dict) -> None:
    path = RESULTS / "crawler_coverage.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    by_name = {row["app"]: row for row in data["rows"]}
    for name, row in rows.items():
        target = by_name.get(name)
        if target is None:
            data["rows"].append(row)
            continue
        for key in ("crawl_seconds", "requests", "captured_urls", "per_actor", "coverage"):
            if key in row:
                target[key] = row[key]
        target["coverage_engine"] = row.get("coverage_engine")
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def render_report() -> None:
    from evaluation.crawler_coverage.report import render

    path = RESULTS / "crawler_coverage.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    (RESULTS / "report.md").write_text(render(data), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets", default="")
    args = parser.parse_args()
    selected = {name.strip() for name in args.targets.split(",") if name.strip()}
    result = run(selected or None)
    merge_into_results(result)
    render_report()
    print(json.dumps({name: row.get("coverage") for name, row in result.items()}, ensure_ascii=False, indent=2))
