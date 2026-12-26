"""JaCoCo line coverage for the three Java targets (JsForum, JspBlog, RuoYi).

The JaCoCo agent is attached to Tomcat / RuoYi while the DHSA crawler
(``evaluation.crawler_coverage.run.crawl``, the same code path as the live
pipeline) crawls the target.  Stopping the service dumps the exec file; the
service is restarted normally afterwards and the exec file is summarised
against the application class files by ``JacocoSummary.java`` (JaCoCo core
analyzer).

Usage::

    python -m evaluation.crawler_coverage.jacoco
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.crawler_coverage.run import RESULTS, TARGETS, URL_DIR, crawl  # noqa: E402

AGENT = Path("/mnt/d/MavenRepository/org/jacoco/org.jacoco.agent/0.8.10/org.jacoco.agent-0.8.10-runtime.jar")
CORE = Path("/mnt/d/MavenRepository/org/jacoco/org.jacoco.core/0.8.10/org.jacoco.core-0.8.10.jar")
ASM_JARS = [
    Path("/mnt/d/MavenRepository/org/ow2/asm/asm/9.5/asm-9.5.jar"),
    Path("/mnt/d/MavenRepository/org/ow2/asm/asm-commons/9.5/asm-commons-9.5.jar"),
    Path("/mnt/d/MavenRepository/org/ow2/asm/asm-tree/9.5/asm-tree-9.5.jar"),
]
CLASSES = RESULTS / "java_classes"
CTL = ROOT / "env/ctl.sh"
TOMCAT_PID = ROOT / "env/tmp/tomcat9.pid"
RUOYI_PID = ROOT / "env/tmp/ruoyi.pid"
EXEC_TOMCAT = ROOT / "env/tmp/jacoco_tomcat.exec"
EXEC_RUOYI = ROOT / "env/tmp/jacoco_ruoyi.exec"
JAVA_HOME = "/usr/lib/jvm/java-11-openjdk-amd64"
JAVA = f"{JAVA_HOME}/bin/java"
TOMCAT_TARGETS = ("jsforum", "jspblog")
TOMCAT_ROOT = ROOT / "env/tomcat9_dist"
TOMCAT_ROOTS = [
    TOMCAT_ROOT / "webapps/JsForum/WEB-INF/classes",
    TOMCAT_ROOT / "work/Catalina/localhost/JsForum",
    TOMCAT_ROOT / "work/Catalina/localhost/blog",
]
TOMCAT_PREFIX = "forum/,org/apache/jsp/"
RUOYI_JAR = ROOT / "modern_apps/RuoYi-4.8.0/ruoyi-admin/target/ruoyi-admin.jar"
RUOYI_PREFIX = "com/ruoyi/"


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


def _stop(pid_path: Path, timeout: float = 40) -> None:
    pid = _read_pid(pid_path)
    if not pid or not _alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.time() + timeout
    while time.time() < deadline and _alive(pid):
        time.sleep(0.2)
    if _alive(pid):
        os.kill(pid, signal.SIGKILL)
        time.sleep(0.5)


def _wait_http(url: str, timeout: float = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                if 200 <= resp.status < 400:
                    return
        except Exception:
            time.sleep(1)
    raise TimeoutError(f"service did not answer: {url}")


def _agent_opt(exec_path: Path) -> str:
    return f"-javaagent:{AGENT}=destfile={exec_path},output=file,append=false"


def _start_tomcat(exec_path: Path | None) -> None:
    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME
    env["CATALINA_PID"] = str(TOMCAT_PID)
    env.pop("CATALINA_OPTS", None)
    if exec_path is not None:
        env["CATALINA_OPTS"] = _agent_opt(exec_path)
    subprocess.Popen(
        [str(TOMCAT_ROOT / "bin/startup.sh")],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    _wait_http("http://127.0.0.1:8080/blog/index.jsp", timeout=120)
    _wait_http("http://127.0.0.1:8080/JsForum/forum/index.jsp", timeout=120)


def _start_ruoyi(exec_path: Path | None) -> None:
    cmd = [JAVA, "-Xms256m", "-Xmx512m"]
    if exec_path is not None:
        cmd.append(_agent_opt(exec_path))
    cmd += [
        f"-Dlogback.configurationFile={ROOT / 'env/ruoyi-logback.xml'}",
        "-jar",
        str(RUOYI_JAR),
        "--server.port=8087",
        "--spring.datasource.druid.master.url=jdbc:mysql://127.0.0.1:3306/ruoyi_v480?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=GMT%2B8",
        "--spring.datasource.druid.master.username=root",
        "--spring.datasource.druid.master.password=root",
        f"--ruoyi.profile={ROOT / 'env/tmp/ruoyi_upload'}",
        "--ruoyi.demoEnabled=false",
        "--shiro.user.captchaEnabled=false",
        f"--logging.config={ROOT / 'env/ruoyi-logback.xml'}",
    ]
    log = open(ROOT / "env/logs/ruoyi.log", "ab")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    RUOYI_PID.write_text(str(proc.pid))
    _wait_http("http://127.0.0.1:8087/login", timeout=240)
    time.sleep(1.5)


def _start_services_normally() -> None:
    subprocess.run(
        [str(CTL), "start"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        check=False,
    )
    time.sleep(1)


def _analyze(exec_path: Path, prefix: str, paths: list[Path]) -> dict:
    classpath = ":".join(str(part) for part in [CORE, *ASM_JARS, CLASSES])
    args = [JAVA, "-cp", classpath, "JacocoSummary", str(exec_path), prefix]
    args += [str(path) for path in paths]
    proc = subprocess.run(args, capture_output=True, text=True, check=True)
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    covered = int(data["line_covered"])
    missed = int(data["line_missed"])
    total = covered + missed
    return {
        "engine": "JaCoCo",
        "classes": int(data["classes"]),
        "files": int(data["classes"]),
        "executed_lines": covered,
        "total_lines": total,
        "coverage": covered / total if total else None,
    }


def run(selected: set[str] | None = None) -> dict:
    """Crawl the Java targets under JaCoCo and return coverage per target."""
    rows = {}
    targets = {t["name"]: t for t in TARGETS}
    tomcat_names = [n for n in TOMCAT_TARGETS if not selected or n in selected]
    if tomcat_names:
        _stop(TOMCAT_PID)
        if EXEC_TOMCAT.exists():
            EXEC_TOMCAT.unlink()
        _start_tomcat(EXEC_TOMCAT)
        for name in tomcat_names:
            print(f"[jacoco] crawling {name} under Tomcat agent", flush=True)
            rows[name] = crawl(targets[name], coverage=False)
        _stop(TOMCAT_PID)
        _start_services_normally()
        per_target = {
            "jsforum": [TOMCAT_ROOTS[0], TOMCAT_ROOTS[1]],
            "jspblog": [TOMCAT_ROOTS[2]],
        }
        for name in tomcat_names:
            cov = _analyze(EXEC_TOMCAT, TOMCAT_PREFIX, per_target[name])
            rows[name]["coverage"] = cov
            rows[name]["coverage_engine"] = "JaCoCo"
            print(f"[jacoco] {name}: {cov['executed_lines']}/{cov['total_lines']} = {cov['coverage']:.2%}", flush=True)
    if not selected or "ruoyi" in selected:
        _stop(RUOYI_PID)
        if EXEC_RUOYI.exists():
            EXEC_RUOYI.unlink()
        _start_ruoyi(EXEC_RUOYI)
        print("[jacoco] crawling ruoyi under RuoYi agent", flush=True)
        rows["ruoyi"] = crawl(targets["ruoyi"], coverage=False)
        _stop(RUOYI_PID)
        _start_services_normally()
        cov = _analyze(EXEC_RUOYI, RUOYI_PREFIX, [RUOYI_JAR])
        rows["ruoyi"]["coverage"] = cov
        rows["ruoyi"]["coverage_engine"] = "JaCoCo"
        print(f"[jacoco] ruoyi: {cov['executed_lines']}/{cov['total_lines']} = {cov['coverage']:.2%}", flush=True)
    return rows


def merge_into_results(rows: dict) -> None:
    """Update crawler_coverage.json with the JaCoCo coverage of Java targets."""
    path = RESULTS / "crawler_coverage.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    by_name = {row["app"]: row for row in data["rows"]}
    for name, row in rows.items():
        target = by_name.get(name)
        if target is None:
            continue
        for key in ("crawl_seconds", "requests", "captured_urls", "per_actor", "coverage"):
            if key in row:
                target[key] = row[key]
        target["coverage_engine"] = row.get("coverage_engine")
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def render_report() -> None:
    """Re-render report.md from the merged crawler_coverage.json."""
    sys.path.insert(0, str(ROOT))
    from evaluation.crawler_coverage.report import render

    path = RESULTS / "crawler_coverage.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    (RESULTS / "report.md").write_text(render(data), encoding="utf-8")


if __name__ == "__main__":
    result = run()
    merge_into_results(result)
    render_report()
    print(json.dumps({name: row.get("coverage") for name, row in result.items()}, ensure_ascii=False, indent=2))
