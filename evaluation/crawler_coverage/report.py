"""Markdown report for the crawler coverage experiment."""

from __future__ import annotations


def pct(value):
    return "—" if value is None else f"{value:.2%}"


def _amount(cov):
    """Coverage detail: lines for Xdebug/JaCoCo line coverage, files for file coverage."""
    if not cov:
        return "—"
    if cov.get("metric") == "file":
        return f"文件 {cov['files_included']}/{cov['total_files']}"
    return f"{cov['executed_lines']}/{cov['total_lines']} 行"


def _row(row):
    cov = row.get("coverage")
    coverage = pct(cov["coverage"]) if cov else "—（未插桩）"
    if cov and cov.get("metric") == "file":
        coverage += "（文件）"
    return (
        f"| {row['dataset']} | {row['app']} | {row['crawl_seconds']:.2f} | {row['requests']} | "
        f"{row['captured_urls']} | {coverage} | {_amount(cov)} |"
    )


def render(results):
    rows = results["rows"]
    paper = [r for r in rows if r.get("paper_table")]
    measured = [r for r in rows if r.get("coverage")]
    lines = [
        "# 爬虫覆盖率实验（耗时、代码覆盖率、捕获 URL）",
        "",
        "对每个靶场应用运行 DHSA 爬虫（`dhsa.live.LiveTarget.collect`，与 live 流水线相同的登录 + 自动爬取代码），",
        "记录爬取耗时、捕获的 URL 数与代码覆盖率。",
        "",
        "## 1. 口径",
        "",
        "- **爬取耗时（秒）**：对配置中的每个 actor 执行 `collect`（登录 + 自动爬取）的墙钟时间之和。",
        "- **捕获 URL 数**：爬虫记录的不同 URL 数（`records[].url` 去重）；请求数为记录条数。完整 URL 列表见 `results/urls/`。",
        "- **代码覆盖率**：覆盖率 = 被执行的行数 / (被执行 + 未执行) 行数。",
        "  - PHP 5.6 应用（scarf、events_lister、phpns、php-calendar、phpoll、WordPress、wackopicko）：爬取期间用",
        "    Xdebug 2.5.5 采集行覆盖（`XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE`），统计范围为应用源码目录内本次爬取",
        "    加载过的 PHP 文件。",
        "  - Java 应用（JsForum、JspBlog、RuoYi）：通过 JaCoCo 代理（`-javaagent`，0.8.10）在爬取期间采集行覆盖，",
        "    用 JaCoCo core 分析器对应用 class 文件（Tomcat：`WEB-INF/classes` 与已编译 JSP 类；RuoYi：fat jar 中的",
        "    `com/ruoyi/` 类）统计 LINE 计数器。",
        "  - PHP 8.2 应用（Snipe-IT、Kanboard、FreeScout）：爬取期间用 Xdebug 3.5.3（`xdebug.mode = coverage`，",
        "    `XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE`）采集行覆盖，统计范围为应用源码目录内本次爬取加载过的",
        "    PHP 文件（排除 `vendor/`、`node_modules/`、`bootstrap/cache/` 及 `storage/framework/views/`）。",
        "",
        "## 2. 逐应用结果",
        "",
        "| 数据集 | 应用 | 爬取耗时 (s) | 请求数 | 捕获 URL 数 | 代码覆盖率 | 覆盖量 |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(_row(row))
    if measured:
        line_rows = [r for r in measured if r["coverage"].get("metric") != "file"]
        file_rows = [r for r in measured if r["coverage"].get("metric") == "file"]
        avg = sum(r["coverage"]["coverage"] for r in measured) / len(measured)
        parts = []
        if line_rows:
            total_exec = sum(r["coverage"]["executed_lines"] for r in line_rows)
            total_lines = sum(r["coverage"]["total_lines"] for r in line_rows)
            parts.append(f"行覆盖 {total_exec}/{total_lines}（{pct(total_exec / total_lines)}）")
        if file_rows:
            total_inc = sum(r["coverage"]["files_included"] for r in file_rows)
            total_files = sum(r["coverage"]["total_files"] for r in file_rows)
            parts.append(f"文件覆盖 {total_inc}/{total_files}（{pct(total_inc / total_files)}）")
        detail = "；".join(parts)
        lines += [
            f"| **有覆盖率数据的应用合计（{len(measured)} 个）** | — | "
            f"{sum(r['crawl_seconds'] for r in measured):.2f} | {sum(r['requests'] for r in measured)} | "
            f"{sum(r['captured_urls'] for r in measured)} | {pct(avg)}（宏平均） | {detail} |",
        ]
    lines += [
        "",
        "## 3. 论文表 2 对应的 10 个应用",
        "",
        "| 数据集 | 应用 | 爬取耗时 (s) | 请求数 | 捕获 URL 数 | 代码覆盖率 |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for row in paper:
        cov = row.get("coverage")
        label = "—（未插桩）"
        if cov:
            label = pct(cov["coverage"]) + ("（文件）" if cov.get("metric") == "file" else "")
        lines.append(
            f"| {row['dataset']} | {row['app']} | {row['crawl_seconds']:.2f} | {row['requests']} | "
            f"{row['captured_urls']} | {label} |"
        )
    if paper:
        cov_rows = [r for r in paper if r.get("coverage")]
        lines += [
            f"| **合计/平均** | 10 | {sum(r['crawl_seconds'] for r in paper):.2f}（平均 "
            f"{sum(r['crawl_seconds'] for r in paper) / len(paper):.2f}） | "
            f"{sum(r['requests'] for r in paper)} | {sum(r['captured_urls'] for r in paper)} | "
            + (
                f"{pct(sum(r['coverage']['coverage'] for r in cov_rows) / len(cov_rows))}（{len(cov_rows)} 个有数据应用的平均）"
                if cov_rows
                else "—"
            )
            + " |",
        ]
    lines += [
        "",
        "## 4. 复现",
        "",
        "```bash",
        "/home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.crawler_coverage.run",
        "```",
        "",
        "PHP 5.6 应用：运行期间临时在 `env/php56/etc/php.ini` 中加入 `auto_prepend_file` 并重启 PHP 5.6 FPM，结束后自动恢复。",
        "PHP 8.2 应用：`python -m evaluation.crawler_coverage.php82`（运行期间临时在 `env/php82/php.ini` 中开启 `xdebug.mode = coverage` 与 `auto_prepend_file` 并重启 PHP 8.2 FPM，结束后自动恢复）。",
        "Java 应用：`python -m evaluation.crawler_coverage.jacoco`（临时以 `-javaagent` 启动 Tomcat / RuoYi，爬取后停止服务导出 exec，再恢复服务）。",

        "逐应用结果见 [crawler_coverage.json](crawler_coverage.json)，捕获的 URL 列表见 `urls/`。",
        "",
    ]
    return "\n".join(lines)
