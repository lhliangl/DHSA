"""Markdown report for the HTTP request <-> SQL execution matching evaluation."""

from __future__ import annotations


def pct(value):
    return "—" if value is None else f"{value:.2%}"


def _row(row):
    return (
        f"| {row['dataset']} | {row['app']} | {row['actor']} | {row['http']} | {row['sql']} | "
        f"{row['labeled_sql']} | {row['matched_on_labeled']} | {row['correct_pairs']} | "
        f"{pct(row['Precision_match'])} | {pct(row['Recall_match'])} | {pct(row['F1_match'])} | "
        f"{row['outside_window_pairs']} |"
    )


def render(results):
    live = results["live"]
    archived = results["archived"]
    totals = results["totals"]
    overall = results["overall"]
    lines = [
        "# HTTP 请求 ↔ SQL 查询匹配评估",
        "",
        "对 DHSA 的归因步骤（`dhsa.matcher.match_events`）在请求与 SQL 执行之间产生的配对关系进行评估，",
        "报告精确率（Precision）与召回率（Recall）。",
        "",
        "## 1. 评测口径",
        "",
        "- **预测配对**：把一次采集切片内的全部 HTTP 请求与全部 SQL 执行交给 `match_events`（`pre_ms=50`、",
        "  `post_ms=200`、`burst_ms=80`），得到它输出的 `(req_id, sql_id)` 配对。",
        "- **基准配对（独立于匹配器）**：",
        "  - live 轨迹（Dataset A / B / C）：爬虫逐条顺序发送请求，SQL 执行的时间戳落在唯一一个请求的",
        "    `[request_start, request_end]` 窗口内（不加任何前后扩展），即与该请求配对；落在 0 个或多个窗口的",
        "    SQL 不进入基准配对（见第 2 节“窗口外预测”）。",
        "  - 归档串行轨迹（Dataset B：FreeScout / Kanboard / RuoYi）：采集脚本在每个顺序请求前后记录代理日志",
        "    偏移，切片内的 SQL 与该请求配对（`*_truth.json`）。",
        "- **指标**：`Precision = 正确配对 / 基准内预测配对`，`Recall = 正确配对 / 基准配对数`，按配对微平均汇总。",
        "",
        "## 2. 汇总",
        "",
        "| 数据集 | 轨迹数 | HTTP 请求 | SQL 执行 | 基准配对 | 基准内预测 | 正确配对 | Precision | Recall | F1 | 窗口外预测 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in ("A", "B", "B-archive", "C"):
        t = totals.get(name)
        if not t:
            continue
        lines.append(
            f"| {name} | {t['traces']} | {t['http']} | {t['sql']} | {t['labeled_sql']} | "
            f"{t['matched_on_labeled']} | {t['correct_pairs']} | {pct(t['Precision_match'])} | "
            f"{pct(t['Recall_match'])} | {pct(t['F1_match'])} | {t['outside_window_pairs']} |"
        )
    if overall:
        lines.append(
            f"| **合计** | {overall['traces']} | {overall['http']} | {overall['sql']} | "
            f"{overall['labeled_sql']} | {overall['matched_on_labeled']} | {overall['correct_pairs']} | "
            f"{pct(overall['Precision_match'])} | {pct(overall['Recall_match'])} | {pct(overall['F1_match'])} | "
            f"{overall['outside_window_pairs']} |"
        )
    lines += [
        "",
        "注：Precision / Recall 只在基准配对（落在请求窗口内的 SQL 执行）上计算。",
        "“窗口外预测”是匹配器把不在任何请求窗口内的 SQL（响应发送后的收尾 SQL，或共享 MySQL 代理上其他应用的",
        "后台 SQL）分配给最近请求的条数，不计入上表指标。",
        "",
        "## 3. 逐应用明细",
        "",
        "| 数据集 | 应用 | 角色 | HTTP | SQL | 基准配对 | 基准内预测 | 正确配对 | Precision | Recall | F1 | 窗口外预测 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in live + archived:
        lines.append(_row(row))
    lines += ["", "## 4. 人工核验样例（Dataset C，固定 SQL 由应用源码确定）", ""]
    samples = results.get("verified_samples") or []
    if samples:
        lines += [
            "| 场景 | 角色 | 请求 | HTTP | SQL 条数 | 核验 |",
            "|---|---|---|---:|---:|---|",
        ]
        for s in samples:
            lines.append(
                f"| {s['ep']} | {s['actor']} | `{s['url']}` | {s['status_code']} | "
                f"{s['sql_count']} | {'一致' if s['verified'] else '不一致'} |"
            )
        lines += [
            "",
            f"共核验 {len(samples)} 条请求，其中 {sum(1 for s in samples if s['verified'])} 条与源码中的 SQL 完全一致。",
        ]
    else:
        lines.append("（无样例）")
    conc = results.get("concurrency") or []
    if conc:
        lines += [
            "",
            "## 5. 并发负载下的匹配（Dataset B，1/2/4/8 线程）",
            "",
            "| 应用 | 线程 | 请求 | SQL | 有标注 SQL | DHSA Precision | DHSA Recall | 朴素时间窗(0 ms) Precision | 朴素时间窗(0 ms) Recall | 朴素时间窗(300 ms) Precision | 朴素时间窗(300 ms) Recall |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for c in conc:
            lines.append(
                f"| {c['app']} | {c['threads']} | {c['requests']} | {c['total_sql']} | {c['labeled_sql']} | "
                f"{pct(c['dhsa_precision'])} | {pct(c['dhsa_recall'])} | "
                f"{pct(c['naive0_precision'])} | {pct(c['naive0_recall'])} | "
                f"{pct(c['naive300_precision'])} | {pct(c['naive300_recall'])} |"
            )
        lines += [
            "",
            "并发数据来自 `evaluation/dataset_b/results/concurrency_attribution.json`（`collect_benign_traces.py` 生成），",
            "基准为带请求 ID 字面量绑定的 SQL 子集；朴素时间窗为旧版固定窗口匹配。",
        ]
    lines += [
        "",
        "## 6. 复现",
        "",
        "```bash",
        "/home/lhl/anaconda3/envs/dhsa/bin/python -m evaluation.matching_eval.run",
        "```",
        "",
        "逐轨迹明细与配对计数见 [matching.json](matching.json)。",
        "",
    ]
    return "\n".join(lines)
