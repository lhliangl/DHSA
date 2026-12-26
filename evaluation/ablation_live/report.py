"""Aggregate live ablation results across Dataset A + Dataset B (13 apps) into JSON + Markdown.

Uses the same VULN-only unit scoring as ``dhsa.pipeline`` (``_vuln_only_metrics`` +
logical-endpoint ``_finding_key`` FP deduplication, namespaced by app when
aggregating across applications).
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("/home/lhl/dhsa")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.pipeline import _unit_rows, _vuln_only_metrics  # noqa: E402
from evaluation.crawler_coverage import run as run56  # noqa: E402

RESULTS = Path(__file__).resolve().parent / "results"
AB_TARGETS = [t for t in run56.TARGETS if t["dataset"] in ("A", "B")]

# 7 ablation rows: Full DHSA + 3 live pipeline ablations + 3 dual-validation
# ablations (evaluated on Full DHSA cases).
VARIANT_SPECS = [
    ("Full DHSA", "full", "paradigm_comparison", "DHSA"),
    ("w/o Structural URL Deduplication", "wo_url_dedup", "paradigm_comparison", "DHSA"),
    ("w/o Automated Form Filling", "wo_form_filling", "paradigm_comparison", "DHSA"),
    ("w/o Sensitive Resource Inference", "wo_resource_inference", "paradigm_comparison", "DHSA"),
    ("w/o Dual Validation (RespSim)", "full", "paradigm_comparison", "RespSim"),
    ("w/o Dual Validation (Feedback)", "full", "paradigm_comparison", "Feedback"),
    ("w/o Dual Validation (SQL-Text)", "full", "paradigm_comparison", "SQL-Text"),
]


def _pct(v: float | None) -> str:
    return "N/A" if v is None else f"{100.0 * v:.2f}%"


def _f1(v: float | None) -> str:
    return "N/A" if v is None else f"{v:.3f}"


def _parse_worker(worker, app: str, oracle_name: str) -> list[dict]:
    """Build pipeline-style VULN-only per-case rows for one app/variant."""
    rows: list[dict] = []
    for row in worker.get("cases", []):
        verdicts = row.get("verdicts") or {}
        decision = verdicts.get(oracle_name)
        if not isinstance(decision, dict):
            continue
        rows.append(
            {
                "app": app,
                "scenario": row.get("scenario"),
                "ground_truth_id": f"{app}::{row.get('ground_truth_id') or row.get('scenario')}",
                "label": row.get("label"),
                "attack_type": row.get("attack_type"),
                "method": row.get("method"),
                "url": row.get("url"),
                "verdicts": {oracle_name: {"verdict": decision.get("verdict")}},
                "uncovered": False,
            }
        )
    for item in worker.get("uncovered_units", []):
        gid = item.get("ground_truth_id") or item.get("id")
        rows.append(
            {
                "app": app,
                "scenario": gid,
                "ground_truth_id": f"{app}::{gid}",
                "label": item.get("label", "VULN"),
                "attack_type": item.get("attack_type", "UNKNOWN"),
                "method": item.get("method") or "GET",
                "url": item.get("url") or "",
                "verdicts": {oracle_name: {"verdict": "ABSENT"}},
                "uncovered": True,
            }
        )
    return rows



def _score_rows(rows: list[dict], oracle_name: str) -> tuple[list[dict], dict]:
    labeled = [row for row in rows if row.get("label") is not None]
    unit_cases = _unit_rows(labeled, {oracle_name})
    metrics = _vuln_only_metrics(rows, unit_cases, oracle_name)
    return unit_cases, metrics


def _load_app_variant(source_variant: str, app: str, stage: str, oracle_name: str) -> dict | None:
    vdir = RESULTS / source_variant / app
    rep_path = vdir / "dhsa_report.json"
    if not rep_path.exists():
        return None
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    cov_variant = "full" if source_variant == "wo_resource_inference" else source_variant
    cov_path = RESULTS / cov_variant / app / "coverage.json"
    cov_data = json.loads(cov_path.read_text(encoding="utf-8")) if cov_path.exists() else {}
    cov = cov_data.get("coverage") or {}

    ag = rep["stages"].get("attack_generation") or {}
    tm = rep["stages"].get("timing") or {}
    worker = rep["stages"][stage]

    rows = _parse_worker(worker, app, oracle_name)
    unit_cases, metrics = _score_rows(rows, oracle_name)

    line_cov = cov.get("coverage")
    return {
        "app": app,
        "crawl_seconds": float(tm.get("crawl_seconds", 0.0)),
        "inference_seconds": float(tm.get("inference_seconds", 0.0)),
        "attack_seconds": float(tm.get("attack_seconds", 0.0)),
        "total_seconds": float(tm.get("total_seconds", 0.0)),
        "captured_urls": int(ag.get("captured_urls", 0)),
        "crawled_requests": int(ag.get("crawled_requests", 0)),
        "raw_attack_vectors": int(ag.get("raw_attack_vectors", 0)),
        "executed_attack_vectors": int(ag.get("executed_attack_vectors", 0)),
        "executed_lines": int(cov.get("executed_lines", 0) or 0),
        "total_lines": int(cov.get("total_lines", 0) or 0),
        "line_coverage": line_cov,
        "code_coverage": line_cov,
        "unit_rows": rows,
        "unit_cases": unit_cases,
        "metrics": metrics,
        "oracle_name": oracle_name,
    }


def _summarize_group(app_records: list[dict], oracle_name: str) -> dict:
    n = len(app_records)
    cov_vals = [
        r["code_coverage"] for r in app_records if r["code_coverage"] is not None
    ]
    all_rows = [row for r in app_records for row in r["unit_rows"]]
    all_units = [unit for r in app_records for unit in r["unit_cases"]]
    m = _vuln_only_metrics(all_rows, all_units, oracle_name)
    crawl_total = sum(r["crawl_seconds"] for r in app_records)
    atk_total = sum(r["attack_seconds"] for r in app_records)
    tot_total = sum(r["total_seconds"] for r in app_records)
    avg_cov = (sum(cov_vals) / len(cov_vals)) if cov_vals else None
    return {
        "apps": n,
        "avg_crawl_seconds": round(crawl_total / n, 2) if n else 0.0,
        "avg_attack_seconds": round(atk_total / n, 2) if n else 0.0,
        "avg_total_seconds": round(tot_total / n, 2) if n else 0.0,
        "avg_code_coverage": avg_cov,
        "avg_captured_urls": round(
            sum(r["captured_urls"] for r in app_records) / n, 2
        ) if n else 0.0,
        "raw_attack_vectors_total": sum(r["raw_attack_vectors"] for r in app_records),
        "executed_attack_vectors_total": sum(
            r["executed_attack_vectors"] for r in app_records
        ),
        "TP": m["TP"],
        "FP": m["FP"],
        "FN": m["FN"],
        "precision": m["precision"],
        "recall": m["recall"],
        "f1": m["f1"],
        # Backward-compatible aliases (previous JSON schema).
        "crawl_seconds_total": round(crawl_total, 2),
        "crawl_seconds_avg": round(crawl_total / n, 2) if n else 0.0,
        "attack_seconds_total": round(atk_total, 2),
        "attack_seconds_avg": round(atk_total / n, 2) if n else 0.0,
        "total_seconds_total": round(tot_total, 2),
        "total_seconds_avg": round(tot_total / n, 2) if n else 0.0,
        "macro_line_coverage": avg_cov,
        "macro_code_coverage": avg_cov,
        "executed_lines_total": sum(r["executed_lines"] for r in app_records),
        "total_lines_total": sum(r["total_lines"] for r in app_records),
        "captured_urls_total": sum(r["captured_urls"] for r in app_records),
        "crawled_requests_total": sum(r["crawled_requests"] for r in app_records),
    }


def _md_summary_table(summary_by_variant: dict[str, dict]) -> list[str]:
    headers = [
        "Variant",
        "Avg Crawl Time (s)",
        "Avg Attack Time (s)",
        "Avg Total Time (s)",
        "Avg Code Coverage",
        "Avg Captured URLs",
        "Total Raw Vectors",
        "Total Executed Vectors",
        "TP",
        "FP",
        "FN",
        "Precision",
        "Recall",
        "F1",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---:" if i > 0 else "---" for i in range(len(headers))) + " |",
    ]
    for label, _, _, _ in VARIANT_SPECS:
        s = summary_by_variant[label]
        lines.append(
            "| "
            + " | ".join(
                [
                    label,
                    f"{s['avg_crawl_seconds']:.2f}",
                    f"{s['avg_attack_seconds']:.2f}",
                    f"{s['avg_total_seconds']:.2f}",
                    _pct(s["avg_code_coverage"]),
                    f"{s['avg_captured_urls']:.2f}",
                    str(s["raw_attack_vectors_total"]),
                    str(s["executed_attack_vectors_total"]),
                    str(s["TP"]),
                    str(s["FP"]),
                    str(s["FN"]),
                    _pct(s["precision"]),
                    _pct(s["recall"]),
                    _f1(s["f1"]),
                ]
            )
            + " |"
        )
    return lines


def _md_per_app_table(label: str, per_app: dict[str, dict]) -> list[str]:
    lines = [
        f"### {label}",
        "",
        "| Dataset | App | Crawl (s) | Attack (s) | Total (s) | Code Cov | Lines (Hit/Total) | URLs | Reqs | Raw Vec | Exec Vec | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for target in AB_TARGETS:
        app = target["name"]
        r = per_app.get(app)
        if not r:
            continue
        lines.append(
            f"| {r['dataset']} | {app} | {r['crawl_seconds']:.2f} | {r['attack_seconds']:.2f} | "
            f"{r['total_seconds']:.2f} | {_pct(r['code_coverage'])} | "
            f"{r['executed_lines']}/{r['total_lines']} | "
            f"{r['captured_urls']} | {r['crawled_requests']} | {r['raw_attack_vectors']} | "
            f"{r['executed_attack_vectors']} | {r['TP']} | {r['FP']} | {r['FN']} | "
            f"{_pct(r['precision'])} | {_pct(r['recall'])} | {_f1(r['f1'])} |"
        )
    lines.append("")
    return lines


def build_and_write() -> dict:
    data: dict = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "combined": {},
        "dataset_a": {},
        "dataset_b": {},
        "per_app": {},
    }
    a_apps = [t["name"] for t in AB_TARGETS if t["dataset"] == "A"]
    b_apps = [t["name"] for t in AB_TARGETS if t["dataset"] == "B"]

    for label, src_var, stage, oracle_name in VARIANT_SPECS:
        recs_all, recs_a, recs_b = [], [], []
        per_app_out = {}
        for target in AB_TARGETS:
            app = target["name"]
            rec = _load_app_variant(src_var, app, stage, oracle_name)
            if rec is None:
                continue
            recs_all.append(rec)
            if app in a_apps:
                recs_a.append(rec)
            else:
                recs_b.append(rec)
            m = rec["metrics"]
            per_app_out[app] = {
                "dataset": target["dataset"],
                "crawl_seconds": round(rec["crawl_seconds"], 2),
                "attack_seconds": round(rec["attack_seconds"], 2),
                "total_seconds": round(rec["total_seconds"], 2),
                "line_coverage": rec["line_coverage"],
                "code_coverage": rec["code_coverage"],
                "executed_lines": rec["executed_lines"],
                "total_lines": rec["total_lines"],
                "captured_urls": rec["captured_urls"],
                "crawled_requests": rec["crawled_requests"],
                "raw_attack_vectors": rec["raw_attack_vectors"],
                "executed_attack_vectors": rec["executed_attack_vectors"],
                "TP": m["TP"],
                "FP": m["FP"],
                "FN": m["FN"],
                "precision": m["precision"],
                "recall": m["recall"],
                "f1": m["f1"],
            }
        data["combined"][label] = _summarize_group(recs_all, oracle_name)
        data["dataset_a"][label] = _summarize_group(recs_a, oracle_name)
        data["dataset_b"][label] = _summarize_group(recs_b, oracle_name)
        data["per_app"][label] = per_app_out

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "ablation_summary.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# DHSA End-to-End Live Ablation Study (Dataset A + Dataset B)",
        "",
        f"Generated at `{data['generated_utc']}` across 13 open-source PHP/Java web applications "
        "(Dataset A: 8 Classic apps, 40 VULN ground-truth units; "
        "Dataset B: 5 Modern apps, 15 VULN ground-truth units; "
        "Combined: 13 apps, 55 VULN ground-truth units; ZERO SAFE units).",
        "",
        "VULN-only unit scoring: TP/FN are counted per VULN ground-truth unit; FP is the number of "
        "distinct CONFIRMED findings at unique logical endpoints (method + normalized endpoint, "
        "index aliases folded, namespace by app) that do not correspond to any VULN unit. "
        "No TN/FPR columns are reported.",
        "",
        "Time and code-coverage columns are per-application averages; `Total Raw Vectors` and "
        "`Total Executed Vectors` are summed totals across the selected applications.",
        "",
        "## 1. Combined Results (13 Apps, 55 VULN Ground-Truth Units)",
        "",
        *_md_summary_table(data["combined"]),
        "",
        "## 2. Dataset A — Classic 8 Apps (40 VULN Ground-Truth Units)",
        "",
        *_md_summary_table(data["dataset_a"]),
        "",
        "## 3. Dataset B — Modern 5 Apps (15 VULN Ground-Truth Units)",
        "",
        *_md_summary_table(data["dataset_b"]),
        "",
        "## 4. Per-Application Breakdown",
        "",
    ]
    for label, _, _, _ in VARIANT_SPECS:
        lines.extend(_md_per_app_table(label, data["per_app"][label]))

    report_md = "\n".join(lines) + "\n"
    (RESULTS / "ablation_report.md").write_text(report_md, encoding="utf-8")
    print(
        f"Wrote {RESULTS / 'ablation_summary.json'} and {RESULTS / 'ablation_report.md'}",
        flush=True,
    )
    return data


if __name__ == "__main__":
    build_and_write()
