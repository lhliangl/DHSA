"""Dataset-agnostic unified DHSA v2 pipeline.

Runs HTTP-SQL attribution, structural URL deduplication, RBP/UBP resource
inference, and binary 4-paradigm + incremental ablation evaluation from a
single declarative JSON configuration file, with zero dataset-specific logic.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .matcher import evaluate_matching, match_events
from .oracle import FrozenEvaluationCase, compute_metrics
from .oracles import INTERNAL_ABLATION_ORACLES, PARADIGM_ORACLES
from .resource_inference import infer_rbp, infer_ubp, infer_ubp_legacy_hardcoded
from .sql_utils import BOILERPLATE_TABLES
from .url_dedup import SPECIAL_PARA, benchmark_dedup, normalize_path, normalize_url

_EVAL_DIR = Path(__file__).resolve().parent
_EVALUATOR_FILES = sorted(
    [_EVAL_DIR / "oracle.py", _EVAL_DIR / "oracles.py", *(_EVAL_DIR / "baselines").glob("*.py")]
)


def oracle_sha256() -> str:
    """Digest of the evaluator code (DHSA detector, baselines and registries)."""
    digest = hashlib.sha256()
    for path in _EVALUATOR_FILES:
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _resolve(raw: str | Path, base_dir: Path | None) -> Path:
    path = Path(raw)
    if path.is_absolute() or base_dir is None:
        return path
    return (base_dir / path).resolve()


def _read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _load_traces(spec: dict, matcher_cfg: dict, base_dir: Path | None) -> tuple[list[dict], dict]:
    """Load pre-matched traces or attribute raw HTTP+MySQL JSONL captures."""
    if "matched_json" in spec:
        raw = json.loads(_resolve(spec["matched_json"], base_dir).read_text(encoding="utf-8"))
        traces = raw["traces"] if isinstance(raw, dict) and "traces" in raw else list(raw)
        return traces, {
            "source": "matched_json",
            "requests": len(traces),
            "matched_pairs": sum(len(t.get("sql_events", t.get("sqls", []))) for t in traces),
            "unattributed_sql": len(raw.get("unattributed", [])) if isinstance(raw, dict) else 0,
            "ambiguous_sql": len(raw.get("ambiguous", [])) if isinstance(raw, dict) else 0,
        }
    http_events = _read_jsonl(_resolve(spec["http_jsonl"], base_dir))
    sql_events = _read_jsonl(_resolve(spec["mysql_jsonl"], base_dir))
    result = match_events(
        http_events,
        sql_events,
        pre_ms=matcher_cfg.get("pre_ms", 50),
        post_ms=matcher_cfg.get("post_ms", 200),
        burst_ms=matcher_cfg.get("burst_ms", 80),
    )
    stats: dict[str, Any] = {
        "source": "proxy_jsonl",
        "requests": len(result.traces),
        "matched_pairs": len(result.pairs),
        "unattributed_sql": len(result.unattributed),
        "ambiguous_sql": len(result.ambiguous),
    }
    if spec.get("truth_json"):
        truth = json.loads(_resolve(spec["truth_json"], base_dir).read_text(encoding="utf-8"))
        stats["matching_metrics"] = evaluate_matching(result, truth)
    return result.traces, stats


def _load_cases(path: Path, include_splits: set[str] | None) -> list[dict]:
    """Load evaluation cases from JSONL or a generic JSON bundle with `cases`."""
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if path.suffix.lower() == ".json":
        bundle = json.loads(text)
        raw_rows = bundle["cases"] if isinstance(bundle, dict) and "cases" in bundle else bundle
    else:
        raw_rows = [json.loads(line) for line in text.splitlines() if line.strip()]

    items = []
    for idx, row in enumerate(raw_rows):
        if include_splits is not None and row.get("split") not in include_splits:
            continue
        if "case" in row and isinstance(row["case"], dict):
            case_fields = dict(row["case"])
            label = row.get("ground_truth", row.get("label"))
            scenario = row.get("scenario", f"case_{idx + 1}")
            category = row.get("category", "")
            split = row.get("split")
        else:
            case_fields = dict(row)
            label = case_fields.pop("label", case_fields.pop("ground_truth", None))
            scenario = case_fields.pop("scenario", f"case_{idx + 1}")
            category = case_fields.pop("category", "")
            split = case_fields.pop("split", None)
        items.append(
            {
                "scenario": scenario,
                "category": category,
                "split": split,
                "label": label,
                "case": FrozenEvaluationCase(**case_fields),
            }
        )
    return items


def _binary_metrics(decisions: list[dict], labels: list[Any]) -> dict[str, Any]:
    m = compute_metrics([d["verdict"] for d in decisions], labels)
    tp, fp, tn, fn = (m[k] for k in ("TP", "FP", "TN", "FN"))
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    if precision is None or recall is None:
        f1 = None
    else:
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    extra = sum(d.get("evidence", {}).get("extra_http_requests", 0) for d in decisions)
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "attack_http_requests": len(decisions) + extra,
        "extra_feedback_requests": extra,
    }


def _unit_rows(per_case: list[dict], oracles) -> list[dict]:
    """Aggregate observations into ground-truth units.

    A unit (a ground-truth vulnerability ID or a safe-control ID) is counted as
    CONFIRMED if any of its observations is CONFIRMED.  Without a supplied
    ground-truth ID, each observation is its own unit.
    """
    grouped = defaultdict(list)
    for row in per_case:
        grouped[row.get("ground_truth_id") or row["scenario"]].append(row)
    units = []
    for gid, group in sorted(grouped.items(), key=lambda item: str(item[0])):
        labels = {row["label"] for row in group if row.get("label") is not None}
        types = {row["attack_type"] for row in group}
        unit = {
            "ground_truth_id": gid,
            "label": group[0]["label"],
            "attack_type": next(iter(types)) if len(types) == 1 else "MIXED",
            "observations": len(group),
            "covered": True,
            "verdicts": {},
        }
        if len(labels) > 1:
            raise ValueError(f"Inconsistent labels for ground-truth unit {gid}: {sorted(labels)}")
        for name in oracles:
            verdicts = [row["verdicts"][name]["verdict"] for row in group]
            if "CONFIRMED" in verdicts:
                verdict = "CONFIRMED"
            elif "INCONCLUSIVE" in verdicts:
                verdict = "INCONCLUSIVE"
            else:
                verdict = "ABSENT"
            unit["verdicts"][name] = {"verdict": verdict}
        units.append(unit)
    return units


def _logical_endpoint(url: str) -> str:
    """Logical endpoint key: index-alias folded, dynamic segments normalized.

    Keeps only routing/dispatch query parameters (``SPECIAL_PARA``) so the same
    logical endpoint probed with different data/filter parameters, or under
    VPEV vs HPEV, groups into one false-positive finding.
    """
    parts = urlsplit(str(url or ""))
    path = re.sub(r"/index\.(?:php|jsp|html?)$", "/", parts.path or "/", flags=re.I)
    folded = urlunsplit((parts.scheme, parts.netloc.lower(), path, parts.query, ""))
    return normalize_path(folded, SPECIAL_PARA)


def _finding_key(row: dict) -> tuple:
    """Group key of one non-ground-truth finding by unique logical endpoint.

    When rows carry an ``app`` field (ablation aggregation across apps), the
    application name is part of the key so two apps sharing ``/`` or
    ``/index.php`` never collide.
    """
    return (
        str(row.get("app") or ""),
        str(row.get("method") or "GET").upper(),
        _logical_endpoint(str(row.get("url") or "")),
    )


def _vuln_only_metrics(per_case: list[dict], unit_cases: list[dict], oracle: str) -> dict:
    """VULN-only ground-truth metrics (GT = real vulnerabilities only).

    TP/FN are counted per ground-truth VULN unit (any CONFIRMED observation
    confirms the unit; uncovered VULN units count as FN).  FP is the number of
    distinct CONFIRMED findings that do not correspond to any VULN unit,
    grouped by attack type, method and structural endpoint URL.  There is no
    TN class.
    """
    vuln_units = [u for u in unit_cases if u.get("label") == "VULN"]
    tp = sum(
        1 for u in vuln_units if u["verdicts"][oracle]["verdict"] == "CONFIRMED"
    )
    fn = len(vuln_units) - tp
    fp_keys = {
        _finding_key(row)
        for row in per_case
        if row.get("label") != "VULN"
        and row["verdicts"][oracle]["verdict"] == "CONFIRMED"
    }
    fp = len(fp_keys)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision is None or recall is None:
        f1 = None
    else:
        f1 = (
            (2 * precision * recall / (precision + recall))
            if (precision + recall) > 0
            else 0.0
        )
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "attack_http_requests": 0,
        "extra_feedback_requests": 0,
    }


def _normalize_uncovered_units(uncovered_units: list[dict] | None) -> list[dict]:
    normalized = []
    for idx, raw in enumerate(uncovered_units or []):
        if isinstance(raw, str):
            raw = {"ground_truth_id": raw}
        if not isinstance(raw, dict):
            raise ValueError(f"uncovered_ground_truth[{idx}] must be an object or string")
        gid = raw.get("ground_truth_id") or raw.get("id")
        if not gid:
            raise ValueError(f"uncovered_ground_truth[{idx}] requires an id/ground_truth_id")
        normalized.append(
            {
                "ground_truth_id": str(gid),
                "label": raw.get("label", "VULN"),
                "attack_type": raw.get("attack_type", "UNKNOWN"),
                "category": raw.get("category", "uncovered_ground_truth"),
                "reason": raw.get("reason", "not_covered"),
            }
        )
    return normalized


def _evaluate_suite(
    items: list[dict],
    oracles: dict[str, Any],
    boilerplate_tables: frozenset[str],
    uncovered_units: list[dict] | None = None,
) -> dict[str, Any]:
    per_case = []
    for item in items:
        verdicts = {}
        for name, fn in oracles.items():
            if name in ("DHSA", "Full DHSA", "SQL-Text", "SQL-Text (Orig DHSA)"):
                decision = fn(item["case"], boilerplate_tables=boilerplate_tables)
            else:
                decision = fn(item["case"])
            verdicts[name] = asdict(decision)
        attack_http = item["case"].attack_http or {}
        per_case.append(
            {
                "scenario": item["scenario"],
                "category": item["category"],
                "split": item["split"],
                "ground_truth_id": item.get("ground_truth_id") or item["scenario"],
                "attack_type": item["case"].attack_type,
                "label": item["label"],
                "method": attack_http.get("method"),
                "url": attack_http.get("url"),
                "verdicts": verdicts,
            }
        )
    uncovered = _normalize_uncovered_units(uncovered_units)
    labeled_cases = [row for row in per_case if row.get("label") is not None]
    has_labels = bool(labeled_cases)
    grouped_mode = bool(uncovered) or any(
        (row.get("ground_truth_id") or row["scenario"]) != row["scenario"]
        for row in labeled_cases
    )
    metrics = {}
    by_attack_type = {}
    unit_metrics = {}
    unit_by_attack_type = {}
    unit_cases = []
    if has_labels:
        labels = [row["label"] for row in labeled_cases]
        for name in oracles:
            metrics[name] = _binary_metrics([row["verdicts"][name] for row in labeled_cases], labels)
        grouped = defaultdict(list)
        for row in labeled_cases:
            grouped[row["attack_type"]].append(row)
        for atype, group in sorted(grouped.items()):
            g_labels = [row["label"] for row in group]
            by_attack_type[atype] = {
                "total": len(group),
                "metrics": {
                    name: _binary_metrics([row["verdicts"][name] for row in group], g_labels)
                    for name in oracles
                },
            }
        unit_cases = _unit_rows(labeled_cases, oracles)
    covered_unit_ids = {unit["ground_truth_id"] for unit in unit_cases}
    for uncovered_unit in uncovered:
        gid = uncovered_unit["ground_truth_id"]
        if gid in covered_unit_ids:
            raise ValueError(
                f"ground-truth unit {gid} is both covered and listed in uncovered_ground_truth"
            )
        covered_unit_ids.add(gid)
        unit_cases.append(
            {
                "ground_truth_id": gid,
                "label": uncovered_unit["label"],
                "attack_type": uncovered_unit["attack_type"],
                "category": uncovered_unit["category"],
                "observations": 0,
                "covered": False,
                "uncovered": True,
                "reason": uncovered_unit["reason"],
                "verdicts": {
                    name: {"verdict": "ABSENT", "reason": uncovered_unit["reason"]}
                    for name in oracles
                },
            }
        )
    if unit_cases and all(unit.get("label") is not None for unit in unit_cases):
        # VULN-only ground truth: TP/FN per VULN unit; FP = distinct CONFIRMED
        # findings that do not correspond to any VULN unit.
        for name in oracles:
            m = _vuln_only_metrics(per_case, unit_cases, name)
            if name in metrics:
                m["attack_http_requests"] = metrics[name]["attack_http_requests"]
                m["extra_feedback_requests"] = metrics[name]["extra_feedback_requests"]
            unit_metrics[name] = m
        ugrouped = defaultdict(list)
        for unit in unit_cases:
            ugrouped[unit["attack_type"]].append(unit)
        for atype, group in sorted(ugrouped.items()):
            atype_rows = [row for row in per_case if row.get("attack_type") == atype]
            unit_by_attack_type[atype] = {
                "total": len(group),
                "metrics": {
                    name: _vuln_only_metrics(atype_rows, group, name)
                    for name in oracles
                },
            }
    return {
        "oracles": list(oracles),
        "total": len(per_case),
        "labeled_total": len(labeled_cases),
        "unlabeled_total": len(per_case) - len(labeled_cases),
        "unit_total": len(unit_cases) if unit_cases else len(per_case),
        "grouped": grouped_mode,
        "labeled": has_labels,
        "metrics": metrics,
        "by_attack_type": by_attack_type,
        "unit_metrics": unit_metrics,
        "unit_by_attack_type": unit_by_attack_type,
        "unit_cases": unit_cases,
        "uncovered_units": uncovered,
        "cases": per_case,
    }


def run_pipeline(
    config: dict,
    *,
    base_dir: Path | None = None,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Run all configured generic DHSA stages from a unified config dict."""
    if config.get("mode") == "live" or ("target" in config and "actors" in config):
        from .live import run_live_pipeline

        return run_live_pipeline(config, base_dir=base_dir, config_path=config_path)
    matcher_cfg = config.get("matcher") or {}
    boilerplate = (
        frozenset(t.lower() for t in config["boilerplate_tables"])
        if config.get("boilerplate_tables") is not None
        else BOILERPLATE_TABLES
    )

    report: dict[str, Any] = {
        "name": config.get("name", "DHSA Generic Run"),
        "oracle_sha256": oracle_sha256(),
        "stages": {},
    }

    # Stage 1 & 2 & 3a: Role traces -> attribution, URL dedup, RBP inference
    role_traces: dict[str, list[dict]] = {}
    role_stats: dict[str, dict] = {}
    urls: list[str] = []
    for role, spec in (config.get("roles") or {}).items():
        traces, stats = _load_traces(spec, matcher_cfg, base_dir)
        role_traces[role] = traces
        role_stats[role] = stats
        for rec in traces:
            url = rec.get("url") or rec.get("rel_path")
            if url:
                urls.append(url)
    if role_stats:
        report["stages"]["attribution"] = role_stats

    if config.get("urls_file"):
        urls.extend(
            line.strip()
            for line in _resolve(config["urls_file"], base_dir).read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    if urls:
        report["stages"]["url_dedup"] = benchmark_dedup(urls)

    if len(role_traces) >= 2:
        report["stages"]["rbp"] = infer_rbp(
            role_traces,
            filter_zero_sql=bool(config.get("filter_zero_sql", False)),
            boilerplate_tables=boilerplate,
        )

    # Stage 3b: Cross-user UBP resource inference (vs. legacy hardcoded baseline)
    peers = config.get("peer_users") or []
    if len(peers) == 2:
        peer_traces = []
        peer_stats = {}
        for idx, spec in enumerate(peers):
            traces, stats = _load_traces(spec, matcher_cfg, base_dir)
            peer_traces.append(traces)
            peer_stats[spec.get("name", f"peer_{idx + 1}")] = stats
        ubp_links = infer_ubp(peer_traces[0], peer_traces[1], boilerplate_tables=boilerplate)
        legacy_hits = infer_ubp_legacy_hardcoded(peer_traces[0]) + infer_ubp_legacy_hardcoded(
            peer_traces[1]
        )
        report["stages"]["ubp"] = {
            "peer_attribution": peer_stats,
            "inferred_associations": ubp_links,
            "inferred_count": len(ubp_links),
            "inferred_param_keys": sorted({item["param_key"] for item in ubp_links}),
            "legacy_hardcoded_matches": len(legacy_hits),
        }

    # Stage 4: Binary 4-Paradigm Comparison & Incremental Evidence Ablation
    if config.get("evaluation_cases"):
        include_splits = (
            set(config["include_splits"]) if config.get("include_splits") is not None else None
        )
        items = _load_cases(_resolve(config["evaluation_cases"], base_dir), include_splits)
        uncovered = config.get("uncovered_ground_truth") or []
        report["stages"]["paradigm_comparison"] = _evaluate_suite(
            items, PARADIGM_ORACLES, boilerplate, uncovered
        )
        report["stages"]["internal_ablation"] = _evaluate_suite(
            items, INTERNAL_ABLATION_ORACLES, boilerplate, uncovered
        )

    if config.get("output_dir"):
        out_dir = _resolve(config["output_dir"], base_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "dhsa_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "dhsa_report.md").write_text(render_markdown(report), encoding="utf-8")

    return report


def _pct(val: float | None) -> str:
    return "N/A" if val is None else f"{val:.1%}"


def _md_table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    def fmt(cells):
        return "| " + " | ".join(str(c).replace("|", r"\|") for c in cells) + " |"

    return [fmt(headers), fmt(["---"] * len(headers)), *(fmt(r) for r in rows), ""]


def _metric_rows(metrics: dict[str, dict]) -> list[list[Any]]:
    return [
        [
            name,
            m["TP"],
            m["FP"],
            m["FN"],
            _pct(m["precision"]),
            _pct(m["recall"]),
            f"{m['attack_http_requests']} (+{m['extra_feedback_requests']})",
        ]
        for name, m in metrics.items()
    ]


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# DHSA Unified Report — {report['name']}",
        "",
        f"Evaluator SHA-256: `{report['oracle_sha256']}`",
        "",
    ]
    stages = report["stages"]

    if "attribution" in stages:
        rows = [
            [
                role,
                s["requests"],
                s["matched_pairs"],
                s["unattributed_sql"],
                s["ambiguous_sql"],
            ]
            for role, s in stages["attribution"].items()
        ]
        lines += [
            "## 1. HTTP–SQL Attribution",
            "",
            *_md_table(["Role", "Requests", "Matched Pairs", "Unattributed SQL", "Ambiguous SQL"], rows),
        ]

    if "url_dedup" in stages:
        d = stages["url_dedup"]
        lines += [
            "## 2. Structural URL Deduplication",
            "",
            f"- Total URLs: `{d['total']}` | Distinct structural keys: `{d['distinct_keys']}` "
            f"| Exact duplicates: `{d['exact_duplicates']}` | Structural collisions: `{d['structural_collisions']}`",
            "",
        ]

    if "rbp" in stages:
        rbp = stages["rbp"]
        rows = [
            [role, len(eps), len(rbp["filtered_out"].get(role, []))]
            for role, eps in rbp["exclusive"].items()
        ]
        lines += [
            "## 3. Role-Based Resource Inference (RBP)",
            "",
            *_md_table(["Role", "Exclusive Endpoints", "Filtered Zero-SQL"], rows),
        ]

    if "ubp" in stages:
        ubp = stages["ubp"]
        lines += [
            "## 4. User-Based Resource Inference (UBP)",
            "",
            f"- Inferred cross-user HTTP↔SQL associations: `{ubp['inferred_count']}` "
            f"(parameter keys: `{', '.join(ubp['inferred_param_keys']) or 'none'}`)",
            f"- Legacy hardcoded (`user_id`/`userid`) matches: `{ubp['legacy_hardcoded_matches']}`",
            "",
        ]

    if "paradigm_comparison" in stages:
        pc = stages["paradigm_comparison"]
        use_units = bool(pc.get("grouped"))
        shown_total = pc.get("unit_total", pc["total"]) if use_units else pc["total"]
        suffix = f", {pc['total']} scenario observations" if use_units else ""
        lines += [f"## 5. Four-Paradigm Binary Comparison (N = {shown_total}{suffix})", ""]
        if pc["labeled"]:
            shown_metrics = pc.get("unit_metrics") if use_units else pc["metrics"]
            shown_types = pc.get("unit_by_attack_type") if use_units else pc["by_attack_type"]
            lines += _md_table(
                ["Paradigm", "TP", "FP", "FN", "Precision", "Recall", "Attack Reqs (+Feedback)"],
                _metric_rows(shown_metrics or pc["metrics"]),
            )
            if pc.get("unlabeled_total"):
                lines += [
                    "",
                    f"Note: {pc.get('unlabeled_total')} of {pc['total']} live observations are not mapped to ground-truth units and are excluded from metrics.",
                ]
            if use_units and pc.get("uncovered_units"):
                ids = ", ".join(
                    f"`{u['ground_truth_id']}`" for u in pc["uncovered_units"]
                )
                lines += [
                    "",
                    f"Uncovered ground-truth unit(s) counted as FN (not exercised by the live probes): {ids}.",
                ]
            if use_units and pc["metrics"]:
                lines += [
                    "",
                    "Scenario-level (observation) metrics are retained in `dhsa_report.json` under `stages.paradigm_comparison.metrics`.",
                ]
            for atype, group in (shown_types or {}).items():
                lines += [
                    f"### {atype} ({group['total']})",
                    "",
                    *_md_table(
                        ["Paradigm", "TP", "FP", "FN", "Precision", "Recall", "Attack Reqs (+Feedback)"],
                        _metric_rows(group["metrics"]),
                    ),
                ]
        else:
            lines += ["Cases are unlabeled; per-case verdicts are written to `dhsa_report.json`.", ""]

    if "internal_ablation" in stages and stages["internal_ablation"]["labeled"]:
        ab = stages["internal_ablation"]
        use_units = bool(ab.get("grouped"))
        shown_total = ab.get("unit_total", ab["total"]) if use_units else ab["total"]
        suffix = f", {ab['total']} scenario observations" if use_units else ""
        lines += [
            f"## 6. Incremental Evidence Ablation (N = {shown_total}{suffix})",
            "",
            *_md_table(
                ["Step", "TP", "FP", "FN", "Precision", "Recall", "Attack Reqs (+Feedback)"],
                _metric_rows(ab.get("unit_metrics") if use_units else ab["metrics"]),
            ),
        ]

    if "live_detections" in stages:
        live = stages["live_detections"]
        summary = live["summary"]
        lines += [
            "## 7. Live Attack Execution",
            "",
            f"- Total attacks: `{summary['total']}` | DHSA CONFIRMED: `{summary['confirmed']}` "
            f"| ABSENT: `{summary['absent']}` "
            f"| VPEV: `{summary['by_type'].get('VPEV', 0)}` | HPEV: `{summary['by_type'].get('HPEV', 0)}`",
            "",
        ]
        rows = []
        for item in live["detections"]:
            decision = item["dsha_decision"]
            rows.append(
                [
                    item["scenario"],
                    item["attack_type"],
                    item["attacker"],
                    item["method"],
                    item["url"],
                    item["http_status"],
                    decision["verdict"],
                    decision["reason"],
                ]
            )
        lines += _md_table(
            ["Scenario", "Type", "Attacker", "Method", "URL", "HTTP", "DHSA", "Reason"],
            rows,
        )

    return "\n".join(lines)
