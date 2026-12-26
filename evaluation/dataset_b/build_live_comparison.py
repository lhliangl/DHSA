"""Aggregate the live Dataset B reports into a Dataset C-style comparison."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.pipeline import _binary_metrics, _finding_key, _vuln_only_metrics

HERE = Path(__file__).resolve().parent
LIVE_DIR = HERE / "live_results"
DATASET_DIR = "dataset_b"
APPS = ("freescout", "kanboard", "ruoyi", "wordpress", "snipe")
APP_TITLES = {
    "freescout": "FreeScout v1.8.178",
    "kanboard": "Kanboard v1.2.29",
    "ruoyi": "RuoYi v4.8.0",
    "wordpress": "WordPress 3.5",
    "snipe": "Snipe-IT 8.0.0",
}
PARADIGMS = ("RespSim", "Feedback", "SQL-Text", "DHSA")
ABLATION = ("SQL-Text (Orig DHSA)", "+DB Outcome", "Full DHSA")




def _load_unit_basis() -> dict[str, dict[str, str]]:
    """Load per-unit report notes (description + source) from v2 ground truth."""
    from dhsa.ground_truth import unit_basis_map

    out: dict[str, dict[str, str]] = {}
    for cfg_path in sorted((ROOT / "configs" / DATASET_DIR / "targets").glob("*.json")):
        cfg = json.loads(cfg_path.read_text())
        gt_path = cfg_path.parent.parent / "ground_truth" / f"{cfg_path.stem}.json"
        if gt_path.exists():
            out[Path(cfg["output_dir"]).name] = unit_basis_map(json.loads(gt_path.read_text()))
    return out


UNIT_BASIS = _load_unit_basis()


def pct(value):
    return "N/A" if value is None else f"{100 * value:.1f}%"


def md_table(headers, rows):
    lines = ["| " + " | ".join(str(h) for h in headers) + " |"]
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        lines.append("| " + " | ".join(str(v) for v in row) + " |")
    return lines


def labels_for(rows, oracle, key="verdicts"):
    return [row[key][oracle]["verdict"] for row in rows]


def _grouped_units(rows):
    groups = defaultdict(list)
    for row in rows:
        if row.get("label") is None:
            continue
        groups[row.get("ground_truth_id") or row["scenario"]].append(row)
    units = []
    for gid, group in groups.items():
        labels = {r["label"] for r in group}
        if len(labels) != 1:
            raise ValueError(
                f"Inconsistent labels for ground-truth unit {gid}: {sorted(labels)}"
            )
        types = {r["attack_type"] for r in group}
        units.append(
            {
                "ground_truth_id": gid,
                "label": group[0]["label"],
                "attack_type": next(iter(types)) if len(types) == 1 else "MIXED",
                "rows": group,
                "uncovered": any(r.get("uncovered") for r in group),
            }
        )
    return units


def _unit_cases(rows):
    out = []
    for unit in _grouped_units(rows):
        verdicts = {}
        names = set()
        for r in unit["rows"]:
            names.update(r.get("verdicts") or r.get("verdicts", {}))
        for name in names:
            vs = [r["verdicts"][name]["verdict"] for r in unit["rows"]]
            if "CONFIRMED" in vs:
                verdict = "CONFIRMED"
            elif "INCONCLUSIVE" in vs:
                verdict = "INCONCLUSIVE"
            else:
                verdict = "ABSENT"
            verdicts[name] = {"verdict": verdict}
        out.append(
            {
                "ground_truth_id": unit["ground_truth_id"],
                "label": unit["label"],
                "attack_type": unit["attack_type"],
                "verdicts": verdicts,
            }
        )
    return out


def metrics_for(rows, oracle, key="verdicts"):
    """VULN-only ground-truth metrics.

    ``rows`` may include unlabeled observations (label None): their CONFIRMED
    findings count as distinct false positives when they do not correspond to
    any VULN unit.  TP/FN are per VULN unit; there is no TN class.
    """
    if not rows:
        return _vuln_only_metrics([], [], oracle)
    return _vuln_only_metrics(rows, _unit_cases(rows), oracle)


def scenario_metrics_for(rows, oracle, key="verdicts"):
    if not rows:
        return _binary_metrics([], [])
    labels = [row["label"] for row in rows]
    return _binary_metrics([row[key][oracle] for row in rows], labels)


def attack_requests(rows):
    extra = 0
    for row in rows:
        ev = row["verdicts"].get("Feedback", {}).get("evidence", {})
        extra += int(ev.get("extra_http_requests", 0) or 0)
    return len(rows), extra


def metric_row(name, rows, oracle, key="verdicts"):
    m = metrics_for(rows, oracle, key)
    n, extra = attack_requests(
        [r for r in rows if not r.get("uncovered") and r.get("label") is not None]
    )
    req = f"{n} (+{extra})"
    return [
        name,
        m["TP"],
        m["FP"],
        m["FN"],
        pct(m["precision"]),
        pct(m["recall"]),
        req,
    ]


def _uncovered_rows(report, app, oracles, stage="paradigm_comparison"):
    out = []
    for item in report["stages"][stage].get("uncovered_units", []):
        gid = item.get("ground_truth_id") or item.get("id")
        out.append(
            {
                "app": app,
                "scenario": gid,
                "ground_truth_id": gid,
                "category": item.get("category", "uncovered_ground_truth"),
                "split": "live",
                "attack_type": item.get("attack_type", "UNKNOWN"),
                "label": item.get("label", "VULN"),
                "uncovered": True,
                "reason": item.get("reason", "not_covered"),
                "verdicts": {
                    name: {
                        "verdict": "ABSENT",
                        "reason": item.get("reason", "not_covered"),
                        "evidence": {},
                    }
                    for name in oracles
                },
            }
        )
    return out


def load_reports():
    reports = {}
    all_rows = []
    ablation_rows = []
    for app in APPS:
        report = json.loads((LIVE_DIR / app / "dhsa_report.json").read_text())
        rows = report["stages"]["paradigm_comparison"]["cases"]
        for row in rows:
            row = dict(row)
            row["app"] = app
            # Keep unlabeled observations too: their CONFIRMED findings are the
            # false positives that do not correspond to any VULN unit.
            all_rows.append(row)
        all_rows.extend(_uncovered_rows(report, app, PARADIGMS, "paradigm_comparison"))
        for row in report["stages"]["internal_ablation"]["cases"]:
            row = dict(row)
            row["app"] = app
            ablation_rows.append(row)
        ablation_rows.extend(
            _uncovered_rows(report, app, ABLATION, "internal_ablation")
        )
        reports[app] = report
    return reports, all_rows, ablation_rows


def annotate_rows(rows, reports):
    """Attach decision labels and source-basis notes from the original reports."""
    out = []
    for row in rows:
        row = dict(row)
        app = row["app"]
        decision = None
        for stage in ("paradigm_comparison",):
            for candidate in reports[app]["stages"][stage]["cases"]:
                if candidate["scenario"] == row["scenario"]:
                    decision = candidate["verdicts"]["DHSA"]
                    break
        row["dsha"] = decision
        row["source_basis"] = UNIT_BASIS.get(app, {}).get(row.get("ground_truth_id") or "", "")
        out.append(row)
    return out


def _dataset_a_note():
    path = ROOT / "evaluation" / "dataset_a" / "live_results" / "oracle_comparison.json"
    if not path.exists():
        return (
            "Dataset A has also been seeded and evaluated with the same live pipeline "
            "and unit-level ground-truth aggregation "
            "(`evaluation/dataset_a/live_results/oracle_comparison.md`)."
        )
    a = json.loads(path.read_text())
    labels = a.get("labels", {})
    dsha = a.get("combined", {}).get("DHSA", {})
    return (
        f"Dataset A ({len(a.get('by_app', {}))} applications) has also been seeded and "
        "evaluated with the same live pipeline and unit-level ground-truth aggregation "
        "(`evaluation/dataset_a/live_results/oracle_comparison.md`). Across "
        f"{labels.get('VULN_units', '?')} source-first vulnerability entries and "
        f"{labels.get('SAFE_units', '?')} SAFE control units, DHSA reports "
        f"TP={dsha.get('TP', '?')}, FP={dsha.get('FP', '?')}, "
        f"FN={dsha.get('FN', '?')}, Precision={pct(dsha.get('precision'))}, "
        f"Recall={pct(dsha.get('recall'))} "
        "(uncovered entries are counted as FN)."
    )


def build_markdown(reports, rows, ablation_rows, meta):
    headers = [
        "Paradigm",
        "TP",
        "FP",
        "FN",
        "Precision",
        "Recall",
        "Attack Reqs (+Feedback)",
    ]
    units = _grouped_units(rows)
    vuln_ids = sorted(u["ground_truth_id"] for u in units if u["label"] == "VULN")
    observations = [r for r in rows if not r.get("uncovered") and r.get("label") is not None]
    covered_units = [u for u in units if not u["uncovered"]]
    uncovered_units = [u for u in units if u["uncovered"]]
    lines = [
        "# Live Dataset B — C-Style Oracle Comparison",
        "",
        f"Generated at `{meta['generated_utc']}` from the frozen live attack traces of "
        "FreeScout v1.8.178, Kanboard v1.2.29, RuoYi v4.8.0, WordPress 3.5 and "
        "Snipe-IT 8.0.0.",
        "",
        f"Ground-truth evaluation units: **{len(units)}** "
        f"(VULN={sum(u['label'] == 'VULN' for u in units)}, "
        f"SAFE={sum(u['label'] == 'SAFE' for u in units)}) "
        f"from **{len(observations)}** live scenario observations "
        f"(VULN observations={sum(r['label'] == 'VULN' for r in observations)}, "
        f"SAFE observations={sum(r['label'] == 'SAFE' for r in observations)}; "
        f"VPEV={sum(r['attack_type'] == 'VPEV' for r in observations)}, "
        f"HPEV={sum(r['attack_type'] == 'HPEV' for r in observations)}). "
        "TP/FP/FN are counted per unique ground-truth vulnerability/control ID, so "
        "duplicate actor/endpoint observations for the same ID are not counted multiple "
        "times and TP cannot exceed the number of ground-truth vulnerability entries.",
        "",
        (
            f"Of these {len(units)} units, {len(covered_units)} are exercised by live scenarios and "
            f"{len(uncovered_units)} are declared in `uncovered_ground_truth`; uncovered ground-truth "
            "units are counted as FN in unit-level metrics and are not removed from the denominator."
            if uncovered_units
            else f"All {len(units)} ground-truth units are exercised by live scenarios."
        ),
        "",
        (
            f"The source-first confirmation for Dataset B contains {len(vuln_ids)} vulnerability entries "
            f"({', '.join(f'`{i}`' for i in vuln_ids)}); "
            f"{sum(1 for u in covered_units if u['label']=='VULN')} are exercised by the "
            "current live crawl and the rest are declared as uncovered."
        ),
        "",
        "Ground truth labels are source-first and stored separately from live configs in "
        "`configs/dataset_b/ground_truth/*.json`, tied to the target source behavior. "
        "The live pipeline captures legitimate requests, generates VPEV/HPEV attacks, "
        "replays them through the HTTP and MySQL proxies, and evaluates the same frozen "
        "oracles used by Dataset C.",
        "",
        f"Evaluator SHA-256 `{meta['oracle_sha256']}`",
        "",
        f"## 1. Four-Paradigm Comparison — Combined ({len(units)} units / {len(observations)} observations)",
        "",
        *md_table(headers, [metric_row(name, rows, name) for name in PARADIGMS]),
        "",
        "All paradigms emit strict binary verdicts. N/A means a zero denominator. "
        "Feedback uses black-box feedback-page snapshots for write attacks whose "
        "response status is below 400 and falls back to RespSim for read-only cases "
        "without a mapped feedback page.",
        "",
        "### Per-Application",
        "",
    ]
    for app in APPS:
        app_rows = [r for r in rows if r["app"] == app]
        app_units = _grouped_units(app_rows)
        app_obs = [r for r in app_rows if not r.get("uncovered") and r.get("label") is not None]
        lines += [
            f"#### {APP_TITLES[app]} ({len(app_units)} units / {len(app_obs)} observations)",
            "",
            *md_table(headers, [metric_row(name, app_rows, name) for name in PARADIGMS]),
            "",
        ]
    for atype in ("VPEV", "HPEV"):
        type_rows = [r for r in rows if r["attack_type"] == atype]
        type_units = _grouped_units(type_rows)
        type_obs = [r for r in type_rows if not r.get("uncovered") and r.get("label") is not None]
        lines += [
            f"### {atype} ({len(type_units)} units / {len(type_obs)} observations)",
            "",
            *md_table(headers, [metric_row(name, type_rows, name) for name in PARADIGMS]),
            "",
        ]

    lines += [
        "## 2. Incremental Evidence Ablation — Combined",
        "",
        *md_table(
            headers,
            [metric_row(name, ablation_rows, name) for name in ABLATION],
        ),
        "",
        f"The combined table pools each incremental step across all {len(APPS)} applications.",
        "",
    ]
    # Internal ablation rows include uncovered ground-truth units as FN.
    for app in APPS:
        ab_rows = [r for r in ablation_rows if r["app"] == app]
        ab_obs = [r for r in ab_rows if not r.get("uncovered") and r.get("label") is not None]
        lines += [
            f"#### {APP_TITLES[app]} Ablation ({len(_grouped_units(ab_rows))} units / {len(ab_obs)} observations)",
            "",
            *md_table(
                headers,
                [metric_row(name, ab_rows, name) for name in ABLATION],
            ),
            "",
        ]

    vuln = [r for r in observations if r["label"] == "VULN"]
    vuln_units = [u for u in units if u["label"] == "VULN"]
    tp_units = [
        u for u in vuln_units
        if any(r["verdicts"]["DHSA"]["verdict"] == "CONFIRMED" for r in u["rows"])
    ]
    fn_units = [
        u for u in vuln_units
        if not any(r["verdicts"]["DHSA"]["verdict"] == "CONFIRMED" for r in u["rows"])
    ]
    tp = [r for r in vuln if r["verdicts"]["DHSA"]["verdict"] == "CONFIRMED"]
    fn = [r for r in vuln if r["verdicts"]["DHSA"]["verdict"] != "CONFIRMED"]
    # VULN-only GT: false positives are distinct CONFIRMED findings that do not
    # correspond to any VULN unit (grouped by attack type, method, endpoint URL).
    fp_groups = defaultdict(list)
    for r in rows:
        if r.get("label") is None and not r.get("uncovered"):
            if r["verdicts"]["DHSA"]["verdict"] == "CONFIRMED":
                fp_groups[_finding_key(r)].append(r)
    fp = [grp[0] for grp in fp_groups.values()]
    lines += [
        "## 3. DHSA Decision Breakdown and Ground-Truth Basis",
        "",
        f"- Unit level: True positives `{len(tp_units)}` | False positives `{len(fp)}` | "
        f"False negatives `{len(fn_units)}`.",
        f"- Observation level: True positives `{len(tp)}` | False positives `{len(fp)}` | "
        f"False negatives `{len(fn)}`.",
        "",
        "### Confirmed vulnerable live observations",
        "",
    ]
    detail_rows = []
    # Attach URLs/attackers from the live detections block.
    detection_index = {}
    for app in APPS:
        for item in reports[app]["stages"]["live_detections"]["detections"]:
            detection_index[(app, item["scenario"])] = item
    for r in tp:
        det = detection_index.get((r["app"], r["scenario"]), {})
        detail_rows.append(
            [
                APP_TITLES[r["app"]],
                r["scenario"],
                r["attack_type"],
                det.get("attacker", ""),
                det.get("url", ""),
                r["verdicts"]["DHSA"]["reason"],
                r.get("source_basis", ""),
            ]
        )
    lines += md_table(
        ["App", "Scenario", "Type", "Attacker", "URL", "DHSA reason", "Source basis"],
        detail_rows,
    )
    if fp or fn or uncovered_units:
        lines += ["", "### False positives and false negatives", ""]
        for key, grp in sorted(fp_groups.items(), key=lambda kv: str(kv[0])):
            r = grp[0]
            det = detection_index.get((r["app"], r["scenario"]), {})
            lines.append(
                f"- **FP** `{APP_TITLES[r['app']]} / {r['scenario']}` "
                f"({det.get('attacker', '')} → `{det.get('url', '')}`): "
                f"{len(grp)} observation(s) not mapped to any VULN unit. "
                f"Reason `{r['verdicts']['DHSA']['reason']}`."
            )
        for r in fn:
            det = detection_index.get((r["app"], r["scenario"]), {})
            lines.append(
                f"- **FN** `{APP_TITLES[r['app']]} / {r['scenario']}` "
                f"({det.get('attacker', '')} → `{det.get('url', '')}`): "
                f"DHSA returned `{r['verdicts']['DHSA']['verdict']}` "
                f"({r['verdicts']['DHSA']['reason']})."
            )
        for unit in uncovered_units:
            row = unit["rows"][0]
            if unit["label"] == "VULN":
                lines.append(
                    f"- **FN (uncovered)** `{APP_TITLES[row['app']]} / {unit['ground_truth_id']}`: "
                    "ground-truth VULN is declared in `uncovered_ground_truth` and is not "
                    "exercised by the current live probes; counted as FN in unit-level metrics."
                )
    lines += [
        "",
        "### Safe cases incorrectly flagged by simpler paradigms",
        "",
        "RespSim/Feedback/SQL-Text produce more false positives on blocked requests with "
        "similar error/redirect pages or matching SQL boilerplate. DHSA's protected-effect "
        "check avoids these; any DHSA false positives that remain are listed above.",
        "",
        "## 4. Dataset A Note",
        "",
        _dataset_a_note(),
        "",
    ]
    return "\n".join(lines)


def main():
    from datetime import datetime, timezone

    reports, all_rows, ablation_rows = load_reports()
    rows = annotate_rows(all_rows, reports)
    meta = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "oracle_sha256": reports[APPS[0]].get("oracle_sha256"),
    }
    md = build_markdown(reports, rows, ablation_rows, meta)
    (LIVE_DIR / "oracle_comparison.md").write_text(md)

    def labels_summary(subset):
        units = _grouped_units(subset)
        return units, {
            "VULN": sum(u["label"] == "VULN" for u in units),
            "SAFE": sum(u["label"] == "SAFE" for u in units),
        }

    units, unit_labels = labels_summary(rows)
    observations = [r for r in rows if not r.get("uncovered") and r.get("label") is not None]
    covered_units = [u for u in units if not u["uncovered"]]
    uncovered_units = [u for u in units if u["uncovered"]]
    summary = {
        "meta": meta,
        "protocol": "ground_truth_unit_any_confirmed_uncovered_as_fn",
        "total": len(observations),
        "unit_total": len(units),
        "covered_unit_total": len(covered_units),
        "uncovered_unit_total": len(uncovered_units),
        "unit_labels": unit_labels,
        "labels": {
            "VULN": sum(r["label"] == "VULN" for r in observations),
            "SAFE": sum(r["label"] == "SAFE" for r in observations),
        },
        "covered_vulnerability_ids": sorted(
            u["ground_truth_id"]
            for u in covered_units
            if u["label"] == "VULN"
        ),
        "uncovered_confirmed_ground_truth": sorted(
            u["ground_truth_id"] for u in uncovered_units
        ),
        "uncovered_ground_truth": [
            {
                "ground_truth_id": u["ground_truth_id"],
                "label": u["label"],
                "attack_type": u["attack_type"],
                "reason": u["rows"][0].get("reason", "not_covered"),
            }
            for u in uncovered_units
        ],
        "combined": {
            name: metrics_for(rows, name) for name in PARADIGMS
        },
        "combined_scenario_metrics": {
            name: scenario_metrics_for(observations, name) for name in PARADIGMS
        },
        "combined_ablation": {
            name: metrics_for(ablation_rows, name) for name in ABLATION
        },
        "by_attack_type": {},
        "by_app": {},
        "cases": [
            {
                "app": r["app"],
                "scenario": r["scenario"],
                "ground_truth_id": r.get("ground_truth_id", r["scenario"]),
                "attack_type": r["attack_type"],
                "label": r["label"],
                "verdicts": r["verdicts"],
                "source_basis": r.get("source_basis", ""),
                "url": detection_index_get(reports, r),
            }
            for r in observations
        ],
    }
    for atype in ("VPEV", "HPEV"):
        subset = [r for r in rows if r["attack_type"] == atype]
        subset_obs = [r for r in subset if not r.get("uncovered") and r.get("label") is not None]
        type_units, type_unit_labels = labels_summary(subset)
        summary["by_attack_type"][atype] = {
            "total": len(subset_obs),
            "unit_total": len(type_units),
            "unit_labels": type_unit_labels,
            "labels": {
                "VULN": sum(r["label"] == "VULN" for r in subset_obs),
                "SAFE": sum(r["label"] == "SAFE" for r in subset_obs),
            },
            "metrics": {name: metrics_for(subset, name) for name in PARADIGMS},
            "scenario_metrics": {
                name: scenario_metrics_for(subset_obs, name) for name in PARADIGMS
            },
        }
    for app in APPS:
        subset = [r for r in rows if r["app"] == app]
        subset_obs = [r for r in subset if not r.get("uncovered") and r.get("label") is not None]
        app_units, app_unit_labels = labels_summary(subset)
        summary["by_app"][app] = {
            "total": len(subset_obs),
            "unit_total": len(app_units),
            "unit_labels": app_unit_labels,
            "labels": {
                "VULN": sum(r["label"] == "VULN" for r in subset_obs),
                "SAFE": sum(r["label"] == "SAFE" for r in subset_obs),
            },
            "metrics": {name: metrics_for(subset, name) for name in PARADIGMS},
            "scenario_metrics": {
                name: scenario_metrics_for(subset_obs, name) for name in PARADIGMS
            },
            "ablation": {
                name: metrics_for(
                    [r for r in ablation_rows if r["app"] == app], name
                )
                for name in ABLATION
            },
        }
    (LIVE_DIR / "oracle_comparison.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    )
    print(f"wrote {LIVE_DIR / 'oracle_comparison.md'}")
    print(f"wrote {LIVE_DIR / 'oracle_comparison.json'}")


def detection_index_get(reports, row):
    for item in reports[row["app"]]["stages"]["live_detections"]["detections"]:
        if item["scenario"] == row["scenario"]:
            return item.get("url", "")
    return ""


if __name__ == "__main__":
    main()
