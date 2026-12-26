"""Re-evaluate captured Dataset C live frozen cases with the current oracles.

Offline refresh: no HTTP requests are sent.  Frozen observations (including
feedback snapshots, if present) are preserved and only oracle verdicts,
metrics, detections and report digests are recomputed.
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.ground_truth import is_v2, resolve_live_ground_truth
from dhsa.live import load_live_labels
from dhsa.oracle import FrozenEvaluationCase, O5
from dhsa.oracles import INTERNAL_ABLATION_ORACLES, PARADIGM_ORACLES
from dhsa.pipeline import _evaluate_suite, oracle_sha256, render_markdown
from dhsa.sql_utils import BOILERPLATE_TABLES


def main():
    cfg_path = ROOT / "configs" / "dataset_c" / "targets" / "dataset_c.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    out_dir = Path(cfg["output_dir"])
    report_path = out_dir / "dhsa_report.json"
    frozen_path = out_dir / "frozen_cases.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    external = load_live_labels(cfg_path)
    definition_gt = is_v2(external)
    detections = report["stages"].get("live_detections", {}).get("detections", [])
    labels, ground_truth_ids, uncovered = resolve_live_ground_truth(
        external, cfg, detections, frozen
    )
    boilerplate = BOILERPLATE_TABLES | frozenset(
        t.lower() for t in (cfg.get("extra_boilerplate_tables") or [])
    )

    items = []
    case_by_scenario = {}
    for row in frozen["cases"]:
        scenario = row["scenario"]
        case_dict = dict(row["case"])
        case = FrozenEvaluationCase(**case_dict)
        if definition_gt:
            label = labels.get(scenario)
            gid = ground_truth_ids.get(scenario) or scenario
            row["ground_truth"] = label
        else:
            label = labels.get(scenario, row.get("ground_truth"))
            gid = ground_truth_ids.get(scenario) or row.get("ground_truth_id") or scenario
        row["ground_truth_id"] = gid
        row["case"] = case_dict
        items.append(
            {
                "scenario": scenario,
                "category": row.get("category"),
                "split": row.get("split", "live"),
                "label": label,
                "ground_truth_id": gid,
                "case": case,
            }
        )
        case_by_scenario[scenario] = case

    report["oracle_sha256"] = oracle_sha256()
    report["stages"]["paradigm_comparison"] = _evaluate_suite(
        items, PARADIGM_ORACLES, boilerplate, uncovered
    )
    report["stages"]["internal_ablation"] = _evaluate_suite(
        items, INTERNAL_ABLATION_ORACLES, boilerplate, uncovered
    )

    detections = report["stages"].get("live_detections", {}).get("detections", [])
    for det in detections:
        case = case_by_scenario.get(det["scenario"])
        if case is None:
            continue
        decision = asdict(O5(case, boilerplate_tables=boilerplate))
        det["dsha_decision"] = decision
        det["potential_vulnerability"] = decision["verdict"] == "CONFIRMED"
    if detections:
        report["stages"]["live_detections"]["summary"] = {
            "total": len(detections),
            "confirmed": sum(d["potential_vulnerability"] for d in detections),
            "absent": sum(not d["potential_vulnerability"] for d in detections),
            "by_type": {
                t: sum(d["attack_type"] == t for d in detections) for t in ("VPEV", "HPEV")
            },
        }

    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "dhsa_report.md").write_text(render_markdown(report), encoding="utf-8")
    frozen_path.write_text(json.dumps(frozen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    pc = report["stages"]["paradigm_comparison"]
    print("dataset_c scenarios", pc["total"], "labeled", pc.get("labeled_total"), "units", pc["unit_total"])
    for name, m in (pc.get("unit_metrics") or {}).items():
        print(" ", name, m.get("TP"), m.get("FP"), m.get("FN"))


if __name__ == "__main__":
    main()
