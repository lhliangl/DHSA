"""Re-evaluate captured Dataset B live frozen cases with the current pipeline.

This preserves the already captured live HTTP/SQL observations and refreshes
oracle verdicts, uncovered-ground-truth FN accounting, metrics and reports.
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
from dhsa.oracle import FrozenEvaluationCase, O5
from dhsa.oracles import INTERNAL_ABLATION_ORACLES, PARADIGM_ORACLES
from dhsa.live import _identity_values_from_sql, load_live_labels
from dhsa.pipeline import _evaluate_suite, oracle_sha256, render_markdown
from dhsa.sql_utils import BOILERPLATE_TABLES


def main():
    config_dir = ROOT / "configs"
    for cfg_path in sorted(config_dir.glob("dataset_b/targets/*.json")):
        cfg = json.loads(cfg_path.read_text())
        out_dir = Path(cfg["output_dir"])
        report_path = out_dir / "dhsa_report.json"
        frozen_path = out_dir / "frozen_cases.json"
        if not report_path.exists() or not frozen_path.exists():
            continue
        report = json.loads(report_path.read_text())
        frozen = json.loads(frozen_path.read_text())
        external = load_live_labels(cfg_path)
        definition_gt = is_v2(external)
        detections = report["stages"].get("live_detections", {}).get("detections", [])
        labels, ground_truth_ids, uncovered_ground_truth = resolve_live_ground_truth(
            external, cfg, detections, frozen
        )
        boilerplate = BOILERPLATE_TABLES | frozenset(
            t.lower() for t in (cfg.get("extra_boilerplate_tables") or [])
        )
        actor_identity = {}
        for actor in cfg.get("actors") or []:
            values = {str(actor.get("name") or "").strip().lower()}
            login_form = (actor.get("login") or {}).get("form")
            if isinstance(login_form, dict):
                for key, value in login_form.items():
                    if any(tok in str(key).lower() for tok in ("pass", "pwd")):
                        continue
                    if isinstance(value, str):
                        text = value.strip().lower()
                        if text and not text.startswith(("http://", "https://", "/")):
                            values.add(text)
            actor_identity[str(actor.get("name") or "")] = values
        detection_attacker = {d["scenario"]: d.get("attacker") for d in detections}
        config_public = {
            str(v).strip() for v in (cfg.get("public_values") or []) if str(v).strip()
        }

        items = []
        case_by_scenario = {}
        for row in frozen["cases"]:
            scenario = row["scenario"]
            case_dict = dict(row["case"])
            captured_identity = set(case_dict.get("attacker_identity_values") or ())
            identity = captured_identity | actor_identity.get(
                detection_attacker.get(scenario) or "", set()
            )
            case_dict["attacker_identity_values"] = sorted(
                _identity_values_from_sql(case_dict.get("attack_sql_events") or (), identity)
            )
            captured_public = set(case_dict.get("public_values") or ())
            case_dict["public_values"] = sorted(captured_public | config_public)
            row["case"] = case_dict
            case = FrozenEvaluationCase(**case_dict)
            if definition_gt:
                label = labels.get(scenario)
                gid = ground_truth_ids.get(scenario) or scenario
                row["ground_truth"] = label
            else:
                label = labels.get(scenario, row.get("ground_truth", row.get("label")))
                gid = ground_truth_ids.get(scenario) or row.get("ground_truth_id") or scenario
            row["ground_truth_id"] = gid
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
            items, PARADIGM_ORACLES, boilerplate, uncovered_ground_truth
        )
        report["stages"]["internal_ablation"] = _evaluate_suite(
            items, INTERNAL_ABLATION_ORACLES, boilerplate, uncovered_ground_truth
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
                    t: sum(d["attack_type"] == t for d in detections)
                    for t in ("VPEV", "HPEV")
                },
            }

        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        (out_dir / "dhsa_report.md").write_text(render_markdown(report))
        frozen_path.write_text(json.dumps(frozen, ensure_ascii=False, indent=2) + "\n")
        pc = report["stages"]["paradigm_comparison"]
        u = (pc.get("unit_metrics") or {}).get("DHSA") or {}
        print(
            cfg_path.name,
            "scenarios", pc["total"],
            "labeled", pc.get("labeled_total"),
            "units", pc["unit_total"],
            "uncovered", len(pc.get("uncovered_units", [])),
            "DHSA", u.get("TP"), u.get("FP"), u.get("TN"), u.get("FN"),
        )


if __name__ == "__main__":
    main()
