"""Refresh Dataset A/B live reports in the local workspace copy.

Same re-evaluation logic as evaluation/dataset_a/refresh_reports.py and
evaluation/dataset_b/refresh_reports.py, except that each config's
``output_dir`` is resolved to the workspace copy under
``evaluation/<dataset>/live_results/<name>`` instead of the absolute path
stored in the config JSON.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.ground_truth import resolve_live_ground_truth
from dhsa.live import _identity_values_from_sql, discover_public_surface, load_live_labels
from dhsa.oracle import FrozenEvaluationCase, O5, _public_surface_key, canonical_url
from dhsa.oracles import INTERNAL_ABLATION_ORACLES, PARADIGM_ORACLES
from dhsa.pipeline import _evaluate_suite, oracle_sha256, render_markdown
from dhsa.sql_utils import BOILERPLATE_TABLES

BASE_DIRS = {
    "a": (ROOT / "configs", "dataset_a/targets/*.json", ROOT / "evaluation" / "dataset_a" / "live_results"),
    "b": (ROOT / "configs", "dataset_b/targets/*.json", ROOT / "evaluation" / "dataset_b" / "live_results"),
}


def refresh(kind: str) -> None:
    config_dir, pattern, live_root = BASE_DIRS[kind]
    for cfg_path in sorted(config_dir.glob(pattern)):
        cfg = json.loads(cfg_path.read_text())
        name = Path(cfg["output_dir"]).name
        out_dir = live_root / name
        report_path = out_dir / "dhsa_report.json"
        frozen_path = out_dir / "frozen_cases.json"
        if not report_path.exists() or not frozen_path.exists():
            continue
        report = json.loads(report_path.read_text())
        frozen = json.loads(frozen_path.read_text())
        external = load_live_labels(cfg_path)
        detections = report["stages"].get("live_detections", {}).get("detections", [])
        labels, ground_truth_ids, uncovered_ground_truth = resolve_live_ground_truth(
            external, cfg, detections, frozen
        )
        if kind == "a":
            discovered_surface = discover_public_surface(cfg)
            public_surface = discovered_surface
            if not public_surface:
                # Offline refresh: keep the public surface recorded at capture time.
                public_surface = {
                    canonical_url(url)
                    for row in frozen["cases"]
                    for url in ((row.get("case") or {}).get("public_resources") or [])
                }
        else:
            discovered_surface = set()
            public_surface = set()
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
        detections = report["stages"].get("live_detections", {}).get("detections", [])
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
            if kind == "a":
                url = case_dict["attack_http"].get("url") or ""
                method = str(case_dict["attack_http"].get("method") or "GET").upper()
                case_dict["public_resources"] = (
                    [canonical_url(url)]
                    if method in {"GET", "HEAD"}
                    and _public_surface_key(url)
                    in {_public_surface_key(u) for u in public_surface}
                    else []
                )
            case = FrozenEvaluationCase(**case_dict)
            label = labels.get(scenario)
            gid = ground_truth_ids.get(scenario) or scenario
            row["ground_truth"] = label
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
        if kind == "a" and discovered_surface:
            report.setdefault("stages", {})["public_surface"] = {
                "discovered_urls": len(discovered_surface)
            }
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
                    t: sum(d["attack_type"] == t for d in detections) for t in ("VPEV", "HPEV")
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
            ("public_urls %d" % len(public_surface)) if kind == "a" else "",
        )


if __name__ == "__main__":
    for arg in sys.argv[1:] or ["a", "b"]:
        refresh(arg)
