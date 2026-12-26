"""Populate black-box feedback page snapshots in existing live frozen cases.

For each configured target with existing ``frozen_cases.json`` and crawl traces,
this script resolves a feedback page from the legitimate actor's crawl trace
(redirect ``Location`` -> form-host page -> nearest same-module GET page),
fetches ``feedback_before`` with the legitimate actor's authenticated session,
replays the captured write attack with the attacker session, and fetches
``feedback_after`` with the legitimate session.

The target application stack must already be running; this script never starts
services.  Usage::

    python evaluation/capture_live_feedback.py configs/dataset_a/targets/jsforum.json
    python evaluation/capture_live_feedback.py --dataset dataset_a --only events_lister
"""
from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.live import (  # noqa: E402
    LiveTarget,
    _database_spec,
    _fetch_feedback_snapshot,
    _is_feedback_write_plan,
    _restore_crawl_created_state,
    resolve_feedback_page,
    restore_database,
)
from dhsa.oracle import _status  # noqa: E402
from dhsa.sql_utils import BOILERPLATE_TABLES  # noqa: E402
from dhsa.url_dedup import SPECIAL_PARA  # noqa: E402


def _load_rows(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("cases"), list):
        return data, data["cases"]
    return data, data


def _detections(report_path: Path) -> dict[str, dict]:
    if not report_path.exists():
        return {}
    report = json.loads(report_path.read_text(encoding="utf-8"))
    dets = report.get("stages", {}).get("live_detections", {}).get("detections", [])
    return {det.get("scenario"): det for det in dets if det.get("scenario")}


def _infer_actor(rows, scenario: str, case: dict, actors: list[dict], det: dict) -> tuple[str | None, str | None]:
    attacker = det.get("attacker")
    legit_actor = det.get("legit_actor")
    if attacker and legit_actor:
        return attacker, legit_actor
    return attacker, legit_actor


def capture_config(
    cfg_path: Path,
    *,
    force: bool = False,
    max_cases: int | None = None,
    dry_run: bool = False,
) -> int:
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    out_dir = Path(cfg["output_dir"])
    frozen_path = out_dir / "frozen_cases.json"
    report_path = out_dir / "dhsa_report.json"
    traces_path = out_dir / "traces" / "actor_records.json"
    if not frozen_path.exists():
        print(f"[capture] skip {cfg_path.name}: no frozen_cases.json", flush=True)
        return 0
    if not traces_path.exists():
        print(f"[capture] skip {cfg_path.name}: no traces/actor_records.json", flush=True)
        return 0

    frozen, rows = _load_rows(frozen_path)
    actor_records = json.loads(traces_path.read_text(encoding="utf-8"))
    detections = _detections(report_path)
    actors = cfg.get("actors") or []
    actor_by_name = {actor["name"]: actor for actor in actors}
    special_para = frozenset(cfg.get("special_para") or SPECIAL_PARA)
    boilerplate = BOILERPLATE_TABLES | frozenset(
        t.lower() for t in (cfg.get("extra_boilerplate_tables") or [])
    )
    attack_csrf = (cfg.get("attack") or {}).get("csrf") or []
    db_spec = _database_spec(cfg)
    backup_path = out_dir / "db_backup.sql"

    selected = []
    for row in rows:
        case = row.get("case") or {}
        attack_http = case.get("attack_http") or {}
        legit_http = case.get("legit_http") or {}
        plan = {
            "legit_record": legit_http,
            "attack_http": attack_http,
            "method": attack_http.get("method"),
        }
        if not _is_feedback_write_plan(plan):
            continue
        legit_status = _status(legit_http)
        attack_status = _status(attack_http)
        if not (0 < legit_status < 400 and 0 < attack_status < 400):
            continue
        if not force and case.get("feedback_before") is not None and case.get("feedback_after") is not None:
            continue
        selected.append(row)
    if max_cases is not None:
        selected = selected[:max_cases]

    print(
        f"[capture] {cfg_path.name}: {len(selected)} write case(s) selected "
        f"(total frozen={len(rows)})",
        flush=True,
    )
    if dry_run:
        for row in selected[:10]:
            print("  ", row.get("scenario"), (row.get("case") or {}).get("attack_http", {}).get("method"))
        return len(selected)

    target = LiveTarget(cfg, ROOT)
    changed = 0
    try:
        for row in selected:
            scenario = row.get("scenario")
            case = row.get("case") or {}
            attack_http = case.get("attack_http") or {}
            legit_http = case.get("legit_http") or {}
            det = detections.get(scenario) or {}
            attacker, legit_actor = _infer_actor(rows, scenario, case, actors, det)
            if attacker not in actor_by_name or legit_actor not in actor_by_name:
                print(
                    f"[capture] {scenario}: missing actor metadata "
                    f"(attacker={attacker}, legit_actor={legit_actor})",
                    flush=True,
                )
                continue

            if db_spec and backup_path.exists():
                restore_database(db_spec, backup_path)
                state_plan = {
                    "scenario": scenario,
                    "attacker": attacker,
                    "attacker_record": attack_http,
                    "legit_record": legit_http,
                    "mutation": None,
                }
                _restore_crawl_created_state(
                    db_spec,
                    backup_path,
                    out_dir / f"db_after_{attacker}.sql",
                    state_plan,
                    boilerplate,
                )
            target.sessions.clear()
            try:
                legit_session = target.login(actor_by_name[legit_actor])
                attacker_session = target.login(actor_by_name[attacker])
            except Exception as exc:
                print(f"[capture] {scenario}: login failed: {exc}", flush=True)
                continue

            plan = {
                "legit_record": legit_http,
                "attack_http": attack_http,
                "legit_actor": legit_actor,
                "method": attack_http.get("method"),
                "mutated_url": attack_http.get("url"),
            }
            feedback_url, source = resolve_feedback_page(
                plan, actor_records, target.base_url, special_para
            )
            if not feedback_url:
                print(f"[capture] {scenario}: no feedback page resolved", flush=True)
                continue

            feedback_before = _fetch_feedback_snapshot(target, legit_session, feedback_url)
            if feedback_before is None:
                print(f"[capture] {scenario}: feedback_before fetch failed", flush=True)
                continue

            attack_event = deepcopy(attack_http)
            method = str(attack_http.get("method") or "GET").upper()
            if attack_csrf and method not in {"GET", "HEAD", "OPTIONS"}:
                try:
                    attack_event = target._apply_event_csrf(
                        attacker_session, attack_event, attack_csrf
                    )
                except Exception as exc:
                    print(f"[capture] {scenario}: CSRF refresh failed: {exc}", flush=True)
                    continue
            try:
                attack_record, _raw_sql, _response = target.send_captured(
                    attacker_session,
                    lambda attack_event=attack_event: target._send_event(
                        attacker_session, attack_event, None
                    ),
                )
            except Exception as exc:
                print(f"[capture] {scenario}: attack replay failed: {exc}", flush=True)
                continue

            feedback_after = _fetch_feedback_snapshot(target, legit_session, feedback_url)
            if feedback_after is None:
                print(f"[capture] {scenario}: feedback_after fetch failed", flush=True)
                continue

            case["feedback_before"] = feedback_before
            case["feedback_after"] = feedback_after
            changed += 1
            print(
                f"[capture] {scenario}: {method} {attack_http.get('url')} -> "
                f"{feedback_url} ({source}) status="
                f"{attack_record.get('status_code')}",
                flush=True,
            )
    finally:
        if db_spec and backup_path.exists():
            try:
                restore_database(db_spec, backup_path)
            except Exception as exc:
                print(f"[capture] final database restore failed: {exc}", flush=True)
        target.sessions.clear()

    if changed:
        frozen_path.write_text(
            json.dumps(frozen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(f"[capture] {cfg_path.name}: updated {changed} case(s)", flush=True)
    return changed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="*", help="target config JSON paths")
    parser.add_argument("--dataset", choices=("dataset_a", "dataset_b", "dataset_c"))
    parser.add_argument("--only", action="append", default=[], help="target config stem(s)")
    parser.add_argument("--force", action="store_true", help="recapture existing snapshots")
    parser.add_argument("--max-cases", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if args.targets:
        paths = [Path(p).resolve() for p in args.targets]
    else:
        paths = []
        datasets = [args.dataset] if args.dataset else ["dataset_a", "dataset_b"]
        for dataset in datasets:
            paths.extend(sorted((ROOT / "configs" / dataset / "targets").glob("*.json")))
    if args.only:
        wanted = set(args.only)
        paths = [p for p in paths if p.stem in wanted or p.parent.parent.name in wanted]

    total = 0
    for path in paths:
        if not path.exists():
            print(f"[capture] missing config: {path}", flush=True)
            continue
        total += capture_config(
            path,
            force=args.force,
            max_cases=args.max_cases,
            dry_run=args.dry_run,
        )
    print(f"[capture] done: {total} case(s) selected/updated", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
