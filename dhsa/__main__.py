"""Command-line entry points for reproducible offline analysis."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .matcher import evaluate_matching, match_events
from .oracle import FrozenEvaluationCase, compute_metrics
from .oracles import ORACLES
from .pipeline import render_markdown, run_pipeline
from .resource_inference import infer_rbp, infer_ubp
from .url_dedup import benchmark_dedup


def records(path):
    with path.open(encoding="utf-8") as source:
        for line in source:
            if line.strip():
                yield json.loads(line)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m dhsa")
    commands = parser.add_subparsers(dest="command", required=True)
    match = commands.add_parser("match", help="attribute HTTP and MySQL JSONL captures")
    match.add_argument("http", type=Path)
    match.add_argument("sql", type=Path)
    match.add_argument("--pre-ms", type=float, default=50)
    match.add_argument("--post-ms", type=float, default=200)
    match.add_argument("--burst-ms", type=float, default=80)
    match.add_argument("--truth", type=Path, help="JSON array of [req_id, sql_id] pairs")
    bench = commands.add_parser("dedup", help="benchmark structural keys on a URL per line")
    bench.add_argument("urls", type=Path)
    oracle = commands.add_parser("evaluate", help="evaluate frozen cases in JSONL")
    oracle.add_argument("cases", type=Path)
    oracle.add_argument("--oracle", choices=list(ORACLES))
    rbp = commands.add_parser("rbp", help="role -> matched trace JSON object")
    rbp.add_argument("roles", type=Path)
    rbp.add_argument("--filter-zero-sql", action="store_true")
    ubp = commands.add_parser("ubp", help="compare two matched trace files")
    ubp.add_argument("traces", type=Path, nargs=2)
    run = commands.add_parser("run", help="run the unified dataset-agnostic DHSA pipeline from a JSON config")
    run.add_argument("config", type=Path, help="Path to unified JSON pipeline config")
    run.add_argument("--json", dest="as_json", action="store_true", help="Print full JSON report instead of Markdown")
    args = parser.parse_args(argv)
    if args.command == "match":
        result = match_events(
            records(args.http), records(args.sql), args.pre_ms, args.post_ms, args.burst_ms
        )
        output = asdict(result)
        if args.truth:
            output["metrics"] = evaluate_matching(result, json.loads(args.truth.read_text()))
    elif args.command == "dedup":
        with args.urls.open(encoding="utf-8") as f:
            output = benchmark_dedup(s.strip() for s in f if s.strip())
    elif args.command == "rbp":
        output = infer_rbp(json.loads(args.roles.read_text()), args.filter_zero_sql)
    elif args.command == "ubp":
        data = [json.loads(p.read_text()) for p in args.traces]
        output = infer_ubp(*(d["traces"] if isinstance(d, dict) else d for d in data))
    elif args.command == "run":
        cfg_path = args.config.resolve()
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        report = run_pipeline(cfg, base_dir=cfg_path.parent, config_path=cfg_path)
        print(json.dumps(report, ensure_ascii=False, indent=2) if args.as_json else render_markdown(report))
        return
    else:
        rows = list(records(args.cases))
        labels = [row.pop("label", None) for row in rows]
        cases = [FrozenEvaluationCase(**row) for row in rows]
        output = {}
        for key, fn in ORACLES.items():
            if args.oracle and args.oracle != key:
                continue
            decisions = [fn(c) for c in cases]
            output[key] = dict(decisions=list(map(asdict, decisions)))
            if all(label is not None for label in labels):
                output[key]["metrics"] = compute_metrics(decisions, labels)
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
