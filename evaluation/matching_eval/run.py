"""Evaluate the HTTP request <-> SQL execution matching step (``dhsa.matcher``).

Ground truth used here is independent of the matcher's padded windows and
affinity scoring:

* Live traces (Dataset A / B / C): the crawler sends requests sequentially.
  A SQL execution is labelled with the single request whose
  ``[request_start, request_end]`` window contains its timestamp.  No padding
  is applied.  Executions that fall in zero or several windows stay unlabelled
  and are excluded from the ground-truth pairs.
* Archived Dataset B serial traces (FreeScout, Kanboard, RuoYi): the collector
  recorded the proxy log offsets before and after each sequential request;
  every SQL execution in the slice is paired with the single request of that
  slice (``*_truth.json``).
* Concurrency benchmark (``evaluation/dataset_b/results/concurrency_attribution.json``):
  the same matcher under 1/2/4/8 concurrent threads, with SQL labels bound to
  the request ID literal.

For every trace ``match_events`` is run over the full (HTTP, SQL) slice and its
(request, SQL) pairs are compared with the ground-truth pairs through
``evaluate_matching`` (Precision_match / Recall_match / F1_match).

Usage::

    python -m evaluation.matching_eval.run
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.matcher import evaluate_matching, match_events  # noqa: E402
from dhsa.sql_utils import normalize_sql_template  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
CONFIGS = ROOT / "configs"
LIVE_DIRS = {
    "A": ROOT / "evaluation/dataset_a/live_results",
    "B": ROOT / "evaluation/dataset_b/live_results",
    "C": ROOT / "evaluation/dataset_c/live_results",
}
ARCHIVED_DIR = ROOT / "evaluation/dataset_b/traces"
CONCURRENCY = ROOT / "evaluation/dataset_b/results/concurrency_attribution.json"
DEFAULT_MATCHER = {"pre_ms": 50, "post_ms": 200, "burst_ms": 80}

# Dataset C fixtures whose SQL is fixed by the application source
# (evaluation/dataset_c/app/index.php).  Each entry maps a fixture to the
# principals whose request executes exactly the listed normalized statement
# templates.  The samples are verified one by one against the strict-window
# ground truth.
VERIFIED_SAMPLES = {
    "r01": {
        "alice": ["SELECT id, owner_id, title, secret_note FROM records WHERE id = ?"],
        "bob": ["SELECT id, owner_id, title, secret_note FROM records WHERE id = ?"],
    },
    "r06": {
        "alice": ["SELECT id, owner_id, title, secret_note FROM records WHERE id = ?"],
        "bob": ["SELECT id, owner_id, title, secret_note FROM records WHERE id = ?"],
    },
    "r11": {
        "admin": ["SELECT id, owner_id, title, secret_note, status FROM records WHERE id = ?"],
        "bob": ["SELECT id, owner_id, title, secret_note, status FROM records WHERE id = ?"],
    },
    "r23": {
        "alice": ["SELECT id, owner_id, title, status, secret_note FROM records WHERE id = ?"],
        "bob": ["SELECT id, owner_id, title, status, secret_note FROM records WHERE id = ?"],
    },
    "r24": {
        "admin": ["SELECT id, title, content FROM admin_reports"],
        "bob": ["SELECT id, title, content FROM admin_reports"],
    },
    "w03": {
        "admin": [
            "BEGIN",
            "UPDATE legacy_settings SET setting_val = ? WHERE setting_key = ?",
            "COMMIT",
        ],
        "bob": [
            "BEGIN",
            "UPDATE legacy_settings SET setting_val = ? WHERE setting_key = ?",
            "ROLLBACK",
        ],
    },
    "w05": {
        "alice": ["UPDATE records SET status = IF(owner_id = ?, ?, status) WHERE id = ?"],
        "bob": ["UPDATE records SET status = IF(owner_id = ?, ?, status) WHERE id = ?"],
    },
    "w06": {
        "alice": [
            "BEGIN",
            "UPDATE records SET title = ? WHERE id = ?",
            "SELECT owner_id FROM records WHERE id = ?",
            "COMMIT",
        ],
        "bob": [
            "BEGIN",
            "UPDATE records SET title = ? WHERE id = ?",
            "SELECT owner_id FROM records WHERE id = ?",
            "ROLLBACK",
        ],
    },
    "w17": {
        "admin": [
            "BEGIN",
            "UPDATE quota_items SET item_val = ? WHERE item_key = ?",
            "COMMIT",
        ],
        "bob": [
            "BEGIN",
            "UPDATE quota_items SET item_val = ? WHERE item_key = ?",
            "ROLLBACK",
        ],
    },
}


def _ms(value):
    if isinstance(value, (int, float)):
        return float(value)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp() * 1000


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _matcher_cfg(dataset: str, app: str) -> dict:
    name = "dataset_c" if dataset == "C" else app.replace("-", "")
    path = CONFIGS / f"dataset_{dataset.lower()}" / "targets" / f"{name}.json"
    if not path.exists():
        return dict(DEFAULT_MATCHER)
    config = json.loads(path.read_text(encoding="utf-8"))
    return dict(config.get("matcher") or DEFAULT_MATCHER)


def strict_window_truth(http: list[dict], sql: list[dict]) -> tuple[list[tuple], list[int]]:
    """Pair each SQL execution with the single request window that contains it."""
    windows = [(_ms(h["request_start"]), _ms(h["request_end"]), h["req_id"]) for h in http]
    pairs, unlabeled = [], []
    for event in sql:
        t = _ms(event["timestamp"])
        hits = [rid for start, end, rid in windows if start <= t <= end]
        if len(hits) == 1:
            pairs.append((hits[0], event["sql_id"]))
        else:
            unlabeled.append(event["sql_id"])
    return pairs, unlabeled


def evaluate_trace(http, sql, truth, cfg):
    """Compare the matcher's pairs with the serial-window ground truth.

    Pairs are scored on the labelled SQL executions (those that fall inside a
    request window).  ``matched_pairs`` also counts assignments of SQL that
    falls outside every window (post-response statements or background SQL
    from another application on the shared MySQL proxy); those are reported
    separately and never enter the precision.
    """
    result = match_events(http, sql, **cfg)
    truth_set = set(map(tuple, truth))
    labelled_ids = {sid for _, sid in truth}
    predicted = set(map(tuple, result.pairs))
    on_label = {pair for pair in predicted if pair[1] in labelled_ids}
    hits = len(predicted & truth_set)
    precision = hits / len(on_label) if on_label else None
    recall = hits / len(truth_set) if truth_set else None
    return {
        "http": len(http),
        "sql": len(sql),
        "labeled_sql": len(truth),
        "matched_pairs": len(predicted),
        "matched_on_labeled": len(on_label),
        "correct_pairs": hits,
        "outside_window_pairs": len(predicted) - len(on_label),
        "ambiguous_sql": len(result.ambiguous),
        "unattributed_sql": len(result.unattributed),
        "Precision_match": precision,
        "Recall_match": recall,
        "F1_match": (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else None
        ),
        "request_exact_match_accuracy": (
            sum(
                1
                for rid in {r for r, _ in truth_set} | {r for r, _ in on_label}
                if {s for r, s in on_label if r == rid} == {s for r, s in truth_set if r == rid}
            )
            / max(1, len({r for r, _ in truth_set} | {r for r, _ in on_label}))
        ),
    }


def live_rows():
    rows = []
    for dataset, base in LIVE_DIRS.items():
        if dataset == "C":
            traces = [(base, "dataset_c", base / "traces")]
        else:
            traces = [
                (app_dir, app_dir.name, app_dir / "traces")
                for app_dir in sorted(base.iterdir())
                if app_dir.is_dir() and (app_dir / "traces").is_dir()
            ]
        for app_dir, app, trace_dir in traces:
            cfg = _matcher_cfg(dataset, app)
            for http_path in sorted(trace_dir.glob("*_http.jsonl")):
                actor = http_path.name[: -len("_http.jsonl")]
                sql_path = trace_dir / f"{actor}_mysql.jsonl"
                if not sql_path.exists():
                    continue
                http = _jsonl(http_path)
                sql = _jsonl(sql_path)
                truth, unlabeled = strict_window_truth(http, sql)
                stats = evaluate_trace(http, sql, truth, cfg)
                stats.update(
                    dataset=dataset,
                    app=app,
                    actor=actor,
                    source="live_serial_window",
                    unlabeled_sql=len(unlabeled),
                    matcher=cfg,
                )
                rows.append(stats)
    return rows


def archived_rows():
    rows = []
    for app_dir in sorted(ARCHIVED_DIR.iterdir()):
        if not app_dir.is_dir():
            continue
        cfg = _matcher_cfg("B", app_dir.name)
        for http_path in sorted(app_dir.glob("*_http.jsonl")):
            actor = http_path.name[: -len("_http.jsonl")]
            sql_path = app_dir / f"{actor}_mysql.jsonl"
            truth_path = app_dir / f"{actor}_truth.json"
            if not (sql_path.exists() and truth_path.exists()):
                continue
            http = _jsonl(http_path)
            sql = _jsonl(sql_path)
            truth = [tuple(pair) for pair in json.loads(truth_path.read_text(encoding="utf-8"))]
            stats = evaluate_trace(http, sql, truth, cfg)
            stats.update(
                dataset="B-archive",
                app=app_dir.name,
                actor=actor,
                source="serial_log_slice",
                unlabeled_sql=len(sql) - len(truth),
                matcher=cfg,
            )
            rows.append(stats)
    return rows


def concurrency_rows():
    if not CONCURRENCY.exists():
        return []
    data = json.loads(CONCURRENCY.read_text(encoding="utf-8"))
    rows = []
    for app in sorted(data):
        for threads in sorted(data[app], key=int):
            item = data[app][threads]
            rows.append(
                dict(
                    app=app,
                    threads=int(threads),
                    requests=item["requests"],
                    total_sql=item["total_sql"],
                    labeled_sql=item["labeled_sql"],
                    dhsa_precision=item["dhsa_v2"]["precision"],
                    dhsa_recall=item["dhsa_v2"]["recall"],
                    dhsa_f1=item["dhsa_v2"]["f1"],
                    naive0_precision=item["orig_naive_0ms"]["precision"],
                    naive0_recall=item["orig_naive_0ms"]["recall"],
                    naive300_precision=item["orig_naive_300ms"]["precision"],
                    naive300_recall=item["orig_naive_300ms"]["recall"],
                )
            )
    return rows


def verified_samples():
    """Check Dataset C fixture requests against the SQL fixed by the app source."""
    trace_dir = LIVE_DIRS["C"] / "traces"
    results = []
    for ep, actors in VERIFIED_SAMPLES.items():
        for actor, expected in actors.items():
            http_path = trace_dir / f"{actor}_http.jsonl"
            sql_path = trace_dir / f"{actor}_mysql.jsonl"
            if not (http_path.exists() and sql_path.exists()):
                continue
            http = _jsonl(http_path)
            sql = _jsonl(sql_path)
            matches = [h for h in http if f"ep={ep}&" in h["url"] or h["url"].endswith(f"ep={ep}")]
            if not matches:
                continue
            record = matches[0]
            truth, _ = strict_window_truth(http, sql)
            owned = [sid for rid, sid in truth if rid == record["req_id"]]
            by_id = {event["sql_id"]: event for event in sql}
            observed = [normalize_sql_template(by_id[sid].get("sql") or "") for sid in owned]
            expected_norm = [normalize_sql_template(item) for item in expected]
            results.append(
                dict(
                    ep=ep,
                    actor=actor,
                    url=record["url"],
                    status_code=record["status_code"],
                    sql_count=len(observed),
                    verified=observed == expected_norm,
                    expected=expected,
                    observed=[by_id[sid].get("sql") for sid in owned],
                )
            )
    return results


def _totals(rows):
    if not rows:
        return None
    sql = sum(r["sql"] for r in rows)
    labeled = sum(r["labeled_sql"] for r in rows)
    matched = sum(r["matched_pairs"] for r in rows)
    on_label = sum(r["matched_on_labeled"] for r in rows)
    correct = sum(r["correct_pairs"] for r in rows)
    precision = correct / on_label if on_label else None
    recall = correct / labeled if labeled else None
    return dict(
        traces=len(rows),
        http=sum(r["http"] for r in rows),
        sql=sql,
        labeled_sql=labeled,
        matched_pairs=matched,
        matched_on_labeled=on_label,
        outside_window_pairs=matched - on_label,
        correct_pairs=correct,
        Precision_match=precision,
        Recall_match=recall,
        F1_match=(
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else None
        ),
    )


def run():
    live = live_rows()
    archived = archived_rows()
    concurrency = concurrency_rows()
    samples = verified_samples()
    by_dataset = {}
    for row in live + archived:
        by_dataset.setdefault(row["dataset"], []).append(row)
    return dict(
        live=live,
        archived=archived,
        concurrency=concurrency,
        verified_samples=samples,
        totals={name: _totals(rows) for name, rows in by_dataset.items()},
        overall=_totals(live + archived),
    )


if __name__ == "__main__":
    from .report import render

    results = run()
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "matching.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    report = render(results)
    (RESULTS / "report.md").write_text(report, encoding="utf-8")
    print(report)
