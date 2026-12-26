"""Competitive offline attribution of captured SQL executions to HTTP requests."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from .channels import parameters
from .sql_utils import classify_operation, event_sql, extract_sql_literals


def _ms(t):
    """ISO timestamps or numeric milliseconds. Also accept Unix epoch seconds."""
    if isinstance(t, datetime):
        return round(t.timestamp() * 1000, 3)
    try:
        numeric = float(t)
    except (ValueError, TypeError):
        return _ms(datetime.fromisoformat(t.replace("Z", "+00:00")))
    return numeric * 1000 if 1e9 <= numeric < 1e11 else numeric


@dataclass
class MatchResult:
    pairs: list
    traces: list
    unattributed: list
    ambiguous: list
    assignments: list


def _values(values):
    exact, tokens = set(), set()
    for value in values:
        if value is None:
            continue
        text = str(value).strip().casefold()
        if text:
            exact.add(text)
            tokens.update(re.findall(r"\w{3,}", text))
    return exact, tokens


@dataclass
class _Request:
    http: dict
    start: float
    end: float
    values: tuple

    @property
    def midpoint(self):
        return (self.start + self.end) / 2

    def affinity(self, t, values, operation):
        exact = len(self.values[0] & values[0])
        partial = bool(self.values[1] & values[1])
        alignment = min(2, exact) * 6 if exact else int(partial)
        method = self.http.get("method", "GET").upper()
        preferred = "WRITE" if method in {"POST", "PUT", "PATCH", "DELETE"} else "READ"
        gap = max(0, self.start - t, t - self.end)
        timing = 2 if not gap else 1 / (1 + gap / 50)
        return timing + alignment + int(operation == preferred), alignment


def match_events(http_events, sql_events, pre_ms=50, post_ms=200, burst_ms=80):
    """Assign each execution once. A single connection can serve many requests.

    Score request windows independently, then share support inside short bursts
    of overlapping windows. Conflicting direct value matches split a burst.
    A tie before midpoint resolution is retained as ambiguous for evaluation.
    """
    if min(pre_ms, post_ms, burst_ms) < 0:
        raise ValueError("window sizes must be nonnegative")
    requests = []
    for h in http_events:
        start = _ms(h.get("request_start", h.get("t_start")))
        end = _ms(h.get("request_end", h.get("t_end")))
        if end < start:
            raise ValueError("request ends before it starts")
        requests.append(_Request(h, start, end, _values(v for _, _, v in parameters(h))))
    traces = [
        dict(r.http, req_id=r.http.get("req_id", i), sql_events=[]) for i, r in enumerate(requests)
    ]
    if len({h["req_id"] for h in traces}) != len(traces):
        raise ValueError("duplicate request IDs, slice captures by run")
    # JSONL may be in commit order. sql_id is allocated at execution start.
    events = [(_ms(e["timestamp"]), i, e.get("sql_id", i), e) for i, e in enumerate(sql_events)]
    events.sort(key=lambda x: (x[0], x[2] if isinstance(x[2], int) else x[1]))
    if len({e[2] for e in events}) != len(events):
        raise ValueError("duplicate SQL IDs, slice captures by run")
    times = [e[0] for e in events]
    scores = [{} for _ in events]
    anchors = [set() for _ in events]
    candidates = [[] for _ in events]
    for j, req in enumerate(requests):
        for idx in range(
            bisect_left(times, req.start - pre_ms), bisect_right(times, req.end + post_ms)
        ):
            candidates[idx].append(j)
    connections = defaultdict(list)
    for i, (t, _, sid, event) in enumerate(events):
        sql = event_sql(event)
        values = _values(extract_sql_literals(event.get("sql") or sql, event.get("bound_params")))
        op = classify_operation(sql)
        for j in candidates[i]:
            score, alignment = requests[j].affinity(t, values, op)
            scores[i][j] = score
            if alignment >= 6:
                anchors[i].add(j)
        conn = event.get("conn_id")
        connections[("sql", sid) if conn is None else ("conn", conn)].append(i)

    def cohere(group, common):
        if len(group) < 2 or not common:
            return
        totals = {j: sum(scores[i][j] for i in group) for j in common}
        best = max(totals.values())
        # A coherent burst's joint score dominates uninformative statements.
        for i in group:
            for j in common:
                scores[i][j] += totals[j] - best + 3

    for indices in connections.values():
        group, common, anchored, active = [], set(), set(), set()
        for i in indices:
            shared = common.intersection(candidates[i])
            current = {j for j in candidates[i] if requests[j].start <= times[i] <= requests[j].end}
            # The active (unpadded) windows must overlap when switching between
            # different requests on a pooled connection.
            if group and (
                times[i] - times[group[-1]] > burst_ms
                or not shared
                or (active and current and active.isdisjoint(current))
                or (anchors[i] and anchors[i].isdisjoint(shared))
                or (anchored and anchors[i] and not anchored.intersection(anchors[i]))
                or (anchored and not shared.intersection(anchored))
            ):
                cohere(group, common)
                group, anchored, active = [], set(), set()
            common = shared if group else set(candidates[i])
            group.append(i)
            if current:
                active = active.intersection(current) if active else current
            if anchors[i]:
                anchored = anchored.intersection(anchors[i]) if anchored else anchors[i]
        cohere(group, common)

    pairs, ambiguous, unmatched, details = [], [], [], []
    for i, (time, _, sid, event) in enumerate(events):
        if not scores[i]:
            unmatched.append(sid)
            continue
        best = max(scores[i].values())
        tied = [j for j, score in scores[i].items() if abs(score - best) < 1e-9]
        selected = min(tied, key=lambda j: (abs(time - requests[j].midpoint), j))
        req_id = traces[selected]["req_id"]
        if len(tied) > 1:
            ambiguous.append(sid)
        traces[selected]["sql_events"].append(event)
        pairs.append((req_id, sid))
        details.append(
            dict(
                sql_id=sid,
                req_id=req_id,
                score=best,
                tied_requests=[traces[j]["req_id"] for j in tied] if len(tied) > 1 else [],
            )
        )
    return MatchResult(pairs, traces, unmatched, ambiguous, details)


def evaluate_matching(predicted_pairs, ground_truth_pairs, *, ambiguous=(), unattributed=()):
    """Use a MatchResult to include unassigned and ambiguous events in the rate.

    Plain pair iterables cannot encode resolved ties. Duplicate SQL owners are
    counted as ambiguous in that representation. Exact accuracy uses the union
    of request IDs represented in predictions and truth.
    """
    if isinstance(predicted_pairs, MatchResult):
        ambiguous, unattributed = predicted_pairs.ambiguous, predicted_pairs.unattributed
        predicted_pairs = predicted_pairs.pairs
    pred = set(map(tuple, predicted_pairs))
    truth = set(map(tuple, ground_truth_pairs))
    hits = len(pred & truth)
    precision, recall = hits / max(1, len(pred)), hits / max(1, len(truth))
    actual, expected, owners = defaultdict(set), defaultdict(set), defaultdict(set)
    for rid, sid in pred:
        actual[rid].add(sid)
        owners[sid].add(rid)
    for rid, sid in truth:
        expected[rid].add(sid)
    ids = actual.keys() | expected.keys()
    uncertain = set(ambiguous) | {sid for sid, rids in owners.items() if len(rids) > 1}
    all_sql = {sid for _, sid in pred | truth} | set(unattributed) | uncertain
    return dict(
        Precision_match=precision,
        Recall_match=recall,
        F1_match=2 * hits / max(1, len(pred) + len(truth)),
        request_exact_match_accuracy=sum(actual[r] == expected[r] for r in ids) / max(1, len(ids)),
        ambiguous_rate=len(uncertain) / max(1, len(all_sql)),
    )
