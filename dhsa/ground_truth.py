"""Definition-based live ground truth (v2) and signature matching.

A v2 ground-truth file captures *what the vulnerability/control is* rather than
which run-time scenario id happened to trigger it::

    {
      "schema": "dhsa-gt-v2",
      "units": [
        {
          "id": "B-FS-2",
          "label": "VULN",
          "attack_type": "HPEV",
          "description": "...",
          "source": "...",
          "match": [
            {"attacker": ["bob", "alice"], "attack_type": "HPEV",
             "method": "GET", "path": "^/customers/\\\\d+$"}
          ]
        }
      ],
      "own_values": {"alice": ["..."]}
    }

A live scenario covers a unit when one of the unit's ``match`` clauses matches
the scenario profile (attack metadata from the live detection plus the attack
HTTP record for query/form/json parameters).  All keys in a clause are
AND-combined; every key is optional:

  attack_type, category, attacker, legit_actor, method : str or list of str
  path        : regex; fullmatch against the URL path
  query       : {name: regex}; every name must be present and a value must fullmatch
  form        : {name: regex}
  json        : {name: regex}
  params      : {name: regex}; any channel (query, form or json)
  query_absent / form_absent / json_absent : names that must not be present
  param_key   : str or list; the mutated parameter name reported by the planner
  target_value: regex; the mutated parameter value

When several units match the same scenario the more specific clause wins
(specificity counts the constraints and parameter entries).  Scenarios that
match no unit stay unlabeled.  Units that no scenario matches are returned as
``uncovered_ground_truth`` so that uncovered VULN units remain in the
unit-level denominator and count as false negatives.

Legacy files (``labels`` / ``ground_truth_ids`` / ``uncovered_ground_truth``)
are still accepted unchanged.
"""

from __future__ import annotations

import re
from typing import Any, Mapping
from urllib.parse import parse_qs, urlsplit

from .channels import parameters

SCHEMA = "dhsa-gt-v2"
_IDENTITY_KEYS = ("attack_type", "category", "attacker", "legit_actor", "method", "param_key")
_PARAM_KEYS = ("query", "form", "json", "params")
_ABSENT_KEYS = ("query_absent", "form_absent", "json_absent")
_KNOWN_KEYS = frozenset(
    {*_IDENTITY_KEYS, "path", "target_value", "legit_actor", "id", "note", "description"}
)


def is_v2(data: Mapping[str, Any] | None) -> bool:
    """True when ``data`` is a definition-based ground-truth document."""
    return isinstance(data, Mapping) and isinstance(data.get("units"), list)


def scenario_profile(
    detection: Mapping[str, Any] | None,
    attack_http: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the signature-matching profile of one live scenario.

    ``detection`` is the live-detection entry (it carries attacker, legit_actor,
    method, url and the planner's mutated parameter); ``attack_http`` is the
    recorded attack HTTP event used for query/form/json parameters.
    """
    det = detection or {}
    http = attack_http or {}
    url = str(det.get("url") or http.get("url") or http.get("rel_path") or "")
    parts = urlsplit(url)
    params: dict[str, dict[str, list[str]]] = {"query": {}, "form": {}, "json": {}}
    if http:
        for channel, key, value in parameters(http):
            if channel in params:
                params[channel].setdefault(str(key), []).append(str(value))
    else:
        for key, values in parse_qs(parts.query, keep_blank_values=True).items():
            params["query"].setdefault(key, []).extend(str(v) for v in values)
    profile = {
        "attack_type": None if det.get("attack_type") is None else str(det.get("attack_type")),
        "category": None if det.get("category") is None else str(det.get("category")),
        "attacker": None if det.get("attacker") is None else str(det.get("attacker")),
        "legit_actor": None if det.get("legit_actor") is None else str(det.get("legit_actor")),
        "method": None if det.get("method") is None else str(det.get("method")).upper(),
        "path": parts.path or str(http.get("rel_path") or url).split("?")[0],
        "param_key": "" if det.get("param_key") is None else str(det.get("param_key")),
        "target_value": "" if det.get("target_value") is None else str(det.get("target_value")),
        "url": url,
        "query": params["query"],
        "form": params["form"],
        "json": params["json"],
    }
    return profile


def _allowed(value: Any) -> set[str] | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set, frozenset)):
        return {str(v) for v in value}
    return {str(value)}


def _channel_matches(spec: Mapping[str, Any], values: Mapping[str, list[str]]) -> bool:
    for name, pattern in spec.items():
        found = values.get(str(name))
        if not found:
            return False
        if pattern is True:
            continue
        regex = re.compile(str(pattern))
        if not any(regex.fullmatch(str(item)) for item in found):
            return False
    return True


def clause_matches(clause: Mapping[str, Any], profile: Mapping[str, Any]) -> bool:
    """True when every constraint in ``clause`` holds for ``profile``."""
    for key in _IDENTITY_KEYS:
        allowed = _allowed(clause.get(key))
        if allowed is None:
            continue
        if str(profile.get(key) or "") not in allowed:
            return False
    if "path" in clause:
        if not re.fullmatch(str(clause["path"]), str(profile.get("path") or "")):
            return False
    if "target_value" in clause:
        if not re.fullmatch(str(clause["target_value"]), str(profile.get("target_value") or "")):
            return False
    for channel, absent_key in (("query", "query_absent"), ("form", "form_absent"),
                                ("json", "json_absent")):
        absent = _allowed(clause.get(absent_key))
        if absent:
            values = profile.get(channel) or {}
            if any(str(name) in values for name in absent):
                return False
    for channel in ("query", "form", "json"):
        spec = clause.get(channel)
        if spec and not _channel_matches(spec, profile.get(channel) or {}):
            return False
    spec = clause.get("params")
    if spec:
        merged: dict[str, list[str]] = {}
        for channel in ("query", "form", "json"):
            for name, values in (profile.get(channel) or {}).items():
                merged.setdefault(name, []).extend(values)
        if not _channel_matches(spec, merged):
            return False
    return True


def clause_specificity(clause: Mapping[str, Any]) -> int:
    """Number of constraints in a clause; used to prefer the most specific match."""
    score = sum(1 for key in _IDENTITY_KEYS if clause.get(key) is not None)
    score += 1 if clause.get("path") is not None else 0
    score += 1 if clause.get("target_value") is not None else 0
    for channel in _PARAM_KEYS:
        spec = clause.get(channel)
        if isinstance(spec, Mapping):
            score += len(spec)
    for key in _ABSENT_KEYS:
        spec = clause.get(key)
        if spec:
            score += len(spec) if isinstance(spec, (list, tuple, set, frozenset)) else 1
    return score


def match_profile(
    units: list[Mapping[str, Any]], profile: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Return the best matching unit for one scenario profile, or None."""
    best = None
    for unit_index, unit in enumerate(units):
        for clause_index, clause in enumerate(unit.get("match") or []):
            if not isinstance(clause, Mapping):
                continue
            if not clause_matches(clause, profile):
                continue
            rank = (-clause_specificity(clause), unit_index, clause_index)
            if best is None or rank < best["rank"]:
                best = {
                    "rank": rank,
                    "unit": unit,
                    "clause": clause,
                    "specificity": -rank[0],
                }
    if best is None:
        return None
    return {
        "id": str(best["unit"].get("id")),
        "label": best["unit"].get("label"),
        "attack_type": best["unit"].get("attack_type"),
        "specificity": best["specificity"],
    }


def all_matching_units(
    units: list[Mapping[str, Any]], profile: Mapping[str, Any]
) -> list[str]:
    """All unit ids whose clauses match ``profile`` (for ambiguity audits)."""
    out = []
    for unit in units:
        for clause in unit.get("match") or []:
            if isinstance(clause, Mapping) and clause_matches(clause, profile):
                out.append(str(unit.get("id")))
                break
    return out


def resolve_ground_truth(
    gt: Mapping[str, Any] | None,
    detections: list[Mapping[str, Any]],
    attack_http_by_scenario: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolve a ground-truth document against one run's live detections.

    Returns ``labels``, ``ground_truth_ids``, ``uncovered_ground_truth`` (and
    ``matched_units``) suitable for ``_evaluate_suite`` and the report writers.
    Legacy ground-truth documents are returned unchanged.
    """
    data = gt or {}
    if not is_v2(data):
        return {
            "labels": dict(data.get("labels") or {}),
            "ground_truth_ids": dict(data.get("ground_truth_ids") or {}),
            "uncovered_ground_truth": list(data.get("uncovered_ground_truth") or []),
            "matched_units": {},
        }
    units = list(data.get("units") or [])
    attack_http_by_scenario = attack_http_by_scenario or {}
    labels: dict[str, str] = {}
    ground_truth_ids: dict[str, str] = {}
    matched_units: dict[str, list[str]] = {}
    for detection in detections:
        scenario = str(detection.get("scenario"))
        profile = scenario_profile(detection, attack_http_by_scenario.get(scenario))
        match = match_profile(units, profile)
        if match is None or match["id"] is None or match["label"] is None:
            continue
        labels[scenario] = str(match["label"])
        ground_truth_ids[scenario] = match["id"]
        matched_units.setdefault(match["id"], []).append(scenario)
    uncovered = []
    for unit in units:
        uid = str(unit.get("id"))
        if uid in matched_units:
            continue
        uncovered.append(
            {
                "id": uid,
                "label": unit.get("label"),
                "attack_type": unit.get("attack_type", "UNKNOWN"),
                "category": "uncovered_ground_truth",
                "reason": "not_exercised_by_live_probes",
            }
        )
    return {
        "labels": dict(sorted(labels.items())),
        "ground_truth_ids": dict(sorted(ground_truth_ids.items())),
        "uncovered_ground_truth": uncovered,
        "matched_units": {k: sorted(v) for k, v in sorted(matched_units.items())},
    }


def unit_basis_map(gt: Mapping[str, Any] | None) -> dict[str, str]:
    """Map unit id -> readable report note (description plus source)."""
    if not is_v2(gt):
        return {}
    out: dict[str, str] = {}
    for unit in gt.get("units") or []:
        uid = str(unit.get("id"))
        desc = str(unit.get("description") or "").strip()
        src = str(unit.get("source") or "").strip()
        if desc and src:
            out[uid] = f"{desc}（{src}）"
        else:
            out[uid] = desc or src
    return out


def resolve_live_ground_truth(
    external: Mapping[str, Any] | None,
    config: Mapping[str, Any] | None,
    detections: list[Mapping[str, Any]],
    frozen_cases: Mapping[str, Any] | None,
) -> tuple[dict[str, str], dict[str, str], list[Any]]:
    """Resolve (labels, ground_truth_ids, uncovered_ground_truth) for a live target.

    Definition-based (v2) files are matched against the run's detections and
    recorded attack HTTP events; legacy label maps and config-level entries are
    used unchanged.
    """
    external = external or {}
    config = config or {}
    if is_v2(external):
        http_by_scenario = {
            str(row.get("scenario")): (row.get("case") or {}).get("attack_http")
            for row in (frozen_cases or {}).get("cases", [])
        }
        resolved = resolve_ground_truth(external, detections, http_by_scenario)
        return (
            resolved["labels"],
            resolved["ground_truth_ids"],
            resolved["uncovered_ground_truth"],
        )
    labels = external.get("labels") or config.get("labels") or {}
    ground_truth_ids = external.get("ground_truth_ids") or config.get("ground_truth_ids") or {}
    uncovered = external.get("uncovered_ground_truth") or config.get("uncovered_ground_truth") or []
    return labels, ground_truth_ids, uncovered
