"""Aggregate the live Dataset A smoke-test reports into a C-style report."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dhsa.pipeline import _binary_metrics, _vuln_only_metrics

HERE = Path(__file__).resolve().parent
LIVE_DIR = HERE / "live_results"
DATASET_DIR = "dataset_a"
APPS = ("events_lister", "scarf", "jspblog", "wackopicko", "phpoll", "php-calendar", "phpns", "jsforum")
APP_TITLES = {
    "events_lister": "Events_Lister",
    "scarf": "Scarf",
    "jspblog": "JspBlog 0.2",
    "wackopicko": "WackoPicko",
    "phpoll": "PHPoll 0.97",
    "php-calendar": "PHP-Calendar 2.0.1",
    "phpns": "Phpns 2.1.1alpha2",
    "jsforum": "JsForum 0.1",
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


def pct(v):
    return "N/A" if v is None else f"{100 * v:.1f}%"


def md_table(headers, rows):
    lines = ["| " + " | ".join(map(str, headers)) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    return lines + ["| " + " | ".join(map(str, r)) + " |" for r in rows]


def _grouped_units(rows):
    groups = defaultdict(list)
    for row in rows:
        if row.get("label") is None:
            continue
        groups[row.get("ground_truth_id") or row["scenario"]].append(row)
    units = []
    for gid, group in groups.items():
        types = {r["attack_type"] for r in group}
        labels = {r["label"] for r in group}
        if len(labels) != 1:
            raise ValueError(f"Inconsistent labels for ground-truth unit {gid}: {sorted(labels)}")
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
    """Aggregate labelled rows into unit verdicts for every oracle."""
    out = []
    for unit in _grouped_units(rows):
        verdicts = {}
        names = set()
        for r in unit["rows"]:
            names.update(r["verdicts"])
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


def metrics(rows, oracle):
    """VULN-only ground-truth metrics.

    ``rows`` may include unlabeled observations (``label`` is None): their
    CONFIRMED findings count as distinct false positives when they do not
    correspond to any VULN unit.  TP/FN are counted per VULN unit; there is
    no TN class.
    """
    if not rows:
        return _vuln_only_metrics([], [], oracle)
    return _vuln_only_metrics(rows, _unit_cases(rows), oracle)


def metric_row(name, rows, oracle):
    m = metrics(rows, oracle)
    observed = [r for r in rows if not r.get("uncovered")]
    extra = sum(
        int(r["verdicts"].get("Feedback", {}).get("evidence", {}).get("extra_http_requests", 0) or 0)
        for r in observed
    )
    return [name, m["TP"], m["FP"], m["FN"], pct(m["precision"]),
            pct(m["recall"]), f"{len(observed)} (+{extra})"]


def _uncovered_rows(report, app, oracles, stage):
    out = []
    for item in report["stages"][stage].get("uncovered_units", []):
        gid = item.get("ground_truth_id") or item.get("id")
        out.append(
            {
                "app": app,
                "scenario": gid,
                "ground_truth_id": gid,
                "attack_type": item.get("attack_type", "UNKNOWN"),
                "label": item.get("label", "VULN"),
                "uncovered": True,
                "reason": item.get("reason", "not_covered"),
                "source_basis": UNIT_BASIS.get(app, {}).get(gid, item.get("reason", "not_covered")),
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


def main():
    reports, rows, ablation_rows = {}, [], []
    all_rows, all_ablation_rows = [], []
    for app in APPS:
        rep = json.loads((LIVE_DIR / app / "dhsa_report.json").read_text())
        reports[app] = rep
        for r in rep["stages"]["paradigm_comparison"]["cases"]:
            r = dict(r, app=app, source_basis=UNIT_BASIS.get(app, {}).get(r.get("ground_truth_id") or "", ""))
            all_rows.append(r)
            if r.get("label") is None:
                continue
            rows.append(r)
        uncovered_rows = _uncovered_rows(rep, app, PARADIGMS, "paradigm_comparison")
        rows.extend(uncovered_rows)
        all_rows.extend(uncovered_rows)
        for r in rep["stages"]["internal_ablation"]["cases"]:
            r = dict(r, app=app)
            all_ablation_rows.append(r)
            if r.get("label") is None:
                continue
            ablation_rows.append(r)
        uncovered_ab = _uncovered_rows(rep, app, ABLATION, "internal_ablation")
        ablation_rows.extend(uncovered_ab)
        all_ablation_rows.extend(uncovered_ab)
    meta = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "oracle_sha256": reports[APPS[0]].get("oracle_sha256"),
    }
    headers = ["Paradigm", "TP", "FP", "FN", "Precision", "Recall", "Attack Reqs (+Feedback)"]
    units_all = _grouped_units(rows)
    observations = [r for r in rows if not r.get("uncovered")]
    covered_units = [u for u in units_all if not u["uncovered"]]
    uncovered_units = [u for u in units_all if u["uncovered"]]
    lines = [
        "# Live Dataset A — C-Style Oracle Comparison",
        "",
        f"Generated at `{meta['generated_utc']}` from the frozen live traces of "
        "all eight Dataset A applications (Events_Lister, Scarf, JspBlog 0.2, WackoPicko, PHPoll, PHP-Calendar, Phpns, JsForum).",
        "",
        f"Ground-truth evaluation units: **{len(units_all)}** "
        f"(VULN={sum(u['label']=='VULN' for u in units_all)}, "
        f"SAFE={sum(u['label']=='SAFE' for u in units_all)}) "
        f"from **{len(observations)}** live scenario observations. "
        "TP/FP/FN are counted per unique ground-truth vulnerability/control ID; "
        "duplicate actor/endpoint observations for the same ground-truth ID are not counted multiple times.",
        "",
        f"Of these {len(units_all)} units, {len(covered_units)} are exercised by live scenarios and "
        f"{len(uncovered_units)} are declared in `uncovered_ground_truth`; uncovered ground-truth "
        "units are counted as FN in unit-level metrics and are not removed from the denominator.",
        "",
        f"{sum(1 for u in covered_units if u['label']=='VULN')} VULN units are exercised by live scenarios "
        f"out of {sum(1 for u in units_all if u['label']=='VULN')} Dataset A source-first vulnerability entries; the remaining entries are declared under "
        "`uncovered_ground_truth` and counted as FN.",
        "",
        "The set contains GET read probes and POST write probes (JsForum servlet inserts).",
        "Test-only seed rows were inserted by `evaluation/dataset_a/seed_targets.py`, `seed_remaining.py`, and target-specific setup commands (JsForum); "
        "labels follow the source-first Dataset A ground truth in "
        "`evaluation/ablation_offline/results/ground_truth_confirmation.md` and are stored "
        "separately in `configs/dataset_a/ground_truth/*.json`.",
        "",
        f"Evaluator SHA-256 `{meta['oracle_sha256']}`",
        "",
        f"## 1. Four-Paradigm Comparison — Combined (N = {len(units_all)} ground-truth units, {len(observations)} observations)",
        "",
        *md_table(headers, [metric_row(n, all_rows, n) for n in PARADIGMS]),
        "",
        "### Per-Application",
        "",
    ]
    for app in APPS:
        ar = [r for r in rows if r["app"] == app]
        ar_all = [r for r in all_rows if r["app"] == app]
        ar_obs = [r for r in ar if not r.get("uncovered")]
        units_n = len(_grouped_units(ar))
        lines += [f"#### {APP_TITLES[app]} ({units_n} units, {len(ar_obs)} observations)", "",
                  *md_table(headers, [metric_row(n, ar_all, n) for n in PARADIGMS]), ""]
    unit_types = defaultdict(list)
    for unit in _grouped_units(rows):
        unit_types[unit["attack_type"]].extend(unit["rows"])
    for atype in sorted(unit_types):
        tr = unit_types[atype]
        tr_all = [r for r in all_rows if r.get("attack_type") == atype]
        lines += [f"### {atype} ({len(_grouped_units(tr))} units)", "",
                  *md_table(headers, [metric_row(n, tr_all, n) for n in PARADIGMS]), ""]
    lines += [
        "## 2. Incremental Evidence Ablation — Combined",
        "",
        *md_table(headers, [metric_row(n, all_ablation_rows, n) for n in ABLATION]),
        "",
    ]
    for app in APPS:
        ar = [r for r in ablation_rows if r["app"] == app]
        ar_all = [r for r in all_ablation_rows if r["app"] == app]
        lines += [f"#### {APP_TITLES[app]} Ablation ({len(_grouped_units(ar))} units)", "",
                  *md_table(headers, [metric_row(n, ar_all, n) for n in ABLATION]), ""]
    # Unit-level DHSA decision breakdown.
    units = _grouped_units(rows)
    for unit in units:
        verdicts = [r["verdicts"]["DHSA"]["verdict"] for r in unit["rows"]]
        unit["dsha"] = "CONFIRMED" if "CONFIRMED" in verdicts else "ABSENT"
        unit["app"] = unit["rows"][0]["app"]
        unit["representative"] = unit["rows"][0]
    vuln_units = [u for u in units if u["label"] == "VULN"]
    safe_units = [u for u in units if u["label"] == "SAFE"]
    tp = [u for u in vuln_units if u["dsha"] == "CONFIRMED"]
    fp = [u for u in safe_units if u["dsha"] == "CONFIRMED"]
    fn = [u for u in vuln_units if u["dsha"] != "CONFIRMED"]
    dets = {}
    for app in APPS:
        for item in reports[app]["stages"]["live_detections"]["detections"]:
            dets[(app, item["scenario"])] = item
    lines += [
        "## 3. DHSA Decision Breakdown (Ground-Truth Units)",
        "",
        f"- True positives: `{len(tp)}` | False positives: `{len(fp)}` | False negatives: `{len(fn)}` "
        f"(VULN ground-truth units: `{len(vuln_units)}`; safe-control units: `{len(safe_units)}`).",
        "",
        "### Confirmed vulnerable ground-truth units",
        "",
    ]
    detail = []
    for u in tp:
        r = u["representative"]
        d = dets.get((r["app"], r["scenario"]), {})
        detail.append([u["ground_truth_id"], APP_TITLES[u["app"]], u["attack_type"],
                       len(u["rows"]), r["scenario"], d.get("url", ""), r.get("source_basis", "")])
    lines += md_table(["GT ID", "App", "Type", "Observations", "Representative scenario", "URL", "Source basis"], detail)
    if fp or fn:
        lines += ["", "### False positives and false negatives (ground-truth units)", ""]
        for u in fp:
            r = u["representative"]
            d = dets.get((r["app"], r["scenario"]), {})
            lines.append(f"- **FP** `{u['ground_truth_id']} / {APP_TITLES[u['app']]}` "
                         f"({d.get('attacker','')} -> `{d.get('url','')}`): SAFE by source.")
        for u in fn:
            r = u["representative"]
            if u.get("uncovered"):
                lines.append(
                    f"- **FN (uncovered)** `{u['ground_truth_id']} / {APP_TITLES[u['app']]}`: "
                    "ground-truth VULN is declared in `uncovered_ground_truth` and is not "
                    "exercised by the current live probes; counted as FN in unit-level metrics."
                )
                continue
            d = dets.get((r["app"], r["scenario"]), {})
            lines.append(f"- **FN** `{u['ground_truth_id']} / {APP_TITLES[u['app']]}` "
                         f"({d.get('attacker','')} -> `{d.get('url','')}`).")
    lines += [
        "",
        "## 4. Notes on Dataset A Live Coverage",
        "",
        "- Events_Lister's `checkUser()` sends `Location: login.php` without exiting, so "
        "unauthenticated attacks return HTTP 302 **with** the admin page/SQL data. "
        "RespSim/Feedback/SQL-Text see the status mismatch and miss all four; DHSA "
        "matches the SQL row values in the response body and confirms all four.",
        "- Scarf `editpaper.php` responses contain an explicit denial phrase even though "
        "`header.php` rendered a public paper title before the check. The generic O5 rule "
        "recognizes explicit denial before response-witness matching, so both editpaper cases are ABSENT.",
        "- WackoPicko `pictures/view.php?picid=...` is linked from the anonymous public "
        "gallery `pictures/recent.php`; generic public-surface discovery marks publicly linked "
        "GET resources, so cross-user viewing of those public pictures is ABSENT rather than an HPEV false positive.",
        "- WackoPicko `pictures/high_quality.php` requires both a target `picid` "
        "and the matching `key`; current UBP mutates one parameter at a time, so the "
        "generated attacks keep the attacker's own key and receive 404 (correctly ABSENT "
        "for the generated request). A coordinated two-parameter attack is a known gap.",
        "- PHP-Calendar's private calendar title appears in the global selector; the generic "
        "explicit-denial rule classifies the denied `calendar_form` responses as ABSENT while "
        "`calendar_delete` confirm pages remain VULN, with no endpoint-specific whitelist.",
        "- Java (JspBlog/JsForum) SQL was captured through the JDBC connection to the MySQL proxy; "
        "all eight targets have zero unattributed/ambiguous SQL in their reports.",
        "- JsForum (Tomcat/JDBC) three write servlets were exercised by guest/anonymous actors; "
        "DHSA confirms all six via durable INSERT writes.",
        "- Phpns ordinary/editor users can read comments/manage/user lists and HPEV edit other users/articles (A-PN-1/2/3/5/6), while preferences/new-article and anonymous requests are denied (SAFE).",
        "- PHPoll default `admin/admin` config and unauthenticated modification endpoints are accessible "
        "(A-PP-1/P2/P3); PHP-Calendar leaks private events/categories/groups/calendars through read/delete/forms "
        "(A-PC-1/2/5/6/7/8/9/10/11); calendar_form is denied.",
        "",
    ]
    md = "\n".join(lines)
    (LIVE_DIR / "oracle_comparison.md").write_text(md)
    unit_types = defaultdict(list)
    for unit in units:
        unit_types[unit["attack_type"]].extend(unit["rows"])
    summary = {
        "meta": meta,
        "protocol": "ground_truth_unit_any_confirmed_uncovered_as_fn",
        "total_observations": len(observations),
        "total_units": len(units),
        "covered_unit_total": len([u for u in units if not u.get("uncovered")]),
        "uncovered_unit_total": len([u for u in units if u.get("uncovered")]),
        "uncovered_ground_truth": [
            {
                "ground_truth_id": u["ground_truth_id"],
                "app": u["app"],
                "label": u["label"],
                "attack_type": u["attack_type"],
                "reason": u["representative"].get("reason", "not_covered"),
            }
            for u in units
            if u.get("uncovered")
        ],
        "labels": {"VULN_units": len(vuln_units), "SAFE_units": len(safe_units)},
        "combined": {n: metrics(all_rows, n) for n in PARADIGMS},
        "combined_ablation": {n: metrics(all_ablation_rows, n) for n in ABLATION},
        "by_attack_type": {
            t: {"units": len(_grouped_units(tr)),
                "observations": len([r for r in tr if not r.get("uncovered")]),
                "metrics": {n: metrics([r for r in all_rows if r.get("attack_type") == t], n) for n in PARADIGMS}}
            for t, tr in sorted(unit_types.items())
        },
        "by_app": {
            app: {"units": len(_grouped_units([r for r in rows if r["app"] == app])),
                  "observations": sum(r["app"] == app and not r.get("uncovered") for r in rows),
                  "metrics": {n: metrics([r for r in all_rows if r["app"] == app], n) for n in PARADIGMS},
                  "ablation": {n: metrics([r for r in all_ablation_rows if r["app"] == app], n) for n in ABLATION}}
            for app in APPS
        },
    }
    (LIVE_DIR / "oracle_comparison.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print("wrote", LIVE_DIR / "oracle_comparison.md")
    print("wrote", LIVE_DIR / "oracle_comparison.json")


if __name__ == "__main__":
    main()
