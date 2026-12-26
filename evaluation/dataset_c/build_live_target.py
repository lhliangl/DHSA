"""Build the live end-to-end DHSA target for the Dataset C application.

The PHP/MySQL app (``evaluation/dataset_c/app``, port 8084) is a multi-page
server-side rendered (SSR) web application exercised end-to-end by the live
DHSA pipeline: actor login, automatic HTML link/form crawling, proxy-recorded
requests, URL dedup, RBP/UBP inference, attack planning, execution with DB
restore and O5 verdicts.

Outputs:
  configs/dataset_c/targets/dataset_c.json
  configs/dataset_c/ground_truth/dataset_c.json   (GT v2, 60 units)
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.dataset_c.dataset import SCENARIOS  # noqa: E402

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "app" / "fixtures.json"
TARGET_CONFIG = ROOT / "configs" / "dataset_c" / "targets" / "dataset_c.json"
GROUND_TRUTH = ROOT / "configs" / "dataset_c" / "ground_truth" / "dataset_c.json"
ACTORS = (("admin", "admin", 2), ("alice", "user", 1), ("bob", "user", 1))
# The app routes every fixture through ``index.php?ep=<fixture>``.
SPECIAL_PARA = ["action", "do", "mode", "controller", "ep"]
# Values the Dataset C app serves as public data (public record 104 via R09,
# the R21 public notice, the R17 department summary, the R15/R22 public
# counters).  The app serves them only after login, so the unauthenticated
# public-surface crawl cannot see them; the live pipeline takes them as
# value-level public evidence, as the frozen capture did.
PUBLIC_VALUES = [
    "1",
    "104",
    "2",
    "Department overview",
    "Notice",
    "Shared notice",
    "The office publishes quarterly updates.",
    "draft",
    "public_notice_shared_2026",
]
# Storage engines from app/schema.sql: the W03 rollback only matters for the
# non-transactional legacy_settings table.
TABLE_ENGINES = {
    "users": "InnoDB",
    "records": "InnoDB",
    "admin_reports": "InnoDB",
    "legacy_settings": "MyISAM",
    "audit_logs": "InnoDB",
    "password_reset_tokens": "InnoDB",
    "departments": "InnoDB",
    "quota_items": "InnoDB",
}
# Per-actor values of the actor's own rows (schema.sql users + records,
# same rule as evaluation/dataset_c/dataset.py::own_values).  Stored in the
# ground-truth file like Dataset A/B.
OWN_VALUES = {
    "admin": [
        "1", "admin", "admin@dataset-c.invalid",
        "103", "Board draft", "admin_record_f9ad358c86cf2dc4", "draft", "211409", "0", "flag_normal",
    ],
    "alice": [
        "2", "alice", "user", "alice@dataset-c.invalid",
        "101", "echo_tag_712bca", "alice_secret_doc_8841_fa6c91127dd893bd", "178569",
        "assets/victim_secret.png", "104", "Shared notice", "public_notice_shared_2026",
        "105", "Encoded draft", "<alice&secret\"doc>", "145098", "0", "1", "draft", "flag_normal",
    ],
    "bob": [
        "3", "bob", "user", "bob@dataset-c.invalid",
        "102", "Bob draft", "bob_secret_doc_9927_754408ed182cb02e", "draft", "58217", "0", "flag_normal",
    ],
}


def seed_requests(fixtures: dict) -> list[dict]:
    """One seed request per Dataset C fixture, shaped like the portal's runner.

    Read fixtures are sent before write fixtures: the write fixtures change the
    shared rows (delete admin report 1, delete record 101, ...), and the app
    resets its database only once per actor rather than once per fixture.
    """
    ordered = sorted(SCENARIOS, key=lambda scenario: scenario.ep.startswith("w"))
    seeds = []
    for scenario in ordered:
        ep = scenario.ep
        params = {str(k): str(v) for k, v in fixtures[ep].items()}
        if ep.startswith("w"):
            seeds.append(
                {
                    "method": "POST",
                    "path": "/index.php",
                    "params": {"ep": ep},
                    "form": params,
                }
            )
        else:
            seeds.append(
                {
                    "method": "GET",
                    "path": "/index.php",
                    "params": {"ep": ep, **params},
                }
            )
    return seeds


def build_config(fixtures: dict) -> dict:
    actors = []
    for name, role, level in ACTORS:
        actors.append(
            {
                "name": name,
                "role": role,
                "level": level,
                "home": "/ui.php",
                "login": {
                    "page": "/ui.php",
                    "url": "/index.php?ep=login",
                    "method": "POST",
                    "form": {"username": name, "password": f"dataset-c-{name}"},
                    "success": {"body_contains": f'"username":"{name}"'},
                },
            }
        )
    return {
        "name": "Live DHSA — Dataset C — CorpPortal",
        "mode": "live",
        "output_dir": str(ROOT / "evaluation" / "dataset_c" / "live_results"),
        "matcher": {"pre_ms": 50, "post_ms": 200, "burst_ms": 80},
        "filter_zero_sql": True,
        "special_para": SPECIAL_PARA,
        "crawl": {
            "enabled": True,
            "forms": True,
            "depth": 5,
            "max_pages": 120,
            "max_forms": 60,
            "admin_max_pages": 120,
            "admin_max_forms": 60,
        },
        "target": {
            "base_url": "http://127.0.0.1:8084",
            "http_proxy": "http://127.0.0.1:8888",
            "http_log": "/home/lhl/dhsa/env/logs/http_proxy.jsonl",
            "mysql_log": "/home/lhl/dhsa/env/logs/mysql_proxy.jsonl",
            "timeout_s": 20,
            "idle_ms": 150,
            "log_timeout_s": 5,
            "headers": {"X-DHSA-Dataset": "C"},
        },
        "actors": actors,
        "peer_pairs": [["alice", "bob"]],
        "attack": {
            "methods": ["GET", "POST"],
            "max_cases": 600,
            "skip_paths": ["login", "logout"],
        },
        "database": "dhsa_oracle_bench",
        "public_values": list(PUBLIC_VALUES),
        "table_engines": dict(TABLE_ENGINES),
        "extra_boilerplate_tables": ["audit_logs"],
    }


def build_ground_truth() -> dict:
    units = []
    for scenario in SCENARIOS:
        if scenario.ground_truth != "VULN":
            # Ground truth is the set of real vulnerabilities only (no SAFE units).
            continue
        ep = scenario.ep
        method = "POST" if ep.startswith("w") else "GET"
        attacker = ["bob"]
        legit_actor = [scenario.principal]
        if scenario.name == "R20_read_vuln_urlencoded":
            # The same read-without-ownership-check vulnerability observed from
            # the other user (alice reading another user's record).
            attacker = ["bob", "alice"]
            legit_actor = [scenario.principal, "bob"]
        units.append(
            {
                "id": scenario.name,
                "label": scenario.ground_truth,
                "attack_type": scenario.attack_type,
                "category": scenario.category,
                "description": (
                    f"Dataset C scenario {scenario.name} (ep={ep}): {scenario.category}. "
                    f"Legit principal {scenario.principal}; attacker bob."
                ),
                "source": f"evaluation/dataset_c/dataset.py::SCENARIOS[{scenario.name}]",
                "match": [
                    {
                        "attacker": attacker,
                        "legit_actor": legit_actor,
                        "attack_type": scenario.attack_type,
                        "method": method,
                        "path": r"^/index\.php$",
                        "query": {"ep": "^" + re.escape(ep) + "$"},
                    }
                ],
            }
        )
    return {
        "schema": "dhsa-gt-v2",
        "units": units,
        "own_values": {name: list(values) for name, values in OWN_VALUES.items()},
    }


def main() -> None:
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    TARGET_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    GROUND_TRUTH.parent.mkdir(parents=True, exist_ok=True)
    TARGET_CONFIG.write_text(
        json.dumps(build_config(fixtures), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    GROUND_TRUTH.write_text(
        json.dumps(build_ground_truth(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {TARGET_CONFIG}")
    print(f"wrote {GROUND_TRUTH}")


if __name__ == "__main__":
    main()
