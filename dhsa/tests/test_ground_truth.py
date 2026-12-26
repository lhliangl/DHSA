import unittest

from dhsa.ground_truth import (
    all_matching_units,
    clause_matches,
    clause_specificity,
    is_v2,
    match_profile,
    resolve_ground_truth,
    resolve_live_ground_truth,
    scenario_profile,
    unit_basis_map,
)


def _det(**kw):
    base = {
        "scenario": "live_001_vpev",
        "attack_type": "HPEV",
        "category": "parameter_constrained",
        "attacker": "bob",
        "legit_actor": "alice",
        "method": "GET",
        "url": "http://127.0.0.1:8086/customers/1",
        "param_key": "1",
        "target_value": "1",
    }
    base.update(kw)
    return base


def _http(**kw):
    base = {
        "url": "http://127.0.0.1:8086/customers/1",
        "method": "GET",
        "query_params": {},
        "form_params": {},
        "json_params": {},
        "path_segments": ["customers", "1"],
    }
    base.update(kw)
    return base


class GroundTruthTest(unittest.TestCase):
    def test_is_v2(self):
        self.assertTrue(is_v2({"units": []}))
        self.assertFalse(is_v2({"labels": {}}))
        self.assertFalse(is_v2(None))

    def test_scenario_profile_parses_channels(self):
        det = _det(url="http://x/?action=event_form&eid=1")
        http = _http(
            url="http://x/?action=event_form&eid=1",
            query_params={"action": "event_form", "eid": "1"},
            form_params={"bulk_edit": "1", "_status": "publish"},
            json_params={"nested": {"a": "b"}},
        )
        prof = scenario_profile(det, http)
        self.assertEqual(prof["path"], "/")
        self.assertEqual(prof["query"]["action"], ["event_form"])
        self.assertEqual(prof["form"]["_status"], ["publish"])
        self.assertEqual(prof["json"]["nested.a"], ["b"])
        self.assertEqual(prof["attacker"], "bob")
        self.assertEqual(prof["method"], "GET")

    def test_clause_identity_and_path(self):
        prof = scenario_profile(_det(), _http())
        self.assertTrue(clause_matches({"attacker": "bob", "attack_type": "HPEV"}, prof))
        self.assertTrue(clause_matches({"attacker": ["alice", "bob"]}, prof))
        self.assertFalse(clause_matches({"attacker": "alice"}, prof))
        self.assertTrue(clause_matches({"path": r"^/customers/\d+$"}, prof))
        self.assertFalse(clause_matches({"path": r"^/users/\d+$"}, prof))
        self.assertFalse(clause_matches({"method": "POST"}, prof))

    def test_clause_param_specs(self):
        det = _det(url="http://x/article.php?id=1&do=edit")
        http = _http(
            url="http://x/article.php?id=1&do=edit",
            query_params={"id": "1", "do": "edit"},
            form_params={"submit_form": "1"},
        )
        prof = scenario_profile(det, http)
        self.assertTrue(clause_matches({"query": {"do": "edit", "id": r"\d+"}}, prof))
        self.assertTrue(clause_matches({"params": {"do": "edit"}}, prof))
        self.assertTrue(clause_matches({"query": {"do": True}}, prof))
        self.assertFalse(clause_matches({"query": {"do": "delete"}}, prof))
        self.assertFalse(clause_matches({"query": {"missing": True}}, prof))
        self.assertTrue(clause_matches({"form": {"submit_form": "1"}}, prof))
        self.assertFalse(clause_matches({"json": {"submit_form": "1"}}, prof))
        self.assertFalse(clause_matches({"query_absent": ["do"]}, prof))
        self.assertTrue(clause_matches({"query_absent": ["missing"]}, prof))
        self.assertTrue(clause_matches({"form_absent": ["nope"]}, prof))
        self.assertFalse(clause_matches({"form_absent": ["submit_form"]}, prof))

    def test_specificity_prefers_query_constraint(self):
        prof = scenario_profile(
            _det(url="http://x/user.php?id=1&do=edit"),
            _http(url="http://x/user.php?id=1&do=edit",
                  query_params={"id": "1", "do": "edit"}),
        )
        units = [
            {"id": "U-GENERIC", "label": "VULN", "match": [{"path": r"^/user\.php$"}]},
            {
                "id": "U-EDIT",
                "label": "VULN",
                "match": [{"path": r"^/user\.php$", "query": {"do": "edit"}}],
            },
        ]
        self.assertGreater(
            clause_specificity({"path": "x", "query": {"do": "edit"}}),
            clause_specificity({"path": "x"}),
        )
        match = match_profile(units, prof)
        self.assertEqual(match["id"], "U-EDIT")
        self.assertEqual(sorted(all_matching_units(units, prof)), ["U-EDIT", "U-GENERIC"])

    def test_resolve_ground_truth_matches_and_uncovered(self):
        gt = {
            "schema": "dhsa-gt-v2",
            "units": [
                {
                    "id": "B-FS-2",
                    "label": "VULN",
                    "attack_type": "HPEV",
                    "match": [
                        {"attack_type": "HPEV", "attacker": ["bob", "alice"],
                         "path": r"^/customers/\d+$"}
                    ],
                },
                {
                    "id": "B-FS-1",
                    "label": "VULN",
                    "attack_type": "VPEV",
                    "match": [{"attacker": "mgr", "path": r"^/users/profile/\d+$"}],
                },
                {
                    "id": "SAFE:FS:customers",
                    "label": "SAFE",
                    "attack_type": "HPEV",
                    "match": [{"attacker": "bob", "path": r"^/customers/\d+/edit$"}],
                },
            ],
        }
        detections = [
            _det(scenario="live_001_hpev", url="http://x/customers/1"),
            _det(scenario="live_002_vpev", attack_type="VPEV", attacker="mgr",
                 url="http://x/users/profile/1"),
            _det(scenario="live_003_vpev", attack_type="VPEV", attacker="lowuser",
                 url="http://x/system/menu"),
        ]
        resolved = resolve_ground_truth(gt, detections)
        self.assertEqual(resolved["labels"], {
            "live_001_hpev": "VULN",
            "live_002_vpev": "VULN",
        })
        self.assertEqual(resolved["ground_truth_ids"], {
            "live_001_hpev": "B-FS-2",
            "live_002_vpev": "B-FS-1",
        })
        self.assertEqual(
            [u["id"] for u in resolved["uncovered_ground_truth"]],
            ["SAFE:FS:customers"],
        )
        self.assertEqual(resolved["uncovered_ground_truth"][0]["label"], "SAFE")
        self.assertEqual(resolved["matched_units"]["B-FS-2"], ["live_001_hpev"])

    def test_resolve_legacy_passthrough(self):
        legacy = {
            "labels": {"live_001_vpev": "VULN"},
            "ground_truth_ids": {"live_001_vpev": "A-X-1"},
            "uncovered_ground_truth": [{"id": "A-X-2", "label": "VULN"}],
        }
        resolved = resolve_ground_truth(legacy, [_det()])
        self.assertEqual(resolved["labels"], legacy["labels"])
        self.assertEqual(resolved["ground_truth_ids"], legacy["ground_truth_ids"])
        self.assertEqual(resolved["uncovered_ground_truth"], legacy["uncovered_ground_truth"])

    def test_resolve_live_ground_truth_v2_and_legacy(self):
        v2 = {
            "schema": "dhsa-gt-v2",
            "units": [
                {
                    "id": "A-X-1",
                    "label": "VULN",
                    "attack_type": "VPEV",
                    "match": [{"attacker": "bob", "path": r"^/customers/\d+$"}],
                }
            ],
        }
        frozen = {"cases": [{"scenario": "live_001_hpev", "case": {"attack_http": _http()}}]}
        labels, gids, uncovered = resolve_live_ground_truth(
            v2, {}, [_det(scenario="live_001_hpev", attack_type="VPEV", attacker="bob")], frozen
        )
        self.assertEqual(labels, {"live_001_hpev": "VULN"})
        self.assertEqual(gids, {"live_001_hpev": "A-X-1"})
        self.assertEqual(uncovered, [])

        legacy = {
            "labels": {"live_001_vpev": "SAFE"},
            "ground_truth_ids": {"live_001_vpev": "A-X-2"},
            "uncovered_ground_truth": [],
        }
        labels, gids, uncovered = resolve_live_ground_truth(legacy, {}, [], frozen)
        self.assertEqual(labels, legacy["labels"])
        self.assertEqual(gids, legacy["ground_truth_ids"])
        self.assertEqual(uncovered, [])

    def test_unit_basis_map(self):
        gt = {
            "schema": "dhsa-gt-v2",
            "units": [
                {"id": "U1", "label": "VULN", "match": [], "description": "d", "source": "s"},
                {"id": "U2", "label": "SAFE", "match": [], "description": "only-desc"},
                {"id": "U3", "label": "SAFE", "match": []},
            ],
        }
        basis = unit_basis_map(gt)
        self.assertEqual(basis["U1"], "d（s）")
        self.assertEqual(basis["U2"], "only-desc")
        self.assertEqual(basis["U3"], "")
        self.assertEqual(unit_basis_map({"labels": {}}), {})

    def test_resolve_with_form_params_from_frozen_http(self):
        gt = {
            "schema": "dhsa-gt-v2",
            "units": [
                {
                    "id": "A-WP-1",
                    "label": "VULN",
                    "attack_type": "VPEV",
                    "match": [
                        {"method": "POST", "path": r"^/WordPress/wp-admin/edit\.php$",
                         "form": {"bulk_edit": "1", "_status": "publish"}}
                    ],
                }
            ],
        }
        det = _det(
            scenario="live_036_vpev",
            attack_type="VPEV",
            attacker="alice",
            method="POST",
            url="http://127.0.0.1:8081/WordPress/wp-admin/edit.php",
        )
        http = _http(
            url="http://127.0.0.1:8081/WordPress/wp-admin/edit.php",
            method="POST",
            form_params={"bulk_edit": "1", "_status": "publish", "post[]": "50"},
        )
        resolved = resolve_ground_truth(gt, [det], {"live_036_vpev": http})
        self.assertEqual(resolved["ground_truth_ids"], {"live_036_vpev": "A-WP-1"})
        # Without the recorded HTTP record only the URL is visible: no match.
        resolved = resolve_ground_truth(gt, [det])
        self.assertEqual(resolved["ground_truth_ids"], {})
        self.assertEqual(resolved["uncovered_ground_truth"][0]["id"], "A-WP-1")


if __name__ == "__main__":
    unittest.main()
