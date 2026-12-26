import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class GroundTruthConfigTest(unittest.TestCase):
    def test_all_ground_truth_files_are_v2_and_well_formed(self):
        files = sorted(ROOT.glob("configs/dataset_*/ground_truth/*.json"))
        self.assertGreaterEqual(len(files), 13)
        for path in files:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data.get("schema"), "dhsa-gt-v2", path)
            units = data.get("units")
            self.assertIsInstance(units, list, path)
            ids = [unit["id"] for unit in units]
            self.assertEqual(len(ids), len(set(ids)), path)
            for unit in units:
                self.assertIn(unit.get("label"), ("VULN", "SAFE"), (path, unit["id"]))
                self.assertTrue(unit.get("match"), (path, unit["id"]))
                for clause in unit["match"]:
                    if "path" in clause:
                        re.compile(clause["path"])
                    if "target_value" in clause:
                        re.compile(clause["target_value"])
                    for channel in ("query", "form", "json", "params"):
                        for name, pattern in (clause.get(channel) or {}).items():
                            if pattern is not True:
                                re.compile(str(pattern))
                    for key in ("query_absent", "form_absent", "json_absent"):
                        absent = clause.get(key)
                        if absent is not None:
                            self.assertIsInstance(absent, list, (path, unit["id"]))


if __name__ == "__main__":
    unittest.main()
