import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from validate_ground_truth import validate  # noqa: E402

ROW = {"run_id": "r1", "label": "attack", "success": "False", "privilege_level": "none",
       "seed": "42", "started_at": "2026-01-01T00:00:00+00:00",
       "ended_at": "2026-01-01T00:00:01+00:00"}
EVENT = {"run_id": "r1", "label": "attack", "success": "False", "seed": "42"}


class ValidateTests(unittest.TestCase):
    def test_valid_row(self):
        self.assertEqual(validate([ROW], [EVENT]), [])

    def test_failed_attack_cannot_gain_privilege(self):
        self.assertTrue(validate([{**ROW, "privilege_level": "user"}], [EVENT]))

    def test_run_without_events(self):
        self.assertTrue(validate([ROW], []))


if __name__ == "__main__":
    unittest.main()
