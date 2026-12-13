import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from validate_ground_truth import validate  # noqa: E402

ROW = {"run_id": "r1", "label": "attack", "success": "False", "privilege_level": "none",
       "seed": "42", "started_at": "2026-01-01T00:00:00+00:00",
       "ended_at": "2026-01-01T00:00:01+00:00", "scenario": "fixture",
       "technique_id": "T1000", "tactic_id": "TA0001"}
EVENT = {
    key: ROW[key] for key in
    ("run_id", "label", "success", "seed", "scenario", "technique_id", "tactic_id")
}
EVENT["timestamp"] = ROW["started_at"]


class ValidateTests(unittest.TestCase):
    def test_valid_row(self):
        self.assertEqual(validate([ROW], [EVENT]), [])

    def test_failed_attack_cannot_gain_privilege(self):
        self.assertTrue(validate([{**ROW, "privilege_level": "user"}], [EVENT]))

    def test_run_without_events(self):
        self.assertTrue(validate([ROW], []))

    def test_flags_missing_mitre_id_and_events_outside_the_run(self):
        row = {**ROW, "technique_id": ""}
        event = {**EVENT, "technique_id": "", "timestamp": "2026-01-01T00:00:02+00:00"}
        self.assertEqual(validate([row], [event]), [
            "r1: missing MITRE technique or tactic",
            "r1: event timestamp is outside the run window: 2026-01-01T00:00:02+00:00",
        ])


if __name__ == "__main__":
    unittest.main()
