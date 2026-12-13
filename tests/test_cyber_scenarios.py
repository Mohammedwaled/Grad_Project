import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cyber_handoff import validated_run_data, write_csv
from cyber_scenarios import coverage, replay_fixtures
from log_schema import GT_FIELDS
from validate_config import DEFAULT_DATA_FILE


class CyberScenarioTests(unittest.TestCase):
    def test_replay_is_repeatable_and_covers_three_synthetic_scenarios(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory)
            replay_fixtures(DEFAULT_DATA_FILE, destination)
            replay_fixtures(DEFAULT_DATA_FILE, destination)
            rows, events = validated_run_data(destination)
            self.assertEqual({row["scenario"] for row in rows},
                             {"brute_force", "privilege_escalation", "lateral_movement"})
            self.assertEqual(len(rows), 3)
            self.assertEqual(len(events), 6)
            self.assertTrue(all(row["in_lab"] == "False" for row in rows))
            self.assertTrue((destination / "handoff" / "impact_records.csv").is_file())

    def test_replay_preserves_existing_non_fixture_ground_truth(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory)
            target = destination / "ground_truth" / "ground_truth_v1.csv"
            target.parent.mkdir()
            write_csv(target, GT_FIELDS, [{"run_id": "lab-record"}])
            original = target.read_bytes()
            with self.assertRaisesRegex(ValueError, "non-fixture Ground Truth"):
                replay_fixtures(DEFAULT_DATA_FILE, destination)
            self.assertEqual(target.read_bytes(), original)

    def test_fixture_markers_do_not_count_as_lab_evidence(self):
        row = {"scenario": "brute_force", "label": "attack", "path": "", "in_lab": "True"}
        fixture = {**row, "run_id": "fixture-replay-brute_force"}
        recorded = {**row, "run_id": "recorded-brute-force"}
        events = [{"run_id": fixture["run_id"], "affected_account": "fixture-account"}]
        report = coverage([([fixture, recorded], events), ([fixture], events)])
        brute_force = next(item for item in report["scenarios"] if item["scenario"] == "brute_force")
        self.assertEqual(brute_force["fixture_runs"], 1)
        self.assertEqual(brute_force["recorded_runs"], 1)
        self.assertEqual(brute_force["lab_marked_runs"], 1)
        self.assertEqual(brute_force["lab_marked_runs_with_impact"], 0)
