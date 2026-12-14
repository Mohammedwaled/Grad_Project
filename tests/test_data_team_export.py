import csv
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cyber_handoff import write_csv
from data_team_export import export_data_team
from log_schema import EVENT_FIELDS, GT_FIELDS


def write_source(source, run_id, marker, scenario="benign_traffic"):
    (source / "ground_truth").mkdir(parents=True)
    (source / "benign").mkdir()
    metadata = {"run_id": run_id, "scenario": scenario, "label": "benign", "success": "True", "seed": "0"}
    run = dict.fromkeys(GT_FIELDS, "")
    run.update(metadata, in_lab=marker, path="saved path", privilege_level="none",
               started_at="2026-01-01T02:00:00+02:00", ended_at="2026-01-01T02:00:04+02:00")
    event = dict.fromkeys(EVENT_FIELDS, "")
    event.update(metadata, protocol="tcp", port="443", state="observed")
    write_csv(source / "ground_truth" / "ground_truth_v1.csv", GT_FIELDS, [run])
    write_csv(source / "benign" / "events.csv", (*EVENT_FIELDS, "affected_service"), [
        {**event, "timestamp": "2026-01-01T02:00:04+02:00", "affected_service": "fixture-service"},
        {**event, "timestamp": "2026-01-01T02:00:01+02:00", "latency_ms": "0", "bytes": "0"},
    ])


def read_rows(path):
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


class DataTeamExportTests(unittest.TestCase):
    def test_partitions_provenance_and_keeps_features_joinable(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            sources = [root / name for name in ("lab", "recorded", "synthetic")]
            write_source(sources[0], "lab-1", "TRUE")
            write_source(sources[1], "recorded-1", "")
            write_source(sources[2], "fixture-replay-1", "False", "brute_force")
            snapshot = root / "snapshot"
            self.assertEqual(export_data_team(sources, snapshot), {
                "lab_marked": (1, 2), "recorded_unverified": (1, 2), "fixtures": (1, 2),
                "synthetic_benchmark": (0, 0),
            })
            coverage = {row["scenario"]: row for row in read_rows(snapshot / "coverage.csv")}
            self.assertEqual(coverage["benign_traffic"]["lab_marked_runs_with_impact"], "1")
            self.assertEqual(coverage["brute_force"]["evidence_status"], "fixture_only")
            self.assertEqual(coverage["port_scanning"]["evidence_status"], "no_records")
            attacks = read_rows(snapshot / "attack_coverage.csv")
            self.assertEqual(len(attacks), 5)
            self.assertTrue(all(row["lab_events"] == "0" and row["pilot_runs_remaining"] == "30"
                                for row in attacks))
            lab = snapshot / "lab_marked"
            events = read_rows(lab / "events.csv")
            self.assertEqual(events[0]["timestamp_utc"], "2026-01-01T00:00:01+00:00")
            self.assertEqual(events[1]["latency_ms"], "")
            features, = read_rows(lab / "run_features.csv")
            self.assertEqual(features["run_id"], events[0]["run_id"])
            self.assertEqual(features["byte_samples"], "1")
            self.assertEqual(features["total_bytes"], "0")
            self.assertEqual(features["observed_duration_seconds"], "3.0")
            self.assertNotIn("run_success", features)
            self.assertEqual(read_rows(snapshot / "recorded_unverified" / "runs.csv")[0]["in_lab"], "")
            with self.assertRaisesRegex(ValueError, "Snapshot already exists"):
                export_data_team(sources, snapshot)

    def test_rejects_duplicate_run_ids_and_fixtures_marked_as_lab(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write_source(root / "first", "recorded-1", "False")
            write_source(root / "second", "recorded-1", "True")
            write_source(root / "fixture", "fixture-replay-1", "True")
            write_source(root / "benchmark", "synthetic-benign-1", "True")
            snapshot = root / "snapshot"
            with self.assertRaisesRegex(ValueError, "Duplicate run_id"):
                export_data_team([root / "first", root / "second"], snapshot)
            with self.assertRaisesRegex(ValueError, "a fixture cannot be marked in_lab"):
                export_data_team([root / "fixture"], snapshot)
            with self.assertRaisesRegex(ValueError, "benchmarks must be benign and cannot be marked in_lab"):
                export_data_team([root / "benchmark"], snapshot)
            self.assertFalse(snapshot.exists())


if __name__ == "__main__":
    unittest.main()
