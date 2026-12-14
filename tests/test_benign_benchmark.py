import csv
import sys
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from benign_benchmark import build_benchmark, configured_flows
from cyber_handoff import load_network
from log_schema import PROJECT_DIR


class BenignBenchmarkTests(unittest.TestCase):
    def test_profiles_change_one_policy_decision(self):
        root = PROJECT_DIR / "config" / "lab"
        baseline, restricted = [configured_flows(load_network(root / f"{name}.json"))
                                for name in ("baseline", "restricted")]
        changes = [(before["source"], before["target"], before["status"], after["status"])
                   for (before, _), (after, _) in zip(baseline, restricted, strict=True)
                   if before["status"] != after["status"]]
        self.assertEqual(changes, [("ws-02", "metrics-01", "ALLOW", "DENY")])

    def test_small_benchmark_has_disjoint_run_splits_and_no_lab_rows(self):
        with TemporaryDirectory() as directory:
            batch = Path(directory) / "batch"
            self.assertEqual(build_benchmark(batch, events_per_run=2), (72, 144))
            with ZipFile(batch / "data_team_benchmark.zip") as bundle:
                manifest = list(csv.DictReader(bundle.read("benchmark_manifest.csv").decode().splitlines()))
                self.assertEqual(len({row["run_id"] for row in manifest}), 72)
                self.assertEqual(Counter(row["split"] for row in manifest),
                                 {"train": 48, "validation": 12, "test": 12})
                self.assertEqual(len(bundle.read("lab_marked/runs.csv").splitlines()), 1)
                self.assertIn("network.schema.json", bundle.namelist())


if __name__ == "__main__":
    unittest.main()
