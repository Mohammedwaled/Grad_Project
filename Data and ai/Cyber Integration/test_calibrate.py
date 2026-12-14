import unittest
from collections import Counter
from itertools import groupby, zip_longest
from statistics import mean, median, stdev

from calibrate import ROOT, read

OUT = ROOT / "calibrated"


class TestExport(unittest.TestCase):
    def test_lineage_and_features(self):
        runs = {r["run_id"]: r for r in read(ROOT / "raw/runs.csv")}
        raw = read(ROOT / "raw/events.csv")
        groups = groupby(read(OUT / "events.csv"), lambda e: e["sample_id"])
        seen = set()
        for x, y, (key, rows) in zip_longest(read(OUT / "features.csv"), read(OUT / "labels.csv"), groups):
            self.assertEqual(key, x["sample_id"])
            self.assertEqual(key, y["sample_id"])
            self.assertNotIn(key, seen)
            seen.add(key)
            run = runs[y["run_id"]]
            self.assertEqual(run["split"], y["split"])
            self.assertEqual(run["scenario"].replace("benign_traffic", "benign"), y["scenario"])
            self.assertEqual(int(y["label"]), int(run["label"] == "attack"))
            block = list(rows)
            for e in block:
                orig = next(raw)
                self.assertEqual((orig["run_id"], orig["event_index"]), (y["run_id"], e["event_index"]))
                self.assertEqual(bool(orig["latency_ms"]), bool(e["latency_ms"]))
            ports = set(int(e["port"]) for e in block)
            ts = [float(e["offset_s"]) for e in block]
            self.assertEqual(ts, sorted(ts))
            self.assertEqual(ts[0], 0)
            values = [float(e["latency_ms"]) for e in block if e["latency_ms"]]
            self.assertEqual(len(values), int(y["latency_samples"]))
            self.assertEqual(len(block), int(x["n_events"]))
            self.assertEqual(len(ports), int(x["n_unique_ports"]))
            self.assertEqual((min(ports), max(ports)), (int(x["port_min"]), int(x["port_max"])))
            self.assertAlmostEqual(ts[-1], float(x["duration_s"]))
            self.assertAlmostEqual(len(block)/max(1, ts[-1]), float(x["event_rate"]))
            if values:
                self.assertGreater(min(values), 0)
                self.assertAlmostEqual(mean(values), float(x["latency_mean"]))
                self.assertAlmostEqual(max(values), float(x["latency_max"]))
                self.assertAlmostEqual(stdev(values) if len(values)>1 else 0, float(x["latency_std"]))
            else:
                self.assertEqual(x["latency_mean"], "")
        self.assertIsNone(next(raw, None))

    def test_balance_and_fallback(self):
        train = {y["sample_id"]: y for y in read(OUT / "labels.csv") if y["split"] == "train"}
        weights = list(read(OUT / "train_weights.csv"))
        self.assertCountEqual([r["sample_id"] for r in weights], list(train))
        for field, task, k in [("label", "binary", 2), ("scenario", "multiclass", 6)]:
            totals = Counter()
            for w in weights:
                totals[train[w["sample_id"]][field]] += float(w[task])
            self.assertEqual(len(totals), k)
            for total in totals.values():
                self.assertAlmostEqual(total, len(train)/k, places=5)
        rows = list(read(OUT / "features.csv"))
        fill = list(read(OUT / "latency_fallback.csv"))
        self.assertCountEqual([x["sample_id"] for x in rows if not x["latency_mean"]],
                              [x["sample_id"] for x in fill])
        for k in ("latency_mean", "latency_std", "latency_max"):
            expected = median(float(x[k]) for x in rows if x["sample_id"] in train and x[k])
            self.assertEqual({float(x[k]) for x in fill}, {expected})
