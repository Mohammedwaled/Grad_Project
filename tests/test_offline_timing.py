import sys
import unittest
from pathlib import Path
from random import Random

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from offline_timing import DEADLINE, Timing, timing_summary
from scenario_benchmark import EPOCH, generate_run

FLOW = dict(source="a", target="b", protocol="TCP", port=443, status="ALLOW")


class TimingTests(unittest.TestCase):
    def test_denial_has_only_policy_time(self):
        t = Timing("unit", 1)
        event = t.sample(dict(FLOW, status="DENY"), "https", EPOCH, 0, None)
        self.assertEqual(event["latency_status"], "denied")
        self.assertEqual(event["elapsed_ms"], event["policy_decision_ms"])
        self.assertIsNone(event["latency_ms"])
        self.assertIsNone(event["packet_loss_rate"])
        self.assertIsNone(timing_summary([event])["mean_network_latency_ms"])

    def test_deadline_does_not_invent_response_or_change_jitter_baseline(self):
        t = Timing("unit", 1)
        a, timeout, b = [t.sample(FLOW, "https", EPOCH, 1000, x) for x in (3, 1000, 6)]
        self.assertEqual(timeout["timeout_flag"], 1)
        self.assertEqual(timeout["elapsed_ms"], DEADLINE)
        self.assertIsNone(timeout["latency_ms"])
        self.assertIsNone(a["jitter_ms"])
        self.assertAlmostEqual(b["jitter_ms"], abs(b["network_latency_ms"] - a["network_latency_ms"]))
        self.assertIsNone(t.sample(dict(FLOW, source="c"), "https", EPOCH, 1000, 5)["jitter_ms"])

    def test_repeatable_and_independent_of_scenario_label(self):
        def example(scenario):
            return generate_run(Random(42), "demo", EPOCH, [(FLOW, "https")], "busy", scenario, 60)
        events, features = example("benign_traffic")
        self.assertEqual((events, features), example("benign_traffic"))
        self.assertEqual([e["elapsed_ms"] for e in events],
                         [e["elapsed_ms"] for e in example("brute_force")[0]])
        self.assertEqual(features["latency_samples"] + features["timeout_count"], 60)
        for e in events:
            if e["latency_status"] == "response":
                self.assertAlmostEqual(e["latency_ms"], e["network_latency_ms"] +
                                       e["processing_time_ms"] + e["policy_decision_ms"])
