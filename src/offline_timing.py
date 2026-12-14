"""Offline timing proxies in milliseconds. Parameters are illustrative, not measurements."""
from random import Random
from statistics import fmean

FIELDS = ("network_latency_ms", "processing_time_ms", "policy_decision_ms", "response_time_ms",
          "elapsed_ms", "jitter_ms", "packet_loss_rate", "timeout_flag", "latency_status",
          "measurement_source")
MEANS = ("network_latency_ms", "processing_time_ms", "policy_decision_ms", "elapsed_ms",
         "jitter_ms", "packet_loss_rate")
SUMMARY = ("denied_count", "timeout_count", *("mean_" + k for k in MEANS))
SERVICE_COST = {"dns": 0.45, "https": 2.5, "sql": 3.1, "app-http": 2.9, "metrics": 1.3}
DEADLINE = 100.0


class Timing:
    """One state per run. Class and split are deliberately absent."""

    def __init__(self, key, load):
        self.rng = Random("timing-v3/" + key)
        self.load = load
        self.pressure = 1.0
        self.previous = {}
        self.cost = {}

    def sample(self, flow, service, timestamp, size, base):
        rng = self.rng
        peak = 1.12 if 9 <= timestamp.hour < 17 else 0.94
        self.pressure = 0.85 * self.pressure + 0.15 * rng.lognormvariate(-0.08, 0.4)
        demand = self.load * peak * self.pressure
        policy = round(0.25 * demand * rng.lognormvariate(0, 0.25), 3)
        result = dict.fromkeys(FIELDS)
        result.update(measurement_source="synthetic_offline", policy_decision_ms=policy,
                      latency_ms=None, timeout_flag=0)
        if flow["status"] == "DENY":
            result.update(latency_status="denied", elapsed_ms=policy)
            return result
        if flow["status"] != "ALLOW" or base is None:
            raise ValueError("Expected a permitted flow with a delay draw")
        target = flow["target"]
        if target not in self.cost:
            self.cost[target] = rng.uniform(0.85, 1.15)
        loss = round(min(0.1, 0.002 * demand ** 2), 6)
        # Simulated link loss probability, not a measured fraction of packets.
        result["packet_loss_rate"] = loss
        network = round(base * self.pressure * peak * 0.85 + size * 8 / 100000, 3)
        processing = round(SERVICE_COST[service] * self.cost[target] * demand
                           * rng.lognormvariate(0, 0.3), 3)
        total = round(network + processing + policy, 3)
        if rng.random() < loss or total >= DEADLINE:
            result.update(latency_status="timeout", elapsed_ms=DEADLINE, timeout_flag=1)
            return result
        key = (flow["source"], target, flow["protocol"], flow["port"])
        if key in self.previous:
            result["jitter_ms"] = round(abs(network - self.previous[key]), 3)
        self.previous[key] = network
        result.update(latency_status="response", network_latency_ms=network,
                      processing_time_ms=processing, latency_ms=total,
                      response_time_ms=total, elapsed_ms=total)
        return result


def timing_summary(events):
    stats = dict(denied_count=sum(e["latency_status"] == "denied" for e in events),
                 timeout_count=sum(e["timeout_flag"] for e in events))
    for field in MEANS:
        data = [e[field] for e in events if e[field] is not None]
        stats["mean_" + field] = round(fmean(data), 6) if data else None
    return stats
