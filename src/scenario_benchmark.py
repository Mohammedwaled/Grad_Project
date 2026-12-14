"""Generate offline synthetic telemetry for testing the six-class data pipeline."""

import argparse
import csv
import hashlib
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from benign_benchmark import EPOCH, POLICIES, WORKLOADS, configured_flows
from cyber_handoff import OUTPUTS, load_network, write_csv
from cyber_scenarios import SCENARIOS
from data_team_export import FEATURE_FIELDS, summarize_events
from log_schema import PROJECT_DIR
from offline_timing import FIELDS, SUMMARY, Timing, timing_summary


# Illustrative distributions for noisy monitoring signals, not empirical estimates.
SIGNALS = ("auth_errors", "application_errors", "permission_changes", "peer_changes", "connection_errors")
PROFILES = {
    "port_scanning": (1, 1, 0, 3, 5),
    "brute_force": (5, 1, 0, 1, 2),
    "web_exploitation": (1, 5, 1, 1, 2),
    "privilege_escalation": (2, 1, 5, 1, 1),
    "lateral_movement": (2, 1, 2, 5, 1),
    "benign_traffic": (1, 1, 0, 1, 1),
}
EVENT_COLUMNS = ("run_id", "event_index", "timestamp_utc", "protocol", "port", "latency_ms", "bytes",
                 "policy_decision", *SIGNALS, *FIELDS)
LABEL_COLUMNS = ("run_id", "scenario", "label", "source_kind", "in_lab", "split", "policy", "workload",
                 "started_at_utc", "ended_at_utc", "event_count")


def generate_run(rng, run_id, start, flows, workload, scenario, size):
    gap, load = WORKLOADS[workload]
    intensity = rng.uniform(0.3, 1.5)
    noise = [rng.uniform(0.01, 0.13) for _ in SIGNALS]
    weights = [rng.uniform(0.1, 2.0) for _ in flows]
    timestamp = start
    events = []
    timing = Timing(run_id, load)
    for index, (flow, service) in enumerate(rng.choices(flows, weights, k=size), 1):
        timestamp += timedelta(seconds=rng.expovariate(1 / gap))
        allowed = flow["status"] == "ALLOW"
        # Retain the original draw order for paired comparisons with seed 42.
        base = rng.lognormvariate(1.7, 0.55) * load if allowed else None
        row = {
            "run_id": run_id, "event_index": index, "timestamp_utc": timestamp.isoformat(),
            "protocol": flow["protocol"], "port": flow["port"], "policy_decision": flow["status"],
            "bytes": round(rng.lognormvariate(6.7, 1.0)) if allowed else 0,
        }
        row.update(timing.sample(flow, service, timestamp, row["bytes"], base))
        for signal, background, level in zip(SIGNALS, noise, PROFILES[scenario], strict=True):
            row[signal] = int(rng.random() < background + intensity * level * 0.046)
        events.append(row)
    duration = (timestamp - datetime.fromisoformat(events[0]["timestamp_utc"])).total_seconds()
    features = summarize_events(run_id, events, duration)
    features.update(timing_summary(events))
    for signal in SIGNALS:
        features[signal] = sum(event[signal] for event in events)
    return events, features


def schedule(rng):
    # Pair complementary run lengths so class sizes match without duplicating rows.
    jobs = []
    for scenario in (*SCENARIOS, "benign_traffic"):
        for split, pairs in (("train", 350), ("validation", 75), ("test", 75)):
            for pair in range(pairs):
                size = rng.randint(40, 80)
                for offset, count in enumerate((size, 120 - size)):
                    policy = POLICIES[(pair + offset) % len(POLICIES)]
                    workload = tuple(WORKLOADS)[pair % len(WORKLOADS)]
                    jobs.append((scenario, split, policy, workload, count))
    rng.shuffle(jobs)
    return jobs


def build(destination, seed):
    if destination.exists():
        raise ValueError(f"Choose a new output directory: {destination}")
    flows = {key: configured_flows(load_network(PROJECT_DIR / "config" / "lab" / f"{key}.json"))
             for key in POLICIES}
    rng = Random(seed)
    counts = Counter()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temporary:
        staging = Path(temporary) / "batch"
        tables = staging / "csv"
        tables.mkdir(parents=True)
        labels, features = [], []
        with (tables / "events.csv").open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=EVENT_COLUMNS, lineterminator="\n")
            writer.writeheader()
            for index, (scenario, split, policy, workload, size) in enumerate(schedule(rng)):
                key = f"{seed}/{index}".encode()
                run_id = hashlib.sha256(key).hexdigest()[:24]
                events, metrics = generate_run(rng, run_id, EPOCH + timedelta(minutes=5 * index),
                                               flows[policy], workload, scenario, size)
                writer.writerows(events)
                features.append(metrics)
                labels.append({
                    "run_id": run_id, "scenario": scenario, "label": "attack" if scenario in SCENARIOS else "benign",
                    "source_kind": "synthetic_offline", "in_lab": "false", "split": split, "policy": policy,
                    "workload": workload, "event_count": size, "started_at_utc": events[0]["timestamp_utc"],
                    "ended_at_utc": events[-1]["timestamp_utc"],
                })
                counts[scenario, split] += size
        write_csv(tables / "runs.csv", LABEL_COLUMNS, labels)
        write_csv(tables / "run_features.csv", (*FEATURE_FIELDS, *SIGNALS, *SUMMARY), features)
        run_counts = Counter((row["scenario"], row["split"]) for row in labels)
        write_csv(tables / "inventory.csv", ("scenario", "split", "runs", "events"), [
            dict(scenario=scenario, split=split, runs=run_counts[scenario, split], events=count)
            for (scenario, split), count in sorted(counts.items())
        ])
        train = [r for r in labels if r["split"] == "train"]
        by_class = Counter(r["scenario"] for r in train)
        binary = Counter(r["label"] for r in train)
        write_csv(tables / "train_weights.csv", ("run_id", "binary", "multiclass"), [
            dict(run_id=r["run_id"], binary=len(train)/(len(binary)*binary[r["label"]]),
                 multiclass=len(train)/(len(by_class)*by_class[r["scenario"]])) for r in train
        ])
        guide = (PROJECT_DIR / "docs" / "scenario_benchmark.md").read_text(encoding="utf-8")
        (tables / "README.md").write_text(guide + f"\nGeneration seed: {seed}\n", encoding="utf-8")
        with ZipFile(staging / "Cyber_Scenario_Benchmark.zip", "w", compression=ZIP_DEFLATED) as bundle:
            for path in sorted(tables.iterdir()):
                bundle.write(path, path.name)
        staging.rename(destination)
    print(f"{len(labels)} synthetic runs, {sum(counts.values())} observations in {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUTPUTS / "scenario_benchmark_v3")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    build(args.out, args.seed)
