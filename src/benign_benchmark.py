"""Generate an offline, benign CSV workload for testing the Data pipeline."""

import argparse
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random
from shutil import copyfile
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from analysis.firewall_reachability import analyze_network
from cyber_handoff import OUTPUTS, load_network, write_csv
from data_team_export import BENCHMARK_PREFIX, BENCHMARK_REASON, export_data_team
from log_schema import EVENT_FIELDS, GT_FIELDS, PROJECT_DIR
from offline_timing import FIELDS, Timing


POLICIES = ("baseline", "restricted")
WORKLOADS = {"quiet": (0.52, 0.7), "steady": (0.37, 1.0), "busy": (0.23, 1.5)}
SPLITS = ("train",) * 8 + ("validation",) * 2 + ("test",) * 2
EPOCH = datetime(2026, 1, 5, tzinfo=timezone.utc)
MANIFEST_FIELDS = ("run_id", "network_profile", "policy_version", "workload", "capture_source", "split")
PLAN_FIELDS = (
    "planned_run_id", "network_profile", "policy_version", "workload", "planned_minutes", "status",
    "actual_capture_id", "started_at_utc", "ended_at_utc", "evidence_ref",
)


def configured_flows(config):
    services = {(device["id"], service["port"], service["protocol"]): service["name"]
                for device in config["devices"] for service in device["services"]}
    flows = []
    for link in analyze_network(config)["results"]:
        if link["status"] not in {"ALLOW", "DENY"}:
            raise ValueError(f"Invalid configured connection in {config['network_name']}")
        service = services[link["target"], link["port"], link["protocol"]]
        flows.append((link, service))
    return flows


def synthetic_run(config, flows, seed, policy, workload, split, size, timing_writer=None):
    rng = Random(seed)
    gap, volume = WORKLOADS[workload]
    weights = [rng.uniform(0.6, 1.5) * (0.35 if service == "metrics" else 1.0) for _, service in flows]
    selected = rng.choices(flows, weights, k=size)
    start = EPOCH + timedelta(minutes=30 * seed)
    timestamp = start
    run_id = f"{BENCHMARK_PREFIX}{policy}-{workload}-{seed:03d}"
    metadata = {"run_id": run_id, "scenario": "benign_traffic", "label": "benign", "success": True, "seed": seed}
    events = []
    timing = Timing(run_id, volume)
    for index, (link, service) in enumerate(selected, 1):
        timestamp += timedelta(seconds=max(0.002, rng.expovariate(1 / gap)))
        allowed = link["status"] == "ALLOW"
        base = rng.lognormvariate(1.7, 0.5) * volume if allowed else None
        typical_bytes = {"dns": 160, "https": 2300, "app-http": 1600, "sql": 900, "metrics": 500}[service]
        byte_count = min(100_000, round(typical_bytes * rng.lognormvariate(0, 0.7))) if allowed else 0
        details = timing.sample(link, service, timestamp, byte_count, base)
        latency = details["latency_ms"]
        if timing_writer is not None:
            timing_writer.writerow(dict(run_id=run_id, event_index=index, **details))
        event = dict.fromkeys(EVENT_FIELDS, "")
        event.update(metadata, timestamp=timestamp.isoformat(), source=link["source"], target=link["target"],
                     protocol=link["protocol"], port=link["port"], service=service,
                     state="allowed" if allowed else "denied", latency_ms=latency, bytes=byte_count)
        events.append(event)
    run = dict.fromkeys(GT_FIELDS, "")
    run.update(metadata, reason=BENCHMARK_REASON, privilege_level="none", in_lab=False,
               started_at=start.isoformat(), ended_at=timestamp.isoformat())
    manifest = {"run_id": run_id, "network_profile": config["network_name"], "policy_version": policy,
                "workload": workload, "capture_source": "synthetic_offline", "split": split}
    return run, events, manifest


def capture_plan():
    settings = [("existing", "current", "steady")] * 5
    settings += [("expanded", policy, workload) for policy in POLICIES for workload in WORKLOADS for _ in range(4)]
    settings.append(("expanded", "restricted", "busy"))
    for index, (network, policy, workload) in enumerate(settings, start=1):
        yield {"planned_run_id": f"lab-plan-{index:03d}", "network_profile": network, "policy_version": policy,
               "workload": workload, "planned_minutes": 20, "status": "planned"}


def build_benchmark(destination, events_per_run):
    if destination.exists():
        raise ValueError(f"Benchmark already exists: {destination}. Choose a new --out.")
    if not 1 <= events_per_run <= 10_000:
        raise ValueError("Use between 1 and 10000 events per run")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".benign-benchmark-", dir=destination.parent) as temporary:
        staging = Path(temporary) / "batch"
        raw = staging / "raw"
        (raw / "ground_truth").mkdir(parents=True)
        (raw / "benign").mkdir()
        runs, manifest = [], []
        with (
            (raw / "benign" / "benchmark_events.csv").open("w", encoding="utf-8", newline="") as file,
            (staging / "timing.csv").open("w", encoding="utf-8", newline="") as sidecar,
        ):
            timing_writer = csv.DictWriter(sidecar, fieldnames=("run_id", "event_index", "latency_ms", *FIELDS))
            timing_writer.writeheader()
            writer = csv.DictWriter(file, fieldnames=EVENT_FIELDS)
            writer.writeheader()
            for policy in POLICIES:
                model = PROJECT_DIR / "config" / "lab" / f"{policy}.json"
                config = load_network(model)
                flows = configured_flows(config)
                for workload in WORKLOADS:
                    for split in SPLITS:
                        run, events, meta = synthetic_run(config, flows, len(runs) + 1, policy, workload, split,
                                                          events_per_run, timing_writer)
                        runs.append(run)
                        manifest.append(meta)
                        writer.writerows(events)
        write_csv(raw / "ground_truth" / "ground_truth_v1.csv", GT_FIELDS, runs)
        handoff = staging / "handoff"
        totals = export_data_team([raw], handoff)
        (staging / "timing.csv").rename(handoff / "timing.csv")
        write_csv(handoff / "benchmark_manifest.csv", MANIFEST_FIELDS, manifest)
        write_csv(handoff / "lab_capture_plan.csv", PLAN_FIELDS, capture_plan())
        copyfile(PROJECT_DIR / "docs" / "lab_data_plan.md", handoff / "lab_data_plan.md")
        models = handoff / "network_models"
        models.mkdir()
        for policy in POLICIES:
            copyfile(PROJECT_DIR / "config" / "lab" / f"{policy}.json", models / f"{policy}.json")
        copyfile(PROJECT_DIR / "config" / "network.schema.json", handoff / "network.schema.json")
        with ZipFile(staging / "data_team_benchmark.zip", "w", compression=ZIP_DEFLATED) as bundle:
            for path in sorted(handoff.rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(handoff))
        staging.rename(destination)
    return totals["synthetic_benchmark"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUTPUTS / "lab_data_scale")
    parser.add_argument("--events-per-run", type=int, default=2500)
    args = parser.parse_args()
    try:
        runs, events = build_benchmark(args.out, args.events_per_run)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Benchmark failed: {error}\n")
    print(f"Synthetic benign benchmark: {runs} runs, {events} events in {args.out}")


if __name__ == "__main__":
    main()
