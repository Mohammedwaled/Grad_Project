"""Package existing Cyber records as CSV tables for offline data analysis."""

import argparse
import csv
import math
from collections import Counter, defaultdict
from datetime import timezone
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from cyber_handoff import IMPACT_FIELDS, OUTPUTS, validated_run_data, write_csv
from cyber_scenarios import REPLAY_DIR, REPLAY_PREFIX, SCENARIOS
from log_schema import PROJECT_DIR
from validate_ground_truth import parse_timestamp


SOURCE_KINDS = ("lab_marked", "recorded_unverified", "fixtures", "synthetic_benchmark")
COVERAGE_STATUS = ("lab_marked", "recorded_only", "fixture_only", "benchmark_only")
BENCHMARK_PREFIX = "synthetic-benign-"
BENCHMARK_REASON = "synthetic_benign_benchmark"
ATTACK_FIELDS = (
    "scenario", "lab_runs", "lab_events", "lab_utc_days", "lab_runs_with_impact",
    "unverified_runs", "unverified_events", "fixture_runs", "fixture_events",
    "pilot_run_target", "pilot_runs_remaining",
)
EXPECTED_SCENARIOS = (*SCENARIOS, "benign_traffic")
RUN_FIELDS = (
    "run_id", "scenario", "label", "source_kind", "in_lab", "technique_id", "tactic_id",
    "started_at_utc", "ended_at_utc", "run_success", "event_count", "has_recorded_path",
    "has_explicit_impact",
)
EVENT_FIELDS = (
    "run_id", "event_index", "timestamp_utc", "protocol", "port", "latency_ms", "bytes",
    "state", "has_explicit_impact",
)
FEATURE_FIELDS = (
    "run_id", "event_count", "unique_ports", "unique_protocols", "observed_duration_seconds",
    "latency_samples", "mean_latency_ms", "byte_samples", "total_bytes",
)
COVERAGE_FIELDS = (
    "scenario", "evidence_status", "lab_marked_runs", "lab_marked_events", "lab_marked_runs_with_path",
    "lab_marked_runs_with_impact", "recorded_unverified_runs", "fixture_runs", "synthetic_benchmark_runs",
)


def classify_run(row):
    marker = row["in_lab"].strip().lower()
    if marker not in {"true", "false", ""}:
        raise ValueError(f"{row['run_id']}: invalid in_lab marker")
    if row["run_id"].startswith(BENCHMARK_PREFIX) or row["reason"].strip() == BENCHMARK_REASON:
        if marker == "true" or row["label"] != "benign":
            raise ValueError(f"{row['run_id']}: benchmarks must be benign and cannot be marked in_lab")
        return "synthetic_benchmark", marker
    is_fixture = row["run_id"].startswith(REPLAY_PREFIX) or row["reason"].strip() == "fixture_replay"
    if is_fixture:
        if marker == "true":
            raise ValueError(f"{row['run_id']}: a fixture cannot be marked in_lab")
        return "fixtures", marker
    return ("lab_marked" if marker == "true" else "recorded_unverified"), marker


def normalize_event(event, index, timestamp):
    try:
        port = int(event["port"]) if event["port"].strip() else None
        latency = float(event["latency_ms"]) if event["latency_ms"].strip() else None
        byte_count = int(event["bytes"]) if event["bytes"].strip() else None
        if (port is not None and not 0 <= port <= 65535
                or latency is not None and (not math.isfinite(latency) or latency < 0)
                or byte_count is not None and byte_count < 0):
            raise ValueError("port, latency or bytes is out of range")
    except ValueError as error:
        raise ValueError(f"{event['run_id']} event {index}: {error}") from error
    return {
        "run_id": event["run_id"], "event_index": index, "timestamp_utc": timestamp.isoformat(),
        "protocol": event["protocol"].strip().upper(), "port": port, "latency_ms": latency,
        "bytes": byte_count, "state": event["state"].strip(),
        "has_explicit_impact": str(any(event.get(field, "").strip() for field in IMPACT_FIELDS)).lower(),
    }


def summarize_events(run_id, events, duration):
    latencies = [row["latency_ms"] for row in events if row["latency_ms"] is not None]
    byte_counts = [row["bytes"] for row in events if row["bytes"] is not None]
    return {
        "run_id": run_id, "event_count": len(events),
        "unique_ports": len({row["port"] for row in events if row["port"] is not None}),
        "unique_protocols": len({row["protocol"] for row in events if row["protocol"]}),
        "observed_duration_seconds": duration, "latency_samples": len(latencies),
        "mean_latency_ms": round(math.fsum(latencies) / len(latencies), 6) if latencies else None,
        "byte_samples": len(byte_counts), "total_bytes": sum(byte_counts) if byte_counts else None,
    }


def collect_tables(sources):
    tables = {kind: {"runs": [], "events": [], "run_features": []} for kind in SOURCE_KINDS}
    seen = set()
    for source in sources:
        runs, events = validated_run_data(source)
        by_run = defaultdict(list)
        for event in events:
            by_run[event["run_id"]].append((parse_timestamp(event["timestamp"]).astimezone(timezone.utc), event))
        for row in runs:
            run_id = row["run_id"]
            if run_id in seen:
                raise ValueError(f"Duplicate run_id across sources: {run_id}. Export each run once.")
            seen.add(run_id)
            kind, marker = classify_run(row)
            timed = sorted(by_run[run_id], key=lambda item: item[0])
            observed = [normalize_event(event, index, timestamp)
                        for index, (timestamp, event) in enumerate(timed, start=1)]
            run = {key: row[key] for key in ("run_id", "scenario", "label", "technique_id", "tactic_id")}
            run.update(
                source_kind=kind, in_lab=marker,
                started_at_utc=parse_timestamp(row["started_at"]).astimezone(timezone.utc).isoformat(),
                ended_at_utc=parse_timestamp(row["ended_at"]).astimezone(timezone.utc).isoformat(),
                run_success=row["success"].lower(), event_count=len(observed),
                has_recorded_path=str(bool(row["path"].strip())).lower(),
                has_explicit_impact=str(any(event["has_explicit_impact"] == "true" for event in observed)).lower(),
            )
            tables[kind]["runs"].append(run)
            tables[kind]["events"].extend(observed)
            duration = (timed[-1][0] - timed[0][0]).total_seconds()
            tables[kind]["run_features"].append(summarize_events(run_id, observed, duration))

    for group in tables.values():
        group["runs"].sort(key=lambda row: row["run_id"])
        group["events"].sort(key=lambda row: (row["run_id"], row["event_index"]))
        group["run_features"].sort(key=lambda row: row["run_id"])
    return tables


def coverage_rows(tables):
    groups = defaultdict(list)
    for kind in SOURCE_KINDS:
        for run in tables[kind]["runs"]:
            groups[run["scenario"]].append(run)
    scenarios = (*EXPECTED_SCENARIOS, *sorted(groups.keys() - set(EXPECTED_SCENARIOS)))
    for scenario in scenarios:
        runs = groups[scenario]
        counts = Counter(run["source_kind"] for run in runs)
        lab = [run for run in runs if run["source_kind"] == "lab_marked"]
        status = next((status for kind, status in zip(SOURCE_KINDS, COVERAGE_STATUS)
                       if counts[kind]), "no_records")
        yield {
            "scenario": scenario, "evidence_status": status, "lab_marked_runs": counts["lab_marked"],
            "lab_marked_events": sum(run["event_count"] for run in lab),
            "lab_marked_runs_with_path": sum(run["has_recorded_path"] == "true" for run in lab),
            "lab_marked_runs_with_impact": sum(run["has_explicit_impact"] == "true" for run in lab),
            "recorded_unverified_runs": counts["recorded_unverified"], "fixture_runs": counts["fixtures"],
            "synthetic_benchmark_runs": counts["synthetic_benchmark"],
        }


def attack_coverage(tables, pilot_target=30):
    groups = defaultdict(list)
    for kind in SOURCE_KINDS:
        for run in tables[kind]["runs"]:
            if run["label"] == "attack":
                groups[run["scenario"]].append(run)
    for scenario in (*SCENARIOS, *sorted(groups.keys() - set(SCENARIOS))):
        runs = groups[scenario]
        lab = [row for row in runs if row["source_kind"] == "lab_marked"]
        summary = {
            "scenario": scenario,
            "lab_utc_days": len({row["started_at_utc"][:10] for row in lab}),
            "lab_runs_with_impact": sum(row["has_explicit_impact"] == "true" for row in lab),
            "pilot_run_target": pilot_target,
            "pilot_runs_remaining": max(0, pilot_target - len(lab)),
        }
        for kind, prefix in (("lab_marked", "lab"), ("recorded_unverified", "unverified"), ("fixtures", "fixture")):
            subset = [row for row in runs if row["source_kind"] == kind]
            summary[prefix + "_runs"] = len(subset)
            summary[prefix + "_events"] = sum(row["event_count"] for row in subset)
        yield summary


def export_data_team(sources, destination):
    sources = list(dict.fromkeys(path.resolve() for path in sources))
    if not sources:
        raise ValueError("No Ground Truth inputs found. Pass --source with an existing outputs folder.")
    if destination.exists():
        raise ValueError(f"Snapshot already exists: {destination}. Use --out for a new folder.")
    tables = collect_tables(sources)
    destination.parent.mkdir(parents=True, exist_ok=True)
    schemas = {"runs": RUN_FIELDS, "events": EVENT_FIELDS, "run_features": FEATURE_FIELDS}
    with TemporaryDirectory(prefix=".data-team-", dir=destination.parent) as temporary:
        staging = Path(temporary) / "snapshot"
        staging.mkdir()
        for kind, group in tables.items():
            folder = staging / kind
            folder.mkdir()
            for table, columns in schemas.items():
                write_csv(folder / f"{table}.csv", columns, group[table])
        write_csv(staging / "coverage.csv", COVERAGE_FIELDS, coverage_rows(tables))
        write_csv(staging / "attack_coverage.csv", ATTACK_FIELDS, attack_coverage(tables))
        copyfile(PROJECT_DIR / "docs" / "data_team_handoff.md", staging / "README.md")
        staging.rename(destination)
    return {kind: (len(group["runs"]), len(group["events"])) for kind, group in tables.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, action="append", help="existing run output folder; repeat as needed")
    parser.add_argument("--out", type=Path, default=OUTPUTS / "data_team", help="new directory for the CSV snapshot")
    args = parser.parse_args()
    sources = args.source if args.source is not None else [
        path for path in (OUTPUTS, REPLAY_DIR) if (path / "ground_truth" / "ground_truth_v1.csv").is_file()
    ]
    try:
        counts = export_data_team(sources, args.out)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Data handoff failed: {error}\n")
    print(f"Data handoff saved to {args.out}")
    for kind, (runs, events) in counts.items():
        print(f"  {kind}: {runs} runs, {events} events")


if __name__ == "__main__":
    main()
