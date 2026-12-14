"""Build the Data & AI comparison tables from the offline Cyber CSV export."""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, stdev
from tempfile import TemporaryDirectory

DATA = Path(__file__).resolve().parent.parent
SESSION = "Digital_Twin_Session_Features.csv"
METRICS = ("n_events", "n_unique_ports", "latency_mean", "latency_std", "latency_max",
           "port_min", "port_max", "port_gap_mean", "duration_s", "event_rate")
SIGNALS = ("auth_errors", "application_errors", "permission_changes", "peer_changes", "connection_errors")
CATEGORIES = {"benign", "port_scanning", "brute_force", "web_exploitation",
              "privilege_escalation", "lateral_movement"}


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        yield from csv.DictReader(file)


def save(path, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def summarize(events):
    ports = sorted({int(row["port"]) for row in events})
    latencies = [float(row["latency_ms"]) for row in events if row["latency_ms"]]
    times = [datetime.fromisoformat(row["timestamp_utc"]) for row in events]
    duration = (max(times) - min(times)).total_seconds()
    return dict(n_events=len(events), n_unique_ports=len(ports),
                latency_mean=mean(latencies) if latencies else None,
                latency_std=stdev(latencies) if len(latencies) > 1 else (0 if latencies else None),
                latency_max=max(latencies, default=None), port_min=min(ports), port_max=max(ports),
                port_gap_mean=(ports[-1] - ports[0]) / max(1, len(ports) - 1),
                duration_s=duration, event_rate=len(events) / max(duration, 1))


def build(source, destination):
    core = list(read(DATA / "Core data" / SESSION))
    selected = list(read(DATA / "Feature Selection" / SESSION))
    if len(core) != len(selected) or any(a[k] != b[k] for a, b in zip(core, selected) for k in b):
        raise ValueError("Recheck the session projection after changes to Data & AI")
    metrics, labels, context = [], [], []
    for row in core:
        key = "core:" + row["session_id"]
        metrics.append({"sample_id": key, **{k: row[k] for k in METRICS}})
        labels.append(dict(sample_id=key, source="data_ai_core", unit="session", scenario=row["scenario"],
                           label=row["label"], split="unassigned", in_lab=""))
    runs = list(read(source / "runs.csv"))
    grouped = defaultdict(list)
    for event in read(source / "events.csv"):
        grouped[event["run_id"]].append(event)
    if set(grouped) != {run["run_id"] for run in runs}:
        raise ValueError("Unmatched event or run IDs")
    for run in runs:
        key = "cyber:" + run["run_id"]
        scenario = "benign" if run["scenario"] == "benign_traffic" else run["scenario"]
        label = int(scenario != "benign")
        if (scenario not in CATEGORIES or run["label"] != ("attack" if label else "benign")
                or run["source_kind"] != "synthetic_offline" or run["in_lab"] != "false"
                or run["split"] not in {"train", "validation", "test"}):
            raise ValueError(f"Unexpected provenance or label for {key}")
        events = grouped[run["run_id"]]
        if sorted(int(e["event_index"]) for e in events) != list(range(1, int(run["event_count"]) + 1)):
            raise ValueError(f"Missing or repeated event in {key}")
        metrics.append({"sample_id": key, **summarize(events)})
        labels.append(dict(sample_id=key, source=run["source_kind"], unit="run", scenario=scenario,
                           label=label, split=run["split"], in_lab="false"))
        context.append(dict(sample_id=key, policy=run["policy"], workload=run["workload"],
                            denied_count=sum(e["policy_decision"] == "DENY" for e in events),
                            latency_samples=sum(bool(e["latency_ms"]) for e in events),
                            total_bytes=sum(int(e["bytes"]) for e in events),
                            **{k: sum(int(e[k]) for e in events) for k in SIGNALS}))
    if len({r["sample_id"] for r in labels}) != len(labels):
        raise ValueError("Duplicate sample IDs")
    counts = Counter((r["source"], r["unit"], r["scenario"], r["split"]) for r in labels)
    with TemporaryDirectory(dir=destination.parent) as folder:
        stage = Path(folder) / "tables"
        stage.mkdir()
        save(stage / "features.csv", metrics)
        save(stage / "labels.csv", labels)
        save(stage / "cyber_context.csv", context)
        save(stage / "inventory.csv", [dict(source=s, unit=u, scenario=c, split=p, rows=n)
                                       for (s, u, c, p), n in sorted(counts.items())])
        if destination.exists():
            raise FileExistsError(destination)
        stage.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    build(args.source, args.destination)
