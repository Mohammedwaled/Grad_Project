"""Offline session augmentation. No network access or replay."""
import argparse
import csv
import random
from collections import Counter
from datetime import datetime, timedelta, timezone
from itertools import groupby
from pathlib import Path
from statistics import mean, median
from tempfile import TemporaryDirectory

from build import DATA, SESSION, CATEGORIES, read, save, summarize

ROOT = Path(__file__).resolve().parent
EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)
# Additional synthetic service codes for unobserved interior ports.
EXTRA = {110, 143, 389, 445, 465, 587, 636, 1433, 5432, 6379, 9090}


def reference():
    rows = sorted(read(DATA / "Core data" / SESSION), key=lambda r: r["start_time"])
    cut = len(rows) * 4 // 5
    fit, audit = rows[:cut], rows[cut:]
    if max(r["end_time"] for r in fit) >= audit[0]["start_time"]:
        raise ValueError("Core split overlaps")
    return fit, audit


def partition(size, pools, burst_probability, rng):
    # Reject partitions with an incomplete tail instead of truncating sessions.
    for _ in range(1000):
        parts, left = [], size
        while left > 0:
            burst = rng.random() < burst_probability
            row = rng.choice(pools['port_scanning' if burst else 'benign'])
            parts.append(row)
            left -= int(row["n_events"])
        if left == 0:
            return parts
    raise ValueError("No complete partition for run")


def transform(events, ref, palette, rng):
    n, k = len(events), int(ref["n_unique_ports"])
    lo, hi = int(ref["port_min"]), int(ref["port_max"])
    ports = [lo]
    if k > 1:
        interior = [p for p in palette if lo < p < hi]
        ports += [hi] + rng.sample(interior, k - 2)
    ports += rng.choices(ports, k=n-k)
    rng.shuffle(ports)
    times = [datetime.fromisoformat(e["timestamp_utc"]) for e in events]
    span = (times[-1] - times[0]).total_seconds()
    duration = float(ref["duration_s"]) * rng.lognormvariate(0, 0.15)
    values = [float(e["latency_ms"]) for e in events if e["latency_ms"]]
    # Preserve within-session latency ordering.
    center = mean(values) if values else 1
    target = float(ref["latency_mean"]) * rng.lognormvariate(0, 0.12)
    for e, port, t in zip(events, ports, times):
        elapsed = duration * (t - times[0]).total_seconds() / span if span else 0
        latency = ""
        if e["latency_ms"]:
            latency = round(target * (float(e["latency_ms"]) / center) ** 0.8, 4)
        yield dict(port=port, latency_ms=latency, offset_s=round(elapsed, 6),
                   timestamp_utc=(EPOCH + timedelta(seconds=elapsed)).isoformat())


def weights(labels):
    train = [r for r in labels if r["split"] == "train"]
    counts = {k: Counter(r[k] for r in train) for k in ("label", "scenario")}
    for r in train:
        item = {"sample_id": r["sample_id"]}
        for k, name in [("label", "binary"), ("scenario", "multiclass")]:
            item[name] = len(train) / (len(counts[k]) * counts[k][r[k]])
        yield item


def metrics(view, rows):
    observed = sorted(float(r["latency_mean"]) for r in rows if r["latency_mean"] != ""
                      and r["latency_mean"] is not None)
    return dict(view=view, sessions=len(rows), events=sum(int(r["n_events"]) for r in rows),
                multi_pct=round(100 * mean(int(r["n_unique_ports"]) > 1 for r in rows), 3),
                max_ports=max(int(r["n_unique_ports"]) for r in rows),
                missing_latency=len(rows)-len(observed),
                mean_ms=round(mean(observed), 3), median_ms=round(median(observed), 3),
                p95_ms=round(observed[int(.95*(len(observed)-1))], 3),
                mean_duration_s=round(mean(float(r["duration_s"]) for r in rows), 4))


def generate(out):
    fit, audit = reference()
    pools = {s: [r for r in fit if r["scenario"] == s] for s in ("benign", "port_scanning")}
    palette = sorted(EXTRA | {int(r[k]) for r in fit for k in ("port_min", "port_max")})
    # Equal event budgets produce fewer sessions for long, high-diversity profiles.
    # Allocate the remaining burst share across all background runs.
    short, long = (mean(int(r["n_events"]) for r in pool) for pool in pools.values())
    fraction = len(pools["port_scanning"]) / len(fit)
    scan_mix = 0.85
    delta = (scan_mix - fraction) / (short + scan_mix * (long - short))
    background_mix = (5 * fraction - short * delta) / (5 + (long - short) * delta)
    if not 0 <= background_mix <= 1:
        raise ValueError("Recheck reference mix")
    runs = {r["run_id"]: r for r in read(ROOT / "raw/runs.csv")}
    features, labels = [], []
    with (out / "events.csv").open("w", newline="", encoding="utf8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["sample_id", "event_index", "offset_s", "port", "latency_ms"])
        for rid, group in groupby(read(ROOT / "raw/events.csv"), key=lambda e: e["run_id"]):
            run, raw = runs.pop(rid), list(group)
            if [int(e["event_index"]) for e in raw] != list(range(1, int(run["event_count"])+1)):
                raise ValueError(rid)
            scenario = "benign" if run["scenario"] == "benign_traffic" else run["scenario"]
            if scenario not in CATEGORIES or run["split"] not in {"train", "validation", "test"}:
                raise ValueError(run)
            rng = random.Random("offline-v2/" + rid)
            start = 0
            mix = scan_mix if scenario == "port_scanning" else background_mix
            for ref in partition(len(raw), pools, mix, rng):
                key = f"sim2:{rid}:{start+1}"
                stop = start + int(ref["n_events"])
                block = list(transform(raw[start:stop], ref, palette, rng))
                for j, e in enumerate(block, start+1):
                    writer.writerow([key, j, e["offset_s"], e["port"], e["latency_ms"]])
                features.append(dict(sample_id=key, **summarize(block)))
                labels.append(dict(sample_id=key, run_id=rid, scenario=scenario,
                                   label=int(scenario != "benign"), split=run["split"],
                                   latency_samples=sum(e["latency_ms"] != "" for e in block)))
                start = stop
    if runs:
        raise ValueError("Missing raw runs")
    save(out / "features.csv", features)
    save(out / "labels.csv", labels)
    save(out / "train_weights.csv", list(weights(labels)))
    # Keep completely unobserved sessions explicit in the primary table.
    fields = ("latency_mean", "latency_std", "latency_max")
    observed = [x for x, y in zip(features, labels) if y["split"] == "train" and y["latency_samples"]]
    fill = {k: median(x[k] for x in observed) for k in fields}
    save(out / "latency_fallback.csv", [
        dict(sample_id=x["sample_id"], **fill) for x in features if x["latency_mean"] is None
    ])
    old = [r for r in read(ROOT / "tables/features_matched.csv") if r["sample_id"].startswith("cyber:")]
    report = [metrics("core_fit", fit), metrics("core_audit", audit), metrics("core_all", fit+audit),
              metrics("old_windows", old), metrics("new_sessions", features)]
    for s in ["train", "validation", "test", *sorted(CATEGORIES)]:
        report.append(metrics(s, [x for x, y in zip(features, labels) if s in (y["scenario"], y["split"])]))
    save(out / "comparison.csv", report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    target = parser.parse_args().output.resolve()
    if target.exists():
        parser.error("Use a new output directory")
    with TemporaryDirectory(dir=target.parent) as folder:
        stage = Path(folder) / "data"
        stage.mkdir()
        generate(stage)
        stage.rename(target)
