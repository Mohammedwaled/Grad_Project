"""Check the paired seed-42 export and report timing by old session membership."""
import csv
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from statistics import fmean, median
from math import ceil

ROOT = Path(__file__).resolve().parent
V3 = ROOT / "timing_v3"


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        yield from csv.DictReader(f)


def write(name, items):
    with (V3 / name).open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(items[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(items)


def describe(name, values):
    values.sort()
    return dict(metric=name, count=len(values), mean_ms=round(fmean(values), 4),
                median_ms=round(median(values), 4), p95_ms=values[ceil(.95*len(values))-1])


def check(condition, key):
    if not condition:
        raise ValueError(f"Timing audit failed at {key}")


def main():
    runs = list(rows(V3 / "runs.csv"))
    check(runs == list(rows(ROOT / "raw/runs.csv")), "paired runs")
    index = {r["run_id"]: r for r in runs}
    train = {k for k, v in index.items() if v["split"] == "train"}
    weights = list(rows(V3 / "train_weights.csv"))
    check(Counter(w["run_id"] for w in weights) == Counter(list(train)), "weights")
    for field, task in [("label", "binary"), ("scenario", "multiclass")]:
        totals = Counter()
        for w in weights:
            totals[index[w["run_id"]][field]] += float(w[task])
        check(max(totals.values()) - min(totals.values()) < 1e-5, task)
    old = rows(ROOT / "raw/events.csv")
    current = rows(V3 / "events.csv")
    membership = rows(ROOT / "calibrated/events.csv")
    labels = {r["sample_id"]: r for r in rows(ROOT / "calibrated/labels.csv")}
    stats, sessions = defaultdict(list), []
    counts, per_run = Counter(), Counter()
    for key, group in groupby(membership, key=lambda e: e["sample_id"]):
        lab = labels.pop(key)
        rid = lab["run_id"]
        check(index[rid]["split"] == lab["split"], key)
        elapsed, responses = [], []
        statuses = Counter()
        for member in group:
            a, b = next(old), next(current)
            check(all(a[k] == b[k] for k in a if k != "latency_ms"), key)
            check((rid, member["event_index"]) == (b["run_id"], b["event_index"]), key)
            per_run[rid] += 1
            status = b["latency_status"]
            counts[status] += 1
            statuses[status] += 1
            t = float(b["elapsed_ms"])
            elapsed.append(t)
            policy = float(b["policy_decision_ms"])
            check(t >= policy > 0 and b["measurement_source"] == "synthetic_offline", key)
            check((status == "denied") == (b["policy_decision"] == "DENY"), key)
            check(int(b["timeout_flag"]) == int(status == "timeout"), key)
            if a["latency_ms"]:
                stats["old_response"].append(float(a["latency_ms"]))
            if status == "response":
                check(float(b["response_time_ms"]) == t == float(b["latency_ms"]), key)
                check(abs(float(b["network_latency_ms"]) + float(b["processing_time_ms"]) + policy - t) < 1e-6, key)
                responses.append(t)
                stats["v3_response"].append(t)
                stats["old_on_v3_responses"].append(float(a["latency_ms"]))
                stats["v3_response_" + index[rid]["workload"]].append(t)
            else:
                check(not any(b[k] for k in ("latency_ms", "response_time_ms", "processing_time_ms",
                                             "network_latency_ms", "jitter_ms")), key)
                check((status == "timeout" and t == 100) or (status == "denied" and t == policy), key)
            stats["v3_elapsed"].append(t)
            stats["v3_policy"].append(policy)
        sessions.append(dict(sample_id=key, run_id=rid, event_count=len(elapsed),
                             old_response_count=lab["latency_samples"], response_count=len(responses),
                             denied_count=statuses["denied"], timeout_count=statuses["timeout"],
                             mean_elapsed_ms=round(fmean(elapsed), 6),
                             mean_response_ms=round(fmean(responses), 6) if responses else ""))
    check(next(current, None) is None and next(old, None) is None and not labels, "coverage")
    check(per_run == {rid: int(r["event_count"]) for rid, r in index.items()}, "run counts")
    write("session_timing.csv", sessions)
    write("comparison.csv", [describe(k, v) for k, v in sorted(stats.items())])
    print(counts, len(sessions), "sessions")
    print(Counter((s["old_response_count"] == "0", not s["response_count"]) for s in sessions))


if __name__ == "__main__":
    main()
