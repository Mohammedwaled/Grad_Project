"""يتأكد إن ملف الـ Ground Truth سليم ومتطابق مع الـ Event logs."""
import csv
import sys
from collections import defaultdict
from datetime import datetime
from log_schema import DEFAULT_GROUND_TRUTH, EVENT_FIELDS, GT_FIELDS, PROJECT_DIR

PRIVILEGES = {"none", "user", "admin"}


def parse_timestamp(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("timestamp needs a timezone")
    return timestamp


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def load_run_data(output_dir):
    """Load the handoff CSVs and check their headers before validating runs."""
    ground_truth = output_dir / DEFAULT_GROUND_TRUTH.relative_to(PROJECT_DIR / "outputs")
    fields, rows = read_csv(ground_truth)
    if fields != GT_FIELDS:
        raise ValueError(f"{ground_truth.name}: ground truth columns do not match GT_FIELDS")

    events = []
    for folder in ("attacks", "benign"):
        for path in sorted((output_dir / folder).glob("*.csv")):
            columns, found = read_csv(path)
            if not columns or len(columns) != len(set(columns)) or not set(EVENT_FIELDS) <= set(columns):
                raise ValueError(f"{path.name}: missing or duplicate event log columns")
            if any(None in row or None in row.values() for row in found):
                raise ValueError(f"{path.name}: event row does not match the header")
            events.extend(found)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"{ground_truth.name}: ground truth row does not match the header")
    return rows, events


def validate(rows, events):
    """يرجع قايمة بالمشاكل (فاضية = كله تمام)."""
    errors, seen = [], set()
    events_by_run = defaultdict(list)
    for event in events:
        events_by_run[event["run_id"]].append(event)

    for row in rows:
        run_id = row["run_id"]

        def bad(message):
            errors.append(f"{run_id}: {message}")

        if run_id in seen:
            bad("duplicate run_id")
        if not run_id.strip():
            bad("missing run_id")
        seen.add(run_id)
        if not row["scenario"].strip():
            bad("missing scenario")
        if row["label"] not in {"attack", "benign"}:
            bad("label must be attack or benign")
        if row["label"] == "attack" and not all(row[key].strip() for key in ("technique_id", "tactic_id")):
            bad("missing MITRE technique or tactic")
        if row["success"] not in {"True", "False"}:
            bad("success must be True or False")
        if row["privilege_level"] not in PRIVILEGES:
            bad("unknown privilege_level")
        elif row["privilege_level"] != "none" and (
                row["success"] != "True" or row["label"] != "attack"):
            bad("only a successful attack can gain privileges")
        if not row["seed"].strip():
            bad("missing seed")
        start = end = None
        try:
            start = parse_timestamp(row["started_at"])
            end = parse_timestamp(row["ended_at"])
            if end < start:
                bad("ended_at is before started_at")
        except (ValueError, TypeError):
            bad("bad timestamp")

        own = events_by_run.get(run_id, [])
        if not own:
            bad("no events in the logs")
        for key in ("scenario", "label", "success", "seed", "technique_id", "tactic_id"):
            if any(e[key] != row[key] for e in own):
                bad(f"{key} differs from the event log")
        if start is not None and end is not None and start <= end:
            for event in own:
                try:
                    timestamp = parse_timestamp(event["timestamp"])
                except (ValueError, TypeError):
                    bad(f"bad event timestamp: {event['timestamp']!r}")
                    continue
                if not start <= timestamp <= end:
                    bad(f"event timestamp is outside the run window: {event['timestamp']}")

    for run_id in sorted(events_by_run.keys() - seen):
        errors.append(f"{run_id}: events without a ground truth row")
    return errors


def main():
    try:
        rows, events = load_run_data(PROJECT_DIR / "outputs")
    except (OSError, ValueError, csv.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    errors = validate(rows, events)
    for error in errors:
        print(error, file=sys.stderr)
    print(f"Runs: {len(rows)}   Events: {len(events)}   Problems: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
