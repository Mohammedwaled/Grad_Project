"""يتأكد إن ملف الـ Ground Truth سليم ومتطابق مع الـ Event logs."""
import csv
import sys
from datetime import datetime
from pathlib import Path

from log_schema import DEFAULT_GROUND_TRUTH, GT_FIELDS, PROJECT_DIR

PRIVILEGES = {"none", "user", "admin"}


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def validate(rows, events):
    """يرجع قايمة بالمشاكل (فاضية = كله تمام)."""
    errors, seen = [], set()
    for row in rows:
        run_id = row["run_id"]

        def bad(message):
            errors.append(f"{run_id}: {message}")

        if run_id in seen:
            bad("duplicate run_id")
        seen.add(run_id)
        if row["label"] not in {"attack", "benign"}:
            bad("label must be attack or benign")
        if row["success"] not in {"True", "False"}:
            bad("success must be True or False")
        if row["privilege_level"] not in PRIVILEGES:
            bad("unknown privilege_level")
        elif row["privilege_level"] != "none" and (
                row["success"] != "True" or row["label"] != "attack"):
            bad("only a successful attack can gain privileges")
        if not row["seed"]:
            bad("missing seed")
        try:
            if datetime.fromisoformat(row["ended_at"]) < datetime.fromisoformat(row["started_at"]):
                bad("ended_at is before started_at")
        except (ValueError, TypeError):
            bad("bad timestamp")

        own = [e for e in events if e["run_id"] == run_id]
        if not own:
            bad("no events in the logs")
        for key in ("label", "success", "seed"):
            if any(e[key] != row[key] for e in own):
                bad(f"{key} differs from the event log")

    for run_id in sorted({e["run_id"] for e in events} - seen):
        errors.append(f"{run_id}: events without a ground truth row")
    return errors


def main():
    fields, rows = read_csv(DEFAULT_GROUND_TRUTH)
    if fields != GT_FIELDS:
        print("Error: ground truth columns do not match GT_FIELDS", file=sys.stderr)
        return 1
    events = []
    for folder in ("attacks", "benign"):
        for path in sorted((PROJECT_DIR / "outputs" / folder).glob("*.csv")):
            columns, found = read_csv(path)
            if "run_id" not in columns:
                print(f"Error: {path.name} uses an old layout", file=sys.stderr)
                return 1
            events += found
    errors = validate(rows, events)
    for error in errors:
        print(error, file=sys.stderr)
    print(f"Runs: {len(rows)}   Events: {len(events)}   Problems: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
