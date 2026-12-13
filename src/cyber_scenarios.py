"""Replay offline scenario fixtures and report coverage from existing Cyber records."""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cyber_handoff import OUTPUTS, IMPACT_FIELDS, export_handoff, load_network, validated_run_data, write_json
from log_schema import EVENT_FIELDS, GT_FIELDS, load_mitre_info, write_events, write_ground_truth
from validate_config import DEFAULT_DATA_FILE
from validate_ground_truth import read_csv

REPLAY_DIR = OUTPUTS / "scenario_replay"
REPLAY_PREFIX = "fixture-replay-"
SCENARIOS = (
    "port_scanning", "brute_force", "web_exploitation", "privilege_escalation", "lateral_movement",
)
FIXTURES = (
    ("brute_force", "Brute Force", "T1110", False, ("record_opened", "access_denied")),
    ("privilege_escalation", "Privilege Escalation", "T1548", True, ("record_opened", "change_reported")),
    ("lateral_movement", "Lateral Movement", "T1021", False, ("record_opened", "access_denied")),
)
FIXTURE_START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def replay_fixtures(config_path, destination):
    config = load_network(config_path)
    ground_truth = destination / "ground_truth" / "ground_truth_v1.csv"
    if ground_truth.exists():
        columns, rows = read_csv(ground_truth)
        if columns != GT_FIELDS or any(
            not (row["run_id"] or "").startswith(REPLAY_PREFIX) for row in rows
        ):
            raise ValueError("Replay destination already contains non-fixture Ground Truth")
    for scenario, family, technique, success, states in FIXTURES:
        run_id = f"{REPLAY_PREFIX}{scenario}"
        mitre = load_mitre_info(family, technique)
        timestamps = [FIXTURE_START + timedelta(seconds=index) for index in range(len(states))]
        metadata = {
            "run_id": run_id, "scenario": scenario, "label": "attack", "source": "fixture",
            "target": "fixture-asset", "success": success, "seed": 0,
            "technique_id": mitre["technique_id"], "tactic_id": mitre["tactic_id"],
        }
        record = dict.fromkeys(GT_FIELDS, "")
        record.update(metadata, privilege_level="none", in_lab=False, reason="fixture_replay",
                      started_at=timestamps[0].isoformat(), ended_at=timestamps[-1].isoformat())
        events = []
        for state, timestamp in zip(states, timestamps):
            event = dict.fromkeys(EVENT_FIELDS, "")
            event.update(metadata, timestamp=timestamp.isoformat(), state=state,
                         tactic=mitre["tactic"], technique=mitre["technique"],
                         kill_chain_stage=mitre["kill_chain_stage"])
            events.append(event)
        write_events(destination / "attacks" / f"{scenario}_replay.csv", events, run_id)
        write_ground_truth(record, ground_truth)
    export_handoff(config, validated_run_data(destination), destination / "handoff")


def coverage(run_sets):
    scenarios = {scenario: defaultdict(set) for scenario in SCENARIOS}
    records = {}
    for rows, events in run_sets:
        with_impact = {
            event["run_id"] for event in events
            if any(event.get(field, "").strip() for field in IMPACT_FIELDS)
        }
        for row in rows:
            scenario = row["scenario"]
            if row["label"] != "attack" or scenario not in scenarios:
                continue
            run_id = row["run_id"]
            if run_id in records and records[run_id] != row:
                raise ValueError(f"Conflicting Ground Truth for {run_id}")
            records[run_id] = row
            counts = scenarios[scenario]
            if run_id.startswith(REPLAY_PREFIX):
                counts["fixture_runs"].add(run_id)
            else:
                counts["recorded_runs"].add(run_id)
                if row["in_lab"].strip().lower() == "true":
                    counts["lab_marked_runs"].add(run_id)
                    if run_id in with_impact:
                        counts["lab_marked_runs_with_impact"].add(run_id)
            if row["path"].strip():
                counts["runs_with_recorded_path"].add(run_id)

    fields = (
        "fixture_runs", "recorded_runs", "lab_marked_runs",
        "lab_marked_runs_with_impact", "runs_with_recorded_path",
    )
    return {
        "schema_version": 1,
        "scenarios": [
            {"scenario": scenario, **{field: len(counts[field]) for field in fields}}
            for scenario, counts in scenarios.items()
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    replay = commands.add_parser("replay", help="replay input fixtures to a separate output folder")
    replay.add_argument("--config", type=Path, default=DEFAULT_DATA_FILE)
    replay.add_argument("--out", type=Path, default=REPLAY_DIR)
    readiness = commands.add_parser("readiness", help="count fixture, recorded, and lab-marked runs")
    readiness.add_argument("--source", type=Path, action="append", help="run output folder; repeat as needed")
    readiness.add_argument("--out", type=Path, default=OUTPUTS / "reports" / "cyber_readiness.json")
    args = parser.parse_args()
    try:
        if args.command == "replay":
            if args.out.resolve() == OUTPUTS.resolve():
                raise ValueError("Use a replay folder separate from the existing run outputs")
            replay_fixtures(args.config, args.out)
        else:
            sources = args.source
            if sources is None:
                sources = [path for path in (OUTPUTS, REPLAY_DIR)
                           if (path / "ground_truth" / "ground_truth_v1.csv").is_file()]
            report = coverage(validated_run_data(source) for source in sources)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            write_json(args.out, report)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Cyber scenario export failed: {error}\n")
    print(f"Cyber scenario export saved to {args.out}")


if __name__ == "__main__":
    main()
