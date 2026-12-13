"""Export Cyber team deliverables from network configurations and recorded runs."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from analysis.asset_criticality import calculate_asset_criticality
from analysis.exposure_checker import analyze_network as analyze_exposure
from analysis.firewall_reachability import analyze_network as analyze_reachability
from attack_graph import build_attack_graph
from log_schema import GT_FIELDS, PROJECT_DIR
from validate_config import DEFAULT_DATA_FILE, DEFAULT_SCHEMA_FILE, load_json, validate_data
from validate_ground_truth import load_run_data, parse_timestamp, validate

OUTPUTS = PROJECT_DIR / "outputs"
IMPACT_FIELDS = ("affected_asset", "affected_account", "affected_service")
OBSERVED_FIELDS = ("run_id", "scenario", "timestamp", "target", "service", "state", "success")
TIMELINE_FIELDS = (*OBSERVED_FIELDS, "in_lab", "impact_evidence", *IMPACT_FIELDS)
CONNECTION_FIELDS = ("source", "target", "protocol", "port")
EXPECTED_STATUSES = {"ALLOW", "DENY", "INVALID", "UNCONFIGURED"}


def load_network(path):
    config = load_json(path)
    valid, errors = validate_data(config, load_json(DEFAULT_SCHEMA_FILE))
    if not valid:
        raise ValueError(f"{path}: " + "\n- ".join(errors))
    return config


def security_state(config):
    exposure = analyze_exposure(config)
    reachability = analyze_reachability(config)
    return {
        "schema_version": 1,
        "network_name": config["network_name"],
        "reachability": {"summary": reachability["summary"], "connections": reachability["results"]},
        "asset_criticality": calculate_asset_criticality(config),
        "exposure": {key: exposure[key] for key in ("services", "vulnerabilities", "critical_assets")},
    }


def recorded_results(rows, events, graph):
    runs = {row["run_id"]: row for row in rows if row["label"] == "attack"}
    paths = [
        {
            "run_id": run_id, "scenario": row["scenario"], "path": row["path"],
            "success": row["success"] == "True", "in_lab": row["in_lab"].strip().lower() == "true",
        }
        for run_id, row in sorted(runs.items()) if row["path"].strip()
    ]
    critical_nodes = [
        node for node in graph["nodes"]
        if node["declared_criticality"] == "critical" or node["criticality_level"] == "Critical"
    ]

    timeline = []
    for event in sorted(events, key=lambda row: (row["run_id"], parse_timestamp(row["timestamp"]))):
        if event["run_id"] not in runs:
            continue
        observed = {field: event[field] for field in OBSERVED_FIELDS}
        impact = {field: event.get(field, "").strip() for field in IMPACT_FIELDS}
        timeline.append({
            **observed,
            "in_lab": runs[event["run_id"]]["in_lab"],
            "impact_evidence": "reported" if any(impact.values()) else "unreported",
            **impact,
        })
    return {"schema_version": 1, "paths": paths, "critical_nodes": critical_nodes}, timeline


def compare_networks(before, after):
    snapshots = {"before": security_state(before), "after": security_state(after)}
    connections = {}
    for side, state in snapshots.items():
        grouped = defaultdict(list)
        for edge in state["reachability"]["connections"]:
            key = tuple(edge[field] for field in CONNECTION_FIELDS)
            grouped[key].append(edge)
        connections[side] = grouped

    changes = []
    for key in sorted(connections["before"].keys() | connections["after"].keys()):
        old = connections["before"].get(key, [])
        new = connections["after"].get(key, [])
        if old != new:
            changes.append({"before": old, "after": new})
    return {"schema_version": 1, **snapshots, "connection_changes": changes}


def check_policy_expectations(comparison, expectations):
    if not isinstance(expectations, list) or not expectations:
        raise ValueError("Policy expectations must be a non-empty JSON array")

    decisions = {}
    for side in ("before", "after"):
        decisions[side] = {
            tuple(edge[field] for field in CONNECTION_FIELDS): edge["status"]
            for edge in comparison[side]["reachability"]["connections"]
        }
    results = []
    seen = set()
    for check in expectations:
        if not isinstance(check, dict):
            raise ValueError("Each policy expectation must be a JSON object")
        check_id = check.get("id")
        source, target, protocol, port = (check.get(field) for field in CONNECTION_FIELDS)
        if not isinstance(check_id, str) or not check_id.strip() or check_id in seen:
            raise ValueError("Each policy expectation needs a unique, non-empty id")
        seen.add(check_id)
        if (not all(isinstance(node, str) and node.strip() for node in (source, target))
                or protocol not in ("TCP", "UDP") or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError(f"{check_id}: invalid connection")

        expected = {side: check.get(side) for side in ("before", "after")}
        if any(not isinstance(value, str) or value not in EXPECTED_STATUSES
               for value in expected.values()):
            raise ValueError(f"{check_id}: invalid expected firewall status")
        key = (source, target, protocol, port)
        actual = {side: decisions[side].get(key, "UNCONFIGURED") for side in expected}
        results.append({
            "id": check_id, "expected": expected, "actual": actual, "passed": actual == expected,
        })
    return results


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def validated_run_data(source):
    rows, events = load_run_data(source)
    if not rows:
        raise ValueError("Ground Truth contains no runs")
    errors = validate(rows, events)
    if errors:
        raise ValueError("Invalid run data:\n- " + "\n- ".join(errors))
    return rows, events


def export_handoff(config, run_data, destination):
    rows, events = run_data
    graph = build_attack_graph(config)
    paths, timeline = recorded_results(rows, events, graph)
    state = security_state(config)
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination) as directory:
        staging = Path(directory)
        write_json(staging / "network_config.json", config)
        write_json(staging / "security_state.json", state)
        write_json(staging / "attack_graph.json", graph)
        write_json(staging / "recorded_paths.json", paths)
        write_csv(staging / "ground_truth_v1.csv", GT_FIELDS, rows)
        write_csv(staging / "impact_records.csv", TIMELINE_FIELDS, timeline)
        for path in staging.iterdir():
            path.replace(destination / path.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    security = commands.add_parser("security", help="export the configured security state")
    security.add_argument("--config", type=Path, default=DEFAULT_DATA_FILE)
    security.add_argument("--out", type=Path, default=OUTPUTS / "reports" / "security_state.json")
    handoff = commands.add_parser("handoff", help="export network and recorded run deliverables")
    handoff.add_argument("--config", type=Path, default=DEFAULT_DATA_FILE)
    handoff.add_argument("--source", type=Path, default=OUTPUTS)
    handoff.add_argument("--out", type=Path, default=OUTPUTS / "handoff")
    compare = commands.add_parser("compare", help="compare two validated network configurations")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--out", type=Path, default=OUTPUTS / "comparison")
    compare.add_argument("--before-source", type=Path, help="before run output folder")
    compare.add_argument("--after-source", type=Path, help="after run output folder")
    compare.add_argument("--expectations", type=Path, help="JSON policy checks for both configurations")
    args = parser.parse_args()

    try:
        if args.command == "handoff":
            export_handoff(load_network(args.config), validated_run_data(args.source), args.out)
        elif args.command == "compare":
            if (args.before_source is None) != (args.after_source is None):
                parser.error("provide both --before-source and --after-source")
            before, after = load_network(args.before), load_network(args.after)
            report = compare_networks(before, after)
            if args.expectations is not None:
                report["policy_checks"] = check_policy_expectations(report, load_json(args.expectations))
            if args.before_source is not None:
                before_data = validated_run_data(args.before_source)
                after_data = validated_run_data(args.after_source)
                export_handoff(before, before_data, args.out / "before_runs")
                export_handoff(after, after_data, args.out / "after_runs")
            args.out.mkdir(parents=True, exist_ok=True)
            write_json(args.out / "before_config.json", before)
            write_json(args.out / "after_config.json", after)
            write_json(args.out / "security_comparison.json", report)
            if any(not check["passed"] for check in report.get("policy_checks", [])):
                parser.exit(1, f"Policy checks failed. See {args.out / 'security_comparison.json'}\n")
        else:
            state = security_state(load_network(args.config))
            args.out.parent.mkdir(parents=True, exist_ok=True)
            write_json(args.out, state)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Cyber export failed: {error}\n")
    print(f"Cyber export saved to {args.out}")


if __name__ == "__main__":
    main()
