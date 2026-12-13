"""Export the twin's configured topology with defensive firewall decisions."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from analysis.asset_criticality import calculate_asset_criticality
from analysis.firewall_reachability import analyze_network
from build_twin import build_twin
from validate_config import DEFAULT_DATA_FILE, DEFAULT_SCHEMA_FILE, load_json, validate_data


DEFAULT_OUTPUT = DEFAULT_DATA_FILE.parents[1] / "outputs" / "reports" / "attack_graph.json"


def build_attack_graph(config):
    """Build a JSON-ready snapshot from a validated network configuration."""
    twin = build_twin(config)
    criticality = {
        asset["asset_id"]: asset for asset in calculate_asset_criticality(config)
    }
    reachability = analyze_network(config)

    nodes = [
        {
            "id": asset_id,
            "type": asset["type"],
            "declared_criticality": asset["criticality"],
            "criticality_score": criticality[asset_id]["criticality_score"],
            "criticality_level": criticality[asset_id]["criticality_level"],
        }
        for asset_id, asset in sorted(twin.nodes(data=True))
    ]
    edges = [
        {
            "source": connection["source"],
            "target": connection["target"],
            "port": connection["port"],
            "protocol": connection["protocol"],
            "status": connection["status"],
            "matched_rule": connection.get("matched_rule"),
            "reason": connection["reason"],
        }
        for connection in sorted(
            reachability["results"],
            key=lambda row: (row["source"], row["target"], row["protocol"], row["port"]),
        )
    ]
    return {
        "schema_version": 1,
        "network_name": twin.graph["name"],
        "nodes": nodes,
        "edges": edges,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", type=Path, default=DEFAULT_DATA_FILE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    try:
        config = load_json(args.config)
        schema = load_json(DEFAULT_SCHEMA_FILE)
        valid, errors = validate_data(config, schema)
        if not valid:
            parser.exit(1, "Invalid network configuration:\n- " + "\n- ".join(errors) + "\n")

        graph = build_attack_graph(config)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=args.out.parent) as directory:
            staged_output = Path(directory) / args.out.name
            staged_output.write_text(
                json.dumps(graph, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            staged_output.replace(args.out)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not export the attack graph: {error}\n")

    print(f"Attack graph saved to {args.out}")


if __name__ == "__main__":
    main()
