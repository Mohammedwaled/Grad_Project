import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from attack_graph import build_attack_graph
from validate_config import DEFAULT_DATA_FILE, load_json


class AttackGraphTests(unittest.TestCase):
    def test_exports_configured_edges_with_firewall_decisions(self):
        graph = build_attack_graph(load_json(DEFAULT_DATA_FILE))
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {
            (edge["source"], edge["target"], edge["port"], edge["protocol"]): edge
            for edge in graph["edges"]
        }

        self.assertEqual(graph["schema_version"], 1)
        self.assertEqual(len(nodes), 5)
        self.assertEqual(nodes["db-01"]["declared_criticality"], "critical")
        self.assertIn("criticality_score", nodes["db-01"])
        self.assertEqual(len(edges), 5)
        self.assertEqual(edges[("fw-01", "web-01", 443, "TCP")]["status"], "ALLOW")
        self.assertEqual(edges[("web-01", "db-01", 3306, "TCP")]["status"], "DENY")
        self.assertEqual(edges[("web-01", "db-01", 3306, "TCP")]["matched_rule"], "FW-003")
        self.assertTrue(all(source in nodes and target in nodes for source, target, _, _ in edges))

    def test_preserves_parallel_connections_and_reports_default_policy(self):
        config = load_json(DEFAULT_DATA_FILE)
        config["connections"].append(
            {"source": "fw-01", "target": "web-01", "port": 22, "protocol": "TCP"}
        )
        graph = build_attack_graph(config)
        edges = [
            edge for edge in graph["edges"]
            if (edge["source"], edge["target"]) == ("fw-01", "web-01")
        ]
        self.assertEqual([(edge["port"], edge["status"]) for edge in edges],
                         [(22, "DENY"), (443, "ALLOW")])
        self.assertIsNone(edges[0]["matched_rule"])
