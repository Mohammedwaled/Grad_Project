import csv
import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cyber_handoff import (
    check_policy_expectations,
    compare_networks,
    export_handoff,
    load_network,
    validated_run_data,
    write_csv,
)
from log_schema import EVENT_FIELDS, GT_FIELDS
from validate_config import DEFAULT_DATA_FILE


class CyberHandoffTests(unittest.TestCase):
    def setUp(self):
        self.config = load_network(DEFAULT_DATA_FILE)
        self.start = "2026-01-01T00:00:00+00:00"
        self.row = dict.fromkeys(GT_FIELDS, "")
        self.row.update(
            run_id="synthetic-1", scenario="fixture", label="attack", success="True",
            seed="42", started_at=self.start, ended_at="2026-01-01T00:00:02+00:00",
            technique_id="T1000", tactic_id="TA0001", path="recorded-only",
            privilege_level="none", in_lab="False",
        )
        self.event = dict.fromkeys(EVENT_FIELDS, "")
        for key in ("run_id", "scenario", "label", "success", "seed", "technique_id", "tactic_id"):
            self.event[key] = self.row[key]
        self.event.update(timestamp=self.start, target="fixture-asset", service="fixture-service")

    def test_only_explicit_evidence_is_exported_as_impact(self):
        with TemporaryDirectory() as directory:
            source = Path(directory)
            output = source / "handoff"
            exported = {
                **self.event, "affected_account": "fixture-account",
                "timestamp": "2026-01-01T00:00:01+00:00",
            }
            (source / "ground_truth").mkdir()
            (source / "attacks").mkdir()
            write_csv(source / "ground_truth" / "ground_truth_v1.csv", GT_FIELDS, [self.row])
            write_csv(source / "attacks" / "fixture.csv", [*EVENT_FIELDS, "affected_account"],
                      [exported, self.event])
            export_handoff(self.config, validated_run_data(source), output)
            with (output / "impact_records.csv").open(newline="", encoding="utf-8") as file:
                timeline = list(csv.DictReader(file))
            self.assertEqual(timeline[0]["impact_evidence"], "unreported")
            self.assertEqual(timeline[0]["affected_asset"], "")
            self.assertEqual(timeline[1]["affected_account"], "fixture-account")
            self.assertEqual(timeline[1]["impact_evidence"], "reported")
            paths = json.loads((output / "recorded_paths.json").read_text(encoding="utf-8"))
            self.assertEqual(paths["paths"][0]["path"], "recorded-only")
            self.assertFalse(paths["paths"][0]["in_lab"])
            self.assertIn("db-01", {node["id"] for node in paths["critical_nodes"]})

    def test_config_comparison_uses_existing_firewall_and_optional_description(self):
        before = deepcopy(self.config)
        for device in before["devices"]:
            for service in device["services"]:
                for vulnerability in service.get("vulnerabilities", []):
                    vulnerability.pop("description", None)
        after = deepcopy(before)
        after["firewall_rules"][0]["action"] = "DENY"
        report = compare_networks(before, after)
        self.assertEqual(len(report["connection_changes"]), 1)
        change = report["connection_changes"][0]
        self.assertEqual(change["before"][0]["status"], "ALLOW")
        self.assertEqual(change["after"][0]["status"], "DENY")

    def test_policy_checks_distinguish_removed_connections_from_denied_connections(self):
        after = deepcopy(self.config)
        del after["connections"][0]
        report = compare_networks(self.config, after)
        expectation = {
            "id": "removed", "source": "fw-01", "target": "web-01", "protocol": "TCP", "port": 443,
            "before": "ALLOW", "after": "UNCONFIGURED",
        }
        check, mismatch = check_policy_expectations(report, [
            expectation, {**expectation, "id": "mismatch", "after": "DENY"}
        ])
        self.assertTrue(check["passed"])
        self.assertFalse(mismatch["passed"])
        self.assertEqual(mismatch["actual"]["after"], "UNCONFIGURED")
