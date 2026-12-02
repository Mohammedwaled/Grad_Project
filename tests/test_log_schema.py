import csv
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from log_schema import (  # noqa: E402
    EVENT_FIELDS,
    GT_FIELDS,
    load_mitre_info,
    make_run_id,
    upsert_csv,
    write_ground_truth,
)

CATALOG_HEADER = ("attack_name,attack_technique,technique_name,parent_id,is_subtechnique,"
                  "attack_tactic,tactic_id,kill_chain_stage,relation,in_lab,data_source,fetched_at")


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


class LogSchemaTests(unittest.TestCase):
    def test_run_id_is_stable_and_readable(self):
        self.assertEqual(
            make_run_id("web_exploitation", 42, "external-attacker", "web-01", "T1190"),
            "web_exploitation-external-attacker-web-01-T1190-s42",
        )
        self.assertEqual(make_run_id("benign_traffic", None, "n200"),
                         "benign_traffic-n200-snone")

    def test_upsert_replaces_same_run_and_keeps_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.csv"
            upsert_csv(path, GT_FIELDS, [{"run_id": "a", "reason": "old"}], "a")
            upsert_csv(path, GT_FIELDS, [{"run_id": "b", "reason": "other"}], "b")
            upsert_csv(path, GT_FIELDS, [{"run_id": "a", "reason": "new"}], "a")
            _, rows = read_rows(path)
            self.assertEqual({r["run_id"]: r["reason"] for r in rows},
                             {"a": "new", "b": "other"})
            self.assertEqual(len(rows), 2)

    def test_upsert_replaces_file_with_older_column_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.csv"
            path.write_text("timestamp,attacker\n2026-01-01,x\n", encoding="utf-8")
            upsert_csv(path, EVENT_FIELDS, [{"run_id": "a"}], "a")
            fields, rows = read_rows(path)
            self.assertEqual(fields, EVENT_FIELDS)
            self.assertEqual(len(rows), 1)

    def test_ground_truth_row_and_attacker_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gt.csv"
            row = write_ground_truth(
                {"run_id": "r1", "scenario": "port_scanning", "label": "attack",
                 "attacker": "external-attacker", "target": "fw-01", "success": True,
                 "privilege_level": "none", "seed": 42}, path)
            self.assertEqual(row["source"], "external-attacker")
            fields, rows = read_rows(path)
            self.assertEqual(fields, GT_FIELDS)
            self.assertEqual(rows[0]["success"], "True")
            self.assertEqual(rows[0]["seed"], "42")

    def test_ground_truth_requires_run_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_ground_truth({"scenario": "x"}, Path(tmp) / "gt.csv")

    def test_load_mitre_info_reads_catalog_with_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.csv"
            path.write_text(
                CATALOG_HEADER + "\n"
                '"Port Scanning","T1046","Network Service Discovery",,"False",'
                '"discovery","TA0007","Actions on Objectives","family","TRUE","taxii","2026-11-27"\n',
                encoding="utf-8-sig",
            )
            info = load_mitre_info("Port Scanning", "T1046", path)
            self.assertEqual(info["tactic_id"], "TA0007")
            self.assertEqual(info["tactic"], "discovery")
            self.assertTrue(info["in_lab"])

    def test_load_mitre_info_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.csv"
            path.write_text(
                CATALOG_HEADER + "\n"
                '"Port Scanning","T1046","Network Service Discovery",,"False",'
                '"discovery","TA0007","Actions on Objectives","family","","taxii","2026-11-27"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_mitre_info("Port Scanning", "T1110", path)
            with self.assertRaises(ValueError):
                load_mitre_info("Brute Force", "T1110", path)
            with self.assertRaises(FileNotFoundError):
                load_mitre_info("Port Scanning", "T1046", Path(tmp) / "nope.csv")


if __name__ == "__main__":
    unittest.main()