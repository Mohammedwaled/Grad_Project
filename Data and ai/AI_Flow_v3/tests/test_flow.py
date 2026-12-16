import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
import numpy as np
import pandas as pd
from prepare_data import DATA, FEATURES, ROOT, feature_matrix, read_data, remove_model_duplicates
from predict import predict
from build_datasets import export_runs

class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clean, cls.report, cls.conflicts, cls.dups = read_data(DATA)
        cls.metrics=json.loads((ROOT/"results"/"metrics.json").read_text())
        cls.selected=cls.metrics["selection"]["selected_model"]
        cls.path=ROOT/"models"/f"{cls.selected}.joblib"

    def test_quality(self):
        self.assertEqual(self.report["raw_rows"],352161)
        self.assertEqual(self.report["conflicting_vector_groups"],73)
        self.assertEqual(len(self.conflicts),146)
        self.assertEqual(len(self.dups),469)
        self.assertEqual(self.report["clean_unique_rows"],351546)
        self.assertEqual(self.report["additional_float32_duplicates"], 353)
        self.assertEqual(self.report["main_rows"], 351510)
        self.assertFalse(self.clean[list(FEATURES)].astype(np.float32).duplicated().any())
        self.assertTrue(self.clean.feature_fingerprint.is_unique)
        self.assertEqual(self.report["rare_challenge_rows"],36)
        self.assertFalse(self.clean.loc[self.clean.split.eq("train"),"Attack_Category"].eq("Lateral Movement").any())

    def test_splits_reproducible(self):
        # Row-level files are local exports. The tracked digest locks all assignments.
        stored = json.loads((ROOT / "results" / "data_quality.json").read_text())
        self.assertEqual(stored["split_sha256"], self.report["split_sha256"])
        self.assertEqual(stored["sources"], self.report["sources"])
        self.assertEqual(stored["split_counts"], self.report["split_counts"])
        self.assertEqual(self.report["split_counts"], {
            "train": 246135, "validation": 52690, "test": 52685, "rare_challenge": 36
        })

    def test_float32_collision_priority_and_category_conflict(self):
        frame = pd.DataFrame(1.0, columns=list(FEATURES), index=range(4))
        frame["Flow Duration"] = [10.0, 10.00000001, 20.0, 20.00000001]
        frame["Attack_Category"] = ["Benign", "Benign", "Brute Force", "Port Scanning"]
        frame["split"] = ["test", "train", "validation", "train"]
        kept, conflicts, duplicates = remove_model_duplicates(frame)
        self.assertEqual(list(kept.index), [1])
        self.assertEqual(list(conflicts.index), [2, 3])
        self.assertEqual(list(duplicates.index), [0])

    def test_cyber_run_partitions(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            report = export_runs(root)
            self.assertEqual(report["events"], 360000)
            seen = set()
            for split, count in [("train", 4200), ("validation", 900), ("test", 900)]:
                folder = root / "cyber_runs" / split
                features = pd.read_csv(folder / "features.csv", index_col="run_id")
                labels = pd.read_csv(folder / "labels.csv", index_col="run_id")
                self.assertEqual(len(features), count)
                self.assertTrue(features.index.equals(labels.index))
                self.assertTrue(seen.isdisjoint(features.index))
                seen.update(features.index)
                self.assertEqual((folder / "weights.csv").exists(), split == "train")
                self.assertTrue(set(features.columns).isdisjoint({
                    "label", "scenario", "split", "auth_errors", "application_errors",
                    "permission_changes", "peer_changes", "connection_errors"
                }))

    def test_no_label_features(self):
        X=feature_matrix(self.clean.head(5))
        self.assertEqual(tuple(X.columns),FEATURES)
        self.assertNotIn("is_attack",X.columns)
        self.assertNotIn("Attack_Category",X.columns)
        self.assertNotIn("source_row",X.columns)
        bad=X.copy()
        bad.loc[bad.index[0],"Destination Port"]=-1
        with self.assertRaisesRegex(ValueError,"Negative"):
            feature_matrix(bad)
        with self.assertRaisesRegex(ValueError,"Missing features"):
            feature_matrix(X.drop(columns=["Destination Port"]))

    def test_model_selection_and_metrics(self):
        ranks=self.metrics["selection"]["validation_metrics"]
        chosen=max(ranks,key=lambda n:(ranks[n]["balanced_accuracy"],ranks[n]["roc_auc"]))
        self.assertEqual(chosen,self.selected)
        n=int(self.clean.split.eq("test").sum())
        for model in self.metrics["models"].values():
            mat=model["test"]["confusion_matrix"]
            self.assertEqual(sum(map(sum,mat)),n)
            self.assertEqual(model["rare_infiltration_challenge"]["rows"],36)

    def test_model_predictions(self):
        sample=self.clean.loc[self.clean.split.eq("test"),list(FEATURES)].head(10)
        for name in ("random_forest","xgboost"):
            path=ROOT/"models"/f"{name}.joblib"
            pred=predict(sample,path)
            self.assertEqual(len(pred["models"]),10)
            self.assertEqual(pred,predict(sample,path))
            for row in pred["models"]:
                self.assertIn(row["prediction"],("No known attack detected","Needs review","Attack"))
                self.assertGreaterEqual(row["attack_probability"],0)
                self.assertLessEqual(row["attack_probability"],1)

if __name__=="__main__":
    unittest.main()
