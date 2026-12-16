import json
import unittest
import numpy as np
import pandas as pd
from prepare_data import DATA, FEATURES, ROOT, feature_matrix, read_data
from predict import predict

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
        self.assertEqual(len(self.dups),116)
        self.assertEqual(self.report["clean_unique_rows"],351899)
        self.assertTrue(self.clean.feature_fingerprint.is_unique)
        self.assertEqual(self.report["rare_challenge_rows"],36)
        self.assertFalse(self.clean.loc[self.clean.split.eq("train"),"Attack_Category"].eq("Lateral Movement").any())

    def test_splits_reproducible(self):
        saved=pd.read_csv(ROOT/"results"/"split_manifest.csv.gz",dtype={"feature_fingerprint":"string"})
        expected=self.clean.set_index(["source_file","source_row"]).split.sort_index()
        observed=saved.set_index(["source_file","source_row"]).split.sort_index()
        pd.testing.assert_series_equal(expected,observed)
        self.assertEqual(len(saved),len(self.clean))
        self.assertTrue(saved.feature_fingerprint.is_unique)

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
                self.assertIn(row["prediction"],("Normal","Attack"))
                self.assertGreaterEqual(row["attack_probability"],0)
                self.assertLessEqual(row["attack_probability"],1)

if __name__=="__main__":
    unittest.main()
