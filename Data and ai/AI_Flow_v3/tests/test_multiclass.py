import json
import unittest
import joblib
import numpy as np
from prepare_data import ROOT, FEATURES, read_data
from train_multiclass import CLASSES

class MulticlassTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=json.loads((ROOT/"results"/"multiclass_metrics.json").read_text())
        cls.clean,*_=read_data()

    def test_class_order_and_model_selection(self):
        s=self.report["selection"]
        chosen=max(s["validation_metrics"],key=lambda n:(s["validation_metrics"][n]["macro_f1"],s["validation_metrics"][n]["balanced_accuracy"]))
        self.assertEqual(chosen,s["selected_model"])
        self.assertEqual(tuple(self.report["classes"]),CLASSES)
        self.assertNotIn("Lateral Movement",CLASSES)
        self.assertNotIn("Privilege Escalation",CLASSES)

    def test_test_count_and_saved_prediction(self):
        t=self.clean[self.clean.split.eq("test")]
        for name,results in self.report["models"].items():
            mat=np.array(results["confusion_matrix"])
            self.assertEqual(mat.shape,(4,4))
            self.assertEqual(mat.sum(),len(t))
            bundle=joblib.load(ROOT/"models"/f"multiclass_{name}.joblib")
            self.assertEqual(tuple(bundle["metadata"]["classes"]),CLASSES)
            audit = json.loads((ROOT / "results" / "data_quality.json").read_text())
            self.assertEqual(bundle["metadata"]["split_sha256"], audit["split_sha256"])
            p=bundle["model"].predict_proba(t.loc[:,list(FEATURES)].head(5))
            np.testing.assert_allclose(p.sum(axis=1),1,rtol=1e-5)

if __name__=="__main__":
    unittest.main()
