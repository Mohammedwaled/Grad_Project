import json
import unittest
from fastapi.testclient import TestClient

from api import create_app
from prepare_data import FEATURES,ROOT

class APITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client=TestClient(create_app())
        cls.client.__enter__()
        cls.features={k:0.0 for k in FEATURES}
        cls.features.update({"Destination Port":443.0, "Total Fwd Packets":1.0,
                             "Init_Win_bytes_forward":-1.0, "Init_Win_bytes_backward":-1.0})

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None,None,None)

    def payload(self):
        return {"flows":[{"flow_id":"fixture-1","run_id":"fixture-run","features":dict(self.features)}]}

    def test_health_and_schema(self):
        h=self.client.get("/health").json()
        self.assertEqual(h["status"],"ok")
        self.assertEqual(h["model_status"],"experimental_only")
        schema=self.client.get("/v1/schema").json()
        self.assertEqual(schema["features"],list(FEATURES))
        self.assertEqual(len(schema["classes"]),4)

    def test_predict(self):
        r=self.client.post("/v1/predict",json=self.payload())
        self.assertEqual(r.status_code,200,r.text)
        data=r.json()
        self.assertEqual(data["model_status"],"experimental_only")
        self.assertEqual(data["results"][0]["flow_id"],"fixture-1")
        self.assertEqual(data["models"][0]["run_id"],"fixture-run")
        self.assertAlmostEqual(sum(data["results"][0]["multiclass"]["probabilities"].values()),1,places=5)
        self.assertEqual(data,self.client.post("/v1/predict",json=self.payload()).json())

    def test_rare_review_matches_published_report(self):
        import pandas as pd
        rare = pd.read_csv(ROOT.parent / "Feature Selection" / "Lateral_Movement.csv")
        payload = {"flows": [{"flow_id": str(i), "features": row.to_dict()}
                             for i, row in rare[list(FEATURES)].iterrows()]}
        response = self.client.post("/v1/predict", json=payload)
        self.assertEqual(response.status_code, 200)
        result = response.json()
        report = json.loads((ROOT / "results" / "normal_review.json").read_text())["rare_challenge"]
        self.assertEqual(sum(x["requires_review"] for x in result["results"]), report["additional_review"])
        for row, web in zip(result["results"], result["models"], strict=True):
            self.assertEqual(row["display_prediction"], web["prediction"])
            if row["requires_review"]:
                self.assertEqual(row["review_reason"], "outside_benign_reference")
                self.assertNotIn("confidence", web)

    def test_missing_feature(self):
        d=self.payload()
        d["flows"][0]["features"].pop(FEATURES[0])
        self.assertEqual(self.client.post("/v1/predict",json=d).status_code,422)

    def test_label_and_invalid_values_rejected(self):
        d=self.payload()
        d["flows"][0]["features"]["is_attack"]=1
        self.assertEqual(self.client.post("/v1/predict",json=d).status_code,422)
        for value in (-1,"123",True,1e300,10**400):
            d=self.payload()
            d["flows"][0]["features"]["Destination Port"]=value
            self.assertEqual(self.client.post("/v1/predict",json=d).status_code,422)

    def test_invalid_integer_fields(self):
        for key, value in [("Destination Port", 1.5), ("Init_Win_bytes_forward", -0.5),
                           ("Init_Win_bytes_backward", 65536), ("Total Fwd Packets", 0.25)]:
            with self.subTest(key=key):
                d = self.payload()
                d["flows"][0]["features"][key] = value
                self.assertEqual(self.client.post("/v1/predict", json=d).status_code, 422)

    def test_duplicate_ids_and_empty_batch(self):
        d=self.payload()
        d["flows"].append(d["flows"][0].copy())
        self.assertEqual(self.client.post("/v1/predict",json=d).status_code,422)
        self.assertEqual(self.client.post("/v1/predict",json={"flows":[]}).status_code,422)

if __name__=="__main__":
    unittest.main()
