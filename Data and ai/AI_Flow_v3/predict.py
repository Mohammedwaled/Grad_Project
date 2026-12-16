"""Predict a single flow or batch with the validation-selected model."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from novelty import NormalProfile
from prepare_data import FEATURES, ROOT, feature_matrix, require


def predict(frame, model_path):
    X=feature_matrix(frame)
    require(not X.empty,"No flow rows supplied")
    bundle=joblib.load(model_path)  # trusted local artifacts only
    meta=bundle["metadata"]
    require(tuple(meta["feature_columns"])==FEATURES,"Feature contract mismatch")
    probabilities=bundle["model"].predict_proba(X)[:,1]
    ids=frame["flow_id"].astype(str) if "flow_id" in frame else [str(i) for i in range(1,len(X)+1)]
    models=[]
    profile = NormalProfile(Path(model_path).parent / "normal_profile.json", meta["split_sha256"])
    for flow_id,prob,outside in zip(ids,probabilities,profile.outside(X)):
        attack=prob>=meta["threshold"]
        review = bool(not attack and outside)
        models.append({"name":f"Flow Detector v3 binary ({meta['name']})","flow_id":flow_id,
                       "prediction":"Attack" if attack else ("Needs review" if review else "No known attack detected"),
                       "requires_review":review, "review_reason":"outside_benign_reference" if review else None,
                       "attack_probability":float(prob),"confidence":None if review else float(prob if attack else 1-prob),
                       "explanation":"Experimental flow-level prediction; probability is uncalibrated. No lab validation."})
    return {"models":models}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True,type=Path)
    p.add_argument("--model",type=Path)
    p.add_argument("--output",type=Path,default=Path("predictions.json"))
    a=p.parse_args()
    model=a.model
    if model is None:
        selected=json.loads((ROOT/"results"/"selection.json").read_text())["selected_model"]
        model=ROOT/"models"/f"{selected}.joblib"
    result=predict(pd.read_csv(a.input, dtype={"flow_id": "string"}, float_precision="round_trip"),model)
    a.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(f"Saved {len(result['models'])} predictions to {a.output}")

if __name__=="__main__":
    main()
