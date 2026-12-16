"""Local-only experimental inference API for the Digital Twin/Web handoff."""
from __future__ import annotations

import json
import math
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from novelty import NormalProfile
from prepare_data import FEATURES, ROOT, CLASSES, feature_matrix

MAX_BATCH = 256
WARNING = (
    "Experimental internal-dataset models; no independent Cyber lab validation. "
    "Probabilities are uncalibrated. Unseen attacks may be misclassified."
)
SUPPORTED_MODELS = {"random_forest", "xgboost"}


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow_id: Annotated[str, Field(min_length=1,max_length=128)]
    run_id: Annotated[str, Field(min_length=1,max_length=128)] | None = None
    features: dict[str, float]

    @field_validator("features", mode="before")
    @classmethod
    def validate_features(cls, value):
        if not isinstance(value,dict):
            raise ValueError("features must be an object of the exact 20 numeric features")
        missing=set(FEATURES)-set(value)
        extra=set(value)-set(FEATURES)
        if missing or extra:
            raise ValueError(f"Feature mismatch: missing={sorted(missing)}; extra={sorted(extra)}")
        for key,v in value.items():
            if type(v) not in (int,float) or abs(v) > float(np.finfo(np.float32).max) or not math.isfinite(v):
                raise ValueError(f"{key} must be a finite float32-range number (no strings or booleans)")
        try:
            feature_matrix(pd.DataFrame([value]))
        except (TypeError,ValueError) as e:
            raise ValueError(str(e)) from e
        return value


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flows: Annotated[list[Flow],Field(min_length=1,max_length=MAX_BATCH)]

    @model_validator(mode="after")
    def unique_flows(self):
        ids=[f.flow_id.strip() for f in self.flows]
        if any(not i for i in ids) or len(set(ids)) != len(ids):
            raise ValueError("flow_id must be nonblank and unique in the request")
        return self


class Detector:
    def __init__(self, root: Path=ROOT):
        model_dir=root/"models"
        results_dir=root/"results"
        binary=json.loads((results_dir/"selection.json").read_text())["selected_model"]
        multi=json.loads((results_dir/"multiclass_selection.json").read_text())["selected_model"]
        if binary not in SUPPORTED_MODELS or multi not in SUPPORTED_MODELS:
            raise ValueError("Unsupported local selection")
        # Load only controlled, trusted local assets, never a request-specified artifact.
        self.binary=joblib.load(model_dir/f"{binary}.joblib")
        self.multi=joblib.load(model_dir/f"multiclass_{multi}.joblib")
        quality = json.loads((results_dir / "data_quality.json").read_text(encoding="utf-8"))
        sources = {k: v["sha256"] for k, v in quality["sources"].items()}
        for bundle in (self.binary, self.multi):
            metadata = bundle["metadata"]
            if tuple(metadata["feature_columns"]) != FEATURES:
                raise ValueError("Model feature contract mismatch")
            if metadata.get("split_sha256") != quality.get("split_sha256"):
                raise ValueError("Model data splits do not match the audit")
            if metadata["input_sha256"] != sources:
                raise ValueError("Model input files do not match the audit")
        if list(self.binary["model"].classes_) != [0,1]:
            raise ValueError("Invalid binary model classes")
        if tuple(self.multi["metadata"]["classes"]) != CLASSES or list(self.multi["model"].classes_) != list(range(len(CLASSES))):
            raise ValueError("Invalid multiclass class mapping")
        self.profile = NormalProfile(model_dir / "normal_profile.json", quality["split_sha256"])
        self.threshold=float(self.binary["metadata"]["threshold"])
        self.binary_name=binary
        self.multiclass_name=multi

    def score(self, flows: list[Flow]):
        X=feature_matrix(pd.DataFrame([f.features for f in flows]))
        bp=self.binary["model"].predict_proba(X)[:,1]
        mp=self.multi["model"].predict_proba(X)
        results, web = [], []
        for flow, attack_probability, probabilities, outside in zip(flows, bp, mp, self.profile.outside(X)):
            p=float(attack_probability)
            binary="Attack" if p>=self.threshold else "Normal"
            best=int(np.argmax(probabilities))
            multiclass=CLASSES[best]
            agree=(binary=="Normal") == (multiclass=="Benign")
            review_reason = None
            if not agree:
                review_reason = "classifiers_disagree"
            elif binary == "Normal" and outside:
                review_reason = "outside_benign_reference"
            if review_reason:
                display="Needs review"
            elif binary=="Normal":
                display="No known attack detected"
            else:
                display=multiclass
            result={
                "flow_id":flow.flow_id,"run_id":flow.run_id,
                "binary":{"prediction":binary,"attack_probability":p,"threshold":self.threshold},
                "multiclass":{"prediction":multiclass,
                    "probabilities":{label:float(prob) for label,prob in zip(CLASSES,probabilities)},
                    "max_probability":float(probabilities[best])},
                "models_agree_on_attack":agree,
                "display_prediction":display,
                "requires_review":bool(review_reason),
                "review_reason":review_reason,
            }
            results.append(result)
            # Web's existing AI review import accepts a flat models list. Keep identities
            # and warning explicit; no operational or calibrated confidence claim.
            entry={"name":f"Flow Detector v3 / {flow.flow_id}",
                   "prediction":display, "flow_id":flow.flow_id,
                   "explanation":WARNING}
            if review_reason:
                entry["explanation"] = review_reason + ". " + WARNING
            else:
                entry["confidence"]=float(probabilities[best])
            if flow.run_id is not None:
                entry["run_id"]=flow.run_id
            web.append(entry)
        return {"model_status":"experimental_only","warning":WARNING,"results":results,"models":web}


def create_app(root:Path=ROOT):
    @asynccontextmanager
    async def lifespan(app):
        app.state.detector=Detector(root)
        yield

    app=FastAPI(title="TwinSec Flow Detection API",version="0.3.0",lifespan=lifespan,
                description="Local experimental inference; not approved for production use.")

    @app.get("/health")
    def health(request:Request):
        model=request.app.state.detector
        return {"status":"ok","model_status":"experimental_only",
                "binary_model":model.binary_name,"multiclass_model":model.multiclass_name}

    @app.get("/v1/schema")
    def schema():
        return {"features":list(FEATURES),"required_feature_count":len(FEATURES),
                "classes":list(CLASSES),"unsupported_classes":["Lateral Movement","Privilege Escalation"],
                "max_batch":MAX_BATCH,"warning":WARNING}

    @app.post("/v1/predict")
    def predict(payload:Batch,request:Request):
        try:
            return request.app.state.detector.score(payload.flows)
        except ValueError as e:
            raise HTTPException(422,detail=str(e)) from e

    return app


app=create_app()
