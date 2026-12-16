"""Validation-only sensitivity experiments; never reselect the frozen test model."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier
from prepare_data import DATA, ROOT, FEATURES, SEED, read_data
from evaluate import metrics


def run(data_dir, out):
    clean, *_=read_data(data_dir)
    train=clean.split.eq("train")
    val=clean.split.eq("validation")
    y=clean.is_attack.astype(int)
    w=compute_sample_weight("balanced",y.loc[train])
    results={}
    for name, omit in (
        ("without_destination_port",{"Destination Port"}),
        ("without_port_or_initial_window_bytes",
         {"Destination Port","Init_Win_bytes_forward","Init_Win_bytes_backward"}),
    ):
        columns=[f for f in FEATURES if f not in omit]
        m=XGBClassifier(n_estimators=300,max_depth=6,learning_rate=.08,subsample=.9,
                        colsample_bytree=.9,tree_method="hist",objective="binary:logistic",
                        eval_metric="logloss",random_state=SEED,n_jobs=4)
        m.fit(clean.loc[train,columns],y.loc[train],sample_weight=w)
        p=m.predict_proba(clean.loc[val,columns])[:,1]
        results[name]={"removed_features":sorted(omit),"validation":metrics(y.loc[val],p)}
    output={"warning":"Validation-only diagnostic, not a new test result or independent source validation.",
            "results":results}
    out.mkdir(parents=True,exist_ok=True)
    (out/"validation_ablation.json").write_text(json.dumps(output,indent=2)+"\n", newline="\n")
    print(json.dumps(output,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir",type=Path,default=DATA)
    p.add_argument("--results-dir",type=Path,default=ROOT/"results")
    a=p.parse_args()
    run(a.data_dir,a.results_dir)
