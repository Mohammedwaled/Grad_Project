"""Train two fixed flow classifiers, select on validation, then evaluate on the test split."""
from __future__ import annotations
import argparse
import json
import platform
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from prepare_data import ROOT, DATA, FEATURES, SEED, read_data, save_audit
from evaluate import evaluate_all, metrics

THRESHOLD=.5
MODEL_DIR=ROOT/"models"


def train(data_dir, model_dir, out, n_jobs):
    clean, report, conflicts, duplicates = read_data(data_dir)
    save_audit(clean,report,conflicts,duplicates,out)
    X=clean.loc[:,list(FEATURES)]
    y=clean.is_attack.astype(int)
    train_mask=clean.split.eq("train")
    val_mask=clean.split.eq("validation")
    X_train,y_train=X.loc[train_mask],y.loc[train_mask]
    weights=compute_sample_weight("balanced",y_train)
    classifiers = {
        "random_forest":RandomForestClassifier(n_estimators=120,max_depth=18,
            min_samples_leaf=2,max_features="sqrt",random_state=SEED,n_jobs=n_jobs),
        "xgboost":XGBClassifier(n_estimators=300,max_depth=6,learning_rate=.08,
            subsample=.9,colsample_bytree=.9,tree_method="hist",
            objective="binary:logistic",eval_metric="logloss",random_state=SEED,n_jobs=n_jobs),
    }
    validation, times = {}, {}
    model_dir.mkdir(parents=True,exist_ok=True)
    for name, model in classifiers.items():
        print(f"Training {name}: {len(y_train):,} rows",flush=True)
        started=time.perf_counter()
        model.fit(X_train,y_train,sample_weight=weights)
        times[name]=round(time.perf_counter()-started,3)
        probability=model.predict_proba(X.loc[val_mask])[:,1]
        validation[name]=metrics(y.loc[val_mask],probability,THRESHOLD)
        metadata={
            "task":"binary flow-level attack detection", "name":name,
            "feature_columns":list(FEATURES), "threshold":THRESHOLD,"seed":SEED,
            "split_sha256": report["split_sha256"],
            "training_rows":len(y_train),"input_sha256":{k:v["sha256"] for k,v in report["sources"].items()},
            "model_parameters":model.get_params(),
            "python":platform.python_version(),"scikit_learn":sklearn.__version__,"xgboost":xgboost.__version__,
            "warning":"Dataset-internal evaluation only; no capture-independent or lab validation.",
        }
        joblib.dump({"model":model,"metadata":metadata}, model_dir/f"{name}.joblib",compress=3)
        print(f"{name}: validation balanced accuracy {validation[name]['balanced_accuracy']:.4f}; {times[name]:.2f}s",flush=True)
    # Selection only on the validation set, before reading test results.
    chosen=max(validation,key=lambda n:(validation[n]["balanced_accuracy"],validation[n]["roc_auc"]))
    selection={
        "selected_model":chosen, "threshold":THRESHOLD,
        "selection_rule":"highest validation balanced accuracy at fixed threshold 0.5, ROC-AUC tiebreak",
        "validation_metrics":validation, "fit_seconds":times,
        "train_weight_totals":{str(k):float(weights[y_train.to_numpy()==k].sum()) for k in (0,1)},
    }
    (out/"selection.json").write_text(json.dumps(selection,indent=2)+"\n",encoding="utf-8", newline="\n")
    print(f"Selected {chosen} by validation; evaluating locked test split.",flush=True)
    evaluate_all(clean, report, model_dir, out, selection)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir",type=Path,default=DATA)
    p.add_argument("--model-dir",type=Path,default=MODEL_DIR)
    p.add_argument("--results-dir",type=Path,default=ROOT/"results")
    p.add_argument("--n-jobs",type=int,default=4)
    a=p.parse_args()
    train(a.data_dir,a.model_dir,a.results_dir,a.n_jobs)

if __name__=="__main__":
    main()
