"""Evaluate fixed models on the provisional test and rare challenge sets."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score,average_precision_score,balanced_accuracy_score,
                             confusion_matrix,ConfusionMatrixDisplay,f1_score,precision_score,
                             recall_score,roc_auc_score)

from prepare_data import ROOT, DATA, FEATURES, read_data, require


def metrics(y, p, threshold=.5):
    predicted=(np.asarray(p)>=threshold).astype(int)
    tn,fp,fn,tp=confusion_matrix(y,predicted,labels=[0,1]).ravel()
    return {
        "rows":int(len(y)), "accuracy":float(accuracy_score(y,predicted)),
        "balanced_accuracy":float(balanced_accuracy_score(y,predicted)),
        "attack_precision":float(precision_score(y,predicted,zero_division=0)),
        "attack_recall":float(recall_score(y,predicted,zero_division=0)),
        "attack_f1":float(f1_score(y,predicted,zero_division=0)),
        "benign_recall":float(tn/(tn+fp)), "false_positive_rate":float(fp/(tn+fp)),
        "macro_f1":float(f1_score(y,predicted,average="macro",zero_division=0)),
        "roc_auc":float(roc_auc_score(y,p)), "average_precision":float(average_precision_score(y,p)),
        "confusion_matrix":[[int(tn),int(fp)],[int(fn),int(tp)]],
    }


def detail(frame, group):
    results={}
    for name,g in frame.groupby(group,sort=True):
        correct=g.actual.eq(g.prediction)
        results[name]={"rows":len(g),"correct":int(correct.sum()),"correct_rate":float(correct.mean())}
    return results


def evaluate_all(clean, quality, model_dir, out, selection):
    X=clean.loc[:,list(FEATURES)]
    test=clean.split.eq("test")
    rare=clean.split.eq("rare_challenge")
    y=clean.is_attack.astype(int)
    test_meta=clean.loc[test,["source_file","source_row","Attack_Category","Attack_Subcategory","is_attack"]].copy()
    test_meta.rename(columns={"is_attack":"actual"},inplace=True)
    challenge_meta=clean.loc[rare,["source_file","source_row","Attack_Category","Attack_Subcategory","is_attack"]].copy()
    challenge_meta.rename(columns={"is_attack":"actual"},inplace=True)
    report={
        "warning":"Provisional internal flow benchmark, not validated on independent captures or Cyber lab.",
        "selection":selection, "label_order":["normal","attack"],
        "majority_normal_baseline":metrics(y.loc[test],np.zeros(int(test.sum()))),
        "models":{},
    }
    fig,axes=plt.subplots(1,2,figsize=(10,4.2),layout="constrained")
    for ax,name in zip(axes,("random_forest","xgboost")):
        bundle=joblib.load(model_dir/f"{name}.joblib")  # trusted local only
        model,meta=bundle["model"],bundle["metadata"]
        require(tuple(meta["feature_columns"]) == FEATURES, "Model contract mismatch")
        require(meta["input_sha256"] == {k:v["sha256"] for k,v in quality["sources"].items()},
                "Source hashes differ from model training data")
        require(meta.get("split_sha256") == quality["split_sha256"], "Training split mismatch")
        p=model.predict_proba(X.loc[test])[:,1]
        pred=(p>=meta["threshold"]).astype(int)
        rows=test_meta.assign(prediction=pred,attack_probability=p)
        rare_prob=model.predict_proba(X.loc[rare])[:,1]
        rare_pred=(rare_prob>=meta["threshold"]).astype(int)
        report["models"][name]={
            "test":metrics(y.loc[test],p,meta["threshold"]),
            "test_by_category":detail(rows,"Attack_Category"),
            "test_by_subcategory":detail(rows,"Attack_Subcategory"),
            "rare_infiltration_challenge":{"rows":int(rare.sum()),"flagged_as_attack":int(rare_pred.sum()),
                   "attack_flag_rate":float(rare_pred.mean()),
                   "warning":"Small all-attack challenge, not validated Lateral Movement performance."},
        }
        test_meta[name+"_prediction"]=pred
        test_meta[name+"_attack_probability"]=p
        challenge_meta[name+"_prediction"]=rare_pred
        challenge_meta[name+"_attack_probability"]=rare_prob
        ConfusionMatrixDisplay(confusion_matrix(y.loc[test],pred,labels=[0,1]),
                               display_labels=["Normal","Attack"]).plot(ax=ax,cmap="Blues",colorbar=False,values_format="d")
        ax.set_title(name.replace("_"," ").title())
        importance=pd.DataFrame({"feature":FEATURES,"importance":model.feature_importances_})
        importance.sort_values("importance",ascending=False).to_csv(out/f"{name}_feature_importance.csv",index=False,lineterminator="\n")
    fig.suptitle("Flow-level internal test — not independent lab data")
    fig.savefig(out/"confusion_matrices.png",dpi=180)
    plt.close(fig)
    test_meta.to_csv(out/"test_predictions.csv.gz",index=False,compression={"method":"gzip","mtime":0})
    challenge_meta.to_csv(out/"rare_challenge_predictions.csv",index=False)
    (out/"metrics.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8", newline="\n")
    print(json.dumps({k:v["test"] for k,v in report["models"].items()},indent=2),flush=True)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir",type=Path,default=DATA)
    p.add_argument("--model-dir",type=Path,default=ROOT/"models")
    p.add_argument("--results-dir",type=Path,default=ROOT/"results")
    a=p.parse_args()
    clean,quality,*_=read_data(a.data_dir)
    selection=json.loads((a.results_dir/"selection.json").read_text())
    evaluate_all(clean,quality,a.model_dir,a.results_dir,selection)

if __name__=="__main__":
    main()
