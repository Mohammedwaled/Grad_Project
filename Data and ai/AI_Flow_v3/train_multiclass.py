"""Train and compare fixed 4-class flow models on the binary baseline's locked split."""
from __future__ import annotations

import argparse
import json
import platform
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, classification_report,
    confusion_matrix, ConfusionMatrixDisplay, f1_score,
)
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from prepare_data import DATA, FEATURES, ROOT, SEED, CLASSES, read_data, require

CLASS_ID = {name: i for i, name in enumerate(CLASSES)}
PREFIX = "multiclass_"


def score(y, p):
    predicted = np.asarray(p).argmax(axis=1)
    labels = list(range(len(CLASSES)))
    return {
        "rows": len(y),
        "accuracy": float(accuracy_score(y, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(y, predicted)),
        "macro_f1": float(f1_score(y, predicted, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y, predicted, labels=labels, average="weighted", zero_division=0)),
        "per_class": classification_report(y, predicted, labels=labels, target_names=list(CLASSES),
                                            output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y, predicted, labels=labels).tolist(),
    }


def train(data_dir: Path, model_dir: Path, results_dir: Path, n_jobs: int = 4):
    clean, quality, *_ = read_data(data_dir)
    # Preserve the exact split used by v2. It is provisional because capture IDs are absent.
    if (results_dir/"data_quality.json").exists():
        binary_quality = json.loads((results_dir/"data_quality.json").read_text())
        require(binary_quality.get("split_sha256") == quality["split_sha256"],
                "Rebuild both detectors with the same partition")
        require({k: v["sha256"] for k, v in quality["sources"].items()} ==
                {k: v["sha256"] for k, v in binary_quality["sources"].items()},
                "The binary and multiclass source snapshots must agree")
    main = clean.loc[clean.split.ne("rare_challenge")].copy()
    require(set(main.Attack_Category) == set(CLASSES), "Unexpected training class")
    X = main.loc[:, list(FEATURES)]
    y = main.Attack_Category.map(CLASS_ID).astype(int)
    train_mask = main.split.eq("train")
    val_mask = main.split.eq("validation")
    test_mask = main.split.eq("test")
    weights = compute_sample_weight("balanced", y.loc[train_mask])
    classifiers = {
        "random_forest": RandomForestClassifier(
            n_estimators=120, max_depth=18, min_samples_leaf=2, max_features="sqrt",
            random_state=SEED, n_jobs=n_jobs),
        "xgboost": XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=.08, subsample=.9,
            colsample_bytree=.9, tree_method="hist", objective="multi:softprob",
            num_class=len(CLASSES), eval_metric="mlogloss", random_state=SEED, n_jobs=n_jobs),
    }
    model_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)
    validation, times = {}, {}
    for name, model in classifiers.items():
        t = time.perf_counter()
        print(f"Training 4-class {name} on {train_mask.sum():,} flows", flush=True)
        model.fit(X.loc[train_mask], y.loc[train_mask], sample_weight=weights)
        times[name] = round(time.perf_counter()-t,3)
        require(list(model.classes_) == list(range(len(CLASSES))), "Invalid class ordering")
        validation[name] = score(y.loc[val_mask], model.predict_proba(X.loc[val_mask]))
        metadata = {
            "task": "four-class flow classification", "name": name, "classes": list(CLASSES),
            "class_to_id": CLASS_ID, "feature_columns": list(FEATURES), "seed": SEED,
            "split_sha256": quality["split_sha256"],
            "training_rows": int(train_mask.sum()),
            "input_sha256": {k:v["sha256"] for k,v in quality["sources"].items()},
            "python": platform.python_version(), "scikit_learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "warning": "Provisional dataset-internal model. No validated Lateral Movement or Privilege Escalation detection.",
        }
        joblib.dump({"model": model, "metadata": metadata}, model_dir/f"{PREFIX}{name}.joblib", compress=3)
        print(f"{name} validation macro F1: {validation[name]['macro_f1']:.6f}", flush=True)
    chosen = max(validation, key=lambda n: (validation[n]["macro_f1"], validation[n]["balanced_accuracy"]))
    selection = {
        "selected_model": chosen,
        "selection_rule": "maximum validation macro F1; balanced accuracy tiebreak; locked model before test",
        "validation_metrics": validation, "fit_seconds": times,
        "classes": list(CLASSES),
        "training_category_counts": main.loc[train_mask, "Attack_Category"].value_counts().to_dict(),
    }
    (results_dir/"multiclass_selection.json").write_text(json.dumps(selection,indent=2)+"\n",encoding="utf-8", newline="\n")
    report = {
        "warning": "Internal dataset test; no independent capture or Cyber lab validation. Closed-set classification.",
        "selection": selection, "classes": list(CLASSES), "models": {},
        "split_counts": main.split.value_counts().to_dict(),
        "excluded_unsupported_classes": ["Lateral Movement (36 Infiltration records)", "Privilege Escalation (no attack flows)"],
    }
    test_rows = main.loc[test_mask, ["source_file","source_row","Attack_Category","Attack_Subcategory"]].copy()
    fig, axes = plt.subplots(1,2, figsize=(13,5), layout="constrained")
    rare = clean.loc[clean.split.eq("rare_challenge"), list(FEATURES)]
    for ax, name in zip(axes, classifiers):
        model = classifiers[name]
        p = model.predict_proba(X.loc[test_mask])
        pred = p.argmax(axis=1)
        result = score(y.loc[test_mask], p)
        # Unknown family challenge: distribution of outputs, not a supported-class accuracy.
        rare_pred = model.predict_proba(rare).argmax(axis=1)
        result["rare_challenge_predictions"] = {c: int((rare_pred == i).sum()) for i,c in enumerate(CLASSES)}
        result["rare_challenge_warning"] = "36 Infiltration flows, unsupported label; assignments are not valid attack-type predictions."
        report["models"][name] = result
        test_rows[name+"_prediction"] = np.array(CLASSES)[pred]
        test_rows[name+"_max_probability"] = p.max(axis=1)
        ConfusionMatrixDisplay(
            np.array(result["confusion_matrix"]), display_labels=list(CLASSES)
        ).plot(ax=ax,cmap="Blues",colorbar=False,values_format="d",xticks_rotation=30)
        ax.set_title(name.replace("_"," ").title())
    fig.suptitle("Four-class internal test — external flow dataset")
    fig.savefig(results_dir/"multiclass_confusion_matrices.png",dpi=180)
    plt.close(fig)
    test_rows.to_csv(results_dir/"multiclass_test_predictions.csv.gz",index=False,compression={"method":"gzip","mtime":0})
    (results_dir/"multiclass_metrics.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8", newline="\n")
    print(json.dumps({n:{"accuracy":m["accuracy"],"macro_f1":m["macro_f1"],
                      "balanced_accuracy":m["balanced_accuracy"],"confusion_matrix":m["confusion_matrix"]}
                      for n,m in report["models"].items()},indent=2),flush=True)
    print(f"Selected: {chosen}",flush=True)
    return report


if __name__ == "__main__":
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument("--data-dir",type=Path,default=DATA)
    args.add_argument("--model-dir",type=Path,default=ROOT/"models")
    args.add_argument("--results-dir",type=Path,default=ROOT/"results")
    args.add_argument("--n-jobs",type=int,default=4)
    a=args.parse_args()
    train(a.data_dir,a.model_dir,a.results_dir,a.n_jobs)
