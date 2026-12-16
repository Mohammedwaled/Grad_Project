"""Audit the selected flow tables; isolate contradictions and split disjoint vectors."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / "Feature Selection"
SEED = 42
FEATURES = (
    "Destination Port", "Fwd Packet Length Mean", "Total Length of Fwd Packets",
    "Packet Length Mean", "Max Packet Length", "Flow Bytes/s", "Fwd Packet Length Max",
    "Init_Win_bytes_backward", "Flow Duration", "Bwd Packet Length Mean",
    "Fwd Packet Length Std", "Total Fwd Packets", "Packet Length Std", "Bwd Packets/s",
    "Init_Win_bytes_forward", "Fwd Packet Length Min", "Fwd IAT Mean",
    "Fwd IAT Min", "Flow IAT Max", "min_seg_size_forward",
)
SENTINELS = {"Init_Win_bytes_backward", "Init_Win_bytes_forward"}
FILES = {
    "Benign.csv": ("Benign", 0),
    "Port_Scanning.csv": ("Port Scanning", 1),
    "Brute_Force.csv": ("Brute Force", 1),
    "Web_Exploitation.csv": ("Web Exploitation", 1),
    "Lateral_Movement.csv": ("Lateral Movement", 1),
}
LABEL_COLUMNS = ("Attack_Category", "Attack_Subcategory", "is_attack")
CLASSES = ("Benign", "Port Scanning", "Brute Force", "Web Exploitation")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def file_sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def feature_matrix(frame):
    missing = set(FEATURES) - set(frame.columns)
    require(not missing, f"Missing features: {sorted(missing)}")
    X = frame.loc[:, list(FEATURES)].apply(pd.to_numeric, errors="raise")
    require(np.isfinite(X.to_numpy(dtype=float)).all(), "Missing or non-finite feature")
    require((X[[c for c in FEATURES if c not in SENTINELS]] >= 0).all().all(),
            "Negative value outside the window-byte sentinel columns")
    for col in SENTINELS:
        require((X[col] >= -1).all(), f"Invalid negative sentinel in {col}")
    require(X["Destination Port"].between(0,65535).all(), "Invalid destination port")
    return X


def read_data(data_dir=DATA):
    chunks, sources = [], {}
    for name, (category, label) in FILES.items():
        path = Path(data_dir) / name
        f = pd.read_csv(path)
        require(set(f.columns) == set(FEATURES) | set(LABEL_COLUMNS), f"Schema mismatch: {name}")
        X = feature_matrix(f)
        require(f.Attack_Category.eq(category).all() and f.is_attack.eq(label).all(),
                f"Label inconsistent with source file: {name}")
        require(f.Attack_Subcategory.notna().all(), f"Missing subcategory: {name}")
        sources[name] = {
            "rows": len(f), "sha256": file_sha(path),
            "subcategory_counts": f.Attack_Subcategory.value_counts().to_dict(),
            "missing": int(X.isna().sum().sum()),
            "infinite": int(np.isinf(X.to_numpy()).sum()),
            "window_byte_minus_one": {c: int(X[c].eq(-1).sum()) for c in sorted(SENTINELS)}
        }
        f["source_file"], f["source_row"] = name, np.arange(2, len(f)+2)
        chunks.append(f)
    df = pd.concat(chunks, ignore_index=True)
    # All labels and source metadata are kept outside the feature matrix.
    cols = list(FEATURES)
    duplicate_mask = df.duplicated(cols, keep=False)
    repeated = df.loc[duplicate_mask]
    contradictory = repeated.groupby(cols, dropna=False).is_attack.transform("nunique").gt(1)
    conflict_idx = repeated.index[contradictory]
    conflict_rows = df.loc[conflict_idx].copy()
    # Exclude all conflicting-label vectors, not just one side.
    clean = df.drop(index=conflict_idx)
    duplicate_rows = clean.loc[clean.duplicated(cols, keep="first")].copy()
    clean = clean.drop_duplicates(cols, keep="first").copy()
    rare = clean.Attack_Category.eq("Lateral Movement")
    main = clean.loc[~rare]
    # A stratified random split is a provisional dataset-internal evaluation only.
    # Source CSVs provide no capture/day/host/flow IDs. Avoid leakage of exact vectors
    # but do not claim capture-independent testing.
    train_idx, remainder = train_test_split(
        main.index, test_size=.30, random_state=SEED, stratify=main.Attack_Subcategory
    )
    val_idx, test_idx = train_test_split(
        remainder, test_size=.5, random_state=SEED,
        stratify=main.loc[remainder, "Attack_Subcategory"],
    )
    clean["split"] = "rare_challenge"
    for split, idx in (("train",train_idx),("validation",val_idx),("test",test_idx)):
        clean.loc[idx, "split"] = split
    require(clean["split"].eq("rare_challenge").equals(rare), "Incorrect challenge split")
    require(not clean.duplicated(cols).any(), "Duplicate feature vector after cleanup")
    clean["feature_fingerprint"] = pd.util.hash_pandas_object(clean[cols], index=False).map(
        lambda value: f"{value:016x}"
    )
    require(clean.feature_fingerprint.is_unique, "Unexpected fingerprint collision")
    report = {
        "sources": sources,
        "raw_rows": len(df),
        "raw_duplicate_vector_rows_beyond_first": int(df.duplicated(cols).sum()),
        "conflicting_vector_groups": int(len(conflict_rows.drop_duplicates(cols))),
        "conflicting_rows_excluded": len(conflict_rows),
        "conflict_rows_by_category": conflict_rows.Attack_Category.value_counts().to_dict(),
        "same_label_duplicate_rows_excluded": len(duplicate_rows),
        "clean_unique_rows": len(clean),
        "main_rows": len(main),
        "rare_challenge_rows": int(rare.sum()),
        "split_counts": clean.split.value_counts().to_dict(),
        "split_category_counts": pd.crosstab(clean.split, clean.Attack_Category).to_dict(orient="index"),
        "split_label_counts": pd.crosstab(clean.split, clean.is_attack).to_dict(orient="index"),
        "exact_feature_overlap_across_splits": 0,
        "feature_columns": list(FEATURES),
        "label_columns_excluded": list(LABEL_COLUMNS),
        "split_method": "70/15/15 stratified by original subcategory, exact vector deduplicated; seed 42",
        "limitations": [
            "No capture/day/host IDs in selected CSVs; independence beyond exact duplicates cannot be established.",
            "Existing feature selection procedure not available; possible selection/source bias.",
            "Lateral Movement is 36 Infiltration records; challenge only, mapping not validated.",
            "Web Exploitation includes Web Attack - Brute Force; retain original mapping for audit.",
            "CVE/privilege candidate tables and synthetic run-level data not mixed into flow records.",
            "Initial window byte value -1 retained as the source sentinel, not silently set to zero.",
        ],
    }
    return clean, report, conflict_rows, duplicate_rows


def save_audit(clean, report, conflict, duplicate, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out/"data_quality.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    meta = ["source_file","source_row","feature_fingerprint","Attack_Category","Attack_Subcategory","is_attack","split"]
    clean[meta].to_csv(out/"split_manifest.csv.gz",index=False,compression={"method":"gzip","mtime":0})
    audit_cols = ["source_file","source_row","Attack_Category","Attack_Subcategory","is_attack",*FEATURES]
    conflict[audit_cols].to_csv(out/"conflicts_excluded.csv",index=False)
    duplicate[audit_cols].to_csv(out/"duplicates_excluded.csv",index=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir",type=Path,default=DATA)
    p.add_argument("--results-dir",type=Path,default=ROOT/"results")
    a=p.parse_args()
    clean,report,conflict,dups=read_data(a.data_dir)
    save_audit(clean,report,conflict,dups,a.results_dir)
    print(json.dumps({k:v for k,v in report.items() if k!="sources"},indent=2))

if __name__=="__main__":
    main()
