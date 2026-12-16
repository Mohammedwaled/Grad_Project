"""Export reproducible flow and Cyber run tables into separate local folders."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd

from prepare_data import DATA, FEATURES, ROOT, file_sha, read_data, require


CYBER = ROOT.parent / "Cyber Integration" / "timing_v3"
SPLITS = ("train", "validation", "test")
RUN_FEATURES = (
    "event_count", "unique_ports", "unique_protocols", "observed_duration_seconds",
    "latency_samples", "mean_latency_ms", "byte_samples", "total_bytes",
    "denied_count", "timeout_count", "mean_network_latency_ms", "mean_processing_time_ms",
    "mean_policy_decision_ms", "mean_elapsed_ms", "mean_jitter_ms", "mean_packet_loss_rate",
)


def write_pair(folder, features, labels):
    require(features.index.is_unique and features.index.equals(labels.index), "Unaligned rows")
    folder.mkdir(parents=True)
    features.to_csv(folder / "features.csv", lineterminator="\n")
    labels.to_csv(folder / "labels.csv", lineterminator="\n")


def export_flows(out):
    clean, report, conflicts, duplicates = read_data(DATA)
    indexed = clean.set_index("feature_fingerprint", verify_integrity=True).rename_axis("flow_id")
    columns = ["source_file", "source_row", "Attack_Category", "Attack_Subcategory", "is_attack"]
    for split in (*SPLITS, "rare_challenge"):
        block = indexed.loc[indexed.split == split]
        folder = out / "flows" / split
        if split == "rare_challenge":
            folder = out / "review" / "infiltration"
        write_pair(folder, block[list(FEATURES)], block[columns])
    for name, rows in (("conflicts", conflicts), ("duplicates", duplicates)):
        rows[columns].to_csv(out / "review" / f"{name}.csv", index=False, lineterminator="\n")
    return report


def export_runs(out):
    runs = pd.read_csv(CYBER / "runs.csv", index_col="run_id")
    inputs = pd.read_csv(CYBER / "run_features.csv", index_col="run_id")
    weights = pd.read_csv(CYBER / "train_weights.csv", index_col="run_id")
    require(runs.index.is_unique and inputs.index.is_unique and set(inputs.index) == set(runs.index),
            "Expected one feature row per Cyber run")
    require(runs.source_kind.eq("synthetic_offline").all() and runs.in_lab.eq(False).all(),
            "Unexpected source in synthetic run export")
    require(set(runs.split) == set(SPLITS), "Unknown or missing run split")
    require(runs.label.eq(np.where(runs.scenario == "benign_traffic", "benign", "attack")).all(),
            "Inconsistent run labels")
    inputs = inputs.loc[runs.index, list(RUN_FEATURES)]
    require(runs.event_count.equals(inputs.event_count), "Run event count mismatch")
    train = runs.loc[runs.split == "train"]
    require(weights.index.is_unique and set(weights.index) == set(train.index), "Train weights mismatch")
    for task, target in (("binary", "label"), ("multiclass", "scenario")):
        frequency = train[target].value_counts()
        expected = len(train) / (len(frequency) * train[target].map(frequency))
        require(np.allclose(weights.loc[train.index, task], expected), f"Invalid {task} weights")
    for split in SPLITS:
        block = runs.loc[runs.split == split]
        write_pair(out / "cyber_runs" / split, inputs.loc[block.index],
                   block[["scenario", "label", "source_kind", "in_lab"]])
    weights.loc[train.index].to_csv(out / "cyber_runs" / "train" / "weights.csv", lineterminator="\n")
    return {
        "rows": len(runs), "events": int(runs.event_count.sum()),
        "split_counts": runs.split.value_counts().to_dict(),
        "source_sha256": {name: file_sha(CYBER / name)
                          for name in ("runs.csv", "run_features.csv", "train_weights.csv")},
    }


def build(destination):
    if destination.exists():
        raise FileExistsError(f"Choose a new --out directory. Existing dataset: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / "dataset"
        stage.mkdir()
        quality = export_flows(stage)
        run_report = export_runs(stage)
        manifest = {
            "flows": quality,
            "cyber_runs": run_report,
            "files": {p.relative_to(stage).as_posix(): file_sha(p) for p in sorted(stage.rglob("*.csv"))},
        }
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        stage.rename(destination)
    print(f"Flows: {quality['main_rows']:,} | Synthetic runs: {run_report['rows']:,}")
    print(f"Prepared tables: {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT.parent / "Prepared")
    build(parser.parse_args().out.resolve())
