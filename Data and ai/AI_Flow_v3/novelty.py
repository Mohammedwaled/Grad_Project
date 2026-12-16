"""Calibrate referral of atypical flows using only known benign train/validation data."""
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.cluster import MiniBatchKMeans
from sklearn.metrics import pairwise_distances_argmin_min
from threadpoolctl import threadpool_limits

from prepare_data import FEATURES, ROOT, SEED, feature_matrix, read_data, require


def coordinates(frame):
    x = feature_matrix(frame).to_numpy(dtype=float)
    return np.sign(x) * np.log1p(np.abs(x))


class NormalProfile:
    def __init__(self, path, split_sha256):
        info = path if isinstance(path, dict) else json.loads(Path(path).read_text())
        require(tuple(info["features"]) == FEATURES and info["split_sha256"] == split_sha256,
                "Normal profile and classifier use different training data")
        self.scale = np.asarray(info["scale"])
        self.centers = np.asarray(info["centers"])
        self.threshold = info["threshold"]
        self.precisions = info.get("cluster_precisions")

    def distance(self, frame):
        with threadpool_limits(limits=1):
            x = coordinates(frame) / self.scale
            group, distance = pairwise_distances_argmin_min(x, self.centers)
            if self.precisions is None:
                return distance
            delta = x - self.centers[group]
            score = np.empty(len(x))
            for i in np.unique(group):
                mask = group == i
                score[mask] = np.einsum("ij,jk,ik->i", delta[mask], self.precisions[i], delta[mask])
            return np.sqrt(np.maximum(score, 0))

    def outside(self, frame):
        return self.distance(frame) > self.threshold


def fit(model_dir, results_dir):
    clean, quality, *_ = read_data()
    train = clean[(clean.split == "train") & (clean.is_attack == 0)]
    validation = clean[(clean.split == "validation") & (clean.is_attack == 0)]
    x = coordinates(train)
    scale = np.maximum(x.std(axis=0), 0.1)
    with threadpool_limits(limits=1):
        centers = MiniBatchKMeans(n_clusters=128, batch_size=2048, n_init=3,
                                  random_state=SEED).fit(x / scale).cluster_centers_
        group, _ = pairwise_distances_argmin_min(x / scale, centers)
        precisions = []
        for i, center in enumerate(centers):
            delta = x[group == i] / scale - center
            if len(delta) < 2:
                covariance = np.eye(len(scale))
            else:
                covariance = LedoitWolf(assume_centered=True).fit(delta).covariance_
            precisions.append(np.linalg.inv(covariance + .01 * np.eye(len(scale))).tolist())
    models = []
    for prefix in ("", "multiclass_"):
        selection = json.loads((Path(results_dir) / f"{prefix}selection.json").read_text())
        name = selection["selected_model"]
        require(name in {"xgboost", "random_forest"}, "Unexpected model selection")
        bundle = joblib.load(Path(model_dir) / f"{prefix}{name}.joblib")
        require(bundle["metadata"]["split_sha256"] == quality["split_sha256"], "Split mismatch")
        models.append(bundle)
    binary, multi = models
    path = Path(model_dir) / "normal_profile.json"
    info = dict(features=FEATURES, split_sha256=quality["split_sha256"], scale=scale.tolist(),
                centers=centers.tolist(), cluster_precisions=precisions, threshold=0, validation_quantile=.992)
    profile = NormalProfile(info, quality["split_sha256"])
    profile.threshold = float(np.quantile(profile.distance(validation), info["validation_quantile"], method="higher"))
    info["threshold"] = profile.threshold
    path.write_text(json.dumps(info) + "\n", encoding="utf8", newline="\n")
    report = {}
    for split in ("validation", "test", "rare_challenge"):
        frame = clean[clean.split == split]
        inputs = feature_matrix(frame)
        p = binary["model"].predict_proba(inputs)[:, 1]
        normal = (p < binary["metadata"]["threshold"]) & (multi["model"].predict(inputs) == 0)
        refer = normal & profile.outside(inputs)
        report[split] = dict(rows=len(frame), agreed_normal_before=int(normal.sum()),
                             additional_review=int(refer.sum()),
                             additional_benign_review=int((refer & frame.is_attack.eq(0)).sum()),
                             remaining_agreed_normal=int((normal & ~refer).sum()))
    (Path(results_dir) / "normal_review.json").write_text(json.dumps(report, indent=2) + "\n",
                                                          encoding="utf8", newline="\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, default=ROOT / "models")
    parser.add_argument("--results-dir", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    fit(args.model_dir, args.results_dir)
