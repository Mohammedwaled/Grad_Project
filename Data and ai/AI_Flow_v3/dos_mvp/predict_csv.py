"""Score a flow CSV with the experimental five-class MVP."""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from train_evaluate import HERE, feature_matrix

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flows", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    bundle = joblib.load(HERE / "five_class.joblib")
    frame = pd.read_csv(args.flows)
    matrix = feature_matrix(frame)
    result = pd.DataFrame({"prediction": np.asarray(bundle["classes"])[bundle["model"].predict(matrix)]})
    if "flow_id" in frame:
        result.insert(0, "flow_id", frame["flow_id"])
    result.to_csv(args.output, index=False, mode="x")
