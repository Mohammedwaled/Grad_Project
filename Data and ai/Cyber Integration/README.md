# Cyber integration | Data Science handoff

Reviewed Data&Ai at 6f7956a. This folder provides a common comparison view of 299 existing sessions and 6,000 synthetic runs from the local Cyber scenario benchmark. The benchmark aggregates 360,000 simulated observations. Lab-confirmed captures contributed zero rows.

## Timing v3 for the original 360,000 events

Start with [the v3 guide](timing_v3/README.md) for workload and timing analysis.
The source is [CYBER 2161b5e](https://github.com/Mohammedwaled/Grad_Project/commit/2161b5ea0ca8eb0a047784891b6e1edea5f2d9f7).
Run the six-class generator with seed 42, place its csv files under timing_v3 and
run `python -B audit_timing.py` here to verify pairing and rebuild the two reports.

* timing_v3/comparison.csv compares raw event times. The old_on_v3_responses row
  restricts the old average to identical responding events. The original 318,562
  allowed events now include 317,747 replies and 815 simulated timeouts. All 41,438
  denials have a policy time. All 360,000 events have elapsed time.
* timing_v3/session_timing.csv keeps the previous 59,887 session memberships to
  quantify coverage. All 681 previously denied-only groups now have elapsed time.
  Another 24 groups have no reply due to timeouts. Use sample_id for auditing only.
  These are raw timing summaries grouped by old event indices. The synthetic ports
  and offsets in calibrated/events.csv belong to a different transformation.
* Use timing_v3/run_features.csv with timing_v3/runs.csv and its own training
  weights for run models. Do not stack versions, mix their timing values or use
  the old latency fallback for denied or timed-out observations. An absent response
  is an outcome. The calibrated view remains available for Core alignment.

## Calibrated offline sessions

Use this view alone for simulation experiments. The same 360,000 raw observations appear once each in 59,887 derived sessions from 6,000 parent runs. Do not concatenate views. No VM or live captures were used.

```python
import pandas as pd

def table(name):
    return pd.read_csv(f"calibrated/{name}.csv").set_index("sample_id", verify_integrity=True)

X, y, w = table("features"), table("labels"), table("train_weights")
assert X.index.equals(y.index)
assert w.index.equals(y.index[y.split == "train"])
# Optional for estimators without missing-value support
X = X.fillna(table("latency_fallback"))
# Binary example. For six classes use y.scenario and w.multiclass instead.
X_train, target, sample_weight = X.loc[w.index], y.label.loc[w.index], w.binary
# estimator.fit(X_train, target, sample_weight=sample_weight)
```

- `calibrated/events.csv` uses seconds from each derived session start. Join labels on sample_id and trace back with (run_id, event_index). Derived ports and offsets replace the raw flow context for this view. Do not combine them with original protocol, device, policy or timestamps as if observed together.
- Labels describe the run. A session may contain only background activity. Keep IDs, split, labels, latency_samples and raw signal counters out of predictors. Keep sessions grouped by run. The 41,902 training sessions have separate inverse-frequency weights for each task. Use just one weighting scheme. Validation and test retain their original runs without weights.
- Missing latency stays blank on all 41,438 originally missing observations. 681 sessions lack any measurement. The optional fallback file holds column medians from observed training sessions for model input only. Refit within each fold for cross-validation.
- `comparison.csv` compares session statistics, including the earlier one-window-per-run baseline. Means and percentiles of latency use available session means in ms. The session counts and class mix differ across views.

### Assumptions and limits

Only the earliest 239 Core sessions supply joint profiles of length, port count, port endpoints, mean latency and duration. The final 60 are a chronological distribution check. They are too few for a definitive benchmark and earlier project work used the full Core. Session boundaries are simulated by sampling complete partitions. Interior ports use a synthetic service palette. Relative timing and latency ordering come from the parent block, with session-level lognormal variation. The event rate retains the Core one-second denominator floor.

The scan scenario draws a high-diversity profile with assumed probability 0.85 per proposal. Other runs share a background mixture estimated from the fit proportions and relative lengths under equal event budgets. Rejecting incomplete partitions changes realized proportions. Scenario conditioning can make scans artificially easy to identify. Four attack categories lack their own Core session profiles and cannot be validated from these features. Use the data for pipeline checks and augmentation experiments. Evaluate on separately collected sessions before making accuracy claims.

Rebuild into a fresh directory with `python -B calibrate.py rebuilt_sessions` (Python 3.12). Run `python -B -m unittest -v test_calibrate` to verify the published calibrated folder against raw events and labels.

## Original comparison view

Run from this directory after installing pandas.

```python
import pandas as pd

X = pd.read_csv("tables/features_matched.csv").set_index("sample_id", verify_integrity=True)
y = pd.read_csv("tables/labels.csv").set_index("sample_id", verify_integrity=True)
assert X.index.equals(y.index)
print(pd.crosstab(y.source, y.scenario))
cyber = y.source.eq("synthetic_offline")
train = cyber & y.split.eq("train")
X_train, y_train = X.loc[train], y.loc[train, "scenario"]
```

- features.csv uses ten columns shared with Digital_Twin_Session_Features.csv. Session values come directly from Core. For Cyber, n_events counts observations, n_unique_ports counts observed ports, port_min and port_max are extrema, port_gap_mean averages sorted unique port gaps (zero for one port). Latency uses available milliseconds, sample standard deviation (zero for one measurement), mean and maximum. duration_s spans first to last timestamp. event_rate divides count by duration with a one-second floor, consistent with all 299 Core rows.
- labels.csv stores label (benign 0, attack 1), scenario, source, unit, in_lab and split. Keys use core:session_id or cyber:run_id. Blank in_lab means unknown. The Cyber benign_traffic name maps to benign. Each synthetic class has 700/150/150 train/validation/test runs. Core has no assigned split. The original session rows are already included once.
- cyber_context.csv contains model policy, workload, denied count, observed latency count, total bytes and five simulated flag counts. Use for auditing. The flags were sampled with class-specific probabilities and can reveal the generator's assumptions. Keep them outside baseline training. A policy decision and a port-open measurement have different meanings. Multi-flow runs lack a single target. Target-specific features and open_ratio stay in the original session table.
- inventory.csv gives counts by source, scenario and split. Rebuild with python build.py PATH_TO_EXTRACTED_BENCHMARK NEW_OUTPUT_DIRECTORY using events.csv and runs.csv from Cyber_Scenario_Benchmark.zip.

## Data review

Core and Feature Selection have the same 299 sessions (239 benign, 60 port_scanning). The selected 20 columns agree row by row. Additional data/features.csv has the same 299 session identifiers and time windows. Count these sessions once.

Core flow tables have 76 columns, reduced to 23 in Feature Selection. They contain 250,000 benign, 90,819 port scanning, 9,152 brute force, 2,154 web exploitation and 36 lateral movement rows. All 36 have Infiltration as the underlying subcategory. Review that mapping before evaluating lateral movement. Web exploitation includes 1,470 Web Attack - Brute Force rows. Document the class boundary before combining sources.

Privilege_Escalation.csv tracks 55,471 candidate CVEs. Every candidate ID also appears in the 195,029-row risk knowledge base. Treat these as reference records. MITRE's 146 catalog rows are technique mappings. A technique can map to multiple categories or tactics. Keep flow, reference and session tables separate. Additional sources include a 2,830,743-row CIC file, 17 Parquet files, CVE extracts, logs and a zero-byte spreadsheet.

## Raw events and matched windows

The raw folder holds the original offline generator output, including all 360,000 events and 6,000 run labels. The label describes the parent run. Individual events and windows inherit context and may show ordinary observations. Join raw/events.csv to raw/runs.csv on run_id (many to one). Event indices start at 1. For the comparison tables, sample_id is cyber: followed by the raw run ID.

For length-matched exploration use tables/features_matched.csv with tables/labels.csv. The 299 Core rows are unchanged. Each synthetic run contributes one deterministic contiguous window, using 38,597 observations in total. Length quotas follow the overall Core histogram using largest remainders, allocated across scenario and split groups. The window boundary choice uses the run key. All ten metrics are recomputed on each window. The inclusive bounds and count of available latency readings are in tables/window_index.csv. Retain parent splits. Full-run features and cyber_context describe the entire run. Never stack the two views or use full-run context to predict a window.

| Measure | Core | Cyber full | Cyber matched |
| --- | ---: | ---: | ---: |
| Rows | 299 | 6,000 | 6,000 |
| Events per row | 1Ã¢â‚¬â€œ19 | 40Ã¢â‚¬â€œ80 | 1Ã¢â‚¬â€œ19 |
| Mean event count | 6.43 | 60 | 6.43 |

Total variation distance between the two event-count distributions fell from 1 to 0.00047. This is a dataset alignment metric. It says nothing about model accuracy.

## Evaluation limits

The matched view still contains source differences. Multiple ports occur in 105/299 Core sessions and 5,424/6,000 synthetic windows. Sixty windows lack latency observations. Keep missing values explicit and fit any imputation on training data only. Profiles draw flows from multiple devices and lack real session boundaries. The reference histogram uses all Core lengths. For independent evaluation, reserve separate captures before selecting a reference histogram. Compare performance with and without synthetic augmentation on the same holdout. Report per-class results. Four classes have no independent Core session examples here.

Rebuild from this directory using `python build.py raw rebuilt` with a new output folder.
