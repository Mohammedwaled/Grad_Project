# Cyber integration | Data Science handoff

Reviewed Data&Ai at 6f7956a. This folder provides a common comparison view of 299 existing sessions and 6,000 synthetic runs from the local Cyber scenario benchmark. The benchmark aggregates 360,000 simulated observations. Lab-confirmed captures contributed zero rows.

## Quick start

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
| Events per row | 1–19 | 40–80 | 1–19 |
| Mean event count | 6.43 | 60 | 6.43 |

Total variation distance between the two event-count distributions fell from 1 to 0.00047. This is a dataset alignment metric. It says nothing about model accuracy.

## Evaluation limits

The matched view still contains source differences. Multiple ports occur in 105/299 Core sessions and 5,424/6,000 synthetic windows. Sixty windows lack latency observations. Keep missing values explicit and fit any imputation on training data only. Profiles draw flows from multiple devices and lack real session boundaries. The reference histogram uses all Core lengths. For independent evaluation, reserve separate captures before selecting a reference histogram. Compare performance with and without synthetic augmentation on the same holdout. Report per-class results. Four classes have no independent Core session examples here.

Rebuild from this directory using `python build.py raw rebuilt` with a new output folder.
