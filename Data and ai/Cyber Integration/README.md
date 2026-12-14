# Cyber integration | Data Science handoff

Reviewed Data&Ai at 6f7956a. This folder provides a common comparison view of 299 existing sessions and 6,000 synthetic runs from the local Cyber scenario benchmark. The benchmark aggregates 360,000 simulated observations. Lab-confirmed captures contributed zero rows.

## Quick start

Run from this directory after installing pandas.

```python
import pandas as pd

X = pd.read_csv("tables/features.csv").set_index("sample_id", verify_integrity=True)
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

## Evaluation limits

Core sessions contain 1 to 19 events. Cyber runs contain 40 to 80. The ranges do not overlap. Event count alone identifies the source. Other aggregates can also reveal it. Benchmark each source separately first. For a later augmentation experiment, align observation windows and hold out independent real captures by collection group. A pooled random split cannot establish detection quality. The synthetic labels represent illustrative distributions, with no empirical validation for the four classes missing from the original session table.
