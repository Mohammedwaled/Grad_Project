# Cyber CSV handoff for the Data team

Use `attack_coverage.csv` to track attack records separately. The proposed pilot target is 30 lab-marked runs per scenario. This is a planning estimate. Counts use distinct run IDs and UTC start dates. Verify capture provenance and independence before using these rows for evaluation. Multiple events in one run count as one run. Catalog entries, benign benchmarks and replay fixtures do not contribute to lab totals.

Start with `coverage.csv`. It lists the five Cyber scenarios and benign traffic, including scenarios with no records. A `lab_marked` run has `in_lab=true` in its source Ground Truth. That marker is a source assertion. `recorded_only` means there are event logs without that marker. `fixture_only` means the available rows are synthetic and intended for pipeline tests. `no_records` means the supplied inputs contain no runs for that scenario.

| Folder | Contents |
| --- | --- |
| `lab_marked/` | Runs marked `in_lab=true` and their linked event rows |
| `recorded_unverified/` | Saved records with `in_lab=false` or a missing marker, including simulation records |
| `fixtures/` | Offline fixture runs for testing CSV ingestion |
| `synthetic_benchmark/` | Volume tests with offline benign workload records and modeled policy decisions |

Each folder has the same three UTF-8 CSVs, with headers even when there are zero rows.

- `runs.csv` has one row per `run_id`, with provenance, label, run outcome, UTC window and evidence flags. A blank `in_lab` means no marker was supplied. Path and impact flags indicate what was recorded. Explicit impact is present only when the source event reports an affected asset, account or service.
- `events.csv` has one row per observation. Join on `run_id`; `(run_id, event_index)` is unique. Its timestamp is in UTC and offsets in source logs are normalized. `state` describes the observed event and may directly encode the outcome. Device identifiers, raw paths and affected account values stay in the original Cyber logs.
- `run_features.csv` has one row per run, with counts and aggregates from the observed events. Duration is the gap between the first and last observation. Blank metrics mean no values were available. `latency_samples` and `byte_samples` count the observations that supplied those fields. Join to `runs.csv` for labels and provenance. Use `run_id` as a join key, keep sources separate, and keep entire runs together if splitting event-level data. The fixture and recorded datasets can be used to check ingestion while lab coverage is pending.

## Export another snapshot

The exporter reads saved CSVs and leaves the original logs intact. An input folder must have `ground_truth/ground_truth_v1.csv` and the linked event CSVs under `attacks/` or `benign/`, in the existing Cyber log schema. Keep the same `run_id` in the Ground Truth and its events, and give each distinct run its own ID. Repeat `--source` to combine capture folders. To publish a new local snapshot alongside an existing one, give `--out` a new directory.

```powershell
.\run data-team
.\.venv\Scripts\python.exe src\data_team_export.py --source path\to\capture --out outputs\data_team_capture
```

The default export reads `outputs/` and `outputs/scenario_replay/` when their Ground Truth files exist. Older flat CSVs in the Data & AI branch have different schemas and lack the linked lab marker. Keep them as a separate source unless their provenance can be established.

`benchmark_only` coverage applies when only offline volume-test rows exist. These benign rows are useful for testing schema, joins, partitions and resource usage. Treat the lab coverage columns as a separate measure.
