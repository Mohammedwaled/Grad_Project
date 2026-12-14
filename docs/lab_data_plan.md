# Lab data collection and synthetic benchmark

## Network profiles

Start with the existing five-device model. The expanded topology has 10 modeled assets, 13 configured connections and 13 policy rules per profile. `config/lab/baseline.json` and `config/lab/restricted.json` are Digital Twin configurations. Load them as separate profiles in the Viewer or validate them with `src/validate_config.py`. They describe a network; applying settings to lab equipment is a separate step.

| Zone | Assets | Ordinary workload |
| --- | --- | --- |
| Edge and DMZ | `edge-01`, `web-01`, `web-02` | Two HTTPS applications behind the modeled edge |
| Internal | `app-01`, `db-01`, `dns-01`, `ws-01`, `ws-02` | App requests, database queries, DNS and user sessions |
| Management | `metrics-01`, `ops-01` | Service metrics and operator dashboards |

Keep a default-deny policy in both profiles. The restricted profile changes one modeled rule, disallowing client `ws-02` access to the metrics service. The operator's access remains allowed. Compare equal benign workloads under both profiles. The fixture's firewall decisions come from the model, while a physical lab's decisions should come from its firewall logs.

## Capture worksheet

`lab_capture_plan.csv` is a 30-run schedule. The first five runs use the existing topology. The remaining 25 are for quiet, steady and busy workloads on the expanded profiles. Every row starts as `planned`. Use distinct real capture IDs and retain the actual profile, policy revision, UTC collection window and location of the corresponding capture or firewall export. The planned load and durations are guides. The worksheet tracks work and is separate from Ground Truth.

Use normal traffic from equipment you control, such as browsing the lab's own site, resolving internal names or reading a lab metrics dashboard. Record metadata using the lab's flow, application and firewall logs. Keep payloads, credentials and account identifiers out of the shared CSVs. A denied policy outcome remains a policy observation. Copy the original run ID to the Ground Truth and related event rows. Mark `in_lab=true` only when the capture is backed by a real lab recording. Leave missing numeric data blank, and make timestamps timezone-aware.

Use a distinct original capture folder for each batch, following the `ground_truth/`, `attacks/` and `benign/` layout in the Data team handoff guide. Pass that folder to `data_team_export.py --source` and use a new `--out` path. Verify that `lab_marked/runs.csv` contains the accepted captures and reconcile its totals with the worksheet. Keep the raw artifact securely with Cyber. Share the CSV snapshot and the matching worksheet with the Data team.

## Benchmark

The default synthetic benchmark generates 72 benign runs with 180,000 event rows. It models decisions and timing in memory and sends no traffic. It is for testing the pipeline at scale, before real lab captures are available. The benchmark cannot measure attack detection or production traffic characteristics.

Join `benchmark_manifest.csv` to `synthetic_benchmark/runs.csv`, `events.csv`, or `run_features.csv` by `run_id`. Each policy and workload combination is represented in train, validation and test. The split is for testing ingestion and training infrastructure. For a later real evaluation, use separate capture batches and reserve entire runs or a separate network profile. Keep `run_id`, event state, capture source, and policy identifiers out of predictive features unless the evaluation explicitly requires them.

```powershell
.\.venv\Scripts\python.exe src\benign_benchmark.py
```

Use a new `--out` folder to generate another benchmark. `--events-per-run` changes volume without changing the number of runs. The `data_team_benchmark.zip` contains the CSV handoff, the network models and the capture worksheet. The `raw/` folder contains the synthetic source logs outside the ZIP.
