# Cyber scenario benchmark

This is synthetic monitoring data for pipeline development and classifier experiments.
The generator samples configured flows and decisions from the two project network
profiles, then draws noisy monitoring flags using manually chosen class distributions.
All timestamps, measurements and flags are simulated. The labels apply to whole runs.
A single observation in an attack-labeled run can look ordinary. No live attacks or
lab captures contributed to these records. Scores measure recovery of the generator's
assumptions. Use independent labeled captures to evaluate real detection performance.

## Tables

* runs.csv contains run labels, UTC bounds, workload, policy and split. Each scenario
  has 700 training, 150 validation and 150 test runs. The binary mix is 5 attack
  runs to 1 benign run. Treat this ratio as an experiment design choice.
* events.csv contains 40 to 80 ordered observations per run. The key combines
  run_id and event_index. Response latency is blank for denials and timeouts.
  Policy decisions are separate from security labels.
* run_features.csv aggregates measurements per run. Duration spans first to last
  observation. Latency statistics use populated values. Each monitoring flag
  (auth_errors, application_errors, permission_changes, peer_changes, connection_errors)
  is binary per observation and summed per run. Flags come from the statistical
  model independently of firewall outcomes.
* inventory.csv gives counts per scenario and split.

## Example

Extract into one directory and run there. Join by run_id and keep the supplied
split. Use scenario for six classes or label for two. Keep identifiers and metadata
out of the feature matrix. The earlier benign volume benchmark has a different
measurement schema and should be evaluated separately.

```python
import pandas as pd

features = pd.read_csv("run_features.csv", dtype={"run_id": "string"}).set_index("run_id")
runs = pd.read_csv("runs.csv", dtype={"run_id": "string"}).set_index("run_id")
assert features.index.is_unique and runs.index.is_unique
assert set(features.index) == set(runs.index)
features = features.loc[runs.index]
train = runs.split.eq("train")
X_train = features.loc[train].drop(columns=["auth_errors", "application_errors", "permission_changes", "peer_changes", "connection_errors"])
y_train = runs.loc[train, "scenario"]
```

Rebuild from the Cyber checkout with
`python src/scenario_benchmark.py --out outputs/another_batch --seed 42`.
The same seed reproduces the same runs with the same profiles and runtime.

## Timing v3

Keep the seed-42 cohort separate from earlier versions. Run IDs, event indices, workloads,
payload sizes, ports, decisions, splits and flags are paired with the original six-class
benchmark. Replacing timing does not create independent training examples. Do not use
the five class-conditioned flags as validation evidence. Train-only inverse-frequency
weights are in train_weights.csv. Select binary OR multiclass according to the task.

Every row has a positive elapsed_ms and policy_decision_ms. Use elapsed_ms for time
until the synthetic outcome, including rejection or a 100 ms deadline. Use latency_ms
(alias response_time_ms) only for responses. It sums network_latency_ms,
processing_time_ms and policy_decision_ms. Denied rows have only policy time.
Timeouts have no observed response. Bytes refer to simulated payload size, not delivery.
Never fill unavailable response times with zero or elapsed_ms. Jitter is the absolute
network delay change from the previous successful response on that flow within a run.
The first such response has no jitter. packet_loss_rate is a modeled probability
between 0 and 1 for allowed traffic. It is not an observed loss statistic.

The offline model combines workload, UTC business hours, correlated demand, payload
serialization at an assumed 100 Mbps, service cost and per-run target variation.
All constants and the timeout rule are assumptions. No VM or live network was used.
The standalone benign export shares this model via timing.csv keyed by run_id and
event_index, but its random stream differs from the old benign-only export.

Generation seed: 42
