# Cyber Digital Twin

## Quick start (Windows / PowerShell)

Run these from the project folder:

    .\run setup       # once: installs the requirements
    .\run validate    # check config\network.json
    .\run twin        # build the digital twin
    .\run test        # run all tests
    .\run graph       # export the graph from the default network configuration
    .\run security    # export the network security state
    .\run handoff     # export Cyber deliverables from existing logs
    .\run generate    # generate the existing logs and export the Cyber handoff and graph

`run.bat` always uses the project's `.venv`, so no activation is needed.

## Project layout

    config/network.json               the network description
    config/network.schema.json        the rules (JSON Schema)
    src/validate_config.py            stage 1 (schema) + stage 2 (relationships)
    src/build_twin.py                 config -> graph (networkx)
    src/attack_graph.py               export assets and firewall decisions to JSON
    src/analysis/                     criticality, exposure, and reachability analysis
    outputs/                          generated logs, ground truth, and reports
    tests/                            unit tests

## Attack graph

`run graph` writes `outputs/reports/attack_graph.json`. It can also take a
different network configuration with `run graph path\to\network.json`.
See [the example export](examples/attack_graph.json) for the default lab configuration.

The JSON has a `schema_version`, a `network_name`, and arrays of `nodes` and
`edges`. Nodes use the same asset IDs as the Twin and include the configured
criticality and the calculated asset criticality. Each directed edge represents
one configured connection and carries the firewall analysis status, rule ID
when one matched, and the reason. Consumers should check the edge's status
before treating the connection as reachable. The graph is a snapshot of the supplied network configuration.

## Cyber handoff

- `run security` writes `outputs/reports/security_state.json` with exposure findings,
  firewall decisions, and computed asset criticality from the same Twin configuration.
- `run handoff` validates the Ground Truth and event CSVs, then publishes a network
  snapshot, Security State, graph, Ground Truth, recorded paths and critical nodes,
  and an impact timeline under `outputs/handoff/`.
- `impact_records.csv` contains timestamps and observed targets and services from the
  logs. An event can report impact with the optional `affected_asset`,
  `affected_account`, and `affected_service` columns. Empty evidence fields produce
  an `unreported` status. The run's `in_lab` flag comes from Ground Truth.

Run the configuration comparison from the project root.

```powershell
.\.venv\Scripts\python.exe src\cyber_handoff.py compare before.json after.json
```

The command writes the two configuration snapshots and changes in configured
firewall decisions to `outputs/comparison/`.

To include recorded paths and impact for both sides, pass `--before-source` and
`--after-source` with their corresponding run output folders. Use the configuration
associated with each recording. The folders use the same `ground_truth/`,
`attacks/`, and `benign/` layout as `outputs/`. The command preserves the
recordings' lab verification flags.
