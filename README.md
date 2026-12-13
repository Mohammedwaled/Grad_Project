# Cyber Digital Twin

## Quick start (Windows / PowerShell)

Run these from the project folder:

    .\run setup       # once: installs the requirements
    .\run validate    # check config\network.json
    .\run twin        # build the digital twin
    .\run test        # run all tests
    .\run graph       # export the graph from the default network configuration
    .\run generate    # generate logs, validate ground truth, and export the graph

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
