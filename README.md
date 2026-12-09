# Cyber Digital Twin

## Quick start (Windows / PowerShell)

Run these from the project folder:

    .\run setup       # once: installs the requirements
    .\run validate    # check config\network.json
    .\run twin        # build the digital twin
    .\run test        # run all tests
    .\run generate    # generate logs + ground truth and validate them

`run.bat` always uses the project's `.venv`, so no activation is needed.

## Project layout

    config/network.json               the network description
    config/network.schema.json        the rules (JSON Schema)
    src/validate_config.py            stage 1 (schema) + stage 2 (relationships)
    src/build_twin.py                 config -> graph (networkx)
    src/analysis/                     criticality, exposure, and reachability analysis
    outputs/                          generated logs, ground truth, and reports
    tests/                            unit tests
