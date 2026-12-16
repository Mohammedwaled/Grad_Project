# AI Models

The two versions are separate, with the same shared Feature Selection dataset.

| Version | Folder | Purpose |
| --- | --- | --- |
| Flow Detector v2 | [AI_Flow](AI_Flow/) | Binary normal/attack detection, original published v2 |
| Flow Detector v3 | [AI_Flow_v3](AI_Flow_v3/) | Binary and four-class flow classification, plus local FastAPI inference |

Start with the [v2 README](AI_Flow/README.md) or [v3 guide](AI_Flow_v3/V3_README.md).
The v3 folder includes the saved binary and multiclass models, source, tests, aggregate results, and demo requests.
Both versions are experimental. They require the exact 20 flow features and have not been independently validated on the live Digital Twin lab.
