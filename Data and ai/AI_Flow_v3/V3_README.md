# Flow Detector v3 — Binary + Multiclass + API

## عملنا إيه؟

- احتفظنا بالـ Binary Detector v2 (XGBoost) بدون تغيير التدريب.
- دربنا RF وXGBoost للـ 4-class classification على نفس الـ cleaned flow rows
  ونفس تقسيم v2: 246,304 train / 52,779 validation / 52,780 test.
- اخترنا موديل الـ Multiclass حسب Macro F1 على validation فقط.
- عملنا FastAPI endpoint للـ Binary وMulticlass مع validation صارم للـ 20 features.
- لا يوجد ربط Live بالـ Lab أو Web، ودي نسخة experimental فقط.

## النتائج

| Model | Validation macro F1 | Test accuracy | Test macro F1 | Test balanced accuracy |
|---|---:|---:|---:|---:|
| Random Forest | 99.5492% | 99.9640% | 99.6558% | 99.6558% |
| XGBoost | 99.7788% | 99.9659% | 99.6961% | 99.8111% |

Selected: XGBoost. On 52,780 test rows: 52,762 correct / 18 incorrect.

| Class | Correct / test rows | Recall |
|---|---:|---:|
| Benign | 37,462 / 37,472 | 99.973% |
| Port Scanning | 13,607 / 13,612 | 99.963% |
| Brute Force | 1,372 / 1,373 | 99.927% |
| Web Exploitation | 321 / 323 | 99.381% |

The binary and multiclass test sets are internal dataset partitions; they are not
capture-independent lab tests. There are no capture IDs in the selected source.
All 36 excluded Infiltration records were assigned Benign by both multiclass
models. Lateral Movement and Privilege Escalation remain unsupported.
The high scores do not establish generalization to new attacks or real networks.

## تشغيل في VS Code

Place AI_Flow_v3 under Data and ai, alongside Feature Selection (same v2 source).
The trained binary and multiclass artifacts are already present.

```powershell
cd "Data and ai/AI_Flow_v3"
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001/docs for the API docs.

Test with PowerShell (another terminal inside AI_Flow_v3):

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8001/health"
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/v1/predict" -ContentType "application/json" -InFile "demo_request.json"
```

The demo values are **artificial schema-test values**, not an observed flow or
accuracy evidence. Use the exact validated 20 features from Cyber instead.

Routes:

- GET /health — loaded model status.
- GET /v1/schema — exact input feature names, supported classes, batch limit.
- POST /v1/predict — JSON object with flows (1 through 256); each flow needs
  unique flow_id, optional run_id, features with the exact 20 numeric values.
  Missing/extra/label columns, nonfinite numbers, invalid sentinels and duplicate
  IDs are rejected with 422. Only trusted model artifacts from this folder load.

The result includes binary classification, 4-class probabilities, an agreement
flag, and a display prediction. If binary and multiclass disagree on attack
versus benign, display "Needs review". Agreement does not ensure correctness.
This is closed-set classification; no robust unknown-attack rejection is claimed.
Probabilities are uncalibrated. The response also includes a models array shaped
for the Web AI review JSON import (optional run_id retained).
A new backend/web integration still needs an agreed flow capture and auth design.
Do not expose this API externally; it is localhost development code with no
authentication or production rate limiting.

## Reproduce and test (same source snapshot)

```powershell
.\.venv\Scripts\python.exe prepare_data.py
.\.venv\Scripts\python.exe train.py
.\.venv\Scripts\python.exe train_multiclass.py
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Row-level audit/prediction outputs are generated locally and are not included
in this review distribution; prepare_data.py regenerates the split manifest.
Do not publish them. Aggregate metrics, saved models and source are included.

## Next step

Cyber provides the 20 flow-level features with consistent measurement semantics
and independent flow/run/capture truth as listed in CYBER_HANDOFF.md. We evaluate
both models on captures; then build the Web transport around the JSON contract.
Do not claim detection of Lateral Movement or Privilege Escalation until covered.
