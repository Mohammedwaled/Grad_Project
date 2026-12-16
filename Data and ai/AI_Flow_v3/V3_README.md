# Flow Detector v3 — Binary + Multiclass + API

## النسخة الحالية

أعدنا تدريب النموذجين الثنائي ومتعدد الفئات على نفس التقسيم بعد عزل التكرار عند دقة float32. استخدمنا 246,135 صف للتدريب و52,690 للتحقق و52,685 للاختبار الداخلي. تفاصيل التنظيف والنتيجة الثنائية في [دليل الموديل](README.md).

| Model | Validation macro F1 | Test accuracy | Test macro F1 | Test balanced accuracy |
|---|---:|---:|---:|---:|
| Random Forest | 99.6287% | 99.9620% | 99.6162% | 99.5784% |
| XGBoost | 99.7401% | 99.9677% | 99.7346% | 99.8118% |

Selected XGBoost by validation macro F1. The internal test has 52,668 correct and 17 incorrect predictions.
Both multiclass models assigned all 36 held-out Infiltration rows to Benign.
Independent lab validation is pending. The supported categories are Benign, Port Scanning, Brute Force and Web Exploitation.

## تشغيل في VS Code

Use the AI_Flow_v3 folder shipped alongside Feature Selection.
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
This is closed-set classification; unusual agreed-normal inputs are referred using the validation-calibrated normal profile (see results/normal_review.json).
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
.\.venv\Scripts\python.exe novelty.py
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
