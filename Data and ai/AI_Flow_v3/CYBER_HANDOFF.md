# Cyber → Data & AI: flow telemetry handoff

## المطلوب بالضبط

الموديل الثنائي وموديل الأربع فئات في Flow Detector v3 بيتعاملوا مع صف واحد لكل bidirectional network flow.
الـ Cyber branch الحالي (src/log_schema.py and docs/data_team_handoff.md) بيصدر
event rows فيها run_id, timestamp, source, target, protocol, port, state, latency_ms,
bytes وrun aggregates. ده مفيد للموديل الأول، لكنه لا يكفي لحساب الـ 20 flow columns
لأن فيه packet statistics وinter-arrival times وTCP window information غير موجودة.

لا تحول latency_ms إلى Flow Duration، أو عدد events إلى packet count، أو bytes
إلى packet length statistics. ولا تملى الـ Features غير المتاحة بصفر.

## المطلوب من الـ Lab

1. اجمع authorized packet/flow metadata من نفس شبكة الـ Twin، مع Normal Traffic
   وscenarios الموثقة. احتفظ بالـ raw capture بأمان مع Cyber؛ مشاركة metadata فقط.
2. استخدم flow extractor متسق مع مصدر الـ selected columns، وتأكد من exact tool
   version، units، flow timeout، اتجاه forward/backward، وطريقة حساب الـ IAT
   والـ duration. الـ CIC-style duration/IAT غالباً microseconds لكن لازم نتحقق
   من الـ original exporter قبل اعتبارها contract نهائي.
3. صدر `flow_features.csv` (بالـ 20 عمود في feature_contract.csv وflow_id).
4. صدر labels/provenance منفصلة: flow_id, capture_id, run_id, started_at_utc,
   ended_at_utc, scenario, label, in_lab, source/tool version. لا تدي كل flow في
   attack run label attack بشكل آلي؛ الـ background traffic ممكن يكون طبيعي.
   اربط الليبل بالـ Ground Truth/evidence على مستوى flow أو استبعد الحالات غير المؤكدة.
5. وفر captures مستقلة في train/validation/test، مع Normal Traffic من نفس
   البيئة، واهتم بتغطية Lateral Movement وPrivilege Escalation في الأول.
   الهدف المبدئي 30 runs لكل scenario في Cyber handoff ليس ضماناً إحصائياً.
6. افحص range/units/sentinel compatibility ونسبة الـ missing features،
   ثم اختبر XGBoost من غير تعديل الـ threshold على الـ independent lab holdout.
   إذا الأداء ضعيف، retrain على lab training captures واحتفظ بتقييم جديد مستقل.

## Feature family

| Family | Required measurement |
|---|---|
| Destination Port | Destination transport port |
| Flow Duration | First/last packet time difference, confirm units |
| Total Fwd Packets | Packet count in forward direction |
| Total Length of Fwd Packets | Total forward packet lengths |
| Packet/Fwd/Bwd Length metrics | Packet length mean, min, max, std using the source conventions |
| Flow Bytes/s and Bwd Packets/s | Rates with identical time denominator and zero-duration handling |
| Fwd IAT Mean/Min and Flow IAT Max | Packet inter-arrival statistics |
| Init_Win_bytes_forward/backward | Initial TCP window measurements and missing sentinel semantics |
| min_seg_size_forward | Minimum forward segment size per source exporter definition |

Exact column order is in feature_contract.csv. For each field verify the source
definition/units, rather than approximating from summarized logs. The API supports four flow classes. Endpoint-only privilege changes require independent evidence.
MITRE/CVE data belong to a separate context/risk pipeline.

## Acceptance before live use

- Verified feature schema and exporter parity.
- No label-derived columns, no overlap of captures across splits.
- Independent lab precision/recall/FPR and per-scenario coverage.
- Explicit handling of unknown or unrepresented attack families.
- Web integration only when runtime telemetry and model evaluation are acceptable.
