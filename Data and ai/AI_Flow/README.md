| [انتقل للإصدار الحالي وتقرير التقسيم المصحّح](../AI_Flow_v3/README.md) | إصدار v2 التاريخي للمقارنة |
|---|---|

# Flow Detector v2 — Data & AI

**الحالة:** خلصنا Binary Classification تجريبية على Network Flow Data، ودربنا
Random Forest وXGBoost وقارنّا النتائج على نفس التقسيم. الموديل المختار XGBoost
بناء على Validation. **النتائج ممتازة داخل الداتا الحالية، لكن مش إثبات أداء على الـ Lab.**

## مصدر الداتا

Data&Ai commit [91a0cade](https://github.com/Mohammedwaled/Grad_Project/commit/91a0cadea04f641db596398a11432303421c07e3).
الفولدر المطلوب جنب AI_Flow هو `Feature Selection`؛ ملفات Benign وPort_Scanning
وBrute_Force وWeb_Exploitation وLateral_Movement. كل CSV فيها 20 مدخل و3 أعمدة labels.
المصدر وSHA-256 لكل ملف في results/data_quality.json.

دخلنا 352,161 سجل، عزلنا 146 سجل يمثلوا 73 مجموعة Features متطابقة
بـ Binary Labels متعارضة (Benign/Port Scanning)، وبعدها شلنا 116 نسخة مكررة
بنفس Features والـ Label. بقينا عند 351,899 سجل فريد.

| Split | Rows |
|---|---:|
| Train | 246,304 |
| Validation | 52,779 |
| Test | 52,780 |
| Rare challenge (36 Infiltration rows) | 36 |

عزلنا الـ Lateral Movement المسمى Infiltration من التدريب بسبب العدد القليل
وعدم إثبات صحة الـ Mapping. ما دخلناش CVE Knowledge Base أو Privilege Escalation
كـ attack flows. الـ Dataset نفسها مفيهاش Capture ID أو Timestamp أو Flow ID، عشان كده
استخدمنا تقسيم stratified على الـ Attack_Subcategory بعد منع أي تكرار مطابق
بين الـ Splits. ده تقسيم داخل نفس المصدر، مش اختبار مستقل على يوم أو Capture مختلف.

قيمة -1 في TCP initial window byte fields فضلت كما هي؛ دي قيمة sentinel في الملفات
مش Measurement سالبة. مفيش NaN أو Infinity في الـ 20 عمود.

## النتيجة الفعلية

Test = 52,780 flows، منهم 37,472 Normal و15,308 Attack. Threshold = 0.5.

| Metric | Random Forest | XGBoost |
|---|---:|---:|
| Accuracy | 99.9659% | 99.9716% |
| Balanced Accuracy | 99.9547% | 99.9684% |
| Attack Recall | 99.9281% | 99.9608% |
| False Positive Rate | 0.0187% | 0.0240% |
| Attack F1 | 99.9412% | 99.9510% |
| False positives | 7 | 9 |
| Missed attacks | 11 | 6 |

Always-Normal accuracy = 37,472 / 52,780 = 71.00%.
XGBoost اتحدد بالـ validation balanced accuracy (99.9807% مقابل 99.9625%).
التدريب استخدم Class Weights على Train فقط. مفيش tuning على test؛ الموديلين
اتبنوا بإعدادات ثابتة وSeed 42.

### XGBoost by test category — binary detection only

| category | detected correctly | total |
|---|---:|---:|
| Benign | 37,463 | 37,472 |
| Port Scanning | 13,610 | 13,612 |
| Brute Force | 1,373 | 1,373 |
| Web Exploitation | 319 | 323 |

الموديلين علموا صفر من الـ 36 Infiltration rows كـ Attack. دي ملاحظة مهمة
عن فشل الكشف عن النوع غير الممثل في التدريب. مش تقييم مؤكد لـ Lateral Movement،
ومش دليل إننا بندعم كل الهجمات. Privilege Escalation مش داخلة في موديل الـ Flow.

### Validation-only diagnostic

- XGBoost without Destination Port: balanced accuracy 99.9782%.
- XGBoost without Destination Port and both initial window fields: 99.7858%.

ده اختبار حساسية على validation فقط؛ الموديل المحفوظ لم يتغير.
النتيجة لا تنفي dataset shortcuts أو تشابه العينات غير المتطابقة.
الـ Feature Selection القديمة قد تكون أجريت على الداتا كلها، مفيش script أو
provenance كفاية لإثبات إنها train-only. لازم إعادة تقييم من original captures،
وبالأخص on the lab. لا تقارن مقاييس v1 التشغيلية وv2 كأنهم نفس المهمة: v1 run-level
على Synthetic Data، وv2 flow-level على external dataset.

## تشغيل في VS Code (Windows PowerShell)

حط فولدر AI_Flow تحت Data and ai، وافتح Terminal في جذر المشروع:

```powershell
cd "Data and ai/AI_Flow"
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe prepare_data.py
.\.venv\Scripts\python.exe train.py
.\.venv\Scripts\python.exe diagnose.py
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe predict.py --input YOUR_FLOW_FEATURES.csv --output predictions.json
```

`train.py` يحفظ الموديلين، يعمل selection على validation ثم يحسب test metrics ويطلع
نتائج وConfusion Matrices. `evaluate.py` يعيد تقييم الموديلات المحفوظة على نفس التقسيم
من غير تدريب. استخدم Python 3.12 والـ versions الموجودة في requirements.
On Linux/macOS, use `python3.12 -m venv .venv` and `.venv/bin/python`.
Never load joblib from an untrusted source. Model probabilities are not calibrated.

## ملفات النتائج

النسخة المرفوعة تحتوي على الكود والموديلين والنتائج المجمعة فقط.
الـ row-level artifacts والاستبعادات والـ split manifest بتتولد محلياً عند تشغيل prepare_data.py وtrain.py؛ مش مرفوعة على GitHub. استخدم Flow CSV من بيئتك للتجربة.

- models/xgboost.joblib — validation-selected baseline
- models/random_forest.joblib — comparison
- results/data_quality.json — verification and source hashes
- results/metrics.json / selection.json — scores and selection rule
- results/split_manifest.csv.gz — original CSV row numbers and assignments
- results/conflicts_excluded.csv / duplicates_excluded.csv — records isolated by audit
- results/test_predictions.csv.gz / rare_challenge_predictions.csv — predictions
- results/confusion_matrices.png — visual test results
- results/validation_ablation.json — diagnostic without potentially source-specific features
- predict.py — inference on your own feature CSV; no example flow rows are published

## المطلوب من Cyber عشان نستخدم الموديل فعلاً

راجع CYBER_HANDOFF.md. الموديل هنا بياخد **flow-level 20 features**؛
مش الـ run_features.csv ولا event logs الموجودة حالياً.
لازم نتفق على استخراج نفس الـ Features ونختبر على captures مستقلة من الـ Lab.
