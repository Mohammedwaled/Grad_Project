# Flow Detector v3

الإصدار الحالي بيشغّل مصنّف ثنائي ومصنّف أربع فئات من نفس [عقد الـ20 خاصية](feature_contract.csv). الملفات الجاهزة في `models`، وتقارير الاختيار والتقييم في `results`. راجع [خريطة الداتا وتجهيز الملفات](../../README.md) و[دليل الـAPI](V3_README.md).

## التشغيل

نفّذ الأوامر من فولدر `Data and ai/AI_Flow_v3` بعد تثبيت [الاعتماديات](requirements.txt) داخل البيئة المحلية.

| الأمر في PowerShell | النتيجة |
|---|---|
| `.\.venv\Scripts\python.exe build_datasets.py` | مجلد Prepared بتقسيمات الـFlows وتشغيلات سايبر وملفات المراجعة |
| `.\.venv\Scripts\python.exe -m unittest discover -s tests -v` | التحقق من الداتا، تقسيم الصفوف، الموديلات والـAPI |
| `.\.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8001` | تشغيل محلي للمصنّفين عبر الـAPI |
| `.\.venv\Scripts\python.exe predict.py --input ../Prepared/flows/test/features.csv --output predictions.json` | توقعات ثنائية للـCSV |
| `.\.venv\Scripts\python.exe prepare_data.py` | إعادة إنشاء تدقيق المصادر وقوائم الصفوف المستبعدة محليًا |

## مصدر الداتا والتقسيم

يقرأ `prepare_data.py` خمس جداول من `Feature Selection`. نستخدم Benign وPort Scanning وBrute Force وWeb Exploitation للتدريب. نسجّل تصنيفات Lateral_Movement.csv الأصلية ونحجز صفوف Infiltration للمراجعة. التصنيف Web Exploitation يحتفظ بالتصنيف الفرعي Web Attack - Brute Force وفق المصدر.

من 352,161 صف، استُبعدت 146 حالة تعارض و469 نسخة مكررة، وحُجز 36 صف للتحدّي. المتاح للتدريب والتقييم 351,510 صف.

بنحافظ على التقسيم الأصلي للصفوف الباقية بعد مطابقة المدخلات بدقة float32. عند التكرار داخل أو بين المجموعات، الأولوية للتدريب ثم التحقق ثم الاختبار ثم التحدّي. عند اختلاف الفئة بنعزل المتعارضين. عدّادات الاستبعاد وبصمة التوزيع ومعرّفات المصادر في [تقرير الجودة](results/data_quality.json).

التقسيم داخلي لغياب معرّفات التسجيلات المستقلة. منع التكرار التام لا يثبت استقلال الأجهزة والأيام. لا توجد قياسات مستقلة لدقة الموديل على اللاّب. [التجهيز المطلوب لبيانات اللاّب](CYBER_HANDOFF.md).

## إعادة التدريب

التصدير والتدريب بيستخدموا نفس دالة التجهيز. تدريب النسخة الجديدة في مسار منفصل بيخلي النماذج الحالية متاحة أثناء التجربة. استخدم مجلدًا جديدًا لكل تجربة.

```powershell
.\.venv\Scripts\python.exe train.py --model-dir .venv/trial/models --results-dir .venv/trial/results
.\.venv\Scripts\python.exe train_multiclass.py --model-dir .venv/trial/models --results-dir .venv/trial/results
.\.venv\Scripts\python.exe diagnose.py --results-dir .venv/trial/results
.\.venv\Scripts\python.exe novelty.py --model-dir .venv/trial/models --results-dir .venv/trial/results
```

بنحسب الأوزان على التدريب فقط. الاختيار على مجموعة التحقق حسب Balanced Accuracy للثنائي وMacro F1 للأربع فئات. اختارت التجربة XGBoost في الحالتين. الـAPI بيتحقق من توافق بصمات ملفات التدريب وتقسيماتها بين النموذجين وتقرير الجودة.

## نتائج الاختبار الداخلي

| المصنّف | الصفوف | أخطاء | Macro F1 |
|---|---:|---:|---:|
| [XGBoost الثنائي](results/metrics.json) | 52,685 | 16 | 99.9632% |
| [XGBoost أربع فئات](results/multiclass_metrics.json) | 52,685 | 17 | 99.7346% |

الثنائي أعطى 10 إنذارات خاطئة وفاتته 6 حالات. الموديلان صنّفا كل سجلات Infiltration الـ36 كحركة طبيعية. تقييم الفئتين Lateral Movement وPrivilege Escalation يحتاج بيانات جديدة موثّقة.

## مراجعة الحالات غير المألوفة

تعلمنا 128 مركزًا من التدريب السليم فقط بعد تحويل لوغاريتمي وضبط المقياس. حددنا حد المسافة بالمئين 99 من التحقق السليم قبل تشغيل التحدّي. عند توافق المصنّفين على Normal وتجاوز المسافة الحد، تعرض الـAPI حالة Needs review. باقي الردود السليمة تعرض No known attack detected. التفاصيل في [التقييم](results/normal_review.json). من 36 حالة Infiltration اتحوّلت 17 للمراجعة وظلت 19 دون اكتشاف. في الاختبار تحولت 373 حالة سليمة إضافية للمراجعة. المراجعة ليست تشخيصًا لنوع الهجوم.
