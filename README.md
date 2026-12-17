# Digital Twin | Data & AI

ابدأ من [Flow Detector v3](Data%20and%20ai/AI_Flow_v3/README.md) لتشغيل الموديل أو تجهيز تقسيمات التدريب. كل المسارات تحت `Data and ai`.

| المطلوب | مكانه | وحدة الصف |
|---|---|---|
| تدريب وتقييم الموديل الحالي | [AI_Flow_v3](Data%20and%20ai/AI_Flow_v3) | اتصال شبكي واحد، 20 خاصية |
| مدخلات التدريب الأصلية | [Feature Selection](Data%20and%20ai/Feature%20Selection) | يشمل أنواعًا مختلفة، يقرأ الموديل خمسة ملفات محددة |
| بيانات المحاكاة والتوقيت | [Cyber Integration/timing_v3](Data%20and%20ai/Cyber%20Integration/timing_v3) | حدث أو تشغيل حسب الملف |
| مقارنة الجلسات | [Cyber Integration/calibrated](Data%20and%20ai/Cyber%20Integration/calibrated) | جلسة مشتقة من نفس الأحداث |
| مراجع الداتا وتحليل المخاطر | [Core data](Data%20and%20ai/Core%20data) و[Additional data](Data%20and%20ai/Additional%20data) | حسب المصدر |

[سجلات Windows الموثّقة للفئتين](Data%20and%20ai/Endpoint%20evidence/README.md) · [تقييم الحالات غير المألوفة](Data%20and%20ai/AI_Flow_v3/results/normal_review.json)

## تجهيز ملفات التيم

من جذر المشروع في PowerShell، جهّز البيئة أول مرة وشغّل أداة التقسيم.

```powershell
Set-Location 'Data and ai/AI_Flow_v3'
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe build_datasets.py
```

هتلاقي الملفات الناتجة في `Data and ai/Prepared`. عند إعادة التصدير اختار مسار جديد بنفس النمط باستخدام `--out ../Prepared-next`.

| المجلد المحلي | Train | Validation | Test | مفتاح الربط |
|---|---:|---:|---:|---|
| `Prepared/flows` | 246,135 | 52,690 | 52,685 | `flow_id` |
| `Prepared/cyber_runs` | 4,200 | 900 | 900 | `run_id` |

كل تقسيم فيه `features.csv` للمدخلات و`labels.csv` للتصنيفات. اقرأ مفتاح الربط كـ string واستبعده من مصفوفة التدريب. معرّف الـFlow بصمة للخصائص هنا، ومصدر الصف الأصلي متاح في ملف التصنيفات. مخارج الصفوف محلية. `manifest.json` بيوثّق البصمات والأعداد.

- `review` فيه مراجع الصفوف المتعارضة والمكررة، ومجموعة Infiltration المعزولة.
- `cyber_runs/train/weights.csv` فيه أوزان تجارب التشغيلات المحاكية فقط. الأعمدة الخمسة اللي المولّد بيربطها بالسيناريو مستبعدة من مدخلات التشغيلات.
- ملف `Privilege_Escalation.csv` يصف سجلات CVE مرشحة. سجلات Infiltration عددها 36، وتصنيفها كـLateral Movement يحتاج تحقق مستقل. الموديل الحالي بيصنّف أربع فئات.
- تمثّل raw وcalibrated وtiming_v3 نسخًا من نفس التشغيلات. اختار النسخة المناسبة للتجربة عشان تتجنب عدّ نفس الحدث أكتر من مرة.

[خطة التقييم والتسجيل المعتمدة للتيم](Data%20and%20ai/VALIDATION_PLAN.md)
