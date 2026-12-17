# سجلات Windows لدراسة الحركة الجانبية ورفع الصلاحيات

الملفات مشتقة من سجلات تجارب خارجية منشورة في [Splunk Attack Data](https://github.com/splunk/attack_data/tree/1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques). تم تثبيت إصدار المصدر والتحقق من بصمة كل ملف مقابل مؤشر Git LFS. نسخة الترخيص مرفقة في LICENSE.txt. التعديل هنا استخراج حقول وصفية من XML وحجب أسماء الأجهزة والحمولات.

| سياق المصدر | تقنيات MITRE | ملفات المصدر | مشاهدات الأحداث |
|---|---|---:|---:|
| Lateral Movement | T1021.001 وT1021.002 | 8 | 103 |
| Privilege Escalation | T1548.002 | 5 | 21,041 |

اربط `events.csv` مع `sources.csv` باستخدام `source_id`. الرقم `source_event` هو ترتيب المشاهدة في ملف المصدر. يتضمن التسليم الوقت والقناة ومزوّد السجل ورقم الحدث ورقم التسجيل وبصمة الجهاز حيث تتاح. راجع رابط المصدر والـSHA-256 عند المقارنة. يمكن إعادة إنتاج الملفات باستخدام `python import_splunk.py` من هذا المجلد.

التصنيف موثق على مستوى سيناريو الملف. قد يحتوي السيناريو حركة عادية أو أكثر من تسجيل لنفس الحدث. عدد الصفوف يمثل مشاهدات، ولا يمثل عدد هجمات مستقلة. استخدم هذه السجلات لاستكشاف أدلة المضيف وربطها بتسجيلاتها قبل بناء مصنف للأحداث. تجهيز مصنف مُقيّم يتطلب أيضًا عينات سليمة مماثلة وتسجيلات اختبار مستقلة. تظل سجلات المضيف خارج تدريب موديل الـ20 خاصية للـFlows.

## Behavioral review export

From this directory run `python build_review.py review.csv` with internet access and a new local output path. Each row retains its manifest source ID and one-based XML event index. Empty CSV fields mean missing or pending. Local versioned heuristics flag remote interactive logons and selected elevation-related parent/child process pairs for human review. Unmatched events remain unlabeled. The tool preserves raw command lines as evidence; user_alias pseudonymizes only its own column. Treat CSV values as text when importing into spreadsheet software.
