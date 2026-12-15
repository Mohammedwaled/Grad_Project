# Cyber Digital Twin

دليل تشغيل برانش CYBER على Windows باستخدام PowerShell. كل الأوامر بتتكتب من فولدر المشروع. نواتج التشغيل بتتولد محليًا تحت outputs.

## 1. تجهيز المشروع وأول تشغيل

ثبّت Python 3.12 ثم نفّذ الأوامر دي بالترتيب. ملف run.bat بيستخدم بيئة المشروع .venv تلقائيًا بعد التجهيز.

| الخطوة | الكوماند | إيه اللي يطلع؟ | بيفيدنا في إيه؟ |
| --- | --- | --- | --- |
| تثبيت الاعتماديات | `.\run.bat setup` | فولدر .venv والاعتماديات | تجهيز المشروع أول مرة أو بعد تغيير requirements.txt |
| التحقق من الإعدادات | `.\run.bat validate` | رسالة VALID أو تفاصيل الأخطاء | يراجع بنية config/network.json والعلاقات بين الأجهزة والخدمات والقواعد |
| بناء التوأم الرقمي | `.\run.bat twin` | ملخص الأجهزة والاتصالات في التيرمنال | يوضح إن إعدادات الشبكة اتحولت لنموذج قابل للتحليل |
| تشغيل الاختبارات | `.\run.bat test` | عدد الاختبارات والنتيجة OK أو تفاصيل الفشل | يراجع سلامة الكود قبل ما تعتمد على المخرجات |

تقدر تمرر ملف شبكة بديل لأوامر validate وtwin وgraph كوسيط بعد اسم الأمر. لو المسار فيه مسافات، حطه بين علامتي تنصيص.

## 2. تحليل الشبكة وتصدير مخرجات Cyber

| الجزء | الكوماند | المخرج | استخدامه |
| --- | --- | --- | --- |
| خريطة الشبكة الأمنية | `.\run.bat graph` | outputs/reports/attack_graph.json | يعرض الأصول والروابط الموجّهة وقرار الفايروول لكل اتصال. راجع حالة الرابط قبل اعتباره قابلًا للوصول |
| الحالة الأمنية | `.\run.bat security` | outputs/reports/security_state.json | يجمع نتائج قابلية الوصول والتعرّض وأهمية الأجهزة |
| عيّنات اختبار ثابتة | `.\run.bat replay` | outputs/scenario_replay/ | يولّد سجلات اختبار Offline لثلاث فئات عشان نختبر قراءة الـCSV وتصدير الأدلة. السجلات متعلّمة بأنها ليست من اللاّب |
| جاهزية السيناريوهات | `.\run.bat readiness` | outputs/reports/cyber_readiness.json | يوضح تغطية الفئات الخمس حسب المصدر، وعدد المسارات المسجّلة وحالات التأثير الموثّقة |
| حزمة التسليم | `.\run.bat handoff` | outputs/handoff/ | يجمع الإعدادات والحالة الأمنية والخريطة مع Ground Truth والمسارات المسجلة وملف التأثير |
| تشغيل العرض الكامل | `.\run.bat generate` | سجلات العرض تحت outputs، وحزمة handoff، والخريطة، والـreplay، وتقرير الجاهزية | أسرع طريق لإنتاج مخرجات نموذجية للمراجعة أو العرض. استخدمه في checkout تجريبي لو عندك سجلات مهمة تحت outputs |

أمر handoff بيقرأ السجلات الموجودة. لو بتبدأ من غير سجلات، نفّذ generate الأول أو مرّر فولدر تسجيلات موجود بالأمر المخصص أدناه. ابحث عن recorded_paths.json للمسارات وimpact_records.csv للتوقيت والأثر. لما السجل ما يحددش أصل أو حساب أو خدمة متأثرة، التأثير بيتسجّل unreported. في [مثال للخريطة](examples/attack_graph.json) تقدر تستخدمه للتعرّف على شكل المخرج.

### مقارنة إعدادات الفايروول What-If

المثال بيقارن ملفي baseline وrestricted الموجودين على البرانش.

```powershell
.\.venv\Scripts\python.exe src\cyber_handoff.py compare config\lab\baseline.json config\lab\restricted.json
```

هيطلع before_config.json وafter_config.json وsecurity_comparison.json تحت outputs/comparison/. استخدم التقرير عشان تحدد الاتصالات اللي قرارها اتغيّر بين الإعدادين. لو عندك شروط متوقعة، مرّر --expectations مع JSON مناسب للملفين. المقارنة تخرج بكود 1 لو أي شرط فشل. لو عندك تسجيلات لكل نسخة، مرّر --before-source و--after-source مع فولدر السجلات المطابق لكل إعداد.

## 3. تصدير السجلات وتجهيز الداتا

### أ. حزمة تسليم من سجلات موجودة

فولدر التسجيلات لازم يحتوي ground_truth/ground_truth_v1.csv ومعاه سجلات الأحداث المرتبطة تحت attacks/ أو benign/. استخدم نفس run_id في Ground Truth والأحداث. المثال التالي يستخدم سجلات outputs بعد تشغيل العرض، وبيكتب CSV في فولدر جديد.

```powershell
.\.venv\Scripts\python.exe src\data_team_export.py --source outputs --out outputs\data_team_snapshot
```

**المخرج** جداول runs.csv وevents.csv وrun_features.csv لكل نوع مصدر، بالإضافة إلى coverage.csv وattack_coverage.csv. كرر --source لو هتضم فولدرات منفصلة. غيّر اسم فولدر --out لكل تصدير جديد. التفاصيل في [دليل تسليم الداتا](docs/data_team_handoff.md).

لتصدير حزمة Cyber من تسجيلات على شبكة مختلفة، مرّر الإعداد المطابق وفولدر التسجيلات.

```powershell
.\.venv\Scripts\python.exe src\cyber_handoff.py handoff --config "path\to\network.json" --source "path\to\capture" --out outputs\capture_handoff
```

### ب. محاكاة Benign لاختبار حجم الداتا

```powershell
.\.venv\Scripts\python.exe src\benign_benchmark.py --out outputs\benign_benchmark
```

**المخرج** 72 تشغيلًا و180,000 حدث Benign محاكى بالإعدادات الافتراضية. الحزمة data_team_benchmark.zip فيها الجداول، وتفاصيل التوقيت في timing.csv، وملف خطة جمع سجلات اللاّب. استخدم --events-per-run 10 لو عايز تجربة سريعة. مفيد لاختبار قراءة الداتا والتجميع على حجم أكبر. راجع [خطة اللاّب](docs/lab_data_plan.md).

### ج. محاكاة الست فئات وإصدار Timing v3

```powershell
.\.venv\Scripts\python.exe src\scenario_benchmark.py --out outputs\timing_v3_42 --seed 42
```

**المخرج** 6,000 تشغيل و360,000 حدث محاكى. افتح outputs/timing_v3_42/csv/ عشان تلاقي الأحداث، وتصنيفات التشغيل، وخصائصه، وأوزان التدريب، وملخص التوزيع. نفس الملفات متاحة مجمّعة في Cyber_Scenario_Benchmark.zip.

استخدم elapsed_ms لزمن الوصول لأي نتيجة وresponse_time_ms للأحداث اللي وصل لها رد. للتدريب اربط run_features.csv مع runs.csv باستخدام run_id وطبّق الأوزان على train فقط. الأمر بيولّد محليًا. النسخة المشتركة موجودة على [Data&Ai](https://github.com/Mohammedwaled/Grad_Project/tree/Data%26Ai/Data%20and%20ai/Cyber%20Integration/timing_v3). راجع [تعريف أعمدة التوقيت](docs/scenario_benchmark.md).

### لو خطوة وقفت

- لو ظهرت رسالة إن .venv مش موجودة، شغّل `.\run.bat setup` من جذر المشروع.
- لو ملف الشبكة طلع INVALID، صحّح رسائل التحقق قبل بناء الخريطة أو تصدير الحالة.
- لو benchmark أو تصدير الداتا رفض المسار لأن المجلد موجود، استخدم اسم جديد مع --out.
- لو تقرير التأثير أو التغطية فاضي، راجع مسار المصدر وتطابق run_id وتوفّر دليل التأثير في السجل. علامة in_lab بتوصف مصدر التسجيل، والتوليد Offline ما بيضيفش تسجيلات مقاسة من اللاّب.

## فلو التشغيل

```mermaid
flowchart TD
    A["تجهيز البيئة setup"] --> B["فحص الشبكة validate"]
    B --> C["بناء التوأم twin"]
    C --> D["خريطة الشبكة والحالة الأمنية"]
    C --> E["تشغيل العرض أو استخدام سجلات موجودة"]
    E --> F["Ground Truth والمسارات والتأثير"]
    E --> G["تقرير تغطية السيناريوهات"]
    F --> H["تصدير Cyber وتسليم CSV"]
    C --> I["محاكاة Benign أو Timing v3"]
    I --> J["CSV وخصائص وأوزان تدريب"]
    H --> K["تجهيز وتجارب Data &amp; AI"]
    J --> K
    K --> L["تقييم الموديل ثم ربطه بالويب"]
```
