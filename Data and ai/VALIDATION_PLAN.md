# خطة تقييم Digital Twin

مرجع فريق Data وAI وCyber. خط الأساس هو الموديل وعتبات المراجعة في `459c76c`. البنود التالية معايير تسليم للتجارب القادمة.

## 1. اختبار مستقل لموديل الشبكة الحالي

- اختاروا تسجيلًا جديدًا معروف المصدر والتصنيفات. سجّلوا معرّف التجربة وبصمة الملف وسبب اعتباره مستقلًا عن التدريب والضبط. احتفظوا بحالات Infiltration الـ36 كمرجع تطوير.
- سجّلوا اسم مستخرج الـFlows وإصداره أو commit، أمر التشغيل، إعدادات انتهاء الاتصال، وتعريف الاتجاه عند بداية التدفق وعند FIN/RST. وثّقوا أي معلومة مجهولة عن المستخرج القديم.
- لكل عمود من [عقد الخصائص](AI_Flow_v3/feature_contract.csv) سجّلوا العمود المقابل، التعريف، الوحدة الأصلية ووحدة التدريب، الاتجاه والتحويل المطبق. راجعوا تدفقًا معروفًا من الـPCAP يدويًا للتحقق من الزمن واتجاه الحزم.
- اعملوا جدولًا من 20 صفًا. لكل خاصية احسبوا عدد القيم المفقودة وmin / median / max على السليم في التدريب وعلى السليم في التسجيل الجديد. فرق ×1000 يستحق التحقيق؛ اعتماد التحويل يحتاج دليلًا من تعريف المستخرج أو توقيت الحزم. اختلاف طبيعة الترافيك ممكن يغيّر التوزيع حتى مع صحة الوحدات.
- اعزلوا الصفوف غير الصالحة وسجّلوا عددها وسبب الاستبعاد. لو تعريف خاصية مؤثرة أو اتجاهها غير محسوم، سجّلوا نتيجة فحص التوافق كمعلّقة قبل تفسير أداء الموديل.
- بعد اجتياز التوافق، شغّلوا النسخة المثبّتة مرة على الاختبار. سجّلوا لكل فئة عدد العينات المكتشفة والفائتة والمحالة للمراجعة. وعلى السليم سجّلوا إنذارات الهجوم وإحالات المراجعة كلًّا على حدة مع المقام. أي تعديل لاحق يتقيّم على تسجيل مستقل آخر.

## 2. جدول أدلة Endpoint

ارجعوا للأصول الموثّقة في [سجل المصادر](Endpoint%20evidence/sources.csv). اربطوا كل مشاهدة بملف المصدر والحدث الأصلي واحتفظوا بتوقيت UTC واسم الجهاز أو معرّفه. استخرجوا الحقول المتاحة لكل نوع حدث مثل EventID وImage وParentImage وCommandLine وLogonType ومعرّف حساب مستعار. سجّلوا الحقول الغائبة كقيم مفقودة.

لكل دليل احتفظوا بسبب الاشتباه، القاعدة وإصدارها إن استُخدمت، وحكم المراجع. الحدث غير المحسوم يظل غير مصنّف. قبل تدريب أي موديل جهاز، اجمعوا تسجيلات سليمة مقابلة واحسبوا عدد التجارب المستقلة لكل فئة. افصلوا التجارب كاملة بين التدريب والتقييم.

## 3. تجربة واحدة لربط الشبكة بالجهاز

استخدموا نفس معرّف التجربة للـPCAP وسجلات Windows وسجل الخطوات. قبل وبعد التسجيل تحقّقوا من مزامنة ساعة ملتقط الشبكة وكل جهاز Windows مع مرجع وقت واحد. سجّلوا الانحراف المقاس ودقة القياس، واحتفظوا بالتوقيت الأصلي وإزاحته مع نسخة UTC بصيغة ISO 8601. استخدموا الإزاحة المسجّلة يوم التجربة عند تحويل التوقيت المحلي.

| معرّف التجربة | الجهاز ودوره (مصدر التجربة / هدف 1 / هدف 2 / ملتقط) | Hostname وIP | مرجع الساعة | الانحراف قبل / بعد |
|---|---|---|---|---|
| | | | | |

| الخطوة | البداية UTC | النهاية UTC | المصدر والهدف | الملاحظة المؤكدة | مرجع PCAP / Flow (5-tuple + FirstPacket_UTC) | مرجع سجل Windows |
|---|---|---|---|---|---|---|
| | | | | | | |

دوّنوا البداية والنهاية بالثانية على الأقل واحتفظوا بالدقة الأصلية عند توفرها. اختاروا نافذة الربط بناءً على الانحراف المقاس ودقة التسجيل. التسليم المقبول مثال يمكن تتبعه من عقدة في الـTwin إلى سجل الشبكة وحدث الجهاز من نفس التجربة، مع توضيح أي تطابق ملتبس. توالي التنبيهات يبرر الاشتباه؛ تأكيد الانتقال بين جهازين يحتاج دليلًا عليه.

### Capture and correlation checklist

- Candidate external source: [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html). Record the capture day, raw PCAP hash, labels and training provenance before accepting independence. Re-extracting an existing training capture with a different tool does not create a new test. A fresh paired Windows lab capture can serve both evaluations if its labels, classes and feature definitions are verified.
- Record capture hash, frame number, source IP and port, destination IP and port, protocol and first-packet UTC. For protocols without ports record null. Ports can be reused, NAT can translate endpoints, and timeouts can split connections. Retain ambiguous matches for review.
- Enable Sysmon network connection logging and confirm a known benign connection appears before collection. Match event 3 to the observed tuple within the measured clock window, then join event 1 by host and ProcessGuid. Store provider, channel and record ID for both. [Microsoft Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Generate the endpoint review CSV from pinned sources using the [export instructions](Endpoint%20evidence/README.md).
