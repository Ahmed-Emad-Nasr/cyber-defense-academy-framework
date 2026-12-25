# معمارية الموقع

هذه الوثيقة تصف التصميم الموجود حالياً في نسخة الموقع الثابتة، وكيف ترتبط صفحات التدريب ومصادر البيانات وحالة المستخدم. للمقدمة وطريقة الاستخدام راجع [README.md](./README.md).

## 1. ملخص التصميم

الموقع مجموعة تطبيقات front-end مستقلة تعمل داخل المتصفح:

- صفحات HTML ثابتة تمثل مداخل التطبيقات.
- JavaScript عادي (Vanilla JS) يبني أجزاء من الواجهة ويعالج التوجيه والحالة.
- CSS محلي ومضمّن داخل بعض الصفحات؛ لا يوجد framework أو backend.
- بيانات الدروس والحالات مضمنة في ملفات JavaScript محلية وتُحمّل عند الحاجة.
- تقدم المتعلم يُحفظ في `localStorage`.

```mermaid
flowchart TD
    U[المتعلم / المتصفح]
    U --> P[index.html · Practice SPA]
    U --> X[specialist.html · Specialist Practice]
    U --> C[investigations.html · CaseDesk SPA]
    U --> W[workbench.html · Workbench SPA]
    U --> G[grc_lab.html · GRC SPA]
    U --> S[study.html · Study Center SPA]
    U --> F[foundations.html]
    U --> L[labs.html]
    U --> O[optional localhost mode]

    P --> PM[assets/app.js]
    PM --> PD[data/m1.js ... data/m12.js]
    X --> XD[assets/specialist.js + specialist_data.js]
    C --> CD[CaseDesk inline engine + casedesk data/add-ons]
    C --> CV[VMFILES / VM and tool add-ons]
    W --> WM[assets/wb.js]
    WM --> WD[wb_data.js + wb_add*.js]
    G --> GM[assets/grc_lab.js]
    GM --> GD[grc_lab_data.js + data2.js]
    S --> SM[assets/study.js]
    SM --> PD
    L --> LD[labs/manifest.js + labs files]
    O --> SW[service-worker.js + manifest.webmanifest]
    O --> OS[offline-server.cjs]

    P <--> LS[(Browser localStorage)]
    X <--> LS
    C <--> LS
    W <--> LS
    G <--> LS
    S <--> LS
    F <--> LS
    L <--> LS
```

الأسهم إلى `localStorage` تعني أن كل تطبيق يقرأ/يكتب مفاتيح محلية؛ لا توجد قاعدة بيانات مشتركة أو مزامنة عبر الإنترنت. يمكن فتح `index.html` مباشرة، أو تشغيل `start-offline.cmd` لفتح الخادم المحلي، أو استخدام استضافة HTTPS مثل GitHub Pages. يسجل `assets/offline.js` الـService Worker على HTTPS أو HTTP عبر loopback فقط (`localhost` و`127.0.0.1`). يخزّن الـService Worker ملفات التطبيق عند أول زيارة وملفات التدريب عند استخدامها؛ خادم localhost نفسه مربوط بـ `127.0.0.1` فقط.

## 2. الصفحات والتوجيه

### Practice

- المدخل: `index.html`.
- metadata التطبيق موجودة في عنصر JSON داخل الصفحة.
- المسارات الأساسية: `#/`, `#/start`, `#/exam`, `#/run`, `#/review`, `#/search`.
- الموديول: `#/m/{module}`، مع معرّفات اختيارية للجلسة والمجموعة والسؤال.
- `assets/app.js` يقرأ الـ hash ويعرض الصفحة المناسبة دون إعادة تحميل المستند.
- `data/advanced.js` يضيف casefile من أربعة أسئلة لكل موديول، وتدمجه Practice وStudy Center وFoundations محلياً؛ يحدّث Practice فهرسة الأسئلة وأعداد الموديولات من بيانات الامتداد.
- صفحات `module1.html` إلى `module12.html` متوافقة للروابط القديمة، وتستبدل نفسها بعنوان Practice داخل الموديول المناسب.

### Specialist Practice

- المدخل: `specialist.html`; بيانات المجالات في `assets/specialist_data.js` ومحرك التفاعل والتقييم المحلي في `assets/specialist.js`.
- أحد عشر مجالاً مستقلاً؛ لكل مجال أسئلة اختيار من متعدد، وقرارات سيناريو، وإجابة كتابية ذاتية التقييم.
- الحالة المحلية تحت المفتاح `soc-specialist-v1` وبنسخة بيانات `schema: 1`. تتضمن الصفحة استيراد/تصدير نسخة تقدم، وتمنع الكتابة إذا تعذرت قراءة الحالة كي لا تستبدل بيانات تالفة بصمت.
- التنقل العام يضيف Specialist Practice إلى الصفحات المنفصلة، بينما Practice وCaseDesk يضيفانه إلى قوائمهما الخاصة.

### CaseDesk / IMS

- المدخل: `investigations.html`; معظم shell ومحرك التطبيق وCSS الأساسي مضمن في HTML.
- التنقل داخلي بالـ hash (`#home`, `#alerts`, `#cases`, `#l1`, `#l2`, `#l3`, `#dash`, `#sim`, `#shift`, `#lab`, `#hunt`, `#dfir`, `#cards`, `#plan`, `#siem`, `#edr`, `#tip`, `#soar`, `#fw`, `#assets`, `#kb`, `#teach`, `#settings`, `#winvm` وغيرها).
- تفاصيل الحالة تستخدم `#c-{caseId}`، ويمكن لبعض الأدوات فتح حالات فرعية أو سيناريوهات.
- `go()` يدفع حالة history، و`render()` يختار العرض. `hashchange` يحدّث واجهة المستخدم عند استخدام روابط الهاش، وBack يرجع إلى نقطة التصفح السابقة.
- `assets/ux.js` يضيف زر رجوع، breadcrumb، طيّ مجموعات القائمة، وضع الأيقونات فقط وQuick Jump (`Ctrl/Cmd+K` أو `/`).
- `assets/ux.css` ينسّق إضافات التنقل والتقارير وCommand Center والـVM.
- `assets/ims_asset_risk.js` يضيف Asset & Vulnerability Triage ببيانات خيالية وتقدم محلي، دون فحص شبكات أو استعلام مصادر خارجية.
- `assets/coach.js` يضيف تلميحات سياقية، إجابات إرشادية محلية، ومراجعة مسودات تقديرية مع عرض الوقت منفصلاً؛ لا يتصل بخدمة ذكاء اصطناعي أو يرسل محتوى المستخدم.
- أيقونة Asset & Vulnerability تُضبط عبر مقاس SVG ثابت (`18×18`) لتبقى متناسقة مع بقية عناصر القائمة.
- إجراءات SOAR في تشغيلات Simulator تُحفظ داخل `simS.runs[id].plat`. صفحة Firewall & blocks تعرض هذه الحالات منفصلة عن حالة `soc-plat` الخاصة بـ lab estate، فلا تخلط بيانات تشغيلين أو توحي بتغيير جدار حقيقي.

### Workbench

- المدخل: `workbench.html`; المحرك `assets/wb.js`; البيانات في `assets/wb_data.js` وتمديد السيناريوهات والـtabletops في `assets/wb_add*.js`.
- المسارات تشمل `#/`, `#/sims`, `#/sim/{id}`, `#/fatigue`, `#/det`, `#/yara`, `#/suri`, `#/ioc`, `#/triage`, `#/purple`, `#/scripts`, `#/tabletop`, `#/pir`, `#/builder`, `#/class`, `#/cert`, و`#/finish`.
- المتغيرات العشوائية في السيناريوهات تُختار من pools ببذرة لكل محاولة. حالة التشغيل تتضمن الوقت، التنبيهات، القرارات، التذاكر، الأدلة، التواصل ونتيجة السيناريو.
- Sigma parser يستخدم `assets/yaml-lite.js` محلياً؛ يدعم subset المستخدم في التمارين ويرفض ميزات YAML المتقدمة غير المدعومة.

### GRC Lab

- المدخل: `grc_lab.html`; البيانات في `assets/grc_lab_data.js` و`assets/grc_lab_data2.js`; المحرك في `assets/grc_lab.js`.
- المسارات: الصفحة الرئيسية، `#/sim/{id}` للمحاكاة، و`#/case/{id}` للحالات.
- تستخدم المحاكاة/الحالات سجل نتيجة لكل معرّف، وتحتفظ بأفضل score في الحالة المحلية.

### Study Center

- المدخل: `study.html`; محرك الواجهة في `assets/study.js`.
- المسارات: `#/dash`, `#/review`, `#/cards`, `#/written`, `#/pp`, `#/present`, `#/secplus`, `#/knowledge`, `#/backup`.
- يحمل ملفات `data/m1.js` إلى `data/m12.js` وامتداد `data/advanced.js`، ويقرأ إجابات Practice من `localStorage` للقراءة، مع تخزين state منفصل للمراجعة ومزايا الدراسة.
- `#/knowledge` يدير الملاحظات والروابط المحفوظة محلياً داخل حالة Study Center. النسخ الاحتياطي يقتصر على مفاتيح المنصة المعروفة، ويتحقق من schema والقيم قبل الاستعادة مع محاولة rollback إذا فشلت الكتابة.

### Foundations وTraining Files

- `foundations.html` و`labs.html` صفحتان مستقلتان، والتفاعل فيهما مكتوب inline داخل الصفحة.
- `labs.html` يقرأ `labs/manifest.js` و`labs/advanced_manifest.js` و`labs/foundation_manifest.js` ويربط كل تمرين بملف تدريب محلي؛ التمارين الجديدة تعرض أسباب الإجابة وروبريك تقييم ذاتي محفوظاً محلياً.
- `assets/site-nav.js` يضيف روابط التطبيقات وشريط الموبايل للصفحات المنفصلة. Practice يبني شريطه من `assets/app.js`، وCaseDesk يستخدم قائمة الـsidebar وQuick Jump.
- `assets/site-nav.js` يوفّر أيضاً Course search من الصفحات المنفصلة، ويفتح بحث Practice في أسئلة الموديولات. يشمل فهرس Practice نص السؤال والحقول المتداخلة مثل تفسيرات الاختيارات.
- `assets/polish.js` يضيف زر الرجوع لأعلى، روابط مساعدة لصفحات المبتدئين، وبانر صفحة Start here؛ كما يحمّل `assets/offline.js` لربط manifest وتسجيل Service Worker عبر HTTPS أو localhost.
- `assets/polish.js` يحمّل أيضاً `assets/coach.js` للصفحات المنفصلة؛ Practice يحمّله عبر polish، وCaseDesk يحمّله مباشرة. Coach جزء من cache shell في Service Worker.

## 3. تنظيم الملفات

```text
Practice_Site/
├── index.html                 # بوابة Practice وmetadata الموديولات
├── specialist.html            # مسارات التخصصات الأمنية
├── investigations.html        # CaseDesk/IMS وواجهات SOC المضمنة
├── workbench.html             # SOC Workbench
├── grc_lab.html               # GRC Lab
├── study.html                 # Study Center
├── foundations.html           # دروس تأسيسية وجدول دراسة
├── labs.html                  # فهرس ومرشد ملفات التدريب
├── module1.html ... module12.html
├── manifest.webmanifest       # إعدادات التثبيت كـPWA بمسارات نسبية
├── service-worker.js          # تخزين shell والموارد المستخدمة محلياً
├── offline-server.cjs          # خادم static مربوط بـ127.0.0.1
├── start-offline.cmd          # مشغل localhost الاختياري على Windows
├── data/
│   ├── m1.js ... m12.js       # محتوى الموديولات، window.DQ[id]
│   └── advanced.js            # امتداد الأسئلة المتقدمة للموديولات
├── labs/
│   ├── manifest.js            # بيانات وصفية وأسئلة الملفات
│   ├── advanced_manifest.js   # تمارين PCAP والسجلات الإضافية
│   ├── foundation_manifest.js # تمارين Fresher وJunior وrubrics
│   └── *.pcap, *.log, *.csv   # عينات التدريب المحلية
├── assets/
│   ├── app.js                 # تطبيق Practice
│   ├── specialist.js          # محرك مسارات التخصص والتقدم المحلي
│   ├── specialist_data.js     # بنك الأسئلة والسيناريوهات التخصصية
│   ├── casedesk_data.js       # حالات CaseDesk الأساسية
│   ├── casedesk_add*.js       # حالات/توسعات CaseDesk
│   ├── ims_add.js             # Command Center والربط بنتائج المحاكاة
│   ├── ims_asset_risk.js      # جرد الأصول، heat map، وتدريب ترتيب الأولويات
│   ├── tabs_add.js             # Playbooks، تقارير وTerminal تدريبي
│   ├── score_add.js            # تقييم جودة التقرير
│   ├── coach.js                # تلميحات وسجل تقييم محلي يعمل دون إنترنت
│   ├── vm_files.js             # محتوى أدوات Analyst VM المحلي
│   ├── winvm_add.js            # واجهة Windows-like وإدارة النوافذ
│   ├── wb.js, wb_data.js,
│   │   wb_add*.js, wb.css      # Workbench ومحاكاته والـtabletops
│   ├── grc_lab.js,
│   │   grc_lab_data*.js        # GRC Lab ومحاكاته
│   ├── study.js                # Study Center
│   ├── site-nav.js             # روابط الموقع المشتركة
│   ├── ux.js, ux.css           # إضافات تجربة CaseDesk
│   ├── style.css, polish.css,
│   │   polish.js, fonts.css    # تنسيقات وأدوات عامة
│   ├── offline.js              # manifest وتسجيل Service Worker
│   ├── yaml-lite.js            # محلل YAML محلي لـWorkbench
│   └── fonts/                  # خطوط محلية
├── imgs/                       # صور/أصول تعليمية
├── tests/                      # اختبارات parser والمحتوى والتدريب وCoach والاستضافة
├── .github/workflows/         # النشر، فحص صحة الموقع كل يوم، والرجوع لنسخة سابقة
└── package.json                # أمر npm test؛ لا يوجد build pipeline
```

### ملفات Practice

`data/mN.js` ملفات JavaScript كلاسيكية تعرّف `window.DQ[N]`، ولا تُحمّل كلها عند بدء الصفحة. `assets/app.js` يضيف `<script>` للموديول عند الحاجة، ثم يبني فهرساً لمعرفات المجموعات والأسئلة. يحتفظ `index.html` بـ metadata مثل أسماء الموديولات وعدد الجلسات ومجاميع المحتوى.

### ملفات CaseDesk

`investigations.html` يعرّف عقد التطبيق والـrouter وأدوات التحقيق؛ ملفات `casedesk_data.js` و`casedesk_add*.js` تمدّ `CD_CASES` ببيانات الحالات. ملفات الإضافة الأخرى تضيف واجهات دون Backend:

- `tabs_add.js`: playbooks، تقارير الحالات وTerminal تدريبي.
- `score_add.js`: تقييم نص التقرير live.
- `ims_add.js`: Command Center ونتائج المحاكاة وسجل الإجراءات.
- `vm_files.js` و`winvm_add.js`: ملفات وأدوات Windows-like VM.
- `ux.js` و`ux.css`: تنقل، quick jump، breadcrumbs، responsive helpers.

### ملفات Workbench وGRC

- Workbench: `WB` هو نموذج البيانات الرئيسي؛ `wb_data.js` يعرّف pools والشخصيات والسيناريوهات، و`wb_add*.js` يضيف سيناريوهات وتمارين tabletop. `wb.js` يشغّل الواجهة ويحفظ تقدم كل تمرين.
- GRC: `GRCLAB.sims` و`GRCLAB.cases` هما المصدر؛ `grc_lab.js` يختار نوع المحاكي ويربطه بالمسار.

## 4. حالة المتعلم والتكامل بين التطبيقات

كل التطبيقات front-end فقط. التغييرات تُحفظ في `localStorage` لمصدر الصفحة الحالي. أبرز المفاتيح:

| التطبيق | المفاتيح الرئيسية |
|---|---|
| Practice | `dqp`, `soc-student`, `soc-xp`؛ توجد قراءة ترحيل لمفاتيح `dqp-m1` إلى `dqp-m7`. |
| CaseDesk | `soc-trainer-v1`, `soc-trainer-study-v1`, `soc-sim`, `soc-lab`, `soc-hunt`, `soc-dfir`, `soc-cards`, `soc-shift`, `soc-review`, `soc-soar`، `soc-query-history`, `soc-siem-history`, `soc-sim-query-*`، ومفاتيح فرعية `soc-ims-*` بما فيها `soc-ims-asset-risk`. |
| Workbench | `soc-wb-v1`. |
| GRC Lab | `grclab-v1`. |
| Study Center | `soc-study`. |
| Specialist Practice | `soc-specialist-v1`. |
| Foundations | `soc-found`. |
| Training Files | `soc-labs-done`. |

التكاملات المهمة:

1. Practice يقرأ `soc-xp` الذي تستخدمه CaseDesk لحساب XP المشترك، ويعرض اسم المتعلم من `soc-student`.
2. Study Center يقرأ `dqp` لمعرفة إجابات Practice وأخطائه، لكنه يحتفظ ببيانات المراجعة في `soc-study`.
3. SOC Simulator يكتب تاريخ التشغيل في `soc-sim`. `ims_add.js` يقرأ هذه النتائج ويعرضها في Command Center، مع إبقائها منفصلة عن queue metrics وإغلاق الحالات.
4. نسخ Study Center يصدّر مفاتيح المنصة المطابقة لأنماط `dqp*` و`soc-*` و`grclab-v1` فقط؛ لا يصدّر مفاتيح التخزين الأخرى ولا يعدّلها. أدوات التطبيقات الأخرى قد تصدّر subsets خاصة بها.

لا تضع بيانات إنتاجية أو أسراراً في هذه التطبيقات؛ التخزين محلي وغير مشفر.

## 5. نماذج المحاكاة ودرجاتها

- Practice يصحح أنواعاً محددة تلقائياً، ويعرض تفسير الإجابة. الكتابي والمقابلات قد تستخدم إجابة نموذجية وتقييماً ذاتياً.
- تقييم CaseDesk للتقرير يعطي score من 100 لعناصر مثل الأدلة، الحكم والتفسير، الإجراءات، الوضوح والتوقيت. الحكم على الحالة يُراجع بشكل منفصل.
- SOC Simulator يقيّم التصنيف والتصعيد وجودة التقرير، ويعرض النتيجة لكل تشغيل. Bonus السرعة يؤثر في XP فقط، لا في score التقرير.
- قبل تشغيل السيناريو، يختار المتعلم ملف تدريب Splunk أو Elastic أو Sentinel. يُحفظ الاختيار في تشغيل السيناريو، وتعرض Dashboard توزيع التنبيهات حسب النوع أو الشدة وقائمة التنبيهات المفتوحة القابلة للفرز.
- اختيار SIEM واجهة تدريبية لا يغيّر مصدر البيانات أو يتصل بالمنتج؛ محرك الاستعلام المحلي يدعم مجموعة فرعية من SPL/KQL وSigma.
- Documentation السيناريو تعرض إرشادات triage والتصنيف والتقرير وhandover وسياسات الشركة ومخزون الأصول. Handover notes تحفظ ضمن بيانات التشغيل المحلي.
- Workbench يقسم النتيجة بين جمع الأدلة، قرارات الاحتواء، التواصل والتوثيق. الأخطاء وأثرها تشرح بعد إرسال التقرير.
- GRC Lab يعرض النقاط والتفسير بعد القرار؛ يسمح ببعض درجات التقدير بدلاً من إجابة حرفية واحدة.

## 6. حدود الواقعية والتكاملات

### ما هو محاكاة

- Command Center يعرض عدداً من المقاييس المولّدة من نموذج ثابت للحالات. بيانات الإغلاق التي يدخلها المتعلم محلية وليست تذاكر SOC حقيقية.
- IP map لأغراض العرض بمواقع مصدر مولّدة؛ عناوين المختبر توثيقية أو خاصة.
- Enrichment يشبه VirusTotal/AbuseIPDB لكنه ناتج محلياً من IP، ولا يستعلم عن خدمة خارجية.
- بعض ATT&CK timelines مرتبة بحسب التكتيكات للتعلم، لا بحسب timestamp موحد.
- أزرار SOAR وTIP تحدّث حالة استجابة محلية للتدريب: حظر البريد منفصل عن قواعد Firewall/proxy، وتظهر حالتا lab estate وSOC Simulator كلٌ في سياقه. لا يوجد اتصال بـFirewall/IPS حقيقي.
- كل Query console يحفظ آخر 20 استعلاماً في `localStorage` بمفتاح منفصل حسب سياق التدريب. SIEM يصدّر نتائج البحث الناجحة إلى CSV؛ لا تغادر بيانات التدريب الجهاز.
- TIP يصدّر STIX 2.1 محلياً بمعرّفات UUIDv4 وأوقات حديثة؛ لا يصدر hash مختصراً كنمط صالح. حزم EDR triage JSON تعتمد على telemetry التدريب وتبقى محلية.
- SIEM، EDR، IDS/IPS، TIP، firewall، IAM، event viewer، terminal والتذاكر واجهات وبيانات داخل المتصفح وليست تكاملات منتج أو خدمة فعلية.
- Windows-like Analyst VM لا تشغّل Windows؛ الأدوات تقرأ بيانات تدريب محلية.

### حدود الملفات والأدوات

- Packet Viewer يقرأ classic PCAP ويعرض مجموعة محدودة من البروتوكولات والفلاتر. `pcapng` والتحليل العميق غير مدعومين.
- Terminal والـVM يستخدمان مجموعات ملفات أو استجابات تدريبية، لا ينفذان أوامر على نظام المضيف.
- Training files لا تحتوي على malware؛ ملفات `.csv` ليست ملفات Event Log ثنائية `.evtx`.
- Sigma YAML يستخدم parser محلياً يدعم subset موثق في واجهة Workbench. الروابط الاختيارية للمراجع الخارجية قد تتطلب اتصالاً.

## 7. الواجهة والتنسيق

- `assets/style.css`: القواعد العامة للتطبيقات التي تشاركه.
- `assets/polish.css` و`assets/polish.js`: تحسينات responsive، حركة، scroll، زر Back to top وبعض روابط المبتدئين.
- `assets/fonts.css` و`assets/fonts/`: Inter وJetBrains Mono وIBM Plex Sans Arabic محلياً.
- `assets/ux.css`: تنسيق الإضافات الخاصة بالتنقل، التقارير، Command Center والـVM داخل CaseDesk.
- `assets/wb.css`: تخطيط وتنسيق Workbench.
- صفحات CaseDesk وGRC وبعض الصفحات المستقلة تحتوي CSS/HTML inline؛ التغيير البصري فيها قد يحتاج تعديل الصفحة نفسها إضافةً للملفات المشتركة.

## 8. إضافة أو تعديل محتوى

### إضافة سؤال/مجموعة إلى Practice

1. أضف البيانات إلى ملف `data/mN.js` وفق بنية `window.DQ[N]` الحالية.
2. راجع `id` للمجموعة، نوع المجموعة، حقول العناصر، مفاتيح الإجابات والتفسيرات.
3. حدّث metadata داخل `index.html` (الأعداد والملخصات والفهارس ذات الصلة).
4. تأكد أن Study Center يستطيع تحميل البيانات إذا كان المحتوى يدخل في المراجعة أو الاختبارات.

### إضافة حالة CaseDesk

1. استخدم بنية الحالات الموجودة في `assets/casedesk_data.js` أو helper الإضافة `__mkCase`.
2. أضف الحالة إلى الملف المناسب `assets/casedesk_add*.js` مع الحقول التي تحتاجها قائمة التنبيه، التحقيق، التصنيف، التقرير والـATT&CK.
3. اجعل كل IP توثيقياً أو خاصاً وكل نطاق تدريب من `.example`. لا تستخدم مؤشرات تخص جهة حقيقية.

### إضافة سيناريو Workbench أو GRC

- Workbench: أضف السيناريو أو الـtabletop بالشكل الموجود في `assets/wb_data.js` أو `assets/wb_add*.js`، وتحقق من alerts/decisions/evidence/score ومسارات التقدم.
- GRC: أضف simulation أو case إلى `GRCLAB` في `assets/grc_lab_data*.js`، واربط `kind` بالدالة المناسبة في `assets/grc_lab.js`.

### إضافة ملف تدريب

أضف الملف إلى مجلد `labs/`، حدّث `labs/manifest.js` ببيانات المستوى والنوع والأسئلة والجواب، وتأكد أن صفحة الدليل والـVM تعرضانه. استخدم عناوين توثيقية ونطاق `.example` في أي بيانات جديدة.

## 9. التحقق والصيانة

لا يوجد build system أو dependencies خارجية؛ `package.json` يوفّر `npm test` للاختبارات المركّزة، بما فيها فحص صياغة كل ملفات JavaScript والتحقق من مسارات الاستضافة. تختبر suite ملفات التدريب وchecksums وعناوين IP والنطاقات، إضافةً إلى المحلل والمحتوى والتلميحات. بعد تغيير التنقل أو CSS، اختبر على الأقل:

- فتح كل صفحة من روابط التنقل المشتركة.
- hash routes الأساسية والرجوع للأمام/للخلف.
- عرض Desktop وموبايل مع تمرير قائمة التنقل عند الحاجة.
- حفظ التقدم وإعادة تحميل الصفحة.
- تحميل بيانات الموديولات والملفات المحلية.


## Phase 1 layout (Astro) — 2026-12-14

```
data/                 single source of truth (JSON, Zod-validated): company, assets, cases, sim, ti, kb, training, questions, practice
src/schemas/          Zod schemas for every data file (npm run check:data)
src/lib/              TypeScript engines: query-engine, header-analyser, grading, storage (versioned migrations)
src/islands/          Preact components (server-rendered by Astro, hydrated by classic scripts → works on file://)
src/client/           esbuild entries → legacy/assets/lib/cda-lib.js and assets/islands/*.js (IIFE)
src/pages/            Astro pages: routes.html (searchable site map) + one forwarding page per legacy hash route
src/routes.ts         route table (909 pages)
legacy/               the existing apps, unchanged; investigations.template.html + service-worker.template.js are filled at build
scripts/gen.ts        data/ + legacy/ → .build/public (Astro publicDir); generates legacy data files, bundles, service worker
scripts/build.ts      gen → astro build → checks (no root-absolute URLs) → dist/
tests/                legacy (on dist/), characterisation, migration, unit, smoke (Playwright)
```

```mermaid
flowchart LR
  D[data/*.json] -->|Zod + integrity| G[scripts/gen.ts]
  L[legacy/] --> G
  S[src/lib *.ts] -->|esbuild IIFE| G
  G --> P[.build/public]
  P --> A[astro build]
  AP[src/pages + islands] --> A
  A --> DIST[dist/ — file://, localhost, GitHub Pages]
```

## 23 December 2026: site bar, learning pages, full cases, offline v2

- **Look** `legacy/assets/cyber.css` is loaded last on every page except the classic CaseDesk. Read it from the top: tokens (`--cy-*` colours, `--s-*` severity, `--r1`/`--r2` corners, `--sec` the colour of the site area), then type, cards, buttons, tables, each page type, icons, and SentinelDesk at the end. Change a colour in the tokens, not in a component. The light theme is one block of the same tokens. `legacy/assets/practice.css` holds the layout of SentinelDesk and uses the `--px-*` tokens at its top. The classic CaseDesk keeps its own variables in `legacy/investigations.template.html` with the same values. Titles use Chakra Petch (`legacy/assets/fonts/`, SIL OFL, licence next to the files).
- **Area colour** `areaOf()` in `src/lib/nav/index.ts` puts `data-area` on the site bar (learn, practise, soc, ref); `cyber.css` reads it with `:has()` and sets `--sec`. A new page gets its colour when it is listed in `GROUPS` or matches a rule in `SUB`.
- **Site bar** `src/lib/nav/index.ts` holds the menus. `scripts/build.ts` puts the bar and the phone tab bar on every page except SentinelDesk and the classic CaseDesk; styles in `legacy/assets/nav.css`, behaviour in `legacy/assets/site-nav.js`. Entity pages carry a short bar that the script fills.
- **Learning pages** `path.html`, `glossary.html`, `commands.html`, `challenges.html` are static Astro pages built from `data/learn/*.json` (words, commands, challenges, goals: taken from the slide decks). `legacy/assets/learn.js` adds search, flashcards and progress (`localStorage "soc-labs-path"`).
- **Full cases** `cases.html` and `casefile/<operation>.html` come from `data/cases/*.json`: every category that starts with "Operation" becomes one page (`src/lib/nav/casefiles.ts`, `src/components/CaseView.astro`). New cases live in `data/cases/casedesk_ops.json`; run `npm run migrate:scenarios` after a change so that hosts, accounts and indicators exist in the company model.
- **Practice home** counts and the set-to-module map are generated from `data/` (`practiceHome` in `scripts/gen.ts`). The text without JavaScript is real content.
- **Pictures** stay as base64 bundles in `legacy/imgs/m*.js`; the build unpacks them to `imgs/q/*.webp`.
- **Question bank** is written in two compact files, questions first and explanations second (`src/lib/qbank/pack.ts`).
- **Service worker** small shell on install, the other files in the background when the connection allows it, unchanged files copied from the old cache on an update. `assets/offline-files.json` has a hash for each file; `offline.html` and `offline-server.cjs --check` use it.

## 24 December 2026: question repair and two new modules

- **Modules** are listed in `src/lib/modules.ts` (1 to 12, 14, 15). 14 is Incident Handling (SEC504), 15 is Digital Forensics (eCDFP, 67 sessions). 13 is the question bank of the Google Forms (alerts and authored questions); it lives in `data/questions` and `data/cases`. To add a module: write `data/practice/mN.json`, add N to that file, to the list in `legacy/assets/study.js`, to `META` in `legacy/index.html` and to `PARTS` and `NEXT` in `src/pages/path.astro`.
- **Repair:** 1,769 key-term questions had the same wrong options and answer since 15 December. All of them have their own options and answer again. In 1,365 "What does … mean" questions the note under a wrong option named the wrong term; the notes are built again from the definitions.
- **Same questions as the Google Forms** (`forms.json`, 24 December). Set IDs and the order of the old questions did not change, so the progress of the students stays.

## 24 December 2026, evening: SOC simulations by course

- `data/learn/sims.json` holds 664 challenges from the slide decks: `id` (`s<module>-<company>`), `m`, `s` (session key), `k` (kind: S, T, P, O, F, C, D, X, M), three questions, three answers, `do`, `ar` and `img`. The schema is `LearnSims` in `src/schemas/index.ts`.
- The pictures are in `legacy/imgs/sims/*.webp`.
- `src/pages/sims/[m].astro` makes one page for each course (`sims/m1.html` … `sims/m15.html`). It uses the same script and styles as `challenges.html` (`legacy/assets/learn.js`, `learn.css`); the buttons filter by kind. Results are stored with the others under `soc-labs-path`.
- `challenges.html` links to the twelve pages. *Find a page* finds every simulation by the name of the company.
- Module 7 has two new sessions: Bonus 40 (tools for strange files) and Bonus 41 (code, keys and containers).

## 25 December 2026: checks before and after a publish, daily health, restore

```text
push ─► build ─► deploy ─► live ─► package          pages.yml
          │                  └───► restore          (only when the live site is broken)
          └───► tests
every morning ─► live site health ─► publish again  site-health.yml (only when it is broken)
```

- **`scripts/health/`** holds the checks; each is a plain Node script that also runs by hand.
  - `check-build.ts` (gate): the offline list against the files, every link and picture of every page, headings on plain pages, the main pages, private files and real keys, size, and the number of pages compared with the live site.
  - `check-live.ts`: waits for the new version, then main pages (three looks before one counts as down), a part of all files by size and some by exact content, service worker, 404 page, private addresses, `robots.txt`, sitemap. It asks GitHub's status page first: during an incident of GitHub Pages nothing is put back.
  - `check-weekly.ts`, `check-speed.ts`: outside links, offline package, safe security updates, Lighthouse with a lowest score per category.
  - `tests-result.ts`, `browser-result.ts`, `publish-result.ts`: turn results into one readable report.
  - `indexnow.ts`: sends the pages that really changed (compared by content with the live site) to Bing and the other IndexNow engines. `archive.ts`: a dated copy on the Wayback Machine.
  - `release.sh`: puts the offline package in the release and keeps the one before it.
- **`tests/live/`** is one browser check used three times: on `dist/` before a publish (served like GitHub Pages by `pages-server.ts`), on the live site after it, and every morning. Tests named `main:` decide whether the site counts as broken: they must fail three times on the computer and on the phone.
- **`dist/build.json`** says which commit is live. It is not in the service worker or the offline list, because it changes with every build.
- **`.github/actions/report/`** opens, updates or closes one issue. The same findings do not send a second mail.
- **Same input, same output:** the detection rule pages used to show how many milliseconds the backtest took, so every build had another service worker and every offline copy was called old after each publish. The number is gone, and two builds of the same commit are now identical.
- `tests/unit/workflows.test.ts` checks the workflows themselves: scripts, jobs, outputs and rights that they use must exist.
