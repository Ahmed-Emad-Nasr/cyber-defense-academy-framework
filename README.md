# Cyber Defense Academy Framework

[![Validate and deploy](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/pages.yml/badge.svg)](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/pages.yml)

**Live demo:** https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/

An offline-first cybersecurity training platform covering SOC operations, incident response, threat hunting, digital forensics, detection engineering, and governance, risk and compliance (GRC). It runs entirely in the browser: no backend, no database. A build step (`npm run build`, Astro) produces the static site in `dist/`. Progress is saved locally, and the site can be installed as a PWA and used without internet after the first visit.

![Practice home](docs/screenshots/practice.png)

## Features

- **Practice:** 12 modules with 12,517 learning items (lessons, labs, quizzes, glossary, investigation cases, written and interview questions), 9,282 of them auto-graded with explanations. Includes timed exams, a mistakes queue, and full-text search.
- **CaseDesk (SOC investigation trainer):** 384 training alerts across L1–L3 queues, case management and handover notes, and a SOC Simulator with 45 scenarios (296 alerts). Every case and alert opens with a generated summary (who, what, when, where, what is at stake, evidence collected/missing, next three actions, related records, SLA and shift owner); the verdict and ATT&CK mapping appear only after you decide, and your own written summary is scored. Includes mock SIEM, EDR, TIP, and SOAR consoles, STIX 2.1 export, a Linux-style analyst terminal, and a simulated Windows workstation.
- **Local query engine:** a teaching subset of Splunk SPL and Microsoft KQL that runs in the browser, with unsupported syntax reported as errors rather than ignored.
- **SOC Workbench:** five multi-alert incident scenarios, a 200-alert alert-fatigue queue, Sigma, YARA, and Suricata rule testing against labelled events, IOC extraction, static malware triage, and tabletop exercises.
- **GRC Lab:** 29 interactive simulations and 12 case files covering risk assessment, ALE/ROSI, Statement of Applicability, audit sampling, vendor risk, BIA, PCI DSS scoping, and DPIA.
- **Specialist tracks:** 16 domains, including cloud, IAM, AppSec, CTI, DFIR, OT/IoT, Active Directory, and AI security.
- **Training files:** 72 PCAP captures and 50 log files (Fresher to Senior) with step-by-step guides; the network pack also ships SHA-256 checksums. All data is synthetic and contains no malware.
- **Dark Souls company model & CMDB:** a fictional company (`corp.example`) with sites, departments, people, accounts, services, policies, risks and changes, and a CMDB of every asset class (endpoints, servers, network, cloud, SaaS, identity, data, external assets, software and real CVEs) with owners, criticality, risk scores, log-source and detection coverage, and CSV/JSON import/export. Every alert, case and log row links to the entities behind it.
- **Offline Study Coach:** rule-based hints and a transparent 100-point rubric for written answers. It is not an AI model and sends no data anywhere.

| CaseDesk | SOC Workbench | GRC Lab |
|---|---|---|
| ![CaseDesk](docs/screenshots/casedesk.png) | ![SOC Workbench](docs/screenshots/workbench.png) | ![GRC Lab](docs/screenshots/grc.png) |

## Roadmap

The platform is being rebuilt as an Astro-based, company-in-a-box SOC academy. See [docs/plan.md](docs/plan.md) (phases and decisions), [docs/audit.md](docs/audit.md) (current state), [docs/open-questions.md](docs/open-questions.md) and [docs/coverage-gaps.md](docs/coverage-gaps.md).

## Tech

Astro 7 (static output) + TypeScript + Preact islands bundled as classic scripts, so the built site also works from `file://`. Content lives in `data/` (JSON validated by Zod); the legacy apps in `legacy/` are assembled with it at build time. Engines (query engine, header analyser, grading, storage) are TypeScript modules in `src/lib/`. A generated service worker provides offline caching. CI: typecheck → `npm run check:data` → `npm run build` → `npm test` → Playwright smoke (desktop + mobile, `file://` and offline) → deploy `dist/`.

## Run locally

No install: download the **cyber-defense-academy-offline** artifact from the latest GitHub Actions run, unzip it, and open `dist/index.html`.

From source (Node.js ≥ 22.23): `npm install`, `npm run build`, then open `dist/index.html`, or run `start-offline.cmd` / `npm run preview` for localhost mode with the service worker.

## Notes

All scenarios, people, companies, and indicators are fictional, and every security integration is simulated. Product and course names belong to their owners; see [NOTICE.md](NOTICE.md). Copyright © 2026 Ahmed Emad Eldeen Nasr. All rights reserved; see [LICENSE](LICENSE).

The full documentation in Arabic follows below.

---

# منصة Cyber Defense Academy Framework

موقع تدريبي ثابت يعمل داخل المتصفح، يجمع أسئلة الدبلومة، محاكاة شغل SOC، وتمارين عملية ببيانات تدريبية مصطنعة. لا يحتاج Backend أو قاعدة بيانات؛ التقدم يُحفظ محلياً في المتصفح.

> **مهم:** المنصة للتدريب فقط. أسماء الأشخاص والشركات والأحداث ومؤشرات الاختراق في السيناريوهات بيانات خيالية. لا تتصل المنصة بـ SIEM أو EDR أو Firewall حقيقي، ولا تنفذ إجراءات أمنية على أجهزة فعلية.

## التشغيل

1. **بدون تثبيت:** نزّل artifact اسمه **cyber-defense-academy-offline** من آخر تشغيل في تبويب **Actions**، فكه، وافتح `dist/index.html`.
   **من الكود:** ثبّت Node.js 22.23 أو أحدث، ثم `npm install` و`npm run build`، وافتح `dist/index.html`.
2. صفحة Practice هي البوابة التي تحتوي على الموديولات والأسئلة؛ لذلك رابط **Practice questions** المحلي يرجع إلى هذه الصفحة.
3. التنقل بين التطبيقات يتم من الشريط العلوي أو شريط الموبايل. داخل كل تطبيق، تغيّر روابط `#...` الصفحة الفرعية دون إعادة تحميل المستند.
4. كل الصفحات لها كمان عناوين حقيقية (مثل `casedesk/tip/mitre.html` و`casedesk/cases/PA027.html` و`practice/m/10/18.html`) وقائمة بحث بكل الصفحات في `routes.html`؛ الروابط القديمة `#...` شغالة زي ما هي.

يمكن فتح الموقع من مجلد محلي أو وضعه على استضافة ملفات ثابتة. عند الانتقال بين `file://` و`http(s)://` أو تغيير المتصفح/المسار، قد لا يظهر التقدم المحفوظ سابقاً؛ التخزين مرتبط بالمتصفح ومصدر الصفحة.

## الرفع إلى GitHub Pages

ملف `.github/workflows/pages.yml` عند كل push وpull request: يثبّت الحزم، يعمل typecheck، يتحقق من البيانات (`npm run check:data`)، يبني (`npm run build`)، يشغّل `npm test` واختبارات المتصفح (كمبيوتر وموبايل، `file://` ودون اتصال)، ثم ينشر `dist/` تلقائياً عند push إلى الفرع الافتراضي، وينشر كمان نسخة offline للتحميل.

1. ارفع ملفات المشروع إلى مستودع GitHub.
2. من **Settings → Pages → Build and deployment** اختر **GitHub Actions** كمصدر النشر.
3. ادفع إلى الفرع الافتراضي؛ تابع التحقق والنشر من تبويب **Actions**، ثم افتح الرابط الظاهر في **Settings → Pages**.
4. محلياً قبل الرفع: `npm run check:data` ثم `npm run build` ثم `npm test` (و`npm run test:smoke` لاختبارات المتصفح).

المسارات النسبية في الموقع تسمح باستضافته على نطاق GitHub Pages أو تحت مسار مستودع. HTTPS على Pages يفعّل تسجيل Service Worker؛ يجب زيارة الصفحات والملفات الكبيرة مرة واحدة أثناء الاتصال حتى تُتاح لاحقاً دون إنترنت. التقدم يبقى محلياً في المتصفح ولا يُرفع إلى GitHub.

قبل جعل المستودع عاماً، راجع الملفات للتأكد من عدم وجود بيانات خاصة أو مواد لا تملك حق نشرها. المشروع محمي بحقوق نشر كاملة (All rights reserved) حسب ملف [`LICENSE`](./LICENSE)، والخطوط ومكونات الطرف الثالث مذكورة بتراخيصها في [`NOTICE.md`](./NOTICE.md).

## صفحات الموقع

| الصفحة | الغرض |
|---|---|
| [`index.html`](./index.html) | بوابة Practice: أسئلة الدبلومة، الاختبارات، البحث، المراجعة والتقدم. |
| [`specialist.html`](./specialist.html) | تمارين تخصصية مستقلة عبر 16 مجالاً أمنياً، بأسئلة وقرارات حالات وتدريب كتابي. |
| [`investigations.html`](./investigations.html) | CaseDesk: مكتب SOC تدريبي للحالات، الطوابير، المحاكاة وأدوات التحقيق. |
| [`workbench.html`](./workbench.html) | SOC Workbench: تمارين استجابة للحوادث، أدوات تحليل، وقرارات على مدار محاكاة زمنية. |
| [`grc_lab.html`](./grc_lab.html) | مختبر تفاعلي لحوكمة وأمن ومخاطر وامتثال (GRC). |
| [`study.html`](./study.html) | Study Center: مراجعة متباعدة، بطاقات، تدريب كتابي، ملاحظات وروابط محفوظة، ونسخ احتياطي. |
| [`foundations.html`](./foundations.html) | ثمانية دروس تأسيسية وجدول دراسة تقديري للمبتدئين. |
| [`company.html`](./company.html) · [`entities.html`](./entities.html) | الشركة الوهمية Dark Souls وكل كياناتها (أشخاص، حسابات، أجهزة، شبكات، خدمات…) مع صفحة لكل كيان وبحث شامل. |
| [`practice.html`](./practice.html) | **SentinelDesk — منصة الـ SOC الموحدة (كل الـ alerts والسيناريوهات وحالات CaseDesk):** طابور alerts (Main / Investigation / Closed) مع take ownership، playbook لكل alert بيتقيّم بالنقاط، SIEM بشكل Splunk (fields، timeline، statistics، visualization)، EDR فيه Processes وNetwork Action وTerminal History وBrowser History وcontainment، Email Gateway، Threat Intel، Sandbox، ووضع shift بساعة وDashboard وCase Reports (MTTR، dwell time، points). |
| [`qbank.html`](./qbank.html) | **بنك الأسئلة:** 12,938 سؤال بمجالات ومستويات، practice تكيفي، flashcards، exam simulator بتقييم لكل مجال، خطة مذاكرة، وفورم لكتابة أسئلة جديدة. |
| [`grc.html`](./grc.html) | مساحة الـ GRC: مكتبة controls واحدة مربوطة بـ 8 frameworks (ISO 27001:2022، NIST CSF 2.0، 800-53، CIS v8، SOC 2، PCI DSS 4.0، GDPR، قانون حماية البيانات المصري 151/2020)، فعاليتها محسوبة من البيانات، وissues أوتوماتيك، وrisk register بيتأثر بالحوادث، والموردين، والخصوصية (ساعة إبلاغ الاختراق)، والـ BCP/DR، وتمارين بتتقيّم. |
| [`vm/windows.html`](./vm/windows.html) | الـ VMs واللابات: محطة Windows (Event Viewer وXML، Process Explorer، Autoruns، Registry، Defender، PowerShell، أدوات hash/strings/PE)، وسيرفر Linux بـ shell حقيقي فوق لوجز السيرفر، و8 لابات جديدة (purple-team وتحليل malware وإيميل وPCAP) + لابات الـ DFIR القديمة. المهام بتتصحح أوتوماتيك من بيانات الجهاز. |
| [`soc.html`](./soc.html) | كونسولات الـ SOC: داشبوردات للمحلل والمدير والإدارة وشاشة wall حية، وEDR، وIdentity (مع تقييم الـ conditional access)، وNetwork (firewall/proxy/DNS/WAF)، وEmail gateway، وITSM، وSOAR مع approval وrollback وaudit log. كل رقم محسوب من البيانات وبيتغير مع أفعال الطالب. |
| [`tip.html`](./tip.html) | منصة الـ Threat Intelligence: آلاف المؤشرات بأنواعها، الفاعلين والحملات والتقارير، الـ enrichment (WHOIS، passive DNS، ASN، شهادات، sandbox)، الـ sightings في اللوجز الحقيقية، تقييم جودة الـ feeds ومحاكي الـ ingestion، bulk lookup وdefang، وتصدير/استيراد STIX 2.1 وMISP وCSV، واقتراح قاعدة detection من أي مؤشر. |
| [`detections.html`](./detections.html) | مكتبة الـ detections: قواعد Sigma/SPL بالـ ADS، heat map للـ ATT&CK، كتالوج كل قواعد التنبيهات، محرر قواعد بيعمل backtest وتقييم وإصدارات جوه المتصفح، واختبارات التحقق. |
| [`cmdb.html`](./cmdb.html) | الـ CMDB: الجرد، تغطية اللوجز والـ detections، لوحات EDR/patch/backup، المخاطر، الثغرات، الاعتماديات، الشبكة، السحابة، الهوية، البيانات وأدوات الأمن. |
| [`labs.html`](./labs.html) | دليل وتنزيل ملفات التدريب مع تصفية بحسب المستوى والنوع والبحث. |
| `module1.html` إلى `module12.html` | صفحات توافق قديمة تعيد التوجيه إلى الموديول المقابل في Practice. |
| [`404.html`](./404.html) | صفحة "غير موجودة" تظهر على GitHub Pages عند فتح رابط خاطئ، مع روابط للرجوع. |

توجد أيضاً صفحات [ARCHITECTURE.md](./ARCHITECTURE.md) لشرح البنية الحالية، و[PROJECT_BLUEPRINT.md](./PROJECT_BLUEPRINT.md) لمتطلبات المنتج ومخرجات التصميم وخطة التنفيذ المرحلية.

## Practice: محتوى الموديولات

تحتوي البوابة على 12 موديولاً. الأعداد التالية مأخوذة من بيانات الواجهة الحالية، وقد تتغير عند تحديث المحتوى. “العناصر” تشمل أنواعاً مختلفة من التعلم، وليست كلها أسئلة اختيار من متعدد.

| رقم | الموديول | الجلسات | عناصر المحتوى |
|---:|---|---:|---:|
| 1 | Network Fundamentals | 12 | 981 |
| 2 | Operating Systems: Linux & Windows | 8 | 468 |
| 3 | CompTIA Security+ | 17 | 2,011 |
| 4 | Attack Module | 19 | 1,320 |
| 5 | SANS SEC450 Blue Team | 17 | 1,306 |
| 6 | QRadar & Splunk | 8 | 523 |
| 7 | Bonus Sessions & SOC Tools | 27 | 656 |
| 8 | Interview Prep · Questions & Handbook | 40 | 1,663 |
| 9 | Threat Hunting · eCTHP syllabus | 16 | 605 |
| 10 | Incident Response · eCIR syllabus | 21 | 1,214 |
| 11 | Tools Lab · Walkthroughs & Hands-on Practice | 30 | 845 |
| 12 | GRC Track · WE Innovate | 28 | 925 |

تضم المسارات **12,517 عنصر محتوى**، منها **9,282** مصنفة للتقييم الآلي، وتشمل 48 سؤال حالة متقدماً جديداً. كل سؤال جديد يشرح الإجابة الصحيحة وأسباب استبعاد كل اختيار آخر. كشف فحص البنك القديم عن 223 سؤال اختيار من متعدد ينقصها شرح خيار خاطئ واحد أو أكثر؛ تعرض الواجهة عدد الشروح المتاحة بدلاً من ادعاء اكتمالها. تُحدّث metadata من بيانات الموديولات الحالية.

الأنواع تشمل دروساً، مختبرات، اختبارات، مصطلحات، حالات تحقيق، أسئلة كتابية ومقابلات. الإجابات الآلية تعرض تفسيراً، بينما بعض الأسئلة الكتابية ذاتية التقييم مع إجابات نموذجية وwalkthroughs.

### أدوات Practice

- **Home:** الموديولات، التقدم، الرتبة، XP، وآخر موضع دراسة.
- **Start here:** شرح طريقة الاستخدام ومسار مقترح للمتعلم.
- **Exam:** أسئلة آلية عشوائية بحسب الموديول، مع مؤقت اختياري ونتيجة وتفسيرات.
- **Mistakes:** إعادة الأسئلة الخاطئة أو المعلّمة، وتقارير الأخطاء المرسلة من المتعلم.
- **Search:** البحث في نص السؤال والاختيارات والإجابات والشروح وبيانات الجلسة؛ رابط Course search متاح من تنقل الصفحات المنفصلة.
- داخل السؤال: تنقل، إعادة مجموعة، إظهار الإجابة النموذجية، علامة للمراجعة، وإبلاغ عن مشكلة.

## التدريب العملي والـ SOC

### CaseDesk / IMS

`investigations.html` يحتوي على 384 تنبيهاً تدريبياً، إضافة إلى واجهة لإدارة الحالات التي ينشئها المتعلم والتحقيق فيها. عدد التنبيهات لا يعني عدد الحالات المفتوحة. يشمل:

- طوابير وتنبيهات، حالات، مستويات L1/L2/L3، إسناد وملاحظات وتسليم المناوبة.
- Dashboard / Command Center، تقارير الحالات، playbooks، قاعدة معرفة، flashcards وخطة دراسة.
- SOC Simulator، Mock Shift، مختبر استعلامات، Threat Hunts وDFIR.
- واجهات تدريبية لـ SIEM وEDR وTIP وSOAR وFirewall/blocks.
- SOC Simulator يتيح اختيار ملف تدريب Splunk أو Elastic أو Sentinel، ويعرض Dashboard حسب نوع التنبيه أو شدته مع قائمة للتنبيهات المفتوحة والفرز.
- سبع حالات تدريب CaseDesk إضافية تغطي إساءة استخدام الجلسات والهويات وSaaS، سلسلة حيازة الأدلة، التعافي وBCDR، تعرّض البيانات السحابية، وفجوات الضوابط.
- Command Center يتضمن Asset & Vulnerability Triage محلياً بـ12 أصلاً خيالياً، مع مالك وخدمة وحساسية وcriticality وتعرض وCVSS وknown exploitation وجودة الدليل والضوابط والتاريخ المستهدف. يعرض heat map بمعادلة تعليمية منفصلة عن نقاط الترتيب، ويتيح تمريناً بدرجة وتفسير للنواقص؛ لا يفحص أنظمة حقيقية أو يتصل بمصادر خارجية.
- Documentation داخل السيناريو مقسمة إلى Welcome وTriage وClassification وReporting وHandover وCompany وAsset inventory؛ ملاحظات التسليم تُحفظ محلياً مع التشغيل.
- SIEM يدعم سجلّاً محلياً منفصلاً حسب سياق التدريب لآخر 20 استعلاماً، وتصدير نتائج الاستعلامات الناجحة إلى CSV؛ السجل والبيانات يظلان على الجهاز.
- TIP يصدّر مؤشرات STIX 2.1 بمعرّفات UUIDv4 وتوقيت التصدير الحالي، ويرفض قيم hash المختصرة التي لا تصلح كنمط STIX. EDR يصدّر حزمة triage محلية بصيغة JSON.
- إجراءات الاستجابة المنفّذة داخل تشغيلات SOC Simulator تظهر في Firewall & blocks تحت قسم منفصل، ولا تختلط بحالة مختبر الـ lab estate.
- Analyst Terminal بواجهة Linux-like تدريبية، وWindows VM simulation مستقلة تضم Mail وThreat Intel وCyberChef Lite وEvent Viewer وPacket Viewer وTerminal وFiles. كلاهما محاكاة محلية وليس نظام تشغيل حقيقياً.
- تقييم جودة تقارير الحالات من 100، وتقييم نتائج سيناريوهات المحاكاة مع تفسير عناصر التقييم.
- عرض نتائج تشغيلات SOC Simulator في Command Center. تبقى نتائج التدريب منفصلة عن إغلاق الحالات ومقاييس الطابور المصطنعة.

### SOC Simulator

يتضمن حالياً 24 سيناريوً و170 تنبيهاً تدريبياً وفق البيانات الحالية. يدرّب على قراءة الأدلة، اختيار التصنيف، تحديد التصعيد، وكتابة التقرير. تُحفظ النتيجة وسجل التشغيل محلياً، وتُعرض التقارير في سجل المحاكاة وCommand Center.

### SOC Workbench

يحتوي على خمسة سيناريوهات حوادث متعددة التنبيهات وثلاثة تمارين tabletop حالياً، بالإضافة إلى تمارين مستقلة:

- طابور alert fatigue من 200 تنبيه، منها 3 حقيقية.
- كتابة واختبار قواعد Sigma وYARA وSuricata على أحداث معنونة.
- استخراج IOCs، static malware triage، وPurple Team لتوضيح أثر إعدادات التسجيل.
- تحديات Python/PowerShell، ثلاثة تمارين tabletop بخمسة injects لكل تمرين، ومراجعة ما بعد الحادث.
- Scenario Builder، تقارير صفية من ملفات تقدم المتعلمين، وشهادة تدريبية غير معتمدة.

تقييم سيناريو Workbench من 100 ويغطي الأدلة، الاحتواء، التواصل والتوثيق.

### GRC Lab

يحتوي على 29 محاكاة تفاعلية و12 ملف حالة حالياً، بما فيها تقييم المخاطر، ALE/ROSI، تصنيف الضوابط، SoA، التدقيق والعينات، الموردون، BIA، PCI DSS، DPIA، ومطابقة الأطر.

### Specialist Practice

صفحة مستقلة تضم 16 مساراً: Cloud Security، IAM، AppSec، Vulnerability Management، CTI، DFIR، OT/IoT، Privacy، Security Architecture/Resilience، AI Security/Governance، Business Continuity & Disaster Recovery، Network Defense (IP وIDS/IPS)، Active Directory، Web/Proxy، Cryptography/TLS، وDefensive Scripting. يحتوي كل مسار على أربعة أسئلة معرفة، وثلاثة قرارات سيناريو، وتمرين كتابي مع rubric وإجابة نموذجية. المسارات الخمسة الجديدة تشرح سبب كل اختيار، بما فيه المشتتات الخاطئة. الإجابات والتقدم محفوظان محلياً؛ التقييم الكتابي ذاتي، والأمثلة خيالية ولا تمثل استشارة قانونية أو شهادة مهنية.

### Foundations وملفات التدريب

- **Foundations:** 8 دروس تأسيسية، شرح عربي/إنجليزي، أسئلة قصيرة، مؤشر إكمال، ومسارات وجدول ساعات لـ SOC L1 وDFIR وThreat Hunting وJunior GRC.
- **Training files:** 72 ملف PCAP و50 ملف سجل CSV/LOG/JSONL، بمستويات Fresher وJunior وMid وSenior. أضيفت حزمة شبكة مترابطة للـProxy وIDS/IPS وActive Directory وCapstone متعدد المصادر، مع checksums SHA-256. تتضمن بقية التمارين أساسيات التدفقات وDNS وWindows وSysmon وLinux والبريد وجرد الأصول وDFIR والسحابة والثغرات والتعافي. الملفات التدريبية لا تحتوي على malware ولا تتصل بعناوين أو خدمات خارجية؛ عناوين الشبكات التدريبية توثيقية أو خاصة، والنطاقات المحجوزة تنتهي بـ`.example`.
- ملفات Windows هي CSV exports وليست ملفات `.evtx`.

## الحفظ والنسخ الاحتياطي

كل تطبيق يحفظ بياناته في `localStorage` الخاص بالمتصفح. لا يوجد حساب مستخدم أو مزامنة خادم، لذلك لا تنتقل البيانات تلقائياً إلى جهاز أو متصفح آخر.

- Practice يوفّر تنزيل واستعادة ملف تقدم.
- Study Center يصدّر مفاتيح التطبيقات المعروفة فقط، ويتحقق من صيغة النسخة قبل الاستعادة ويسترجع القيم السابقة إذا فشلت الكتابة. لا يصدّر أو يعدّل مفاتيح التخزين غير التابعة للتطبيق.
- CaseDesk يوفّر أدوات نسخ احتياطي/استعادة من Settings.
- Workbench يتيح تصدير تقدم المتعلم واستخدام ملفات التقدم في تقارير الصف.
- Study Center يحفظ الملاحظات والروابط المرجعية محلياً ضمن تقدمه، ويمكن البحث فيها وتعديلها أو حذفها.

احتفظ بنسخة احتياطية قبل مسح بيانات المتصفح أو تغيير الجهاز. لا ترسل ملف تقدم يحتوي على بيانات شخصية إلا لمن تثق به.

## العمل دون إنترنت وحدوده

- الواجهات والبيانات والخطوط الأساسية محلية؛ لا توجد قاعدة بيانات أو خدمة SIEM خارجية.
- للاستخدام المباشر، افتح `dist/index.html` (بعد `npm run build` أو من حزمة offline). هذا الوضع لا يحتاج خادماً ولا يفعّل Service Worker.
- لوضع localhost الاختياري، شغّل `start-offline.cmd` (أو مرّر رقماً كمنفذ، مثل `start-offline.cmd 8765`). يحتاج Node.js أو Python 3؛ الخادم يستمع على هذا الجهاز فقط (`127.0.0.1`) ويفتح الموقع في المتصفح. أغلق نافذة الخادم لإيقافه.
- عند أول زيارة عبر localhost أو استضافة HTTPS مثل GitHub Pages، يخزّن Service Worker صفحات التطبيق وملفات JavaScript والخطوط محلياً؛ ملفات التدريب الكبيرة تُخزّن عند فتحها أو تنزيلها أول مرة. بعد ذلك يمكن استخدام هذه المواد دون اتصال ما دامت بيانات الموقع وذاكرة المتصفح لم تُمسح.
- تعرض صفحة Training Files حالة الاتصال/الكاش، وتُظهر checksums للحزمة الجديدة؛ ملفات الكاش الاختيارية لا تصبح متاحة دون اتصال قبل طلبها بنجاح مرة واحدة.
- Workbench يستخدم محلل YAML محلياً. يدعم المحلل صيغة Sigma المستخدمة هنا، وليس كل ميزات YAML؛ anchors وtags وblock scalars غير مدعومة.
- **Offline Study Coach:** واجهته وإجاباته بالإنجليزية. زر مساعدة عائم وتلميحات متدرجة تظهر أيضاً بجوار أسئلة الاختيار وحقول الكتابة والاستعلام. يمكنه إعطاء إرشاد محلي حسب السياق وتقييم المسودة بروبريك شفاف من 100، مع عرض الوقت منفصلاً دون خصم بسبب السرعة. هذا مساعد قواعد محلية وليس نموذج ذكاء اصطناعي؛ لا يرسل النص أو البيانات للخارج، وتبقى درجته التقديرية أداة مراجعة وليست حكماً على صحة القرار المهني.
- قد تحتوي بعض صفحات التعليم على روابط اختيارية لمراجع خارجية، لكنها ليست مطلوبة لتشغيل المنصة.
- المخرجات والتكاملات الأمنية **محاكاة**: لا يوجد اتصال فعلي بـ Splunk أو VirusTotal أو AbuseIPDB أو EDR أو SOAR أو Firewall.
- اختيار Splunk/Elastic/Sentinel هو ملف تدريب فقط؛ محرك البحث المحلي يطبّق المجموعة التعليمية التالية ولا يحاكي منتجاً أو خدمة سحابية كاملة:
  - **SPL:** `search`, `where`, `eval`, `stats`, `eventstats`, `top`, `rare`, `table`, `fields`, `rename`, `sort`, `head`, `tail`, `dedup`, `bin`/`bucket`, `timechart`, و`regex`. التجميعات: `count`/`c`, `dc`/`distinct_count`, `sum`, `avg`/`mean`, `min`, `max`, `values`, `list`, `earliest`, `latest`, و`range`.
  - **KQL:** اختيار جدول أو `union`، و`search`, `where`/`filter`, `extend`, `project`, `project-away`, `project-rename`, `summarize`, `count`, `distinct`, `top`, `sort`/`order`, و`take`/`limit`. التجميعات: `count`, `dcount`, `sum`, `avg`, `min`, `max`, `countif`, `dcountif`, `make_set`, `make_list`, `arg_max`, `arg_min`, `take_any`, و`any`.
  - **Expressions:** المقارنات `==`/`=`/`!=`/`=~`/`!~`/`<`/`>`/`<=`/`>=`، `and`/`or`/`not`، الحساب `+ - * / %`، `in`/`!in`/`in~`/`!in~`، `between`, وعمليات النص `contains`, `contains_cs`, `has`, `has_cs`, `startswith`, `endswith`, `matches regex`, و`like`. الدوال المضمّنة: `isnull`, `isnotnull`, `isempty`, `isnotempty`, `len`, `strlen`, `lower`, `tolower`, `upper`, `toupper`, `tostring`, `tonumber`, `toint`, `tolong`, `todouble`, `toreal`, `round`, `abs`, `if`, `iif`, `iff`, `case`, `coalesce`, `like`, `match`, `cidrmatch`, `ipv4_is_in_range`, `ipv4_is_private`, `substr`, `substring`, `strcat`, `replace`, `replace_string`, `replace_regex`, `split`, `array_length`, `mvcount`, `extract`, `countof`, `base64_decode_tostring`, `base64decode`, `now`, `ago`, `datetime`, `todatetime`, `bin`, `floor`, `strftime`, `hourofday`, `dayofweek`, `datetime_part`, `format_datetime`, `datetime_diff`, `in`, `searchmatch`, و`not`. SPL يرفض صراحة `rex`, `transaction`, `lookup`, `join`, `append`؛ KQL يرفض `let`, `join`, `lookup`, `parse`, `mv-expand`, و`make-series` (`render` لا يرسم مخططاً). أي دالة أو صيغة غير مدعومة تظهر كخطأ بدلاً من تجاهلها.
  - **Sigma:** YAML subset للمفاتيح والقيم والقوائم النصية والمضمنة؛ selections كخرائط أو قوائم خرائط؛ modifiers: `contains`, `endswith`, `startswith`, `re`, `all`; قيم القوائم تُطابق OR؛ condition يدعم `and`/`or`/`not` والأقواس وwildcard من نوع `selection*`. anchors وtags وblock scalars غير مدعومة.
  - **YARA:** نصوص strings مع `nocase`، وشروط `$x` و`and`/`or`/`not` و`all`/`any`/`N of them`، و`uint16(0) == 0x5A4D`؛ `filesize` لا يغيّر المطابقة في هذا المختبر.
- Command Center يحتوي مقاييس مولدة لتدريب العرض؛ إغلاق الحالات التي ينفذها المتعلم هو الجزء المرتبط بالفعل المحلي، وليس قياساً إنتاجياً.
- خريطة المصادر مبسطة ومصطنعة؛ IPs في نطاقات التوثيق لا تحدد موقع مهاجم حقيقي.
- ترتيب ATT&CK في بعض العروض تعليمي حسب التكتيك، وليس بالضرورة تسلسلاً زمنياً حقيقياً.
- إجراءات SOAR وTIP تُحدّث قوائم تدريب محلية؛ تظهر قواعد الشبكة في Firewall & blocks وحظر المرسلين في Mail gateway، ولا تتصل بخدمة حقيقية.
- Windows VM واجهة محاكاة، وليست نظام Windows أو VM حقيقية؛ ملفاتها وبياناتها محلية.
- Packet Viewer يدعم classic `.pcap` فقط، وليس `pcapng`، ومجموعة الفلاتر محدودة؛ ليس بديلاً عن Wireshark للتحليل العميق.
- التحقق اليدوي السابق شمل Chromium ومحاكاة قياسات موبايل، وليس اختباراً على هاتف حقيقي أو كل المتصفحات. `npm test` يشغّل اختبارات البيانات والتطبيقات ويمر على ملفات JavaScript للتحقق من صياغتها.

## تعديل المحتوى

- **مصدر البيانات الوحيد هو `data/`** (JSON). ملفات `data/m*.js` و`assets/casedesk_*.js` وبيانات `investigations.html` بتتولد منه عند `npm run build` — عدّل `data/` مش الملفات المتولدة. `npm run check:data` بيرفض أي ملف مش مطابق للـ schema (`src/schemas`) أو فيه ID مكرر أو مرجع ناقص.
- بيانات Practice في `data/practice/m1.json` إلى `m12.json`، مع metadata والفهرسة في `legacy/index.html` و`legacy/assets/app.js`.
- الحالات في `data/cases/*.json` (ملف لكل مصدر قديم، والترتيب في `data/cases/_order.json`). الـ Simulator في `data/sim/`، والـ TI في `data/ti/`، والأصول في `data/assets/`.
- محرك الاستعلام ومحلل الهيدرز والتقييم وطبقة التخزين في `src/lib/` (TypeScript) ومغطيين باختبارات.
- قواعد الـ detection في `data/detections/rules/*.yml`. بعد أي تعديل: `npm run test:detections` (lint + SPL = Sigma + backtest)، ثم `npm run migrate:detections` لتحديث الكتالوج.
- نموذج الشركة والـ CMDB (`data/company/`، `data/assets/inventory.json`، `data/assets/cmdb.json`، `data/assets/log-sources.json`) بيتولدوا من المحتوى بـ `npm run migrate:company` (نفس النتيجة كل مرة). بعد ما تضيف حالة أو سيناريو فيه أسماء جديدة، شغّله ثم `npm run check:data`: لازم كل سطر لوج يوصل لأصل في الـ CMDB.
- بيانات Workbench في `legacy/assets/wb_data.js` و`assets/wb_add*.js`، ومحرك الواجهة في `assets/wb.js`.
- بيانات GRC في `legacy/assets/grc_lab_data.js` و`legacy/assets/grc_lab_data2.js`، ومحركها في `legacy/assets/grc_lab.js`.
- Study Center يعيد استخدام بيانات Practice؛ لا تنسخ الأسئلة إليه.
- دليل التدريب يعتمد على `legacy/labs/manifest.js` والملفات داخل مجلد `legacy/labs/`.
- الاختبارات: `tests/legacy/*.test.cjs` (الاختبارات الأصلية، بقت بتفحص الموقع المبني `dist/`)، `tests/characterisation.test.ts` (الكود الجديد بيطلع نفس نتايج الكود القديم بالظبط)، `tests/migration.test.ts` (نفس الـ IDs والأعداد زي ما كانت)، `tests/unit/*`، و`tests/smoke/` (Playwright). تفاصيل كل مرحلة في [`docs/report.md`](docs/report.md).

