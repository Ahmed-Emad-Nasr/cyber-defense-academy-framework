# Cyber Defense Academy Framework

[![Build and deploy](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/pages.yml/badge.svg)](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/pages.yml)
[![Live site health](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/site-health.yml/badge.svg)](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/actions/workflows/site-health.yml)

**A free, offline-first cybersecurity training platform that puts a whole company's Security Operations Center in the browser.**

**Live:** https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/ · **Author:** [Ahmed Emad Nasr](https://ahmed-emad-nasr.github.io/ahmed.dev/) · **Project page:** [ahmed.dev/projects/cyber-defense-academy](https://ahmed-emad-nasr.github.io/ahmed.dev/projects/cyber-defense-academy)

Students work realistic alerts in **SentinelDesk**: a SIEM, EDR, email gateway, threat intelligence platform, sandbox, SOAR, firewall and ITSM that all share one fictional company, one clock and one set of logs. Decisions have consequences. A missed attack comes back as the next stage of the intrusion, and isolating an innocent server raises a complaint from the business. Around it sit a 16,000-question bank, 202 packet captures and log files, labs for DFIR, threat hunting, detection engineering and GRC, and an instructor mode for running group shifts.

There is no backend, no database and no account. The site is static (GitHub Pages), runs from `file://` too, and works fully offline on a computer or a phone.

![SentinelDesk alert queue: 944 alerts, with a severity bar that is also the filter](docs/screenshots/sentineldesk-queue.webp)

![SentinelDesk Log Search: beginner quick filters above a Splunk-style SPL search](docs/screenshots/sentineldesk-siem.webp)

---

## Contents

- [Use it offline](#use-it-offline)
- [Highlights](#highlights)
- [SentinelDesk — the SOC platform](#sentineldesk--the-soc-platform)
- [Learning content](#learning-content)
- [The company behind the alerts](#the-company-behind-the-alerts)
- [Instructor mode](#instructor-mode)
- [Your data: storage, backup and privacy](#your-data-storage-backup-and-privacy)
- [Run it](#run-it)
- [Deploy to GitHub Pages](#deploy-to-github-pages)
- [Architecture](#architecture)
- [Quality gates](#quality-gates)
- [Content principles](#content-principles)
- [Documentation](#documentation)
- [License](#license)

---

## Highlights

| | |
|---|---|
| **944 alerts** | 417 alerts in 60 timed shifts (Fresher → L3) plus 527 investigation cases, each with a playbook, an answer key, MITRE ATT&CK mapping and an Arabic explanation |
| **9 full cases** | One page per intrusion, from the first alert to the report: evidence, questions, worked analysis, timeline and a report you can download. Five of them are Active Directory attacks, up to the recovery of the domain |
| **Learning path** | Every session of the diploma in order, with its goals, questions, words, commands and challenge, and your progress |
| **Reference** | 959 words in simple English with flashcards, 285 commands (Linux, CMD, PowerShell, Sysinternals) with output and how to read it, 757 SOC simulation screens with questions and answers (93 "What is wrong here?" and 664 new ones by course, nine kinds of tasks) |
| **Consequences** | Missed or late real attacks spawn follow-on alerts; containment stops them; containment without evidence costs points |
| **16,143 questions** | Question bank with domains, levels, adaptive practice, exam simulator and flashcards; the same questions as the course's Google Forms |
| **234 training files** | Packet captures and logs across four levels, each with steps, answers and a detection idea; answers verified against the files by tests |
| **926 detection strategies** | Alerting & Detection Strategy (ADS) for every rule that fires, plus 44 executable Sigma/SPL rules with test logs |
| **One company** | A fictional company with 365 CMDB assets, 266 people, a 30-risk register, policies, changes and an 8-framework control library |
| **Offline** | Static site, service worker, local fonts, no external requests (enforced by a test) |

## SentinelDesk — the SOC platform

`practice.html` — one platform for every alert, scenario and case, organised the way a real SOC console is.

**Operations**
- **Dashboard and Monitoring** — alert queue with Main / Investigation / Closed channels, take-ownership, a risk score (severity × asset criticality from the CMDB) and the company SLA for every alert.
- **Case Management** — a playbook per alert type, artifact collection, analyst notes and scoring. After closing, the student's investigation is compared step by step with an experienced analyst's path.
- **Tickets (ITSM)** — every owned alert opens an incident with an SLA, L2 escalation needs a handover note, and the shift handover report is generated at the end.
- **Major Incident** — when several linked attacks are confirmed: timeline, scope and containment status, a NIST SP 800-61 response checklist, a management update and a 72-hour notification clock.

**Investigation**
- **Log Search** — a Splunk-style SIEM running a teaching subset of SPL in the browser (fields sidebar, timeline, statistics, visualisations, List / Raw / Table / Summary views), with **quick filters** for beginners that show the equivalent SPL so they learn the query.
- **Endpoint Security** — process tree, network actions, terminal history and browser history per host, with containment.
- **Network Sensor** — connections, web requests, DNS queries and packet captures in one list, with Wireshark-style display filters.
- **Email Gateway, Threat Intel and Sandbox** — headers, SPF/DKIM/DMARC, attachments, indicator reputation and detonation reports.
- **Contact the user** — interview the user from the case; answers come from the answer key, and users are sometimes unsure.

**Response**
- **SOAR, Firewall & Blocks, Identity** — run playbooks, block indicators, isolate hosts, disable accounts, reset passwords and revoke sessions. Each action changes what happens next.

**Workspace**
- **Asset Inventory** — a CMDB of hardware, applications, cloud, SaaS, data stores, software and vulnerabilities, with asset tags, filters, a column chooser, CSV export and per-asset security state, relationships, CVEs and alerts.
- **ADS Library** — every detection strategy in the Palantir ADS format, with completeness score, implementing rules, the alerts that fired and markdown export.
- **Risk Register** — 30 risks with threat, vulnerability, consequence, treatment option, action plan and KRIs (green / amber / red). Inherent and residual heat maps; residual risk rises live with the true positives the student confirms.

**Training labs** (ported from the classic CaseDesk and wired into the same workstation)
- **Start here** — a guided first week: first alert, the 20 event IDs, first queries, ten alerts at 70%+, a hunt, an escalation call, a memory image, a live shift.
- **Query Lab** — 33 SPL / KQL / Sigma challenges against three days of company logs (9,700+ events, 9 sources). The local engine checks the result exactly (missing or extra events), with hints, common mistakes, lessons and reference answers.
- **Threat Hunts** — 24 hypothesis-driven hunts (disk traces, Zeek, domain controller logs, IIS): query the estate, submit findings, then see how a senior hunter proved it.
- **DFIR Lab** — 6 simulated terminals (Volatility 3, KAPE + Eric Zimmerman tools, Velociraptor, a Linux shell, Zeek logs, REMnux) from one intrusion, with command history and graded questions.
- **Flashcards** — spaced repetition (Leitner boxes) over event IDs, the SOC glossary, SPL ↔ KQL syntax, interview questions and ATT&CK techniques; keyboard driven.
- **Knowledge base and Study plan** — 121 model answers by level, and exam domains (BTL1, CCD L1, CDSA, eCIR, eCTHP) mapped to the alerts, queries, hunts, labs and cards that train them, with "do next".

**Case-desk tools**
- **Close with impact and a deciding observable**, then generate an **incident report** (copy, Markdown download, print) scored by a seven-point report rubric.
- **Merge** a duplicate alert into the case of the same incident (scored), and an **escalation call drill**: say it in 60 seconds — situation, impact, evidence, done so far, ask.
- **Review flags** on alerts, challenges, hunts and questions, exported from My Data as Markdown for the author.
- **Level queues** (Fresher / L1 / L2 / L3 / Easy / Medium / Hard), a collapsible menu and **Go to… (Ctrl K)** inside SentinelDesk.

**Learning**
- **My Progress** — accuracy, score trend, missed attacks vs over-escalations, weakest family, most-missed playbook questions, a mistakes deck, badges, readiness level, and a timed **capstone exam** with a printable certificate.
- **eCIR focus queue** — every Active Directory alert in one queue, plus the AD track: six shifts (S55 to S60) from password attacks to one full domain intrusion.
- **Realistic SOC day** — a queue mode where 75% of alerts are benign, as in a real SOC.
- **Bilingual help** — an Arabic toggle explains every playbook step next to the English.

| Tickets and shift handover | Network sensor | Asset inventory | Risk register |
|---|---|---|---|
| ![Tickets](docs/screenshots/sentineldesk-tickets.webp) | ![Network sensor](docs/screenshots/sentineldesk-network.webp) | ![Asset inventory](docs/screenshots/sentineldesk-assets.webp) | ![Risk register](docs/screenshots/sentineldesk-risks.webp) |

## Learning content

| Area | Page | What is inside |
|---|---|---|
| Practice modules | `index.html` | 14 modules, 15,573 items: lessons, labs, quizzes, investigation cases, written and interview questions, with timed exams, a mistakes queue and full-text search |
| Question bank | `qbank.html` | 16,143 questions by domain and level; adaptive practice, flashcards, exam simulator with per-domain scoring, study plan, and your own questions |
| Training files | `labs.html` | 234 PCAPs and logs (RDP brute force, SQL injection, LLMNR poisoning, TLS beaconing, Modbus writes, Kerberoasting, password spraying, CloudTrail key abuse, Kubernetes audit, WAF bypass, …) with SHA-256 hashes, including a **Network module** set of 32 captures for Network Fundamentals: TCP port states, a wrong subnet mask seen through ARP, VLAN double tagging, SNMP default communities, TLS 1.0 with RC4, a Wi-Fi deauthentication flood and evil twin (raw 802.11), DNS spoofing and an ARP sweep |
| Classic CaseDesk | `investigations.html?classic=1` | The original single-page trainer, kept for its mock shift and phishing toolkit; its labs now open in SentinelDesk |
| Virtual machines | `vm/windows.html` | Simulated Windows workstation (Event Viewer, Process Explorer, Autoruns, Registry, PowerShell) and a Linux server with a shell over its logs |
| Detection engineering | `detections.html` | Sigma/SPL rules with ADS, ATT&CK heat map, in-browser rule editor with backtest and versioning, validation tests |
| Threat intelligence | `tip.html` | 3,296 indicators, actors, campaigns and reports; enrichment, sightings, feed quality, bulk lookup, STIX 2.1 / MISP / CSV import and export |
| GRC | `grc.html`, `grc_lab.html` | One control library mapped to 8 frameworks (ISO 27001:2022, NIST CSF 2.0, NIST 800-53, CIS v8, SOC 2, PCI DSS 4.0, GDPR, Egypt PDPL 151/2020), live control effectiveness, risk register, vendors, privacy, BCP/DR, and 29 interactive simulations |
| SOC Workbench | `workbench.html` | Multi-alert incidents, a 200-alert fatigue queue, Sigma / YARA / Suricata rule testing, IOC extraction, tabletop exercises |
| Specialist tracks | `specialist.html` | 16 domains including cloud, IAM, AppSec, CTI, DFIR, OT/IoT, Active Directory and AI security |
| Foundations | `foundations.html` | Eight starter lessons and study plans for SOC L1, DFIR, threat hunting and junior GRC |

## The company behind the alerts

Every alert, log line, email, host and ticket belongs to **Dark Souls** (`corp.example`), a fictional company with sites in Cairo and Alexandria, 266 people and their accounts, 15 business services, 365 assets in the CMDB, policies, changes, an alert SLA policy and SOC shifts. Entity pages (`company.html`, `entities.html`) link every record to the people, hosts and services behind it.

All 527 investigation cases sit on the company's own calendar, so alert times, log lines and narratives agree with the 60 shifts.

## Instructor mode

The instructor console is **unlisted and password-protected**: open `practice.html#instructor`. On a static site a password check alone can be read in the page source, so the console is not in the public bundle at all — it is built separately and published **encrypted with AES-256-GCM**, with the key derived from the password (PBKDF2-SHA-256, 310,000 iterations). The browser decrypts it only when the right password is entered.

1. Build a **shift pack**: the shift, speed, length, whether it counts as the capstone, and timed events (a manager asking for status, a call from the CEO's office, an EDR outage, a threat intelligence bulletin).
2. Students open **Class & Results**, enter their name and group, load the pack, work the shift and reply to the events.
3. Students download a **results file** (scores, verdicts and lab progress, no notes). The instructor imports the group — SentinelDesk files and classic CaseDesk files — then ranks and filters by group, sees the alerts and Query Lab challenges the group gets wrong most, and exports CSV. A **demo class** shows the page before a real group exists.

**Password handling.** The password is never stored in the repository; only `secure/instructor.enc.json` (the encrypted console) is committed. To change the password or re-encrypt after editing the console, build with `CDA_INSTRUCTOR_PASSWORD=… npm run build` and commit the new `secure/instructor.enc.json`. In GitHub Actions, add a repository secret named `CDA_INSTRUCTOR_PASSWORD`; without it the build publishes the committed encrypted file and warns if the console code changed.

## Your data: storage, backup and privacy

Progress is stored **only in the browser's `localStorage`** on that device. Nothing is sent anywhere. A storage guard runs first on every page:

- **Full storage** — when the site's data hits the quota, histories and caches are pruned (never progress) and the write is retried. As a last resort the value is kept in memory and the learner is asked to download a backup.
- **Blocked storage** (private windows, disabled site data) — the site keeps working in memory mode and says that progress will not be kept.
- **Backups** — SentinelDesk → **My Data & Backup** downloads one checksummed file with every platform key. Restore can **replace** or **merge**; merge keeps cases from both devices. Files with foreign keys or a wrong checksum are rejected.
- **Safety** — persistent storage is requested from the browser, damaged values are copied aside before they can be overwritten, and two open tabs follow each other instead of overwriting each other's progress.

Storage is tied to the browser and the address, so moving between `file://` and `https://`, or to another device, starts empty until a backup is restored.

## Run it

- **Online:** https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/
- **Offline:** see [Use it offline](#use-it-offline) below.
- **From source** (Node.js ≥ 22.23):

```bash
git clone https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework.git
cd cyber-defense-academy-framework
npm ci
npm run build       # generates data, builds the static site into dist/
npm run preview     # or open dist/index.html directly
```

## Use it offline

The first visit saves a small shell (about 1.3 MB). On Wi-Fi the rest of the app files follow in the background; on a metered, slow or data-saving connection they do not. A new version downloads only the files that changed.

### Phone or browser
1. Once, with internet, open https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/offline.html.
2. Choose **Essentials** (about 67 MB), **Essentials and pictures** (about 155 MB) or **Everything** (about 207 MB) and press **Save for offline use**. If it stops, press it again: it continues where it stopped.
3. Add it to the home screen. Android (Chrome): *Install app*. iPhone or iPad (Safari): *Share*, then *Add to Home Screen*.
4. **Check the saved copy** on the same page tells you if a file is missing or old.

### Computer, classroom or USB stick
Download `cyber-defense-academy-offline.zip` from the [latest release](https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework/releases/latest), extract it completely and open `START-HERE.html`. Nothing to install.

- `start-offline.cmd` (Windows) or `sh start-offline.sh` (Linux, macOS) starts a small local server instead. It uses Node.js or Python if one of them is there, and opens the files directly if not.
- `node offline-server.cjs --check` compares every file with the list made at build time.
- From the source: the first run of `start-offline.cmd` builds the site (Node.js ≥ 22.23.4 and internet, once).

### بالعربي
- **الموبايل:** افتح صفحة `offline.html` مرة والنت شغال، اختار الحجم ودوس **Save for offline use** واستنى **Done**، وبعدين أضف الموقع للشاشة الرئيسية.
- **الكمبيوتر:** نزّل `cyber-defense-academy-offline.zip` من صفحة Releases، فك الضغط بالكامل، وافتح `START-HERE.html`. من غير نت ومن غير تسطيب.

## Deploy to GitHub Pages

### Look and feel

`assets/cyber.css` is the look of every page (added at build time): an indigo night background, Chakra Petch titles, cyan for the main action, one colour for each area of the site (learn violet, practise cyan, SOC orange, reference lime) and severity colours that mean only severity. The classic CaseDesk uses the same palette. A faint repeated word stays in the background (`assets/bg-words.svg`). `assets/adhkar.js` shows a small remembrance card now and then, which the visitor can turn off. `support.html` holds the donation options and a contact form (Web3Forms, the one external request; it falls back to the mail app offline). To use its own Web3Forms key, set `PUBLIC_WEB3FORMS_KEY` when building (without it the form shares the portfolio's key and its monthly limit).

### Offline coach

Every page has a **Coach** (button bottom-right, or press `?`). Everything runs in the browser — nothing is sent anywhere.

- **Hints** — staged hints for the exact activity: in a SentinelDesk case (read the fields → pivot into the logs with a ready link → check intel and company notes → what decides it → the answer, clearly marked), a Query Lab challenge, a hunt or a DFIR question. Hints used are recorded per activity and shown on the closed case.
- **Ask** — answers from a local knowledge base: glossary, event IDs, SPL ↔ KQL, 121 model answers, Query Lab lessons, hunts, DFIR commands, ATT&CK v20.1 names, CVEs, ports and platform help. Arabic questions work too (Egyptian terms like باك اب or الرت are understood).
- **Explain** — paste a log line, command, URL, email header, hash, JWT or Base64: it decodes PowerShell `-EncodedCommand`, flags LOLBins, credential dumping, shadow-copy deletion, look-alike domains, SPF/DKIM/DMARC results, logon types and failure codes, Kerberos RC4, ports, IP ranges, and links company hosts, accounts and indicators to their records.
- **Review** — structured feedback on the note or report you are writing (the case's own report rubric inside SentinelDesk).
- English / Arabic switch.

**Start over.** SentinelDesk → My Data & Backup → *Start over — delete all my data* removes everything the site saved in this browser (type `DELETE` to confirm; download a backup first if needed).

Every page also has **Find a page (Ctrl K or /)** — a search over pages, cases, commands and words.

1. Push the repository to GitHub.
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. Push to the default branch and follow the run in **Actions**.

### What runs by itself

| Workflow | When | What it does |
|---|---|---|
| `pages.yml` **Build and deploy** | every push to `main`, every pull request | build → check → publish → check the live site → offline package → tell the search engines |
| `site-health.yml` **Live site health** | every morning, and by hand | checks the site that visitors get; on Mondays also speed, accessibility, outside links, the offline package and a dated copy on the Wayback Machine |
| `restore.yml` **Restore an earlier version** | by hand, or when a publish broke the live site | puts an earlier version back without touching the code |

**Before a publish** the built site must pass: every file and link exists, nothing private is in it, it fits GitHub Pages, and the main pages work in a real browser on a computer and on a phone. If not, nothing is published and visitors keep the version they have. The full tests (types, data, detection rules, unit tests, browser tests) run next to the publish on a push: a failed test is reported and does not hold the site back.

**After a publish** the same visit is made on the live site. If the new version is broken for visitors, the last good version goes back by itself.

**When something needs you**, GitHub opens one issue and e-mails it to you, with the list of what was found. The issue closes by itself when the next check is clean.

**Dependabot** opens weekly grouped updates. Small ones (minor, patch) that pass every test are merged and published by themselves; big ones (major) wait for you.

By hand, from the **Actions** tab:

- *Live site health* → Run workflow: check the live site now.
- *Restore an earlier version* → Run workflow → `previous`: go back to the version before this one.
- *Build and deploy* → Run workflow → "Publish even if a check fails": when you are sure and in a hurry.

## Architecture

| Layer | Technology |
|---|---|
| Site | Astro 7 static output; Preact islands bundled as classic scripts by esbuild, so every page also works from `file://` |
| Content | JSON in `data/`, validated by Zod schemas and integrity checks; generated into lazy data files under `assets/data/` |
| Engines | TypeScript modules in `src/lib/`: query engine (SPL/KQL teaching subsets), practice model, living-company engine (`world.ts`), learning layer (`learn.ts`), network filters, detection quality, GRC model, storage guard |
| Legacy apps | Pages in `legacy/`, assembled with the data at build time |
| Offline | Generated service worker, local fonts, storage guard injected into every page |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full picture.

## Quality gates

```bash
npm run check:data        # schemas, integrity, ATT&CK v20.1 validity, ratchets
npm run test:detections   # 44 detection rules against their test logs
npm test                  # 151 unit tests (including every training-file answer and the workflows)
npm run test:smoke        # 232 Playwright runs: desktop + mobile, file:// + offline

# after npm run build: what must pass before a publish
npm run check:build       # files, links, private files, size
npm run test:live         # the main pages in a real browser (LIVE_URL=https://… for the live site)

# the live site
npm run health:live       # pages, files, offline copy, 404 page, sitemap
npm run health:weekly     # outside links, offline package, security updates
npm run health:speed      # Lighthouse
npm run health:archive    # a dated copy on the Wayback Machine
```

The unit tests also check that every training-file answer matches the file, that every log filter returns the same events as its SPL translation, and that the built site makes no remote requests.

## Content principles

- **Fictional data only.** People, companies and indicators are invented. IP addresses use documentation and private ranges (RFC 5737, `2001:db8::`), and domains end in `.example`.
- **Real references.** MITRE ATT&CK IDs are valid for v20.1, and CVEs are real and published.
- **Defensive.** Attack activity is simulated output for analysis: no exploit code, no malware, no real credentials, no live targets.
- **Simulated integrations.** Nothing connects to a real SIEM, EDR, firewall or threat feed.
- **Honest scoring.** Uncertain items are listed in [docs/open-questions.md](docs/open-questions.md) rather than guessed.

## Documentation

- [docs/report.md](docs/report.md) — what changed in each phase, with evidence
- [docs/migration.md](docs/migration.md) — migration guide from the legacy apps
- [docs/plan.md](docs/plan.md) — phases and decisions
- [docs/coverage.md](docs/coverage.md) — question-bank coverage by domain and level
- [docs/open-questions.md](docs/open-questions.md) — items that need a human decision
- [ARCHITECTURE.md](ARCHITECTURE.md) and [PROJECT_BLUEPRINT.md](PROJECT_BLUEPRINT.md)

## Ownership

This platform, its questions, scenarios and data belong to Ahmed Emad Eldeen Nasr. No permission is given to copy, re-host, translate, resell, teach from it, or use it to train AI models. See [LICENSE](LICENSE).

- Every page carries the author, the copyright and a no-AI-training tag, and `assets/owner.js`: a long copied text gets the source line, a printed page gets the copyright line, and a copy on another host shows a notice with the official address.
- `AUTHORSHIP.sha256` lists the SHA-256 of every content file with a date. Run `npm run authorship` before a release and commit it: together with the Git history it shows who had the content first.
- [docs/takedown.md](docs/takedown.md) has a ready letter for GitHub, Google, Telegram and hosting providers.

A public website cannot make copying impossible. These steps make a copy visible, provable and removable.

## License

Copyright © 2026 Ahmed Emad Eldeen Nasr. All rights reserved — see [LICENSE](LICENSE). Product, course and framework names belong to their owners; fonts and third-party components are listed with their licenses in [NOTICE.md](NOTICE.md).
