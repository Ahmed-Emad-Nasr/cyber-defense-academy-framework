# Phase reports

## Phase 1 · Astro migration with zero behaviour change — **gate passed (2026-12-14)**

### What changed
| Area | Before | After |
|---|---|---|
| Build | none (files opened as-is) | `npm run build` → `dist/`: `scripts/gen.ts` assembles the legacy apps from `legacy/` + `data/`, Astro 7 builds the new pages, post-build checks run |
| Data | JSON inside `investigations.html` (4.2 MB), `window.CD_CASES` built by 8 scripts, `window.DQ` in 12 JS files | **`data/`** (39 JSON files, one folder per domain: `company`, `assets`, `cases`, `sim`, `ti`, `kb`, `training`, `questions`, `practice`) validated by **Zod** (`src/schemas`) + integrity checks (`npm run check:data`). Legacy files are generated from it. |
| Engines | inline in `investigations.html` | **TypeScript modules** `src/lib/query-engine`, `src/lib/header-analyser`, `src/lib/grading`, `src/lib/storage`, bundled as one classic script `assets/lib/cda-lib.js` |
| Routes | hash routes only | **909 real pages** (`casedesk/tip/mitre`, `casedesk/cases/PA027`, `practice/m/10/18`, every case, scenario, hunt, DFIR lab, challenge and Practice session) that forward to the app; all old hash links unchanged; searchable **`routes.html`** |
| Islands | — | Preact (`src/islands`), server-rendered by Astro and hydrated by a classic IIFE bundle (works on `file://`) |
| Service worker | hand-maintained list, hand-bumped `v12` | list generated at build (same 112 files + lib, island, routes page); cache name = content hash |
| Progress | 27 key families | same keys and shapes; `src/lib/storage` adds a versioned migration runner (`soc-schema`) and a registry test |
| CI | `npm test` on the source tree, deploy repo root | install → typecheck → check:data → build → tests → browser smoke (desktop + mobile) → deploy `dist/`; an **offline package** artifact is published on every run |

### Evidence
- **Same content, same IDs:** `tests/migration.test.ts` compares `dist/` with `tests/baseline/phase0-ids.json` (frozen from commit `ba21287`): 484 cases, 45 scenarios, 296 alerts, 121 questions, 12 playbooks, 152 TI indicators, 6 hunts, DFIR labs, 33 challenges, and per Practice module the session keys, set IDs and item counts (12,469 items) — identical and in the same order.
- **Generated data equals the original:** CD_CASES, DQ, DQ_ADVANCED and the three JSON blocks were deep-compared with the originals; the only other byte change in `investigations.html` is the engine `<script>` swap.
- **Same behaviour:** `tests/characterisation.test.ts` runs the frozen original code and the new TypeScript side by side: every ground-truth query of all 45 scenarios + error cases, all hunt proofs (SPL+KQL), all 33 challenge reference queries and their answer checks, 600+ lab-terminal commands, 100+ mail headers × 3 domains, and 1,184 graded reports (4 per alert). A mutation check (changing one constant in grading and in the header analyser) makes the tests fail, so they are not vacuous.
- **Tests:** `npm test` 28/28 · `npm run test:smoke` **40/40** · `npm run typecheck` 0 errors · `npm run check:data` passes, with negative tests proving it rejects bad data.

### Offline (the owner's requirement)
| Mode | How it runs | Verified |
|---|---|---|
| Computer, no server, no internet | open `dist/index.html` (or the offline package) by double-click | 15 pages + routes + island + query engine + header analyser on `file://`, desktop and mobile viewports, 0 errors, no horizontal scroll |
| Computer, local server | `start-offline.cmd` / `npm run preview` (serves `dist/`) | HTTP 200 for pages |
| Phone / installed app | open the GitHub Pages site once; the service worker caches the app | network switched **off** in the browser: Practice, Module 10, CaseDesk, Simulator, Workbench, GRC, Study and routes pages all load |

### Performance (Lighthouse 12, mobile throttling, local server)
| Page | Phase 0 | Phase 1 |
|---|---|---|
| `index.html` | perf 78 · a11y 95 · BP 100 · 350 KiB | perf 76 · a11y 95 · BP 100 · 357 KiB (noise) |
| `investigations.html` | perf **17** · a11y 100 · LCP 39.1 s · 7,406 KiB | perf **21** · a11y 100 · LCP 37.3 s · 7,069 KiB (JSON is smaller) |
| `routes.html` (new) | — | perf 92 · a11y 100 · BP 100 |
| `workbench.html` | — | perf 92 · a11y 100 · BP 100 |

`investigations.html` is slow because it ships ~7 MB in one document; splitting it is Phase 7 work (each tool becomes its own page/island). Lighthouse cannot audit `file://`.

### Deliberately not done in Phase 1 (with reason)
- **Search in a Web Worker / IndexedDB:** measured query times on all 296 ground-truth queries: median 0.09 ms, p95 0.77 ms, max 8.2 ms — below one frame. A worker adds complexity with no benefit today; it is planned with the generated baseline telemetry (Phase 2–3), when data size grows.
- **Rewriting the legacy UIs as islands:** that is the tool-by-tool rebuild of Phase 7; Phase 1's rule was zero behaviour change.

### Bugs found and fixed (with evidence)
1. `labs/*.log` CRLF → test failure (Phase 0).
2. `scripts/set-site-url.js` would have found no pages after the move to `legacy/` — now targets `legacy/*.html` (and runs as CommonJS).
3. `offline-server.js` would crash under `"type": "module"` — renamed `.cjs`, serves `dist/`.

### Next phase risks (Phase 2)
Entity IDs must be added without breaking the free-text fields the legacy UI renders; aliases keep both. ATT&CK remap (12 revoked IDs) changes visible content — done with a mapping table and a test.

---

## Phase 2 report — Dark Souls company model, entity graph, search, integrity checker

**Gate: every existing alert, case and scenario resolves its entities, and the checker is green — met.**

### What changed
- **Company model (fictional, `corp.example`):** `data/company/{company.config, people, organisation, business, governance, clock}.json`, `data/assets/inventory.json`, `data/ti/indicators.json`.
  - 13 sites with their own /16 (HQ, Alexandria, DMZ, cloud, containers, partner extranet, IoT, OT, lab, VPN pools, management, legacy DC), 13 departments with VLANs, 50 subnets.
  - 278 hosts and 376 IPs taken from the existing cases and scenarios (provenance kept in `src`: lab / observed / inferred / assigned), 258 people, 311 accounts, 18 groups, 129 mailboxes, 23 internal domains.
  - SOC team, executives, department heads, shifts and on-call, 9 business services with RTO/RPO, 6 processes, crown jewels, 7 policies, 18 controls (ISO 27001:2022 Annex A and SOC 2 references), 6 risks, 35 change records (from the CHG numbers already in the cases), 6 HR events, and a company clock (Africa/Cairo).
- **Entity IDs:** every simulator alert and every case now has `refs` (entity IDs). The free-text fields the legacy UI shows are unchanged.
- **Entity pages:** 3,075 entities and 6,922 relationships produce `entity/<type>/<id>.html` pages. Each page has these tabs: overview, relationships + graph, timeline, alerts & cases, detections, indicators, assets and notes (notes are kept in the browser). There are also list pages per type, `entities.html` (global search, works offline) and `company.html` (profile and live company clock).
- **CaseDesk link:** a small **Entities (N)** button on each case or alert opens the list of its company entities, with links to their pages.
- **ATT&CK v20.1 vendored** (`data/attack/attack.json`). `scripts/migrate/attack-v20.ts` remapped 142 revoked or deprecated IDs in 15 files, for example T1562.001 → T1685 and T1070.001 → T1685.005; the technique names were remapped too. CI now fails on any unknown technique ID.
- **`npm run check:data`** = Zod schemas + ATT&CK check + company integrity. The integrity checks cover:
  - duplicate IDs and dangling references;
  - one primary device per person, IP inside its subnet, host site matching its IP, one host per current IP;
  - owners, change approvers and record → entity resolution;
  - real public IPs.
  Known content issues are frozen in a ratchet (`data/quality/known-violations.json`). It can shrink, but it cannot grow without `--allow-growth`.

### Bugs found and fixed (with evidence)
1. **Real public IPs in case data** (the prompt requires RFC 5737 only). `45.67.230.12` (DD03) became `203.0.113.212`, and `151.101.1.69` (DD02) became `203.0.113.213`. The first candidate, `198.51.100.169`, was already used by a scenario, and the checker caught the collision.
2. **Duplicate service account** `svc_backup` / `svc-backup` merged into one account with an alias.
3. **IP collisions:** some IPs were the current address of two different hosts. The loser now gets a DHCP lease record, and the checker enforces one host per current IP.
4. **Entities button hidden behind Coach on mobile.** Playwright showed that `.coach-toggle` (z-index 10020) intercepted the click at 412×915. The button now sits bottom-left, and its panel uses z-index 10030. A screenshot confirmed it, and the test passes on mobile and desktop.

### Tests
- `npm test` **34/34**: adds company-model, entity-classifier, clock and ratchet unit tests.
- `npm run test:smoke` **50/50** on desktop and mobile. New tests cover the entity page, the type list, global search, CaseDesk → entity page, and the company clock, all on `file://`.
- `npm run typecheck` reports 0 errors, and `npm run check:data` passes (48 files).

### Ratchet baseline (content to fix in later phases, not hidden)
- 7 true-positive alerts whose IOC is missing from their own log rows: S10#9004, S14#9404, S2#8209, S4#8402, S4#8404, S5#8501, S5#8507. Phase 10 fixes these.
- 1 alert type used more than twice ("inbound email containing suspicious external link"). Phase 10 fixes this.

### Size
`dist/` is 181 MB, of which `dist/entity` is 33 MB. Entity pages are excluded from the service-worker precache: they are cached when visited. They are included in the offline package.

### Next phase risks (Phase 3)
CMDB coverage matrices need every scenario log row mapped to an inventory asset. Rows that name a host only by role (for example `MAIL-GW`) are already mapped by `hostRole`. Rows without any host field must be mapped by IP or reported.

---

## Phase 3 report — CMDB

**Gate: every scenario log row maps to inventory assets — met, and widened.** The plan's gate counted 552 rows; the real number is **25,739 rows in 23 tables**: 16,017 in the simulator scenarios plus 9,722 in the query-lab estate, whose dictionary-encoded rows are now decoded. For every row, `npm run check:data` proves that:
- the **reporting asset** (the device or service that produced the row) is in the CMDB (72 distinct reporters);
- every **host name**, **internal IP** and **directory identity** in the row resolves to a host, an IPAM record or an account/mailbox/cloud principal;
- names that are *not* company assets are registered as such: attacker workstation names, brute-forced usernames, visitor badges and API clients;
- the host that produced the row has that log source **onboarded**.

### What changed
- **CMDB data:**
  - `data/assets/cmdb.json`, `data/assets/log-sources.json`, and an extended `inventory.json`, generated by `scripts/migrate/cmdb-build.ts`;
  - `npm run migrate:company` runs the whole company pipeline; it was run twice and produced byte-identical output.
- **467 assets in 13 classes,** each with owner, business service, criticality, classification, environment, lifecycle, zone and tags (Zod-enforced):
  - **348 hosts & devices:** endpoints, 41 MDM phones, VDI, kiosks, servers, a Kubernetes node, network (routers, core/access switches, WLC, LB, WAF, API gateway, proxy, VPN, firewalls), NDR sensors, SIEM, syslog, EDR manager, PAM vault, IoT and OT;
  - **17 applications**, **16 cloud resources** (Entra tenant, M365, AWS account 111122223333, IAM users/role, KMS, two clusters, a Kubernetes service account, app registrations), **10 SaaS apps** (2 unsanctioned) with OAuth grants and a shadow-IT register;
  - **41 identity objects** (OUs, GPOs, privileged roles, PAM vault, conditional-access policies, MFA methods), **15 data stores** with backup and retention, **20 external assets** (public IPs, exposed services, certificates, DNS zones, SPF/DKIM/DMARC).
- **Security state per host:** EDR, patch, disk encryption, backup, last seen, installed software (SBOM, 67 packages) and onboarded log sources.
  - Every fact the content states is kept and labelled *stated in content*. Examples: "Proxy 10.10.1.20", "WS-PRN-01 · no EDR", "corporate egress 192.0.2.10", "10.10.1.70 (SRV-SCAN-01)", "AWS account 111122223333", "EdgeGate VPN".
- **Vulnerabilities:**
  - 14 **real CVEs**, each placed on an asset whose story fits (Spring4Shell on the DMZ Java app, Zerologon on the retiring 2012 R2 DC, BlueKeep on the Windows 7 kiosk);
  - 46 findings with SLA dates, 2 risk-acceptance exceptions with expiry, and 8 weekly scans.
- **Network:** 27 firewall rules rebuilt from the logs, with hit counts, first/last hit, zones and services; NAT; IPAM covering every internal address that appears in a log.
- **Risk score:** `src/lib/cmdb/risk.ts` combines criticality × exposure, vulnerabilities (CVSS and KEV), true-positive alerts/cases and control gaps. The formula is documented on the Risk page and unit-tested.
- **Pages:**
  - `cmdb.html` plus 11 views: Inventory, Coverage, EDR/patch/backup, Risk, Vulnerabilities, Dependencies, Network, Cloud & SaaS, Identity, Data, Security tooling;
  - each asset's entity page now has a CMDB box (attributes, risk factors, log sources with row counts, software, open findings);
  - 30 entity types and 3,536 entity pages in total.
- **Inventory island:** filters, sort, saved views, CSV/JSON export, and CSV/JSON **import with validation** (enums, real person and service IDs, unknown IDs, read-only fields), applied as a local overlay. It works on `file://`; the CMDB pages are also precached by the service worker for offline use on phones.
- **Coverage:**
  - the log-source matrix compares policy expectations (`src/lib/cmdb/policy.ts`) with what is onboarded and what the logs show, with gaps highlighted (21 gaps);
  - ATT&CK v20.1 heat map: 466 rules from cases and alerts cover 153 of 227 active Enterprise techniques;
  - detection coverage by asset and a list of blind spots.

### Bugs found and fixed (with evidence)
1. **Phase 2 host addresses were wrong.** Windows Security events carry the logon *source* address in `IpAddress`, and Phase 2 paired it with `Computer`.
   - Evidence: SRV-FILE-01 had 45 "leases" across 7 department VLANs, and DC-01 had `10.10.3.200`, which is t.saad's phone.
   - Fix: only own-address pairs are used (WorkstationName+IpAddress, Proxy/DNS host+src_ip). 30 workstation IPs now point at the right workstation. A unit test guards it.
2. **"10.10.1.70 (SRV-SCAN-01)" was ignored** because Phase 2 read only the `NAME (IP)` form. Five hosts gained their stated address (scanner, WS-DEV-28, WS-ENG-44, WS-IT-40, WS-SALES-17).
3. **Proxy address taken.** The simulator documentation states "Proxy 10.10.1.20", but SRV-DC-BKP-01 held that address with no evidence (`src: assigned`). The proxy keeps it, and the assigned host moved; the move is recorded on the host.
4. **The VPN pool was mislabelled.** Phase 2 called 10.250/16 an "Admin VPN", but the simulator shows user sessions there (r.samir), and the cases use 10.99/16 as `VPN_POOL`. Both are now user VPN pools.
5. **Duplicate phone.** `t.saad-iPhone` (Windows logon name) and `iPhone-t.saad` (MDM) are one device, now joined by an alias. Phones no longer count as a person's primary device.
6. **Duplicated keys** in the storage registry were removed, and the two CMDB keys were added.
7. **Servers mapped to "Workplace computing".** The service mapping now goes through the applications a host runs. For example, APP-JV-03 → Customer portal, SRV-DB-02 → Payroll (HRDB).

### Tests
- `npm test`: **40/40** (adds 6 CMDB tests).
  - Risk bounds and monotonicity; decoding of dictionary-encoded rows; name resolution.
  - The gate on the real data.
  - Negative tests: removing a reporting host, a bad owner, a wrong SLA date, a wrong hit count, a fake CVE, a missing onboarding record, or a deleted account each produces a failure.
- `npm run test:smoke`: **80/80** on desktop and mobile, `file://` and offline.
  - Every CMDB page loads with no errors and no sideways scroll.
  - Inventory: deep-link filter, search, sort, CSV download, and an import that shows 2 valid changes, 1 enum error and 1 unknown ID, then applies, persists and clears.
  - An asset page shows its CMDB box; the CVE page and the heat map render; CMDB pages work offline.
- `npm run typecheck`: 0 errors. `npm run check:data`: 51 files pass.

### Ratchet (known content issues, listed and never hidden)
`cve-not-in-catalogue`: CVE IDs in the content that are not real (CVE-2027-1180 in S14 and the TI, CVE-2027-1001 in one case, CVE-2026-1001 and CVE-2026-31122 in Practice drills). The prompt allows real CVE IDs only. These are story-level fictions, so they are listed in `docs/open-questions.md` with a proposed fix instead of being rewritten silently. Real CVEs that the content mentions but the company does not run are in `data/kb/cve-reference.json`.

### Next phase risks (Phase 4)
Summaries for 484 cases and 296 alerts must draw their who/where from the CMDB and must not contradict the case text. Cases that state facts about hosts outside the inventory (for example `web-prod-03`) need the same "stated in content" treatment.

---

## Phase 4 report — case & alert summaries

**Gate: a summary on all 484 cases and all 296 simulator alerts — met.** It is enforced by `npm run check:data` (`scripts/checks/summary.ts`) and by unit and browser tests.

### What it does
- `src/lib/summary/build.ts` generates a structured summary for every case and alert from the data. `gen` writes it to `assets/data/summaries.js` (1.8 MB). The block's script (`assets/islands/summary.js`, 13 KB) loads that data **the first time a summary is shown**, so CaseDesk does not get slower to open. The service worker precaches the data, so summaries work offline.
- Each block has:
  - **Headline;**
  - **Who:** people with title and department, and user devices with owner and criticality;
  - **What:** rule, category, severity, source;
  - **When:** first and last event, plus a mini timeline from the record's own evidence or the matching log rows;
  - **Where:** servers, network zones and exposure from the CMDB, mailboxes, cloud and SaaS;
  - **At stake:** business services, data classification and accounts, all from the CMDB;
  - **Evidence:** collected vs missing, compared with what the matching playbook expects;
  - **Next three actions:** from that playbook;
  - **Related:** records sharing a specific entity, indicators, same-rule count;
  - **SLA & owner:** tier timebox or alert SLA by severity (new `alertSla` in the organisation), the SOC shift on duty at event time and its lead;
  - **Strongest three evidence rows.**
- **Every name links to its entity page.**
- The block sits **above the rule/alert details** in CaseDesk (case view) and in the Simulator queue (expanded alert). It is collapsible, and the choice is remembered.
- **No spoilers:** the verdict, its confidence and the ATT&CK mapping show only after the learner closes the case or finishes the scenario. Until then the block says *Undecided — your call*. `check:data` fails if a generated summary contains the case explanation, the model path or the simulator's ground-truth reasoning. A negative test proves the check catches a leak.
- **Learner summary:** an editable box, saved in the browser, scored by `src/lib/summary/score.ts`:
  - completeness /50: who, what, when, where, impact, verdict, next action;
  - brevity /15: 40–120 words;
  - after deciding, accuracy /35: verdict, key evidence named, escalation call.
  Before deciding, the score is out of 65 and says accuracy comes later.

### Bugs and fixes found while building it (with evidence)
1. Patch timing contradicted the company calendar. The CMDB said servers patch on "2nd Sunday", while `organisation.json` defines the monthly patch window as the second Tuesday + 7 days. Servers now point at calendar entry `cal-patch`.
2. Playbook choice by keyword was wrong for some records. "fake login page" picked *Sign-in attacks* for a phishing case. Category is now matched before rule text, and VPN-appliance exploitation maps to the web/edge playbook instead of *remote access tools*.

### Tests
- `npm test`: **44/44**. New tests: coverage of all 780 summaries with linkable refs, content drawn from the company model, no answer-key leaks (and a negative test), and scoring with and without the truth.
- `npm run test:smoke`: **88/88**. New tests:
  - 7 sampled cases show the block above the tabs, undecided;
  - the learner summary is saved, scored /65, and kept after reload;
  - a simulator alert shows its summary;
  - closing a case reveals the verdict and ATT&CK mapping, and the score becomes /100 with accuracy.
- `npm run typecheck`: 0 errors. `npm run check:data`: pass.

### Limits (stated, not hidden)
- "Next three actions" are the first three steps of the matching playbook: correct triage steps, not a case-specific plan. Case-specific actions come with the scenario DSL (Phase 10), which will carry them per alert.
- For records that name no company asset (external-only phishing), *who* shows the external sender and *at stake* shows email.

## Phase 5 report — detection library, ADS and detection-as-code

**Gate: 36 executable rules pass lint, SPL = Sigma and their backtest thresholds; every alert rule of the cases and the simulator is catalogued with an ADS — met.** Enforced by `npm run test:detections` (new CI step), `npm run check:data` (`scripts/checks/detections.ts`), unit and browser tests.

### What it does
- **Rules as code** — `data/detections/rules/det-0NN-*.yml`: Sigma `logsource` + `detection`, optional `threshold`, the equivalent SPL, ATT&CK v20.1 IDs, data sources, owner, status, version, changelog, `covers` (the alert names the rule is meant to catch) and a full ADS (goal, categorization, strategy, technical context, blind spots, false positives, validation, priority, response, resources).
- **Engine** — the local query engine gained 15 Sigma log sources (firewall, DNS, auditd, AV, email, Entra audit, DLP, MDM, Kubernetes audit, SaaS, database, CI/CD, API gateway, badge, ERP) so every collected table can be targeted.
- **Backtest** (`src/lib/detection/backtest.ts`, same code in Node and in the browser) — runs a rule over every labelled simulator scenario and the query-lab baseline. Hits are classified true / in-attack-context / benign / noise; recall is incident-level; reports precision, recall, missed positives, noise per day and search cost.
- **Labels** (`labels.ts`) come from each alert's own investigation query; when that query is intentionally empty ("nobody clicked") the alert's own event is found by its distinctive values. All 296 simulator alerts are labelled.
- **CI** (`scripts/detections.ts`) — lint (fields exist in the table, valid modifiers, condition selections, active ATT&CK), SPL and Sigma must return the same event set in every scenario, production rules must keep precision ≥ 0.75 and recall ≥ 0.8 (per-rule thresholds can be stricter). Result: **36 rules · 0 failing**.
- **Quality** (`quality.ts`) — rubric /100 with a reason per criterion (logic, variants, FP handling, performance, data source, evasion resistance, ADS, response guidance, tuning history), tuning suggestions with a diff that can be applied (e.g. exclude a repeated benign parent that the CMDB documents as approved software), an ADS skeleton and an ADS completeness score. Library average 85/100.
- **Catalogue** (`data/detections/catalog.json`, `npm run migrate:detections`) — 764 alert rules (479 from cases, 285 from the simulator), each with owner, status, version, last-tuned date, ATT&CK (708 mapped; the rest are policy/physical signals), data sources, a generated spoiler-free ADS, and the library rules that implement it.
- **Pages** (offline, precached):
  - `detections.html` — library with filters, quality, ADS %, alert volume, noise/day, last tuned; precision and recall blurred until the learner opts in (they come from the answer key); ATT&CK heat map by tactic (v20.1 tactics incl. Stealth and Defense Impairment); data-source coverage that flags collected sources no library rule uses;
  - `detections/rule/det-NNN.html` — YAML and SPL side by side, ADS, response playbook, rubric, suggestions, backtest (answer-key part in a spoiler), the catalogue entries and records it implements, changelog;
  - `detections/catalog.html` — searchable catalogue with backlog filter; ADS loaded on demand;
  - `detections/editor.html` — rule editor: validate, backtest in the browser (≈0.1–0.3 s per rule), score, apply suggestions, fill the ADS skeleton, versioned drafts per learner (`soc-det-drafts`), diff versions, download `.yml`, and promote to production only through the same gate as CI;
  - `detections/tests.html` + `assets/data/detection-tests.json` — emulation and validation test cases (safe lab step, pass criteria, expected positives behind a spoiler), exported for reuse by the simulator.

### Bugs and fixes found while building it (with evidence)
1. **The catalogue over-claimed coverage.** First version linked a library rule to any case rule sharing one technique and data source: det-001 (Office → script host) "implemented" 30 rules including *HackTool:Win32/AutoKMS* and *osascript password dialog*. Now a rule implements an entry only when its `covers` names it, when it maps every technique (≥ 2) of a case rule on the same source, or when its own events are a simulator alert's evidence for a technique it is written for. Honest figure: 80 of 764 entries implemented (the rest is the visible backlog).
2. **`covers: macro-enabled` was too broad** — it pulled email-gateway alerts into an endpoint process rule's recall. Narrowed to "macro-enabled workbook opened"; recall unchanged (1.00).
3. **Rubric text leaked the answer key** — "Precision 1.00 … 0 of 5 alerts benign" was shown outside the spoiler. Now qualitative; a unit test forbids numbers in rubric reasons.
4. **Mobile layout** — the editor's rule picker widened the page to 759 px on a 412 px phone and covered the buttons (found by the mobile smoke test). Fixed; pages are checked for sideways scroll.
5. **`js-yaml` in the browser** — the legacy `yaml-lite.js` only parses; the editor needs `dump`, so its bundle carries js-yaml (the engine now finds YAML lazily, which also fixed Node ESM loading).

### Tests
- `npm test`: **54/54** (10 new: rule CI, backtest maths, thresholds, empty-rule gate, rubric bounds and no-leak, ADS/skeleton, applied suggestion, drafts and diff, data gate with a negative test, catalogue completeness).
- Browser smoke: Phase 5 adds 10 tests × desktop and mobile (page loads with no errors or sideways scroll, filters and spoiler toggle, catalogue ADS, editor backtest → quality → draft → diff → lint errors).
- `npm run typecheck`, `npm run check:data`, `npm run test:detections`: pass.

### Limits (stated, not hidden)
- Backtests use the simulator's labelled estates (≈16 k events) and a 3-day baseline; noise/day is indicative, not a production forecast.
- 684 catalogue entries have no executable rule yet; they are listed as the backlog rather than claimed.
- Drafts live in this browser only (export with *Download .yml* or the Study Center backup, which includes `soc-*` keys).

## Phase 6 report — threat intelligence platform at scale

**Gate: every indicator an alert names is in the TIP with a non-contradicting verdict, the lab TIP and the TIP agree, and every sighting is a real log row containing the value — met.** Enforced by `npm run check:data` (`scripts/checks/ti.ts`, with negative tests) and unit and browser tests.

### What it does
- **Data** (`npm run migrate:company` now ends with `scripts/migrate/ti-build.ts`; byte-identical on re-run):
  - `ti/indicators.json` — the 694 Phase 2 indicators (IDs kept) plus 27 file names/paths that alerts name; verdict from the lab TIP, else the alert/case evidence and the sandbox;
  - `ti/intel.json` — 2,499 intelligence indicators of 18 types (IPv4/IPv6, domains, URLs, emails, MD5/SHA-1/SHA-256/ssdeep, file names, registry keys, mutexes, JA3/JA3S, user agents, real catalogued CVEs, YARA and Sigma references), each tied to campaigns, actor, malware and ATT&CK;
  - `ti/objects.json` — 8 actors, 8 intrusion sets, 44 campaigns (36 seen in the simulator scenarios, 8 reported by partners and not yet seen — hunting leads), 18 malware families and tools, infrastructure clusters, 44 reports, 1,254 typed relationships;
  - `ti/enrichment.json` — ASN/geo (RFC 5398 documentation ASNs, invented providers), WHOIS-style registration, passive DNS, certificates, sandbox reports;
  - `ti/feeds.json` — 8 feeds with Admiralty reliability, 4,614 reports in 41 weekly batches, and a 35-entry allow-list derived from known-good values.
- **Lifecycle:** first/last seen, valid-until by type (network indicators age fast, hashes slowly), revocation with reason, allow-listing; confidence = best source (Admiralty) + corroboration + sightings, decayed by half-life; score = verdict × confidence (0 when revoked or allow-listed).
- **Sightings** are computed by indexing every row of the simulator estates and the query-lab estate: 272 indicators are sighted; the check re-reads each row and fails if the value is not in it.
- **Library** (`src/lib/ti/`): classify / defang / refang / extract; STIX 2.1 export and import (deterministic UUIDv5 IDs, predefined TLP markings, patterns for every type, sightings, relationships, reports); MISP event JSON export/import; CSV; feed quality and ingestion; detection-rule drafts.
- **Pages** (offline, precached): `tip.html` (overview, bulk lookup with defanged input, defang/refang, hunting leads, detection suggestions, feed quality), `tip/indicators.html` (filters kept in the address, watchlist, STIX/MISP/CSV export, file import with preview and deduplication, *Suggest a detection rule* → opens the Phase 5 editor with a draft that lints clean), `tip/indicator.html#id` (enrichment panels, real log rows, related indicators, campaign, reports, detections), `tip/actors.html`, `tip/reports.html`, `tip/feeds.html` (measured quality, week-by-week ingestion simulator, allow-list). Indicator entity pages link to the TIP; the main navigation gains *Detections* and *TIP*.

### Bugs and inconsistencies found (with evidence) and fixed
1. **75 indicators named by simulator alerts were not in the TIP** (e.g. `Delivery_Notice_8841.docm`, `C:\Users\Public\p.exe`). File names and paths are now catalogued (27 values); hosts, users, commands and internal values are correctly not treated as indicators.
2. **5 true-positive alerts named values the lab TIP marks clean or unknown** (e.g. `upload.personal-drive.example` in the insider scenario). A clean reputation is right — the service is legitimate but misused — so these carry `role: legitimate service misused` and the SOC-sighting claim is *suspicious*, not *malicious*. The check allows exactly this case and nothing else.
3. **Duplicate intelligence**: CVEs and library-rule references were first emitted once per campaign (dozens of copies). They are now one indicator linked to several campaigns.
4. **RFC 5737 is nearly exhausted** (640 of 762 addresses already used by the content). Intelligence infrastructure uses 104 new IPv4 addresses and 436 IPv6 addresses in 2001:db8::/32; the generator fails if it would reuse an address that appears anywhere in the content.
5. **Bulk lookup** missed a URL whose domain was known; it now reports the host's verdict.

### Tests
- `npm test`: 9 new TIP tests (scale and type coverage; gate passes and catches three planted errors; alert/verdict consistency; classify/defang/extract; RFC 4122 UUIDv5 vector; STIX determinism, reference integrity and round trip; MISP round trip; feed quality and ingestion counts; Admiralty and decay; drafted rules lint clean for 8 indicator types).
- Browser smoke: 10 new tests × desktop and mobile (6 pages load with no errors or sideways scroll; defanged bulk lookup; deep-link filter → watch → STIX download → rule draft opens in the editor; MISP import preview with dedup; real log rows and passive DNS; ingestion).

### Limits (stated, not hidden)
- Sightings exist only for values that occur in the simulator and query-lab logs; intelligence for campaigns not yet seen has none by design.
- Real malware/tool names are used where the content already did (QakBot, Agent Tesla) or for common tooling (Mimikatz, Impacket, XMRig, AnyDesk, Rclone); their attribution to the fictional actors is part of the story.
- STIX export uses the STIX 2.1 predefined TLP 1.0 markings; TLP:CLEAR is exported as TLP:WHITE and AMBER+STRICT as AMBER.

## Phase 7 report — tool and dashboard simulations

**Gate: every console is computed from the shared data, drills down to records, and reacts to learner actions — met** (unit tests for the metrics, browser tests that follow one action through four consoles).

### What it does
- `src/lib/soc/build.ts` builds `assets/data/soc.js` from the company data: 296 alerts with their **first-evidence time** (from the labelled log rows, so MTTD is measured, not invented), 484 cases, every host with CMDB state and the log rows it reported, people, accounts, changes, risks, playbooks and conditional-access policies.
- `src/lib/soc/metrics.ts` (pure, unit-tested): an action log with rollback (`soc-actions`), SLA timers from the organisation's alert SLA, MTTD, MTTR (take → close), backlog, false-positive rate, verdict accuracy against the ground truth (shown only for alerts the learner closed), per-type and per-analyst figures, and conditional-access evaluation.
- Consoles (`soc.html` hub; generic product profiles, no vendor trade dress):
  - **Dashboards** — analyst queue with SLA timers and take/close; manager (MTTD, MTTR, backlog, FP rate, accuracy, coverage incl. rules learners promoted, per-type and per-analyst tables); executive (incidents, EDR and patch coverage, KEV findings, isolations, blocks, top risks with the alerts that touch them, alerts per day); **live wall** replaying a scenario on the simulated clock (×1–×300). Filters: date range, scenario, severity, entity; every number opens its records and is kept in the address.
  - **EDR** — device list with sensor health; per device: process tree and timeline from its own Sysmon/Windows/AV/Linux rows, detections, software, vulnerabilities, isolate / collect / kill with a response log; devices without a sensor say so and cannot be isolated.
  - **Identity** — sign-in logs with drill-down tops, risky users computed from the logs, conditional access evaluated on all 1,404 sign-ins (enabled and report-only), privileged roles and accounts, app consents, MFA registration.
  - **Network** — firewall rules with hit counts, proxy, DNS (long-label tunnelling hint), WAF attack patterns, and one shared blocklist that shows how many log rows each block matches (a block that matches nothing is flagged).
  - **Email gateway** — message trace, SPF/DKIM/DMARC pass rates, threat verdicts, quarantine, sender blocks.
  - **ITSM** — incidents raised from alerts closed as TP, change windows with the records they explain, problems, HR requests.
  - **SOAR & audit** — the playbook bound to each alert type, approval gates on containment steps (which really isolate/block), rollback, run history and the exportable audit log of every console action.

### Findings (with evidence)
1. **Conditional access vs. sign-in logs:** the CMDB lists CA-01 *Require MFA (all users)* as enabled, yet 1,035 of 1,404 logged sign-ins completed with single-factor authentication. The console shows this as 1,034 policy failures. The logs were not altered (scenarios depend on them); the gap is listed in open questions and is itself a good exercise.
2. **The original CaseDesk tools stay as they were** (SIEM profiles, queue, VM). The new consoles add the missing products and views around them, rather than replacing tools learners already use.

### Tests
- `npm test`: 5 new (SOC data coverage and evidence times; reducer with rollback; metrics including MTTD/MTTR/accuracy/SLA; filters; conditional-access semantics).
- Browser smoke: 15 new × desktop and mobile (12 console pages with no errors or sideways scroll; one action followed through dashboards → ITSM → network blocklist → EDR → executive → audit log; SOAR approval and rollback; CA drill-down).

## Phase 8 report — VMs and hands-on labs

**Gate: each VM is built from a real host's data, keeps its state, grades its tasks from that data and can be reset; every lab command advertised in help works — met.**

### What it does
- **Windows analyst workstation** (`vm/windows.html`, any of the Windows hosts with telemetry, e.g. WS-OPS-02): a forensic copy rebuilt from the host's own rows (`src/lib/vm/windows.ts`):
  - Event Viewer — Security, System, Sysmon, Defender and DLP, with ID/text filters and the Windows XML view;
  - Process Explorer — Sysmon 1, with user-writable paths and encoded commands highlighted;
  - Autoruns — Run keys, services (7045), scheduled tasks (4698), Startup folder, WMI;
  - Registry Editor and an NTFS-like File Explorer (Sysmon 11/12/13/23);
  - Defender history and browser history (the proxy rows of the host's IP);
  - a read-only PowerShell console — Get-Process, Get-Service, Get-ScheduledTask, Get-ItemProperty Run, Get-WinEvent -FilterHashtable, Get-MpThreatDetection, netstat, Get-DnsClientCache, Get-ChildItem, Get-FileHash, with Select-String / Select-Object -First / Measure-Object pipes; changing commands are refused;
  - hash / strings / entropy / PE-header utilities on any file the learner picks (read locally, never uploaded).
- **Linux server** (`vm/linux.html`): `auth.log`, `audit.log`, the nginx access log, bash histories, crontab and passwd are generated from the server's LinuxAuth, Auditd and WebAccess rows (`src/lib/vm/linux.ts`). The shell supports pipes and the usual text tools (ls, cd, cat, head, tail, grep -i/-v/-c/-E/-o, wc, sort -r/-n, uniq -c, cut, awk '{print $N}', find -name, last, lastb, ps, crontab -l, history, journalctl…); write commands are refused because it is evidence.
- **Every VM** has auto-graded tasks whose answers are computed from that host's data (failed logons, persistence, Defender detections, external connections, top failing SSH source…), an evidence list ("+ evidence" on events, rows and command output), notes, Markdown export of findings, command history (↑/↓) and reset — all in `soc-vm`.
- **Labs** (`vm/labs.html`, `data/training/labs.json`, 8 new, original):
  - 5 purple-team labs (scanning, password spraying, Kerberoasting, lateral movement with a remote service, persistence and Defender exclusions). Each pairs a simulated attacker console with the defender's SIEM view of the same events;
  - 3 analysis labs (malware static triage, vendor-impersonation email forensics, DNS tunnelling in a PCAP);
  - the 6 original DFIR labs, playable here too.
  Each lab has an objective, hints, findings graded by pattern, a model answer and an Arabic summary. Attack tools print canned output against fictional hosts — no exploit code, real malware or live targets.
- `check:data` gains `scripts/checks/labs.ts`: every help command must produce lab output, patterns must compile, ATT&CK must be active, attack labs must state they are simulated.

### Bugs found and fixed
1. **Lab facts checked against the company:** the first drafts named accounts and addresses that do not exist (`adm.helmy`, `svc_sql`, `SRV-FILE-01` at 10.10.1.15). They now use real directory objects (`adm-infra`, `svc-sql`, `svc-backup`) and CMDB addresses (SRV-FILE-01 10.10.1.21, WS-OPS-02 10.10.8.12).
2. **"Invalid time value" in the Linux VM** for web-log rows with a different timestamp format. Fixed with a tolerant parser (found by the browser smoke test).

### Tests
- `npm test`: 3 new — Linux shell results equal direct counts on the real rows; Windows PowerShell count equals the Event Viewer count; the labs gate passes and catches a dead help command.
- Browser smoke: 8 new × desktop and mobile — 5 pages load cleanly; Windows XML view, evidence, PowerShell and a graded task that survives a reload; Linux pipes and the evidence-protection refusal; a purple lab played to the model answer.

## Phase 9 report — GRC workspace

**Gate: one control library mapped to eight frameworks, effectiveness computed from data, issues raised from failing controls, a risk register linked both ways to controls and incidents — met.**

### What it does
- **Control library** (`data/grc/controls.json`, 22 controls; the 18 Phase 2 framework-specific controls are kept as aliases). Each control maps to ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, NIST SP 800-53 Rev. 5, CIS Controls v8, SOC 2 (2017 TSC), PCI DSS v4.0, GDPR and Egypt's PDPL (Law 151/2020). Every control has a test. 18 tests are computed from data (`src/lib/grc/model.ts`): CMDB EDR/patch/backup/encryption, overdue findings outside approved exceptions, privileged-account MFA, server log coverage, change approvals, policy acknowledgements, training, vendor reviews, DPIAs, PDPC transfer licences, DR tests and exception validity. The rest are manual tests with the tester's evidence. Result now: 9 effective, 6 partially effective, 7 not effective.
- **Assurance:** the audit plan, control tests, issues raised automatically from every control that is not effective (owner, corrective-action plan, due 30 or 60 days), external requests and exceptions.
- **Policies:** version, review cycle, approval workflow and acknowledgement rate.
- **Risk register:** inherent L×I. Residual likelihood falls by up to two steps with the effectiveness of the risk's treating controls and rises with confirmed incidents — including alerts the learner closes as TP in the SOC consoles (live, in the browser). Also: a heat map, appetite (residual ≤ 10) and risk acceptances with expiry (the CMDB exceptions).
- **Third parties:** tiers, DDQ currency, breach-notice terms, audit rights, linked incidents (Supplier One look-alike BEC, the malicious OAuth app).
- **Privacy:** the DPO (PDPL Art. 8), RoPA, DPIAs, cross-border transfers with PDPC licences (Art. 14/15) and data-subject requests. A **breach notification clock** computes the GDPR Art. 33 (72 h) and PDPL Art. 7 (72 h) deadlines, plus data subjects within three Egyptian working days of the PDPC report (Executive Regulations, Decree 816/2025, Art. 5).
- **Resilience:** BIA (RTO/RPO/MTPD) per service with backup coverage from the CMDB, DR tests, tabletop exercises.
- **Exercises:** *write the risk statement* and *assess a control*, each with a rubric score.

### Verification
- ISO/IEC 27001:2022, NIST CSF 2.0, SP 800-53 Rev. 5, CIS v8, SOC 2, PCI DSS v4.0 and GDPR identifiers were mapped from the published catalogues at the level of confidence each allows. NIST CSF is mapped at category level (e.g. PR.AA) rather than guessing subcategory numbers. The `check:data` gate rejects malformed or impossible IDs (e.g. ISO A.5.38+, CIS > 18, PCI > 12).
- Egypt PDPL details were checked against current legal summaries (Dec 2026): Art. 7 (72 h to the PDPC), Art. 8 (DPO), Art. 14–15 (transfers), and the Executive Regulations issued by Decree 816/2025.

### Findings the model surfaced (real gaps in the fictional company, kept on purpose)
- **Vulnerability SLA:** 19 findings are past due outside any exception.
- **Server logging:** only 14 of 95 servers produced events in the collected estates.
- **DR tests:** four services have no passed DR test in 12 months; the identity service's last test failed.
- **Privacy:** the CRM transfer to the US has no PDPC licence; the internal AI assistant has no DPIA.
- **Vendors:** two tier-1 vendors are past their annual review.

### Tests
- `npm test`: 6 new — computed results change when the data changes; issues and coverage; residual risk responds to controls and incidents; breach deadlines incl. the Egyptian Fri–Sat weekend; rubrics; gate with negative tests.
- Browser smoke: 10 new × desktop and mobile — 8 pages; breach clock; exercise scoring persisting across a reload; residual risk updated from SOC actions.

## Phase 10 report — scenario DSL, taxonomy and a SOC practice range

**Gate: scenarios are authored in a compact DSL, compiled, and gated (verdict mix, IOCs present in logs, check queries return rows, ideal report ≥ 90 / wrong ≤ 30, no alert archetype used more than twice); a learner can work any alert end to end in a hosted-platform-style console — met for this batch.**

### Scenario DSL and gate
- `data/sim/dsl/*.yml` → `scripts/migrate/scenario-compile.ts` → `data/sim/scenarios.json` (hand-written scenarios untouched; compiled ones carry `dsl: true`, learning metadata, ATT&CK per alert, L1 note, role, difficulty and a playbook answer key). Mail bodies and sandbox reports declared in a DSL file are merged into `sim/mail.json` and `sim/sandbox.json`.
- `scripts/checks/scenarios.ts` is wired into `check:data`. Legacy archetype repeats are ratcheted (1 today); new content may not repeat a type.
- `data/sim/taxonomy.yaml` (generated by `scripts/migrate/taxonomy.ts`): 821 archetypes with use count, ATT&CK, data sources, levels and alert types.
- **Batch delivered: 9 scenarios (S46–S54), 63 alerts**, Fresher → Senior. S52–S54 are new practice shifts built around real, current CVEs and tradecraft — SharePoint ToolShell (CVE-2025-53770), Tomcat partial PUT (CVE-2025-24813) and JSP race (CVE-2024-50379), sudo chroot (CVE-2025-32463), Windows OLE RTF (CVE-2025-21298), WinRAR ADS path traversal (CVE-2025-8088), CLFS (CVE-2024-49138), whitespace-padded LNK (ZDI-CAN-25373), ClickFix, recruitment lures, EDR-Freeze, HTran, DNS-tunnelling C2, a Duke-style loader — all written from scratch with the fictional company's hosts, documentation IPs and `.example` domains. Several deliberately differ from the obvious answer (exploit blocked by configuration, authorised penetration test, retracted feed hash, approved crash dump, phishing simulation).
- The targets in the prompt (≈150 alerts per level, 40+ scenarios) are **not yet met** — this is the first DSL batch; the pipeline makes the rest additive.

### SentinelDesk SOC practice range (`practice.html`)
A full-screen analyst workstation, one page, offline on file:// and on phones:
- **Monitoring** — Main Queue / Investigation Channel / Closed Alerts; expandable alert cards (EventID, time, rule, role, alert type, difficulty, MITRE chips, L1 note, every field); take ownership; severity/type/search filters; pagination. All 359 simulator alerts, or one shift at a time.
- **Case playbook** — family-specific steps (email: parse, analyse, delivered, opened; web: malicious, attack type, planned test, direction, success; endpoint: indicator, blocked, analysis, C2), escalation, artifacts (defanged values accepted), analyst note, close as TP/FP. Scored per step + verdict + artifacts; the result shows the expected answers, the model explanation, actions and an Arabic summary; reopen supported.
- **Log Search** — Splunk-style: SPL search bar with time picker, event count and timing, Events / Statistics / Visualization tabs, clickable timeline histogram (zoom), selected and interesting fields with top-10 value popovers (add to search, top/rare/stats), List/Raw/Table formats, expandable events with field table (+ add / − exclude), highlighted terms, pagination, recent searches.
- **Endpoint Security** — host list with search; host card (hostname, domain, IP, OS, primary user, client/server, last login, sensor); containment switch; tabs **Processes · Network Action · Terminal History · Browser History** with counts, results-per-page and pagination, process details with hash → sandbox / intel.
- **Email Gateway** — message list with final action and filters; full message (authentication, headers, body, defanged links with "who visited?", attachments → sandbox); delete from mailbox.
- **Threat Intel** — URL / IP / Hash / Domain counters, search (defanged accepted), table with tags and sources, detail drawer.
- **Sandbox** — Windows/Linux analysis VMs (the Phase 8 VMs) plus automated reports (verdict, score, signatures, process tree, network).
- **Shift mode** — pick a scenario, start the clock (×1–×120); alerts arrive on time, logs are bounded by the clock. **Dashboard** (total/closed/TP/FP, severity donut, open alerts) and **Case Reports** (closed alerts with % high severity, mean time to resolve, mean dwell time, points; sortable table with Correct/Incorrect; CSV export).
- Ownership, closures and containment are mirrored into `soc-actions`, so the SOC dashboards, ITSM and GRC residual risk see them. Generic product profile: no vendor names, logos or copied interfaces.

### Verification
- `check:data` (scenario gate included), detections CI 36/36, typecheck, build (4,730 pages), unit tests 81/81 (new: practice playbooks and grading — every alert's answer key is one of its options; an ideal case scores the maximum; a wrong verdict scores under a third), smoke on desktop and mobile including two new end-to-end practice tests.
- CVE facts checked against NVD/CISA/vendor advisories (e.g. CVE-2025-32463 affects sudo 1.9.14–1.9.17, fixed in 1.9.17p1, in CISA KEV since 2025-09-29).
- Regression found and fixed while verifying: the longer rule names of the new alerts widened the alert `<select>` on the SOAR console, which made phones lay the page out at 744 px and broke the approval-gate test on mobile. Selects in the SOC consoles are now capped to the screen width (smoke 196/196 on desktop and mobile).

## Phase 10c report — one platform

**Gate: every SOC task happens in SentinelDesk — met.**
- All **484 CaseDesk cases** are queue alerts (with their exact 8-way classification, L1 lead, MITRE, tags, notice, analyst path and lesson). Their raw lines and log views are searchable as `index=casedesk`; EDR trees and command lines feed the EDR host tabs (case hosts added to the host list); 116 email views and the phishing headers feed the Email Gateway; TI and sandbox views feed Threat Intel and the Sandbox. The lab estate (CaseDesk's 3-day SIEM data) is in Log Search, EDR and the gateway.
- New **SOAR** (six playbooks, indicator extraction from the alert, approval gate, actions, run history, rollback) and **Firewall & Blocks** (deny list, isolated hosts, disabled accounts, purged emails; manual add/remove). Log Search gained ten saved searches/dashboards.
- **CaseDesk's old SOC console is gone from view:** its SOC routes redirect into SentinelDesk, its SOC sidebar groups are removed, and the header no longer links to it. Its training labs stay reachable at `?classic=1` so no content is lost.
- Phase 4 summaries are shown in every SentinelDesk case and the analyst note is scored with the same scorer (completeness, accuracy, brevity).
- **Scenario targets are now met:** Fresher 173, L1 199, L2 292, L3 172 alerts (+7 Senior); 54 timed shifts plus 4 CaseDesk queues.

## Phase 11 report — question bank and learning engine

**Gate: ≥ 2,000 questions with metadata, quality checks and a learning engine — met (12,938).**
- One bank (`qbank.html`) from: 12 module sets (11,916 auto-graded, written, card and ordering items), the CaseDesk study set (121), 40 original SEC504-style attack-and-detection questions and 18 coverage gap-fill questions (OT/IoT, data protection, BC/DR) — each with an Arabic explanation, a reason for every wrong option and references — and 843 triage questions generated from the alerts (answers come from each alert's verdict and explanation).
- Every item: stable ID, up to three domains (15-domain taxonomy), level, difficulty, format, explanation or model answer, review status (`reviewed` or `generated`).
- Learning engine: adaptive practice (weakest domains, wrong-before and unseen first), Leitner flashcards (0/1/3/7/14/30 days), timed exam simulator with per-domain scoring and review, a 7-day study plan, progress analytics, a browsable bank, and an authoring form with validation (length, ≥3 distinct options, one answer, explanation, domain, no duplicate stem, no "all/none of the above"); export to JSON.
- `scripts/checks/qbank.ts` in `check:data`: no broken answers, no missing explanations, unique IDs and options; duplicate stems may not grow past the baseline (852 legacy repeats today).
- `docs/coverage.md` (generated): questions and alerts per domain × level, mapped to CISSP (2024 outline), Security+ (SY0-701 domains; SY0-801 launched 17 Nov 2026), CySA+ (CS0-004), blue-team practical topics, SC-200/SC-300 topics and SEC504-style areas. The checks found and fixed one revoked ATT&CK reference (T1070.001 → T1685.005) in the new questions.

## Phase 12 report — hardening, docs and migration

- **Offline hardening:** the service worker now serves the precached page for URLs with a query string when offline (found by the offline smoke test on `investigations.html?classic=1`).
- **Mobile hardening:** SOC console selects are capped to the screen width (long rule names pushed phones to a 744 px layout); SentinelDesk, the question bank and every new view pass the "page does not scroll sideways" check on a phone viewport.
- **Performance:** heavy data loads only when a view needs it (logs and estates, CaseDesk evidence, summaries, intel, the bank); the queue itself loads from one file.
- **Accessibility:** tabs use `role=tab`/`aria-selected`, every icon button has a label, the containment control is a `role=switch`, toasts are `role=status`, forms have labels; keyboard works for all row actions.
- **Docs:** `docs/migration.md` (this release), `docs/coverage.md`, README rows for SentinelDesk and the question bank, open questions updated.
- **Verification:** `check:data` (67 files), detections CI 36/36, typecheck, unit tests 86/86, build 4,731 pages, Playwright smoke on desktop and mobile (file://, http + base path, offline) — see the final run below.
- Final run: smoke **198/198** (desktop + mobile), unit 86/86, check:data 67 files, detections 36/36, build 4,731 pages.

## Dec 15 report — site ⇄ Google Forms parity
- Every question on the site is now in the Google Forms, and the other way round. A strict compare on stem plus options or model answer gives **0 site-only and 0 forms-only** (11,528 unique questions on each side).
- 561 forms-only questions were copied into the site sessions, and 152 site-only questions into the forms. Differing variants were unified. Session images were merged: 451 went into the forms as PNG and 5 into the site as WebP.
- Module 13 in the forms carries the question bank: SEC504-style, gap-fill, CaseDesk study and alert triage at four levels (1,022 questions).
- Revoked ATT&CK IDs that came from the forms were remapped: T1562 → T1685, T1574.002 → T1574.001.
- Forms: 616 forms and 13,580 questions, none with more than 30 questions. The migration test now checks that every baseline session and set survives in order and that items never shrink.

## Dec 15 report — beginner tools, site polish, Dependabot
- **SIEM quick filters (beginner).** A log-management-style filter builder sits above the Splunk view, which is unchanged. Each filter is a field, an operator and a value. Friendly fields such as "Source Address" check every raw field name that means the same thing. The equivalent SPL is shown live, with "Open in search bar" so students learn the query. A unit test runs each filter and its SPL on the lab estate and gets identical results. A new **Summary** format shows one line per event.
- **SIEM fields sidebar.** Every SIEM event now has the default `host` and `source` fields. Before this, `host=WS-HR-02` missed Sysmon and Windows events, and the sidebar showed two different counts for `host`. Selected fields can be clicked like the others, and "+N more fields" expands the list.
- **My Progress** (new SentinelDesk page): verdict accuracy, average score, artifact recall, trend, missed attacks vs over-escalations, score by family and difficulty, the playbook questions missed most (with the last wrong answer), and the next open alerts to practise.
- **Fixes found by the visual audit** (every page, desktop and mobile; 0 remote requests, 0 console errors):
  - The SentinelDesk tool menu was a small inner scroll box that hid Sandbox, SOAR, Firewall, Reports and Docs. "Email Gateway" was cut in half, so it looked like "Gatewav".
  - The mobile site bar overflowed with 5–6 items; it now shows 3 + More.
  - The coach button covered the question buttons on phones.
  - The query-lab KPI cards were squeezed into 5 columns.
  - The lab SHA-256 strings overflowed the page on mobile.
  - The Astro page header wrapped onto 4 lines on phones.
  - The 404 page used system fonts.
  - CaseDesk counts such as "14 servers" became a host named "14".
- **Dependabot** (`.github/dependabot.yml`): weekly grouped npm and GitHub Actions updates. Every update PR runs the full pipeline. A new offline guard test fails the build if any page loads a remote script, stylesheet, font, image or fetch.

## Dec 15 report — the living company
SentinelDesk now behaves like one company's SOC, where the analyst's decisions have consequences. The logic is in `src/lib/practice/{clock,world,learn,netfilter}.ts` (pure functions with unit tests); the views are in `src/islands/SentinelWorld.tsx`.
- **One company clock.** The 484 CaseDesk cases ran from Oct 2026 to Oct 2027, so many were dated before the company opened (12 Apr 2027). They now move onto the company calendar in order, by whole weeks, so weekdays and times stay true. Every date inside each case moves with it: ISO, US, "05 Nov 2026", syslog and epoch formats. Older history inside the evidence (for example "password last set") stays before the event. The source data is not changed.
- **Consequences.** A real attack closed as a false positive, or left past its SLA in a timed shift, produces a follow-on alert for the next stage, at a higher severity, up to two stages. Containing the host, disabling the account or blocking the indicator stops it. Follow-ons are pinned to the top of the queue, flagged on the dashboard and in the case, and listed in the handover.
- **Business impact.** Containment that no real attack justifies opens a problem ticket and costs points: 15 for a critical server, 10 for high, 5 for a workstation or account, 3 for an indicator.
- **Integration.**
  - The queue shows a risk score (severity × CMDB asset criticality) and the company SLA per alert (from the SOC policy), with sorting by risk or by SLA.
  - **Tickets (ITSM)** tracks status, SLA met or breached, problem tickets and escalations, and produces a **shift handover report** (copy, download or print).
  - **Escalate to L2** requires a handover note.
  - **Contact the user** gives deterministic answers drawn from the answer key, and users are sometimes unsure.
  - **Identity** offers disable, enable, reset, revoke, and a pivot to sign-ins.
  - **Network Sensor** shows 10,500+ connections, requests, DNS queries and pcap frames, with Wireshark-style display filters.
  - **Major Incident** is offered after two or more confirmed attacks, or one critical. It includes a timeline, scope and containment status, a NIST SP 800-61 checklist, a management update and a 72-hour notification clock.
  - **Tune the detection** after a false positive: choose an exclusion, backtest it in Log Search, and get a warning if it would also hide real attacks.
- **Realistic SOC day.** A queue mode in which 75% of alerts are benign, because the default queue is 73% true positives and teaches the wrong instinct.
- **Learning.**
  - Investigation replay against an experienced analyst's path. Searches, hosts, intel lookups, emails, sandbox runs and interviews are recorded per case.
  - Badges and a readiness level (Trainee → L1 → L2 ready).
  - A Mistakes deck.
  - A timed 45-minute capstone on a hard shift, with a pass mark of 70% and a printable certificate.
  - Bilingual Arabic help for all 16 playbook steps and the docs.
- **Instructor.** Shift packs (shift, speed, length, timed events: manager questions, a CEO call, an EDR outage, a threat bulletin), student results files, and a group comparison table with CSV export. All of it works with no server.
- **Fixes found on the way.** The case summary showed the SLA as raw JSON. "Practise next" now starts at the easiest level when there are fewer than 5 closed cases.
- **Tests:** 108 unit tests (new: clock, world, learn, netfilter, realistic mix) and 202 browser smoke tests (new: the full living-company flow on desktop and mobile).

## Dec 15 report — workspace tabs, storage, training files
- **SentinelDesk workspace tabs.**
  - **Asset Inventory** (CMDB) covers hardware (349 assets) plus applications, cloud, SaaS, data stores, software and vulnerabilities, with asset tags, sortable columns, a column chooser, filters, CSV export, and asset detail (security state, relationships, installed software, CVEs, and the alerts on the asset, with links to EDR, Log Search and the Network sensor).
  - **ADS Library** holds 827 Alerting & Detection Strategies in the Palantir format, with ATT&CK and data sources, a completeness score, implementing rules, the alerts that fired, and a markdown export.
  - **Risk Register** grew from 6 to 30 risks. Each has a threat, vulnerability, consequence, treatment option, action plan with owners and due dates, KRIs (green/amber/red with direction and tolerance), and acceptances. There are inherent and residual 5×5 heat maps, and the live residual rises with the true positives the student closes. A "missed attacks" KRI is fed by SentinelDesk. Data: `data/company/governance.json`. The GRC model honours per-risk `controls`.
  - The sidebar is grouped into Operations, Investigation, Response, Workspace and Learning.
- **Storage.** A storage guard runs first on all 4,755 pages:
  - When a site key hits the quota, it prunes safely (histories and caches, never progress), retries, and as a last resort keeps the value in memory with a backup prompt.
  - When storage is blocked, it falls back to memory mode with a notice.
  - It requests persistent storage.
  - It provides checksummed backups (platform keys only). Restore can replace or merge, where merge keeps cases from both devices.
  - Corrupt values are quarantined before they can be overwritten.
  - SentinelDesk follows saves made in another tab instead of overwriting them.
  - A new **My Data & Backup** page shows usage, last backup and persistence.
- **Training files, batch 2.** 80 new files (40 pcaps, 40 logs; 10 + 10 topics × 4 levels) come from a deterministic generator (`scripts/training/generate.ts`) with SHA-256 hashes. All 11,086 packets have valid IP/TCP/UDP checksums (checked with Scapy), and DNS/LLMNR, DHCP, TLS SNI and Modbus decode correctly. Every manifest answer is re-checked against the file contents by `tests/unit/training-files.test.ts`.
- **Tests:** 120 unit tests and 203 smoke tests.

## Dec 15 (part 2) — classic CaseDesk features in SentinelDesk, instructor lock, network files, navigation, accessibility

- **Ported from the classic CaseDesk** (kept nothing out): Start here path, Query Lab (33), Threat Hunts (13), DFIR Lab (6), Flashcards (spaced repetition, 5 decks), Knowledge base (121), Study plan (BTL1, CCD L1, CDSA), incident report + 7-point rubric, close with impact + deciding observable, merge into a case, escalation call drill, review flags, level queues. Classic progress (`soc-lab`, `soc-hunt`, `soc-dfir`, `soc-cards`, `soc-review`) is imported once into `soc-learn`. Old CaseDesk lab links and route pages now open the native views; mock shift and the phishing toolkit stay in the classic page.
- **Instructor console**: unlisted (`practice.html#instructor`), password-locked, shipped AES-256-GCM encrypted (PBKDF2-SHA-256, 310k iterations); the student side moved to **Class & Results** (name, group, pack, results v2 with lab progress). The classic `#teach` view redirects there. Instructor analytics gained group filter, demo class, most-missed alerts and queries, paste import and classic results import.
- **Training files batch 3**: 32 Network Fundamentals captures (TCP port states, subnet mask via ARP, VLAN double tagging, SNMP communities, TLS 1.0/RC4, 802.11 deauth + evil twin, DNS spoofing race, ARP sweep). All checksums valid (Scapy); answers re-parsed by `tests/unit/network-files.test.ts`. `labs.html` has a "Network module" filter; batch 2 and 3 manifests are now precached for offline use.
- **Navigation**: Find a page (Ctrl K or /) on every page over the main destinations and 900 routes; grouped top menus ("More") on Astro pages and the practice home; SentinelDesk menu groups collapse and Go to… (Ctrl K).
- **Accessibility** (axe-core 4 on 60+ page states): fixed contrast (detection heat map, intel tags, intel cards), heading order on 8 pages, empty table headers, duplicate landmark names, page titles for views without an h1, focusable content inside list options, flashcard naming; dialogs use native `<dialog>` (focus trap, Esc).
- **Bug fix found by the tests**: lab inputs could be cleared by a reset that ran after the first paint; views now remount per item instead.

## Dec 15 (part 3) — offline coach, start over, cyberpunk look
- **Coach** rebuilt from `src/lib/coach/*` into `assets/coach.js` (same `window.OfflineCoach` API): staged context hints, Ask (BM25 over 382 local docs, Arabic synonyms), Explain (artifact decoder), Review; on every page including SentinelDesk and Astro pages.
- **Start over**: My Data & Backup can delete every platform key in this browser (`wipeAll`, typed confirmation).
- **Cyberpunk layer** `assets/cyber.css` injected last on 3,848 pages (classic CaseDesk excluded): token overrides, grid background, neon accents, nav icons as CSS masks. axe color-contrast: 0 violations on 23 page states; no horizontal overflow on mobile.


## 23 December 2026 — Active Directory track, new hunts, ownership

- **Six shifts (S55 to S60), 58 alerts** for the eCIR exam: password attacks, poisoning and relay, hashes and tickets, mapping and movement, persistence, one full intrusion. 20 of 58 are not attacks. New queue "eCIR focus" (120 alerts).
- **Eleven hunts (H14 to H24)** for the eCTHP exam on new tables: `index=disk` (Prefetch, Amcache, MFT, USN journal, SRUM, Autoruns), `index=zeek`, `index=dc`, `index=iis`.
- **Eight detection rules** (det-038 to det-045); det-004 now excludes `svc_sync`.
- **Study plan**: eCIR and eCTHP. **Practice module 9**: decks 13 to 16 (48 questions).
- **Ownership**: LICENSE, `assets/owner.js`, meta tags on every page, `AUTHORSHIP.sha256`, `docs/takedown.md`.
- `npm run migrate:company` resets `governance.json` to 6 risks. Keep the 30 risks of the committed file when you run it.

## 24 December 2026 — questions repaired, two new modules, new look

- **Questions**: 1,769 "Which term matches this definition?" questions have the right options again, 1,365 notes under wrong options point to the right term, and more than 220 sets of wrong options are harder to guess. New modules 14 (SEC504 syllabus) and 15 (eCDFP syllabus). Set IDs and the order of old questions did not change, so saved progress stays.
- **Look**: new palette, Chakra Petch titles, one colour for each area of the site, one shape for the main action. `practice.css` uses tokens instead of fixed colours.
- **SentinelDesk**: the queue opens with a severity bar that is also the filter; each alert shows type, level and EventID under its name; SLA and the take button have their own columns; the case has a header with severity and steps done (press it to go to the playbook); alerts are cards on a phone; the coach no longer covers table buttons.
- **Checks**: 145 unit tests, 232 smoke tests, axe color-contrast on 43 page states in the dark theme and 28 in the light theme with 0 violations.
