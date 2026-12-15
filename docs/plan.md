# Plan · Cyber Defense Academy Framework → Astro "company-in-a-box" SOC platform

Status: **Phase 0 ✅ · Phase 1 ✅ · Phase 2 ✅ · Phase 3 ✅ · Phase 4 ✅ · Phase 5 ✅ · Phase 6 ✅ · Phase 7 ✅ · Phase 8 ✅ · Phase 9 ✅ · Phase 10 ✅ · Phase 10c ✅ (one platform) · Phase 11 ✅ · Phase 12 ✅ (decisions D1–D8 approved 2026-12-14; owner asked for phase-by-phase work, continuing automatically after each verified gate). Reports: `docs/report.md`.**
Every phase ends with: `npm test`, `npm run check:data` (from Phase 2), Playwright smoke, and a short report (what changed, tests, unverified items, next risks). One branch per phase.

## 1. Target architecture

```
repo/
├─ astro.config.mjs            static output, base configurable (GitHub Pages)
├─ src/
│  ├─ pages/                   real routes: /practice/m/10/18, /casedesk/sim, /tip/mitre, /entity/host/host-ws-it-01 …
│  ├─ layouts/                 AppShell (nav, theme, RTL/LTR), ToolShell
│  ├─ islands/ (Preact)        SiemConsole, Simulator, CaseWorkbench, Tip, RuleEditor, GraphView, VmDesktop …
│  ├─ lib/ (pure TypeScript, unit-tested)
│  │   query-engine/  grading/  header-analyser/  ads-scorer/  backtester/  clock/  storage/ (versioned migrations)
│  └─ content/  → see data/
├─ data/                       single source of truth, Zod-validated at build
│  ├─ company/  assets/  cases/  sim/ (taxonomy.yaml, scenarios/*.yaml)  ti/  detections/ (rules + ADS)  kb/  grc/  questions/
├─ scripts/  check-data.ts  build-legacy-bundles.ts  compile-scenarios.ts  gen-coverage.ts
├─ tests/   node:test (ported) + vitest units + Playwright smoke
└─ public/  labs/ (pcaps, logs), imgs/, fonts/, manifest
```

## 2. Decisions to approve (D1 is the important one)

| # | Decision | Recommendation | Why |
|---|---|---|---|
| **D1** | **`file://` support** | Astro builds the pages; interactive islands are **Preact components bundled by esbuild into classic (IIFE) scripts** and mounted by a tiny loader, and data is emitted as classic `window.__DATA_*` scripts. A post-build step rewrites URLs to relative. | Chromium blocks ES modules, `fetch()` and file-based Workers on `file://`. Astro's own island hydration is ESM-only, so "pure Astro islands" would end `file://` support. This keeps double-click-to-open working **and** GitHub Pages. Workers are created from Blob URLs (works on `file://`). |
| D2 | Island framework | **Preact** (+ signals) | 4 KB, JSX/TypeScript, closest to the existing imperative DOM code, easy to wrap legacy widgets during migration. Svelte would mean rewriting every widget at once. |
| D3 | Company identity | Display name **Dark Souls**, domain stays `corp.example` (aliasable via `company.config`) | Prompt §0.1. Note: §3 says "Corp" — treated as the same company. Name risk logged in open questions. |
| D4 | Data format | Source of truth in **YAML/JSON + Zod schemas**; generated legacy bundles keep old globals (`CD_CASES`, `window.DQ`) until each consumer is ported | Zero behaviour change in Phase 1. |
| D5 | Routing | Real routes + a **hash-compat shim** on every legacy page (`#tip/mitre`, `#c-PA027`, `#kb-tools`, `#sim`, `#/m/10/18/1/3`) | Old bookmarks keep working. |
| D6 | Storage | Same keys; a `storage/` module with `schemaVersion` and forward migrations; IndexedDB only for large generated telemetry | No progress loss. |
| D7 | ATT&CK | Pin to **Enterprise v20.1**; vendor the technique list as data; CI fails on unknown/revoked IDs; one migration maps the 12 revoked IDs | Prompt requires real, correct IDs (audit A4). |
| D8 | Images | Keep base64 bundles for `file://`; also emit plain `.webp` files for the web build (smaller, cacheable) | Repo/precache size (audit A10). |

## 3. Phases

| Phase | Scope | Gate (acceptance) |
|---|---|---|
| **0** ✅ | Audit, plan, open questions, coverage gaps; rename; eCIR S18–20; LF fix | Your approval of §2 |
| **1** ✅ | Astro skeleton + legacy pages served unchanged; characterisation tests for QE, grading, header analyser; move those to `src/lib` (TS) with tests; data extraction to `data/` with Zod; generated legacy bundles; hash shim; SW precache generated at build; Pages workflow builds Astro | Same counts & IDs (484 cases, 45 scenarios, 296 alerts, 121 questions, 12 playbooks, 152 TI, 12,469 Practice items); all old routes resolve; 0 console errors; `file://` + Pages both work |
| **2** ✅ | Dark Souls company model (org, business, governance, people); entity IDs (`usr-`, `host-`, `ip-`…) with aliases for old free text; entity pages + relationship graph + global search; shared simulated clock; `check:data` | Every existing alert/case/scenario resolves its entities; checker green |
| **3** ✅ | CMDB: all asset classes (§4 of prompt), coverage matrices (log source × asset, detection × asset/technique), EDR/patch/backup dashboards, risk score, CSV/JSON import-export | All 552 scenario log rows map to inventory assets (done: all 25,739 simulator + query-lab rows) |
| **4** ✅ | Generated case/alert summary block (who/what/when/where/impact/evidence/verdict/next 3 actions/related/SLA) + learner-written summary scoring | Present on all 484 cases + 296 alerts |
| **5** | Detection library + ADS for every rule; Sigma-style YAML + SPL/KQL subset; user rules auto-added, validated, backtested (TP/FP/FN, precision, recall, noise/day), rubric /100, suggestions with diff, versions, promote gate; detection-as-code CI | Every rule has a complete ADS; backtester tested on known rules |
| **6** | TIP at scale (STIX 2.1 objects, actors/campaigns/malware/infrastructure, enrichment, feeds, sightings, allow-lists, STIX/MISP/CSV import-export) | Every IOC in an alert exists in the TIP; every sighting points to a real log row |
| **7** | Tool simulations one by one: SIEM → EDR → Identity → Email/Proxy/DNS/FW/WAF → NDR → DLP/CASB/PAM → Cloud/CSPM → VM mgmt → SOAR/ITSM → dashboards (analyst/manager/exec/wall) | Numbers computed from data; drill-downs; actions update state |
| **8** | VMs: Windows workstation → Linux analyst/server → malware/forensics → SEC504-style purple labs (simulated output only) | Each lab: objective, hints, expected findings, model answer, reset |
| **9** | GRC workspace (policies, risk, controls mapped to ISO 27001:2022, NIST CSF 2.0, SP 800-53, CIS v8, SOC 2, PCI DSS v4.0.x, GDPR, Egypt PDPL 151/2020), assurance, TPRM, privacy, resilience | Two-way links with incidents/assets/changes; identifiers verified |
| **10** | Alert taxonomy (`taxonomy.yaml`) + scenario DSL + compiler; batches per level (Fresher, L1, L2, L3/IR, Senior): ≥150 case alerts per level, ≥40 new scenarios × 6–10 alerts, mixed verdicts | Validator: no type > 2 uses; ideal report ≥ 90, wrong report scores low |
| **11** | Question bank to ≥ 2,000 original questions (existing 121 + Practice bank cross-linked), domain coverage matrix, adaptive practice, SRS, timed exams, authoring form | Duplicate/ambiguity/explanation checks green |
| **12** | Remaining SOC gaps (§8 of prompt), hardening, a11y, performance budgets, migration guide, final report | Lighthouse + budgets in `docs/report.md` |

## 4. Additions beyond the prompt (proposed)
1. **One content source → site + slide decks + Google Forms:** `forms.json` and deck question banks generated from `data/questions`, so the site, the PPTX quizzes and the Forms never drift. Forms export keeps ≤ 30 questions per form and one question per page.
2. **Answer-length bias linter:** fails CI when a correct option is >1.25× the average distractor length (a known weakness in the current bank).
3. **ATT&CK version pin + auto-remap** report when MITRE revokes IDs (it already happened: audit A4).
4. **Exam integrity mode:** one question per screen, shuffled options, no answer review until submit, copy/print disabled inside exam view (deterrent only, documented as such).
5. **Instructor pack export:** per-cohort JSON/CSV of progress that learners export and instructors import (no backend).
6. **Content provenance tags** on every item (`origin: original|adapted`, `reviewed: date`) to support the "original content only" rule.
7. **Arabic/English parity report:** lists learner-facing strings with only one language (no silent machine translation).
8. **Repo hygiene:** LF normalisation commit; `imgs/` moved to Git LFS or split by module (repo is 90 MB of history already).

## 5. Estimate and sequencing
Phases 1–2 are foundation work and must be finished before content expansion; Phases 10–11 (new alerts and 2,000 questions) are the largest content phases and run in validated batches. Each phase is delivered as a branch + report; I will not start the next phase until the gate passes.
