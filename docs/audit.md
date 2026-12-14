# Phase 0 · Audit of the current site

**Project:** Cyber Defense Academy Framework (renamed from Cyber Defense Framework on 2026-12-14)
**Audited commit:** `5beb9c5` plus the working-tree changes found in the archive, then `983164e` (rename, new eCIR sessions, LF fix)
**Method:** static reading of every entry page, data file and test; data extracted and counted with scripts; `npm test`; a Playwright smoke run of 14 routes; ATT&CK IDs checked against MITRE's `attack-stix-data` (Enterprise **v20.1**).

## 1. What exists today

| Area | Entry | Size / count (measured) |
|---|---|---|
| Practice | `index.html` + `assets/app.js` + `data/m1–m12.js` | 12 modules · 247 sessions · **12,469** learning items · **9,234** auto-graded |
| CaseDesk / IMS | `investigations.html` (4.8 MB: 4.4 MB inline engine + 4.2 MB `dataL` JSON) | **484** cases (`CD_CASES`, 0 duplicate IDs), tiers 0/1/2/3 = 166/92/134/92 |
| SOC Simulator | `dataL.sim` | **45** scenarios · **296** alerts (180 TP / 116 FP) · 552 scenario log rows · 12 playbooks · 152 TI entries · 25 mails · 16 sandbox reports · 14 URL reports |
| Lab estate | `dataL.estate`, `dataL.assets` | 9 tables · 45 rows · 46 users · 9 Windows servers · 6 Linux hosts |
| Study questions | `dataQ` | **121** (Tier 1: 11 · Tier 2: 37 · Tier 3: 37 · Senior: 36) |
| Workbench | `workbench.html` + `wb*.js` | 5 multi-alert incidents, 3 tabletops, 200-alert fatigue queue, Sigma/YARA/Suricata testers |
| GRC Lab | `grc_lab.html` + `grc_lab*.js` | 29 simulations · 12 case files |
| Specialist | `specialist.html` | 16 domains |
| Study Center, Foundations, Labs | `study.html`, `foundations.html`, `labs.html` | 72 PCAP · 28 logs · 20 CSV · 2 JSONL |
| Images | `imgs/` | 119 MB, 244 files (base64 WebP bundles per session) |
| Tests | `tests/*.test.js` (node:test) | 7 files, 11 tests |
| CI | `.github/workflows/pages.yml` | **exists** (validate → deploy). The prompt says it is missing; it is present in this archive. |

### Data shapes (as found)
- `CD_CASES[]`: `id, title, lead, src, alert, hl, obs, tasks, view, view2, notice, verdict, why, path, mitre, lesson, ar, ed, cat, tier, n, raw, rawsrc, rel, ttp, grp, tags, sev, rule` (+ `vol` on 55 cases).
- Simulator alert: `id, at, rule, sev, type, f[[k,v]…], mail, truth{v, esc, iocs, ents, why, act, check, tm, acts, ar, x0}`.
- Scenario: `id, title, level (Easy/Medium/Hard), dur, start, blurb, skills, alerts, estate{start, tables}, cat, notes`.
- Users: `u, dept, host, ip, upn, home` — **free text**, no stable entity IDs.
- Practice: `window.DQ[n].sessions[].sets[].items[]` with `t: slide|mc|para|…`; images via `imgs/m{n}s{k}.js` → `window.__IMG`.

### localStorage keys (must survive any migration)
`dqp`, `dqp-m1…m7` (legacy read), `soc-student`, `soc-xp`, `soc-pv`, `soc-trainer-v1`, `soc-trainer-study-v1`, `soc-sim`, `soc-lab`, `soc-hunt`, `soc-dfir`, `soc-cards`, `soc-shift`, `soc-review`, `soc-soar`, `soc-query-history`, `soc-siem-history`, `soc-sim-query-*`, `soc-ims-*` (incl. `soc-ims-asset-risk`, `soc-ims-theme`, `soc-ims-navc`, `soc-ims-bk`), `soc-wb-v1`, `grclab-v1`, `soc-study`, `soc-specialist-v1`, `soc-found`, `soc-labs-done`.

## 2. Findings

### Fixed in this phase
| # | Finding | Fix |
|---|---|---|
| F1 | `npm test` failed: `labs/F_log_dns_fresher.log` had CRLF endings (Windows checkout), so its size did not match the manifest. `.gitattributes` pinned only `*.csv`/`*.jsonl`. | Converted `labs/*.log` to LF and added `labs/*.log text eol=lf`. **11/11 tests pass.** |
| F2 | Site name | Renamed to **Cyber Defense Academy Framework** / slug `cyber-defense-academy-framework` (titles, OG tags, manifest, README, package name, set-site-url script, Practice page titles). localStorage keys and the service-worker cache prefix were **not** renamed, so progress is kept. |
| F3 | eCIR track was missing the Active Directory and Regex material | Added Module 10 Sessions 18 (AD for Defenders), 19 (AD Attack Detection) and 20 (Regex): 382 items, 99 images. |

### Open issues (to be handled in the phases)
| # | Severity | Finding |
|---|---|---|
| A1 | High | **Monolith:** `investigations.html` holds the router, query engine (`QE`), grading, header analyser (`hdrParse/hdrAnalyse`) and 4.2 MB of JSON in one file. Any change risks regressions; nothing is unit-testable. |
| A2 | High | **No entity model:** users, hosts, IPs and domains are free text in 484 cases and 296 alerts. Nothing guarantees that an alert's host exists in the inventory, or that a user is on one host. |
| A3 | High | **Alert-type reuse:** the simulator `type` field has only 20 values, used up to 28 times each. By rule name, 285 distinct rules with one used 3× ("Inbound email containing suspicious external link"). The prompt's "no alert type more than twice" rule needs a real taxonomy (Phase 10). |
| A4 | High | **ATT&CK drift:** 299 distinct technique IDs are used. 12 are **revoked/deprecated in Enterprise v20.1** (e.g. `T1562.*` → `T1685.*`/`T1686`, `T1070.001` → `T1685.005`, `T1656` → `T1684.001`, `T1574.002` → `T1574.001`); 3 are Mobile-matrix IDs used as Enterprise (`T1404`, `T1660`, `T1398`). Defense Evasion is now split into **Stealth** and **Defense Impairment** tactics. Full list: `docs/open-questions.md` §ATT&CK. |
| A5 | Medium | Verdicts are only TP/FP; no benign-true-positive, authorised-activity or policy-violation labels. |
| A6 | Medium | 552 scenario log rows are hand-written per scenario; no shared baseline telemetry, so pivots outside a scenario find nothing. |
| A7 | Medium | 223 legacy MCQs lack an explanation for one or more wrong options (README states this). Several auto-graded items have the correct option noticeably longer than distractors. |
| A8 | Medium | `file://` is a supported mode today. Any ES-module / `fetch` / Worker-file based architecture breaks it in Chromium (opaque origin). This drives the Phase 1 design (plan §2). |
| A9 | Low | CRLF/LF mix across the repo (Windows working copy) → noisy diffs. A one-off normalisation commit is planned. |
| A10 | Low | `imgs/` is 119 MB of base64-in-JS bundles; precache and repo size grow with every session. |
| A11 | Low | The archive's working tree had uncommitted edits (`investigations.html`, `casedesk_phish100.js`, `service-worker.js`); they are now included in commit `983164e`. |

## 3. Risks for the migration
1. **Behaviour parity** across ~10 inline engines without tests → mitigated by writing characterisation tests (golden outputs for QE queries, grading, header analysis) **before** moving code.
2. **`file://` support** vs Astro's ESM output → design decision D1 in `plan.md`.
3. **Progress loss** if keys or shapes change → keys stay; a versioned migration layer wraps them.
4. **Scope:** the prompt is 13 phases. Each phase ends with a gate; nothing is "big-bang".

## 4. Verification run in this phase
- `npm test`: 11 pass, 0 fail.
- Playwright smoke (Chromium, `file://`): `index.html`, Module 10 Sessions 18–20, `investigations.html` (`#sim`, `#tip`), `workbench`, `grc_lab`, `study`, `specialist`, `labs`, `foundations` — **0 page errors**; WebP images render in the new sessions.
- ATT&CK check against Enterprise v20.1 (867 techniques).
