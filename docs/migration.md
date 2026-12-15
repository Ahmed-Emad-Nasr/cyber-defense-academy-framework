# Migration guide — from the static site to the Cyber Defense Academy Framework

This guide is for anyone who used the old site (or forked it) and wants to move to this version.

## 1. What changed for learners

| Before | Now |
|---|---|
| CaseDesk IMS (`investigations.html`): alert queue, cases, SIEM, EDR, TIP, SOAR, firewall | **SentinelDesk** (`practice.html`) — one platform for every SOC task: 843 alerts (all 484 CaseDesk cases + 359 scenario alerts), case playbooks with scoring, Splunk-style Log Search, EDR (Processes · Network Action · Terminal History · Browser History), Email Gateway (1,597 messages), Threat Intel, Sandbox, SOAR, Firewall & Blocks, shift dashboard and case reports |
| Old CaseDesk links (`investigations.html#siem`, `#edr`, `#c-PA027`, `casedesk/cases/PA027.html` …) | Still work — they redirect to the matching SentinelDesk view (`#logs`, `#endpoint`, `#case/CD%23PA027` …) |
| CaseDesk training labs (query lab, hunts, DFIR, flashcards, mock shift, knowledge base) | Kept, unchanged, at `investigations.html?classic=1#lab` (linked from SentinelDesk → Training labs) |
| Questions spread over modules | **Question bank** (`qbank.html`): 12,938 questions with domains, levels, adaptive practice, flashcards, exam simulator, study plan, authoring form |

Progress is kept: case closures, ownership and containment from SentinelDesk are written to the same browser storage the dashboards read (`soc-actions`). CaseDesk's old saved cases remain in `localStorage` and are still visible in the classic labs.

## 2. Running the site

- **Offline on a computer:** unzip the package, double-click `start-offline.cmd` (or `node offline-server.cjs`), or open `dist/index.html` directly — every page works on `file://`.
- **GitHub Pages / phone:** deploy `dist/` (the workflow in `.github/workflows/pages.yml` builds, tests and publishes). After one online visit the service worker keeps every page and data file available offline, including pages opened with a query string.

## 3. For maintainers

```
npm ci
npm run migrate:scenarios   # compile DSL scenarios → scenarios.json, company/CMDB/TI rebuild, detections, taxonomy, coverage
npm run check:data          # schemas + integrity gates (scenarios, TI, detections, GRC, question bank)
npm test                    # unit tests (86)
npm run build               # Astro + generator → dist/
npx playwright test -c tests/smoke/playwright.config.ts   # desktop + mobile smoke (file://, http + base path, offline)
```

- **Add a scenario:** write `data/sim/dsl/SNN.yml` (see S52–S54 for every field, including `l1`, `role`, `diff`, `pb` playbook answers, `mails`, `sandbox`), run `npm run migrate:scenarios`, fix whatever `check:data` reports. Archetypes may be used at most twice.
- **Add questions:** append to `data/questions/sec504-style.json` or `gap-fill.json` (schema-checked: answer index, Arabic explanation, a reason for every wrong option, references). The bank gate fails on broken answers, missing explanations, duplicate IDs or more duplicates than the baseline.
- **Storage keys** (all registered in `src/lib/storage/index.ts`): `soc-practice`, `soc-qbank`, `soc-qbank-custom`, plus the earlier `soc-actions`, `soc-tip`, `soc-vm`, `soc-grc`, `soc-det-drafts`.
- **IDs never change.** Scenario/alert IDs from the original site are a preserved prefix (tested); CaseDesk case IDs are reused as `CD#<id>`.

## 4. Things that intentionally moved

- The CaseDesk sidebar groups for the SOC console (queues, SIEM, EDR, TIP, SOAR, firewall) were removed; the same functions are in SentinelDesk.
- Phase 4 case summaries now appear inside each SentinelDesk case ("Case summary"), and your analyst note is scored with the same summary scorer when you close the case.
