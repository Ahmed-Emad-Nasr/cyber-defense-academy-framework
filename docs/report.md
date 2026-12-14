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
