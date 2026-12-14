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
