# Open questions and unverified items

Items here are **not** guessed in the code. Each needs a decision or a verification before the phase that uses it.

## Decisions for the owner
1. **D1 `file://`** — approve the Preact-in-classic-bundles design (plan §2), or accept that the Astro build needs `localhost`/GitHub Pages.
2. **Company name "Dark Souls"** — also the name of a well-known video game franchise. Fine for a private lab; should change before any public release. No game artwork, lore or logos will be used.
3. **"Corp" (prompt §3) vs "Dark Souls" (§0.1)** — treated as one company: display name Dark Souls, domain `corp.example`.
4. **GitHub repository rename** — the site links now point to `github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework` and `ahmed-emad-nasr.github.io/cyber-defense-academy-framework/`. The repository itself must be renamed on GitHub (Settings → General → Repository name) for these links to work; GitHub redirects the old repo URL, but **not** the old Pages URL.
5. **Industry** for the company profile: proposed *B2B trading & distribution* (customer portal, ERP, logistics suppliers, finance, engineering, marketing) — matches existing data (`Delta Freight`-style logistics, invoices, payroll).

## ATT&CK (checked against MITRE `attack-stix-data`, Enterprise v20.1, 2026-12-14)
Revoked or deprecated IDs still used in the content (replacement = MITRE `revoked-by` relationship):

| Used | Name | Replacement |
|---|---|---|
| T1070.001 | Clear Windows Event Logs | T1685.005 |
| T1070.002 | Clear Linux or Mac System Logs | T1685.006 |
| T1562 | Impair Defenses | T1685 |
| T1562.001 | Disable or Modify Tools | T1685 |
| T1562.002 | Disable Windows Event Logging | T1685.001 |
| T1562.004 | Disable or Modify System Firewall | T1686 |
| T1562.006 | Indicator Blocking | T1685 |
| T1562.008 | Disable or Modify Cloud Logs | T1685.002 |
| T1656 | Impersonation | T1684.001 |
| T1574.002 | DLL Side-Loading | T1574.001 |
| T1101 | Security Support Provider | T1547.005 |
| T1501 | Systemd Service | T1543.002 |

- Not in Enterprise v20.1: `T1404`, `T1660` (casedesk_data.js, m3.js) and `T1398` (m3.js) — probably Mobile-matrix IDs; verify against the Mobile dataset and label them as Mobile.
- `T1301/T1401/T1701/T1801/T1901` in `data/m7.js` are **internal set IDs** (`FS-T1301`), not ATT&CK — rename the prefix to avoid confusion.
- Tactics in v20.1: Defense Evasion was replaced by **Stealth** and **Defense Impairment**. Slide decks and the new eCIR sessions use the older IDs in a few places (e.g. `T1070.001`, `T1562.002`) — fix in the same remap.

## Standards to verify before Phase 9 (GRC) and Phase 11 (question bank)
- ISO/IEC 27001:2022 Annex A (93 controls, 4 themes) and ISO/IEC 27002:2022 titles.
- NIST CSF 2.0 (6 functions incl. Govern) category/subcategory IDs; NIST SP 800-53 Rev. 5 (check for a newer release).
- CIS Controls v8 vs v8.1 safeguard numbering.
- SOC 2: 2017 Trust Services Criteria with the 2022 revised points of focus.
- PCI DSS v4.0.1 requirement numbering.
- GDPR article numbers (stable).
- **Egypt PDPL Law No. 151 of 2020**: article numbering and the status of its executive regulations — verify from an official source before use.
- Certification objective lists (CISSP 2024 outline, Security+, CySA+, SC-200, SC-300, BTL1/BTL2, cloud fundamentals): versions change; verify the current version and date at the start of Phase 11.

## Technical items to verify
- IndexedDB and `localStorage` behaviour on `file://` in Chromium, Edge and Firefox (per-file origin rules differ).
- Lighthouse cannot audit `file://`; performance will be reported on the localhost and Pages builds.
- Exam "copy/screenshot" protection in a browser can only deter, not prevent; document it as such.

## Added in Phase 2
- **Tactic labels after ATT&CK v20:** technique IDs were remapped, but some case `ttp` text still says "Defense Evasion". In v20 that tactic is split into *Stealth* and *Defense Impairment*. The text is left as is until a reviewer confirms which tactic each case means.
- **CVE-2027-1180** in S14 is fictional on purpose (the company clock is 2027). It is labelled fictional in the scenario.
- **Role-named hosts** (`MAIL-GW`, `EDGE-FW`, …) are modelled as appliances in the DMZ or management networks. Confirm this matches the story.
- **Ratchet items:** see `data/quality/known-violations.json` and the Phase 2 report.
