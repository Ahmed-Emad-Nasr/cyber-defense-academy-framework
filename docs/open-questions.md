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

## Added in Phase 3
- **Fictional CVE IDs (the prompt asks for real ones only):**
  - **S14 · CVE-2027-1180 (EdgeGate VPN).** The request in the alert (`/dana-na/../dana/html5acc/guacamole/…/data/runtime/mtmp/system`) is the published exploit path of **CVE-2019-11510** (Pulse Connect Secure arbitrary file read, which leaked cached credentials). Proposed fix: use CVE-2019-11510 and change the scenario notes from "advisory published 25 April" to "a 2019 flaw that was never patched". This needs the owner's OK because it changes the story; until then it stays in the ratchet.
  - **CVE-2027-1001** (case), **CVE-2026-1001** (Practice m3, VUL-077) and **CVE-2026-31122** (Practice m9, VPN auth bypass) are drills about "a new KEV entry". Proposed fix: replace them with real KEV entries of the same type (VPN authentication bypass → CVE-2024-3400 or CVE-2023-46805; generic → CVE-2023-4966).
- **CVE-2024-6387 KEV status:** one secondary source reports a CISA KEV addition on 2026-02-25, and cisa.gov could not be reached from here. It is recorded as *not KEV*, with a note, until confirmed.
- **CVSS values** in `assets/cmdb.json` are as published by NVD (v3.x base). Re-check before quoting a number in class.
- **Proxy vs DHCP at 10.10.1.20:** the simulator documentation says the proxy is at 10.10.1.20, while one case (rogue DHCP) calls 10.10.1.20 the real DHCP server. The CMDB follows the simulator; the case could say "DHCP relay on the proxy appliance" or use another address.
- **Two user VPN pools** (10.99/16 in cases, 10.250/16 in the simulator): kept both. Confirm whether one should be retired in the story.
- **Assigned values** (`src: "assigned"` or `cmdb`) such as patch levels, EDR state and software were chosen deterministically where the content says nothing. Change them in `scripts/migrate/cmdb-build.ts` (rules) or by import, never by hand in the JSON.

## Added in Phase 5
- **Rule owner and dates:** library rules are owned by the fictional detection-engineering team (`per-soc-de`), with changelog dates in the company's 2026–2027 timeline. Confirm the team name you want in class.
- **Positive tests rely on `covers`** (alert names). When a simulator alert is renamed, update the rule's `covers` or CI will report "no positive test alerts".
- **Baseline noise** is measured on the 3-day query-lab estate; if a longer baseline is added later, thresholds may need re-tuning.

## Added in Phase 6
- **IPv4 documentation space:** only 21 RFC 5737 addresses remain unused. New scenarios should prefer IPv6 (2001:db8::/32) or reuse an existing intel address on purpose.
- **Fictional CVE-2027-1180** (S14) is still not in the TIP, because the TIP only accepts catalogued, real CVEs. It joins the TIP when the Phase 3 proposal (use CVE-2019-11510) is approved.
- **Actor mapping for S24–S45:** the legacy CaseDesk TIP attributes only S1–S23 to actors. Phase 6 extends this by theme (e.g. S31 Kerberoasting → Midnight Loom). The insider, policy and availability scenarios (S8, S22, S24, S32, S33, S36, S40, S43, S44) have no external actor. Confirm.
- **Case-derived verdicts:** like the legacy CaseDesk TIP, indicators from cases take the verdict analysts reached in that case. This means the TIP shows a past case's conclusion, which is how a real TIP works. Confirm that this is acceptable for the exam cases.

## Added in Phase 7
- **CA-01 vs the sign-in logs:** CA-01 "Require MFA (all users)" is enabled in the CMDB, but 1,035 of 1,404 sign-ins in the logs are single-factor. Choose one: (a) say in the story that CA-01 was enabled after these logs; (b) set CA-01 to report-only; (c) regenerate the sign-in rows with MFA (this changes several scenarios).
- **Console clock:** dashboards measure SLA at the latest alert in the selected range plus 30 minutes. The live wall replays scenario time. Confirm this matches how you teach SLAs.

## Added in Phase 9
- **NIST CSF 2.0** is mapped at category level (e.g. PR.AA, DE.CM). Ask a reviewer to add subcategory IDs if you want that depth.
- **PDPL data-subject request deadline:** the Executive Regulations set the response period. It was not verified here, so the privacy page shows only the GDPR one-month rule.
- **Server log coverage (14/95)** reflects which servers appear in the simulator and lab estates. Decide whether the story should say most servers are not yet onboarded to the SIEM, or whether that control should count CMDB log-source onboarding instead.

## Phase 10
- **ZDI-CAN-25373** is referred to by its ZDI tracking ID. It was later assigned CVE-2025-9491 per public reporting; the content does not cite that CVE ID until it is added to `kb/cve-reference.json` after a check.
- **Malware family names** (Denis, Zebrocy, CosmicDuke, Lumma) appear only as "the same pattern as …" in model answers; all hashes, domains and IPs are fictional. Actor attribution in the alerts uses the fictional TA-CD-xx actors.
- **Scale targets** (≈150 alerts per level, 40+ scenarios, ≥2,000 questions) remain open; the DSL batch is 9 scenarios / 63 alerts.
- **Playbook answers for the 296 original alerts** are derived (verdict, escalation, device action, traffic direction, artifacts); steps without a derivable answer are left out rather than guessed. Authoring `pb:` keys for them would add the C2/opened/success steps.

## Phase 10c–12
- **Security+ V8 (SY0-801)** launched 17 Nov 2026; the coverage matrix still maps to the five SY0-701 domains (V7 retires 11 Jun 2027 in English). Re-map once the V8 objective list is reviewed in full.
- **CISSP** maps to the April 2024 outline; ISC2 publishes a refreshed outline effective 15 Apr 2027.
- **CySA+ CS0-004** weights used: Security Operations 34%, Vulnerability Management 26%, Incident Response 24% (Reporting & Communication makes up the rest).
- **Arabic explanations** exist for the new authored questions and for alert-generated questions that carry an Arabic summary; the 11,916 legacy module items are English-only (flagged, not machine-translated).
- **CaseDesk training labs** (query lab, hunts, DFIR, cards, KB, mock shift) still use the classic CaseDesk look at `?classic=1`; moving them into SentinelDesk's style is the next step if wanted.
- **TIP, SOC dashboards, ITSM and identity consoles** keep their own pages (linked from SentinelDesk → Advanced consoles) because they hold features SentinelDesk does not duplicate (STIX/MISP export, feed quality, manager/executive dashboards).

## Dec 15 — site ⇄ Google Forms sync
- 254 multiple-choice questions that came from the Google Forms have no explanation (`why` was empty there). They are tracked by the `missingExplanation` ratchet in `data/quality/qbank-baseline.json`, which stops the number from growing. The instructor should write explanations and then lower the baseline.
- When the same question had two wordings, the sync kept the one whose correct answer is not the longest option, to remove the "pick the longest" giveaway. Otherwise it kept the site's wording. Model answers always use the site's text.
- The duplicate-stem baseline went from 852 to 2,906. These are deliberate repeats: the same question appears in a session quiz, the extra-questions set and the exam review, on both the site and the forms.
- The query-lab estate (`lab`, 3 days of logs, 9,722 events) keeps its own dates (from March 2027). It is a separate training dataset, and its challenge answers are checked against reference queries. It was not moved onto the company calendar, so dated challenge wording stays correct. Revisit if the lab should become part of the company timeline.

## Dec 15 (part 2)
- **Instructor password on a static site.** The console is encrypted, so its code is unreadable without the password, but anyone with the password can open it, and nothing stops repeated guesses offline. Use a long password and change it per cohort if it leaks (rebuild with `CDA_INSTRUCTOR_PASSWORD`). Student results and the shift pack format are not secret.
- **Classic mock shift and phishing toolkit** stay in `investigations.html?classic=1`; SentinelDesk shifts cover the same skill with the company clock. Decide later whether to port the mock-shift report as well.
