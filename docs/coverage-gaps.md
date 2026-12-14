# Coverage gaps (Phase 0 baseline)

Measured against the prompt's targets. "Have" = counted in the current data.

| Area | Have | Target (prompt) | Gap / phase |
|---|---|---|---|
| Company model (org, business, governance, people) | users 46, servers 9, Linux 6 — free text | full entity model with IDs and relationships | everything · Phase 2 |
| CMDB asset classes | endpoints/servers only, partial | endpoints, servers, network, cloud/SaaS, identity, data, tooling, software/CVE, certs/DNS/email domains | 7 of 9 classes missing · Phase 3 |
| Shared clock & generated baseline telemetry | none (hand-written rows per scenario) | one clock; baseline from the model; attacks injected | Phase 2–3 |
| Case/alert summary block | none | on every case and alert | Phase 4 |
| Detection rules with ADS | 0 ADS documents | ADS for every rule; library; backtests; user rules | Phase 5 |
| TIP | 152 entries (domain/IP/hash style) | hundreds–thousands of STIX objects with relationships | Phase 6 |
| Tool consoles | SIEM, EDR, TIP, SOAR, FW, Win VM, Linux terminal | + Identity, Email GW, Proxy, DNS, WAF, NDR, DLP, CASB, PAM, Cloud/CSPM, VM mgmt, ITSM, exec/manager/wall dashboards | Phase 7 |
| VMs | Windows-like VM, Linux terminal | Windows workstation (full artefact viewers), Linux server, malware/forensics, SEC504-style purple labs | Phase 8 |
| GRC | 29 sims + 12 cases (separate app) | full workspace linked to incidents/assets/changes | Phase 9 |
| Alert taxonomy | 20 coarse `type` values | distinct archetypes, ≤2 uses each, per level minimums | Phase 10 |
| Verdict classes | TP, FP | TP (esc/non-esc), FP, BTP, authorised, policy | Phase 10 |
| Case-library alerts per level | 484 total | +150 per level × 5 levels | +750 · Phase 10 |
| Simulator scenarios | 45 (296 alerts) | +40 scenarios × 6–10 alerts | Phase 10 |
| CaseDesk study questions | 121 | ≥ 2,000 (plus link to the 9,234 auto-graded Practice items) | Phase 11 |
| Modern topics (prompt §8A) | partial: AD, phishing, cloud basics | identity (AiTM, device code, OAuth consent, golden SAML), BYOVD/EDR-killers, HTML smuggling, QR/callback phishing, CI/CD, AI-related threats, DoH, ESXi | Phase 10 |
| SEC504-style areas | covered in slides (Module 4, eCIR) but not as labs | incident handling, recon, password attacks, post-exploitation, AD/cloud attack concepts — as simulated purple labs | Phase 8 + 11 |
| Metrics | queue metrics from a fixed model | MTTD/MTTR/FP rate/SLA/coverage computed from data | Phase 7 + 12 |
| Roles/personas | one learner view | L1, L2, L3, DE, CTI, IR lead, SOC manager, instructor | Phase 12 |
