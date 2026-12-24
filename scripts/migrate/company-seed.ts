/**
 * Phase 2 migration: writes the authored parts of the Dark Souls company model (organisation, business,
 * governance, clock) and links them to the people/inventory built by company-model.ts.
 * Change tickets and HR events are the ones the existing content already mentions (CHG-xxxx, HR-xxxx),
 * with the sentence that mentions them; who approved them is assigned (marked src: "assigned").
 * Run after company-model.ts (idempotent):  node scripts/migrate/company-seed.ts
 */
import fs from "node:fs";
import path from "node:path";
import { DEPARTMENTS, SITES } from "../company/model-rules.ts";
import { shortHash } from "../../src/lib/entities/classify.ts";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const D = (p: string) => path.join(ROOT, "data", p);
const J = (p: string) => JSON.parse(fs.readFileSync(D(p), "utf8"));
/* the risk register was extended by hand (30 records): a rebuild must never shorten it */
const keepRisks = (p: string, v: any) => { if (p === "company/governance.json" && fs.existsSync(D(p))) { const old = J(p).risks ?? []; if (old.length > (v.risks ?? []).length) v.risks = old; } return v; };
const W = (p: string, v: unknown) => { v = keepRisks(p, v); fs.writeFileSync(D(p), JSON.stringify(v, null, 1) + "\n"); console.log("wrote", p); };

const P = J("company/people.json");
const inv = J("assets/inventory.json");

/* ---------------- SOC team (the learner's colleagues) ---------------- */
const SOC = [
  ["per-soc-lead", "Mariam Fouad", "SOC Manager"], ["per-soc-ir", "Karim Lotfy", "Incident Response Lead (L3)"],
  ["per-soc-de", "Nour Salah", "Detection Engineer"], ["per-soc-cti", "Omar Zidan", "Threat Intelligence Analyst"],
  ["per-soc-l2a", "Hana Wahba", "SOC Analyst L2"], ["per-soc-l2b", "Tarek Galal", "SOC Analyst L2"],
  ["per-soc-l1a", "Salma Reda", "SOC Analyst L1"], ["per-soc-l1b", "Youssef Kamal", "SOC Analyst L1"], ["per-soc-l1c", "Farida Nabil", "SOC Analyst L1"],
];
P.people = P.people.filter((p: any) => !p.id.startsWith("per-soc-"));
P.accounts = P.accounts.filter((a: any) => !a.id.startsWith("usr-soc-"));
for (const [id, name, title] of SOC) {
  const sam = "soc." + id.slice(8);
  P.people.push({ id, name, account: "usr-" + sam.replace(/\./g, "-"), dept: "dept-sec", title, manager: id === "per-soc-lead" ? "per-ciso" : id === "per-soc-ir" || id === "per-soc-de" || id === "per-soc-cti" ? "per-soc-lead" : id.includes("l1") ? "per-soc-ir" : "per-soc-ir", site: "site-hq-cairo", mfa: "fido2", privileged: true, employment: "employee", src: "assigned" });
  P.accounts.push({ id: "usr-" + sam.replace(/\./g, "-"), sam, kind: "user", person: id, owner: null, mfa: "fido2", privileged: false, groups: ["grp-sec-users", "grp-soc-analysts"], src: "assigned" });
}
/* executives */
const EXEC = [["per-ceo", "Zeyad Labib", "Chief Executive Officer"], ["per-cfo", "Rania Sobhy", "Chief Financial Officer"], ["per-cio", "Hesham Fawzy", "Chief Information Officer"], ["per-ciso", "Dina Morsy", "Chief Information Security Officer"], ["per-coo", "Adel Shawky", "Chief Operating Officer"]];
P.people = P.people.filter((p: any) => !EXEC.some(e => e[0] === p.id));
for (const [id, name, title] of EXEC) P.people.push({ id, name, account: "usr-" + id.slice(4), dept: "dept-exe", title, manager: id === "per-ceo" ? null : "per-ceo", site: "site-hq-cairo", mfa: "fido2", privileged: false, employment: "employee", src: "assigned" });
P.accounts = P.accounts.filter((a: any) => !EXEC.some(e => "usr-" + e[0].slice(4) === a.id));
for (const [id] of EXEC) P.accounts.push({ id: "usr-" + id.slice(4), sam: id.slice(4), kind: "user", person: id, owner: null, mfa: "fido2", privileged: false, groups: ["grp-exe-users"], src: "assigned" });
// the CEO account the content uses (z.labib) is the CEO person
const zl = P.people.find((p: any) => p.id === "per-z-labib");
if (zl) { P.people = P.people.filter((p: any) => p.id !== "per-ceo"); P.accounts = P.accounts.filter((a: any) => a.id !== "usr-ceo"); zl.name = "Zeyad Labib"; zl.title = "Chief Executive Officer"; zl.dept = "dept-exe"; zl.manager = null; zl.src = "observed"; for (const p of P.people) if (p.manager === "per-ceo") p.manager = "per-z-labib"; }
const CEO = zl ? "per-z-labib" : "per-ceo";

/* department heads: the lab user of the department with the lowest id, else the first person */
const heads: Record<string, string> = {};
// idempotent: titles and managers are recomputed on every run
for (const p of P.people) if (!p.id.startsWith("per-soc-") && !EXEC.some(e => e[0] === p.id) && p.id !== "per-z-labib") { p.title = ""; p.manager = null; }
const TITLES: Record<string, string[]> = {
  "dept-it": ["IT Manager", "Systems Administrator", "Service Desk Analyst", "Network Engineer", "Cloud Engineer"],
  "dept-fin": ["Finance Manager", "Accountant", "Accounts Payable Specialist", "Payroll Officer", "Treasury Analyst"],
  "dept-hr": ["HR Manager", "HR Business Partner", "Recruiter", "HR Officer"], "dept-eng": ["Engineering Manager", "Software Engineer", "DevOps Engineer", "QA Engineer"],
  "dept-sal": ["Sales Director", "Account Manager", "Sales Executive"], "dept-mkt": ["Marketing Manager", "Content Specialist", "Digital Marketing Specialist"],
  "dept-ops": ["Operations Manager", "Logistics Coordinator", "Warehouse Supervisor", "Dispatcher"], "dept-leg": ["Head of Legal & Compliance", "Legal Counsel", "Compliance Officer"],
  "dept-prc": ["Procurement Manager", "Buyer", "Vendor Management Officer"], "dept-fac": ["Facilities Manager", "Receptionist", "Facilities Technician"],
  "dept-prj": ["PMO Lead", "Project Manager", "Business Analyst"], "dept-sec": ["Security Analyst"], "dept-exe": ["Executive Assistant"],
};
for (const d of DEPARTMENTS) {
  // head = a lab-listed employee whose name is not a story role (k.leaver, temp, test) — deterministic
  const story = (p: any) => /leaver|temp|test|intern|contractor/i.test(p.id) || p.employment === "contractor";
  const ps = P.people.filter((p: any) => p.dept === d.id && !p.title).sort((a: any, b: any) => (story(a) ? 1 : 0) - (story(b) ? 1 : 0) || (a.src === "lab" ? 0 : 1) - (b.src === "lab" ? 0 : 1) || a.id.localeCompare(b.id));
  if (!ps.length) continue;
  heads[d.id] = d.code === "SEC" ? "per-soc-lead" : ps[0].id;
  const t = TITLES[d.id] ?? ["Staff"];
  ps.forEach((p: any, i: number) => { p.title = i === 0 && d.code !== "SEC" ? t[0] : t[1 + (parseInt(shortHash(p.id), 16) % (t.length - 1 || 1))] ?? t[0]; p.manager = i === 0 ? (d.code === "IT" ? "per-cio" : d.code === "FIN" ? "per-cfo" : d.code === "OPS" ? "per-coo" : CEO) : heads[d.id]; });
}
heads["dept-sec"] = "per-soc-lead";
heads["dept-exe"] = CEO;
for (const p of P.people) if (p.manager === "per-cio" && !P.people.some((x: any) => x.id === "per-cio")) p.manager = CEO;
// owners for admin accounts the content uses without a named person: the IT manager
for (const a of P.accounts) if (a.kind === "admin" && !a.owner) { a.owner = heads["dept-it"]; a.src = a.src + "+owner-assigned"; }
for (const a of P.accounts) if (a.kind === "service" && !a.owner) a.owner = heads["dept-it"];
// break-glass accounts
if (!P.accounts.some((a: any) => a.kind === "break-glass")) for (const n of [1, 2]) P.accounts.push({ id: `usr-breakglass-0${n}`, sam: `breakglass-0${n}`, kind: "break-glass", person: null, owner: "per-ciso", mfa: "fido2 (sealed, two-person rule)", privileged: true, groups: ["grp-breakglass"], src: "assigned" });
// people at Alexandria: those whose primary device is there
const siteOfPerson = new Map<string, string>();
for (const h of inv.hosts) if (h.primaryUser) siteOfPerson.set(h.primaryUser, h.site);
for (const p of P.people) if (siteOfPerson.has(p.id) && siteOfPerson.get(p.id)!.startsWith("site-alex")) p.site = "site-alex";
// MFA states: privileged = fido2; a few documented gaps the content discusses (SMS / not registered) stay "push" until Phase 3
for (const a of P.accounts) if (a.kind === "admin") a.mfa = "fido2";
P.groups = [
  ...DEPARTMENTS.map(d => ({ id: `grp-${d.code.toLowerCase()}-users`, name: `${d.name} users`, kind: "security", privileged: false })),
  { id: "grp-soc-analysts", name: "SOC analysts", kind: "security", privileged: false },
  { id: "grp-server-admins", name: "Server administrators", kind: "security", privileged: true },
  { id: "grp-domain-admins", name: "Domain Admins", kind: "builtin", privileged: true },
  { id: "grp-service-accounts", name: "Service accounts", kind: "security", privileged: false },
  { id: "grp-breakglass", name: "Break-glass (emergency access)", kind: "security", privileged: true },
];
P.people.sort((a: any, b: any) => a.id.localeCompare(b.id)); P.accounts.sort((a: any, b: any) => a.id.localeCompare(b.id));
W("company/people.json", P);

/* ---------------- organisation ---------------- */
const headcount = (d: string) => P.people.filter((p: any) => p.dept === d).length;
W("company/organisation.json", {
  legalEntity: { id: "org-darksouls", name: "Dark Souls Trading & Distribution S.A.E. (fictional)", industry: "B2B trading and distribution with a customer portal, ERP and logistics", founded: 2009, employees: 640, modelledPeople: P.people.length, hq: "site-hq-cairo", primaryDomain: "corp.example" },
  sites: SITES,
  departments: DEPARTMENTS.map(d => ({ id: d.id, code: d.code, name: d.name, head: heads[d.id] ?? null, modelledHeadcount: headcount(d.id), vlan: d.vlan, aliases: d.aliases })),
  workingHours: { timezone: "Africa/Cairo", week: "Sunday–Thursday", hours: "09:00–17:00", note: "Operations and the SOC run 24×7." },
  socShifts: [
    { id: "shift-day", name: "Day", hours: "07:00–15:00", lead: "per-soc-l2a", analysts: ["per-soc-l1a", "per-soc-l1b"] },
    { id: "shift-evening", name: "Evening", hours: "15:00–23:00", lead: "per-soc-l2b", analysts: ["per-soc-l1c"] },
    { id: "shift-night", name: "Night", hours: "23:00–07:00", lead: "per-soc-ir", analysts: ["per-soc-l1b"], note: "on-call model: one analyst on site, L3 on call" },
  ],
  // time to first triage for a new alert (minutes); the case timebox in CaseDesk is per tier (8/6/10/15 min of focused work)
  alertSla: { CRITICAL: 15, HIGH: 30, MEDIUM: 240, LOW: 1440 },
  onCall: [
    { role: "IR lead (L3)", primary: "per-soc-ir", backup: "per-soc-lead", rota: "weekly, handover Sunday 09:00" },
    { role: "IT infrastructure", primary: heads["dept-it"], backup: null, rota: "weekly" },
    { role: "Executive escalation", primary: "per-ciso", backup: "per-cio", rota: "always" },
  ],
  businessCalendar: [
    { id: "cal-patch", name: "Monthly patch window", rule: "second Tuesday of the month + 7 days, 22:00–02:00 local", owner: heads["dept-it"] },
    { id: "cal-payroll", name: "Payroll run", rule: "25th of each month", owner: heads["dept-fin"] },
    { id: "cal-quarter-close", name: "Quarter close (change freeze)", rule: "last 5 working days of each quarter", owner: "per-cfo" },
    { id: "cal-backup-test", name: "Restore test", rule: "first Monday of each quarter", owner: heads["dept-it"] },
    { id: "cal-phish-sim", name: "Phishing simulation", rule: "once per quarter, announced to IT and SOC only", owner: "per-ciso" },
  ],
  holidays: [{ id: "hol-company-day", name: "Company day (office closed)", date: "every 1 October" }, { id: "hol-year-end", name: "Year-end closure", date: "31 December" }],
  note: "Public holidays are not modelled; dates above are fictional company rules.",
});

/* ---------------- business ---------------- */
const host = (n: string) => inv.hosts.find((h: any) => h.name === n)?.id ?? null;
const pick = (...names: string[]) => names.map(host).filter(Boolean);
W("company/business.json", {
  products: [
    { id: "prd-distribution", name: "Wholesale distribution (electronics, office supplies)" },
    { id: "prd-portal", name: "Customer ordering portal" },
    { id: "prd-logistics", name: "Same-week delivery & warehousing" },
  ],
  services: [
    { id: "svc-portal", name: "Customer portal", tier: 1, rto: "4h", rpo: "15m", owner: heads["dept-eng"], dependsOn: [...pick("LNX-WEB-01", "LNX-WEB-02", "SRV-SQL-01"), "svc-identity"] },
    { id: "svc-erp", name: "ERP (orders, invoicing, stock)", tier: 1, rto: "4h", rpo: "15m", owner: heads["dept-fin"], dependsOn: [...pick("SRV-APP-01", "SRV-SQL-01"), "svc-identity"] },
    { id: "svc-payroll", name: "Payroll", tier: 2, rto: "24h", rpo: "24h", owner: heads["dept-fin"], dependsOn: [...pick("SRV-APP-01"), "svc-identity"] },
    { id: "svc-mail", name: "Email & collaboration", tier: 1, rto: "8h", rpo: "1h", owner: heads["dept-it"], dependsOn: ["svc-identity"] },
    { id: "svc-identity", name: "Identity (Active Directory + cloud identity provider)", tier: 0, rto: "2h", rpo: "1h", owner: heads["dept-it"], dependsOn: pick("DC-01", "DC-02") },
    { id: "svc-files", name: "File shares", tier: 2, rto: "24h", rpo: "4h", owner: heads["dept-it"], dependsOn: [...pick("SRV-FILE-01"), "svc-identity"] },
    { id: "svc-backup", name: "Backup & recovery", tier: 0, rto: "4h", rpo: "24h", owner: heads["dept-it"], dependsOn: pick("SRV-BKP-01") },
    { id: "svc-wms", name: "Warehouse management & dispatch", tier: 1, rto: "8h", rpo: "1h", owner: heads["dept-ops"], dependsOn: ["svc-erp"] },
    { id: "svc-build", name: "Build & release pipeline", tier: 2, rto: "48h", rpo: "24h", owner: heads["dept-eng"], dependsOn: pick("LNX-BUILD-01", "LNX-JUMP-01") },
  ],
  processes: [
    { id: "proc-o2c", name: "Order to cash", owner: heads["dept-fin"], services: ["svc-portal", "svc-erp", "svc-wms"], depts: ["dept-sal", "dept-fin", "dept-ops"] },
    { id: "proc-p2p", name: "Procure to pay", owner: heads["dept-prc"] ?? heads["dept-fin"], services: ["svc-erp", "svc-mail"], depts: ["dept-prc", "dept-fin"] },
    { id: "proc-payroll", name: "Payroll", owner: heads["dept-fin"], services: ["svc-payroll"], depts: ["dept-hr", "dept-fin"] },
    { id: "proc-onboarding", name: "Customer onboarding", owner: heads["dept-sal"], services: ["svc-portal", "svc-erp"], depts: ["dept-sal", "dept-leg"] },
    { id: "proc-release", name: "Release management", owner: heads["dept-eng"], services: ["svc-build", "svc-portal"], depts: ["dept-eng", "dept-it"] },
    { id: "proc-jml", name: "Joiners, movers, leavers", owner: heads["dept-hr"], services: ["svc-identity"], depts: ["dept-hr", "dept-it"] },
  ],
  crownJewels: ["svc-identity", "svc-erp", "svc-backup", "svc-portal"],
  note: "Customers, suppliers and partners are in vendors.json (third parties) and the indicators the content names.",
});

/* ---------------- governance: policies, controls, risks, changes, HR events ---------------- */
const scenarios = J("sim/scenarios.json");
const order = J("cases/_order.json").files;
const corpus: [string, string][] = [];
for (const s of scenarios) corpus.push([`scenario-${s.id.toLowerCase()}`, JSON.stringify(s)]);
for (const o of order) for (const c of J(`cases/${o.file}.json`)) corpus.push([`case-${c.id.toLowerCase()}`, JSON.stringify(c)]);
/** every record that mentions a ticket, and the shortest content sentence that contains it */
const mention = (re: RegExp) => {
  const m = new Map<string, { recs: Set<string>; text: string }>();
  for (const [rid, s] of corpus) {
    const strings = [...s.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(x => { try { return JSON.parse(`"${x[1]}"`) as string; } catch { return ""; } });
    for (const str of strings) for (const x of str.matchAll(re)) {
      const id = x[1].replace(/^CHG(\d)/, "CHG-$1");
      const cur = m.get(id) ?? m.set(id, { recs: new Set(), text: "" }).get(id)!;
      cur.recs.add(rid);
      const t = str.replace(/\s+/g, " ").trim();
      const score = (x: string) => (x ? (/[\u0600-\u06FF]/.test(x) ? 0 : 1000) + Math.min(x.length, 400) : -1);
      if (t.length > id.length + 8 && t.length <= 400 && score(t) > score(cur.text)) cur.text = t;
    }
  }
  for (const v of m.values()) if (!v.text) v.text = "";
  return m;
};
const chg = mention(/\b(CHG-?\d{3,8})\b/g);
const hr = mention(/\b(HR-\d{4})\b/g);
const changes = [...chg].sort().map(([id, v], i) => ({
  id: "chg-" + id.toLowerCase().replace(/^chg-?/, ""), ticket: id, summary: v.text.slice(0, 240),
  requester: heads["dept-it"], approver: /firewall|MFA|CA-|break-?glass|PIM/i.test(v.text) ? "per-ciso" : "per-cio", approverSrc: "assigned",
  status: "completed", risk: /domain|DC-|krbtgt|firewall|break-?glass|MFA|CA-/i.test(v.text) ? "high" : "medium", records: [...v.recs].sort(),
}));
const hrEvents = [...hr].sort().map(([id, v]) => ({
  id: "hr-" + id.toLowerCase().replace(/^hr-/, ""), ticket: id, type: /leav|resign|terminat|offboard|last day/i.test(v.text) ? "leaver" : /join|new hire|onboard|start/i.test(v.text) ? "joiner" : /mov|transfer|role change/i.test(v.text) ? "mover" : "case",
  summary: v.text.slice(0, 240), owner: heads["dept-hr"], records: [...v.recs].sort(),
}));
W("company/governance.json", {
  policies: [
    { id: "pol-aup", name: "Acceptable Use Policy", owner: "per-ciso", version: "3.2", review: "annual", controls: ["ctl-iso-a-5-10"] },
    { id: "pol-access", name: "Access Control Policy", owner: "per-ciso", version: "4.0", review: "annual", controls: ["ctl-iso-a-5-15", "ctl-soc2-cc6-1"] },
    { id: "pol-ir", name: "Incident Response Policy & Plan", owner: "per-ciso", version: "2.4", review: "annual + after major incidents", controls: ["ctl-iso-a-5-24", "ctl-iso-a-5-25", "ctl-iso-a-5-26", "ctl-iso-a-5-27", "ctl-iso-a-5-28", "ctl-soc2-cc7-3", "ctl-soc2-cc7-4"] },
    { id: "pol-change", name: "Change Management Policy", owner: "per-cio", version: "2.1", review: "annual", controls: ["ctl-iso-a-8-32", "ctl-soc2-cc8-1"] },
    { id: "pol-backup", name: "Backup Policy", owner: "per-cio", version: "1.8", review: "annual", controls: ["ctl-iso-a-8-13", "ctl-soc2-a1-2"] },
    { id: "pol-classification", name: "Data Classification Policy", owner: "per-ciso", version: "1.5", review: "annual", controls: ["ctl-iso-a-5-12"] },
    { id: "pol-logging", name: "Logging & Monitoring Standard", owner: "per-soc-lead", version: "1.3", review: "annual", controls: ["ctl-iso-a-8-15", "ctl-iso-a-8-16", "ctl-soc2-cc7-2"] },
  ],
  controls: [
    ["ctl-iso-a-5-10", "ISO/IEC 27001:2022", "A.5.10", "Acceptable use of information and other associated assets"],
    ["ctl-iso-a-5-12", "ISO/IEC 27001:2022", "A.5.12", "Classification of information"],
    ["ctl-iso-a-5-15", "ISO/IEC 27001:2022", "A.5.15", "Access control"],
    ["ctl-iso-a-5-24", "ISO/IEC 27001:2022", "A.5.24", "Information security incident management planning and preparation"],
    ["ctl-iso-a-5-25", "ISO/IEC 27001:2022", "A.5.25", "Assessment and decision on information security events"],
    ["ctl-iso-a-5-26", "ISO/IEC 27001:2022", "A.5.26", "Response to information security incidents"],
    ["ctl-iso-a-5-27", "ISO/IEC 27001:2022", "A.5.27", "Learning from information security incidents"],
    ["ctl-iso-a-5-28", "ISO/IEC 27001:2022", "A.5.28", "Collection of evidence"],
    ["ctl-iso-a-8-13", "ISO/IEC 27001:2022", "A.8.13", "Information backup"],
    ["ctl-iso-a-8-15", "ISO/IEC 27001:2022", "A.8.15", "Logging"],
    ["ctl-iso-a-8-16", "ISO/IEC 27001:2022", "A.8.16", "Monitoring activities"],
    ["ctl-iso-a-8-32", "ISO/IEC 27001:2022", "A.8.32", "Change management"],
    ["ctl-soc2-cc6-1", "SOC 2 (2017 TSC)", "CC6.1", "Logical access security software, infrastructure and architectures"],
    ["ctl-soc2-cc7-2", "SOC 2 (2017 TSC)", "CC7.2", "Monitoring system components for anomalies"],
    ["ctl-soc2-cc7-3", "SOC 2 (2017 TSC)", "CC7.3", "Evaluating security events"],
    ["ctl-soc2-cc7-4", "SOC 2 (2017 TSC)", "CC7.4", "Responding to security incidents"],
    ["ctl-soc2-cc8-1", "SOC 2 (2017 TSC)", "CC8.1", "Change management"],
    ["ctl-soc2-a1-2", "SOC 2 (2017 TSC)", "A1.2", "Environmental protections, software, data backup and recovery infrastructure"],
  ].map(([id, framework, ref, title]) => ({ id, framework, ref, title })),
  risks: [
    { id: "risk-ransomware", title: "Ransomware encrypts ERP and file servers", owner: "per-cio", likelihood: 3, impact: 5, assets: ["svc-erp", "svc-files", "svc-backup"], treatment: "EDR on all servers, immutable backups, tested restores" },
    { id: "risk-bec", title: "Business email compromise leads to fraudulent supplier payment", owner: "per-cfo", likelihood: 4, impact: 4, assets: ["svc-mail", "proc-p2p"], treatment: "Call-back verification for bank-detail changes, MFA, mail filtering" },
    { id: "risk-identity", title: "Compromise of a privileged identity (AD or cloud)", owner: "per-ciso", likelihood: 3, impact: 5, assets: ["svc-identity"], treatment: "Tiering, PAWs, FIDO2 for admins, break-glass monitoring" },
    { id: "risk-portal", title: "Internet-facing portal vulnerability exploited", owner: heads["dept-eng"], likelihood: 3, impact: 4, assets: ["svc-portal"], treatment: "WAF, patch SLA 7 days for critical, quarterly pentest" },
    { id: "risk-insider", title: "Data theft by a leaver or privileged insider", owner: heads["dept-hr"], likelihood: 2, impact: 4, assets: ["svc-files", "proc-jml"], treatment: "Leaver checklist, DLP, access reviews" },
    { id: "risk-supplier", title: "Compromised supplier or partner connection", owner: heads["dept-prc"] ?? "per-cfo", likelihood: 3, impact: 3, assets: ["site-partners"], treatment: "Third-party tiering, partner VPN segmentation" },
  ],
  changes,
  hrEvents,
  note: "Control references are ISO/IEC 27001:2022 Annex A and SOC 2 2017 Trust Services Criteria. Change approvers are assigned (content rarely names them).",
});

/* ---------------- clock ---------------- */
W("company/clock.json", { timezone: "Africa/Cairo", epoch: "2027-04-12T06:00:00Z", speed: 1, note: "The shared simulated clock (src/lib/clock). Scenario times stay as authored; tickets, shifts and the business calendar are read relative to this clock." });
console.log(`people ${P.people.length} · accounts ${P.accounts.length} · changes ${changes.length} · HR events ${hrEvents.length}`);
