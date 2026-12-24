/**
 * Phase 3: the Dark Souls CMDB (prompt §4).
 *
 * Extends data/assets/inventory.json (hosts and IPs from Phase 2) and writes:
 *   data/assets/cmdb.json         applications, cloud, SaaS, OAuth grants, shadow IT, identity objects, data stores,
 *                                 software catalogue, CVE catalogue, vulnerability findings, exceptions, scans,
 *                                 firewall rules, NAT, external assets, unknown devices, policy (SLAs, risk formula)
 *   data/assets/log-sources.json  every log source: parser, collector, reporting asset rule, onboarding expectation
 *
 * Every asset gets the CMDB attributes the prompt requires: owner, business service, criticality, data
 * classification, environment, lifecycle, zone, tags (relationships come from the registry).
 * Facts the content states win (e.g. "WS-PRN-01 · no EDR", "Proxy 10.10.1.20", "corporate egress 192.0.2.10");
 * everything else is a deterministic choice seeded by the asset id (`src: "assigned"`), so re-running gives the
 * same result. Run after company-model.ts and company-seed.ts:  node scripts/migrate/cmdb-build.ts
 */
import fs from "node:fs";
import path from "node:path";
import { shortHash } from "../../src/lib/entities/classify.ts";
import { subnetOf } from "../company/model-rules.ts";
import { allRows, isBlank } from "../../src/lib/logs/rows.ts";
import { expectedLogs } from "../../src/lib/cmdb/policy.ts";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const D = (p: string) => path.join(ROOT, "data", p);
const J = (p: string) => JSON.parse(fs.readFileSync(D(p), "utf8"));
const W = (p: string, v: unknown) => { fs.writeFileSync(D(p), JSON.stringify(v, null, 1) + "\n"); console.log("wrote", p); };

const inv = J("assets/inventory.json"), ppl = J("company/people.json"), biz = J("company/business.json"), org = J("company/organisation.json");
const scenarios = J("sim/scenarios.json"), labEstate = J("assets/lab-estate.json");
const CLOCK = "2027-04-12T06:00:00Z";

/* ------------------------------------------------------------------ helpers */
const rnd = (key: string) => parseInt(shortHash("cmdb:" + key), 16) / 0xffffffff; // 0..1, stable
const pick = <T,>(key: string, arr: T[]) => arr[Math.floor(rnd(key) * arr.length) % arr.length];
const day = (iso: string, d: number) => new Date(Date.parse(iso) + d * 864e5).toISOString().slice(0, 10);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const person = new Map<string, any>(ppl.people.map((p: any) => [p.id, p]));
const acctBySam = new Map<string, any>(ppl.accounts.map((a: any) => [a.sam.toLowerCase(), a]));
const has = (id: string | null | undefined) => !!id && person.has(id);
const IT_HEAD = "per-a-helmy", SOC_LEAD = "per-soc-lead", ENG_HEAD = "per-a-farouk", CLOUD_ENG = "per-h-osama", CISO = "per-ciso";
const NET_ENG = ["per-d-hegazy", "per-d-lotfy", "per-g-hosny", "per-m-kareem"].filter(has);
const SYSADMIN = "per-it-tech1";
for (const p of [IT_HEAD, SOC_LEAD, ENG_HEAD, CLOUD_ENG, CISO, SYSADMIN]) if (!has(p)) throw new Error("missing person " + p);

/* idempotency: drop everything this script added on a previous run */
inv.hosts = inv.hosts.filter((h: any) => h.src !== "cmdb");
inv.ips = inv.ips.filter((i: any) => i.src !== "cmdb" && i.src !== "observed-in-logs");
for (const h of inv.hosts) for (const k of ["class", "sub", "owner", "service", "classification", "environment", "lifecycle", "zone", "tags", "exposure", "patch", "edr", "encryption", "lastSeen", "software", "backup", "logs", "aliases", "product", "notes", "stated", "vulnNote", "assignedTo"]) delete h[k];
const hostById = new Map<string, any>(inv.hosts.map((h: any) => [h.id, h]));
const hostByName = new Map<string, any>(inv.hosts.map((h: any) => [h.name.toUpperCase(), h]));
const ipByAddr = new Map<string, any>(inv.ips.map((i: any) => [i.address, i]));

/* ------------------------------------------------------------------ business services added for the CMDB */
const NEW_SERVICES = [
  { id: "svc-workplace", name: "Workplace computing (endpoints, printing, mobile)", tier: 2, rto: "8h", rpo: "24h", owner: IT_HEAD, dependsOn: ["svc-identity"] },
  { id: "svc-network", name: "Network & connectivity (LAN, WAN, VPN, internet edge)", tier: 0, rto: "1h", rpo: "n/a", owner: IT_HEAD, dependsOn: [] },
  { id: "svc-secops", name: "Security operations (SIEM, EDR, scanning, logging)", tier: 1, rto: "4h", rpo: "4h", owner: CISO, dependsOn: ["svc-network", "svc-identity"] },
  { id: "svc-cloud", name: "Cloud platform (AWS account, Kubernetes)", tier: 1, rto: "4h", rpo: "1h", owner: CLOUD_ENG, dependsOn: ["svc-identity", "svc-network"] },
  { id: "svc-internal-apps", name: "Internal line-of-business apps & shared databases", tier: 2, rto: "24h", rpo: "24h", owner: IT_HEAD, dependsOn: ["svc-identity"] },
  { id: "svc-facilities", name: "Building systems (badges, cameras, warehouse automation)", tier: 2, rto: "24h", rpo: "24h", owner: "per-a-hamed", dependsOn: ["svc-network"] },
];
biz.services = biz.services.filter((s: any) => !NEW_SERVICES.some(n => n.id === s.id));
biz.services.push(...NEW_SERVICES.map(s => ({ ...s, src: "cmdb" })));
const svcTier = new Map<string, number>(biz.services.map((s: any) => [s.id, s.tier]));

/* ------------------------------------------------------------------ hosts the content states but Phase 2 did not list */
type NewHost = { name: string; type: string; role: string; site: string; ip: string | null; os: string; criticality: string; dept?: string | null; primaryUser?: string | null; stated?: string; aliases?: string[]; product?: string };
const NEW_HOSTS: NewHost[] = [
  // stated in content
  { name: "PRX-HQ-01", type: "network", role: "Web proxy", site: "site-hq-cairo", ip: "10.10.1.20", os: "Proxy appliance OS", criticality: "high", stated: "Simulator documentation · Network: 'Proxy 10.10.1.20'", product: "Secure web gateway (generic profile)" },
  { name: "WS-PRN-01", type: "server", role: "Print server", site: "site-alex", ip: "10.20.8.70", os: "Windows Server 2016", criticality: "medium", dept: "dept-ops", stated: "Case: '10.20.8.70 (WS-PRN-01) · Print server, no EDR'" },
  { name: "WS-DES-02", type: "workstation", role: "Design workstation", site: "site-hq-cairo", ip: null, os: "Windows 10 Enterprise", criticality: "low", dept: "dept-mkt", stated: "Case: 'WS-DES-02 and WS-PRN-01 have no EDR agent'" },
  { name: "KIOSK-PRINT-1", type: "kiosk", role: "Print-shop kiosk PC", site: "site-hq-cairo", ip: null, os: "Windows 7 Embedded (end of support)", criticality: "low", dept: "dept-fac", stated: "Case: 'KIOSK-PRINT-1 · no EDR · print shop PC'" },
  // network estate (every class the prompt lists)
  { name: "RTR-HQ-01", type: "network", role: "WAN router", site: "site-hq-cairo", ip: "10.10.0.2", os: "Router OS", criticality: "critical" },
  { name: "RTR-ALX-01", type: "network", role: "WAN router", site: "site-alex", ip: "10.20.0.2", os: "Router OS", criticality: "high" },
  { name: "SW-HQ-CORE-01", type: "network", role: "Core switch", site: "site-hq-cairo", ip: "10.10.0.3", os: "Switch OS", criticality: "critical" },
  { name: "SW-HQ-CORE-02", type: "network", role: "Core switch", site: "site-hq-cairo", ip: "10.10.0.4", os: "Switch OS", criticality: "critical" },
  { name: "SW-ALX-CORE-01", type: "network", role: "Core switch", site: "site-alex", ip: "10.20.0.3", os: "Switch OS", criticality: "high" },
  { name: "SW-HQ-ACC-01", type: "network", role: "Access switch", site: "site-hq-cairo", ip: "10.10.0.11", os: "Switch OS", criticality: "medium" },
  { name: "SW-HQ-ACC-02", type: "network", role: "Access switch", site: "site-hq-cairo", ip: "10.10.0.12", os: "Switch OS", criticality: "medium" },
  { name: "WLC-HQ-01", type: "network", role: "Wireless controller", site: "site-hq-cairo", ip: "10.10.0.20", os: "Wireless OS", criticality: "high" },
  { name: "LB-DMZ-01", type: "network", role: "Load balancer", site: "site-dmz", ip: "10.30.0.10", os: "Load balancer OS", criticality: "critical" },
  { name: "WAF-DMZ-01", type: "network", role: "Web application firewall", site: "site-dmz", ip: "10.30.0.11", os: "WAF OS", criticality: "critical" },
  { name: "API-GW-01", type: "network", role: "API gateway", site: "site-dmz", ip: "10.30.0.12", os: "API gateway", criticality: "high" },
  { name: "NDR-HQ-01", type: "sensor", role: "NDR / IDS sensor (core span)", site: "site-hq-cairo", ip: "10.10.20.30", os: "Sensor OS", criticality: "high" },
  { name: "NDR-DMZ-01", type: "sensor", role: "NDR / IDS sensor (DMZ tap)", site: "site-dmz", ip: "10.30.0.30", os: "Sensor OS", criticality: "high" },
  { name: "NDR-ALX-01", type: "sensor", role: "NDR / IDS sensor (Alexandria span)", site: "site-alex", ip: "10.20.0.30", os: "Sensor OS", criticality: "medium" },
  { name: "SIEM-01", type: "server", role: "SIEM (search head + indexer)", site: "site-hq-cairo", ip: "10.10.20.10", os: "Ubuntu Server 22.04 LTS", criticality: "critical" },
  { name: "SYSLOG-01", type: "server", role: "Syslog collector", site: "site-hq-cairo", ip: "10.10.20.11", os: "Ubuntu Server 22.04 LTS", criticality: "high" },
  { name: "EDR-MGR-01", type: "server", role: "EDR management server", site: "site-hq-cairo", ip: "10.10.20.12", os: "Windows Server 2022", criticality: "critical" },
  { name: "PAM-VAULT-01", type: "server", role: "Privileged access vault", site: "site-hq-cairo", ip: "10.10.20.13", os: "Hardened appliance", criticality: "critical" },
  { name: "BADGE-CTL-01", type: "iot", role: "Badge access controller", site: "site-iot", ip: "10.70.0.10", os: "Controller firmware", criticality: "medium" },
  { name: "CAM-NVR-01", type: "iot", role: "Camera recorder (NVR)", site: "site-iot", ip: "10.70.0.20", os: "NVR firmware", criticality: "low" },
  { name: "PLC-WH-01", type: "ot", role: "Warehouse conveyor PLC", site: "site-ot", ip: "10.80.1.10", os: "PLC firmware", criticality: "high" },
  { name: "HMI-WH-01", type: "ot", role: "Warehouse HMI", site: "site-ot", ip: "10.80.1.20", os: "Windows 10 IoT", criticality: "high" },
  { name: "VDI-POOL-01", type: "vdi", role: "VDI pool (contractors)", site: "site-hq-cairo", ip: "10.10.20.40", os: "Windows 11 multi-session", criticality: "medium" },
  { name: "WS-KIOSK-ALX-01", type: "kiosk", role: "Reception kiosk", site: "site-alex", ip: "10.20.1.30", os: "Windows 11 (kiosk mode)", criticality: "low", dept: "dept-fac" },
  { name: "CI-RUNNER-01", type: "server", role: "CI runner (kubectl deployer)", site: "site-alex", ip: "10.20.1.5", os: "Ubuntu Server 22.04 LTS", criticality: "high", stated: "Simulator S35: 'system:serviceaccount:prod:deployer' calls the API from 10.20.1.5 (kubectl/1.29)" },
];
const IP_TAKEOVER: Record<string, string> = { "10.10.1.20": "PRX-HQ-01" }; // stated beats assigned
const ALIASES: Record<string, string[]> = { "VPN-GW-01": ["EDGEGATE-VPN"] };
// a stated address wins over an assigned one: the assigned host moves to a free address
const used = new Set<string>(inv.hosts.flatMap((h: any) => [h.ip, ...h.leases.map((l: any) => l.ip)]).filter(Boolean));
function freeIp(prefix: string, seed: string) {
  for (let i = 0, n = 30 + Math.floor(rnd(seed) * 180); i < 220; i++, n = n >= 249 ? 30 : n + 1) { const ip = `${prefix}.${n}`; if (!used.has(ip)) { used.add(ip); return ip; } }
  throw new Error("no free ip " + prefix);
}
for (const n of NEW_HOSTS) {
  if (hostByName.has(n.name)) continue;
  if (n.ip && !n.stated && used.has(n.ip)) n.ip = freeIp(n.ip.split(".").slice(0, 3).join("."), n.name); // planned address taken by content: next free one
  if (n.ip) used.add(n.ip);
  const h = { id: "host-" + slug(n.name), name: n.name, type: n.type, role: n.role, dept: n.dept ?? null, site: n.site, ip: n.ip, leases: [], os: n.os, primaryUser: n.primaryUser ?? null, criticality: n.criticality, src: "cmdb", ...(n.stated ? { stated: n.stated } : {}), ...(n.product ? { product: n.product } : {}) };
  inv.hosts.push(h); hostById.set(h.id, h); hostByName.set(n.name, h);
}
for (const [ip, name] of Object.entries(IP_TAKEOVER)) for (const h of inv.hosts) if (h.ip === ip && h.name !== name) {
  if (h.src !== "assigned") throw new Error(`${ip}: ${h.name} holds it with evidence (${h.src}); resolve by hand`);
  h.ip = freeIp(ip.split(".").slice(0, 3).join("."), h.name + ":moved");
  h.notes = `moved from ${ip} in Phase 3: the simulator documentation states that address is the proxy`;
}
for (const [name, al] of Object.entries(ALIASES)) { const h = hostByName.get(name); if (h) { h.aliases = al; for (const a of al) hostByName.set(a, h); } }

/* ------------------------------------------------------------------ mobile devices (MDM) from the logs */
const mobileNames = new Set<string>();
for (const r of allRows(scenarios, labEstate)) {
  if (r.table === "MDM" && !isBlank(r.row.Device)) mobileNames.add(String(r.row.Device));
  if (r.table === "SecurityEvent" && /iphone|android|ipad/i.test(String(r.row.WorkstationName ?? ""))) mobileNames.add(String(r.row.WorkstationName));
}
const mobileKey = (n: string) => n.replace(/^(iPhone|Android|iPad)-/i, "").replace(/-(iPhone|Android|iPad)$/i, "").toLowerCase() + ":" + (n.match(/iphone|android|ipad/i)?.[0].toLowerCase() ?? "");
const mobileCanon = new Map<string, string>(); // one device per user+platform: "t.saad-iPhone" (Windows logon name) is the MDM device "iPhone-t.saad"
for (const n of [...mobileNames].sort((a, b) => Number(/^(iPhone|Android|iPad)-/i.test(b)) - Number(/^(iPhone|Android|iPad)-/i.test(a)) || a.localeCompare(b))) { const k = mobileKey(n); if (!mobileCanon.has(k)) mobileCanon.set(k, n); }
for (const n of [...mobileNames].sort()) {
  if (mobileCanon.get(mobileKey(n)) !== n) continue;
  const sam = n.replace(/^(iPhone|Android|iPad)-/i, "").replace(/-(iPhone|Android|iPad)$/i, "").toLowerCase();
  const acct = acctBySam.get(sam);
  const pid = acct?.person ?? null;
  const p = pid ? person.get(pid) : null;
  if (hostByName.has(n.toUpperCase())) continue;
  const h = { id: "host-" + slug(n), name: n, type: "mobile", role: "Mobile phone (MDM-managed)", dept: p?.dept ?? null, site: p?.site ?? "site-hq-cairo", ip: null, leases: [], os: /android/i.test(n) ? "Android 15" : "iOS 18", primaryUser: null, criticality: "low", src: "cmdb", stated: `named in MDM / sign-in logs as ${n}`, mobileOwner: pid };
  const aliases = [...mobileNames].filter(x => x !== n && mobileKey(x) === mobileKey(n));
  if (aliases.length) (h as any).aliases = aliases;
  inv.hosts.push(h); hostById.set(h.id, h); hostByName.set(n.toUpperCase(), h); for (const a of aliases) hostByName.set(a.toUpperCase(), h);
}
// the phone that logged on to DC-01 from 10.10.3.200 as "t.saad-iPhone" (S15) keeps that Wi-Fi address as a lease
{ const ph = hostByName.get("T.SAAD-IPHONE"); if (ph && !ph.leases.length) ph.leases.push({ ip: "10.10.3.200", seenIn: ["scenario-s15"] }); }

// the legacy DC kept for one line-of-business app (exception exc-2027-004 below)
{ const dc = hostByName.get("DC-0410"); if (dc) { dc.os = "Windows Server 2012 R2"; dc.notes = "legacy 2012 R2 DC kept for one line-of-business app until migration MIG-17"; } }

/* applications and the hosts they run on (by name); a host that runs an application supports that service */
const APP_DEFS: { id: string; name: string; service: string; runsOn: string[]; dataStores: string[] }[] = [
  { id: "app-erp", name: "ERP application", service: "svc-erp", runsOn: ["SRV-APP-01", "SRV-ERP-01"], dataStores: ["ds-erpdb"] },
  { id: "app-portal", name: "Customer portal (web + API)", service: "svc-portal", runsOn: ["LNX-WEB-01", "LNX-WEB-02", "API-GW-01", "LB-DMZ-01"], dataStores: ["ds-portaldb", "ds-s3-portal-assets"] },
  { id: "app-payroll", name: "Payroll application", service: "svc-payroll", runsOn: ["SRV-PAY-01"], dataStores: ["ds-hrdb"] },
  { id: "app-hr", name: "HR application (on-prem front end)", service: "svc-payroll", runsOn: ["SRV-HR-01"], dataStores: ["ds-hrdb"] },
  { id: "app-ad", name: "Active Directory Domain Services", service: "svc-identity", runsOn: ["DC-01", "DC-02"], dataStores: [] },
  { id: "app-entra-connect", name: "Directory sync (Entra Connect)", service: "svc-identity", runsOn: ["SRV-AADC-01"], dataStores: [] },
  { id: "app-file-services", name: "File services", service: "svc-files", runsOn: ["SRV-FILE-01"], dataStores: ["ds-share-finance", "ds-share-hr", "ds-share-legal", "ds-share-engineering", "ds-share-public"] },
  { id: "app-backup", name: "Backup & recovery", service: "svc-backup", runsOn: ["SRV-BKP-01"], dataStores: ["ds-s3-backups"] },
  { id: "app-mail", name: "Email (Exchange Online + mail gateway)", service: "svc-mail", runsOn: ["MAIL-GW"], dataStores: ["ds-sharepoint-intranet"] },
  { id: "app-ci", name: "Build & release pipeline", service: "svc-build", runsOn: ["LNX-BUILD-01", "CI-RUNNER-01"], dataStores: ["ds-repo-corp-app"] },
  { id: "app-wms", name: "Warehouse management & dispatch", service: "svc-wms", runsOn: ["OPS-SRV-10", "HMI-WH-01"], dataStores: ["ds-erpdb"] },
  { id: "app-reporting", name: "Reporting / BI", service: "svc-erp", runsOn: ["APP-REPORT-02", "SRV-BI-04"], dataStores: ["ds-bi-warehouse"] },
  { id: "app-siem", name: "SIEM", service: "svc-secops", runsOn: ["SIEM-01", "SYSLOG-01", "SRV-WEC-01"], dataStores: [] },
  { id: "app-edr", name: "EDR platform", service: "svc-secops", runsOn: ["EDR-MGR-01"], dataStores: [] },
  { id: "app-vuln-scanning", name: "Vulnerability scanning", service: "svc-secops", runsOn: ["SRV-SCAN-01", "SRV-VULN-01"], dataStores: [] },
  { id: "app-remote-access", name: "Remote access VPN (EdgeGate)", service: "svc-network", runsOn: ["VPN-GW-01"], dataStores: [] },
  { id: "app-java-partner", name: "Partner Java app (DMZ)", service: "svc-portal", runsOn: ["APP-JV-03"], dataStores: [] },
];
const APP_SERVICE = new Map<string, string>(APP_DEFS.flatMap(a => a.runsOn.map(n => [n, a.service] as [string, string])));
const DS_SERVICE: Record<string, string> = { "SRV-DB-02": "svc-payroll" }; // HRDB

/* ------------------------------------------------------------------ classification of every host */
function hostClass(h: any): { cls: string; sub: string } {
  const r = (h.role ?? "").toLowerCase(), n = h.name.toUpperCase();
  if (h.type === "mobile") return { cls: "endpoint", sub: "mobile" };
  if (h.type === "vdi") return { cls: "endpoint", sub: "vdi" };
  if (h.type === "kiosk" || /KIOSK/.test(n)) return { cls: "endpoint", sub: "kiosk" };
  if (h.type === "laptop") return { cls: "endpoint", sub: "laptop" };
  if (h.type === "workstation") return { cls: r.includes("lab") ? "lab" : "endpoint", sub: r.includes("privileged") ? "paw" : r.includes("lab") ? "lab-machine" : "workstation" };
  if (h.type === "printer") return { cls: "endpoint", sub: "printer" };
  if (h.type === "iot") return { cls: "iot", sub: slug(h.role) };
  if (h.type === "ot") return { cls: "ot", sub: slug(h.role) };
  if (h.type === "sensor") return { cls: "security", sub: "ndr-sensor" };
  if (h.type === "network" || /^VPN/.test(n)) return { cls: "network", sub: /^VPN/.test(n) ? "vpn" : r.includes("firewall") ? "firewall" : r.includes("proxy") ? "proxy" : slug(h.role) };
  if (h.type === "cloud-vm") return { cls: "cloud", sub: "vm" };
  if (h.type === "container-node" || /^K8S/.test(n)) return { cls: "server", sub: "k8s-node" };
  if (h.type === "hypervisor") return { cls: "server", sub: "hypervisor" };
  if (h.type === "domain-controller") return { cls: "server", sub: "domain-controller" };
  if (/^LAB-/.test(n)) return { cls: "lab", sub: "lab-server" };
  if (/siem|syslog|edr|scanner|vault/.test(r)) return { cls: "security", sub: slug(h.role) };
  if (h.type === "server") return { cls: "server", sub: slug(h.role) };
  return { cls: "endpoint", sub: "other-device" };
}
const SERVICE_BY_ROLE: [RegExp, string][] = [
  [/domain controller|aadc|^dc|srv-dc-|lnx-auth/i, "svc-identity"], [/dast/i, "svc-secops"], [/file server|^fs/i, "svc-files"], [/backup|bkp/i, "svc-backup"], [/mail/i, "svc-mail"],
  [/web server|portal|lnx-web|srv-web|^web-/i, "svc-portal"], [/build|ci runner|bld/i, "svc-build"], [/erp|srv-app-01|srv-sql-01/i, "svc-erp"],
  [/pay|hr application/i, "svc-payroll"], [/print|printer/i, "svc-workplace"], [/siem|syslog|edr|scanner|vault|sensor|wec|audit|mon-|monitor/i, "svc-secops"],
  [/firewall|router|switch|wireless|load balancer|waf|proxy|vpn|api gateway/i, "svc-network"], [/cloud vm|k8s|kubernetes/i, "svc-cloud"],
  [/badge|camera|plc|hmi/i, "svc-facilities"], [/sccm|rmm|jump|remote desktop|hypervisor/i, "svc-identity"],
];
function hostService(h: any, cls: string): string {
  for (const s of biz.services) if ((s.dependsOn ?? []).includes(h.id)) return s.id;
  if (APP_SERVICE.has(h.name)) return APP_SERVICE.get(h.name)!;
  if (DS_SERVICE[h.name]) return DS_SERVICE[h.name];
  if (cls === "endpoint" || cls === "lab") return cls === "lab" ? "svc-secops" : "svc-workplace";
  const key = `${h.role} ${h.name}`;
  for (const [re, svc] of SERVICE_BY_ROLE) if (re.test(key)) return svc;
  if (/^OPS|WH|INV/i.test(h.name)) return "svc-wms";
  if (/REPORT|BI/i.test(h.name)) return "svc-erp";
  return cls === "server" ? "svc-internal-apps" : "svc-workplace";
}
const deptHead = new Map<string, string>(org.departments.map((d: any) => [d.id, d.head]));
const svcOwner = new Map<string, string>(biz.services.map((s: any) => [s.id, s.owner]));
const CONF_DEPTS = new Set(["dept-fin", "dept-hr", "dept-leg", "dept-exe"]);
const CLASSIFICATION: Record<string, string> = { "svc-identity": "Restricted", "svc-payroll": "Restricted", "svc-backup": "Restricted", "svc-erp": "Confidential", "svc-files": "Confidential", "svc-portal": "Confidential", "svc-mail": "Confidential", "svc-secops": "Confidential", "svc-build": "Internal", "svc-wms": "Internal", "svc-network": "Internal", "svc-cloud": "Confidential", "svc-workplace": "Internal", "svc-facilities": "Internal", "svc-internal-apps": "Confidential" };

// EDR / patch / encryption facts stated in the content
const NO_EDR = new Set(["WS-DES-02", "WS-PRN-01", "KIOSK-PRINT-1", "LAB-PC-3"]);
const EOL_OS = /Windows 7|Windows Server 2012|Windows Server 2008/; // vendor support ended

const sw: any[] = [];
const swId = (name: string, version: string) => "sw-" + slug(`${name} ${version}`);
const swAdd = (name: string, vendor: string, version: string, kind: string, eol?: string) => { const id = swId(name, version); if (!sw.some(s => s.id === id)) sw.push({ id, name, vendor, version, kind, ...(eol ? { eol } : {}) }); return id; };
const OS_SW: Record<string, string> = {};
const osSw = (os: string) => OS_SW[os] ??= swAdd(os, /Windows/.test(os) ? "Microsoft" : /Ubuntu/.test(os) ? "Canonical" : /iOS/.test(os) ? "Apple" : /Android/.test(os) ? "Google" : "Vendor firmware", "—", "os", EOL_OS.test(os) ? "2020-01-14" : undefined);
// application software (versions chosen so the CVE catalogue below is accurate about which are affected)
const S = {
  m365: swAdd("Microsoft 365 Apps", "Microsoft", "2402 (current channel)", "app"),
  outlook2016: swAdd("Outlook 2016 (MSI)", "Microsoft", "16.0.5378 (pre-March-2023)", "app"),
  chrome: swAdd("Google Chrome", "Google", "131", "app"),
  reader: swAdd("Adobe Acrobat Reader", "Adobe", "24.001", "app"),
  winrarOld: swAdd("WinRAR", "RARLAB", "6.22", "app"),
  winrar: swAdd("WinRAR", "RARLAB", "7.01", "app"),
  sevenzip: swAdd("7-Zip", "Igor Pavlov", "24.08", "app"),
  teams: swAdd("Microsoft Teams", "Microsoft", "24", "app"),
  edrAgent: swAdd("EDR agent (generic profile)", "—", "7.4.2", "agent"),
  edrOld: swAdd("EDR agent (generic profile)", "—", "6.9.0", "agent"),
  sysmon: swAdd("Sysmon", "Microsoft", "15.15", "agent"),
  vscode: swAdd("Visual Studio Code", "Microsoft", "1.95", "app"),
  git: swAdd("Git", "Git project", "2.47", "app"),
  docker: swAdd("Docker Engine", "Docker", "27.3", "runtime"),
  python: swAdd("Python", "PSF", "3.11", "runtime"),
  java8: swAdd("Java runtime", "Oracle/OpenJDK", "8u381", "runtime"),
  sql2019: swAdd("SQL Server", "Microsoft", "2019 CU25", "app"),
  iis: swAdd("IIS", "Microsoft", "10.0", "app"),
  spooler: swAdd("Windows Print Spooler", "Microsoft", "unpatched (pre-July-2021)", "component"),
  netlogonOld: swAdd("Netlogon (Windows Server 2012 R2)", "Microsoft", "unpatched (pre-August-2020)", "component"),
  apache2449: swAdd("Apache HTTP Server", "Apache", "2.4.49", "app"),
  apache: swAdd("Apache HTTP Server", "Apache", "2.4.62", "app"),
  nginxOld: swAdd("nginx", "F5/nginx", "1.25.2", "app"),
  nginx: swAdd("nginx", "F5/nginx", "1.27.2", "app"),
  opensshOld: swAdd("OpenSSH", "OpenBSD", "8.9p1 (unpatched distro build)", "app"),
  openssh: swAdd("OpenSSH", "OpenBSD", "9.8p1", "app"),
  openssl101: swAdd("OpenSSL", "OpenSSL", "1.0.1f", "lib"),
  polkitOld: swAdd("polkit (pkexec)", "freedesktop", "0.105 (pre-January-2022)", "component"),
  kernel515: swAdd("Linux kernel", "kernel.org", "5.15.0 (pre-5.16.11 fix)", "os-component"),
  log4j214: swAdd("Apache Log4j", "Apache", "2.14.1", "lib"),
  log4j: swAdd("Apache Log4j", "Apache", "2.24.1", "lib"),
  spring535: swAdd("Spring Framework", "VMware/Spring", "5.3.17", "lib"),
  jenkins: swAdd("Jenkins", "Jenkins project", "2.479 LTS", "app"),
  kubectl: swAdd("kubectl", "CNCF", "1.29", "app"),
  backup: swAdd("Backup server software (generic)", "—", "12.1", "app"),
  rds: swAdd("Remote Desktop Services", "Microsoft", "Windows Server 2022", "component"),
  rdp7: swAdd("Remote Desktop Protocol (Windows 7)", "Microsoft", "unpatched (pre-May-2019)", "component"),
  msdt: swAdd("Microsoft Support Diagnostic Tool", "Microsoft", "unpatched (pre-June-2022)", "component"),
};

/* onboarded = policy expectation minus real-world gaps: stated ones, end-of-support OS, and a few deterministic ones */
const LOG_GAPS: Record<string, string[]> = { "KIOSK-PRINT-1": ["ls-winsec", "ls-sysmon", "ls-av", "ls-dlp"], "WS-DES-02": ["ls-av", "ls-dlp"], "WS-PRN-01": ["ls-av", "ls-sysmon"], "CAM-NVR-01": ["ls-syslog-net"], "PLC-WH-01": ["ls-syslog-net"], "HMI-WH-01": ["ls-syslog-net"] };
// sources a host demonstrably sends (it produced rows of them): a gap may never contradict the logs
const COL_REPORTERS: Record<string, [string, string]> = { Prefetch: ["Computer", "ls-prefetch"], Amcache: ["Computer", "ls-amcache"], MFT: ["Computer", "ls-mft"], UsnJournal: ["Computer", "ls-usn"], SRUM: ["Computer", "ls-srum"], Autoruns: ["Computer", "ls-autoruns"], DcSecurity: ["Computer", "ls-dcsec"], IIS: ["Computer", "ls-iis"], SecurityEvent: ["Computer", "ls-winsec"], Sysmon: ["Computer", "ls-sysmon"], AVEvents: ["Computer", "ls-av"], DLP: ["Host", "ls-dlp"], LinuxAuth: ["Computer", "ls-linuxauth"], Auditd: ["Computer", "ls-auditd"], WebAccess: ["Computer", "ls-web"], DbAudit: ["Server", "ls-db"] };
const sends = new Map<string, Set<string>>();
{ const m = hostByName.get("SRV-MON-01"); if (m) sends.set(m.id, new Set(["ls-zeek-conn", "ls-zeek-dns", "ls-zeek-ssl"])); } // the Zeek sensor
for (const r of allRows(scenarios, labEstate)) { const cr = COL_REPORTERS[r.table]; if (!cr) continue; const h = hostByName.get(String(r.row[cr[0]] ?? "").toUpperCase()); if (h) (sends.get(h.id) ?? sends.set(h.id, new Set()).get(h.id)!).add(cr[1]); }
const onboarded = (h: any, cls: string, sub: string): string[] => [...new Set([...expectedLogs(cls, sub, h.os), ...(sends.get(h.id) ?? [])])].filter(l => {
  if (sends.get(h.id)?.has(l)) return true;
  if (LOG_GAPS[h.name]?.includes(l)) return false;
  if (h.edr?.status === "missing" && l === "ls-av") return false;
  if (l === "ls-dlp" && rnd(h.id + "dlp") < 0.04) return false;        // DLP agent not yet rolled out
  if (l === "ls-sysmon" && cls === "server" && rnd(h.id + "sysmon") < 0.05) return false; // Sysmon missing on a few servers
  if (l === "ls-syslog-net" && sub.includes("switch") && rnd(h.id + "sys") < 0.5) return false; // access switches not forwarding
  return true;
});

for (const h of inv.hosts) {
  const { cls, sub } = hostClass(h);
  const service = hostService(h, cls);
  const owner = h.mobileOwner ?? (cls === "endpoint" && h.primaryUser ? h.primaryUser : cls === "endpoint" && h.dept ? deptHead.get(h.dept) : cls === "network" ? pick(h.id + "own", NET_ENG) : cls === "security" || cls === "lab" ? SOC_LEAD : cls === "cloud" ? CLOUD_ENG : svcOwner.get(service) ?? IT_HEAD) ?? IT_HEAD;
  delete h.mobileOwner;
  if (cls === "endpoint" && sub === "mobile") h.assignedTo = owner; // a phone is not a person's primary device
  h.class = cls; h.sub = sub; h.owner = owner; h.service = service;
  const tier = svcTier.get(service) ?? 2;
  if (h.src === "cmdb" || !h.criticality) h.criticality = h.criticality ?? (["critical", "high", "medium", "low"][tier] ?? "medium");
  h.classification = cls === "endpoint" ? (h.dept && CONF_DEPTS.has(h.dept) ? "Confidential" : "Internal") : cls === "lab" ? "Internal" : CLASSIFICATION[service] ?? "Internal";
  h.environment = cls === "lab" || /TRAIN|LAB/.test(h.name) ? "lab" : /DEMO|TEST|DAST|STG|STAGING/.test(h.name) ? "test" : cls === "endpoint" ? "corporate" : "production";
  h.lifecycle = /Windows 7|2012|2016/.test(h.os) || h.site === "site-legacy-dc" || /MIG|LEGACY|OLD/.test(h.name) ? "retiring" : /-0\d{3}$|-\d{3,4}$/.test(h.name) && rnd(h.id + "lc") < 0.08 ? "maintenance" : "in-service";
  const sn = h.ip ? subnetOf(h.ip) : undefined;
  h.zone = sn ? sn.id : h.site;
  h.exposure = h.site === "site-dmz" || ["VPN-GW-01", "PRX-HQ-01", "EDGE-FW-01", "FW-EDGE", "MAIL-GW", "API-GW-01", "LB-DMZ-01", "WAF-DMZ-01"].includes(h.name) ? "internet" : h.site === "site-partners" || /vpn/.test(sub) ? "partner" : cls === "lab" || h.site === "site-lab" || cls === "ot" ? "isolated" : "internal";
  h.tags = [cls, sub, ...(h.dept ? [h.dept.replace("dept-", "")] : []), ...(h.exposure === "internet" ? ["internet-facing"] : []), ...(h.stated ? ["content-stated"] : [])];
  /* endpoint & server security state */
  const winish = /Windows/.test(h.os), lnx = /Ubuntu|Linux|RHEL/.test(h.os);
  const agentable = (winish || lnx) && !["printer", "mobile"].includes(sub) && !["network", "iot", "ot"].includes(cls) && sub !== "ndr-sensor";
  const r = rnd(h.id + "edr");
  h.edr = !agentable ? { status: "not-supported" } : NO_EDR.has(h.name) || /Windows 7/.test(h.os) ? { status: "missing", src: NO_EDR.has(h.name) ? "stated" : "assigned" } : r < 0.06 ? { status: "degraded", agent: S.edrOld, reason: pick(h.id + "why", ["agent outdated (6.9)", "no check-in for 9 days", "sensor in safe mode after update"]) } : { status: "healthy", agent: S.edrAgent };
  const pr = rnd(h.id + "patch");
  h.patch = cls === "network" || cls === "iot" || cls === "ot" || sub === "printer" ? { status: pr < 0.25 ? "behind" : "current", level: pr < 0.25 ? "firmware 2 releases behind" : "latest vendor release", ring: "manual (change window)" }
    : EOL_OS.test(h.os) ? { status: "critical-behind", level: "no vendor updates (end of support)", missing: 40, ring: "none" }
    : { status: pr < 0.08 ? "critical-behind" : pr < 0.28 ? "behind" : "current", level: pr < 0.08 ? "2026-12" : pr < 0.28 ? "2027-02" : "2027-03", missing: pr < 0.08 ? 9 : pr < 0.28 ? 3 : 0, ring: cls === "endpoint" ? pick(h.id + "ring", ["ring 1 (pilot)", "ring 2 (broad)", "ring 2 (broad)", "ring 2 (broad)"]) : "monthly patch window (calendar cal-patch)" };
  h.encryption = ["laptop", "workstation", "paw", "kiosk", "vdi"].includes(sub) ? (sub === "laptop" ? "BitLocker (TPM+PIN)" : EOL_OS.test(h.os) || rnd(h.id + "enc") < 0.07 ? "none" : "BitLocker (TPM)") : sub === "mobile" ? "device encryption (MDM enforced)" : cls === "server" || cls === "security" ? (lnx ? "LUKS (data volumes)" : "BitLocker (data volumes)") : "n/a";
  h.lastSeen = new Date(Date.parse(CLOCK) - Math.floor(rnd(h.id + "seen") * (h.edr.status === "degraded" ? 9 : 1.5) * 864e5)).toISOString().replace(/\.\d+Z$/, "Z");
  // installed software (SBOM)
  const soft = [osSw(h.os)];
  if (winish && ["endpoint", "lab"].includes(cls) && !["printer", "kiosk"].includes(sub)) { soft.push(S.m365, S.chrome, S.reader, S.teams, rnd(h.id + "rar") < 0.1 ? S.winrarOld : rnd(h.id + "zip") < 0.5 ? S.winrar : S.sevenzip); if (h.dept === "dept-eng") soft.push(S.vscode, S.git, S.python, S.docker); if (rnd(h.id + "olk") < 0.05) soft.push(S.outlook2016); if (h.patch.status === "critical-behind") soft.push(S.msdt); }
  if (agentable && h.edr.status !== "missing") soft.push(h.edr.agent ?? S.edrAgent);
  if (winish && agentable) soft.push(S.sysmon);
  if (cls === "server" || cls === "security") {
    if (winish && /SQL|DB/.test(h.name)) soft.push(S.sql2019);
    if (winish && /WEB|IIS|APP/.test(h.name)) soft.push(S.iis);
    if (/RDS|JUMP/.test(h.name) && winish) soft.push(S.rds);
    if (/BKP|BACKUP/.test(h.name)) soft.push(S.backup);
    if (lnx) soft.push(S.openssh);
    if (/BUILD|BLD/.test(h.name)) soft.push(S.jenkins, S.git, S.docker, S.java8);
    if (h.name === "CI-RUNNER-01") soft.push(S.kubectl, S.docker);
  }
  if (sub === "print-server") soft.push(S.spooler);
  if (/^LNX-WEB/.test(h.name) || /linux web/i.test(h.role)) soft.push(S.apache);
  if (/^SRV-WEB/.test(h.name) || /^WEB-/.test(h.name)) soft.push(S.nginx);
  if (sub === "kiosk" && EOL_OS.test(h.os)) soft.push(S.rdp7);
  h.software = [...new Set(soft)];
  h.backup = cls === "server" || cls === "security" ? (rnd(h.id + "bkp") < 0.07 && tier > 0 && sub !== "domain-controller" ? { covered: false, reason: "not in any backup job" } : { covered: true, policy: tier <= 0 ? "daily + immutable copy (30d)" : tier === 1 ? "daily (30d)" : "weekly (90d)", lastSuccess: day(CLOCK, -Math.floor(rnd(h.id + "bk") * 2)) }) : undefined;
  if (!h.backup) delete h.backup;
  h.logs = onboarded(h, cls, sub);
}

/* vulnerable versions placed on specific hosts (each one a real CVE that matches the asset's story) */
const VULN_PLACEMENT: [string, keyof typeof S, string][] = [
  ["APP-JV-03", "spring535", "Java app in the DMZ built on Spring Framework 5.3.17"],
  ["APP-REPORT-02", "log4j214", "reporting app ships Log4j 2.14.1"],
  ["LNX-0101", "openssl101", "legacy appliance-style Linux build with OpenSSL 1.0.1f"],
  ["LNX-0233", "opensshOld", "distro OpenSSH build without the 2024 fix"],
  ["LNX-0505", "opensshOld", "distro OpenSSH build without the 2024 fix"],
  ["LNX-AUTH-04", "opensshOld", "distro OpenSSH build without the 2024 fix"],
  ["LNX-BUILD-01", "polkitOld", "pkexec not updated since 2021"],
  ["K8S-NODE-02", "kernel515", "node image kernel 5.15 before the Dirty Pipe fix"],
  ["SRV-WEB-03", "nginxOld", "nginx 1.25.2 (HTTP/2 enabled)"],
  ["WEB-01", "apache2449", "Apache 2.4.49 on an old marketing site"],
  ["DC-0410", "netlogonOld", "legacy 2012 R2 DC awaiting decommission"],
];
for (const [name, k, why] of VULN_PLACEMENT) { const h = hostByName.get(name); if (!h) throw new Error("vuln placement: no host " + name); if (!h.software.includes(S[k])) h.software.push(S[k]); h.vulnNote = why; }

/* ------------------------------------------------------------------ CVE catalogue (real IDs; scores as published by NVD, CVSS v3.x base) */
const CVES = [
  { cve: "CVE-2021-44228", title: "Apache Log4j2 JNDI lookup remote code execution (Log4Shell)", affects: [S.log4j214], cvss: 10.0, kev: true, published: "2021-12-10" },
  { cve: "CVE-2020-1472", title: "Netlogon elevation of privilege (Zerologon)", affects: [S.netlogonOld], cvss: 10.0, kev: true, published: "2020-08-17" },
  { cve: "CVE-2021-34527", title: "Windows Print Spooler remote code execution (PrintNightmare)", affects: [S.spooler], cvss: 8.8, kev: true, published: "2021-07-02" },
  { cve: "CVE-2023-23397", title: "Microsoft Outlook elevation of privilege (NTLM hash leak via reminder sound path)", affects: [S.outlook2016], cvss: 9.8, kev: true, published: "2023-03-14" },
  { cve: "CVE-2022-30190", title: "Microsoft Support Diagnostic Tool remote code execution (Follina)", affects: [S.msdt], cvss: 7.8, kev: true, published: "2022-06-01" },
  { cve: "CVE-2023-38831", title: "WinRAR code execution when opening a crafted archive", affects: [S.winrarOld], cvss: 7.8, kev: true, published: "2023-08-23" },
  { cve: "CVE-2019-0708", title: "Remote Desktop Services remote code execution (BlueKeep)", affects: [S.rdp7], cvss: 9.8, kev: true, published: "2019-05-16" },
  { cve: "CVE-2022-22965", title: "Spring Framework remote code execution via data binding (Spring4Shell)", affects: [S.spring535], cvss: 9.8, kev: true, published: "2022-04-01" },
  { cve: "CVE-2014-0160", title: "OpenSSL TLS heartbeat information disclosure (Heartbleed)", affects: [S.openssl101], cvss: 7.5, kev: true, published: "2014-04-07" },
  { cve: "CVE-2024-6387", title: "OpenSSH server signal-handler race condition (regreSSHion)", affects: [S.opensshOld], cvss: 8.1, kev: false, published: "2024-07-01", kevNote: "a secondary source reports a CISA KEV addition on 2026-02-25; not confirmed against cisa.gov, so recorded as not-KEV (docs/open-questions.md)" },
  { cve: "CVE-2021-4034", title: "polkit pkexec local privilege escalation (PwnKit)", affects: [S.polkitOld], cvss: 7.8, kev: true, published: "2022-01-28" },
  { cve: "CVE-2022-0847", title: "Linux kernel pipe buffer flag overwrite (Dirty Pipe)", affects: [S.kernel515], cvss: 7.8, kev: true, published: "2022-03-10" },
  { cve: "CVE-2023-44487", title: "HTTP/2 rapid reset denial of service", affects: [S.nginxOld], cvss: 7.5, kev: true, published: "2023-10-10" },
  { cve: "CVE-2021-41773", title: "Apache HTTP Server 2.4.49 path traversal", affects: [S.apache2449], cvss: 7.5, kev: true, published: "2021-10-05" },
].map(c => ({ id: "cve-" + c.cve.toLowerCase().replace(/^cve-/, ""), ...c, severityNote: "CVSS and KEV status as published (NVD, CISA KEV); verify on nvd.nist.gov before teaching from the number" }));

/* findings: every host that carries an affected version */
const sev = (cvss: number) => (cvss >= 9 ? "critical" : cvss >= 7 ? "high" : cvss >= 4 ? "medium" : "low");
const POLICY = { slaDays: { critical: 15, high: 30, medium: 90, low: 180 }, edrTarget: 0.98, patchTarget: 0.95, backupTarget: 1.0 };
const findings: any[] = [];
for (const h of inv.hosts) for (const c of CVES) if (c.affects.some(a => h.software.includes(a))) {
  const first = day(CLOCK, -Math.floor(5 + rnd(h.id + c.cve) * 80));
  const s = sev(c.cvss);
  findings.push({ id: `vf-${slug(h.name)}-${c.cve.toLowerCase()}`, asset: h.id, vulnerability: c.id, software: c.affects.find(a => h.software.includes(a)), severity: s, firstSeen: first, dueBy: day(first, POLICY.slaDays[s as "critical"]), status: "open", src: "scan" });
}
// configuration findings (no CVE): one per class, owned like any finding
const CONFIG_FINDINGS = [
  { asset: "VPN-GW-01", check: "TLS 1.0/1.1 enabled on the VPN portal", severity: "medium" },
  { asset: "PRN-HR-02", check: "Default SNMP community string 'public'", severity: "medium" },
  { asset: "SW-HQ-ACC-02", check: "Telnet management enabled", severity: "high" },
  { asset: "SRV-FTP-01", check: "Anonymous FTP login allowed", severity: "high" },
  { asset: "CAM-NVR-01", check: "Default administrator password unchanged", severity: "critical" },
];
for (const f of CONFIG_FINDINGS) { const h = hostByName.get(f.asset); if (!h) throw new Error("config finding: no host " + f.asset); const first = day(CLOCK, -Math.floor(10 + rnd(f.asset) * 50)); findings.push({ id: `vf-${slug(f.asset)}-${slug(f.check).slice(0, 30)}`, asset: h.id, check: f.check, severity: f.severity, firstSeen: first, dueBy: day(first, POLICY.slaDays[f.severity as "critical"]), status: "open", src: "scan" }); }
// a few fixed findings (history) and one approved exception with expiry
for (const f of findings) if (rnd(f.id + "fix") < 0.25 && !/dc-0410|cam-nvr/.test(f.id)) { f.status = "fixed"; f.fixedAt = day(f.firstSeen, 3 + Math.floor(rnd(f.id) * 12)); }
const exceptions = [
  { id: "exc-2027-004", findings: findings.filter(f => f.asset === "host-dc-0410").map(f => f.id), reason: "Legacy DC hosts a line-of-business app that cannot leave 2012 R2 until migration MIG-17; isolated by firewall rule, monitored by Netlogon detections.", approver: CISO, requester: IT_HEAD, approved: day(CLOCK, -40), expires: day(CLOCK, 50), compensating: ["Netlogon secure-channel enforcement", "host isolated to DC VLAN", "detection: Zerologon-style Netlogon password reset"], risk: "risk-identity" },
  { id: "exc-2027-009", findings: findings.filter(f => f.asset === hostByName.get("KIOSK-PRINT-1")?.id).map(f => f.id), reason: "Print-shop kiosk vendor software supports Windows 7 only; replacement ordered (PR-2318).", approver: CISO, requester: "per-a-hamed", approved: day(CLOCK, -20), expires: day(CLOCK, 25), compensating: ["no domain logon", "outbound blocked except print vendor", "USB storage disabled"], risk: null },
];
for (const e of exceptions) for (const id of e.findings) { const f = findings.find(x => x.id === id); if (f && f.status === "open") { f.status = "exception"; f.exception = e.id; } }
// scan history: weekly credentialed scans by the scanner (S21: "scan runs from SRV-SCAN-01 every Wednesday 11:00")
const scans = Array.from({ length: 8 }, (_, i) => {
  const at = day("2027-04-07", -7 * i) + "T11:00:00Z";
  const open = findings.filter(f => f.firstSeen <= at.slice(0, 10) && (!f.fixedAt || f.fixedAt > at.slice(0, 10)));
  const c = (s: string) => open.filter(f => f.severity === s).length;
  return { id: `scan-${at.slice(0, 10)}`, scanner: hostByName.get("SRV-SCAN-01")?.id, at, scope: "all internal subnets + DMZ (credentialed where agents allow)", credentialed: true, assets: inv.hosts.filter((h: any) => h.ip).length, findings: { critical: c("critical"), high: c("high"), medium: c("medium"), low: c("low") } };
}).reverse();

/* ------------------------------------------------------------------ cloud, SaaS, identity, data, applications */
const A = (owner: string, service: string, criticality: string, classification: string, environment: string, zone: string, tags: string[], lifecycle = "in-service") => ({ owner, service, criticality, classification, environment, lifecycle, zone, tags });
const cloud = [
  { id: "cld-entra-tenant", kind: "identity tenant", name: "Entra ID tenant corp.example", parent: null, region: "global", ...A(IT_HEAD, "svc-identity", "critical", "Restricted", "production", "site-cloud-aws", ["identity", "sso", "stated"]), stated: "Simulator documentation · Estate: 'Microsoft Entra ID tenant corp.example'" },
  { id: "cld-m365-tenant", kind: "SaaS tenant", name: "Microsoft 365 tenant (Exchange Online, SharePoint, Teams)", parent: "cld-entra-tenant", region: "EU", ...A(IT_HEAD, "svc-mail", "critical", "Confidential", "production", "site-cloud-aws", ["email", "collaboration"]) },
  { id: "cld-aws-111122223333", kind: "cloud account", name: "AWS account 111122223333", parent: null, region: "eu-central-1", ...A(CLOUD_ENG, "svc-cloud", "critical", "Confidential", "production", "site-cloud-aws", ["aws", "stated"]), stated: "Simulator documentation · Estate: 'AWS account 111122223333 (eu-central-1 only)'" },
  { id: "cld-aws-vpc-prod", kind: "VPC / resource group", name: "vpc-prod (10.40.0.0/16)", parent: "cld-aws-111122223333", region: "eu-central-1", ...A(CLOUD_ENG, "svc-cloud", "high", "Confidential", "production", "net-10-40-0-0-16", ["network"]) },
  { id: "cld-aws-kms-prod", kind: "key vault / KMS", name: "KMS keys (prod)", parent: "cld-aws-111122223333", region: "eu-central-1", ...A(CLOUD_ENG, "svc-cloud", "critical", "Restricted", "production", "net-10-40-0-0-16", ["keys"]) },
  { id: "cld-aws-iam-dev-sandbox", kind: "IAM user", name: "dev-sandbox", parent: "cld-aws-111122223333", region: "global", ...A(ENG_HEAD, "svc-cloud", "medium", "Internal", "test", "site-cloud-aws", ["iam", "long-lived-key"]) },
  { id: "cld-aws-iam-ci-deployer", kind: "IAM user", name: "ci-deployer", parent: "cld-aws-111122223333", region: "global", ...A(ENG_HEAD, "svc-build", "high", "Confidential", "production", "site-cloud-aws", ["iam", "ci"]) },
  { id: "cld-aws-iam-svc-backup2", kind: "IAM user", name: "svc-backup2", parent: "cld-aws-111122223333", region: "global", ...A(IT_HEAD, "svc-backup", "high", "Restricted", "production", "site-cloud-aws", ["iam", "backup"]) },
  { id: "cld-aws-iam-breakglass-01", kind: "IAM user", name: "breakglass-01", parent: "cld-aws-111122223333", region: "global", ...A(CISO, "svc-cloud", "critical", "Restricted", "production", "site-cloud-aws", ["iam", "break-glass"]) },
  { id: "cld-aws-role-admin", kind: "IAM role", name: "OrgAdmin (assumed via SSO)", parent: "cld-aws-111122223333", region: "global", ...A(CLOUD_ENG, "svc-cloud", "critical", "Restricted", "production", "site-cloud-aws", ["iam", "privileged"]) },
  { id: "cld-k8s-cluster-a", kind: "Kubernetes cluster", name: "cluster A (prod, pods 10.42.0.0/16)", parent: "cld-aws-111122223333", region: "eu-central-1", ...A(CLOUD_ENG, "svc-portal", "critical", "Confidential", "production", "net-10-42-0-0-16", ["kubernetes"]) },
  { id: "cld-k8s-cluster-b", kind: "Kubernetes cluster", name: "cluster B (staging, pods 10.244.0.0/16)", parent: "cld-aws-111122223333", region: "eu-central-1", ...A(CLOUD_ENG, "svc-build", "medium", "Internal", "test", "net-10-244-0-0-16", ["kubernetes"]) },
  { id: "cld-k8s-ns-prod", kind: "Kubernetes namespace", name: "prod (cluster A)", parent: "cld-k8s-cluster-a", region: "eu-central-1", ...A(CLOUD_ENG, "svc-portal", "critical", "Confidential", "production", "net-10-42-0-0-16", ["kubernetes", "stated"]) },
  { id: "cld-k8s-sa-prod-deployer", kind: "Kubernetes service account", name: "prod/deployer", principal: "system:serviceaccount:prod:deployer", parent: "cld-k8s-ns-prod", region: "eu-central-1", ...A(ENG_HEAD, "svc-build", "high", "Confidential", "production", "net-10-42-0-0-16", ["kubernetes", "workload-identity", "stated"]), stated: "KubeAudit rows (S35)" },
  { id: "cld-sp-expense-sync", kind: "service principal / app registration", name: "Expense-Sync", parent: "cld-entra-tenant", region: "global", ...A("per-a-nabil", "svc-erp", "medium", "Confidential", "production", "site-cloud-aws", ["oauth", "stated"]) },
  { id: "cld-sp-backup-connector", kind: "service principal / app registration", name: "Backup connector (M365 backup)", parent: "cld-entra-tenant", region: "global", ...A(IT_HEAD, "svc-backup", "high", "Restricted", "production", "site-cloud-aws", ["oauth"]) },
].map((x: any) => ({ ...x, src: x.stated ? "stated" : "cmdb" }));
const saas = [
  { id: "saas-crm", name: "CRM", category: "CRM", sanctioned: true, sso: true, ...A("per-k-nabil", "svc-erp", "high", "Confidential", "production", "site-cloud-aws", ["saas", "stated"]) },
  { id: "saas-itsm", name: "IT service management (ticketing)", category: "ticketing", sanctioned: true, sso: true, ...A(IT_HEAD, "svc-workplace", "medium", "Internal", "production", "site-cloud-aws", ["saas"]) },
  { id: "saas-esign", name: "E-signature", category: "e-signature", sanctioned: true, sso: true, ...A("per-h-awad", "svc-erp", "medium", "Confidential", "production", "site-cloud-aws", ["saas", "stated"]), stated: "Vendors: 'esign.saas.example · Approved e-signature provider (Legal, HR)'" },
  { id: "saas-hris", name: "HR information system", category: "HR", sanctioned: true, sso: true, ...A("per-a-mansour", "svc-payroll", "high", "Restricted", "production", "site-cloud-aws", ["saas"]) },
  { id: "saas-bulk-mailer", name: "Bulk-mail platform", category: "marketing", sanctioned: true, sso: false, ...A("per-f-gamal", "svc-mail", "low", "Internal", "production", "site-cloud-aws", ["saas", "stated"]), stated: "Vendors: 'bulk.mailer-saas.example · Approved bulk-mail platform'" },
  { id: "saas-code-hosting", name: "Code hosting & CI (corp/app)", category: "code / CI-CD", sanctioned: true, sso: true, ...A(ENG_HEAD, "svc-build", "high", "Confidential", "production", "site-cloud-aws", ["saas", "ci", "stated"]) },
  { id: "saas-mdm", name: "Mobile device management", category: "MDM", sanctioned: true, sso: true, ...A(IT_HEAD, "svc-workplace", "medium", "Internal", "production", "site-cloud-aws", ["saas", "mdm"]) },
  { id: "saas-erp-cloud-audit", name: "ERP audit trail", category: "ERP", sanctioned: true, sso: true, ...A("per-a-nabil", "svc-erp", "critical", "Confidential", "production", "site-hq-cairo", ["erp"]) },
  { id: "saas-quicknotes-ai", name: "QuickNotes AI", category: "AI note-taker", sanctioned: false, sso: false, ...A(CISO, "svc-workplace", "medium", "Confidential", "production", "site-cloud-aws", ["shadow-it", "stated"]) },
  { id: "saas-pdf-viewer-pro", name: "PDF Viewer Pro (OAuth app)", category: "document tool", sanctioned: false, sso: false, ...A(CISO, "svc-mail", "high", "Confidential", "production", "site-cloud-aws", ["oauth", "risky-consent", "stated"]) },
].map(x => ({ ...x, src: (x as any).stated ? "stated" : "cmdb" }));
const oauthGrants = [
  { id: "oauth-pdf-viewer-pro", app: "saas-pdf-viewer-pro", scopes: ["Mail.Read", "Files.Read.All", "offline_access"], consentedBy: "user", status: "revoked after investigation", risk: "high", note: "the app named in OfficeActivity rows" },
  { id: "oauth-expense-sync", app: "cld-sp-expense-sync", scopes: ["User.Read", "Mail.Send"], consentedBy: "admin", status: "active", risk: "medium", note: "the enterprise app named in Entra audit rows" },
  { id: "oauth-quicknotes", app: "saas-quicknotes-ai", scopes: ["Calendars.Read", "OnlineMeetings.Read"], consentedBy: "user", status: "blocked (unsanctioned)", risk: "medium", note: "shadow IT seen in SaaS audit rows" },
  { id: "oauth-backup-connector", app: "cld-sp-backup-connector", scopes: ["Sites.Read.All", "Mail.ReadWrite"], consentedBy: "admin", status: "active", risk: "medium", note: "M365 backup" },
];
const shadowIt = [
  { id: "shadow-quicknotes-ai", app: "saas-quicknotes-ai", detectedVia: "SaaS audit + proxy", users: 2, decision: "blocked; replaced by approved meeting notes", reviewed: day(CLOCK, -3) },
  { id: "shadow-personal-cloud", app: null, name: "Personal cloud storage uploads", detectedVia: "DLP (Web upload channel) + proxy category", users: 6, decision: "block uploads of labelled files; allow read", reviewed: day(CLOCK, -10) },
];
const identity = [
  ...["IT", "SOC", "Finance", "HR", "Engineering", "Sales", "Marketing", "Operations", "Legal", "Procurement", "Facilities", "PMO", "Executive"].map(d => ({ id: "idn-ou-" + slug(d), kind: "OU", name: `OU=${d},OU=Users,DC=corp,DC=example`, ...A(IT_HEAD, "svc-identity", "medium", "Internal", "production", "site-hq-cairo", ["ad", "ou"]) })),
  ...["Servers", "Workstations", "Service Accounts", "Admin Accounts", "Disabled"].map(d => ({ id: "idn-ou-" + slug(d), kind: "OU", name: `OU=${d},DC=corp,DC=example`, ...A(IT_HEAD, "svc-identity", d.includes("Admin") ? "high" : "medium", "Internal", "production", "site-hq-cairo", ["ad", "ou"]) })),
  ...[["Default Domain Policy", "password & lockout baseline"], ["WS - OneDrive Known Folder Move", "redirects Desktop/Documents to OneDrive (stated in a case: enabled on a Sunday by IT)"], ["WS - BitLocker", "TPM-based disk encryption"], ["WS - LAPS", "local admin password rotation"], ["WS - Sysmon deployment", "Sysmon + config"], ["SRV - Advanced audit policy", "4624/4625/4688/4769/5145 auditing"], ["All - Windows Firewall baseline", "inbound default deny"], ["DC - Tier 0 restrictions", "deny logon for non-tier-0 accounts"]].map(([n, p]) => ({ id: "idn-gpo-" + slug(n), kind: "GPO", name: n, purpose: p, ...A(IT_HEAD, "svc-identity", n.startsWith("DC") || n.startsWith("Default") ? "critical" : "high", "Internal", "production", "site-hq-cairo", ["ad", "gpo"]) })),
  ...[["Domain Admins", "grp-domain-admins"], ["Global Administrator", null], ["Exchange Administrator", null], ["Security Administrator", null], ["AWS OrgAdmin", "cld-aws-role-admin"]].map(([n, link]) => ({ id: "idn-role-" + slug(n!), kind: "privileged role", name: n, link, ...A(CISO, "svc-identity", "critical", "Restricted", "production", "site-hq-cairo", ["privileged"]) })),
  { id: "idn-pam-vault", kind: "PAM vault", name: "Privileged access vault (tier 0 & server admin safes)", host: "host-pam-vault-01", ...A(CISO, "svc-identity", "critical", "Restricted", "production", "net-10-10-20-0-24", ["pam"]) },
  ...[["CA-01 Require MFA (all users)", "stated in Entra audit rows"], ["CA-02 Block legacy authentication", "IMAP/POP/SMTP AUTH blocked (exceptions: Exchange Online (IMAP) app seen in sign-ins)"], ["CA-03 Admins require compliant device + phishing-resistant MFA", "tier-0 admins"], ["CA-04 Block high sign-in risk", "risk-based"], ["CA-05 Require MDM-compliant phone for mobile mail", "mobile"]].map(([n, p]) => ({ id: "idn-ca-" + slug(n!).slice(0, 30), kind: "conditional-access policy", name: n, purpose: p, ...A(IT_HEAD, "svc-identity", "critical", "Internal", "production", "site-cloud-aws", ["entra", "ca"]) })),
  ...[["Authenticator push (number matching)", "default for users"], ["FIDO2 security key", "required for admins"], ["TOTP (software token)", "fallback"], ["SMS (legacy)", "being retired; still enabled for some users (cases mention 'MFA via SMS')"]].map(([n, p]) => ({ id: "idn-mfa-" + slug(n!).slice(0, 24), kind: "MFA method", name: n, purpose: p, ...A(IT_HEAD, "svc-identity", "high", "Internal", "production", "site-cloud-aws", ["mfa"]) })),
].map(x => ({ ...x, src: "cmdb" }));
const H = (name: string) => { const h = hostByName.get(name); if (!h) throw new Error("no host " + name); return h.id; };
const dataStores = [
  { id: "ds-erpdb", kind: "database", name: "ERPDB (SQL Server)", host: H("SRV-SQL-01"), ...A("per-a-nabil", "svc-erp", "critical", "Confidential", "production", "net-10-10-1-0-24", ["sql", "pii", "financial"]), backup: { covered: true, policy: "daily full + 15-min log", lastSuccess: day(CLOCK, 0) }, retention: "7 years (finance)" },
  { id: "ds-portaldb", kind: "database", name: "PortalDB (SQL Server)", host: H("SRV-SQL-01"), ...A("per-a-farouk", "svc-portal", "critical", "Confidential", "production", "net-10-10-1-0-24", ["sql", "customer-pii"]), backup: { covered: true, policy: "daily full + hourly log", lastSuccess: day(CLOCK, 0) }, retention: "account lifetime + 2 years" },
  { id: "ds-hrdb", kind: "database", name: "HRDB", host: H("SRV-DB-02"), ...A("per-a-mansour", "svc-payroll", "critical", "Restricted", "production", "net-10-10-4-0-24", ["sql", "employee-pii"]), backup: { covered: true, policy: "daily (30d)", lastSuccess: day(CLOCK, -1) }, retention: "employment + 5 years" },
  { id: "ds-bi-warehouse", kind: "database", name: "BI warehouse", host: H("SRV-BI-04"), ...A("per-a-nabil", "svc-erp", "medium", "Confidential", "production", "net-10-10-1-0-24", ["analytics"]), backup: { covered: false, reason: "rebuildable from ERPDB (accepted)" }, retention: "3 years" },
  ...["Finance", "HR", "Legal", "Engineering", "Public"].map(s => ({ id: "ds-share-" + slug(s), kind: "file share", name: `\\\\SRV-FILE-01\\${s}`, host: H("SRV-FILE-01"), ...A(s === "Public" ? IT_HEAD : deptHead.get("dept-" + ({ Finance: "fin", HR: "hr", Legal: "leg", Engineering: "eng" } as any)[s]) ?? IT_HEAD, "svc-files", s === "Public" ? "low" : "high", s === "Public" ? "Internal" : s === "Engineering" ? "Confidential" : "Restricted", "production", "net-10-10-1-0-24", ["smb", "share"]), backup: { covered: true, policy: "daily (30d) + weekly (1y)", lastSuccess: day(CLOCK, 0) }, retention: s === "Public" ? "2 years" : "7 years" })),
  { id: "ds-s3-backups", kind: "object bucket", name: "s3://corp-backups-example (immutable)", cloud: "cld-aws-111122223333", ...A(IT_HEAD, "svc-backup", "critical", "Restricted", "production", "site-cloud-aws", ["s3", "immutable"]), backup: { covered: true, policy: "object lock 30d" }, retention: "30 days (object lock)" },
  { id: "ds-s3-portal-assets", kind: "object bucket", name: "s3://corp-portal-assets-example", cloud: "cld-aws-111122223333", ...A("per-a-farouk", "svc-portal", "medium", "Public", "production", "site-cloud-aws", ["s3", "public-read"]), backup: { covered: true, policy: "versioning" }, retention: "versioned 90 days" },
  { id: "ds-s3-dev-sandbox", kind: "object bucket", name: "s3://dev-sandbox-example", cloud: "cld-aws-111122223333", ...A(ENG_HEAD, "svc-cloud", "low", "Internal", "test", "site-cloud-aws", ["s3", "sandbox"]), backup: { covered: false, reason: "sandbox, no backup by design" }, retention: "30 days lifecycle" },
  { id: "ds-repo-corp-app", kind: "code repository", name: "corp/app", saas: "saas-code-hosting", ...A(ENG_HEAD, "svc-build", "high", "Confidential", "production", "site-cloud-aws", ["git", "stated"]), backup: { covered: true, policy: "nightly mirror to SRV-BKP-01", lastSuccess: day(CLOCK, -1) }, retention: "indefinite" },
  { id: "ds-repo-corp-labs-demo-app", kind: "code repository", name: "corp-labs/demo-app", saas: "saas-code-hosting", ...A(ENG_HEAD, "svc-build", "low", "Internal", "test", "site-cloud-aws", ["git", "stated"]), backup: { covered: false, reason: "lab repo" }, retention: "indefinite" },
  { id: "ds-sharepoint-intranet", kind: "SharePoint site", name: "Intranet & team sites", cloud: "cld-m365-tenant", ...A(IT_HEAD, "svc-mail", "high", "Confidential", "production", "site-cloud-aws", ["sharepoint"]), backup: { covered: true, policy: "M365 backup connector (daily)", lastSuccess: day(CLOCK, 0) }, retention: "per label (1–10 years)" },
].map(x => ({ ...x, src: "cmdb" }));
const applications = APP_DEFS.map(a => ({ ...a, runsOn: a.runsOn.map(H) })).map(a => { const s = biz.services.find((x: any) => x.id === a.service); return { ...a, ...A(s.owner, a.service, ["critical", "high", "medium", "low"][s.tier] ?? "medium", CLASSIFICATION[a.service] ?? "Internal", "production", hostById.get(a.runsOn[0])?.zone ?? "site-hq-cairo", ["application"]), src: "cmdb" }; });

/* ------------------------------------------------------------------ external assets */
const external = [
  { id: "ext-ip-192-0-2-10", kind: "public IP", name: "192.0.2.10", use: "corporate egress NAT + vpn.corp.example", device: H("EDGE-FW-01"), stated: "Simulator documentation: 'corporate egress 192.0.2.10'; case: 'vpn.corp.example (192.0.2.10)'" },
  { id: "ext-ip-192-0-2-11", kind: "public IP", name: "192.0.2.11", use: "portal.corp.example / www (load balancer VIP)", device: H("LB-DMZ-01") },
  { id: "ext-ip-192-0-2-12", kind: "public IP", name: "192.0.2.12", use: "mx1.corp.example (mail gateway)", device: H("MAIL-GW") },
  { id: "ext-ip-192-0-2-50", kind: "public IP", name: "192.0.2.50", use: "CI NAT (build egress)", device: H("EDGE-FW-01"), stated: "Simulator documentation: 'CI NAT 192.0.2.50'" },
  { id: "ext-svc-vpn-443", kind: "exposed service", name: "vpn.corp.example:443 (SSL-VPN portal)", device: H("VPN-GW-01"), ip: "192.0.2.10" },
  { id: "ext-svc-portal-443", kind: "exposed service", name: "portal.corp.example:443", device: H("WAF-DMZ-01"), ip: "192.0.2.11" },
  { id: "ext-svc-api-443", kind: "exposed service", name: "api.corp.example:443 (API gateway)", device: H("API-GW-01"), ip: "192.0.2.11" },
  { id: "ext-svc-smtp-25", kind: "exposed service", name: "mx1.corp.example:25 (SMTP)", device: H("MAIL-GW"), ip: "192.0.2.12" },
  { id: "ext-svc-sftp-22", kind: "exposed service", name: "mft.corp.example:22 (SFTP, partners only)", device: H("SRV-FTP-01"), ip: "192.0.2.10" },
  { id: "ext-zone-corp-example", kind: "DNS zone", name: "corp.example (public)", note: "A/MX/TXT for www, portal, api, vpn, mx1, mft, status" },
  { id: "ext-zone-corp-example-ad", kind: "DNS zone", name: "corp.example (AD-integrated, internal)", note: "split-horizon; hosted on DC-01/DC-02" },
  { id: "ext-zone-10-in-addr-arpa", kind: "DNS zone", name: "10.in-addr.arpa (internal reverse)", note: "AD-integrated" },
  { id: "ext-mail-corp-example", kind: "email domain", name: "corp.example", spf: "v=spf1 include:spf.protection.office.example ip4:192.0.2.12 -all", dkim: "enabled (selector1, selector2)", dmarc: "p=reject; rua=mailto:dmarc@corp.example", note: "aligned for Exchange Online and the gateway" },
  { id: "ext-mail-news-corp-example", kind: "email domain", name: "news.corp.example", spf: "v=spf1 include:bulk.mailer-saas.example ~all", dkim: "enabled (bulk-mail platform)", dmarc: "p=none (monitoring)", note: "gap: marketing subdomain still at p=none" },
  { id: "ext-cert-wildcard", kind: "certificate", name: "*.corp.example (public CA)", notAfter: day(CLOCK, 120), keyAlg: "RSA 2048", usedOn: [H("LB-DMZ-01"), H("WAF-DMZ-01"), H("API-GW-01")] },
  { id: "ext-cert-vpn", kind: "certificate", name: "vpn.corp.example (public CA)", notAfter: day(CLOCK, 21), keyAlg: "ECDSA P-256", usedOn: [H("VPN-GW-01")], note: "expires within 30 days → renewal change needed" },
  { id: "ext-cert-mx1", kind: "certificate", name: "mx1.corp.example (public CA)", notAfter: day(CLOCK, 200), keyAlg: "RSA 2048", usedOn: [H("MAIL-GW")] },
  { id: "ext-cert-root-ca", kind: "certificate", name: "Dark Souls Internal Root CA", notAfter: "2035-01-01", keyAlg: "RSA 4096", usedOn: [], note: "offline root" },
  { id: "ext-cert-ldaps-dc01", kind: "certificate", name: "DC-01 LDAPS (internal CA)", notAfter: day(CLOCK, 300), keyAlg: "RSA 2048", usedOn: [H("DC-01")] },
  { id: "ext-cert-legacy-selfsigned", kind: "certificate", name: "SRV-FTP-01 self-signed", notAfter: day(CLOCK, -30), keyAlg: "RSA 1024", usedOn: [H("SRV-FTP-01")], note: "expired + weak key" },
].map(x => ({ ...x, ...A(x.kind === "email domain" || x.kind === "DNS zone" ? IT_HEAD : x.kind === "certificate" ? IT_HEAD : pick(x.id, NET_ENG), x.kind === "email domain" ? "svc-mail" : "svc-network", /exposed|public IP/.test(x.kind) ? "high" : "medium", x.kind === "certificate" && /Root/.test(x.name) ? "Restricted" : "Public", "production", "site-dmz", [x.kind.replace(/ /g, "-")]), src: (x as any).stated ? "stated" : "cmdb" }));
const nat = [
  { id: "nat-egress", public: "192.0.2.10", internal: "10.10.0.0/16, 10.20.0.0/16 (user + server egress)", direction: "outbound (PAT)", device: H("EDGE-FW-01") },
  { id: "nat-ci", public: "192.0.2.50", internal: "10.20.0.0/24 build hosts", direction: "outbound (PAT)", device: H("EDGE-FW-01") },
  { id: "nat-vpn", public: "192.0.2.10:443", internal: hostByName.get("VPN-GW-01")?.ip, direction: "inbound (DNAT)", device: H("EDGE-FW-01") },
  { id: "nat-portal", public: "192.0.2.11:443", internal: "10.30.0.10:443 (LB-DMZ-01 VIP)", direction: "inbound (DNAT)", device: H("EDGE-FW-01") },
  { id: "nat-mail", public: "192.0.2.12:25", internal: (hostByName.get("MAIL-GW")?.ip ?? "") + ":25", direction: "inbound (DNAT)", device: H("EDGE-FW-01") },
];

/* ------------------------------------------------------------------ log sources */
const COLLECTOR = { wec: H("SRV-WEC-01"), syslog: H("SYSLOG-01"), siem: H("SIEM-01") };
const LS = [
  { id: "ls-prefetch", table: "Prefetch", name: "Windows Prefetch (disk trace)", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-amcache", table: "Amcache", name: "Amcache inventory (disk trace)", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-mft", table: "MFT", name: "NTFS master file table (disk trace)", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-usn", table: "UsnJournal", name: "NTFS change journal (disk trace)", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-srum", table: "SRUM", name: "System resource usage monitor (disk trace)", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-autoruns", table: "Autoruns", name: "Autoruns collection", parser: "triage collection → index=disk", transport: "endpoint collection", collector: COLLECTOR.siem, reporter: { column: "Computer" } },
  { id: "ls-zeek-conn", table: "ZeekConn", name: "Zeek conn.log", parser: "Zeek TSV → index=zeek", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("SRV-MON-01") } },
  { id: "ls-zeek-dns", table: "ZeekDns", name: "Zeek dns.log", parser: "Zeek TSV → index=zeek", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("SRV-MON-01") } },
  { id: "ls-zeek-ssl", table: "ZeekSsl", name: "Zeek ssl.log", parser: "Zeek TSV → index=zeek", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("SRV-MON-01") } },
  { id: "ls-dcsec", table: "DcSecurity", name: "Domain controller security log (hunting copy)", parser: "WinEventLog XML", transport: "Windows Event Forwarding", collector: COLLECTOR.wec, reporter: { column: "Computer" } },
  { id: "ls-iis", table: "IIS", name: "IIS web server log", parser: "W3C → CIM Web", transport: "rsyslog TLS", collector: COLLECTOR.syslog, reporter: { column: "Computer" } },
  { id: "ls-winsec", table: "SecurityEvent", name: "Windows Security event log", parser: "WinEventLog XML → CIM Authentication/Change", transport: "Windows Event Forwarding", collector: COLLECTOR.wec, reporter: { column: "Computer" } },
  { id: "ls-sysmon", table: "Sysmon", name: "Sysmon operational log", parser: "Sysmon XML → CIM Endpoint (process, network, registry, file)", transport: "Windows Event Forwarding", collector: COLLECTOR.wec, reporter: { column: "Computer" } },
  { id: "ls-av", table: "AVEvents", name: "Endpoint antivirus events", parser: "AV JSON → CIM Malware", transport: "EDR/AV manager API", collector: H("EDR-MGR-01"), reporter: { column: "Computer" } },
  { id: "ls-dlp", table: "DLP", name: "Endpoint & cloud DLP events", parser: "DLP JSON → CIM DLP", transport: "DLP console API", collector: COLLECTOR.siem, reporter: { column: "Host" } },
  { id: "ls-linuxauth", table: "LinuxAuth", name: "Linux auth / secure log", parser: "syslog (sshd, sudo, su) → CIM Authentication", transport: "rsyslog TLS", collector: COLLECTOR.syslog, reporter: { column: "Computer" } },
  { id: "ls-auditd", table: "Auditd", name: "Linux auditd (execve)", parser: "auditd key=value → CIM Endpoint.Processes", transport: "rsyslog TLS", collector: COLLECTOR.syslog, reporter: { column: "Computer" } },
  { id: "ls-web", table: "WebAccess", name: "Web server / VPN portal access log", parser: "combined log format → CIM Web", transport: "rsyslog TLS", collector: COLLECTOR.syslog, reporter: { column: "Computer" } },
  { id: "ls-proxy", table: "Proxy", name: "Web proxy log", parser: "proxy W3C → CIM Web", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("PRX-HQ-01") } },
  { id: "ls-firewall", table: "Firewall", name: "Firewall traffic log", parser: "firewall key=value → CIM Network_Traffic", transport: "syslog", collector: COLLECTOR.syslog, reporter: { firewallRule: true } },
  { id: "ls-dns", table: "DNS", name: "DNS server query log", parser: "DNS debug/analytic → CIM Network_Resolution", transport: "Windows Event Forwarding", collector: COLLECTOR.wec, reporter: { fixed: H("DC-01") } },
  { id: "ls-email", table: "EmailEvents", name: "Cloud email security events", parser: "Defender-style email schema", transport: "cloud API connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-m365-tenant" } },
  { id: "ls-o365", table: "OfficeActivity", name: "Microsoft 365 unified audit log", parser: "management activity JSON", transport: "cloud API connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-m365-tenant" } },
  { id: "ls-signin", table: "SigninLogs", name: "Entra ID sign-in logs", parser: "sign-in schema", transport: "cloud API connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-entra-tenant" } },
  { id: "ls-entra-audit", table: "AuditLogs", name: "Entra ID audit logs", parser: "directory audit schema", transport: "cloud API connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-entra-tenant" } },
  { id: "ls-cloudtrail", table: "CloudTrail", name: "AWS CloudTrail", parser: "CloudTrail JSON → CIM Change/Authentication", transport: "S3 + queue connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-aws-111122223333" } },
  { id: "ls-k8s", table: "KubeAudit", name: "Kubernetes API audit", parser: "k8s audit JSON", transport: "cloud logging connector", collector: COLLECTOR.siem, reporter: { fixed: "cld-k8s-cluster-a" } },
  { id: "ls-saas", table: "SaaSAudit", name: "SaaS audit (CASB)", parser: "CASB JSON", transport: "CASB API", collector: COLLECTOR.siem, reporter: { map: "App", values: { CRM: "saas-crm", "QuickNotes AI": "saas-quicknotes-ai", "E-signature": "saas-esign" } } },
  { id: "ls-erp", table: "AppAudit", name: "ERP application audit trail", parser: "ERP audit CSV", transport: "scheduled export", collector: COLLECTOR.siem, reporter: { map: "App", values: { ERP: "app-erp" } } },
  { id: "ls-db", table: "DbAudit", name: "Database audit", parser: "SQL audit → CIM Databases", transport: "agent", collector: COLLECTOR.siem, reporter: { column: "Server" } },
  { id: "ls-mdm", table: "MDM", name: "MDM device events", parser: "MDM JSON", transport: "MDM API", collector: COLLECTOR.siem, reporter: { fixed: "saas-mdm" } },
  { id: "ls-cicd", table: "CICD", name: "Code hosting & CI audit", parser: "audit JSON", transport: "webhook", collector: COLLECTOR.siem, reporter: { fixed: "saas-code-hosting" } },
  { id: "ls-api", table: "ApiGateway", name: "API gateway access log", parser: "JSON access log → CIM Web", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("API-GW-01") } },
  { id: "ls-badge", table: "Badge", name: "Badge access events", parser: "controller CSV", transport: "syslog", collector: COLLECTOR.syslog, reporter: { fixed: H("BADGE-CTL-01") } },
  { id: "ls-syslog-net", table: null, name: "Network device syslog (switch, router, WLC, LB, printer)", parser: "vendor syslog → CIM Change/Network", transport: "syslog", collector: COLLECTOR.syslog, reporter: null, note: "collected but not modelled as a simulator table yet (Phase 7 tools)" },
  { id: "ls-ndr", table: null, name: "NDR / IDS alerts and flow metadata", parser: "EVE JSON → CIM IDS/Network_Traffic", transport: "sensor API", collector: COLLECTOR.siem, reporter: null, note: "sensors deployed; table added with the NDR tool in Phase 7" },
  { id: "ls-edr", table: null, name: "EDR telemetry & detections", parser: "EDR API", transport: "EDR manager API", collector: H("EDR-MGR-01"), reporter: null, note: "lives in the EDR console; only AV verdicts are forwarded to the SIEM (gap by design, see coverage)" },
].map(l => { const t = scenarios.flatMap((s: any) => Object.entries(s.estate.tables)).find(([n]: any) => n === l.table)?.[1] as any ?? (l.table ? labEstate.tables[l.table] : null); return { ...l, index: t?.index ?? null, sourcetype: t?.sourcetype ?? null, product: "generic profile", retentionDays: /cloud|API/.test(l.transport) ? 180 : 365 }; });

/* the firewall that enforces each rule: rules that touch the internet live on the edge firewall, the rest on the core firewall */
const isPriv = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
const ruleStats = new Map<string, { hits: number; allow: number; deny: number; src: Set<string>; dst: Set<string>; svc: Map<string, number>; internet: number; first: string; last: string; origins: Set<string> }>();
for (const r of allRows(scenarios, labEstate)) if (r.table === "Firewall") {
  const row = r.row as any; const k = String(row.rule);
  const s = ruleStats.get(k) ?? ruleStats.set(k, { hits: 0, allow: 0, deny: 0, src: new Set(), dst: new Set(), svc: new Map(), internet: 0, first: "9999", last: "0000", origins: new Set() }).get(k)!;
  s.hits++; row.action === "allow" ? s.allow++ : s.deny++;
  const z = (ip: string) => isPriv(ip) ? (subnetOf(ip)?.id ?? "internal") : "internet";
  s.src.add(z(row.src_ip)); s.dst.add(z(row.dest_ip));
  const svc = `${row.proto}/${row.dest_port}`; s.svc.set(svc, (s.svc.get(svc) ?? 0) + 1);
  if (!isPriv(row.src_ip) || !isPriv(row.dest_ip)) s.internet++;
  if (row.TimeGenerated < s.first) s.first = row.TimeGenerated; if (row.TimeGenerated > s.last) s.last = row.TimeGenerated; s.origins.add(r.origin);
}
const firewallRules = [...ruleStats].sort((a, b) => b[1].hits - a[1].hits).map(([name, s]) => {
  const device = s.internet > 0 ? H("EDGE-FW-01") : H("FW-HQ-01");
  const services = [...s.svc].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k]) => k);
  return { id: "fwr-" + slug(name), name, device, from: [...s.src].sort(), to: [...s.dst].sort(), services, servicesMore: Math.max(0, s.svc.size - 6), action: s.deny && !s.allow ? "deny" : s.allow && !s.deny ? "allow" : "allow (logged denies from overlapping deny rule)", hits: s.hits, firstHit: s.first, lastHit: s.last, seenIn: [...s.origins].sort().map(o => "scenario-" + o.toLowerCase()), owner: pick(name + "o", NET_ENG), lastReview: day(CLOCK, -Math.floor(rnd(name) * 300)), justification: /deny|block/.test(name) ? "baseline protection" : /temp|vendor|any/.test(name) ? "REVIEW: broad or temporary rule" : "business need recorded in change history", src: "observed" };
});

/* ------------------------------------------------------------------ IPAM: every internal address in any log row */
for (const h of inv.hosts) if (h.ip && !ipByAddr.has(h.ip)) { const sn = subnetOf(h.ip); if (sn) { const i = { id: "ip-" + h.ip.replace(/\./g, "-"), address: h.ip, subnet: sn.id, host: h.id, kind: sn.kind, src: "cmdb" }; inv.ips.push(i); ipByAddr.set(h.ip, i); } }
for (const i of inv.ips) { const owner = inv.hosts.find((h: any) => h.ip === i.address); if (owner) i.host = owner.id; else if (i.host && hostById.get(i.host)?.ip !== i.address && !hostById.get(i.host)?.leases.some((l: any) => l.ip === i.address)) i.host = null; }
const IPCOLS = ["src_ip", "dest_ip", "IpAddress", "SrcIp", "ClientIP", "IPAddress", "clientip", "sourceIP", "sourceIPAddress", "DestinationIp"];
const ipSeen = new Map<string, Set<string>>();
for (const r of allRows(scenarios, labEstate)) for (const c of IPCOLS) { const v = r.row[c]; if (typeof v === "string" && /^10\.|^172\.(1[6-9]|2\d|3[01])\.|^192\.168\./.test(v)) (ipSeen.get(v) ?? ipSeen.set(v, new Set()).get(v)!).add(r.origin === "LAB" ? "query-lab" : "scenario-" + r.origin.toLowerCase()); }
for (const [addr, origins] of [...ipSeen].sort()) {
  if (ipByAddr.has(addr)) continue;
  const sn = subnetOf(addr);
  if (!sn) continue;
  const lease = inv.hosts.find((h: any) => h.leases.some((l: any) => l.ip === addr));
  const i = { id: "ip-" + addr.replace(/\./g, "-"), address: addr, subnet: sn.id, host: lease?.id ?? null, kind: sn.kind, src: "observed-in-logs", seenIn: [...origins].sort().slice(0, 8), status: lease ? "lease" : sn.kind === "vpn" ? "VPN pool (dynamic)" : "no registered host (CMDB gap or unused address)" };
  inv.ips.push(i); ipByAddr.set(addr, i);
}
inv.ips.sort((a: any, b: any) => a.address.localeCompare(b.address, undefined, { numeric: true }));

/* ------------------------------------------------------------------ names in logs that are NOT company assets */
const unknownDevices = [
  { name: "WIN-8F2KD", seenIn: ["scenario-s16"], note: "workstation name sent by an external host (203.0.113.121) in failed RDP logons to SRV-RDS-01; attacker-controlled, not a company asset", treatAs: "indicator" },
  { name: "DESKTOP-Q1", seenIn: ["scenario-s16"], note: "default-style workstation name in failed logons; not in the asset register", treatAs: "investigate" },
  { name: "kali-lab", seenIn: ["scenario-s55"], note: "workstation name written by a foreign device in NTLM validation (4776) against adm-infra; not a company asset", treatAs: "indicator" },
];
const invalidUsernames = [
  { name: "admin", note: "generic name tried in brute force (Windows RDP and Linux SSH); no such account exists" },
  { name: "administrator", note: "built-in Administrator (renamed and disabled by policy); attempts are attacks" },
];
// service accounts named in the logs that Phase 2 did not list
ppl.accounts = ppl.accounts.filter((a: any) => a.src !== "cmdb");
for (const sam of ["svc_legacyapp", "svc_sql2"]) if (!ppl.accounts.some((a: any) => a.sam.toLowerCase() === sam)) ppl.accounts.push({ id: "usr-" + slug(sam), sam, kind: "service", person: null, owner: IT_HEAD, mfa: "n/a", privileged: false, groups: ["grp-service-accounts"].filter(g => ppl.groups.some((x: any) => x.id === g)), src: "cmdb", note: "named in SecurityEvent rows (simulator)" });

// integration mailboxes named in the logs
ppl.mailboxes = ppl.mailboxes.filter((m: any) => m.src !== "cmdb");
for (const [address, owner, note] of [["hr-system@corp.example", "per-a-mansour", "HR system integration identity; writes employee changes to Entra ID (AuditLogs Actor)"]]) if (!ppl.mailboxes.some((m: any) => m.address === address)) ppl.mailboxes.push({ id: "mbx-" + slug(address), address, kind: "service", owner, src: "cmdb", note });

/* ------------------------------------------------------------------ write */
for (const h of inv.hosts) for (const k of Object.keys(h)) if (h[k] === undefined) delete h[k];
inv.note = "Dark Souls asset inventory: hosts, IPs and network plan (Phase 2) extended with CMDB attributes (Phase 3): class, owner, service, criticality, classification, environment, lifecycle, zone, tags, exposure, EDR/patch/encryption/backup state, installed software and onboarded log sources. `src`: lab | observed | inferred | assigned | cmdb.";
W("assets/inventory.json", inv);
W("company/business.json", biz);
W("company/people.json", ppl);
W("assets/log-sources.json", { note: "Every log source of the Dark Souls SOC (Phase 3). `reporter` says which inventory asset produced a row: a column holding the host name, a fixed asset, a value map, or the firewall rule's device.", sources: LS });
W("assets/cmdb.json", {
  note: "Dark Souls CMDB (Phase 3, prompt §4). Real CVE IDs only; CVSS/KEV as published, flagged for verification. Every record carries owner, service, criticality, classification, environment, lifecycle, zone and tags.",
  policy: { ...POLICY, clock: CLOCK, risk: "score = round(100 × C × (0.35·E + 0.35·V + 0.20·A + 0.10·G)) — see src/lib/cmdb/risk.ts" },
  apiClients: ["app-portal", "customer-231", "partner-acme"],
  badgeHolders: [{ name: "cleaning-crew", note: "shared contractor badge (cleaning company)" }, { name: "visitor-ledger-audit", note: "visitor badge for the external auditor, Ledger Audit" }],
  applications, cloud, saas, oauthGrants, shadowIt, identity, dataStores, software: sw, vulnerabilities: CVES, findings, exceptions, scans, firewallRules, nat, external, unknownDevices, invalidUsernames,
});
console.log(`hosts ${inv.hosts.length} · ips ${inv.ips.length} · apps ${applications.length} · cloud ${cloud.length} · saas ${saas.length} · identity ${identity.length} · data ${dataStores.length} · software ${sw.length} · CVEs ${CVES.length} · findings ${findings.length} · fw rules ${firewallRules.length} · external ${external.length} · log sources ${LS.length}`);
