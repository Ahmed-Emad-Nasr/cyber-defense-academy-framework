/**
 * Phase 2 migration: builds the Dark Souls company inventory from the entities the existing content already uses,
 * and writes entity references (`refs`) onto every simulator alert and every case.
 *
 *  - people, accounts, mailboxes  → data/company/people.json
 *  - hosts, IPs, network plan     → data/assets/inventory.json
 *  - external indicators          → data/ti/indicators.json (verdicts from the lab TIP and alert ground truth)
 *
 * Every derived value records its provenance (`src`): lab (the lab asset list), observed (stated in a record),
 * inferred (co-occurrence in the same record) or assigned (deterministic choice where the content says nothing).
 * Run once (idempotent):  node scripts/migrate/company-model.ts
 */
import fs from "node:fs";
import path from "node:path";
import { classify, entityId, isPrivateIPv4, isDocIPv4, shortHash, type Found } from "../../src/lib/entities/classify.ts";
import { NETWORK, DEPARTMENTS, deptFromHost, hostRole, subnetOf } from "../company/model-rules.ts";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const D = (p: string) => path.join(ROOT, "data", p);
const J = (p: string) => JSON.parse(fs.readFileSync(D(p), "utf8"));
const W = (p: string, v: unknown) => { fs.mkdirSync(path.dirname(D(p)), { recursive: true }); fs.writeFileSync(D(p), JSON.stringify(v, null, 1) + "\n"); console.log("wrote", p); };

const lab = J("assets/lab-assets.json");
const scenarios = J("sim/scenarios.json");
const order: { file: string }[] = J("cases/_order.json").files;
const caseFiles = Object.fromEntries(order.map(o => [o.file, J(`cases/${o.file}.json`)]));
const labTi: Record<string, [string, string, string]> = J("ti/lab-ti.json");

/* ------------------------------------------------------------------ collect */
type Rec = { id: string; kind: "alert" | "case"; texts: string[]; evidence: string[]; pairs: [string, string][]; tp?: boolean; iocs?: string[] };
const records: Rec[] = [];
for (const s of scenarios) for (const a of s.alerts) {
  records.push({ id: `alert-${s.id.toLowerCase()}-${a.id}`, kind: "alert", texts: [...a.f.map((p: any) => String(p[1])), ...a.truth.ents, ...a.truth.iocs], evidence: [], pairs: a.f.map((p: any) => [String(p[0]).toLowerCase(), String(p[1])]), tp: a.truth.v === "TP", iocs: a.truth.iocs });
}
for (const o of order) for (const c of caseFiles[o.file]) {
  const ev: string[] = [];
  for (const v of [c.view, c.view2]) if (v?.rows) for (const r of v.rows) ev.push(r.map(String).join(" | "));
  records.push({ id: `case-${c.id.toLowerCase()}`, kind: "case", texts: c.alert.map((p: any) => String(p[1] ?? "")), evidence: ev, pairs: c.alert.filter((p: any) => p.length > 1).map((p: any) => [String(p[0]).toLowerCase(), String(p[1])]) });
}

/* ------------------------------------------------------------------ hosts & IPs */
interface Host { id: string; name: string; type: string; role: string; dept: string | null; site: string; ip: string | null; leases: { ip: string; seenIn: string[] }[]; os: string; primaryUser: string | null; criticality: string; src: string }
const hosts = new Map<string, Host>();
const hostIpObs = new Map<string, Map<string, Set<string>>>();
const obsIp = (h: string, ip: string, rec: string) => {
  const m = hostIpObs.get(h) ?? hostIpObs.set(h, new Map()).get(h)!;
  (m.get(ip) ?? m.set(ip, new Set()).get(ip)!).add(rec);
};
for (const u of lab.users) obsIp(u.host, u.ip, "lab");
for (const [h, ip] of [...Object.entries(lab.servers), ...Object.entries(lab.linux)] as [string, string][]) obsIp(h, ip, "lab");
const HOST_IP = /((?:[A-Z][A-Z0-9]{1,8}-)[A-Z0-9-]{1,30}|DC\d{1,2})\s*\(\s*((?:\d{1,3}\.){3}\d{1,3})/g;
for (const r of records) for (const t of [...r.texts, ...r.evidence]) for (const m of t.matchAll(HOST_IP)) {
  const f = classify(m[1]).find(x => x.kind === "host");
  if (f && isPrivateIPv4(m[2])) obsIp(f.norm, m[2], r.id);
}
// the reverse form "10.10.1.70 (SRV-SCAN-01)" (Phase 3 fix: Phase 2 read only "NAME (IP)")
const IP_HOST = /\b((?:\d{1,3}\.){3}\d{1,3})\s*\(\s*((?:[A-Z][A-Z0-9]{1,8}-)[A-Z0-9-]{1,30}|DC\d{1,2})\s*[),·]/g;
for (const r of records) for (const t of [...r.texts, ...r.evidence]) for (const m of t.matchAll(IP_HOST)) {
  const f = classify(m[2]).find(x => x.kind === "host");
  if (f && isPrivateIPv4(m[1])) obsIp(f.norm, m[1], r.id);
}
// estate tables: only column pairs where the IP is the address OF that host. (Phase 3 fix: Windows Security
// events carry the logon SOURCE address in IpAddress, so pairing it with Computer gave the DC and file server
// dozens of workstation addresses as "leases". The source host of that address is WorkstationName.)
const OWN_IP_PAIRS: Record<string, [string, string][]> = {
  SecurityEvent: [["WorkstationName", "IpAddress"]],
  Proxy: [["host", "src_ip"]],
  DNS: [["host", "src_ip"]],
};
for (const s of scenarios) for (const [tn, t] of Object.entries<any>(s.estate.tables)) for (const [hcN, icN] of OWN_IP_PAIRS[tn] ?? []) {
  const hc = t.cols.indexOf(hcN), ic = t.cols.indexOf(icN);
  if (hc < 0 || ic < 0) continue;
  for (const row of t.rows) {
    const h = classify(String(row[hc])).find(x => x.kind === "host"); const ip = String(row[ic]);
    if (h && isPrivateIPv4(ip)) obsIp(h.norm, ip, `scenario-${s.id.toLowerCase()}`);
  }
}

const allFound = new Map<string, Found>();
const recFound = new Map<string, Found[]>();
for (const r of records) {
  const fs_ = [...r.texts, ...r.evidence].flatMap(classify);
  recFound.set(r.id, fs_);
  for (const f of fs_) allFound.set(f.kind + ":" + f.norm, f);
}
for (const s of scenarios) for (const t of Object.values<any>(s.estate.tables)) for (const row of t.rows) for (const f of classify(row.map(String).join(" | "))) if (f.kind === "host" || f.kind === "user") allFound.set(f.kind + ":" + f.norm, f);
for (const u of lab.users) allFound.set("host:" + u.host, { kind: "host", value: u.host, norm: u.host });
for (const h of [...Object.keys(lab.servers), ...Object.keys(lab.linux)]) allFound.set("host:" + h, { kind: "host", value: h, norm: h });

/* deterministic free address in a /24 */
const usedIps = new Set<string>();
for (const m of hostIpObs.values()) for (const ip of m.keys()) usedIps.add(ip);
function assignIp(prefix24: string, seed: string): string {
  let n = 20 + (parseInt(shortHash(seed), 16) % 200);
  for (let i = 0; i < 230; i++, n = n >= 250 ? 20 : n + 1) { const ip = `${prefix24}.${n}`; if (!usedIps.has(ip)) { usedIps.add(ip); return ip; } }
  throw new Error("no free IP in " + prefix24);
}

for (const f of allFound.values()) if (f.kind === "host") {
  const name = f.norm;
  const role = hostRole(name);
  const dept = deptFromHost(name);
  const obs = hostIpObs.get(name);
  let ip: string | null = null, src = "assigned";
  const leases: Host["leases"] = [];
  if (obs) {
    const ranked = [...obs].sort((a, b) => (b[1].has("lab") ? 1e6 : b[1].size) - (a[1].has("lab") ? 1e6 : a[1].size) || a[0].localeCompare(b[0]));
    ip = ranked[0][0]; src = ranked[0][1].has("lab") ? "lab" : "observed";
    for (const [lip, recs] of ranked.slice(1)) leases.push({ ip: lip, seenIn: [...recs].sort() });
  } else if (role.segment) {
    ip = assignIp(role.segment(dept), name);
  }
  const site = ip ? (subnetOf(ip)?.site ?? "site-unknown") : "site-hq-cairo";
  hosts.set(name, { id: entityId("host", name), name, type: role.type, role: role.role, dept: dept ? `dept-${dept.toLowerCase()}` : null, site, ip, leases, os: role.os, primaryUser: null, criticality: role.criticality, src });
}

/* one current IP per host: when two hosts claim the same address (different cases), the lab host or the one
   seen more often keeps it; the other keeps the address as a past lease (with the record that showed it) and
   gets a free address in its own segment. No training content is changed. */
{
  const byIp = new Map<string, Host[]>();
  for (const h of hosts.values()) if (h.ip) byIp.set(h.ip, [...(byIp.get(h.ip) ?? []), h]);
  for (const [ip, hs] of byIp) {
    if (hs.length < 2) continue;
    const score = (h: Host) => (h.src === "lab" ? 1e6 : 0) + (hostIpObs.get(h.name)?.get(ip)?.size ?? 0) * 10 + (/workstation|laptop/.test(h.type) ? 1 : 0);
    hs.sort((a, b) => score(b) - score(a) || a.name.localeCompare(b.name));
    for (const h of hs.slice(1)) {
      h.leases.unshift({ ip, seenIn: [...(hostIpObs.get(h.name)?.get(ip) ?? [])].sort() });
      const seg = hostRole(h.name).segment?.(h.dept ? h.dept.replace("dept-", "").toUpperCase() : null) ?? ip.split(".").slice(0, 3).join(".");
      h.ip = assignIp(seg, h.name + ":reassigned");
      h.src = "observed+reassigned";
      h.site = subnetOf(h.ip)?.site ?? h.site;
    }
  }
}

/* ------------------------------------------------------------------ people & accounts */
const ANNOT: Record<string, string> = { "accounts payable": "FIN", finance: "FIN", payroll: "FIN", treasury: "FIN", hr: "HR", "human resources": "HR", it: "IT", "it ops": "IT", helpdesk: "IT", "service desk": "IT", engineering: "ENG", dev: "ENG", developer: "ENG", sales: "SAL", marketing: "MKT", operations: "OPS", logistics: "OPS", legal: "LEG", procurement: "PRC", purchasing: "PRC", security: "SEC", soc: "SEC", executive: "EXE", ceo: "EXE", cfo: "EXE", facilities: "FAC", reception: "FAC" };
interface Person { id: string; name: string; account: string; dept: string; title: string; manager: string | null; site: string; mfa: string; privileged: boolean; employment: string; src: string }
interface Account { id: string; sam: string; kind: "user" | "admin" | "service" | "break-glass"; person: string | null; owner: string | null; mfa: string; privileged: boolean; groups: string[]; src: string }
const labUser = new Map<string, any>(lab.users.map((u: any) => [u.u, u]));
const users = new Set<string>([...allFound.values()].filter(f => f.kind === "user").map(f => f.norm));
for (const u of lab.users) users.add(u.u);
// mailbox local parts that are accounts (a.helmy@corp.example)
for (const f of allFound.values()) if (f.kind === "email" && f.norm.endsWith("@corp.example")) { const lp = f.norm.split("@")[0]; if (/^[a-z]{1,2}\.[a-z]{3,16}\d{0,2}$/.test(lp)) users.add(lp); }

const deptVotes = new Map<string, Map<string, number>>();
const vote = (u: string, d: string, w: number) => { const m = deptVotes.get(u) ?? deptVotes.set(u, new Map()).get(u)!; m.set(d, (m.get(d) ?? 0) + w); };
const hostVotes = new Map<string, Map<string, number>>();
for (const r of records) {
  const found = recFound.get(r.id)!;
  const us = found.filter(f => f.kind === "user").map(f => f.norm);
  const hs = found.filter(f => f.kind === "host").map(f => f.norm);
  for (const t of r.texts) for (const m of t.matchAll(/([a-z]{1,2}\.[a-z]{3,16})\s*\(([A-Za-z &/-]{2,30})\)/g)) { const d = ANNOT[m[2].trim().toLowerCase()]; if (d) vote(m[1], d, 5); }
  // USER and HOST stated in the same alert = the user's machine (strong); anywhere else in the record = weak
  const uf = r.pairs.filter(([k]) => /^(user|account|username|reporter|requester)$/.test(k)).flatMap(([, v]) => classify(v).filter(f => f.kind === "user").map(f => f.norm));
  const hf = r.pairs.filter(([k]) => /^(host|device|hostname|computer|workstation)$/.test(k)).flatMap(([, v]) => classify(v).filter(f => f.kind === "host").map(f => f.norm));
  for (const u of uf) for (const h of hf) { const m = hostVotes.get(u) ?? hostVotes.set(u, new Map()).get(u)!; m.set(h, (m.get(h) ?? 0) + 3); }
  for (const u of us) for (const h of hs) { const d = deptFromHost(h); if (d && hosts.get(h)?.type.match(/workstation|laptop/)) vote(u, d, 1); }
}
const deptCodes = DEPARTMENTS.map(d => d.code);
const isService = (u: string) => /^svc[_-]/.test(u);
const isAdmin = (u: string) => /^adm(in)?[._-]/.test(u);
const people: Person[] = [], accounts: Account[] = [];
const personOf = new Map<string, string>();
for (const u of [...users].sort()) {
  if (isService(u) || isAdmin(u)) continue;
  const L = labUser.get(u);
  let dept: string, src: string;
  if (L) {
    const named: Record<string, string> = { accounting: "FIN", finance: "FIN", sales: "SAL", marketing: "MKT", "cloud platform": "IT", contractors: deptFromHost(L.host) ?? "IT" };
    dept = named[L.dept.toLowerCase()] ?? (deptCodes.includes(L.dept.toUpperCase()) ? L.dept.toUpperCase() : (DEPARTMENTS.find(d => d.name.toLowerCase() === L.dept.toLowerCase())?.code ?? "OPS"));
    src = "lab";
  }
  else if (deptVotes.get(u)) { dept = [...deptVotes.get(u)!].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0]; src = "inferred"; }
  else { dept = deptCodes.filter(c => !["SEC", "EXE"].includes(c))[parseInt(shortHash(u), 16) % (deptCodes.length - 2)]; src = "assigned"; }
  const [i, last] = u.split(".");
  const pid = "per-" + u.replace(/[^a-z0-9]+/g, "-");
  personOf.set(u, pid);
  people.push({ id: pid, name: `${i.toUpperCase()}. ${last.replace(/\d+$/, "").replace(/^./, c => c.toUpperCase())}`, account: entityId("user", u), dept: `dept-${dept.toLowerCase()}`, title: "", manager: null, site: "site-hq-cairo", mfa: "push", privileged: false, employment: L?.dept === "Contractors" ? "contractor" : "employee", src });
  accounts.push({ id: entityId("user", u), sam: u, kind: "user", person: pid, owner: null, mfa: "push", privileged: false, groups: [`grp-${dept.toLowerCase()}-users`], src });
}
for (const u of [...users].sort()) {
  if (!(isService(u) || isAdmin(u))) continue;
  const dup = accounts.find(a => a.id === entityId("user", u));
  if (dup) { (dup as any).aliases = [...((dup as any).aliases ?? []), u]; continue; } // svc_backup and svc-backup are one account
  // admin.a / adm-hfathy → owner person when the suffix matches one person; otherwise the IT manager (set below)
  const suf = u.replace(/^adm(in)?[._-]/, "");
  const owner = isAdmin(u) ? (people.find(p => p.account === entityId("user", suf))?.id ?? people.filter(p => p.dept === "dept-it").find(p => p.account.endsWith("-" + suf.replace(/[^a-z0-9]/g, "")) || p.name.toLowerCase().startsWith(suf[0] + "."))?.id ?? null) : null;
  accounts.push({ id: entityId("user", u), sam: u, kind: isService(u) ? "service" : "admin", person: null, owner, mfa: isService(u) ? "n/a (non-interactive)" : "fido2", privileged: isAdmin(u) || /backup|sccm|sql|admin/.test(u), groups: isService(u) ? ["grp-service-accounts"] : ["grp-server-admins"], src: "observed" });
}

/* primary users: lab first, then strongest USER+HOST pairing; one person ↔ at most one primary device */
const taken = new Set<string>(), hasDevice = new Set<string>();
for (const u of lab.users) { const h = hosts.get(u.host); const p = personOf.get(u.u); if (h && p) { h.primaryUser = p; taken.add(h.name); hasDevice.add(p); } }
const cand: [string, string, number][] = [];
for (const [u, m] of hostVotes) for (const [h, n] of m) cand.push([u, h, n]);
cand.sort((a, b) => b[2] - a[2] || a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
for (const [u, h, n] of cand) {
  const p = personOf.get(u), H = hosts.get(h);
  if (!p || !H || !/workstation|laptop/.test(H.type) || taken.has(h) || hasDevice.has(p) || n < 3) continue;
  H.primaryUser = p; taken.add(h); hasDevice.add(p);
}

/* ------------------------------------------------------------------ mailboxes, internal domains */
const mailboxes: { id: string; address: string; kind: string; owner: string | null; src: string }[] = [];
const internalDomains: { id: string; name: string; purpose: string; src: string }[] = [];
for (const f of [...allFound.values()].sort((a, b) => a.norm.localeCompare(b.norm))) {
  if (f.kind === "email" && f.norm.endsWith("@corp.example")) {
    const lp = f.norm.split("@")[0];
    const person = personOf.get(lp) ?? null;
    mailboxes.push({ id: entityId("email", f.norm), address: f.norm, kind: person ? "user" : "shared", owner: person, src: "observed" });
  }
  if (f.kind === "domain" && (f.norm === "corp.example" || f.norm.endsWith(".corp.example"))) internalDomains.push({ id: entityId("domain", f.norm), name: f.norm, purpose: f.norm === "corp.example" ? "primary mail and AD domain" : "internal service", src: "observed" });
}
if (!internalDomains.some(d => d.name === "corp.example")) internalDomains.unshift({ id: "dom-corp-example", name: "corp.example", purpose: "primary mail and AD domain", src: "assigned" });

/* ------------------------------------------------------------------ indicators (external) */
interface Indicator { id: string; type: string; value: string; verdict: string; desc: string; sources: string[]; src: string; synthetic: boolean }
const iocs = new Map<string, Indicator>();
const tpIoc = new Set<string>();
for (const r of records) if (r.tp) for (const v of r.iocs ?? []) for (const f of classify(v)) tpIoc.add(f.kind + ":" + f.norm);
for (const r of records) for (const f of recFound.get(r.id)!) {
  const external = (f.kind === "ip" && !isPrivateIPv4(f.norm) && f.norm !== "127.0.0.1") || f.kind === "hash" || f.kind === "url" ||
    (f.kind === "domain" && !(f.norm === "corp.example" || f.norm.endsWith(".corp.example"))) || (f.kind === "email" && !f.norm.endsWith("@corp.example"));
  if (!external) continue;
  const id = f.kind === "ip" ? "ioc-ip-" + f.norm.replace(/\./g, "-") : entityId(f.kind, f.norm);
  const t = labTi[f.value] ?? labTi[f.norm];
  const cur = iocs.get(id) ?? { id, type: f.kind === "hash" ? (f.norm.length === 64 ? "sha256" : f.norm.length === 40 ? "sha1" : "md5") : f.kind, value: f.norm, verdict: t ? t[0] : tpIoc.has(f.kind + ":" + f.norm) ? "malicious" : "unknown", desc: t ? t[2] : "", sources: [], src: t ? "lab-ti" : tpIoc.has(f.kind + ":" + f.norm) ? "ground-truth" : "observed", synthetic: true };
  if (!cur.sources.includes(r.id)) cur.sources.push(r.id);
  iocs.set(id, cur);
}
// lab TIP entries not referenced by any record still belong in the platform
for (const [v, [verdict, , desc]] of Object.entries(labTi)) {
  const f = classify(v)[0];
  if (!f) continue;
  const id = f.kind === "ip" ? "ioc-ip-" + f.norm.replace(/\./g, "-") : entityId(f.kind, f.norm);
  if (f.kind === "host" || f.kind === "user" || (f.kind === "ip" && isPrivateIPv4(f.norm))) continue;
  if ((f.kind === "domain" && (f.norm === "corp.example" || f.norm.endsWith(".corp.example"))) || (f.kind === "email" && f.norm.endsWith("@corp.example"))) continue;
  if (!iocs.has(id)) iocs.set(id, { id, type: f.kind === "hash" ? (f.norm.length === 64 ? "sha256" : f.norm.length === 40 ? "sha1" : "md5") : f.kind, value: f.norm, verdict, desc, sources: [], src: "lab-ti", synthetic: true });
}

/* ------------------------------------------------------------------ refs on records */
const registry = new Set<string>([...hosts.values()].map(h => h.id));
for (const a of accounts) registry.add(a.id);
for (const m of mailboxes) registry.add(m.id);
for (const d of internalDomains) registry.add(d.id);
for (const i of iocs.values()) registry.add(i.id);
const ipEntities = new Map<string, { id: string; address: string; subnet: string; host: string | null; kind: string; src: string }>();
const addIp = (ip: string, host: string | null) => {
  const id = "ip-" + ip.replace(/\./g, "-");
  const sn = subnetOf(ip);
  const cur = ipEntities.get(id);
  if (cur) { if (!cur.host && host) cur.host = host; return id; }
  ipEntities.set(id, { id, address: ip, subnet: sn?.id ?? "net-unknown", host, kind: sn?.kind ?? "unknown", src: host ? "observed" : "observed" });
  registry.add(id); return id;
};
for (const h of hosts.values()) { if (h.ip) addIp(h.ip, h.id); for (const l of h.leases) addIp(l.ip, h.id); }
const refOf = (f: Found): string | null => {
  if (f.kind === "ip") return isPrivateIPv4(f.norm) || f.norm === "127.0.0.1" ? addIp(f.norm, null) : "ioc-ip-" + f.norm.replace(/\./g, "-");
  if (f.kind === "user") return entityId("user", f.norm);
  return entityId(f.kind, f.norm);
};
let missing = 0;
const refsFor = (id: string) => {
  const ids = new Set<string>();
  for (const f of recFound.get(id)!) { const r = refOf(f); if (r && registry.has(r)) ids.add(r); else missing++; }
  return [...ids].sort();
};
for (const s of scenarios) for (const a of s.alerts) a.refs = refsFor(`alert-${s.id.toLowerCase()}-${a.id}`);
for (const o of order) for (const c of caseFiles[o.file]) c.refs = refsFor(`case-${c.id.toLowerCase()}`);
if (missing) console.warn("unresolved references:", missing);

/* ------------------------------------------------------------------ write */
const sortBy = <T>(a: T[], k: (x: T) => string) => a.sort((x, y) => k(x).localeCompare(k(y), "en", { numeric: true }));
W("assets/inventory.json", {
  note: "Dark Souls asset inventory (Phase 2 core: hosts, IPs, network). Phase 3 extends it to every CMDB class. `src`: lab | observed | inferred | assigned.",
  network: NETWORK,
  hosts: sortBy([...hosts.values()], h => h.name),
  ips: sortBy([...ipEntities.values()], i => i.address.split(".").map(n => n.padStart(3, "0")).join(".")),
});
W("company/people.json", { note: "People, accounts and mailboxes of Dark Souls. `src` as in inventory.json.", people: sortBy(people, p => p.id), accounts: sortBy(accounts, a => a.id), mailboxes: sortBy(mailboxes, m => m.address), domains: internalDomains });
W("ti/indicators.json", { note: "External indicators referenced by alerts and cases (all fictional: RFC 5737 IPs, .example domains, synthetic hashes). verdict: lab TIP, else alert ground truth, else unknown.", indicators: sortBy([...iocs.values()], i => i.id) });
W("sim/scenarios.json", scenarios);
for (const o of order) W(`cases/${o.file}.json`, caseFiles[o.file]);
console.log(`hosts ${hosts.size} · people ${people.length} · accounts ${accounts.length} · mailboxes ${mailboxes.length} · ips ${ipEntities.size} · indicators ${iocs.size} · unresolved ${missing}`);
