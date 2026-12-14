/**
 * Phase 2 integrity checks for the company model (prompt §3):
 * dangling references, duplicate IDs, a person bound to two primary devices, an IP outside its subnet,
 * alert/case entities missing from the inventory, a change ticket with no approver, a TP alert whose IOC
 * appears in no log, non-documentation public IPs, and (ratchet) any alert type used more than twice.
 * Checks marked "ratchet" fail only on NEW violations; known ones are listed in data/quality/known-violations.json
 * and must shrink over time (the list is updated by `node scripts/check-data.ts --update-ratchet`).
 */
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { classify, entityId, isPrivateIPv4, isDocIPv4, WELL_KNOWN_PUBLIC_IPS } from "../../src/lib/entities/classify.ts";
import { subnetOf, inCidr } from "../company/model-rules.ts";
import type { Problem } from "./integrity.ts";

export interface RatchetFinding { check: string; key: string; msg: string }

export function companyProblems(d: Record<string, any>): { problems: Problem[]; ratchet: RatchetFinding[] } {
  const P: Problem[] = [];
  const R: RatchetFinding[] = [];
  if (!d["company/people.json"] || !d["assets/inventory.json"]) return { problems: [{ file: "company/", msg: "company model missing" }], ratchet: [] };
  const reg = buildRegistry(d);
  for (const id of new Set(reg.dupes)) P.push({ file: "company/", msg: `duplicate entity id ${id}` });
  for (const e of reg.dangling) P.push({ file: "company/", msg: `dangling reference ${e.from} -[${e.rel}]-> ${e.to}` });
  const has = (id: string) => reg.entities.has(id);

  /* inventory consistency */
  const inv = d["assets/inventory.json"];
  const primary = new Map<string, string>();
  for (const h of inv.hosts) {
    if (h.primaryUser) {
      if (primary.has(h.primaryUser)) P.push({ file: "assets/inventory.json", msg: `${h.primaryUser} is the primary user of two hosts (${primary.get(h.primaryUser)}, ${h.name})` });
      primary.set(h.primaryUser, h.name);
    }
    for (const ip of [h.ip, ...h.leases.map((l: any) => l.ip)].filter(Boolean)) {
      const sn = subnetOf(ip);
      if (!sn) P.push({ file: "assets/inventory.json", msg: `${h.name}: ${ip} is outside every defined subnet` });
    }
    if (h.ip) { const sn = subnetOf(h.ip); if (sn && sn.site !== h.site) P.push({ file: "assets/inventory.json", msg: `${h.name}: site ${h.site} but ${h.ip} is in ${sn.site}` }); }
  }
  const ipsSeen = new Set<string>();
  for (const i of inv.ips) {
    if (ipsSeen.has(i.address)) P.push({ file: "assets/inventory.json", msg: `IP ${i.address} listed twice` });
    ipsSeen.add(i.address);
    const sn = inv.network.subnets.find((s: any) => s.id === i.subnet);
    if (!sn || !inCidr(i.address, sn.cidr)) P.push({ file: "assets/inventory.json", msg: `${i.address} is not inside its subnet ${i.subnet}` });
  }
  // a current IP may belong to one host only
  const owner = new Map<string, string>();
  for (const h of inv.hosts) if (h.ip) { if (owner.has(h.ip)) P.push({ file: "assets/inventory.json", msg: `${h.ip} assigned to ${owner.get(h.ip)} and ${h.name}` }); owner.set(h.ip, h.name); }

  /* people & governance */
  const ppl = d["company/people.json"];
  for (const p of ppl.people) for (const k of ["dept", "account", "site"]) if (p[k] && !has(p[k])) P.push({ file: "company/people.json", msg: `${p.id}.${k} → missing ${p[k]}` });
  for (const p of ppl.people) if (p.manager && !has(p.manager)) P.push({ file: "company/people.json", msg: `${p.id}.manager → missing ${p.manager}` });
  for (const a of ppl.accounts) {
    if (a.kind === "user" && !a.person) P.push({ file: "company/people.json", msg: `${a.id}: user account without a person` });
    if (a.kind !== "user" && !a.owner) P.push({ file: "company/people.json", msg: `${a.id}: ${a.kind} account without an owner` });
  }
  const gov = d["company/governance.json"];
  for (const c of gov.changes) {
    if (!c.approver) P.push({ file: "company/governance.json", msg: `${c.ticket} has no approver` });
    else if (!has(c.approver)) P.push({ file: "company/governance.json", msg: `${c.ticket} approver ${c.approver} does not exist` });
  }

  /* every record's entities resolve (the Phase 2 gate) */
  const resolve = (text: string, rec: string, file: string) => {
    for (const f of classify(text)) {
      const id = f.kind === "ip" ? (isPrivateIPv4(f.norm) || f.norm === "127.0.0.1" ? "ip-" + f.norm.replace(/\./g, "-") : "ioc-ip-" + f.norm.replace(/\./g, "-")) : entityId(f.kind, f.norm);
      if (!has(id)) P.push({ file, msg: `${rec}: "${f.value}" (${f.kind}) is not in the company model (${id})` });
    }
  };
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) {
    resolve([...a.f.map((p: any) => String(p[1])), ...a.truth.ents, ...a.truth.iocs].join(" | "), `${s.id}#${a.id}`, "sim/scenarios.json");
    if (!Array.isArray(a.refs)) P.push({ file: "sim/scenarios.json", msg: `${s.id}#${a.id} has no refs` });
  }
  for (const o of d["cases/_order.json"].files) for (const c of d[`cases/${o.file}.json`]) {
    resolve(c.alert.map((p: any) => String(p[1] ?? "")).join(" | "), c.id, `cases/${o.file}.json`);
    if (!Array.isArray(c.refs)) P.push({ file: `cases/${o.file}.json`, msg: `${c.id} has no refs` });
  }

  /* public IPs must be documentation ranges (RFC 5737), except well-known public resolvers used in DNS lessons */
  for (const i of d["ti/indicators.json"].indicators) if (i.type === "ip" && !isDocIPv4(i.value) && !WELL_KNOWN_PUBLIC_IPS.has(i.value)) P.push({ file: "ti/indicators.json", msg: `${i.value} is a real public IP — use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24` });

  /* ratchet: TP alert IOC that appears in no log row of its scenario */
  for (const s of d["sim/scenarios.json"]) {
    const logs = JSON.stringify(Object.values<any>(s.estate.tables).map(t => t.rows)).toLowerCase() + JSON.stringify(d["sim/mail.json"]?.[s.id] ?? {}).toLowerCase();
    for (const a of s.alerts) if (a.truth.v === "TP") for (const ioc of a.truth.iocs) {
      const v = String(ioc).toLowerCase().replace(/\\/g, "\\\\");
      if (!logs.includes(v)) R.push({ check: "tp-ioc-not-in-logs", key: `${s.id}#${a.id}:${ioc}`, msg: `${s.id}#${a.id} TP IOC "${ioc}" appears in no log row of the scenario` });
    }
  }
  /* ratchet: alert type (rule) used more than twice across the simulator */
  const byRule = new Map<string, string[]>();
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) { const k = a.rule.trim().toLowerCase(); byRule.set(k, [...(byRule.get(k) ?? []), `${s.id}#${a.id}`]); }
  for (const [rule, where] of byRule) if (where.length > 2) R.push({ check: "alert-type-over-two", key: rule, msg: `alert type "${rule}" is used ${where.length}× (${where.join(", ")})` });
  return { problems: P, ratchet: R };
}
