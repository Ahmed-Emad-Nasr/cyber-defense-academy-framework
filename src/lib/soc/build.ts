/**
 * Phase 7 — data for the SOC consoles and dashboards (EDR, identity, network, email, ITSM, SOAR, dashboards), built
 * from the shared company data at build time. Nothing here is a hard-coded number: every figure the consoles show is
 * computed in the browser from these records, the log estates and the learner's own actions.
 */
import { labelsFor } from "../detection/backtest.ts";
import { makeResolver } from "../cmdb/resolve.ts";
import { decodeRow } from "../logs/rows.ts";
import type { Registry } from "../entities/registry.ts";

export function buildSocData(d: Record<string, any>, reg: Registry) {
  const sc = d["sim/scenarios.json"] as any[], lab = d["assets/lab-estate.json"];
  const labels = labelsFor(sc);
  const evTime = new Map<string, number>();
  sc.forEach((s, i) => {
    const t = new Map<string, number>();
    for (const [name, tb] of Object.entries(s.estate.tables) as [string, any][]) tb.rows.forEach((raw: unknown[], n: number) => { const r = decodeRow(tb, raw); const ms = Date.parse(String(r.TimeGenerated ?? "").replace(" ", "T") + (/Z$/.test(String(r.TimeGenerated)) ? "" : "Z")); if (Number.isFinite(ms)) t.set(`${name}:${n}`, ms); });
    for (const a of labels[i].alerts) { const ts = a.rows.map(r => t.get(r)).filter((x): x is number => x !== undefined); if (ts.length) evTime.set(a.key, Math.min(...ts)); }
  });
  const ent = (id: string) => reg.entities.get(id);
  const alerts = sc.flatMap(s => s.alerts.map((a: any) => {
    const t = Date.parse(s.start) + (a.at ?? 0) * 1000, k = `${s.id}#${a.id}`, refs: string[] = a.refs ?? [];
    const ev = evTime.get(k);
    return { k, sc: s.id, id: a.id, rule: a.rule, sev: a.sev, type: a.type, v: a.truth.v, t: new Date(t).toISOString(), ev: ev && ev <= t ? new Date(ev).toISOString() : null,
      hosts: refs.filter(r => r.startsWith("host-")), users: refs.filter(r => r.startsWith("usr-") || r.startsWith("per-")), iocs: refs.filter(r => r.startsWith("ioc-")) };
  }));
  const cases = d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`]).map((c: any) => {
    const tf = (c.alert ?? []).find((x: any) => /^TIME$/i.test(x[0])); const m = tf && String(tf[1]).match(/\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?/);
    return { id: c.id, title: c.title, sev: String(c.sev ?? "").toUpperCase() || "MEDIUM", cat: c.cat, tier: c.tier ?? null, t: m ? m[0].replace(" ", "T") + (m[0].length > 10 ? "Z" : "T00:00:00Z") : null, rule: c.rule ?? null, refs: (c.refs ?? []).filter((r: string) => /^(host|usr|per|ioc|svc)-/.test(r)) };
  });
  /* hosts with their CMDB state and every log row they reported (EDR timeline) */
  const inv = d["assets/inventory.json"], res = makeResolver(d), lsrc = d["assets/log-sources.json"].sources;
  const lsByTable = new Map<string, any>(lsrc.filter((l: any) => l.table).map((l: any) => [l.table, l]));
  const hostRows: Record<string, string[]> = {};
  const EDR_TABLES = new Set(["Sysmon", "SecurityEvent", "AVEvents", "Auditd", "LinuxAuth", "DLP", "MDM"]);
  const scan = (origin: string, est: any) => { for (const [name, tb] of Object.entries(est.tables) as [string, any][]) { if (!EDR_TABLES.has(name)) continue; const l = lsByTable.get(name); tb.rows.forEach((raw: unknown[], n: number) => { const h = res.reporter(l, decodeRow(tb, raw)); if (h && h.startsWith("host-")) { const a = (hostRows[h] ??= []); if (a.length < 600) a.push(`${origin}:${name}:${n}`); } }); } };
  for (const s of sc) scan(s.id, s.estate); scan("LAB", lab);
  const vulns = new Map<string, any>(d["assets/cmdb.json"].vulnerabilities.map((v: any) => [v.id, v]));
  const findings = d["assets/cmdb.json"].findings as any[];
  const hosts = inv.hosts.map((h: any) => ({ id: h.id, name: h.name, cls: h.class, sub: h.sub, os: h.os, ip: h.ip, site: h.site, owner: h.owner, user: h.primaryUser ?? h.assignedTo ?? null, service: h.service, criticality: h.criticality, exposure: h.exposure,
    edr: h.edr?.status ?? "not-supported", agent: h.edr?.agent ?? null, patch: h.patch?.status ?? "n/a", patchLevel: h.patch?.level ?? null, encryption: h.encryption ?? null, lastSeen: h.lastSeen ?? null, software: h.software ?? [],
    findings: findings.filter(f => f.asset === h.id && f.status !== "fixed").map(f => ({ id: f.id, cve: vulns.get(f.vulnerability)?.cve ?? f.vulnerability ?? f.check, sev: f.severity, due: f.dueBy, kev: !!vulns.get(f.vulnerability)?.kev })), rows: hostRows[h.id]?.length ?? 0 }));
  const people = d["company/people.json"].people.map((p: any) => ({ id: p.id, name: p.name, account: p.account, dept: p.dept, title: p.title, mfa: p.mfa, privileged: p.privileged, employment: p.employment }));
  const accounts = (d["company/people.json"].accounts ?? []).map((a: any) => ({ id: a.id, sam: a.sam, upn: `${a.sam}@corp.example`, kind: a.kind, person: a.person, mfa: a.mfa, privileged: !!a.privileged, groups: a.groups ?? [] }));
  const cm = d["assets/cmdb.json"], gov = d["company/governance.json"], org = d["company/organisation.json"];
  return {
    asOf: d["company/clock.json"].epoch, alertSla: org.alertSla, shifts: org.socShifts, onCall: org.onCall,
    scenarios: sc.map(s => ({ id: s.id, title: s.title, start: s.start })),
    alerts, cases, hosts, hostRows, people, accounts,
    identity: cm.identity, oauthGrants: cm.oauthGrants, saas: cm.saas, firewallRules: cm.firewallRules, nat: cm.nat, external: cm.external,
    changes: gov.changes, hrEvents: gov.hrEvents, risks: gov.risks, playbooks: d["sim/playbooks.json"], conditionalAccess: d["company/conditional-access.json"]?.policies ?? [],
    labels: Object.fromEntries([...reg.entities.values()].filter(e => ["host", "account", "person", "service", "indicator"].includes(e.type)).map(e => [e.id, e.type === "indicator" ? e.data.value : e.label])),
    hostService: Object.fromEntries(inv.hosts.map((h: any) => [h.id, h.service])),
    rules: (d["detections/catalog.json"]?.rules ?? []).flatMap((c: any) => c.implementedBy).filter((x: string, i: number, a: string[]) => a.indexOf(x) === i),
  };
}
