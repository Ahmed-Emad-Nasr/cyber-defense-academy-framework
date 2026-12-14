/**
 * Phase 3 gate checks (prompt §4):
 *  1. every CMDB asset (hosts, applications, cloud, SaaS, identity objects, data stores, external assets) carries owner,
 *     service, criticality, classification, environment, lifecycle, zone and tags, all resolving, plus ≥ 1 relationship;
 *  2. EVERY log row (simulator scenarios + query-lab estate) maps to inventory assets: its reporting asset resolves, and
 *     every host name, internal IP and directory identity in the row resolves (names that are not company assets must be
 *     registered as such: unknown devices, invalid usernames);
 *  3. a host that produced rows of a log source has that source onboarded (`logs`);
 *  4. vulnerability findings point at a catalogued CVE, an existing asset that has the affected software, and a due date
 *     that follows the SLA; exceptions approve real findings;
 *  5. firewall-rule hit counts equal the rows that carry the rule; NAT/public addresses are documentation ranges;
 *  6. (ratchet) any CVE ID mentioned anywhere in data/ must be in the catalogue (real CVE IDs only).
 */
import { z } from "zod";
import { buildRegistry, ASSET_TYPES } from "../../src/lib/entities/registry.ts";
import { allRows, isBlank } from "../../src/lib/logs/rows.ts";
import { makeResolver, HOST_COLS, IP_COLS, USER_COLS, isInternalIp } from "../../src/lib/cmdb/resolve.ts";
import { AssetAttrs } from "../../src/schemas/index.ts";
import type { Problem } from "./integrity.ts";
import type { RatchetFinding } from "./company.ts";

export interface RowCoverage { rows: number; byTable: Record<string, number>; reporters: Map<string, Map<string, number>>; identities: Record<string, number> }

export function cmdbProblems(d: Record<string, any>): { problems: Problem[]; ratchet: RatchetFinding[]; coverage: RowCoverage } {
  const P: Problem[] = [], R: RatchetFinding[] = [];
  const cov: RowCoverage = { rows: 0, byTable: {}, reporters: new Map(), identities: {} };
  const cm = d["assets/cmdb.json"], ls = d["assets/log-sources.json"], inv = d["assets/inventory.json"];
  if (!cm || !ls || !inv) return { problems: [{ file: "assets/", msg: "CMDB files missing (run npm run migrate:company)" }], ratchet: [], coverage: cov };
  const reg = buildRegistry(d);
  const E = (id: string) => reg.entities.get(id);
  const degree = new Map<string, number>();
  for (const e of reg.edges) { degree.set(e.from, (degree.get(e.from) ?? 0) + 1); degree.set(e.to, (degree.get(e.to) ?? 0) + 1); }

  /* 1 — CMDB attributes */
  const attrs = z.looseObject(AssetAttrs);
  for (const e of reg.entities.values()) if (ASSET_TYPES.includes(e.type)) {
    const r = attrs.safeParse(e.data);
    if (!r.success) { P.push({ file: "assets/", msg: `${e.id}: CMDB attributes — ${r.error.issues.map(i => `${i.path.join(".")}: ${i.message}`).join("; ")}` }); continue; }
    if (E(e.data.owner)?.type !== "person") P.push({ file: "assets/", msg: `${e.id}: owner ${e.data.owner} is not a person` });
    if (E(e.data.service)?.type !== "service") P.push({ file: "assets/", msg: `${e.id}: service ${e.data.service} does not exist` });
    if (!E(e.data.zone)) P.push({ file: "assets/", msg: `${e.id}: zone ${e.data.zone} does not exist` });
    if (!degree.get(e.id)) P.push({ file: "assets/", msg: `${e.id}: no relationships` });
  }
  for (const h of inv.hosts) {
    if (!h.class || !h.edr?.status || !h.patch?.status || !Array.isArray(h.software) || !Array.isArray(h.logs)) P.push({ file: "assets/inventory.json", msg: `${h.name}: missing class/edr/patch/software/logs` });
    for (const s of h.software ?? []) if (E(s)?.type !== "software") P.push({ file: "assets/inventory.json", msg: `${h.name}: unknown software ${s}` });
    for (const l of h.logs ?? []) if (E(l)?.type !== "log-source") P.push({ file: "assets/inventory.json", msg: `${h.name}: unknown log source ${l}` });
  }
  for (const a of cm.applications) for (const x of [...a.runsOn, ...a.dataStores]) if (!E(x)) P.push({ file: "assets/cmdb.json", msg: `${a.id}: ${x} does not exist` });

  /* 2, 3 — every log row maps to inventory assets */
  const res = makeResolver(d);
  const lsByTable = new Map<string, any>(ls.sources.filter((l: any) => l.table).map((l: any) => [l.table, l]));
  const fwHits = new Map<string, number>();
  const miss = new Map<string, { n: number; ex: string }>();
  const fail = (k: string, ex: string) => { const m = miss.get(k); if (m) m.n++; else miss.set(k, { n: 1, ex }); };
  for (const r of allRows(d["sim/scenarios.json"] ?? [], d["assets/lab-estate.json"])) {
    cov.rows++; cov.byTable[r.table] = (cov.byTable[r.table] ?? 0) + 1;
    const where = `${r.origin}/${r.table}`;
    const l = lsByTable.get(r.table);
    if (!l) { fail(`${r.table}: no log source declares this table`, where); continue; }
    const rep = res.reporter(l, r.row);
    if (!rep || !E(rep)) fail(`${r.table}: reporting asset not in inventory`, `${where} row ${r.i}: ${JSON.stringify(r.row[l.reporter?.column ?? l.reporter?.map ?? "rule"] ?? l.reporter?.fixed)}`);
    else {
      const m = cov.reporters.get(rep) ?? cov.reporters.set(rep, new Map()).get(rep)!;
      m.set(l.id, (m.get(l.id) ?? 0) + 1);
      const h = E(rep)!;
      if (h.type === "host" && !(h.data.logs ?? []).includes(l.id)) fail(`${h.label} produced ${l.id} rows but ${l.id} is not onboarded on it`, where);
    }
    if (r.table === "Firewall") fwHits.set(String(r.row.rule), (fwHits.get(String(r.row.rule)) ?? 0) + 1);
    for (const c of HOST_COLS) if (c in r.row && !isBlank(r.row[c]) && !res.host(r.row[c]) && !res.isUnknownDevice(r.row[c])) fail(`${r.table}.${c}: host not in inventory`, `${where}: ${r.row[c]}`);
    for (const c of IP_COLS) if (isInternalIp(r.row[c]) && !res.ip(r.row[c])) fail(`${r.table}.${c}: internal IP not in IPAM`, `${where}: ${r.row[c]}`);
    for (const c of USER_COLS) if (c in r.row) {
      const u = res.user(r.row[c]);
      cov.identities[u.kind] = (cov.identities[u.kind] ?? 0) + 1;
      if (u.directory && !u.id) fail(`${r.table}.${c}: directory identity not in the company model`, `${where}: ${r.row[c]}`);
    }
  }
  for (const [k, v] of miss) P.push({ file: "assets/", msg: `${k} (${v.n} rows, e.g. ${v.ex})` });

  /* 4 — vulnerabilities */
  const sla = cm.policy.slaDays;
  const cves = new Map<string, any>(cm.vulnerabilities.map((v: any) => [v.id, v]));
  const hosts = new Map<string, any>(inv.hosts.map((h: any) => [h.id, h]));
  for (const f of cm.findings) {
    const h = hosts.get(f.asset);
    if (!h) { P.push({ file: "assets/cmdb.json", msg: `${f.id}: asset ${f.asset} missing` }); continue; }
    if (f.vulnerability) {
      const v = cves.get(f.vulnerability);
      if (!v) P.push({ file: "assets/cmdb.json", msg: `${f.id}: ${f.vulnerability} not in the CVE catalogue` });
      else if (!v.affects.some((s: string) => h.software.includes(s))) P.push({ file: "assets/cmdb.json", msg: `${f.id}: ${h.name} does not run software affected by ${v.cve}` });
    } else if (!f.check) P.push({ file: "assets/cmdb.json", msg: `${f.id}: neither a CVE nor a configuration check` });
    const due = new Date(Date.parse(f.firstSeen) + sla[f.severity] * 864e5).toISOString().slice(0, 10);
    if (f.dueBy !== due) P.push({ file: "assets/cmdb.json", msg: `${f.id}: due ${f.dueBy}, SLA says ${due}` });
    if (f.status === "exception" && !cm.exceptions.some((x: any) => x.id === f.exception && x.findings.includes(f.id))) P.push({ file: "assets/cmdb.json", msg: `${f.id}: exception ${f.exception} does not cover it` });
  }
  for (const x of cm.exceptions) for (const f of x.findings) if (!cm.findings.some((y: any) => y.id === f)) P.push({ file: "assets/cmdb.json", msg: `${x.id}: unknown finding ${f}` });
  // every host that runs affected software has a finding (the scanner would see it)
  for (const h of inv.hosts) for (const v of cm.vulnerabilities) if (v.affects.some((s: string) => h.software.includes(s)) && !cm.findings.some((f: any) => f.asset === h.id && f.vulnerability === v.id)) P.push({ file: "assets/cmdb.json", msg: `${h.name} runs software affected by ${v.cve} but has no finding` });

  /* 5 — network */
  for (const r of cm.firewallRules) if ((fwHits.get(r.name) ?? 0) !== r.hits) P.push({ file: "assets/cmdb.json", msg: `${r.id}: ${r.hits} hits recorded, ${fwHits.get(r.name) ?? 0} rows carry the rule` });
  for (const name of fwHits.keys()) if (!cm.firewallRules.some((r: any) => r.name === name)) P.push({ file: "assets/cmdb.json", msg: `firewall rule '${name}' appears in logs but not in the rule base` });
  const DOC_IP = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+/;
  for (const n of cm.nat) if (!DOC_IP.test(n.public)) P.push({ file: "assets/cmdb.json", msg: `${n.id}: public address ${n.public} is not a documentation range` });
  for (const x of cm.external) if (x.kind === "public IP" && !DOC_IP.test(x.name)) P.push({ file: "assets/cmdb.json", msg: `${x.id}: ${x.name} is not a documentation range` });

  /* 6 — CVE IDs mentioned in content must be real (catalogued) */
  const known = new Set<string>([...cm.vulnerabilities.map((v: any) => v.cve), ...(d["kb/cve-reference.json"]?.cves ?? []).map((v: any) => v.cve)]);
  for (const [file, v] of Object.entries(d)) {
    if (file === "assets/cmdb.json" || file === "kb/cve-reference.json" || file.startsWith("attack/") || file.startsWith("quality/")) continue;
    for (const m of new Set(JSON.stringify(v).match(/CVE-\d{4}-\d{4,7}/g) ?? [])) if (!known.has(m)) R.push({ check: "cve-not-in-catalogue", key: `${file}#${m}`, msg: `${m} in ${file} is not in the CVE catalogue (real CVE IDs only)` });
  }
  return { problems: P, ratchet: R, coverage: cov };
}
