/**
 * Phase 6 gate (TIP): the intelligence is internally consistent and consistent with the rest of the company.
 *  1. unique IDs and values; every value is a valid instance of its type; fictional address space only
 *  2. CVEs are catalogued; ATT&CK IDs are active (v20.1); campaign / actor / malware / relationship references exist
 *  3. every indicator an alert names exists in the TIP, with a verdict that does not contradict the alert's ground truth
 *  4. the lab TIP (what the simulator shows analysts) and the TIP agree
 *  5. every sighting points to a real log row that contains the value
 *  6. feed reports and enrichment refer to indicators that exist
 */
import { classify } from "../../src/lib/ti/classify.ts";
import { decodeRow } from "../../src/lib/logs/rows.ts";
import type { Problem } from "./integrity.ts";

const DOC4 = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/;
const PRIV = (v: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(v) || /corp\.example$/i.test(v);
const MAL = new Set(["TP", "TPA", "TPC"]);

export function tiChecks(d: Record<string, any>): Problem[] {
  const P: Problem[] = [];
  if (!d["ti/intel.json"] || !d["ti/objects.json"] || !d["ti/feeds.json"]) return P;
  const obs = d["ti/indicators.json"].indicators as any[], intel = d["ti/intel.json"].indicators as any[], O = d["ti/objects.json"], F = d["ti/feeds.json"];
  const all = [...obs.map(i => ["ti/indicators.json", i] as const), ...intel.map(i => ["ti/intel.json", i] as const)];
  const ATT = d["attack/attack.json"], tech = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
  const cves = new Set<string>([...d["kb/cve-reference.json"].cves.map((c: any) => c.cve), ...d["assets/cmdb.json"].vulnerabilities.map((v: any) => v.cve)]);
  const camps = new Set(O.campaigns.map((c: any) => c.id)), mals = new Set(O.malware.map((m: any) => m.id)), actorCodes = new Set(O.actors.map((a: any) => a.code));
  const ids = new Set<string>(), vals = new Map<string, string>();
  /* 1 & 2 */
  for (const [file, i] of all) {
    if (ids.has(i.id)) P.push({ file, msg: `duplicate indicator id ${i.id}` }); ids.add(i.id);
    const k = `${i.type}|${i.value.toLowerCase()}`; if (vals.has(k)) P.push({ file, msg: `${i.type} ${i.value} is in the TIP twice (${vals.get(k)}, ${i.id})` }); vals.set(k, i.id);
    if (classify(i.value, i.type) !== i.type && !(i.type === "ip" && classify(i.value) === "ip")) P.push({ file, msg: `${i.id}: '${i.value}' is not a valid ${i.type}` });
    if (file === "ti/intel.json") {
      if (i.type === "ip" && !DOC4.test(i.value)) P.push({ file, msg: `${i.id}: ${i.value} is outside RFC 5737` });
      if (i.type === "ipv6" && !/^2001:db8:/i.test(i.value)) P.push({ file, msg: `${i.id}: ${i.value} is outside 2001:db8::/32 (RFC 3849)` });
      if (["domain", "email", "url"].includes(i.type) && !/\.example(?:[/:?#]|$)/i.test(i.value.replace(/^.*@/, ""))) P.push({ file, msg: `${i.id}: ${i.value} must use a .example domain` });
      for (const c of i.campaigns) if (!camps.has(c)) P.push({ file, msg: `${i.id}: unknown campaign ${c}` });
      for (const m of i.malware ?? []) if (!mals.has(m)) P.push({ file, msg: `${i.id}: unknown malware/tool ${m}` });
    }
    if (i.type === "cve" && !cves.has(i.value)) P.push({ file, msg: `${i.id}: ${i.value} is not in the CVE catalogue (real CVEs only)` });
    if (i.type === "sigma" && !d["detections/catalog.json"]?.rules.some((c: any) => c.implementedBy.includes(i.value)) && !/^det-\d{3}$/.test(i.value)) P.push({ file, msg: `${i.id}: unknown library rule ${i.value}` });
    for (const t of i.techniques ?? []) if (tech[t]?.status !== "active") P.push({ file, msg: `${i.id}: ATT&CK ${t} is not active in v20.1` });
    if (i.campaign && !camps.has(i.campaign)) P.push({ file, msg: `${i.id}: unknown campaign ${i.campaign}` });
    if (i.actor && !actorCodes.has(i.actor)) P.push({ file, msg: `${i.id}: unknown actor ${i.actor}` });
    if (Date.parse(i.validUntil) <= Date.parse(i.firstSeen) || Date.parse(i.lastSeen) < Date.parse(i.firstSeen)) P.push({ file, msg: `${i.id}: first/last seen and valid-until are out of order` });
  }
  for (const c of O.campaigns) for (const t of c.techniques) if (tech[t]?.status !== "active") P.push({ file: "ti/objects.json", msg: `${c.id}: ATT&CK ${t} is not active in v20.1` });
  for (const m of O.malware) for (const t of m.techniques) if (tech[t]?.status !== "active") P.push({ file: "ti/objects.json", msg: `${m.id}: ATT&CK ${t} is not active in v20.1` });
  const objIds = new Set<string>([...O.actors, ...O.intrusionSets, ...O.campaigns, ...O.malware, ...O.infrastructure, ...O.reports].map((x: any) => x.id));
  const scen = new Set(d["sim/scenarios.json"].map((s: any) => `scenario-${s.id.toLowerCase()}`));
  const known = (x: string) => objIds.has(x) || ids.has(x) || !!tech[x] || /^det-\d{3}$/.test(x) || scen.has(x);
  for (const r of O.relationships) if (!known(r.source) || !known(r.target)) P.push({ file: "ti/objects.json", msg: `relationship ${r.source} ${r.type} ${r.target}: unknown endpoint` });
  /* 3 — alerts' indicators exist with a non-contradicting verdict */
  const byVal = new Map<string, any>(obs.map(i => [i.value.toLowerCase(), i]));
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) for (const raw of a.truth.iocs ?? []) {
    const v = String(raw).trim().replace(/^((?:\d{1,3}\.){3}\d{1,3}):\d+$/, "$1"), t = classify(v);
    if (!t || PRIV(v) || !["filename", "filepath", "ip", "domain", "url", "email", "sha256", "md5", "sha1", "cve"].includes(t) || (t === "cve" && !cves.has(v))) continue;
    const i = byVal.get(v.toLowerCase());
    if (!i) { P.push({ file: "sim/scenarios.json", msg: `${s.id}#${a.id}: indicator ${v} is not in the TIP` }); continue; }
    if (MAL.has(a.truth.v) && i.verdict === "clean" && !i.role) P.push({ file: "ti/indicators.json", msg: `${i.id}: clean in the TIP, but ${s.id}#${a.id} is a true positive naming it` });
    if (a.truth.v === "FP" && i.verdict === "malicious") P.push({ file: "ti/indicators.json", msg: `${i.id}: malicious in the TIP, but ${s.id}#${a.id} is a false positive naming it` });
  }
  /* 4 — lab TIP agrees */
  for (const [v, x] of Object.entries(d["ti/lab-ti.json"]) as [string, any][]) { const i = byVal.get(v.toLowerCase()); if (i && i.verdict !== (x[0] === "unknown" ? "unknown" : x[0])) P.push({ file: "ti/indicators.json", msg: `${i.id}: TIP says ${i.verdict}, lab TIP says ${x[0]}` }); }
  /* 5 — sightings are real rows containing the value */
  const estates = new Map<string, any>([...d["sim/scenarios.json"].map((s: any) => [s.id, s.estate]), ["LAB", d["assets/lab-estate.json"]]]);
  for (const [file, i] of all) for (const ref of i.sightings ?? []) {
    const [o, t, n] = ref.split(":"), tb = estates.get(o)?.tables[t], raw = tb?.rows[Number(n)];
    if (!raw) { P.push({ file, msg: `${i.id}: sighting ${ref} is not a log row` }); continue; }
    const txt = Object.values(decodeRow(tb, raw)).join("\u0001").toLowerCase();
    if (!txt.includes(i.value.toLowerCase())) P.push({ file, msg: `${i.id}: sighting ${ref} does not contain ${i.value}` });
  }
  /* 6 — feeds and enrichment */
  const feedIds = new Set(F.feeds.map((f: any) => f.id));
  for (const e of F.entries) { if (!feedIds.has(e.feed)) P.push({ file: "ti/feeds.json", msg: `unknown feed ${e.feed}` }); if (!vals.has(`${e.type}|${e.value.toLowerCase()}`)) P.push({ file: "ti/feeds.json", msg: `${e.feed} reports ${e.type} ${e.value}, which is not in the TIP` }); }
  for (const [, i] of all) for (const f of i.feeds ?? []) if (!feedIds.has(f)) P.push({ file: "ti/intel.json", msg: `${i.id}: unknown feed ${f}` });
  const E = d["ti/enrichment.json"];
  for (const [dom, x] of Object.entries(E.domains) as [string, any][]) { if (!vals.has(`domain|${dom}`)) P.push({ file: "ti/enrichment.json", msg: `whois for ${dom}, which is not in the TIP` }); for (const p of x.pdns) if (!vals.has(`ip|${p.value}`) && !vals.has(`ipv6|${p.value}`)) P.push({ file: "ti/enrichment.json", msg: `passive DNS ${dom} → ${p.value}: address not in the TIP` }); }
  return P;
}
