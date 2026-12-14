/**
 * CMDB view model, computed from data/ + the entity registry. Shared by the Astro CMDB pages and by gen.ts, which
 * emits the same rows as a classic script (assets/data/cmdb-index.js) for the offline inventory table.
 */
import type { Registry, EType } from "../entities/registry.ts";
import { ASSET_TYPES, TYPE_INFO } from "../entities/registry.ts";
import { allRows } from "../logs/rows.ts";
import { makeResolver } from "./resolve.ts";
import { riskScore, riskBand, riskParts, type Exposure } from "./risk.ts";

export interface AssetRow {
  id: string; type: EType; cls: string; sub: string; name: string; path: string;
  owner: string; ownerName: string; service: string; serviceName: string;
  criticality: string; classification: string; environment: string; lifecycle: string; zone: string; zoneName: string; site: string;
  exposure: string; edr: string; patch: string; encryption: string; backup: string; tags: string[];
  findings: number; worst: string; tp: number; risk: number; band: string; logs: string[]; observed: Record<string, number>;
}

const CLASS_OF: Partial<Record<EType, string>> = { application: "application", "cloud-resource": "cloud", "saas-app": "saas", "identity-object": "identity", "data-store": "data", "external-asset": "external" };
const SEV_ORDER = ["critical", "high", "medium", "low"];

export function cmdbModel(d: Record<string, any>, reg: Registry) {
  const cm = d["assets/cmdb.json"], lsrc = d["assets/log-sources.json"];
  const E = (id: string) => reg.entities.get(id);
  const label = (id: string | null | undefined) => (id && E(id)?.label) || id || "";
  const path = (id: string) => { const e = E(id); return e ? `entity/${TYPE_INFO[e.type].path}/${e.id}.html` : ""; };

  /* true-positive alerts & cases per entity */
  const tp = new Map<string, number>();
  for (const x of reg.edges) if (x.rel === "references") {
    const r = E(x.from)!;
    if ((r.type === "alert" || r.type === "case") && r.data.v === "TP") tp.set(x.to, (tp.get(x.to) ?? 0) + 1);
  }
  /* open findings per asset */
  const cves = new Map<string, any>(cm.vulnerabilities.map((v: any) => [v.id, v]));
  const open = new Map<string, any[]>();
  for (const f of cm.findings) if (f.status !== "fixed") (open.get(f.asset) ?? open.set(f.asset, []).get(f.asset)!).push(f);
  /* rows each asset reported, per log source */
  const res = makeResolver(d);
  const lsByTable = new Map<string, any>(lsrc.sources.filter((l: any) => l.table).map((l: any) => [l.table, l]));
  const observed = new Map<string, Record<string, number>>();
  for (const r of allRows(d["sim/scenarios.json"], d["assets/lab-estate.json"])) {
    const l = lsByTable.get(r.table); const rep = l && res.reporter(l, r.row);
    if (!rep) continue;
    const o = observed.get(rep) ?? observed.set(rep, {}).get(rep)!;
    o[l.id] = (o[l.id] ?? 0) + 1;
  }

  const rows: AssetRow[] = [];
  for (const e of reg.entities.values()) {
    if (!ASSET_TYPES.includes(e.type)) continue;
    const x = e.data;
    const fs = (open.get(e.id) ?? []).map(f => ({ cvss: f.vulnerability ? cves.get(f.vulnerability).cvss : ({ critical: 9, high: 7.5, medium: 5, low: 3 } as any)[f.severity], kev: f.vulnerability ? cves.get(f.vulnerability).kev : false, sev: f.severity }));
    const exposure: Exposure = x.exposure ?? (e.type === "external-asset" && /public IP|exposed/.test(x.kind) ? "internet" : e.type === "saas-app" || e.type === "cloud-resource" ? "partner" : "internal");
    const isHost = e.type === "host";
    const input = { criticality: x.criticality, exposure, findings: fs, tpRecords: tp.get(e.id) ?? 0, edr: isHost ? x.edr?.status : undefined, patch: isHost ? x.patch?.status : undefined, encryption: x.encryption, portable: ["laptop", "mobile"].includes(x.sub), server: isHost && ["server", "security"].includes(x.class), backup: isHost && x.backup ? x.backup.covered : undefined };
    const risk = riskScore(input);
    const zoneE = E(x.zone);
    rows.push({
      id: e.id, type: e.type, cls: isHost ? x.class : CLASS_OF[e.type] ?? e.type, sub: isHost ? x.sub : (x.kind ?? x.category ?? ""), name: e.label, path: path(e.id),
      owner: x.owner, ownerName: label(x.owner), service: x.service, serviceName: label(x.service),
      criticality: x.criticality, classification: x.classification, environment: x.environment, lifecycle: x.lifecycle, zone: x.zone, zoneName: zoneE?.label ?? x.zone, site: isHost ? x.site : (zoneE?.type === "subnet" ? zoneE.data.site : x.zone),
      exposure, edr: isHost ? x.edr?.status ?? "" : "n/a", patch: isHost ? x.patch?.status ?? "" : "n/a", encryption: x.encryption ?? "n/a",
      backup: x.backup ? (x.backup.covered ? "covered" : "not covered") : "n/a", tags: x.tags ?? [],
      findings: fs.length, worst: fs.map(f => f.sev).sort((a, b) => SEV_ORDER.indexOf(a) - SEV_ORDER.indexOf(b))[0] ?? "", tp: tp.get(e.id) ?? 0,
      risk, band: riskBand(risk), logs: x.logs ?? [], observed: observed.get(e.id) ?? {},
    });
  }
  rows.sort((a, b) => b.risk - a.risk || a.name.localeCompare(b.name));
  const riskOf = (id: string) => { const r = rows.find(x => x.id === id); return r ? { score: r.risk, band: r.band } : null; };
  const partsOf = (id: string) => { const e = E(id); if (!e) return null; const r = rows.find(x => x.id === id)!; const x = e.data; return riskParts({ criticality: x.criticality, exposure: r.exposure as Exposure, findings: (open.get(id) ?? []).map(f => ({ cvss: f.vulnerability ? cves.get(f.vulnerability).cvss : ({ critical: 9, high: 7.5, medium: 5, low: 3 } as any)[f.severity], kev: f.vulnerability ? cves.get(f.vulnerability).kev : false })), tpRecords: r.tp, edr: x.edr?.status, patch: x.patch?.status, encryption: x.encryption, portable: ["laptop", "mobile"].includes(x.sub), server: e.type === "host" && ["server", "security"].includes(x.class), backup: x.backup ? x.backup.covered : undefined }); };
  return { rows, observed, openFindings: open, cves, riskOf, partsOf, label, path };
}

/** percentage helper used by the dashboards */
export const pct = (n: number, d: number) => (d ? Math.round((1000 * n) / d) / 10 : 0);
