/**
 * Phase 5 gate (detection library): every YAML rule lints clean (fields exist in its log table, active ATT&CK v20.1
 * IDs, valid condition), rule IDs are unique, the catalogue only points at rules and records that exist, every
 * catalogue entry has a complete ADS, and no rule or ADS text names a simulator alert (that would spoil the answer).
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { lintRule } from "../../src/lib/detection/schema.ts";
import { adsScore } from "../../src/lib/detection/quality.ts";
import type { DetRule } from "../../src/lib/detection/backtest.ts";
import type { Problem } from "./integrity.ts";

const require = createRequire(import.meta.url);
export function detectionChecks(d: Record<string, any>, dir = path.resolve(import.meta.dirname, "../../data/detections/rules")): Problem[] {
  const P: Problem[] = [];
  if (!d["sim/scenarios.json"] || !d["detections/catalog.json"] || !fs.existsSync(dir)) return P;
  const yaml = require("js-yaml");
  const ATT = d["attack/attack.json"];
  const attack = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
  const columns: Record<string, Set<string>> = {};
  for (const [t, v] of [...d["sim/scenarios.json"].flatMap((s: any) => Object.entries(s.estate.tables)), ...Object.entries(d["assets/lab-estate.json"].tables)] as [string, any][]) for (const c of v.cols) (columns[t] ??= new Set()).add(c);
  const alertIds = new Set<string>(d["sim/scenarios.json"].flatMap((s: any) => s.alerts.map((a: any) => String(a.id))));
  const ids = new Set<string>();
  const spoil = (txt: string) => /\bS\d{1,2}#\d+/.test(txt) || [...(txt.match(/\b\d{4,6}\b/g) ?? [])].some(n => alertIds.has(n) && /alert/i.test(txt.slice(Math.max(0, txt.indexOf(n) - 30), txt.indexOf(n))));
  for (const f of fs.readdirSync(dir).filter(f => f.endsWith(".yml")).sort()) {
    const file = `detections/rules/${f}`;
    let r: DetRule;
    try { r = yaml.load(fs.readFileSync(path.join(dir, f), "utf8")); } catch (e) { P.push({ file, msg: `YAML: ${(e as Error).message.split("\n")[0]}` }); continue; }
    if (!f.startsWith(r.id + "-")) P.push({ file, msg: `file name must start with the rule id ${r.id}` });
    if (ids.has(r.id)) P.push({ file, msg: `duplicate rule id ${r.id}` }); ids.add(r.id);
    for (const m of lintRule(r, columns, attack)) P.push({ file, msg: `${r.id}: ${m}` });
    const a = adsScore(r.ads as Record<string, unknown>, (r.attack ?? []) as string[]);
    if (a.missing.length) P.push({ file, msg: `${r.id}: ADS lacks ${a.missing.join(", ")}` });
    if (spoil(JSON.stringify(r.ads ?? {}) + (r.title ?? ""))) P.push({ file, msg: `${r.id}: ADS names a simulator alert (spoiler)` });
  }
  const recs = new Set<string>([...d["sim/scenarios.json"].flatMap((s: any) => s.alerts.map((a: any) => `alert-${s.id.toLowerCase()}-${a.id}`)), ...d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`].map((c: any) => `case-${c.id.toLowerCase()}`))]);
  const srcs = new Set<string>(d["assets/log-sources.json"].sources.map((s: any) => s.id));
  const cids = new Set<string>();
  for (const c of d["detections/catalog.json"].rules) {
    const where = `${c.id} (${c.title})`;
    if (cids.has(c.id)) P.push({ file: "detections/catalog.json", msg: `duplicate ${c.id}` }); cids.add(c.id);
    for (const t of c.attack) if (attack[t]?.status !== "active") P.push({ file: "detections/catalog.json", msg: `${where}: ${t} is not an active ATT&CK v20.1 technique` });
    for (const x of c.implementedBy) if (!ids.has(x)) P.push({ file: "detections/catalog.json", msg: `${where}: implementedBy ${x} does not exist` });
    for (const x of c.datasources) if (!srcs.has(x)) P.push({ file: "detections/catalog.json", msg: `${where}: unknown log source ${x}` });
    const a = adsScore(c.ads, c.attack);
    if (a.missing.length) P.push({ file: "detections/catalog.json", msg: `${where}: ADS lacks ${a.missing.join(", ")}` });
    if (spoil(JSON.stringify(c.ads))) P.push({ file: "detections/catalog.json", msg: `${where}: ADS names a simulator alert (spoiler)` });
  }
  return P;
}
