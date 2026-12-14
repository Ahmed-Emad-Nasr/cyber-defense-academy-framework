/** Build-time detection library: rules (YAML), catalogue, backtests, quality scores. Cached for all pages. */
import fs from "node:fs";
import path from "node:path";
import * as yaml from "js-yaml";
import { load } from "./load.ts";
import { backtest, labelsFor, sigmaText, type DetRule, type Backtest } from "../lib/detection/backtest.ts";
import { rubric, adsScore, suggestions } from "../lib/detection/quality.ts";
import { tableOf } from "../lib/detection/schema.ts";

(globalThis as any).jsyaml = yaml;
export interface LibRule extends DetRule { file: string; yamlText: string; bt: Backtest; quality: ReturnType<typeof rubric>; ads: Record<string, string>; adsPct: number; table: string | null }
let cache: { rules: LibRule[]; catalog: any[]; attackName: (t: string) => string; tactics: Record<string, string[]> } | null = null;

export function detections() {
  if (cache) return cache;
  const { data } = load();
  const root = path.resolve(process.cwd(), "data/detections/rules");
  const scenarios = data["sim/scenarios.json"], lab = data["assets/lab-estate.json"];
  labelsFor(scenarios);
  const ATT = data["attack/attack.json"];
  const tech = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques } as Record<string, { name: string; tactics: string[] }>;
  const rules: LibRule[] = fs.readdirSync(root).filter(f => f.endsWith(".yml")).sort().map(f => {
    const yamlText = fs.readFileSync(path.join(root, f), "utf8");
    const r = yaml.load(yamlText) as DetRule & { ads: Record<string, string> };
    const bt = backtest(r, scenarios, lab);
    const expected = [...new Set(bt.positives.flatMap(k => labelsFor(scenarios).flatMap(l => l.alerts.filter(a => a.key === k).flatMap(a => a.rows.map(id => id.split(":")[0])))))];
    return { ...r, file: f, yamlText, bt, quality: rubric(r, bt, expected), ads: r.ads, adsPct: adsScore(r.ads, (r.attack ?? []) as string[]).score, table: tableOf(r.logsource) };
  });
  const catalog = data["detections/catalog.json"].rules;
  cache = { rules, catalog, attackName: t => tech[t]?.name ?? t, tactics: Object.fromEntries(Object.entries(tech).map(([k, v]) => [k, v.tactics])) };
  return cache;
}
export { sigmaText, suggestions };

/** ATT&CK enterprise tactics in kill-chain order (v20.1: Defense Evasion split into Stealth and Defense Impairment) */
export const TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];

/** technique → { library rules, catalogue entries } grouped by tactic, for the coverage heat map */
export function heatmap() {
  const { rules, catalog, tactics } = detections();
  const t = new Map<string, { lib: Set<string>; cat: number }>();
  const add = (id: string) => (t.get(id) ?? t.set(id, { lib: new Set(), cat: 0 }).get(id)!);
  for (const r of rules) for (const a of (r.attack ?? []) as string[]) add(a).lib.add(r.id);
  for (const c of catalog) for (const a of c.attack) add(a).cat++;
  const byTactic: Record<string, [string, { lib: Set<string>; cat: number }][]> = {};
  for (const [id, v] of t) for (const tac of tactics[id] ?? ["other"]) (byTactic[tac] ??= []).push([id, v]);
  for (const k of Object.keys(byTactic)) byTactic[k].sort((a, b) => b[1].lib.size - a[1].lib.size || b[1].cat - a[1].cat || a[0].localeCompare(b[0]));
  return byTactic;
}

/** emulation & validation test cases, one per rule: what to run in the lab, which telemetry must appear, and the
 *  labelled simulator events the rule must (and must not) alert on — exported for reuse by the simulator */
export function testCases() {
  const { rules } = detections();
  return rules.map(r => ({
    rule: r.id, title: r.title, table: r.table, attack: r.attack ?? [],
    emulate: String(r.ads?.validation ?? ""),
    expect: { alertsOn: r.bt.caught, mustNotAlertOnBaselineMoreThanPerDay: Math.max(1, Math.ceil(r.bt.noisePerDay)), minPrecision: r.thresholds?.precision ?? 0.75, minRecall: r.thresholds?.recall ?? 0.8 },
    positives: r.bt.positives,
  }));
}

import { decodeRow } from "../lib/logs/rows.ts";
/** "S3:Sysmon:12" → decoded row of that scenario's estate */
export function rowById(key: string) {
  const { data } = load();
  const [sid, table, i] = key.split(":");
  const s = data["sim/scenarios.json"].find((x: any) => x.id === sid);
  const t = s?.estate.tables[table];
  return t && t.rows[Number(i)] ? (decodeRow(t, t.rows[Number(i)]) as Record<string, any>) : undefined;
}
/** values the CMDB documents as approved software / applications (used to justify FP exclusions) */
export function knownBenign(): Record<string, string> {
  const cm = load().data["assets/cmdb.json"];
  const out: Record<string, string> = {};
  for (const s of cm.software) out[s.name] = `approved software ${s.name} ${s.version} (${s.id})`;
  for (const a of cm.applications) out[a.name] = `business application ${a.name} (${a.id})`;
  return out;
}
