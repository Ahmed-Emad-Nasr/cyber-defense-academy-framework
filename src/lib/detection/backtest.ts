/**
 * Detection backtesting (prompt §6): run a Sigma-style rule over every simulator scenario estate (labelled by the
 * alerts' ground truth) and over the query-lab estate (baseline telemetry), and report TP/FP/FN, precision, recall,
 * noise per day and the cost of the search. Works in Node (CI, build) and in the browser (rule editor).
 */
import { QE, type Estate } from "../query-engine/index.ts";
import { scenarioLabels, rowEntities, type ScenarioLabels } from "./labels.ts";

export interface Threshold { count: number; window: number; by?: string[]; distinct?: string }
export interface DetRule {
  id: string; title: string; status?: string; logsource: Record<string, string>; detection: Record<string, unknown>;
  threshold?: Threshold | null; covers?: string[]; attack?: string[]; spl?: string; thresholds?: { precision?: number; recall?: number };
  [k: string]: unknown;
}
/** how an alert the rule raised was judged: labelled malicious, inside a malicious alert's context, labelled benign, or unlabelled noise */
export type HitClass = "tp" | "tp-context" | "fp" | "noise";
export interface HitAlert { scenario: string; key: string; rows: string[]; first: string; malicious: boolean; cls: HitClass; labelled: string[] }
export interface Backtest {
  ok: boolean; error?: string;
  alerts: HitAlert[]; tp: number; fp: number; precision: number | null; counts: Record<HitClass, number>;
  positives: string[]; caught: string[]; missed: string[]; recall: number | null;
  baselineAlerts: number; baselineDays: number; noisePerDay: number;
  rowsScanned: number; rowsMatched: number; ms: number;
}

type YamlLib = { dump(o: unknown, opts?: unknown): string; load(s: string): unknown };
const yaml = (): YamlLib => (globalThis as any).jsyaml;

/** the Sigma document the local engine runs (title + logsource + detection) */
export function sigmaText(r: Pick<DetRule, "title" | "logsource" | "detection">): string {
  return yaml().dump({ title: r.title, logsource: r.logsource, detection: r.detection }, { lineWidth: 200 });
}

const ENTITY_FIELDS = ["Computer", "host", "Host", "Server", "Device", "UserPrincipalName", "user", "User", "UserId", "Actor", "actor", "userIdentity_arn", "src_ip", "IpAddress", "clientip", "sourceIP", "SrcIp", "RecipientEmailAddress", "Person"];
const entityOf = (r: Record<string, unknown>) => { for (const f of ENTITY_FIELDS) if (r[f] !== undefined && r[f] !== null && r[f] !== "") return `${f}=${r[f]}`; return "-"; };

/** matched rows → alerts: threshold groups, or one alert per entity per 30 minutes */
export function groupHits(rows: Record<string, any>[], th?: Threshold | null): Record<string, any>[][] {
  const groups = new Map<string, Record<string, any>[]>();
  const win = (th?.window ?? 30) * 60;
  for (const r of rows) {
    const by = th?.by?.length ? th.by.map(f => `${f}=${r[f]}`).join("&") : entityOf(r);
    const k = `${by}@${Math.floor(Number(r._time) / win)}`;
    (groups.get(k) ?? groups.set(k, []).get(k)!).push(r);
  }
  let out = [...groups.values()];
  if (th) out = out.filter(g => (th.distinct ? new Set(g.map(r => String(r[th.distinct!]))).size : g.length) >= th.count);
  return out;
}

export function runRuleOn(rule: DetRule): { rows: Record<string, any>[]; error?: string } {
  const r = QE.run(sigmaText(rule), "sigma");
  if (!r.ok) return { rows: [], error: r.error };
  return { rows: r.rows as Record<string, any>[] };
}

let labelCache: ScenarioLabels[] | null = null;
export function labelsFor(scenarios: { id: string; estate: Estate; alerts: any[] }[]) {
  if (!labelCache) labelCache = scenarios.map(scenarioLabels);
  return labelCache;
}

/** positive alerts for a rule: malicious alerts whose rule name matches one of `covers` */
export function positivesOf(rule: DetRule, labels: ScenarioLabels[]): string[] {
  const res = (rule.covers ?? []).map(c => new RegExp(c, "i"));
  return labels.flatMap(l => l.alerts.filter(a => a.malicious && res.some(re => re.test(a.rule))).map(a => a.key));
}

export function backtest(rule: DetRule, scenarios: { id: string; estate: Estate; alerts: any[] }[], baseline?: Estate, positives?: string[]): Backtest {
  const t0 = Date.now();
  const labels = labelsFor(scenarios);
  const pos = positives ?? positivesOf(rule, labels);
  const alerts: HitAlert[] = [];
  let rowsScanned = 0, rowsMatched = 0;
  const caught = new Set<string>();
  for (let i = 0; i < scenarios.length; i++) {
    const s = scenarios[i], L = labels[i];
    QE.load(s.estate);
    const { rows, error } = runRuleOn(rule);
    if (error) return { ok: false, error, alerts: [], tp: 0, fp: 0, precision: null, counts: { tp: 0, "tp-context": 0, fp: 0, noise: 0 }, positives: pos, caught: [], missed: pos, recall: null, baselineAlerts: 0, baselineDays: 0, noisePerDay: 0, rowsScanned: 0, rowsMatched: 0, ms: Date.now() - t0 };
    rowsScanned += L.rowCount;
    for (const g of groupHits(rows, rule.threshold)) {
      const ids = g.map(r => String(r._id));
      rowsMatched += ids.length;
      const labelled = [...new Set(ids.flatMap(id => L.rowAlerts.get(id) ?? []))];
      let cls: HitClass = labelled.some(k => L.alerts.find(a => a.key === k)?.malicious) ? "tp" : labelled.length ? "fp" : "noise";
      // incident-level view: an event on an attacked host/user inside the attack window belongs to that attack, so an
      // unlabelled hit there is a true positive and every malicious alert of that context counts as caught
      const ctx = L.contexts.filter(c => g.some(r => { const t = Number(r._time); return t >= c.from && t <= c.to && rowEntities(r).some(x => c.entities.has(x)); }));
      if (cls === "noise" && ctx.length) cls = "tp-context";
      if (cls === "tp" || cls === "tp-context") for (const c of ctx) caught.add(c.alert);
      for (const k of labelled) caught.add(k);
      const first = g.reduce((m, r) => (r.TimeGenerated < m ? r.TimeGenerated : m), String(g[0].TimeGenerated ?? ""));
      alerts.push({ scenario: s.id, key: `${s.id}:${ids[0]}`, rows: ids, first, malicious: cls === "tp" || cls === "tp-context", cls, labelled });
    }
  }
  let baselineAlerts = 0, baselineDays = 0;
  if (baseline) {
    QE.load(baseline);
    const { rows } = runRuleOn(rule);
    baselineAlerts = groupHits(rows, rule.threshold).length;
    baselineDays = Math.max(1, Math.round((Date.parse(String(baseline.end)) - Date.parse(String(baseline.start))) / 864e5)) || 3;
  }
  const tp = alerts.filter(a => a.malicious).length, fp = alerts.length - tp;
  const counts = { tp: 0, "tp-context": 0, fp: 0, noise: 0 } as Record<HitClass, number>; for (const a of alerts) counts[a.cls]++;
  const caughtPos = pos.filter(k => caught.has(k));
  return {
    ok: true, alerts, tp, fp, counts, precision: alerts.length ? tp / alerts.length : null,
    positives: pos, caught: caughtPos, missed: pos.filter(k => !caught.has(k)), recall: pos.length ? caughtPos.length / pos.length : null,
    baselineAlerts, baselineDays, noisePerDay: baselineDays ? baselineAlerts / baselineDays : 0,
    rowsScanned, rowsMatched, ms: Date.now() - t0,
  };
}
