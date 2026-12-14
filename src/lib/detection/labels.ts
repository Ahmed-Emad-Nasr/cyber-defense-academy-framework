/**
 * Ground-truth labels for detection backtests. Each simulator alert carries an investigation query (`truth.check`)
 * that returns the events behind it; those events are labelled with the alert and its verdict. A detection rule is
 * then measured against these labels: hits on rows of true-positive alerts are TPs, hits on rows of false-positive
 * alerts or on unlabelled rows are FPs, and positive alerts whose rows the rule never hits are FNs.
 */
import { QE, type Estate } from "../query-engine/index.ts";

export interface AlertLabel { key: string; scenario: string; id: string; rule: string; type: string; v: string; malicious: boolean; rows: string[] }
export interface AttackContext { entities: Set<string>; from: number; to: number; alert: string }
export interface ScenarioLabels { id: string; rowAlerts: Map<string, string[]>; alerts: AlertLabel[]; rowCount: number; contexts: AttackContext[] }
/** host / user / source-address values of a row (lower-case), used to place unlabelled events in an attack's context */
export const CONTEXT_FIELDS = ["Computer", "host", "Host", "User", "user", "UserPrincipalName", "UserId", "RecipientEmailAddress", "src_ip", "IpAddress", "SrcIp", "clientip", "sourceIP"];
export const rowEntities = (r: Record<string, unknown>) => CONTEXT_FIELDS.map(f => r[f]).filter(v => typeof v === "string" && v.length > 2 && !/^(NT AUTHORITY|SYSTEM$)/i.test(v as string)).map(v => String(v).toLowerCase().replace(/^corp\\/, "").replace(/@corp\.example$/, ""));
export const MALICIOUS_VERDICTS = new Set(["TP", "TPA", "TPC"]);

/** event rows (with _id) behind a query: drop trailing pipeline stages until the result is raw events again */
export function eventsOf(q: string): string[] | null {
  const lang = QE.detect(q);
  const parts = q.split(/\s*\|\s*/);
  for (let n = parts.length; n >= 1; n--) {
    const sub = parts.slice(0, n).join(" | ");
    const r = QE.run(sub, lang);
    if (r.ok && (r.rows.length === 0 || r.rows[0]._id !== undefined)) return r.rows.map(x => String(x._id));
  }
  return null;
}

export function scenarioLabels(s: { id: string; estate: Estate; alerts: any[] }): ScenarioLabels {
  QE.load(s.estate);
  const rowAlerts = new Map<string, string[]>();
  const alerts: AlertLabel[] = [];
  const contexts: AttackContext[] = [];
  const all = QE.run("index=* | head 1000000");
  const byId = new Map<string, Record<string, unknown>>(all.ok ? all.rows.map(r => [String(r._id), r]) : []);
  for (const a of s.alerts) {
    const key = `${s.id}#${a.id}`;
    let rows = eventsOf(String(a.truth.check ?? "")) ?? [];
    // an empty investigation query is often the point ("no one clicked"); then the alert's own event is the row behind it:
    // events that carry at least two of the alert's distinctive values (sender, recipient, file, address…)
    if (!rows.length) {
      const vals = [...new Set<string>(a.f.flatMap((p: any) => String(p[1]).toLowerCase().split(/[\s,;()]+/)).filter((v: string) => v.length >= 6 && /[.@\\_-]|\d/.test(v) && !/^\d{4}-\d{2}-\d{2}$|^\d{2}:\d{2}/.test(v)))];
      const need = Math.min(2, vals.length);
      if (need) rows = [...byId.values()].filter(r => vals.filter(v => String(r._raw ?? "").toLowerCase().includes(v)).length >= need).map(r => String(r._id));
    }
    for (const r of rows) (rowAlerts.get(r) ?? rowAlerts.set(r, []).get(r)!).push(key);
    alerts.push({ key, scenario: s.id, id: String(a.id), rule: a.rule, type: a.type, v: a.truth.v, malicious: MALICIOUS_VERDICTS.has(a.truth.v), rows });
    // attack context: the hosts/users/addresses of a malicious alert's events, from 2 h before to 2 h after them
    if (MALICIOUS_VERDICTS.has(a.truth.v) && rows.length) {
      const rs = rows.map(id => byId.get(id)).filter(Boolean) as Record<string, unknown>[];
      const ts = rs.map(r => Number(r._time)).filter(Number.isFinite);
      const ents = new Set(rs.flatMap(rowEntities));
      if (ts.length && ents.size) contexts.push({ entities: ents, from: Math.min(...ts) - 7200, to: Math.max(...ts) + 7200, alert: key });
    }
  }
  const rowCount = Object.values(s.estate.tables).reduce((n, t) => n + t.rows.length, 0);
  return { id: s.id, rowAlerts, alerts, rowCount, contexts };
}
