/**
 * SOC metrics and learner actions (Phase 7). Pure functions: the dashboards call them with the shared records, the
 * filters and the learner's action log, so every number is computed and every number can be drilled into.
 */
export type ActionKind = "block-ip" | "block-domain" | "block-sender" | "unblock" | "isolate" | "release" | "collect" | "kill" | "quarantine" | "close" | "reopen" | "assign" | "incident" | "playbook" | "approve" | "rollback" | "exclusion";
export interface Action { id: string; t: number; by: string; kind: ActionKind; target: string; ref?: string; verdict?: string; note?: string; undoes?: string; fx?: string }
export interface Alert { k: string; sc: string; id: number; rule: string; sev: string; type: string; t: string; ev: string | null; hosts: string[]; users: string[]; iocs: string[]; v?: string }
export const ACTIONS_KEY = "soc-actions";

/** the state the actions produce; a rollback cancels the action it names */
export function reduce(actions: Action[]) {
  const undone = new Set(actions.filter(a => a.kind === "rollback" && a.undoes).map(a => a.undoes!));
  const live = actions.filter(a => !undone.has(a.id) && a.kind !== "rollback");
  const blocked = new Map<string, Action>(), isolated = new Map<string, Action>(), closed = new Map<string, Action>(), assigned = new Map<string, Action>(), opened = new Map<string, number>();
  for (const a of live) {
    if (a.kind.startsWith("block-")) blocked.set(a.target.toLowerCase(), a);
    if (a.kind === "unblock") blocked.delete(a.target.toLowerCase());
    if (a.kind === "isolate") isolated.set(a.target, a);
    if (a.kind === "release") isolated.delete(a.target);
    if (a.kind === "close") closed.set(a.target, a);
    if (a.kind === "reopen") closed.delete(a.target);
    if (a.kind === "assign") { assigned.set(a.target, a); if (!opened.has(a.target)) opened.set(a.target, a.t); }
  }
  return { live, blocked, isolated, closed, assigned, opened, undone };
}

export interface Filter { from?: string; to?: string; scenario?: string; entity?: string; sev?: string }
export function filterAlerts(alerts: Alert[], f: Filter, labels: Record<string, string> = {}) {
  const q = (f.entity ?? "").trim().toLowerCase();
  return alerts.filter(a => (!f.from || a.t >= f.from) && (!f.to || a.t <= f.to + "T23:59:59Z") && (!f.scenario || a.sc === f.scenario) && (!f.sev || a.sev === f.sev)
    && (!q || [...a.hosts, ...a.users, ...a.iocs].some(x => x.toLowerCase().includes(q) || (labels[x] ?? "").toLowerCase().includes(q)) || a.rule.toLowerCase().includes(q)));
}

export const SLA_DEFAULT: Record<string, number> = { CRITICAL: 15, HIGH: 30, MEDIUM: 240, LOW: 1440 };
/** minutes left before the alert breaches its SLA at the console clock (negative = breached) */
export const slaLeft = (a: Alert, clock: number, sla = SLA_DEFAULT) => Math.round((Date.parse(a.t) + (sla[a.sev] ?? 240) * 6e4 - clock) / 6e4);

const mean = (xs: number[]) => (xs.length ? xs.reduce((s, x) => s + x, 0) / xs.length : null);
const median = (xs: number[]) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };

/** every metric with the record keys behind it (for drill-down) */
export function metrics(alerts: Alert[], actions: Action[], clock: number, sla = SLA_DEFAULT) {
  const st = reduce(actions);
  const released = alerts.filter(a => Date.parse(a.t) <= clock);
  const open = released.filter(a => !st.closed.has(a.k)), closed = released.filter(a => st.closed.has(a.k));
  const breached = open.filter(a => slaLeft(a, clock, sla) < 0);
  const mttdMin = alerts.filter(a => a.ev).map(a => (Date.parse(a.t) - Date.parse(a.ev!)) / 6e4);
  const mttrMin = closed.map(a => (st.closed.get(a.k)!.t - (st.opened.get(a.k) ?? st.closed.get(a.k)!.t)) / 6e4).filter(x => x >= 0);
  const verdicts = closed.map(a => st.closed.get(a.k)!.verdict ?? "");
  const fp = closed.filter(a => /^(FP)$/.test(st.closed.get(a.k)!.verdict ?? ""));
  const graded = closed.filter(a => a.v);
  const right = graded.filter(a => sameVerdict(st.closed.get(a.k)!.verdict, a.v!));
  const bySev: Record<string, string[]> = {}; for (const a of open) (bySev[a.sev] ??= []).push(a.k);
  const byType: Record<string, { n: number; tp: number; fp: number; keys: string[] }> = {};
  for (const a of released) { const x = (byType[a.type] ??= { n: 0, tp: 0, fp: 0, keys: [] }); x.n++; x.keys.push(a.k); const v = st.closed.get(a.k)?.verdict; if (v && /^T/.test(v)) x.tp++; if (v === "FP") x.fp++; }
  const byAnalyst: Record<string, { closed: number; correct: number; graded: number; mttr: number[] }> = {};
  for (const a of closed) { const c = st.closed.get(a.k)!, x = (byAnalyst[c.by] ??= { closed: 0, correct: 0, graded: 0, mttr: [] }); x.closed++; if (a.v) { x.graded++; if (sameVerdict(c.verdict, a.v)) x.correct++; } const o = st.opened.get(a.k); if (o !== undefined) x.mttr.push((c.t - o) / 6e4); }
  return {
    released: released.map(a => a.k), open: open.map(a => a.k), closed: closed.map(a => a.k), breached: breached.map(a => a.k), bySev, byType, byAnalyst,
    mttd: { mean: mean(mttdMin), median: median(mttdMin), n: mttdMin.length }, mttr: { mean: mean(mttrMin), median: median(mttrMin), n: mttrMin.length },
    fpRate: closed.length ? fp.length / closed.length : null, fpKeys: fp.map(a => a.k), accuracy: graded.length ? right.length / graded.length : null, verdicts,
  };
}
/** a learner verdict counts as right when it agrees on malicious vs not (TP/TPA/TPC ≈ TP, BTP and FP and POL distinct) */
export function sameVerdict(mine: string | undefined, truth: string) {
  const norm = (v?: string) => (!v ? "" : /^TP/.test(v) ? "TP" : v);
  return norm(mine) === norm(truth);
}

/** conditional-access evaluation of one sign-in (Entra-style semantics, simplified and documented) */
export interface CaPolicy { id: string; name: string; state: string; users: string; exclude: string[]; apps: "all" | string[]; conditions: Record<string, any>; grant: "mfa" | "block" | "compliant"; anyCondition?: boolean }
export function evalCa(p: CaPolicy, s: Record<string, any>, groups: { breakglass: Set<string>; travel: Set<string>; privileged: Set<string> }): "notApplied" | "success" | "failure" {
  const upn = String(s.UserPrincipalName ?? "").toLowerCase();
  if (p.users === "privileged" && !groups.privileged.has(upn)) return "notApplied";
  if (p.state === "disabled" || p.exclude.some(g => (groups as any)[g]?.has(upn))) return "notApplied";
  if (p.apps !== "all" && !p.apps.includes(String(s.AppDisplayName))) return "notApplied";
  const c = p.conditions, tests: boolean[] = [];
  if (c.location) tests.push(c.location.includes(String(s.Location)));
  if (c.locationNot) tests.push(!!s.Location && !c.locationNot.includes(String(s.Location)));
  if (c.risk) tests.push(c.risk.includes(String(s.RiskLevel)));
  if (c.clientApp) tests.push(c.clientApp.includes(String(s.ClientAppUsed)));
  if (c.app) tests.push(c.app.includes(String(s.AppDisplayName)));
  if (c.compliant !== undefined) tests.push(String(s.IsCompliant) === String(c.compliant));
  if (tests.length && !(p.anyCondition ? tests.some(Boolean) : tests.every(Boolean))) return "notApplied";
  if (p.grant === "block") return "failure";
  if (p.grant === "compliant") return String(s.IsCompliant) === "true" ? "success" : "failure";
  return /multiFactor|previouslySatisfied/i.test(String(s.AuthenticationRequirement)) ? "success" : "failure";
}
