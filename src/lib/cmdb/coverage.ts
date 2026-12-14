/**
 * Detection coverage (Phase 3 view; the detection library itself arrives in Phase 5): which rules fired on which
 * assets, and which ATT&CK techniques those rules cover. Sources: case `ttp`/`mitre` + `rule`, and simulator alerts
 * (rule name + technique IDs stated in the alert or its ground truth).
 */
import type { Registry } from "../entities/registry.ts";

export const TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];
const TID = /\bT\d{4}(?:\.\d{3})?\b/g;

export function detectionCoverage(d: Record<string, any>, reg: Registry) {
  const tech = d["attack/attack.json"].enterprise.techniques as Record<string, { name: string; status: string; tactics: string[] }>;
  const byTech = new Map<string, Set<string>>();      // top-level technique → rules
  const byAsset = new Map<string, Set<string>>();     // asset → rules
  const techOfRule = new Map<string, Set<string>>();
  const add = (rule: string, ids: string[], refs: string[]) => {
    if (!rule) return;
    for (const t of ids) { if (!tech[t] || tech[t].status !== "active") continue; const top = t.split(".")[0]; (byTech.get(top) ?? byTech.set(top, new Set()).get(top)!).add(rule); (techOfRule.get(rule) ?? techOfRule.set(rule, new Set()).get(rule)!).add(t); }
    for (const r of refs) (byAsset.get(r) ?? byAsset.set(r, new Set()).get(r)!).add(rule);
  };
  for (const o of d["cases/_order.json"].files) for (const c of d[`cases/${o.file}.json`]) {
    const ids = [...new Set([...(c.ttp ?? []).map((x: any) => String(x[0])), ...JSON.stringify(c.mitre ?? []).match(TID) ?? []])];
    add(String(c.rule ?? c.title), ids, c.refs ?? []);
  }
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) add(a.rule, [...new Set(JSON.stringify([a.f, a.truth]).match(TID) ?? [])], a.refs ?? []);
  const tactics = TACTIC_ORDER.map(k => ({ key: k, ...d["attack/attack.json"].enterprise.tactics[k] }));
  const grid = tactics.map(t => ({ ...t, techniques: Object.entries(tech).filter(([id, x]) => !id.includes(".") && x.status === "active" && x.tactics.includes(t.key)).map(([id, x]) => ({ id, name: x.name, rules: byTech.get(id)?.size ?? 0 })).sort((a, b) => b.rules - a.rules || a.name.localeCompare(b.name)) }));
  return { byTech, byAsset, techOfRule, grid, rules: techOfRule.size };
}
