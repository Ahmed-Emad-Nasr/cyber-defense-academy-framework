/**
 * Phase 10 gate (scenario DSL + taxonomy). For every compiled (DSL) scenario:
 *  1. learning metadata present (tier, objectives, prerequisites, ATT&CK active, expected evidence)
 *  2. verdict mix: at least one true positive, one false positive and one benign/authorised/policy case
 *  3. every true-positive IOC appears in a log row of the scenario
 *  4. every alert's check query runs and returns rows
 *  5. an ideal report scores ≥ 90 and a deliberately wrong one ≤ 30 (same grader as the simulator)
 * Platform-wide (taxonomy): no alert archetype appears more than twice; legacy repeats are ratcheted.
 */
import { QE } from "../../src/lib/query-engine/index.ts";
import { simScore } from "../../src/lib/grading/index.ts";
import type { Problem } from "./integrity.ts";

export const TIERS = ["Fresher", "L1", "L2", "L3", "Senior"];
export const archetypeKey = (rule: string) => String(rule).toLowerCase().replace(/^[a-z]{2,6}-\d{2,6}\s+/i, "").replace(/\b\d+\b/g, "#").replace(/[^a-z#]+/g, " ").trim();

export function taxonomyUsage(d: Record<string, any>) {
  const use = new Map<string, string[]>();
  const add = (rule: string, where: string) => { const k = archetypeKey(rule); (use.get(k) ?? use.set(k, []).get(k)!).push(where); };
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) add(a.truth?.archetype ?? a.rule, `${s.id}#${a.id}`);
  for (const o of d["cases/_order.json"].files) for (const c of d[`cases/${o.file}.json`]) if (c.rule) add(c.rule, `case ${c.id}`);
  return use;
}

export function scenarioChecks(d: Record<string, any>): { problems: Problem[]; ratchet: { check: string; key: string; msg: string }[] } {
  const P: Problem[] = [], R: { check: string; key: string; msg: string }[] = [];
  const ATT = d["attack/attack.json"], tech = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
  const f = "sim/scenarios.json";
  for (const s of d[f].filter((x: any) => x.dsl)) {
    const L = s.learning ?? {};
    if (!TIERS.includes(L.tier)) P.push({ file: f, msg: `${s.id}: tier must be one of ${TIERS.join(", ")}` });
    for (const k of ["objectives", "prerequisites", "attack", "evidence"]) if (!Array.isArray(L[k]) || !L[k].length) P.push({ file: f, msg: `${s.id}: learning.${k} is missing` });
    for (const t of L.attack ?? []) if (tech[t]?.status !== "active") P.push({ file: f, msg: `${s.id}: ATT&CK ${t} is not active in v20.1` });
    const kinds = new Set(s.alerts.map((a: any) => a.truth.kind));
    if (!s.alerts.some((a: any) => a.truth.v === "TP") || !s.alerts.some((a: any) => a.truth.kind === "fp") || ![...kinds].some(k => ["benign", "authorised", "policy"].includes(k as string))) P.push({ file: f, msg: `${s.id}: must mix TP, FP and benign/authorised/policy alerts (has ${[...kinds].join(", ")})` });
    if (s.alerts.length < 6 || s.alerts.length > 10) P.push({ file: f, msg: `${s.id}: ${s.alerts.length} alerts (6–10 expected)` });
    QE.load(s.estate);
    const all = QE.run("index=* | head 100000");
    const raw = all.ok ? all.rows.map((r: any) => String(r._raw ?? JSON.stringify(r)).toLowerCase()).join("\n") : "";
    for (const a of s.alerts) {
      const T = a.truth, id = `${s.id}#${a.id}`;
      if (T.v === "TP") for (const i of T.iocs) if (!raw.includes(String(i).toLowerCase())) P.push({ file: f, msg: `${id}: IOC ${i} does not appear in any log row` });
      if (!T.check) P.push({ file: f, msg: `${id}: no check query` });
      else { const r = QE.run(T.check, "spl"); if (!r.ok) P.push({ file: f, msg: `${id}: check query fails: ${r.error}` }); else if (!r.rows.length) P.push({ file: f, msg: `${id}: check query returns no rows` }); }
      if (!T.why || !T.acts || !T.ar || !T.hint) P.push({ file: f, msg: `${id}: model answer, actions, Arabic summary and hint are required` });
      const ideal = simScore(s, a, { v: T.v, esc: T.esc ? "yes" : "no", time: T.tm, ents: T.ents.join(", "), iocs: T.iocs.join(", "), acts: T.acts, reason: `${T.why} ${T.acts}` });
      const wrong = simScore(s, a, { v: T.v === "TP" ? "FP" : "TP", esc: T.esc ? "no" : "yes", time: "", ents: "", iocs: "", acts: "", reason: "looks fine" });
      if (ideal.score < 90) P.push({ file: f, msg: `${id}: an ideal report scores only ${ideal.score}` });
      if (wrong.score > 30) P.push({ file: f, msg: `${id}: a wrong report still scores ${wrong.score}` });
    }
  }
  for (const [k, where] of taxonomyUsage(d)) if (where.length > 2) {
    const dslHit = where.filter(w => d[f].some((s: any) => s.dsl && w.startsWith(s.id + "#")));
    if (dslHit.length) P.push({ file: f, msg: `alert archetype "${k}" is used ${where.length} times (max 2) — new content may not repeat a type: ${dslHit.join(", ")}` });
    else R.push({ check: "taxonomy-repeat", key: k, msg: `archetype "${k}" appears ${where.length} times (legacy content)` });
  }
  return { problems: P, ratchet: R };
}
