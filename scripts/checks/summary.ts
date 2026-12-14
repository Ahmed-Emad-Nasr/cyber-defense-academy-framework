/**
 * Phase 4 gate: every case and every simulator alert gets a complete generated summary, and no summary leaks the
 * answer key (verdict explanation, model path, ground-truth reasoning) before the learner decides.
 */
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { buildSummaries, summaryProblems } from "../../src/lib/summary/build.ts";
import type { Problem } from "./integrity.ts";

export function summaryChecks(d: Record<string, any>): Problem[] {
  const P: Problem[] = [];
  if (!d["sim/scenarios.json"] || !d["cases/_order.json"] || !d["assets/cmdb.json"]) return P;
  const s = buildSummaries(d, buildRegistry(d));
  const leak = (json: string, secret: unknown) => typeof secret === "string" && secret.length > 25 && json.includes(secret.slice(0, 60));
  for (const o of d["cases/_order.json"].files) for (const c of d[`cases/${o.file}.json`]) {
    const x = s.cases[c.id];
    if (!x) { P.push({ file: `cases/${o.file}.json`, msg: `${c.id}: no summary` }); continue; }
    for (const m of summaryProblems(x)) P.push({ file: `cases/${o.file}.json`, msg: `${c.id}: summary lacks ${m}` });
    const j = JSON.stringify(x);
    if (leak(j, c.why) || leak(j, c.verdict?.[1]) || (c.path ?? []).some((p: any) => leak(j, p[1]))) P.push({ file: `cases/${o.file}.json`, msg: `${c.id}: summary leaks the answer key` });
  }
  for (const sc of d["sim/scenarios.json"]) for (const a of sc.alerts) {
    const x = s.sims[`${sc.id}#${a.id}`];
    if (!x) { P.push({ file: "sim/scenarios.json", msg: `${sc.id}#${a.id}: no summary` }); continue; }
    for (const m of summaryProblems(x)) P.push({ file: "sim/scenarios.json", msg: `${sc.id}#${a.id}: summary lacks ${m}` });
    if (leak(JSON.stringify(x), a.truth.why)) P.push({ file: "sim/scenarios.json", msg: `${sc.id}#${a.id}: summary leaks the ground truth` });
  }
  return P;
}
