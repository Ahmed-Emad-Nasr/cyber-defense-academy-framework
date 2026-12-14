/** Build-time GRC data for the pages (cached). */
import { load, cmdb } from "./load.ts";
import { evaluateControls, issuesFrom, coverage, riskRegister } from "../lib/grc/model.ts";
let cache: any = null;
export function grc() {
  if (cache) return cache;
  const { data, reg } = load();
  const observed = new Map<string, number>(cmdb().rows.map((r: any) => [r.id, Object.values(r.observed ?? {}).reduce((s: number, x: any) => s + x, 0)]));
  const results = evaluateControls(data, observed);
  const fw = data["grc/frameworks.json"].frameworks;
  const clock = data["assets/cmdb.json"].policy.clock;
  cache = { data, reg, results, issues: issuesFrom(results, clock), cov: coverage(results, fw), risks: riskRegister(data, results, {}), fw, clock, label: (id: string) => reg.entities.get(id)?.label ?? id };
  return cache;
}
