/**
 * Detection-as-code CI: lints every rule in data/detections/rules, checks that its SPL returns the same events as its
 * Sigma detection, backtests it against the labelled simulator estates and the query-lab baseline, and fails when a
 * rule is below its thresholds (default: precision ≥ 0.75, recall ≥ 0.8 for production rules).
 *   node scripts/detections.ts            table + exit code
 *   node scripts/detections.ts --json     machine-readable results (used by the build)
 *   node scripts/detections.ts det-002    one rule, with FP / FN details
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { QE } from "../src/lib/query-engine/index.ts";
import { backtest, labelsFor, type DetRule, type Backtest } from "../src/lib/detection/backtest.ts";
import { lintRule, tableOf } from "../src/lib/detection/schema.ts";

const require = createRequire(import.meta.url);
const yaml = require("js-yaml");
(globalThis as any).jsyaml = yaml;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const J = (p: string) => JSON.parse(fs.readFileSync(path.join(ROOT, "data", p), "utf8"));

export function loadRules(): DetRule[] {
  const dir = path.join(ROOT, "data/detections/rules");
  return fs.readdirSync(dir).filter(f => f.endsWith(".yml")).sort().map(f => ({ ...(yaml.load(fs.readFileSync(path.join(dir, f), "utf8")) as DetRule), _file: f }));
}

export interface RuleResult { id: string; lint: string[]; splMismatch: string[]; bt: Backtest; fail: string[] }

export function runAll(rules = loadRules()): RuleResult[] {
  const scenarios = J("sim/scenarios.json"), lab = J("assets/lab-estate.json"), attack = J("attack/attack.json").enterprise.techniques;
  const columns: Record<string, Set<string>> = {};
  for (const t of [...scenarios.flatMap((s: any) => Object.entries(s.estate.tables)), ...Object.entries(lab.tables)] as [string, any][]) (columns[t[0]] ??= new Set()).forEach !== undefined && t[1].cols.forEach((c: string) => columns[t[0]].add(c));
  labelsFor(scenarios);
  const ids = new Set<string>();
  return rules.map(r => {
    const lint = lintRule(r, columns, attack);
    if (ids.has(r.id)) lint.push(`duplicate id ${r.id}`); ids.add(r.id);
    const splMismatch: string[] = [];
    if (!lint.length && r.spl) for (const s of scenarios) {
      QE.load(s.estate);
      const sig = QE.run(yaml.dump({ title: r.title, logsource: r.logsource, detection: r.detection }), "sigma");
      const spl = QE.run(String(r.spl).split(/\s*\|\s*(?:stats|bin|where|table|timechart)\b/)[0], "spl");
      if (!sig.ok || !spl.ok) { splMismatch.push(`${s.id}: ${!sig.ok ? "sigma: " + sig.error : "spl: " + (spl as any).error}`); break; }
      const a = new Set(sig.rows.map(x => x._id)), b = new Set(spl.rows.map(x => x._id));
      if (a.size !== b.size || [...a].some(x => !b.has(x))) { splMismatch.push(`${s.id}: sigma ${a.size} events, spl ${b.size}`); }
    }
    const bt = lint.length ? ({ ok: false, error: "lint failed" } as Backtest) : backtest(r, scenarios, lab);
    const fail: string[] = [...lint, ...splMismatch.map(m => "SPL ≠ Sigma: " + m)];
    if (bt.ok && r.status === "production") {
      const pmin = r.thresholds?.precision ?? 0.75, rmin = r.thresholds?.recall ?? 0.8;
      if (bt.precision !== null && bt.precision < pmin) fail.push(`precision ${bt.precision.toFixed(2)} < ${pmin}`);
      if (bt.recall !== null && bt.recall < rmin) fail.push(`recall ${bt.recall.toFixed(2)} < ${rmin} (missed ${bt.missed.join(", ")})`);
      if (!bt.positives.length) fail.push("no positive test alerts (covers matched nothing)");
    } else if (!bt.ok && !lint.length) fail.push("backtest error: " + bt.error);
    return { id: r.id, lint, splMismatch, bt, fail };
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const only = process.argv.find(a => /^det-\d+/.test(a));
  const rules = loadRules().filter(r => !only || r.id === only);
  const res = runAll(rules);
  if (process.argv.includes("--json")) { console.log(JSON.stringify(res)); process.exit(0); }
  const f = (x: number | null) => (x === null ? "  — " : x.toFixed(2));
  for (const x of res) {
    const b = x.bt;
    console.log(`${x.fail.length ? "✗" : "✓"} ${x.id.padEnd(8)} ${String(rules.find(r => r.id === x.id)!.title).slice(0, 58).padEnd(58)} alerts ${String(b.alerts?.length ?? 0).padStart(3)} TP ${String(b.tp ?? 0).padStart(3)} FP ${String(b.fp ?? 0).padStart(3)} P ${f(b.precision ?? null)} R ${f(b.recall ?? null)} (${b.caught?.length ?? 0}/${b.positives?.length ?? 0}) noise/day ${(b.noisePerDay ?? 0).toFixed(1)}`);
    for (const m of x.fail) console.log("     · " + m);
    if (only && b.ok) {
      console.log("     " + JSON.stringify(b.counts));
      for (const a of b.alerts.filter(a => !a.malicious).slice(0, 8)) console.log(`     ${a.cls.toUpperCase()} ${a.scenario} ${a.first} rows ${a.rows.slice(0, 3).join(",")} labels ${a.labelled.join(",") || "none"}`);
      console.log("     missed: " + b.missed.join(", "));
    }
  }
  const bad = res.filter(x => x.fail.length).length;
  console.log(`\n${res.length} rules · ${bad} failing`);
  process.exit(bad ? 1 : 0);
}
