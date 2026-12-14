/**
 * Rule quality (prompt §6): a scored rubric with explanations, concrete tuning suggestions with diffs, an ADS skeleton
 * and an ADS completeness score. Pure functions over a rule and its backtest; used by the editor, the library pages,
 * the CI script and the tests.
 */
import type { DetRule, Backtest } from "./backtest.ts";
import { tableOf } from "./schema.ts";

export const ADS_SECTIONS = ["goal", "categorization", "strategy", "technical", "blindspots", "falsepositives", "validation", "priority", "response", "resources"] as const;
export const ADS_TITLES: Record<string, string> = { goal: "Goal", categorization: "Categorization", strategy: "Strategy abstract", technical: "Technical context", blindspots: "Blind spots and assumptions", falsepositives: "False positives", validation: "Validation", priority: "Priority", response: "Response", resources: "Additional resources" };
const MIN_WORDS: Record<string, number> = { goal: 8, categorization: 1, strategy: 12, technical: 10, blindspots: 10, falsepositives: 6, validation: 10, priority: 3, response: 10, resources: 2 };
const words = (s: unknown) => String(s ?? "").trim().split(/\s+/).filter(Boolean).length;

/** ADS completeness 0–100: every section present and long enough; categorization counts when ATT&CK IDs are given */
export function adsScore(ads: Record<string, unknown> = {}, attack: string[] = []): { score: number; missing: string[]; thin: string[] } {
  const missing: string[] = [], thin: string[] = [];
  for (const s of ADS_SECTIONS) {
    if (s === "categorization" && (attack.length || ads[s])) continue;
    const n = words(ads[s]);
    if (!n) missing.push(ADS_TITLES[s]); else if (n < MIN_WORDS[s]) thin.push(ADS_TITLES[s]);
  }
  const score = Math.round(100 * (ADS_SECTIONS.length - missing.length - 0.5 * thin.length) / ADS_SECTIONS.length);
  return { score: Math.max(0, score), missing, thin };
}

/** an ADS skeleton the learner fills in — pre-filled with what the rule itself says */
export function adsSkeleton(r: DetRule, attackNames: Record<string, string> = {}): Record<string, string> {
  const table = tableOf(r.logsource) ?? "the chosen log source";
  const sels = Object.keys(r.detection ?? {}).filter(k => k !== "condition");
  return {
    goal: `Detect ${r.title ? r.title.charAt(0).toLowerCase() + r.title.slice(1) : "…"} — say what the attacker is doing and why it matters.`,
    categorization: (r.attack ?? []).map(t => `${t} ${attackNames[t] ?? ""}`.trim()).join("; "),
    strategy: `Alerts on ${table} events where ${String((r.detection as any)?.condition ?? "…")} (selections: ${sels.join(", ") || "…"}). Explain why this behaviour is suspicious.`,
    technical: `Data: ${table}. Fields used: ${fieldsOf(r).join(", ") || "…"}. Note what must be enabled for the data to exist.`,
    blindspots: "What does this rule NOT see? (variants, other tools, hosts without the data source)",
    falsepositives: "Which legitimate activity matches, and how is it excluded?",
    validation: "How to trigger it safely in a lab, and what alert must appear.",
    priority: "Severity and when to raise it.",
    response: "First three actions for the analyst who receives it.",
    resources: "Playbook, ATT&CK page, related rules.",
  };
}

export function fieldsOf(r: Pick<DetRule, "detection">): string[] {
  const out = new Set<string>();
  for (const [k, body] of Object.entries(r.detection ?? {})) {
    if (k === "condition") continue;
    for (const m of (Array.isArray(body) ? body : [body]) as any[]) if (m && typeof m === "object") for (const key of Object.keys(m)) out.add(key.split("|")[0]);
  }
  return [...out];
}

export interface RubricItem { key: string; title: string; score: number; max: number; why: string }
/** quality /100 with an explanation per criterion */
export function rubric(r: DetRule, bt: Backtest | null, expectedTables: string[] = []): { total: number; items: RubricItem[] } {
  const det = (r.detection ?? {}) as Record<string, any>;
  const cond = String(det.condition ?? "");
  const sels = Object.keys(det).filter(k => k !== "condition");
  const flds = fieldsOf(r);
  const items: RubricItem[] = [];
  const p = bt?.precision ?? null, rc = bt?.recall ?? null;
  // 1 logic correctness — precision and recall on the labelled estates
  const logic = !bt || !bt.ok ? 0 : Math.round(25 * (0.5 * (p ?? 0) + 0.5 * (rc ?? (bt.alerts.length ? 0.5 : 0))));
  items.push({ key: "logic", title: "Logic correctness", score: logic, max: 25, why: !bt || !bt.ok ? `The rule did not run${bt?.error ? `: ${bt.error}` : ""}.` : logic >= 23 ? "Alerts land on the labelled attack behaviour and the positive tests are caught." : p === null ? "The rule raised no alert on the labelled data." : "Some alerts are benign or some positive tests are missed — see the backtest (spoiler) for which." });
  // 2 technique variants — several alternatives in the selections, or regex/contains lists
  const alternatives = sels.reduce((n, s) => n + Object.values((Array.isArray(det[s]) ? det[s][0] : det[s]) ?? {}).reduce((m: number, v: any) => m + (Array.isArray(v) ? v.length : 1), 0), 0);
  const variants = Math.min(10, (/ or /.test(cond) ? 4 : 0) + Math.min(6, alternatives));
  items.push({ key: "variants", title: "Coverage of technique variants", score: variants, max: 10, why: variants >= 8 ? "Several variants (alternative values or OR-ed selections) are covered." : "Only one way of doing the technique is matched — add the other tools, switches or paths attackers use." });
  // 3 false-positive handling
  const hasFilter = /\bnot\b/.test(cond) || sels.some(s => /filter|exclude|legit/i.test(s));
  const fpRate = bt && bt.ok && bt.alerts.length ? bt.fp / bt.alerts.length : 0;
  const fp = Math.round((hasFilter ? 5 : 2) + 5 * (1 - Math.min(1, fpRate * 2)));
  items.push({ key: "fp", title: "False-positive handling", score: fp, max: 10, why: `${hasFilter ? "Has an exclusion (filter / not)." : "No exclusion for known benign activity."} ${bt && bt.ok && bt.alerts.length ? (fpRate === 0 ? "No benign hits in the backtest." : fpRate < 0.25 ? "A few benign hits in the backtest." : "Many benign hits in the backtest.") : ""}`.trim() });
  // 4 performance — specific selections on indexed fields, no bare keyword lists, no leading-wildcard-only logic
  const keywordOnly = sels.some(s => Array.isArray(det[s]) && det[s].every((x: unknown) => typeof x !== "object"));
  const containsOnly = flds.length > 0 && Object.values(det).every(b => typeof b !== "object" || Object.keys(Array.isArray(b) ? b[0] ?? {} : b ?? {}).every(k => /\|contains/.test(k)));
  const perf = Math.max(0, 10 - (keywordOnly ? 5 : 0) - (containsOnly ? 3 : 0) - (r.threshold ? 0 : 0) - (bt && bt.rowsMatched > 2000 ? 2 : 0));
  items.push({ key: "perf", title: "Performance", score: perf, max: 10, why: keywordOnly ? "Free-text keyword lists scan every field of every event; name the field." : containsOnly ? "Every test is a substring match; add an exact match (EventID, Image|endswith) to narrow the search first." : "Selections use named fields with exact or anchored matches." });
  // 5 right data source
  const tbl = tableOf(r.logsource);
  const ds = !tbl ? 0 : !expectedTables.length || expectedTables.includes(tbl) ? 10 : 4;
  items.push({ key: "source", title: "Right data source", score: ds, max: 10, why: !tbl ? "The logsource does not map to any table." : expectedTables.length && !expectedTables.includes(tbl) ? `The positive examples live in ${expectedTables.join(", ")}, not ${tbl}.` : `${tbl} carries the evidence for this behaviour.` });
  // 6 evasion resistance — not only names/paths that an attacker can change
  const fragile = flds.length && flds.every(f => /Image|FileName|ServiceName|TargetFilename|url|domain|query|SenderFromDomain/i.test(f));
  const evasion = !flds.length ? 0 : fragile ? 4 : Math.min(10, 4 + 2 * flds.length);
  items.push({ key: "evasion", title: "Evasion resistance", score: evasion, max: 10, why: fragile ? "Only names and paths are matched; renaming the tool or moving it beats the rule. Add behaviour (parent process, access rights, event type, command-line switches)." : "Matches behaviour fields that are harder to change." });
  // 7 ADS
  const a = adsScore(r.ads as Record<string, unknown>, (r.attack ?? []) as string[]);
  const adsPts = Math.round(15 * a.score / 100);
  items.push({ key: "ads", title: "ADS completeness", score: adsPts, max: 15, why: a.missing.length || a.thin.length ? `Missing: ${a.missing.join(", ") || "none"}; too short: ${a.thin.join(", ") || "none"}.` : "All ten ADS sections are written." });
  // 8 response guidance
  const resp = words((r.ads as any)?.response) >= 10 && /isolat|reset|block|disable|revoke|contain|escalat|collect|preserve/i.test(String((r.ads as any)?.response)) ? 5 : words((r.ads as any)?.response) ? 2 : 0;
  items.push({ key: "response", title: "Response guidance", score: resp, max: 5, why: resp === 5 ? "The ADS tells the analyst what to do first." : "Write concrete first actions (isolate, reset, block, collect…)." });
  // 9 tuning
  const tune = (Array.isArray(r.changelog) && (r.changelog as unknown[]).length > 1 ? 3 : 0) + (hasFilter ? 2 : 0);
  items.push({ key: "tuning", title: "Tuning history", score: tune, max: 5, why: tune >= 5 ? "Versioned changes and documented exclusions." : "Record each tuning change (version, date, reason) in the changelog." });
  return { total: items.reduce((n, i) => n + i.score, 0), items };
}

export interface Suggestion { title: string; why: string; diff: string; apply?: (r: DetRule) => DetRule }
/** concrete suggestions from the backtest: exclusions for repeated benign values, missing logsource, thresholds… */
export function suggestions(r: DetRule, bt: Backtest | null, rowsById: (key: string) => Record<string, any> | undefined, knownBenign: Record<string, string> = {}): Suggestion[] {
  const out: Suggestion[] = [];
  if (!r.logsource || !tableOf(r.logsource)) out.push({ title: "Add a logsource that maps to a table", why: "Without a logsource the rule searches nothing (or everything).", diff: "+logsource: { product: windows, category: process_creation }" });
  if (bt && bt.ok) {
    // repeated values in benign alerts → exclusion
    const benign = bt.alerts.filter(a => !a.malicious).flatMap(a => a.rows.map(id => rowsById(`${a.scenario}:${id}`)).filter(Boolean)) as Record<string, any>[];
    for (const f of ["ParentImage", "User", "Account", "SourceImage", "domain", "Image", "ServiceFileName", "UserPrincipalName", "userAgent", "category"]) {
      const c = new Map<string, number>(); for (const row of benign) if (row[f]) c.set(String(row[f]), (c.get(String(row[f])) ?? 0) + 1);
      const top = [...c].sort((a, b) => b[1] - a[1])[0];
      if (top && top[1] >= 2 && top[1] >= benign.length * 0.4) {
        const v = top[0];
        const doc = Object.entries(knownBenign).find(([k]) => v.toLowerCase().includes(k.toLowerCase()))?.[1];
        out.push({
          title: `Exclude ${f} = ${v.length > 60 ? v.slice(0, 57) + "…" : v}`,
          why: `${top[1]} of ${benign.length} benign events share this value${doc ? ` — the CMDB documents it: ${doc}` : ""}. Exclude it by exact value, not by a broad wildcard.`,
          diff: `   detection:\n+    filter_${f.toLowerCase()}:\n+      ${f}: '${v.replace(/'/g, "''")}'\n-    condition: ${(r.detection as any).condition}\n+    condition: (${(r.detection as any).condition}) and not filter_${f.toLowerCase()}`,
          apply: (x: DetRule) => ({ ...x, detection: { ...x.detection, [`filter_${f.toLowerCase()}`]: { [f]: v }, condition: `(${(x.detection as any).condition}) and not filter_${f.toLowerCase()}` } }),
        });
        break;
      }
    }
    if (bt.missed.length) out.push({ title: `${bt.missed.length} positive example${bt.missed.length > 1 ? "s" : ""} not caught`, why: `Open the evidence of ${bt.missed.slice(0, 3).join(", ")} and add the variant they use (another tool, switch or field value) as an OR-ed selection.`, diff: `   detection:\n+    variant_2:\n+      <field>|contains: '<value seen in the missed alert>'\n-    condition: ${(r.detection as any).condition}\n+    condition: ${(r.detection as any).condition} or variant_2` });
    if (!r.threshold && bt.alerts.length > 20 && bt.fp > bt.tp) out.push({ title: "Alert on volume instead of single events", why: `${bt.alerts.length} alerts, most benign: a single event is not suspicious here, a burst is.`, diff: "+threshold: { count: 10, by: [<entity field>], window: 15 }" });
    if (bt.noisePerDay > 5) out.push({ title: "Too noisy for the queue", why: `${bt.noisePerDay.toFixed(1)} alerts per day on the baseline estate; analysts will start ignoring it.`, diff: "+    filter_known_good: { … }   # or raise the threshold" });
  }
  if (!(r.attack ?? []).length) out.push({ title: "Map the rule to ATT&CK", why: "Categorization lets the coverage heat map and the response playbook find the rule.", diff: "+attack: [T1059.001]" });
  return out;
}

/** minimal line diff (for version comparison) */
export function lineDiff(a: string, b: string): string {
  const A = a.split("\n"), B = b.split("\n");
  const n = A.length, m = B.length, L = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out: string[] = []; let i = 0, j = 0;
  while (i < n && j < m) { if (A[i] === B[j]) { out.push("  " + A[i]); i++; j++; } else if (L[i + 1][j] >= L[i][j + 1]) out.push("- " + A[i++]); else out.push("+ " + B[j++]); }
  while (i < n) out.push("- " + A[i++]); while (j < m) out.push("+ " + B[j++]);
  return out.join("\n");
}
