/** Versioned rule drafts in localStorage ("soc-det-drafts"), linked to the learner (soc-student.name). Pure helpers. */
export interface DraftVersion { v: number; at: string; by: string; yaml: string; score?: number; precision?: number | null; recall?: number | null; promoted?: boolean; note?: string }
export interface DraftStore { rules: Record<string, DraftVersion[]> }
export const DRAFT_KEY = "soc-det-drafts";
export const MAX_VERSIONS = 30;

export function addVersion(store: DraftStore, id: string, d: Omit<DraftVersion, "v">): DraftStore {
  const list = store.rules[id] ?? [];
  if (list.length && list[list.length - 1].yaml === d.yaml && !d.promoted) return store; // unchanged
  const next = [...list, { ...d, v: (list[list.length - 1]?.v ?? 0) + 1 }].slice(-MAX_VERSIONS);
  return { rules: { ...store.rules, [id]: next } };
}

export interface Gate { ok: boolean; reasons: string[] }
/** promotion to production: lint clean, backtest ran, thresholds met, ADS complete, quality ≥ 70 */
export function promotionGate(x: { lint: string[]; btOk: boolean; precision: number | null; recall: number | null; positives: number; pmin: number; rmin: number; adsMissing: string[]; quality: number }): Gate {
  const r: string[] = [];
  if (x.lint.length) r.push(`${x.lint.length} lint problem(s)`);
  if (!x.btOk) r.push("backtest has not run successfully");
  else {
    if (!x.positives) r.push("no positive test alerts — set `covers` to the alert rule names this rule should catch");
    if (x.precision === null) r.push("the rule raised no alerts");
    else if (x.precision < x.pmin) r.push(`precision ${x.precision.toFixed(2)} < ${x.pmin}`);
    if (x.recall !== null && x.recall < x.rmin) r.push(`recall ${x.recall.toFixed(2)} < ${x.rmin}`);
  }
  if (x.adsMissing.length) r.push(`ADS missing: ${x.adsMissing.join(", ")}`);
  if (x.quality < 70) r.push(`quality ${x.quality}/100 < 70`);
  return { ok: !r.length, reasons: r };
}
