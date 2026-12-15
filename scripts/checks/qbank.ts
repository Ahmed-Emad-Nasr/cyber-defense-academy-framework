/** Phase 11 gate: the question bank never gets worse — no broken answers or missing explanations, and duplicates may not grow past the baseline. */
import fs from "node:fs";
import path from "node:path";
import { buildBank, bankQuality } from "../../src/lib/qbank/build.ts";
const BASE = path.resolve(import.meta.dirname, "../../data/quality/qbank-baseline.json");
export function qbankChecks(data: Record<string, any>, update = false): string[] {
  const q = bankQuality(buildBank(data));
  const base = fs.existsSync(BASE) ? JSON.parse(fs.readFileSync(BASE, "utf8")) : { duplicates: Infinity };
  if (update) fs.writeFileSync(BASE, JSON.stringify({ duplicates: q.duplicates.length, note: "Duplicate stems in legacy module sets (same question reused across sessions). New content may not add more." }, null, 1) + "\n");
  const P: string[] = [];
  for (const id of q.broken) P.push(`qbank: ${id} has an invalid answer index or too few options`);
  for (const id of q.missingExplanation) P.push(`qbank: ${id} has no explanation or model answer`);
  for (const id of q.duplicateIds) P.push(`qbank: duplicate question ID ${id}`);
  for (const id of q.duplicateOptions) P.push(`qbank: ${id} repeats an option`);
  if (!update && q.duplicates.length > base.duplicates) P.push(`qbank: duplicate questions grew from ${base.duplicates} to ${q.duplicates.length} (e.g. ${q.duplicates.slice(-3).join(", ")})`);
  return P;
}
