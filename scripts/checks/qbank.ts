/** Phase 11 gate: the question bank never gets worse — no broken answers or missing explanations, and duplicates may not grow past the baseline. */
import fs from "node:fs";
import path from "node:path";
import { buildBank, bankQuality } from "../../src/lib/qbank/build.ts";
const BASE = path.resolve(import.meta.dirname, "../../data/quality/qbank-baseline.json");
export function qbankChecks(data: Record<string, any>, update = false): string[] {
  const q = bankQuality(buildBank(data));
  const base = fs.existsSync(BASE) ? JSON.parse(fs.readFileSync(BASE, "utf8")) : { duplicates: Infinity };
  if (update) fs.writeFileSync(BASE, JSON.stringify({ duplicates: q.duplicates.length, missingExplanation: q.missingExplanation.length, note: "Duplicates: the same question used in more than one set (session quiz, extra questions, exam review) — mirrored 1:1 in the Google Forms. Missing explanations: questions that came from the Google Forms without a 'why' (flagged in docs/open-questions.md). Neither number may grow." }, null, 1) + "\n");
  const P: string[] = [];
  for (const id of q.broken) P.push(`qbank: ${id} has an invalid answer index or too few options`);
  if (!update && q.missingExplanation.length > (base.missingExplanation ?? 0)) P.push(`qbank: questions without an explanation grew from ${base.missingExplanation ?? 0} to ${q.missingExplanation.length} (e.g. ${q.missingExplanation.slice(-3).join(", ")})`);
  for (const id of q.duplicateIds) P.push(`qbank: duplicate question ID ${id}`);
  for (const id of q.duplicateOptions) P.push(`qbank: ${id} repeats an option`);
  if (!update && q.duplicates.length > base.duplicates) P.push(`qbank: duplicate questions grew from ${base.duplicates} to ${q.duplicates.length} (e.g. ${q.duplicates.slice(-3).join(", ")})`);
  return P;
}
