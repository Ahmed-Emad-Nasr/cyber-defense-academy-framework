/** Phase 11: validation for learner-authored questions (also used by the unit tests). */
export function validateQuestion(x: { q: string; o: string[]; a: number; w: string; dom: string[] }, bank: { q: string }[]) {
  const e: string[] = [];
  if (x.q.trim().length < 20) e.push("The question needs at least 20 characters.");
  const o = x.o.map(s => s.trim()).filter(Boolean);
  if (o.length < 3) e.push("Give at least three options.");
  if (new Set(o.map(s => s.toLowerCase())).size !== o.length) e.push("Two options are the same.");
  if (!(x.a >= 0 && x.a < o.length)) e.push("Mark which option is correct.");
  if (x.w.trim().length < 20) e.push("Explain why the answer is correct (at least 20 characters).");
  if (!x.dom.length) e.push("Pick at least one domain.");
  const norm = (s: string) => s.toLowerCase().replace(/\W+/g, " ").trim();
  if (bank.some(b => norm(b.q) === norm(x.q))) e.push("This question already exists in the bank.");
  if (/all of the above|none of the above/i.test(o.join(" "))) e.push("Avoid “all/none of the above” — they make items ambiguous.");
  return e;
}
