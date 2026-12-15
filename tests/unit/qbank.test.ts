/** Phase 11: question bank, quality gate and authoring validation. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildBank, bankQuality, DOMAINS } from "../../src/lib/qbank/build.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { validateQuestion } from "../../src/lib/qbank/validate.ts";

const d: Record<string, any> = loadData();
const bank = buildBank(d, buildPractice(d, new Map()).alerts);

test("the bank has at least 2,000 questions, every domain covered, all levels", () => {
  assert.ok(bank.length >= 2000, String(bank.length));
  for (const [k] of DOMAINS) assert.ok(bank.filter(q => q.dom.includes(k)).length >= 25, k);
  for (let l = 0; l < 4; l++) assert.ok(bank.some(q => q.lvl === l));
  assert.ok(bank.some(q => q.fmt === "multi") && bank.some(q => q.fmt === "order") && bank.some(q => q.fmt === "written"));
});

test("no broken answers, unique IDs; missing explanations stay within the baseline", () => {
  const q = bankQuality(bank);
  assert.deepEqual([q.broken.length, q.duplicateIds.length, q.duplicateOptions.length], [0, 0, 0]);
  assert.ok(q.missingExplanation.length <= d["quality/qbank-baseline.json"].missingExplanation);
});

test("authored questions explain every wrong option and have Arabic", () => {
  for (const x of [...d["questions/sec504-style.json"], ...d["questions/gap-fill.json"]]) { assert.ok(x.ar && x.w); assert.equal(Object.keys(x.wn).length, x.o.length - 1, x.id); }
});

test("authoring form validation rejects bad items", () => {
  const ok = { q: "Which event ID records a successful Windows logon?", o: ["4624", "4625", "4688"], a: 0, w: "4624 is a successful logon; 4625 is a failure.", dom: ["secops"] };
  assert.deepEqual(validateQuestion(ok, []), []);
  assert.ok(validateQuestion({ ...ok, o: ["4624", "4624", "4688"] }, []).length);
  assert.ok(validateQuestion({ ...ok, a: -1 }, []).length);
  assert.ok(validateQuestion(ok, [{ q: ok.q }]).some(e => /already exists/.test(e)));
  assert.ok(validateQuestion({ ...ok, o: ["4624", "All of the above", "4688"] }, []).length);
});
