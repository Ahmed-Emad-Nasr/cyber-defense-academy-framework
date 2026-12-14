/** Phase 4: generated case/alert summaries (coverage, content, no answer-key leaks) and learner-summary scoring. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildRegistry, entityPathOf } from "../../src/lib/entities/registry.ts";
import { buildSummaries, summaryProblems, playbookIndex } from "../../src/lib/summary/build.ts";
import { summaryChecks } from "../../scripts/checks/summary.ts";
import { scoreSummary } from "../../src/lib/summary/score.ts";

const data: Record<string, any> = loadData();
const S = buildSummaries(data, buildRegistry(data));

test("a complete summary for all 484 cases and every simulator alert", () => {
  assert.equal(Object.keys(S.cases).length, 484);
  assert.equal(Object.keys(S.sims).length, data["sim/scenarios.json"].reduce((n: number, s: any) => n + s.alerts.length, 0)); assert.ok(Object.keys(S.sims).length >= 296);
  for (const [k, s] of [...Object.entries(S.cases), ...Object.entries(S.sims)]) {
    assert.deepEqual(summaryProblems(s), [], k);
    assert.equal(s.act.length, 3, k);
    assert.ok(s.top.length >= 1 && s.top.length <= 3, k);
    for (const r of [...s.who, ...s.where, ...s.rel.records, ...s.rel.iocs, ...s.impact.services]) assert.ok(entityPathOf(r[0]), `${k}: ${r[0]} has a page`);
  }
  assert.deepEqual(summaryChecks(data), []);
});

test("summaries draw on the company model: who/where/impact/SLA/shift", () => {
  const pa = S.cases["PA027"];
  assert.ok(pa.who.some(w => w[1] === "Y. Kareem"));
  assert.ok(pa.where.some(w => w[1] === "MAIL-GW" && /internet-facing/.test(w[2])));
  assert.equal(pa.pb, "Phishing email");
  assert.ok(pa.impact.services.some(s => s[0] === "svc-mail"));
  const a = S.sims["S14#9404"];
  assert.ok(a.where.some(w => w[1] === "VPN-GW-01"), "EDGEGATE-VPN resolves to its CMDB device");
  assert.equal(a.sla.minutes, 15);
  assert.match(a.sla.shift, /^Day shift/);
  assert.ok(a.top[0][0].startsWith("SigninLogs") || a.top[0][0].startsWith("WebAccess"));
  assert.equal(playbookIndex("anything", "Phishing Email Analysis: L1 Triage"), 0);
});

test("no answer key in the generated data, and the gate catches a leak", () => {
  for (const sc of data["sim/scenarios.json"]) for (const al of sc.alerts) {
    const j = JSON.stringify(S.sims[`${sc.id}#${al.id}`]);
    assert.ok(!j.includes(al.truth.why.slice(0, 60)), `${sc.id}#${al.id}`);
  }
  const d = JSON.parse(JSON.stringify(data));
  const c = d["cases/casedesk_data.json"][0];
  c.alert.push(["NOTE", c.why]);       // a field that repeats the explanation would leak it
  c.hl = [...(c.hl ?? []), c.alert.length - 1];
  assert.ok(summaryChecks(d).some(p => /leaks the answer key/.test(p.msg)));
});

test("scoring: completeness, brevity, and accuracy only when the truth is given", () => {
  const s = S.cases["PA027"];
  const good = "Y. Kareem (Reception) submitted her password on corp-sso-verify.example at 10:51 after a phishing email through MAIL-GW; a sign-in from 203.0.113.172 followed at 10:57 without MFA. True positive: account compromised, email service at risk. Next: reset the password, revoke sessions, block the domain and escalate.";
  const before = scoreSummary(good, s);
  assert.equal(before.accuracy, null); assert.equal(before.max, 65);
  assert.equal(before.completeness, 50); assert.equal(before.brevity, 15);
  const after = scoreSummary(good, s, { v: "TP", keys: ["corp-sso-verify.example", "203.0.113.172"] });
  assert.ok(after.accuracy! >= 30, JSON.stringify(after));
  const wrong = scoreSummary("False positive, benign marketing email. Close it.", s, { v: "TP", keys: ["corp-sso-verify.example"] });
  assert.ok(wrong.total < 40, JSON.stringify(wrong));
  assert.ok(wrong.notes.some(n => /does not match/.test(n)));
  assert.ok(wrong.missing.includes("when (time or window)"));
  const long = scoreSummary(good.repeat(4), s);
  assert.ok(long.brevity < 15);
});
