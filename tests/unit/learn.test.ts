/** SentinelDesk learning layer: expert path replay, badges, capstone, mistakes, handover, instructor packs. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { playbook, grade, pivotQuery, type PAlert } from "../../src/lib/practice/model.ts";
import { entitiesOf } from "../../src/lib/practice/world.ts";
import { expertPath, replay, badges, capstoneScore, mistakes, handover, validatePack, dueInjects, validateResults, INJECT_LIBRARY } from "../../src/lib/practice/learn.ts";

const d: Record<string, any> = loadData();
const P = buildPractice(d, new Map());
const a = P.alerts.find(x => x.truth.v === "TP" && entitiesOf(x).hosts.size && x.truth.iocs.length)!;
const rec = (x: PAlert, good: boolean, t0: number) => { const ans: Record<string, string> = { artifacts: good ? x.truth.iocs.join("\n") : "" }; for (const s of playbook(x)) if (s.kind === "choice") ans[s.id] = good ? s.answer as string : s.options!.find(o => o !== s.answer) as string; const v = (good ? x.truth.v : x.truth.v === "TP" ? "FP" : "TP") as "TP" | "FP"; const g = grade(x, ans, v); return { k: x.k, owned: t0, closed: t0 + 5 * 6e4, verdict: v, points: g.points, correct: g.verdictOk, graded: g }; };

test("replay compares the student's pivots with the expert path for the same case", () => {
  const steps = expertPath(a); assert.ok(steps.length >= 3 && steps.some(s => s.kind === "edr") && steps.some(s => s.kind === "ti"));
  const host = [...entitiesOf(a).hosts][0];
  const acts = [{ t: 2000, k: a.k, kind: "siem", v: pivotQuery(a) + " " + host }, { t: 3000, k: a.k, kind: "edr", v: host }, { t: 3500, k: "other", kind: "ti", v: a.truth.iocs[0] }];
  const r = replay(a, acts, 1000, 10000);
  assert.ok(r.steps.find(s => s.kind === "edr")!.hit); assert.ok(!r.steps.find(s => s.kind === "ti")!.hit, "a lookup made for another case does not count");
  assert.ok(r.cover > 0 && r.cover < 100); assert.equal(r.mine.length, 2);
  assert.equal(replay(a, [], 1000, 2000).cover, 0);
});

test("badges and readiness level follow closed cases", () => {
  const email = P.alerts.filter(x => x.family === "email").slice(0, 10).map((x, i) => rec(x, true, i * 1e6));
  const b = badges(P.alerts, email);
  assert.ok(b.badges.find(x => x.id === "first")!.got); assert.ok(b.badges.find(x => x.id === "phish")!.got);
  assert.equal(b.level.name, "Trainee");
  assert.equal(badges(P.alerts, []).badges.filter(x => x.got).length, 0);
});

test("capstone: graded score, pass mark, penalties for missed attacks", () => {
  const pool = P.alerts.filter(x => x.sc === "S5");
  const good = capstoneScore(pool, pool.map((x, i) => rec(x, true, 1e6 + i)), 1e6, 60);
  assert.ok(good.pass && good.score >= 70, String(good.score)); assert.equal(good.done, pool.length);
  const bad = capstoneScore(pool, pool.map((x, i) => rec(x, false, 1e6 + i)), 1e6, 60);
  assert.ok(!bad.pass && bad.missed > 0);
  assert.equal(capstoneScore(pool, pool.map((x, i) => rec(x, true, 10 + i)), 1e6, 60).done, 0, "cases closed before the capstone started do not count");
});

test("mistakes deck lists wrong answers and wrong verdicts with the explanation", () => {
  const m = mistakes(P.alerts, [rec(a, false, 0), rec(P.alerts[1], true, 0)]);
  assert.ok(m.length >= 2 && m.every(x => x.k === a.k)); assert.ok(m.some(x => x.q.startsWith("Verdict")));
});

test("handover report and instructor files", () => {
  const txt = handover({ analyst: "Student", shift: "S5", now: "2027-04-16 10:40", open: [a], closed: [{ a, c: rec(a, true, 0) }], escalated: [{ a, note: "LSASS dump on host, isolated" }], contained: ["WS-FIN-07"], blocks: [{ kind: "ip", value: "203.0.113.9" }], impacts: [], followOns: [] });
  for (const s of ["SHIFT HANDOVER", "My open tickets — owned, not closed (1)", "Escalated to L2 (1)", "WS-FIN-07", "203.0.113.9"]) assert.ok(txt.includes(s), s);
  const p = validatePack({ format: "sentineldesk-shift-pack", mode: "S5", speed: 10, minutes: 40, injects: INJECT_LIBRARY });
  assert.ok(typeof p !== "string"); if (typeof p !== "string") { assert.equal(dueInjects(p, 13).length, 2); assert.equal(dueInjects(p, 0).length, 0); }
  assert.equal(typeof validatePack({ mode: "S5" }), "string"); assert.equal(typeof validatePack({ format: "sentineldesk-shift-pack", mode: "S1", speed: 7, minutes: 9999 }), "object");
  assert.equal(typeof validateResults({ format: "x" }), "string");
});
