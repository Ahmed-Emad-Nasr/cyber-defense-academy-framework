/** SentinelDesk living-company engine: consequences, business impact, risk, tickets, interviews. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { followOns, impacts, riskOf, tickets, interview, entitiesOf, isContained, slaState, type WorldStore } from "../../src/lib/practice/world.ts";
import { playbook, grade, type PAlert } from "../../src/lib/practice/model.ts";

const d: Record<string, any> = loadData();
const P = buildPractice(d, new Map());
const soc = d["soc/hosts.json"] ?? null;
const empty = (): WorldStore => ({ closed: {}, owned: {}, contained: [], blocks: [] });
const tpEndpoint = P.alerts.find(a => a.truth.v === "TP" && a.family === "endpoint" && entitiesOf(a).hosts.size > 0)!;
const fpAlert = P.alerts.find(a => a.truth.v === "FP" && entitiesOf(a).hosts.size > 0)!;
const close = (st: WorldStore, a: PAlert, v: "TP" | "FP") => { st.owned[a.k] = 1000; st.closed[a.k] = { k: a.k, owned: 1000, closed: 1000 + 10 * 6e4, verdict: v, points: 0, correct: v === a.truth.v }; };

test("a real attack closed as false positive spawns the next stage; contain the host and it stops", () => {
  const st = empty(); close(st, tpEndpoint, "FP");
  const fo = followOns(P.alerts, st, null);
  const mine = fo.filter(f => f.origin === tpEndpoint.k);
  assert.equal(mine.length, 1); assert.equal(mine[0].stage, 1); assert.equal(mine[0].reason, "missed");
  assert.ok(["MEDIUM", "HIGH", "CRITICAL"].includes(mine[0].sev)); assert.equal(mine[0].truth.v, "TP");
  assert.ok(playbook(mine[0]).length > 0, "follow-ons can be worked like any alert");
  /* missing the follow-on too → stage 2 */
  close(st, mine[0], "FP"); assert.equal(followOns(P.alerts, st, null).filter(f => f.origin === tpEndpoint.k).length, 2);
  /* containment stops the whole chain */
  st.contained = [[...entitiesOf(tpEndpoint).hosts][0]]; assert.ok(isContained(tpEndpoint, st));
  assert.equal(followOns(P.alerts, st, null).filter(f => f.origin === tpEndpoint.k).length, 0);
});

test("correct verdicts and false positives never spawn follow-ons", () => {
  const st = empty(); close(st, tpEndpoint, "TP"); close(st, fpAlert, "TP");
  assert.equal(followOns(P.alerts, st, null).length, 0);
});

test("in a timed shift, an untouched attack past its SLA escalates (only after the follow-on time)", () => {
  const st = empty(); const t = Date.parse(tpEndpoint.t);
  const sla = slaState(tpEndpoint, st, t).due - t;
  assert.equal(followOns([tpEndpoint], st, t + sla - 6e4).length, 0, "within SLA");
  assert.equal(followOns([tpEndpoint], st, t + sla + 6e4).length, 0, "breached but follow-on not yet due");
  const fo = followOns([tpEndpoint], st, t + sla + 10 * 6e4); assert.ok(fo.length >= 1 && fo[0].reason === "late");
});

test("isolating a host or disabling an account that no attack touched raises a complaint and a penalty", () => {
  const st = empty();
  const innocent = "WS-NOBODY-99"; st.contained = [innocent, [...entitiesOf(tpEndpoint).hosts][0]];
  st.blocks = [{ kind: "account", value: "nobody.here", t: 1 }, { kind: "ip", value: tpEndpoint.truth.iocs.find(i => /^\d+\./.test(i)) ?? "198.51.100.250", t: 2 }];
  const imp = impacts(P.alerts, st, [{ name: "DC-01", criticality: "critical", cls: "server" }]);
  assert.ok(imp.some(i => i.target === innocent && i.penalty >= 5));
  assert.ok(!imp.some(i => i.target === [...entitiesOf(tpEndpoint).hosts][0]), "justified containment is free");
  assert.ok(imp.some(i => i.kind === "account" && i.target === "nobody.here"));
  st.contained = ["DC-01"]; st.blocks = [];
  const dc = impacts(P.alerts.filter(a => !entitiesOf(a).hosts.has("DC-01") || a.truth.v === "FP"), st, [{ name: "DC-01", criticality: "critical", cls: "server", sub: "domain-controller" }]);
  assert.equal(dc[0].penalty, 15);
});

test("risk = severity × asset criticality; tickets carry the company SLA; interviews answer every family", () => {
  const h = [...entitiesOf(tpEndpoint).hosts][0];
  const low = riskOf({ ...tpEndpoint, sev: "LOW" }, [{ name: h, criticality: "low" }]), high = riskOf({ ...tpEndpoint, sev: "CRITICAL" }, [{ name: h, criticality: "critical" }]);
  assert.equal(low.score, 1); assert.equal(high.score, 16); assert.equal(high.level, "critical");
  const st = empty(); st.owned[tpEndpoint.k] = 1;
  const tk = tickets(P.alerts, st, Date.parse(tpEndpoint.t), { CRITICAL: 15, HIGH: 30, MEDIUM: 240, LOW: 1440 });
  assert.equal(tk.length, 1); assert.equal(tk[0].status, "In progress");
  for (const fam of ["email", "web", "endpoint"]) { const a = P.alerts.find(x => x.family === fam)!; const iv = interview(a); assert.ok(iv.qs.length >= 2 && iv.qs.every(q => q.a.length > 2), fam); }
  /* a TP and its follow-on can be graded */
  const ans: Record<string, string> = {}; for (const s of playbook(tpEndpoint)) if (s.kind === "choice") ans[s.id] = s.answer as string;
  assert.ok(grade(tpEndpoint, ans, "TP").verdictOk);
});

test("realistic queue: about 75% benign, deterministic, every false positive kept", async () => {
  const { realisticMix } = await import("../../src/lib/practice/world.ts");
  const m = realisticMix(P.alerts); const fp = m.filter(a => a.truth.v === "FP").length;
  assert.equal(fp, P.alerts.filter(a => a.truth.v === "FP").length);
  const share = fp / m.length; assert.ok(share > 0.72 && share < 0.78, String(share));
  assert.deepEqual(realisticMix(P.alerts).map(a => a.k), m.map(a => a.k));
});

test("practice queue: the SLA starts at ownership and never compares company dates with today", async () => {
  const { slaState, tickets } = await import("../../src/lib/practice/world.ts");
  const st = empty(); const now = Date.parse("2026-12-15T10:00:00Z");
  const before = slaState(tpEndpoint, st, now, undefined, true); assert.equal(before.started, false); assert.equal(before.breached, false);
  st.owned[tpEndpoint.k] = now - 5 * 6e4;
  const s = slaState(tpEndpoint, st, now, { CRITICAL: 15, HIGH: 30, MEDIUM: 240, LOW: 1440 }, true);
  assert.ok(s.started && !s.breached && s.left > 0 && s.left <= 1440 - 5, String(s.left));
  st.owned[tpEndpoint.k] = now - 3000 * 6e4; assert.ok(slaState(tpEndpoint, st, now, undefined, true).breached);
  assert.ok(tickets([tpEndpoint], st, now, undefined, true)[0].breached);
});
