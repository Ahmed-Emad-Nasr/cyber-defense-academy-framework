/** Phase 10b: SOC practice playbooks, answer keys and grading. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { playbook, grade, direction, blockedOf, artifactScore, shiftMetrics, type PAlert } from "../../src/lib/practice/model.ts";

const d: Record<string, any> = loadData();
const P = buildPractice(d, new Map());

test("every simulator alert is in the practice queue with a playbook and an answer key", () => {
  assert.equal(P.alerts.length, d["sim/scenarios.json"].reduce((n: number, s: any) => n + s.alerts.length, 0));
  for (const a of P.alerts) {
    const S = playbook(a);
    assert.ok(S.some(s => s.id === "escalate") && S.some(s => s.id === "artifacts"), a.k);
    for (const s of S.filter(s => s.kind === "choice")) assert.ok(s.options!.includes(s.answer as string), `${a.k} ${s.id}: answer ${s.answer} is an option`);
    for (const t of a.mitre) assert.ok(P.attack[t], `${a.k}: ${t} named`);
  }
});

test("DSL alerts carry a full answer key (role, difficulty, playbook family answers)", () => {
  const dsl = P.alerts.filter(a => a.pb);
  assert.ok(dsl.length >= 21);
  for (const a of dsl) assert.ok(playbook(a).filter(s => s.kind === "choice").length >= 5, a.k);
});

test("an ideal case closes correct with full points; a wrong verdict loses", () => {
  for (const a of P.alerts) {
    const ans: Record<string, string> = { artifacts: a.truth.iocs.join("\n") };
    for (const s of playbook(a)) if (s.kind === "choice") ans[s.id] = s.answer as string;
    const g = grade(a, ans, a.truth.v);
    assert.equal(g.verdictOk, true); assert.equal(g.points, g.max, a.k);
    const bad = grade(a, {}, a.truth.v === "TP" ? "FP" : "TP");
    assert.ok(bad.points < g.max / 3, a.k);
  }
});

test("derivations: direction, blocked, defanged artifacts, metrics", () => {
  const A = (f: [string, string][]) => ({ f }) as Pick<PAlert, "f">;
  assert.equal(direction(A([["source_ip", "203.0.113.5"], ["destination_ip", "10.1.1.1"]])), "Internet → Company");
  assert.equal(direction(A([["source_ip", "10.1.1.1"], ["destination_ip", "198.51.100.1"]])), "Company → Internet");
  assert.equal(blockedOf(A([["device_action", "Blocked"]])), true);
  assert.equal(blockedOf(A([["device_action", "Allowed"]])), false);
  assert.deepEqual(artifactScore(["bad.example", "1.2.3.4"], ["hxxps://bad[.]example/x", "1.2.3.4"]).ratio, 1);
  const a = P.alerts.find(x => x.k === "S54#105401")!;
  const m = shiftMetrics([a], [{ k: a.k, owned: 0, closed: 12 * 6e4, verdict: "TP", points: 40, correct: true }]);
  assert.equal(m.closed, 1); assert.equal(m.mttr, 12); assert.equal(m.points, 40); assert.equal(m.highPct, 100);
});

test("CaseDesk cases join the unified queue with their exact classification and evidence", async () => {
  const { buildCaseDesk } = await import("../../src/lib/practice/casedesk.ts");
  const cases = d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`]);
  const cd = buildCaseDesk(cases);
  assert.equal(cd.alerts.length, cases.length);
  for (const a of cd.alerts) {
    const S = playbook(a); const cl = S.find(s => s.id === "classify");
    assert.ok(cl && cl.options!.includes(cl.answer as string), a.k);
    const ans: Record<string, string> = { artifacts: a.truth.iocs.join("\n") }; for (const s of S) if (s.kind === "choice") ans[s.id] = s.answer as string;
    assert.equal(grade(a, ans, a.truth.v).points, grade(a, ans, a.truth.v).max, a.k);
    assert.ok(cd.ev[a.k].raw || cd.ev[a.k].view, `${a.k} has evidence`);
  }
  assert.ok(cd.logs.length > 1500 && cd.emails.length >= 100 && Object.keys(cd.hosts).length > 50);
});

test("My Progress: finds the weakest family and the steps missed most, and suggests open alerts there", async () => {
  const { skillReport } = await import("../../src/lib/practice/model.ts");
  const email = P.alerts.filter(a => a.family === "email").slice(0, 4), ep = P.alerts.filter(a => a.family === "endpoint").slice(0, 4);
  const mk = (a: PAlert, good: boolean, i: number) => {
    const ans: Record<string, string> = { artifacts: good ? a.truth.iocs.join("\n") : "" };
    for (const s of playbook(a)) if (s.kind === "choice") ans[s.id] = good ? (s.answer as string) : (s.options!.find(o => o !== s.answer) as string);
    const v = good ? a.truth.v : a.truth.v === "TP" ? "FP" : "TP"; const g = grade(a, ans, v as "TP" | "FP");
    return { k: a.k, owned: i * 1000, closed: i * 1000 + 600000, verdict: v as "TP" | "FP", points: g.points, correct: g.verdictOk, graded: g };
  };
  const closed = [...email.map((a, i) => mk(a, false, i)), ...ep.map((a, i) => mk(a, true, 10 + i))];
  const r = skillReport(P.alerts, closed);
  assert.equal(r.closed, 8); assert.equal(r.accuracy, 50); assert.equal(r.weak, "email");
  assert.ok(r.missed.length > 0 && r.missed[0].rate === 100);
  assert.ok(r.next.length > 0 && r.next.every((a: PAlert) => a.family === "email" && !closed.some(c => c.k === a.k)));
  assert.equal(r.tpAsFp + r.fpAsTp, 4);
  assert.equal(skillReport(P.alerts, []).closed, 0);
});
