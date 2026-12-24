/**
 * Migration guard: the built site (dist/) must contain exactly the same records, with the same IDs and in
 * the same order, as the site had at the end of Phase 0 (tests/baseline/phase0-ids.json).
 * Requires `npm run build` first.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const DIST = path.join(ROOT, "dist");
const B = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/baseline/phase0-ids.json"), "utf8"));
const has = fs.existsSync(path.join(DIST, "investigations.html"));

test("dist exists (run npm run build first)", () => assert.ok(has, "dist/investigations.html missing"));

test("CaseDesk: same 484 cases, scenarios, alerts, questions, playbooks, TI, hunts, DFIR, challenges", { skip: !has }, () => {
  const html = fs.readFileSync(path.join(DIST, "investigations.html"), "utf8");
  const blk = (id: string) => JSON.parse(html.match(new RegExp(`<script type="application/json" id="${id}">([\\s\\S]*?)</script>`))![1]);
  const L = blk("dataL"), Q = blk("dataQ");
  const c: any = {}; c.window = c; vm.createContext(c);
  for (const f of ["casedesk_data", "casedesk_add", "casedesk_add2", "casedesk_add3", "casedesk_add4", "casedesk_add5", "casedesk_add6", "casedesk_phish100"]) {
    vm.runInContext(fs.readFileSync(path.join(DIST, "assets", f + ".js"), "utf8"), c);
  }
  assert.deepEqual([...c.CD_CASES.map((x: any) => x.id)], B.cases);
  /* Phase 10 adds DSL scenarios after the originals: every baseline scenario and alert ID survives in order, new IDs never collide */
  const sIds: string[] = L.sim.scenarios.map((s: any) => s.id), aIds: number[] = L.sim.scenarios.flatMap((s: any) => s.alerts.map((a: any) => a.id));
  assert.deepEqual(sIds.filter(id => B.scenarios.includes(id)), B.scenarios);
  assert.deepEqual(aIds.filter(id => B.alerts.includes(id)), B.alerts);
  assert.equal(new Set(sIds).size, sIds.length); assert.equal(new Set(aIds).size, aIds.length);
  assert.ok(sIds.filter(id => !B.scenarios.includes(id)).every(id => L.sim.scenarios.find((s: any) => s.id === id).dsl), "only compiled DSL scenarios are new");
  assert.deepEqual(Q.map((q: any) => q.id), B.studyQuestions);
  assert.equal(L.sim.playbooks.length, B.playbooks);
  assert.deepEqual(Object.keys(L.sim.ti), B.tiIndicators);
  assert.deepEqual(L.hunts.map((h: any) => h.id).filter((id: string) => B.hunts.includes(id)), B.hunts); /* new hunts (H14 to H24) come after the originals */
  assert.deepEqual(L.dfir.map((x: any) => x.id), B.dfir);
  assert.deepEqual(L.ch.map((x: any) => x.id), B.challenges);
});

test("Practice: same sessions, set IDs and item counts in all 12 modules", { skip: !has }, () => {
  const d: any = {}; d.window = d; vm.createContext(d);
  for (let n = 1; n <= 12; n++) vm.runInContext(fs.readFileSync(path.join(DIST, "data", `m${n}.js`), "utf8"), d);
  for (const [k, m] of Object.entries(B.practice) as [string, any][]) {
    const mod = d.DQ[k];
    /* Dec 15 site⇄forms sync adds questions (and occasionally sets) — every baseline session and set survives in order, items never shrink */
    const keys: string[] = [...mod.sessions.map((s: any) => s.key)], sets: string[] = [...mod.sessions.flatMap((s: any) => s.sets.map((x: any) => x.id))];
    assert.deepEqual(keys.filter(x => m.sessions.includes(x)), m.sessions, `module ${k} sessions`);
    assert.deepEqual(sets.filter(x => m.sets.includes(x)), m.sets, `module ${k} sets`);
    assert.ok(mod.sessions.reduce((a: number, s: any) => a + s.sets.reduce((b: number, x: any) => b + x.items.length, 0), 0) >= m.items, `module ${k} items`);
  }
});
