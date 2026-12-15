/** Training labs ported from the classic CaseDesk + the instructor lock (Dec 15). */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { webcrypto } from "node:crypto";
import { review, deckStats, sessionQueue, accepts, rubric, reportMd, checkCall, domainProgress, groupWeakSpots, demoClass, fromClassic, labResults, toRow, dayOf, EMPTY_LEARN, type LearnStore } from "../../src/lib/practice/labs.ts";
import { encrypt, decrypt, sha } from "../../scripts/instructor-lock.ts";

const ROOT = path.resolve(import.meta.dirname, "../..");
const NOW = Date.parse("2027-03-10T12:00:00Z");

test("spaced repetition: again → today, good climbs a box, easy climbs two, capped at 5", () => {
  const a = review(undefined, 1, NOW); assert.deepEqual(a, { b: 0, due: dayOf(NOW) });
  const g = review({ b: 1, due: 0 }, 3, NOW); assert.equal(g.b, 2); assert.equal(g.due, dayOf(NOW) + 3);
  assert.equal(review({ b: 4, due: 0 }, 4, NOW).b, 5);
  assert.equal(review({ b: 4, due: 0 }, 2, NOW).b, 4);
  const st = { a: { b: 3, due: dayOf(NOW) - 1 }, b: { b: 1, due: dayOf(NOW) + 2 } };
  assert.deepEqual(deckStats(["a", "b", "c"], st, NOW), { due: 1, fresh: 1, known: 1, n: 3 });
  assert.deepEqual(sessionQueue(["a", "b", "c", "d"], st, NOW, 1), ["a", "c"]);
});

test("answers use the classic regex lists, case-insensitive; bad patterns fall back to equality", () => {
  assert.ok(accepts(["s\\.?fouad"], "S.Fouad")); assert.ok(accepts(["^\\s*5900\\s*$"], " 5900 "));
  assert.ok(!accepts(["^\\s*5900\\s*$"], "59000")); assert.ok(!accepts(["x"], "  "));
  assert.ok(accepts(["(unclosed"], "(unclosed"));
});

test("incident report: rubric scores the write-up, Markdown carries the facts", () => {
  const base = { k: "S1#4", rule: "Encoded PowerShell", sev: "HIGH", t: "2027-03-09T10:15:00Z", type: "Endpoint", mitre: ["T1059.001"], fields: [["host", "WS-FIN-02"], ["user", "r.samir"]] as [string, string][],
    verdict: "TP", correct: true, truth: "Word spawned PowerShell.", artifacts: ["198.51.100.144"], owned: NOW - 600000, closed: NOW, analyst: "Mona", contained: ["WS-FIN-02"], points: 40, max: 50 };
  const weak = rubric({ ...base, note: "bad", decider: "" }); assert.ok(weak.filter(x => x.ok).length <= 2);
  const note = "At 10:15 UTC Word on WS-FIN-02 started encoded PowerShell as r.samir that called 198.51.100.144 over 443. I isolated the host, reset the password and blocked the IP; no other hosts contacted the address, so the scope is this one laptop. Escalated to L2 for the memory image and closed as a true positive.";
  const good = rubric({ ...base, note, decider: "host: WS-FIN-02", impact: "With impact" }); assert.equal(good.filter(x => x.ok).length, good.length, JSON.stringify(good.filter(x => !x.ok)));
  const md = reportMd({ ...base, note, decider: "host: WS-FIN-02", impact: "With impact" });
  for (const s of ["# Incident report · Encoded PowerShell", "| Verdict | True positive |", "`198.51.100.144`", "T1059.001", "10 min", "7/7 checks passed"]) assert.ok(md.includes(s), s);
});

test("escalation call drill rewards a short, factual call with a clear ask", () => {
  const a = { fields: [["host", "WS-FIN-02"]] as [string, string][], iocs: ["198.51.100.144"], host: "WS-FIN-02" };
  const good = checkCall({ sit: "Encoded PowerShell on WS-FIN-02 since 10:15", imp: "Finance laptop WS-FIN-02 and r.samir's account", evi: "Beacon to 198.51.100.144 every 5 minutes", act: "Isolated the host, reset the password", ask: "Please take over and approve a memory capture" }, a, 20);
  assert.equal(good.score, 100);
  const bad = checkCall({ sit: "maybe something weird i think", imp: "", evi: "a thing", act: "", ask: "ok" }, a, 0);
  assert.ok(bad.score < 40);
});

test("study plan: domain progress averages the mapped parts", () => {
  const L: LearnStore = { ...EMPTY_LEARN, lab: { Q01: { pass: true, tries: 1, hints: 0 }, Q04: { tries: 2, hints: 1 } }, hunt: { H01: { ok: {}, done: true, tries: 1 } }, dfir: { D6: { ok: { 0: true, 1: true }, cmds: 3 } } };
  const r = domainProgress({ q: ["Q01", "Q04"], h: ["H01"], d: ["D6"] }, L, { dfirQ: () => 4, deckIds: () => [], now: NOW });
  assert.equal(r.pct, Math.round((100 * (0.5 + 1 + 0.5)) / 3)); assert.equal(r.parts.length, 3);
});

test("instructor analytics: weak spots, demo class, classic + v2 results files", () => {
  const alerts = Array.from({ length: 50 }, (_, i) => ({ k: "A" + i, rule: "Rule " + i, truth: { v: i % 2 ? "TP" : "FP" } }));
  const demo = demoClass(alerts); assert.equal(demo.length, 6); assert.deepEqual(demoClass(alerts), demo, "deterministic");
  const w = groupWeakSpots(demo); assert.ok(w.alerts.length > 0 && w.alerts[0].n >= w.alerts[w.alerts.length - 1].n);
  const v2 = toRow({ format: "sentineldesk-results", v: 2, student: "Mona", group: "NTI-7", closed: 3, accuracy: 66, score: 70, points: 30, missedAttacks: 1, impacts: 0, cases: [{ k: "A1", rule: "R", correct: false }], labs: labResults({ ...EMPTY_LEARN, lab: { Q01: { pass: true, tries: 1, hints: 0 } } }, NOW, () => []) });
  assert.ok(typeof v2 !== "string" && v2.group === "NTI-7" && v2.labs!.query.pass[0] === "Q01");
  const classic = toRow({ kind: "casedesk-results", v: 1, name: "Omar", group: "G1", sim: { best: { S1: { pts: 40 } }, alerts: { 12: { cls: true }, 13: { cls: false } } }, lab: { pass: ["Q01"], fail: ["Q02"] }, hunts: { done: ["H01"] }, dfir: { a: 3, b: 30 }, cases: { ok: 1, done: 2 } });
  assert.ok(typeof classic !== "string" && classic.accuracy === 50 && classic.points === 40 && classic.missedAttacks === 1);
  assert.equal(typeof toRow({ hello: 1 }), "string");
});

test("classic CaseDesk lab progress is carried over once", () => {
  const store: Record<string, any> = { "soc-lab": { Q01: { pass: true, tries: 2, h: 1, q: "index=x" }, _free: "x" }, "soc-hunt": { H01: { ok: { user: true }, done: false } }, "soc-cards": { events: { "4624": { b: 3, due: Date.parse("2027-03-12T00:00:00") } } }, "soc-review": [{ ref: "lab:Q01", type: "Idea", note: "n", t: 5 }] };
  const L = fromClassic(k => store[k]);
  assert.deepEqual(L.lab.Q01, { pass: true, tries: 2, hints: 1, q: "index=x" }); assert.ok(!("_free" in L.lab));
  assert.equal(L.hunt.H01.ok.user, true); assert.equal(L.cards.events["4624"].b, 3); assert.equal(L.flags.length, 1);
});

test("instructor lock: AES-256-GCM blob decrypts with the right password only, also with WebCrypto", async () => {
  const code = "window.CDA_INSTRUCTOR={mount(){}}; /* Build a shift pack */";
  const enc = encrypt(code, "correct horse");
  assert.equal(decrypt(enc, "correct horse"), code); assert.throws(() => decrypt(enc, "wrong"));
  assert.equal(enc.src, sha(code)); assert.ok(!Buffer.from(enc.ct, "base64").toString("latin1").includes("shift pack"));
  const b64 = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
  const base = await webcrypto.subtle.importKey("raw", new TextEncoder().encode("correct horse"), "PBKDF2", false, ["deriveKey"]);
  const key = await webcrypto.subtle.deriveKey({ name: "PBKDF2", salt: b64(enc.salt), iterations: enc.iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  assert.equal(new TextDecoder().decode(await webcrypto.subtle.decrypt({ name: "AES-GCM", iv: b64(enc.iv) }, key, b64(enc.ct))), code);
});

test("the committed instructor blob exists, holds no plaintext, and the public bundle has no instructor code", () => {
  const blob = JSON.parse(fs.readFileSync(path.join(ROOT, "secure/instructor.enc.json"), "utf8"));
  assert.equal(blob.alg, "AES-256-GCM"); assert.ok(blob.iter >= 310000);
  assert.ok(!JSON.stringify(blob).includes("shift pack"));
  for (const f of ["src/islands/Practice.tsx", "src/islands/SentinelWorld.tsx", "src/islands/InstructorGate.tsx"]) assert.ok(!/from "\.\/InstructorTools/.test(fs.readFileSync(path.join(ROOT, f), "utf8")), f);
  const pub = path.join(ROOT, "dist/assets/islands/practice.js");
  if (fs.existsSync(pub)) assert.ok(!fs.readFileSync(pub, "utf8").includes("Build a shift pack"), "instructor UI must not ship in the public bundle");
});
