/**
 * Characterisation tests: the TypeScript modules in src/lib must behave exactly like the original inline
 * code that was frozen in tests/fixtures/legacy/ when it was moved (Phase 1). Every comparison runs both
 * implementations on the same input and requires deep-equal output.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";

const ROOT = path.resolve(import.meta.dirname, "..");
const FIX = path.join(ROOT, "tests/fixtures/legacy");
const read = (rel: string) => JSON.parse(fs.readFileSync(path.join(ROOT, "data", rel), "utf8"));

/* js-yaml 4.1.0 exactly as shipped inline in investigations.html, for both implementations */
const yamlCtx: any = { module: { exports: {} }, exports: {} };
yamlCtx.window = yamlCtx; yamlCtx.self = yamlCtx;
vm.createContext(yamlCtx);
vm.runInContext(fs.readFileSync(path.join(FIX, "js-yaml-4.1.0.js"), "utf8"), yamlCtx);
const jsyaml = yamlCtx.jsyaml || (yamlCtx.exports.load ? yamlCtx.exports : yamlCtx.module.exports);
assert.ok(jsyaml && jsyaml.load, "js-yaml fixture loads");
(globalThis as any).jsyaml = jsyaml;

function legacy(file: string, extra: Record<string, unknown> = {}) {
  const ctx: any = { module: { exports: {} }, jsyaml, console, atob, btoa, TextDecoder, TextEncoder, URL, ...extra };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(FIX, file), "utf8") + (file.startsWith("query") ? "\n;module.exports={QE,TERM};" : ""), ctx, { filename: file });
  return ctx.module.exports;
}
const OLD = legacy("query-engine.original.js");
const OLD_QE = OLD.QE, OLD_TERM = OLD.TERM;
const OLD_FN = legacy("app-functions.original.js");
const { QE: NEW_QE, TERM: NEW_TERM } = await import("../src/lib/query-engine/index.ts");
const header = await import("../src/lib/header-analyser/index.ts");
const grading = await import("../src/lib/grading/index.ts");

/** JSON clone: drops timing and makes objects from the vm realm comparable with deepEqual */
const strip = (r: any) => { const o = JSON.parse(JSON.stringify(r ?? null)); if (o && typeof o === "object") delete o.ms; return o; };
const J = (r: any) => JSON.parse(JSON.stringify(r ?? null));

const scenarios = read("sim/scenarios.json");
const labEstate = read("assets/lab-estate.json");
const hunts = read("training/hunts.json");
const challenges = read("training/challenges.json");
const dfir = read("training/dfir.json");

test("query engine: every scenario's ground-truth queries give identical results", () => {
  let n = 0;
  for (const sc of scenarios) {
    OLD_QE.load(sc.estate); NEW_QE.load(sc.estate);
    const queries = sc.alerts.map((a: any) => a.truth.check).filter(Boolean);
    queries.push("index=* | stats count by index", "| bad syntax here", "SecurityEvent | take 3", "index=nope");
    for (const q of queries) {
      assert.deepEqual(strip(NEW_QE.run(q)), strip(OLD_QE.run(q)), `${sc.id}: ${q}`);
      n++;
    }
  }
  assert.ok(n > 300, `ran ${n} queries`);
});

test("query engine: hunts (SPL + KQL), lab challenges and answer checking are identical", () => {
  OLD_QE.load(labEstate); NEW_QE.load(labEstate);
  let n = 0;
  for (const h of hunts) {
    for (const q of Object.values(h.proof || {}) as string[]) { assert.deepEqual(strip(NEW_QE.run(q, "spl")), strip(OLD_QE.run(q, "spl")), q); n++; }
    for (const q of Object.values(h.kql || {}) as string[]) { assert.deepEqual(strip(NEW_QE.run(q, "kql")), strip(OLD_QE.run(q, "kql")), q); n++; }
  }
  for (const c of challenges) {
    for (const [lang, q] of Object.entries(c.ref || {}) as ["spl" | "kql", string][]) {
      const a = OLD_QE.run(q, lang), b = NEW_QE.run(q, lang);
      assert.deepEqual(strip(b), strip(a), `${c.id} ${lang}`);
      // grading of a correct and of a deliberately wrong answer
      const wrong = OLD_QE.run(lang === "kql" ? "SecurityEvent | take 1" : "index=wineventlog | head 1", lang);
      for (const user of [a, wrong]) assert.deepEqual(J(NEW_QE.check(user, a, c.check)), J(OLD_QE.check(user, a, c.check)), `${c.id} check`);
      n += 3;
    }
  }
  assert.ok(n > 100, `ran ${n} comparisons`);
  assert.deepEqual(J(NEW_QE.fields().sort()), J(OLD_QE.fields().sort()));
  for (const q of ["index=x", "SecurityEvent | where x == 1", "title: t\ndetection:\n  sel:\n    EventID: 4625\n  condition: sel"]) assert.equal(NEW_QE.detect(q), OLD_QE.detect(q));
});

test("lab terminal: every documented DFIR command (and piped filters) gives identical output", () => {
  let n = 0;
  for (const lab of dfir) {
    for (const [cmd] of lab.help || []) {
      for (const input of [cmd, `${cmd} | grep -i exe`, `${cmd} | head 3`, `${cmd} | wc -l`]) {
        assert.deepEqual(J(NEW_TERM.run(lab, input)), J(OLD_TERM.run(lab, input)), `${lab.id}: ${input}`);
        n++;
      }
    }
    for (const input of ["help", "whoami", "pwd", "clear", "rm -rf /", ""]) { assert.deepEqual(J(NEW_TERM.run(lab, input)), J(OLD_TERM.run(lab, input))); n++; }
  }
  assert.ok(n > 50, `ran ${n} commands`);
});

test("header analyser: identical reports for every simulator mail and phishing case", () => {
  const texts: string[] = [];
  for (const sc of Object.values(read("sim/mail.json")) as any[]) for (const m of Object.values(sc) as any[]) if (m.h) texts.push(m.h);
  for (const c of read("cases/casedesk_phish100.json")) for (const part of [c.raw, c.view?.rows, c.view2?.rows]) if (part) texts.push([].concat(part).flat(3).join("\n"));
  texts.push("", "garbage without headers", "From: \"CEO\" <ceo@gmail.com>\nReply-To: x@evil.example\nSubject: urgent wire\nFrom: other@corp.example");
  for (const t of texts) for (const own of ["corp.example", "", "corp-example.example"]) {
    assert.deepEqual(J(header.hdrAnalyse(t, own)), J(OLD_FN.hdrAnalyse(t, own)));
    assert.deepEqual(J(header.hdrParse(t)), J(OLD_FN.hdrParse(t)));
  }
  assert.ok(texts.length >= 100, `${texts.length} header texts`);
});

test("simulator grading: identical scores for ideal, partial, empty and wrong reports on every simulator alert (296 original + DSL scenarios)", () => {
  let n = 0;
  for (const sc of scenarios) for (const a of sc.alerts) {
    const T = a.truth;
    const reports = [
      { v: T.v, esc: T.esc ? "yes" : "no", time: "09:12", ents: T.ents.join(", "), iocs: T.iocs.join(", "), acts: "Block the sender and reset the account, isolate the host", reason: "The evidence shows " + T.why },
      { v: T.v, esc: T.esc ? "no" : "yes", time: "", ents: "", iocs: "", acts: "", reason: "short" },
      {},
      { v: T.v === "TP" ? "FP" : "TP", esc: "yes", time: "x", ents: "x", reason: "a b c d e f g h i j k l m n o p" },
    ];
    for (const rep of reports) {
      assert.deepEqual(J(grading.simScore(sc, a, rep)), J(OLD_FN.simScore(sc, a, rep)));
      n++;
    }
  }
  const total = scenarios.reduce((k: number, s: any) => k + s.alerts.length, 0);
  assert.ok(total >= 296); assert.equal(n, total * 4);
});
