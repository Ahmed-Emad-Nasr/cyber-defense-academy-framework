/** Learning pages (path, glossary, commands, challenges), the site bar and the compact question bank. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { words, wordIds, commands, challenges, goals, sessionMap, modules } from "../../src/lib/nav/learn.ts";
import { GROUPS, barHtml, tabsHtml } from "../../src/lib/nav/index.ts";
import { packBank, unpackBank, addWhy } from "../../src/lib/qbank/pack.ts";
import { caseData, VERDICT } from "../../src/lib/nav/casefiles.ts";
const ROOT = path.resolve(import.meta.dirname, "../..");
const S = sessionMap();

test("glossary: 900+ unique words, each with a meaning, linked to sessions that exist", () => {
  const W = words(); assert.ok(W.length >= 900);
  assert.equal(new Set(W.map(w => w.t.toLowerCase().replace(/\W+/g, "") || w.t)).size, W.length, "a word is listed twice");
  assert.equal(new Set(wordIds(W)).size, W.length);
  for (const w of W) { assert.ok(w.d.length > 3, w.t); for (const k of w.in) assert.ok(S.has(k), `${w.t}: ${k}`); }
});
test("commands: every one has a description, a way to read the result, and output or a picture", () => {
  const C = commands(); assert.ok(C.length >= 280); assert.equal(new Set(C.map(c => c.id)).size, C.length);
  for (const c of C) {
    assert.ok(S.has(c.s), c.id); assert.ok(c.p?.length, `${c.id} has no parts`); assert.ok(c.r?.length, `${c.id} has no reading help`);
    assert.ok((c.o?.length ?? 0) > 0 !== !!c.img, `${c.id}: output or picture, not both`);
    if (c.o) for (const [n] of c.r!) assert.ok(c.o.some(x => x[1] === n), `${c.id}: mark ${n} is not in the output`);
    if (c.img) assert.ok(fs.existsSync(path.join(ROOT, "legacy", c.img[0])), c.img[0]);
  }
});
test("challenges: picture on disk, three questions, an answer, a next step", () => {
  const H = challenges(); assert.ok(H.length >= 90); assert.equal(new Set(H.map(h => h.id)).size, H.length); assert.equal(new Set(H.map(h => h.co)).size, H.length, "a company is used twice");
  for (const h of H) { assert.equal(h.q.length, 3, h.id); assert.ok(h.a.length >= 3 && h.do.length > 20, h.id); assert.ok(S.has(h.s), h.id); assert.ok(fs.existsSync(path.join(ROOT, "legacy", h.img[0])), h.img[0]); }
});
test("path: goals point at real sessions and every numbered session of modules 1 to 7 has questions", () => {
  for (const k of Object.keys(goals())) assert.ok(S.has(k), k);
  for (const m of modules()) for (const s of m.sessions) assert.ok(s.sets.length > 0 && s.sets.every((x: any) => x.n > 0), s.key);
});
test("site bar: every link is a page of the source, menus have six to eight entries", () => {
  const ok = new Set([...fs.readdirSync(path.join(ROOT, "legacy")), ...fs.readdirSync(path.join(ROOT, "src/pages")).map(f => f.replace(/\.astro$/, ".html")), "vm/windows.html"]);
  for (const g of GROUPS) { assert.ok(g.items.length >= 6 && g.items.length <= 8, g.title); for (const [h] of g.items) assert.ok(ok.has(h.split("#")[0]), h); }
  assert.match(barHtml("../", "glossary.html"), /href="\.\.\/glossary\.html" aria-current="page"/); assert.match(tabsHtml(""), /cda-tmenu/);
});
test("question bank: the compact file gives back exactly the same questions", () => {
  const bank = [{ id: "a", src: "m1", fmt: "mc", dom: ["net"], lvl: 0, diff: "easy", q: "?", o: ["x", "y"], a: 0, w: "why", status: "reviewed", topic: "t" }, { id: "b", src: "m2", fmt: "multi", dom: ["os", "net"], lvl: 2, diff: "hard", q: "??", o: ["x", "y", "z"], a: [0, 2], wn: { 1: "no" }, status: "draft", topic: "t", refs: ["r"] }, { id: "c", src: "m1", fmt: "card", dom: [], lvl: 1, diff: "easy", q: "???", m: "model", ar: "عربي", status: "reviewed", topic: "u" }];
  const p = JSON.parse(JSON.stringify(packBank(bank))); const out = unpackBank(p.core); addWhy(out, p.why); assert.deepEqual(out, JSON.parse(JSON.stringify(bank)));
});
test("full cases: nine intrusions, five of them Active Directory, every step complete", () => {
  const { all, files } = caseData(); assert.equal(files.length, 9); assert.equal(files.filter(f => f.ad).length, 5); assert.ok(all.length >= 527);
  for (const f of files) for (const s of f.steps) {
    assert.ok(VERDICT[s.verdict[0]], s.id); assert.ok(s.tasks.length >= 3 && s.path.length >= 4 && s.why.length > 60 && s.lesson.length > 10, s.id); assert.match(s.ar, /[\u0600-\u06ff]{3}/, s.id);
    if (f.ad) assert.ok(s.raw.length >= 2 && s.view.ev.length >= 3, `${s.id} needs evidence`);
  }
});
