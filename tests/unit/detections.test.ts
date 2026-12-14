/** Phase 5: detection library — rule CI, labels, backtest maths, quality rubric, suggestions, drafts and the data gate. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { loadData } from "../../scripts/check-data.ts";
import { runAll, loadRules } from "../../scripts/detections.ts";
import { detectionChecks } from "../../scripts/checks/detections.ts";
import { backtest, groupHits, type DetRule } from "../../src/lib/detection/backtest.ts";
import { rubric, adsScore, adsSkeleton, suggestions, lineDiff, fieldsOf } from "../../src/lib/detection/quality.ts";
import { addVersion, promotionGate } from "../../src/lib/detection/drafts.ts";
import { tableOf } from "../../src/lib/detection/schema.ts";

const yaml = createRequire(import.meta.url)("js-yaml");
const data: Record<string, any> = loadData();
const res = runAll();

test("every library rule passes lint, SPL = Sigma, and its production thresholds", () => {
  assert.ok(res.length >= 36);
  for (const r of res) assert.deepEqual(r.fail, [], r.id);
});

test("backtest maths: precision/recall/noise are consistent", () => {
  for (const r of res) {
    const b = r.bt;
    assert.equal(b.tp + b.fp, b.alerts.length, r.id);
    if (b.alerts.length) assert.equal(b.precision, b.tp / b.alerts.length);
    if (b.positives.length) assert.equal(b.recall, b.caught.length / b.positives.length);
    assert.deepEqual([...b.caught, ...b.missed].sort(), [...b.positives].sort(), r.id);
  }
});

test("thresholds group by entity and window, and drop small groups", () => {
  const rows = [0, 60, 120, 4000].map((t, i) => ({ _id: `T:${i}`, _time: t, User: "a" }));
  assert.equal(groupHits(rows, { count: 3, window: 30, by: ["User"] }).length, 1);
  assert.equal(groupHits(rows, { count: 5, window: 30, by: ["User"] }).length, 0);
  assert.equal(groupHits(rows).length, 2); // default: one alert per entity per 30 minutes
});

test("a rule that matches nothing has no precision and fails the promotion gate", () => {
  const r: DetRule = { id: "det-999", title: "nothing", logsource: { product: "windows", category: "process_creation" }, detection: { s: { Image: "C:\\nope.exe" }, condition: "s" }, covers: ["PowerShell downloads and runs code"] };
  const b = backtest(r, data["sim/scenarios.json"], data["assets/lab-estate.json"]);
  assert.equal(b.alerts.length, 0); assert.equal(b.precision, null); assert.equal(b.recall, 0);
  const g = promotionGate({ lint: [], btOk: true, precision: b.precision, recall: b.recall, positives: b.positives.length, pmin: 0.75, rmin: 0.8, adsMissing: ["Goal"], quality: 30 });
  assert.equal(g.ok, false);
  assert.ok(g.reasons.some(x => /no alerts/.test(x)) && g.reasons.some(x => /recall/.test(x)) && g.reasons.some(x => /ADS/.test(x)));
});

test("quality rubric sums to /100, explains every criterion and never states precision/recall numbers", () => {
  const rules = loadRules();
  for (const x of res) {
    const r = rules.find(y => y.id === x.id)!;
    const q = rubric(r, x.bt);
    assert.equal(q.items.reduce((n, i) => n + i.max, 0), 100);
    assert.ok(q.total >= 60 && q.total <= 100, `${x.id} ${q.total}`);
    for (const i of q.items) { assert.ok(i.why.length > 10); assert.doesNotMatch(i.why, /precision \d|recall \d|\d+ of \d+ alerts/i, `${x.id} ${i.key} leaks`); }
  }
  const weak = rubric({ id: "x", title: "x", logsource: {}, detection: { k: ["mimikatz"], condition: "k" } } as DetRule, null);
  assert.ok(weak.total < 30);
});

test("ADS score, skeleton and field extraction", () => {
  assert.equal(adsScore({}, []).score, 0);
  const r = loadRules().find(x => x.id === "det-001")!;
  assert.equal(adsScore(r.ads as any, r.attack as string[]).score, 100);
  const sk = adsSkeleton(r, { "T1059.001": "PowerShell" });
  assert.match(sk.categorization, /T1059\.001 PowerShell/);
  assert.match(sk.technical, /ParentImage/);
  assert.deepEqual(fieldsOf(r).sort(), ["Image", "ParentImage"]);
  assert.equal(tableOf({ product: "windows", category: "process_creation" }), "Sysmon");
});

test("suggestions propose an exclusion with a diff for a repeated benign value, and it applies", () => {
  const r: DetRule = { id: "det-998", title: "any powershell", logsource: { product: "windows", category: "process_creation" }, detection: { s: { "Image|endswith": "\\powershell.exe" }, condition: "s" }, covers: ["Encoded PowerShell command$"] };
  const fake = { ok: true, alerts: [1, 2, 3].map(i => ({ scenario: "S1", key: "k" + i, rows: ["T:" + i], first: "", malicious: false, cls: "fp", labelled: [] })), tp: 0, fp: 3, precision: 0, recall: null, positives: [], caught: [], missed: [], counts: {}, baselineAlerts: 0, baselineDays: 1, noisePerDay: 0, rowsScanned: 0, rowsMatched: 3, ms: 0 } as any;
  const s = suggestions(r, fake, () => ({ ParentImage: "C:\\Program Files\\Agent\\agent.exe" }), { "agent.exe": "approved software Agent" });
  const ex = s.find(x => x.title.startsWith("Exclude ParentImage"))!;
  assert.ok(ex && /\+    filter_parentimage/.test(ex.diff) && /CMDB documents it/.test(ex.why));
  assert.equal((ex.apply!(r).detection as any).condition, "(s) and not filter_parentimage");
});

test("drafts are versioned per rule and skip unchanged saves; diff marks changes", () => {
  let st = { rules: {} };
  st = addVersion(st, "det-1", { at: "t", by: "Ahmed", yaml: "a: 1" });
  st = addVersion(st, "det-1", { at: "t", by: "Ahmed", yaml: "a: 1" });
  st = addVersion(st, "det-1", { at: "t", by: "Ahmed", yaml: "a: 2" });
  assert.deepEqual((st as any).rules["det-1"].map((v: any) => v.v), [1, 2]);
  assert.equal(lineDiff("a\nb", "a\nc"), "  a\n- b\n+ c");
});

test("the data gate passes, and catches a bad rule, a bad catalogue link and a spoiler", () => {
  assert.deepEqual(detectionChecks(data), []);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "det-"));
  fs.writeFileSync(path.join(dir, "det-500-x.yml"), yaml.dump({ id: "det-500", title: "x", status: "production", owner: "o", version: 1, attack: ["T9999"], logsource: { category: "process_creation", product: "windows" }, detection: { s: { Nope: 1 }, condition: "s" }, ads: { goal: "see alert S3#8303" } }));
  const bad = structuredClone(data);
  bad["detections/catalog.json"].rules[0].implementedBy = ["det-777"];
  const p = detectionChecks(bad, dir).map(x => x.msg).join("\n");
  for (const re of [/field 'Nope'/, /T9999/, /ADS lacks/, /spoiler/, /det-777 does not exist/]) assert.match(p, re);
  fs.rmSync(dir, { recursive: true });
});

test("catalogue: every alert rule of cases and simulator is catalogued with active ATT&CK", () => {
  const cat = data["detections/catalog.json"].rules;
  const simRules = new Set(data["sim/scenarios.json"].flatMap((s: any) => s.alerts.map((a: any) => a.rule)));
  assert.equal(cat.filter((c: any) => c.origin === "simulator").length, simRules.size);
  assert.ok(cat.length >= 700);
  assert.ok(cat.some((c: any) => c.implementedBy.length));
});
