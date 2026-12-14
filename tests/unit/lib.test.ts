/** Known-answer unit tests for the TypeScript libraries (independent of the legacy code). */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "../..");
const y: any = { exports: {}, module: { exports: {} } }; vm.createContext(y);
vm.runInContext(fs.readFileSync(path.join(ROOT, "tests/fixtures/legacy/js-yaml-4.1.0.js"), "utf8"), y);
(globalThis as any).jsyaml = y.exports;
const { QE } = await import("../../src/lib/query-engine/index.ts");
const { hdrAnalyse, hdrParse, lev } = await import("../../src/lib/header-analyser/index.ts");
const { simScore, SEVPTS } = await import("../../src/lib/grading/index.ts");
const storage = await import("../../src/lib/storage/index.ts");

const estate = {
  tables: {
    SecurityEvent: { index: "wineventlog", sourcetype: "WinEventLog:Security", cols: ["TimeGenerated", "EventID", "Account", "IpAddress"],
      rows: [["2027-04-12T08:00:00Z", 4625, "j.adel", "203.0.113.7"], ["2027-04-12T08:00:05Z", 4625, "m.saad", "203.0.113.7"], ["2027-04-12T08:01:00Z", 4624, "m.saad", "203.0.113.7"]] },
  },
};

test("QE: SPL filter, stats and KQL summarize agree on the same estate", () => {
  QE.load(estate as any);
  const spl = QE.run("index=wineventlog EventID=4625");
  assert.ok(spl.ok && spl.rows.length === 2);
  const st = QE.run("index=wineventlog | stats count by EventID");
  assert.ok(st.ok);
  const kql = QE.run("SecurityEvent | where EventID == 4625 | summarize count() by IpAddress", "kql");
  assert.ok(kql.ok && kql.rows.length === 1);
  assert.equal(Number(Object.values(kql.rows[0]).find(v => typeof v === "number" || /^\d+$/.test(String(v)))), 2);
  const bad = QE.run("index=wineventlog | notacommand");
  assert.equal(bad.ok, false);
  assert.equal(QE.detect("SecurityEvent | take 1"), "kql");
});

test("header analyser: spoofed executive mail is flagged; clean mail is not", () => {
  const bad = hdrAnalyse('From: "CEO Office" <ceo.office@gmail.com>\nReply-To: pay@payments-fast.example\nSubject: Urgent: wire today\nAuthentication-Results: mx; spf=fail; dkim=none; dmarc=fail', "corp.example");
  assert.equal(bad.verdict?.[0], "bad");
  assert.ok(bad.checks.some(c => /free-mail/i.test(c.t)));
  const ok = hdrAnalyse("From: IT <it@corp.example>\nReturn-Path: <it@corp.example>\nMessage-ID: <1@corp.example>\nDate: Mon, 12 Apr 2027 08:00:00 +0000\nReceived: from mx1.corp.example [10.10.1.25] by mx2.corp.example\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\nSubject: Maintenance window", "corp.example");
  assert.equal(ok.verdict?.[0], "ok");
  assert.deepEqual(hdrParse("A: 1\n  continued\nB: 2"), [["A", "1 continued"], ["B", "2"]]);
  assert.equal(lev("corp", "c0rp"), 1);
});

test("grading: a perfect TP report scores 100; wrong verdict scores 0", () => {
  const a: any = { id: 1, sev: "HIGH", truth: { v: "TP", esc: true, iocs: ["203.0.113.7"], ents: ["m.saad"], why: "", act: [], check: "" } };
  const good = simScore(null, a, { v: "TP", esc: "yes", time: "08:01", ents: "m.saad", iocs: "203.0.113.7", acts: "reset the password and block the IP", reason: "Two failures then a success from the same external IP for m.saad shows a password spray that worked" });
  assert.equal(good.score, 100);
  assert.equal(good.pts, SEVPTS.HIGH);
  const wrong = simScore(null, a, { v: "FP", esc: "no" });
  assert.equal(wrong.score, 0);
});

test("storage: keys registry, migrations run in order, export keeps only platform keys", () => {
  const m = new Map<string, string>();
  const kv = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), get length() { return m.size; }, key: (i: number) => [...m.keys()][i] ?? null };
  m.set("soc-sim", "{}"); m.set("other-app", "x"); m.set("dqp-m3", "y");
  assert.equal(storage.migrate(kv), 1);
  assert.equal(m.get("soc-schema"), "1");
  const calls: number[] = [];
  assert.equal(storage.migrate(kv, [() => calls.push(1), () => calls.push(2)]), 3);
  assert.deepEqual(calls, [1, 2]);
  assert.equal(storage.migrate(kv, [() => calls.push(1), () => calls.push(2)]), 3);
  assert.deepEqual(calls, [1, 2], "already-applied migrations are not repeated");
  assert.deepEqual(Object.keys(storage.exportProgress(kv)).sort(), ["dqp-m3", "soc-schema", "soc-sim"]);
  assert.equal(storage.migrate({ ...kv, getItem: () => { throw new Error("denied"); } } as any), 1, "a broken store never throws");
});

test("storage registry covers every localStorage key literal used by the legacy apps", () => {
  const files = [path.join(ROOT, "legacy/investigations.template.html"), ...fs.readdirSync(path.join(ROOT, "legacy/assets")).filter(f => f.endsWith(".js")).map(f => path.join(ROOT, "legacy/assets", f)),
    ...["index.html", "foundations.html", "labs.html", "grc_lab.html", "study.html", "workbench.html", "specialist.html"].map(f => path.join(ROOT, "legacy", f))];
  const keys = new Set<string>();
  for (const f of files) {
    const s = fs.readFileSync(f, "utf8");
    for (const m of s.matchAll(/localStorage\.(?:getItem|setItem|removeItem)\(\s*["']([^"']+)["']/g)) keys.add(m[1]);
  }
  const unknown = [...keys].filter(k => !storage.isKnownKey(k));
  assert.deepEqual(unknown, [], "add these keys to KNOWN_KEYS in src/lib/storage");
  assert.ok(keys.size >= 5);
});
