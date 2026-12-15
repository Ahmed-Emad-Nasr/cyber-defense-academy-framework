/** SentinelDesk log filters: every filter gives the same events as the SPL it is translated to. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { applyFilters, toSPL, inCidr, problem, matchFilter, type Filter } from "../../src/lib/practice/filters.ts";

const ROOT = path.resolve(import.meta.dirname, "../..");
const y: any = { exports: {}, module: { exports: {} } }; vm.createContext(y);
vm.runInContext(fs.readFileSync(path.join(ROOT, "tests/fixtures/legacy/js-yaml-4.1.0.js"), "utf8"), y);
(globalThis as any).jsyaml = y.exports;
const { QE } = await import("../../src/lib/query-engine/index.ts");
const EST = path.join(ROOT, "dist/assets/data/detection-estates.js");
const has = fs.existsSync(EST);

test("CIDR and validation helpers", () => {
  assert.ok(inCidr("10.0.0.0/8", "10.20.30.40")); assert.ok(!inCidr("10.0.0.0/8", "11.0.0.1"));
  assert.ok(inCidr("203.0.113.0/24", "203.0.113.255")); assert.ok(inCidr("0.0.0.0/0", "198.51.100.1")); assert.ok(!inCidr("bad", "1.1.1.1"));
  assert.equal(problem({ id: 1, field: "User", op: "contains", value: "" }), "Type a value");
  assert.equal(problem({ id: 1, field: "User", op: "regex", value: "(" }), "That regex is not valid");
  assert.equal(problem({ id: 1, field: "User", op: "exists", value: "" }), null);
  assert.ok(matchFilter({ Computer: "WS-HR-02" }, { id: 1, field: "Hostname", op: "equals", value: "ws-hr-02" }), "friendly field covers Computer");
  assert.ok(matchFilter({ x: 1 }, { id: 1, field: "User", op: "contains", value: "" }), "incomplete filter hides nothing");
});

test("filters ⇄ SPL give identical results on the lab estate", { skip: !has }, () => {
  const c: any = {}; c.window = c; vm.createContext(c); vm.runInContext(fs.readFileSync(EST, "utf8"), c);
  QE.load({ ...c.CDA_DET_DATA.lab, splDefaults: true });
  const all: any = QE.run("index=*"); assert.ok(all.ok && all.rows.length > 1000);
  const cases: Filter[][] = [
    [{ id: 1, field: "Source Address", op: "contains", value: "203.0.113" }],
    [{ id: 1, field: "Hostname", op: "starts", value: "WS-" }, { id: 2, field: "Event ID", op: "equals", value: "4625" }],
    [{ id: 1, field: "Process", op: "ends", value: "powershell.exe" }],
    [{ id: 1, field: "User", op: "exists", value: "" }, { id: 2, field: "Action / Result", op: "not_equals", value: "allowed" }],
    [{ id: 1, field: "Destination Port", op: "gt", value: "1024" }],
    [{ id: 1, field: "Source Address", op: "cidr", value: "10.0.0.0/8" }],
    [{ id: 1, field: "Command Line", op: "regex", value: "-enc|-e " }],
    [{ id: 1, field: "Message (whole event)", op: "contains", value: "powershell" }, { id: 2, field: "Hostname", op: "not_contains", value: "SRV" }],
    [{ id: 1, field: "URL / Domain", op: "missing", value: "" }, { id: 2, field: "index", op: "equals", value: "sysmon" }],
    [{ id: 1, field: "sourcetype", op: "equals", value: "*sysmon*" }],
  ];
  let nonEmpty = 0;
  for (const fs2 of cases) {
    const want = applyFilters(all.rows, fs2).length;
    const spl = toSPL("index=*", fs2); const got: any = QE.run(spl);
    assert.ok(got.ok, spl + " → " + got.error);
    assert.equal(got.rows.length, want, spl);
    if (want) nonEmpty++;
  }
  assert.ok(nonEmpty >= 7, "most cases hit real events");
});

test("host and source are default fields on every SIEM event (opt-in)", { skip: !has }, () => {
  const c: any = {}; c.window = c; vm.createContext(c); vm.runInContext(fs.readFileSync(EST, "utf8"), c);
  QE.load({ ...c.CDA_DET_DATA.lab, splDefaults: true });
  const r: any = QE.run("index=sysmon | head 1"); assert.ok(r.rows[0].host && r.rows[0].host === r.rows[0].Computer && r.rows[0].source === "Sysmon");
  assert.ok(!r.rows[0]._raw.includes("source=Sysmon"), "_raw unchanged");
  const h: any = QE.run(`index=* host="${r.rows[0].host}"`); assert.ok(h.rows.length > 0);
  QE.load(c.CDA_DET_DATA.lab); const r2: any = QE.run("index=sysmon | head 1"); assert.equal(r2.rows[0].source, undefined, "default off");
});
