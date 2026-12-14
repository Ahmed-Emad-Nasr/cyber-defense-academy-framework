/** Phase 7: SOC console logic — action reducer with rollback, metrics and drill-down keys, SLA, CA evaluation, data. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { buildSocData } from "../../src/lib/soc/build.ts";
import { reduce, metrics, filterAlerts, slaLeft, evalCa, sameVerdict, type Action, type Alert } from "../../src/lib/soc/metrics.ts";

const d: Record<string, any> = loadData();
const soc = buildSocData(d, buildRegistry(d));
const A = (kind: Action["kind"], target: string, extra: Partial<Action> = {}, t = 0): Action => ({ id: `a${Math.random()}`, t, by: "Ahmed", kind, target, ...extra });

test("SOC data covers every alert, case and host, with real evidence times", () => {
  assert.equal(soc.alerts.length, d["sim/scenarios.json"].reduce((n: number, s: any) => n + s.alerts.length, 0)); assert.ok(soc.alerts.length >= 296); assert.equal(soc.cases.length, 484); assert.ok(soc.hosts.length > 300);
  const withEv = soc.alerts.filter((a: any) => a.ev);
  assert.ok(withEv.length > 200, `${withEv.length}`);
  for (const a of withEv) assert.ok(a.ev <= a.t, a.k);
  assert.ok(Object.values(soc.hostRows).flat().length > 1000);
  assert.equal(soc.conditionalAccess.length, 7);
});

test("actions: blocks, isolation, closure and rollback reduce to the right state", () => {
  const iso = A("isolate", "host-x");
  const st = reduce([A("block-ip", "203.0.113.5"), A("block-domain", "Bad.example"), A("unblock", "bad.example"), iso, A("rollback", "host-x", { undoes: iso.id }), A("assign", "S1#1", {}, 1000), A("close", "S1#1", { verdict: "TP" }, 61000)]);
  assert.deepEqual([...st.blocked.keys()], ["203.0.113.5"]);
  assert.equal(st.isolated.size, 0, "rolled back");
  assert.equal(st.closed.get("S1#1")!.verdict, "TP");
});

test("metrics: open/closed/breached keys, MTTD from evidence, MTTR from take→close, accuracy vs truth", () => {
  const al: Alert[] = [
    { k: "X#1", sc: "X", id: 1, rule: "r", sev: "HIGH", type: "T", t: "2027-01-01T10:00:00Z", ev: "2027-01-01T09:50:00Z", hosts: [], users: [], iocs: [], v: "TP" },
    { k: "X#2", sc: "X", id: 2, rule: "r", sev: "LOW", type: "T", t: "2027-01-01T10:05:00Z", ev: null, hosts: [], users: [], iocs: [], v: "FP" },
    { k: "X#3", sc: "X", id: 3, rule: "r", sev: "CRITICAL", type: "U", t: "2027-01-01T12:00:00Z", ev: null, hosts: [], users: [], iocs: [] },
  ];
  const clock = Date.parse("2027-01-01T11:00:00Z");
  const m = metrics(al, [A("assign", "X#1", {}, 0), A("close", "X#1", { verdict: "TPA" }, 20 * 6e4), A("assign", "X#2", {}, 0), A("close", "X#2", { verdict: "TP" }, 10 * 6e4)], clock);
  assert.deepEqual(m.released, ["X#1", "X#2"]); assert.deepEqual(m.open, []); assert.deepEqual(m.closed, ["X#1", "X#2"]);
  assert.equal(m.mttd.mean, 10); assert.equal(m.mttr.mean, 15); assert.equal(m.accuracy, 0.5); assert.equal(m.fpRate, 0);
  assert.equal(slaLeft(al[0], clock), -30);
  const m2 = metrics(al, [], clock); assert.deepEqual(m2.breached, ["X#1"]);
  assert.ok(sameVerdict("TP", "TPC") && !sameVerdict("FP", "BTP"));
});

test("filters: date range, scenario, severity and entity labels", () => {
  const s4 = filterAlerts(soc.alerts, { scenario: "S4" }, soc.labels);
  assert.ok(s4.length > 3 && s4.every((a: any) => a.sc === "S4"));
  const host = s4.find((a: any) => a.hosts.length)!.hosts[0];
  assert.ok(filterAlerts(soc.alerts, { entity: soc.labels[host] }, soc.labels).length >= 1);
  assert.equal(filterAlerts(soc.alerts, { from: "2099-01-01" }).length, 0);
});

test("conditional access: block, MFA, compliant, exclusions and report-only conditions", () => {
  const g = { breakglass: new Set(["breakglass-01@corp.example"]), travel: new Set<string>(), privileged: new Set(["adm@corp.example"]) };
  const [ca1, ca2, ca3, ca4, , ca6] = soc.conditionalAccess as any[];
  const s = (o: any) => ({ UserPrincipalName: "u@corp.example", AppDisplayName: "Microsoft Teams", Location: "EG", RiskLevel: "none", AuthenticationRequirement: "singleFactorAuthentication", ClientAppUsed: "Browser", IsCompliant: "true", ...o });
  assert.equal(evalCa(ca1, s({}), g), "failure"); assert.equal(evalCa(ca1, s({ AuthenticationRequirement: "multiFactorAuthentication" }), g), "success");
  assert.equal(evalCa(ca1, s({ UserPrincipalName: "breakglass-01@corp.example" }), g), "notApplied");
  assert.equal(evalCa(ca2, s({ AppDisplayName: "Exchange Online (IMAP)" }), g), "failure"); assert.equal(evalCa(ca2, s({}), g), "notApplied");
  assert.equal(evalCa(ca3, s({}), g), "notApplied"); assert.equal(evalCa(ca3, s({ UserPrincipalName: "adm@corp.example", IsCompliant: "false" }), g), "failure");
  assert.equal(evalCa(ca4, s({ RiskLevel: "high" }), g), "failure");
  assert.equal(evalCa(ca6, s({ Location: "NL" }), g), "failure"); assert.equal(evalCa(ca6, s({}), g), "notApplied");
});
