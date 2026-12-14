/** Phase 2: entity recognition, registry, company integrity checks (positive and negative), clock. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { companyProblems } from "../../scripts/checks/company.ts";
import { attackProblems } from "../../scripts/checks/attack.ts";
import { classify, entityId } from "../../src/lib/entities/classify.ts";
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { subnetOf } from "../../scripts/company/model-rules.ts";
import { companyTime, shiftAt, formatLocal, session } from "../../src/lib/clock/index.ts";

const data = loadData();
const kinds = (t: string) => classify(t).map(f => `${f.kind}:${f.norm}`);

test("classify: hosts, users, IPs, mail, domains, URLs, hashes — and not file names, tickets or versions", () => {
  assert.deepEqual(kinds("WS-FIN-12 (10.20.4.31)"), ["ip:10.20.4.31", "host:WS-FIN-12"]);
  assert.deepEqual(kinds("CORP\\n.adel (Accounts Payable)"), ["user:n.adel"]);
  assert.deepEqual(kinds("IWR hxxps://cdn-invoices.example/a.ps1"), ["url:https://cdn-invoices.example/a.ps1"]);
  assert.deepEqual(kinds("HUNT-2027-037 · EDR-1207 · FS-T1101 · v1.2.3.4 · x.sct · kb.log · Remittance_Oct.xlsm"), []);
  assert.deepEqual(kinds("svc_backup on MAIL-GW"), ["host:MAIL-GW", "user:svc_backup"]);
  assert.equal(entityId("email", "a.helmy@corp.example"), "mbx-a-helmy-corp-example");
  assert.equal(entityId("email", "x@freemail.example"), "ioc-email-x-freemail-example");
});

test("the real data: no duplicates, no dangling links, every alert and case entity resolves", () => {
  const reg = buildRegistry(data);
  assert.deepEqual(reg.dupes, []);
  assert.deepEqual(reg.dangling, []);
  assert.deepEqual(companyProblems(data).problems, []);
  assert.ok(reg.entities.size > 3000, `${reg.entities.size} entities`);
  const cases = (data["cases/_order.json"] as any).files.flatMap((f: any) => data[`cases/${f.file}.json`] as any[]);
  assert.ok(cases.every((c: any) => Array.isArray(c.refs)) && cases.filter((c: any) => c.refs.length).length > 400);
});

test("company checks catch broken data (negative tests)", () => {
  const d = structuredClone(data) as any;
  const inv = d["assets/inventory.json"];
  const ws = inv.hosts.filter((h: any) => h.primaryUser);
  ws[1].primaryUser = ws[0].primaryUser;                 // one person, two primary devices
  inv.hosts[5].ip = "10.123.4.5";                          // outside every subnet
  d["company/governance.json"].changes[0].approver = null; // change without approver
  d["sim/scenarios.json"][0].alerts[0].f.push(["host", "WS-NOPE-99"]); // entity missing from inventory
  d["ti/indicators.json"].indicators.push({ id: "ioc-ip-45-67-1-1", type: "ip", value: "45.67.1.1", verdict: "unknown", sources: [], synthetic: true });
  const msgs = companyProblems(d).problems.map(p => p.msg).join("\n");
  assert.match(msgs, /primary user of two hosts/);
  assert.match(msgs, /outside every defined subnet/);
  assert.match(msgs, /has no approver/);
  assert.match(msgs, /WS-NOPE-99.*not in the company model/);
  assert.match(msgs, /real public IP/);
});

test("ATT&CK check rejects revoked and unknown technique IDs, accepts Mobile and internal IDs", () => {
  const d = structuredClone(data) as any;
  d["questions/casedesk-study.json"][0].a += " See T1562.001 and T1999 and FS-T1101 and T1404 (mobile).";
  const msgs = attackProblems(d).map(p => p.msg).join("\n");
  assert.match(msgs, /T1562\.001 ×1 is revoked .* use T1685/);
  assert.match(msgs, /T1999 ×1 is not an ATT&CK technique/);
  assert.doesNotMatch(msgs, /T1101|T1404/);
  assert.deepEqual(attackProblems(data), []);
});

test("network plan: every subnet lookup returns the most specific network", () => {
  assert.equal(subnetOf("10.10.2.15")?.name, "HQ Finance & Accounting");
  assert.equal(subnetOf("10.99.0.42")?.site, "site-vpn");
  assert.equal(subnetOf("10.123.0.1"), undefined);
});

test("clock: company time advances with real time × speed; shifts cross midnight; sessions persist", () => {
  const cfg = { epoch: "2027-04-12T06:00:00Z", speed: 60, timezone: "Africa/Cairo" };
  const s = { startedReal: 1_000_000, epoch: cfg.epoch, speed: 60 };
  assert.equal(companyTime(cfg, s, 1_000_000 + 60_000).toISOString(), "2027-04-12T07:00:00.000Z");
  const shifts = [{ id: "day", hours: "07:00–15:00" }, { id: "evening", hours: "15:00–23:00" }, { id: "night", hours: "23:00–07:00" }];
  assert.equal(formatLocal(new Date("2027-04-12T06:00:00Z"), "Africa/Cairo").length, 16);
  assert.equal(shiftAt(shifts, new Date("2027-04-12T22:30:00Z"), "UTC"), "evening");
  assert.equal(shiftAt(shifts, new Date("2027-04-12T23:30:00Z"), "UTC"), "night");
  assert.equal(shiftAt(shifts, new Date("2027-04-12T03:00:00Z"), "UTC"), "night");
  assert.equal(shiftAt(shifts, new Date("2027-04-12T10:00:00Z"), "UTC"), "day");
  const m = new Map<string, string>();
  const st = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
  const a = session(st, cfg, 5), b = session(st, cfg, 999);
  assert.deepEqual(a, b, "second call reuses the stored session");
});
