/** Phase 3: CMDB — risk score, log-row decoding, name resolution, and the gate checks (positive and negative). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { cmdbProblems } from "../../scripts/checks/cmdb.ts";
import { riskScore, riskBand, type RiskInput } from "../../src/lib/cmdb/risk.ts";
import { decodeRow } from "../../src/lib/logs/rows.ts";
import { makeResolver } from "../../src/lib/cmdb/resolve.ts";
import { expectedLogs } from "../../src/lib/cmdb/policy.ts";
import { buildRegistry } from "../../src/lib/entities/registry.ts";
import { cmdbModel } from "../../src/lib/cmdb/model.ts";

const data: Record<string, any> = loadData();
const clone = () => JSON.parse(JSON.stringify(data));
const msgs = (d: any) => cmdbProblems(d).problems.map(p => p.msg);

test("risk score: documented formula, bounded, monotonic in every factor", () => {
  const base: RiskInput = { criticality: "high", exposure: "internal", findings: [], tpRecords: 0, edr: "healthy", patch: "current" };
  assert.equal(riskScore(base), Math.round(100 * 0.75 * (0.35 * 0.3)));
  const worst: RiskInput = { criticality: "critical", exposure: "internet", findings: [{ cvss: 10, kev: true }, { cvss: 10, kev: true }], tpRecords: 9, edr: "missing", patch: "critical-behind", server: true, backup: false };
  assert.equal(riskScore(worst), 100);
  assert.ok(riskScore({ ...base, criticality: "critical" }) > riskScore(base));
  assert.ok(riskScore({ ...base, exposure: "internet" }) > riskScore(base));
  assert.ok(riskScore({ ...base, findings: [{ cvss: 7.5, kev: false }] }) > riskScore(base));
  assert.ok(riskScore({ ...base, findings: [{ cvss: 7.5, kev: true }] }) > riskScore({ ...base, findings: [{ cvss: 7.5, kev: false }] }));
  assert.ok(riskScore({ ...base, tpRecords: 2 }) > riskScore(base));
  assert.ok(riskScore({ ...base, edr: "missing" }) > riskScore({ ...base, edr: "degraded" }));
  assert.equal(riskBand(50), "critical"); assert.equal(riskBand(35), "high"); assert.equal(riskBand(20), "medium"); assert.equal(riskBand(5), "low");
});

test("log rows: dictionary-encoded query-lab rows decode to their values", () => {
  const t = { cols: ["TimeGenerated", "Computer", "EventID"], rows: [["2027-03-08T00:00:00Z", 1, 4624]], dicts: { Computer: ["DC-01", "WS-HR-02"] } };
  assert.deepEqual(decodeRow(t, t.rows[0]), { TimeGenerated: "2027-03-08T00:00:00Z", Computer: "WS-HR-02", EventID: 4624 });
});

test("resolver: hosts by alias, IPAM, identities by kind", () => {
  const r = makeResolver(data);
  assert.equal(r.host("edgegate-vpn"), "host-vpn-gw-01");
  assert.equal(r.host("t.saad-iPhone"), "host-iphone-t-saad");
  assert.equal(r.ip("10.10.1.20"), "ip-10-10-1-20");
  assert.equal(r.user("CORP\\a.helmy").kind, "account");
  assert.ok(r.user("a.helmy@CORP.EXAMPLE").id, "UPN resolves (to the mailbox/account of the same person)");
  assert.equal(r.user("hr@corp.example").directory, true);
  assert.equal(r.user("NT AUTHORITY\\SYSTEM").kind, "system");
  assert.equal(r.user("WS-SAL-04\\t.fawzy").kind, "local");
  assert.equal(r.user("billing@supplier-one.example").kind, "external");
  assert.equal(r.user("admin").kind, "invalid");
  assert.equal(r.user("arn:aws:iam::111122223333:user/ci-deployer").id, "cld-aws-iam-ci-deployer");
  assert.equal(r.user("system:serviceaccount:prod:deployer").id, "cld-k8s-sa-prod-deployer");
  assert.deepEqual(r.user("q.nobody"), { id: null, kind: "unknown", directory: true });
});

test("Phase 3 gate on the real data: every asset has its CMDB attributes and every log row maps to inventory assets", () => {
  const { problems, coverage } = cmdbProblems(data);
  assert.deepEqual(problems, []);
  assert.ok(coverage.rows > 25000, `${coverage.rows} rows checked`);
  assert.ok(Object.keys(coverage.byTable).length >= 23);
  // the stated facts survived: proxy address, no-EDR hosts, the egress IP
  const inv = data["assets/inventory.json"];
  const byName = (n: string) => inv.hosts.find((h: any) => h.name === n);
  assert.equal(byName("PRX-HQ-01").ip, "10.10.1.20");
  for (const n of ["WS-PRN-01", "WS-DES-02", "KIOSK-PRINT-1"]) assert.equal(byName(n).edr.status, "missing", n);
  assert.equal(byName("SRV-SCAN-01").ip, "10.10.1.70");
  assert.ok(data["assets/cmdb.json"].external.some((x: any) => x.name === "192.0.2.10"));
  // the Phase 2 bug is gone: logon SOURCE addresses in Security events are no longer recorded as the server's own
  // addresses (only addresses a case states, e.g. "SRV-FILE-01 (10.10.2.14)", remain)
  for (const n of ["SRV-FILE-01", "DC-01"]) assert.ok(byName(n).leases.every((l: any) => l.seenIn.every((r: string) => r.startsWith("case-"))), n);
});

test("negative: the gate catches a missing reporting host, a bad owner, a wrong SLA date, a wrong hit count and a fake CVE", () => {
  const d1 = clone(); d1["assets/inventory.json"].hosts = d1["assets/inventory.json"].hosts.filter((h: any) => h.name !== "SRV-FILE-01");
  assert.ok(msgs(d1).some(m => /SecurityEvent: reporting asset not in inventory/.test(m)));
  const d2 = clone(); d2["assets/cmdb.json"].applications[0].owner = "per-nobody";
  assert.ok(msgs(d2).some(m => /app-erp: owner per-nobody is not a person/.test(m)));
  const d3 = clone(); d3["assets/cmdb.json"].findings[0].dueBy = "2099-01-01";
  assert.ok(msgs(d3).some(m => /SLA says/.test(m)));
  const d4 = clone(); d4["assets/cmdb.json"].firewallRules[0].hits += 1;
  assert.ok(msgs(d4).some(m => /hits recorded/.test(m)));
  const d5 = clone(); d5["sim/docs.json"].fake = "see CVE-2099-0001";
  assert.ok(cmdbProblems(d5).ratchet.some(r => r.key === "sim/docs.json#CVE-2099-0001"));
  const d6 = clone(); d6["assets/inventory.json"].hosts.find((h: any) => h.name === "SRV-BKP-01").logs = [];
  assert.ok(msgs(d6).some(m => /SRV-BKP-01 produced ls-sysmon rows but ls-sysmon is not onboarded/.test(m)));
  const d7 = clone(); d7["company/people.json"].accounts = d7["company/people.json"].accounts.filter((a: any) => a.sam !== "w.naguib");
  assert.ok(msgs(d7).some(m => /directory identity not in the company model/.test(m)));
});

test("logging policy and CMDB model: expectations by class, risk on every asset, coverage observed", () => {
  assert.deepEqual(expectedLogs("server", "domain-controller", "Windows Server 2022"), ["ls-winsec", "ls-sysmon", "ls-av", "ls-dns"]);
  assert.deepEqual(expectedLogs("endpoint", "mobile", "iOS 18"), ["ls-mdm"]);
  const reg = buildRegistry(data);
  const m = cmdbModel(data, reg);
  assert.ok(m.rows.length > 450, `${m.rows.length} assets`);
  for (const r of m.rows) assert.ok(r.risk >= 0 && r.risk <= 100 && r.owner && r.service, r.id);
  assert.ok((m.observed.get("host-prx-hq-01")?.["ls-proxy"] ?? 0) > 1000);
  assert.ok(m.rows[0].risk >= m.rows[m.rows.length - 1].risk);
});
