/** Phase 9: GRC — computed control results, issues, coverage, risk residuals, breach clocks, rubrics, gate. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { evaluateControls, issuesFrom, coverage, riskRegister, breachClocks, addWorkingDays, scoreRiskStatement, scoreControlAssessment, APPETITE } from "../../src/lib/grc/model.ts";
import { grcChecks } from "../../scripts/checks/grc.ts";

const d: Record<string, any> = loadData();
const res = evaluateControls(d, new Map());

test("every control is evaluated; metric results follow the data", () => {
  assert.equal(res.length, d["grc/controls.json"].controls.length);
  const tr = res.find(r => r.id === "ctl-dsc-18")!; assert.equal(tr.status, "not effective"); assert.match(tr.detail, /CRM contacts/);
  const b = structuredClone(d); b["grc/privacy.json"].transfers[1].licence = "PDPC licence (test)";
  assert.equal(evaluateControls(b, new Map()).find(r => r.id === "ctl-dsc-18")!.status, "effective");
});

test("failing controls raise issues with owners and due dates; coverage spans eight frameworks", () => {
  const iss = issuesFrom(res, d["assets/cmdb.json"].policy.clock);
  assert.equal(iss.length, res.filter(r => r.status !== "effective").length);
  for (const i of iss) assert.ok(i.owner && /^\d{4}-\d{2}-\d{2}$/.test(i.due));
  const cov = coverage(res, d["grc/frameworks.json"].frameworks);
  assert.equal(cov.length, 8); for (const f of cov) assert.ok(f.rows.length > 0, f.id);
});

test("residual risk falls with effective controls and rises with confirmed incidents", () => {
  const base = riskRegister(d, res, {});
  const inc = riskRegister(d, res, { "risk-ransomware": ["a", "b", "c", "d", "e", "f"] });
  const r0 = base.find((r: any) => r.id === "risk-ransomware"), r1 = inc.find((r: any) => r.id === "risk-ransomware");
  assert.ok(r0.residual <= r0.inherent); assert.ok(r1.residual > r0.residual);
  assert.equal(r0.overAppetite, r0.residual > APPETITE);
});

test("breach clocks: 72 h to the authority and the PDPC; data subjects three Egyptian working days after the PDPC report", () => {
  const c = breachClocks("2027-04-15T10:00:00Z", { gdpr: true, pdpl: true, highRisk: true, reportedPdplIso: "2027-04-15T12:00:00Z" });
  assert.equal(c.find(x => x.who === "Supervisory authority")!.due, "2027-04-18T10:00:00.000Z");
  assert.equal(c.find(x => x.who === "Personal Data Protection Centre")!.due, "2027-04-18T10:00:00.000Z");
  // Thu 15 Apr 2027 + 3 working days, skipping Fri–Sat → Mon 19, Tue 20 … Sun 18 counts (Egypt works Sun–Thu)
  assert.equal(new Date(addWorkingDays(Date.parse("2027-04-15T12:00:00Z"), 3)).toISOString().slice(0, 10), "2027-04-20");
});

test("exercise rubrics reward structure", () => {
  const good = scoreRiskStatement("Because finance pays suppliers from email instructions without a call-back, an attacker using a look-alike supplier domain could cause a fraudulent payment, leading to financial loss and reputation damage. Likelihood 4, impact 4. Owner: CFO; treatment: mitigate with call-back verification.");
  assert.ok(good.score >= 90, String(good.score));
  assert.ok(scoreRiskStatement("phishing bad").score < 40);
  assert.ok(scoreControlAssessment("Objective: ensure admins use MFA. Design: documented in the access policy. Operating: tested all 28 privileged accounts (28/28) over the period. Evidence: directory report. Conclusion: effective. Recommend moving to FIDO2 by 2027.").score === 100);
});

test("GRC gate passes and catches malformed identifiers", () => {
  assert.deepEqual(grcChecks(d), []);
  const b = structuredClone(d); b["grc/controls.json"].controls[0].mappings.iso27001 = ["A.5.99"]; b["grc/controls.json"].controls[0].mappings.cis8 = ["19.1"];
  const m = grcChecks(b).map(p => p.msg).join("\n"); assert.match(m, /no A\.5\.99/); assert.match(m, /18 controls/);
});
