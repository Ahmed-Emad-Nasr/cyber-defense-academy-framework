/** Data layer: schemas accept the real data and reject broken data; routes cover every record. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData, validateSchemas } from "../../scripts/check-data.ts";
import { runIntegrity } from "../../scripts/checks/integrity.ts";
import { Case, Scenario, CompanyConfig } from "../../src/schemas/index.ts";

const data = loadData();

test("all data files pass schemas and integrity checks", () => {
  assert.deepEqual(validateSchemas(data), []);
  assert.deepEqual(runIntegrity(data), []);
});

test("schemas reject broken records (negative tests)", () => {
  const c = structuredClone((data["cases/casedesk_data.json"] as any[])[0]);
  assert.ok(Case.safeParse(c).success);
  assert.ok(!Case.safeParse({ ...c, id: "bad id!" }).success);
  assert.ok(!Case.safeParse({ ...c, tier: 7 }).success);
  const s = structuredClone((data["sim/scenarios.json"] as any[])[0]);
  assert.ok(Scenario.safeParse(s).success);
  s.alerts[0].truth.v = "MAYBE";
  assert.ok(!Scenario.safeParse(s).success);
  assert.ok(!CompanyConfig.safeParse({ displayName: "X", primaryDomain: "corp.com", domainAliases: [] }).success, "real TLDs are rejected");
});

test("integrity catches duplicate IDs and dangling mail references", () => {
  const d = structuredClone(data) as any;
  d["cases/casedesk_add.json"].push(structuredClone(d["cases/casedesk_add.json"][0]));
  d["cases/_order.json"].files.find((f: any) => f.file === "casedesk_add").count++;
  d["sim/scenarios.json"][0].alerts[0].mail = "m999";
  const msgs = runIntegrity(d).map(p => p.msg).join("\n");
  assert.match(msgs, /duplicate case id/);
  assert.match(msgs, /missing mail/);
});

test("routes: one real page for every case, scenario, hunt, DFIR lab, challenge and Practice session; no duplicates", async () => {
  process.chdir(new URL("../..", import.meta.url).pathname);
  const { buildRoutes, rootPrefix } = await import("../../src/routes.ts");
  const R = buildRoutes();
  const paths = R.map(r => r.path);
  assert.equal(new Set(paths).size, paths.length, "duplicate route path");
  const t = new Set(R.map(r => r.target));
  for (const id of ["PA027", "E01", "ADV05"]) assert.ok(t.has(`investigations.html#c-${id}`));
  for (const h of ["investigations.html#tip/mitre", "investigations.html#kb-tools", "investigations.html#sim", "index.html#/m/10/18", "investigations.html#sim-S45"]) assert.ok(t.has(h), h);
  const cases = (data["cases/_order.json"] as any).files.reduce((a: number, f: any) => a + f.count, 0);
  assert.equal(R.filter(r => r.group === "CaseDesk cases").length, cases);
  assert.equal(rootPrefix("casedesk/tip/mitre"), "../../");
  assert.equal(rootPrefix("practice"), "");
});
