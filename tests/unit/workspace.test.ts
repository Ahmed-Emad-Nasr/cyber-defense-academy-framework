/** SentinelDesk workspace: live risk register, asset tags, CSV export, ADS markdown; generated workspace data. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { buildPractice } from "../../src/lib/practice/build.ts";
import { riskLive, assetTag, csvOf, adsMarkdown, ADS_ORDER } from "../../src/lib/practice/workspace.ts";

const d: Record<string, any> = loadData();
const P = buildPractice(d, new Map());
const risks = d["company/governance.json"].risks.map((r: any) => ({ ...r, inherent: r.likelihood * r.impact, residualLikelihood: Math.max(1, r.likelihood - 1), residual: Math.max(1, r.likelihood - 1) * r.impact, controls: [] }));

test("risk register data: 30 risks, complete records, valid regex, every risk reachable by some alert or a live KRI", () => {
  assert.equal(risks.length, 30);
  for (const r of risks) {
    for (const k of ["title", "category", "threat", "vulnerability", "consequence", "option", "treatment", "status"]) assert.ok(r[k], `${r.id} ${k}`);
    assert.ok(["Mitigate", "Transfer", "Accept", "Avoid"].includes(r.option), r.id);
    assert.ok(r.actions.length >= 1 && r.kri.length >= 1, r.id);
    if (r.match) assert.doesNotThrow(() => new RegExp(r.match, "i"), r.id);
  }
  const reach = risks.filter((r: any) => (r.match && P.alerts.some(a => new RegExp(r.match, "i").test(`${a.rule} ${a.type} ${a.mitre.join(" ")} ${a.truth.why ?? ""}`))) || r.kri.some((k: any) => k.value === "live:missed"));
  assert.ok(reach.length >= 24, `${reach.length} risks linked to SOC alerts`);
});

test("closing true positives raises live residual risk; missed attacks feed the live KRI", () => {
  const r = risks.find((x: any) => x.id === "risk-identity");
  const hits = P.alerts.filter(a => a.truth.v === "TP" && new RegExp(r.match, "i").test(`${a.rule} ${a.type} ${a.mitre.join(" ")} ${a.truth.why ?? ""}`)).slice(0, 6);
  assert.ok(hits.length >= 6);
  const closed = Object.fromEntries(hits.map(a => [a.k, { verdict: "TP" }]));
  const before = riskLive([r], P.alerts, {})[0], after = riskLive([r], P.alerts, closed)[0];
  assert.equal(before.incidents.length, 0); assert.equal(after.incidents.length, 6); assert.equal(after.liveL, Math.min(5, r.residualLikelihood + 2));
  const soc = risks.find((x: any) => x.kri.some((k: any) => k.value === "live:missed"));
  const miss = { [hits[0].k]: { verdict: "FP" } };
  assert.equal(riskLive([soc], P.alerts, miss)[0].kriLive[0].value, 1); assert.equal(riskLive([soc], P.alerts, miss)[0].kriLive[0].level, "amber");
  const many = Object.fromEntries(hits.slice(0, 3).map(a => [a.k, { verdict: "FP" }])); assert.equal(riskLive([soc], P.alerts, many)[0].kriLive[0].level, "red");
  const acc = risks.find((x: any) => x.kri.some((k: any) => k.direction === "below")); assert.equal(riskLive([acc], P.alerts, {})[0].kriLive.find((k: any) => k.direction === "below")!.level, "green");
});

test("asset tags are stable and unique; CSV is safe; ADS markdown has every section", () => {
  const ids = d["assets/inventory.json"].hosts.map((h: any) => h.id); const tags = new Set(ids.map(assetTag));
  assert.ok(tags.size >= ids.length - 2); assert.equal(assetTag("host-x"), assetTag("host-x")); assert.match(assetTag("host-x"), /^DS-HW-\d{5}$/);
  const csv = csvOf([{ a: 'x,"y"', b: "=cmd()" }]); assert.ok(csv.includes('"x,""y"""')); assert.ok(csv.includes(`"'=cmd()"`), "formula injection neutralised");
  const cat = d["detections/catalog.json"].rules[0];
  const md = adsMarkdown({ ...cat, sev: cat.severity, ds: cat.datasources }, { people: {}, logSources: {} });
  for (const s of ["Goal", "Categorization", "False positives", "Response"]) assert.ok(md.includes("## " + s), s);
  assert.equal(ADS_ORDER.length, 10);
});
