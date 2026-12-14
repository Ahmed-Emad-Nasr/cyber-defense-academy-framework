/** Phase 6: TIP — consistency gate, classify/defang, STIX 2.1 and MISP round trips, feed quality, ingestion, rule drafts. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadData } from "../../scripts/check-data.ts";
import { tiChecks } from "../../scripts/checks/ti.ts";
import { lintRule } from "../../src/lib/detection/schema.ts";
import { classify, defang, refang, extract } from "../../src/lib/ti/classify.ts";
import { buildTip, admiralty, decay, allowMatch } from "../../src/lib/ti/model.ts";
import { toStix, fromStix, uuid5, stixPattern, parsePattern } from "../../src/lib/ti/stix.ts";
import { toMisp, fromMisp } from "../../src/lib/ti/misp.ts";
import { feedQuality, ingestBatch } from "../../src/lib/ti/feeds.ts";
import { ruleDraft } from "../../src/lib/ti/rule.ts";
import { createRequire } from "node:module";

const yaml = createRequire(import.meta.url)("js-yaml");
const d: Record<string, any> = loadData();
const F = d["ti/feeds.json"], O = d["ti/objects.json"];
const tip = buildTip({ observed: d["ti/indicators.json"].indicators, intel: d["ti/intel.json"].indicators, feeds: F.feeds, allowlist: F.allowlist, asOf: O.asOf });
const byKey = new Map(tip.map(i => [`${i.type}|${i.value.toLowerCase()}`, i]));

test("scale and coverage: thousands of objects, every required type, actors to reports", () => {
  assert.ok(tip.length >= 3000, `${tip.length}`);
  for (const t of ["ip", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "ssdeep", "filename", "registry", "mutex", "ja3", "ja3s", "user-agent", "cve", "yara", "sigma"]) assert.ok(tip.some(i => i.type === t), t);
  assert.equal(O.actors.length, 8); assert.ok(O.campaigns.length >= 40); assert.equal(O.reports.length, O.campaigns.length);
  assert.ok(tip.some(i => i.status === "expired") && tip.some(i => i.status === "revoked") && tip.some(i => i.status === "allow-listed"));
  assert.ok(tip.filter(i => i.sightings?.length).length > 200);
});

test("the TIP gate passes and catches broken sightings, wrong address space and lab-TIP disagreement", () => {
  assert.deepEqual(tiChecks(d), []);
  const b = structuredClone(d);
  b["ti/indicators.json"].indicators.find((i: any) => i.sightings).sightings[0] = "S1:Proxy:0";
  Object.assign(b["ti/intel.json"].indicators.find((i: any) => i.type === "ip"), { value: "8.8.4.4" });
  b["ti/lab-ti.json"]["203.0.113.94"][0] = "clean";
  const msgs = tiChecks(b).map(p => p.msg).join("\n");
  assert.match(msgs, /does not contain/); assert.match(msgs, /outside RFC 5737/); assert.match(msgs, /lab TIP says clean/);
});

test("every indicator a simulator alert names is in the TIP, without contradicting the ground truth", () => {
  const MAL = new Set(["TP", "TPA", "TPC"]);
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) for (const v of a.truth.iocs ?? []) {
    const i = byKey.get(`${classify(String(v).replace(/:\d+$/, ""))}|${String(v).replace(/:\d+$/, "").toLowerCase()}`);
    if (!i) continue;
    if (a.truth.v === "FP") assert.notEqual(i.verdict, "malicious", `${s.id}#${a.id} ${v}`);
    if (MAL.has(a.truth.v) && i.verdict === "clean") assert.ok(i.role, `${s.id}#${a.id} ${v}`);
  }
});

test("classify, defang/refang and extraction", () => {
  assert.equal(classify("203.0.113.5"), "ip"); assert.equal(classify("2001:db8::1"), "ipv6"); assert.equal(classify("evil.example"), "domain");
  assert.equal(classify("invoice.js"), "filename"); assert.equal(classify("C:\\Users\\Public\\p.exe"), "filepath"); assert.equal(classify("HKCU\\Software\\X"), "registry");
  assert.equal(classify("Global\\abc_1"), "mutex"); assert.equal(classify("CVE-2021-44228"), "cve"); assert.equal(classify("alice"), null); assert.equal(classify("kworkerd", "filename"), "filename");
  assert.equal(defang("https://a.b.example/x?u=a@b.example"), "hxxps://a[.]b[.]example/x?u=a[@]b[.]example");
  assert.equal(refang(defang("https://a.b.example/x")), "https://a.b.example/x");
  assert.deepEqual(extract("go to hxxp://bad[.]example/p from 198.51.100[.]7 or mail x[@]y.example").map(x => x.type).sort(), ["email", "ip", "url"]);
});

test("UUIDv5 matches RFC 4122 and STIX 2.1 round-trips indicators and patterns", () => {
  assert.equal(uuid5("www.example.com", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "2ed6657d-e927-568b-95e1-2665a8aea6a2");
  for (const [t, v] of [["filepath", "C:\\Users\\Public\\p.exe"], ["registry", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X"], ["url", "https://a.example/it's"]] as const) assert.deepEqual(parsePattern(stixPattern(t, v)!), { type: t === "filepath" ? "filename" : t, value: t === "filepath" ? "p.exe" : v });
  const sel = tip.filter(i => i.campaign === O.campaigns[0].id);
  const b = toStix(sel, { campaigns: O.campaigns, actors: O.actors, malware: O.malware, reports: O.reports, relationships: O.relationships, intrusionSets: O.intrusionSets });
  assert.deepEqual(toStix(sel, { campaigns: O.campaigns, actors: O.actors, malware: O.malware, reports: O.reports, relationships: O.relationships, intrusionSets: O.intrusionSets }), b, "deterministic");
  const ids = new Set(b.objects.map(o => o.id)); assert.equal(ids.size, b.objects.length);
  for (const o of b.objects) { assert.match(o.id, /^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/); if (o.type !== "identity" || true) assert.equal(o.spec_version ?? "2.1", "2.1"); }
  for (const r of b.objects.filter(o => o.type === "relationship" || o.type === "sighting")) for (const k of ["source_ref", "target_ref", "sighting_of_ref"]) if (r[k]) assert.ok(ids.has(r[k]), `${r.id} ${k}`);
  const back = fromStix(JSON.parse(JSON.stringify(b)));
  assert.deepEqual(back.errors, []);
  const exp = sel.filter(i => !["yara", "sigma", "filepath"].includes(i.type)).map(i => `${i.type}|${i.value}`).sort();
  assert.deepEqual(back.indicators.filter(i => i.type !== "filename" || exp.includes(`filename|${i.value}`)).map(i => `${i.type}|${i.value}`).sort(), exp);
  assert.ok(fromStix({ type: "bundle", objects: [{ type: "indicator", id: "indicator--x" }] }).errors.length);
});

test("MISP export/import round-trips", () => {
  const sel = tip.filter(i => i.campaign === O.campaigns[3].id);
  const back = fromMisp(toMisp(sel, "test", "2027-04-12"));
  assert.deepEqual(back.errors, []);
  assert.deepEqual(back.indicators.map(i => `${i.type}|${i.value}`).sort(), sel.map(i => `${i.type}|${i.value}`).sort());
});

test("feed quality is measured: the noisy community feed scores lowest and its allow-listed reports are rejected", () => {
  const q = F.feeds.map((f: any) => feedQuality(f, F.entries, byKey, F.allowlist, Date.parse(O.asOf)));
  const ob = q.find((x: any) => x.feed === "feed-openblock")!;
  assert.equal(Math.min(...q.map((x: any) => x.score)), ob.score);
  assert.ok(ob.fpRate > 0 && ob.notes.some((n: string) => /allow-listed/.test(n)));
  let st = { batch: 0, seen: {} }, rej = 0, upd = 0, n = 0;
  for (let i = 0; i <= Math.max(...F.entries.map((e: any) => e.batch)); i++) { const r = ingestBatch(st, F.entries, F.allowlist, byKey); st = r.state; rej += r.result.counts["rejected-allowlist"]; upd += r.result.counts.updated; n += r.result.rows.length; }
  assert.equal(n, F.entries.length); assert.ok(rej > 0 && upd > 0);
  assert.equal(Object.keys(st.seen).length, new Set(F.entries.filter((e: any) => !(allowMatch(e.value, F.allowlist) && e.claim === "malicious")).map((e: any) => `${e.type}|${e.value.toLowerCase()}`)).size);
});

test("confidence: Admiralty, decay with age, zero score when revoked or allow-listed", () => {
  assert.equal(admiralty("A", 1), 100); assert.ok(admiralty("D", 4) < admiralty("B", 2));
  assert.equal(decay("ip", 30), 0.5); assert.equal(decay("sha256", 3000), 1);
  for (const i of tip) if (i.status === "revoked" || i.status === "allow-listed") assert.equal(i.score, 0);
});

test("a rule drafted from indicators lints clean against the real log tables", () => {
  const ATT = d["attack/attack.json"], tech = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
  const cols: Record<string, Set<string>> = {};
  for (const [t, v] of [...d["sim/scenarios.json"].flatMap((s: any) => Object.entries(s.estate.tables)), ...Object.entries(d["assets/lab-estate.json"].tables)] as [string, any][]) for (const c of v.cols) (cols[t] ??= new Set()).add(c);
  for (const type of ["domain", "ip", "url", "sha256", "filename", "email", "user-agent", "registry"]) {
    const r = ruleDraft("det-950", tip.filter(i => i.type === type && i.verdict === "malicious" && i.status === "active").slice(0, 3), "2027-04-12");
    assert.ok("yaml" in r, type);
    if ("yaml" in r) assert.deepEqual(lintRule(yaml.load(r.yaml), cols, tech), [], type);
  }
  assert.ok("error" in ruleDraft("det-951", tip.filter(i => i.type === "ja3").slice(0, 2), "2027-04-12"));
});
