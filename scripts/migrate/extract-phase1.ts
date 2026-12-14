/**
 * One-off Phase 1 migration: pulls every embedded dataset out of the legacy site into data/ (JSON),
 * so data/ becomes the single source of truth and the legacy files are generated from it.
 * Run once:  node scripts/migrate/extract-phase1.ts
 * Safe to re-run: it reads the legacy sources (legacy/) and overwrites data/.
 */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const LEG = path.join(ROOT, "legacy");
const DATA = path.join(ROOT, "data");
const w = (rel: string, obj: unknown) => {
  const p = path.join(DATA, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(obj, null, 1) + "\n");
  console.log("wrote", rel);
};

/* ---------- investigations.html JSON blocks ---------- */
const html = fs.readFileSync(path.join(LEG, "investigations.html"), "utf8");
const block = (id: string) => {
  const m = html.match(new RegExp(`<script type="application/json" id="${id}">([\\s\\S]*?)</script>`));
  if (!m) throw new Error("missing block " + id);
  return JSON.parse(m[1]);
};
const dataC = block("dataC"), dataQ = block("dataQ"), dataL = block("dataL");

// keep the exact key order of dataL so the generated block is equivalent
w("legacy-layout.json", {
  note: "Key order of the legacy dataL block; used by scripts/gen.ts to reassemble it. Do not edit by hand.",
  dataL: Object.keys(dataL),
  sim: Object.keys(dataL.sim),
  study: Object.keys(dataL.study),
  assets: Object.keys(dataL.assets),
});
w("questions/casedesk-study.json", dataQ);
w("questions/casedesk-dataC.json", dataC);
w("assets/lab-assets.json", dataL.assets);
w("assets/lab-estate.json", dataL.estate);
w("kb/study.json", dataL.study);
w("training/challenges.json", dataL.ch);
w("training/hunts.json", dataL.hunts);
w("training/dfir.json", dataL.dfir);
w("sim/scenarios.json", dataL.sim.scenarios);
w("sim/mail.json", dataL.sim.mail);
w("sim/sandbox.json", dataL.sim.sandbox);
w("sim/urls.json", dataL.sim.urls);
w("sim/docs.json", dataL.sim.docs);
w("sim/playbooks.json", dataL.sim.playbooks);
w("ti/lab-ti.json", dataL.sim.ti);

/* ---------- CaseDesk cases: evaluate the 8 legacy files in load order ---------- */
const CASE_FILES = ["casedesk_data", "casedesk_add", "casedesk_add2", "casedesk_add3", "casedesk_add4", "casedesk_add5", "casedesk_add6", "casedesk_phish100"];
const ctx: any = { console };
ctx.window = ctx;
vm.createContext(ctx);
const order: { file: string; ids: string[] }[] = [];
for (const f of CASE_FILES) {
  const before = (ctx.CD_CASES || []).length;
  vm.runInContext(fs.readFileSync(path.join(LEG, "assets", f + ".js"), "utf8"), ctx, { filename: f + ".js" });
  const added = ctx.CD_CASES.slice(before);
  order.push({ file: f, ids: added.map((c: any) => c.id) });
  w(`cases/${f}.json`, JSON.parse(JSON.stringify(added)));
}
w("cases/_order.json", { note: "Legacy file each case came from, in load order. scripts/gen.ts regenerates assets/<file>.js from cases/<file>.json.", files: order.map(o => ({ file: o.file, count: o.ids.length })) });

/* ---------- Practice modules ---------- */
for (let n = 1; n <= 12; n++) {
  const src = fs.readFileSync(path.join(LEG, "data", `m${n}.js`), "utf8");
  const c: any = {};
  c.window = c;
  vm.createContext(c);
  vm.runInContext(src, c);
  w(`practice/m${n}.json`, c.DQ[n]);
}
{
  const c: any = {};
  c.window = c;
  vm.createContext(c);
  vm.runInContext(fs.readFileSync(path.join(LEG, "data", "advanced.js"), "utf8"), c);
  w("practice/advanced.json", JSON.parse(JSON.stringify(c.DQ_ADVANCED)));
}

/* ---------- company config (Phase 2 grows this) ---------- */
w("company/company.config.json", {
  displayName: "Dark Souls",
  primaryDomain: "corp.example",
  domainAliases: [],
  note: "displayName is shown in the UI. primaryDomain stays corp.example until a deliberate rename; check:data reports any leftover domain after a rename.",
});
