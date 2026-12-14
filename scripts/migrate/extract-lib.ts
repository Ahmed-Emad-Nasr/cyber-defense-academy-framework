/**
 * One-off Phase 1 migration: moves the query engine, header analyser and simulator grading out of the
 * inline scripts of legacy/investigations.html into src/lib (TypeScript), freezes the original code as
 * test fixtures (characterisation tests compare old vs new), and turns investigations.html into a template.
 * Run once:  node scripts/migrate/extract-lib.ts
 */
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const HTML = path.join(ROOT, "legacy", "investigations.html");
let html = fs.readFileSync(HTML, "utf8");
const put = (rel: string, text: string) => {
  const p = path.join(ROOT, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
  console.log("wrote", rel, text.length);
};

const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
if (inline.length !== 4) throw new Error("expected 4 inline scripts, found " + inline.length);
const yaml = inline[1][1], qe = inline[2][1], app = inline[3][1];
if (!qe.includes("const QE = (() =>") || !qe.includes("const TERM")) throw new Error("query engine block not found");

/* ---------- frozen originals for characterisation tests ---------- */
put("tests/fixtures/legacy/js-yaml-4.1.0.js", yaml);
put("tests/fixtures/legacy/query-engine.original.js", qe);

const grab = (re: RegExp, label: string) => {
  const m = app.match(re);
  if (!m) throw new Error("not found: " + label);
  return m[0];
};
const fnBody = (name: string) => {
  const start = app.indexOf("function " + name + "(");
  if (start < 0) throw new Error("no function " + name);
  // walk braces from the first "{" after the parameter list
  let i = app.indexOf("{", app.indexOf(")", start)), depth = 0;
  for (; i < app.length; i++) {
    const c = app[i];
    if (c === "{") depth++;
    else if (c === "}") { depth--; if (depth === 0) break; }
  }
  return app.slice(start, i + 1);
};
const PH_FREE = grab(/const PH_FREE = \/.*?\/i;/, "PH_FREE");
const PH_ROLE = grab(/const PH_ROLE = \/.*?\/i;/, "PH_ROLE");
const LEV = fnBody("lev");
const HDR_PARSE = fnBody("hdrParse");
const HDR_ANALYSE = fnBody("hdrAnalyse");
const SIM_SCORE = fnBody("simScore");
const SEVPTS = grab(/const SEVPTS = \{[^}]*\};/, "SEVPTS");

put("tests/fixtures/legacy/app-functions.original.js",
  [PH_FREE, PH_ROLE, LEV, HDR_PARSE, HDR_ANALYSE, SEVPTS, SIM_SCORE,
    "module.exports = { hdrParse, hdrAnalyse, simScore, SEVPTS, lev };"].join("\n\n") + "\n");

/* ---------- src/lib ---------- */
const NOCHECK = "// @ts-nocheck — code moved verbatim from the legacy inline script in Phase 1; behaviour is pinned by\n// tests/characterisation.test.ts. Typed API: ./index.ts. Strict typing of the internals is a later refactor.\n";
put("src/lib/query-engine/engine.ts",
  NOCHECK + qe.replace(/if \(typeof module !== "undefined"\) module\.exports = QE;\s*/, "").replace(/if\(typeof module!=="undefined"\)module\.exports=TERM;\s*/, "") + "\nexport { QE, TERM };\n");
put("src/lib/header-analyser/engine.ts",
  NOCHECK + [PH_FREE, PH_ROLE, LEV, HDR_PARSE, HDR_ANALYSE].join("\n\n") + "\n\nexport { PH_FREE, PH_ROLE, lev, hdrParse, hdrAnalyse };\n");
put("src/lib/grading/engine.ts",
  NOCHECK + SEVPTS.replace("const SEVPTS", "const DEFAULT_SEVPTS") + "\n\n" +
  SIM_SCORE.replace("function simScore(sc, a, rep) {", "function simScore(sc, a, rep, SEVPTS = DEFAULT_SEVPTS) {") +
  "\n\nexport { DEFAULT_SEVPTS, simScore };\n");

/* ---------- investigations.html → template ---------- */
html = html.replace(inline[2][0], () => "<script src=\"assets/lib/cda-lib.js\"></script>");
let app2 = app
  .replace(HDR_PARSE, "function hdrParse(t) { return CDA.header.hdrParse(t) }")
  .replace(HDR_ANALYSE, "function hdrAnalyse(text, own) { return CDA.header.hdrAnalyse(text, own) }")
  .replace(SIM_SCORE, "function simScore(sc, a, rep) { return CDA.grading.simScore(sc, a, rep, SEVPTS) }");
html = html.replace(inline[3][0], () => "<script>" + app2 + "</script>");
for (const id of ["dataC", "dataQ", "dataL"]) {
  html = html.replace(new RegExp(`(<script type="application/json" id="${id}">)[\\s\\S]*?(</script>)`), `$1@@DATA:${id}@@$2`);
}
fs.writeFileSync(path.join(ROOT, "legacy", "investigations.template.html"), html);
fs.unlinkSync(HTML);
console.log("legacy/investigations.html → legacy/investigations.template.html", html.length);
