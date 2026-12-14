/**
 * npm run check:data — validates every file in data/ against its Zod schema and runs integrity checks.
 * Exit code 1 on any error. Phase 2+ adds entity/reference checks to scripts/checks/.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DATA_FILES } from "../src/schemas/index.ts";
import { runIntegrity } from "./checks/integrity.ts";

const ROOT = path.resolve(import.meta.dirname, "..");
const DATA = path.join(ROOT, "data");

export interface Problem { file: string; msg: string }

export function listDataFiles(dir = DATA, base = ""): string[] {
  const out: string[] = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = base ? `${base}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...listDataFiles(path.join(dir, e.name), rel));
    else if (/\.(json)$/.test(e.name)) out.push(rel);
  }
  return out.sort();
}

export function loadData(): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const rel of listDataFiles()) out[rel] = JSON.parse(fs.readFileSync(path.join(DATA, rel), "utf8"));
  return out;
}

export function validateSchemas(data: Record<string, unknown>): Problem[] {
  const problems: Problem[] = [];
  for (const rel of Object.keys(data)) {
    const schema = DATA_FILES[rel];
    if (!schema) { problems.push({ file: rel, msg: "no schema registered in src/schemas/index.ts" }); continue; }
    const r = schema.safeParse(data[rel]);
    if (!r.success) {
      for (const issue of r.error.issues.slice(0, 15)) problems.push({ file: rel, msg: `${issue.path.join(".")}: ${issue.message}` });
      if (r.error.issues.length > 15) problems.push({ file: rel, msg: `… ${r.error.issues.length - 15} more` });
    }
  }
  for (const rel of Object.keys(DATA_FILES)) if (!(rel in data)) problems.push({ file: rel, msg: "registered in schemas but missing from data/" });
  return problems;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const data = loadData();
  const problems = [...validateSchemas(data), ...runIntegrity(data)];
  if (problems.length) {
    for (const p of problems) console.error(`✗ ${p.file}: ${p.msg}`);
    console.error(`\ncheck:data failed — ${problems.length} problem(s).`);
    process.exit(1);
  }
  console.log(`check:data passed — ${Object.keys(data).length} files validated.`);
}
