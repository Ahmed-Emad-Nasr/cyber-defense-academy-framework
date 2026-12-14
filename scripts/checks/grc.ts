/** Phase 9 gate (GRC): references resolve, framework identifiers are well-formed, every metric is computable. */
import { evaluateControls } from "../../src/lib/grc/model.ts";
import type { Problem } from "./integrity.ts";
const FORM: Record<string, RegExp> = { iso27001: /^A\.[5-8]\.\d{1,2}$/, nistcsf: /^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}(-\d{2})?$/, nist80053: /^[A-Z]{2}-\d{1,2}$/, cis8: /^\d{1,2}\.\d{1,2}$/, soc2: /^(CC\d\.\d|A1\.\d|C1\.\d|PI1\.\d|P\d\.\d)$/, pcidss4: /^\d{1,2}(\.\d{1,2}){1,3}$/, gdpr: /^Art\. \d{1,2}$/, egpdpl: /^Art\. \d{1,2}$/ };
const ISO_MAX: Record<string, number> = { "5": 37, "6": 8, "7": 14, "8": 34 };
export function grcChecks(d: Record<string, any>): Problem[] {
  const P: Problem[] = [];
  if (!d["grc/controls.json"]) return P;
  const people = new Set(d["company/people.json"].people.map((p: any) => p.id)), depts = new Set(d["company/organisation.json"].departments.map((x: any) => x.id));
  const old = new Set(d["company/governance.json"].controls.map((c: any) => c.id)), pols = new Set(d["company/governance.json"].policies.map((p: any) => p.id));
  const svcs = new Set(d["company/business.json"].services.map((s: any) => s.id));
  for (const c of d["grc/controls.json"].controls) {
    if (!people.has(c.owner)) P.push({ file: "grc/controls.json", msg: `${c.id}: owner ${c.owner} is not a person` });
    for (const a of c.aliases) if (!old.has(a)) P.push({ file: "grc/controls.json", msg: `${c.id}: alias ${a} does not exist` });
    for (const [fw, ids] of Object.entries(c.mappings) as [string, string[]][]) for (const x of ids) {
      if (!FORM[fw]?.test(x)) P.push({ file: "grc/controls.json", msg: `${c.id}: ${fw} identifier '${x}' is malformed` });
      if (fw === "iso27001") { const [, cl, n] = x.match(/^A\.(\d)\.(\d+)$/) ?? []; if (cl && Number(n) > ISO_MAX[cl]) P.push({ file: "grc/controls.json", msg: `${c.id}: ISO/IEC 27001:2022 has no ${x}` }); }
      if (fw === "cis8" && Number(x.split(".")[0]) > 18) P.push({ file: "grc/controls.json", msg: `${c.id}: CIS v8 has 18 controls, not ${x}` });
      if (fw === "pcidss4" && Number(x.split(".")[0]) > 12) P.push({ file: "grc/controls.json", msg: `${c.id}: PCI DSS has 12 requirements, not ${x}` });
    }
  }
  try { evaluateControls(d, new Map()); } catch (e) { P.push({ file: "grc/controls.json", msg: `control tests do not compute: ${(e as Error).message}` }); }
  for (const r of d["grc/privacy.json"].ropa) { if (!depts.has(r.dept)) P.push({ file: "grc/privacy.json", msg: `${r.id}: unknown department ${r.dept}` }); if (r.dpia && !d["grc/privacy.json"].dpias.some((x: any) => x.id === r.dpia)) P.push({ file: "grc/privacy.json", msg: `${r.id}: DPIA ${r.dpia} missing` }); }
  for (const t of d["grc/assurance.json"].training) if (!depts.has(t.dept)) P.push({ file: "grc/assurance.json", msg: `unknown department ${t.dept}` });
  for (const a of d["grc/assurance.json"].attestations) if (!pols.has(a.policy)) P.push({ file: "grc/assurance.json", msg: `unknown policy ${a.policy}` });
  for (const b of d["grc/resilience.json"].bia) if (!svcs.has(b.service)) P.push({ file: "grc/resilience.json", msg: `unknown service ${b.service}` });
  return P;
}
