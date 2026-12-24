/** Cross-file integrity checks. Phase 1: identity of records (no duplicate IDs). Later phases add references. */
import { MODULE_IDS } from "../../src/lib/modules.ts";
import { attackProblems } from "./attack.ts";
import { companyProblems } from "./company.ts";
import { cmdbProblems } from "./cmdb.ts";
import { summaryChecks } from "./summary.ts";
import { detectionChecks } from "./detections.ts";
import { tiChecks } from "./ti.ts";
import { labChecks } from "./labs.ts";
import { grcChecks } from "./grc.ts";
import { scenarioChecks } from "./scenarios.ts";
import { qbankChecks } from "./qbank.ts";
export interface Problem { file: string; msg: string }

const dupes = (ids: unknown[]) => {
  const seen = new Set<unknown>(), d = new Set<unknown>();
  for (const id of ids) (seen.has(id) ? d : seen).add(id);
  return [...d];
};

export function runIntegrity(data: Record<string, any>): Problem[] {
  const P: Problem[] = [];
  const order = data["cases/_order.json"]?.files ?? [];
  const cases = order.flatMap((o: any) => data[`cases/${o.file}.json`] ?? []);
  for (const o of order) {
    const n = (data[`cases/${o.file}.json`] ?? []).length;
    if (n !== o.count) P.push({ file: `cases/${o.file}.json`, msg: `has ${n} cases, _order.json says ${o.count}` });
  }
  for (const id of dupes(cases.map((c: any) => c.id))) P.push({ file: "cases/", msg: `duplicate case id ${id}` });

  const sc = data["sim/scenarios.json"] ?? [];
  for (const id of dupes(sc.map((s: any) => s.id))) P.push({ file: "sim/scenarios.json", msg: `duplicate scenario id ${id}` });
  for (const id of dupes(sc.flatMap((s: any) => s.alerts.map((a: any) => a.id)))) P.push({ file: "sim/scenarios.json", msg: `duplicate alert id ${id}` });
  for (const s of sc) for (const a of s.alerts) {
    if (a.mail && !(a.mail in ((data["sim/mail.json"] ?? {})[s.id] ?? {}))) P.push({ file: "sim/scenarios.json", msg: `${s.id}/${a.id} references missing mail ${s.id}/${a.mail}` });
  }

  const q = data["questions/casedesk-study.json"] ?? [];
  for (const id of dupes(q.map((x: any) => x.id))) P.push({ file: "questions/casedesk-study.json", msg: `duplicate question id ${id}` });

  for (const n of MODULE_IDS) {
    const m = data[`practice/m${n}.json`];
    if (!m) continue;
    const sets = m.sessions.flatMap((s: any) => s.sets.map((x: any) => x.id));
    for (const id of dupes(sets)) P.push({ file: `practice/m${n}.json`, msg: `duplicate set id ${id}` });
    for (const id of dupes(m.sessions.map((s: any) => s.key))) P.push({ file: `practice/m${n}.json`, msg: `duplicate session key ${id}` });
  }
  P.push(...attackProblems(data));
  const company = companyProblems(data);
  P.push(...company.problems);
  const cmdb = cmdbProblems(data);
  P.push(...cmdb.problems);
  P.push(...summaryChecks(data));
  P.push(...detectionChecks(data));
  P.push(...tiChecks(data));
  P.push(...labChecks(data));
  P.push(...grcChecks(data));
  const scen = scenarioChecks(data);
  P.push(...scen.problems);
  P.push(...qbankChecks(data, process.argv.includes("--update-ratchet")).map(msg => ({ file: "questions (bank)", msg })));
  /* ratchet: known violations may only shrink */
  const known = data["quality/known-violations.json"]?.violations ?? {};
  for (const f of [...company.ratchet, ...cmdb.ratchet, ...scen.ratchet]) if (!(known[f.check] ?? []).includes(f.key)) P.push({ file: "quality/known-violations.json", msg: `new violation (${f.check}): ${f.msg}` });
  return P;
}

/** current ratchet findings, grouped by check (used by --update-ratchet and the report) */
export function ratchetFindings(data: Record<string, any>) {
  const out: Record<string, string[]> = {};
  for (const f of [...companyProblems(data).ratchet, ...cmdbProblems(data).ratchet, ...scenarioChecks(data).ratchet]) (out[f.check] ??= []).push(f.key);
  for (const k of Object.keys(out)) out[k].sort();
  return out;
}
