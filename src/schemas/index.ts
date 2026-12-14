/**
 * Zod schemas for everything in data/. The build fails when any file does not match.
 * Phase 1 schemas describe the data exactly as it exists (loose objects keep extra fields);
 * Phase 2 tightens them with entity IDs and relationships.
 */
import { z } from "zod";

const str = z.string();
const nonEmpty = z.string().min(1);
const pair = z.tuple([z.string(), z.any()]);

/* ---------------- CaseDesk cases ---------------- */
export const Case = z.looseObject({
  id: z.string().regex(/^[A-Za-z0-9_-]+$/, "case id must be alphanumeric"),
  title: nonEmpty,
  lead: str,
  src: str,
  alert: z.array(z.array(z.any())),
  hl: z.any(),
  obs: z.any(),
  tasks: z.array(z.any()),
  view: z.any(),
  notice: z.any(),
  verdict: z.any(),
  why: z.any(),
  path: z.any(),
  mitre: z.any(),
  lesson: z.any(),
  ar: z.any(),
  ed: z.any(),
  cat: str,
  tier: z.number().int().min(0).max(3),
  n: z.number(),
  sev: z.string(),
  rule: z.string(),
  tags: z.array(z.string()),
});
export const CaseFile = z.array(Case);

/* ---------------- SOC Simulator ---------------- */
export const Truth = z.looseObject({
  v: z.enum(["TP", "FP"]),
  esc: z.boolean(),
  iocs: z.array(str),
  ents: z.array(str),
  why: str,
  act: z.array(z.any()),
  check: str,
});
export const SimAlert = z.looseObject({
  id: z.number().int(),
  at: z.number(),
  rule: nonEmpty,
  sev: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
  type: nonEmpty,
  f: z.array(pair),
  truth: Truth,
});
export const EstateTable = z.looseObject({ index: str, sourcetype: str, cols: z.array(str), rows: z.array(z.array(z.any())) });
export const Estate = z.looseObject({ tables: z.record(str, EstateTable) });
export const Scenario = z.looseObject({
  id: z.string().regex(/^S\d+$/),
  title: nonEmpty,
  level: z.enum(["Easy", "Medium", "Hard"]),
  dur: z.number(),
  alerts: z.array(SimAlert).min(1),
  estate: Estate,
  cat: nonEmpty,
});
export const Scenarios = z.array(Scenario);
export const Playbooks = z.array(z.looseObject({ id: z.any(), name: z.any() }).or(z.any()));

/* ---------------- TIP (lab) ---------------- */
export const LabTi = z.record(str, z.tuple([z.enum(["clean", "malicious", "suspicious", "unknown"]), str, str]).or(z.array(z.any())));

/* ---------------- assets / estate ---------------- */
export const LabAssets = z.looseObject({
  users: z.array(z.looseObject({ u: nonEmpty, dept: str, host: str, ip: str, upn: str })),
  servers: z.record(str, str),
  linux: z.record(str, str),
});

/* ---------------- questions ---------------- */
export const StudyQuestion = z.looseObject({ id: nonEmpty, topic: str, q: nonEmpty, a: str, level: str });
export const StudyQuestions = z.array(StudyQuestion);

/* ---------------- Practice modules ---------------- */
const Item = z.looseObject({ t: nonEmpty });
const QSet = z.looseObject({ id: nonEmpty, kind: nonEmpty, title: str, items: z.array(Item) });
const Session = z.looseObject({ key: nonEmpty, short: str, name: str, sets: z.array(QSet) });
export const PracticeModule = z.looseObject({ title: nonEmpty, sessions: z.array(Session).min(1) });

/* ---------------- company ---------------- */
export const CompanyConfig = z.looseObject({
  displayName: nonEmpty,
  primaryDomain: z.string().regex(/\.(example|test|invalid)$/, "primary domain must be a reserved documentation TLD"),
  domainAliases: z.array(z.string()),
});

/** data file → schema. Every JSON file in data/ must appear here (check:data enforces it). */
export const DATA_FILES: Record<string, z.ZodType> = {
  "company/company.config.json": CompanyConfig,
  "assets/lab-assets.json": LabAssets,
  "assets/lab-estate.json": Estate,
  "sim/scenarios.json": Scenarios,
  "sim/playbooks.json": Playbooks,
  "sim/mail.json": z.record(str, z.any()),
  "sim/sandbox.json": z.record(str, z.any()),
  "sim/urls.json": z.record(str, z.any()),
  "sim/docs.json": z.record(str, z.any()),
  "ti/lab-ti.json": LabTi,
  "questions/casedesk-study.json": StudyQuestions,
  "questions/casedesk-dataC.json": z.array(z.any()),
  "kb/study.json": z.looseObject({ events: z.array(z.any()), gloss: z.array(z.any()) }),
  "training/challenges.json": z.array(z.looseObject({ id: z.any() })),
  "training/hunts.json": z.array(z.looseObject({ id: z.any() })),
  "training/dfir.json": z.array(z.looseObject({ id: z.any() })),
  "practice/advanced.json": z.any(),
  "legacy-layout.json": z.looseObject({ dataL: z.array(str) }),
  "cases/_order.json": z.looseObject({ files: z.array(z.looseObject({ file: str, count: z.number() })) }),
};
for (let n = 1; n <= 12; n++) DATA_FILES[`practice/m${n}.json`] = PracticeModule;
for (const f of ["casedesk_data", "casedesk_add", "casedesk_add2", "casedesk_add3", "casedesk_add4", "casedesk_add5", "casedesk_add6", "casedesk_phish100"]) {
  DATA_FILES[`cases/${f}.json`] = CaseFile;
}
