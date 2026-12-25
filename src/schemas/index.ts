/**
 * Zod schemas for everything in data/. The build fails when any file does not match.
 * Phase 1 schemas describe the data exactly as it exists (loose objects keep extra fields);
 * Phase 2 tightens them with entity IDs and relationships.
 */
import { z } from "zod";
import { MODULE_IDS } from "../lib/modules.ts";

const str = z.string();
const nonEmpty = z.string().min(1);
const pair = z.tuple([z.string(), z.any()]);

/* ---------------- CaseDesk cases ---------------- */
/** Phase 11: original authored questions (SEC504-style coverage, gap fill) */
const AuthoredQuestions = z.array(z.object({
  id: z.string().regex(/^[a-z0-9-]+$/), dom: z.array(z.string()).min(1), lvl: z.enum(["Fresher", "L1", "L2", "L3"]), diff: z.enum(["easy", "medium", "hard"]),
  fmt: z.enum(["mc", "order"]), q: z.string().min(20), o: z.array(z.string().min(1)).min(3), a: z.number().int().min(0), w: z.string().min(20), ar: z.string().min(10),
  wn: z.record(z.string(), z.string().min(5)), refs: z.array(z.string()).min(1), status: z.enum(["draft", "reviewed"]),
}).strict().refine(q => q.a < q.o.length && Object.keys(q.wn).length === q.o.length - 1 && !(String(q.a) in q.wn), "answer index valid; every wrong option explained"));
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

/* ---------------- learning pages (from the slide decks, 23 Dec 2026) ---------------- */
const Shot = z.tuple([z.string().regex(/^imgs\/learn\/[a-z0-9-]+\.webp$/), z.number().int().positive(), z.number().int().positive()]);
export const LearnWords = z.array(z.strictObject({ t: nonEmpty, s: str, d: nonEmpty, e: str, ar: nonEmpty.optional(), in: z.array(nonEmpty) })).min(1);
export const LearnCommands = z.array(z.strictObject({ id: z.string().regex(/^[a-z0-9-]+$/), sh: z.enum(["Linux", "CMD", "PowerShell", "Sysinternals"]), s: nonEmpty, g: nonEmpty, n: nonEmpty, d: nonEmpty, p: z.array(z.tuple([nonEmpty, nonEmpty])).optional(), r: z.array(z.tuple([z.number().int(), nonEmpty])).optional(), w: nonEmpty.optional(), ar: nonEmpty.optional(), o: z.array(z.tuple([z.string(), z.number().int()])).optional(), real: z.boolean().optional(), img: Shot.optional() })).min(1);
export const LearnChallenges = z.array(z.strictObject({ id: z.string().regex(/^w\d-[a-z0-9-]+$/), m: z.number().int(), s: nonEmpty, co: nonEmpty, tool: nonEmpty, lead: str, title: nonEmpty, q: z.array(nonEmpty).min(2), a: z.array(nonEmpty).min(2), do: nonEmpty, ar: str, img: Shot })).min(1);
export const LearnSims = z.array(z.strictObject({ id: z.string().regex(/^s\d+-[a-z0-9-]+$/), m: z.number().int(), s: nonEmpty, sn: nonEmpty, k: z.enum(["S", "T", "P", "O", "F", "C", "D", "X", "M"]), h: nonEmpty, co: nonEmpty, tool: nonEmpty, lead: str, title: nonEmpty, q: z.array(nonEmpty).min(2), a: z.array(nonEmpty).min(2), do: nonEmpty, ar: str, img: z.tuple([z.string().regex(/^imgs\/sims\/.+\.webp$/), z.number().int(), z.number().int()]) }));
export const LearnGoals = z.record(nonEmpty, z.strictObject({ l: z.array(nonEmpty), a: z.array(nonEmpty), y: str, f: str }));

/* ---------------- company ---------------- */
export const CompanyConfig = z.looseObject({
  displayName: nonEmpty,
  primaryDomain: z.string().regex(/\.(example|test|invalid)$/, "primary domain must be a reserved documentation TLD"),
  domainAliases: z.array(z.string()),
});

/* ---------------- company model (Phase 2) ---------------- */
const id = (prefix: string) => z.string().regex(new RegExp(`^${prefix}[a-z0-9-]+$`), `id must start with ${prefix} and use a-z, 0-9, -`);
const Src = z.string().min(1);
export const Inventory = z.looseObject({
  network: z.looseObject({ sites: z.array(z.looseObject({ id: id("site-"), supernet: z.string() })), subnets: z.array(z.looseObject({ id: id("net-"), cidr: z.string().regex(/^\d+\.\d+\.\d+\.\d+\/\d+$/), site: id("site-") })) }),
  hosts: z.array(z.looseObject({ id: id("host-"), name: nonEmpty, type: nonEmpty, site: id("site-"), ip: z.string().nullable(), leases: z.array(z.looseObject({ ip: z.string(), seenIn: z.array(z.string()) })), primaryUser: id("per-").nullable(), criticality: z.enum(["critical", "high", "medium", "low"]), src: Src })),
  ips: z.array(z.looseObject({ id: id("ip-"), address: z.string(), subnet: id("net-") })),
});
export const People = z.looseObject({
  people: z.array(z.looseObject({ id: id("per-"), name: nonEmpty, account: id("usr-"), dept: id("dept-"), manager: id("per-").nullable(), src: Src })),
  accounts: z.array(z.looseObject({ id: id("usr-"), sam: nonEmpty, kind: z.enum(["user", "admin", "service", "break-glass"]), person: id("per-").nullable(), owner: id("per-").nullable(), groups: z.array(id("grp-")) })),
  mailboxes: z.array(z.looseObject({ id: id("mbx-"), address: z.string().regex(/@corp\.example$/) })),
  groups: z.array(z.looseObject({ id: id("grp-"), name: nonEmpty })),
  domains: z.array(z.looseObject({ id: id("dom-"), name: nonEmpty })),
});
export const Organisation = z.looseObject({ legalEntity: z.looseObject({ name: nonEmpty }), alertSla: z.looseObject({ CRITICAL: z.number(), HIGH: z.number(), MEDIUM: z.number(), LOW: z.number() }), sites: z.array(z.looseObject({ id: id("site-") })), departments: z.array(z.looseObject({ id: id("dept-"), head: id("per-").nullable() })) });
export const Business = z.looseObject({ services: z.array(z.looseObject({ id: id("svc-"), owner: id("per-"), rto: z.string(), rpo: z.string(), dependsOn: z.array(z.string()) })), processes: z.array(z.looseObject({ id: id("proc-"), owner: id("per-") })) });
export const Governance = z.looseObject({
  policies: z.array(z.looseObject({ id: id("pol-"), owner: id("per-"), controls: z.array(id("ctl-")) })),
  controls: z.array(z.looseObject({ id: id("ctl-"), framework: nonEmpty, ref: nonEmpty })),
  risks: z.array(z.looseObject({ id: id("risk-"), likelihood: z.number().int().min(1).max(5), impact: z.number().int().min(1).max(5) })),
  changes: z.array(z.looseObject({ id: id("chg-"), ticket: z.string().regex(/^CHG-\d+$/), approver: id("per-"), requester: id("per-"), records: z.array(z.string()) })),
  hrEvents: z.array(z.looseObject({ id: id("hr-"), type: z.enum(["joiner", "mover", "leaver", "case"]) })),
});
const ITYPE = z.enum(["ip", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "ssdeep", "filename", "filepath", "registry", "mutex", "ja3", "ja3s", "user-agent", "cve", "yara", "sigma"]);
const ISO = z.iso.datetime();
const TLP = z.enum(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]);
/** TIP fields every indicator carries from Phase 6 (observed and intel) */
const TipFields = { firstSeen: ISO, lastSeen: ISO, validUntil: ISO, tlp: TLP, feeds: z.array(z.string().regex(/^feed-/)), sightings: z.array(z.string().regex(/^(S\d+|LAB):[A-Za-z]+:\d+$/)).optional(),
  revoked: z.looseObject({ at: ISO, reason: nonEmpty }).optional(), campaign: z.string().regex(/^camp-/).nullable().optional(), actor: z.string().regex(/^TA-CD-\d\d$/).nullable().optional() };
export const Indicators = z.looseObject({ indicators: z.array(z.looseObject({ id: id("ioc-"), type: ITYPE, value: nonEmpty, verdict: z.enum(["malicious", "suspicious", "clean", "unknown"]), sources: z.array(z.string()), synthetic: z.literal(true), ...TipFields })) });
export const Intel = z.looseObject({ indicators: z.array(z.looseObject({ id: id("ioc-"), type: ITYPE, value: nonEmpty, verdict: z.enum(["malicious", "reference"]), src: z.literal("intel"), synthetic: z.literal(true), campaigns: z.array(z.string().regex(/^camp-/)).min(1), techniques: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)), ...TipFields })) });
export const TiObjects = z.looseObject({ asOf: ISO, actors: z.array(z.looseObject({ id: id("ta-"), name: nonEmpty, techniques: z.array(str) })).min(1), intrusionSets: z.array(z.looseObject({ id: id("is-"), actor: id("ta-") })),
  campaigns: z.array(z.looseObject({ id: id("camp-"), name: nonEmpty, actor: id("ta-"), firstSeen: ISO, lastSeen: ISO, techniques: z.array(str), seenInCompany: z.boolean() })), malware: z.array(z.looseObject({ id: z.string().regex(/^(mal|tool)-/), name: nonEmpty, kind: z.enum(["malware", "tool"]), real: z.boolean() })),
  infrastructure: z.array(z.looseObject({ id: id("infra-") })), reports: z.array(z.looseObject({ id: id("rep-"), title: nonEmpty, tlp: TLP, campaign: id("camp-"), summary: nonEmpty })), relationships: z.array(z.looseObject({ source: nonEmpty, type: z.enum(["attributed-to", "uses", "indicates", "detects", "observed-in", "resolves-to", "targets"]), target: nonEmpty })) });
export const TiFeeds = z.looseObject({ feeds: z.array(z.looseObject({ id: id("feed-"), name: nonEmpty, reliability: z.enum(["A", "B", "C", "D", "E", "F"]), credibility: z.number().int().min(1).max(6) })), allowlist: z.array(z.looseObject({ value: nonEmpty, match: z.enum(["exact", "suffix"]), reason: nonEmpty, owner: id("per-"), review: z.iso.date() })),
  entries: z.array(z.looseObject({ feed: id("feed-"), value: nonEmpty, type: ITYPE, claim: z.enum(["malicious", "suspicious", "clean"]), reported: ISO, batch: z.number().int().min(0) })) });
export const TiEnrichment = z.looseObject({ asns: z.array(z.looseObject({ asn: z.number().int().refine(n => (n >= 64496 && n <= 64511) || (n >= 65536 && n <= 65551), "documentation ASNs only (RFC 5398)"), org: nonEmpty })), ips: z.record(z.string(), z.looseObject({ asn: z.number() })), domains: z.record(z.string(), z.looseObject({ registrar: nonEmpty, pdns: z.array(z.looseObject({ value: nonEmpty })) })), certs: z.record(z.string(), z.looseObject({ subject: nonEmpty })), files: z.record(z.string(), z.looseObject({ sha256: z.string().regex(/^[a-f0-9]{64}$/) })) });

/* ---------------- CMDB (Phase 3) ---------------- */
const CRIT = z.enum(["critical", "high", "medium", "low"]);
const CLASSIF = z.enum(["Public", "Internal", "Confidential", "Restricted"]);
const ENV = z.enum(["production", "test", "lab", "corporate"]);
const LIFE = z.enum(["planned", "in-service", "maintenance", "retiring", "retired"]);
/** the attributes every CMDB asset carries (prompt §4) */
export const AssetAttrs = { owner: id("per-"), service: id("svc-"), criticality: CRIT, classification: CLASSIF, environment: ENV, lifecycle: LIFE, zone: z.string().regex(/^(net|site)-[a-z0-9-]+$/), tags: z.array(nonEmpty).min(1) };
const asset = (prefix: string, extra: Record<string, z.ZodType> = {}) => z.looseObject({ id: id(prefix), name: nonEmpty, ...AssetAttrs, ...extra });
const isoDay = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
export const Cmdb = z.looseObject({
  policy: z.looseObject({ slaDays: z.looseObject({ critical: z.number(), high: z.number(), medium: z.number(), low: z.number() }) }),
  applications: z.array(asset("app-", { runsOn: z.array(id("host-")).min(1), dataStores: z.array(id("ds-")) })),
  cloud: z.array(asset("cld-", { kind: nonEmpty })),
  saas: z.array(asset("saas-", { category: nonEmpty, sanctioned: z.boolean() })),
  identity: z.array(asset("idn-", { kind: nonEmpty })),
  dataStores: z.array(asset("ds-", { kind: nonEmpty, backup: z.looseObject({ covered: z.boolean() }), retention: nonEmpty })),
  external: z.array(asset("ext-", { kind: nonEmpty })),
  software: z.array(z.looseObject({ id: id("sw-"), name: nonEmpty, version: nonEmpty, kind: nonEmpty })),
  vulnerabilities: z.array(z.looseObject({ id: id("cve-"), cve: z.string().regex(/^CVE-\d{4}-\d{4,7}$/), cvss: z.number().min(0).max(10), kev: z.boolean(), affects: z.array(id("sw-")).min(1) })),
  findings: z.array(z.looseObject({ id: id("vf-"), asset: id("host-"), severity: CRIT, firstSeen: isoDay, dueBy: isoDay, status: z.enum(["open", "fixed", "exception"]) })),
  exceptions: z.array(z.looseObject({ id: id("exc-"), approver: id("per-"), expires: isoDay, findings: z.array(id("vf-")) })),
  scans: z.array(z.looseObject({ id: id("scan-"), at: z.iso.datetime() })),
  firewallRules: z.array(z.looseObject({ id: id("fwr-"), name: nonEmpty, device: id("host-"), hits: z.number().int().nonnegative(), owner: id("per-") })),
  nat: z.array(z.looseObject({ id: id("nat-"), public: nonEmpty, device: id("host-") })),
  unknownDevices: z.array(z.looseObject({ name: nonEmpty, note: nonEmpty })),
  invalidUsernames: z.array(z.looseObject({ name: nonEmpty, note: nonEmpty })),
});
export const LogSources = z.looseObject({ sources: z.array(z.looseObject({ id: id("ls-"), name: nonEmpty, parser: nonEmpty, transport: nonEmpty, collector: id("host-"), table: z.string().nullable(), reporter: z.looseObject({}).nullable() })) });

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
  "questions/sec504-style.json": AuthoredQuestions,
  "questions/gap-fill.json": AuthoredQuestions,
  "questions/casedesk-dataC.json": z.array(z.any()),
  "kb/study.json": z.looseObject({ events: z.array(z.any()), gloss: z.array(z.any()) }),
  "training/challenges.json": z.array(z.looseObject({ id: z.any() })),
  "training/hunts.json": z.array(z.looseObject({ id: z.any() })),
  "training/dfir.json": z.array(z.looseObject({ id: z.any() })),
  "practice/advanced.json": z.any(),
  "learn/words.json": LearnWords, "learn/commands.json": LearnCommands, "learn/challenges.json": LearnChallenges, "learn/sims.json": LearnSims, "learn/goals.json": LearnGoals,
  "attack/attack.json": z.looseObject({ enterprise: z.looseObject({ version: z.string(), techniques: z.record(z.string(), z.looseObject({ name: z.string(), status: z.enum(["active", "revoked", "deprecated"]) })) }), mobile: z.looseObject({ techniques: z.record(z.string(), z.any()) }) }),
  "assets/inventory.json": Inventory,
  "company/people.json": People,
  "company/organisation.json": Organisation,
  "company/business.json": Business,
  "company/governance.json": Governance,
  "company/clock.json": z.looseObject({ timezone: nonEmpty, epoch: z.iso.datetime(), speed: z.number().positive() }),
  "company/conditional-access.json": z.looseObject({ policies: z.array(z.looseObject({ id: id("ca-"), name: nonEmpty, state: z.enum(["enabled", "report-only", "disabled"]), apps: z.union([z.literal("all"), z.array(nonEmpty)]), conditions: z.record(z.string(), z.unknown()), grant: z.enum(["mfa", "block", "compliant"]) })) }),
  "grc/frameworks.json": z.looseObject({ frameworks: z.array(z.looseObject({ id: nonEmpty, name: nonEmpty, version: nonEmpty, source: nonEmpty })).min(8) }),
  "grc/controls.json": z.looseObject({ controls: z.array(z.looseObject({ id: id("ctl-"), title: nonEmpty, objective: nonEmpty, owner: id("per-"), mappings: z.partialRecord(z.enum(["iso27001", "nistcsf", "nist80053", "cis8", "soc2", "pcidss4", "gdpr", "egpdpl"]), z.array(nonEmpty)), test: z.looseObject({ metric: nonEmpty, method: nonEmpty }), aliases: z.array(id("ctl-")) })).min(20) }),
  "grc/vendors.json": z.looseObject({ vendors: z.array(z.looseObject({ id: id("vnd-"), name: nonEmpty, tier: z.number().int().min(1).max(3), contract: z.looseObject({}) })) }),
  "grc/privacy.json": z.looseObject({ ropa: z.array(z.looseObject({ id: id("pa-"), dept: id("dept-") })), dpias: z.array(z.looseObject({ id: id("dpia-") })), transfers: z.array(z.looseObject({ id: id("tr-") })), dsrs: z.array(z.looseObject({ id: id("dsr-"), received: z.iso.date() })), dpo: z.looseObject({ person: id("per-") }) }),
  "grc/resilience.json": z.looseObject({ bia: z.array(z.looseObject({ service: id("svc-") })), drTests: z.array(z.looseObject({ id: id("dr-"), service: id("svc-"), date: z.iso.date(), result: z.enum(["passed", "failed"]) })), exercises: z.array(z.looseObject({ date: z.iso.date() })) }),
  "grc/assurance.json": z.looseObject({ training: z.array(z.looseObject({ dept: id("dept-") })), attestations: z.array(z.looseObject({ policy: id("pol-") })), audits: z.array(z.looseObject({ id: id("aud-") })), requests: z.array(z.looseObject({ control: id("ctl-") })) }),
  "training/labs.json": z.looseObject({ labs: z.array(z.looseObject({ id: z.string().regex(/^L\d{2}$/), title: nonEmpty, tool: nonEmpty, tier: z.number().int().min(1).max(4), att: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)), kind: z.enum(["purple", "analysis"]), intro: nonEmpty, prompt: nonEmpty, banner: nonEmpty,
    help: z.array(z.tuple([nonEmpty, nonEmpty])).min(2), cmds: z.array(z.tuple([nonEmpty, nonEmpty])).min(2), q: z.array(z.looseObject({ q: nonEmpty, accept: z.array(nonEmpty).min(1), hint: nonEmpty, explain: nonEmpty })).min(2), debrief: nonEmpty, ar: nonEmpty })) }),
  "ti/indicators.json": Indicators,
  "ti/intel.json": Intel,
  "ti/objects.json": TiObjects,
  "ti/feeds.json": TiFeeds,
  "ti/enrichment.json": TiEnrichment,
  "assets/cmdb.json": Cmdb,
  "kb/cve-reference.json": z.looseObject({ cves: z.array(z.looseObject({ cve: z.string().regex(/^CVE-\d{4}-\d{4,7}$/), title: nonEmpty })) }),
  "assets/log-sources.json": LogSources,
  "detections/catalog.json": z.looseObject({ note: str, rules: z.array(z.looseObject({
    id: z.string().regex(/^cat-[0-9a-f]{8}$/), title: nonEmpty, origin: z.enum(["case", "simulator"]), records: z.array(str).min(1),
    attack: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)), datasources: z.array(z.string().regex(/^ls-/)), severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
    implementedBy: z.array(z.string().regex(/^det-\d{3}$/)), status: z.enum(["draft", "testing", "production", "retired"]), owner: nonEmpty, version: z.number().int().positive(),
    tuned: z.iso.date(), ads: z.record(z.string(), z.string()),
  })) }),
  "quality/qbank-baseline.json": z.object({ duplicates: z.number().int().min(0), missingExplanation: z.number().int().min(0), note: z.string() }).strict(),
  "quality/known-violations.json": z.looseObject({ violations: z.record(z.string(), z.array(z.string())) }),
  "legacy-layout.json": z.looseObject({ dataL: z.array(str) }),
  "cases/_order.json": z.looseObject({ files: z.array(z.looseObject({ file: str, count: z.number() })) }),
};
for (const n of MODULE_IDS) DATA_FILES[`practice/m${n}.json`] = PracticeModule;
for (const f of ["casedesk_data", "casedesk_add", "casedesk_add2", "casedesk_add3", "casedesk_add4", "casedesk_add5", "casedesk_add6", "casedesk_phish100", "casedesk_ops"]) {
  DATA_FILES[`cases/${f}.json`] = CaseFile;
}
