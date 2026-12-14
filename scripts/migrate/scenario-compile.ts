/**
 * Phase 10 — scenario DSL compiler. Each data/sim/dsl/*.yml describes one simulator scenario in a compact form:
 * learning metadata, telemetry events (offsets from the start), and alerts with their ground truth. The compiler
 * turns it into the scenario shape the simulator, CaseDesk, summaries, TIP and SOC consoles already read, and
 * replaces any earlier compiled copy in data/sim/scenarios.json (hand-written scenarios are never touched).
 *
 *   node scripts/migrate/scenario-compile.ts      (then npm run migrate:company to refresh refs, TIP, CMDB)
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const ROOT = path.resolve(import.meta.dirname, "../..");
const yaml = createRequire(import.meta.url)("js-yaml");
const KIND_V: Record<string, [string, boolean]> = { "tp-escalate": ["TP", true], "tp-contained": ["TP", false], fp: ["FP", false], benign: ["FP", false], authorised: ["FP", false], policy: ["TP", false] };
export const KINDS = Object.keys(KIND_V);

const off = (start: number, at: string | number) => { if (typeof at === "number") return start + at * 1000; const m = String(at).match(/^\+?(\d+):(\d{2}):(\d{2})$/); if (!m) throw new Error(`bad offset ${at}`); return start + ((+m[1]) * 3600 + (+m[2]) * 60 + (+m[3])) * 1000; };
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const human = (ms: number) => iso(ms).replace("T", " ").replace("Z", "");

export function compile(src: any) {
  const start = Date.parse(src.start);
  const tables: Record<string, { index: string; sourcetype: string; cols: string[]; rows: unknown[][] }> = {};
  const IDX: Record<string, [string, string]> = { SecurityEvent: ["wineventlog", "WinEventLog:Security"], Sysmon: ["sysmon", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"], SigninLogs: ["azure", "azure:aad:signin"], AuditLogs: ["azure", "azure:aad:audit"], Proxy: ["proxy", "proxy"], DNS: ["dns", "dns"], Firewall: ["firewall", "firewall"], CloudTrail: ["aws", "aws:cloudtrail"], EmailEvents: ["email", "email"], SaaSAudit: ["saas", "saas"], CICD: ["cicd", "cicd"], AppAudit: ["app", "app"], LinuxAuth: ["linux", "linux_secure"], DLP: ["dlp", "dlp"], OfficeActivity: ["o365", "o365"], WebAccess: ["web", "access_combined"], Auditd: ["linux", "linux:audit"], AVEvents: ["av", "av:events"] };
  for (const [t, evs] of Object.entries(src.events ?? {}) as [string, any[]][]) {
    const rows = evs.map(e => ({ TimeGenerated: iso(off(start, e.at)), ...Object.fromEntries(Object.entries(e).filter(([k]) => k !== "at")) })).sort((a, b) => a.TimeGenerated.localeCompare(b.TimeGenerated));
    const cols = ["TimeGenerated", ...new Set(rows.flatMap(r => Object.keys(r).filter(k => k !== "TimeGenerated")))];
    const [index, sourcetype] = IDX[t] ?? [t.toLowerCase(), t.toLowerCase()];
    tables[t] = { index, sourcetype, cols, rows: rows.map(r => cols.map(c => (r as any)[c] ?? "")) };
  }
  const alerts = src.alerts.map((a: any) => {
    const t = off(start, a.at), [v, esc] = KIND_V[a.kind] ?? (() => { throw new Error(`${src.id}#${a.id}: unknown kind ${a.kind}`); })();
    const acts = String(a.acts ?? "");
    const act = [...new Set((acts.match(/\b(block|purge|isolate|reset|revoke|disable|quarantine|contain|remove|notify)\w*/gi) ?? []).map(x => x.toLowerCase().replace(/(s|ed|ing)$/, "")))];
    return { id: a.id, at: Math.round((t - start) / 1000), rule: a.rule, sev: a.sev, type: a.type, f: [["datasource", a.datasource], ["timestamp", human(t)], ...Object.entries(a.fields ?? {}).map(([k, x]) => [k, String(x)])],
      truth: { v, esc, iocs: a.iocs ?? [], ents: a.ents ?? [], why: a.why, act, check: a.check, tm: `${human(t)} UTC`, acts, ar: a.ar, x0: false, kind: a.kind, hint: a.hint, archetype: a.archetype, attack: a.attack ?? [] }, refs: [],
      ...(a.mail ? { mail: a.mail } : {}), ...(a.l1 ? { l1: a.l1 } : {}), ...(a.role ? { role: a.role } : {}), ...(a.diff ? { diff: a.diff } : {}), ...(a.pb ? { pb: a.pb } : {}) };
  });
  return { id: src.id, title: src.title, level: src.level, dur: src.dur ?? 2700, start: src.start, blurb: src.blurb, skills: src.skills, alerts, estate: { start: src.start, tables }, cat: src.cat, notes: src.notes ?? [], dsl: true,
    learning: { tier: src.tier, objectives: src.objectives, prerequisites: src.prerequisites, attack: src.attack, evidence: src.evidence } };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  const dir = path.join(ROOT, "data/sim/dsl");
  const compiled = fs.readdirSync(dir).filter(f => f.endsWith(".yml")).sort().map(f => compile(yaml.load(fs.readFileSync(path.join(dir, f), "utf8"))));
  const file = path.join(ROOT, "data/sim/scenarios.json");
  const all = JSON.parse(fs.readFileSync(file, "utf8")).filter((s: any) => !s.dsl);
  const ids = new Set(all.map((s: any) => s.id));
  for (const s of compiled) { if (ids.has(s.id)) throw new Error(`${s.id} collides with a hand-written scenario`); }
  const out = [...all, ...compiled].sort((a: any, b: any) => Number(a.id.slice(1)) - Number(b.id.slice(1)));
  fs.writeFileSync(file, JSON.stringify(out) + "\n");
  /* mail bodies and sandbox reports declared in DSL files are merged into the shared simulator files */
  const srcs = fs.readdirSync(dir).filter(f => f.endsWith(".yml")).sort().map(f => yaml.load(fs.readFileSync(path.join(dir, f), "utf8")) as any);
  const mf = path.join(ROOT, "data/sim/mail.json"), sf = path.join(ROOT, "data/sim/sandbox.json");
  const mail = JSON.parse(fs.readFileSync(mf, "utf8")), sb = JSON.parse(fs.readFileSync(sf, "utf8"));
  for (const x of srcs) { if (x.mails) mail[x.id] = x.mails; for (const [h, r] of Object.entries(x.sandbox ?? {})) sb[String(h).toLowerCase()] = r; }
  fs.writeFileSync(mf, JSON.stringify(mail, null, 1) + "\n"); fs.writeFileSync(sf, JSON.stringify(sb, null, 1) + "\n");
  console.log(`scenarios: ${all.length} hand-written + ${compiled.length} compiled (${compiled.reduce((n, s) => n + s.alerts.length, 0)} alerts)`);
}
