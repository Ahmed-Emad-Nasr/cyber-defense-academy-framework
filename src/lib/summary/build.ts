/**
 * Phase 4 (prompt §5): a structured summary for every case and every simulator alert, generated from the data.
 *
 * Spoiler rule: the summary is shown BEFORE the learner decides, so it contains nothing from the answer key
 * (verdict, ground truth, TTP mapping, model path). Those stay in the legacy objects and are revealed by the
 * renderer only after the case is closed / the scenario is finished. Everything here is either visible in the
 * record already or comes from the company model (CMDB, organisation, playbooks).
 */
import { alignCases } from "../practice/clock.ts";
import type { Registry, Entity } from "../entities/registry.ts";
import { TYPE_INFO, alertEntityId, caseEntityId } from "../entities/registry.ts";
export { entityPathOf } from "../entities/registry.ts";
import { allRows, isBlank } from "../logs/rows.ts";
import { shiftAt } from "../clock/index.ts";
import { makeResolver, HOST_COLS, USER_COLS } from "../cmdb/resolve.ts";


export type Ref = [id: string, label: string, note: string]; // page path is derived from the id prefix (entityPathOf)
export interface Summary {
  h: string;                                   // one-line headline
  who: Ref[]; where: Ref[];
  what: { rule: string; cat: string; sev: string; src: string };
  when: { first: string | null; last: string | null; label: string; tl: [string, string][] };
  impact: { services: Ref[]; data: string; accounts: Ref[] };
  ev: { have: string[]; miss: string[] };
  act: string[]; pb: string;                    // next three actions, from the playbook named in pb
  rel: { records: Ref[]; iocs: Ref[]; sameRule: number };
  sla: { minutes: number; basis: string; shift: string; lead: Ref | null };
  top: [string, string][];                      // strongest three evidence rows
}

/* playbook chosen from the record's category / type / rule text */
const PB_RULES: [RegExp, number][] = [
  [/vpn appliance|appliance exploit|edge device|path traversal|exploit/i, 9], [/remote access tool|rmm|vishing|help ?desk call|anydesk|teamviewer/i, 11], [/insider|dlp|data loss|exfil|policy|usb|print/i, 8],
  [/cloud|aws|azure|entra|m365|oauth|saas|kubernetes|container|key/i, 6], [/sign-?in|mfa|brute|password spray|login|account compromise|identity/i, 7],
  [/bec|fraud|invoice|payment|bank/i, 3], [/attachment|macro|maldoc|\.xls|\.doc/i, 2], [/phish|email|mail|qr/i, 0], [/url|proxy|click|web access|download/i, 1],
  [/credential|kerberos|lateral|active directory|dcsync|privilege|ad deep|ntlm|lsass/i, 5], [/web|linux|server|api|supply chain|sql/i, 9],
  [/network|c2|dns|beacon|tunnel|packet|firewall|scan/i, 10], [/ransom|malware|endpoint|edr|execution|persistence|evasion|impact|process/i, 4],
];
export function playbookIndex(text: string, category = ""): number {
  for (const t of [category, text]) if (t) for (const [re, i] of PB_RULES) if (re.test(t)) return i;
  return 4;
}

/* evidence a responder expects per playbook; each is matched against what the record actually provides */
const EXPECT: [string, RegExp][][] = [
  [["email headers / gateway record", /email|mail|header|gateway|smtp/i], ["URL or attachment analysis", /url|sandbox|attachment|detonat|hash/i], ["proxy logs (who clicked)", /proxy|web/i], ["recipient scope", /recipient|emailevents|scope/i]],
  [["proxy logs", /proxy|web/i], ["URL analysis", /url|sandbox|reputation|ti\b|threat intel/i], ["endpoint process that made the request", /sysmon|edr|process/i]],
  [["email record", /email|mail/i], ["sandbox report", /sandbox|detonat/i], ["endpoint process tree", /sysmon|edr|process|tree/i]],
  [["sign-in logs", /sign-?in|signinlogs|login/i], ["mailbox audit (rules, forwarding)", /officeactivity|mailbox|inbox|audit/i], ["email thread", /email|mail/i]],
  [["EDR / process tree", /edr|sysmon|process|tree/i], ["file hash reputation", /hash|sha|sandbox|av\b|ti\b/i], ["network connections", /network|proxy|firewall|dns|ip/i]],
  [["Windows Security logs", /security|4624|4625|4768|4769|wineventlog|kerberos|logon/i], ["EDR on the source host", /edr|sysmon|process/i], ["account details", /account|user|ad\b|directory/i]],
  [["cloud audit log", /cloudtrail|audit|activity|kube/i], ["sign-in logs", /sign-?in|signinlogs|login/i], ["key / principal inventory", /key|principal|role|iam|app/i]],
  [["sign-in logs", /sign-?in|signinlogs|login|vpn/i], ["MFA details", /mfa|authentication/i], ["IP reputation / geo", /ip|geo|reputation|ti\b|asn/i]],
  [["DLP events", /dlp/i], ["file access / share logs", /file|share|5145|access/i], ["HR / business context", /hr|ticket|leaver|notice|context/i]],
  [["web access logs", /web|access|http|uri/i], ["Linux auth / auditd", /linux|auth|auditd|ssh/i], ["file or process evidence", /file|process|edr|sysmon/i]],
  [["firewall / proxy logs", /firewall|proxy|netflow|traffic/i], ["DNS logs", /dns/i], ["endpoint process for the connection", /sysmon|edr|process/i]],
  [["VPN / edge logs", /vpn|edge|web|access/i], ["sign-in logs", /sign-?in|login|signinlogs/i], ["caller / requester verification", /call|ticket|verify|helpdesk/i]],
];

const TIME_RE = /\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)/;
const short = (s: unknown, n = 90) => { const t = String(s ?? "").replace(/\s+/g, " ").trim(); return t.length > n ? t.slice(0, n - 1) + "…" : t; };
/** a playbook step as one action line: the first sentence if it carries the action, else the step, shortened */
const stepText = (s: string) => { const f = s.match(/^.*?[.?!](\s|$)/)?.[0]?.trim(); return short(f && f.length >= 25 ? f : s, 170); };

export function buildSummaries(d: Record<string, any>, reg: Registry) {
  const E = (id: string) => reg.entities.get(id);
  const ref = (id: string, note = ""): Ref | null => { const e = E(id); return e ? [e.id, e.label, note] : null; };
  const org = d["company/organisation.json"], pbs = d["sim/playbooks.json"] as [string, string[]][], clockTz = org.workingHours.timezone;
  const byEntity = new Map<string, string[]>(), byRecord = new Map<string, string[]>();
  for (const x of reg.edges) if (x.rel === "references") {
    const t = E(x.from)!.type; if (t !== "alert" && t !== "case") continue;
    (byRecord.get(x.from) ?? byRecord.set(x.from, []).get(x.from)!).push(x.to);
    (byEntity.get(x.to) ?? byEntity.set(x.to, []).get(x.to)!).push(x.from);
  }
  const ruleCount = new Map<string, number>();
  for (const e of reg.entities.values()) if ((e.type === "alert" || e.type === "case") && e.data.rule) ruleCount.set(e.data.rule, (ruleCount.get(e.data.rule) ?? 0) + 1);
  const personOf = (e: Entity): Entity | null => e.type === "person" ? e : e.type === "account" && e.data.person ? E(e.data.person) ?? null : e.type === "mailbox" && e.data.owner ? E(e.data.owner) ?? null : null;
  const CLS = ["Public", "Internal", "Confidential", "Restricted"];

  const res = makeResolver(d);
  /** entities the record references, plus hosts/accounts/IPs named in its visible fields that the CMDB resolves */
  function entitiesOf(recId: string, visible: string[]): Entity[] {
    const ids = new Set<string>(byRecord.get(recId) ?? []);
    for (const v of visible) for (const tok of String(v).split(/[\s,;()·→|"'<>=]+/)) {
      if (tok.length < 4) continue;
      const h = res.host(tok); if (h) ids.add(h);
      if (/^\d+\.\d+\.\d+\.\d+$/.test(tok)) { const i = res.ip(tok); if (i) ids.add(i); }
      const u = res.user(tok); if (u.id) ids.add(u.id);
    }
    return [...ids].map(E).filter(Boolean) as Entity[];
  }
  function common(recId: string, text: string, category: string, visible: string[]) {
    const refs = entitiesOf(recId, visible);
    const who: Ref[] = [], where: Ref[] = [], seen = new Set<string>();
    for (const e of refs) {
      const p = personOf(e);
      if (p && !seen.has(p.id)) { seen.add(p.id); const dept = p.data.dept && E(p.data.dept)?.label; who.push(ref(p.id, [p.data.title, dept, p.data.privileged ? "privileged" : ""].filter(Boolean).join(" · "))!); }
      else if ((e.type === "account" || e.type === "mailbox") && !p && !seen.has(e.id)) { seen.add(e.id); who.push(ref(e.id, `${e.data.kind ?? e.type} · owner ${E(e.data.owner)?.label ?? "—"}`)!); }
      if (e.type === "host") {
        const owner = e.data.owner && E(e.data.owner)?.label;
        // a user's device is part of "who"; servers and network gear are only "where"
        if (["endpoint", "lab"].includes(e.data.class) && !seen.has(e.id)) { seen.add(e.id); who.push(ref(e.id, [e.data.role, owner ? `owner ${owner}` : "", `${e.data.criticality} criticality`].filter(Boolean).join(" · "))!); }
        where.push(ref(e.id, [e.data.role, E(e.data.zone)?.label, e.data.exposure === "internet" ? "internet-facing" : e.data.exposure, `${e.data.criticality} criticality`].filter(Boolean).join(" · "))!);
      }
      if (e.type === "ip" && !where.some(w => w[0] === e.id)) where.push(ref(e.id, E(e.data.subnet)?.label ?? "")!);
      if (e.type === "cloud-resource" || e.type === "saas-app" || e.type === "domain") where.push(ref(e.id, e.sub ?? "")!);
      if (e.type === "mailbox" && where.length < 5) where.push(ref(e.id, `${e.data.kind} mailbox`)!);
    }
    // nobody inside the company named: show the external parties the record names (senders, domains)
    if (!who.length) for (const e of refs) if (e.type === "indicator" && /email|domain/.test(e.data.type) && who.length < 2) who.push(ref(e.id, `external ${e.data.type}`)!);
    // impact: what the involved assets support (potential, from the CMDB — not a confirmed impact)
    const hosts = refs.filter(e => e.type === "host");
    // services: what the hosts, cloud/SaaS resources support; a mailbox puts email at stake
    const assets = refs.filter(e => ["host", "cloud-resource", "saas-app", "data-store", "application"].includes(e.type));
    const svcIds = [...assets.map(h => h.data.service), ...(refs.some(e => e.type === "mailbox") ? ["svc-mail"] : [])].filter(Boolean);
    const svc = [...new Set(svcIds)].filter(id => E(id)).map(id => { const s = E(id)!; return ref(id, `tier ${s.data.tier} · RTO ${s.data.rto}`)!; });
    const cls = [...assets.map(h => CLS.indexOf(h.data.classification)), ...(refs.some(e => e.type === "mailbox") ? [CLS.indexOf("Confidential")] : [])].filter(i => i >= 0);
    const accounts = refs.filter(e => e.type === "account").map(a => ref(a.id, [a.data.kind, a.data.privileged ? "privileged" : "", `MFA ${a.data.mfa}`].filter(Boolean).join(" · "))!);
    const iocs = refs.filter(e => e.type === "indicator").slice(0, 8).map(i => ref(i.id, i.data.type)!);
    // related records: share at least one specific entity (entities used by > 40 records are too generic to relate)
    const score = new Map<string, number>();
    for (const e of refs) { const rs = byEntity.get(e.id) ?? []; if (rs.length > 40) continue; for (const r of rs) if (r !== recId) score.set(r, (score.get(r) ?? 0) + 1); }
    const records = [...score].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 5).map(([r, n]) => ref(r, `${n} shared entit${n > 1 ? "ies" : "y"}`)!);
    const pbi = playbookIndex(text, category);
    const pb = pbs[pbi];
    return { refs, who: who.slice(0, 6), where: where.filter(Boolean).slice(0, 5), impact: { services: svc, data: cls.length ? CLS[Math.max(...cls)] : "unknown", accounts: accounts.slice(0, 4) }, rel: { records, iocs }, pbi, pb: pb[0], act: pb[1].slice(0, 3).map(stepText) };
  }
  const evidence = (pbi: number, have: string[]) => {
    const hay = have.join(" | ");
    return { have, miss: EXPECT[pbi].filter(([, re]) => !re.test(hay)).map(([n]) => n) };
  };
  const shiftRef = (iso: string | null) => {
    if (!iso) return { shift: "—", lead: null as Ref | null };
    const id = shiftAt(org.socShifts, new Date(iso), clockTz); const s = org.socShifts.find((x: any) => x.id === id);
    return { shift: s ? `${s.name} shift (${s.hours} ${clockTz})` : "—", lead: s ? ref(s.lead, "shift lead") : null };
  };

  /* ---------------- cases ---------------- */
  const TB: Record<number, number> = { 0: 8, 1: 6, 2: 10, 3: 15 }; // CaseDesk timebox per tier (minutes)
  const cases: Record<string, Summary> = {};
  /* same calendar as SentinelDesk: the summary and the alert show the same date */
  const dated = alignCases(d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`]) as any[], (c: any) => { const m = String(c.alert.find((p: any) => /^TIME$/i.test(p[0]))?.[1] ?? "").match(/(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d(?::\d\d)?)/); return m ? Date.parse(`${m[1]}T${m[2].length === 5 ? m[2] + ":00" : m[2]}Z`) : undefined; });
  for (const c of dated) {
    const id = caseEntityId(c.id);
    const tf = String(c.alert.find((p: any) => /^(TIME|WINDOW|PERIOD)$/i.test(p[0]))?.[1] ?? "");
    const pool = [tf, ...c.alert.map((p: any) => String(p[1] ?? "")), ...(c.view?.rows ?? []).map((r: any) => r.map(String).join(" ")), ...(c.raw ?? []).map(String), ...(c.view?.lines ?? []).map(String)];
    let first: string | null = null;
    for (const t of pool) { const m = t.match(TIME_RE); if (m) { first = `${m[1]}T${m[2].length === 5 ? m[2] + ":00" : m[2]}Z`; break; } }
    let last: string | null = first;
    const end = tf.match(/[-–→]\s*(\d{2}:\d{2})\s*UTC/);
    if (first && end && tf.includes(first.slice(0, 10))) last = `${first.slice(0, 10)}T${end[1]}:00Z`;
    const label = first ? "" : tf || (pool.find(t => /\b\d{2}:\d{2}\b/.test(t)) ? "time of day only (no date in the record)" : "not stated in the record");
    const text = [c.rule, c.title, c.src].join(" ");
    const x = common(id, text, [c.grp, c.cat, ...(c.tags ?? [])].join(" "), [...c.alert.map((p: any) => String(p[1] ?? "")), c.lead ?? ""]);
    const tl: [string, string][] = [];
    if (first) tl.push([first.slice(0, 16).replace("T", " "), short(c.rule, 70)]);
    const v = c.view ?? {};
    if (Array.isArray(v.rows) && Array.isArray(v.cols)) for (const r of v.rows) { const t = String(r[0] ?? ""); if (/\d{2}:\d{2}/.test(t) && tl.length < 5) tl.push([t, short(r.slice(1).filter((y: unknown) => !isBlank(y)).join(" · "), 80)]); }
    for (const line of (c.raw ?? []) as string[]) { if (tl.length >= 5) break; const m = String(line).match(/\b(\d{4}-\d{2}-\d{2}[ T])?(\d{2}:\d{2}(?::\d{2})?)\b/); if (m && !tl.length) tl.push([m[0], short(String(line).replace(m[0], ""), 80)]); }
    if (last && last !== first) tl.push([last.slice(0, 16).replace("T", " "), "last event in the alert window"]);
    const hl: number[] = c.hl ?? [];
    const top: [string, string][] = c.alert.filter((_: any, i: number) => hl.includes(i)).slice(0, 3).map((p: any) => [String(p[0]), short(p[1], 140)]);
    for (const p of (c.alert as any[])) { if (top.length >= 3) break; if (!/^(TIME|SEVERITY|ALERT)$/i.test(p[0]) && !top.some(t => t[0] === p[0])) top.push([String(p[0]), short(p[1], 140)]); }
    const have = [c.src, c.rawsrc, v.win, /^[A-Z ·]{2,14}$/.test(String(v.vname ?? "")) ? null : v.vname, ...(c.obs ?? []).map((ob: any) => `${ob[0]} ${ob[2] ?? ""}`)].filter(Boolean).map(String);
    const sh = shiftRef(first);
    const sev = String(c.sev ?? "");
    const primary = x.who.find(w => w[0].startsWith("host-")) ?? x.who.find(w => w[0].startsWith("per-")) ?? x.where.find(w => w[0].startsWith("host-"));
    cases[c.id] = {
      h: short(`${sev} · ${c.grp ?? c.cat}: ${String(c.rule).replace(/^\S+\s+/, "")}${primary ? ` — ${primary[1]}` : ""}${first ? ` · ${first.slice(0, 16).replace("T", " ")} UTC` : ""}`, 160),
      who: x.who, where: x.where, what: { rule: String(c.rule), cat: String(c.cat), sev, src: String(c.src ?? "") },
      when: { first, last, label, tl }, impact: x.impact, ev: evidence(x.pbi, have), act: x.act, pb: x.pb,
      rel: { records: x.rel.records, iocs: x.rel.iocs, sameRule: Math.max(0, (ruleCount.get(c.rule) ?? 1) - 1) },
      sla: { minutes: TB[c.tier ?? 0] ?? 10, basis: `CaseDesk timebox for tier ${c.tier ?? 0}`, shift: sh.shift, lead: sh.lead }, top,
    };
  }

  /* ---------------- simulator alerts ---------------- */
  const sims: Record<string, Summary> = {};
  // index estate rows per scenario for evidence lookup
  const rowsBy = new Map<string, { table: string; t: number; iso: string; row: Record<string, unknown>; text: string }[]>();
  for (const r of allRows(d["sim/scenarios.json"])) {
    const iso = String(r.row.TimeGenerated ?? ""); const t = Date.parse(iso); if (!Number.isFinite(t)) continue;
    (rowsBy.get(r.origin) ?? rowsBy.set(r.origin, []).get(r.origin)!).push({ table: r.table, t, iso, row: r.row, text: Object.values(r.row).filter(v => !isBlank(v)).join(" ").toLowerCase() });
  }
  for (const s of d["sim/scenarios.json"]) for (const a of s.alerts) {
    const id = alertEntityId(s.id, a.id);
    const at = Date.parse(s.start ?? s.estate.start) + Number(a.at) * 1000;
    // values the alert shows that are specific enough to match log rows
    const vals = [...new Set<string>(a.f.flatMap((p: any) => String(p[1]).split(/[\s,;()·→|]+/)).map((v: string) => v.toLowerCase().replace(/^corp\\/, "").replace(/[.:]$/, "")).filter((v: string) => v.length >= 6 && /[.\-_@\\]|\d/.test(v) && !/^\d{4}-\d{2}-\d{2}$|^\d{2}:\d{2}/.test(v)))];
    const cand = (rowsBy.get(s.id) ?? []).filter(r => r.t <= at + 5 * 60e3 && r.t >= at - 6 * 3600e3).map(r => ({ r, hits: vals.filter(v => r.text.includes(v)).length })).filter(c => c.hits > 0)
      .sort((p, q) => q.hits - p.hits || Math.abs(p.r.t - at) - Math.abs(q.r.t - at)).slice(0, 3);
    // who/where also come from the host and identity columns of the matching rows (they are shown as evidence anyway)
    const rowNames = cand.flatMap(c => [...HOST_COLS, ...USER_COLS].map(k => c.r.row[k]).filter(v => typeof v === "string" && !isBlank(v)) as string[]);
    const x = common(id, String(a.rule), String(a.type), [...a.f.map((p: any) => String(p[1])), ...rowNames]);
    const pick = (row: Record<string, unknown>) => Object.entries(row).filter(([k, v]) => k !== "TimeGenerated" && !isBlank(v)).slice(0, 5).map(([k, v]) => `${k}=${short(v, 60)}`).join(" · ");
    const top: [string, string][] = cand.map(c => [`${c.r.table} ${c.r.iso.slice(11, 19)}`, pick(c.r.row)]);
    // no matching log row: the alert's own fields are the strongest evidence shown
    for (const p of a.f as any[]) { if (top.length >= 3) break; if (!/datasource|timestamp/i.test(p[0])) top.push([`alert · ${p[0]}`, short(p[1], 140)]); }
    const tlRows = [...cand].sort((p, q) => p.r.t - q.r.t);
    const iso = new Date(at).toISOString().replace(/\.\d+Z$/, "Z");
    const tl: [string, string][] = [...tlRows.map(c => [c.r.iso.slice(0, 16).replace("T", " "), `${c.r.table}: ${short(pick(c.r.row), 70)}`] as [string, string]), [iso.slice(0, 16).replace("T", " "), `alert fired: ${short(a.rule, 60)}`] as [string, string]].sort((p, q) => p[0].localeCompare(q[0]));
    const first = tlRows.length ? tlRows[0].r.iso : iso;
    const have = [...new Set(cand.map(c => `${c.r.table} rows matching the alert`)), `SIEM tables: ${Object.keys(s.estate.tables).join(", ")}`, ...(a.mail ? ["email in the Analyst VM"] : []), ...(x.rel.iocs.length ? ["Threat intel lookup"] : [])];
    const sh = shiftRef(iso);
    const primary = x.who.find(w => w[0].startsWith("host-")) ?? x.who.find(w => w[0].startsWith("per-")) ?? x.where.find(w => w[0].startsWith("host-"));
    sims[`${s.id}#${a.id}`] = {
      h: short(`${a.sev} · ${a.type}: ${a.rule}${primary ? ` — ${primary[1]}` : ""} · ${iso.slice(0, 16).replace("T", " ")} UTC`, 160),
      who: x.who, where: x.where, what: { rule: String(a.rule), cat: String(a.type), sev: String(a.sev), src: String(a.f.find((p: any) => /datasource/i.test(p[0]))?.[1] ?? "") },
      when: { first, last: iso, label: "", tl: tl.slice(-5) }, impact: x.impact, ev: evidence(x.pbi, have), act: x.act, pb: x.pb,
      rel: { records: x.rel.records, iocs: x.rel.iocs, sameRule: Math.max(0, (ruleCount.get(a.rule) ?? 1) - 1) },
      sla: { minutes: org.alertSla[a.sev] ?? 240, basis: `time to triage for ${a.sev} alerts`, shift: sh.shift, lead: sh.lead }, top,
    };
  }
  return { cases, sims };
}

/** required parts of every summary (the Phase 4 gate) */
export function summaryProblems(s: Summary): string[] {
  const p: string[] = [];
  if (!s.h) p.push("headline");
  if (!s.what.rule) p.push("what.rule");
  if (!s.when.first && !s.when.tl.length && !s.when.label) p.push("when");
  if (s.act.length !== 3) p.push("next three actions");
  if (!s.sla.minutes) p.push("SLA");
  if (!s.ev.have.length) p.push("evidence collected");
  if (!s.top.length) p.push("evidence rows");
  return p;
}
