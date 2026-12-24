/**
 * SentinelDesk "living company" engine. Pure functions over the alert list and the student's saved actions,
 * so every rule is unit-tested and the UI only renders what this returns.
 *
 *  - Consequences: a real attack that is closed as a false positive, or left past its SLA during a timed
 *    shift, lets the attacker move on: a follow-on alert appears (next stage, higher severity), up to two
 *    stages. Containing the host, disabling the account or blocking the IOC first stops it.
 *  - Business impact: isolating a host, disabling an account or blocking an indicator that no real attack
 *    involves raises a complaint ticket and costs points (more for critical servers).
 *  - Integration: risk = severity × asset criticality (CMDB), ITSM tickets with SLAs from the company's
 *    alert SLA policy, and the answers a user gives when the analyst contacts them.
 */
import type { PAlert, Closed } from "./model.ts";

export interface WBlock { kind: string; value: string; t: number }
export interface WorldStore {
  closed: Record<string, Closed & { graded?: any }>;
  owned: Record<string, number>;
  contained: string[];
  blocks: WBlock[];
  containedAt?: Record<string, number>;
  escalations?: Record<string, { note: string; t: number }>;
}
export interface Host { name: string; criticality?: string; cls?: string; sub?: string; owner?: string; ip?: string }

export const SLA_DEFAULT: Record<string, number> = { CRITICAL: 15, HIGH: 30, MEDIUM: 240, LOW: 1440 };
const SEV = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const up = (s: string) => SEV[Math.min(3, SEV.indexOf(s) + 1)] ?? "HIGH";
const lc = (s: unknown) => String(s ?? "").toLowerCase();

/* ---------- entities ---------- */
const HOSTISH = /^(host|computer|device|endpoint|hostname|source_host|destination_host|server|workstation)$/i;
const USERISH = /^(user|account|username|target_user|recipient|recipients|upn)$/i;
/** hosts, users and indicators an alert is about (from its fields and its answer key) */
export function entitiesOf(a: PAlert) {
  const hosts = new Set<string>(), users = new Set<string>(), iocs = new Set<string>();
  for (const [k, v] of a.f) {
    const val = String(v ?? "").trim(); if (!val) continue;
    if (HOSTISH.test(k)) { const m = val.match(/^[A-Za-z][\w-]*\d[\w-]*/); if (m) hosts.add(m[0].toUpperCase()); }
    if (USERISH.test(k)) { const m = val.replace(/^corp\\+/i, "").match(/^[a-z][\w.-]*(@[\w.-]+)?/i); if (m && !/^\d/.test(m[0])) users.add(m[0].toLowerCase().replace(/@.*$/, "")); }
  }
  for (const e of a.truth.ents ?? []) { const s = String(e); if (/^[A-Z][A-Z0-9]*-[A-Z0-9-]*\d/.test(s)) hosts.add(s.toUpperCase()); else if (/^[a-z][a-z0-9]*\.[a-z][\w-]*$/i.test(s) && !/\.(example|com|net|org|io|test)$/i.test(s)) users.add(s.toLowerCase()); else iocs.add(lc(s)); }
  for (const i of a.truth.iocs ?? []) iocs.add(lc(i));
  return { hosts, users, iocs };
}

/* ---------- containment ---------- */
export function containment(st: WorldStore) {
  const hosts = new Set(st.contained.map(h => h.toUpperCase()));
  const accounts = new Set(st.blocks.filter(b => b.kind === "account").map(b => lc(b.value).replace(/^corp\\+/, "").replace(/@.*$/, "")));
  const values = new Set(st.blocks.filter(b => b.kind !== "account").map(b => lc(b.value)));
  return { hosts, accounts, values };
}
/** is this alert's attacker stopped by what the analyst contained or blocked? */
export function isContained(a: PAlert, st: WorldStore) {
  const c = containment(st), e = entitiesOf(a);
  return [...e.hosts].some(h => c.hosts.has(h)) || [...e.users].some(u => c.accounts.has(u)) || [...e.iocs].some(i => [...c.values].some(v => v && (i === v || (v.length >= 6 && i.includes(v)))));
}

/* ---------- SLA ---------- */
export function slaMinutes(sev: string, policy: Record<string, number> = SLA_DEFAULT) { return policy[sev] ?? SLA_DEFAULT[sev] ?? 240; }
/** Timed shift (`practice` false): the SLA runs on company time from the alert time.
 *  Practice queue (`practice` true, no shift clock): the SLA starts when the student takes ownership and runs on
 *  real working time — company dates (2027) and today's date must never be compared. */
export function slaState(a: PAlert, st: WorldStore, now: number, policy?: Record<string, number>, practice = false) {
  const sla = slaMinutes(a.sev, policy) * 6e4, c = st.closed[a.k], owned = st.owned[a.k] ?? c?.owned;
  if (practice) {
    if (!owned) return { due: Date.parse(a.t) + sla, breached: false, left: Math.round(sla / 6e4), started: false };
    const used = (c ? c.closed : now) - owned;
    return { due: owned + sla, breached: used > sla, left: Math.round((sla - used) / 6e4), started: true };
  }
  const due = Date.parse(a.t) + sla;
  const at = c ? Date.parse(a.t) + (c.closed - (owned ?? c.owned)) : now; // closed: alert time + work time
  return { due, breached: (c ? at : now) > due, left: Math.round((due - now) / 6e4), started: true };
}

/* ---------- consequences ---------- */
const NEXT: Record<string, [string, string, string][]> = {
  email: [["T1078", "Sign-in with the phished account from a new location", "Initial access → valid accounts"], ["T1114.003", "Mailbox forwarding rule created for the compromised user", "Collection"]],
  endpoint: [["T1021.002", "Lateral movement from the unhandled host to a server", "Lateral movement"], ["T1486", "Mass file encryption started on a file server", "Impact"]],
  web: [["T1505.003", "Web shell written on the web server", "Persistence"], ["T1041", "Data staged and sent out from the web tier", "Exfiltration"]],
};
export interface FollowOn extends PAlert { origin: string; stage: number; reason: "missed" | "late" }
/** follow-on alerts produced by missed or late real attacks (two stages at most) */
export function followOns(alerts: PAlert[], st: WorldStore, now: number | null, policy?: Record<string, number>): FollowOn[] {
  const out: FollowOn[] = [];
  const spawn = (a: PAlert, stage: number, root: PAlert) => {
    if (a.truth.v !== "TP" || stage > 2) return;
    const c = st.closed[a.k];
    const missed = !!c && c.verdict === "FP";
    const late = now !== null && slaState(a, st, now, policy).breached && !(c && c.verdict === "TP");
    if (!missed && !late) return;
    if (isContained(root, st)) return;
    const [mitre, rule, tactic] = (NEXT[a.family] ?? NEXT.endpoint)[stage - 1];
    const e = entitiesOf(root); const host = [...e.hosts][0], user = [...e.users][0];
    const t = new Date((c ? Date.parse(a.t) + (c.closed - c.owned) : Date.parse(a.t) + slaMinutes(a.sev, policy) * 6e4) + 4 * 6e4).toISOString();
    if (now !== null && Date.parse(t) > now) return;
    const fo: FollowOn = {
      ...root, k: `FO${stage}#${root.k}`, id: 900000 + root.id * 10 + stage, rule: `${rule}${host ? ` (${host})` : user ? ` (${user})` : ""}`, sev: up(a.sev), t, ev: a.t, type: tactic,
      f: [["origin_alert", `#${root.id} ${root.rule}`], ["stage", `${stage} of 2 — ${tactic}`], ...(host ? [["host", host]] as [string, string][] : []), ...(user ? [["user", user]] as [string, string][] : []), ["datasource", "correlation"]],
      mitre: [mitre],
      truth: { ...root.truth, v: "TP", esc: true, why: `Alert #${root.id} (${root.rule}) was ${missed ? "closed as a false positive" : "not handled within its SLA"} and nothing was contained, so the attacker moved to the next stage: ${tactic.toLowerCase()}. ${root.truth.why ?? ""}`.trim(), acts: `Escalate; contain ${host ?? user ?? "the affected asset"} now; reopen alert #${root.id}. ${root.truth.acts ?? ""}`.trim() },
      origin: root.k, stage, reason: missed ? "missed" : "late",
    };
    out.push(fo); spawn(fo, stage + 1, root);
  };
  for (const a of alerts) spawn(a, 1, a);
  return out;
}

/* ---------- business impact ---------- */
export interface Impact { id: string; target: string; kind: "host" | "account" | "indicator"; penalty: number; text: string; t: number }
/** containment that no real attack justifies: complaint tickets and point penalties */
export function impacts(alerts: PAlert[], st: WorldStore, hosts: Host[] = []): Impact[] {
  const tp = alerts.filter(a => a.truth.v === "TP").map(entitiesOf);
  const hostIx = new Map(hosts.map(h => [h.name.toUpperCase(), h]));
  const out: Impact[] = [];
  for (const h of st.contained) {
    const H = h.toUpperCase(); if (tp.some(e => e.hosts.has(H))) continue;
    const meta = hostIx.get(H); const crit = meta?.criticality ?? (/^(DC|SRV|ERP|DB|SQL|FS|EXCH)/.test(H) ? "high" : "medium");
    const pen = crit === "critical" ? 15 : crit === "high" ? 10 : 5;
    out.push({ id: `IMP-H-${H}`, target: H, kind: "host", penalty: pen, t: st.containedAt?.[h] ?? 0, text: meta?.cls === "server" ? `${H} (${meta?.sub ?? "server"}, ${crit} criticality) was isolated with no confirmed attack — the service it runs went down for its users.` : `${H} was isolated with no confirmed attack — its user could not work and raised a complaint with IT.` });
  }
  for (const b of st.blocks) {
    const v = lc(b.value).replace(/^corp\\+/, "").replace(/@.*$/, "");
    if (b.kind === "account") { if (tp.some(e => e.users.has(v))) continue; out.push({ id: `IMP-A-${v}`, target: v, kind: "account", penalty: 5, t: b.t, text: `The account ${v} was disabled with no confirmed compromise — the user was locked out and the help desk escalated.` }); }
    else if (!tp.some(e => [...e.iocs].some(i => i === v || (v.length >= 6 && i.includes(v))))) out.push({ id: `IMP-I-${v}`, target: v, kind: "indicator", penalty: 3, t: b.t, text: `${b.kind} ${b.value} was blocked but no real attack used it — a business service that depends on it may break.` });
  }
  return out;
}

/* ---------- CMDB risk ---------- */
const CRIT_W: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
export function riskOf(a: PAlert, hosts: Host[]) {
  const ix = new Map(hosts.map(h => [h.name.toUpperCase(), h]));
  const hs = [...entitiesOf(a).hosts].map(h => ix.get(h)).filter(Boolean) as Host[];
  const crit = hs.map(h => h.criticality ?? "medium").sort((x, y) => (CRIT_W[y] ?? 2) - (CRIT_W[x] ?? 2))[0] ?? null;
  const score = (SEV.indexOf(a.sev) + 1) * (crit ? CRIT_W[crit] ?? 2 : 2);
  return { score, crit, host: hs[0]?.name ?? null, level: score >= 12 ? "critical" : score >= 8 ? "high" : score >= 4 ? "medium" : "low" };
}

/* ---------- ITSM tickets ---------- */
export interface Ticket { id: string; k: string; title: string; sev: string; status: "New" | "In progress" | "Escalated to L2" | "Resolved" | "Reopened"; due: number; breached: boolean; left: number; note?: string; kind: "incident" | "complaint" }
export function tickets(alerts: PAlert[], st: WorldStore, now: number, policy?: Record<string, number>, practice = false): Ticket[] {
  return alerts.filter(a => st.owned[a.k] || st.closed[a.k]).map(a => {
    const s = slaState(a, st, now, policy, practice), c = st.closed[a.k], esc = st.escalations?.[a.k];
    return { id: `INC-${a.id}`, k: a.k, title: a.rule, sev: a.sev, status: esc ? "Escalated to L2" : c ? "Resolved" : "In progress", due: s.due, breached: s.breached, left: s.left, note: esc?.note, kind: "incident" } as Ticket;
  });
}

/* ---------- contact the user ---------- */
export interface Interview { q: string; a: string }
const hash = (s: string) => { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
/** questions the analyst may ask the user, and what this user answers (from the answer key — users can be unsure) */
export function interview(a: PAlert): { who: string; qs: Interview[] } {
  const e = entitiesOf(a); const who = [...e.users][0] ?? (a.f.find(([k]) => /owner|recipient/i.test(k))?.[1] ?? "the asset owner");
  const tp = a.truth.v === "TP", pb = a.pb ?? {}, unsure = hash(a.k) % 4 === 0;
  const why = String(a.truth.why ?? "").split(/(?<=\.)\s/)[0];
  const qs: Interview[] = [];
  if (a.family === "email") {
    qs.push({ q: "Were you expecting this email?", a: tp ? (unsure ? "Not really… it looked like the usual invoices we get, so I didn't think about it." : "No. I didn't recognise the sender, but the subject looked urgent.") : `Yes — ${why || "it is a normal email for my team."}` });
    qs.push({ q: "Did you open the link or the attachment?", a: pb.opened === true ? "Yes, I clicked it before I noticed anything strange." : pb.opened === false ? "No, I didn't open anything." : tp ? "I think I opened it, but I'm not sure." : "Yes, it's from a sender we work with." });
    qs.push({ q: "Did you type your password anywhere after that?", a: tp && /cred|login|password|harvest|phish/i.test(a.rule + " " + a.type) && pb.opened !== false ? "Yes… a page asked me to sign in again, so I did." : "No." });
  } else if (a.family === "web") {
    qs.push({ q: "(App owner) Was there a planned test, deployment or scan at that time?", a: tp ? "No, nothing was planned. We don't run scans from outside." : `Yes — ${why || "that was planned work."}` });
    qs.push({ q: "(App owner) Have you seen errors or slowness on the site?", a: tp ? (unsure ? "Maybe some errors in the morning, I'll check with the team." : "Yes, there were strange 500 errors around that time.") : "No, everything looks normal." });
  } else {
    qs.push({ q: "Were you using this machine at that time?", a: tp ? (unsure ? "I was in a meeting, I'm not sure if the laptop was on." : "No, I wasn't at my desk then.") : "Yes, that was me working." });
    qs.push({ q: "Do you recognise this program or command?", a: tp ? "No, I've never seen it." : `Yes — ${why || "it is a normal tool for my job."}` });
    qs.push({ q: "Is this part of an approved change or ticket?", a: tp ? "Not that I know of." : "Yes, IT told us about it." });
  }
  return { who, qs };
}

/* ---------- realistic queue ---------- */
/** A real SOC day is mostly noise: every false positive plus an even spread of real attacks, so ~75% of the
 *  queue is benign (the default practice queue is ~73% true positives, which teaches the wrong instinct). */
/** eCIR focus queue: every Active Directory alert — the AD track (S55 to S60), the older identity shifts and the AD cases. */
const AD_SHIFTS = new Set(["S31", "S49", "S55", "S56", "S57", "S58", "S59", "S60"]);
const AD_TECH = /^T(1558|1550|1207|1649|1187|1003\.006|1003\.003|1134\.005|1484\.001|1557\.001|1482|1069\.002)/;
export const isAdAlert = (a: PAlert): boolean => AD_SHIFTS.has(a.sc) || a.mitre.some(t => AD_TECH.test(t));
export const adQueue = (alerts: PAlert[]): PAlert[] => alerts.filter(isAdAlert);

export function realisticMix(alerts: PAlert[], benignShare = 0.75): PAlert[] {
  const fp = alerts.filter(a => a.truth.v === "FP"), tp = alerts.filter(a => a.truth.v === "TP");
  const want = Math.round((fp.length * (1 - benignShare)) / benignShare);
  const step = tp.length / Math.max(1, want);
  const pick = new Set<string>(); for (let i = 0; i < want && i * step < tp.length; i++) pick.add(tp[Math.floor(i * step)].k);
  return alerts.filter(a => a.truth.v === "FP" || pick.has(a.k));
}
