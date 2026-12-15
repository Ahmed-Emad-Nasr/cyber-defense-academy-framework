/**
 * SentinelDesk learning layer (pure, unit-tested):
 *  - expertPath / replay: the pivots an experienced analyst makes for an alert, compared with what the
 *    student actually did while the case was open (searches, hosts, intel lookups, emails, sandbox, interviews);
 *  - badges and readiness levels from closed cases;
 *  - the capstone: one timed hard shift, graded, with a printable certificate;
 *  - the mistakes deck (playbook questions answered wrong, for review);
 *  - shift handover report text;
 *  - instructor shift packs (shift, speed, time limit, timed injects) and student result files.
 */
import type { PAlert, Graded, Closed } from "./model.ts";
import { pivotQuery } from "./model.ts";
import { entitiesOf } from "./world.ts";

export interface Act { t: number; k?: string; kind: string; v: string }
export interface PathStep { kind: string; label: string; hit: boolean; how?: string }
const lc = (s: unknown) => String(s ?? "").toLowerCase();

/** what an experienced analyst checks for this alert */
export function expertPath(a: PAlert): { kind: string; label: string; test: (x: Act) => boolean }[] {
  const e = entitiesOf(a); const host = [...e.hosts][0], user = [...e.users][0];
  const iocs = [...e.iocs].filter(i => i.length >= 4).slice(0, 3);
  const terms = [host, user, ...iocs].filter(Boolean).map(lc) as string[];
  const out: { kind: string; label: string; test: (x: Act) => boolean }[] = [];
  out.push({ kind: "siem", label: `Search the logs around the alert (${pivotQuery(a).slice(0, 60)}${pivotQuery(a).length > 60 ? "…" : ""})`, test: x => x.kind === "siem" && (terms.length ? terms.some(t => lc(x.v).includes(t)) : true) });
  if (host) out.push({ kind: "edr", label: `Open ${host} in Endpoint Security (process tree, network, terminal)`, test: x => x.kind === "edr" && lc(x.v) === lc(host) });
  for (const i of iocs) out.push({ kind: "ti", label: `Look up ${i} in Threat Intel`, test: x => (x.kind === "ti" || x.kind === "sandbox") && (lc(x.v).includes(i) || (lc(x.v).length >= 6 && i.includes(lc(x.v)))) });
  if (a.family === "email") out.push({ kind: "email", label: "Open the email in the gateway (headers, SPF/DKIM/DMARC, links, attachment)", test: x => x.kind === "email" });
  if (user) out.push({ kind: "interview", label: `Contact the user (${user}) or check their sign-ins`, test: x => x.kind === "interview" || x.kind === "identity" || (x.kind === "siem" && lc(x.v).includes(lc(user))) });
  return out;
}
/** the student's actions for one case: while it was the active case, from ownership to closure */
export function actsFor(k: string, acts: Act[], owned?: number, closed?: number): Act[] {
  return acts.filter(x => x.k === k && (!owned || x.t >= owned - 1000) && (!closed || x.t <= closed + 1000));
}
export function replay(a: PAlert, acts: Act[], owned?: number, closed?: number) {
  const mine = actsFor(a.k, acts, owned, closed);
  const steps: PathStep[] = expertPath(a).map(s => { const h = mine.find(s.test); return { kind: s.kind, label: s.label, hit: !!h, how: h ? `${h.kind}: ${h.v}` : undefined }; });
  const cover = steps.length ? Math.round((steps.filter(s => s.hit).length / steps.length) * 100) : 100;
  const minutes = owned && closed ? Math.max(0, Math.round((closed - owned) / 6e4)) : null;
  return { steps, mine, cover, minutes, efficiency: mine.length ? Math.round((steps.filter(s => s.hit).length / Math.max(steps.length, mine.length)) * 100) : 0 };
}

/* ---------- badges & readiness ---------- */
export interface Badge { id: string; name: string; ar: string; got: boolean; progress: string; how: string }
type CR = Closed & { graded?: Graded };
export function badges(alerts: PAlert[], closed: CR[]): { badges: Badge[]; level: { name: string; ar: string; next?: string } } {
  const by = new Map(alerts.map(a => [a.k, a]));
  const c = closed.filter(x => by.has(x.k));
  const good = (f: (a: PAlert) => boolean) => c.filter(x => f(by.get(x.k)!) && x.correct && (x.graded?.pct ?? 0) >= 70).length;
  const B = (id: string, name: string, ar: string, n: number, need: number, how: string): Badge => ({ id, name, ar, got: n >= need, progress: `${Math.min(n, need)}/${need}`, how });
  const fast = c.filter(x => x.correct && (x.closed - x.owned) / 6e4 <= 10).length;
  const missedTp = c.filter(x => by.get(x.k)!.truth.v === "TP" && x.verdict === "FP").length;
  const list = [
    B("first", "First triage", "أول تحقيق", c.length, 1, "Close your first alert"),
    B("phish", "Phishing analyst", "محلل تصيّد", good(a => a.family === "email"), 10, "10 email alerts correct with 70%+"),
    B("endpoint", "Endpoint hunter", "صياد الأجهزة", good(a => a.family === "endpoint"), 10, "10 endpoint/identity alerts correct with 70%+"),
    B("web", "Web defender", "مدافع الويب", good(a => a.family === "web"), 5, "5 web alerts correct with 70%+"),
    B("fp", "Noise filter", "فلترة الإزعاج", c.filter(x => by.get(x.k)!.truth.v === "FP" && x.correct).length, 15, "15 false positives closed correctly"),
    B("hard", "Hard cases", "الحالات الصعبة", good(a => /hard|l2|l3|senior/i.test(a.diff)), 10, "10 hard / L2-L3 alerts correct with 70%+"),
    B("speed", "Fast and right", "سريع وصح", fast, 10, "10 correct closures in under 10 minutes each"),
    B("clean", "No missed attacks", "ولا هجوم فاتك", c.length >= 20 && missedTp === 0 ? 1 : 0, 1, "20+ closed alerts and no real attack closed as false positive"),
  ];
  const acc = c.length ? c.filter(x => x.correct).length / c.length : 0;
  const level = c.length >= 60 && acc >= 0.85 && list.filter(b => b.got).length >= 6 ? { name: "SOC L2 ready", ar: "جاهز لمستوى L2" }
    : c.length >= 25 && acc >= 0.75 ? { name: "SOC L1 ready", ar: "جاهز لمستوى L1", next: "L2: 60 alerts, 85% accuracy and 6 badges" }
    : { name: "Trainee", ar: "متدرّب", next: "L1: 25 alerts with 75% accuracy" };
  return { badges: list, level };
}

/* ---------- capstone ---------- */
export const CAPSTONE_PASS = 70;
export function capstoneScore(alerts: PAlert[], closed: CR[], start: number, durMin: number, penalties = 0) {
  const pool = new Set(alerts.map(a => a.k));
  const done = closed.filter(x => pool.has(x.k) && x.closed >= start);
  const max = alerts.length * 100;
  const got = done.reduce((s, x) => s + (x.graded?.pct ?? 0) * (x.correct ? 1 : 0.4), 0);
  const missed = done.filter(x => !x.correct && alerts.find(a => a.k === x.k)?.truth.v === "TP").length;
  const late = done.filter(x => (x.closed - start) / 6e4 > durMin).length;
  const score = Math.max(0, Math.round((got / Math.max(1, max)) * 100) - missed * 5 - late * 2 - penalties);
  return { score, pass: score >= CAPSTONE_PASS, done: done.length, of: alerts.length, missed, late };
}

/* ---------- mistakes deck ---------- */
export function mistakes(alerts: PAlert[], closed: CR[]) {
  const by = new Map(alerts.map(a => [a.k, a]));
  const out: { k: string; rule: string; q: string; given?: string; answer?: string; why: string }[] = [];
  for (const x of closed) { const a = by.get(x.k); if (!a || !x.graded) continue;
    for (const s of x.graded.steps) if (s.given !== undefined && !s.ok) out.push({ k: x.k, rule: a.rule, q: s.title, given: s.given, answer: s.answer, why: String(a.truth.why ?? "") });
    if (!x.correct) out.push({ k: x.k, rule: a.rule, q: "Verdict: true or false positive?", given: x.verdict, answer: a.truth.v, why: String(a.truth.why ?? "") });
  }
  return out;
}

/* ---------- handover ---------- */
export function handover(o: { analyst: string; shift: string; now: string; open: PAlert[]; unassigned?: number; closed: { a: PAlert; c: CR }[]; escalated: { a: PAlert; note: string }[]; contained: string[]; blocks: { kind: string; value: string }[]; impacts: { text: string }[]; followOns: PAlert[] }) {
  const L: string[] = [];
  L.push(`SHIFT HANDOVER — ${o.shift}`, `Analyst: ${o.analyst} · ${o.now}`, "");
  L.push(`1. My open tickets — owned, not closed (${o.open.length})`); for (const a of o.open.slice(0, 25)) L.push(`   - [${a.sev}] #${a.id} ${a.rule} (${a.t.slice(0, 16).replace("T", " ")})`); if (!o.open.length) L.push("   none");
  if (o.unassigned !== undefined) L.push(`   Unassigned alerts still in the queue: ${o.unassigned}`);
  L.push("", `2. Escalated to L2 (${o.escalated.length})`); for (const e of o.escalated) L.push(`   - #${e.a.id} ${e.a.rule}\n     note: ${e.note.replace(/\s+/g, " ").slice(0, 400)}`); if (!o.escalated.length) L.push("   none");
  const tp = o.closed.filter(x => x.c.verdict === "TP");
  L.push("", `3. Closed as true positive (${tp.length}) · false positive (${o.closed.length - tp.length})`); for (const x of tp.slice(0, 25)) L.push(`   - #${x.a.id} ${x.a.rule}${x.a.truth.iocs.length ? " · IOCs: " + x.a.truth.iocs.slice(0, 4).join(", ") : ""}`);
  L.push("", "4. Containment in place"); L.push(`   hosts isolated: ${o.contained.join(", ") || "none"}`); L.push(`   blocks: ${o.blocks.map(b => `${b.kind}:${b.value}`).join(", ") || "none"}`);
  if (o.followOns.length) { L.push("", `5. Attacker progress (follow-on alerts: ${o.followOns.length}) — review first`); for (const f of o.followOns) L.push(`   - [${f.sev}] ${f.rule}`); }
  if (o.impacts.length) { L.push("", "6. Business impact to follow up"); for (const i of o.impacts) L.push(`   - ${i.text}`); }
  L.push("", "Next shift: start with follow-ons and escalations, then the oldest open high/critical alerts.");
  return L.join("\n");
}

/* ---------- instructor packs ---------- */
export interface Inject { at: number; kind: "call" | "outage" | "intel" | "manager"; title: string; text: string; host?: string; needsReply?: boolean }
export interface ShiftPack { format: "sentineldesk-shift-pack"; v: 1; title: string; mode: string; speed: number; minutes: number; capstone?: boolean; injects: Inject[]; by?: string }
export const INJECT_LIBRARY: Inject[] = [
  { at: 5, kind: "manager", title: "SOC manager", text: "Give me a two-line status: how many alerts are open, and is anything critical?", needsReply: true },
  { at: 12, kind: "call", title: "Call from the CEO's assistant", text: "The CEO's laptop is slow and a pop-up asked for her password. Is she safe? She is about to join a board meeting.", needsReply: true },
  { at: 18, kind: "outage", title: "EDR sensor offline", text: "The EDR console lost contact with a group of workstations for 15 minutes. Use the SIEM for process and network evidence meanwhile." },
  { at: 25, kind: "intel", title: "Threat intel bulletin", text: "A partner CERT reports a phishing campaign using invoice lures from look-alike domains this week. Check your queue for matches." },
  { at: 32, kind: "manager", title: "Escalation check", text: "Which alert would you escalate to L2 right now, and why? Reply with the alert ID and one sentence.", needsReply: true },
];
export function validatePack(x: any): ShiftPack | string {
  if (!x || x.format !== "sentineldesk-shift-pack") return "This is not a SentinelDesk shift pack file.";
  if (typeof x.mode !== "string" || !x.mode) return "The pack has no shift.";
  const minutes = Math.max(5, Math.min(480, Number(x.minutes) || 30)), speed = [1, 5, 10, 30, 120].includes(+x.speed) ? +x.speed : 10;
  const injects = (Array.isArray(x.injects) ? x.injects : []).filter((i: any) => i && typeof i.text === "string" && typeof i.title === "string").map((i: any) => ({ at: Math.max(0, Math.min(minutes, Number(i.at) || 0)), kind: ["call", "outage", "intel", "manager"].includes(i.kind) ? i.kind : "manager", title: String(i.title).slice(0, 120), text: String(i.text).slice(0, 800), host: i.host ? String(i.host).slice(0, 60) : undefined, needsReply: !!i.needsReply })).slice(0, 30);
  return { format: "sentineldesk-shift-pack", v: 1, title: String(x.title ?? "Shift").slice(0, 120), mode: x.mode, speed, minutes, capstone: !!x.capstone, injects, by: x.by ? String(x.by).slice(0, 80) : undefined };
}
/** injects due by `elapsedMin` minutes of shift time */
export function dueInjects(p: ShiftPack | undefined, elapsedMin: number) { return (p?.injects ?? []).map((x, i) => ({ ...x, id: `inj-${i}` })).filter(x => x.at <= elapsedMin); }

export interface ResultFile { format: "sentineldesk-results"; v: 1; student: string; exported: string; pack?: string; closed: number; accuracy: number; score: number; points: number; missedAttacks: number; impacts: number; followOns: number; capstone?: { score: number; pass: boolean }; replies: { title: string; text: string }[]; cases: { k: string; rule: string; verdict: string; correct: boolean; pct: number; minutes: number }[] }
export function validateResults(x: any): ResultFile | string {
  if (!x || x.format !== "sentineldesk-results" || !Array.isArray(x.cases)) return "This is not a SentinelDesk results file.";
  return { ...x, student: String(x.student ?? "Unknown").slice(0, 80) } as ResultFile;
}
