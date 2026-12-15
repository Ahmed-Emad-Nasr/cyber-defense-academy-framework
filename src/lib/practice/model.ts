/**
 * SOC Practice (Phase 10b) — the alert-queue workflow: take ownership, work the case playbook, close with a verdict.
 * Pure functions only: the playbook for an alert, its answer key (authored in the scenario DSL or derived from the
 * alert's own fields), grading, points and the shift metrics. The island and the unit tests both call these.
 */
export type Family = "email" | "web" | "endpoint";
export interface PAlert {
  k: string; sc: string; id: number; rule: string; sev: string; type: string; t: string; ev?: string | null;
  f: [string, string][]; mitre: string[]; role: string; diff: string; l1?: string; mail?: string;
  pb?: Record<string, any>; family: Family;
  truth: { v: "TP" | "FP"; vc?: string; esc?: boolean; iocs: string[]; ents: string[]; why: string; acts?: string; ar?: string; hint?: string; check?: string; kind?: string };
}
export interface Step { id: string; title: string; help: string; kind: "choice" | "iocs" | "note"; options?: string[]; answer?: string | string[]; why?: string }

export const INDICATORS = ["Known malicious hash or tool", "Suspicious process or command line", "Unexpected file or persistence change", "Unusual outbound traffic", "Exploit / vulnerability pattern", "Other"];
export const ATTACK_TYPES = ["SQL injection", "Cross-site scripting", "Command injection", "Path traversal / LFI", "Deserialisation / RCE", "Malicious file upload", "Authentication bypass", "Brute force", "Not an attack", "Other"];
export const VERDICTS: Record<string, string> = { TP: "True positive", TPA: "True positive — attempt that failed", TPC: "True positive — already contained", BTP: "Benign true positive (expected or authorised)", POL: "Policy violation", FP: "False positive", DUP: "Duplicate of another alert", GAP: "Detection gap (missed by the controls)" };
export const DIRECTIONS = ["Internet → Company", "Company → Internet", "Company → Company", "Internet → Internet"];
const YN = ["Yes", "No"];

export function familyOf(type: string, pb?: Record<string, any>): Family {
  if (pb?.family) return pb.family;
  if (/phish|email|spam|bec|mail/i.test(type)) return "email";
  if (/web|sql|xss|injection|waf|http/i.test(type)) return "web";
  return "endpoint";
}

const PRIV = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|fd|fe80)/i;
const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)$/i;
export const fieldOf = (a: Pick<PAlert, "f">, ...names: RegExp[]) => { for (const n of names) { const x = a.f.find(([k]) => n.test(k)); if (x && x[1] !== "") return x[1]; } return undefined; };

/** traffic direction from the alert's source/destination fields (undefined when the fields are absent) */
export function direction(a: Pick<PAlert, "f">): string | undefined {
  const s = fieldOf(a, /^(source[_ ]?ip|src[_ ]?ip|source[_ ]?address|clientip|ip[_ ]?address)$/i), d = fieldOf(a, /^(destination[_ ]?ip|dest[_ ]?ip|dst[_ ]?ip|destination[_ ]?address)$/i);
  if (!s || !IP.test(s.split(":443")[0])) return undefined;
  const si = PRIV.test(s), di = d && IP.test(d) ? PRIV.test(d) : true;
  return si && di ? "Company → Company" : si ? "Company → Internet" : di ? "Internet → Company" : "Internet → Internet";
}
/** did a security control stop it? from device_action / action / result fields */
export function blockedOf(a: Pick<PAlert, "f">): boolean | undefined {
  const v = fieldOf(a, /^device[_ ]?action$/i, /^action$/i, /^result$/i, /^deliveryaction$/i);
  if (!v) return undefined;
  if (/block|quarantin|denied|deny|prevent|clean|removed|drop/i.test(v)) return true;
  if (/allow|permit|deliver|detected|audit/i.test(v)) return false;
  return undefined;
}
const yn = (b: boolean | undefined) => (b === undefined ? undefined : b ? "Yes" : "No");

/** the playbook for one alert: only steps with a known answer are graded; the rest are left out */
export function playbook(a: PAlert): Step[] {
  const pb = a.pb ?? {}, T = a.truth, mal = T.v === "TP" ? "Malicious" : "Non-malicious";
  const S: Step[] = [];
  const add = (s: Step) => { if (s.kind !== "choice" || s.answer !== undefined) S.push(s); };
  if (a.family === "email") {
    add({ id: "parse", title: "Parse the email", help: "Open the message in the Email Gateway: sender, SMTP address, recipient, subject, time. Does it contain a link or an attachment?", kind: "choice", options: ["Link", "Attachment", "Both", "Neither"], answer: pb.hasLink === undefined && pb.hasAttach === undefined ? undefined : pb.hasLink && pb.hasAttach ? "Both" : pb.hasLink ? "Link" : pb.hasAttach ? "Attachment" : "Neither" });
    add({ id: "analyse", title: "Analyse the link or attachment", help: "Check reputation in Threat Intel, detonate attachments in the Sandbox, read the authentication results.", kind: "choice", options: ["Malicious", "Non-malicious"], answer: mal });
    add({ id: "delivered", title: "Was the email delivered to the user?", help: "Email Gateway → action (Delivered / Blocked / Quarantined).", kind: "choice", options: YN, answer: yn(pb.delivered ?? (blockedOf(a) === undefined ? undefined : !blockedOf(a))) });
    add({ id: "opened", title: "Did the user open the link or run the attachment?", help: "Proxy (Log Search) for the URL from the user's host; EDR process list for the attachment.", kind: "choice", options: YN, answer: yn(pb.opened) });
  } else if (a.family === "web") {
    add({ id: "malicious", title: "Is the traffic malicious?", help: "Read the request: method, URL, payload size, user agent, referer.", kind: "choice", options: ["Malicious", "Non-malicious"], answer: mal });
    add({ id: "attack", title: "What is the attack type?", help: "Name the technique the request uses.", kind: "choice", options: ATTACK_TYPES, answer: pb.attackType });
    add({ id: "planned", title: "Is it a planned test?", help: "Check the notes and change records for an approved scan or penetration test.", kind: "choice", options: YN, answer: yn(pb.planned ?? (T.kind ? T.kind === "authorised" : undefined)) });
    add({ id: "direction", title: "What is the direction of the traffic?", help: "Compare the source and destination addresses with the company ranges.", kind: "choice", options: DIRECTIONS, answer: pb.dir ?? direction(a) });
    add({ id: "success", title: "Was the attack successful?", help: "Look at what the server did next: status codes, files written, child processes.", kind: "choice", options: YN, answer: yn(pb.success) });
  } else {
    add({ id: "indicator", title: "Define the threat indicator", help: "What made this alert fire?", kind: "choice", options: INDICATORS, answer: pb.indicator });
    add({ id: "blocked", title: "Did a security control stop it (blocked or quarantined)?", help: "Device action in the alert, antivirus events in Log Search.", kind: "choice", options: YN, answer: yn(pb.blocked ?? blockedOf(a)) });
    add({ id: "analyse", title: "Analyse the file or process", help: "Hash in Threat Intel, behaviour in the Sandbox, parent and children in the EDR.", kind: "choice", options: ["Malicious", "Non-malicious"], answer: mal });
    add({ id: "c2", title: "Did the host talk to attacker infrastructure (C2 or remote access)?", help: "EDR Network Action and Browser History; firewall, proxy and DNS in Log Search.", kind: "choice", options: YN, answer: yn(pb.c2) });
  }
  if (T.vc && VERDICTS[T.vc]) add({ id: "classify", title: "Classify the alert precisely", help: "Pick the exact outcome — the same classification CaseDesk uses.", kind: "choice", options: Object.values(VERDICTS), answer: VERDICTS[T.vc] });
  add({ id: "escalate", title: "Does this need Tier 2 escalation?", help: "Escalate when the threat succeeded or is still active; contained or harmless alerts are closed at Tier 1.", kind: "choice", options: YN, answer: yn(T.esc) });
  S.push({ id: "artifacts", title: "Add artifacts", help: "Indicators to block or hunt (IPs, domains, hashes, file names, accounts) — one per line.", kind: "iocs", answer: T.iocs });
  S.push({ id: "note", title: "Analyst note", help: "Write what happened, the evidence, and what you did or recommend.", kind: "note" });
  return S;
}

const norm = (s: string) => String(s).trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\[\.\]/g, ".").replace(/\/$/, "");
/** fraction of the expected artifacts the learner listed (substring match both ways, defanging undone) */
export function artifactScore(expected: string[], given: string[]) {
  if (!expected.length) return { hit: [] as string[], miss: [] as string[], extra: given.filter(Boolean), ratio: given.filter(Boolean).length ? 0.5 : 1 };
  const g = given.map(norm).filter(Boolean);
  const hit = expected.filter(e => g.some(x => x === norm(e) || (norm(e).length >= 6 && (x.includes(norm(e)) || norm(e).includes(x) && x.length >= 6))));
  return { hit, miss: expected.filter(e => !hit.includes(e)), extra: g.filter(x => !expected.some(e => x.includes(norm(e)) || norm(e).includes(x))), ratio: hit.length / expected.length };
}

export const POINTS = { step: 5, verdict: 20, artifacts: 10 } as const;
export interface Answers { [stepId: string]: string | string[] }
export interface Graded { verdictOk: boolean; steps: { id: string; title: string; given?: string; answer?: string; ok: boolean }[]; artifacts: ReturnType<typeof artifactScore>; points: number; max: number; pct: number }

export function grade(a: PAlert, ans: Answers, verdict: "TP" | "FP"): Graded {
  const steps = playbook(a).filter(s => s.kind === "choice").map(s => ({ id: s.id, title: s.title, given: ans[s.id] as string | undefined, answer: s.answer as string, ok: ans[s.id] === s.answer }));
  const arts = artifactScore(a.truth.iocs, String(ans.artifacts ?? "").split(/[\n,;]+/).map(x => x.trim()));
  const verdictOk = verdict === a.truth.v;
  const max = steps.length * POINTS.step + POINTS.verdict + POINTS.artifacts;
  const points = Math.max(0, steps.filter(s => s.ok).length * POINTS.step - steps.filter(s => s.given !== undefined && !s.ok).length * 2 + (verdictOk ? POINTS.verdict : -POINTS.verdict / 2) + Math.round(arts.ratio * POINTS.artifacts));
  return { verdictOk, steps, artifacts: arts, points, max, pct: Math.round((points / max) * 100) };
}

/** shift metrics for the dashboard and case reports */
export interface Closed { k: string; owned: number; closed: number; verdict: "TP" | "FP"; points: number; correct: boolean }
export function shiftMetrics(alerts: PAlert[], closed: Closed[]) {
  const by = new Map(alerts.map(a => [a.k, a]));
  const c = closed.filter(x => by.has(x.k));
  const mean = (xs: number[]) => (xs.length ? Math.round(xs.reduce((s, x) => s + x, 0) / xs.length) : 0);
  const dwell = c.map(x => by.get(x.k)!).filter(a => a.ev).map(a => (Date.parse(a.t) - Date.parse(a.ev!)) / 6e4);
  const high = c.filter(x => /HIGH|CRITICAL/.test(by.get(x.k)!.sev)).length;
  return {
    total: alerts.length, closed: c.length, tp: c.filter(x => x.verdict === "TP").length, fp: c.filter(x => x.verdict === "FP").length,
    correct: c.filter(x => x.correct).length, highPct: c.length ? Math.round((high / c.length) * 100) : 0,
    mttr: mean(c.map(x => (x.closed - x.owned) / 6e4)), dwell: mean(dwell), points: c.reduce((s, x) => s + x.points, 0),
    bySev: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(s => [s, alerts.filter(a => a.sev === s).length] as [string, number]),
  };
}

/** a starter SPL query for an alert, built from its own fields (used by "Investigate in Log Search") */
export function pivotQuery(a: PAlert): string {
  const host = fieldOf(a, /^host(name)?$/i, /^computer$/i), ip = fieldOf(a, /^(source[_ ]?ip|src[_ ]?ip|smtp[_ ]?address|clientip)$/i), user = fieldOf(a, /^(user|destination[_ ]address|process[_ ]user)$/i);
  const v = host ?? ip ?? user;
  return v ? `index=* "${v.replace(/^CORP\\\\?/i, "")}"` : "index=*";
}
