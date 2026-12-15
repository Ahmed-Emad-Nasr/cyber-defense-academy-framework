/**
 * SentinelDesk training labs and case-desk tools ported from the classic CaseDesk (Dec 15):
 *  - Learn store ("soc-learn"): Query Lab, Threat Hunts, DFIR Lab, Flashcards, Knowledge base, review flags
 *  - spaced repetition (Leitner boxes), answer checking with the classic regex "accept" lists
 *  - incident report Markdown + report-quality rubric, escalation call drill, study-plan domain progress
 *  - instructor group analytics (group filter, most-missed alerts and queries, demo class)
 * Pure functions only: the views live in src/islands/Labs.tsx and the locked instructor bundle.
 */

export const LEARN_KEY = "soc-learn";
export interface CardState { b: number; due: number }
export interface Flag { ref: string; type: string; note: string; t: number }
export interface LearnStore {
  lab: Record<string, { pass?: boolean; tries: number; hints: number; lang?: "spl" | "kql"; q?: string }>;
  hunt: Record<string, { ok: Record<string, boolean>; done?: boolean; tries: number }>;
  dfir: Record<string, { ok: Record<string, boolean>; cmds: number }>;
  cards: Record<string, Record<string, CardState>>;
  kb: Record<string, "ok" | "again">;
  flags: Flag[];
  drills: { k: string; score: number; t: number }[];
  plan: string;
  group?: string;
}
export const EMPTY_LEARN: LearnStore = { lab: {}, hunt: {}, dfir: {}, cards: {}, kb: {}, flags: [], drills: [], plan: "BTL1" };

/* ---------------------------------------------------------------- spaced repetition (Leitner boxes) */
const DAY = 86_400_000;
/** days until a card in box b comes back: 0 → today, then 1, 3, 7, 16, 35 */
export const BOX_DAYS = [0, 1, 3, 7, 16, 35];
export const dayOf = (ms: number) => Math.floor(ms / DAY);
/** grade: 1 again, 2 hard, 3 good, 4 easy */
export function review(s: CardState | undefined, grade: 1 | 2 | 3 | 4, now: number): CardState {
  const b0 = s?.b ?? 0;
  const b = grade === 1 ? 0 : grade === 2 ? Math.max(1, b0) : grade === 3 ? Math.min(5, b0 + 1) : Math.min(5, b0 + 2);
  return { b, due: dayOf(now) + (grade === 1 ? 0 : BOX_DAYS[b]) };
}
export function deckStats(ids: string[], st: Record<string, CardState> | undefined, now: number) {
  const t = dayOf(now); let due = 0, fresh = 0, known = 0;
  for (const id of ids) { const s = st?.[id]; if (!s) fresh++; else { if (s.due <= t) due++; if (s.b >= 3) known++; } }
  return { due, fresh, known, n: ids.length };
}
/** session order: due cards first (oldest due first), then up to `newMax` new cards in deck order */
export function sessionQueue(ids: string[], st: Record<string, CardState> | undefined, now: number, newMax = 15, dueMax = 40) {
  const t = dayOf(now);
  const due = ids.filter(id => st?.[id] && st[id].due <= t).sort((a, b) => st![a].due - st![b].due).slice(0, dueMax);
  return [...due, ...ids.filter(id => !st?.[id]).slice(0, newMax)];
}

/* ---------------------------------------------------------------- answer checking */
/** classic CaseDesk answers: a list of case-insensitive regexes, any one may match */
export function accepts(patterns: string[], answer: string): boolean {
  const a = String(answer ?? "").trim();
  if (!a) return false;
  return patterns.some(p => { try { return new RegExp(p, "i").test(a); } catch { return a.toLowerCase() === p.toLowerCase(); } });
}

/* ---------------------------------------------------------------- incident report + rubric */
export interface ReportInput {
  k: string; rule: string; sev: string; t: string; type: string; mitre: string[]; fields: [string, string][];
  verdict: string; correct: boolean; truth: string; note: string; artifacts: string[]; impact?: string; decider?: string;
  owned: number; closed: number; analyst: string; escalated?: string; contained: string[]; merged?: string; points: number; max: number;
}
const p2 = (n: number) => String(n).padStart(2, "0");
const fmtUTC = (ms: number | string) => { const d = new Date(ms); return isNaN(+d) ? "—" : `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())} UTC`; };
export const tokens = (v: string) => String(v).toLowerCase().split(/[\s,;|"'()<>]+/).filter(t => t.length >= 4);

export interface RubricItem { label: string; ok: boolean; tip: string }
/** the classic CaseDesk report rubric: what a senior analyst checks before accepting a write-up */
export function rubric(r: Pick<ReportInput, "note" | "fields" | "artifacts" | "verdict" | "decider" | "impact">): RubricItem[] {
  const sum = (r.note ?? "").trim(), low = sum.toLowerCase();
  const words = sum.split(/\s+/).filter(Boolean).length;
  const values = r.fields.map(f => f[1]).concat(r.artifacts);
  return [
    { label: "Summary written (40+ words)", ok: words >= 40, tip: `Now ${words} words. Say what happened, what decided it, and what you did.` },
    { label: "Summary names a deciding observable", ok: values.some(v => tokens(v).some(t => low.includes(t))), tip: "Quote the IP, host, user or hash that the verdict depends on." },
    { label: "Actions stated", ok: /isolat|reset|revok|block|disabl|purg|contain|remov|quarantin|escalat|tune|close|no action/i.test(sum), tip: "Write the actions taken or requested (isolate, reset, block, purge, tune…)." },
    { label: "Scope or impact stated", ok: !!r.impact || /no (other|further)|only (one|this)|scope|impact|affected|other (hosts|users)|spread/i.test(sum), tip: "Say whether anything else is affected, or that you checked and nothing is." },
    { label: "Time of activity given", ok: /\b\d{1,2}:\d{2}\b|\b20\d\d-\d\d-\d\d\b/.test(sum), tip: "Give the time of the key event (HH:MM UTC) so the next analyst can pivot." },
    { label: "Deciding observable chosen at close", ok: !!r.decider, tip: "Pick the single fact your verdict depends on when you close." },
    { label: "Artifacts recorded for a true positive", ok: r.verdict !== "TP" || r.artifacts.length > 0, tip: "A true positive needs at least one indicator to block or hunt." },
  ];
}
export function reportMd(r: ReportInput): string {
  const R = rubric(r), ok = R.filter(x => x.ok).length;
  const L = [
    `# Incident report · ${r.rule}`, "",
    `| Field | Value |`, `|---|---|`,
    `| Alert | ${r.k} |`, `| Severity | ${r.sev} |`, `| Type | ${r.type} |`, `| Alert time | ${fmtUTC(r.t)} |`,
    `| Analyst | ${r.analyst} |`, `| Owned → closed | ${fmtUTC(r.owned)} → ${fmtUTC(r.closed)} (${Math.max(0, Math.round((r.closed - r.owned) / 60000))} min) |`,
    `| Verdict | ${r.verdict === "TP" ? "True positive" : r.verdict === "FP" ? "False positive" : r.verdict}${r.merged ? ` (merged into ${r.merged})` : ""} |`,
    `| Impact | ${r.impact || "—"} |`, `| Deciding observable | ${r.decider || "—"} |`,
    `| ATT&CK | ${r.mitre.join(", ") || "—"} |`, `| Escalated to | ${r.escalated || "—"} |`, `| Contained | ${r.contained.join(", ") || "—"} |`,
    "", "## Summary", "", r.note.trim() || "_No summary written._",
    "", "## Indicators", "", ...(r.artifacts.length ? r.artifacts.map(a => `- \`${a}\``) : ["_None recorded._"]),
    "", "## Key alert fields", "", ...r.fields.slice(0, 12).map(([k, v]) => `- **${k}:** ${v}`),
    "", "## Review", "", `- Verdict ${r.correct ? "matches" : "does not match"} the reference (${r.points}/${r.max} points).`,
    `- Report quality: ${ok}/${R.length} checks passed.`, ...R.filter(x => !x.ok).map(x => `  - To improve: ${x.label} — ${x.tip}`),
    "", "## Reference explanation", "", r.truth,
    "", `_Generated by SentinelDesk · training data, fictional company._`,
  ];
  return L.join("\n");
}

/* ---------------------------------------------------------------- escalation call drill */
export const CALL_PARTS: [string, string, string][] = [
  ["sit", "Situation", "What is happening, on what, since when"],
  ["imp", "Impact", "What is at risk or already affected"],
  ["evi", "Evidence", "The one or two facts that prove it"],
  ["act", "Done so far", "What you already did"],
  ["ask", "Ask", "The decision or help you need now"],
];
export interface DrillResult { score: number; checks: RubricItem[] }
export function checkCall(parts: Record<string, string>, a: { fields: [string, string][]; iocs: string[]; host?: string }, secondsLeft: number): DrillResult {
  const val = (k: string) => String(parts[k] ?? "").trim();
  const all = CALL_PARTS.map(p => val(p[0])).join(" ").toLowerCase();
  const facts = a.iocs.concat(a.fields.map(f => f[1])).filter(Boolean);
  const checks: RubricItem[] = [
    { label: "Every part filled", ok: CALL_PARTS.every(p => val(p[0]).length >= 3), tip: "Say all five parts — the L2 analyst needs each one." },
    { label: "Short (each part under 25 words)", ok: CALL_PARTS.every(p => val(p[0]).split(/\s+/).filter(Boolean).length <= 25), tip: "One sentence per part. Long calls lose the listener." },
    { label: "Evidence quotes a real observable", ok: facts.some(f => tokens(f).some(t => val("evi").toLowerCase().includes(t))), tip: "Name the IP, host, user, hash or domain from the alert." },
    { label: "Impact names an asset or user", ok: (a.host ? val("imp").toLowerCase().includes(a.host.toLowerCase().split(/[.\s]/)[0]) : false) || /user|host|server|account|mailbox|laptop|workstation|dc|data|payroll|finance/i.test(val("imp")), tip: "Say who or what is affected." },
    { label: "Ask is a clear request", ok: /\b(approve|isolat|reset|disable|block|take over|join|confirm|decide|need|can you|please|escalat|authori[sz]e)/i.test(val("ask")), tip: "End with what you need: approve isolation, take the case, call the user…" },
    { label: "Finished inside 60 seconds", ok: secondsLeft > 0, tip: "Practise until the whole call fits in a minute." },
    { label: "No guessing language", ok: !/\b(maybe|i think|probably|not sure|kind of)\b/.test(all), tip: "State facts; say 'unknown yet' instead of guessing." },
  ];
  return { score: Math.round((checks.filter(c => c.ok).length / checks.length) * 100), checks };
}

/* ---------------------------------------------------------------- study plan */
export interface DomainMap { cats?: string[]; q?: string[]; h?: string[]; d?: string[]; decks?: string[]; mock?: boolean }
export function domainProgress(m: DomainMap, L: LearnStore, ctx: { dfirQ: (id: string) => number; deckIds: (k: string) => string[]; catDone?: (cats: string[]) => [number, number]; now: number }) {
  const parts: [number, number, string][] = [];
  if (m.cats && ctx.catDone) { const [a, b] = ctx.catDone(m.cats); if (b) parts.push([a, b, "alerts"]); }
  if (m.q) parts.push([m.q.filter(x => L.lab[x]?.pass).length, m.q.length, "queries"]);
  if (m.h) parts.push([m.h.filter(x => L.hunt[x]?.done).length, m.h.length, "hunts"]);
  if (m.d) { let a = 0, b = 0; for (const x of m.d) { b += ctx.dfirQ(x); a += Object.values(L.dfir[x]?.ok ?? {}).filter(Boolean).length; } parts.push([a, b, "lab answers"]); }
  if (m.decks) { let a = 0, b = 0; for (const k of m.decks) { const s = deckStats(ctx.deckIds(k), L.cards[k], ctx.now); a += s.known; b += s.n; } parts.push([a, b, "cards known"]); }
  const pct = parts.length ? Math.round((100 * parts.reduce((x, p) => x + (p[1] ? p[0] / p[1] : 0), 0)) / parts.length) : 0;
  return { pct, parts };
}

/* ---------------------------------------------------------------- results + instructor analytics */
export interface LabResults { query: { pass: string[]; fail: string[] }; hunts: string[]; dfir: number; cardsKnown: number; kbOk: number; drills: number }
export function labResults(L: LearnStore, now: number, deckIds: (k: string) => string[]): LabResults {
  return {
    query: { pass: Object.keys(L.lab).filter(k => L.lab[k].pass), fail: Object.keys(L.lab).filter(k => !L.lab[k].pass && L.lab[k].tries > 0) },
    hunts: Object.keys(L.hunt).filter(k => L.hunt[k].done),
    dfir: Object.values(L.dfir).reduce((n, d) => n + Object.values(d.ok).filter(Boolean).length, 0),
    cardsKnown: Object.keys(L.cards).reduce((n, k) => n + deckStats(deckIds(k), L.cards[k], now).known, 0),
    kbOk: Object.values(L.kb).filter(v => v === "ok").length,
    drills: L.drills.length,
  };
}
export interface GroupRow { student: string; group?: string; closed: number; accuracy: number; score: number; points: number; missedAttacks: number; impacts: number; capstone?: { score: number; pass: boolean }; cases: { k: string; rule: string; correct: boolean }[]; labs?: LabResults; demo?: boolean }
/** alerts the group gets wrong most often, and the query-lab challenges most failed */
export function groupWeakSpots(rows: GroupRow[]) {
  const miss = new Map<string, { rule: string; n: number; of: number }>();
  for (const r of rows) for (const c of r.cases) { const m = miss.get(c.k) ?? { rule: c.rule, n: 0, of: 0 }; m.of++; if (!c.correct) m.n++; miss.set(c.k, m); }
  const alerts = [...miss.entries()].filter(([, m]) => m.n > 0).sort((a, b) => b[1].n - a[1].n || b[1].of - a[1].of).slice(0, 8).map(([k, m]) => ({ k, ...m }));
  const qm = new Map<string, number>();
  for (const r of rows) for (const q of r.labs?.query.fail ?? []) qm.set(q, (qm.get(q) ?? 0) + 1);
  const queries = [...qm.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  return { alerts, queries };
}
/** a deterministic fictional class so the instructor page can be tried before a real group exists */
export function demoClass(alerts: { k: string; rule: string; truth: { v: string } }[], seed = 7): GroupRow[] {
  let x = seed; const rnd = () => { x = (x * 1103515245 + 12345) % 2147483648; return x / 2147483648; };
  const names = ["Demo · Salma A.", "Demo · Omar K.", "Demo · Nour H.", "Demo · Youssef M.", "Demo · Mariam S.", "Demo · Karim T."];
  const pick = alerts.slice(0, 40);
  return names.map((student, i) => {
    const skill = 0.55 + rnd() * 0.4;
    const cases = pick.filter(() => rnd() < 0.6).map(a => ({ k: a.k, rule: a.rule, correct: rnd() < skill * (a.truth.v === "TP" ? 0.9 : 1) }));
    const ok = cases.filter(c => c.correct).length;
    return { student, group: i % 2 ? "Group B" : "Group A", closed: cases.length, accuracy: cases.length ? Math.round((100 * ok) / cases.length) : 0, score: Math.round(skill * 100), points: ok * 10, missedAttacks: cases.filter(c => !c.correct).length >> 1, impacts: rnd() < 0.3 ? 1 : 0, cases, demo: true,
      labs: { query: { pass: ["Q01", "Q02", "Q03"].filter(() => rnd() < skill), fail: ["Q07", "Q11", "Q14"].filter(() => rnd() > skill) }, hunts: ["H01"].filter(() => rnd() < skill), dfir: Math.round(skill * 12), cardsKnown: Math.round(skill * 60), kbOk: Math.round(skill * 40), drills: Math.round(rnd() * 4) } };
  });
}

/* ---------------------------------------------------------------- one-time import of classic CaseDesk progress */
/** classic keys: soc-lab, soc-hunt, soc-dfir, soc-cards (due = local-midnight ms), soc-review (flags) */
export function fromClassic(get: (k: string) => any): LearnStore {
  const L: LearnStore = { ...EMPTY_LEARN, lab: {}, hunt: {}, dfir: {}, cards: {}, kb: {}, flags: [], drills: [] };
  const lab = get("soc-lab") ?? {}, hunt = get("soc-hunt") ?? {}, dfir = get("soc-dfir") ?? {}, cards = get("soc-cards") ?? {}, rev = get("soc-review");
  for (const [k, v] of Object.entries<any>(lab)) if (/^Q\d+$/.test(k) && v && typeof v === "object") L.lab[k] = { pass: !!v.pass, tries: +v.tries || 0, hints: +v.h || 0, q: typeof v.q === "string" ? v.q : undefined };
  for (const [k, v] of Object.entries<any>(hunt)) if (v && typeof v === "object") L.hunt[k] = { ok: { ...(v.ok ?? {}) }, done: !!v.done, tries: +v.tries || 0 };
  for (const [k, v] of Object.entries<any>(dfir)) if (v && typeof v === "object") L.dfir[k] = { ok: { ...(v.ok ?? {}) }, cmds: 0 };
  for (const [d, m] of Object.entries<any>(cards)) if (m && typeof m === "object") { L.cards[d] = {}; for (const [id, c] of Object.entries<any>(m)) if (c && typeof c.b === "number") L.cards[d][id] = { b: Math.max(0, Math.min(5, c.b)), due: dayOf(+c.due || 0) }; }
  if (Array.isArray(rev)) L.flags = rev.filter((r: any) => r && r.ref && r.note).slice(-500).map((r: any) => ({ ref: String(r.ref), type: String(r.type ?? "Idea"), note: String(r.note).slice(0, 1000), t: +r.t || 0 }));
  return L;
}

/** accept SentinelDesk results (v1, v2 with group + labs) and the classic CaseDesk "casedesk-results" files */
export function toRow(x: any): GroupRow | string {
  if (x?.format === "sentineldesk-results" && Array.isArray(x.cases)) return {
    student: String(x.student ?? "Unknown").slice(0, 80), group: x.group ? String(x.group).slice(0, 60) : undefined, closed: +x.closed || 0, accuracy: +x.accuracy || 0, score: +x.score || 0, points: +x.points || 0,
    missedAttacks: +x.missedAttacks || 0, impacts: +x.impacts || 0, capstone: x.capstone, cases: x.cases.map((c: any) => ({ k: String(c.k), rule: String(c.rule ?? c.k), correct: !!c.correct })), labs: x.labs,
  };
  if (x?.kind === "casedesk-results" && x.name) {
    const al = Object.entries(x.sim?.alerts ?? {}) as [string, any][];
    const ok = al.filter(([, a]) => a.cls).length;
    return { student: String(x.name).slice(0, 80), group: x.group || undefined, closed: al.length + (x.cases?.done ?? 0), accuracy: al.length ? Math.round((100 * ok) / al.length) : x.cases?.done ? Math.round((100 * x.cases.ok) / x.cases.done) : 0,
      score: 0, points: Object.values(x.sim?.best ?? {}).reduce((n: number, b: any) => n + (b.pts ?? 0), 0) as number, missedAttacks: al.filter(([, a]) => !a.cls).length, impacts: 0, cases: al.map(([id, a]) => ({ k: "classic:" + id, rule: "Classic simulator alert " + id, correct: !!a.cls })),
      labs: { query: { pass: x.lab?.pass ?? [], fail: x.lab?.fail ?? [] }, hunts: x.hunts?.done ?? [], dfir: x.dfir?.a ?? 0, cardsKnown: 0, kbOk: 0, drills: 0 } };
  }
  return "not a SentinelDesk or CaseDesk results file";
}
