/** @jsxImportSource preact */
/**
 * SOC Practice console (Phase 10b) — a full analyst workstation in one page, modelled on how hosted SOC-training
 * platforms work (alert queue → ownership → case playbook → verdict, with a SIEM, EDR, email gateway, threat intel
 * and sandbox beside it), plus a live-shift mode with a dashboard and case reports. Generic product profile: no
 * vendor names, logos or exact interfaces. All data is the platform's own fictional company; everything runs offline.
 * Learner state lives in localStorage ("soc-practice"); ownership, closures and containment are mirrored to
 * "soc-actions" so the SOC dashboards see them.
 */
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { QE } from "../lib/query-engine/index.ts";
import { decodeRow } from "../lib/logs/rows.ts";
import { scoreSummary } from "../lib/summary/score.ts";
import { realisticMix, adQueue, followOns, impacts, riskOf, tickets as ticketsOf, interview, entitiesOf, slaState, type FollowOn } from "../lib/practice/world.ts";
import { MyData, Tickets, Identity, Network, Incident, InjectInbox, ContactUser, Escalate, TuneRule, Replay, ProgressExtras, Certificate, ArHelp, outageActive } from "./SentinelWorld.tsx";
import { AssetInventory, AdsLibrary, RiskRegister } from "./Workspace.tsx";
import { QueryLab, Hunts, DfirLab, Flashcards, KnowledgeBase, StudyPlan, StartHere, FlagDialog, ReportDialog, CallDrill, useCoach, coachUsed } from "./Labs.tsx";
import { rubric } from "../lib/practice/labs.ts";
import { InstructorGate, ClassShift } from "./InstructorGate.tsx";
import { OPS, GROUPS, MESSAGE, opInfo, problem, toSPL, type Filter, type Op } from "../lib/practice/filters.ts";
import { playbook, grade, shiftMetrics, skillReport, pivotQuery, fieldOf, type PAlert, type Answers, type Graded, type Closed } from "../lib/practice/model.ts";

const w = window as any;
export const PRACTICE_KEY = "soc-practice";
/* views whose own content starts with an h2 or a table: give them a page title for screen readers */
const NO_H1 = new Set(["monitoring", "email", "ti", "sandbox", "reports"]);
type View = "dashboard" | "monitoring" | "logs" | "cases" | "case" | "endpoint" | "ti" | "email" | "sandbox" | "reports" | "docs" | "soar" | "firewall" | "progress" | "tickets" | "identity" | "network" | "incident" | "instructor" | "certificate" | "assets" | "ads" | "risks" | "data" | "start" | "lab" | "hunt" | "dfir" | "cards" | "kb" | "plan" | "class";
interface CaseRec extends Closed { answers: Answers; note: string; graded: Graded; impact?: string; decider?: string; merged?: string; sum?: { total: number; max: number; completeness: number; accuracy: number | null; brevity: number; missing: string[] } }
interface Block { id: string; kind: "ip" | "domain" | "url" | "hash" | "sender" | "account"; value: string; t: number; src: string; alert?: string }
interface Run { id: string; pb: string; alert: string; t: number; status: "waiting approval" | "completed" | "rolled back"; acts: Block[]; log: string[] }
export interface Act { t: number; k?: string; kind: "siem" | "edr" | "ti" | "email" | "sandbox" | "interview" | "network" | "identity"; v: string }
interface Store {
  owned: Record<string, number>; answers: Record<string, Answers>; closed: Record<string, CaseRec>; deleted: string[]; contained: string[]; mode: string; shiftStart?: number; speed: number; history: string[]; blocks: Block[]; runs: Run[];
  /* living company (Dec 15) */
  containedAt: Record<string, number>; escalations: Record<string, { note: string; t: number }>; asked: Record<string, number[]>; activity: Act[]; active?: string;
  ir: Record<string, { t: number; checks: Record<string, boolean>; msg?: string }>; tune: Record<string, string>; lang: "en" | "ar"; seenFo: string[];
  capstone?: { scen: string; start: number; done?: number; score?: number; name?: string }; pack?: any; injAck: string[];
}
const EMPTY: Store = { owned: {}, answers: {}, closed: {}, deleted: [], contained: [], mode: "all", speed: 10, history: [], blocks: [], runs: [], containedAt: {}, escalations: {}, asked: {}, activity: [], ir: {}, tune: {}, lang: "en", seenFo: [], injAck: [] };
/* a value that no longer parses is quarantined by the storage guard before the next save can overwrite it */
const load = (): Store => { try { const g = (window as any).CDA_STORAGE; return { ...EMPTY, ...(g ? g.readJSON(PRACTICE_KEY, {}) : JSON.parse(localStorage.getItem(PRACTICE_KEY) || "{}")) }; } catch { return { ...EMPTY }; } };
const me = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "Analyst"; } catch { return "Analyst"; } };
function mirror(kind: string, target: string, extra: Record<string, unknown> = {}) {
  try { const a = JSON.parse(localStorage.getItem("soc-actions") || "[]"); a.push({ id: `px-${Date.now()}-${a.length}`, t: Date.now(), by: me(), kind, target, fx: "practice", ...extra }); localStorage.setItem("soc-actions", JSON.stringify(a)); } catch { /* storage full or blocked: practice state still works */ }
}

/* ------------------------------------------------------------------ helpers */
const SEVC: Record<string, string> = { LOW: "#46d69a", MEDIUM: "#ffd04a", HIGH: "#ff9142", CRITICAL: "#ff5468" };
const sevName = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();
const pad = (n: number) => String(n).padStart(2, "0");
const fmt = (iso: string) => { const d = new Date(iso); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; };
const fmtSplunk = (sec: number) => { const d = new Date(sec * 1000); const h = d.getUTCHours(); return `${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}/${String(d.getUTCFullYear()).slice(2)}\n${pad(h % 12 || 12)}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.000 ${h < 12 ? "AM" : "PM"}`; };
const label = (k: string) => k.replace(/_/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/\b\w/g, c => c.toUpperCase());
const tsec = (r: any) => Date.parse(String(r.TimeGenerated).replace(" ", "T") + (/Z$|[+-]\d\d:?\d\d$/.test(String(r.TimeGenerated)) ? "" : "Z")) / 1000;
const base = (p: unknown) => String(p ?? "").split(/[\\/]/).pop() || "";
const pidOf = (s: string) => { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 9973; return 1000 + h; };
const go = (v: string) => { location.hash = v; };
const Ico = ({ d }: { d: string }) => <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={d} /></svg>;
const I = {
  flag: "M5 21V4m0 0h11l-2 4 2 4H5", hunt: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zm9 16-4.3-4.3M11 8v6M8 11h6", term: "M4 5h16v14H4zM7 9l3 3-3 3m5 0h5", cards: "M7 4h12v14H7zM4 7v13h12",
  dash: "M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 9h8V3h-8z", soar: "M5 4h14v16H5zM9 8h6M9 12h6M9 16h3", fw: "M3 4h18v16H3zM3 9h18M3 15h18M9 4v5M15 9v6M9 15v5", train: "M4 4h10a4 4 0 014 4v12H8a4 4 0 01-4-4z", mon: "M3 5h18v11H3zM8 21h8M12 16v5", logs: "M4 6h16M4 12h16M4 18h10", cases: "M9 3h6v3H9zM6 5h12v16H6z", edr: "M3 7h18v10H3zM7 11h2M15 11h2",
  ti: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z", mail: "M3 6h18v12H3zM3 7l9 6 9-6", box: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5", rep: "M4 20V10M10 20V4M16 20v-7M22 20H2", prog: "M3 17l6-6 4 4 8-8M15 7h6v6", tk: "M4 5h16v4a2 2 0 000 4v4H4v-4a2 2 0 000-4zM10 5v14", idn: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21a8 8 0 0116 0", net: "M12 3v6M12 15v6M3 12h6M15 12h6M12 9a3 3 0 110 6 3 3 0 010-6", ir: "M12 3l9 16H3zM12 10v4M12 17v.5", ins: "M3 7l9-4 9 4-9 4zM7 9v5c0 2 10 2 10 0V9", inv: "M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01", ads: "M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h5", rsk: "M4 20h16M6 16l4-5 3 3 5-7", dat: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3", doc: "M6 3h9l3 3v15H6zM9 9h6M9 13h6M9 17h4",
  own: "M15 19a6 6 0 00-12 0M9 11a4 4 0 100-8 4 4 0 000 8zM19 8v6M16 11h6", chev: "M6 9l6 6 6-6", case: "M4 7h16v13H4zM9 7V4h6v3", back: "M15 18l-6-6 6-6",
};

/* --------------------------------------------------------------- estate access */
interface Row { sc: string; table: string; r: Record<string, any>; t: number }
function useEstates(need: boolean) {
  const [ok, setOk] = useState(!!w.CDA_DET_DATA);
  useEffect(() => {
    if (!need || ok) return;
    const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + "assets/data/detection-estates.js"; s.onload = () => setOk(true); document.head.appendChild(s);
  }, [need]);
  return ok ? w.CDA_DET_DATA : null;
}
function useScript(file: string, key: string, need: boolean) {
  const [ok, setOk] = useState(!!w[key]);
  useEffect(() => { if (!need || ok) return; const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + file; s.onload = () => setOk(true); document.head.appendChild(s); }, [need]);
  return ok ? w[key] : null;
}
/** Phase 4 case summary (who, where, impact, evidence, next steps, related) — same generated data CaseDesk showed */
function Summary({ a }: { a: PAlert }) {
  const S = useScript("assets/data/summaries.js", "CDA_SUMMARIES", true), E = useScript("assets/data/entity-index.js", "CDA_ENTITIES", true);
  const sm = S ? ((a as any).cd ? S.cases[(a as any).cd] : S.sims[a.k]) : null;
  if (!sm) return null;
  const link = (x: any[]) => { const t = E?.e?.[x[0]]?.[0]; return t ? <a href={(w.CDA_ROOT ?? "") + `entity/${t}/${x[0]}.html`}>{x[1]}</a> : <b>{x[1]}</b>; };
  return (
    <details class="px-panel" open><summary><b>Case summary</b> <span class="px-sub">generated from the company model</span></summary>
      <p class="px-sub">{sm.h}</p>
      <dl class="px-dl">
        {sm.who?.length > 0 && <><dt>Who</dt><dd>{sm.who.map((x: any[]) => <div>{link(x)} <span class="px-sub">{x[2]}</span></div>)}</dd></>}
        {sm.where?.length > 0 && <><dt>Where</dt><dd>{sm.where.map((x: any[]) => <div>{link(x)} <span class="px-sub">{x[2]}</span></div>)}</dd></>}
        {sm.impact?.services?.length > 0 && <><dt>Business impact</dt><dd>{sm.impact.services.map((x: any[]) => <div>{link(x)} <span class="px-sub">{x[2]}</span></div>)}{sm.impact.data && <div>Data: {sm.impact.data}</div>}</dd></>}
        {sm.ev?.have?.length > 0 && <><dt>Evidence available</dt><dd><ul>{sm.ev.have.map((x: string) => <li>{x}</li>)}</ul>{sm.ev.miss?.length > 0 && <p class="warn">Missing: {sm.ev.miss.join(" · ")}</p>}</dd></>}
        {sm.act?.length > 0 && <><dt>Next steps</dt><dd><ol>{sm.act.map((x: string) => <li>{x}</li>)}</ol></dd></>}
        {sm.pb && <><dt>Playbook</dt><dd>{sm.pb}</dd></>}
        {sm.sla && <><dt>SLA</dt><dd>{typeof sm.sla === "string" ? sm.sla : <>{sm.sla.minutes ? <b>{sm.sla.minutes >= 60 ? `${sm.sla.minutes / 60} h` : `${sm.sla.minutes} min`}</b> : null} {sm.sla.basis ?? ""}{sm.sla.shift ? <span class="px-sub"> · {sm.sla.shift}</span> : null}{Array.isArray(sm.sla.lead) && sm.sla.lead[1] ? <span class="px-sub"> · shift lead {sm.sla.lead[1]}</span> : null}</>}</dd></>}
        {sm.rel?.records?.length > 0 && <><dt>Related</dt><dd>{sm.rel.records.slice(0, 5).map((x: any[]) => <div>{link(x)} <span class="px-sub">{x[2]}</span></div>)}</dd></>}
      </dl>
    </details>
  );
}
function useCD(need: boolean) {
  const [ok, setOk] = useState(!!w.CDA_PRACTICE_CD);
  useEffect(() => { if (!need || ok) return; const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + "assets/data/practice-cd.js"; s.onload = () => setOk(true); document.head.appendChild(s); }, [need]);
  return ok ? w.CDA_PRACTICE_CD : null;
}
const isAllMode = (mode: string) => mode === "all" || mode === "mix" || mode === "ad";
const withLab = (mode: string) => isAllMode(mode) || mode.startsWith("CD-");
function rowsFor(est: any, mode: string): Row[] {
  const key = "__rows_" + mode; if (est[key]) return est[key];
  const out: Row[] = [];
  const srcs = [...est.scenarios.filter((s: any) => isAllMode(mode) || s.id === mode), ...(withLab(mode) && est.lab ? [{ id: "LAB", estate: est.lab }] : [])];
  for (const s of srcs) for (const [table, tb] of Object.entries(s.estate.tables) as [string, any][]) for (const raw of tb.rows) { const r = decodeRow(tb, raw); out.push({ sc: s.id, table, r, t: tsec(r) }); }
  out.sort((a, b) => b.t - a.t); est[key] = out; return out;
}
function mergedEstate(est: any, mode: string, cd: any) {
  const key = "__est_" + mode + (cd ? "_cd" : ""); if (est[key]) return est[key];
  const tables: Record<string, any> = {};
  const srcs = [...est.scenarios.filter((s: any) => isAllMode(mode) || s.id === mode), ...(withLab(mode) && est.lab ? [{ id: "LAB", estate: est.lab }] : [])];
  for (const s of srcs) {
    for (const [name, tb] of Object.entries(s.estate.tables) as [string, any][]) {
      let k = name; let n = 2; while (tables[k] && (tables[k].index !== tb.index || tables[k].sourcetype !== tb.sourcetype)) k = `${name}_${n++}`;
      const T = (tables[k] ??= { index: tb.index, sourcetype: tb.sourcetype, cols: [] as string[], rows: [] as unknown[][] });
      for (const c of tb.cols) if (!T.cols.includes(c)) { T.cols.push(c); T.rows.forEach((r: unknown[]) => r.push(undefined)); }
      for (const raw of tb.rows) { const r = decodeRow(tb, raw); T.rows.push(T.cols.map((c: string) => (r[c] === null ? undefined : r[c]))); }
    }
  }
  /* CaseDesk evidence: raw lines and log views of every case, searchable as index=casedesk */
  if (cd && withLab(mode)) {
    const tier = mode.startsWith("CD-") ? mode : null; const allowed = tier ? new Set((w.CDA_PRACTICE.alerts as PAlert[]).filter(a => a.sc === tier).map(a => (a as any).cd)) : null;
    for (const l of cd.logs as any[]) {
      if (allowed && !allowed.has(l.case)) continue;
      const name = "CaseDesk_" + l.sourcetype.split(":")[1];
      const T = (tables[name] ??= { index: "casedesk", sourcetype: l.sourcetype, cols: ["TimeGenerated", "case", "host", "user", "source"], rows: [] as unknown[][] });
      const r: Record<string, unknown> = { ...l, TimeGenerated: l.t, message: l._raw };
      delete r._raw; delete r.t; delete r.n; delete r.sourcetype;
      for (const c of Object.keys(r)) if (!T.cols.includes(c)) { T.cols.push(c); T.rows.forEach((x: unknown[]) => x.push(undefined)); }
      T.rows.push(T.cols.map((c: string) => (r[c] === "" ? undefined : r[c])));
    }
  }
  est[key] = { tables, splDefaults: true }; return est[key];
}

/* ===================================================================== App */
export function PracticeApp({ P, soc }: { P: any; soc: any }) {
  const [st, setSt] = useState<Store>(load);
  const save = (f: (s: Store) => Store) => setSt(s => { const n = f(s); try { localStorage.setItem(PRACTICE_KEY, JSON.stringify(n)); } catch { /* ignore */ } return n; });
  /* two tabs open: follow the other tab's saves instead of overwriting them with stale state */
  useEffect(() => { const on = (e: StorageEvent) => { if (e.key === PRACTICE_KEY && e.newValue) { try { setSt({ ...EMPTY, ...JSON.parse(e.newValue) }); } catch { /* ignore */ } } }; addEventListener("storage", on); return () => removeEventListener("storage", on); }, []);
  const home = () => (Object.keys(st.closed).length || Object.keys(st.owned).length ? "monitoring" : "start");
  const [route, setRoute] = useState(location.hash.slice(1) || home());
  useEffect(() => { const f = () => { setRoute(location.hash.slice(1) || "monitoring"); window.scrollTo(0, 0); setNavOpen(false); requestAnimationFrame(() => (document.getElementById("main") as HTMLElement | null)?.focus({ preventScroll: true })); }; addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);
  const [toast, setToast] = useState("");
  useEffect(() => { if (toast) { const t = setTimeout(() => setToast(""), 2600); return () => clearTimeout(t); } }, [toast]);
  const [navOpen, setNavOpen] = useState(false);
  const [flagRef, setFlagRef] = useState<string | null>(null);
  const [fold, setFold] = useState<string[]>(() => { try { return JSON.parse(localStorage.getItem("soc-nav-fold") || "[]"); } catch { return []; } });
  const toggleFold = (g: string) => { const n = fold.includes(g) ? fold.filter(x => x !== g) : [...fold, g]; setFold(n); try { localStorage.setItem("soc-nav-fold", JSON.stringify(n)); } catch { /* ignore */ } };
  const [goOpen, setGoOpen] = useState(false);
  useEffect(() => { const k = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setGoOpen(o => !o); } }; addEventListener("keydown", k); return () => removeEventListener("keydown", k); }, []);

  const [view, arg] = route.split("/") as [View, string | undefined];
  const scen = isAllMode(st.mode) ? null : P.scenarios.find((s: any) => s.id === st.mode);
  const simNow = scen && !scen.queue && st.shiftStart ? Date.parse(scen.start) + (now - st.shiftStart) * st.speed : null;
  const base0: PAlert[] = useMemo(() => (scen ? P.alerts.filter((a: PAlert) => a.sc === scen.id) : st.mode === "mix" ? realisticMix(P.alerts) : st.mode === "ad" ? adQueue(P.alerts) : P.alerts), [st.mode]);
  /* consequences: missed or late real attacks let the attacker move on (follow-on alerts) */
  const fo: FollowOn[] = useMemo(() => followOns(base0, st as any, simNow, soc?.alertSla), [base0, st.closed, st.contained, st.blocks, simNow === null ? -1 : Math.floor(simNow / 30000)]);
  const pool: PAlert[] = useMemo(() => [...base0, ...fo], [base0, fo]);
  const visible = useMemo(() => (simNow === null ? (scen && !scen.queue ? [] : pool) : pool.filter(a => Date.parse(a.t) <= simNow)).slice().sort((a, b) => b.t.localeCompare(a.t)), [pool, simNow === null ? -1 : Math.floor(simNow / 5000)]);
  const byK = useMemo(() => new Map<string, PAlert>([...P.alerts, ...fo].map((a: PAlert) => [a.k, a])), [fo]);
  /* business impact: containment that no real attack justifies costs points */
  const imp = useMemo(() => impacts(P.alerts, st as any, soc?.hosts ?? []), [st.contained, st.blocks]);
  const points = Object.values(st.closed).reduce((s, c) => s + c.points, 0) - imp.reduce((s, i) => s + i.penalty, 0);
  useEffect(() => { const fresh = fo.filter(f => !st.seenFo.includes(f.k)); if (fresh.length) { setToast(`⚠ The attacker moved on: ${fresh[0].rule}. A missed alert has consequences — check the queue.`); save(s => ({ ...s, seenFo: [...s.seenFo, ...fresh.map(f => f.k)] })); } }, [fo.length]);
  const track = (kind: Act["kind"], v: string) => save(s => ({ ...s, activity: [...s.activity.slice(-599), { t: Date.now(), k: s.active, kind, v: String(v).slice(0, 300) }] }));
  const needEst = ["logs", "endpoint", "email", "network"].includes(view);
  const est = useEstates(needEst);
  const cd = useCD(needEst || ["case", "ti", "sandbox"].includes(view));
  const rowsOf = () => (est ? rowsFor(est, st.mode) : []);
  const ctx = { P, soc, st, save, setToast, byK, pool, visible, est, scen, simNow, cd, fo, imp, track, rowsOf };

  const take = (k: string) => { save(s => ({ ...s, owned: { ...s.owned, [k]: Date.now() } })); mirror("assign", k); setToast("Alert assigned to you — it is now in the Investigation channel."); };
  const NAV: [View | "", string, string][] = [["", "Start", ""], ["start", "Start here", I.flag], ["", "Operations", ""], ["dashboard", "Dashboard", I.dash], ["monitoring", "Monitoring", I.mon], ["cases", "Case Management", I.cases], ["tickets", "Tickets (ITSM)", I.tk], ["incident", "Major Incident", I.ir],
    ["", "Investigation", ""], ["logs", "Log Search", I.logs], ["endpoint", "Endpoint Security", I.edr], ["network", "Network Sensor", I.net], ["email", "Email Gateway", I.mail], ["ti", "Threat Intel", I.ti], ["sandbox", "Sandbox", I.box],
    ["", "Response", ""], ["soar", "SOAR", I.soar], ["firewall", "Firewall & Blocks", I.fw], ["identity", "Identity", I.idn],
    ["", "Workspace", ""], ["assets", "Asset Inventory", I.inv], ["ads", "ADS Library", I.ads], ["risks", "Risk Register", I.rsk], ["docs", "Documentation", I.doc],
    ["", "Training labs", ""], ["lab", "Query Lab", I.logs], ["hunt", "Threat Hunts", I.hunt], ["dfir", "DFIR Lab", I.term], ["cards", "Flashcards", I.cards], ["kb", "Knowledge Base", I.doc], ["plan", "Study Plan", I.prog],
    ["", "My work", ""], ["reports", "Case Reports", I.rep], ["progress", "My Progress", I.prog], ["class", "Class & Results", I.ins], ["data", "My Data & Backup", I.dat]];
  /* the instructor console is unlisted and password-locked: reach it at practice.html#instructor */
  const groupOf = (v: string) => { let g = ""; for (const n of NAV) { if (!n[0]) g = n[1]; else if (n[0] === v) return g; } return ""; };
  const cur = view === "case" ? "cases" : view;
  return (
    <div class="px">
      <aside class={"px-side" + (navOpen ? " open" : "")}>
        <div class="px-brand"><span class="px-logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.5 20 6v6c0 5-3.4 8.3-8 9.8C7.4 20.3 4 17 4 12V6z"/><path d="M7.5 12h2.3l1.5-3.5 2.2 6 1.4-2.5h1.6"/></svg></span><div><b>SentinelDesk</b><small>SOC practice range</small></div></div>
        <button class="px-burger" aria-label="Menu" aria-expanded={navOpen} onClick={() => setNavOpen(!navOpen)}>☰</button>
        <button class="px-go" onClick={() => setGoOpen(true)} aria-haspopup="dialog"><span>Go to…</span><kbd>Ctrl K</kbd></button>
        <nav aria-label="SentinelDesk">{NAV.map(([v, l, d]) => { const g = groupOf(v); const hidden = !!v && fold.includes(g) && cur !== v; return !v ? <button class="px-navh" data-g={l} aria-expanded={!fold.includes(l)} onClick={() => toggleFold(l)}><span>{l}</span><span aria-hidden="true">{fold.includes(l) ? "+" : "−"}</span></button> : hidden ? null : <a href={"#" + v} data-g={g} class={cur === v ? "on" : ""} aria-current={cur === v ? "page" : undefined} onClick={() => setNavOpen(false)}><Ico d={d} /><span>{l}</span></a>; })}</nav>
        <div class="px-train"><details><summary>More practice</summary><a href={(w.CDA_ROOT ?? "") + "qbank.html"}>Question bank</a><a href={(w.CDA_ROOT ?? "") + "investigations.html?classic=1#shift"}>Mock shift (classic CaseDesk)</a><a href={(w.CDA_ROOT ?? "") + "investigations.html?classic=1"}>Classic CaseDesk</a></details><details><summary>Advanced consoles</summary>{[["TIP · feeds, STIX & MISP", "tip.html"], ["SOC dashboards & wall", "soc/dashboards.html"], ["ITSM tickets", "soc/itsm.html"], ["Identity console", "soc/identity.html"], ["Detection engineering", "detections.html"], ["CMDB & vulnerabilities", "cmdb.html"]].map(([l, h]) => <a href={(w.CDA_ROOT ?? "") + h}>{l}</a>)}</details><p class="px-credit">Built by <a href="https://ahmed-emad-nasr.github.io/ahmed.dev/" target="_blank" rel="author noopener">Ahmed Emad Nasr</a> · <a href="https://github.com/Ahmed-Emad-Nasr/cyber-defense-academy-framework" target="_blank" rel="noopener">Source</a></p></div>
        <a class="px-exit" href={(w.CDA_ROOT ?? "") + "index.html"}>← Back to the academy</a>
      </aside>
      <div class="px-main">
        <header class="px-top">
          <label class="px-mode">Queue&nbsp;
            <select value={st.mode} onChange={e => { const m = (e.target as HTMLSelectElement).value; save(s => ({ ...s, mode: m, shiftStart: undefined })); }}>
              <option value="all">Practice — all alerts ({P.alerts.length})</option>
              <option value="mix">Realistic SOC day — 75% benign ({realisticMix(P.alerts).length})</option>
              <option value="ad">eCIR focus — Active Directory attacks ({adQueue(P.alerts).length})</option>
              <optgroup label="CaseDesk queues">{P.scenarios.filter((s: any) => s.queue).map((s: any) => <option value={s.id}>{s.title}</option>)}</optgroup>
              <optgroup label="Live shifts (scenarios against the clock)">{P.scenarios.filter((s: any) => !s.queue).map((s: any) => <option value={s.id}>Shift {s.id} · {s.title}</option>)}</optgroup>
            </select>
          </label>
          {scen && !scen.queue && <ShiftClock scen={scen} st={st} save={save} simNow={simNow} />}
          <span class="px-grow" />
          <a class="px-coffee" href={(w.CDA_ROOT ?? "") + "support.html"}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 9h13v6a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5zM17 11h1a3 3 0 0 1 0 6h-1M8 3v3M12 3v3"/></svg>Buy me a coffee</a>
          <span class="px-pts" title="Points collected">★ {points} pts</span>
          <button class="px-lang" onClick={() => save(s => ({ ...s, lang: s.lang === "ar" ? "en" : "ar" }))} aria-pressed={st.lang === "ar"} title="Show Arabic explanations next to the English">{st.lang === "ar" ? "EN + عربي ✓" : "عربي"}</button>
          <span class="px-user" title="Analyst">{me()}</span>
        </header>
        <main id="main" class="px-body" tabIndex={-1}>
          {NO_H1.has(cur) && <h1 class="sr-only">{NAV.find(n => n[0] === cur)?.[1] ?? "SentinelDesk"}</h1>}
          <InjectInbox {...ctx} />
          {fo.length > 0 && view === "dashboard" && <div class="px-panel px-alarm"><b>⚠ The attacker is progressing:</b> {fo.length} follow-on alert{fo.length > 1 ? "s" : ""} because real attacks were missed or handled late. Contain the affected hosts and accounts, then reopen the original alerts.</div>}
          {view === "dashboard" && <Dashboard {...ctx} />}
          {(view === "monitoring" || (!NAV.some(n => n[0] === cur) && cur !== "instructor" && cur !== "certificate")) && <Monitoring {...ctx} take={take} tab={arg} />}
          {view === "logs" && <LogSearch {...ctx} initial={arg ? decodeURIComponent(arg) : undefined} />}
          {view === "cases" && <Cases {...ctx} />}
          {view === "case" && arg && byK.get(decodeURIComponent(arg)) && <CaseView {...ctx} a={byK.get(decodeURIComponent(arg))!} take={take} flag={setFlagRef} />}
          {view === "endpoint" && <Endpoint {...ctx} host={arg ? decodeURIComponent(arg) : undefined} />}
          {view === "ti" && <ThreatIntel {...ctx} q0={arg ? decodeURIComponent(arg) : ""} />}
          {view === "email" && <EmailGateway {...ctx} open0={arg ? decodeURIComponent(arg) : undefined} />}
          {view === "sandbox" && <Sandbox {...ctx} q0={arg ? decodeURIComponent(arg) : ""} />}
          {view === "reports" && <Reports {...ctx} />}
          {view === "progress" && <><Progress {...ctx} /><ProgressExtras {...ctx} /></>}
          {view === "tickets" && <Tickets {...ctx} />}
          {view === "identity" && <Identity {...ctx} />}
          {view === "network" && <Network {...ctx} arg={arg} />}
          {view === "incident" && <Incident {...ctx} />}
          {view === "instructor" && <InstructorGate {...ctx} />}
          {view === "class" && <ClassShift {...ctx} />}
          {view === "start" && <StartHere {...ctx} />}
          {view === "lab" && <QueryLab key={arg} arg={arg} flag={setFlagRef} />}
          {view === "hunt" && <Hunts key={arg} arg={arg} flag={setFlagRef} />}
          {view === "dfir" && <DfirLab key={arg} arg={arg} flag={setFlagRef} />}
          {view === "cards" && <Flashcards key={arg} arg={arg} P={P} />}
          {view === "kb" && <KnowledgeBase flag={setFlagRef} />}
          {view === "plan" && <StudyPlan P={P} st={st} />}
          {view === "certificate" && <Certificate {...ctx} />}
          {view === "assets" && <AssetInventory {...ctx} arg={arg} />}
          {view === "ads" && <AdsLibrary {...ctx} arg={arg} />}
          {view === "risks" && <RiskRegister {...ctx} />}
          {view === "data" && <MyData {...ctx} />}
          {view === "docs" && <Docs {...ctx} />}
          {view === "soar" && <Soar {...ctx} alertK={arg ? decodeURIComponent(arg) : undefined} />}
          {view === "firewall" && <Firewall {...ctx} />}
        </main>
      </div>
      {toast && <div class="px-toast" role="status">{toast}</div>}
      {flagRef && <FlagDialog refId={flagRef} onClose={() => setFlagRef(null)} />}
      {goOpen && <GoTo items={NAV.filter(n => n[0]).map(n => [n[0], n[1]] as [string, string])} close={() => setGoOpen(false)} />}
    </div>
  );
}

function ShiftClock({ scen, st, save, simNow }: any) {
  const end = Date.parse(scen.start) + scen.dur * 1000;
  const left = simNow === null ? scen.dur : Math.max(0, Math.round((end - simNow) / 1000));
  return (
    <span class="px-clock">
      {st.shiftStart ? <>
        <b>{simNow ? fmt(new Date(Math.min(simNow, end)).toISOString()).slice(11) : ""}</b>
        <span class="px-tag">{left ? `${pad(Math.floor(left / 3600))}:${pad(Math.floor(left / 60) % 60)}:${pad(left % 60)} left` : "shift over"}</span>
        <select aria-label="Speed" value={st.speed} onChange={e => { const sp = +(e.target as HTMLSelectElement).value; save((s: Store) => ({ ...s, shiftStart: Date.now() - ((simNow! - Date.parse(scen.start)) / sp), speed: sp })); }}>
          {[1, 5, 10, 30, 120].map(x => <option value={x}>×{x}</option>)}
        </select>
        <button class="px-btn sm" onClick={() => save((s: Store) => ({ ...s, shiftStart: undefined }))}>Stop</button>
      </> : <button class="px-btn pri sm" onClick={() => save((s: Store) => ({ ...s, shiftStart: Date.now() }))}>▶ Start shift</button>}
    </span>
  );
}

/* ============================================================ Monitoring */
function AlertDetails({ a, P }: { a: PAlert; P: any }) {
  const rows: [string, any][] = [["EventID", (a as any).label ?? a.id], ["Event Time", fmt(a.t)], ["Rule", a.rule], ["Role", a.role], ["Alert Type", a.type], ["Difficulty", a.diff]];
  const extra = a.f.filter(([k]) => !/^(datasource|timestamp)$/i.test(k));
  return (
    <dl class="px-dl">
      {rows.map(([k, v]) => <><dt>{k}</dt><dd>{v}</dd></>)}
      {a.mitre.length > 0 && <><dt>MITRE ATT&amp;CK</dt><dd>{a.mitre.map(t => <span class="px-chip" title={P.attack[t]}>{t}</span>)}</dd></>}
      {a.l1 && <><dt>L1 note</dt><dd>{a.l1}</dd></>}
      {extra.map(([k, v]) => <><dt>{label(k)}</dt><dd class="px-mono">{v}</dd></>)}
      <dt>Log source</dt><dd>{fieldOf(a, /^datasource$/i)}</dd>
    </dl>
  );
}
function Monitoring({ visible, st, take, tab, P, scen, simNow, soc }: any) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [q, setQ] = useState(""); const [sev, setSev] = useState(""); const [type, setType] = useState(""); const [lvl, setLvl] = useState(""); const [page, setPage] = useState(1); const [sort, setSort] = useState<"new" | "risk" | "sla">("new");
  const hosts = soc?.hosts ?? []; const rk = (a: PAlert) => riskOf(a, hosts);
  const nowT = simNow ?? Date.now();
  const ch = tab === "investigation" ? "investigation" : tab === "closed" ? "closed" : "main";
  const list = (visible as PAlert[]).filter(a => ch === "main" ? !st.owned[a.k] && !st.closed[a.k] : ch === "investigation" ? st.owned[a.k] && !st.closed[a.k] : st.closed[a.k])
    .filter(a => (!sev || a.sev === sev) && (!type || a.type === type) && (!lvl || a.diff === lvl) && (!q || `${a.rule} ${a.id} ${(a as any).label ?? ""} ${a.f.map(x => x[1]).join(" ")}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => (((b as any).origin ? 1 : 0) - ((a as any).origin ? 1 : 0)) || (sort === "risk" ? rk(b).score - rk(a).score || b.t.localeCompare(a.t) : sort === "sla" ? slaState(a, st, nowT, soc?.alertSla, !simNow).due - slaState(b, st, nowT, soc?.alertSla, !simNow).due : 0));
  const types = [...new Set((visible as PAlert[]).map(a => a.type))].sort();
  const PER = 10, pages = Math.max(1, Math.ceil(list.length / PER)), pg = Math.min(page, pages);
  useEffect(() => setPage(1), [ch, q, sev, type, lvl]);
  const LV_ORDER = ["Fresher", "L1", "Easy", "L2", "Medium", "L3", "Hard"]; const levels = [...new Set((visible as PAlert[]).map(a => a.diff).filter(Boolean))].sort((x, y) => LV_ORDER.indexOf(x) - LV_ORDER.indexOf(y));
  const count = (c: string) => (visible as PAlert[]).filter(a => c === "main" ? !st.owned[a.k] && !st.closed[a.k] : c === "investigation" ? st.owned[a.k] && !st.closed[a.k] : st.closed[a.k]).length;
  /* the bar counts the alerts of this tab, before the severity filter, so it can be used as the filter */
  const inTab = (visible as PAlert[]).filter(a => ch === "main" ? !st.owned[a.k] && !st.closed[a.k] : ch === "investigation" ? st.owned[a.k] && !st.closed[a.k] : st.closed[a.k]);
  const bySev = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => [s, inTab.filter(a => a.sev === s).length] as [string, number]);
  return (
    <section>
      {inTab.length > 0 && <div class="qp">
        <div class="qp-n"><b>{inTab.length}</b><span>{ch === "main" ? "alerts waiting" : ch === "investigation" ? "cases in your hands" : "alerts closed"}</span></div>
        <div class="qp-bar" role="group" aria-label="Filter by severity">{bySev.filter(x => x[1]).map(([s, n]) => <button type="button" aria-pressed={sev === s} class={sev && sev !== s ? "dim" : ""} style={`--w:${Math.max(n, inTab.length * 0.12).toFixed(1)};--c:var(--s-${{ CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" }[s]})`} onClick={() => setSev(sev === s ? "" : s)}><i /><b>{n}</b><span>{sevName(s)}</span></button>)}</div>
      </div>}
      <div class="px-tabs" role="tablist">
        {[["main", "Main Queue"], ["investigation", "Investigation Channel"], ["closed", "Closed Alerts"]].map(([k, l]) => <a role="tab" aria-selected={ch === k} class={ch === k ? "on" : ""} href={"#monitoring/" + k}>{l} <span class="px-count">{count(k)}</span></a>)}
      </div>
      <div class="px-panel">
        {scen && !scen.queue && !simNow && <p class="px-empty">Shift {scen.id} is ready — <b>{scen.title}</b>. {scen.blurb} Press <b>▶ Start shift</b> in the top bar; alerts arrive as the shift clock runs.</p>}
        <div class="px-filters mon">
          <input type="search" placeholder="Search rule, EventID, host, IP…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} aria-label="Search alerts" />
          <select value={sev} onChange={e => setSev((e.target as HTMLSelectElement).value)} aria-label="Severity"><option value="">All severities</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => <option value={s}>{sevName(s)}</option>)}</select>
          {levels.length > 1 && <select value={lvl} onChange={e => setLvl((e.target as HTMLSelectElement).value)} aria-label="Level"><option value="">All levels</option>{levels.map(l => <option value={l}>{/^L\d$/.test(l) ? `${l} · ${l === "L1" ? "Triage" : l === "L2" ? "Investigation" : "Response"}` : l}</option>)}</select>}
          <select value={type} onChange={e => setType((e.target as HTMLSelectElement).value)} aria-label="Type"><option value="">All types</option>{types.map(t => <option>{t}</option>)}</select>
          <select value={sort} onChange={e => setSort((e.target as HTMLSelectElement).value as any)} aria-label="Sort"><option value="new">Newest first</option><option value="risk">Risk (severity × asset criticality)</option><option value="sla">SLA due first</option></select>
        </div>
        <div class="px-tw">
          <table class="px-t px-queue">
            <thead><tr><th><span class="sr-only">Expand</span></th><th>Severity</th><th title="Severity × asset criticality from the CMDB">Risk</th><th>Alert</th><th class="c-date">Date</th>{ch !== "closed" && <th>SLA</th>}<th>{ch === "closed" ? "Result" : "Action"}</th></tr></thead>
            <tbody>
              {list.slice((pg - 1) * PER, pg * PER).map((a: PAlert) => <>
                <tr class={open[a.k] ? "open" : ""} data-sev={a.sev}>
                  <td><button class="px-ic" aria-label={open[a.k] ? "Collapse" : "Expand"} aria-expanded={!!open[a.k]} onClick={() => setOpen({ ...open, [a.k]: !open[a.k] })}><span style={{ display: "inline-block", transform: open[a.k] ? "rotate(180deg)" : "" }}><Ico d={I.chev} /></span></button></td>
                  <td data-l="Severity"><span class="sv" data-s={a.sev}>{sevName(a.sev)}</span></td><td data-l="Risk">{(() => { const r = rk(a); return <span class={"px-risk r-" + r.level} title={r.host ? `${r.host}: ${r.crit} criticality (CMDB)` : "No CMDB asset — medium assumed"}>{r.score}</span>; })()}</td><td class="qr"><b>{(a as any).origin && <span class="px-fo" title="Follow-on: an earlier real attack was missed or handled late">FOLLOW-ON</span>} {a.rule}</b><small>{a.type} <span class="qr-l">{a.diff}</span> <span class="px-mono">{(a as any).label ?? a.id}</span></small></td><td class="px-nowrap c-date" data-l="Date">{fmt(a.t)}</td>
                  {ch !== "closed" && <td data-l="SLA">{(() => { const s = slaState(a, st, nowT, soc?.alertSla, !simNow); return <span class={"px-sla" + (s.breached ? " late" : s.started && s.left < 15 ? " soon" : "")} title={s.started ? "Time left on the company alert SLA" : "SLA budget — starts when you take ownership"}>{s.breached ? "SLA breached" : (s.started ? "" : "SLA ") + (s.left > 120 ? `${Math.round(s.left / 60)} h` : `${s.left} min`)}</span>; })()}</td>}
                  <td>{ch === "main" ? <button class="px-take" title="Take ownership" aria-label={`Take ownership of ${a.id}`} onClick={() => take(a.k)}><Ico d={I.own} /><span>Take</span></button>
                    : ch === "investigation" ? <a class="px-take" title="Open case" aria-label={`Open case for ${a.id}`} href={"#case/" + encodeURIComponent(a.k)}><Ico d={I.case} /><span>Open</span></a>
                    : <a href={"#case/" + encodeURIComponent(a.k)} class={"px-res " + (st.closed[a.k].correct ? "ok" : "bad")}>{st.closed[a.k].correct ? "✓ Correct" : "✗ Incorrect"} · {st.closed[a.k].points} pts</a>}</td>
                </tr>
                {open[a.k] && <tr class="px-detail"><td colSpan={7}><AlertDetails a={a} P={P} />
                  {ch === "main" && <button class="px-btn pri" onClick={() => take(a.k)}>Take ownership</button>}
                  {ch === "investigation" && <a class="px-btn pri" href={"#case/" + encodeURIComponent(a.k)}>Go to case</a>}</td></tr>}
              </>)}
              {!list.length && <tr><td colSpan={7} class="px-empty">{ch === "main" ? "No open alerts in the queue." : ch === "investigation" ? "Nothing assigned to you. Take ownership of an alert in the Main Queue." : "No closed alerts yet."}</td></tr>}
            </tbody>
          </table>
        </div>
        <Pager page={pg} pages={pages} set={setPage} />
      </div>
    </section>
  );
}
function Pager({ page, pages, set, label = "Pages" }: { page: number; pages: number; set: (n: number) => void; label?: string }) {
  if (pages <= 1) return null;
  const nums = [...new Set([1, page - 1, page, page + 1, pages].filter(n => n >= 1 && n <= pages))].sort((a, b) => a - b);
  return (
    <nav class="px-pager" aria-label={label}>
      <button disabled={page === 1} onClick={() => set(page - 1)} aria-label="Previous page">‹</button>
      {nums.map((n, i) => <>{i > 0 && n - nums[i - 1] > 1 && <span>…</span>}<button class={n === page ? "on" : ""} aria-current={n === page ? "page" : undefined} onClick={() => set(n)}>{n}</button></>)}
      <button disabled={page === pages} onClick={() => set(page + 1)} aria-label="Next page">›</button>
    </nav>
  );
}

/* ================================================================ Cases */
function Cases({ st, byK }: any) {
  const ks = [...new Set([...Object.keys(st.owned), ...Object.keys(st.closed)])].filter(k => byK.has(k)).sort((a, b) => (st.owned[b] ?? 0) - (st.owned[a] ?? 0));
  return (
    <section>
      <h1 class="px-h">Case Management</h1>
      <div class="px-panel px-tw">
        <table class="px-t">
          <thead><tr><th>Case</th><th>Alert</th><th>Severity</th><th>Type</th><th>Opened</th><th>Status</th><th>Result</th></tr></thead>
          <tbody>{ks.map((k, i) => { const a: PAlert = byK.get(k), c = st.closed[k]; return (
            <tr><td><a href={"#case/" + encodeURIComponent(k)}>CASE-{String(ks.length - i).padStart(4, "0")}</a></td><td class="qr"><b>{a.rule}</b><small class="px-mono">{a.id}</small></td><td><span class="sv" data-s={a.sev}>{sevName(a.sev)}</span></td><td>{a.type}</td>
              <td class="px-nowrap">{st.owned[k] ? new Date(st.owned[k]).toLocaleString() : "—"}</td><td>{c ? "Closed" : "Open"}</td><td>{c ? <span class={c.correct ? "ok" : "bad"}>{c.verdict} · {c.correct ? "Correct" : "Incorrect"} · {c.points} pts</span> : <a href={"#case/" + encodeURIComponent(k)}>Continue playbook →</a>}</td></tr>); })}
            {!ks.length && <tr><td colSpan={7} class="px-empty">No cases yet. Take ownership of an alert in Monitoring, then open its case here.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function CaseView({ a, st, save, P, take, setToast, cd, track, byK, flag, visible }: { a: PAlert; [k: string]: any }) {
  const [impact, setImpact] = useState(""); const [decider, setDecider] = useState(""); const [dlg, setDlg] = useState<"" | "report" | "drill" | "merge">("");
  useEffect(() => { if (st.active !== a.k) save((s: Store) => ({ ...s, active: a.k })); }, [a.k]);
  const steps = useMemo(() => playbook(a), [a.k]);
  const ans: Answers = st.answers[a.k] ?? {};
  const closed: CaseRec | undefined = st.closed[a.k];
  const [i, setI] = useState(0);
  const [verdict, setVerdict] = useState<"" | "TP" | "FP">("");
  const setAns = (id: string, v: string) => save((s: Store) => ({ ...s, answers: { ...s.answers, [a.k]: { ...(s.answers[a.k] ?? {}), [id]: v } } }));
  const scen = P.scenarios.find((s: any) => s.id === a.sc);
  const E = cd?.ev?.[a.k];
  const owned = st.owned[a.k];
  const hash = fieldOf(a, /hash|sha256/i) ?? (a.f.map(x => x[1]).join(" ").match(/\b[a-f0-9]{64}\b/i) ?? [])[0];
  const host = fieldOf(a, /^host(name)?$/i, /^computer$/i, /^device$/i);
  const iocLike = a.f.map(x => x[1]).filter(v => !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v) && /^(\d{1,3}\.){3}\d{1,3}$|^[\w.-]+\.(example|com|net|org|site|io)$|^[a-f0-9]{32,64}$/i.test(v));
  /* offline coach: staged hints for this alert, least to most revealing; the report rubric reviews the analyst note */
  useCoach({ key: "alert:" + a.k, kind: "alert", title: `${(a as any).label ?? a.id} · ${a.rule}`, suggest: [...a.mitre.slice(0, 1).map(m => `What is ${m}?`), "How do I tell a true positive from a false positive?", "How do I escalate a case to L2?"],
    steps: [
      { text: "Read the alert fields first: who (user), where (host), what (process, URL, file) and when. Write one sentence of what the rule claims happened.", ar: "اقرا الـ fields الأول: مين (اليوزر)، فين (الجهاز)، إيه (البروسيس أو اللينك أو الملف) وإمتى. واكتب جملة واحدة عن اللي القاعدة بتقول إنه حصل." },
      { text: `Pivot into the logs around ${host ? host.split(" ")[0] : "the main entity"} and the alert time (±15 minutes). Look at what happened just before and just after.`, ar: `ادخل على الـ logs حوالين ${host ? host.split(" ")[0] : "الكيان الأساسي"} ووقت الـ alert (±15 دقيقة). شوف إيه اللي حصل قبله وبعده على طول.`, links: [["Log Search for this alert", "practice.html#logs/" + encodeURIComponent(pivotQuery(a))], ...(host ? [["Open the host in Endpoint", "practice.html#endpoint/" + encodeURIComponent(host.split(" ")[0])] as [string, string]] : [])] },
      { text: iocLike.length ? `Check the external indicator${iocLike.length > 1 ? "s" : ""} (${iocLike.slice(0, 3).join(", ")}) in Threat Intel and the company notes: is it known, approved or expected?` : "Check the company notes and change calendar: is this activity approved or expected for this user and host?", ar: "راجع الـ Threat Intel وملاحظات الشركة: هل ده معروف، أو معتمد، أو متوقع؟", links: iocLike.slice(0, 2).map(v => [`Threat Intel: ${v}`, "practice.html#ti/" + encodeURIComponent(v)] as [string, string]) },
      { text: a.truth.hint || "Decide what single fact would prove it malicious and what would prove it harmless, then look for that fact. Correlation alone is not proof.", ar: a.truth.hint ? undefined : "حدد إيه الحقيقة الواحدة اللي تثبت إنه ضار وإيه اللي تثبت إنه سليم، ودوّر عليها. الارتباط لوحده مش دليل." },
      { text: `${a.truth.v === "TP" ? "This is a true positive." : "This is a false positive."} ${a.truth.why}`, ar: a.truth.ar, reveals: true },
    ],
    review: (t: string) => { const R = rubric({ note: t, fields: a.f, artifacts: String(ans.artifacts ?? "").split(/\n+/).filter(Boolean), verdict: verdict || "TP", decider: "", impact: "" }).filter(r => !/Deciding observable chosen/.test(r.label)); const ok = R.filter(r => r.ok).length; return { total: Math.round((100 * ok) / R.length), parts: R.map(r => [r.label, 1, r.ok ? 1 : 0, r.tip] as [string, number, number, string]) }; } }, [a.k, verdict]);
  const submit = () => {
    if (!verdict) return;
    const g = grade(a, ans, verdict);
    const sm = w.CDA_SUMMARIES ? ((a as any).cd ? w.CDA_SUMMARIES.cases[(a as any).cd] : w.CDA_SUMMARIES.sims[a.k]) : null;
    const note = String(ans.note ?? "");
    const sum = sm && note.trim() ? (({ total, max, completeness, accuracy, brevity, missing }) => ({ total, max, completeness, accuracy, brevity, missing }))(scoreSummary(note, sm, { v: a.truth.vc ?? a.truth.v, esc: a.truth.esc, keys: a.truth.iocs })) : undefined;
    const rec: CaseRec = { k: a.k, owned: owned ?? Date.now(), closed: Date.now(), verdict, points: g.points, correct: g.verdictOk, answers: ans, note, graded: g, ...(sum ? { sum } : {}), ...(impact ? { impact } : {}), ...(decider ? { decider } : {}) };
    save((s: Store) => ({ ...s, owned: { ...s.owned, [a.k]: rec.owned }, closed: { ...s.closed, [a.k]: rec } }));
    mirror("close", a.k, { verdict, note: rec.note.slice(0, 500) });
    setToast(g.verdictOk ? `Correct — ${g.points} points.` : `Incorrect verdict — ${g.points} points.`);
  };
  const mergeInto = (tk: string) => {
    const t = byK.get(tk) as PAlert | undefined; if (!t) return;
    const g = grade(a, ans, "TP");
    const right = a.truth.v === "TP" && t.truth.v === "TP" && t.sc === a.sc;
    const rec: CaseRec = { k: a.k, owned: owned ?? Date.now(), closed: Date.now(), verdict: "TP", points: right ? g.points : 0, correct: right, answers: ans, note: `Merged into ${(t as any).label ?? t.id} · ${t.rule} (same incident).\n` + String(ans.note ?? ""), graded: g, merged: tk };
    save((s: Store) => ({ ...s, owned: { ...s.owned, [a.k]: rec.owned }, closed: { ...s.closed, [a.k]: rec } }));
    mirror("close", a.k, { verdict: "TP", note: rec.note.slice(0, 500) }); setDlg("");
    setToast(right ? "Merged — same incident. Points kept." : "Merged, but these alerts are not the same incident: no points.");
  };
  const reportOf = (c: CaseRec) => ({ k: a.k, rule: a.rule, sev: a.sev, t: a.t, type: a.type, mitre: a.mitre, fields: a.f, verdict: c.verdict, correct: c.correct, truth: a.truth.why, note: c.note, artifacts: String(c.answers?.artifacts ?? "").split(/\n+/).map(x => x.trim()).filter(Boolean), impact: c.impact, decider: c.decider,
    owned: c.owned, closed: c.closed, analyst: me(), escalated: st.escalations?.[a.k]?.note, contained: (st.contained as string[]).filter(x => a.truth.ents.concat(a.f.map(f => f[1])).some(e => String(e).toLowerCase().includes(String(x).toLowerCase()))), merged: c.merged ? ((byK.get(c.merged) as any)?.label ?? c.merged) : undefined, points: c.points, max: c.graded?.max ?? 0 });
  const reopen = () => { save((s: Store) => { const c = { ...s.closed }; delete c[a.k]; return { ...s, closed: c }; }); mirror("reopen", a.k); setI(0); };
  return (
    <section>
      <a class="px-back" href="#monitoring/investigation"><Ico d={I.back} /> Investigation Channel</a>
      <header class="ch-case" data-sev={a.sev}>
        <div><h1 class="px-h">{a.rule}</h1><p><span class="sv" data-s={a.sev}>{sevName(a.sev)}</span><span>EventID {(a as any).label ?? a.id}</span><span>{a.type}</span><span>{fmt(a.t)}</span></p></div>
        <button type="button" class="st" onClick={() => document.querySelector(".px-pb, .px-caseact, .px-case .px-btn.pri")?.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth" })}>{closed ? (closed.correct ? "Closed, correct" : "Closed, incorrect") : owned ? `${steps.filter(s => ans[s.id]).length} of ${steps.length} steps done` : "Not assigned yet"}</button>
      </header>
      <div class="px-case">
        <div>
          <details class="px-panel" open={!owned || !!closed}><summary><b>Alert details</b></summary><AlertDetails a={a} P={P} /></details>
          <Summary a={a} />
          {(a as any).cd && (E ? <Evidence E={E} /> : <p class="px-sub">Loading case evidence…</p>)}
          {!owned && !closed ? <div class="px-panel"><p>Take ownership before you work the case.</p><button class="px-btn pri" onClick={() => take(a.k)}>Take ownership</button></div>
          : closed ? <><div class="px-row px-caseact"><button class="px-btn pri" onClick={() => setDlg("report")}>Incident report</button><button class="px-btn" onClick={() => flag("alert:" + a.k)}>Flag an issue</button>{coachUsed("alert:" + a.k) > 0 && <span class="px-sub">Coach hints used: {coachUsed("alert:" + a.k)} of 5{coachUsed("alert:" + a.k) >= 5 ? " (answer revealed)" : ""}</span>}</div><Result a={a} c={closed} reopen={reopen} E={E} lang={st.lang} /><Replay a={a} c={closed} st={st} />{a.truth.v === "FP" && <TuneRule a={a} all={[...byK.values()]} st={st} save={save} />}</>
          : <div class="px-panel px-pb">
              <ol class="px-steps">{[...steps, { id: "close", title: "Close alert" }].map((s, j) => <li class={(j === i ? "on " : "") + ((s.id === "close" ? verdict : ans[s.id]) ? "done" : "")}><button onClick={() => setI(j)}>{j + 1}. {s.title}</button></li>)}</ol>
              {i < steps.length ? (() => { const s = steps[i]; return (
                <div class="px-step">
                  <h2>{s.title}</h2><p class="px-sub">{s.help}</p><ArHelp title={s.title} lang={st.lang} />
                  {s.kind === "choice" && <div class="px-opts" role="radiogroup" aria-label={s.title}>{s.options!.map(o => <label class={ans[s.id] === o ? "on" : ""}><input type="radio" name={s.id} checked={ans[s.id] === o} onChange={() => setAns(s.id, o)} />{o}</label>)}</div>}
                  {s.kind === "iocs" && <textarea rows={6} placeholder={"203.0.113.10\nbad-domain.example\nfile.exe"} value={String(ans.artifacts ?? "")} onInput={e => setAns("artifacts", (e.target as HTMLTextAreaElement).value)} aria-label="Artifacts, one per line" />}
                  {s.kind === "note" && E?.tasks?.length > 0 && <ul class="px-notes">{E.tasks.map((t: string) => <li>{t}</li>)}</ul>}
                  {s.kind === "note" && <textarea rows={7} placeholder="What happened, the evidence (time, host, user, process, IP), your verdict and the actions taken or recommended." value={String(ans.note ?? "")} onInput={e => setAns("note", (e.target as HTMLTextAreaElement).value)} aria-label="Analyst note" />}
                  <div class="px-row"><button class="px-btn" disabled={i === 0} onClick={() => setI(i - 1)}>Back</button><button class="px-btn pri" onClick={() => setI(i + 1)}>Next</button></div>
                </div>); })()
              : <div class="px-step">
                  <h2>Close alert</h2><p class="px-sub">Your classification is scored together with the playbook answers and artifacts. You can reopen the case afterwards.</p><ArHelp title="Close alert" lang={st.lang} />
                  <div class="px-opts" role="radiogroup" aria-label="Verdict">
                    <label class={verdict === "TP" ? "on" : ""}><input type="radio" name="v" checked={verdict === "TP"} onChange={() => setVerdict("TP")} />True Positive</label>
                    <label class={verdict === "FP" ? "on" : ""}><input type="radio" name="v" checked={verdict === "FP"} onChange={() => setVerdict("FP")} />False Positive</label>
                  </div>
                  <h3 class="pg-h3">Impact</h3>
                  <div class="px-opts" role="radiogroup" aria-label="Impact">{["With impact", "No impact", "Not applicable"].map(o => <label class={impact === o ? "on" : ""}><input type="radio" name="imp" checked={impact === o} onChange={() => setImpact(o)} />{o}</label>)}</div>
                  <label class="in-f">Deciding observable <span class="px-sub">— the one fact your verdict depends on (goes into the incident report)</span>
                    <select value={decider} onChange={e => setDecider((e.target as HTMLSelectElement).value)}><option value="">Choose…</option>{a.f.filter(x => x[1] && x[1].length < 120).map(x => <option value={`${x[0]}: ${x[1]}`}>{x[0]}: {x[1]}</option>)}</select></label>
                  <div class="px-row"><button class="px-btn" onClick={() => setI(i - 1)}>Back</button><button class="px-btn pri" disabled={!verdict} onClick={submit}>Close alert</button></div>
                </div>}
            </div>}
        </div>
        <aside aria-label="Case tools">
          <h2 class="sr-only">Case tools</h2>
          <div class="px-panel"><h3>Investigate</h3>
            <ul class="px-links">
              <li><a href={"#logs/" + encodeURIComponent(pivotQuery(a))}>Log Search for this alert</a></li>
              <li><a href={"#soar/" + encodeURIComponent(a.k)}>Run a SOAR playbook</a></li>
              {(a as any).cd && <li><a href={"#logs/" + encodeURIComponent(`index=casedesk case=${(a as any).cd}`)}>This case's raw evidence in Log Search</a></li>}
              {host && <li><a href={"#endpoint/" + encodeURIComponent(host.split(" ")[0])}>Endpoint: {host.split(" ")[0]}</a></li>}
              {(a as any).cd && a.family === "email" && <li><a href={"#email/" + encodeURIComponent("cd:" + a.k)}>Open the email in the gateway</a></li>}
              {a.mail && <li><a href={"#email/" + encodeURIComponent(`${a.sc}:${a.mail}`)}>Open the email in the gateway</a></li>}
              {hash && <li><a href={"#sandbox/" + encodeURIComponent(hash)}>Sandbox report for the hash</a></li>}
              {iocLike.slice(0, 4).map(v => <li><a href={"#ti/" + encodeURIComponent(v)}>Threat Intel: {v.length > 30 ? v.slice(0, 28) + "…" : v}</a></li>)}
            </ul>
          </div>
          {(a as any).origin && <div class="px-panel px-alarm"><b>Follow-on alert</b><p>An earlier real attack was {(a as any).reason === "missed" ? "closed as a false positive" : "not handled within its SLA"}, so the attacker moved on. <a href={"#case/" + encodeURIComponent((a as any).origin)}>Open the original alert</a> and contain the asset.</p></div>}
          {(owned || closed) && <ContactUser a={a} st={st} save={save} track={track} closed={!!closed} />}
          {owned && !closed && <Escalate a={a} st={st} save={save} setToast={setToast} />}
          {owned && !closed && <div class="px-panel"><h3>Practise the call</h3><p class="px-sub">Escalating by phone? Say it in 60 seconds: situation, impact, evidence, done so far, ask.</p><button class="px-btn" onClick={() => setDlg("drill")}>Escalation call drill</button></div>}
          {owned && !closed && <div class="px-panel"><h3>Duplicate?</h3><p class="px-sub">Same incident as another alert you are working? Merge it so one incident is one case.</p><button class="px-btn" onClick={() => setDlg("merge")}>Merge into another case…</button></div>}
          {!closed && <button class="px-btn sm px-flagbtn" onClick={() => flag("alert:" + a.k)}>Flag an issue with this alert</button>}
          {scen?.notes?.length > 0 && <div class="px-panel"><h3>Company notes for this shift</h3><ul class="px-notes">{scen.notes.map((n: string[]) => <li><b>{n[0]}:</b> {n[1]}</li>)}</ul></div>}
          {a.truth.hint && !closed && <details class="px-panel"><summary>Hint</summary><p>{a.truth.hint}</p></details>}
          {E?.tags && <div class="px-panel"><h3>Tags</h3>{E.tags.map((t: string) => <span class="px-chip">{t}</span>)}<p class="px-sub">{E.cat}</p></div>}
        </aside>
      </div>
      {dlg === "report" && closed && <ReportDialog r={reportOf(closed)} onClose={() => setDlg("")} />}
      {dlg === "drill" && <CallDrill a={{ k: a.k, rule: a.rule, f: a.f, truth: a.truth, host: host?.split(" ")[0] }} onClose={() => setDlg("")} />}
      {dlg === "merge" && <MergeDialog a={a} st={st} byK={byK} onPick={mergeInto} onClose={() => setDlg("")} />}
    </section>
  );
}
function MergeDialog({ a, st, byK, onPick, onClose }: { a: PAlert; st: Store; byK: Map<string, PAlert>; onPick: (k: string) => void; onClose: () => void }) {
  const [q, setQ] = useState(""); const [pick, setPick] = useState("");
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { try { ref.current?.showModal(); } catch { ref.current?.setAttribute("open", ""); } }, []);
  const ents = new Set(a.truth.ents.concat(a.f.map(f => f[1])).map(x => String(x).toLowerCase()));
  const list = [...new Set([...Object.keys(st.owned), ...Object.keys(st.closed)])].filter(k => k !== a.k && byK.has(k) && !st.closed[k]?.merged).map(k => byK.get(k)!)
    .map(t => ({ t, rel: t.f.some(f => ents.has(String(f[1]).toLowerCase())) }))
    .filter(({ t }) => !q || `${t.rule} ${(t as any).label ?? t.id} ${t.f.map(f => f[1]).join(" ")}`.toLowerCase().includes(q.toLowerCase()))
    .sort((x, y) => Number(y.rel) - Number(x.rel)).slice(0, 30);
  return <dialog ref={ref} class="lb-dlg" aria-labelledby="mg-t" onClose={onClose} onCancel={onClose}>
    <div class="lb-dlgh"><h2 id="mg-t">Merge alert into a case</h2><button class="px-ic" aria-label="Close" onClick={onClose}>✕</button></div>
    <p class="px-sub">Merging closes <b>{a.rule}</b> as a duplicate and adds it to the timeline of the case you pick. Alerts sharing a host, user or IP are listed first.</p>
    <input type="search" aria-label="Find a case" placeholder="Find by rule, ID, host, user…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} />
    <ul class="lb-mlist">{list.map(({ t, rel }) => <li><label class={pick === t.k ? "on" : ""}><input type="radio" name="mg" checked={pick === t.k} onChange={() => setPick(t.k)} /> <span style={{ color: SEVC[t.sev] }}>●</span> <b>{(t as any).label ?? t.id}</b> {t.rule}{rel && <span class="px-chip">shares an entity</span>}{st.closed[t.k] && <span class="px-sub"> · closed</span>}</label></li>)}
      {!list.length && <li class="px-empty">No other case you own. Take ownership of the related alert first.</li>}</ul>
    <div class="px-row"><button class="px-btn" onClick={onClose}>Cancel</button><button class="px-btn pri" disabled={!pick} onClick={() => onPick(pick)}>Merge</button></div>
  </dialog>;
}
function GoTo({ items, close }: { items: [string, string][]; close: () => void }) {
  const [q, setQ] = useState(""); const [i, setI] = useState(0);
  const ref = useRef<HTMLDialogElement>(null); const inp = useRef<HTMLInputElement>(null);
  useEffect(() => { try { ref.current?.showModal(); } catch { ref.current?.setAttribute("open", ""); } inp.current?.focus(); requestAnimationFrame(() => inp.current?.focus()); }, []);
  const extra: [string, string][] = [["logs", "Search logs (SPL)"], ["lab/free", "Query Lab · free search"], ["monitoring/investigation", "My open cases"], ["monitoring/closed", "Closed alerts"], ["network/pcap", "Network · packet view"]];
  const all = [...items, ...extra];
  const list = all.filter(([h, l]) => !q || `${l} ${h}`.toLowerCase().includes(q.toLowerCase())).slice(0, 12);
  const go = (h: string) => { location.hash = h; close(); };
  return <dialog ref={ref} class="lb-dlg px-godlg" aria-label="Go to" onClose={close} onCancel={close}>
    <input ref={inp} type="search" aria-label="Go to a page" placeholder="Go to… (type a page name)" value={q} aria-controls="go-list" aria-activedescendant={list[i] ? "go-" + i : undefined}
      onInput={e => { setQ((e.target as HTMLInputElement).value); setI(0); }}
      onKeyDown={e => { if (e.key === "ArrowDown") { e.preventDefault(); setI(Math.min(list.length - 1, i + 1)); } else if (e.key === "ArrowUp") { e.preventDefault(); setI(Math.max(0, i - 1)); } else if (e.key === "Enter" && (list[i] ?? list[0])) { e.preventDefault(); go((list[i] ?? list[0])[0]); } }} />
    <ul id="go-list" role="listbox" aria-label="Pages">{list.map(([h, l], j) => <li id={"go-" + j} role="option" aria-selected={j === i} class={j === i ? "on" : ""} onClick={() => go(h)} onMouseMove={e => { if (e.movementX || e.movementY) setI(j); }}>{l}</li>)}</ul>
  </dialog>;
}
function Result({ a, c, reopen, E, lang }: { a: PAlert; c: CaseRec; reopen: () => void; E?: any; lang?: string }) {
  const g = c.graded;
  return (
    <div class="px-panel">
      <div class={"px-verdict " + (c.correct ? "ok" : "bad")}>{c.correct ? "✓ Correct" : "✗ Incorrect"} — you closed it as <b>{c.verdict === "TP" ? "True Positive" : "False Positive"}</b>; it is a <b>{a.truth.v === "TP" ? "True Positive" : "False Positive"}</b>. <span class="px-pts">{c.points} / {g.max} pts</span></div>
      <table class="px-t"><thead><tr><th>Playbook step</th><th>Your answer</th><th>Expected</th></tr></thead>
        <tbody>{g.steps.map(s => <tr><td>{s.title}</td><td class={s.ok ? "ok" : "bad"}>{s.given ?? "—"}</td><td>{s.answer}</td></tr>)}
          <tr><td>Artifacts</td><td class={g.artifacts.ratio >= 0.99 ? "ok" : g.artifacts.ratio > 0 ? "warn" : "bad"}>{g.artifacts.hit.length} of {a.truth.iocs.length} found</td><td class="px-mono">{a.truth.iocs.join(", ") || "none (nothing to block)"}</td></tr>
        </tbody></table>
      <h3>What happened</h3><p>{a.truth.why}</p>
      {E?.vtext && <p><b>Classification:</b> {E.vtext}</p>}
      {E?.path?.length ? <><h3>Analyst path</h3><ol>{E.path.map((p: string[]) => <li><b>{p[0]}</b> — {p[1]}</li>)}</ol></> : a.truth.acts && <><h3>Expected actions</h3><p>{a.truth.acts}</p></>}
      {E?.lesson && <><h3>Lesson</h3><p>{E.lesson}</p></>}
      {a.truth.ar && <p dir="rtl" lang="ar" class="px-ar">{a.truth.ar}</p>}
      {c.note && <><h3>Your note</h3><p class="px-pre">{c.note}</p></>}
      {c.sum && <div class="px-panel px-sum"><b>Summary score: {c.sum.total}/{c.sum.max}</b> — completeness {c.sum.completeness}, accuracy {c.sum.accuracy ?? "—"}, brevity {c.sum.brevity}{c.sum.missing.length > 0 && <p class="px-sub">Missing: {c.sum.missing.join(", ")}</p>}</div>}
      <button class="px-btn" onClick={reopen}>Reopen case</button>
    </div>
  );
}

/* --------------------------------------------- CaseDesk evidence (every view kind) */
const ST: Record<string, string> = { ok: "ok", bad: "bad", warn: "warn", hit: "warn", tgt: "bad", info: "px-sub" };
function View({ v }: { v: any }) {
  if (!v) return null;
  const cell = (x: any) => (Array.isArray(x) ? <span style={{ color: "#" + x[1] }}>{x[0]}</span> : String(x ?? ""));
  return (
    <div class="px-panel ev-view">
      <div class="ev-win">{v.win}</div><h3>{v.t}</h3>{v.l && <p class="px-sub">{v.l}</p>}
      {v.q && <pre class="px-pre">{v.q}</pre>}{v.spl && <pre class="px-pre">{v.spl.join("\n")}</pre>}{v.filter && <p class="px-mono px-sub">{v.filter}</p>}
      {v.fields && Array.isArray(v.fields[0]) && <dl class="px-dl">{v.fields.map((f: any[]) => <><dt>{f[0]}</dt><dd class={f[2] ? "bad" : ""}>{f[1]}</dd></>)}</dl>}
      {v.tree && <ul class="sb-tree">{v.tree.map((p: any[], i: number) => <li style={{ paddingLeft: i * 18 + "px" }} class={p[2]}>└ <b>{p[0]}</b> <span class="px-sub">{p[1]}</span></li>)}{(v.kids ?? []).map((p: any[]) => <li style={{ paddingLeft: ((v.kidof ?? 0) + 1) * 18 + "px" }} class={ST[p[1]] ?? ""}>└ {p[0]}</li>)}</ul>}
      {v.cols && v.rows && <div class="px-tw"><table class="px-t"><thead><tr>{v.cols.map((c: string) => <th>{c}</th>)}</tr></thead><tbody>{v.rows.map((r: any[], i: number) => <tr class={(v.hl ?? []).includes(i) ? "ev-hl" : ""}>{r.map(x => <td class="px-mono">{cell(x)}</td>)}</tr>)}</tbody></table></div>}
      {v.ev && <ul class="ev-tl">{v.ev.map((e: any[]) => <li class={e[3] ? "ev-hl" : ""}><b>{e[0]}</b> <span class="px-chip">{e[1]}</span> {e[2]}</li>)}</ul>}
      {v.hdr && <table class="px-t"><tbody>{v.hdr.map((h: any[], i: number) => <tr class={(v.hl ?? []).includes(i) ? "ev-hl" : ""}><th style={{ width: "170px" }}>{h[0]}</th><td class="px-mono">{h[1]}</td></tr>)}</tbody></table>}
      {v.checks && <div class="px-row">{v.checks.map((c: any[]) => <span class="px-chip" style={{ borderColor: "#" + c[2], color: "#" + c[2], background: "transparent" }}>{c[0]}: {c[1]}</span>)}</div>}
      {v.body && <div class="mail-body px-pre">{Array.isArray(v.body) ? v.body.join("\n") : v.body}</div>}
      {v.lines && <pre class="px-pre">{v.lines.map((l: any, i: number) => <span class={(v.hl ?? []).includes(i) ? "ev-hl" : ""}>{typeof l === "string" ? l : JSON.stringify(l)}{"\n"}</span>)}</pre>}
      {v.packets && <div class="px-tw"><table class="px-t"><tbody>{v.packets.map((p: any[]) => <tr>{p.map(x => <td class="px-mono">{x}</td>)}</tr>)}</tbody></table></div>}
      {v.steps && <ol>{v.steps.map((x: any[]) => <li class={ST[x[2]] ?? ""}><b>{x[0]}</b> — {x[1]}</li>)}</ol>}
      {v.facts && <dl class="px-dl">{v.facts.map((f: any[]) => <><dt>{f[0]}</dt><dd>{f[1]}</dd></>)}</dl>}
      {v.ioc && <p><b class="px-mono">{v.ioc}</b> · {v.type} · score {v.score} · <b class={ST[v.vst] ?? ""}>{v.verdict}</b></p>}
      {v.sigs && <ul class="sb-sigs">{v.sigs.map((x: any[]) => <li class={ST[x[1]] ?? ""}>{x[0]}</li>)}</ul>}
      {v.basic && <dl class="px-dl">{v.basic.map((f: any[]) => <><dt>{f[0]}</dt><dd class={f[2] ? "bad" : ""}>{f[1]}</dd></>)}</dl>}
      {v.desc && <p>{v.desc}</p>}{v.meta && typeof v.meta === "string" && <p class="px-sub">{v.meta}</p>}
      {v.log && Array.isArray(v.log) && <pre class="px-pre">{v.log.map((x: any) => (Array.isArray(x) ? x.join("  ") : String(x))).join("\n")}</pre>}
      {v.vals && <table class="px-t"><tbody>{v.vals.map((r: any[]) => <tr>{r.map(x => <td class="px-mono">{cell(x)}</td>)}</tr>)}</tbody></table>}
      {v.nodes && <p class="px-mono">{v.nodes.map((n: any) => (Array.isArray(n) ? n[0] : n.label ?? n)).join(" → ")}</p>}
    </div>
  );
}
function Evidence({ E }: { E: any }) {
  return (
    <div>
      <h2 class="sr-only">Case evidence</h2>
      {E.notice && <div class="px-panel ev-note"><b>What stands out:</b> {E.notice}</div>}
      {E.raw?.length > 0 && <div class="px-panel"><div class="ev-win">{E.rawsrc ?? E.src}</div><h3>Raw evidence</h3><pre class="px-pre">{E.raw.join("\n")}</pre></div>}
      <View v={E.view} /><View v={E.view2} />
    </div>
  );
}

/* ============================================================ Log Search (SIEM) */
const RANGES: [string, number][] = [["All time", 0], ["Last 15 minutes", 900], ["Last 60 minutes", 3600], ["Last 4 hours", 14400], ["Last 24 hours", 86400], ["Last 7 days", 604800]];
function LogSearch({ est, st, save, simNow, initial, cd, track }: any) {
  const [q, setQ] = useState(initial ?? "index=*");
  const [ran, setRan] = useState(initial ?? "index=*");
  const [range, setRange] = useState(0);
  const [win, setWin] = useState<[number, number] | null>(null);
  const [page, setPage] = useState(1); const [per, setPer] = useState(20);
  const [tab, setTab] = useState<"events" | "stats" | "viz">("events");
  const [fmtMode, setFmt] = useState<"list" | "raw" | "table" | "summary">("list");
  const [exp, setExp] = useState<Record<string, boolean>>({});
  const [pop, setPop] = useState<string | null>(null);
  const [showFields, setShowFields] = useState(true);
  const [selected, setSelected] = useState<string[]>(["host", "source", "sourcetype"]);
  const [allFields, setAllFields] = useState(false);
  /* LetsDefend-style filter builder: field + operator + value rows, translated to SPL */
  const [filters, setFilters] = useState<Filter[]>([]);
  const [applied, setApplied] = useState<Filter[]>([]);
  const [fOpen, setFOpen] = useState(false);
  const fid = useRef(1);
  useEffect(() => { const t = setTimeout(() => setApplied(filters.filter(f => !problem(f))), 300); return () => clearTimeout(t); }, [filters]);
  const addFilter = (field = "Source Address", op: Op = "contains", value = "") => { setFilters(fs => [...fs, { id: fid.current++, field, op, value }]); setFOpen(true); };
  const setF = (id: number, patch: Partial<Filter>) => setFilters(fs => fs.map(f => (f.id === id ? { ...f, ...patch } : f)));
  const loaded = useRef("");
  const eff = applied.length ? toSPL(ran, applied, est && loaded.current ? new Set(QE.fields()) : undefined) : ran;
  useEffect(() => { if (initial) { setQ(initial); setRan(initial); track?.("siem", initial); } }, [initial]);
  const res: any = useMemo(() => {
    if (!est || (withLab(st.mode) && !cd)) return { ok: true, rows: [], cols: [], took: 0, loading: true };
    if (loaded.current !== st.mode || w.__cdaQE !== "practice") { QE.load(mergedEstate(est, st.mode, cd)); loaded.current = st.mode; w.__cdaQE = "practice"; }
    const t0 = performance.now(); const r: any = QE.run(eff, "spl", simNow ? { maxTime: simNow / 1000 } : undefined); r.took = performance.now() - t0; return r;
  }, [eff, st.mode, !!est, !!cd, simNow === null ? -1 : Math.floor(simNow / 30000)]);
  const evMode = res.ok && !res.table && (res.rows.length === 0 || res.rows[0]._raw !== undefined);
  const nowT = res.ok && res.rows.length ? Math.max(...res.rows.slice(0, 5000).map((r: any) => r._time ?? 0)) : 0;
  const rows: any[] = !res.ok ? [] : evMode ? res.rows.filter((r: any) => (!range || r._time >= nowT - range) && (!win || (r._time >= win[0] && r._time < win[1]))) : res.rows;
  useEffect(() => { setPage(1); setTab(evMode ? "events" : "stats"); }, [res, range, win]);
  const run = (qq = q) => { setQ(qq); setRan(qq); setWin(null); save((s: Store) => ({ ...s, history: [qq, ...s.history.filter(h => h !== qq)].slice(0, 15) })); track?.("siem", qq); };
  const addTerm = (f: string, v: unknown, neg = false) => { const term = `${neg ? "NOT " : ""}${f}="${String(v).replace(/"/g, '\\"')}"`; const parts = q.split("|"); parts[0] = parts[0].trim() + " " + term; run(parts.join(" |")); setPop(null); };
  const disp = (r: any) => ({ host: r.host ?? r.src_ip ?? "—", source: r.source ?? String(r._table).replace(/_\d+$/, ""), sourcetype: r.sourcetype });
  /* one-line event summary (log-management view): time | type | source → destination | user | host */
  const summ = (r: any) => { const pick = (k: string) => GROUPS[k].map(f => r[f]).find(v => v !== undefined && v !== null && v !== ""); const src = pick("Source Address"), dst = pick("Destination Address") ?? pick("URL / Domain"), u = pick("User"), ev = r.EventID ?? r.action ?? r.Operation ?? r.eventName ?? r.DeliveryAction;
    return [fmt(new Date(r._time * 1000).toISOString()), String(r.index).toUpperCase(), src || dst ? `${src ?? "—"} → ${dst ?? "—"}` : null, u ? `User: ${u}` : null, `Host: ${disp(r).host}`, ev !== undefined ? String(ev) : null].filter(Boolean).join(" | "); };
  /* fields sidebar */
  const fields = useMemo(() => {
    if (!evMode) return [];
    const m = new Map<string, Map<string, number>>(); const sample = rows.slice(0, 5000);
    for (const r of sample) for (const [k, v] of Object.entries(r)) { if (k.startsWith("_") || v === undefined || v === null || v === "") continue; const x = m.get(k) ?? m.set(k, new Map()).get(k)!; const s = String(v); x.set(s, (x.get(s) ?? 0) + 1); }
    return [...m].map(([k, vals]) => ({ k, n: [...vals.values()].reduce((s, x) => s + x, 0), d: vals.size, num: [...vals.keys()].every(x => /^-?\d+(\.\d+)?$/.test(x)), top: [...vals].sort((a, b) => b[1] - a[1]).slice(0, 10), cov: [...vals.values()].reduce((s, x) => s + x, 0) / Math.max(1, sample.length) })).sort((a, b) => a.k.localeCompare(b.k));
  }, [res, range, win]);
  /* timeline */
  const hist = useMemo(() => {
    if (!evMode || !rows.length) return null;
    const ts = rows.map(r => r._time); const lo = Math.min(...ts), hi = Math.max(...ts) + 1, B = 48, span = Math.max(60, (hi - lo) / B);
    const bins = Array.from({ length: B }, (_, i) => ({ a: lo + i * span, b: lo + (i + 1) * span, n: 0 }));
    for (const t of ts) bins[Math.min(B - 1, Math.floor((t - lo) / span))].n++;
    return { bins, max: Math.max(...bins.map(b => b.n)), lo, hi };
  }, [res, range, win]);
  const pages = Math.max(1, Math.ceil(rows.length / per)), pg = Math.min(page, pages);
  const terms = (ran.split("|")[0].match(/"[^"]+"|[^\s=]+=("[^"]*"|\S+)|\S+/g) ?? []).map((x: string) => x.includes("=") ? x.split("=").slice(1).join("=").replace(/"/g, "") : x.replace(/"/g, "")).filter((x: string) => x && !/^(index|sourcetype|NOT|AND|OR|\*)$/i.test(x) && !x.includes("*") && x.length > 2);
  const hl = (s: string) => { if (!terms.length) return s; const re = new RegExp("(" + terms.map((t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "gi"); return s.split(re).map((p, i) => (i % 2 ? <mark>{p}</mark> : p)); };
  const statCols: string[] = res.ok ? (res.cols?.length ? res.cols : Object.keys(rows[0] ?? {})).filter((c: string) => !c.startsWith("_") || c === "_time") : [];
  const FieldEntry = ({ f }: { f: any }) => <div class="spl-fwrap" key={f.k}>
    <button class="spl-f" onClick={() => setPop(pop === f.k ? null : f.k)} aria-expanded={pop === f.k}><span class="spl-ty">{f.num ? "#" : "a"}</span><span class="spl-fk">{f.k}</span> <span class="px-sub">{f.d}</span></button>
    {pop === f.k && <div class="spl-pop" role="dialog" aria-label={`Values of ${f.k}`}>
      <div class="spl-pop-h"><b>{f.k}</b><button class="px-ic spl-pop-x" aria-label="Close" onClick={() => setPop(null)}>×</button><span class="px-sub">{f.d} value{f.d === 1 ? "" : "s"}, {Math.round(f.cov * 100)}% of events</span>
        <label><input type="checkbox" checked={selected.includes(f.k)} onChange={() => setSelected(selected.includes(f.k) ? selected.filter(x => x !== f.k) : [...selected, f.k])} /> Selected</label></div>
      <div class="spl-pop-links"><button class="spl-link" onClick={() => run(`${ran.split("|")[0].trim()} | top limit=20 ${f.k}`)}>Top values</button><button class="spl-link" onClick={() => run(`${ran.split("|")[0].trim()} | rare ${f.k}`)}>Rare values</button><button class="spl-link" onClick={() => run(`${ran.split("|")[0].trim()} ${f.k}=* | stats count by ${f.k} | sort -count`)}>Events with this field</button><button class="spl-link" onClick={() => { addFilter(f.k, "contains"); setPop(null); }}>Filter on this field</button></div>
      <table class="spl-vt"><thead><tr><th>Top 10 Values</th><th>Count</th><th>%</th></tr></thead>
        <tbody>{f.top.map(([v, n]: [string, number]) => <tr><td><button class="spl-link" onClick={() => addTerm(f.k, v)} title="Add to search">{v.length > 60 ? v.slice(0, 58) + "…" : v}</button></td><td>{n}</td><td><span class="spl-pct" style={{ width: Math.round((n / f.n) * 60) + "px" }} />{((n / f.n) * 100).toFixed(1)}%</td></tr>)}</tbody></table>
    </div>}
  </div>;
  const fieldNames = [...new Set([...fields.map(f => f.k), ...selected])].sort((a, b) => a.localeCompare(b));
  const FilterPanel = () => <div class="lf-panel" role="dialog" aria-label="Filters">
    <div class="lf-h"><b>FILTERS ({filters.length})</b><button class="px-ic" aria-label="Close filters" onClick={() => setFOpen(false)}>×</button></div>
    {filters.length === 0 && <p class="px-sub lf-empty">No filters yet. Add one to narrow the events — each filter is translated to SPL below, so you learn the query too.</p>}
    {filters.map(f => { const o = opInfo(f.op), pr = problem(f); return <div class="lf-row" key={f.id}>
      <select value={f.field} onChange={e => setF(f.id, { field: (e.target as HTMLSelectElement).value })} aria-label="Filter field">
        <optgroup label="Common fields">{[...Object.keys(GROUPS), MESSAGE].map(k => <option value={k}>{k}</option>)}</optgroup>
        <optgroup label="All fields in these events">{fieldNames.map(k => <option value={k}>{k}</option>)}</optgroup>
      </select>
      <select value={f.op} onChange={e => setF(f.id, { op: (e.target as HTMLSelectElement).value as Op })} aria-label="Filter operator">{OPS.map(x => <option value={x.op} title={x.hint}>{x.label}</option>)}</select>
      <input value={f.value} disabled={!o.needsValue} placeholder={o.needsValue ? "Value" : "—"} title={o.hint} aria-label="Filter value" aria-invalid={!!pr && f.value !== ""} onInput={e => setF(f.id, { value: (e.target as HTMLInputElement).value })} list={`lf-v-${f.id}`} />
      <datalist id={`lf-v-${f.id}`}>{(fields.find(x => x.k === f.field)?.top ?? []).map(([v]: [string, number]) => <option value={v} />)}</datalist>
      <button class="px-ic lf-x" aria-label="Remove filter" onClick={() => setFilters(fs => fs.filter(x => x.id !== f.id))}>×</button>
      {pr && f.value !== "" && <span class="lf-err">{pr}</span>}
      {GROUPS[f.field] && <span class="lf-map px-sub">checks: {GROUPS[f.field].join(", ")}</span>}
    </div>; })}
    <div class="lf-f"><button class="lf-add" onClick={() => addFilter()}>+ Add filter</button><span class="px-grow" />{filters.length > 0 && <button class="spl-link" onClick={() => setFilters([])}>Clear all</button>}</div>
    {applied.length > 0 && <div class="lf-spl"><span class="px-sub">Same search in SPL:</span><code>{eff}</code><button class="spl-chip" onClick={() => { setFilters([]); setApplied([]); run(eff); }}>Open in search bar</button><button class="spl-chip" onClick={() => { try { navigator.clipboard?.writeText(eff); } catch { /* ignore */ } }}>Copy</button></div>}
  </div>;
  if (res.loading) return <p class="px-empty">Loading the log estate…</p>;
  return (
    <section class="spl">
      <div class="spl-bar">
        <span class="spl-app">Search &amp; Reporting</span>
        <span class="px-grow" />
        <span class="spl-ds">{isAllMode(st.mode) ? "All data: every shift, the lab estate and CaseDesk evidence (index=casedesk)" : st.mode.startsWith("CD-") ? `Lab estate + ${st.mode} case evidence` : `Shift ${st.mode}`}</span>
      </div>
      <div class="lf-bar"><span class="lf-lab">Quick filters <small>(beginner)</small></span>
        <button class={"lf-btn" + (fOpen ? " on" : "")} onClick={() => (filters.length ? setFOpen(!fOpen) : addFilter())} aria-expanded={fOpen}><Ico d="M3 5h18l-7 8v6l-4 2v-8z" /> Filters {filters.length > 0 && <span class="lf-n">{filters.length}</span>}</button>
        {applied.map(f => <span class="lf-chip">{f.field} <i>{opInfo(f.op).label}</i> {opInfo(f.op).needsValue && <b>{f.value}</b>}<button aria-label={`Remove filter ${f.field}`} onClick={() => setFilters(fs => fs.filter(x => x.id !== f.id))}>×</button></span>)}
      </div>
      {fOpen && FilterPanel()}
      <h1 class="spl-h">New Search <small class="spl-hsub">SPL — the way real Splunk works</small></h1>
      <form class="spl-search" onSubmit={e => { e.preventDefault(); run(); }}>
        <span class="spl-gt" aria-hidden="true">&gt;</span>
        <textarea rows={Math.min(4, q.split("\n").length)} value={q} onInput={e => setQ((e.target as HTMLTextAreaElement).value)} onKeyDown={e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); run(); } }} aria-label="Search query (SPL)" spellcheck={false} />
        <select value={range} onChange={e => setRange(+(e.target as HTMLSelectElement).value)} aria-label="Time range">{RANGES.map(([l, v]) => <option value={v}>{l}</option>)}</select>
        <button type="submit" class="spl-go" aria-label="Search">⌕</button>
      </form>
      <div class="spl-hist"><span>Dashboards &amp; saved searches:</span>{([["Events by source", "index=* | stats count by sourcetype | sort -count"], ["Failed logons by account", "index=wineventlog EventID=4625 | stats count by TargetUserName | sort -count"], ["Failed logons by source", "index=wineventlog EventID=4625 | stats count by IpAddress | sort -count"], ["Top web clients", "index=web | stats count by clientip | sort -count | head 20"], ["Blocked proxy traffic", "index=proxy action=blocked | stats count by domain | sort -count"], ["Firewall denies", "index=firewall action=deny | stats count by src_ip dest_port | sort -count"], ["DNS TXT queries", "index=dns qtype=TXT | stats count by query | sort -count"], ["Process creation by host", "index=sysmon EventID=1 | stats count by Computer | sort -count"], ["Email by delivery action", "index=email | stats count by DeliveryAction"], ["Events over time", "index=* | timechart span=1h count"]] as [string, string][]).map(([l, qq]) => <button class="spl-chip" onClick={() => run(qq)} title={qq}>{l}</button>)}</div>
      {st.history.length > 0 && <div class="spl-hist"><span>Recent:</span>{st.history.slice(0, 5).map((h: string) => <button class="spl-chip" onClick={() => run(h)} title={h}>{h.length > 48 ? h.slice(0, 46) + "…" : h}</button>)}</div>}
      {!res.ok ? <div class="spl-err" role="alert">Error in search: {res.error}</div> : <>
        <div class="spl-status"><span class="ok">✓</span> <b>{rows.length.toLocaleString()} {evMode ? "events" : "results"}</b> ({win ? `${fmt(new Date(win[0] * 1000).toISOString())} – ${fmt(new Date(win[1] * 1000).toISOString())}` : RANGES.find(r => r[1] === range)?.[0]}) <span class="px-sub">· {Math.round(res.took)} ms · No Event Sampling</span>{win && <button class="spl-chip" onClick={() => setWin(null)}>Zoom out</button>}</div>
        <div class="spl-tabs" role="tablist">
          <button role="tab" aria-selected={tab === "events"} class={tab === "events" ? "on" : ""} disabled={!evMode} onClick={() => setTab("events")}>Events ({evMode ? rows.length : 0})</button>
          <button role="tab" aria-selected={tab === "stats"} class={tab === "stats" ? "on" : ""} onClick={() => setTab("stats")}>Statistics {evMode ? "" : `(${rows.length})`}</button>
          <button role="tab" aria-selected={tab === "viz"} class={tab === "viz" ? "on" : ""} disabled={evMode} onClick={() => setTab("viz")}>Visualization</button>
        </div>
        {tab === "events" && evMode && <>
          {hist && <div class="spl-tl" aria-label="Timeline: click a bar to zoom in">
            <svg viewBox="0 0 480 60" preserveAspectRatio="none" role="img" aria-label={`${rows.length} events over time`}>{hist.bins.map((b, i) => <rect x={i * 10 + 1} y={60 - (b.n / hist.max) * 56} width="8" height={(b.n / hist.max) * 56} class="spl-bar-r" onClick={() => b.n && setWin([b.a, b.b])}><title>{b.n} events · {fmt(new Date(b.a * 1000).toISOString())}</title></rect>)}</svg>
            <div class="spl-tl-ax"><span>{fmt(new Date(hist.lo * 1000).toISOString())}</span><span>{fmt(new Date(hist.hi * 1000).toISOString())}</span></div>
          </div>}
          <div class="spl-tools">
            <select value={fmtMode} onChange={e => setFmt((e.target as HTMLSelectElement).value as any)} aria-label="Format"><option value="list">List</option><option value="raw">Raw</option><option value="table">Table</option><option value="summary">Summary</option></select>
            <select value={per} onChange={e => { setPer(+(e.target as HTMLSelectElement).value); setPage(1); }} aria-label="Events per page">{[10, 20, 50, 100].map(n => <option value={n}>{n} Per Page</option>)}</select>
            <span class="px-grow" /><Pager page={pg} pages={pages} set={setPage} label="Result pages, top" />
          </div>
          <div class={"spl-body" + (showFields ? "" : " nofields")}>
            <aside class="spl-fields">
              <button class="spl-link" onClick={() => setShowFields(!showFields)}>{showFields ? "‹ Hide Fields" : "›"}</button>
              {showFields && <>
                <h2 class="spl-fh">SELECTED FIELDS</h2>
                {selected.map(k => fields.find(f => f.k === k)).filter(Boolean).map((f: any) => FieldEntry({ f }))}
                <h2 class="spl-fh">INTERESTING FIELDS</h2>
                {fields.filter(f => !selected.includes(f.k) && (allFields || f.cov >= 0.2 || fields.length < 25)).map(f => FieldEntry({ f }))}
                {fields.length >= 25 && fields.some(f => f.cov < 0.2 && !selected.includes(f.k)) && <button class="spl-link spl-more" onClick={() => setAllFields(!allFields)} aria-expanded={allFields}>{allFields ? "− Show only interesting fields" : `+${fields.filter(f => f.cov < 0.2 && !selected.includes(f.k)).length} more fields (in under 20% of events)`}</button>}
              </>}
            </aside>
            <div class="spl-events">
              {fmtMode === "table" ? <div class="px-tw"><table class="px-t spl-tt"><thead><tr><th>_time</th>{[...new Set(["host", ...selected.filter(s => s !== "host" && s !== "source" && s !== "sourcetype")])].map(c => <th>{c}</th>)}<th>_raw</th></tr></thead>
                <tbody>{rows.slice((pg - 1) * per, pg * per).map(r => <tr><td class="px-nowrap">{fmt(new Date(r._time * 1000).toISOString())}</td>{[...new Set(["host", ...selected.filter(s => s !== "host" && s !== "source" && s !== "sourcetype")])].map(c => <td>{c === "host" ? disp(r).host : r[c] ?? ""}</td>)}<td class="px-mono">{hl(r._raw)}</td></tr>)}</tbody></table></div>
              : rows.length === 0 ? <p class="px-empty">No events match.{applied.length > 0 && <> Your {applied.length} filter{applied.length > 1 ? "s" : ""} may be too narrow — <button class="spl-link" onClick={() => setFilters(fs => fs.slice(0, -1))}>remove the last filter</button> or <button class="spl-link" onClick={() => setFilters([])}>clear all</button>.</>}</p>
              : <table class="spl-ev"><thead><tr><th aria-label="Expand">i</th><th>Time</th><th>Event</th></tr></thead>
                <tbody>{rows.slice((pg - 1) * per, pg * per).map(r => { const id = r._table + r._id + r._time; const d = disp(r); return (
                  <tr>
                    <td><button class="px-ic" aria-label="Show event fields" aria-expanded={!!exp[id]} onClick={() => setExp({ ...exp, [id]: !exp[id] })}>{exp[id] ? "▾" : "▸"}</button></td>
                    <td class="spl-time">{fmtSplunk(r._time)}</td>
                    <td>{fmtMode === "summary" ? <div class="spl-sum">{hl(summ(r))}</div> : <div class="spl-raw">{fmtMode === "raw" ? hl(r._raw) : hl(r._raw.length > 420 && !exp[id] ? r._raw.slice(0, 420) + " …" : r._raw)}</div>}
                      {fmtMode === "list" && <div class="spl-meta">{selected.map(s => <span><span class="px-sub">{s} =</span> <button class="spl-link" onClick={() => r[s] !== undefined ? addTerm(s, r[s]) : undefined}>{String((d as any)[s] ?? r[s] ?? "")}</button></span>)}</div>}
                      {exp[id] && fmtMode === "summary" && <div class="spl-raw spl-sumraw">{hl(r._raw)}</div>}
                      {exp[id] && <table class="spl-evf"><thead><tr><th>Field</th><th>Value</th><th>Actions</th></tr></thead><tbody>
                        {Object.entries(r).filter(([k, v]) => !k.startsWith("_") && !k.startsWith("date_") && v !== undefined && v !== null && v !== "").map(([k, v]) => [k === "_table" ? "source" : k, v] as [string, any]).map(([k, v]) => <tr><td>{k}</td><td class="px-mono">{String(v)}</td><td class="px-nowrap"><button class="spl-link" onClick={() => addTerm(k, v)}>+ add</button> <button class="spl-link" onClick={() => addTerm(k, v, true)}>− exclude</button> <button class="spl-link" onClick={() => addFilter(k, "equals", String(v))}>⧩ filter</button></td></tr>)}
                      </tbody></table>}
                    </td>
                  </tr>); })}</tbody></table>}
              <Pager page={pg} pages={pages} set={setPage} label="Result pages, bottom" />
            </div>
          </div>
        </>}
        {tab === "stats" && <div class="px-tw">{rows.length ? <table class="px-t"><thead><tr>{statCols.map(c => <th>{c}</th>)}</tr></thead><tbody>{rows.slice(0, 500).map(r => <tr>{statCols.map(c => <td class={typeof r[c] === "number" ? "n" : ""}>{c === "_time" && typeof r[c] === "number" ? fmt(new Date(r[c] * 1000).toISOString()) : String(r[c] ?? "")}</td>)}</tr>)}</tbody></table> : <p class="px-empty">Your search did not return any results. Try <code>| stats count by host</code>.</p>}</div>}
        {tab === "viz" && !evMode && <Viz rows={rows} cols={statCols} />}
      </>}
      <details class="spl-help"><summary>Search help</summary><p class="px-sub">Search terms, <code>field=value</code>, wildcards <code>*</code>, <code>NOT</code>/<code>OR</code>, then pipes: <code>| stats count by field</code>, <code>| top field</code>, <code>| rare field</code>, <code>| table a b c</code>, <code>| sort -count</code>, <code>| timechart span=5m count</code>, <code>| where</code>, <code>| eval</code>, <code>| rex</code>, <code>| dedup</code>, <code>| head</code>. Indexes: sysmon, wineventlog, linux, web, proxy, firewall, dns, email, azure, aws, o365, av, dlp… and <code>casedesk</code> (every CaseDesk case's raw evidence: <code>index=casedesk case=E06</code>).</p></details>
    </section>
  );
}
function Viz({ rows, cols }: { rows: any[]; cols: string[] }) {
  const num = cols.find(c => rows.every(r => typeof r[c] === "number" || /^\d+(\.\d+)?$/.test(String(r[c] ?? ""))) && c !== "_time");
  const lab = cols.find(c => c !== num) ?? cols[0];
  if (!num) return <p class="px-empty">Visualization needs a numeric column (for example <code>| stats count by host</code>).</p>;
  const data = rows.slice(0, 25).map(r => [lab === "_time" ? fmt(new Date(r._time * 1000).toISOString()).slice(11, 16) : String(r[lab]), +r[num]] as [string, number]);
  const max = Math.max(...data.map(d => d[1]), 1);
  return <div class="spl-viz" role="img" aria-label={`Bar chart of ${num} by ${lab}`}>{data.map(([l, v]) => <div class="spl-vrow"><span title={l}>{l}</span><i style={{ width: `${(v / max) * 100}%` }} /><b>{v}</b></div>)}</div>;
}

/* ================================================================ Endpoint (EDR) */
const SHELLS = /(cmd|powershell|pwsh|bash|sh|zsh|net|net1|whoami|schtasks|reg|wmic|nltest|ipconfig|systeminfo|tasklist|rundll32|mshta|certutil|bitsadmin|sudo|wget|curl|chmod|useradd|history|crontab|ssh|scp|python3?)(\.exe)?$/i;
function hostData(rows: Row[], h: any) {
  const name = String(h.name).toUpperCase(), ip = h.ip;
  const mine = (r: any) => String(r.Computer ?? r.Host ?? r.host ?? r.DeviceName ?? "").toUpperCase() === name;
  const procs: any[] = [], net: any[] = [], term: any[] = [], web: any[] = [], logons: any[] = [];
  for (const x of rows) {
    const r = x.r;
    if (x.table === "Sysmon" && mine(r)) {
      if (+r.EventID === 1) { const p = { t: x.t, pid: r.ProcessId ?? pidOf(String(r.Image) + x.t), name: base(r.Image), parent: base(r.ParentImage), cmd: r.CommandLine ?? "", user: r.User, image: r.Image, pimage: r.ParentImage, hash: r.Hashes, signed: r.Signed }; procs.push(p); if (SHELLS.test(base(r.Image)) || /powershell|cmd\.exe/i.test(String(r.ParentImage))) term.push({ t: x.t, cmd: r.CommandLine || base(r.Image), user: r.User }); }
      if (+r.EventID === 3) net.push({ t: x.t, dst: r.DestinationIp, port: r.DestinationPort, proc: base(r.Image), act: "connection" });
      if (+r.EventID === 22 && r.QueryName) net.push({ t: x.t, dst: r.QueryName, port: 53, proc: base(r.Image), act: "dns query" });
    } else if (x.table === "Auditd" && mine(r)) {
      procs.push({ t: x.t, pid: pidOf(String(r.Exe) + x.t), name: base(r.Exe), parent: base(r.ParentExe), cmd: r.CommandLine ?? "", user: r.User, image: r.Exe, pimage: r.ParentExe });
      if (/bash|sh|zsh|sudo/.test(base(r.ParentExe)) || /bash|sudo/.test(base(r.Exe))) term.push({ t: x.t, cmd: r.CommandLine, user: r.User });
    } else if (x.table === "Firewall" && ip && (r.src_ip === ip || r.dest_ip === ip)) net.push(r.src_ip === ip ? { t: x.t, dst: r.dest_ip, port: r.dest_port, proc: r.proto, act: `outbound · ${r.action} · rule ${r.rule}` } : { t: x.t, dst: r.src_ip, port: r.dest_port, proc: r.proto, act: `inbound · ${r.action} · rule ${r.rule}` });
    else if (x.table === "DNS" && (String(r.host ?? "").toUpperCase() === name || r.src_ip === ip)) net.push({ t: x.t, dst: r.query, port: 53, proc: r.qtype, act: `dns · ${r.answer ?? ""}` });
    else if (x.table === "Proxy" && (String(r.host ?? "").toUpperCase() === name || r.src_ip === ip)) web.push({ t: x.t, url: r.url, method: r.method, status: r.status, action: r.action, user: r.user });
    else if ((x.table === "SecurityEvent" && mine(r) && +r.EventID === 4624) || (x.table === "LinuxAuth" && mine(r) && /accepted/i.test(String(r.Action)))) logons.push({ t: x.t, user: r.TargetUserName ?? r.User, from: r.IpAddress ?? r.SrcIp });
  }
  return { procs, net, term, web, logons };
}
function Endpoint({ soc, est, st, save, host, setToast, cd, track, scen, simNow }: any) {
  useEffect(() => { if (host) track?.("edr", host); }, [host]);
  const outage = outageActive(st, scen, simNow);
  const [q, setQ] = useState("");
  const [tab, setTab] = useState<"procs" | "net" | "term" | "web">("procs");
  const [per, setPer] = useState(10); const [page, setPage] = useState(1); const [exp, setExp] = useState<Record<string, boolean>>({});
  const hosts = useMemo(() => {
    const H = soc.hosts.filter((h: any) => h.ip || h.cls === "endpoint" || h.cls === "server").map((h: any) => ({ ...h }));
    if (cd && withLab(st.mode)) for (const c of Object.values(cd.hosts) as any[]) { const x = H.find((h: any) => h.name.toUpperCase() === c.name); if (x) x.cd = c; else H.push({ id: "cd-" + c.name, name: c.name, ip: c.ip, os: /^(SRV|DC|LNX|ESX)/.test(c.name) ? "Server" : "Windows 11", cls: /^(SRV|DC|LNX|ESX)/.test(c.name) ? "server" : "endpoint", edr: "CaseDesk evidence", cd: c }); }
    return H.sort((a: any, b: any) => a.name.localeCompare(b.name));
  }, [!!cd, st.mode]);
  const rows: Row[] = est ? rowsFor(est, st.mode) : [];
  const active = useMemo(() => { if (!est) return new Set<string>(); const s = new Set<string>(); for (const x of rows) { const n = x.r.Computer ?? x.r.host ?? x.r.Host; if (n) s.add(String(n).toUpperCase()); } hosts.forEach((h: any) => h.cd && s.add(h.name.toUpperCase())); return s; }, [est, st.mode, hosts]);
  const sel = hosts.find((h: any) => h.name.toUpperCase() === String(host ?? "").toUpperCase()) ?? null;
  const data = useMemo(() => {
    if (!sel || !est) return null; const d = hostData(rows, sel); const c = sel.cd;
    if (c) {
      const t0 = (x: any) => Date.parse(x.t) / 1000;
      c.procs.forEach((p: any) => d.procs.push({ t: t0(p), pid: pidOf(p.name + p.case + (p.i ?? "")), name: base(p.name.split(" ")[0]), parent: base(String(p.parent).split(" ")[0]), cmd: p.name + (p.note ? `  — ${p.note}` : ""), user: "", image: p.name, pimage: p.parent, case: p.case, st: p.st }));
      c.net.forEach((n: any) => d.net.push({ t: t0(n), dst: n.name, port: "", proc: "", act: `case ${n.case}${n.st ? " · " + n.st : ""}` }));
      c.term.forEach((x: any) => d.term.push({ t: t0(x), cmd: x.cmd, user: x.user ? `${x.user} · case ${x.case}` : `case ${x.case}` }));
      c.web.forEach((x: any) => d.web.push({ t: t0(x), url: x.url, method: "GET", status: "", action: `case ${x.case}`, user: x.user }));
    }
    return d;
  }, [sel?.id, est, st.mode]);
  useEffect(() => { setPage(1); setExp({}); }, [tab, sel?.id]);
  const list = hosts.filter((h: any) => !q || `${h.name} ${h.ip ?? ""}`.toLowerCase().includes(q.toLowerCase())).sort((a: any, b: any) => (active.has(b.name.toUpperCase()) ? 1 : 0) - (active.has(a.name.toUpperCase()) ? 1 : 0) || a.name.localeCompare(b.name));
  const person = (id: string) => soc.people.find((p: any) => p.id === id);
  const contained = sel && st.contained.includes(sel.name);
  const toggle = () => { if (!sel) return; save((s: Store) => ({ ...s, contained: contained ? s.contained.filter(x => x !== sel.name) : [...s.contained, sel.name], containedAt: { ...s.containedAt, [sel.name]: Date.now() } })); mirror(contained ? "release" : "isolate", sel.id); setToast(contained ? `${sel.name} released from containment.` : `${sel.name} contained — network isolated except the EDR channel.`); };
  const T = data ? { procs: data.procs, net: data.net, term: data.term, web: data.web }[tab] : [];
  const pages = Math.max(1, Math.ceil(T.length / per)), pg = Math.min(page, pages);
  const lastLogin = data?.logons.sort((a, b) => b.t - a.t)[0];
  return (
    <section class="edr">
      <aside class="edr-list">
        <label class="edr-search"><input type="search" placeholder="Search by hostname or IP" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} aria-label="Search hosts" /></label>
        <ul>{list.slice(0, 400).map((h: any) => <li><a href={"#endpoint/" + encodeURIComponent(h.name)} class={sel?.id === h.id ? "on" : ""} ref={el => { if (el && sel?.id === h.id && !(el as any)._sc) { (el as any)._sc = 1; el.scrollIntoView({ block: "nearest" }); } }}><Ico d={I.edr} /><span><b>{h.name}</b><small>{h.ip ?? "no IP"}{active.has(h.name.toUpperCase()) ? " · telemetry" : ""}</small></span></a></li>)}</ul>
      </aside>
      <div class="edr-main">
        {outage && <div class="px-panel px-alarm" style={{ gridColumn: "1 / -1" }}><b>⚠ EDR sensor outage</b> — workstation telemetry is delayed for 15 minutes (instructor event). Use Log Search (sysmon, wineventlog) for process and network evidence meanwhile.</div>}
        {!sel ? <div class="px-panel"><h1 class="px-h">Endpoint Security</h1><p class="px-sub">Pick a host from the list. Hosts with telemetry in the current queue are listed first. Each host shows its processes, network actions, terminal history and browser history from the EDR sensor, and lets you contain it.</p></div>
        : <>
          <div class="px-panel edr-head">
            <dl class="edr-info">
              <dt>Hostname:</dt><dd>{sel.name}</dd><dt>Domain:</dt><dd>CORP</dd><dt>Host IP:</dt><dd>{sel.ip ?? "—"}</dd>
              <dt>OS:</dt><dd>{sel.os}</dd><dt>Primary User:</dt><dd>{sel.user ? String(person(sel.user)?.account ?? sel.user).replace(/^(per|usr)-/, "").replace("-", ".") : "—"}</dd><dt>Client/Server:</dt><dd>{sel.cls === "server" ? "Server" : "Client"}</dd>
              <dt>Last Login:</dt><dd>{lastLogin ? `${fmt(new Date(lastLogin.t * 1000).toISOString())} (${lastLogin.user}${lastLogin.from ? " from " + lastLogin.from : ""})` : sel.lastSeen ?? "—"}</dd><dt>EDR sensor:</dt><dd>{sel.edr}</dd>
            </dl>
            <div class="edr-contain"><span>Containment</span><button role="switch" aria-checked={!!contained} class={"edr-sw" + (contained ? " on" : "")} onClick={toggle}><i /></button><small>{contained ? "Contained" : "Not contained"}</small></div>
          </div>
          <div class="px-panel">
            <div class="edr-tabs" role="tablist">
              {([["procs", "Processes", data?.procs.length], ["net", "Network Action", data?.net.length], ["term", "Terminal History", data?.term.length], ["web", "Browser History", data?.web.length]] as [string, string, number][]).map(([k, l, n]) => <button role="tab" aria-selected={tab === k} class={tab === k ? "on" : ""} onClick={() => setTab(k as any)}>{l} <span class="px-count">{n ?? 0}</span></button>)}
              <span class="px-grow" /><label class="px-sub">Results: <select value={per} onChange={e => { setPer(+(e.target as HTMLSelectElement).value); setPage(1); }}>{[10, 25, 50].map(n => <option value={n}>{n}</option>)}</select></label>
            </div>
            {!est ? <p class="px-empty">Loading telemetry…</p> : !T.length ? <p class="px-empty">No {tab === "procs" ? "process" : tab === "net" ? "network" : tab === "term" ? "terminal" : "browser"} events for {sel.name} in this queue.</p> : <div class="px-tw"><table class="px-t edr-t">
              {tab === "procs" && <><thead><tr><th aria-label="Expand" /><th>Event Time</th><th>Process ID</th><th>Process Name</th><th>Parent Process</th><th>Command Line</th></tr></thead>
                <tbody>{T.slice().sort((a: any, b: any) => b.t - a.t).slice((pg - 1) * per, pg * per).map((p: any, i: number) => { const id = "p" + p.t + i; return <>
                  <tr><td><button class="px-ic" aria-expanded={!!exp[id]} aria-label="Details" onClick={() => setExp({ ...exp, [id]: !exp[id] })}>{exp[id] ? "▾" : "▸"}</button></td><td class="px-nowrap">{fmt(new Date(p.t * 1000).toISOString())}</td><td>{p.pid}</td><td>{p.name}</td><td>{p.parent}</td><td class="px-mono edr-cl">{p.cmd}</td></tr>
                  {exp[id] && <tr class="px-detail"><td colSpan={6}><dl class="px-dl"><dt>User</dt><dd>{p.user}</dd><dt>Image</dt><dd class="px-mono">{p.image}</dd><dt>Parent image</dt><dd class="px-mono">{p.pimage}</dd>{p.hash && <><dt>Hashes</dt><dd class="px-mono">{p.hash} <a href={"#sandbox/" + encodeURIComponent(String(p.hash).replace(/^SHA256=/, ""))}>sandbox</a> · <a href={"#ti/" + encodeURIComponent(String(p.hash).replace(/^SHA256=/, ""))}>intel</a></dd></>}{p.signed && <><dt>Signed</dt><dd>{p.signed}</dd></>}{p.case && <><dt>From case</dt><dd><a href={"#case/" + encodeURIComponent("CD#" + p.case)}>{p.case}</a> · verdict marker {p.st}</dd></>}<dt>Command line</dt><dd class="px-mono">{p.cmd}</dd></dl></td></tr>}
                </>; })}</tbody></>}
              {tab === "net" && <><thead><tr><th>Event Time</th><th>Destination</th><th>Port</th><th>Process / protocol</th><th>Action</th></tr></thead><tbody>{T.slice().sort((a: any, b: any) => b.t - a.t).slice((pg - 1) * per, pg * per).map((n: any) => <tr><td class="px-nowrap">{fmt(new Date(n.t * 1000).toISOString())}</td><td class="px-mono"><a href={"#ti/" + encodeURIComponent(n.dst)}>{n.dst}</a></td><td>{n.port}</td><td>{n.proc}</td><td>{n.act}</td></tr>)}</tbody></>}
              {tab === "term" && <><thead><tr><th>Event Time</th><th>Command</th><th>User</th></tr></thead><tbody>{T.slice().sort((a: any, b: any) => b.t - a.t).slice((pg - 1) * per, pg * per).map((c: any) => <tr><td class="px-nowrap">{fmt(new Date(c.t * 1000).toISOString())}</td><td class="px-mono edr-cl">{c.cmd}</td><td>{c.user}</td></tr>)}</tbody></>}
              {tab === "web" && <><thead><tr><th>Event Time</th><th>URL</th><th>Method</th><th>Status</th><th>Action</th></tr></thead><tbody>{T.slice().sort((a: any, b: any) => b.t - a.t).slice((pg - 1) * per, pg * per).map((b: any) => <tr><td class="px-nowrap">{fmt(new Date(b.t * 1000).toISOString())}</td><td class="px-mono edr-cl">{b.url}</td><td>{b.method}</td><td>{b.status}</td><td>{b.action}</td></tr>)}</tbody></>}
            </table></div>}
            <Pager page={pg} pages={pages} set={setPage} />
          </div>
        </>}
      </div>
    </section>
  );
}

/* ================================================================ Threat Intel */
function useTipData() {
  const [ok, setOk] = useState(!!w.CDA_TIP);
  useEffect(() => { if (ok) return; const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + "assets/data/tip.js"; s.onload = () => setOk(true); document.head.appendChild(s); }, []);
  return ok ? w.CDA_TIP : null;
}
const TI_TYPES: [string, string, RegExp][] = [["URL", "#ff9a52", /^url$/], ["IP", "#ffd45e", /^ipv?6?$/], ["Hash", "#a5e65c", /^(sha256|sha1|md5)$/], ["Domain", "#5cc4ff", /^domain$/]];
function ThreatIntel({ q0, cd, track }: any) {
  const tip = useTipData();
  const [q, setQ] = useState(q0 ?? ""); const [ty, setTy] = useState(""); const [page, setPage] = useState(1); const [sel, setSel] = useState<any>(null);
  useEffect(() => { setQ(q0 ?? ""); if (q0) track?.("ti", q0); }, [q0]);
  const all: any[] = useMemo(() => {
    if (!tip) return [];
    const L: any[] = [...tip.observed, ...tip.intel];
    if (cd) {
      const TY: Record<string, string> = { IP: "ipv4", DOMAIN: "domain", URL: "url", HASH: "sha256", SHA256: "sha256", MD5: "md5", EMAIL: "email", SENDER: "email", FILE: "filename" };
      const byCase = new Map<string, PAlert>((w.CDA_PRACTICE.alerts as PAlert[]).filter(a => (a as any).cd).map(a => [(a as any).cd, a]));
      for (const e of Object.values(cd.ev) as any[]) for (const o of e.obs ?? []) { const ty = TY[String(o[0]).toUpperCase()]; if (!ty) continue; const a = byCase.get(e.id); L.push({ id: "cd-" + e.id + o[1], firstSeen: a?.t ?? "2027-01-01T00:00:00Z", lastSeen: a?.t ?? "2027-01-01T00:00:00Z", type: /^\d+\.\d+\.\d+\.\d+$/.test(o[1]) ? "ipv4" : ty, value: o[1], verdict: a?.truth.v === "TP" ? "malicious" : "clean", feeds: [], src: `CaseDesk ${e.id}`, desc: o[2], tlp: "amber", killChain: null }); }
      for (const x of cd.intel as any[]) L.push({ id: "cdti-" + x.case, firstSeen: x.t, lastSeen: x.t, type: /domain/i.test(x.type) ? "domain" : /ip/i.test(x.type) ? "ipv4" : /hash|sha/i.test(x.type) ? "sha256" : "url", value: x.ioc ?? x.value, verdict: /low|clean|benign/i.test(x.verdict) ? "clean" : "malicious", feeds: [], src: `CaseDesk ${x.case} · score ${x.score}`, desc: (x.facts ?? []).map((f: any[]) => f.join(": ")).join(" · "), tlp: "amber" });
    }
    return L.sort((a, b) => String(b.firstSeen).localeCompare(String(a.firstSeen)));
  }, [tip, !!cd]);
  const feeds = useMemo(() => new Map<string, string>((tip?.feeds.feeds ?? []).map((f: any) => [f.id, f.name])), [tip]);
  if (!tip) return <p class="px-empty">Loading threat intelligence…</p>;
  const ql = q.trim().toLowerCase().replace(/\[\.\]/g, ".").replace(/^hxxp/, "http");
  const list = all.filter(i => (!ty || TI_TYPES.find(t => t[0] === ty)![2].test(i.type)) && (!ql || String(i.value).toLowerCase().includes(ql) || String(i.desc ?? "").toLowerCase().includes(ql)));
  const PER = 15, pages = Math.max(1, Math.ceil(list.length / PER)), pg = Math.min(page, pages);
  return (
    <section>
      <div class="ti-cards">{TI_TYPES.map(([l, c, re]) => <button class={"ti-card" + (ty === l ? " on" : "")} aria-pressed={ty === l} style={`--c:${c}`} onClick={() => { setTy(ty === l ? "" : l); setPage(1); }}><b>{all.filter(i => re.test(i.type)).length.toLocaleString()}</b><span>{l}</span></button>)}</div>
      <div class="px-filters"><input type="search" placeholder="Search everywhere (value, defanged values accepted)" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(1); }} aria-label="Search intel" />
        <select value={ty} onChange={e => setTy((e.target as HTMLSelectElement).value)} aria-label="Type"><option value="">All types</option>{TI_TYPES.map(t => <option>{t[0]}</option>)}</select><span class="px-sub">{list.length.toLocaleString()} results</span></div>
      <div class="px-panel px-tw"><table class="px-t">
        <thead><tr><th>Date</th><th>Data Type</th><th>Data</th><th>Tag</th><th>Data Source</th></tr></thead>
        <tbody>{list.slice((pg - 1) * PER, pg * PER).map(i => <tr class="px-click" onClick={() => { setSel(i); track?.("ti", i.value ?? ""); }} tabIndex={0} onKeyDown={e => e.key === "Enter" && setSel(i)}>
          <td class="px-nowrap">{fmt(i.firstSeen)}</td><td>{String(i.type).toUpperCase()}</td><td class="px-mono ti-v">{i.value}</td>
          <td><span class={"ti-tag v-" + i.verdict}>{i.verdict}{i.killChain ? ` · ${i.killChain}` : ""}</span></td><td>{(i.feeds ?? []).map((f: string) => feeds.get(f) ?? f).join(", ") || i.src}</td></tr>)}
          {!list.length && <tr><td colSpan={5} class="px-empty">No intelligence matches “{q}”. No match is not the same as clean — check the logs and the sandbox too.</td></tr>}</tbody>
      </table></div>
      <Pager page={pg} pages={pages} set={setPage} />
      {sel && <div class="px-drawer" role="dialog" aria-label="Indicator details"><button class="px-x" onClick={() => setSel(null)} aria-label="Close">×</button>
        <h2 class="px-mono">{sel.value}</h2>
        <dl class="px-dl"><dt>Type</dt><dd>{sel.type}</dd><dt>Verdict</dt><dd><span class={"ti-tag v-" + sel.verdict}>{sel.verdict}</span></dd><dt>First / last seen</dt><dd>{fmt(sel.firstSeen)} → {fmt(sel.lastSeen)}</dd><dt>Valid until</dt><dd>{sel.validUntil ? fmt(sel.validUntil) : "—"}</dd><dt>TLP</dt><dd>{sel.tlp}</dd>
          {sel.actor && <><dt>Actor</dt><dd>{sel.actor}</dd></>}{sel.campaign && <><dt>Campaign</dt><dd>{sel.campaign}</dd></>}<dt>Kill chain</dt><dd>{sel.killChain ?? "—"}</dd><dt>Sources</dt><dd>{(sel.feeds ?? []).map((f: string) => feeds.get(f) ?? f).join(", ")}</dd>{sel.desc && <><dt>Description</dt><dd>{sel.desc}</dd></>}</dl>
        <a class="px-btn" href={(w.CDA_ROOT ?? "") + "tip/indicator.html#" + encodeURIComponent(sel.id)}>Open in the full TIP</a> <a class="px-btn" href={"#logs/" + encodeURIComponent(`index=* "${sel.value}"`)}>Search logs</a></div>}
    </section>
  );
}

/* ================================================================ Email Gateway */
function EmailGateway({ est, st, save, P, open0, setToast, simNow, cd, track }: any) {
  useEffect(() => { if (open0) track?.("email", open0); }, [open0]);
  const [q, setQ] = useState(""); const [fl, setFl] = useState(""); const [page, setPage] = useState(1);
  const rows: Row[] = est ? rowsFor(est, st.mode) : [];
  const mails = useMemo(() => {
    const out = rows.filter(x => x.table === "EmailEvents" && (!simNow || x.t * 1000 <= simNow)).map(x => {
      const subj = String(x.r.Subject ?? ""); const box = P.mails[x.sc] ?? {};
      const mid = Object.keys(box).find(m => (box[m].h.match(/^Subject: (.*)$/m)?.[1] ?? "").trim() === subj.trim());
      return { id: `${x.sc}:${x.r.NetworkMessageId ?? x.t}:${x.r.RecipientEmailAddress}`, sc: x.sc, mid, t: x.t, r: x.r };
    });
    if (cd && withLab(st.mode)) for (const e of cd.emails as any[]) {
      if (st.mode.startsWith("CD-") && !(P.alerts as PAlert[]).some(a => a.k === e.k && a.sc === st.mode)) continue;
      const h = (n: RegExp) => ((e.hdr ?? []).find((x: any[]) => n.test(x[0])) ?? [])[1] ?? "";
      out.push({ id: "cd:" + e.k, sc: "CD", mid: undefined, t: Date.parse(e.t) / 1000, cd: e, r: { SenderFromAddress: String(h(/^from$/i)).replace(/^.*<([^>]+)>.*$/, "$1"), RecipientEmailAddress: h(/^(to|user|recipients?)$/i), Subject: h(/^subject$/i) || e.title, DeliveryAction: String(h(/^(action|gateway)$/i)).split(/[;·]/)[0] || "Delivered" } } as any);
    }
    return out.sort((a: any, b: any) => b.t - a.t);
  }, [est, st.mode, !!cd, simNow === null ? -1 : Math.floor(simNow / 10000)]);
  const sel = open0 ? mails.find(m => m.id === open0 || `${m.sc}:${m.mid}` === open0) : null;
  if (!est) return <p class="px-empty">Loading the mail gateway…</p>;
  const act = (m: any) => (st.deleted.includes(m.id) ? "Deleted" : String(m.r.DeliveryAction ?? "Delivered"));
  const list = mails.filter(m => (!fl || act(m).toLowerCase().startsWith(fl)) && (!q || `${m.r.SenderFromAddress} ${m.r.RecipientEmailAddress} ${m.r.Subject}`.toLowerCase().includes(q.toLowerCase())));
  const PER = 12, pages = Math.max(1, Math.ceil(list.length / PER)), pg = Math.min(page, pages);
  if (sel && (sel as any).cd) {
    const e = (sel as any).cd, del = st.deleted.includes(sel.id), k = e.k;
    return (
      <section>
        <a class="px-back" href="#email"><Ico d={I.back} /> All emails</a>
        <div class="px-panel mail">
          <h1 class="px-h">{sel.r.Subject}</h1>
          <table class="px-t"><tbody>{(e.hdr ?? []).map((x: any[]) => <tr><th style={{ width: "180px" }}>{x[0]}</th><td class="px-mono">{x[1]}</td></tr>)}</tbody></table>
          {e.checks && <div class="px-row">{e.checks.map((c: any[]) => <span class="px-chip" style={{ borderColor: "#" + c[2], color: "#" + c[2], background: "transparent" }}>{c[0]}: {c[1]}</span>)}</div>}
          <div class="px-row"><button class="px-btn" disabled={del} onClick={() => { save((s: Store) => ({ ...s, deleted: [...s.deleted, sel.id] })); mirror("quarantine", sel.id, { note: "email deleted from mailbox" }); setToast("Email deleted from the recipient's mailbox."); }}>Delete from mailbox</button>
            {del && <button class="px-btn" onClick={() => save((s: Store) => ({ ...s, deleted: s.deleted.filter(x => x !== sel.id) }))}>Restore</button>}
            <a class="px-btn" href={"#case/" + encodeURIComponent(k)}>Open the alert</a></div>
          <h3>Message</h3><div class="mail-body px-pre">{Array.isArray(e.body) ? e.body.join("\n") : e.body ?? "(Body not archived — headers only.)"}</div>
          {e.raw?.length > 0 && <details open><summary>Raw headers</summary><pre class="px-pre">{e.raw.join("\n")}</pre></details>}
        </div>
      </section>
    );
  }
  if (sel) {
    const box = sel.mid ? P.mails[sel.sc][sel.mid] : null; const r = sel.r;
    const del = st.deleted.includes(sel.id);
    const links = [...new Set([...(String(box?.body ?? "").match(/https?:\/\/[^\s)\]]+/g) ?? []), ...(r.Url ? [r.Url] : [])])];
    const att = box?.att?.length ? box.att : r.AttachmentName ? [[r.AttachmentName, r.AttachmentSHA256, ""]] : [];
    return (
      <section>
        <a class="px-back" href="#email"><Ico d={I.back} /> All emails</a>
        <div class="px-panel mail">
          <h1 class="px-h">{r.Subject}</h1>
          <dl class="px-dl"><dt>From</dt><dd>{r.SenderFromAddress}</dd><dt>To</dt><dd>{r.RecipientEmailAddress}</dd><dt>Date</dt><dd>{fmt(new Date(sel.t * 1000).toISOString())}</dd><dt>SMTP address</dt><dd>{r.SenderIp ?? (box?.h.match(/\[([0-9a-f.:]+)\]/i)?.[1] ?? "—")}</dd>
            <dt>Authentication</dt><dd>SPF <b class={r.SPF === "pass" ? "ok" : "bad"}>{r.SPF}</b> · DKIM <b class={r.DKIM === "pass" ? "ok" : "bad"}>{r.DKIM}</b> · DMARC <b class={r.DMARC === "pass" ? "ok" : "bad"}>{r.DMARC}</b></dd>
            <dt>Action</dt><dd><b>{del ? "Deleted by analyst" : r.DeliveryAction}</b></dd></dl>
          <div class="px-row"><button class="px-btn" disabled={del} onClick={() => { save((s: Store) => ({ ...s, deleted: [...s.deleted, sel.id] })); mirror("quarantine", sel.id, { note: "email deleted from mailbox" }); setToast("Email deleted from the recipient's mailbox."); }}>Delete from mailbox</button>
            {del && <button class="px-btn" onClick={() => save((s: Store) => ({ ...s, deleted: s.deleted.filter(x => x !== sel.id) }))}>Restore</button>}
            <a class="px-btn" href={"#logs/" + encodeURIComponent(`index=email SenderFromAddress="${r.SenderFromAddress}"`)}>Find similar emails</a></div>
          {box && <details><summary>Headers</summary><pre class="px-pre">{box.h}</pre></details>}
          <h3>Message</h3><div class="mail-body px-pre">{box?.body ?? "(The gateway kept metadata only for this message — no body was archived.)"}</div>
          {links.length > 0 && <><h3>Links</h3><ul>{links.map(u => <li class="px-mono">{u.replace(/\./g, "[.]").replace(/^http/, "hxxp")} · <a href={"#ti/" + encodeURIComponent(new URL(u).hostname)}>intel</a> · <a href={"#logs/" + encodeURIComponent(`index=proxy "${new URL(u).hostname}"`)}>who visited?</a></li>)}</ul></>}
          {att.length > 0 && <><h3>Attachments</h3><ul>{att.map((x: string[]) => <li><b>{x[0]}</b> {x[2] && <span class="px-sub">({x[2]})</span>}<br /><span class="px-mono">{x[1]}</span>{x[1] && <> · <a href={"#sandbox/" + encodeURIComponent(x[1])}>analyse in sandbox</a></>}</li>)}</ul></>}
        </div>
      </section>
    );
  }
  return (
    <section>
      <div class="px-filters">
        <input type="search" placeholder="Search sender, recipient, subject" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(1); }} aria-label="Search emails" />
        <select value={fl} onChange={e => { setFl((e.target as HTMLSelectElement).value); setPage(1); }} aria-label="Final action"><option value="">All emails</option><option value="delivered">Delivered</option><option value="blocked">Blocked</option><option value="junk">Junk</option><option value="quarantined">Quarantined</option><option value="deleted">Deleted</option></select>
        <span class="px-grow" /><span class="px-badge">{list.length} emails</span>
      </div>
      <div class="px-panel px-tw"><table class="px-t mail-t">
        <thead><tr><th>Date</th><th>Sender</th><th>Recipients</th><th>Subject</th><th>Final Action</th></tr></thead>
        <tbody>{list.slice((pg - 1) * PER, pg * PER).map(m => <tr class="px-click" tabIndex={0} onClick={() => go("email/" + encodeURIComponent(m.id))} onKeyDown={e => e.key === "Enter" && go("email/" + encodeURIComponent(m.id))}>
          <td class="px-nowrap">{fmt(new Date(m.t * 1000).toISOString())}</td><td>{m.r.SenderFromAddress}</td><td>{m.r.RecipientEmailAddress}</td><td>{m.r.Subject}</td><td>{act(m)}</td></tr>)}
          {!list.length && <tr><td colSpan={5} class="px-empty">No emails.</td></tr>}</tbody>
      </table></div>
      <Pager page={pg} pages={pages} set={setPage} />
    </section>
  );
}

/* ================================================================ Sandbox */
function Sandbox({ P, q0, cd, track }: any) {
  const [q, setQ] = useState(q0 ?? "");
  useEffect(() => { setQ(q0 ?? ""); if (q0) track?.("sandbox", q0); }, [q0]);
  const reps = Object.entries({ ...(P.sandbox as Record<string, any>), ...(cd?.sandbox ?? {}) }) as [string, any][];
  const ql = q.trim().toLowerCase().replace(/^sha256=/, "");
  const hit = ql ? reps.filter(([h, r]) => h.toLowerCase() === ql || h.toLowerCase().startsWith(ql) || String(r.file).toLowerCase().includes(ql)) : [];
  const one = hit.length === 1 ? hit[0] : null;
  return (
    <section>
      <div class="sb-cards">
        {[["Windows", "Analyse Windows malware on a simulated analyst VM with process, file, registry and event-log tools.", "vm/windows.html"], ["Linux", "Analyse Linux malware on a simulated analyst VM with a shell, file system and logs.", "vm/linux.html"]].map(([n, d, h]) => <div class="px-panel sb-card"><div class="sb-ic" aria-hidden="true">{n === "Windows" ? "⊞" : "🐧"}</div><h2>{n}</h2><p class="px-sub">{d}</p><a class="px-btn" href={(w.CDA_ROOT ?? "") + h}>Connect ⚡</a></div>)}
      </div>
      <div class="px-panel">
        <h2>Automated analysis</h2>
        <div class="px-filters"><input type="search" placeholder="SHA-256 hash or file name" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} aria-label="Hash or file name" /><span class="px-sub">{reps.length} reports in the sandbox</span></div>
        {!ql ? <ul class="sb-list">{reps.map(([h, r]) => <li><button class="spl-link" onClick={() => setQ(h)}>{r.file}</button> <span class={"sb-v v-" + String(r.verdict).toLowerCase()}>{r.verdict}</span></li>)}</ul>
          : !hit.length ? <p class="px-empty">No report for “{q}”. The file was never submitted — check Threat Intel and the endpoint instead.</p>
          : !one ? <ul class="sb-list">{hit.map(([h, r]) => <li><button class="spl-link" onClick={() => setQ(h)}>{r.file}</button> <span class="px-mono px-sub">{h}</span></li>)}</ul>
          : (() => { const [h, r] = one; return (
            <div class="sb-rep">
              <div class="sb-head"><div><h3>{r.file}</h3><p class="px-mono px-sub">{h}</p><p class="px-sub">{r.meta}</p></div><div class={"sb-score v-" + String(r.verdict).toLowerCase()}><b>{r.score}</b><span>{r.verdict}</span></div></div>
              <h4>Signatures</h4><ul class="sb-sigs">{r.sigs.map((s: string[]) => <li class={s[1]}>{s[1] === "bad" ? "●" : s[1] === "warn" ? "▲" : "○"} {s[0]}</li>)}</ul>
              <h4>Process tree</h4><ul class="sb-tree">{r.procs.map((p: any[]) => <li style={{ paddingLeft: p[0] * 20 + "px" }} class={p[3]}>└ <b>{p[1]}</b> <span class="px-mono">{p[2]}</span></li>)}</ul>
              <h4>Network</h4>{r.net.length ? <table class="px-t"><tbody>{r.net.map((n: string[]) => <tr><td>{n[0]}</td><td class="px-mono">{n[1]}</td><td>{n[2]}</td></tr>)}</tbody></table> : <p class="px-sub">No network activity.</p>}
            </div>); })()}
      </div>
    </section>
  );
}

/* ================================================================ SOAR */
const PLAYBOOKS: [string, string, RegExp, string[]][] = [
  ["PB-01", "IOC enrichment", /./, ["Extract indicators", "Look up each in Threat Intel", "Count sightings in Log Search", "Write the summary to the case"]],
  ["PB-02", "Phishing triage & purge", /phish|email|mail/i, ["Extract sender, links and attachments", "Enrich in Threat Intel and the Sandbox", "Approval gate", "Purge the message from mailboxes", "Block the sender at the gateway", "Block malicious domains and IPs", "Notify the recipient"]],
  ["PB-03", "Malware containment", /malware|endpoint|apt|privilege|web shell|c2|tunnel/i, ["Extract hashes, hosts and C2", "Enrich hashes in the Sandbox", "Approval gate", "Isolate the host", "Block the hash on all endpoints", "Block C2 domains and IPs", "Open an ITSM incident"]],
  ["PB-04", "Compromised account", /identity|account|logon|credential|mfa/i, ["Confirm risky sign-ins", "Approval gate", "Disable the account and revoke sessions", "Block the source IP", "Notify the user's manager"]],
  ["PB-05", "Web attack block", /web|sql|xss|injection/i, ["Extract the attacker IP and URL", "Check for a planned test", "Approval gate", "Block the source IP at the edge", "Create a WAF rule ticket"]],
  ["PB-06", "Cloud key compromise", /cloud|aws|azure|key/i, ["Extract the identity and source IP", "Approval gate", "Disable the access key / identity", "Block the source IP", "Open a cloud incident"]],
];
const IPV4 = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g, DOM = /\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:example|com|net|org|io|site|ru|cn))\b/gi, SHA = /\b[a-f0-9]{64}\b/gi, MAILRE = /\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g;
function extract(a: PAlert) {
  const txt = a.f.map(x => x[1]).join(" ");
  const priv = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
  return { ip: [...new Set((txt.match(IPV4) ?? []).filter(x => !priv.test(x)))], domain: [...new Set((txt.replace(MAILRE, m => m.split("@")[1]).match(DOM) ?? []).map(x => x.toLowerCase()).filter(x => x !== "corp.example" && !x.endsWith(".corp.example")))], hash: [...new Set(txt.match(SHA) ?? [])], sender: [...new Set((txt.match(MAILRE) ?? []).filter(x => !x.endsWith("@corp.example")))], host: fieldOf(a, /^host(name)?$/i, /^computer$/i)?.split(" ")[0], user: fieldOf(a, /^user$/i, /^account$/i)?.replace(/\s*\(.*$/, "").replace(/^CORP\\?/i, "") };
}
function Soar({ st, save, byK, visible, alertK, setToast }: any) {
  const [k, setK] = useState<string>(alertK ?? Object.keys(st.owned).find(x => !st.closed[x]) ?? (visible[0]?.k ?? ""));
  useEffect(() => { if (alertK) setK(alertK); }, [alertK]);
  const a: PAlert | undefined = byK.get(k);
  const fits = a ? PLAYBOOKS.filter(p => p[2].test(`${a.type} ${a.rule}`)) : [];
  const [pb, setPb] = useState<string>("");
  const P = PLAYBOOKS.find(p => p[0] === (pb || fits[fits.length - 1]?.[0])) ?? PLAYBOOKS[0];
  const x = a ? extract(a) : null;
  const plan: Block[] = !a || !x ? [] : [
    ...(/purge/i.test(P[3].join()) ? st.deleted.includes("cd:" + a.k) ? [] : [{ id: "", kind: "url", value: `purge mail for ${a.rule}`, t: 0, src: P[0] } as Block] : []),
    ...(/sender/i.test(P[3].join()) ? x.sender.map(v => ({ id: "", kind: "sender", value: v, t: 0, src: P[0] } as Block)) : []),
    ...(/block (malicious domains|c2|the source ip)|block the source ip|c2 domains/i.test(P[3].join()) ? [...x.ip.map(v => ({ id: "", kind: "ip", value: v, t: 0, src: P[0] } as Block)), ...x.domain.map(v => ({ id: "", kind: "domain", value: v, t: 0, src: P[0] } as Block))] : []),
    ...(/hash/i.test(P[3].join()) ? x.hash.map(v => ({ id: "", kind: "hash", value: v, t: 0, src: P[0] } as Block)) : []),
    ...(/disable/i.test(P[3].join()) && x.user ? [{ id: "", kind: "account", value: x.user, t: 0, src: P[0] } as Block] : []),
  ] as Block[];
  const isolate = !!(a && x?.host && /isolate/i.test(P[3].join()));
  const runs: Run[] = st.runs.filter((r: Run) => r.alert === k);
  const approve = () => {
    if (!a) return; const t = Date.now(); const acts = plan.filter(b => !b.value.startsWith("purge")).map((b, i) => ({ ...b, id: `${t}-${i}`, t, alert: a.k }));
    const log = [`${new Date(t).toLocaleTimeString()} · ${P[1]} approved by ${me()}`, ...acts.map(b => `blocked ${b.kind} ${b.value}`), ...(isolate ? [`isolated ${x!.host}`] : []), ...(plan.some(b => b.value.startsWith("purge")) ? ["purged the message from mailboxes"] : [])];
    save((s: Store) => ({ ...s, blocks: [...s.blocks, ...acts], contained: isolate && !s.contained.includes(x!.host!) ? [...s.contained, x!.host!] : s.contained, deleted: plan.some(b => b.value.startsWith("purge")) ? [...s.deleted, "cd:" + a.k] : s.deleted, runs: [...s.runs, { id: "run-" + t, pb: P[0], alert: a.k, t, status: "completed", acts, log }] }));
    acts.forEach(b => mirror(b.kind === "account" ? "disable" : b.kind === "sender" ? "block-sender" : "block", b.value, { ref: a.k }));
    if (isolate) mirror("isolate", x!.host!, { ref: a.k });
    setToast(`${P[1]} ran: ${acts.length} block${acts.length === 1 ? "" : "s"}${isolate ? `, ${x!.host} isolated` : ""}.`);
  };
  const rollback = (r: Run) => { save((s: Store) => ({ ...s, blocks: s.blocks.filter(b => !r.acts.some(x => x.id === b.id)), runs: s.runs.map(y => (y.id === r.id ? { ...y, status: "rolled back", log: [...y.log, `${new Date().toLocaleTimeString()} · rolled back by ${me()}`] } : y)) })); setToast("Playbook actions rolled back."); };
  return (
    <section>
      <h1 class="px-h">SOAR</h1>
      <div class="px-filters"><label class="px-sub">Alert <select value={k} onChange={e => setK((e.target as HTMLSelectElement).value)} style={{ maxWidth: "min(640px, 86vw)" }}>{(visible as PAlert[]).slice(0, 900).map(x => <option value={x.k}>{(x as any).label ?? x.id} · {x.rule}</option>)}</select></label></div>
      {!a ? <p class="px-empty">Pick an alert.</p> : <div class="px-case">
        <div>
          <div class="px-panel"><h2>Playbook</h2>
            <div class="px-opts">{PLAYBOOKS.map(p => <label class={P[0] === p[0] ? "on" : ""}><input type="radio" name="pb" checked={P[0] === p[0]} onChange={() => setPb(p[0])} /><span><b>{p[0]}</b> {p[1]}{fits.some(f => f[0] === p[0]) && p[0] !== "PB-01" ? <span class="px-chip">fits</span> : ""}</span></label>)}</div>
            <ol class="soar-steps">{P[3].map(s => <li class={/approval/i.test(s) ? "gate" : ""}>{s}</li>)}</ol>
          </div>
          <div class="px-panel"><h2>Planned actions <small class="px-sub">wait at the approval gate</small></h2>
            {!plan.length && !isolate ? <p class="px-sub">This playbook only enriches — nothing to change for this alert.</p> : <ul>{plan.map(b => <li><span class="px-chip">{b.kind}</span> <span class="px-mono">{b.value}</span></li>)}{isolate && <li><span class="px-chip">isolate</span> {x!.host}</li>}</ul>}
            <p class="px-sub">Indicators extracted from the alert: {[...x!.ip, ...x!.domain, ...x!.sender, ...x!.hash.map(h => h.slice(0, 12) + "…")].join(", ") || "none"}.</p>
            <button class="px-btn pri" disabled={!plan.length && !isolate} onClick={approve}>Approve and run</button> <a class="px-btn" href={"#case/" + encodeURIComponent(a.k)}>Open the case</a>
          </div>
        </div>
        <aside><div class="px-panel"><h3>Run history</h3>{!runs.length ? <p class="px-sub">No runs for this alert.</p> : runs.slice().reverse().map(r => <div class="soar-run"><b>{r.pb}</b> · {r.status}<pre class="px-pre">{r.log.join("\n")}</pre>{r.status === "completed" && r.acts.length > 0 && <button class="px-btn sm" onClick={() => rollback(r)}>Roll back</button>}</div>)}</div></aside>
      </div>}
    </section>
  );
}

/* ================================================================ Firewall & blocks */
function Firewall({ st, save, setToast, byK }: any) {
  const [tab, setTab] = useState<"blocks" | "hosts" | "accounts" | "mail">("blocks");
  const [kind, setKind] = useState<Block["kind"]>("ip"); const [val, setVal] = useState("");
  const blocks: Block[] = st.blocks.filter((b: Block) => b.kind !== "account"), accts: Block[] = st.blocks.filter((b: Block) => b.kind === "account");
  const add = () => { const v = val.trim(); if (!v) return; save((s: Store) => ({ ...s, blocks: [...s.blocks, { id: "m-" + Date.now(), kind, value: v, t: Date.now(), src: "manual" }] })); mirror(kind === "account" ? "disable" : kind === "sender" ? "block-sender" : "block", v); setVal(""); setToast(`${kind} ${v} blocked.`); };
  const del = (b: Block) => { save((s: Store) => ({ ...s, blocks: s.blocks.filter(x => x.id !== b.id) })); mirror("unblock", b.value); };
  return (
    <section>
      <h1 class="px-h">Firewall &amp; Blocks</h1>
      <p class="px-sub">Every deny rule, isolated host, disabled account and purged email from your cases, playbooks and manual actions. Firewall traffic itself is in <a href={"#logs/" + encodeURIComponent("index=firewall | stats count by action rule | sort -count")}>Log Search (index=firewall)</a>.</p>
      <div class="edr-tabs" role="tablist">{([["blocks", "Deny list", blocks.length], ["hosts", "Isolated hosts", st.contained.length], ["accounts", "Disabled accounts", accts.length], ["mail", "Purged emails", st.deleted.length]] as [string, string, number][]).map(([k, l, n]) => <button role="tab" aria-selected={tab === k} class={tab === k ? "on" : ""} onClick={() => setTab(k as any)}>{l} <span class="px-count">{n}</span></button>)}</div>
      <div class="px-panel">
        {(tab === "blocks" || tab === "accounts") && <div class="px-filters"><select value={tab === "accounts" ? "account" : kind} onChange={e => setKind((e.target as HTMLSelectElement).value as any)} aria-label="Type" disabled={tab === "accounts"}>{(tab === "accounts" ? ["account"] : ["ip", "domain", "url", "hash", "sender"]).map(x => <option>{x}</option>)}</select><input placeholder={tab === "accounts" ? "account name" : "value to block"} value={val} onInput={e => { setVal((e.target as HTMLInputElement).value); if (tab === "accounts") setKind("account"); }} aria-label="Value" /><button class="px-btn pri" onClick={add}>{tab === "accounts" ? "Disable" : "Add deny rule"}</button></div>}
        {(tab === "blocks" || tab === "accounts") && <div class="px-tw"><table class="px-t"><thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Alert</th><th>Added</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>
          {(tab === "blocks" ? blocks : accts).slice().reverse().map(b => <tr><td>{b.kind}</td><td class="px-mono">{b.value}</td><td>{b.src}</td><td>{b.alert && byK.get(b.alert) ? <a href={"#case/" + encodeURIComponent(b.alert)}>{byK.get(b.alert).rule}</a> : "—"}</td><td class="px-nowrap">{new Date(b.t).toLocaleString()}</td><td><button class="px-btn sm" onClick={() => del(b)}>Remove</button></td></tr>)}
          {!(tab === "blocks" ? blocks : accts).length && <tr><td colSpan={6} class="px-empty">Nothing yet. Playbooks and manual actions add entries here.</td></tr>}</tbody></table></div>}
        {tab === "hosts" && <ul>{st.contained.map((h: string) => <li><a href={"#endpoint/" + encodeURIComponent(h)}>{h}</a> <button class="px-btn sm" onClick={() => { save((s: Store) => ({ ...s, contained: s.contained.filter(x => x !== h) })); mirror("release", h); }}>Release</button></li>)}{!st.contained.length && <li class="px-sub">No isolated hosts.</li>}</ul>}
        {tab === "mail" && <ul>{st.deleted.map((m: string) => <li><a href={"#email/" + encodeURIComponent(m)}>{m}</a></li>)}{!st.deleted.length && <li class="px-sub">No purged emails.</li>}</ul>}
      </div>
    </section>
  );
}

/* ================================================================ Dashboard / Reports / Docs */
function Donut({ data }: { data: [string, number][] }) {
  const tot = data.reduce((s, d) => s + d[1], 0) || 1; let acc = 0; const R = 60, C = 2 * Math.PI * R;
  return (
    <div class="dn"><svg viewBox="0 0 160 160" role="img" aria-label={data.map(d => `${d[0]} ${d[1]}`).join(", ")}>
      <circle cx="80" cy="80" r={R} fill="none" stroke="#2a3550" stroke-width="22" />
      {data.map(([k, v]) => { const len = (v / tot) * C; const el = <circle cx="80" cy="80" r={R} fill="none" stroke={SEVC[k]} stroke-width="22" stroke-dasharray={`${len} ${C - len}`} stroke-dashoffset={-acc} transform="rotate(-90 80 80)" />; acc += len; return el; })}
      <text x="80" y="78" text-anchor="middle" class="dn-n">{data.reduce((s, d) => s + d[1], 0)}</text><text x="80" y="98" text-anchor="middle" class="dn-l">Alerts</text></svg>
      <ul class="dn-leg">{data.map(([k, v]) => <li><i style={{ background: SEVC[k] }} />{sevName(k)} <b>{v}</b></li>)}</ul></div>
  );
}
function Dashboard({ P, st, visible, pool, scen, simNow, save }: any) {
  const closed: CaseRec[] = Object.values(st.closed as Record<string, CaseRec>).filter(c => (visible as PAlert[]).some(a => a.k === c.k));
  const m = shiftMetrics(visible, closed);
  const open = (visible as PAlert[]).filter(a => !st.closed[a.k]).sort((a, b) => ["CRITICAL", "HIGH", "MEDIUM", "LOW"].indexOf(a.sev) - ["CRITICAL", "HIGH", "MEDIUM", "LOW"].indexOf(b.sev)).slice(0, 8);
  return (
    <section>
      <div class="px-panel dsh-head"><div><h1 class="px-h">{scen ? scen.title : "Practice queue — every alert"}</h1><p class="px-sub">{scen ? scen.blurb : `${P.alerts.length} alerts from ${P.scenarios.length} shifts. Pick a shift in the top bar to run it against the clock.`}</p>
        {scen && <p class="px-sub">Level {scen.level}{scen.tier ? ` · ${scen.tier}` : ""} · {Math.round(scen.dur / 60)} minutes · skills: {scen.skills.join(", ")}</p>}</div>
        {scen && <div class="dsh-timer">{st.shiftStart ? <>Shift clock <b>{fmt(new Date(simNow).toISOString()).slice(11)}</b></> : <button class="px-btn pri" onClick={() => save((s: Store) => ({ ...s, shiftStart: Date.now() }))}>▶ Start shift</button>}</div>}</div>
      <div class="dsh-cards">
        {[["Total alerts", m.total, scen ? `of ${pool.length} in this shift` : "in the queue"], ["Closed alerts", m.closed, `${m.correct} correct`], ["Closed as TP", m.tp, "true positives"], ["Closed as FP", m.fp, "false positives"]].map(([l, v, s]) => <div class="px-panel dsh-card"><span>{l}</span><small>within this {scen ? "scenario" : "queue"}</small><b>{v} <em>alerts</em></b><small>{s}</small></div>)}
      </div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>Alert severity</h2><Donut data={m.bySev} /></div>
        <div class="px-panel"><h2>Open alerts</h2><p class="px-sub">Sorted by severity. Take them from the Monitoring queue.</p>
          <table class="px-t"><tbody>{open.map(a => <tr><td>{a.id}</td><td><a href={"#case/" + encodeURIComponent(a.k)}>{a.rule}</a></td><td style={{ color: SEVC[a.sev] }}>{sevName(a.sev)}</td><td>{a.type}</td></tr>)}{!open.length && <tr><td class="px-empty">No open alerts.</td></tr>}</tbody></table></div>
      </div>
    </section>
  );
}

/* ================================================================ My Progress */
const FAM: Record<string, string> = { email: "Phishing & email", web: "Web & application", endpoint: "Endpoint, identity & network" };
function Progress({ P, st, byK, visible }: any) {
  const [scope, setScope] = useState<"all" | "queue">("all");
  const alerts: PAlert[] = scope === "all" ? P.alerts : visible;
  const closed = Object.values(st.closed as Record<string, CaseRec>).filter(c => byK.has(c.k));
  const r = skillReport(alerts, closed as any);
  const Bar = ({ v }: { v: number }) => <span class="pg-bar"><i style={{ width: `${v}%`, background: v >= 80 ? "#22c55e" : v >= 60 ? "#eab308" : "#ef4444" }} /></span>;
  if (!r.closed) return <section><div class="px-panel"><h1 class="px-h">My Progress</h1><p class="px-sub">Close your first alerts and this page shows where you are strong, which playbook questions you miss most, whether you over-escalate or miss real attacks, and which alerts to practise next.</p><a class="px-btn pri" href="#monitoring">Open the alert queue</a></div></section>;
  return (
    <section>
      <div class="px-panel dsh-head"><div><h1 class="px-h">My Progress</h1><p class="px-sub">Built from every case you closed ({r.closed}). Saved in this browser only.</p></div>
        <label class="px-sub">Scope&nbsp;<select class="pg-sel" value={scope} onChange={e => setScope((e.target as HTMLSelectElement).value as any)}><option value="all">All alerts</option><option value="queue">Current queue</option></select></label></div>
      <div class="dsh-cards">
        <div class="px-panel dsh-card"><span>Correct verdicts</span><small>true / false positive</small><b>{r.accuracy}<em>%</em></b><Bar v={r.accuracy} /></div>
        <div class="px-panel dsh-card"><span>Average case score</span><small>playbook + artifacts + verdict</small><b>{r.score}<em>%</em></b>{r.trend !== null && <small class={r.trend >= 0 ? "pg-up" : "pg-down"}>{r.trend >= 0 ? "▲" : "▼"} {Math.abs(r.trend)} points vs your previous 10 cases</small>}</div>
        <div class="px-panel dsh-card"><span>Artifact recall</span><small>IOCs you found / IOCs in the case</small><b>{r.recall}<em>%</em></b><Bar v={r.recall} /></div>
        <div class="px-panel dsh-card"><span>Verdict mistakes</span><small>missed attacks · over-escalations</small><b>{r.tpAsFp}<em> · {r.fpAsTp}</em></b><small>{r.tpAsFp > r.fpAsTp ? "Missing real attacks costs most — check every IOC before closing as FP." : r.fpAsTp ? "You over-escalate benign activity — look for the approved-change or known-good evidence." : "No verdict mistakes."}</small></div>
      </div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>By alert family</h2><table class="px-t"><thead><tr><th>Family</th><th>Cases</th><th>Verdicts</th><th>Score</th></tr></thead>
          <tbody>{r.families.map(f => <tr class={f.k === r.weak ? "pg-weak" : ""}><td>{FAM[f.k] ?? f.k}{f.k === r.weak && <span class="px-pill pg-tag">focus</span>}</td><td>{f.n}</td><td>{f.acc}%</td><td><Bar v={f.score} /> {f.score}%</td></tr>)}</tbody></table>
          <h3 class="pg-h3">By difficulty</h3><table class="px-t"><tbody>{r.levels.map(l => <tr><td>{l.k}</td><td>{l.n} cases</td><td><Bar v={l.score} /> {l.score}%</td></tr>)}</tbody></table></div>
        <div class="px-panel"><h2>Questions you miss most</h2>{r.missed.length ? <ol class="pg-miss">{r.missed.map(m => <li><b>{m.title}</b> <span class="px-sub">— wrong {m.wrong} of {m.n} ({m.rate}%)</span>
          {m.ex[0] && <div class="px-sub pg-ex">Last time you answered <q>{m.ex[0].given}</q>; the answer was <q>{m.ex[0].answer}</q> · <a href={"#case/" + encodeURIComponent(m.ex[0].k)}>review that case</a></div>}</li>)}</ol> : <p class="px-sub">No wrong playbook answers yet. Keep going with harder alerts.</p>}
          <p class="px-sub">The playbook for each alert type is under <a href="#docs">Documentation</a>.</p></div>
      </div>
      <div class="px-panel"><h2>Practise next</h2><p class="px-sub">{r.weak ? <>Open alerts in your weakest family (<b>{FAM[r.weak] ?? r.weak}</b>), starting at the level that stretches you.</> : "You score 80%+ in every family — here are open alerts one level up."}</p>
        <table class="px-t"><tbody>{r.next.map((a: PAlert) => <tr><td>{a.id}</td><td><a href={"#case/" + encodeURIComponent(a.k)}>{a.rule}</a></td><td style={{ color: SEVC[a.sev] }}>{sevName(a.sev)}</td><td>{a.diff}</td><td>{a.type}</td></tr>)}{!r.next.length && <tr><td class="px-empty">Nothing left in this scope — switch the queue in the top bar.</td></tr>}</tbody></table></div>
    </section>
  );
}
function Reports({ visible, st, byK }: any) {
  const [sort, setSort] = useState<[string, number]>(["id", -1]);
  const closed: CaseRec[] = Object.values(st.closed as Record<string, CaseRec>).filter(c => byK.has(c.k));
  const m = shiftMetrics(visible.length ? visible : closed.map(c => byK.get(c.k)), closed);
  const possible = closed.reduce((s, c) => s + c.graded.max, 0);
  const rows = closed.map(c => ({ c, a: byK.get(c.k) as PAlert, ttr: Math.round((c.closed - c.owned) / 6e4) }));
  const key = (r: any) => sort[0] === "id" ? r.a.id : sort[0] === "rule" ? r.a.rule : sort[0] === "sev" ? ["LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(r.a.sev) : sort[0] === "type" ? r.a.type : sort[0] === "ttr" ? r.ttr : r.c.correct ? 1 : 0;
  rows.sort((x, y) => (key(x) > key(y) ? 1 : key(x) < key(y) ? -1 : 0) * sort[1]);
  const H = ({ k, l }: { k: string; l: string }) => <th><button class="spl-link" onClick={() => setSort([k, sort[0] === k ? -sort[1] : -1])} aria-label={`Sort by ${l}`}>{l} {sort[0] === k ? (sort[1] > 0 ? "↑" : "↓") : ""}</button></th>;
  return (
    <section>
      <div class="dsh-cards">
        <div class="px-panel dsh-card"><span>Closed alerts</span><small>within this scenario</small><b>{m.closed} <em>alerts</em></b><small class="px-pill" style={{ background: "#78350f" }}>{m.highPct}% High severity</small></div>
        <div class="px-panel dsh-card"><span>Mean time to resolve</span><small>ownership → closure</small><b>{m.mttr} <em>minutes</em></b></div>
        <div class="px-panel dsh-card"><span>Mean dwell time</span><small>first evidence → alert</small><b>{m.dwell} <em>minutes</em></b></div>
        <div class="px-panel dsh-card"><span>Points collected</span><small>within this scenario</small><b>{m.points} <em>pts</em></b><small class="px-pill" style={{ background: "#14532d" }}>{possible} possible</small></div>
      </div>
      <div class="px-panel px-tw"><h2>Case reports</h2>
        <table class="px-t"><thead><tr><H k="id" l="ID" /><H k="rule" l="Alert rule" /><H k="sev" l="Severity" /><H k="type" l="Type" /><H k="ttr" l="Time to resolve" /><H k="ok" l="Classification" /></tr></thead>
          <tbody>{rows.map(({ c, a, ttr }) => <tr><td>{a.id}</td><td><a href={"#case/" + encodeURIComponent(a.k)}>{a.rule}</a></td><td style={{ color: SEVC[a.sev] }}>{sevName(a.sev)}</td><td>{a.type}</td><td>{ttr} minutes</td><td><span class={"px-res " + (c.correct ? "ok" : "bad")}>{c.correct ? "✓ Correct" : "✗ Incorrect"}</span></td></tr>)}
            {!rows.length && <tr><td colSpan={6} class="px-empty">Close alerts to see your case reports.</td></tr>}</tbody></table>
        {rows.length > 0 && <button class="px-btn" onClick={() => { const csv = ["id,rule,severity,type,minutes,verdict,correct,points", ...rows.map(({ c, a, ttr }) => [a.id, `"${a.rule.replace(/"/g, '""')}"`, a.sev, a.type, ttr, c.verdict, c.correct, c.points].join(","))].join("\n"); const l = document.createElement("a"); l.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); l.download = "case-reports.csv"; l.click(); }}>Export CSV</button>}
      </div>
    </section>
  );
}
function Docs({ P, scen, soc, st }: any) {
  const list = scen ? [scen] : P.scenarios;
  return (
    <section>
      <h1 class="px-h">Documentation</h1>
      <div class="px-panel"><h2>How the company reacts to you</h2><ul>
        <li><b>Consequences</b>: close a real attack as a false positive — or leave it past its SLA in a timed shift — and the attacker moves on: a <span class="px-fo">FOLLOW-ON</span> alert appears (next stage, higher severity, two stages at most). Isolating the host, disabling the account or blocking the indicator stops it.</li>
        <li><b>Business impact</b>: isolating a host, disabling an account or blocking an indicator that no real attack involves opens a problem ticket and costs points (more for critical servers). Contain on evidence, not on suspicion.</li>
        <li><b>Risk and SLA</b>: the queue shows risk = severity × asset criticality from the CMDB, and the company SLA per severity ({soc?.alertSla ? Object.entries(soc.alertSla).map(([k, v]) => `${k.toLowerCase()} ${Number(v) >= 60 ? Number(v) / 60 + " h" : v + " min"}`).join(", ") : ""}). Tickets (ITSM) tracks every owned alert; escalate to L2 with a handover note; write the shift handover at the end.</li>
        <li><b>People and tools</b>: contact the user from the case (users can be unsure — check the logs), act on accounts in Identity, read connections and DNS in the Network Sensor with Wireshark-style filters, and run a Major Incident when several real attacks are linked.</li>
        <li><b>Learning</b>: after closing, compare your investigation with an experienced analyst's path, tune the detection after a false positive, review the Mistakes deck, earn badges, and take the timed Capstone for a certificate. Instructors run group shifts with shift packs and timed events from the Instructor page.</li>
      </ul>
      {st?.lang === "ar" && <div class="px-arhelp" dir="rtl" lang="ar"><b>الشركة بتتفاعل مع قراراتك</b><span>لو قفلت هجوم حقيقي على إنه FP أو اتأخرت عن الـ SLA، المهاجم بيكمّل ويطلع alert متابعة أخطر. عزل الجهاز أو تعطيل الحساب أو عمل block للمؤشر بيوقفه. لكن عزل جهاز أو تعطيل حساب من غير دليل بيفتح شكوى من البيزنس ويخصم نقط. استخدم Tickets للـ SLA والتصعيد وتسليم الشيفت، و Identity للحسابات، و Network Sensor للترافيك، و Major Incident لما تتأكد من أكتر من هجوم مرتبطين.</span></div>}
      </div>
      <div class="px-panel"><h2>How to work an alert</h2><ol>
        <li><b>Monitoring</b>: expand the alert, read every field and the L1 note, then <b>take ownership</b>. It moves to the Investigation Channel.</li>
        <li><b>Case</b>: work the playbook step by step. Use Log Search, Endpoint Security, Email Gateway, Threat Intel and the Sandbox; the company notes say what is approved.</li>
        <li><b>Close</b> it as a true or false positive. Points come from the playbook answers, the artifacts and the verdict; the result shows the model answer.</li>
        <li>Pick a <b>shift</b> in the top bar to play a scenario against the clock; the Dashboard and Case Reports track closed alerts, time to resolve, dwell time and points.</li>
      </ol></div>
      <div class="px-panel"><h2>Analyst playbooks</h2>{(soc.playbooks ?? []).map((p: any) => Array.isArray(p) ? <details><summary>{p[0]}</summary><ol>{p[1].map((s: string) => <li>{s}</li>)}</ol></details> : null)}</div>
      <div class="px-panel"><h2>Company notes by shift</h2>{list.map((s: any) => <details open={!!scen}><summary>{s.id} · {s.title}</summary>{s.notes.length ? <ul class="px-notes">{s.notes.map((n: string[]) => <li><b>{n[0]}:</b> {n[1]}</li>)}</ul> : <p class="px-sub">No notes.</p>}</details>)}</div>
    </section>
  );
}
