/** @jsxImportSource preact */
/**
 * SentinelDesk training labs (Dec 15), ported from the classic CaseDesk into the same workstation:
 * Start here (guided path), Query Lab (33 SPL/KQL/Sigma challenges checked by the local engine), Threat Hunts (24
 * hypothesis hunts), DFIR Lab (6 simulated terminals), Flashcards (spaced repetition), Knowledge base (121 study
 * questions) and Study plan (exam domains → what to practise next). Plus the case-desk tools the classic had:
 * review flags, incident report with rubric, escalation call drill. Logic: src/lib/practice/labs.ts.
 */
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { QE } from "../lib/query-engine/index.ts";
import { TERM } from "../lib/query-engine/index.ts";
import { LEARN_KEY, EMPTY_LEARN, fromClassic, review, deckStats, sessionQueue, accepts, rubric, reportMd, CALL_PARTS, checkCall, domainProgress, type LearnStore, type ReportInput, type DrillResult } from "../lib/practice/labs.ts";

const w = window as any;
const LVL: Record<number, [string, string]> = { 1: ["Level 1 · Filter", "#60a5fa"], 2: ["Level 2 · Aggregate", "#fbbf24"], 3: ["Level 3 · Correlate", "#f87171"] };
const TIER: Record<number, string> = { 1: "Tier 1", 2: "Tier 2", 3: "Tier 3" };

/* ---------------------------------------------------------------- data + store */
function useScriptData(file: string, key: string, need = true) {
  const [ok, setOk] = useState(!!w[key]);
  const [err, setErr] = useState(false);
  useEffect(() => {
    if (!need || ok) return;
    const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + file;
    s.onload = () => setOk(true); s.onerror = () => setErr(true); document.head.appendChild(s);
  }, [need]);
  return { data: ok ? w[key] : null, err };
}
export const useLearnData = (need = true) => useScriptData("assets/data/learn.js", "CDA_LEARN", need);
const rd = (k: string) => { try { const g = w.CDA_STORAGE; return g ? g.readJSON(k, null) : JSON.parse(localStorage.getItem(k) || "null"); } catch { return null; } };
/* first visit: carry over progress from the classic CaseDesk labs (soc-lab, soc-hunt, soc-dfir, soc-cards, soc-review) */
const readLearn = (): LearnStore => { const v = rd(LEARN_KEY); if (v) return { ...EMPTY_LEARN, ...v }; const c = fromClassic(rd); try { if (Object.keys(c.lab).length + Object.keys(c.hunt).length + Object.keys(c.dfir).length + Object.keys(c.cards).length + c.flags.length) localStorage.setItem(LEARN_KEY, JSON.stringify(c)); } catch { /* ignore */ } return c; };
export function useLearn(): [LearnStore, (f: (s: LearnStore) => LearnStore) => void] {
  const [L, setL] = useState<LearnStore>(readLearn);
  useEffect(() => { const on = (e: StorageEvent) => { if (e.key === LEARN_KEY) setL(readLearn()); }; addEventListener("storage", on); return () => removeEventListener("storage", on); }, []);
  const save = (f: (s: LearnStore) => LearnStore) => setL(s => { const n = f(s); try { localStorage.setItem(LEARN_KEY, JSON.stringify(n)); } catch { /* storage guard keeps it */ } return n; });
  return [L, save];
}
function download(name: string, text: string, type = "text/markdown") {
  try { const u = URL.createObjectURL(new Blob([text], { type })); const a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); } catch { /* ignore */ }
}
const Loading = ({ err, what }: { err?: boolean; what: string }) => <div class="px-panel"><p class="px-sub" role="status">{err ? `Could not load ${what}. Reload the page; if you opened the site from a zip, extract it first.` : `Loading ${what}…`}</p></div>;
const Head = ({ title, sub, kicker }: { title: string; sub?: string; kicker?: string }) => <header class="lb-head">{kicker && <p class="lb-kick">{kicker}</p>}<h1 class="px-h">{title}</h1>{sub && <p class="px-sub">{sub}</p>}</header>;

/* ---------------------------------------------------------------- offline coach context */
export interface CoachStep { text: string; ar?: string; links?: [string, string][]; reveals?: boolean }
export interface CoachCtx { key: string; title: string; kind: string; steps: CoachStep[]; review?: (t: string) => { total: number; parts: [string, number, number, string][] }; suggest?: string[] }
/** tells the floating coach what the learner is working on; cleared when the view unmounts */
export function useCoach(ctx: CoachCtx | null, deps: unknown[]) {
  useEffect(() => { w.CDA_COACH_CTX = ctx; try { dispatchEvent(new Event("cda-coach-context")); } catch { /* ignore */ } return () => { if (w.CDA_COACH_CTX === ctx) { w.CDA_COACH_CTX = null; try { dispatchEvent(new Event("cda-coach-context")); } catch { /* ignore */ } } }; }, deps);
}
export const coachUsed = (key: string): number => { try { return JSON.parse(localStorage.getItem("soc-coach") || "{}").used?.[key] ?? 0; } catch { return 0; } };

/* ---------------------------------------------------------------- shared query console (lab estate) */
function useLabEngine(need: boolean) {
  const { data: est, err } = useScriptData("assets/data/lab-estate.js", "CDA_LAB_ESTATE", need);
  const ready = () => { if (!est) return false; if (w.__cdaQE !== "lab") { QE.load(est); w.__cdaQE = "lab"; } return true; };
  return { est, err, ready };
}
function QueryConsole({ value, onChange, onRun, lock, placeholder, extra }: { value: string; onChange: (v: string) => void; onRun: (r: any) => void; lock?: "sigma"; placeholder?: string; extra?: preact.ComponentChildren }) {
  const run = () => { const lang = lock ?? (QE.detect(value) as any); const t0 = performance.now(); const r: any = QE.run(value, lang); r.took = Math.round(performance.now() - t0); onRun(r); };
  return (
    <div class="lb-qc">
      <label class="lb-sr" for="lb-q">Query</label>
      <textarea id="lb-q" class="lb-code" rows={lock ? 9 : 4} spellcheck={false} value={value} placeholder={placeholder ?? "index=wineventlog EventID=4625   ·   or KQL: SecurityEvent | where EventID == 4625"}
        onInput={e => onChange((e.target as HTMLTextAreaElement).value)} onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); } }} />
      <div class="px-row"><button class="px-btn pri" onClick={run} disabled={!value.trim()}>Run <kbd>Ctrl+Enter</kbd></button><span class="px-sub lb-lang">{value.trim() ? `Detected: ${lock ?? QE.detect(value)}`.toUpperCase() : "SPL · KQL · Sigma"}</span>{extra}</div>
    </div>
  );
}
function ResultTable({ r }: { r: any }) {
  if (!r) return null;
  if (!r.ok) return <div class="lb-err" role="alert"><b>Query error.</b> {r.error}</div>;
  const cols: string[] = r.cols.slice(0, 12);
  return (
    <div>
      <p class="px-sub" role="status">{r.rows.length.toLocaleString()} result{r.rows.length === 1 ? "" : "s"} · {r.took ?? r.ms} ms{r.warn?.length ? ` · ${r.warn.join(" · ")}` : ""}</p>
      {r.rows.length > 0 && <div class="px-tw lb-res"><table class="px-t"><thead><tr>{cols.map(c => <th scope="col">{c}</th>)}</tr></thead>
        <tbody>{r.rows.slice(0, 50).map((row: any) => <tr>{cols.map(c => <td class="px-mono">{String(row[c] ?? "")}</td>)}</tr>)}</tbody></table></div>}
      {r.rows.length > 50 && <p class="px-sub">Showing the first 50 rows.</p>}
    </div>
  );
}
function Fields({ est, tables }: { est: any; tables: string[] }) {
  return <div class="lb-fields">{tables.filter(t => est?.tables?.[t]).map(t => <div><b>{t}</b> <span class="px-sub">index={est.tables[t].index} · {est.tables[t].rows.length} events</span><p class="px-mono">{est.tables[t].cols.join(" · ")}</p></div>)}</div>;
}

/* ================================================================ Query Lab */
export function QueryLab({ arg, flag }: { arg?: string; flag: (ref: string) => void }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  const eng = useLabEngine(true);
  const [res, setRes] = useState<any>(null); const [chk, setChk] = useState<{ pass: boolean; msg: string } | null>(null); const [ans, setAns] = useState(""); const [ansMsg, setAnsMsg] = useState("");
  const c0 = data?.ch.find((x: any) => x.id === arg);
  useCoach(c0 ? { key: "lab:" + c0.id, kind: "query challenge", title: `${c0.id} · ${c0.title}`, suggest: ["SPL vs KQL count by field", `What is ${c0.att ?? "T1110"}?`, "How does the Query Lab check my answer?"],
    steps: [{ text: `Read the task again and name the data source: ${c0.src.join(", ")}. Which fields do you need?`, ar: `اقرا المهمة تاني وحدد مصدر البيانات: ${c0.src.join(", ")}. محتاج أنهي fields؟` },
      ...c0.hints.map((h: string) => ({ text: h })), ...(c0.mistakes ?? []).slice(0, 2).map((m: string) => ({ text: "Common mistake: " + m, ar: "غلطة شائعة: " + m })),
      { text: `Reference answer (SPL): ${c0.ref.spl ?? c0.ref.sigma ?? Object.values(c0.ref)[0]}`, ar: `الإجابة المرجعية: ${c0.ref.spl ?? c0.ref.sigma ?? Object.values(c0.ref)[0]}`, reveals: true }] } : null, [arg, !!c0]);
  if (!data || !eng.est) return <Loading err={err || eng.err} what="the Query Lab" />;
  const CH: any[] = data.ch; const c = CH.find(x => x.id === arg);
  const passed = CH.filter(x => L.lab[x.id]?.pass).length;
  const list = (
    <nav class="px-panel lb-list" aria-label="Challenges">
      <p class="px-sub"><b>{passed}/{CH.length}</b> solved</p>
      {[1, 2, 3].map(l => <div><p class="lb-grp" style={{ color: LVL[l][1] }}>{LVL[l][0]}</p>{CH.filter(x => x.lvl === l).map(x => <a href={"#lab/" + x.id} class={"lb-item" + (x.id === arg ? " on" : "")} aria-current={x.id === arg ? "page" : undefined}><span class={"lb-st" + (L.lab[x.id]?.pass ? " ok" : L.lab[x.id]?.tries ? " try" : "")} aria-label={L.lab[x.id]?.pass ? "solved" : L.lab[x.id]?.tries ? "tried" : "not tried"}>{L.lab[x.id]?.pass ? "✓" : x.id}</span>{x.title}</a>)}</div>)}
      <a href="#lab/free" class={"lb-item" + (arg === "free" ? " on" : "")}><span class="lb-st">∞</span>Free search (whole estate)</a>
    </nav>);
  const total = Object.values(eng.est.tables as Record<string, any>).reduce((n, t) => n + t.rows.length, 0);
  if (!c && arg !== "free") return (
    <section><Head kicker="Training labs" title="Query Lab" sub={`Write SPL, KQL or Sigma against three days of logs from the training company (${total.toLocaleString()} events, 9 sources). The lab runs your query and checks the result exactly.`} />
      <div class={"lb-split" + (arg ? " has-item" : "")}>{list}<div>
        <div class="px-panel"><h2>How it works</h2><p>Every challenge has an exact answer — a set of events or a table. Run your query, then press <b>Check</b>. The lab compares your result with the reference and tells you what is missing or extra. The reference answers in SPL, KQL and Sigma give identical results in the same engine.</p>
          <div class="lb-kpis">{[1, 2, 3].map(l => { const g = CH.filter(x => x.lvl === l); return <div style={{ borderColor: LVL[l][1] }}><span>{LVL[l][0]}</span><b>{g.filter(x => L.lab[x.id]?.pass).length}/{g.length}</b></div>; })}</div>
          <p class="px-sub">Supported: SPL search, where, eval, stats, eventstats, top, table, sort, dedup, bin, timechart, regex · KQL where, extend, project, summarize, count, distinct, top, sort, take, union · Sigma selections, lists, modifiers and conditions.</p>
          <div class="px-row"><a class="px-btn pri" href={"#lab/" + (CH.find(x => !L.lab[x.id]?.pass) ?? CH[0]).id}>Continue: next unsolved</a><a class="px-btn" href="#lab/free">Free search</a></div></div>
        <div class="px-panel"><h2>Data sources</h2><Fields est={eng.est} tables={Object.keys(eng.est.tables)} /></div>
      </div></div></section>);
  if (arg === "free") return (
    <section><Head kicker="Query Lab" title="Free search" sub="Any query, any table. Good for exploring before a hunt." />
      <div class={"lb-split" + (arg ? " has-item" : "")}>{list}<div><div class="px-panel"><QueryConsole value={L.lab._free?.q ?? ""} onChange={v => save(s => ({ ...s, lab: { ...s.lab, _free: { tries: 0, hints: 0, q: v } } }))} onRun={r => eng.ready() && setRes(r)} /><ResultTable r={res} /></div>
        <div class="px-panel"><h2>Fields</h2><Fields est={eng.est} tables={Object.keys(eng.est.tables)} /></div></div></div></section>);
  const s = L.lab[c.id] ?? { tries: 0, hints: 0 };
  const i = CH.indexOf(c);
  const setS = (f: (x: typeof s) => typeof s) => save(st => ({ ...st, lab: { ...st.lab, [c.id]: f(st.lab[c.id] ?? { tries: 0, hints: 0 }) } }));
  const sigma = c.lang === "sigma";
  const check = () => {
    if (!eng.ready()) return;
    const q = s.q ?? ""; const r: any = QE.run(q, sigma ? "sigma" : (QE.detect(q) as any)); setRes(r);
    if (sigma && r.lang !== "sigma") { setChk({ pass: false, msg: "This challenge asks for a Sigma rule (YAML with logsource and detection)." }); return; }
    const refL = c.ref.sigma ? "sigma" : "spl";
    const k = r.ok ? QE.check(r, QE.run(c.ref[refL], refL as any), c.check) : { pass: false, msg: "Fix the query error first." };
    setChk(k); setS(x => ({ ...x, tries: x.tries + 1, pass: x.pass || k.pass }));
  };
  return (
    <section>
      <div class={"lb-split" + (arg ? " has-item" : "")}>{list}<div>
        <div class="px-panel">
          <div class="lb-tags"><span class="px-chip" style={{ color: LVL[c.lvl][1] }}>{LVL[c.lvl][0]}</span>{c.att && <span class="px-chip px-mono">{c.att}</span>}{c.src.map((t: string) => <span class="px-chip">{t}</span>)}{s.pass && <span class="px-chip ok">Solved</span>}
            <span class="px-grow" /><button class="px-btn sm" onClick={() => flag("lab:" + c.id)}>Flag</button>{i > 0 && <a class="px-btn sm" href={"#lab/" + CH[i - 1].id} aria-label="Previous challenge">‹</a>}{i < CH.length - 1 && <a class="px-btn sm" href={"#lab/" + CH[i + 1].id} aria-label="Next challenge">›</a>}</div>
          <h1 class="px-h">{c.id} · {c.title}</h1><p class="px-sub">{c.story}</p>
          <p class="lb-task"><b>Task.</b> {c.task}</p>
        </div>
        <div class="px-panel">
          <QueryConsole value={s.q ?? ""} lock={sigma ? "sigma" : undefined} placeholder={sigma ? "title: …\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '\\example.exe'\n  condition: selection" : undefined}
            onChange={v => setS(x => ({ ...x, q: v }))} onRun={r => { if (eng.ready()) setRes(r); }} extra={<button class="px-btn ok" onClick={check} disabled={!(s.q ?? "").trim()}>Check</button>} />
          {chk && <div class={"lb-check " + (chk.pass ? "ok" : "bad")} role="status">{chk.pass ? "✓ Correct. " : "✗ Not yet. "}{chk.msg}</div>}
          <ResultTable r={res} />
          {c.answer && <div class="lb-ans"><label for="lb-ans">{c.answer.q}</label><div class="px-row"><input id="lb-ans" value={ans} onInput={e => setAns((e.target as HTMLInputElement).value)} /><button class="px-btn" onClick={() => setAnsMsg(accepts(c.answer.accept, ans) ? "✓ " + c.answer.explain : "✗ Not that — look at your result again.")}>Check answer</button></div>{ansMsg && <p role="status">{ansMsg}</p>}</div>}
        </div>
        <div class="dsh-grid">
          <div class="px-panel"><h2>Hints <small class="px-sub">{Math.min(s.hints, c.hints.length)}/{c.hints.length}</small></h2><ol>{c.hints.slice(0, s.hints).map((h: string) => <li>{h}</li>)}</ol>
            {s.hints < c.hints.length && <button class="px-btn sm" onClick={() => setS(x => ({ ...x, hints: x.hints + 1 }))}>Show a hint</button>}</div>
          <div class="px-panel"><h2>Fields you need</h2><Fields est={eng.est} tables={c.src} /></div>
        </div>
        {(s.pass || s.tries >= 3) && <div class="px-panel"><h2>{s.pass ? "Lesson" : "Stuck? Reference answer"}</h2>
          <p>{c.lesson}</p>{c.mistakes?.length > 0 && <><h3>Common mistakes</h3><ul>{c.mistakes.map((m: string) => <li>{m}</li>)}</ul></>}
          <details><summary>Reference answers</summary>{Object.entries(c.ref).map(([k, v]) => <p><b>{k.toUpperCase()}</b><pre class="px-pre px-mono">{String(v)}</pre></p>)}</details>
          {c.ar && <p dir="rtl" lang="ar" class="px-ar">{c.ar}</p>}</div>}
      </div></div>
    </section>
  );
}

/* ================================================================ Threat Hunts */
export function Hunts({ arg, flag }: { arg?: string; flag: (ref: string) => void }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  const eng = useLabEngine(!!arg);
  const [q, setQ] = useState(""); const [res, setRes] = useState<any>(null); const [vals, setVals] = useState<Record<string, string>>({});
  const h0 = data?.hunts.find((x: any) => x.id === arg);
  useCoach(h0 ? { key: "hunt:" + h0.id, kind: "threat hunt", title: `${h0.id} · ${h0.title}`, suggest: h0.att.slice(0, 2).map((t: string) => `What is ${t}?`).concat("How do I write a good incident report?"),
    steps: [{ text: `Turn the hypothesis into one query: which data source (${h0.data.join(", ")}) would show it first?`, ar: `حوّل الفرضية لـ query واحد: أنهي مصدر بيانات (${h0.data.join(", ")}) هيبيّنها الأول؟` },
      ...h0.steps.map((s: string) => ({ text: s })), ...Object.entries(h0.proof ?? {}).slice(0, 1).map(([k, v]) => ({ text: `How a senior hunter proved "${k}": ${v}`, reveals: true }))] } : null, [arg, !!h0]);
  if (!data) return <Loading err={err} what="the hunts" />;
  const HS: any[] = data.hunts; const h = HS.find(x => x.id === arg);
  if (!h) return (
    <section><Head kicker="Training labs" title="Threat Hunts" sub="No alert to start from. Start from a hypothesis, query the estate, and report what you found — including 'nothing'." />
      <div class="lb-grid">{HS.map(x => { const s = L.hunt[x.id]; const n = x.q.filter((y: any) => s?.ok[y.k]).length; return (
        <a class="px-panel lb-card" href={"#hunt/" + x.id}><span class="px-sub px-mono">{x.id} · {TIER[x.tier] ?? "Tier " + x.tier}{s?.done ? " · ✓ done" : ""}</span><b>{x.title}</b><p class="px-sub">{x.hyp}</p>
          <div class="lb-bar" role="progressbar" aria-valuemin={0} aria-valuemax={x.q.length} aria-valuenow={n} aria-label={`${n} of ${x.q.length} answers`}><i style={{ width: `${(100 * n) / x.q.length}%` }} /></div>
          <span class="px-sub">{x.att.join(" · ")}</span></a>); })}</div></section>);
  const s = L.hunt[h.id] ?? { ok: {}, tries: 0 };
  const done = h.q.every((y: any) => s.ok[y.k]);
  const submit = () => {
    const ok = { ...s.ok }; for (const y of h.q) if (vals[y.k] !== undefined) ok[y.k] = accepts(y.accept, vals[y.k]);
    const all = h.q.every((y: any) => ok[y.k]);
    save(st => ({ ...st, hunt: { ...st.hunt, [h.id]: { ok, tries: s.tries + 1, done: all } } }));
  };
  return (
    <section>
      <a class="px-back" href="#hunt">← All hunts</a>
      <div class="px-panel"><div class="lb-tags"><span class="px-chip">{TIER[h.tier] ?? "Tier " + h.tier}</span>{h.att.map((t: string) => <span class="px-chip px-mono">{t}</span>)}<span class="px-grow" /><button class="px-btn sm" onClick={() => flag("hunt:" + h.id)}>Flag</button></div>
        <h1 class="px-h">{h.id} · {h.title}</h1>
        <p><b>Hypothesis.</b> {h.hyp}</p><p class="px-sub"><b>Why now.</b> {h.intel}</p>
        <p class="px-sub"><b>Data:</b> {h.data.join(", ")}</p>
        <ol class="lb-steps">{h.steps.map((x: string) => <li>{x}</li>)}</ol></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>Query the estate</h2>{eng.est ? <><QueryConsole value={q} onChange={setQ} onRun={r => { if (eng.ready()) setRes(r); }} /><ResultTable r={res} /></> : <Loading err={eng.err} what="the log estate" />}</div>
        <div class="px-panel"><h2>Your findings</h2>
          {h.q.map((y: any) => <div class="lb-ans"><label for={"hq-" + y.k}>{y.label} {s.ok[y.k] ? <span class="ok">✓</span> : s.tries > 0 && vals[y.k] === undefined ? null : s.tries > 0 ? <span class="bad">✗</span> : null}</label>
            <input id={"hq-" + y.k} value={vals[y.k] ?? ""} onInput={e => setVals({ ...vals, [y.k]: (e.target as HTMLInputElement).value })} placeholder={s.ok[y.k] ? "answered" : "your answer"} /></div>)}
          <button class="px-btn pri" onClick={submit}>Submit findings</button>
          {done && <div class="lb-check ok" role="status"><b>Hunt complete.</b> {h.verdict}</div>}
          {(done || s.tries >= 3) && <details class="lb-proof"><summary>{done ? "How a senior hunter proved it" : "Stuck? See the proof queries"}</summary>{Object.entries(h.proof ?? {}).map(([k, v]) => <p><b>{k}</b><pre class="px-pre px-mono">{String(v)}</pre>{h.kql?.[k] && <pre class="px-pre px-mono">{String(h.kql[k])}</pre>}</p>)}</details>}
          {done && h.ar && <p dir="rtl" lang="ar" class="px-ar">{h.ar}</p>}
        </div>
      </div>
    </section>
  );
}

/* ================================================================ DFIR Lab */
export function DfirLab({ arg, flag }: { arg?: string; flag: (ref: string) => void }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  const [out, setOut] = useState<string[]>([]); const [cmd, setCmd] = useState(""); const [hist, setHist] = useState<string[]>([]); const [hi, setHi] = useState(-1);
  const [vals, setVals] = useState<Record<number, string>>({}); const [shown, setShown] = useState<Record<number, boolean>>({});
  const term = useRef<HTMLDivElement>(null);
  const lab = data?.dfir.find((x: any) => x.id === arg);
  useEffect(() => { if (lab) setOut(o => (o.length ? o : [lab.banner])); }, [!!lab]);
  useEffect(() => { term.current?.scrollTo(0, term.current.scrollHeight); }, [out.length]);
  const sd = lab ? (L.dfir[lab.id] ?? { ok: {}, cmds: 0 }) : null; const qj = lab ? lab.q.findIndex((_: any, j: number) => !sd!.ok[j]) : -1;
  useCoach(lab && qj >= 0 ? { key: `dfir:${lab.id}:${qj}`, kind: "DFIR question", title: `${lab.id} · Q${qj + 1}: ${lab.q[qj].q}`, suggest: [`${lab.tool} commands`, "What is chain of custody?"],
    steps: [{ text: "Type 'help' in the terminal to list the commands this lab supports, then pick the one that shows this kind of evidence.", ar: "اكتب help في الـ terminal تشوف الأوامر المتاحة، واختار اللي بيبيّن نوع الدليل ده." },
      { text: lab.q[qj].hint }, { text: lab.q[qj].explain, reveals: true }] } : null, [lab?.id, qj]);
  if (!data) return <Loading err={err} what="the DFIR lab" />;
  if (!lab) return (
    <section><Head kicker="Training labs" title="DFIR Lab" sub="Six simulated terminals from the same intrusion. Type the commands, read the output, answer the questions." />
      <div class="lb-grid">{data.dfir.map((x: any) => { const n = Object.values(L.dfir[x.id]?.ok ?? {}).filter(Boolean).length; return (
        <a class="px-panel lb-card" href={"#dfir/" + x.id}><span class="px-sub px-mono">{x.id} · {x.tool} · {x.host}</span><b>{x.title}</b><p class="px-sub">{x.intro}</p>
          <div class="lb-bar" role="progressbar" aria-valuemin={0} aria-valuemax={x.q.length} aria-valuenow={n} aria-label={`${n} of ${x.q.length} answered`}><i style={{ width: `${(100 * n) / x.q.length}%` }} /></div></a>); })}</div></section>);
  const s = L.dfir[lab.id] ?? { ok: {}, cmds: 0 };
  const run = () => {
    const c = cmd.trim(); if (!c) return;
    const r = TERM.run(lab, c);
    setHist([...hist, c]); setHi(-1); setCmd("");
    if (r.clear) { setOut([]); return; }
    setOut(o => [...o, lab.prompt + c, r.out ?? (r.miss ? `${c.split(" ")[0]}: not available in this lab — type 'help'.` : "")].slice(-400));
    save(st => ({ ...st, dfir: { ...st.dfir, [lab.id]: { ok: st.dfir[lab.id]?.ok ?? {}, cmds: (st.dfir[lab.id]?.cmds ?? 0) + 1 } } }));
  };
  const answer = (j: number) => { const ok = accepts(lab.q[j].accept, vals[j] ?? ""); setShown({ ...shown, [j]: true }); if (ok) save(st => ({ ...st, dfir: { ...st.dfir, [lab.id]: { cmds: st.dfir[lab.id]?.cmds ?? 0, ok: { ...(st.dfir[lab.id]?.ok ?? {}), [j]: true } } } })); };
  const all = lab.q.every((_: any, j: number) => s.ok[j]);
  return (
    <section>
      <a class="px-back" href="#dfir">← All DFIR labs</a>
      <div class="px-panel"><div class="lb-tags"><span class="px-chip">{lab.tool}</span><span class="px-chip px-mono">{lab.host}</span>{lab.att.map((t: string) => <span class="px-chip px-mono">{t}</span>)}<span class="px-grow" /><button class="px-btn sm" onClick={() => flag("dfir:" + lab.id)}>Flag</button></div>
        <h1 class="px-h">{lab.id} · {lab.title}</h1><p class="px-sub">{lab.intro}</p></div>
      <div class="lb-dfir">
        <div class="px-panel lb-termwrap">
          <div class="lb-term" ref={term} role="log" aria-live="polite" aria-label="Terminal output">{out.map(l => <pre>{l}</pre>)}</div>
          <div class="lb-prompt"><label class="lb-sr" for="lb-cmd">Command</label><span aria-hidden="true">{lab.prompt}</span>
            <input id="lb-cmd" value={cmd} spellcheck={false} autocomplete="off" onInput={e => setCmd((e.target as HTMLInputElement).value)}
              onKeyDown={e => { if (e.key === "Enter") run(); else if (e.key === "ArrowUp" && hist.length) { e.preventDefault(); const n = hi < 0 ? hist.length - 1 : Math.max(0, hi - 1); setHi(n); setCmd(hist[n]); } else if (e.key === "ArrowDown" && hi >= 0) { e.preventDefault(); const n = hi + 1; if (n >= hist.length) { setHi(-1); setCmd(""); } else { setHi(n); setCmd(hist[n]); } } }} /></div>
          <details class="lb-help"><summary>Commands in this lab</summary><ul>{lab.help.map((x: string[]) => <li><button class="spl-link px-mono" onClick={() => setCmd(x[0])}>{x[0]}</button> — {x[1]}</li>)}</ul></details>
        </div>
        <div class="px-panel"><h2>Questions <small class="px-sub">{Object.values(s.ok).filter(Boolean).length}/{lab.q.length}</small></h2>
          {lab.q.map((x: any, j: number) => <div class="lb-ans"><label for={"dq-" + j}>{j + 1}. {x.q} {s.ok[j] && <span class="ok">✓</span>}</label>
            {s.ok[j] ? <p class="px-sub">{x.explain}</p> : <><div class="px-row"><input id={"dq-" + j} value={vals[j] ?? ""} onInput={e => setVals({ ...vals, [j]: (e.target as HTMLInputElement).value })} onKeyDown={e => e.key === "Enter" && answer(j)} /><button class="px-btn sm" onClick={() => answer(j)}>Check</button></div>
              {shown[j] && <p class="bad" role="status">Not yet. <span class="px-sub">Hint: {x.hint}</span></p>}</>}</div>)}
          {all && <div class="lb-check ok"><b>Lab complete.</b> {lab.debrief}</div>}
          {all && lab.ar && <p dir="rtl" lang="ar" class="px-ar">{lab.ar}</p>}
        </div>
      </div>
    </section>
  );
}

/* ================================================================ Flashcards */
interface Card { id: string; front: preact.ComponentChildren; back: preact.ComponentChildren }
export function decksOf(data: any, alerts: any[]): Record<string, { n: string; d: string; c: Card[] }> {
  const st = data.study;
  const ttp = new Map<string, string>(); for (const a of alerts) for (const m of a.mitre ?? []) if (!ttp.has(m)) ttp.set(m, a.rule);
  return {
    events: { n: "Event IDs", d: `Windows and Sysmon event IDs (${st.events.length})`, c: st.events.map((e: string[]) => ({ id: e[0], front: <><span class="px-chip">Event ID</span><b class="lb-big">{e[0]}</b><p class="px-sub">What does it record, and why does a SOC care?</p></>, back: <><b class="lb-ct">{e[1]}</b><p>{e[2]}</p></> })) },
    gloss: { n: "SOC glossary", d: `Terms every analyst uses (${st.gloss.length})`, c: st.gloss.map((g: string[]) => ({ id: g[0], front: <><span class="px-chip">Term</span><b class="lb-big">{g[0]}</b></>, back: <><p>{g[1]}</p>{g[2] && <p dir="rtl" lang="ar" class="px-ar">{g[2]}</p>}</> })) },
    syntax: { n: "SPL ↔ KQL", d: `Query syntax side by side (${st.syntax.length})`, c: st.syntax.map((x: string[]) => ({ id: x[0], front: <><span class="px-chip">Syntax</span><b class="lb-ct">{x[0]}</b><p class="px-sub">Write it in SPL and in KQL.</p></>, back: <><p><b>SPL</b> <code>{x[1]}</code></p><p><b>KQL</b> <code>{x[2]}</code></p></> })) },
    questions: { n: "Study questions", d: `Interview-style questions (${data.kbq.length})`, c: data.kbq.map((q: any, i: number) => ({ id: String(q.id ?? "q" + i), front: <><span class="px-chip">{q.level ?? q.topic}</span><b class="lb-ct">{q.q}</b></>, back: <><p>{q.a}</p>{q.pts?.length > 0 && <ul>{q.pts.map((p: string) => <li>{p}</li>)}</ul>}</> })) },
    attack: { n: "ATT&CK techniques", d: `Technique IDs used in the alerts (${ttp.size})`, c: [...ttp.entries()].sort().map(([k, rule]) => ({ id: k, front: <><span class="px-chip">ATT&amp;CK</span><b class="lb-big px-mono">{k}</b><p class="px-sub">Which technique is this, and what would you look for?</p></>, back: <><p>Seen in the alert <b>{rule}</b>.</p><p><a href={"https://attack.mitre.org/techniques/" + k.replace(".", "/") + "/"} target="_blank" rel="noopener">Read it on MITRE ATT&amp;CK</a> <span class="px-sub">(needs internet)</span></p></> })) },
  };
}
export function Flashcards({ arg, P }: { arg?: string; P: any }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  const decks = useMemo(() => data ? decksOf(data, P.alerts) : null, [!!data]);
  const [q, setQ] = useState<string[]>([]); const [i, setI] = useState(0); const [flip, setFlip] = useState(false); const [done, setDone] = useState(0);
  const D = decks && arg ? decks[arg] : null;
  useEffect(() => { if (D) { setQ(sessionQueue(D.c.map(c => c.id), L.cards[arg!], Date.now())); setI(0); setFlip(false); setDone(0); } }, [arg, !!decks]);
  const grade = (g: 1 | 2 | 3 | 4) => { const id = q[i]; save(s => ({ ...s, cards: { ...s.cards, [arg!]: { ...(s.cards[arg!] ?? {}), [id]: review(s.cards[arg!]?.[id], g, Date.now()) } } })); if (g === 1) setQ([...q, id]); setI(i + 1); setFlip(false); setDone(done + 1); };
  useEffect(() => {
    if (!D) return;
    const k = (e: KeyboardEvent) => { if ((e.target as HTMLElement)?.closest("input,textarea,select")) return; if (e.key === " ") { e.preventDefault(); setFlip(f => !f); } else if (flip && "1234".includes(e.key)) grade(+e.key as 1 | 2 | 3 | 4); };
    addEventListener("keydown", k); return () => removeEventListener("keydown", k);
  });
  if (!decks) return <Loading err={err} what="the flashcards" />;
  if (!D) return (
    <section><Head kicker="Training labs" title="Flashcards" sub="Spaced repetition: cards you know come back less often, cards you miss come back today. Works offline." />
      <div class="lb-grid">{Object.entries(decks).map(([k, d]) => { const s = deckStats(d.c.map(c => c.id), L.cards[k], Date.now()); return (
        <a class="px-panel lb-card" href={"#cards/" + k}><b>{d.n}</b><p class="px-sub">{d.d}</p><p class="lb-dstat"><span><b class="warn">{s.due}</b> due</span><span><b>{s.fresh}</b> new</span><span><b class="ok">{s.known}</b> known</span></p>
          <div class="lb-bar" role="progressbar" aria-valuemin={0} aria-valuemax={s.n} aria-valuenow={s.known} aria-label={`${s.known} of ${s.n} known`}><i style={{ width: `${(100 * s.known) / s.n}%` }} /></div></a>); })}</div>
      <p class="px-sub">Keyboard: Space flips the card · 1 Again · 2 Hard · 3 Good · 4 Easy.</p></section>);
  const card = D.c.find(c => c.id === q[i]);
  return (
    <section><a class="px-back" href="#cards">← All decks</a><Head title={D.n} sub={`${done} reviewed this session · ${Math.max(0, q.length - i)} left`} />
      {!card ? <div class="px-panel"><p><b>Session done.</b> Come back tomorrow for the cards that are due.</p><a class="px-btn pri" href="#cards">Back to decks</a></div> : (
        <div class="lb-flash">
          <button class={"px-panel lb-fcard" + (flip ? " flip" : "")} onClick={() => setFlip(!flip)} aria-describedby="lb-fhint">{flip ? card.back : card.front}</button>
          <p id="lb-fhint" class="lb-sr">{flip ? "Showing the answer. Press to see the question again." : "Press to show the answer."}</p>
          {flip ? <div class="lb-grades" role="group" aria-label="How well did you know it?">{([[1, "Again"], [2, "Hard"], [3, "Good"], [4, "Easy"]] as [1 | 2 | 3 | 4, string][]).map(([g, l]) => <button class={"px-btn" + (g === 3 ? " pri" : "")} onClick={() => grade(g)}><kbd>{g}</kbd> {l}</button>)}</div>
            : <button class="px-btn pri" onClick={() => setFlip(true)}>Show answer <kbd>Space</kbd></button>}
        </div>)}
    </section>
  );
}

/* ================================================================ Knowledge base */
const kid = (x: any, i: number) => String(x.id ?? "q" + i);
export function KnowledgeBase({ flag }: { flag: (ref: string) => void }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  const [lv, setLv] = useState(""); const [q, setQ] = useState(""); const [open, setOpen] = useState<number | null>(null);
  if (!data) return <Loading err={err} what="the knowledge base" />;
  const Q: any[] = data.kbq;
  const levels = [...new Set(Q.map(x => x.level).filter(Boolean))];
  const list = Q.map((x, i) => ({ x, i })).filter(({ x }) => (!lv || x.level === lv || (lv === "phishing" && x.tag === "phishing")) && (!q || `${x.topic} ${x.q} ${x.a}`.toLowerCase().includes(q.toLowerCase())));
  const ok = Object.values(L.kb).filter(v => v === "ok").length;
  return (
    <section><Head kicker="Training labs" title="Knowledge base" sub={`${ok} of ${Q.length} marked "got it". Read the model answer, then mark it.`} />
      <div class="px-panel"><div class="px-filters"><input type="search" placeholder="Search topics and answers…" aria-label="Search the knowledge base" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} />
        <select aria-label="Level" value={lv} onChange={e => setLv((e.target as HTMLSelectElement).value)}><option value="">All levels</option>{levels.map(l => <option>{l}</option>)}{Q.some(x => x.tag === "phishing") && <option value="phishing">Phishing</option>}</select></div>
        <p class="px-sub">{list.length} question{list.length === 1 ? "" : "s"}</p>
        <ul class="lb-kb">{list.map(({ x, i }) => <li class={L.kb[kid(x, i)] === "ok" ? "ok" : ""}>
          <button class="lb-kbq" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}><span class="px-chip">{x.level ?? "—"}</span> <b>{x.q}</b> <span class="px-sub">· {x.topic}</span>{L.kb[kid(x, i)] === "ok" && <span class="ok" aria-label="got it"> ✓</span>}</button>
          {open === i && <div class="lb-kba"><p>{x.a}</p>{x.pts?.length > 0 && <ul>{x.pts.map((p: string) => <li>{p}</li>)}</ul>}
            <div class="px-row"><button class="px-btn ok sm" onClick={() => save(s => ({ ...s, kb: { ...s.kb, [kid(x, i)]: "ok" } }))}>Got it</button><button class="px-btn sm" onClick={() => save(s => ({ ...s, kb: { ...s.kb, [kid(x, i)]: "again" } }))}>Review again</button><button class="px-btn sm" onClick={() => flag("kb:" + kid(x, i))}>Flag</button></div></div>}
        </li>)}</ul></div>
    </section>
  );
}

/* ================================================================ Study plan */
export function StudyPlan({ P, st }: { P: any; st: any }) {
  const { data, err } = useLearnData();
  const [L, save] = useLearn();
  if (!data) return <Loading err={err} what="the study plan" />;
  const certs = data.study.certs; const key = certs[L.plan] ? L.plan : Object.keys(certs)[0]; const cert = certs[key];
  const decks = decksOf(data, P.alerts);
  const now = Date.now();
  const scCat = new Map<string, string>((P.scenarios as any[]).map(s => [s.id, String(s.cat ?? "").toLowerCase()]));
  const catDone = (cats: string[]): [number, number] => { const set = new Set(cats.map(c => c.toLowerCase())); const al = (P.alerts as any[]).filter(a => set.has(String(a.cat ?? "").toLowerCase()) || set.has(scCat.get(a.sc) ?? "")); return [al.filter(a => st.closed[a.k]?.correct).length, al.length]; };
  const doms = cert.domains.map(([n, m]: [string, any]) => ({ n, m, ...domainProgress(m, L, { dfirQ: id => data.dfir.find((d: any) => d.id === id)?.q.length ?? 0, deckIds: k => decks[k]?.c.map(c => c.id) ?? [], catDone, now }) }));
  const overall = doms.length ? Math.round(doms.reduce((n: number, d: any) => n + d.pct, 0) / doms.length) : 0;
  const weak = doms.slice().sort((a: any, b: any) => a.pct - b.pct)[0];
  const nextQ = (weak?.m.q ?? data.ch.map((c: any) => c.id)).find((x: string) => !L.lab[x]?.pass);
  const nextH = (weak?.m.h ?? data.hunts.map((h: any) => h.id)).find((x: string) => !L.hunt[x]?.done);
  const nextD = (weak?.m.d ?? data.dfir.map((d: any) => d.id)).find((x: string) => Object.values(L.dfir[x]?.ok ?? {}).filter(Boolean).length < (data.dfir.find((d: any) => d.id === x)?.q.length ?? 0));
  const due = Object.entries(decks).reduce((n, [k, d]) => n + deckStats(d.c.map(c => c.id), L.cards[k], now).due, 0);
  return (
    <section><Head kicker="Training labs" title="Study plan" sub="Pick the certification you are aiming for. Each exam domain is mapped to the alerts, queries, hunts, DFIR labs and flashcards that train it." />
      <div class="px-panel"><label class="in-f">Target <select value={key} onChange={e => save(s => ({ ...s, plan: (e.target as HTMLSelectElement).value }))}>{Object.entries(certs).map(([k, c]: [string, any]) => <option value={k}>{k} · {c.name}</option>)}</select></label>
        <p class="px-sub">{cert.by} · {cert.exam} <a href={cert.url} target="_blank" rel="noopener">Official page</a></p>
        <div class="lb-kpis"><div><span>Overall readiness</span><b>{overall}%</b></div><div><span>Weakest domain</span><b class="lb-small">{weak?.n ?? "—"}</b></div><div><span>Flashcards due today</span><b>{due}</b></div></div></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>Domains</h2>{doms.map((d: any) => <div class="lb-dom"><div class="px-row"><b>{d.n}</b><span class="px-grow" /><span>{d.pct}%</span></div>
          <div class="lb-bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={d.pct} aria-label={d.n}><i style={{ width: d.pct + "%" }} /></div>
          <p class="px-sub">{d.parts.map((p: any) => `${p[0]}/${p[1]} ${p[2]}`).join(" · ") || "Practise the related alerts in Monitoring."}</p></div>)}</div>
        <div class="px-panel"><h2>Do next</h2><ul class="px-links">
          {nextQ && <li><a href={"#lab/" + nextQ}>Query Lab: {nextQ}</a></li>}
          {nextH && <li><a href={"#hunt/" + nextH}>Threat hunt: {nextH}</a></li>}
          {nextD && <li><a href={"#dfir/" + nextD}>DFIR lab: {nextD}</a></li>}
          {due > 0 && <li><a href="#cards">Review {due} due flashcard{due === 1 ? "" : "s"}</a></li>}
          <li><a href="#monitoring">Work alerts in the queue</a></li></ul>
          <h3>Free practice elsewhere</h3><ul class="px-links">{data.study.links.slice(0, 6).map((l: any[]) => <li><a href={l[1]} target="_blank" rel="noopener">{l[0]}</a> <span class="px-sub">— {l[2]}</span></li>)}</ul></div>
      </div>
    </section>
  );
}

/* ================================================================ Start here (guided first-week path) */
export function StartHere({ P, st }: { P: any; st: any }) {
  const { data } = useLearnData();
  const [L] = useLearn();
  const closed = Object.values(st.closed as Record<string, any>);
  const lv1 = data ? data.ch.filter((c: any) => c.lvl === 1) : [];
  const p1 = lv1.filter((c: any) => L.lab[c.id]?.pass).length;
  const evKnown = data ? deckStats(data.study.events.map((e: string[]) => e[0]), L.cards.events, Date.now()).known : 0;
  const steps = [
    { t: "Take your first alert", d: "Open Monitoring, take ownership of an alert, work its playbook and close it.", href: "#monitoring", done: closed.length >= 1, prog: `${Math.min(closed.length, 1)}/1` },
    { t: "Learn the 20 event IDs", d: "Flashcards: Windows and Sysmon events you will meet every shift.", href: "#cards/events", done: evKnown >= 20, prog: `${Math.min(evKnown, 20)}/20 known` },
    { t: "Query Lab: first five level-1 challenges", d: "Filter and read logs in SPL or KQL. The engine checks your result.", href: "#lab", done: p1 >= 5, prog: `${Math.min(p1, 5)}/5` },
    { t: "Close ten alerts with 70%+ accuracy", d: "Mix of attacks and noise. Accuracy matters more than speed.", href: "#monitoring", done: closed.length >= 10 && closed.filter(c => c.correct).length / closed.length >= 0.7, prog: `${closed.length}/10 · ${closed.length ? Math.round((100 * closed.filter(c => c.correct).length) / closed.length) : 0}%` },
    { t: "Run a threat hunt", d: "Start from a hypothesis, not an alert.", href: "#hunt", done: Object.values(L.hunt).some(h => h.done), prog: "" },
    { t: "Practise an escalation call", d: "Open any case you own and use the 60-second call drill in the Escalate panel.", href: "#cases", done: L.drills.length > 0, prog: `${L.drills.length} drill${L.drills.length === 1 ? "" : "s"}` },
    { t: "Investigate a memory image", d: "DFIR Lab: type real Volatility commands against a simulated image.", href: "#dfir", done: Object.values(L.dfir).some(d => Object.values(d.ok).filter(Boolean).length >= 3), prog: "" },
    { t: "Work a live shift", d: "Pick a shift in the queue menu and press ▶ Start shift. Alerts arrive on the company clock.", href: "#monitoring", done: !!st.shiftStart || closed.length >= 25, prog: "" },
  ];
  const n = steps.filter(s => s.done).length; const next = steps.find(s => !s.done);
  return (
    <section><Head kicker="Welcome" title="Start here" sub="Your first week as a SOC analyst at the training company, step by step. Each step opens the right tool." />
      <div class="px-panel lb-hero"><div><b class="lb-big">{n}/{steps.length}</b><span class="px-sub">steps done</span></div>
        <div class="lb-bar lb-wide" role="progressbar" aria-valuemin={0} aria-valuemax={steps.length} aria-valuenow={n} aria-label="Path progress"><i style={{ width: `${(100 * n) / steps.length}%` }} /></div>
        {next && <a class="px-btn pri" href={next.href}>Next: {next.t} →</a>}</div>
      <ol class="lb-path">{steps.map((s, i) => <li class={s.done ? "done" : s === next ? "next" : ""}><span class="lb-num" aria-hidden="true">{s.done ? "✓" : i + 1}</span><div><a href={s.href}><b>{s.t}</b></a><p class="px-sub">{s.d}{s.prog && <> · <span>{s.prog}</span></>}</p></div>{s.done && <span class="lb-sr">done</span>}</li>)}</ol>
      <div class="lb-grid">
        {[["#lab", "Query Lab", "33 SPL / KQL / Sigma challenges"], ["#hunt", "Threat Hunts", `${data?.hunts.length ?? 24} hypothesis-driven hunts`], ["#dfir", "DFIR Lab", "6 simulated forensic terminals"], ["#cards", "Flashcards", "Spaced repetition decks"], ["#kb", "Knowledge base", `${data?.kbq.length ?? 121} interview questions`], ["#plan", "Study plan", "BTL1, CCD L1 and CDSA domains"]].map(([h, t, d]) => <a class="px-panel lb-card" href={h}><b>{t}</b><p class="px-sub">{d}</p></a>)}
      </div>
    </section>
  );
}

/* ================================================================ dialogs: flag, incident report, call drill */
function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: preact.ComponentChildren; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = ref.current; if (d && !d.open) { try { d.showModal(); } catch { d.setAttribute("open", ""); } } }, []);
  return <dialog ref={ref} class={"lb-dlg" + (wide ? " wide" : "")} aria-labelledby="lb-dlg-t" onClose={onClose} onCancel={onClose}>
    <div class="lb-dlgh"><h2 id="lb-dlg-t">{title}</h2><button class="px-ic" aria-label="Close" onClick={() => { ref.current?.close(); onClose(); }}>✕</button></div>{children}</dialog>;
}
export function FlagDialog({ refId, onClose }: { refId: string; onClose: () => void }) {
  const [, save] = useLearn(); const [type, setType] = useState("Answer looks wrong"); const [note, setNote] = useState(""); const [msg, setMsg] = useState("");
  return <Modal title="Flag an issue for review" onClose={onClose}>
    <p class="px-sub">Item: <b class="px-mono">{refId}</b>. Notes stay in this browser; export them from <a href="#data">My Data &amp; Backup</a> to send to the author.</p>
    <label class="in-f">Type <select value={type} onChange={e => setType((e.target as HTMLSelectElement).value)}>{["Not realistic", "Answer looks wrong", "Unclear wording", "Typo or format", "Idea"].map(t => <option>{t}</option>)}</select></label>
    <label class="in-f">What is wrong, and what would be right? <textarea rows={4} value={note} onInput={e => setNote((e.target as HTMLTextAreaElement).value)} /></label>
    {msg && <p class="bad" role="alert">{msg}</p>}
    <div class="px-row"><button class="px-btn" onClick={onClose}>Cancel</button><button class="px-btn pri" onClick={() => { if (!note.trim()) return setMsg("Write what is wrong or unclear."); save(s => ({ ...s, flags: [...s.flags.slice(-499), { ref: refId, type, note: note.trim().slice(0, 1000), t: Date.now() }] })); onClose(); }}>Save note</button></div>
  </Modal>;
}
export const flagsMd = (L: LearnStore) => [`# Review notes · SentinelDesk`, "", `Exported ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC · ${L.flags.length} notes`, "", ...L.flags.map(f => `- **${f.ref}** · ${f.type} · ${new Date(f.t).toISOString().slice(0, 16).replace("T", " ")}\n  ${f.note.replace(/\n/g, "\n  ")}`)].join("\n");

export function ReportDialog({ r, onClose }: { r: ReportInput; onClose: () => void }) {
  const md = useMemo(() => reportMd(r), [r]); const R = rubric(r); const [msg, setMsg] = useState("");
  const print = () => { const wnd = window.open("", "_blank"); if (!wnd) { setMsg("Pop-ups are blocked: use Download instead."); return; } wnd.document.write(`<!doctype html><title>Incident report</title><pre style="white-space:pre-wrap;font:13px/1.5 ui-monospace,monospace;padding:24px">${md.replace(/&/g, "&amp;").replace(/</g, "&lt;")}</pre>`); wnd.document.close(); wnd.focus(); wnd.print(); };
  return <Modal title={`Incident report · ${r.rule}`} onClose={onClose} wide>
    <div class="lb-rep"><pre class="px-pre px-mono lb-md" tabIndex={0} aria-label="Report in Markdown">{md}</pre>
      <div><h3>Report quality <small class="px-sub">{R.filter(x => x.ok).length}/{R.length}</small></h3><ul class="lb-rub">{R.map(x => <li class={x.ok ? "ok" : "bad"}><b>{x.ok ? "✓" : "✗"} {x.label}</b>{!x.ok && <span class="px-sub"> — {x.tip}</span>}</li>)}</ul></div></div>
    {msg && <p role="status">{msg}</p>}
    <div class="px-row"><button class="px-btn" onClick={async () => { try { await navigator.clipboard.writeText(md); setMsg("Copied as Markdown."); } catch { setMsg("Copy is blocked here: use Download."); } }}>Copy</button>
      <button class="px-btn" onClick={() => { download(`incident_${r.k.replace(/\W+/g, "_")}.md`, md); setMsg("Downloaded."); }}>Download .md</button><button class="px-btn" onClick={print}>Print</button><button class="px-btn pri" onClick={onClose}>Done</button></div>
  </Modal>;
}

export function CallDrill({ a, onClose }: { a: { k: string; rule: string; f: [string, string][]; truth: { iocs: string[]; why: string; acts?: string }; host?: string }; onClose: () => void }) {
  const [, save] = useLearn(); const [vals, setVals] = useState<Record<string, string>>({}); const [t, setT] = useState(60); const [res, setRes] = useState<DrillResult | null>(null);
  useEffect(() => { if (res) return; const x = setInterval(() => setT(v => Math.max(0, v - 1)), 1000); return () => clearInterval(x); }, [!!res]);
  const check = () => { const r = checkCall(vals, { fields: a.f, iocs: a.truth.iocs, host: a.host }, t); setRes(r); save(s => ({ ...s, drills: [...s.drills.slice(-99), { k: a.k, score: r.score, t: Date.now() }] })); };
  return <Modal title="Escalation call drill" onClose={onClose}>
    <p class={"lb-timer" + (t <= 10 ? " late" : "")} role="timer" aria-live="off"><b>{t}</b> seconds. Say it out loud, then type each part in one short sentence.</p>
    {CALL_PARTS.map(([k, l, h]) => <label class="in-f">{l} <span class="px-sub">· {h}</span><input value={vals[k] ?? ""} disabled={!!res} onInput={e => setVals({ ...vals, [k]: (e.target as HTMLInputElement).value })} /></label>)}
    {res && <div class="px-panel"><b>Call score: {res.score}%</b><ul class="lb-rub">{res.checks.map(c => <li class={c.ok ? "ok" : "bad"}><b>{c.ok ? "✓" : "✗"} {c.label}</b>{!c.ok && <span class="px-sub"> — {c.tip}</span>}</li>)}</ul>
      <p class="px-sub"><b>What happened (reference):</b> {a.truth.why}{a.truth.acts ? ` Actions: ${a.truth.acts}` : ""}</p></div>}
    <div class="px-row">{res ? <><button class="px-btn" onClick={() => { setRes(null); setT(60); setVals({}); }}>Try again</button><button class="px-btn pri" onClick={onClose}>Done</button></> : <><button class="px-btn" onClick={onClose}>Cancel</button><button class="px-btn pri" onClick={check}>Check my call</button></>}</div>
  </Modal>;
}
