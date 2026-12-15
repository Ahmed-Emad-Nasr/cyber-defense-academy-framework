/** @jsxImportSource preact */
/**
 * Phase 11 learning engine: adaptive practice by weak domains, spaced-repetition flashcards (Leitner, 5 boxes),
 * a timed exam simulator with per-domain scoring, a generated study plan, progress analytics, a browsable bank and a
 * question-authoring form with validation. State: localStorage "soc-qbank" (answers, boxes, exams) and
 * "soc-qbank-custom" (authored questions).
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import { validateQuestion } from "../lib/qbank/validate.ts";

const KEY = "soc-qbank", CKEY = "soc-qbank-custom";
interface Q { id: string; src: string; fmt: string; dom: string[]; lvl: number; diff: string; q: string; o?: string[]; a?: number | number[]; w?: string; ar?: string; wn?: Record<string, string>; m?: string; refs?: string[]; rel?: string; topic: string; status: string }
interface St { ans: Record<string, { n: number; ok: number; last: number }>; box: Record<string, { b: number; due: number }>; exams: { t: number; n: number; score: number; dom: Record<string, [number, number]> }[] }
const LV = ["Fresher", "L1", "L2", "L3"];
const DAY = 864e5, BOX = [0, 1, 3, 7, 14, 30];
const load = <T,>(k: string, d: T): T => { try { return { ...d, ...JSON.parse(localStorage.getItem(k) || "null") } as T; } catch { return d; } };
const shuffle = <T,>(a: T[], seed = Math.random()) => { const x = a.slice(); let s = Math.floor(seed * 1e9) || 1; for (let i = x.length - 1; i > 0; i--) { s = (s * 16807) % 2147483647; const j = s % (i + 1); [x[i], x[j]] = [x[j], x[i]]; } return x; };

export function QBankApp({ B }: { B: { bank: Q[]; domains: [string, string][] } }) {
  const [st, setSt] = useState<St>(() => load<St>(KEY, { ans: {}, box: {}, exams: [] }));
  const [custom, setCustom] = useState<Q[]>(() => { try { return JSON.parse(localStorage.getItem(CKEY) || "[]"); } catch { return []; } });
  const save = (f: (s: St) => St) => setSt(s => { const n = f(s); try { localStorage.setItem(KEY, JSON.stringify(n)); } catch { /* ignore */ } return n; });
  const bank = useMemo(() => [...B.bank, ...custom], [custom]);
  const DN = useMemo(() => Object.fromEntries(B.domains), []);
  const [tab, setTab] = useState(location.hash.slice(1) || "home");
  useEffect(() => { const f = () => setTab(location.hash.slice(1) || "home"); addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  const record = (q: Q, ok: boolean) => save(s => { const p = s.ans[q.id] ?? { n: 0, ok: 0, last: 0 }; const b = s.box[q.id]?.b ?? 0; const nb = ok ? Math.min(5, b + 1) : 0; return { ...s, ans: { ...s.ans, [q.id]: { n: p.n + 1, ok: p.ok + (ok ? 1 : 0), last: Date.now() } }, box: { ...s.box, [q.id]: { b: nb, due: Date.now() + BOX[nb] * DAY } } }; });
  const stats = useMemo(() => {
    const m: Record<string, { n: number; ok: number; total: number }> = {};
    for (const [d] of B.domains) m[d] = { n: 0, ok: 0, total: 0 };
    for (const q of bank) for (const d of q.dom) { if (!m[d]) continue; m[d].total++; const a = st.ans[q.id]; if (a) { m[d].n += a.n; m[d].ok += a.ok; } }
    return m;
  }, [st, bank]);
  const weak = Object.entries(stats).sort((a, b) => (a[1].n ? a[1].ok / a[1].n : 0.5) - (b[1].n ? b[1].ok / b[1].n : 0.5) || a[1].n - b[1].n).map(x => x[0]);
  const TABS: [string, string][] = [["home", "Progress & plan"], ["practice", "Adaptive practice"], ["cards", "Flashcards"], ["exam", "Exam simulator"], ["browse", "Browse the bank"], ["author", "Write a question"]];
  return (
    <div class="qb">
      <nav class="qb-tabs" role="tablist">{TABS.map(([k, l]) => <a role="tab" aria-selected={tab === k} class={tab === k ? "on" : ""} href={"#" + k}>{l}</a>)}</nav>
      {tab === "home" && <Home bank={bank} st={st} stats={stats} DN={DN} weak={weak} />}
      {tab === "practice" && <Practice bank={bank} st={st} record={record} DN={DN} weak={weak} />}
      {tab === "cards" && <Cards bank={bank} st={st} record={record} DN={DN} />}
      {tab === "exam" && <Exam bank={bank} DN={DN} save={save} st={st} record={record} />}
      {tab === "browse" && <Browse bank={bank} DN={DN} />}
      {tab === "author" && <Author bank={bank} DN={DN} custom={custom} setCustom={(c: Q[]) => { setCustom(c); try { localStorage.setItem(CKEY, JSON.stringify(c)); } catch { /* ignore */ } }} />}
    </div>
  );
}

function Home({ bank, st, stats, DN, weak }: any) {
  const answered = Object.keys(st.ans).length, due = Object.values(st.box as Record<string, any>).filter((b: any) => b.due <= Date.now()).length;
  const tot = Object.values(st.ans as Record<string, any>).reduce((s: number, a: any) => s + a.n, 0), ok = Object.values(st.ans as Record<string, any>).reduce((s: number, a: any) => s + a.ok, 0);
  const plan = [0, 1, 2, 3, 4, 5, 6].map(i => ({ day: new Date(Date.now() + i * DAY).toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" }), dom: weak[i % Math.min(3, weak.length)], n: i % 3 === 2 ? 10 : 20, cards: i === 0 ? due : 15 }));
  return (
    <section>
      <div class="qb-cards">
        <div class="card"><span class="mut">Questions in the bank</span><b>{bank.length.toLocaleString()}</b></div>
        <div class="card"><span class="mut">Answered at least once</span><b>{answered.toLocaleString()}</b></div>
        <div class="card"><span class="mut">Accuracy</span><b>{tot ? Math.round((ok / tot) * 100) : 0}%</b></div>
        <div class="card"><span class="mut">Flashcards due</span><b>{due}</b></div>
      </div>
      <h2>Domains</h2>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Domain</th><th>Questions</th><th>Answers</th><th>Accuracy</th><th><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>{Object.entries(stats as Record<string, any>).map(([d, s]: [string, any]) => <tr><td>{DN[d]}</td><td class="n">{s.total}</td><td class="n">{s.n}</td><td><span class="qb-bar"><i style={{ width: (s.n ? (s.ok / s.n) * 100 : 0) + "%" }} /></span> {s.n ? Math.round((s.ok / s.n) * 100) + "%" : "—"}</td><td><a href={"#practice"} onClick={() => sessionStorage.setItem("qb-dom", d)}>Practise</a></td></tr>)}</tbody></table></div>
      <h2>Your 7-day study plan</h2>
      <p class="mut">Generated from your weakest domains and the flashcards that fall due.</p>
      <ol class="qb-plan">{plan.map(p => <li><b>{p.day}</b> — {p.n} adaptive questions in <b>{DN[p.dom]}</b> · {p.cards} flashcards</li>)}</ol>
      {st.exams.length > 0 && <><h2>Exam history</h2><table class="tbl"><tbody>{st.exams.slice(-8).reverse().map((e: any) => <tr><td>{new Date(e.t).toLocaleString()}</td><td>{e.n} questions</td><td><b>{e.score}%</b></td></tr>)}</tbody></table></>}
    </section>
  );
}

function QView({ q, onDone, DN, reveal }: { q: Q; onDone: (ok: boolean) => void; DN: any; reveal?: boolean }) {
  const [pick, setPick] = useState<number[]>([]); const [done, setDone] = useState(false); const [order, setOrder] = useState<number[]>([]);
  useEffect(() => { setPick([]); setDone(false); setOrder(q.fmt === "order" && q.o ? shuffle(q.o.map((_, i) => i)) : []); }, [q.id]);
  const correct = q.fmt === "multi" ? [...(q.a as number[])].sort().join() === [...pick].sort().join() : q.fmt === "order" ? order.length > 0 && order.every((x, i) => (q.a === 0 ? x === i : x === i)) : pick[0] === q.a;
  const submit = () => { setDone(true); onDone(correct); };
  return (
    <div class="card qb-q">
      <div class="qb-meta">{q.dom.map(d => <span class="pill">{DN[d]}</span>)}<span class="pill">{LV[q.lvl]}</span><span class="pill">{q.diff}</span><span class="mut">{q.topic}</span></div>
      <h3 class="qb-stem">{q.q}</h3>
      {(q.fmt === "mc" || q.fmt === "multi") && <div class="qb-opts">{q.o!.map((o, i) => { const chosen = pick.includes(i); const good = q.fmt === "multi" ? (q.a as number[]).includes(i) : q.a === i; return (
        <label class={"qb-opt" + (chosen ? " on" : "") + (done ? (good ? " good" : chosen ? " bad" : "") : "")}>
          <input type={q.fmt === "multi" ? "checkbox" : "radio"} name={q.id} disabled={done} checked={chosen} onChange={() => setPick(q.fmt === "multi" ? (chosen ? pick.filter(x => x !== i) : [...pick, i]) : [i])} />
          <span>{o}</span>{done && q.wn?.[i] && !good && chosen && <small class="mut"> — {q.wn[i]}</small>}
        </label>); })}</div>}
      {q.fmt === "order" && <ol class="qb-order">{order.map((x, i) => <li>{q.o![x]} <button class="btn sm" disabled={done || i === 0} onClick={() => { const o = order.slice(); [o[i - 1], o[i]] = [o[i], o[i - 1]]; setOrder(o); }} aria-label="Move up">↑</button></li>)}</ol>}
      {(q.fmt === "written" || q.fmt === "card") && !done && <><textarea rows={4} placeholder="Write your answer, then compare with the model answer." aria-label="Your answer" /><div class="row"><button class="btn pri" onClick={() => setDone(true)}>Show model answer</button></div></>}
      {(q.fmt === "written" || q.fmt === "card") && done && <><div class="qb-model"><b>Model answer</b><pre>{q.m}</pre></div><div class="row">How did you do? <button class="btn" onClick={() => onDone(true)}>I had it</button><button class="btn" onClick={() => onDone(false)}>I missed parts</button></div></>}
      {(q.fmt === "mc" || q.fmt === "multi" || q.fmt === "order") && !done && <div class="row"><button class="btn pri" disabled={q.fmt !== "order" && !pick.length} onClick={submit}>Check</button></div>}
      {done && q.fmt !== "written" && q.fmt !== "card" && <div class={"qb-fb " + (correct ? "ok" : "bad")}><b>{correct ? "Correct." : "Not quite."}</b> {q.w}{q.ar && <p dir="rtl" lang="ar">{q.ar}</p>}{q.refs && <p class="mut">References: {q.refs.join(" · ")}</p>}{q.rel && <p><a href={q.rel}>Work this alert in SentinelDesk →</a></p>}</div>}
      {reveal}
    </div>
  );
}

function Practice({ bank, st, record, DN, weak }: any) {
  const [dom, setDom] = useState<string>(() => sessionStorage.getItem("qb-dom") || "adaptive");
  const [lvl, setLvl] = useState(-1); const [fmt, setFmt] = useState("auto"); const [i, setI] = useState(0); const [seed] = useState(Math.random()); const [score, setScore] = useState([0, 0]);
  const pool: Q[] = useMemo(() => {
    let p = (bank as Q[]).filter(q => (lvl < 0 || q.lvl === lvl) && (fmt === "auto" ? q.fmt !== "card" : q.fmt === fmt));
    if (dom !== "adaptive") return shuffle(p.filter(q => q.dom.includes(dom)), seed);
    const w3 = new Set(weak.slice(0, 3));
    const sc = (q: Q) => (q.dom.some(d => w3.has(d)) ? 2 : 0) + (st.ans[q.id] ? (st.ans[q.id].ok / st.ans[q.id].n < 0.6 ? 1.5 : -1) : 1) + Math.random();
    return p.map(q => [sc(q), q] as [number, Q]).sort((a, b) => b[0] - a[0]).slice(0, 300).map(x => x[1]);
  }, [dom, lvl, fmt]);
  const q = pool[i % Math.max(1, pool.length)];
  return (
    <section>
      <div class="filters">
        <select value={dom} onChange={e => { setDom((e.target as HTMLSelectElement).value); setI(0); }} aria-label="Domain"><option value="adaptive">Adaptive — weakest domains first</option>{Object.entries(DN).map(([k, v]) => <option value={k}>{v as string}</option>)}</select>
        <select value={lvl} onChange={e => { setLvl(+(e.target as HTMLSelectElement).value); setI(0); }} aria-label="Level"><option value={-1}>All levels</option>{LV.map((l, j) => <option value={j}>{l}</option>)}</select>
        <select value={fmt} onChange={e => { setFmt((e.target as HTMLSelectElement).value); setI(0); }} aria-label="Format"><option value="auto">All formats</option><option value="mc">Single choice</option><option value="multi">Multiple choice</option><option value="written">Written / scenario</option><option value="order">Ordering</option></select>
        <span class="mut">{pool.length} in this set · session {score[0]}/{score[1]}</span>
      </div>
      {q ? <><QView q={q} DN={DN} onDone={ok => { record(q, ok); setScore([score[0] + (ok ? 1 : 0), score[1] + 1]); }} /><div class="row"><button class="btn pri" onClick={() => setI(i + 1)}>Next question →</button></div></> : <p class="mut">No questions match.</p>}
    </section>
  );
}

function Cards({ bank, st, record, DN }: any) {
  const due: Q[] = useMemo(() => {
    const d = (bank as Q[]).filter(q => st.box[q.id] && st.box[q.id].due <= Date.now());
    const fresh = (bank as Q[]).filter(q => !st.box[q.id] && (q.fmt === "card" || q.fmt === "written" || q.fmt === "mc")).slice(0, Math.max(0, 20 - d.length));
    return shuffle([...d, ...fresh]);
  }, []);
  const [i, setI] = useState(0); const [flip, setFlip] = useState(false);
  const q = due[i];
  if (!q) return <p class="mut">No cards due. Come back tomorrow, or practise a domain.</p>;
  const back = q.m ?? (q.o && typeof q.a === "number" ? `${q.o[q.a]}\n\n${q.w ?? ""}` : q.w);
  return (
    <section>
      <p class="mut">Card {i + 1} of {due.length} · Leitner box {st.box[q.id]?.b ?? 0} (intervals: 0, 1, 3, 7, 14, 30 days)</p>
      <button class="card qb-flash" onClick={() => setFlip(!flip)} aria-label="Flip card">{flip ? <pre>{back}</pre> : <h3>{q.q}</h3>}<small class="mut">{flip ? "Answer" : "Tap to flip"} · {q.dom.map(d => DN[d]).join(", ")}</small></button>
      {flip && <div class="row"><button class="btn" onClick={() => { record(q, false); setFlip(false); setI(i + 1); }}>Again</button><button class="btn pri" onClick={() => { record(q, true); setFlip(false); setI(i + 1); }}>Got it</button></div>}
    </section>
  );
}

function Exam({ bank, DN, save, record }: any) {
  const [cfg, setCfg] = useState({ n: 50, min: 60, lvl: -1 });
  const [run, setRun] = useState<{ qs: Q[]; ans: Record<string, number[]>; end: number } | null>(null);
  const [res, setRes] = useState<any>(null); const [now, setNow] = useState(Date.now()); const [i, setI] = useState(0);
  useEffect(() => { if (!run) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [run]);
  const finish = () => {
    if (!run) return; const dom: Record<string, [number, number]> = {}; let ok = 0;
    for (const q of run.qs) { const p = run.ans[q.id] ?? []; const good = q.fmt === "multi" ? [...(q.a as number[])].sort().join() === [...p].sort().join() : p[0] === q.a; if (good) ok++; record(q, good); for (const d of q.dom) { dom[d] ??= [0, 0]; dom[d][1]++; if (good) dom[d][0]++; } }
    const r = { t: Date.now(), n: run.qs.length, score: Math.round((ok / run.qs.length) * 100), dom };
    save((s: St) => ({ ...s, exams: [...s.exams, r] })); setRes({ ...r, qs: run.qs, ans: run.ans }); setRun(null);
  };
  useEffect(() => { if (run && now >= run.end) finish(); }, [now]);
  if (res) return (
    <section>
      <h2>Result: {res.score}% <span class="mut">({res.n} questions · pass mark 75%)</span></h2>
      <p class={res.score >= 75 ? "ok" : "bad"}>{res.score >= 75 ? "Pass." : "Not yet — review the weakest domains below."}</p>
      <table class="tbl"><thead><tr><th>Domain</th><th>Score</th></tr></thead><tbody>{Object.entries(res.dom).sort((a: any, b: any) => a[1][0] / a[1][1] - b[1][0] / b[1][1]).map(([d, v]: any) => <tr><td>{DN[d]}</td><td>{v[0]}/{v[1]} ({Math.round((v[0] / v[1]) * 100)}%)</td></tr>)}</tbody></table>
      <details><summary>Review every question</summary>{res.qs.map((q: Q) => <div class="card"><p><b>{q.q}</b></p><p>Your answer: {(res.ans[q.id] ?? []).map((x: number) => q.o![x]).join(", ") || "—"}</p><p class="ok">Correct: {Array.isArray(q.a) ? q.a.map(x => q.o![x]).join(", ") : q.o![q.a!]}</p><p class="mut">{q.w}</p></div>)}</details>
      <button class="btn pri" onClick={() => setRes(null)}>New exam</button>
    </section>
  );
  if (run) { const q = run.qs[i], left = Math.max(0, Math.round((run.end - now) / 1000)); return (
    <section>
      <div class="filters"><b>Question {i + 1} / {run.qs.length}</b><span class="pill">{Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")} left</span><span class="mut">{Object.keys(run.ans).length} answered</span><button class="btn" onClick={finish}>Submit exam</button></div>
      <div class="card qb-q"><h3 class="qb-stem">{q.q}</h3><div class="qb-opts">{q.o!.map((o, j) => { const p = run.ans[q.id] ?? []; return <label class={"qb-opt" + (p.includes(j) ? " on" : "")}><input type={q.fmt === "multi" ? "checkbox" : "radio"} name={"x" + q.id} checked={p.includes(j)} onChange={() => setRun({ ...run, ans: { ...run.ans, [q.id]: q.fmt === "multi" ? (p.includes(j) ? p.filter(x => x !== j) : [...p, j]) : [j] } })} /><span>{o}</span></label>; })}</div></div>
      <div class="row"><button class="btn" disabled={i === 0} onClick={() => setI(i - 1)}>Previous</button><button class="btn pri" disabled={i === run.qs.length - 1} onClick={() => setI(i + 1)}>Next</button></div>
      <nav class="qb-grid" aria-label="Questions">{run.qs.map((x, j) => <button class={(run.ans[x.id] ? "done " : "") + (j === i ? "on" : "")} onClick={() => setI(j)}>{j + 1}</button>)}</nav>
    </section>); }
  return (
    <section>
      <h2>Timed exam simulator</h2>
      <p class="mut">Questions are drawn across every domain (auto-graded formats only). Per-domain scoring at the end; results feed your study plan.</p>
      <div class="filters">
        <label>Questions <select value={cfg.n} onChange={e => setCfg({ ...cfg, n: +(e.target as HTMLSelectElement).value })}>{[25, 50, 90, 125].map(n => <option>{n}</option>)}</select></label>
        <label>Minutes <select value={cfg.min} onChange={e => setCfg({ ...cfg, min: +(e.target as HTMLSelectElement).value })}>{[30, 60, 90, 165].map(n => <option>{n}</option>)}</select></label>
        <label>Level <select value={cfg.lvl} onChange={e => setCfg({ ...cfg, lvl: +(e.target as HTMLSelectElement).value })}><option value={-1}>Mixed</option>{LV.map((l, j) => <option value={j}>{l}</option>)}</select></label>
        <button class="btn pri" onClick={() => { const p = (bank as Q[]).filter(q => (q.fmt === "mc" || q.fmt === "multi") && (cfg.lvl < 0 || q.lvl === cfg.lvl)); const byD: Record<string, Q[]> = {}; for (const q of shuffle(p)) (byD[q.dom[0]] ??= []).push(q); const qs: Q[] = []; const ds = Object.keys(byD); let k = 0; while (qs.length < cfg.n && ds.some(d => byD[d].length)) { const d = ds[k++ % ds.length]; const x = byD[d].pop(); if (x && !qs.includes(x)) qs.push(x); } setI(0); setRun({ qs, ans: {}, end: Date.now() + cfg.min * 6e4 }); }}>Start exam</button>
      </div>
    </section>
  );
}

function Browse({ bank, DN }: any) {
  const [q, setQ] = useState(""); const [dom, setDom] = useState(""); const [src, setSrc] = useState(""); const [page, setPage] = useState(0); const [open, setOpen] = useState<string | null>(null);
  const srcs = [...new Set((bank as Q[]).map(x => x.src))];
  const list = (bank as Q[]).filter(x => (!dom || x.dom.includes(dom)) && (!src || x.src === src) && (!q || (x.q + " " + x.topic).toLowerCase().includes(q.toLowerCase())));
  return (
    <section>
      <div class="filters"><input type="search" placeholder="Search questions and topics" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(0); }} aria-label="Search" />
        <select value={dom} onChange={e => { setDom((e.target as HTMLSelectElement).value); setPage(0); }} aria-label="Domain"><option value="">All domains</option>{Object.entries(DN).map(([k, v]) => <option value={k}>{v as string}</option>)}</select>
        <select value={src} onChange={e => { setSrc((e.target as HTMLSelectElement).value); setPage(0); }} aria-label="Source"><option value="">All sources</option>{srcs.map(s => <option>{s}</option>)}</select>
        <span class="mut">{list.length.toLocaleString()} questions</span></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>Question</th><th>Domains</th><th>Level</th><th>Format</th><th>Status</th></tr></thead>
        <tbody>{list.slice(page * 25, page * 25 + 25).map(x => <><tr class="click" onClick={() => setOpen(open === x.id ? null : x.id)}><td class="mono">{x.id}</td><td>{x.q.length > 140 ? x.q.slice(0, 138) + "…" : x.q}</td><td>{x.dom.map(d => DN[d]).join(", ")}</td><td>{LV[x.lvl]}</td><td>{x.fmt}</td><td>{x.status}</td></tr>
          {open === x.id && <tr><td colSpan={6}><QView q={x} DN={DN} onDone={() => {}} /></td></tr>}</>)}</tbody></table></div>
      <div class="row"><button class="btn" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button><span class="mut">Page {page + 1} of {Math.max(1, Math.ceil(list.length / 25))}</span><button class="btn" disabled={(page + 1) * 25 >= list.length} onClick={() => setPage(page + 1)}>Next</button></div>
    </section>
  );
}

function Author({ bank, DN, custom, setCustom }: any) {
  const [f, setF] = useState({ q: "", o: ["", "", "", ""], a: -1, w: "", ar: "", dom: [] as string[], lvl: 1, diff: "medium" });
  const [errs, setErrs] = useState<string[]>([]);
  const add = () => { const e = validateQuestion(f, bank); setErrs(e); if (e.length) return; const o = f.o.map(s => s.trim()).filter(Boolean); setCustom([...custom, { id: "custom-" + Date.now().toString(36), src: "custom", fmt: "mc", dom: f.dom, lvl: f.lvl, diff: f.diff, q: f.q.trim(), o, a: f.a, w: f.w.trim(), ar: f.ar.trim() || undefined, topic: "Your questions", status: "draft" }]); setF({ ...f, q: "", o: ["", "", "", ""], a: -1, w: "", ar: "" }); };
  return (
    <section>
      <h2>Write a question</h2>
      <p class="mut">Validated before it is saved: length, at least three distinct options, one correct answer, an explanation, a domain and no duplicate of an existing question. Saved questions join your practice and can be exported.</p>
      <div class="card qb-form">
        <label>Question<textarea rows={3} value={f.q} onInput={e => setF({ ...f, q: (e.target as HTMLTextAreaElement).value })} /></label>
        {f.o.map((o, i) => <label class="row"><input type="radio" name="corr" checked={f.a === i} onChange={() => setF({ ...f, a: i })} aria-label={`Option ${i + 1} is correct`} /><input value={o} placeholder={`Option ${i + 1}`} onInput={e => { const x = f.o.slice(); x[i] = (e.target as HTMLInputElement).value; setF({ ...f, o: x }); }} /></label>)}
        <label>Explanation (English)<textarea rows={2} value={f.w} onInput={e => setF({ ...f, w: (e.target as HTMLTextAreaElement).value })} /></label>
        <label>الشرح بالعربي (optional)<textarea rows={2} dir="rtl" value={f.ar} onInput={e => setF({ ...f, ar: (e.target as HTMLTextAreaElement).value })} /></label>
        <fieldset><legend>Domains</legend>{Object.entries(DN).map(([k, v]) => <label class="pill"><input type="checkbox" checked={f.dom.includes(k)} onChange={() => setF({ ...f, dom: f.dom.includes(k) ? f.dom.filter(x => x !== k) : [...f.dom, k] })} /> {v as string}</label>)}</fieldset>
        <div class="row"><label>Level <select value={f.lvl} onChange={e => setF({ ...f, lvl: +(e.target as HTMLSelectElement).value })}>{LV.map((l, j) => <option value={j}>{l}</option>)}</select></label>
          <label>Difficulty <select value={f.diff} onChange={e => setF({ ...f, diff: (e.target as HTMLSelectElement).value })}>{["easy", "medium", "hard"].map(d => <option>{d}</option>)}</select></label>
          <button class="btn pri" onClick={add}>Validate and save</button></div>
        {errs.length > 0 && <ul class="bad" role="alert">{errs.map(e => <li>{e}</li>)}</ul>}
      </div>
      {custom.length > 0 && <><h3>Your questions ({custom.length})</h3><ul>{custom.map((c: Q) => <li>{c.q} <button class="btn sm" onClick={() => setCustom(custom.filter((x: Q) => x.id !== c.id))}>Delete</button></li>)}</ul>
        <button class="btn" onClick={() => { const l = document.createElement("a"); l.href = URL.createObjectURL(new Blob([JSON.stringify(custom, null, 1)], { type: "application/json" })); l.download = "my-questions.json"; l.click(); }}>Export JSON</button></>}
    </section>
  );
}
