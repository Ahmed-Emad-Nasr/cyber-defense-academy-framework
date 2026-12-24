/** @jsxImportSource preact */
/**
 * SOC consoles (Phase 7): dashboards (analyst, manager, executive, live wall), EDR, identity, network, email, ITSM and
 * SOAR — generic product profiles driven by the shared company data, the log estates and the learner's actions.
 * Every number is computed and drills down to the records behind it; actions (block, isolate, close, run a playbook)
 * are stored in localStorage ("soc-actions") and change every console at once.
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import { reduce, metrics, filterAlerts, slaLeft, evalCa, ACTIONS_KEY, type Action, type ActionKind, type Alert, type Filter, type CaPolicy } from "../lib/soc/metrics.ts";
import { playbookIndex } from "../lib/summary/build.ts";
import { decodeRow } from "../lib/logs/rows.ts";

export type Soc = any; // shape: src/lib/soc/build.ts
type Est = { scenarios: { id: string; estate: any; alerts: any[] }[]; lab: any } | null;
const me = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "Analyst"; } catch { return "Analyst"; } };
const loadActions = (): Action[] => { try { return JSON.parse(localStorage.getItem(ACTIONS_KEY) || "[]"); } catch { return []; } };
let bus: ((a: Action[]) => void)[] = [];
export function useActions() {
  const [acts, setActs] = useState<Action[]>(loadActions);
  useEffect(() => { const f = (a: Action[]) => setActs(a); bus.push(f); const s = (e: StorageEvent) => { if (e.key === ACTIONS_KEY) setActs(loadActions()); }; addEventListener("storage", s); return () => { bus = bus.filter(x => x !== f); removeEventListener("storage", s); }; }, []);
  const add = (kind: ActionKind, target: string, extra: Partial<Action> = {}) => { const a: Action = { id: `act-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, t: Date.now(), by: me(), kind, target, ...extra }; const next = [...loadActions(), a]; try { localStorage.setItem(ACTIONS_KEY, JSON.stringify(next)); } catch { /* storage off: keep in memory */ } bus.forEach(f => f(next)); return a; };
  return { acts, st: useMemo(() => reduce(acts), [acts]), add };
}
const fmtMin = (m: number | null) => (m === null ? "—" : m < 60 ? `${Math.round(m)} min` : m < 1440 ? `${(m / 60).toFixed(1)}\u00a0h` : `${(m / 1440).toFixed(1)}\u00a0d`);
const pct = (x: number | null) => (x === null ? "—" : `${Math.round(100 * x)}%`);
const alertHref = (root: string, a: Alert) => `${root}entity/alert/alert-${a.sc.toLowerCase()}-${a.id}.html`;
const ent = (root: string, id: string) => { const m = id.match(/^(host|usr|per|svc|ioc)-/); const p = m && { host: "host", usr: "account", per: "person", svc: "service", ioc: "indicator" }[m[1]]; return p ? `${root}entity/${p}/${id}.html` : null; };
const Chip = ({ root, id, labels }: { root: string; id: string; labels: Record<string, string> }) => { const h = ent(root, id); return h ? <a class="chip" href={h}>{labels[id] ?? id}</a> : <span class="chip">{labels[id] ?? id}</span>; };

/* ---------------------------------------------------------------- shared alert table with actions */
function AlertTable({ soc, root, keys, clock, title }: { soc: Soc; root: string; keys: string[]; clock: number; title: string }) {
  const { st, add } = useActions();
  const byK = useMemo(() => new Map<string, Alert>(soc.alerts.map((a: Alert) => [a.k, a])), [soc]);
  const rows = keys.map(k => byK.get(k)!).filter(Boolean).sort((a, b) => slaLeft(a, clock, soc.alertSla) - slaLeft(b, clock, soc.alertSla)).slice(0, 200);
  return <div id="drill"><h3>{title} <span class="mut">({keys.length}{keys.length > 200 ? ", first 200" : ""})</span></h3>
    {!rows.length ? <p class="mut">Nothing here for the current filters.</p> : <div class="tw"><table class="t" id="alert-table"><tr><th>Alert</th><th>Sev.</th><th>Time</th><th>SLA</th><th>Entities</th><th>Status</th><th>Actions</th></tr>
      {rows.map(a => { const c = st.closed.get(a.k), left = slaLeft(a, clock, soc.alertSla), as = st.assigned.get(a.k); return <tr data-row>
        <td><a href={alertHref(root, a)}>{a.sc}#{a.id}</a> {a.rule}<br /><span class="mut">{a.type}</span></td><td class={`c-${a.sev.toLowerCase()}`}>{a.sev}</td><td>{a.t.slice(0, 16).replace("T", " ")}</td>
        <td class={c ? "mut" : left < 0 ? "bad" : left < 15 ? "warn" : ""}>{c ? "—" : left < 0 ? `breached ${fmtMin(-left)}` : `${fmtMin(left)} left`}</td>
        <td>{[...a.hosts, ...a.users].slice(0, 4).map(x => <Chip root={root} id={x} labels={soc.labels} />)}</td>
        <td>{c ? <>closed <b>{c.verdict}</b>{a.v && <span class={c.verdict && (c.verdict === a.v || (/^TP/.test(c.verdict) && /^TP/.test(a.v))) ? "ok" : "bad"}> · truth {a.v}</span>}</> : as ? `assigned to ${as.by}` : "new"}</td>
        <td style="white-space:nowrap">{c ? <button class="btn" type="button" onClick={() => add("reopen", a.k)}>Reopen</button> : <>
          {!as && <button class="btn" type="button" onClick={() => add("assign", a.k)}>Take</button>}
          <select class="btn" aria-label={`Close ${a.k}`} onChange={e => { const v = (e.target as HTMLSelectElement).value; if (v) { if (!as) add("assign", a.k); add("close", a.k, { verdict: v }); } }}><option value="">Close as…</option>{["TP", "BTP", "FP", "POL"].map(v => <option>{v}</option>)}</select></>}</td></tr>; })}
    </table></div>}</div>;
}

/* ---------------------------------------------------------------- dashboards */
export function Dashboards({ soc, root }: { soc: Soc; root: string }) {
  const { acts, st } = useActions();
  const init = new URLSearchParams(location.hash.slice(1));
  const [view, setView] = useState(init.get("view") ?? "analyst");
  const [f, setF] = useState<Filter>({ from: init.get("from") ?? "", to: init.get("to") ?? "", scenario: init.get("scenario") ?? "", entity: init.get("entity") ?? "", sev: init.get("sev") ?? "" });
  const [drill, setDrill] = useState<{ title: string; keys: string[] } | null>(null);
  useEffect(() => { history.replaceState(null, "", "#" + new URLSearchParams(Object.entries({ view, ...f }).filter(([, v]) => v) as [string, string][]).toString()); }, [view, f]);
  const all = soc.alerts as Alert[];
  const sel = useMemo(() => filterAlerts(all, f, soc.labels), [all, f]);
  const clock = useMemo(() => sel.length ? Math.max(...sel.map(a => Date.parse(a.t))) + 30 * 6e4 : Date.parse(soc.asOf), [sel]);
  const m = useMemo(() => metrics(sel, acts, clock, soc.alertSla), [sel, acts, clock]);
  const libRules = (soc.rules ?? []).length;
  let promoted = 0; try { promoted = Object.values(JSON.parse(localStorage.getItem("soc-det-drafts") || '{"rules":{}}').rules as Record<string, any[]>).filter(v => v.some(x => x.promoted)).length; } catch { /* none */ }
  const set = (k: keyof Filter) => (e: Event) => { setF({ ...f, [k]: (e.target as HTMLInputElement).value }); setDrill(null); };
  const K = ({ label, value, sub, keys, title }: { label: string; value: string | number; sub?: string; keys?: string[]; title?: string }) => keys
    ? <button type="button" class="kpi kbtn" onClick={() => setDrill({ title: title ?? label, keys })}><b>{value}</b>{label}{sub && <><br /><span>{sub}</span></>}</button>
    : <div class="kpi"><b>{value}</b>{label}{sub && <><br /><span>{sub}</span></>}</div>;
  const days = [...new Set(all.map(a => a.t.slice(0, 10)))].sort();
  const hosts = soc.hosts as any[];
  const agentable = hosts.filter(h => h.edr !== "not-supported"), patchable = hosts.filter(h => h.patch !== "n/a");
  return <div>
    <div class="cn" role="tablist">{[["analyst", "Analyst"], ["manager", "Manager"], ["executive", "Executive"], ["wall", "Live wall"]].map(([v, l]) => <button type="button" role="tab" aria-selected={view === v} class={view === v ? "on" : ""} onClick={() => { setView(v); setDrill(null); }}>{l}</button>)}</div>
    {view !== "wall" && <div class="filters">
      <label>From <input type="date" value={f.from} min={days[0]} max={days.at(-1)} onInput={set("from")} /></label><label>To <input type="date" value={f.to} min={days[0]} max={days.at(-1)} onInput={set("to")} /></label>
      <select aria-label="Scenario" value={f.scenario} onChange={set("scenario")}><option value="">All scenarios</option>{soc.scenarios.map((s: any) => <option value={s.id}>{s.id} {s.title}</option>)}</select>
      <select aria-label="Severity" value={f.sev} onChange={set("sev")}><option value="">Any severity</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => <option>{s}</option>)}</select>
      <input type="search" aria-label="Entity filter" placeholder="Host, user, indicator or rule" value={f.entity} onInput={set("entity")} />
      <span class="mut">{sel.length} alerts · console clock {new Date(clock).toISOString().slice(0, 16).replace("T", " ")} UTC</span></div>}
    {view === "analyst" && <>
      <div class="kpis"><K label="Open" value={m.open.length} keys={m.open} title="Open alerts" sub="released and not closed" /><K label="SLA breached" value={m.breached.length} keys={m.breached} title="Open alerts past their SLA" sub={`SLA: C ${soc.alertSla.CRITICAL}m · H ${soc.alertSla.HIGH}m · M ${soc.alertSla.MEDIUM}m · L ${soc.alertSla.LOW}m`} />
        <K label="Assigned to me" value={[...st.assigned].filter(([k, a]) => a.by === me() && !st.closed.has(k) && sel.some(x => x.k === k)).length} keys={[...st.assigned].filter(([k, a]) => a.by === me() && !st.closed.has(k)).map(([k]) => k).filter(k => sel.some(x => x.k === k))} title="My queue" />
        <K label="Closed by me" value={m.closed.filter(k => st.closed.get(k)?.by === me()).length} keys={m.closed.filter(k => st.closed.get(k)?.by === me())} title="Closed by me" />
        {Object.entries(m.bySev).map(([s, ks]) => <K label={`Open ${s.toLowerCase()}`} value={ks.length} keys={ks} title={`Open ${s} alerts`} />)}</div>
      {!drill && <AlertTable soc={soc} root={root} keys={m.open} clock={clock} title="Queue (most urgent first)" />}</>}
    {view === "manager" && <>
      <div class="kpis"><K label="MTTD" value={fmtMin(m.mttd.mean)} sub={`median ${fmtMin(m.mttd.median)} · first evidence → alert, ${m.mttd.n} alerts`} keys={sel.filter(a => a.ev).map(a => a.k)} title="Alerts with measured detection time" />
        <K label="MTTR" value={fmtMin(m.mttr.mean)} sub={m.mttr.n ? `median ${fmtMin(m.mttr.median)} · taken → closed, ${m.mttr.n} alerts` : "close alerts to measure it"} keys={m.closed} title="Closed alerts" />
        <K label="Backlog" value={m.open.length} keys={m.open} title="Backlog" sub={`${m.breached.length} past SLA`} /><K label="False-positive rate" value={pct(m.fpRate)} keys={m.fpKeys} title="Closed as false positive" sub={`${m.closed.length} closed`} />
        <K label="Verdict accuracy" value={pct(m.accuracy)} sub="closed alerts graded against the ground truth" /><K label="Detection coverage" value={`${libRules + promoted} rules`} sub={`${libRules} in the library · ${promoted} promoted by learners`} /></div>
      <h3>Per alert type</h3><div class="tw"><table class="t"><tr><th>Type</th><th class="n">Alerts</th><th class="n">Closed TP</th><th class="n">Closed FP</th><th class="n">FP share of closed</th></tr>{Object.entries(m.byType).sort((a, b) => b[1].n - a[1].n).map(([t, x]) => <tr><td><button type="button" class="lnk" onClick={() => setDrill({ title: `${t} alerts`, keys: x.keys })}>{t}</button></td><td class="n">{x.n}</td><td class="n">{x.tp}</td><td class="n">{x.fp}</td><td class="n">{x.tp + x.fp ? pct(x.fp / (x.tp + x.fp)) : "—"}</td></tr>)}</table></div>
      <h3>Analyst performance</h3>{Object.keys(m.byAnalyst).length ? <div class="tw"><table class="t"><tr><th>Analyst</th><th class="n">Closed</th><th class="n">Accuracy</th><th class="n">Median time to close</th></tr>{Object.entries(m.byAnalyst).map(([a, x]) => <tr><td>{a}</td><td class="n">{x.closed}</td><td class="n">{x.graded ? pct(x.correct / x.graded) : "—"}</td><td class="n">{fmtMin(x.mttr.length ? [...x.mttr].sort((p, q) => p - q)[Math.floor(x.mttr.length / 2)] : null)}</td></tr>)}</table></div> : <p class="mut">No alerts closed yet in this range. Close alerts in the analyst view or the live wall; each learner name (Study Center profile) appears here.</p>}</>}
    {view === "executive" && <>
      <div class="kpis"><K label="Incidents (closed as TP)" value={m.closed.filter(k => /^TP/.test(st.closed.get(k)!.verdict ?? "")).length} keys={m.closed.filter(k => /^TP/.test(st.closed.get(k)!.verdict ?? ""))} title="Confirmed incidents" />
        <K label="EDR healthy" value={pct(agentable.filter(h => h.edr === "healthy").length / (agentable.length || 1))} sub={`${agentable.filter(h => h.edr !== "healthy").length} devices need attention`} />
        <K label="Patched (current)" value={pct(patchable.filter(h => h.patch === "current").length / (patchable.length || 1))} sub={`${hosts.reduce((n, h) => n + h.findings.filter((x: any) => x.kev).length, 0)} open KEV findings`} />
        <K label="Isolated now" value={st.isolated.size} sub="by learners in the EDR console" /><K label="Blocked indicators" value={st.blocked.size} sub="firewall, proxy, mail" /></div>
      <h3>Top risks and the alerts touching them</h3><div class="tw"><table class="t"><tr><th>Risk</th><th class="n">L×I</th><th class="n">Alerts in range</th><th>Treatment</th></tr>{soc.risks.map((r: any) => { const ks = sel.filter(a => r.assets.some((x: string) => [...a.hosts, ...a.users].some(h => soc.hostService?.[h] === x))).map(a => a.k); return <tr><td><a href={`${root}entity/risk/${r.id}.html`}>{r.title}</a></td><td class="n">{r.likelihood * r.impact}</td><td class="n">{ks.length ? <button type="button" class="lnk" onClick={() => setDrill({ title: r.title, keys: ks })}>{ks.length}</button> : 0}</td><td class="mut">{r.treatment}</td></tr>; })}</table></div>
      <h3>Alerts per day</h3><div class="bars">{days.filter(d => (!f.from || d >= f.from) && (!f.to || d <= f.to)).map(d => { const ks = sel.filter(a => a.t.startsWith(d)).map(a => a.k); return ks.length ? <button type="button" class="barcol" title={`${d}: ${ks.length}`} onClick={() => setDrill({ title: `Alerts on ${d}`, keys: ks })}><i style={`height:${Math.min(100, 6 * ks.length)}px`} /><span>{d.slice(5)}</span></button> : null; })}</div></>}
    {view === "wall" && <Wall soc={soc} root={root} />}
    {drill && <><p><button class="btn" type="button" onClick={() => setDrill(null)}>← Back to the dashboard</button></p><AlertTable soc={soc} root={root} keys={drill.keys} clock={clock} title={drill.title} /></>}
  </div>;
}

/** live wall: replays one scenario on the simulated clock (×60), alerts appear when their time comes */
function Wall({ soc, root }: { soc: Soc; root: string }) {
  const [sc, setSc] = useState(soc.scenarios[0].id);
  const [speed, setSpeed] = useState(60);
  const [t0] = useState(() => Date.now());
  const [now, setNow] = useState(Date.now());
  const [base, setBase] = useState<{ real: number; sim: number }>(() => ({ real: Date.now(), sim: Date.parse(soc.scenarios[0].start) - 5 * 6e4 }));
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(i); }, [t0]);
  const sim = base.sim + (now - base.real) * speed;
  const { acts } = useActions();
  const list = (soc.alerts as Alert[]).filter(a => a.sc === sc);
  const m = metrics(list, acts, sim, soc.alertSla);
  return <div class="wall">
    <div class="filters"><select aria-label="Scenario to replay" value={sc} onChange={e => { const v = (e.target as HTMLSelectElement).value; setSc(v); setBase({ real: Date.now(), sim: Date.parse(soc.scenarios.find((s: any) => s.id === v).start) - 5 * 6e4 }); }}>{soc.scenarios.map((s: any) => <option value={s.id}>{s.id} {s.title}</option>)}</select>
      <label>Speed <select value={String(speed)} onChange={e => { setBase({ real: Date.now(), sim }); setSpeed(Number((e.target as HTMLSelectElement).value)); }}>{[1, 10, 60, 300].map(x => <option value={x}>×{x}</option>)}</select></label>
      <b class="clock" aria-live="off">{new Date(sim).toISOString().slice(11, 19)} UTC</b><span class="mut">{new Date(sim).toISOString().slice(0, 10)} · company clock replay</span></div>
    <div class="kpis"><div class="kpi"><b>{m.released.length}/{list.length}</b>released</div><div class="kpi"><b class={m.breached.length ? "bad" : ""}>{m.breached.length}</b>past SLA</div><div class="kpi"><b>{m.open.length}</b>open</div><div class="kpi"><b>{m.closed.length}</b>closed</div></div>
    <AlertTable soc={soc} root={root} keys={m.released} clock={sim} title="Released alerts" />
  </div>;
}

/* ---------------------------------------------------------------- estates helpers (lazy) */
function useEstates(root: string): Est {
  const [e, setE] = useState<Est>(null);
  useEffect(() => { const w = window as any; if (w.CDA_DET_DATA) return setE(w.CDA_DET_DATA); const s = document.createElement("script"); s.src = root + "assets/data/detection-estates.js"; s.onload = () => setE(w.CDA_DET_DATA); document.head.appendChild(s); }, []);
  return e;
}
function rowsOf(est: Est, table: string): { ref: string; r: Record<string, any> }[] {
  if (!est) return [];
  const out: { ref: string; r: Record<string, any> }[] = [];
  for (const [o, e] of [...est.scenarios.map(s => [s.id, s.estate] as const), ["LAB", est.lab] as const]) { const tb = e.tables[table]; if (tb) tb.rows.forEach((raw: unknown[], i: number) => out.push({ ref: `${o}:${table}:${i}`, r: decodeRow(tb, raw) as Record<string, any> })); }
  return out;
}
const rowOf = (est: Est, ref: string) => { const [o, t, n] = ref.split(":"); const e = o === "LAB" ? est?.lab : est?.scenarios.find(s => s.id === o)?.estate; const tb = e?.tables[t]; return tb?.rows[Number(n)] ? decodeRow(tb, tb.rows[Number(n)]) as Record<string, any> : null; };
const Loading = () => <p class="mut">Loading the log estates…</p>;
const Top = ({ title, rows, k, onPick, n = 10 }: { title: string; rows: Record<string, any>[]; k: string; onPick?: (v: string) => void; n?: number }) => {
  const c = new Map<string, number>(); for (const r of rows) { const v = String(r[k] ?? ""); if (v) c.set(v, (c.get(v) ?? 0) + 1); }
  const top = [...c].sort((a, b) => b[1] - a[1]).slice(0, n), max = top[0]?.[1] ?? 1;
  return <section class="card"><h3>{title}</h3>{top.map(([v, x]) => <div class="toprow">{onPick ? <button type="button" class="lnk" onClick={() => onPick(v)}>{v}</button> : <span>{v}</span>}<span class="bar"><i style={`width:${(100 * x) / max}%`} /></span><span class="n">{x}</span></div>)}</section>;
};

/* ---------------------------------------------------------------- EDR */
export function Edr({ soc, root }: { soc: Soc; root: string }) {
  const est = useEstates(root);
  const { st, add } = useActions();
  const [id, setId] = useState(location.hash.slice(1));
  const [q, setQ] = useState(""); const [fe, setFe] = useState("");
  useEffect(() => { const h = () => setId(location.hash.slice(1)); addEventListener("hashchange", h); return () => removeEventListener("hashchange", h); }, []);
  const h = soc.hosts.find((x: any) => x.id === id);
  if (!h) { const list = soc.hosts.filter((x: any) => (!fe || x.edr === fe) && (!q || `${x.name} ${x.ip} ${x.os} ${x.cls}`.toLowerCase().includes(q.toLowerCase())));
    const by: Record<string, number> = {}; for (const x of soc.hosts) by[x.edr] = (by[x.edr] ?? 0) + 1;
    return <div><div class="kpis">{Object.entries(by).map(([k, v]) => <button type="button" class="kpi kbtn" onClick={() => setFe(k)}><b>{v}</b>{k}</button>)}<div class="kpi"><b>{st.isolated.size}</b>isolated by learners</div></div>
      <div class="filters"><input type="search" aria-label="Search devices" placeholder="Name, IP, OS" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /><select aria-label="Sensor health" value={fe} onChange={e => setFe((e.target as HTMLSelectElement).value)}><option value="">Any sensor state</option>{Object.keys(by).map(k => <option>{k}</option>)}</select><span class="mut">{list.length} devices</span></div>
      <div class="tw"><table class="t" id="device-table"><tr><th>Device</th><th>OS</th><th>Sensor</th><th>Patch</th><th class="n">Vulns</th><th class="n">Alerts</th><th class="n">Telemetry rows</th><th>State</th></tr>
        {list.slice(0, 400).map((x: any) => <tr data-row><td><a href={`#${x.id}`}>{x.name}</a><br /><span class="mut">{x.ip} · {x.cls}</span></td><td>{x.os}</td><td class={x.edr === "healthy" ? "ok" : x.edr === "not-supported" ? "mut" : "bad"}>{x.edr}</td><td>{x.patch}</td><td class="n">{x.findings.length}</td><td class="n">{soc.alerts.filter((a: Alert) => a.hosts.includes(x.id)).length}</td><td class="n">{x.rows}</td><td>{st.isolated.has(x.id) ? <b class="bad">isolated</b> : "connected"}</td></tr>)}</table></div></div>; }
  const rows = (soc.hostRows[h.id] ?? []).map((ref: string) => ({ ref, r: rowOf(est, ref) })).filter((x: any) => x.r).sort((a: any, b: any) => String(a.r.TimeGenerated).localeCompare(String(b.r.TimeGenerated)));
  const procs = rows.filter((x: any) => x.ref.includes(":Sysmon:") && String(x.r.EventID) === "1");
  const kids = new Map<string, any[]>(); for (const p of procs) { const k = String(p.r.ParentImage ?? "").toLowerCase(); (kids.get(k) ?? kids.set(k, []).get(k)!).push(p); }
  const roots = procs.filter((p: any) => !procs.some((x: any) => String(x.r.Image).toLowerCase() === String(p.r.ParentImage ?? "").toLowerCase()));
  const base = (s: string) => s.split("\\").pop();
  const Tree = ({ p, depth }: { p: any; depth: number }): any => depth > 6 ? null : <li><code>{base(String(p.r.Image))}</code> <span class="mut">{String(p.r.TimeGenerated).slice(11, 19)} · {String(p.r.User ?? "")}</span> <span class="mut cmd">{String(p.r.CommandLine ?? "").slice(0, 140)}</span>
    {" "}<button class="btn sm" type="button" onClick={() => add("kill", `${h.id}:${base(String(p.r.Image))}`, { ref: p.ref })}>Kill</button>
    {(kids.get(String(p.r.Image).toLowerCase()) ?? []).filter((c: any) => c !== p).length > 0 && <ul>{(kids.get(String(p.r.Image).toLowerCase()) ?? []).filter((c: any) => c !== p).slice(0, 12).map((c: any) => <Tree p={c} depth={depth + 1} />)}</ul>}</li>;
  const alerts = (soc.alerts as Alert[]).filter(a => a.hosts.includes(h.id));
  const iso = st.isolated.get(h.id);
  const resp = st.live.filter(a => a.target === h.id || a.target.startsWith(h.id + ":"));
  return <div>
    <p><a href="#">← All devices</a></p>
    <h2>{h.name} <span class="mut">{h.ip} · {h.os}</span> {iso ? <span class="vp v-malicious">isolated by {iso.by}</span> : <span class="vp v-clean">connected</span>}</h2>
    <div class="filters">{iso ? <button class="btn" type="button" onClick={() => add("release", h.id)}>Release from isolation</button> : <button class="btn pri" type="button" disabled={h.edr === "not-supported" || h.edr === "missing"} title={h.edr === "missing" ? "No sensor: isolate at the switch or firewall instead" : ""} onClick={() => { if (confirm(`Isolate ${h.name}? It keeps talking only to the EDR console.`)) add("isolate", h.id); }}>Isolate device</button>}
      <button class="btn" type="button" disabled={h.edr === "not-supported" || h.edr === "missing"} onClick={() => add("collect", h.id, { note: "investigation package: processes, connections, autoruns, event logs" })}>Collect investigation package</button>
      <a class="btn" href={`${root}entity/host/${h.id}.html`}>Asset page</a><span class="mut">sensor {h.edr}{h.agent ? ` · ${h.agent.replace(/^sw-/, "")}` : ""} · patch {h.patch}{h.patchLevel ? ` (${h.patchLevel})` : ""} · {h.criticality} criticality · {h.exposure}</span></div>
    {h.edr === "missing" && <p class="warn">No EDR sensor reports from this device: response actions are unavailable and the timeline below comes from other log sources only. This is a coverage gap (see the CMDB coverage matrix).</p>}
    <div class="cols"><section><h3>Detections ({alerts.length})</h3>{alerts.length ? <ul>{alerts.map(a => <li><a href={alertHref(root, a)}>{a.sc}#{a.id}</a> <span class={`c-${a.sev.toLowerCase()}`}>{a.sev}</span> {a.rule}</li>)}</ul> : <p class="mut">None.</p>}
      <h3>Software ({h.software.length})</h3><p>{h.software.map((s: string) => <a class="chip" href={`${root}entity/software/${s}.html`}>{s.replace(/^sw-/, "")}</a>)}</p>
      <h3>Vulnerabilities ({h.findings.length})</h3>{h.findings.length ? <ul>{h.findings.map((x: any) => <li><b>{x.cve}</b> {x.sev}{x.kev ? " · KEV" : ""} · due {x.due}</li>)}</ul> : <p class="mut">No open findings.</p>}
      <h3>Response log</h3>{resp.length ? <ul>{resp.map(a => <li>{new Date(a.t).toLocaleString()} · {a.by} · <b>{a.kind}</b> {a.target.replace(h.id + ":", "")}{a.note ? ` — ${a.note}` : ""}</li>)}</ul> : <p class="mut">No actions yet.</p>}</section>
      <section><h3>Process tree ({procs.length} process starts)</h3>{!est ? <Loading /> : procs.length ? <ul class="tree">{roots.slice(0, 40).map((p: any) => <Tree p={p} depth={0} />)}</ul> : <p class="mut">No Sysmon process events from this device.</p>}</section></div>
    <h3>Device timeline ({rows.length} events)</h3>{!est ? <Loading /> : <div class="tw"><table class="t" id="timeline"><tr><th>Time</th><th>Source</th><th>Event</th></tr>{rows.slice(-300).reverse().map((x: any) => { const t = x.ref.split(":")[1]; return <tr><td>{String(x.r.TimeGenerated).slice(0, 19)}</td><td>{t}{x.r.EventID ? ` ${x.r.EventID}` : ""}</td><td class="cmd">{Object.entries(x.r).filter(([k, v]) => v !== "" && v != null && !["TimeGenerated", "Computer", "EventID"].includes(k)).slice(0, 6).map(([k, v]) => `${k}=${v}`).join("  ")}</td></tr>; })}</table></div>}
  </div>;
}

/* ---------------------------------------------------------------- identity */
export function Identity({ soc, root }: { soc: Soc; root: string }) {
  const est = useEstates(root);
  const [tab, setTab] = useState("signins"); const [q, setQ] = useState(""); const [res, setRes] = useState(""); const [pick, setPick] = useState<{ p: string; r: string } | null>(null);
  const signins = useMemo(() => rowsOf(est, "SigninLogs"), [est]);
  const groups = useMemo(() => ({ breakglass: new Set<string>(soc.accounts.filter((a: any) => a.kind === "break-glass").map((a: any) => a.upn)), travel: new Set<string>(), privileged: new Set<string>(soc.accounts.filter((a: any) => a.privileged).map((a: any) => a.upn)) }), [soc]);
  const ca = soc.conditionalAccess as CaPolicy[];
  const caRes = useMemo(() => ca.map(p => { const c = { success: [] as string[], failure: [] as string[], notApplied: 0 }; for (const s of signins) { const r = evalCa(p, s.r, groups); if (r === "notApplied") c.notApplied++; else c[r].push(s.ref); } return { p, c }; }), [signins, ca, groups]);
  const risky = useMemo(() => { const by = new Map<string, { fail: number; risk: number; foreign: number; refs: string[] }>(); for (const s of signins) { const u = String(s.r.UserPrincipalName ?? "").toLowerCase(); if (!u) continue; const x = by.get(u) ?? { fail: 0, risk: 0, foreign: 0, refs: [] }; if (String(s.r.ResultType) !== "0") x.fail++; if (/high|medium/.test(String(s.r.RiskLevel))) x.risk++; if (String(s.r.ResultType) === "0" && s.r.Location && s.r.Location !== "EG") x.foreign++; x.refs.push(s.ref); by.set(u, x); }
    return [...by].map(([u, x]) => ({ u, ...x, score: x.risk * 3 + Math.min(10, x.fail) + x.foreign * 2 })).filter(x => x.score >= 5).sort((a, b) => b.score - a.score); }, [signins]);
  const shown = signins.filter(s => (!q || JSON.stringify(s.r).toLowerCase().includes(q.toLowerCase())) && (!res || (res === "fail" ? String(s.r.ResultType) !== "0" : String(s.r.ResultType) === "0")) && (!pick || (caRes.find(x => x.p.id === pick.p)?.c as any)[pick.r]?.includes(s.ref)));
  const mfaDist: Record<string, number> = {}; for (const a of soc.accounts) mfaDist[a.mfa ?? "none"] = (mfaDist[a.mfa ?? "none"] ?? 0) + 1;
  return <div>
    <div class="cn" role="tablist">{[["signins", "Sign-in logs"], ["risky", "Risky users"], ["ca", "Conditional access"], ["roles", "Roles & privileged accounts"], ["apps", "App consents"], ["mfa", "MFA registration"]].map(([v, l]) => <button type="button" role="tab" aria-selected={tab === v} class={tab === v ? "on" : ""} onClick={() => setTab(v)}>{l}</button>)}</div>
    {!est ? <Loading /> : <>
      {tab === "signins" && <><div class="filters"><input type="search" aria-label="Filter sign-ins" placeholder="User, IP, app, country…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /><select aria-label="Result" value={res} onChange={e => setRes((e.target as HTMLSelectElement).value)}><option value="">Success and failure</option><option value="ok">Success</option><option value="fail">Failure</option></select>{pick && <button class="btn" type="button" onClick={() => setPick(null)}>Clear policy filter ({pick.p} {pick.r})</button>}<span class="mut">{shown.length} of {signins.length}</span></div>
        <h2 class="sr-only">Top values</h2><div class="grid3"><Top title="Applications" rows={shown.map(s => s.r)} k="AppDisplayName" onPick={setQ} /><Top title="Countries" rows={shown.map(s => s.r)} k="Location" onPick={setQ} /><Top title="Failure codes" rows={shown.filter(s => String(s.r.ResultType) !== "0").map(s => s.r)} k="ResultType" onPick={setQ} /></div>
        <div class="tw"><table class="t" id="signin-table"><tr><th>Time</th><th>User</th><th>App</th><th>IP / country</th><th>Result</th><th>Auth</th><th>Device</th><th>Risk</th></tr>{shown.slice(0, 200).map(s => <tr><td>{String(s.r.TimeGenerated).slice(0, 19)}</td><td>{s.r.UserPrincipalName}</td><td>{s.r.AppDisplayName}</td><td>{s.r.IPAddress} · {s.r.Location}</td><td class={String(s.r.ResultType) === "0" ? "ok" : "bad"}>{String(s.r.ResultType)}{s.r.ResultDescription ? ` ${s.r.ResultDescription}` : ""}</td><td>{String(s.r.AuthenticationRequirement ?? "")}{s.r.MfaMethod && !/undefined|null/.test(String(s.r.MfaMethod)) ? ` · ${s.r.MfaMethod}` : ""}</td><td>{s.r.DeviceOS} {String(s.r.IsCompliant) === "true" ? "· compliant" : ""}</td><td class={/high/.test(String(s.r.RiskLevel)) ? "bad" : /medium/.test(String(s.r.RiskLevel)) ? "warn" : ""}>{s.r.RiskLevel}</td></tr>)}</table></div></>}
      {tab === "risky" && <><p>Computed from the sign-in logs: risky sign-ins ×3, failures (up to 10) and successful sign-ins from outside Egypt ×2. Users scoring 5 or more are listed.</p><div class="tw"><table class="t" id="risky-table"><tr><th>User</th><th class="n">Score</th><th class="n">Risky sign-ins</th><th class="n">Failures</th><th class="n">Foreign successes</th><th></th></tr>{risky.map(x => <tr><td>{x.u}</td><td class="n"><b>{x.score}</b></td><td class="n">{x.risk}</td><td class="n">{x.fail}</td><td class="n">{x.foreign}</td><td><button class="btn" type="button" onClick={() => { setQ(x.u); setTab("signins"); }}>Sign-ins</button></td></tr>)}</table></div></>}
      {tab === "ca" && <><p>Each policy is evaluated against all {signins.length} sign-ins. <b>Report-only</b> policies show what would have happened if they were enabled — the safe way to test a policy before turning it on. Break-glass accounts are excluded from every policy that allows exclusions.</p>
        <div class="tw"><table class="t" id="ca-table"><tr><th>Policy</th><th>State</th><th>Grant</th><th class="n">Success</th><th class="n">Failure</th><th class="n">Not applied</th></tr>{caRes.map(({ p, c }) => <tr><td>{p.name}{(p as any).cmdb && <> · <a class="mut" href={`${root}entity/identity/${(p as any).cmdb}.html`}>CMDB</a></>}</td><td>{p.state}</td><td>{p.grant}</td>
          <td class="n">{c.success.length ? <button class="lnk" type="button" onClick={() => { setPick({ p: p.id, r: "success" }); setTab("signins"); }}>{c.success.length}</button> : 0}</td><td class={`n ${c.failure.length ? "bad" : ""}`}>{c.failure.length ? <button class="lnk" type="button" onClick={() => { setPick({ p: p.id, r: "failure" }); setTab("signins"); }}>{c.failure.length}</button> : 0}</td><td class="n">{c.notApplied}</td></tr>)}</table></div>
        <p class="mut">Simplified Entra-style semantics: a policy applies when the user, the app and all of its conditions match (or any, where the policy says so); <code>mfa</code> is met when the sign-in completed MFA. Failures of an <i>enabled</i> policy that still show a successful sign-in in the log are worth a look — the log may predate the policy.</p></>}
      {tab === "roles" && <><div class="tw"><table class="t"><tr><th>Role / object</th><th>Kind</th><th>Owner</th></tr>{soc.identity.filter((i: any) => /role|PAM/.test(i.kind)).map((i: any) => <tr><td><a href={`${root}entity/identity/${i.id}.html`}>{i.name}</a></td><td>{i.kind}</td><td>{i.owner}</td></tr>)}</table></div>
        <h3>Privileged accounts ({soc.accounts.filter((a: any) => a.privileged).length})</h3><div class="tw"><table class="t"><tr><th>Account</th><th>Kind</th><th>MFA</th><th>Groups</th></tr>{soc.accounts.filter((a: any) => a.privileged).map((a: any) => <tr><td><a href={`${root}entity/account/${a.id}.html`}>{a.sam}</a></td><td>{a.kind}</td><td class={!a.mfa || /none|sms/i.test(a.mfa) ? "bad" : ""}>{a.mfa ?? "none"}</td><td>{a.groups.join(", ")}</td></tr>)}</table></div></>}
      {tab === "apps" && <div class="tw"><table class="t"><tr><th>App</th><th>Scopes</th><th>Consented by</th><th>Risk</th><th>Status</th></tr>{soc.oauthGrants.map((g: any) => <tr><td><a href={`${root}entity/saas/${g.app}.html`}>{g.app.replace(/^saas-/, "")}</a></td><td>{g.scopes.join(", ")}</td><td>{g.consentedBy}</td><td class={g.risk === "high" ? "bad" : ""}>{g.risk}</td><td>{g.status}</td></tr>)}</table></div>}
      {tab === "mfa" && <><div class="kpis">{Object.entries(mfaDist).sort((a, b) => b[1] - a[1]).map(([k, v]) => <div class="kpi"><b>{v}</b>{k}</div>)}</div><p class="mut">Accounts by registered MFA method ({soc.accounts.length} accounts). Push without number matching is open to MFA fatigue; SMS is the weakest; service accounts should not sign in interactively at all.</p></>}
    </>}
  </div>;
}

/* ---------------------------------------------------------------- network: firewall, proxy, DNS, WAF */
const ATTACK_URI = /(\.\.\/|%2e%2e|union\s+select|'\s*or\s*'1|<script|\/etc\/passwd|cmd\.exe|\$\{jndi:|wp-login|\.env\b|phpmyadmin)/i;
export function Network({ soc, root }: { soc: Soc; root: string }) {
  const est = useEstates(root);
  const { st, add } = useActions();
  const [tab, setTab] = useState("firewall"); const [q, setQ] = useState("");
  const fw = useMemo(() => rowsOf(est, "Firewall"), [est]), px = useMemo(() => rowsOf(est, "Proxy"), [est]), dns = useMemo(() => rowsOf(est, "DNS"), [est]), web = useMemo(() => rowsOf(est, "WebAccess"), [est]);
  const flt = <T extends { r: any }>(xs: T[]): T[] => xs.filter(x => !q || JSON.stringify(x.r).toLowerCase().includes(q.toLowerCase()));
  const blockedHit = (v: string) => st.blocked.has(String(v ?? "").toLowerCase());
  const Block = ({ v, kind }: { v: string; kind: "block-ip" | "block-domain" }) => blockedHit(v) ? <button class="btn sm" type="button" onClick={() => add("unblock", v)}>Unblock</button> : <button class="btn sm" type="button" onClick={() => add(kind, v)}>Block</button>;
  return <div>
    <div class="cn" role="tablist">{[["firewall", "Firewall"], ["proxy", "Web proxy"], ["dns", "DNS"], ["waf", "WAF"], ["blocks", `Blocklist (${st.blocked.size})`]].map(([v, l]) => <button type="button" role="tab" aria-selected={tab === v} class={tab === v ? "on" : ""} onClick={() => setTab(v)}>{l}</button>)}</div>
    <div class="filters"><input type="search" aria-label="Filter network logs" placeholder="IP, domain, host, rule…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /></div>
    {!est ? <Loading /> : <>
      {tab === "firewall" && <><div class="tw"><table class="t" id="fw-rules"><tr><th>Rule</th><th>Action</th><th>From → to</th><th class="n">Hits in logs</th></tr>{soc.firewallRules.map((r: any) => <tr><td>{r.name ?? r.id}</td><td>{r.action}</td><td class="mut">{[r.src, r.dst ?? r.dest, r.port ?? r.service].filter(Boolean).join(" → ")}</td><td class="n">{fw.filter(x => x.r.rule === (r.name ?? r.id)).length}</td></tr>)}</table></div>
        <div class="grid3"><Top title="Top destinations" rows={flt(fw).map(x => x.r)} k="dest_ip" onPick={setQ} /><Top title="Denied destinations" rows={flt(fw).filter(x => /deny|drop|block/i.test(String(x.r.action))).map(x => x.r)} k="dest_ip" onPick={setQ} /><Top title="Destination ports" rows={flt(fw).map(x => x.r)} k="dest_port" onPick={setQ} /></div>
        <LogTable rows={flt(fw)} cols={["TimeGenerated", "src_ip", "dest_ip", "dest_port", "proto", "action", "rule"]} act={r => <Block v={r.dest_ip} kind="block-ip" />} hit={r => blockedHit(r.dest_ip)} /></>}
      {tab === "proxy" && <><div class="grid3"><Top title="Categories" rows={flt(px).map(x => x.r)} k="category" onPick={setQ} /><Top title="Domains" rows={flt(px).map(x => x.r)} k="domain" onPick={setQ} /><Top title="User agents" rows={flt(px).map(x => x.r)} k="user_agent" onPick={setQ} /></div>
        <LogTable rows={flt(px)} cols={["TimeGenerated", "user", "src_ip", "method", "url", "status", "action", "category"]} act={r => <Block v={r.domain} kind="block-domain" />} hit={r => blockedHit(r.domain)} /></>}
      {tab === "dns" && <><div class="kpis"><div class="kpi"><b>{dns.length}</b>queries</div><div class="kpi"><b>{dns.filter(x => /NXDOMAIN/i.test(String(x.r.rcode))).length}</b>NXDOMAIN</div><button type="button" class="kpi kbtn" onClick={() => setQ("long:")}><b>{dns.filter(x => String(x.r.query).split(".")[0].length > 30).length}</b>long labels (&gt;30 chars) — tunnelling?</button></div>
        <div class="grid3"><Top title="Queried domains" rows={flt(dns).map(x => x.r)} k="query" onPick={setQ} /><Top title="Clients" rows={flt(dns).map(x => x.r)} k="host" onPick={setQ} /><Top title="Record types" rows={flt(dns).map(x => x.r)} k="qtype" onPick={setQ} /></div>
        <LogTable rows={q === "long:" ? dns.filter(x => String(x.r.query).split(".")[0].length > 30) : flt(dns)} cols={["TimeGenerated", "host", "src_ip", "query", "qtype", "answer", "rcode"]} act={r => <Block v={String(r.query).split(".").slice(-2).join(".")} kind="block-domain" />} hit={r => blockedHit(String(r.query).split(".").slice(-2).join("."))} /></>}
      {tab === "waf" && <><p>The WAF profile flags requests whose URI matches common attack patterns (traversal, SQL injection, script injection, JNDI, sensitive files). Blocking the client IP adds it to the shared blocklist.</p>
        <div class="kpis"><div class="kpi"><b>{web.length}</b>requests</div><div class="kpi"><b class="bad">{web.filter(x => ATTACK_URI.test(String(x.r.uri))).length}</b>matched an attack pattern</div><div class="kpi"><b>{web.filter(x => /^5/.test(String(x.r.status))).length}</b>server errors</div></div>
        <LogTable rows={flt(web).filter(x => !q ? ATTACK_URI.test(String(x.r.uri)) : true)} cols={["TimeGenerated", "Computer", "clientip", "method", "uri", "status", "useragent"]} act={r => <Block v={r.clientip} kind="block-ip" />} hit={r => blockedHit(r.clientip)} /></>}
      {tab === "blocks" && <BlockList soc={soc} est={est} />}
    </>}
  </div>;
}
function LogTable({ rows, cols, act, hit }: { rows: { ref: string; r: any }[]; cols: string[]; act?: (r: any) => any; hit?: (r: any) => boolean }) {
  return <div class="tw"><table class="t log"><tr>{cols.map(c => <th>{c}</th>)}{act && <th><span class="sr-only">Actions</span></th>}</tr>{rows.slice(0, 200).map(x => <tr class={hit?.(x.r) ? "blocked" : ""}>{cols.map(c => <td>{String(x.r[c] ?? "")}</td>)}{act && <td>{act(x.r)}</td>}</tr>)}</table>{rows.length > 200 && <p class="mut">Showing 200 of {rows.length}; narrow the filter.</p>}</div>;
}
/** what the learner blocked, and the rows it would have stopped (proof the block is on the right value) */
function BlockList({ est }: { soc: Soc; est: Est }) {
  const { st, add } = useActions();
  const tabs: [string, string[]][] = [["Firewall", ["dest_ip", "src_ip"]], ["Proxy", ["domain", "src_ip"]], ["DNS", ["query"]], ["EmailEvents", ["SenderFromAddress", "SenderFromDomain"]], ["WebAccess", ["clientip"]]];
  const all = tabs.map(([t, ks]) => [t, ks, rowsOf(est, t)] as const);
  return st.blocked.size ? <div class="tw"><table class="t" id="block-table"><tr><th>Value</th><th>Kind</th><th>By</th><th class="n">Log rows it matches</th><th></th></tr>{[...st.blocked].map(([v, a]) => { const n = all.reduce((s, [, ks, rows]) => s + rows.filter(x => ks.some(k => String(x.r[k] ?? "").toLowerCase() === v || String(x.r[k] ?? "").toLowerCase().endsWith("." + v))).length, 0);
    return <tr><td><code>{v}</code></td><td>{a.kind}</td><td>{a.by}</td><td class={`n ${n ? "" : "warn"}`}>{n}{!n && " — matches nothing: check the value"}</td><td><button class="btn sm" type="button" onClick={() => add("unblock", v)}>Unblock</button></td></tr>; })}</table></div> : <p class="mut">Nothing blocked yet. Block IPs and domains from the firewall, proxy, DNS and WAF views, or senders in the email console.</p>;
}

/* ---------------------------------------------------------------- email gateway */
export function Email({ soc, root }: { soc: Soc; root: string }) {
  const est = useEstates(root);
  const { st, add } = useActions();
  const [q, setQ] = useState(""); const [only, setOnly] = useState("");
  const mail = useMemo(() => rowsOf(est, "EmailEvents"), [est]);
  const isThreat = (r: any) => !!r.ThreatTypes && !/^(none|)$/i.test(String(r.ThreatTypes)), isQuar = (r: any) => /quarant|junk|block/i.test(`${r.DeliveryAction} ${r.DeliveryLocation}`), isFail = (r: any) => [r.SPF, r.DKIM, r.DMARC].some(v => /fail/i.test(String(v)));
  const shown = mail.filter(x => (!q || JSON.stringify(x.r).toLowerCase().includes(q.toLowerCase())) && (!only || (only === "fail" ? isFail(x.r) : only === "threat" ? isThreat(x.r) : isQuar(x.r))));
  const rate = (k: string) => { const xs = mail.filter(x => x.r[k]); return xs.length ? `${Math.round(100 * xs.filter(x => /pass/i.test(String(x.r[k]))).length / xs.length)}%` : "—"; };
  return !est ? <Loading /> : <div>
    <div class="kpis"><div class="kpi"><b>{mail.length}</b>messages</div><div class="kpi"><b>{rate("SPF")}</b>SPF pass</div><div class="kpi"><b>{rate("DKIM")}</b>DKIM pass</div><div class="kpi"><b>{rate("DMARC")}</b>DMARC pass</div>
      <button type="button" class="kpi kbtn" onClick={() => setOnly("threat")}><b>{mail.filter(x => x.r.ThreatTypes && !/^(none|)$/i.test(String(x.r.ThreatTypes))).length}</b>with a threat verdict</button><button type="button" class="kpi kbtn" onClick={() => setOnly("quar")}><b>{mail.filter(x => /quarant|junk|block/i.test(`${x.r.DeliveryAction} ${x.r.DeliveryLocation}`)).length}</b>quarantined / blocked</button></div>
    <div class="filters"><input type="search" aria-label="Message trace" placeholder="Sender, recipient, subject, URL, hash…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /><select aria-label="Show" value={only} onChange={e => setOnly((e.target as HTMLSelectElement).value)}><option value="">All messages</option><option value="fail">Authentication failures</option><option value="threat">Threat verdict</option><option value="quar">Quarantined / blocked</option></select><span class="mut">{shown.length} messages</span></div>
    <div class="grid3"><Top title="Sender domains" rows={shown.map(x => x.r)} k="SenderFromDomain" onPick={setQ} /><Top title="Subjects" rows={shown.map(x => x.r)} k="Subject" onPick={setQ} n={8} /><Top title="Attachments" rows={shown.map(x => x.r)} k="AttachmentName" onPick={setQ} n={8} /></div>
    <LogTable rows={shown} cols={["TimeGenerated", "SenderFromAddress", "RecipientEmailAddress", "Subject", "AttachmentName", "Url", "SPF", "DKIM", "DMARC", "DeliveryAction", "ThreatTypes"]}
      act={r => st.blocked.has(String(r.SenderFromAddress).toLowerCase()) ? <button class="btn sm" type="button" onClick={() => add("unblock", r.SenderFromAddress)}>Unblock</button> : <button class="btn sm" type="button" onClick={() => add("block-sender", r.SenderFromAddress)}>Block sender</button>} hit={r => st.blocked.has(String(r.SenderFromAddress).toLowerCase())} />
  </div>;
}

/* ---------------------------------------------------------------- ITSM */
export function Itsm({ soc, root }: { soc: Soc; root: string }) {
  const { acts, add } = useActions();
  const [tab, setTab] = useState("incidents");
  const incidents = acts.filter(a => a.kind === "incident");
  const byK = new Map<string, Alert>(soc.alerts.map((a: Alert) => [a.k, a]));
  const tps = [...reduce(acts).closed].filter(([, a]) => /^TP/.test(a.verdict ?? "")).map(([k]) => k).filter(k => !incidents.some(i => i.ref === k));
  return <div>
    <div class="cn" role="tablist">{[["incidents", `Incidents (${incidents.length})`], ["changes", `Changes (${soc.changes.length})`], ["problems", `Problems (${soc.risks.length})`], ["requests", `HR & requests (${soc.hrEvents.length})`]].map(([v, l]) => <button type="button" role="tab" aria-selected={tab === v} class={tab === v ? "on" : ""} onClick={() => setTab(v)}>{l}</button>)}</div>
    {tab === "incidents" && <>{tps.length > 0 && <p class="warn">{tps.length} alert(s) you closed as true positive have no incident yet: {tps.slice(0, 6).map(k => <button class="btn sm" type="button" onClick={() => add("incident", `INC-${String(9000 + incidents.length + 1)}`, { ref: k, note: byK.get(k)?.rule })}>Raise INC for {k}</button>)}</p>}
      {incidents.length ? <div class="tw"><table class="t" id="inc-table"><tr><th>Ticket</th><th>From alert</th><th>Summary</th><th>Raised by</th><th>When</th></tr>{incidents.map(i => { const a = byK.get(i.ref ?? ""); return <tr><td><b>{i.target}</b></td><td>{a ? <a href={alertHref(root, a)}>{a.k}</a> : i.ref}</td><td>{i.note}</td><td>{i.by}</td><td>{new Date(i.t).toLocaleString()}</td></tr>; })}</table></div> : <p class="mut">No incidents raised yet. Close an alert as TP in the dashboards, then raise its incident here.</p>}</>}
    {tab === "changes" && <><p>Approved change windows explain many benign alerts: check here before escalating an admin action. Each change links the records it explains.</p><div class="tw"><table class="t"><tr><th>Change</th><th>Status</th><th>Risk</th><th>Requester → approver</th><th>Explains</th></tr>{soc.changes.map((c: any) => <tr><td><a href={`${root}entity/change/${c.id}.html`}>{c.ticket}</a> {c.summary.slice(0, 110)}</td><td>{c.status}</td><td>{c.risk ?? ""}</td><td><a href={`${root}entity/person/${c.requester}.html`}>{soc.labels[c.requester] ?? c.requester}</a> → <a href={`${root}entity/person/${c.approver}.html`}>{soc.labels[c.approver] ?? c.approver}</a></td><td>{c.records.map((r: string) => <a class="chip" href={`${root}entity/${r.startsWith("case-") ? "case" : "alert"}/${r}.html`}>{r.replace(/^(case|alert)-/, "")}</a>)}</td></tr>)}</table></div></>}
    {tab === "problems" && <><p>Problems are the recurring causes behind incidents; here they are the company's top risks with their treatment plans.</p><div class="tw"><table class="t"><tr><th>Problem / risk</th><th>Owner</th><th class="n">L×I</th><th>Treatment</th></tr>{soc.risks.map((r: any) => <tr><td><a href={`${root}entity/risk/${r.id}.html`}>{r.title}</a></td><td>{soc.labels[r.owner] ?? r.owner}</td><td class="n">{r.likelihood * r.impact}</td><td>{r.treatment}</td></tr>)}</table></div></>}
    {tab === "requests" && <div class="tw"><table class="t"><tr><th>Ticket</th><th>Type</th><th>Summary</th><th>Records</th></tr>{soc.hrEvents.map((h: any) => <tr><td><a href={`${root}entity/hr-event/${h.id}.html`}>{h.ticket}</a></td><td>{h.type}</td><td>{h.summary}</td><td>{(h.records ?? []).map((r: string) => <span class="chip">{r}</span>)}</td></tr>)}</table></div>}
  </div>;
}

/* ---------------------------------------------------------------- SOAR */
const DESTRUCTIVE = /isolat|block|disable|reset|revoke|quarantin|delete|kill|contain/i;
export function Soar({ soc, root }: { soc: Soc; root: string }) {
  const { acts, st, add } = useActions();
  const [k, setK] = useState(location.hash.slice(1) || soc.alerts[0].k);
  const a = (soc.alerts as Alert[]).find(x => x.k === k) ?? soc.alerts[0];
  const pbi = playbookIndex(`${a.rule} ${a.type}`, a.type), pb = soc.playbooks[pbi] as [string, string[]];
  const runs = acts.filter(x => x.kind === "playbook" && x.ref === a.k);
  const steps = acts.filter(x => x.kind === "approve" && x.ref === a.k);
  const target = a.hosts[0] ?? a.users[0] ?? a.iocs[0] ?? a.k;
  const sideEffect = (step: string): [ActionKind, string] | null => /isolat/i.test(step) && a.hosts[0] ? ["isolate", a.hosts[0]] : /block/i.test(step) && a.iocs[0] ? [/@/.test(soc.labels[a.iocs[0]] ?? "") ? "block-sender" : /^\d/.test(soc.labels[a.iocs[0]] ?? "") ? "block-ip" : "block-domain", (soc.labels[a.iocs[0]] ?? a.iocs[0]).split(" ")[0]] : null;
  return <div>
    <div class="filters"><label>Alert <select aria-label="Alert" value={a.k} onChange={e => { const v = (e.target as HTMLSelectElement).value; setK(v); history.replaceState(null, "", "#" + v); }}>{(soc.alerts as Alert[]).map(x => <option value={x.k}>{x.k} · {x.rule}</option>)}</select></label></div>
    <h2>Playbook: {pb[0]} <span class="mut">bound to “{a.type}” alerts</span></h2>
    <p>Automated steps run at once; steps that change something (isolate, block, disable, reset, revoke) wait at an <b>approval gate</b>. Every step is written to the audit log, and an approved containment action can be <b>rolled back</b>.</p>
    <ol class="pb">{pb[1].map((s, i) => { const done = steps.find(x => x.target === `${a.k}:${i}`), gate = DESTRUCTIVE.test(s), fx = sideEffect(s);
      return <li class={done ? "done" : ""}><span>{s}</span><div class="filters">{done ? <><span class="ok">✓ {gate ? "approved" : "run"} by {done.by}</span>{done.note && <span class="mut"> · {done.note}</span>}{done.fx && fx && st.live.some(x => x.id === done.fx) && <button class="btn sm" type="button" onClick={() => add("rollback", fx[1], { undoes: done.fx, ref: a.k })}>Roll back</button>}</>
        : <button class={`btn sm ${gate ? "pri" : ""}`} type="button" onClick={() => { const f = gate && fx ? add(fx[0], fx[1], { ref: a.k, note: `playbook ${pb[0]} step ${i + 1}` }) : null; add("approve", `${a.k}:${i}`, { ref: a.k, fx: f?.id, note: gate ? (fx ? `${fx[0]} ${fx[1]}` : "manual action confirmed") : "automated" }); }}>{gate ? "Approve" : "Run"}</button>}</div></li>; })}</ol>
    <div class="filters"><button class="btn" type="button" onClick={() => add("playbook", pb[0], { ref: a.k, note: `${steps.length}/${pb[1].length} steps` })}>Record run</button><span class="mut">Target entity: {soc.labels[target] ?? target}</span></div>
    <h3>Run history for {a.k}</h3>{runs.length ? <ul>{runs.map(r => <li>{new Date(r.t).toLocaleString()} · {r.by} · {r.target} · {r.note}</li>)}</ul> : <p class="mut">No recorded runs.</p>}
    <h3>Audit log (all consoles)</h3><div class="filters"><button class="btn" type="button" onClick={() => { const b = new Blob([JSON.stringify(acts, null, 1)], { type: "application/json" }); const l = document.createElement("a"); l.href = URL.createObjectURL(b); l.download = "soc-audit-log.json"; l.click(); }}>Export JSON</button><button class="btn" type="button" onClick={() => { if (confirm("Clear every action you took in the consoles (blocks, isolations, closures, playbook runs)?")) { localStorage.removeItem(ACTIONS_KEY); bus.forEach(f => f([])); } }}>Reset all actions</button></div>
    <div class="tw"><table class="t" id="audit-table"><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Context</th></tr>{[...acts].reverse().slice(0, 200).map(x => <tr class={st.undone.has(x.id) ? "mut" : ""}><td>{new Date(x.t).toLocaleString()}</td><td>{x.by}</td><td>{x.kind}{st.undone.has(x.id) ? " (rolled back)" : ""}</td><td>{x.target}</td><td>{[x.verdict, x.ref, x.note].filter(Boolean).join(" · ")}</td></tr>)}</table></div>
  </div>;
}
