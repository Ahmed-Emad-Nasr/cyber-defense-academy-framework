/** @jsxImportSource preact */
/**
 * Phase 8 — virtual machines and labs in the browser: a Windows analyst workstation and a Linux server built from a
 * host's real log rows, and terminal labs (purple-team, malware, email, PCAP). Notes, evidence and answers persist
 * per VM ("soc-vm"); findings export as Markdown; every VM has a reset.
 */
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { winModel, eventXml, ps, winTasks, type Row, type WinEvent } from "../lib/vm/windows.ts";
import { buildVfs, exec, HELP, type Shell } from "../lib/vm/linux.ts";
import { TERM } from "../lib/query-engine/index.ts";
import { decodeRow } from "../lib/logs/rows.ts";

const VM_KEY = "soc-vm";
type VmState = { notes: Record<string, string>; evidence: Record<string, string[]>; answers: Record<string, Record<number, string>>; hist: Record<string, string[]> };
const loadVm = (): VmState => { try { return { notes: {}, evidence: {}, answers: {}, hist: {}, ...JSON.parse(localStorage.getItem(VM_KEY) || "{}") }; } catch { return { notes: {}, evidence: {}, answers: {}, hist: {} }; } };
function useVm() { const [s, set] = useState<VmState>(loadVm); const upd = (f: (s: VmState) => VmState) => set(o => { const n = f(o); try { localStorage.setItem(VM_KEY, JSON.stringify(n)); } catch { /* off */ } return n; }); return [s, upd] as const; }
const me = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "analyst"; } catch { return "analyst"; } };
const dl = (name: string, text: string) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/markdown" })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 800); };

function useEstates(root: string) {
  const [e, setE] = useState<any>(null);
  useEffect(() => { const w = window as any; const go = () => setE(w.CDA_DET_DATA); if (w.CDA_DET_DATA) return go(); const s = document.createElement("script"); s.src = root + "assets/data/detection-estates.js"; s.onload = go; document.head.appendChild(s); }, []);
  return e;
}
const rowsFor = (est: any, refs: string[]): Row[] => refs.map(ref => { const [o, t, n] = ref.split(":"); const e = o === "LAB" ? est.lab : est.scenarios.find((s: any) => s.id === o)?.estate; const tb = e?.tables[t]; return tb?.rows[Number(n)] ? { ref, table: t, r: decodeRow(tb, tb.rows[Number(n)]) as Record<string, any> } : null; }).filter(Boolean) as Row[];

/* ---------------------------------------------------------------- shared side panel: tasks, notes, evidence */
function Side({ vmKey, tasks, title }: { vmKey: string; tasks: { q: string; a: string[]; hint: string }[]; title: string }) {
  const [s, upd] = useVm();
  const ans = s.answers[vmKey] ?? {}, ev = s.evidence[vmKey] ?? [];
  const ok = (i: number) => { const v = (ans[i] ?? "").trim().toLowerCase(); return !!v && tasks[i].a.some(x => v === x.toLowerCase() || (x.length > 3 && v.includes(x.toLowerCase()))); };
  const exportMd = () => dl(`${vmKey}-findings.md`, `# Findings — ${title}\n\nAnalyst: ${me()} · exported ${new Date().toISOString()}\n\n## Tasks\n${tasks.map((t, i) => `- ${ok(i) ? "[x]" : "[ ]"} ${t.q} — ${ans[i] ?? ""}`).join("\n")}\n\n## Evidence\n${ev.map(e => `- \`${e}\``).join("\n") || "- (none)"}\n\n## Notes\n${s.notes[vmKey] ?? ""}\n`);
  return <aside class="side">
    <h3>Tasks <span class="mut">{tasks.filter((_, i) => ok(i)).length}/{tasks.length}</span></h3>
    {tasks.map((t, i) => <div class="task"><label>{t.q}<input value={ans[i] ?? ""} onInput={e => upd(o => ({ ...o, answers: { ...o.answers, [vmKey]: { ...(o.answers[vmKey] ?? {}), [i]: (e.target as HTMLInputElement).value } } }))} aria-label={t.q} /></label>{ok(i) ? <span class="ok">✓ correct</span> : <details><summary class="mut">Hint</summary>{t.hint}</details>}</div>)}
    <h3>Evidence ({ev.length})</h3>{ev.length ? <ul class="ev">{ev.map((e, i) => <li><code>{e.slice(0, 160)}</code> <button class="btn sm" type="button" onClick={() => upd(o => ({ ...o, evidence: { ...o.evidence, [vmKey]: ev.filter((_, j) => j !== i) } }))}>×</button></li>)}</ul> : <p class="mut">Use “+ evidence” next to an event or output line.</p>}
    <h3>Notes</h3><textarea aria-label="Notes" value={s.notes[vmKey] ?? ""} onInput={e => upd(o => ({ ...o, notes: { ...o.notes, [vmKey]: (e.target as HTMLTextAreaElement).value } }))} rows={6} />
    <div class="filters"><button class="btn" type="button" onClick={exportMd}>Export findings (.md)</button><button class="btn" type="button" onClick={() => { if (confirm("Reset this VM: answers, evidence, notes and command history?")) upd(o => { const c = (r: Record<string, any>) => { const x = { ...r }; delete x[vmKey]; return x; }; return { notes: c(o.notes), evidence: c(o.evidence), answers: c(o.answers), hist: c(o.hist) }; }); }}>Reset VM</button></div>
  </aside>;
}
const addEv = (upd: ReturnType<typeof useVm>[1], key: string, text: string) => upd(o => ({ ...o, evidence: { ...o.evidence, [key]: [...(o.evidence[key] ?? []), text].slice(-100) } }));

/* ---------------------------------------------------------------- Windows workstation */
const APPS = [["events", "Event Viewer"], ["procs", "Process Explorer"], ["autoruns", "Autoruns"], ["services", "Services & tasks"], ["registry", "Registry Editor"], ["files", "File Explorer"], ["defender", "Defender"], ["browser", "Browser history"], ["ps", "PowerShell"], ["tools", "Hash · strings · PE"]];
export function WindowsVm({ soc, root }: { soc: any; root: string }) {
  const est = useEstates(root);
  const winHosts = useMemo(() => soc.hosts.filter((h: any) => (soc.hostRows[h.id] ?? []).some((r: string) => /:(Sysmon|SecurityEvent):/.test(r)) && !/^lnx/i.test(h.name)).sort((a: any, b: any) => (soc.hostRows[b.id]?.length ?? 0) - (soc.hostRows[a.id]?.length ?? 0)), [soc]);
  const [hid, setHid] = useState(location.hash.slice(1) || "host-ws-ops-02");
  const [app, setApp] = useState("events");
  const [, upd] = useVm();
  const h = winHosts.find((x: any) => x.id === hid) ?? winHosts[0];
  const m = useMemo(() => est ? winModel(h.name, rowsFor(est, soc.hostRows[h.id] ?? [])) : null, [est, h]);
  const vmKey = `win:${h.id}`;
  const user = (soc.labels[h.user] ?? "analyst").replace(/^.*·\s*/, "").split(" ")[0].toLowerCase();
  // proxy history: rows from the host's IP
  const browser = useMemo(() => { if (!est) return []; const out: any[] = []; for (const s of [...est.scenarios.map((x: any) => x.estate), est.lab]) { const tb = s.tables.Proxy; if (!tb) continue; for (const raw of tb.rows) { const r: any = decodeRow(tb, raw); if (r.src_ip === h.ip || String(r.host ?? "").toUpperCase() === h.name) out.push(r); } } return out.sort((a, b) => String(b.TimeGenerated).localeCompare(String(a.TimeGenerated))); }, [est, h]);
  return <div class="vmwrap">
    <div class="filters"><label>Workstation <select aria-label="Workstation" value={h.id} onChange={e => { const v = (e.target as HTMLSelectElement).value; setHid(v); history.replaceState(null, "", "#" + v); }}>{winHosts.map((x: any) => <option value={x.id}>{x.name} · {x.os} · {soc.hostRows[x.id]?.length ?? 0} events</option>)}</select></label><span class="mut">Forensic copy, read-only · logged on as corp\{user}</span></div>
    <div class="vmgrid"><div class="desk"><div class="taskbar" role="tablist">{APPS.map(([k, l]) => <button type="button" role="tab" aria-selected={app === k} class={app === k ? "on" : ""} onClick={() => setApp(k)}>{l}</button>)}</div>
      <div class="win" role="tabpanel">{!m ? <p class="mut">Booting the VM (loading the host's logs)…</p> : <>
        {app === "events" && <EventViewer m={m} onEv={t => addEv(upd, vmKey, t)} />}
        {app === "procs" && <Procs m={m} onEv={t => addEv(upd, vmKey, t)} />}
        {app === "autoruns" && <table class="t"><tr><th>Location</th><th>Entry</th><th>Image path</th><th>Created</th><th>By</th><th><span class="sr-only">Actions</span></th></tr>{m.autoruns.length ? m.autoruns.map(a => <tr class={/\\(Users\\Public|AppData|Temp|ProgramData)\\/i.test(a.image) ? "sus" : ""}><td>{a.where}</td><td class="cmd">{a.entry}</td><td class="cmd">{a.image}</td><td>{a.time.slice(0, 16)}</td><td>{a.by}</td><td><button class="btn sm" type="button" onClick={() => addEv(upd, vmKey, `Autorun ${a.where}: ${a.entry} → ${a.image}`)}>+ evidence</button></td></tr>) : <tr><td colSpan={6} class="mut">No persistence changes were logged on this host.</td></tr>}</table>}
        {app === "services" && <><h4>Services installed (7045)</h4><table class="t"><tr><th>Name</th><th>Binary</th><th>Account</th><th>Time</th></tr>{m.services.map(s => <tr><td>{s.ServiceName}</td><td class="cmd">{s.ServiceFileName}</td><td>{s.Account}</td><td>{String(s.TimeGenerated).slice(0, 16)}</td></tr>)}</table>{!m.services.length && <p class="mut">None logged.</p>}
          <h4>Scheduled tasks created (4698)</h4><table class="t"><tr><th>Task</th><th>Command</th><th>Account</th><th>Time</th></tr>{m.tasks.map(s => <tr><td>{s.TaskName}</td><td class="cmd">{s.TaskCommand}</td><td>{s.Account}</td><td>{String(s.TimeGenerated).slice(0, 16)}</td></tr>)}</table>{!m.tasks.length && <p class="mut">None logged.</p>}</>}
        {app === "registry" && <div class="cmd">{Object.keys(m.regTree).length ? Object.entries(m.regTree).sort().map(([k, vs]) => <details><summary>📁 {k}</summary><ul>{vs.map(v => <li>{v} <button class="btn sm" type="button" onClick={() => addEv(upd, vmKey, `${k}\\${v}`)}>+</button></li>)}</ul></details>) : <p class="mut">No registry changes were logged (Sysmon 12/13).</p>}</div>}
        {app === "files" && <FileTree m={m} onEv={t => addEv(upd, vmKey, t)} />}
        {app === "defender" && <table class="t"><tr><th>Time</th><th>Threat</th><th>Path</th><th>Action</th><th>Result</th></tr>{m.defender.map(d => <tr><td>{d.time.slice(0, 16)}</td><td><b>{d.r.ThreatName}</b></td><td class="cmd">{d.r.FilePath}</td><td>{d.r.Action}</td><td>{d.r.Result}</td></tr>)}{!m.defender.length && <tr><td colSpan={5} class="mut">No detections.</td></tr>}</table>}
        {app === "browser" && <table class="t"><tr><th>Time</th><th>URL</th><th>Category</th><th>Proxy</th></tr>{browser.slice(0, 200).map(r => <tr><td>{String(r.TimeGenerated).slice(0, 16)}</td><td class="cmd">{r.url}</td><td>{r.category}</td><td class={/block/i.test(String(r.action)) ? "bad" : ""}>{r.action}</td></tr>)}{!browser.length && <tr><td colSpan={4} class="mut">No web history for this host in the proxy logs.</td></tr>}</table>}
        {app === "ps" && <Console key={vmKey} vmKey={vmKey} prompt={`PS C:\\Users\\${user}> `} banner={"Windows PowerShell (forensic, read-only)\nType Get-Help for the commands available."} run={l => ps(m, l, user)} onEv={t => addEv(upd, vmKey, t)} />}
        {app === "tools" && <Tools onEv={t => addEv(upd, vmKey, t)} />}
      </>}</div></div>
      {m && <Side vmKey={vmKey} tasks={winTasks(m)} title={`${h.name} (Windows)`} />}</div>
  </div>;
}
function EventViewer({ m, onEv }: { m: any; onEv: (t: string) => void }) {
  const [log, setLog] = useState("Security"), [id, setId] = useState(""), [q, setQ] = useState(""), [sel, setSel] = useState<WinEvent | null>(null);
  const counts: Record<string, number> = {}; for (const e of m.events) counts[e.log] = (counts[e.log] ?? 0) + 1;
  const list = m.events.filter((e: WinEvent) => e.log === log && (!id || e.id === id) && (!q || JSON.stringify(e.r).toLowerCase().includes(q.toLowerCase())));
  return <div class="ev2"><div class="filters">{["Security", "System", "Sysmon", "Defender", "DLP"].filter(l => counts[l]).map(l => <button type="button" class={`btn ${log === l ? "pri" : ""}`} onClick={() => { setLog(l); setSel(null); }}>{l} ({counts[l]})</button>)}
    <input aria-label="Event ID" placeholder="Event ID" value={id} onInput={e => setId((e.target as HTMLInputElement).value.trim())} style="width:90px" /><input type="search" aria-label="Find in events" placeholder="Find…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /><span class="mut">{list.length} events</span></div>
    <div class="split"><div class="tw" tabIndex={0} role="region" aria-label="Events" style="max-height:420px;overflow:auto"><table class="t" id="ev-table"><tr><th>Date and time</th><th>Event ID</th><th>Task</th></tr>{list.slice(0, 500).map((e: WinEvent) => <tr class={sel === e ? "selrow" : ""} onClick={() => setSel(e)} style="cursor:pointer"><td>{e.time.slice(0, 19)}</td><td>{e.id}</td><td>{e.desc}</td></tr>)}</table></div>
      {sel && <div><div class="filters"><b>Event {sel.id}</b><button class="btn sm" type="button" onClick={() => onEv(`${sel.log} ${sel.id} ${sel.time}: ${Object.entries(sel.r).filter(([k, v]) => v && k !== "TimeGenerated").map(([k, v]) => `${k}=${v}`).join(" ")}`)}>+ evidence</button></div><pre class="code xml">{eventXml(sel, m.host)}</pre></div>}</div></div>;
}
function Procs({ m, onEv }: { m: any; onEv: (t: string) => void }) {
  const [q, setQ] = useState("");
  const list = m.procs.filter((p: any) => !q || JSON.stringify(p).toLowerCase().includes(q.toLowerCase()));
  return <><div class="filters"><input type="search" aria-label="Filter processes" placeholder="Image, user, command line…" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} /><span class="mut">{list.length} process starts (Sysmon 1)</span></div>
    <table class="t"><tr><th>Time</th><th>Process</th><th>Parent</th><th>User</th><th>Command line</th><th><span class="sr-only">Actions</span></th></tr>{list.slice(0, 300).map((p: any) => <tr class={/\\(Users\\Public|AppData\\Local\\Temp|ProgramData|Downloads)\\/i.test(p.Image) || /-enc|downloadstring|frombase64/i.test(p.CommandLine ?? "") ? "sus" : ""}><td>{String(p.TimeGenerated).slice(11, 19)}</td><td>{m.base(p.Image)}</td><td>{m.base(p.ParentImage ?? "")}</td><td>{p.User}</td><td class="cmd">{String(p.CommandLine ?? "").slice(0, 200)}</td><td><button class="btn sm" type="button" onClick={() => onEv(`Process ${p.Image} (parent ${p.ParentImage}) by ${p.User}: ${p.CommandLine}`)}>+</button></td></tr>)}</table></>;
}
function FileTree({ m, onEv }: { m: any; onEv: (t: string) => void }) {
  const tree: Record<string, string[]> = {}; for (const f of m.files.keys()) { const i = f.lastIndexOf("\\"); (tree[f.slice(0, i)] ??= []).push(f); }
  return <div class="cmd">{Object.keys(tree).sort().map(dir => <details open={/Users\\Public|Temp|Downloads|ProgramData|Startup/i.test(dir)}><summary>📁 {dir}</summary><ul>{tree[dir].sort().map(f => { const x = m.files.get(f); return <li class={x.deleted ? "mut" : ""}>📄 {f.slice(dir.length + 1)} <span class="mut">{x.time.slice(0, 16)} · {x.by}{x.deleted ? " · deleted" : ""}</span> <button class="btn sm" type="button" onClick={() => onEv(`File ${f} (${x.time}, ${x.by})`)}>+</button></li>; })}</ul></details>)}</div>;
}
/** utilities on a file the learner picks: hashes, printable strings, Shannon entropy and a PE header parser (local only) */
function Tools({ onEv }: { onEv: (t: string) => void }) {
  const [res, setRes] = useState<string>("");
  const run = async (f: File) => {
    const buf = new Uint8Array(await f.arrayBuffer());
    const hex = async (alg: string) => { try { return [...new Uint8Array(await crypto.subtle.digest(alg, buf))].map(b => b.toString(16).padStart(2, "0")).join(""); } catch { return "(not available in this browser context)"; } };
    const ent = (b: Uint8Array) => { const c = new Array(256).fill(0); for (const x of b) c[x]++; let e = 0; for (const n of c) if (n) { const p = n / b.length; e -= p * Math.log2(p); } return e; };
    const strs: string[] = []; let cur = ""; for (const x of buf.slice(0, 2_000_000)) { if (x >= 32 && x < 127) cur += String.fromCharCode(x); else { if (cur.length >= 6) strs.push(cur); cur = ""; } }
    let pe = "Not a PE file (no MZ header).";
    if (buf[0] === 0x4d && buf[1] === 0x5a && buf.length > 64) { const dv = new DataView(buf.buffer); const off = dv.getUint32(0x3c, true);
      if (off + 24 < buf.length && dv.getUint32(off, true) === 0x4550) { const mach = dv.getUint16(off + 4, true), n = dv.getUint16(off + 6, true), ts = dv.getUint32(off + 8, true), opt = dv.getUint16(off + 20, true); const sec = off + 24 + opt; const rows: string[] = [];
        for (let i = 0; i < n && sec + i * 40 + 40 <= buf.length; i++) { const o = sec + i * 40; const name = String.fromCharCode(...buf.slice(o, o + 8)).replace(/\0+$/, ""); const rsz = dv.getUint32(o + 16, true), rp = dv.getUint32(o + 20, true), ch = dv.getUint32(o + 36, true); rows.push(`${name.padEnd(8)} raw ${String(rsz).padStart(8)}  entropy ${ent(buf.slice(rp, rp + rsz)).toFixed(2)}  ${ch & 0x20000000 ? "X" : "-"}${ch & 0x80000000 ? "W" : "-"}`); }
        pe = `PE ${mach === 0x8664 ? "x64" : mach === 0x14c ? "x86" : "0x" + mach.toString(16)} · ${n} sections · compiled ${new Date(ts * 1000).toISOString()}\n${rows.join("\n")}`; } }
    else if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) pe = "ELF file (Linux executable).";
    setRes(`File: ${f.name} · ${buf.length} bytes · entropy ${ent(buf).toFixed(2)} (≥ 7.2 suggests compressed or encrypted data)\nSHA-256: ${await hex("SHA-256")}\nSHA-1:   ${await hex("SHA-1")}\n\n${pe}\n\nStrings (≥ 6 chars, first 200 of ${strs.length}):\n${strs.slice(0, 200).join("\n")}`);
  };
  return <div><p>Pick any file on <b>your</b> computer: it is read locally in the browser and never uploaded. Use it to practise hashing, strings and PE headers on benign files (a copy of notepad.exe, a PDF, a script you wrote).</p>
    <input type="file" aria-label="File to analyse" onChange={e => { const f = (e.target as HTMLInputElement).files?.[0]; if (f) run(f); }} />
    {res && <><div class="filters"><button class="btn sm" type="button" onClick={() => onEv(res.split("\n").slice(0, 3).join(" · "))}>+ evidence (hashes)</button></div><pre class="code" id="tool-out">{res}</pre></>}</div>;
}

/* ---------------------------------------------------------------- terminal (shared by PowerShell, Linux and the labs) */
function Console({ vmKey, prompt, banner, run, onEv }: { vmKey: string; prompt: string; banner: string; run: (l: string) => string | { out: string; clear?: boolean }; onEv?: (t: string) => void }) {
  const [s, upd] = useVm();
  const [lines, setLines] = useState<[string, string][]>([["", banner]]);
  const [inp, setInp] = useState(""); const [hi, setHi] = useState(-1);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [lines]);
  const hist = s.hist[vmKey] ?? [];
  const submit = () => { const l = inp; setInp(""); setHi(-1); if (!l.trim()) return; const r = run(l); const o = typeof r === "string" ? { out: r } : r;
    if (o.clear || o.out === "\u000c") setLines([]); else setLines(x => [...x, [prompt + l, o.out] as [string, string]].slice(-200));
    upd(st => ({ ...st, hist: { ...st.hist, [vmKey]: [...(st.hist[vmKey] ?? []), l].slice(-200) } })); };
  return <div class="term" onClick={e => (e.currentTarget.querySelector("input") as HTMLInputElement)?.focus()}>
    {lines.map(([p, o]) => <div>{p && <div class="pl">{p}</div>}{o && <pre>{o}</pre>}{onEv && o && p && <button class="btn sm" type="button" onClick={() => onEv(`${p.trim()}\n${o.slice(0, 600)}`)}>+ evidence</button>}</div>)}
    <div class="pl" ref={end}>{prompt}<input aria-label="Command" value={inp} autocomplete="off" spellcheck={false} onInput={e => setInp((e.target as HTMLInputElement).value)} onKeyDown={e => { if (e.key === "Enter") submit(); if (e.key === "ArrowUp" && hist.length) { const i = hi < 0 ? hist.length - 1 : Math.max(0, hi - 1); setHi(i); setInp(hist[i]); } if (e.key === "ArrowDown" && hi >= 0) { const i = hi + 1; setHi(i >= hist.length ? -1 : i); setInp(i >= hist.length ? "" : hist[i]); } }} /></div>
  </div>;
}

/* ---------------------------------------------------------------- Linux server */
export function LinuxVm({ soc, root }: { soc: any; root: string }) {
  const est = useEstates(root);
  const hosts = useMemo(() => soc.hosts.filter((h: any) => (soc.hostRows[h.id] ?? []).some((r: string) => /:(Auditd|LinuxAuth):/.test(r))), [soc]);
  const [hid, setHid] = useState(location.hash.slice(1) || "host-lnx-web-02");
  const h = hosts.find((x: any) => x.id === hid) ?? hosts[0];
  const [, upd] = useVm();
  const shRef = useRef<Shell | null>(null);
  const vfs = useMemo(() => { if (!est) return null; const rows = rowsFor(est, soc.hostRows[h.id] ?? []); const web: Row[] = []; for (const s of [...est.scenarios.map((x: any) => [x.id, x.estate]), ["LAB", est.lab]] as [string, any][]) { const tb = s[1].tables.WebAccess; if (tb) tb.rows.forEach((raw: unknown[], i: number) => { const r: any = decodeRow(tb, raw); if (String(r.Computer).toUpperCase() === h.name) web.push({ ref: `${s[0]}:WebAccess:${i}`, table: "WebAccess", r }); }); } return buildVfs(h.name, [...rows, ...web]); }, [est, h]);
  useEffect(() => { if (vfs) shRef.current = { cwd: "/var/log", user: "root", host: h.name.toLowerCase(), fs: vfs, history: [], auth: [] }; }, [vfs]);
  const vmKey = `lnx:${h.id}`;
  const tasks = useMemo(() => { if (!vfs) return []; const auth = vfs["/var/log/auth.log"] ?? ""; const fails = auth.split("\n").filter(l => /Failed password|Invalid user/.test(l)); const ips = new Map<string, number>(); for (const l of fails) { const ip = (l.match(/from (\S+)/) ?? [])[1]; if (ip) ips.set(ip, (ips.get(ip) ?? 0) + 1); } const top = [...ips].sort((a, b) => b[1] - a[1])[0];
    const ok = auth.split("\n").filter(l => /Accepted/.test(l)).map(l => (l.match(/from (\S+)/) ?? [])[1]).filter(Boolean) as string[];
    const t: { q: string; a: string[]; hint: string }[] = [{ q: "How many failed SSH logins does auth.log hold?", a: [String(fails.length)], hint: "grep -c 'Failed password\\|Invalid user' auth.log — or grep -E 'Failed password|Invalid user' auth.log | wc -l" }];
    if (top) t.push({ q: "Which IP address failed most often?", a: [top[0]], hint: "grep 'Failed password' auth.log | awk '{print $NF}'… or grep -o 'from [0-9.]*' | sort | uniq -c | sort -rn" });
    if (top && ok.includes(top[0])) t.push({ q: "Did that address eventually log in successfully? (yes/no)", a: ["yes"], hint: "grep Accepted auth.log | grep <ip>" });
    const cron = (vfs["/etc/crontab"] ?? "").split("\n").filter(l => /^# added/.test(l)); if (cron.length) t.push({ q: "Which user added a cron entry?", a: [...new Set(cron.map(l => (l.match(/by (\S+)/) ?? [])[1]))].filter(Boolean) as string[], hint: "cat /etc/crontab" });
    return t; }, [vfs]);
  return <div class="vmwrap">
    <div class="filters"><label>Server <select aria-label="Server" value={h.id} onChange={e => { const v = (e.target as HTMLSelectElement).value; setHid(v); history.replaceState(null, "", "#" + v); }}>{hosts.map((x: any) => <option value={x.id}>{x.name} · {soc.hostRows[x.id]?.length ?? 0} events</option>)}</select></label><span class="mut">Read-only forensic copy · files built from the server's real auth, audit and web logs</span></div>
    <div class="vmgrid"><div class="desk">{!vfs ? <p class="mut">Mounting the evidence…</p> : <Console key={vmKey} vmKey={vmKey} prompt={`root@${h.name.toLowerCase()}:~# `} banner={`Ubuntu 22.04.4 LTS (forensic copy of ${h.name})\nStart with: ls -la /var/log · cat /etc/crontab · last · lastb · history of each user in /home/*/.bash_history\n${HELP}`}
      run={l => { const r = exec(shRef.current!, l); shRef.current = r.sh; return { out: r.out, clear: r.clear }; }} onEv={t => addEv(upd, vmKey, t)} />}</div>
      {vfs && <Side vmKey={vmKey} tasks={tasks} title={`${h.name} (Linux)`} />}</div>
  </div>;
}

/* ---------------------------------------------------------------- labs (purple-team and analysis) */
export function Labs({ labs, legacy }: { labs: any[]; legacy: any[] }) {
  const all = [...labs, ...legacy.map(l => ({ ...l, kind: "dfir" }))];
  const [id, setId] = useState(location.hash.slice(1) || all[0].id);
  const lab = all.find(l => l.id === id) ?? all[0];
  const [s, upd] = useVm();
  const key = `lab:${lab.id}`, ans = s.answers[key] ?? {};
  const ok = (i: number) => { try { return lab.q[i].accept.some((a: string) => new RegExp(a, "i").test((ans[i] ?? "").trim())); } catch { return false; } };
  const done = lab.q.every((_: any, i: number) => ok(i));
  return <div>
    <div class="filters"><label>Lab <select aria-label="Lab" value={lab.id} onChange={e => { const v = (e.target as HTMLSelectElement).value; setId(v); history.replaceState(null, "", "#" + v); }}>{all.map(l => <option value={l.id}>{l.id} · {l.kind === "purple" ? "Purple · " : l.kind === "dfir" ? "DFIR · " : ""}{l.title}</option>)}</select></label>
      <span class="mut">{lab.tool} · tier {lab.tier} · {lab.att.join(", ")}</span></div>
    <p><b>Objective.</b> {lab.intro}</p>
    <div class="vmgrid"><div class="desk"><Console key={key} vmKey={key} prompt={lab.prompt} banner={lab.banner} run={l => { const r = TERM.run(lab, l); return { out: r.out ?? "", clear: r.clear }; }} onEv={t => addEv(upd, key, t)} />
      <details><summary>Commands in this lab</summary><table class="t">{lab.help.map((x: string[]) => <tr><td class="cmd">{x[0]}</td><td>{x[1]}</td></tr>)}</table></details></div>
      <aside class="side"><h3>Expected findings <span class="mut">{lab.q.filter((_: any, i: number) => ok(i)).length}/{lab.q.length}</span></h3>
        {lab.q.map((q: any, i: number) => <div class="task"><label>{q.q}<input aria-label={q.q} value={ans[i] ?? ""} onInput={e => upd(o => ({ ...o, answers: { ...o.answers, [key]: { ...(o.answers[key] ?? {}), [i]: (e.target as HTMLInputElement).value } } }))} /></label>{ok(i) ? <p class="ok">✓ {q.explain}</p> : <details><summary class="mut">Hint</summary>{q.hint}</details>}</div>)}
        {done ? <div class="card"><b>Model answer</b><p>{lab.debrief}</p>{lab.ar && <p dir="rtl" lang="ar">{lab.ar}</p>}</div> : <details><summary class="mut">Show the model answer (spoiler)</summary><p>{lab.debrief}</p></details>}
        <div class="filters"><button class="btn" type="button" onClick={() => { if (confirm("Reset this lab?")) upd(o => { const c = (r: Record<string, any>) => { const x = { ...r }; delete x[key]; return x; }; return { notes: c(o.notes), evidence: c(o.evidence), answers: c(o.answers), hist: c(o.hist) }; }); }}>Reset lab</button></div></aside></div>
  </div>;
}
