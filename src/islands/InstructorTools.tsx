/** @jsxImportSource preact */
/**
 * Instructor console (password-locked). This module is bundled on its own (src/client/instructor.entry.tsx),
 * AES-256-GCM encrypted at build time with a key derived from the instructor password (PBKDF2-SHA-256), and only
 * decrypted in the browser after the right password. Students never download readable instructor code.
 * Features: build a shift pack with timed events, import the group's results (SentinelDesk v1/v2 and classic CaseDesk
 * files), rank and filter by group, the alerts and queries the group gets wrong most, a demo class, CSV export.
 */
import { useState } from "preact/hooks";
import { INJECT_LIBRARY, type ShiftPack, type Inject } from "../lib/practice/learn.ts";
import { groupWeakSpots, demoClass, toRow, type GroupRow } from "../lib/practice/labs.ts";

function download(name: string, text: string, type = "application/json") {
  try { const u = URL.createObjectURL(new Blob([text], { type })); const a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); } catch { /* ignore */ }
}
export function InstructorTools({ P, setToast, lock }: { P: any; setToast: (m: string) => void; lock: () => void }) {
  const shifts = P.scenarios.filter((s: any) => !s.queue);
  const [mode, setMode] = useState(shifts[0]?.id ?? "S1"); const [speed, setSpeed] = useState(10); const [minutes, setMinutes] = useState(40); const [title, setTitle] = useState("Group shift");
  const [inj, setInj] = useState<(Inject & { on: boolean })[]>(INJECT_LIBRARY.map(i => ({ ...i, on: true })));
  const [cap, setCap] = useState(false);
  const [rows, setRows] = useState<GroupRow[]>([]); const [grp, setGrp] = useState(""); const [sort, setSort] = useState<"score" | "name" | "acc" | "closed" | "lab">("score"); const [paste, setPaste] = useState(""); const [msg, setMsg] = useState("");
  const add = (list: any[]) => {
    let n = 0, bad = 0; const next = [...rows];
    for (const x of list) { const r = toRow(x); if (typeof r === "string") { bad++; continue; } const i = next.findIndex(y => `${y.student}|${y.group ?? ""}`.toLowerCase() === `${r.student}|${r.group ?? ""}`.toLowerCase()); if (i >= 0) next[i] = r; else next.push(r); n++; }
    setRows(next); setMsg(`${n} result${n === 1 ? "" : "s"} imported${bad ? `, ${bad} skipped (not a results file)` : ""}.`);
  };
  const readFiles = (files: FileList | null) => { const out: any[] = []; const fl = Array.from(files ?? []); let left = fl.length; for (const file of fl) { const r = new FileReader(); r.onload = () => { try { out.push(JSON.parse(String(r.result))); } catch { setToast(`${file.name}: not a JSON file.`); } if (--left === 0) add(out); }; r.readAsText(file); } };
  const groups = [...new Set(rows.map(r => r.group).filter(Boolean))].sort() as string[];
  const L = rows.filter(r => !grp || r.group === grp);
  const key: Record<string, (r: GroupRow) => number | string> = { score: r => -r.score, name: r => r.student.toLowerCase(), acc: r => -r.accuracy, closed: r => -r.closed, lab: r => -(r.labs?.query.pass.length ?? 0) };
  const sorted = L.slice().sort((a, b) => { const p = key[sort](a), q = key[sort](b); return p < q ? -1 : p > q ? 1 : 0; });
  const weak = groupWeakSpots(L);
  const avg = (f: (r: GroupRow) => number) => L.length ? Math.round(L.reduce((n, r) => n + f(r), 0) / L.length) : 0;
  const csv = () => ["student,group,closed,accuracy,score,points,missed_attacks,business_impacts,capstone,queries_solved,hunts_done,dfir_answers,cards_known", ...sorted.map(g => [g.student, g.group ?? "", g.closed, g.accuracy, g.score, g.points, g.missedAttacks, g.impacts, g.capstone ? `${g.capstone.score}${g.capstone.pass ? " pass" : " fail"}` : "", g.labs?.query.pass.length ?? "", g.labs?.hunts.length ?? "", g.labs?.dfir ?? "", g.labs?.cardsKnown ?? ""].map(v => { const s = String(v); return `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"`; }).join(","))].join("\n");
  const th = (k: typeof sort, t: string) => <th scope="col" aria-sort={sort === k ? (k === "name" ? "ascending" : "descending") : "none"}><button class="spl-link" onClick={() => setSort(k)}>{t}</button></th>;
  return (
    <section>
      <div class="px-panel"><div class="px-row"><h1 class="px-h">Instructor</h1><span class="px-grow" /><button class="px-btn sm" onClick={lock}>Lock</button></div>
        <p class="px-sub">Run a group shift with no server: build a shift pack, send the file to students, they load it in <b>Class &amp; Results</b>, work the shift, and send back their results file. Everything stays offline in this browser.</p></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>1 · Build a shift pack</h2>
          <label class="in-f">Title <input value={title} onInput={e => setTitle((e.target as HTMLInputElement).value)} /></label>
          <label class="in-f">Shift <select value={mode} onChange={e => setMode((e.target as HTMLSelectElement).value)}>{shifts.map((s: any) => <option value={s.id}>{s.id} · {s.title} ({s.level})</option>)}</select></label>
          <label class="in-f">Speed <select value={speed} onChange={e => setSpeed(+(e.target as HTMLSelectElement).value)}>{[1, 5, 10, 30].map(x => <option value={x}>×{x}</option>)}</select></label>
          <label class="in-f">Shift length (minutes of company time) <input type="number" min={5} max={480} value={minutes} onInput={e => setMinutes(+(e.target as HTMLInputElement).value)} /></label>
          <label class="in-f"><input type="checkbox" checked={cap} onChange={e => setCap((e.target as HTMLInputElement).checked)} /> Count as the capstone exam</label>
          <h3 class="pg-h3">Events during the shift</h3>
          {inj.map((x, i) => <div class="in-inj"><label><input type="checkbox" checked={x.on} onChange={e => setInj(inj.map((y, j) => j === i ? { ...y, on: (e.target as HTMLInputElement).checked } : y))} /> <b>{x.title}</b></label> at minute <input type="number" min={0} value={x.at} onInput={e => setInj(inj.map((y, j) => j === i ? { ...y, at: +(e.target as HTMLInputElement).value } : y))} aria-label={`Minute for ${x.title}`} /><textarea rows={2} value={x.text} onInput={e => setInj(inj.map((y, j) => j === i ? { ...y, text: (e.target as HTMLTextAreaElement).value } : y))} aria-label={`Text for ${x.title}`} /></div>)}
          <button class="px-btn pri" onClick={() => { const p: ShiftPack = { format: "sentineldesk-shift-pack", v: 1, title, mode, speed, minutes, capstone: cap, injects: inj.filter(x => x.on).map(({ on, ...r }) => r), by: "Instructor" }; download(`shift-pack-${mode}.json`, JSON.stringify(p, null, 1)); }}>Download shift pack</button>
        </div>
        <div class="px-panel"><h2>2 · Import the group's results</h2>
          <p class="px-sub">SentinelDesk results files and classic CaseDesk results files are both accepted. Several at once.</p>
          <label class="px-btn">Choose result files… <input type="file" multiple accept=".json,application/json" hidden onChange={e => readFiles((e.target as HTMLInputElement).files)} /></label>
          <details><summary>Paste results text instead</summary><textarea rows={4} aria-label="Pasted results, one JSON per line" value={paste} onInput={e => setPaste((e.target as HTMLTextAreaElement).value)} placeholder='{"format":"sentineldesk-results", …}' />
            <button class="px-btn sm" onClick={() => { const list = paste.split(/\n(?=\s*\{)/).map(t => { try { return JSON.parse(t); } catch { return null; } }); add(list); setPaste(""); }}>Add pasted results</button></details>
          <div class="px-row"><button class="px-btn" onClick={() => { setRows([...rows.filter(r => !r.demo), ...demoClass(P.alerts)]); setMsg("Demo students are fictional: remove them before importing a real group."); }}>Load a demo class</button>
            <button class="px-btn" disabled={!rows.length} onClick={() => download("group-results.csv", csv(), "text/csv")}>Export ranking (CSV)</button>
            <button class="px-btn" disabled={!rows.length} onClick={() => { setRows([]); setMsg(""); }}>Remove all</button></div>
          {msg && <p class="px-sub" role="status">{msg}</p>}
        </div>
      </div>
      {rows.length > 0 && <>
        <div class="px-panel"><div class="px-filters"><label class="in-f">Group <select value={grp} onChange={e => setGrp((e.target as HTMLSelectElement).value)}><option value="">All groups ({rows.length})</option>{groups.map(g => <option>{g}</option>)}</select></label></div>
          <div class="lb-kpis"><div><span>Students</span><b>{L.length}</b></div><div><span>Average accuracy</span><b>{avg(r => r.accuracy)}%</b></div><div><span>Average score</span><b>{avg(r => r.score)}%</b></div><div><span>Missed attacks (total)</span><b>{L.reduce((n, r) => n + r.missedAttacks, 0)}</b></div></div>
          <div class="px-tw"><table class="px-t"><caption class="lb-sr">Group ranking</caption><thead><tr>{th("name", "Student")}<th scope="col">Group</th>{th("closed", "Closed")}{th("acc", "Accuracy")}{th("score", "Score")}<th scope="col">Missed attacks</th><th scope="col">Impacts</th>{th("lab", "Queries")}<th scope="col">Hunts</th><th scope="col">Capstone</th></tr></thead>
            <tbody>{sorted.map(g => <tr><td>{g.student}</td><td>{g.group ?? "—"}</td><td>{g.closed}</td><td>{g.accuracy}%</td><td>{g.score}%</td><td class={g.missedAttacks ? "bad" : ""}>{g.missedAttacks}</td><td class={g.impacts ? "bad" : ""}>{g.impacts}</td><td>{g.labs?.query.pass.length ?? "—"}</td><td>{g.labs?.hunts.length ?? "—"}</td><td>{g.capstone ? `${g.capstone.score}% ${g.capstone.pass ? "✓" : "✗"}` : "—"}</td></tr>)}</tbody></table></div></div>
        <div class="dsh-grid">
          <div class="px-panel"><h2>Alerts the group gets wrong</h2>{weak.alerts.length ? <ol>{weak.alerts.map(x => <li><a href={"#case/" + encodeURIComponent(x.k)}>{x.rule}</a> <span class="px-sub">— {x.n} of {x.of} wrong</span></li>)}</ol> : <p class="px-sub">No wrong verdicts yet.</p>}<p class="px-sub">Review these in class: open each case and walk the analyst path together.</p></div>
          <div class="px-panel"><h2>Query Lab challenges the group fails</h2>{weak.queries.length ? <ol>{weak.queries.map(([q, n]) => <li><a href={"#lab/" + q}>{q}</a> <span class="px-sub">— {n} student{n === 1 ? "" : "s"}</span></li>)}</ol> : <p class="px-sub">No failed challenges reported.</p>}</div>
        </div>
      </>}
    </section>
  );
}
