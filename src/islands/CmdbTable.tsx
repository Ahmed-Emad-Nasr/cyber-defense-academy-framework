/** @jsxImportSource preact */
/**
 * CMDB inventory table: filters, sorting, saved views, CSV/JSON export of the current view, and CSV/JSON import that
 * is validated against the CMDB and applied as a local overlay (this browser only; the source of truth stays data/).
 */
import { useMemo, useState, useEffect } from "preact/hooks";
import { toCsv, csvRecords } from "../lib/cmdb/csv.ts";
import { validateImport, EDITABLE, type ImportResult } from "../lib/cmdb/import.ts";

export type CRow = Record<string, any> & { id: string; name: string; path: string; risk: number; band: string };
interface Props { rows: CRow[]; people: [string, string][]; services: [string, string][] }

const COLS: [key: string, label: string][] = [
  ["name", "Asset"], ["cls", "Class"], ["ownerName", "Owner"], ["serviceName", "Service"], ["criticality", "Crit."], ["classification", "Class."],
  ["environment", "Env."], ["lifecycle", "Lifecycle"], ["exposure", "Exposure"], ["edr", "EDR"], ["patch", "Patch"], ["encryption", "Encryption"],
  ["backup", "Backup"], ["findings", "Vulns"], ["tp", "TP"], ["risk", "Risk"],
];
const FILTERS: [key: string, label: string][] = [["cls", "Class"], ["criticality", "Criticality"], ["environment", "Environment"], ["lifecycle", "Lifecycle"], ["exposure", "Exposure"], ["edr", "EDR"], ["patch", "Patch"], ["band", "Risk band"]];
const EXPORT = ["id", "name", "type", "cls", "sub", "owner", "ownerName", "service", "serviceName", "criticality", "classification", "environment", "lifecycle", "zone", "site", "exposure", "edr", "patch", "encryption", "backup", "findings", "worst", "tp", "risk", "band", "tags"];
const SEV = ["critical", "high", "medium", "low"];
const store = {
  get(k: string) { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch { return null; } },
  set(k: string, v: unknown) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
};
const isGap = (r: CRow) => r.edr === "missing" || r.edr === "degraded" || r.patch === "behind" || r.patch === "critical-behind" || r.backup === "not covered" || (r.encryption === "none" && ["laptop", "workstation", "kiosk"].includes(r.sub));
type View = { q: string; f: Record<string, string>; gaps: boolean; sort: string; dir: 1 | -1 };
const EMPTY: View = { q: "", f: {}, gaps: false, sort: "risk", dir: -1 };

function download(name: string, type: string, text: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
}

export function CmdbTable({ rows, people, services }: Props) {
  const [v, setV] = useState<View>(EMPTY);
  const [limit, setLimit] = useState(100);
  const [views, setViews] = useState<Record<string, View>>({});
  const [overlay, setOverlay] = useState<Record<string, Record<string, string>>>({});
  const [imp, setImp] = useState<{ result: ImportResult; name: string } | null>(null);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    setViews(store.get("soc-cmdb-views") ?? {}); setOverlay(store.get("soc-cmdb-overlay") ?? {});
    // deep links such as inventory.html#cls=endpoint&edr=missing or #q=SRV-FILE
    const h = new URLSearchParams(location.hash.slice(1));
    if ([...h.keys()].length) { const f: Record<string, string> = {}; for (const [k] of FILTERS) if (h.get(k)) f[k] = h.get(k)!; setV({ ...EMPTY, f, q: h.get("q") ?? "", gaps: h.get("gaps") === "1" }); }
  }, []);

  const pName = useMemo(() => new Map(people), [people]), sName = useMemo(() => new Map(services), [services]);
  const data = useMemo(() => rows.map(r => {
    const o = overlay[r.id];
    if (!o) return r;
    const x: CRow = { ...r, ...o, _ov: true };
    if (o.owner) x.ownerName = pName.get(o.owner) ?? o.owner;
    if (o.service) x.serviceName = sName.get(o.service) ?? o.service;
    if (o.tags) x.tags = o.tags.split(";");
    return x;
  }), [rows, overlay]);
  const options = useMemo(() => Object.fromEntries(FILTERS.map(([k]) => [k, [...new Set(data.map(r => String(r[k] ?? "")))].filter(Boolean).sort()])), [data]);
  const shown = useMemo(() => {
    const words = v.q.toLowerCase().split(/\s+/).filter(Boolean);
    const out = data.filter(r => Object.entries(v.f).every(([k, val]) => !val || String(r[k]) === val) && (!v.gaps || isGap(r)) &&
      words.every(w => `${r.id} ${r.name} ${r.sub} ${r.ownerName} ${r.serviceName} ${r.zoneName} ${(r.tags ?? []).join(" ")}`.toLowerCase().includes(w)));
    const key = v.sort;
    return out.sort((a, b) => {
      const x = a[key], y = b[key];
      const c = typeof x === "number" && typeof y === "number" ? x - y : key === "criticality" ? SEV.indexOf(y) - SEV.indexOf(x) : String(x ?? "").localeCompare(String(y ?? ""));
      return c * v.dir || a.name.localeCompare(b.name);
    });
  }, [data, v]);

  const set = (p: Partial<View>) => { setV({ ...v, ...p }); setLimit(100); };
  const sortBy = (k: string) => set({ sort: k, dir: v.sort === k ? (v.dir === 1 ? -1 : 1) : k === "risk" || k === "findings" || k === "tp" ? -1 : 1 });
  const [vname, setVname] = useState("");
  const saveView = () => {
    const name = vname.trim();
    if (!name) { setMsg("Type a name for the view first."); return; }
    setVname("");
    const next = { ...views, [name]: v }; setViews(next);
    setMsg(store.set("soc-cmdb-views", next) ? `Saved view “${name}”.` : "This browser does not allow saving; the view lasts until you leave the page.");
  };
  const delView = (n: string) => { const next = { ...views }; delete next[n]; setViews(next); store.set("soc-cmdb-views", next); };
  const exportAs = (kind: "csv" | "json") => {
    const recs = shown.map(r => EXPORT.map(k => (k === "tags" ? (r.tags ?? []).join(";") : r[k] ?? "")));
    if (kind === "csv") download("dark-souls-cmdb.csv", "text/csv", toCsv(EXPORT, recs));
    else download("dark-souls-cmdb.json", "application/json", JSON.stringify(recs.map(rec => Object.fromEntries(EXPORT.map((k, i) => [k, rec[i]]))), null, 1));
    setMsg(`Exported ${shown.length} assets.`);
  };
  const onFile = async (e: Event) => {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (!f) return;
    const text = await f.text();
    let recs: Record<string, unknown>[] = [];
    try { recs = /\.json$/i.test(f.name) || text.trim().startsWith("[") ? JSON.parse(text) : csvRecords(text); } catch { setMsg("The file is neither valid CSV nor a JSON array."); return; }
    if (!Array.isArray(recs)) { setMsg("JSON import must be an array of assets."); return; }
    const base = new Map<string, Record<string, unknown>>(data.map(r => [r.id, { owner: r.owner, service: r.service, criticality: r.criticality, classification: r.classification, environment: r.environment, lifecycle: r.lifecycle, tags: (r.tags ?? []).join(";"), name: r.name, cls: r.cls, risk: r.risk }]));
    setImp({ result: validateImport(recs, base, new Set(pName.keys()), new Set(sName.keys())), name: f.name });
    (e.target as HTMLInputElement).value = "";
  };
  const apply = () => {
    if (!imp) return;
    const next = { ...overlay };
    for (const c of imp.result.changes) next[c.id] = { ...(next[c.id] ?? {}), [c.field]: c.to };
    setOverlay(next); setImp(null);
    setMsg(store.set("soc-cmdb-overlay", next) ? `Applied ${imp.result.changes.length} changes as a local overlay (marked ✎).` : "Applied for this visit only (this browser does not allow saving).");
  };
  const clearOverlay = () => { setOverlay({}); store.set("soc-cmdb-overlay", {}); setMsg("Local overlay cleared."); };

  return (
    <div class="ct">
      <div class="ct-bar">
        <input type="search" value={v.q} onInput={e => set({ q: (e.target as HTMLInputElement).value })} placeholder="search name, owner, service, zone, tag…" aria-label="Search assets" />
        {FILTERS.map(([k, label]) => (
          <select value={v.f[k] ?? ""} onChange={e => set({ f: { ...v.f, [k]: (e.target as HTMLSelectElement).value } })} aria-label={label}>
            <option value="">{label}: all</option>{options[k].map((o: string) => <option value={o}>{label}: {o}</option>)}
          </select>
        ))}
        <label class="ct-chk"><input type="checkbox" checked={v.gaps} onChange={e => set({ gaps: (e.target as HTMLInputElement).checked })} /> control gaps only</label>
      </div>
      <div class="ct-bar">
        <button type="button" onClick={() => set(EMPTY)}>Reset</button>
        <input class="ct-vn" value={vname} onInput={e => setVname((e.target as HTMLInputElement).value)} placeholder="view name" aria-label="View name" />
        <button type="button" onClick={saveView}>Save view</button>
        {Object.keys(views).map(n => <span class="ct-view"><button type="button" onClick={() => { setV(views[n]); setLimit(100); }}>{n}</button><button type="button" aria-label={`Delete view ${n}`} onClick={() => delView(n)}>×</button></span>)}
        <span class="ct-sp" />
        <button type="button" onClick={() => exportAs("csv")}>Export CSV</button>
        <button type="button" onClick={() => exportAs("json")}>Export JSON</button>
        <label class="ct-file">Import CSV/JSON<input type="file" accept=".csv,.json,text/csv,application/json" onChange={onFile} /></label>
        {Object.keys(overlay).length > 0 && <button type="button" onClick={clearOverlay}>Clear local overlay ({Object.keys(overlay).length})</button>}
      </div>
      {msg && <p class="ct-msg" role="status">{msg}</p>}
      {imp && (
        <div class="ct-imp" role="dialog" aria-label="Import preview">
          <b>Import preview · {imp.name}</b>
          <p>{imp.result.rows} rows · <b>{imp.result.changes.length}</b> valid changes · {imp.result.errors.length} errors · {imp.result.unknown.length} unknown IDs · {imp.result.ignored} read-only values ignored. Editable fields: {EDITABLE.join(", ")}.</p>
          {imp.result.errors.length > 0 && <details open><summary>Errors (not applied)</summary><ul>{imp.result.errors.slice(0, 50).map(e => <li>{e}</li>)}</ul></details>}
          {imp.result.unknown.length > 0 && <details><summary>Unknown IDs (add assets through data/ and npm run migrate:company)</summary><p>{imp.result.unknown.slice(0, 50).join(", ")}</p></details>}
          {imp.result.changes.length > 0 && <details open><summary>Changes</summary><ul>{imp.result.changes.slice(0, 100).map(c => <li><code>{c.id}</code> {c.field}: {c.from || "—"} → <b>{c.to}</b></li>)}</ul></details>}
          <button type="button" disabled={!imp.result.changes.length} onClick={apply}>Apply {imp.result.changes.length} changes locally</button> <button type="button" onClick={() => setImp(null)}>Cancel</button>
        </div>
      )}
      <p class="ct-n" aria-live="polite">{shown.length} of {data.length} assets</p>
      <div class="ct-wrap">
        <table class="ct-t">
          <thead><tr>{COLS.map(([k, l]) => <th scope="col" aria-sort={v.sort === k ? (v.dir === 1 ? "ascending" : "descending") : undefined}><button type="button" onClick={() => sortBy(k)}>{l}{v.sort === k ? (v.dir === 1 ? " ▲" : " ▼") : ""}</button></th>)}</tr></thead>
          <tbody>{shown.slice(0, limit).map(r => (
            <tr key={r.id}>
              <td><a href={r.path}>{r.name}</a>{r._ov && <span title="changed by your local import"> ✎</span>}<div class="ct-sub">{r.sub}</div></td>
              <td>{r.cls}</td><td>{r.ownerName}</td><td>{r.serviceName}</td><td class={`c-${r.criticality}`}>{r.criticality}</td><td>{r.classification}</td>
              <td>{r.environment}</td><td>{r.lifecycle}</td><td>{r.exposure}</td><td class={`s-${r.edr}`}>{r.edr}</td><td class={`s-${r.patch}`}>{r.patch}</td>
              <td class={r.encryption === "none" ? "s-missing" : ""}>{r.encryption}</td><td class={r.backup === "not covered" ? "s-missing" : ""}>{r.backup}</td>
              <td>{r.findings ? <span class={`c-${r.worst}`}>{r.findings} ({r.worst})</span> : "—"}</td><td>{r.tp || "—"}</td><td><span class={`band b-${r.band}`}>{r.risk}</span></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {shown.length > limit && <button type="button" onClick={() => setLimit(limit + 200)}>Show more ({shown.length - limit} left)</button>}
    </div>
  );
}
