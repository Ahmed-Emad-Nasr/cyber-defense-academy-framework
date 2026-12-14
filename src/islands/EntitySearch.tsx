/** @jsxImportSource preact */
import { useMemo, useState } from "preact/hooks";

export type Row = [id: string, type: string, label: string, sub: string, href: string];

export function EntitySearch({ rows, types }: { rows: Row[]; types: [string, string, number][] }) {
  const [q, setQ] = useState("");
  const [t, setT] = useState("");
  const res = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s && !t) return [];
    const words = s.split(/\s+/).filter(Boolean);
    return rows.filter(r => (!t || r[1] === t) && words.every(w => (r[0] + " " + r[2] + " " + r[3]).toLowerCase().includes(w))).slice(0, 300);
  }, [q, t, rows]);
  return (
    <div class="es">
      <div class="es-bar">
        <input type="search" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} placeholder="user, host, IP, domain, hash, case, CHG…" aria-label="Search entities" />
        <select value={t} onChange={e => setT((e.target as HTMLSelectElement).value)} aria-label="Entity type">
          <option value="">All types</option>
          {types.map(([v, label, n]) => <option value={v}>{label} ({n})</option>)}
        </select>
      </div>
      <p class="es-n" aria-live="polite">{q || t ? `${res.length}${res.length === 300 ? "+" : ""} result${res.length === 1 ? "" : "s"}` : `${rows.length} entities`}</p>
      <ul class="es-r">{res.map(r => <li key={r[0]}><a href={r[4]}>{r[2]}</a> <span>· {r[1]}{r[3] ? ` · ${r[3]}` : ""}</span></li>)}</ul>
    </div>
  );
}
