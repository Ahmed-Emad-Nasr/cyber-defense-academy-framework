/** @jsxImportSource preact */
import { useMemo, useState } from "preact/hooks";

export interface RouteRow { href: string; title: string; group: string; target: string }

export function RouteIndex({ routes }: { routes: RouteRow[] }) {
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return s ? routes.filter(r => (r.title + " " + r.href + " " + r.group).toLowerCase().includes(s)) : routes;
  }, [q, routes]);
  const groups = useMemo(() => {
    const m = new Map<string, RouteRow[]>();
    for (const r of shown) (m.get(r.group) ?? m.set(r.group, []).get(r.group)!).push(r);
    return [...m];
  }, [shown]);
  return (
    <div class="ri">
      <label class="ri-search">
        <span>Search {routes.length} pages</span>
        <input type="search" value={q} placeholder="case id, scenario, module, tool…" onInput={e => setQ((e.target as HTMLInputElement).value)} aria-label="Search pages" />
      </label>
      <p class="ri-count" aria-live="polite">{shown.length} result{shown.length === 1 ? "" : "s"}</p>
      {groups.map(([g, rows]) => (
        <details open={!!q || rows.length <= 40} key={g}>
          <summary>{g} <small>({rows.length})</small></summary>
          <ul>{rows.map(r => <li key={r.href}><a href={r.href}>{r.title}</a> <code>{r.target}</code></li>)}</ul>
        </details>
      ))}
    </div>
  );
}
