/**
 * SentinelDesk workspace tabs (Dec 15): Asset Inventory (CMDB), ADS Library (Alerting & Detection Strategies)
 * and Risk Register. Data: assets/data/workspace.js (generated from data/assets, data/detections, data/company,
 * data/grc). Everything links back into the SOC: alerts, EDR, Log Search, Network sensor, incidents.
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import type { PAlert } from "../lib/practice/model.ts";
import { entitiesOf, containment } from "../lib/practice/world.ts";
import { riskLive, assetTag, csvOf, ADS_ORDER, ADS_LABEL, adsMarkdown, type WRisk } from "../lib/practice/workspace.ts";

const w = window as any;
const lc = (s: unknown) => String(s ?? "").toLowerCase();
/** "api-gateway" → "API gateway", "not-supported" → "Not supported" */
const pretty = (s: unknown) => { const t = String(s ?? "").replace(/[-_]+/g, " ").trim(); return t.replace(/^\w/, c => c.toUpperCase()).replace(/\b(api|edr|vpn|dns|sql|ad|ot|vm|nas|san|ci|cd|dc|rds|wsus|sccm|siem|pki|ntp|dhcp|ftp|ups)\b/gi, m => m.toUpperCase()); };
const CRIT_C: Record<string, string> = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#22c55e" };
const SEVC: Record<string, string> = { LOW: "#22c55e", MEDIUM: "#eab308", HIGH: "#f97316", CRITICAL: "#ef4444" };
function download(name: string, text: string, type = "text/csv") {
  try { const u = URL.createObjectURL(new Blob([text], { type })); const a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); } catch { /* ignore */ }
}
const Chip = ({ v, map }: { v?: string | null; map?: Record<string, string> }) => v ? <span class="ws-chip" style={map?.[lc(v)] ? { borderColor: map[lc(v)], color: map[lc(v)] } : undefined}>{v}</span> : <span class="px-sub">—</span>;
const Pager = ({ page, pages, set }: { page: number; pages: number; set: (n: number) => void }) => pages > 1 ? <div class="px-row inv-pager"><button class="px-btn sm" disabled={page === 1} onClick={() => set(page - 1)}>‹ Prev</button><span class="px-sub">Page {page} / {pages}</span><button class="px-btn sm" disabled={page === pages} onClick={() => set(page + 1)}>Next ›</button></div> : null;
function useSort<T>(rows: T[], key: (r: T, k: string) => unknown, init = "") {
  const [k, setK] = useState(init); const [dir, setDir] = useState(1);
  const sorted = useMemo(() => (k ? [...rows].sort((a, b) => { const x = key(a, k), y = key(b, k); return (typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? ""), "en", { numeric: true })) * dir; }) : rows), [rows, k, dir]);
  const th = (id: string, label: string) => <th class="inv-th" aria-sort={k === id ? (dir > 0 ? "ascending" : "descending") : "none"}><button onClick={() => { if (k === id) setDir(-dir); else { setK(id); setDir(1); } }}>{label}{k === id ? (dir > 0 ? " ▲" : " ▼") : ""}</button></th>;
  return { sorted, th };
}
export function useWorkspace(need: boolean) {
  const [ok, setOk] = useState(!!w.CDA_WORKSPACE);
  useEffect(() => {
    if (!need || ok) return;
    if (w.CDA_WORKSPACE) { setOk(true); return; }
    let s = document.getElementById("cda-ws-js") as HTMLScriptElement | null;
    if (!s) { s = document.createElement("script"); s.id = "cda-ws-js"; s.src = (w.CDA_ROOT ?? "") + "assets/data/workspace.js"; document.head.appendChild(s); }
    const on = () => setOk(true); s.addEventListener("load", on); return () => s!.removeEventListener("load", on);
  }, [need]);
  return ok ? w.CDA_WORKSPACE : null;
}

/* ================================================================ Asset Inventory */
const COLS: [string, string][] = [["tag", "Asset tag"], ["name", "Name"], ["class", "Class"], ["os", "OS"], ["ip", "IP address"], ["site", "Site"], ["owner", "Owned by"], ["user", "Assigned to"], ["dept", "Department"], ["crit", "Criticality"], ["cls", "Classification"], ["env", "Environment"], ["life", "Lifecycle"], ["edr", "EDR"], ["patch", "Patch"], ["enc", "Encryption"], ["backup", "Backup"], ["seen", "Last seen"], ["vulns", "Open vulns"]];
const DEFAULT_COLS = ["tag", "name", "class", "os", "ip", "site", "owner", "crit", "edr", "patch", "seen", "vulns"];
export function AssetInventory({ P, st, arg }: any) {
  const W = useWorkspace(true);
  const [tab, setTab] = useState<"hw" | "apps" | "cloud" | "saas" | "ds" | "sw" | "vuln">("hw");
  const [q, setQ] = useState(""); const [f, setF] = useState<Record<string, string>>({}); const [page, setPage] = useState(1);
  const [cols, setCols] = useState<string[]>(() => { try { return JSON.parse(localStorage.getItem("soc-inv-cols") || "null") ?? DEFAULT_COLS; } catch { return DEFAULT_COLS; } });
  const [colsOpen, setColsOpen] = useState(false);
  const [sel, setSel] = useState<string | null>(arg ? decodeURIComponent(arg) : null);
  const iso = containment(st).hosts;
  const rows = useMemo(() => {
    if (!W) return [];
    const open = new Map<string, number>(); for (const x of W.findings) if (x.status !== "remediated" && x.status !== "closed") open.set(x.asset, (open.get(x.asset) ?? 0) + 1);
    const site = Object.fromEntries(W.sites.map((s: any) => [s.id, s.name]));
    return W.hosts.map((h: any) => ({ h, tag: assetTag(h.id), name: h.name, class: pretty(h.sub ?? h.class ?? h.type), os: h.os, ip: h.ip, site: site[h.site] ?? h.site, owner: W.people[h.owner]?.[0] ?? h.owner ?? "", user: h.primaryUser ? (W.people[h.primaryUser]?.[0] ?? h.primaryUser) : "", dept: h.dept ?? "", crit: h.criticality ?? "", cls: h.classification ?? "", env: h.environment ?? "", life: h.lifecycle ?? "", edr: pretty(h.edr?.status ?? "none"), patch: h.patch?.status ?? "unknown", enc: h.encryption ?? "", backup: h.backup?.covered ? "covered" : "not covered", seen: h.lastSeen ?? "", vulns: open.get(h.id) ?? 0 }));
  }, [W]);
  const facets: [string, string][] = [["class", "Class"], ["site", "Site"], ["crit", "Criticality"], ["edr", "EDR"], ["patch", "Patch"], ["env", "Environment"]];
  const list = rows.filter((r: any) => (!q || `${r.tag} ${r.name} ${r.ip} ${r.owner} ${r.user} ${r.os}`.toLowerCase().includes(q.toLowerCase())) && facets.every(([k]) => !f[k] || r[k] === f[k]));
  const { sorted, th } = useSort(list, (r: any, k) => r[k], "name");
  if (!W) return <p class="px-empty">Loading the asset inventory…</p>;
  const PER = 25; const pages = Math.max(1, Math.ceil(sorted.length / PER)); const pg = Math.min(page, pages);
  const k = { total: rows.length, noEdr: rows.filter((r: any) => r.edr !== "Healthy").length, patch: rows.filter((r: any) => r.patch !== "current").length, enc: rows.filter((r: any) => !r.enc || /none|no\b/i.test(r.enc)).length, bk: rows.filter((r: any) => r.backup !== "covered" && r.h.class === "server").length, vul: W.findings.filter((x: any) => x.status === "open" && (x.severity === "critical" || x.severity === "high")).length };
  const cell = (r: any, c: string) => c === "crit" ? <Chip v={r.crit} map={CRIT_C} /> : c === "edr" ? <span class={"inv-st " + (r.edr === "Healthy" ? "ok" : "bad")}>{r.edr}</span> : c === "patch" ? <span class={"inv-st " + (r.patch === "current" ? "ok" : "warn")}>{r.patch}</span> : c === "name" ? <><b>{r.name}</b>{iso.has(r.name.toUpperCase()) && <span class="ws-chip inv-iso">isolated</span>}</> : c === "seen" ? (r.seen ? r.seen.slice(0, 16).replace("T", " ") : "—") : c === "vulns" ? (r.vulns ? <span class="bad">{r.vulns}</span> : "0") : c === "tag" || c === "ip" ? <span class="px-mono">{r[c]}</span> : (r[c] || "—");
  const selH = sel ? rows.find((r: any) => r.name === sel || r.h.id === sel) : null;
  return (
    <section class="inv">
      <div class="px-panel dsh-head"><div><h1 class="px-h">Asset Inventory</h1><p class="px-sub">Configuration management database (CMDB) of Dark Souls as of {W.clock.slice(0, 10)} — hardware, applications, cloud, SaaS, data stores, software and vulnerabilities, with owners and security state.</p></div>
        <button class="px-btn" onClick={() => download("asset-inventory.csv", csvOf(sorted.map((r: any) => Object.fromEntries(COLS.map(([c, l]) => [l, String(r[c] ?? "")])))))}>Export CSV</button></div>
      <div class="inv-tabs" role="tablist">{([["hw", `Hardware (${rows.length})`], ["apps", `Applications (${W.applications.length})`], ["cloud", `Cloud (${W.cloud.length})`], ["saas", `SaaS (${W.saas.length})`], ["ds", `Data stores (${W.dataStores.length})`], ["sw", `Software (${W.software.length})`], ["vuln", `Vulnerabilities (${W.findings.length})`]] as [any, string][]).map(([id, l]) => <button role="tab" aria-selected={tab === id} onClick={() => { setTab(id); setPage(1); }}>{l}</button>)}</div>
      {tab === "hw" && <>
        <div class="dsh-cards inv-kpis">{[["Assets", k.total, ""], ["EDR not healthy", k.noEdr, "edr"], ["Patch not current", k.patch, "patch"], ["Not encrypted", k.enc, ""], ["Servers without backup", k.bk, ""], ["Open critical/high vulns", k.vul, ""]].map(([l, v]) => <div class="px-panel dsh-card"><span>{l}</span><b class={Number(v) && l !== "Assets" ? "bad" : ""}>{v}</b></div>)}</div>
        <div class="px-panel"><div class="inv-bar"><input type="search" placeholder="Search name, tag, IP, owner, OS…" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(1); }} aria-label="Search assets" />
          {facets.map(([fk, fl]) => <select value={f[fk] ?? ""} onChange={e => { setF({ ...f, [fk]: (e.target as HTMLSelectElement).value }); setPage(1); }} aria-label={fl}><option value="">{fl}: all</option>{[...new Set(rows.map((r: any) => r[fk]).filter(Boolean))].sort().map((v: any) => <option value={v}>{v}</option>)}</select>)}
          <button class="px-btn sm" onClick={() => setColsOpen(!colsOpen)} aria-expanded={colsOpen}>Columns</button>{Object.values(f).some(Boolean) && <button class="spl-link" onClick={() => setF({})}>Clear filters</button>}</div>
          {colsOpen && <div class="inv-cols">{COLS.map(([c, l]) => <label><input type="checkbox" checked={cols.includes(c)} onChange={() => { const n = cols.includes(c) ? cols.filter(x => x !== c) : COLS.map(x => x[0]).filter(x => cols.includes(x) || x === c); setCols(n); try { localStorage.setItem("soc-inv-cols", JSON.stringify(n)); } catch { /* ignore */ } }} /> {l}</label>)}</div>}
          <p class="px-sub">{sorted.length} of {rows.length} assets</p>
          <div class="px-tw"><table class="px-t inv-t"><thead><tr>{COLS.filter(([c]) => cols.includes(c)).map(([c, l]) => th(c, l))}</tr></thead>
            <tbody>{sorted.slice((pg - 1) * PER, pg * PER).map((r: any) => <tr class={"px-click" + (selH === r ? " on" : "")} onClick={() => setSel(r.name)} tabIndex={0} onKeyDown={e => e.key === "Enter" && setSel(r.name)}>{COLS.filter(([c]) => cols.includes(c)).map(([c]) => <td class={["name", "tag", "ip", "seen", "crit", "edr", "patch"].includes(c) ? "px-nowrap" : ""}>{cell(r, c)}</td>)}</tr>)}</tbody></table></div>
          <Pager page={pg} pages={pages} set={setPage} /></div>
        {selH && <AssetDetail r={selH} W={W} P={P} st={st} close={() => setSel(null)} />}
      </>}
      {tab === "apps" && <Records W={W} rows={W.applications} cols={[["name", "Application"], ["service", "Service"], ["owner", "Owner"], ["criticality", "Criticality"], ["classification", "Classification"], ["environment", "Environment"], ["runsOn", "Runs on"], ["dataStores", "Data stores"]]} />}
      {tab === "cloud" && <Records W={W} rows={W.cloud} cols={[["name", "Resource"], ["kind", "Kind"], ["region", "Region"], ["service", "Service"], ["owner", "Owner"], ["criticality", "Criticality"], ["classification", "Classification"], ["exposure", "Exposure"]]} />}
      {tab === "saas" && <Records W={W} rows={W.saas} cols={[["name", "Application"], ["category", "Category"], ["sanctioned", "Sanctioned"], ["sso", "SSO"], ["owner", "Owner"], ["criticality", "Criticality"], ["classification", "Classification"]]} />}
      {tab === "ds" && <Records W={W} rows={W.dataStores} cols={[["name", "Data store"], ["kind", "Kind"], ["host", "Host"], ["service", "Service"], ["owner", "Owner"], ["criticality", "Criticality"], ["classification", "Classification"], ["encryption", "Encryption"]]} />}
      {tab === "sw" && <Records W={W} rows={W.software.map((s: any) => ({ ...s, installs: W.hosts.filter((h: any) => (h.software ?? []).includes(s.id)).length, vulns: W.vulnerabilities.filter((v: any) => (v.affects ?? []).includes(s.id)).map((v: any) => v.cve).join(", ") }))} cols={[["name", "Software"], ["vendor", "Vendor"], ["version", "Version"], ["kind", "Kind"], ["installs", "Installs"], ["vulns", "Known vulnerabilities"]]} />}
      {tab === "vuln" && <Records W={W} rows={W.findings.map((x: any) => { const v = W.vulnerabilities.find((y: any) => y.id === x.vulnerability) ?? {}; const h = W.hosts.find((y: any) => y.id === x.asset); return { ...x, host: h?.name ?? x.asset, cve: v.cve, title: v.title, cvss: v.cvss, kev: v.kev ? "yes" : "no", overdue: x.status === "open" && x.dueBy < W.clock.slice(0, 10) ? "overdue" : "" }; })} cols={[["host", "Asset"], ["cve", "CVE"], ["title", "Title"], ["cvss", "CVSS"], ["kev", "KEV"], ["severity", "Severity"], ["status", "Status"], ["firstSeen", "First seen"], ["dueBy", "Due"], ["overdue", "SLA"]]} />}
    </section>
  );
}
function Records({ W, rows, cols }: { W: any; rows: any[]; cols: [string, string][] }) {
  const [q, setQ] = useState(""); const [page, setPage] = useState(1);
  const name = (v: unknown, k: string): string => Array.isArray(v) ? v.map(x => name(x, k)).join(", ") : typeof v === "boolean" ? (v ? "yes" : "no") : k === "owner" ? (W.people[String(v)]?.[0] ?? String(v ?? "")) : k === "service" ? (W.services[String(v)] ?? String(v ?? "")) : (k === "runsOn" || k === "host") ? (W.hosts.find((h: any) => h.id === v)?.name ?? String(v ?? "")) : String(v ?? "");
  const list = rows.filter(r => !q || cols.some(([k]) => name(r[k], k).toLowerCase().includes(q.toLowerCase())));
  const { sorted, th } = useSort(list, (r, k) => (typeof r[k] === "number" ? r[k] : name(r[k], k)), cols[0][0]);
  const PER = 30; const pages = Math.max(1, Math.ceil(sorted.length / PER)); const pg = Math.min(page, pages);
  return <div class="px-panel"><div class="inv-bar"><input type="search" placeholder="Search…" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(1); }} aria-label="Search records" /><button class="px-btn sm" onClick={() => download("cmdb-export.csv", csvOf(sorted.map(r => Object.fromEntries(cols.map(([k, l]) => [l, name(r[k], k)])))))}>Export CSV</button></div>
    <div class="px-tw"><table class="px-t inv-t"><thead><tr>{cols.map(([k, l]) => th(k, l))}</tr></thead><tbody>{sorted.slice((pg - 1) * PER, pg * PER).map(r => <tr>{cols.map(([k]) => <td>{k === "criticality" || k === "severity" ? <Chip v={r[k]} map={CRIT_C} /> : k === "overdue" && r[k] ? <span class="bad">overdue</span> : k === "cve" ? <span class="px-mono">{r[k]}</span> : name(r[k], k) || "—"}</td>)}</tr>)}</tbody></table></div>
    <Pager page={pg} pages={pages} set={setPage} /></div>;
}
function AssetDetail({ r, W, P, st, close }: any) {
  const h = r.h; const name = h.name.toUpperCase();
  const apps = W.applications.filter((a: any) => (a.runsOn ?? []).includes(h.id)); const ds = W.dataStores.filter((d: any) => d.host === h.id);
  const sw = (h.software ?? []).map((id: string) => W.software.find((s: any) => s.id === id)).filter(Boolean);
  const fd = W.findings.filter((x: any) => x.asset === h.id).map((x: any) => ({ ...x, v: W.vulnerabilities.find((y: any) => y.id === x.vulnerability) ?? {} }));
  const alerts = (P.alerts as PAlert[]).filter(a => entitiesOf(a).hosts.has(name)).slice(0, 40);
  const net = W.subnets.find((n: any) => n.id === h.zone);
  const F = (l: string, v: any) => <><dt>{l}</dt><dd>{v || <span class="px-sub">—</span>}</dd></>;
  return (
    <div class="px-panel inv-detail" role="region" aria-label={`Asset ${h.name}`}>
      <div class="dsh-head"><div><h2>{h.name} <span class="px-sub px-mono">{r.tag}</span></h2><p class="px-sub">{h.role ?? r.class} · {W.services[h.service] ?? h.service ?? "no service"} · {r.site}</p></div><button class="px-btn sm" onClick={close} aria-label="Close asset">✕</button></div>
      <div class="px-row">{containment(st).hosts.has(name) && <span class="ws-chip inv-iso">Isolated in SentinelDesk</span>}<a class="px-btn sm" href={"#endpoint/" + encodeURIComponent(h.name)}>Open in Endpoint Security</a><a class="px-btn sm" href={"#logs/" + encodeURIComponent(`index=* host="${h.name}"`)}>Log Search</a>{h.ip && <a class="px-btn sm" href={"#network/" + encodeURIComponent(`ip.addr == ${h.ip}`)}>Network sensor</a>}</div>
      <div class="dsh-grid">
        <dl class="inv-dl">{F("Class", `${h.class ?? ""} / ${h.sub ?? ""}`)}{F("Operating system", h.os)}{F("IP address", h.ip)}{F("Subnet / zone", net ? `${net.cidr} ${net.name ?? ""}` : h.zone)}{F("Exposure", h.exposure)}{F("Owned by", r.owner)}{F("Assigned to", r.user)}{F("Department", h.dept)}{F("Criticality", <Chip v={h.criticality} map={CRIT_C} />)}{F("Classification", h.classification)}{F("Environment", h.environment)}{F("Lifecycle", h.lifecycle)}{F("Tags", (h.tags ?? []).join(", "))}</dl>
        <dl class="inv-dl">{F("EDR", `${h.edr?.status ?? "none"}${h.edr?.agent ? " · " + (W.software.find((s: any) => s.id === h.edr.agent)?.name ?? "") + " " + (W.software.find((s: any) => s.id === h.edr.agent)?.version ?? "") : ""}`)}{F("Patch", `${h.patch?.status ?? "unknown"}${h.patch?.level ? " · level " + h.patch.level : ""}${h.patch?.missing ? ` · ${h.patch.missing} missing` : ""}`)}{F("Patch ring", h.patch?.ring)}{F("Encryption", h.encryption)}{F("Backup", h.backup ? `${h.backup.covered ? "covered" : "not covered"}${h.backup.policy ? " · " + h.backup.policy : ""}${h.backup.lastSuccess ? " · last success " + h.backup.lastSuccess : ""}` : "")}{F("Log sources", (h.logs ?? []).map((x: string) => W.logSources[x] ?? x).join(", "))}{F("Last seen", r.seen.replace("T", " ").slice(0, 16))}{F("Record source", h.src)}</dl>
      </div>
      {(apps.length > 0 || ds.length > 0) && <><h3 class="pg-h3">Relationships</h3><ul>{apps.map((a: any) => <li>Runs application <b>{a.name}</b> ({W.services[a.service] ?? a.service})</li>)}{ds.map((d: any) => <li>Hosts data store <b>{d.name}</b> — {d.classification}</li>)}</ul></>}
      <h3 class="pg-h3">Installed software ({sw.length})</h3><div class="inv-sw">{sw.map((s: any) => <span class="ws-chip">{s.name} {s.version}</span>)}</div>
      <h3 class="pg-h3">Vulnerabilities ({fd.length})</h3>{fd.length ? <div class="px-tw"><table class="px-t"><thead><tr><th>CVE</th><th>Title</th><th>CVSS</th><th>KEV</th><th>Severity</th><th>Status</th><th>Due</th></tr></thead><tbody>{fd.map((x: any) => <tr><td class="px-mono">{x.v.cve}</td><td>{x.v.title}</td><td>{x.v.cvss}</td><td>{x.v.kev ? <span class="bad">yes</span> : "no"}</td><td><Chip v={x.severity} map={CRIT_C} /></td><td>{x.status}</td><td class={x.status === "open" && x.dueBy < W.clock.slice(0, 10) ? "bad" : ""}>{x.dueBy}</td></tr>)}</tbody></table></div> : <p class="px-sub">No findings.</p>}
      <h3 class="pg-h3">Security alerts on this asset ({alerts.length})</h3>{alerts.length ? <ul class="inv-al">{alerts.map(a => <li><span style={{ color: SEVC[a.sev] }}>●</span> <a href={"#case/" + encodeURIComponent(a.k)}>{a.rule}</a> <span class="px-sub">{a.t.slice(0, 16).replace("T", " ")}{st.closed[a.k] ? ` · closed ${st.closed[a.k].verdict}` : ""}</span></li>)}</ul> : <p class="px-sub">No alerts mention this asset.</p>}
    </div>
  );
}

/* ================================================================ ADS Library */
export function AdsLibrary({ P, st, arg }: any) {
  const W = useWorkspace(true);
  const [q, setQ] = useState(""); const [sev, setSev] = useState(""); const [ds, setDs] = useState(""); const [origin, setOrigin] = useState(""); const [page, setPage] = useState(1);
  const [sel, setSel] = useState<string | null>(arg ? decodeURIComponent(arg) : null);
  if (!W) return <p class="px-empty">Loading the ADS library…</p>;
  const att = P.attack ?? {};
  const list = (W.ads as any[]).filter(a => (!sev || a.sev === sev) && (!ds || (a.ds ?? []).includes(ds)) && (!origin || a.origin === origin) && (!q || `${a.code ?? ""} ${a.title} ${(a.attack ?? []).join(" ")}`.toLowerCase().includes(q.toLowerCase())));
  const PER = 40; const pages = Math.max(1, Math.ceil(list.length / PER)); const pg = Math.min(page, pages);
  const cur = (W.ads as any[]).find(a => a.id === sel || a.code === sel) ?? null;
  const fired = cur ? (P.alerts as PAlert[]).filter(a => lc(a.rule) === lc(cur.title)) : [];
  const avg = Math.round((W.ads as any[]).reduce((s, a) => s + a.score, 0) / W.ads.length);
  return (
    <section class="ads">
      <div class="px-panel"><h1 class="px-h">ADS Library</h1><p class="px-sub">Alerting &amp; Detection Strategy for every rule that fires in SentinelDesk ({W.ads.length} strategies, average completeness {avg}%) — goal, ATT&amp;CK categorization, strategy, technical context, blind spots, false positives, validation, priority and response. Format: Palantir ADS framework.</p></div>
      <div class="ads-grid">
        <div class="px-panel ads-list">
          <input type="search" placeholder="Search title, code, technique…" value={q} onInput={e => { setQ((e.target as HTMLInputElement).value); setPage(1); }} aria-label="Search strategies" />
          <div class="ads-f"><select value={sev} onChange={e => { setSev((e.target as HTMLSelectElement).value); setPage(1); }} aria-label="Severity"><option value="">Severity: all</option>{["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => <option>{s}</option>)}</select>
            <select value={ds} onChange={e => { setDs((e.target as HTMLSelectElement).value); setPage(1); }} aria-label="Data source"><option value="">Data source: all</option>{Object.entries(W.logSources).map(([k, v]) => <option value={k}>{String(v)}</option>)}</select>
            <select value={origin} onChange={e => { setOrigin((e.target as HTMLSelectElement).value); setPage(1); }} aria-label="Origin"><option value="">Origin: all</option><option value="simulator">Shift simulator</option><option value="case">CaseDesk cases</option></select></div>
          <p class="px-sub">{list.length} strategies</p>
          <ul class="ads-ul">{list.slice((pg - 1) * PER, pg * PER).map(a => <li><button class={cur?.id === a.id ? "on" : ""} onClick={() => setSel(a.id)}><span class="ads-sev" style={{ background: SEVC[a.sev] }} /><b>{a.title}</b><small class="px-sub">{a.code ?? a.id} · {a.score}%</small></button></li>)}</ul>
          <Pager page={pg} pages={pages} set={setPage} />
        </div>
        <article class="px-panel ads-doc">{!cur ? <p class="px-sub">Choose a strategy to read its ADS.</p> : <>
          <div class="dsh-head"><div><h2>{cur.title}</h2><p class="px-sub">{cur.code ?? cur.id} · version {cur.version} · last tuned {cur.tuned} · owner {W.people[cur.owner]?.[0] ?? cur.owner}</p></div>
            <button class="px-btn sm" onClick={() => download(`${cur.code ?? cur.id}-ADS.md`, adsMarkdown(cur, W, att), "text/markdown")}>Download .md</button></div>
          <div class="px-row"><span class="ws-chip" style={{ borderColor: SEVC[cur.sev], color: SEVC[cur.sev] }}>{cur.sev}</span><span class="ws-chip ok">{cur.status}</span>{(cur.attack ?? []).map((t: string) => <span class="ws-chip" title={att[t] ?? ""}>{t}{att[t] ? " · " + att[t] : ""}</span>)}{(cur.ds ?? []).map((d: string) => <span class="ws-chip">{W.logSources[d] ?? d}</span>)}</div>
          <div class="ads-score"><span>ADS completeness</span><span class="pg-bar"><i style={{ width: cur.score + "%", background: cur.score >= 80 ? "#22c55e" : cur.score >= 60 ? "#eab308" : "#ef4444" }} /></span><b>{cur.score}%</b></div>
          {ADS_ORDER.map(s => <section class="ads-sec"><h3>{ADS_LABEL[s]}</h3><p>{cur.ads?.[s] || <span class="px-sub">Not written yet — a gap to close in detection engineering.</span>}</p></section>)}
          {(cur.impl ?? []).length > 0 && <section class="ads-sec"><h3>Implemented by</h3><ul>{cur.impl.map((id: string) => <li><a href={(w.CDA_ROOT ?? "") + `detections/rule/${id}.html`}>{id} — {W.rules.find((r: any) => r.id === id)?.title ?? ""}</a></li>)}</ul></section>}
          <section class="ads-sec"><h3>Alerts from this rule in SentinelDesk ({fired.length})</h3>{fired.length ? <ul class="inv-al">{fired.slice(0, 30).map(a => <li><span style={{ color: SEVC[a.sev] }}>●</span> <a href={"#case/" + encodeURIComponent(a.k)}>#{(a as any).label ?? a.id}</a> <span class="px-sub">{a.t.slice(0, 16).replace("T", " ")}{st.closed[a.k] ? ` · you closed it ${st.closed[a.k].verdict}` : ""}</span></li>)}</ul> : <p class="px-sub">No alert in the queue uses this exact rule name.</p>}</section>
        </>}</article>
      </div>
    </section>
  );
}

/* ================================================================ Risk Register */
export function RiskRegister({ P, st, fo }: any) {
  const W = useWorkspace(true);
  const [cat, setCat] = useState(""); const [stat, setStat] = useState(""); const [over, setOver] = useState(false); const [cellF, setCellF] = useState<[number, number] | null>(null);
  const [sel, setSel] = useState<string | null>(null);
  const live = useMemo(() => (W ? riskLive(W.risks as WRisk[], P.alerts, st.closed, fo) : []), [W, st.closed, fo]);
  const person = (id: string) => W?.people[id]?.[0] ?? id;
  const list = live.filter(r => (!cat || r.category === cat) && (!stat || r.status === stat) && (!over || r.liveResidual > (W?.appetite ?? 10)) && (!cellF || (r.liveL === cellF[0] && r.impact === cellF[1])));
  const { sorted, th } = useSort(list, (r: any, k) => (k === "res" ? r.liveResidual : k === "inh" ? r.inherent : k === "owner" ? person(r.owner) : r[k]), "res");
  if (!W) return <p class="px-empty">Loading the risk register…</p>;
  const today = W.clock.slice(0, 10);
  const rows = [...sorted].reverse();
  const K = { n: live.length, over: live.filter(r => r.liveResidual > W.appetite).length, acc: live.filter(r => r.status === "Accepted").length, overdue: live.flatMap(r => r.actions ?? []).filter((a: any) => a.status !== "Done" && a.due < today).length, kri: live.flatMap(r => r.kriLive).filter(k => k.level === "red").length, amber: live.flatMap(r => r.kriLive).filter(k => k.level === "amber").length, inc: live.reduce((s, r) => s + r.incidents.length, 0) };
  const heat = (key: "inh" | "res") => <div class="rk-heat"><div /><>{[1, 2, 3, 4, 5].map(i => <div class="px-sub rk-ax">I{i}</div>)}</>
    {[5, 4, 3, 2, 1].map(l => <><div class="px-sub rk-ax">L{l}</div>{[1, 2, 3, 4, 5].map(i => { const n = live.filter(r => (key === "inh" ? r.likelihood : r.liveL) === l && r.impact === i).length; const v = l * i; const on = key === "res" && cellF?.[0] === l && cellF?.[1] === i;
      return <button class={"rk-cell" + (on ? " on" : "")} disabled={key === "inh" || !n} style={{ background: v > 15 ? "#7f1d1d" : v > W.appetite ? "#7c2d12" : v > 5 ? "#713f12" : "#14532d" }} onClick={() => setCellF(on ? null : [l, i])} aria-label={`Likelihood ${l}, impact ${i}: ${n} risks`}>{n || ""}</button>; })}</>)}</div>;
  const cur = live.find(r => r.id === sel);
  return (
    <section class="rk">
      <div class="px-panel dsh-head"><div><h1 class="px-h">Risk Register</h1><p class="px-sub">Information-security risk register (ISO/IEC 27005 style) as of {today}. Residual likelihood falls as treating controls become effective and rises with confirmed incidents — including the true positives <b>you</b> close in SentinelDesk. Appetite: residual score ≤ {W.appetite}.</p></div>
        <button class="px-btn" onClick={() => download("risk-register.csv", csvOf(rows.map(r => ({ ID: r.id, Risk: r.title, Category: r.category ?? "", Owner: person(r.owner), Likelihood: r.likelihood, Impact: r.impact, Inherent: r.inherent, "Residual likelihood": r.liveL, Residual: r.liveResidual, Treatment: r.option ?? "", Status: r.status ?? "", "Next review": r.nextReview ?? "" }))))}>Export CSV</button></div>
      <div class="dsh-cards">{[["Risks", K.n], ["Above appetite", K.over], ["Accepted", K.acc], ["Overdue actions", K.overdue], ["KRIs red · amber", `${K.kri} · ${K.amber}`], ["SOC incidents linked", K.inc]].map(([l, v], i) => <div class="px-panel dsh-card"><span>{l}</span><b class={(i === 1 || i === 3) && Number(v) ? "bad" : ""}>{v}</b></div>)}</div>
      <div class="dsh-grid"><div class="px-panel"><h2>Inherent risk</h2>{heat("inh")}</div><div class="px-panel"><h2>Residual risk (live){cellF && <button class="spl-link" onClick={() => setCellF(null)}> · clear cell filter</button>}</h2>{heat("res")}</div></div>
      <div class="px-panel"><div class="inv-bar"><select value={cat} onChange={e => setCat((e.target as HTMLSelectElement).value)} aria-label="Category"><option value="">Category: all</option>{[...new Set(live.map(r => r.category).filter(Boolean))].sort().map(c => <option>{c}</option>)}</select>
        <select value={stat} onChange={e => setStat((e.target as HTMLSelectElement).value)} aria-label="Status"><option value="">Status: all</option>{[...new Set(live.map(r => r.status).filter(Boolean))].map(c => <option>{c}</option>)}</select>
        <label class="px-sub"><input type="checkbox" checked={over} onChange={e => setOver((e.target as HTMLInputElement).checked)} /> Above appetite only</label></div>
        <div class="px-tw"><table class="px-t rk-t"><thead><tr>{th("id", "ID")}{th("title", "Risk")}{th("category", "Category")}{th("owner", "Owner")}{th("inh", "Inherent")}<th class="inv-th"><button disabled>Controls</button></th>{th("res", "Residual")}{th("option", "Treatment")}{th("status", "Status")}<th class="inv-th"><button disabled title="Confirmed SentinelDesk incidents linked to this risk">SOC</button></th></tr></thead>
          <tbody>{rows.map(r => { const eff = r.controls.filter((c: any) => c.status === "effective").length; return <tr class={"px-click" + (sel === r.id ? " on" : "")} onClick={() => setSel(r.id)} tabIndex={0} onKeyDown={e => e.key === "Enter" && setSel(r.id)}>
            <td class="px-mono px-nowrap">{r.id.replace("risk-", "R-").toUpperCase()}</td><td>{r.title}</td><td>{r.category ?? "—"}</td><td>{person(r.owner)}</td><td><span class="rk-sc" data-v={r.inherent}>{r.likelihood}×{r.impact}={r.inherent}</span></td><td>{eff}/{r.controls.length} effective</td>
            <td><span class={"rk-sc" + (r.liveResidual > W.appetite ? " over" : "")}>{r.liveL}×{r.impact}={r.liveResidual}</span>{r.liveL > r.residualLikelihood && <small class="bad"> ▲ incidents</small>}</td><td>{r.option ?? "—"}</td><td>{r.status ?? "—"}</td><td>{r.incidents.length ? <span class="bad">{r.incidents.length}</span> : "0"}</td></tr>; })}</tbody></table></div></div>
      {cur && <div class="px-panel rk-detail" role="region" aria-label={`Risk ${cur.title}`}>
        <div class="dsh-head"><div><h2>{cur.title}</h2><p class="px-sub">{cur.id.replace("risk-", "R-").toUpperCase()} · {cur.category} · owner {person(cur.owner)} ({W.people[cur.owner]?.[1] ?? ""}) · identified from: {cur.source ?? "—"} · reviewed {cur.reviewed ?? "—"}, next review {cur.nextReview ?? "—"}</p></div><button class="px-btn sm" onClick={() => setSel(null)} aria-label="Close risk">✕</button></div>
        <div class="dsh-grid"><dl class="inv-dl"><dt>Threat</dt><dd>{cur.threat ?? "—"}</dd><dt>Vulnerability</dt><dd>{cur.vulnerability ?? "—"}</dd><dt>Consequence</dt><dd>{cur.consequence ?? "—"}</dd><dt>Assets &amp; services</dt><dd>{cur.assets.map((a: string) => W.services[a] ?? W.processes[a] ?? a).join(", ")}</dd></dl>
          <dl class="inv-dl"><dt>Inherent</dt><dd>L{cur.likelihood} × I{cur.impact} = {cur.inherent}</dd><dt>Residual (controls)</dt><dd>L{cur.residualLikelihood} × I{cur.impact} = {cur.residual}</dd><dt>Residual (live)</dt><dd class={cur.liveResidual > W.appetite ? "bad" : "ok"}>L{cur.liveL} × I{cur.impact} = {cur.liveResidual} {cur.liveResidual > W.appetite ? "— above appetite" : "— within appetite"}</dd><dt>Treatment</dt><dd><b>{cur.option}</b> — {cur.treatment}</dd></dl></div>
        <h3 class="pg-h3">Treating controls</h3><ul class="ir-ents">{cur.controls.map((c: any) => <li class={c.status === "effective" ? "ok" : c.status === "partially effective" ? "" : "bad"}>{c.status === "effective" ? "✓" : c.status === "partially effective" ? "◐" : "✗"} {c.id} {c.title} — {c.status}</li>)}</ul>
        <h3 class="pg-h3">Action plan</h3><div class="px-tw"><table class="px-t"><thead><tr><th>Action</th><th>Owner</th><th>Due</th><th>Status</th></tr></thead><tbody>{(cur.actions ?? []).map((a: any) => <tr><td>{a.text}</td><td>{person(a.owner)}</td><td class={a.status !== "Done" && a.due < today ? "bad" : ""}>{a.due}{a.status !== "Done" && a.due < today ? " · overdue" : ""}</td><td>{a.status}</td></tr>)}</tbody></table></div>
        <h3 class="pg-h3">Key risk indicators</h3><div class="px-tw"><table class="px-t"><thead><tr><th>KRI</th><th>Value</th><th>Target</th><th>Tolerance</th><th>Status</th></tr></thead><tbody>{cur.kriLive.map(k => <tr><td>{k.name}</td><td>{k.value} {k.unit}</td><td>{k.direction === "below" ? "≥" : "≤"} {k.threshold} {k.unit}</td><td>{k.direction === "below" ? "≥" : "≤"} {k.limit ?? k.threshold} {k.unit}</td><td><span class={"rk-kri " + k.level}>{k.level}</span></td></tr>)}</tbody></table></div>
        {(cur.acceptances?.length ?? 0) > 0 && <><h3 class="pg-h3">Risk acceptances</h3><ul>{(cur.acceptances ?? []).map((a: any) => <li>{a.id} until {a.expires} ({a.expired ? <span class="bad">expired</span> : "valid"}) — approved by {person(a.approver)}: {a.reason}</li>)}</ul></>}
        <h3 class="pg-h3">Linked SOC incidents ({cur.incidents.length})</h3>{cur.incidents.length ? <ul class="inv-al">{cur.incidents.map((a: PAlert) => <li><span style={{ color: SEVC[a.sev] }}>●</span> <a href={"#case/" + encodeURIComponent(a.k)}>{a.rule}</a> <span class="px-sub">{a.t.slice(0, 10)}</span></li>)}</ul> : <p class="px-sub">No confirmed true positive matches this risk yet. Close alerts in SentinelDesk and they appear here.</p>}
      </div>}
    </section>
  );
}
