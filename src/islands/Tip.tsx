/** @jsxImportSource preact */
/**
 * TIP islands (Phase 6): indicator browser (filters, watchlist, exports, imports, rule drafts), indicator detail with
 * enrichment panels and real sightings, bulk lookup with defang/refang, and the feed-ingestion simulator.
 * Everything runs offline from assets/data/tip.js; learner changes live in localStorage ("soc-tip").
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import { buildTip, VERDICT_RANK, type TipIndicator, type Indicator, type AllowEntry } from "../lib/ti/model.ts";
import { extract, defang, refang, classify, TYPE_LABEL, type IType } from "../lib/ti/classify.ts";
import { toStix, fromStix } from "../lib/ti/stix.ts";
import { toMisp, fromMisp } from "../lib/ti/misp.ts";
import { ruleDraft, RULE_TYPES } from "../lib/ti/rule.ts";
import { ingestBatch, type FeedEntry, type IngestState, type IngestResult } from "../lib/ti/feeds.ts";
import { toCsv, parseCsv } from "../lib/cmdb/csv.ts";
import { addVersion, DRAFT_KEY, type DraftStore } from "../lib/detection/drafts.ts";

export interface TipBlob { observed: Indicator[]; intel: Indicator[]; objects: any; feeds: { feeds: any[]; allowlist: AllowEntry[]; entries: FeedEntry[] }; enrichment: any; attack: Record<string, string> }
interface Local { watch: Record<string, { at: string; by: string }>; allow: Record<string, string>; imported: Indicator[]; ingest?: IngestState; ingestLog?: IngestResult["counts"][] }
export const TIP_KEY = "soc-tip";
const loadLocal = (): Local => { try { return { watch: {}, allow: {}, imported: [], ...JSON.parse(localStorage.getItem(TIP_KEY) || "{}") }; } catch { return { watch: {}, allow: {}, imported: [] }; } };
const saveLocal = (l: Local) => { try { localStorage.setItem(TIP_KEY, JSON.stringify(l)); return true; } catch { return false; } };
const me = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "Analyst"; } catch { return "Analyst"; } };
const download = (name: string, type: string, text: string) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); };

/** the TIP as this learner sees it: data + local allow-list additions + imported indicators */
export function useTip(blob: TipBlob) {
  const [local, setLocal] = useState<Local>(loadLocal);
  const tip = useMemo(() => {
    const allow = [...blob.feeds.allowlist, ...Object.entries(local.allow).map(([value, reason]) => ({ value, match: "exact" as const, reason: `Added by ${me()}: ${reason}`, owner: "per-soc-lead", review: "" }))];
    const list = buildTip({ observed: blob.observed, intel: [...blob.intel, ...local.imported], feeds: blob.feeds.feeds, allowlist: allow, asOf: blob.objects.asOf });
    return { list, byKey: new Map(list.map(i => [`${i.type}|${i.value.toLowerCase()}`, i])), byId: new Map(list.map(i => [i.id, i])), allow };
  }, [blob, local.allow, local.imported]);
  const update = (f: (l: Local) => Local) => setLocal(l => { const n = f(l); saveLocal(n); return n; });
  return { ...tip, local, update };
}

export const vClass = (v: string) => `vp v-${v}`;
const STATUS_HELP: Record<string, string> = { active: "valid and in use", expired: "past its valid-until date: keep for history, do not block on it", revoked: "withdrawn by the source", "allow-listed": "matches the allow-list: never alert or block on it" };
const campaignName = (blob: TipBlob, id?: string | null) => blob.objects.campaigns.find((c: any) => c.id === id)?.name ?? id ?? "";
const actorName = (blob: TipBlob, code?: string | null) => blob.objects.actors.find((a: any) => a.code === code)?.name ?? "";

function exportFiles(blob: TipBlob, sel: TipIndicator[], kind: "stix" | "misp" | "csv", label: string) {
  const day = blob.objects.asOf.slice(0, 10);
  if (kind === "stix") { const camps = new Set(sel.flatMap(i => [i.campaign, ...(i.campaigns ?? [])].filter(Boolean))); const O = blob.objects;
    const b = toStix(sel, { campaigns: O.campaigns.filter((c: any) => camps.has(c.id)), actors: O.actors.filter((a: any) => O.campaigns.some((c: any) => camps.has(c.id) && c.actor === a.id)), malware: O.malware.filter((m: any) => sel.some(i => i.malware?.includes(m.id))), relationships: O.relationships, reports: O.reports.filter((r: any) => camps.has(r.campaign)), techniques: Object.fromEntries(Object.entries(blob.attack).map(([k, v]) => [k, { name: v }])) });
    return download(`tip-${label}.stix.json`, "application/json", JSON.stringify(b, null, 1)); }
  if (kind === "misp") return download(`tip-${label}.misp.json`, "application/json", JSON.stringify(toMisp(sel, `Dark Souls TIP export: ${label}`, day), null, 1));
  download(`tip-${label}.csv`, "text/csv", toCsv(["id", "type", "value", "verdict", "status", "confidence", "score", "tlp", "first_seen", "last_seen", "valid_until", "campaign", "actor", "feeds", "sightings"],
    sel.map(i => [i.id, i.type, i.value, i.verdict, i.status, i.confidence, i.score, i.tlp, i.firstSeen, i.lastSeen, i.validUntil, i.campaign ?? "", i.actor ?? "", (i.feeds ?? []).join(";"), i.sightings?.length ?? 0])));
}

/** create a rule draft in the detection editor's store and open the editor on it */
function draftRule(sel: TipIndicator[], root: string, label: string): string | null {
  let store: DraftStore; try { store = JSON.parse(localStorage.getItem(DRAFT_KEY) || '{"rules":{}}'); } catch { store = { rules: {} }; }
  let n = 901; while (store.rules[`det-${n}`]) n++;
  const id = `det-${n}`, r = ruleDraft(id, sel, new Date().toISOString().slice(0, 10), label);
  if ("error" in r) return r.error;
  const next = addVersion(store, id, { at: new Date().toISOString(), by: me(), yaml: r.yaml, note: "from the TIP" });
  try { localStorage.setItem(DRAFT_KEY, JSON.stringify(next)); } catch { return "Browser storage is disabled or full."; }
  location.href = `${root}detections/editor.html#${id}`;
  return null;
}

/* ============================================================ indicator browser */
const PAGE = 100;
export function TipBrowser({ blob, root }: { blob: TipBlob; root: string }) {
  const T = useTip(blob);
  const init = new URLSearchParams(location.hash.slice(1));
  const [f, setF] = useState<Record<string, string>>({ q: init.get("q") ?? "", type: init.get("type") ?? "", verdict: init.get("verdict") ?? "", status: init.get("status") ?? "", actor: init.get("actor") ?? "", campaign: init.get("campaign") ?? "", feed: init.get("feed") ?? "", src: init.get("src") ?? "", sighted: init.get("sighted") ?? "", watch: init.get("watch") ?? "" });
  const [page, setPage] = useState(0);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState("");
  const [imp, setImp] = useState<{ rows: Indicator[]; errors: string[]; dupes: number } | null>(null);
  useEffect(() => { const p = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); history.replaceState(null, "", "#" + p.toString()); setPage(0); }, [f]);
  const rows = useMemo(() => {
    const q = refang(f.q.trim().toLowerCase());
    return T.list.filter(i => (!f.type || i.type === f.type) && (!f.verdict || i.verdict === f.verdict) && (!f.status || i.status === f.status) && (!f.actor || i.actor === f.actor)
      && (!f.campaign || i.campaign === f.campaign || i.campaigns?.includes(f.campaign)) && (!f.feed || i.feeds?.includes(f.feed)) && (!f.src || (f.src === "imported" ? !!(i as any).imported : i.origin === f.src))
      && (!f.sighted || !!i.sightings?.length === (f.sighted === "yes")) && (!f.watch || !!T.local.watch[i.id])
      && (!q || i.value.toLowerCase().includes(q) || (i.desc ?? "").toLowerCase().includes(q) || i.id.includes(q)))
      .sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict] || b.score - a.score || a.value.localeCompare(b.value));
  }, [T.list, f, T.local.watch]);
  const shown = rows.slice(page * PAGE, page * PAGE + PAGE);
  const chosen = () => (sel.size ? rows.filter(i => sel.has(i.id)) : rows);
  const set = (k: string) => (e: Event) => setF({ ...f, [k]: (e.target as HTMLInputElement).value });
  const types = [...new Set(T.list.map(i => i.type))].sort() as IType[];
  const onImport = async (file: File) => {
    const text = await file.text(); let res: { indicators: any[]; errors: string[] };
    try { const j = JSON.parse(text); res = j.type === "bundle" ? fromStix(j) : fromMisp(j); }
    catch { const recs = parseCsv(text); const h = recs[0]?.map(x => x.trim().toLowerCase()) ?? []; const vi = h.indexOf("value"), ti = h.indexOf("type"), di = h.indexOf("verdict");
      res = { indicators: [], errors: vi < 0 ? ["CSV needs a header with at least a 'value' column"] : [] };
      if (vi >= 0) for (const r of recs.slice(1)) { const v = refang((r[vi] ?? "").trim()); if (!v) continue; const t = (ti >= 0 && r[ti] ? r[ti] : classify(v)) as IType; if (!t || !classify(v, t)) { res.errors.push(`'${v}' is not a valid indicator`); continue; } res.indicators.push({ type: t, value: v, verdict: ["malicious", "suspicious", "clean"].includes(r[di]) ? r[di] : "suspicious", tlp: "TLP:AMBER" }); } }
    const now = new Date().toISOString().replace(/\.\d+Z$/, "Z"); let dupes = 0;
    const out: Indicator[] = [];
    for (const x of res.indicators) { if (T.byKey.has(`${x.type}|${x.value.toLowerCase()}`) || out.some(o => o.type === x.type && o.value.toLowerCase() === x.value.toLowerCase())) { dupes++; continue; }
      out.push({ id: `ioc-imp-${x.type}-${Math.abs([...x.value].reduce((h, c) => (h * 31 + c.charCodeAt(0)) | 0, 7)).toString(36)}`, type: x.type, value: x.value, verdict: x.verdict === "clean" ? "suspicious" : x.verdict, src: "intel", campaigns: [], techniques: [], firstSeen: now, lastSeen: now, validUntil: x.validUntil ?? new Date(Date.now() + 90 * 864e5).toISOString().replace(/\.\d+Z$/, "Z"), tlp: x.tlp, feeds: [], desc: `Imported from ${file.name}`, imported: true } as any); }
    setImp({ rows: out, errors: res.errors, dupes });
  };
  const toggleWatch = (ids: string[], on: boolean) => T.update(l => { const w = { ...l.watch }; for (const id of ids) on ? (w[id] = { at: new Date().toISOString(), by: me() }) : delete w[id]; return { ...l, watch: w }; });
  const ruleOk = chosen().some(i => RULE_TYPES.includes(i.type));
  return <div>
    <div class="filters">
      <input type="search" aria-label="Search indicators" placeholder="Value, defanged value, description or ID" value={f.q} onInput={set("q")} style="flex:1 1 240px" />
      <select aria-label="Type" value={f.type} onChange={set("type")}><option value="">All types</option>{types.map(t => <option value={t}>{TYPE_LABEL[t]}</option>)}</select>
      <select aria-label="Verdict" value={f.verdict} onChange={set("verdict")}><option value="">Any verdict</option>{["malicious", "suspicious", "unknown", "clean", "reference"].map(v => <option>{v}</option>)}</select>
      <select aria-label="Status" value={f.status} onChange={set("status")}><option value="">Any status</option>{["active", "expired", "revoked", "allow-listed"].map(v => <option>{v}</option>)}</select>
      <select aria-label="Actor" value={f.actor} onChange={set("actor")}><option value="">Any actor</option>{blob.objects.actors.map((a: any) => <option value={a.code}>{a.name}</option>)}</select>
      <select aria-label="Campaign" value={f.campaign} onChange={set("campaign")}><option value="">Any campaign</option>{blob.objects.campaigns.map((c: any) => <option value={c.id}>{c.name}</option>)}</select>
      <select aria-label="Feed" value={f.feed} onChange={set("feed")}><option value="">Any feed</option>{blob.feeds.feeds.map(x => <option value={x.id}>{x.name}</option>)}</select>
      <select aria-label="Origin" value={f.src} onChange={set("src")}><option value="">Observed and intel</option><option value="observed">Observed in Dark Souls</option><option value="intel">Intel only</option><option value="imported">Imported by me</option></select>
      <select aria-label="Sighted" value={f.sighted} onChange={set("sighted")}><option value="">Sighted or not</option><option value="yes">Sighted in our logs</option><option value="no">Not sighted</option></select>
      <label><input type="checkbox" checked={!!f.watch} onChange={e => setF({ ...f, watch: (e.target as HTMLInputElement).checked ? "1" : "" })} /> My watchlist</label>
    </div>
    <div class="filters">
      <span class="mut">{rows.length.toLocaleString("en")} indicators{sel.size ? ` · ${sel.size} selected` : ""} · actions apply to {sel.size ? "the selection" : "all filtered rows"}</span>
      <button class="btn" type="button" onClick={() => exportFiles(blob, chosen(), "stix", "export")}>Export STIX 2.1</button>
      <button class="btn" type="button" onClick={() => exportFiles(blob, chosen(), "misp", "export")}>Export MISP JSON</button>
      <button class="btn" type="button" onClick={() => exportFiles(blob, chosen(), "csv", "export")}>Export CSV</button>
      <button class="btn" type="button" disabled={!sel.size} onClick={() => { toggleWatch([...sel], true); setMsg(`${sel.size} added to your watchlist.`); }}>Watch</button>
      <button class="btn" type="button" disabled={!sel.size} onClick={() => { toggleWatch([...sel], false); setMsg(`${sel.size} removed from your watchlist.`); }}>Unwatch</button>
      <button class="btn pri" type="button" disabled={!ruleOk} title={ruleOk ? "Draft a detection rule from these indicators" : "Select IPs, domains, URLs, emails, SHA-256 hashes, file names, registry keys or user agents"} onClick={() => { const e = draftRule(chosen().slice(0, 200), root, f.campaign ? campaignName(blob, f.campaign) : "selected indicators"); if (e) setMsg(e); }}>Suggest a detection rule</button>
      <label class="btn">Import STIX / MISP / CSV<input type="file" accept=".json,.csv,.txt" hidden onChange={e => { const fl = (e.target as HTMLInputElement).files?.[0]; if (fl) onImport(fl); (e.target as HTMLInputElement).value = ""; }} /></label>
    </div>
    <p class="mut" role="status" aria-live="polite">{msg}</p>
    {imp && <div class="kpi" style="margin:8px 0"><b style="font-size:16px">Import preview: {imp.rows.length} new indicator(s), {imp.dupes} already in the TIP (deduplicated), {imp.errors.length} problem(s)</b>
      {imp.errors.length > 0 && <ul class="warn">{imp.errors.slice(0, 8).map(x => <li>{x}</li>)}</ul>}
      <ul>{imp.rows.slice(0, 8).map(r => <li><code>{r.type}</code> {defang(r.value)} — {r.verdict}</li>)}</ul>
      <button class="btn pri" type="button" disabled={!imp.rows.length} onClick={() => { T.update(l => ({ ...l, imported: [...l.imported, ...imp.rows] })); setMsg(`${imp.rows.length} indicator(s) imported into this browser's TIP.`); setImp(null); }}>Add to my TIP</button> <button class="btn" type="button" onClick={() => setImp(null)}>Cancel</button>
      {T.local.imported.length > 0 && <> <button class="btn" type="button" onClick={() => { T.update(l => ({ ...l, imported: [] })); setImp(null); setMsg("Imported indicators removed."); }}>Remove all my imports ({T.local.imported.length})</button></>}
    </div>}
    <div class="tw"><table class="t" id="tip-table">
      <tr><th><input type="checkbox" aria-label="Select this page" onChange={e => { const s = new Set(sel); for (const i of shown) (e.target as HTMLInputElement).checked ? s.add(i.id) : s.delete(i.id); setSel(s); }} /></th><th>Indicator</th><th>Type</th><th>Verdict</th><th>Status</th><th class="n">Conf.</th><th class="n">Score</th><th>Campaign / actor</th><th class="n">Feeds</th><th class="n">Sightings</th><th>Last seen</th></tr>
      {shown.map(i => <tr data-row>
        <td><input type="checkbox" aria-label={`Select ${i.value}`} checked={sel.has(i.id)} onChange={e => { const s = new Set(sel); (e.target as HTMLInputElement).checked ? s.add(i.id) : s.delete(i.id); setSel(s); }} /></td>
        <td style="max-width:420px;overflow-wrap:anywhere"><a href={`indicator.html#${i.id}`}><code style="color:inherit">{defang(i.value)}</code></a>{T.local.watch[i.id] && <span class="chip">watching</span>}{(i as any).imported && <span class="chip">imported</span>}{i.desc && <><br /><span class="mut">{i.desc}</span></>}</td>
        <td>{TYPE_LABEL[i.type] ?? i.type}</td><td><span class={vClass(i.verdict)}>{i.verdict}</span>{i.role && <span class="chip">{i.role}</span>}</td>
        <td title={STATUS_HELP[i.status]}>{i.status}</td><td class="n">{i.confidence}</td><td class="n"><b>{i.score}</b></td>
        <td>{i.campaign ? campaignName(blob, i.campaign) : ""}{i.actor && <><br /><span class="mut">{actorName(blob, i.actor)}</span></>}</td>
        <td class="n">{i.feeds?.length ?? 0}</td><td class="n">{i.sightings?.length ?? 0}</td><td>{i.lastSeen.slice(0, 10)}</td></tr>)}
    </table></div>
    <div class="filters"><button class="btn" type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span class="mut">Page {page + 1} of {Math.max(1, Math.ceil(rows.length / PAGE))}</span><button class="btn" type="button" disabled={(page + 1) * PAGE >= rows.length} onClick={() => setPage(page + 1)}>Next</button></div>
  </div>;
}

/* ============================================================ indicator detail */
export function TipDetail({ blob, root, rows }: { blob: TipBlob; root: string; rows: ((ref: string) => Record<string, unknown> | undefined) | null }) {
  const T = useTip(blob);
  const [id, setId] = useState(decodeURIComponent(location.hash.slice(1)));
  const [msg, setMsg] = useState("");
  useEffect(() => { const h = () => setId(decodeURIComponent(location.hash.slice(1))); addEventListener("hashchange", h); return () => removeEventListener("hashchange", h); }, []);
  const i = T.byId.get(id) ?? T.list.find(x => x.value.toLowerCase() === refang(id).toLowerCase());
  if (!i) return <p>No indicator <code>{id || "(none)"}</code> in the TIP. <a href="indicators.html">Browse indicators</a> or try the <a href="../tip.html#lookup">bulk lookup</a>. Unknown is not the same as clean.</p>;
  const O = blob.objects, E = blob.enrichment;
  const camp = O.campaigns.find((c: any) => c.id === i.campaign), actor = O.actors.find((a: any) => a.code === i.actor);
  const host = i.type === "url" ? i.value.replace(/^[a-z]+:\/\//i, "").split(/[/?#:]/)[0] : i.type === "email" ? i.value.split("@")[1] : i.value;
  const whois = E.domains[host] ?? (i.type === "domain" ? E.domains[i.value] : null), ipE = E.ips[i.value];
  const file = E.files[i.value] ?? Object.values(E.files).find((f: any) => [f.md5, f.sha1, f.ssdeep, f.name].includes(i.value)) as any;
  const pdnsRev = (i.type === "ip" || i.type === "ipv6") ? Object.entries(E.domains).filter(([, d]: any) => d.pdns.some((p: any) => p.value === i.value)).map(([dn]) => dn) : [];
  const related = T.list.filter(x => x.id !== i.id && ((i.campaign && (x.campaign === i.campaign || x.campaigns?.includes(i.campaign))) || (whois && whois.pdns.some((p: any) => p.value === x.value)) || pdnsRev.includes(x.value))).slice(0, 30);
  const rules = O.relationships.filter((r: any) => r.type === "detects" && (r.target === i.campaign || i.campaigns?.includes(r.target))).map((r: any) => r.source);
  const feeds = blob.feeds.feeds.filter(f => i.feeds?.includes(f.id));
  const reports = O.reports.filter((r: any) => r.campaign === i.campaign || i.campaigns?.includes(r.campaign));
  const entity = (x: string) => { const m = x.match(/^(case|alert)-/); return m ? `${root}entity/${m[1]}/${x}.html` : null; };
  const watching = !!T.local.watch[i.id];
  return <div>
    <div class="ihead" style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
      <div class="kpi" style="min-width:110px;text-align:center"><b>{i.score}</b>score</div>
      <div style="min-width:0;flex:1"><div class="mut">{TYPE_LABEL[i.type]} · {i.origin === "observed" ? "observed in Dark Souls" : (i as any).imported ? "imported by you" : "intelligence"} · <code>{i.id}</code></div>
        <h2 style="overflow-wrap:anywhere;margin:4px 0"><code style="color:inherit;font-size:20px">{defang(i.value)}</code></h2>
        <span class={vClass(i.verdict)}>{i.verdict}</span> <span class="chip" title={STATUS_HELP[i.status]}>{i.status}</span> <span class="chip">{i.tlp}</span> <span class="chip">confidence {i.confidence}</span>{i.role && <span class="chip">{i.role}</span>}{watching && <span class="chip">on your watchlist</span>}</div>
    </div>
    <p class="mut">Value as typed: <code>{i.value}</code> — the defanged form above is safe to paste into tickets and chat.</p>
    {i.desc && <p>{i.desc}</p>}
    {i.allow && <p class="warn">Allow-listed: {i.allow.reason}. Alerts and blocks on this value are suppressed.</p>}
    {i.revoked && <p class="warn">Revoked {i.revoked.at.slice(0, 10)}: {i.revoked.reason}</p>}
    <div class="filters">
      <button class="btn" type="button" onClick={() => T.update(l => { const w = { ...l.watch }; watching ? delete w[i.id] : (w[i.id] = { at: new Date().toISOString(), by: me() }); return { ...l, watch: w }; })}>{watching ? "Remove from watchlist" : "Add to watchlist"}</button>
      <button class="btn" type="button" onClick={() => { const r = prompt("Why is this value known-good? (e.g. our supplier's mail server)"); if (r) { T.update(l => ({ ...l, allow: { ...l.allow, [i.value]: r } })); setMsg("Added to your allow-list."); } }}>Allow-list…</button>
      <button class="btn pri" type="button" disabled={!RULE_TYPES.includes(i.type)} onClick={() => { const e = draftRule([i], root, defang(i.value)); if (e) setMsg(e); }}>Suggest a detection rule</button>
      <button class="btn" type="button" onClick={() => exportFiles(blob, [i], "stix", i.id)}>STIX 2.1</button>
      <button class="btn" type="button" onClick={() => exportFiles(blob, [i], "misp", i.id)}>MISP</button>
      <span class="mut" role="status">{msg}</span>
    </div>
    <div class="cols">
      <section><h2>Lifecycle & sources</h2>
        <table class="t"><tr><td>First seen</td><td>{i.firstSeen}</td></tr><tr><td>Last seen</td><td>{i.lastSeen} ({i.ageDays >= 0 ? `${i.ageDays} days before` : `${-i.ageDays} days after`} the company clock)</td></tr><tr><td>Valid until</td><td>{i.validUntil}</td></tr><tr><td>Kill chain</td><td>{i.killChain ?? "—"}</td></tr></table>
        <h3>Feeds ({feeds.length})</h3>{feeds.length ? <ul>{feeds.map(f => <li><a href={`feeds.html#${f.id}`}>{f.name}</a> — reliability {f.reliability}{f.credibility}</li>)}</ul> : <p class="mut">No feed reports it.</p>}
        {(i.sources ?? []).length > 0 && <><h3>Seen in records</h3><p>{i.sources!.map(s => { const h = entity(s); return h ? <a class="chip" href={h}>{s.replace(/^(case|alert)-/, "")}</a> : <span class="chip">{s}</span>; })}</p></>}
        {(camp || actor) && <><h3>Attribution</h3><p>{camp && <><a href={`actors.html#${camp.id}`}>{camp.name}</a> · </>}{actor && <a href={`actors.html#${actor.id}`}>{actor.name}</a>}{i.campaigns && i.campaigns.length > 1 && <span class="mut"> · also in {i.campaigns.length - 1} other campaign(s)</span>}</p></>}
        {(i.techniques ?? []).length > 0 && <><h3>ATT&CK</h3><p>{i.techniques!.map(t => <span class="chip" title={blob.attack[t]}>{t} {blob.attack[t]}</span>)}</p></>}
        {rules.length > 0 && <><h3>Detections</h3><p>{rules.map((r: string) => <a class="chip" href={`${root}detections/rule/${r}.html`}>{r}</a>)}</p></>}
        {reports.length > 0 && <><h3>Reports</h3><ul>{reports.map((r: any) => <li><a href={`reports.html#${r.id}`}>{r.title}</a> <span class="mut">{r.tlp}</span></li>)}</ul></>}
      </section>
      <section><h2>Enrichment</h2>
        {ipE && <><h3>ASN & geo (fictional)</h3><table class="t"><tr><td>ASN</td><td>AS{ipE.asn} {ipE.org} ({ipE.kind})</td></tr><tr><td>Country</td><td>{ipE.country}</td></tr><tr><td>Reverse DNS</td><td>{ipE.rdns ?? "—"}</td></tr><tr><td>Open ports</td><td>{ipE.ports.join(", ")}</td></tr></table></>}
        {whois && <><h3>Registration (WHOIS-style)</h3><table class="t"><tr><td>Domain</td><td>{defang(host)}</td></tr><tr><td>Registrar</td><td>{whois.registrar}</td></tr><tr><td>Created</td><td>{whois.created} ({whois.ageDays} days before first use)</td></tr><tr><td>Expires</td><td>{whois.expires}</td></tr><tr><td>Registrant</td><td>{whois.registrant}</td></tr><tr><td>Name servers</td><td>{whois.nameservers.join(", ")}</td></tr></table>
          <h3>Passive DNS</h3><table class="t"><tr><th>Type</th><th>Answer</th><th>First</th><th>Last</th></tr>{whois.pdns.map((p: any) => <tr><td>{p.rrtype}</td><td>{T.byKey.get(`ip|${p.value}`) ? <a href={`#${T.byKey.get(`ip|${p.value}`)!.id}`}>{defang(p.value)}</a> : defang(p.value)}</td><td>{p.first.slice(0, 10)}</td><td>{p.last.slice(0, 10)}</td></tr>)}</table>
          {(whois.certs ?? []).map((c: string) => { const x = E.certs[c]; return <><h3>Certificate</h3><table class="t"><tr><td>SHA-1</td><td><code>{c}</code></td></tr><tr><td>Subject</td><td>{x.subject}</td></tr><tr><td>Issuer</td><td>{x.issuer}</td></tr><tr><td>Valid</td><td>{x.notBefore} → {x.notAfter}</td></tr><tr><td>SAN</td><td>{x.san.join(", ")}</td></tr></table></>; })}</>}
        {pdnsRev.length > 0 && <><h3>Domains that resolved here</h3><p>{pdnsRev.map(d => { const x = T.byKey.get(`domain|${d}`); return x ? <a class="chip" href={`#${x.id}`}>{defang(d)}</a> : <span class="chip">{defang(d)}</span>; })}</p></>}
        {file && <><h3>File & sandbox</h3><table class="t"><tr><td>Name</td><td>{file.name}</td></tr><tr><td>Type / size</td><td>{file.type} · {Math.round(file.size / 1024)} KB</td></tr><tr><td>MD5</td><td><code>{file.md5}</code></td></tr><tr><td>SHA-1</td><td><code>{file.sha1}</code></td></tr><tr><td>SHA-256</td><td><code style="overflow-wrap:anywhere">{file.sha256}</code></td></tr><tr><td>ssdeep</td><td><code style="overflow-wrap:anywhere">{file.ssdeep}</code></td></tr>
          <tr><td>Sandbox</td><td>{file.sandbox.verdict} · {file.sandbox.score}/100 · {file.sandbox.family}</td></tr></table><ul>{file.sandbox.signatures.map((s: string) => <li>{s}</li>)}</ul></>}
        {!ipE && !whois && !file && !pdnsRev.length && <p class="mut">No enrichment for this {TYPE_LABEL[i.type]}{i.origin === "observed" ? " — it comes from the company's own records; check where it appears below." : "."}</p>}
      </section>
    </div>
    <h2>Sightings in our logs ({i.sightings?.length ?? 0})</h2>
    {!i.sightings?.length ? <p class="mut">Not seen in any collected log (simulator scenarios and the query-lab estate). {i.origin === "intel" ? "Hunt for it: it may arrive through a path we do not log." : ""}</p>
      : !rows ? <p class="mut">Loading the log rows…</p>
      : <div class="tw"><table class="t"><tr><th>Where</th><th>Time</th><th>Row</th></tr>{i.sightings.slice(0, 25).map(ref => { const r = rows(ref); const [o, t] = ref.split(":"); return <tr><td><code>{o === "LAB" ? "query lab" : o}</code> · {t}</td><td>{String(r?.TimeGenerated ?? "")}</td><td style="overflow-wrap:anywhere;font-size:12px"><code>{r ? Object.entries(r).filter(([k, v]) => v !== "" && v !== null && v !== undefined && k !== "TimeGenerated").map(([k, v]) => `${k}=${v}`).join("  ") : ref}</code></td></tr>; })}</table></div>}
    {related.length > 0 && <><h2>Related indicators</h2><p>{related.map(x => <a class="chip" href={`#${x.id}`} title={x.verdict}>{TYPE_LABEL[x.type]} {defang(x.value).slice(0, 60)}</a>)}</p></>}
  </div>;
}

/* ============================================================ bulk lookup + defang */
export function TipTools({ blob }: { blob: TipBlob }) {
  const T = useTip(blob);
  const [text, setText] = useState("");
  const [out, setOut] = useState("");
  const found = useMemo(() => extract(text).map(x => {
    const hit = T.byKey.get(`${x.type}|${x.value.toLowerCase()}`);
    const host = x.type === "url" ? x.value.replace(/^[a-z]+:\/\//i, "").split(/[/?#:]/)[0].toLowerCase() : x.type === "email" ? x.value.split("@")[1]?.toLowerCase() : "";
    return { ...x, hit, via: !hit && host ? T.byKey.get(`domain|${host}`) ?? T.byKey.get(`ip|${host}`) : undefined };
  }), [text, T.byKey]);
  const counts = { hit: found.filter(x => x.hit).length, mal: found.filter(x => x.hit?.verdict === "malicious" && x.hit.status === "active").length };
  return <div class="cols">
    <section><h3>Bulk lookup</h3>
      <textarea aria-label="Indicators to look up" value={text} onInput={e => setText((e.target as HTMLTextAreaElement).value)} placeholder="Paste indicators, one per line — or a whole alert, email or report; defanged values (hxxp, [.]) are understood." style="width:100%;min-height:160px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:10px;font:13px/1.5 'JetBrains Mono',monospace" />
      <p class="mut">{found.length} indicator(s) found · {counts.hit} in the TIP · {counts.mal} active malicious</p>
      {found.length > 0 && <div class="tw"><table class="t" id="lookup-table"><tr><th>Indicator</th><th>Type</th><th>TIP</th></tr>{found.map(x => <tr><td style="overflow-wrap:anywhere">{x.hit ? <a href={`tip/indicator.html#${x.hit.id}`}>{defang(x.value)}</a> : defang(x.value)}</td><td>{TYPE_LABEL[x.type]}</td>
        <td>{x.hit ? <><span class={vClass(x.hit.verdict)}>{x.hit.verdict}</span> {x.hit.status} · score {x.hit.score}{x.hit.campaign && <span class="mut"> · {campaignName(blob, x.hit.campaign)}</span>}</> : x.via ? <>its host <a href={`tip/indicator.html#${x.via.id}`}>{defang(x.via.value)}</a> is <span class={vClass(x.via.verdict)}>{x.via.verdict}</span> {x.via.status}</> : <span class="mut">not in the TIP — unknown, not clean</span>}</td></tr>)}</table></div>}
    </section>
    <section><h3>Defang / refang</h3>
      <div class="filters"><button class="btn" type="button" onClick={() => setOut(text.split("\n").map(defang).join("\n"))}>Defang</button><button class="btn" type="button" onClick={() => setOut(refang(text))}>Refang</button><button class="btn" type="button" disabled={!out} onClick={() => navigator.clipboard?.writeText(out)}>Copy</button></div>
      <pre class="code" aria-label="Converted text" style="min-height:120px;white-space:pre-wrap;overflow-wrap:anywhere">{out || "Result appears here. Defang before pasting indicators into tickets, chat or email so nobody clicks them."}</pre>
    </section>
  </div>;
}

/* ============================================================ ingestion simulator */
export function IngestSim({ blob }: { blob: TipBlob }) {
  const T = useTip(blob);
  const last = Math.max(...blob.feeds.entries.map(e => e.batch));
  const [res, setRes] = useState<IngestResult | null>(null);
  const st = T.local.ingest ?? { batch: 0, seen: {} };
  const run = () => { const { state, result } = ingestBatch(st, blob.feeds.entries, T.allow, T.byKey); setRes(result); T.update(l => ({ ...l, ingest: state, ingestLog: [...(l.ingestLog ?? []), result.counts] })); };
  const tot: Record<string, number> = {}; for (const c of T.local.ingestLog ?? []) for (const [k, v] of Object.entries(c)) tot[k] = (tot[k] ?? 0) + (v as number);
  return <div>
    <p>Replays the feeds week by week: each report is validated, checked against the allow-list and expiry, and deduplicated on type + value (a second feed reporting the same value <b>updates</b> the indicator instead of creating a copy).</p>
    <div class="filters"><button class="btn pri" type="button" disabled={st.batch > last} onClick={run}>{st.batch > last ? "All batches ingested" : `Ingest week ${st.batch + 1} of ${last + 1}`}</button>
      <button class="btn" type="button" onClick={() => { T.update(l => ({ ...l, ingest: { batch: 0, seen: {} }, ingestLog: [] })); setRes(null); }}>Reset</button>
      <span class="mut">{Object.keys(st.seen).length.toLocaleString("en")} unique indicators so far{Object.keys(tot).length ? ` · totals: ${Object.entries(tot).map(([k, v]) => `${k} ${v}`).join(" · ")}` : ""}</span></div>
    {res && <><div class="kpis">{Object.entries(res.counts).map(([k, v]) => <div class="kpi"><b>{v}</b>{k}</div>)}</div>
      <div class="tw"><table class="t" id="ingest-table"><tr><th>Feed</th><th>Indicator</th><th>Claim</th><th>Outcome</th></tr>{res.rows.filter(r => r.outcome !== "new").concat(res.rows.filter(r => r.outcome === "new")).slice(0, 60).map(r => <tr><td>{blob.feeds.feeds.find(f => f.id === r.entry.feed)?.name}</td><td style="overflow-wrap:anywhere"><code>{r.entry.type}</code> {defang(r.entry.value)}</td><td>{r.entry.claim}</td><td class={r.outcome.startsWith("rejected") ? "warn" : ""}>{r.outcome}</td></tr>)}</table></div></>}
  </div>;
}
