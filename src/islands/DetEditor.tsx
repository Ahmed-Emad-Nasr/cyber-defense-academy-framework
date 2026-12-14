/** @jsxImportSource preact */
/**
 * Detection rule editor (prompt §6): write or tune a rule in YAML, lint it, backtest it in the browser against the
 * labelled simulator data and the query-lab baseline, score it, apply suggestions, keep versioned drafts per learner,
 * diff versions and promote to production only when the gate passes. Everything runs offline in this browser.
 */
import { useEffect, useMemo, useState } from "preact/hooks";
import { backtest, type Backtest, type DetRule } from "../lib/detection/backtest.ts";
import { lintRule } from "../lib/detection/schema.ts";
import { rubric, suggestions, adsScore, adsSkeleton, lineDiff, type Suggestion } from "../lib/detection/quality.ts";
import { addVersion, promotionGate, DRAFT_KEY, type DraftStore } from "../lib/detection/drafts.ts";
import { decodeRow } from "../lib/logs/rows.ts";

type Yaml = { load(s: string): unknown; dump(o: unknown, opt?: unknown): string };
interface RulesData { rules: { id: string; title: string; status: string; yaml: string }[]; attack: Record<string, [string, string, string[]]> }
interface EstData { scenarios: { id: string; estate: any; alerts: any[] }[]; lab: any }
interface Props { yaml: Yaml; data: RulesData; root: string }

const store = {
  get<T>(k: string, d: T): T { try { return JSON.parse(localStorage.getItem(k) || "null") ?? d; } catch { return d; } },
  set(k: string, v: unknown) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
};
const learner = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "Analyst"; } catch { return "Analyst"; } };
const BLANK = `id: det-900
title: My new detection
status: draft
owner: per-soc-de
version: 1
severity: medium
attack: []
datasources: [ls-sysmon]
tuned: 2027-04-12
logsource: { product: windows, category: process_creation }
detection:
  selection:
    Image|endswith: '\\\\example.exe'
  condition: selection
covers: []
thresholds: { precision: 0.75, recall: 0.8 }
`;

let estates: EstData | null = null;
function loadEstates(root: string): Promise<EstData> {
  if (estates) return Promise.resolve(estates);
  const w = window as any;
  if (w.CDA_DET_DATA) return Promise.resolve((estates = w.CDA_DET_DATA));
  return new Promise((ok, fail) => {
    const s = document.createElement("script");
    s.src = root + "assets/data/detection-estates.js";
    s.onload = () => (w.CDA_DET_DATA ? ok((estates = w.CDA_DET_DATA)) : fail(new Error("estate data missing")));
    s.onerror = () => fail(new Error("could not load assets/data/detection-estates.js"));
    document.head.appendChild(s);
  });
}

export function DetEditor({ yaml, data, root }: Props) {
  const [text, setText] = useState(BLANK);
  const [lint, setLint] = useState<string[] | null>(null);
  const [bt, setBt] = useState<Backtest | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [drafts, setDrafts] = useState<DraftStore>(() => store.get(DRAFT_KEY, { rules: {} }));
  const [diffAgainst, setDiffAgainst] = useState<number | null>(null);
  const me = useMemo(learner, []);

  // open a library rule from the URL hash (#det-001) or the last draft
  useEffect(() => {
    const id = location.hash.slice(1);
    const lib = data.rules.find(r => r.id === id);
    const draft = drafts.rules[id]?.at(-1);
    if (draft) setText(draft.yaml); else if (lib) setText(lib.yaml);
  }, []);

  const [parsed, parseErr] = useMemo((): [DetRule | null, string] => { try { const r = yaml.load(text) as DetRule; return r && typeof r === "object" ? [r, ""] : [null, "the document is not a mapping"]; } catch (e) { return [null, (e as Error).message.split("\n")[0]]; } }, [text]);
  useEffect(() => { setBt(null); setLint(null); }, [text]);
  const rid = String(parsed?.id ?? "det-900");
  const versions = drafts.rules[rid] ?? [];
  const attackStatus = useMemo(() => Object.fromEntries(Object.entries(data.attack).map(([k, v]) => [k, { status: v[1] }])), [data]);
  const names = useMemo(() => Object.fromEntries(Object.entries(data.attack).map(([k, v]) => [k, v[0]])), [data]);

  const columns = () => {
    const c: Record<string, Set<string>> = {};
    for (const [t, v] of [...estates!.scenarios.flatMap(s => Object.entries(s.estate.tables)), ...Object.entries(estates!.lab.tables)] as [string, any][]) for (const col of v.cols) (c[t] ??= new Set()).add(col);
    return c;
  };
  const doLint = async () => {
    if (!parsed) return null;
    setBusy(true); setMsg("Loading the labelled log estates…");
    try { await loadEstates(root); } catch (e) { setMsg((e as Error).message); setBusy(false); return null; }
    const l = lintRule(parsed, columns(), attackStatus);
    setLint(l); setBusy(false); setMsg(l.length ? "" : "Lint clean.");
    return l;
  };
  const doBacktest = async () => {
    const l = await doLint();
    if (!l || l.length || !parsed) return;
    setBusy(true); setMsg("Backtesting against every simulator scenario and the baseline…");
    await new Promise(r => setTimeout(r, 30));
    try { const b = backtest(parsed, estates!.scenarios, estates!.lab); setBt(b); setMsg(b.ok ? `Backtest finished in ${b.ms} ms.` : `Backtest error: ${b.error}`); }
    catch (e) { setMsg("Backtest error: " + (e as Error).message); }
    setBusy(false);
  };

  const q = parsed && bt ? rubric(parsed, bt) : null;
  const ads = parsed ? adsScore((parsed as any).ads ?? {}, (parsed.attack ?? []) as string[]) : null;
  const rowById = (k: string) => { const [sid, t, i] = k.split(":"); const tb = estates?.scenarios.find(s => s.id === sid)?.estate.tables[t]; return tb?.rows[Number(i)] ? (decodeRow(tb, tb.rows[Number(i)]) as Record<string, any>) : undefined; };
  const sugs: Suggestion[] = parsed && bt ? suggestions(parsed, bt, rowById) : [];
  const gate = parsed && lint ? promotionGate({ lint, btOk: !!bt?.ok, precision: bt?.precision ?? null, recall: bt?.recall ?? null, positives: bt?.positives.length ?? 0, pmin: parsed.thresholds?.precision ?? 0.75, rmin: parsed.thresholds?.recall ?? 0.8, adsMissing: ads?.missing ?? [], quality: q?.total ?? 0 }) : null;

  const save = (promoted = false) => {
    const yamlOut = promoted ? text.replace(/^status:.*$/m, "status: production") : text;
    const next = addVersion(drafts, rid, { at: new Date().toISOString(), by: me, yaml: yamlOut, score: q?.total, precision: bt?.precision ?? null, recall: bt?.recall ?? null, promoted });
    if (store.set(DRAFT_KEY, next)) { setDrafts(next); if (promoted) setText(yamlOut); setMsg(promoted ? `${rid} promoted to production (version ${next.rules[rid].at(-1)!.v}).` : `Saved version ${next.rules[rid].at(-1)!.v} for ${me}.`); }
    else setMsg("Could not save: browser storage is disabled or full.");
  };
  const apply = (s: Suggestion) => { if (s.apply && parsed) { const { ads: a, ...rest } = parsed as any; setText(yaml.dump({ ...s.apply(rest), ...(a ? { ads: a } : {}) }, { lineWidth: 200 })); } };
  const addSkeleton = () => { if (!parsed) return; const sk = adsSkeleton(parsed, names); const cur = (parsed as any).ads ?? {}; setText(yaml.dump({ ...parsed, ads: Object.fromEntries(Object.entries(sk).map(([k, v]) => [k, cur[k] || v])) }, { lineWidth: 200 })); };
  const exportYaml = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/yaml" })); a.download = `${rid}.yml`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
  const f2 = (x: number | null | undefined) => (x === null || x === undefined ? "—" : x.toFixed(2));

  return <div class="cols">
    <section>
      <div class="filters">
        <label style="flex:1 1 260px;min-width:0">Start from <select style="width:100%" aria-label="Start from a library rule" onChange={e => { const v = (e.target as HTMLSelectElement).value; if (v === "_blank") setText(BLANK); else { const r = data.rules.find(x => x.id === v); if (r) { setText(drafts.rules[v]?.at(-1)?.yaml ?? r.yaml); history.replaceState(null, "", "#" + v); } } }}>
          <option value="">— choose —</option><option value="_blank">Blank rule</option>{data.rules.map(r => <option value={r.id}>{r.id} {r.title}</option>)}
        </select></label>
        <span class="mut">Learner: <b>{me}</b></span>
      </div>
      <textarea aria-label="Rule YAML" spellcheck={false} value={text} onInput={e => setText((e.target as HTMLTextAreaElement).value)} style="width:100%;min-height:460px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:12px;font:13px/1.5 'JetBrains Mono',monospace" />
      {parseErr && <p class="bad">YAML: {parseErr}</p>}
      <div class="filters">
        <button class="btn" type="button" disabled={busy || !parsed} onClick={doLint}>Validate</button>
        <button class="btn pri" type="button" disabled={busy || !parsed} onClick={doBacktest}>Backtest & score</button>
        <button class="btn" type="button" disabled={!parsed} onClick={addSkeleton}>Fill ADS skeleton</button>
        <button class="btn" type="button" disabled={!parsed} onClick={() => save(false)}>Save draft</button>
        <button class="btn" type="button" disabled={!gate?.ok} title={gate && !gate.ok ? gate.reasons.join("; ") : "Run Backtest & score first"} onClick={() => save(true)}>Promote to production</button>
        <button class="btn" type="button" onClick={exportYaml}>Download .yml</button>
      </div>
      <p class="mut" role="status" aria-live="polite">{busy ? "⏳ " : ""}{msg}</p>
      {versions.length > 0 && <><h3>Versions of {rid}</h3>
        <div class="tw"><table class="t"><tr><th>v</th><th>Saved</th><th>By</th><th class="n">Quality</th><th class="n">P</th><th class="n">R</th><th></th></tr>
          {[...versions].reverse().map(v => <tr><td>{v.v}{v.promoted && <span class="chip ok">production</span>}</td><td>{v.at.slice(0, 16).replace("T", " ")}</td><td>{v.by}</td><td class="n">{v.score ?? "—"}</td><td class="n">{f2(v.precision)}</td><td class="n">{f2(v.recall)}</td>
            <td><button class="btn" type="button" onClick={() => setText(v.yaml)}>Load</button> <button class="btn" type="button" onClick={() => setDiffAgainst(diffAgainst === v.v ? null : v.v)}>{diffAgainst === v.v ? "Hide diff" : "Diff vs editor"}</button></td></tr>)}
        </table></div>
        {diffAgainst !== null && <pre class="code diff">{lineDiff(versions.find(v => v.v === diffAgainst)!.yaml, text).split("\n").map(l => <span class={l.startsWith("+ ") ? "add" : l.startsWith("- ") ? "del" : ""}>{l + "\n"}</span>)}</pre>}
      </>}
    </section>
    <section>
      <h2>Checks</h2>
      {lint === null ? <p class="mut">Press Validate or Backtest & score.</p> : lint.length ? <ul class="bad">{lint.map(l => <li>{l}</li>)}</ul> : <p class="ok">✓ Lint clean: fields exist in the log table, ATT&CK IDs are active in v20.1, the condition uses defined selections.</p>}
      {ads && <p>ADS completeness <b>{ads.score}%</b>{ads.missing.length > 0 && <span class="warn"> — missing {ads.missing.join(", ")}</span>}{ads.thin.length > 0 && <span class="mut"> · too short: {ads.thin.join(", ")}</span>}</p>}
      {bt && bt.ok && <>
        <h2>Backtest</h2>
        <p><b>{bt.alerts.length}</b> alerts over {bt.rowsScanned.toLocaleString("en")} labelled events · baseline noise <b>{bt.noisePerDay.toFixed(1)}</b>/day · {bt.ms} ms</p>
        <details class="sp"><summary>Precision / recall against the answer key (spoiler)</summary>
          <p>Precision <b>{f2(bt.precision)}</b> ({bt.tp} true, {bt.fp} benign or unexplained) · recall <b>{f2(bt.recall)}</b> ({bt.caught.length}/{bt.positives.length} positive alerts)</p>
          {bt.missed.length > 0 && <p class="warn">Missed: {bt.missed.join(", ")}</p>}
        </details>
      </>}
      {q && <><h2>Quality {q.total}/100</h2><div class="tw"><table class="t"><tr><th>Criterion</th><th class="n">Score</th><th>Why</th></tr>{q.items.map(i => <tr><td>{i.title}</td><td class="n">{i.score}/{i.max}</td><td>{i.why}</td></tr>)}</table></div></>}
      {sugs.length > 0 && <><h2>Suggestions</h2>{sugs.map(s => <details><summary><b>{s.title}</b></summary><p>{s.why}</p><pre class="code diff">{s.diff}</pre>{s.apply && <button class="btn" type="button" onClick={() => apply(s)}>Apply</button>}</details>)}</>}
      {gate && <><h2>Promotion gate</h2>{gate.ok ? <p class="ok">✓ Ready for production.</p> : <ul class="warn">{gate.reasons.map(r => <li>{r}</li>)}</ul>}</>}
    </section>
  </div>;
}
