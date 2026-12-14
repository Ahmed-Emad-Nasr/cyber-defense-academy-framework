/** @jsxImportSource preact */
/** Mounts the TIP islands present on the page after loading the TIP data (assets/data/tip.js) on demand. */
import { render } from "preact";
import { useEffect, useState } from "preact/hooks";
import { TipBrowser, TipDetail, TipTools, IngestSim, type TipBlob } from "../islands/Tip.tsx";
import { decodeRow } from "../lib/logs/rows.ts";

const w = window as any, root: string = w.CDA_ROOT ?? "";
const load = (src: string, key: string) => new Promise<any>((ok, fail) => {
  if (w[key]) return ok(w[key]);
  const s = document.createElement("script"); s.src = root + src; s.onload = () => (w[key] ? ok(w[key]) : fail(new Error(`${src} did not define ${key}`))); s.onerror = () => fail(new Error(`could not load ${src}`)); document.head.appendChild(s);
});
function Detail({ blob }: { blob: TipBlob }) {
  const [rows, setRows] = useState<((ref: string) => Record<string, unknown> | undefined) | null>(null);
  useEffect(() => { load("assets/data/detection-estates.js", "CDA_DET_DATA").then(D => {
    const est = new Map<string, any>([...D.scenarios.map((s: any) => [s.id, s.estate]), ["LAB", D.lab]]);
    setRows(() => (ref: string) => { const [o, t, n] = ref.split(":"); const tb = est.get(o)?.tables[t]; return tb?.rows[Number(n)] ? decodeRow(tb, tb.rows[Number(n)]) as Record<string, unknown> : undefined; });
  }).catch(() => setRows(() => () => undefined)); }, []);
  return <TipDetail blob={blob} root={root} rows={rows} />;
}
const mounts: [string, (b: TipBlob) => any][] = [["tip-browser", b => <TipBrowser blob={b} root={root} />], ["tip-detail", b => <Detail blob={b} />], ["tip-tools", b => <TipTools blob={b} />], ["tip-ingest", b => <IngestSim blob={b} />]];
const present = mounts.filter(([id]) => document.getElementById(id));
if (present.length) load("assets/data/tip.js", "CDA_TIP").then((b: TipBlob) => { for (const [id, f] of present) { const el = document.getElementById(id)!; el.textContent = ""; render(f(b), el); } })
  .catch(e => { for (const [id] of present) document.getElementById(id)!.textContent = (e as Error).message; });
