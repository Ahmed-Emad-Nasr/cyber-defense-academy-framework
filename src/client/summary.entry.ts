/**
 * CaseDesk summary block (Phase 4): renders the generated summary above a case's or simulator alert's details,
 * with an editable analyst summary that is scored. Classic script (file:// safe). The summary data (~1.8 MB) is
 * loaded on first use, not with the page.
 *
 * The legacy page marks a placeholder with data-sum="case:<id>" or data-sum="sim:<scenario>#<alert>" and provides
 * window.CDA_SUMMARY_CTX(key) → { reveal, truth, ttp, label } so the answer key is only shown after the learner decides.
 */
import { scoreSummary, type Truth } from "../lib/summary/score.ts";
import { entityPathOf } from "../lib/entities/registry.ts";
import type { Summary, Ref } from "../lib/summary/build.ts";

type Ctx = { reveal?: boolean; truth?: Truth & { label?: string }; ttp?: [string, string, string, number?][]; root?: string };
declare global { interface Window { CDA?: any; CDA_SUMMARIES?: { cases: Record<string, Summary>; sims: Record<string, Summary> }; CDA_SUMMARY_CTX?: (key: string) => Ctx | null } }

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const store = {
  get(k: string) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k: string, v: string) { try { localStorage.setItem(k, v); } catch { /* storage blocked: keep in memory */ } },
};
const link = (r: Ref, root: string) => { const p = entityPathOf(r[0]); return p ? `<a href="${esc(root + p)}">${esc(r[1])}</a>` : esc(r[1]); };
const refs = (xs: Ref[], root: string, empty = "—") => xs.length ? xs.map(r => `${link(r, root)}${r[2] ? ` <span class="sb-m">· ${esc(r[2])}</span>` : ""}`).join("<br>") : `<span class="sb-m">${empty}</span>`;
const mins = (m: number) => (m >= 60 ? `${Math.round(m / 60)} h` : `${m} min`);

let loading: Promise<void> | null = null;
function loadData(): Promise<void> {
  if (window.CDA_SUMMARIES) return Promise.resolve();
  if (loading) return loading;
  loading = new Promise(resolve => {
    const s = document.createElement("script");
    s.src = (document.querySelector('script[src$="islands/summary.js"]')?.getAttribute("src") ?? "assets/islands/summary.js").replace("islands/summary.js", "data/summaries.js");
    s.onload = () => resolve(); s.onerror = () => resolve();
    document.head.appendChild(s);
  });
  return loading;
}

function find(key: string): Summary | null {
  const d = window.CDA_SUMMARIES; if (!d) return null;
  if (key.startsWith("case:")) return d.cases[key.slice(5)] ?? null;
  if (key.startsWith("sim:")) return d.sims[key.slice(4)] ?? null;
  return null;
}

function render(el: HTMLElement, key: string, s: Summary, ctx: Ctx) {
  const root = ctx.root ?? "";
  const collapsed = store.get("soc-summary-collapsed") === "1";
  const verdict = ctx.reveal && ctx.truth
    ? `<b>${esc(ctx.truth.label ?? ctx.truth.v)}</b> <span class="sb-m">· confidence: high (ground truth, shown because you have decided)</span>${ctx.truth.esc !== undefined ? ` · ${ctx.truth.esc ? "escalate" : "no escalation"}` : ""}`
    : `<b>Undecided</b> <span class="sb-m">· your call: the verdict and its confidence appear here after you ${key.startsWith("sim:") ? "finish the scenario" : "close the case"}</span>`;
  const ttp = ctx.reveal && ctx.ttp?.length ? ctx.ttp.map(t => `<code>${esc(t[0])}</code> ${esc(t[2])}`).join(" · ") : `<span class="sb-m">map the techniques yourself${key.startsWith("case:") ? " (TTPs tab)" : ""}; the mapping is shown after you decide</span>`;
  const saved = store.get("soc-summary:" + key) ?? "";
  el.innerHTML = `<section class="sb" aria-label="Case summary">
   <div class="sb-h"><button type="button" class="sb-tg" aria-expanded="${!collapsed}">${collapsed ? "▸" : "▾"} Summary</button><span class="sb-hl">${esc(s.h)}</span></div>
   <div class="sb-b"${collapsed ? " hidden" : ""}>
    <div class="sb-g">
     <div><span class="sb-k">Who</span>${refs(s.who, root, "no company person or asset named")}</div>
     <div><span class="sb-k">What</span>${esc(s.what.rule)}<br><span class="sb-m">${esc(s.what.cat)} · ${esc(s.what.sev)}${s.what.src ? ` · source ${esc(s.what.src)}` : ""}</span><br>${ttp}</div>
     <div><span class="sb-k">When</span>${s.when.first ? `${esc(s.when.first.replace("T", " ").replace(/:\d\dZ$|Z$/, ""))} UTC${s.when.last && s.when.last !== s.when.first ? ` → ${esc(s.when.last.slice(11, 16))}` : ""}` : esc(s.when.label)}
       ${s.when.tl.length ? `<ol class="sb-tl">${s.when.tl.map(([t, x]) => `<li><time>${esc(t)}</time> ${esc(x)}</li>`).join("")}</ol>` : ""}</div>
     <div><span class="sb-k">Where</span>${refs(s.where, root, "not stated")}</div>
     <div><span class="sb-k">At stake <span class="sb-m">(CMDB)</span></span>${refs(s.impact.services, root, "no mapped service")}<br><span class="sb-m">data: ${esc(s.impact.data)}</span>${s.impact.accounts.length ? `<br>${refs(s.impact.accounts, root)}` : ""}</div>
     <div><span class="sb-k">Verdict</span>${verdict}</div>
     <div><span class="sb-k">Evidence</span><span class="sb-ok">collected:</span> ${s.ev.have.slice(0, 6).map(esc).join(" · ")}${s.ev.have.length > 6 ? ` <span class="sb-m">+${s.ev.have.length - 6}</span>` : ""}<br>${s.ev.miss.length ? `<span class="sb-no">missing:</span> ${s.ev.miss.map(esc).join(" · ")}` : `<span class="sb-m">nothing obvious missing for this playbook</span>`}</div>
     <div><span class="sb-k">Next three actions <span class="sb-m">(${esc(s.pb)} playbook)</span></span><ol class="sb-act">${s.act.map(a => `<li>${esc(a)}</li>`).join("")}</ol></div>
     <div><span class="sb-k">Related</span>${s.rel.records.length ? refs(s.rel.records, root) : `<span class="sb-m">no other record shares a specific entity</span>`}${s.rel.iocs.length ? `<br>${s.rel.iocs.map(r => link(r, root)).join(" · ")}` : ""}${s.rel.sameRule ? `<br><span class="sb-m">same rule fired ${s.rel.sameRule} other time${s.rel.sameRule > 1 ? "s" : ""}</span>` : ""}</div>
     <div><span class="sb-k">SLA &amp; owner</span>${mins(s.sla.minutes)} <span class="sb-m">· ${esc(s.sla.basis)}</span><br>${esc(s.sla.shift)}${s.sla.lead ? ` · lead ${link(s.sla.lead, root)}` : ""}<br><span class="sb-m">assignee: you</span></div>
    </div>
    <div class="sb-ev"><span class="sb-k">Strongest evidence</span><table>${s.top.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("")}</table></div>
    <details class="sb-w"${saved ? " open" : ""}><summary>Write your summary <span class="sb-m">(scored: completeness, ${ctx.reveal ? "accuracy, " : ""}brevity)</span></summary>
     <p class="sb-m">A good summary is 40–120 words and says who, what, when, where, the impact, your verdict and the next step — enough for the next shift to act without opening the case.${ctx.reveal ? "" : " Accuracy against the answer is scored after you decide."}</p>
     <textarea rows="4" aria-label="Your summary">${esc(saved)}</textarea>
     <div><button type="button" class="btn sm sb-sc">Score my summary</button> <span class="sb-res" aria-live="polite"></span></div>
    </details>
   </div></section>`;
  const tg = el.querySelector<HTMLButtonElement>(".sb-tg")!, body = el.querySelector<HTMLElement>(".sb-b")!;
  tg.onclick = () => { const open = body.hidden; body.hidden = !open; tg.setAttribute("aria-expanded", String(open)); tg.textContent = `${open ? "▾" : "▸"} Summary`; store.set("soc-summary-collapsed", open ? "0" : "1"); };
  const ta = el.querySelector("textarea")!, out = el.querySelector<HTMLElement>(".sb-res")!;
  ta.oninput = () => store.set("soc-summary:" + key, ta.value);
  el.querySelector<HTMLButtonElement>(".sb-sc")!.onclick = () => {
    const r = scoreSummary(ta.value, s, ctx.reveal ? ctx.truth : undefined);
    out.innerHTML = `<b>${r.total}/${r.max}</b> · completeness ${r.completeness}/50${r.accuracy !== null ? ` · accuracy ${r.accuracy}/35` : ""} · brevity ${r.brevity}/15 (${r.words} words)${r.missing.length ? `<br>missing: ${r.missing.map(esc).join(", ")}` : ""}${r.notes.length ? `<br>${r.notes.map(esc).join(" ")}` : ""}`;
  };
}

export function mountAll(scope: ParentNode = document) {
  const els = [...scope.querySelectorAll<HTMLElement>("[data-sum]")].filter(e => e.dataset.sumDone !== e.dataset.sum);
  if (!els.length) return;
  loadData().then(() => {
    for (const el of els) {
      const key = el.dataset.sum!;
      const s = find(key);
      if (!s) { el.innerHTML = ""; continue; }
      render(el, key, s, window.CDA_SUMMARY_CTX?.(key) ?? {});
      el.dataset.sumDone = key;
    }
  });
}

window.CDA = window.CDA || {};
window.CDA.summary = { mountAll };
const style = document.createElement("style");
style.textContent = `.sb{border:1px solid var(--line,#ccd);border-radius:12px;background:var(--panel2,#f7f9fb);margin:0 0 14px;padding:10px 14px}
.sb-h{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.sb-tg{font:inherit;font-weight:700;background:none;border:0;color:inherit;cursor:pointer;padding:2px 0}.sb-hl{font-weight:600}
.sb-g{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px 18px;margin-top:10px;font-size:14px;line-height:1.45}
.sb-k{display:block;font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut,#667);font-weight:700;margin-bottom:2px}.sb-m{color:var(--mut,#667);font-size:12.5px}
.sb-ok{color:#2b8a3e;font-weight:600}.sb-no{color:#e8590c;font-weight:600}.sb-tl,.sb-act{margin:4px 0 0;padding-left:18px}.sb-tl time{font-family:var(--mono,monospace);font-size:12px;color:var(--mut,#667);margin-right:6px}
.sb-ev{margin-top:10px;font-size:13px}.sb-ev table{border-collapse:collapse;width:100%}.sb-ev td{border-top:1px solid var(--line,#ccd);padding:4px 6px;vertical-align:top;overflow-wrap:anywhere}.sb-ev td:first-child{white-space:nowrap;color:var(--mut,#667);font-family:var(--mono,monospace);font-size:12px;width:1%}
.sb-w{margin-top:10px}.sb-w summary{cursor:pointer;font-weight:600}.sb-w textarea{width:100%;font:inherit;padding:8px;border-radius:8px;border:1px solid var(--line,#ccd);background:var(--panel,#fff);color:inherit;margin:6px 0}.sb-res{font-size:13px}
@media (max-width:600px){.sb{padding:8px 10px}.sb-ev tr{display:block;border-top:1px solid var(--line,#ccd)}.sb-ev td{display:block;border:0;padding:2px 4px}.sb-ev td:first-child{width:auto}}`;
document.head.appendChild(style);
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => mountAll()); else mountAll();
