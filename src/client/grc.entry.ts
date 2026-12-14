/** GRC page behaviour: live residual risk from the learner's confirmed incidents, the breach clock, and exercise scoring. */
import { breachClocks, scoreRiskStatement, scoreControlAssessment, APPETITE } from "../lib/grc/model.ts";
const KEY = "soc-grc";
const st = (): any => { try { return JSON.parse(localStorage.getItem(KEY) || "{}"); } catch { return {}; } };
const save = (x: any) => { try { localStorage.setItem(KEY, JSON.stringify({ ...st(), ...x })); } catch { /* off */ } };
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));

/* residual risk + incidents the learner confirmed in the SOC consoles */
const live = document.getElementById("risk-live");
if (live) {
  const risks = JSON.parse(live.dataset.risks!), alerts: Record<string, string[]> = JSON.parse(live.dataset.alerts!);
  let acts: any[] = []; try { acts = JSON.parse(localStorage.getItem("soc-actions") || "[]"); } catch { /* none */ }
  const closed = new Map<string, any>(); for (const a of acts) { if (a.kind === "close") closed.set(a.target, a); if (a.kind === "reopen") closed.delete(a.target); }
  const tp = [...closed].filter(([, a]) => /^TP/.test(a.verdict ?? "")).map(([k]) => k);
  for (const r of risks) {
    const inc = tp.filter(k => (alerts[k] ?? []).some(s => r.assets.includes(s)));
    const row = document.querySelector(`tr[data-risk="${r.id}"]`); if (!row || !inc.length) continue;
    const l = Math.min(5, r.l + Math.min(2, Math.floor(inc.length / 3))), res = l * r.i;
    (row.querySelector(".res") as HTMLElement).innerHTML = `${l}×${r.i} = <b>${res}</b>`;
    (row.querySelector(".inc") as HTMLElement).textContent = `${inc.length} incident(s) you confirmed: ${inc.slice(0, 4).join(", ")}`;
    row.querySelector("td.n:nth-of-type(4)")?.classList.toggle("bad", res > APPETITE);
  }
}

/* breach notification clock */
const bt = document.getElementById("breach-tool");
if (bt) {
  const s = st().breach ?? { aware: new Date().toISOString().slice(0, 16), gdpr: true, pdpl: true, high: false };
  bt.innerHTML = `<div class="filters"><label>Became aware <input type="datetime-local" id="bAware" value="${s.aware}"></label><label><input type="checkbox" id="bG" ${s.gdpr ? "checked" : ""}> EU residents' data (GDPR)</label><label><input type="checkbox" id="bP" ${s.pdpl ? "checked" : ""}> Processed in Egypt (PDPL)</label><label><input type="checkbox" id="bH" ${s.high ? "checked" : ""}> Likely high risk to people</label></div><div id="bOut"></div><p class="mut">Not legal advice: confirm each notification with legal counsel and the DPO. Times use your browser's time zone input, treated as UTC.</p>`;
  const draw = () => { const x = { aware: (document.getElementById("bAware") as HTMLInputElement).value, gdpr: (document.getElementById("bG") as HTMLInputElement).checked, pdpl: (document.getElementById("bP") as HTMLInputElement).checked, high: (document.getElementById("bH") as HTMLInputElement).checked }; save({ breach: x });
    const rows = breachClocks(x.aware + ":00Z", { gdpr: x.gdpr, pdpl: x.pdpl, highRisk: x.high });
    document.getElementById("bOut")!.innerHTML = rows.length ? `<table class="t" id="breach-table"><tr><th>Law</th><th>Notify</th><th>Deadline</th><th>Basis</th></tr>${rows.map(r => { const left = Date.parse(r.due) - Date.now(); return `<tr><td>${r.law}</td><td>${r.who}</td><td>${/^\d{4}/.test(r.due) ? `${r.due.slice(0, 16).replace("T", " ")} UTC <span class="${left < 0 ? "bad" : "mut"}">(${left < 0 ? "passed" : `${Math.floor(left / 36e5)} h left`})</span>` : esc(r.due)}</td><td class="mut">${esc(r.basis)}</td></tr>`; }).join("")}</table>` : `<p class="mut">No notification duty selected.</p>`; };
  bt.addEventListener("input", draw); draw();
}

/* exercises */
for (const box of Array.from(document.querySelectorAll<HTMLElement>(".ex"))) {
  const kind = box.dataset.kind!, saved = st()[`ex-${kind}`] ?? "";
  box.innerHTML = `<textarea aria-label="${kind === "risk" ? "Risk statement" : "Control assessment"}" rows="6" style="width:100%;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px">${esc(saved)}</textarea><div class="filters"><button class="btn pri" type="button">Score</button></div><div class="out"></div>`;
  const ta = box.querySelector("textarea")!, out = box.querySelector(".out")!;
  box.querySelector("button")!.addEventListener("click", () => { save({ [`ex-${kind}`]: ta.value }); const r = kind === "risk" ? scoreRiskStatement(ta.value) : scoreControlAssessment(ta.value);
    out.innerHTML = `<p><b class="score">${r.score}/100</b></p><ul>${r.hits.map(h => `<li class="${h.ok ? "ok" : "warn"}">${h.ok ? "✓" : "✗"} ${h.k}</li>`).join("")}</ul>`; });
}
