/**
 * Offline Coach (Dec 15): one assistant on every page, fully offline.
 *  - Hints: staged hints for the exact activity (SentinelDesk alert, Query Lab challenge, hunt, DFIR question) when the
 *    page provides them through window.CDA_COACH_CTX, then topic hints; each level says how much it reveals, and use
 *    is recorded per activity ("soc-coach").
 *  - Ask: answers from the local knowledge base (glossary, event IDs, SPL↔KQL, 121 model answers, labs, ATT&CK, CVEs,
 *    ports, platform help), English or Arabic.
 *  - Explain: paste a log line, command, URL, header, hash or Base64 and get what each part means, with pivots.
 *  - Review: structured feedback on the answer you are writing (the page's own rubric when it has one).
 * Built from src/lib/coach/* into assets/coach.js. Keeps the window.OfflineCoach API the legacy pages use.
 */
import { hintsFor, getHints, scoreDraft, topicOf, SCORE_AR } from "../lib/coach/hints.ts";
import { explain, type Finding, type ExplainKB } from "../lib/coach/explain.ts";
import { answer, answerQuestion, pageMatches, Index, type CoachKB } from "../lib/coach/answer.ts";

const root: any = typeof window !== "undefined" ? window : globalThis;
root.OfflineCoach = { getHints, scoreDraft, answerQuestion, pageMatches, explain };

export interface CoachStep { text: string; ar?: string; links?: [string, string][]; reveals?: boolean }
export interface CoachCtx { key: string; title: string; kind: string; steps: CoachStep[]; review?: (text: string) => { total: number; parts: [string, number, number, string][] }; suggest?: string[]; onHint?: (level: number) => void }

if (root.document && !root.__cdaCoach) {
  root.__cdaCoach = true;
  const doc: Document = root.document;
  const me = doc.currentScript as HTMLScriptElement | null;
  const ROOT = me ? (me.getAttribute("src") || "").replace(/assets\/coach\.js.*$/, "") : (root.CDA_ROOT ?? "");
  const KEY = "soc-coach";
  type St = { lang: "en" | "ar"; used: Record<string, number>; hist: { q: string; t: number }[] };
  const read = (): St => { try { return { lang: "en", used: {}, hist: [], ...JSON.parse(localStorage.getItem(KEY) || "{}") }; } catch { return { lang: "en", used: {}, hist: [] }; } };
  let S = read();
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch { /* storage guard keeps it */ } };
  const esc = (s: string) => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
  const href = (h: string) => /^https?:/.test(h) ? h : ROOT + h;
  const ar = () => S.lang === "ar";
  const T = (en: string, a: string) => (ar() ? a : en);

  /* ---------- lazy data ---------- */
  let kb: CoachKB | null = null, idx: Index | null = null, ents: ExplainKB | null = null;
  const script = (file: string, key: string) => new Promise<any>(res => { if (root[key]) return res(root[key]); const s = doc.createElement("script"); s.src = ROOT + file; s.onload = () => res(root[key] ?? null); s.onerror = () => res(null); doc.head.appendChild(s); });
  const loadKB = async () => { if (kb) return kb; kb = await script("assets/data/coach-kb.js", "CDA_COACH_KB"); if (kb) idx = new Index(kb.docs); return kb; };
  const loadEnts = async (): Promise<ExplainKB> => {
    if (ents) return ents; const k = await loadKB(); const e = await script("assets/data/entity-index.js", "CDA_ENTITIES");
    const byLabel: Record<string, string> = {}; if (e?.e) for (const [id, v] of Object.entries<[string, string]>(e.e)) { const l = String(v[1]).split(" · ")[0].toLowerCase(); if (l.length >= 4 && v[0] !== "case" && v[0] !== "scenario") byLabel[l] = id; }
    ents = { events: k?.events, attack: k?.attack, cves: k?.cves, entities: e?.e, byLabel }; return ents;
  };

  /* ---------- context ---------- */
  let target: HTMLElement | null = null;
  const pageCtx = (): CoachCtx | null => root.CDA_COACH_CTX ?? null;
  function domCtx() {
    const t = target && target.isConnected ? target : null;
    const box = (t && t.closest("article,section,.box,.card,.sp-card,.case,.lab,.lc,.px-panel,main")) || doc.querySelector("main");
    const h = box && box.querySelector("h1,h2,h3,h4,legend");
    let label = ""; if (t) { const l = t.id && doc.querySelector(`label[for="${CSS.escape(t.id)}"]`); label = (l && l.textContent) || t.getAttribute("aria-label") || t.getAttribute("placeholder") || ""; }
    const title = (h && h.textContent || "").trim() || doc.title || "Current activity";
    return { title, label: label.trim(), text: [title, label, doc.title, location.hash].filter(Boolean).join(" ") };
  }

  /* ---------- UI ---------- */
  const css = `.coach-toggle{position:fixed;z-index:10020;right:18px;bottom:18px;border:0;border-radius:999px;padding:12px 17px;background:#2be4f5;color:#14200d;font:700 15px Inter,system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;box-shadow:0 6px 24px #0005;cursor:pointer}
.coach-toggle:focus-visible,.coach-panel :focus-visible,.coach-inline:focus-visible{outline:3px solid #45c7ff;outline-offset:2px}
.coach-panel{box-sizing:border-box;position:fixed;z-index:10021;right:18px;bottom:76px;width:min(440px,calc(100vw - 24px));max-height:min(78vh,700px);display:flex;flex-direction:column;border:1px solid #61718a;border-radius:14px;background:#121b2c;color:#f5f7fb;box-shadow:0 12px 36px #0008;font:14px/1.5 Inter,"IBM Plex Sans Arabic",system-ui,sans-serif}
.coach-panel[hidden]{display:none}.coach-panel *{box-sizing:border-box}
.coach-h{flex:none;display:flex;align-items:center;gap:8px;padding:12px 14px 8px}.coach-h h2{margin:0;font-size:17px;flex:1}.coach-h button{border:1px solid #64748b;border-radius:7px;padding:4px 9px;background:#24334b;color:inherit;font:inherit;font-size:12.5px;cursor:pointer}
.coach-ctx{flex:none;line-height:1.4;margin:0 14px 6px;color:#bdc8da;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.coach-tabs{flex:none;display:flex;gap:2px;padding:0 10px;border-bottom:1px solid #2b3a55}.coach-tabs button{flex:1;border:0;border-bottom:2px solid transparent;background:none;color:#bdc8da;padding:8px 4px;font:inherit;font-weight:600;cursor:pointer}.coach-tabs button[aria-selected=true]{color:#2be4f5;border-bottom-color:#2be4f5}
.coach-body{padding:12px 14px 14px;overflow:auto;flex:1}.coach-body[dir=rtl]{text-align:right}
.coach-card{margin:8px 0;padding:10px 12px;border-radius:9px;background:#1c2840;border:1px solid #2b3a55;white-space:pre-wrap}.coach-card b{display:block;margin-bottom:3px}
.coach-card.bad{border-color:#b91c1c;background:#2a1215}.coach-card.warn{border-color:#a16207;background:#2a2210}.coach-card.ok{border-color:#15803d}
.coach-lvl{font-size:11.5px;color:#bdc8da;letter-spacing:.04em;text-transform:uppercase}.coach-lvl.rv{color:#fca5a5}
.coach-row{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}.coach-panel .cb{border:1px solid #64748b;border-radius:7px;padding:7px 11px;background:#24334b;color:inherit;font:inherit;cursor:pointer;text-decoration:none;display:inline-block}.coach-panel .cb:hover{border-color:#2be4f5}.coach-panel .cb.pri{background:#2be4f5;color:#14200d;border-color:#2be4f5;font-weight:700}.coach-panel .cb:disabled{opacity:.45;cursor:default}
.coach-panel a.lk{color:#2be4f5;margin-right:10px;font-size:13px}
.coach-panel input,.coach-panel textarea{width:100%;padding:9px;border:1px solid #718096;border-radius:7px;background:#0d1523;color:#fff;font:inherit}.coach-panel textarea{min-height:110px;font:12.5px/1.45 "JetBrains Mono",ui-monospace,monospace;resize:vertical}
.coach-chips{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}.coach-chips button{border:1px solid #3a4b6b;border-radius:999px;padding:4px 10px;background:none;color:#cbd5e1;font:inherit;font-size:12.5px;cursor:pointer}.coach-chips button:hover{border-color:#2be4f5;color:#fff}
.coach-muted{color:#bdc8da;font-size:12px}.coach-src{color:#94a3b8;font-size:12px;margin-top:4px}
.coach-meter{height:8px;border-radius:4px;background:#24334b;overflow:hidden;margin:6px 0}.coach-meter i{display:block;height:100%;background:#2be4f5}
.coach-inline{display:block;margin:6px 0 10px;padding:5px 10px;font-size:13px;border:1px solid #64748b;border-radius:7px;background:#24334b;color:inherit;cursor:pointer}
.ct-ic{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:#14200d;color:#2be4f5;font-size:13px}
.coach-sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}
@media(max-width:700px){.coach-toggle{right:12px;bottom:calc(82px + env(safe-area-inset-bottom));padding:0;width:46px;height:46px;justify-content:center}.coach-toggle .ct-l{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}.coach-panel{left:8px;right:8px;bottom:calc(136px + env(safe-area-inset-bottom));width:auto;max-height:64vh}}
@media print{.coach-toggle,.coach-panel{display:none!important}}`;
  let tab: "hints" | "ask" | "explain" | "review" = "hints", level = 0, ctxKey = "", genericLevel = 0;
  let panel: HTMLElement, toggle: HTMLButtonElement, body: HTMLElement, ctxLine: HTMLElement, live: HTMLElement;
  const askLog: { q: string; a: ReturnType<typeof answer> }[] = [];
  let explainText = "";

  function mount() {
    const st = doc.createElement("style"); st.textContent = css; doc.head.appendChild(st);
    const w = doc.createElement("section"); w.className = "coach-widget";
    w.innerHTML = `<button type="button" class="coach-toggle" aria-expanded="false" aria-controls="offlineCoachPanel" aria-keyshortcuts="Shift+?"><span class="ct-ic" aria-hidden="true">?</span><span class="ct-l">Coach · Hint</span></button>
<aside id="offlineCoachPanel" class="coach-panel" aria-label="Offline coach" hidden><div class="coach-h"><h2>Offline coach</h2><button type="button" data-lang aria-label="Switch language">عربي</button><button type="button" data-close aria-label="Close coach">✕</button></div>
<p class="coach-ctx"></p><div class="coach-tabs" role="tablist" aria-label="Coach tools">${[["hints", "Hints"], ["ask", "Ask"], ["explain", "Explain"], ["review", "Review"]].map(([k, l]) => `<button type="button" role="tab" id="coach-tab-${k}" aria-controls="coach-body" data-tab="${k}">${l}</button>`).join("")}</div>
<div class="coach-body" id="coach-body" role="tabpanel"></div><p class="coach-sr" aria-live="polite"></p></aside>`;
    doc.body.appendChild(w);
    toggle = w.querySelector(".coach-toggle")!; panel = w.querySelector(".coach-panel")!; body = w.querySelector(".coach-body")!; ctxLine = w.querySelector(".coach-ctx")!; live = w.querySelector(".coach-sr")!;
    toggle.addEventListener("click", () => (panel.hidden ? open() : close(false)));
    w.querySelector("[data-close]")!.addEventListener("click", () => close(true));
    w.querySelector("[data-lang]")!.addEventListener("click", () => { S.lang = ar() ? "en" : "ar"; save(); render(); });
    w.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach(b => b.addEventListener("click", () => { tab = b.dataset.tab as any; render(); }));
    w.querySelector(".coach-tabs")!.addEventListener("keydown", (e: Event) => { const k = (e as KeyboardEvent).key; if (k !== "ArrowRight" && k !== "ArrowLeft") return; const order = ["hints", "ask", "explain", "review"] as const; const i = order.indexOf(tab); tab = order[(i + (k === "ArrowRight" ? 1 : 3)) % 4]; render(); (w.querySelector(`[data-tab="${tab}"]`) as HTMLElement).focus(); });
    doc.addEventListener("focusin", e => { const t = e.target as HTMLElement; if (t.closest(".coach-widget")) return; if (t.matches("textarea,[contenteditable=true],input[type=text],input[type=search],input:not([type])")) target = t; });
    doc.addEventListener("keydown", e => {
      const t = e.target as HTMLElement; const typing = t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName);
      if (e.key === "Escape" && !panel.hidden) close(true);
      else if (e.key === "?" && !typing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); panel.hidden ? open() : close(true); }
    });
    root.addEventListener("hashchange", () => { target = null; if (!panel.hidden) setTimeout(render, 150); });
    root.addEventListener("cda-coach-context", () => { if (!panel.hidden) render(); });
    if (!root.CDA_COACH_NO_INLINE) { new MutationObserver(decorate).observe(doc.body, { childList: true, subtree: true }); decorate(); }
  }
  function decorate() {
    (doc.querySelector("main") || doc.body).querySelectorAll<HTMLElement>("textarea,[contenteditable=true]").forEach(t => {
      if (t.dataset.coachBound || t.closest(".coach-widget")) return; t.dataset.coachBound = "1";
      const b = doc.createElement("button"); b.type = "button"; b.className = "coach-inline"; b.textContent = "Hint"; b.setAttribute("aria-label", "Coach hints for " + domCtx().title);
      b.addEventListener("click", () => { target = t; tab = "hints"; open(); }); t.insertAdjacentElement("afterend", b);
    });
  }
  function open() {
    const sel = String(root.getSelection?.() ?? "").trim();
    if (sel.length > 6 && sel.length < 4000 && /(?:\d{1,3}\.){3}\d{1,3}|https?:|[a-f0-9]{32}|=|\\|\/|0x|[A-Za-z0-9+/]{20}/.test(sel)) { explainText = sel; tab = "explain"; }
    panel.hidden = false; toggle.setAttribute("aria-expanded", "true"); render(); (panel.querySelector(`[data-tab="${tab}"]`) as HTMLElement)?.focus();
    loadKB();
  }
  function close(focus: boolean) { panel.hidden = true; toggle.setAttribute("aria-expanded", "false"); if (focus) toggle.focus(); }
  const linksHtml = (l?: [string, string][]) => (l ?? []).map(([t, h]) => `<a class="lk" href="${esc(href(h))}"${/^https?:/.test(h) ? ' target="_blank" rel="noopener"' : ""}>${esc(t)} →</a>`).join("");

  function render() {
    const pc = pageCtx(), dc = domCtx();
    const key = pc?.key ?? "page:" + location.pathname + location.hash;
    if (key !== ctxKey) { ctxKey = key; level = S.used[key] ?? 0; genericLevel = 0; }
    ctxLine.textContent = (pc ? pc.title : dc.title + (dc.label ? " · " + dc.label : "")).slice(0, 140);
    (panel.querySelector("[data-lang]") as HTMLElement).textContent = ar() ? "English" : "عربي";
    panel.querySelectorAll<HTMLElement>("[data-tab]").forEach(b => { const on = b.dataset.tab === tab; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; b.textContent = ({ hints: T("Hints", "تلميحات"), ask: T("Ask", "اسأل"), explain: T("Explain", "اشرح"), review: T("Review", "قيّم") } as any)[b.dataset.tab!]; });
    body.setAttribute("aria-labelledby", "coach-tab-" + tab); body.dir = ar() ? "rtl" : "ltr"; body.lang = ar() ? "ar" : "en";
    if (tab === "hints") renderHints(pc, dc); else if (tab === "ask") renderAsk(pc, dc); else if (tab === "explain") renderExplain(); else renderReview(pc);
  }

  /* ---------- Hints ---------- */
  function renderHints(pc: CoachCtx | null, dc: ReturnType<typeof domCtx>) {
    const steps = pc?.steps ?? [];
    const gen = hintsFor(pc ? pc.kind + " " + pc.title : dc.text);
    let h = "";
    if (steps.length) {
      h += `<p class="coach-muted">${T(`Hints for this ${esc(pc!.kind)}: each one tells you a little more. Try the step before opening the next.`, `تلميحات للـ ${esc(pc!.kind)} ده: كل واحد بيكشف أكتر شوية. جرّب قبل ما تفتح اللي بعده.`)}</p>`;
      h += `<div class="coach-meter" role="progressbar" aria-label="${T("Hints used", "التلميحات المستخدمة")}" aria-valuemin="0" aria-valuemax="${steps.length}" aria-valuenow="${level}"><i style="width:${(100 * level) / steps.length}%"></i></div>`;
      steps.slice(0, level).forEach((s, i) => { h += `<div class="coach-card"><span class="coach-lvl${s.reveals ? " rv" : ""}">${T(`Hint ${i + 1} of ${steps.length}`, `تلميح ${i + 1} من ${steps.length}`)}${s.reveals ? T(" · reveals the answer", " · بيكشف الإجابة") : ""}</span><div>${esc(ar() && s.ar ? s.ar : s.text)}</div>${linksHtml(s.links)}</div>`; });
      if (level < steps.length) { const nx = steps[level]; h += `<div class="coach-row"><button type="button" class="cb pri" data-next>${T("Next hint", "التلميح الجاي")} (${level + 1}/${steps.length})</button>${nx.reveals ? `<span class="coach-muted">${T("Next one reveals the answer.", "اللي جاي بيكشف الإجابة.")}</span>` : ""}</div>`; }
      else h += `<p class="coach-muted">${T("All hints shown for this activity.", "كل التلميحات اتعرضت للنشاط ده.")}</p>`;
      h += `<details><summary>${T("General method for this kind of task", "طريقة عامة للنوع ده من المهام")}</summary>${gen.map((g, i) => `<div class="coach-card"><span class="coach-lvl">${i + 1}</span>${esc(ar() ? g.ar : g.en)}</div>`).join("")}</details>`;
    } else {
      h += `<p class="coach-muted">${T("Staged guidance for this page without giving the answer away.", "إرشاد على مراحل للصفحة دي من غير ما يقولك الإجابة.")}</p>`;
      gen.slice(0, genericLevel).forEach((g, i) => { h += `<div class="coach-card"><span class="coach-lvl">${T(`Hint ${i + 1} of 3`, `تلميح ${i + 1} من 3`)}</span>${esc(ar() ? g.ar : g.en)}</div>`; });
      h += genericLevel < gen.length ? `<div class="coach-row"><button type="button" class="cb pri" data-gnext>${T("Next hint", "التلميح الجاي")} (${genericLevel + 1}/3)</button></div>` : `<div class="coach-row"><button type="button" class="cb" data-greset>${T("Start over", "ابدأ من الأول")}</button></div>`;
    }
    h += `<p class="coach-muted">${T("Stuck on a term? Use Ask. Got a log line or command? Use Explain.", "مش فاهم مصطلح؟ استخدم اسأل. معاك log أو command؟ استخدم اشرح.")}</p>`;
    body.innerHTML = h;
    body.querySelector("[data-next]")?.addEventListener("click", () => { level++; S.used[ctxKey] = Math.max(S.used[ctxKey] ?? 0, level); save(); pc?.onHint?.(level); try { root.dispatchEvent(new CustomEvent("cda-coach-hint", { detail: { key: ctxKey, level } })); } catch { /* old browser */ } render(); live.textContent = T(`Hint ${level} shown`, `ظهر تلميح ${level}`); (body.querySelector("[data-next]") as HTMLElement | null)?.focus(); });
    body.querySelector("[data-gnext]")?.addEventListener("click", () => { genericLevel++; render(); (body.querySelector("[data-gnext],[data-greset]") as HTMLElement | null)?.focus(); });
    body.querySelector("[data-greset]")?.addEventListener("click", () => { genericLevel = 0; render(); });
  }

  /* ---------- Ask ---------- */
  function suggestions(pc: CoachCtx | null, dc: ReturnType<typeof domCtx>) {
    if (pc?.suggest?.length) return pc.suggest;
    const tp = topicOf(dc.text);
    return ({ query: ["SPL vs KQL count by field", "What is event 4625?", "How does the Query Lab check my answer?"], network: ["What is port 445?", "What is LLMNR poisoning?", "What is DNS tunnelling?"], report: ["How do I write a good incident report?", "What should a shift handover contain?"], case: ["How do I tell a true positive from a false positive?", "How do I escalate a case to L2?", "What is lateral movement?"], asset: ["What is CVSS?", "How do I prioritise a vulnerability?"], grc: ["What is a control?", "What is residual risk?"], question: ["What is the difference between IDS and IPS?", "What is a benign true positive?"], general: ["How do I work an alert in SentinelDesk?", "What is event 4624?", "How do I back up my progress?"] } as Record<string, string[]>)[tp];
  }
  function renderAsk(pc: CoachCtx | null, dc: ReturnType<typeof domCtx>) {
    let h = `<form data-ask><label for="coach-q">${T("Ask about a term, an event ID, a port, a technique or this platform", "اسأل عن مصطلح، Event ID، بورت، تكنيك أو أي حاجة في المنصة")}</label><div class="coach-row"><input id="coach-q" type="text" autocomplete="off" placeholder="${T("e.g. What is Kerberoasting?", "مثلاً: يعني إيه Kerberoasting؟")}"><button class="cb pri" type="submit">${T("Ask", "اسأل")}</button></div></form>`;
    h += `<div class="coach-chips" aria-label="${T("Suggested questions", "أسئلة مقترحة")}">${suggestions(pc, dc).map(s => `<button type="button" data-sug="${esc(s)}">${esc(s)}</button>`).join("")}</div>`;
    h += askLog.slice().reverse().map(({ q, a }) => `<div class="coach-card"><span class="coach-lvl">${esc(q)}</span><b>${esc(a.title)}</b>${esc(ar() && a.ar ? a.ar : a.text)}${a.src ? `<div class="coach-src">${T("Source", "المصدر")}: ${esc(a.src)}${a.href ? ` · <a class="lk" href="${esc(href(a.href))}">${T("Open", "افتح")} →</a>` : ""}</div>` : ""}${a.more?.length ? `<div class="coach-src">${T("Related", "ذات صلة")}: ${a.more.map(m => m.href ? `<a class="lk" href="${esc(href(m.href))}">${esc(m.title)}</a>` : esc(m.title)).join(" · ")}</div>` : ""}</div>`).join("");
    if (!askLog.length) h += `<p class="coach-muted">${T("Answers come from this site's own knowledge base, offline. Nothing you type leaves the browser.", "الإجابات من قاعدة معرفة الموقع نفسه، أوفلاين. ومفيش حاجة بتكتبها بتخرج من المتصفح.")}</p>`;
    body.innerHTML = h;
    const go = async (q: string) => {
      q = q.trim(); if (!q) return;
      const k = await loadKB(); const main = doc.querySelector("main");
      const text = main ? Array.from(main.querySelectorAll("h1,h2,h3,h4,p,li,td,th,summary")).filter(n => !n.closest(".coach-widget")).map(n => (n as HTMLElement).innerText || n.textContent || "").join("\n") : "";
      askLog.push({ q, a: answer(q, pc ? pc.kind + " " + pc.title : dc.text, text, k, idx) }); if (askLog.length > 8) askLog.shift();
      S.hist = [...S.hist.slice(-29), { q: q.slice(0, 200), t: Date.now() }]; save();
      render(); live.textContent = askLog[askLog.length - 1].a.title; (body.querySelector("#coach-q") as HTMLInputElement)?.focus();
    };
    body.querySelector("[data-ask]")!.addEventListener("submit", e => { e.preventDefault(); go((body.querySelector("#coach-q") as HTMLInputElement).value); });
    body.querySelectorAll<HTMLButtonElement>("[data-sug]").forEach(b => b.addEventListener("click", () => go(b.dataset.sug!)));
  }

  /* ---------- Explain ---------- */
  function renderExplain() {
    body.innerHTML = `<label for="coach-x">${T("Paste a log line, command, URL, email header, hash or Base64", "الصق سطر log، command، لينك، email header، هاش أو Base64")}</label><textarea id="coach-x" spellcheck="false" placeholder="powershell -nop -w hidden -enc SQBFAFgA…&#10;Authentication-Results: spf=fail dmarc=fail&#10;EventID=4625 LogonType=3 Status=0xC000006A src=203.0.113.10"></textarea>
<div class="coach-row"><button type="button" class="cb pri" data-explain>${T("Explain", "اشرح")}</button><button type="button" class="cb" data-sel>${T("Use selected text", "استخدم النص المحدد")}</button><button type="button" class="cb" data-clear>${T("Clear", "امسح")}</button></div><div data-out></div>`;
    const ta = body.querySelector("#coach-x") as HTMLTextAreaElement; ta.value = explainText;
    const run = async () => {
      explainText = ta.value; const out = body.querySelector("[data-out]")!;
      if (!explainText.trim()) { out.innerHTML = ""; return; }
      out.innerHTML = `<p class="coach-muted">${T("Reading…", "بقرا…")}</p>`;
      const f: Finding[] = explain(explainText, await loadEnts());
      out.innerHTML = f.length ? `<p class="coach-muted">${T(`${f.length} thing${f.length === 1 ? "" : "s"} recognised — most important first.`, `اتعرّف على ${f.length} حاجة — الأهم الأول.`)}</p>` + f.map(x => `<div class="coach-card ${x.level === "info" ? "" : x.level}"><span class="coach-lvl">${esc(x.kind)} · ${esc(x.value)}</span><b>${esc(x.title)}</b>${esc(x.detail)}${x.links ? `<div>${linksHtml(x.links)}</div>` : ""}</div>`).join("")
        : `<p class="coach-muted">${T("Nothing I recognise yet. Try a full log line, a command line, a URL, an IP, a hash or an email header.", "مش لاقي حاجة أعرفها. جرّب سطر log كامل، command، لينك، IP، هاش أو email header.")}</p>`;
      live.textContent = T(`${f.length} findings`, `${f.length} نتيجة`);
    };
    body.querySelector("[data-explain]")!.addEventListener("click", run);
    body.querySelector("[data-sel]")!.addEventListener("click", () => { const s = String(root.getSelection?.() ?? "").trim(); if (s) { ta.value = s; run(); } else ta.focus(); });
    body.querySelector("[data-clear]")!.addEventListener("click", () => { ta.value = ""; explainText = ""; run(); ta.focus(); });
    ta.addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run(); });
    if (explainText) run();
  }

  /* ---------- Review ---------- */
  function renderReview(pc: CoachCtx | null) {
    const t = target && target.isConnected ? target : null;
    const val = t ? ("value" in t ? (t as HTMLTextAreaElement).value : t.innerText) || "" : "";
    if (!t || !val.trim()) { body.innerHTML = `<p>${T("Click in the text box where you are writing your answer, note or report, then open Review again.", "دوس في المربع اللي بتكتب فيه إجابتك أو ملاحظتك أو تقريرك، وبعدين افتح قيّم تاني.")}</p><p class="coach-muted">${T("Review checks structure: evidence, reasoning, assessment, actions and limits. It does not check facts — the case result does.", "التقييم بيشوف البناء: الدليل، التفسير، التقييم، الإجراءات والحدود. مش بيتأكد من صحة المعلومات — ده دور نتيجة الكيس.")}</p>`; return; }
    let r = pc?.review ? pc.review(val) : null; let custom = !!r;
    if (!r && typeof root.__scoreReport === "function" && root.CD_CASES && /^#c-/.test(location.hash)) { const item = root.CD_CASES.find((x: any) => x.id === location.hash.slice(3)); if (item) { r = root.__scoreReport(val, item); custom = true; } }
    if (!r) r = scoreDraft(val);
    const words = val.trim().split(/\s+/).length;
    body.innerHTML = `<p><b>${T("Practice score", "درجة تدريبية")}: ${r.total}/100</b> <span class="coach-muted">· ${words} ${T("words", "كلمة")}${custom ? T(" · this activity's own rubric", " · معايير النشاط ده") : ""}</span></p><div class="coach-meter" role="progressbar" aria-label="${T("Score", "الدرجة")}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${r.total}"><i style="width:${r.total}%"></i></div>`
      + r.parts.map(p => { const loc = ar() && SCORE_AR[p[0]]; const ok = p[2] >= p[1]; return `<div class="coach-card ${ok ? "ok" : p[2] > 0 ? "warn" : "bad"}"><b>${ok ? "✓" : "✗"} ${esc(loc ? loc[0] : p[0])} · ${p[2]}/${p[1]}</b>${ok ? "" : esc(loc ? loc[1] : p[3])}</div>`; }).join("")
      + `<p class="coach-muted">${T("A structural estimate: it rewards evidence, reasoning and actions, but does not verify that they are right.", "تقدير للبناء بس: بيكافئ الدليل والتفسير والإجراءات، لكن مش بيتأكد إنها صح.")}</p>`;
    try { localStorage.setItem("soc-coach-last-score", JSON.stringify({ score: r.total, page: location.pathname + location.hash, savedAt: Date.now() })); } catch { /* ignore */ }
  }

  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", mount, { once: true }); else mount();
  root.CDA_COACH = { open: (t?: string) => { if (t) tab = t as any; open(); }, setContext: (c: CoachCtx | null) => { root.CDA_COACH_CTX = c; try { root.dispatchEvent(new Event("cda-coach-context")); } catch { /* ignore */ } } };
}
export {};
