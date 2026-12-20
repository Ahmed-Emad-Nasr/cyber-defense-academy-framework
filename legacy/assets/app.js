/* Practice · Cyber Defense Academy Framework
   © 2026 Ahmed Emad Eldeen Nasr. All rights reserved. Copying or redistribution is not allowed. */
(function () {
"use strict";
const META = JSON.parse(document.getElementById("META").textContent);
const DQ = window.DQ = window.DQ || {};
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const L = "ABCDEFGHIJ";
const KIND = { lesson: "Tool walkthrough", lab: "Hands-on lab", mcq: "Quiz", terms: "Key terms", written: "Written practice", case: "Investigation", iv: "Interview prep" };
const GROUP = [["lesson", "Walkthrough slides"], ["lab", "Hands-on labs"], ["mcq", "Quizzes"], ["terms", "Key terms"], ["case", "Full simulations"], ["written", "Drills and written practice"], ["iv", "Interview prep"]];
const RANKS = [[0, "Trainee"], [1500, "SOC Intern"], [5000, "L1 Analyst"], [12000, "L1 Analyst II"], [22000, "L2 Analyst"], [35000, "Senior Analyst"], [50000, "SOC Lead"]];
const sv = p => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const IC = {
  q: sv('<circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>'),
  pen: sv('<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>'),
  mic: sv('<rect x="9" y="2" width="6" height="12" rx="3"/><path d="M5 10a7 7 0 0 0 14 0"/><path d="M12 17v5"/>'),
  case: sv('<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>'),
  reset: sv('<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>'),
  book: sv('<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/><path d="M4 19.5V21h16"/>'),
  prev: sv('<path d="m15 18-6-6 6-6"/>'), next: sv('<path d="m9 18 6-6-6-6"/>'),
  retry: sv('<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>'),
  flag: sv('<path d="M4 22V4a1 1 0 0 1 1-1h11l-2 4 2 4H5"/>'),
  home: sv('<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>'),
  exam: sv('<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M9 2h6"/>'),
  list: sv('<path d="M9 6h11"/><path d="M9 12h11"/><path d="M9 18h11"/><path d="m4 6 1 1 2-2"/><path d="m4 12 1 1 2-2"/><path d="m4 18 1 1 2-2"/>'),
  search: sv('<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>'),
  shield: sv('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'),
  save: sv('<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/>'),
  up: sv('<path d="M12 21V9"/><path d="m7 14 5-5 5 5"/><path d="M5 3h14"/>')
};

/* ---------- progress ---------- */
const KEY = "dqp";
let S = { a: {}, fl: {}, name: "", ui: {}, wt: {}, ex: [], last: null };
let storageLocked = false;
try { const x = JSON.parse(localStorage.getItem(KEY) || "null"); if (x && x.a) S = Object.assign(S, x) } catch (e) { storageLocked = true; console.error("Could not read Practice progress; existing data will not be overwritten.", e); }
for (let i = 1; i <= 7; i++) { try { const o = JSON.parse(localStorage.getItem("dqp-m" + i) || "null"); if (o && o.a) { for (const k in o.a) if (!(k in S.a)) S.a[k] = o.a[k]; if (o.cur && !S.ui[i]) S.ui[i] = o.cur; localStorage.removeItem("dqp-m" + i) } } catch (e) { storageLocked = true; console.error("Could not migrate legacy Practice progress.", e); } }
let svT; const save = () => { clearTimeout(svT); if (storageLocked) { toast("Progress storage has an error. Import a valid backup before saving."); return false; } svT = setTimeout(() => { try { localStorage.setItem(KEY, JSON.stringify(S)) } catch (e) { storageLocked = true; console.error("Could not save Practice progress.", e); toast("Progress could not be saved. Export a backup and check browser storage."); } }, 60); return true; };
save();

/* ---------- data ---------- */
const SETS = {}, loading = {};
let advancedLoading = null, advancedStatsApplied = false;
function loadAdvanced() {
  if (window.DQ_ADVANCED) return Promise.resolve(window.DQ_ADVANCED);
  return advancedLoading || (advancedLoading = new Promise((resolve, reject) => {
    const sc = document.createElement("script"); sc.src = "data/advanced.js";
    sc.onload = () => window.DQ_ADVANCED ? resolve(window.DQ_ADVANCED) : reject(new Error("Advanced course data did not register."));
    sc.onerror = () => reject(new Error("Could not load advanced course data."));
    document.head.appendChild(sc);
  }));
}
function mergeAdvanced(d) {
  if (!d || d._advanced) return;
  const extra = (window.DQ_ADVANCED || {})[d.id] || [];
  d.sessions.push(...extra);
  d._advanced = true;
  d._i = 0;
}
function applyAdvancedStats() {
  if (advancedStatsApplied) return;
  META.mods.forEach(m => {
    const extra = (window.DQ_ADVANCED || {})[m.id] || [];
    m.sessions += extra.length;
    extra.forEach(se => se.sets.forEach(st => {
      m.total += st.items.length;
      m.auto += st.items.filter(it => it.t === "mc" || it.t === "dd" || it.t === "cb").length;
    }));
  });
  advancedStatsApplied = true;
}
function idx(d) { d.sessions.forEach((se, s) => se.sets.forEach((st, k) => { SETS[st.id] = { m: d.id, s, k, st, se }; META.setmod[st.id] = d.id })); d._i = 1 }
function loadMod(id) {
  const ready = d => loadAdvanced().then(() => { mergeAdvanced(d); if (d && !d._i) idx(d); return d || null });
  if (DQ[id]) return ready(DQ[id]);
  return loading[id] || (loading[id] = new Promise((resolve, reject) => {
    const sc = document.createElement("script"); sc.src = `data/m${id}.js`;
    sc.onload = () => DQ[id] ? resolve(DQ[id]) : reject(new Error(`Module ${id} did not register its data.`));
    sc.onerror = () => reject(new Error(`Could not load module ${id} data.`));
    document.head.appendChild(sc);
  }).then(ready));
}
const loadAll = () => Promise.all(META.mods.map(m => loadMod(m.id)));
const IMGQ = {};
function needImg(se, k) { const u = se[k]; if (!u || IMGQ[u]) return; IMGQ[u] = 1; const sc = document.createElement("script"); sc.src = u; sc.onload = () => document.querySelectorAll("img[data-f]").forEach(im => { const x = (window.__IMG || {})[im.dataset.f]; if (x) im.src = x }); document.head.appendChild(sc) }
const imgSrc = f => (window.__IMG || {})[f] || "data:image/gif;base64,R0lGODlhAQABAAAAACw=";

const auto = it => it.t === "mc" || it.t === "dd" || it.t === "cb";
const kid = (st, i) => st.id + "|" + i;
const A = (st, i) => S.a[kid(st, i)];
const isDone = (it, a) => !!a && (auto(it) ? ("ok" in a) : (a.r != null));
function setStats(st) { let n = 0, ok = 0, an = 0, au = 0, sr = 0, srd = 0; st.items.forEach((it, i) => { const a = A(st, i); if (auto(it)) { au++; if (a && "ok" in a) { an++; if (a.ok) ok++ } } else { sr++; if (a && a.r != null) srd++ } if (isDone(it, a)) n++ }); return { n, total: st.items.length, ok, an, au, sr, srd } }
function sessStats(se) { const r = { n: 0, total: 0, ok: 0, an: 0, au: 0, sr: 0, srd: 0 }; se.sets.forEach(st => { const x = setStats(st); for (const k in r) r[k] += x[k] }); return r }
const pct = (a, b) => b ? Math.round(a * 100 / b) : 0;
const colorFor = p => p >= 80 ? "var(--green)" : p >= 50 ? "var(--amber)" : "var(--red)";
function modOf(key) { const m = META.setmod[key.split("|")[0]]; return m || 0 }
function totals() { let ok = 0, an = 0, done = 0, wrong = 0; for (const k in S.a) { const a = S.a[k]; if ("ok" in a) { an++; done++; if (a.ok) ok++; else wrong++ } else if (a.r != null) done++ } return { ok, an, done, wrong, fl: Object.keys(S.fl).length } }
function rankInfo() { let c = 0; try { c = +JSON.parse(localStorage.getItem("soc-xp") || "0") || 0 } catch (e) {} let p = 0; for (const k in S.a) { const a = S.a[k]; if (a.ok) p += 10; else if (a.r != null) p += 4 * a.r } const xp = p + c; let ri = 0; RANKS.forEach((r, i) => { if (xp >= r[0]) ri = i }); const nx = RANKS[ri + 1]; return { xp, p, c, rank: RANKS[ri][1], nx, prog: nx ? pct(xp - RANKS[ri][0], nx[0] - RANKS[ri][0]) : 100 } }
const PERM = {};
function perm(key, n) { if (!PERM[key] || PERM[key].length !== n) { const a = [...Array(n).keys()]; for (let i = n - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0;[a[i], a[j]] = [a[j], a[i]] } PERM[key] = a } return PERM[key] }
const isLog = h => /\n/.test(h) || /(\d+\.\d+\.\d+\.\d+|==|->|<-|=\S|\\|\$\w|\|\s*\w+\s*\|)/.test(h);
function toast(t) { const d = document.createElement("div"); d.className = "toast"; d.setAttribute("role", "status"); d.textContent = t; document.body.appendChild(d); setTimeout(() => d.remove(), 2600) }

/* ---------- question card (shared) ---------- */
const TMP = {};
let CUR = null; // {st,i,pick(j),check(),next()}
function card(o) {
  const { st, i } = o, it = st.items[i], key = kid(st, i), a = o.ans || {};
  const icon = it.t === "slide" ? IC.pen : it.t === "card" ? IC.mic : it.t === "para" ? IC.pen : st.kind === "case" ? IC.case : IC.q;
  const label = it.t === "slide" ? "Slide" : it.t === "card" ? "Interview question" : it.t === "para" ? (st.kind === "lab" ? "Lab task" : "Written question") : "Question";
  let h = `<article class="qcard${o.anim ? " in" : ""}"><div class="qh"><span class="qi" aria-hidden="true">${icon}</span><b>${label} ${o.num}</b><span class="sc">${o.headR || ""}</span>${auto(it) ? `<span class="dif d${dif(st, it)}" data-tip="Difficulty: ${DIFN[dif(st, it)]}. Easy = basics, Medium = concepts, Hard = scenarios and investigations.">${DIFN[dif(st, it)]}</span>` : ""}<button class="flag rep" data-rep="${esc(key)}" aria-pressed="${!!(S.rep && S.rep[key])}" aria-label="Report a problem with this question" data-tip="Report a problem with this question (wrong answer, unclear wording, out of date).">!</button><button class="flag" data-flag="${esc(key)}" aria-pressed="${!!S.fl[key]}" title="Flag this question for later" aria-label="Flag this question for later">${IC.flag}</button></div><div class="qb" aria-live="polite">`;
  h += `<p class="qq">${esc(it.q)}</p>`;
  if (it.h && auto(it)) h += `<div class="ctx${isLog(it.h) ? "" : " txt"}">${esc(it.h)}</div>`;
  h += auto(it) ? mcBody(st, i, it, a, o.mode) : it.t === "slide" ? slideBody(it, a, st) : openBody(it, a);
  if (o.meta !== false) h += `<p class="meta"><b>Category:</b> ${esc(KIND[st.kind] || "Practice")} • <b>Topics:</b> ${esc(st.title)}</p>`;
  return h + (o.foot || "") + `</div></article>`;
}
function mcBody(st, i, it, a, mode) {
  const key = kid(st, i), P = perm(key, it.o.length), multi = it.t === "cb", right = multi ? it.a : [it.a];
  const shown = mode !== "exam" && ("ok" in a), tmp = TMP[key] || [];
  let h = ""; if (multi && !shown) h += `<p class="mut" style="margin:-4px 0 12px">Select ${right.length} answers, then press Check.</p>`;
  if (it.t === "dd" && !(mode !== "exam" && shown)) { const cur = mode === "exam" ? ((RUN && RUN.ans[key]) || {}).c : TMP[key]; return h + `<label class="ddw"><span class="mut" style="font-size:14px">Choose from the list</span><select class="dds" data-dd="1" aria-label="Choose an answer"><option value="">Choose…</option>${P.map(j => `<option value="${j}"${cur === j ? " selected" : ""}>${esc(it.o[j])}</option>`).join("")}</select></label>${mode !== "exam" ? `<div class="acts"><button class="btn pri" data-act="ddcheck" ${cur == null ? "disabled" : ""}>Check answer</button></div>` : ""}` }
  h += `<div class="opts" role="group" aria-label="Answer options">`;
  P.forEach((j, pos) => {
    let c = ""; const chosen = multi ? (a.c || []).includes(j) : a.c === j;
    if (shown) c = right.includes(j) ? "ok" : chosen ? "bad" : "fade";
    else if (mode === "exam" ? (multi ? tmp.includes(j) || (a.c || []).includes(j) : chosen) : multi && tmp.includes(j)) c = "pick";
    h += `<button class="opt ${c}" data-opt="${j}" ${shown ? "disabled" : ""}><span class="l">${L[pos]}</span><span>${esc(it.o[j])}</span></button>`;
  });
  h += `</div>`;
  if (multi && !shown && mode !== "exam") h += `<div class="acts"><button class="btn pri" data-act="check" ${tmp.length ? "" : "disabled"}>Check answer</button></div>`;
  if (shown) h += feedback(it, a, P, right, multi);
  return h;
}
function feedback(it, a, P, right, multi) {
  const ltr = j => L[P.indexOf(j)];
  const chosen = multi ? (a.c || []) : (a.c == null ? [] : [a.c]);
  let ox = "";
  if (Array.isArray(it.o) && it.o.length && (it.t === "mc" || (it.wn && Object.keys(it.wn).length))) {
    const wn = it.wn || {};
    const explained = P.filter(j => wn[String(j)] || (right.includes(j) && it.w)).length;
    const complete = explained === P.length;
    ox = `<div class="ox"><b class="h">${complete ? "Every option explained" : `Option explanations ${explained}/${P.length}`}</b>` + P.map(j => {
      const ok = right.includes(j), mine = chosen.includes(j);
      const n = wn[String(j)] || (ok ? it.w : "");
      return `<div class="oxr ${ok ? "r" : mine ? "m" : ""}"><span class="l">${ltr(j)}</span><div><b>${esc(it.o[j])}</b>${ok ? ` <em>correct</em>` : mine ? ` <em>your choice</em>` : ""}${n && !(ok && n === it.w && a.ok) ? `<p>${esc(n)}</p>` : !n ? `<p class="mut">No explanation recorded for this option yet.</p>` : ""}</div></div>`
    }).join("") + `</div>`;
  }
  if (a.ok) return `<div class="fb good" role="status"><b class="h">✓ Correct!</b>${esc(it.w)}${ox}</div>`;
  let notes;
  if (!multi) notes = a.c == null ? `<p>No answer given.</p>` : `<p>You chose <b class="ans">${ltr(a.c)} — ${esc(it.o[a.c])}</b>.</p>`;
  else notes = `<p>You chose ${(a.c || []).map(x => `<b class="ans">${ltr(x)}</b>`).join(", ") || "nothing"}.</p>`;
  return `<div class="fb warn" role="status"><b class="h">✗ Not quite:</b>${notes}<p>The right answer is <b class="ans">${right.map(x => ltr(x) + " — " + esc(it.o[x])).join("; ")}</b>. ${esc(it.w)}</p>${ox}</div>`;
}
function slideBody(it, a, st) {
  let h = "";
  if (it.g) { const X = SETS[st.id]; if (X) needImg(X.se, "ib"); h += `<button class="slimg" data-zoomf="${esc(it.g)}" aria-label="Open the slide image"><img src="${imgSrc(it.g)}" data-f="${esc(it.g)}" alt="${esc(it.q)}"></button>` }
  if (it.h) h += `<p class="slead">${esc(it.h)}</p>`;
  if (it.p && it.p.length) h += `<ol class="spts">${it.p.map(x => `<li>${esc(x)}</li>`).join("")}</ol>`;
  if (it.m) h += `<div class="model"><b class="h">Key idea</b>${esc(it.m)}</div>`;
  h += `<div class="acts">${a.r != null ? `<span class="mut" style="font-size:14px">Read ✓</span>` : `<button class="btn pri" data-rate="2">Mark as read</button>`}</div>`;
  return h;
}
function openBody(it, a) {
  let h = "";
  if (it.t === "para") { if (it.h) h += `<p class="mut" style="margin:-6px 0 12px">${esc(it.h)}</p>`; h += `<label class="dim" for="ta" style="font-size:13.5px">Your answer (saved on this device)</label><textarea id="ta" data-ta="1" placeholder="Write your answer, then compare it with the model answer.">${esc(a.txt || "")}</textarea>` }
  else { if (it.h) h += `<p class="dim" style="margin:-6px 0 12px;font-size:14px">${esc(it.h)}</p>`; if (!a.show) h += `<p class="mut">Say your answer out loud or jot it down, then reveal the strong answer.</p>` }
  if (!a.show) h += `<div class="acts"><button class="btn pri" data-act="show">${it.t === "card" ? "Reveal strong answer" : "Show model answer"}</button></div>`;
  else {
    h += `<div class="model"><b class="h">${it.t === "card" ? "Strong answer" : "Model answer"}</b>${esc(it.m)}</div>`;
    { const kp = keyPoints(it.m); if (kp.length > 1) { const got = a.kp || []; const n = got.filter(Boolean).length, sug = n >= Math.ceil(kp.length * .8) ? "Got it" : n >= Math.ceil(kp.length / 3) ? "Partly" : "Missed it"; h += `<div class="kpl"><b class="h">Tick each point your answer covered</b>${kp.map((t, z) => `<label><input type="checkbox" data-kp="${z}" ${got[z] ? "checked" : ""}> <span>${esc(t)}</span></label>`).join("")}<p class="mut" style="margin:8px 0 0;font-size:13.5px">You covered ${n} of ${kp.length} points${n ? ` · suggested rating: <b>${sug}</b>` : ""}.</p></div>` } }
    if (it.f) h += `<p class="fu"><b>Follow-up the interviewer may ask:</b> ${esc(it.f)}</p>`;
    h += `<div class="rate" role="group" aria-label="Rate yourself"><span>How close were you?</span>${[["r0", "Missed it", 0], ["r1", "Partly", 1], ["r2", "Got it", 2]].map(([c, t, v]) => `<button class="btn sm ${c}" data-rate="${v}" aria-pressed="${a.r === v}">${t}</button>`).join("")}</div>`;
  }
  return h;
}
function brief(st, se) {
  if (!st.help && !st.img.length && !(st.wt && st.wt.length)) return "";
  if (st.img.length) needImg(se, "ib");
  let h = "";
  if (st.help || st.img.length) h += `<section class="brief"><h2>${st.kind === "case" ? "Case brief" : "Before you start"}</h2>${st.help ? `<div class="tx">${esc(st.help)}</div>` : ""}${st.img.length ? `<div class="ev">${st.img.map((g, j) => `<button data-zoom="img:${j}" aria-label="Open ${esc(g.t)}"><img src="${imgSrc(g.f)}" data-f="${esc(g.f)}" alt="${esc(g.t)}"><span>${esc(g.t)}</span></button>`).join("")}</div>` : ""}</section>`;
  if (st.wt && st.wt.length) {
    const op = !!S.wt[st.id]; if (op) needImg(se, "wb");
    h += `<section class="brief"><div class="hdrow"><h2 style="margin:0;flex:1">Analyst walkthrough</h2><button class="btn sm${op ? "" : " pri"}" data-act="wt">${op ? "Hide" : "Show the walkthrough"}</button></div>${op ? `<div class="ev">${st.wt.map((g, j) => `<button data-zoom="wt:${j}" aria-label="Open ${esc(g.t)}"><img src="${imgSrc(g.f)}" data-f="${esc(g.f)}" alt="${esc(g.t)}"><span>${esc(g.t)}</span></button>`).join("")}</div>` : `<p class="mut" style="margin:6px 0 0;font-size:14.5px">Answer the questions first, then open the ${st.kind === "case" ? "timeline, the analyst's solution and the ticket" : "step-by-step answer"} and compare.</p>`}</section>`;
  }
  return h;
}
let ZOOMSET = null;
function zoom(spec) { const [k, j] = spec.split(":"); const g = (k === "wt" ? ZOOMSET.wt : ZOOMSET.img)[+j]; const lb = $("#lb"); $("img", lb).src = imgSrc(g.f); $("img", lb).alt = g.t; $("p", lb).textContent = g.t; lb.classList.add("on"); $(".x", lb).focus() }

/* ---------- shell ---------- */
const APP = () => $("#app");
let VIEW = "", tick = null;
function nav(cur) {
  const items = [["#/", "Home", IC.home, "home"], ["#/start", "Start here", IC.book, "start"], ["#/exam", "Exam", IC.exam, "exam"], ["#/search", "Search", IC.search, "search"]];
  $("#topnav").innerHTML = items.map(([h, t, , v]) => `<a href="${h}"${cur === v ? ' aria-current="page"' : ""}>${t}</a>`).join("") + `<a class="ext" href="practice.html"><b>SentinelDesk</b></a><a class="ext" href="labs.html">Training files</a><details class="nav-more"><summary>More</summary><div class="nav-more-p"><a href="#/review"${cur === "review" ? ' aria-current="page"' : ""}>My mistakes</a><a href="study.html">Study Center</a><a href="foundations.html">Foundations</a><a href="workbench.html">Workbench</a><a href="specialist.html">Specialist tracks</a><a href="grc_lab.html">GRC Lab</a><a href="study.html#/knowledge">Notes &amp; bookmarks</a>${META.inv ? `<a href="${META.inv}?classic=1">Classic CaseDesk</a>` : ""}<a href="routes.html">All pages</a></div></details>`;
  $("#mnav").classList.add("site-mnav");
  $("#mnav").innerHTML = items.map(([h, t, i, v]) => `<a href="${h}"${cur === v ? ' aria-current="page"' : ""}>${i}${t}</a>`).join("") + (META.inv ? `<a href="${META.inv}">${IC.shield}CaseDesk</a>` : "") + `<a href="workbench.html">${IC.shield}Workbench</a><a href="specialist.html">${IC.shield}Specialist tracks</a><a href="grc_lab.html">${IC.shield}GRC Lab</a><a href="study.html">${IC.book}Study Center</a><a href="study.html#/knowledge">${IC.book}Notes &amp; bookmarks</a><a href="foundations.html">${IC.book}Foundations</a><a href="labs.html">${IC.book}Training files</a>`;
  if (typeof window.refreshSiteMobileNav === "function") window.refreshSiteMobileNav();
}
function route() {
  clearInterval(tick); CUR = null; window.onbeforeunload = null;
  const h = location.hash || "#/"; const p = h.replace(/^#\/?/, "").split("/");
  if (p[0] === "m") return moduleView(+p[1], p.slice(2).map(x => +x - 1));
  if (p[0] === "exam") return examView();
  if (p[0] === "review") return reviewView();
  if (p[0] === "search") return searchView(decodeURIComponent(p.slice(1).join("/") || ""));
  if (p[0] === "run") return runView();
  if (p[0] === "start") return startView();
  return homeView();
}

/* ---------- home ---------- */
function homeView() {
  VIEW = "home"; nav("home"); $("#crumb").innerHTML = ""; document.title = "Practice · Cyber Defense Academy Framework";
  const T = totals(), R = rankInfo();
  const mods = META.mods.map(m => { let n = 0, ok = 0, an = 0; for (const k in S.a) { if (META.setmod[k.split("|")[0]] !== m.id) continue; const a = S.a[k]; if ("ok" in a) { n++; an++; if (a.ok) ok++ } else if (a.r != null) n++ } return { m, n, ok, an } });
  const last = S.last && META.mods.find(m => m.id === S.last.m);
  const d = META.daily && META.daily.length ? META.daily[Math.floor(Date.now() / 864e5) % META.daily.length] : null;
  APP().innerHTML = `<section class="hero2"><div><h1>${S.name ? "Welcome back, " + esc(S.name.split(" ")[0]) : "Practise the whole diploma"}</h1><p>Every question and scenario from the diploma, one session at a time. A wrong answer tells you why it is wrong, and every drill and simulation has the analyst's walkthrough.</p>
   <div class="acts">${last ? `<a class="btn pri" href="#/m/${last.id}">Continue ${esc(last.name)}</a>` : `<a class="btn pri" href="#/start">New here? Start here</a>`}<a class="btn" href="#/exam">${IC.exam}Take an exam</a></div></div>
   <div class="rankc"><div class="r1"><span class="mut">Your rank</span><b>${esc(R.rank)}</b></div><div class="tr"><i style="width:${R.prog}%"></i></div><div class="r1"><span class="dim" style="font-size:13.5px">${R.xp.toLocaleString()} XP${R.c ? ` (${R.p.toLocaleString()} questions + ${R.c.toLocaleString()} investigations)` : ""}</span><span class="dim" style="font-size:13.5px">${R.nx ? "next: " + esc(R.nx[1]) + " at " + R.nx[0].toLocaleString() : "top rank"}</span></div>
   <div class="r1"><span class="mut" style="font-size:14px">${T.done.toLocaleString()} done · ${T.an ? pct(T.ok, T.an) + "% accuracy" : "no graded answers yet"}</span></div></div></section>
  ${d && META.inv ? `<section class="today"><span class="sevp ${esc(d.sev)}">${esc(d.sev)}</span><div class="tx"><small>Today's alert · a new one every day</small><b>${esc(d.t)}</b></div><a class="btn pri" href="${META.inv}#a-${esc(d.id)}">Investigate it</a></section>` : ""}
  <div class="tiles">
   <a class="tile" href="#/exam" style="--tc:var(--amber)"><span class="ic">${IC.exam}</span><div><b>Exam mode</b><span>Random graded questions, optional timer, results at the end</span></div></a>
   <a class="tile" href="#/review" style="--tc:var(--red)"><span class="ic">${IC.list}</span><div><b>My mistakes</b><span>${(() => { const dn = (S.sr ? Object.values(S.sr).filter(r => r.d <= Date.now()).length : 0); return dn ? dn + " due for review today" : T.wrong ? T.wrong + " to fix" : "Nothing to fix yet" })()}${T.fl ? ` · ${T.fl} flagged` : ""}</span></div></a>
   <a class="tile" href="#/search" style="--tc:var(--blue)"><span class="ic">${IC.search}</span><div><b>Search</b><span>Find any question by word or tool</span></div></a>
   <a class="tile" href="specialist.html" style="--tc:var(--cyan)"><span class="ic">${IC.shield}</span><div><b>Specialist tracks</b><span>Cloud, IAM, AppSec, vulnerability management, forensics, OT, privacy and AI</span></div></a>
   ${META.inv ? `<a class="tile" href="${META.inv}" style="--tc:var(--cyan)"><span class="ic">${IC.shield}</span><div><b>Investigations</b><span>Work real-looking alerts in a SOC console</span></div></a>` : ""}
  </div>
  <h2 class="sec">Modules</h2><div class="mods">${mods.map(({ m, n, ok, an }) => `<a class="mod" href="#/m/${m.id}" style="--mc:${m.c}"><span class="no">${esc(m.name)}</span><h2>${esc(m.title)}</h2><div class="cn"><span>${m.sessions} sessions</span>${m.upd ? `<span>updated ${esc(m.upd)}</span>` : ""}<span>${m.auto.toLocaleString()} graded</span><span>${(m.total - m.auto).toLocaleString()} written &amp; interview</span></div><div class="tr" aria-hidden="true"><i style="width:${Math.max(pct(n, m.total), n ? 1 : 0)}%"></i></div><span class="mut" style="font-size:13.5px">${n ? `${n} of ${m.total} done${an ? " · " + pct(ok, an) + "% accuracy" : ""}` : "Not started"}</span></a>`).join("")}</div>
  <h2 class="sec">Your progress file</h2>
  <div class="box"><p class="mut" style="margin:0 0 12px;font-size:14.5px">Progress is saved in this browser only. Save a backup file to move to another device, or send it to your instructor. ${(() => { const b = bkInfo(); return b.t ? `Last backup: <b>${new Date(b.t).toLocaleDateString()}</b>${b.due ? ` <span style="color:var(--amber)">(more than a week ago)</span>` : ""}.` : `<b style="color:${b.n >= 20 ? "var(--amber)" : "inherit"}">No backup saved yet.</b>` })()}</p>
   <div class="bk"><input type="text" id="nm" placeholder="Your name" value="${esc(S.name)}" style="max-width:260px" aria-label="Your name"><button class="btn" data-act="export">${IC.save}Save backup</button><label class="btn" style="cursor:pointer">${IC.up}Restore backup<input type="file" id="imp" accept=".json,application/json" hidden></label></div></div>`;
  $("#nm").onchange = e => { S.name = e.target.value.trim(); save(); try { const s = JSON.parse(localStorage.getItem("soc-student") || "{}"); s.name = S.name; localStorage.setItem("soc-student", JSON.stringify(s)) } catch (x) {} toast("Name saved") };
  $("#imp").onchange = e => { const f = e.target.files[0]; if (!f) return; f.text().then(t => { try { const x = JSON.parse(t); if (!x.a) throw 0; storageLocked = false; loadAll().then(() => { let skip = 0; for (const k in x.a) { if (!SETS[k.split("|")[0]] || !SETS[k.split("|")[0]].st.items[+k.split("|")[1]]) { skip++; continue } S.a[k] = x.a[k] } Object.assign(S.fl, x.fl || {}); S.sr = Object.assign(S.sr || {}, x.sr || {}); S.rep = Object.assign(S.rep || {}, x.rep || {}); if (skip) toast(skip + " old answers no longer match a question and were skipped"); save(); homeView() }); if (x.name && !S.name) S.name = x.name; S.ex = (S.ex || []).concat(x.ex || []).slice(-30); save(); toast("Backup restored"); homeView() } catch (err) { toast("That file is not a progress backup") } }) };
}
function exportProgress() {
  loadAll().then(() => {
    const sum = META.mods.map(m => { let done = 0, ok = 0, an = 0; for (const k in S.a) { if (META.setmod[k.split("|")[0]] !== m.id) continue; const a = S.a[k]; if ("ok" in a) { done++; an++; if (a.ok) ok++ } else if (a.r != null) done++ } return { module: m.name + ": " + m.title, done, total: m.total, graded_answered: an, correct: ok, accuracy: an ? pct(ok, an) + "%" : "" } });
    const R = rankInfo();
    S.bk = Date.now(); save();
    const blob = new Blob([JSON.stringify({ app: "SOC Diploma Practice", v: 3, sr: S.sr || {}, rep: S.rep || {}, name: S.name, saved: new Date().toISOString(), rank: R.rank, xp: R.xp, summary: sum, exams: S.ex, a: S.a, fl: S.fl }, null, 1)], { type: "application/json" });
    const u = URL.createObjectURL(blob), x = document.createElement("a"); x.href = u; x.download = `soc-practice-${(S.name || "progress").replace(/\W+/g, "-").toLowerCase()}.json`; document.body.appendChild(x); x.click(); x.remove(); setTimeout(() => URL.revokeObjectURL(u), 1000);
  });
}

/* ---------- module ---------- */
const MODE = {};
let MV = null; // {d,s,k,i}
function order(st) { const m = MODE[st.id]; return m && m.length ? m : st.items.map((_, i) => i) }
function moduleView(id, p) {
  VIEW = "module"; nav("");
  APP().innerHTML = `<p class="mut">Loading…</p>`;
  loadMod(id).then(d => {
    if (!d) { APP().innerHTML = `<div class="empty2">This module could not be loaded. Reload the page to try again.</div>`; return }
    const u = S.ui[id] || { s: 0, set: 0, i: 0 };
    let s = p[0] >= 0 ? p[0] : u.s, k = p[1] >= 0 ? p[1] : u.set, i = p[2] >= 0 ? p[2] : u.i;
    s = Math.min(Math.max(0, s || 0), d.sessions.length - 1); k = Math.min(Math.max(0, k || 0), d.sessions[s].sets.length - 1);
    MV = { d, s, k, i: Math.max(0, i || 0), last: null }; renderModule();
  });
}
function goMod(s, k, i) { MV.s = s; MV.k = k; MV.i = i; renderModule() }
function renderModule(focus) {
  const { d, s, k } = MV, se = d.sessions[s], st = se.sets[k];
  const ord = order(st); if (!ord.includes(MV.i)) MV.i = ord[0];
  const pos = ord.indexOf(MV.i), ss = setStats(st), it = st.items[MV.i];
  S.ui[d.id] = { s, set: k, i: MV.i }; S.last = { m: d.id }; save();
  const hh = `#/m/${d.id}/${s + 1}/${k + 1}/${MV.i + 1}`; if (location.hash !== hh) history.replaceState(null, "", hh);
  document.title = `${se.short} · ${d.name} · Practice`;
  $("#crumb").innerHTML = `/ <b>${esc(d.name)}: ${esc(d.title)}</b>`;
  ZOOMSET = st;
  const last = pos === ord.length - 1, done = isDone(it, A(st, MV.i));
  const foot = `<div class="acts"><button class="btn ghost" data-act="prev" ${pos === 0 ? "disabled" : ""}>${IC.prev}Previous</button>${last ? `<button class="btn pri" data-act="nextset">Next set${IC.next}</button>` : `<button class="btn ${done ? "pri" : ""}" data-act="next" id="nextBtn">${done ? "Next" : "Skip"}${IC.next}</button>`}</div>${last && ss.n >= ss.total ? summary(st, ss) : ""}`;
  const anim = MV.last !== st.id + "|" + MV.i; MV.last = st.id + "|" + MV.i;
  let h = `<nav class="stabs" role="tablist" aria-label="Sessions">${d.sessions.map((x, j) => { const y = sessStats(x); const c = y.n === 0 ? "" : y.n >= y.total ? "done" : "part"; return `<button class="stab" role="tab" id="tab${j}" aria-selected="${j === s}" data-s="${j}"><span>${esc(x.short)}<i class="pd ${c}" aria-hidden="true"></i></span><small>${esc(x.name)}</small></button>` }).join("")}</nav>
  <div class="grid"><section id="panel" role="tabpanel" aria-labelledby="tab${s}">
   <div class="shead"><div><h1>${esc(se.short)}: ${esc(se.name)}</h1><p class="mut">${esc(KIND[st.kind] || "Practice")} · ${esc(st.title)}${MODE[st.id] ? ' · <b style="color:var(--amber)">retrying wrong answers</b>' : ""}</p></div>${MODE[st.id] ? `<button class="btn sm ghost" data-act="exitretry">Show all questions</button>` : ""}</div>
   ${brief(st, se)}
   <div class="pbar"><div class="tr" aria-hidden="true"><i style="width:${pct(pos + 1, ord.length)}%"></i></div><span>${pos + 1} / ${ord.length}</span></div>
   ${card({ st, i: MV.i, num: pos + 1, ans: A(st, MV.i), mode: "practice", anim, headR: ss.au ? `Score: ${ss.ok}/${ss.an}` : `Done: ${ss.srd}/${ss.sr}`, foot })}
   <nav class="dots" aria-label="Questions in this set">${ord.map((i, p) => { const x = st.items[i], a = A(st, i); let c = ""; if (a) { if (auto(x) && "ok" in a) c = a.ok ? "ok" : "bad"; else if (a.r != null) c = "done" } return `<button class="${c}${i === MV.i ? " cur" : ""}" data-go="${i}" aria-label="Question ${p + 1}"${i === MV.i ? ' aria-current="true"' : ""}>${p + 1}</button>` }).join("")}</nav>
  </section><aside class="side" aria-label="Sets and progress">${sidebar(d, se, st, k)}</aside></div>`;
  APP().innerHTML = h;
  const t = $(".stabs"), a = t.querySelector('[aria-selected="true"]'); if (a && (a.offsetLeft < t.scrollLeft || a.offsetLeft + a.offsetWidth > t.scrollLeft + t.clientWidth)) t.scrollLeft = a.offsetLeft - t.clientWidth / 2 + a.offsetWidth / 2;
  CUR = { st, i: MV.i, mode: "practice", after: () => renderModule("#nextBtn"), next: () => last ? nextSet() : step(1), prev: () => step(-1) };
  if (focus) { const f = $(focus); if (f) f.focus() }
}
function sidebar(d, se, st, k) {
  const x = sessStats(se), p = pct(x.ok, x.an);
  const groups = GROUP.map(([kd, t]) => { const L2 = se.sets.map((y, j) => [y, j]).filter(([y]) => y.kind === kd); if (!L2.length) return ""; return `<div class="grp"><h4>${t}</h4>${L2.map(([y, j]) => { const z = setStats(y); return `<button class="set" data-set="${j}" ${j === k ? 'aria-current="true"' : ""}><span class="ring" style="--p:${pct(z.n, z.total)}" aria-hidden="true"></span><span class="t">${esc(y.title)}</span><span class="n">${z.n}/${z.total}</span></button>` }).join("")}</div>` }).join("");
  const wrongN = st.items.filter((it, i) => { const a = A(st, i); return auto(it) && a && a.ok === false }).length;
  const bars = se.sets.filter(y => setStats(y).an > 0);
  return `<section class="box prog" aria-label="Session progress"><div class="hdrow"><h2 class="h3">Session progress</h2><button class="icb" data-act="resetsess" title="Clear this session's answers" aria-label="Clear this session's answers">${IC.reset}</button></div>
   <div class="big"><b class="${x.an ? (p >= 80 ? "hi" : p < 50 ? "lo" : "") : ""}">${x.an ? p + "%" : "–"}</b><div><div>Accuracy</div><div class="mut" style="font-size:13.5px">${x.ok}/${x.an} correct · ${x.n}/${x.total} done</div></div></div>
   ${bars.map(y => { const z = setStats(y), q = pct(z.ok, z.an); return `<div class="bar"><div class="r"><span>${esc(y.title)}</span><span>${z.ok}/${z.an}</span></div><div class="tr"><i style="width:${q}%;background:${colorFor(q)}"></i></div></div>` }).join("")}
   <div class="acts" style="margin-top:12px">${wrongN ? `<button class="btn sm" data-act="retry">${IC.retry}Retry ${wrongN} wrong</button>` : ""}<a class="btn sm ghost" href="#/exam" data-exam="${d.id}">${IC.exam}Exam on this module</a></div></section>
   ${secBox(d)}<section class="box"><div class="sbx"><span class="ic" aria-hidden="true">${IC.book}</span><div><h3>${esc(se.short)}</h3><p>${se.sets.length} sets · ${x.total} questions</p></div></div>${groups}</section>`;
}
function summary(st, ss) { const wrong = st.items.filter((it, i) => { const a = A(st, i); return auto(it) && a && a.ok === false }).length; const p = pct(ss.ok, ss.an); return `<div class="fb ${!ss.au || p >= 70 ? "good" : "warn"}" style="margin-top:18px"><b class="h">Set complete</b>${ss.au ? `You scored ${ss.ok}/${ss.an} (${p}%).` : ""}${ss.sr ? ` Self-rated answers: ${ss.srd}/${ss.sr}.` : ""}<div class="acts" style="margin-top:10px">${wrong ? `<button class="btn sm" data-act="retry">${IC.retry}Retry the ${wrong} wrong</button>` : ""}<button class="btn sm ghost" data-act="resetset">Start this set again</button></div></div>` }
function step(dl) { const st = MV.d.sessions[MV.s].sets[MV.k], o = order(st), p = o.indexOf(MV.i) + dl; if (p >= 0 && p < o.length) { MV.i = o[p]; renderModule() } }
function nextSet() { const { d, s, k } = MV; delete MODE[d.sessions[s].sets[k].id]; if (k + 1 < d.sessions[s].sets.length) goMod(s, k + 1, 0); else if (s + 1 < d.sessions.length) goMod(s + 1, 0, 0); else { location.hash = "#/"; return } window.scrollTo({ top: 0 }) }
function retrySet(st) { const w = st.items.map((_, i) => i).filter(i => { const a = A(st, i); return auto(st.items[i]) && a && a.ok === false }); if (!w.length) return; w.forEach(i => { delete S.a[kid(st, i)]; delete PERM[kid(st, i)] }); MODE[st.id] = w; MV.i = w[0]; save(); renderModule(); window.scrollTo({ top: 0 }) }

/* ---------- answering (shared) ---------- */
function answer(st, i, val, mode) {
  const it = st.items[i], key = kid(st, i);
  if (mode === "exam") { RUN.ans[key] = { c: val }; return }
  S.a[key] = { c: val, ok: Array.isArray(val) ? (val.length === it.a.length && val.slice().sort().every((v, z) => v === it.a.slice().sort()[z])) : val === it.a }; srHook(key, S.a[key].ok); save();
  if (VIEW === "run" && RUN) RUN.ans[key] = S.a[key];
}
function pick(j) {
  if (!CUR) return; const { st, i, mode } = CUR, it = st.items[i], key = kid(st, i);
  if (!auto(it) || j >= it.o.length) return;
  const a = VIEW === "run" ? RUN.ans[key] : S.a[key];
  if (mode !== "exam" && a && "ok" in a) return;
  if (it.t === "cb") { const t = TMP[key] = TMP[key] || []; TMP[key] = t.includes(j) ? t.filter(x => x !== j) : t.concat(j); if (mode === "exam") RUN.ans[key] = { c: TMP[key].slice() }; CUR.after(true); return }
  answer(st, i, j, mode); CUR.after();
}
function check() { if (!CUR) return; const { st, i } = CUR, key = kid(st, i); answer(st, i, (TMP[key] || []).slice().sort(), CUR.mode); TMP[key] = []; CUR.after() }

/* ---------- exam / mistakes runner ---------- */
let RUN = null, EXCFG = { scope: "all", sess: "", n: 20, timer: 0, dif: -1 };
function examView() {
  VIEW = "exam"; nav("exam"); document.title = "Exam mode · Practice"; $("#crumb").innerHTML = "/ <b>Exam mode</b>";
  if (RUN && RUN.kind === "exam" && !RUN.done) { location.hash = "#/run"; return }
  APP().innerHTML = `<p class="mut">Loading…</p>`;
  loadAll().then(() => {
    const mod = EXCFG.scope === "all" ? null : DQ[+EXCFG.scope];
    APP().innerHTML = `<div class="shead"><div><h1>Exam mode</h1><p class="mut">Random graded questions with no hints. You see the score, the breakdown and every explanation at the end.</p></div></div>
    <div class="box"><div class="form">
     <label>What to cover<select id="xScope"><option value="all">The whole diploma</option>${META.mods.map(m => `<option value="${m.id}"${EXCFG.scope == m.id ? " selected" : ""}>${esc(m.name)}: ${esc(m.title)}</option>`).join("")}</select></label>
     ${mod ? `<label>Session<select id="xSess"><option value="">All sessions in this module</option>${mod.sessions.map((se, j) => `<option value="${j}"${EXCFG.sess === String(j) ? " selected" : ""}>${esc(se.short)}: ${esc(se.name)}</option>`).join("")}</select></label>` : ""}
     <div><div class="mut" style="font-size:14px;margin-bottom:6px">Number of questions</div><div class="seg">${[10, 20, 40, 60].map(n => `<button data-xn="${n}" aria-pressed="${EXCFG.n === n}">${n}</button>`).join("")}</div></div>
     <div><div class="mut" style="font-size:14px;margin-bottom:6px">Timer</div><div class="seg">${[[0, "No timer"], [60, "1 minute per question"], [90, "90 seconds per question"]].map(([v, t]) => `<button data-xt="${v}" aria-pressed="${EXCFG.timer === v}">${t}</button>`).join("")}</div></div>
     <div><div class="mut" style="font-size:14px;margin-bottom:6px">Difficulty</div><div class="seg">${[[-1, "Any"], [0, "Easy"], [1, "Medium"], [2, "Hard"]].map(([v, t]) => `<button data-xd="${v}" aria-pressed="${EXCFG.dif === v}">${t}</button>`).join("")}</div></div>
     <div class="acts"><button class="btn pri" data-act="startexam">Start the exam</button><span class="mut" id="xPool"></span></div></div></div>
     ${(S.ex || []).length ? `<h2 class="sec">Your recent exams</h2><div class="box" style="overflow-x:auto"><table class="tb"><thead><tr><th>Date</th><th>Scope</th><th>Score</th><th>Time</th></tr></thead><tbody>${S.ex.slice().reverse().slice(0, 10).map(e => `<tr><td>${new Date(e.t).toLocaleDateString()}</td><td>${esc(e.scope)}</td><td><b style="color:${colorFor(pct(e.ok, e.n))}">${e.ok}/${e.n}</b> (${pct(e.ok, e.n)}%)</td><td>${Math.round(e.sec / 60)} min</td></tr>`).join("")}</tbody></table></div>` : ""}`;
    $("#xScope").onchange = e => { EXCFG.scope = e.target.value; EXCFG.sess = ""; examView() };
    if ($("#xSess")) $("#xSess").onchange = e => { EXCFG.sess = e.target.value; poolInfo() };
    poolInfo();
  });
}
function examPool() { const mods = EXCFG.scope === "all" ? META.mods.map(m => DQ[m.id]) : [DQ[+EXCFG.scope]]; const R = []; mods.forEach(d => d.sessions.forEach((se, j) => { if (EXCFG.scope !== "all" && EXCFG.sess !== "" && String(j) !== EXCFG.sess) return; se.sets.forEach(st => { if (st.kind !== "mcq" && st.kind !== "terms") return; st.items.forEach((it, i) => { if (auto(it) && (EXCFG.dif < 0 || dif(st, it) === EXCFG.dif)) R.push([st.id, i]) }) }) })); return R }
function poolInfo() { const n = examPool().length; if ($("#xPool")) $("#xPool").textContent = `${n.toLocaleString()} questions in this pool`; }
function startRun(kind, title, refs, mode, limit) {
  RUN = { kind, title, refs, pos: 0, ans: {}, mode, t0: Date.now(), limit, done: false };
  refs.forEach(([id, i]) => { delete PERM[id + "|" + i]; delete TMP[id + "|" + i] });
  if (location.hash === "#/run") route(); else location.hash = "#/run";
}
function runView() {
  if (!RUN) { location.hash = "#/"; return }
  VIEW = "run"; nav(RUN.kind === "exam" ? "exam" : "review"); $("#crumb").innerHTML = `/ <b>${esc(RUN.title)}</b>`; document.title = RUN.title + " · Practice";
  const ids = [...new Set(RUN.refs.map(r => META.setmod[r[0]]))];
  Promise.all(ids.map(loadMod)).then(() => { if (RUN.done) renderResults(); else renderRun(); if (RUN.limit && !RUN.done) { tick = setInterval(tickTimer, 1000); tickTimer() } });
}
function tickTimer() { if (!RUN || RUN.done) return clearInterval(tick); const left = Math.max(0, Math.round((RUN.t0 + RUN.limit * 1000 - Date.now()) / 1000)); const t = $("#tmr"); if (t) { t.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} left`; t.classList.toggle("low", left < 60) } if (left <= 0) { clearInterval(tick); finishRun(true) } }
function renderRun(focus) {
  const { refs, pos } = RUN, [id, i] = refs[pos], X = SETS[id], st = X.st, key = id + "|" + i;
  const exam = RUN.mode === "exam", ra = (k2, it2) => auto(it2) ? RUN.ans[k2] : S.a[k2], a = ra(key, st.items[i]), answeredN = refs.filter(r => { const x = ra(r[0] + "|" + r[1], SETS[r[0]].st.items[r[1]]); return x && ("c" in x || x.r != null) }).length;
  ZOOMSET = st;
  const last = pos === refs.length - 1;
  const foot = `<div class="acts"><button class="btn ghost" data-act="rprev" ${pos === 0 ? "disabled" : ""}>${IC.prev}Previous</button>${last ? `<button class="btn pri" data-act="finish">${exam ? "Finish and see results" : "Finish"}</button>` : `<button class="btn ${a ? "pri" : ""}" data-act="rnext" id="nextBtn">${a ? "Next" : "Skip"}${IC.next}</button>`}</div>`;
  APP().innerHTML = `<div class="shead"><div><h1>${esc(RUN.title)}</h1><p class="mut">${esc(X.se.short)} · ${esc(X.se.name)} · <a href="#/m/${X.m}/${X.s + 1}/${X.k + 1}/${i + 1}" style="color:var(--mut)">open in its set</a></p></div><div class="acts" style="margin:0">${RUN.limit ? `<span class="timer" id="tmr"></span>` : ""}${exam ? `<button class="btn sm" data-act="finish">Finish now</button>` : `<button class="btn sm ghost" data-act="quitrun">Stop</button>`}</div></div>
   ${!exam && st.kind !== "mcq" && st.kind !== "terms" ? brief(st, X.se) : ""}
   <div class="pbar"><div class="tr" aria-hidden="true"><i style="width:${pct(pos + 1, refs.length)}%"></i></div><span>${pos + 1} / ${refs.length}</span></div>
   ${card({ st, i, num: pos + 1, ans: a, mode: exam ? "exam" : "practice", anim: RUN.lastPos !== pos, headR: `${answeredN} of ${refs.length} answered`, foot })}
   <nav class="dots" aria-label="Questions">${refs.map((r, p) => { const k2 = r[0] + "|" + r[1], x = ra(k2, SETS[r[0]].st.items[r[1]]); let c = ""; if (x) c = exam ? "done" : ("ok" in x ? (x.ok ? "ok" : "bad") : x.r != null ? "done" : ""); return `<button class="${c}${p === pos ? " cur" : ""}" data-rgo="${p}" aria-label="Question ${p + 1}">${p + 1}</button>` }).join("")}</nav>`;
  RUN.lastPos = pos;
  CUR = { st, i, mode: exam ? "exam" : "practice", after: () => renderRun("#nextBtn"), next: () => last ? null : (RUN.pos++, renderRun()), prev: () => pos > 0 && (RUN.pos--, renderRun()) };
  if (exam) window.onbeforeunload = () => "Your exam is still running.";
  if (focus) { const f = $(focus); if (f) f.focus() }
}
function finishRun(timeUp) {
  if (!RUN) return; clearInterval(tick); window.onbeforeunload = null;
  if (RUN.mode === "exam") {
    let ok = 0; RUN.res = RUN.refs.map(([id, i]) => { const st = SETS[id].st, it = st.items[i], a = RUN.ans[id + "|" + i]; let good = false; if (a) { good = Array.isArray(a.c) ? (a.c.length === it.a.length && a.c.slice().sort().every((v, z) => v === it.a.slice().sort()[z])) : a.c === it.a; S.a[id + "|" + i] = { c: a.c, ok: good } } if (good) ok++; return good });
    S.ex = (S.ex || []).concat({ t: Date.now(), scope: RUN.title.replace(/^Exam · /, ""), n: RUN.refs.length, ok, sec: Math.round((Date.now() - RUN.t0) / 1000) }).slice(-30); save();
    RUN.ok = ok; RUN.done = true; if (timeUp) toast("Time is up. Here are your results.");
    renderResults(); window.scrollTo({ top: 0 }); return;
  }
  RUN = null; location.hash = "#/review";
}
function renderResults() {
  const R = RUN, n = R.refs.length, p = pct(R.ok, n), by = {};
  R.refs.forEach(([id, i], z) => { const X = SETS[id], k = META.mods.find(m => m.id === X.m).name + " · " + X.se.short; (by[k] = by[k] || [0, 0]); by[k][1]++; if (R.res[z]) by[k][0]++ });
  const wrong = R.refs.map((r, z) => [r, z]).filter(([, z]) => !R.res[z]);
  APP().innerHTML = `<div class="shead"><div><h1>Exam results</h1><p class="mut">${esc(R.title)}</p></div><div class="acts" style="margin:0"><a class="btn" href="#/exam" data-act="newexam">New exam</a>${wrong.length ? `<button class="btn pri" data-act="retrywrongexam">Practise the ${wrong.length} wrong</button>` : ""}</div></div>
   <div class="res"><div><span>Score</span><b style="color:${colorFor(p)}">${p}%</b></div><div><span>Correct</span><b>${R.ok} / ${n}</b></div><div><span>Time</span><b>${Math.round((S.ex[S.ex.length - 1] || {}).sec / 60) || 0} min</b></div><div><span>Result</span><b style="font-size:20px">${p >= 85 ? "Ready" : p >= 70 ? "Close" : "Not yet"}</b></div></div>
   <div class="box" style="overflow-x:auto"><table class="tb"><thead><tr><th>Session</th><th>Correct</th><th style="width:40%"></th></tr></thead><tbody>${Object.entries(by).sort((a, b) => pct(a[1][0], a[1][1]) - pct(b[1][0], b[1][1])).map(([k, [o, t]]) => `<tr><td>${esc(k)}</td><td>${o}/${t}</td><td><div class="tr" style="height:6px;border-radius:6px;background:var(--panel2);overflow:hidden"><i style="display:block;height:100%;width:${pct(o, t)}%;background:${colorFor(pct(o, t))}"></i></div></td></tr>`).join("")}</tbody></table></div>
   ${wrong.length ? `<h2 class="sec">The ${wrong.length} you got wrong</h2>${wrong.map(([[id, i]], z) => { const st = SETS[id].st, a = RUN.ans[id + "|" + i] || {}; return `<div style="margin-bottom:14px">${card({ st, i, num: z + 1, ans: Object.assign({ c: null }, a, { ok: false }), mode: "review", headR: "" })}</div>` }).join("")}` : `<div class="empty2">Every answer was right.</div>`}`;
  APP().querySelectorAll(".opt").forEach(b => b.disabled = true);
}

/* ---------- mistakes & flags ---------- */
function reviewView() {
  VIEW = "review"; nav("review"); document.title = "My mistakes · Practice"; $("#crumb").innerHTML = "/ <b>My mistakes</b>";
  APP().innerHTML = `<p class="mut">Loading…</p>`;
  loadAll().then(() => {
    const W = [], F = [];
    for (const k in S.a) { const a = S.a[k]; if (a.ok === false) { const [id, i] = k.split("|"); if (SETS[id] && SETS[id].st.items[+i]) W.push([id, +i]) } }
    for (const k in S.fl) { const [id, i] = k.split("|"); if (SETS[id] && SETS[id].st.items[+i]) F.push([id, +i]) }
    const row = ([id, i], fl) => { const X = SETS[id], it = X.st.items[i], m = META.mods.find(z => z.id === X.m); return `<a class="li" href="#/m/${X.m}/${X.s + 1}/${X.k + 1}/${i + 1}"><span class="st${fl ? " fl" : ""}"></span><span class="m"><b>${esc(it.q)}${X.st.kind === "terms" && it.h ? " " + esc(it.h) : ""}</b><small>${esc(m.name)} · ${esc(X.se.short)} · ${esc(X.st.title)}</small></span></a>` };
    APP().innerHTML = `<div class="shead"><div><h1>My mistakes</h1><p class="mut">Questions you answered wrong, and questions you flagged. Practise them until the list is empty.</p></div></div>
     <h2 class="sec" style="margin-top:6px">Wrong answers · ${W.length}</h2>${W.length ? `<div class="acts" style="margin:0 0 12px"><button class="btn pri" data-act="practisewrong">Practise all ${W.length}</button></div><div class="list">${W.slice(0, 300).map(r => row(r)).join("")}</div>${W.length > 300 ? `<p class="mut">Showing the first 300.</p>` : ""}` : `<div class="empty2">No wrong answers. When you miss a question it appears here.</div>`}
     <h2 class="sec">Flagged · ${F.length}</h2>${F.length ? `<div class="acts" style="margin:0 0 12px"><button class="btn" data-act="practiseflags">Practise the flagged ones</button><button class="btn ghost" data-act="clearflags">Clear all flags</button></div><div class="list">${F.map(r => row(r, 1)).join("")}</div>` : `<div class="empty2">Use the flag on any question to keep it here for later.</div>`}`;
    REV = { W, F };
    const due = srDue(), wk = weakSets(), rp = Object.keys(S.rep || {}).filter(k => SETS[k.split("|")[0]]);
    const extra = `<h2 class="sec" style="margin-top:6px">Due for review today · ${due.length}</h2>${due.length ? `<div class="acts" style="margin:0 0 12px"><button class="btn pri" data-act="srdue" data-tip="Practise the questions due today. Right answers come back later (1, 3, 7, 14, 30 days); wrong ones come back tomorrow.">Review ${due.length} due now</button><span class="mut" style="align-self:center;font-size:14px">${srBacklog()} questions in your review schedule</span></div>` : `<div class="empty2">${srBacklog() ? `Nothing due today. ${srBacklog()} questions are scheduled for later days.` : "When you miss a question it is scheduled here: tomorrow, then 3, 7, 14 and 30 days after each right answer."}</div>`}
     <h2 class="sec">Weak areas</h2>${wk.length ? `<p class="mut" style="margin:0 0 10px;font-size:14.5px">Sets where your accuracy is under 70% (at least 4 answers). Study these first.</p><div class="list">${wk.map(r => { const m = META.mods.find(z => z.id === r.X.m); return `<a class="li" href="#/m/${r.X.m}/${r.X.s + 1}/${r.X.k + 1}"><span class="st" style="background:${colorFor(r.p)}"></span><span class="m"><b>${esc(r.X.st.title)} · ${r.p}% (${r.ok}/${r.n})</b><small>${esc(m.name)} · ${esc(r.X.se.short)}: ${esc(r.X.se.name)}</small></span></a>` }).join("")}</div>` : `<div class="empty2">No weak areas yet. They appear once you have answered at least 4 questions in a set.</div>`}`;
    const reps = `<h2 class="sec">Reported questions · ${rp.length}</h2>${rp.length ? `<p class="mut" style="margin:0 0 10px;font-size:14.5px">Send this list to the author so the questions can be fixed.</p><div class="acts" style="margin:0 0 12px"><button class="btn" data-act="repdl">Download report file</button><button class="btn" data-act="repcopy">Copy as text</button><button class="btn" data-act="repsend">Send to the author</button><button class="btn ghost" data-act="repclr">Clear reports</button></div><div class="list">${rp.map(k => { const [id, i] = k.split("|"); const X = SETS[id], it = X.st.items[+i]; return `<a class="li" href="#/m/${X.m}/${X.s + 1}/${X.k + 1}/${+i + 1}"><span class="st fl"></span><span class="m"><b>${esc(it.q)}</b><small>${esc(S.rep[k].why)}${S.rep[k].note ? " · " + esc(S.rep[k].note) : ""}</small></span></a>` }).join("")}</div>` : `<div class="empty2">Use the ! button on any question to report a problem.</div>`}`;
    APP().querySelector(".shead").insertAdjacentHTML("afterend", extra); APP().insertAdjacentHTML("beforeend", reps);
  });
}
let REV = { W: [], F: [] };
const shuffled = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0;[a[i], a[j]] = [a[j], a[i]] } return a };

/* ---------- search ---------- */
let SQ = "";
function searchView(q) {
  VIEW = "search"; nav("search"); document.title = "Search · Practice"; $("#crumb").innerHTML = "/ <b>Search</b>"; SQ = q;
  APP().innerHTML = `<div class="shead"><div><h1>Search</h1><p class="mut">Look for a word, a tool, an event ID or a port across every question.</p></div></div>
   <label class="fsearch" style="display:block;margin-bottom:16px"><input type="search" id="sq" value="${esc(q)}" placeholder="For example: kerberoasting, 4625, Sysmon, port 445" aria-label="Search all questions" autofocus></label><div id="sres"><p class="mut">Loading the questions…</p></div>`;
  let t; $("#sq").oninput = e => { clearTimeout(t); t = setTimeout(() => { history.replaceState(null, "", "#/search/" + encodeURIComponent(e.target.value)); doSearch(e.target.value) }, 220) };
  loadAll().then(() => doSearch(q));
}
function doSearch(q) {
  const box = $("#sres"); if (!box) return; q = q.trim();
  if (q.length < 2) { box.innerHTML = `<p class="mut">Type at least two characters.</p>`; return }
  const words = q.toLowerCase().split(/\s+/).filter(Boolean), R = [];
  function searchableText(value) {
    if (value == null) return "";
    if (typeof value === "string" || typeof value === "number") return String(value);
    if (Array.isArray(value)) return value.map(searchableText).join(" ");
    if (typeof value === "object") return Object.keys(value).map(key => searchableText(value[key])).join(" ");
    return "";
  }
  outer: for (const m of META.mods) { const d = DQ[m.id]; if (!d) continue; for (let s = 0; s < d.sessions.length; s++) { const se = d.sessions[s]; for (let k = 0; k < se.sets.length; k++) { const st = se.sets[k]; for (let i = 0; i < st.items.length; i++) { const it = st.items[i]; const hay = searchableText([it, st.title, st.help, se.short, se.name, m.name, m.title]).toLowerCase(); if (words.every(w => hay.includes(w))) { R.push({ m, s, k, i, se, st, it }); if (R.length >= 200) break outer } } } } }
  const re = new RegExp("(" + words.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "gi");
  const hl = t => esc(t).replace(re, "<mark>$1</mark>");
  box.innerHTML = R.length ? `<p class="mut" style="margin:0 0 10px">${R.length >= 200 ? "200+" : R.length} result${R.length === 1 ? "" : "s"}</p><div class="list">${R.map(r => `<a class="li" href="#/m/${r.m.id}/${r.s + 1}/${r.k + 1}/${r.i + 1}"><span class="m"><b>${hl(r.it.q)}${r.st.kind === "terms" && r.it.h ? " " + hl(r.it.h) : ""}</b><small>${esc(r.m.name)} · ${esc(r.se.short)} · ${esc(r.st.title)}</small></span></a>`).join("")}</div>` : `<div class="empty2">Nothing matches “${esc(q)}”. Try a shorter word.</div>`;
}

/* ---------- difficulty, spaced review, weak areas, reports, start page ---------- */
const DIFN = ["Easy", "Medium", "Hard"];
function dif(st, it) {
  const t = (st.title || "") + " " + (st.id || "");
  if (st.kind === "case" || /your call|scenario|capstone|final|think it through|case/i.test(t) || /^Your call/.test(it.q) || (it.h && isLog(it.h) && it.h.length > 60)) return 2;
  if (st.kind === "terms" || /basics|quick check|where do you stand|warm.?up|key terms/i.test(t)) return 0;
  return 1;
}
const SRI = [1, 3, 7, 14, 30];
function srHook(key, ok) {
  S.sr = S.sr || {}; const now = Date.now(), r = S.sr[key];
  if (!ok) { S.sr[key] = { b: 0, d: now + 864e5 }; return }
  if (r && r.d <= now + 36e5) { const b = r.b + 1; if (b >= SRI.length) delete S.sr[key]; else S.sr[key] = { b, d: now + SRI[b] * 864e5 } }
}
function srDue() { const now = Date.now(), R = []; for (const k in S.sr || {}) { const [id, i] = k.split("|"); if (S.sr[k].d <= now && SETS[id] && SETS[id].st.items[+i]) R.push([id, +i]) } return R }
function srBacklog() { let n = 0; for (const k in S.sr || {}) n++; return n }
function weakSets() {
  const by = {};
  for (const k in S.a) { const a = S.a[k]; if (!("ok" in a)) continue; const id = k.split("|")[0]; const x = by[id] = by[id] || { n: 0, ok: 0 }; x.n++; if (a.ok) x.ok++ }
  return Object.entries(by).filter(([id, x]) => x.n >= 4 && SETS[id]).map(([id, x]) => ({ id, ...x, p: pct(x.ok, x.n), X: SETS[id] })).filter(r => r.p < 70).sort((a, b) => a.p - b.p || b.n - a.n).slice(0, 12);
}
const SECP = { Module3_Session01_General_Security_Concepts: 1, Module3_Session02_Cyber_Threats_and_Human_Vulnerabilities: 2, Module3_Session03_Network_Security_Architecture: 3, Module3_Session04_Network_Security_Architecture_II: 3, Module3_Session05_Identity_and_Access_Management: 4, Module3_Session06_Security_Implementation: 3, Module3_Session07_Logging_and_Auditing: 4, Module3_Session08_Vulnerability_and_Patch_Management: 4, Module3_Session09_Incident_Response: 4, Module3_Session10_Digital_Forensics_and_Recovery: 4, Module3_Session1112_GRC_Full: 5, Module3_Session13_Cloud_Security_Deep_Dive: 3 };
const SECD = [[1, "General Security Concepts", 12], [2, "Threats, Vulnerabilities & Mitigations", 22], [3, "Security Architecture", 18], [4, "Security Operations", 28], [5, "Security Program Management & Oversight", 20]];
function secDomains(d) {
  const R = SECD.map(([n, t, w]) => ({ n, t, w, total: 0, done: 0, ok: 0, an: 0 }));
  d.sessions.forEach(se => { const dn = SECP[se.key.replace(/[^A-Za-z0-9_]/g, "")] || SECP[se.key]; if (!dn) return; const r = R[dn - 1]; se.sets.forEach(st => st.items.forEach((it, i) => { if (!auto(it)) return; r.total++; const a = A(st, i); if (a && "ok" in a) { r.done++; r.an++; if (a.ok) r.ok++ } })) });
  return R;
}
function secBox(d) {
  if (d.id !== 3) return "";
  const R = secDomains(d);
  return `<section class="box"><h3 style="margin:0 0 4px">Security+ SY0-701 domains</h3><p class="mut" style="margin:0 0 10px;font-size:13.5px">Your coverage of each exam domain (weight in brackets). Sessions are mapped to the domain they mostly teach.</p>${R.map(r => { const q = pct(r.ok, r.an); return `<div class="bar"><div class="r"><span>${r.n}. ${esc(r.t)} (${r.w}%)</span><span>${r.done}/${r.total}${r.an ? " · " + q + "%" : ""}</span></div><div class="tr"><i style="width:${pct(r.done, r.total)}%;background:${r.an ? colorFor(q) : "var(--line)"}"></i></div></div>` }).join("")}</section>`;
}
const RWHY = ["Wrong answer marked as correct", "Explanation is wrong or unclear", "Question is unclear", "Out of date", "Typo or format", "Other"];
function repDlg(key) {
  const [id, i] = key.split("|"), X = SETS[id], it = X && X.st.items[+i]; if (!it) return;
  const cur = (S.rep || {})[key] || {};
  const d = document.createElement("dialog"); d.className = "rdlg"; d.setAttribute("aria-labelledby", "rdT");
  d.innerHTML = `<form method="dialog"><h3 id="rdT">Report a problem with this question</h3><p class="mut" style="font-size:14px;margin:0 0 10px">${esc(it.q.slice(0, 160))}</p><label>What is wrong?<select id="rdW">${RWHY.map(w => `<option${cur.why === w ? " selected" : ""}>${w}</option>`).join("")}</select></label><label>Details (optional)<textarea id="rdN" rows="3" placeholder="What should it say?">${esc(cur.note || "")}</textarea></label><p class="mut" style="font-size:13px;margin:6px 0 0">Saved on this device. Send all your reports from My mistakes → Reported questions.</p><div class="acts"><button class="btn pri" value="ok" data-tip="Save this report on this device.">Save report</button>${cur.t ? `<button class="btn ghost" value="del" data-tip="Remove your report for this question.">Remove report</button>` : ""}<button class="btn ghost" value="x" data-tip="Close without saving.">Cancel</button></div></form>`;
  document.body.appendChild(d); d.showModal();
  d.addEventListener("close", () => { S.rep = S.rep || {}; if (d.returnValue === "ok") { S.rep[key] = { why: $("#rdW", d).value, note: $("#rdN", d).value.trim(), t: Date.now() }; toast("Report saved. Send it from My mistakes.") } else if (d.returnValue === "del") { delete S.rep[key]; toast("Report removed") } save(); d.remove(); if (CUR) CUR.after && VIEW === "module" ? renderModule() : VIEW === "run" ? renderRun() : 0 });
}
function repText() {
  const L2 = ["SOC Diploma Practice · question reports", `From: ${S.name || "(no name)"} · ${new Date().toLocaleString()}`, ""];
  for (const k in S.rep || {}) { const [id, i] = k.split("|"), X = SETS[id]; if (!X) continue; const it = X.st.items[+i], m = META.mods.find(z => z.id === X.m), r = S.rep[k]; L2.push(`- ${m.name} · ${X.se.short} · ${X.st.title} · Q${+i + 1}`, `  Question: ${it.q}`, `  Problem: ${r.why}${r.note ? " — " + r.note : ""}`, `  Link: #/m/${X.m}/${X.s + 1}/${X.k + 1}/${+i + 1}`, "") }
  return L2.join("\n");
}
function keyPoints(m) {
  m = String(m || ""); let L2 = m.split(/\n+/).map(x => x.replace(/^\s*(\d+[.)]|[-•*])\s*/, "").trim()).filter(x => x.length > 12 && !/:$/.test(x));
  if (L2.length < 3) L2 = m.replace(/\s+/g, " ").split(/(?<=[.;!?])\s+(?=[A-Z0-9"(])/).map(x => x.trim()).filter(x => x.length > 12);
  return L2.slice(0, 8);
}
function bkInfo() { const n = Object.keys(S.a).length, t = S.bk || 0, days = t ? Math.floor((Date.now() - t) / 864e5) : null; return { n, t, days, due: n >= 20 && (!t || days >= 7) } }
function startView() {
  VIEW = "start"; nav("start"); document.title = "Start here · Practice"; $("#crumb").innerHTML = "/ <b>Start here</b>";
  APP().innerHTML = `<div class="shead"><div><h1>Start here</h1><p class="mut">How the two sites fit together, and the order that works best.</p></div></div>
  <div class="box start"><h2>1. Study a module, then practise it here</h2><p>Each module page has the same sessions as the course. Every session has quizzes, key terms, drills and an interview set. A wrong answer explains the correct answer; option-by-option notes appear where they are available.</p>
  <h2>2. Follow this order</h2><ol><li>Module 1 Network Fundamentals → Module 2 Operating Systems</li><li>Module 3 Security+ (check your domain coverage on its page)</li><li>Module 4 Attacks → Module 5 Blue Team (SEC450) → Module 6 QRadar & Splunk</li><li>Bonus sessions for the tools you will use at work</li><li>Interview Prep and the Handbook drills before job interviews</li></ol>
  <h2>3. Work alerts in CaseDesk</h2><p>${META.inv ? `<a href="${META.inv}">CaseDesk</a>` : "CaseDesk"} is the SOC console: start with the L1 queue, import an alert as a case, investigate it in the tabs, contain it in the Response tab and close it. The mentor review tells you what you missed.</p>
  <h2>4. Fix your mistakes on a schedule</h2><p>Every wrong answer goes into <a href="#/review">My mistakes</a>. Questions due today come back after 1, 3, 7, 14 and 30 days until you get them right each time. Weak areas lists the sets where your accuracy is lowest.</p>
  <h2>5. Keep a backup</h2><p>Progress lives in this browser only. Save a backup file every week from the home page, and restore it on another device. The site reminds you when your last backup is more than a week old.</p>
  <h2>6. Tell the author about mistakes</h2><p>Use the <b>!</b> button on any question to report a problem. Send all your reports from My mistakes.</p>
  <div class="acts"><a class="btn pri" href="#/m/1">Start Module 1</a><a class="btn" href="#/exam">Take a placement exam</a></div></div>`;
}

/* ---------- events ---------- */
document.addEventListener("click", e => {
  const b = e.target.closest("button,a[data-exam]"); if (!b) return;
  if (b.dataset.exam) { EXCFG.scope = b.dataset.exam; EXCFG.sess = MV ? String(MV.s) : ""; return }
  if (b.dataset.flag) { const k = b.dataset.flag; if (S.fl[k]) delete S.fl[k]; else S.fl[k] = 1; save(); b.setAttribute("aria-pressed", !!S.fl[k]); toast(S.fl[k] ? "Flagged. Find it under My mistakes." : "Flag removed"); return }
  if (b.dataset.rep) { repDlg(b.dataset.rep); return }
  if (b.dataset.xd != null) { EXCFG.dif = +b.dataset.xd; document.querySelectorAll("[data-xd]").forEach(x => x.setAttribute("aria-pressed", x === b)); poolInfo(); return }
  if (b.dataset.opt != null) { pick(+b.dataset.opt); return }
  if (b.dataset.zoom) { zoom(b.dataset.zoom); return }
  if (b.dataset.zoomf) { const lb = $("#lb"); $("img", lb).src = imgSrc(b.dataset.zoomf); $("img", lb).alt = ""; $("p", lb).textContent = ""; lb.classList.add("on"); $(".x", lb).focus(); return }
  if (b.dataset.rate != null && CUR) { const k = kid(CUR.st, CUR.i); S.a[k] = Object.assign(S.a[k] || {}, { r: +b.dataset.rate, show: 1 }); save(); CUR.after(); return }
  if (b.dataset.s != null && MV) { goMod(+b.dataset.s, 0, 0); return }
  if (b.dataset.set != null && MV) { const st = MV.d.sessions[MV.s].sets[+b.dataset.set]; goMod(MV.s, +b.dataset.set, order(st)[0]); if (innerWidth < 1000) $("#panel").scrollIntoView({ behavior: "smooth" }); return }
  if (b.dataset.go != null && MV) { MV.i = +b.dataset.go; renderModule(); return }
  if (b.dataset.rgo != null && RUN) { RUN.pos = +b.dataset.rgo; renderRun(); return }
  if (b.dataset.xn) { EXCFG.n = +b.dataset.xn; document.querySelectorAll("[data-xn]").forEach(x => x.setAttribute("aria-pressed", x === b)); return }
  if (b.dataset.xt) { EXCFG.timer = +b.dataset.xt; document.querySelectorAll("[data-xt]").forEach(x => x.setAttribute("aria-pressed", x === b)); return }
  const act = b.dataset.act; if (!act) return;
  const st = MV && VIEW === "module" ? MV.d.sessions[MV.s].sets[MV.k] : CUR ? CUR.st : null;
  switch (act) {
    case "next": step(1); break; case "prev": step(-1); break; case "nextset": nextSet(); break; case "check": check(); break;
    case "show": { const k = kid(CUR.st, CUR.i); S.a[k] = Object.assign(S.a[k] || {}, { show: 1 }); save(); CUR.after(); break }
    case "wt": S.wt[st.id] = !S.wt[st.id]; save(); VIEW === "run" ? renderRun() : renderModule(); break;
    case "retry": retrySet(st); break;
    case "exitretry": delete MODE[st.id]; renderModule(); break;
    case "resetset": st.items.forEach((_, i) => { delete S.a[kid(st, i)]; delete PERM[kid(st, i)] }); delete MODE[st.id]; MV.i = 0; save(); renderModule(); break;
    case "resetsess": { const se = MV.d.sessions[MV.s]; if (confirm(`Clear all answers in ${se.short}? This cannot be undone.`)) { se.sets.forEach(y => { y.items.forEach((_, i) => { delete S.a[kid(y, i)]; delete PERM[kid(y, i)] }); delete MODE[y.id] }); save(); renderModule() } break }
    case "startexam": { const pool = shuffled(examPool()).slice(0, EXCFG.n); if (!pool.length) { toast("No questions in this pool"); break } const m = EXCFG.scope === "all" ? "Whole diploma" : META.mods.find(z => z.id === +EXCFG.scope).name + (EXCFG.sess !== "" ? " · " + DQ[+EXCFG.scope].sessions[+EXCFG.sess].short : ""); startRun("exam", "Exam · " + m, pool, "exam", EXCFG.timer ? EXCFG.timer * pool.length : 0); break }
    case "rnext": if (RUN.pos < RUN.refs.length - 1) { RUN.pos++; renderRun() } break;
    case "rprev": if (RUN.pos > 0) { RUN.pos--; renderRun() } break;
    case "finish": if (RUN.mode === "exam") { const un = RUN.refs.length - Object.keys(RUN.ans).length; if (un && !confirm(`${un} question${un > 1 ? "s are" : " is"} unanswered. Finish anyway?`)) break } finishRun(); break;
    case "quitrun": RUN = null; location.hash = "#/review"; break;
    case "retrywrongexam": { const w = RUN.refs.filter((r, z) => !RUN.res[z]); startRun("mistakes", "Practise exam mistakes", w, "practice", 0); break }
    case "practisewrong": startRun("mistakes", "Practise my mistakes", shuffled(REV.W), "practice", 0); break;
    case "practiseflags": startRun("flags", "Practise flagged questions", REV.F.slice(), "practice", 0); break;
    case "clearflags": if (confirm("Remove every flag?")) { S.fl = {}; save(); reviewView() } break;
    case "export": exportProgress(); break;
    case "ddcheck": { const k = kid(CUR.st, CUR.i); if (TMP[k] != null) { answer(CUR.st, CUR.i, TMP[k], CUR.mode); delete TMP[k]; CUR.after() } break }
    case "srdue": startRun("mistakes", "Review due today", shuffled(srDue()), "practice", 0); break;
    case "repdl": { const u = URL.createObjectURL(new Blob([repText()], { type: "text/plain" })), x = document.createElement("a"); x.href = u; x.download = `question-reports-${(S.name || "student").replace(/\W+/g, "-").toLowerCase()}.txt`; document.body.appendChild(x); x.click(); x.remove(); setTimeout(() => URL.revokeObjectURL(u), 1000); break }
    case "repsend": { const t = repText(); const note = t.length > 1400 ? "\n\n[Cut here: use Download for the full list]" : ""; window.open("support.html?reason=" + encodeURIComponent("Report a mistake") + "&msg=" + encodeURIComponent(t.slice(0, 1400) + note) + "#contact", "_blank", "noopener"); break; }
    case "repcopy": navigator.clipboard.writeText(repText()).then(() => toast("Copied. Paste it in a message to the author."), () => toast("Copy blocked here: use Download")); break;
    case "repclr": if (confirm("Remove all your question reports?")) { S.rep = {}; save(); reviewView() } break;
    case "lbclose": $("#lb").classList.remove("on"); break;
  }
});
$("#lb").addEventListener("click", e => { if (e.target.id === "lb") e.currentTarget.classList.remove("on") });
document.addEventListener("change", e => { if (e.target.dataset.dd && CUR) { const k = kid(CUR.st, CUR.i), v = e.target.value === "" ? null : +e.target.value; if (CUR.mode === "exam") { RUN.ans[k] = { c: v }; return } TMP[k] = v; const b = document.querySelector('[data-act="ddcheck"]'); if (b) b.disabled = v == null; return } });
document.addEventListener("change", e => { if (e.target.dataset.kp != null && CUR) { const k = kid(CUR.st, CUR.i); const a = S.a[k] = Object.assign(S.a[k] || {}, {}); a.kp = a.kp || []; a.kp[+e.target.dataset.kp] = e.target.checked; save(); CUR.after() } });
document.addEventListener("input", e => { if (e.target.dataset.ta && CUR) { const k = kid(CUR.st, CUR.i); S.a[k] = Object.assign(S.a[k] || {}, { txt: e.target.value }); save() } });
document.addEventListener("keydown", e => {
  if (e.target.matches("textarea,input,select") || e.ctrlKey || e.metaKey || e.altKey) return;
  const lb = $("#lb"); if (lb.classList.contains("on")) { if (e.key === "Escape") lb.classList.remove("on"); return }
  if (e.target.closest && e.target.closest(".stabs") && MV && (e.key === "ArrowRight" || e.key === "ArrowLeft")) { e.preventDefault(); const n = MV.d.sessions.length; goMod((MV.s + (e.key === "ArrowRight" ? 1 : -1) + n) % n, 0, 0); $("#tab" + MV.s).focus(); return }
  if (!CUR) return; const it = CUR.st.items[CUR.i], k = e.key.toLowerCase();
  if (auto(it) && /^[a-j1-9]$/.test(k)) { const pos = /\d/.test(k) ? +k - 1 : "abcdefghij".indexOf(k), P = perm(kid(CUR.st, CUR.i), it.o.length); if (pos < P.length) { e.preventDefault(); pick(P[pos]) } }
  else if (e.key === "ArrowRight") { e.preventDefault(); CUR.next() }
  else if (e.key === "ArrowLeft") { e.preventDefault(); CUR.prev() }
  else if (e.key === "Enter" && it.t === "cb" && (TMP[kid(CUR.st, CUR.i)] || []).length && CUR.mode !== "exam") { e.preventDefault(); check() }
});
window.addEventListener("hashchange", () => { if (VIEW === "run" && RUN && RUN.mode === "exam" && !RUN.done && location.hash !== "#/run") { if (!confirm("Leave the exam? Your answers so far are kept until you finish.")) { history.replaceState(null, "", "#/run"); return } } route(); window.scrollTo({ top: 0 }) });
loadAdvanced().then(() => { applyAdvancedStats(); route() }).catch(error => {
  console.error("Could not load local advanced course data.", error);
  APP().innerHTML = `<div class="empty2">Course data could not be loaded. Open the complete local platform folder and reload this page.</div>`;
});
})();

(function(){
const script=document.createElement("script");
script.src="assets/site-nav.js";
document.body.appendChild(script);
})();

/* ---------- hover help ---------- */
(function () {
  const ACT = { ddcheck: "Check the value you chose in the list.", srdue: "Practise the questions due today in your review schedule.", repdl: "Download all your question reports as a text file to send to the author.", repcopy: "Copy all your question reports to paste into a message.", repclr: "Delete all your question reports from this device.", check: "Check your selected options against the right answer.", show: "Reveal the model answer, then rate how close you were.", wt: "Show or hide the step-by-step analyst walkthrough with screenshots.", prev: "Go to the previous question.", next: "Go to the next question.", nextset: "Open the next set in this session.", finish: "Finish and see your score and every wrong answer explained.", rprev: "Go to the previous question.", rnext: "Go to the next question.", retry: "Practise only the questions you got wrong in this set.", exitretry: "Stop retrying and show the whole set again.", resetset: "Clear your answers in this set and start it again (asks first).", resetsess: "Clear your answers in the whole session (asks first).", startexam: "Start the exam with the modules, count and timer you picked.", newexam: "Set up a new exam.", retrywrongexam: "Practise only the exam questions you got wrong.", quitrun: "Leave this run. Answers you gave in practice stay saved.", practisewrong: "Practise every question you have answered wrong, across all modules.", practiseflags: "Practise every question you flagged.", clearflags: "Remove all your flags.", export: "Download a backup of your progress as a file.", clearall: "Delete all progress on this device (asks first)." };
  const NAV = { "#/start": "Start here: how the sites work and the best order to study.", "#/": "Home: your progress per module and where to continue.", "#/exam": "Exam: mixed questions from the modules you choose, with an optional timer.", "#/review": "Mistakes: every question you got wrong or flagged, ready to practise again.", "#/search": "Search every question, answer and explanation." };
  function tip(el) {
    if (el.dataset.tip) return el.dataset.tip; const d = el.dataset;
    if (d.act) return ACT[d.act] || "";
    if (d.opt != null) return "Choose this option. Afterwards, the answer rationale and any available option notes appear.";
    if (d.go != null) return "Jump to this question. Green = right, red = wrong, grey = answered.";
    if (d.rgo != null) return "Jump to this question in the run.";
    if (d.set != null) return "Open this set of questions.";
    if (d.s != null) return "Open this session.";
    if (d.rate != null) return "Rate your answer against the model answer; it counts toward your progress.";
    if (d.flag) return "Flag this question so you can practise it later from Mistakes.";
    if (d.xd != null) return +d.xd < 0 ? "Any difficulty." : ["Easy: basics and key terms.", "Medium: concept questions.", "Hard: scenarios, logs and investigations."][+d.xd];
    if (d.rep) return "Report a problem with this question.";
    if (d.kp != null) return "Tick if your answer covered this point.";
    if (d.xn) return `Use ${d.xn} questions in the exam.`;
    if (d.xt != null) return +d.xt ? `Exam timer: ${d.xt} seconds per question.` : "No timer: take as long as you need.";
    if (d.zoom) return "Open the screenshot full size.";
    if (d.exam) return "Start an exam from this module only.";
    if (el.id === "imp") return "Restore your progress from a backup file.";
    if (el.id === "nm") return "Your name, shown on your backup and results.";
    if (el.id === "sq") return "Type at least 3 letters to search every question.";
    if (el.id === "xScope" || el.id === "xSess") return "Choose which modules or sessions the exam draws from.";
    const h = el.getAttribute && el.getAttribute("href");
    if (h) { if (NAV[h]) return NAV[h]; if (/^#\/m\/\d+\/\d+\/\d+\/\d+/.test(h)) return "Open this question in its set."; if (/^#\/m\/\d+\/\d+/.test(h)) return "Open this session."; if (/^#\/m\/\d+/.test(h)) return "Open this module: its sessions, sets and your progress.";
      if (/investigations|casedesk|trainer/i.test(h) || el.classList.contains("ext")) return "Open CaseDesk: the SOC investigation simulator with alerts, cases, SIEM, EDR and firewall."; }
    if (el.classList.contains("brand")) return "Back to the home page.";
    if (el.classList.contains("stab")) return "Switch to this session.";
    if (el.title || el.dataset.ttl) return el.title || el.dataset.ttl; return "";
  }
  window.__tip = tip; const tb = document.createElement("div"); tb.id = "tipbox"; tb.setAttribute("role", "tooltip"); tb.setAttribute("aria-hidden", "true"); document.body.appendChild(tb);
  let tm = null, cur = null; const SEL = "[data-tip],button,a,select,input";
  const hide = () => { clearTimeout(tm); tb.classList.remove("on"); cur = null };
  const showFor = el => { if (el.title) { el.dataset.ttl = el.title; el.removeAttribute("title") } const t = tip(el); if (!t) { hide(); return }
    tb.textContent = t; tb.classList.add("on"); const r = el.getBoundingClientRect(), w = tb.offsetWidth, hh = tb.offsetHeight; let x = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8), y = r.bottom + 8; if (y + hh > innerHeight - 8) y = r.top - hh - 8; tb.style.left = x + "px"; tb.style.top = y + "px" };
  document.addEventListener("mouseover", e => { const el = e.target.closest(SEL); if (el === cur) return; hide(); if (!el) return; cur = el; tm = setTimeout(() => showFor(el), 350) });
  document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && el.matches(":focus-visible")) { cur = el; showFor(el) } });
  document.addEventListener("focusout", hide); document.addEventListener("scroll", hide, true); document.addEventListener("mousedown", e => { if (!e.target.closest("#helpfab")) hide() }); addEventListener("keydown", e => { if (e.key === "Escape") hide() });

  /* touch: long-press or help mode shows the same explanation */
  if (matchMedia("(hover: none)").matches) {
    const hb = document.createElement("button"); hb.id = "helpfab"; hb.type = "button"; hb.textContent = "?"; hb.setAttribute("aria-pressed", "false"); hb.setAttribute("aria-label", "Help mode: tap any button to see what it does"); document.body.appendChild(hb);
    let helpOn = false, lp = null, lpFired = false;
    const tshow = el => { const t = tip(el); if (!t) return false; tb.textContent = t; tb.classList.add("on", "touch"); const r = el.getBoundingClientRect(), w = tb.offsetWidth, hh = tb.offsetHeight; let x = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8), y = r.top - hh - 10; if (y < 8) y = r.bottom + 10; tb.style.left = x + "px"; tb.style.top = y + "px"; clearTimeout(tm); tm = setTimeout(hide, 3500); return true };
    hb.onclick = e => { e.stopPropagation(); helpOn = !helpOn; hb.setAttribute("aria-pressed", helpOn); hb.classList.toggle("on", helpOn); toastLike(helpOn ? "Help mode on: tap any button to see what it does. Tap ? again to turn it off." : "Help mode off") };
    const toastLike = t => { tb.textContent = t; tb.classList.add("on", "touch"); tb.style.left = "12px"; tb.style.top = (innerHeight - 150) + "px"; clearTimeout(tm); tm = setTimeout(hide, 2500) };
    document.addEventListener("touchstart", e => { const el = e.target.closest(SEL); if (!el || el === hb) return; lpFired = false; lp = setTimeout(() => { lpFired = tshow(el) }, 500) }, { passive: true });
    ["touchend", "touchmove", "touchcancel"].forEach(ev => document.addEventListener(ev, () => clearTimeout(lp), { passive: true }));
    document.addEventListener("click", e => { const el = e.target.closest(SEL); if (!el || el === hb) return; if (lpFired || helpOn) { if (helpOn) tshow(el); lpFired = false; e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation() } }, true);
  }
})();
/* "More" menu in the top bar: close on outside click or Escape */
document.addEventListener("click", e => { document.querySelectorAll("details.nav-more[open]").forEach(d => { if (!d.contains(e.target)) d.removeAttribute("open"); }); });
document.addEventListener("keydown", e => { if (e.key === "Escape") document.querySelectorAll("details.nav-more[open]").forEach(d => { d.removeAttribute("open"); d.querySelector("summary").focus(); }); });
