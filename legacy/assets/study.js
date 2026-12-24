/* © 2026 Ahmed Emad Eldeen Nasr · Study Center — spaced review, weak spots, flashcards, written practice with rubrics,
   pre/post tests, presenter mode, Security+ coverage and progress backup. Reads the Practice answers (localStorage "dqp")
   read-only and keeps its own state in "soc-study". */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = s => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const LET = "ABCDEFGH", DAY = 864e5, BOX = [0, 1, 3, 7, 14, 30];
  const app = $("#app"); window.DQ = window.DQ || {};
  let storageLocked = false;
  const showStorageWarning = () => {
    let node = $("#studyStorageWarning", app);
    if (!node) { node = document.createElement("div"); node.id = "studyStorageWarning"; node.className = "why no"; node.setAttribute("role", "alert"); app.prepend(node); }
    node.textContent = "Saved progress is read-only. Storage could not be read or written; export a backup or restore a valid one before continuing.";
  };
  const ld = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) || d } catch (e) { storageLocked = true; console.error(`Could not read saved progress for ${k}.`, e); return d } };
  let SS = Object.assign({ srs: {}, conf: {}, cards: {}, wr: {}, pp: {}, log: {}, notes: [], bookmarks: [] }, ld("soc-study", {}));
  if (!Array.isArray(SS.notes)) SS.notes = [];
  if (!Array.isArray(SS.bookmarks)) SS.bookmarks = [];
  const save = () => { if (storageLocked) return false; try { localStorage.setItem("soc-study", JSON.stringify(SS)); return true } catch (e) { storageLocked = true; console.error("Could not save Study Center progress.", e); showStorageWarning(); return false } };
  const AP = ld("dqp", { a: {} }); AP.a = AP.a || {};
  const now = () => Date.now(), pct = (a, b) => b ? Math.round(100 * a / b) : 0;
  const hash = s => { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) } return h >>> 0 };
  const rnd = seed => { let h = hash(String(seed)); return () => { h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0; h = Math.imul(h ^ (h >>> 13), 3266489909) >>> 0; return ((h ^= h >>> 16) >>> 0) / 4294967296 } };
  const shuffle = (a, seed) => { const r = rnd(seed), x = a.slice(); for (let i = x.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1));[x[i], x[j]] = [x[j], x[i]] } return x };
  const auto = it => it.t === "mc" || it.t === "dd" || it.t === "cb";
  const IDX = {}, MODS = [];

  /* ---------------------------------------------------------------- data */
  function loadAll() {
    const ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15];
    const loadScript = src => new Promise((resolve, reject) => {
      const s = document.createElement("script"); s.src = src;
      s.onload = resolve; s.onerror = () => reject(new Error(`Could not load ${src}.`));
      document.head.appendChild(s);
    });
    return Promise.all(ids.map(id => DQ[id] ? Promise.resolve() : loadScript(`data/m${id}.js`)))
      .then(() => window.DQ_ADVANCED ? null : loadScript("data/advanced.js"))
      .then(() => {
        ids.forEach(id => {
          const d = DQ[id];
          if (!d) throw new Error(`Module ${id} did not register its data.`);
          if (!d._advanced) { d.sessions.push(...((window.DQ_ADVANCED || {})[id] || [])); d._advanced = true; }
          MODS.push(d);
          d.sessions.forEach((se, si) => se.sets.forEach(st => st.items.forEach((it, i) => { IDX[st.id + "|" + i] = { m: d, se, si, st, it, i } })));
        });
      });
  }
  const src = r => `Module ${r.m.id} · ${r.se.short || ""} ${r.se.name} · ${r.st.title}`;
  const deck = r => `${r.se.key}.pptx`;
  function answered(key) { const a = AP.a[key], l = SS.log[key]; const out = []; if (a && "ok" in a) out.push(!!a.ok); if (l) out.push(...l.map(x => !!x)); return out }
  function logAns(key, ok) { (SS.log[key] = SS.log[key] || []).push(ok ? 1 : 0); if (SS.log[key].length > 8) SS.log[key].shift() }

  /* ---------------------------------------------------------------- spaced repetition */
  function syncSRS() { let n = 0; for (const k in AP.a) { const a = AP.a[k]; if (a && a.ok === false && !SS.srs[k] && IDX[k]) { SS.srs[k] = { b: 0, due: now(), lap: 1 }; n++ } } if (n) save(); return n }
  function grade(store, key, ok) { const c = store[key] || { b: 0, due: 0, lap: 0 }; if (ok) { c.b = Math.min(5, c.b + 1) } else { c.b = 1; c.lap++ } c.due = now() + BOX[c.b] * DAY; store[key] = c; save() }
  const dueKeys = store => Object.keys(store).filter(k => store[k].b < 5 && store[k].due <= now());

  /* ---------------------------------------------------------------- question runner (MCQ) */
  function runner(keys, opts) {
    let i = 0, score = 0; const res = [];
    const draw = () => {
      if (i >= keys.length) { opts.done && opts.done(score, keys.length, res); return }
      const k = keys[i], r = IDX[k], it = r.it; let conf = opts.conf ? null : "n/a";
      $(opts.el).innerHTML = `<div class="qbox"><div class="qmeta"><span>${i + 1} / ${keys.length}</span><span class="src">${esc(src(r))}</span></div>
        ${it.h ? `<pre class="ctx">${esc(it.h)}</pre>` : ""}<h2>${esc(it.q)}</h2>
        ${opts.conf ? `<div class="conf"><span>Before you answer — how sure are you?</span><button data-c="sure">I'm sure</button><button data-c="unsure">Not sure</button></div>` : ""}
        <div class="opts ${opts.conf ? "locked" : ""}">${it.o.map((o, j) => `<button class="opt" data-j="${j}"><b>${LET[j]}</b><span>${esc(o)}</span></button>`).join("")}</div>
        ${it.t === "cb" ? `<button class="btn" id="cbok" disabled>Submit selection</button>` : ""}<div id="fb"></div></div>`;
      const pick = new Set();
      $$(".conf button", app).forEach(b => b.onclick = () => { conf = b.dataset.c; $$(".conf button", app).forEach(x => x.classList.toggle("on", x === b)); $(".opts", app).classList.remove("locked") });
      const finish = val => {
        const ok = Array.isArray(it.a) ? (val.length === it.a.length && val.every(v => it.a.includes(v))) : val === it.a; if (ok) score++;
        res.push({ k, ok, conf }); logAns(k, ok); if (opts.srs !== false && (SS.srs[k] || !ok)) grade(SS.srs, k, ok);
        if (conf && conf !== "n/a") { const c = SS.conf[conf] = SS.conf[conf] || [0, 0]; c[ok ? 0 : 1]++; save() }
        const corr = Array.isArray(it.a) ? it.a : [it.a];
        $$(".opt", app).forEach((b, j) => { b.disabled = true; b.classList.add(corr.includes(j) ? "good" : (Array.isArray(val) ? val.includes(j) : val === j) ? "bad" : "dim") });
        const wn = it.wn || {};
        $("#fb").innerHTML = `<div class="why ${ok ? "ok" : "no"}"><b>${ok ? "✔ Correct" : "✘ Not quite"} — answer ${corr.map(c => LET[c]).join(", ")}.</b> ${esc(it.w || "")}
          ${Object.keys(wn).length ? `<ul>${Object.keys(wn).map(j => `<li><b>${LET[+j]}</b> — ${esc(wn[j])}</li>`).join("")}</ul>` : ""}
          <div class="srcl">Study it again: <b>${esc(deck(r))}</b> · <a href="index.html#/m/${r.m.id}">open Module ${r.m.id} in Practice</a></div></div>
          <button class="btn" id="nx">${i + 1 < keys.length ? "Next →" : "Finish"}</button>`;
        $("#nx").onclick = () => { i++; draw() };
      };
      $$(".opt", app).forEach(b => b.onclick = () => {
        if (opts.conf && !conf) { $(".conf", app).classList.add("shake"); setTimeout(() => $(".conf", app).classList.remove("shake"), 400); return }
        const j = +b.dataset.j; if (it.t === "cb") { pick.has(j) ? pick.delete(j) : pick.add(j); b.classList.toggle("sel"); $("#cbok").disabled = !pick.size; return } finish(j) });
      if ($("#cbok")) $("#cbok").onclick = () => finish([...pick]);
    };
    draw();
  }

  /* ---------------------------------------------------------------- views */
  const TABS = [["dash", "Dashboard"], ["review", "Review queue"], ["cards", "Flashcards"], ["written", "Written practice"], ["pp", "Pre / post tests"], ["present", "Presenter mode"], ["secplus", "Security+ map"], ["knowledge", "Notes & bookmarks"], ["backup", "Backup"]];
  function shell(tab, html) {
    app.innerHTML = `${storageLocked ? '<div class="why no" role="alert"><b>Saved progress is read-only.</b> Storage could not be read or written; export a backup or restore a valid one before continuing.</div>' : ""}<nav class="tabs">${TABS.map(([k, t]) => `<a href="#/${k}" class="${k === tab ? "on" : ""}">${t}</a>`).join("")}</nav><section>${html}</section>`;
  }
  const modSel = (id, all = true, val = "") => `<select id="${id}">${all ? `<option value="">All modules</option>` : ""}${MODS.map(d => `<option value="${d.id}" ${String(val) === String(d.id) ? "selected" : ""}>Module ${d.id} · ${esc(d.title)}</option>`).join("")}</select>`;

  function dash() {
    const added = syncSRS(); const byMod = {}, area = {}; let tot = 0, ok = 0;
    for (const k in IDX) { const r = IDX[k]; if (!auto(r.it)) continue; const h = answered(k); if (!h.length) continue; const last = h[h.length - 1]; tot++; if (last) ok++;
      const m = byMod[r.m.id] = byMod[r.m.id] || [0, 0]; m[1]++; if (last) m[0]++;
      const ak = r.it.k ? `Module ${r.m.id} · topic: ${r.it.k}` : `Module ${r.m.id} · ${r.se.short || ""} ${r.se.name} · ${r.st.title}`;
      const a = area[ak] = area[ak] || [0, 0]; a[1]++; if (last) a[0]++ }
    const weak = Object.entries(area).filter(([, v]) => v[1] >= 3).sort((a, b) => a[1][0] / a[1][1] - b[1][0] / b[1][1]).slice(0, 10);
    const c = SS.conf, sure = c.sure || [0, 0], uns = c.unsure || [0, 0];
    shell("dash", `<h1>Study dashboard</h1><p class="lead">Built from your answers on the Practice site and in this Study Center. ${added ? `${added} new mistakes were added to your review queue.` : ""}</p>
      <div class="kpis"><div><small>Questions answered</small><b>${tot}</b></div><div><small>Accuracy (latest try)</small><b>${pct(ok, tot)}%</b></div><div><small>Due for review today</small><b>${dueKeys(SS.srs).length + dueKeys(SS.cards).length}</b></div><div><small>Mastered in review</small><b>${Object.values(SS.srs).filter(x => x.b >= 5).length}</b></div></div>
      <h2 class="sr-only">Your results</h2><div class="two"><div class="pane"><h3>Accuracy by module</h3>${MODS.map(d => { const v = byMod[d.id]; return `<div class="bar"><span>M${d.id} · ${esc(d.title)}</span><i style="--w:${v ? pct(v[0], v[1]) : 0}%"></i><em>${v ? pct(v[0], v[1]) + "% of " + v[1] : "—"}</em></div>` }).join("")}</div>
      <div class="pane"><h3>Your 10 weakest areas</h3>${weak.length ? `<ol class="weak">${weak.map(([k, v]) => `<li><span>${esc(k)}</span><em>${pct(v[0], v[1])}% · ${v[1]} answered</em></li>`).join("")}</ol>` : `<p class="mut">Answer at least 3 questions in an area to see it ranked here.</p>`}
      <h3>Confidence check</h3><table class="cal"><tr><td></td><th>Right</th><th>Wrong</th></tr><tr><td>I was sure</td><td>${sure[0]}</td><td class="warn">${sure[1]} <small>confident mistakes</small></td></tr><tr><td>Not sure</td><td class="warn">${uns[0]} <small>lucky guesses</small></td><td>${uns[1]}</td></tr></table>
      <p class="mut sm">Confident mistakes and lucky guesses are invisible in a normal score. Both go back into review.</p></div></div>`);
  }

  function review() {
    syncSRS(); const due = dueKeys(SS.srs);
    shell("review", `<h1>Spaced review</h1><p class="lead">Every question you got wrong comes back after 1, 3, 7, 14 and 30 days. A wrong answer sends it back to day 1. Five correct reviews in a row = mastered.</p>
      <div class="kpis"><div><small>Due now</small><b>${due.length}</b></div><div><small>In the queue</small><b>${Object.values(SS.srs).filter(x => x.b < 5).length}</b></div><div><small>Mastered</small><b>${Object.values(SS.srs).filter(x => x.b >= 5).length}</b></div></div>
      <div class="row"><button class="btn" id="go" ${due.length ? "" : "disabled"}>Review ${Math.min(20, due.length)} due questions</button> <span class="mut">or practise something new:</span> ${modSel("pm")} <button class="btn ghost" id="mix">20 random questions</button></div><div id="run"></div>`);
    const done = (s, n, res) => { const cs = res.filter(r => r.conf === "sure" && !r.ok).length, lg = res.filter(r => r.conf === "unsure" && r.ok).length;
      $("#run").innerHTML = `<div class="why ok"><b>${s} / ${n} correct.</b> ${cs} confident mistakes · ${lg} lucky guesses. <a href="#/review" onclick="location.reload()">Back to the queue</a></div>` };
    $("#go").onclick = () => runner(shuffle(due, now()).slice(0, 20), { el: "#run", conf: true, done });
    $("#mix").onclick = () => { const m = $("#pm").value; const pool = Object.keys(IDX).filter(k => auto(IDX[k].it) && IDX[k].it.t !== "dd" && (!m || String(IDX[k].m.id) === m)); runner(shuffle(pool, now()).slice(0, 20), { el: "#run", conf: true, done }) };
  }

  function termsOf(d, se) { const out = [], seen = new Set();
    (se ? [se] : d.sessions).forEach(s => s.sets.filter(st => st.kind === "terms").forEach(st => st.items.forEach(it => { let t, df;
      if (/^Which term matches/i.test(it.q)) { t = it.o[it.a]; df = String(it.h || "").replace(/^[“"]|[”"]$/g, "") } else { const m = /“(.+)”/.exec(it.q); if (!m) return; t = m[1]; df = it.o[it.a] }
      if (t && df && !seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); out.push({ t, d: df, key: `${d.id}|${t}`, s: s.name }) } }))); return out }
  function cards() {
    shell("cards", `<h1>Flashcards</h1><p class="lead">Say the definition out loud <b>before</b> you flip — recalling from memory beats re-reading. Then grade yourself honestly; cards you miss come back sooner.</p>
      <div class="row">${modSel("cm", false, 1)} <select id="cs"></select> <select id="cdir"><option value="t">Term → definition</option><option value="d">Definition → term</option></select> <label><input type="checkbox" id="cdue"> only cards due</label> <button class="btn" id="cgo">Start</button></div><div id="card"></div>`);
    const fill = () => { const d = DQ[+$("#cm").value]; $("#cs").innerHTML = `<option value="">All sessions</option>` + d.sessions.map((s, i) => `<option value="${i}">${esc(s.short || "")} ${esc(s.name)}</option>`).join("") };
    $("#cm").onchange = fill; fill();
    $("#cgo").onclick = () => { const d = DQ[+$("#cm").value], se = $("#cs").value === "" ? null : d.sessions[+$("#cs").value]; let L = termsOf(d, se);
      if ($("#cdue").checked) L = L.filter(c => !SS.cards[c.key] || SS.cards[c.key].due <= now()); L = shuffle(L, now()).slice(0, 30); let i = 0; const dir = $("#cdir").value;
      const show = () => { if (i >= L.length) { $("#card").innerHTML = `<div class="why ok"><b>Deck finished.</b> ${L.length} cards reviewed.</div>`; return } const c = L[i];
        $("#card").innerHTML = `<div class="fc"><small>${i + 1} / ${L.length} · ${esc(c.s)}</small><div class="front">${esc(dir === "t" ? c.t : c.d)}</div><div class="back" hidden>${esc(dir === "t" ? c.d : c.t)}</div>
          <button class="btn" id="flip">Flip</button><div class="grade" hidden><button data-g="2">I knew it</button><button data-g="1">Partly</button><button data-g="0">I didn't know</button></div></div>`;
        $("#flip").onclick = () => { $(".back", app).hidden = false; $(".grade", app).hidden = false; $("#flip").hidden = true };
        $$(".grade button", app).forEach(b => b.onclick = () => { grade(SS.cards, c.key, b.dataset.g === "2"); i++; show() }) };
      show() };
  }

  const points = m => String(m || "").split(/\n|•|;|(?<=[.!?])\s+(?=[A-Z0-9“"(])|\s+·\s+|\s+→\s+/).map(x => x.replace(/^[\s\-–—,:]+|[\s,]+$/g, "")).filter(x => x.length > 3);
  function written() {
    shell("written", `<h1>Written practice</h1><p class="lead">Write your answer first. Then reveal the model answer and tick every key point you covered — that score is your rubric mark. Drills under 60% come back in your review list.</p>
      <div class="row">${modSel("wm", false, 12)} <select id="wk"><option value="">All written types</option><option value="written">Drills</option><option value="case">Cases / simulations</option><option value="iv">Interview cards</option><option value="lab">Lab tasks</option></select> <label><input type="checkbox" id="wlow"> only ones I scored under 60%</label> <button class="btn" id="wgo">Start</button></div><div id="wr"></div>`);
    $("#wgo").onclick = () => { const mid = +$("#wm").value, kind = $("#wk").value, low = $("#wlow").checked;
      let L = Object.keys(IDX).filter(k => { const r = IDX[k]; return r.m.id === mid && (r.it.t === "para" || r.it.t === "card") && (!kind || r.st.kind === kind) && (!low || (SS.wr[k] && SS.wr[k].s < 60)) });
      L = shuffle(L, now()).slice(0, 15); let i = 0;
      const show = () => { if (i >= L.length) { $("#wr").innerHTML = `<div class="why ok"><b>Set finished.</b> ${L.length ? "" : "Nothing matched the filter."}</div>`; return }
        const k = L[i], r = IDX[k], it = r.it, P = points(it.m);
        $("#wr").innerHTML = `<div class="qbox"><div class="qmeta"><span>${i + 1} / ${L.length}</span><span class="src">${esc(src(r))}</span></div>${it.h && it.t !== "card" ? `<pre class="ctx">${esc(it.h)}</pre>` : ""}<h2>${esc(it.q)}</h2>
          <textarea id="ans" rows="5" placeholder="Your answer — 1 to 3 sentences, name the evidence you used"></textarea><button class="btn" id="rev">Reveal model answer</button>
          <div id="rb" hidden><div class="model"><b>Model answer</b><p>${esc(it.m)}</p></div><b>Rubric — tick each point your answer covered:</b>
          <div class="rub">${P.map((p, j) => `<label><input type="checkbox" data-j="${j}"> ${esc(p)}</label>`).join("")}</div>
          <button class="btn" id="mark">Save mark</button> <span id="sc" class="mut"></span></div></div>`;
        $("#rev").onclick = () => { $("#rb").hidden = false; $("#rev").hidden = true };
        const upd = () => { const t = $$(".rub input:checked", app).length; $("#sc").textContent = `${t} / ${P.length} points · ${pct(t, P.length)}%` }; $$(".rub input", app).forEach(x => x.onchange = upd); upd();
        $("#mark").onclick = () => { const s = pct($$(".rub input:checked", app).length, P.length || 1); SS.wr[k] = { s, t: now() }; save(); i++; show() } };
      show() };
  }

  function prepost() {
    const sample = d => { const pool = []; d.sessions.forEach(se => se.sets.forEach(st => { if (st.kind === "mcq" || st.kind === "terms") st.items.forEach((it, i) => { if (it.t === "mc") pool.push(st.id + "|" + i) }) })); return shuffle(pool, "pp" + d.id).slice(0, 20) };
    shell("pp", `<h1>Pre-test and post-test</h1><p class="lead">Take the same 20-question test before you study a module and again after. The difference is your real progress — useful for students too (run it in the first and last class).</p>
      <table class="pp"><tr><th>Module</th><th>Pre-test</th><th>Latest post-test</th><th>Change</th><th></th></tr>${MODS.map(d => { const p = SS.pp[d.id] || {}; const pre = p.pre, post = p.post && p.post[p.post.length - 1];
        return `<tr><td>M${d.id} · ${esc(d.title)}</td><td>${pre != null ? pre + "%" : "—"}</td><td>${post != null ? post + "%" : "—"}</td><td>${pre != null && post != null ? `<b class="${post >= pre ? "up" : "down"}">${post - pre >= 0 ? "+" : ""}${post - pre} pts</b>` : ""}</td><td><button class="btn sm" data-m="${d.id}">${pre == null ? "Take pre-test" : "Take post-test"}</button></td></tr>` }).join("")}</table><div id="pr"></div>`);
    $$("button[data-m]", app).forEach(b => b.onclick = () => { const d = DQ[+b.dataset.m]; runner(sample(d), { el: "#pr", conf: false, srs: true, done: (s, n) => { const v = pct(s, n), p = SS.pp[d.id] = SS.pp[d.id] || {}; if (p.pre == null) p.pre = v; else (p.post = p.post || []).push(v); save(); prepost() } }); window.scrollTo(0, document.body.scrollHeight) });
  }

  function present() {
    shell("present", `<h1>Presenter mode</h1><p class="lead">Show questions to a class on a projector: big text, answers hidden until you reveal, optional countdown. Keys: → next · ← back · R reveal · T restart timer · Esc exit.</p>
      <div class="row">${modSel("xm", false, 1)} <select id="xs"></select> <select id="xt"><option value="0">No timer</option><option value="30">30 s</option><option value="60" selected>60 s</option><option value="90">90 s</option></select> <button class="btn" id="xgo">Start presenting</button></div>`);
    const fill = () => { const d = DQ[+$("#xm").value]; const o = []; d.sessions.forEach((se, i) => se.sets.forEach((st, j) => { if (st.items.some(auto)) o.push(`<option value="${i}|${j}">${esc(se.short || "")} ${esc(se.name)} — ${esc(st.title)} (${st.items.filter(auto).length})</option>`) })); $("#xs").innerHTML = o.join("") };
    $("#xm").onchange = fill; fill();
    $("#xgo").onclick = () => { const d = DQ[+$("#xm").value], [a, b] = $("#xs").value.split("|").map(Number), st = d.sessions[a].sets[b]; const L = st.items.map((it, i) => [it, i]).filter(([it]) => auto(it)); let i = 0, tm = null, left = 0; const T = +$("#xt").value;
      const ov = document.createElement("div"); ov.className = "pres"; document.body.appendChild(ov); document.documentElement.requestFullscreen && document.documentElement.requestFullscreen().catch(() => {});
      const tick = () => { clearInterval(tm); if (!T) return; left = T; const el = $(".clock", ov); tm = setInterval(() => { left--; if (el) { el.textContent = left + " s"; el.classList.toggle("low", left <= 10) } if (left <= 0) { clearInterval(tm); reveal() } }, 1000) };
      const reveal = () => { const it = L[i][0], corr = Array.isArray(it.a) ? it.a : [it.a]; $$(".po", ov).forEach((x, j) => x.classList.add(corr.includes(j) ? "good" : "dim")); $(".pw", ov).hidden = false; clearInterval(tm) };
      const draw = () => { const it = L[i][0]; ov.innerHTML = `<div class="ptop"><span>${esc(d.sessions[a].name)} · ${esc(st.title)} · ${i + 1}/${L.length}</span><span class="clock">${T ? T + " s" : ""}</span><button class="px">✕</button></div>
        ${it.h ? `<pre class="pctx">${esc(it.h)}</pre>` : ""}<div class="pq">${esc(it.q)}</div><div class="pos">${it.o.map((o, j) => `<div class="po"><b>${LET[j]}</b>${esc(o)}</div>`).join("")}</div>
        <div class="pw" hidden>${esc(it.w || "")}</div><div class="pnav"><button data-a="p">← Back</button><button data-a="r">Reveal (R)</button><button data-a="n">Next →</button></div>`;
        $(".px", ov).onclick = close; $$(".pnav button", ov).forEach(x => x.onclick = () => act(x.dataset.a)); tick() };
      const act = k => { if (k === "n" && i < L.length - 1) { i++; draw() } else if (k === "p" && i > 0) { i--; draw() } else if (k === "r") reveal(); else if (k === "t") tick() };
      const key = e => { if (e.key === "ArrowRight" || e.key === " ") act("n"); else if (e.key === "ArrowLeft") act("p"); else if (/^r$/i.test(e.key)) act("r"); else if (/^t$/i.test(e.key)) act("t"); else if (e.key === "Escape") close() };
      const close = () => { clearInterval(tm); document.removeEventListener("keydown", key); ov.remove(); document.fullscreenElement && document.exitFullscreen().catch(() => {}) };
      document.addEventListener("keydown", key); draw() };
  }

  function secplus() {
    const D = [["1.0 General Security Concepts", 12], ["2.0 Threats, Vulnerabilities & Mitigations", 22], ["3.0 Security Architecture", 18], ["4.0 Security Operations", 28], ["5.0 Security Program Management & Oversight", 20]];
    const MAP = { 0: 0, 1: 1, 2: 2, 3: 2, 4: 3, 5: 3, 6: 3, 7: 3, 8: 3, 9: 3, 10: 4, 11: 2 };
    const d = DQ[3]; const cnt = D.map(() => [0, 0, 0]); let mixed = 0;
    d.sessions.forEach((se, si) => se.sets.forEach(st => st.items.forEach((it, i) => { if (!auto(it)) return; const dm = MAP[si]; if (dm == null) { mixed++; return } cnt[dm][0]++; const h = answered(st.id + "|" + i); if (h.length) { cnt[dm][1]++; if (h[h.length - 1]) cnt[dm][2]++ } })));
    const total = cnt.reduce((a, c) => a + c[0], 0);
    shell("secplus", `<h1>Security+ (SY0-701) coverage map</h1><p class="lead">Module 3 questions grouped by exam domain (by session — an approximation; ${mixed} mixed review/exam questions are not assigned). Compare the share of practice with the exam weight, then check your accuracy per domain.</p>
      <table class="pp"><tr><th>Domain</th><th>Exam weight</th><th>Practice questions</th><th>Share of practice</th><th>Answered</th><th>Your accuracy</th></tr>
      ${D.map(([n, w], j) => { const c = cnt[j], sh = pct(c[0], total); return `<tr><td>${n}</td><td>${w}%</td><td>${c[0]}</td><td><b class="${Math.abs(sh - w) > 6 ? "down" : "up"}">${sh}%</b></td><td>${c[1]}</td><td>${c[1] ? pct(c[2], c[1]) + "%" : "—"}</td></tr>` }).join("")}</table>
      <p class="mut sm">Red share = more than 6 points away from the exam weight. Session → domain: S01 → 1 · S02 → 2 · S03, S04, S12 → 3 · S05–S10 → 4 · S11 → 5.</p>`);
  }

  let editingNoteId = "";
  function localLink(raw) {
    if (!String(raw || "").trim()) return "";
    try {
      const url = new URL(String(raw).trim(), location.href);
      return ["file:", "http:", "https:"].includes(url.protocol) ? url.href : null;
    } catch (e) { return null }
  }
  function knowledge() {
    const editing = SS.notes.find(n => n && n.id === editingNoteId) || null;
    shell("knowledge", `<h1>Notes & bookmarks</h1><p class="lead">Keep investigation notes and useful local or web references on this device. Notes and bookmarks are included in the Study Center backup.</p>
      <div class="knowledge-grid">
        <form class="pane" id="noteForm"><h3>${editing ? "Edit note" : "New note"}</h3>
          <label>Title<input id="noteTitle" maxlength="140" required value="${esc(editing ? editing.title : "")}" placeholder="A short, searchable title"></label>
          <label>Note<textarea id="noteBody" maxlength="8000" rows="5" required placeholder="Write your notes...">${esc(editing ? editing.body : "")}</textarea></label>
          <label>Related URL (optional)<input id="noteUrl" maxlength="2048" value="${esc(editing ? editing.url : "")}" placeholder="A lesson, case, or local reference"></label>
          <div class="row"><button class="btn" type="submit">${editing ? "Update note" : "Save note"}</button>${editing ? '<button class="btn ghost" type="button" id="cancelNote">Cancel</button>' : ""}</div>
        </form>
        <form class="pane" id="bookmarkForm"><h3>Bookmark a resource</h3>
          <label>Title<input id="bookmarkTitle" maxlength="140" required placeholder="Lesson, case, or reference"></label>
          <label>URL<input id="bookmarkUrl" maxlength="2048" required placeholder="Relative path or http(s) URL"></label>
          <div class="row"><button class="btn" type="submit">Save bookmark</button></div>
        </form>
      </div>
      <label class="knowledge-search">Filter saved items<input type="search" id="knowledgeSearch" placeholder="Search notes and bookmarks"></label>
      <div id="knowledgeStatus" class="mut" role="status" aria-live="polite"></div><div id="knowledgeResults" aria-live="polite"></div>`);
    const status = text => { $("#knowledgeStatus").textContent = text || "" };
    const renderItems = () => {
      const q = ($("#knowledgeSearch").value || "").trim().toLowerCase();
      const notes = SS.notes.filter(n => n && typeof n === "object" && typeof n.id === "string" && typeof n.body === "string")
        .filter(n => !q || `${n.title || ""} ${n.body} ${n.url || ""}`.toLowerCase().includes(q))
        .sort((a, b) => (+b.updatedAt || +b.createdAt || 0) - (+a.updatedAt || +a.createdAt || 0));
      const bookmarks = SS.bookmarks.filter(b => b && typeof b === "object" && typeof b.id === "string" && typeof b.url === "string")
        .filter(b => !q || `${b.title || ""} ${b.url}`.toLowerCase().includes(q))
        .sort((a, b) => (+b.createdAt || 0) - (+a.createdAt || 0));
      const link = (raw, label) => {
        const href = localLink(raw);
        if (!href) return "";
        const external = /^https?:/i.test(href);
        return `<a href="${esc(href)}"${external ? ' target="_blank" rel="noopener noreferrer"' : ""}>${label}</a>`;
      };
      const date = value => Number.isFinite(+value) && +value > 0 ? new Date(+value).toLocaleString() : "Date unavailable";
      const noteHtml = notes.map(n => `<article class="knowledge-item"><div class="knowledge-head"><b>${esc(n.title || "Untitled note")}</b><div><button class="btn sm ghost" type="button" data-edit-note="${esc(n.id)}">Edit</button> <button class="btn sm ghost" type="button" data-delete="note" data-id="${esc(n.id)}">Delete</button></div></div>
        <p>${esc(n.body).replace(/\n/g, "<br>")}</p><small>${date(n.updatedAt || n.createdAt)}${n.url ? ` · ${link(n.url, "Open related URL")}` : ""}</small></article>`).join("");
      const bookmarkHtml = bookmarks.map(b => `<article class="knowledge-item"><div class="knowledge-head"><b>${esc(b.title || "Untitled bookmark")}</b><button class="btn sm ghost" type="button" data-delete="bookmark" data-id="${esc(b.id)}">Delete</button></div>
        <p class="mut">${esc(b.url)}</p><small>${date(b.createdAt)} · ${link(b.url, "Open bookmark")}</small></article>`).join("");
      $("#knowledgeResults").innerHTML = `<div class="two"><div><h2>Notes (${notes.length})</h2>${noteHtml || '<p class="mut">No matching notes.</p>'}</div><div><h2>Bookmarks (${bookmarks.length})</h2>${bookmarkHtml || '<p class="mut">No matching bookmarks.</p>'}</div></div>`;
    };
    $("#knowledgeSearch").oninput = renderItems;
    $("#noteForm").onsubmit = event => {
      event.preventDefault();
      const title = $("#noteTitle").value.trim(), body = $("#noteBody").value.trim(), rawUrl = $("#noteUrl").value.trim();
      const url = rawUrl ? localLink(rawUrl) : "";
      if (!title || !body) { status("Enter a title and note before saving."); return }
      if (rawUrl && !url) { status("Use a local file or an http(s) URL."); return }
      const stamp = now();
      if (editing) {
        const note = SS.notes.find(n => n && n.id === editing.id);
        if (!note) { editingNoteId = ""; status("This note no longer exists."); return }
        Object.assign(note, { title, body, url, updatedAt: stamp });
      } else SS.notes.unshift({ id: stamp.toString(36) + Math.random().toString(36).slice(2, 8), title, body, url, createdAt: stamp, updatedAt: stamp });
      if (save()) { editingNoteId = ""; knowledge() }
    };
    $("#bookmarkForm").onsubmit = event => {
      event.preventDefault();
      const title = $("#bookmarkTitle").value.trim(), rawUrl = $("#bookmarkUrl").value.trim(), url = localLink(rawUrl);
      if (!title || !rawUrl) { status("Enter a title and URL before saving."); return }
      if (!url) { status("Use a local file or an http(s) URL."); return }
      SS.bookmarks.unshift({ id: now().toString(36) + Math.random().toString(36).slice(2, 8), title, url, createdAt: now() });
      if (save()) knowledge();
    };
    $("#cancelNote") && ($("#cancelNote").onclick = () => { editingNoteId = ""; knowledge() });
    $("#knowledgeResults").onclick = event => {
      const edit = event.target.closest("[data-edit-note]");
      if (edit) { editingNoteId = edit.dataset.editNote; knowledge(); $("#noteTitle").focus(); return }
      const remove = event.target.closest("[data-delete]");
      if (!remove || !confirm(`Delete this ${remove.dataset.delete}?`)) return;
      if (remove.dataset.delete === "note") SS.notes = SS.notes.filter(n => !n || n.id !== remove.dataset.id);
      else SS.bookmarks = SS.bookmarks.filter(b => !b || b.id !== remove.dataset.id);
      if (editingNoteId === remove.dataset.id) editingNoteId = "";
      if (save()) knowledge();
    };
    renderItems();
  }

  const BACKUP_KEY = /^(?:dqp(?:-m[0-9]+)?|soc-[a-z0-9:_-]+|grclab-v1)$/i;
  function readAppStorage() {
    const data = {};
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && BACKUP_KEY.test(key)) data[key] = localStorage.getItem(key);
    }
    return data;
  }
  function validateBackup(value) {
    if (!value || value.app !== "SOC Diploma progress" || value.v !== 1 || !value.data ||
        typeof value.data !== "object" || Array.isArray(value.data)) throw new Error("Unsupported backup format.");
    const entries = Object.entries(value.data);
    if (!entries.length || entries.length > 500) throw new Error("Backup contains an invalid number of records.");
    entries.forEach(([key, data]) => {
      if (!BACKUP_KEY.test(key) || typeof data !== "string" || key.length > 200 || data.length > 10 * 1024 * 1024)
        throw new Error("Backup contains an unsupported key or value.");
    });
    return entries;
  }
  function backup() {
    let data = {}, storageError = "";
    try { data = readAppStorage() } catch (error) { storageError = "Browser storage could not be read."; console.error(storageError, error) }
    const keys = Object.keys(data).sort();
    shell("backup", `<h1>Backup and restore your progress</h1><p class="lead">Progress lives in this browser only (Practice answers, Study Center, GRC Lab, CaseDesk, Workbench). Export it to a file before you change device, clear the browser or reinstall — and import it on the new one.</p>
      <div class="row"><button class="btn" id="ex" ${storageError ? "disabled" : ""}>Export all progress (.json)</button> <label class="btn ghost">Import a backup file<input type="file" id="im" accept=".json,application/json" hidden></label></div>
      <p class="mut sm">Application data keys included: ${keys.map(esc).join(", ") || "none"}. Other browser storage is not exported or modified.</p>
      <p class="mut sm">Restore accepts this site's version 1 backup format, validates every key before writing, and preserves unrelated browser data. Back up the current state first.</p>
      <div id="bk">${storageError ? '<div class="why no" role="alert">Browser storage could not be read. No backup was created.</div>' : ""}</div>`);
    $("#ex").onclick = () => {
      try {
        const current = readAppStorage();
        if (!Object.keys(current).length) throw new Error("No application data is available to export.");
        const o = { app: "SOC Diploma progress", v: 1, at: new Date().toISOString(), data: current };
        const url = URL.createObjectURL(new Blob([JSON.stringify(o)], { type: "application/json" }));
        const a = document.createElement("a"); a.href = url; a.download = `diploma-progress-${new Date().toISOString().slice(0, 10)}.json`; a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        $("#bk").innerHTML = `<div class="why ok">Backup exported with ${Object.keys(current).length} application data items.</div>`;
      } catch (error) {
        console.error("Could not export Study Center backup.", error);
        $("#bk").innerHTML = `<div class="why no" role="alert">Backup export failed. Check browser storage and try again.</div>`;
      }
    };
    $("#im").onchange = event => {
      const file = event.target.files[0]; event.target.value = "";
      if (!file) return;
      if (file.size > 20 * 1024 * 1024) { $("#bk").innerHTML = `<div class="why no" role="alert">Backup file is too large (maximum 20 MB).</div>`; return }
      file.text().then(text => {
        const backupFile = JSON.parse(text), entries = validateBackup(backupFile);
        if (!confirm(`Restore ${entries.length} application data items from ${backupFile.at || "the file"}? Matching current keys will be replaced; unrelated keys remain untouched.`)) return;
        const previous = entries.map(([key]) => [key, localStorage.getItem(key)]);
        try {
          entries.forEach(([key, value]) => localStorage.setItem(key, value));
        } catch (writeError) {
          const rollbackErrors = [];
          previous.forEach(([key, value]) => {
            try { value === null ? localStorage.removeItem(key) : localStorage.setItem(key, value) }
            catch (rollbackError) { rollbackErrors.push({ key, error: rollbackError }) }
          });
          if (rollbackErrors.length) console.error("Backup restore failed and some records could not be rolled back.", rollbackErrors);
          throw new Error(rollbackErrors.length ? "Restore failed; rollback was incomplete." : "Restore failed; previous values were restored.");
        }
        storageLocked = true;
        $("#bk").innerHTML = `<div class="why ok"><b>Restore completed.</b> This page will reload to use the restored progress.</div>`;
        setTimeout(() => location.reload(), 900);
      }).catch(error => {
        console.error("Could not restore Study Center backup.", error);
        const partial = /rollback was incomplete/i.test(error.message || "");
        $("#bk").innerHTML = `<div class="why no" role="alert">${esc(error.message || "That file could not be restored.")} ${partial ? "Some saved items may have changed; export a backup of the current state and verify it." : "Current saved data was preserved."}</div>`;
      });
    };
  }

  const R = { dash, review, cards, written, pp: prepost, present, secplus, knowledge, backup };
  const route = () => { const k = location.hash.replace(/^#\/?/, "") || "dash"; (R[k] || dash)(); window.scrollTo(0, 0) };
  app.innerHTML = `<p class="mut">Loading all modules…</p>`;
  loadAll().then(() => { window.addEventListener("hashchange", route); route() }).catch(error => {
    console.error("Could not load Study Center course data.", error);
    app.innerHTML = `<p class="why no" role="alert">Course data could not be loaded. Open the complete local platform folder and reload this page.</p>`;
  });
})();
