/* © 2026 Ahmed Emad Eldeen Nasr · GRC Lab engine. All rights reserved. */
(() => {
  "use strict";
  const D = window.GRCLAB, $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const KEY = "grclab-v1";
  let P = {}, storageLocked = false; try { P = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { storageLocked = true; console.error("Could not read GRC Lab progress; existing data will not be overwritten.", e); }
  const showStorageWarning = () => { if (!app) return; let node = $("#grcStorageWarning", app); if (!node) { node = document.createElement("p"); node.id = "grcStorageWarning"; node.className = "note bad"; node.setAttribute("role", "alert"); app.prepend(node); } node.textContent = "Saved progress is read-only. Storage could not be read or written; reset this app or restore a browser backup before continuing."; };
  const save = () => { if (storageLocked) return false; try { localStorage.setItem(KEY, JSON.stringify(P)); return true; } catch (e) { storageLocked = true; console.error("Could not save GRC Lab progress.", e); showStorageWarning(); return false; } };
  const hash = s => { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return h >>> 0; };
  const shuffle = (arr, seed) => { const a = arr.map((x, i) => [x, i]); let h = hash(seed); for (let i = a.length - 1; i > 0; i--) { h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0; const j = h % (i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const app = $("#app");
  const pct = (a, b) => b ? Math.round(100 * a / b) : 0;
  const badge = id => P[id] != null ? `<span class="pill ${P[id] >= 80 ? "ok" : P[id] >= 50 ? "mid" : "bad"}">${P[id]}%</span>` : `<span class="pill">new</span>`;
  const record = (id, score) => { P[id] = Math.max(P[id] || 0, score); save(); };
  const head = (kind, o, back = "#/") => `<a class="back" href="${back}">← GRC Lab</a><div class="lhead"><span class="kick">${kind} ${esc(o.n)} · ${esc(o.tag)}</span><h1>${esc(o.title)}</h1><p class="lead">${esc(o.brief)}</p></div>`;
  const result = (got, max, extra = "") => `<div class="lres ${pct(got, max) >= 80 ? "ok" : pct(got, max) >= 50 ? "mid" : "bad"}"><b>${got} / ${max}</b> · ${pct(got, max)}% ${extra}</div>`;

  /* ---------------------------------------------------------------- home */
  function home() {
    const done = Object.keys(P).length, all = D.sims.length + D.cases.length;
    const avg = done ? Math.round(Object.values(P).reduce((a, b) => a + b, 0) / done) : 0;
    app.innerHTML = `<section class="hero"><div><span class="kick">Module 12, GRC track</span><h1>GRC Lab</h1>
      <p class="lead">Hands-on simulations and case files for governance, risk and compliance — score risks, build an SoA, sample an audit, triage vendors and incidents, then work through realistic cases where every option is explained.</p></div>
      <div class="stat"><div><b>${done}</b><small>of ${all} started</small></div><div><b>${avg}%</b><small>average best score</small></div></div></section>
      <h2 class="sec">Simulations <small>${D.sims.length} interactive tools</small></h2>
      <div class="cards">${D.sims.map(s => `<a class="card" href="#/sim/${s.id}"><span class="kick">Simulation ${s.n} · ${esc(s.tag)}</span><b>${esc(s.title)}</b><p>${esc(s.brief)}</p><span class="foot2">${badge(s.id)}<span class="mut">${s.s} tasks</span></span></a>`).join("")}</div>
      <h2 class="sec">Case files <small>${D.cases.length} decision scenarios</small></h2>
      <div class="cards">${D.cases.map(c => `<a class="card case" href="#/case/${c.id}"><span class="kick">${c.n} · ${esc(c.tag)}</span><b>${esc(c.title)}</b><p>${esc(c.brief)}</p><span class="foot2">${badge(c.id)}<span class="mut">${c.steps.length} decisions · ${c.lvl}</span></span></a>`).join("")}</div>
      <p class="note">Full solved write-ups (brief → exhibits → solution path → findings → lessons) for cases C1–C12 are in the slides and on the site: <a href="index.html#/m/12">Module 12 · sessions 26–27, GRC Casebook</a>.</p>      <p class="note">Progress is stored only in this browser. <button class="lnk" id="rst">Reset progress</button></p>
      ${storageLocked ? '<p class="note bad" role="alert">Saved progress could not be read. Reset this app or restore a browser backup before saving.</p>' : ""}`;
    $("#rst").onclick = () => { if (confirm("Reset all GRC Lab progress in this browser?")) { try { localStorage.removeItem(KEY); storageLocked = false; P = {}; save(); home(); } catch (e) { storageLocked = true; console.error("Could not reset GRC Lab progress.", e); home(); } } };
  }

  /* ---------------------------------------------------------------- generic table sim */
  function tableSim(s) {
    const st = {};
    app.innerHTML = head("Simulation", s) + `<div class="intro">${s.intro}</div>
      <div class="tw"><table class="lt"><thead><tr><th>#</th><th>Item</th>${s.cols.map(c => `<th>${esc(c.l)}</th>`).join("")}</tr></thead><tbody>
      ${s.rows.map((r, i) => `<tr data-i="${i}"><td class="mono">${i + 1}</td><td>${r.t}<div class="why" hidden></div></td>${s.cols.map(c => `<td><select data-k="${c.k}"><option value="">— choose —</option>${c.o.map(o => `<option>${esc(o)}</option>`).join("")}</select></td>`).join("")}</tr>`).join("")}
      </tbody></table></div><div class="bar"><button class="btn" id="chk">Check answers</button><button class="btn ghost" id="rs">Reset</button><span id="out"></span></div>`;
    $("#chk").onclick = () => {
      let got = 0, max = 0, empty = 0;
      $$("tbody tr", app).forEach(tr => {
        const r = s.rows[+tr.dataset.i]; let rowok = true;
        $$("select", tr).forEach(sel => { max++; const ok = sel.value === r.a[sel.dataset.k]; if (!sel.value) empty++; if (ok) got++; else rowok = false; sel.className = ok ? "good" : "wrong"; });
        const w = $(".why", tr); w.hidden = false;
        w.innerHTML = `<b>${rowok ? "✔ Correct." : "✘ Model answer: " + s.cols.map(c => esc(r.a[c.k])).join(" · ") + "."}</b> ${esc(r.why)}`;
        w.className = "why " + (rowok ? "ok" : "bad");
      });
      $("#out").innerHTML = result(got, max, empty ? `· ${empty} left blank` : ""); record(s.id, pct(got, max));
    };
    $("#rs").onclick = () => tableSim(s);
  }

  /* ---------------------------------------------------------------- heat map */
  function heatSim(s) {
    const pos = {}; let cur = 0;
    const band = v => s.bands.find(b => v >= b[0] && v <= b[1]);
    const draw = (checked) => {
      const cells = [];
      for (let L = 5; L >= 1; L--) {
        cells.push(`<div class="ax">${L}</div>`);
        for (let I = 1; I <= 5; I++) {
          const v = L * I, b = band(v); const here = Object.entries(pos).filter(([, p]) => p.L === L && p.I === I).map(([k]) => +k + 1);
          const model = checked ? s.rows.map((r, k) => (r.L === L && r.I === I) ? k + 1 : 0).filter(Boolean) : [];
          cells.push(`<button class="cell" data-l="${L}" data-i="${I}" style="--c:${b[3]}" title="L${L} × I${I} = ${v}"><small>${v}</small>${here.map(k => `<span class="hd ${k - 1 === cur ? "on" : ""}">${k}</span>`).join("")}${model.map(k => `<span class="hd model">${k}</span>`).join("")}</button>`);
        }
      }
      cells.push(`<div></div>` + [1, 2, 3, 4, 5].map(i => `<div class="ax">${i}</div>`).join(""));
      $("#hm").innerHTML = cells.join("");
      $$(".cell", app).forEach(c => c.onclick = () => { pos[cur] = { L: +c.dataset.l, I: +c.dataset.i }; if (cur < s.rows.length - 1 && !pos[cur + 1]) cur++; list(); draw(); });
    };
    const list = () => { $("#sc").innerHTML = s.rows.map((r, k) => `<button class="scn ${k === cur ? "on" : ""} ${pos[k] ? "set" : ""}" data-k="${k}"><span class="hd">${k + 1}</span><span>${esc(r.t)}${pos[k] ? `<em>L${pos[k].L} × I${pos[k].I} = ${pos[k].L * pos[k].I}</em>` : ""}</span><div class="why" hidden></div></button>`).join("");
      $$(".scn", app).forEach(b => b.onclick = () => { cur = +b.dataset.k; list(); draw(); }); };
    app.innerHTML = head("Simulation", s) + `<div class="intro">${s.intro}</div>
      <div class="scales"><div><b>Likelihood</b>${s.scales.L.map((x, i) => `<span><i>${i + 1}</i>${esc(x)}</span>`).join("")}</div><div><b>Impact</b>${s.scales.I.map((x, i) => `<span><i>${i + 1}</i>${esc(x)}</span>`).join("")}</div>
      <div><b>Appetite bands</b>${s.bands.map(b => `<span><i style="background:${b[3]}"></i>${b[0]}–${b[1]}: ${esc(b[2])}</span>`).join("")}</div></div>
      <div class="heat"><div id="sc" class="scl"></div><div><div class="hmt">Likelihood ↑ · Impact →</div><div id="hm" class="hm"></div><p class="mut sm">Purple dots after checking = committee rating.</p></div></div>
      <div class="bar"><button class="btn" id="chk">Check ratings</button><button class="btn ghost" id="rs">Reset</button><span id="out"></span></div>`;
    list(); draw();
    $("#chk").onclick = () => {
      let got = 0;
      s.rows.forEach((r, k) => {
        const p = pos[k]; const ok = p && Math.abs(p.L - r.L) + Math.abs(p.I - r.I) <= 1; if (ok) got++;
        const ub = p ? band(p.L * p.I) : null, mb = band(r.L * r.I);
        const w = $$(".scn .why", app)[k]; w.hidden = false; w.className = "why " + (ok ? "ok" : "bad");
        w.innerHTML = `<b>${ok ? "✔ Within one step." : p ? "✘ Too far from the committee." : "✘ Not rated."}</b> Committee: L${r.L} × I${r.I} = ${r.L * r.I} (${esc(mb[2])})${ub && ub !== mb ? ` — your band: ${esc(ub[2])}` : ""}. ${esc(r.why)}`;
      });
      draw(true); $("#out").innerHTML = result(got, s.rows.length); record(s.id, pct(got, s.rows.length));
    };
    $("#rs").onclick = () => heatSim(s);
  }

  /* ---------------------------------------------------------------- ALE */
  function aleSim(s) {
    const f = n => isFinite(n) ? n.toLocaleString("en-US", { maximumFractionDigits: 1 }) : "—";
    app.innerHTML = head("Simulation", s) + `<div class="intro">${s.intro}</div>
      <div class="calc"><div class="inputs">
        <label>Asset value (AV) <input type="number" id="av" value="1000000"></label><label>Exposure factor (EF %) <input type="number" id="ef" value="25"></label>
        <label>ARO before <input type="number" id="aro" value="0.5" step="0.1"></label><label>ARO after control <input type="number" id="aro2" value="0.1" step="0.1"></label>
        <label>Annual control cost <input type="number" id="cc" value="50000"></label></div>
        <div class="outs" id="co"></div></div>
      <h2 class="sec">Exercises</h2>${s.ex.map((e, i) => `<div class="ex" data-i="${i}"><p><b>${i + 1}.</b> ${esc(e.q)}</p><input type="number" step="any" placeholder="your answer"><div class="why" hidden></div></div>`).join("")}
      <div class="bar"><button class="btn" id="chk">Check answers</button><span id="out"></span></div>`;
    const calc = () => { const av = +$("#av").value, ef = +$("#ef").value / 100, a1 = +$("#aro").value, a2 = +$("#aro2").value, c = +$("#cc").value;
      const sle = av * ef, ale1 = sle * a1, ale2 = sle * a2, rosi = c ? (ale1 - ale2 - c) / c * 100 : NaN;
      $("#co").innerHTML = `<div><small>SLE</small><b>${f(sle)}</b></div><div><small>ALE before</small><b>${f(ale1)}</b></div><div><small>ALE after</small><b>${f(ale2)}</b></div><div><small>Risk reduction</small><b>${f(ale1 - ale2)}</b></div><div class="${rosi >= 0 ? "g" : "r"}"><small>ROSI</small><b>${f(rosi)}%</b></div>
        <p class="mut sm">${rosi >= 0 ? "The control returns more than it costs on these numbers." : "On these numbers the control costs more than the loss it removes — look for cheaper controls or non-financial drivers (regulation, reputation)."}</p>`; };
    $$(".inputs input", app).forEach(i => i.oninput = calc); calc();
    $("#chk").onclick = () => { let got = 0;
      s.ex.forEach((e, i) => { const box = $$(".ex", app)[i], v = parseFloat($("input", box).value), ok = isFinite(v) && Math.abs(v - e.a) <= Math.max(e.tol, Math.abs(e.a) * 0.005); if (ok) got++;
        const w = $(".why", box); w.hidden = false; w.className = "why " + (ok ? "ok" : "bad"); w.innerHTML = `<b>${ok ? "✔ Correct." : "✘ Expected ≈ " + f(e.a) + "."}</b> ${esc(e.why)}`; });
      $("#out").innerHTML = result(got, s.ex.length); record(s.id, pct(got, s.ex.length)); };
  }

  /* ---------------------------------------------------------------- sampling */
  function sampleSim(s) {
    const g = shuffle(s.grade.o, s.id);
    app.innerHTML = head("Simulation", s) + `<div class="intro">${s.intro}</div>
      <h2 class="sec">Step 1 · Sample size</h2><div class="opts" id="sz">${s.sizes.map(([v, t]) => `<label class="opt"><input type="radio" name="sz" value="${v}"><span><b>${v}</b> — ${esc(t)}</span></label>`).join("")}</div><div class="why" id="szw" hidden></div>
      <h2 class="sec">Step 2 · Test the sample <small>tick every ticket that fails the control</small></h2>
      <div class="tw"><table class="lt"><thead><tr><th>Exc.</th><th>Ticket</th><th>Requester</th><th>Access</th><th>Approver</th><th>Approved</th><th>Provisioned</th></tr></thead><tbody>
      ${s.tickets.map((t, i) => `<tr data-i="${i}"><td><input type="checkbox"></td>${t.slice(0, 6).map((x, j) => `<td class="${j === 0 ? "mono" : ""}">${esc(x)}</td>`).join("")}</tr><tr class="wr" hidden><td></td><td colspan="6"><div class="why"></div></td></tr>`).join("")}</tbody></table></div>
      <h2 class="sec">Step 3 · Grade the finding</h2><p>${esc(s.grade.q)}</p><div class="opts" id="gr">${g.map(([o], k) => `<label class="opt"><input type="radio" name="gr" value="${k}"><span>${esc(o[0])}</span><div class="why" hidden></div></label>`).join("")}</div>
      <div class="bar"><button class="btn" id="chk">Check all steps</button><button class="btn ghost" id="rs">Reset</button><span id="out"></span></div>`;
    $("#chk").onclick = () => { let got = 0, max = 2 + s.tickets.length;
      const sz = $("input[name=sz]:checked", app); const szok = sz && sz.value === s.size; if (szok) got++;
      const w = $("#szw"); w.hidden = false; w.className = "why " + (szok ? "ok" : "bad"); w.innerHTML = `<b>${szok ? "✔" : "✘ Expected about " + s.size + "."}</b> ${esc(s.sizeWhy)}`;
      $$("tbody tr[data-i]", app).forEach(tr => { const t = s.tickets[+tr.dataset.i], ex = !!t[6], mark = $("input", tr).checked, ok = ex === mark; if (ok) got++;
        tr.className = ok ? "good" : "wrong"; const wr = tr.nextElementSibling; wr.hidden = false; const d = $(".why", wr); d.className = "why " + (ok ? "ok" : "bad");
        d.innerHTML = ex ? `<b>Exception:</b> ${esc(t[6])}.` : `<b>Passes:</b> approved by the line manager before provisioning.`; });
      const gsel = $("input[name=gr]:checked", app);
      $$("#gr .opt", app).forEach((lab, k) => { const o = g[k][0]; const d = $(".why", lab); d.hidden = false; d.className = "why " + (o[1] ? "ok" : "bad"); d.innerHTML = `<b>${o[1] ? "✔ Best answer." : "✘"}</b> ${esc(o[2])}`; });
      if (gsel && g[+gsel.value][0][1]) got++;
      $("#out").innerHTML = result(got, max); record(s.id, pct(got, max)); };
    $("#rs").onclick = () => sampleSim(s);
  }

  /* ---------------------------------------------------------------- case file */
  function caseFile(c) {
    let step = 0, score = 0; const max = c.steps.length * 3;
    app.innerHTML = head("Case", c) + `<div class="exh">${c.ex.map(([t, b], i) => `<details ${i === 0 ? "open" : ""}><summary>📎 Exhibit ${String.fromCharCode(65 + i)} · ${esc(t)}</summary><div>${b}</div></details>`).join("")}</div>
      <div class="prog"><div id="pb"></div></div><div id="st"></div>`;
    const render = () => {
      $("#pb").style.width = pct(step, c.steps.length) + "%";
      if (step >= c.steps.length) { const p = pct(score, max); record(c.id, p);
        $("#st").innerHTML = `<div class="stepc"><span class="kick">Debrief</span><h2>Case closed</h2>${result(score, max, p >= 80 ? "· senior-level decisions" : p >= 50 ? "· solid, review the misses" : "· replay after reviewing the sessions")}<p>${esc(c.debrief)}</p>
          <div class="bar"><button class="btn" id="again">Replay case</button><a class="btn ghost" href="#/">All labs</a></div></div>`;
        $("#again").onclick = () => caseFile(c); return; }
      const s = c.steps[step], o = shuffle(s.o, c.id + step);
      $("#st").innerHTML = `<div class="stepc"><span class="kick">Decision ${step + 1} of ${c.steps.length}</span><h2>${esc(s.q)}</h2><div class="opts">${o.map(([x], k) => `<button class="opt ob" data-k="${k}"><span>${esc(x[0])}</span><div class="why" hidden></div></button>`).join("")}</div><div class="bar" id="nx"></div></div>`;
      $$(".ob", app).forEach(b => b.onclick = () => { if (b.closest(".opts").dataset.done) return; b.closest(".opts").dataset.done = 1;
        const pick = o[+b.dataset.k][0]; score += pick[1];
        $$(".ob", app).forEach((bb, k) => { const x = o[k][0], d = $(".why", bb); d.hidden = false; d.className = "why " + (x[1] === 3 ? "ok" : x[1] ? "mid" : "bad");
          d.innerHTML = `<b>${x[1] === 3 ? "✔ Best (3 pts)" : x[1] ? `◐ Partial (${x[1]} pt)` : "✘ 0 pts"}.</b> ${esc(x[2])}`; bb.classList.add(bb === b ? "picked" : "dim"); });
        $("#nx").innerHTML = `<span>${pick[1] === 3 ? "Strong call." : pick[1] ? "Partly right — read the best option." : "Not this time — read why."}</span><button class="btn" id="go">${step + 1 < c.steps.length ? "Next decision →" : "See debrief →"}</button>`;
        $("#go").onclick = () => { step++; render(); window.scrollTo({ top: $(".prog").offsetTop - 80, behavior: "smooth" }); }; });
    };
    render();
  }

  /* ---------------------------------------------------------------- router */
  function route() {
    const h = location.hash.replace(/^#\/?/, "").split("/");
    if (h[0] === "sim") { const s = D.sims.find(x => x.id === h[1]); if (s) { ({ table: tableSim, heat: heatSim, ale: aleSim, sample: sampleSim })[s.kind](s); document.title = s.title + " · GRC Lab"; window.scrollTo(0, 0); return; } }
    if (h[0] === "case") { const c = D.cases.find(x => x.id === h[1]); if (c) { caseFile(c); document.title = c.title + " · GRC Lab"; window.scrollTo(0, 0); return; } }
    document.title = "GRC Lab · Practice"; home();
  }
  window.addEventListener("hashchange", route); route();
})();
