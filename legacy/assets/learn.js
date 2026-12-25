/* Learning path, glossary, command library and "What is wrong here?". © 2026 Ahmed Emad Eldeen Nasr. The pages work without this file; it adds search, flashcards and progress. */
function CDA_LEARN_PAGE(page) {
  "use strict";
  var $ = function (i) { return document.getElementById(i); }, all = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var KEY = "soc-labs-path", db = {};
  try { db = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) {}
  function save() { try { localStorage.setItem(KEY, JSON.stringify(db)); } catch (e) {} }
  var norm = function (s) { return s.toLowerCase().replace(/\s+/g, " "); };

  /* search + module chips, shared by the three lists */
  function list(sel, unit, extra) {
    var items = all(sel).map(function (el) { return { el: el, x: norm(el.textContent), m: " " + (el.dataset.m || "") + " " }; }), q = $("q"), m = "", t = 0;
    function run() {
      var w = norm(q.value).trim().split(" ").filter(Boolean), n = 0;
      items.forEach(function (i) { var ok = (!m || i.m.indexOf(" " + m + " ") >= 0) && w.every(function (x) { return i.x.indexOf(x) >= 0; }) && (!extra || extra(i.el)); i.el.hidden = !ok; if (ok) n++; });
      all(".ln-sec,.ln-cg").forEach(function (s) { s.hidden = !s.querySelector(sel.split(" ").pop() + ":not([hidden])"); });
      $("n").textContent = n + " " + (n === 1 ? unit.replace(/s$/, "") : unit); $("none").hidden = n > 0;
      if (page === "commands" && w.length && n && n < 4) items.forEach(function (i) { if (!i.el.hidden) i.el.open = true; });
    }
    q.addEventListener("input", function () { clearTimeout(t); t = setTimeout(run, 90); });
    all(".ln-chips button").forEach(function (b) { b.addEventListener("click", function () { m = b.dataset.m; extra = null; all(".ln-chips button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); }); run(); }); });
    return { run: run, shown: function () { return items.filter(function (i) { return !i.el.hidden; }).map(function (i) { return i.el; }); }, only: function (f) { extra = f; run(); } };
  }

  if (page === "glossary") {
    var L = list("#list article", "words"), known = db.w = db.w || {};
    var kn = function () { var n = Object.keys(known).length; $("kn").textContent = n ? n + " you know" : ""; }; kn();
    var ses = function () { var h = decodeURIComponent(location.hash); if (h.indexOf("#s=") === 0) { var s = h.slice(3); L.only(function (el) { return (" " + el.dataset.s + " ").indexOf(" " + s + " ") >= 0; }); $("n").textContent += " of this session"; } };
    ses(); addEventListener("hashchange", ses);
    var dlg = $("card"), deck = [], at = 0, back = false;
    var face = function () {
      if (at >= deck.length) { $("cf").textContent = deck.length ? "Done. You saw all " + deck.length + " cards." : "You know every word here. Pick another module."; $("cp").textContent = ""; $("yes").hidden = $("no").hidden = true; return; }
      var el = deck[at], f = $("cf"); $("yes").hidden = $("no").hidden = !back; $("cp").textContent = at + 1 + " of " + deck.length; f.textContent = "";
      var b = document.createElement("b"); b.textContent = el.querySelector("h3").textContent; f.appendChild(b);
      if (!back) { var s = document.createElement("small"); s.textContent = "Say the meaning, then press the card"; f.appendChild(s); }
      else all("p:not(.in)", el).forEach(function (p) { var c = document.createElement("span"); c.textContent = p.textContent; if (p.dir) c.dir = p.dir; f.appendChild(c); });
    };
    $("fc").onclick = function () { deck = L.shown().filter(function (e) { return !known[e.id]; }).sort(function () { return Math.random() - .5; }).slice(0, 25); at = 0; back = false; face(); dlg.showModal(); };
    $("cf").onclick = function () { back = !back; face(); };
    $("yes").onclick = function () { known[deck[at].id] = Date.now(); save(); kn(); at++; back = false; face(); };
    $("no").onclick = function () { at++; back = false; face(); }; $("cx").onclick = function () { dlg.close(); };
  }

  if (page === "commands") {
    list("#list .ln-cg>details", "commands");
    var open = function () { var d = location.hash.length > 1 && document.getElementById(decodeURIComponent(location.hash.slice(1))); if (d && d.tagName === "DETAILS") { d.open = true; d.scrollIntoView({ block: "start" }); } }; open(); addEventListener("hashchange", open);
    all(".cp").forEach(function (b) {
      var c = all(".term .c", b.parentNode).map(function (x) { return x.firstChild.textContent.replace(/^(\S+@\S+:.*?[$#] |[A-Z]:\\[^>]*> ?|PS [^>]*> ?|> )/, ""); });
      if (!c.length) return; b.hidden = false; if (c.length === 1) b.textContent = "Copy the command";
      b.onclick = function () { var done = function () { var o = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = o; }, 1400); }, t = c.join("\n");
        if (navigator.clipboard && isSecureContext) navigator.clipboard.writeText(t).then(done, function () {}); else { var a = document.createElement("textarea"); a.value = t; document.body.appendChild(a); a.select(); try { document.execCommand("copy"); done(); } catch (e) {} a.remove(); b.focus(); } };
    });
  }

  if (page === "challenges") {
    var C = list("#list a", "challenges"), R = db.c = db.c || {};
    var paint = function () { var n = 0, t = 0; all("#list a").forEach(function (a) { var r = R[a.dataset.id]; if (r != null) { a.dataset.r = r; t++; if (r === 2) n++; } else a.removeAttribute("data-r"); }); $("kn").textContent = t ? n + " found, " + t + " tried" : ""; all(".sm-c [data-c]").forEach(function (c) { var p = "s" + c.dataset.c + "-", d = Object.keys(R).filter(function (k) { return k.indexOf(p) === 0; }).length; if (d) c.dataset.x = d + " done"; }); }; paint();
    $("rnd").onclick = function () { var s = C.shown(), o = s.filter(function (a) { return R[a.dataset.id] !== 2; }); o = o.length ? o : s; if (o.length) location.hash = o[Math.random() * o.length | 0].dataset.id; };
    all(".ch-all article").forEach(function (a) { all("[data-r]", a).forEach(function (b) { b.setAttribute("aria-pressed", String(R[a.id] === +b.dataset.r)); b.onclick = function () { R[a.id] = +b.dataset.r; save(); paint(); all("[data-r]", a).forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); }); }; }); });
    var show = function () { var a = document.getElementById(location.hash.slice(1)); if (a && a.tagName === "ARTICLE") { window.scrollTo(0, 0); a.focus({ preventScroll: true }); document.title = a.querySelector("h2").textContent; } }; show(); addEventListener("hashchange", show);
  }

  if (page === "cases") {
    list("#list .cl-cat li", "cases"); var F = db.f || {};
    all(".cl-full a").forEach(function (a) { var n = Object.keys(F[a.dataset.slug] && F[a.dataset.slug].o || {}).length; if (n) { a.dataset.p = n; a.dataset.x = n + " done"; } });
  }

  if (page === "casefile") {
    var box = document.querySelector(".cf"), id = box.dataset.case, me = (db.f = db.f || {})[id] = db.f[id] || { o: {}, a: {} }, links = all(".cf-nav li a"), steps = all(".cf-a[data-step]"), wait = 0;
    var bar = function () { var n = 0; steps.forEach(function (d, i) { var ok = !!me.o[d.dataset.step]; links[i].classList.toggle("done", ok); if (ok) n++; }); $("cf-bar").style.width = Math.round(n * 100 / steps.length) + "%"; }; bar();
    steps.forEach(function (d) { d.addEventListener("toggle", function () { if (d.open && !me.o[d.dataset.step]) { me.o[d.dataset.step] = Date.now(); save(); bar(); } }); });
    all("textarea[data-a]").forEach(function (t) { t.value = me.a[t.dataset.a] || ""; t.addEventListener("input", function () { clearTimeout(wait); wait = setTimeout(function () { all("textarea[data-a]").forEach(function (x) { if (x.value) me.a[x.dataset.a] = x.value; else delete me.a[x.dataset.a]; }); save(); }, 400); }); });
    if ("IntersectionObserver" in window) { var io = new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) links.forEach(function (a) { a.classList.toggle("on", a.getAttribute("href") === "#" + e.target.id); }); }); }, { rootMargin: "-20% 0px -70% 0px" }); all(".cf-step").forEach(function (s) { io.observe(s); }); }
    $("cf-print").hidden = $("cf-save").hidden = false; $("cf-print").onclick = function () { print(); };
    $("cf-save").onclick = function () {
      var t = "# " + document.querySelector("h1").textContent + "\n\n" + all(".cf-step").map(function (s) { return "## " + s.querySelector("h2").textContent + "\n\n" + all(".cf-q li", s).map(function (l) { return "**" + l.querySelector("label").textContent + "**\n\n" + (l.querySelector("textarea").value.trim() || "(no answer)") + "\n"; }).join("\n"); }).join("\n");
      var u = URL.createObjectURL(new Blob([t], { type: "text/markdown" })), a = document.createElement("a"); a.href = u; a.download = "report-" + id + ".md"; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 2000);
    };
  }

  if (page === "path") {
    var sets = JSON.parse($("sets").textContent), A = {}, D = {}, T = {}, ticks = db.p = db.p || {}, last = null;
    try { var p = JSON.parse(localStorage.getItem("dqp") || "null"); if (p) { A = p.a || {}; last = p.last; } } catch (e) {}
    Object.keys(sets).forEach(function (k) { var s = sets[k]; [s[0], s[0] + "/" + s[1]].forEach(function (g) { T[g] = (T[g] || 0) + s[2]; }); });
    Object.keys(A).forEach(function (k) { var a = A[k], s = sets[k.slice(0, k.lastIndexOf("|"))]; if (s && a && ("ok" in a || a.r != null)) [s[0], s[0] + "/" + s[1]].forEach(function (g) { D[g] = (D[g] || 0) + 1; }); });
    all(".pt-bar").forEach(function (b) { var g = b.dataset.m || b.dataset.s, v = T[g] ? Math.min(100, Math.round((D[g] || 0) * 100 / T[g])) : 0; b.firstElementChild.style.width = v + "%"; b.title = (D[g] || 0) + " of " + T[g] + " answered"; });
    var next = function () { var c = all(".tick input").find(function (i) { return !i.checked; }), any = Object.keys(ticks).length || Object.keys(D).length; if (!any || !c) return; var li = c.closest("li"), a = $("next").firstElementChild; a.href = "index.html#/m/" + li.dataset.s; a.textContent = "Continue: " + li.querySelector("h3").textContent.replace(/^(\S+ \S+?)(?=[A-Z])/, "$1, "); };
    all(".tick input").forEach(function (i) { i.checked = !!ticks[i.dataset.k]; i.closest("li").classList.toggle("done", i.checked); i.onchange = function () { if (i.checked) ticks[i.dataset.k] = Date.now(); else delete ticks[i.dataset.k]; save(); i.closest("li").classList.toggle("done", i.checked); next(); }; }); next();
    var o = location.hash && document.getElementById(location.hash.slice(1)); if (o) { var d = o.closest("details.pt-mod"); if (d) d.open = true; o.scrollIntoView(); }
  }
}
