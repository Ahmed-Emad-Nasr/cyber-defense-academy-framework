/* The site bar and the phone tab bar (markup: src/lib/nav/index.ts, styles: nav.css). © 2026 Ahmed Emad Eldeen Nasr */
(function () {
  "use strict";
  if (window.CDA_BAR) return; window.CDA_BAR = true;
  var me = document.currentScript;
  if (!window.CDA_OFFLINE && me) { var o = document.createElement("script"); o.src = me.getAttribute("src").replace("site-nav.js", "offline.js"); document.body.appendChild(o); }
  var bar = document.querySelector(".cda-bar"); if (!bar) return;
  var root = bar.getAttribute("data-root") || "", groups = document.getElementById("cda-groups"), html = document.documentElement;
  var menus = window.CDA_NAV;
  function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;"); }
  if (bar.hasAttribute("data-lite") && menus) groups.innerHTML = menus.map(function (g) {
    return '<details name="cda-nav" data-area="' + esc(g.id || "") + '"><summary>' + esc(g.title) + '</summary><div class="cda-menu">' + g.items.map(function (i) { return '<a href="' + root + i[0] + '"><b>' + esc(i[1]) + "</b><small>" + esc(i[2]) + "</small></a>"; }).join("") + "</div></details>";
  }).join("");
  var all = Array.prototype.slice.call(groups.querySelectorAll("details"));
  function phone() { return window.matchMedia("(max-width:900px)").matches; }
  function closeAll(but) { all.forEach(function (d) { if (d !== but) d.removeAttribute("open"); }); }
  all.forEach(function (d) { d.addEventListener("toggle", function () { if (d.open && !phone()) closeAll(d); }); });
  var btn = document.querySelector(".cda-tmenu");
  function sheet(open) {
    html.classList.toggle("cda-open", open); if (btn) btn.setAttribute("aria-expanded", String(open));
    all.forEach(function (d) { if (open) { d.removeAttribute("name"); d.setAttribute("open", ""); } else { d.removeAttribute("open"); d.setAttribute("name", "cda-nav"); } });
    if (open) { groups.scrollTop = 0; var a = groups.querySelector("a"); if (a) a.focus({ preventScroll: true }); }
  }
  if (btn) btn.addEventListener("click", function () { sheet(!html.classList.contains("cda-open")); });
  groups.addEventListener("click", function (e) { if (e.target.closest("a")) { if (html.classList.contains("cda-open")) sheet(false); else closeAll(); } });
  document.addEventListener("click", function (e) { if (!html.classList.contains("cda-open") && !groups.contains(e.target)) closeAll(); });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    if (html.classList.contains("cda-open")) { sheet(false); if (btn) btn.focus(); return; }
    var o = all.find(function (d) { return d.open; }); if (o) { o.removeAttribute("open"); o.querySelector("summary").focus(); }
  });
  window.addEventListener("resize", function () { if (!phone() && html.classList.contains("cda-open")) sheet(false); });
  document.addEventListener("click", function (e) { var f = e.target.closest(".cda-findbtn,.cda-tfind"); if (f && window.CDA_FIND) { if (html.classList.contains("cda-open")) sheet(false); window.CDA_FIND(); } });
})();
