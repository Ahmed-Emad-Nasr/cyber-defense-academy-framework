/* Tells a visitor who saved the site for offline use that a newer version is out.
   The saved copy is marked with the id of the service worker it came from (set on
   offline.html); this compares it with the one the server has now. Online only. */
(function () {
  if (!/^https?:$/.test(location.protocol)) return;
  var saved;
  try { saved = localStorage.getItem("cda:offline"); } catch (e) { return; }
  /* the record is {id, mode, at, bytes}; older copies stored just the id */
  try { var rec = JSON.parse(saved); if (rec && typeof rec === "object") saved = rec.id; } catch (e) {}
  if (!saved || sessionStorage.getItem("cda:update-seen")) return;
  fetch("service-worker.js", { cache: "no-store" }).then(function (r) { return r.ok ? r.text() : ""; }).then(function (t) {
    var m = t.match(/soc-practice-shell-[a-f0-9]+/);
    if (!m || m[0] === saved || saved === "1") return;
    var bar = document.createElement("div");
    bar.setAttribute("role", "status");
    bar.style.cssText = "position:fixed;left:16px;right:16px;bottom:16px;z-index:9000;max-width:520px;margin:auto;padding:12px 16px;background:#1a1e3d;color:#fff;border:1px solid #3a427a;border-top:2px solid #2be4f5;font:14px system-ui,sans-serif;display:flex;gap:12px;align-items:center;flex-wrap:wrap";
    var span = document.createElement("span");
    span.style.flex = "1 1 220px";
    span.textContent = "A new version is out. Your offline copy is the old one.";
    var a = document.createElement("a");
    a.href = "offline.html"; a.textContent = "Update it"; a.style.cssText = "color:#2be4f5;font-weight:700;min-height:36px;display:inline-flex;align-items:center";
    var x = document.createElement("button");
    x.type = "button"; x.textContent = "Later"; x.style.cssText = "min-height:36px;padding:6px 12px;background:none;color:#fff;border:1px solid #3a427a;cursor:pointer";
    x.onclick = function () { try { sessionStorage.setItem("cda:update-seen", "1"); } catch (e) {} bar.remove(); };
    bar.append(span, a, x);
    document.body.appendChild(bar);
  }).catch(function () {});
})();
