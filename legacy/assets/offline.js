/* Registers the offline cache. The first visit saves a small shell. The rest of the site (about 50 MB) is saved in the
   background, and only when the connection is not metered, slow or in data-saving mode. */
(function () {
  "use strict";
  if (window.CDA_OFFLINE) return; window.CDA_OFFLINE = true;
  var me = document.currentScript, root = me ? (me.getAttribute("src") || "").replace(/assets\/offline\.js.*$/, "") : "";
  if (!document.querySelector('link[rel="manifest"]')) {
    var manifest = document.createElement("link");
    manifest.rel = "manifest"; manifest.href = root + "manifest.webmanifest"; document.head.appendChild(manifest);
  }
  var localHttp = location.protocol === "http:" && /^(localhost|127\.0\.0\.1)$/.test(location.hostname);
  if (!("serviceWorker" in navigator) || (location.protocol !== "https:" && !localHttp)) return;
  function metered() { var c = navigator.connection; return !!c && (c.saveData || c.type === "cellular" || /2g|3g/.test(c.effectiveType || "")); }
  function start() {
    navigator.serviceWorker.register(root + "service-worker.js").then(function () { return navigator.serviceWorker.ready; }).then(function (reg) {
      setTimeout(function () { if (!metered() && reg.active) reg.active.postMessage("fill"); }, 4000);
    }).catch(function (error) { console.error("Could not register the local offline cache.", error); });
  }
  if (document.readyState === "complete") start(); else window.addEventListener("load", start);
})();
