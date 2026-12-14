(function () {
  "use strict";
  if (!document.querySelector('link[rel="manifest"]')) {
    var manifest = document.createElement("link");
    manifest.rel = "manifest";
    manifest.href = "manifest.webmanifest";
    document.head.appendChild(manifest);
  }
  var localHttp = location.protocol === "http:" && /^(localhost|127\.0\.0\.1)$/.test(location.hostname);
  if (!("serviceWorker" in navigator) || (location.protocol !== "https:" && !localHttp)) return;
  window.addEventListener("load", function () {
    navigator.serviceWorker.register("service-worker.js").catch(function (error) {
      console.error("Could not register the local offline cache.", error);
    });
  });
})();
