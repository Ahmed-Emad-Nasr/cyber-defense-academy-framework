"use strict";

const CACHE = "soc-practice-shell-v12";
const CORE = [
  "./",
  "./index.html",
  "./investigations.html",
  "./workbench.html",
  "./specialist.html",
  "./grc_lab.html",
  "./study.html",
  "./foundations.html",
  "./labs.html",
  "./module1.html",
  "./module2.html",
  "./module3.html",
  "./module4.html",
  "./module5.html",
  "./module6.html",
  "./module7.html",
  "./module8.html",
  "./module9.html",
  "./module10.html",
  "./module11.html",
  "./module12.html",
  "./manifest.webmanifest",
  "./imgs/app-icon.svg",
  "./assets/app.js",
  "./assets/casedesk_data.js",
  "./assets/casedesk_add.js",
  "./assets/casedesk_add2.js",
  "./assets/casedesk_add3.js",
  "./assets/casedesk_add4.js",
  "./assets/casedesk_add5.js",
  "./assets/casedesk_add6.js",
  "./assets/casedesk_phish100.js",
  "./assets/coach.js",
  "./assets/fonts.css",
  "./assets/grc_lab.js",
  "./assets/grc_lab_add.js",
  "./assets/grc_lab_data.js",
  "./assets/grc_lab_data2.js",
  "./assets/ims_add.js",
  "./assets/ims_asset_risk.js",
  "./assets/offline.js",
  "./assets/polish.css",
  "./assets/polish.js",
  "./assets/site-nav.js",
  "./assets/specialist.css",
  "./assets/specialist.js",
  "./assets/specialist_data.js",
  "./assets/study.js",
  "./assets/style.css",
  "./assets/tabs_add.js",
  "./assets/ux.css",
  "./assets/ux.js",
  "./assets/vm_files.js",
  "./assets/wb.css",
  "./assets/wb.js",
  "./assets/wb_add.js",
  "./assets/wb_add2.js",
  "./assets/wb_data.js",
  "./assets/winvm_add.js",
  "./assets/score_add.js",
  "./assets/yaml-lite.js",
  "./assets/fonts/ibm-plex-sans-arabic-arabic-400-normal.woff2",
  "./assets/fonts/ibm-plex-sans-arabic-arabic-500-normal.woff2",
  "./assets/fonts/ibm-plex-sans-arabic-arabic-600-normal.woff2",
  "./assets/fonts/ibm-plex-sans-arabic-arabic-700-normal.woff2",
  "./assets/fonts/inter-latin-ext-wght-normal.woff2",
  "./assets/fonts/inter-latin-wght-normal.woff2",
  "./assets/fonts/jetbrains-mono-latin-wght-normal.woff2",
  "./data/m1.js",
  "./data/m2.js",
  "./data/m3.js",
  "./data/m4.js",
  "./data/m5.js",
  "./data/m6.js",
  "./data/m7.js",
  "./data/m8.js",
  "./data/m9.js",
  "./data/m10.js",
  "./data/m11.js",
  "./data/m12.js",
  "./data/advanced.js",
  "./labs/manifest.js",
  "./labs/advanced_manifest.js",
  "./labs/foundation_manifest.js",
  "./labs/advanced_dns_txt_anomaly.pcap",
  "./labs/advanced_periodic_https.pcap",
  "./labs/advanced_network_scan.pcap",
  "./labs/advanced_identity_timeline.log",
  "./labs/advanced_dns_timeline.log",
  "./labs/advanced_asset_inventory.csv",
  "./labs/advanced_change_audit.log",
  "./labs/advanced_sysmon_process_chain.csv",
  "./labs/advanced_identity_auth.csv",
  "./labs/advanced_cloud_audit.jsonl",
  "./labs/advanced_mail_trace.csv",
  "./labs/advanced_proxy_dns.log",
  "./labs/advanced_dfir_chain.csv",
  "./labs/advanced_linux_auth.log",
  "./labs/advanced_vulnerability_queue.csv",
  "./labs/advanced_backup_recovery.log",
  "./labs/basic_network_flows.csv",
  "./labs/basic_dns_baseline.log",
  "./labs/junior_windows_events.csv",
  "./labs/junior_sysmon_process_tree.csv",
  "./labs/junior_linux_auth.log",
  "./labs/junior_email_triage.csv",
  "./labs/junior_asset_inventory.csv",
  "./labs/junior_handover_timeline.csv",
  "./labs/network_proxy_access.csv",
  "./labs/network_ids_alerts.jsonl",
  "./labs/identity_ad_events.csv",
  "./labs/network_defense_capstone.csv"
];

self.addEventListener("install", function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) {
    return cache.addAll(CORE);
  }).then(function () {
    return self.skipWaiting();
  }));
});

self.addEventListener("activate", function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (key) {
      return key.indexOf("soc-practice-shell-") === 0 && key !== CACHE;
    }).map(function (key) {
      return caches.delete(key);
    }));
  }).then(function () {
    return self.clients.claim();
  }));
});

self.addEventListener("fetch", function (event) {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  event.respondWith(caches.open(CACHE).then(function (cache) {
    return fetch(request).then(function (response) {
      if (response.ok) {
        return cache.put(request, response.clone()).then(function () {
          return response;
        }, function (error) {
          console.warn("Could not cache local training content.", error);
          return response;
        });
      }
      return response;
    }).catch(function (error) {
      return cache.match(request).then(function (cached) {
        if (cached) return cached;
        throw error;
      });
    });
  }));
});
