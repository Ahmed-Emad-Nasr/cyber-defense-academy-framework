(function () {
  "use strict";
  if (typeof window.__app !== "function") return;
  var DATA = [
    { id: "APP-PAY-01", service: "Payment API", owner: "Payments", criticality: "Critical", sensitivity: "Restricted payment data", exposure: "Internet-facing", cvss: 9.8, kev: true, versionVerified: true, evidence: "High · vendor advisory and deployed version verified", controls: "WAF rule; tested rollback plan", due: "24 hours · owner to confirm", mitigation: "Vendor fix available; maintenance window required" },
    { id: "ID-DC-02", service: "Directory service", owner: "Identity Ops", criticality: "Critical", sensitivity: "Identity credentials", exposure: "Internal", cvss: 8.6, kev: false, versionVerified: false, evidence: "Medium · scanner result; version confirmation pending", controls: "Admin path restricted; review current", due: "2 business days · verify version first", mitigation: "Restrict administration path; validate patch compatibility" },
    { id: "FILE-HR-03", service: "HR document portal", owner: "People Systems", criticality: "High", sensitivity: "Confidential employee records", exposure: "Internet-facing", cvss: 7.5, kev: true, versionVerified: true, evidence: "High · affected version confirmed; no exploit telemetry", controls: "Temporary access restriction available", due: "24 hours · confirm mitigation", mitigation: "Temporary access restriction and tested update" },
    { id: "API-DEV-11", service: "Developer API", owner: "Engineering", criticality: "Medium", sensitivity: "Internal development data", exposure: "Behind gateway", cvss: 9.1, kev: false, versionVerified: false, evidence: "Medium · authenticated scan; owner validation needed", controls: "Gateway allow-list; deployment scope unverified", due: "3 business days · verify deployed build", mitigation: "Gateway allow-list; verify deployed build" },
    { id: "LOG-01", service: "Central log archive", owner: "Security Operations", criticality: "High", sensitivity: "Security telemetry", exposure: "Internal", cvss: 6.5, kev: false, versionVerified: true, evidence: "Medium · configuration review; no known affected service", controls: "Least-privilege review scheduled", due: "5 business days · confirm access review", mitigation: "Least-privilege review scheduled" },
    { id: "WS-QA-04", service: "QA test workstation", owner: "Quality Engineering", criticality: "Low", sensitivity: "Synthetic test data", exposure: "Isolated lab", cvss: 9.8, kev: false, versionVerified: true, evidence: "High · lab inventory and network isolation verified", controls: "Verified isolation; approved rebuild image", due: "Next rebuild window · maintain isolation", mitigation: "Keep isolated; rebuild from approved image" },
    { id: "BACKUP-02", service: "Backup control plane", owner: "Platform Reliability", criticality: "Critical", sensitivity: "Recovery credentials and backups", exposure: "Behind gateway", cvss: 7.2, kev: false, versionVerified: true, evidence: "High · authenticated scan and asset owner confirmed", controls: "Separate admin network; immutable copies", due: "2 business days · validate restore path", mitigation: "Restrict admin access and run a recovery test" },
    { id: "VPN-EDGE-01", service: "Remote access gateway", owner: "Network Operations", criticality: "High", sensitivity: "Workforce identity", exposure: "Internet-facing", cvss: 8.1, kev: true, versionVerified: false, evidence: "Low · advisory match; deployed version not confirmed", controls: "MFA enforced; emergency access plan available", due: "Immediate · verify version and applicability", mitigation: "Confirm deployed version and apply vendor guidance" },
    { id: "CI-RUNNER-05", service: "Build runner", owner: "Developer Platform", criticality: "High", sensitivity: "Build secrets", exposure: "Behind gateway", cvss: 8.8, kev: false, versionVerified: true, evidence: "High · image digest and finding reproduced", controls: "Ephemeral runner; secret scope review pending", due: "2 business days · review secret access", mitigation: "Rebuild runner image and rotate exposed test secrets if needed" },
    { id: "CLOUD-EXPORT-09", service: "Analytics export bucket", owner: "Data Platform", criticality: "Medium", sensitivity: "Pseudonymized analytics", exposure: "Internal", cvss: 5.4, kev: false, versionVerified: true, evidence: "High · policy snapshot captured", controls: "Private access policy; quarterly review", due: "5 business days · verify policy owner", mitigation: "Review bucket policy and service principals" },
    { id: "MED-EHR-01", service: "Clinical records service", owner: "Clinical Systems", criticality: "Critical", sensitivity: "Highly restricted health records", exposure: "Behind gateway", cvss: 7.8, kev: false, versionVerified: false, evidence: "Low · legacy scan; maintenance owner not confirmed", controls: "Gateway segmentation; compensating control evidence stale", due: "1 business day · confirm scope and owner", mitigation: "Validate legacy version and refresh compensating-control evidence" },
    { id: "OT-SENSOR-01", service: "Training telemetry sensor", owner: "Operations Technology", criticality: "High", sensitivity: "Operational telemetry", exposure: "Isolated lab", cvss: 9.0, kev: false, versionVerified: true, evidence: "High · isolated training segment and version verified", controls: "No route to production; rebuild image available", due: "Next lab reset · preserve isolation", mitigation: "Keep isolated and rebuild from the approved image" }
  ];
  var KEY = "soc-ims-asset-risk", FILTER = { q: "", scope: "All" };
  function state() {
    try {
      var value = JSON.parse(localStorage.getItem(KEY) || "{}");
      return value && typeof value === "object" && !Array.isArray(value) ? value : {};
    }
    catch (error) { console.error("Could not read local asset-triage progress.", error); return {}; }
  }
  function save(data) {
    try { localStorage.setItem(KEY, JSON.stringify(data)); return true; }
    catch (error) { console.error("Could not save local asset-triage progress.", error); return false; }
  }
  function score(asset) {
    return (asset.cvss >= 9 ? 3 : asset.cvss >= 7 ? 2 : asset.cvss >= 4 ? 1 : 0)
      + (asset.exposure === "Internet-facing" ? 3 : asset.exposure === "Behind gateway" ? 2 : 0)
      + (asset.kev ? 3 : 0)
      + (asset.criticality === "Critical" ? 2 : asset.criticality === "High" ? 1 : 0);
  }
  function band(value) { return value >= 8 ? "Critical" : value >= 6 ? "High" : value >= 4 ? "Moderate" : "Routine"; }
  function impact(asset) { return asset.criticality === "Critical" ? 4 : asset.criticality === "High" ? 3 : asset.criticality === "Medium" ? 2 : 1; }
  function likelihood(asset) { return asset.kev ? 4 : asset.exposure === "Internet-facing" ? 3 : asset.exposure === "Behind gateway" ? 2 : 1; }
  function heatBand(value) { return value >= 13 ? "Critical" : value >= 9 ? "High" : value >= 5 ? "Moderate" : "Routine"; }
  function heatmap(A) {
    var html = '<div class="tw"><table class="risk-heat" aria-label="Training risk heat map: impact by likelihood"><thead><tr><th scope="col">Impact / Likelihood</th>';
    for (var l = 1; l <= 4; l++) html += '<th scope="col">' + l + ' · ' + ["Low", "Guarded", "Elevated", "High"][l - 1] + '</th>';
    html += '</tr></thead><tbody>';
    for (var i = 4; i >= 1; i--) {
      html += '<tr><th scope="row">' + i + ' · ' + ["Low", "Medium", "High", "Critical"][i - 1] + '</th>';
      for (var j = 1; j <= 4; j++) {
        var assets = DATA.filter(function (asset) { return impact(asset) === i && likelihood(asset) === j; }), label = heatBand(i * j);
        html += '<td class="heat-' + label.toLowerCase() + '" aria-label="Impact ' + i + ', likelihood ' + j + ', ' + label + ' risk"><b>' + label + '</b>' + (assets.length ? '<small>' + assets.map(function (asset) { return A.esc(asset.id); }).join("<br>") + '</small>' : '<small>—</small>') + '</td>';
      }
      html += '</tr>';
    }
    return html + '</tbody></table></div>';
  }
  function exerciseHtml(A, progress) {
    var saved = progress.__exercise || {}, reasons = [
      ["exposure", "Internet exposure increases reachable attack surface."],
      ["kev", "Known exploitation is a stronger urgency signal than severity alone."],
      ["criticality", "Business criticality and data sensitivity affect potential impact."],
      ["version", "Verify the affected version and evidence before committing to a response."],
      ["owner", "Assign an accountable owner and a time-bounded mitigation decision."]
    ];
    return '<div class="box"><div class="boxh">Practice · choose the first asset to validate</div><div class="boxb"><p class="note">Select one asset and the factors that support your choice. The score is a learning rubric, not a production remediation SLA.</p><div class="imsbar"><label for="assetChoice">First-priority asset</label><select id="assetChoice"><option value="">Choose an asset</option>' + DATA.map(function (asset) { return '<option value="' + A.esc(asset.id) + '"' + (saved.asset === asset.id ? " selected" : "") + '>' + A.esc(asset.id + " · " + asset.service) + '</option>'; }).join("") + '</select></div><fieldset class="risk-reasons"><legend>Rationale checklist</legend>' + reasons.map(function (item) { return '<label><input type="checkbox" name="riskReason" value="' + item[0] + '"' + (Array.isArray(saved.reasons) && saved.reasons.indexOf(item[0]) !== -1 ? " checked" : "") + '> ' + A.esc(item[1]) + '</label>'; }).join("") + '<label class="risk-decoy"><input type="checkbox" name="riskReason" value="cvss-only"' + (Array.isArray(saved.reasons) && saved.reasons.indexOf("cvss-only") !== -1 ? " checked" : "") + '> CVSS severity alone is enough to set remediation order.</label></fieldset><button type="button" class="btn" id="assetExerciseCheck">Check my triage</button><div id="assetExerciseResult" class="risk-result" aria-live="polite">' + (saved.score !== undefined ? '<b>Last self-check: ' + saved.score + '/100</b><p>' + A.esc(saved.feedback || "Review the rubric and evidence above.") + '</p>' : 'Submit your choice to see a scored debrief and missing criteria.') + '</div></div></div>';
  }
  function render() {
    var A = window.__app(), $ = A.$, progress = state();
    $("crumb").innerHTML = "<b>Asset &amp; Vulnerability Triage</b>";
    var q = FILTER.q.toLowerCase(), rows = DATA.filter(function (asset) {
      return (FILTER.scope === "All" || asset.exposure === FILTER.scope)
        && (!q || (asset.id + " " + asset.service + " " + asset.owner).toLowerCase().indexOf(q) !== -1);
    }).sort(function (a, b) { return score(b) - score(a); });
    var assessed = DATA.filter(function (asset) { return !!progress[asset.id]; }).length;
    var html = '<div class="ph" style="--pc:var(--c-kb)"><div><h1>Asset &amp; Vulnerability Triage</h1><div class="sub">A local decision exercise using fictional inventory. It does not scan systems or query external services.</div></div></div>'
      + '<div class="kpis"><div class="kp"><div class="kt">Training assets</div><div class="kv">' + DATA.length + '</div></div>'
      + '<div class="kp"><div class="kt">Reviewed locally</div><div class="kv">' + assessed + '</div></div>'
      + '<div class="kp"><div class="kt">Prioritization factors</div><div class="kv">4</div><small>CVSS band · exposure · known exploitation · criticality</small></div></div>'
      + '<div class="box"><div class="boxh">Risk heat map · impact × likelihood</div><div class="boxb"><p class="note">Training matrix for all inventory assets, regardless of the queue filter: impact = criticality (Low 1, Medium 2, High 3, Critical 4); likelihood proxy = known exploited (4), otherwise internet-facing (3), behind gateway (2), internal/isolated (1). Cell score = impact × likelihood: 1–4 Routine, 5–8 Moderate, 9–12 High, 13–16 Critical. This matrix is separate from the triage points below and is not CVSS or a universal risk standard.</p>'
      + heatmap(A) + '<div class="risk-legend"><span class="heat-routine">Routine</span><span class="heat-moderate">Moderate</span><span class="heat-high">High</span><span class="heat-critical">Critical</span></div></div></div>'
      + '<div class="box"><div class="boxh">How the triage points are calculated</div><div class="boxb"><p>Score range: 0–11. CVSS ≥9 adds 3, ≥7 adds 2, ≥4 adds 1; internet-facing adds 3, behind-gateway adds 2; known-exploited adds 3; Critical adds 2 and High adds 1. Bands: Critical ≥8, High ≥6, Moderate ≥4, otherwise Routine.</p><p class="note">This transparent classroom heuristic is not an official CVSS calculation, exploitability prediction, SLA, or substitute for asset-owner judgment. Version verification, evidence quality, sensitivity, compensating controls, and due dates are provided as decision context, not hidden score modifiers.</p></div></div>'
      + exerciseHtml(A, progress)
      + '<div class="box"><div class="boxh">Triage queue</div><div class="boxb"><p class="note">A severity score is not a remediation order by itself. Validate the affected version, evidence quality, asset owner, compensating controls, and service impact before setting a deadline.</p>'
      + '<div class="imsbar"><input id="assetSearch" type="search" placeholder="Search ID, service, owner" value="' + A.esc(FILTER.q) + '" aria-label="Search assets">'
      + '<select id="assetScope" aria-label="Exposure filter">' + ["All", "Internet-facing", "Behind gateway", "Internal", "Isolated lab"].map(function (value) { return '<option' + (FILTER.scope === value ? " selected" : "") + '>' + value + '</option>'; }).join("") + '</select></div>'
      + '<div class="tw"><table class="t"><thead><tr><th>Priority</th><th>Asset / service</th><th>Owner</th><th>Exposure</th><th>CVSS</th><th>Known exploited</th><th>Evidence</th><th>Review</th></tr></thead><tbody>'
      + (rows.map(function (asset) {
        var s = score(asset), label = band(s), done = !!progress[asset.id];
        return '<tr><td><span class="sv" style="background:' + (label === "Critical" ? "#ef4444" : label === "High" ? "#f97316" : label === "Moderate" ? "#eab308" : "#22c55e") + '">' + label + '</span><small> score ' + s + '</small></td>'
          + '<td><b>' + A.esc(asset.id) + '</b><br>' + A.esc(asset.service) + '<details><summary>Assessment context</summary><p>Criticality: ' + A.esc(asset.criticality) + '.<br>Data sensitivity: ' + A.esc(asset.sensitivity) + '.<br>Version verified: ' + (asset.versionVerified ? "Yes" : "No - validate") + '.<br>Evidence quality: ' + A.esc(asset.evidence) + '.<br>Compensating controls: ' + A.esc(asset.controls) + '.<br>Target: ' + A.esc(asset.due) + '.<br>Mitigation: ' + A.esc(asset.mitigation) + '.</p></details></td>'
          + '<td>' + A.esc(asset.owner) + '</td><td>' + A.esc(asset.exposure) + '</td><td>' + asset.cvss.toFixed(1) + '</td><td>' + (asset.kev ? "Yes · validate current applicability" : "No known listing") + '</td><td>' + A.esc(asset.evidence) + '</td>'
          + '<td><button class="btn sm" data-asset="' + A.esc(asset.id) + '">' + (done ? "Reviewed" : "Mark reviewed") + '</button></td></tr>';
      }).join("") || '<tr><td colspan="8">No training assets match.</td></tr>') + '</tbody></table></div></div></div>'
      + '<div class="box"><div class="boxh">Analyst checklist</div><div class="boxb"><ol><li>Confirm the exact product, version, and exposure; validate scanner results with the owner.</li><li>Check exploitation evidence and trusted advisories; a listing is a priority signal, not proof of compromise.</li><li>Assess business criticality, data sensitivity, service dependencies, and safe compensating controls.</li><li>Assign an accountable owner, a time-bounded remediation target, and a verification step.</li><li>Record exceptions with residual risk, approver, expiry, and review trigger.</li></ol><p class="note">All names, assets, and findings are fictional. No live vulnerability assessment is performed.</p></div></div>';
    $("main").innerHTML = html;
    $("assetSearch").oninput = function () { FILTER.q = this.value; render(); var input = $("assetSearch"); input.focus(); input.setSelectionRange(input.value.length, input.value.length); };
    $("assetScope").onchange = function () { FILTER.scope = this.value; render(); };
    $("assetExerciseCheck").onclick = function () {
      var selected = $("assetChoice").value, checks = Array.prototype.slice.call($("main").querySelectorAll('input[name="riskReason"]:checked')).map(function (input) { return input.value; });
      if (!selected) { window.alert("Choose an asset before checking your triage."); return; }
      var points = selected === "APP-PAY-01" ? 40 : 0, missing = [], feedback = [];
      if (selected === "APP-PAY-01") feedback.push("APP-PAY-01 is the strongest first validation candidate in this dataset: critical, internet-facing, known-exploited, and version-verified.");
      else feedback.push("The selected asset may still need urgent action, but compare its evidence with APP-PAY-01, which combines verified version, criticality, internet exposure, and known exploitation.");
      [["exposure", "Internet exposure"], ["kev", "Known exploitation"], ["criticality", "Business criticality / sensitivity"], ["version", "Version and evidence validation"], ["owner", "Accountable owner and time-bound action"]].forEach(function (item) {
        if (checks.indexOf(item[0]) !== -1) points += 12;
        else missing.push(item[1]);
      });
      if (checks.indexOf("cvss-only") !== -1) { points = Math.max(0, points - 15); feedback.push("CVSS alone is not a remediation order; exposure, exploitation, impact, and evidence quality change urgency."); }
      if (missing.length) feedback.push("Missing rubric items: " + missing.join(", ") + ".");
      if (!missing.length && checks.indexOf("cvss-only") === -1) feedback.push("The rationale covers the key evidence and ownership checks.");
      feedback.push("Score: 40 points for the expected first asset, 12 per sound rationale criterion, and a 15-point deduction for relying on CVSS alone. This is a training rubric, not an automated risk verdict.");
      var current = state();
      current.__exercise = { asset: selected, reasons: checks, score: Math.min(100, points), feedback: feedback.join(" ") };
      if (!save(current)) { window.alert("Could not save your exercise result in this browser."); return; }
      render();
    };
    $("main").querySelectorAll("[data-asset]").forEach(function (button) {
      button.onclick = function () {
        var current = state(), id = button.dataset.asset;
        if (current[id]) delete current[id]; else current[id] = true;
        if (!save(current)) { window.alert("Could not save triage progress in this browser."); return; }
        render();
      };
    });
  }
  var previous = window.__ext;
  window.__ext = function (hash) {
    if (hash === "#assets") { render(); return true; }
    return previous ? previous(hash) : false;
  };
  var dash = document.querySelector('[data-nav="#dash"]');
  if (dash) {
    var button = document.createElement("button");
    button.setAttribute("data-nav", "#assets");
    button.style.setProperty("--nc", "#34d399");
    button.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M8 12h8M12 8v8"/></svg><span>Asset &amp; Vulnerability Triage</span>';
    dash.insertAdjacentElement("beforebegin", button);
    button.onclick = function () { go("#assets"); };
  }
  if (location.hash === "#assets" && typeof go === "function") go("#assets");
})();
