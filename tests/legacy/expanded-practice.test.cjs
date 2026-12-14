"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = require("./root.cjs");
const labsContext = { window: null };
labsContext.window = labsContext;
vm.createContext(labsContext);
vm.runInContext(fs.readFileSync(path.join(root, "labs", "manifest.js"), "utf8"), labsContext);
vm.runInContext(fs.readFileSync(path.join(root, "labs", "advanced_manifest.js"), "utf8"), labsContext);
vm.runInContext(fs.readFileSync(path.join(root, "labs", "foundation_manifest.js"), "utf8"), labsContext);
const addedFiles = [
  "advanced_sysmon_process_chain.csv",
  "advanced_identity_auth.csv",
  "advanced_cloud_audit.jsonl",
  "advanced_mail_trace.csv",
  "advanced_proxy_dns.log",
  "advanced_dfir_chain.csv",
  "advanced_linux_auth.log",
  "advanced_vulnerability_queue.csv",
  "advanced_backup_recovery.log"
];
for (const file of addedFiles) {
  const lab = labsContext.LABS_MANIFEST.find(item => item.file === file);
  assert.ok(lab, `${file} is included in the lab catalog`);
  assert.equal(lab.kind, "log");
  assert.ok(lab.goal && lab.steps.length >= 3 && lab.qa.length >= 3, `${file} has a usable exercise`);
  assert.ok(fs.statSync(path.join(root, "labs", file)).size > 100, `${file} contains training data`);
}
const foundationFiles = [
  "basic_network_flows.csv",
  "basic_dns_baseline.log",
  "junior_windows_events.csv",
  "junior_sysmon_process_tree.csv",
  "junior_linux_auth.log",
  "junior_email_triage.csv",
  "junior_asset_inventory.csv",
  "junior_handover_timeline.csv",
  "network_proxy_access.csv",
  "network_ids_alerts.jsonl",
  "identity_ad_events.csv",
  "network_defense_capstone.csv"
];
for (const file of foundationFiles) {
  const lab = labsContext.LABS_MANIFEST.find(item => item.file === file);
  assert.ok(lab, `${file} is included in the foundation catalog`);
  assert.ok(["Fresher", "Junior", "Senior"].includes(lab.level));
  assert.equal(lab.kind, "log");
  assert.ok(lab.goal && lab.steps.length >= 3 && lab.qa.length >= 3, `${file} has a usable exercise`);
  assert.ok(lab.qa.every(question => question.length >= 4), `${file} answers explain the finding and common gaps`);
  assert.ok(lab.check.length >= 3 && lab.check.every(item => item.criterion && item.why), `${file} has a scored self-assessment rubric`);
  assert.ok(fs.statSync(path.join(root, "labs", file)).size > 100, `${file} contains training data`);
}

const caseContext = { window: null };
caseContext.window = caseContext;
caseContext.CD_CASES = [];
caseContext.__mkCase = item => item;
vm.createContext(caseContext);
vm.runInContext(fs.readFileSync(path.join(root, "assets", "casedesk_add6.js"), "utf8"), caseContext);
assert.deepEqual(Array.from(caseContext.CD_CASES, item => item.id), ["ADV05", "ADV06", "ADV07"]);
for (const item of caseContext.CD_CASES) {
  assert.ok(item.tasks.length >= 3 && item.path.length >= 5, `${item.id} has investigation tasks and a response path`);
  // Phase 1: case files are generated from data/cases as finished case objects; evidence rows live in view.rows.
  assert.ok((item.view ? item.view.rows : item.rows).length >= 3 && item.why && item.lesson, `${item.id} has evidence and a debrief`);
}
assert.match(fs.readFileSync(path.join(root, "investigations.html"), "utf8"), /assets\/casedesk_add6\.js/);

const wbContext = { window: null };
wbContext.window = wbContext;
vm.createContext(wbContext);
for (const file of ["wb_data.js", "wb_add.js", "wb_add2.js"]) {
  vm.runInContext(fs.readFileSync(path.join(root, "assets", file), "utf8"), wbContext);
}
assert.deepEqual(Array.from(wbContext.WB.scenarios, scenario => scenario.id), ["S1", "S2", "S3", "S4", "S5"]);
assert.deepEqual(Array.from(wbContext.WB.tabletops, item => item.id), ["vendor-outage", "cloud-exposure"]);
for (const item of wbContext.WB.tabletops) {
  assert.equal(item.injects.length, 5);
  assert.ok(item.injects.every(inject => inject.length === 4 && inject.every(Boolean)), `${item.id} injects include scenario, prompt, and answer`);
}
assert.match(fs.readFileSync(path.join(root, "workbench.html"), "utf8"), /assets\/wb_add2\.js/);

const serviceWorker = fs.readFileSync(path.join(root, "service-worker.js"), "utf8");
assert.match(serviceWorker, /const CACHE = "soc-practice-shell-[0-9a-f]{12}";/); // Phase 1: cache name is a content hash (was a hand-bumped v12)
assert.match(fs.readFileSync(path.join(root, "labs.html"), "utf8"), /soc-labs-review/);
assert.match(fs.readFileSync(path.join(root, "labs.html"), "utf8"), /Self-score/);
for (const file of ["assets/casedesk_add6.js", "assets/wb_add2.js", "labs/foundation_manifest.js", ...addedFiles.map(name => "labs/" + name), ...foundationFiles.map(name => "labs/" + name)]) {
  assert.ok(serviceWorker.includes(`"./${file}"`), `${file} is included in offline precache`);
  assert.ok(fs.existsSync(path.join(root, file)), `${file} exists for offline precache`);
}

console.log("expanded practice tests passed");
