"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = require("./root.cjs");
const labContext = { window: null };
labContext.window = labContext;
vm.createContext(labContext);
for (const file of ["manifest.js", "advanced_manifest.js", "foundation_manifest.js"]) {
  vm.runInContext(fs.readFileSync(path.join(root, "labs", file), "utf8"), labContext);
}

const trainingFiles = [
  "network_proxy_access.csv",
  "network_ids_alerts.jsonl",
  "identity_ad_events.csv",
  "network_defense_capstone.csv"
];
const allowedIds = new Set([
  "network-defense",
  "active-directory",
  "web-proxy",
  "cryptography",
  "defensive-scripting"
]);

for (const lab of labContext.LABS_MANIFEST) {
  const absolutePath = path.join(root, "labs", lab.file);
  assert.ok(fs.existsSync(absolutePath), `${lab.file} exists in the training corpus`);
  const bytes = fs.readFileSync(absolutePath);
  if (Number.isInteger(lab.size)) {
    assert.equal(bytes.length, lab.size, `${lab.file} size matches its manifest`);
  }
  if (lab.kind === "log") {
    const text = bytes.toString("utf8");
    assert.doesNotMatch(text, /\.xyz\b/i, `${lab.file} uses reserved example domains`);
    for (const address of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []) {
      assert.ok(isTrainingAddress(address), `${lab.file} uses reserved/private training IP ${address}`);
    }
  }
}

function isTrainingAddress(address) {
  const [a, b, c] = address.split(".").map(Number);
  return a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113);
}

for (const file of trainingFiles) {
  const lab = labContext.LABS_MANIFEST.find(item => item.file === file);
  assert.ok(lab, `${file} is listed in the training catalog`);
  assert.ok(lab.goal && lab.steps.length >= 3 && lab.qa.length >= 3 && lab.check.length >= 3);
  assert.ok(lab.sha256 && /^[a-f0-9]{64}$/.test(lab.sha256), `${file} has a SHA-256 checksum`);
  const absolutePath = path.join(root, "labs", file);
  const bytes = fs.readFileSync(absolutePath);
  assert.equal(bytes.length, lab.size, `${file} size matches its manifest`);
  assert.equal(crypto.createHash("sha256").update(bytes).digest("hex"), lab.sha256, `${file} checksum matches`);
  const text = bytes.toString("utf8");
  for (const address of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []) {
    assert.ok(isTrainingAddress(address), `${file} uses reserved/private training IP ${address}`);
  }
}

for (const file of ["network_proxy_access.csv", "network_defense_capstone.csv"]) {
  const rows = fs.readFileSync(path.join(root, "labs", file), "utf8").trim().split(/\r?\n/).slice(1);
  for (const row of rows) {
    const fields = row.split(",");
    const domain = file === "network_proxy_access.csv" ? fields[4] : fields[8];
    if (domain) assert.ok(domain.endsWith(".example"), `${file} domain ${domain} is reserved for examples`);
  }
}

const specialistContext = { window: null };
specialistContext.window = specialistContext;
vm.createContext(specialistContext);
vm.runInContext(fs.readFileSync(path.join(root, "assets", "specialist_data.js"), "utf8"), specialistContext);
const tracks = specialistContext.SPECIALIST_TRACKS.filter(track => allowedIds.has(track.id));
assert.equal(tracks.length, allowedIds.size, "all new specialist tracks are present");
for (const track of tracks) {
  assert.equal(track.questions.length, 4, `${track.id} has four knowledge checks`);
  assert.equal(track.scenario.steps.length, 3, `${track.id} has three decision steps`);
  assert.ok(track.written.prompt && track.written.model && track.written.rubric.length >= 3);
  for (const item of [...track.questions, ...track.scenario.steps]) {
    assert.equal(item.oWhy.length, item.o.length, `${track.id}/${item.id || item.q} explains each choice`);
  }
}

const serviceWorker = fs.readFileSync(path.join(root, "service-worker.js"), "utf8");
assert.match(serviceWorker, /const CACHE = "soc-practice-shell-[0-9a-f]{12}";/); // Phase 1: cache name is a content hash (was a hand-bumped v12)
for (const file of trainingFiles) assert.ok(serviceWorker.includes(`"./labs/${file}"`), `${file} is precached`);

console.log("training integrity tests passed");
