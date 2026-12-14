"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const context = { window: {}, document: undefined };
vm.runInNewContext(fs.readFileSync(path.join(require("./root.cjs"), "assets", "coach.js"), "utf8"), context);
const coach = context.window.OfflineCoach;

test("coach provides progressive, context-specific hints", () => {
  const queryHints = coach.getHints("KQL query lab");
  assert.equal(queryHints.length, 3);
  assert.match(queryHints[0], /data source/);
  assert.match(coach.getHints("Asset vulnerability triage")[1], /CVSS/);
  assert.match(coach.getHints("handoff report")[2], /coverage gaps/);
});

test("draft scoring is bounded and rewards evidence-based reasoning", () => {
  const empty = coach.scoreDraft("");
  const complete = coach.scoreDraft("At 10:42 host WS-01 generated alert case 123. This indicates suspicious activity because event 4625 repeats. I assess it as unconfirmed. Preserve logs, validate scope with the owner, and investigate the process. Coverage has a gap.");
  assert.equal(empty.total, 0);
  assert.equal(complete.total, 100);
  assert.ok(complete.parts.every(part => part[2] <= part[1]));
});

test("offline answers disclose the limited assistant behavior", () => {
  assert.match(coach.answerQuestion("How do I write a KQL query?", ""), /data source/);
  assert.match(coach.answerQuestion("What evidence should I collect?", "", "Collect evidence IDs and preserve the original timeline."), /evidence IDs/);
  assert.match(coach.answerQuestion("unrelated question", ""), /limited offline assistant/);
});

test("coach script is available in the offline shell and both major apps", () => {
  const root = require("./root.cjs");
  assert.match(fs.readFileSync(path.join(root, "service-worker.js"), "utf8"), /"\.\/assets\/coach\.js"/);
  assert.match(fs.readFileSync(path.join(root, "investigations.html"), "utf8"), /assets\/coach\.js/);
  assert.match(fs.readFileSync(path.join(root, "assets", "polish.js"), "utf8"), /assets\/coach\.js/);
});
