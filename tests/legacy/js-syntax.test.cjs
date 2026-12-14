"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const root = require("./root.cjs");
const ignoredDirectories = new Set([".git", "node_modules"]);

function collectJavaScript(directory, files) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!ignoredDirectories.has(entry.name)) collectJavaScript(fullPath, files);
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      files.push(fullPath);
    }
  }
}

test("all project JavaScript files parse successfully", () => {
  const files = [];
  const failures = [];
  collectJavaScript(root, files);
  for (const file of files) {
    try {
      new vm.Script(fs.readFileSync(file, "utf8"), { filename: file });
    } catch (error) {
      failures.push(path.relative(root, file) + ": " + error.message);
    }
  }
  assert.deepEqual(failures, []);
});
