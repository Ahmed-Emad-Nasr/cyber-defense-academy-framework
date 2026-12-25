"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const root = require("./root.cjs");
const offlineScript = fs.readFileSync(path.join(root, "assets", "offline.js"), "utf8");

function registrationsFor(protocol, hostname, supportsServiceWorker) {
  const registrations = [];
  let loadHandler;
  const context = {
    document: { querySelector: function () { return {}; } },
    location: { protocol, hostname },
    navigator: supportsServiceWorker ? {
      serviceWorker: {
        register: function (script) {
          registrations.push(script);
          return Promise.resolve();
        }
      }
    } : {},
    window: {
      addEventListener: function (event, handler) {
        if (event === "load") loadHandler = handler;
      }
    },
    console: { error: function () {} }
  };
  vm.runInNewContext(offlineScript, context);
  if (loadHandler) loadHandler();
  return registrations;
}

test("offline service worker registers on HTTPS and local HTTP only", () => {
  assert.deepEqual(registrationsFor("https:", "username.github.io", true), ["service-worker.js"]);
  assert.deepEqual(registrationsFor("http:", "localhost", true), ["service-worker.js"]);
  assert.deepEqual(registrationsFor("http:", "example.com", true), []);
  assert.deepEqual(registrationsFor("file:", "", true), []);
  assert.deepEqual(registrationsFor("https:", "username.github.io", false), []);
});

test("GitHub Pages workflow validates before deploying the static site", () => {
  const workflow = fs.readFileSync(path.join(__dirname, "..", "..", ".github", "workflows", "pages.yml"), "utf8") /* repo file, not part of the built site */;
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.webmanifest"), "utf8"));
  /* the workflow builds and deploys only; run npm test yourself before a push (README, Deploy to GitHub Pages) */
  assert.match(workflow, /needs: build/);
  assert.match(workflow, /actions\/configure-pages@v\d+/);
  assert.match(workflow, /actions\/upload-pages-artifact@v\d+/);
  assert.match(workflow, /actions\/deploy-pages@v\d+/);
  assert.match(workflow, /github\.event\.repository\.default_branch/);
  assert.equal(manifest.start_url, "./index.html");
  assert.equal(manifest.scope, "./");
});
