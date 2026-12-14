"use strict";
// One-time setup: replace the placeholder site URL in the HTML pages and README
// with your real GitHub Pages address, so link previews (Open Graph) work.
// Usage: node scripts/set-site-url.cjs https://<username>.github.io/<repo>/
const fs = require("node:fs");
const path = require("node:path");

const PLACEHOLDER = "https://YOUR-USERNAME.github.io/cyber-defense-academy-framework/";
const REPO_PLACEHOLDER = "https://github.com/YOUR-USERNAME/cyber-defense-academy-framework";
let url = process.argv[2];
if (!url || !/^https:\/\/[^\s"'<>]+$/.test(url)) {
  console.error("Usage: node scripts/set-site-url.cjs https://<username>.github.io/<repo>/");
  process.exit(1);
}
if (!url.endsWith("/")) url += "/";

// For https://<user>.github.io/<repo>/ also fill in the repository link (README badge).
const m = url.match(/^https:\/\/([^.\/]+)\.github\.io\/([^\/]+)\/$/i);
const repoUrl = m ? `https://github.com/${m[1]}/${m[2]}` : null;

const root = path.join(__dirname, "..");
// Pages live in legacy/ (copied into dist/ by npm run build) since Phase 1.
const targets = ["README.md", ...fs.readdirSync(path.join(root, "legacy")).filter((f) => f.endsWith(".html")).map((f) => path.join("legacy", f))];
let changed = 0;
for (const file of targets) {
  const full = path.join(root, file);
  const text = fs.readFileSync(full, "utf8");
  let next = text.split(PLACEHOLDER).join(url);
  if (repoUrl) next = next.split(REPO_PLACEHOLDER).join(repoUrl);
  if (next === text) continue;
  fs.writeFileSync(full, next);
  changed++;
  console.log("updated " + file);
}
console.log(changed ? `Done: ${changed} file(s) now point to ${url}` : "Nothing to replace (already set?).");
