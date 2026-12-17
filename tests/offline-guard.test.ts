/**
 * Offline guard: the built site must never load anything from the internet — no remote scripts,
 * stylesheets, fonts, images or fetch() calls. Protects the offline promise against dependency
 * updates (Dependabot) and new content. Fictional evidence strings inside training data
 * (RFC 5737 addresses, .example domains) are allowed because they are only displayed.
 * Requires `npm run build` first.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const DIST = path.resolve(import.meta.dirname, "../dist");
const has = fs.existsSync(path.join(DIST, "index.html"));
const FICTIONAL = /^https?:\/\/([^/]*\.example(\.com|\.org|\.net)?|[^/]*\.(test|invalid|localhost)|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+|10\.\d+\.\d+\.\d+|127\.0\.0\.1|localhost)([:/]|$)/i;
function walk(d: string, out: string[] = []) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p, out); else if (/\.(html|js|css|webmanifest)$/.test(e.name)) out.push(p); } return out; }

test("no remote resources in the built site", { skip: !has }, () => {
  const bad: string[] = [];
  const R = [
    /<script[^>]+src=["'](https?:)?\/\/[^"']+/gi,
    /<link[^>]+rel=["']?(stylesheet|preload|modulepreload|icon|manifest)["']?[^>]*href=["'](https?:)?\/\/[^"']+/gi,
    /<(img|iframe|audio|video|source|embed)[^>]+src=["'](https?:)?\/\/[^"']+/gi,
    /@import\s+(url\()?["']?(https?:)?\/\/[^"')\s]+/gi,
    /url\(\s*["']?https?:\/\/[^"')]+/gi,
    /\b(fetch|importScripts|import)\(\s*["'`]https?:\/\/[^"'`]+/gi,
  ];
  /* 3,700 entity pages share one template: check every 20th to keep the test fast */
  const files = walk(DIST).filter((f, i) => !f.includes(`${path.sep}entity${path.sep}`) || i % 20 === 0);
  for (const f of files) {
    const s = fs.readFileSync(f, "utf8");
    for (const re of R) for (const m of s.matchAll(re)) { const u = (m[0].match(/(https?:)?\/\/[^"'`)\s]+/) ?? [""])[0]; if (!FICTIONAL.test(u.startsWith("//") ? "https:" + u : u)) bad.push(path.relative(DIST, f) + ": " + m[0].slice(0, 120)); }
  }
  /* The one allowed network call: the contact form on the support page
     (it falls back to the visitor's mail app when offline) */
  const extra = bad.filter((b) => b !== 'support.html: fetch("https://api.web3forms.com/submit');
  assert.deepEqual(extra.slice(0, 20), [], `${extra.length} remote resource reference(s)`);
});

test("fonts are bundled locally", { skip: !has }, () => {
  const css = fs.readFileSync(path.join(DIST, "assets/fonts.css"), "utf8");
  for (const m of css.matchAll(/url\(([^)]+)\)/g)) assert.ok(fs.existsSync(path.join(DIST, "assets", m[1].replace(/["']/g, ""))), m[1]);
});
