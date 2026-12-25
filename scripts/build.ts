/**
 * npm run build — gen → astro build → post-build checks.
 * Output: dist/ (open dist/index.html directly, serve it with `npm run preview`, or deploy it to GitHub Pages).
 */
import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { gen, writeServiceWorker, ROOT } from "./gen.ts";
import { barHtml, tabsHtml } from "../src/lib/nav/index.ts";
import { INDEXNOW_KEY } from "./health/indexnow.ts";

const DIST = path.join(ROOT, "dist");
await gen();
fs.rmSync(DIST, { recursive: true, force: true });
execFileSync(process.execPath, [path.join(ROOT, "node_modules/astro/bin/astro.mjs"), "build", "--silent"], { stdio: "inherit", cwd: ROOT });

/* Astro pages must not use root-absolute URLs (they would break on file:// and under a base path). */
const bad: string[] = [];
const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
for (const f of walk(DIST)) {
  if (!f.endsWith(".html")) continue;
  const rel = path.relative(DIST, f);
  if (fs.existsSync(path.join(ROOT, ".build/public", rel))) continue; // legacy page, copied unchanged
  const html = fs.readFileSync(f, "utf8");
  const m = html.match(/\s(?:src|href)="\/(?!\/)[^"]*"/g);
  if (m) bad.push(`${rel}: ${m.slice(0, 3).join(" ")}`);
}
if (bad.length) { console.error("Root-absolute URLs found in Astro pages:\n" + bad.join("\n")); process.exit(1); }

/* Astro's Preact renderer emits client chunks in _astro/ even though no page hydrates through Astro
   (islands are bundled as classic scripts by gen.ts). Remove them when nothing references them. */
const astroDir = path.join(DIST, "_astro");
if (fs.existsSync(astroDir)) {
  const used = walk(DIST).some(f => /\.(html|js|css)$/.test(f) && !f.startsWith(astroDir) && fs.readFileSync(f, "utf8").includes("_astro/"));
  if (!used) fs.rmSync(astroDir, { recursive: true });
}

/* Storage guard first on every page: safe localStorage on a static site (quota, blocked storage, backups) */
let guarded = 0;
for (const f of walk(DIST)) {
  if (!f.endsWith(".html")) continue;
  const html = fs.readFileSync(f, "utf8"); if (html.includes("storage-guard.js")) continue;
  const prefix = "../".repeat(path.relative(DIST, f).split(path.sep).length - 1);
  const m = html.match(/<head[^>]*>/i); if (!m) continue;
  const at = m.index! + m[0].length; const charset = html.slice(at).match(/^\s*<meta charset[^>]*>/i);
  const pos = charset ? at + charset[0].length : at;
  fs.writeFileSync(f, html.slice(0, pos) + `<script src="${prefix}assets/islands/storage-guard.js"></script>` + html.slice(pos)); guarded++;
}
/* one site bar on every page (SentinelDesk and the classic CaseDesk are full-screen apps with their own menus) */
let barred = 0;
for (const f of walk(DIST)) {
  if (!f.endsWith(".html") || /(^|[\\/])(practice|investigations)\.html$/.test(f)) continue;
  let html = fs.readFileSync(f, "utf8"); if (html.includes('class="cda-bar"') || /http-equiv="refresh"/i.test(html.slice(0, 2000))) continue;
  const rel = path.relative(DIST, f).split(path.sep).join("/"), prefix = "../".repeat(rel.split("/").length - 1);
  const b = html.match(/<body[^>]*>/i), h = html.search(/<\/head>/i); if (!b || h < 0) continue;
  const skip = html.match(/<a class="skip"[^>]*>[^<]*<\/a>/); const at = skip ? skip.index! + skip[0].length : b.index! + b[0].length;
  html = html.slice(0, at) + barHtml(prefix, rel, rel.startsWith("entity/")) + html.slice(at);
  html = html.slice(0, h) + `<link rel="stylesheet" href="${prefix}assets/nav.css"><link rel="apple-touch-icon" href="${prefix}imgs/icon-180.png">` + html.slice(h);
  const e = html.search(/<\/body>/i);
  fs.writeFileSync(f, html.slice(0, e) + tabsHtml(prefix, rel) + `<script defer src="${prefix}assets/site-nav.js"></script>` + html.slice(e)); barred++;
}
/* the look of the site (assets/cyber.css) goes last in <head> on every page; the classic CaseDesk has the same palette in its own template and assets/ux.css */
let themed = 0;
for (const f of walk(DIST)) {
  if (!f.endsWith(".html") || /(^|[\\/])investigations\.html$/.test(f)) continue;
  const html = fs.readFileSync(f, "utf8"); if (html.includes("assets/cyber.css") || /http-equiv="refresh"/i.test(html.slice(0, 2000))) continue;
  const prefix = "../".repeat(path.relative(DIST, f).split(path.sep).length - 1);
  const i = html.search(/<\/head>/i); if (i < 0) continue;
  const tc = /name="theme-color"/i.test(html) ? "" : `<meta name="theme-color" content="#070a12">`;
  fs.writeFileSync(f, html.slice(0, i) + `<link rel="stylesheet" href="${prefix}assets/cyber.css">${tc}` + html.slice(i)); themed++;
}
/* ownership layer on every page: author, copyright and no-AI-training tags, plus assets/owner.js (credit on copy and print, notice on unofficial hosts) */
let owned = 0;
for (const f of walk(DIST)) {
  if (!f.endsWith(".html")) continue;
  let html = fs.readFileSync(f, "utf8"); if (html.includes("assets/owner.js") || /http-equiv="refresh"/i.test(html.slice(0, 2000))) continue;
  const prefix = "../".repeat(path.relative(DIST, f).split(path.sep).length - 1);
  const i = html.search(/<\/head>/i); if (i < 0) continue;
  const tags = [/name="author"/i.test(html) ? "" : `<meta name="author" content="Ahmed Emad Nasr">`, /name="copyright"/i.test(html) ? "" : `<meta name="copyright" content="© 2026 Ahmed Emad Eldeen Nasr. All rights reserved.">`, `<meta name="robots" content="noai, noimageai">`, `<meta name="tdm-reservation" content="1">`].join("");
  fs.writeFileSync(f, html.slice(0, i) + tags + `<script defer src="${prefix}assets/owner.js"></script>` + html.slice(i)); owned++;
}
/* the remembrance card (assets/adhkar.js) on every page */
for (const f of walk(DIST)) {
  if (!f.endsWith(".html")) continue;
  const html = fs.readFileSync(f, "utf8"); if (html.includes("assets/adhkar.js") || /http-equiv="refresh"/i.test(html.slice(0, 2000))) continue;
  const prefix = "../".repeat(path.relative(DIST, f).split(path.sep).length - 1);
  const i = html.search(/<\/head>/i); if (i < 0) continue;
  fs.writeFileSync(f, html.slice(0, i) + `<script defer src="${prefix}assets/adhkar.js"></script><script defer src="${prefix}assets/update-notice.js"></script>` + html.slice(i));
}
/* "Find a page" (Ctrl+K) on every page except SentinelDesk and the classic CaseDesk, which have their own */
let findable = 0;
for (const f of walk(DIST)) {
  if (!f.endsWith(".html") || /(^|[\\/])(practice|investigations)\.html$/.test(f)) continue;
  const html = fs.readFileSync(f, "utf8"); if (html.includes("islands/find-page.js") || /http-equiv="refresh"/i.test(html.slice(0, 2000))) continue;
  const prefix = "../".repeat(path.relative(DIST, f).split(path.sep).length - 1);
  const i = html.search(/<\/body>/i); if (i < 0) continue;
  fs.writeFileSync(f, html.slice(0, i) + `<script src="${prefix}assets/islands/find-page.js" defer></script>` + html.slice(i)); findable++;
}
/* sitemap.xml for search engines: every real page (redirect stubs and 404 left out). The github.io root repo's
   robots.txt and sitemap index point at it, because crawlers only read those at the root of the host. */
const SITE = (process.env.SITE_URL || "https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/").replace(/\/?$/, "/");
const today = new Date().toISOString().slice(0, 10);
const urls = walk(DIST).filter(f => f.endsWith(".html") && !/(^|[\\/])(404|_[^\\/]*)\.html$/.test(f)).filter(f => !/http-equiv="refresh"/i.test(fs.readFileSync(f, "utf8").slice(0, 2000)))
  .map(f => path.relative(DIST, f).split(path.sep).join("/")).sort((a, b) => (a === "index.html" ? -1 : b === "index.html" ? 1 : a.split("/").length - b.split("/").length || a.localeCompare(b)));
const esc = (u: string) => u.replace(/&/g, "&amp;").replace(/</g, "&lt;");
fs.writeFileSync(path.join(DIST, "sitemap.xml"), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map(u => `  <url><loc>${esc(SITE + (u === "index.html" ? "" : encodeURI(u)))}</loc><lastmod>${today}</lastmod>${u.includes("/") ? "" : "<priority>0.8</priority>"}</url>`).join("\n")}\n</urlset>\n`);
/* Link-preview tags (Open Graph / Twitter card) on the main pages, so a link sent in a chat or on LinkedIn shows a card.
   Needs the real address of the site, so it uses SITE (SITE_URL when deployed). */
for (const u of urls.filter(x => !x.includes("/"))) {
  const f = path.join(DIST, u); let html = fs.readFileSync(f, "utf8");
  if (html.includes('property="og:image"')) continue;
  const title = (html.match(/<title>([^<]*)<\/title>/i)?.[1] ?? "Cyber Defense Academy Framework").trim();
  const desc = html.match(/<meta name="description" content="([^"]*)"/i)?.[1] ?? "Offline SOC, IR, threat hunting, detection engineering and GRC training, with a practice platform. No account, no tracking.";
  const url = SITE + (u === "index.html" ? "" : encodeURI(u));
  const tags = `<meta property="og:type" content="website"><meta property="og:site_name" content="Cyber Defense Academy Framework"><meta property="og:title" content="${title}"><meta property="og:description" content="${desc}"><meta property="og:url" content="${url}"><meta property="og:image" content="${SITE}imgs/og-image.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image">`;
  const k = html.search(/<\/head>/i); if (k < 0) continue;
  fs.writeFileSync(f, html.slice(0, k) + tags + html.slice(k));
}
const sw = writeServiceWorker(DIST); // re-run on the final file list (adds routes.html)
/* file list (with sizes and content hashes) for the "Download for offline" page */
const offline = walk(DIST).map(f => [path.relative(DIST, f).split(path.sep).join("/"), fs.statSync(f).size] as [string, number])
  .filter(([f]) => f !== "service-worker.js" && f !== "assets/offline-files.json");
fs.writeFileSync(path.join(DIST, "assets/offline-files.json"), JSON.stringify({ files: offline.map(([f, n]) => [encodeURI(f), n, crypto.createHash("sha256").update(fs.readFileSync(path.join(DIST, f))).digest("hex").slice(0, 10)]) }));
/* which build this is: the health checks compare it with the live site (scripts/health). It is not in the offline list or in the
   service worker, because it is different in every build while the content may be the same. */
fs.writeFileSync(path.join(DIST, INDEXNOW_KEY + ".txt"), INDEXNOW_KEY); // proves to the search engines that the site is ours (scripts/health/indexnow.ts)
const everyFile = walk(DIST);
fs.writeFileSync(path.join(DIST, "build.json"), JSON.stringify({ commit: process.env.GITHUB_SHA || "local", run: process.env.GITHUB_RUN_ID || "", built: new Date().toISOString(),
  pages: everyFile.filter(f => f.endsWith(".html")).length, files: everyFile.length + 1, bytes: everyFile.reduce((n, f) => n + fs.statSync(f).size, 0), cache: sw.cache }) + "\n");
const pages = walk(DIST).filter(f => f.endsWith(".html")).length;
console.log(`build: dist/ ready — ${pages} HTML pages (${guarded} with the storage guard, ${themed} with the cyber theme, ${owned} with the ownership layer, ${barred} with the site bar, ${findable} with Find a page, ${urls.length} in sitemap.xml), service worker ${sw.cache} (${sw.count} files)`);
