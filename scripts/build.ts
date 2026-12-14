/**
 * npm run build — gen → astro build → post-build checks.
 * Output: dist/ (open dist/index.html directly, serve it with `npm run preview`, or deploy it to GitHub Pages).
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { gen, writeServiceWorker, ROOT } from "./gen.ts";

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

const sw = writeServiceWorker(DIST); // re-run on the final file list (adds routes.html)
const pages = walk(DIST).filter(f => f.endsWith(".html")).length;
console.log(`build: dist/ ready — ${pages} HTML pages, service worker ${sw.cache} (${sw.count} files)`);
