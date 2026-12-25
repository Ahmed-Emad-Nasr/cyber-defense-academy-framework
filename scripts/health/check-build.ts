/**
 * npm run check:build — is the built site (dist/) complete and safe to publish? Runs in the workflow right after the build;
 * the site is not published when this fails, and visitors keep the last good version.
 *   · every file of the offline list is there, with the right content
 *   · every link and picture inside the pages leads to a file that exists (and to a heading that exists, on the plain pages)
 *   · the pages the site cannot do without are there
 *   · no key, password file or source file slipped into the site
 *   · the size stays under the limits of GitHub Pages
 *   · the site did not lose a big part of its pages by accident (compared with the live one, when it can be reached)
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { CORE, DIST, finish, get, plural, siteUrl } from "./lib.ts";

if (!fs.existsSync(path.join(DIST, "index.html"))) { console.error("dist/ is missing — run npm run build first"); process.exit(1); }
const files: string[] = [];
(function walk(d: string) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push(path.relative(DIST, p).split(path.sep).join("/")); } })(DIST);
const have = new Set(files), problems: string[] = [], checked: string[] = [], notes: string[] = [];

/* 1. the offline list */
const list: [string, number, string][] = JSON.parse(fs.readFileSync(path.join(DIST, "assets/offline-files.json"), "utf8")).files;
for (const [f, , hash] of list) {
  const name = decodeURI(f);
  if (!have.has(name)) problems.push(`\`${name}\` is in the offline list but not in the site`);
  else if (crypto.createHash("sha256").update(fs.readFileSync(path.join(DIST, name))).digest("hex").slice(0, 10) !== hash) problems.push(`\`${name}\` is not the file that the offline list describes`);
}
checked.push(`${plural(list.length, "file")} of the offline list compared`);

/* 2. links and pictures. Pages that draw themselves with a script use #addresses that are not headings
   (so do filters such as #s=1/4), so only plain pages get the heading check. */
const APPS = /^(index|practice|investigations|workbench|study|specialist|grc_lab|qbank|labs|foundations|routes|support|entities)\.html$|^(cmdb|soc|tip|vm|grc|detections|entity)(\/|\.html$)/;
const pages = files.filter(f => f.endsWith(".html"));
const markup = (s: string) => s.replace(/<!--[\s\S]*?-->/g, "").replace(/(<script\b[^>]*>)[\s\S]*?<\/script>/gi, "$1</script>").replace(/<style\b[\s\S]*?<\/style>/gi, "").replace(/<(textarea|template)\b[\s\S]*?<\/\1>/gi, "");
const ids = new Map<string, Set<string>>();
const idsOf = (page: string) => { let s = ids.get(page); if (!s) { s = new Set([...fs.readFileSync(path.join(DIST, page), "utf8").matchAll(/\s(?:id|name)="([^"]+)"/g)].map(m => m[1]!)); ids.set(page, s); } return s; };
const unescape = (u: string) => u.replace(/&amp;/g, "&").replace(/&#38;/g, "&").replace(/&#x27;|&#39;/g, "'");
const broken = new Map<string, string[]>(); let links = 0;
for (const page of pages) {
  const html = markup(fs.readFileSync(path.join(DIST, page), "utf8"));
  const found = [...html.matchAll(/<[a-z][^>]*?\s(?:href|src|poster)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)].map(m => unescape(m[1] ?? m[2] ?? ""));
  for (const m of html.matchAll(/\ssrcset="([^"]+)"/gi)) for (const part of m[1]!.split(",")) found.push(part.trim().split(/\s+/)[0]!);
  for (const raw of new Set(found)) {
    if (!raw || raw === "#" || /^[a-z][a-z0-9+.-]*:|^\/\//i.test(raw)) continue;
    links++;
    const [address = "", hash] = raw.split("#") as [string, string | undefined];
    let target = page, bad = "";
    try { const clean = decodeURIComponent(address.split("?")[0]!); if (clean) target = path.posix.normalize(path.posix.join(clean.startsWith("/") ? "" : path.posix.dirname(page), clean)); } catch { bad = "the address cannot be read"; }
    if (target === "." || target.endsWith("/")) target = target === "." ? "index.html" : target + "index.html";
    if (!bad && !have.has(target) && have.has(target + ".html")) target += ".html";
    if (!bad && (target.startsWith("../") || !have.has(target))) bad = "the file does not exist";
    if (!bad && hash && !/^\/|=/.test(hash) && target.endsWith(".html") && !APPS.test(target)) { let h = hash; try { h = decodeURIComponent(hash); } catch { /* as written */ } if (!idsOf(target).has(h)) bad = "the page has no such heading"; }
    if (bad) { const k = `\`${raw.slice(0, 140)}\` (${bad})`; broken.set(k, [...(broken.get(k) ?? []), page]); }
  }
}
for (const [what, on] of broken) problems.push(`broken link ${what} on \`${on[0]}\`${on.length > 1 ? ` and ${plural(on.length - 1, "more page")}` : ""}`);
checked.push(`${plural(links, "link and picture", "links and pictures")} on ${plural(pages.length, "page")} followed`);

/* 3. the pages the site cannot do without */
for (const [p, words] of CORE) if (!have.has(p)) problems.push(`the page \`${p}\` is missing`); else if (!fs.readFileSync(path.join(DIST, p), "utf8").includes(words)) problems.push(`the page \`${p}\` does not contain "${words}"`);
for (const f of ["404.html", "service-worker.js", "manifest.webmanifest", "sitemap.xml", "build.json"]) if (!have.has(f)) problems.push(`\`${f}\` is missing`);
const mapped = (fs.readFileSync(path.join(DIST, "sitemap.xml"), "utf8").match(/<loc>/g) ?? []).length;
if (mapped < pages.length * 0.5) problems.push(`sitemap.xml lists only ${mapped} of ${pages.length} pages`);

/* 4. nothing private in the public site */
const PRIVATE_NAME = /(^|\/)(\.env[^/]*|.*\.(pem|key|p12|pfx|map|ts|tsx|astro|bak|orig)|instructor\.enc\.json|node_modules)(\/|$)/i;
const SECRET = /-----BEGIN [A-Z ]*PRIVATE KEY|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50}|\bxox[baprs]-\d{8,}-|\bsk_live_[A-Za-z0-9]{16}/;
for (const f of files) {
  if (PRIVATE_NAME.test(f)) problems.push(`\`${f}\` should not be public`);
  else if (/\.(html|js|json|css|txt|webmanifest|xml|csv|jsonl|log)$/.test(f)) { const m = fs.readFileSync(path.join(DIST, f), "utf8").match(SECRET); if (m) problems.push(`\`${f}\` contains what looks like a real key (${m[0].slice(0, 12)}…)`); }
}
checked.push("every file searched for keys, password files and source files");

/* 5. size: GitHub Pages takes sites up to 1 GB; one file may not pass 100 MB in the repository */
let bytes = 0; const big: string[] = [];
for (const f of files) { const n = fs.statSync(path.join(DIST, f)).size; bytes += n; if (n > 50e6) big.push(`\`${f}\` is ${(n / 1e6).toFixed(0)} MB`); }
if (bytes > 950e6) problems.push(`the site is ${(bytes / 1e6).toFixed(0)} MB; GitHub Pages stops at 1 GB`); else if (bytes > 700e6) notes.push(`the site is ${(bytes / 1e6).toFixed(0)} MB; GitHub Pages stops at 1 GB`);
problems.push(...big);
checked.push(`${plural(files.length, "file")}, ${(bytes / 1e6).toFixed(0)} MB (the limit is 1 GB)`);

/* 6. compared with the live site */
try {
  const res = await get(siteUrl() + "build.json", {}, 2);
  if (res.ok) {
    const live = await res.json() as { pages?: number };
    if (live.pages && pages.length < live.pages * 0.8) problems.push(`this build has ${pages.length} pages and the live site has ${live.pages}: a big part is missing. If you removed it on purpose, run the workflow by hand with "Publish even if a check fails"`);
    else if (live.pages) checked.push(`${pages.length} pages here, ${live.pages} on the live site`);
  } else notes.push(`the live site has no build.json yet (HTTP ${res.status}), so its number of pages was not compared`);
} catch (e: any) { notes.push(`the live site could not be reached (${e.message}), so its number of pages was not compared`); }

process.exit(finish("The built site", checked, problems, notes) ? 1 : 0);
