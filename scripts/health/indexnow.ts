/**
 * Tells Bing, Yandex and the other IndexNow search engines which pages changed, so a new case or simulation is found in hours.
 * Free, no account: the key below is also a file of the site (written by scripts/build.ts), which proves that the site is ours.
 * Google does not use IndexNow; it reads sitemap.xml. Never fails a publish.
 *   node scripts/health/indexnow.ts --compare   before the publish: which pages of dist/ differ from the live site → .health/changed.txt
 *   node scripts/health/indexnow.ts             after the publish: send them
 */
import fs from "node:fs";
import path from "node:path";
import { DIST, flag, get, OUT, plural, siteUrl, summary, why } from "./lib.ts";

export const INDEXNOW_KEY = "4605cf6e3d28e99534916e50c927f65c";
const SITE = siteUrl(), FILE = path.join(OUT, "changed.txt");
type List = { files: [string, number, string][] };

async function main() {
  if (flag("compare")) {
    const r = await get(SITE + "assets/offline-files.json"); if (!r.ok) throw new Error(`the live list answers HTTP ${r.status}`);
    const live = new Map((await r.json() as List).files.map(([f, , h]) => [f, h]));
    const mapped = new Set([...fs.readFileSync(path.join(DIST, "sitemap.xml"), "utf8").matchAll(/<loc>([^<]+)<\/loc>/g)].map(m => m[1]!)); // forwarding pages are not in it
    const changed = (JSON.parse(fs.readFileSync(path.join(DIST, "assets/offline-files.json"), "utf8")) as List).files.filter(([f, , h]) => f.endsWith(".html") && live.get(f) !== h).map(([f]) => SITE + (f === "index.html" ? "" : f)).filter(u => mapped.has(u));
    fs.mkdirSync(OUT, { recursive: true }); fs.writeFileSync(FILE, changed.join("\n")); console.log(`${plural(changed.length, "page")} changed`); return;
  }
  const urls = fs.existsSync(FILE) ? fs.readFileSync(FILE, "utf8").split("\n").filter(Boolean).slice(0, 2000) : [];
  if (!urls.length) { console.log("no changed pages to send"); return; }
  const res = await get("https://api.indexnow.org/indexnow", { method: "POST", headers: { "content-type": "application/json; charset=utf-8" }, body: JSON.stringify({ host: new URL(SITE).host, key: INDEXNOW_KEY, keyLocation: `${SITE}${INDEXNOW_KEY}.txt`, urlList: urls }) }, 2);
  const text = res.ok ? `${plural(urls.length, "changed page")} sent to the search engines (IndexNow)` : `IndexNow answered HTTP ${res.status}`;
  console.log(res.ok ? text : `::warning::${text}`); summary(`- ${text}`);
}
if (process.argv[1] && import.meta.filename === path.resolve(process.argv[1])) await main().catch(e => console.log(`::warning::indexnow: ${why(e)}`));
