/**
 * npm run health:live — is the LIVE site healthy? Checks what visitors get, not the build. Needs only Node.
 *   SITE_URL=https://…   another address (the workflow passes the address of GitHub Pages)
 *   --wait               first wait (up to 12 minutes) until the version of this commit is the one being served — after a publish
 *   --sample=600         how many files of the site to check in this run (default 1300: the whole site once a week)
 *
 * What it checks: the main pages; the files of the offline list (present, right size, and for some of them the exact content); the service worker;
 * the "not found" page; that nothing private is served; robots.txt and the sitemap.
 *
 * Step output for the workflow: broken=true only when visitors are really affected (a main page is down, or many files are missing).
 * One missing file is a problem to report, not a reason to put an older version back.
 */
import crypto from "node:crypto";
import { CORE, finish, get, option, flag, output, plural, pool, siteUrl, sleep, todaysSlice, why } from "./lib.ts";

const SITE = siteUrl(), problems: string[] = [], checked: string[] = [], notes: string[] = [];
const sha = process.env.EXPECT_SHA || process.env.GITHUB_SHA || "";
let broken = false;
type Build = { commit: string; built: string; pages: number; files: number; cache: string };
const fresh = (p: string) => `${SITE}${p}?check=${Date.now()}`; // not the copy of a cache
const readBuild = async (): Promise<Build | null> => { try { const r = await get(fresh("build.json"), { headers: { "cache-control": "no-cache" } }, 2); return r.ok ? await r.json() as Build : null; } catch { return null; } };

/* GitHub itself may have a bad day: then the site is not to blame, and nothing should be put back */
let incident = "";
if (/\.github\.io\//.test(SITE)) try {
  const s = await (await get("https://www.githubstatus.com/api/v2/components.json", {}, 1)).json() as { components: { name: string; status: string }[] };
  const c = s.components.find(x => x.name === "Pages"); if (c && c.status !== "operational") incident = c.status.replace(/_/g, " ");
} catch { /* the status page could not be read: go on */ }
if (incident) notes.push(`GitHub reports a problem with GitHub Pages right now (${incident}) — see https://www.githubstatus.com`);

/* after a publish: wait for the new version */
let build = await readBuild();
if (flag("wait") && sha) {
  const until = Date.now() + Number(option("wait-minutes") ?? 12) * 60_000;
  while (build?.commit !== sha && Date.now() < until) { await sleep(15_000); build = await readBuild(); }
  if (build?.commit !== sha) problems.push(`the new version (${sha.slice(0, 7)}) does not show on the live site yet; it still serves ${build ? build.commit.slice(0, 7) : "a version without build.json"}`);
}
if (build) checked.push(`version ${build.commit.slice(0, 7)}, built ${build.built.slice(0, 16).replace("T", " ")} UTC, ${plural(build.pages, "page")}`);
if (build && sha && build.commit !== sha && !flag("wait")) notes.push(`the live version is ${build.commit.slice(0, 7)} and the last commit is ${sha.slice(0, 7)} (normal for a moment after a push, or after "Restore an earlier version")`);

/* the main pages */
let down: string[] = [], slowDown = 0;
for (let round = 1; round <= 3; round++) { // three looks, a minute apart, before a page counts as down
  down = []; slowDown = 0;
  await pool(CORE, 4, async ([page, words]) => {
    try {
      const r = await get(SITE + (page === "index.html" ? "" : page)), text = await r.text();
      if (r.status === 429) slowDown++; else if (!r.ok) down.push(`${SITE}${page} answers HTTP ${r.status}`); else if (!text.includes(words)) down.push(`${SITE}${page} opens but its content is not there`);
    } catch (e) { down.push(`${SITE}${page} does not open (${why(e)})`); }
  });
  if (!down.length || round === 3) break;
  await sleep(Number(option("pause") ?? 60) * 1000);
}
if (down.length) { broken = true; problems.push(...down); }
if (slowDown) notes.push(`${plural(slowDown, "main page")} not checked: GitHub asked for fewer requests`);
checked.push(`${CORE.length - down.length - slowDown} of ${CORE.length} main pages open with their content`);

/* the files: HEAD without compression, so the size is the real one */
let list: [string, number, string][] = [];
try { const r = await get(fresh("assets/offline-files.json")); if (r.ok) list = (await r.json() as { files: typeof list }).files; else problems.push(`the list of files (assets/offline-files.json) answers HTTP ${r.status}`); } catch (e) { problems.push(`the list of files does not open (${why(e)})`); }
if (list.length) {
  const part = todaysSlice(list, Number(option("sample") ?? 1300)), bad: string[] = []; let busy = 0;
  await pool(part, 6, async ([f, size]) => {
    try {
      const r = await get(SITE + f, { method: "HEAD", headers: { "accept-encoding": "identity" } });
      const n = Number(r.headers.get("content-length") ?? -1);
      if (r.status === 429) busy++; else if (!r.ok) bad.push(`\`${decodeURI(f)}\` answers HTTP ${r.status}`); else if (n >= 0 && !r.headers.get("content-encoding") && n !== size) bad.push(`\`${decodeURI(f)}\` is ${n} bytes, it should be ${size}`);
    } catch (e) { bad.push(`\`${decodeURI(f)}\` does not open (${why(e)})`); }
  });
  /* the exact content of some of them, the scripts first: a cut or old script breaks a whole page */
  const small = part.filter(x => x[1] < 3e6), deep = [...small.filter(x => x[0].endsWith(".js")).slice(0, 30), ...small.filter(x => !x[0].endsWith(".js")).slice(0, 30)];
  await pool(deep, 6, async ([f, , hash]) => {
    try { const r = await get(SITE + f); if (r.ok && crypto.createHash("sha256").update(Buffer.from(await r.arrayBuffer())).digest("hex").slice(0, 10) !== hash) bad.push(`\`${decodeURI(f)}\` is not the file that was published`); } catch { /* reported above */ }
  });
  if (busy) notes.push(`${plural(busy, "file")} not checked: GitHub asked for fewer requests`);
  const damaged = (x: string) => /not the file|bytes/.test(x) ? 0 : 1;
  problems.push(...[...new Set(bad)].sort((a, b) => damaged(a) - damaged(b))); if (bad.length > Math.max(5, part.length * 0.02)) broken = true;
  checked.push(`${plural(part.length - busy, "file")} of ${list.length.toLocaleString("en-US")} checked (another part every day), the exact content of ${deep.length}`);
}

/* the service worker is the one of this build, or phones keep an old copy */
try { const t = await (await get(fresh("service-worker.js"))).text(), id = t.match(/soc-practice-shell-[a-f0-9]+/)?.[0]; if (!id) problems.push("service-worker.js is not served correctly: the site cannot be saved for offline use"); else if (build?.cache && id !== build.cache) problems.push(`service-worker.js belongs to another version (${id}, expected ${build.cache})`); else checked.push("the offline copy (service worker) belongs to this version"); } catch (e) { problems.push(`service-worker.js does not open (${why(e)})`); }

/* a wrong address shows the site's own "not found" page; private files are not served */
try { const r = await get(`${SITE}no-such-page-${Date.now()}.html`); if (r.status !== 404) problems.push(`a wrong address answers HTTP ${r.status} instead of 404`); else if (!(await r.text()).includes("Cyber Defense Academy")) problems.push("the site's own 404 page is not shown for a wrong address"); } catch (e) { problems.push(`the 404 page does not open (${why(e)})`); }
for (const p of [".env", "package.json", "secure/instructor.enc.json", "src/islands/InstructorTools.tsx"]) try { const r = await get(SITE + p, { method: "HEAD" }, 1); if (r.ok) problems.push(`\`${p}\` is public and should not be`); } catch { /* not served: right */ }

/* search engines: they read robots.txt only at the root of the host */
try {
  const map = await (await get(SITE + "sitemap.xml")).text(), first = map.match(/<loc>([^<]+)<\/loc>/)?.[1];
  if (!first) problems.push("sitemap.xml has no addresses"); else if (SITE.startsWith("https:") && !first.startsWith(SITE)) problems.push(`sitemap.xml is made for another address (${first})`);
  if (/\.github\.io\//.test(SITE)) { const robots = await (await get(new URL("/robots.txt", SITE).href)).text(); if (!robots.includes(SITE + "sitemap.xml")) problems.push(`${new URL("/robots.txt", SITE).href} no longer names this site's sitemap (it is in the repository Ahmed-Emad-Nasr.github.io)`); }
  checked.push("sitemap.xml, robots.txt and the 404 page");
} catch (e) { problems.push(`sitemap.xml or robots.txt does not open (${why(e)})`); }

if (incident) broken = false;
const n = finish(`The live site — ${SITE}`, checked, problems, notes);
output({ broken, problems: n, incident: incident || "none" });
