/**
 * npm run health:speed — is the live site still fast and easy to use? Once a week.
 * Runs Google Lighthouse (the test behind PageSpeed Insights: a mid-range phone on a slow line) on a few pages and compares four scores with
 * a lowest allowed score. Each page is measured twice and the better run counts, because a busy machine is not a slow site.
 * Lighthouse is fetched by npx at a fixed version; Chrome is the one of the GitHub machine (CHROME_PATH=… for another).
 * What cannot be measured is a note, never a problem.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { finish, siteUrl } from "./lib.ts";

const run = promisify(execFile), SITE = siteUrl(), LIGHTHOUSE = "lighthouse@13.9.1";
const PAGES = (process.env.SPEED_PAGES || "index.html,practice.html,qbank.html,sims/m1.html,glossary.html").split(",");
/* the floors sit under the scores measured on 25 December 2026 (performance 76 to 99, the others 95 to 100), so only a page that got clearly worse is reported */
const FLOORS: Record<string, number> = { performance: 50, accessibility: 90, "best-practices": 90, seo: 90 };
type Audit = { title: string; displayValue?: string; score: number | null };
type Report = { categories: Record<string, { title: string; score: number | null; auditRefs: { id: string; weight: number }[] }>; audits: Record<string, Audit> };

const notes: string[] = [], problems: string[] = [], checked: string[] = [];
async function lighthouse(url: string): Promise<Report | null> {
  try {
    const { stdout } = await run("npx", ["--yes", LIGHTHOUSE, url, "--output=json", "--output-path=stdout", "--quiet", `--only-categories=${Object.keys(FLOORS).join(",")}`, "--chrome-flags=--headless=new --no-sandbox --disable-dev-shm-usage"], { maxBuffer: 64e6, timeout: 180_000, shell: process.platform === "win32" });
    return JSON.parse(stdout) as Report;
  } catch (e: any) { notes.push(`${url} was not measured (${String(e.stderr || e.message).trim().split("\n").pop()?.slice(0, 160)})`); return null; }
}
const score = (r: Report, id: string) => Math.round((r.categories[id]?.score ?? 0) * 100);
const costly = (r: Report, id: string) => (r.categories[id]?.auditRefs ?? []).filter(x => x.weight > 0).map(x => ({ ...r.audits[x.id]!, weight: x.weight })).filter(a => typeof a.score === "number" && a.score < 0.9)
  .sort((a, b) => b.weight * (1 - b.score!) - a.weight * (1 - a.score!)).slice(0, 3).map(a => a.title + (a.displayValue ? ` (${a.displayValue})` : ""));

for (const page of PAGES) {
  let best: Report | null = null;
  for (let i = 0; i < 2; i++) { const r = await lighthouse(SITE + (page === "index.html" ? "" : page)); if (r?.categories && (!best || score(r, "performance") > score(best, "performance"))) best = r; }
  if (!best) continue;
  checked.push(`\`${page}\`: ${Object.keys(FLOORS).map(id => `${id} ${score(best!, id)}`).join(", ")}`);
  for (const [id, floor] of Object.entries(FLOORS)) if (score(best, id) < floor) { const c = costly(best, id); problems.push(`\`${page}\`: ${best.categories[id]!.title} is ${score(best, id)}, the lowest allowed is ${floor}${c.length ? `. What costs most: ${c.join("; ")}` : ""}`); }
}
finish("Speed and ease of use (Lighthouse, phone)", checked, problems, [...new Set(notes)]);
