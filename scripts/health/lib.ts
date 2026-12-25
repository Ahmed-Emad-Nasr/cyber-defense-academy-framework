/**
 * Shared helpers of the health checks (scripts/health/*, used by .github/workflows/pages.yml and site-health.yml).
 * Each check adds its findings to .health/report.md; the "report" action turns that file into a GitHub issue.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const DIST = path.join(ROOT, "dist");
export const OUT = path.join(ROOT, ".health");
export const REPORT = path.join(OUT, "report.md");
export const DEFAULT_SITE = "https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/";

/** the live address: always https (GitHub can hand it over as http://), except on this machine; always ends with "/" */
export const siteUrl = (raw = process.env.SITE_URL || DEFAULT_SITE) =>
  raw.replace(/^http:\/\/(?!localhost|127\.0\.0\.1)/i, "https://").replace(/\/*$/, "/");

/** pages that must work, or the site counts as broken: [address, words that must be in the page as it is served] */
export const CORE: [string, string][] = [
  ["index.html", "Cyber Defense Academy"], ["practice.html", "SentinelDesk"], ["qbank.html", "Question"], ["challenges.html", "challenge"], ["sims/m1.html", "SOC simulations"],
  ["cases.html", "case"], ["casefile/copper-gate.html", "Copper"], ["glossary.html", "Glossary"], ["commands.html", "Command"], ["labs.html", "Lab"], ["path.html", "Session"],
  ["detections.html", "detection"], ["offline.html", "offline"],
];

export const args = process.argv.slice(2);
export const flag = (name: string) => args.includes("--" + name);
export const option = (name: string) => args.find(a => a.startsWith(`--${name}=`))?.slice(name.length + 3);
export const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
export const plural = (n: number, one: string, many = one + "s") => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** fetch with a timeout and three tries; "too many requests" waits as long as the server asks (at most 60 s) */
export async function get(url: string, init: RequestInit = {}, tries = 3): Promise<Response> {
  for (let n = 1; ; n++) {
    try {
      const res = await fetch(url, { redirect: "follow", ...init, headers: { "user-agent": "Mozilla/5.0 (compatible; cda-health-check)", ...(init.headers as Record<string, string>) }, signal: AbortSignal.timeout(30_000) });
      if (n < tries && (res.status === 429 || res.status >= 500)) {
        await res.body?.cancel(); await sleep(Math.min(60, Number(res.headers.get("retry-after")) || n * 5) * 1000); continue;
      }
      return res;
    } catch (e) {
      if (n >= tries) throw new Error(why(e));
      await sleep(n * 2000);
    }
  }
}
export const why = (e: any): string => e?.cause?.code || e?.cause?.message || e?.message || String(e);

/** run `job` over the list, `size` at a time */
export async function pool<T>(list: T[], size: number, job: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(size, list.length) }, async () => { while (i < list.length) await job(list[i++]!); }));
}

/** a slice of the list that moves on every day, so the whole list is covered in list.length / size days */
export function todaysSlice<T>(list: T[], size: number, day = Math.floor(Date.now() / 86_400_000)): T[] {
  if (list.length <= size) return list;
  const parts = Math.ceil(list.length / size), n = day % parts;
  return list.filter((_, i) => i % parts === n);
}

/** tell the workflow (step output) and the reader of the run (summary) */
export function output(values: Record<string, string | number | boolean>) {
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(values).map(([k, v]) => `${k}=${v}\n`).join(""));
}
export function summary(md: string) {
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + "\n");
}

/** print the result, add it to the run summary and, when something is wrong in a workflow, to .health/report.md. Returns the number of problems. */
export function finish(title: string, checked: string[], problems: string[], notes: string[] = []): number {
  const shown = problems.slice(0, 25), rest = problems.length - shown.length;
  const list = shown.map(p => `- ${p}`).join("\n") + (rest > 0 ? `\n- …and ${rest} more` : "");
  console.log(`${title}: ${problems.length ? plural(problems.length, "problem") : "all good"}\n${checked.map(c => "  " + c).join("\n")}`);
  for (const n of notes) console.log(`  note: ${n}`);
  if (problems.length) console.log(list);
  summary(`### ${problems.length ? "❌" : "✅"} ${title}\n\n${checked.map(c => `- ${c}`).join("\n")}${notes.length ? "\n" + notes.map(n => `- ${n}`).join("\n") : ""}${problems.length ? `\n\n**${plural(problems.length, "problem")}**\n\n${list}` : ""}\n`);
  if (problems.length && process.env.GITHUB_ACTIONS) {
    fs.mkdirSync(OUT, { recursive: true });
    fs.appendFileSync(REPORT, `### ${title}\n\n${list}\n\n`);
  }
  return problems.length;
}
