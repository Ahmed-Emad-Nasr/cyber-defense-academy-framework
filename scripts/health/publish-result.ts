/** One report from all jobs of pages.yml: the findings they uploaded (.health/parts/<job>/report.md) and the jobs that failed without saying why. */
import fs from "node:fs";
import path from "node:path";
import { OUT, REPORT } from "./lib.ts";

const jobs = JSON.parse(process.env.JOBS || "{}") as Record<string, { result: string }>, parts = path.join(OUT, "parts");
const found = fs.existsSync(parts) ? fs.readdirSync(parts).sort().map(d => ({ job: d.replace(/^health-/, ""), text: fs.readFileSync(path.join(parts, d, "report.md"), "utf8") })) : [];
const failed = Object.entries(jobs).filter(([, j]) => j.result === "failure").map(([name]) => name);
const published = jobs.deploy?.result === "success";
const SAY: Record<string, string> = { build: "the build or its checks failed, so nothing was published", tests: "the tests did not run to the end", deploy: "GitHub Pages did not take the new version, two times", live: "the check of the live site did not run to the end", restore: "the last good version could NOT be put back", package: "the offline package was not updated" };

if (!found.length && !failed.length) { fs.rmSync(REPORT, { force: true }); console.log("nothing to report"); process.exit(0); }
const head = jobs.restore?.result === "success" ? "**The new version was broken for visitors, so the last good version is back on the site.** Fix the problem below and push again."
  : published ? "The new version is published. This was found on the way:" : "**The new version was not published.** Visitors still have the last good version.";
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(REPORT, `${head}\n\n${failed.length ? failed.map(n => `- **${n}**: ${SAY[n] ?? "failed"}`).join("\n") + "\n\n" : ""}${found.map(f => f.text).join("")}`);
console.log(fs.readFileSync(REPORT, "utf8"));
