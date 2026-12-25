/**
 * Reads the result of the browser check (.health/browser.json, written by tests/live/playwright.config.ts) and adds it to the report.
 * broken=true when a "main:" test failed on the computer AND on the phone, three times each: then it is the site, not a slow moment.
 * "HTTP 429" is GitHub asking for fewer requests, so it never counts as broken.
 */
import fs from "node:fs";
import path from "node:path";
import { finish, OUT, output, plural } from "./lib.ts";

type Suite = { suites?: Suite[]; specs?: { title: string; tests: { projectName: string; status: string; results: { error?: { message?: string } }[] }[] }[] };
const file = path.join(OUT, "browser.json");
if (!fs.existsSync(file)) { finish("The browser check", [], ["the browser check did not run to the end (see the log of this run)"]); output({ broken: false }); process.exit(0); }
const failed = new Map<string, { on: string[]; error: string }>(); let ran = 0, again = 0;
(function read(s: Suite) {
  for (const spec of s.specs ?? []) for (const t of spec.tests) {
    if (t.status === "skipped") continue;
    ran++; if (t.status === "flaky") again++;
    if (t.status !== "unexpected") continue;
    const error = (t.results.at(-1)?.error?.message ?? "").replace(/\u001b\[[0-9;]*m/g, "").replace(/\s+/g, " ").trim().slice(0, 260);
    const f = failed.get(spec.title) ?? { on: [], error }; f.on.push(t.projectName); failed.set(spec.title, f);
  }
  for (const x of s.suites ?? []) read(x);
})(JSON.parse(fs.readFileSync(file, "utf8")) as Suite);

const problems = [...failed].map(([title, f]) => `**${title.replace(/^main: /, "")}** — failed on ${f.on.join(" and ")}: ${f.error.replace(/`/g, "'")}`);
const broken = [...failed].some(([title, f]) => title.startsWith("main:") && f.on.length > 1 && !f.error.includes("HTTP 429"));
if (!ran) problems.push("the browser check ran no tests (see the log of this run)");
finish("In a real browser (computer and phone)", [`${plural(ran - [...failed.values()].reduce((n, f) => n + f.on.length, 0), "visit")} of ${ran} worked`], problems, again ? [`${again} worked only on a second try`] : []);
output({ broken });
