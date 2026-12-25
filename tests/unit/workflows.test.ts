/** The workflows and the health checks: a mistake in them shows only on GitHub, after a push, so it is caught here first. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { load } from "js-yaml";
import { CORE, siteUrl, todaysSlice } from "../../scripts/health/lib.ts";

const ROOT = path.resolve(import.meta.dirname, "../.."), DIR = path.join(ROOT, ".github/workflows");
type Step = { uses?: string; run?: string; name?: string; id?: string };
type Job = { needs?: string | string[]; uses?: string; steps?: Step[]; permissions?: Record<string, string>; outputs?: Record<string, string> };
type Flow = { name: string; on: any; permissions: Record<string, string>; jobs: Record<string, Job> };
const flows = Object.fromEntries(fs.readdirSync(DIR).filter(f => /\.ya?ml$/.test(f)).map(f => [f, load(fs.readFileSync(path.join(DIR, f), "utf8")) as Flow]));
const scripts = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).scripts as Record<string, string>;
const jobs = Object.entries(flows).flatMap(([file, f]) => Object.entries(f.jobs).map(([name, job]) => ({ file, name, job, flow: f })));

test("every npm script, file, local action and workflow that a workflow uses exists", () => {
  for (const { file, name, job } of jobs) {
    const where = `${file} → ${name}`;
    if (job.uses) assert.ok(job.uses.startsWith("./") && fs.existsSync(path.join(ROOT, job.uses)), `${where}: ${job.uses}`);
    for (const s of job.steps ?? []) {
      if (s.uses?.startsWith("./")) assert.ok(fs.existsSync(path.join(ROOT, s.uses, "action.yml")), `${where}: ${s.uses}`);
      else if (s.uses) assert.match(s.uses, /^(actions|dependabot)\/[a-z-]+@v\d+$/, `${where}: only GitHub's own actions, with a version`);
      for (const m of (s.run ?? "").matchAll(/npm run (?:-s )?([\w:]+)/g)) assert.ok(scripts[m[1]!], `${where}: npm run ${m[1]}`);
      for (const m of (s.run ?? "").matchAll(/(?:node|bash) (scripts\/[\w./-]+)/g)) assert.ok(fs.existsSync(path.join(ROOT, m[1]!)), `${where}: ${m[1]}`);
      for (const m of (s.run ?? "").matchAll(/gh workflow run ([\w.-]+)/g)) assert.ok(flows[m[1]!]?.on.workflow_dispatch !== undefined, `${where}: ${m[1]} cannot be started`);
    }
  }
});

test("jobs wait for jobs that exist, and read only outputs that are set", () => {
  for (const { file, name, job, flow } of jobs) {
    const needs = [job.needs ?? []].flat();
    for (const n of needs) assert.ok(flow.jobs[n], `${file} → ${name} needs ${n}`);
    for (const m of JSON.stringify(job).matchAll(/needs\.(\w+)\.outputs\.(\w+)/g)) { assert.ok(needs.includes(m[1]!), `${file} → ${name} reads ${m[0]}`); assert.ok(flow.jobs[m[1]!]!.outputs?.[m[2]!], `${file}: ${m[0]} is never set`); }
    const ids = new Set((job.steps ?? []).map(s => s.id).filter(Boolean));
    for (const m of JSON.stringify(job).matchAll(/steps\.(\w+)\./g)) assert.ok(ids.has(m[1]!), `${file} → ${name} reads the step ${m[1]}`);
  }
});

test("a publish waits for the checks, and a new version is packed only after it works live", () => {
  const f = flows["pages.yml"]!, run = (f.jobs.build!.steps ?? []).map(s => s.run ?? s.uses ?? "");
  const at = (re: RegExp) => run.findIndex(x => re.test(x));
  assert.ok(at(/npm run build/) < at(/check:build/) && at(/check:build/) < at(/test:live/) && at(/test:live/) < at(/upload-pages-artifact/));
  assert.equal(f.jobs.deploy!.needs, "build"); assert.equal(f.jobs.live!.needs, "deploy"); assert.ok([f.jobs.package!.needs].flat().includes("live")); assert.equal(f.jobs.restore!.needs, "live");
  assert.ok([f.jobs["merge-update"]!.needs].flat().includes("tests"), "no update is merged without the tests");
});

test("write rights are given to single jobs, never to a whole workflow", () => {
  for (const [file, f] of Object.entries(flows)) assert.deepEqual(f.permissions, { contents: "read" }, file);
  const caller = flows["pages.yml"]!.jobs.restore!.permissions!, called = flows["restore.yml"]!.jobs.publish!.permissions!;
  for (const [k, v] of Object.entries(called)) assert.equal(caller[k], v, `restore needs ${k}: ${v} from pages.yml`);
});

test("health helpers: the address, and the daily part covers the whole site in a week", () => {
  assert.equal(siteUrl("http://a.github.io/b"), "https://a.github.io/b/"); assert.equal(siteUrl("https://a.github.io/b/"), "https://a.github.io/b/"); assert.equal(siteUrl("http://127.0.0.1:80/b"), "http://127.0.0.1:80/b/");
  const all = Array.from({ length: 8541 }, (_, i) => i), seen = new Set<number>();
  for (let day = 20_000; day < 20_007; day++) for (const x of todaysSlice(all, 1300, day)) seen.add(x);
  assert.equal(seen.size, all.length); assert.deepEqual(todaysSlice([1, 2, 3], 5), [1, 2, 3]);
});

test("the main pages of the health checks are in the site", { skip: !fs.existsSync(path.join(ROOT, "dist/index.html")) }, () => {
  for (const [p, words] of CORE) assert.ok(fs.readFileSync(path.join(ROOT, "dist", p), "utf8").includes(words), p);
});
