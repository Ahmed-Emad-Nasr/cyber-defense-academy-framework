/**
 * Proof of authorship: SHA-256 of every content and source file, with the date, in AUTHORSHIP.sha256.
 * Commit it with a release. The hash proves that this exact file existed at the time of the commit.
 *   node scripts/authorship.ts          write the list
 *   node scripts/authorship.ts --check  exit 1 when a listed file has changed
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
const ROOT = path.resolve(import.meta.dirname, "..");
const DIRS = ["data", "legacy", "src", "scripts", "docs"], OUT = path.join(ROOT, "AUTHORSHIP.sha256");
const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
const TEXT = /\.(ts|tsx|js|cjs|json|yml|yaml|md|html|css|csv|log|jsonl|astro|svg|txt)$/i;
/* text is hashed with LF line ends, so Windows and Linux checkouts give the same value */
const sha = (f: string) => { const b = fs.readFileSync(f); return crypto.createHash("sha256").update(TEXT.test(f) ? b.toString("utf8").replace(/\r\n/g, "\n") : b).digest("hex"); };
const files = [...DIRS.flatMap(d => walk(path.join(ROOT, d))), path.join(ROOT, "LICENSE")].map(f => [path.relative(ROOT, f).split(path.sep).join("/"), f] as const).sort((a, b) => (a[0] < b[0] ? -1 : 1));
if (process.argv.includes("--check")) {
  const old = new Map(fs.readFileSync(OUT, "utf8").split(/\r?\n/).filter(l => /^[0-9a-f]{64} /.test(l)).map(l => [l.slice(66), l.slice(0, 64)]));
  const bad = files.filter(([n, f]) => old.has(n) && old.get(n) !== sha(f)).map(x => x[0]);
  console.log(bad.length ? `authorship: ${bad.length} file(s) changed since the list was written` : `authorship: ${old.size} files match`); process.exit(bad.length ? 1 : 0);
}
fs.writeFileSync(OUT, `# Cyber Defense Academy Framework\n# (c) 2026 Ahmed Emad Eldeen Nasr. All rights reserved.\n# SHA-256 of ${files.length} files, written ${new Date().toISOString()}\n` + files.map(([n, f]) => `${sha(f)}  ${n}`).join("\n") + "\n");
console.log(`authorship: ${files.length} files written to AUTHORSHIP.sha256`);
