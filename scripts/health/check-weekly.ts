/**
 * npm run health:weekly — the things around the site, once a week:
 *   · the links that lead out of the site (support, YouTube, LinkedIn, the portfolio) still open
 *   · the offline package can be downloaded from the latest release
 *   · a security update that is ready and safe to take is not left waiting
 */
import { execFileSync } from "node:child_process";
import { DEFAULT_SITE, finish, get, plural, pool, ROOT, siteUrl, why } from "./lib.ts";

const SITE = siteUrl(), REPO = process.env.GITHUB_REPOSITORY || "Ahmed-Emad-Nasr/cyber-defense-academy-framework";
const problems: string[] = [], checked: string[] = [], notes: string[] = [];

/* 1. links out: read from the live pages that have them. Training pages show made-up addresses as text, never as links. */
const PAGES = ["", "support.html", "offline.html", "company.html", "casefile/copper-gate.html"], out = new Map<string, string>();
await pool(PAGES, 3, async p => { try { const r = await get(SITE + p); if (r.ok) for (const m of (await r.text()).matchAll(/href="(https?:\/\/[^"]+)"/g)) { const u = m[1]!.replace(/&amp;/g, "&"); if (!u.startsWith(SITE) && !u.startsWith(DEFAULT_SITE)) out.set(u, p || "index.html"); } } catch { /* the live check reports it */ } });
const NO_BOTS = /linkedin\.com|wa\.me|(^|\.)x\.com|tiktok\.com|instagram\.com|facebook\.com/; // they refuse every program, so an answer says nothing
let skipped = 0;
await pool([...out], 4, async ([u, on]) => {
  const host = new URL(u).host; if (NO_BOTS.test(host)) { skipped++; return; }
  try { const r = await get(u); await r.body?.cancel(); if (r.status === 404 || r.status === 410) problems.push(`the link ${u} on \`${on}\` leads nowhere (HTTP ${r.status})`); else if (r.status >= 500) notes.push(`${host} had a problem of its own (HTTP ${r.status})`); }
  catch (e) { (why(e) === "ENOTFOUND" ? problems : notes).push(`the link ${u} on \`${on}\` does not open (${why(e)})`); } // a slow answer or a country block is only a note
});
checked.push(`${plural(out.size - skipped, "outside link")} tried${skipped ? `, ${skipped} not tried (those sites refuse programs)` : ""}`);

/* 2. the offline package */
const zip = `https://github.com/${REPO}/releases/latest/download/cyber-defense-academy-offline.zip`;
try { const r = await get(zip, { method: "HEAD" }), mb = Number(r.headers.get("content-length") ?? 0) / 1e6; if (!r.ok) problems.push(`the offline package cannot be downloaded (HTTP ${r.status}): ${zip}`); else if (mb && mb < 20) problems.push(`the offline package is only ${mb.toFixed(0)} MB, so it is not complete`); else checked.push(`the offline package can be downloaded (${mb.toFixed(0)} MB)`); } catch (e) { problems.push(`the offline package cannot be downloaded (${why(e)})`); }

/* 3. security updates. The tools only build the site and nothing of them reaches a visitor, so a weakness without a ready fix is not worth a mail. */
try {
  let text = ""; try { text = execFileSync("npm", ["audit", "--json"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64e6, stdio: ["ignore", "pipe", "ignore"], shell: process.platform === "win32" }); } catch (e: any) { text = String(e.stdout ?? ""); } // npm audit ends with an error code when it finds anything
  const all = Object.values(JSON.parse(text).vulnerabilities as Record<string, { name: string; severity: string; fixAvailable: boolean | { isSemVerMajor: boolean } }>);
  const ready = all.filter(v => /high|critical/.test(v.severity) && (v.fixAvailable === true || (typeof v.fixAvailable === "object" && !v.fixAvailable.isSemVerMajor)));
  for (const v of ready) problems.push(`the build tool \`${v.name}\` has a ${v.severity} weakness and a safe update is ready: run \`npm audit fix\`, or merge the Dependabot update`);
  checked.push(`build tools: ${all.length ? `${plural(all.length, "known weakness", "known weaknesses")}, ${ready.length} with a safe update ready (none of them is in the published site)` : "no known weaknesses"}`);
} catch { notes.push("npm audit gave no answer this week"); }

finish("Around the site", checked, problems, notes);
