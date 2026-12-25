/**
 * npm run health:archive — a dated public copy of the main pages on the Wayback Machine (web.archive.org, free, no account), every Monday.
 * It stays readable whatever happens to GitHub Pages, and it shows who published what and when (useful with docs/takedown.md).
 * The Archive is slow and sometimes busy: a page that it cannot save is only a warning.
 */
import { siteUrl, sleep, summary, why } from "./lib.ts";

const SITE = siteUrl(), PAGES = ["", "cases.html", "challenges.html", "sims/m7.html", "path.html", "commands.html", "glossary.html", "detections.html", "support.html"];
let saved = 0;
for (const p of PAGES) {
  try {
    const r = await fetch("https://web.archive.org/save/" + SITE + p, { headers: { "user-agent": "cyber-defense-academy weekly archive (GitHub Actions)" }, signal: AbortSignal.timeout(120_000) });
    if (r.ok) saved++; else console.log(`::warning::archive: ${SITE}${p} answered HTTP ${r.status}`);
  } catch (e) { console.log(`::warning::archive: ${SITE}${p}: ${why(e)}`); }
  await sleep(10_000); // the Archive limits how fast one visitor may ask
}
const text = `${saved} of ${PAGES.length} pages saved: https://web.archive.org/web/*/${SITE}`;
console.log(text); summary(`### Dated copy on the Wayback Machine\n\n- ${text}\n`);
