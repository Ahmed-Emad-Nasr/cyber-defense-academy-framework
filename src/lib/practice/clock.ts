/**
 * One company clock. The 54 SentinelDesk shifts run on the Dark Souls calendar (12 Apr – Nov 2027), but
 * the CaseDesk cases were written over a wider span (Oct 2026 – Oct 2027), so many of them happened before
 * the company "existed". alignCases() moves every case onto the company calendar:
 *   - order is kept (the earliest case maps to the first company day, the latest to the last),
 *   - each case moves by whole weeks, so weekdays and times of day in the story stay true,
 *   - every date inside the case moves with it (ISO, 10/29/2026, 05 Nov 2026, Oct 16 08:00, epoch seconds),
 *     so the alert time, the raw log lines and the narrative agree.
 * The source data is not changed; the shift is applied when the practice data is generated.
 */
export const COMPANY_START = Date.parse("2027-04-12T00:00:00Z");
export const COMPANY_END = Date.parse("2027-11-27T00:00:00Z");
const DAY = 864e5, WEEK = 7 * DAY;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MONL = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const p2 = (n: number) => String(n).padStart(2, "0");
const mi = (m: string) => MON.findIndex(x => m.toLowerCase().startsWith(x.toLowerCase()));

/** Move every date in one string by `days` (a multiple of 7). `year` fills dates written without a year. */
export function shiftText(s: string, days: number, year = 2027): string {
  if (!days) return s;
  const mv = (y: number, m: number, d: number) => new Date(Date.UTC(y, m, d) + days * DAY);
  const MN = "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)([a-z]*)";
  const re = new RegExp(
    [
      "\\b(20\\d\\d)-(\\d\\d)-(\\d\\d)", // 1-3 ISO
      "\\b(20\\d\\d)/(\\d\\d)/(\\d\\d)\\b", // 4-6 yyyy/mm/dd
      "\\b(\\d{1,2})/(\\d{1,2})/(20\\d\\d)\\b", // 7-9 m/d/yyyy
      `\\b(\\d{1,2}) ${MN} (20\\d\\d)\\b`, // 10-13 05 Nov 2026
      `\\b${MN} (\\d{1,2}),? (20\\d\\d)\\b`, // 14-17 Nov 5, 2026
      `\\b${MN.replace("([a-z]*)", "()")} ( ?\\d{1,2}) (\\d\\d:\\d\\d)`, // 18-21 syslog Oct 16 08:00
      "\\b(1[78]\\d{8})\\b", // 22 epoch seconds (2023–2027)
    ].join("|"),
    "g",
  );
  return s.replace(re, (all, ...g: string[]) => {
    if (g[0]) { const d = mv(+g[0], +g[1] - 1, +g[2]); return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}`; }
    if (g[3]) { const d = mv(+g[3], +g[4] - 1, +g[5]); return `${d.getUTCFullYear()}/${p2(d.getUTCMonth() + 1)}/${p2(d.getUTCDate())}`; }
    if (g[6]) { if (+g[6] > 12) return all; const d = mv(+g[8], +g[6] - 1, +g[7]); return `${d.getUTCMonth() + 1}/${d.getUTCDate()}/${d.getUTCFullYear()}`; }
    if (g[9]) { const d = mv(+g[12], mi(g[10]), +g[9]); const long = !!g[11]; return `${g[9].length === 2 ? p2(d.getUTCDate()) : d.getUTCDate()} ${long ? MONL[d.getUTCMonth()] : MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; }
    if (g[13]) { const d = mv(+g[16], mi(g[13]), +g[15]); const long = !!g[14]; return `${long ? MONL[d.getUTCMonth()] : MON[d.getUTCMonth()]} ${d.getUTCDate()}${all.includes(",") ? "," : ""} ${d.getUTCFullYear()}`; }
    if (g[17]) { const d = mv(year, mi(g[17]), +g[19]); const day = String(d.getUTCDate()); return `${MON[d.getUTCMonth()]} ${g[19].startsWith(" ") || g[19].length === 1 ? day.padStart(2, " ") : p2(d.getUTCDate())} ${g[20]}`; }
    if (g[21]) return String(+g[21] + days * 86400);
    return all;
  });
}
function deep(x: any, f: (s: string) => string): any {
  if (typeof x === "string") return f(x);
  if (Array.isArray(x)) return x.map(v => deep(v, f));
  if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, deep(v, f)]));
  return x;
}
/** Whole-week shift that maps a case date into the company calendar */
export function weeksFor(t: number, min: number, max: number): number {
  const target = COMPANY_START + ((t - min) / Math.max(1, max - min)) * (COMPANY_END - COMPANY_START);
  return Math.round((target - t) / WEEK) * 7;
}
/** Align every case to the company calendar. `timeOf` reads a case's alert time (ms). */
export function alignCases<T>(cases: T[], timeOf: (c: T) => number | undefined): T[] {
  const ts = cases.map(timeOf).filter((x): x is number => typeof x === "number" && !isNaN(x));
  if (!ts.length) return cases;
  const min = Math.min(...ts), max = Math.max(...ts);
  if (min >= COMPANY_START && max <= COMPANY_END) return cases;
  return cases.map(c => { const t = timeOf(c); if (t === undefined || isNaN(t)) return c; const days = weeksFor(t, min, max); const year = new Date(t).getUTCFullYear(); return days ? deep(c, (s: string) => shiftText(s, days, year)) : c; });
}
