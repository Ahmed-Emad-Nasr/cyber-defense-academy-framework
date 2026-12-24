/** Full cases: the "Operation …" groups of CaseDesk, one page per intrusion, from the first alert to the report. */
import fs from "node:fs";
import path from "node:path";
import { alignCases } from "../practice/clock.ts";
const read = (rel: string) => JSON.parse(fs.readFileSync(path.join(process.cwd(), "data", rel), "utf8"));
const LEVEL = ["Fresher", "L1", "L2", "L3"];
export const VERDICT: Record<string, [string, string]> = { TP: ["True positive", "bad"], TPA: ["True positive, partly stopped", "bad"], TPC: ["True positive, contained", "ok"], FP: ["False positive", "ok"], BTP: ["Benign, authorised", "ok"], DUP: ["Duplicate", "ok"], POL: ["Policy violation", "warn"], GAP: ["Visibility gap", "warn"] };
/** what each full case teaches, in one line */
const BRIEF: Record<string, string> = {
  "night-tide": "One intruder, eight alerts in different tools. Find out that they belong together, then stop the encryption.",
  "glass-harbor": "Eight alerts of one intrusion, from the first sign to the closure. Practise the handover between the levels.",
  "desert-courier": "A hunt, not an alert: a warning from a partner leads you through six questions to an intruder.",
  "delta-freight": "A freight company, six alerts, one night. From the web server to the domain and to the lost data.",
  "copper-gate": "A document opens the door, an old service password opens the domain. Includes the full recovery with krbtgt.",
  "paper-key": "Nobody stole a password. The certificate server gave the key away. One of the alerts is a false alarm.",
  "silent-print": "A forgotten print server, a setting from 2014, and a domain controller that lived for 90 seconds.",
  "two-forests": "A company that was bought, a trust without a filter, and the way from the local domain up to the cloud.",
  "loud-policy": "Friday night: 25 minutes to stop a group policy that would start malware on every computer.",
};
export interface CaseFile { slug: string; name: string; ad: boolean; level: string; brief: string; steps: any[]; techniques: [string, string][] }
let memo: { all: any[]; files: CaseFile[] } | null = null;
export function caseData() {
  if (memo) return memo;
  const raw = read("cases/_order.json").files.flatMap((f: any) => read(`cases/${f.file}.json`));
  const all: any[] = alignCases(raw, (c: any) => { const x = c.alert.find((a: any[]) => a[0].toUpperCase() === "TIME")?.[1]; const m = x && String(x).match(/(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d(?::\d\d)?)/); return m ? Date.parse(`${m[1]}T${m[2].length === 5 ? m[2] + ":00" : m[2]}Z`) : undefined; });
  const by = new Map<string, any[]>();
  for (const c of all) if (c.cat.startsWith("Operation ")) by.set(c.cat, [...(by.get(c.cat) ?? []), c]);
  const files = [...by].map(([cat, steps]) => {
    const name = cat.replace(/^Operation /, "").replace(/ \(.*/, ""), slug = name.toLowerCase().replace(/\W+/g, "-");
    const tech = new Map<string, string>(); for (const s of steps) for (const m of s.mitre ?? []) { const p = m.match(/^(T\d{4}(?:\.\d{3})?)\s+(.*)$/); if (p && !tech.has(p[1])) tech.set(p[1], p[2]); }
    return { slug, name, ad: /\(AD:/.test(cat), level: `${LEVEL[Math.min(...steps.map((s: any) => s.tier))]} to ${LEVEL[Math.max(...steps.map((s: any) => s.tier))]}`, brief: BRIEF[slug] ?? steps[0].lead, steps, techniques: [...tech] } as CaseFile;
  }).sort((a, b) => Number(b.ad) - Number(a.ad));
  return (memo = { all, files });
}
export const levelOf = (c: any) => LEVEL[c.tier ?? 0];
export const deskLink = (id: string) => `practice.html#case/CD%23${id}`;
export const stepTitle = (t: string) => t.replace(/^[^:]*\d+\/\d+:?\s*/, "").replace(/^[a-z](?![a-z]*_)/, m => m.toUpperCase());
