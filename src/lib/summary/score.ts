/**
 * Scores a learner-written case summary (prompt §5): completeness (what a good summary contains), accuracy against
 * the ground truth, and brevity. Accuracy needs the answer key, so the renderer only asks for it after the case is
 * closed / the scenario is finished; before that the score covers completeness and brevity only.
 */
import type { Summary } from "./build.ts";

export interface Truth { v: string; esc?: boolean; keys?: string[] }   // v: TP | FP | BTP | TPA | TPC | POL | GAP | DUP
export interface SummaryScore { total: number; max: number; completeness: number; accuracy: number | null; brevity: number; words: number; missing: string[]; notes: string[] }

const VERDICT_WORDS: Record<string, RegExp> = {
  TP: /\b(true positive|tp\b|malicious|compromis|confirmed attack)/i,
  TPA: /\b(attempt|blocked|failed|true positive|tp\b)/i,
  TPC: /\b(contained|stopped|blocked|true positive|tp\b)/i,
  BTP: /\b(benign|approved|authori[sz]ed|expected|legitimate)/i,
  FP: /\b(false positive|fp\b|benign|legitimate|not malicious|no threat)/i,
  POL: /\b(policy|violation|against policy|not an attack)/i,
  GAP: /\b(gap|indeterminate|missing (data|logs|evidence)|cannot (tell|determine)|visibility)/i,
  DUP: /\b(duplicate|merged|same incident)/i,
};
const MALICIOUS = new Set(["TP", "TPA", "TPC"]);

export function scoreSummary(text: string, s: Summary, truth?: Truth): SummaryScore {
  const t = text.toLowerCase();
  const words = text.trim() ? text.trim().split(/\s+/).length : 0;
  const has = (xs: string[]) => xs.some(x => x && t.includes(x.toLowerCase()));
  const names = (refs: [string, string, string][]) => refs.map(r => r[1]).flatMap(l => [l, l.split(" ")[0]]).filter(x => x.length >= 3);
  const checks: [string, boolean][] = [
    ["who (user, host or account)", has(names(s.who)) || /\b(user|host|account|workstation|server)\b/.test(t)],
    ["what (technique or what the rule detected)", has([s.what.cat, ...s.what.rule.split(/\s+/).filter(w => w.length > 5)]) || /\bT\d{4}\b/i.test(text)],
    ["when (time or window)", /\b\d{1,2}:\d{2}\b|\b\d{4}-\d{2}-\d{2}\b|\b(today|yesterday|morning|night|minutes?|hours?)\b/i.test(text)],
    ["where (asset, zone, cloud)", has(names(s.where)) || /\b(dmz|vpn|cloud|tenant|subnet|server|mailbox|site)\b/.test(t)],
    ["impact (data, accounts, service)", has(s.impact.services.map(x => x[1].split(" ")[0])) || /\b(impact|data|account|service|credential|exfil|no impact|contained)\b/.test(t)],
    ["verdict", Object.values(VERDICT_WORDS).some(re => re.test(text))],
    ["next action", /\b(isolate|reset|block|escalate|contain|notify|close|purge|disable|revoke|monitor|tune|quarantine|collect|ticket)\w*/i.test(text)],
  ];
  const missing = checks.filter(c => !c[1]).map(c => c[0]);
  const completeness = Math.round((50 * checks.filter(c => c[1]).length) / checks.length);
  const brevity = words === 0 ? 0 : words < 25 ? Math.round((15 * words) / 25) : words <= 120 ? 15 : words >= 220 ? 0 : Math.round(15 * (220 - words) / 100);
  const notes: string[] = [];
  if (words > 120) notes.push("Shorter is better: aim for 40–120 words a shift lead can read in 30 seconds.");
  if (words && words < 25) notes.push("Too short to stand alone: name who, what, when, where, the verdict and the next step.");
  let accuracy: number | null = null;
  if (truth) {
    accuracy = 0;
    const right = VERDICT_WORDS[truth.v]?.test(text) ?? false;
    const saysMal = /\b(true positive|malicious|compromis)/i.test(text), saysBenign = /\b(false positive|benign|legitimate)/i.test(text);
    const contradicts = MALICIOUS.has(truth.v) ? saysBenign && !saysMal : saysMal && !saysBenign;
    if (right && !contradicts) accuracy += 20; else notes.push(`The verdict in your summary does not match the case (${truth.v}).`);
    const keys = (truth.keys ?? []).filter(k => k && k.length >= 3);
    if (keys.length) { const hit = keys.filter(k => t.includes(k.toLowerCase())).length; accuracy += Math.round((10 * Math.min(hit, 3)) / Math.min(keys.length, 3)); if (!hit) notes.push(`Name the key evidence, e.g. ${keys.slice(0, 2).join(", ")}.`); }
    else accuracy += 10;
    if (truth.esc !== undefined) { const saysEsc = /\bescalat/i.test(text) && !/\b(no|not|don't|do not) escalat/i.test(text); if (saysEsc === truth.esc) accuracy += 5; else notes.push(truth.esc ? "This one needed escalation." : "This one did not need escalation."); }
    else accuracy += 5;
  }
  const max = truth ? 100 : 65;
  return { total: completeness + brevity + (accuracy ?? 0), max, completeness, accuracy, brevity, words, missing, notes };
}
