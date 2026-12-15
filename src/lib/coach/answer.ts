/**
 * Offline coach answers: intent rules (event ID, ATT&CK, CVE, port, SPL↔KQL, glossary) and BM25 retrieval over the
 * coach knowledge base (glossary, event IDs, query syntax, 121 model answers, Query Lab lessons, ATT&CK names, CVEs,
 * port table). Arabic questions are normalised and answered with the Arabic text where the KB has it. Pure.
 */
import { getHints, topicOf } from "./hints.ts";
import { PORTS, explain, type ExplainKB } from "./explain.ts";

export interface Doc { id: string; t: string; x: string; ar?: string; src: string; href?: string; kw?: string }
export interface CoachKB { docs: Doc[]; events: Record<string, [string, string]>; attack: Record<string, string>; cves: Record<string, string>; syntax: [string, string, string][] }
export interface Answer { title: string; text: string; ar?: string; src?: string; href?: string; more?: { title: string; href?: string; src: string }[]; kind: "rule" | "kb" | "page" | "hint" | "fallback" }

const STOP = new Set("a an the is are was were be to of in on at for and or what which who whom how why when where do does did can could should would i me my you your it this that these those with from by as about into than then there their its not no yes please explain tell show give mean means meaning define definition difference between vs versus ما هو هي ايه إيه يعني ازاي إزاي ليه امتى فين هل من على في عن الى إلى او أو و يا ده دي دا مع".split(" "));
export function normAr(s: string) { return s.replace(/[ً-ْـ]/g, "").replace(/[أإآ]/g, "ا").replace(/ة/g, "ه").replace(/ى/g, "ي"); }
/* Egyptian / Arabic words learners type for English platform terms */
const SYN: Record<string, string> = { "باك": "backup", "باكاب": "backup", "احتياطيه": "backup", "امسح": "delete", "مسح": "delete", "امسحه": "delete", "داتا": "data", "بيانات": "data", "تقدم": "progress", "تقدمي": "progress", "سيم": "siem", "انسيدنت": "incident", "الرت": "alert", "تنبيه": "alert", "تيكت": "ticket", "ريبورت": "report", "تقرير": "report", "هاندوفر": "handover", "تسليم": "handover", "تصعيد": "escalate", "اصعد": "escalate", "فلاش": "flashcards", "بورت": "port", "كويري": "query", "استعلام": "query", "هانت": "hunt", "صيد": "hunt", "كلاس": "class", "نتايج": "results", "نتائج": "results", "ابدا": "start", "تاني": "over", "شيفت": "shift", "نقط": "points", "دقه": "accuracy" };
export function tokens(s: string): string[] {
  return normAr(String(s).toLowerCase()).split(/[^a-z0-9؀-ۿ.]+/).map(t => t.replace(/^\.+|\.+$/g, "")).filter(t => t && !STOP.has(t))
    .map(t => /^[؀-ۿ]/.test(t) ? t.replace(/^(وال|بال|فال|كال|ال)/, "") : t.length > 4 ? t.replace(/(ings?|edly|ed|es|s)$/, "") : t).map(t => SYN[t] ?? t).filter(t => t.length > 1);
}

export class Index {
  private df = new Map<string, number>(); private tf: Map<string, number>[] = []; private len: number[] = []; private avg = 1;
  docs: Doc[];
  constructor(docs: Doc[]) {
    this.docs = docs;
    for (const d of docs) { const m = new Map<string, number>(); const tt = tokens(d.t), tx = tokens(`${d.x} ${d.kw ?? ""} ${d.ar ?? ""}`);
      for (const t of tt) m.set(t, (m.get(t) ?? 0) + 3); for (const t of tx) m.set(t, (m.get(t) ?? 0) + 1);
      for (const t of m.keys()) this.df.set(t, (this.df.get(t) ?? 0) + 1); this.tf.push(m); this.len.push(tt.length * 3 + tx.length); }
    this.avg = this.len.reduce((a, b) => a + b, 0) / Math.max(1, this.len.length);
  }
  search(q: string, n = 5): { d: Doc; s: number }[] {
    const qt = [...new Set(tokens(q))]; if (!qt.length) return [];
    const N = this.docs.length, out: { d: Doc; s: number }[] = [];
    this.tf.forEach((m, i) => { let s = 0, hit = 0; for (const t of qt) { const f = m.get(t); if (!f) continue; hit++; const idf = Math.log(1 + (N - this.df.get(t)! + 0.5) / (this.df.get(t)! + 0.5)); s += idf * ((f * 2.2) / (f + 1.2 * (0.25 + 0.75 * (this.len[i] / this.avg)))); }
      if (s > 0) out.push({ d: this.docs[i], s: s * (0.6 + 0.4 * (hit / qt.length)) }); });
    return out.sort((a, b) => b.s - a.s).slice(0, n);
  }
}

/* legacy helper kept for the page-text fallback */
export function pageMatches(question: string, pageText: string): string[] {
  const stop = new Set(["what", "when", "where", "which", "with", "from", "that", "this", "should", "would", "could", "كيف", "ماذا", "ماهو", "ماهي", "هل", "من", "على", "في", "عن", "الى"]);
  let terms: string[] = Array.from(String(question || "").toLowerCase().match(/[a-z0-9\u0600-\u06FF._-]{3,}/g) || []);
  terms = Array.from(new Set(terms.filter(t => !stop.has(t)))); if (!terms.length) return [];
  return String(pageText || "").split(/\n+/).map((line, index) => { line = line.trim(); const lower = line.toLowerCase(); return { line, index, score: terms.filter(t => lower.includes(t)).length }; })
    .filter(x => x.score > 0 && x.line.length >= 25 && x.line.length <= 280).sort((a, b) => b.score - a.score || a.index - b.index).slice(0, 2).map(x => x.line);
}

const FALLBACK = "I am a limited offline assistant. I can explain event IDs, ATT&CK techniques, ports, query syntax and SOC terms, answer interview-style questions from the knowledge base, and guide the current activity. Try a term, an event ID, or paste an artifact in Explain.";

export function answer(question: string, context = "", pageText = "", kb?: CoachKB | null, idx?: Index | null): Answer {
  const q = String(question || "").trim(), ql = q.toLowerCase();
  if (!q) return { kind: "fallback", title: "Ask me something", text: FALLBACK };
  /* staged help requests */
  if (/^(hint|help|stuck|i'?m stuck|تلميح|ساعدني|واقف|مش فاهم)\b/.test(ql)) return { kind: "hint", title: "Hint", text: getHints(context)[0] };
  if (/score|grade|درج|تقييم/.test(ql) && !kb) return { kind: "rule", title: "About the score", text: "The score is an estimate based on visible criteria. Time is reported separately and does not reduce your score." };
  if (kb) {
    /* event ID */
    const ev = ql.match(/\b(?:event\s*(?:id)?\s*|eid\s*|id\s*)?(\d{3,5})\b/);
    if (ev && kb.events[ev[1]] && /event|eid|id|ايفنت|حدث|\b\d{4}\b/.test(ql)) { const e = kb.events[ev[1]]; return { kind: "rule", title: `Event ${ev[1]} — ${e[0]}`, text: e[1] || "Windows / Sysmon event.", src: "Event ID reference", href: "practice.html#cards/events" }; }
    /* ATT&CK technique */
    const tq = q.match(/\bT\d{4}(?:\.\d{3})?\b/i);
    if (tq) { const id = tq[0].toUpperCase(); const name = kb.attack[id]; if (name) { const parent = id.includes(".") ? kb.attack[id.split(".")[0]] : ""; return { kind: "rule", title: `${id} — ${name}`, text: `${parent ? `Sub-technique of ${id.split(".")[0]} (${parent}). ` : ""}In this platform, practise it in the alerts and Query Lab challenges mapped to ${id}; detections for it are in the ADS Library.`, src: "MITRE ATT&CK v20.1", href: "practice.html#ads" }; } }
    /* CVE */
    const cq = q.match(/\bCVE-\d{4}-\d{4,7}\b/i);
    if (cq && kb.cves[cq[0].toUpperCase()]) return { kind: "rule", title: cq[0].toUpperCase(), text: kb.cves[cq[0].toUpperCase()] + ". Check the Asset Inventory to see whether the company runs an affected version.", src: "CVE reference", href: "practice.html#assets" };
    /* port */
    const pq = ql.match(/\bport\s*(\d{2,5})\b|\b(\d{2,5})\s*\/?\s*(?:tcp|udp)\b|بورت\s*(\d{2,5})/);
    if (pq) { const n = +(pq[1] ?? pq[2] ?? pq[3]); const p = PORTS[n]; if (p) return { kind: "rule", title: `Port ${n} — ${p[0]}`, text: p[1], src: "Port reference" }; }
    /* SPL ↔ KQL */
    if (/\b(spl|kql|splunk|sentinel|kusto)\b/.test(ql) && kb.syntax.length) {
      const hits = new Index(kb.syntax.map((s, i) => ({ id: "syn" + i, t: s[0], x: `${s[1]} ${s[2]}`, src: "SPL ↔ KQL" }))).search(q, 3);
      if (hits.length) return { kind: "rule", title: "SPL ↔ KQL", text: hits.map(h => { const s = kb.syntax[+h.d.id.slice(3)]; return `${s[0]}\n  SPL: ${s[1]}\n  KQL: ${s[2]}`; }).join("\n\n"), src: "Query syntax cards", href: "practice.html#cards/syntax" };
    }
    /* an artifact pasted into Ask: explain it */
    if (/(?:\d{1,3}\.){3}\d{1,3}|\b[a-f0-9]{32,64}\b|https?:\/\/|0xc0000|spf=|dmarc=/i.test(q)) {
      const f = explain(q, kb as unknown as ExplainKB).slice(0, 4);
      if (f.length) return { kind: "rule", title: "What I see in that", text: f.map(x => `• ${x.title} (${x.value})\n  ${x.detail}`).join("\n"), src: "Explain" };
    }
    /* retrieval */
    const index = idx ?? new Index(kb.docs);
    const hits = index.search(q, 5);
    if (hits.length && hits[0].s >= 2.2) {
      const top = hits[0].d;
      return { kind: "kb", title: top.t, text: top.x, ar: top.ar, src: top.src, href: top.href, more: hits.slice(1, 4).filter(h => h.s >= hits[0].s * 0.45).map(h => ({ title: h.d.t, href: h.d.href, src: h.d.src })) };
    }
  }
  /* legacy topic routing (also used when the KB is not loaded) */
  if (/report|handoff|handover|تقرير|تسليم/.test(ql)) return { kind: "hint", title: "Reports", text: getHints("report")[0] };
  if (/query|spl|kql|sigma|yara|استعلام/.test(ql)) return { kind: "hint", title: "Queries", text: getHints("query")[0] };
  if (/asset|vuln|cvss|risk|أصل|ثغرة|مخاطر/.test(ql)) return { kind: "hint", title: "Assets and risk", text: getHints("asset risk")[0] };
  if (/pcap|packet|dns|proxy|ids|ips|شبك|حزم/.test(ql)) return { kind: "hint", title: "Network", text: getHints("network")[0] };
  if (/case|alert|incident|soc|triage|dfir|forensic|تحقيق|حادث|تنبيه|أدلة/.test(ql)) return { kind: "hint", title: "Investigations", text: getHints("case")[0] };
  const m = pageMatches(q, pageText);
  if (m.length) return { kind: "page", title: "On this page", text: "Relevant text on this page:\n• " + m.join("\n• ") };
  void topicOf;
  return { kind: "fallback", title: "Not sure", text: FALLBACK };
}
/** legacy API: plain text */
export const answerQuestion = (question: string, context?: string, pageText?: string) => answer(question, context, pageText).text;
