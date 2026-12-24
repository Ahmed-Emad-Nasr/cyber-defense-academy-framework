/**
 * Phase 11 — one question bank for the whole platform. Normalises every existing practice item (module sessions and
 * the CaseDesk study set), adds the original SEC504-style set, and generates alert-classification questions from the
 * unified SentinelDesk queue (each answer comes from the alert's own verdict and explanation). Every item gets a stable
 * ID, domains, level, difficulty, format and a review status.
 */
import { MODULE_IDS } from "../modules.ts";
export const DOMAINS: [string, string, RegExp][] = [
  ["grc", "Risk, GRC & privacy", /\b(grc|risk|governance|compliance|policy|policies|audit|iso ?27|nist csf|privacy|gdpr|pdpl|vendor|third[- ]party|control assessment|bcp|business continuity)\b/i],
  ["asset", "Asset & data security", /\b(data classification|dlp|data loss|asset inventory|retention|encryption at rest|insider)\b/i],
  ["arch", "Architecture & cryptography", /\b(crypt|cipher|aes|rsa|tls|pki|certificate|hash(ing)?|zero trust|architecture|segmentation|sase)\b/i],
  ["net", "Network security & detection", /\b(network|tcp|udp|osi|dns|dhcp|firewall|ids|ips|ndr|packet|pcap|wireshark|zeek|suricata|snort|vlan|port|proxy|nat)\b/i],
  ["iam", "Identity & access (incl. AD)", /\b(active directory|kerberos|ntlm|ldap|identity|iam|mfa|sso|oauth|saml|entra|azure ad|password|privilege|domain controller|gpo|ad cs|kerberoast)\b/i],
  ["vuln", "Vulnerability & assessment", /\b(vulnerab|cve|cvss|patch|scan(ner|ning)?|pentest|penetration|kev|exploitab)\b/i],
  ["secops", "Security operations & SIEM", /\b(siem|splunk|qradar|elastic|kql|spl|sigma|soc\b|alert|triage|log|correlation|detection|use case|dashboard|sentinel|soar)\b/i],
  ["ir", "Incident response & handling", /\b(incident|containment|eradication|recovery|playbook|ir\b|escalat|lessons learned|handling)\b/i],
  ["dfir", "Digital forensics", /\b(forensic|memory|volatility|disk image|timeline|artefact|artifact|prefetch|registry|evtx|mft|chain of custody)\b/i],
  ["malware", "Malware analysis", /\b(malware|ransomware|trojan|sandbox|yara|static analysis|dynamic analysis|pe file|obfuscat|loader|stealer|backdoor)\b/i],
  ["cti", "Threat intel & hunting", /\b(threat intel|cti|ioc|indicator|hunt(ing)?|mitre|att&ck|ttp|actor|campaign|stix|misp|diamond model|kill chain)\b/i],
  ["appsec", "Application & web security", /\b(web|http|sql injection|sqli|xss|csrf|owasp|api|waf|deserial|ssrf|file upload)\b/i],
  ["cloud", "Cloud & container security", /\b(cloud|aws|azure|gcp|s3|iam role|cloudtrail|kubernetes|k8s|container|docker|saas|m365|office 365)\b/i],
  ["offense", "Attack techniques & their detection", /\b(attack|exploit|lateral movement|persistence|privilege escalation|recon|reconnaissance|brute force|spray|phish|evasion|c2|command and control|post-exploitation|pass-the-hash)\b/i],
  ["ot", "OT, IoT & special systems", /\b(ot\b|ics|scada|plc|iot|modbus|operational technology)\b/i],
];
export const LEVELS = ["Fresher", "L1", "L2", "L3"] as const;
const MODLVL: Record<number, number> = { 1: 0, 2: 0, 3: 1, 4: 2, 5: 2, 6: 1, 7: 1, 8: 1, 9: 3, 10: 2, 11: 2, 12: 2, 14: 2, 15: 2 };

export interface QItem { id: string; src: string; fmt: "mc" | "multi" | "order" | "written" | "card"; dom: string[]; lvl: number; diff: "easy" | "medium" | "hard"; q: string; o?: string[]; a?: number | number[]; w?: string; ar?: string; wn?: Record<string, string>; m?: string; refs?: string[]; rel?: string; status: string; topic: string }

const hash = (s: string) => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0).toString(36); };
export function domainsOf(text: string, fallback = "secops") {
  const d = DOMAINS.filter(([, , re]) => re.test(text)).map(x => x[0]);
  return (d.length ? d : [fallback]).slice(0, 3);
}

export function buildBank(data: Record<string, any>, alerts: any[] = []): QItem[] {
  const out: QItem[] = [];
  for (const m of MODULE_IDS) {
    const mod = data[`practice/m${m}.json`]; if (!mod) continue;
    for (const s of mod.sessions) for (const set of s.sets) (set.items ?? []).forEach((it: any, i: number) => {
      if (!["mc", "cb", "dd", "para", "card"].includes(it.t) || !it.q) return;
      const topic = `${mod.name} · ${s.name}`;
      const fmt = it.t === "cb" ? "multi" : it.t === "para" ? "written" : it.t === "card" ? "card" : "mc";
      const ans = it.t === "cb" ? (it.a ?? []) : it.a;
      if ((fmt === "mc" && (typeof ans !== "number" || !it.o?.[ans])) || (fmt === "multi" && !Array.isArray(it.a))) return;
      out.push({ id: `q-${hash(set.id + "#" + i)}`, src: `m${m}`, fmt, dom: domainsOf(`${s.name} ${set.title ?? ""} ${it.q}`, m === 12 ? "grc" : "secops"), lvl: MODLVL[m] ?? 1,
        diff: set.kind === "terms" ? "easy" : set.kind === "case" || fmt === "written" ? "hard" : "medium", q: it.q, o: it.o, a: ans, w: it.w, wn: it.wn, m: it.m ?? it.h, status: "reviewed", topic });
    });
  }
  for (const [i, x] of (data["questions/casedesk-study.json"] ?? []).entries()) out.push({ id: `q-cds-${String(i + 1).padStart(3, "0")}`, src: "casedesk-study", fmt: "written", dom: domainsOf(`${x.topic} ${x.q}`), lvl: 1, diff: "medium", q: x.q, m: x.a, status: "reviewed", topic: `CaseDesk study · ${x.topic}` });
  for (const x of data["questions/gap-fill.json"] ?? []) out.push({ id: x.id, src: "gap-fill", fmt: "mc", dom: x.dom, lvl: LEVELS.indexOf(x.lvl), diff: x.diff, q: x.q, o: x.o, a: x.a, w: x.w, ar: x.ar, wn: x.wn, refs: x.refs, status: x.status, topic: `Coverage gap fill · ${x.dom.join(", ")}` });
  for (const x of data["questions/sec504-style.json"] ?? []) out.push({ id: x.id, src: "sec504-style", fmt: x.fmt === "order" ? "order" : "mc", dom: ["offense", ...(x.dom.includes("ad-cloud") ? ["iam"] : x.dom.includes("incident-handling") ? ["ir"] : [])], lvl: LEVELS.indexOf(x.lvl), diff: x.diff, q: x.q, o: x.o, a: x.a, w: x.w, ar: x.ar, wn: x.wn, refs: x.refs, status: x.status, topic: `Attack techniques & detection · ${x.dom.join(", ")}` });
  /* generated from the unified alert queue: classify the alert from its own fields */
  const VERD = ["True positive", "True positive — attempt that failed", "True positive — already contained", "Benign true positive (expected or authorised)", "Policy violation", "False positive", "Duplicate of another alert", "Detection gap (missed by the controls)"];
  const CODE: Record<string, number> = { TP: 0, TPA: 1, TPC: 2, BTP: 3, POL: 4, FP: 5, DUP: 6, GAP: 7 };
  for (const a of alerts) {
    const fields = a.f.filter((f: string[]) => !/datasource|timestamp/i.test(f[0])).slice(0, 7).map((f: string[]) => `${f[0]}: ${f[1]}`).join(" · ");
    const stem = `Alert “${a.rule}” (${a.sev.toLowerCase()}, ${a.type}). ${a.l1 ? a.l1 + " " : ""}Key fields — ${fields}. How should it be classified?`;
    const lvl = Math.max(0, LEVELS.indexOf(a.diff === "Easy" ? "L1" : a.diff === "Medium" ? "L2" : a.diff === "Hard" ? "L3" : a.diff));
    if (a.truth.vc && a.truth.vc in CODE) out.push({ id: `q-al-${hash(a.k)}`, src: "alerts", fmt: "mc", dom: domainsOf(`${a.type} ${a.rule}`), lvl, diff: "hard", q: stem, o: VERD, a: CODE[a.truth.vc], w: a.truth.why, ar: a.truth.ar, status: "generated", topic: `Alert triage · ${a.type}`, rel: `practice.html#case/${encodeURIComponent(a.k)}` });
    else out.push({ id: `q-al-${hash(a.k)}`, src: "alerts", fmt: "mc", dom: domainsOf(`${a.type} ${a.rule}`), lvl, diff: "hard", q: stem, o: ["True positive — escalate to Tier 2", "True positive — close at Tier 1 (contained or failed)", "False positive or benign — close"], a: a.truth.v === "FP" ? 2 : a.truth.esc ? 0 : 1, w: a.truth.why, ar: a.truth.ar, status: "generated", topic: `Alert triage · ${a.type}`, rel: `practice.html#case/${encodeURIComponent(a.k)}` });
  }
  return out;
}

/** quality report: duplicates, missing explanations, broken answers */
export function bankQuality(bank: QItem[]) {
  const seen = new Map<string, string>(); const dup: string[] = []; const noExpl: string[] = []; const broken: string[] = []; const dupOpt: string[] = []; const ids = new Set<string>(); const dupId: string[] = [];
  for (const q of bank) {
    if (ids.has(q.id)) dupId.push(q.id); ids.add(q.id);
    const key = q.q.toLowerCase().replace(/\W+/g, " ").trim() + "|" + (q.o ?? []).join("|").toLowerCase();
    if (seen.has(key)) dup.push(q.id); else seen.set(key, q.id);
    if (q.fmt !== "card" && q.fmt !== "written" && !q.w) noExpl.push(q.id);
    if ((q.fmt === "written" || q.fmt === "card") && !q.m) noExpl.push(q.id);
    if (q.fmt === "mc" && (typeof q.a !== "number" || !q.o || q.a < 0 || q.a >= q.o.length || q.o.length < 2)) broken.push(q.id);
    if (q.o && new Set(q.o.map(x => x.trim().toLowerCase())).size !== q.o.length) dupOpt.push(q.id);
  }
  return { total: bank.length, duplicates: dup, missingExplanation: noExpl, broken, duplicateOptions: dupOpt, duplicateIds: dupId };
}
