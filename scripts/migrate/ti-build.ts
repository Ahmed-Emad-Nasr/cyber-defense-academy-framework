/**
 * Phase 6 — TIP at scale (prompt §7). Builds the threat-intelligence platform's data from the existing content,
 * deterministically (same input → byte-identical output):
 *
 *   data/ti/indicators.json   observed indicators (IDs kept): verdict from the lab TIP, else the alert/case evidence;
 *                              plus TIP fields (confidence, TLP, first/last seen, expiry, feeds, campaign, sightings)
 *   data/ti/intel.json        intelligence that has NOT (yet) been seen in the company: per campaign IPv4/IPv6,
 *                              domains, URLs, emails, MD5/SHA-1/SHA-256/ssdeep, file names, registry keys, mutexes,
 *                              JA3/JA3S, user agents, CVEs, YARA and Sigma references
 *   data/ti/objects.json      actors, intrusion sets, campaigns, malware, tools, infrastructure, reports, relationships
 *   data/ti/enrichment.json   ASN/geo, WHOIS-style registration, passive DNS, certificates (all fictional)
 *   data/ti/feeds.json        feeds with reliability, ingestion batches and the allow-list
 *
 * All values are fictional: RFC 5737 IPv4, RFC 3849 IPv6 (2001:db8::/32), RFC 5398 documentation ASNs, .example
 * domains, synthetic hashes. ATT&CK IDs must be active in the vendored v20.1 (the script throws otherwise); CVEs must
 * be in the CVE catalogue. Sightings are computed from real log rows (simulator estates and the query-lab estate).
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { decodeRow } from "../../src/lib/logs/rows.ts";
import { classify } from "../../src/lib/ti/classify.ts";

const ROOT = path.resolve(import.meta.dirname, "../..");
const J = (p: string) => JSON.parse(fs.readFileSync(path.join(ROOT, "data", p), "utf8"));
const W = (p: string, v: unknown) => fs.writeFileSync(path.join(ROOT, "data", p), JSON.stringify(v, null, 1) + "\n");
const h = (s: string, alg = "sha256") => crypto.createHash(alg).update(s).digest("hex");
const rnd = (seed: string) => { let x = parseInt(h(seed).slice(0, 8), 16); return () => ((x = (x * 1103515245 + 12345) >>> 0) / 4294967296); };
const pick = <T,>(r: () => number, a: T[]) => a[Math.floor(r() * a.length)];
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const DAY = 864e5;

const ATT = J("attack/attack.json");
const TECH: Record<string, { name: string; status: string; tactics: string[] }> = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
const tech = (ids: string[]) => { for (const t of ids) if (TECH[t]?.status !== "active") throw new Error(`ATT&CK ${t} is not active in v20.1`); return ids; };
const scenarios = J("sim/scenarios.json");
const lab = J("assets/lab-estate.json");
const labTi = J("ti/lab-ti.json") as Record<string, [string, string, string]>;
const sandbox = J("sim/sandbox.json");
const urls = J("sim/urls.json");
const cves = [...J("kb/cve-reference.json").cves.map((c: any) => c.cve), ...J("assets/cmdb.json").vulnerabilities.map((v: any) => v.cve)];
const CLOCK = Date.parse(J("company/clock.json").epoch);
const prevObserved = J("ti/indicators.json").indicators as any[];
const cases: any[] = J("cases/_order.json").files.flatMap((o: any) => J(`cases/${o.file}.json`));
const caseById = new Map(cases.map(c => [`case-${c.id.toLowerCase()}`, c]));
const alertByEid = new Map<string, { s: any; a: any }>(scenarios.flatMap((s: any) => s.alerts.map((a: any) => [`alert-${s.id.toLowerCase()}-${a.id}`, { s, a }])));

/* ------------------------------------------------------------------ actors, sets, malware, campaigns */
const ACTORS = [
  { id: "TA-CD-01", name: "Copper Lantern", set: "Lantern Crew", motivation: "financial gain", soph: "intermediate", aliases: ["LANTERN-RAN"], scen: ["S4", "S15", "S17", "S26", "S30"], regions: ["Egypt", "Gulf states", "Southern Europe"], sectors: ["Wholesale & distribution", "Manufacturing", "Logistics"],
    desc: "Financially motivated ransomware crew. Gets in with a loader (JavaScript, macro or ISO lure), tampers with Defender, deletes shadow copies and encrypts shares with the .lockd extension." },
  { id: "TA-CD-02", name: "Nile Viper", set: "Viper Ledger", motivation: "financial gain", soph: "intermediate", aliases: ["VIPER-BEC"], scen: ["S3", "S19"], regions: ["Egypt", "North Africa"], sectors: ["Wholesale & distribution", "Professional services"],
    desc: "Business-email compromise and payment fraud: look-alike supplier domains, CEO impersonation, payroll diversion and OAuth consent abuse." },
  { id: "TA-CD-03", name: "Sand Mantis", set: "Mantis Relay", motivation: "financial gain", soph: "advanced", aliases: ["MANTIS-AITM"], scen: ["S2", "S7", "S16", "S20", "S25"], regions: ["MENA", "Europe"], sectors: ["Any Microsoft 365 tenant"],
    desc: "Identity operator: password spray, MFA fatigue, adversary-in-the-middle phishing kits, QR-code lures and stolen session tokens." },
  { id: "TA-CD-04", name: "Glass Orchard", set: "Orchard Keys", motivation: "financial gain (resource theft)", soph: "intermediate", aliases: ["ORCHARD-CLOUD"], scen: ["S6", "S29", "S34", "S35"], regions: ["Global"], sectors: ["Any public-cloud tenant"],
    desc: "Cloud opportunist: harvests leaked access keys and exposed dashboards, creates backdoor identities and mines cryptocurrency in unused regions." },
  { id: "TA-CD-05", name: "Midnight Loom", set: "Loom Weavers", motivation: "espionage and access brokering", soph: "advanced", aliases: ["LOOM-HOK"], scen: ["S5", "S9", "S18", "S28", "S31", "S45"], regions: ["Egypt", "Levant", "Gulf states"], sectors: ["Wholesale & distribution", "Government suppliers"],
    desc: "Hands-on-keyboard intruder: LSASS dumps, pass-the-hash, remote service execution, Kerberoasting, DCSync and fileless persistence." },
  { id: "TA-CD-06", name: "Static Heron", set: "Heron Edge", motivation: "access brokering", soph: "advanced", aliases: ["HERON-EDGE"], scen: ["S10", "S11", "S14", "S37", "S38", "S41", "S42"], regions: ["Global"], sectors: ["Organisations with internet-facing appliances"],
    desc: "Exploits internet-facing systems: web uploads, SQL injection, VPN appliances, exposed services, APIs, build servers and poisoned packages." },
  { id: "TA-CD-07", name: "Hollow Beacon", set: "Hollow Network", motivation: "financial gain", soph: "low", aliases: ["HOLLOW-C2"], scen: ["S12", "S21", "S27", "S39"], regions: ["Global"], sectors: ["Opportunistic"],
    desc: "Commodity C2 and data theft: beacons to new domains, DGA fallback, infostealers, DNS tunnelling and USB worms." },
  { id: "TA-CD-08", name: "Dune Rat", set: "Dune Helpdesk", motivation: "financial gain", soph: "low", aliases: ["DUNE-VISH"], scen: ["S1", "S13", "S23"], regions: ["Egypt"], sectors: ["Wholesale & distribution", "Retail"],
    desc: "Social engineer posing as IT support: vishing calls, remote-access tools and fake driver updates." },
];
const MALWARE = [
  { id: "mal-qakbot", name: "QakBot", kind: "malware", real: true, actor: "TA-CD-01", types: ["loader", "banking trojan"], ttp: ["T1204.002", "T1059.005", "T1055", "T1071.001"] },
  { id: "mal-lanternlock", name: "LanternLock", kind: "malware", actor: "TA-CD-01", types: ["ransomware"], ttp: ["T1486", "T1490", "T1685", "T1489"], file: "LanternLock.exe" },
  { id: "mal-emberjs", name: "EmberJS", kind: "malware", actor: "TA-CD-01", types: ["dropper"], ttp: ["T1059.007", "T1105", "T1027"], file: "invoice_viewer.js" },
  { id: "mal-agenttesla", name: "Agent Tesla", kind: "malware", real: true, actor: "TA-CD-07", types: ["infostealer", "keylogger"], ttp: ["T1056.001", "T1555.003", "T1113", "T1071.001"] },
  { id: "mal-hollowbeacon", name: "HollowBeacon", kind: "malware", actor: "TA-CD-07", types: ["remote access trojan"], ttp: ["T1071.004", "T1568.002", "T1573.002", "T1041"], file: "svchelper.exe" },
  { id: "mal-stickworm", name: "StickWorm", kind: "malware", actor: "TA-CD-07", types: ["worm"], ttp: ["T1091", "T1547.001"], file: "usbupdate.exe" },
  { id: "mal-mantiskit", name: "MantisKit", kind: "malware", actor: "TA-CD-03", types: ["AiTM phishing kit"], ttp: ["T1557", "T1539", "T1566.002"] },
  { id: "mal-loomshell", name: "LoomShell", kind: "malware", actor: "TA-CD-05", types: ["backdoor"], ttp: ["T1620", "T1547.001", "T1053.005", "T1140"], file: "wmiprvsc.dll" },
  { id: "mal-heronweb", name: "HeronWeb", kind: "malware", actor: "TA-CD-06", types: ["webshell"], ttp: ["T1505.003", "T1190"], file: "help.aspx" },
  { id: "mal-orchardminer", name: "OrchardMiner", kind: "malware", actor: "TA-CD-04", types: ["resource exploitation"], ttp: ["T1496", "T1610"], file: "kworkerd" },
  { id: "tool-mimikatz", name: "Mimikatz", kind: "tool", real: true, actor: "TA-CD-05", types: ["credential-exploitation"], ttp: ["T1003.001", "T1550.002"] },
  { id: "tool-impacket", name: "Impacket", kind: "tool", real: true, actor: "TA-CD-05", types: ["remote-access", "credential-exploitation"], ttp: ["T1021.002", "T1003.006"] },
  { id: "tool-xmrig", name: "XMRig", kind: "tool", real: true, actor: "TA-CD-04", types: ["resource exploitation"], ttp: ["T1496"] },
  { id: "tool-anydesk", name: "AnyDesk (abused)", kind: "tool", real: true, actor: "TA-CD-08", types: ["remote-access"], ttp: ["T1219"] },
  { id: "tool-rclone", name: "Rclone (abused)", kind: "tool", real: true, actor: "TA-CD-07", types: ["exfiltration"], ttp: ["T1567.002"] },
  { id: "tool-sprayharbor", name: "SprayHarbor", kind: "tool", actor: "TA-CD-03", types: ["credential-exploitation"], ttp: ["T1110.003", "T1621"] },
  { id: "tool-invoicesync", name: "InvoiceSync (malicious OAuth app)", kind: "tool", actor: "TA-CD-02", types: ["remote-access"], ttp: ["T1528", "T1114.003"] },
  { id: "tool-driverfix", name: "DriverFix lure", kind: "malware", actor: "TA-CD-08", types: ["dropper"], ttp: ["T1204.002", "T1105"], file: "DriverFix_Setup.exe" },
];
for (const m of MALWARE) tech(m.ttp);
const ACTOR_TTP: Record<string, string[]> = {
  "TA-CD-01": ["T1566.001", "T1204.002", "T1059.001", "T1685", "T1490", "T1486"], "TA-CD-02": ["T1566.002", "T1534", "T1114.003", "T1528", "T1684.001", "T1586.002"],
  "TA-CD-03": ["T1110.003", "T1621", "T1557", "T1539", "T1078.004", "T1566.002"], "TA-CD-04": ["T1552.005", "T1078.004", "T1136.003", "T1496", "T1530"],
  "TA-CD-05": ["T1003.001", "T1550.002", "T1021.002", "T1558.003", "T1003.006", "T1087.002"], "TA-CD-06": ["T1190", "T1505.003", "T1133", "T1195.002", "T1046"],
  "TA-CD-07": ["T1071.004", "T1568.002", "T1041", "T1048.003", "T1555.003", "T1091"], "TA-CD-08": ["T1566.004", "T1219", "T1204.002", "T1105"],
};
for (const v of Object.values(ACTOR_TTP)) tech(v);
const actorOfScenario = new Map(ACTORS.flatMap(a => a.scen.map(s => [s, a.id] as [string, string])));
const ADJ = ["Amber", "Brass", "Cedar", "Copper", "Dusk", "Ember", "Flint", "Granite", "Harbor", "Indigo", "Jasper", "Kestrel", "Lotus", "Marble", "Nomad", "Onyx", "Pyramid", "Quartz", "Reed", "Saffron", "Tamarind", "Umber", "Velvet", "Willow", "Zephyr"];
const NOUN = ["Anchor", "Bazaar", "Caravan", "Delta", "Falcon", "Gate", "Lantern", "Ledger", "Mirage", "Oasis", "Papyrus", "Quarry", "Scarab", "Tide", "Vault", "Wadi"];

interface Campaign { id: string; name: string; actor: string; scenario: string | null; first: number; last: number; objective: string; malware: string[]; ttp: string[]; seen: boolean; targets: string[] }
const campaigns: Campaign[] = [];
for (const a of ACTORS) {
  const mals = MALWARE.filter(m => m.actor === a.id).map(m => m.id);
  for (const sid of a.scen) {
    const s = scenarios.find((x: any) => x.id === sid);
    if (!s) continue;
    const r = rnd(a.id + sid), t0 = Date.parse(s.start);
    campaigns.push({ id: `camp-${slug(a.name)}-${sid.toLowerCase()}`, name: `Operation ${pick(r, ADJ)} ${pick(r, NOUN)}`, actor: a.id, scenario: sid, first: t0 - Math.round((10 + r() * 50) * DAY), last: t0 + Math.round(r() * 3 * DAY), objective: s.title, malware: mals, ttp: ACTOR_TTP[a.id], seen: true, targets: [a.sectors[0]] });
  }
  // one campaign reported by partners against other companies, not (yet) seen in Dark Souls — hunting material
  const r = rnd(a.id + "ext");
  const t0 = CLOCK - Math.round((20 + r() * 120) * DAY);
  campaigns.push({ id: `camp-${slug(a.name)}-ext`, name: `Operation ${pick(r, ADJ)} ${pick(r, NOUN)}`, actor: a.id, scenario: null, first: t0 - 30 * DAY, last: t0, objective: `Reported against ${a.sectors.join(", ").toLowerCase()} organisations in ${a.regions.join(", ")}`, malware: mals, ttp: ACTOR_TTP[a.id], seen: false, targets: a.sectors });
}
// unique campaign names
const usedNames = new Set<string>(); for (const c of campaigns) { let n = c.name, i = 2; while (usedNames.has(n)) n = `${c.name} ${i++}`; c.name = n; usedNames.add(n); }

/* ------------------------------------------------------------------ fictional infrastructure: ASNs and hosting */
const PROVIDERS = ["Harborline Hosting", "Cedar Cloud Networks", "Quartzline VPS", "Saffron Telecom", "Nomad Edge CDN", "Delta Datacentres", "Willow Broadband", "Brasswire Transit", "Onyx Bulletproof Hosting", "Lotus Mobile", "Pyramid Online", "Reedcast Networks", "Umber Colocation", "Velvet Servers", "Zephyr Anycast", "Kestrel Residential ISP"];
const COUNTRIES = ["NL", "DE", "RO", "MD", "SC", "PA", "US", "SG", "RU", "TR", "AE", "EG", "BG", "LT", "HK", "BR"];
// RFC 5398 documentation ASNs: 64496–64511 and 65536–65551
const ASNS = PROVIDERS.map((p, i) => ({ asn: i < 16 ? 64496 + i : 65536 + i - 16, org: p, country: COUNTRIES[i], kind: /Residential|Mobile|Broadband/.test(p) ? "residential" : /CDN|Anycast/.test(p) ? "cdn" : /Bulletproof/.test(p) ? "bulletproof" : "hosting" }));
const NETS = [{ cidr: "192.0.2.0/24", asn: ASNS[0].asn }, { cidr: "198.51.100.0/24", asn: ASNS[1].asn }, { cidr: "203.0.113.0/24", asn: ASNS[2].asn }];
const asnOfIp = (ip: string) => { const last = Number(ip.split(".")[3] ?? 0), net = ip.split(".").slice(0, 3).join("."); const base = net === "192.0.2" ? 0 : net === "198.51.100" ? 5 : 10; return ASNS[(base + Math.floor(last / 43)) % ASNS.length]; };

/* ------------------------------------------------------------------ values already used anywhere in the content */
const allText = fs.readdirSync(path.join(ROOT, "data"), { recursive: true, encoding: "utf8" }).filter(f => f.endsWith(".json") && !f.startsWith("ti/intel") && !f.startsWith("ti/objects") && !f.startsWith("ti/enrichment") && !f.startsWith("ti/feeds")).map(f => fs.readFileSync(path.join(ROOT, "data", f), "utf8")).join("\n").toLowerCase();
const usedIps = new Set(allText.match(/\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b/g) ?? []);
const freeIps = ["192.0.2", "198.51.100", "203.0.113"].flatMap(n => Array.from({ length: 254 }, (_, i) => `${n}.${i + 1}`)).filter(ip => !usedIps.has(ip));
let ipCursor = 0;
const takeIp = () => { if (ipCursor >= freeIps.length) throw new Error("RFC 5737 pool exhausted"); return freeIps[ipCursor++]; };
const usedDomains = new Set<string>();
const DWORD = ["secure", "account", "verify", "portal", "docs", "share", "cdn", "update", "sync", "invoice", "billing", "delivery", "track", "notice", "mail", "auth", "login", "support", "helpdesk", "files", "drive", "office", "cloud", "pay", "hr", "payroll", "status", "api", "static", "edge", "node", "relay", "msg", "box", "sso", "team", "meet"];
const takeDomain = (r: () => number, theme: string[]) => {
  for (let i = 0; i < 200; i++) {
    const d = `${pick(r, theme)}-${pick(r, DWORD)}${r() < 0.3 ? "-" + pick(r, DWORD) : ""}.example`;
    if (!usedDomains.has(d) && !allText.includes(d)) { usedDomains.add(d); return d; }
  }
  throw new Error("domain space exhausted");
};
const THEME: Record<string, string[]> = {
  "TA-CD-01": ["freight", "shipping", "invoice", "scan", "docsign", "courier"], "TA-CD-02": ["supplier", "vendor", "ledger", "remit", "treasury", "audit"],
  "TA-CD-03": ["m365", "msoffice", "outlook-web", "teams-meet", "mfa", "entra"], "TA-CD-04": ["s3", "bucket", "compute", "k8s", "registry", "node"],
  "TA-CD-05": ["update", "wsus", "intune", "patch", "telemetry", "winsvc"], "TA-CD-06": ["vpn", "gateway", "pkg", "npm", "build", "edgeapi"],
  "TA-CD-07": ["sync", "dns", "metrics", "fastcdn", "pastebox", "drop"], "TA-CD-08": ["it-support", "helpdesk", "driver", "remote", "techcare", "fixit"],
};
const UA_COMMON = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0"];

/* ------------------------------------------------------------------ intel generation */
type Ind = Record<string, any>;
const intel: Ind[] = [];
const enrichment: { asns: typeof ASNS; ips: Record<string, any>; domains: Record<string, any>; certs: Record<string, any>; files: Record<string, any> } = { asns: ASNS, ips: {}, domains: {}, certs: {}, files: {} };
const TTL: Record<string, number> = { ip: 30, ipv6: 30, url: 45, domain: 120, email: 180, md5: 730, sha1: 730, sha256: 730, ssdeep: 730, filename: 365, registry: 365, mutex: 365, ja3: 180, ja3s: 180, "user-agent": 120, cve: 1095, yara: 1095, sigma: 1095 };
const KILL: Record<string, string> = { ip: "command-and-control", ipv6: "command-and-control", domain: "command-and-control", url: "delivery", email: "delivery", md5: "installation", sha1: "installation", sha256: "installation", ssdeep: "installation", filename: "installation", registry: "persistence", mutex: "installation", ja3: "command-and-control", ja3s: "command-and-control", "user-agent": "command-and-control", cve: "exploitation", yara: "installation", sigma: "detection" };
const libRules = fs.readdirSync(path.join(ROOT, "data/detections/rules")).filter(f => f.endsWith(".yml")).map(f => { const t = fs.readFileSync(path.join(ROOT, "data/detections/rules", f), "utf8"); return { id: t.match(/^id: (\S+)/m)![1], title: t.match(/^title: (.+)$/m)![1], attack: (t.match(/^attack: \[(.*)\]$/m)?.[1] ?? "").split(/,\s*/).filter(Boolean) }; });

function addIntel(c: Campaign, type: string, value: string, extra: Ind = {}, r: () => number) {
  const dup = intel.find(x => x.type === type && x.value === value);
  if (dup) { if (!dup.campaigns.includes(c.id)) dup.campaigns.push(c.id); return; } // shared (a CVE or a library rule used by several campaigns)
  const first = c.first + Math.round(r() * (c.last - c.first) * 0.6);
  const last = Math.min(c.last + Math.round(r() * 10 * DAY), Math.max(first, CLOCK));
  intel.push({
    id: `ioc-${type}-${h(type + value).slice(0, 12)}`, type, value, verdict: ["cve", "sigma", "yara"].includes(type) ? "reference" : "malicious", campaign: c.id, campaigns: [c.id], actor: c.actor, malware: extra.malware ?? [],
    techniques: extra.techniques ?? [], killChain: KILL[type], firstSeen: iso(first), lastSeen: iso(last), validUntil: iso(last + TTL[type] * DAY),
    tlp: c.seen ? "TLP:AMBER" : pick(r, ["TLP:GREEN", "TLP:AMBER", "TLP:CLEAR"]), desc: extra.desc ?? "", src: "intel", synthetic: true,
  });
}
for (const c of campaigns) {
  const r = rnd(c.id), actor = ACTORS.find(a => a.id === c.actor)!, theme = THEME[c.actor];
  const mals = MALWARE.filter(m => c.malware.includes(m.id));
  const n = c.seen ? 1 : 1.6; // external campaigns carry more intel (partner reports)
  const ips: string[] = [];
  for (let i = 0; i < (c.seen ? 2 : 4); i++) { const ip = takeIp(); // RFC 5737 has 762 addresses and the content already uses ~640: most intel infrastructure is IPv6
    ips.push(ip); const a = asnOfIp(ip); addIntel(c, "ip", ip, { desc: `${pick(r, ["C2 server", "Phishing kit host", "Payload staging server", "Exfiltration endpoint", "Scanner"])} · AS${a.asn} ${a.org}` }, r); enrichment.ips[ip] = { asn: a.asn, org: a.org, country: a.country, kind: a.kind, rdns: r() < 0.4 ? `vps-${ip.split(".").join("-")}.${slug(a.org)}.example` : null, ports: [pick(r, [443, 8443, 80, 8080]), ...(r() < 0.3 ? [22] : [])] }; }
  const v6n = Math.round(9 * n), camp6 = h(c.id).slice(0, 4);
  for (let i = 0; i < v6n; i++) { const ip = `2001:db8:${camp6}::${(i + 1).toString(16)}`; const a = ASNS[(parseInt(camp6, 16) + i) % ASNS.length]; addIntel(c, "ipv6", ip, { desc: `IPv6 address of the same hosting cluster · AS${a.asn} ${a.org}` }, r); enrichment.ips[ip] = { asn: a.asn, org: a.org, country: a.country, kind: a.kind, rdns: null, ports: [443] }; }
  const doms: string[] = [];
  for (let i = 0; i < Math.round(10 * n); i++) {
    const d = takeDomain(r, theme); doms.push(d);
    const reg = pick(r, ["Namespace Registrar Ltd (fictional)", "Bluefin Domains (fictional)", "Okapi Names (fictional)", "PrivacyFirst Registrar (fictional)"]);
    const created = c.first - Math.round(r() * 20 * DAY);
    const res = [ips[i % ips.length], ...(r() < 0.35 ? [ips[(i + 3) % ips.length]] : [])];
    enrichment.domains[d] = { registrar: reg, created: iso(created).slice(0, 10), expires: iso(created + 365 * DAY).slice(0, 10), registrant: r() < 0.8 ? "REDACTED FOR PRIVACY" : `${pick(r, ["Hassan", "Mira", "Omar", "Lina"])} ${pick(r, ["Fares", "Nour", "Saleh"])} (fictional)`, nameservers: [`ns1.${slug(reg).slice(0, 12)}.example`, `ns2.${slug(reg).slice(0, 12)}.example`], ageDays: Math.max(0, Math.round((c.first - created) / DAY)),
      pdns: res.map((ip, k) => ({ rrtype: "A", value: ip, first: iso(created + (k + 1) * DAY), last: iso(c.last - k * 2 * DAY) })) };
    const cert = h("cert" + d, "sha1");
    enrichment.certs[cert] = { subject: `CN=${d}`, issuer: pick(r, ["CN=R3 Example Issuing CA (fictional)", "CN=Free TLS CA (fictional)", "CN=" + d + " (self-signed)"]), notBefore: iso(created + DAY).slice(0, 10), notAfter: iso(created + 91 * DAY).slice(0, 10), san: [d, `*.${d}`], domains: [d] };
    enrichment.domains[d].certs = [cert];
    addIntel(c, "domain", d, { desc: `Registered ${enrichment.domains[d].ageDays} days before first use · ${reg}` }, r);
  }
  for (let i = 0; i < Math.round(10 * n); i++) { const d = doms[i % doms.length]; addIntel(c, "url", `https://${d}/${pick(r, ["login", "auth/signin", "docs/view", "invoice", "api/keep.php", "update/check", "dl/setup", "share/open", "b/beacon", "track"])}${r() < 0.4 ? "?id=" + h(c.id + i).slice(0, 6) : ""}`, { desc: pick(r, ["Credential-harvesting page", "Payload download", "Lure landing page", "C2 check-in path"]) }, r); }
  for (let i = 0; i < Math.round(4 * n); i++) { const d = doms[(i * 2) % doms.length]; addIntel(c, "email", `${pick(r, ["billing", "noreply", "it-support", "accounts", "ceo.office", "payments", "hr.notice", "security"])}@${d}`, { desc: "Sender address used in the lure emails" }, r); }
  for (const m of mals) {
    if (!(m as any).file) continue;
    for (let i = 0; i < Math.round(2 * n); i++) {
      const seed = `${c.id}:${m.id}:${i}`, sha256 = h(seed), md5 = h(seed, "md5"), sha1 = h(seed, "sha1");
      const fname = i === 0 ? (m as any).file : (m as any).file.replace(/(\.\w+)?$/, `_${h(seed).slice(0, 4)}$1`);
      const ss = `${pick(r, [1536, 3072, 6144, 12288])}:${Buffer.from(h(seed + "s1")).toString("base64").replace(/[^A-Za-z0-9+/]/g, "").slice(0, 40)}:${Buffer.from(h(seed + "s2")).toString("base64").replace(/[^A-Za-z0-9+/]/g, "").slice(0, 22)}`;
      const sz = Math.round(40 + r() * 2400);
      enrichment.files[sha256] = { name: fname, size: sz * 1024, md5, sha1, sha256, ssdeep: ss, type: /\.js$/.test(fname) ? "JavaScript" : /\.aspx$/.test(fname) ? "ASP.NET page" : /\.dll$/.test(fname) ? "PE32+ DLL" : /\./.test(fname) ? "PE32+ executable" : "ELF 64-bit",
        sandbox: { verdict: "MALICIOUS", score: 80 + Math.floor(r() * 19), family: m.name, signatures: m.ttp.map(t => `${t} ${TECH[t].name}`), network: [doms[i % doms.length], ips[i % ips.length]] } };
      const ex = { malware: [m.id], techniques: m.ttp };
      addIntel(c, "sha256", sha256, { ...ex, desc: `${m.name} sample (${fname})` }, r); addIntel(c, "sha1", sha1, { ...ex, desc: `${m.name} sample (${fname})` }, r);
      addIntel(c, "md5", md5, { ...ex, desc: `${m.name} sample (${fname})` }, r); addIntel(c, "ssdeep", ss, { ...ex, desc: `Fuzzy hash of ${fname}: near variants match` }, r);
      addIntel(c, "filename", fname, { ...ex, desc: `File name of the ${m.name} sample` }, r);
    }
    if (m.ttp.includes("T1547.001") || m.types.includes("ransomware") || m.types.includes("backdoor")) addIntel(c, "registry", `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\${m.name.replace(/\W/g, "")}${h(c.id).slice(0, 3)}`, { malware: [m.id], techniques: ["T1547.001"], desc: "Run-key persistence" }, r);
    if (m.kind === "malware" && !m.types.includes("AiTM phishing kit")) addIntel(c, "mutex", `Global\\${m.name.replace(/\W/g, "")}_${h(c.id + m.id).slice(0, 8)}`, { malware: [m.id], desc: "Mutex the sample creates (one instance per host)" }, r);
  }
  for (let i = 0; i < 2; i++) addIntel(c, "ja3", h(`${c.id}ja3${i}`, "md5"), { desc: "TLS client fingerprint of the implant / kit" }, r);
  addIntel(c, "ja3s", h(`${c.id}ja3s`, "md5"), { desc: "TLS server fingerprint of the C2 / kit servers" }, r);
  addIntel(c, "user-agent", r() < 0.5 ? `${(mals[0]?.name ?? "Agent").replace(/\W/g, "")}/${1 + Math.floor(r() * 4)}.${Math.floor(r() * 10)} (compatible)` : UA_COMMON[Math.floor(r() * 2)].replace(/Chrome\/\d+/, `Chrome/${100 + Math.floor(r() * 20)}`), { desc: "User agent seen in the campaign's traffic" }, r);
  // CVEs the actor exploits (only catalogued, real CVEs) and detection references
  if (["TA-CD-06", "TA-CD-04"].includes(c.actor)) for (const cv of [...new Set(cves)].filter(x => (parseInt(h(c.id + x).slice(0, 2), 16) % 3) === 0).slice(0, 3)) addIntel(c, "cve", cv, { desc: "Vulnerability exploited by the campaign (real CVE from the catalogue)" }, r);
  for (const m of mals.slice(0, 2)) addIntel(c, "yara", `DS_${m.name.replace(/\W/g, "")}_${h(c.id + m.id).slice(0, 4)}`, { malware: [m.id], desc: `YARA rule for ${m.name} (strings from the samples)` }, r);
  for (const rl of libRules.filter(x => x.attack.some(t => c.ttp.includes(t))).slice(0, 3)) addIntel(c, "sigma", rl.id, { techniques: rl.attack.filter(t => c.ttp.includes(t)), desc: `Library rule: ${rl.title}` }, r);
}
// lifecycle: a few indicators are revoked (feed retraction) — shared hosting, sinkholed or reassigned
for (const i of intel.filter(x => ["ip", "domain"].includes(x.type)).filter(x => parseInt(h(x.id + "rev").slice(0, 2), 16) < 6)) i.revoked = { at: iso(Date.parse(i.lastSeen) + 5 * DAY), reason: i.type === "ip" ? "Address reassigned by the hosting provider; no longer attacker-controlled" : "Domain sinkholed by the registrar" };

/* ------------------------------------------------------------------ observed indicators: verdicts and TIP fields */
const BEN = /\b(our|legit|legitimate|clean|approved|owned by|published by|corporate|internal|vendor|partner|simulation|catalogue|expected|known good|sanctioned)\b/i, SUS = /\b(public|service|provider|not sanctioned|personal|free-?mail|shared)\b/i;
const PRIV0 = (v: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(v) || /corp\.example$/i.test(v);
const RANK: Record<string, number> = { malicious: 3, suspicious: 2, clean: 1, unknown: 0 };
const PRIV = (v: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(v) || /corp\.example$/.test(v);
function caseClaim(c: any, v: string): string {
  const cv = c.verdict?.[0];
  if (cv === "FP" || cv === "BTP") return "clean";
  if (cv === "POL") return "suspicious";
  const o = (c.obs ?? []).find((x: any) => String(x[1]).toLowerCase().includes(v.toLowerCase()));
  const note = String(o?.[2] ?? "");
  return BEN.test(note) ? "clean" : SUS.test(note) ? "suspicious" : "malicious";
}
function alertClaim(s: any, a: any, v: string): string {
  if (a.truth.v === "FP") return "clean";
  if (labTi[v]?.[0] === "clean") return "suspicious"; // a known-good service used in a true-positive alert: misused, not malicious
  return (a.truth.iocs ?? []).some((x: string) => String(x).toLowerCase() === v.toLowerCase() || String(x).toLowerCase().includes(v.toLowerCase())) ? "malicious" : "unknown";
}
// artefacts that alerts name as indicators but Phase 2 did not catalogue (file names, paths, CVEs): add them as observed
// indicators so every indicator an alert references exists in the TIP. Hosts, users, commands and internal values are not indicators.
{
  const have = new Set(prevObserved.map(i => `${i.type}|${i.value.toLowerCase()}`));
  for (const s of scenarios) for (const a of s.alerts) for (const raw of a.truth.iocs ?? []) {
    let v = String(raw).trim(); const port = v.match(/^((?:\d{1,3}\.){3}\d{1,3}):\d+$/); if (port) v = port[1];
    const t = classify(v);
    if (t === "cve" && !cves.includes(v.toUpperCase())) continue; // fictional CVE IDs stay out (see docs/open-questions.md)
    if (!t || PRIV0(v) || !["filename", "filepath", "cve", "ip", "domain", "url", "email", "sha256", "md5", "sha1"].includes(t)) continue;
    const ref = `alert-${s.id.toLowerCase()}-${a.id}`, k = `${t}|${v.toLowerCase()}`;
    const ex = prevObserved.find(i => `${i.type}|${i.value.toLowerCase()}` === k);
    if (ex) { if (!ex.sources.includes(ref)) ex.sources.push(ref); continue; }
    if (have.has(k)) continue; have.add(k);
    prevObserved.push({ id: `ioc-${t === "filepath" ? "path" : t === "filename" ? "file" : t}-${h(k).slice(0, 12)}`, type: t, value: v, verdict: "unknown", desc: "", sources: [ref], src: "observed", synthetic: true });
  }
  prevObserved.sort((a, b) => a.id.localeCompare(b.id));
}
const observed = prevObserved.map(i => {
  const lt = labTi[i.value] ?? labTi[i.value.toLowerCase()];
  const claims: { feed: string; claim: string; ref?: string }[] = [];
  if (lt) claims.push({ feed: "feed-lab-osint", claim: lt[0] === "unknown" ? "suspicious" : lt[0] });
  for (const ref of i.sources as string[]) {
    if (ref.startsWith("case-") && caseById.has(ref)) claims.push({ feed: "feed-analyst", claim: PRIV(i.value) ? "clean" : caseClaim(caseById.get(ref), i.value), ref });
    const al = alertByEid.get(ref); if (al) claims.push({ feed: "feed-soc-sightings", claim: alertClaim(al.s, al.a, i.value), ref });
  }
  if (sandbox[i.value]) claims.push({ feed: "feed-sandbox", claim: /MALICIOUS/.test(sandbox[i.value].verdict) ? "malicious" : /SUSP/.test(sandbox[i.value].verdict) ? "suspicious" : "clean" });
  // the lab TIP is what the simulator shows analysts: it wins; otherwise the strongest claim
  const verdict = lt ? (lt[0] === "unknown" ? "unknown" : lt[0]) : claims.reduce((m, c) => (RANK[c.claim] > RANK[m] ? c.claim : m), "unknown");
  const times = (i.sources as string[]).map(ref => { const al = alertByEid.get(ref); if (al) return Date.parse(al.s.start) + (al.a.at ?? 0) * 1000; const c = caseById.get(ref); const tf = (c?.alert ?? []).find((x: any) => /^TIME$/i.test(x[0])); const m = tf && String(tf[1]).match(/\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?/); return m ? Date.parse(m[0].replace(" ", "T") + (m[0].length > 10 ? "Z" : "T00:00:00Z")) : NaN; }).filter(Number.isFinite) as number[];
  const first = times.length ? Math.min(...times) : CLOCK - 30 * DAY, last = times.length ? Math.max(...times) : first;
  const scen = (i.sources as string[]).map(r => alertByEid.get(r)?.s.id).find(Boolean);
  const camp = verdict === "malicious" && scen ? campaigns.find(c => c.scenario === scen) : undefined;
  // a legitimate service with a clean reputation can still carry a true-positive alert (an insider uploading to it)
  const misused = verdict === "clean" && (i.sources as string[]).some(ref => { const al = alertByEid.get(ref); return al && ["TP", "TPA", "TPC"].includes(al.a.truth.v); });
  return { ...i, verdict, ...(misused ? { role: "legitimate service misused" } : {}), claims, campaign: camp?.id ?? null, actor: camp?.actor ?? null, firstSeen: iso(first), lastSeen: iso(last), validUntil: iso(last + (TTL[i.type] ?? 90) * DAY), tlp: "TLP:AMBER", killChain: KILL[i.type] ?? null };
});

/* ------------------------------------------------------------------ sightings: real log rows that contain the value */
const index = new Map<string, string[]>();
const addIdx = (k: string, ref: string) => { const a = index.get(k); if (!a) index.set(k, [ref]); else if (a.length < 60 && a[a.length - 1] !== ref) a.push(ref); };
const NEEDLE = /\b(?:\d{1,3}\.){3}\d{1,3}\b|[a-z0-9][a-z0-9.-]*\.(?:example|com|net|org|io)\b|[a-f0-9]{32,64}|[\w.+-]+@[\w.-]+\.\w+|https?:\/\/[^\s"'<>]+/gi;
const indexEstate = (origin: string, est: any) => { for (const [t, tb] of Object.entries(est.tables) as [string, any][]) tb.rows.forEach((raw: unknown[], i: number) => { const row = decodeRow(tb, raw); const ref = `${origin}:${t}:${i}`; for (const v of Object.values(row)) { if (typeof v !== "string" || !v) continue; const lv = v.toLowerCase(); addIdx(lv, ref); for (const m of lv.match(NEEDLE) ?? []) addIdx(m.replace(/[.,;)]+$/, ""), ref); } }); };
for (const s of scenarios) indexEstate(s.id, s.estate);
indexEstate("LAB", lab);
const sightingsOf = (v: string) => { const lv = v.toLowerCase(); const out = new Set<string>([...(index.get(lv) ?? [])]); if (/^[a-f0-9]{64}$/.test(lv)) for (const r of index.get(`sha256=${lv}`) ?? []) out.add(r); return [...out].slice(0, 60); };
for (const i of [...observed, ...intel]) { const s = sightingsOf(i.value); if (s.length) i.sightings = s; else delete i.sightings; }

/* ------------------------------------------------------------------ allow-list (from clean lab-TIP entries and company domains) */
const allowlist = [
  { value: "corp.example", match: "suffix", reason: "Company domain (all subdomains)", owner: "per-soc-lead", review: "2027-10-01" },
  ...Object.entries(labTi).filter(([, x]) => x[0] === "clean").map(([v, x]) => ({ value: v, match: "exact", reason: `Known good: ${x[2]}`.slice(0, 160), owner: "per-soc-lead", review: "2027-10-01" })),
  ...observed.filter(i => i.type === "ip" && /^(1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9|8\.8\.4\.4)$/.test(i.value)).map(i => ({ value: i.value, match: "exact", reason: "Public DNS resolver", owner: "per-soc-lead", review: "2027-10-01" })),
];

/* ------------------------------------------------------------------ feeds: reliability and ingestion batches */
const FEEDS = [
  { id: "feed-analyst", name: "CaseDesk Analyst Intel", kind: "internal", reliability: "A", credibility: 2, desc: "Indicators confirmed by analysts while investigating cases." },
  { id: "feed-soc-sightings", name: "SOC sightings", kind: "internal", reliability: "A", credibility: 2, desc: "Indicators seen in the company's own alerts (simulator)." },
  { id: "feed-sandbox", name: "Sandbox detonations", kind: "internal", reliability: "A", credibility: 1, desc: "Verdicts from detonating attachments and payloads." },
  { id: "feed-lab-osint", name: "Lab OSINT reputation (simulated)", kind: "osint", reliability: "C", credibility: 3, desc: "The reputation lookups the simulator shows analysts." },
  { id: "feed-isac", name: "EG Trade & Logistics ISAC (simulated)", kind: "partner", reliability: "B", credibility: 2, desc: "Sector sharing group; partners post indicators from their own incidents.", ttlDays: 90 },
  { id: "feed-lanternfish", name: "Lanternfish Threat Intel (simulated commercial)", kind: "commercial", reliability: "B", credibility: 2, desc: "Actor-tracking vendor: campaign reports with full indicator sets." },
  { id: "feed-cert", name: "National CERT advisories (simulated)", kind: "government", reliability: "A", credibility: 2, desc: "Advisories with vulnerabilities and high-confidence indicators." },
  { id: "feed-openblock", name: "OpenBlocklist (simulated community)", kind: "osint", reliability: "D", credibility: 4, desc: "Free community blocklist: broad, fast and noisy — includes shared hosting, stale entries and false positives." },
];
const entries: { feed: string; value: string; type: string; claim: string; reported: string; batch: number }[] = [];
const feedPush = (feed: string, i: Ind, claim: string, at: number) => entries.push({ feed, value: i.value, type: i.type, claim, reported: iso(at), batch: 0 });
for (const i of observed) for (const c of i.claims) if (c.claim !== "unknown") feedPush(c.feed, i, c.claim, Date.parse(i.firstSeen));
for (const i of intel) {
  const r = rnd(i.id + "feed"), c = campaigns.find(x => x.id === i.campaign)!, t = Date.parse(i.firstSeen);
  if (!c.seen || r() < 0.55) feedPush("feed-lanternfish", i, "malicious", t + Math.round(r() * 5 * DAY));
  if (r() < (c.seen ? 0.35 : 0.6)) feedPush("feed-isac", i, "malicious", t + Math.round(r() * 9 * DAY));
  if (["cve", "sha256", "domain"].includes(i.type) && r() < 0.25) feedPush("feed-cert", i, "malicious", t + Math.round((3 + r() * 10) * DAY));
  if (["ip", "domain", "url"].includes(i.type) && r() < 0.5) feedPush("feed-openblock", i, "malicious", t + Math.round(r() * 2 * DAY));
  if (["sha256", "md5", "sha1"].includes(i.type)) feedPush("feed-sandbox", i, "malicious", t + Math.round(r() * 2 * DAY));
}
// OpenBlocklist noise: allow-listed and clean values claimed malicious, and stale entries
for (const a of allowlist.filter(x => x.match === "exact").slice(0, 14)) { const o = observed.find(x => x.value === a.value); if (o) feedPush("feed-openblock", o, "malicious", Date.parse(o.firstSeen) - 3 * DAY); }
// batches: weekly ingestion runs up to the company clock (later reports arrive in the final batch)
const t0 = Math.min(...entries.map(e => Date.parse(e.reported)));
for (const e of entries) e.batch = Math.min(40, Math.max(0, Math.floor((Date.parse(e.reported) - t0) / (7 * DAY))));
entries.sort((a, b) => a.batch - b.batch || a.reported.localeCompare(b.reported) || a.feed.localeCompare(b.feed) || a.value.localeCompare(b.value));
// each indicator lists the feeds that reported it
const byVal = new Map<string, string[]>(); for (const e of entries) { const k = `${e.type}|${e.value.toLowerCase()}`; const a = byVal.get(k) ?? []; if (!a.includes(e.feed)) a.push(e.feed); byVal.set(k, a); }
for (const i of [...observed, ...intel]) i.feeds = (byVal.get(`${i.type}|${i.value.toLowerCase()}`) ?? []).sort();
for (const i of observed) delete i.claims;

/* ------------------------------------------------------------------ objects, relationships, reports */
const rel: [string, string, string][] = [];
for (const a of ACTORS) rel.push([`is-${slug(a.set)}`, "attributed-to", `ta-${a.id.toLowerCase()}`]);
for (const c of campaigns) {
  const a = ACTORS.find(x => x.id === c.actor)!;
  rel.push([c.id, "attributed-to", `is-${slug(a.set)}`]);
  for (const m of c.malware) rel.push([c.id, "uses", m]);
  for (const t of c.ttp) rel.push([c.id, "uses", t]);
  if (c.scenario) rel.push([c.id, "observed-in", `scenario-${c.scenario.toLowerCase()}`]);
}
for (const m of MALWARE) for (const t of m.ttp) rel.push([m.id, "uses", t]);
for (const rl of libRules) for (const c of campaigns) if (rl.attack.some(t => c.ttp.includes(t))) rel.push([rl.id, "detects", c.id]);
for (const d of Object.keys(enrichment.domains)) for (const p of enrichment.domains[d].pdns) rel.push([`ioc-domain-${h("domain" + d).slice(0, 12)}`, "resolves-to", `ioc-ip-${h("ip" + p.value).slice(0, 12)}`]);
const reports = campaigns.map(c => {
  const a = ACTORS.find(x => x.id === c.actor)!, mals = MALWARE.filter(m => c.malware.includes(m.id)), n = intel.filter(i => i.campaign === c.id).length + observed.filter(i => i.campaign === c.id).length;
  return {
    id: `rep-${c.id.slice(5)}`, title: `${c.name}: ${a.name} ${c.seen ? "activity against Dark Souls" : "campaign reported by partners"}`, published: iso(c.last + 2 * DAY).slice(0, 10), tlp: c.seen ? "TLP:AMBER" : "TLP:GREEN", source: c.seen ? "feed-analyst" : "feed-lanternfish", campaign: c.id,
    summary: `${a.name} (${a.set}) ran ${c.name} between ${iso(c.first).slice(0, 10)} and ${iso(c.last).slice(0, 10)}. Objective: ${c.objective.toLowerCase()}. Tooling: ${mals.map(m => m.name).join(", ") || "living-off-the-land"}. Techniques: ${c.ttp.map(t => `${t} ${TECH[t].name}`).join("; ")}. ${n} indicators are linked; ${c.seen ? "several were sighted in the company's logs — see each indicator's sightings." : "none had been sighted in Dark Souls when the report was published: use them to hunt."}`,
    recommendations: [`Hunt for the campaign's indicators over the last ${c.seen ? 30 : 90} days (bulk lookup, then the SIEM).`, `Check that the library rules mapped to ${c.ttp.slice(0, 3).join(", ")} are in production.`, a.id === "TA-CD-02" ? "Remind finance of the payment-change verification call-back." : a.id === "TA-CD-03" ? "Review conditional-access exclusions and number-matching MFA." : "Confirm EDR coverage on the assets the campaign targets."],
  };
});
const objects = {
  note: "TIP objects (Phase 6): actors, intrusion sets, campaigns, malware and tools, infrastructure, reports and typed relationships. Generated by scripts/migrate/ti-build.ts — fictional actors; real ATT&CK v20.1 IDs; real malware/tool names only where marked real.",
  asOf: iso(CLOCK),
  actors: ACTORS.map(a => ({ id: `ta-${a.id.toLowerCase()}`, code: a.id, name: a.name, aliases: a.aliases, motivation: a.motivation, sophistication: a.soph, description: a.desc, regions: a.regions, sectors: a.sectors, techniques: ACTOR_TTP[a.id], scenarios: a.scen })),
  intrusionSets: ACTORS.map(a => ({ id: `is-${slug(a.set)}`, name: a.set, actor: `ta-${a.id.toLowerCase()}`, firstSeen: iso(Math.min(...campaigns.filter(c => c.actor === a.id).map(c => c.first))), lastSeen: iso(Math.max(...campaigns.filter(c => c.actor === a.id).map(c => c.last))) })),
  campaigns: campaigns.map(c => ({ id: c.id, name: c.name, actor: `ta-${c.actor.toLowerCase()}`, intrusionSet: `is-${slug(ACTORS.find(a => a.id === c.actor)!.set)}`, scenario: c.scenario, firstSeen: iso(c.first), lastSeen: iso(c.last), objective: c.objective, malware: c.malware, techniques: c.ttp, seenInCompany: c.seen, targets: c.targets })),
  malware: MALWARE.map(m => ({ id: m.id, name: m.name, kind: m.kind, real: !!(m as any).real, types: m.types, actor: `ta-${m.actor.toLowerCase()}`, techniques: m.ttp })),
  infrastructure: ACTORS.map(a => { const cs = campaigns.filter(c => c.actor === a.id).map(c => c.id); const ips = intel.filter(i => cs.includes(i.campaign) && i.type === "ip").map(i => i.value); return { id: `infra-${slug(a.name)}`, name: `${a.name} hosting cluster`, actor: `ta-${a.id.toLowerCase()}`, asns: [...new Set(ips.map(ip => asnOfIp(ip).asn))].sort(), ips: ips.length, domains: intel.filter(i => cs.includes(i.campaign) && i.type === "domain").length }; }),
  reports,
  relationships: rel.map(([s, t, d]) => ({ source: s, type: t, target: d })),
};

/* ------------------------------------------------------------------ write */
intel.sort((a, b) => a.id.localeCompare(b.id));
W("ti/indicators.json", { note: "Observed indicators — values referenced by alerts and cases (IDs from Phase 2, kept). Verdict: lab TIP (what the simulator shows) when present, else the strongest claim from the alert/case evidence and the sandbox. Phase 6 adds TIP fields; sightings are log rows (scenario:Table:row) that contain the value.", indicators: observed });
W("ti/intel.json", { note: "Threat intelligence not (yet) seen in Dark Souls, from feeds and reports (Phase 6, generated). Fictional values: RFC 5737/3849 addresses, .example domains, synthetic hashes; CVEs are real and catalogued.", indicators: intel });
W("ti/objects.json", objects);
W("ti/enrichment.json", { note: "Fictional enrichment: RFC 5398 documentation ASNs with invented providers, WHOIS-style registration, passive DNS, certificates and sandbox reports. Generated with the intel.", ...enrichment });
W("ti/feeds.json", { note: "Feeds (Admiralty reliability A–F, credibility 1–6), the allow-list, and every feed report grouped in weekly ingestion batches. Quality is computed by src/lib/ti/feeds.ts.", feeds: FEEDS, allowlist, entries });
const cnt: Record<string, number> = {}; for (const i of intel) cnt[i.type] = (cnt[i.type] ?? 0) + 1;
console.log(`ti: ${observed.length} observed + ${intel.length} intel indicators (${Object.entries(cnt).map(([k, v]) => `${k} ${v}`).join(", ")}) · ${campaigns.length} campaigns · ${objects.relationships.length} relationships · ${entries.length} feed reports · sightings on ${[...observed, ...intel].filter(i => i.sightings).length} indicators · free RFC 5737 left ${freeIps.length - ipCursor}`);
