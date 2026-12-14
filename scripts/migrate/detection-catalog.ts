/**
 * Phase 5: the detection catalogue — one documented rule (with an ADS) for every rule name that fires in the content:
 * the 479 CaseDesk rules and the 285 simulator rules. Executable logic lives in data/detections/rules/*.yml; a catalogue
 * entry links to the library rules that catch its alerts (`implementedBy`, from the backtests).
 *
 * ATT&CK: case rules take the techniques the case marks as correct; simulator rules use the reviewed keyword map below
 * (every ID is checked against ATT&CK v20.1 by check:data). Run: node scripts/migrate/detection-catalog.ts
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { shortHash } from "../../src/lib/entities/classify.ts";
import { playbookIndex } from "../../src/lib/summary/build.ts";
import { backtest, labelsFor, type DetRule } from "../../src/lib/detection/backtest.ts";

const require = createRequire(import.meta.url);
const yaml = require("js-yaml"); (globalThis as any).jsyaml = yaml;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const J = (p: string) => JSON.parse(fs.readFileSync(path.join(ROOT, "data", p), "utf8"));
const ATT = J("attack/attack.json");
const attack = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques } as Record<string, { name: string; status: string; tactics: string[] }>;
for (const [, ids] of [] as [RegExp, string[]][]) void ids;
const pbs = J("sim/playbooks.json") as [string, string[]][];
const lsrc = J("assets/log-sources.json").sources as any[];
const scenarios = J("sim/scenarios.json"), lab = J("assets/lab-estate.json");

/* reviewed mapping for simulator rule names (first match wins; [] = no ATT&CK technique applies, e.g. physical or policy) */
const SIM_MAP: [RegExp, string[]][] = [
  [/port scan (against the edge|from the internet)/i, ["T1595.001"]], [/workstation scanning|file server scan|internal (host|port) scan|node security scan|scanning servers|internal host scanning/i, ["T1046"]],
  [/api token found/i, ["T1552.001"]], [/connection to tor/i, ["T1090.003"]], [/failed sign-ins from tor/i, ["T1110.001", "T1090.003"]], [/local administrator logons over the network/i, ["T1550.002"]],
  [/sign-in from tor/i, ["T1078.004", "T1090.003"]], [/archive created/i, ["T1560.001"]], [/public link|shared externally/i, ["T1537"]], [/backup jobs deleted/i, ["T1490"]],
  [/health check failures/i, ["T1110.001"]], [/monitoring service dns/i, ["T1071.004"]], [/large upload to the approved storage/i, ["T1567.002"]],
  [/aws api calls from a new ip/i, ["T1078.004"]], [/deployment created by the ci/i, ["T1610"]], [/(instances|virtual machines) (launched|created) in an unused region/i, ["T1578.002"]],
  [/rate of 404/i, ["T1595.002"]], [/random-looking dns names/i, ["T1568.002"]], [/hunt lead: regular requests|constant connections from an iot/i, ["T1071.001"]],
  [/attachment from external sender/i, ["T1566.001"]], [/successful rdp logon after many failures/i, ["T1110.001"]], [/inbound rdp connection allowed/i, ["T1133"]],
  [/large response sent to an external/i, ["T1048"]], [/network security group rule opened/i, ["T1686.001"]], [/rdp from vpn pool/i, ["T1021.001"]],
  [/reply-to address differs/i, ["T1684.001"]], [/script host executed from a network share/i, ["T1059.005"]], [/service account logon from an unexpected/i, ["T1078.002"]],
  [/service account token used from outside/i, ["T1550.001"]], [/shortcut file extracted/i, ["T1204.002"]], [/backup agent service started/i, ["T1543.003"]],
  [/hunt result: no persistence/i, ["T1547"]], [/contract shared with an external/i, ["T1537"]], [/sustained high cpu/i, ["T1496.001"]],
  [/blocked category|web-based email|bulk printing|server room|badge swipe|laptop reported lost|jailbroken|unapproved software|unusual api user agent|new saas service|peer-to-peer|500 errors/i, []],
  [/password spray/i, ["T1110.003"]], [/credential stuffing/i, ["T1110.004"]], [/brute force|repeated failed sign-ins|locked out|excessive requests to the login/i, ["T1110.001"]],
  [/mfa fatigue|mfa denied|repeated push/i, ["T1621"]], [/without pre-authentication/i, ["T1558.004"]], [/service ticket|kerberoast/i, ["T1558.003"]],
  [/directory replication/i, ["T1003.006"]], [/lsass/i, ["T1003.001"]], [/registry hive saved/i, ["T1003.002"]], [/browser credential/i, ["T1555.003"]],
  [/password manager vault/i, ["T1555.005"]], [/key vault secret/i, ["T1555.006"]], [/api token in a public repo/i, ["T1552.001"]],
  [/service account token used outside|anomalous token/i, ["T1550.001"]], [/session reused|cookie/i, ["T1550.004"]],
  [/oauth consent|third-party app granted/i, ["T1528"]], [/inbox rule|forwarding rule/i, ["T1564.008", "T1114.003"]],
  [/mfa method registered/i, ["T1098.005"]], [/service principal|access key created|credentials added to/i, ["T1098.001"]],
  [/iam user created/i, ["T1136.003", "T1098.003"]], [/role (activated|assignment)|owner role|global admin|added to .*privileged group|added to .*group/i, ["T1098.003"]],
  [/mailbox permission/i, ["T1098.002"]], [/local administrator|local admin|user added to local administrators/i, ["T1098.007"]], [/new user account created|account created/i, ["T1136"]],
  [/conditional access/i, ["T1556.009"]], [/cloudtrail logging/i, ["T1685.002"]], [/(audit|event|security) log cleared/i, ["T1685.005"]],
  [/defender|antivirus service stopped/i, ["T1685"]], [/firewall rule|allow inbound rdp|nsg/i, ["T1686"]], [/code signing/i, ["T1553.002"]],
  [/payload stored in a registry|registry value/i, ["T1112"]], [/regsvr32/i, ["T1218.010"]], [/rundll32/i, ["T1218.011"]], [/mshta/i, ["T1218.005"]],
  [/certutil/i, ["T1105"]], [/encoded powershell|powershell (downloads|execution policy)/i, ["T1059.001"]], [/macro|onenote|script executed from a downloaded|shortcut extracted/i, ["T1204.002"]],
  [/removable drive/i, ["T1091"]], [/psexec|service installed|new service/i, ["T1543.003", "T1569.002"]], [/web server process spawned|server-side script uploaded/i, ["T1505.003"]],
  [/script host from a network share/i, ["T1059.005"]], [/ci job piped|pipeline definition/i, ["T1195.002"]], [/dependency/i, ["T1195.001"]], [/deployment by the ci/i, ["T1610"]],
  [/scheduled task/i, ["T1053.005"]], [/run key|startup folder|startup/i, ["T1547.001"]], [/wmi (permanent|subscriptions?)/i, ["T1546.003"]],
  [/ssh key added/i, ["T1098.004", "T1611"]], [/privileged pod/i, ["T1610", "T1611"]], [/sudo/i, ["T1548.003"]], [/uac bypass/i, ["T1548.002"]],
  [/domain admin logon|service account logon on an unexpected/i, ["T1078.002"]], [/ntlm network logon|local administrator logons over the network/i, ["T1550.002"]],
  [/rdp from the vpn|remote desktop/i, ["T1021.001"]], [/administrative share|smb connection/i, ["T1021.002"]], [/many servers/i, ["T1021"]],
  [/scan|scanning|404s/i, ["T1595.002"]], [/port scan/i, ["T1046"]], [/group membership enumeration/i, ["T1069.002"]], [/wmi query for installed/i, ["T1518"]],
  [/sql injection|path traversal|vpn appliance exploit/i, ["T1190"]], [/html attachment builds/i, ["T1027.006"]], [/disk image attachment|macro-enabled attachment|password-protected archive|html attachment/i, ["T1566.001"]],
  [/display name|impersonation|payroll change request|lookalike/i, ["T1684.001"]], [/sms/i, ["T1660"]], [/phish|link|qr code|external file-sharing link|internal mailbox sending/i, ["T1566.002"]],
  [/kubernetes api accessed|inbound rdp allowed|vpn login|remote access from|exposed/i, ["T1133"]], [/sign-in|signed in|login|console|legacy authentication|impossible travel|anonymous ip|\btor\b/i, ["T1078.004"]],
  [/leaver|contract ended|break-glass/i, ["T1078"]], [/remote (support|access|assistance|session)/i, ["T1219"]], [/beacon|periodic|blocked country|newly registered|blacklisted|rare domain/i, ["T1071.001"]],
  [/dns (amplification)/i, ["T1498.002"]], [/http flood|traffic spike/i, ["T1499.002"]], [/dga|high-entropy dns|long dns/i, ["T1071.004"]],
  [/icmp/i, ["T1095"]], [/\btor\b/i, ["T1090.003"]], [/unusual port|contacted an external host/i, ["T1571"]], [/mining|miner|crypto/i, ["T1496.001"]],
  [/shadow cop|backup jobs deleted/i, ["T1490"]], [/ransom|mass file|new extension/i, ["T1486"]], [/usb/i, ["T1052.001"]],
  [/personal cloud|file-drop|file-sharing site|approved storage|uploaded externally|public ai tool/i, ["T1567.002"]], [/shared externally|public link/i, ["T1537"]],
  [/s3 download|storage container set to public|bucket policy/i, ["T1530"]], [/emailed externally|personal address|payment card|outbound ssh|large outbound|high outbound/i, ["T1048"]],
  [/archive created|password-protected archive/i, ["T1560.001"]], [/source repo|clone/i, ["T1213.003"]], [/sharepoint|mass download|file access/i, ["T1213.002"]],
  [/crm|customer ids|api response|large result set|database/i, ["T1213"]], [/bank account changed/i, ["T1565.001"]], [/hacking tool/i, ["T1588.002"]],
  [/eicar|malware|pua|quarantined|restored/i, ["T1204.002"]],
];
const mapSim = (rule: string) => { for (const [re, ids] of SIM_MAP) if (re.test(rule)) return ids; return []; };
for (const [re, ids] of SIM_MAP) for (const t of ids) if (attack[t]?.status !== "active") throw new Error(`SIM_MAP ${re}: ${t} is not an active ATT&CK technique`);

const TABLE_LS = new Map<string, string>(lsrc.filter(l => l.table).map(l => [l.table, l.id]));
const SRC_LS: [RegExp, string][] = [[/sysmon|edr|endpoint|process/i, "ls-sysmon"], [/security|4624|4625|wineventlog|ad\b|kerberos|domain/i, "ls-winsec"], [/email|mail|phish|gateway/i, "ls-email"],
  [/proxy|web gateway|url/i, "ls-proxy"], [/firewall|fw\b|netflow/i, "ls-firewall"], [/dns/i, "ls-dns"], [/sign-?in|entra|azure ad|idp|okta|identity/i, "ls-signin"], [/cloudtrail|aws/i, "ls-cloudtrail"],
  [/dlp/i, "ls-dlp"], [/waf|web server|access log|apache|nginx/i, "ls-web"], [/linux|ssh|auditd/i, "ls-linuxauth"], [/m365|office|o365|sharepoint|exchange/i, "ls-o365"], [/av\b|antivirus|defender av/i, "ls-av"],
  [/ndr|ids|zeek|suricata|network sensor/i, "ls-ndr"], [/k8s|kube/i, "ls-k8s"]];
const CLOCK = "2027-04-12";
const sevRank = (s: string) => ["LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(String(s).toUpperCase());

/* which library rules catch which simulator alerts (backtests) */
const ruleFiles = fs.readdirSync(path.join(ROOT, "data/detections/rules")).filter(f => f.endsWith(".yml")).sort();
const rules = ruleFiles.map(f => yaml.load(fs.readFileSync(path.join(ROOT, "data/detections/rules", f), "utf8")) as DetRule);
labelsFor(scenarios);
const catchers = new Map<string, Set<string>>();
// an alert counts as implemented by a rule when the rule's own events are that alert's evidence, or the rule was written
// for it (a `covers` positive it catches) — not when it merely fired elsewhere in the same incident
for (const r of rules) { const b = backtest(r, scenarios, lab); const pos = new Set(b.positives); for (const a of b.alerts) for (const k of a.labelled) (catchers.get(k) ?? catchers.set(k, new Set()).get(k)!).add(r.id); for (const k of b.caught) if (pos.has(k)) (catchers.get(k) ?? catchers.set(k, new Set()).get(k)!).add(r.id); }

type Entry = { category?: string; id: string; code: string | null; title: string; origin: "case" | "simulator"; records: string[]; attack: string[]; datasources: string[]; severity: string; implementedBy: string[]; status: string; owner: string; version: number; tuned: string; ads: Record<string, string> };
const byKey = new Map<string, Entry>();
function entry(rule: string, origin: Entry["origin"]): Entry {
  const k = `${origin}:${rule}`;
  let e = byKey.get(k);
  if (!e) {
    const m = rule.match(/^([A-Z][A-Z0-9]*-[0-9A-Z]+)\s+(.*)$/);
    e = { id: "cat-" + shortHash(k).slice(0, 8), code: m ? m[1] : null, title: m ? m[2] : rule, origin, records: [], attack: [], datasources: [], severity: "LOW", implementedBy: [], status: "production", owner: "per-soc-de", version: 1, tuned: CLOCK, ads: {} };
    byKey.set(k, e);
  }
  return e;
}
for (const o of J("cases/_order.json").files) for (const c of J(`cases/${o.file}.json`)) {
  const e = entry(String(c.rule), "case");
  e.records.push("case-" + String(c.id).toLowerCase());
  e.category ??= [c.grp, c.cat, ...(c.tags ?? [])].join(" ");
  for (const t of c.ttp ?? []) if (t[3] && attack[t[0]]?.status === "active" && !e.attack.includes(t[0])) e.attack.push(t[0]);
  const ls = SRC_LS.find(([re]) => re.test(`${c.src} ${c.rawsrc ?? ""} ${c.rule}`))?.[1]; if (ls && !e.datasources.includes(ls)) e.datasources.push(ls);
  if (sevRank(c.sev) > sevRank(e.severity)) e.severity = String(c.sev).toUpperCase();
}
for (const s of scenarios) { const L = labelsFor(scenarios).find(l => l.id === s.id)!; for (const a of s.alerts) {
  const e = entry(String(a.rule), "simulator");
  e.records.push(`alert-${s.id.toLowerCase()}-${a.id}`);
  e.category ??= String(a.type);
  for (const t of [...(a.truth?.attack ?? []), ...mapSim(a.rule)]) if (attack[t]?.status === "active" && !e.attack.includes(t)) e.attack.push(t);
  const al = L.alerts.find(x => x.key === `${s.id}#${a.id}`)!;
  for (const id of al.rows) { const ls = TABLE_LS.get(id.split(":")[0]); if (ls && !e.datasources.includes(ls)) e.datasources.push(ls); }
  if (!e.datasources.length) { const ls = TABLE_LS.get(({ email: "EmailEvents", sysmon: "Sysmon", wineventlog: "SecurityEvent" } as any)[a.f.find((p: any) => p[0] === "datasource")?.[1]]); if (ls) e.datasources.push(ls); }
  if (sevRank(a.sev) > sevRank(e.severity)) e.severity = String(a.sev).toUpperCase();
  // a direct hit counts only when the alert's technique is one the rule is written for (the evidence query of a
  // certutil alert also returns the Office launch before it, which does not make the Office rule a certutil rule)
  for (const r of catchers.get(`${s.id}#${a.id}`) ?? []) { const rr = rules.find(x => x.id === r)!; const ok = (rr.covers ?? []).some(c => new RegExp(c, "i").test(a.rule)) || !e.attack.length || e.attack.some(t => (rr.attack ?? []).includes(t)); if (ok && !e.implementedBy.includes(r)) e.implementedBy.push(r); }
} }
// case rules the case gives no technique for: same reviewed keyword map as the simulator
for (const e of byKey.values()) if (e.origin === "case" && !e.attack.length) e.attack.push(...mapSim(e.title));
// case rules: a library rule implements one when its `covers` names it, or when it uses the same data source and maps
// every technique (at least two) of the case rule (one shared technique alone is too loose: T1059.001 is in dozens of unrelated rules)
for (const e of byKey.values()) if (e.origin === "case") for (const r of rules) {
  const named = (r.covers ?? []).some(c => new RegExp(c, "i").test(e.title));
  const same = e.attack.length > 1 && e.attack.every(t => (r.attack ?? []).includes(t)) && ((r.datasources as string[]) ?? []).some(d => e.datasources.includes(d));
  if ((named || same) && !e.implementedBy.includes(r.id)) e.implementedBy.push(r.id);
}

/* generated ADS (spoiler-safe: no verdicts, no record-specific explanations) */
const BLIND: string[] = [
  "Lures that use links instead of attachments (or the reverse); messages delivered before the rule's indicators existed.",
  "Requests that bypass the proxy (VPN split tunnelling, mobile data); HTTPS without inspection hides the full URL.",
  "Payloads inside password-protected archives; files opened on unmanaged devices.",
  "Fraud carried out entirely by phone or from a lookalike domain that never touches the mailbox.",
  "Activity on hosts without the EDR agent or Sysmon (CMDB coverage gaps); in-memory techniques that never create a process.",
  "Hosts whose Security log is not forwarded; attacks that reuse already-stolen tickets or hashes without new authentication.",
  "Actions in other accounts or regions not covered by the trail; API calls made with temporary credentials from trusted automation.",
  "Attacks distributed across many sources or slowed below the threshold; protocols that bypass the identity provider.",
  "Data moved on unmanaged devices, printed on paper or photographed; files that are not labelled.",
  "Payloads in POST bodies or headers not written to access logs; TLS terminated after the logging point.",
  "Encrypted or tunnelled traffic on allowed ports; hosts that use an external resolver.",
  "Social engineering over the phone, with nothing written to logs until the remote tool is installed.",
];
const FPS: string[] = [
  "Marketing and supplier mail that looks urgent; newly onboarded vendors.", "New or rare but legitimate business sites.", "Partner documents with macros; internal templates.",
  "Real supplier bank changes, which must follow the call-back procedure.", "IT tooling (deployment, inventory, backup agents) documented in the CMDB.", "Admins and service accounts doing their job — check the CMDB owner and the change calendar.",
  "Infrastructure-as-code pipelines and the cloud team's ticketed changes.", "Travel, VPN egress points and mobile networks; users with an old password saved on a device.",
  "Approved transfers to customers and auditors; approved encrypted devices.", "Security scanners run by the vulnerability team; broken links.", "CDN, AV reputation and telemetry lookups.", "Approved remote-support sessions with a ticket.",
];
const PRIORITY: Record<string, string> = { CRITICAL: "Critical — page the on-call L2 immediately.", HIGH: "High — triage within 30 minutes.", MEDIUM: "Medium — triage within 4 hours.", LOW: "Low — review within the business day." };
for (const e of byKey.values()) {
  const pbi = playbookIndex(e.title, e.category ?? ""); const pb = pbs[pbi];
  const ds = e.datasources.map(d => lsrc.find(l => l.id === d)).filter(Boolean);
  const tech = e.attack.map(t => `${t} ${attack[t].name}`);
  e.ads = {
    goal: `Detect the behaviour this rule is named for — “${e.title}”${e.attack.length ? ` — as a sign of ${attack[e.attack[0]].name}` : ""}.`,
    categorization: e.attack.length ? `${tech.join("; ")} (tactics: ${[...new Set(e.attack.flatMap(t => attack[t].tactics))].join(", ")}).` : "No ATT&CK technique applies (policy, physical or operational signal).",
    strategy: `${e.code ? `Vendor rule ${e.code} ` : "The rule "}fires on records from ${ds.length ? ds.map(d => d.name).join(" and ") : "the alert source"} that match the behaviour above.${e.implementedBy.length ? ` Executable logic for the same behaviour is in the library: ${e.implementedBy.join(", ")}.` : " There is no executable library rule for it yet — candidate for detection engineering."}`,
    technical: ds.length ? ds.map(d => `${d.name}: ${d.parser}, collected by ${d.transport}.`).join(" ") : "Alert raised by the security product itself; open the raw event in the case for the fields.",
    blindspots: BLIND[pbi], falsepositives: FPS[pbi],
    validation: `Replay one of this rule's records in the query lab (evidence tab) or emulate the behaviour on a lab host; the alert must fire once.${e.implementedBy.length ? ` Backtests of ${e.implementedBy.join(", ")} cover it.` : ""}`,
    priority: PRIORITY[e.severity] ?? PRIORITY.MEDIUM,
    response: pb[1].slice(0, 3).join(" "),
    resources: `Playbook: ${pb[0]}.${e.attack.length ? ` ATT&CK: ${e.attack.join(", ")}.` : ""}`,
  };
}
for (const e of byKey.values()) delete e.category;
const out = [...byKey.values()].sort((a, b) => a.origin.localeCompare(b.origin) || (a.code ?? a.title).localeCompare(b.code ?? b.title));
fs.writeFileSync(path.join(ROOT, "data/detections/catalog.json"), JSON.stringify({ note: "Every rule that fires in CaseDesk or the simulator, documented with an ADS (generated, spoiler-safe). Executable rules: data/detections/rules/*.yml. Regenerate: node scripts/migrate/detection-catalog.ts", rules: out }, null, 1) + "\n");
console.log(`catalogue: ${out.length} rules (${out.filter(e => e.origin === "case").length} case, ${out.filter(e => e.origin === "simulator").length} simulator) · with ATT&CK ${out.filter(e => e.attack.length).length} · implemented by library ${out.filter(e => e.implementedBy.length).length}`);
const unmapped = out.filter(e => e.origin === "simulator" && !e.attack.length).map(e => e.title);
console.log("simulator rules without ATT&CK:", unmapped.length, unmapped.join(" | "));
