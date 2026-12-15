/**
 * Offline artifact explainer: paste a log line, command, URL, header, hash or encoded blob and get what each piece
 * means for a SOC analyst. Pure and deterministic; reference tables live here, event IDs / ATT&CK names / CVE
 * titles / company entities come from the coach knowledge base when it is loaded.
 */

export type Level = "info" | "warn" | "bad";
export interface Finding { kind: string; value: string; title: string; detail: string; level: Level; links?: [string, string][] }
export interface ExplainKB {
  events?: Record<string, [string, string]>;     // "4625" → [title, note]
  attack?: Record<string, string>;               // "T1059.001" → name
  cves?: Record<string, string>;                 // "CVE-2021-44228" → title
  entities?: Record<string, [string, string]>;   // entity id → [type, label]
  byLabel?: Record<string, string>;              // lower-case label → entity id
}

export const PORTS: Record<number, [string, string, Level?]> = {
  20: ["FTP data", "Clear-text file transfer."], 21: ["FTP", "Clear-text logins and files; prefer SFTP.", "warn"], 22: ["SSH", "Remote shell; watch brute force and new keys."], 23: ["Telnet", "Clear-text remote shell: should not exist on a modern network.", "bad"],
  25: ["SMTP", "Mail between servers; workstations sending on 25 suggest spam bots.", "warn"], 53: ["DNS", "Name lookups; long or many TXT queries can be tunnelling."], 67: ["DHCP server", "A second DHCP server is a rogue DHCP sign."], 68: ["DHCP client", "Address requests."], 69: ["TFTP", "No authentication; used to move tools and configs.", "warn"],
  80: ["HTTP", "Unencrypted web: credentials and content are readable."], 88: ["Kerberos", "Domain authentication; TGS requests with RC4 (0x17) suggest Kerberoasting."], 110: ["POP3", "Clear-text mail retrieval.", "warn"], 123: ["NTP", "Time sync; large NTP replies to one victim = amplification."],
  135: ["MS RPC", "Endpoint mapper; lateral movement (WMI, DCOM) starts here."], 137: ["NetBIOS name", "Broadcast name lookups; spoofed answers = NBNS poisoning."], 138: ["NetBIOS datagram", "Legacy Windows browsing."], 139: ["NetBIOS session", "Old SMB transport."], 143: ["IMAP", "Mailbox access."],
  161: ["SNMP", "Device management; 'public'/'private' communities are default credentials.", "warn"], 162: ["SNMP trap", "Device alerts."], 389: ["LDAP", "Directory queries; bulk queries from a workstation = AD reconnaissance."], 443: ["HTTPS", "Encrypted web; look at SNI, certificate and timing, not content."],
  445: ["SMB", "Windows file sharing; never expose to the internet; many SYNs to 445 = worm or lateral movement.", "warn"], 465: ["SMTPS", "Mail submission over TLS."], 502: ["Modbus", "Industrial control, no authentication: writes (function 5/6/15/16) change the process.", "warn"], 514: ["Syslog", "Log shipping, often clear text."],
  587: ["SMTP submission", "Authenticated mail sending."], 636: ["LDAPS", "LDAP over TLS."], 993: ["IMAPS", "Mailbox access over TLS."], 995: ["POP3S", "Mail retrieval over TLS."], 1433: ["MS SQL", "Database; should not be reachable from user networks.", "warn"], 1521: ["Oracle DB", "Database listener."],
  1900: ["SSDP", "UPnP discovery: normal LAN noise; on the internet it is an amplification vector."], 3306: ["MySQL", "Database.", "warn"], 3389: ["RDP", "Remote desktop; from the internet = brute force target; inside = lateral movement.", "warn"], 4444: ["4444/tcp", "Default Metasploit listener port: treat as suspicious.", "bad"],
  5353: ["mDNS", "Local name discovery (normal LAN noise)."], 5355: ["LLMNR", "Fallback name resolution; spoofed answers capture hashes (Responder).", "warn"], 5432: ["PostgreSQL", "Database."], 5900: ["VNC", "Remote desktop, often weakly protected.", "warn"],
  5985: ["WinRM (HTTP)", "PowerShell remoting; lateral movement path.", "warn"], 5986: ["WinRM (HTTPS)", "PowerShell remoting over TLS."], 6379: ["Redis", "Often unauthenticated; exposed Redis is a common compromise.", "warn"], 8080: ["HTTP alternate", "Proxies, admin panels, dev servers."], 8443: ["HTTPS alternate", "Admin consoles."],
  9200: ["Elasticsearch", "Exposed clusters leak data.", "warn"], 3333: ["3333/tcp", "Common Stratum (crypto-mining pool) port.", "warn"], 14444: ["14444/tcp", "Common Monero mining pool port.", "warn"], 27017: ["MongoDB", "Exposed databases leak data.", "warn"],
};
export const LOGON_TYPES: Record<string, string> = { "2": "Interactive (at the keyboard)", "3": "Network (SMB, shares — the usual lateral-movement type)", "4": "Batch (scheduled task)", "5": "Service", "7": "Unlock", "8": "NetworkCleartext (password sent in clear, e.g. IIS basic auth)", "9": "NewCredentials (runas /netonly — pass-the-hash tools use it)", "10": "RemoteInteractive (RDP)", "11": "CachedInteractive (offline domain logon)" };
export const NTSTATUS: Record<string, string> = { "0xc0000064": "User name does not exist (enumeration or spraying with bad names)", "0xc000006a": "Wrong password for a valid user", "0xc000006d": "Bad user name or password (generic)", "0xc000006f": "Logon outside allowed hours", "0xc0000070": "Logon from an unauthorised workstation", "0xc0000071": "Password expired", "0xc0000072": "Account disabled", "0xc0000193": "Account expired", "0xc0000224": "User must change password at next logon", "0xc0000234": "Account locked out", "0xc0000133": "Clock skew between DC and client" };
export const KERB_ETYPES: Record<string, [string, Level]> = { "0x17": ["RC4-HMAC — weak; a TGS with RC4 for a service account is the Kerberoasting signal", "warn"], "0x12": ["AES256 — normal", "info"], "0x11": ["AES128 — normal", "info"], "0x1": ["DES — obsolete, should never appear", "bad"], "0x3": ["DES — obsolete, should never appear", "bad"] };
const LOLBINS: [RegExp, string, string, Level][] = [
  [/\bcertutil(\.exe)?\b.*-(urlcache|decode|encode)/i, "certutil download/decode", "certutil fetching or decoding files is a classic living-off-the-land download (T1105 / T1140).", "bad"],
  [/\bmshta(\.exe)?\b/i, "mshta", "Runs HTML applications (.hta) — often used to launch script from a link or file (T1218.005).", "warn"],
  [/\brundll32(\.exe)?\b/i, "rundll32", "Runs DLL exports; a DLL from a user folder or a URL is suspicious (T1218.011).", "warn"],
  [/\bregsvr32(\.exe)?\b.*\/i:\s*https?:/i, "regsvr32 /i:http (Squiblydoo)", "Loads a remote scriptlet (T1218.010).", "bad"],
  [/\bbitsadmin\b.*\/transfer/i, "bitsadmin transfer", "Background download of a file (T1197).", "warn"],
  [/\bwmic\b.*(process\s+call\s+create|\/node:)/i, "wmic remote process", "Process creation, often on another host (T1047).", "warn"],
  [/(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{16,})/i, "PowerShell -EncodedCommand", "Base64 (UTF-16LE) command: decoded below if present (T1059.001 / T1027).", "warn"],
  [/\b(iex|invoke-expression)\b|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b/i, "PowerShell download-and-run", "Downloads and runs code in memory (T1059.001 / T1105).", "bad"],
  [/-(w|windowstyle)\s+hidden|-nop\b|-noprofile|-exec(utionpolicy)?\s+bypass/i, "PowerShell stealth flags", "Hidden window / no profile / bypassed policy: typical of malicious launchers.", "warn"],
  [/vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete/i, "Shadow copies deleted", "Ransomware removes backups before encrypting (T1490).", "bad"],
  [/wevtutil(\.exe)?\s+cl\b|clear-eventlog/i, "Event log cleared", "Anti-forensics (T1070.001); Security event 1102 records it.", "bad"],
  [/\bnet1?\s+user\s+\S+\s+\S+\s+\/add\b/i, "net user /add", "Creates a local account (T1136.001).", "warn"],
  [/\bnet1?\s+(localgroup\s+administrators|group\s+"?domain admins"?)\s+\S+\s+\/add/i, "Added to an admin group", "Privilege escalation / persistence (T1098).", "bad"],
  [/\bnltest\b.*\/(dclist|domain_trusts)|\bnet\s+group\s+"?domain admins"?|\bwhoami\s+\/(all|priv)|adfind/i, "Domain reconnaissance", "Discovering domain controllers, admins or trusts (T1087 / T1482).", "warn"],
  [/procdump.*lsass|comsvcs(\.dll)?.*minidump|sekurlsa|mimikatz|lsass\.dmp/i, "LSASS credential dumping", "Reading credentials from LSASS memory (T1003.001).", "bad"],
  [/ntdsutil.*(ifm|snapshot)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|system|security)/i, "Credential database copy", "Copying NTDS.dit or the SAM/SYSTEM hives (T1003.002 / .003).", "bad"],
  [/\bschtasks(\.exe)?\s+\/create/i, "Scheduled task created", "Persistence or remote execution (T1053.005); Security event 4698.", "warn"],
  [/\bpsexec|\\\\[\w.-]+\\admin\$/i, "PsExec / ADMIN$", "Remote service execution over SMB (T1569.002 / T1021.002).", "warn"],
  [/msiexec(\.exe)?\s+.*\/q.*https?:/i, "msiexec from a URL", "Silent install of a remote package (T1218.007).", "bad"],
  [/\b(cscript|wscript)(\.exe)?\b.*\.(js|vbs|jse|vbe)\b/i, "Windows Script Host", "Runs JScript/VBScript — common in phishing attachments (T1059.005/.007).", "warn"],
  [/curl\s+.*\|\s*(ba)?sh|wget\s+.*-O-?\s*\|\s*(ba)?sh/i, "curl | sh", "Downloads and runs a script in one step.", "bad"],
  [/bash\s+-i\s*>&\s*\/dev\/tcp|nc(at)?\s+.*-e\s+\/bin\/(ba)?sh|python.*socket.*subprocess/i, "Reverse shell", "Interactive shell sent to a remote host (T1059.004).", "bad"],
  [/base64\s+(-d|--decode).*\|\s*(ba)?sh/i, "base64 -d | sh", "Obfuscated script run directly.", "bad"],
  [/chmod\s+\+x\s+\/(tmp|dev\/shm)\//i, "Executable in /tmp", "Tools dropped into world-writable folders.", "warn"],
  [/crontab\s+-|\/etc\/cron/i, "Cron change", "Linux persistence (T1053.003).", "warn"],
  [/authorized_keys/i, "SSH authorized_keys", "New SSH keys = persistence (T1098.004).", "warn"],
  [/new-inboxrule|set-inboxrule|forwardto|redirectto/i, "Mailbox rule", "Rules that hide or forward mail are a BEC hallmark (T1564.008 / T1114.003).", "warn"],
];
const PATHS: [RegExp, string, Level][] = [
  [/\\appdata\\local\\temp\\|\\windows\\temp\\|\/tmp\/|\/dev\/shm\//i, "Runs from a temporary folder — legitimate software rarely does.", "warn"],
  [/\\users\\public\\|\\programdata\\[^\\]+\.(exe|dll|ps1)/i, "Executable in a world-writable folder.", "warn"],
  [/\\appdata\\roaming\\[^\\]+\.(exe|dll|bat|ps1|vbs)/i, "Executable in AppData\\Roaming: check what installed it.", "warn"],
  [/\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|bat|cmd|hta|lnk)\b/i, "Double extension — a disguised executable.", "bad"],
  [/\.(iso|img|vhdx?|lnk|hta|one|scr|jse?|vbe?|wsf)\b/i, "File type commonly abused for initial access (bypasses Mark-of-the-Web or runs script).", "warn"],
  [/\\currentversion\\run(once)?\b/i, "Registry Run key — starts a program at logon (T1547.001).", "warn"],
  [/image file execution options|\\winlogon\\(shell|userinit)/i, "Registry hijack point (IFEO / Winlogon) — persistence (T1546.012 / T1547.004).", "bad"],
];
const AGENTS: [RegExp, string, Level][] = [
  [/sqlmap/i, "sqlmap — automated SQL injection tool", "bad"], [/nikto/i, "Nikto web scanner", "bad"], [/nmap|masscan|zgrab/i, "Port / service scanner", "warn"], [/wpscan/i, "WordPress scanner", "warn"], [/hydra|medusa/i, "Password brute-force tool", "bad"],
  [/gobuster|dirbuster|ffuf|feroxbuster/i, "Directory brute-force tool", "warn"], [/python-requests|go-http-client|curl\/|wget\//i, "Script or command-line client (not a browser) — fine for APIs, odd for a login page", "info"], [/nuclei/i, "Nuclei vulnerability scanner", "warn"],
];
const HTTP: Record<string, string> = { "200": "OK — the request succeeded (for an attack: it may have worked)", "201": "Created", "204": "No content", "301": "Moved permanently", "302": "Redirect — after a login POST it usually means success", "304": "Not modified", "400": "Bad request — malformed input, common during fuzzing", "401": "Unauthorised — failed authentication", "403": "Forbidden — blocked (WAF or permissions)", "404": "Not found — many in a row = directory brute force", "405": "Method not allowed", "429": "Too many requests — rate limiting kicked in", "500": "Server error — injected input often breaks the query", "502": "Bad gateway", "503": "Service unavailable" };

const p2 = (n: number) => String(n).padStart(2, "0");
function ipClass(ip: string): [string, Level] {
  const o = ip.split(".").map(Number);
  if (o.some(x => x > 255)) return ["Not a valid IPv4 address", "info"];
  if (o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168)) return ["Private (RFC 1918) — an internal host", "info"];
  if ((o[0] === 192 && o[1] === 0 && o[2] === 2) || (o[0] === 198 && o[1] === 51 && o[2] === 100) || (o[0] === 203 && o[1] === 0 && o[2] === 113)) return ["Documentation range (RFC 5737) — in this training it plays the role of an external, internet address", "info"];
  if (o[0] === 127) return ["Loopback — the machine itself", "info"];
  if (o[0] === 169 && o[1] === 254) return ["Link-local (APIPA) — the host failed to get a DHCP address", "warn"];
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return ["Carrier-grade NAT (RFC 6598)", "info"];
  if (o[0] >= 224 && o[0] <= 239) return ["Multicast", "info"];
  if (ip === "255.255.255.255" || o[3] === 255) return ["Broadcast", "info"];
  if (o[0] === 0) return ["'This network' / unspecified", "info"];
  return ["Public internet address — check reputation and whether the business talks to it", "warn"];
}
function b64decode(s: string): Uint8Array | null {
  try { const t = s.replace(/-/g, "+").replace(/_/g, "/"); const pad = t + "===".slice((t.length + 3) % 4); const bin = typeof atob === "function" ? atob(pad) : Buffer.from(pad, "base64").toString("latin1"); return Uint8Array.from(bin, c => c.charCodeAt(0)); } catch { return null; }
}
const printable = (s: string) => s.length > 0 && [...s].filter(c => /[\x20-\x7e\t\r\n]/.test(c)).length / s.length > 0.9;
function decodeBlob(s: string): { text: string; enc: string } | null {
  const b = b64decode(s); if (!b || b.length < 6) return null;
  if (b.length % 2 === 0 && b.length >= 8 && [...b].filter((x, i) => i % 2 === 1 && x === 0).length >= b.length / 2 * 0.9) {
    let t = ""; for (let i = 0; i < b.length; i += 2) t += String.fromCharCode(b[i] | (b[i + 1] << 8)); if (printable(t)) return { text: t, enc: "UTF-16LE (PowerShell -EncodedCommand format)" };
  }
  const t = [...b].map(x => String.fromCharCode(x)).join(""); if (printable(t)) return { text: t, enc: "ASCII / UTF-8" };
  return null;
}
const defang = (u: string) => u.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
const enc = encodeURIComponent;

export function explain(input: string, kb: ExplainKB = {}): Finding[] {
  const text = String(input || "").slice(0, 20000), low = text.toLowerCase();
  const out: Finding[] = []; const seen = new Set<string>();
  const add = (f: Finding) => { const k = f.kind + "|" + f.value.toLowerCase(); if (!seen.has(k)) { seen.add(k); out.push(f); } };
  const ti = (v: string): [string, string] => ["Look it up in Threat Intel", `practice.html#ti/${enc(v)}`];

  /* encoded blobs first (they may contain more artifacts, which are explained too) */
  const decoded: string[] = [];
  for (const m of text.matchAll(/(?:^|[\s"'=:(])((?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)(?=$|[\s"');,])/g)) {
    const blob = m[1]; if (/^[a-f0-9]+$/i.test(blob) || /^[A-Za-z]+$/.test(blob)) continue;
    const d = decodeBlob(blob); if (!d) continue;
    decoded.push(d.text);
    add({ kind: "Base64", value: blob.length > 60 ? blob.slice(0, 57) + "…" : blob, title: `Base64 → ${d.enc}`, detail: d.text.slice(0, 600), level: d.enc.startsWith("UTF-16") ? "warn" : "info" });
  }
  /* JWT */
  for (const m of text.matchAll(/\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g)) {
    const [h, p] = m[0].split("."); const hd = decodeBlob(h)?.text ?? "", pd = decodeBlob(p)?.text ?? "";
    add({ kind: "JWT", value: m[0].slice(0, 40) + "…", title: /"alg"\s*:\s*"none"/i.test(hd) ? "JSON Web Token with alg \"none\" — unsigned, must be rejected" : "JSON Web Token (decoded header and claims)", detail: `${hd}\n${pd}`.slice(0, 600), level: /"alg"\s*:\s*"none"/i.test(hd) ? "bad" : "info" });
  }
  const all = [text, ...decoded].join("\n"), allLow = all.toLowerCase();

  /* commands and paths */
  for (const [re, title, detail, level] of LOLBINS) if (re.test(all)) add({ kind: "Command", value: (all.match(re)?.[0] ?? title).slice(0, 80), title, detail, level });
  for (const [re, detail, level] of PATHS) { const m = all.match(re); if (m) add({ kind: "Path", value: m[0].slice(0, 80), title: "Suspicious location or file type", detail, level }); }
  for (const [re, title, level] of AGENTS) { const m = all.match(re); if (m && /user[-_ ]?agent|ua=|mozilla|\/\d|request|http/i.test(all)) add({ kind: "User agent", value: m[0], title, detail: "Seen in the User-Agent / client string.", level }); }

  /* URLs, domains, emails */
  for (const m of all.matchAll(/\bhttps?:\/\/[^\s"'<>]+/gi)) {
    const u = m[0].replace(/[),.;]+$/, ""); let host = ""; try { host = new URL(u).hostname; } catch { host = u.split("/")[2] ?? ""; }
    const flags = [/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && "points to a raw IP (no domain)", /xn--/i.test(host) && "punycode (possible look-alike)", /@/.test(u.split("/")[2] ?? "") && "contains '@' before the host (user-info trick)", u.length > 150 && "very long", /\.(exe|dll|ps1|hta|js|vbs|zip|iso|lnk)(\?|$)/i.test(u) && "downloads an executable or archive", /login|verify|secure|account|update|password/i.test(u) && "credential-themed words"].filter(Boolean) as string[];
    add({ kind: "URL", value: u.slice(0, 120), title: `URL on ${host}`, detail: `Defanged: ${defang(u).slice(0, 160)}${flags.length ? "\nFlags: " + flags.join("; ") : ""}`, level: flags.length >= 2 ? "bad" : flags.length ? "warn" : "info", links: [ti(host)] });
  }
  for (const m of all.matchAll(/\b[\w.+-]+@([\w-]+\.)+[a-z]{2,}\b/gi)) {
    const d = m[0].split("@")[1].toLowerCase(); const corp = /corp\.example$/.test(d);
    add({ kind: "Email", value: m[0], title: corp ? "Company mailbox" : "External address", detail: corp ? "An address in the training company's domain." : /c0rp|corp-|-corp|rnail|micros0ft|paypa1/i.test(d) ? "Look-alike of a trusted domain — classic phishing." : "Check the domain age, SPF/DKIM/DMARC and whether you do business with it.", level: /c0rp|corp-|-corp|rnail|micros0ft|paypa1/i.test(d) ? "bad" : "info", links: corp ? undefined : [ti(d)] });
  }
  /* email authentication results */
  for (const m of allLow.matchAll(/\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|temperror|permerror)\b/g)) {
    const bad = /fail/.test(m[2]);
    add({ kind: "Email auth", value: `${m[1]}=${m[2]}`, title: `${m[1].toUpperCase()} ${m[2]}`, detail: m[1] === "spf" ? "SPF checks the sending server is allowed for the envelope domain." + (bad ? " A fail means it is not — spoofing or misconfigured relay." : "") : m[1] === "dkim" ? "DKIM proves the message was signed by the domain and not changed." + (bad ? " A fail means altered or forged." : "") : "DMARC requires SPF or DKIM to pass AND align with the visible From domain." + (bad ? " A fail on a known brand is a strong phishing sign." : ""), level: bad ? "bad" : m[2] === "pass" ? "info" : "warn" });
  }
  /* IPs and ports */
  for (const m of all.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
    const [t, lv] = ipClass(m[0]); const eid = kb.byLabel?.[m[0]];
    add({ kind: "IP", value: m[0], title: t, detail: lv === "warn" ? "Pivot: who else talked to it, when did it start, and is it in threat intel?" : "Pivot on it in Log Search to see every connection.", level: lv, links: [ti(m[0]), ["Search the logs", `practice.html#logs/${enc(m[0])}`], ...(eid ? [["Company record", `entity/${kb.entities![eid][0]}/${eid}.html`] as [string, string]] : [])] });
  }
  for (const m of all.matchAll(/\b(?:dst_?port|dpt|dport|destination port|port|:)\s*[=:]?\s*(\d{2,5})\b/gi)) { const n = +m[1]; const p = PORTS[n]; if (p) add({ kind: "Port", value: String(n), title: `${n} — ${p[0]}`, detail: p[1], level: p[2] ?? "info" }); }
  /* hashes */
  for (const m of all.matchAll(/\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b|\b[a-f0-9]{128}\b/gi)) {
    const t = { 32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512" }[m[0].length as 32 | 40 | 64 | 128];
    add({ kind: "Hash", value: m[0], title: `${t} hash`, detail: t === "MD5" || t === "SHA-1" ? "Weak for integrity but still fine to look up. Prefer SHA-256 for blocking." : "Look it up in threat intel and the sandbox; block by hash only if it is malicious.", level: "info", links: [ti(m[0]), ["Sandbox report", `practice.html#sandbox/${enc(m[0])}`]] });
  }
  /* Windows logon details */
  const ev = [...all.matchAll(/\b(?:event\s*id|eventid|event_id|eid|event)\s*[=:]?\s*(\d{1,5})\b/gi)].map(m => m[1]);
  for (const m of all.matchAll(/\b(4[67]\d\d|1102|7045|4104|4103|5140|5145|5156|1149)\b/g)) ev.push(m[1]);
  for (const id of new Set(ev)) { const e = kb.events?.[id]; if (e) add({ kind: "Event ID", value: id, title: `${id} — ${e[0]}`, detail: e[1] || "Windows / Sysmon event.", level: /1102|4720|4728|4732|4756|7045|4698/.test(id) ? "warn" : "info" }); }
  for (const m of all.matchAll(/\blogon\s*type\s*[=:]?\s*(\d{1,2})\b/gi)) { const t = LOGON_TYPES[m[1]]; if (t) add({ kind: "Logon type", value: m[1], title: `Logon type ${m[1]}`, detail: t, level: m[1] === "10" || m[1] === "9" ? "warn" : "info" }); }
  for (const m of allLow.matchAll(/\b0xc0000[0-9a-f]{3}\b/g)) { const t = NTSTATUS[m[0]]; if (t) add({ kind: "Status code", value: m[0], title: "Windows logon failure reason", detail: t, level: m[0] === "0xc0000064" || m[0] === "0xc0000234" ? "warn" : "info" }); }
  for (const m of allLow.matchAll(/\b(?:ticket\s*encryption\s*type|etype|encryption)\s*[=:]?\s*(0x[0-9a-f]{1,2})\b/g)) { const t = KERB_ETYPES[m[1]]; if (t) add({ kind: "Kerberos", value: m[1], title: `Ticket encryption ${m[1]}`, detail: t[0], level: t[1] }); }
  /* HTTP status codes in web log shape */
  for (const m of all.matchAll(/"\s(\d{3})\s\d+|\bstatus\s*[=:]\s*(\d{3})\b|HTTP\/1\.[01]"?\s(\d{3})\b/g)) { const c = m[1] ?? m[2] ?? m[3]; if (HTTP[c]) add({ kind: "HTTP status", value: c, title: `HTTP ${c}`, detail: HTTP[c], level: /^(401|403|500)$/.test(c) ? "warn" : "info" }); }
  /* DNS */
  for (const m of all.matchAll(/\b(?:qtype|query\s*type|type)\s*[=:]?\s*(TXT|NULL|ANY|AAAA|MX|CNAME|A)\b/g)) add({ kind: "DNS", value: m[1], title: `DNS ${m[1]} record`, detail: m[1] === "TXT" || m[1] === "NULL" ? "Can carry arbitrary data: many long TXT lookups to one domain = DNS tunnelling." : m[1] === "ANY" ? "ANY queries are used for amplification attacks." : "Normal record type.", level: m[1] === "TXT" || m[1] === "NULL" || m[1] === "ANY" ? "warn" : "info" });
  for (const m of all.matchAll(/\b([a-z0-9]{25,})\.([\w-]+\.)+[a-z]{2,}\b/gi)) add({ kind: "DNS", value: m[0].slice(0, 80), title: "Very long random-looking subdomain", detail: "High-entropy labels are typical of DNS tunnelling or DGA domains.", level: "warn" });
  /* ATT&CK, CVE */
  for (const m of all.matchAll(/\bT\d{4}(?:\.\d{3})?\b/g)) add({ kind: "ATT&CK", value: m[0], title: `${m[0]}${kb.attack?.[m[0]] ? " — " + kb.attack[m[0]] : ""}`, detail: "MITRE ATT&CK technique.", level: "info", links: [["MITRE ATT&CK (needs internet)", `https://attack.mitre.org/techniques/${m[0].replace(".", "/")}/`]] });
  for (const m of all.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) { const id = m[0].toUpperCase(); add({ kind: "CVE", value: id, title: `${id}${kb.cves?.[id] ? " — " + kb.cves[id] : ""}`, detail: "Check whether the company runs the affected version (Asset Inventory → Vulnerabilities) and whether it is in CISA KEV.", level: "warn", links: [["Asset Inventory", "practice.html#assets"]] }); }
  /* epoch timestamps */
  for (const m of all.matchAll(/\b(1[5-9]\d{8})(\d{3})?\b/g)) { const ms = +m[1] * 1000 + (m[2] ? +m[2] : 0); const d = new Date(ms); add({ kind: "Timestamp", value: m[0], title: "Unix epoch time", detail: `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} UTC`, level: "info" }); }
  /* company entities: hosts, accounts, mailboxes, domains */
  if (kb.byLabel) for (const tok of new Set(all.match(/[A-Za-z0-9][A-Za-z0-9._@-]{2,}/g) ?? [])) { const id = kb.byLabel[tok.toLowerCase()]; if (id && !/^ip-/.test(id)) { const [type, label] = kb.entities![id]; add({ kind: "Company", value: label, title: `${type === "account" ? "Account" : type === "host" ? "Host" : type === "mailbox" ? "Mailbox" : type === "indicator" ? "Known indicator" : type[0].toUpperCase() + type.slice(1)}: ${label}`, detail: "A record of the training company — open it to see owner, department, related alerts and links.", level: type === "indicator" ? "warn" : "info", links: [["Open the record", `entity/${type}/${id}.html`]] }); } }
  /* query language */
  if (/^\s*(index|sourcetype)\s*=|\|\s*(stats|table|eval|where)\b/i.test(text) && !/^\s*\w+\s*\|\s*(where|summarize|project)/i.test(text)) add({ kind: "Query", value: "SPL", title: "This looks like Splunk SPL", detail: "Run it in Log Search (SentinelDesk) or the Query Lab free search.", level: "info", links: [["Run in Log Search", `practice.html#logs/${enc(text.trim().slice(0, 500))}`]] });
  else if (/^\s*[A-Z][A-Za-z]+\s*\|\s*(where|summarize|project|extend|take)\b/.test(text)) add({ kind: "Query", value: "KQL", title: "This looks like Microsoft KQL", detail: "Run it in the Query Lab free search (SPL, KQL and Sigma).", level: "info", links: [["Query Lab free search", "practice.html#lab/free"]] });
  const order: Record<Level, number> = { bad: 0, warn: 1, info: 2 };
  return out.sort((a, b) => order[a.level] - order[b.level]).slice(0, 60);
}
