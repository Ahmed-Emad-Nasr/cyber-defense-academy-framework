/**
 * Phase 8 — Windows analyst workstation model built from one host's real log rows (Sysmon, Security, AV, DLP):
 * Event Viewer entries with XML, process list and tree, Autoruns-style persistence, services, scheduled tasks,
 * a registry tree, an NTFS-like file tree, Defender history, browsing history and a PowerShell console. Pure.
 */
export interface Row { ref: string; table: string; r: Record<string, any> }
const SYSMON: Record<string, string> = { "1": "Process creation", "3": "Network connection", "7": "Image loaded", "8": "CreateRemoteThread", "10": "Process access", "11": "File created", "12": "Registry object added or deleted", "13": "Registry value set", "22": "DNS query", "23": "File delete archived" };
const SEC: Record<string, string> = { "4624": "An account was successfully logged on", "4625": "An account failed to log on", "4648": "A logon was attempted using explicit credentials", "4672": "Special privileges assigned to new logon", "4688": "A new process has been created", "4698": "A scheduled task was created", "4720": "A user account was created", "4732": "A member was added to a security-enabled local group", "4768": "A Kerberos TGT was requested", "4769": "A Kerberos service ticket was requested", "1102": "The audit log was cleared", "7045": "A service was installed in the system", "5140": "A network share object was accessed", "4662": "An operation was performed on an object" };
export interface WinEvent { ref: string; log: "Security" | "System" | "Sysmon" | "Defender" | "DLP"; id: string; time: string; desc: string; r: Record<string, any> }

export function winModel(host: string, rows: Row[]) {
  const t = (r: Record<string, any>) => String(r.TimeGenerated ?? "");
  const events: WinEvent[] = rows.map(x => {
    const id = String(x.r.EventID ?? "");
    if (x.table === "Sysmon") return { ref: x.ref, log: "Sysmon" as const, id, time: t(x.r), desc: SYSMON[id] ?? `Sysmon event ${id}`, r: x.r };
    if (x.table === "SecurityEvent") return { ref: x.ref, log: id === "7045" ? "System" as const : "Security" as const, id, time: t(x.r), desc: String(x.r.Activity ?? SEC[id] ?? `Event ${id}`), r: x.r };
    if (x.table === "AVEvents") return { ref: x.ref, log: "Defender" as const, id: /remov|quarant|block/i.test(String(x.r.Action)) ? "1117" : "1116", time: t(x.r), desc: `${x.r.ThreatName} — ${x.r.Action ?? ""}`, r: x.r };
    return { ref: x.ref, log: "DLP" as const, id: "DLP", time: t(x.r), desc: `${x.r.Policy ?? "DLP"} — ${x.r.Action ?? ""}`, r: x.r };
  }).sort((a, b) => b.time.localeCompare(a.time));
  const sy = (id: string) => events.filter(e => e.log === "Sysmon" && e.id === id);
  const procs = sy("1").map(e => e.r);
  const base = (p: string) => String(p ?? "").split("\\").pop() ?? "";
  const runKeys = sy("13").filter(e => /\\(Run|RunOnce|Winlogon|Image File Execution Options|Services)\\/i.test(String(e.r.TargetObject))).map(e => e.r);
  const services = events.filter(e => e.id === "7045").map(e => e.r);
  const tasks = events.filter(e => e.id === "4698").map(e => e.r);
  const startup = sy("11").filter(e => /\\Start Menu\\Programs\\Startup\\/i.test(String(e.r.TargetFilename))).map(e => e.r);
  const wmi = sy("1").filter(e => /wmiprvse|scrcons/i.test(String(e.r.ParentImage))).map(e => e.r);
  const autoruns = [
    ...runKeys.map(r => ({ where: "Registry", entry: String(r.TargetObject), image: String(r.Details ?? ""), time: t(r), by: base(String(r.Image)) })),
    ...services.map(r => ({ where: "Services", entry: String(r.ServiceName), image: String(r.ServiceFileName ?? ""), time: t(r), by: String(r.Account ?? "") })),
    ...tasks.map(r => ({ where: "Scheduled Tasks", entry: String(r.TaskName), image: String(r.TaskCommand ?? ""), time: t(r), by: String(r.Account ?? "") })),
    ...startup.map(r => ({ where: "Startup folder", entry: base(String(r.TargetFilename)), image: String(r.TargetFilename), time: t(r), by: base(String(r.Image)) })),
    ...wmi.map(r => ({ where: "WMI", entry: "process started by the WMI provider host", image: String(r.Image), time: t(r), by: base(String(r.ParentImage)) })),
  ];
  const regTree: Record<string, string[]> = {}; for (const e of [...sy("13"), ...sy("12")]) { const k = String(e.r.TargetObject ?? ""); const i = k.lastIndexOf("\\"); (regTree[k.slice(0, i)] ??= []).push(`${k.slice(i + 1)} = ${e.r.Details ?? "(key)"}  · ${base(String(e.r.Image))} ${t(e.r).slice(0, 16)}`); }
  const files = new Map<string, { time: string; by: string; deleted?: boolean }>();
  for (const e of [...sy("11"), ...sy("23")]) files.set(String(e.r.TargetFilename), { time: t(e.r), by: base(String(e.r.Image)), deleted: e.id === "23" });
  for (const p of procs) if (p.Image && !files.has(String(p.Image))) files.set(String(p.Image), { time: t(p), by: "(image of a process)" });
  const net = sy("3").map(e => e.r), dns = sy("22").map(e => e.r);
  const defender = events.filter(e => e.log === "Defender");
  return { host, events, procs, autoruns, services, tasks, regTree, files, net, dns, defender, base };
}
export type WinModel = ReturnType<typeof winModel>;

/** Event Viewer "XML view" of one event (System + EventData), as Windows renders it */
export function eventXml(e: WinEvent, host: string): string {
  const esc = (s: unknown) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const prov = e.log === "Sysmon" ? 'Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"' : e.log === "Defender" ? 'Name="Microsoft-Windows-Windows Defender"' : e.log === "System" ? 'Name="Service Control Manager"' : 'Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"';
  const data = Object.entries(e.r).filter(([k, v]) => !["TimeGenerated", "Computer", "EventID"].includes(k) && v !== "" && v !== null && v !== undefined).map(([k, v]) => `    <Data Name="${esc(k)}">${esc(v)}</Data>`).join("\n");
  return `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n  <System>\n    <Provider ${prov} />\n    <EventID>${esc(e.id)}</EventID>\n    <TimeCreated SystemTime="${esc(e.time.replace(" ", "T"))}" />\n    <Channel>${e.log === "Sysmon" ? "Microsoft-Windows-Sysmon/Operational" : e.log === "Defender" ? "Microsoft-Windows-Windows Defender/Operational" : e.log}</Channel>\n    <Computer>${esc(host)}</Computer>\n  </System>\n  <EventData>\n${data}\n  </EventData>\n</Event>`;
}

/** a believable PowerShell console over the model; pipes to Select-String / findstr / Select-Object -First N / Measure-Object */
export function ps(m: WinModel, line: string, user: string): string {
  const parts = line.split("|").map(x => x.trim()).filter(Boolean);
  const first = parts[0] ?? "", lc = first.toLowerCase();
  let out: string[];
  const tbl = (head: string, rows: string[]) => [head, head.replace(/[^ ]/g, "-"), ...rows];
  const recent = <T,>(xs: T[], n = 40) => xs.slice(0, n);
  if (/^(hostname)$/.test(lc)) out = [m.host];
  else if (/^whoami/.test(lc)) out = [`corp\\${user}`];
  else if (/^ipconfig/.test(lc)) out = ["Windows IP Configuration", "", "Ethernet adapter Ethernet0:", "   Connection-specific DNS Suffix  . : corp.example", `   IPv4 Address. . . . . . . . . . . : ${m.procs[0]?.SourceIp ?? m.net[0]?.SourceIp ?? "(see the CMDB)"}`];
  else if (/^(get-process|gps|ps|tasklist)\b/.test(lc)) { const seen = new Map<string, any>(); for (const p of m.procs) seen.set(m.base(p.Image), p); out = tbl("ProcessName            Id  Path", [...seen.values()].map(p => `${m.base(p.Image).replace(/\.exe$/i, "").padEnd(20)} ${String(p.ProcessId ?? "").padStart(5)}  ${p.Image}`)); }
  else if (/^get-service\b/.test(lc)) out = tbl("Status   Name                 DisplayName", [...["Sysmon64", "WinDefend", "EventLog", "Dnscache", "LanmanWorkstation"].map(n => `Running  ${n.padEnd(20)} ${n}`), ...m.services.map(s => `Running  ${String(s.ServiceName).padEnd(20)} ${s.ServiceFileName}`)]);
  else if (/^get-scheduledtask\b/.test(lc)) out = tbl("TaskPath  TaskName                         State", m.tasks.length ? m.tasks.map(t => `\\         ${String(t.TaskName).padEnd(32)} Ready    ${t.TaskCommand ?? ""}`) : ["\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan    Ready"]);
  else if (/^get-itemproperty\b.*\\run/.test(lc)) { const ks = m.autoruns.filter(a => a.where === "Registry" && /\\run(once)?\\/i.test(a.entry)); out = ks.length ? ks.map(a => `${a.entry.split("\\").pop()} : ${a.image}`) : ["(no Run values were written while logging)"]; }
  else if (/^get-mpthreatdetection|^get-mpthreat\b/.test(lc)) out = m.defender.length ? m.defender.flatMap(d => [`ThreatName       : ${d.r.ThreatName}`, `Resources        : file:_${d.r.FilePath}`, `ActionSuccess    : ${/fail/i.test(String(d.r.Result)) ? "False" : "True"}`, `InitialDetection : ${d.time}`, ""]) : ["(no detections)"];
  else if (/^get-wineventlog|^get-winevent\b/.test(lc)) { const id = (first.match(/id\s*=\s*(\d+)/i) ?? [])[1], log = (first.match(/logname\s*[=\s]\s*'?([\w-/]+)/i) ?? [])[1] ?? ""; const n = Number((first.match(/-maxevents\s+(\d+)/i) ?? [])[1] ?? 30);
    const ev = m.events.filter(e => (!id || e.id === id) && (!log || e.log.toLowerCase() === log.toLowerCase().replace(/microsoft-windows-sysmon\/operational/, "sysmon")));
    out = tbl("TimeCreated           Id  LevelDisplayName Message", ev.slice(0, n).map(e => `${e.time.slice(0, 19).padEnd(21)} ${e.id.padStart(4)}  Information      ${e.desc}${e.r.Image ? ` · ${e.r.Image}` : ""}${e.r.TargetUserName ? ` · ${e.r.TargetUserName}` : ""}${e.r.IpAddress ? ` · ${e.r.IpAddress}` : ""}`)); }
  else if (/^(netstat|get-nettcpconnection)\b/.test(lc)) out = tbl("Proto  Local Address          Foreign Address        Process", recent(m.net).map(n => `TCP    ${String(n.SourceIp ?? "0.0.0.0").padEnd(22)} ${(String(n.DestinationIp) + ":" + n.DestinationPort).padEnd(22)} ${m.base(n.Image)}`));
  else if (/^(dir|ls|gci|get-childitem)\b/.test(lc)) { const p = (first.split(/\s+/)[1] ?? "C:\\").replace(/^['"]|['"]$/g, "").toLowerCase(); out = [...m.files.keys()].filter(f => f.toLowerCase().startsWith(p)).sort().map(f => `${m.files.get(f)!.time.slice(0, 16)}  ${m.files.get(f)!.deleted ? "(deleted) " : ""}${f}`); if (!out.length) out = [`Get-ChildItem: no file events under ${p} were logged on this host.`]; }
  else if (/^get-filehash\b/.test(lc)) { const f = (first.split(/\s+/)[1] ?? "").replace(/^['"]|['"]$/g, ""); const p = m.procs.find(x => String(x.Image).toLowerCase() === f.toLowerCase() || m.base(x.Image).toLowerCase() === f.toLowerCase()); const h = p && String(p.Hashes ?? "").match(/SHA256=([A-F0-9]{64})/i); out = h ? tbl("Algorithm  Hash                                                              Path", [`SHA256     ${h[1].toUpperCase()}  ${p!.Image}`]) : [`Get-FileHash: no hash was logged for '${f}'. Sysmon records hashes only for process images (EventID 1).`]; }
  else if (/^(get-dnsclientcache|ipconfig \/displaydns)/.test(lc)) out = tbl("Entry                            Data", recent(m.dns).map(d => `${String(d.QueryName).padEnd(32)} ${d.QueryResults ?? ""}`));
  else if (/^(clear|cls)$/.test(lc)) return "\u000c";
  else if (/^(get-help|help|\?)/.test(lc)) out = ["Get-Process · Get-Service · Get-ScheduledTask · Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} [-MaxEvents N] · Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational", "Get-MpThreatDetection · netstat · Get-DnsClientCache · Get-ChildItem C:\\Users\\ · Get-FileHash <image path>", "hostname · whoami · ipconfig · cls — pipe to Select-String <text>, Select-Object -First N, Measure-Object"];
  else if (/^(remove-|stop-|set-|new-|invoke-webrequest|iwr|start-process|format-)/.test(lc)) out = [`${first.split(/\s+/)[0]}: blocked — this console is read-only (forensic triage). Use the EDR console for response actions.`];
  else out = [`${first.split(/\s+/)[0]} : The term is not recognized in this lab. Type Get-Help for the commands available.`];
  for (const p of parts.slice(1)) {
    const a = p.match(/^(select-string|sls|findstr|where-object|\?)\s+(?:-pattern\s+)?['"]?([^'"]+)['"]?/i);
    if (a) { const re = new RegExp(a[2].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"); out = out.filter(l => re.test(l)); continue; }
    const s = p.match(/^select(?:-object)?\s+-first\s+(\d+)/i); if (s) { out = out.slice(0, Number(s[1]) + 2); continue; }
    if (/^measure(-object)?$/i.test(p)) { out = [`Count : ${Math.max(0, out.length - (out[1]?.startsWith("---") ? 2 : 0))}`]; continue; }
    out = [`${p.split(/\s+/)[0]}: not supported in this lab (Select-String, Select-Object -First N, Measure-Object work).`];
  }
  return out.join("\n");
}

/** auto-graded tasks derived from the host's own data (answers are computed, not stored) */
export function winTasks(m: WinModel) {
  const t: { q: string; a: string[]; hint: string }[] = [];
  const failed = m.events.filter(e => e.id === "4625");
  t.push({ q: "How many failed logons (4625) did this host log?", a: [String(failed.length)], hint: "Event Viewer → Security, filter Event ID 4625 — or Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} | Measure-Object" });
  const per = m.autoruns.filter(a => a.where !== "WMI");
  if (per.length) t.push({ q: "Name one persistence entry on this host (Run value, service, task or startup file).", a: per.map(a => a.entry.split("\\").pop()!.toLowerCase()), hint: "Open Autoruns, or Get-ItemProperty on the Run key / Get-ScheduledTask / Get-Service." });
  if (m.defender.length) t.push({ q: "Which threat did Microsoft Defender report first on this host?", a: [String(m.defender[m.defender.length - 1].r.ThreatName).toLowerCase()], hint: "Defender log, or Get-MpThreatDetection." });
  const ext = m.net.filter(n => !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(String(n.DestinationIp)));
  if (ext.length) t.push({ q: "Give one external IP address a process on this host connected to.", a: [...new Set(ext.map(n => String(n.DestinationIp)))], hint: "Sysmon EventID 3, or netstat in PowerShell." });
  const odd = m.procs.filter(p => /\\(Users\\Public|AppData\\Local\\Temp|ProgramData|Downloads)\\/i.test(String(p.Image)));
  if (odd.length) t.push({ q: "Name a process that ran from a user-writable folder (Public, Temp, ProgramData, Downloads).", a: [...new Set(odd.map(p => m.base(p.Image).toLowerCase()))], hint: "Process Explorer view, sort by path; or Get-Process | Select-String Public" });
  return t;
}
