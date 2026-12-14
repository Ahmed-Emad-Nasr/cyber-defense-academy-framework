/**
 * Phase 8 — a small, honest Linux shell over a virtual file system built from a host's real log rows.
 * Pure: the browser VM and the unit tests use the same code. Supports pipes and the usual text tools, so learners
 * practise the commands they would type on a real server; nothing here executes anything on the machine.
 */
export type VFS = Record<string, string>; // absolute path → file contents ("" for an empty file); directories are implied

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** parse a log timestamp ("2027-04-12 08:00:00", ISO, or anything Date understands); null when it is not a time */
const when = (t: string): Date | null => { const s = String(t ?? "").trim(); const d = new Date(/^\d{4}-\d{2}-\d{2}[ T]\d/.test(s) ? s.replace(" ", "T") + (/(Z|[+-]\d\d:?\d\d)$/.test(s) ? "" : "Z") : s); return isNaN(d.getTime()) ? null : d; };
const sys = (t: string) => { const d = when(t); return d ? `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${d.toISOString().slice(11, 19)}` : String(t); };

/** auth.log, audit.log, web access log, bash histories, crontab, passwd for one host */
export function buildVfs(host: string, rows: { table: string; r: Record<string, any> }[]): VFS {
  const h = host.toLowerCase(), fs: VFS = {};
  const byT = (t: string) => rows.filter(x => x.table === t).map(x => x.r).sort((a, b) => String(a.TimeGenerated).localeCompare(String(b.TimeGenerated)));
  const auth = byT("LinuxAuth"), audit = byT("Auditd"), web = byT("WebAccess");
  fs["/var/log/auth.log"] = auth.map((r, i) => `${sys(String(r.TimeGenerated))} ${h} ${r.ProcessName ?? "sshd"}[${1200 + (i % 800)}]: ${r.SyslogMessage ?? `${r.Action} for ${r.User} from ${r.SrcIp}`}`).join("\n");
  fs["/var/log/audit/audit.log"] = audit.map((r, i) => `type=EXECVE msg=audit(${Math.floor((when(String(r.TimeGenerated))?.getTime() ?? 0) / 1000)}.${String(100 + i).slice(-3)}:${9000 + i}): auid=${r.User} exe="${r.Exe}" ppid_exe="${r.ParentExe ?? ""}" cmdline="${String(r.CommandLine ?? "").replace(/"/g, "'")}"`).join("\n");
  if (web.length) fs["/var/log/nginx/access.log"] = web.map(r => `${r.clientip} - - [${when(String(r.TimeGenerated))?.toISOString().replace("T", ":").slice(0, 19) ?? r.TimeGenerated} +0000] "${r.method} ${r.uri} HTTP/1.1" ${r.status} ${r.bytes ?? 0} "-" "${r.useragent ?? "-"}"`).join("\n");
  const users = new Set<string>(["root"]);
  for (const r of [...auth, ...audit]) { const u = String(r.User ?? "").replace(/^.*\\/, ""); if (/^[a-z_][a-z0-9_.-]{0,30}$/i.test(u) && !/^(invalid|unknown|-)$/i.test(u)) users.add(u); }
  for (const u of users) { const cmds = audit.filter(r => String(r.User) === u).map(r => String(r.CommandLine ?? r.Exe)); fs[`${u === "root" ? "/root" : "/home/" + u}/.bash_history`] = cmds.join("\n"); }
  const cron = audit.filter(r => /cron|@reboot|\*\/\d+ \*/.test(String(r.CommandLine)));
  fs["/etc/crontab"] = ["SHELL=/bin/sh", "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin", "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly", "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily",
    ...cron.map(r => { const m = String(r.CommandLine).match(/((?:@reboot|[\d*/,-]+ [\d*/,-]+ [\d*/,-]+ [\d*/,-]+ [\d*/,-]+)\s+.+?)(?:'|"|\)|$)/); return m ? `# added ${String(r.TimeGenerated).slice(0, 16)} by ${r.User}\n${m[1]}` : null; }).filter(Boolean) as string[]].join("\n");
  fs["/etc/passwd"] = [...users].map((u, i) => u === "root" ? "root:x:0:0:root:/root:/bin/bash" : `${u}:x:${1000 + i}:${1000 + i}::/home/${u}:/bin/bash`).join("\n");
  fs["/etc/hostname"] = h;
  fs["/etc/os-release"] = 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"';
  return fs;
}

export interface Shell { cwd: string; user: string; host: string; fs: VFS; history: string[]; auth: string[] }
const dirs = (fs: VFS) => { const s = new Set<string>(["/"]); for (const p of Object.keys(fs)) { const parts = p.split("/").slice(1, -1); for (let i = 1; i <= parts.length; i++) s.add("/" + parts.slice(0, i).join("/")); } return s; };
const resolve = (cwd: string, p: string) => { if (!p) return cwd; const abs = p.startsWith("/") ? p : (cwd === "/" ? "" : cwd) + "/" + p; const out: string[] = []; for (const x of abs.split("/")) { if (!x || x === ".") continue; if (x === "..") out.pop(); else out.push(x); } return "/" + out.join("/"); };
function tok(s: string): string[] { const o: string[] = []; let c = "", q: string | null = null, has = false; for (const ch of s) { if (q) { if (ch === q) q = null; else c += ch; continue; } if (ch === "'" || ch === '"') { q = ch; has = true; continue; } if (/\s/.test(ch)) { if (c || has) o.push(c); c = ""; has = false; continue; } c += ch; } if (c || has) o.push(c); return o; }
function splitPipes(s: string) { const o: string[] = []; let c = "", q: string | null = null; for (const ch of s) { if (q) { c += ch; if (ch === q) q = null; continue; } if (ch === "'" || ch === '"') { q = ch; c += ch; continue; } if (ch === "|") { o.push(c); c = ""; continue; } c += ch; } o.push(c); return o.map(x => x.trim()).filter(Boolean); }
const flags = (a: string[]) => { const f = new Set<string>(), rest: string[] = []; for (const x of a) if (/^-[a-zA-Z]+$/.test(x)) for (const ch of x.slice(1)) f.add(ch); else rest.push(x); return { f, rest }; };

export const HELP = `Commands: ls [-la] cd pwd cat head [-n N] tail [-n N] grep [-i -v -c -E -o] wc [-l] sort [-r -n] uniq [-c]
cut -d X -f N   awk '{print $N}'   find DIR -name PATTERN   last   lastb   ps   crontab -l   history
whoami hostname id uname -a   systemctl list-units   journalctl -u ssh   clear   help — pipes (|) work.`;

/** run one command line; returns the output and the new shell state */
export function exec(sh: Shell, line: string): { out: string; sh: Shell; clear?: boolean } {
  const st = { ...sh, history: [...sh.history, line] };
  const D = dirs(sh.fs);
  let input: string | null = null;
  for (const seg of splitPipes(line)) {
    const [cmd, ...args] = tok(seg);
    const { f, rest } = flags(args);
    const read = (p: string) => { const a = resolve(st.cwd, p); if (a in st.fs) return st.fs[a]; throw new Error(D.has(a) ? `${cmd}: ${p}: Is a directory` : `${cmd}: ${p}: No such file or directory`); };
    const src = () => (rest.length ? rest.map(read).join("\n") : input ?? "");
    const lines = (t: string) => (t === "" ? [] : t.split("\n"));
    try {
      switch (cmd) {
        case "help": input = HELP; break;
        case "clear": return { out: "", sh: st, clear: true };
        case "pwd": input = st.cwd; break;
        case "whoami": input = st.user; break;
        case "hostname": input = st.host; break;
        case "id": input = st.user === "root" ? "uid=0(root) gid=0(root) groups=0(root)" : `uid=1000(${st.user}) gid=1000(${st.user}) groups=1000(${st.user}),27(sudo)`; break;
        case "uname": input = f.has("a") ? `Linux ${st.host} 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux` : "Linux"; break;
        case "cd": { const a = resolve(st.cwd, rest[0] ?? (st.user === "root" ? "/root" : `/home/${st.user}`)); if (!D.has(a)) throw new Error(`cd: ${rest[0]}: No such file or directory`); st.cwd = a; input = ""; break; }
        case "ls": { const a = resolve(st.cwd, rest[0] ?? ""); if (a in st.fs) { input = rest[0]; break; } if (!D.has(a)) throw new Error(`ls: cannot access '${rest[0]}': No such file or directory`);
          const pre = a === "/" ? "/" : a + "/"; const kids = new Set<string>(); for (const p of [...Object.keys(st.fs), ...D]) if (p.startsWith(pre) && p !== a) kids.add(p.slice(pre.length).split("/")[0]);
          const names = [...kids].filter(n => f.has("a") || !n.startsWith(".")).sort();
          input = f.has("l") ? names.map(n => { const p = pre + n, isD = D.has(p) && !(p in st.fs); return `${isD ? "drwxr-xr-x" : "-rw-r-----"} 1 ${p.startsWith("/home/") ? p.split("/")[2] : "root"} ${p.startsWith("/var/log") ? "adm " : "root"} ${String(isD ? 4096 : st.fs[p].length).padStart(8)} ${n}`; }).join("\n") : names.join("  "); break; }
        case "cat": case "more": case "less": input = src(); break;
        case "head": case "tail": { const n = Number(args[args.indexOf("-n") + 1]) || Number((args.find(x => /^-\d+$/.test(x)) ?? "").slice(1)) || 10; const files = rest.filter(x => !/^\d+$/.test(x)); const L = lines(files.length ? files.map(read).join("\n") : input ?? ""); input = (cmd === "head" ? L.slice(0, n) : L.slice(-n)).join("\n"); break; }
        case "grep": { const pat = rest[0] ?? ""; const files = rest.slice(1); const L = lines(files.length ? files.map(read).join("\n") : input ?? ""); let re: RegExp; try { re = new RegExp(f.has("E") ? pat : pat.replace(/[+?(){}|]/g, "\\$&"), f.has("i") ? "i" : ""); } catch { re = new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), f.has("i") ? "i" : ""); }
          const hit = L.filter(l => re.test(l) !== f.has("v")); input = f.has("c") ? String(hit.length) : f.has("o") ? hit.flatMap(l => l.match(new RegExp(re.source, re.flags + "g")) ?? []).join("\n") : hit.join("\n"); break; }
        case "wc": { const t = src(); input = f.has("l") ? String(lines(t).length) : `${lines(t).length} ${t.split(/\s+/).filter(Boolean).length} ${t.length}`; break; }
        case "sort": { let L = lines(src()); L = f.has("n") ? L.sort((a, b) => parseFloat(a) - parseFloat(b)) : L.sort(); if (f.has("r")) L.reverse(); input = L.join("\n"); break; }
        case "uniq": { const L = lines(src()), o: [string, number][] = []; for (const l of L) { if (o.length && o[o.length - 1][0] === l) o[o.length - 1][1]++; else o.push([l, 1]); } input = o.map(([l, n]) => (f.has("c") ? `${String(n).padStart(7)} ${l}` : l)).join("\n"); break; }
        case "cut": { const d = args[args.indexOf("-d") + 1] ?? "\t", fi = (args[args.indexOf("-f") + 1] ?? "1").split(",").map(Number); input = lines(input ?? "").map(l => fi.map(i => l.split(d)[i - 1] ?? "").join(d)).join("\n"); break; }
        case "awk": { const prog = args.join(" "); const m = prog.match(/\{\s*print\s+([^}]*)\}/); if (!m) throw new Error("awk: only '{print $N, $M}' is supported here"); const fs2 = (args[args.indexOf("-F") + 1] && args.includes("-F")) ? args[args.indexOf("-F") + 1] : null;
          const parts = m[1].split(",").map(x => x.trim()); input = lines(input ?? "").map(l => { const F = fs2 ? l.split(fs2) : l.trim().split(/\s+/); return parts.map(p => p === "$0" ? l : /^\$\d+$/.test(p) ? F[Number(p.slice(1)) - 1] ?? "" : p === "$NF" ? F[F.length - 1] : p.replace(/^"|"$/g, "")).join(" "); }).join("\n"); break; }
        case "find": { const base = resolve(st.cwd, rest[0] ?? "."); const ni = args.indexOf("-name"); const pat = ni >= 0 ? args[ni + 1] : "*"; const re = new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
          input = [...new Set([...Object.keys(st.fs), ...D])].filter(p => (p === base || p.startsWith(base === "/" ? "/" : base + "/")) && re.test(p.split("/").pop() ?? "")).sort().join("\n"); break; }
        case "last": case "lastb": { const auth = lines(st.fs["/var/log/auth.log"] ?? ""); const ok = cmd === "last"; input = auth.filter(l => (ok ? /Accepted (password|publickey)/ : /Failed password|Invalid user/).test(l)).map(l => { const u = (l.match(/for (?:invalid user )?(\S+)/) ?? [])[1] ?? "?", ip = (l.match(/from (\S+)/) ?? [])[1] ?? "?"; return `${u.padEnd(10)} ssh:notty    ${ip.padEnd(16)} ${l.slice(0, 15)}`; }).reverse().join("\n") + `\n\n${ok ? "wtmp" : "btmp"} begins ${auth[0]?.slice(0, 15) ?? ""}`; break; }
        case "ps": { const au = lines(st.fs["/var/log/audit/audit.log"] ?? "").slice(-25); input = "  PID TTY      STAT   TIME COMMAND\n" + au.map((l, i) => `${String(2000 + i * 7).padStart(5)} ?        S      0:00 ${(l.match(/cmdline="([^"]*)"/) ?? [])[1] ?? ""}`).join("\n"); break; }
        case "crontab": { if (!f.has("l")) throw new Error("crontab: only -l is allowed in this read-only VM"); input = (st.fs["/etc/crontab"] ?? "").split("\n").filter(l => !/^(SHELL|PATH)=/.test(l)).join("\n"); break; }
        case "history": input = st.history.map((h, i) => `${String(i + 1).padStart(5)}  ${h}`).join("\n"); break;
        case "systemctl": input = "UNIT                    LOAD   ACTIVE SUB     DESCRIPTION\nssh.service             loaded active running OpenBSD Secure Shell server\ncron.service            loaded active running Regular background program processing daemon\nauditd.service          loaded active running Security Auditing Service\n" + (st.fs["/var/log/nginx/access.log"] ? "nginx.service           loaded active running A high performance web server\n" : "") + "rsyslog.service         loaded active running System Logging Service"; break;
        case "journalctl": input = lines(st.fs["/var/log/auth.log"] ?? "").filter(l => !args.includes("-u") || new RegExp(args[args.indexOf("-u") + 1] ?? "", "i").test(l)).join("\n"); break;
        case "sudo": throw new Error("sudo: this VM is read-only evidence; you already have the access you need");
        case "rm": case "mv": case "cp": case "chmod": case "kill": case "wget": case "curl": case "nc": case "ssh": throw new Error(`${cmd}: disabled — this is a forensic copy of the server; do not change evidence`);
        default: throw new Error(`${cmd}: command not found (type 'help')`);
      }
    } catch (e) { return { out: (e as Error).message, sh: st }; }
  }
  return { out: input ?? "", sh: st };
}
