/**
 * Network sensor view: one connection/packet list built from the firewall, proxy, DNS and Sysmon network
 * events plus the CaseDesk packet captures, filtered with a Wireshark-style display filter:
 *   ip.addr == 10.10.6.13   ip.src == …   ip.dst == …   tcp.port == 443   udp.port == 53   port == 4444
 *   dns  http  tls  tcp  udp  icmp  arp  smb  rdp  ssh    frame contains "evil"    dns.qry.name contains "x"
 *   http.host contains "x"   action == deny   and / or / not, && || !, parentheses
 */
export interface Pkt { no: number; t: number; src: string; dst: string; sport?: number; dport?: number; proto: string; len?: number; info: string; src_table: string; action?: string; host?: string; query?: string; raw: Record<string, unknown> }
const PORTS: Record<number, string> = { 53: "DNS", 80: "HTTP", 443: "TLS", 8080: "HTTP", 8443: "TLS", 445: "SMB", 139: "SMB", 3389: "RDP", 22: "SSH", 25: "SMTP", 587: "SMTP", 389: "LDAP", 636: "LDAPS", 88: "Kerberos", 135: "RPC", 5985: "WinRM", 5986: "WinRM", 1433: "MSSQL", 3306: "MySQL", 21: "FTP", 23: "Telnet", 123: "NTP", 161: "SNMP" };
const T = (r: any) => Date.parse(String(r.TimeGenerated ?? r.t ?? "").replace(" ", "T") + (/Z$|[+-]\d\d:?\d\d$/.test(String(r.TimeGenerated ?? r.t ?? "")) ? "" : "Z"));

/** turn log rows into packet-like records (one per connection / request / query) */
export function toPackets(rows: { table: string; r: Record<string, any> }[], pcap: any[] = []): Pkt[] {
  const out: Pkt[] = [];
  for (const { table, r } of rows) {
    const base = table.replace(/_\d+$/, "");
    if (base === "Firewall") { const dp = +r.dest_port || undefined; out.push({ no: 0, t: T(r), src: r.src_ip, dst: r.dest_ip, dport: dp, proto: (dp && PORTS[dp]) || String(r.proto ?? "tcp").toUpperCase(), len: +r.bytes || undefined, info: `${String(r.proto ?? "tcp").toUpperCase()} → ${dp ?? "?"} · ${r.action}${r.rule ? ` (${r.rule})` : ""}`, src_table: "firewall", action: lc(r.action), raw: r }); }
    else if (base === "Proxy") { const tls = /^https/i.test(String(r.url)); out.push({ no: 0, t: T(r), src: r.src_ip, dst: r.domain ?? "", dport: tls ? 443 : 80, proto: tls ? "TLS" : "HTTP", len: +r.bytes_out || undefined, info: `${r.method} ${r.url} → ${r.status} · ${r.action}${r.category ? ` · ${r.category}` : ""}`, src_table: "proxy", action: lc(r.action), host: r.domain, raw: r }); }
    else if (base === "DNS") out.push({ no: 0, t: T(r), src: r.src_ip, dst: "dns-server", dport: 53, proto: "DNS", info: `Standard query ${r.qtype} ${r.query}${r.answer ? ` → ${r.answer}` : ""} ${r.rcode ?? ""}`.trim(), src_table: "dns", query: r.query, raw: r });
    else if (base === "Sysmon" && +r.EventID === 3 && r.DestinationIp) { const dp = +r.DestinationPort || undefined; out.push({ no: 0, t: T(r), src: r.Computer, dst: r.DestinationIp, dport: dp, proto: (dp && PORTS[dp]) || "TCP", info: `${String(r.Image ?? "").split(/[\\/]/).pop()} connected to ${r.DestinationIp}:${dp ?? "?"}`, src_table: "sysmon", raw: r }); }
  }
  for (const p of pcap) { const m = String(p._raw ?? "").match(/^\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+(.*)$/); out.push({ no: 0, t: T(p), src: p.src_ip, dst: p.dest_ip, proto: String(p.proto ?? "").toUpperCase(), len: m ? +m[1] : undefined, info: m ? m[2] : String(p._raw ?? ""), src_table: "pcap", raw: p }); }
  out.sort((a, b) => a.t - b.t); out.forEach((p, i) => (p.no = i + 1));
  return out;
}
const lc = (s: unknown) => String(s ?? "").toLowerCase();

/* ---------- display filter ---------- */
type N = { k: "and" | "or"; a: N; b: N } | { k: "not"; a: N } | { k: "cmp"; f: string; op: string; v: string } | { k: "proto"; p: string };
const PROTOS = new Set(["dns", "http", "tls", "ssl", "tcp", "udp", "icmp", "arp", "smb", "rdp", "ssh", "smtp", "ldap", "kerberos", "ntp", "ftp", "winrm", "mssql"]);
export function parseFilter(src: string): N | null {
  const toks = src.match(/"[^"]*"|==|!=|>=|<=|&&|\|\||[()!<>]|[^\s()!=<>&|"]+/g) ?? [];
  if (!toks.length) return null;
  let i = 0;
  const peek = () => toks[i], next = () => toks[i++];
  const err = (m: string) => { throw new Error(m); };
  function or(): N { let a = and(); while (peek() && /^(\|\||or)$/i.test(peek())) { next(); a = { k: "or", a, b: and() }; } return a; }
  function and(): N { let a = un(); while (peek() && /^(&&|and)$/i.test(peek())) { next(); a = { k: "and", a, b: un() }; } return a; }
  function un(): N {
    const t = next(); if (t === undefined) err("The filter ends too early.");
    if (t === "!" || /^not$/i.test(t)) return { k: "not", a: un() };
    if (t === "(") { const e = or(); if (next() !== ")") err("A '(' is not closed."); return e; }
    const f = t.toLowerCase();
    if (peek() && /^(==|!=|>=|<=|>|<|contains|matches|eq|ne)$/i.test(peek())) { const op = next().toLowerCase(); const v = next(); if (v === undefined) err(`'${t} ${op}' needs a value.`); return { k: "cmp", f, op: op === "eq" ? "==" : op === "ne" ? "!=" : op, v: v.replace(/^"|"$/g, "") }; }
    if (PROTOS.has(f)) return { k: "proto", p: f === "ssl" ? "tls" : f };
    return err(`I don't know '${t}'. Try ip.addr == 10.10.6.13, tcp.port == 443, dns, http, frame contains "x".`);
  }
  const e = or(); if (i < toks.length) err(`Unexpected '${toks[i]}'.`); return e;
}
function vals(p: Pkt, f: string): unknown[] {
  switch (f) {
    case "ip.addr": case "host": return [p.src, p.dst];
    case "ip.src": return [p.src]; case "ip.dst": return [p.dst];
    case "tcp.port": case "udp.port": case "port": return [p.sport, p.dport];
    case "tcp.dstport": case "udp.dstport": return [p.dport];
    case "frame": return [`${p.src} ${p.dst} ${p.proto} ${p.info} ${Object.values(p.raw).join(" ")}`];
    case "frame.len": return [p.len];
    case "dns.qry.name": return [p.query];
    case "http.host": case "tls.handshake.extensions_server_name": return [p.host];
    case "http.request.uri": return [p.raw.url];
    case "action": return [p.action];
    case "proto": case "protocol": return [p.proto];
    default: return [(p.raw as any)[f]];
  }
}
function test(p: Pkt, n: N): boolean {
  switch (n.k) {
    case "and": return test(p, n.a) && test(p, n.b);
    case "or": return test(p, n.a) || test(p, n.b);
    case "not": return !test(p, n.a);
    case "proto": { const pr = p.proto.toLowerCase(); if (n.p === "tcp") return !["udp", "dns", "icmp", "arp", "ntp", "snmp"].includes(pr); if (n.p === "udp") return ["udp", "dns", "ntp", "snmp"].includes(pr); return pr === n.p || (n.p === "http" && p.src_table === "proxy" && pr === "http"); }
    case "cmp": {
      const vs = vals(p, n.f).filter(v => v !== undefined && v !== null && v !== "");
      const c = (v: unknown) => { const s = lc(v), x = lc(n.v);
        switch (n.op) { case "==": return n.v.includes("/") && /^\d/.test(n.v) ? cidr(n.v, String(v)) : s === x; case "!=": return s !== x; case "contains": return s.includes(x); case "matches": try { return new RegExp(n.v, "i").test(String(v)); } catch { return false; } case ">": return +s > +x; case "<": return +s < +x; case ">=": return +s >= +x; case "<=": return +s <= +x; } return false; };
      return n.op === "!=" ? vs.length > 0 && vs.every(c) : vs.some(c);
    }
  }
}
function cidr(c: string, ip: string) { const [b, bits] = c.split("/"); const n = (s: string) => s.split(".").reduce((a, x) => a * 256 + +x, 0); if (!/^\d+(\.\d+){3}$/.test(ip) || !/^\d+(\.\d+){3}$/.test(b)) return false; const m = 2 ** (32 - +bits); return Math.floor(n(ip) / m) === Math.floor(n(b) / m); }
export function applyNetFilter(pk: Pkt[], src: string): { ok: true; rows: Pkt[] } | { ok: false; error: string } {
  try { const n = parseFilter(src.trim()); return { ok: true, rows: n ? pk.filter(p => test(p, n)) : pk }; } catch (e: any) { return { ok: false, error: e.message }; }
}
