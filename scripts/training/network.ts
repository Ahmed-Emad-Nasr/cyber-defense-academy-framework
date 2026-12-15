/**
 * Training files, batch 3 (Dec 15): Network Fundamentals + network traffic analysis — 8 packet captures × 4 levels.
 * Each topic maps to a session of Module 1 (Network Fundamentals): TCP handshake and port states, IP addressing and
 * subnet masks, VLANs and 802.1Q, network protocols (SNMP), TLS versions, Wi-Fi (802.11 management frames),
 * DNS spoofing, and ARP sweeps in broadcast noise. Deterministic and synthetic: private / documentation addresses,
 * *.example names, locally administered MACs, no malware and no real credentials. Every answer is computed from
 * the packets written, and tests/unit/network-files.test.ts re-parses the captures to check it.
 *   node scripts/training/network.ts → legacy/labs/{F,J,M,S}_net_*.pcap + legacy/labs/network_manifest.js
 */
import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Pcap, LEVELS, rng, seedOf, pick, int, dns, ipv4, l4, udpSeg, ipB, macOf, macB, F, type Entry } from "./generate.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const OUT = path.join(ROOT, "legacy/labs");
type Lv = (typeof LEVELS)[number];
const T0 = Date.parse("2027-04-16T09:00:00Z") / 1000;
const entries: Entry[] = [];
function save(name: string, p: Pcap, e: Omit<Entry, "file" | "size" | "kind" | "packets">) { const b = p.buf(); fs.writeFileSync(path.join(OUT, name), b); entries.push({ file: name, kind: "pcap", packets: p.n, ...e, size: b.length, sha256: crypto.createHash("sha256").update(b).digest("hex") }); }
const N = (lv: Lv, type: string) => `${lv[0]}_net_${type}_${lv[1].toLowerCase()}.pcap`;
const BCAST = "ff:ff:ff:ff:ff:ff";
const be16 = (n: number) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const eth = (dst: string, src: string, type: number, body: Buffer) => Buffer.concat([macB(dst), macB(src), be16(type), body]);
function arp(op: 1 | 2, sMac: string, sIp: string, tMac: string, tIp: string) { return Buffer.concat([Buffer.from([0, 1, 8, 0, 6, 4, 0, op]), macB(sMac), ipB(sIp), macB(tMac), ipB(tIp)]); }
function udpTtl(src: string, dst: string, sp: number, dp: number, data: Buffer, ttl: number) { const h = Buffer.alloc(8); h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt16BE(8 + data.length, 4); return ipv4(src, dst, 17, l4(src, dst, 17, Buffer.concat([h, data]), 6), ttl); }
const icmpEcho = (id: number, seq: number, reply = false) => { const b = Buffer.alloc(40); b[0] = reply ? 0 : 8; b.writeUInt16BE(id, 4); b.writeUInt16BE(seq, 6); b.fill(0x61, 8); let s = 0; for (let i = 0; i < b.length; i += 2) s += b.readUInt16BE(i); while (s >> 16) s = (s & 0xffff) + (s >> 16); b.writeUInt16BE(~s & 0xffff, 2); return b; };

/* ================================================================ 1. TCP handshake and port states */
function genTcp(lv: Lv) {
  const r = rng(seedOf("net_tcp" + lv[0])), p = new Pcap(), cli = `10.20.3.${int(r, 10, 60)}`, srv = `10.10.1.${int(r, 30, 60)}`;
  const all: [number, "open" | "closed" | "filtered", string?][] = [[22, "open", "SSH-2.0-OpenSSH_9.6\r\n"], [80, "open", "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nok"], [23, "closed"], [3389, "filtered"], [443, "open", ""], [445, "closed"], [8080, "filtered"], [21, "closed"], [3306, "open", "\x4a\x00\x00\x00\x0a8.0.36\x00"], [5900, "filtered"]];
  const ports = all.slice(0, 4 + Math.min(6, lv[2] - 1 + (lv[0] === "S" ? 1 : 0)));
  let t = T0; let retrans = 0; const isn: Record<number, number> = {};
  for (const [port, state, banner] of ports) {
    const sp = int(r, 49152, 65000), seq = int(r, 1e6, 4e9); isn[port] = seq;
    p.tcp(t, cli, srv, sp, port, seq, 0, F.SYN);
    if (state === "open") { const ss = int(r, 1e6, 4e9); let c = seq + 1, v = ss + 1; p.tcp(t + 0.001, srv, cli, port, sp, ss, c, F.SYN | F.ACK); p.tcp(t + 0.002, cli, srv, sp, port, c, v, F.ACK);
      if (port === 80) { const q = Buffer.from("GET / HTTP/1.1\r\nHost: app.corp.example\r\n\r\n"); p.tcp(t + 0.003, cli, srv, sp, port, c, v, F.PSH | F.ACK, q); c += q.length; }
      if (banner) { const b = Buffer.from(banner, "latin1"); p.tcp(t + 0.004, srv, cli, port, sp, v, c, F.PSH | F.ACK, b); v += b.length; }
      p.tcp(t + 0.01, cli, srv, sp, port, c, v, F.FIN | F.ACK); p.tcp(t + 0.011, srv, cli, port, sp, v, c + 1, F.FIN | F.ACK); p.tcp(t + 0.012, cli, srv, sp, port, c + 1, v + 1, F.ACK);
    } else if (state === "closed") p.tcp(t + 0.001, srv, cli, port, sp, 0, seq + 1, F.RST | F.ACK);
    else { for (const d of [1, 3]) { p.tcp(t + d, cli, srv, sp, port, seq, 0, F.SYN); retrans++; } }
    t += lv[0] === "F" ? 0.5 : 0.2 + r();
  }
  for (let i = 0; i < lv[2] * 3; i++) { const c = `10.20.3.${int(r, 61, 99)}`; const sp = int(r, 49152, 65000); const s1 = int(r, 1e6, 4e9), s2 = int(r, 1e6, 4e9); p.tcp(t, c, "10.10.1.80", sp, 443, s1, 0, F.SYN); p.tcp(t + 0.001, "10.10.1.80", c, 443, sp, s2, s1 + 1, F.SYN | F.ACK); p.tcp(t + 0.002, c, "10.10.1.80", sp, 443, s1 + 1, s2 + 1, F.ACK); t += r(); }
  const open = ports.filter(x => x[1] === "open").map(x => x[0]), closed = ports.filter(x => x[1] === "closed").map(x => x[0]), filt = ports.filter(x => x[1] === "filtered").map(x => x[0]);
  save(N(lv, "tcp"), p, { level: lv[1], type: "net_tcp", title: "TCP handshake: open, closed and filtered ports", goal: `Read how ${srv} answers each connection attempt from ${cli} and name the state of every port.`,
    steps: [`Filter ip.addr == ${srv} && ip.addr == ${cli}.`, "Filter tcp.flags.syn == 1 && tcp.flags.ack == 1 — every SYN-ACK is an open port.", "Filter tcp.flags.reset == 1 — a RST,ACK straight after the SYN is a closed port.", "A SYN that is sent again (tcp.analysis.retransmission) and never answered is a filtered port: a firewall drops it.", "Follow the TCP stream of an open port to read the banner."],
    qa: [["Which ports are open?", open.join(", ")], ["Which ports are closed (answered with RST)?", closed.join(", ")], ["Which ports are filtered (no answer)?", filt.join(", ")], ["How many SYN retransmissions are there?", String(retrans)], ["What does the service on port 22 announce?", "SSH-2.0-OpenSSH_9.6"]],
    detect: "A port scan looks exactly like this from one source to many ports: alert on one host touching many ports with few completed handshakes. Close what is not needed; filtered beats closed at the perimeter." });
}

/* ================================================================ 2. IP addressing and a wrong subnet mask */
function genSubnet(lv: Lv) {
  const r = rng(seedOf("net_subnet" + lv[0])), p = new Pcap(), gw = "10.20.5.1", gwMac = "02:00:0a:14:05:01", bad = `10.20.5.${int(r, 60, 90)}`, far = "10.20.9.20";
  const good = Array.from({ length: 2 + lv[2] }, (_, i) => `10.20.5.${100 + i}`);
  let t = T0, unanswered = 0;
  for (const h of good) { // correct hosts: ARP for the gateway, then send off-subnet traffic to the gateway MAC
    p.frame(t, eth(BCAST, macOf(h), 0x0806, arp(1, macOf(h), h, "00:00:00:00:00:00", gw))); p.frame(t + 0.001, eth(macOf(h), gwMac, 0x0806, arp(2, gwMac, gw, macOf(h), h)));
    for (let k = 0; k < 2; k++) p.add(t + 0.01 + k, h, far, ipv4(h, far, 1, icmpEcho(int(r, 1, 999), k)), gwMac, macOf(h));
    t += 0.5 + r();
  }
  const tries = 3 + Math.floor(lv[2] / 2);
  for (let i = 0; i < tries; i++) { p.frame(t, eth(BCAST, macOf(bad), 0x0806, arp(1, macOf(bad), bad, "00:00:00:00:00:00", far))); unanswered++; t += 1; }
  if (lv[2] >= 3) for (let i = 0; i < lv[2]; i++) { const a = pick(r, good), b = pick(r, good); if (a !== b) { p.add(t, a, b, ipv4(a, b, 1, icmpEcho(7, i))); t += 0.3; } }
  save(N(lv, "subnet"), p, { level: lv[1], type: "net_subnet", title: "Subnetting: the host that cannot reach the server", goal: `Every host in 10.20.5.0/24 reaches ${far} except one. Use ARP to find which host and why.`,
    steps: ["Filter arp and read Who has … Tell ….", `A host sends traffic for another subnet to the default gateway's MAC; filter eth.dst == ${gwMac}.`, `Filter arp.dst.proto_ipv4 == ${far}: a host asking ARP for an address outside its subnet thinks it is local.`, "Compare: what subnet mask would make that host think the server is on its own LAN?"],
    qa: [["What is the default gateway (IP and MAC)?", `${gw} at ${gwMac}`], ["Which host is misconfigured?", bad], ["How do you know?", `It sends ARP requests for ${far} directly (${unanswered} unanswered) instead of sending the packets to the gateway MAC, so its subnet mask is too wide (for example /16 instead of /24).`], ["How many unanswered ARP requests does it send?", String(unanswered)], ["Fix?", "Set the mask to 255.255.255.0 (from DHCP, not by hand) and keep the gateway 10.20.5.1."]],
    detect: "Unanswered ARP for off-subnet addresses shows a misconfiguration (or a host scanning). DHCP-managed addressing avoids it." });
}

/* ================================================================ 3. VLANs and double tagging */
function genVlan(lv: Lv) {
  const r = rng(seedOf("net_vlan" + lv[0])), p = new Pcap(), atk = `10.20.10.${int(r, 50, 90)}`, atkMac = "02:aa:bb:10:00:66", target = "10.20.20.10";
  const tag = (vid: number) => be16(vid & 0x0fff);
  let t = T0, dbl = 0, normal = 0;
  const users10 = Array.from({ length: 3 + lv[2] }, (_, i) => `10.20.10.${20 + i}`), users20 = Array.from({ length: 2 + lv[2] }, (_, i) => `10.20.20.${30 + i}`);
  for (let i = 0; i < 8 + lv[2] * 4; i++) { const ten = r() < 0.5; const s = pick(r, ten ? users10 : users20), d = ten ? "10.20.10.1" : "10.20.20.1"; const ip = udpSeg(s, d, int(r, 49152, 65000), 53, dns(int(r, 1, 65000), "intranet.corp.example"));
    p.frame(t, eth(macOf(d), macOf(s), 0x8100, Buffer.concat([tag(ten ? 10 : 20), be16(0x0800), ip]))); normal++; t += r(); }
  const n = 3 + lv[2];
  for (let i = 0; i < n; i++) { const ip = ipv4(atk, target, 1, icmpEcho(0x6666, i)); p.frame(t, eth(macOf(target), atkMac, 0x8100, Buffer.concat([tag(1), be16(0x8100), tag(20), be16(0x0800), ip]))); dbl++; t += 0.5; }
  save(N(lv, "vlan"), p, { level: lv[1], type: "net_vlan", title: "VLANs: frames with two 802.1Q tags", goal: "This capture comes from a trunk port. Find the frames that try to jump from one VLAN to another.",
    steps: ["Filter vlan and add a column for vlan.id.", "Filter vlan.etype == 0x8100 — a tag inside a tag (double tagging).", "Read the outer and the inner VLAN ID, the source MAC and the inner IP packet.", "Why does it work: the first switch strips the outer tag that matches the native VLAN and forwards the inner tag."],
    qa: [["How many double-tagged frames are there?", String(dbl)], ["Outer and inner VLAN IDs?", "Outer 1 (the native VLAN), inner 20"], ["Source of the attack (IP and MAC) and the target?", `${atk} (${atkMac}) → ${target}`], ["How many normal single-tagged frames?", String(normal)], ["Fix?", "Do not use VLAN 1 as native, tag the native VLAN on trunks, set user ports to access mode and disable DTP."]],
    detect: "IDS rule for 802.1Q-in-802.1Q frames on access-facing links; switch hardening (no native VLAN 1, no auto trunking)." });
}

/* ================================================================ 4. SNMP with default community strings */
const ber = (tag: number, body: Buffer) => { const L = body.length < 128 ? Buffer.from([body.length]) : Buffer.from([0x81, body.length]); return Buffer.concat([Buffer.from([tag]), L, body]); };
const berInt = (n: number) => { const b: number[] = []; do { b.unshift(n & 0xff); n = Math.floor(n / 256); } while (n > 0); if (b[0] & 0x80) b.unshift(0); return ber(0x02, Buffer.from(b)); };
const berOid = (oid: string) => { const p = oid.split(".").map(Number); const out = [40 * p[0] + p[1]]; for (const x of p.slice(2)) { const s: number[] = []; let v = x; s.unshift(v & 0x7f); v >>= 7; while (v) { s.unshift((v & 0x7f) | 0x80); v >>= 7; } out.push(...s); } return ber(0x06, Buffer.from(out)); };
function snmp(pdu: 0xa0 | 0xa2 | 0xa3, community: string, id: number, oid: string, value?: string) {
  const vb = ber(0x30, ber(0x30, Buffer.concat([berOid(oid), value === undefined ? Buffer.from([0x05, 0]) : ber(0x04, Buffer.from(value))])));
  return ber(0x30, Buffer.concat([berInt(0), ber(0x04, Buffer.from(community)), ber(pdu, Buffer.concat([berInt(id), berInt(0), berInt(0), vb]))]));
}
function genSnmp(lv: Lv) {
  const r = rng(seedOf("net_snmp" + lv[0])), p = new Pcap(), scan = `10.20.8.${int(r, 200, 240)}`, nms = "10.10.9.5";
  const devs = Array.from({ length: 6 + lv[2] * 2 }, (_, i) => `10.10.30.${10 + i}`);
  const weak = new Set(devs.filter(() => r() < 0.35)); if (!weak.size) weak.add(devs[0]);
  let t = T0, gets = 0; const SYS = "1.3.6.1.2.1.1.1.0", CONTACT = "1.3.6.1.2.1.1.4.0";
  for (let i = 0; i < 2 + lv[2]; i++) { const d = pick(r, devs); const id = int(r, 1, 1e6); p.udp(t, nms, d, 40000 + i, 161, snmp(0xa0, "N3tw0rk-RO-x91", id, SYS)); p.udp(t + 0.01, d, nms, 161, 40000 + i, snmp(0xa2, "N3tw0rk-RO-x91", id, SYS, "Switch OS 16.12 (training)")); t += 2 + r(); }
  const comms = lv[2] >= 3 ? ["public", "private"] : ["public"];
  for (const c of comms) for (const d of devs) { const id = int(r, 1, 1e6), sp = int(r, 49152, 65000); p.udp(t, scan, d, sp, 161, snmp(0xa0, c, id, SYS)); gets++;
    if (weak.has(d) && (c === "public" || d === [...weak][0])) p.udp(t + 0.004, d, scan, 161, sp, snmp(0xa2, c, id, SYS, "Switch OS 16.12 (training)")); t += 0.05; }
  const answered = [...new Set([...weak].filter(d => comms.includes("public")))].sort();
  let set = "";
  if (lv[2] >= 6) { const d = [...weak][0]; const id = int(r, 1, 1e6); p.udp(t + 1, scan, d, 50123, 161, snmp(0xa3, "private", id, CONTACT, "owned-by-scan")); p.udp(t + 1.01, d, scan, 161, 50123, snmp(0xa2, "private", id, CONTACT, "owned-by-scan")); set = d; }
  save(N(lv, "snmp"), p, { level: lv[1], type: "net_snmp", title: "SNMP: default community strings on network devices", goal: "A host is sweeping the network devices with SNMP. Find what it tried, who answered, and whether anything was changed.",
    steps: ["Filter snmp and add columns for snmp.community and the PDU type.", `Exclude the monitoring server: snmp && ip.src != ${nms} && ip.dst != ${nms}.`, "get-response packets show which devices accepted the community string.", "Look for set-request: a write, not a read."],
    qa: [["Which host is sweeping, and with which community strings?", `${scan} with ${comms.join(" and ")}`], ["How many get-requests did it send?", String(gets)], ["Which devices answered (accepting a default community)?", answered.join(", ")], ["Which OID does it ask for, and what is it?", `${SYS} = sysDescr (device model and OS version)`], ["Did it change anything?", set ? `Yes — a set-request with community private changed sysContact (${CONTACT}) on ${set}: it has write access.` : "No set-request in this capture: read access only."]],
    detect: "Alert on SNMP from hosts other than the NMS; remove public/private, use SNMPv3 (auth + privacy) and ACLs that allow only the NMS." });
}

/* ================================================================ 5. TLS versions */
function hello(kind: "c" | "s", ver: "1.0" | "1.2" | "1.3", r: () => number, sni?: string, cipher = 0x1301) {
  const rnd = Buffer.from(Array.from({ length: 32 }, () => Math.floor(r() * 256)));
  const exts: Buffer[] = [];
  if (sni) { const n = Buffer.from(sni); const e = Buffer.alloc(9 + n.length); e.writeUInt16BE(0, 0); e.writeUInt16BE(5 + n.length, 2); e.writeUInt16BE(3 + n.length, 4); e[6] = 0; e.writeUInt16BE(n.length, 7); n.copy(e, 9); exts.push(e); }
  if (ver === "1.3") exts.push(kind === "c" ? Buffer.from([0, 0x2b, 0, 3, 2, 3, 4]) : Buffer.from([0, 0x2b, 0, 2, 3, 4]));
  const extB = Buffer.concat(exts); const legacy = ver === "1.0" ? [3, 1] : [3, 3];
  const body = kind === "c"
    ? Buffer.concat([Buffer.from(legacy), rnd, Buffer.from([0]), ver === "1.0" ? Buffer.from([0, 4, 0x00, 0x05, 0x00, 0x2f]) : Buffer.from([0, 6, 0x13, 0x01, 0xc0, 0x2f, 0x00, 0x2f]), Buffer.from([1, 0]), be16(extB.length), extB])
    : Buffer.concat([Buffer.from(legacy), rnd, Buffer.from([0]), be16(cipher), Buffer.from([0]), be16(extB.length), extB]);
  const hs = Buffer.concat([Buffer.from([kind === "c" ? 1 : 2, 0, (body.length >> 8) & 0xff, body.length & 0xff]), body]);
  return Buffer.concat([Buffer.from([0x16, 3, ver === "1.0" ? 1 : 3]), be16(hs.length), hs]);
}
function genTls(lv: Lv) {
  const r = rng(seedOf("net_tls" + lv[0])), p = new Pcap(), legacy = "10.10.7.12", modern = ["10.10.7.20", "10.10.7.21", "10.10.7.22"];
  const clients = Array.from({ length: 4 + lv[2] }, (_, i) => `10.20.4.${50 + i}`);
  let t = T0, old = 0; const oldClients = new Set<string>();
  for (let i = 0; i < 10 + lv[2] * 4; i++) {
    const c = pick(r, clients), useOld = r() < 0.3, srv = useOld ? legacy : pick(r, modern), sp = int(r, 49152, 65000);
    const ver = useOld ? "1.0" : r() < 0.6 ? "1.3" : "1.2";
    const ch = hello("c", ver, r, useOld ? "payroll-legacy.corp.example" : "portal.corp.example"), sh = hello("s", ver, r, undefined, useOld ? 0x0005 : ver === "1.3" ? 0x1301 : 0xc02f);
    t = p.session(t + r(), c, srv, sp, 443, [[ch, sh]]);
    if (useOld) { old++; oldClients.add(c); }
  }
  if (!old) { const c = clients[0]; t = p.session(t + 1, c, legacy, 50999, 443, [[hello("c", "1.0", r, "payroll-legacy.corp.example"), hello("s", "1.0", r, undefined, 0x0005)]]); old = 1; oldClients.add(c); }
  save(N(lv, "tls"), p, { level: lv[1], type: "net_tls", title: "TLS versions: the server still on TLS 1.0", goal: "Find which server negotiates an obsolete TLS version and a broken cipher, and who depends on it.",
    steps: ["Filter tls.handshake.type == 2 (Server Hello) and add columns for tls.handshake.version and tls.handshake.ciphersuite.", "TLS 1.3 shows version 0x0303 plus the supported_versions extension 0x0304 — do not be fooled by the legacy field.", "Filter tls.handshake.version == 0x0301 for TLS 1.0.", "Read the SNI in the Client Hello to name the application."],
    qa: [["Which server negotiates TLS 1.0, and for which application name?", `${legacy} (payroll-legacy.corp.example)`], ["Which cipher suite does it choose?", "TLS_RSA_WITH_RC4_128_SHA (0x0005): RC4 and no forward secrecy"], ["How many TLS 1.0 sessions are there?", String(old)], ["Which clients use it?", [...oldClients].sort().join(", ")], ["Risk and fix?", "TLS 1.0 and RC4 are prohibited by PCI DSS and broken: upgrade the server to TLS 1.2+ with AEAD ciphers, then disable TLS 1.0/1.1."]],
    detect: "Inventory TLS versions from passive traffic (Zeek ssl.log) and alert on new TLS 1.0/1.1 or RC4 sessions." });
}

/* ================================================================ 6. Wi-Fi deauthentication (802.11) */
const mgmt = (sub: number, da: string, sa: string, bssid: string, seq: number, body: Buffer) => { const h = Buffer.alloc(24); h[0] = sub << 4; h[1] = 0; h.writeUInt16LE(0x013a, 2); macB(da).copy(h, 4); macB(sa).copy(h, 10); macB(bssid).copy(h, 16); h.writeUInt16LE((seq & 0xfff) << 4, 22); return Buffer.concat([h, body]); };
const ie = (id: number, b: Buffer) => Buffer.concat([Buffer.from([id, b.length]), b]);
const beaconBody = (ssid: string, ch: number) => Buffer.concat([Buffer.alloc(8), Buffer.from([0x64, 0, 0x11, 0x04]), ie(0, Buffer.from(ssid)), ie(1, Buffer.from([0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24])), ie(3, Buffer.from([ch]))]);
function genWifi(lv: Lv) {
  const r = rng(seedOf("net_wifi" + lv[0])), p = new Pcap(105), ap = "02:11:22:33:44:01", ssid = "CORP-WIFI", twin = "02:66:66:66:66:01";
  const sta = Array.from({ length: 3 + lv[2] }, (_, i) => `02:11:22:aa:00:${(16 + i).toString(16)}`);
  let t = T0, seq = 0, deauth = 0; const targets = new Set<string>();
  for (let i = 0; i < 10; i++) { p.frame(t, mgmt(8, BCAST, ap, ap, seq++, beaconBody(ssid, 6))); t += 0.1024; }
  for (const s of sta) { p.frame(t, mgmt(11, ap, s, ap, seq++, Buffer.from([0, 0, 1, 0, 0, 0]))); p.frame(t + 0.001, mgmt(11, s, ap, ap, seq++, Buffer.from([0, 0, 2, 0, 0, 0]))); p.frame(t + 0.002, mgmt(0, ap, s, ap, seq++, Buffer.concat([Buffer.from([0x11, 0x04, 0x0a, 0]), ie(0, Buffer.from(ssid))]))); p.frame(t + 0.003, mgmt(1, s, ap, ap, seq++, Buffer.from([0x11, 0x04, 0, 0, 1, 0xc0]))); t += 0.3 + r(); }
  const victim = lv[0] === "F" ? BCAST : sta[int(r, 0, sta.length - 1)];
  const n = 20 + lv[2] * 15;
  for (let i = 0; i < n; i++) { const da = lv[2] >= 6 && i % 3 === 0 ? BCAST : victim; targets.add(da); p.frame(t, mgmt(12, da, ap, ap, i, Buffer.from([7, 0]))); deauth++; t += 0.02; } // spoofed: SA = the AP's BSSID
  if (lv[2] >= 3) for (let i = 0; i < 10; i++) { p.frame(t, mgmt(8, BCAST, twin, twin, i, beaconBody(ssid, 11))); t += 0.1024; }
  for (let i = 0; i < 5; i++) { p.frame(t, mgmt(8, BCAST, ap, ap, seq++, beaconBody(ssid, 6))); t += 0.1024; }
  save(N(lv, "wifi"), p, { level: lv[1], type: "net_wifi", title: "Wi-Fi: deauthentication flood" + (lv[2] >= 3 ? " and an evil twin" : ""), goal: "A wireless monitor captured management frames on the office network. Find the attack and what it is for.",
    steps: ["This capture is raw 802.11 (no Ethernet). Filter wlan.fc.type_subtype == 0x0c for deauthentication frames.", "Add columns for wlan.da, wlan.bssid and wlan.fixed.reason_code.", "Filter wlan.fc.type_subtype == 0x08 (beacons) and compare BSSIDs and channels advertising the same SSID.", "Think about the goal: kick clients off so they reconnect — to capture the WPA handshake or to lure them to a fake AP."],
    qa: [["Which network (SSID and BSSID) is attacked?", `${ssid} (${ap})`], ["How many deauthentication frames are there?", String(deauth)], ["Who is targeted?", [...targets].map(x => (x === BCAST ? "every client (broadcast)" : x)).join(" and ")], ["Which reason code is used?", "7 — Class 3 frame received from nonassociated station"], ["Is there a second access point with the same name?", lv[2] >= 3 ? `Yes — ${twin} beacons ${ssid} on channel 11 (the real AP is on channel 6): an evil twin.` : "No — only the real AP beacons in this capture."]],
    detect: "Wireless IDS alert on deauth bursts and on unknown BSSIDs advertising corporate SSIDs; enable 802.11w (protected management frames) and WPA3." });
}

/* ================================================================ 7. DNS spoofing race */
function genDnsSpoof(lv: Lv) {
  const r = rng(seedOf("net_dnsspoof" + lv[0])), p = new Pcap(), dnsS = "10.10.0.53", dnsMac = macOf(dnsS), atk = `10.20.6.${int(r, 90, 120)}`, atkMac = macOf(atk), domain = "sso.corp.example", real = "10.10.1.25";
  const clients = Array.from({ length: 3 + lv[2] }, (_, i) => `10.20.6.${20 + i}`);
  let t = T0, dup = 0; const hit = new Set<string>();
  // the attacker announces itself normally first (lets students map its MAC to its IP)
  p.frame(t, eth(BCAST, atkMac, 0x0806, arp(1, atkMac, atk, "00:00:00:00:00:00", "10.20.6.1"))); t += 0.5;
  for (let i = 0; i < 6 + lv[2] * 3; i++) {
    const c = pick(r, clients), id = int(r, 1, 65000), sp = int(r, 49152, 65000), q = r() < 0.5 ? domain : pick(r, ["mail.corp.example", "intranet.corp.example", "cdn.example"]);
    p.udp(t, c, dnsS, sp, 53, dns(id, q));
    if (q === domain && r() < 0.7) { // forged answer first: source IP of the DNS server, but the attacker's MAC and a different IP TTL
      p.add(t + 0.0008, dnsS, c, udpTtl(dnsS, c, 53, sp, dns(id, q, { resp: true, a: [atk] }), 128), macOf(c), atkMac);
      dup++; hit.add(c);
    }
    p.udp(t + 0.004, dnsS, c, 53, sp, dns(id, q, { resp: true, a: [q === domain ? real : `198.51.100.${int(r, 2, 200)}`] }), macOf(c), dnsMac);
    t += 0.5 + r() * 2;
  }
  if (!dup) { const c = clients[0], id = 4242, sp = 55555; p.udp(t, c, dnsS, sp, 53, dns(id, domain)); p.add(t + 0.0008, dnsS, c, udpTtl(dnsS, c, 53, sp, dns(id, domain, { resp: true, a: [atk] }), 128), macOf(c), atkMac); p.udp(t + 0.004, dnsS, c, 53, sp, dns(id, domain, { resp: true, a: [real] }), macOf(c), dnsMac); dup = 1; hit.add(c); }
  // the cost: victims then connect to the attacker on 443
  for (const c of hit) t = p.session(t + 1, c, atk, int(r, 49152, 65000), 443, [[Buffer.from([0x16, 3, 1, 0, 4, 1, 0, 0, 0]), Buffer.from([0x16, 3, 3, 0, 4, 2, 0, 0, 0])]]);
  save(N(lv, "dnsspoof"), p, { level: lv[1], type: "net_dnsspoof", title: "DNS spoofing: two answers to one question", goal: `Clients sometimes reach the wrong server for ${domain}. Prove that DNS answers are being forged and find the forger.`,
    steps: ["Filter dns.flags.response == 1 and add columns for dns.id, dns.a, eth.src and ip.ttl.", "Look for two responses with the same transaction ID: Wireshark marks it as dns.retransmit_response / duplicate.", "The forged one arrives first, claims to come from the DNS server's IP, but the Ethernet source MAC and the IP TTL differ.", "Match that MAC to an IP with arp, then check what the victims did next."],
    qa: [["Which domain is targeted, and what is the real address?", `${domain} → ${real}`], ["What address do the forged answers give?", atk], ["How many forged answers are there?", String(dup)], ["Who is the forger, and how do you know?", `${atk} (MAC ${atkMac}): the forged answers carry that source MAC and IP TTL 128, while real answers come from ${dnsMac} with TTL 64; the same MAC announced ${atk} in ARP.`], ["Which clients were fooled (connected to the attacker on 443)?", [...hit].sort().join(", ")]],
    detect: "Alert on duplicate DNS responses with different answers and on DNS responses whose source MAC is not the resolver's; use DNSSEC validation, DHCP snooping + dynamic ARP inspection, and DoT/DoH to the resolver." });
}

/* ================================================================ 8. ARP sweep inside broadcast noise */
function genArpScan(lv: Lv) {
  const r = rng(seedOf("net_arpscan" + lv[0])), p = new Pcap(), net = "10.20.4.", scanner = `${net}${int(r, 150, 199)}`, sMac = macOf(scanner);
  const live = new Set(Array.from({ length: 6 + lv[2] }, () => `${net}${int(r, 2, 140)}`)); live.delete(scanner);
  let t = T0; const noise: Record<string, number> = { mDNS: 0, SSDP: 0, NBNS: 0, "gratuitous ARP": 0 };
  const hosts = [...live];
  for (let i = 0; i < 10 + lv[2] * 5; i++) {
    const h = pick(r, hosts), k = int(r, 0, 3);
    if (k === 0) { p.udp(t, h, "224.0.0.251", 5353, 5353, dns(0, "_printer._tcp.local"), "01:00:5e:00:00:fb"); noise.mDNS++; }
    else if (k === 1) { p.udp(t, h, "239.255.255.250", int(r, 49152, 65000), 1900, Buffer.from("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: 2\r\n\r\n"), "01:00:5e:7f:ff:fa"); noise.SSDP++; }
    else if (k === 2) { const nb = Buffer.concat([Buffer.from([0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]), Buffer.from("FHEPFCELEHFCEPFFFACACACACACACABN"), Buffer.from([0, 0, 0x20, 0, 1])]); p.udp(t, h, `${net}255`, 137, 137, nb, BCAST); noise.NBNS++; }
    else { p.frame(t, eth(BCAST, macOf(h), 0x0806, arp(1, macOf(h), h, "00:00:00:00:00:00", h))); noise["gratuitous ARP"]++; }
    t += r() * 2;
  }
  const last = lv[0] === "F" ? 60 : lv[0] === "J" ? 140 : 254; let req = 0, rep = 0; const rate = lv[0] === "S" ? 0.4 : 0.005;
  for (let i = 1; i <= last; i++) { const ip = `${net}${i}`; if (ip === scanner) continue; p.frame(t, eth(BCAST, sMac, 0x0806, arp(1, sMac, scanner, "00:00:00:00:00:00", ip))); req++;
    if (live.has(ip)) { p.frame(t + 0.0005, eth(sMac, macOf(ip), 0x0806, arp(2, macOf(ip), ip, sMac, scanner))); rep++; } t += rate; }
  const answered = hosts.filter(h => +h.split(".")[3] <= last).sort((a, b) => +a.split(".")[3] - +b.split(".")[3]);
  let smb = 0;
  if (lv[2] >= 6) for (const h of answered) { p.tcp(t, scanner, h, 51000 + smb, 445, 1000 + smb, 0, F.SYN); smb++; t += 0.01; }
  save(N(lv, "arpscan"), p, { level: lv[1], type: "net_arpscan", title: "ARP sweep hidden in broadcast noise", goal: "Most broadcast traffic on a LAN is normal. Find the host mapping the subnet, and what it does next.",
    steps: ["Statistics → Protocol Hierarchy: see which broadcast/multicast protocols are normal background (mDNS, SSDP, NBNS, gratuitous ARP).", "Filter arp.opcode == 1 and use Statistics → Endpoints (Ethernet) — one MAC asking for every address stands out.", "Filter arp.opcode == 2 && eth.dst == <scanner MAC> to see which hosts answered.", "Then filter ip.src == <scanner> to see what it did with the list."],
    qa: [["Which host performs the ARP sweep?", `${scanner} (${sMac})`], ["How many ARP requests did it send, and how many hosts replied?", `${req} requests, ${rep} replies`], ["Which normal background protocols are present?", Object.entries(noise).filter(([, n]) => n > 0).map(([k, n]) => `${k} (${n})`).join(", ")], ["Is the sweep fast or slow, and why does it matter?", lv[0] === "S" ? "Slow — one request every 0.4 s, to stay under rate-based detection; count per source over a long window." : "Fast — hundreds of requests in about a second: easy to catch with a rate threshold."], ["What did it do next?", smb ? `TCP SYN to port 445 on every host that replied (${smb} SYNs): looking for SMB to spread.` : "Nothing else in this capture — keep watching that host."]],
    detect: "Alert when one MAC sends ARP requests for many distinct IPs (Zeek/NIDS or switch ARP inspection), and correlate with follow-up port scans." });
}

export function generateNetwork() {
  fs.mkdirSync(OUT, { recursive: true }); entries.length = 0;
  for (const lv of LEVELS) { genTcp(lv); genSubnet(lv); genVlan(lv); genSnmp(lv); genTls(lv); genWifi(lv); genDnsSpoof(lv); genArpScan(lv); }
  fs.writeFileSync(path.join(OUT, "network_manifest.js"), `/* Training files batch 3 — Network Fundamentals & traffic analysis (generated by scripts/training/network.ts — do not edit) */\nwindow.LABS_MANIFEST = (window.LABS_MANIFEST || []).concat(${JSON.stringify(entries)});\n`);
  return entries;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) { const e = generateNetwork(); console.log(`network training files: ${e.length} pcaps written`); }
