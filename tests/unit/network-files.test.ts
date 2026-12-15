/** Training files batch 3 (Network Fundamentals): the captures exist, parse, and the manifest answers match the packets. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const LABS = path.resolve(import.meta.dirname, "../../legacy/labs");
const ctx: any = { window: {} }; vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(LABS, "network_manifest.js"), "utf8"), ctx);
const M: any[] = ctx.window.LABS_MANIFEST;
const ans = (f: string, i: number) => M.find(m => m.file === f)!.qa[i][1] as string;
interface Fr { link: number; eth?: { dst: string; src: string; type: number; tags: number[] }; arp?: { op: number; sIp: string; tIp: string; sMac: string }; ip?: { src: string; dst: string; proto: number; ttl: number }; sp?: number; dp?: number; flags?: number; payload?: Buffer; wlan?: { sub: number; da: string; bssid: string; body: Buffer } }
const mac = (b: Buffer) => [...b].map(x => x.toString(16).padStart(2, "0")).join(":");
const ip4 = (b: Buffer) => [...b].join(".");
function read(f: string): Fr[] {
  const b = fs.readFileSync(path.join(LABS, f)); assert.equal(b.readUInt32LE(0), 0xa1b2c3d4, f); const link = b.readUInt32LE(20);
  const out: Fr[] = []; let o = 24;
  while (o < b.length) { const len = b.readUInt32LE(o + 8); const fr = b.subarray(o + 16, o + 16 + len); o += 16 + len;
    if (link === 105) { out.push({ link, wlan: { sub: (fr[0] >> 4) & 15, da: mac(fr.subarray(4, 10)), bssid: mac(fr.subarray(16, 22)), body: fr.subarray(24) } }); continue; }
    let off = 12; const tags: number[] = []; let type = fr.readUInt16BE(off);
    while (type === 0x8100) { tags.push(fr.readUInt16BE(off + 2) & 0x0fff); off += 4; type = fr.readUInt16BE(off); }
    const x: Fr = { link, eth: { dst: mac(fr.subarray(0, 6)), src: mac(fr.subarray(6, 12)), type, tags } }; const body = fr.subarray(off + 2);
    if (type === 0x0806) x.arp = { op: body.readUInt16BE(6), sMac: mac(body.subarray(8, 14)), sIp: ip4(body.subarray(14, 18)), tIp: ip4(body.subarray(24, 28)) };
    if (type === 0x0800) { const ihl = (body[0] & 15) * 4; x.ip = { src: ip4(body.subarray(12, 16)), dst: ip4(body.subarray(16, 20)), proto: body[9], ttl: body[8] }; const l4 = body.subarray(ihl, body.readUInt16BE(2));
      if (x.ip.proto === 6 || x.ip.proto === 17) { x.sp = l4.readUInt16BE(0); x.dp = l4.readUInt16BE(2); x.flags = x.ip.proto === 6 ? l4[13] : 0; x.payload = l4.subarray(x.ip.proto === 6 ? (l4[12] >> 4) * 4 : 8); } }
    out.push(x); }
  return out;
}
const LV = [["F", "fresher"], ["J", "junior"], ["M", "mid"], ["S", "senior"]];

test("32 network captures, 8 topics × 4 levels, sizes and packet counts match the manifest", () => {
  assert.equal(M.length, 32);
  for (const m of M) { const p = path.join(LABS, m.file); assert.ok(fs.existsSync(p), m.file); assert.equal(fs.statSync(p).size, m.size, m.file); assert.equal(read(m.file).length, m.packets, m.file); assert.ok(m.qa.length >= 4 && m.steps.length >= 3 && m.detect, m.file); }
});

test("network answers match the packets", () => {
  for (const [L, l] of LV) {
    const tcpF = `${L}_net_tcp_${l}.pcap`, tcp = read(tcpF);
    const synack = new Set(tcp.filter(p => p.flags === 0x12 && p.ip!.src.startsWith("10.10.1.") && p.ip!.src !== "10.10.1.80").map(p => p.sp)); assert.deepEqual([...synack].sort((a, b) => a! - b!).join(", "), ans(tcpF, 0).split(", ").map(Number).sort((a, b) => a - b).join(", "), `open ${l}`);
    assert.deepEqual(new Set(tcp.filter(p => p.flags === 0x14).map(p => String(p.sp))), new Set(ans(tcpF, 1).split(", ")), `closed ${l}`);
    const syn = tcp.filter(p => p.flags === 0x02); const seen = new Map<string, number>(); for (const p of syn) { const k = `${p.sp}-${p.dp}`; seen.set(k, (seen.get(k) ?? 0) + 1); }
    assert.equal([...seen.values()].reduce((n, c) => n + (c - 1), 0), Number(ans(tcpF, 3)), `retrans ${l}`);
    assert.ok(tcp.some(p => p.payload?.toString("latin1").startsWith("SSH-2.0-OpenSSH_9.6")));

    const snF = `${L}_net_subnet_${l}.pcap`, sn = read(snF); const bad = ans(snF, 1);
    assert.equal(sn.filter(p => p.arp?.op === 1 && p.arp.sIp === bad && p.arp.tIp === "10.20.9.20").length, Number(ans(snF, 3)), `subnet ${l}`);
    assert.ok(!sn.some(p => p.arp?.op === 2 && p.arp.sIp === "10.20.9.20"), "nobody answers for the off-subnet address");

    const vF = `${L}_net_vlan_${l}.pcap`, v = read(vF);
    assert.equal(v.filter(p => p.eth!.tags.length === 2 && p.eth!.tags[0] === 1 && p.eth!.tags[1] === 20).length, Number(ans(vF, 0)), `vlan ${l}`);
    assert.equal(v.filter(p => p.eth!.tags.length === 1).length, Number(ans(vF, 3)));

    const sF = `${L}_net_snmp_${l}.pcap`, s = read(sF); const scanner = ans(sF, 0).split(" ")[0];
    assert.equal(s.filter(p => p.ip?.src === scanner && p.dp === 161 && p.payload![0] === 0x30 && p.payload!.includes(Buffer.from([0xa0]))).length, Number(ans(sF, 1)), `snmp gets ${l}`);
    const responders = new Set(s.filter(p => p.ip?.dst === scanner && p.sp === 161 && p.payload!.includes(Buffer.from("public"))).map(p => p.ip!.src));
    assert.deepEqual([...responders].sort().join(", "), ans(sF, 2), `snmp responders ${l}`);
    assert.equal(s.some(p => p.ip?.src === scanner && p.payload?.includes(Buffer.from([0xa3]))), ans(sF, 4).startsWith("Yes"), `snmp set ${l}`);

    const tF = `${L}_net_tls_${l}.pcap`, t = read(tF);
    const sh10 = t.filter(p => p.sp === 443 && p.payload?.[0] === 0x16 && p.payload[5] === 2 && p.payload[9] === 3 && p.payload[10] === 1);
    assert.equal(sh10.length, Number(ans(tF, 2)), `tls1.0 ${l}`); assert.ok(sh10.every(p => p.ip!.src === "10.10.7.12"));
    assert.deepEqual([...new Set(sh10.map(p => p.ip!.dst))].sort().join(", "), ans(tF, 3), `tls clients ${l}`);

    const wF = `${L}_net_wifi_${l}.pcap`, wf = read(wF); assert.equal(wf[0].link, 105);
    const de = wf.filter(p => p.wlan!.sub === 12); assert.equal(de.length, Number(ans(wF, 1)), `deauth ${l}`); assert.ok(de.every(p => p.wlan!.body.readUInt16LE(0) === 7));
    const bssids = new Set(wf.filter(p => p.wlan!.sub === 8).map(p => p.wlan!.bssid)); assert.equal(bssids.size > 1, ans(wF, 4).startsWith("Yes"), `twin ${l}`);

    const dF = `${L}_net_dnsspoof_${l}.pcap`, d = read(dF); const atk = ans(dF, 1);
    const forged = d.filter(p => p.sp === 53 && p.ip?.ttl === 128); assert.equal(forged.length, Number(ans(dF, 2)), `forged ${l}`);
    assert.ok(forged.every(p => p.ip!.src === "10.10.0.53" && p.payload!.includes(Buffer.from(atk.split(".").map(Number)))));
    assert.deepEqual([...new Set(d.filter(p => p.ip?.dst === atk && p.dp === 443 && p.flags === 2).map(p => p.ip!.src))].sort().join(", "), ans(dF, 4), `fooled ${l}`);

    const aF = `${L}_net_arpscan_${l}.pcap`, a = read(aF); const sc = ans(aF, 0).split(" ")[0];
    const [req, rep] = ans(aF, 1).match(/\d+/g)!.map(Number);
    assert.equal(a.filter(p => p.arp?.op === 1 && p.arp.sIp === sc && p.arp.tIp !== sc).length, req, `arp req ${l}`);
    assert.equal(a.filter(p => p.arp?.op === 2 && p.eth!.dst === a.find(x => x.arp?.sIp === sc)!.arp!.sMac).length, rep, `arp rep ${l}`);
  }
});
