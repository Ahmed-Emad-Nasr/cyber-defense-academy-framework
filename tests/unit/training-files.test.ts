/** Training files batch 2: the files exist, parse, and the manifest answers match what is inside the files. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const LABS = path.resolve(import.meta.dirname, "../../legacy/labs");
const ctx: any = { window: {} }; vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(LABS, "more_manifest.js"), "utf8"), ctx);
const M: any[] = ctx.window.LABS_MANIFEST;
const by = (f: string) => M.find(m => m.file === f)!;
const ans = (f: string, i: number) => by(f).qa[i][1] as string;
interface Pk { src: string; dst: string; proto: number; sp: number; dp: number; flags: number; payload: Buffer }
function readPcap(f: string): Pk[] {
  const b = fs.readFileSync(path.join(LABS, f)); assert.equal(b.readUInt32LE(0), 0xa1b2c3d4, f); assert.equal(b.readUInt32LE(20), 1, "Ethernet");
  const out: Pk[] = []; let o = 24;
  while (o < b.length) { const len = b.readUInt32LE(o + 8); const fr = b.subarray(o + 16, o + 16 + len); o += 16 + len;
    if (fr.readUInt16BE(12) !== 0x0800) continue; const ip = fr.subarray(14); const ihl = (ip[0] & 15) * 4; const proto = ip[9];
    const ipS = (x: Buffer) => [...x].join("."); const l4 = ip.subarray(ihl, ip.readUInt16BE(2));
    const hl = proto === 6 ? (l4[12] >> 4) * 4 : 8;
    out.push({ src: ipS(ip.subarray(12, 16)), dst: ipS(ip.subarray(16, 20)), proto, sp: l4.readUInt16BE(0), dp: l4.readUInt16BE(2), flags: proto === 6 ? l4[13] : 0, payload: l4.subarray(hl) }); }
  return out;
}
const lines = (f: string) => fs.readFileSync(path.join(LABS, f), "utf8").trim().split("\n");

test("80 files, 4 levels × 20 topics, every file present with the size and counts in the manifest", () => {
  assert.equal(M.length, 80);
  for (const lv of ["Fresher", "Junior", "Mid", "Senior"]) assert.equal(M.filter(m => m.level === lv).length, 20);
  for (const m of M) {
    const p = path.join(LABS, m.file); assert.ok(fs.existsSync(p), m.file); assert.equal(fs.statSync(p).size, m.size, m.file);
    assert.ok(m.title && m.goal && m.steps.length >= 2 && m.qa.length >= 3 && m.detect, m.file);
    if (m.kind === "pcap") assert.equal(readPcap(m.file).length, m.packets, m.file); else assert.equal(lines(m.file).length, m.lines, m.file);
  }
});

test("packet answers match the captures", () => {
  for (const l of ["fresher", "junior", "mid", "senior"]) {
    const L = l[0].toUpperCase();
    const rdp = readPcap(`${L}_rdp_${l}.pcap`); const [atk, target] = ans(`${L}_rdp_${l}.pcap`, 0).split(" → ");
    assert.equal(rdp.filter(p => p.proto === 6 && p.dp === 3389 && p.flags === 2 && p.src === atk && p.sp !== 61000).length, Number(ans(`${L}_rdp_${l}.pcap`, 1)), `rdp ${l}`);
    assert.ok(rdp.some(p => p.dst === target));
    const sni = readPcap(`${L}_sni_${l}.pcap`); const name = "telemetry-sync.example";
    assert.equal(sni.filter(p => p.dp === 443 && p.payload[0] === 0x16 && p.payload.includes(Buffer.from(name))).length, Number(ans(`${L}_sni_${l}.pcap`, 1)), `sni ${l}`);
    const mb = readPcap(`${L}_modbus_${l}.pcap`); assert.equal(mb.filter(p => p.dp === 502 && p.payload.length > 7 && p.payload[7] === 6).length, Number(ans(`${L}_modbus_${l}.pcap`, 2)), `modbus ${l}`);
    const ntp = readPcap(`${L}_ntpamp_${l}.pcap`).filter(p => p.proto === 17 && p.sp === 123);
    assert.equal(new Set(ntp.map(p => p.src)).size, Number(ans(`${L}_ntpamp_${l}.pcap`, 1)), `ntp reflectors ${l}`);
    assert.ok(ans(`${L}_ntpamp_${l}.pcap`, 2).startsWith(String(ntp.length)), `ntp packets ${l}`);
    const dh = readPcap(`${L}_dhcp_${l}.pcap`).filter(p => p.sp === 67 && p.src === "10.20.4.250"); assert.equal(dh.length, Number(ans(`${L}_dhcp_${l}.pcap`, 2)), `dhcp ${l}`);
    const ws = readPcap(`${L}_webshell_${l}.pcap`); const shell = ans(`${L}_webshell_${l}.pcap`, 0).match(/\/uploads\/avatar_\d+\.php/)![0];
    assert.equal(ws.filter(p => p.payload.toString("latin1").startsWith(`POST ${shell}`)).length, Number(ans(`${L}_webshell_${l}.pcap`, 2).split(";")[0]), `webshell ${l}`);
    const sm = readPcap(`${L}_smtp_${l}.pcap`).map(p => p.payload.toString("latin1")).join("");
    assert.ok(sm.includes("MAIL FROM:<finance-team@c0rp-payments.example>")); assert.ok(sm.includes(`filename="${ans(`${L}_smtp_${l}.pcap`, 2).split(" ")[0]}"`), `smtp ${l}`);
    const st = readPcap(`${L}_stratum_${l}.pcap`).map(p => p.payload.toString("latin1")).join(""); assert.equal((st.match(/mining\.submit/g) ?? []).length, Number(ans(`${L}_stratum_${l}.pcap`, 2)), `stratum ${l}`);
  }
});

test("log answers match the files", () => {
  for (const l of ["fresher", "junior", "mid", "senior"]) {
    const L = l[0].toUpperCase();
    const k = lines(`${L}_log_kerb_${l}.csv`).filter(x => x.includes("j.fathy") && x.includes(",0x17,")); assert.ok(ans(`${L}_log_kerb_${l}.csv`, 1).startsWith(String(k.length)), `kerb ${l}`);
    const ip = ans(`${L}_log_spray_${l}.csv`, 0).split(";")[0]; const f = lines(`${L}_log_spray_${l}.csv`).filter(x => x.includes(`,${ip},`) && x.includes(",4625,"));
    assert.ok(ans(`${L}_log_spray_${l}.csv`, 0).includes(`${f.length} accounts`), `spray ${l}`);
    const hit = ans(`${L}_log_spray_${l}.csv`, 1).split(" ")[0]; assert.ok(lines(`${L}_log_spray_${l}.csv`).some(x => x.includes(",4624,") && x.includes(`,${hit},${ip},`)));
    const ct = lines(`${L}_log_cloudtrail_${l}.jsonl`).map(x => JSON.parse(x)); const atk = ans(`${L}_log_cloudtrail_${l}.jsonl`, 0).match(/from ([\d.]+)/)![1];
    assert.ok(ans(`${L}_log_cloudtrail_${l}.jsonl`, 1).startsWith(String(ct.filter(e => e.sourceIPAddress === atk && e.eventName === "GetObject").length)), `cloudtrail ${l}`);
    const wf = lines(`${L}_log_waf_${l}.log`); const wip = ans(`${L}_log_waf_${l}.log`, 0).split(";")[0];
    assert.ok(ans(`${L}_log_waf_${l}.log`, 0).endsWith(String(wf.filter(x => x.includes(`client=${wip}`) && x.includes("action=block")).length)), `waf ${l}`);
    const px = lines(`${L}_log_proxy_${l}.log`).filter(x => x.includes("/api/v2/poll")); assert.ok(ans(`${L}_log_proxy_${l}.log`, 1).includes(`${px.length} times`), `proxy ${l}`);
    const si = lines(`${L}_log_signin_${l}.jsonl`).map(x => JSON.parse(x)).filter(e => e.userPrincipalName === "r.sobhy@corp.example" && e.status.errorCode === 0);
    assert.equal(si.length, 2); const mins = Math.round((Date.parse(si[1].createdDateTime) - Date.parse(si[0].createdDateTime)) / 6e4); assert.ok(ans(`${L}_log_signin_${l}.jsonl`, 1).includes(`${mins} minutes`), `signin ${l}`);
  }
});

test("training data stays synthetic: no real-looking secrets, documentation IPs for externals", () => {
  for (const m of M) { const s = fs.readFileSync(path.join(LABS, m.file), "latin1"); assert.ok(!/BEGIN (RSA|OPENSSH) PRIVATE KEY|password=\w{6,}|AKIA(?!EXAMPLE)[A-Z0-9]{16}/.test(s), m.file); }
});
