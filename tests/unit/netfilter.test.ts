/** Network sensor view: packets from firewall/proxy/DNS/Sysmon/pcap and Wireshark-style display filters. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { toPackets, applyNetFilter, parseFilter } from "../../src/lib/practice/netfilter.ts";

const rows = [
  { table: "Firewall", r: { TimeGenerated: "2027-04-15T11:03:56Z", src_ip: "10.10.6.13", dest_ip: "203.0.113.9", dest_port: 4444, proto: "tcp", action: "deny", rule: "egress", bytes: 120 } },
  { table: "Proxy", r: { TimeGenerated: "2027-04-15T11:04:00Z", src_ip: "10.10.6.13", url: "https://login-corp.example/x", domain: "login-corp.example", method: "POST", status: 200, action: "allowed", bytes_out: 900 } },
  { table: "DNS", r: { TimeGenerated: "2027-04-15T11:03:50Z", src_ip: "10.10.6.13", query: "login-corp.example", qtype: "A", answer: "198.51.100.7", rcode: "NOERROR" } },
  { table: "Sysmon_2", r: { TimeGenerated: "2027-04-15T11:05:00Z", Computer: "WS-FIN-07", EventID: 3, Image: "C:\\Windows\\System32\\rundll32.exe", DestinationIp: "203.0.113.9", DestinationPort: 443 } },
  { table: "Sysmon", r: { TimeGenerated: "2027-04-15T11:05:00Z", Computer: "WS-FIN-07", EventID: 1, Image: "x" } },
];
const pcap = [{ t: "2027-04-15T11:06:00Z", src_ip: "10.20.4.250", dest_ip: "10.20.4.11", proto: "ICMP", _raw: "102 12:50:01.004 10.20.4.250 10.20.4.11 ICMP 74 Echo (ping) request" }];
const pk = toPackets(rows, pcap);
const n = (f: string) => { const r = applyNetFilter(pk, f); assert.ok(r.ok, f + " " + (r as any).error); return (r as any).rows.length; };

test("packets are built from every network source, in time order", () => {
  assert.equal(pk.length, 5); assert.deepEqual(pk.map(p => p.no), [1, 2, 3, 4, 5]);
  assert.equal(pk[0].proto, "DNS"); assert.equal(pk.find(p => p.src_table === "proxy")!.proto, "TLS"); assert.equal(pk.find(p => p.src_table === "pcap")!.len, 74);
});

test("display filters", () => {
  assert.equal(n(""), 5);
  assert.equal(n("ip.addr == 203.0.113.9"), 2);
  assert.equal(n("ip.dst == 203.0.113.9 && tcp.port == 4444"), 1);
  assert.equal(n("dns"), 1); assert.equal(n("tls or http"), 2); assert.equal(n("icmp"), 1);
  assert.equal(n('frame contains "rundll32"'), 1);
  assert.equal(n('dns.qry.name contains "login"'), 1);
  assert.equal(n("action == deny"), 1);
  assert.equal(n("!(ip.src == 10.10.6.13)"), 2);
  assert.equal(n("ip.addr == 10.10.0.0/16"), 3);
  assert.equal(n("frame.len > 100"), 2);
  for (const bad of ["ip.addr ==", "(dns", "foo"]) assert.equal(applyNetFilter(pk, bad).ok, false, bad);
  assert.equal(parseFilter(""), null);
});
