"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = require("./root.cjs");
const context = {};
context.window = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(root, "data", "advanced.js"), "utf8"), context);

for (let id = 1; id <= 12; id++) {
  const [session] = context.DQ_ADVANCED[id];
  assert.ok(session, `Module ${id} has an advanced casefile`);
  assert.equal(session.sets.length, 1);
  assert.equal(session.sets[0].items.length, 4);
  for (const [index, item] of session.sets[0].items.entries()) {
    assert.equal(item.t, "mc", `Module ${id}, question ${index + 1} is graded`);
    assert.ok(item.w, `Module ${id}, question ${index + 1} explains its answer`);
    assert.ok(Number.isInteger(item.a) && item.a >= 0 && item.a < item.o.length);
    for (let option = 0; option < item.o.length; option++) {
      assert.ok(item.wn[String(option)], `Module ${id}, question ${index + 1}, option ${option + 1} has an explanation`);
    }
  }
}

const labsContext = {};
labsContext.window = labsContext;
vm.createContext(labsContext);
vm.runInContext(fs.readFileSync(path.join(root, "labs", "manifest.js"), "utf8"), labsContext);
vm.runInContext(fs.readFileSync(path.join(root, "labs", "advanced_manifest.js"), "utf8"), labsContext);
const extendedLabs = labsContext.LABS_MANIFEST.filter(lab => lab.file.startsWith("advanced_"));
assert.equal(extendedLabs.length, 16);
for (const lab of extendedLabs) assert.ok(fs.existsSync(path.join(root, "labs", lab.file)), `${lab.file} exists`);

const expectedPackets = {
  "advanced_dns_txt_anomaly.pcap": 31,
  "advanced_periodic_https.pcap": 104,
  "advanced_network_scan.pcap": 48
};
for (const file of Object.keys(expectedPackets)) {
  const bytes = fs.readFileSync(path.join(root, "labs", file));
  assert.equal(bytes.readUInt32LE(0), 0xa1b2c3d4, `${file} is classic PCAP`);
  assert.equal(bytes.readUInt32LE(20), 1, `${file} uses Ethernet framing`);
  let offset = 24, packets = 0;
  while (offset < bytes.length) {
    assert.ok(offset + 16 <= bytes.length, `${file} packet header is complete`);
    const length = bytes.readUInt32LE(offset + 8);
    assert.ok(length >= 14 && offset + 16 + length <= bytes.length, `${file} packet body is complete`);
    const ip = offset + 16 + 14, headerLength = (bytes[ip] & 15) * 4;
    let sum = 0;
    for (let i = 0; i < headerLength; i += 2) sum += bytes.readUInt16BE(ip + i);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >>> 16);
    assert.equal(sum, 0xffff, `${file} IPv4 header checksum is valid`);
    offset += 16 + length;
    packets++;
  }
  assert.equal(packets, expectedPackets[file], `${file} has the expected packet count`);
}

console.log("advanced content tests passed");
