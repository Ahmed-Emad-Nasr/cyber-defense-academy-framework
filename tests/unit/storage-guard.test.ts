/** Storage guard: usage, safe pruning, checksummed backups, merge across devices, corrupt-value quarantine. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { usage, prune, makeBackup, parseBackup, restore, mergePractice, readJSON, checksum } from "../../src/lib/storage/guard.ts";
import type { KV } from "../../src/lib/storage/index.ts";

class Mem implements KV { m = new Map<string, string>(); get length() { return this.m.size; } key(i: number) { return [...this.m.keys()][i] ?? null; } getItem(k: string) { return this.m.get(k) ?? null; } setItem(k: string, v: string) { this.m.set(k, String(v)); } removeItem(k: string) { this.m.delete(k); } }
const practice = (n: number) => JSON.stringify({ closed: { "S1#1": { k: "S1#1", closed: 5, verdict: "TP", graded: { pct: 80, steps: [{ id: "a", title: "T", ok: true, given: "x", answer: "x", help: "long help ".repeat(50) }] } } }, activity: Array.from({ length: n }, (_, i) => ({ t: i, kind: "siem", v: "index=* " + i })), history: Array.from({ length: 30 }, (_, i) => "q" + i), contained: ["WS-1"], blocks: [] });

test("usage counts UTF-16 bytes and flags platform keys", () => {
  const s = new Mem(); s.setItem("soc-xp", "12"); s.setItem("other-site", "x");
  const u = usage(s); assert.equal(u.total, 2 * ("soc-xp".length + 2) + 2 * ("other-site".length + 1));
  assert.equal(u.rows.find(r => r.key === "soc-xp")!.platform, true); assert.equal(u.rows.find(r => r.key === "other-site")!.platform, false);
});

test("prune frees space but never removes progress", () => {
  const s = new Mem(); s.setItem("soc-practice", practice(600)); s.setItem("soc-query-history", JSON.stringify(Array(200).fill("index=*"))); s.setItem("soc-sim-query-S1", "x"); s.setItem("soc-xp", "900"); s.setItem("soc-qbank", '{"a":1}');
  const r = prune(s); assert.ok(r.freed > 0);
  assert.equal(s.getItem("soc-query-history"), null); assert.equal(s.getItem("soc-sim-query-S1"), null);
  assert.equal(s.getItem("soc-xp"), "900"); assert.equal(s.getItem("soc-qbank"), '{"a":1}');
  const p = JSON.parse(s.getItem("soc-practice")!); assert.equal(p.activity.length, 200); assert.equal(p.history.length, 10); assert.ok(p.closed["S1#1"].graded.pct === 80);
  prune(s, 2); const p2 = JSON.parse(s.getItem("soc-practice")!); assert.equal(p2.activity.length, 60); assert.equal(p2.closed["S1#1"].graded.steps[0].help, undefined); assert.equal(p2.closed["S1#1"].graded.steps[0].ok, true);
});

test("backups are checksummed, reject tampering and foreign keys, and restore replace/merge", () => {
  const a = new Mem(); a.setItem("soc-practice", practice(3)); a.setItem("soc-xp", "10"); a.setItem("not-ours", "zzz");
  const b = makeBackup(a, new Date("2027-04-12T00:00:00Z"));
  assert.equal(b.keys["not-ours"], undefined); assert.equal(b.sum, checksum(Object.entries(b.keys)));
  const ok = parseBackup(JSON.stringify(b)); assert.notEqual(typeof ok, "string");
  assert.match(parseBackup(JSON.stringify({ ...b, keys: { ...b.keys, "soc-xp": "99999" } })) as string, /checksum/);
  assert.match(parseBackup(JSON.stringify({ ...b, keys: { evil: "1" }, sum: checksum([["evil", "1"]]) })) as string, /does not use/);
  assert.match(parseBackup("{nope") as string, /JSON/);
  assert.notEqual(typeof parseBackup(JSON.stringify({ "soc-xp": "5" })), "string", "older flat Study Center export accepted");
  const c = new Mem(); c.setItem("soc-qbank", "{}"); restore(c, ok as any, "replace"); assert.equal(c.getItem("soc-qbank"), null); assert.equal(c.getItem("soc-xp"), "10");
  /* merge: cases from both devices survive */
  const d = new Mem(); d.setItem("soc-practice", JSON.stringify({ closed: { "S2#9": { k: "S2#9", closed: 7 } }, contained: ["WS-2"], blocks: [{ id: "b1", kind: "ip", value: "1.2.3.4" }] }));
  restore(d, ok as any, "merge"); const m = JSON.parse(d.getItem("soc-practice")!);
  assert.ok(m.closed["S2#9"] && m.closed["S1#1"]); assert.deepEqual(m.contained.sort(), ["WS-1", "WS-2"]); assert.equal(m.blocks.length, 1);
});

test("merge keeps the newest closure of the same case", () => {
  const m = mergePractice({ closed: { k: { closed: 10, verdict: "FP" } } }, { closed: { k: { closed: 20, verdict: "TP" } } });
  assert.equal(m.closed.k.verdict, "TP"); assert.equal(mergePractice(null, { a: 1 }).a, 1);
});

test("a corrupt value is quarantined before it can be overwritten", () => {
  const s = new Mem(); s.setItem("soc-practice", "{broken");
  assert.deepEqual(readJSON(s, "soc-practice", { empty: true }), { empty: true });
  const q = [...s.m.keys()].find(k => k.startsWith("soc-corrupt:soc-practice:")); assert.ok(q); assert.equal(s.getItem(q!), "{broken");
});

test("wipeAll removes every platform key and leaves foreign keys alone", async () => {
  const { wipeAll } = await import("../../src/lib/storage/guard.ts");
  const m = new Map<string, string>([["soc-practice", "{}"], ["soc-learn", "{}"], ["soc-coach", "{}"], ["soc-student", "{}"], ["other-app", "x"]]);
  const kv = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), get length() { return m.size; }, key: (i: number) => [...m.keys()][i] ?? null };
  const gone = wipeAll(kv);
  assert.equal(gone.length, 4); assert.deepEqual([...m.keys()], ["other-app"]);
});
