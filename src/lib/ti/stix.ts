/**
 * STIX 2.1 export and import (Phase 6). Deterministic: object IDs are UUIDv5 of the TIP ID, so exporting twice gives
 * the same bundle. Runs in Node and in the browser (own SHA-1, no crypto dependency).
 */
import type { TipIndicator, Indicator } from "./model.ts";
import type { IType } from "./classify.ts";
import { classify } from "./classify.ts";

/* ---- SHA-1 + UUIDv5 (RFC 4122 §4.3) */
function sha1(bytes: Uint8Array): Uint8Array {
  const ml = bytes.length * 8, withPad = ((bytes.length + 9 + 63) >> 6) << 6, m = new Uint8Array(withPad);
  m.set(bytes); m[bytes.length] = 0x80; const dv = new DataView(m.buffer); dv.setUint32(withPad - 4, ml >>> 0); dv.setUint32(withPad - 8, Math.floor(ml / 2 ** 32));
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0; const w = new Uint32Array(80);
  for (let o = 0; o < withPad; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
      const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0; e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20), ov = new DataView(out.buffer); [h0, h1, h2, h3, h4].forEach((x, i) => ov.setUint32(i * 4, x)); return out;
}
const NS = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"; // RFC 4122 URL namespace
export function uuid5(name: string, ns = NS): string {
  const nsb = new Uint8Array(16); ns.replace(/-/g, "").match(/../g)!.forEach((x, i) => (nsb[i] = parseInt(x, 16)));
  const nb = new TextEncoder().encode(name), all = new Uint8Array(16 + nb.length); all.set(nsb); all.set(nb, 16);
  const hsh = sha1(all).slice(0, 16); hsh[6] = (hsh[6] & 0x0f) | 0x50; hsh[8] = (hsh[8] & 0x3f) | 0x80;
  const hex = [...hsh].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
const sid = (type: string, key: string) => `${type}--${uuid5("cda-tip:" + key)}`;

/* ---- TLP: STIX 2.1 predefined marking definitions (TLP 1.0); TLP 2.0 CLEAR maps to WHITE, AMBER+STRICT to AMBER */
export const TLP_MARKING: Record<string, string> = {
  "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "TLP:WHITE": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
  "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
  "TLP:AMBER+STRICT": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "TLP:RED": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
};
const TLP_OF_MARKING = Object.fromEntries(Object.entries(TLP_MARKING).filter(([k]) => !/CLEAR|STRICT/.test(k)).map(([k, v]) => [v, k === "TLP:WHITE" ? "TLP:CLEAR" : k]));

const q = (v: string) => `'${v.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
/** STIX patterning for each indicator type (custom properties use the x_ prefix, as the spec requires) */
export function stixPattern(type: IType, v: string): string | null {
  switch (type) {
    case "ip": return `[ipv4-addr:value = ${q(v)}]`;
    case "ipv6": return `[ipv6-addr:value = ${q(v)}]`;
    case "domain": return `[domain-name:value = ${q(v)}]`;
    case "url": return `[url:value = ${q(v)}]`;
    case "email": return `[email-addr:value = ${q(v)}]`;
    case "md5": return `[file:hashes.MD5 = ${q(v)}]`;
    case "sha1": return `[file:hashes.'SHA-1' = ${q(v)}]`;
    case "sha256": return `[file:hashes.'SHA-256' = ${q(v)}]`;
    case "ssdeep": return `[file:hashes.SSDEEP = ${q(v)}]`;
    case "filename": return `[file:name = ${q(v)}]`;
    case "filepath": { const i = Math.max(v.lastIndexOf("\\"), v.lastIndexOf("/")); return `[file:name = ${q(v.slice(i + 1))} AND file:parent_directory_ref.path = ${q(v.slice(0, i))}]`; }
    case "registry": { const i = v.lastIndexOf("\\"); return `[windows-registry-key:key = ${q(v.slice(0, i))} AND windows-registry-key:values[*].name = ${q(v.slice(i + 1))}]`; }
    case "mutex": return `[mutex:name = ${q(v)}]`;
    case "ja3": return `[network-traffic:x_ja3 = ${q(v)}]`;
    case "ja3s": return `[network-traffic:x_ja3s = ${q(v)}]`;
    case "user-agent": return `[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = ${q(v)}]`;
    default: return null;
  }
}
const PAT: [RegExp, IType][] = [[/^ipv4-addr:value$/, "ip"], [/^ipv6-addr:value$/, "ipv6"], [/^domain-name:value$/, "domain"], [/^url:value$/, "url"], [/^email-addr:value$/, "email"],
  [/^file:hashes\.(MD5|'MD5')$/i, "md5"], [/^file:hashes\.'SHA-1'$/i, "sha1"], [/^file:hashes\.'SHA-256'$/i, "sha256"], [/^file:hashes\.(SSDEEP|'SSDEEP')$/i, "ssdeep"], [/^file:name$/, "filename"],
  [/^mutex:name$/, "mutex"], [/^network-traffic:x_ja3$/, "ja3"], [/^network-traffic:x_ja3s$/, "ja3s"], [/^network-traffic:extensions\.'http-request-ext'\.request_header\.'User-Agent'$/, "user-agent"], [/^windows-registry-key:key$/, "registry"]];
/** first comparison of a pattern → our type and value (enough for the indicator patterns feeds send) */
export function parsePattern(p: string): { type: IType; value: string } | null {
  const m = p.match(/\[\s*([a-z0-9-]+:[^\s=]+)\s*=\s*'((?:\\.|[^'\\])*)'/i);
  if (!m) return null;
  const hit = PAT.find(([re]) => re.test(m[1]));
  const value = m[2].replace(/\\(.)/g, "$1");
  if (!hit) return null;
  if (hit[1] === "registry") { const n = p.match(/values\[\*\]\.name\s*=\s*'((?:\\.|[^'\\])*)'/); return { type: "registry", value: n ? `${value}\\${n[1].replace(/\\(.)/g, "$1")}` : value }; }
  return { type: hit[1], value };
}

export interface StixObjects { actors?: any[]; intrusionSets?: any[]; campaigns?: any[]; malware?: any[]; infrastructure?: any[]; reports?: any[]; relationships?: { source: string; type: string; target: string }[]; techniques?: Record<string, { name: string }> }
const IDENTITY = { type: "identity", spec_version: "2.1", id: sid("identity", "dark-souls-soc"), created: "2026-01-01T00:00:00.000Z", modified: "2026-01-01T00:00:00.000Z", name: "Dark Souls SOC (fictional)", identity_class: "organization", sectors: ["wholesale"] };
const ts = (s: string) => (s.length === 20 ? s.replace("Z", ".000Z") : s);

/** a STIX 2.1 bundle of indicators, plus (optionally) the actors/campaigns/malware/reports they relate to */
export function toStix(inds: (TipIndicator | Indicator)[], o: StixObjects = {}): { type: "bundle"; id: string; objects: any[] } {
  const objs: any[] = [IDENTITY];
  const refOf = new Map<string, string>(); // TIP id → STIX id
  const add = (x: any, tipId?: string) => { objs.push(x); if (tipId) refOf.set(tipId, x.id); return x; };
  const common = (key: string, created: string) => ({ spec_version: "2.1", id: "", created: ts(created), modified: ts(created), created_by_ref: IDENTITY.id });
  for (const a of o.actors ?? []) add({ type: "threat-actor", ...common(a.id, "2026-01-01T00:00:00Z"), id: sid("threat-actor", a.id), name: a.name, aliases: a.aliases, description: a.description, threat_actor_types: ["crime-syndicate"], primary_motivation: /espionage/.test(a.motivation) ? "organizational-gain" : "personal-gain", sophistication: a.sophistication, x_cda_code: a.code }, a.id);
  for (const s of o.intrusionSets ?? []) add({ type: "intrusion-set", ...common(s.id, s.firstSeen), id: sid("intrusion-set", s.id), name: s.name, first_seen: ts(s.firstSeen), last_seen: ts(s.lastSeen) }, s.id);
  for (const c of o.campaigns ?? []) add({ type: "campaign", ...common(c.id, c.firstSeen), id: sid("campaign", c.id), name: c.name, objective: c.objective, first_seen: ts(c.firstSeen), last_seen: ts(c.lastSeen) }, c.id);
  for (const m of o.malware ?? []) add(m.kind === "tool" ? { type: "tool", ...common(m.id, "2026-01-01T00:00:00Z"), id: sid("tool", m.id), name: m.name, tool_types: m.types } : { type: "malware", ...common(m.id, "2026-01-01T00:00:00Z"), id: sid("malware", m.id), name: m.name, is_family: true, malware_types: m.types }, m.id);
  for (const f of o.infrastructure ?? []) add({ type: "infrastructure", ...common(f.id, "2026-01-01T00:00:00Z"), id: sid("infrastructure", f.id), name: f.name, infrastructure_types: ["command-and-control", "hosting-malware"] }, f.id);
  const techs = new Set<string>([...(o.campaigns ?? []).flatMap(c => c.techniques ?? []), ...(o.malware ?? []).flatMap(m => m.techniques ?? []), ...inds.flatMap(i => i.techniques ?? [])]);
  for (const t of [...techs].sort()) add({ type: "attack-pattern", ...common(t, "2026-01-01T00:00:00Z"), id: sid("attack-pattern", t), name: o.techniques?.[t]?.name ?? t, external_references: [{ source_name: "mitre-attack", external_id: t, url: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/` }] }, t);
  for (const i of inds) {
    if (i.type === "cve") { add({ type: "vulnerability", ...common(i.id, i.firstSeen), id: sid("vulnerability", i.value), name: i.value, external_references: [{ source_name: "cve", external_id: i.value }] }, i.id); continue; }
    const pattern = stixPattern(i.type, i.value);
    const p = pattern ? { pattern_type: "stix", pattern } : i.type === "yara" ? { pattern_type: "yara", pattern: `rule ${i.value} { condition: false } // full rule in the TIP` } : i.type === "sigma" ? { pattern_type: "sigma", pattern: `title: library rule ${i.value}` } : null;
    if (!p) continue;
    const st = (i as TipIndicator).status;
    add({ type: "indicator", ...common(i.id, i.firstSeen), id: sid("indicator", i.id), name: i.value, description: i.desc || undefined, ...p, pattern_version: p.pattern_type === "stix" ? "2.1" : undefined,
      valid_from: ts(i.firstSeen), valid_until: ts(i.validUntil), indicator_types: [i.verdict === "malicious" ? "malicious-activity" : i.verdict === "clean" ? "benign" : "anomalous-activity"],
      confidence: (i as TipIndicator).confidence, labels: [i.type], revoked: st === "revoked" || undefined, object_marking_refs: [TLP_MARKING[i.tlp] ?? TLP_MARKING["TLP:AMBER"]],
      kill_chain_phases: i.killChain ? [{ kill_chain_name: "lockheed-martin-cyber-kill-chain", phase_name: i.killChain }] : undefined, x_cda_id: i.id }, i.id);
    if (i.sightings?.length) add({ type: "sighting", ...common(i.id + "#s", i.firstSeen), id: sid("sighting", i.id), sighting_of_ref: sid("indicator", i.id), count: i.sightings.length, first_seen: ts(i.firstSeen), last_seen: ts(i.lastSeen), where_sighted_refs: [IDENTITY.id], x_cda_log_rows: i.sightings });
  }
  const STIX_REL: Record<string, string> = { "attributed-to": "attributed-to", uses: "uses", indicates: "indicates", detects: "related-to", "observed-in": "related-to", "resolves-to": "related-to", targets: "targets" };
  const campsOf = (i: Indicator): string[] => [...new Set<string>([i.campaign ?? "", ...(i.campaigns ?? [])].filter(Boolean))];
  const rels: { source: string; type: string; target: string }[] = [...(o.relationships ?? [])];
  for (const i of inds) { for (const c of campsOf(i)) rels.push({ source: i.id, type: "indicates", target: c }); for (const m of i.malware ?? []) rels.push({ source: i.id, type: "indicates", target: m }); }
  for (const r of rels) { const a = refOf.get(r.source), b = refOf.get(r.target); if (a && b) add({ type: "relationship", ...common(`${r.source}>${r.type}>${r.target}`, "2026-01-01T00:00:00Z"), id: sid("relationship", `${r.source}>${r.type}>${r.target}`), relationship_type: STIX_REL[r.type] ?? "related-to", source_ref: a, target_ref: b }); }
  for (const r of o.reports ?? []) { const refs = objs.filter(x => x.type !== "identity" && (x.x_cda_id ? inds.find(i => i.id === x.x_cda_id && (i.campaign === r.campaign || i.campaigns?.includes(r.campaign))) : x.id === refOf.get(r.campaign))).map(x => x.id); if (refs.length) add({ type: "report", ...common(r.id, r.published + "T00:00:00Z"), id: sid("report", r.id), name: r.title, description: r.summary, published: ts(r.published + "T00:00:00Z"), report_types: ["threat-report", "campaign"], object_refs: refs, object_marking_refs: [TLP_MARKING[r.tlp]] }); }
  for (const x of objs) for (const k of Object.keys(x)) if (x[k] === undefined) delete x[k];
  return { type: "bundle", id: `bundle--${uuid5("cda-tip-bundle:" + objs.map(x => x.id).join(","))}`, objects: objs };
}

export interface Imported { type: IType; value: string; verdict: string; tlp: string; validUntil?: string; name?: string; confidence?: number }
/** read indicators (and vulnerabilities) from a STIX 2.1 bundle; reports what it could not use */
export function fromStix(json: unknown): { indicators: Imported[]; errors: string[]; skipped: number } {
  const errors: string[] = [], out: Imported[] = []; let skipped = 0;
  const b = json as any;
  if (!b || b.type !== "bundle" || !Array.isArray(b.objects)) return { indicators: [], errors: ["not a STIX bundle (type: bundle with objects[])"], skipped: 0 };
  for (const [n, o] of b.objects.entries()) {
    if (!o || typeof o.type !== "string" || !/^[a-z0-9-]+--[0-9a-f-]{36}$/.test(String(o.id))) { errors.push(`object ${n}: missing type or a valid id`); continue; }
    if (o.type === "vulnerability" && /^CVE-\d{4}-\d{4,7}$/.test(o.name)) { out.push({ type: "cve", value: o.name, verdict: "reference", tlp: "TLP:CLEAR" }); continue; }
    if (o.type !== "indicator") { skipped++; continue; }
    if (o.spec_version !== "2.1") errors.push(`${o.id}: spec_version should be "2.1"`);
    if (o.pattern_type !== "stix") { skipped++; continue; }
    const p = parsePattern(String(o.pattern ?? ""));
    if (!p) { errors.push(`${o.id}: pattern not understood: ${String(o.pattern).slice(0, 80)}`); continue; }
    if (!classify(p.value, p.type)) { errors.push(`${o.id}: '${p.value}' is not a valid ${p.type}`); continue; }
    const tlp = (o.object_marking_refs ?? []).map((m: string) => TLP_OF_MARKING[m]).find(Boolean) ?? "TLP:AMBER";
    const types: string[] = o.indicator_types ?? [];
    out.push({ ...p, verdict: types.includes("benign") ? "clean" : types.includes("malicious-activity") || types.includes("compromised") ? "malicious" : "suspicious", tlp, validUntil: o.valid_until, name: o.name, confidence: o.confidence });
  }
  return { indicators: out, errors, skipped };
}
