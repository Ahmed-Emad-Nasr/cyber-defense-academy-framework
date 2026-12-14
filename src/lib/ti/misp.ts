/** MISP-style event JSON export/import (Phase 6). Attribute types follow MISP's standard type list. */
import type { TipIndicator, Indicator } from "./model.ts";
import { classify, type IType } from "./classify.ts";
import { uuid5 } from "./stix.ts";

const MISP: Record<IType, [type: string, category: string]> = {
  ip: ["ip-dst", "Network activity"], ipv6: ["ip-dst", "Network activity"], domain: ["domain", "Network activity"], url: ["url", "Network activity"],
  email: ["email-src", "Payload delivery"], md5: ["md5", "Payload delivery"], sha1: ["sha1", "Payload delivery"], sha256: ["sha256", "Payload delivery"],
  ssdeep: ["ssdeep", "Payload delivery"], filename: ["filename", "Payload delivery"], filepath: ["filename", "Artifacts dropped"], registry: ["regkey", "Persistence mechanism"],
  mutex: ["mutex", "Artifacts dropped"], ja3: ["ja3-fingerprint-md5", "Network activity"], ja3s: ["ja3-fingerprint-md5", "Network activity"], "user-agent": ["user-agent", "Network activity"],
  cve: ["vulnerability", "External analysis"], yara: ["yara", "Artifacts dropped"], sigma: ["sigma", "Artifacts dropped"],
};
const BACK: Record<string, IType> = { "ip-dst": "ip", "ip-src": "ip", domain: "domain", hostname: "domain", url: "url", "email-src": "email", "email-dst": "email", md5: "md5", sha1: "sha1", sha256: "sha256", ssdeep: "ssdeep", filename: "filename", regkey: "registry", mutex: "mutex", "ja3-fingerprint-md5": "ja3", "user-agent": "user-agent", vulnerability: "cve", yara: "yara", sigma: "sigma" };

export function toMisp(inds: (TipIndicator | Indicator)[], info: string, date: string) {
  const tlps = [...new Set(inds.map(i => i.tlp))];
  const worst = ["TLP:RED", "TLP:AMBER+STRICT", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR"].find(t => tlps.includes(t)) ?? "TLP:AMBER";
  return { Event: {
    uuid: uuid5("cda-misp-event:" + info + inds.map(i => i.id).join(",")), info, date, threat_level_id: inds.some(i => i.verdict === "malicious") ? "2" : "3", analysis: "2", distribution: "0", published: false,
    Orgc: { name: "Dark Souls SOC (fictional)" }, Tag: [{ name: worst.toLowerCase().replace("tlp:", "tlp:") }],
    Attribute: inds.map(i => { const [type, category] = MISP[i.type]; return { uuid: uuid5("cda-misp:" + i.id), type: i.type === "ipv6" ? "ip-dst" : type, category, value: i.value, to_ids: i.verdict === "malicious" && (i as TipIndicator).status !== "revoked" && (i as TipIndicator).status !== "allow-listed", comment: [i.type === "ja3s" ? "JA3S" : "", i.desc ?? ""].filter(Boolean).join(" · "), first_seen: i.firstSeen, last_seen: i.lastSeen, Tag: [{ name: i.tlp.toLowerCase() }] }; }),
  } };
}

export function fromMisp(json: unknown): { indicators: { type: IType; value: string; verdict: string; tlp: string }[]; errors: string[] } {
  const j = json as any, errors: string[] = [];
  const events = j?.Event ? [j.Event] : Array.isArray(j?.response) ? j.response.map((x: any) => x.Event).filter(Boolean) : [];
  if (!events.length) return { indicators: [], errors: ["not a MISP event ({Event} or {response:[{Event}]})"] };
  const out: { type: IType; value: string; verdict: string; tlp: string }[] = [];
  for (const e of events) {
    const etlp = (e.Tag ?? []).map((t: any) => String(t.name)).find((n: string) => /^tlp:/i.test(n));
    for (const a of e.Attribute ?? []) {
      let t = BACK[a.type] as IType | undefined;
      if (t === "ja3" && /JA3S/.test(a.comment ?? "")) t = "ja3s";
      if (t === "ip" && String(a.value).includes(":")) t = "ipv6";
      if (t === "filename" && /[\\/]/.test(a.value)) t = "filepath";
      if (!t) { errors.push(`attribute type ${a.type} is not supported`); continue; }
      if (!classify(String(a.value), t)) { errors.push(`'${a.value}' is not a valid ${t}`); continue; }
      const tl = (a.Tag ?? []).map((x: any) => String(x.name)).find((n: string) => /^tlp:/i.test(n)) ?? etlp ?? "tlp:amber";
      out.push({ type: t, value: String(a.value), verdict: a.to_ids === false ? "suspicious" : "malicious", tlp: tl.toUpperCase().replace("TLP:WHITE", "TLP:CLEAR") });
    }
  }
  return { indicators: out, errors };
}
