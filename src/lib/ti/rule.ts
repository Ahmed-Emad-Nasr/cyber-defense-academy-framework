/** Detection suggestion (Phase 6): turn selected indicators into a draft library rule for the rule editor. Pure. */
import type { TipIndicator, Indicator } from "./model.ts";
import type { IType } from "./classify.ts";

type Spec = { logsource: Record<string, string>; field: string; mod?: string; fmt?: (v: string) => string; spl: (vs: string[]) => string; ds: string; why: string };
const SPECS: Partial<Record<IType, Spec>> = {
  ip: { logsource: { category: "firewall" }, field: "dest_ip", spl: vs => `index=firewall (${vs.map(v => `dest_ip="${v}"`).join(" OR ")})`, ds: "ls-firewall", why: "outbound connections to the addresses" },
  domain: { logsource: { category: "dns" }, field: "query", mod: "endswith", spl: vs => `index=dns (${vs.map(v => `query="*${v}"`).join(" OR ")})`, ds: "ls-dns", why: "DNS look-ups of the domains (and their subdomains)" },
  url: { logsource: { category: "proxy" }, field: "url", mod: "startswith", spl: vs => `index=proxy (${vs.map(v => `url="${v}*"`).join(" OR ")})`, ds: "ls-proxy", why: "web requests to the URLs" },
  email: { logsource: { service: "email" }, field: "SenderFromAddress", spl: vs => `index=email (${vs.map(v => `SenderFromAddress="${v}"`).join(" OR ")})`, ds: "ls-email", why: "mail from the senders" },
  sha256: { logsource: { product: "windows", category: "process_creation" }, field: "Hashes", mod: "contains", fmt: v => `SHA256=${v.toUpperCase()}`, spl: vs => `index=sysmon EventID=1 (${vs.map(v => `Hashes="*SHA256=${v.toUpperCase()}*"`).join(" OR ")})`, ds: "ls-sysmon", why: "processes started from the files" },
  filename: { logsource: { product: "windows", category: "process_creation" }, field: "Image", mod: "endswith", fmt: v => `\\${v}`, spl: vs => `index=sysmon EventID=1 (${vs.map(v => `Image="*\\\\${v}"`).join(" OR ")})`, ds: "ls-sysmon", why: "processes with the file names" },
  registry: { logsource: { product: "windows", category: "registry_set" }, field: "TargetObject", mod: "endswith", fmt: v => v.replace(/^HKCU|^HKLM/i, ""), spl: vs => `index=sysmon EventID=13 (${vs.map(v => `TargetObject="*${v.replace(/^HKCU|^HKLM/i, "").replace(/\\/g, "\\\\")}"`).join(" OR ")})`, ds: "ls-sysmon", why: "writes to the registry values" },
  "user-agent": { logsource: { category: "proxy" }, field: "user_agent", spl: vs => `index=proxy (${vs.map(v => `user_agent="${v}"`).join(" OR ")})`, ds: "ls-proxy", why: "web requests with the user agents" },
};
SPECS.ipv6 = SPECS.ip; SPECS.filepath = { ...SPECS.filename!, mod: undefined, fmt: undefined, spl: vs => `index=sysmon EventID=1 (${vs.map(v => `Image="${v.replace(/\\/g, "\\\\")}"`).join(" OR ")})` };

export const RULE_TYPES = Object.keys(SPECS) as IType[];
const y = (v: string) => `'${v.replace(/'/g, "''")}'`;

/** YAML text of a draft rule, or the reason no rule can be made from these indicators */
export function ruleDraft(id: string, inds: (TipIndicator | Indicator)[], today: string, label = "selected indicators"): { yaml: string; skipped: string[] } | { error: string } {
  const usable = inds.filter(i => SPECS[i.type] && i.verdict !== "clean" && (i as TipIndicator).status !== "allow-listed" && (i as TipIndicator).status !== "revoked");
  const skipped = inds.filter(i => !usable.includes(i)).map(i => `${i.value} (${!SPECS[i.type] ? `no ${i.type} field in the collected logs` : (i as TipIndicator).status ?? i.verdict})`);
  if (!usable.length) return { error: `None of the ${inds.length} indicator(s) can be matched in the collected logs: ${skipped.slice(0, 5).join("; ")}` };
  // one rule per log source: take the most common type among the usable indicators
  const byType = new Map<IType, string[]>(); for (const i of usable) byType.set(i.type, [...(byType.get(i.type) ?? []), i.value]);
  const [type, vals0] = [...byType].sort((a, b) => b[1].length - a[1].length)[0];
  const spec = SPECS[type]!, vals = [...new Set(vals0)].slice(0, 50);
  for (const [t, vs] of byType) if (t !== type && SPECS[t] !== spec) skipped.push(...vs.map(v => `${v} (${t}: make a second rule)`));
  const attack = [...new Set(usable.flatMap(i => i.techniques ?? []))].slice(0, 4);
  const key = spec.mod ? `${spec.field}|${spec.mod}` : spec.field;
  const fmt = spec.fmt ?? ((v: string) => v);
  const ls = Object.entries(spec.logsource).map(([k, v]) => `${k}: ${v}`).join(", ");
  const yaml = `id: ${id}
title: TIP indicators — ${label}
status: draft
owner: per-soc-de
version: 1
severity: high
attack: [${attack.join(", ")}]
datasources: [${spec.ds}]
tuned: ${today}
changelog:
  - { version: 1, date: ${today}, by: per-soc-de, note: "Generated from ${vals.length} TIP indicator(s); review before promotion." }
logsource: { ${ls} }
detection:
  tip_match:
    ${key}:
${vals.map(v => `      - ${y(fmt(v))}`).join("\n")}
  condition: tip_match
spl: ${JSON.stringify(spec.spl(vals))}
covers: []
thresholds: { precision: 0.75, recall: 0.8 }
ads:
  goal: Detect ${spec.why} that threat intelligence attributes to malicious activity.
  strategy: Exact match on intelligence from the TIP. Indicator rules are brittle — attackers rotate infrastructure — so pair this rule with a behaviour rule and let it expire with the indicators.
  technical: ${spec.ds} events, field ${spec.field}. Indicators expire (see each indicator's valid-until); remove expired values when tuning.
  blindspots: New infrastructure not yet in any feed; traffic that bypasses the collected log source.
  falsepositives: Shared hosting and CDNs; check the allow-list and the indicator's confidence before escalating.
  validation: Replay a log row that contains one of the values in the query lab; expect one alert.
  priority: High when the indicator is active and high-confidence; Medium otherwise.
  response: Open the indicator in the TIP, check sightings and the related campaign, then contain the host or account involved and block the indicator.
  resources: TIP indicator pages; campaign report.
`;
  return { yaml, skipped };
}
