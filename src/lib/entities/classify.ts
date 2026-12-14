/**
 * Entity recognition for free-text security records (alert fields, case evidence).
 * Shared by the Phase 2 migration (building the company model), check:data (every record must resolve its
 * entities) and the UI (linking entity names to entity pages). Deterministic, no network.
 */

export type EntityKind = "host" | "ip" | "user" | "email" | "domain" | "url" | "hash";
export interface Found { kind: EntityKind; value: string; norm: string }

/** Host naming conventions found in the content (prefix codes), e.g. WS-FIN-05, SRV-SQL-01, LNX-WEB-01, DC-01, FIN-LT-052, PAW-03. */
const HOST_PREFIX = "WS|LT|SRV|LNX|DC|PAW|JUMP|PRN|K8S|ESX|ESXI|NAS|FS|SQL|WEB|APP|MAIL|VPN|FW|EDGE|DESKTOP|LAPTOP|MBP|FIN|HR|OPS|SAL|ENG|MKT|LEG|ACC|TRS|LAB|CLOUD|IT|BKP";
const HOST_RE = new RegExp(`(?<![A-Za-z0-9_.@/\\\\-])(?:(?:${HOST_PREFIX})(?:-[A-Z0-9]{1,12}){1,3}|DC\\d{1,2})(?![A-Za-z0-9_-])`, "g");
/** tokens that look like hosts but are ticket / rule / case IDs */
const NOT_HOST = /^(?:FS-T\d+|IT-\d{4,}|HR-\d{4,}|FIN-\d{4,}|OPS-\d{4,}|SQL-\d{3,}$|APP-\d{3,}$|LAB-\d+$|WEB-\d{3,}$)/;
const HOST_NEEDS_DIGIT = /\d/;

const IPV4_RE = /(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.]\d)/g;
const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])/g;
const URL_RE = /\b(?:hxxps?|https?):\/\/[^\s"'<>|)]+/gi;
/** documentation / fictional TLDs used by the content (RFC 2606/6761); real TLDs are not treated as indicators */
const DOMAIN_RE = /(?<![A-Za-z0-9@._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:example|test|invalid|local|corp)(?![A-Za-z0-9-])/g;
const HASH_RE = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
/** sAMAccountName styles in the content: a.helmy, CORP\\n.adel, svc_backup, svc-sql, adm-hfathy, admin.a */
const USER_RE = /(?<![A-Za-z0-9._@\\/-])(?:CORP\\\\?)?(?:[a-z]{1,2}\.[a-z]{3,16}(?:\d{0,2})|svc[_-][a-z0-9_-]{2,20}|adm(?:in)?[._-][a-z0-9._-]{1,20})(?![A-Za-z0-9@-]|\.[a-z]{2,}(?![a-z]))(?<!\.(?:txt|log|sct|ps1|exe|dll|bat|cmd|zip|rar|doc|docx|docm|xls|xlsx|xlsm|pdf|hta|vbs|js|lnk|iso|img|csv|xml|json|html|htm|tmp|dat|bin|jpg|png|gif|sh|py|ini|cfg|conf|yml|yaml|key|pem|out|gz|tar|sys|msi|cab|db|sql|bak|old|ost|pst|eml|msg|lock|lockd|evtx|pcap|dmp|one|svg|wsf|jar|apk))/g;

/** not entities: unspecified address and the well-known public resolvers used in DNS lessons */
export const NON_ENTITY_IPS = new Set(["0.0.0.0", "255.255.255.255"]);
export const WELL_KNOWN_PUBLIC_IPS = new Set(["1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]);
export const isPrivateIPv4 = (ip: string) => /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip);
export const isDocIPv4 = (ip: string) => /^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip);

export function normHost(h: string) { return h.toUpperCase(); }
export function normUser(u: string) { return u.replace(/^CORP\\\\?/i, "").toLowerCase(); }

export function classify(text: string): Found[] {
  if (!text) return [];
  const out: Found[] = [];
  const seen = new Set<string>();
  const push = (kind: EntityKind, value: string, norm: string) => {
    const k = kind + ":" + norm;
    if (!seen.has(k)) { seen.add(k); out.push({ kind, value, norm }); }
  };
  for (const m of text.matchAll(URL_RE)) push("url", m[0], m[0].replace(/^hxxp/i, "http").replace(/[.,;:]+$/, "").toLowerCase());
  const noUrl = text.replace(URL_RE, " ");
  for (const m of noUrl.matchAll(EMAIL_RE)) push("email", m[0], m[0].toLowerCase());
  const noMail = noUrl.replace(EMAIL_RE, " ");
  for (const m of noMail.matchAll(DOMAIN_RE)) push("domain", m[0], m[0].toLowerCase());
  for (const m of noMail.matchAll(IPV4_RE)) if (!NON_ENTITY_IPS.has(m[0])) push("ip", m[0], m[0]);
  for (const m of noMail.matchAll(HASH_RE)) if (/[a-f]/i.test(m[0]) && /\d/.test(m[0])) push("hash", m[0], m[0].toLowerCase());
  /** role-named infrastructure without a number (MAIL-GW, EDGE-FW) */
  for (const m of noMail.matchAll(HOST_RE)) if ((HOST_NEEDS_DIGIT.test(m[0]) || /^(?:MAIL|EDGE|VPN|FW)-(?:GW|FW|EDGE|CORE|PRI|SEC|DMZ)$/.test(m[0])) && !NOT_HOST.test(m[0])) push("host", m[0], normHost(m[0]));
  const noDom = noMail.replace(DOMAIN_RE, " ");
  for (const m of noDom.matchAll(USER_RE)) push("user", m[0], normUser(m[0]));
  return out;
}

/** Stable entity ID for a recognised value (prefixes per docs/plan.md §data model). */
export function entityId(kind: EntityKind, norm: string): string {
  const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);
  switch (kind) {
    case "host": return "host-" + slug(norm);
    case "ip": return "ip-" + norm.replace(/\./g, "-");
    case "user": return "usr-" + slug(norm);
    case "email": return (norm.endsWith("@corp.example") ? "mbx-" : "ioc-email-") + slug(norm);
    case "domain": return (norm === "corp.example" || norm.endsWith(".corp.example") ? "dom-" : "ioc-dom-") + slug(norm);
    case "url": return "ioc-url-" + shortHash(norm);
    case "hash": return "ioc-hash-" + norm.slice(0, 16);
  }
}

/** 32-bit FNV-1a, hex — short stable IDs for long values (URLs) */
export function shortHash(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, "0");
}
