/**
 * Log-management filter builder (the second way to search in SentinelDesk, next to SPL).
 * A filter is field + operator + value. Friendly fields ("Source Address") cover every log source by
 * checking all the raw field names that mean the same thing. Each filter list can be turned into the
 * equivalent SPL, so students learn how a click-filter maps to a real query.
 */
export type Op = "contains" | "not_contains" | "equals" | "not_equals" | "starts" | "ends" | "regex" | "exists" | "missing" | "gt" | "lt" | "cidr";
export interface Filter { id: number; field: string; op: Op; value: string }

export const OPS: { op: Op; label: string; needsValue: boolean; hint: string }[] = [
  { op: "contains", label: "contains", needsValue: true, hint: "Value appears anywhere (case-insensitive)" },
  { op: "not_contains", label: "does not contain", needsValue: true, hint: "Hide events where the value appears" },
  { op: "equals", label: "equals", needsValue: true, hint: "Exact match (case-insensitive); * works as a wildcard" },
  { op: "not_equals", label: "not equals", needsValue: true, hint: "Field exists and is different" },
  { op: "starts", label: "starts with", needsValue: true, hint: "e.g. C:\\Users\\ or 10.0." },
  { op: "ends", label: "ends with", needsValue: true, hint: "e.g. .exe or .example" },
  { op: "regex", label: "matches regex", needsValue: true, hint: "JavaScript/PCRE-style regular expression" },
  { op: "cidr", label: "in subnet (CIDR)", needsValue: true, hint: "IPv4 range such as 10.0.0.0/8 or 203.0.113.0/24" },
  { op: "gt", label: "greater than", needsValue: true, hint: "Numbers (ports, bytes, counts)" },
  { op: "lt", label: "less than", needsValue: true, hint: "Numbers (ports, bytes, counts)" },
  { op: "exists", label: "exists", needsValue: false, hint: "The event has this field" },
  { op: "missing", label: "does not exist", needsValue: false, hint: "The event does not have this field" },
];

/** Friendly names → every raw field that carries the same meaning across the log sources */
export const GROUPS: Record<string, string[]> = {
  "Source Address": ["src_ip", "SourceIp", "IpAddress", "IPAddress", "clientip", "ClientIP", "SrcIp", "sourceIPAddress", "sourceIP", "SenderIp"],
  "Destination Address": ["dest_ip", "DestinationIp", "Destination"],
  "Destination Port": ["dest_port", "DestinationPort"],
  "Hostname": ["host", "Computer", "Host", "Server", "DeviceName", "WorkstationName"],
  "User": ["user", "User", "TargetUserName", "SubjectUserName", "UserPrincipalName", "UserId", "userName", "Account", "actor", "RecipientEmailAddress"],
  "Process": ["Image", "NewProcessName", "process", "ProcessName"],
  "Parent Process": ["ParentImage", "ParentProcessName"],
  "Command Line": ["CommandLine", "cmd", "command", "exe"],
  "File / Hash": ["TargetFilename", "Hashes", "AttachmentName", "AttachmentSHA256", "sha256", "SHA256", "FileName", "file"],
  "URL / Domain": ["url", "Url", "uri", "domain", "query", "QueryName", "SenderFromDomain"],
  "Event ID": ["EventID", "EventCode"],
  "Action / Result": ["action", "Action", "DeliveryAction", "ResultType", "status", "result", "Operation", "eventName"],
};
export const MESSAGE = "Message (whole event)";

export function fieldsOf(field: string): string[] { return field === MESSAGE ? ["_raw"] : GROUPS[field] ?? [field]; }
export function opInfo(op: Op) { return OPS.find(o => o.op === op)!; }

const S = (v: unknown) => (v === undefined || v === null ? "" : Array.isArray(v) ? v.join(" ") : String(v));
const has = (v: unknown) => v !== undefined && v !== null && v !== "";
function ip4(s: string): number | null { const m = s.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/); if (!m) return null; const p = m.slice(1).map(Number); if (p.some(x => x > 255)) return null; return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
export function inCidr(cidr: string, ip: string): boolean {
  const [base, bits = "32"] = cidr.trim().split("/"); const b = ip4(base), v = ip4(ip), n = +bits;
  if (b === null || v === null || !(n >= 0 && n <= 32)) return false;
  const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0; return ((b & mask) >>> 0) === ((v & mask) >>> 0);
}
const wild = (v: string) => new RegExp("^" + v.split("*").map(x => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "is");

/** Why a filter cannot run yet (empty value, bad regex, bad CIDR) — null when it is fine */
export function problem(f: Filter): string | null {
  const o = opInfo(f.op); if (!o.needsValue) return null;
  if (!f.value.trim()) return "Type a value";
  if (f.op === "regex") { try { new RegExp(f.value); } catch { return "That regex is not valid"; } }
  if (f.op === "cidr" && (ip4(f.value.split("/")[0]) === null || !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(f.value.trim()))) return "Use a range like 10.0.0.0/8";
  if ((f.op === "gt" || f.op === "lt") && isNaN(+f.value)) return "Use a number";
  return null;
}

function one(v: unknown, f: Filter): boolean {
  const s = S(v), x = f.value.trim(), lc = s.toLowerCase(), xl = x.toLowerCase();
  switch (f.op) {
    case "contains": return lc.includes(xl);
    case "equals": return x.includes("*") ? wild(x).test(s) : lc === xl;
    case "starts": return lc.startsWith(xl);
    case "ends": return lc.endsWith(xl);
    case "regex": return new RegExp(x).test(s);
    case "cidr": return inCidr(x, s);
    case "gt": return s !== "" && !isNaN(+s) && +s > +x;
    case "lt": return s !== "" && !isNaN(+s) && +s < +x;
    default: return false;
  }
}
/** Does one event pass one filter? Negative operators pass only when no mapped field matches. */
export function matchFilter(r: Record<string, unknown>, f: Filter): boolean {
  if (problem(f)) return true; // incomplete filters do not hide anything
  const vals = fieldsOf(f.field).map(k => r[k]).filter(has);
  switch (f.op) {
    case "exists": return vals.length > 0;
    case "missing": return vals.length === 0;
    case "not_contains": return !vals.some(v => one(v, { ...f, op: "contains" }));
    case "not_equals": return vals.length > 0 && !vals.some(v => one(v, { ...f, op: "equals" }));
    default: return vals.some(v => one(v, f));
  }
}
export function applyFilters<T extends Record<string, unknown>>(rows: T[], fs: Filter[]): T[] {
  const act = fs.filter(f => !problem(f)); return act.length ? rows.filter(r => act.every(f => matchFilter(r, f))) : rows;
}

/* ---------- SPL equivalent ---------- */
const q = (v: string) => '"' + v.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
const esc = (v: string) => v.replace(/\*/g, "");
/** regex patterns go in as written (Splunk does not unescape backslashes inside | regex "...") */
const qr = (v: string) => '"' + v.replace(/"/g, '\\"') + '"';
/** One filter as an SPL search clause (head) or a pipe command (tail) */
function clause(f: Filter, known?: Set<string>): { head?: string; tail?: string } {
  const all = fieldsOf(f.field), x = f.value.trim();
  const ks = known && all[0] !== "_raw" && all.some(k => known.has(k)) ? all.filter(k => known.has(k)) : all;
  const or = (parts: string[]) => (parts.length === 1 ? parts[0] : "(" + parts.join(" OR ") + ")");
  if (ks[0] === "_raw") {
    switch (f.op) {
      case "contains": return { head: q(esc(x)) };
      case "not_contains": return { head: "NOT " + q(esc(x)) };
      case "regex": return { tail: `| regex _raw=${qr(x)}` };
      default: return { tail: `| where like(_raw, ${q("%" + x + "%")})` };
    }
  }
  switch (f.op) {
    case "contains": return { head: or(ks.map(k => `${k}=${q("*" + esc(x) + "*")}`)) };
    case "not_contains": return { head: "NOT " + or(ks.map(k => `${k}=${q("*" + esc(x) + "*")}`)) };
    case "equals": return { head: or(ks.map(k => `${k}=${q(x)}`)) };
    case "not_equals": return { head: or(ks.map(k => `${k}=*`)) + " NOT " + or(ks.map(k => `${k}=${q(x)}`)) };
    case "starts": return { head: or(ks.map(k => `${k}=${q(esc(x) + "*")}`)) };
    case "ends": return { head: or(ks.map(k => `${k}=${q("*" + esc(x))}`)) };
    case "exists": return { head: or(ks.map(k => `${k}=*`)) };
    case "missing": return { head: ks.map(k => `NOT ${k}=*`).join(" ") };
    case "gt": return { head: or(ks.map(k => `${k}>${+x}`)) };
    case "lt": return { head: or(ks.map(k => `${k}<${+x}`)) };
    case "regex": return { tail: ks.length === 1 ? `| regex ${ks[0]}=${qr(x)}` : `| where ${ks.map(k => `match(${k}, ${q(x)})`).join(" OR ")}` };
    case "cidr": return { tail: `| where ${ks.map(k => `cidrmatch(${q(x)}, ${k})`).join(" OR ")}` };
  }
}
/** base search (e.g. "index=*") + filters → full SPL; the pipes of the base search are kept at the end.
 *  `known` (the fields that exist in the loaded data) keeps the query short: friendly fields only list raw fields that exist. */
export function toSPL(base: string, fs: Filter[], known?: Set<string>): string {
  const [head, ...pipes] = base.split("|"); const act = fs.filter(f => !problem(f));
  const c = act.map(f => clause(f, known));
  const h = [head.trim() || "index=*", ...c.map(x => x.head).filter(Boolean)].join(" ");
  return [h, ...c.map(x => x.tail).filter(Boolean).map(t => t!.replace(/^\|\s*/, "")), ...pipes.map(p => p.trim())].join(" | ");
}
