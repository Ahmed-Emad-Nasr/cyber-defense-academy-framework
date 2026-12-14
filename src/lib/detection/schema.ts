/** Rule linting: required fields, logsource → table, fields that exist in that table, valid ATT&CK IDs. */
import type { DetRule } from "./backtest.ts";

/** same taxonomy as the local engine's Sigma logsources (src/lib/query-engine/engine.ts) */
export const LOGSOURCE_TABLE: [Record<string, string>, string, number?][] = [
  [{ category: "process_creation" }, "Sysmon", 1], [{ category: "network_connection" }, "Sysmon", 3], [{ category: "dns_query" }, "Sysmon", 22],
  [{ category: "file_event" }, "Sysmon", 11], [{ category: "registry_set" }, "Sysmon", 13], [{ category: "process_access" }, "Sysmon", 10],
  [{ service: "security" }, "SecurityEvent"], [{ service: "system" }, "SecurityEvent", 7045], [{ category: "proxy" }, "Proxy"], [{ category: "webserver" }, "WebAccess"],
  [{ service: "auth" }, "LinuxAuth"], [{ service: "cloudtrail" }, "CloudTrail"], [{ service: "signinlogs" }, "SigninLogs"], [{ service: "exchange" }, "OfficeActivity"],
  [{ category: "firewall" }, "Firewall"], [{ category: "dns" }, "DNS"], [{ product: "linux", service: "auditd" }, "Auditd"], [{ category: "antivirus" }, "AVEvents"],
  [{ service: "email" }, "EmailEvents"], [{ service: "auditlogs" }, "AuditLogs"], [{ category: "dlp" }, "DLP"], [{ service: "mdm" }, "MDM"],
  [{ product: "kubernetes", service: "audit" }, "KubeAudit"], [{ service: "saas" }, "SaaSAudit"], [{ category: "database" }, "DbAudit"], [{ service: "cicd" }, "CICD"],
  [{ category: "api_gateway" }, "ApiGateway"], [{ category: "physical_access" }, "Badge"], [{ service: "erp" }, "AppAudit"],
];
export function tableOf(ls: Record<string, string> = {}): string | null {
  const hit = LOGSOURCE_TABLE.find(([k]) => Object.entries(k).every(([a, b]) => String(ls[a] ?? "").toLowerCase() === b));
  return hit ? hit[1] : null;
}
const DERIVED = new Set(["_time", "_raw", "date_hour", "date_wday", "index", "sourcetype"]);

export function lintRule(r: DetRule, columns: Record<string, Set<string>>, attack: Record<string, { status: string }>): string[] {
  const p: string[] = [];
  for (const k of ["id", "title", "status", "owner", "version", "logsource", "detection"]) if ((r as any)[k] === undefined || (r as any)[k] === "") p.push(`missing ${k}`);
  if (r.status && !["draft", "testing", "production", "retired"].includes(String(r.status))) p.push(`status must be draft, testing, production or retired`);
  const table = tableOf(r.logsource);
  if (!table) p.push(`logsource ${JSON.stringify(r.logsource)} maps to no log table`);
  const det = (r.detection ?? {}) as Record<string, any>;
  if (!det.condition) p.push("detection has no condition");
  const sels = Object.keys(det).filter(k => k !== "condition" && k !== "timeframe");
  for (const name of String(det.condition ?? "").match(/[A-Za-z_][\w*]*/g) ?? []) if (!["and", "or", "not", "of", "them", "all", "1"].includes(name) && !name.includes("*") && !sels.includes(name)) p.push(`condition uses unknown selection '${name}'`);
  if (table && columns[table]) for (const s of sels) {
    const body = det[s];
    const maps = Array.isArray(body) ? body.filter(x => typeof x === "object") : [body];
    for (const m of maps) for (const key of Object.keys(m ?? {})) {
      const [field, ...mods] = key.split("|");
      if (!columns[table].has(field) && !DERIVED.has(field)) p.push(`field '${field}' does not exist in ${table}`);
      for (const mo of mods) if (!["contains", "startswith", "endswith", "all", "re", "i", "cidr", "gt", "gte", "lt", "lte", "cased"].includes(mo)) p.push(`unknown modifier |${mo}`);
    }
  }
  for (const t of (r.attack ?? []) as string[]) if (attack[t]?.status !== "active") p.push(`ATT&CK ${t} is not an active technique (v20.1)`);
  if (r.threshold && !(r.threshold.count > 0 && r.threshold.window > 0)) p.push("threshold needs count > 0 and window (minutes) > 0");
  return p;
}
