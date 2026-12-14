/**
 * Resolves the names found in log rows to CMDB / company entities. Used by the CMDB checker (Phase 3 gate:
 * every log row maps to inventory assets), the coverage matrices and the CMDB pages.
 *
 * - host(name)     host entity by name or alias (case-insensitive)
 * - ip(addr)       IPAM entity for an internal address
 * - user(value)    account / mailbox / cloud principal; or a recognised non-directory identity (system, local,
 *                  external party, API client); `directory: true` marks values that look like company directory
 *                  identities — those MUST resolve
 * - reporter(ls, row)  the inventory asset that produced the row, from the log source's `reporter` rule
 */
export type UserKind = "account" | "mailbox" | "cloud" | "system" | "local" | "external" | "invalid" | "unknown";
export interface UserHit { id: string | null; kind: UserKind; directory: boolean }

const SYSTEM = /^(nt authority\\.*|system|local service|network service|root|www-data|daemon|nobody|system:anonymous|anonymous|null)$/i;
const LOCAL_OS = /^(ubuntu|ec2-user|pi|postgres|oracle|git|ftp|ansible|deploy|jenkins|ci|test|user|guest|scanner|training\d*|support[_$a-z]*|helpdesk_ops|new\.hire\d*|laps-admin.*|nessus_scan|app_svc|dependabot)$/i;
const DIRECTORY = /^(?:[a-z]{1,2}\.[a-z]{2,}\d{0,2}|svc[_-][a-z0-9_-]+|adm[._-][a-z0-9._-]+|admin[._-][a-z0-9_-]+|breakglass-\d+)$/i;

export function makeResolver(d: Record<string, any>) {
  const inv = d["assets/inventory.json"], ppl = d["company/people.json"], cm = d["assets/cmdb.json"] ?? {};
  const hosts = new Map<string, string>();
  for (const h of inv.hosts) { hosts.set(h.name.toUpperCase(), h.id); for (const a of h.aliases ?? []) hosts.set(String(a).toUpperCase(), h.id); }
  const unknownDevices = new Set<string>((cm.unknownDevices ?? []).map((u: any) => u.name.toUpperCase()));
  const ips = new Map<string, string>(inv.ips.map((i: any) => [i.address, i.id]));
  const sams = new Map<string, string>();
  for (const a of ppl.accounts) { sams.set(a.sam.toLowerCase(), a.id); for (const x of a.aliases ?? []) sams.set(String(x).toLowerCase(), a.id); }
  const mailboxes = new Map<string, string>(ppl.mailboxes.map((m: any) => [m.address.toLowerCase(), m.id]));
  const invalid = new Set<string>((cm.invalidUsernames ?? []).map((u: any) => u.name.toLowerCase()));
  const cloudByName = new Map<string, string>((cm.cloud ?? []).map((c: any) => [String(c.principal ?? c.name).toLowerCase(), c.id]));
  const apiClients = new Set<string>([...(cm.apiClients ?? []), ...(cm.badgeHolders ?? []).map((b: any) => b.name)].map((c: any) => String(c).toLowerCase())); // non-directory parties: API clients, visitor/contractor badges

  const host = (name: unknown): string | null => (typeof name === "string" && name ? hosts.get(name.toUpperCase()) ?? null : null);
  const isUnknownDevice = (name: unknown) => typeof name === "string" && unknownDevices.has(name.toUpperCase());
  const ip = (addr: unknown): string | null => (typeof addr === "string" ? ips.get(addr) ?? null : null);

  function user(raw: unknown): UserHit {
    if (raw === null || raw === undefined || raw === "") return { id: null, kind: "system", directory: false };
    let v = String(raw).trim();
    if (SYSTEM.test(v)) return { id: null, kind: "system", directory: false };
    const arn = v.match(/^arn:aws:iam::\d{12}:(?:user|role)\/(.+)$/);
    if (arn) { const id = cloudByName.get(arn[1].toLowerCase()) ?? null; return { id, kind: id ? "cloud" : "unknown", directory: true }; }
    if (/^system:serviceaccount:/.test(v)) { const id = cloudByName.get(v.toLowerCase()) ?? null; return { id, kind: id ? "cloud" : "unknown", directory: true }; }
    const local = v.match(/^([^\\]+)\\(.+)$/);
    if (local && local[1].toUpperCase() !== "CORP") return { id: null, kind: "local", directory: false }; // HOST\user: an account local to that machine
    v = v.replace(/^CORP\\/i, "");
    const at = v.match(/^([^@]+)@(.+)$/);
    if (at) {
      const dom = at[2].toLowerCase();
      if (dom !== "corp.example") return { id: null, kind: "external", directory: false };
      const mbx = mailboxes.get(v.toLowerCase());
      if (mbx) return { id: mbx, kind: "mailbox", directory: true };
      const acc = sams.get(at[1].toLowerCase());
      return acc ? { id: acc, kind: "account", directory: true } : { id: null, kind: "unknown", directory: true };
    }
    const lv = v.toLowerCase();
    if (sams.has(lv)) return { id: sams.get(lv)!, kind: "account", directory: true };
    if (invalid.has(lv)) return { id: null, kind: "invalid", directory: false };
    if (apiClients.has(lv)) return { id: null, kind: "external", directory: false };
    if (LOCAL_OS.test(v)) return { id: null, kind: "local", directory: false };
    if (DIRECTORY.test(v)) return { id: null, kind: "unknown", directory: true };
    return { id: null, kind: "unknown", directory: false };
  }

  const fwDevice = new Map<string, string>((cm.firewallRules ?? []).map((r: any) => [r.name, r.device]));
  function reporter(ls: any, row: Record<string, unknown>): string | null {
    const r = ls?.reporter;
    if (!r) return null;
    if (r.fixed) return r.fixed;
    if (r.column) return host(row[r.column]);
    if (r.map) return r.values[String(row[r.map])] ?? null;
    if (r.firewallRule) return fwDevice.get(String(row.rule)) ?? null;
    return null;
  }
  return { host, ip, user, reporter, isUnknownDevice };
}

/** columns that hold host names, internal IPs and identities, per table (shared by the checker and coverage) */
export const HOST_COLS = ["Computer", "host", "Host", "Server", "WorkstationName", "Device"];
export const IP_COLS = ["src_ip", "dest_ip", "IpAddress", "SrcIp", "ClientIP", "IPAddress", "clientip", "sourceIP", "sourceIPAddress", "DestinationIp"];
export const USER_COLS = ["user", "User", "Account", "TargetUserName", "UserPrincipalName", "UserId", "Actor", "Person", "actor", "userIdentity_arn", "RecipientEmailAddress", "SenderFromAddress"];
export const isInternalIp = (v: unknown) => typeof v === "string" && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v);
