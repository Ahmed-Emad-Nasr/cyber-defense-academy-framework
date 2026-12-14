/**
 * Logging policy: which log sources an asset of a given class SHOULD send (the expectation the coverage matrix
 * compares against). The CMDB records what is actually onboarded per host (`logs`); expected − onboarded = gap.
 */
export function expectedLogs(cls: string, sub: string, os: string): string[] {
  const win = /Windows/.test(os), lnx = /Ubuntu|Linux|RHEL/.test(os);
  if (cls === "endpoint" && sub === "mobile") return ["ls-mdm"];
  if (cls === "endpoint" && sub === "printer") return ["ls-syslog-net"];
  if (cls === "endpoint" || cls === "lab") return win ? ["ls-winsec", "ls-sysmon", "ls-av", "ls-dlp"] : [];
  if (cls === "server" || cls === "security" || cls === "cloud") {
    if (sub === "domain-controller") return ["ls-winsec", "ls-sysmon", "ls-av", "ls-dns"]; // DCs are the internal DNS servers
    if (sub === "k8s-node") return ["ls-sysmon", "ls-linuxauth", "ls-auditd"]; // Sysmon for Linux on cluster nodes
    if (win) return ["ls-winsec", "ls-sysmon", "ls-av", ...(/database/.test(sub) ? ["ls-db"] : [])];
    if (lnx) return ["ls-linuxauth", "ls-auditd", ...(/web/.test(sub) ? ["ls-web"] : [])];
    return ["ls-syslog-net"];
  }
  if (cls === "network") return sub === "firewall" ? ["ls-firewall"] : sub === "proxy" ? ["ls-proxy"] : sub === "vpn" ? ["ls-web", "ls-syslog-net"] : sub === "api-gateway" ? ["ls-api"] : ["ls-syslog-net"];
  if (cls === "iot") return sub.includes("badge") ? ["ls-badge"] : ["ls-syslog-net"];
  if (cls === "ot") return ["ls-syslog-net"];
  return [];
}
/** log sources shown as columns in the coverage matrix, in display order */
export const MATRIX_SOURCES = ["ls-winsec", "ls-sysmon", "ls-av", "ls-dlp", "ls-dns", "ls-db", "ls-linuxauth", "ls-auditd", "ls-web", "ls-firewall", "ls-proxy", "ls-api", "ls-badge", "ls-mdm", "ls-syslog-net"];
