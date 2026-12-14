/**
 * Dark Souls network plan, departments and host naming rules.
 * The plan is derived from the addresses the content already uses (docs/report.md, Phase 2), so every
 * existing IP falls inside a defined subnet without changing any training content.
 */

export interface Subnet { id: string; cidr: string; site: string; kind: string; name: string; vlan?: number; dept?: string }
export interface Site { id: string; name: string; city: string; type: string; supernet: string; timezone: string }

export const SITES: Site[] = [
  { id: "site-hq-cairo", name: "Headquarters", city: "Cairo (New Cairo)", type: "head office", supernet: "10.10.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-alex", name: "Alexandria regional office & server room", city: "Alexandria", type: "regional office", supernet: "10.20.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-dmz", name: "Internet DMZ (HQ data centre)", city: "Cairo", type: "DMZ", supernet: "10.30.0.0/16", timezone: "UTC" },
  { id: "site-cloud-aws", name: "Cloud (AWS-style VPC, eu region)", city: "—", type: "cloud", supernet: "10.40.0.0/16", timezone: "UTC" },
  { id: "site-cloud-k8s", name: "Container platform (cluster VPC)", city: "—", type: "cloud", supernet: "10.50.0.0/16", timezone: "UTC" },
  { id: "site-partners", name: "Partner extranet (site-to-site VPN)", city: "—", type: "extranet", supernet: "10.60.0.0/16", timezone: "UTC" },
  { id: "site-iot", name: "Building IoT (cameras, badge readers)", city: "Cairo", type: "IoT", supernet: "10.70.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-ot", name: "Logistics hub automation (OT)", city: "10th of Ramadan (warehouse)", type: "OT", supernet: "10.80.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-lab", name: "Security training lab", city: "Cairo", type: "lab", supernet: "10.90.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-vpn", name: "Remote-access VPN pool A (VPN_POOL in firewall rules)", city: "—", type: "VPN pool", supernet: "10.99.0.0/16", timezone: "UTC" },
  { id: "site-mgmt", name: "Infrastructure management network (PAWs, network management)", city: "Cairo", type: "management", supernet: "10.1.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-legacy-dc", name: "Legacy data-centre range (pre-2025 hosting, being migrated)", city: "Cairo", type: "data centre", supernet: "10.0.0.0/16", timezone: "Africa/Cairo" },
  { id: "site-vpn-admin", name: "Remote-access VPN pool B (EdgeGate user sessions)", city: "—", type: "VPN pool", supernet: "10.250.0.0/16", timezone: "UTC" },
];

export interface Dept { code: string; id: string; name: string; vlan: number; aliases: string[] }
export const DEPARTMENTS: Dept[] = [
  { code: "IT", name: "IT & Infrastructure", vlan: 5, aliases: ["HD", "SRV"] },
  { code: "SEC", name: "Information Security (SOC)", vlan: 10, aliases: ["SOC"] },
  { code: "FIN", name: "Finance & Accounting", vlan: 2, aliases: ["ACC", "TRS", "PAY", "AP"] },
  { code: "HR", name: "Human Resources", vlan: 4, aliases: [] },
  { code: "ENG", name: "Engineering & Product", vlan: 6, aliases: ["DEV", "BLD", "BUILD"] },
  { code: "SAL", name: "Sales", vlan: 7, aliases: ["SALES"] },
  { code: "MKT", name: "Marketing & Communications", vlan: 3, aliases: ["PR"] },
  { code: "OPS", name: "Operations & Logistics", vlan: 8, aliases: ["LOG", "SUP", "WH"] },
  { code: "LEG", name: "Legal & Compliance", vlan: 9, aliases: [] },
  { code: "PRC", name: "Procurement", vlan: 11, aliases: ["PUR"] },
  { code: "FAC", name: "Facilities & Reception", vlan: 12, aliases: ["REC", "KIOSK", "GST"] },
  { code: "PRJ", name: "Projects (PMO)", vlan: 13, aliases: [] },
  { code: "EXE", name: "Executive office", vlan: 14, aliases: ["EXEC", "CEO"] },
].map(d => ({ ...d, id: `dept-${d.code.toLowerCase()}` }));

const HQ_VLANS: Subnet[] = [
  { id: "net-10-10-0-0-24", cidr: "10.10.0.0/24", site: "site-hq-cairo", kind: "network", name: "HQ network & edge" },
  { id: "net-10-10-1-0-24", cidr: "10.10.1.0/24", site: "site-hq-cairo", kind: "servers", name: "HQ core servers (DCs, file, SQL, mail, backup)" },
  ...DEPARTMENTS.map(d => ({ id: `net-10-10-${d.vlan}-0-24`, cidr: `10.10.${d.vlan}.0/24`, site: "site-hq-cairo", kind: "users", name: `HQ ${d.name}`, vlan: d.vlan, dept: d.id })),
  { id: "net-10-10-20-0-24", cidr: "10.10.20.0/24", site: "site-hq-cairo", kind: "servers", name: "HQ management & tooling (SIEM, EDR, scanners)" },
];
export const SUBNETS: Subnet[] = [
  ...SITES.map(s => ({ id: "net-" + s.supernet.replace(/[./]/g, "-"), cidr: s.supernet, site: s.id, kind: s.type === "VPN pool" ? "vpn" : s.type === "cloud" ? "cloud" : s.type === "DMZ" ? "dmz" : s.type === "OT" ? "ot" : s.type === "IoT" ? "iot" : "site", name: s.name })),
  ...HQ_VLANS,
  { id: "net-10-20-0-0-24", cidr: "10.20.0.0/24", site: "site-alex", kind: "servers", name: "Alexandria server room (Linux web, build, jump)" },
  ...DEPARTMENTS.map(d => ({ id: `net-10-20-${d.vlan}-0-24`, cidr: `10.20.${d.vlan}.0/24`, site: "site-alex", kind: "users", name: `Alexandria ${d.name}`, vlan: d.vlan, dept: d.id })),
  { id: "net-10-20-1-0-24", cidr: "10.20.1.0/24", site: "site-alex", kind: "users", name: "Alexandria shared (reception, kiosks, helpdesk)" },
  { id: "net-10-20-15-0-24", cidr: "10.20.15.0/24", site: "site-alex", kind: "users", name: "Alexandria mobile sales" },
  { id: "net-10-20-30-0-24", cidr: "10.20.30.0/24", site: "site-alex", kind: "users", name: "Alexandria meeting rooms" },
  { id: "net-10-42-0-0-16", cidr: "10.42.0.0/16", site: "site-cloud-k8s", kind: "cloud", name: "Kubernetes pod network (cluster A)" },
  { id: "net-10-244-0-0-16", cidr: "10.244.0.0/16", site: "site-cloud-k8s", kind: "cloud", name: "Kubernetes pod network (cluster B)" },
  { id: "net-172-16-50-0-24", cidr: "172.16.50.0/24", site: "site-hq-cairo", kind: "guest", name: "Guest Wi-Fi (internet only)" },
  { id: "net-127-0-0-0-8", cidr: "127.0.0.0/8", site: "site-hq-cairo", kind: "loopback", name: "Loopback" },
];

export const NETWORK = { sites: SITES, subnets: SUBNETS };

const toInt = (ip: string) => ip.split(".").reduce((a, n) => a * 256 + Number(n), 0);
export function inCidr(ip: string, cidr: string) {
  const [base, bits] = cidr.split("/");
  const mask = bits === "0" ? 0 : (2 ** 32 - 2 ** (32 - Number(bits)));
  return (toInt(ip) & mask) >>> 0 === (toInt(base) & mask) >>> 0;
}
/** most specific subnet containing the IP */
export function subnetOf(ip: string): Subnet | undefined {
  return SUBNETS.filter(s => inCidr(ip, s.cidr)).sort((a, b) => Number(b.cidr.split("/")[1]) - Number(a.cidr.split("/")[1]))[0];
}

/** department code from a host name such as WS-FIN-05, FIN-LT-052, LT-ACC-07, SRV-HR-01 */
export function deptFromHost(name: string): string | null {
  const parts = name.toUpperCase().split("-");
  for (const p of parts) {
    const d = DEPARTMENTS.find(x => x.code === p || x.aliases.includes(p));
    if (d && !(p === "SRV" || p === "BLD" || p === "BUILD")) return d.code;
  }
  return null;
}

export interface Role { type: string; role: string; os: string; criticality: "critical" | "high" | "medium" | "low"; segment?: (dept: string | null) => string }
const userSeg = (dept: string | null) => `10.10.${DEPARTMENTS.find(d => d.code === dept)?.vlan ?? 5}`;
export function hostRole(name: string): Role {
  const n = name.toUpperCase();
  const srv = (role: string, crit: Role["criticality"] = "high", seg = "10.10.1"): Role => ({ type: "server", role, os: "Windows Server 2022", criticality: crit, segment: () => seg });
  if (/^DC-?\d/.test(n)) return { type: "domain-controller", role: "Active Directory domain controller", os: "Windows Server 2022", criticality: "critical", segment: () => "10.10.1" };
  if (n.startsWith("LNX-")) return { type: "server", role: n.includes("WEB") ? "Linux web server" : n.includes("JUMP") ? "Linux jump host" : /BLD|BUILD/.test(n) ? "Linux build server" : "Linux server", os: "Ubuntu Server 22.04 LTS", criticality: n.includes("JUMP") ? "critical" : "high", segment: () => "10.20.0" };
  if (n.startsWith("PAW-")) return { type: "workstation", role: "Privileged access workstation", os: "Windows 11 Enterprise", criticality: "critical", segment: () => "10.10.20" };
  if (/^(JUMP|SRV-RDS)/.test(n)) return srv("Jump / remote desktop host", "critical");
  if (/^(FW|EDGE-FW|FW-BR)/.test(n)) return { type: "network", role: "Firewall", os: "Firewall OS", criticality: "critical", segment: () => "10.10.0" };
  if (/^ESXI?-/.test(n)) return { type: "hypervisor", role: "Hypervisor host", os: "Hypervisor", criticality: "critical", segment: () => "10.10.20" };
  if (/^K8S-NODE/.test(n)) return { type: "container-node", role: "Kubernetes worker node", os: "Linux (container-optimised)", criticality: "high" };
  if (/^CLOUD-/.test(n)) return { type: "cloud-vm", role: "Cloud VM", os: "Linux", criticality: "medium" };
  if (/^MAIL-/.test(n)) return srv("Mail server / gateway", "critical");
  if (/^LAB-/.test(n)) return { type: "workstation", role: "Training lab machine", os: "Windows 11 Enterprise", criticality: "low", segment: () => "10.90.1" };
  if (/^PRN-/.test(n)) return { type: "printer", role: "Printer", os: "Printer firmware", criticality: "low", segment: d => userSeg(d) };
  if (n.startsWith("SRV-") || /^(FS|SQL|WEB|APP|BKP)-/.test(n) || /-SRV-/.test(n)) {
    const r = n.replace(/^SRV-/, "");
    const map: [RegExp, string, Role["criticality"]][] = [[/^FILE|^FS/, "File server", "high"], [/SQL|^DB/, "Database server", "critical"], [/^APP|ERP|PAY/, "Application server", "high"], [/^BKP/, "Backup server", "critical"], [/SCCM/, "Endpoint management (SCCM)", "critical"], [/^WEB/, "Web server", "high"], [/PRT/, "Print server", "low"], [/VULN|SCAN/, "Vulnerability scanner", "high"], [/RMM/, "Remote management server", "critical"], [/^BI|REPORT/, "Reporting server", "medium"], [/^HR/, "HR application server", "high"]];
    const m = map.find(([re]) => re.test(r));
    return srv(m ? m[1] : "Server", m ? m[2] : "medium", /^WEB/.test(r) ? "10.30.1" : "10.10.1");
  }
  if (/(^|-)LT(-|$)|LAPTOP|MBP/.test(n)) return { type: "laptop", role: "Laptop", os: "Windows 11 Enterprise", criticality: "medium", segment: d => userSeg(d) };
  if (/^(WS|DESKTOP)-|-WS-/.test(n)) return { type: "workstation", role: "Workstation", os: "Windows 11 Enterprise", criticality: n.includes("KIOSK") ? "low" : "medium", segment: d => userSeg(d) };
  return { type: "other", role: "Device", os: "unknown", criticality: "low", segment: d => userSeg(d) };
}
