/**
 * One-off Phase 2 migration: replaces ATT&CK technique IDs that MITRE revoked or deprecated (checked against
 * Enterprise v20.1, data/attack/attack.json) with their official replacement (MITRE "revoked-by"), and updates
 * the technique name written right after the ID when it is one of the old names.
 * Run once:  node scripts/migrate/attack-v20.ts   (idempotent)
 */
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const ATT = JSON.parse(fs.readFileSync(path.join(ROOT, "data/attack/attack.json"), "utf8"));

/** old id → [new id, old names that should become the new name (case-insensitive), new name] */
const MAP: Record<string, [string, string[], string]> = {
  "T1070.001": ["T1685.005", [], "Clear Windows Event Logs"],
  "T1070.002": ["T1685.006", [], "Clear Linux or Mac System Logs"],
  "T1562.001": ["T1685", ["Disable security tools", "Disable or Modify Tools"], "Disable or Modify Tools"],
  "T1562.002": ["T1685.001", ["Disable Windows event logging", "Disable Windows Event Logging"], "Disable or Modify Windows Event Log"],
  "T1562.004": ["T1686", ["Modify Firewall", "Disable or Modify System Firewall"], "Disable or Modify System Firewall"],
  "T1562.006": ["T1685", ["Indicator blocking", "Indicator Blocking"], "Disable or Modify Tools (indicator blocking)"],
  "T1562.008": ["T1685.002", ["Disable cloud logs", "Disable or Modify Cloud Logs"], "Disable or Modify Cloud Log"],
  "T1562": ["T1685", ["Impair Defenses"], "Disable or Modify Tools"],
  "T1656": ["T1684.001", [], "Impersonation"],
  "T1574.002": ["T1574.001", ["DLL side-loading", "DLL Side-Loading"], "DLL (side-loading)"],
};
// sanity: every replacement is what MITRE says, and is active
for (const [old, [neu]] of Object.entries(MAP)) {
  const o = ATT.enterprise.techniques[old], n = ATT.enterprise.techniques[neu];
  if (!o || o.status === "active") throw new Error(`${old} is not revoked/deprecated in v${ATT.enterprise.version}`);
  if (!n || n.status !== "active") throw new Error(`${neu} is not an active technique`);
  if (o.replacedBy && o.replacedBy !== neu) throw new Error(`${old}: MITRE says replacedBy ${o.replacedBy}, map says ${neu}`);
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// longest IDs first so T1562.001 is handled before T1562; never touch internal IDs like FS-T1101
const order = Object.keys(MAP).sort((a, b) => b.length - a.length);
export function remap(text: string): string {
  let out = text;
  for (const old of order) {
    const [neu, names, newName] = MAP[old];
    const id = new RegExp(`(?<![A-Za-z0-9.-])${esc(old)}(?![\\d.]\\d)`, "g");
    if (names.length) {
      const withName = new RegExp(`(?<![A-Za-z0-9.-])${esc(old)}(\\s*[·:\\-–]?\\s*)(${names.map(esc).join("|")})`, "gi");
      out = out.replace(withName, (_m, sep) => `${neu}${sep}${newName}`);
    }
    out = out.replace(id, neu);
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === new URL(import.meta.url).pathname) {
  const files: string[] = [];
  const walk = (d: string) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push(p); } };
  walk(path.join(ROOT, "data"));
  const targets = [
    ...files.filter(f => f.endsWith(".json") && !f.includes(`${path.sep}attack${path.sep}`)),
    path.join(ROOT, "legacy/investigations.template.html"),
    ...fs.readdirSync(path.join(ROOT, "legacy/assets")).filter(f => f.endsWith(".js")).map(f => path.join(ROOT, "legacy/assets", f)),
  ];
  let changed = 0, total = 0;
  for (const f of targets) {
    const s = fs.readFileSync(f, "utf8");
    const t = remap(s);
    if (t !== s) {
      const n = order.reduce((a, old) => a + (s.match(new RegExp(`(?<![A-Za-z0-9.-])${esc(old)}(?![\\d.]\\d)`, "g"))?.length ?? 0), 0);
      total += n; changed++;
      fs.writeFileSync(f, t);
      console.log(`${path.relative(ROOT, f)}: ${n}`);
    }
  }
  console.log(`remapped ${total} technique IDs in ${changed} files`);
}
