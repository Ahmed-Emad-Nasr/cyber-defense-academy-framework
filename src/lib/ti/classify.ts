/** Indicator typing, defanging/refanging and extraction from free text (bulk lookup, imports, checks). Pure. */
export type IType = "ip" | "ipv6" | "domain" | "url" | "email" | "md5" | "sha1" | "sha256" | "ssdeep" | "filename" | "filepath" | "registry" | "mutex" | "ja3" | "ja3s" | "user-agent" | "cve" | "yara" | "sigma";
export const TYPE_LABEL: Record<IType, string> = { ip: "IPv4", ipv6: "IPv6", domain: "Domain", url: "URL", email: "Email", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", ssdeep: "ssdeep", filename: "File name", filepath: "File path", registry: "Registry key", mutex: "Mutex", ja3: "JA3", ja3s: "JA3S", "user-agent": "User agent", cve: "CVE", yara: "YARA rule", sigma: "Sigma rule" };

/** hxxp[s]://, [.], (.), {.}, [dot], [@], [at], [:] → normal form */
export function refang(s: string): string {
  return s.replace(/h[xX]{2}p(s?)(\[:\]|:)\/\//g, "http$1://").replace(/\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}/gi, ".").replace(/\[(@|at)\]|\((@|at)\)/gi, "@").replace(/\[:\]/g, ":").replace(/\[\/\]/g, "/");
}
/** safe-to-paste form: http → hxxp, every dot of the host → [.], @ → [@] */
export function defang(s: string): string {
  return s.replace(/\bhttp(s?):\/\//gi, "hxxp$1://").replace(/@/g, "[@]").replace(/(?<=[a-z0-9])\.(?=[a-z0-9])/gi, "[.]");
}

const RE = {
  ip: /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/,
  ipv6: /^(?=.*:)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i,
  url: /^[a-z][a-z0-9+.-]*:\/\/[^\s]+$/i,
  email: /^[^\s@]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i,
  domain: /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i,
  md5: /^[a-f0-9]{32}$/i, sha1: /^[a-f0-9]{40}$/i, sha256: /^[a-f0-9]{64}$/i,
  ssdeep: /^\d+:[A-Za-z0-9+/]+:[A-Za-z0-9+/]+$/,
  cve: /^CVE-\d{4}-\d{4,7}$/i,
  registry: /^(HKLM|HKCU|HKU|HKCR|HKEY_[A-Z_]+)\\/i,
  mutex: /^(Global|Local)\\\S+$/,
  sigma: /^det-\d{3}$/,
  filepath: /^(?:[a-z]:\\|\\\\|\/(?:tmp|var|etc|usr|home|opt|dev)\/)/i,
  filename: /^[^\s\\/:*?"<>|]{1,120}\.(?:exe|dll|js|jse|vbs|vbe|ps1|bat|cmd|hta|lnk|iso|img|zip|7z|rar|docm|xlsm|pptm|doc|xls|html?|svg|one|msi|scr|sct|jar|php|aspx|jsp|sh|py|elf|bin|db|dmp|txt)$/i,
};
const TLD_FILE = /\.(exe|dll|js|vbs|ps1|bat|cmd|hta|lnk|iso|zip|7z|html?|php|aspx|sh|txt|db|dmp|one|msi|sct|docm)$/i;

/** best type for a (refanged) value, or null when it is not an indicator (users, hosts, commands, prose) */
export function classify(v0: string, hint?: string): IType | null {
  const v = refang(v0.trim());
  if (!v) return null;
  if (hint === "ja3" || hint === "ja3s") return RE.md5.test(v) ? hint : null;
  if (hint === "user-agent") return v.length > 6 ? "user-agent" : null;
  if (hint === "filename" && /^[^\s\\/:*?"<>|]{1,120}$/.test(v) && !RE.ip.test(v)) return "filename"; // ELF names have no extension
  if (hint === "yara") return /^\w+$/.test(v) ? "yara" : null;
  if (RE.ip.test(v)) return "ip";
  if (RE.cve.test(v)) return "cve";
  if (RE.sha256.test(v)) return "sha256";
  if (RE.sha1.test(v)) return "sha1";
  if (RE.md5.test(v)) return "md5";
  if (RE.ssdeep.test(v)) return "ssdeep";
  if (RE.url.test(v)) return "url";
  if (RE.email.test(v)) return "email";
  if (RE.registry.test(v)) return "registry";
  if (RE.mutex.test(v)) return "mutex";
  if (RE.sigma.test(v)) return "sigma";
  if (RE.filepath.test(v)) return "filepath";
  if (RE.filename.test(v)) return "filename";
  if (RE.ipv6.test(v) && /[0-9a-f]{1,4}:[0-9a-f]{0,4}/i.test(v)) return "ipv6";
  if (RE.domain.test(v) && !TLD_FILE.test(v)) return "domain";
  return null;
}

/** every indicator in a block of text (one per line, or embedded in prose / CSV / defanged reports) */
export function extract(text: string): { value: string; type: IType }[] {
  const t = refang(text);
  const out = new Map<string, { value: string; type: IType }>();
  const add = (v: string) => { const c = classify(v); if (c && !out.has(`${c}|${v.toLowerCase()}`)) out.set(`${c}|${v.toLowerCase()}`, { value: v, type: c }); };
  for (const line of t.split(/\r?\n/)) { const s = line.trim().replace(/^["']|["',;]$/g, ""); if (s && classify(s)) { add(s); continue; }
    for (const m of line.match(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>,]+|[^\s@"'<>,;()]+@[a-z0-9.-]+\.[a-z]{2,}|CVE-\d{4}-\d{4,7}|\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi) ?? []) add(m.replace(/[.,;)]+$/, "")); }
  return [...out.values()];
}
