/** Every ATT&CK technique ID in the content must be an active Enterprise or Mobile technique (data/attack/attack.json). */
import fs from "node:fs";
import path from "node:path";
import type { Problem } from "./integrity.ts";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
// T + 4 digits (+ .3 digits); internal IDs such as FS-T1101 and ATLAS IDs (AML.T0051) are not ATT&CK Enterprise/Mobile
const TID = /(?<![A-Za-z0-9.-])T1\d{3}(?:\.\d{3})?(?!\d)/g;

export function attackProblems(data: Record<string, any>): Problem[] {
  const att = data["attack/attack.json"];
  if (!att) return [{ file: "attack/attack.json", msg: "missing ATT&CK reference data" }];
  const ok = (id: string) => att.enterprise.techniques[id]?.status === "active" || att.mobile.techniques[id]?.status === "active";
  const P: Problem[] = [];
  const scan = (file: string, text: string) => {
    const bad = new Map<string, number>();
    for (const m of text.matchAll(TID)) if (!ok(m[0])) bad.set(m[0], (bad.get(m[0]) ?? 0) + 1);
    for (const [id, n] of bad) {
      const t = att.enterprise.techniques[id] ?? att.mobile.techniques[id];
      P.push({ file, msg: `${id} ×${n} ${t ? `is ${t.status} in ATT&CK v${att.enterprise.version}${t.replacedBy ? ` — use ${t.replacedBy}` : ""}` : "is not an ATT&CK technique"}` });
    }
  };
  for (const [rel, v] of Object.entries(data)) if (!rel.startsWith("attack/")) scan(`data/${rel}`, JSON.stringify(v));
  const leg = path.join(ROOT, "legacy");
  for (const f of ["investigations.template.html", ...fs.readdirSync(path.join(leg, "assets")).filter(f => f.endsWith(".js")).map(f => `assets/${f}`)]) {
    scan(`legacy/${f}`, fs.readFileSync(path.join(leg, f), "utf8"));
  }
  return P;
}
