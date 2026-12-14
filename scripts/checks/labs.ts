/**
 * Phase 8 gate (labs): every command a lab advertises in its help produces output (no dead commands), every answer
 * pattern compiles, ATT&CK IDs are active, and attack labs say they are simulated (no real tools or targets).
 */
import { TERM } from "../../src/lib/query-engine/index.ts";
import type { Problem } from "./integrity.ts";
export function labChecks(d: Record<string, any>): Problem[] {
  const P: Problem[] = [], L = d["training/labs.json"]?.labs ?? [];
  const ATT = d["attack/attack.json"], tech = { ...ATT.mobile.techniques, ...ATT.enterprise.techniques };
  const ids = new Set<string>(), old = new Set((d["training/dfir.json"] ?? []).map((x: any) => x.id));
  for (const l of L) {
    const f = "training/labs.json";
    if (ids.has(l.id) || old.has(l.id)) P.push({ file: f, msg: `${l.id}: duplicate lab id` }); ids.add(l.id);
    for (const [cmd] of l.help) { const r = TERM.run(l, cmd); if (!r.hit || r.miss) P.push({ file: f, msg: `${l.id}: help command '${cmd}' returns no lab output` }); }
    for (const [re] of l.cmds) { try { new RegExp(re, "i"); } catch { P.push({ file: f, msg: `${l.id}: bad command pattern ${re}` }); } }
    for (const q of l.q) for (const a of q.accept) { try { new RegExp(a, "i"); } catch { P.push({ file: f, msg: `${l.id}: bad answer pattern ${a}` }); } }
    for (const t of l.att) if (tech[t]?.status !== "active") P.push({ file: f, msg: `${l.id}: ATT&CK ${t} is not active in v20.1` });
    if (l.kind === "purple" && !/simulated/i.test(l.intro)) P.push({ file: f, msg: `${l.id}: attack labs must say their output is simulated` });
  }
  return P;
}
