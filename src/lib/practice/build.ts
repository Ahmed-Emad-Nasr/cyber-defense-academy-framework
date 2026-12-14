/**
 * SOC Practice data (Phase 10b): every simulator alert in the shape the practice console shows — alert card fields,
 * MITRE techniques (DSL truth or the detection catalogue), role, difficulty, L1 note, mail and the answer key — plus
 * the scenario list, mail bodies and sandbox reports. Logs, hosts and intel come from the shared estate/SOC/TIP files.
 */
import { familyOf, type PAlert } from "./model.ts";

export function buildPractice(d: Record<string, any>, ev: Map<string, string | null>) {
  const sc = d["sim/scenarios.json"] as any[];
  const att = { ...d["attack/attack.json"].enterprise.techniques, ...d["attack/attack.json"].mobile.techniques };
  const byRecord = new Map<string, string[]>();
  for (const r of d["detections/catalog.json"]?.rules ?? []) for (const rec of r.records ?? []) byRecord.set(rec, r.attack ?? []);
  const alerts: PAlert[] = sc.flatMap(s => s.alerts.map((a: any) => {
    const k = `${s.id}#${a.id}`, T = a.truth;
    const mitre = [...new Set<string>([...(T.attack ?? []), ...(byRecord.get(`alert-${s.id.toLowerCase()}-${a.id}`) ?? [])])].filter(t => att[t]?.status === "active");
    const role = a.role ?? (T.esc || /CRITICAL/.test(a.sev) ? "Incident Responder" : "Security Analyst");
    const diff = a.diff ?? s.level;
    return { k, sc: s.id, id: a.id, rule: a.rule, sev: a.sev, type: a.type, t: new Date(Date.parse(s.start) + (a.at ?? 0) * 1000).toISOString(), ev: ev.get(k) ?? null,
      f: a.f, mitre, role, diff, ...(a.l1 ? { l1: a.l1 } : {}), ...(a.mail ? { mail: a.mail } : {}), ...(a.pb ? { pb: a.pb } : {}), family: familyOf(a.type, a.pb),
      truth: { v: T.v, esc: !!T.esc, iocs: T.iocs ?? [], ents: T.ents ?? [], why: T.why, acts: T.acts, ar: T.ar, hint: T.hint, check: T.check, kind: T.kind } } as PAlert;
  }));
  return {
    scenarios: sc.map(s => ({ id: s.id, title: s.title, level: s.level, tier: s.learning?.tier ?? null, cat: s.cat, start: s.start, dur: s.dur, blurb: s.blurb, notes: s.notes ?? [], skills: s.skills ?? [] })),
    alerts, mails: d["sim/mail.json"], sandbox: d["sim/sandbox.json"], attack: Object.fromEntries([...new Set(alerts.flatMap(a => a.mitre))].map(t => [t, att[t].name])),
  };
}
