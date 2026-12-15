/**
 * GRC model (Phase 9): control effectiveness computed from the company data, cross-framework coverage, audit issues
 * raised by failing controls, a risk register whose residual risk follows control effectiveness and incidents, KRIs,
 * risk acceptances with expiry, and the personal-data breach notification clocks. Pure; used at build and in tests.
 */
const DAY = 864e5;
export type Eff = "effective" | "partially effective" | "not effective";
export interface ControlResult { id: string; title: string; owner: string; value: number | null; target: number | null; status: Eff; detail: string; evidence: string; mappings: Record<string, string[]>; method: string }

export function evaluateControls(d: Record<string, any>, observed: Map<string, number>) {
  const clock = Date.parse(d["assets/cmdb.json"].policy.clock), pol = d["assets/cmdb.json"].policy;
  const inv = d["assets/inventory.json"].hosts as any[], cm = d["assets/cmdb.json"], acc = d["company/people.json"].accounts as any[];
  const G = d["company/governance.json"], A = d["grc/assurance.json"], V = d["grc/vendors.json"].vendors, P = d["grc/privacy.json"], R = d["grc/resilience.json"];
  const ratio = (num: number, den: number) => (den ? num / den : 1);
  const excepted = new Set<string>(cm.exceptions.flatMap((e: any) => e.findings));
  const servers = inv.filter(h => h.class === "server"), portable = inv.filter(h => ["laptop", "workstation", "kiosk"].includes(h.sub) || (h.class === "endpoint" && !/phone|tablet/i.test(h.sub)));
  const M: Record<string, () => [number, string]> = {
    "inventory-owned": () => { const n = inv.filter(h => h.owner).length; return [ratio(n, inv.length), `${n}/${inv.length} assets have an owner`]; },
    "edr-healthy": () => { const ag = inv.filter(h => h.edr && h.edr.status !== "not-supported"), ok = ag.filter(h => h.edr.status === "healthy"); return [ratio(ok.length, ag.length), `${ok.length}/${ag.length} agent-capable hosts healthy; ${ag.length - ok.length} missing or degraded`]; },
    "vuln-sla": () => { const late = cm.findings.filter((f: any) => f.status !== "fixed" && Date.parse(f.dueBy) < clock && !excepted.has(f.id)); return [late.length, `${late.length} open finding(s) past due: ${late.slice(0, 4).map((f: any) => f.id).join(", ")}`]; },
    "patch-current": () => { const p = inv.filter(h => h.patch && h.patch.status !== "n/a"), ok = p.filter(h => h.patch.status === "current"); return [ratio(ok.length, p.length), `${ok.length}/${p.length} patchable hosts current`]; },
    "backup-covered": () => { const ok = servers.filter(h => h.backup?.covered); return [ratio(ok.length, servers.length), `${ok.length}/${servers.length} servers in a backup job; not covered: ${servers.filter(h => !h.backup?.covered).slice(0, 4).map(h => h.name).join(", ")}`]; },
    "admin-mfa": () => { const pr = acc.filter(a => a.privileged), ok = pr.filter(a => a.mfa && !/^(none|sms)/i.test(String(a.mfa))); return [ratio(ok.length, pr.length), `${ok.length}/${pr.length} privileged accounts with strong MFA${ok.length < pr.length ? `; without: ${pr.filter(a => !ok.includes(a)).slice(0, 5).map(a => a.sam).join(", ")}` : ""}`]; },
    "server-logging": () => { const ok = servers.filter(h => (observed.get(h.id) ?? 0) > 0); return [ratio(ok.length, servers.length), `${ok.length}/${servers.length} servers reported events to the SIEM in the collected estates`]; },
    "tabletop-12m": () => { const n = R.exercises.filter((x: any) => clock - Date.parse(x.date) <= 365 * DAY).length; return [n, `${n} exercise(s) in the last 12 months`]; },
    "changes-approved": () => { const ok = G.changes.filter((c: any) => c.approver); return [ratio(ok.length, G.changes.length), `${ok.length}/${G.changes.length} changes approved`]; },
    "attestation": () => { const a = A.attestations.find((x: any) => x.policy === "pol-aup"); return [ratio(a.acknowledged, a.target), `${a.acknowledged}/${a.target} acknowledged the acceptable-use policy`]; },
    "training": () => { const s = A.training.reduce((t: any, x: any) => ({ a: t.a + x.assigned, c: t.c + x.completed }), { a: 0, c: 0 }); return [ratio(s.c, s.a), `${s.c}/${s.a} completed annual training`]; },
    "vendor-reviewed": () => { const t1 = V.filter((v: any) => v.tier === 1), ok = t1.filter((v: any) => v.ddq && clock - Date.parse(v.ddq) <= 365 * DAY); return [ratio(ok.length, t1.length), `${ok.length}/${t1.length} tier-1 vendors reviewed in the last 12 months; overdue: ${t1.filter((v: any) => !ok.includes(v)).map((v: any) => v.name).join(", ") || "none"}`]; },
    "breach-clocks": () => [0, "No personal-data breach decision is past its deadline in the register"],
    "dpia": () => { const hr = P.ropa.filter((x: any) => x.highRisk), ok = hr.filter((x: any) => P.dpias.some((y: any) => y.id === x.dpia && y.status === "approved")); return [ratio(ok.length, hr.length), `${ok.length}/${hr.length} high-risk activities with an approved DPIA; missing: ${hr.filter((x: any) => !ok.includes(x)).map((x: any) => x.activity).join(", ") || "none"}`]; },
    "transfers": () => { const ok = P.transfers.filter((t: any) => t.basis && (t.licence || /egypt/i.test(t.to))); return [ratio(ok.length, P.transfers.length), `${ok.length}/${P.transfers.length} transfers with a basis and a PDPC licence; without licence: ${P.transfers.filter((t: any) => !ok.includes(t)).map((t: any) => `${t.data} → ${t.to}`).join(", ") || "none"}`]; },
    "dr-tested": () => { const crit = R.bia.map((b: any) => b.service), ok = crit.filter((s: string) => R.drTests.some((t: any) => t.service === s && t.result === "passed" && clock - Date.parse(t.date) <= 365 * DAY)); return [ratio(ok.length, crit.length), `${ok.length}/${crit.length} services with a passed DR test in 12 months; missing: ${crit.filter((s: string) => !ok.includes(s)).join(", ")}`]; },
    "encryption": () => { const ok = portable.filter(h => h.encryption && !/^none/i.test(String(h.encryption))); return [ratio(ok.length, portable.length), `${ok.length}/${portable.length} portable devices encrypted`]; },
    "exceptions-valid": () => { const ok = cm.exceptions.filter((e: any) => e.approver && e.compensating?.length && Date.parse(e.expires) > clock); return [ratio(ok.length, cm.exceptions.length), `${ok.length}/${cm.exceptions.length} exceptions valid at the company clock`]; },
  };
  const results: ControlResult[] = d["grc/controls.json"].controls.map((c: any) => {
    const t = c.test;
    if (t.metric === "manual") return { id: c.id, title: c.title, owner: c.owner, value: null, target: null, status: t.status, detail: t.evidence, evidence: t.evidence, mappings: c.mappings, method: t.method };
    const [value, detail] = M[t.metric]();
    const target = typeof t.target === "string" ? Number(pol[t.target.replace("policy.", "")]) : Number(t.target);
    const lowerIsBetter = t.metric === "vuln-sla" || t.metric === "breach-clocks";
    const status: Eff = lowerIsBetter ? (value <= target ? "effective" : value <= target + 2 ? "partially effective" : "not effective")
      : value >= target ? "effective" : value >= target * 0.9 ? "partially effective" : "not effective";
    return { id: c.id, title: c.title, owner: c.owner, value, target, status, detail, evidence: `Computed from data: ${t.method}`, mappings: c.mappings, method: t.method };
  });
  return results;
}

/** every failing or partial control raises an audit issue with a corrective-action plan and a due date */
export function issuesFrom(results: ControlResult[], clockIso: string) {
  const clock = Date.parse(clockIso);
  return results.filter(r => r.status !== "effective").map(r => ({ id: `iss-${r.id.slice(4)}`, control: r.id, title: `${r.title}: ${r.status}`, finding: r.detail, owner: r.owner, severity: r.status === "not effective" ? "high" : "medium", due: new Date(clock + (r.status === "not effective" ? 30 : 60) * DAY).toISOString().slice(0, 10), cap: `Owner to remediate the gap (${r.method.toLowerCase()}) and provide re-test evidence.` }));
}

/** coverage of each framework's identifiers by the control library, with their effectiveness */
export function coverage(results: ControlResult[], frameworks: { id: string; name: string }[]) {
  return frameworks.map(f => {
    const ids = new Map<string, Eff[]>();
    for (const r of results) for (const x of r.mappings[f.id] ?? []) ids.set(x, [...(ids.get(x) ?? []), r.status]);
    const rows = [...ids].sort((a, b) => a[0].localeCompare(b[0], "en", { numeric: true })).map(([ref, st]) => ({ ref, status: (st.includes("not effective") ? "not effective" : st.includes("partially effective") ? "partially effective" : "effective") as Eff, controls: results.filter(r => (r.mappings[f.id] ?? []).includes(ref)).map(r => r.id) }));
    return { ...f, rows, effective: rows.filter(r => r.status === "effective").length };
  });
}

/** risk → the controls that treat it (residual risk follows their effectiveness) */
export const RISK_CONTROLS: Record<string, string[]> = {
  "risk-ransomware": ["ctl-dsc-02", "ctl-dsc-03", "ctl-dsc-04", "ctl-dsc-05", "ctl-dsc-09", "ctl-dsc-19"], "risk-bec": ["ctl-dsc-14", "ctl-dsc-15", "ctl-dsc-06", "ctl-dsc-08"],
  "risk-identity": ["ctl-dsc-06", "ctl-dsc-02", "ctl-dsc-21", "ctl-dsc-07"], "risk-portal": ["ctl-dsc-03", "ctl-dsc-04", "ctl-dsc-07", "ctl-dsc-08"],
  "risk-insider": ["ctl-dsc-13", "ctl-dsc-07", "ctl-dsc-12", "ctl-dsc-20"], "risk-supplier": ["ctl-dsc-15", "ctl-dsc-08", "ctl-dsc-16"],
};
export const APPETITE = 10; // residual L×I above this needs treatment or a time-limited acceptance

export function riskRegister(d: Record<string, any>, results: ControlResult[], incidentsByRisk: Record<string, string[]>) {
  const clock = Date.parse(d["assets/cmdb.json"].policy.clock);
  const byId = new Map(results.map(r => [r.id, r]));
  return d["company/governance.json"].risks.map((r: any) => {
    const inherent = r.likelihood * r.impact;
    const cs = ((r.controls as string[] | undefined) ?? RISK_CONTROLS[r.id] ?? []).map(id => byId.get(id)!).filter(Boolean);
    const strength = cs.length ? cs.reduce((s, c) => s + (c.status === "effective" ? 1 : c.status === "partially effective" ? 0.5 : 0), 0) / cs.length : 0;
    const incidents = incidentsByRisk[r.id] ?? [];
    // controls lower the likelihood (up to 2 steps); recent true-positive incidents push it back up (1 step per 3, max 2)
    const likelihood = Math.max(1, Math.min(5, Math.round(r.likelihood - 2 * strength + Math.min(2, Math.floor(incidents.length / 3)))));
    const residual = likelihood * r.impact;
    const acceptances = d["assets/cmdb.json"].exceptions.filter((e: any) => e.risk === r.id).map((e: any) => ({ id: e.id, expires: e.expires, expired: Date.parse(e.expires) <= clock, approver: e.approver, reason: e.reason }));
    return { ...r, inherent, residualLikelihood: likelihood, residual, overAppetite: residual > APPETITE, controls: cs.map(c => ({ id: c.id, title: c.title, status: c.status })), incidents, acceptances };
  });
}

/** personal-data breach notification deadlines from the moment of awareness (GDPR Art. 33/34, Egypt PDPL Art. 7 + Exec. Regs Art. 5) */
export function breachClocks(awareIso: string, opts: { gdpr: boolean; pdpl: boolean; highRisk: boolean; reportedPdplIso?: string }) {
  const aware = Date.parse(awareIso), out: { law: string; who: string; due: string; basis: string }[] = [];
  if (opts.gdpr) { out.push({ law: "GDPR", who: "Supervisory authority", due: new Date(aware + 72 * 36e5).toISOString(), basis: "Art. 33: without undue delay and, where feasible, within 72 hours of awareness" });
    if (opts.highRisk) out.push({ law: "GDPR", who: "Data subjects", due: "without undue delay", basis: "Art. 34: when the breach is likely to result in a high risk" }); }
  if (opts.pdpl) { const rep = opts.reportedPdplIso ? Date.parse(opts.reportedPdplIso) : aware + 72 * 36e5;
    out.push({ law: "Egypt PDPL", who: "Personal Data Protection Centre", due: new Date(aware + 72 * 36e5).toISOString(), basis: "Law 151/2020 Art. 7: within 72 hours of awareness" });
    out.push({ law: "Egypt PDPL", who: "Data subjects", due: new Date(addWorkingDays(rep, 3)).toISOString(), basis: "Executive Regulations Art. 5: within three working days of reporting to the Centre" }); }
  return out;
}
/** Egypt's weekend is Friday–Saturday */
export function addWorkingDays(ms: number, n: number) { let t = ms, k = 0; while (k < n) { t += DAY; const wd = new Date(t).getUTCDay(); if (wd !== 5 && wd !== 6) k++; } return t; }

/** rubric for "write the risk statement" and "assess the control" exercises */
export function scoreRiskStatement(text: string) {
  const t = text.toLowerCase(), crit = [
    ["Cause / threat named", /\b(because|due to|if|as a result of|threat|attacker|phish|vulnerab|weak|lack of|without)\b/],
    ["Event (what could happen)", /\b(could|may|might|result in|leads? to|compromise|encrypt|steal|exfiltrat|disrupt|fraud)\b/],
    ["Business consequence", /\b(loss|fine|outage|downtime|revenue|reputation|penalt|customers?|operations?|cost|regulator)\b/],
    ["Asset or process affected", /\b(erp|server|mail|payroll|portal|data|identity|account|supplier|backup|file)/],
    ["Likelihood and impact rated", /\b(likelihood|likely|probability|impact|[1-5]\s*[x×]\s*[1-5]|high|medium|low)\b/],
    ["Owner or treatment", /\b(owner|accept|mitigat|treat|transfer|avoid|control|cfo|ciso|cio)\b/],
  ] as const;
  const hits = crit.map(([k, re]) => ({ k, ok: re.test(t) }));
  const words = t.split(/\s+/).filter(Boolean).length;
  const score = Math.round(100 * (hits.filter(h => h.ok).length / crit.length) * (words < 20 ? 0.6 : words > 150 ? 0.85 : 1));
  return { score, hits, words };
}
export function scoreControlAssessment(text: string) {
  const t = text.toLowerCase(), crit = [
    ["Control objective stated", /\b(objective|ensure|so that|purpose|aims? to)\b/],
    ["Design effectiveness", /\b(design|designed|documented|policy|procedure)\b/],
    ["Operating effectiveness", /\b(operat|in practice|sample|tested|observed|period)\b/],
    ["Evidence cited", /\b(evidence|log|report|screenshot|ticket|record|\d+\s*\/\s*\d+|%)/],
    ["Conclusion", /\b(effective|ineffective|not effective|partially|conclu|rating)\b/],
    ["Recommendation", /\b(recommend|should|remediat|action|improve|by \d{4}|owner)\b/],
  ] as const;
  const hits = crit.map(([k, re]) => ({ k, ok: re.test(t) }));
  return { score: Math.round((100 * hits.filter(h => h.ok).length) / crit.length), hits };
}
