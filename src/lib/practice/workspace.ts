/**
 * Pure helpers for the SentinelDesk workspace tabs: live risk scoring from SOC incidents, asset tags,
 * CSV export and ADS markdown export.
 */
import type { PAlert } from "./model.ts";

export interface WRisk { id: string; title: string; category?: string; owner: string; likelihood: number; impact: number; inherent: number; residualLikelihood: number; residual: number; assets: string[]; controls: { id: string; title: string; status: string }[]; match?: string; kri?: { name: string; value: number | string; threshold: number; limit?: number; direction?: "above" | "below"; unit: string }[]; actions?: any[]; status?: string; option?: string; treatment?: string; acceptances?: any[]; source?: string; reviewed?: string; nextReview?: string; threat?: string; vulnerability?: string; consequence?: string; [k: string]: any }

/** Live residual: +1 likelihood per 3 confirmed incidents that match the risk (max +2, never above 5) — the same rule
 *  as the GRC register, fed by the true positives the student closes. `live:missed` KRIs count missed or late attacks. */
export function riskLive(risks: WRisk[], alerts: PAlert[], closed: Record<string, { verdict: string }>, followOns: PAlert[] = []) {
  const tp = alerts.filter(a => a.truth.v === "TP" && closed[a.k]?.verdict === "TP");
  const missed = alerts.filter(a => a.truth.v === "TP" && closed[a.k]?.verdict === "FP").length + followOns.length;
  return risks.map(r => {
    let re: RegExp | null = null; try { re = r.match ? new RegExp(r.match, "i") : null; } catch { re = null; }
    const incidents = re ? tp.filter(a => re!.test(`${a.rule} ${a.type} ${a.mitre.join(" ")} ${a.truth.why ?? ""}`)) : [];
    const liveL = Math.max(1, Math.min(5, r.residualLikelihood + Math.min(2, Math.floor(incidents.length / 3))));
    /* green = within target, amber = past target but within tolerance (limit), red = past tolerance */
    const kriLive = (r.kri ?? []).map(k => {
      const value = k.value === "live:missed" ? missed : Number(k.value), lim = k.limit ?? k.threshold, below = k.direction === "below";
      const level = below ? (value >= k.threshold ? "green" : value >= lim ? "amber" : "red") : value <= k.threshold ? "green" : value <= lim ? "amber" : "red";
      return { ...k, value, level, breached: level === "red" };
    });
    return { ...r, incidents, liveL, liveResidual: liveL * r.impact, kriLive };
  });
}

/** stable asset tag like real CMDBs (DS-HW-xxxxx) from the record id */
export function assetTag(id: string) { let h = 2166136261; for (const c of id) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; } return `DS-HW-${String(h % 100000).padStart(5, "0")}`; }

/** RFC 4180 CSV (quotes, commas, newlines) with a BOM so Excel opens UTF-8 correctly */
export function csvOf(rows: Record<string, unknown>[]) {
  if (!rows.length) return "﻿";
  const cols = Object.keys(rows[0]); const q = (v: unknown) => { const s = String(v ?? ""); return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"` : s; };
  return "﻿" + [cols.map(q).join(","), ...rows.map(r => cols.map(c => q(r[c])).join(","))].join("\r\n");
}

export const ADS_ORDER = ["goal", "categorization", "strategy", "technical", "blindspots", "falsepositives", "validation", "priority", "response", "resources"] as const;
export const ADS_LABEL: Record<string, string> = { goal: "Goal", categorization: "Categorization", strategy: "Strategy abstract", technical: "Technical context", blindspots: "Blind spots and assumptions", falsepositives: "False positives", validation: "Validation", priority: "Priority", response: "Response", resources: "Additional resources" };
export function adsMarkdown(a: any, W: any, att: Record<string, string> = {}) {
  const L = [`# ${a.title}`, "", `| | |`, `|---|---|`, `| ID | ${a.code ?? a.id} |`, `| Status | ${a.status} |`, `| Severity | ${a.sev} |`, `| Version | ${a.version} (tuned ${a.tuned}) |`, `| Owner | ${W.people[a.owner]?.[0] ?? a.owner} |`,
    `| ATT&CK | ${(a.attack ?? []).map((t: string) => `${t}${att[t] ? " " + att[t] : ""}`).join(", ") || "—"} |`, `| Data sources | ${(a.ds ?? []).map((d: string) => W.logSources[d] ?? d).join(", ") || "—"} |`, ""];
  for (const s of ADS_ORDER) L.push(`## ${ADS_LABEL[s]}`, "", String(a.ads?.[s] ?? "_Not written yet._"), "");
  return L.join("\n");
}
