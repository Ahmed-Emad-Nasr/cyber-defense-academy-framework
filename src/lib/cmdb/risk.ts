/**
 * Asset risk score (prompt §4): criticality × (exposure, vulnerabilities, open alerts, control gaps).
 *   score = round(100 × C × (0.35·E + 0.35·V + 0.20·A + 0.10·G))
 *   C criticality      critical 1 · high 0.75 · medium 0.5 · low 0.25
 *   E exposure         internet-facing 1 · partner/VPN-reachable 0.6 · internal 0.3 · isolated lab 0.1
 *   V vulnerabilities  Σ over open findings of CVSS/10 × (1.5 if in CISA KEV), capped at 3, divided by 3
 *   A alerts           true-positive alerts and cases that reference the asset, capped at 5, divided by 5
 *   G control gaps     EDR missing/degraded 0.5/0.25 · patch critical-behind/behind 0.3/0.15 · no disk encryption on a portable device 0.2 · no backup on a server 0.3 (capped at 1)
 * Pure and deterministic: the CMDB pages, the inventory table and the unit tests all use this function.
 */
export type Criticality = "critical" | "high" | "medium" | "low";
export type Exposure = "internet" | "partner" | "internal" | "isolated";
export interface RiskInput {
  criticality: Criticality; exposure: Exposure;
  findings: { cvss: number; kev: boolean }[];
  tpRecords: number;
  edr?: "healthy" | "degraded" | "missing" | "not-supported";
  patch?: "current" | "behind" | "critical-behind" | "n/a";
  encryption?: string; portable?: boolean;
  server?: boolean; backup?: boolean;
}
export const C_WEIGHT: Record<Criticality, number> = { critical: 1, high: 0.75, medium: 0.5, low: 0.25 };
export const E_WEIGHT: Record<Exposure, number> = { internet: 1, partner: 0.6, internal: 0.3, isolated: 0.1 };

export function riskParts(x: RiskInput) {
  const C = C_WEIGHT[x.criticality], E = E_WEIGHT[x.exposure];
  const V = Math.min(3, x.findings.reduce((a, f) => a + (f.cvss / 10) * (f.kev ? 1.5 : 1), 0)) / 3;
  const A = Math.min(5, x.tpRecords) / 5;
  let G = 0;
  if (x.edr === "missing") G += 0.5; else if (x.edr === "degraded") G += 0.25;
  if (x.patch === "critical-behind") G += 0.3; else if (x.patch === "behind") G += 0.15;
  if (x.portable && x.encryption === "none") G += 0.2;
  if (x.server && x.backup === false) G += 0.3;
  G = Math.min(1, G);
  return { C, E, V, A, G };
}
export function riskScore(x: RiskInput): number {
  const { C, E, V, A, G } = riskParts(x);
  return Math.round(100 * C * (0.35 * E + 0.35 * V + 0.2 * A + 0.1 * G));
}
/** bands chosen so "critical" means internet exposure plus at least one more factor (vulns, true positives or gaps) */
export const riskBand = (s: number) => (s >= 45 ? "critical" : s >= 30 ? "high" : s >= 15 ? "medium" : "low");
