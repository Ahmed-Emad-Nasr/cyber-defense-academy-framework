/**
 * TIP model (Phase 6): one indicator list from observed + intel data, with computed lifecycle status, confidence,
 * score and allow-list handling. Pure — used at build time (pages, checks) and in the browser (islands).
 */
import type { IType } from "./classify.ts";

export type Verdict = "malicious" | "suspicious" | "clean" | "unknown" | "reference";
export type Status = "active" | "expired" | "revoked" | "allow-listed";
export interface Indicator {
  id: string; type: IType; value: string; verdict: Verdict; desc?: string; src: string; // Phase 2 provenance for observed (lab-ti, ground-truth, observed); "intel" for intelligence
  sources?: string[]; feeds?: string[]; campaign?: string | null; campaigns?: string[]; actor?: string | null; malware?: string[]; techniques?: string[];
  killChain?: string | null; firstSeen: string; lastSeen: string; validUntil: string; tlp: string; sightings?: string[];
  revoked?: { at: string; reason: string }; role?: string; synthetic?: boolean;
}
export interface Feed { id: string; name: string; kind: string; reliability: string; credibility: number; desc: string }
export interface AllowEntry { value: string; match: "exact" | "suffix"; reason: string; owner: string; review: string }
export interface TipIndicator extends Indicator { origin: "observed" | "intel"; status: Status; confidence: number; score: number; allow?: AllowEntry; ageDays: number }

/** Admiralty code → 0–100: source reliability A–F × information credibility 1–6 */
export function admiralty(rel: string, cred: number): number {
  const r = { A: 1, B: 0.85, C: 0.65, D: 0.45, E: 0.25, F: 0.5 }[rel] ?? 0.5;
  const c = cred >= 6 ? 0.5 : [1, 0.9, 0.75, 0.55, 0.35][cred - 1] ?? 0.5; // 6 = cannot be judged
  return Math.round(100 * r * c);
}
/** half-life in days per type: network infrastructure changes hands fast, file hashes do not */
export const HALF_LIFE: Partial<Record<IType, number>> = { ip: 30, ipv6: 30, url: 30, domain: 90, email: 120, "user-agent": 90, ja3: 120, ja3s: 120 };
export function decay(type: IType, ageDays: number): number {
  const hl = HALF_LIFE[type];
  return hl ? Math.pow(0.5, Math.max(0, ageDays) / hl) : 1;
}
export function allowMatch(v: string, list: AllowEntry[]): AllowEntry | undefined {
  const lv = v.toLowerCase();
  const host = lv.replace(/^[a-z]+:\/\//, "").split(/[/?#:]/)[0].replace(/^.*@/, "");
  return list.find(a => a.match === "exact" ? a.value.toLowerCase() === lv : host === a.value.toLowerCase() || host.endsWith("." + a.value.toLowerCase()));
}

export function enrich(i: Indicator, feeds: Map<string, Feed>, allow: AllowEntry[], asOf: number, origin: "observed" | "intel" = i.src === "intel" ? "intel" : "observed"): TipIndicator {
  const ageDays = Math.round((asOf - Date.parse(i.lastSeen)) / 864e5);
  const allowE = allowMatch(i.value, allow);
  const status: Status = i.revoked ? "revoked" : allowE ? "allow-listed" : Date.parse(i.validUntil) < asOf ? "expired" : "active";
  const fs = (i.feeds ?? []).map(f => feeds.get(f)).filter(Boolean) as Feed[];
  const best = fs.length ? Math.max(...fs.map(f => admiralty(f.reliability, f.credibility))) : 30;
  const corroboration = Math.min(15, 5 * Math.max(0, fs.length - 1)) + (i.sightings?.length ? 10 : 0);
  const confidence = Math.max(0, Math.min(100, Math.round((best + corroboration) * decay(i.type, ageDays))));
  const base = { malicious: 100, suspicious: 60, unknown: 30, clean: 0, reference: 0 }[i.verdict];
  const score = status === "revoked" || status === "allow-listed" ? 0 : Math.round(base * confidence / 100);
  return { ...i, origin, status, confidence, score, ageDays, ...(allowE ? { allow: allowE } : {}) };
}

export interface TipData {
  observed: Indicator[]; intel: Indicator[]; feeds: Feed[]; allowlist: AllowEntry[]; asOf: string;
}
export function buildTip(d: TipData): TipIndicator[] {
  const feeds = new Map(d.feeds.map(f => [f.id, f]));
  const asOf = Date.parse(d.asOf);
  return [...d.observed.map(i => enrich(i, feeds, d.allowlist, asOf, "observed")), ...d.intel.map(i => enrich(i, feeds, d.allowlist, asOf, "intel"))];
}
export const VERDICT_RANK: Record<Verdict, number> = { malicious: 4, suspicious: 3, unknown: 2, reference: 1, clean: 0 };
