/** Grading of SOC Simulator case reports against an alert's ground truth. */
import { simScore as score, DEFAULT_SEVPTS } from "./engine.ts";

export type Verdict = "TP" | "FP";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export interface Truth { v: Verdict | string; esc: boolean; iocs: string[]; ents: string[]; why?: string; act?: string[]; check?: string }
export interface SimAlert { id: number; sev: Severity; truth: Truth; [k: string]: unknown }
export interface SimReport { v?: string; esc?: "yes" | "no" | string; time?: string; ents?: string; iocs?: string; acts?: string; reason?: string }
export interface SimScore { cls: boolean; escOK: boolean; ch: [string, boolean][]; q: number; score: number; pts: number }

export const SEVPTS: Record<Severity, number> = DEFAULT_SEVPTS;
export const simScore = score as unknown as (scenario: unknown, alert: SimAlert, report: SimReport, sevPts?: Record<string, number>) => SimScore;
