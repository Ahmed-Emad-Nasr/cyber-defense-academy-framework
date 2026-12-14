/** Email header analyser used by the phishing toolkit (CaseDesk knowledge base). */
import { hdrParse as parse, hdrAnalyse as analyse, lev as levenshtein, PH_FREE, PH_ROLE } from "./engine.ts";

export type Level = "ok" | "warn" | "bad";
export interface HeaderCheck { lv: Level; t: string; d: string }
export interface Hop { fr: string; by: string; ip: string; raw: string }
export interface HeaderReport {
  H: [string, string][];
  checks: HeaderCheck[];
  hops: Hop[];
  f: Record<string, string>;
  xip?: string;
  score?: number;
  verdict?: [Level, string];
}

export const hdrParse: (text: string) => [string, string][] = parse;
export const hdrAnalyse: (text: string, ownDomain?: string) => HeaderReport = analyse;
export const lev: (a: string, b: string) => number = levenshtein;
export { PH_FREE, PH_ROLE };
