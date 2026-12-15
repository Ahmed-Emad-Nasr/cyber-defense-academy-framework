/** Local teaching subset of Splunk SPL, Microsoft KQL and Sigma that runs over a training estate. */
import { QE as engine, TERM as term } from "./engine.ts";

export type Lang = "spl" | "kql" | "sigma";
export interface EstateTable { index: string; sourcetype: string; cols: string[]; rows: unknown[][]; dicts?: Record<string, string[]> }
export interface Estate { start?: string; end?: string; tables: Record<string, EstateTable>; /** add Splunk default fields host/source to every event */ splDefaults?: boolean }
export interface QueryOk { ok: true; lang: Lang; cols: string[]; rows: Record<string, unknown>[]; warn: string[]; ms: number; [k: string]: unknown }
export interface QueryErr { ok: false; lang: Lang; error: string; warn: string[] }
export type QueryResult = QueryOk | QueryErr;
export interface CheckResult { pass: boolean; msg: string }

export interface QueryEngine {
  load(estate: Estate): { count: number; now: number };
  run(query: string, lang?: Lang, opts?: { maxTime?: number }): QueryResult;
  check(user: QueryResult, reference: QueryResult, spec?: { mode?: string; [k: string]: unknown }): CheckResult;
  detect(query: string): Lang;
  readonly db: unknown;
  fields(): string[];
  b64(s: string): string;
}
export interface LabTerminal { run(lab: unknown, input: string): { out?: string; clear?: boolean; hit?: string; miss?: boolean } }

// the engine is untyped JS moved verbatim; this facade is its typed contract (pinned by tests/characterisation.test.ts)
export const QE = engine as unknown as QueryEngine;
export const TERM = term as unknown as LabTerminal;
