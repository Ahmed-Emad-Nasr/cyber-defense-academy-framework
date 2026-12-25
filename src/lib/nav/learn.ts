/** Build-time data of the learning pages (path, glossary, commands, challenges). */
import fs from "node:fs";
import path from "node:path";
import { MODULE_IDS } from "../modules.ts";
const read = (rel: string) => JSON.parse(fs.readFileSync(path.join(process.cwd(), "data", rel), "utf8"));
export interface Word { t: string; s: string; d: string; e: string; ar?: string; in: string[] }
export interface Command { id: string; sh: string; s: string; g: string; n: string; d: string; p?: [string, string][]; r?: [number, string][]; w?: string; ar?: string; o?: [string, number][]; real?: boolean; img?: [string, number, number] }
export interface Challenge { id: string; m: number; s: string; co: string; tool: string; lead: string; title: string; q: string[]; a: string[]; do: string; ar: string; img: [string, number, number] }
export interface Goal { l: string[]; a: string[]; y: string; f: string }
export const words = (): Word[] => read("learn/words.json");
export const commands = (): Command[] => read("learn/commands.json");
export const challenges = (): Challenge[] => read("learn/challenges.json");
/** SOC simulation challenges of the session decks (December 2026): nine kinds, one page per course. */
export interface Sim { id: string; m: number; s: string; sn: string; k: string; h: string; co: string; tool: string; lead: string; title: string; q: string[]; a: string[]; do: string; ar: string; img: [string, number, number] }
export const sims = (): Sim[] => read("learn/sims.json");
export const SIM_KIND: Record<string, string> = { S: "What is wrong here?", T: "Real or false alarm?", P: "What comes first?", O: "Put it in order", F: "Find the mistake", C: "What changed?", D: "Can you read it?", X: "Your decision", M: "What is missing?" };
export function simPages() { const L = sims(); return modules().map(m => ({ id: m.id, name: SIM_NAME[m.id] ?? m.name, L: L.filter(c => c.m === m.id) })).filter(p => p.L.length); }
export const SIM_NAME: Record<number, string> = { 1: "Network", 2: "Operating systems", 3: "Security+", 4: "Attacks", 5: "Blue Team", 6: "SIEM", 7: "Tools", 9: "Threat Hunting", 10: "Incident Response", 12: "GRC", 14: "Incident Handling", 15: "Digital Forensics" };
export const goals = (): Record<string, Goal> => read("learn/goals.json");
export const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
export interface Sess { m: number; i: number; key: string; short: string; name: string; sets: { id: string; kind: string; title: string; n: number }[] }
export const MODULE_NAME: Record<number, string> = { 1: "Network", 2: "Operating systems", 3: "Security+", 4: "Attacks", 5: "Blue Team", 6: "SIEM", 7: "Tools" };
export function modules() {
  return MODULE_IDS.map(id => {
    const d = read(`practice/m${id}.json`);
    return { id: id as number, name: d.name as string, title: d.title as string, sessions: d.sessions.map((s: any, i: number): Sess => ({ m: id, i: i + 1, key: s.key, short: s.short, name: s.name, sets: s.sets.map((x: any) => ({ id: x.id, kind: x.kind, title: x.title, n: x.items.length })) })) };
  });
}
export const sessionMap = () => new Map(modules().flatMap(m => m.sessions.map((s: Sess) => [s.key, s] as [string, Sess])));
/** unique anchor per word */
export function wordIds(ws: Word[]): string[] { const seen = new Set<string>(); return ws.map(w => { let b = "w-" + (slug(w.t) || "x"), i = b, k = 2; while (seen.has(i)) i = `${b}-${k++}`; seen.add(i); return i; }); }
