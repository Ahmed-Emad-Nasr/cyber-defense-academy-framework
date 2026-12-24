/** Compact shape of the question bank: repeated strings become table numbers, explanations go to a second file. */
export const WHY = ["w", "wn", "m", "ar"] as const;
const TAB = ["src", "fmt", "diff", "status", "topic"] as const;
export interface Packed { t: Record<string, string[]>; dom: string[]; f: string[]; rows: any[][] }
export function packBank(bank: any[]): { core: Packed; why: any[][] } {
  const t: Record<string, string[]> = {}, at: Record<string, Map<string, number>> = {}; for (const k of TAB) { t[k] = []; at[k] = new Map(); }
  const dom: string[] = [], dat = new Map<string, number>();
  const num = (list: string[], map: Map<string, number>, v: string) => { let i = map.get(v); if (i === undefined) { i = list.length; list.push(v); map.set(v, i); } return i; };
  const f = [...new Set(bank.flatMap(q => Object.keys(q)))].filter(k => !WHY.includes(k as any));
  const trim = (r: any[]) => { while (r.length && r[r.length - 1] === 0) r.pop(); return r; };
  /* 0 = the question has no such field; table numbers start at 1; other values sit in a one-item list */
  const rows = bank.map(q => trim(f.map(k => q[k] === undefined ? 0 : (TAB as readonly string[]).includes(k) ? num(t[k], at[k], q[k]) + 1 : k === "dom" ? q.dom.map((d: string) => num(dom, dat, d)) : [q[k]])));
  return { core: { t, dom, f, rows }, why: bank.map(q => trim(WHY.map(k => q[k] === undefined ? 0 : q[k]))) };
}
export function unpackBank(p: Packed): any[] {
  return p.rows.map(r => { const q: any = {}; p.f.forEach((k, i) => { const v = r[i]; if (v === undefined || v === 0) return; q[k] = k === "dom" ? v.map((d: number) => p.dom[d]) : (TAB as readonly string[]).includes(k) ? p.t[k][v - 1] : v[0]; }); return q; });
}
export function addWhy(bank: any[], why: any[][]) { why.forEach((r, i) => WHY.forEach((k, j) => { if (r[j] !== undefined && r[j] !== 0) bank[i][k] = r[j]; })); }
