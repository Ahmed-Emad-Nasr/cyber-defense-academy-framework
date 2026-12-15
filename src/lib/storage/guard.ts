/**
 * Storage guard (Dec 15). The site runs on GitHub Pages / file:// with no backend, so the learner's progress
 * lives only in this browser's localStorage (about 5 MB per site). This module keeps it safe:
 *  - usage per key and an estimate of the quota;
 *  - prune(): frees space without touching progress — trims long histories and activity logs, drops caches
 *    and UI preferences — used automatically when a write hits the quota;
 *  - backups: one JSON file with every platform key + a checksum; restore validates the checksum and accepts
 *    platform keys only; "merge" combines SentinelDesk progress from two devices instead of overwriting it;
 *  - quarantine(): a value that no longer parses is copied aside before anything overwrites it.
 * Pure functions over a KV interface, so they are unit-tested without a browser.
 */
import { isKnownKey, type KV } from "./index.ts";

export const QUOTA_ESTIMATE = 5 * 1024 * 1024; // bytes; browsers give ~5 MB of UTF-16 per origin
export const BACKUP_FORMAT = "cda-backup";
const PRACTICE = "soc-practice";

export function keysOf(store: KV): string[] { const out: string[] = []; for (let i = 0; i < store.length; i++) { const k = store.key(i); if (k !== null) out.push(k); } return out; }
/** localStorage stores UTF-16: 2 bytes per code unit, key + value */
export function usage(store: KV) {
  const rows = keysOf(store).map(k => ({ key: k, bytes: 2 * (k.length + (store.getItem(k) ?? "").length), platform: isKnownKey(k) }));
  rows.sort((a, b) => b.bytes - a.bytes);
  const total = rows.reduce((s, r) => s + r.bytes, 0);
  return { rows, total, quota: QUOTA_ESTIMATE, pct: Math.round((total / QUOTA_ESTIMATE) * 100) };
}

/* ---------- prune: never deletes progress ---------- */
/** caches and preferences that are safe to drop (re-created on next use) */
export const DISPOSABLE = ["soc-sim-query-", "soc-query-history", "soc-siem-history", "soc-coach-last-score", "soc-ims-navc", "soc-inv-cols", "soc-nav-fold"];
const isDisposable = (k: string) => DISPOSABLE.some(d => (d.endsWith("-") ? k.startsWith(d) : k === d));
const parse = (s: string | null) => { if (s === null) return undefined; try { return JSON.parse(s); } catch { return undefined; } };
/** trims inside progress values: long logs keep their newest entries */
export function prune(store: KV, level: 1 | 2 = 1) {
  const before = usage(store).total; const done: string[] = [];
  for (const k of keysOf(store)) if (isDisposable(k)) { store.removeItem(k); done.push(`removed ${k}`); }
  const p = parse(store.getItem(PRACTICE));
  if (p && typeof p === "object") {
    const keep = level === 1 ? 200 : 60;
    const t = { ...p, activity: Array.isArray(p.activity) ? p.activity.slice(-keep) : p.activity, history: Array.isArray(p.history) ? p.history.slice(0, 10) : p.history, runs: Array.isArray(p.runs) ? p.runs.slice(-(level === 1 ? 50 : 15)) : p.runs };
    if (level === 2 && p.closed) t.closed = Object.fromEntries(Object.entries(p.closed).map(([k, c]: [string, any]) => [k, c?.graded ? { ...c, graded: { ...c.graded, steps: (c.graded.steps ?? []).map((s: any) => ({ id: s.id, title: s.title, ok: s.ok, given: s.given, answer: s.answer })) } } : c]));
    const s = JSON.stringify(t); if (s.length < (store.getItem(PRACTICE) ?? "").length) { store.setItem(PRACTICE, s); done.push(`trimmed ${PRACTICE}`); }
  }
  const a = parse(store.getItem("soc-actions"));
  if (Array.isArray(a) && a.length > 300) { store.setItem("soc-actions", JSON.stringify(a.slice(-300))); done.push("trimmed soc-actions"); }
  return { freed: before - usage(store).total, done };
}

/* ---------- backups ---------- */
export function checksum(entries: [string, string][]) {
  let h = 2166136261; for (const [k, v] of [...entries].sort((x, y) => (x[0] < y[0] ? -1 : 1))) for (const c of k + "\u0000" + v + "\u0001") { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  return h.toString(16).padStart(8, "0");
}
export interface Backup { format: typeof BACKUP_FORMAT; v: 1; created: string; site: string; schema: string | null; keys: Record<string, string>; sum: string }
export function makeBackup(store: KV, now = new Date(), site = "cyber-defense-academy-framework"): Backup {
  const keys: Record<string, string> = {}; for (const k of keysOf(store)) if (isKnownKey(k) && !k.startsWith("soc-corrupt:")) keys[k] = store.getItem(k) ?? "";
  return { format: BACKUP_FORMAT, v: 1, created: now.toISOString(), site, schema: store.getItem("soc-schema"), keys, sum: checksum(Object.entries(keys)) };
}
/** validates a backup file: format, checksum, platform keys only (a file cannot plant arbitrary keys) */
export function parseBackup(text: string): Backup | string {
  let x: any; try { x = JSON.parse(text); } catch { return "The file is not valid JSON."; }
  if (!x || x.format !== BACKUP_FORMAT || typeof x.keys !== "object" || !x.keys) {
    /* the Study Center's older export: a flat { key: value } object of soc-* keys */
    if (x && typeof x === "object" && !Array.isArray(x) && Object.keys(x).length && Object.keys(x).every(k => isKnownKey(k) && typeof x[k] === "string")) return { format: BACKUP_FORMAT, v: 1, created: "", site: "", schema: x["soc-schema"] ?? null, keys: x, sum: checksum(Object.entries(x)) };
    return "This is not a backup from this site.";
  }
  const bad = Object.keys(x.keys).filter(k => !isKnownKey(k) || typeof x.keys[k] !== "string");
  if (bad.length) return `The backup contains keys this site does not use (${bad.slice(0, 3).join(", ")}).`;
  if (checksum(Object.entries(x.keys)) !== x.sum) return "The backup was changed or damaged (checksum mismatch).";
  return x as Backup;
}
/** SentinelDesk progress from two devices: union of cases (newest closure wins), answers, containment and blocks */
export function mergePractice(a: any, b: any) {
  if (!a) return b; if (!b) return a;
  const closed = { ...a.closed }; for (const [k, c] of Object.entries(b.closed ?? {}) as [string, any][]) if (!closed[k] || (c.closed ?? 0) > (closed[k].closed ?? 0)) closed[k] = c;
  const uniq = (xs: any[], key: (x: any) => string) => { const m = new Map<string, any>(); for (const x of xs) m.set(key(x), x); return [...m.values()]; };
  return {
    ...a, ...b, closed, owned: { ...a.owned, ...b.owned }, answers: { ...a.answers, ...b.answers }, escalations: { ...a.escalations, ...b.escalations }, asked: { ...a.asked, ...b.asked }, tune: { ...a.tune, ...b.tune }, ir: { ...a.ir, ...b.ir },
    contained: [...new Set([...(a.contained ?? []), ...(b.contained ?? [])])], deleted: [...new Set([...(a.deleted ?? []), ...(b.deleted ?? [])])], seenFo: [...new Set([...(a.seenFo ?? []), ...(b.seenFo ?? [])])],
    blocks: uniq([...(a.blocks ?? []), ...(b.blocks ?? [])], x => x.id ?? `${x.kind}:${x.value}`), activity: [...(a.activity ?? []), ...(b.activity ?? [])].sort((x, y) => x.t - y.t).slice(-600),
    history: [...new Set([...(b.history ?? []), ...(a.history ?? [])])].slice(0, 15), runs: uniq([...(a.runs ?? []), ...(b.runs ?? [])], x => x.id ?? JSON.stringify(x)).slice(-100),
  };
}
export function restore(store: KV, b: Backup, mode: "replace" | "merge") {
  if (mode === "replace") for (const k of keysOf(store)) if (isKnownKey(k) && !k.startsWith("soc-corrupt:")) store.removeItem(k);
  let n = 0;
  for (const [k, v] of Object.entries(b.keys)) {
    if (mode === "merge" && k === PRACTICE) { const m = mergePractice(parse(store.getItem(k)), parse(v)); store.setItem(k, JSON.stringify(m)); }
    else store.setItem(k, v);
    n++;
  }
  return n;
}

/* ---------- corrupt values ---------- */
/** keep a copy of a value that no longer parses, so the next save cannot silently destroy it */
export function quarantine(store: KV, key: string, raw: string, now = Date.now()) {
  try { store.setItem(`soc-corrupt:${key}:${now}`, raw); return true; } catch { return false; }
}
export function readJSON<T>(store: KV, key: string, fallback: T): T {
  const raw = store.getItem(key); if (raw === null || raw === "") return fallback;
  try { return JSON.parse(raw) as T; } catch { quarantine(store, key, raw); return fallback; }
}

/** "Delete all my data": removes every platform key (progress, labs, notes, settings, backups metadata) and nothing
 *  else that may share the origin. Returns the removed keys. */
export function wipeAll(store: KV): string[] {
  const keys = keysOf(store).filter(k => isKnownKey(k) || /^(soc-|cda-|casedesk)/i.test(k));
  for (const k of keys) store.removeItem(k);
  return keys;
}
