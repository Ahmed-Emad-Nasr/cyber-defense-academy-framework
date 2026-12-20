/**
 * Learner-progress storage. Phase 1 keeps every legacy localStorage key and shape unchanged and adds a
 * versioned migration runner, so later phases can change shapes without losing progress.
 * The schema version lives under "soc-schema" (matches the Study Center backup filter "soc-*").
 */

export const SCHEMA_KEY = "soc-schema";
export const CURRENT_SCHEMA = 1;

/** Every key the platform writes. Exact keys, or prefixes ending in "*". */
export const KNOWN_KEYS: readonly string[] = [
  "dqp", "dqp-m*", "soc-student", "soc-xp", "soc-pv", "soc-schema",
  "soc-trainer-v1", "soc-trainer-study-v1", "soc-sim", "soc-lab", "soc-hunt", "soc-dfir", "soc-cards",
  "soc-shift", "soc-review", "soc-soar", "soc-query-history", "soc-siem-history", "soc-sim-query-*",
  "soc-ims-*", "soc-coach-last-score", "soc-rs:*", "soc-clock", "soc-entity-notes", "soc-wb-v1", "grclab-v1", "soc-study", "soc-specialist-v1", "soc-found", "soc-labs-done", "soc-labs-*",
  "soc-cmdb-views", "soc-cmdb-overlay", "soc-det-drafts", "soc-tip", "soc-actions", "soc-vm", "soc-grc", "soc-practice", "soc-qbank", "soc-qbank-custom",
  "cda:offline", "soc-backup-meta", "soc-inv-cols", "soc-corrupt:*", "soc-learn", "soc-nav-fold", "soc-coach",
];

export const isKnownKey = (key: string): boolean =>
  KNOWN_KEYS.some(k => (k.endsWith("*") ? key.startsWith(k.slice(0, -1)) : key === k));

export interface KV { getItem(k: string): string | null; setItem(k: string, v: string): void; removeItem(k: string): void; readonly length: number; key(i: number): string | null }

/** Ordered migrations: index i upgrades schema i+1 → i+2. Phase 1 has none (version 1 = legacy shapes). */
export type Migration = (store: KV) => void;
export const MIGRATIONS: Migration[] = [];

export function currentVersion(store: KV): number {
  const v = Number(store.getItem(SCHEMA_KEY));
  return Number.isInteger(v) && v > 0 ? v : 1;
}

/** Runs pending migrations; never throws (a broken store must not break the page). Returns the final version. */
export function migrate(store: KV | null | undefined, migrations: Migration[] = MIGRATIONS): number {
  if (!store) return CURRENT_SCHEMA;
  try {
    let v = currentVersion(store);
    while (v - 1 < migrations.length) {
      migrations[v - 1](store);
      v++;
      store.setItem(SCHEMA_KEY, String(v));
    }
    if (store.getItem(SCHEMA_KEY) === null) store.setItem(SCHEMA_KEY, String(v));
    return v;
  } catch {
    try { return currentVersion(store); } catch { return CURRENT_SCHEMA; }
  }
}

/** Snapshot of all platform keys (for export / backup). */
export function exportProgress(store: KV): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < store.length; i++) {
    const k = store.key(i);
    if (k && isKnownKey(k)) out[k] = store.getItem(k) ?? "";
  }
  return out;
}

if (typeof window !== "undefined") {
  try { migrate(window.localStorage); } catch { /* storage disabled */ }
}
