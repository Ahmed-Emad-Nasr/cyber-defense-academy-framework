/**
 * Feed quality and simulated ingestion (Phase 6). Quality is measured against the TIP's consolidated verdicts and the
 * allow-list, never hard-coded: accuracy, false-positive rate, freshness, uniqueness and timeliness.
 */
import { classify } from "./classify.ts";
import { allowMatch, type AllowEntry, type Feed, type TipIndicator } from "./model.ts";

export interface FeedEntry { feed: string; value: string; type: string; claim: string; reported: string; batch: number }
export interface FeedQuality { feed: string; entries: number; accuracy: number; fpRate: number; freshness: number; uniqueness: number; timeliness: number | null; score: number; notes: string[] }

export function feedQuality(feed: Feed, entries: FeedEntry[], tip: Map<string, TipIndicator>, allow: AllowEntry[], asOf: number): FeedQuality {
  const mine = entries.filter(e => e.feed === feed.id);
  const others = new Map<string, Set<string>>();
  for (const e of entries) { const k = `${e.type}|${e.value.toLowerCase()}`; (others.get(k) ?? others.set(k, new Set()).get(k)!).add(e.feed); }
  let judged = 0, right = 0, fp = 0, fresh = 0, unique = 0; const leads: number[] = [];
  for (const e of mine) {
    const k = `${e.type}|${e.value.toLowerCase()}`, t = tip.get(k);
    if (allowMatch(e.value, allow) && e.claim === "malicious") fp++;
    if (t && t.verdict !== "unknown" && t.verdict !== "reference") { judged++; if (t.verdict === e.claim || (e.claim === "suspicious" && t.verdict === "malicious")) right++; }
    if (t && t.status === "active") fresh++;
    if ((others.get(k)?.size ?? 0) === 1) unique++;
    if (t?.sightings?.length) leads.push((Date.parse(t.firstSeen) - Date.parse(e.reported)) / 864e5);
  }
  const n = mine.length || 1;
  const accuracy = judged ? right / judged : 1, fpRate = fp / n, freshness = fresh / n, uniqueness = unique / n;
  const timeliness = leads.length ? leads.sort((a, b) => a - b)[Math.floor(leads.length / 2)] : null;
  const score = Math.round(100 * (0.45 * accuracy + 0.2 * (1 - Math.min(1, fpRate * 20)) + 0.2 * freshness + 0.15 * uniqueness));
  const notes: string[] = [];
  if (fpRate > 0.005) notes.push(`${fp} allow-listed value(s) reported as malicious`);
  if (freshness < 0.5) notes.push(`${Math.round(100 * (1 - freshness))}% of its entries are expired or revoked`);
  if (uniqueness < 0.1) notes.push("almost everything it reports is also in other feeds");
  if (timeliness !== null && timeliness > 0) notes.push(`reports a median ${timeliness.toFixed(1)} days before the first sighting`);
  return { feed: feed.id, entries: mine.length, accuracy, fpRate, freshness, uniqueness, timeliness, score, notes };
}

export type IngestOutcome = "new" | "duplicate" | "updated" | "rejected-allowlist" | "rejected-invalid" | "rejected-expired";
export interface IngestState { batch: number; seen: Record<string, { feeds: string[]; claim: string }> }
export interface IngestResult { batch: number; counts: Record<IngestOutcome, number>; rows: { entry: FeedEntry; outcome: IngestOutcome }[] }

/** the entry arrives after the indicator stopped being valid (past its expiry, or revoked) */
const stale = (t: TipIndicator | undefined, at: string) => !!t && (Date.parse(t.validUntil) < Date.parse(at) || (!!t.revoked && t.revoked.at <= at));

/** replay one weekly batch: dedupe on type+value, merge feeds, reject allow-listed, invalid and expired entries */
export function ingestBatch(state: IngestState, entries: FeedEntry[], allow: AllowEntry[], tip: Map<string, TipIndicator>): { state: IngestState; result: IngestResult } {
  const b = state.batch, seen = { ...state.seen };
  const counts = { new: 0, duplicate: 0, updated: 0, "rejected-allowlist": 0, "rejected-invalid": 0, "rejected-expired": 0 } as Record<IngestOutcome, number>;
  const rows: IngestResult["rows"] = [];
  for (const e of entries.filter(x => x.batch === b)) {
    const k = `${e.type}|${e.value.toLowerCase()}`;
    let outcome: IngestOutcome;
    if (!classify(e.value, e.type)) outcome = "rejected-invalid";
    else if (allowMatch(e.value, allow) && e.claim === "malicious") outcome = "rejected-allowlist";
    else if (stale(tip.get(k), e.reported)) outcome = "rejected-expired";
    else if (!seen[k]) { seen[k] = { feeds: [e.feed], claim: e.claim }; outcome = "new"; }
    else if (seen[k].feeds.includes(e.feed)) outcome = "duplicate";
    else { seen[k] = { feeds: [...seen[k].feeds, e.feed], claim: seen[k].claim === "malicious" ? "malicious" : e.claim }; outcome = "updated"; }
    counts[outcome]++; rows.push({ entry: e, outcome });
  }
  return { state: { batch: b + 1, seen }, result: { batch: b, counts, rows } };
}
