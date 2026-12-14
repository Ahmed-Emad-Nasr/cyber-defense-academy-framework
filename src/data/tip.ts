/** Build-time TIP access for Astro pages (cached). */
import { load } from "./load.ts";
import { buildTip, type TipIndicator } from "../lib/ti/model.ts";
import { feedQuality } from "../lib/ti/feeds.ts";
let cache: ReturnType<typeof make> | null = null;
function make() {
  const { data } = load();
  const F = data["ti/feeds.json"], O = data["ti/objects.json"];
  const list = buildTip({ observed: data["ti/indicators.json"].indicators, intel: data["ti/intel.json"].indicators, feeds: F.feeds, allowlist: F.allowlist, asOf: O.asOf });
  const byKey = new Map<string, TipIndicator>(list.map(i => [`${i.type}|${i.value.toLowerCase()}`, i]));
  const quality = F.feeds.map((f: any) => ({ f, q: feedQuality(f, F.entries, byKey, F.allowlist, Date.parse(O.asOf)) }));
  const att = { ...data["attack/attack.json"].mobile.techniques, ...data["attack/attack.json"].enterprise.techniques };
  return { list, byKey, quality, O, F, E: data["ti/enrichment.json"], attackName: (t: string) => att[t]?.name ?? t };
}
export const tip = () => (cache ??= make());
