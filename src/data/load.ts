/** Build-time data access for Astro pages: reads data/ once and builds the entity registry. */
import fs from "node:fs";
import path from "node:path";
import { buildRegistry, neighbours, entityPath, TYPE_INFO, type Registry, type Entity, type EType } from "../lib/entities/registry.ts";

let cache: { data: Record<string, any>; reg: Registry } | null = null;
export function load() {
  if (cache) return cache;
  const DATA = path.join(process.cwd(), "data");
  const data: Record<string, any> = {};
  const walk = (d: string, base = "") => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const rel = base ? `${base}/${e.name}` : e.name; if (e.isDirectory()) walk(path.join(d, e.name), rel); else if (e.name.endsWith(".json")) data[rel] = JSON.parse(fs.readFileSync(path.join(d, e.name), "utf8")); } };
  walk(DATA);
  cache = { data, reg: buildRegistry(data) };
  return cache;
}

/** the time a record happened, as ISO string (alerts: scenario start + offset; cases: the TIME field) */
export function recordTime(e: Entity): string | null {
  const { data } = load();
  if (e.type === "alert") {
    const s = data["sim/scenarios.json"].find((x: any) => x.id === e.data.scenario);
    const t = Date.parse(s?.start ?? s?.estate?.start ?? "");
    return Number.isFinite(t) ? new Date(t + (e.data.at ?? 0) * 1000).toISOString() : null;
  }
  if (e.type === "case") {
    for (const o of data["cases/_order.json"].files) {
      const c = data[`cases/${o.file}.json`].find((x: any) => x.id === e.data.id);
      if (c) { const tf = c.alert.find((p: any) => /^TIME$/i.test(p[0])); const m = tf && String(tf[1]).match(/\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?/); return m ? m[0].replace(" ", "T") + (m[0].length > 10 ? "Z" : "") : null; }
    }
  }
  return null;
}

export { neighbours, entityPath, TYPE_INFO };
export type { Entity, EType };

let rel: { byRecord: Map<string, string[]>; byEntity: Map<string, string[]> } | null = null;
/** record (alert/case) → referenced entity ids, and entity → records that reference it */
export function relations() {
  if (rel) return rel;
  const { reg } = load();
  const byRecord = new Map<string, string[]>(), byEntity = new Map<string, string[]>();
  for (const x of reg.edges) if (x.rel === "references") {
    const from = reg.entities.get(x.from)!;
    if (from.type !== "alert" && from.type !== "case") continue;
    (byRecord.get(x.from) ?? byRecord.set(x.from, []).get(x.from)!).push(x.to);
    (byEntity.get(x.to) ?? byEntity.set(x.to, []).get(x.to)!).push(x.from);
  }
  rel = { byRecord, byEntity };
  return rel;
}

/** where a record opens in the legacy apps (relative to the site root) */
export function appLink(e: Entity): string | null {
  if (e.type === "case") return `investigations.html#c-${e.data.id}`;
  if (e.type === "alert") return `investigations.html#sim-${e.data.scenario}`;
  if (e.type === "scenario") return `investigations.html#sim-${e.data.id}`;
  return null;
}

import { cmdbModel } from "../lib/cmdb/model.ts";
let cmdbCache: ReturnType<typeof cmdbModel> | null = null;
/** CMDB view model (asset rows with risk, observed log sources, open findings) */
export function cmdb() {
  if (cmdbCache) return cmdbCache;
  const { data, reg } = load();
  cmdbCache = cmdbModel(data, reg);
  return cmdbCache;
}
