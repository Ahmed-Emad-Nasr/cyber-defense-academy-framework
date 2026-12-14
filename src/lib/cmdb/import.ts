/**
 * CMDB import (CSV or JSON, as exported by the inventory table): validates the records against the current CMDB and
 * returns the changes it would make. Only the CMDB attributes are editable; everything else is computed and ignored.
 */
export const EDITABLE = ["owner", "service", "criticality", "classification", "environment", "lifecycle", "tags"] as const;
export const ENUMS: Record<string, string[]> = {
  criticality: ["critical", "high", "medium", "low"], classification: ["Public", "Internal", "Confidential", "Restricted"],
  environment: ["production", "test", "lab", "corporate"], lifecycle: ["planned", "in-service", "maintenance", "retiring", "retired"],
};
export interface ImportResult { changes: { id: string; field: string; from: string; to: string }[]; unknown: string[]; errors: string[]; ignored: number; rows: number }

export function validateImport(records: Record<string, unknown>[], base: Map<string, Record<string, unknown>>, people: Set<string>, services: Set<string>): ImportResult {
  const r: ImportResult = { changes: [], unknown: [], errors: [], ignored: 0, rows: records.length };
  records.forEach((rec, i) => {
    const id = String(rec.id ?? "").trim();
    if (!id) { r.errors.push(`row ${i + 1}: no id`); return; }
    const cur = base.get(id);
    if (!cur) { r.unknown.push(id); return; }
    for (const [k, v] of Object.entries(rec)) {
      if (k === "id") continue;
      const val = Array.isArray(v) ? v.join(";") : String(v ?? "").trim();
      const now = Array.isArray(cur[k]) ? (cur[k] as unknown[]).join(";") : String(cur[k] ?? "");
      if (!(EDITABLE as readonly string[]).includes(k)) { if (k in cur && val !== now && val !== "") r.ignored++; continue; }
      if (val === now || val === "") continue;
      if (ENUMS[k] && !ENUMS[k].includes(val)) { r.errors.push(`${id}: ${k} '${val}' is not one of ${ENUMS[k].join(", ")}`); continue; }
      if (k === "owner" && !people.has(val)) { r.errors.push(`${id}: owner '${val}' is not a person id`); continue; }
      if (k === "service" && !services.has(val)) { r.errors.push(`${id}: service '${val}' is not a service id`); continue; }
      if (k === "tags" && !val.split(";").every(t => /^[a-z0-9][a-z0-9-]*$/.test(t.trim()))) { r.errors.push(`${id}: tags must be lower-case words separated by ';'`); continue; }
      r.changes.push({ id, field: k, from: now, to: val });
    }
  });
  return r;
}
