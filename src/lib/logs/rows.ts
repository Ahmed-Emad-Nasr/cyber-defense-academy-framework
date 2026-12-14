/**
 * Log-row access shared by the build, the checker and the CMDB: the simulator scenarios keep plain rows,
 * the query-lab estate keeps dictionary-encoded rows (a number in a column with `dicts[col]` is an index).
 */
export interface LogTable { index?: string; sourcetype?: string; cols: string[]; rows: unknown[][]; dicts?: Record<string, unknown[]> }
export interface RowRef { origin: string; table: string; i: number; row: Record<string, unknown> }

export function decodeRow(t: LogTable, raw: unknown[]): Record<string, unknown> {
  const row: Record<string, unknown> = {};
  t.cols.forEach((c, i) => {
    let v = raw[i];
    const d = t.dicts?.[c];
    if (d && typeof v === "number") v = d[v];
    row[c] = v;
  });
  return row;
}

/** every row of every scenario estate plus the query-lab estate, decoded */
export function* allRows(scenarios: { id: string; estate: { tables: Record<string, LogTable> } }[], labEstate?: { tables: Record<string, LogTable> }): Generator<RowRef> {
  for (const s of scenarios) for (const [table, t] of Object.entries(s.estate.tables)) for (let i = 0; i < t.rows.length; i++) yield { origin: s.id, table, i, row: decodeRow(t, t.rows[i]) };
  if (labEstate) for (const [table, t] of Object.entries(labEstate.tables)) for (let i = 0; i < t.rows.length; i++) yield { origin: "LAB", table, i, row: decodeRow(t, t.rows[i]) };
}

/** a value that names nothing (empty, null, a dash, "None") */
export const isBlank = (v: unknown) => v === null || v === undefined || v === "" || v === "-" || v === "None" || v === "N/A";
