/** One company clock: CaseDesk cases move onto the company calendar by whole weeks, with every date inside them. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { shiftText, alignCases, COMPANY_START, COMPANY_END } from "../../src/lib/practice/clock.ts";
import { loadData } from "../../scripts/check-data.ts";
import { buildCaseDesk } from "../../src/lib/practice/casedesk.ts";
const iso = (x?: string) => { const m = (x ?? "").match(/(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d)/); return m ? Date.parse(`${m[1]}T${m[2]}:00Z`) : NaN; };

test("shiftText moves every date format by the same number of days", () => {
  const s = "2026-10-29 08:00 · 10/29/2026 · 29 Oct 2026 · 29 October 2026 · Oct 29, 2026 · Oct 29 08:00:01 sshd · 2026/10/29 · 1793613712";
  const o = shiftText(s, 196, 2026);
  assert.equal(o, "2027-05-13 08:00 · 5/13/2027 · 13 May 2027 · 13 May 2027 · May 13, 2027 · May 13 08:00:01 sshd · 2027/05/13 · " + (1793613712 + 196 * 86400));
  assert.equal(shiftText("no dates, WS-HR-02, port 4444, hash a1b2c3", 196), "no dates, WS-HR-02, port 4444, hash a1b2c3");
  assert.equal(shiftText("Oct  6 08:00 x", 7, 2026), "Oct 13 08:00 x");
});

test("every CaseDesk alert sits on the company calendar and keeps its weekday", () => {
  const d: any = loadData();
  const raw = d["cases/_order.json"].files.flatMap((o: any) => d[`cases/${o.file}.json`]);
  const cd = buildCaseDesk(raw);
  for (const a of cd.alerts) { const t = Date.parse(a.t); assert.ok(t >= COMPANY_START - 7 * 864e5 && t <= COMPANY_END + 7 * 864e5, `${a.k} ${a.t}`); }
  const byId = new Map(raw.map((c: any) => [c.id, c]));
  for (const a of cd.alerts.slice(0, 80)) {
    const orig = (byId.get((a as any).cd) as any).alert.find((x: any) => x[0] === "TIME")?.[1];
    if (!isNaN(iso(orig))) assert.equal(new Date(Date.parse(a.t)).getUTCDay(), new Date(iso(orig)).getUTCDay(), a.k);
  }
  /* the raw evidence moved with the alert: lines dated on the original alert day now carry the new alert day */
  let checked = 0;
  for (const a of cd.alerts) {
    const o = iso((byId.get((a as any).cd) as any).alert.find((x: any) => x[0] === "TIME")?.[1]); if (isNaN(o)) continue;
    const od = new Date(o).toISOString().slice(0, 10), nd = a.t.slice(0, 10); if (od === nd) continue;
    const lines = cd.logs.filter((l: any) => l.case === (a as any).cd && l._raw).map((l: any) => l._raw as string);
    if (!lines.length) continue;
    assert.ok(!lines.some(l => l.includes(od)), `${a.k}: a line still says ${od}`); if (lines.some(l => l.includes(nd))) checked++;
  }
  assert.ok(checked > 50, `${checked} cases carry the new date in their evidence`);
  /* order kept */
  const ts = cd.alerts.map(a => Date.parse(a.t)); const orig = raw.map((c: any) => iso(c.alert.find((x: any) => x[0] === "TIME")?.[1]));
  let inv = 0; for (let i = 0; i < 200; i++) for (let j = i + 1; j < 200; j++) if (!isNaN(orig[i]) && !isNaN(orig[j]) && orig[i] < orig[j] - 14 * 864e5 && ts[i] > ts[j]) inv++;
  assert.equal(inv, 0);
});

test("alignCases leaves already-aligned data alone", () => {
  const c = [{ t: COMPANY_START + 864e5, s: "2027-04-13" }];
  assert.strictEqual(alignCases(c, x => x.t), c);
});
