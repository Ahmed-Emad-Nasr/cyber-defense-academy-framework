/** Detection pages: table filters, the precision/recall spoiler toggle and the catalogue ADS dialog (data loaded on demand). */
const root: string = (window as any).CDA_ROOT ?? "";
for (const box of Array.from(document.querySelectorAll<HTMLElement>("[data-filter]"))) {
  const name = box.dataset.filter!;
  const table = document.getElementById(`${name}-table`);
  if (!table) continue;
  const rows = Array.from(table.querySelectorAll<HTMLTableRowElement>("tr[data-row]"));
  const count = box.querySelector<HTMLElement>(`[data-count]`);
  const ctl = Array.from(box.querySelectorAll<HTMLInputElement | HTMLSelectElement>("[data-f]"));
  const apply = () => {
    let n = 0;
    for (const r of rows) {
      const ok = ctl.every(c => { const v = c.value.trim().toLowerCase(), k = c.dataset.f!; if (!v) return true; const d = (r.dataset[k] ?? "").toLowerCase(); return k === "q" ? v.split(/\s+/).every(w => d.includes(w)) : k === "tactic" ? d.split(" ").includes(v) : d === v; });
      r.hidden = !ok; if (ok) n++;
    }
    if (count) count.textContent = `${n} of ${rows.length}`;
  };
  for (const c of ctl) c.addEventListener("input", apply);
  const sp = box.querySelector<HTMLInputElement>("[data-spoiler]");
  sp?.addEventListener("change", () => table.classList.toggle("show-sp", sp.checked));
  apply();
}

let cat: Promise<Record<string, [string, Record<string, string>]>> | null = null;
const loadCatalog = () => cat ??= new Promise((ok, fail) => {
  const w = window as any; if (w.CDA_DET_CATALOG) return ok(w.CDA_DET_CATALOG);
  const s = document.createElement("script"); s.src = root + "assets/data/detection-catalog.js";
  s.onload = () => ok(w.CDA_DET_CATALOG); s.onerror = () => fail(new Error("catalogue data not found")); document.head.appendChild(s);
});
const TITLES: Record<string, string> = { goal: "Goal", categorization: "Categorization", strategy: "Strategy abstract", technical: "Technical context", blindspots: "Blind spots and assumptions", falsepositives: "False positives", validation: "Validation", priority: "Priority", response: "Response", resources: "Additional resources" };
document.addEventListener("click", async e => {
  const b = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-ads]");
  const dlg = document.getElementById("ads-dlg") as HTMLDialogElement | null, body = document.getElementById("ads-body");
  if (!b || !dlg || !body) return;
  body.textContent = "Loading…"; dlg.showModal();
  try {
    const [title, ads] = (await loadCatalog())[b.dataset.ads!];
    body.textContent = "";
    const h = document.createElement("h2"); h.textContent = title; body.appendChild(h);
    const dl = document.createElement("dl"); dl.className = "ads";
    for (const k of Object.keys(TITLES)) if (ads[k]) { const dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = TITLES[k]; dd.textContent = ads[k]; dl.append(dt, dd); }
    body.appendChild(dl);
  } catch (err) { body.textContent = (err as Error).message; }
});
