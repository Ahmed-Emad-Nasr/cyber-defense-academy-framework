/**
 * Site-wide "Find a page" (Dec 15): Ctrl+K (or "/") on any page opens a search over the main destinations and every
 * real route (assets/data/site-index.js, loaded on first use). Keyboard: ↑ ↓ Enter, Esc closes. Works on file://.
 * SentinelDesk and the classic CaseDesk have their own Ctrl+K and do not load this script.
 */
const w = window as any;
const me = document.currentScript as HTMLScriptElement | null;
const ROOT = me ? (me.getAttribute("src") || "").replace(/assets\/islands\/find-page\.js.*$/, "") : "";
let dlg: HTMLDialogElement | null = null, items: { t: string; h: string; g: string }[] | null = null;
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
const st = document.createElement("style");
st.textContent = `.cda-find{width:min(620px,94vw);max-height:80vh;padding:0;border:1px solid #35425F;border-radius:12px;background:#1C2538;color:#F9F9FB;font:15px/1.45 Inter,system-ui,sans-serif}.cda-find::backdrop{background:rgba(5,8,15,.7)}.cda-find input{width:100%;box-sizing:border-box;border:0;border-bottom:1px solid #35425F;background:#151C2B;color:inherit;padding:14px 16px;font:inherit;font-size:16px}.cda-find ul{list-style:none;margin:0;padding:6px;max-height:56vh;overflow:auto}.cda-find li{padding:8px 12px;border-radius:8px;cursor:pointer;display:flex;justify-content:space-between;gap:12px}.cda-find li small{color:#B8BEC9;white-space:nowrap}.cda-find li[aria-selected=true]{background:#2B3650;outline:1px solid #A3EA2A}.cda-find-hint{margin:0;padding:8px 16px;color:#B8BEC9;font-size:12.5px;border-top:1px solid #2B3650}`;
document.head.appendChild(st);
function load(): Promise<void> {
  if (items) return Promise.resolve();
  return new Promise(res => { if (w.CDA_SITE) { items = w.CDA_SITE; return res(); } const s = document.createElement("script"); s.src = ROOT + "assets/data/site-index.js"; s.onload = () => { items = w.CDA_SITE || []; res(); }; s.onerror = () => { items = []; res(); }; document.head.appendChild(s); });
}
function open() {
  if (!dlg) {
    dlg = document.createElement("dialog"); dlg.className = "cda-find"; dlg.setAttribute("aria-label", "Find a page");
    dlg.innerHTML = `<input type="search" role="combobox" aria-expanded="true" aria-controls="cda-find-list" aria-autocomplete="list" placeholder="Search pages, commands, words, cases…" aria-label="Find a page"><ul id="cda-find-list" role="listbox" aria-label="Results"></ul><p class="cda-find-hint">↑ ↓ to move · Enter to open · Esc to close</p>`;
document.body.appendChild(dlg);
    const input = dlg.querySelector("input")!, list = dlg.querySelector("ul")!; let sel = 0, shown: typeof items = [];
    const draw = () => {
      const q = input.value.trim().toLowerCase(), words = q.split(/\s+/).filter(Boolean);
      shown = (items || []).filter(x => words.every(wd => (x.t + " " + x.g + " " + x.h).toLowerCase().includes(wd)))
        .map((x, i) => { const t = x.t.toLowerCase(); return { x, k: (q && (t === q || t.startsWith(q + ":")) ? 0 : q && t.startsWith(q) ? 1 : q && t.split(/[^a-z0-9]+/).includes(words[0]) ? 2 : 3) * 1e5 + i }; }).sort((a, b) => a.k - b.k).slice(0, 40).map(o => o.x);
      sel = Math.min(sel, Math.max(0, shown.length - 1));
      list.innerHTML = shown.length ? shown.map((x, i) => `<li role="option" id="cda-f-${i}" aria-selected="${i === sel}" data-h="${esc(x.h)}">${esc(x.t)}<small>${esc(x.g)}</small></li>`).join("") : `<li role="option" aria-disabled="true">${items ? "No page matches." : "Loading…"}</li>`;
      input.setAttribute("aria-activedescendant", shown.length ? "cda-f-" + sel : "");
      list.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
    };
    const go = (h: string) => { location.href = ROOT + h; dlg!.close(); };
    input.addEventListener("input", () => { sel = 0; draw(); });
    input.addEventListener("keydown", e => { if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(shown!.length - 1, sel + 1); draw(); } else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); } else if (e.key === "Enter" && shown![sel]) { e.preventDefault(); go(shown![sel].h); } });
    list.addEventListener("click", e => { const li = (e.target as HTMLElement).closest("li[data-h]") as HTMLElement | null; if (li) go(li.dataset.h!); });
    (dlg as any)._draw = draw;
  }
  try { dlg.showModal(); } catch { dlg.setAttribute("open", ""); }
  const input = dlg.querySelector("input")!; input.value = ""; input.focus();
  (dlg as any)._draw(); load().then(() => (dlg as any)._draw());
}
addEventListener("keydown", e => {
  const t = e.target as HTMLElement | null; const typing = !!t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); open(); }
  else if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); open(); }
});
w.CDA_FIND = open;
export {};
