/** Entity pages: per-entity notes in localStorage (key soc-entity-notes) and the company clock badge. */
const KEY = "soc-entity-notes";
for (const ta of Array.from(document.querySelectorAll<HTMLTextAreaElement>("textarea.notes"))) {
  const id = ta.dataset.entity!;
  let all: Record<string, string> = {};
  try { all = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch { /* storage disabled */ }
  ta.value = all[id] ?? "";
  let t: number | undefined;
  ta.addEventListener("input", () => {
    clearTimeout(t);
    t = window.setTimeout(() => { try { const cur = JSON.parse(localStorage.getItem(KEY) || "{}"); if (ta.value) cur[id] = ta.value; else delete cur[id]; localStorage.setItem(KEY, JSON.stringify(cur)); } catch { /* ignore */ } }, 300);
  });
}
