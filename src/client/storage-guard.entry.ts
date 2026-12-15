/**
 * Loaded first on every page (injected by scripts/build.ts). Makes localStorage safe on a static site:
 *  - if storage is blocked (private mode, disabled cookies, some file:// setups) an in-memory store takes over
 *    so pages keep working, and the learner is told progress will not be kept;
 *  - a write that hits the quota triggers a safe prune (histories, caches; never progress) and is retried;
 *    if it still fails the value is kept in memory for this tab and the learner is asked to download a backup;
 *  - asks the browser to keep the site's storage persistent (protects progress from automatic eviction);
 *  - window.CDA_STORAGE exposes usage(), backup(), restore(), prune() for the "My data & backup" page.
 */
import { usage, prune, makeBackup, parseBackup, restore, readJSON } from "../lib/storage/guard.ts";
import { isKnownKey, type KV } from "../lib/storage/index.ts";

const w = window as any;
if (!w.CDA_STORAGE) {
  const overlay = new Map<string, string>();
  let mode: "local" | "memory" = "local";
  let ls: Storage | null = null;
  try { ls = w.localStorage; const t = "__cda_probe__"; ls!.setItem(t, "1"); ls!.removeItem(t); } catch { ls = null; }
  const notice = (msg: string, action?: [string, () => void]) => {
    const show = () => {
      if (document.getElementById("cda-storage-note")) return;
      const d = document.createElement("div"); d.id = "cda-storage-note"; d.setAttribute("role", "status");
      d.style.cssText = "position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:99999;max-width:min(560px,92vw);background:#1c1405;color:#fde68a;border:1px solid #a16207;border-radius:12px;padding:12px 16px;font:14px/1.5 Inter,system-ui,sans-serif;box-shadow:0 10px 30px #0009;display:flex;gap:12px;align-items:center;flex-wrap:wrap";
      d.innerHTML = `<span style="flex:1 1 260px"></span>`; (d.firstChild as HTMLElement).textContent = msg;
      if (action) { const b = document.createElement("button"); b.textContent = action[0]; b.style.cssText = "background:#a16207;color:#fff;border:0;border-radius:8px;padding:6px 12px;font:600 13px Inter,sans-serif;cursor:pointer"; b.onclick = action[1]; d.appendChild(b); }
      const x = document.createElement("button"); x.textContent = "✕"; x.setAttribute("aria-label", "Dismiss"); x.style.cssText = "background:none;border:0;color:#fde68a;font-size:16px;cursor:pointer"; x.onclick = () => d.remove(); d.appendChild(x);
      document.body.appendChild(d);
    };
    if (document.body) show(); else document.addEventListener("DOMContentLoaded", show);
  };
  const download = () => { try { const b = makeBackup(kv()); const u = URL.createObjectURL(new Blob([JSON.stringify(b)], { type: "application/json" })); const a = document.createElement("a"); a.href = u; a.download = `cda-backup-${b.created.slice(0, 10)}.json`; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); markBackup(); } catch { /* ignore */ } };
  if (!ls) {
    mode = "memory";
    const mem: Storage = { get length() { return overlay.size; }, key: (i: number) => [...overlay.keys()][i] ?? null, getItem: (k: string) => overlay.get(k) ?? null, setItem: (k: string, v: string) => { overlay.set(k, String(v)); }, removeItem: (k: string) => { overlay.delete(k); }, clear: () => overlay.clear() } as Storage;
    try { Object.defineProperty(w, "localStorage", { value: mem, configurable: true }); } catch { /* read-only: pages already guard their own access */ }
    notice("This browser is not allowing the site to save data (private window or blocked storage). Everything works, but your progress will be lost when you close the tab.");
  } else {
    /* quota safety: prune and retry; last resort keeps the value in memory for this tab */
    const proto = Object.getPrototypeOf(ls) as Storage; const set = proto.setItem, get = proto.getItem, rem = proto.removeItem;
    let warned = false;
    proto.setItem = function (this: Storage, k: string, v: string) {
      try { set.call(this, k, v); overlay.delete(k); }
      catch (e: any) {
        /* only the site's own keys are rescued; anything else gets the normal error */
        if (this !== ls || !isKnownKey(k) || !/quota/i.test(String(e?.name) + String(e?.message))) throw e;
        try { prune(raw(), 1); set.call(this, k, v); overlay.delete(k); return; } catch { /* still full */ }
        try { prune(raw(), 2); set.call(this, k, v); overlay.delete(k); return; } catch { /* still full */ }
        overlay.set(k, String(v));
        if (!warned) { warned = true; notice("Browser storage for this site is full. Your latest progress is kept only until you close this tab — download a backup now.", ["Download backup", download]); }
      }
    };
    proto.getItem = function (this: Storage, k: string) { return this === ls && overlay.has(k) ? overlay.get(k)! : get.call(this, k); };
    proto.removeItem = function (this: Storage, k: string) { if (this === ls) overlay.delete(k); return rem.call(this, k); };
    var raw = (): KV => ({ get length() { return ls!.length; }, key: (i: number) => ls!.key(i), getItem: (k: string) => get.call(ls, k), setItem: (k: string, v: string) => set.call(ls, k, v), removeItem: (k: string) => rem.call(ls, k) });
  }
  const kv = (): KV => w.localStorage as KV;
  const markBackup = () => { try { w.localStorage.setItem("soc-backup-meta", JSON.stringify({ last: Date.now() })); } catch { /* ignore */ } };
  let persisted: boolean | null = null;
  try { navigator.storage?.persisted?.().then(p => { persisted = p; if (!p && mode === "local") navigator.storage.persist?.().then(x => { persisted = x; }).catch(() => {}); }).catch(() => {}); } catch { /* not supported */ }
  w.CDA_STORAGE = {
    get mode() { return mode; }, get persisted() { return persisted; }, get memoryKeys() { return [...overlay.keys()]; },
    usage: () => usage(kv()), prune: (level: 1 | 2 = 1) => prune(kv(), level), backup: () => makeBackup(kv()), download,
    restore: (text: string, m: "replace" | "merge") => { const b = parseBackup(text); if (typeof b === "string") return b; const n = restore(kv(), b, m); markBackup(); return n; },
    readJSON: <T>(key: string, fallback: T) => readJSON(kv(), key, fallback),
    lastBackup: () => readJSON<{ last?: number }>(kv(), "soc-backup-meta", {}).last ?? null,
  };
}
