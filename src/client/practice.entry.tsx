/** @jsxImportSource preact */
import { render } from "preact";
import { PracticeApp } from "../islands/Practice.tsx";
const w = window as any, root: string = w.CDA_ROOT ?? "";
const el = document.getElementById("practice-app");
const need = ["practice.js", "soc.js"].filter(f => !(f === "practice.js" ? w.CDA_PRACTICE : w.CDA_SOC));
const start = () => { if (!el) return; el.textContent = ""; render(<PracticeApp P={w.CDA_PRACTICE} soc={w.CDA_SOC} />, el); };
let left = need.length;
if (!left) start();
for (const f of need) { const s = document.createElement("script"); s.src = root + "assets/data/" + f; s.onload = () => { if (--left === 0) start(); }; s.onerror = () => { if (el) el.textContent = "Could not load assets/data/" + f; }; document.head.appendChild(s); }
