/** @jsxImportSource preact */
import { render } from "preact";
import { QBankApp } from "../islands/QBank.tsx";
const w = window as any, root: string = w.CDA_ROOT ?? "", el = document.getElementById("qbank-app");
const go = () => { if (el) { el.textContent = ""; render(<QBankApp B={w.CDA_QBANK} />, el); } };
if (w.CDA_QBANK) go(); else { const s = document.createElement("script"); s.src = root + "assets/data/qbank.js"; s.onload = go; s.onerror = () => { if (el) el.textContent = "Could not load assets/data/qbank.js"; }; document.head.appendChild(s); }
