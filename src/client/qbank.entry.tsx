/** @jsxImportSource preact */
import { render } from "preact";
import { QBankApp } from "../islands/QBank.tsx";
import { unpackBank, addWhy } from "../lib/qbank/pack.ts";
const w = window as any, root: string = w.CDA_ROOT ?? "", el = document.getElementById("qbank-app");
const load = (f: string, ok: () => void, bad?: () => void) => { const s = document.createElement("script"); s.src = root + "assets/data/" + f; s.onload = ok; s.onerror = () => bad?.(); document.head.appendChild(s); };
load("qbank.js", () => {
  if (!el) return;
  const B = { bank: unpackBank(w.CDA_QBANK), domains: w.CDA_QBANK.domains };
  el.textContent = ""; render(<QBankApp B={B} />, el);
  /* explanations and model answers: second file, in the background; a new object makes the app draw again */
  load("qbank-why.js", () => { addWhy(B.bank, w.CDA_QBANK_WHY); delete w.CDA_QBANK_WHY; render(<QBankApp B={{ ...B }} />, el); });
}, () => { if (el) el.textContent = "Could not load assets/data/qbank.js"; });
