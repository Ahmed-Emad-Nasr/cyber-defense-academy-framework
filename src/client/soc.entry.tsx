/** @jsxImportSource preact */
import { render } from "preact";
import { Dashboards, Edr, Identity, Network, Email, Itsm, Soar } from "../islands/Soc.tsx";
const w = window as any, root: string = w.CDA_ROOT ?? "../";
const VIEWS: Record<string, any> = { dashboards: Dashboards, edr: Edr, identity: Identity, network: Network, email: Email, itsm: Itsm, soar: Soar };
const el = document.getElementById("soc-console");
if (el) {
  const V = VIEWS[el.dataset.view ?? ""];
  const go = () => { el.textContent = ""; render(<V soc={w.CDA_SOC} root={root} />, el); };
  if (w.CDA_SOC) go(); else { const s = document.createElement("script"); s.src = root + "assets/data/soc.js"; s.onload = go; s.onerror = () => (el.textContent = "Could not load assets/data/soc.js"); document.head.appendChild(s); }
}
