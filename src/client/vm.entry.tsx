/** @jsxImportSource preact */
import { render } from "preact";
import { WindowsVm, LinuxVm, Labs } from "../islands/Vm.tsx";
const w = window as any, root: string = w.CDA_ROOT ?? "../";
const el = document.getElementById("vm");
const load = (src: string, key: string) => new Promise<any>((ok, fail) => { if (w[key]) return ok(w[key]); const s = document.createElement("script"); s.src = root + src; s.onload = () => ok(w[key]); s.onerror = () => fail(new Error("could not load " + src)); document.head.appendChild(s); });
if (el) {
  const v = el.dataset.view;
  (v === "labs" ? load("assets/data/labs.js", "CDA_LABS").then(L => () => <Labs labs={L.labs} legacy={L.dfir} />) : load("assets/data/soc.js", "CDA_SOC").then(S => () => (v === "linux" ? <LinuxVm soc={S} root={root} /> : <WindowsVm soc={S} root={root} />)))
    .then(C => { el.textContent = ""; render(<C />, el); }).catch(e => (el.textContent = e.message));
}
