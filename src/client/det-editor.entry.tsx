/** @jsxImportSource preact */
import { render } from "preact";
import * as jsyaml from "js-yaml";
import { DetEditor } from "../islands/DetEditor.tsx";
(globalThis as any).jsyaml = jsyaml; // the query engine's Sigma parser and sigmaText() use the global
const el = document.getElementById("det-editor"), w = window as any;
if (el && w.CDA_DET_RULES) { el.textContent = ""; render(<DetEditor yaml={jsyaml as any} data={w.CDA_DET_RULES} root={w.CDA_ROOT ?? "../"} />, el); }
