/** @jsxImportSource preact */
import { hydrate } from "preact";
import { EntitySearch, type Row } from "../islands/EntitySearch.tsx";
const el = document.getElementById("entity-search"), data = document.getElementById("entity-search-data");
if (el && data) { const d = JSON.parse(data.textContent || "{}"); hydrate(<EntitySearch rows={d.rows as Row[]} types={d.types} />, el); }
