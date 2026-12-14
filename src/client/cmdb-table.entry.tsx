/** @jsxImportSource preact */
import { hydrate } from "preact";
import { CmdbTable, type CRow } from "../islands/CmdbTable.tsx";
const el = document.getElementById("cmdb-table"), data = document.getElementById("cmdb-table-data");
if (el && data) { const d = JSON.parse(data.textContent || "{}"); hydrate(<CmdbTable rows={d.rows as CRow[]} people={d.people} services={d.services} />, el); }
