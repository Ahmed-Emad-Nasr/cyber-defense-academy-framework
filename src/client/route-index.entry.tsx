/** @jsxImportSource preact */
/** Island bundle (classic IIFE, works on file://): hydrates the server-rendered route index. */
import { hydrate } from "preact";
import { RouteIndex, type RouteRow } from "../islands/RouteIndex.tsx";

const el = document.getElementById("route-index");
const data = document.getElementById("route-index-data");
if (el && data) {
  const routes = JSON.parse(data.textContent || "[]") as RouteRow[];
  hydrate(<RouteIndex routes={routes} />, el);
}
