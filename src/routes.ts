/**
 * Real, shareable routes for every legacy hash route. Each one is a static page that forwards to the
 * legacy app (relative URL, so it works on file:// and under a GitHub Pages base path).
 * Old hash links (#tip/mitre, #c-PA027, #kb-tools, #/m/10/18) keep working unchanged in the legacy apps.
 */
import fs from "node:fs";
import path from "node:path";
import { MODULE_IDS } from "./lib/modules.ts";

export interface Route { path: string; target: string; title: string; group: string }

const read = (rel: string) => JSON.parse(fs.readFileSync(path.join(process.cwd(), "data", rel), "utf8"));

const CASEDESK_VIEWS: [string, string][] = [
  ["home", "Home"], ["alerts", "Alert queue"], ["cases", "Cases"], ["l1", "Tier 1 queue"], ["l2", "Tier 2 queue"], ["l3", "Tier 3 queue"],
  ["dash", "Dashboard"], ["sim", "SOC Simulator"], ["shift", "Mock shift"], ["handover", "Shift handover"], ["lab", "Query lab"],
  ["lab-free", "Free query lab"], ["hunt", "Threat hunts"], ["dfir", "DFIR lab"], ["cards", "Flashcards"], ["cards-events", "Event ID flashcards"],
  ["plan", "Study plan"], ["siem", "SIEM"], ["siem-search", "SIEM search"], ["edr", "EDR"], ["tip", "Threat intelligence (TIP)"],
  ["tip/mitre", "TIP · MITRE ATT&CK matrix"], ["soar", "SOAR playbooks"], ["soar-run", "SOAR run history"], ["fw", "Firewall & blocks"],
  ["kb", "Knowledge base"], ["kb-tools", "Knowledge base · tools"], ["teach", "Instructor view"], ["settings", "Settings"], ["winvm", "Windows analyst VM"],
  ["assets", "Asset & vulnerability triage"], ["ims", "Command center"],
];
const WORKBENCH: [string, string][] = [
  ["", "Workbench home"], ["sims", "Incident scenarios"], ["fatigue", "Alert-fatigue queue"], ["det", "Sigma rule lab"], ["yara", "YARA lab"],
  ["suri", "Suricata lab"], ["ioc", "IOC extraction"], ["triage", "Static malware triage"], ["purple", "Purple team"], ["scripts", "Scripts"],
  ["tabletop", "Tabletop exercises"], ["pir", "Post-incident review"], ["builder", "Scenario builder"], ["class", "Classroom"], ["cert", "Certificate"], ["finish", "Finish"],
];
const STUDY: [string, string][] = [
  ["dash", "Study dashboard"], ["review", "Spaced review"], ["cards", "Flashcards"], ["written", "Written practice"], ["pp", "Practice plan"],
  ["present", "Presentation mode"], ["secplus", "Security+ objectives"], ["knowledge", "Notes & saved links"], ["backup", "Backup & restore"],
];

export function buildRoutes(): Route[] {
  const R: Route[] = [];
  const add = (p: string, target: string, title: string, group: string) => R.push({ path: p, target, title, group });

  /* Practice */
  add("practice", "index.html", "Practice home", "Practice");
  for (const [h, t] of [["start", "Start here"], ["exam", "Exam"], ["review", "Mistakes & review"], ["search", "Search"]] as const) add(`practice/${h}`, `index.html#/${h}`, t, "Practice");
  for (const n of MODULE_IDS) {
    const m = read(`practice/m${n}.json`);
    add(`practice/m/${n}`, `index.html#/m/${n}`, `Module ${n} · ${m.title}`, "Practice modules");
    m.sessions.forEach((s: any, i: number) => add(`practice/m/${n}/${i + 1}`, `index.html#/m/${n}/${i + 1}`, `Module ${n} · ${s.short} · ${s.name}`, `Module ${n} sessions`));
  }

  /* CaseDesk */
  add("casedesk", "investigations.html", "CaseDesk home", "CaseDesk");
  for (const [h, t] of CASEDESK_VIEWS) add(`casedesk/${h}`, `investigations.html#${h}`, t, "CaseDesk");
  const order = read("cases/_order.json").files as { file: string }[];
  for (const o of order) for (const c of read(`cases/${o.file}.json`)) add(`casedesk/cases/${c.id}`, `investigations.html#c-${c.id}`, `${c.id} · ${c.title}`, "CaseDesk cases");
  for (const s of read("sim/scenarios.json")) add(`casedesk/sim/${s.id}`, `investigations.html#sim-${s.id}`, `${s.id} · ${s.title}`, "SOC Simulator scenarios");
  for (const h of read("training/hunts.json")) add(`casedesk/hunt/${h.id}`, `practice.html#hunt/${h.id}`, `Hunt ${h.id} · ${h.title ?? ""}`.trim(), "Threat hunts");
  for (const d of read("training/dfir.json")) add(`casedesk/dfir/${d.id}`, `practice.html#dfir/${d.id}`, `DFIR ${d.id} · ${d.title ?? ""}`.trim(), "DFIR lab");
  for (const c of read("training/challenges.json")) add(`casedesk/lab/${c.id}`, `practice.html#lab/${c.id}`, `Lab ${c.id} · ${c.title ?? ""}`.trim(), "Query lab challenges");

  /* other apps */
  for (const [h, t] of WORKBENCH) add(h ? `workbench/${h}` : "workbench", `workbench.html#/${h}`, t, "SOC Workbench");
  add("grc", "grc_lab.html", "GRC Lab", "GRC Lab");
  for (const [h, t] of STUDY) add(`study/${h}`, `study.html#/${h}`, t, "Study Center");
  add("study", "study.html", "Study Center", "Study Center");
  add("specialist", "specialist.html", "Specialist practice", "Other");
  add("foundations", "foundations.html", "Foundations", "Other");
  add("labs", "labs.html", "Training files", "Other");
  return R;
}

/** "../" repeated for a page at `p` (format: "file", so casedesk/tip/mitre → casedesk/tip/mitre.html). */
export const rootPrefix = (p: string) => "../".repeat(p.split("/").length - 1);
