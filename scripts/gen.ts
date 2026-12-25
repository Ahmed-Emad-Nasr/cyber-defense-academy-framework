/**
 * npm run gen — assembles .build/public (Astro's publicDir) from legacy/ + data/:
 *   1. validates data/ (same checks as npm run check:data) and stops on any problem
 *   2. copies legacy/ (static files that are not generated)
 *   3. generates the legacy data files from data/ (investigations.html JSON blocks, CD_CASES files, Practice modules)
 *   4. bundles src/ TypeScript for the legacy pages and the islands as classic scripts (file:// safe)
 *   5. writes the service worker for the assembled file list
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import { loadData, validateSchemas } from "./check-data.ts";
import { runIntegrity } from "./checks/integrity.ts";
import { buildRegistry, TYPE_INFO, scenarioEntityId } from "../src/lib/entities/registry.ts";
import { buildSummaries } from "../src/lib/summary/build.ts";
import { detections, testCases } from "../src/data/detections.ts";
import { buildSocData } from "../src/lib/soc/build.ts";
import { MODULE_IDS } from "../src/lib/modules.ts";
import { buildPractice } from "../src/lib/practice/build.ts";
import { buildCaseDesk } from "../src/lib/practice/casedesk.ts";
import { buildBank, DOMAINS } from "../src/lib/qbank/build.ts";
import { grc } from "../src/data/grc.ts";
import { adsScore } from "../src/lib/detection/quality.ts";
import { lockInstructor } from "./instructor-lock.ts";
import { buildRoutes } from "../src/routes.ts";
import { COACH_HELP } from "../src/data/coach-help.ts";
import { GROUPS } from "../src/lib/nav/index.ts";
import { caseData } from "../src/lib/nav/casefiles.ts";
import { wordIds, SIM_NAME } from "../src/lib/nav/learn.ts";
import { packBank } from "../src/lib/qbank/pack.ts";
import { PORTS } from "../src/lib/coach/explain.ts";

export const ROOT = path.resolve(import.meta.dirname, "..");
const LEG = path.join(ROOT, "legacy");
export const PUB = path.join(ROOT, ".build", "public");
const COPYRIGHT = "/* © 2026 Ahmed Emad Eldeen Nasr. All rights reserved. Generated from data/ by scripts/gen.ts — edit data/, not this file. */";

/** Files in legacy/ that are templates or are generated from data/ (never copied as-is). */
const NOT_COPIED = new Set(["investigations.template.html", "service-worker.template.js", "precache-extra.json"]);

const json = (v: unknown) => JSON.stringify(v);
/** JSON safe to embed inside <script type="application/json"> */
const jsonInHtml = (v: unknown) => JSON.stringify(v).replace(/<\/(script)/gi, "<\\/$1");

function write(rel: string, text: string | Buffer) {
  const p = path.join(PUB, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
}

export function assembleDataL(data: Record<string, any>) {
  const layout = data["legacy-layout.json"];
  const parts: Record<string, unknown> = {
    assets: data["assets/lab-assets.json"],
    estate: data["assets/lab-estate.json"],
    ch: data["training/challenges.json"],
    hunts: data["training/hunts.json"],
    dfir: data["training/dfir.json"],
    study: data["kb/study.json"],
    sim: Object.fromEntries((layout.sim as string[]).map((k: string) => [k, k === "ti" ? data["ti/lab-ti.json"] : data[`sim/${k}.json`]])),
  };
  const out: Record<string, unknown> = {};
  for (const k of layout.dataL as string[]) {
    if (!(k in parts)) throw new Error(`legacy-layout.json lists unknown dataL key "${k}"`);
    out[k] = parts[k];
  }
  return out;
}

/** Practice home: module cards, totals and the set → module map come from data/ (they were typed by hand and had drifted). */
function practiceHome(data: Record<string, any>) {
  let html = fs.readFileSync(path.join(LEG, "index.html"), "utf8");
  const m = html.match(/<script type="application\/json" id="META">([\s\S]*?)<\/script>/)!; const meta = JSON.parse(m[1]);
  const setmod: Record<string, number> = {};
  for (const x of meta.mods) {
    const d = data[`practice/m${x.id}.json`]; const items = d.sessions.flatMap((s: any) => s.sets.flatMap((z: any) => { setmod[z.id] = x.id; return z.items; }));
    x.sessions = d.sessions.length; x.total = items.length; x.auto = items.filter((i: any) => i.t === "mc" || i.t === "dd" || i.t === "cb").length;
  }
  for (const [id, list] of Object.entries(data["practice/advanced.json"]) as [string, any[]][]) if (Array.isArray(list)) for (const s of list) for (const z of s.sets) setmod[z.id] = +id;
  meta.setmod = setmod;
  html = html.replace(m[0], () => `<script type="application/json" id="META">${jsonInHtml(meta)}</script>`);
  /* what a visitor without JavaScript, or a search engine, sees */
  const e = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const total = meta.mods.reduce((a: number, x: any) => a + x.total, 0);
  html = html.replace('<p class="mut">Loading…</p>', () => `<section class="hero2"><div><h1>Practise the whole diploma</h1><p>${total.toLocaleString("en-US")} questions and scenarios for SOC analysts, incident responders and threat hunters. Free, no account, works offline.</p><div class="acts"><a class="btn pri" href="path.html">See the learning path</a><a class="btn" href="practice.html">Open SentinelDesk</a></div></div></section><h2 class="sec">Modules</h2><div class="mods">${meta.mods.map((x: any) => `<a class="mod" href="path.html#m${x.id}" style="--mc:${x.c}"><span class="no">${e(x.name)}</span><h2>${e(x.title)}</h2><div class="cn"><span>${x.sessions} sessions</span><span>${x.total.toLocaleString("en-US")} questions</span></div></a>`).join("")}</div>`);
  write("index.html", html);
}

/** The session pictures are kept as base64 bundles in legacy/imgs/m*.js (few files to upload). The site gets real .webp files:
    a third smaller, and a page loads only the pictures it shows. */
function unpackImages() {
  const dir = path.join(PUB, "imgs"); const ctx: any = {};
  for (const f of fs.readdirSync(dir)) {
    if (!/^m\d+s\d+w?\.js$/.test(f)) continue;
    ctx.window = {}; new Function("window", fs.readFileSync(path.join(dir, f), "utf8"))(ctx.window);
    for (const [name, uri] of Object.entries(ctx.window.__IMG as Record<string, string>)) {
      const out = path.join(dir, "q", name.replace(/^img\//, "").replace(/,/g, "-")); fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, Buffer.from(uri.slice(uri.indexOf(",") + 1), "base64"));
    }
    fs.rmSync(path.join(dir, f));
  }
}

export function generateLegacyData(data: Record<string, any>) {
  /* investigations.html */
  let html = fs.readFileSync(path.join(LEG, "investigations.template.html"), "utf8");
  const blocks: Record<string, unknown> = {
    dataC: data["questions/casedesk-dataC.json"],
    dataQ: data["questions/casedesk-study.json"],
    dataL: assembleDataL(data),
  };
  for (const [id, v] of Object.entries(blocks)) {
    const marker = `@@DATA:${id}@@`;
    if (!html.includes(marker)) throw new Error("template lost marker " + marker);
    html = html.replace(marker, () => jsonInHtml(v));
  }
  write("investigations.html", html);

  /* CaseDesk cases, one file per legacy file (same names and load order as before) */
  for (const { file } of data["cases/_order.json"].files as { file: string }[]) {
    const cases = data[`cases/${file}.json`];
    let js: string;
    if (file === "casedesk_data") js = `${COPYRIGHT}\nwindow.CD_CASES=${json(cases)};\n`;
    else if (file === "casedesk_phish100") js = `${COPYRIGHT}\n(function(){var cases=${json(cases)};if(window.CD_CASES&&!window.__CD_PHISH100){window.__CD_PHISH100=1;window.CD_CASES.push.apply(window.CD_CASES,cases)}})();\n`;
    else js = `${COPYRIGHT}\n(window.CD_CASES=window.CD_CASES||[]).push.apply(window.CD_CASES,${json(cases)});\n`;
    write(`assets/${file}.js`, js);
  }

  /* entity index for the CaseDesk entities panel: labels of every entity a case or scenario references */
  const reg = buildRegistry(data);
  const used = new Set<string>();
  const scen: Record<string, string[]> = {};
  for (const o of data["cases/_order.json"].files) for (const c of data[`cases/${o.file}.json`]) { (c.refs ?? []).forEach((r: string) => used.add(r)); used.add(`case-${c.id.toLowerCase()}`); }
  for (const s of data["sim/scenarios.json"]) { const ids = [...new Set<string>(s.alerts.flatMap((a: any) => a.refs ?? []))].sort(); scen[s.id] = ids; ids.forEach(r => used.add(r)); used.add(scenarioEntityId(s.id)); }
  const e: Record<string, [string, string]> = {};
  for (const id of [...used].sort()) { const x = reg.entities.get(id); if (x) e[id] = [TYPE_INFO[x.type].path, x.label]; }
  write("assets/data/entity-index.js", `${COPYRIGHT}\nwindow.CDA_ENTITIES=${json({ e, s: scen })};\n`);

  /* Phase 4: generated case & alert summaries (loaded by assets/islands/summary.js on first use) */
  write("assets/data/summaries.js", `${COPYRIGHT}\nwindow.CDA_SUMMARIES=${json(buildSummaries(data, reg))};\n`);

  /* Phase 5: detection library data for the browser (rule editor backtests, catalogue ADS, validation tests) */
  {
    const det = detections();
    const att = { ...data["attack/attack.json"].mobile.techniques, ...data["attack/attack.json"].enterprise.techniques };
    write("assets/data/detection-rules.js", `${COPYRIGHT}\nwindow.CDA_DET_RULES=${json({
      rules: det.rules.map(r => ({ id: r.id, title: r.title, status: r.status, yaml: r.yamlText })),
      attack: Object.fromEntries(Object.entries(att).map(([k, v]: [string, any]) => [k, [v.name, v.status, v.tactics]])),
    })};\n`);
    write("assets/data/detection-estates.js", `${COPYRIGHT}\nwindow.CDA_DET_DATA=${json({
      scenarios: data["sim/scenarios.json"].map((s: any) => ({ id: s.id, estate: s.estate, alerts: s.alerts.map((a: any) => ({ id: a.id, rule: a.rule, type: a.type, f: a.f, truth: { check: a.truth.check, v: a.truth.v } })) })),
      lab: data["assets/lab-estate.json"],
    })};\n`);
    write("assets/data/detection-catalog.js", `${COPYRIGHT}\nwindow.CDA_DET_CATALOG=${json(Object.fromEntries(det.catalog.map((c: any) => [c.id, [c.title, c.ads]])))};\n`);
    write("assets/data/detection-tests.json", JSON.stringify({ note: "Cyber Defense Academy Framework — detection emulation & validation test cases (generated).", tests: testCases() }, null, 1) + "\n");
  }

  /* Phase 6: TIP data for the browser islands (indicator browser, detail, bulk lookup, ingestion) */
  {
    const att = { ...data["attack/attack.json"].mobile.techniques, ...data["attack/attack.json"].enterprise.techniques };
    write("assets/data/tip.js", `${COPYRIGHT}\nwindow.CDA_TIP=${json({
      observed: data["ti/indicators.json"].indicators, intel: data["ti/intel.json"].indicators, objects: data["ti/objects.json"],
      feeds: data["ti/feeds.json"], enrichment: data["ti/enrichment.json"], attack: Object.fromEntries(Object.entries(att).map(([k, v]: [string, any]) => [k, v.name])),
    })};\n`);
  }

  /* Dec 15: SentinelDesk workspace tabs — Asset Inventory (CMDB), ADS library, Risk Register (lazy file) */
  {
    const inv = data["assets/inventory.json"], cm = data["assets/cmdb.json"], biz = data["company/business.json"];
    const det = detections(), G = grc();
    const people = Object.fromEntries(data["company/people.json"].people.map((p: any) => [p.id, [p.name, p.title, p.dept ?? null]]));
    write("assets/data/workspace.js", `${COPYRIGHT}\nwindow.CDA_WORKSPACE=${json({
      clock: cm.policy.clock, policy: cm.policy, people,
      sites: inv.network.sites, subnets: (inv.network.subnets ?? []).map((n: any) => ({ id: n.id, cidr: n.cidr ?? n.address, name: n.name, site: n.site, zone: n.zone, vlan: n.vlan })),
      services: Object.fromEntries(biz.services.map((x: any) => [x.id, x.name])), processes: Object.fromEntries(biz.processes.map((x: any) => [x.id, x.name])),
      logSources: Object.fromEntries(data["assets/log-sources.json"].sources.map((x: any) => [x.id, x.name])),
      hosts: inv.hosts.filter((h: any) => h.src !== "attacker"),
      applications: cm.applications, cloud: cm.cloud, saas: cm.saas, dataStores: cm.dataStores, software: cm.software, vulnerabilities: cm.vulnerabilities, findings: cm.findings, exceptions: cm.exceptions, scans: cm.scans,
      ads: det.catalog.map((c: any) => ({ id: c.id, code: c.code, title: c.title, origin: c.origin, attack: c.attack, ds: c.datasources, sev: c.severity, status: c.status, owner: c.owner, version: c.version, tuned: c.tuned, impl: c.implementedBy, records: (c.records ?? []).length, ads: c.ads, score: adsScore(c.ads, c.attack).score })),
      rules: det.rules.map((r: any) => ({ id: r.id, title: r.title, status: r.status, level: r.level, attack: r.attack ?? r.tags ?? [], ads: r.ads ?? null })),
      risks: G.risks, controls: G.results.map((r: any) => ({ id: r.id, title: r.title, status: r.status, owner: r.owner, evidence: r.evidence ?? r.detail ?? "" })), appetite: 10,
    })};\n`);
  }

  /* Phase 7: SOC consoles data (dashboards, EDR, identity, network, email, ITSM, SOAR) */
  const socData = buildSocData(data, reg);
  write("assets/data/soc.js", `${COPYRIGHT}\nwindow.CDA_SOC=${json({ ...socData, rules: detections().rules.map(r => r.id) })};\n`);
  /* Phase 10b: SOC Practice console (alert queue, case playbooks, shift dashboard) */
  const practice = buildPractice(data, new Map(socData.alerts.map((a: any) => [a.k, a.ev])));
  /* Phase 10c: CaseDesk cases join the same platform (queue alerts here, evidence in a lazy file) */
  const cd = buildCaseDesk(data["cases/_order.json"].files.flatMap((o: { file: string }) => data[`cases/${o.file}.json`]));
  const cdAttack = { ...data["attack/attack.json"].enterprise.techniques };
  for (const a of cd.alerts) { a.mitre = a.mitre.filter(t => cdAttack[t]); for (const t of a.mitre) (practice.attack as any)[t] ??= cdAttack[t].name; }
  practice.alerts.push(...cd.alerts); (practice.scenarios as any[]).push(...cd.scenarios);
  write("assets/data/practice.js", `${COPYRIGHT}\nwindow.CDA_PRACTICE=${json(practice)};\n`);
  /* Phase 11: unified question bank */
  /* two files: the questions first, the explanations in the background (the page is usable after the first one) */
  const packed = packBank(buildBank(data, practice.alerts));
  write("assets/data/qbank.js", `${COPYRIGHT}\nwindow.CDA_QBANK=${json({ ...packed.core, domains: DOMAINS.map(d => [d[0], d[1]]) })};\n`);
  write("assets/data/qbank-why.js", `${COPYRIGHT}\nwindow.CDA_QBANK_WHY=${json(packed.why)};\n`);
  write("assets/data/practice-cd.js", `${COPYRIGHT}\nwindow.CDA_PRACTICE_CD=${json({ ev: cd.ev, logs: cd.logs, emails: cd.emails, hosts: cd.hosts, intel: cd.intel, sandbox: cd.sandbox })};\n`);

  /* Phase 8: hands-on labs (new purple/analysis labs + the original DFIR labs) */
  /* site-wide "Find a page" index: main destinations first, then every real route */
  const mods = MODULE_IDS.map(n => data[`practice/m${n}.json`]);
  const MAIN: [string, string, string][] = [
    ["Practice home", "index.html", "Start"], ["Learning path: every session in order", "path.html", "Start"], ["Case library: full cases and single cases", "cases.html", "SentinelDesk"], ...caseData().files.map(f => [`Full case: Operation ${f.name}`, `casefile/${f.slug}.html`, f.ad ? "Active Directory" : "Full case"] as [string, string, string]), ["Glossary: words in simple English", "glossary.html", "Reference"], ["Command library: Linux, CMD, PowerShell, Sysinternals", "commands.html", "Reference"], ["What is wrong here? Dashboard challenges", "challenges.html", "Training labs"], ["Foundations — start here if you are new", "foundations.html", "Start"], ["SentinelDesk — SOC practice range", "practice.html", "SentinelDesk"],
    ["Start here (guided first week)", "practice.html#start", "SentinelDesk"], ["Alert queue (Monitoring)", "practice.html#monitoring", "SentinelDesk"], ["Log Search (SIEM)", "practice.html#logs", "SentinelDesk"],
    ["Endpoint Security (EDR)", "practice.html#endpoint", "SentinelDesk"], ["Network Sensor", "practice.html#network", "SentinelDesk"], ["Email Gateway", "practice.html#email", "SentinelDesk"],
    ["Threat Intel", "practice.html#ti", "SentinelDesk"], ["SOAR", "practice.html#soar", "SentinelDesk"], ["Asset Inventory", "practice.html#assets", "SentinelDesk"], ["ADS Library", "practice.html#ads", "SentinelDesk"],
    ["Risk Register", "practice.html#risks", "SentinelDesk"], ["Query Lab (SPL / KQL / Sigma)", "practice.html#lab", "Training labs"], ["Threat Hunts", "practice.html#hunt", "Training labs"],
    ["DFIR Lab", "practice.html#dfir", "Training labs"], ["Flashcards", "practice.html#cards", "Training labs"], ["Knowledge base", "practice.html#kb", "Training labs"], ["Study plan", "practice.html#plan", "Training labs"],
    ["Class & Results (group training)", "practice.html#class", "SentinelDesk"], ["My Data & Backup", "practice.html#data", "SentinelDesk"],
    ["Training files (pcaps and logs)", "labs.html", "Labs"], ["Question bank", "qbank.html", "Study"], ["Study Center", "study.html", "Study"], ["Workbench", "workbench.html", "Labs"],
    ["Specialist tracks", "specialist.html", "Study"], ["GRC workspace", "grc.html", "GRC"], ["GRC Lab", "grc_lab.html", "GRC"], ["Company", "company.html", "Company"], ["CMDB", "cmdb.html", "Company"],
    ["Detection library", "detections.html", "Detections"], ["Threat intelligence platform", "tip.html", "Threat intel"], ["SOC consoles", "soc.html", "SOC"], ["Windows analyst VM", "vm/windows.html", "Labs"],
    ["Linux analyst VM", "vm/linux.html", "Labs"], ["Entities", "entities.html", "Company"], ["Download for offline", "offline.html", "Site"], ["Support the work — donations", "support.html", "Site"], ["All pages (site map)", "routes.html", "Site"],
    ...mods.map((m: any, i: number) => [`Module ${i + 1} · ${m.title}`, `module${i + 1}.html`, "Modules"] as [string, string, string]),
  ];
  const site = [...MAIN.map(([t, h, g]) => ({ t, h, g })), ...buildRoutes().filter(r => !/^Module \d+$|^Practice modules$/.test(r.group)).map(r => ({ t: r.title, h: `${r.path}.html`, g: r.group }))];
  const learnWords = data["learn/words.json"], learnIds = wordIds(learnWords);
  site.push(...data["learn/commands.json"].map((c: any) => ({ t: `${c.n}: ${c.d}`, h: `commands.html#c-${c.id}`, g: `${c.sh} command` })),
    ...data["learn/challenges.json"].map((c: any) => ({ t: `${c.co}: what is wrong here?`, h: `challenges.html#${c.id}`, g: "Challenge" })),
    ...data["learn/sims.json"].map((c: any) => ({ t: `${c.co}: ${c.h}`, h: `sims/m${c.m}.html#${c.id}`, g: "SOC simulation" })),
    ...[...new Set<number>(data["learn/sims.json"].map((c: any) => c.m))].map(m => ({ t: `SOC simulations · ${SIM_NAME[m]}`, h: `sims/m${m}.html`, g: "Practice" })),
    ...learnWords.map((x: any, i: number) => ({ t: x.t, h: `glossary.html#${learnIds[i]}`, g: "Word" })));
  write("assets/data/site-index.js", `${COPYRIGHT}\nwindow.CDA_SITE=${json(site)};\n`);
  /* offline coach knowledge base (loaded on first use of the coach) */
  {
    const st = data["kb/study.json"], ch = data["training/challenges.json"], hunts = data["training/hunts.json"], dfir = data["training/dfir.json"], kbq = data["questions/casedesk-study.json"];
    const tech = data["attack/attack.json"].enterprise.techniques as Record<string, { name: string }>;
    const cves: Record<string, string> = {}; for (const c of data["kb/cve-reference.json"].cves) cves[c.cve] = c.title; for (const v of data["assets/cmdb.json"].vulnerabilities ?? []) if (v.cve) cves[v.cve] = v.title;
    const docs = [
      ...COACH_HELP.map((h, i) => ({ id: "help" + i, t: h.t, x: h.x, ar: h.ar, kw: h.kw, src: "Platform help", href: h.href })),
      ...st.gloss.map((g: string[], i: number) => ({ id: "gl" + i, t: g[0], x: g[1], ar: g[2] || undefined, kw: "glossary term define meaning", src: "SOC glossary", href: "practice.html#cards/gloss" })),
      ...learnWords.map((x: any, i: number) => ({ id: "wd" + i, t: x.t, x: [x.s, x.d, x.e && `Example: ${x.e}`].filter(Boolean).join(" · "), ar: x.ar, kw: "glossary term define meaning word", src: "Glossary", href: `glossary.html#${learnIds[i]}` })).filter((x: any) => !st.gloss.some((g: string[]) => g[0].toLowerCase() === x.t.toLowerCase())),
      ...data["learn/commands.json"].map((c: any) => ({ id: "cm" + c.id, t: `${c.n} (${c.sh})`, x: [c.d, ...(c.p ?? []).map((p: string[]) => `${p[0]}: ${p[1]}`), c.w && `When: ${c.w}`].filter(Boolean).join("\n"), ar: c.ar, kw: `command ${c.sh} ${c.g} terminal option switch`, src: "Command library", href: `commands.html#c-${c.id}` })),
      ...st.events.map((e: string[]) => ({ id: "ev" + e[0], t: `Event ${e[0]} — ${e[1]}`, x: e[2] || e[1], kw: `event id ${e[0]} windows sysmon log`, src: "Event IDs", href: "practice.html#cards/events" })),
      ...st.syntax.map((x: string[], i: number) => ({ id: "sx" + i, t: `SPL / KQL: ${x[0]}`, x: `SPL: ${x[1]}  ·  KQL: ${x[2]}`, kw: "spl kql syntax query splunk kusto", src: "Query syntax", href: "practice.html#cards/syntax" })),
      ...kbq.map((q: any) => ({ id: "kb" + q.id, t: q.q, x: [q.a, ...(q.pts ?? []).map((p: string) => "• " + p)].join("\n"), ar: q.ar || undefined, kw: `${q.topic} ${q.level ?? ""} ${q.tag ?? ""}`, src: `Knowledge base · ${q.level ?? q.topic}`, href: "practice.html#kb" })),
      ...ch.map((c: any) => ({ id: "ql" + c.id, t: `Query Lab ${c.id}: ${c.title}`, x: `${c.task} Lesson: ${c.lesson}`, kw: `${c.src.join(" ")} ${c.att ?? ""} query lab challenge`, src: "Query Lab", href: `practice.html#lab/${c.id}` })),
      ...hunts.map((h: any) => ({ id: "hu" + h.id, t: `Hunt ${h.id}: ${h.title}`, x: `Hypothesis: ${h.hyp} Data: ${h.data.join(", ")}. Steps: ${h.steps.join(" ")}`, kw: `${h.att.join(" ")} threat hunt hunting`, src: "Threat Hunts", href: `practice.html#hunt/${h.id}` })),
      ...dfir.map((d: any) => ({ id: "df" + d.id, t: `${d.tool} commands (DFIR ${d.id})`, x: d.help.map((h: string[]) => `${h[0]} — ${h[1]}`).join("\n"), kw: `${d.tool} dfir forensic command memory disk`, src: "DFIR Lab", href: `practice.html#dfir/${d.id}` })),
      ...Object.entries(PORTS).map(([n, p]) => ({ id: "port" + n, t: `Port ${n} — ${p[0]}`, x: p[1], kw: `port ${n} tcp udp service protocol`, src: "Port reference" })),
    ];
    write("assets/data/coach-kb.js", `${COPYRIGHT}\nwindow.CDA_COACH_KB=${json({ docs, events: Object.fromEntries(st.events.flatMap((e: string[]) => e[0].split(/\s*\/\s*/).map(id => [id, [e[1], e[2]]]))), attack: Object.fromEntries(Object.entries(tech).map(([k, v]) => [k, v.name])), cves, syntax: st.syntax })};\n`);
  }
  /* SentinelDesk training labs (Query Lab, Threat Hunts, DFIR Lab, Flashcards, Knowledge base, Study plan) */
  write("assets/data/learn.js", `${COPYRIGHT}\nwindow.CDA_LEARN=${json({ ch: data["training/challenges.json"], hunts: data["training/hunts.json"], dfir: data["training/dfir.json"], study: data["kb/study.json"], kbq: data["questions/casedesk-study.json"] })};\n`);
  write("assets/data/lab-estate.js", `${COPYRIGHT}\nwindow.CDA_LAB_ESTATE=${json(data["assets/lab-estate.json"])};\n`);
  write("assets/data/labs.js", `${COPYRIGHT}\nwindow.CDA_LABS=${json({ labs: data["training/labs.json"].labs, dfir: data["training/dfir.json"] })};\n`);

  /* Practice modules */
  for (const n of MODULE_IDS) write(`data/m${n}.js`, `${COPYRIGHT}window.DQ=window.DQ||{};window.DQ[${n}]=${json(data[`practice/m${n}.json`])};\n`);
  practiceHome(data);
  unpackImages();
  /* the site bar's menus, for the entity pages that carry only the short bar */
  write("assets/site-nav.js", `window.CDA_NAV=${json(GROUPS.map(g => ({ title: g.title, items: g.items })))};\n` + fs.readFileSync(path.join(LEG, "assets/site-nav.js"), "utf8"));
  write("data/advanced.js", `${COPYRIGHT}\nwindow.DQ_ADVANCED=${json(data["practice/advanced.json"])};\n`);
}

export async function bundleClient(outRoot = PUB) {
  const common: esbuild.BuildOptions = {
    bundle: true, format: "iife", platform: "browser", target: ["es2020"], minify: true, legalComments: "none",
    external: ["js-yaml"], jsx: "automatic", jsxImportSource: "preact", logLevel: "warning",
  };
  await esbuild.build({ ...common, entryPoints: [path.join(ROOT, "src/client/legacy-lib.entry.ts")], outfile: path.join(outRoot, "assets/lib/cda-lib.js"), banner: { js: COPYRIGHT } });
  for (const [entry, out] of [["route-index.entry.tsx", "route-index.js"], ["entity-search.entry.tsx", "entity-search.js"], ["entity-page.entry.ts", "entity.js"], ["entity-panel.entry.ts", "entity-panel.js"], ["cmdb-table.entry.tsx", "cmdb-table.js"], ["summary.entry.ts", "summary.js"], ["detections.entry.ts", "detections.js"], ["tip.entry.tsx", "tip.js"], ["soc.entry.tsx", "soc.js"], ["vm.entry.tsx", "vm.js"], ["grc.entry.ts", "grc.js"], ["practice.entry.tsx", "practice.js"], ["storage-guard.entry.ts", "storage-guard.js"], ["find-page.entry.ts", "find-page.js"], ["qbank.entry.tsx", "qbank.js"]]) {
    await esbuild.build({ ...common, entryPoints: [path.join(ROOT, "src/client", entry)], outfile: path.join(outRoot, "assets/islands", out), banner: { js: COPYRIGHT } });
  }
  /* offline coach: replaces the old hand-written assets/coach.js (same path, same window.OfflineCoach API) */
  await esbuild.build({ ...common, entryPoints: [path.join(ROOT, "src/client/coach.entry.ts")], outfile: path.join(outRoot, "assets/coach.js") });
  /* instructor console: bundled separately, published only encrypted */
  const ib = await esbuild.build({ ...common, write: false, entryPoints: [path.join(ROOT, "src/client/instructor.entry.tsx")], outfile: "instructor.js" });
  const lock = lockInstructor(ib.outputFiles[0].text, ROOT);
  if (lock.note.startsWith("WARNING") || !lock.enc) console.warn(lock.note);
  fs.mkdirSync(path.join(outRoot, "assets/data"), { recursive: true });
  fs.writeFileSync(path.join(outRoot, "assets/data/instructor.enc.js"), `${COPYRIGHT}\nwindow.CDA_INSTRUCTOR_ENC=${lock.enc ? JSON.stringify({ iter: lock.enc.iter, salt: lock.enc.salt, iv: lock.enc.iv, ct: lock.enc.ct }) : "null"};\n`);
  // the rule editor bundles its own js-yaml (load + dump); the legacy yaml-lite.js only parses
  await esbuild.build({ ...common, external: [], entryPoints: [path.join(ROOT, "src/client/det-editor.entry.tsx")], outfile: path.join(outRoot, "assets/islands/det-editor.js"), banner: { js: COPYRIGHT } });
}

/** Saved on the first visit: enough to open the site, find pages and practise without internet. The rest follows in the background. */
const SHELL = ["index.html", "path.html", "offline.html", "manifest.webmanifest", "imgs/app-icon.svg",
  ...["style.css", "polish.css", "fonts.css", "nav.css", "base.css", "learn.css", "cyber.css", "bg-words.svg", "app.js", "polish.js", "offline.js", "site-nav.js", "learn.js", "owner.js", "adhkar.js", "update-notice.js", "islands/storage-guard.js", "islands/find-page.js", "fonts/inter-latin-wght-normal.woff2"].map(f => "assets/" + f),
  "data/advanced.js", "data/m1.js"];

/** Service worker: lists the app files found in `dir`; cache name changes whenever a shell file changes. */
export function writeServiceWorker(dir: string) {
  const tpl = fs.readFileSync(path.join(LEG, "service-worker.template.js"), "utf8");
  const extra: string[] = JSON.parse(fs.readFileSync(path.join(LEG, "precache-extra.json"), "utf8")).files;
  const list = (rel: string, re: RegExp) => fs.existsSync(path.join(dir, rel)) ? fs.readdirSync(path.join(dir, rel), { recursive: true, encoding: "utf8" }).filter(f => re.test(f)).map(f => `${rel}/${f.split(path.sep).join("/")}`) : [];
  const core = [
    ...fs.readdirSync(dir).filter(f => f.endsWith(".html") && f !== "404.html" && !fs.readFileSync(path.join(dir, f), "utf8").slice(0, 1200).includes('<meta name="cda-route" content="redirect">')).sort((a, b) => (a === "index.html" ? -1 : b === "index.html" ? 1 : a.localeCompare(b, "en", { numeric: true }))),
    ...list("cmdb", /\.html$/).sort(), // CMDB pages work offline after the first visit
    ...list("detections", /\.html$/).sort(), // detection library, rule pages, editor
    ...list("tip", /\.html$/).sort(), // threat intelligence platform
    ...list("soc", /\.html$/).sort(), // SOC consoles
    ...list("casefile", /\.html$/).sort(), // full cases
    ...list("vm", /\.html$/).sort(), // VMs and labs
    ...list("grc", /\.html$/).sort(), // GRC workspace
    "manifest.webmanifest", "imgs/app-icon.svg",
    ...list("assets", /\.(js|css|woff2)$/).sort(),
    ...list("data", /^m\d+\.js$|^advanced\.js$/).sort((a, b) => a.localeCompare(b, "en", { numeric: true })),
    "labs/manifest.js", "labs/advanced_manifest.js", "labs/foundation_manifest.js", "labs/more_manifest.js", "labs/network_manifest.js",
    ...extra,
  ];
  const uniq = [...new Set(core)];
  for (const f of uniq) if (!fs.existsSync(path.join(dir, f))) throw new Error("precache file missing: " + f);
  const files: Record<string, string> = {}; const h = crypto.createHash("sha256");
  for (const f of uniq) { files["./" + f] = crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, f))).digest("hex").slice(0, 10); h.update(f).update(files["./" + f]); }
  h.update(tpl);
  const shell = ["./", ...SHELL.filter(f => fs.existsSync(path.join(dir, f))).map(f => "./" + f)];
  const cache = "soc-practice-shell-" + h.digest("hex").slice(0, 12);
  const body = tpl.replace("@@CACHE@@", () => cache).replace("@@SHELL@@", () => JSON.stringify(shell)).replace("@@FILES@@", () => JSON.stringify(files));
  fs.writeFileSync(path.join(dir, "service-worker.js"), body);
  return { cache, count: uniq.length + 1 };
}

export async function gen({ quiet = false } = {}) {
  const t0 = Date.now();
  const data = loadData();
  const problems = [...validateSchemas(data), ...runIntegrity(data)];
  if (problems.length) {
    for (const p of problems.slice(0, 40)) console.error(`✗ ${p.file}: ${p.msg}`);
    throw new Error(`data/ is invalid (${problems.length} problems) — fix them or run npm run check:data`);
  }
  fs.rmSync(PUB, { recursive: true, force: true });
  fs.mkdirSync(PUB, { recursive: true });
  fs.cpSync(LEG, PUB, { recursive: true, filter: src => !NOT_COPIED.has(path.basename(src)) });
  generateLegacyData(data);
  await bundleClient();
  const sw = writeServiceWorker(PUB);
  if (!quiet) console.log(`gen: .build/public ready in ${Date.now() - t0} ms (service worker ${sw.cache}, ${sw.count} files)`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  gen().catch(e => { console.error(e.message || e); process.exit(1); });
}
