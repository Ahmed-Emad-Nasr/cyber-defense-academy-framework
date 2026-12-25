/**
 * One site bar for every page (23 Dec 2026). scripts/build.ts puts it at the top of <body> on all pages except
 * SentinelDesk and the classic CaseDesk, which are full-screen apps with their own menus. Menus are <details>, so they
 * open without JavaScript; assets/site-nav.js adds Esc, click-outside, the current page and the phone menu.
 * Entity pages (3,700+) get the short bar and site-nav.js fills in the menus, which keeps the site smaller.
 */
export type NavItem = [href: string, title: string, hint: string];
export const GROUPS: { id: string; title: string; items: NavItem[] }[] = [
  { id: "learn", title: "Learn", items: [
    ["path.html", "Learning path", "Every session in order, with its words, quiz and labs"],
    ["index.html", "Practice modules", "Questions for all 14 modules"],
    ["foundations.html", "Foundations", "New here? Eight short lessons"],
    ["study.html", "Study Center", "Reviews, written practice, backup"],
    ["specialist.html", "Specialist tracks", "Cloud, AppSec, OT, privacy, AI"],
    ["grc_lab.html", "GRC Lab", "Risk, audit and policy practice"],
  ] },
  { id: "practise", title: "Practise", items: [
    ["practice.html", "SentinelDesk", "The SOC range: alerts, SIEM, EDR, hunts"],
    ["cases.html", "Case library", "Full intrusions, AD attacks, 527 cases"],
    ["challenges.html", "What is wrong here?", "757 screens of tools, nine kinds of tasks"],
    ["qbank.html", "Question bank", "Adaptive practice and exam mode"],
    ["labs.html", "Training files", "Packet captures and logs to download"],
    ["vm/windows.html", "Analyst VMs and labs", "Windows and Linux in the browser"],
  ] },
  { id: "soc", title: "SOC and company", items: [
    ["soc.html", "SOC consoles", "Dashboards, EDR, identity, tickets"],
    ["workbench.html", "Workbench", "Sigma, YARA, Suricata, tabletop"],
    ["detections.html", "Detection library", "Rules, tests and a rule editor"],
    ["tip.html", "Threat intelligence", "Indicators, actors, campaigns"],
    ["cmdb.html", "CMDB", "Assets, owners, vulnerabilities"],
    ["company.html", "Company", "The fictional company you defend"],
    ["grc.html", "GRC workspace", "Risks, controls, audits"],
  ] },
  { id: "ref", title: "Reference", items: [
    ["glossary.html", "Glossary", "Every new word in simple English"],
    ["commands.html", "Command library", "Linux, CMD, PowerShell, Sysinternals"],
    ["study.html#/knowledge", "Notes and bookmarks", "What you saved"],
    ["entities.html", "Entities", "Every host, person and alert"],
    ["routes.html", "All pages", "The full site map"],
    ["support.html", "Support the work", "Contact and donations"],
  ] },
];
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const LOGO = `<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 28 8v8c0 7-5 12-12 14C9 28 4 23 4 16V8z" fill="currentColor"/><path d="m10 12 4 4-4 4M16 21h6" fill="none" stroke="#0b0d1f" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
/** Which part of the site a page belongs to: it picks the colour of the page (cyber.css, --sec). */
const SUB: [RegExp, string][] = [[/^soc\//, "soc"], [/^(casefile|labs|vm)\//, "practise"], [/^(entity)\//, "ref"], [/^module|^sim_|^specialist|^cards/, "learn"]];
const areaIn = (page: string) => GROUPS.find(g => g.items.some(i => i[0].split("#")[0] === page))?.id ?? SUB.find(s => s[0].test(page))?.[1];
export const areaOf = (page: string): string => areaIn(page) ?? "practise";
export const groupsHtml = (root: string, cur = "") => GROUPS.map(g => `<details name="cda-nav" data-area="${g.id}"${g.id === areaIn(cur) ? ' class="on"' : ""}><summary>${g.title}</summary><div class="cda-menu">${g.items.map(([h, t, d]) => `<a href="${root}${h}"${h === cur ? ' aria-current="page"' : ""}><b>${esc(t)}</b><small>${esc(d)}</small></a>`).join("")}</div></details>`).join("");
export function barHtml(root: string, cur = "", lite = false): string {
  return `<header class="cda-bar" data-area="${areaOf(cur)}" data-root="${root}"${lite ? " data-lite" : ""}><a class="cda-brand" href="${root}index.html">${LOGO}<b>Cyber Defense <span>Academy</span></b></a>`
    + `<nav class="cda-groups" id="cda-groups" aria-label="Main">${lite ? `<a href="${root}routes.html">All pages</a>` : groupsHtml(root, cur)}</nav>`
    + `<span class="cda-sp"></span><button type="button" class="cda-findbtn" aria-haspopup="dialog" aria-keyshortcuts="Control+K"><span>Find</span><kbd>Ctrl K</kbd></button>`
    + `<a class="cda-off" href="${root}offline.html">Offline</a><a class="cda-coffee" href="${root}support.html">Buy me a coffee</a></header>`;
}
const IC = {
  home: '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>', path: '<circle cx="6" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M8 19h7a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h7"/>',
  soc: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>', find: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>', menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
};
const ic = (k: keyof typeof IC) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${IC[k]}</svg>`;
export function tabsHtml(root: string, cur = ""): string {
  const a = (h: string, t: string, i: keyof typeof IC) => `<a href="${root}${h}"${h === cur ? ' aria-current="page"' : ""}>${ic(i)}${t}</a>`;
  return `<nav class="cda-tabs" aria-label="Quick">${a("index.html", "Practice", "home")}${a("path.html", "Path", "path")}${a("practice.html", "SOC", "soc")}<button type="button" class="cda-tfind">${ic("find")}Find</button><button type="button" class="cda-tmenu" aria-expanded="false" aria-controls="cda-groups">${ic("menu")}Menu</button></nav>`;
}
