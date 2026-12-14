/**
 * Entity registry: every object of the company as { id, type, label } plus typed relationships.
 * Built from data/ (no I/O here) and shared by check:data, the entity pages, search and the graph view.
 */

export type EType =
  | "person" | "account" | "group" | "mailbox" | "domain" | "department" | "site" | "subnet" | "host" | "ip"
  | "service" | "process" | "policy" | "control" | "risk" | "change" | "hr-event" | "indicator" | "case" | "alert" | "scenario"
  | "application" | "cloud-resource" | "saas-app" | "identity-object" | "data-store" | "log-source" | "software" | "vulnerability" | "external-asset";
export type Rel = "member-of" | "manages" | "owns" | "uses" | "located-in" | "runs-on" | "assigned-to" | "depends-on" | "connects-to"
  | "observed-in" | "approved-by" | "requested-by" | "mitigates" | "maps-to" | "part-of" | "head-of" | "affects" | "references"
  | "supports" | "installed-on" | "logs-to" | "collected-by" | "exposes";

export interface Entity { id: string; type: EType; label: string; sub?: string; data: any }
export interface Edge { from: string; to: string; rel: Rel }
export interface Registry { entities: Map<string, Entity>; edges: Edge[]; dupes: string[]; dangling: Edge[] }

export const TYPE_INFO: Record<EType, { plural: string; path: string; prefix: string[] }> = {
  person: { plural: "People", path: "person", prefix: ["per-"] }, account: { plural: "Accounts", path: "account", prefix: ["usr-"] },
  group: { plural: "Groups", path: "group", prefix: ["grp-"] }, mailbox: { plural: "Mailboxes", path: "mailbox", prefix: ["mbx-"] },
  domain: { plural: "Internal domains", path: "domain", prefix: ["dom-"] }, department: { plural: "Departments", path: "department", prefix: ["dept-"] },
  site: { plural: "Sites", path: "site", prefix: ["site-"] }, subnet: { plural: "Subnets", path: "subnet", prefix: ["net-"] },
  host: { plural: "Hosts & devices", path: "host", prefix: ["host-"] }, ip: { plural: "Internal IPs (IPAM)", path: "ip", prefix: ["ip-"] },
  service: { plural: "Business services", path: "service", prefix: ["svc-"] }, process: { plural: "Business processes", path: "process", prefix: ["proc-"] },
  policy: { plural: "Policies", path: "policy", prefix: ["pol-"] }, control: { plural: "Controls", path: "control", prefix: ["ctl-"] },
  risk: { plural: "Risks", path: "risk", prefix: ["risk-"] }, change: { plural: "Changes", path: "change", prefix: ["chg-"] },
  "hr-event": { plural: "HR events", path: "hr-event", prefix: ["hr-"] }, indicator: { plural: "Indicators", path: "indicator", prefix: ["ioc-"] },
  case: { plural: "Cases", path: "case", prefix: ["case-"] }, alert: { plural: "Simulator alerts", path: "alert", prefix: ["alert-"] },
  scenario: { plural: "Simulator scenarios", path: "scenario", prefix: ["scenario-"] },
  application: { plural: "Applications", path: "application", prefix: ["app-"] }, "cloud-resource": { plural: "Cloud resources", path: "cloud", prefix: ["cld-"] },
  "saas-app": { plural: "SaaS apps", path: "saas", prefix: ["saas-"] }, "identity-object": { plural: "Identity objects", path: "identity", prefix: ["idn-"] },
  "data-store": { plural: "Data stores", path: "data-store", prefix: ["ds-"] }, "log-source": { plural: "Log sources", path: "log-source", prefix: ["ls-"] },
  software: { plural: "Software", path: "software", prefix: ["sw-"] }, vulnerability: { plural: "Vulnerabilities (CVE)", path: "cve", prefix: ["cve-"] },
  "external-asset": { plural: "External assets", path: "external", prefix: ["ext-"] },
};
/** entity types that are CMDB assets (they carry owner, service, criticality, classification, environment, lifecycle, zone, tags) */
export const ASSET_TYPES: EType[] = ["host", "application", "cloud-resource", "saas-app", "identity-object", "data-store", "external-asset"];

export const alertEntityId = (scenarioId: string, alertId: number | string) => `alert-${String(scenarioId).toLowerCase()}-${alertId}`;
export const caseEntityId = (caseId: string) => `case-${caseId.toLowerCase()}`;
export const scenarioEntityId = (scenarioId: string) => `scenario-${scenarioId.toLowerCase()}`;

export function buildRegistry(d: Record<string, any>): Registry {
  const entities = new Map<string, Entity>();
  const dupes: string[] = [];
  const edges: Edge[] = [];
  const add = (type: EType, id: string, label: string, data: any, sub?: string) => {
    if (!id) return;
    if (entities.has(id)) dupes.push(id);
    entities.set(id, { id, type, label, data, sub });
  };
  const link = (from: string | null | undefined, rel: Rel, to: string | null | undefined) => { if (from && to) edges.push({ from, to, rel }); };

  const org = d["company/organisation.json"], biz = d["company/business.json"], gov = d["company/governance.json"], ppl = d["company/people.json"], inv = d["assets/inventory.json"], ti = d["ti/indicators.json"];
  if (org) {
    for (const s of org.sites) add("site", s.id, s.name, s, s.city);
    for (const x of org.departments) { add("department", x.id, x.name, x, x.code); link(x.head, "head-of", x.id); }
  }
  if (inv) {
    for (const s of inv.network.subnets) { if (!entities.has(s.id)) add("subnet", s.id, `${s.cidr} · ${s.name}`, s, s.kind); link(s.id, "part-of", s.site); if (s.dept) link(s.id, "assigned-to", s.dept); }
    for (const h of inv.hosts) {
      add("host", h.id, h.name, h, h.role);
      link(h.id, "part-of", h.dept); link(h.id, "located-in", h.site); link(h.primaryUser, "uses", h.id); link(h.assignedTo, "uses", h.id);
      if (h.owner && h.owner !== h.assignedTo && h.owner !== h.primaryUser) link(h.owner, "owns", h.id);
      link(h.id, "supports", h.service);
      for (const sw of h.software ?? []) link(sw, "installed-on", h.id);
      for (const ls of h.logs ?? []) link(h.id, "logs-to", ls);
    }
    for (const i of inv.ips) { add("ip", i.id, i.address, i, i.kind); link(i.id, "part-of", i.subnet); link(i.host, "connects-to", i.id); }
  }
  if (ppl) {
    for (const p of ppl.people) { add("person", p.id, p.name, p, p.title); link(p.id, "member-of", p.dept); link(p.manager, "manages", p.id); link(p.id, "owns", p.account); link(p.id, "located-in", p.site); }
    for (const a of ppl.accounts) { add("account", a.id, a.sam, a, a.kind); link(a.person ?? a.owner, "owns", a.id); for (const g of a.groups) link(a.id, "member-of", g); }
    for (const g of ppl.groups ?? []) add("group", g.id, g.name, g, g.privileged ? "privileged" : g.kind);
    for (const m of ppl.mailboxes) { add("mailbox", m.id, m.address, m, m.kind); link(m.owner, "owns", m.id); }
    for (const x of ppl.domains) add("domain", x.id, x.name, x, x.purpose);
  }
  if (biz) {
    for (const s of biz.services) { add("service", s.id, s.name, s, `tier ${s.tier} · RTO ${s.rto}`); link(s.owner, "owns", s.id); for (const x of s.dependsOn) link(s.id, "depends-on", x); }
    for (const p of biz.processes) { add("process", p.id, p.name, p); link(p.owner, "owns", p.id); for (const x of p.services) link(p.id, "depends-on", x); for (const x of p.depts) link(x, "part-of", p.id); }
  }
  if (gov) {
    for (const c of gov.controls) add("control", c.id, `${c.ref} ${c.title}`, c, c.framework);
    for (const p of gov.policies) { add("policy", p.id, p.name, p, `v${p.version}`); link(p.owner, "owns", p.id); for (const c of p.controls) link(p.id, "maps-to", c); }
    for (const r of gov.risks) { add("risk", r.id, r.title, r, `L${r.likelihood} × I${r.impact}`); link(r.owner, "owns", r.id); for (const a of r.assets) link(r.id, "affects", a); }
    for (const c of gov.changes) { add("change", c.id, `${c.ticket} · ${c.summary.slice(0, 70)}`, c, c.status); link(c.id, "approved-by", c.approver); link(c.id, "requested-by", c.requester); for (const r of c.records) link(c.id, "references", r); }
    for (const h of gov.hrEvents) { add("hr-event", h.id, `${h.ticket} · ${h.summary.slice(0, 70)}`, h, h.type); link(h.owner, "owns", h.id); for (const r of h.records) link(h.id, "references", r); }
  }
  const cm = d["assets/cmdb.json"], lsrc = d["assets/log-sources.json"];
  if (cm) {
    for (const s of cm.software) add("software", s.id, s.version === "—" ? s.name : `${s.name} ${s.version}`, s, s.kind);
    for (const v of cm.vulnerabilities) { add("vulnerability", v.id, `${v.cve} · ${v.title}`, v, `CVSS ${v.cvss}${v.kev ? " · KEV" : ""}`); for (const a of v.affects) link(v.id, "affects", a); }
    for (const f of cm.findings) if (f.vulnerability && f.status !== "fixed") link(f.vulnerability, "affects", f.asset);
    for (const a of cm.applications) { add("application", a.id, a.name, a, a.criticality); link(a.id, "supports", a.service); link(a.owner, "owns", a.id); for (const h of a.runsOn) link(a.id, "runs-on", h); for (const x of a.dataStores) link(a.id, "depends-on", x); }
    for (const c of cm.cloud) { add("cloud-resource", c.id, c.name, c, c.kind); link(c.id, "part-of", c.parent); link(c.owner, "owns", c.id); link(c.id, "supports", c.service); }
    for (const x of cm.saas) { add("saas-app", x.id, x.name, x, `${x.category}${x.sanctioned ? "" : " · unsanctioned"}`); link(x.owner, "owns", x.id); link(x.id, "supports", x.service); }
    for (const x of cm.identity) { add("identity-object", x.id, x.name, x, x.kind); link(x.owner, "owns", x.id); link(x.id, "supports", x.service); if (x.link) link(x.id, "maps-to", x.link); if (x.host) link(x.id, "runs-on", x.host); }
    for (const x of cm.dataStores) { add("data-store", x.id, x.name, x, `${x.kind} · ${x.classification}`); link(x.owner, "owns", x.id); link(x.id, "supports", x.service); link(x.id, "runs-on", x.host ?? x.cloud ?? x.saas); }
    for (const x of cm.external) { add("external-asset", x.id, x.name, x, x.kind); link(x.owner, "owns", x.id); link(x.id, "supports", x.service); if (x.device) link(x.device, "exposes", x.id); for (const h of x.usedOn ?? []) link(x.id, "installed-on", h); }
  }
  if (lsrc) for (const l of lsrc.sources) { add("log-source", l.id, l.name, l, l.table ?? "not in simulator"); link(l.id, "collected-by", l.collector); if (l.reporter?.fixed) link(l.reporter.fixed, "logs-to", l.id); }
  if (ti) for (const i of ti.indicators) { add("indicator", i.id, i.value, i, `${i.type} · ${i.verdict}`); for (const s of i.sources) link(i.id, "observed-in", s); }

  for (const s of d["sim/scenarios.json"] ?? []) {
    const sid = scenarioEntityId(s.id);
    add("scenario", sid, `${s.id} · ${s.title}`, { id: s.id, title: s.title, level: s.level, cat: s.cat, alerts: s.alerts.length }, s.level);
    for (const a of s.alerts) {
      const aid = alertEntityId(s.id, a.id);
      add("alert", aid, `${s.id} #${a.id} · ${a.rule}`, { scenario: s.id, id: a.id, rule: a.rule, sev: a.sev, type: a.type, at: a.at, v: a.truth.v, esc: a.truth.esc }, `${a.sev} · ${a.truth.v}`);
      link(aid, "part-of", sid);
      for (const r of a.refs ?? []) link(aid, "references", r);
    }
  }
  for (const o of d["cases/_order.json"]?.files ?? []) for (const c of d[`cases/${o.file}.json`] ?? []) {
    const cid = caseEntityId(c.id);
    add("case", cid, `${c.id} · ${c.title}`, { id: c.id, title: c.title, tier: c.tier, sev: c.sev, cat: c.cat, rule: c.rule, src: c.src, v: Array.isArray(c.verdict) ? c.verdict[0] : null }, `${c.sev} · tier ${c.tier}`);
    for (const r of c.refs ?? []) link(cid, "references", r);
  }
  const dangling = edges.filter(e => !entities.has(e.from) || !entities.has(e.to));
  return { entities, edges: edges.filter(e => entities.has(e.from) && entities.has(e.to)), dupes, dangling };
}

/** neighbours of an entity, grouped by relationship and direction */
export function neighbours(reg: Registry, id: string) {
  const out: { rel: Rel; dir: "out" | "in"; e: Entity }[] = [];
  for (const x of reg.edges) {
    if (x.from === id) out.push({ rel: x.rel, dir: "out", e: reg.entities.get(x.to)! });
    else if (x.to === id) out.push({ rel: x.rel, dir: "in", e: reg.entities.get(x.from)! });
  }
  return out;
}

export const entityPath = (e: { type: EType; id: string }) => `entity/${TYPE_INFO[e.type].path}/${e.id}`;
/** entity page path from an entity id (prefix → type), used by the renderer for Ref links */
export function entityPathOf(id: string): string | null {
  for (const info of Object.values(TYPE_INFO)) if (info.prefix.some(p => id.startsWith(p))) return `entity/${info.path}/${id}.html`;
  return null;
}

