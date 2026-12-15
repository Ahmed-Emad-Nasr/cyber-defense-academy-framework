/**
 * Unified platform (Phase 10c): every CaseDesk case becomes a SentinelDesk alert, and its evidence feeds the shared
 * tools — raw lines and log views become Log Search events (index=casedesk), EDR views become host telemetry, email
 * views become gateway messages, TI and sandbox views become intel and reports. Nothing is invented: every value is
 * taken from the case record. Light alert data ships in practice.js; the evidence ships in practice-cd.js (lazy).
 */
import { VERDICTS, type PAlert } from "./model.ts";
import { alignCases, COMPANY_START, COMPANY_END } from "./clock.ts";
export { VERDICTS };

export const CD_TIERS = ["Fresher", "L1", "L2", "L3"];
const BIN: Record<string, "TP" | "FP"> = { TP: "TP", TPA: "TP", TPC: "TP", GAP: "TP", POL: "TP", FP: "FP", BTP: "FP", DUP: "FP" };
const IOC_T = /^(IP|DOMAIN|URL|EMAIL|HASH|SHA256|MD5|SHA1|FILE|PATH|PROCESS|REGISTRY|SENDER|ACCOUNT)$/i;
const fv = (c: any, ...ks: string[]) => { for (const k of ks) { const x = (c.alert as any[]).find(a => a[0].toUpperCase() === k); if (x && x[1]) return String(x[1]); } return undefined; };
const toIso = (s?: string) => { if (!s) return undefined; const m = s.match(/(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d(?::\d\d)?)/); return m ? new Date(`${m[1]}T${m[2].length === 5 ? m[2] + ":00" : m[2]}Z`).toISOString() : undefined; };
const hostOf = (c: any) => { const h = fv(c, "HOST", "DEVICE", "ENDPOINT", "SERVER"); if (!h || /MAIL-GW|gateway/i.test(h)) return undefined; const m = h.match(/^((?=[\w-]*[A-Za-z])[A-Za-z0-9][\w-]*\d[\w-]*)(?![\w-])/); /* a host name has a letter: "14 servers (SRV-FS-*)" is a count, not a host */ return m ? { name: m[1].toUpperCase(), ip: (h.match(/\((\d{1,3}(?:\.\d{1,3}){3})\)/) ?? [])[1] } : undefined; };
/** "MAIL-GW · mx1.corp.example" → "MAIL-GW" (Splunk host = the reporting device); counts and descriptions → "" */
const hostTok = (h?: string) => { const t = (h ?? "").split(/\s+[·(]|,\s/)[0].trim(); return /^[A-Za-z][\w.-]*$/.test(t) ? t : ""; };
const userOf = (c: any) => (fv(c, "USER", "ACCOUNT") ?? "").replace(/\s*\(.*$/, "").replace(/^CORP\\\\?/i, "") || undefined;
const familyOfCase = (c: any): PAlert["family"] => /phish|email|bec/i.test(c.cat + " " + (c.grp ?? "")) || fv(c, "FROM", "SUBJECT") ? "email" : /web|api|waf|sql|xss/i.test(c.cat + " " + (c.grp ?? "")) ? "web" : "endpoint";

export function buildCaseDesk(raw: any[]) {
  /* one company clock: move every case (and every date inside it) onto the Dark Souls calendar */
  const cases = alignCases(raw, c => { const t = toIso(fv(c, "TIME")); return t ? Date.parse(t) : undefined; });
  const alerts: PAlert[] = []; const ev: Record<string, any> = {}; const logs: any[] = []; const emails: any[] = []; const hosts: Record<string, any> = {}; const intel: any[] = []; const sandbox: Record<string, any> = {};
  for (const c of cases) {
    const k = `CD#${c.id}`, code = c.verdict[0] as string, v = BIN[code] ?? "TP";
    /* a case with no TIME field gets a working-hours slot on the company calendar, spread by its position */
    const t = toIso(fv(c, "TIME")) ?? new Date(Math.floor((COMPANY_START + (cases.indexOf(c) / cases.length) * (COMPANY_END - COMPANY_START)) / 864e5) * 864e5 + 9.5 * 36e5).toISOString();
    const host = hostOf(c), user = userOf(c);
    const fam = familyOfCase(c);
    const ua = (fv(c, "USER ACTION") ?? "").toLowerCase(), gw = (fv(c, "GATEWAY", "ACTION", "DEVICE ACTION") ?? "").toLowerCase();
    const pb: Record<string, any> = { family: fam };
    if (fam === "email") {
      if (fv(c, "URL") || /https?:/i.test(JSON.stringify(c.obs))) pb.hasLink = true; else pb.hasLink = false;
      pb.hasAttach = !!fv(c, "ATTACHMENT");
      if (gw) pb.delivered = /deliver|inbox|allowed/.test(gw) && !/blocked|quarantin|rejected|junk/.test(gw.split(";")[0]);
      if (ua) pb.opened = /none|not opened|no click|reported|quarantined before|did not/.test(ua) ? false : /click|open|submit|ran|enter|replied|download|scan/.test(ua) ? true : undefined;
    } else if (gw) pb.blocked = /block|quarantin|denied|prevent|stopped|isolated/.test(gw) ? true : /allow|permit|detected only|audit/.test(gw) ? false : undefined;
    const iocs = v === "TP" ? (c.obs as any[]).filter(o => IOC_T.test(o[0])).map(o => String(o[1])).filter(x => x.length > 2).slice(0, 8) : [];
    const mitre = (c.mitre ?? []).map((m: string) => m.split(" ")[0]).filter((m: string) => /^T\d{4}(\.\d{3})?$/.test(m));
    alerts.push({ k, sc: `CD-${CD_TIERS[c.tier ?? 0]}`, id: Number(String(c.n ?? 0)) || 0, rule: c.rule || c.title, sev: c.sev, type: c.grp ?? c.cat.split(":")[0], t, ev: null,
      f: [...(c.alert as any[]).filter(a => !/^(ALERT|SEVERITY|TIME)$/i.test(a[0])).map(a => [a[0].toLowerCase().replace(/ /g, "_"), String(a[1])] as [string, string]), ["datasource", c.src ?? ""]],
      mitre, role: (c.tier ?? 0) >= 2 ? "Incident Responder" : "Security Analyst", diff: CD_TIERS[c.tier ?? 0], l1: c.lead, pb, family: fam,
      truth: { v, vc: code, esc: undefined as any, iocs, ents: [host?.name, user].filter(Boolean) as string[], why: c.why, acts: (c.path ?? []).map((p: string[]) => `${p[0]}: ${p[1]}`).join(" · "), ar: c.ar, hint: c.notice, kind: code === "BTP" ? "authorised" : undefined } as any });
    (alerts[alerts.length - 1] as any).cd = c.id; (alerts[alerts.length - 1] as any).cat = c.cat; (alerts[alerts.length - 1] as any).label = (c.ed === "s" ? "S-" : "A-") + String(c.n).padStart(3, "0");
    ev[k] = { id: c.id, title: c.title, lead: c.lead, notice: c.notice, tasks: c.tasks, path: c.path, lesson: c.lesson, src: c.src, rawsrc: c.rawsrc, raw: c.raw, view: c.view, view2: c.view2, vc: code, vtext: c.verdict[1], obs: c.obs, cat: c.cat, tags: c.tags };
    /* Log Search events */
    const base = { case: c.id, host: host?.name ?? hostTok(fv(c, "HOST")), user: user ?? "", sourcetype: "casedesk:raw", source: c.rawsrc ?? c.src ?? "case evidence" };
    (c.raw ?? []).forEach((line: string, i: number) => logs.push({ ...base, t, n: i, _raw: line }));
    for (const view of [c.view, c.view2]) {
      if (!view) continue;
      const vt = `casedesk:${view.k}`;
      if (Array.isArray(view.rows) && Array.isArray(view.cols)) view.rows.forEach((r: any[], i: number) => logs.push({ ...base, sourcetype: vt, source: view.win ?? view.k, t, n: 100 + i, ...Object.fromEntries(view.cols.map((col: string, j: number) => [String(col).replace(/[^\w.]/g, "_"), Array.isArray(r[j]) ? r[j][0] : r[j]])), _raw: view.cols.map((col: string, j: number) => `${col}=${Array.isArray(r[j]) ? r[j][0] : r[j]}`).join(" ") }));
      if (Array.isArray(view.ev)) view.ev.forEach((e: any[], i: number) => logs.push({ ...base, sourcetype: vt, source: view.win ?? "timeline", t, n: 200 + i, when: e[0], log_source: e[1], _raw: `${e[0]} ${e[1]} ${e[2]}` }));
      if (Array.isArray(view.packets)) view.packets.forEach((p: any[], i: number) => logs.push({ ...base, sourcetype: "casedesk:pcap", source: view.win, t, n: 300 + i, src_ip: p[2], dest_ip: p[3], proto: p[4], _raw: p.join(" ") }));
      if (view.k === "edr" && host) {
        const H = (hosts[host.name] ??= { name: host.name, ip: host.ip, procs: [], net: [], term: [], web: [], cases: [] });
        H.cases.push(c.id);
        (view.tree ?? []).forEach((p: any[], i: number) => H.procs.push({ case: c.id, t, i, name: p[0], note: p[1], st: p[2], parent: i ? view.tree[i - 1][0] : "" }));
        (view.kids ?? []).forEach((p: any[]) => (/^\d{1,3}(\.\d{1,3}){3}|:\d+$/.test(p[0]) ? H.net : H.procs).push({ case: c.id, t, name: p[0], st: p[1], parent: view.tree?.[view.kidof ?? 0]?.[0] ?? "" }));
      }
      if (view.k === "email") emails.push({ k, case: c.id, t, hdr: view.hdr, body: view.body, checks: view.checks, title: view.t });
      if (view.k === "ti" && view.ioc) intel.push({ case: c.id, t, value: view.ioc, type: view.type, verdict: view.verdict, score: view.score, facts: view.facts, tags: view.tags });
      if (view.k === "sandbox" && view.file) sandbox[`cd-${c.id}-${view.file}`] = { file: view.file, meta: view.meta, verdict: view.verdict, score: view.score, sigs: (view.sigs ?? []).map((s: any[]) => [s[0], s[1] === "info" ? "warn" : s[1]]), procs: (view.procs ?? []).map((p: any) => Array.isArray(p) ? [p[0] ?? 0, p[1] ?? p[0], p[2] ?? "", p[3] ?? "ok"] : [0, String(p), "", "ok"]), net: view.net ?? [], case: c.id };
    }
    if (host) {
      const H = (hosts[host.name] ??= { name: host.name, ip: host.ip, procs: [], net: [], term: [], web: [], cases: [] });
      if (!H.cases.includes(c.id)) H.cases.push(c.id);
      const cmd = fv(c, "CMDLINE", "COMMAND", "COMMAND LINE", "PROCESS"); if (cmd) H.term.push({ case: c.id, t, cmd, user });
      const url = fv(c, "URL"); if (url) H.web.push({ case: c.id, t, url, user });
      const net = fv(c, "NETWORK", "DEST", "DESTINATION"); if (net) H.net.push({ case: c.id, t, name: net, st: "" });
    }
    if (fam === "email" && !emails.some(e => e.k === k) && fv(c, "FROM")) emails.push({ k, case: c.id, t, hdr: (c.alert as any[]).filter(a => /^(FROM|TO|USER|SUBJECT|AUTH|URL|ATTACHMENT|GATEWAY|RECIPIENTS|USER ACTION)$/i.test(a[0])).map(a => [a[0] === "USER" ? "To" : a[0].charAt(0) + a[0].slice(1).toLowerCase(), a[1]]), body: null, raw: c.raw, title: fv(c, "SUBJECT") ?? c.title });
  }
  const scenarios = CD_TIERS.map((n, i) => ({ id: `CD-${n}`, title: `CaseDesk ${n} queue (${cases.filter(c => (c.tier ?? 0) === i).length} alerts)`, level: n, tier: n, cat: "CaseDesk", start: null, dur: 0, blurb: `Every CaseDesk ${n} case as a queue alert, with its own evidence in Log Search (index=casedesk), the EDR, the email gateway, intel and the sandbox.`, notes: [], skills: [], queue: true }));
  return { alerts, scenarios, ev, logs, emails, hosts, intel, sandbox };
}
