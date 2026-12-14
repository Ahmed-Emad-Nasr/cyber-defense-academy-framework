/* © 2026 Ahmed Emad Eldeen Nasr — SOC Workbench. Runs fully in the browser; progress is kept in this browser only. */
(function () {
"use strict";
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const KEY = "soc-wb-v1";
let S, storageWarning = ""; try { S = JSON.parse(localStorage.getItem(KEY) || "null") } catch (e) { storageWarning = "Saved progress could not be read and has not been overwritten."; console.error(storageWarning, e); } S = S || { runs: [], labs: {}, customs: [], log: {}, name: "" };
let storageLocked = !!storageWarning;
const save = () => { if (storageLocked) { toast(storageWarning || "Progress storage is unavailable; export your work before leaving."); return false; } try { localStorage.setItem(KEY, JSON.stringify(S)); return true; } catch (e) { storageLocked = true; storageWarning = "Progress could not be saved. Check browser storage and export your work."; console.error(storageWarning, e); toast(storageWarning); return false; } };
const APP = () => $("#app");
const norm = s => String(s || "").trim().toLowerCase().replace(/\s+/g, " ");
const toast = t => { const d = document.createElement("div"); d.className = "toast"; d.setAttribute("role", "status"); d.textContent = t; document.body.appendChild(d); setTimeout(() => d.remove(), 2600) };
function rng(seed) { let x = seed >>> 0 || 1; return () => (x = (x * 1664525 + 1013904223) >>> 0) / 4294967296 }
const pick = (r, a) => a[Math.floor(r() * a.length)];
async function sha(t) { const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)); return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("") }
function dl(name, text, type = "text/plain") { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000) }
const fmt = m => { const h = 8 + Math.floor((55 + m) / 60), mm = (55 + m) % 60; return `${String(h).padStart(2, "0")}:${String(mm).padStart(2, "0")}` };
const pass = (k, ok) => { S.labs[k] = S.labs[k] || { tries: 0, ok: false }; S.labs[k].tries++; if (ok) S.labs[k].ok = true; save() };

/* ================================================================ home */
const CARDS = [
  ["sim", "Incident simulations", "Alerts arrive over time; 11 investigation tools; decisions with business consequences; personas; SLA timers; scored with a rubric and a replay.", "#/sims"],
  ["fatigue", "Alert-fatigue queue", "200 alerts, 3 real. Mixed time zones and a late log source. Find them before the timer runs out.", "#/fatigue"],
  ["det", "Detection lab · Sigma", "Write a rule, test it on 15 labelled events: what it caught, what it missed, how many false positives.", "#/det"],
  ["yara", "Detection lab · YARA", "Match a malware family across three variants and nothing clean.", "#/yara"],
  ["suri", "Detection lab · Suricata", "Rules against HTTP and DNS events with sticky buffers.", "#/suri"],
  ["ioc", "IOC extraction", "Pull the real indicators out of a free-text intel report — and leave the victims out.", "#/ioc"],
  ["triage", "Static malware triage", "Hashes, sections, imports and strings of a simulated sample. Answer with flags.", "#/triage"],
  ["purple", "Purple team", "Run a simulated technique and see which logs would show it with your logging settings.", "#/purple"],
  ["scripts", "Scripting challenges", "Analyse logs with Python or PowerShell; submit the flag; compare with reference code.", "#/scripts"],
  ["tabletop", "Tabletop exercises", "Three facilitated scenarios with timed injects, role prompts, and model answers.", "#/tabletop"],
  ["pir", "Post-incident review", "Root cause, lessons and owned actions, checked against a rubric.", "#/pir"],
  ["builder", "Scenario builder", "Write your own scenario without code; play it here; export or import it as a file.", "#/builder"],
  ["class", "Class analytics", "Load progress files from several learners: weakest skill, slowest phase.", "#/class"],
  ["cert", "Certificate", "A practice certificate with a verification code when you reach the requirements.", "#/cert"]
];
function home() {
  const runs = S.runs.length, labs = Object.values(S.labs).filter(x => x.ok).length;
  APP().innerHTML = `${storageWarning ? `<p class="badt" role="alert">${esc(storageWarning)} Clear or restore this app's saved progress before continuing.</p>` : ""}<div class="hero"><div><h1>SOC Workbench</h1><p class="mut">Hands-on incident response: tools, time pressure, people and decisions — the parts of the job a quiz cannot test. Every scenario uses fictional data and new values on every attempt.</p></div>
  <div class="stat"><b>${runs}</b><span>scenario runs</span></div><div class="stat"><b>${labs}</b><span>labs passed</span></div></div>
  <div class="cards">${CARDS.map(([k, t, d, h]) => `<a class="card" href="${h}"><b>${t}</b><span>${d}</span></a>`).join("")}</div>
  <p class="mut small">Group mode (each learner playing L1, L2 and IR lead in the same incident) needs a shared server, which this page does not have. Run the tabletop exercise on one shared screen instead, or play the same scenario separately and compare replays.</p>`;
}

/* ================================================================ simulations */
function scenList() { return WB.scenarios.concat(S.customs.map(c => Object.assign({ custom: 1 }, c))) }
function sims() {
  APP().innerHTML = `<h1>Incident simulations</h1><p class="mut">Each query, call or message moves the clock forward. Alerts keep arriving, and some only appear if you do not act in time.</p>
  <div class="cards">${scenList().map(s => `<a class="card" href="#/sim/${s.id}"><b>${esc(s.title)}</b><span>${esc(s.level || "Custom")} · ${esc((s.brief || "").slice(0, 150))}</span>${bestOf(s.id)}</a>`).join("")}</div>`;
}
function bestOf(id) { const r = S.runs.filter(x => x.sid === id); if (!r.length) return ""; return `<span class="pill">Best ${Math.max(...r.map(x => x.total))}/100 · ${r.length} run${r.length > 1 ? "s" : ""}</span>` }
let R = null, SC = null;
function startSim(id) {
  const base = scenList().find(s => s.id === id); if (!base) return home();
  const seed = Date.now() % 1e9, r = rng(seed), map = {};
  Object.entries(WB.pools).forEach(([k, a]) => map[k] = pick(r, a));
  let js = JSON.stringify(base); Object.entries(map).forEach(([k, v]) => js = js.split("{" + k + "}").join(v));
  SC = JSON.parse(js);
  R = { sid: id, seed, map, clock: 0, log: [], ev: {}, coc: {}, hold: false, chat: {}, dec: {}, tickets: [], sbx: {}, impact: 0, tri: {}, sev: {}, ans: {}, tab: "alerts", pf: "", sel: null, notify: null, report: "", calls: 0 };
  location.hash = "#/run";
}
const vis = a => a.at <= R.clock && !(a.unless && R.dec[a.unless] != null && R.dec[a.unless] <= a.at);
function act(min, label) { R.clock += min; R.log.push([R.clock, label]); tickets(); }
function tickets() { R.tickets.forEach(t => { if (!t.done && R.clock >= t.due) { t.done = true; R.log.push([t.due, "IT confirmed: " + t.a]); const d = matchDec(t.a); if (d && R.dec[d.id] == null) { R.dec[d.id] = t.due; if (d.impact) R.impact += d.impact } toast("Ticket done: " + t.a) } }) }
function matchDec(text) { const w = s => new Set(norm(s).split(/\W+/).filter(x => x.length > 3)); const a = w(text); let best = null, n = 0; (SC.decisions || []).forEach(d => { const k = [...w(d.label)].filter(x => a.has(x)).length; if (k > n) { n = k; best = d } }); return n >= 2 ? best : null }
const TABS = [["alerts", "Alerts"], ["mail", "Message trace"], ["proxy", "Proxy & DNS"], ["pcap", "PCAP viewer"], ["sandbox", "Sandbox"], ["cmdb", "Assets (CMDB)"], ["vuln", "Vulnerabilities"], ["iam", "IAM console"], ["cloud", "Cloud (CloudTrail)"], ["dlp", "DLP · CASB · WAF"], ["itsm", "Ticketing"], ["chat", "People"], ["evidence", "Evidence"], ["decide", "Decisions"]];
function run() {
  if (!R) return sims();
  const al = (SC.alerts || []).filter(vis), pend = (SC.chat || []).filter(c => c.at <= R.clock && R.chat[c.p + c.at] == null).length;
  const sla = (SC.sla || []).map(([n, m], i) => { const done = i === 0 ? Object.keys(R.tri).length > 0 : (SC.decisions || []).some(d => d.by && R.dec[d.id] != null && R.dec[d.id] <= d.by); const left = m - R.clock; return `<div class="sla ${done ? "ok" : left < 0 ? "bad" : left < 10 ? "warn" : ""}"><span>${esc(n)}</span><b>${done ? "met" : left < 0 ? `breached ${-left} min` : `${left} min left`}</b></div>` }).join("");
  APP().innerHTML = `<div class="simhead"><div><h1>${esc(SC.title)}</h1><p class="mut">${esc(SC.brief)}</p></div>
   <div class="clock"><b>${fmt(R.clock)}</b><span>game clock · +${R.clock} min</span><div class="acts"><button class="btn sm" data-wait="5">Wait 5 min</button><button class="btn sm" data-wait="15">Wait 15 min</button><button class="btn sm pri" data-go="finish">Finish &amp; report</button></div></div></div>
   <div class="simgrid"><nav class="tabs" role="tablist">${TABS.filter(([k]) => k === "alerts" || k === "evidence" || k === "decide" || k === "chat" || k === "itsm" || SC[k] || (k === "proxy" && SC.proxy)).map(([k, t]) => `<button role="tab" aria-selected="${R.tab === k}" data-tab="${k}">${t}${k === "alerts" ? ` <i class="n">${al.length}</i>` : k === "chat" && pend ? ` <i class="n hot">${pend}</i>` : ""}</button>`).join("")}</nav>
   <section class="panel" id="tool">${tool(R.tab)}</section>
   <aside class="side"><h3>SLA timers</h3>${sla || '<p class="mut small">None.</p>'}<h3>Business impact</h3><p class="impact ${R.impact ? "bad" : ""}">${R.impact ? R.impact.toLocaleString() + " USD" : "none so far"}</p><h3>Your actions</h3><ol class="log">${R.log.slice(-8).map(([t, l]) => `<li><b>${fmt(t)}</b> ${esc(l)}</li>`).join("") || '<li class="mut">Nothing yet.</li>'}</ol></aside></div>`;
}
function rowsTable(cols, rows, evcol, filter) {
  const f = norm(filter); const rs = rows.filter(r => !f || norm(r.join(" ")).includes(f));
  return `<div class="tw"><table><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}<th></th></tr></thead><tbody>${rs.map(r => { const e = evcol != null ? r[evcol] : null; const shown = evcol != null ? r.slice(0, evcol) : r; return `<tr>${shown.map(c => `<td>${esc(c)}</td>`).join("")}<td>${`<button class="btn xs" data-addev="${esc(e || "")}" data-what="${esc(shown.join(" · ").slice(0, 140))}">Add to evidence</button>`}</td></tr>` }).join("")}</tbody></table></div>`;
}
const searchBar = (ph) => `<div class="sbar"><input id="q" value="${esc(R.pf)}" placeholder="${ph}" aria-label="Search"><button class="btn sm" data-search="1">Search (2 min)</button></div>`;
function tool(k) {
  const d = SC[k];
  if (k === "alerts") {
    const al = (SC.alerts || []).filter(vis).slice().reverse();
    return `<h2>Alert queue</h2>${al.map(a => `<article class="alert ${a.sev.toLowerCase()}"><div class="ah"><span class="sev">${a.sev}</span><b>${esc(a.title)}</b><span class="mut small">${fmt(a.at)} · ${esc(a.src)}</span></div><p>${esc(a.text)}</p>
      <div class="acts"><label class="small">Severity <select data-sev="${a.id}">${["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(s => `<option ${((R.sev[a.id] || a.sev) === s) ? "selected" : ""}>${s}</option>`).join("")}</select></label>
      ${R.tri[a.id] ? `<span class="pill">${R.tri[a.id] === "esc" ? "Escalated" : "Closed as benign"}</span>` : `<button class="btn xs pri" data-tri="${a.id}" data-v="esc">Investigate / escalate</button><button class="btn xs" data-tri="${a.id}" data-v="close">Close as benign</button>`}</div></article>`).join("") || '<p class="mut">No alerts yet. Wait or look around.</p>'}`;
  }
  if (k === "mail") return `<h2>Message trace</h2><p class="mut small">Who received the message, who opened it, and the headers.</p>${searchBar("sender, subject, recipient…")}${rowsTable(["Time", "From", "To", "Subject", "Attachment", "Status"], d.rows.map(r => r.slice(0, 6).concat([d.ev[r[6]] || ""])), 6, R.pf)}
    <h3>Header analysis</h3><div class="acts">${Object.keys(d.headers).map(m => `<button class="btn sm" data-hdr="${m}">Message ${m}</button>`).join("")}</div>${R.hdr ? `<div class="tw"><table><tbody>${d.headers[R.hdr].map(([a, b]) => `<tr><th>${esc(a)}</th><td>${esc(b)}</td></tr>`).join("")}</tbody></table></div><button class="btn xs" data-addev="${d.ev[R.hdr] || ""}" data-what="Headers of message ${R.hdr}">Add headers to evidence</button>` : ""}
    <h3>Call the user</h3><button class="btn sm" data-call="1">Call ${esc(SC.call ? SC.call.who : "user")} (${SC.call ? SC.call.cost : 5} min)</button>${R.calls ? `<pre class="code">${esc(SC.call.text)}</pre>` : ""}`;
  if (k === "proxy") {
    const rows = d.rows.concat(d.late && R.clock >= d.late.at ? d.late.rows : []);
    return `<h2>Proxy &amp; DNS</h2><p class="note">${esc(d.note || "")}${d.late ? (R.clock >= d.late.at ? " " + esc(d.late.msg) : " Some proxy logs may still be in transit.") : ""}</p>${searchBar("domain, host, user, URL…")}<h3>Proxy</h3>${rowsTable(["Time (local)", "Host", "User", "Request", "Domain", "Action", "Size"], rows.map(r => r.length > 7 ? r : r.concat([""])), 7, R.pf)}<h3>DNS (UTC)</h3>${rowsTable(["Time", "Client", "Query", "Answer"], d.dns.map(r => r.concat([""])), 4, R.pf)}`;
  }
  if (k === "pcap") {
    const pk = d.packets.filter(p => pfilter(p, R.pcf || ""));
    const sel = d.packets.find(p => p[0] === R.sel);
    return `<h2>PCAP viewer · ${esc(d.file)}</h2><p class="mut small">Filters: http, dns, tls, tcp · ip.addr==X · ip.src==X · ip.dst==X · frame contains "text" · combine with &amp;&amp;</p><div class="sbar"><input id="pcf" value="${esc(R.pcf || "")}" placeholder='e.g. http && ip.addr==10.40.3.17' aria-label="Display filter"><button class="btn sm" data-pcf="1">Apply (1 min)</button></div>
      <div class="tw"><table class="pk"><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Len</th><th>Info</th></tr></thead><tbody>${pk.map(p => `<tr class="${p[0] === R.sel ? "on" : ""}" data-pk="${p[0]}" tabindex="0">${p.slice(0, 7).map(c => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>
      ${sel ? `<div class="acts"><button class="btn sm" data-follow="${sel[7]}">Follow stream ${sel[7]} (2 min)</button></div>` : '<p class="mut small">Select a packet to follow its stream.</p>'}${R.stream ? `<pre class="code">${esc(d.streams[R.stream])}</pre><button class="btn xs" data-addev="${d.ev[R.stream] || ""}" data-what="PCAP stream ${R.stream}">Add stream to evidence</button>` : ""}`;
  }
  if (k === "sandbox") return `<h2>Sandbox detonation</h2><p class="mut small">Detonating takes analysis time; you can keep working and come back.</p>${Object.entries(d).map(([n, x]) => { const st = R.sbx[n]; return `<article class="box"><b>${esc(n)}</b> ${st == null ? `<button class="btn xs pri" data-det="${esc(n)}">Detonate (1 min)</button>` : R.clock < st ? `<span class="pill">running — ready at ${fmt(st)}</span>` : `<span class="pill ${x.score > 50 ? "bad" : "ok"}">${esc(x.verdict)} · ${x.score}/100</span>
    <div class="cols"><div><h4>Processes</h4><ul>${x.procs.map(p => `<li>${esc(p)}</li>`).join("")}</ul></div><div><h4>Network</h4><ul>${x.net.map(p => `<li>${esc(p)}</li>`).join("") || "<li>none</li>"}</ul></div><div><h4>Signatures</h4><ul>${x.sigs.map(p => `<li>${esc(p)}</li>`).join("") || "<li>none</li>"}</ul></div></div><button class="btn xs" data-addev="${x.ev || ""}" data-what="Sandbox report ${esc(n)}">Add report to evidence</button>`}</article>` }).join("")}`;
  if (k === "cmdb") return `<h2>Asset inventory (CMDB)</h2><p class="mut small">Ownership and criticality change how severe an alert is.</p>${Object.entries(d).map(([n, a]) => `<article class="box"><b>${esc(n)}</b> <span class="pill ${a.crit === "Critical" || a.crit === "High" ? "bad" : ""}">${esc(a.crit)}</span><p class="small">${esc(a.role)} · owner ${esc(a.owner)} · ${esc(a.dept)} · ${esc(a.os)} · last patch ${esc(a.patch)} · ${esc(a.loc)}</p>${a.note ? `<p class="note">${esc(a.note)}</p>` : ""}</article>`).join("")}`;
  if (k === "vuln") return `<h2>Vulnerability scanner</h2>${Object.entries(d).map(([n, v]) => `<h3>${esc(n)}</h3>${rowsTable(["ID", "Finding", "Severity", "Used in this attack?"], v.map(r => r.concat([""])), 4, "")}`).join("")}`;
  if (k === "iam") return `<h2>IAM console</h2>${Object.entries(d).map(([n, u]) => `<article class="box"><b>${esc(n)}</b> <span class="small mut">${esc(u.disp)}</span><p class="small">Groups: ${u.groups.map(esc).join(", ")} · Last logon: ${esc(u.last)} · MFA: ${esc(u.mfa)} · ${esc(u.status)}</p><p class="small">Sessions: ${u.sessions.map(esc).join(" · ")}</p><button class="btn xs" data-addev="${u.ev || ""}" data-what="IAM record ${esc(n)}">Add to evidence</button></article>`).join("")}<p class="mut small">Account actions (revoke, reset, disable) are under Decisions or via a ticket to the AD team.</p>`;
  if (k === "cloud") return `<h2>Cloud audit log (CloudTrail-style)</h2>${searchBar("user, event, IP…")}${rowsTable(["Time", "Identity", "Event", "Source IP", "Region", "Result"], d.rows.map((r, i) => r.concat([d.ev[i] || ""])), 6, R.pf)}`;
  if (k === "dlp") return `<h2>DLP · CASB · WAF</h2>${rowsTable(["Time", "Source", "Who", "Event", "Volume", "Result"], d.rows.map(r => r.length > 6 ? r : r.concat([""])), 6, "")}`;
  if (k === "itsm") { const t = SC.itsm || { teams: { "IT Ops": ["Generic request"] }, delay: 10 }; return `<h2>Ticketing (ITSM)</h2><p class="mut small">Some actions are done by other teams. A ticket takes about ${t.delay} minutes.</p>${Object.entries(t.teams).map(([team, acts]) => `<h3>${esc(team)}</h3><div class="acts">${acts.map(a => `<button class="btn sm" data-ticket="${esc(team)}|${esc(a)}">${esc(a)}</button>`).join("")}</div>`).join("")}<h3>Your tickets</h3><ul>${R.tickets.map(x => `<li>${esc(x.team)}: ${esc(x.a)} — ${x.done ? "done" : "due " + fmt(x.due)}</li>`).join("") || "<li class=mut>None.</li>"}</ul>` }
  if (k === "chat") { const cs = (SC.chat || []).filter(c => c.at <= R.clock); return `<h2>People</h2><p class="mut small">Pick the reply you would send. Each person needs a different kind of answer.</p>${cs.map(c => { const p = WB.personas[c.p] || { name: c.p, role: "" }, key = c.p + c.at, a = R.chat[key]; return `<article class="msg"><div class="who"><i>${esc((p.av || "?"))}</i><b>${esc(p.name.replace(/\{USER\}/g, R.map.USER))}</b><span class="mut small">${esc(p.role)} · ${fmt(c.at)}</span></div><p>${esc(c.q)}</p>${a == null ? `<div class="opts">${c.opts.map((o, i) => `<button class="btn sm opt" data-reply="${key}|${i}">${esc(o[0])}</button>`).join("")}</div>` : `<p class="you"><b>You:</b> ${esc(c.opts[a][0])}</p><p class="small ${c.opts[a][1] >= 3 ? "okt" : "badt"}">${esc(c.opts[a][2])}</p>`}</article>` }).join("") || '<p class="mut">No messages yet.</p>'}` }
  if (k === "evidence") { const items = Object.entries(R.coc); return `<h2>Evidence &amp; chain of custody</h2><p class="mut small">Every item needs who collected it, where it is stored, and a hash or reference.</p>${items.map(([id, c]) => `<article class="box"><b>${esc(c.what)}</b><p class="small mut">added ${fmt(c.t)}</p><div class="coc"><label>Collected by <input data-coc="${id}|by" value="${esc(c.by || "")}"></label><label>Hash / reference <input data-coc="${id}|hash" value="${esc(c.hash || "")}"></label><label>Stored at <input data-coc="${id}|loc" value="${esc(c.loc || "")}"></label></div></article>`).join("") || '<p class="mut">Nothing collected yet. Use "Add to evidence" in the tools.</p>'}<label class="chk"><input type="checkbox" data-hold="1" ${R.hold ? "checked" : ""}> Legal hold placed on logs, images and mailboxes</label>` }
  if (k === "decide") return `<h2>Decisions</h2><p class="mut small">Containment trades security against business. Some choices cost money or evidence.</p>${(SC.decisions || []).map(x => `<article class="box"><b>${esc(x.label)}</b> <span class="small mut">${x.cost} min${x.by ? ` · best before ${fmt(x.by)}` : ""}</span> ${R.dec[x.id] != null ? `<span class="pill">done at ${fmt(R.dec[x.id])}</span>` : `<button class="btn xs pri" data-dec="${x.id}">Do it</button>`}</article>`).join("")}`;
  return "";
}
function pfilter(p, f) {
  if (!f.trim()) return true;
  return f.split("&&").every(c => { c = c.trim(); let m;
    if ((m = c.match(/^ip\.addr\s*==\s*(\S+)$/))) return p[2] === m[1] || p[3] === m[1];
    if ((m = c.match(/^ip\.src\s*==\s*(\S+)$/))) return p[2] === m[1];
    if ((m = c.match(/^ip\.dst\s*==\s*(\S+)$/))) return p[3] === m[1];
    if ((m = c.match(/^frame contains\s+"(.+)"$/))) return norm(p.join(" ")).includes(norm(m[1]));
    if (/^(http|dns|tls|tcp)$/i.test(c)) return p[4].toLowerCase() === c.toLowerCase() || (c.toLowerCase() === "tcp" && ["HTTP", "TLS", "TCP"].includes(p[4]));
    return norm(p.join(" ")).includes(norm(c)) });
}
function finish() {
  if (!R) return sims();
  APP().innerHTML = `<h1>Report: ${esc(SC.title)}</h1><p class="mut">Answer from what you found. Values are different on every run.</p>
  <section class="panel">${(SC.questions || []).map((q, i) => `<label class="fld">${esc(q[0])}<input data-ans="${i}" value="${esc(R.ans[i] || "")}"></label>`).join("")}
  ${SC.notify ? `<fieldset class="fld"><legend>${esc(SC.notify.ask)}</legend>${SC.notify.opts.map((o, i) => `<label class="chk"><input type="radio" name="nt" value="${i}" ${R.notify === i ? "checked" : ""}> ${esc(o)}</label>`).join("")}</fieldset>` : ""}
  <label class="fld">Incident summary for the report (what, impact, actions)<textarea id="rep" rows="5">${esc(R.report)}</textarea></label>
  <div class="acts"><button class="btn" data-go="back">Back to the incident</button><button class="btn pri" data-go="score">Submit and score</button></div></section>`;
}
function score() {
  const nq = (SC.questions || []).length || 1, keys = SC.key || [];
  const qOk = (SC.questions || []).map((q, i) => norm(R.ans[i]) === norm(q[1]));
  const evOk = keys.map(k => !!R.ev[k]);
  const why = [];
  let evd = 40 * 0.6 * qOk.filter(Boolean).length / nq + (keys.length ? 40 * 0.4 * evOk.filter(Boolean).length / keys.length : 16);
  qOk.forEach((ok, i) => { if (!ok) why.push(`Evidence: "${SC.questions[i][0]}" — expected ${SC.questions[i][1]}.`) });
  keys.forEach((k, i) => { if (!evOk[i]) why.push(`Evidence: key item ${k} was never added to evidence.`) });
  const goods = (SC.decisions || []).filter(d => d.good), w = goods.length || 1; let con = 0;
  goods.forEach(d => { const t = R.dec[d.id]; if (t == null) why.push(`Containment: not done — ${d.label}. ${d.why}`); else if (d.by && t > d.by) { con += 15 / w; why.push(`Containment: "${d.label}" was late (${fmt(t)}, needed before ${fmt(d.by)}).`) } else con += 30 / w });
  (SC.decisions || []).filter(d => !d.good && R.dec[d.id] != null).forEach(d => { con -= 8; why.push(`Containment: harmful choice — ${d.label}. ${d.why}`) });
  con = Math.max(0, Math.min(30, con));
  const cs = SC.chat || []; let com = cs.length ? 15 * cs.reduce((s, c) => s + (R.chat[c.p + c.at] != null ? c.opts[R.chat[c.p + c.at]][1] : 0), 0) / (3 * cs.length) : 15;
  cs.forEach(c => { const a = R.chat[c.p + c.at]; if (a == null) why.push(`Communication: no reply to ${WB.personas[c.p] ? WB.personas[c.p].name.replace(/\{USER\}/g, R.map.USER) : c.p}.`); else if (c.opts[a][1] < 3) why.push(`Communication: ${c.opts[a][2]}`) });
  const coc = Object.values(R.coc), cocOk = coc.length && coc.every(c => c.by && c.hash && c.loc);
  let doc = (cocOk ? 5 : 0) + (R.hold ? 3 : 0) + (SC.notify ? (R.notify === SC.notify.ok ? 4 : 0) : 4) + (norm(R.report).length > 80 ? 3 : 0);
  if (!cocOk) why.push("Documentation: chain of custody incomplete (collected by, hash/reference, storage) for at least one item.");
  if (!R.hold) why.push("Documentation: no legal hold recorded.");
  if (SC.notify && R.notify !== SC.notify.ok) why.push(`Documentation: notification decision — model answer: ${SC.notify.opts[SC.notify.ok]}.`);
  if (norm(R.report).length <= 80) why.push("Documentation: the summary is too short to be useful.");
  const firstTri = Object.keys(R.tri).length ? Math.min(...R.log.filter(l => /^Triage/.test(l[1])).map(l => l[0])) : null;
  const contT = (SC.decisions || []).filter(d => d.by && R.dec[d.id] != null).map(d => R.dec[d.id]);
  const res = { sid: R.sid, title: SC.title, t: Date.now(), ev: Math.round(evd), con: Math.round(con), com: Math.round(com), doc: Math.round(doc), impact: R.impact, triage: firstTri, contain: contT.length ? Math.min(...contT) : null, end: R.clock };
  res.total = res.ev + res.con + res.com + res.doc;
  (SC.alerts || []).filter(a => a.noise && R.tri[a.id] === "esc").forEach(a => why.push(`Triage: escalated noise — "${a.title}".`));
  S.runs.push(res); save();
  APP().innerHTML = `<h1>Result: ${res.total}/100</h1><p class="mut">${esc(SC.title)} · finished at ${fmt(R.clock)} · business impact ${R.impact.toLocaleString()} USD</p>
  <div class="rub">${[["Evidence", res.ev, 40], ["Containment", res.con, 30], ["Communication", res.com, 15], ["Documentation", res.doc, 15]].map(([n, v, m]) => `<div><span>${n}</span><b>${v}/${m}</b><i style="width:${100 * v / m}%"></i></div>`).join("")}</div>
  <h2>Why points dropped</h2><ul class="why">${why.map(x => `<li>${esc(x)}</li>`).join("") || "<li>Nothing — a clean run.</li>"}</ul>
  <h2>Replay: your path next to the model path</h2><div class="cols2"><div><h3>You</h3><ol class="log">${R.log.map(([t, l]) => `<li><b>${fmt(t)}</b> ${esc(l)}</li>`).join("")}</ol></div><div><h3>Model</h3><ol class="log">${(SC.model || []).map(l => `<li>${esc(l)}</li>`).join("")}</ol></div></div>
  <div class="acts"><a class="btn pri" href="#/sim/${R.sid}">Play again (new values)</a><a class="btn" href="#/sims">All simulations</a></div>`;
  R = null;
}

/* ================================================================ alert fatigue */
let F = null, ftick = null;
function fatigue() {
  if (!F) { APP().innerHTML = `<h1>Alert-fatigue queue</h1><p class="mut">200 alerts arrived during the shift. Three are real. You have 15 minutes (real time). Escalate what matters; everything else stays closed.</p><p class="note">${esc(WB.fatigue.note)}</p><button class="btn pri" data-fat="start">Start the shift</button>`; return }
  const left = Math.max(0, F.end - Date.now()), mm = Math.floor(left / 60000), ss = Math.floor(left / 1000) % 60;
  const q = norm(F.q), list = F.items.filter(a => !q || norm(a.rule + " " + a.host + " " + a.user + " " + a.detail).includes(q));
  APP().innerHTML = `<div class="simhead"><div><h1>Alert queue · ${F.items.length} open</h1><p class="note">${esc(WB.fatigue.note)}</p></div><div class="clock"><b id="ftm">${mm}:${String(ss).padStart(2, "0")}</b><span>left</span><button class="btn sm pri" data-fat="end">End shift</button></div></div>
  <div class="sbar"><input id="fq" value="${esc(F.q)}" placeholder="filter: rule, host, user, detail" aria-label="Filter"><button class="btn sm" data-fat="filter">Filter</button></div>
  <div class="tw"><table><thead><tr><th>Time</th><th>Rule</th><th>Host</th><th>User</th><th>Detail</th><th></th></tr></thead><tbody>${list.slice(0, 250).map(a => `<tr class="${F.esc[a.i] ? "on" : ""}"><td>${a.t}</td><td>${esc(a.rule)}</td><td>${esc(a.host)}</td><td>${esc(a.user)}</td><td>${esc(a.detail)}</td><td><button class="btn xs ${F.esc[a.i] ? "" : "pri"}" data-fesc="${a.i}">${F.esc[a.i] ? "Undo" : "Escalate"}</button></td></tr>`).join("")}</tbody></table></div>`;
}
function fatStart() {
  const r = rng(Date.now() % 1e9), W = WB.fatigue, items = [];
  for (let i = 0; i < 197; i++) { const n = pick(r, W.noiseRules); const h = 8 + Math.floor(r() * 9), m = Math.floor(r() * 60); items.push({ t: `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`, rule: n[0], host: pick(r, W.hosts), user: pick(r, W.users), detail: n[1], real: 0 }) }
  W.real.forEach(x => items.push(Object.assign({ real: 1 }, x)));
  items.sort((a, b) => a.t < b.t ? -1 : 1); items.forEach((a, i) => a.i = i);
  F = { items, esc: {}, q: "", start: Date.now(), end: Date.now() + 15 * 60000 };
  clearInterval(ftick); ftick = setInterval(() => { const el = $("#ftm"); if (!F || !el) return clearInterval(ftick); const left = F.end - Date.now(); if (left <= 0) { clearInterval(ftick); fatEnd() } else el.textContent = `${Math.floor(left / 60000)}:${String(Math.floor(left / 1000) % 60).padStart(2, "0")}` }, 1000);
  fatigue();
}
function fatEnd() {
  clearInterval(ftick); const found = F.items.filter(a => a.real && F.esc[a.i]), fp = F.items.filter(a => !a.real && F.esc[a.i]).length, sec = Math.round((Math.min(Date.now(), F.end) - F.start) / 1000);
  pass("fatigue", found.length === 3 && fp <= 2); S.log.fatigue = { found: found.length, fp, sec }; save();
  APP().innerHTML = `<h1>Shift over: ${found.length}/3 real alerts, ${fp} false escalation${fp === 1 ? "" : "s"}</h1><p class="mut">Time used: ${Math.floor(sec / 60)} min ${sec % 60} s.</p><h2>The three that mattered</h2><ul class="why">${WB.fatigue.real.map(x => `<li><b>${esc(x.rule)}</b> on ${esc(x.host)} — ${esc(x.why)} ${F.items.some(a => a.real && a.rule === x.rule && F.esc[a.i]) ? "✓ found" : "✗ missed"}</li>`).join("")}</ul><p class="mut">Tip: filter by what noise never has — encoded commands, new countries, rare tools on servers — instead of reading top to bottom.</p><button class="btn pri" data-fat="again">Try again</button>`;
  F = null;
}

/* ================================================================ detection labs */
let DT = 0;
function getYaml() { return window.jsyaml }
function sigmaMatch(rule, ev) {
  const det = rule.detection || {}, cond = String(det.condition || "");
  const selVal = name => { const sel = det[name]; if (!sel) throw new Error(`condition uses "${name}" but there is no such selection`); const groups = Array.isArray(sel) ? sel : [sel]; return groups.some(g => Object.entries(g).every(([k, v]) => fieldMatch(ev, k, v))) };
  const toks = cond.match(/\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*]+/g) || [];
  let i = 0; const expr = () => { let v = term(); while (toks[i] === "or") { i++; const r = term(); v = v || r } return v }, term = () => { let v = fac(); while (toks[i] === "and") { i++; const r = fac(); v = v && r } return v }, fac = () => { const t = toks[i++]; if (t === "not") return !fac(); if (t === "(") { const v = expr(); i++; return v } if (t && t.endsWith("*")) { const pre = t.slice(0, -1); return Object.keys(det).filter(k => k !== "condition" && k.startsWith(pre)).some(selVal) } return selVal(t) };
  return expr();
}
function fieldMatch(ev, key, val) {
  const [f, ...mods] = key.split("|"); const x = ev[f]; if (x == null) return false; const s = String(x).toLowerCase();
  const vals = Array.isArray(val) ? val : [val]; const all = mods.includes("all");
  const one = v => { const t = String(v).toLowerCase(); if (mods.includes("contains")) return s.includes(t); if (mods.includes("endswith")) return s.endsWith(t); if (mods.includes("startswith")) return s.startsWith(t); if (mods.includes("re")) return new RegExp(v, "i").test(String(x)); return s === t };
  return all ? vals.every(one) : vals.some(one);
}
function det() {
  const T = WB.det.tasks[DT], key = "det" + DT; const saved = (S.log[key] || {}).src || T.start;
  APP().innerHTML = `<h1>Detection lab · Sigma</h1><div class="acts">${WB.det.tasks.map((t, i) => `<button class="btn sm ${i === DT ? "pri" : ""}" data-dt="${i}">Task ${i + 1}${S.labs["det" + i] && S.labs["det" + i].ok ? " ✓" : ""}</button>`).join("")}</div>
  <p><b>${esc(T.t)}</b></p><p class="mut small">Offline YAML subset: mappings, scalar lists, quoted values and inline lists. Sigma supports selections (maps or lists of maps), field modifiers |contains |endswith |startswith |re |all, lists = OR, condition with and / or / not / ( ) and sel* wildcards. YAML anchors, tags and block scalars are not supported.</p>
  <div class="cols2"><div><textarea id="rule" class="codeedit" rows="16" spellcheck="false" aria-label="Sigma rule">${esc(saved)}</textarea><div class="acts"><button class="btn pri" data-test="det">Test the rule</button><button class="btn" data-reset="det">Reset</button></div><div id="out"></div></div>
  <div><h3>Events (${WB.det.events.length})</h3><div class="tw"><table><thead><tr><th>#</th><th>Event</th></tr></thead><tbody>${WB.det.events.map(e => `<tr><td>${e.id}</td><td class="small mono">${esc(Object.entries(e).filter(([k]) => k !== "id" && k !== "mal").map(([k, v]) => k + "=" + v).join("  "))}</td></tr>`).join("")}</tbody></table></div></div></div>`;
}
function testDet() {
  const src = $("#rule").value, key = "det" + DT, T = WB.det.tasks[DT]; S.log[key] = { src }; save();
  let rule; try { rule = getYaml().load(src) } catch (e) { $("#out").innerHTML = `<p class="badt">YAML error: ${esc(e.message)}</p>`; return }
  let hits; try { hits = WB.det.events.filter(e => sigmaMatch(rule, e)).map(e => e.id) } catch (e) { $("#out").innerHTML = `<p class="badt">${esc(e.message)}</p>`; return }
  const tp = hits.filter(h => T.target.includes(h)), fp = hits.filter(h => !T.target.includes(h)), fn = T.target.filter(t => !hits.includes(t)); const ok = !fp.length && !fn.length; pass(key, ok);
  $("#out").innerHTML = `<div class="res ${ok ? "ok" : ""}"><b>${ok ? "Pass — every target caught, no false positives." : "Not yet."}</b><p>Caught: ${tp.join(", ") || "none"} · Missed: ${fn.join(", ") || "none"} · False positives: ${fp.length} ${fp.length ? "(" + fp.join(", ") + ")" : ""}</p></div>`;
}
function yaraEval(src, f) {
  const strings = {}; const sm = src.match(/strings:\s*([\s\S]*?)condition:/); const cm = src.match(/condition:\s*([\s\S]*?)\}\s*$/);
  if (!cm) throw new Error("No condition section found");
  (sm ? sm[1] : "").split("\n").forEach(l => { const m = l.match(/(\$\w*)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)/); if (m) strings[m[1]] = { t: m[2].replace(/\\\\/g, "\\"), nc: /nocase/.test(m[3]) } });
  const has = id => { const s = strings[id]; if (!s) throw new Error("Unknown string " + id); return s.nc ? f.data.toLowerCase().includes(s.t.toLowerCase()) : f.data.includes(s.t) };
  const ids = Object.keys(strings), cnt = ids.filter(has).length;
  let c = cm[1].trim().replace(/\ball of them\b/g, String(cnt === ids.length)).replace(/\bany of them\b/g, String(cnt > 0)).replace(/\b(\d+) of them\b/g, (_, n) => String(cnt >= +n))
    .replace(/uint16\(0\)\s*==\s*0x5A4D/gi, String(f.data.startsWith("MZ"))).replace(/filesize\s*[<>]=?\s*\d+\s*(KB|MB)?/gi, "true").replace(/\$\w*/g, id => String(has(id)));
  if (/[^truefalsndo()\s!]/.test(c.replace(/\b(and|or|not|true|false)\b/g, ""))) throw new Error("Unsupported condition: " + cm[1].trim());
  return Function(`return (${c.replace(/\band\b/g, "&&").replace(/\bor\b/g, "||").replace(/\bnot\b/g, "!")})`)();
}
function yara() {
  const saved = (S.log.yara || {}).src || WB.yara.start;
  APP().innerHTML = `<h1>Detection lab · YARA</h1><p><b>${esc(WB.yara.task)}</b></p><p class="mut small">Supported: text strings with nocase, conditions with $x, and/or/not, all/any/N of them, uint16(0) == 0x5A4D, filesize (ignored).</p>
  <div class="cols2"><div><textarea id="rule" class="codeedit" rows="14" spellcheck="false" aria-label="YARA rule">${esc(saved)}</textarea><div class="acts"><button class="btn pri" data-test="yara">Scan</button><button class="btn" data-reset="yara">Reset</button></div><div id="out"></div></div>
  <div><h3>Files</h3>${WB.yara.files.map(f => `<article class="box"><b>${esc(f.name)}</b><p class="small mono">${esc(f.data)}</p></article>`).join("")}</div></div>`;
}
function testYara() {
  const src = $("#rule").value; S.log.yara = { src }; save();
  try { const res = WB.yara.files.map(f => [f, yaraEval(src, f)]); const bad = res.filter(([f, m]) => !!m !== !!f.mal); const ok = !bad.length; pass("yara", ok);
    $("#out").innerHTML = `<div class="res ${ok ? "ok" : ""}"><b>${ok ? "Pass — the family and nothing else." : "Not yet."}</b><ul>${res.map(([f, m]) => `<li>${esc(f.name)}: ${m ? "MATCH" : "no match"} ${!!m !== !!f.mal ? (f.mal ? "← missed" : "← false positive") : ""}</li>`).join("")}</ul></div>` }
  catch (e) { $("#out").innerHTML = `<p class="badt">${esc(e.message)}</p>` }
}
function suriMatch(line, ev) {
  const m = line.match(/^\s*alert\s+(\w+)\s+.*?\((.*)\)\s*$/); if (!m) return null;
  if (m[1] !== "any" && m[1] !== ev.proto && !(m[1] === "tcp" && ev.proto === "http") && !(m[1] === "udp" && ev.proto === "dns")) return false;
  let buf = null, ok = true, last = null;
  m[2].split(";").map(x => x.trim()).filter(Boolean).forEach(o => {
    if (/^(http\.host|http\.uri|http\.user_agent|dns\.query)$/.test(o)) { buf = o; return }
    let c = o.match(/^(!?)content\s*:\s*(!?)"(.*)"$/); if (c) { const neg = c[1] === "!" || c[2] === "!"; const hay = buf ? ev[buf] : Object.entries(ev).filter(([k]) => k.includes(".")).map(([, v]) => v).join(" "); last = { neg, t: c[3], hay: hay == null ? null : String(hay) }; const hit = last.hay != null && last.hay.includes(c[3]); if (neg ? hit : !hit) ok = false; return }
    if (o === "nocase" && last) { const hit = last.hay != null && last.hay.toLowerCase().includes(last.t.toLowerCase()); if (last.neg ? !hit : hit) ok = ok || false; return }
  });
  if (ok) return true;
  // recheck with nocase semantics for all contents if nocase present
  if (/nocase/.test(m[2])) { buf = null; let ok2 = true; m[2].split(";").map(x => x.trim()).forEach(o => { if (/^(http\.host|http\.uri|http\.user_agent|dns\.query)$/.test(o)) { buf = o; return } const c = o.match(/^(!?)content\s*:\s*(!?)"(.*)"$/); if (c) { const neg = c[1] === "!" || c[2] === "!"; const hay = buf ? ev[buf] : ""; const hit = hay != null && String(hay).toLowerCase().includes(c[3].toLowerCase()); if (neg ? hit : !hit) ok2 = false } }); return ok2 }
  return false;
}
function suri() {
  const saved = (S.log.suri || {}).src || WB.suri.start;
  APP().innerHTML = `<h1>Detection lab · Suricata</h1><p><b>${esc(WB.suri.task)}</b></p><div class="cols2"><div><textarea id="rule" class="codeedit" rows="8" spellcheck="false" aria-label="Suricata rules">${esc(saved)}</textarea><div class="acts"><button class="btn pri" data-test="suri">Run</button><button class="btn" data-reset="suri">Reset</button></div><div id="out"></div></div>
  <div><h3>Events</h3><div class="tw"><table><tbody>${WB.suri.events.map(e => `<tr><td>${e.id}</td><td class="small mono">${esc(Object.entries(e).filter(([k]) => k !== "id" && k !== "mal").map(([k, v]) => k + "=" + v).join("  "))}</td></tr>`).join("")}</tbody></table></div></div></div>`;
}
function testSuri() {
  const src = $("#rule").value; S.log.suri = { src }; save(); const lines = src.split("\n").filter(l => l.trim());
  if (lines.some(l => suriMatch(l, WB.suri.events[0]) === null)) { $("#out").innerHTML = `<p class="badt">Each line must look like: alert http any any -> any any (msg:"…"; http.uri; content:"…"; sid:1;)</p>`; return }
  const hits = WB.suri.events.filter(e => lines.some(l => suriMatch(l, e))); const bad = WB.suri.events.filter(e => !!hits.includes(e) !== !!e.mal); const ok = !bad.length && lines.length <= 3; pass("suri", ok);
  $("#out").innerHTML = `<div class="res ${ok ? "ok" : ""}"><b>${ok ? "Pass." : "Not yet."}</b><p>Alerts on: ${hits.map(e => e.id).join(", ") || "nothing"} · Should alert on: 1, 3, 5</p></div>`;
}

/* ================================================================ IOC, triage, purple, scripts */
function ioc() {
  APP().innerHTML = `<h1>IOC extraction</h1><p class="mut">Read the report. List every indicator another team could block or hunt for — one per line. Leave out victims and normal infrastructure. Defanged or not, both are accepted.</p><pre class="code wrap">${esc(WB.ioc.report)}</pre><textarea id="iocs" rows="9" aria-label="Your indicators">${esc((S.log.ioc || {}).src || "")}</textarea><div class="acts"><button class="btn pri" data-test="ioc">Check</button></div><div id="out"></div>`;
}
function testIoc() {
  const src = $("#iocs").value; S.log.ioc = { src }; save();
  const n = s => norm(s).replace(/\[\.\]/g, ".").replace(/^hxxp/, "http").replace(/[,;]+$/, "");
  const got = new Set(src.split(/\n/).map(n).filter(Boolean)), want = WB.ioc.answer.map(n), no = WB.ioc.notIoc.map(n);
  const hit = want.filter(w => got.has(w)), miss = want.filter(w => !got.has(w)), wrong = [...got].filter(g => !want.includes(g)); const ok = !miss.length && !wrong.some(g => no.includes(g)); pass("ioc", ok);
  $("#out").innerHTML = `<div class="res ${ok ? "ok" : ""}"><b>${hit.length}/${want.length} indicators</b><p>Missed: ${miss.map(esc).join(", ") || "none"}</p><p>Not indicators (remove): ${wrong.map(w => esc(w) + (no.includes(w) ? " (victim/normal)" : "")).join(", ") || "none"}</p></div>`;
}
function triage() {
  const T = WB.triage;
  APP().innerHTML = `<h1>Static triage · ${esc(T.name)}</h1><div class="cols2"><div><h3>File</h3><div class="tw"><table><tbody>${T.facts.map(([a, b]) => `<tr><th>${esc(a)}</th><td>${esc(b)}</td></tr>`).join("")}</tbody></table></div><h3>Sections (name · entropy · flags)</h3><div class="tw"><table><tbody>${T.sections.map(s => `<tr>${s.map(c => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div><h3>Imports</h3><ul>${T.imports.map(i => `<li class="mono small">${esc(i)}</li>`).join("")}</ul><h3>Strings</h3><pre class="code">${esc(T.strings.join("\n"))}</pre></div>
  <div><h3>Flags</h3>${T.qs.map((q, i) => `<label class="fld">${esc(q[0])}<input data-flag="${i}" value="${esc(((S.log.triage || {})[i]) || "")}"></label>`).join("")}<button class="btn pri" data-test="triage">Check flags</button><div id="out"></div></div></div>`;
}
function testTriage() {
  const T = WB.triage, a = {}; $$("[data-flag]").forEach(x => a[x.dataset.flag] = x.value); S.log.triage = a; save();
  const n = s => norm(s).replace(/\s|\+/g, "").replace(/and/g, ""); const res = T.qs.map((q, i) => n(a[i]) === n(q[1])); const ok = res.every(Boolean); pass("triage", ok);
  $("#out").innerHTML = `<div class="res ${ok ? "ok" : ""}"><b>${res.filter(Boolean).length}/${res.length} flags</b><ul>${res.map((r, i) => `<li>${esc(T.qs[i][0])}: ${r ? "✓" : "✗"}</li>`).join("")}</ul></div>`;
}
function purple() {
  const P = WB.purple, on = S.log.plog || { sysmon1: true, sec4688: false, ps4104: false, sysmon10: false, sysmon3: true, sys7045: true, sec4698: false };
  const tsel = S.log.ptech || P.tech[0].id, T = P.tech.find(t => t.id === tsel);
  APP().innerHTML = `<h1>Purple team</h1><p class="mut">Pick your logging settings, run a technique, and see what your SOC would actually receive.</p><div class="cols2"><div><h3>Logging enabled</h3>${P.logging.map(([k, t]) => `<label class="chk"><input type="checkbox" data-plog="${k}" ${on[k] ? "checked" : ""}> ${esc(t)}</label>`).join("")}</div>
  <div><h3>Technique</h3><select id="ptech" aria-label="Technique">${P.tech.map(t => `<option value="${t.id}" ${t.id === tsel ? "selected" : ""}>${t.id} · ${esc(t.name)}</option>`).join("")}</select> <button class="btn pri" data-test="purple">Execute (simulated)</button>
  <div id="out">${S.log.pran === tsel ? purpleOut(T, on) : ""}</div></div></div>`;
}
function purpleOut(T, on) { const seen = T.logs.filter(([k]) => on[k]), miss = T.logs.filter(([k]) => !on[k]); return `<h3>What the SIEM received</h3><ul>${seen.map(([, l]) => `<li class="mono small">${esc(l)}</li>`).join("") || "<li class=badt>Nothing — this technique is invisible with your settings.</li>"}</ul>${miss.length ? `<h3>What you missed</h3><ul>${miss.map(([k, l]) => `<li class="small">${esc((WB.purple.logging.find(x => x[0] === k) || [k, k])[1])}: <span class="mono">${esc(l)}</span></li>`).join("")}</ul>` : '<p class="okt">Full visibility for this technique.</p>'}` }
function scripts() {
  APP().innerHTML = `<h1>Scripting challenges</h1><p class="mut">Download the data, solve it with Python or PowerShell on your machine, and submit the flag. Reference code unlocks when you are right.</p>${WB.scripts.map((s, i) => { const ok = S.labs["scr" + i] && S.labs["scr" + i].ok; return `<article class="box"><b>${i + 1}. ${esc(s.t)}</b><pre class="code">${esc(s.log)}</pre><div class="acts"><button class="btn sm" data-dlog="${i}">Download data</button><input data-sflag="${i}" placeholder="flag" aria-label="Flag ${i + 1}"><button class="btn sm pri" data-scheck="${i}">Submit</button>${ok ? '<span class="pill ok">solved</span>' : ""}</div>${ok ? `<div class="cols2"><pre class="code">${esc(s.py)}</pre><pre class="code">${esc(s.ps)}</pre></div>` : ""}</article>` }).join("")}`;
}

/* ================================================================ tabletop, PIR */
function tabletop(id) {
  const choices = [{ id: "payroll", pass: "tabletop", data: WB.tabletop }].concat((WB.tabletops || []).map(x => ({ id: x.id, pass: "tabletop:" + x.id, data: x })));
  if (!id) {
    APP().innerHTML = `<h1>Tabletop exercises</h1><p class="mut">Facilitate a team discussion one inject at a time. Progress is saved locally; model answers are available after each discussion.</p><div class="cards">${choices.map(x => `<a class="card" href="#/tabletop/${encodeURIComponent(x.id)}"><b>${esc(x.data.title)}</b><span>Roles: ${esc(x.data.roles)}</span>${S.labs[x.pass] && S.labs[x.pass].ok ? '<span class="pill ok">Completed</span>' : `<span>${x.data.injects.length} injects</span>`}</a>`).join("")}</div>`;
    return;
  }
  const T = choices.find(x => x.id === id);
  if (!T) { location.hash = "#/tabletop"; return }
  const key = T.id === "payroll" ? "tt" : "tt:" + T.id;
  const k = Math.min(Math.max(0, +S.log[key] || 0), T.data.injects.length - 1);
  APP().innerHTML = `<p><a class="btn xs" href="#/tabletop">← All tabletop exercises</a></p><h1>${esc(T.data.title)}</h1><p class="mut">Roles: ${esc(T.data.roles)}. Show this on one screen; reveal one inject at a time, discuss, then compare with the model answer.</p>${T.data.injects.slice(0, k + 1).map(x => `<article class="box"><b>${esc(x[0])}</b><p>${esc(x[1])}</p><p><b>Discuss:</b> ${esc(x[2])}</p><details><summary>Model answer</summary><p>${esc(x[3])}</p></details></article>`).join("")}<div class="acts">${k < T.data.injects.length - 1 ? `<button class="btn pri" data-tt="next" data-ttid="${esc(T.id)}">Next inject</button>` : `<span class="pill ok">All injects done</span>`}<button class="btn" data-tt="reset" data-ttid="${esc(T.id)}">Restart</button></div>`;
  if (k === T.data.injects.length - 1 && !(S.labs[T.pass] && S.labs[T.pass].ok)) pass(T.pass, true);
}
function pir() {
  const P = WB.pir, v = S.log.pir || {};
  APP().innerHTML = `<h1>Post-incident review</h1><p class="mut">Write the review for one incident you played. Then check it against the rubric honestly.</p>${P.fields.map(([k, t]) => `<label class="fld">${esc(t)}<textarea data-pir="${k}" rows="3">${esc(v[k] || "")}</textarea></label>`).join("")}
  <h3>Rubric</h3>${P.rubric.map((r, i) => `<label class="chk"><input type="checkbox" data-prub="${i}" ${(v.rub || [])[i] ? "checked" : ""}> ${esc(r)}</label>`).join("")}<div class="acts"><button class="btn pri" data-test="pir">Save review</button><button class="btn" data-print="1">Print</button></div><div id="out"></div>`;
}

/* ================================================================ builder, class analytics, certificate */
function builder() {
  APP().innerHTML = `<h1>Scenario builder</h1><p class="mut">Write a scenario in plain lines — no code. It is saved in this browser; export it as a file to share or import one.</p>
  <section class="panel"><label class="fld">Title<input id="bt"></label><label class="fld">Brief<textarea id="bb" rows="2"></textarea></label>
  <label class="fld">Alerts — one per line: minute | severity | title | text<textarea id="ba" rows="4" placeholder="0 | HIGH | Office spawned PowerShell | WINWORD → powershell -enc on WS-01"></textarea></label>
  <label class="fld">Decisions — one per line: label | good (1 or 0) | best before minute (optional) | why<textarea id="bd" rows="3" placeholder="Isolate WS-01 | 1 | 30 | Stops the foothold"></textarea></label>
  <label class="fld">Report questions — one per line: question | answer<textarea id="bq" rows="3" placeholder="Patient zero? | WS-01"></textarea></label>
  <label class="fld">Model path — one step per line<textarea id="bm" rows="3"></textarea></label>
  <div class="acts"><button class="btn pri" data-b="save">Save scenario</button><button class="btn" data-b="import">Import file</button><input type="file" id="bf" accept=".json" hidden></div></section>
  <h2>Your scenarios</h2>${S.customs.map((c, i) => `<article class="box"><b>${esc(c.title)}</b> <a class="btn xs pri" href="#/sim/${c.id}">Play</a> <button class="btn xs" data-b="export|${i}">Export</button> <button class="btn xs" data-b="del|${i}">Delete</button></article>`).join("") || '<p class="mut">None yet.</p>'}`;
}
function buildSave() {
  const L = id => $(id).value.split("\n").map(x => x.trim()).filter(Boolean).map(x => x.split("|").map(y => y.trim()));
  const title = $("#bt").value.trim(); if (!title) return toast("Give it a title.");
  const sc = { id: "C" + Date.now().toString(36), title, brief: $("#bb").value.trim(), level: "Custom", sla: [], key: [],
    alerts: L("#ba").map((a, i) => ({ id: "X" + i, at: +a[0] || 0, sev: (a[1] || "MEDIUM").toUpperCase(), title: a[2] || "Alert", src: "Custom", text: a[3] || "" })),
    decisions: L("#bd").map((d, i) => ({ id: "d" + i, label: d[0], good: d[1] === "1" ? 1 : 0, by: d[2] ? +d[2] : null, cost: 3, why: d[3] || "" })),
    questions: L("#bq").map(q => [q[0], q[1] || "", ""]), model: $("#bm").value.split("\n").filter(Boolean), chat: [] };
  if (!sc.alerts.length) return toast("Add at least one alert.");
  S.customs.push(sc); save(); toast("Saved."); builder();
}
function classView() {
  APP().innerHTML = `<h1>Class analytics</h1><p class="mut">Each learner exports a progress file from this page; load all of them here. Nothing leaves your browser.</p>
  <div class="acts"><button class="btn pri" data-cls="export">Export my progress</button><button class="btn" data-cls="load">Load learners' files</button><input type="file" id="cf" accept=".json" multiple hidden></div><div id="out"></div>`;
}
function classReport(list) {
  const cats = [["ev", "Evidence", 40], ["con", "Containment", 30], ["com", "Communication", 15], ["doc", "Documentation", 15]];
  const rows = list.map(p => { const r = p.runs || []; const avg = k => r.length ? r.reduce((s, x) => s + x[k], 0) / r.length : null; const pct = cats.map(([k, , m]) => avg(k) == null ? null : avg(k) / m); const ci = pct.indexOf(Math.min(...pct.filter(x => x != null))); const ct = r.filter(x => x.contain != null); return { n: p.name || "(no name)", runs: r.length, total: avg("total"), weak: r.length ? cats[ci][1] : "—", contain: ct.length ? Math.round(ct.reduce((s, x) => s + x.contain, 0) / ct.length) : null, labs: Object.values(p.labs || {}).filter(x => x.ok).length } });
  const all = list.flatMap(p => p.runs || []); const cw = cats.map(([k, n, m]) => [n, all.length ? Math.round(100 * all.reduce((s, x) => s + x[k], 0) / all.length / m) : 0]).sort((a, b) => a[1] - b[1]);
  $("#out").innerHTML = `<h2>Class: weakest area first</h2><div class="rub">${cw.map(([n, v]) => `<div><span>${n}</span><b>${v}%</b><i style="width:${v}%"></i></div>`).join("")}</div><h2>Learners</h2><div class="tw"><table><thead><tr><th>Name</th><th>Runs</th><th>Avg score</th><th>Weakest</th><th>Avg time to contain</th><th>Labs passed</th></tr></thead><tbody>${rows.map(r => `<tr><td>${esc(r.n)}</td><td>${r.runs}</td><td>${r.total == null ? "—" : Math.round(r.total)}</td><td>${esc(r.weak)}</td><td>${r.contain == null ? "—" : r.contain + " min"}</td><td>${r.labs}</td></tr>`).join("")}</tbody></table></div>`;
}
const REQ = { runs: 2, score: 70, labs: 5 };
async function cert() {
  const good = S.runs.filter(r => r.total >= REQ.score), sims = new Set(good.map(r => r.sid)).size, labs = Object.values(S.labs).filter(x => x.ok).length, ok = sims >= REQ.runs && labs >= REQ.labs;
  let html = `<h1>Practice certificate</h1><p class="mut">Requirements: ${REQ.runs} different simulations scored ${REQ.score}+ (you: ${sims}) and ${REQ.labs} labs passed (you: ${labs}). The verification code lets anyone recheck the details below on the Verify tab; it is a practice certificate, not an accredited credential.</p>`;
  if (ok) {
    const best = Math.round(good.reduce((s, r) => s + r.total, 0) / good.length), date = new Date().toISOString().slice(0, 10), name = S.name || "";
    const code = name ? (await sha(`${name}|${date}|${best}|${labs}|SOCWB`)).slice(0, 16).toUpperCase() : "";
    html += `<label class="fld">Name on the certificate<input id="cn" value="${esc(name)}"></label><button class="btn sm" data-cert="name">Update</button>
    ${name ? `<div class="certbox" id="cb"><small>SOC Workbench · Ahmed Emad Nasr</small><h2>Certificate of completion</h2><p>This certifies that</p><h1>${esc(name)}</h1><p>completed the SOC Workbench practical track with an average simulation score of <b>${best}/100</b> and <b>${labs}</b> hands-on labs.</p><p class="small">Date ${date} · Verification code <b class="mono">${code}</b></p></div><button class="btn pri" data-print="1">Print or save as PDF</button>` : ""}`;
  }
  html += `<h2>Verify a certificate</h2><div class="coc"><label>Name<input id="vn"></label><label>Date (YYYY-MM-DD)<input id="vd"></label><label>Average score<input id="vs"></label><label>Labs<input id="vl"></label><label>Code<input id="vc"></label></div><button class="btn sm" data-cert="verify">Verify</button><div id="vout"></div>`;
  APP().innerHTML = html;
}

/* ================================================================ router + events */
function route() {
  const h = location.hash.replace(/^#\/?/, "").split("/"); window.scrollTo(0, 0);
  const V = { "": home, sims, run, finish, fatigue, det, yara, suri, ioc, triage, purple, scripts, tabletop, pir, builder, class: classView, cert };
  if (h[0] === "sim") startSim(h[1]); else if (h[0] === "tabletop") tabletop(h[1] || ""); else (V[h[0]] || home)();
  $$(".topnav a").forEach(a => a.setAttribute("aria-current", a.getAttribute("href") === "#/" + h[0] ? "page" : "false"));
}
window.addEventListener("hashchange", route);
document.addEventListener("input", e => { const t = e.target;
  if (t.dataset.coc && R) { const [id, f] = t.dataset.coc.split("|"); R.coc[id][f] = t.value }
  if (t.dataset.ans && R) R.ans[t.dataset.ans] = t.value;
  if (t.id === "rep" && R) R.report = t.value;
  if (t.dataset.pir) { S.log.pir = S.log.pir || {}; S.log.pir[t.dataset.pir] = t.value; save() } });
document.addEventListener("change", e => { const t = e.target;
  if (t.dataset.sev && R) R.sev[t.dataset.sev] = t.value;
  if (t.dataset.hold && R) R.hold = t.checked;
  if (t.name === "nt" && R) R.notify = +t.value;
  if (t.dataset.plog) { S.log.plog = S.log.plog || { sysmon1: true, sysmon3: true, sys7045: true }; S.log.plog[t.dataset.plog] = t.checked; save(); purple() }
  if (t.id === "ptech") { S.log.ptech = t.value; save(); purple() }
  if (t.dataset.prub) { S.log.pir = S.log.pir || {}; S.log.pir.rub = S.log.pir.rub || []; S.log.pir.rub[+t.dataset.prub] = t.checked; save() }
  if (t.id === "bf" && t.files[0]) t.files[0].text().then(x => { try { const c = JSON.parse(x); if (!c.title || !Array.isArray(c.alerts)) throw 0; c.id = "C" + Date.now().toString(36); S.customs.push(c); save(); builder(); toast("Imported.") } catch (er) { toast("That file is not a scenario export.") } });
  if (t.id === "cf" && t.files.length) Promise.all([...t.files].map(f => f.text().then(x => { try { return JSON.parse(x) } catch (er) { return null } }))).then(L => classReport(L.filter(p => p && p.runs))) });
document.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.dataset && e.target.closest("tr[data-pk]")) e.target.click() });
document.addEventListener("click", async e => {
  const pk = e.target.closest("tr[data-pk]"); if (pk && R) { R.sel = +pk.dataset.pk; run(); return }
  const b = e.target.closest("button"); if (!b) return; const d = b.dataset;
  if (d.wait && R) { act(+d.wait, `Waited ${d.wait} min`); run(); return }
  if (d.go === "finish") { location.hash = "#/finish"; return } if (d.go === "back") { location.hash = "#/run"; return } if (d.go === "score") { score(); return }
  if (d.tab && R) { R.tab = d.tab; R.pf = ""; R.stream = null; run(); return }
  if (d.tri && R) { R.tri[d.tri] = d.v; act(3, `Triage ${d.tri}: ${d.v === "esc" ? "escalated" : "closed"}`); run(); return }
  if (d.search && R) { R.pf = $("#q").value; act(2, `Searched "${R.pf}" in ${R.tab}`); run(); return }
  if (d.hdr && R) { R.hdr = d.hdr; act(2, `Header analysis of message ${d.hdr}`); run(); return }
  if (d.call && R) { R.calls++; act(SC.call ? SC.call.cost : 5, `Called ${SC.call ? SC.call.who : "user"}`); run(); return }
  if (d.pcf && R) { R.pcf = $("#pcf").value; act(1, `PCAP filter ${R.pcf}`); run(); return }
  if (d.follow && R) { R.stream = +d.follow; act(2, `Followed stream ${d.follow}`); run(); return }
  if (d.det && R) { R.sbx[d.det] = R.clock + 1 + SC.sandbox[d.det].wait; act(1, `Detonated ${d.det}`); run(); return }
  if (d.ticket && R) { const [team, a] = d.ticket.split("|"); const dly = (SC.itsm || {}).delay || 10; R.tickets.push({ team, a, due: R.clock + 2 + dly, done: false }); act(2, `Ticket to ${team}: ${a}`); run(); return }
  if (d.reply && R) { const [k, i] = d.reply.split("|"); R.chat[k] = +i; act(3, `Replied to ${k.replace(/\d+$/, "")}`); run(); return }
  if (d.dec && R) { const x = SC.decisions.find(y => y.id === d.dec); act(x.cost, x.label); R.dec[x.id] = R.clock; if (x.impact) R.impact += x.impact; run(); return }
  if (d.addev != null && R) { const id = d.addev || "x" + Object.keys(R.coc).length; if (R.coc[id]) { toast("Already in evidence."); return } R.coc[id] = { what: d.what, t: R.clock }; if (d.addev) R.ev[d.addev] = true; act(1, "Evidence: " + d.what.slice(0, 60)); toast("Added to evidence."); return }
  if (d.fat === "start" || d.fat === "again") { fatStart(); return } if (d.fat === "end") { fatEnd(); return } if (d.fat === "filter") { F.q = $("#fq").value; fatigue(); return }
  if (d.fesc && F) { const i = +d.fesc; F.esc[i] = !F.esc[i]; fatigue(); return }
  if (d.dt) { DT = +d.dt; det(); return }
  if (d.test === "det") return testDet(); if (d.test === "yara") return testYara(); if (d.test === "suri") return testSuri(); if (d.test === "ioc") return testIoc(); if (d.test === "triage") return testTriage();
  if (d.test === "purple") { S.log.ptech = $("#ptech").value; S.log.pran = S.log.ptech; save(); pass("purple", true); purple(); return }
  if (d.test === "pir") { const v = S.log.pir || {}; const filled = WB.pir.fields.every(([k]) => (v[k] || "").trim().length > 20); pass("pir", filled && (v.rub || []).filter(Boolean).length >= 4); $("#out").innerHTML = `<p class="${filled ? "okt" : "badt"}">${filled ? "Saved." : "Saved — but some sections are still very short."}</p>`; return }
  if (d.reset) { delete S.log[d.reset === "det" ? "det" + DT : d.reset]; save(); route(); return }
  if (d.dlog != null) { dl(`challenge${+d.dlog + 1}.txt`, WB.scripts[+d.dlog].log); return }
  if (d.scheck != null) { const i = +d.scheck, v = $(`[data-sflag="${i}"]`).value; const ok = norm(v) === norm(WB.scripts[i].flag); pass("scr" + i, ok); if (ok) scripts(); else toast("Not the flag — try again."); return }
  if (d.tt) { const key = d.ttid === "payroll" ? "tt" : "tt:" + d.ttid; S.log[key] = d.tt === "next" ? (S.log[key] || 0) + 1 : 0; save(); tabletop(d.ttid); return }
  if (d.print) { window.print(); return }
  if (d.b === "save") return buildSave(); if (d.b === "import") { $("#bf").click(); return }
  if (d.b && d.b.startsWith("export|")) { const c = S.customs[+d.b.split("|")[1]]; dl(`scenario-${c.title.replace(/\W+/g, "_")}.json`, JSON.stringify(c, null, 1), "application/json"); return }
  if (d.b && d.b.startsWith("del|")) { S.customs.splice(+d.b.split("|")[1], 1); save(); builder(); return }
  if (d.cls === "export") { const nm = S.name || prompt("Your name for the class report:") || ""; S.name = nm; save(); dl(`progress-${nm.replace(/\W+/g, "_") || "learner"}.json`, JSON.stringify({ name: nm, runs: S.runs, labs: S.labs, t: Date.now() }), "application/json"); return }
  if (d.cls === "load") { $("#cf").click(); return }
  if (d.cert === "name") { S.name = $("#cn").value.trim(); save(); cert(); return }
  if (d.cert === "verify") { const c = (await sha(`${$("#vn").value.trim()}|${$("#vd").value.trim()}|${$("#vs").value.trim()}|${$("#vl").value.trim()}|SOCWB`)).slice(0, 16).toUpperCase(); $("#vout").innerHTML = c === $("#vc").value.trim().toUpperCase() ? '<p class="okt">Valid: the details match the code.</p>' : '<p class="badt">Does not match.</p>'; return }
});
route();
})();
