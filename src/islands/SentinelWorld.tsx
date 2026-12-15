/**
 * SentinelDesk "living company" views (Dec 15): ITSM tickets + shift handover, Identity console, Network sensor,
 * Major-incident (IR) room, Instructor (shift packs, injects, results), and the case-side panels: contact the user,
 * escalate to L2, tune the rule, investigation replay. Logic lives in src/lib/practice/{world,learn,netfilter}.ts.
 */
import { useMemo, useState } from "preact/hooks";
import type { PAlert } from "../lib/practice/model.ts";
import { pivotQuery } from "../lib/practice/model.ts";
import { tickets as ticketsOf, interview, entitiesOf, containment, slaState, type Impact } from "../lib/practice/world.ts";
import { replay, handover, validatePack, validateResults, INJECT_LIBRARY, dueInjects, mistakes, badges, capstoneScore, CAPSTONE_PASS, type ShiftPack, type ResultFile, type Inject } from "../lib/practice/learn.ts";
import { toPackets, applyNetFilter, type Pkt } from "../lib/practice/netfilter.ts";

const w = window as any;
const SEVC: Record<string, string> = { LOW: "#22c55e", MEDIUM: "#eab308", HIGH: "#f97316", CRITICAL: "#ef4444" };
const sevName = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();
const p2 = (n: number) => String(n).padStart(2, "0");
const fmt = (ms: number | string) => { const d = new Date(ms); return isNaN(+d) ? "—" : `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`; };
const me = () => { try { return (JSON.parse(localStorage.getItem("soc-student") || "{}").name || "").trim() || "Analyst"; } catch { return "Analyst"; } };
const caseHref = (k: string) => "#case/" + encodeURIComponent(k);
function download(name: string, text: string, type = "application/json") {
  try { const u = URL.createObjectURL(new Blob([text], { type })); const a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); } catch { /* ignore */ }
}
const copy = (t: string) => { try { navigator.clipboard?.writeText(t); } catch { /* ignore */ } };
const nowOf = (simNow: number | null) => simNow ?? Date.now();

/* ================================================================ Arabic help (bilingual) */
export const AR_STEPS: Record<string, [string, string]> = {
  "Analyse the link or attachment": ["حلّل اللينك أو المرفق", "شوف السمعة في Threat Intel، وشغّل المرفق في الـ Sandbox، واقرا نتايج SPF/DKIM/DMARC."],
  "Does this need Tier 2 escalation?": ["محتاج تصعيد لـ Tier 2؟", "صعّد لو الهجوم نجح أو لسه شغّال؛ لو اتمنع أو مالوش ضرر يتقفل في Tier 1."],
  "Add artifacts": ["ضيف الـ artifacts", "المؤشرات اللي هتتعمل لها block أو hunting (IP، دومين، هاش، اسم ملف، حساب) — واحد في كل سطر."],
  "Analyst note": ["ملاحظة المحلل", "اكتب إيه اللي حصل، والأدلة، وإيه اللي عملته أو بتنصح بيه."],
  "Is the traffic malicious?": ["الترافيك ده ضار؟", "اقرا الريكوست: الـ method والـ URL وحجم الـ payload والـ user agent والـ referer."],
  "What is the direction of the traffic?": ["اتجاه الترافيك إيه؟", "قارن الـ source والـ destination بنطاقات الشركة (داخلي/خارجي)."],
  "Analyse the file or process": ["حلّل الملف أو البروسيس", "الهاش في Threat Intel، السلوك في الـ Sandbox، والـ parent والـ children في الـ EDR."],
  "Did a security control stop it (blocked or quarantined)?": ["هل في أداة حماية وقفته (block أو quarantine)؟", "شوف الـ device action في الـ alert، وأحداث الأنتي فيروس في Log Search."],
  "Is it a planned test?": ["ده اختبار متخطط له؟", "راجع ملاحظات الشركة وسجلات الـ change: في scan أو pentest معتمد؟"],
  "What is the attack type?": ["نوع الهجوم إيه؟", "سمّي التكنيك اللي الريكوست بيستخدمه."],
  "Was the attack successful?": ["الهجوم نجح؟", "بص السيرفر عمل إيه بعدها: status codes، ملفات اتكتبت، child processes."],
  "Define the threat indicator": ["حدّد مؤشر التهديد", "إيه اللي خلّى الـ alert يضرب؟"],
  "Did the host talk to attacker infrastructure (C2 or remote access)?": ["الجهاز اتكلم مع بنية المهاجم (C2 أو remote access)؟", "تاب Network Action و Browser History في الـ EDR؛ والفايروول والبروكسي والـ DNS في Log Search."],
  "Parse the email": ["افحص الإيميل", "افتح الرسالة في الـ Email Gateway: المرسل، عنوان الـ SMTP، المستلم، الموضوع، الوقت. فيها لينك أو مرفق؟"],
  "Was the email delivered to the user?": ["الإيميل وصل لليوزر؟", "Email Gateway ← الـ action (Delivered / Blocked / Quarantined)."],
  "Did the user open the link or run the attachment?": ["اليوزر فتح اللينك أو شغّل المرفق؟", "البروكسي في Log Search للـ URL من جهاز اليوزر؛ وقايمة البروسيس في الـ EDR للمرفق."],
  "Close alert": ["اقفل الـ alert", "اختار True Positive أو False Positive. التقييم بيجمع إجابات الـ playbook والـ artifacts والـ verdict."],
};
export function ArHelp({ title, lang }: { title: string; lang: string }) {
  const t = AR_STEPS[title]; if (lang !== "ar" || !t) return null;
  return <div class="px-arhelp" dir="rtl" lang="ar"><b>{t[0]}</b><span>{t[1]}</span></div>;
}

/* ================================================================ Case panels */
export function ContactUser({ a, st, save, track, closed }: any) {
  const iv = useMemo(() => interview(a), [a.k]);
  const asked: number[] = st.asked[a.k] ?? [];
  const ask = (i: number) => { save((s: any) => ({ ...s, asked: { ...s.asked, [a.k]: [...(s.asked[a.k] ?? []), i] } })); track("interview", iv.qs[i].q); };
  return (
    <div class="px-panel px-iv"><h3>Contact the user</h3>
      <p class="px-sub">Message <b>{iv.who}</b> on the company chat. Users can be unsure or wrong — confirm what they say in the logs.</p>
      {iv.qs.map((q, i) => asked.includes(i) ? <div class="iv-qa"><div class="iv-q">You: {q.q}</div><div class="iv-a"><b>{iv.who}:</b> {q.a}</div></div>
        : !closed && <button class="px-btn sm iv-ask" onClick={() => ask(i)}>Ask: {q.q}</button>)}
    </div>
  );
}
export function Escalate({ a, st, save, setToast }: any) {
  const e = st.escalations[a.k]; const [note, setNote] = useState(e?.note ?? "");
  const ents = entitiesOf(a); const need = [...ents.hosts, ...ents.users].slice(0, 2);
  const missing = need.filter(x => !note.toLowerCase().includes(x.toLowerCase()));
  const ok = note.trim().length >= 40;
  if (e) return <div class="px-panel"><h3>Escalated to L2</h3><p class="px-sub">{fmt(e.t)} · handover note:</p><p class="px-pre">{e.note}</p><button class="px-btn sm" onClick={() => save((s: any) => { const x = { ...s.escalations }; delete x[a.k]; return { ...s, escalations: x }; })}>Withdraw escalation</button></div>;
  return (
    <details class="px-panel"><summary><b>Escalate to L2</b></summary>
      <p class="px-sub">L2 reads only your note. Write: what fired, the affected host and user, evidence (time, process, IP/domain), what you already contained, and what you need from L2.</p>
      <textarea rows={5} value={note} onInput={e2 => setNote((e2.target as HTMLTextAreaElement).value)} aria-label="Handover note for L2" placeholder="e.g. 10:02 LSASS dump on WS-FIN-07 by comsvcs.dll (user m.saad). Host isolated 10:09. Need L2 to scope lateral movement from this host." />
      {missing.length > 0 && note.length > 10 && <p class="px-sub">Tip: L2 will ask about {missing.join(" and ")} — name {missing.length > 1 ? "them" : "it"} in the note.</p>}
      <button class="px-btn pri sm" disabled={!ok} onClick={() => { save((s: any) => ({ ...s, escalations: { ...s.escalations, [a.k]: { note: note.trim(), t: Date.now() } } })); setToast("Escalated to L2 — the ticket status changed and L2 has your note."); }}>Escalate with this note</button>
    </details>
  );
}
/** rule tuning after a false positive: pick an exclusion, backtest it, and see whether it would hide a real attack */
export function TuneRule({ a, all, st, save }: any) {
  const ents = entitiesOf(a);
  const opts: [string, string][] = [...[...ents.users].map(u => ["user", u] as [string, string]), ...[...ents.hosts].map(h => ["host", h] as [string, string]), ...a.f.filter(([k, v]: [string, string]) => /^(image|process|parent|domain|sender|sender_domain|url|src_ip|source_ip|path)$/i.test(k) && v).map(([k, v]: [string, string]) => [k, v] as [string, string])].slice(0, 8);
  const pick = st.tune[a.k] ?? "";
  const base = pivotQuery(a);
  const [fk, fv] = pick ? pick.split("\u0000") : ["", ""];
  const tuned = fk ? `${base} NOT ${fk === "user" ? "(user" : fk === "host" ? "(host" : "(" + fk}="${fv.replace(/"/g, "")}")` : "";
  const hides = fk ? (all as PAlert[]).filter(x => x.truth.v === "TP" && x.type === a.type && (fk === "user" ? entitiesOf(x).users.has(fv) : fk === "host" ? entitiesOf(x).hosts.has(fv) : x.f.some(([k, v]) => k === fk && v === fv))) : [];
  return (
    <div class="px-panel"><h3>Tune the detection</h3>
      <p class="px-sub">This was a false positive. A good tuning removes this noise without hiding real attacks. Pick an exclusion:</p>
      <div class="tn-opts">{opts.map(([k, v]) => <label class={pick === k + "\u0000" + v ? "on" : ""}><input type="radio" name={"tn-" + a.k} checked={pick === k + "\u0000" + v} onChange={() => save((s: any) => ({ ...s, tune: { ...s.tune, [a.k]: k + "\u0000" + v } }))} /> {k} = <code>{v}</code></label>)}{!opts.length && <span class="px-sub">No stable field to exclude — document it as a known benign pattern instead.</span>}</div>
      {fk && <>
        <p class="px-sub">Backtest it in Log Search: run the rule before and after the exclusion and compare the counts.</p>
        <div class="tn-q"><code>{base}</code><a class="px-btn sm" href={"#logs/" + encodeURIComponent(base)}>Run before</a></div>
        <div class="tn-q"><code>{tuned}</code><a class="px-btn sm" href={"#logs/" + encodeURIComponent(tuned)}>Run after</a></div>
        {hides.length ? <p class="tn-bad">⚠ This exclusion would also hide {hides.length} real attack{hides.length > 1 ? "s" : ""} of the same type ({hides.slice(0, 3).map(x => `#${x.id}`).join(", ")}). Choose a narrower field — attackers abuse trusted users and hosts too.</p>
          : <p class="tn-ok">✓ No real attack of this type matches the exclusion. Next step in a real SOC: a change ticket with an expiry date and an owner for the exclusion.</p>}
      </>}
    </div>
  );
}
export function Replay({ a, c, st }: any) {
  const r = replay(a, st.activity, st.owned[a.k] ?? c.owned, c.closed);
  return (
    <div class="px-panel"><h3>Your investigation vs an experienced analyst</h3>
      <p class="px-sub">Coverage <b>{r.cover}%</b>{r.minutes !== null && <> · {r.minutes} min from ownership to closure</>} · {r.mine.length} action{r.mine.length === 1 ? "" : "s"} recorded</p>
      <ol class="rp-steps">{r.steps.map(s => <li class={s.hit ? "ok" : "miss"}><span>{s.hit ? "✓" : "○"}</span> {s.label}{s.how && <small class="px-sub"> — you: {s.how.slice(0, 90)}</small>}</li>)}</ol>
      {r.mine.length > 0 && <details><summary>Your actions in order</summary><ol class="rp-mine">{r.mine.map(x => <li><code>{x.kind}</code> {x.v.slice(0, 140)}</li>)}</ol></details>}
      {r.cover < 100 && <p class="px-sub">Next time, do the unchecked pivots before you decide — they are where analysts find the evidence that changes a verdict.</p>}
    </div>
  );
}

/* ================================================================ Tickets (ITSM) + handover */
export function Tickets({ pool, visible, st, simNow, soc, imp, fo, scen }: any) {
  const policy = soc?.alertSla; const now = nowOf(simNow);
  const tk = ticketsOf(pool, st, now, policy, !simNow).sort((x, y) => (x.status === "Resolved" ? 1 : 0) - (y.status === "Resolved" ? 1 : 0) || x.due - y.due);
  const [show, setShow] = useState(false);
  const byK = new Map((pool as PAlert[]).map(a => [a.k, a]));
  const text = () => handover({
    analyst: me(), shift: scen ? `Shift ${scen.id} · ${scen.title}` : "Practice queue", now: simNow ? `${fmt(now)} (company time)` : `written ${new Date().toLocaleString()}`,
    open: (visible as PAlert[]).filter(a => st.owned[a.k] && !st.closed[a.k]), unassigned: (visible as PAlert[]).filter(a => !st.owned[a.k] && !st.closed[a.k]).length, closed: Object.values(st.closed as Record<string, any>).filter(c => byK.has(c.k)).map(c => ({ a: byK.get(c.k)!, c })),
    escalated: Object.entries(st.escalations as Record<string, any>).filter(([k]) => byK.has(k)).map(([k, e]) => ({ a: byK.get(k)!, note: e.note })),
    contained: st.contained, blocks: st.blocks, impacts: imp, followOns: fo,
  });
  return (
    <section>
      <div class="px-panel dsh-head"><div><h1 class="px-h">Tickets (ITSM)</h1><p class="px-sub">Every alert you own opens an incident ticket with the company SLA: {policy ? Object.entries(policy).map(([k, v]) => `${sevName(k)} ${Number(v) >= 60 ? Number(v) / 60 + " h" : v + " min"}`).join(" · ") : ""}. {simNow ? "SLAs run on the shift clock from the alert time." : "Outside a timed shift, each SLA starts when you take ownership."}</p></div>
        <button class="px-btn pri" onClick={() => setShow(!show)}>{show ? "Hide" : "Shift handover report"}</button></div>
      {show && <div class="px-panel"><h2>Shift handover</h2><pre class="px-pre">{text()}</pre><div class="px-row"><button class="px-btn sm" onClick={() => copy(text())}>Copy</button><button class="px-btn sm" onClick={() => download(`handover-${fmt(now).replace(/[: ]/g, "-")}.txt`, text(), "text/plain")}>Download .txt</button><button class="px-btn sm" onClick={() => print()}>Print</button></div></div>}
      {imp.length > 0 && <div class="px-panel tk-prb"><h2>Problem tickets from the business ({imp.length})</h2><table class="px-t"><tbody>{(imp as Impact[]).map(i => <tr><td class="px-nowrap">PRB-{i.id.slice(4)}</td><td>{i.text}</td><td class="bad">−{i.penalty} pts</td><td><a href={i.kind === "host" ? "#endpoint/" + encodeURIComponent(i.target) : "#firewall"}>Release</a></td></tr>)}</tbody></table></div>}
      <div class="px-panel"><div class="px-tw"><table class="px-t"><thead><tr><th>Ticket</th><th>Title</th><th>Severity</th><th>Status</th><th>SLA</th><th /></tr></thead>
        <tbody>{tk.map(t => <tr><td class="px-nowrap">{t.id}</td><td>{byK.get(t.k) && (byK.get(t.k) as any).origin && <span class="px-fo">FOLLOW-ON</span>} {t.title}</td><td style={{ color: SEVC[t.sev] }}>{sevName(t.sev)}</td><td><span class={"tk-st tk-" + t.status.split(" ")[0].toLowerCase()}>{t.status}</span></td>
          <td class="px-nowrap">{t.status === "Resolved" ? (t.breached ? <span class="bad">resolved late</span> : <span class="ok">met</span>) : t.breached ? <span class="px-sla late">breached</span> : <span class="px-sla">{t.left > 120 ? Math.round(t.left / 60) + " h" : t.left + " min"} left</span>}</td>
          <td><a href={caseHref(t.k)}>Open</a></td></tr>)}
          {!tk.length && <tr><td colSpan={6} class="px-empty">No tickets yet — take ownership of an alert in Monitoring.</td></tr>}</tbody></table></div></div>
    </section>
  );
}

/* ================================================================ Identity console */
export function Identity({ pool, st, save, soc, setToast, track }: any) {
  const [q, setQ] = useState("");
  const accts = new Map((soc?.accounts ?? []).map((x: any) => [String(x.sam).toLowerCase(), x]));
  const people = new Map((soc?.people ?? []).map((x: any) => [x.id, x]));
  const users = useMemo(() => { const m = new Map<string, number>(); for (const a of pool as PAlert[]) for (const u of entitiesOf(a).users) m.set(u, (m.get(u) ?? 0) + 1); return [...m].sort((x, y) => y[1] - x[1]); }, [pool]);
  const dis = containment(st).accounts;
  const act = (u: string, kind: string) => {
    if (kind === "disable") save((s: any) => ({ ...s, blocks: [...s.blocks, { id: "id-" + Date.now(), kind: "account", value: u, t: Date.now(), src: "identity" }] }));
    if (kind === "enable") save((s: any) => ({ ...s, blocks: s.blocks.filter((b: any) => !(b.kind === "account" && String(b.value).toLowerCase().replace(/^corp\\+/, "").replace(/@.*$/, "") === u)) }));
    track("identity", `${kind} ${u}`);
    setToast({ disable: `${u} disabled — sign-ins are blocked from now on.`, enable: `${u} enabled again.`, reset: `Password reset for ${u}: the user must set a new one at next sign-in.`, revoke: `All sessions and refresh tokens of ${u} revoked.` }[kind] ?? "");
  };
  const list = users.filter(([u]) => !q || u.includes(q.toLowerCase()));
  return (
    <section>
      <div class="px-panel"><h1 class="px-h">Identity</h1><p class="px-sub">Accounts that appear in alerts, with directory data from the company model. Disabling an account stops follow-on attacks that use it — and locks out the user if they were innocent.</p>
        <input class="id-q" type="search" placeholder="Search account (e.g. m.saad)" value={q} onInput={e => setQ((e.target as HTMLInputElement).value)} aria-label="Search accounts" /></div>
      <div class="px-panel"><div class="px-tw"><table class="px-t"><thead><tr><th>Account</th><th>Person</th><th>MFA</th><th>Alerts</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>{list.slice(0, 80).map(([u, n]) => { const x: any = accts.get(u); const p: any = x ? people.get(x.person) : null; const off = dis.has(u); return (
          <tr><td><b>{u}</b>{x?.privileged && <span class="px-chip id-priv">privileged</span>}<br /><small class="px-sub">{x?.upn ?? "not in the directory model"}</small></td><td>{p ? <>{p.name}<br /><small class="px-sub">{p.title}</small></> : "—"}</td><td>{x?.mfa ?? "—"}</td><td>{n}</td>
            <td>{off ? <span class="tk-st tk-escalated">Disabled</span> : <span class="tk-st tk-resolved">Active</span>}</td>
            <td class="id-acts">{off ? <button class="px-btn sm" onClick={() => act(u, "enable")}>Enable</button> : <button class="px-btn sm" onClick={() => act(u, "disable")}>Disable</button>}<button class="px-btn sm" onClick={() => act(u, "reset")}>Reset password</button><button class="px-btn sm" onClick={() => act(u, "revoke")}>Revoke sessions</button>
              <a class="px-btn sm" href={"#logs/" + encodeURIComponent(`index=* (user="${u}" OR TargetUserName="${u}" OR UserPrincipalName="${u}*" OR User="*${u}")`)}>Sign-ins &amp; activity</a></td></tr>); })}
          {!list.length && <tr><td colSpan={6} class="px-empty">No accounts match.</td></tr>}</tbody></table></div></div>
    </section>
  );
}

/* ================================================================ Network sensor */
export function Network({ rowsOf, cd, track, arg }: any) {
  const [f, setF] = useState(arg ? decodeURIComponent(arg) : "");
  const [ran, setRan] = useState(f);
  const [sel, setSel] = useState<Pkt | null>(null);
  const [page, setPage] = useState(1);
  const rows = rowsOf();
  const pk = useMemo(() => toPackets(rows, (cd?.logs ?? []).filter((l: any) => l.sourcetype === "casedesk:pcap")), [rows.length, !!cd]);
  const res = applyNetFilter(pk, ran);
  const PER = 50; const list = res.ok ? res.rows : []; const pages = Math.max(1, Math.ceil(list.length / PER)); const pg = Math.min(page, pages);
  const go = (x = f) => { setRan(x); setF(x); setPage(1); setSel(null); if (x.trim()) track("network", x); };
  if (!rows.length) return <p class="px-empty">Loading network telemetry…</p>;
  return (
    <section class="ws">
      <div class="px-panel"><h1 class="px-h">Network sensor</h1><p class="px-sub">Connections, web requests, DNS queries and packet captures from the sensors, in one list with Wireshark-style display filters.</p>
        <form class="ws-bar" onSubmit={e => { e.preventDefault(); go(); }}>
          <input class={"ws-f" + (res.ok ? (ran ? " ok" : "") : " bad")} value={f} onInput={e => setF((e.target as HTMLInputElement).value)} placeholder='Apply a display filter … e.g. ip.addr == 10.10.6.13 && tcp.port == 443' aria-label="Display filter" spellcheck={false} />
          <button class="px-btn pri" type="submit">Apply</button>{ran && <button class="px-btn" type="button" onClick={() => go("")}>Clear</button>}
        </form>
        <div class="ws-chips">{["dns", "http || tls", "action == deny", "tcp.port == 4444", "tcp.port == 3389 || tcp.port == 445", 'frame contains "powershell"', "ip.addr == 10.10.0.0/16 && !(tcp.port == 443)"].map(x => <button class="spl-chip" onClick={() => go(x)}>{x}</button>)}</div>
        {!res.ok && <p class="spl-err" role="alert">{res.error}</p>}
        <p class="px-sub">Displayed: {list.length.toLocaleString()} of {pk.length.toLocaleString()}</p>
      </div>
      <div class="px-panel ws-list"><div class="px-tw"><table class="px-t ws-t"><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr></thead>
        <tbody>{list.slice((pg - 1) * PER, pg * PER).map(p => <tr class={"ws-" + p.proto.toLowerCase() + (sel?.no === p.no ? " on" : "") + (p.action === "deny" || p.action === "blocked" ? " ws-deny" : "")} onClick={() => setSel(p)} tabIndex={0} onKeyDown={e => e.key === "Enter" && setSel(p)}>
          <td>{p.no}</td><td class="px-nowrap">{fmt(p.t).slice(5)}</td><td class="px-mono">{p.src}</td><td class="px-mono">{p.dst}</td><td>{p.proto}</td><td>{p.len ?? ""}</td><td class="ws-info">{p.info}</td></tr>)}</tbody></table></div>
        {pages > 1 && <div class="px-row"><button class="px-btn sm" disabled={pg === 1} onClick={() => setPage(pg - 1)}>‹ Prev</button><span class="px-sub">Page {pg} / {pages}</span><button class="px-btn sm" disabled={pg === pages} onClick={() => setPage(pg + 1)}>Next ›</button></div>}
      </div>
      {sel && <div class="px-panel ws-detail"><h3>Frame {sel.no} · {sel.src_table}</h3>
        <table class="px-t"><tbody>{Object.entries(sel.raw).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => <tr><td>{k}</td><td class="px-mono">{String(v)}</td></tr>)}</tbody></table>
        <div class="px-row">{[sel.src, sel.dst].filter(x => x && x !== "dns-server").map(x => <button class="px-btn sm" onClick={() => go(`ip.addr == ${x}`)}>Filter {x}</button>)}
          {sel.dst && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(sel.dst) && sel.dst !== "dns-server" && <a class="px-btn sm" href={"#ti/" + encodeURIComponent(sel.host ?? sel.dst)}>Threat Intel</a>}
          <a class="px-btn sm" href={"#logs/" + encodeURIComponent(`index=* "${sel.dst}"`)}>Log Search</a></div></div>}
    </section>
  );
}

/* ================================================================ Major incident (IR) */
const IR_CHECKS: [string, string[]][] = [
  ["Detection & analysis", ["Confirm the attack and its first evidence time", "List every affected host, account and indicator", "Assign an incident lead and open a war-room channel"]],
  ["Containment", ["Isolate affected hosts", "Disable or reset affected accounts and revoke sessions", "Block attacker IPs, domains and hashes"]],
  ["Eradication & recovery", ["Remove persistence and malicious files", "Restore from known-good backups and re-image where needed", "Monitor for re-infection for 72 hours"]],
  ["Communication & legal", ["Update management (status, impact, next steps)", "Decide with Legal/DPO whether a breach notification is required", "Keep the incident log and evidence chain of custody"]],
  ["Post-incident", ["Hold a lessons-learned review", "Create detection and hardening improvements with owners and dates"]],
];
export function Incident({ pool, st, save, scen, simNow }: any) {
  const scope = scen ? scen.id : "all";
  const byK = new Map((pool as PAlert[]).map(a => [a.k, a]));
  const tp = Object.values(st.closed as Record<string, any>).filter(c => byK.has(c.k) && c.verdict === "TP").map(c => ({ a: byK.get(c.k)!, c })).sort((x, y) => x.a.t.localeCompare(y.a.t));
  const eligible = tp.length >= 2 || tp.some(x => x.a.sev === "CRITICAL");
  const ir = st.ir[scope];
  const ents = { hosts: new Set<string>(), users: new Set<string>(), iocs: new Set<string>() };
  for (const x of tp) { const e = entitiesOf(x.a); e.hosts.forEach(h => ents.hosts.add(h)); e.users.forEach(u => ents.users.add(u)); x.a.truth.iocs.forEach(i => ents.iocs.add(i)); }
  const c = containment(st);
  const first = tp.length ? Math.min(...tp.map(x => Date.parse(x.a.ev ?? x.a.t))) : 0;
  const deadline = first + 72 * 36e5; const now = nowOf(simNow);
  const setCheck = (id: string, v: boolean) => save((s: any) => ({ ...s, ir: { ...s.ir, [scope]: { ...s.ir[scope], checks: { ...s.ir[scope].checks, [id]: v } } } }));
  const done = ir ? Object.values(ir.checks ?? {}).filter(Boolean).length : 0, total = IR_CHECKS.reduce((n, g) => n + g[1].length, 0);
  const msg = `Subject: Security incident — status update (${scen ? "Shift " + scen.id : "practice queue"})\n\nWhat happened: ${tp.length} confirmed alert(s), starting ${fmt(first)} (company time). ${tp.slice(0, 3).map(x => x.a.rule).join("; ")}.\nImpact: ${ents.hosts.size} host(s) and ${ents.users.size} account(s) affected.\nContainment: ${[...ents.hosts].filter(h => c.hosts.has(h)).length}/${ents.hosts.size} hosts isolated, ${[...ents.users].filter(u => c.accounts.has(u)).length}/${ents.users.size} accounts disabled, ${st.blocks.filter((b: any) => b.kind !== "account").length} indicators blocked.\nNext steps: ${done < total ? "complete containment and eradication; " : ""}confirm whether personal data was accessed (notification decision due ${fmt(deadline)}).\nNext update: in 2 hours.`;
  if (!ir) return (
    <section><div class="px-panel"><h1 class="px-h">Major incident</h1>
      {eligible ? <><p>You confirmed <b>{tp.length}</b> real attack{tp.length > 1 ? "s" : ""} in this {scen ? "shift" : "queue"}{tp.some(x => x.a.sev === "CRITICAL") ? ", including a critical one" : ""}. Several linked true positives are an incident, not separate alerts.</p>
        <button class="px-btn pri" onClick={() => save((s: any) => ({ ...s, ir: { ...s.ir, [scope]: { t: Date.now(), checks: {} } } }))}>Declare a major incident</button></>
        : <p class="px-sub">Declare a major incident when you confirm two or more linked real attacks, or one critical attack. Close alerts as true positives in Case Management first ({tp.length} so far).</p>}
    </div></section>
  );
  return (
    <section>
      <div class="px-panel dsh-head"><div><h1 class="px-h">Major incident · war room</h1><p class="px-sub">Declared {new Date(ir.t).toLocaleString()} · first evidence {fmt(first)} (company time) · response plan {done}/{total}</p></div>
        <div class={"ir-clock" + (now > deadline ? " late" : "")}><span>Notification decision due</span><b>{fmt(deadline)}</b><small>72 h after first evidence</small></div></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>Timeline</h2><ol class="ev-tl">{tp.map(x => <li><b>{fmt(x.a.t)}</b> <span style={{ color: SEVC[x.a.sev] }}>●</span> <a href={caseHref(x.a.k)}>{x.a.rule}</a>{x.c.note && <div class="px-sub">{String(x.c.note).slice(0, 160)}</div>}</li>)}</ol></div>
        <div class="px-panel"><h2>Scope &amp; containment</h2>
          <h3 class="pg-h3">Hosts</h3><ul class="ir-ents">{[...ents.hosts].map(h => <li class={c.hosts.has(h) ? "ok" : "bad"}>{c.hosts.has(h) ? "✓ isolated" : "✗ not isolated"} — <a href={"#endpoint/" + encodeURIComponent(h)}>{h}</a></li>)}{!ents.hosts.size && <li class="px-sub">none</li>}</ul>
          <h3 class="pg-h3">Accounts</h3><ul class="ir-ents">{[...ents.users].map(u => <li class={c.accounts.has(u) ? "ok" : "bad"}>{c.accounts.has(u) ? "✓ disabled" : "✗ active"} — <a href="#identity">{u}</a></li>)}{!ents.users.size && <li class="px-sub">none</li>}</ul>
          <h3 class="pg-h3">Indicators</h3><ul class="ir-ents">{[...ents.iocs].slice(0, 12).map(i => { const b = [...c.values].some(v => v && (v === i.toLowerCase() || i.toLowerCase().includes(v))); return <li class={b ? "ok" : "bad"}>{b ? "✓ blocked" : "✗ not blocked"} — <code>{i}</code></li>; })}{!ents.iocs.size && <li class="px-sub">none</li>}</ul>
          <a class="px-btn sm" href="#firewall">Open Firewall &amp; Blocks</a></div>
      </div>
      <div class="px-panel"><h2>Response plan (NIST SP 800-61 phases)</h2><div class="ir-checks">{IR_CHECKS.map(([g, items]) => <div><h3 class="pg-h3">{g}</h3>{items.map(t => { const id = g + ":" + t; return <label><input type="checkbox" checked={!!ir.checks?.[id]} onChange={e => setCheck(id, (e.target as HTMLInputElement).checked)} /> {t}</label>; })}</div>)}</div></div>
      <div class="px-panel"><h2>Update to management</h2><p class="px-sub">Pre-filled from the incident. Edit it before you send — managers want impact, actions and the next update time, not tool output.</p>
        <textarea rows={10} class="ir-msg" value={ir.msg ?? msg} onInput={e => save((s: any) => ({ ...s, ir: { ...s.ir, [scope]: { ...s.ir[scope], msg: (e.target as HTMLTextAreaElement).value } } }))} aria-label="Management update" />
        <div class="px-row"><button class="px-btn sm" onClick={() => copy(ir.msg ?? msg)}>Copy</button><button class="px-btn sm" onClick={() => save((s: any) => ({ ...s, ir: { ...s.ir, [scope]: { ...s.ir[scope], msg: undefined } } }))}>Refill from incident</button><button class="px-btn sm" onClick={() => { const x = { ...st.ir }; delete x[scope]; save((s: any) => ({ ...s, ir: x })); }}>Close incident</button></div></div>
    </section>
  );
}

/* ================================================================ Injects (instructor events during a shift) */
export function InjectInbox({ st, save, scen, simNow }: any) {
  const [txt, setTxt] = useState<Record<string, string>>({});
  if (!st.pack || !scen || st.pack.mode !== scen.id || !simNow || !st.shiftStart) return null;
  const elapsed = (simNow - Date.parse(scen.start)) / 6e4;
  const due = dueInjects(st.pack, elapsed).filter(x => !st.injAck.includes(x.id));
  if (!due.length) return null;
  const x = due[0];
  const ack = (reply?: string) => save((s: any) => ({ ...s, injAck: [...s.injAck, x.id], pack: { ...s.pack, replies: [...(s.pack.replies ?? []), { title: x.title, text: reply ?? "(acknowledged)", t: Date.now() }] } }));
  return (
    <div class={"inj inj-" + x.kind} role="alert"><b>{({ call: "📞", outage: "⚠", intel: "📰", manager: "✉" } as any)[x.kind]} {x.title}</b><p>{x.text}</p>
      {x.needsReply ? <><textarea rows={2} value={txt[x.id] ?? ""} onInput={e => setTxt({ ...txt, [x.id]: (e.target as HTMLTextAreaElement).value })} aria-label="Your reply" placeholder="Your reply…" /><button class="px-btn pri sm" disabled={!(txt[x.id] ?? "").trim()} onClick={() => ack(txt[x.id])}>Send reply</button></>
        : <button class="px-btn sm" onClick={() => ack()}>Acknowledge</button>}
      {due.length > 1 && <small> · {due.length - 1} more waiting</small>}
    </div>
  );
}
export function outageActive(st: any, scen: any, simNow: number | null) {
  if (!st.pack || !scen || st.pack.mode !== scen.id || !simNow) return false;
  const el = (simNow - Date.parse(scen.start)) / 6e4; return (st.pack.injects as Inject[]).some(i => i.kind === "outage" && el >= i.at && el < i.at + 15);
}

/* ================================================================ Instructor */
export function Instructor({ P, st, save, setToast, imp, fo }: any) {
  const shifts = P.scenarios.filter((s: any) => !s.queue);
  const [mode, setMode] = useState(shifts[0]?.id ?? "S1"); const [speed, setSpeed] = useState(10); const [minutes, setMinutes] = useState(40); const [title, setTitle] = useState("Group shift");
  const [inj, setInj] = useState<(Inject & { on: boolean })[]>(INJECT_LIBRARY.map(i => ({ ...i, on: true })));
  const [cap, setCap] = useState(false);
  const [group, setGroup] = useState<ResultFile[]>([]);
  const readFiles = (files: FileList | null, f: (x: any, name: string) => void) => { for (const file of Array.from(files ?? [])) { const r = new FileReader(); r.onload = () => { try { f(JSON.parse(String(r.result)), file.name); } catch { setToast(`${file.name}: not a JSON file.`); } }; r.readAsText(file); } };
  const loadPack = (x: any) => { const p = validatePack(x); if (typeof p === "string") return setToast(p); save((s: any) => ({ ...s, pack: { ...p, replies: [] }, mode: p.mode, speed: p.speed, shiftStart: undefined, injAck: [], capstone: p.capstone ? { scen: p.mode, start: Date.now(), name: me() } : s.capstone })); setToast(`Shift pack loaded: ${p.title}. Press ▶ Start shift when your instructor says go.`); };
  const myResults = (): ResultFile => {
    const byK = new Map((P.alerts as PAlert[]).concat(fo).map(a => [a.k, a]));
    const cl = Object.values(st.closed as Record<string, any>).filter(c => byK.has(c.k));
    const cap2 = st.capstone ? capstoneScore(P.alerts.filter((a: PAlert) => a.sc === st.capstone.scen), cl, st.capstone.start, 45, imp.reduce((n: number, i: Impact) => n + i.penalty, 0)) : null;
    return { format: "sentineldesk-results", v: 1, student: me(), exported: new Date().toISOString(), pack: st.pack?.title, closed: cl.length, accuracy: cl.length ? Math.round((cl.filter(c => c.correct).length / cl.length) * 100) : 0, score: cl.length ? Math.round(cl.reduce((n, c) => n + (c.graded?.pct ?? 0), 0) / cl.length) : 0,
      points: cl.reduce((n, c) => n + c.points, 0) - imp.reduce((n: number, i: Impact) => n + i.penalty, 0), missedAttacks: cl.filter(c => byK.get(c.k)!.truth.v === "TP" && c.verdict === "FP").length, impacts: imp.length, followOns: fo.length,
      capstone: cap2 ? { score: cap2.score, pass: cap2.pass } : undefined, replies: (st.pack?.replies ?? []).map((r: any) => ({ title: r.title, text: r.text })),
      cases: cl.map(c => ({ k: c.k, rule: byK.get(c.k)!.rule, verdict: c.verdict, correct: c.correct, pct: c.graded?.pct ?? 0, minutes: Math.round((c.closed - c.owned) / 6e4) })) };
  };
  const csv = () => ["student,closed,accuracy,score,points,missed_attacks,business_impacts,follow_ons,capstone", ...group.map(g => [g.student, g.closed, g.accuracy, g.score, g.points, g.missedAttacks, g.impacts, g.followOns, g.capstone ? `${g.capstone.score}${g.capstone.pass ? " pass" : " fail"}` : ""].map(v => `"${String(v).replace(/"/g, '""')}"`).join(","))].join("\n");
  return (
    <section>
      <div class="px-panel"><h1 class="px-h">Instructor</h1><p class="px-sub">Run a group shift with no server: build a shift pack, send the file to students, they load it here, work the shift, and send back their results file. Everything stays offline.</p></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>1 · Build a shift pack</h2>
          <label class="in-f">Title <input value={title} onInput={e => setTitle((e.target as HTMLInputElement).value)} /></label>
          <label class="in-f">Shift <select value={mode} onChange={e => setMode((e.target as HTMLSelectElement).value)}>{shifts.map((s: any) => <option value={s.id}>{s.id} · {s.title} ({s.level})</option>)}</select></label>
          <label class="in-f">Speed <select value={speed} onChange={e => setSpeed(+(e.target as HTMLSelectElement).value)}>{[1, 5, 10, 30].map(x => <option value={x}>×{x}</option>)}</select></label>
          <label class="in-f">Shift length (minutes of company time) <input type="number" min={5} max={480} value={minutes} onInput={e => setMinutes(+(e.target as HTMLInputElement).value)} /></label>
          <label class="in-f"><input type="checkbox" checked={cap} onChange={e => setCap((e.target as HTMLInputElement).checked)} /> Count as the capstone exam</label>
          <h3 class="pg-h3">Events during the shift</h3>
          {inj.map((x, i) => <div class="in-inj"><label><input type="checkbox" checked={x.on} onChange={e => setInj(inj.map((y, j) => j === i ? { ...y, on: (e.target as HTMLInputElement).checked } : y))} /> <b>{x.title}</b></label> at minute <input type="number" min={0} value={x.at} onInput={e => setInj(inj.map((y, j) => j === i ? { ...y, at: +(e.target as HTMLInputElement).value } : y))} aria-label={`Minute for ${x.title}`} /><textarea rows={2} value={x.text} onInput={e => setInj(inj.map((y, j) => j === i ? { ...y, text: (e.target as HTMLTextAreaElement).value } : y))} aria-label={`Text for ${x.title}`} /></div>)}
          <button class="px-btn pri" onClick={() => { const p: ShiftPack = { format: "sentineldesk-shift-pack", v: 1, title, mode, speed, minutes, capstone: cap, injects: inj.filter(x => x.on).map(({ on, ...r }) => r), by: me() }; download(`shift-pack-${mode}.json`, JSON.stringify(p, null, 1)); }}>Download shift pack</button>
        </div>
        <div class="px-panel"><h2>2 · Student: load a pack and send results</h2>
          <label class="px-btn">Load shift pack… <input type="file" accept=".json,application/json" hidden onChange={e => readFiles((e.target as HTMLInputElement).files, x => loadPack(x))} /></label>
          {st.pack && <p class="px-sub">Loaded: <b>{st.pack.title}</b> · shift {st.pack.mode} · {st.pack.injects.length} events · {(st.pack.replies ?? []).length} replies sent <button class="spl-link" onClick={() => save((s: any) => ({ ...s, pack: undefined, injAck: [] }))}>unload</button></p>}
          <button class="px-btn pri" onClick={() => download(`results-${me().replace(/\W+/g, "_")}.json`, JSON.stringify(myResults(), null, 1))}>Download my results</button>
          <h2 style={{ marginTop: "22px" }}>3 · Instructor: compare the group</h2>
          <label class="px-btn">Import results files… <input type="file" multiple accept=".json,application/json" hidden onChange={e => readFiles((e.target as HTMLInputElement).files, (x, name) => { const r = validateResults(x); if (typeof r === "string") setToast(`${name}: ${r}`); else setGroup(g => [...g.filter(y => y.student !== r.student), r]); })} /></label>
          {group.length > 0 && <><div class="px-tw"><table class="px-t"><thead><tr><th>Student</th><th>Closed</th><th>Accuracy</th><th>Score</th><th>Missed attacks</th><th>Impacts</th><th>Capstone</th></tr></thead>
            <tbody>{group.sort((x, y) => y.score - x.score).map(g => <tr><td>{g.student}</td><td>{g.closed}</td><td>{g.accuracy}%</td><td>{g.score}%</td><td class={g.missedAttacks ? "bad" : ""}>{g.missedAttacks}</td><td class={g.impacts ? "bad" : ""}>{g.impacts}</td><td>{g.capstone ? `${g.capstone.score}% ${g.capstone.pass ? "✓" : "✗"}` : "—"}</td></tr>)}</tbody></table></div>
            <button class="px-btn sm" onClick={() => download("group-results.csv", csv(), "text/csv")}>Download CSV</button>
            <details><summary>Replies to shift events</summary>{group.map(g => <div><b>{g.student}</b><ul>{g.replies.map(r => <li><i>{r.title}:</i> {r.text}</li>)}</ul></div>)}</details></>}
        </div>
      </div>
    </section>
  );
}

/* ================================================================ Progress add-ons: badges, mistakes deck, capstone */
export function ProgressExtras({ P, st, save, byK, imp, setToast }: any) {
  const closed = Object.values(st.closed as Record<string, any>).filter(c => byK.has(c.k));
  const all = [...byK.values()] as PAlert[];
  const b = badges(all, closed);
  const deck = mistakes(all, closed);
  const [i, setI] = useState(0); const [flip, setFlip] = useState(false);
  const hard = P.scenarios.filter((s: any) => !s.queue && /hard/i.test(s.level));
  const [pick, setPick] = useState(hard[0]?.id ?? "");
  const capPool = st.capstone ? P.alerts.filter((a: PAlert) => a.sc === st.capstone.scen) : [];
  const cap = st.capstone ? capstoneScore(capPool, closed, st.capstone.start, 45, imp.reduce((n: number, x: Impact) => n + x.penalty, 0)) : null;
  const left = st.capstone && !st.capstone.done ? Math.max(0, 45 - Math.floor((Date.now() - st.capstone.start) / 6e4)) : 0;
  const card = deck[i % Math.max(1, deck.length)];
  return (
    <>
      <div class="px-panel"><h2>Badges · <span class="pg-lvl">{b.level.name}</span> <span class="px-sub" dir="rtl" lang="ar">{b.level.ar}</span></h2>{b.level.next && <p class="px-sub">Next: {b.level.next}</p>}
        <div class="bd-grid">{b.badges.map(x => <div class={"bd" + (x.got ? " got" : "")} title={x.how}><b>{x.got ? "🏅" : "○"} {x.name}</b><small dir="rtl" lang="ar">{x.ar}</small><small>{x.how}</small><span>{x.progress}</span></div>)}</div></div>
      <div class="dsh-grid">
        <div class="px-panel"><h2>Mistakes deck ({deck.length})</h2>{card ? <>
          <button class={"mk-card" + (flip ? " flip" : "")} onClick={() => setFlip(!flip)} aria-label="Flip card">{!flip ? <><small>{card.rule}</small><b>{card.q}</b><span class="px-sub">You answered: {card.given ?? "—"} · tap to see the answer</span></> : <><b>Answer: {card.answer}</b><span>{card.why.slice(0, 320)}</span><a href={caseHref(card.k)} onClick={e => e.stopPropagation()}>Review the case</a></>}</button>
          <div class="px-row"><button class="px-btn sm" onClick={() => { setI(i + deck.length - 1); setFlip(false); }}>‹ Prev</button><span class="px-sub">{(i % deck.length) + 1} / {deck.length}</span><button class="px-btn sm" onClick={() => { setI(i + 1); setFlip(false); }}>Next ›</button></div></> : <p class="px-sub">No mistakes to review yet.</p>}</div>
        <div class="px-panel"><h2>Capstone exam</h2>
          {!st.capstone ? <><p class="px-sub">One hard shift, 45 minutes, no hints. Pass mark {CAPSTONE_PASS}%: correct verdicts, playbook answers and artifacts count; missed attacks and business impact cost points. Passing gives a printable certificate.</p>
            <label class="in-f">Shift <select value={pick} onChange={e => setPick((e.target as HTMLSelectElement).value)}>{hard.map((s: any) => <option value={s.id}>{s.id} · {s.title}</option>)}</select></label>
            <button class="px-btn pri" disabled={!pick} onClick={() => { save((s: any) => ({ ...s, capstone: { scen: pick, start: Date.now(), name: me() }, mode: pick, speed: 10, shiftStart: Date.now() })); setToast("Capstone started — the shift clock is running. Good luck."); location.hash = "#monitoring"; }}>Start the capstone</button></>
          : <><p>Shift <b>{st.capstone.scen}</b> · {cap!.done}/{cap!.of} alerts closed · score <b>{cap!.score}%</b> {st.capstone.done ? (cap!.pass ? <span class="ok">PASSED</span> : <span class="bad">not passed</span>) : <span class="px-sub">· {left} min left</span>}</p>
            {!st.capstone.done ? <button class="px-btn pri" onClick={() => save((s: any) => ({ ...s, capstone: { ...s.capstone, done: Date.now(), score: cap!.score }, shiftStart: undefined }))}>Finish and grade</button>
              : <div class="px-row">{cap!.pass && <a class="px-btn pri" href="#certificate">Open certificate</a>}<button class="px-btn sm" onClick={() => save((s: any) => ({ ...s, capstone: undefined }))}>Retake</button></div>}</>}
        </div>
      </div>
    </>
  );
}
export function Certificate({ st, P }: any) {
  const c = st.capstone; const s = c && P.scenarios.find((x: any) => x.id === c.scen);
  if (!c?.done || (c.score ?? 0) < CAPSTONE_PASS) return <div class="px-panel"><p>No passed capstone yet. Take it from <a href="#progress">My Progress</a>.</p></div>;
  let h = 7; for (const ch of `${c.name}|${c.scen}|${c.score}|${c.done}`) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return (
    <div class="cert"><div class="cert-in">
      <small>Cyber Defense Academy Framework · SentinelDesk</small>
      <h1>Certificate of completion</h1><p>This certifies that</p><h2>{c.name}</h2>
      <p>passed the <b>SOC analyst capstone</b> — a timed live shift ({s?.title ?? c.scen}, level {s?.level ?? "hard"}) — with a score of <b>{c.score}%</b>.</p>
      <p class="cert-meta">{new Date(c.done).toLocaleDateString()} · verification code {h.toString(36).toUpperCase()}</p>
      <button class="px-btn pri cert-print" onClick={() => print()}>Print / save as PDF</button>
    </div></div>
  );
}

/* ================================================================ My data & backup */
export function MyData({ setToast }: any) {
  const g = w.CDA_STORAGE;
  const [tick, setTick] = useState(0); const [mode, setMode] = useState<"merge" | "replace">("merge");
  if (!g) return <div class="px-panel"><p>Storage tools are not available on this page.</p></div>;
  const u = g.usage(); const last = g.lastBackup();
  const kb = (n: number) => (n / 1024 < 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
  const LABEL: Record<string, string> = { "soc-practice": "SentinelDesk progress", "soc-qbank": "Question bank answers", "soc-qbank-custom": "Your own questions", "soc-actions": "Containment & SOC console actions", "dqp": "Module quizzes", "soc-xp": "XP", "soc-student": "Your name", "soc-lab": "Query lab", "soc-hunt": "Threat hunts", "soc-dfir": "DFIR lab", "soc-cards": "Flashcards", "grclab-v1": "GRC lab", "soc-det-drafts": "Detection drafts", "soc-tip": "Threat intel notes", "soc-backup-meta": "Last backup time" };
  const days = last ? Math.floor((Date.now() - last) / 864e5) : null;
  const onFile = (f: File | undefined) => { if (!f) return; const r = new FileReader(); r.onload = () => { const res = g.restore(String(r.result), mode); if (typeof res === "string") setToast(res); else { setToast(`Restored ${res} items (${mode}). Reloading…`); setTimeout(() => location.reload(), 900); } }; r.readAsText(f); };
  return (
    <section key={tick}>
      <div class="px-panel"><h1 class="px-h">My data &amp; backup</h1>
        <p class="px-sub">This site has no server or account: your progress is saved <b>only in this browser</b> on this device. Clearing browser data, using another browser or another device starts from zero — keep a backup file and restore it anywhere, even offline.</p>
        {g.mode === "memory" && <p class="tn-bad">Storage is blocked in this browser mode — progress is lost when the tab closes. Download a backup before you leave.</p>}
        {g.memoryKeys.length > 0 && <p class="tn-bad">Storage is full: {g.memoryKeys.length} item(s) are kept in memory only. Download a backup, then free space below.</p>}
        <div class="dsh-cards">
          <div class="px-panel dsh-card"><span>Used</span><small>of about 5 MB for this site</small><b>{kb(u.total)}</b><span class="pg-bar"><i style={{ width: Math.min(100, u.pct) + "%", background: u.pct > 85 ? "#ef4444" : u.pct > 60 ? "#eab308" : "#22c55e" }} /></span></div>
          <div class="px-panel dsh-card"><span>Last backup</span><small>{last ? new Date(last).toLocaleString() : "never"}</small><b class={days === null || days > 7 ? "bad" : ""}>{days === null ? "—" : days === 0 ? "today" : `${days} d`}</b></div>
          <div class="px-panel dsh-card"><span>Protected from eviction</span><small>browser "persistent storage"</small><b class={g.persisted ? "ok" : ""}>{g.persisted === null ? "—" : g.persisted ? "yes" : "no"}</b></div>
        </div>
        <div class="px-row"><button class="px-btn pri" onClick={() => { g.download(); setTimeout(() => setTick(tick + 1), 300); }}>Download backup</button>
          <label class="px-btn">Restore from file… <input type="file" accept=".json,application/json" hidden onChange={e => onFile((e.target as HTMLInputElement).files?.[0])} /></label>
          <label class="px-sub"><input type="radio" name="rm" checked={mode === "merge"} onChange={() => setMode("merge")} /> Merge with this browser (keeps cases from both devices)</label>
          <label class="px-sub"><input type="radio" name="rm" checked={mode === "replace"} onChange={() => setMode("replace")} /> Replace everything</label></div>
      </div>
      <div class="px-panel"><h2>What is stored</h2><div class="px-tw"><table class="px-t"><thead><tr><th>Item</th><th>Key</th><th>Size</th></tr></thead>
        <tbody>{u.rows.filter((r: any) => r.platform).map((r: any) => <tr><td>{LABEL[r.key] ?? (r.key.startsWith("soc-corrupt:") ? "Damaged copy kept for recovery" : r.key.startsWith("soc-rs:") ? "Summary score" : "Site data")}</td><td class="px-mono">{r.key}</td><td>{kb(r.bytes)}</td></tr>)}</tbody></table></div>
        <div class="px-row"><button class="px-btn sm" onClick={() => { const r = g.prune(1); setToast(`Freed ${kb(Math.max(0, r.freed))} — histories and caches only, no progress removed.`); setTick(tick + 1); }}>Free space safely</button></div></div>
    </section>
  );
}
