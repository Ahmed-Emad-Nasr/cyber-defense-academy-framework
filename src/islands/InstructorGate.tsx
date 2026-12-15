/** @jsxImportSource preact */
/**
 * Student side of group training ("Class & Results": name, group, shift pack, results file) and the password gate
 * for the instructor console. The instructor console is not in this bundle: it ships AES-256-GCM encrypted
 * (assets/data/instructor.enc.js, PBKDF2-SHA-256) and is decrypted in the browser only with the right password.
 */
import { useEffect, useRef, useState } from "preact/hooks";
import { validatePack, capstoneScore, type ResultFile } from "../lib/practice/learn.ts";
import { labResults } from "../lib/practice/labs.ts";
import type { PAlert } from "../lib/practice/model.ts";
import type { Impact } from "../lib/practice/world.ts";
import { useLearn, useLearnData, decksOf } from "./Labs.tsx";

const w = window as any;
const readStudent = (): { name: string; group: string } => { try { const s = JSON.parse(localStorage.getItem("soc-student") || "{}"); return { name: String(s.name ?? ""), group: String(s.group ?? "") }; } catch { return { name: "", group: "" }; } };
function download(name: string, text: string, type = "application/json") {
  try { const u = URL.createObjectURL(new Blob([text], { type })); const a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(u); a.remove(); }, 500); } catch { /* ignore */ }
}

export function ClassShift({ P, st, save, setToast, imp, fo }: any) {
  const [stu, setStu] = useState(readStudent);
  const [L] = useLearn(); const { data } = useLearnData();
  const setS = (k: "name" | "group", v: string) => { const n = { ...readStudent(), ...stu, [k]: v }; setStu(n); try { const old = JSON.parse(localStorage.getItem("soc-student") || "{}"); localStorage.setItem("soc-student", JSON.stringify({ ...old, ...n })); } catch { /* ignore */ } };
  const loadPack = (x: any) => { const p = validatePack(x); if (typeof p === "string") return setToast(p); save((s: any) => ({ ...s, pack: { ...p, replies: [] }, mode: p.mode, speed: p.speed, shiftStart: undefined, injAck: [], capstone: p.capstone ? { scen: p.mode, start: Date.now(), name: stu.name || "Analyst" } : s.capstone })); setToast(`Shift pack loaded: ${p.title}. Press ▶ Start shift when your instructor says go.`); };
  const results = () => {
    const byK = new Map((P.alerts as PAlert[]).concat(fo).map(a => [a.k, a]));
    const cl = Object.values(st.closed as Record<string, any>).filter(c => byK.has(c.k));
    const cap2 = st.capstone ? capstoneScore(P.alerts.filter((a: PAlert) => a.sc === st.capstone.scen), cl, st.capstone.start, 45, imp.reduce((n: number, i: Impact) => n + i.penalty, 0)) : null;
    const decks = data ? decksOf(data, P.alerts) : {};
    const r: ResultFile & { v: any; group?: string; labs?: any } = { format: "sentineldesk-results", v: 2 as any, student: stu.name.trim() || "Analyst", group: stu.group.trim() || undefined, exported: new Date().toISOString(), pack: st.pack?.title, closed: cl.length,
      accuracy: cl.length ? Math.round((cl.filter(c => c.correct).length / cl.length) * 100) : 0, score: cl.length ? Math.round(cl.reduce((n, c) => n + (c.graded?.pct ?? 0), 0) / cl.length) : 0,
      points: cl.reduce((n, c) => n + c.points, 0) - imp.reduce((n: number, i: Impact) => n + i.penalty, 0), missedAttacks: cl.filter(c => byK.get(c.k)!.truth.v === "TP" && c.verdict === "FP").length, impacts: imp.length, followOns: fo.length,
      capstone: cap2 ? { score: cap2.score, pass: cap2.pass } : undefined, replies: (st.pack?.replies ?? []).map((x: any) => ({ title: x.title, text: x.text })),
      cases: cl.map(c => ({ k: c.k, rule: byK.get(c.k)!.rule, verdict: c.verdict, correct: c.correct, pct: c.graded?.pct ?? 0, minutes: Math.round((c.closed - c.owned) / 6e4) })),
      labs: labResults(L, Date.now(), k => (decks as any)[k]?.c.map((c: any) => c.id) ?? []) };
    return r;
  };
  return (
    <section>
      <header class="lb-head"><p class="lb-kick">Group training</p><h1 class="px-h">Class &amp; Results</h1><p class="px-sub">For students in an instructor-led class: put your name, load the shift pack your instructor sends, work the shift, then send back one results file. Nothing leaves this browser unless you send the file.</p></header>
      <div class="dsh-grid">
        <div class="px-panel"><h2>1 · You</h2>
          <label class="in-f">Your name <input value={stu.name} autocomplete="name" placeholder="e.g. Mona Adel" onInput={e => setS("name", (e.target as HTMLInputElement).value)} /></label>
          <label class="in-f">Group <input value={stu.group} placeholder="e.g. NTI-SOC-07" onInput={e => setS("group", (e.target as HTMLInputElement).value)} /></label>
          <p class="px-sub">Your name appears on case reports, the certificate and the results file.</p></div>
        <div class="px-panel"><h2>2 · Shift pack</h2>
          <label class="px-btn">Load shift pack… <input type="file" accept=".json,application/json" hidden onChange={e => { const f = (e.target as HTMLInputElement).files?.[0]; if (!f) return; const r = new FileReader(); r.onload = () => { try { loadPack(JSON.parse(String(r.result))); } catch { setToast(`${f.name}: not a JSON file.`); } }; r.readAsText(f); }} /></label>
          {st.pack ? <p class="px-sub">Loaded: <b>{st.pack.title}</b> · shift {st.pack.mode} · {st.pack.injects.length} events · {(st.pack.replies ?? []).length} replies sent <button class="spl-link" onClick={() => save((s: any) => ({ ...s, pack: undefined, injAck: [] }))}>unload</button></p> : <p class="px-sub">No pack loaded. Without one you can still practise any shift from the queue menu.</p>}
          <h2>3 · Send your results</h2>
          <p class="px-sub">One file with your scores, verdicts and lab progress (no notes). Send it to your instructor.</p>
          <button class="px-btn pri" onClick={() => { if (!stu.name.trim()) { setToast("Write your name first so the instructor can tell the files apart."); return; } download(`results-${stu.name.trim().replace(/\W+/g, "_")}.json`, JSON.stringify(results(), null, 1)); }}>Download my results</button>
          <button class="px-btn" onClick={async () => { try { await navigator.clipboard.writeText(JSON.stringify(results())); setToast("Results copied as text."); } catch { setToast("Copy is blocked here: use Download."); } }}>Copy as text</button>
        </div>
      </div>
    </section>
  );
}

/* ---------------------------------------------------------------- password gate (WebCrypto) */
const b64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
let unlocked: string | null = null; // decrypted bundle, kept in memory for this tab only
async function decrypt(pw: string, enc: { salt: string; iv: string; iter: number; ct: string }): Promise<string> {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: b64(enc.salt), iterations: enc.iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const out = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(enc.iv) }, key, b64(enc.ct));
  return new TextDecoder().decode(out);
}
function runCode(code: string) {
  if (w.CDA_INSTRUCTOR) return;
  try { new Function(code)(); } catch { /* fallthrough to script tag */ }
  if (!w.CDA_INSTRUCTOR) { const s = document.createElement("script"); s.textContent = code; document.head.appendChild(s); }
}
export function InstructorGate(props: any) {
  const [ok, setOk] = useState(!!unlocked);
  const [pw, setPw] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false); const [fails, setFails] = useState(0); const [wait, setWait] = useState(0);
  const host = useRef<HTMLDivElement>(null); const inst = useRef<any>(null);
  useEffect(() => { if (wait <= 0) return; const t = setTimeout(() => setWait(wait - 1), 1000); return () => clearTimeout(t); }, [wait]);
  useEffect(() => { document.querySelector('meta[name="robots"]') ?? document.head.insertAdjacentHTML("beforeend", '<meta name="robots" content="noindex">'); }, []);
  const lock = () => { inst.current?.unmount(); inst.current = null; unlocked = null; setOk(false); setPw(""); };
  const p = { P: props.P, setToast: props.setToast, lock };
  useEffect(() => { if (!ok || !host.current || !w.CDA_INSTRUCTOR) return; if (!inst.current) inst.current = w.CDA_INSTRUCTOR.mount(host.current, p); else inst.current.update(p); });
  useEffect(() => () => { inst.current?.unmount(); inst.current = null; }, []);
  const load = () => new Promise<any>((res, rej) => { if (w.CDA_INSTRUCTOR_ENC) return res(w.CDA_INSTRUCTOR_ENC); const s = document.createElement("script"); s.src = (w.CDA_ROOT ?? "") + "assets/data/instructor.enc.js"; s.onload = () => res(w.CDA_INSTRUCTOR_ENC); s.onerror = rej; document.head.appendChild(s); });
  const submit = async (e: Event) => {
    e.preventDefault(); if (!pw || wait) return;
    if (!w.crypto?.subtle) { setErr("This browser blocks the decryption here. Open the site over https, or run start-offline (localhost)."); return; }
    setBusy(true); setErr("");
    try { const enc = await load(); const code = await decrypt(pw, enc); unlocked = code; runCode(code); setOk(true); setPw(""); setFails(0); }
    catch { const f = fails + 1; setFails(f); setErr("Wrong password."); if (f >= 5) setWait(30); }
    finally { setBusy(false); }
  };
  if (ok) return <div ref={host} />;
  return (
    <section class="ig">
      <form class="px-panel ig-box" onSubmit={submit}>
        <p class="lb-kick">Restricted</p><h1 class="px-h">Instructor console</h1>
        <p class="px-sub">Shift packs, group results and class analytics. Enter the instructor password.</p>
        <label class="in-f" for="ig-pw">Password</label>
        <input id="ig-pw" type="password" autocomplete="current-password" value={pw} onInput={e => setPw((e.target as HTMLInputElement).value)} disabled={busy || wait > 0} aria-describedby={err ? "ig-err" : undefined} aria-invalid={!!err} />
        {err && <p id="ig-err" class="bad" role="alert">{err}{wait > 0 ? ` Try again in ${wait} s.` : ""}</p>}
        <div class="px-row"><button class="px-btn pri" type="submit" disabled={busy || !pw || wait > 0}>{busy ? "Checking…" : "Unlock"}</button><a class="px-btn" href="#class">I am a student</a></div>
      </form>
    </section>
  );
}
