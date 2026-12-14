// @ts-nocheck — code moved verbatim from the legacy inline script in Phase 1; behaviour is pinned by
// tests/characterisation.test.ts. Typed API: ./index.ts. Strict typing of the internals is a later refactor.
const DEFAULT_SEVPTS = { LOW: 100, MEDIUM: 200, HIGH: 300, CRITICAL: 400 };

function simScore(sc, a, rep, SEVPTS = DEFAULT_SEVPTS) {
  const T = a.truth, has = (txt, arr) => arr.some(x => String(txt || "").toLowerCase().includes(String(x).toLowerCase()));
  const cls = rep.v === T.v, escOK = cls && (T.v === "FP" ? rep.esc === "no" : (rep.esc === "yes") === T.esc);
  const words = String(rep.reason || "").trim().split(/\s+/).filter(Boolean).length;
  const ch = [["Time of activity given", !!String(rep.time || "").trim()], ["Affected entities named", T.ents.length ? has(rep.ents, T.ents) || T.ents.some(e => has(e, String(rep.ents || "").split(/[\s,;]+/).filter(x => x.length > 3))) : !!rep.ents],
    ["Reason explains the decision (15+ words)", words >= 15]];
  if (T.v === "TP") { ch.push(["Indicators listed", T.iocs.length ? has(rep.iocs, T.iocs) : true]); ch.push(["Remediation recommended", /block|purge|isolat|reset|revok|disable|remove|hold|call|notify|quarantin|contain|delete|stop/i.test(rep.acts || "")]) }
  const q = ch.filter(x => x[1]).length / ch.length;
  const score = (cls ? 0.6 : 0) + (escOK ? 0.15 : 0) + (cls ? q * 0.25 : 0);
  return { cls, escOK, ch, q, score: Math.round(100 * score), pts: Math.round(SEVPTS[a.sev] * score) };
}

export { DEFAULT_SEVPTS, simScore };
