const PH_FREE = /(^|\.)(gmail\.com|outlook\.com|hotmail\.com|yahoo\.com|proton\.me|protonmail\.com|icloud\.com|aol\.com|freemail-mail\.example|outlook-mailbox\.example|protonbox\.example)$/i;

const PH_ROLE = /\b(ceo|cfo|coo|director|manager|finance|payroll|hr|human resources|it |helpdesk|support|security|admin|accounts|billing)\b/i;

function lev(a, b) { const m = a.length, n = b.length; if (!m) return n; if (!n) return m; let p = Array.from({ length: n + 1 }, (_, j) => j); for (let i = 1; i <= m; i++) { const c = [i]; for (let j = 1; j <= n; j++) c[j] = Math.min(p[j] + 1, c[j - 1] + 1, p[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); p = c } return p[n] }

function hdrParse(t) { const H = []; t.replace(/\r/g, "").split("\n").forEach(l => { if (/^\s+\S/.test(l) && H.length) H[H.length - 1][1] += " " + l.trim(); else { const m = l.match(/^([A-Za-z0-9\-]+):\s*(.*)$/); if (m) H.push([m[1], m[2]]) } }); return H }

function hdrAnalyse(text, own) {
  const H = hdrParse(text), g = k => H.filter(h => h[0].toLowerCase() === k.toLowerCase()).map(h => h[1]);
  const R = { H, checks: [], hops: [], f: {} }, add = (lv, t, d) => R.checks.push({ lv, t, d });
  if (!H.length) { add("warn", "No headers found", "Paste the full message source or the header block (lines like 'From: ...')."); return R }
  own = (own || "").trim().toLowerCase();
  const addr = s => { const m = String(s).match(/<([^>]+)>/) || String(s).match(/([\w.+\-]+@[\w.\-]+)/); return m ? m[1].toLowerCase() : "" }, dom = a => (a.split("@")[1] || "").toLowerCase();
  const froms = g("From"), from = froms[0] || "", fa = addr(from), fd = dom(fa), disp = from.replace(/<[^>]*>/, "").replace(/"/g, "").trim();
  const rpa = addr(g("Return-Path")[0] || ""), rtA = addr(g("Reply-To")[0] || ""), mid = (g("Message-ID")[0] || "").toLowerCase(), midD = (mid.match(/@([^>\s]+)/) || [])[1] || "";
  const ar = g("Authentication-Results").join(" "), subj = g("Subject")[0] || "";
  const res = k => { const m = ar.match(new RegExp("\\b" + k + "=([a-z]+)", "i")); return m ? m[1].toLowerCase() : "" };
  R.f = { from, fa, fd, disp, rpa, rtA, subj, spf: res("spf"), dkim: res("dkim"), dmarc: res("dmarc"), midD };
  if (!ar) add("warn", "No Authentication-Results header", "Cannot judge SPF, DKIM or DMARC from this text. Ask for the full original message.");
  [["SPF", R.f.spf], ["DKIM", R.f.dkim], ["DMARC", R.f.dmarc]].forEach(([n, v]) => { if (!ar) return; if (v === "pass") add("ok", n + " pass", n + " passed. This proves the check, not that the sender is trustworthy."); else if (!v) add("warn", n + " not reported", "No " + n + " result in Authentication-Results."); else if (v === "fail") add("bad", n + " fail", n + " failed: the message did not meet the domain's authentication rules."); else add("warn", n + " " + v, n + " result is '" + v + "'. Treat as unproven and look at other evidence.") });
  if (froms.length > 1) add("bad", "More than one From header", "Two From headers can make parsers disagree about the sender (a known bypass trick).");
  if (fa && rpa && dom(rpa) !== fd) add("warn", "From and Return-Path domains differ", fd + " vs " + dom(rpa) + ". Normal for some bulk mailers; suspicious for personal-looking mail.");
  if (fa && rtA && dom(rtA) !== fd) add(PH_FREE.test(dom(rtA)) ? "bad" : "warn", "Reply-To goes to another domain", "Replies would go to " + rtA + ", not " + fa + ".");
  if (fd && midD && !midD.endsWith(fd) && !fd.endsWith(midD)) add("warn", "Message-ID domain differs from From", midD + " vs " + fd + ". Can be normal with third-party platforms.");
  if (fd && PH_FREE.test(fd) && PH_ROLE.test(disp + " ")) add("bad", "Role or executive name sent from a free-mail address", "Display name '" + disp + "' with address " + fa + ".");
  else if (fd && PH_FREE.test(fd)) add("warn", "Free-mail sender", fa + " is a consumer mail address.");
  const em = disp.match(/[\w.+\-]+@[\w.\-]+/); if (em && em[0].toLowerCase() !== fa) add("bad", "Display name contains a different email address", "'" + disp + "' shows " + em[0] + " but the real address is " + fa + ".");
  if (fd.includes("xn--")) add("warn", "Punycode domain", fd + " uses internationalised characters that can imitate a real domain.");
  if (own && fd) { if (fd === own) { if (R.f.spf && R.f.spf !== "pass" && R.f.dkim !== "pass") add("bad", "Spoof of your own domain", "From says " + own + " but SPF and DKIM do not pass. Check your DMARC policy."); } else { const d = lev(fd.replace(/\.[^.]+$/, ""), own.replace(/\.[^.]+$/, "")); if (d <= 2 || fd.replace(/rn/g, "m").replace(/[0-9]/g, "") === own) add("bad", "Look-alike of " + own, fd + " is " + d + " edit(s) from your domain name.") } }
  if (/\b(urgent|immediately|suspend|expires?|verify|within \d+ hours|final notice|action required|password)\b/i.test(subj)) add("warn", "Pressure words in the subject", "'" + subj + "'. Urgency is a pressure tool; it is a weak signal alone.");
  if (!g("Date").length) add("warn", "No Date header", "Legitimate mail almost always has a Date header.");
  if (!mid) add("warn", "No Message-ID", "Missing Message-ID is unusual for real mail servers.");
  g("Received").forEach(r => { const ip = (r.match(/\[?(\d{1,3}(?:\.\d{1,3}){3})\]?/) || [])[1] || "", fr = (r.match(/from\s+(\S+)/i) || [])[1] || "", by = (r.match(/by\s+(\S+)/i) || [])[1] || ""; R.hops.push({ fr, by, ip, raw: r }) });
  R.hops.reverse(); R.xip = (g("X-Originating-IP")[0] || "").replace(/[\[\]\s]/g, "");
  if (!R.hops.length) add("warn", "No Received headers", "Without Received lines the delivery path cannot be traced.");
  R.score = R.checks.reduce((a, c) => a + (c.lv === "bad" ? 2 : c.lv === "warn" ? 1 : 0), 0);
  R.verdict = R.score >= 5 ? ["bad", "Several strong red flags: treat as likely phishing until proven otherwise"] : R.score >= 2 ? ["warn", "Suspicious: confirm with links, attachment and sender checks"] : ["ok", "No strong header red flags (links and attachments still need checking)"];
  return R;
}

const SEVPTS = { LOW: 100, MEDIUM: 200, HIGH: 300, CRITICAL: 400 };

function simScore(sc, a, rep) {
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

module.exports = { hdrParse, hdrAnalyse, simScore, SEVPTS, lev };
