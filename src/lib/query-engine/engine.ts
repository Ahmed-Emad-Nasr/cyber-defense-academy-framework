// @ts-nocheck — code moved verbatim from the legacy inline script in Phase 1; behaviour is pinned by
// tests/characterisation.test.ts. Typed API: ./index.ts. Strict typing of the internals is a later refactor.

/* QueryLab engine: runs a practical subset of SPL, KQL and Sigma against the training estate.
   All data is fictional. Semantics follow the real languages where it matters for learning
   (Splunk search OR-before-AND and case-insensitive values; KQL == is case-sensitive, =~ is not). */
const QE = (() => {
  let DB = null, FIELDS = new Set(), FIELD_LC = {}, MAXT = null;
  const base = rs => MAXT ? rs.filter(r => r._time <= MAXT) : rs;
  // the YAML parser is looked up when a Sigma rule runs (not at load time), so a page or Node script may provide it later
  const yamlLib = () => (typeof jsyaml !== "undefined" ? jsyaml : typeof globalThis !== "undefined" && globalThis.jsyaml ? globalThis.jsyaml : (typeof require !== "undefined" ? require("js-yaml") : null));

  /* ---------- load ---------- */
  function load(est) {
    FIELDS = new Set(); FIELD_LC = {};
    const tables = {};
    let n = 0, now = 0;
    for (const [name, t] of Object.entries(est.tables)) {
      const dicts = t.dicts || {};
      const rows = t.rows.map((r, i) => {
        const o = { _table: name, index: t.index, sourcetype: t.sourcetype };
        t.cols.forEach((c, j) => {
          let v = r[j];
          if (dicts[c] && v !== null && v !== undefined) v = dicts[c][v];
          if (v !== null && v !== undefined && v !== "") o[c] = v;
        });
        o._id = name + ":" + i;
        o._time = Date.parse(o.TimeGenerated) / 1000;
        { const d = new Date(o._time * 1000); o.date_hour = d.getUTCHours(); o.date_wday = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"][d.getUTCDay()]; }
        if (o._time > now) now = o._time;
        o._raw = t.cols.filter(c => o[c] !== undefined).map(c => c + "=" + o[c]).join(" ");
        /* opt-in Splunk default fields (SentinelDesk SIEM): every event gets host and source, without changing _raw */
        if (est.splDefaults) { if (o.host === undefined) { const h = o.Computer ?? o.Host ?? o.Server ?? o.DeviceName; if (h !== undefined) o.host = h; } if (o.source === undefined) o.source = name.replace(/_\d+$/, ""); }
        n++;
        return o;
      });
      tables[name] = { name, index: t.index, sourcetype: t.sourcetype, cols: t.cols, rows };
      t.cols.forEach(c => FIELDS.add(c));
    }
    ["_time", "_raw", "index", "sourcetype", "_table", "date_hour", "date_wday", ...(est.splDefaults ? ["host", "source"] : [])].forEach(f => FIELDS.add(f));
    FIELDS.forEach(f => FIELD_LC[f.toLowerCase()] = f);
    DB = { tables, now: now + 60, all: Object.values(tables).flatMap(t => t.rows), count: n };
    return DB;
  }

  /* ---------- helpers ---------- */
  class QErr extends Error {}
  const err = m => { throw new QErr(m); };
  const isNum = v => typeof v === "number" || (typeof v === "string" && v.trim() !== "" && !isNaN(+v));
  const ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?/;
  const toTime = v => typeof v === "number" ? v : (typeof v === "string" && ISO.test(v) ? Date.parse(v.replace(" ", "T") + (v.endsWith("Z") ? "" : "Z")) / 1000 : NaN);
  const S = v => v === null || v === undefined ? "" : Array.isArray(v) ? JSON.stringify(v) : String(v);
  const wild = (p, anchored = true) => new RegExp((anchored ? "^" : "") + p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + (anchored ? "$" : ""), "is");
  function splitPipes(q) {
    const out = []; let cur = "", qt = null, verb = false;
    for (let i = 0; i < q.length; i++) {
      const c = q[i];
      if (qt) { cur += c; if (c === "\\" && !verb && i + 1 < q.length) { cur += q[++i]; continue; } if (c === qt) qt = null; continue; }
      if (c === '"' || c === "'") { qt = c; verb = q[i - 1] === "@"; cur += c; continue; }
      if (c === "|") { out.push(cur.trim()); cur = ""; continue; }
      cur += c;
    }
    if (qt) err("A quote is not closed: check your \" and ' marks.");
    out.push(cur.trim());
    return out;
  }
  const W = { warn: [] };
  function useField(f, created) {
    if (FIELDS.has(f) || created.has(f)) return f;
    const lc = FIELD_LC[f.toLowerCase()];
    if (lc) W.warn.push(`Field names are case-sensitive: '${f}' does not exist, did you mean '${lc}'?`);
    else {
      let best = null, bd = 9;
      for (const g of FIELDS) { const d = lev(f.toLowerCase(), g.toLowerCase()); if (d < bd) { bd = d; best = g; } }
      W.warn.push(`Field '${f}' does not exist in this data` + (best && bd <= 3 ? `. Did you mean '${best}'?` : "."));
    }
    return f;
  }
  function lev(a, b) { const m = []; for (let i = 0; i <= a.length; i++) { m[i] = [i]; } for (let j = 1; j <= b.length; j++) m[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) m[i][j] = Math.min(m[i-1][j] + 1, m[i][j-1] + 1, m[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1)); return m[a.length][b.length]; }
  function ipToInt(ip) { const p = String(ip).split("."); if (p.length !== 4) return null; return p.reduce((a, x) => a * 256 + (+x), 0); }
  function cidr(range, ip) { const [b, bits] = range.split("/"); const x = ipToInt(ip), y = ipToInt(b); if (x === null || y === null) return false; const m = bits ? 2 ** 32 - 2 ** (32 - +bits) : 2 ** 32 - 1; return (x & m) >>> 0 === (y & m) >>> 0 || Math.floor(x / 2 ** (32 - (+bits || 32))) === Math.floor(y / 2 ** (32 - (+bits || 32))); }
  const SPAN = { ms: 0.001, s: 1, sec: 1, m: 60, min: 60, h: 3600, hr: 3600, d: 86400, day: 86400 };

  /* ---------- expression tokenizer & parser (where / eval / extend) ---------- */
  function tokenize(src, mode) {
    const T = []; let i = 0;
    const ops = ["==", "!=", "=~", "!~", "<=", ">=", "<", ">", "=", "+", "-", "*", "/", "%", "(", ")", ",", "..", ".", "~"];
    while (i < src.length) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '"' || (c === "'")) {
        let j = i + 1, v = "";
        while (j < src.length && src[j] !== c) { if (src[j] === "\\" && j + 1 < src.length) { v += src[j + 1] === "\\" ? "\\" : src[j + 1] === c ? c : "\\" + src[j + 1]; j += 2; continue; } v += src[j++]; }
        if (j >= src.length) err("A quote is not closed: check your \" and ' marks.");
        if (c === "'" && mode === "spl") T.push({ t: "id", v }); else T.push({ t: "str", v });
        i = j + 1; continue;
      }
      if (c === "@" && (src[i + 1] === '"' || src[i + 1] === "'")) { const q = src[i + 1]; let j = i + 2, v = ""; while (j < src.length && src[j] !== q) v += src[j++]; T.push({ t: "str", v }); i = j + 1; continue; }
      const num = src.slice(i).match(/^\d+(\.\d+)?(ms|sec|min|day|hr|s|m|h|d)?(?![A-Za-z_])/);
      if (num) { if (num[2] && mode === "kql") T.push({ t: "num", v: parseFloat(num[0]) * SPAN[num[2]] * 1000, span: true }); else if (num[2]) T.push({ t: "id", v: num[0] }); else T.push({ t: "num", v: parseFloat(num[0]) }); i += num[0].length; continue; }
      const dtm = src.slice(i).match(/^(datetime|todatetime)\s*\(\s*([^)'"]+?)\s*\)/i);
      if (dtm) { T.push({ t: "id", v: dtm[1] }, { t: "op", v: "(" }, { t: "str", v: dtm[2] }, { t: "op", v: ")" }); i += dtm[0].length; continue; }
      const id = src.slice(i).match(/^!?[A-Za-z_][\w.]*/);
      if (id) {
        let v = id[0];
        if (v.startsWith("!")) { T.push({ t: "op", v: "!" + v.slice(1) }); i += v.length; continue; }
        if (v.includes(".") && mode !== "spl" && !FIELDS.has(v)) { /* dotted names allowed in spl, avoid in kql */ }
        T.push({ t: "id", v }); i += v.length; continue;
      }
      const op = ops.find(o => src.startsWith(o, i));
      if (op) { T.push({ t: "op", v: op }); i += op.length; continue; }
      err(`Unexpected character '${c}'`);
    }
    return T;
  }
  function parseExpr(src, mode, created) {
    const T = tokenize(src, mode); let p = 0;
    const peek = () => T[p], next = () => T[p++];
    const isKw = (tk, ...ws) => tk && tk.t === "id" && ws.includes(tk.v.toLowerCase());
    const isOp = (tk, ...os) => tk && tk.t === "op" && os.includes(tk.v);
    function expect(v) { const t = next(); if (!t || t.v !== v) err(`Expected '${v}'` + (t ? ` but found '${t.v}'` : " at the end")); }
    function pOr() { let l = pAnd(); while (isKw(peek(), "or")) { next(); const r = pAnd(); const a = l; l = { k: "or", a, b: r }; } return l; }
    function pAnd() { let l = pNot(); while (isKw(peek(), "and")) { next(); const r = pNot(); const a = l; l = { k: "and", a, b: r }; } return l; }
    function pNot() { if (isKw(peek(), "not") && !(T[p + 1] && isOp(T[p + 1], "("))) { next(); return { k: "not", a: pNot() }; } return pCmp(); }
    const CMP = ["==", "!=", "=~", "!~", "<=", ">=", "<", ">", "="];
    const WORD = ["contains", "!contains", "contains_cs", "!contains_cs", "has", "!has", "has_cs", "startswith", "!startswith", "endswith", "!endswith", "in", "!in", "in~", "!in~", "matches", "like", "between", "has_any", "has_all"];
    function pCmp() {
      const l = pAdd(); const tk = peek();
      if (tk && tk.t === "op" && CMP.includes(tk.v)) { next(); return { k: "cmp", op: tk.v === "=" ? "==" : tk.v, a: l, b: pAdd() }; }
      if (tk && (tk.t === "id" || tk.t === "op") && WORD.includes(tk.v.toLowerCase()) || (tk && tk.t === "id" && tk.v === "in" && T[p + 1] && isOp(T[p + 1], "~"))) {
        next(); let w = tk.v.toLowerCase();
        if (w === "in" && isOp(peek(), "~")) { next(); w = "in~"; }
        if (w === "!in" && isOp(peek(), "~")) { next(); w = "!in~"; }
        if (w === "matches") { if (!isKw(next(), "regex")) err("Use 'matches regex \"...\"'"); return { k: "w", op: "regex", a: l, b: pAdd() }; }
        if (w === "in" || w === "!in" || w === "in~" || w === "!in~" || w === "has_any" || w === "has_all") { expect("("); const L = []; if (!isOp(peek(), ")")) { L.push(pOr()); while (isOp(peek(), ",")) { next(); L.push(pOr()); } } expect(")"); return { k: "in", op: w, a: l, list: L }; }
        if (w === "between") { expect("("); const lo = pAdd(); expect(".."); const hi = pAdd(); expect(")"); return { k: "between", a: l, lo, hi }; }
        return { k: "w", op: w, a: l, b: pAdd() };
      }
      return l;
    }
    function pAdd() { let l = pMul(); while (isOp(peek(), "+", "-") || (mode === "spl" && isOp(peek(), "."))) { const o = next().v; l = { k: "bin", op: o, a: l, b: pMul() }; } return l; }
    function pMul() { let l = pUn(); while (isOp(peek(), "*", "/", "%")) { const o = next().v; l = { k: "bin", op: o, a: l, b: pUn() }; } return l; }
    function pUn() { if (isOp(peek(), "-")) { next(); return { k: "bin", op: "-", a: { k: "lit", v: 0 }, b: pUn() }; } return pPrim(); }
    function pPrim() {
      const tk = next();
      if (!tk) err("The expression ends too early.");
      if (tk.t === "num" || tk.t === "str") return { k: "lit", v: tk.v };
      if (isOp(tk, "(")) { const e = pOr(); expect(")"); return e; }
      if (tk.t === "id") {
        if (isOp(peek(), "(")) {
          next(); const args = [];
          if (!isOp(peek(), ")")) { args.push(pOr()); while (isOp(peek(), ",")) { next(); args.push(pOr()); } }
          expect(")"); return { k: "fn", f: tk.v.toLowerCase(), args };
        }
        const lw = tk.v.toLowerCase();
        if (lw === "true" || lw === "false") return { k: "lit", v: lw === "true" };
        if (lw === "null") return { k: "lit", v: null };
        return { k: "fld", f: useField(tk.v, created) };
      }
      err(`Unexpected '${tk.v}'`);
    }
    const e = pOr();
    if (p < T.length) err(`Unexpected '${T[p].v}' after the end of the expression`);
    return e;
  }
  function cmpVals(a, b, op, mode) {
    if (a === null || a === undefined || b === null || b === undefined) {
      if (mode === "kql") { a = a ?? ""; b = b ?? ""; } else return null;
    }
    let x = a, y = b;
    const ta = toTime(a), tb = toTime(b);
    if (isNum(a) && isNum(b)) { x = +a; y = +b; }
    else if (!isNaN(ta) && (typeof b === "number")) { x = ta * 1000; y = b; }
    else if (!isNaN(tb) && (typeof a === "number")) { x = a; y = tb * 1000; }
    else if (!isNaN(ta) && !isNaN(tb)) { x = ta; y = tb; }
    else { x = S(a); y = S(b); if (op === "=~" || op === "!~") { x = x.toLowerCase(); y = y.toLowerCase(); } }
    switch (op) { case "==": case "=~": return x === y; case "!=": case "!~": return x !== y; case "<": return x < y; case ">": return x > y; case "<=": return x <= y; case ">=": return x >= y; }
  }
  const hasTerm = (s, t) => new RegExp("(^|[^A-Za-z0-9])" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([^A-Za-z0-9]|$)", "i").test(s);
  function ev(e, r, mode) {
    switch (e.k) {
      case "lit": return e.v;
      case "fld": return r[e.f] ?? null;
      case "and": { const a = ev(e.a, r, mode); if (!a) return false; return !!ev(e.b, r, mode); }
      case "or": return !!(ev(e.a, r, mode) || ev(e.b, r, mode));
      case "not": { const a = ev(e.a, r, mode); return a === null ? null : !a; }
      case "cmp": return cmpVals(ev(e.a, r, mode), ev(e.b, r, mode), e.op, mode);
      case "between": { const v = ev(e.a, r, mode); return cmpVals(v, ev(e.lo, r, mode), ">=", mode) && cmpVals(v, ev(e.hi, r, mode), "<=", mode); }
      case "bin": {
        const a = ev(e.a, r, mode), b = ev(e.b, r, mode);
        if (e.op === "." || (e.op === "+" && (!isNum(a) || !isNum(b)))) return S(a) + S(b);
        if (a === null || b === null) return null;
        const x = +a, y = +b; return e.op === "+" ? x + y : e.op === "-" ? x - y : e.op === "*" ? x * y : e.op === "/" ? x / y : x % y;
      }
      case "in": {
        const v = S(ev(e.a, r, mode)); const L = e.list.map(x => S(ev(x, r, mode)));
        if (e.op === "has_any") return L.some(t => hasTerm(v, t));
        if (e.op === "has_all") return L.every(t => hasTerm(v, t));
        const ci = e.op.endsWith("~") || mode === "spl";
        const hit = ci ? L.some(x => x.toLowerCase() === v.toLowerCase()) : L.includes(v);
        return e.op.startsWith("!") ? !hit : hit;
      }
      case "w": {
        const raw = ev(e.a, r, mode); const v = S(raw), t = S(ev(e.b, r, mode));
        const lv = v.toLowerCase(), lt = t.toLowerCase();
        switch (e.op) {
          case "contains": return lv.includes(lt); case "!contains": return !lv.includes(lt);
          case "contains_cs": return v.includes(t); case "!contains_cs": return !v.includes(t);
          case "has": return hasTerm(v, t); case "!has": return !hasTerm(v, t); case "has_cs": return v.includes(t) && hasTerm(v, t);
          case "startswith": return lv.startsWith(lt); case "!startswith": return !lv.startsWith(lt);
          case "endswith": return lv.endsWith(lt); case "!endswith": return !lv.endsWith(lt);
          case "regex": try { return new RegExp(t).test(v); } catch (x) { err("That regex is not valid: " + x.message); }
          case "like": return raw !== null && new RegExp("^" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".") + "$", "s").test(v);
        }
      }
      case "fn": return fn(e, r, mode);
    }
  }
  function fn(e, r, mode) {
    const A = i => ev(e.args[i], r, mode), n = e.args.length;
    switch (e.f) {
      case "isnull": return A(0) === null || A(0) === undefined;
      case "isnotnull": return !(A(0) === null || A(0) === undefined);
      case "isempty": { const v = A(0); return v === null || v === undefined || v === ""; }
      case "isnotempty": { const v = A(0); return !(v === null || v === undefined || v === ""); }
      case "len": case "strlen": return A(0) === null ? null : S(A(0)).length;
      case "lower": case "tolower": return A(0) === null ? null : S(A(0)).toLowerCase();
      case "upper": case "toupper": return A(0) === null ? null : S(A(0)).toUpperCase();
      case "tostring": return S(A(0));
      case "tonumber": case "toint": case "tolong": case "todouble": case "toreal": { const v = A(0); return isNum(v) ? +v : null; }
      case "round": { const v = +A(0), d = n > 1 ? +A(1) : 0; return Math.round(v * 10 ** d) / 10 ** d; }
      case "abs": return Math.abs(+A(0));
      case "if": case "iif": case "iff": return A(0) ? A(1) : A(2);
      case "case": { for (let i = 0; i + 1 < n; i += 2) if (A(i)) return A(i + 1); return n % 2 ? A(n - 1) : null; }
      case "coalesce": for (let i = 0; i < n; i++) { const v = A(i); if (v !== null && v !== undefined && v !== "") return v; } return null;
      case "like": return ev({ k: "w", op: "like", a: e.args[0], b: e.args[1] }, r, mode);
      case "match": try { return A(0) !== null && new RegExp(S(A(1))).test(S(A(0))); } catch (x) { err("That regex is not valid: " + x.message); }
      case "cidrmatch": return cidr(S(A(0)), S(A(1)));
      case "ipv4_is_in_range": return cidr(S(A(1)), S(A(0)));
      case "ipv4_is_private": { const v = S(A(0)); return ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].some(c => cidr(c, v)); }
      case "substr": { const s = S(A(0)); return mode === "spl" ? s.substr(+A(1) - 1, n > 2 ? +A(2) : undefined) : s.substr(+A(1), n > 2 ? +A(2) : undefined); }
      case "substring": return S(A(0)).substr(+A(1), n > 2 ? +A(2) : undefined);
      case "strcat": return e.args.map((_, i) => S(A(i))).join("");
      case "replace": case "replace_string": return S(A(0)).split(S(A(1))).join(S(A(2)));
      case "replace_regex": return S(A(0)).replace(new RegExp(S(A(1)), "g"), S(A(2)));
      case "split": return S(A(0)).split(S(A(1)));
      case "array_length": case "mvcount": { const v = A(0); return Array.isArray(v) ? v.length : v === null ? null : 1; }
      case "extract": { const m = S(A(2)).match(new RegExp(S(A(0)))); return m ? m[+A(1)] ?? null : null; }
      case "countof": return S(A(0)).split(S(A(1))).length - 1;
      case "base64_decode_tostring": case "base64decode": return b64(S(A(0)));
      case "now": return DB.now * 1000;
      case "ago": return DB.now * 1000 - +A(0);
      case "datetime": case "todatetime": { const v = A(0); const t = toTime(typeof v === "number" ? v : S(v)); return isNaN(t) ? null : t * 1000; }
      case "bin": case "floor": { const v = A(0), s = +A(1); const t = toTime(v); if (!isNaN(t) && typeof v === "string") { const ms = Math.floor(t * 1000 / s) * s; return new Date(ms).toISOString().replace(".000", ""); } return Math.floor(+v / s) * s; }
      case "strftime": { const t = +A(0), d = new Date(t * 1000), f = n > 1 ? S(A(1)) : "%Y-%m-%d %H:%M:%S", p2 = x => String(x).padStart(2, "0");
        return f.replace(/%Y/g, d.getUTCFullYear()).replace(/%m/g, p2(d.getUTCMonth() + 1)).replace(/%d/g, p2(d.getUTCDate())).replace(/%H/g, p2(d.getUTCHours())).replace(/%M/g, p2(d.getUTCMinutes())).replace(/%S/g, p2(d.getUTCSeconds())).replace(/%A/g, ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][d.getUTCDay()]); }
      case "hourofday": { const t = toTime(A(0)); return isNaN(t) ? null : new Date(t * 1000).getUTCHours(); }
      case "dayofweek": { const t = toTime(A(0)); return isNaN(t) ? null : new Date(t * 1000).getUTCDay() * 86400000; }
      case "datetime_part": { const t = toTime(A(1)); if (isNaN(t)) return null; const d = new Date(t * 1000), part = S(A(0)).toLowerCase(); return { hour: d.getUTCHours(), minute: d.getUTCMinutes(), day: d.getUTCDate(), month: d.getUTCMonth() + 1, year: d.getUTCFullYear() }[part] ?? null; }
      case "format_datetime": { const t = toTime(A(0)); return isNaN(t) ? null : new Date(t * 1000).toISOString().slice(0, 19).replace("T", " "); }
      case "datetime_diff": { const a = toTime(A(1)), b = toTime(A(2)), u = S(A(0)).toLowerCase(); const sec = a - b; return Math.trunc(sec / ({ second: 1, minute: 60, hour: 3600, day: 86400 }[u] || 1)); }
      case "in": { const v = S(A(0)); for (let i = 1; i < n; i++) if (S(A(i)) === v) return true; return false; }
      case "searchmatch": return S(r._raw).toLowerCase().includes(S(A(0)).toLowerCase());
      case "not": return !A(0);
    }
    err(`The function ${e.f}() is not supported in this lab.`);
  }
  function b64(s) {
    try {
      const bin = typeof atob !== "undefined" ? atob(s) : Buffer.from(s, "base64").toString("binary");
      let out = "";
      const utf16 = bin.length > 3 && bin.charCodeAt(1) === 0 && bin.charCodeAt(3) === 0;
      if (utf16) { for (let i = 0; i + 1 < bin.length; i += 2) out += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8)); }
      else out = bin;
      return out;
    } catch (x) { return null; }
  }

  /* ---------- aggregation ---------- */
  function parseAggs(src, mode, created) {
    // returns [{fn, field|expr, as}]
    const out = []; const s = src.trim();
    if (!s) return out;
    let i = 0;
    const parts = [];
    { let depth = 0, cur = "", q = null;
      for (const c of s) { if (q) { cur += c; if (c === q) q = null; continue; } if (c === '"' || c === "'") { q = c; cur += c; continue; }
        if (c === "(") depth++; if (c === ")") depth--; if (c === "," && depth === 0) { parts.push(cur.trim()); cur = ""; continue; } cur += c; }
      if (cur.trim()) parts.push(cur.trim()); }
    const expanded = [];
    if (mode === "spl") for (const p of parts) { // spl allows space separated aggs: count dc(x) as y
      const toks = p.match(/[A-Za-z_]\w*(\([^)]*\))?(\s+as\s+[\w.]+)?/gi) || [];
      expanded.push(...toks);
    } else expanded.push(...parts);
    for (const p of expanded) {
      let m;
      if (mode === "kql") {
        const AGG = /\b(count|dcount|sum|avg|min|max|countif|dcountif|make_set|make_list)\s*\(/g;
        m = p.match(/^(?:([A-Za-z_]\w*)\s*=\s*)?([A-Za-z_]\w*)\s*\((.*)\)$/s);
        const inner = m ? m[3] : "";
        if (!m || !/^(count|dcount|sum|avg|min|max|make_set|make_list|countif|dcountif|arg_max|arg_min|take_any|any)$/i.test(m[2]) || /\b(count|dcount|sum|avg|min|max)\s*\(/.test(inner) && !/^(countif|dcountif)$/i.test(m[2])) {
          const mm2 = p.match(/^(?:([A-Za-z_]\w*)\s*=\s*)?([\s\S]+)$/s);
          let expr = mm2[2], subs = [], k = 0, out2 = "", i2 = 0, mt;
          AGG.lastIndex = 0;
          while ((mt = AGG.exec(expr))) {
            let d = 1, j = AGG.lastIndex; while (j < expr.length && d) { if (expr[j] === "(") d++; if (expr[j] === ")") d--; j++; }
            const call = expr.slice(mt.index, j); const ph = "__agg" + (k++);
            subs.push(parseAggs(ph + "=" + call, "kql", created)[0]); out2 += expr.slice(i2, mt.index) + ph; i2 = j; AGG.lastIndex = j;
          }
          out2 += expr.slice(i2);
          if (!subs.length) err(`'${p}' has no aggregation. Use count(), dcount(Field), sum(Field)…`);
          subs.forEach(x => created.add(x.as));
          const a = { fn: "expr", as: mm2[1] || "Column1", subs, expr2: parseExpr(out2, "kql", created) };
          out.push(a); created.add(a.as); continue;
        }
        if (!m) err(`I can't read the aggregation '${p}'. Use count(), dcount(Field), sum(Field), countif(cond), make_set(Field)…`);
        const f = m[2].toLowerCase(), arg = m[3].trim();
        const def = { count: "count_", dcount: "dcount_" + arg, sum: "sum_" + arg, avg: "avg_" + arg, min: "min_" + arg, max: "max_" + arg, make_set: "set_" + arg, make_list: "list_" + arg, countif: "countif_", dcountif: "dcountif_", arg_max: "max_" + arg.split(",")[0], arg_min: "min_" + arg.split(",")[0], take_any: arg, any: arg }[f];
        if (!def) err(`The aggregation ${f}() is not supported in this lab.`);
        const a = { fn: f, as: m[1] || def };
        if (f === "countif" || f === "dcountif") { const [c1, c2] = splitTop(arg); a.expr = parseExpr(f === "countif" ? arg : c2, mode, created); if (f === "dcountif") a.field = useField(c1.trim(), created); }
        else if (f === "arg_max" || f === "arg_min") { const [x] = splitTop(arg); a.field = useField(x.trim(), created); a.all = true; }
        else if (arg && arg !== "*") a.field = useField(arg, created);
        out.push(a);
      } else {
        m = p.match(/^([A-Za-z_]\w*)(?:\((.*)\))?(?:\s+as\s+([\w.]+))?$/is);
        if (!m) err(`I can't read the stats function '${p}'.`);
        let f = m[1].toLowerCase(); const arg = (m[2] || "").trim();
        if (f === "c") f = "count"; if (f === "distinct_count") f = "dc";
        if (!["count", "dc", "sum", "avg", "mean", "min", "max", "values", "list", "earliest", "latest", "range"].includes(f)) err(`The stats function ${f}() is not supported in this lab.`);
        const a = { fn: f, as: m[3] || (arg ? `${f}(${arg})` : f) };
        if (arg) a.field = useField(arg, created);
        out.push(a);
      }
      created.add(out[out.length - 1].as);
    }
    return out;
  }
  function splitTop(s) { const o = []; let d = 0, cur = ""; for (const c of s) { if (c === "(") d++; if (c === ")") d--; if (c === "," && !d) { o.push(cur); cur = ""; continue; } cur += c; } o.push(cur); return o; }
  function agg(a, rows, mode) {
    const vals = () => rows.map(r => r[a.field]).filter(v => v !== null && v !== undefined && v !== "");
    switch (a.fn) {
      case "count": return a.field ? vals().length : rows.length;
      case "dc": case "dcount": return new Set(vals().map(S)).size;
      case "sum": return vals().reduce((x, y) => x + (+y || 0), 0);
      case "avg": case "mean": { const v = vals(); return v.length ? Math.round(v.reduce((x, y) => x + (+y || 0), 0) / v.length * 100) / 100 : null; }
      case "min": { const v = vals(); return v.length ? v.reduce((x, y) => cmpVals(y, x, "<", mode) ? y : x) : null; }
      case "max": { const v = vals(); return v.length ? v.reduce((x, y) => cmpVals(y, x, ">", mode) ? y : x) : null; }
      case "range": { const v = vals().map(Number); return v.length ? Math.max(...v) - Math.min(...v) : null; }
      case "values": case "make_set": return [...new Set(vals().map(S))].sort();
      case "list": case "make_list": return vals().map(S);
      case "earliest": { const r = rows.filter(x => x[a.field] !== undefined).sort((x, y) => x._time - y._time)[0]; return r ? r[a.field] : null; }
      case "latest": { const r = rows.filter(x => x[a.field] !== undefined).sort((x, y) => y._time - x._time)[0]; return r ? r[a.field] : null; }
      case "countif": return rows.filter(r => ev(a.expr, r, mode)).length;
      case "dcountif": return new Set(rows.filter(r => ev(a.expr, r, mode)).map(r => S(r[a.field]))).size;
      case "take_any": case "any": return rows.length ? rows[0][a.field] ?? null : null;
      case "arg_max": case "arg_min": { let best = null; for (const r of rows) if (best === null || cmpVals(r[a.field], best[a.field], a.fn === "arg_max" ? ">" : "<", mode)) best = r; return best; }
    }
  }
  function evAggExpr(a, rows) { const o = {}; a.subs.forEach(x => o[x.as] = agg(x, rows, "kql")); return ev(a.expr2, o, "kql"); }
  function groupBy(rows, keyFns, mode) {
    const g = new Map();
    for (const r of rows) {
      let kv = keyFns.map(k => k.f(r));
      if (mode === "kql") kv = kv.map(v => v === null || v === undefined ? "" : v);
      else if (kv.some(v => v === null || v === undefined || v === "") && keyFns.length) continue;
      const key = JSON.stringify(kv);
      if (!g.has(key)) g.set(key, { kv, rows: [] });
      g.get(key).rows.push(r);
    }
    return [...g.values()];
  }

  /* ---------- SPL ---------- */
  function splTokens(s) {
    const T = []; let cur = "", q = false;
    const flush = () => { if (cur) T.push(cur); cur = ""; };
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (q) { cur += c; if (c === "\\" && i + 1 < s.length) { cur += s[++i]; continue; } if (c === '"') q = false; continue; }
      if (c === '"') { q = true; cur += c; continue; }
      if (/\s/.test(c)) { flush(); continue; }
      if ((c === "(" || c === ")") && !/[=<>!]$/.test(cur)) { flush(); T.push(c); continue; }
      cur += c;
    }
    if (q) err("A quote is not closed: check your \" marks.");
    flush(); return T;
  }
  const unq = v => v.length > 1 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\") : v;
  function splSearch(src, created) {
    const T = splTokens(src); let p = 0;
    const peek = () => T[p];
    function pAnd() { const L = []; while (p < T.length && peek() !== ")" && peek() !== "OR") { if (peek() === "AND") { p++; continue; } L.push(pOr()); } return { k: "and", L }; }
    function pOr() { let l = pNot(); while (peek() === "OR") { p++; l = { k: "or", a: l, b: pNot() }; } return l; }
    function pNot() { if (peek() === "NOT") { p++; return { k: "not", a: pNot() }; } return pTerm(); }
    function pTerm() {
      const t = T[p++];
      if (t === undefined) err("The search ends too early.");
      if (t === "(") { const e = pAnd(); if (T[p++] !== ")") err("A '(' is not closed."); return e; }
      if (T[p] === "IN" && T[p + 1] === "(") {
        p += 2; const L = []; while (p < T.length && T[p] !== ")") { T[p].split(",").map(x => x.trim()).filter(Boolean).forEach(x => L.push(unq(x))); p++; }
        p++; return { k: "in", f: useField(t, created), L };
      }
      const m = t.match(/^([A-Za-z_][\w.:]*)(!=|>=|<=|=|>|<)(.*)$/s);
      if (m && !m[1].includes(":")) {
        let val = m[3];
        if (val === "" && T[p] && T[p].startsWith('"')) val = T[p++];
        return { k: "fv", f: useField(m[1], created), op: m[2], v: unq(val) };
      }
      return { k: "term", v: unq(t) };
    }
    const e = pAnd();
    if (p < T.length) err(`Unexpected '${T[p]}' in the search.`);
    return e;
  }
  function matchVal(rv, v) {
    if (rv === undefined || rv === null) return false;
    if (Array.isArray(rv)) return rv.some(x => matchVal(x, v));
    if (v.includes("*")) return wild(v).test(S(rv));
    if (isNum(rv) && isNum(v)) return +rv === +v;
    return S(rv).toLowerCase() === v.toLowerCase();
  }
  function splEval(e, r) {
    switch (e.k) {
      case "and": return e.L.every(x => splEval(x, r));
      case "or": return splEval(e.a, r) || splEval(e.b, r);
      case "not": return !splEval(e.a, r);
      case "in": return e.L.some(v => matchVal(r[e.f], v));
      case "term": { const raw = S(r._raw); return e.v.includes("*") ? wild(e.v, false).test(raw) : raw.toLowerCase().includes(e.v.toLowerCase()); }
      case "fv": {
        const rv = r[e.f];
        if (e.op === "=") return matchVal(rv, e.v);
        if (e.op === "!=") return rv !== undefined && rv !== null && !matchVal(rv, e.v);
        if (rv === undefined || rv === null) return false;
        return cmpVals(rv, e.v, e.op, "spl");
      }
    }
  }
  function runSPL(q) {
    const segs = splitPipes(q); const created = new Set();
    let first = segs[0].replace(/^search\s+/i, "");
    let rows = base(DB.all), cols = null, table = false;
    if (first) { const e = splSearch(first, created); rows = rows.filter(r => splEval(e, r)); }
    rows = rows.slice().sort((a, b) => b._time - a._time);  // Splunk returns newest first
    for (let i = 1; i < segs.length; i++) {
      const s = segs[i]; const m = s.match(/^(\w+)\s*([\s\S]*)$/); if (!m) err("There is an empty command between two pipes.");
      const cmd = m[1].toLowerCase(), arg = m[2].trim();
      switch (cmd) {
        case "search": { const e = splSearch(arg, created); rows = rows.filter(r => splEval(e, r)); break; }
        case "where": { if (!arg) err("where needs a condition, e.g. | where count > 10"); const e = parseExpr(arg, "spl", created); rows = rows.filter(r => ev(e, r, "spl") === true); break; }
        case "eval": {
          for (const part of splitTop(arg)) { const mm = part.match(/^\s*([\w.]+)\s*=(?!=)\s*([\s\S]+)$/); if (!mm) err("eval needs name=expression"); const e = parseExpr(mm[2], "spl", created); created.add(mm[1]); rows = rows.map(r => ({ ...r, [mm[1]]: ev(e, r, "spl") })); if (cols && !cols.includes(mm[1])) cols.push(mm[1]); }
          break;
        }
        case "stats": case "eventstats": {
          const mm = arg.match(/^([\s\S]*?)(?:\s+by\s+([\s\S]+))?$/i);
          const aggs = parseAggs(mm[1], "spl", created);
          if (!aggs.length) err("stats needs a function, e.g. | stats count by host");
          const by = (mm[2] || "").split(/[\s,]+/).filter(Boolean).map(f => useField(f, created));
          const groups = groupBy(rows, by.map(f => ({ f: r => r[f] })));
          if (cmd === "eventstats") { const out = []; for (const g of groups) { const add = {}; aggs.forEach(a => add[a.as] = agg(a, g.rows, "spl")); g.rows.forEach(r => out.push({ ...r, ...add })); } rows = out.sort((a, b) => b._time - a._time); break; }
          rows = groups.map(g => { const o = {}; by.forEach((f, j) => o[f] = g.kv[j]); aggs.forEach(a => o[a.as] = agg(a, g.rows, "spl")); return o; });
          if (!by.length && !groups.length) rows = [Object.fromEntries(aggs.map(a => [a.as, agg(a, [], "spl")]))];
          rows.sort((a, b) => by.map(f => S(a[f]).localeCompare(S(b[f]), undefined, { numeric: true })).find(x => x) || 0);
          cols = [...by, ...aggs.map(a => a.as)]; table = true; break;
        }
        case "top": case "rare": {
          const lim = (arg.match(/limit=(\d+)/) || [])[1]; const rest = arg.replace(/limit=\d+/, "").trim();
          const [fs, byp] = rest.split(/\s+by\s+/i); const fields = fs.split(/[\s,]+/).filter(Boolean).map(f => useField(f, created));
          const groups = groupBy(rows, fields.map(f => ({ f: r => r[f] })));
          const tot = groups.reduce((x, g) => x + g.rows.length, 0);
          rows = groups.map(g => { const o = {}; fields.forEach((f, j) => o[f] = g.kv[j]); o.count = g.rows.length; o.percent = Math.round(1e4 * g.rows.length / tot) / 100; return o; })
            .sort((a, b) => cmd === "top" ? b.count - a.count : a.count - b.count).slice(0, +(lim || 10));
          cols = [...fields, "count", "percent"]; table = true; created.add("count"); created.add("percent"); break;
        }
        case "table": case "fields": {
          if (cmd === "fields" && arg.startsWith("-")) { const rm = arg.slice(1).split(/[\s,]+/).filter(Boolean); cols = (cols || inferCols(rows)).filter(c => !rm.includes(c)); break; }
          const fs = arg.split(/[\s,]+/).filter(Boolean).map(f => (f.includes("*") ? f : useField(f, created)));
          const all = inferCols(rows, true);
          cols = fs.flatMap(f => f.includes("*") ? all.filter(c => wild(f).test(c)) : [f]); table = table || cmd === "table"; break;
        }
        case "rename": {
          for (const part of splitTop(arg)) { const mm = part.trim().match(/^([\w.()*]+|"[^"]+")\s+as\s+([\w.]+|"[^"]+")$/i); if (!mm) err("rename needs: old as new"); const a = unq(mm[1]), b = unq(mm[2]); rows = rows.map(r => { const o = { ...r }; if (a in o) { o[b] = o[a]; delete o[a]; } return o; }); if (cols) cols = cols.map(c => c === a ? b : c); created.add(b); }
          break;
        }
        case "sort": {
          let lim = null; const tk = arg.replace(/([-+])\s+/g, "$1").split(/[\s,]+/).filter(Boolean);
          if (tk.length && /^\d+$/.test(tk[0])) lim = +tk.shift();
          const keys = tk.map(x => { const mm = x.match(/^([-+])?(?:(?:num|str|ip|auto)\()?([\w.()]+?)\)?$/); if (!mm) err(`I can't read the sort key '${x}'.`); return { f: mm[2], d: mm[1] === "-" ? -1 : 1 }; });
          keys.forEach(k => useField(k.f, created));
          rows = rows.slice().sort((a, b) => { for (const k of keys) { const x = a[k.f], y = b[k.f]; if (x === y) continue; if (x === undefined || x === null) return 1; if (y === undefined || y === null) return -1; const c = isNum(x) && isNum(y) ? (+x - +y) : S(x).localeCompare(S(y)); if (c) return c * k.d; } return 0; });
          if (lim) rows = rows.slice(0, lim); break;
        }
        case "head": rows = rows.slice(0, +(arg || 10)); break;
        case "tail": rows = rows.slice(-(+(arg || 10))); break;
        case "dedup": { const fs = arg.split(/[\s,]+/).filter(x => x && !x.includes("=")).map(f => useField(f, created)); const seen = new Set(); rows = rows.filter(r => { if (fs.some(f => r[f] === undefined)) return false; const k = JSON.stringify(fs.map(f => r[f])); if (seen.has(k)) return false; seen.add(k); return true; }); break; }
        case "bin": case "bucket": {
          const mm = arg.match(/^([\w.]+)\s+span=(\d+)(s|m|h|d)$/i) || arg.match(/^span=(\d+)(s|m|h|d)\s+([\w.]+)$/i);
          if (!mm) err("bin needs: | bin _time span=5m");
          const f = mm.length === 4 && isNaN(+mm[1]) ? mm[1] : mm[3], sp = (mm.length === 4 && isNaN(+mm[1]) ? +mm[2] * SPAN[mm[3]] : +mm[1] * SPAN[mm[2]]);
          rows = rows.map(r => ({ ...r, [f]: Math.floor(+r[f] / sp) * sp })); break;
        }
        case "timechart": {
          const sp = arg.match(/span=(\d+)(s|m|h|d)/i); const s2 = sp ? +sp[1] * SPAN[sp[2]] : 3600;
          const rest = arg.replace(/span=\S+/, "").trim(); const mm = rest.match(/^([\s\S]*?)(?:\s+by\s+([\w.]+))?$/i);
          const aggs = parseAggs(mm[1] || "count", "spl", created);
          const by = mm[2] ? [useField(mm[2], created)] : [];
          const groups = groupBy(rows.map(r => ({ ...r, _time: Math.floor(r._time / s2) * s2 })), [{ f: r => r._time }, ...by.map(f => ({ f: r => r[f] }))]);
          rows = groups.map(g => { const o = { _time: g.kv[0] }; by.forEach((f, j) => o[f] = g.kv[j + 1]); aggs.forEach(a => o[a.as] = agg(a, g.rows, "spl")); return o; }).sort((a, b) => a._time - b._time);
          cols = ["_time", ...by, ...aggs.map(a => a.as)]; table = true; break;
        }
        case "regex": { const mm = arg.match(/^(?:([\w.]+)\s*(!?=)\s*)?"([\s\S]*)"$/); if (!mm) err('regex needs: | regex field="pattern"'); const f = mm[1] || "_raw", re = new RegExp(mm[3]); rows = rows.filter(r => mm[2] === "!=" ? !re.test(S(r[f])) : re.test(S(r[f]))); break; }
        case "rex": case "transaction": case "lookup": case "join": case "append": err(`'${cmd}' is not available in this lab. Most hunts here only need search, where, stats, eval, sort and table.`);
        default: err(`Unknown command '${cmd}'.`);
      }
    }
    return { rows, cols: cols || inferCols(rows), table };
  }
  function inferCols(rows, all) {
    const seen = new Set(), out = [];
    for (const r of rows.slice(0, all ? 5000 : 200)) for (const k of Object.keys(r)) if (!k.startsWith("_") && !k.startsWith("date_") && k !== "index" && k !== "sourcetype" && !seen.has(k)) { seen.add(k); out.push(k); }
    return all ? ["_time", ...out] : out;
  }

  /* ---------- KQL ---------- */
  function runKQL(q) {
    const segs = splitPipes(q); const created = new Set();
    const head = segs[0].trim();
    if (/^let\s/i.test(head)) err("'let' statements are not supported in this lab: write the query in one pipeline.");
    let rows, cols = null, table = false;
    const um = head.match(/^union\s+(.+)$/i);
    if (um) { const names = um[1].split(",").map(x => x.trim()); rows = base(names.flatMap(n => { if (!DB.tables[n]) err(`Unknown table '${n}'.`); return DB.tables[n].rows; })); }
    else if (head === "search *" || head === "*") rows = base(DB.all);
    else {
      const t = DB.tables[head];
      if (!t) { const g = Object.keys(DB.tables).find(n => n.toLowerCase() === head.toLowerCase()); err(g ? `Table names are case-sensitive: use '${g}', not '${head}'.` : `Unknown table '${head}'. Tables: ${Object.keys(DB.tables).join(", ")}.`); }
      rows = base(t.rows); cols = t.cols.slice();
    }
    for (let i = 1; i < segs.length; i++) {
      const s = segs[i]; const m = s.match(/^([\w-]+)\s*([\s\S]*)$/); if (!m) err("There is an empty step between two pipes.");
      let cmd = m[1].toLowerCase(), arg = m[2].trim();
      if (cmd === "order" || cmd === "sort") { arg = arg.replace(/^by\s+/i, ""); cmd = "sort"; }
      switch (cmd) {
        case "where": case "filter": { if (!arg) err("where needs a condition."); const e = parseExpr(arg, "kql", created); rows = rows.filter(r => ev(e, r, "kql") === true); break; }
        case "search": { const t = arg.replace(/^"|"$/g, "").toLowerCase(); rows = rows.filter(r => S(r._raw).toLowerCase().includes(t)); break; }
        case "extend": {
          for (const part of splitTop(arg)) { const mm = part.match(/^\s*([\w]+)\s*=(?!=)\s*([\s\S]+)$/); if (!mm) err("extend needs Name = expression"); const e = parseExpr(mm[2], "kql", created); created.add(mm[1]); rows = rows.map(r => ({ ...r, [mm[1]]: ev(e, r, "kql") })); if (cols && !cols.includes(mm[1])) cols.push(mm[1]); }
          break;
        }
        case "project": {
          const out = [];
          for (const part of splitTop(arg)) { const mm = part.match(/^\s*([\w]+)\s*=(?!=)\s*([\s\S]+)$/); if (mm) { const e = parseExpr(mm[2], "kql", created); created.add(mm[1]); rows = rows.map(r => ({ ...r, [mm[1]]: ev(e, r, "kql") })); out.push(mm[1]); } else { const f = part.trim(); useField(f, created); out.push(f); } }
          cols = out; break;
        }
        case "project-away": { const rm = arg.split(",").map(x => x.trim()); cols = (cols || inferCols(rows)).filter(c => !rm.includes(c)); break; }
        case "project-rename": { for (const part of splitTop(arg)) { const [a, b] = part.split("=").map(x => x.trim()); rows = rows.map(r => { const o = { ...r }; o[a] = o[b]; delete o[b]; return o; }); if (cols) cols = cols.map(c => c === b ? a : c); created.add(a); } break; }
        case "summarize": {
          const mm = arg.match(/^([\s\S]*?)(?:\bby\b([\s\S]+))?$/i);
          const aggs = parseAggs(mm[1], "kql", created);
          const byParts = mm[2] ? splitTop(mm[2]).map(x => x.trim()).filter(Boolean) : [];
          const by = byParts.map(b => { const bm = b.match(/^(?:(\w+)\s*=\s*)?([\s\S]+)$/); const e = parseExpr(bm[2], "kql", created); const name = bm[1] || (e.k === "fld" ? e.f : e.k === "fn" && e.f === "bin" && e.args[0].k === "fld" ? e.args[0].f : "Column1"); created.add(name); return { name, f: r => ev(e, r, "kql") }; });
          const groups = groupBy(rows, by, "kql");
          rows = groups.map(g => { const o = {}; by.forEach((b, j) => o[b.name] = g.kv[j]); aggs.forEach(a => { const v = a.expr2 ? evAggExpr(a, g.rows) : agg(a, g.rows, "kql"); if (a.all && v) { Object.assign(o, Object.fromEntries(Object.entries(v).filter(([k]) => !k.startsWith("_") && !(k in o)))); } else o[a.as] = v; }); return o; });
          if (!by.length && !rows.length) rows = [Object.fromEntries(aggs.map(a => [a.as, agg(a, [], "kql")]))];
          cols = [...by.map(b => b.name), ...aggs.filter(a => !a.all).map(a => a.as)]; if (aggs.some(a => a.all)) cols = null; table = true; break;
        }
        case "count": rows = [{ Count: rows.length }]; cols = ["Count"]; table = true; break;
        case "distinct": { const fs = arg.split(",").map(x => useField(x.trim(), created)); const seen = new Set(); rows = rows.filter(r => { const k = JSON.stringify(fs.map(f => r[f] ?? "")); if (seen.has(k)) return false; seen.add(k); return true; }).map(r => Object.fromEntries(fs.map(f => [f, r[f]]))); cols = fs; table = true; break; }
        case "take": case "limit": rows = rows.slice(0, +arg || 10); break;
        case "top": case "sort": {
          let lim = null, a2 = arg;
          if (cmd === "top") { const mm = arg.match(/^(\d+)\s+by\s+([\s\S]+)$/i); if (!mm) err("top needs: | top 10 by Field desc"); lim = +mm[1]; a2 = mm[2]; }
          const keys = splitTop(a2).map(x => { const mm = x.trim().match(/^([\w]+)(?:\s+(asc|desc))?(?:\s+nulls\s+\w+)?$/i); if (!mm) err(`I can't read the sort key '${x.trim()}'.`); useField(mm[1], created); return { f: mm[1], d: (mm[2] || "desc").toLowerCase() === "asc" ? 1 : -1 }; });
          rows = rows.slice().sort((a, b) => { for (const k of keys) { const x = a[k.f], y = b[k.f]; if (x === y) continue; if (x === undefined || x === null) return 1; if (y === undefined || y === null) return -1; const c = isNum(x) && isNum(y) ? (+x - +y) : (!isNaN(toTime(x)) && !isNaN(toTime(y)) ? toTime(x) - toTime(y) : S(x).localeCompare(S(y))); if (c) return c * k.d; } return 0; });
          if (lim) rows = rows.slice(0, lim); break;
        }
        case "join": case "lookup": case "parse": case "mv-expand": case "make-series": case "render":
          if (cmd === "render") break;
          err(`'${cmd}' is not available in this lab. Try where, summarize, extend, project and sort.`);
        default: err(`Unknown operator '${cmd}'.`);
      }
    }
    return { rows, cols: cols || inferCols(rows), table };
  }

  /* ---------- Sigma ---------- */
  const LOGSRC = [
    [{ category: "process_creation" }, r => r._table === "Sysmon" && r.EventID === 1],
    [{ category: "network_connection" }, r => r._table === "Sysmon" && r.EventID === 3],
    [{ category: "dns_query" }, r => r._table === "Sysmon" && r.EventID === 22],
    [{ category: "file_event" }, r => r._table === "Sysmon" && r.EventID === 11],
    [{ category: "registry_set" }, r => r._table === "Sysmon" && r.EventID === 13],
    [{ category: "process_access" }, r => r._table === "Sysmon" && r.EventID === 10],
    [{ service: "security" }, r => r._table === "SecurityEvent" && r.EventID !== 7045],
    [{ service: "system" }, r => r._table === "SecurityEvent" && r.EventID === 7045],
    [{ category: "proxy" }, r => r._table === "Proxy"],
    [{ category: "webserver" }, r => r._table === "WebAccess"],
    [{ service: "auth" }, r => r._table === "LinuxAuth"],
    [{ service: "cloudtrail" }, r => r._table === "CloudTrail"],
    [{ service: "signinlogs" }, r => r._table === "SigninLogs"],
    [{ service: "exchange" }, r => r._table === "OfficeActivity"],
    // Phase 5 additions (detection library): the remaining estate tables, using Sigma-style taxonomy names
    [{ category: "firewall" }, r => r._table === "Firewall"],
    [{ category: "dns" }, r => r._table === "DNS"],
    [{ product: "linux", service: "auditd" }, r => r._table === "Auditd"],
    [{ category: "antivirus" }, r => r._table === "AVEvents"],
    [{ service: "email" }, r => r._table === "EmailEvents"],
    [{ service: "auditlogs" }, r => r._table === "AuditLogs"],
    [{ category: "dlp" }, r => r._table === "DLP"],
    [{ service: "mdm" }, r => r._table === "MDM"],
    [{ product: "kubernetes", service: "audit" }, r => r._table === "KubeAudit"],
    [{ service: "saas" }, r => r._table === "SaaSAudit"],
    [{ category: "database" }, r => r._table === "DbAudit"],
    [{ service: "cicd" }, r => r._table === "CICD"],
    [{ category: "api_gateway" }, r => r._table === "ApiGateway"],
    [{ category: "physical_access" }, r => r._table === "Badge"],
    [{ service: "erp" }, r => r._table === "AppAudit"],
  ];
  function runSigma(q) {
    const Y = yamlLib(); if (!Y) err("The YAML parser is not loaded.");
    let rule; try { rule = Y.load(q); } catch (x) { err("YAML error: " + String(x.message).split("\n")[0]); }
    if (!rule || typeof rule !== "object") err("A Sigma rule is a YAML map with title, logsource and detection.");
    if (!rule.logsource) err("The rule needs a logsource (e.g. category: process_creation, product: windows).");
    if (!rule.detection || !rule.detection.condition) err("The rule needs detection: with at least one selection and a condition.");
    const ls = rule.logsource; const lsf = LOGSRC.filter(([k]) => Object.entries(k).every(([a, b]) => String(ls[a] || "").toLowerCase() === b)).map(x => x[1]);
    if (!lsf.length) err(`This lab has no data for logsource ${JSON.stringify(ls)}. Use category: process_creation / network_connection / dns_query / file_event / registry_set / process_access / proxy / webserver, or service: security / system / auth / cloudtrail / signinlogs / exchange.`);
    const created = new Set();
    const sel = {};
    for (const [name, body] of Object.entries(rule.detection)) {
      if (name === "condition" || name === "timeframe") continue;
      sel[name] = compileSel(body, created, name);
    }
    const cond = Array.isArray(rule.detection.condition) ? rule.detection.condition.join(" or ") : String(rule.detection.condition);
    const ce = parseCond(cond, Object.keys(sel));
    const rows = base(DB.all).filter(r => lsf[0](r) && evalCond(ce, sel, r)).sort((a, b) => b._time - a._time);
    return { rows, cols: inferCols(rows), table: false };
  }
  function compileSel(body, created, name) {
    if (Array.isArray(body)) {
      if (body.every(x => typeof x !== "object")) { const L = body.map(String); return r => L.some(k => wild("*" + k + "*").test(S(r._raw))); }
      const subs = body.map(b => compileSel(b, created, name)); return r => subs.some(f => f(r));
    }
    if (typeof body !== "object" || body === null) err(`Selection '${name}' must be a map of field: value.`);
    const tests = Object.entries(body).map(([k, v]) => {
      const [f, ...mods] = k.split("|"); useField(f, created);
      const all = mods.includes("all"); const vals = (Array.isArray(v) ? v : [v]).map(x => x === null ? null : String(x));
      const one = x => {
        if (x === null) return r => r[f] === undefined;
        if (mods.includes("re")) { let re; try { re = new RegExp(x, mods.includes("i") ? "i" : ""); } catch (e) { err("Bad regex in " + k); } return r => r[f] !== undefined && re.test(S(r[f])); }
        if (mods.includes("cidr")) return r => r[f] !== undefined && cidr(x, S(r[f]));
        if (mods.some(m => ["gt", "gte", "lt", "lte"].includes(m))) { const m = mods.find(m => ["gt", "gte", "lt", "lte"].includes(m)); return r => r[f] !== undefined && cmpVals(r[f], +x, { gt: ">", gte: ">=", lt: "<", lte: "<=" }[m], "spl"); }
        let pat = x.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
        if (mods.includes("contains")) pat = ".*" + pat + ".*"; else if (mods.includes("startswith")) pat = pat + ".*"; else if (mods.includes("endswith")) pat = ".*" + pat;
        const re = new RegExp("^" + pat + "$", mods.includes("cased") ? "s" : "is");
        return r => r[f] !== undefined && re.test(S(r[f]));
      };
      const fs = vals.map(one);
      return all ? (r => fs.every(t => t(r))) : (r => fs.some(t => t(r)));
    });
    return r => tests.every(t => t(r));
  }
  function parseCond(c, names) {
    const T = c.replace(/\(/g, " ( ").replace(/\)/g, " ) ").split(/\s+/).filter(Boolean); let p = 0;
    const or = () => { let l = and(); while ((T[p] || "").toLowerCase() === "or") { p++; l = { k: "or", a: l, b: and() }; } return l; };
    const and = () => { let l = not(); while ((T[p] || "").toLowerCase() === "and") { p++; l = { k: "and", a: l, b: not() }; } return l; };
    const not = () => { if ((T[p] || "").toLowerCase() === "not") { p++; return { k: "not", a: not() }; } return prim(); };
    const prim = () => {
      const t = T[p++]; if (!t) err("The condition ends too early.");
      if (t === "(") { const e = or(); if (T[p++] !== ")") err("A '(' in the condition is not closed."); return e; }
      if (/^(1|all|any)$/i.test(t) && (T[p] || "").toLowerCase() === "of") { p++; const pat = T[p++]; const L = pat === "them" ? names.slice() : names.filter(n => wild(pat).test(n)); if (!L.length) err(`'${pat}' matches no selection.`); return { k: t === "all" ? "all" : "any", L }; }
      if (!names.includes(t)) err(`The condition uses '${t}' but there is no selection with that name.`);
      return { k: "s", n: t };
    };
    const e = or(); if (p < T.length) err(`Unexpected '${T[p]}' in the condition.`); return e;
  }
  function evalCond(e, sel, r) {
    switch (e.k) { case "or": return evalCond(e.a, sel, r) || evalCond(e.b, sel, r); case "and": return evalCond(e.a, sel, r) && evalCond(e.b, sel, r);
      case "not": return !evalCond(e.a, sel, r); case "s": return sel[e.n](r); case "any": return e.L.some(n => sel[n](r)); case "all": return e.L.every(n => sel[n](r)); }
  }

  /* ---------- entry points ---------- */
  function detect(q) {
    const s = q.trim();
    if (/^\s*(title|logsource|detection)\s*:/m.test(s) && /detection\s*:/m.test(s)) return "sigma";
    const first = s.split(/[\s|]/)[0];
    if (DB && (DB.tables[first] || /^union$/i.test(first) || /^let$/i.test(first)) ) return "kql";
    if (DB && Object.keys(DB.tables).some(n => n.toLowerCase() === first.toLowerCase()) && /\|\s*(where|summarize|project|extend|take)\b/.test(s)) return "kql";
    return "spl";
  }
  function run(q, lang, opts) {
    W.warn = []; MAXT = opts && opts.maxTime || null;
    const t0 = Date.now();
    lang = lang || detect(q);
    try {
      if (!q.trim()) err("Type a query first.");
      const r = lang === "kql" ? runKQL(q) : lang === "sigma" ? runSigma(q) : runSPL(q);
      return { ok: true, lang, ...r, warn: [...new Set(W.warn)], ms: Date.now() - t0 };
    } catch (x) {
      if (x instanceof QErr) return { ok: false, lang, error: x.message, warn: [...new Set(W.warn)] };
      return { ok: false, lang, error: "Could not run that query: " + x.message, warn: [] };
    }
  }
  /* compare a user's result with the reference result */
  function check(user, ref, spec) {
    spec = spec || {};
    if (!user.ok) return { pass: false, msg: "The query did not run." };
    const isEv = rs => rs.rows.length > 0 && rs.rows.every(r => r._id);
    if (spec.mode === "ids" || (!spec.mode && isEv(ref))) {
      if (!isEv(user) && user.rows.length) return { pass: false, msg: `Your query returns a table (${user.rows.length} rows). This task asks for the matching events themselves: drop the stats/summarize step.` };
      const a = new Set(user.rows.map(r => r._id)), b = new Set(ref.rows.map(r => r._id));
      const extra = user.rows.filter(r => !b.has(r._id)), miss = ref.rows.filter(r => !a.has(r._id));
      return { pass: !extra.length && !miss.length, extra, miss, got: a.size, want: b.size,
        msg: !extra.length && !miss.length ? `Exact match: all ${b.size} events, nothing extra.` : `You returned ${a.size} events; the answer has ${b.size}. ${miss.length ? miss.length + " missing" : "none missing"}, ${extra.length ? extra.length + " extra" : "none extra"}.` };
    }
    // table mode: key column(s) + optional value column(s)
    const keys = spec.key || ref.cols.slice(0, 1), vals = spec.vals || [];
    const refKeys = ref.rows.map(r => keys.map(k => S(r[k]).toLowerCase()).join("‖"));
    const ucols = user.cols.length ? user.cols : inferCols(user.rows);
    // find, for each key, a user column with the same value set
    const sets = keys.map(k => new Set(ref.rows.map(r => S(r[k]).toLowerCase())));
    const match = keys.map((k, j) => ucols.find(c => { const s = new Set(user.rows.map(r => S(r[c]).toLowerCase())); return s.size === sets[j].size && [...s].every(x => sets[j].has(x)); }));
    if (match.some(m => !m)) {
      const want = [...sets[0]].slice(0, 6).join(", ");
      const close = ucols.map(c => { const s = new Set(user.rows.map(r => S(r[c]).toLowerCase())); const hit = [...sets[0]].filter(x => s.has(x)).length; return [c, hit, s.size]; }).sort((a, b) => b[1] - a[1])[0];
      return { pass: false, msg: `Not yet. The answer has ${ref.rows.length} row(s)` + (close && close[1] ? `; your column '${close[0]}' has ${close[1]} of the ${sets[0].size} expected values and ${close[2] - close[1]} others.` : ".") + (spec.reveal ? ` Expected values: ${want}` : "") };
    }
    const um = new Map(user.rows.map(r => [match.map(c => S(r[c]).toLowerCase()).join("‖"), r]));
    for (const v of vals) {
      const ok = ucols.some(c => ref.rows.every((r, i) => { const u = um.get(refKeys[i]); return u && +u[c] === +r[v]; }));
      if (!ok) return { pass: false, msg: `Right ${keys.join(" + ")} values, but the ${v} numbers do not match. Check what you count and the filters before the aggregation.` };
    }
    if (user.rows.length !== ref.rows.length) return { pass: false, msg: `Right values, but you have ${user.rows.length} rows and the answer has ${ref.rows.length}: remove duplicates or extra groups.` };
    return { pass: true, msg: `Exact match: ${ref.rows.length} row(s), right ${keys.join(" + ")}${vals.length ? " and " + vals.join(", ") : ""}.` };
  }
  return { load, run, check, detect, get db() { return DB; }, fields: () => [...FIELDS], b64 };
})();
const TERM=(()=>{
 function splitP(s){const o=[];let c="",q=null;for(const ch of s){if(q){c+=ch;if(ch===q)q=null;continue}if(ch==='"'||ch==="'"){q=ch;c+=ch;continue}if(ch==="|"){o.push(c.trim());c="";continue}c+=ch}o.push(c.trim());return o}
 function filt(out,cmd){const a=cmd.match(/^(\w+)\s*(.*)$/);if(!a)return null;const [,f,rest]=a;let L=out.split("\n");
  if(f==="grep"||f==="egrep"||f==="findstr"||f==="Select-String"||f==="sls"){let fl="",r=rest.trim();while(/^-[a-zA-Z]+\s/.test(r)||/^\/[a-zA-Z]\s/.test(r)){const m=r.match(/^[-\/]([a-zA-Z]+)\s+/);fl+=m[1];r=r.slice(m[0].length)}r=r.replace(/^-Pattern\s+/i,"").replace(/^["']|["']$/g,"");const ci=/i/.test(fl)||f!=="grep"&&f!=="egrep";let re;try{re=new RegExp(r,ci?"i":"")}catch(e){re=new RegExp(r.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),ci?"i":"")}const v=/v/.test(fl);const res=L.filter(l=>re.test(l)!==v);if(/c/.test(fl))return String(res.length);return res.join("\n")}
  if(f==="head"||f==="tail"){const m=rest.match(/-?n?\s*(\d+)/);const n=m?+m[1]:10;return (f==="head"?L.slice(0,n):L.slice(-n)).join("\n")}
  if(f==="wc"&&/-l/.test(rest))return String(L.filter(x=>x!=="").length);
  if(f==="sort"){L=L.slice().sort();if(/-r/.test(rest))L.reverse();return L.join("\n")}
  if(f==="uniq")return [...new Set(L)].join("\n");
  if(f==="more"||f==="less"||f==="cat")return out;
  return null}
 function run(lab,input){let s=input.trim().replace(/\s+/g," ");if(!s)return {out:""};
  if(/^(help|\?|man)$/i.test(s))return {out:"Commands in this lab:\n"+lab.help.map(h=>"  "+h[0].padEnd(64)+"  "+h[1]).join("\n")+"\n\nYou can pipe to grep, head, tail, wc -l, sort. Type 'clear' to clear."};
  if(/^(clear|cls)$/i.test(s))return {clear:true};
  if(/^(pwd)$/i.test(s))return {out:lab.prompt.replace(/[#$>]\s*$/,"").split(":").pop()||"/"};
  if(/^(whoami)$/i.test(s))return {out:lab.prompt.split("@")[0].replace(/^PS\s+/,"")||"analyst"};
  for(const [re,o] of lab.cmds)if(new RegExp(re,"i").test(s))return {out:o,hit:re};
  const P=splitP(s);
  for(let k=P.length-1;k>=1;k--){const base=P.slice(0,k).join(" | ");for(const [re,o] of lab.cmds)if(new RegExp(re,"i").test(base)){let out=o;for(const f of P.slice(k)){const r=filt(out,f);if(r===null)return {out:`${f.split(" ")[0]}: not available in this lab (grep, head, tail, wc -l and sort work).`};out=r}return {out,hit:re}}}
  const w=s.split(" ")[0];return {out:`${w}: this command isn't part of the lab, or the arguments differ. Type 'help' to see what you can run here.`,miss:true}}
 return {run};
})();

export { QE, TERM };
