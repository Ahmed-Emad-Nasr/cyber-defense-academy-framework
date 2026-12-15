(function (root) {
  "use strict";

  function getHints(context) {
    var text = String(context || "").toLowerCase();
    if (/query|spl|kql|sigma|yara|search|siem|hunt/.test(text)) {
      return [
        "Identify the data source and time range before adding multiple conditions.",
        "Start with one filter, then add fields or aggregation gradually and compare with a baseline.",
        "Validate a sample of the matching events and state what the available data cannot prove."
      ];
    }
    if (/asset|vuln|cvss|risk|heat.?map|triage/.test(text)) {
      return [
        "Verify the asset, affected version, and evidence quality before setting priority.",
        "Balance exposure, known exploitation, and business impact; do not rely on CVSS alone.",
        "Name an owner, a safe interim action, a deadline, and how the fix will be verified."
      ];
    }
    if (/report|handoff|written|response|summary|note|تقرير|تسليم|ملخص/.test(text)) {
      return [
        "Separate confirmed observations from conclusions. Summarize what happened, to whom, and when.",
        "Tie each conclusion to an evidence or event ID; explain its significance and confidence.",
        "Record the next action, owner, and deadline, then note coverage gaps and required validation."
      ];
    }
    if (/pcap|packet|dns|proxy|ids|ips|network|شبك|حزم/.test(text)) {
      return [
        "Build a timeline and identify source, destination, and protocol; keep hosts distinct.",
        "Compare activity with a baseline and correlate DNS, proxy, and alert records by IDs or time.",
        "Distinguish an IDS alert from an IPS block; metadata cannot reveal encrypted TLS content."
      ];
    }
    if (/grc|audit|control|policy|compliance|soa|bia|تدقيق|ضابط|امتثال/.test(text)) {
      return [
        "Define the scope, framework, and control being assessed before reaching a conclusion.",
        "Request verifiable evidence with an owner, date, sample, and coverage; a policy alone does not prove effectiveness.",
        "Record the gap, risk, owner, action, due date, and closure evidence."
      ];
    }
    if (/dfir|forensic|chain of custody|evidence|case|alert|incident|soc|triage|investigat|تحقيق|حادث|تنبيه|أدلة/.test(text)) {
      return [
        "Set the scope, asset, and time window; check evidence that supports and contradicts the hypothesis.",
        "Correlate alerts with logs, host, and identity; preserve evidence source and collection context.",
        "Choose proportionate, reviewable containment and escalate with clear gaps and an assigned next step."
      ];
    }
    if (/question|knowledge check|quiz|exam|اختيار|سؤال|امتحان/.test(text)) {
      return [
        "Identify what the question asks for: a fact, interpretation, priority, or first action.",
        "Compare every option with the evidence and context; reject choices that assume missing facts.",
        "Choose a proportionate, verifiable action, then review the explanation for each option."
      ];
    }
    return [
      "Identify the requested decision or deliverable before examining the details.",
      "Extract observations from evidence and compare them with context and baseline; correlation is not proof of cause.",
      "Choose a proportionate, verifiable next step and state what remains unknown."
    ];
  }

  function scoreDraft(text) {
    text = String(text || "").trim();
    var checks = [
      ["Structure and completeness", 20, text.length >= 140 ? 20 : text.length >= 70 ? 12 : text.length >= 30 ? 6 : 0,
        "Write a structured summary that states what happened and what you decided."],
      ["Specific evidence", 20, /(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|[A-Z]{2,}[A-Z0-9_-]*\d|\.example\b|\b(?:event|alert|case|flow|ticket)\s*(?:id|#)?\s*[-:#]?\s*\d+|دليل|سجل|حدث|عنوان)/i.test(text) ? 20 : 0,
        "Include a specific indicator, event, or asset from the evidence."],
      ["Reasoning linked to evidence", 20, /because|since|therefore|indicates|shows|matches|due to|لأن|بسبب|لذلك|يشير|يدل|يتوافق|نتيجة/i.test(text) ? 20 : 0,
        "Explain why the observations support your conclusion."],
      ["Clear assessment", 15, /true positive|false positive|benign|suspicious|confirmed|unconfirmed|likely|unlikely|مؤكد|غير مؤكد|اشتباه|سليم|إيجابي|سلبي/i.test(text) ? 15 : 0,
        "State a clear assessment with an appropriate confidence level."],
      ["Actionable next steps", 15, /isolate|block|reset|disable|revoke|preserve|escalate|investigate|validate|monitor|owner|deadline|contain|تحقق|اعزل|احظر|أوقف|أعد|صعّد|احفظ|تابع|مالك|موعد|إجراء/i.test(text) ? 15 : 0,
        "Add a next action, owner, or verification deadline."],
      ["Scope and limitations", 10, /unknown|not enough|cannot confirm|limitation|coverage|gap|confidence|scope|uncertain|لا يمكن|غير كاف|فجوة|تغطية|نطاق|ثقة|غير معلوم/i.test(text) ? 10 : 0,
        "State evidence gaps and what the available data cannot establish."]
    ];
    return {
      total: checks.reduce(function (sum, item) { return sum + item[2]; }, 0),
      parts: checks
    };
  }

  function pageMatches(question, pageText) {
    var stop = new Set(["what", "when", "where", "which", "with", "from", "that", "this", "should", "would", "could", "كيف", "ماذا", "ماهو", "ماهي", "هل", "من", "على", "في", "عن", "الى"]);
    var terms = String(question || "").toLowerCase().match(/[a-z0-9\u0600-\u06FF._-]{3,}/g) || [];
    terms = Array.from(new Set(terms.filter(function (term) { return !stop.has(term); })));
    if (!terms.length) return [];
    return String(pageText || "").split(/\n+/).map(function (line, index) {
      line = line.trim();
      var lower = line.toLowerCase(), score = terms.filter(function (term) { return lower.indexOf(term) !== -1; }).length;
      return { line: line, index: index, score: score };
    }).filter(function (item) { return item.score > 0 && item.line.length >= 25 && item.line.length <= 280; })
      .sort(function (a, b) { return b.score - a.score || a.index - b.index; })
      .slice(0, 2).map(function (item) { return item.line; });
  }

  function answerQuestion(question, context, pageText) {
    var q = String(question || "").toLowerCase();
    if (/hint|stuck|تلميح|واقف|مش فاهم/.test(q)) return getHints(context)[0];
    if (/report|handoff|تقرير|تسليم/.test(q)) return getHints("report")[0];
    if (/query|spl|kql|sigma|yara|استعلام/.test(q)) return getHints("query")[0];
    if (/asset|vuln|cvss|risk|أصل|ثغرة|مخاطر/.test(q)) return getHints("asset risk")[0];
    if (/pcap|packet|dns|proxy|ids|ips|شبك|حزم/.test(q)) return getHints("network")[0];
    if (/case|alert|incident|soc|triage|dfir|forensic|تحقيق|حادث|تنبيه|أدلة/.test(q)) return getHints("case")[0];
    if (/score|grade|درج|تقييم/.test(q)) return "The score is an estimate based on visible criteria. Time is reported separately and does not reduce your score.";
    var matches = pageMatches(question, pageText);
    if (matches.length) return "Relevant text on this page:\n• " + matches.join("\n• ");
    return "I am a limited offline assistant. I can guide the current activity and help with reports, queries, risk triage, and network investigations. Try a topic or use Hint for staged guidance.";
  }

  root.OfflineCoach = { getHints: getHints, scoreDraft: scoreDraft, answerQuestion: answerQuestion, pageMatches: pageMatches };
  if (!root.document) return;

  var doc = root.document, activeTarget = null, hintIndex = 0, currentContext = "";
  var startedAt = Date.now(), panel, toggle, contextNode, hintNode, askInput, answerNode, scoreNode, timerNode;
  function contextFor(target) {
    if (target && !target.isConnected) target = null;
    var container = target && target.closest("article,section,.box,.card,.sp-card,.case,.lab,.lc,main") || doc.querySelector("main");
    var heading = container && container.querySelector("h1,h2,h3,h4,legend");
    var label = "";
    if (target) {
      var id = target.id;
      var linked = id && Array.from(doc.querySelectorAll("label[for]")).find(function (node) { return node.htmlFor === id; });
      label = (linked && linked.textContent) || target.getAttribute("aria-label") || target.getAttribute("placeholder") || "";
    }
    var title = heading && heading.textContent.trim();
    return {
      heading: title || doc.title || "Current activity",
      label: label.trim(),
      text: [title, label, doc.title, root.location && root.location.hash].filter(Boolean).join(" ")
    };
  }
  function elapsed() {
    var seconds = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
    return seconds < 60 ? seconds + " sec" : Math.floor(seconds / 60) + " min " + (seconds % 60) + " sec";
  }
  function showHints(target) {
    if (target && !target.isConnected) target = null;
    activeTarget = target || activeTarget;
    if (activeTarget && !activeTarget.isConnected) activeTarget = null;
    var context = contextFor(activeTarget);
    currentContext = context.text;
    contextNode.textContent = context.heading + (context.label ? " · " + context.label : "");
    hintIndex = 0;
    hintNode.textContent = "Select Next hint for staged guidance without revealing the answer.";
    answerNode.textContent = "";
    scoreNode.textContent = "";
    timerNode.textContent = "Time on this page: " + elapsed() + " · informational only";
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
  }
  function displayScore(target) {
    target = target || activeTarget;
    if (!target || (!("value" in target) && !target.isContentEditable)) {
      scoreNode.textContent = "Write a response in a text field first, then request a review.";
      return;
    }
    var value = ("value" in target ? target.value : target.innerText) || "", result;
    if (typeof root.__scoreReport === "function" && root.CD_CASES && /^#c-/.test(root.location.hash || "")) {
      var id = root.location.hash.slice(3);
      var item = root.CD_CASES.find(function (entry) { return entry.id === id; });
      if (item) result = root.__scoreReport(value, item);
    }
    if (!result) result = scoreDraft(value);
    var breakdown = result.parts.map(function (part) {
      return part[0] + ": " + part[2] + "/" + part[1] + (part[3] ? " — " + part[3] : "");
    }).join("\n");
    scoreNode.textContent = "Practice score: " + result.total + "/100\n" + breakdown
      + "\nTime: " + elapsed() + " (reported separately; not part of the score)."
      + "\nThis is a structural estimate; it does not verify facts or decisions.";
    try {
      root.localStorage.setItem("soc-coach-last-score", JSON.stringify({
        score: result.total,
        elapsedMs: Date.now() - startedAt,
        page: root.location.pathname + (root.location.hash || ""),
        savedAt: Date.now()
      }));
    } catch (error) {
      console.error("Could not save local coach score.", error);
    }
  }
  function open(target) {
    showHints(target);
    widget.querySelector("[data-coach-next]").focus();
  }
  function makeInline(target, label) {
    if (target.dataset.coachBound) return;
    target.dataset.coachBound = "1";
    var button = doc.createElement("button");
    button.type = "button";
    button.className = "coach-inline";
    button.textContent = "Hint";
    button.setAttribute("aria-label", "Show hints for " + (contextFor(target).heading || label));
    button.addEventListener("click", function () { open(target); });
    target.insertAdjacentElement("afterend", button);
  }
  function decorate() {
    var main = doc.querySelector("main") || doc.body;
    main.querySelectorAll("textarea,[contenteditable=true]").forEach(function (target) {
      if (!target.closest(".coach-panel")) makeInline(target, "written response");
    });
    main.querySelectorAll('input[type="text"],input[type="search"]').forEach(function (target) {
      var cue = ((target.id || "") + " " + (target.placeholder || "") + " " + (target.getAttribute("aria-label") || "")).toLowerCase();
      if (/query|spl|kql|sigma|yara|answer|response|report|handoff|rationale|search/.test(cue)
          && !/^(search|filter|find)\b/i.test(target.placeholder || "")) makeInline(target, "response");
    });
    main.querySelectorAll("fieldset").forEach(function (target) {
      if (!target.querySelector('input[type="radio"]') || target.dataset.coachBound) return;
      target.dataset.coachBound = "1";
      var button = doc.createElement("button");
      button.type = "button";
      button.className = "coach-inline";
      button.textContent = "Hint";
      button.setAttribute("aria-label", "Show hints for this choice");
      button.addEventListener("click", function () { open(target); });
      target.insertAdjacentElement("afterend", button);
    });
  }
  function mount() {
    var style = doc.createElement("style");
    style.textContent = ".coach-toggle{position:fixed;z-index:10020;right:18px;bottom:18px;border:0;border-radius:999px;padding:12px 17px;background:#a3ea2a;color:#14200d;font:700 15px var(--sans,Inter,system-ui,sans-serif);display:inline-flex;align-items:center;gap:8px;box-shadow:0 6px 24px #0005;cursor:pointer}.coach-toggle:focus-visible,.coach-inline:focus-visible,.coach-panel button:focus-visible,.coach-panel input:focus-visible{outline:3px solid #45c7ff;outline-offset:3px}.coach-panel{box-sizing:border-box;position:fixed;z-index:10021;right:18px;bottom:76px;width:min(380px,calc(100vw - 24px));max-height:min(72vh,620px);overflow:auto;padding:16px;border:1px solid #61718a;border-radius:14px;background:#121b2c;color:#f5f7fb;box-shadow:0 12px 36px #0008;font:14px/1.5 var(--sans,Inter,system-ui,sans-serif)}.coach-panel[hidden]{display:none}.coach-panel h2{margin:0 0 5px;font-size:18px}.coach-panel .coach-muted{color:#bdc8da;font-size:12px}.coach-panel .coach-output{white-space:pre-wrap;margin:10px 0;padding:10px;border-radius:8px;background:#202d42}.coach-panel .coach-actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.coach-panel button,.coach-inline{border:1px solid #64748b;border-radius:7px;padding:7px 10px;background:#24334b;color:inherit;font:inherit;cursor:pointer}.coach-panel button:hover,.coach-inline:hover{border-color:#a3ea2a}.coach-panel input{box-sizing:border-box;width:100%;padding:9px;border:1px solid #718096;border-radius:7px;background:#0d1523;color:#fff;font:inherit}.coach-inline{display:block;margin:6px 0 10px;padding:5px 10px;font-size:13px}.coach-panel .coach-close{float:right}.ct-ic{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:#14200d;color:#a3ea2a;font-size:13px}@media(max-width:700px){.coach-toggle{right:12px;bottom:calc(82px + env(safe-area-inset-bottom));padding:0;width:46px;height:46px;justify-content:center}.coach-toggle .ct-l{display:none}.coach-panel{left:12px;right:12px;bottom:calc(138px + env(safe-area-inset-bottom));width:auto;max-height:58vh}}";
    doc.head.appendChild(style);
    var widget = doc.createElement("section");
    widget.className = "coach-widget";
    widget.innerHTML = '<button type="button" class="coach-toggle" aria-expanded="false" aria-controls="offlineCoachPanel" aria-label="Coach · Hint"><span class="ct-ic" aria-hidden="true">?</span><span class="ct-l">Coach · Hint</span></button><aside id="offlineCoachPanel" class="coach-panel" aria-label="Offline study coach" hidden><button type="button" class="coach-close" aria-label="Close coach">Close</button><h2>Offline study coach</h2><p class="coach-muted">Limited local helper. Your answers and data are never sent to a service.</p><p class="coach-context"></p><div class="coach-actions"><button type="button" data-coach-next>Next hint</button><button type="button" data-coach-score>Review my answer / 100</button></div><div class="coach-output coach-hint" aria-live="polite"></div><label for="coachQuestion">Ask about this activity</label><input id="coachQuestion" type="text" autocomplete="off" placeholder="For example: How do I write a good handoff?"><div class="coach-actions"><button type="button" data-coach-ask>Ask coach</button></div><div class="coach-output coach-answer" aria-live="polite"></div><div class="coach-output coach-score" aria-live="polite"></div><p class="coach-muted coach-timer"></p></aside>';
    doc.body.appendChild(widget);
    toggle = widget.querySelector(".coach-toggle");
    panel = widget.querySelector(".coach-panel");
    contextNode = widget.querySelector(".coach-context");
    hintNode = widget.querySelector(".coach-hint");
    askInput = widget.querySelector("#coachQuestion");
    answerNode = widget.querySelector(".coach-answer");
    scoreNode = widget.querySelector(".coach-score");
    timerNode = widget.querySelector(".coach-timer");
    toggle.addEventListener("click", function () {
      if (panel.hidden) showHints(activeTarget);
      else { panel.hidden = true; toggle.setAttribute("aria-expanded", "false"); }
    });
    widget.querySelector(".coach-close").addEventListener("click", function () {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.focus();
    });
    widget.querySelector("[data-coach-next]").addEventListener("click", function () {
      var hints = getHints(currentContext);
      if (hintIndex < hints.length) hintNode.textContent = "Hint " + (hintIndex + 1) + "/" + hints.length + ": " + hints[hintIndex++];
      else { hintIndex = 0; hintNode.textContent = "No more hints. Select again to start over."; }
    });
    widget.querySelector("[data-coach-score]").addEventListener("click", function () { displayScore(activeTarget); });
    function ask() {
      var main = doc.querySelector("main");
      var content = main ? Array.from(main.querySelectorAll("h1,h2,h3,h4,p,li,td,th,summary"))
        .filter(function (node) { return !node.closest(".coach-widget") && node.getClientRects().length; })
        .map(function (node) { return node.innerText || node.textContent; }).join("\n") : "";
      answerNode.textContent = answerQuestion(askInput.value, currentContext, content);
      askInput.value = "";
    }
    widget.querySelector("[data-coach-ask]").addEventListener("click", ask);
    askInput.addEventListener("keydown", function (event) { if (event.key === "Enter") ask(); });
    doc.addEventListener("focusin", function (event) {
      if (event.target.closest(".coach-panel")) return;
      if (event.target.matches("textarea,[contenteditable=true],input[type=text],input[type=search]")) activeTarget = event.target;
    });
    doc.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !panel.hidden) {
        panel.hidden = true;
        toggle.setAttribute("aria-expanded", "false");
        toggle.focus();
      }
    });
    new MutationObserver(decorate).observe(doc.body, { childList: true, subtree: true });
    root.addEventListener("hashchange", function () {
      activeTarget = null;
      if (!panel.hidden) root.setTimeout(function () { showHints(null); }, 100);
    });
    decorate();
  }
  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", mount, { once: true });
  else mount();
})(typeof window === "undefined" ? globalThis : window);
