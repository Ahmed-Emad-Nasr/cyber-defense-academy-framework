(() => {
  "use strict";
  const TRACKS = window.SPECIALIST_TRACKS || [];
  const KEY = "soc-specialist-v1";
  const $ = (s, r = document) => r.querySelector(s);
  const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const app = $("#app");
  let state = { schema: 1, tracks: {} }, storageLocked = false, importPending = false;
  const known = new Map(TRACKS.map(t => [t.id, t]));

  function notice(message, kind = "info") {
    let node = $("#specialistNotice");
    if (!node) {
      node = document.createElement("div");
      node.id = "specialistNotice";
      node.className = "sp-notice";
      node.setAttribute("role", kind === "error" ? "alert" : "status");
      app.prepend(node);
    }
    node.classList.toggle("error", kind === "error");
    node.textContent = message;
    node.hidden = false;
  }

  function validState(value) {
    if (!value || value.schema !== 1 || !value.tracks || typeof value.tracks !== "object" || Array.isArray(value.tracks)) return false;
    return Object.keys(value.tracks).every(id => known.has(id) && value.tracks[id] && typeof value.tracks[id] === "object");
  }

  try {
    const raw = localStorage.getItem(KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      if (!validState(saved)) throw new Error("Unrecognized progress format.");
      state = saved;
    }
  } catch (error) {
    storageLocked = true;
    console.error("Could not load Specialist Practice progress.", error);
    notice("Saved progress could not be read. Your existing data has not been overwritten. Import a valid backup or reset this app's progress.", "error");
  }

  function save() {
    if (storageLocked) {
      notice("Progress is in memory only until you import a valid backup or reset the saved data.", "error");
      return false;
    }
    try {
      localStorage.setItem(KEY, JSON.stringify(state));
      return true;
    } catch (error) {
      storageLocked = true;
      console.error("Could not save Specialist Practice progress.", error);
      notice("Browser storage is unavailable or full. Export a backup before leaving this page.", "error");
      return false;
    }
  }

  function trackProgress(track) {
    const saved = state.tracks[track.id] || {};
    const answers = saved.answers || {};
    const decisions = saved.decisions || {};
    const autoTotal = track.questions.length + track.scenario.steps.length;
    let answered = 0, correct = 0;
    track.questions.forEach(q => {
      const a = answers[q.id];
      if (a && Number.isInteger(a.choice)) { answered++; if (a.choice === q.a) correct++; }
    });
    track.scenario.steps.forEach((s, i) => {
      const a = decisions[String(i)];
      if (a && Number.isInteger(a.choice)) { answered++; if (a.choice === s.a) correct++; }
    });
    const written = saved.written || {};
    const rated = Array.isArray(written.ratings) ? written.ratings.filter(Boolean).length : 0;
    return { answered, correct, total: autoTotal, percent: answered ? Math.round(correct * 100 / answered) : 0, rated };
  }

  function getTrackState(id) {
    if (!state.tracks[id]) state.tracks[id] = { answers: {}, decisions: {}, written: { text: "", ratings: [] } };
    const t = state.tracks[id];
    t.answers = t.answers || {};
    t.decisions = t.decisions || {};
    t.written = t.written || { text: "", ratings: [] };
    t.written.ratings = Array.isArray(t.written.ratings) ? t.written.ratings : [];
    return t;
  }

  function renderHome() {
    const done = TRACKS.reduce((n, t) => n + trackProgress(t).answered, 0);
    const total = TRACKS.reduce((n, t) => n + trackProgress(t).total, 0);
    document.title = "Specialist Practice · Cybersecurity Diploma";
    app.innerHTML = `${$("#specialistNotice") ? $("#specialistNotice").outerHTML : ""}
      <section class="sp-hero"><div><p class="sp-kicker">CYBERSECURITY · CROSS-DOMAIN PRACTICE</p><h1>Specialist tracks</h1>
      <p>Practice decisions beyond the SOC queue: cloud, identity, application security, vulnerability management, intelligence, forensics, OT, privacy, architecture, AI governance and business continuity.</p>
      <p class="sp-honesty">All cases are fictional. Scores are practice feedback, not professional certification or legal advice.</p></div>
      <div class="sp-stat"><b>${done} / ${total}</b><span>decision questions answered</span><button class="btn" data-action="export">Export progress</button><button class="btn" data-action="import">Import backup</button><input id="spImport" type="file" accept=".json,application/json" hidden></div></section>
      <div class="sp-grid">${TRACKS.map(t => { const p = trackProgress(t); return `<a class="sp-track" href="#/track/${t.id}"><span class="sp-kicker">${esc(t.level)}</span><h2>${esc(t.title)}</h2><p>${esc(t.objective)}</p><div class="sp-track-foot"><span>${p.answered}/${p.total} decisions</span><b>${p.answered ? p.percent + "%" : "New"}</b></div></a>`; }).join("")}</div>
      <section class="sp-callout"><b>How to use this page</b><ol><li>Answer the knowledge questions and compare the rationale.</li><li>Work through the case decisions; each answer explains the trade-off.</li><li>Write the short response, compare it with the model and rate the rubric honestly.</li></ol><p>Written answers are not sent to a server and are not automatically graded.</p><button class="btn danger" data-action="reset">Reset specialist progress</button></section>`;
    bindGlobal();
  }

  function renderQuestion(track, q, saved) {
    const answer = saved.answers[q.id];
    const locked = !!answer;
    const explanation = answer && q.oWhy && q.oWhy[answer.choice] ? q.oWhy[answer.choice] : q.why;
    return `<article class="sp-card" id="question-${esc(q.id)}"><div class="sp-card-head"><span class="sp-kicker">KNOWLEDGE CHECK</span><span class="sp-pill">${locked ? (answer.choice === q.a ? "Correct" : "Reviewed") : "Unanswered"}</span></div>
      <h3>${esc(q.q)}</h3><fieldset ${locked ? "disabled" : ""}><legend class="sr-only">Choose one answer</legend>${q.o.map((o, i) => `<label class="sp-option"><input type="radio" name="${esc(track.id + "-" + q.id)}" value="${i}" ${answer && answer.choice === i ? "checked" : ""}><span>${esc(o)}</span></label>`).join("")}</fieldset>
      ${locked ? `<div class="sp-feedback ${answer.choice === q.a ? "good" : "review"}" aria-live="polite"><b>${answer.choice === q.a ? "Correct" : "Review this decision"} · ${answer.choice === q.a ? "Why this is right" : "Why this choice is wrong"}</b><p>${esc(explanation)}</p></div><button class="btn" data-retry-q="${esc(q.id)}">Try again</button>` : `<button class="btn pri" data-check-q="${esc(q.id)}">Check answer</button>`}</article>`;
  }

  function renderScenario(track, saved) {
    return `<section class="sp-case"><p class="sp-kicker">DECISION SCENARIO</p><h2>${esc(track.scenario.title)}</h2><p>${esc(track.scenario.brief)}</p>
      ${track.scenario.steps.map((step, i) => {
        const answer = saved.decisions[String(i)], locked = !!answer;
        const explanation = answer && step.oWhy && step.oWhy[answer.choice] ? step.oWhy[answer.choice] : step.why;
        return `<article class="sp-card" id="decision-${i}"><div class="sp-card-head"><span class="sp-kicker">DECISION ${i + 1} / ${track.scenario.steps.length}</span><span class="sp-pill">${locked ? (answer.choice === step.a ? "Correct" : "Reviewed") : "Unanswered"}</span></div><h3>${esc(step.q)}</h3>
          <fieldset ${locked ? "disabled" : ""}><legend class="sr-only">Choose one response</legend>${step.o.map((o, j) => `<label class="sp-option"><input type="radio" name="${esc(track.id + "-case-" + i)}" value="${j}" ${answer && answer.choice === j ? "checked" : ""}><span>${esc(o)}</span></label>`).join("")}</fieldset>
          ${locked ? `<div class="sp-feedback ${answer.choice === step.a ? "good" : "review"}" aria-live="polite"><b>${answer.choice === step.a ? "Sound decision" : "Consider the safer option"} · ${answer.choice === step.a ? "Why this is right" : "Why this choice is wrong"}</b><p>${esc(explanation)}</p></div><button class="btn" data-retry-step="${i}">Try again</button>` : `<button class="btn pri" data-check-step="${i}">Check decision</button>`}</article>`;
      }).join("")}
    </section>`;
  }

  function renderWritten(track, saved) {
    const written = saved.written, ratings = written.ratings || [];
    return `<section class="sp-case"><p class="sp-kicker">WRITTEN PRACTICE · SELF-RATED</p><h2>Write the handoff</h2><p>${esc(track.written.prompt)}</p>
      <label class="sp-label" for="writtenAnswer">Your response</label><textarea id="writtenAnswer" rows="7" placeholder="State the facts, evidence, decision, owner and next step.">${esc(written.text || "")}</textarea>
      <div class="sp-actions"><button class="btn" data-action="save-written">Save response on this device</button><button class="btn" data-action="toggle-model">${written.show ? "Hide model" : "Show model answer"}</button></div>
      ${written.show ? `<div class="sp-model"><b>Model answer</b><p>${esc(track.written.model)}</p></div>` : ""}
      <h3>Self-review rubric</h3><p class="mut">Tick the points your response covers. This is a reflection aid, not an automatic grade.</p>
      <div class="sp-rubric">${track.written.rubric.map((r, i) => `<label><input type="checkbox" data-rating="${i}" ${ratings[i] ? "checked" : ""}><span>${esc(r)}</span></label>`).join("")}</div>
      <p class="sp-score">Rubric points covered: <b>${ratings.filter(Boolean).length} / ${track.written.rubric.length}</b></p>
    </section>`;
  }

  function renderTrack(id) {
    const track = known.get(id);
    if (!track) { renderHome(); return; }
    const saved = getTrackState(id), p = trackProgress(track);
    document.title = `${track.title} · Specialist Practice`;
    app.innerHTML = `${$("#specialistNotice") ? $("#specialistNotice").outerHTML : ""}
      <a class="sp-back" href="#/">← All specialist tracks</a>
      <section class="sp-hero compact"><div><p class="sp-kicker">${esc(track.level)}</p><h1>${esc(track.title)}</h1><p>${esc(track.objective)}</p></div>
      <div class="sp-stat"><b>${p.correct} / ${p.answered}</b><span>correct decisions · ${p.total} objective questions</span><a class="btn" href="#/">Track overview</a></div></section>
      <div class="sp-columns"><section><h2>Knowledge checks</h2>${track.questions.map(q => renderQuestion(track, q, saved)).join("")}</section><aside class="sp-side"><b>Your progress</b><div class="sp-progress"><i style="width:${Math.round(p.answered * 100 / p.total)}%"></i></div><span>${p.answered} / ${p.total} answered</span><p>${p.correct} correct · ${p.percent}% of answered questions</p><p>${p.rated} / ${track.written.rubric.length} written rubric points</p><button class="btn danger" data-action="reset-track">Reset this track</button></aside></div>
      ${renderScenario(track, saved)}${renderWritten(track, saved)}`;
    bindTrack(track);
  }

  function bindTrack(track) {
    let writtenSaveTimer;
    app.querySelectorAll("[data-check-q]").forEach(button => button.onclick = () => {
      const q = track.questions.find(x => x.id === button.dataset.checkQ);
      const selected = app.querySelector(`input[name="${track.id}-${q.id}"]:checked`);
      if (!selected) return notice("Choose an answer before checking it.");
      getTrackState(track.id).answers[q.id] = { choice: Number(selected.value), at: Date.now() };
      save(); renderTrack(track.id);
      $("#question-" + q.id)?.scrollIntoView({ block: "nearest" });
    });
    app.querySelectorAll("[data-retry-q]").forEach(button => button.onclick = () => {
      delete getTrackState(track.id).answers[button.dataset.retryQ]; save(); renderTrack(track.id);
    });
    app.querySelectorAll("[data-check-step]").forEach(button => button.onclick = () => {
      const i = Number(button.dataset.checkStep), selected = app.querySelector(`input[name="${track.id}-case-${i}"]:checked`);
      if (!selected) return notice("Choose a decision before checking it.");
      getTrackState(track.id).decisions[String(i)] = { choice: Number(selected.value), at: Date.now() };
      save(); renderTrack(track.id);
      $("#decision-" + i)?.scrollIntoView({ block: "nearest" });
    });
    app.querySelectorAll("[data-retry-step]").forEach(button => button.onclick = () => {
      delete getTrackState(track.id).decisions[button.dataset.retryStep]; save(); renderTrack(track.id);
    });
    $("#writtenAnswer").oninput = e => { getTrackState(track.id).written.text = e.target.value; clearTimeout(writtenSaveTimer); writtenSaveTimer = setTimeout(save, 250); };
    $("#writtenAnswer").onchange = () => { clearTimeout(writtenSaveTimer); save(); };
    app.querySelectorAll("[data-rating]").forEach(input => input.onchange = () => {
      const written = getTrackState(track.id).written;
      written.ratings[Number(input.dataset.rating)] = input.checked;
      save(); renderTrack(track.id);
    });
    app.querySelector('[data-action="save-written"]').onclick = () => { save(); notice("Written response saved on this device."); };
    app.querySelector('[data-action="toggle-model"]').onclick = () => {
      const written = getTrackState(track.id).written; written.show = !written.show; save(); renderTrack(track.id);
    };
    app.querySelector('[data-action="reset-track"]').onclick = () => {
      if (!confirm(`Reset all progress for ${track.title}?`)) return;
      delete state.tracks[track.id]; save(); renderTrack(track.id);
    };
  }

  function bindGlobal() {
    app.querySelector('[data-action="export"]')?.addEventListener("click", exportBackup);
    app.querySelector('[data-action="import"]')?.addEventListener("click", () => $("#spImport").click());
    $("#spImport")?.addEventListener("change", importBackup);
    app.querySelector('[data-action="reset"]')?.addEventListener("click", () => {
      if (!confirm("Reset all Specialist Practice progress in this browser?")) return;
      state = { schema: 1, tracks: {} }; storageLocked = false;
      try { localStorage.removeItem(KEY); } catch (error) { storageLocked = true; console.error("Could not reset specialist progress.", error); notice("Could not clear browser storage. Progress remains unchanged.", "error"); }
      renderHome();
    });
  }

  function exportBackup() {
    const blob = new Blob([JSON.stringify(state, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "specialist-practice-progress.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function importBackup(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const imported = JSON.parse(String(reader.result));
        if (!validState(imported)) throw new Error("The file is not a compatible Specialist Practice backup.");
        state = imported;
        storageLocked = false;
        if (!save()) throw new Error("Imported progress could not be saved.");
        notice("Progress backup imported.");
        route();
      } catch (error) {
        console.error("Could not import Specialist Practice backup.", error);
        notice(error.message || "Could not read the backup file.", "error");
      } finally {
        event.target.value = "";
      }
    };
    reader.onerror = () => notice("Could not read the selected backup file.", "error");
    reader.readAsText(file);
  }

  function route() {
    const parts = (location.hash || "#/").replace(/^#\/?/, "").split("/");
    if (parts[0] === "track" && parts[1]) renderTrack(parts[1]);
    else renderHome();
  }
  window.addEventListener("hashchange", route);
  route();
})();
