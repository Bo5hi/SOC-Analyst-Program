(function () {
  var esc = UI.esc, PLAN = window.SOC_PLAN;
  var state = { week: null, day: null, returnTo: null, tabs: {}, pages: {}, weekOpen: false };
  var STEPS = ['learn', 'lab', 'check', 'submit'];
  var STEP_NAMES = { learn: 'Learn', lab: 'Lab', check: 'Check', submit: 'Submit' };
  var taskDrafts = {}, quizDrafts = {};

  // Splits a lesson into pages at each top-level heading. Any text before the
  // first heading stays on page 1 with that first section.
  function lessonPages(html) {
    var t = document.createElement('template');
    t.innerHTML = html;
    var pages = [], cur = null;
    Array.prototype.slice.call(t.content.childNodes).forEach(function (n) {
      var isHead = n.nodeType === 1 && /^H[2-4]$/.test(n.tagName);
      if (!cur || (isHead && cur.title !== null)) { cur = { title: null, box: document.createElement('div') }; pages.push(cur); }
      if (isHead) cur.title = n.textContent.trim();
      cur.box.appendChild(n);
    });
    if (!pages.length) return [{ title: 'Overview', html: html }];
    return pages.map(function (p) { return { title: p.title || 'Overview', html: p.box.innerHTML }; });
  }

  // Captions come from data/video/<id>.js rather than a .vtt file, because
  // browsers refuse to load caption files when the site is opened from file://.
  function mountVideos(root) {
    var lib = window.SOC_VIDEOS || {};
    root.querySelectorAll('.lesson-video[data-video]').forEach(function (box) {
      var v = lib[box.dataset.video];
      if (!v) { box.remove(); return; }
      var m = Math.floor(v.seconds / 60), s = v.seconds % 60;
      box.innerHTML = '<video controls preload="metadata" playsinline poster="' + esc(v.poster) + '"><source src="' + esc(v.src) + '" type="video/mp4"></video>' +
        '<div class="lesson-video-cap"><span class="eyebrow">Video</span> ' + esc(v.title) + ' <span class="muted">' + m + ' min ' + (s ? s + ' s' : '') + ' &middot; captions on (CC button to turn off)</span></div>';
      var el = box.querySelector('video');
      if (window.VTTCue && v.cues) {
        var tr = el.addTextTrack('captions', 'English', 'en');
        v.cues.forEach(function (c) { tr.addCue(new VTTCue(c.start, c.end, c.text)); });
        tr.mode = 'showing';
      }
    });
  }

  function draftKey(w, d) { return 'soc_draft_' + (SOC.user ? SOC.user.id : '') + '_w' + w + 'd' + d; }
  function getDraft(w, d) { try { return localStorage.getItem(draftKey(w, d)); } catch (e) { return null; } }
  function setDraft(w, d, v) { try { if (v == null) localStorage.removeItem(draftKey(w, d)); else localStorage.setItem(draftKey(w, d), v); } catch (e) {} }

  function findWeek(n) { return window.SOC_WEEKS.filter(function (w) { return w.n === n; })[0]; }

  function wordCount(s) { return String(s || '').trim().split(/\s+/).filter(Boolean).length; }

  function norm(s) {
    return String(s == null ? '' : s).toLowerCase().trim().replace(/\s+/g, ' ').replace(/^["'`]+|["'`]+$/g, '').replace(/\.$/, '').trim();
  }

  function timeForms(v) {
    var m = /^(?:(\d{1,2})\/(\d{1,2})\/(\d{2}|\d{4})\s+)?(\d{1,2}):(\d{2})(?::(\d{2})(\.\d+)?)?\s*([ap])\.?m\.?(?:\s+(utc|z|cst|cdt))?$/i.exec(String(v).trim());
    if (!m || Number(m[4]) < 1 || Number(m[4]) > 12) return [];
    var h = Number(m[4]) % 12 + (/p/i.test(m[8]) ? 12 : 0), hh = (h < 10 ? '0' : '') + h, rest = ':' + m[5] + (m[6] ? ':' + m[6] : '');
    var times = [hh + rest, h + rest];
    if (m[7]) times.push(hh + rest + m[7]);
    var tz = m[9] ? ' ' + m[9].toLowerCase() : '', out = times.slice();
    if (tz) times.forEach(function (x) { out.push(x + tz); });
    if (m[1]) {
      var two = function (n) { return (Number(n) < 10 ? '0' : '') + Number(n); }, date = (m[3].length === 2 ? '20' + m[3] : m[3]) + '-' + two(m[1]) + '-' + two(m[2]);
      times.forEach(function (x) { out.push(date + ' ' + x); if (tz) out.push(date + ' ' + x + tz); });
    }
    return out;
  }

  function checkLine(c) {
    return (c.first != null ? 'First attempt ' + c.first + '% · ' : '') + 'Best score ' + c.best + '% · last ' + c.last + '% · ' + c.attempts + ' attempt' + (c.attempts === 1 ? '' : 's');
  }

  function stepText(s) { return typeof s === 'string' ? s : s.text; }

  function timeNote(planned, spentSec) {
    var t = 'planned ' + PLAN.fmt(planned);
    if (spentSec) t += ' · you ' + PLAN.fmt(spentSec / 60);
    return '<span class="muted small time-note">' + t + '</span>';
  }

  window.renderToday = function (main) {
    var cur = UI.currentDay();
    var hp = location.hash.split('?')[1] || '', hw = /(?:^|&)week=(\d+)/.exec(hp), hd = /(?:^|&)day=(\d)/.exec(hp);
    if (hw && hp !== state.hashApplied && findWeek(Number(hw[1]))) { state.week = Number(hw[1]); state.day = hd ? Number(hd[1]) : 1; }
    state.hashApplied = hw ? hp : null;
    if (state.week == null) { state.week = cur.week; state.day = cur.day; }
    var week = findWeek(state.week);
    var done = UI.completedDays(), total = window.SOC_CONFIG.totalDays;
    var curWeek = findWeek(cur.week), curDay = curWeek.days[cur.day - 1];

    var html = '';
    html += '<section class="hero">';
    html += '<div class="hero-text"><div class="eyebrow">Week ' + cur.week + ' · ' + UI.dayNames[cur.day - 1] + ' · ' + ((cur.week - 1) * 4 + cur.day) + ' of ' + total + ' days' + '</div>';
    html += '<h1>' + esc(curDay.title) + '</h1>';
    html += '<p class="muted">' + esc(curWeek.title) + '</p></div>';
    html += '<div class="hero-progress"><div class="progress"><div class="progress-bar" style="width:' + Math.round(100 * done / total) + '%"></div></div>';
    html += '<div class="muted small">' + done + ' of ' + total + ' days complete</div>';
    if (state.week !== cur.week || state.day !== cur.day) html += '<button class="btn btn-primary btn-sm" id="go-today">Back to today</button>';
    html += '</div></section>';

    html += '<nav class="weekstrip" aria-label="Weeks">';
    window.SOC_WEEKS.forEach(function (w) {
      var cls = ['wk'];
      if (w.n === state.week) cls.push('wk-active');
      if (w.n === cur.week) cls.push('wk-current');
      if (w.status !== 'ready') cls.push('wk-outline');
      else if (w.days.every(function (d) { return UI.dayComplete(w, d); })) cls.push('wk-done');
      html += '<button class="' + cls.join(' ') + '" data-week="' + w.n + '" title="Week ' + w.n + ': ' + esc(w.title) + '">' + w.n + '</button>';
    });
    html += '</nav>';

    var ready = week.status === 'ready';
    html += '<details class="weekhead card" id="weekhead"' + (state.weekOpen || !ready ? ' open' : '') + '><summary>';
    html += '<div class="eyebrow">Week ' + week.n + (ready ? '' : ' · outline') + '</div>';
    html += '<h2>' + esc(week.title) + '</h2><span class="weekhead-hint muted small">About this week</span></summary>';
    html += '<p>' + esc(week.goal) + '</p>';
    html += '<div class="meta"><span class="meta-label">CySA+ V4</span>' + week.objectives.map(function (o) { return '<span class="tag">' + esc(o) + '</span>'; }).join('') + '</div>';
    html += '<div class="meta"><span class="meta-label">Tools</span>' + week.tools.map(function (t) { return '<span class="tag tag-quiet">' + esc(t) + '</span>'; }).join('') + '</div>';
    html += '<div class="meta"><span class="meta-label">Portfolio</span><span>' + esc(week.deliverable) + '</span></div>';
    if (ready) {
      var wp = PLAN.week(week), spentWeek = 0;
      week.days.forEach(function (d) { spentWeek += UI.daySeconds(week.n, d.n); });
      html += '<div class="meta"><span class="meta-label">Workload</span><span>' + PLAN.fmt(wp.total) + ' planned' + (spentWeek ? ' · ' + PLAN.fmt(spentWeek / 60) + ' of active time recorded' : '') + '</span></div>';
    }
    html += '</details>';

    if (!ready) {
      html += '<div class="notice">Full lessons, labs and checks for this week are being built. Here is what each day covers.</div>';
      html += '<div class="outline-grid">';
      week.days.forEach(function (d, i) {
        html += '<div class="card outline-day"><div class="eyebrow">' + UI.dayNames[i] + '</div><h3>' + esc(d.title) + '</h3><p class="muted">' + esc(d.summary) + '</p></div>';
      });
      html += '</div>';
      main.innerHTML = html;
      Tracker.stop();
      bind(main);
      return;
    }

    html += '<div class="daytabs" role="tablist">';
    week.days.forEach(function (d) {
      var complete = UI.dayComplete(week, d);
      html += '<button role="tab" class="daytab' + (d.n === state.day ? ' daytab-active' : '') + (complete ? ' daytab-done' : '') + '" data-day="' + d.n + '"><span class="daytab-name">' + UI.dayNames[d.n - 1] + (complete ? ' ✓' : '') + '</span><span class="daytab-title">' + esc(d.title) + '</span></button>';
    });
    html += '</div>';

    var day = week.days[state.day - 1];
    syncPbq(week, day);
    var st = UI.stepStatus(week, day);
    var saved = SOC.peekDay(week.n, day.n);
    var plan = PLAN.day(day, week);
    var spent = saved.time || {};

    html += '<div class="dayplan muted small">Today\'s plan: reading ' + PLAN.fmt(plan.learn) + ' · lab ' + PLAN.fmt(plan.lab) + ' · check ' + PLAN.fmt(plan.check) + ' · write-up ' + PLAN.fmt(plan.submit) + ' = <strong>' + PLAN.fmt(plan.total) + '</strong>';
    var daySec = UI.daySeconds(week.n, day.n);
    if (daySec) html += ' · your active time so far: <strong>' + PLAN.fmt(daySec / 60) + '</strong>';
    html += '</div>';

    var key = 'w' + week.n + 'd' + day.n;
    if (state.returnTo === 'step-lab') state.tabs[key] = 'lab';
    var tab = state.tabs[key] || STEPS.filter(function (s) { return !st[s]; })[0] || 'learn';
    state.tabs[key] = tab;
    function hid(s) { return s === tab ? '' : ' hidden'; }

    var tabMeta = { learn: PLAN.fmt(plan.learn) + ' reading', lab: plan.lab ? PLAN.fmt(plan.lab) : (day.lab.coming ? 'In class' : ''), check: day.check.questions.length + ' questions', submit: PLAN.fmt(plan.submit) + ' write-up' };
    html += '<div id="daywork"><div class="steptabs" role="tablist" aria-label="Steps for this day">';
    STEPS.forEach(function (s, i) {
      html += '<button type="button" role="tab" class="steptab' + (s === tab ? ' steptab-active' : '') + (st[s] ? ' steptab-done' : '') + '" data-tab="' + s + '" aria-selected="' + (s === tab) + '" aria-controls="step-' + s + '"><span class="num">' + (st[s] ? '✓' : i + 1) + '</span><span class="steptab-text"><span class="steptab-name">' + STEP_NAMES[s] + '</span><span class="steptab-meta">' + esc(tabMeta[s]) + '</span></span></button>';
    });
    html += '</div>';

    html += '<div class="steps">';

    var pages = lessonPages(day.learn.html);
    var pg = Math.min(state.pages[key] || 0, pages.length - 1);
    var multi = pages.length > 1;
    html += '<article class="step card" id="step-learn" data-step="learn" role="tabpanel"' + hid('learn') + '><header class="step-head"><span class="num">1</span><h3>Learn</h3><span class="muted small">' + plan.learnWords.toLocaleString() + ' words' + (multi ? ' · ' + pages.length + ' sections' : '') + '</span>' + timeNote(plan.learn, spent.learn) + UI.pill(st.learn) + '</header>';
    html += '<div class="lesson-wrap' + (multi ? '' : ' lesson-single') + '">';
    if (multi) {
      html += '<nav class="lesson-toc" aria-label="Lesson sections"><div class="eyebrow">In this lesson</div><ol>' + pages.map(function (p, i) {
        var rd = st.learn || !!(saved.read && saved.read['s' + i]);
        return '<li><button type="button" class="toc-item' + (i === pg ? ' toc-active' : '') + (rd ? ' toc-done' : '') + '" data-lpage="' + i + '"><span class="toc-check" aria-hidden="true">&#10003;</span><span class="toc-title">' + esc(p.title) + '</span>' + (rd ? '<span class="sr-only"> (complete)</span>' : '') + '</button></li>';
      }).join('') + '</ol></nav>';
    }
    html += '<div class="lesson-main"><div class="lesson">' + pages.map(function (p, i) {
      return '<section class="lesson-page" data-page="' + i + '"' + (i === pg ? '' : ' hidden') + '>' + p.html + '</section>';
    }).join('') + '</div>';
    html += '<div class="lesson-pager">';
    if (multi) html += '<button type="button" class="btn btn-ghost" data-lnav="-1">&larr; Back</button><span class="muted small lesson-pos"></span><button type="button" class="btn btn-primary lesson-next" data-lnext="1">Complete, go next</button>';
    html += '<span class="lesson-finish">' + (st.learn ? '<span class="muted small">Lesson complete</span><button type="button" class="btn btn-primary" data-goto="lab">Go to the Lab &rarr;</button>' : '<button class="btn btn-primary" data-act="learn">Complete, go to the Lab &rarr;</button>') + '</span>';
    html += '</div></div></div></article>';

    html += labHtml(week, day, st, saved, plan, spent, hid('lab'));

    html += '<article class="step card" id="step-check" data-step="check" role="tabpanel"' + hid('check') + '><header class="step-head"><span class="num">3</span><h3>' + esc(day.check.title || 'Check') + '</h3><span class="muted small">' + day.check.questions.length + ' questions</span>' + timeNote(plan.check, spent.check) + UI.pill(st.check) + '</header>';
    html += '<p class="muted small" id="check-score">';
    if (saved.check) html += checkLine(saved.check);
    html += '</p>';
    html += '<div id="quiz-host"></div>';
    html += '<div class="step-actions step-next"><button type="button" class="btn btn-ghost" data-goto="submit">Next: Submit &rarr;</button></div></article>';

    var minW = day.submit.minWords || 0;
    html += '<article class="step card" id="step-submit" data-step="submit" role="tabpanel"' + hid('submit') + '><header class="step-head"><span class="num">4</span><h3>Submit</h3>' + (day.submit.portfolio ? '<span class="tag">Portfolio piece</span>' : '') + (minW ? '<span class="muted small">at least ' + minW + ' words</span>' : '') + timeNote(plan.submit, spent.submit) + UI.pill(st.submit) + '</header>';
    html += '<p>' + esc(day.submit.prompt) + '</p>';
    if (day.submit.rubric && day.submit.rubric.length) {
      if (st.lab) html += '<div class="rubric"><div class="eyebrow">How it is graded</div><ul>' + day.submit.rubric.map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul></div>';
      else html += '<p class="muted small rubric-locked">The grading guide for this write-up appears here once the lab is complete.</p>';
    }
    var savedText = saved.submit ? saved.submit.text : '', draft = getDraft(week.n, day.n);
    var hasDraft = draft != null && draft !== savedText;
    html += '<textarea id="submit-text" rows="12" placeholder="Write or paste your deliverable here.">' + esc(hasDraft ? draft : savedText) + '</textarea>';
    html += '<div class="step-actions"><button class="btn btn-primary" data-act="submit">' + (saved.submit ? 'Save changes' : 'Save submission') + '</button><span class="muted small" id="word-count"></span><span class="muted small" id="submit-status">' + (hasDraft ? 'Draft kept on this device, not saved as your submission yet.' : saved.submit ? 'Saved ' + UI.fmtDate(saved.submit.at) : '') + '</span></div>';
    html += '</article>';

    html += '</div></div>';
    main.innerHTML = html;

    var qk = 'w' + week.n + 'd' + day.n;
    UI.quiz(main.querySelector('#quiz-host'), day.check.questions, {
      keep: quizDrafts[qk] || (quizDrafts[qk] = {}),
      onScore: function (r) {
        var d = SOC.day(week.n, day.n);
        d.check = UI.result(d.check, r);
        SOC.save();
        var sl = main.querySelector('#check-score');
        if (sl) sl.textContent = checkLine(d.check);
        var pill = main.querySelector('#step-check .step-head .pill');
        if (pill) { pill.className = 'pill pill-done'; pill.textContent = 'Done'; }
        var ct = main.querySelector('.steptab[data-tab="check"]');
        if (ct) { ct.classList.add('steptab-done'); ct.querySelector('.num').textContent = '✓'; }
      }
    });
    bind(main, week, day);
    Tracker.start(main, week.n, day.n);
    if (state.returnTo) {
      var back = document.getElementById(state.returnTo);
      state.returnTo = null;
      if (back) back.scrollIntoView();
    }
  };

  function syncPbq(week, day) {
    var tasks = (day.lab && day.lab.tasks) || [], changed = false;
    if (!window.SOC_TOOLS || !SOC.data) return;
    tasks.forEach(function (t, i) {
      if (!t.pbq) return;
      var ps = SOC_TOOLS.state(t.pbq.tool, t.pbq.scenario), cur = (SOC.peekDay(week.n, day.n).tasks || {})[i] || {};
      if (cur.ok || cur.revealed || !(ps.best === 100 || ps.revealed)) return;
      var d = SOC.day(week.n, day.n), ts = d.tasks || (d.tasks = {}), r = ts[i] || (ts[i] = {});
      r.tries = ps.tries || 0;
      r.at = new Date().toISOString();
      if (ps.best === 100) { r.ok = true; r.v = t.accept[0]; } else r.revealed = true;
      changed = true;
    });
    if (changed) SOC.save();
  }

  function labHtml(week, day, st, saved, plan, spent, hidAttr) {
    var lab = day.lab, html = '', side = '', head = '';
    head += '<article class="step card" id="step-lab" data-step="lab" role="tabpanel"' + (hidAttr || '') + '><header class="step-head"><span class="num">2</span><h3>Lab</h3><span class="muted small">' + esc(lab.title) + '</span>' + (plan.lab ? timeNote(plan.lab, spent.lab) : '') + (lab.coming ? '<span class="pill pill-todo">In class</span>' : UI.pill(st.lab)) + '</header>';
    if (lab.intro) html += '<div class="lesson lab-intro">' + lab.intro + '</div>';
    html += '<div class="eyebrow lab-steps-head">Steps</div><ol class="lab-steps">' + lab.steps.map(function (s) {
      return '<li>' + esc(stepText(s)) + (s.min ? ' <span class="muted small">(' + s.min + ' min)</span>' : '') + '</li>';
    }).join('') + '</ol>';
    if (lab.search) {
      side += '<div class="step-actions"><a class="btn btn-primary" href="#search" data-search-lab="1">Open in Kestrel Search</a><span class="muted small">Opens the search page with this lab\'s data' + (lab.search.query ? ' and a starting search' : '') + '.</span></div>';
    }
    if (lab.tools && lab.tools.length && window.SOC_TOOLS) {
      side += '<div class="lab-tools">' + lab.tools.map(function (t) {
        var p = {};
        Object.keys(t).forEach(function (k) { if (k !== 'id' && k !== 'label') p[k] = t[k]; });
        p.back = '#today';
        var tool = SOC_TOOLS.byId[t.id];
        return '<a class="btn btn-primary" href="' + esc(SOC_TOOLS.href(t.id, p)) + '">' + esc(t.label || ('Open ' + (tool ? tool.name : t.id))) + '</a>';
      }).join('') + '</div>';
    }
    if (lab.files && lab.files.length) {
      var SIEM = window.SOC_SIEM;
      html += '<div class="files"><div class="eyebrow">Lab data</div><ul class="lab-files">' + lab.files.map(function (f, i) {
        var b = SIEM && SIEM.entryForPath(f.path), acts = '';
        if (b && b.kind === 'events') acts = '<a class="btn btn-ghost btn-sm" href="#search" data-ks-file="' + i + '">Open in Kestrel Search</a><button type="button" class="linkbtn small" data-view-file="' + i + '">View raw</button>';
        else if (b && b.kind === 'lookup') acts = '<a class="btn btn-ghost btn-sm" href="#search" data-ks-file="' + i + '">Open in Kestrel Search</a><button type="button" class="linkbtn small" data-view-file="' + i + '">View</button>';
        else if (b) acts = '<button type="button" class="btn btn-ghost btn-sm" data-view-file="' + i + '">View</button>';
        else acts = '<span class="muted small">Not available in the site yet</span>';
        var kind = b && b.kind === 'events' ? b.count.toLocaleString('en-US') + ' events · index=' + b.index + ' sourcetype=' + b.sourcetype : b && b.kind === 'lookup' ? 'table of ' + b.rows + ' rows · | inputlookup ' + b.lookup : b ? b.lines + ' lines' : '';
        return '<li class="lab-file"><div class="lab-file-row"><span class="lab-file-name">' + esc(f.name) + '</span><span class="lab-file-acts">' + acts + '</span></div>' + (kind ? '<div class="muted small">' + esc(kind) + '</div>' : '') + (f.note ? '<div class="muted small">' + esc(f.note) + '</div>' : '') + '<div class="file-view" id="file-view-' + i + '" hidden></div></li>';
      }).join('') + '</ul></div>';
    }
    if (lab.brief) html += '<div class="brief"><div class="eyebrow">Kestrel environment brief</div>' + lab.brief + '</div>';
    if (lab.data) html += '<div class="brief"><div class="eyebrow">Evidence</div>' + lab.data + '</div>';

    var set = PLAN.labSet(day, week);
    if (set) {
      var p = UI.consoleSetDone(set);
      side += '<div class="step-actions"><a class="btn btn-primary" href="#console" data-set="' + esc(set) + '">Open SOC Console</a><span class="muted small">' + p.done + ' of ' + p.total + ' alerts triaged</span></div>';
    }

    var tasks = lab.tasks || [];
    if (tasks.length) {
      var ts = saved.tasks || {};
      var ok = tasks.filter(function (t, i) { return ts[i] && (ts[i].ok || ts[i].revealed); }).length;
      side += '<div class="tasks"><div class="eyebrow">Lab answers · ' + ok + ' of ' + tasks.length + ' done</div>';
      tasks.forEach(function (t, i) {
        var r = ts[i] || {};
        var cls = r.ok ? ' task-ok' : r.revealed ? ' task-revealed' : r.tries ? ' task-wrong' : '';
        side += '<div class="task' + cls + '" data-task="' + i + '"><label class="task-q" for="task-' + i + '"><span class="qn">' + (i + 1) + '.</span> ' + esc(t.q) + '</label>';
        if (r.ok || r.revealed) {
          side += '<div class="task-done"><code>' + esc(r.ok ? r.v : t.accept[0]) + '</code> ' + (r.ok ? '<span class="pill pill-done">Correct</span>' : '<span class="pill pill-todo">Answer shown</span>') + '</div>';
          if (t.pbq) side += '<a class="linkbtn small" href="' + esc(SOC_TOOLS.href(t.pbq.tool, { scenario: t.pbq.scenario, back: '#today' })) + '">' + esc(t.pbq.label || 'Open the exercise') + '</a>';
          side += '<div class="explain">' + esc(t.explain || '') + '</div>';
        } else if (t.pbq) {
          var ps = window.SOC_TOOLS ? SOC_TOOLS.state(t.pbq.tool, t.pbq.scenario) : {};
          side += '<div class="task-row"><a class="btn btn-primary btn-sm" href="' + esc(SOC_TOOLS.href(t.pbq.tool, { scenario: t.pbq.scenario, back: '#today' })) + '">' + esc(t.pbq.label || 'Open the exercise') + '</a></div>';
          side += '<div class="task-msg muted small">' + (ps.tries ? 'Best score ' + ps.best + '% after ' + ps.tries + ' check' + (ps.tries === 1 ? '' : 's') + '. Done when you score 100%.' : 'Not started. Done when you score 100% in the exercise.') + '</div>';
        } else {
          var tdv = taskDrafts['w' + week.n + 'd' + day.n + 't' + i];
          side += '<div class="task-row"><input id="task-' + i + '" type="text" autocomplete="off" spellcheck="false" value="' + esc(tdv != null ? tdv : r.v || '') + '"><button class="btn btn-ghost btn-sm" data-check-task="' + i + '">Check</button></div>';
          var msg = '';
          if (r.tries) msg = 'Not yet. ' + r.tries + ' tr' + (r.tries === 1 ? 'y' : 'ies') + '.' + (t.hint ? ' Hint: ' + t.hint : '');
          side += '<div class="task-msg muted small">' + esc(msg) + (r.tries >= 3 ? ' <button class="linkbtn" data-reveal-task="' + i + '">' + (lab.graded ? 'Show the answer (scored as wrong on this graded lab)' : 'Show the answer') + '</button>' : '') + '</div>';
        }
        side += '</div>';
      });
      side += '</div>';
    }

    var hasSide = !!side;
    side += '<div class="step-actions">';
    if (!set && !tasks.length && !lab.coming) {
      side += st.lab ? '<span class="muted small">Lab marked complete</span>' : '<button class="btn btn-primary" data-act="lab">Mark lab complete and go to Check</button>';
    }
    side += '<button type="button" class="btn btn-ghost" data-goto="check">Next: Check &rarr;</button></div>';
    if (!hasSide) return head + html + side + '</article>';
    return head + '<div class="lab-grid"><div class="lab-main">' + html + '</div><aside class="lab-side" aria-label="Lab tools and answers">' + side + '</aside></div></article>';
  }

  function showDoc(box, name, text) {
    var lines = String(text).replace(/\r\n?/g, '\n').replace(/\n$/, '').split('\n');
    box.innerHTML = '<div class="doc-tools"><input type="search" class="doc-filter" placeholder="Filter lines (case-insensitive)" aria-label="Filter lines of ' + esc(name) + '"><span class="muted small doc-count"></span><button type="button" class="linkbtn small doc-close">Close</button></div><pre class="doc-view" tabindex="0"></pre>';
    var pre = box.querySelector('.doc-view'), input = box.querySelector('.doc-filter'), count = box.querySelector('.doc-count'), timer = null;
    function paint() {
      var q = input.value.trim().toLowerCase();
      if (!q) { pre.textContent = lines.join('\n'); count.textContent = lines.length.toLocaleString('en-US') + ' lines'; return; }
      var out = [], w = String(lines.length).length;
      lines.forEach(function (l, k) { if (l.toLowerCase().indexOf(q) >= 0) out.push(String(k + 1).padStart(w) + '  ' + l); });
      pre.textContent = out.length ? out.join('\n') : 'No lines contain "' + input.value.trim() + '".';
      count.textContent = out.length.toLocaleString('en-US') + ' of ' + lines.length.toLocaleString('en-US') + ' lines';
    }
    input.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(paint, 150); });
    box.querySelector('.doc-close').onclick = function () { box.hidden = true; box.innerHTML = ''; };
    paint();
  }

  function bind(main, week, day) {
    var go = main.querySelector('#go-today');
    if (go) go.onclick = function () { state.week = null; renderToday(main); };
    main.querySelectorAll('.wk').forEach(function (b) {
      b.onclick = function () { state.week = Number(b.dataset.week); state.day = 1; renderToday(main); };
    });
    main.querySelectorAll('.daytab').forEach(function (b) {
      b.onclick = function () { state.day = Number(b.dataset.day); renderToday(main); };
    });
    var wh = main.querySelector('#weekhead');
    if (wh) wh.addEventListener('toggle', function () { state.weekOpen = wh.open; });
    if (!week) return;
    var key = 'w' + week.n + 'd' + day.n;

    // Bring the step tabs back into view if the student has scrolled below them.
    function toWork() {
      var dw = main.querySelector('#daywork');
      if (!dw) return;
      var y = dw.getBoundingClientRect().top + window.scrollY - 70;
      if (window.scrollY > y) window.scrollTo(0, y);
    }
    function showTab(name) {
      state.tabs[key] = name;
      main.querySelectorAll('.steps > .step').forEach(function (el) { el.hidden = el.dataset.step !== name; });
      main.querySelectorAll('.steptab').forEach(function (b) {
        var on = b.dataset.tab === name;
        b.classList.toggle('steptab-active', on);
        b.setAttribute('aria-selected', String(on));
      });
      toWork();
    }
    main.querySelectorAll('[data-tab]').forEach(function (b) { b.onclick = function () { showTab(b.dataset.tab); }; });
    main.querySelectorAll('[data-goto]').forEach(function (b) { b.onclick = function () { showTab(b.dataset.goto); }; });

    mountVideos(main);
    var lpages = main.querySelectorAll('.lesson-page'), nPages = lpages.length;
    function showPage(i, scroll) {
      i = Math.max(0, Math.min(nPages - 1, i));
      state.pages[key] = i;
      lpages.forEach(function (p) {
        p.hidden = Number(p.dataset.page) !== i;
        if (p.hidden) p.querySelectorAll('video').forEach(function (v) { v.pause(); });
      });
      main.querySelectorAll('.toc-item').forEach(function (b) { b.classList.toggle('toc-active', Number(b.dataset.lpage) === i); });
      var last = i === nPages - 1, back = main.querySelector('[data-lnav="-1"]'), next = main.querySelector('.lesson-next'), pos = main.querySelector('.lesson-pos'), fin = main.querySelector('.lesson-finish');
      if (back) back.disabled = i === 0;
      if (pos) pos.textContent = 'Section ' + (i + 1) + ' of ' + nPages;
      if (next) {
        next.hidden = last;
        var nt = main.querySelector('.toc-item[data-lpage="' + (i + 1) + '"] .toc-title');
        next.textContent = 'Complete, go next: ' + (nt ? nt.textContent : '') + ' →';
      }
      if (fin) fin.hidden = nPages > 1 && !last;
      if (scroll) toWork();
    }
    if (nPages) showPage(state.pages[key] || 0, false);
    main.querySelectorAll('[data-lpage]').forEach(function (b) { b.onclick = function () { showPage(Number(b.dataset.lpage), true); }; });
    main.querySelectorAll('[data-lnav]').forEach(function (b) { b.onclick = function () { showPage((state.pages[key] || 0) + Number(b.dataset.lnav), true); }; });
    function markSection(i) {
      var d = SOC.day(week.n, day.n);
      d.read = d.read || {};
      if (!d.read['s' + i]) { d.read['s' + i] = true; SOC.save(); }
      var t = main.querySelector('.toc-item[data-lpage="' + i + '"]');
      if (t && !t.classList.contains('toc-done')) { t.classList.add('toc-done'); t.insertAdjacentHTML('beforeend', '<span class="sr-only"> (complete)</span>'); }
    }
    main.querySelectorAll('[data-lnext]').forEach(function (b) { b.onclick = function () { var i = state.pages[key] || 0; markSection(i); showPage(i + 1, true); }; });

    function rerenderAt(id) {
      var y = window.scrollY, sideEl = main.querySelector('.lab-side'), sy = sideEl ? sideEl.scrollTop : 0;
      renderToday(main);
      window.scrollTo(0, y);
      var ns = main.querySelector('.lab-side');
      if (ns) ns.scrollTop = sy;
      var el = document.getElementById(id);
      if (el) el.focus && el.focus();
    }

    main.querySelectorAll('#step-lab a[href]').forEach(function (a) {
      a.addEventListener('click', function () { state.returnTo = 'step-lab'; });
    });
    main.querySelectorAll('[data-set]').forEach(function (a) {
      a.onclick = function () { window.SOC_CONSOLE_SET = a.dataset.set; window.SOC_CONSOLE_BACK = '#today'; };
    });

    var lab = day.lab, SIEM = window.SOC_SIEM;
    main.querySelectorAll('[data-search-lab]').forEach(function (a) {
      a.onclick = function () {
        var s = lab.search;
        window.SOC_SEARCH_SET = { query: s.query || '', datasets: s.datasets || [], earliest: s.earliest || null, latest: s.latest || null, week: week.n, back: '#today' };
      };
    });
    main.querySelectorAll('[data-ks-file]').forEach(function (a) {
      a.onclick = function () {
        var f = lab.files[Number(a.dataset.ksFile)], b = SIEM.entryForPath(f.path);
        var q = b.kind === 'lookup' ? '| inputlookup ' + b.lookup : 'index=' + b.index + ' sourcetype=' + b.sourcetype + ' source=' + window.SOC_SPL.quoteValue(b.source);
        window.SOC_SEARCH_SET = { query: q, datasets: [b.id], week: week.n, back: '#today' };
      };
    });
    main.querySelectorAll('[data-view-file]').forEach(function (btn) {
      btn.onclick = function () {
        var i = Number(btn.dataset.viewFile), f = lab.files[i], b = SIEM.entryForPath(f.path), box = main.querySelector('#file-view-' + i);
        if (!box.hidden) { box.hidden = true; box.innerHTML = ''; return; }
        box.hidden = false;
        box.innerHTML = '<p class="muted small">Loading ' + esc(f.name) + '...</p>';
        SIEM.load([b.id], function (err) {
          if (err || !SIEM.sets[b.id]) { box.innerHTML = '<p class="muted small">Could not load this file.</p>'; return; }
          showDoc(box, f.name, SIEM.sets[b.id].text);
        });
      };
    });

    main.querySelectorAll('[data-check-task]').forEach(function (b) {
      var i = Number(b.dataset.checkTask), input = main.querySelector('#task-' + i);
      input.addEventListener('input', function () { taskDrafts['w' + week.n + 'd' + day.n + 't' + i] = input.value; });
      function check() {
        var t = day.lab.tasks[i], v = input.value.trim();
        if (!v) { var tm = b.closest('.task').querySelector('.task-msg'); if (tm) tm.textContent = 'Type your answer in the box first, then press Check.'; input.focus(); return; }
        delete taskDrafts['w' + week.n + 'd' + day.n + 't' + i];
        var d = SOC.day(week.n, day.n), ts = d.tasks || (d.tasks = {}), r = ts[i] || (ts[i] = {});
        r.v = v;
        var forms = [v].concat(timeForms(v));
        if (t.accept.some(function (a) { return forms.some(function (x) { return norm(a) === norm(x); }); })) { r.ok = true; r.at = new Date().toISOString(); }
        else r.tries = (r.tries || 0) + 1;
        SOC.save();
        rerenderAt('task-' + (i + 1));
      }
      b.onclick = check;
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); check(); } });
    });

    main.querySelectorAll('[data-reveal-task]').forEach(function (b) {
      b.onclick = function () {
        var i = Number(b.dataset.revealTask);
        var d = SOC.day(week.n, day.n), ts = d.tasks || (d.tasks = {}), r = ts[i] || (ts[i] = {});
        r.revealed = true; r.at = new Date().toISOString();
        SOC.save();
        rerenderAt('task-' + (i + 1));
      };
    });

    var ta = main.querySelector('#submit-text'), wc = main.querySelector('#word-count'), minW = day.submit.minWords || 0;
    function updateCount() {
      var n = wordCount(ta.value);
      wc.textContent = n + (minW ? ' / ' + minW : '') + ' words';
      wc.classList.toggle('wc-short', !!minW && n < minW);
    }
    if (ta) {
      ta.addEventListener('input', function () {
        updateCount();
        var sv = (SOC.peekDay(week.n, day.n).submit || {}).text || '';
        setDraft(week.n, day.n, ta.value === sv ? null : ta.value);
        var ss = main.querySelector('#submit-status');
        if (ss && ta.value !== sv) ss.textContent = 'Draft kept on this device, not saved as your submission yet.';
      });
      updateCount();
    }

    main.querySelectorAll('[data-act]').forEach(function (b) {
      b.onclick = function () {
        var d = SOC.day(week.n, day.n), act = b.dataset.act;
        if (act === 'learn') { d.learn = true; if (nPages > 1) { d.read = d.read || {}; d.read['s' + (nPages - 1)] = true; } SOC.save(); state.tabs[key] = 'lab'; renderToday(main); toWorkAfter(); }
        if (act === 'lab') { d.lab = true; SOC.save(); state.tabs[key] = 'check'; renderToday(main); toWorkAfter(); }
        if (act === 'submit') {
          var text = ta.value.trim(), n = wordCount(text);
          var status = main.querySelector('#submit-status');
          if (minW && n < minW) { status.textContent = 'This write-up needs at least ' + minW + ' words. You have ' + n + '.'; return; }
          if (text.length < 20) { status.textContent = 'Write at least a few sentences before saving.'; return; }
          d.submit = { text: text, words: n, at: new Date().toISOString() };
          setDraft(week.n, day.n, null);
          SOC.save();
          var sy = window.scrollY;
          renderToday(main);
          window.scrollTo(0, sy);
        }
      };
    });
  }

  // After a full re-render, scroll so the step tabs sit at the top of the window.
  function toWorkAfter() {
    var dw = document.getElementById('daywork');
    if (!dw) return;
    var y = dw.getBoundingClientRect().top + window.scrollY - 70;
    if (window.scrollY > y) window.scrollTo(0, y);
  }

  var Tracker = (function () {
    var TICK = 5, IDLE = 120000, SAVE_EVERY = 60;
    var cur = null, main = null, last = Date.now(), unsaved = 0, timer = null;

    function activity() { last = Date.now(); }
    ['mousemove', 'keydown', 'scroll', 'click', 'touchstart', 'wheel'].forEach(function (ev) {
      document.addEventListener(ev, activity, { passive: true });
    });
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) flush(); else activity();
    });
    window.addEventListener('pagehide', flush);

    function visibleStep() {
      if (!main) return null;
      var el = main.querySelector('.steps > .step:not([hidden])');
      return el ? el.dataset.step : null;
    }

    function tick() {
      if (!cur || !SOC.user || document.hidden) return;
      if ((location.hash || '#today') !== '#today') return;
      if (Date.now() - last > IDLE) return;
      var step = visibleStep();
      if (STEPS.indexOf(step) < 0) return;
      var d = SOC.day(cur.w, cur.d), t = d.time || (d.time = {});
      t[step] = (t[step] || 0) + TICK;
      unsaved += TICK;
      if (unsaved >= SAVE_EVERY) flush();
    }

    function flush() {
      if (unsaved > 0 && SOC.user) { unsaved = 0; SOC.save(); }
    }

    return {
      start: function (m, w, d) {
        if (cur && (cur.w !== w || cur.d !== d)) flush();
        main = m; cur = { w: w, d: d }; activity();
        if (!timer) timer = setInterval(tick, TICK * 1000);
      },
      stop: function () { flush(); cur = null; }
    };
  })();

  window.addEventListener('hashchange', function () {
    if ((location.hash || '#today') !== '#today') Tracker.stop();
  });
})();
