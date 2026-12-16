(function () {
  var UI = window.UI = {};

  UI.esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };

  UI.fmtDate = function (iso) {
    if (!iso) return '';
    var d = new Date(iso);
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ', ' + d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
  };

  UI.shuffle = function (arr) {
    var a = arr.slice();
    for (var i = a.length - 1; i > 0; i--) {
      var j = Math.floor(Math.random() * (i + 1));
      var t = a[i]; a[i] = a[j]; a[j] = t;
    }
    return a;
  };

  UI.pill = function (done, doneText, todoText) {
    return '<span class="pill ' + (done ? 'pill-done' : 'pill-todo') + '">' + UI.esc(done ? (doneText || 'Done') : (todoText || 'To do')) + '</span>';
  };

  UI.quiz = function (host, questions, opts) {
    opts = opts || {};
    var items = questions.map(function (q, i) {
      var order = UI.shuffle(q.options.map(function (_, k) { return k; }));
      return { q: q, i: i, order: order };
    });
    var html = '<form class="quiz">';
    items.forEach(function (it, n) {
      html += '<fieldset class="q" data-n="' + n + '"><legend><span class="qn">' + (n + 1) + '.</span> ' + UI.esc(it.q.q) + '</legend>';
      it.order.forEach(function (k) {
        html += '<label class="opt"><input type="radio" name="q' + n + '" value="' + k + '"> <span>' + UI.esc(it.q.options[k]) + '</span></label>';
      });
      html += '<div class="explain" hidden></div></fieldset>';
    });
    html += '<div class="quiz-actions"><button type="submit" class="btn btn-primary">Submit answers</button><span class="quiz-score" role="status"></span></div></form>';
    host.innerHTML = html;
    var form = host.querySelector('form'), keep = opts.keep;
    if (keep) {
      items.forEach(function (it, n) {
        if (keep[it.i] == null) return;
        var r = form.querySelector('input[name="q' + n + '"][value="' + keep[it.i] + '"]');
        if (r) r.checked = true;
      });
      form.addEventListener('change', function (e) {
        var m = /^q(\d+)$/.exec(e.target.name || '');
        if (m) keep[items[+m[1]].i] = Number(e.target.value);
      });
    }
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var unanswered = items.filter(function (it, n) { return !form.querySelector('input[name="q' + n + '"]:checked'); }).length;
      if (unanswered && !confirm(unanswered + ' question(s) unanswered. Submit anyway?')) return;
      var correct = 0, missed = [];
      items.forEach(function (it, n) {
        var fs = form.querySelector('fieldset[data-n="' + n + '"]');
        var sel = form.querySelector('input[name="q' + n + '"]:checked');
        var ok = sel && Number(sel.value) === it.q.answer;
        if (ok) correct++; else missed.push(it.i);
        fs.classList.add(ok ? 'q-right' : 'q-wrong');
        fs.querySelectorAll('label.opt').forEach(function (lab) {
          var v = Number(lab.querySelector('input').value);
          if (v === it.q.answer) lab.classList.add('opt-answer');
          else if (sel && v === Number(sel.value)) lab.classList.add('opt-chosen-wrong');
        });
        fs.querySelectorAll('input').forEach(function (inp) { inp.disabled = true; });
        var ex = fs.querySelector('.explain');
        ex.innerHTML = '<strong>' + (ok ? 'Correct.' : 'Not quite.') + '</strong> ' + UI.esc(it.q.explain || '');
        ex.hidden = false;
      });
      if (keep) Object.keys(keep).forEach(function (k) { delete keep[k]; });
      var total = items.length, pct = Math.round(100 * correct / total);
      var actions = form.querySelector('.quiz-actions');
      actions.innerHTML = '<span class="quiz-score">Score: ' + correct + ' / ' + total + ' (' + pct + '%)</span><button type="button" class="btn btn-ghost retake">Try again</button>';
      actions.querySelector('.retake').onclick = function () { UI.quiz(host, questions, opts); host.scrollIntoView({ behavior: 'smooth' }); };
      if (opts.onScore) opts.onScore({ correct: correct, total: total, pct: pct, missed: missed });
    });
  };

  UI.result = function (prev, r) {
    prev = prev || {};
    return {
      first: prev.attempts ? (prev.first != null ? prev.first : null) : r.pct,
      best: Math.max(prev.best || 0, r.pct),
      last: r.pct,
      attempts: (prev.attempts || 0) + 1,
      at: new Date().toISOString()
    };
  };

  UI.readyWeeks = function () { return window.SOC_WEEKS.filter(function (w) { return w.status === 'ready'; }); };

  UI.consoleSetDone = function (setId) {
    var all = window.SOC_ALERTS.filter(function (a) { return a.set === setId; });
    var c = SOC.data.console || {};
    var done = all.filter(function (a) { return c[a.id]; }).length;
    return { done: done, total: all.length };
  };

  UI.stepStatus = function (week, day) {
    var s = SOC.peekDay(week.n, day.n);
    var labDone, lab = day.lab || {};
    var set = window.SOC_PLAN.labSet(day, week), tasks = lab.tasks || [];
    if (lab.coming) labDone = true;
    else if (set || tasks.length) {
      var consoleOk = true;
      if (set) { var p = UI.consoleSetDone(set); consoleOk = p.total > 0 && p.done === p.total; }
      var ts = s.tasks || {};
      var tasksOk = tasks.every(function (t, i) { return ts[i] && (ts[i].ok || ts[i].revealed); });
      labDone = consoleOk && tasksOk;
    }
    else labDone = !!s.lab;
    return {
      learn: !!s.learn,
      lab: labDone,
      check: !!s.check,
      submit: !!(s.submit && s.submit.text)
    };
  };

  UI.daySeconds = function (w, d) {
    var t = SOC.peekDay(w, d).time || {};
    return Object.keys(t).reduce(function (s, k) { return s + (Number(t[k]) || 0); }, 0);
  };

  UI.dayComplete = function (week, day) {
    if (week.status !== 'ready') return false;
    var st = UI.stepStatus(week, day);
    return st.learn && st.lab && st.check && st.submit;
  };

  UI.completedDays = function () {
    var n = 0;
    window.SOC_WEEKS.forEach(function (w) { if (w.status === 'ready') w.days.forEach(function (d) { if (UI.dayComplete(w, d)) n++; }); });
    return n;
  };

  UI.scheduledDay = function () {
    var start = window.SOC_CONFIG.cohortStart;
    if (!start) return null;
    var d = new Date(start + 'T00:00:00'), today = new Date(), idx = -1;
    today.setHours(0, 0, 0, 0);
    while (d <= today) {
      var wd = d.getDay();
      if (wd >= 1 && wd <= 4) idx++;
      d.setDate(d.getDate() + 1);
    }
    if (idx < 0) return { week: 1, day: 1 };
    return { week: Math.min(16, Math.floor(idx / 4) + 1), day: idx >= 64 ? 4 : (idx % 4) + 1 };
  };

  UI.currentDay = function () {
    var s = UI.scheduledDay();
    if (s) return s;
    var weeks = UI.readyWeeks();
    for (var i = 0; i < weeks.length; i++) {
      for (var j = 0; j < weeks[i].days.length; j++) {
        if (!UI.dayComplete(weeks[i], weeks[i].days[j])) return { week: weeks[i].n, day: weeks[i].days[j].n };
      }
    }
    var last = weeks[weeks.length - 1];
    return last ? { week: last.n, day: last.days.length } : { week: 1, day: 1 };
  };

  UI.dayNames = ['Day 1', 'Day 2', 'Day 3', 'Day 4'];
})();
