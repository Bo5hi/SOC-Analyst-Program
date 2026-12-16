(function () {
  var esc = UI.esc;
  var active = null;

  function bank(domain) {
    return window.SOC_EXAM_BANK.filter(function (q) { return !domain || q.d === domain; });
  }
  function weightedSet(total) {
    var doms = window.SOC_DOMAINS, sum = 0, picked = [];
    doms.forEach(function (d) { sum += d.weight; });
    var counts = doms.map(function (d) { return Math.round(total * d.weight / sum); });
    var diff = total - counts.reduce(function (a, b) { return a + b; }, 0);
    counts[0] += diff;
    doms.forEach(function (d, i) { picked = picked.concat(UI.shuffle(bank(d.id)).slice(0, counts[i])); });
    return UI.shuffle(picked);
  }
  function stats() { return SOC.data.exam || (SOC.data.exam = {}); }

  window.renderExam = function (main) {
    if (active) return renderRun(main);
    var st = SOC.data.exam || {};
    var html = '<section class="page-head"><div class="eyebrow">Exam Prep</div><h1>CySA+ V4 (CS0-004) practice</h1>';
    html += '<p class="muted">The real exam: up to 85 questions, 165 minutes, pass at 750 on a 100–900 scale. Practice by domain, weighted the way the exam is.</p></section>';
    html += '<div class="domain-grid">';
    window.SOC_DOMAINS.forEach(function (d) {
      var s = st[d.id], n = bank(d.id).length;
      html += '<div class="card domain"><div class="domain-top"><span class="eyebrow">Domain ' + d.n + '</span><span class="weight">' + d.weight + '%</span></div>';
      html += '<h3>' + esc(d.name) + '</h3>';
      html += '<div class="progress"><div class="progress-bar" style="width:' + (s ? s.best : 0) + '%"></div></div>';
      html += '<p class="muted small">' + (s ? 'Best ' + s.best + '% · last ' + s.last + '% · ' + s.attempts + ' attempt' + (s.attempts === 1 ? '' : 's') : 'Not attempted yet') + '</p>';
      html += '<button class="btn btn-primary btn-sm" data-start="' + d.id + '">Practice ' + Math.min(10, n) + ' questions</button></div>';
    });
    html += '</div>';
    var mixed = st.mixed;
    html += '<div class="card exam-row"><div><h3>Mixed practice set</h3><p class="muted small">20 questions drawn by exam weight: 7 Security Operations, 5 Vulnerability Management, 5 Incident Response, 3 Reporting.' + (mixed ? 'Best ' + mixed.best + '%.' : '') + '</p></div><button class="btn btn-primary btn-sm" data-start="mixed">Start mixed set</button></div>';
    html += '<div class="card exam-row"><div><h3>Full mock exams</h3><p class="muted small">Two 60-question mock exams, weighted by domain, are the Check steps of Week 16 Day 1 and Day 3.</p></div><a class="btn btn-ghost btn-sm" href="#today?week=16&amp;day=1">Go to Week 16</a></div>';
    html += '<p class="muted small">Question bank: ' + window.SOC_EXAM_BANK.length + ' original practice questions so far.</p>';
    main.innerHTML = html;
    main.querySelectorAll('[data-start]').forEach(function (b) {
      b.onclick = function () {
        var id = b.dataset.start;
        active = { id: id, questions: id === 'mixed' ? weightedSet(20) : UI.shuffle(bank(id)).slice(0, 10) };
        renderExam(main);
        window.scrollTo(0, 0);
      };
    });
  };

  function renderRun(main) {
    var d = window.SOC_DOMAINS.filter(function (x) { return x.id === active.id; })[0];
    var title = d ? 'Domain ' + d.n + ': ' + d.name : 'Mixed practice set';
    main.innerHTML = '<section class="page-head"><button class="btn btn-ghost btn-sm" id="exam-back">← Back to Exam Prep</button><h1>' + esc(title) + '</h1><p class="muted">' + active.questions.length + ' questions. Answers and explanations appear after you submit.</p></section><div class="card" id="exam-quiz"></div>';
    main.querySelector('#exam-back').onclick = function () { active = null; renderExam(main); };
    var id = active.id;
    UI.quiz(main.querySelector('#exam-quiz'), active.questions, {
      onScore: function (r) {
        var s = stats();
        s[id] = UI.result(s[id], r);
        SOC.save();
      }
    });
  }
})();
