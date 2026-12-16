(function () {
  var esc = UI.esc;

  function portfolioDay(week) {
    if (week.status !== 'ready') return null;
    var d = week.days.filter(function (x) { return x.submit && x.submit.portfolio; })[0];
    return d || null;
  }

  window.renderPortfolio = function (main) {
    var cur = UI.currentDay();
    var u = SOC.user;
    var html = '<section class="page-head portfolio-head"><div><div class="eyebrow">My Portfolio</div><h1>' + esc(u.name) + '</h1>';
    html += '<p class="muted">' + (u.assignedId ? esc(u.assignedId) + ' · ' : '') + 'MCCoE SOC Analyst Program</p></div>';
    html += '<button class="btn btn-primary btn-sm no-print" id="print">Print or save as PDF</button></section>';

    var done = 0;
    var rows = '';
    window.SOC_WEEKS.forEach(function (w) {
      var pd = portfolioDay(w), saved = pd ? SOC.peekDay(w.n, pd.n).submit : null;
      var status, cls;
      if (saved && saved.text) { status = 'Submitted ' + UI.fmtDate(saved.at); cls = 'pill-done'; done++; }
      else if (w.n <= cur.week && pd) { status = 'Not submitted'; cls = 'pill-todo'; }
      else { status = 'Week ' + w.n; cls = 'pill-later'; }
      rows += '<article class="card pf-item' + (saved && saved.text ? '' : ' pf-empty') + '"><header><span class="eyebrow">Week ' + w.n + '</span><span class="pill ' + cls + '">' + esc(status) + '</span></header>';
      rows += '<h3>' + esc(w.deliverable) + '</h3>';
      if (saved && saved.text) rows += '<div class="pf-text">' + esc(saved.text) + '</div>';
      rows += '</article>';
    });

    var daily = 0;
    Object.keys(SOC.data.days || {}).forEach(function (k) { var s = SOC.data.days[k].submit; if (s && s.text) daily++; });
    html += '<p class="muted">' + done + ' of ' + window.SOC_WEEKS.length + ' portfolio pieces submitted · ' + daily + ' daily submission' + (daily === 1 ? '' : 's') + ' saved.</p>';
    html += '<div class="pf-list">' + rows + '</div>';
    main.innerHTML = html;
    main.querySelector('#print').onclick = function () { window.print(); };
  };
})();
