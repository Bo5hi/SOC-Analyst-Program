(function (root) {
  var P = root.SOC_PACE;
  if (root.SOC_WEEKS) root.SOC_WEEKS.sort(function (a, b) { return a.n - b.n; });

  function words(html) {
    return String(html || '').replace(/<[^>]+>/g, ' ').replace(/&[a-z#0-9]+;/gi, ' ').split(/\s+/).filter(Boolean).length;
  }

  function consoleCount(setId) {
    if (!setId || !root.SOC_ALERTS) return 0;
    return root.SOC_ALERTS.filter(function (a) { return a.set === setId; }).length;
  }

  function labSet(day, week) {
    if (!day.lab || !day.lab.console) return null;
    return typeof day.lab.console === 'string' ? day.lab.console : 'w' + week.n + '-tutorial';
  }

  function day(d, week) {
    var lw = words(d.learn && d.learn.html);
    var learn = Math.ceil(lw / P.readWpm);
    var lab = 0;
    (d.lab && d.lab.steps || []).forEach(function (s) { if (s && typeof s === 'object') lab += Number(s.min) || 0; });
    var q = d.check && d.check.questions ? d.check.questions.length : 0;
    var check = Math.ceil(q * P.minPerQuestion);
    var sw = d.submit && d.submit.minWords ? d.submit.minWords : 0;
    var submit = Math.ceil(sw / P.writeWpm);
    return {
      learnWords: lw, learn: learn,
      lab: lab, tasks: d.lab && d.lab.tasks ? d.lab.tasks.length : 0, alerts: consoleCount(labSet(d, week || {})),
      questions: q, check: check,
      submitWords: sw, submit: submit,
      total: learn + lab + check + submit
    };
  }

  function week(w) {
    var days = (w.days || []).map(function (d) { return day(d, w); });
    return { days: days, total: days.reduce(function (s, d) { return s + d.total; }, 0) };
  }

  function fmt(min) {
    min = Math.round(min);
    var h = Math.floor(min / 60), m = min % 60;
    return h ? h + 'h ' + (m < 10 ? '0' : '') + m + 'm' : m + 'm';
  }

  root.SOC_PLAN = { words: words, day: day, week: week, fmt: fmt, labSet: labSet };
})(typeof window !== 'undefined' ? window : global);
