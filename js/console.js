(function () {
  var esc = UI.esc;
  var state = { set: null, alert: null, back: null, drafts: {} };
  var DISP = { tp: 'True positive', btp: 'Benign true positive', fp: 'False positive' };
  var SEV = ['P1', 'P2', 'P3', 'P4'];

  function alertsIn(set) { return window.SOC_ALERTS.filter(function (a) { return a.set === set; }); }
  function results() { return SOC.data.console || (SOC.data.console = {}); }
  function techName(id) {
    var t = window.SOC_TECHNIQUES.filter(function (x) { return x.id === id; })[0];
    return t ? t.name : id;
  }

  function grade(a, r) {
    var s = {}, ans = a.answer;
    s.disposition = r.disposition === ans.disposition ? 40 : 0;
    var diff = Math.abs(SEV.indexOf(r.severity) - SEV.indexOf(ans.severity));
    s.severity = diff === 0 ? 20 : diff === 1 ? 10 : 0;
    s.technique = ans.techniques.indexOf(r.technique) >= 0 ? 20 : 0;
    s.escalate = r.escalate === ans.escalate ? 20 : 0;
    s.total = s.disposition + s.severity + s.technique + s.escalate;
    return s;
  }

  function availableSets() {
    var ready = {};
    window.SOC_WEEKS.forEach(function (w) { if (w.status === 'ready') ready[w.n] = true; });
    return window.SOC_ALERT_SETS.filter(function (s) { return ready[s.week] && alertsIn(s.id).length; });
  }

  window.renderConsole = function (main) {
    if (window.SOC_CONSOLE_SET) { state.set = window.SOC_CONSOLE_SET; state.alert = null; state.back = window.SOC_CONSOLE_BACK || null; window.SOC_CONSOLE_SET = null; window.SOC_CONSOLE_BACK = null; }
    var sets = availableSets();
    if (!state.set) {
      var cw = UI.currentDay().week, mine = sets.filter(function (s) { return s.week === cw; });
      var open = mine.filter(function (s) { var p = UI.consoleSetDone(s.id); return p.done < p.total; })[0];
      if (open || mine[0]) state.set = (open || mine[0]).id;
    }
    if (!sets.some(function (s) { return s.id === state.set; }) && sets.length) state.set = sets[0].id;
    var list = alertsIn(state.set), res = results();
    if (!state.alert || !list.some(function (a) { return a.id === state.alert; })) {
      var next = list.filter(function (a) { return !res[a.id]; })[0] || list[0];
      state.alert = next ? next.id : null;
    }
    var done = list.filter(function (a) { return res[a.id]; });
    var avg = done.length ? Math.round(done.reduce(function (s, a) { return s + res[a.id].score; }, 0) / done.length) : null;
    var setInfo = window.SOC_ALERT_SETS.filter(function (s) { return s.id === state.set; })[0] || { title: 'No queues yet', note: '' };

    var html = '<section class="console-head"><div>' + (state.back ? '<a class="btn btn-ghost btn-sm console-back" href="' + esc(state.back) + '">Back to the lab</a>' : '') + '<div class="eyebrow">SOC Console</div><h1>' + esc(setInfo.title) + '</h1><p class="muted">' + esc(setInfo.note) + '</p>';
    if (sets.length > 1) {
      html += '<label class="set-pick"><span class="muted small">Queue</span> <select id="set-pick">' + sets.map(function (s) {
        return '<option value="' + esc(s.id) + '"' + (s.id === state.set ? ' selected' : '') + '>Week ' + s.week + ': ' + esc(s.title) + '</option>';
      }).join('') + '</select></label>';
    }
    html += '</div>';
    html += '<div class="console-stats"><div><span class="stat">' + done.length + '/' + list.length + '</span><span class="muted small">triaged</span></div><div><span class="stat">' + (avg == null ? '–' : avg + '%') + '</span><span class="muted small">average score</span></div></div></section>';

    html += '<div class="console">';
    html += '<aside class="queue card" aria-label="Alert queue">';
    list.forEach(function (a) {
      var r = res[a.id];
      html += '<button class="qitem' + (a.id === state.alert ? ' qitem-active' : '') + '" data-id="' + a.id + '">';
      html += '<span class="qitem-top"><span class="sev sev-' + a.toolSeverity.toLowerCase() + '">' + esc(a.toolSeverity) + '</span><span class="muted small">' + esc(a.id) + '</span>' + (r ? '<span class="qitem-score">' + r.score + '%</span>' : '<span class="qitem-new">New</span>') + '</span>';
      html += '<span class="qitem-title">' + esc(a.title) + '</span><span class="muted small">' + esc(a.source) + '</span></button>';
    });
    html += '</aside>';

    var a = list.filter(function (x) { return x.id === state.alert; })[0];
    var nextA = a && res[a.id] ? list.filter(function (x) { return !res[x.id]; })[0] : null;
    html += '<section class="alert card">' + (a ? alertDetail(a, res[a.id]) : '<p>No alerts in this queue.</p>') + (nextA ? '<div class="step-actions"><button type="button" class="btn btn-primary" data-next-alert="' + esc(nextA.id) + '">Next untriaged alert: ' + esc(nextA.id) + '</button></div>' : a && res[a.id] && state.back ? '<div class="step-actions"><span class="muted small">Every alert in this queue is triaged.</span><a class="btn btn-primary" href="' + esc(state.back) + '">Back to the lab</a></div>' : '') + '</section>';
    html += '</div>';
    main.innerHTML = html;

    var pick = main.querySelector('#set-pick');
    if (pick) pick.onchange = function () { state.set = pick.value; state.alert = null; renderConsole(main); };
    main.querySelectorAll('.qitem').forEach(function (b) {
      b.onclick = function () { state.alert = b.dataset.id; renderConsole(main); window.scrollTo(0, 0); };
    });
    var form = main.querySelector('#triage');
    if (form) {
      var dr = state.drafts[a.id];
      if (dr) {
        ['disposition', 'severity', 'escalate'].forEach(function (k) { var el = form.querySelector('input[name="' + k + '"][value="' + dr[k] + '"]'); if (el) el.checked = true; });
        if (dr.technique) form.technique.value = dr.technique;
        if (dr.notes) form.notes.value = dr.notes;
      }
      var keepDraft = function () {
        var fd = new FormData(form);
        state.drafts[a.id] = { disposition: fd.get('disposition'), severity: fd.get('severity'), technique: fd.get('technique'), escalate: fd.get('escalate'), notes: fd.get('notes') };
      };
      form.addEventListener('change', keepDraft);
      form.addEventListener('input', keepDraft);
    }
    var nextBtn = main.querySelector('[data-next-alert]');
    if (nextBtn) nextBtn.onclick = function () { state.alert = nextBtn.getAttribute('data-next-alert'); renderConsole(main); window.scrollTo(0, 0); };
    if (form) form.addEventListener('submit', function (e) {
      e.preventDefault();
      var f = new FormData(form);
      var r = {
        disposition: f.get('disposition'), severity: f.get('severity'), technique: f.get('technique'),
        escalate: f.get('escalate') === 'yes', notes: (f.get('notes') || '').trim()
      };
      var msg = form.querySelector('.form-msg');
      if (!r.disposition || !r.severity || !r.technique || !f.get('escalate')) { msg.textContent = 'Answer every field before submitting.'; return; }
      if (r.notes.length < 20) { msg.textContent = 'Write an analyst note of at least one full sentence.'; return; }
      var g = grade(a, r);
      r.score = g.total; r.parts = g; r.at = new Date().toISOString();
      results()[a.id] = r;
      delete state.drafts[a.id];
      SOC.save();
      renderConsole(main);
      var rv = main.querySelector('.review');
      if (rv && rv.scrollIntoView) rv.scrollIntoView({ block: 'start' });
    });
  };

  function alertDetail(a, r) {
    var html = '<header class="alert-head"><div><span class="sev sev-' + a.toolSeverity.toLowerCase() + '">' + esc(a.toolSeverity) + '</span> <span class="muted small">' + esc(a.id) + ' · ' + esc(a.source) + ' · ' + esc(a.time) + '</span></div><h2>' + esc(a.title) + '</h2></header>';
    html += '<table class="kv">' + a.context.map(function (c) { return '<tr><th>' + esc(c[0]) + '</th><td>' + esc(c[1]) + '</td></tr>'; }).join('') + '</table>';
    html += '<h3 class="sub">Evidence</h3><pre class="evidence">' + esc(a.evidence) + '</pre>';
    if (a.pivots && a.pivots.length) {
      html += '<h3 class="sub">Pivots and enrichment</h3><dl class="pivots">' + a.pivots.map(function (p) { return '<dt>' + esc(p[0]) + '</dt><dd>' + esc(p[1]) + '</dd>'; }).join('') + '</dl>';
    }
    if (a.links && a.links.length) {
      html += '<h3 class="sub">Investigate</h3><div class="lab-tools">' + a.links.map(function (l) {
        return '<a class="btn btn-ghost btn-sm" href="' + esc(linkHref(l)) + '">' + esc(l.label || 'Open tool') + '</a>';
      }).join('') + '</div>';
    }
    return html + (r ? review(a, r) : triageForm());
  }

  function linkHref(l) {
    if (l.href) return l.href;
    if (l.tool === 'search') return '#search?q=' + encodeURIComponent(l.q || '') + (l.datasets ? '&datasets=' + encodeURIComponent([].concat(l.datasets).join(',')) : '') + (l.earliest ? '&earliest=' + encodeURIComponent(l.earliest) : '') + (l.latest ? '&latest=' + encodeURIComponent(l.latest) : '') + '&back=%23console';
    var p = {};
    Object.keys(l).forEach(function (k) { if (k !== 'tool' && k !== 'label') p[k] = l[k]; });
    p.back = '#console';
    return window.SOC_TOOLS ? SOC_TOOLS.href(l.tool, p) : '#tools';
  }

  function triageForm() {
    var html = '<form id="triage" class="triage"><h3 class="sub">Your triage</h3>';
    html += '<fieldset><legend>Disposition</legend>' + Object.keys(DISP).map(function (k) { return '<label class="chip"><input type="radio" name="disposition" value="' + k + '"> ' + DISP[k] + '</label>'; }).join('') + '</fieldset>';
    html += '<fieldset><legend>Severity (Kestrel standard)</legend>' + SEV.map(function (s) { return '<label class="chip"><input type="radio" name="severity" value="' + s + '"> ' + s + '</label>'; }).join('') + '</fieldset>';
    html += '<label class="field"><span>ATT&amp;CK technique</span><select name="technique"><option value="">Choose a technique</option>' + window.SOC_TECHNIQUES.map(function (t) { return '<option value="' + t.id + '">' + esc(t.name) + '</option>'; }).join('') + '</select></label>';
    html += '<fieldset><legend>Escalate to Tier 2?</legend><label class="chip"><input type="radio" name="escalate" value="yes"> Yes, escalate</label><label class="chip"><input type="radio" name="escalate" value="no"> No, Tier 1 closes it</label></fieldset>';
    html += '<label class="field"><span>Analyst note</span><textarea name="notes" rows="4" placeholder="What happened, what evidence supports your call, and what should happen next."></textarea></label>';
    html += '<div class="step-actions"><button class="btn btn-primary" type="submit">Submit triage</button><span class="form-msg" role="status"></span></div></form>';
    return html;
  }

  function row(label, yours, model, pts, max) {
    var cls = pts === max ? 'ok' : pts > 0 ? 'part' : 'bad';
    return '<tr class="' + cls + '"><th>' + label + '</th><td>' + esc(yours) + '</td><td>' + esc(model) + '</td><td class="pts">' + pts + '/' + max + '</td></tr>';
  }

  function review(a, r) {
    var ans = a.answer, p = r.parts;
    var html = '<div class="review"><h3 class="sub">Result: ' + r.score + '%</h3>';
    html += '<table class="review-table"><tr><th></th><th>Your answer</th><th>Model answer</th><th></th></tr>';
    html += row('Disposition', DISP[r.disposition], DISP[ans.disposition], p.disposition, 40);
    html += row('Severity', r.severity, ans.severity, p.severity, 20);
    html += row('Technique', techName(r.technique), ans.techniques.map(techName).join(' or '), p.technique, 20);
    html += row('Escalate', r.escalate ? 'Yes' : 'No', ans.escalate ? 'Yes' : 'No', p.escalate, 20);
    html += '</table>';
    html += '<h4>Why</h4><p>' + esc(a.explain) + '</p>';
    html += '<h4>Your note</h4><p class="note">' + esc(r.notes) + '</p>';
    html += '<p class="muted small">Submitted ' + UI.fmtDate(r.at) + '. The first submission is the one that counts.</p></div>';
    return html;
  }
})();
