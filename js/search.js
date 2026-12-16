(function () {
  var esc = UI.esc, SPL = window.SOC_SPL, SIEM = window.SOC_SIEM;
  var MAX_HISTORY = 30;
  var COLORS = ['#1f77b4', '#ec7a2c', '#2ca58d', '#d6a21e', '#d45f99', '#3f8f3a', '#7a5fd1', '#d64545'];
  var TL_COLOR = '#5f9f45';
  var S = {
    q: '', range: { key: 'all', label: 'All time', earliest: null, latest: null }, week: null, back: null,
    result: null, error: null, warnings: [], tab: 'events', page: 0, statsPage: 0, chartType: null,
    expanded: {}, openField: null, allFields: false, history: [], loading: '', timeOpen: false, saving: false, summaryOpen: false, summaryTab: 'index', running: false,
    view: 'search', menu: null, timeSec: null, evView: 'list', perPage: 20, hideFields: false, zoom: [], rawText: {},
    tlSel: null, tlFmt: { mode: 'compact', log: false }, statsSort: null, statsPer: 50, selFields: ['host', 'source', 'sourcetype'], saved: null
  };
  var main = null, toastTimer = null;
  var ICON = {
    search: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="6.6" cy="6.6" r="4.6" fill="none" stroke="currentColor" stroke-width="2"/><path d="M10.2 10.2l4.3 4.3" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>',
    pause: '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="4" y="3" width="3" height="10" fill="currentColor"/><rect x="9" y="3" width="3" height="10" fill="currentColor"/></svg>',
    stop: '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="3.5" y="3.5" width="9" height="9" fill="currentColor"/></svg>',
    share: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M9 2h5v5M14 2L7.5 8.5M12 9.5V14H2V4h4.5" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>',
    print: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 6V2h8v4M4 11H2V6h12v5h-2M4 9h8v5H4z" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>',
    exp: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2v8M4.5 6.5L8 10l3.5-3.5M2 11v3h12v-3" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>',
    pencil: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 13.5l.8-3.2 7.6-7.6 2.4 2.4-7.6 7.6zM9.5 4.1l2.4 2.4" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>',
    list: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.6"/></svg>',
    check: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 8.5l3.5 3.5 7.5-8" fill="none" stroke="currentColor" stroke-width="2.2"/></svg>',
    app: '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="0.5" y="0.5" width="15" height="15" rx="3" fill="#4f9a45"/><circle cx="7" cy="7" r="3.3" fill="none" stroke="#fff" stroke-width="1.6"/><path d="M9.5 9.5l3 3" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/></svg>'
  };

  function catalog() { return SIEM.catalog(); }
  function eventBundles() { return catalog().bundles.filter(function (b) { return b.kind === 'events'; }); }
  function fmtN(n) { return Number(n).toLocaleString('en-US'); }
  function evTime(t) {
    if (t === null || t === undefined || isNaN(t)) return '';
    var ms = Math.round(t * 1000), d = new Date(ms), h = d.getUTCHours(), f = ((ms % 1000) + 1000) % 1000, two = function (n) { return (n < 10 ? '0' : '') + n; };
    return (d.getUTCMonth() + 1) + '/' + d.getUTCDate() + '/' + two(d.getUTCFullYear() % 100) + ' ' + ((h + 11) % 12 + 1) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()) + '.' + ('00' + f).slice(-3) + ' ' + (h < 12 ? 'AM' : 'PM');
  }
  function day(t, up) { return (up ? Math.ceil(t / 86400) : Math.floor(t / 86400)) * 86400; }
  function caret() { return ' <span class="ks-caret" aria-hidden="true">&#9662;</span>'; }
  function nu(label, cls, inner) { return '<button type="button" class="' + (cls || 'ks-tbtn') + '" data-nu="' + esc(label) + '">' + (inner || esc(label)) + '</button>'; }

  function contextWeek() {
    if (S.week) return S.week;
    try { return UI.currentDay().week; } catch (e) { return 16; }
  }
  function labNow() {
    var all = eventBundles();
    if (!all.length) return Date.now() / 1000;
    var wk = contextWeek(), weeks = all.map(function (b) { return b.week; }).filter(function (w) { return w <= wk; });
    var target = weeks.length ? Math.max.apply(null, weeks) : Math.max.apply(null, all.map(function (b) { return b.week; }));
    var max = Math.max.apply(null, all.filter(function (b) { return b.week === target; }).map(function (b) { return b.latest; }));
    var t = day(max, true);
    return t === max ? t + 86400 : t;
  }
  function presets() {
    var list = [
      { key: 'all', label: 'All time', earliest: null, latest: null, group: 'other' },
      { key: 'today', label: 'Today', earliest: '@d', latest: 'now', group: 'rel1' },
      { key: 'wtd', label: 'Week to date', earliest: '@w0', latest: 'now', group: 'rel1' },
      { key: 'bwtd', label: 'Business week to date', earliest: '@w1', latest: 'now', group: 'rel1' },
      { key: 'mtd', label: 'Month to date', earliest: '@mon', latest: 'now', group: 'rel1' },
      { key: 'ytd', label: 'Year to date', earliest: '@y', latest: 'now', group: 'rel1' },
      { key: 'yd', label: 'Yesterday', earliest: '-1d@d', latest: '@d', group: 'rel1' },
      { key: 'pw', label: 'Previous week', earliest: '-7d@w0', latest: '@w0', group: 'rel1' },
      { key: 'pbw', label: 'Previous business week', earliest: '-6d@w1', latest: '-1d@w6', group: 'rel1' },
      { key: 'pm', label: 'Previous month', earliest: '-1mon@mon', latest: '@mon', group: 'rel1' },
      { key: 'py', label: 'Previous year', earliest: '-1y@y', latest: '@y', group: 'rel1' },
      { key: 'm15', label: 'Last 15 minutes', earliest: '-15m', latest: 'now', group: 'rel2' },
      { key: 'm60', label: 'Last 60 minutes', earliest: '-60m@m', latest: 'now', group: 'rel2' },
      { key: 'h4', label: 'Last 4 hours', earliest: '-4h@m', latest: 'now', group: 'rel2' },
      { key: 'h24', label: 'Last 24 hours', earliest: '-24h@h', latest: 'now', group: 'rel2' },
      { key: 'd7', label: 'Last 7 days', earliest: '-7d@h', latest: 'now', group: 'rel2' },
      { key: 'd30', label: 'Last 30 days', earliest: '-30d@d', latest: 'now', group: 'rel2' }
    ];
    var weeks = {};
    eventBundles().forEach(function (b) {
      var w = weeks[b.week] || (weeks[b.week] = { min: Infinity, max: -Infinity });
      w.min = Math.min(w.min, b.earliest); w.max = Math.max(w.max, b.latest);
    });
    Object.keys(weeks).map(Number).sort(function (a, b) { return a - b; }).forEach(function (n) {
      var w = weeks[n], e = day(w.min), l = day(w.max, true);
      if (l === w.max) l += 86400;
      list.push({ key: 'w' + n, label: 'Week ' + n + ' data', sub: SPL.fmtTime(e).slice(0, 10) + ' to ' + SPL.fmtTime(l - 1).slice(0, 10), earliest: e, latest: l, group: 'scenario' });
    });
    return list;
  }
  function rangeLabel(r) {
    if (r.key !== 'custom') return r.label;
    var now = labNow();
    function f(v, dflt) {
      if (v === null || v === undefined || v === '') return dflt;
      try { var t = SPL.parseTimeModifier(v, now); return SPL.fmtTime(t, false).replace(/ 00:00:00$/, ''); } catch (e) { return String(v); }
    }
    return f(r.earliest, 'Earliest') + ' to ' + f(r.latest, 'now');
  }

  function basePart(q) {
    var inQ = false;
    for (var i = 0; i < q.length; i++) {
      var c = q[i];
      if (inQ) { if (c === '\\') { i++; continue; } if (c === '"') inQ = false; continue; }
      if (c === '"') inQ = true;
      else if (c === '|') return { base: q.slice(0, i), rest: q.slice(i) };
    }
    return { base: q, rest: '' };
  }
  function addTerm(field, value, negate) {
    var p = basePart(S.q.trim()), term = (negate ? 'NOT ' : '') + field + '=' + SPL.quoteValue(value);
    if (/^\s*$/.test(p.base)) return;
    var q = p.base.replace(/\s+$/, '') + ' ' + term + (p.rest ? ' ' + p.rest : '');
    go(q);
  }

  function go(q, opts) {
    opts = opts || {};
    S.q = String(q || '').trim();
    var ta = main && main.querySelector('#ks-q');
    if (ta) ta.value = S.q;
    S.error = null; S.warnings = []; S.expanded = {}; S.rawText = {}; S.openField = null; S.page = 0; S.statsPage = 0; S.timeOpen = false; S.menu = null; S.view = 'search'; S.tlSel = null; S.statsSort = null;
    if (!S.q) { S.result = null; render(); return; }
    var parsed;
    try { parsed = SPL.parse(S.q); } catch (e) { S.error = e.message; S.result = null; render(); return; }
    var now = labNow(), plan;
    try { plan = SPL.plan(parsed, catalog(), { now: now, earliest: S.range.earliest, latest: S.range.latest }); }
    catch (e) { S.error = e.message; S.result = null; render(); return; }
    if (plan.missingLookups.length) {
      var have = catalog().bundles.filter(function (b) { return b.kind === 'lookup'; }).map(function (b) { return b.lookup; });
      S.error = 'The lookup table "' + plan.missingLookups[0] + '" does not exist. Available lookups include: ' + have.slice(0, 12).join(', ') + (have.length > 12 ? ', ...' : '') + '.';
      S.result = null; render(); return;
    }
    var ids = plan.datasets.concat(plan.lookups).concat(opts.preload || []);
    var need = ids.filter(function (id) { return !SIEM.sets[id]; });
    if (need.length) {
      var mb = need.reduce(function (s, id) { var b = SIEM.entry(id); return s + (b ? b.bytes : 0); }, 0) / 1048576;
      S.loading = 'Loading ' + need.length + ' dataset' + (need.length === 1 ? '' : 's') + (mb >= 0.1 ? ' (' + mb.toFixed(1) + ' MB)' : '') + '...';
    } else S.loading = 'Searching...';
    S.running = true;
    render();
    SIEM.load(ids, function (err) {
      if (err) { S.loading = ''; S.running = false; S.error = err.message + '. Check that the data/siem folder is next to index.html.'; render(); return; }
      S.loading = 'Searching...';
      paintStatus();
      setTimeout(function () {
        var res;
        try {
          res = SPL.run(parsed, { datasets: plan.datasets, now: now, earliest: S.range.earliest, latest: S.range.latest });
        } catch (e) {
          S.loading = ''; S.running = false; S.error = e.message; S.result = null; render(); return;
        }
        res.datasets = plan.datasets.length;
        S.result = res;
        S.result.q = S.q;
        S.result.fields = null;
        S.result.hist = null;
        S.loading = ''; S.running = false;
        S.warnings = res.warnings || [];
        S.tab = res.mode === 'table' ? (res.chart ? 'viz' : 'stats') : 'events';
        S.chartType = null;
        remember();
        setHash();
        render();
      }, 20);
    });
  }
  function remember() {
    S.history = S.history.filter(function (h) { return h.q !== S.q; });
    S.history.unshift({ q: S.q, range: S.range, at: new Date().toISOString(), n: S.result.rows.length, mode: S.result.mode });
    if (S.history.length > MAX_HISTORY) S.history.length = MAX_HISTORY;
  }
  function setHash() {
    var h = '#search?q=' + encodeURIComponent(S.q) + (S.back ? '&back=' + encodeURIComponent(S.back) : '');
    try { history.replaceState(null, '', location.pathname + location.search + h); } catch (e) {}
  }

  function saved() { var a = SOC.data.searches; return Array.isArray(a) ? a : []; }
  function inferWeek() {
    if (S.week) return S.week;
    try {
      var p = SPL.plan(S.q, catalog(), { now: labNow(), earliest: S.range.earliest, latest: S.range.latest }), c = {};
      p.datasets.forEach(function (id) { var b = SIEM.entry(id); if (b) c[b.week] = (c[b.week] || 0) + 1; });
      var best = Object.keys(c).sort(function (a, b) { return c[b] - c[a]; })[0];
      if (best) return Number(best);
    } catch (e) {}
    return contextWeek();
  }

  function toast(msg) {
    var t = main && main.querySelector('#ks-toast');
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2600);
  }

  function paintStatus() {
    var el = main && main.querySelector('#ks-status');
    if (el) el.innerHTML = statusHtml();
  }
  function statusHtml() {
    if (S.loading) return '<span class="ks-spin" aria-hidden="true"></span><span>' + esc(S.loading) + '</span>';
    var r = S.result;
    if (!r) return '';
    var span = '';
    if (r.earliest !== null || r.latest !== null) span = ' (' + (r.earliest !== null ? SPL.fmtTime(r.earliest, false) : 'earliest') + ' to ' + (r.latest !== null ? SPL.fmtTime(r.latest, false) : 'now') + ' UTC)';
    var n = r.mode === 'events' ? r.rows.length : r.matched || r.rows.length, unit = r.mode === 'events' || r.matched ? 'event' : 'result';
    return '<span class="ks-done">' + ICON.check + '</span><span><strong>' + fmtN(n) + '</strong> ' + unit + (n === 1 ? '' : 's') + esc(span) + '</span>' + nu('No Event Sampling', 'ks-tbtn ks-tbtn-plain', 'No Event Sampling' + caret());
  }
  function jobHtml() {
    var r = S.result, h = '<div class="ks-job-r"><div class="ks-dd"><button type="button" class="ks-tbtn" data-menu="job">Job' + caret() + '</button>';
    if (S.menu === 'job') {
      h += '<div class="ks-menu ks-menu-r">';
      if (r) h += '<p class="ks-menu-note">This search has completed and has returned ' + fmtN(r.rows.length) + ' result' + (r.rows.length === 1 ? '' : 's') + ' by scanning ' + fmtN(r.scanned) + ' events in ' + r.elapsed.toFixed(3) + ' seconds (' + r.datasets + ' dataset' + (r.datasets === 1 ? '' : 's') + ').</p>';
      ['Edit Job Settings...', 'Send Job to Background', 'Inspect Job', 'Delete Job'].forEach(function (x) { h += nu(x, 'ks-mi'); });
      h += '</div>';
    }
    h += '</div>' + nu('Pause', 'ks-ibtn', ICON.pause) + nu('Stop', 'ks-ibtn', ICON.stop) + nu('Share', 'ks-ibtn', ICON.share) + nu('Print', 'ks-ibtn', ICON.print) + nu('Export', 'ks-ibtn', ICON.exp);
    h += '<div class="ks-dd"><button type="button" class="ks-tbtn ks-mode" data-menu="mode">' + ICON.search + ' Smart Mode' + caret() + '</button>';
    if (S.menu === 'mode') {
      h += '<div class="ks-menu ks-menu-r ks-menu-mode">';
      [['Fast Mode', 'Field discovery off for event searches. No event or field data for stats searches.'], ['Smart Mode', 'Field discovery on for event searches. No event or field data for stats searches.'], ['Verbose Mode', 'All event and field data.']].forEach(function (m) {
        h += m[0] === 'Smart Mode' ? '<div class="ks-mi ks-mi-on"><strong>' + m[0] + '</strong><span>' + m[1] + '</span></div>' : '<button type="button" class="ks-mi" data-nu="' + m[0] + '"><strong>' + m[0] + '</strong><span>' + m[1] + '</span></button>';
      });
      h += '</div>';
    }
    return h + '</div></div>';
  }

  function backLabel() {
    var b = String(S.back || '');
    return b.indexOf('#today') === 0 ? 'Back to the lab' : b.indexOf('#console') === 0 ? 'Back to SOC Console' : 'Back';
  }
  function chromeHtml() {
    var user = (window.SOC && SOC.user && SOC.user.name) || 'Analyst';
    var h = '<div class="ks-gbar"><div class="ks-gl"><span class="ks-prod">Kestrel Search</span><div class="ks-dd"><button type="button" class="ks-gbtn" data-menu="apps">Apps' + caret() + '</button>';
    if (S.menu === 'apps') h += '<div class="ks-menu ks-menu-dark"><div class="ks-mi ks-mi-on">' + ICON.app + ' Search &amp; Reporting</div>' + nu('Manage Apps', 'ks-mi') + nu('Find More Apps', 'ks-mi') + '</div>';
    h += '</div></div><div class="ks-gr">' + nu(user, 'ks-gbtn', esc(user) + caret()) + nu('Messages', 'ks-gbtn', 'Messages' + caret()) + nu('Settings', 'ks-gbtn', 'Settings' + caret()) + nu('Activity', 'ks-gbtn', 'Activity' + caret()) + nu('Help', 'ks-gbtn', 'Help' + caret()) + nu('Find', 'ks-find', ICON.search + '<span>Find</span>') + '</div></div>';
    h += '<div class="ks-abar"><nav class="ks-anav" aria-label="Search app">';
    h += '<button type="button" class="ks-anav-i' + (S.view === 'search' ? ' on' : '') + '" data-ksview="search">Search</button>';
    h += nu('Analytics', 'ks-anav-i') + nu('Datasets', 'ks-anav-i');
    h += '<button type="button" class="ks-anav-i' + (S.view === 'reports' ? ' on' : '') + '" data-ksview="reports">Reports</button>';
    h += nu('Alerts', 'ks-anav-i') + nu('Dashboards', 'ks-anav-i');
    h += '</nav><div class="ks-appname">' + ICON.app + '<span>Search &amp; Reporting</span></div></div>';
    return h;
  }

  function render() {
    if (!main) return;
    var focusQ = document.activeElement && document.activeElement.id === 'ks-q';
    var html = '<section class="ks">' + chromeHtml() + '<div class="ks-body">';
    html += S.view === 'reports' ? reportsHtml() : searchPageHtml();
    html += '</div>';
    if (S.summaryOpen) html += summaryHtml();
    if (S.saving) html += saveForm();
    html += '<div class="ks-toast" id="ks-toast" role="status" hidden></div></section>';
    main.innerHTML = html;
    bind();
    var ta = main.querySelector('#ks-q');
    if (ta) {
      autosize(ta);
      if (focusQ) { ta.focus(); ta.setSelectionRange(ta.value.length, ta.value.length); }
    }
    if (S.saving) { var t = main.querySelector('#ks-title'); if (t) t.focus(); }
  }

  function searchPageHtml() {
    var r = S.result, active = !!(r || S.loading);
    var html = '<div class="ks-titlerow"><h1>' + (active ? 'New Search' : 'Search') + '</h1><div class="ks-actions">';
    if (S.back) html += '<a class="ks-btn ks-back" href="' + esc(S.back) + '" id="ks-back">&#8249; ' + esc(backLabel()) + '</a>';
    if (active) {
      html += '<div class="ks-dd"><button type="button" class="ks-btn" id="ks-save-btn" data-menu="save"' + (r ? '' : ' disabled') + '>Save As' + caret() + '</button>';
      if (S.menu === 'save') html += '<div class="ks-menu ks-menu-r"><button type="button" class="ks-mi" id="ks-save-report">Report</button>' + nu('Alert', 'ks-mi') + nu('Existing Dashboard', 'ks-mi') + nu('New Dashboard', 'ks-mi') + nu('Event Type', 'ks-mi') + '</div>';
      html += '</div>' + nu('Create Table View', 'ks-btn') + '<button type="button" class="ks-btn" id="ks-close">Close</button>';
    }
    html += '</div></div>';

    html += '<form class="ks-bar" id="ks-form" autocomplete="off"><label for="ks-q" class="sr-only">Search</label><div class="ks-qwrap"><textarea id="ks-q" class="ks-q" rows="1" spellcheck="false" placeholder="enter search here...">' + esc(S.q) + '</textarea></div>';
    html += '<div class="ks-time"><button type="button" class="ks-time-btn" id="ks-time-btn" aria-expanded="' + S.timeOpen + '"><span>' + esc(rangeLabel(S.range)) + '</span>' + caret() + '</button>' + (S.timeOpen ? timeMenu() : '') + '</div>';
    html += '<button type="submit" class="ks-go" aria-label="Search" title="Search"' + (S.running ? ' disabled' : '') + '>' + ICON.search + '</button></form>';

    if (active) html += '<div class="ks-job"><div class="ks-status" id="ks-status" role="status">' + statusHtml() + '</div>' + jobHtml() + '</div>';
    if (S.error) html += '<div class="ks-error" role="alert"><strong>Error in search.</strong> ' + esc(S.error) + '</div>';
    S.warnings.forEach(function (w) { html += '<div class="ks-warn">' + esc(w) + '</div>'; });

    if (r) {
      var nStats = r.mode === 'table' ? r.rows.length : 0;
      html += '<div class="ks-tabs" role="tablist">';
      html += tabBtn('events', 'Events' + (r.mode === 'events' ? ' (' + fmtN(r.rows.length) + ')' : ''));
      html += tabBtn('patterns', 'Patterns');
      html += tabBtn('stats', 'Statistics' + (r.mode === 'table' ? ' (' + fmtN(nStats) + ')' : ''));
      html += tabBtn('viz', 'Visualization');
      html += '</div>';
      html += '<div class="ks-panel">' + (S.tab === 'events' ? eventsTab(r) : S.tab === 'stats' ? statsTab(r) : S.tab === 'viz' ? vizTab(r) : patternsTab()) + '</div>';
    } else if (!S.loading) {
      html += homeHtml();
    }
    return html;
  }
  function tabBtn(k, label) { return '<button role="tab" type="button" class="ks-tab' + (S.tab === k ? ' ks-tab-active' : '') + '" data-tab="' + k + '" aria-selected="' + (S.tab === k) + '">' + esc(label) + '</button>'; }
  function patternsTab() {
    return '<div class="ks-empty"><p><strong>Patterns</strong> groups events that share the same structure so you can spot rare event types.</p><p>Patterns is not used in this course. Use <code>| rare</code>, <code>| top</code> or the field sidebar instead.</p></div>';
  }

  function homeHtml() {
    var all = eventBundles(), n = 0, e = Infinity, l = -Infinity;
    all.forEach(function (b) { n += b.count; e = Math.min(e, b.earliest); l = Math.max(l, b.latest); });
    var h = '<div class="ks-home"><div class="ks-hpanel"><h2>How to Search</h2><p>Type SPL in the search bar and press Enter or click the green search button. Pick the time range first: relative ranges (Last 24 hours, <code>-1d@d</code>) count back from the lab clock, <strong>' + esc(SPL.fmtTime(labNow(), false)) + ' UTC</strong>, the end of the week ' + esc(String(contextWeek())) + ' data.</p><div class="ks-hbtns">' + nu('Documentation', 'ks-btn', 'Documentation &#8599;') + nu('Tutorial', 'ks-btn', 'Tutorial &#8599;') + '</div></div>';
    h += '<div class="ks-hpanel"><h2>What to Search</h2><div class="ks-wts"><div><strong>' + fmtN(n) + ' Events</strong><span>INDEXED</span></div>';
    if (all.length) h += '<div><strong>' + esc(SPL.fmtTime(e, false).slice(0, 10)) + '</strong><span>EARLIEST EVENT</span></div><div><strong>' + esc(SPL.fmtTime(l, false).slice(0, 10)) + '</strong><span>LATEST EVENT</span></div>';
    h += '</div><button type="button" class="ks-btn" id="ks-summary-btn">Data Summary</button></div></div>';
    h += historyHtml();
    return h;
  }

  function timeMenu() {
    var sec = S.timeSec || (S.range.key === 'custom' ? 'advanced' : 'presets');
    var h = '<div class="ks-time-menu" id="ks-time-menu">';
    function head(k, label, nouse) {
      return '<button type="button" class="ks-acc' + (sec === k ? ' open' : '') + '"' + (nouse ? ' data-nu="' + label + '"' : ' data-tsec="' + k + '"') + '><span class="ks-acc-a" aria-hidden="true">' + (sec === k ? '&#9662;' : '&#9656;') + '</span>' + label + '</button>';
    }
    h += head('presets', 'Presets');
    if (sec === 'presets') {
      var ps = presets();
      h += '<div class="ks-acc-body ks-time-cols ks-time-cols5"><div><div class="ks-menu-h">Real-time</div>';
      ['30 second window', '1 minute window', '5 minute window', '30 minute window', '1 hour window', 'All time (real-time)'].forEach(function (x) { h += '<button type="button" class="ks-menu-item" data-nu="Real-time search">' + x + '</button>'; });
      h += '</div><div><div class="ks-menu-h">Relative</div>';
      ps.forEach(function (p) { if (p.group === 'rel1') h += presetBtn(p); });
      h += '</div><div><div class="ks-menu-h">&nbsp;</div>';
      ps.forEach(function (p) { if (p.group === 'rel2') h += presetBtn(p); });
      h += '</div><div><div class="ks-menu-h">Other</div>';
      ps.forEach(function (p) { if (p.group === 'other') h += presetBtn(p); });
      h += '</div><div><div class="ks-menu-h">Lab data</div>';
      ps.forEach(function (p) { if (p.group === 'scenario') h += presetBtn(p); });
      h += '</div></div>';
    }
    h += head('relative', 'Relative');
    if (sec === 'relative') {
      h += '<div class="ks-acc-body"><div class="ks-custom ks-tp-rel"><label>Earliest<span class="ks-tp-row"><input type="number" id="ks-rel-n" min="0" value="1" style="width:70px"><select id="ks-rel-u">' + [['s', 'Seconds Ago'], ['m', 'Minutes Ago'], ['h', 'Hours Ago'], ['d', 'Days Ago'], ['w', 'Weeks Ago'], ['mon', 'Months Ago'], ['y', 'Years Ago']].map(function (u) { return '<option value="' + u[0] + '"' + (u[0] === 'd' ? ' selected' : '') + '>' + u[1] + '</option>'; }).join('') + '</select></span></label>';
      h += '<label class="ks-tp-snap"><span><input type="radio" name="ks-rel-snap" value="" checked> No Snap-to</span><span><input type="radio" name="ks-rel-snap" value="1"> Beginning of unit</span></label><label>Latest<span class="ks-tp-fixed">Now</span></label><button type="button" class="ks-btn ks-btn-primary" id="ks-rel-apply">Apply</button></div></div>';
    }
    h += head('realtime', 'Real-time', true) + head('date', 'Date Range');
    if (sec === 'date') {
      h += '<div class="ks-acc-body"><div class="ks-custom"><label>Range<select id="ks-dr-mode"><option value="between">Between</option><option value="before">Before</option><option value="since">Since</option></select></label><label>Date<input type="date" id="ks-dr-a"></label><label>and<input type="date" id="ks-dr-b"></label><button type="button" class="ks-btn ks-btn-primary" id="ks-dr-apply">Apply</button></div><p class="ks-help">Between includes both days: it runs from 00:00:00 on the first date to 24:00:00 on the second. Before and Since use the first date.</p></div>';
    }
    h += head('datetime', 'Date &amp; Time Range');
    if (sec === 'datetime') {
      h += '<div class="ks-acc-body"><div class="ks-custom"><label>Earliest<span class="ks-tp-row"><input type="date" id="ks-dt-ad"><input type="time" id="ks-dt-at" step="1" value="00:00:00"></span></label><label>Latest<span class="ks-tp-row"><input type="date" id="ks-dt-bd"><input type="time" id="ks-dt-bt" step="1" value="00:00:00"></span></label><button type="button" class="ks-btn ks-btn-primary" id="ks-dt-apply">Apply</button></div></div>';
    }
    h += head('advanced', 'Advanced');
    if (sec === 'advanced') {
      var ce = S.range.key === 'custom' ? S.range.earliest : '', cl = S.range.key === 'custom' ? S.range.latest : '';
      h += '<div class="ks-acc-body"><div class="ks-custom"><label>Earliest<input type="text" id="ks-e" value="' + esc(ce == null ? '' : ce) + '" placeholder="2027-01-25 08:00:00 or -24h"></label><label>Latest<input type="text" id="ks-l" value="' + esc(cl == null ? '' : cl) + '" placeholder="2027-01-25 10:00:00 or now"></label><button type="button" class="ks-btn ks-btn-primary" id="ks-apply">Apply</button></div></div>';
    }
    h += '<p class="ks-clock">Relative ranges count back from the lab clock, ' + esc(SPL.fmtTime(labNow(), false)) + ' UTC, the end of the week ' + esc(String(contextWeek())) + ' data. Times are UTC (the Kestrel Search time zone preference is set to UTC): the Events list shows them as Splunk does, 1/25/27 10:56:36.000 PM, and tables show _time as 2027-01-25 22:56:36. earliest= and latest= in the search override this picker.</p></div>';
    return h;
  }
  function presetBtn(p) {
    return '<button type="button" class="ks-menu-item' + (S.range.key === p.key ? ' active' : '') + '" data-range="' + esc(p.key) + '">' + esc(p.label) + (p.sub ? ' <span class="ks-sub">' + esc(p.sub) + '</span>' : '') + '</button>';
  }
  function saveForm() {
    var spl = (S.result && S.result.q) || S.q, table = S.result && S.result.mode === 'table';
    if (S.saved) {
      return '<div class="ks-modal-bg"><div class="ks-modal" role="dialog" aria-label="Your Report Has Been Created"><div class="ks-modal-h"><h2>Your Report Has Been Created</h2><button type="button" class="ks-x" id="ks-save-x" aria-label="Close">&times;</button></div><div class="ks-modal-b"><p>You may change additional settings for your report.</p><div class="ks-frow"><span class="ks-flabel">Additional Settings</span><span>' + ['Permissions', 'Schedule', 'Acceleration', 'Embed'].map(function (x) { return nu(x, 'ks-link'); }).join(' &middot; ') + '</span></div><p class="ks-help">"' + esc(S.saved) + '" is saved with your progress. Find it later under Reports in the app bar.</p></div><div class="ks-modal-f">' + nu('Add to Dashboard', 'ks-btn') + '<button class="ks-btn" type="button" id="ks-save-view">View</button><button class="ks-btn ks-btn-primary" type="button" id="ks-save-cancel">Continue Editing</button></div></div></div>';
    }
    var h = '<div class="ks-modal-bg"><form class="ks-modal" id="ks-saveform" role="dialog" aria-label="Save As Report"><div class="ks-modal-h"><h2>Save As Report</h2><button type="button" class="ks-x" id="ks-save-x" aria-label="Close">&times;</button></div><div class="ks-modal-b">';
    h += '<div class="ks-frow"><label for="ks-title">Title</label><input type="text" id="ks-title" placeholder="KST - Auth - Password spray from single source" maxlength="120"></div>';
    h += '<div class="ks-frow"><label for="ks-desc">Description</label><textarea id="ks-desc" rows="2" placeholder="optional" maxlength="500"></textarea></div>';
    if (table) h += '<div class="ks-frow"><label for="ks-content">Content</label><select id="ks-content"><option>Statistics Table</option>' + (S.result.chart ? '<option selected>Line Chart</option>' : '<option>Column Chart</option><option>Bar Chart</option>') + '</select></div>';
    h += '<div class="ks-frow"><span class="ks-flabel">Time Range Picker</span><span class="ks-segs"><label><input type="radio" name="ks-trp" value="1" checked> Yes</label> <label><input type="radio" name="ks-trp" value="0"> No</label></span></div>';
    h += '<div class="ks-frow"><span class="ks-flabel">Search</span><code class="ks-spl">' + esc(spl) + '</code></div><p class="ks-help">Time range saved with the report: ' + esc(rangeLabel(S.range)) + '. Saved with your progress, tagged week ' + inferWeek() + '.</p></div><div class="ks-modal-f"><button class="ks-btn" type="button" id="ks-save-cancel">Cancel</button><button class="ks-btn ks-btn-primary" type="submit">Save</button></div></form></div>';
    return h;
  }

  function summaryHtml() {
    var tabs = [['index', 'Indexes'], ['sourcetype', 'Sourcetypes'], ['host', 'Hosts'], ['lookup', 'Lookups']], groups = {}, k = S.summaryTab;
    if (k === 'lookup') {
      catalog().bundles.filter(function (b) { return b.kind === 'lookup'; }).forEach(function (b) { groups[b.lookup] = { n: b.rows, week: b.week, fields: b.fields }; });
    } else {
      eventBundles().forEach(function (b) {
        var keys = k === 'host' ? Object.keys(b.hostCounts || {}) : [b[k]];
        keys.forEach(function (key) {
          var g = groups[key] || (groups[key] = { n: 0, e: Infinity, l: -Infinity, weeks: {} });
          g.n += k === 'host' ? b.hostCounts[key] : b.count;
          g.e = Math.min(g.e, b.earliest); g.l = Math.max(g.l, b.latest); g.weeks[b.week] = 1;
        });
      });
    }
    var names = Object.keys(groups).sort(function (a, b) { return k === 'lookup' ? (a < b ? -1 : 1) : groups[b].n - groups[a].n; });
    var h = '<div class="ks-modal-bg"><div class="ks-modal ks-modal-wide ks-summary" role="dialog" aria-label="Data Summary"><div class="ks-modal-h"><h2>Data Summary</h2><button type="button" class="ks-x" id="ks-summary-x" aria-label="Close">&times;</button></div><div class="ks-modal-b"><div class="ks-subtabs">';
    tabs.forEach(function (t) { h += '<button type="button" class="ks-subtab' + (k === t[0] ? ' active' : '') + '" data-sumtab="' + t[0] + '">' + t[1] + (t[0] === k ? ' (' + names.length + ')' : '') + '</button>'; });
    h += '</div><p class="ks-help">Everything below is already indexed in Kestrel Search. Click a name to search it. Datasets load the first time a search needs them.</p><div class="ks-table-wrap ks-summary-table"><table class="ks-table"><thead><tr><th>' + { index: 'Index', sourcetype: 'Sourcetype', host: 'Host', lookup: 'Lookup' }[k] + '</th><th class="ks-num">' + (k === 'lookup' ? 'Rows' : 'Count') + '</th><th>' + (k === 'lookup' ? 'Fields' : 'Time range (UTC)') + '</th><th>Week</th></tr></thead><tbody>';
    names.forEach(function (n) {
      var g = groups[n], q = k === 'lookup' ? '| inputlookup ' + n : k === 'index' ? 'index=' + n : k + '=' + SPL.quoteValue(n);
      if (k === 'sourcetype' || k === 'host') q = 'index=* ' + q;
      h += '<tr><td><button type="button" class="ks-link" data-run="' + esc(q) + '">' + esc(n) + '</button></td><td class="ks-num">' + fmtN(g.n) + '</td>';
      if (k === 'lookup') h += '<td>' + esc(g.fields.slice(0, 6).join(', ') + (g.fields.length > 6 ? ', ...' : '')) + '</td><td>' + g.week + '</td>';
      else h += '<td class="nowrap">' + esc(SPL.fmtTime(g.e, false)) + ' to ' + esc(SPL.fmtTime(g.l, false)) + '</td><td>' + esc(Object.keys(g.weeks).join(', ')) + '</td>';
      h += '</tr>';
    });
    h += '</tbody></table></div></div></div></div>';
    return h;
  }

  function fieldsFor(r) {
    if (!r.fields) {
      var list = SPL.summarize(r.rows), n = r.rows.length || 1;
      list.forEach(function (f) { f.pct = f.count / n * 100; });
      list.sort(function (a, b) { return a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1; });
      r.fields = list;
    }
    return r.fields;
  }

  function hlTerms() {
    var base = basePart(S.q).base, toks = base.match(/"(?:[^"\\]|\\.)*"|[^\s()]+/g) || [], out = [], skipNext = false;
    var meta = { index: 1, sourcetype: 1, source: 1, host: 1, earliest: 1, latest: 1, eventtype: 1, tag: 1, splunk_server: 1 };
    toks.forEach(function (t) {
      if (skipNext) { skipNext = false; return; }
      if (/^(AND|OR)$/.test(t)) return;
      if (t === 'NOT') { skipNext = true; return; }
      var v = t, m = /^([^="!<>]+)(=|!=|<=|>=|<|>)(.*)$/.exec(t);
      if (m) { if (m[2] !== '=' || meta[m[1].toLowerCase()]) return; v = m[3]; }
      v = v.replace(/^"|"$/g, '').replace(/\\"/g, '"').replace(/^\*+|\*+$/g, '');
      if (v.length < 2 || v.indexOf('*') >= 0) return;
      out.push(v);
    });
    return out;
  }
  function hlRegex() {
    var t = hlTerms();
    if (!t.length) return null;
    return new RegExp('(' + t.sort(function (a, b) { return b.length - a.length; }).map(function (x) { return x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }).join('|') + ')', 'gi');
  }
  function hl(text, re) {
    if (!re) return esc(text);
    return text.split(re).map(function (p, i) { return i % 2 ? '<mark class="ks-hl">' + esc(p) + '</mark>' : esc(p); }).join('');
  }

  function eventsTab(r) {
    if (r.mode !== 'events') return '<div class="ks-empty">This search returns a table, so there are no raw events to show. See the Statistics tab, or remove the transforming command (stats, top, timechart, table) to see events.</div>';
    if (!r.rows.length) return '<div class="ks-empty">No results found. Check the time range picker, the spelling of field names (they are case sensitive), and the index and sourcetype.</div>';
    var h = timelineHtml(r), per = S.perPage, all = r, sub = shownRows(all);
    if (sub !== all.rows) { if (!all.selView || all.selView.key !== all.selKey) all.selView = { rows: sub, q: all.q, key: all.selKey }; r = all.selView; }
    h += '<div class="ks-evbar"><div class="ks-evbar-l"><div class="ks-dd"><button type="button" class="ks-tbtn" data-menu="evview">' + ICON.list + ' ' + { list: 'List', raw: 'Raw', table: 'Table' }[S.evView] + caret() + '</button>';
    if (S.menu === 'evview') h += '<div class="ks-menu">' + [['raw', 'Raw'], ['list', 'List'], ['table', 'Table']].map(function (v) { return '<button type="button" class="ks-mi' + (S.evView === v[0] ? ' ks-mi-on' : '') + '" data-evview="' + v[0] + '">' + v[1] + '</button>'; }).join('') + '</div>';
    h += '</div>' + nu('Format', 'ks-tbtn', ICON.pencil + ' Format') + '<div class="ks-dd"><button type="button" class="ks-tbtn" data-menu="perpage">' + per + ' Per Page' + caret() + '</button>';
    if (S.menu === 'perpage') h += '<div class="ks-menu">' + [10, 20, 50, 100].map(function (n) { return '<button type="button" class="ks-mi' + (per === n ? ' ks-mi-on' : '') + '" data-perpage="' + n + '">' + n + ' Per Page</button>'; }).join('') + '</div>';
    h += '</div></div>' + pager(r.rows.length, per, S.page, 'page') + '</div>';
    h += '<div class="ks-events' + (S.hideFields ? ' ks-nofields' : '') + '">' + (S.hideFields ? '<div class="ks-side-min"><button type="button" class="ks-link" id="ks-showf">&#8250; Show Fields</button></div>' : sidebarHtml(r)) + '<div class="ks-list">';
    var start = S.page * per, rows = r.rows.slice(start, start + per), re = hlRegex();
    if (S.evView === 'table') h += tableView(rows);
    else if (S.evView === 'raw') h += '<div class="ks-rawview">' + rows.map(function (ev) { return '<pre class="ks-raw">' + hl(ev._raw !== undefined ? String(ev._raw) : '', re) + '</pre>'; }).join('') + '</div>';
    else h += listView(rows, start, re);
    h += '<div class="ks-evbar ks-evbar-b">' + pager(r.rows.length, per, S.page, 'page') + '</div></div></div>';
    return h;
  }
  function listView(rows, start, re) {
    var h = '<table class="ks-evtable"><thead><tr><th class="ks-tog">i</th><th class="ks-time-cell">Time</th><th>Event</th></tr></thead><tbody>';
    rows.forEach(function (ev, i) {
      var idx = start + i, open = !!S.expanded[idx], raw = ev._raw !== undefined ? String(ev._raw) : '';
      var isJson = open && prettyRaw(raw) !== raw, pretty = isJson && !S.rawText[idx] ? prettyRaw(raw) : raw;
      var shown = open ? pretty : raw.length > 600 ? raw.slice(0, 600) + ' ...' : raw;
      h += '<tr class="ks-ev' + (open ? ' open' : '') + '"><td class="ks-tog"><button type="button" class="ks-exp" data-exp="' + idx + '" aria-expanded="' + open + '" aria-label="' + (open ? 'Collapse' : 'Expand') + ' event">' + (open ? '&#8964;' : '&#8250;') + '</button></td>';
      h += '<td class="ks-time-cell">' + esc(evTime(ev._time)).replace(' ', '<br>') + '</td><td class="ks-evcell"><pre class="ks-raw">' + hl(shown, re) + '</pre>';
      if (open && isJson) h += '<button type="button" class="ks-link ks-rawtoggle" data-rawtext="' + idx + '">' + (S.rawText[idx] ? 'Show syntax highlighted' : 'Show as raw text') + '</button>';
      if (open) h += expandedFields(ev);
      else h += '<div class="ks-meta">' + S.selFields.filter(function (k) { return ev[k] !== undefined; }).map(function (k) { return '<span>' + k + ' = ' + valBtn(k, SPL.str(ev[k])) + '</span>'; }).join('<i aria-hidden="true">|</i>') + (ev.duration !== undefined && ev.eventcount !== undefined ? '<i aria-hidden="true">|</i><span>duration = ' + esc(SPL.str(ev.duration)) + '</span><i aria-hidden="true">|</i><span>eventcount = ' + esc(SPL.str(ev.eventcount)) + '</span>' : '') + '</div>';
      h += '</td></tr>';
    });
    return h + '</tbody></table>';
  }
  function valBtn(f, v, label) {
    return '<button type="button" class="ks-val" data-f="' + esc(f) + '" data-v="' + esc(v) + '" title="Click for Add to search / Exclude from search">' + esc(label === undefined ? v : label) + '</button>';
  }
  function expandedFields(ev) {
    var sel = S.selFields, keys = Object.keys(ev).filter(function (k) { return k !== '_raw' && k !== '_time'; }).sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; });
    var h = '<div class="ks-evact">' + nu('Event Actions', 'ks-tbtn', 'Event Actions' + caret()) + '</div><table class="ks-fieldtable"><thead><tr><th class="ks-ft-type">Type</th><th>Field</th><th>Value</th><th class="ks-ft-act">Actions</th></tr></thead><tbody>';
    function rows(list, group) {
      if (!list.length) return '';
      var s = '<tr class="ks-ft-group"><td colspan="4">' + group + '</td></tr>';
      list.forEach(function (k) {
        var vals = Array.isArray(ev[k]) ? ev[k] : [ev[k]], numeric = vals.every(function (v) { return SPL.num(v) !== null; });
        s += '<tr><td class="ks-ft-type"><span class="ks-ftype">' + (numeric ? '#' : 'a') + '</span></td><td class="ks-fname">' + esc(k) + '</td><td>' + vals.map(function (v) { return valBtn(k, SPL.str(v)); }).join(' ') + '</td><td class="ks-ft-act"><button type="button" class="ks-tbtn ks-tbtn-plain ks-val" data-f="' + esc(k) + '" data-v="' + esc(SPL.str(vals[0])) + '" aria-label="Actions for ' + esc(k) + '">' + caret() + '</button></td></tr>';
      });
      return s;
    }
    h += rows(keys.filter(function (k) { return sel.indexOf(k) >= 0; }), 'Selected');
    h += rows(keys.filter(function (k) { return sel.indexOf(k) < 0; }), 'Event');
    h += '<tr class="ks-ft-group"><td colspan="4">Time</td></tr><tr><td class="ks-ft-type"><span class="ks-ftype">&#9719;</span></td><td class="ks-fname">_time</td><td>' + esc(SPL.fmtTime(ev._time, true)) + '</td><td></td></tr>';
    return h + '</tbody></table>';
  }
  function tableView(rows) {
    var cols = ['_time', 'host', 'source', 'sourcetype'];
    var h = '<div class="ks-table-wrap"><table class="ks-table ks-evtbl"><thead><tr>' + cols.map(function (c) { return '<th>' + c + '</th>'; }).join('') + '</tr></thead><tbody>';
    rows.forEach(function (ev) {
      h += '<tr>' + cols.map(function (c) { return '<td>' + (c === '_time' ? esc(SPL.fmtTime(ev._time, true)) : ev[c] !== undefined ? valBtn(c, SPL.str(ev[c])) : '') + '</td>'; }).join('') + '</tr>';
    });
    return h + '</tbody></table></div>';
  }
  function prettyRaw(raw) {
    if (/^\s*[{[]/.test(raw) && raw.length < 200000) { try { return JSON.stringify(JSON.parse(raw), null, 2); } catch (e) {} }
    return raw;
  }
  function pager(total, size, page, key) {
    var pages = Math.ceil(total / size);
    if (pages <= 1) return '';
    var h = '<div class="ks-pager"><span class="ks-pages">';
    h += '<button type="button" class="ks-pg ks-pg-nav" data-' + key + '="' + (page - 1) + '"' + (page === 0 ? ' disabled' : '') + '>&#8249; Prev</button>';
    var nums = [], lo = Math.max(0, page - 3), hi = Math.min(pages - 1, page + 3);
    if (lo > 0) nums.push(0);
    if (lo > 1) nums.push(-1);
    for (var i = lo; i <= hi; i++) nums.push(i);
    if (hi < pages - 2) nums.push(-1);
    if (hi < pages - 1) nums.push(pages - 1);
    nums.forEach(function (n) { h += n < 0 ? '<span class="ks-gap">...</span>' : '<button type="button" class="ks-pg' + (n === page ? ' active' : '') + '" data-' + key + '="' + n + '">' + (n + 1) + '</button>'; });
    h += '<button type="button" class="ks-pg ks-pg-nav" data-' + key + '="' + (page + 1) + '"' + (page >= pages - 1 ? ' disabled' : '') + '>Next &#8250;</button></span></div>';
    return h;
  }
  function sidebarHtml(r) {
    var fields = fieldsFor(r), n = r.rows.length;
    var selected = S.selFields.map(function (n) { return fields.filter(function (f) { return f.name === n; })[0]; }).filter(Boolean);
    var others = fields.filter(function (f) { return selected.indexOf(f) < 0; });
    var interesting = others.filter(function (f) { return f.pct >= 20; });
    var shown = S.allFields ? others : interesting;
    var h = '<aside class="ks-side" aria-label="Fields"><div class="ks-side-top"><button type="button" class="ks-link" id="ks-hidef">&#8249; Hide Fields</button><button type="button" class="ks-link" id="ks-allfields">' + ICON.list + ' All Fields</button></div>';
    h += '<div class="ks-side-h">Selected Fields</div>';
    selected.forEach(function (f) { h += fieldRow(f, r); });
    h += '<div class="ks-side-h">' + (S.allFields ? 'All Fields' : 'Interesting Fields') + '</div>';
    shown.forEach(function (f) { h += fieldRow(f, r); });
    if (others.length > interesting.length) h += '<button type="button" class="ks-link ks-allf" id="ks-allf">' + (S.allFields ? 'Show interesting fields only' : (others.length - interesting.length) + ' more field' + (others.length - interesting.length === 1 ? '' : 's')) + '</button>';
    h += nu('Extract New Fields', 'ks-link ks-allf', '+ Extract New Fields');
    h += '<p class="ks-side-note">Interesting fields appear in at least 20% of the ' + fmtN(n) + ' events.</p></aside>';
    return h;
  }
  function fieldRow(f, r) {
    var open = S.openField === f.name;
    var h = '<div class="ks-field' + (open ? ' open' : '') + '"><button type="button" class="ks-fbtn" data-field="' + esc(f.name) + '" aria-expanded="' + open + '"><span class="ks-ftype">' + (f.numeric ? '#' : 'a') + '</span><span class="ks-fname">' + esc(f.name) + '</span><span class="ks-fcount">' + f.distinct + (f.distinctOver ? '+' : '') + '</span></button>';
    if (open) {
      var tv = SPL.topValues(r.rows, f.name, 10), base = basePart(S.q).base.trim(), fn = fname(f.name);
      h += '<div class="ks-fpop" role="dialog" aria-label="' + esc(f.name) + '"><div class="ks-fpop-h"><strong>' + esc(f.name) + '</strong><button type="button" class="ks-x" data-field="' + esc(f.name) + '" aria-label="Close">&times;</button></div>';
      h += '<div class="ks-fpop-sub">' + fmtN(tv.distinct) + (tv.distinct === 1 ? ' Value' : ' Values') + ', ' + (Math.round(f.pct * 100) / 100) + '% of events</div>';
      var isSel = S.selFields.indexOf(f.name) >= 0;
      h += '<div class="ks-fpop-sel"><span>Selected</span><button type="button" class="ks-seg' + (isSel ? ' on' : '') + '" data-selfield="' + esc(f.name) + '" data-sel="1">Yes</button><button type="button" class="ks-seg' + (isSel ? '' : ' on') + '" data-selfield="' + esc(f.name) + '" data-sel="0">No</button></div>';
      h += '<div class="ks-fpop-rep"><div class="ks-menu-h">Reports</div>';
      var links = [];
      if (f.numeric) links.push(['Average over time', base + ' | timechart avg(' + fn + ')'], ['Maximum value over time', base + ' | timechart max(' + fn + ')'], ['Minimum value over time', base + ' | timechart min(' + fn + ')']);
      links.push(['Top values', base + ' | top limit=20 ' + fn], ['Top values by time', base + ' | timechart count by ' + fn + ' limit=10'], ['Rare values', base + ' | rare limit=20 ' + fn]);
      h += '<div class="ks-flinks">' + links.map(function (l) { return '<button type="button" class="ks-link" data-run="' + esc(l[1]) + '">' + l[0] + '</button>'; }).join('') + '</div>';
      h += '<button type="button" class="ks-link" data-run="' + esc(base + ' ' + fn + '=*') + '">Events with this field</button></div>';
      h += '<table class="ks-topvals"><thead><tr><th>Top 10 Values</th><th class="ks-num">Count</th><th class="ks-num">%</th><th></th></tr></thead><tbody>';
      tv.values.forEach(function (v) {
        h += '<tr><td><button type="button" class="ks-val ks-val-add" data-f="' + esc(f.name) + '" data-v="' + esc(v.value) + '" title="Add ' + esc(f.name) + '=' + esc(v.value) + ' to the search">' + esc(v.value.length > 60 ? v.value.slice(0, 60) + '...' : v.value) + '</button></td><td class="ks-num">' + fmtN(v.count) + '</td><td class="ks-num">' + (Math.round(v.pct * 1000) / 1000) + '%</td><td class="ks-pcell"><span class="ks-pbar" style="width:' + Math.max(2, Math.round(v.pct)) + '%"></span></td></tr>';
      });
      h += '</tbody></table></div>';
    }
    return h + '</div>';
  }
  function fname(n) { return /^[\w.@{}:]+$/.test(n) ? n : '"' + n + '"'; }

  function bucketEnd(hd, i) { var b = hd.buckets[i]; return i + 1 < hd.buckets.length ? hd.buckets[i + 1].t : (hd.span.sec ? b.t + hd.span.sec : hd.end); }
  function selRange(r) {
    var hd = r && r.hist;
    if (!S.tlSel || !hd || !hd.buckets[S.tlSel.a] || !hd.buckets[S.tlSel.b]) return null;
    var a = Math.min(S.tlSel.a, S.tlSel.b), b = Math.max(S.tlSel.a, S.tlSel.b);
    return { e: hd.buckets[a].t, l: bucketEnd(hd, b), a: a, b: b };
  }
  function shownRows(r) {
    var sr = selRange(r);
    if (!sr) return r.rows;
    if (!r.selRows || r.selKey !== sr.e + '-' + sr.l) { r.selKey = sr.e + '-' + sr.l; r.selRows = r.rows.filter(function (x) { return x._time >= sr.e && x._time < sr.l; }); }
    return r.selRows;
  }
  function timelineHtml(r) {
    if (!r.hist) r.hist = SPL.histogram(r.rows, r.earliest, r.latest);
    var hd = r.hist, fmt = S.tlFmt;
    if (!hd || !hd.buckets.length) return '';
    var W = 1000, H = fmt.mode === 'full' ? 120 : 64, n = hd.buckets.length, bw = W / n, max = 0, sr = selRange(r);
    hd.buckets.forEach(function (b) { if (b.count > max) max = b.count; });
    function sc(v) { return fmt.log ? Math.log10(v + 1) / Math.log10(max + 1) : v / max; }
    var h = '<div class="ks-timeline"><div class="ks-tl-head"><div class="ks-tl-tools"><div class="ks-dd"><button type="button" class="ks-tbtn ks-tbtn-plain" data-menu="tlfmt">Format Timeline' + caret() + '</button>';
    if (S.menu === 'tlfmt') h += '<div class="ks-menu">' + [['hidden', 'Hidden'], ['compact', 'Compact'], ['full', 'Full']].map(function (m) { return '<button type="button" class="ks-mi' + (fmt.mode === m[0] ? ' ks-mi-on' : '') + '" data-tlmode="' + m[0] + '">' + m[1] + '</button>'; }).join('') + '<div style="border-top:1px solid #d5d9de;margin:4px 0"></div>' + [['0', 'Linear scale'], ['1', 'Log scale']].map(function (m) { return '<button type="button" class="ks-mi' + (String(+fmt.log) === m[0] ? ' ks-mi-on' : '') + '" data-tllog="' + m[0] + '">' + m[1] + '</button>'; }).join('') + '</div>';
    h += '</div><button type="button" class="ks-tbtn ks-tbtn-plain" id="ks-zoomout"' + (S.zoom.length ? '' : ' disabled') + '>&minus; Zoom Out</button><button type="button" class="ks-tbtn ks-tbtn-plain" id="ks-zoomsel"' + (sr ? '' : ' disabled') + '>+ Zoom to Selection</button><button type="button" class="ks-tbtn ks-tbtn-plain" id="ks-desel"' + (sr ? '' : ' disabled') + '>&times; Deselect</button></div><span class="ks-tl-span">' + (sr ? fmtN(shownRows(r).length) + ' events (' + esc(SPL.fmtTime(sr.e, false)) + ' to ' + esc(SPL.fmtTime(sr.l, false)) + ') selected &middot; ' : '') + spanLabel(hd.span) + ' per column</span></div>';
    if (fmt.mode === 'hidden') return h + '</div>';
    h += '<svg viewBox="0 0 ' + W + ' ' + (H + 2) + '" preserveAspectRatio="none" class="ks-tl-svg" style="height:' + (fmt.mode === 'full' ? 130 : 70) + 'px" role="img" aria-label="Event count over time. Click a column to select it, shift-click to extend the selection.">';
    if (sr) h += '<rect x="' + (sr.a * bw).toFixed(2) + '" y="0" width="' + ((sr.b - sr.a + 1) * bw).toFixed(2) + '" height="' + H + '" fill="#cfe3c6"></rect>';
    hd.buckets.forEach(function (b, i) {
      var bh = max ? Math.max(b.count ? 2 : 0, sc(b.count) * H) : 0, x = i * bw, on = sr && i >= sr.a && i <= sr.b;
      h += '<g class="ks-tl-bar" data-i="' + i + '" style="cursor:pointer"><rect x="' + x.toFixed(2) + '" y="0" width="' + bw.toFixed(2) + '" height="' + H + '" fill="transparent"></rect>';
      if (bh) h += '<rect x="' + (x + Math.min(1, bw * 0.1)).toFixed(2) + '" y="' + (H - bh).toFixed(2) + '" width="' + Math.max(0.5, bw - Math.min(2, bw * 0.2)).toFixed(2) + '" height="' + bh.toFixed(2) + '" fill="' + (sr && !on ? '#a9c99c' : TL_COLOR) + '"></rect>';
      h += '<title>' + esc(SPL.fmtTime(b.t, false)) + ': ' + fmtN(b.count) + ' events</title></g>';
    });
    h += '<line x1="0" x2="' + W + '" y1="' + H + '" y2="' + H + '" stroke="#b9c0c8"></line></svg><div class="ks-tl-axis"><span>' + esc(SPL.fmtTime(hd.start, false)) + '</span><span>' + (fmt.log ? 'log scale, ' : '') + 'max ' + fmtN(max) + ' per column</span><span>' + esc(SPL.fmtTime(hd.end, false)) + '</span></div></div>';
    return h;
  }
  function spanLabel(sp) {
    var s = sp.sec;
    if (!s) return sp.mon + ' month';
    return s % 86400 === 0 ? s / 86400 + ' day' + (s > 86400 ? 's' : '') : s % 3600 === 0 ? s / 3600 + ' hour' + (s > 3600 ? 's' : '') : s % 60 === 0 ? s / 60 + ' minute' + (s > 60 ? 's' : '') : s + ' second' + (s > 1 ? 's' : '');
  }

  function cell(col, v) {
    if (v === undefined || v === null) return '';
    if (col === '_time' && typeof v === 'number') return esc(SPL.fmtTime(v, false));
    if (Array.isArray(v)) return v.map(function (x) { return esc(SPL.str(x)); }).join('<br>');
    var s = SPL.str(v);
    return esc(s.length > 2000 ? s.slice(0, 2000) + ' ...' : s);
  }
  function statsTab(r) {
    if (r.mode !== 'table') return '<div class="ks-empty"><p><strong>Your search isn\'t generating any statistic or visualization results.</strong> Here are some possible ways to get results:</p><ul class="ks-examples">' + ['stats count by sourcetype', 'top limit=10 host', 'timechart count'].map(function (x) { var q = basePart(S.q).base.trim() + ' | ' + x; return '<li><button type="button" class="ks-link" data-run="' + esc(q) + '"><code>| ' + esc(x) + '</code></button></li>'; }).join('') + '</ul></div>';
    if (!r.rows.length) return '<div class="ks-empty">No results found.</div>';
    var cols = r.columns, numeric = {}, per = S.statsPer, rows = r.rows, ss = S.statsSort;
    cols.forEach(function (c) { numeric[c] = r.rows.slice(0, 200).every(function (x) { return x[c] === undefined || x[c] === null || (SPL.num(x[c]) !== null && !Array.isArray(x[c])); }) && c !== '_time'; });
    if (ss && cols.indexOf(ss.col) >= 0) {
      rows = rows.slice().sort(function (a, b) {
        var x = a[ss.col], y = b[ss.col], xn = x === undefined || x === null, yn = y === undefined || y === null;
        if (xn || yn) return xn && yn ? 0 : xn ? 1 : -1;
        var nx = SPL.num(x), ny = SPL.num(y), c = nx !== null && ny !== null ? nx - ny : SPL.str(x) < SPL.str(y) ? -1 : SPL.str(x) > SPL.str(y) ? 1 : 0;
        return ss.dir * c;
      });
    }
    var h = '<div class="ks-evbar"><div class="ks-evbar-l"><div class="ks-dd"><button type="button" class="ks-tbtn" data-menu="statper">' + per + ' Per Page' + caret() + '</button>';
    if (S.menu === 'statper') h += '<div class="ks-menu">' + [10, 20, 50, 100].map(function (n) { return '<button type="button" class="ks-mi' + (per === n ? ' ks-mi-on' : '') + '" data-statper="' + n + '">' + n + ' Per Page</button>'; }).join('') + '</div>';
    h += '</div>' + nu('Format', 'ks-tbtn', ICON.pencil + ' Format') + nu('Preview', 'ks-tbtn', 'Preview' + caret()) + '</div>' + pager(rows.length, per, S.statsPage, 'spage') + '</div><div class="ks-table-wrap"><table class="ks-table ks-stats"><thead><tr>';
    cols.forEach(function (c) {
      var on = ss && ss.col === c;
      h += '<th' + (numeric[c] ? ' class="ks-num"' : '') + ' aria-sort="' + (on ? (ss.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="ks-sorth" data-ssort="' + esc(c) + '" title="Sort by ' + esc(c) + '" style="all:unset;cursor:pointer">' + esc(c) + ' <span class="ks-sort" aria-hidden="true">' + (on ? (ss.dir > 0 ? '&#9650;' : '&#9660;') : '&#8693;') + '</span></button></th>';
    });
    h += '</tr></thead><tbody>';
    rows.slice(S.statsPage * per, (S.statsPage + 1) * per).forEach(function (row) {
      h += '<tr>' + cols.map(function (c) { return '<td' + (numeric[c] ? ' class="ks-num"' : '') + '>' + cell(c, row[c]) + '</td>'; }).join('') + '</tr>';
    });
    h += '</tbody></table></div><div class="ks-evbar ks-evbar-b">' + pager(rows.length, per, S.statsPage, 'spage') + '</div>';
    return h;
  }

  function niceMax(v) {
    if (v <= 0) return 1;
    var p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
  }
  function shortNum(n) {
    var a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1) + 'B';
    if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
    if (a >= 1e4) return (n / 1e3).toFixed(0) + 'K';
    return Number.isInteger(n) ? fmtN(n) : String(Math.round(n * 100) / 100);
  }
  function vizTab(r) {
    if (r.mode !== 'table' || !r.rows.length) return '<div class="ks-empty">Visualizations need a table of numbers. Try <code>| timechart count</code> or <code>| stats count by sourcetype</code>.</div>';
    var x = r.chart ? r.chart.x : r.columns[0];
    var series = r.columns.filter(function (c) { return c !== x && r.rows.some(function (row) { return SPL.num(row[c]) !== null; }); });
    if (!series.length) return '<div class="ks-empty">There is no numeric column to chart. The Statistics tab shows the table.</div>';
    var isTime = x === '_time';
    var type = S.chartType || (isTime ? 'line' : 'bar');
    var names = { column: 'Column Chart', bar: 'Bar Chart', line: 'Line Chart' };
    var h = '<div class="ks-evbar"><div class="ks-evbar-l"><div class="ks-dd"><button type="button" class="ks-tbtn" data-menu="chart">' + names[type] + caret() + '</button>';
    if (S.menu === 'chart') h += '<div class="ks-menu"><div class="ks-menu-h">Recommended</div>' + [['line', 'Line Chart'], ['column', 'Column Chart'], ['bar', 'Bar Chart']].map(function (t) { return '<button type="button" class="ks-mi' + (type === t[0] ? ' ks-mi-on' : '') + '" data-chart="' + t[0] + '">' + t[1] + '</button>'; }).join('') + nu('Pie Chart', 'ks-mi') + nu('Single Value', 'ks-mi') + '</div>';
    h += '</div>' + nu('Format', 'ks-tbtn', ICON.pencil + ' Format') + nu('Trellis', 'ks-tbtn') + '</div></div>';
    var rows = r.rows, note = '';
    if (!isTime && rows.length > 40) { rows = rows.slice(0, 40); note = 'Showing the first 40 of ' + fmtN(r.rows.length) + ' rows. Sort or use head to choose which ones.'; }
    if (series.length > COLORS.length) { note += (note ? ' ' : '') + 'Showing the first ' + COLORS.length + ' series. Use limit= to fold the rest into OTHER.'; series = series.slice(0, COLORS.length); }
    var title = series.length === 1 ? series[0] + ' by ' + x : r.q;
    h += '<div class="ks-vizwrap"><div class="ks-chart" aria-label="' + esc(title) + '">' + (type === 'bar' ? barChart(rows, x, series, isTime) : xyChart(rows, x, series, isTime, type)) + '</div>';
    h += '<div class="ks-legend">' + series.map(function (s, i) { return '<span><i style="background:' + COLORS[i] + '"></i>' + esc(s) + '</span>'; }).join('') + '</div></div>';
    if (note) h += '<p class="ks-help">' + esc(note) + '</p>';
    return h;
  }
  function xLabel(v, isTime, spanSec) {
    if (isTime) { var s = SPL.fmtTime(v, false); return spanSec && spanSec >= 86400 ? s.slice(0, 10) : s.slice(5, 16); }
    var t = SPL.str(v);
    return t.length > 18 ? t.slice(0, 17) + '...' : t;
  }
  function xyChart(rows, x, series, isTime, type) {
    var W = 960, H = 320, L = 64, R = 16, T = 12, B = 56, pw = W - L - R, ph = H - T - B, max = 0;
    rows.forEach(function (row) { series.forEach(function (s) { var v = SPL.num(row[s]); if (v !== null && v > max) max = v; }); });
    var top = niceMax(max), n = rows.length, step = pw / Math.max(1, n), spanSec = S.result.chart && S.result.chart.span ? S.result.chart.span.sec : null;
    var h = '<svg viewBox="0 0 ' + W + ' ' + H + '" class="ks-svg" role="img">';
    for (var g = 0; g <= 4; g++) {
      var gy = T + ph - ph * g / 4;
      h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + gy + '" y2="' + gy + '" stroke="#e1e4ea"></line><text x="' + (L - 8) + '" y="' + (gy + 4) + '" text-anchor="end" class="ks-ax">' + esc(shortNum(top * g / 4)) + '</text>';
    }
    var every = Math.max(1, Math.ceil(n / 10));
    rows.forEach(function (row, i) {
      if (i % every) return;
      var cx = L + step * i + step / 2;
      h += '<text x="' + cx + '" y="' + (H - B + 18) + '" text-anchor="middle" class="ks-ax">' + esc(xLabel(row[x], isTime, spanSec)) + '</text>';
    });
    h += '<text x="' + (L + pw / 2) + '" y="' + (H - 8) + '" text-anchor="middle" class="ks-ax ks-ax-title">' + esc(x) + '</text>';
    if (type === 'column') {
      var gw = step * 0.8, bw = Math.max(1, (gw - 2 * (series.length - 1)) / series.length);
      rows.forEach(function (row, i) {
        series.forEach(function (s, k) {
          var v = SPL.num(row[s]);
          if (!v) return;
          var bh = v / top * ph, bx = L + step * i + step * 0.1 + k * (bw + 2);
          h += '<rect x="' + bx.toFixed(2) + '" y="' + (T + ph - bh).toFixed(2) + '" width="' + bw.toFixed(2) + '" height="' + bh.toFixed(2) + '" fill="' + COLORS[k] + '"><title>' + esc(xLabel(row[x], isTime) + ' · ' + s + ': ' + SPL.str(row[s])) + '</title></rect>';
        });
      });
    } else {
      series.forEach(function (s, k) {
        var pts = [];
        rows.forEach(function (row, i) { var v = SPL.num(row[s]); if (v !== null) pts.push([L + step * i + step / 2, T + ph - v / top * ph, row, v]); });
        if (pts.length > 1) h += '<polyline fill="none" stroke="' + COLORS[k] + '" stroke-width="2" stroke-linejoin="round" points="' + pts.map(function (p) { return p[0].toFixed(2) + ',' + p[1].toFixed(2); }).join(' ') + '"></polyline>';
        pts.forEach(function (p) {
          h += '<circle cx="' + p[0].toFixed(2) + '" cy="' + p[1].toFixed(2) + '" r="' + (pts.length > 80 ? 2 : 3.5) + '" fill="' + COLORS[k] + '" stroke="#fff" stroke-width="1.5"><title>' + esc(xLabel(p[2][x], isTime) + ' · ' + s + ': ' + SPL.str(p[2][s])) + '</title></circle>';
        });
      });
    }
    h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + (T + ph) + '" y2="' + (T + ph) + '" stroke="#9aa1ad"></line></svg>';
    return h;
  }
  function barChart(rows, x, series, isTime) {
    var rowH = Math.max(18, 10 + 10 * series.length), W = 960, L = 200, R = 70, T = 8, H = T + rows.length * rowH + 28, pw = W - L - R, max = 0;
    rows.forEach(function (row) { series.forEach(function (s) { var v = SPL.num(row[s]); if (v !== null && v > max) max = v; }); });
    var top = niceMax(max), h = '<svg viewBox="0 0 ' + W + ' ' + H + '" class="ks-svg" role="img">';
    for (var g = 0; g <= 4; g++) {
      var gx = L + pw * g / 4;
      h += '<line x1="' + gx + '" x2="' + gx + '" y1="' + T + '" y2="' + (H - 22) + '" stroke="#e1e4ea"></line><text x="' + gx + '" y="' + (H - 6) + '" text-anchor="middle" class="ks-ax">' + esc(shortNum(top * g / 4)) + '</text>';
    }
    rows.forEach(function (row, i) {
      var y0 = T + i * rowH, bh = Math.max(4, (rowH - 6 - 2 * (series.length - 1)) / series.length);
      h += '<text x="' + (L - 8) + '" y="' + (y0 + rowH / 2 + 4) + '" text-anchor="end" class="ks-ax ks-ax-cat">' + esc(xLabel(row[x], isTime)) + '</text>';
      series.forEach(function (s, k) {
        var v = SPL.num(row[s]);
        if (v === null) return;
        var bw = Math.max(v ? 1 : 0, v / top * pw), by = y0 + 3 + k * (bh + 2);
        h += '<rect x="' + L + '" y="' + by.toFixed(2) + '" width="' + bw.toFixed(2) + '" height="' + bh.toFixed(2) + '" fill="' + COLORS[k] + '"><title>' + esc(SPL.str(row[x]) + ' · ' + s + ': ' + SPL.str(row[s])) + '</title></rect>';
        if (series.length === 1) h += '<text x="' + (L + bw + 6) + '" y="' + (by + bh / 2 + 4) + '" class="ks-ax">' + esc(shortNum(v)) + '</text>';
      });
    });
    h += '<line x1="' + L + '" x2="' + L + '" y1="' + T + '" y2="' + (H - 22) + '" stroke="#9aa1ad"></line></svg>';
    return h;
  }

  function reportsHtml() {
    var list = saved(), owner = (window.SOC && SOC.user && SOC.user.name) || 'you';
    var h = '<div class="ks-titlerow"><div><h1>Reports</h1><p class="ks-help">Reports are saved searches. Click a title to run it in Search. Saved with your progress, so they follow you to another computer.</p></div><div class="ks-actions">';
    if (S.back) h += '<a class="ks-btn ks-back" href="' + esc(S.back) + '">&#8249; ' + esc(backLabel()) + '</a>';
    h += '<button type="button" class="ks-btn ks-btn-primary" data-ksview="search">New Report</button></div></div>';
    h += '<div class="ks-rep-bar"><span class="ks-count">' + list.length + ' Report' + (list.length === 1 ? '' : 's') + '</span><span class="ks-segs">' + '<span class="ks-seg on">All</span>' + nu('Yours', 'ks-seg') + nu('This App\'s', 'ks-seg') + '</span></div>';
    h += '<div class="ks-panel ks-panel-flat"><div class="ks-table-wrap"><table class="ks-table ks-reports"><thead><tr><th>Title</th><th>Actions</th><th>Owner</th><th>App</th><th>Sharing</th><th>Week</th><th>Created</th></tr></thead><tbody>';
    if (!list.length) h += '<tr><td colspan="7" class="ks-empty">No reports yet. Run a search, then choose Save As &#9662; Report.</td></tr>';
    list.slice().reverse().forEach(function (s, ri) {
      var i = list.length - 1 - ri;
      h += '<tr><td><button type="button" class="ks-link ks-rep-title" data-saved-run="' + i + '">' + esc(s.title) + '</button>' + (s.description ? '<span class="ks-help">' + esc(s.description) + '</span>' : '') + '<code class="ks-spl">' + esc(s.spl) + '</code></td><td class="nowrap"><button type="button" class="ks-link" data-saved-run="' + i + '">Open in Search</button> <span class="ks-sep">|</span> <button type="button" class="ks-link" data-saved-del="' + i + '">Delete</button></td><td>' + esc(owner) + '</td><td>search</td><td>Private</td><td>' + esc(String(s.week || '')) + '</td><td class="nowrap">' + esc(UI.fmtDate(s.at)) + '</td></tr>';
    });
    return h + '</tbody></table></div></div>';
  }
  function historyHtml() {
    var h = '<div class="ks-hist-panel"><div class="ks-hist-h"><span class="ks-acc-a" aria-hidden="true">&#9662;</span> Search History</div>';
    if (!S.history.length) h += '<p class="ks-help">Searches you run in this session appear here.</p>';
    else {
      h += '<div class="ks-table-wrap"><table class="ks-table ks-hist"><thead><tr><th>Search</th><th>Actions</th><th>Last Run</th></tr></thead><tbody>';
      S.history.slice(0, 12).forEach(function (x, i) {
        h += '<tr><td><button type="button" class="ks-hist-q" data-hist="' + i + '" title="Run this search"><code>' + esc(x.q) + '</code></button><span class="ks-help">' + esc(rangeLabel(x.range)) + ' · ' + fmtN(x.n) + (x.mode === 'events' ? ' events' : ' results') + '</span></td><td class="nowrap"><button type="button" class="ks-link" data-hist-add="' + i + '">Add to Search</button></td><td class="nowrap">' + esc(UI.fmtDate(x.at)) + '</td></tr>';
      });
      h += '</tbody></table></div>';
    }
    return h + '</div>';
  }

  function autosize(ta) {
    if (!ta) return;
    ta.style.height = 'auto';
    ta.style.height = Math.min(240, ta.scrollHeight + 2) + 'px';
  }

  function closeValMenu() { var m = document.getElementById('ks-vmenu'); if (m) m.remove(); }
  function openValMenu(btn) {
    closeValMenu();
    var f = btn.dataset.f, v = btn.dataset.v, rc = btn.getBoundingClientRect(), m = document.createElement('div');
    m.id = 'ks-vmenu';
    m.className = 'ks-menu ks-vmenu';
    var cnt = '', ncnt = '';
    if (S.result && S.result.mode === 'events') {
      var tv = SPL.topValues(S.result.rows, f, 10), hit = tv.values.filter(function (x) { return x.value === v; })[0];
      if (hit) { cnt = '<span class="ks-help" style="display:block">' + fmtN(hit.count) + ' event' + (hit.count === 1 ? '' : 's') + '</span>'; ncnt = '<span class="ks-help" style="display:block">' + fmtN(S.result.rows.length - hit.count) + ' events</span>'; }
    }
    m.innerHTML = '<div class="ks-menu-note">' + esc(f) + ' = ' + esc(v.length > 60 ? v.slice(0, 60) + '...' : v) + '</div><button type="button" class="ks-mi" data-act="add">Add to search' + cnt + '</button><button type="button" class="ks-mi" data-act="not">Exclude from search' + ncnt + '</button><button type="button" class="ks-mi" data-act="new">New search</button>';
    m.style.left = Math.max(8, Math.min(rc.left, window.innerWidth - 230)) + 'px';
    m.style.top = (rc.bottom + 4) + 'px';
    main.querySelector('.ks').appendChild(m);
    m.querySelectorAll('[data-act]').forEach(function (b) {
      b.onclick = function (e) {
        e.stopPropagation();
        closeValMenu();
        if (b.dataset.act === 'new') { go(f + '=' + SPL.quoteValue(v)); return; }
        addTerm(f, v, b.dataset.act === 'not');
      };
    });
  }

  function bind() {
    var ta = main.querySelector('#ks-q');
    function sync() { if (ta) S.q = ta.value; }
    var form = main.querySelector('#ks-form');
    if (form) {
      form.addEventListener('submit', function (e) { e.preventDefault(); go(ta.value); });
      ta.addEventListener('input', function () { autosize(ta); });
      ta.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); go(ta.value); } });
      main.querySelector('#ks-time-btn').onclick = function () { sync(); S.timeOpen = !S.timeOpen; S.timeSec = null; S.menu = null; render(); };
    }
    main.querySelectorAll('[data-nu]').forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); toast('"' + b.dataset.nu + '" is not used in this course.'); }; });
    main.querySelectorAll('[data-menu]').forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); sync(); S.menu = S.menu === b.dataset.menu ? null : b.dataset.menu; S.timeOpen = false; render(); }; });
    main.querySelectorAll('[data-ksview]').forEach(function (b) { b.onclick = function () { sync(); S.view = b.dataset.ksview; S.menu = null; S.timeOpen = false; render(); }; });
    main.querySelectorAll('[data-tsec]').forEach(function (b) { b.onclick = function () { sync(); S.timeSec = b.dataset.tsec; render(); }; });
    main.querySelectorAll('[data-range]').forEach(function (b) {
      b.onclick = function () {
        var p = presets().filter(function (x) { return x.key === b.dataset.range; })[0];
        S.range = { key: p.key, label: p.label + (p.sub ? ' (' + p.sub + ')' : ''), earliest: p.earliest, latest: p.latest };
        S.timeOpen = false; S.zoom = [];
        if (ta.value.trim()) go(ta.value); else render();
      };
    });
    function applyRange(e, l) {
      var now = labNow();
      try { if (e) SPL.parseTimeModifier(e, now); if (l) SPL.parseTimeModifier(l, now); }
      catch (err) { S.error = err.message; S.timeOpen = false; render(); return; }
      S.range = { key: 'custom', label: '', earliest: e || null, latest: l || null };
      S.timeOpen = false; S.zoom = []; S.tlSel = null;
      if (ta.value.trim()) go(ta.value); else render();
    }
    function val(id) { var el = main.querySelector('#' + id); return el ? el.value.trim() : ''; }
    function nextDay(d) { var t = Date.parse(d + 'T00:00:00Z') + 86400000; return new Date(t).toISOString().slice(0, 10); }
    on('ks-apply', function () { applyRange(val('ks-e'), val('ks-l')); });
    on('ks-rel-apply', function () {
      var n = Math.max(0, Math.floor(Number(val('ks-rel-n')) || 0)), u = val('ks-rel-u'), snap = main.querySelector('input[name="ks-rel-snap"]:checked');
      applyRange('-' + n + u + (snap && snap.value ? '@' + u : ''), 'now');
    });
    on('ks-dr-apply', function () {
      var mode = val('ks-dr-mode'), a = val('ks-dr-a'), b = val('ks-dr-b');
      if (!a || (mode === 'between' && !b)) { toast('Pick the date' + (mode === 'between' ? 's' : '') + ' first.'); return; }
      if (mode === 'before') applyRange('', a + ' 00:00:00');
      else if (mode === 'since') applyRange(a + ' 00:00:00', '');
      else applyRange(a + ' 00:00:00', nextDay(b) + ' 00:00:00');
    });
    on('ks-dt-apply', function () {
      var ad = val('ks-dt-ad'), bd = val('ks-dt-bd'), at = val('ks-dt-at') || '00:00:00', bt = val('ks-dt-bt') || '00:00:00';
      if (!ad && !bd) { toast('Pick an earliest or latest date first.'); return; }
      function hms(t) { return t.length === 5 ? t + ':00' : t; }
      applyRange(ad ? ad + ' ' + hms(at) : '', bd ? bd + ' ' + hms(bt) : '');
    });
    main.querySelectorAll('[data-tab]').forEach(function (b) { b.onclick = function () { sync(); S.tab = b.dataset.tab; S.menu = null; render(); }; });
    main.querySelectorAll('[data-page]').forEach(function (b) { b.onclick = function () { sync(); S.page = Number(b.dataset.page); S.expanded = {}; S.rawText = {}; render(); var l = main.querySelector('.ks-evbar'); if (l) l.scrollIntoView({ block: 'start' }); }; });
    main.querySelectorAll('[data-spage]').forEach(function (b) { b.onclick = function () { sync(); S.statsPage = Number(b.dataset.spage); render(); }; });
    main.querySelectorAll('[data-selfield]').forEach(function (b) {
      b.onclick = function (e) {
        e.stopPropagation();
        sync();
        var f = b.dataset.selfield, list = S.selFields.filter(function (x) { return x !== f; });
        if (b.dataset.sel === '1') list = S.selFields.indexOf(f) >= 0 ? S.selFields.slice() : list.concat([f]);
        S.selFields = list;
        render();
      };
    });
    main.querySelectorAll('[data-statper]').forEach(function (b) { b.onclick = function () { sync(); S.statsPer = Number(b.dataset.statper); S.statsPage = 0; S.menu = null; render(); }; });
    main.querySelectorAll('[data-ssort]').forEach(function (b) {
      b.onclick = function () {
        sync();
        var c = b.dataset.ssort, s = S.statsSort;
        S.statsSort = s && s.col === c ? (s.dir > 0 ? { col: c, dir: -1 } : null) : { col: c, dir: 1 };
        S.statsPage = 0;
        render();
      };
    });
    main.querySelectorAll('[data-exp]').forEach(function (b) { b.onclick = function () { sync(); var i = b.dataset.exp; S.expanded[i] = !S.expanded[i]; render(); }; });
    main.querySelectorAll('[data-rawtext]').forEach(function (b) { b.onclick = function () { sync(); var i = b.dataset.rawtext; S.rawText[i] = !S.rawText[i]; render(); }; });
    main.querySelectorAll('[data-evview]').forEach(function (b) { b.onclick = function () { sync(); S.evView = b.dataset.evview; S.menu = null; render(); }; });
    main.querySelectorAll('[data-perpage]').forEach(function (b) { b.onclick = function () { sync(); S.perPage = Number(b.dataset.perpage); S.page = 0; S.expanded = {}; S.menu = null; render(); }; });
    main.querySelectorAll('[data-field]').forEach(function (b) { b.onclick = function () { sync(); S.openField = S.openField === b.dataset.field ? null : b.dataset.field; render(); }; });
    main.querySelectorAll('.ks-val').forEach(function (b) {
      b.onclick = function (e) {
        e.stopPropagation();
        if (b.classList.contains('ks-val-add')) { addTerm(b.dataset.f, b.dataset.v); return; }
        openValMenu(b);
      };
    });
    main.querySelectorAll('[data-run]').forEach(function (b) { b.onclick = function () { S.summaryOpen = false; go(b.dataset.run); }; });
    main.querySelectorAll('[data-chart]').forEach(function (b) { b.onclick = function () { S.chartType = b.dataset.chart; S.menu = null; render(); }; });
    main.querySelectorAll('[data-sumtab]').forEach(function (b) { b.onclick = function () { sync(); S.summaryTab = b.dataset.sumtab; render(); }; });
    main.querySelectorAll('.ks-tl-bar').forEach(function (g) {
      g.onclick = function (e) {
        sync();
        var i = Number(g.dataset.i);
        if (e.shiftKey && S.tlSel) S.tlSel = { a: S.tlSel.a, b: i };
        else if (S.tlSel && S.tlSel.a === i && S.tlSel.b === i) S.tlSel = null;
        else S.tlSel = { a: i, b: i };
        S.page = 0; S.expanded = {}; S.openField = null;
        render();
      };
    });
    var zo = main.querySelector('#ks-zoomout');
    if (zo) zo.onclick = function () { if (!S.zoom.length) return; S.range = S.zoom.pop(); go(ta.value); };
    on('ks-zoomsel', function () {
      var sr = selRange(S.result);
      if (!sr) return;
      S.zoom.push(S.range);
      S.range = { key: 'custom', label: '', earliest: SPL.fmtTime(sr.e, false), latest: SPL.fmtTime(sr.l, false) };
      go(ta.value);
    });
    on('ks-desel', function () { sync(); S.tlSel = null; S.page = 0; render(); });
    main.querySelectorAll('[data-tlmode]').forEach(function (b) { b.onclick = function () { sync(); S.tlFmt.mode = b.dataset.tlmode; S.menu = null; render(); }; });
    main.querySelectorAll('[data-tllog]').forEach(function (b) { b.onclick = function () { sync(); S.tlFmt.log = b.dataset.tllog === '1'; S.menu = null; render(); }; });
    function on(id, fn) { var el = main.querySelector('#' + id); if (el) el.onclick = fn; }
    on('ks-allf', function () { sync(); S.allFields = !S.allFields; render(); });
    on('ks-allfields', function () { sync(); S.allFields = !S.allFields; render(); });
    on('ks-hidef', function () { sync(); S.hideFields = true; S.openField = null; render(); });
    on('ks-showf', function () { sync(); S.hideFields = false; render(); });
    on('ks-summary-btn', function () { sync(); S.summaryOpen = true; render(); });
    on('ks-summary-x', function () { sync(); S.summaryOpen = false; render(); });
    on('ks-close', function () { S.zoom = []; go(''); try { history.replaceState(null, '', location.pathname + location.search + '#search' + (S.back ? '?back=' + encodeURIComponent(S.back) : '')); } catch (e) {} });
    on('ks-save-report', function () { sync(); S.saving = true; S.saved = null; S.menu = null; render(); });
    on('ks-save-cancel', function () { S.saving = false; S.saved = null; render(); });
    on('ks-save-x', function () { S.saving = false; S.saved = null; render(); });
    var sf = main.querySelector('#ks-saveform');
    if (sf) {
      sf.addEventListener('submit', function (e) {
        e.preventDefault();
        var title = main.querySelector('#ks-title').value.trim(), spl = (S.result && S.result.q) || S.q.trim();
        if (!title || !spl) { main.querySelector('#ks-title').focus(); return; }
        var list = saved().slice(), desc = main.querySelector('#ks-desc').value.trim(), trp = main.querySelector('input[name="ks-trp"]:checked');
        var rep = { title: title, spl: spl, week: inferWeek(), at: new Date().toISOString() };
        if (desc) rep.description = desc;
        if (S.range && S.range.key !== 'all') rep.range = { key: S.range.key, label: S.range.label, earliest: S.range.earliest, latest: S.range.latest };
        if (trp && trp.value === '0') rep.timePicker = false;
        list.push(rep);
        SOC.data.searches = list;
        SOC.save();
        S.saved = title;
        render();
      });
    }
    on('ks-save-view', function () { S.saving = false; S.saved = null; S.view = 'reports'; render(); });
    main.querySelectorAll('[data-saved-run]').forEach(function (b) { b.onclick = function () { var s = saved()[Number(b.dataset.savedRun)]; if (s) { S.week = s.week || S.week; S.range = s.range ? { key: s.range.key, label: s.range.label || '', earliest: s.range.earliest, latest: s.range.latest } : rangeFrom(null, null); S.zoom = []; go(s.spl); } }; });
    main.querySelectorAll('[data-saved-del]').forEach(function (b) {
      b.onclick = function () {
        var i = Number(b.dataset.savedDel), list = saved().slice(), s = list[i];
        if (!s || !confirm('Delete the report "' + s.title + '"?')) return;
        list.splice(i, 1);
        SOC.data.searches = list;
        SOC.save();
        render();
      };
    });
    main.querySelectorAll('[data-hist]').forEach(function (b) { b.onclick = function () { var x = S.history[Number(b.dataset.hist)]; if (x) { S.range = x.range; go(x.q); } }; });
    main.querySelectorAll('[data-hist-add]').forEach(function (b) { b.onclick = function () { var x = S.history[Number(b.dataset.histAdd)]; if (x) { S.range = x.range; S.q = x.q; render(); var t = main.querySelector('#ks-q'); if (t) { t.focus(); t.setSelectionRange(t.value.length, t.value.length); } } }; });
    var root = main.querySelector('.ks');
    root.addEventListener('click', function (e) {
      if (!e.target.closest('#ks-vmenu')) closeValMenu();
      if ((S.menu && !e.target.closest('.ks-dd')) || (S.timeOpen && !e.target.closest('.ks-time'))) { sync(); S.menu = null; S.timeOpen = false; render(); }
    });
    var lst = main.querySelector('.ks-body');
    if (lst) lst.addEventListener('scroll', closeValMenu, { passive: true });
  }

  function params() {
    var h = location.hash || '', i = h.indexOf('?'), out = {};
    if (i < 0) return out;
    h.slice(i + 1).split('&').forEach(function (kv) {
      if (!kv) return;
      var j = kv.indexOf('='), k = j < 0 ? kv : kv.slice(0, j), v = j < 0 ? '' : kv.slice(j + 1);
      try { out[decodeURIComponent(k)] = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { out[k] = v; }
    });
    return out;
  }
  function rangeFrom(e, l) {
    if ((e === null || e === undefined || e === '') && (l === null || l === undefined || l === '')) return { key: 'all', label: 'All time', earliest: null, latest: null };
    return { key: 'custom', label: '', earliest: e || null, latest: l || null };
  }

  function extraStyle() {
    if (document.getElementById('ks-extra-style')) return;
    var st = document.createElement('style');
    st.id = 'ks-extra-style';
    st.textContent = '.ks .ks-time-menu{width:880px}.ks .ks-time-cols5{grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}.ks .ks-tp-row{display:flex;gap:6px;flex-wrap:wrap}.ks .ks-tp-snap span{font-weight:400;color:var(--ks-text)}.ks .ks-tp-fixed{font-weight:400;color:var(--ks-text);padding:6px 0}.ks .ks-custom select,.ks .ks-frow select,.ks .ks-frow textarea{padding:5px 8px;font-size:13px;border:1px solid var(--ks-line);border-radius:3px;font-family:inherit}.ks .ks-sorth:hover{text-decoration:underline}@media (max-width:760px){.ks .ks-time-cols5{grid-template-columns:1fr 1fr}}';
    document.head.appendChild(st);
  }
  window.renderSearch = function (m) {
    main = m;
    extraStyle();
    var set = window.SOC_SEARCH_SET, p = params(), q = null, preload = [];
    window.SOC_SEARCH_SET = null;
    S.view = 'search'; S.menu = null; S.saving = false; S.summaryOpen = false;
    if (set) {
      q = set.query || '';
      preload = set.datasets || [];
      S.week = set.week || null;
      S.back = set.back || null;
      S.range = rangeFrom(set.earliest, set.latest);
      S.zoom = [];
    } else if (p.q !== undefined && (p.q !== S.q || !S.result || p.datasets || p.earliest || p.latest)) {
      q = p.q;
      preload = p.datasets ? p.datasets.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [];
      S.range = rangeFrom(p.earliest, p.latest); S.zoom = [];
      if (p.week) S.week = Number(p.week) || null;
      S.back = p.back || null;
    } else if (p.back) S.back = p.back;
    if (q !== null) {
      S.q = q;
      render();
      if (q) go(q, { preload: preload });
      else if (preload.length) SIEM.load(preload, function () {});
      return;
    }
    render();
  };
})();
