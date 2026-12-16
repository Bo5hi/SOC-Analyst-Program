(function () {
  var T = window.SOC_TOOLS;
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  var C = window.KST_CASES = {};

  var SEV = { 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Critical' };
  var TLP = ['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED'];
  var PAP = ['CLEAR', 'GREEN', 'AMBER', 'RED'];
  var STATUS = ['New', 'In progress', 'Resolved'];
  var RESOLUTION = ['True positive', 'False positive', 'Benign true positive', 'Duplicate', 'Indeterminate', 'Other'];
  var TASK_STATUS = ['Waiting', 'In progress', 'Completed', 'Cancelled'];
  var OTYPES = ['ip', 'domain', 'fqdn', 'url', 'hash', 'mail', 'mail-subject', 'filename', 'hostname', 'user-account', 'user-agent', 'registry', 'other'];
  var TACTICS = ['', 'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact', 'Response action'];
  C.OTYPES = OTYPES;

  C.TEMPLATES = [
    { id: 'phishing', name: 'Phishing', prefix: 'Phishing: ', severity: 2, tlp: 'AMBER', pap: 'AMBER', tags: ['phishing'],
      description: 'Reported by:\nReceived (UTC):\nSender and sending IP:\nSubject:\nLinks and attachments:\nSummary:',
      tasks: [['Triage', 'Review the reported email, headers and authentication results'], ['Triage', 'Extract observables: sender, sending IPs, URLs, attachments'], ['Scope', 'Search the mail trace for every recipient and delivery status'], ['Scope', 'Identify users who clicked and users who submitted credentials (proxy)'], ['Scope', 'Review sign-ins for affected accounts and the attacker IP'], ['Contain', 'Block sender, domains, URLs and sending IPs'], ['Contain', 'Purge delivered copies from all mailboxes'], ['Contain', 'Reset credentials and revoke sessions for affected accounts'], ['Close', 'Notify the reporter and affected users'], ['Close', 'Lessons learned and detection improvements']] },
    { id: 'malware', name: 'Malware', prefix: 'Malware: ', severity: 3, tlp: 'AMBER', pap: 'AMBER', tags: ['malware'],
      description: 'Detection source:\nHost and user:\nFile, path and hash:\nParent process and command line:\nSummary:',
      tasks: [['Triage', 'Confirm the detection and collect the file hash and path'], ['Triage', 'Enrich the hash, domains and IPs'], ['Scope', 'Search EDR for the hash and C2 indicators on other hosts'], ['Scope', 'Review the process tree, persistence and network connections'], ['Contain', 'Isolate affected hosts (servers need approval)'], ['Contain', 'Block hashes and C2 at EDR, proxy and firewall'], ['Eradicate', 'Remove persistence and dropped files, or reimage'], ['Recover', 'Restore the host and confirm it is clean'], ['Close', 'Lessons learned and detection improvements']] },
    { id: 'account', name: 'Account compromise', prefix: 'Account compromise: ', severity: 3, tlp: 'AMBER', pap: 'RED', tags: ['account-compromise', 'identity'],
      description: 'Account:\nFirst suspicious sign-in (UTC):\nAttacker IPs and user agent:\nHow access was gained:\nSummary:',
      tasks: [['Triage', 'Review sign-in logs for the account (IP, location, device, MFA detail)'], ['Triage', 'Confirm with the user through a known channel'], ['Contain', 'Block sign-in and revoke sessions and refresh tokens'], ['Contain', 'Reset the password and remove attacker MFA methods or devices'], ['Contain', 'Remove malicious inbox rules, forwarding and app consents'], ['Scope', 'Search for other accounts signed in from the attacker IP or user agent'], ['Scope', 'Review mailbox, file and admin activity during the compromise window'], ['Close', 'Re-enable the account and have the user re-register MFA'], ['Close', 'Lessons learned and detection improvements']] }
  ];

  function refang(s) {
    return String(s == null ? '' : s).trim().replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.').replace(/\[:\]/g, ':').replace(/\[@\]|\[at\]/gi, '@');
  }
  C.defang = function (type, v) {
    v = String(v == null ? '' : v);
    if (!/^(ip|domain|fqdn|url|mail)$/.test(type)) return v;
    if (type === 'url') {
      var m = /^([a-z][a-z0-9+.-]*):\/\/([^\/?#]*)(.*)$/i.exec(v);
      if (!m) return v;
      return m[1].replace(/^http/i, 'hxxp') + '://' + m[2].replace(/\.(?=[^.]*$)/, '[.]') + m[3];
    }
    return v.replace(/\.(?=[^.]*$)/, '[.]').replace(/@/, '[@]');
  };
  C.normalize = function (type, v) {
    v = refang(v);
    if (/^(domain|fqdn|hash|mail|hostname|user-account)$/.test(type)) v = v.toLowerCase();
    return v;
  };
  C.validate = function (type, v) {
    if (!v) return 'Value is empty.';
    if (/[\r\n]/.test(v)) return 'One value per line.';
    var ip = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    var dom = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
    switch (type) {
      case 'ip': return ip.test(v) || /^(?=.*:)[0-9a-f:]{2,39}$/i.test(v) ? '' : 'Not a valid IP address.';
      case 'domain': case 'fqdn': return dom.test(v) && !ip.test(v) ? '' : 'Not a valid domain name (no scheme or path).';
      case 'url': return /^[a-z][a-z0-9+.-]*:\/\/[^\s/?#]+\S*$/i.test(v) ? '' : 'A URL needs a scheme (https://) and a host.';
      case 'hash': return /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v) ? '' : 'A hash is 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters; this has ' + v.length + '.';
      case 'mail': return /^[^\s@]+@([a-z0-9-]+\.)+[a-z]{2,63}$/i.test(v) ? '' : 'Not a valid email address.';
      case 'hostname': return /^[a-z0-9][a-z0-9.-]{0,252}$/i.test(v) ? '' : 'Not a valid host name.';
      default: return v.length > 2000 ? 'Value is too long.' : '';
    }
  };
  C.key = function (o) { return o.type + '|' + String(o.value).toLowerCase(); };
  C.addObservable = function (cs, obs, at) {
    cs.observables = cs.observables || [];
    var k = C.key(obs), ex = cs.observables.filter(function (o) { return C.key(o) === k; })[0];
    if (ex) {
      ex.ioc = ex.ioc || !!obs.ioc;
      ex.sighted = ex.sighted || !!obs.sighted;
      (obs.tags || []).forEach(function (t) { if (ex.tags.indexOf(t) < 0) ex.tags.push(t); });
      if (obs.desc && String(ex.desc || '').indexOf(obs.desc) < 0) ex.desc = ex.desc ? ex.desc + ' | ' + obs.desc : obs.desc;
      return { added: false, obs: ex };
    }
    var o = { id: 'o' + (cs.observables.length + 1) + '_' + Math.random().toString(36).slice(2, 6), type: obs.type, value: obs.value, ioc: !!obs.ioc, sighted: !!obs.sighted, tags: (obs.tags || []).slice(), desc: obs.desc || '', added: at || '' };
    cs.observables.push(o);
    return { added: true, obs: o };
  };
  C.seenIn = function (cases, cs, o) {
    var k = C.key(o);
    return cases.filter(function (x) { return x.id !== cs.id && (x.observables || []).some(function (y) { return C.key(y) === k; }); }).map(function (x) { return x.id; });
  };
  C.fromTemplate = function (tpl, id, at, extra) {
    var t = C.TEMPLATES.filter(function (x) { return x.id === tpl; })[0];
    var cs = { id: id, title: (extra && extra.title) || (t ? t.prefix : ''), severity: t ? t.severity : 2, tlp: t ? t.tlp : 'AMBER', pap: t ? t.pap : 'AMBER', status: 'New', assignee: '', tags: t ? t.tags.slice() : [], description: t ? t.description : '', created: at, template: t ? t.name : '', tasks: [], observables: [], timeline: [], alerts: [], history: [] };
    if (t) t.tasks.forEach(function (x, i) { cs.tasks.push({ id: 't' + (i + 1), group: x[0], title: x[1], status: 'Waiting', assignee: '', logs: [] }); });
    for (var k in extra || {}) if (k !== 'title') cs[k] = extra[k];
    return cs;
  };
  C.parseUtc = function (s) {
    var m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?\s*(UTC|Z)?$/i.exec(String(s || '').trim());
    if (!m) return null;
    return m[1] + 'T' + m[2] + ':' + m[3] + ':' + (m[4] || '00') + 'Z';
  };
  C.fmt = function (iso) { return iso ? String(iso).replace('T', ' ').replace(/(:\d{2})(\.\d+)?Z$/, '$1') + ' UTC' : ''; };

  if (!T) return;

  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  var SEVL = { 1: 'L', 2: 'M', 3: 'H', 4: 'C' };
  function sevChip(n) { return '<span class="cases-sev cases-sev' + n + '" title="Severity: ' + SEV[n] + '">' + SEVL[n] + '</span>'; }
  function tlpChip(t, kind) { return '<span class="cases-tlp cases-tlp-' + String(t).toLowerCase().replace('+', '-') + '">' + (kind || 'TLP') + ':' + esc(t) + '</span>'; }
  function initials(n) { n = String(n || ''); if (!n) return '?'; var p = n.split(/[\s._-]+/).filter(Boolean); return (p.length > 1 ? p[0][0] + p[1][0] : n.slice(0, 2)).toUpperCase(); }
  function avatar(n) { return n ? '<span class="cases-av" title="' + esc(n) + '">' + esc(initials(n)) + '</span>' : '<span class="cases-av cases-av-none" title="Unassigned">?</span>'; }
  function statusChip(s) { return '<span class="cases-st cases-st-' + String(s).toLowerCase().replace(/\s+/g, '') + '">' + esc(s) + '</span>'; }
  var SVG = {
    alert: '<path d="M8 1.5l6.8 12H1.2z" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 6v3.5M8 11v1" stroke="currentColor" stroke-width="1.5"/>',
    cases: '<rect x="1.5" y="4" width="13" height="9.5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M5.5 4V2.5h5V4M1.5 8h13" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    tasks: '<path d="M2 3.5l1.5 1.5L6 2.5M2 8.5L3.5 10 6 7.5M8 4h6M8 9h6M8 13h6M2.5 13h2" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    obs: '<circle cx="7" cy="7" r="4.6" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.4 10.4l4 4" stroke="currentColor" stroke-width="1.8"/>',
    dash: '<rect x="1.5" y="1.5" width="5.5" height="7" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="1.5" width="5.5" height="4" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="1.5" y="10.5" width="5.5" height="4" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="7.5" width="5.5" height="7" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    search: '<circle cx="6.8" cy="6.8" r="4.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.2 10.2l4 4" stroke="currentColor" stroke-width="1.8"/>',
    plus: '<path d="M8 2.5v11M2.5 8h11" stroke="currentColor" stroke-width="2.2"/>',
    bell: '<path d="M8 1.8a4 4 0 0 0-4 4v3.4L2.6 11.5h10.8L12 9.2V5.8a4 4 0 0 0-4-4zM6.4 13a1.6 1.6 0 0 0 3.2 0" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    trash: '<path d="M2.5 4h11M6 4V2.4h4V4M4 4l.8 10h6.4L12 4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    clock: '<circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 4.5V8l2.5 1.6" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    star: '<path d="M8 1.6l1.9 4 4.4.5-3.3 3 .9 4.4L8 11.3l-3.9 2.2.9-4.4-3.3-3 4.4-.5z" fill="currentColor"/>',
    eye: '<path d="M1 8s2.6-4.6 7-4.6S15 8 15 8s-2.6 4.6-7 4.6S1 8 1 8z" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="8" cy="8" r="2.1" fill="currentColor"/>',
    page: '<path d="M3.5 1.5h6l3 3v10h-9z M9.5 1.5v3h3M5.5 8h5M5.5 10.5h5" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    clip: '<path d="M10.5 4.5l-5 5a1.5 1.5 0 0 0 2 2l5.5-5.5a2.8 2.8 0 0 0-4-4L3.5 7.5a4 4 0 0 0 5.7 5.7l4-4" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    check: '<path d="M2.2 8.6l3.7 3.7 7.9-8.6" fill="none" stroke="currentColor" stroke-width="2.2"/>'
  };
  function ic(n, cls) { return '<svg class="cases-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + SVG[n] + '</svg>'; }

  function render(host, params) {
    host.innerHTML = '<div class="cases-app"><div class="cases-pad cases-muted">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('cases', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('cases', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }
  function startScreen(host, params) {
    T.loadCatalog('cases').then(function (list) {
      var h = '<div class="cases-app"><div class="cases-hdr"><span class="cases-brand cases-brand-top">Kestrel Case Manager</span></div><div class="cases-pad"><h2 class="cases-h">Practice scenarios</h2><p class="cases-muted">Each scenario has its own cases and alert queue. Everything you change is saved per scenario.</p><div class="cases-cat">';
      if (!list.length) h += '<p class="cases-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="cases-catitem" href="' + esc(T.href('cases', { scenario: c.id, back: params.back })) + '"><span class="cases-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="cases-muted small">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario, st = T.state('cases', sid);
    if (!st.cases) {
      st.cases = clone(scn.cases || []);
      st.cases.forEach(function (c) { c.history = c.history || []; c.tasks = c.tasks || []; c.observables = (c.observables || []).map(function (o, i) { return { id: 'o' + (i + 1), type: o.type, value: o.value, ioc: !!o.ioc, sighted: !!o.sighted, tags: o.tags || [], desc: o.desc || '', added: o.added || c.created }; }); c.timeline = c.timeline || []; c.alerts = c.alerts || []; c.tasks.forEach(function (t, i) { t.id = t.id || 't' + (i + 1); t.logs = t.logs || []; t.status = t.status || 'Waiting'; t.assignee = t.assignee || ''; }); });
      st.alerts = {};
      (scn.alerts || []).forEach(function (a) { st.alerts[a.id] = { status: a.status || 'New', caseId: a.caseId || null }; });
      st.clockStart = Date.now();
      st.done = {};
    }
    st.done = st.done || {};
    var ui = { view: 'cases', cid: null, tab: 'general', openTask: null, filter: 'open', q: '', msg: '', alertSel: null, defang: true, otype: '', addObs: false };
    var people = scn.assignees || ['You', 'mchen', 'dwhitfield'];

    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function now() { return new Date(Date.parse(scn.now || '2027-01-11T15:00:00Z') + Math.max(0, Date.now() - (st.clockStart || Date.now()))).toISOString().replace(/\.\d+Z$/, 'Z'); }
    function getCase(id) { return st.cases.filter(function (c) { return c.id === +id; })[0]; }
    function hist(cs, text) { cs.history = cs.history || []; cs.history.push({ at: now(), by: 'You', text: text }); if (cs.history.length > 60) cs.history.shift(); }
    function alertById(id) { return (scn.alerts || []).filter(function (a) { return a.id === id; })[0]; }
    function nextId() { var m = 0; st.cases.forEach(function (c) { if (c.id > m) m = c.id; }); return m + 1; }

    function draw() {
      var newAlerts = (scn.alerts || []).filter(function (a) { return (st.alerts[a.id] || {}).status === 'New'; }).length;
      var h = '<div class="cases-app"><div class="cases-shell"><nav class="cases-nav cases-noprint" aria-label="Main navigation"><div class="cases-brand">Kestrel Case Manager</div>';
      h += '<button type="button" class="cases-create" data-act="nav" data-v="new">' + ic('plus') + '<span>Create case</span></button>';
      [['alerts', 'Alerts', 'alert', newAlerts], ['cases', 'Cases', 'cases', st.cases.filter(function (c) { return c.status !== 'Resolved'; }).length], ['tasks', 'Tasks', 'tasks', 0], ['observables', 'Observables', 'obs', 0], ['dash', 'Dashboards', 'dash', 0]].forEach(function (n) {
        var on = ui.view === n[0] || (n[0] === 'cases' && (ui.view === 'case' || ui.view === 'report'));
        h += '<button type="button" class="cases-navbtn' + (on ? ' cases-on' : '') + '" data-act="' + (n[0] === 'dash' ? 'nyi' : 'nav') + '" data-v="' + n[0] + '" data-what="' + n[1] + '">' + ic(n[2]) + '<span>' + n[1] + '</span>' + (n[3] ? '<span class="cases-navcnt' + (n[0] === 'alerts' ? ' cases-navcnt-hot' : '') + '">' + n[3] + (n[0] === 'alerts' ? ' new' : '') + '</span>' : '') + '</button>';
      });
      h += '</nav><div class="cases-mainwrap"><div class="cases-hdr cases-noprint"><span class="cases-org">Kestrel SOC</span><span class="cases-scn">' + esc(scn.title || sid) + ' · <a href="' + esc(T.href('cases', { back: params.back })) + '">Change scenario</a></span><span class="cases-grow"></span><span class="cases-clock" title="Scenario time">' + ic('clock') + ' ' + esc(C.fmt(now()).slice(0, 16)) + ' UTC</span><button type="button" class="cases-hbtn" data-act="nyi" data-what="Search" title="Search">' + ic('search') + '</button><button type="button" class="cases-hbtn" data-act="nyi" data-what="Notifications" title="Notifications">' + ic('bell') + '</button>' + avatar('You') + '</div><div class="cases-body">';
      if (ui.msg) h += '<div class="cases-msg cases-noprint" role="status">' + esc(ui.msg) + '</div>';
      ui.msg = '';
      if (ui.view === 'cases') h += viewCases();
      else if (ui.view === 'case') h += viewCase();
      else if (ui.view === 'alerts') h += viewAlerts();
      else if (ui.view === 'new') h += viewNew(null);
      else if (ui.view === 'report') h += viewReport();
      else if (ui.view === 'tasks') h += viewAllTasks();
      else if (ui.view === 'observables') h += viewAllObs();
      h += '</div></div></div></div>';
      host.innerHTML = h;
    }
    var toastT;
    function toast(msg) {
      var t = host.querySelector('.cases-toast');
      if (!t) { t = document.createElement('div'); t.className = 'cases-toast'; t.setAttribute('role', 'status'); host.appendChild(t); }
      t.textContent = msg; t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 2800);
    }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var done = scn.guide.filter(function (g) { return g.check && st.done[g.check]; }).length;
      return '<details class="cases-guide cases-noprint"' + (done < scn.guide.length ? ' open' : '') + '><summary><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="cases-muted small">' + done + ' of ' + scn.guide.length + ' done</span></summary>' + (scn.intro ? '<p class="small">' + esc(scn.intro) + '</p>' : '') + '<ol>' + scn.guide.map(function (g) { return '<li class="' + (g.check && st.done[g.check] ? 'cases-gdone' : '') + '">' + esc(g.text) + '</li>'; }).join('') + '</ol></details>';
    }

    function viewCases() {
      var list = st.cases.slice().sort(function (a, b) { return b.id - a.id; });
      if (ui.filter === 'open') list = list.filter(function (c) { return c.status !== 'Resolved'; });
      if (ui.filter === 'closed') list = list.filter(function (c) { return c.status === 'Resolved'; });
      var q = ui.q.toLowerCase();
      if (q) list = list.filter(function (c) { return (c.title + ' ' + c.tags.join(' ') + ' #' + c.id + ' ' + c.assignee + ' ' + c.observables.map(function (o) { return o.value; }).join(' ')).toLowerCase().indexOf(q) >= 0; });
      var h = guideBox() + '<div class="cases-pghead"><h2 class="cases-h">Cases <span class="cases-count">' + list.length + '</span></h2><span class="cases-grow"></span><label class="cases-inline small">Quick filters <select data-inp="filter"><option value="open"' + (ui.filter === 'open' ? ' selected' : '') + '>Open cases</option><option value="closed"' + (ui.filter === 'closed' ? ' selected' : '') + '>Resolved cases</option><option value="all"' + (ui.filter === 'all' ? ' selected' : '') + '>All cases</option></select></label><input type="text" class="cases-filter" data-inp="q" value="' + esc(ui.q) + '" placeholder="Search title, tag, observable" aria-label="Search cases"><button class="cases-btn" data-act="nyi" data-what="Filters">Filters</button><button class="cases-btn cases-primary" data-act="nav" data-v="new">' + ic('plus') + ' Create case</button></div>';
      h += '<div class="cases-list">';
      h += '<div class="cases-lrow cases-lhead"><span>Status</span><span>Sev.</span><span>Title</span><span>TLP / PAP</span><span>Tasks</span><span>Observables</span><span>Assignee</span><span>Dates</span></div>';
      if (!list.length) h += '<div class="cases-empty">No cases match.</div>';
      list.forEach(function (c) {
        var done = c.tasks.filter(function (t) { return t.status === 'Completed' || t.status === 'Cancelled'; }).length;
        var pct = c.tasks.length ? Math.round(100 * done / c.tasks.length) : 0;
        h += '<div class="cases-lrow cases-click cases-lst-' + c.status.toLowerCase().replace(/\s+/g, '') + '" data-act="open" data-id="' + c.id + '"><span>' + statusChip(c.status) + (c.resolution ? '<div class="cases-muted small">' + esc(c.resolution.status) + '</div>' : '') + '</span><span>' + sevChip(c.severity) + '</span>';
        h += '<span class="cases-ltitle"><a href="#" data-act="open" data-id="' + c.id + '"><span class="cases-num">#' + c.id + '</span> ' + esc(c.title) + '</a><span class="cases-tags">' + c.tags.map(function (t) { return '<span class="cases-tag">' + esc(t) + '</span>'; }).join('') + '</span></span>';
        h += '<span class="cases-pills">' + tlpChip(c.tlp) + tlpChip(c.pap, 'PAP') + '</span><span><span class="cases-prog"><i style="width:' + pct + '%"></i></span><span class="small">' + done + '/' + c.tasks.length + '</span></span><span>' + c.observables.length + '</span><span class="cases-who">' + avatar(c.assignee) + '<span class="small">' + esc(c.assignee || 'Unassigned') + '</span></span><span class="small cases-nowrap">C. ' + esc(C.fmt(c.created).slice(0, 16)) + '</span></div>';
      });
      return h + '</div>';
    }

    function caseFields(c) {
      var h = '<label class="cases-fl cases-wide"><span>Title</span><input type="text" name="title" value="' + esc(c.title) + '"></label>';
      h += '<label class="cases-fl"><span>Severity</span><select name="severity">' + [1, 2, 3, 4].map(function (n) { return '<option value="' + n + '"' + (+c.severity === n ? ' selected' : '') + '>' + SEV[n] + '</option>'; }).join('') + '</select></label>';
      h += '<label class="cases-fl"><span>TLP (who may see it)</span><select name="tlp">' + TLP.map(function (t) { return '<option' + (t === c.tlp ? ' selected' : '') + '>' + t + '</option>'; }).join('') + '</select></label>';
      h += '<label class="cases-fl"><span>PAP (what may be done with it)</span><select name="pap">' + PAP.map(function (t) { return '<option' + (t === c.pap ? ' selected' : '') + '>' + t + '</option>'; }).join('') + '</select></label>';
      h += '<label class="cases-fl"><span>Assignee</span><select name="assignee"><option value="">Unassigned</option>' + people.map(function (p) { return '<option' + (p === c.assignee ? ' selected' : '') + '>' + esc(p) + '</option>'; }).join('') + '</select></label>';
      h += '<label class="cases-fl cases-wide"><span>Tags (comma separated)</span><input type="text" name="tags" value="' + esc(c.tags.join(', ')) + '"></label>';
      h += '<label class="cases-fl cases-wide"><span>Description</span><textarea name="description" rows="7">' + esc(c.description) + '</textarea></label>';
      return h;
    }
    function viewNew(alert) {
      var tpl = ui.tpl || (alert ? 'phishing' : '');
      var base = C.fromTemplate(tpl, 0, '', {});
      if (alert) { base.title = (base.title || '') + alert.title.replace(/^User-reported phishing:\s*/i, ''); base.description = alert.description || base.description; base.severity = alert.severity || base.severity; }
      var h = '<div class="cases-card cases-formcard"><div class="cases-cardh">' + (alert ? 'Create case from alert ' + esc(alert.id) : 'Create case') + '</div><div class="cases-cardb">';
      h += '<form class="cases-form" data-form="new-case"' + (alert ? ' data-alert="' + esc(alert.id) + '"' : '') + '><label class="cases-fl cases-wide"><span>Case template</span><select name="template" data-inp="tpl"><option value="">Empty case</option>' + C.TEMPLATES.map(function (t) { return '<option value="' + t.id + '"' + (t.id === tpl ? ' selected' : '') + '>' + esc(t.name) + ' (' + t.tasks.length + ' tasks)</option>'; }).join('') + '</select></label>';
      h += caseFields(base);
      if (tpl) h += '<p class="cases-muted small cases-wide">The ' + esc(base.template) + ' template adds these tasks: ' + base.tasks.map(function (t) { return esc(t.group + ': ' + t.title); }).join('; ') + '.</p>';
      h += '<div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Create case</button><button class="cases-btn" type="button" data-act="nav" data-v="' + (alert ? 'alerts' : 'cases') + '">Cancel</button><span class="cases-err" data-err></span></div></form></div></div>';
      return h;
    }

    function viewCase() {
      var c = getCase(ui.cid);
      if (!c) { ui.view = 'cases'; return viewCases(); }
      var h = guideBox();
      h += '<div class="cases-head"><div class="cases-headmain"><div class="cases-headtop">' + sevChip(c.severity) + '<span class="cases-num cases-num-lg">#' + c.id + '</span><h2 class="cases-h cases-title">' + esc(c.title) + '</h2></div>';
      h += '<div class="cases-chips">' + statusChip(c.status) + (c.resolution ? '<span class="cases-muted small">' + esc(c.resolution.status) + '</span>' : '') + tlpChip(c.tlp) + tlpChip(c.pap, 'PAP') + '<span class="cases-who">' + avatar(c.assignee) + '<span class="small">' + esc(c.assignee || 'Unassigned') + '</span></span><span class="cases-muted small">Created ' + esc(C.fmt(c.created)) + (c.template ? ' · template ' + esc(c.template) : '') + '</span></div>';
      if (c.tags.length) h += '<div class="cases-tags">' + c.tags.map(function (t) { return '<span class="cases-tag">' + esc(t) + '</span>'; }).join('') + '</div>';
      h += '</div><div class="cases-headbtns cases-noprint">' + (c.assignee !== 'You' ? '<button class="cases-btn" data-act="take">Assign to me</button>' : '') + (c.status === 'New' ? '<button class="cases-btn" data-act="start">Start (In progress)</button>' : '') + '<button class="cases-btn" data-act="report">Report view</button><button class="cases-btn ' + (c.status === 'Resolved' ? '' : 'cases-closebtn') + '" data-act="tab" data-t="close">' + (c.status === 'Resolved' ? 'Resolution' : 'Close case') + '</button></div></div>';
      var ttps = ttpList(c);
      var tabs = [['general', 'General', 0], ['tasks', 'Tasks', c.tasks.filter(function (t) { return t.status === 'Completed'; }).length + '/' + c.tasks.length], ['observables', 'Observables', c.observables.length], ['ttps', 'TTPs', ttps.length], ['attachments', 'Attachments', 0], ['timeline', 'Timeline', c.timeline.length], ['pages', 'Pages', 1], ['alerts', 'Alerts', c.alerts.length]];
      h += '<div class="cases-tabs cases-noprint">' + tabs.map(function (t) { return '<button class="cases-tab' + (ui.tab === t[0] ? ' cases-on' : '') + '" data-act="tab" data-t="' + t[0] + '">' + t[1] + (t[2] ? ' <span class="cases-tabcnt">' + t[2] + '</span>' : '') + '</button>'; }).join('') + '</div>';
      if (ui.tab === 'general') h += tabGeneral(c);
      else if (ui.tab === 'tasks') h += tabTasks(c);
      else if (ui.tab === 'observables') h += tabObs(c);
      else if (ui.tab === 'ttps') h += tabTtps(c, ttps);
      else if (ui.tab === 'attachments') h += '<div class="cases-empty">' + ic('clip') + ' No attachments. <button class="cases-btn" data-act="nyi" data-what="Add attachment">Add attachment</button></div>';
      else if (ui.tab === 'timeline') h += tabTimeline(c);
      else if (ui.tab === 'pages') h += '<div class="cases-card"><div class="cases-cardh">Pages</div><div class="cases-cardb"><div class="cases-pagerow">' + ic('page') + '<span class="cases-grow"><strong>Case report</strong><div class="cases-muted small">Generated from the description, timeline, observables, tasks and resolution of this case.</div></span><button class="cases-btn cases-primary" data-act="report">Report view</button></div><div class="cases-pagerow">' + ic('page') + '<span class="cases-grow cases-muted">New page</span><button class="cases-btn" data-act="nyi" data-what="Add page">Add page</button></div></div></div>';
      else if (ui.tab === 'alerts') h += tabAlerts(c);
      else if (c.status === 'Resolved' && c.resolution) h += tabClose(c);
      else h += tabGeneral(c) + '<div class="cases-modalbg"><div class="cases-modal" role="dialog" aria-modal="true" aria-label="Close case">' + tabClose(c) + '</div></div>';
      return h;
    }
    function tabGeneral(c) {
      var h = '<div class="cases-gengrid"><div class="cases-card"><div class="cases-cardh">Details</div><div class="cases-cardb"><form class="cases-form" data-form="edit-case">' + caseFields(c) + '<label class="cases-fl"><span>Status</span><select name="status">' + STATUS.slice(0, 2).map(function (s) { return '<option' + (s === c.status ? ' selected' : '') + '>' + s + '</option>'; }).join('') + (c.status === 'Resolved' ? '<option selected>Resolved</option>' : '') + '</select></label>';
      h += '<div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Save</button><span class="cases-err" data-err></span></div></form></div></div>';
      h += '<div class="cases-card"><div class="cases-cardh">Activity</div><div class="cases-cardb">';
      h += (c.history || []).length ? '<ul class="cases-hist">' + c.history.slice().reverse().map(function (x) { return '<li>' + avatar(x.by) + '<div><div class="cases-muted small">' + esc(x.by) + ' · ' + esc(C.fmt(x.at)) + '</div>' + esc(x.text) + '</div></li>'; }).join('') + '</ul>' : '<p class="cases-muted small">No changes yet.</p>';
      return h + '</div></div></div>';
    }
    function tabTasks(c) {
      var groups = [], byG = {};
      c.tasks.forEach(function (t) { if (!byG[t.group]) { byG[t.group] = []; groups.push(t.group); } byG[t.group].push(t); });
      var h = '<div class="cases-tbar"><span class="cases-muted small">' + c.tasks.length + ' task(s), grouped. Click a task to read and add logs.</span><span class="cases-grow"></span><a href="#addtask" class="cases-btn" data-act="focus-add">' + ic('plus') + ' Add task</a></div>';
      if (!c.tasks.length) h += '<div class="cases-empty">No tasks yet. Add one below, or create the case from a template.</div>';
      groups.forEach(function (g) {
        h += '<div class="cases-tgroup"><div class="cases-tgh">' + esc(g || 'Tasks') + '</div>';
        byG[g].forEach(function (t) {
          var open = ui.openTask === t.id, sk = t.status.toLowerCase().replace(' ', '');
          h += '<div class="cases-task cases-ts-' + sk + (open ? ' cases-task-open' : '') + '"><div class="cases-taskrow"><span class="cases-tsdot" title="' + esc(t.status) + '">' + (t.status === 'Completed' ? ic('check') : '') + '</span><button class="cases-linkbtn cases-grow" data-act="task" data-id="' + t.id + '">' + esc(t.title) + ' <span class="cases-muted small">(' + t.logs.length + ' log' + (t.logs.length === 1 ? '' : 's') + ')</span></button>';
          h += '<select data-task="' + t.id + '" data-k="status" aria-label="Task status">' + TASK_STATUS.map(function (s) { return '<option' + (s === t.status ? ' selected' : '') + '>' + s + '</option>'; }).join('') + '</select>';
          h += '<select data-task="' + t.id + '" data-k="assignee" aria-label="Task assignee"><option value="">Unassigned</option>' + people.map(function (p) { return '<option' + (p === t.assignee ? ' selected' : '') + '>' + esc(p) + '</option>'; }).join('') + '</select></div>';
          if (open) {
            h += '<div class="cases-taskbody">' + (t.description ? '<p class="small">' + esc(t.description) + '</p>' : '') + '<div class="cases-tlh">Task logs</div>';
            h += t.logs.length ? '<ul class="cases-logs">' + t.logs.map(function (l) { return '<li>' + avatar(l.by || 'You') + '<div class="cases-grow"><div class="cases-muted small">' + esc(l.by || 'You') + ' · ' + esc(C.fmt(l.at)) + '</div><div class="cases-logtext">' + esc(l.text) + '</div></div></li>'; }).join('') + '</ul>' : '<p class="cases-muted small">No logs yet. Record what you did and what you found, with times in UTC.</p>';
            h += '<form class="cases-form" data-form="task-log" data-id="' + t.id + '"><textarea name="text" rows="3" placeholder="What did you check, what did you find, what is next?"></textarea><div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Add log</button><label class="cases-check"><input type="checkbox" name="complete"> Mark task completed</label><span class="cases-err" data-err></span></div></form></div>';
          }
          h += '</div>';
        });
        h += '</div>';
      });
      h += '<div class="cases-card" id="addtask"><div class="cases-cardh">Add task</div><div class="cases-cardb"><form class="cases-form cases-row" data-form="add-task"><input type="text" name="group" placeholder="Group (Triage, Scope, Contain...)" class="cases-small"><input type="text" name="title" placeholder="Task title" class="cases-grow"><button class="cases-btn" type="submit">Add</button><span class="cases-err" data-err></span></form></div></div>';
      return h;
    }
    function tabObs(c) {
      var list = c.observables.filter(function (o) { return !ui.otype || o.type === ui.otype; });
      var h = '<div class="cases-tbar"><select data-inp="otype" aria-label="Observable type"><option value="">All types</option>' + OTYPES.filter(function (t) { return c.observables.some(function (o) { return o.type === t; }); }).map(function (t) { return '<option' + (t === ui.otype ? ' selected' : '') + '>' + t + '</option>'; }).join('') + '</select><label class="cases-check"><input type="checkbox" data-act="defang"' + (ui.defang ? ' checked' : '') + '> Show defanged</label><span class="cases-grow"></span><button class="cases-btn cases-primary" data-act="toggle-addobs">' + ic('plus') + ' Add observables</button></div>';
      if (ui.addObs) {
        h += '<div class="cases-card"><div class="cases-cardh">Add observables</div><div class="cases-cardb"><form class="cases-form" data-form="add-obs"><label class="cases-fl"><span>Type</span><select name="type">' + OTYPES.map(function (t) { return '<option>' + t + '</option>'; }).join('') + '</select></label><label class="cases-check cases-flag"><input type="checkbox" name="ioc"> IOC</label><label class="cases-check cases-flag"><input type="checkbox" name="sighted"> Sighted</label>';
        h += '<label class="cases-fl cases-wide"><span>Values, one per line (defanged values are refanged)</span><textarea name="values" rows="3" class="cases-mono"></textarea></label><label class="cases-fl"><span>Tags (comma separated)</span><input type="text" name="tags"></label><label class="cases-fl cases-wide"><span>Description</span><input type="text" name="desc"></label>';
        h += '<div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Add</button><button class="cases-btn" type="button" data-act="toggle-addobs">Close</button><span class="cases-err" data-err></span></div></form></div></div>';
      }
      h += '<div class="cases-scroll"><table class="cases-table"><thead><tr><th>Type</th><th>Value</th><th>Flags</th><th>Tags</th><th>Description</th><th>Seen in other cases</th><th>Date added</th><th></th></tr></thead><tbody>';
      if (!list.length) h += '<tr><td colspan="8" class="cases-muted">No observables yet.</td></tr>';
      list.forEach(function (o) {
        var seen = C.seenIn(st.cases, c, o);
        h += '<tr><td><span class="cases-otype">' + esc(o.type) + '</span></td><td class="cases-val">' + esc(ui.defang ? C.defang(o.type, o.value) : o.value) + '</td>';
        h += '<td class="cases-flags"><label class="cases-fpill cases-fp-ioc' + (o.ioc ? ' cases-fp-on' : '') + '" title="IOC">' + ic('star') + '<input type="checkbox" data-obs="' + o.id + '" data-k="ioc"' + (o.ioc ? ' checked' : '') + ' aria-label="IOC"> IOC</label><label class="cases-fpill cases-fp-sig' + (o.sighted ? ' cases-fp-on' : '') + '" title="Sighted">' + ic('eye') + '<input type="checkbox" data-obs="' + o.id + '" data-k="sighted"' + (o.sighted ? ' checked' : '') + ' aria-label="Sighted"> Sighted</label></td>';
        h += '<td>' + o.tags.map(function (t) { return '<span class="cases-tag">' + esc(t) + '</span>'; }).join(' ') + '</td><td class="small cases-desc">' + esc(o.desc) + '</td>';
        h += '<td>' + (seen.length ? seen.map(function (id) { var x = getCase(id); return '<button class="cases-corr" data-act="open" data-id="' + id + '" title="' + esc(x ? x.title : '') + '">#' + id + '</button>'; }).join(' ') : '<span class="cases-muted small">none</span>') + '</td><td class="small cases-nowrap">' + esc(C.fmt(o.added).slice(0, 16)) + '</td><td><button class="cases-x" data-act="del-obs" data-id="' + o.id + '" title="Delete observable">' + ic('trash') + '</button></td></tr>';
      });
      h += '</tbody></table></div><p class="cases-muted small">IOC: the value is malicious and can be used for detection or blocking. Sighted: the value was actually seen in Kestrel\'s environment, not only reported. Adding a value that is already in the case merges it (no duplicates).</p>';
      return h;
    }
    function ttpList(c) { return c.timeline.filter(function (e) { return e.technique || (e.tactic && e.tactic !== 'Response action'); }).slice().sort(function (a, b) { return a.at < b.at ? -1 : 1; }); }
    function tabTtps(c, list) {
      var h = '<div class="cases-tbar"><span class="cases-muted small">Tactics and techniques recorded on this case\'s timeline entries. Add a timeline event with an ATT&amp;CK tactic or technique to add a TTP.</span><span class="cases-grow"></span><button class="cases-btn" data-act="tab" data-t="timeline">Open Timeline</button></div>';
      h += '<div class="cases-scroll"><table class="cases-table"><thead><tr><th>Occur date (UTC)</th><th>Tactic</th><th>Technique</th><th>Description</th></tr></thead><tbody>';
      if (!list.length) h += '<tr><td colspan="4" class="cases-muted">No TTPs yet.</td></tr>';
      list.forEach(function (e) { h += '<tr><td class="cases-nowrap cases-mono">' + esc(C.fmt(e.at)) + '</td><td>' + esc(e.tactic || '') + '</td><td class="cases-mono">' + esc(e.technique || '') + '</td><td>' + esc(e.title) + '</td></tr>'; });
      return h + '</tbody></table></div>';
    }
    function tabTimeline(c) {
      var list = c.timeline.slice().sort(function (a, b) { return a.at < b.at ? -1 : a.at > b.at ? 1 : 0; });
      var h = '<div class="cases-tl">';
      if (!list.length) h += '<div class="cases-empty">No timeline entries yet.</div>';
      list.forEach(function (e) {
        h += '<div class="cases-tle"><div class="cases-tltime cases-mono">' + esc(C.fmt(e.at)) + '</div><div class="cases-tldot"></div><div class="cases-tlcard"><div class="cases-tltitle">' + esc(e.title) + '</div><div class="cases-tlmeta">' + (e.source ? '<span class="cases-muted small">' + esc(e.source) + '</span>' : '') + (e.tactic ? '<span class="cases-tac">' + esc(e.tactic) + '</span>' : '') + (e.technique ? '<span class="cases-tech">' + esc(e.technique) + '</span>' : '') + '<span class="cases-grow"></span><button class="cases-x" data-act="del-tl" data-id="' + esc(e.id) + '" title="Delete">' + ic('trash') + '</button></div></div></div>';
      });
      h += '</div><div class="cases-card"><div class="cases-cardh">Add timeline event</div><div class="cases-cardb"><form class="cases-form" data-form="add-tl"><label class="cases-fl"><span>Time (UTC) YYYY-MM-DD HH:MM[:SS]</span><input type="text" name="at" value="' + esc(C.fmt(now()).slice(0, 19)) + '"></label><label class="cases-fl cases-wide"><span>What happened</span><input type="text" name="title"></label><label class="cases-fl"><span>Source</span><input type="text" name="source" placeholder="mail trace, proxy, sign-in log..."></label><label class="cases-fl"><span>ATT&amp;CK tactic</span><select name="tactic">' + TACTICS.map(function (t) { return '<option value="' + esc(t) + '">' + (t || 'None') + '</option>'; }).join('') + '</select></label><label class="cases-fl"><span>Technique ID (optional)</span><input type="text" name="technique" placeholder="T1566.002"></label>';
      h += '<div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Add event</button><span class="cases-err" data-err></span></div></form></div></div>';
      return h;
    }
    function tabAlerts(c) {
      var h = '';
      if (!c.alerts.length) h += '<div class="cases-empty">No alerts linked yet. Use the Alerts page to merge related alerts into this case.</div>';
      c.alerts.forEach(function (id) { var a = alertById(id); if (a) h += alertCard(a); });
      return h + '<p><button class="cases-btn" data-act="nav" data-v="alerts">Open the alert queue</button></p>';
    }
    function tabClose(c) {
      if (c.status === 'Resolved' && c.resolution) {
        var r = c.resolution;
        return '<div class="cases-card"><div class="cases-cardh">Resolution</div><div class="cases-cardb"><table class="cases-kv"><tr><th>Resolution</th><td>' + esc(r.status) + '</td></tr><tr><th>Impact</th><td>' + esc(r.impact) + '</td></tr><tr><th>Closed</th><td>' + esc(C.fmt(r.at)) + '</td></tr><tr><th>Summary</th><td class="cases-pre">' + esc(r.summary) + '</td></tr></table><button class="cases-btn" data-act="reopen">Reopen case</button></div></div>';
      }
      var open = c.tasks.filter(function (t) { return t.status === 'Waiting' || t.status === 'In progress'; });
      var h = '<div class="cases-card"><div class="cases-cardh">Close case #' + c.id + '<button type="button" class="cases-mclose" data-act="tab" data-t="general" title="Cancel" aria-label="Cancel">&#x2715;</button></div><div class="cases-cardb">' + (open.length ? '<div class="cases-warnbox">' + open.length + ' task(s) are still open: ' + open.map(function (t) { return esc(t.title); }).join('; ') + '. Complete or cancel them, or explain in the summary why they are not needed.</div>' : '');
      h += '<form class="cases-form" data-form="close-case"><label class="cases-fl"><span>Resolution</span><select name="status">' + RESOLUTION.map(function (s) { return '<option>' + s + '</option>'; }).join('') + '</select></label><label class="cases-fl"><span>Impact</span><select name="impact"><option>No impact</option><option>With impact</option><option>Not determined</option></select></label>';
      h += '<label class="cases-fl cases-wide"><span>Summary (what happened, scope, actions taken, follow-ups)</span><textarea name="summary" rows="6"></textarea></label><div class="cases-actions"><button class="cases-btn cases-primary" type="submit">Resolve case</button><button class="cases-btn" type="button" data-act="tab" data-t="general">Cancel</button><span class="cases-err" data-err></span></div></form></div></div>';
      return h;
    }

    function alertCard(a) {
      var s = st.alerts[a.id] || {};
      var h = '<div class="cases-alert' + (ui.alertSel === a.id ? ' cases-asel' : '') + '"><div class="cases-row">' + sevChip(a.severity || 2) + '<span class="cases-mono small">' + esc(a.id) + '</span><strong class="cases-grow">' + esc(a.title) + '</strong><span class="cases-astat cases-as-' + String(s.status || 'New').toLowerCase() + '">' + esc(s.status || 'New') + (s.caseId ? ' to #' + s.caseId : '') + '</span></div>';
      h += '<div class="cases-muted small">' + esc(a.source) + ' · ' + esc(a.type || '') + ' · ' + esc(C.fmt(a.date)) + '</div>';
      if (ui.alertSel === a.id) h += alertDetail(a, s, false);
      h += '<button class="cases-linkbtn small" data-act="asel" data-id="' + esc(a.id) + '">' + (ui.alertSel === a.id ? 'Hide details' : 'Show details') + '</button>';
      return h + '</div>';
    }
    function alertDetail(a, s, actions) {
      var h = '<div class="cases-adetail"><p class="small cases-pre">' + esc(a.description || '') + '</p>';
      if ((a.observables || []).length) h += '<div class="cases-tlh">Observables (' + a.observables.length + ')</div><table class="cases-table cases-mini"><tbody>' + a.observables.map(function (o) { return '<tr><td><span class="cases-otype">' + esc(o.type) + '</span></td><td class="cases-val">' + esc(C.defang(o.type, o.value)) + '</td><td class="small">' + esc(o.desc || '') + '</td></tr>'; }).join('') + '</tbody></table>';
      if (actions && (s.status || 'New') === 'New') {
        var open = st.cases.filter(function (c) { return c.status !== 'Resolved'; });
        h += '<form class="cases-form cases-row cases-aact" data-form="merge" data-id="' + esc(a.id) + '"><button class="cases-btn cases-primary" type="button" data-act="from-alert" data-id="' + esc(a.id) + '">Create case</button><span class="cases-sep"></span><select name="case" aria-label="Case to merge into">' + open.map(function (c) { return '<option value="' + c.id + '">#' + c.id + ' ' + esc(c.title.slice(0, 60)) + '</option>'; }).join('') + '</select><button class="cases-btn" type="submit"' + (open.length ? '' : ' disabled') + '>Merge into case</button><span class="cases-sep"></span><button class="cases-btn" type="button" data-act="ignore" data-id="' + esc(a.id) + '">Ignore</button></form>';
      }
      return h + '</div>';
    }
    function viewAlerts() {
      if (ui.fromAlert) return viewNew(alertById(ui.fromAlert));
      var list = (scn.alerts || []).slice().sort(function (a, b) { return a.date < b.date ? 1 : -1; });
      var h = guideBox() + '<div class="cases-pghead"><h2 class="cases-h">Alerts <span class="cases-count">' + list.length + '</span></h2><span class="cases-grow"></span><button class="cases-btn" data-act="nyi" data-what="Quick filters">Quick filters</button><button class="cases-btn" data-act="nyi" data-what="Filters">Filters</button></div>';
      h += '<p class="cases-muted small">Alerts arrive from the SIEM, EDR, email gateway and the phishing report mailbox. Click an alert to preview it. For each new alert: merge it into an existing case if it is the same incident, create a case if it is new, or ignore it if it needs no case. Merging copies its observables into the case without duplicates.</p>';
      h += '<div class="cases-list cases-alist"><div class="cases-lrow cases-lhead"><span>Status</span><span>Sev.</span><span>Title</span><span>Type / Source</span><span>Observables</span><span>Case</span><span>Date</span></div>';
      if (!list.length) h += '<div class="cases-empty">No alerts in this scenario.</div>';
      list.forEach(function (a) {
        var s = st.alerts[a.id] || {}, sel = ui.alertSel === a.id;
        h += '<div class="cases-lrow cases-click' + (sel ? ' cases-lsel' : '') + ((s.status || 'New') === 'New' ? ' cases-unread' : '') + '" data-act="asel" data-id="' + esc(a.id) + '"><span><span class="cases-astat cases-as-' + String(s.status || 'New').toLowerCase() + '">' + esc(s.status || 'New') + '</span></span><span>' + sevChip(a.severity || 2) + '</span><span class="cases-ltitle"><span>' + esc(a.title) + '</span><span class="cases-muted small cases-mono">' + esc(a.id) + '</span></span><span class="small">' + esc(a.type || '') + '<div class="cases-muted">' + esc(a.source) + '</div></span><span>' + (a.observables || []).length + '</span><span>' + (s.caseId ? '<a href="#" data-act="open" data-id="' + s.caseId + '">#' + s.caseId + '</a>' : '<span class="cases-muted">-</span>') + '</span><span class="small cases-nowrap">' + esc(C.fmt(a.date).slice(0, 16)) + '</span></div>';
        if (sel) h += '<div class="cases-lpanel">' + alertDetail(a, s, true) + '</div>';
      });
      return h + '</div>';
    }
    function viewAllTasks() {
      var rows = [];
      st.cases.forEach(function (c) { if (c.status === 'Resolved') return; c.tasks.forEach(function (t) { rows.push({ c: c, t: t }); }); });
      var h = '<div class="cases-pghead"><h2 class="cases-h">Tasks <span class="cases-count">' + rows.length + '</span></h2><span class="cases-muted small">Tasks of all open cases</span></div>';
      h += '<div class="cases-scroll"><table class="cases-table"><thead><tr><th>Status</th><th>Task</th><th>Group</th><th>Case</th><th>Assignee</th><th>Logs</th></tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="6" class="cases-muted">No tasks.</td></tr>';
      rows.forEach(function (r) { h += '<tr class="cases-click" data-act="opentask" data-id="' + r.c.id + '" data-t="' + esc(r.t.id) + '"><td>' + statusChip(r.t.status) + '</td><td><a href="#" data-act="opentask" data-id="' + r.c.id + '" data-t="' + esc(r.t.id) + '">' + esc(r.t.title) + '</a></td><td>' + esc(r.t.group) + '</td><td><span class="cases-num">#' + r.c.id + '</span> ' + esc(r.c.title.slice(0, 60)) + '</td><td class="cases-who">' + avatar(r.t.assignee) + '<span class="small">' + esc(r.t.assignee || 'Unassigned') + '</span></td><td>' + r.t.logs.length + '</td></tr>'; });
      return h + '</tbody></table></div>';
    }
    function viewAllObs() {
      var map = {}, keys = [];
      st.cases.forEach(function (c) { c.observables.forEach(function (o) { var k = C.key(o); if (!map[k]) { map[k] = { o: o, cases: [], ioc: false, sighted: false }; keys.push(k); } map[k].cases.push(c.id); map[k].ioc = map[k].ioc || o.ioc; map[k].sighted = map[k].sighted || o.sighted; }); });
      var h = '<div class="cases-pghead"><h2 class="cases-h">Observables <span class="cases-count">' + keys.length + '</span></h2><span class="cases-muted small">Every observable in every case, defanged</span></div>';
      h += '<div class="cases-scroll"><table class="cases-table"><thead><tr><th>Type</th><th>Value</th><th>Flags</th><th>Cases</th></tr></thead><tbody>';
      if (!keys.length) h += '<tr><td colspan="4" class="cases-muted">No observables.</td></tr>';
      keys.forEach(function (k) { var x = map[k]; h += '<tr><td><span class="cases-otype">' + esc(x.o.type) + '</span></td><td class="cases-val">' + esc(C.defang(x.o.type, x.o.value)) + '</td><td class="cases-nowrap">' + (x.ioc ? '<span class="cases-fpill cases-fp-ioc cases-fp-on">' + ic('star') + ' IOC</span>' : '') + (x.sighted ? '<span class="cases-fpill cases-fp-sig cases-fp-on">' + ic('eye') + ' Sighted</span>' : '') + '</td><td>' + x.cases.map(function (id) { return '<button class="cases-corr" data-act="open" data-id="' + id + '">#' + id + '</button>'; }).join(' ') + '</td></tr>'; });
      return h + '</tbody></table></div>';
    }

    function viewReport() {
      var c = getCase(ui.cid);
      if (!c) { ui.view = 'cases'; return viewCases(); }
      mark('report');
      var h = '<div class="cases-row cases-noprint"><button class="cases-btn" data-act="open" data-id="' + c.id + '">Back to case</button><button class="cases-btn cases-primary" data-act="print">Print or save as PDF</button><span class="cases-muted small">Uses your browser\'s print dialog; nothing is downloaded.</span></div>';
      h += '<article class="cases-report"><header><div class="cases-rlabel">Kestrel Manufacturing SOC · Incident case report · TLP:' + esc(c.tlp) + '</div><h1>Case #' + c.id + ': ' + esc(c.title) + '</h1></header>';
      h += '<table class="cases-kv"><tr><th>Severity</th><td>' + SEV[c.severity] + '</td><th>Status</th><td>' + esc(c.status) + (c.resolution ? ' (' + esc(c.resolution.status) + ', ' + esc(c.resolution.impact) + ')' : '') + '</td></tr><tr><th>TLP</th><td>' + esc(c.tlp) + '</td><th>PAP</th><td>' + esc(c.pap) + '</td></tr><tr><th>Assignee</th><td>' + esc(c.assignee || 'Unassigned') + '</td><th>Tags</th><td>' + esc(c.tags.join(', ')) + '</td></tr><tr><th>Created</th><td>' + esc(C.fmt(c.created)) + '</td><th>Closed</th><td>' + esc(c.resolution ? C.fmt(c.resolution.at) : '-') + '</td></tr><tr><th>Report generated</th><td colspan="3">' + esc(C.fmt(now())) + '</td></tr></table>';
      if (c.resolution) h += '<h2>Resolution summary</h2><p class="cases-pre">' + esc(c.resolution.summary) + '</p>';
      h += '<h2>Description</h2><p class="cases-pre">' + esc(c.description || '(none)') + '</p>';
      var tl = c.timeline.slice().sort(function (a, b) { return a.at < b.at ? -1 : 1; });
      h += '<h2>Timeline (UTC)</h2>' + (tl.length ? '<table class="cases-table"><thead><tr><th>Time</th><th>Event</th><th>Source</th><th>ATT&amp;CK</th></tr></thead><tbody>' + tl.map(function (e) { return '<tr><td class="cases-nowrap">' + esc(C.fmt(e.at)) + '</td><td>' + esc(e.title) + '</td><td>' + esc(e.source) + '</td><td>' + esc([e.tactic, e.technique].filter(Boolean).join(' ')) + '</td></tr>'; }).join('') + '</tbody></table>' : '<p>(no entries)</p>');
      var obs = c.observables.slice().sort(function (a, b) { return (b.ioc - a.ioc) || (a.type < b.type ? -1 : 1); });
      h += '<h2>Observables and IOCs (defanged)</h2>' + (obs.length ? '<table class="cases-table"><thead><tr><th>Type</th><th>Value</th><th>IOC</th><th>Sighted</th><th>Tags</th><th>Description</th></tr></thead><tbody>' + obs.map(function (o) { return '<tr><td>' + esc(o.type) + '</td><td class="cases-val">' + esc(C.defang(o.type, o.value)) + '</td><td>' + (o.ioc ? 'Yes' : 'No') + '</td><td>' + (o.sighted ? 'Yes' : 'No') + '</td><td>' + esc(o.tags.join(', ')) + '</td><td>' + esc(o.desc) + '</td></tr>'; }).join('') + '</tbody></table>' : '<p>(none)</p>');
      h += '<h2>Tasks</h2>' + (c.tasks.length ? c.tasks.map(function (t) { return '<div class="cases-rtask"><strong>' + esc((t.group ? t.group + ': ' : '') + t.title) + '</strong> <span class="cases-muted">' + esc(t.status) + (t.assignee ? ', ' + esc(t.assignee) : '') + '</span>' + (t.logs.length ? '<ul>' + t.logs.map(function (l) { return '<li><span class="cases-muted">' + esc(C.fmt(l.at)) + '</span> ' + esc(l.text) + '</li>'; }).join('') + '</ul>' : '') + '</div>'; }).join('') : '<p>(none)</p>');
      h += '<h2>Linked alerts</h2>' + (c.alerts.length ? '<ul>' + c.alerts.map(function (id) { var a = alertById(id); return '<li>' + esc(id) + (a ? ': ' + esc(a.title) + ' (' + esc(a.source) + ', ' + esc(C.fmt(a.date)) + ')' : '') + '</li>'; }).join('') + '</ul>' : '<p>(none)</p>');
      return h + '</article>';
    }

    function formData(form) { var o = {}; Array.prototype.forEach.call(form.elements, function (el) { if (el.name) o[el.name] = el.type === 'checkbox' ? el.checked : el.value; }); return o; }
    function err(form, m) { var e = form.querySelector('[data-err]'); if (e) e.textContent = m; }
    function tagsOf(s) { return String(s || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean); }

    host.onclick = function (e) {
      var el = e.target.closest ? e.target.closest('[data-act]') : null;
      if (!el || !host.contains(el)) return;
      var act = el.getAttribute('data-act'), c = getCase(ui.cid);
      if (el.tagName === 'A' || el.tagName === 'BUTTON' || el.tagName === 'TR' || el.tagName === 'DIV') e.preventDefault();
      switch (act) {
        case 'nyi': toast((el.getAttribute('data-what') || 'This') + ': not used in this course.'); break;
        case 'nav': ui.view = el.getAttribute('data-v'); ui.fromAlert = null; ui.tpl = null; if (ui.view === 'alerts') mark('alerts'); draw(); window.scrollTo(0, 0); break;
        case 'open': ui.view = 'case'; ui.cid = +el.getAttribute('data-id'); ui.tab = 'general'; ui.openTask = null; ui.addObs = false; mark('opened'); draw(); window.scrollTo(0, 0); break;
        case 'opentask': ui.view = 'case'; ui.cid = +el.getAttribute('data-id'); ui.tab = 'tasks'; ui.openTask = el.getAttribute('data-t'); mark('opened'); draw(); window.scrollTo(0, 0); break;
        case 'tab': ui.tab = el.getAttribute('data-t'); draw(); break;
        case 'focus-add': var at = host.querySelector('[data-form="add-task"] [name="title"]'); if (at) { at.scrollIntoView({ block: 'center' }); at.focus(); } break;
        case 'toggle-addobs': ui.addObs = !ui.addObs; draw(); break;
        case 'take': if (c) { c.assignee = 'You'; hist(c, 'Assigned to You'); save(); mark('assigned'); draw(); } break;
        case 'start': if (c) { c.status = 'In progress'; hist(c, 'Status set to In progress'); save(); mark('started'); draw(); } break;
        case 'report': ui.view = 'report'; T.log('cases', 'report view', '#' + ui.cid); draw(); window.scrollTo(0, 0); break;
        case 'print': window.print(); break;
        case 'task': ui.openTask = ui.openTask === el.getAttribute('data-id') ? null : el.getAttribute('data-id'); draw(); break;
        case 'defang': ui.defang = el.checked; draw(); break;
        case 'del-obs':
          if (!c) break;
          var ob = c.observables.filter(function (o) { return o.id === el.getAttribute('data-id'); })[0];
          if (ob && window.confirm('Delete observable ' + ob.value + '?')) { c.observables = c.observables.filter(function (o) { return o !== ob; }); hist(c, 'Deleted observable ' + ob.type + ' ' + ob.value); save(); }
          draw(); break;
        case 'del-tl':
          if (!c) break;
          c.timeline = c.timeline.filter(function (x) { return x.id !== el.getAttribute('data-id'); }); hist(c, 'Deleted a timeline event'); save(); draw(); break;
        case 'reopen':
          if (!c) break;
          c.status = 'In progress'; c.resolution = null; hist(c, 'Case reopened'); save(); draw(); break;
        case 'asel': ui.alertSel = ui.alertSel === el.getAttribute('data-id') ? null : el.getAttribute('data-id'); draw(); break;
        case 'from-alert': ui.fromAlert = el.getAttribute('data-id'); ui.tpl = 'phishing'; mark('alerts'); draw(); window.scrollTo(0, 0); break;
        case 'ignore':
          var ai = el.getAttribute('data-id');
          st.alerts[ai] = { status: 'Ignored', caseId: null }; save(); mark('ignored'); T.log('cases', 'ignore alert', ai);
          ui.msg = 'Alert ' + ai + ' ignored.'; draw(); break;
      }
    };
    host.onchange = function (e) {
      var t = e.target, c = getCase(ui.cid), k = t.getAttribute('data-inp');
      if (k === 'filter') { ui.filter = t.value; draw(); return; }
      if (k === 'otype') { ui.otype = t.value; draw(); return; }
      if (k === 'tpl') {
        var form = t.form, data = formData(form);
        ui.tpl = t.value;
        draw();
        var f2 = host.querySelector('[data-form="new-case"]');
        if (f2 && data.title && !/^(Phishing|Malware|Account compromise): $/.test(data.title)) {
          var tp = C.TEMPLATES.filter(function (x) { return x.id === t.value; })[0];
          var stripped = data.title.replace(/^(Phishing|Malware|Account compromise): /, '');
          f2.querySelector('[name="title"]').value = (tp ? tp.prefix : '') + stripped;
        }
        return;
      }
      if (t.hasAttribute('data-task') && c) {
        var task = c.tasks.filter(function (x) { return x.id === t.getAttribute('data-task'); })[0];
        if (!task) return;
        var field = t.getAttribute('data-k');
        task[field] = t.value;
        hist(c, 'Task "' + task.title + '" ' + field + ' set to ' + (t.value || 'Unassigned'));
        if (field === 'status' && t.value === 'Completed') { task.completedAt = now(); mark('task_done'); }
        if (c.status === 'New' && field === 'status' && t.value !== 'Waiting') c.status = 'In progress';
        save(); T.log('cases', 'task ' + field, '#' + c.id + ' ' + task.title + ' = ' + t.value); draw(); return;
      }
      if (t.hasAttribute('data-obs') && c) {
        var o = c.observables.filter(function (x) { return x.id === t.getAttribute('data-obs'); })[0];
        if (!o) return;
        o[t.getAttribute('data-k')] = t.checked;
        hist(c, 'Observable ' + o.value + ' ' + t.getAttribute('data-k') + ' = ' + (t.checked ? 'yes' : 'no'));
        mark('flags'); save(); draw();
      }
    };
    host.oninput = function (e) {
      if (e.target.getAttribute('data-inp') === 'q') { ui.q = e.target.value; var pos = e.target.selectionStart; draw(); var n = host.querySelector('[data-inp="q"]'); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch (x) {} } }
    };
    host.onsubmit = function (e) {
      var form = e.target, kind = form.getAttribute('data-form');
      if (!kind) return;
      e.preventDefault();
      var o = formData(form), c = getCase(ui.cid);
      if (kind === 'new-case') {
        if (String(o.title || '').trim().length < 8 || /: $/.test(o.title)) return err(form, 'Give the case a specific title.');
        var id = nextId(), at = now();
        var cs = C.fromTemplate(o.template, id, at, {});
        cs.title = o.title.trim(); cs.severity = +o.severity; cs.tlp = o.tlp; cs.pap = o.pap; cs.assignee = o.assignee; cs.tags = tagsOf(o.tags); cs.description = o.description;
        cs.status = 'New';
        hist(cs, 'Case created' + (cs.template ? ' from template ' + cs.template : ''));
        var aid = form.getAttribute('data-alert'), note = '';
        if (aid) { note = mergeAlert(cs, aid); mark('case_from_alert'); }
        st.cases.push(cs); save(); mark('created');
        T.log('cases', 'create case', '#' + id + ' ' + cs.title + (aid ? ' from ' + aid : ''));
        ui.view = 'case'; ui.cid = id; ui.tab = 'general'; ui.fromAlert = null; ui.tpl = null;
        ui.msg = 'Case #' + id + ' created.' + note;
        draw(); window.scrollTo(0, 0);
      } else if (kind === 'edit-case' && c) {
        if (String(o.title || '').trim().length < 5) return err(form, 'Title is too short.');
        var changes = [];
        [['title', o.title.trim()], ['severity', +o.severity], ['tlp', o.tlp], ['pap', o.pap], ['assignee', o.assignee], ['description', o.description], ['status', o.status]].forEach(function (p) { if (c[p[0]] !== p[1]) { changes.push(p[0] === 'description' ? 'description' : p[0] + ' = ' + (p[0] === 'severity' ? SEV[p[1]] : p[1] || 'none')); c[p[0]] = p[1]; } });
        var tg = tagsOf(o.tags);
        if (tg.join(',') !== c.tags.join(',')) { c.tags = tg; changes.push('tags'); }
        if (changes.length) { hist(c, 'Updated ' + changes.join(', ')); T.log('cases', 'edit case', '#' + c.id + ' ' + changes.join(', ')); if (c.assignee === 'You') mark('assigned'); if (c.status === 'In progress') mark('started'); if (c.tlp !== 'AMBER' || c.pap !== 'AMBER') mark('tlp'); }
        save(); ui.msg = changes.length ? 'Saved.' : 'No changes.'; draw();
      } else if (kind === 'task-log' && c) {
        var task = c.tasks.filter(function (x) { return x.id === form.getAttribute('data-id'); })[0];
        if (!task) return;
        var text = String(o.text || '').trim();
        if (text.length < 10) return err(form, 'Write a log entry of at least one full sentence.');
        task.logs.push({ at: now(), by: 'You', text: text });
        if (task.status === 'Waiting') task.status = 'In progress';
        if (o.complete) { task.status = 'Completed'; task.completedAt = now(); mark('task_done'); }
        if (c.status === 'New') c.status = 'In progress';
        hist(c, 'Log added to task "' + task.title + '"' + (o.complete ? '; task completed' : ''));
        save(); mark('task_log'); T.log('cases', 'task log', '#' + c.id + ' ' + task.title + ': ' + text.slice(0, 120)); draw();
      } else if (kind === 'add-task' && c) {
        if (String(o.title || '').trim().length < 4) return err(form, 'Give the task a title.');
        c.tasks.push({ id: 't' + Date.now().toString(36), group: String(o.group || '').trim() || 'Other', title: o.title.trim(), status: 'Waiting', assignee: '', logs: [] });
        hist(c, 'Task added: ' + o.title.trim()); save(); draw();
      } else if (kind === 'add-obs' && c) {
        var vals = String(o.values || '').split(/\r?\n/).map(function (v) { return v.trim(); }).filter(Boolean);
        if (!vals.length) return err(form, 'Enter at least one value.');
        var bad = [];
        vals = vals.map(function (v) { var nv = C.normalize(o.type, v), m = C.validate(o.type, nv); if (m) bad.push(v + ': ' + m); return nv; });
        if (bad.length) return err(form, 'Nothing added. ' + bad.join(' '));
        var added = 0, merged = 0;
        vals.forEach(function (v) { var r = C.addObservable(c, { type: o.type, value: v, ioc: o.ioc, sighted: o.sighted, tags: tagsOf(o.tags), desc: String(o.desc || '').trim() }, now()); if (r.added) added++; else merged++; });
        hist(c, 'Observables: ' + added + ' added' + (merged ? ', ' + merged + ' merged into existing' : ''));
        save(); mark('obs_added'); if (merged) mark('dedupe'); if (o.ioc || o.sighted) mark('flags');
        T.log('cases', 'add observables', '#' + c.id + ' ' + o.type + ' x' + vals.length + ' (' + merged + ' duplicates)');
        ui.msg = added + ' observable(s) added' + (merged ? '; ' + merged + ' already in the case, so they were merged instead of duplicated' : '') + '.';
        draw();
      } else if (kind === 'add-tl' && c) {
        var at2 = C.parseUtc(o.at);
        if (!at2) return err(form, 'Use the format YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS, in UTC.');
        if (String(o.title || '').trim().length < 4) return err(form, 'Describe the event.');
        if (o.technique && !/^T\d{4}(\.\d{3})?$/i.test(o.technique.trim())) return err(form, 'Technique IDs look like T1566 or T1566.002.');
        c.timeline.push({ id: 'e' + Date.now().toString(36), at: at2, title: o.title.trim(), source: String(o.source || '').trim(), tactic: o.tactic, technique: String(o.technique || '').trim().toUpperCase() });
        hist(c, 'Timeline event added: ' + o.title.trim()); save(); mark('timeline'); T.log('cases', 'timeline event', '#' + c.id + ' ' + at2 + ' ' + o.title.trim()); draw();
      } else if (kind === 'close-case' && c) {
        if (String(o.summary || '').trim().length < 40) return err(form, 'Write a summary of at least a couple of sentences: what happened, the scope and what was done.');
        c.status = 'Resolved'; c.resolution = { status: o.status, impact: o.impact, summary: o.summary.trim(), at: now() };
        hist(c, 'Resolved as ' + o.status + ' (' + o.impact + ')'); save(); mark('resolved');
        T.log('cases', 'resolve case', '#' + c.id + ' ' + o.status + ' / ' + o.impact);
        ui.msg = 'Case #' + c.id + ' resolved. Open the report view to print or save it.'; draw();
      } else if (kind === 'merge') {
        var tgt = getCase(o['case']), aid2 = form.getAttribute('data-id');
        if (!tgt) return;
        var note2 = mergeAlert(tgt, aid2);
        save(); mark('merged'); T.log('cases', 'merge alert', aid2 + ' into #' + tgt.id);
        ui.msg = 'Alert ' + aid2 + ' merged into case #' + tgt.id + '.' + note2; draw();
      }
    };
    function mergeAlert(cs, aid) {
      var a = alertById(aid);
      if (!a) return '';
      var added = 0, dup = 0;
      (a.observables || []).forEach(function (o) { var r = C.addObservable(cs, { type: o.type, value: C.normalize(o.type, o.value), ioc: o.ioc, sighted: o.sighted, tags: o.tags || [], desc: o.desc || '' }, now()); if (r.added) added++; else dup++; });
      if (cs.alerts.indexOf(aid) < 0) cs.alerts.push(aid);
      cs.timeline.push({ id: 'e' + Date.now().toString(36) + Math.random().toString(36).slice(2, 4), at: a.date, title: 'Alert ' + a.id + ': ' + a.title, source: a.source, tactic: '', technique: '' });
      st.alerts[aid] = { status: 'Imported', caseId: cs.id };
      hist(cs, 'Alert ' + aid + ' imported: ' + added + ' observable(s) added, ' + dup + ' already present');
      if (dup) mark('dedupe');
      return ' ' + added + ' observable(s) added, ' + dup + ' already in the case (deduplicated).';
    }

    draw();
  }

  T.register({
    id: 'cases',
    name: 'Kestrel Case Manager',
    category: 'Case management',
    description: 'Cases with severity, TLP and PAP, template tasks with logs, deduplicated observables, a timeline, an alert queue to merge from, and a printable report.',
    render: render
  });
})();
