(function () {
  var T = window.SOC_TOOLS;
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  var K = window.KST_IRCASE = {};

  K.SEVERITIES = ['Unspecified', 'Informational', 'Low', 'Medium', 'High', 'Critical'];
  K.ALERT_STATUSES = ['New', 'Assigned', 'In progress', 'Pending', 'Closed', 'Merged', 'Escalated'];
  K.SET_STATUSES = ['New', 'In progress', 'Pending', 'Closed', 'Merged'];
  K.DONE_STATUSES = ['Closed', 'Merged', 'Escalated'];
  K.RESOLUTIONS = ['Not applicable', 'False positive', 'True positive without impact', 'True positive with impact', 'Legitimate', 'Unknown'];
  K.OUTCOMES = ['Unknown', 'False Positive', 'True Positive with impact', 'True Positive without impact', 'Not Applicable', 'Legitimate'];
  K.STATES = ['Open', 'In progress', 'Containment', 'Eradication', 'Recovery', 'Post-Incident', 'Reporting', 'Closed'];
  K.HOUSE_RULE = { 'False Positive': 'FP', 'Legitimate': 'BTP', 'True Positive with impact': 'TP', 'True Positive without impact': 'TP', 'Not Applicable': '', 'Unknown': '', 'False positive': 'FP', 'True positive with impact': 'TP', 'True positive without impact': 'TP', 'Not applicable': '' };
  K.TLPS = ['clear', 'green', 'amber', 'amber+strict', 'red'];
  K.TASK_STATUSES = ['To do', 'In progress', 'On hold', 'Done', 'Canceled'];
  K.COMPROMISE = ['To be determined', 'Compromised', 'Not compromised', 'Unknown'];
  K.ANALYSIS = ['Unspecified', 'To be done', 'Started', 'Pending', 'Canceled', 'Done'];
  K.EVENT_CATEGORIES = ['Unspecified', 'Legitimate', 'Remediation', 'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
  K.EVIDENCE_TYPES = ['Unspecified', 'Memory acquisition', 'HDD image', 'SSD image', 'Logs', 'Network capture', 'Executable', 'Document', 'Email', 'Other'];
  K.ASSET_TYPES = ['Account', 'Windows - Computer', 'Windows - Server', 'Windows - DC', 'Linux - Server', 'Linux - Computer', 'Mac - Computer', 'Phone - Android', 'Phone - IOS', 'Firewall', 'Router', 'Switch', 'VPN', 'WAF', 'Mail server', 'Windows Account - AD', 'Windows Account - AD - Admin', 'Windows Account - AD - Service', 'Windows Account - Local', 'Windows Account - Local - Admin', 'Cloud account', 'Other'];
  K.IOC_TYPES = ['ip-src', 'ip-dst', 'ip-any', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256', 'filename', 'email-src', 'email-dst', 'email-subject', 'account', 'user-agent', 'registry', 'other'];
  K.CLASSIFICATIONS = [
    ['Abusive content', [['abusive-content:spam', 'Spam'], ['abusive-content:harmful-speech', 'Harmful speech']]],
    ['Malicious code', [['malicious-code:infected-system', 'Infected system'], ['malicious-code:c2-server', 'C2 server'], ['malicious-code:malware-distribution', 'Malware distribution'], ['malicious-code:malware-configuration', 'Malware configuration']]],
    ['Information gathering', [['information-gathering:scanner', 'Scanning'], ['information-gathering:sniffing', 'Sniffing'], ['information-gathering:social-engineering', 'Social engineering']]],
    ['Intrusion attempts', [['intrusion-attempts:ids-alert', 'Exploitation of known vulnerabilities'], ['intrusion-attempts:brute-force', 'Login attempts'], ['intrusion-attempts:exploit', 'New attack signature']]],
    ['Intrusions', [['intrusions:privileged-account-compromise', 'Privileged account compromise'], ['intrusions:unprivileged-account-compromise', 'Unprivileged account compromise'], ['intrusions:application-compromise', 'Application compromise'], ['intrusions:system-compromise', 'System compromise'], ['intrusions:burglary', 'Burglary']]],
    ['Availability', [['availability:dos', 'Denial of service'], ['availability:ddos', 'Distributed denial of service'], ['availability:misconfiguration', 'Misconfiguration'], ['availability:sabotage', 'Sabotage'], ['availability:outage', 'Outage']]],
    ['Information content security', [['information-content-security:unauthorised-information-access', 'Unauthorised access to information'], ['information-content-security:unauthorised-information-modification', 'Unauthorised modification of information'], ['information-content-security:data-loss', 'Data loss'], ['information-content-security:data-leak', 'Leak of confidential information']]],
    ['Fraud', [['fraud:unauthorised-use-of-resources', 'Unauthorised use of resources'], ['fraud:copyright', 'Copyright'], ['fraud:masquerade', 'Masquerade'], ['fraud:phishing', 'Phishing']]],
    ['Vulnerable', [['vulnerable:vulnerable-system', 'Vulnerable system']]],
    ['Other', [['other:false-positive', 'False positive alert'], ['other:other', 'Other'], ['test:test', 'Test']]]
  ];
  K.classLabel = function (key) {
    if (!key) return '';
    for (var i = 0; i < K.CLASSIFICATIONS.length; i++) {
      var g = K.CLASSIFICATIONS[i];
      for (var j = 0; j < g[1].length; j++) if (g[1][j][0] === key) return key === 'other:false-positive' ? g[1][j][1] : g[0] + ': ' + g[1][j][1];
    }
    return key;
  };
  K.classKeys = function () { var o = []; K.CLASSIFICATIONS.forEach(function (g) { g[1].forEach(function (c) { o.push(c[0]); }); }); return o; };

  K.TEMPLATES = [
    { id: 'phishing', name: 'Phishing', classification: 'fraud:phishing', tags: ['phishing'],
      summary: '### Phishing\n\n- **Reported by / detected by:**\n- **Sender and sending IP:**\n- **Subject:**\n- **Links and attachments:**\n- **Recipients, clicks and credential entry:**\n',
      notes: ['Email analysis', 'Scope'],
      tasks: ['Review the message, headers and authentication results', 'Extract sender, sending IPs, URLs and attachment hashes as IOCs', 'Find every recipient in the message trace', 'Find users who clicked or entered credentials', 'Block sender, domains and URLs; purge delivered copies', 'Reset credentials and revoke sessions for affected users'] },
    { id: 'malware', name: 'Malware infection', classification: 'malicious-code:infected-system', tags: ['malware'],
      summary: '### Malware infection\n\n- **Detection source:**\n- **Host and user:**\n- **File, path and hash:**\n- **Parent process and command line:**\n- **Network indicators:**\n',
      notes: ['Host analysis', 'Network analysis'],
      tasks: ['Confirm the detection and collect hash, path and process tree', 'Isolate the host with EDR', 'Capture memory before remediation', 'Search for the hash and C2 indicators on other hosts', 'Block hashes and C2 at EDR, proxy and firewall', 'Reimage or clean the host and confirm it is clean'] },
    { id: 'account', name: 'Account compromise', classification: 'intrusions:unprivileged-account-compromise', tags: ['account-compromise'],
      summary: '### Account compromise\n\n- **Account:**\n- **First suspicious sign-in (UTC):**\n- **Attacker IPs and user agent:**\n- **How access was gained:**\n',
      notes: ['Sign-in analysis'],
      tasks: ['Review sign-in logs for the account', 'Confirm with the user through a known channel', 'Disable sign-in and revoke sessions', 'Reset the password and review MFA methods', 'Review mailbox rules, file and admin activity during the window'] },
    { id: 'ransomware', name: 'Ransomware', classification: 'malicious-code:infected-system', tags: ['ransomware'],
      summary: '### Ransomware\n\n- **First detection:**\n- **Affected hosts and shares:**\n- **Ransom note and extension:**\n- **Backups status:**\n',
      notes: ['Containment decisions', 'Recovery'],
      tasks: ['Declare the incident and notify the incident commander', 'Isolate affected hosts and disable affected accounts', 'Protect backups and confirm they are intact', 'Collect evidence before recovery', 'Restore from known-good backups', 'Post-incident review'] }
  ];

  K.sevRank = function (s) { var i = K.SEVERITIES.indexOf(s); return i < 0 ? 0 : i; };
  K.isDone = function (status) { return K.DONE_STATUSES.indexOf(status) >= 0; };

  function refang(s) {
    return String(s == null ? '' : s).trim().replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.').replace(/\[:\]/g, ':').replace(/\[@\]|\[at\]/gi, '@');
  }
  K.normalizeIoc = function (type, v) {
    v = refang(v);
    if (/^(domain|hostname|md5|sha1|sha256|email-src|email-dst)$/.test(type)) v = v.toLowerCase();
    return v;
  };
  K.validateIoc = function (type, v) {
    if (K.IOC_TYPES.indexOf(type) < 0) return 'Choose an IOC type.';
    if (!v) return 'Value is empty.';
    if (/[\r\n]/.test(v)) return 'One value per IOC.';
    var ip = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    var dom = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
    switch (type) {
      case 'ip-src': case 'ip-dst': case 'ip-any': return ip.test(v) || /^(?=.*:)[0-9a-f:]{2,39}$/i.test(v) ? '' : 'Not a valid IP address.';
      case 'domain': case 'hostname': return dom.test(v) && !ip.test(v) ? '' : 'Not a valid domain or host name (no scheme or path).';
      case 'url': return /^[a-z][a-z0-9+.-]*:\/\/[^\s\/?#]+\S*$/i.test(v) ? '' : 'A URL needs a scheme (https://) and a host.';
      case 'md5': return /^[a-f0-9]{32}$/i.test(v) ? '' : 'An MD5 hash is 32 hex characters; this has ' + v.length + '.';
      case 'sha1': return /^[a-f0-9]{40}$/i.test(v) ? '' : 'A SHA-1 hash is 40 hex characters; this has ' + v.length + '.';
      case 'sha256': return /^[a-f0-9]{64}$/i.test(v) ? '' : 'A SHA-256 hash is 64 hex characters; this has ' + v.length + '.';
      case 'email-src': case 'email-dst': return /^[^\s@]+@([a-z0-9-]+\.)+[a-z]{2,63}$/i.test(v) ? '' : 'Not a valid email address.';
      default: return v.length > 2000 ? 'Value is too long.' : '';
    }
  };
  K.iocKey = function (o) { return o.type + '|' + String(o.value).toLowerCase(); };
  K.assetKey = function (o) { return String(o.name).toLowerCase() + '|' + o.type; };

  function nextId(cs, p) { cs.seq = (cs.seq || 1); return p + (cs.seq++); }
  K.addIoc = function (cs, o, at, by) {
    var type = o.type, value = K.normalizeIoc(type, o.value), err = K.validateIoc(type, value);
    if (err) return { error: err };
    var k = K.iocKey({ type: type, value: value }), ex = null;
    cs.iocs.forEach(function (x) { if (K.iocKey(x) === k) ex = x; });
    if (ex) {
      (o.tags || []).forEach(function (t) { if (ex.tags.indexOf(t) < 0) ex.tags.push(t); });
      if (o.description && String(ex.description || '').indexOf(o.description) < 0) ex.description = ex.description ? ex.description + ' | ' + o.description : o.description;
      return { added: false, ioc: ex };
    }
    var n = { id: nextId(cs, 'i'), type: type, value: value, description: o.description || '', tlp: K.TLPS.indexOf(o.tlp) >= 0 ? o.tlp : 'amber', tags: (o.tags || []).slice(), added: at || '', by: by || '' };
    cs.iocs.push(n);
    return { added: true, ioc: n };
  };
  K.addAsset = function (cs, o, at, by) {
    var name = String(o.name || '').trim();
    if (!name) return { error: 'Asset name is empty.' };
    if (K.ASSET_TYPES.indexOf(o.type) < 0) return { error: 'Choose an asset type.' };
    if (o.ip && K.validateIoc('ip-any', String(o.ip).trim())) return { error: 'The IP field is not a valid IP address.' };
    var k = K.assetKey({ name: name, type: o.type }), ex = null;
    cs.assets.forEach(function (x) { if (K.assetKey(x) === k) ex = x; });
    if (ex) {
      if (o.ip && !ex.ip) ex.ip = o.ip;
      if (o.description && String(ex.description || '').indexOf(o.description) < 0) ex.description = ex.description ? ex.description + ' | ' + o.description : o.description;
      (o.tags || []).forEach(function (t) { if (ex.tags.indexOf(t) < 0) ex.tags.push(t); });
      return { added: false, asset: ex };
    }
    var n = { id: nextId(cs, 'a'), name: name, type: o.type, description: o.description || '', ip: String(o.ip || '').trim(), domain: o.domain || '', compromised: K.COMPROMISE.indexOf(o.compromised) >= 0 ? o.compromised : 'To be determined', analysis: K.ANALYSIS.indexOf(o.analysis) >= 0 ? o.analysis : 'Unspecified', tags: (o.tags || []).slice(), iocs: (o.iocs || []).slice(), added: at || '', by: by || '' };
    cs.assets.push(n);
    return { added: true, asset: n };
  };
  K.toUtc = function (date, time, tz) {
    var d = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(date || '').trim());
    var t = /^(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?$/.exec(String(time || '').trim());
    var z = /^([+-])(\d{2}):(\d{2})$/.exec(String(tz || '+00:00').trim());
    if (!d || !t || !z) return null;
    if (+t[1] > 23 || +t[2] > 59 || +(t[3] || 0) > 59 || +d[2] < 1 || +d[2] > 12 || +d[3] < 1 || +d[3] > 31) return null;
    var ms = Date.UTC(+d[1], +d[2] - 1, +d[3], +t[1], +t[2], +(t[3] || 0));
    var off = (+z[2] * 60 + +z[3]) * 60000 * (z[1] === '-' ? -1 : 1);
    var r = new Date(ms - off);
    if (r.getUTCFullYear() < 1990) return null;
    return r.toISOString().replace(/\.\d+Z$/, 'Z');
  };
  K.addEvent = function (cs, o) {
    if (!o.at) return { error: 'Enter a valid event date and time.' };
    if (String(o.title || '').trim().length < 3) return { error: 'Give the event a title.' };
    var n = { id: nextId(cs, 'e'), at: o.at, title: String(o.title).trim(), source: o.source || '', category: K.EVENT_CATEGORIES.indexOf(o.category) >= 0 ? o.category : 'Unspecified', description: o.description || '', raw: o.raw || '', assets: (o.assets || []).slice(), iocs: (o.iocs || []).slice(), tags: (o.tags || []).slice(), summary: !!o.summary, graph: o.graph !== false, alert: o.alert || null };
    cs.events.push(n);
    cs.events.sort(function (a, b) { return a.at < b.at ? -1 : a.at > b.at ? 1 : 0; });
    return { added: true, event: n };
  };
  K.addTask = function (cs, o, at) {
    if (String(o.title || '').trim().length < 3) return { error: 'Give the task a title.' };
    var n = { id: nextId(cs, 't'), title: String(o.title).trim(), description: o.description || '', status: K.TASK_STATUSES.indexOf(o.status) >= 0 ? o.status : 'To do', assignee: o.assignee || '', tags: (o.tags || []).slice(), opened: at || '', updated: at || '' };
    cs.tasks.push(n);
    return { added: true, task: n };
  };
  K.addEvidence = function (cs, o, at, by) {
    var fn = String(o.filename || '').trim();
    if (!fn) return { error: 'Enter the file name.' };
    var h = String(o.hash || '').trim().toLowerCase();
    if (h && !/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(h)) return { error: 'A file hash is 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters; this has ' + h.length + '.' };
    var size = String(o.size == null ? '' : o.size).replace(/[,\s]/g, '');
    if (size && !/^\d+$/.test(size)) return { error: 'File size is a number of bytes.' };
    var n = { id: nextId(cs, 'v'), filename: fn, size: size ? +size : 0, hash: h, type: K.EVIDENCE_TYPES.indexOf(o.type) >= 0 ? o.type : 'Unspecified', description: o.description || '', added: at || '', by: by || '' };
    cs.evidence.push(n);
    return { added: true, evidence: n };
  };
  K.fmtSize = function (n) {
    n = +n || 0;
    if (n < 1024) return n + ' B';
    var u = ['KB', 'MB', 'GB', 'TB'], i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return (n >= 100 ? n.toFixed(0) : n.toFixed(1)) + ' ' + u[i];
  };

  K.normCase = function (c) {
    var cs = {
      id: +c.id, name: c.name || ('Case ' + c.id), socId: c.socId || '', customer: c.customer || '', owner: c.owner || '', reviewer: c.reviewer || '', openedBy: c.openedBy || c.owner || '',
      opened: c.opened || '', state: K.STATES.indexOf(c.state) >= 0 ? c.state : 'Open', classification: c.classification || '', severity: K.SEVERITIES.indexOf(c.severity) >= 0 ? c.severity : 'Medium',
      outcome: K.OUTCOMES.indexOf(c.outcome) >= 0 ? c.outcome : 'Unknown', tags: (c.tags || []).slice(), description: c.description || '', template: c.template || '',
      closed: c.closed || null, closeNote: c.closeNote || '', noteDirs: [], assets: [], iocs: [], events: [], tasks: [], evidence: [], alerts: (c.alerts || []).slice(), seq: 1
    };
    (c.noteDirs || []).forEach(function (d) { var nd = { id: nextId(cs, 'd'), name: d.name, notes: [] }; (d.notes || []).forEach(function (n) { nd.notes.push({ id: nextId(cs, 'n'), title: n.title, content: n.content || '', at: n.at || cs.opened, by: n.by || cs.owner }); }); cs.noteDirs.push(nd); });
    (c.iocs || []).forEach(function (o) { K.addIoc(cs, o, o.added || cs.opened, o.by || cs.openedBy); });
    (c.assets || []).forEach(function (o) { K.addAsset(cs, o, o.added || cs.opened, o.by || cs.openedBy); });
    function ref(list, vals, field) { return (vals || []).map(function (v) { var m = list.filter(function (x) { return x.id === v || String(x[field]).toLowerCase() === String(v).toLowerCase(); })[0]; return m ? m.id : null; }).filter(Boolean); }
    (c.events || []).forEach(function (o) { var e = clone(o); e.assets = ref(cs.assets, o.assets, 'name'); e.iocs = ref(cs.iocs, o.iocs, 'value'); K.addEvent(cs, e); });
    cs.assets.forEach(function (a) { a.iocs = ref(cs.iocs, a.iocs, 'value'); });
    (c.tasks || []).forEach(function (o) { K.addTask(cs, o, o.opened || cs.opened); });
    (c.evidence || []).forEach(function (o) { K.addEvidence(cs, o, o.added || cs.opened, o.by || cs.openedBy); });
    if (cs.closed) cs.state = 'Closed';
    return cs;
  };
  K.init = function (scn) {
    var st = { v: 1, alerts: {}, cases: [], ctx: null, nextCase: 1, activity: [], done: {}, clockStart: Date.now() };
    (scn.cases || []).forEach(function (c) { st.cases.push(K.normCase(c)); });
    st.cases.forEach(function (c) { if (c.id >= st.nextCase) st.nextCase = c.id + 1; });
    st.ctx = scn.context != null ? scn.context : (st.cases[0] ? st.cases[0].id : null);
    (scn.activity || []).forEach(function (x) { st.activity.push({ at: x.at, by: x.by, text: x.text, cid: x.cid || null }); });
    (scn.alerts || []).forEach(function (a) {
      st.alerts[a.id] = { status: K.ALERT_STATUSES.indexOf(a.status) >= 0 ? a.status : 'New', owner: a.owner || '', resolution: a.resolution || '', note: a.note || '', caseId: a.caseId || null, tags: (a.tags || []).slice() };
    });
    return st;
  };
  K.linkedCases = function (st, cs, kind, item) {
    var key = kind === 'ioc' ? K.iocKey(item) : String(item.name).toLowerCase();
    return st.cases.filter(function (c) {
      if (c.id === cs.id) return false;
      return kind === 'ioc' ? c.iocs.some(function (x) { return K.iocKey(x) === key; }) : c.assets.some(function (x) { return String(x.name).toLowerCase() === key; });
    });
  };
  K.alert = function (scn, id) { var r = null; (scn.alerts || []).forEach(function (a) { if (String(a.id) === String(id)) r = a; }); return r; };
  K.getCase = function (st, id) { var r = null; st.cases.forEach(function (c) { if (c.id === +id) r = c; }); return r; };
  K.act = function (st, at, by, text, cid) { st.activity.push({ at: at, by: by, text: text, cid: cid || null }); if (st.activity.length > 200) st.activity.splice(0, st.activity.length - 200); };

  K.assign = function (st, ids, owner, at, by) {
    ids.forEach(function (id) {
      var s = st.alerts[id]; if (!s) return;
      s.owner = owner || '';
      if (owner && s.status === 'New') s.status = 'Assigned';
      if (!owner && s.status === 'Assigned') s.status = 'New';
      K.act(st, at, by, 'Alert #' + id + (owner ? ' assigned to ' + owner : ' unassigned'));
    });
  };
  K.setStatus = function (st, ids, status, at, by) {
    if (K.ALERT_STATUSES.indexOf(status) < 0) return false;
    ids.forEach(function (id) {
      var s = st.alerts[id]; if (!s) return;
      s.status = status;
      if (['New', 'Assigned', 'In progress', 'Pending'].indexOf(status) >= 0) { s.resolution = ''; s.note = ''; }
      K.act(st, at, by, 'Alert #' + id + ' status set to ' + status);
    });
    return true;
  };
  K.closeAlerts = function (st, ids, resolution, note, tags, at, by) {
    if (K.RESOLUTIONS.indexOf(resolution) < 0) return 'Select a resolution status.';
    ids.forEach(function (id) {
      var s = st.alerts[id]; if (!s) return;
      s.status = 'Closed'; s.resolution = resolution; s.note = note || ''; if (tags) s.tags = tags.slice(); s.closedAt = at;
      K.act(st, at, by, 'Alert #' + id + ' closed as ' + resolution + (note ? ' with note' : ''));
    });
    return '';
  };
  K.templateById = function (id) { var r = null; K.TEMPLATES.forEach(function (t) { if (t.id === id) r = t; }); return r; };
  K.newCase = function (st, o, at, by) {
    var tpl = K.templateById(o.template);
    var cs = K.normCase({ id: st.nextCase++, name: o.name, socId: o.socId || '', customer: o.customer || '', owner: o.owner == null ? by : o.owner, openedBy: by, opened: at, severity: o.severity || 'Medium', tags: [], description: o.description || '', template: tpl ? tpl.name : '' });
    if (tpl) {
      cs.classification = tpl.classification;
      cs.description = cs.description ? cs.description + '\n\n' + tpl.summary : tpl.summary;
      tpl.tags.forEach(function (t) { if (cs.tags.indexOf(t) < 0) cs.tags.push(t); });
      tpl.notes.forEach(function (n) { cs.noteDirs.push({ id: nextId(cs, 'd'), name: n, notes: [] }); });
      tpl.tasks.forEach(function (t) { K.addTask(cs, { title: t }, at); });
    }
    (o.tags || []).forEach(function (t) { if (cs.tags.indexOf(t) < 0) cs.tags.push(t); });
    st.cases.push(cs);
    K.act(st, at, by, 'Case #' + cs.id + ' created: ' + cs.name, cs.id);
    return cs;
  };
  function picked(list, key) { return list == null || list.indexOf(key) >= 0; }
  function importAlerts(st, scn, cs, alerts, o, at, by) {
    var res = { iocsAdded: 0, iocsDup: 0, assetsAdded: 0, assetsDup: 0, events: 0 };
    alerts.forEach(function (a) {
      var iocIds = [], assetIds = [];
      (a.iocs || []).forEach(function (x, i) {
        if (!picked(o.iocs, a.id + ':' + i)) return;
        var r = K.addIoc(cs, { type: x.type, value: x.value, description: x.description || '', tlp: x.tlp || 'amber', tags: x.tags || [] }, at, by);
        if (r.error) return;
        if (r.added) res.iocsAdded++; else res.iocsDup++;
        iocIds.push(r.ioc.id);
      });
      (a.assets || []).forEach(function (x, i) {
        if (!picked(o.assets, a.id + ':' + i)) return;
        var r = K.addAsset(cs, { name: x.name, type: x.type, ip: x.ip, description: x.description || '', domain: x.domain || '', tags: x.tags || [] }, at, by);
        if (r.error) return;
        if (r.added) res.assetsAdded++; else res.assetsDup++;
        assetIds.push(r.asset.id);
      });
      if (o.timeline) {
        K.addEvent(cs, { at: a.sourceTime || a.created, title: a.title, source: 'Alert #' + a.id + ' (' + a.source + ')', category: 'Unspecified', description: a.description || '', raw: typeof a.content === 'string' ? a.content : JSON.stringify(a.content || {}, null, 2), assets: assetIds, iocs: iocIds, alert: a.id });
        res.events++;
      }
      if (cs.alerts.indexOf(a.id) < 0) cs.alerts.push(a.id);
      if (K.sevRank(a.severity) > K.sevRank(cs.severity)) cs.severity = a.severity;
    });
    return res;
  }
  K.mergeNew = function (st, scn, ids, o, at, by) {
    var alerts = ids.map(function (id) { return K.alert(scn, id); }).filter(Boolean);
    if (!alerts.length) return { error: 'No alert selected.' };
    var name = String(o.title || '').trim();
    if (name.length < 4) return { error: 'Give the new case a title.' };
    var note = String(o.note || '').trim();
    var desc = '*Alert escalated by ' + by + (note ? ' with the following note*\n\n' + note : '*') + '\n\n';
    desc += alerts.map(function (a) { return '### ' + (alerts.length > 1 ? 'Alert #' + a.id + ' description' : 'Alert description') + '\n\n' + (a.description || ''); }).join('\n\n');
    var sev = 'Unspecified';
    alerts.forEach(function (a) { if (K.sevRank(a.severity) > K.sevRank(sev)) sev = a.severity; });
    var cs = K.newCase(st, { name: name, template: o.template, description: desc, severity: sev, tags: o.tags || [], socId: alerts[0].sourceRef || String(alerts[0].id), customer: alerts[0].customer || scn.customer || '', owner: by }, at, by);
    var res = importAlerts(st, scn, cs, alerts, o, at, by);
    alerts.forEach(function (a) { var s = st.alerts[a.id]; s.status = 'Escalated'; s.caseId = cs.id; if (!s.owner) s.owner = by; K.act(st, at, by, 'Alert #' + a.id + ' escalated into case #' + cs.id, cs.id); });
    res.caseId = cs.id; res.case = cs;
    return res;
  };
  K.mergeExisting = function (st, scn, ids, caseId, o, at, by) {
    var cs = K.getCase(st, caseId);
    if (!cs) return { error: 'Select a case.' };
    if (cs.closed) return { error: 'Case #' + cs.id + ' is closed. Reopen it before merging alerts into it.' };
    var alerts = ids.map(function (id) { return K.alert(scn, id); }).filter(Boolean);
    if (!alerts.length) return { error: 'No alert selected.' };
    var note = String(o.note || '').trim();
    alerts.forEach(function (a) { cs.description += '\n\n### Alert #' + a.id + ' merged by ' + by + '\n\n' + (note ? '*' + note + '*\n\n' : '') + (a.description || ''); });
    var res = importAlerts(st, scn, cs, alerts, o, at, by);
    (o.tags || []).forEach(function (t) { if (cs.tags.indexOf(t) < 0) cs.tags.push(t); });
    alerts.forEach(function (a) { var s = st.alerts[a.id]; s.status = 'Merged'; s.caseId = cs.id; if (!s.owner) s.owner = by; K.act(st, at, by, 'Alert #' + a.id + ' merged into case #' + cs.id, cs.id); });
    res.caseId = cs.id; res.case = cs;
    return res;
  };
  K.updateCase = function (cs, f) {
    var ch = [];
    if (f.name != null && String(f.name).trim().length < 4) return { error: 'The case name is too short.' };
    if (f.classification && K.classKeys().indexOf(f.classification) < 0) return { error: 'Unknown classification.' };
    if (f.outcome && K.OUTCOMES.indexOf(f.outcome) < 0) return { error: 'Unknown outcome.' };
    if (f.severity && K.SEVERITIES.indexOf(f.severity) < 0) return { error: 'Unknown severity.' };
    if (f.state && K.STATES.indexOf(f.state) < 0) return { error: 'Unknown state.' };
    ['name', 'socId', 'customer', 'classification', 'state', 'severity', 'owner', 'reviewer', 'outcome', 'description'].forEach(function (k) {
      if (f[k] == null) return;
      var v = k === 'name' ? String(f[k]).trim() : f[k];
      if (cs[k] !== v) { cs[k] = v; ch.push(k); }
    });
    if (f.tags && f.tags.join(',') !== cs.tags.join(',')) { cs.tags = f.tags.slice(); ch.push('tags'); }
    return { changed: ch };
  };
  K.closeCase = function (st, cs, f, at, by) {
    if (cs.closed) return { error: 'Case #' + cs.id + ' is already closed.' };
    if (!f.classification) return { error: 'Select a classification before closing.' };
    if (!f.outcome || f.outcome === 'Unknown') return { error: 'Select an outcome other than Unknown before closing.' };
    if (String(f.note || '').trim().length < 20) return { error: 'Write a closing note of at least one full sentence.' };
    var r = K.updateCase(cs, { classification: f.classification, outcome: f.outcome, severity: f.severity || cs.severity });
    if (r.error) return r;
    cs.closed = at; cs.state = 'Closed'; cs.closeNote = String(f.note).trim();
    K.act(st, at, by, 'Case #' + cs.id + ' closed: ' + K.classLabel(cs.classification) + ' / ' + cs.outcome, cs.id);
    return { ok: true };
  };
  K.reopenCase = function (st, cs, at, by) {
    if (!cs.closed) return { error: 'Case #' + cs.id + ' is not closed.' };
    cs.closed = null; cs.state = 'Open';
    K.act(st, at, by, 'Case #' + cs.id + ' reopened', cs.id);
    return { ok: true };
  };
  K.alertView = function (scn, st, a) { var s = st.alerts[a.id] || {}; return { a: a, status: s.status || 'New', owner: s.owner || '', resolution: s.resolution || '', note: s.note || '', caseId: s.caseId || null, tags: s.tags || a.tags || [], created: a.created || a.sourceTime }; };
  K.filterAlerts = function (scn, st, f, me) {
    f = f || {};
    var q = String(f.title || '').toLowerCase();
    return (scn.alerts || []).map(function (a) { return K.alertView(scn, st, a); }).filter(function (v) {
      var a = v.a;
      if (q && (a.title + ' ' + (a.description || '') + ' #' + a.id + ' ' + (a.uuid || '')).toLowerCase().indexOf(q) < 0) return false;
      if (f.severity && a.severity !== f.severity) return false;
      if (f.status && v.status !== f.status) return false;
      if (f.source && a.source !== f.source) return false;
      if (f.owner === '__none' && v.owner) return false;
      if (f.owner && f.owner !== '__none' && v.owner !== f.owner) return false;
      if (f.resolution === '__none' && v.resolution) return false;
      if (f.resolution && f.resolution !== '__none' && v.resolution !== f.resolution) return false;
      if (f.tag && v.tags.join(' ').toLowerCase().indexOf(String(f.tag).toLowerCase()) < 0) return false;
      if (f.preset === 'new' && v.status !== 'New') return false;
      if (f.preset === 'mine' && v.owner !== me) return false;
      if (f.preset === 'open' && K.isDone(v.status)) return false;
      if (f.preset === 'hpu' && !(K.sevRank(a.severity) >= 4 && (!v.owner || v.status === 'New'))) return false;
      return true;
    });
  };
  K.stats = function (scn, st, nowIso, me) {
    var now = Date.parse(nowIso), H = 3600000;
    var views = (scn.alerts || []).map(function (a) { return K.alertView(scn, st, a); });
    function inWin(v, h) { var t = Date.parse(v.created); return t <= now && now - t <= h * H; }
    function cnt(fn) { return views.filter(fn).length; }
    var hpu = function (v) { return K.sevRank(v.a.severity) >= 4 && (!v.owner || v.status === 'New'); };
    var r = {
      alerts: views.length,
      queue: cnt(function (v) { return !K.isDone(v.status); }),
      hpu2: cnt(function (v) { return hpu(v) && inWin(v, 2); }), hpu24: cnt(function (v) { return hpu(v) && inWin(v, 24); }),
      new2: cnt(function (v) { return v.status === 'New' && inWin(v, 2); }), new24: cnt(function (v) { return v.status === 'New' && inWin(v, 24); }), new48: cnt(function (v) { return v.status === 'New' && inWin(v, 48); }),
      un2: cnt(function (v) { return !v.owner && inWin(v, 2); }), un24: cnt(function (v) { return !v.owner && inWin(v, 24); }), un48: cnt(function (v) { return !v.owner && inWin(v, 48); }),
      resUnset: cnt(function (v) { return !v.resolution || v.resolution === 'Unknown'; }), statusNew: cnt(function (v) { return v.status === 'New'; }),
      assignedToMe: cnt(function (v) { return v.owner === me && !K.isDone(v.status); }),
      bySeverity: {}, byStatus: {}, byResolution: {}
    };
    views.forEach(function (v) {
      r.bySeverity[v.a.severity] = (r.bySeverity[v.a.severity] || 0) + 1;
      r.byStatus[v.status] = (r.byStatus[v.status] || 0) + 1;
      var res = v.resolution || 'Unspecified';
      r.byResolution[res] = (r.byResolution[res] || 0) + 1;
    });
    var open = st.cases.filter(function (c) { return !c.closed; });
    r.casesOpen = open.length; r.casesAll = st.cases.length;
    r.casesResolved = st.cases.length - open.length;
    r.myCases = open.filter(function (c) { return c.owner === me; }).length;
    r.myTasks = 0;
    open.forEach(function (c) { c.tasks.forEach(function (t) { if (t.assignee === me && t.status !== 'Done' && t.status !== 'Canceled') r.myTasks++; }); });
    r.fpCases = st.cases.filter(function (c) { return c.closed && c.outcome === 'False Positive'; }).length;
    var closed = st.cases.filter(function (c) { return c.closed && c.opened; });
    r.mttr = closed.length ? closed.reduce(function (s, c) { return s + Math.max(0, Date.parse(c.closed) - Date.parse(c.opened)); }, 0) / closed.length / H : null;
    r.caseSeverity = {};
    st.cases.forEach(function (c) { r.caseSeverity[c.severity] = (r.caseSeverity[c.severity] || 0) + 1; });
    return r;
  };

  K.fmtIris = function (iso) {
    var d = new Date(Date.parse(iso));
    if (!iso || isNaN(d.getTime())) return '';
    var h = d.getUTCHours();
    return pad(d.getUTCMonth() + 1) + '/' + pad(d.getUTCDate()) + '/' + d.getUTCFullYear() + ', ' + (h % 12 || 12) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' ' + (h < 12 ? 'AM' : 'PM') + ' UTC';
  };
  K.fmtTs = function (iso) { return iso ? String(iso).replace('T', ' ').replace(/(\.\d+)?Z$/, '') + ' UTC' : ''; };
  K.fmtDay = function (iso) { return iso ? String(iso).slice(0, 10) : ''; };

  function inlineMd(s) {
    return String(s).split('`').map(function (part, i) {
      if (i % 2) return '<code>' + esc(part) + '</code>';
      return esc(part).replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[\s(])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>').replace(/(^|[\s(])_([^_\s][^_]*)_/g, '$1<em>$2</em>');
    }).join('');
  }
  K.md = function (src) {
    var lines = String(src || '').replace(/\r/g, '').split('\n'), out = [], para = [], list = null, code = null;
    function paraHtml() { return '<p>' + para.map(inlineMd).join('<br>') + '</p>'; }
    function flush() { if (para.length) { out.push(paraHtml()); para = []; } if (list) { out.push('</' + list + '>'); list = null; } }
    lines.forEach(function (ln) {
      if (code !== null) { if (/^\s*```/.test(ln)) { out.push('<pre>' + esc(code.join('\n')) + '</pre>'); code = null; } else code.push(ln); return; }
      if (/^\s*```/.test(ln)) { flush(); code = []; return; }
      var m;
      if ((m = /^(#{1,6})\s+(.*)$/.exec(ln))) { flush(); var lv = Math.min(6, m[1].length + 2); out.push('<h' + lv + '>' + inlineMd(m[2]) + '</h' + lv + '>'); return; }
      if ((m = /^\s*[-*+]\s+(.*)$/.exec(ln)) || (m = /^\s*\d+[.)]\s+(.*)$/.exec(ln))) {
        var kind = /^\s*\d/.test(ln) ? 'ol' : 'ul';
        if (para.length) { out.push(paraHtml()); para = []; }
        if (list !== kind) { if (list) out.push('</' + list + '>'); out.push('<' + kind + '>'); list = kind; }
        out.push('<li>' + inlineMd(m[1]) + '</li>'); return;
      }
      if (!ln.trim()) { flush(); return; }
      if (list) { out.push('</' + list + '>'); list = null; }
      para.push(ln.trim());
    });
    if (code !== null) out.push('<pre>' + esc(code.join('\n')) + '</pre>');
    flush();
    return out.join('');
  };

  if (!T) return;

  var SVG = {
    home: '<path d="M2 7.5L8 2.5l6 5M3.5 6.5V14h3.5v-4h2v4h3.5V6.5" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    stats: '<path d="M8 1.8A6.2 6.2 0 1 0 14.2 8H8z" fill="currentColor" opacity=".9"/><path d="M9.5 0.8v5.7h5.7A5.7 5.7 0 0 0 9.5 0.8z" fill="currentColor" opacity=".55"/>',
    dash: '<path d="M1.5 14.5h13M2.5 12l3.5-4.5 3 2.5 4.5-6" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    overview: '<circle cx="8" cy="3.2" r="1.8" fill="currentColor"/><path d="M8 5.5v5M5 8h6M3 14.5h10l-1.5-3h-7z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    case: '<circle cx="8" cy="8" r="1.6" fill="currentColor"/><circle cx="2.5" cy="3" r="1.3" fill="none" stroke="currentColor"/><circle cx="13.5" cy="3" r="1.3" fill="none" stroke="currentColor"/><circle cx="2.5" cy="13" r="1.3" fill="none" stroke="currentColor"/><circle cx="13.5" cy="13" r="1.3" fill="none" stroke="currentColor"/><path d="M3.5 4l3.3 3M12.5 4l-3.3 3M3.5 12l3.3-3M12.5 12l-3.3-3" stroke="currentColor"/>',
    alert: '<path d="M8 1.8a4 4 0 0 0-4 4v3.4L2.6 11.5h10.8L12 9.2V5.8a4 4 0 0 0-4-4zM6.4 13a1.6 1.6 0 0 0 3.2 0" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    search: '<circle cx="6.8" cy="6.8" r="4.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.2 10.2l4 4" stroke="currentColor" stroke-width="1.6"/>',
    activity: '<path d="M3.5 1.5h6l3 3v10h-9z M9.5 1.5v3h3M5.5 8h5M5.5 10.5h5" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    dim: '<rect x="1.5" y="3.5" width="10" height="8" rx="1" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M4.5 1.5h10v8" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    folder: '<path d="M1.5 3.5h4.5l1.5 1.5h7v8.5h-13z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    sliders: '<path d="M3.5 1.5v13M8 1.5v13M12.5 1.5v13" stroke="currentColor" stroke-width="1.1"/><rect x="2" y="9" width="3" height="2" fill="currentColor"/><rect x="6.5" y="4" width="3" height="2" fill="currentColor"/><rect x="11" y="10.5" width="3" height="2" fill="currentColor"/>',
    help: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M6.2 6.2a1.9 1.9 0 1 1 2.6 1.8c-.6.3-.8.7-.8 1.4M8 11.2v.8" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    swap: '<path d="M2.5 6.5A5.5 5.5 0 0 1 12.6 4.3M13.5 9.5A5.5 5.5 0 0 1 3.4 11.7" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M12.8 1.6v3h-3M3.2 14.4v-3h3" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    tasks: '<rect x="1.5" y="1.5" width="13" height="13" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M4.5 8.2l2.4 2.4 4.6-5" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    db: '<ellipse cx="8" cy="3.5" rx="5.5" ry="2" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M2.5 3.5v9c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2v-9M2.5 8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    plus: '<path d="M8 2v12M2 8h12" stroke="currentColor" stroke-width="1.6"/>',
    apps: '<g fill="currentColor"><circle cx="3" cy="3" r="1.4"/><circle cx="8" cy="3" r="1.4"/><circle cx="13" cy="3" r="1.4"/><circle cx="3" cy="8" r="1.4"/><circle cx="8" cy="8" r="1.4"/><circle cx="13" cy="8" r="1.4"/><circle cx="3" cy="13" r="1.4"/><circle cx="8" cy="13" r="1.4"/><circle cx="13" cy="13" r="1.4"/></g>',
    burger: '<path d="M1.5 3.5h13M1.5 8h13M1.5 12.5h13" stroke="currentColor" stroke-width="1.6"/>',
    bolt: '<path d="M9.5 1L3.5 9h4l-1 6 6-8h-4z" fill="currentColor"/>',
    cal: '<rect x="1.5" y="2.5" width="13" height="12" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M1.5 6h13M5 1v3M11 1v3" stroke="currentColor" stroke-width="1.3"/>',
    cloud: '<path d="M4.5 13h7.5a3 3 0 0 0 .3-6 4.3 4.3 0 0 0-8.3.9A2.6 2.6 0 0 0 4.5 13z" fill="currentColor"/>',
    customer: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.2"/><circle cx="8" cy="6.5" r="2.1" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M4 12.5a4.5 4.5 0 0 1 8 0" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    user: '<circle cx="8" cy="5" r="3" fill="currentColor"/><path d="M2 15a6 6 0 0 1 12 0z" fill="currentColor"/>',
    tag: '<path d="M1.5 8.5V2h6.5l6.5 6.5-6 6zM4.8 5.3h.1" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    link: '<path d="M6.5 9.5l3-3M5 7.5l-1.8 1.8a2.4 2.4 0 0 0 3.4 3.4L8.5 11M11 8.5l1.8-1.8a2.4 2.4 0 0 0-3.4-3.4L7.5 5" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    comment: '<path d="M2 3h9v6H6l-3 2.5V9H2z" fill="currentColor"/><path d="M12 5.5h2V11h-1v2l-2.5-2H6.5" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    pencil: '<path d="M2.5 13.5l.6-3L10.8 2.8l2.4 2.4-7.7 7.7z" fill="currentColor"/>',
    kebab: '<g fill="currentColor"><circle cx="8" cy="3" r="1.4"/><circle cx="8" cy="8" r="1.4"/><circle cx="8" cy="13" r="1.4"/></g>',
    shield: '<path d="M8 1.5l5.5 2v4.3c0 3.3-2.3 5.7-5.5 6.7-3.2-1-5.5-3.4-5.5-6.7V3.5z" fill="currentColor"/>',
    hand: '<path d="M5 8.5V4a1 1 0 0 1 2 0v3.5V2.8a1 1 0 0 1 2 0v4.7V3.5a1 1 0 0 1 2 0v5.5l.6-1.2a1 1 0 0 1 1.8.9L11.5 13a3 3 0 0 1-2.7 1.6H7.5A3 3 0 0 1 4.6 12.4L3.3 9.3a1 1 0 0 1 1.7-.8z" fill="currentColor"/>',
    sort: '<path d="M4 2v12M1.5 4.5L4 2l2.5 2.5M9 4h5.5M9 8h4M9 12h2.5" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    x: '<path d="M3.5 3.5l9 9M12.5 3.5l-9 9" stroke="currentColor" stroke-width="1.6"/>',
    check: '<path d="M2.2 8.6l3.7 3.7 7.9-8.6" fill="none" stroke="currentColor" stroke-width="2"/>',
    caret: '<path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6"/>',
    refresh: '<path d="M13.5 8A5.5 5.5 0 1 1 11.9 4.1M12.5 1.5v3h-3" fill="none" stroke="currentColor" stroke-width="1.4"/>'
  };
  function ic(n, cls) { return '<svg class="irc-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + SVG[n] + '</svg>'; }
  function sevCls(s) { return 'irc-sev-' + String(s || 'Unspecified').toLowerCase(); }
  function stCls(s) { return 'irc-st-' + String(s || '').toLowerCase().replace(/[^a-z]+/g, ''); }
  function opt(v, cur, label) { return '<option value="' + esc(v) + '"' + (String(v) === String(cur) ? ' selected' : '') + '>' + esc(label == null ? v : label) + '</option>'; }
  function tagChips(tags) { return (tags || []).map(function (t) { return '<span class="irc-tagpill">' + ic('tag') + esc(t) + '</span>'; }).join(''); }
  function tagEditor(name, tags) {
    return '<div class="irc-taged" data-taged="' + esc(name) + '">' + (tags || []).map(function (t) { return '<span class="irc-tagchip" data-tag="' + esc(t) + '">' + esc(t) + '<button type="button" data-act="tagrm" aria-label="Remove tag ' + esc(t) + '">&times;</button></span>'; }).join('') + '<input type="text" class="irc-taginp" placeholder="Type here" aria-label="Add a tag, then press Enter"></div>';
  }
  function readTags(form, name) {
    var box = form.querySelector('[data-taged="' + name + '"]'), out = [];
    if (!box) return out;
    Array.prototype.forEach.call(box.querySelectorAll('[data-tag]'), function (el) { var v = el.getAttribute('data-tag'); if (out.indexOf(v) < 0) out.push(v); });
    var inp = box.querySelector('.irc-taginp');
    if (inp && inp.value.trim()) inp.value.split(',').forEach(function (v) { v = v.trim(); if (v && out.indexOf(v) < 0) out.push(v); });
    return out;
  }
  function tlpPill(t) { return '<span class="irc-tlp irc-tlp-' + String(t).replace('+', '-') + '">TLP:' + esc(String(t).toUpperCase()) + '</span>'; }

  function render(host, params) {
    host.innerHTML = '<div class="irc-app"><div class="irc-pad">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('ircase', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('ircase', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }
  function startScreen(host, params) {
    T.loadCatalog('ircase').then(function (list) {
      var h = '<div class="irc-app irc-start"><div class="irc-top"><div class="irc-brand">Kestrel IR Case Desk</div></div><div class="irc-pad"><div class="irc-card"><div class="irc-cardh"><h2 class="irc-h2">Practice scenarios</h2></div><div class="irc-cardb"><p class="irc-muted">Each scenario has its own alert queue and cases. Everything you change is saved per scenario, and Reset scenario puts it back to the start.</p><div class="irc-cat">';
      if (!list.length) h += '<p class="irc-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="irc-catitem" href="' + esc(T.href('ircase', { scenario: c.id, back: params.back })) + '"><span class="irc-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="irc-muted">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario, st = T.state('ircase', sid);
    var ME = scn.user || 'You';
    if (!st.v) { var fresh = K.init(scn); for (var k0 in fresh) st[k0] = fresh[k0]; T.saveState(); T.log('ircase', 'open scenario', sid); }
    var users = scn.users || [ME, 'Marcus Chen', 'Dana Whitfield'];
    var ui = { view: params.view || 'home', tab: 'summary', f: {}, filterOpen: false, selMode: false, sel: {}, sortAsc: false, expandAll: false, expanded: {}, perPage: 10, page: 0, drawer: null, modal: null, menu: null, side: true, editSummary: false, noteSel: null, tlq: '', userMenu: false };

    if (ui.view === 'alerts' && st.done && !st.done.alerts) { st.done.alerts = 1; T.saveState(); }
    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function now() { return new Date(Date.parse(scn.now || '2027-01-11T15:00:00Z') + Math.max(0, Date.now() - (st.clockStart || Date.now()))).toISOString().replace(/\.\d+Z$/, 'Z'); }
    function ctxCase() { return K.getCase(st, st.ctx); }
    function log(a, d) { T.log('ircase', a, d); }

    var toastT, toastEl = null;
    function toast(msg, kind) {
      var t = toastEl;
      if (!t) { t = toastEl = document.createElement('div'); t.setAttribute('role', 'status'); }
      if (t.parentNode !== host) host.appendChild(t);
      t.className = 'irc-toast' + (kind === 'ok' ? ' irc-toast-ok' : kind === 'err' ? ' irc-toast-err' : '');
      t.innerHTML = (kind === 'ok' ? ic('check') : '') + '<span>' + esc(msg) + '</span>';
      t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 3200);
    }
    function nyi(what) { toast(what + ': not part of this lab.'); }

    function draw() {
      var cs = ctxCase(), inCase = ui.view === 'case' && cs;
      var h = '<div class="irc-app' + (ui.side ? '' : ' irc-sidetoggled') + '">';
      h += '<header class="irc-top"><div class="irc-brand">Kestrel IR Case Desk</div><button type="button" class="irc-tbtn irc-burger" data-act="burger" title="Toggle sidebar" aria-label="Toggle sidebar">' + ic('burger') + '</button>';
      if (inCase) {
        h += '<nav class="irc-ctabs" aria-label="Case sections"><span class="irc-cnum">#' + cs.id + '</span>' + [['summary', 'Summary'], ['notes', 'Notes'], ['assets', 'Assets'], ['ioc', 'IOC'], ['timeline', 'Timeline'], ['graph', 'Graph'], ['tasks', 'Tasks'], ['evidence', 'Evidence']].map(function (t) { return '<button type="button" class="irc-ctab' + (ui.tab === t[0] ? ' irc-on' : '') + '" data-act="tab" data-t="' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</nav>';
      } else {
        h += '<button type="button" class="irc-ctx" data-act="gocase" title="Open the current case">' + ic('case') + '<span>' + (cs ? '#' + cs.id + ' - ' + esc(cs.name) : 'No case selected') + '</span></button>';
      }
      h += '<span class="irc-grow"></span><div class="irc-topicons"><button type="button" class="irc-tbtn" data-act="switch" title="Switch case" aria-label="Switch case">' + ic('swap') + '</button><button type="button" class="irc-tbtn" data-act="nyi" data-what="My tasks" title="My tasks" aria-label="My tasks">' + ic('tasks') + '</button><button type="button" class="irc-tbtn" data-act="nyi" data-what="DIM tasks" title="DIM tasks" aria-label="DIM tasks">' + ic('db') + '</button><button type="button" class="irc-tbtn" data-act="newcase" title="Create new case" aria-label="Create new case">' + ic('plus') + '</button><button type="button" class="irc-tbtn" data-act="nyi" data-what="Modules" title="Modules" aria-label="Modules">' + ic('apps') + '</button></div></header>';
      h += '<div class="irc-shell">' + sidebar() + '<main class="irc-main">' + guideBox();
      if (ui.view === 'home') h += viewHome();
      else if (ui.view === 'stats') h += viewStats();
      else if (ui.view === 'alerts') h += viewAlerts();
      else if (ui.view === 'manage') h += viewManage();
      else if (ui.view === 'activities') h += viewActivities();
      else if (inCase) h += viewCase(cs);
      else h += viewAlerts();
      h += '</main></div>';
      if (ui.drawer != null) h += drawerHtml();
      if (ui.modal) h += modalHtml();
      h += '</div>';
      var scroller = host.querySelector('.irc-main'), y = scroller ? scroller.scrollTop : 0;
      host.innerHTML = h;
      if (toastEl) host.appendChild(toastEl);
      var sc2 = host.querySelector('.irc-main');
      if (sc2 && ui.keepScroll) sc2.scrollTop = y;
      ui.keepScroll = true;
    }
    function go(view) { ui.view = view; ui.drawer = null; ui.menu = null; ui.keepScroll = false; ui.editSummary = false; if (window.innerWidth < 760) ui.side = false; draw(); }

    function sidebar() {
      function item(v, label, icon, act) { var on = ui.view === v; return '<button type="button" class="irc-navi' + (on ? ' irc-on' : '') + '" data-act="' + (act || 'nav') + '" data-v="' + v + '" data-what="' + label + '">' + ic(icon) + '<span>' + label + '</span></button>'; }
      var h = '<aside class="irc-side" aria-label="Main navigation"><div class="irc-user"><span class="irc-av">' + ic('user') + '</span><div class="irc-uname"><strong>' + esc(ME) + '</strong><span>' + esc(K.fmtIris(now()).replace(' UTC', '')) + ' UTC</span></div><button type="button" class="irc-tbtn irc-ucaret" data-act="usermenu" aria-label="User menu" title="User menu">' + ic('caret') + '</button>';
      if (ui.userMenu) h += '<div class="irc-menu irc-umenu"><a href="' + esc(T.href('ircase', { back: params.back })) + '">Change scenario</a><button type="button" data-act="reset">Reset scenario</button></div>';
      h += '</div><div class="irc-navlist">';
      h += item('home', 'Home', 'home') + item('stats', 'Statistics', 'stats') + item('dash', 'Dashboards', 'dash', 'nyi') + item('overview', 'Overview', 'overview', 'nyi');
      h += '<div class="irc-sec">Investigation</div>' + item('case', 'Case', 'case', 'gocase') + item('alerts', 'Alerts', 'alert') + item('search', 'Search', 'search', 'nyi') + item('activities', 'Activities', 'activity') + item('dimtasks', 'DIM Tasks', 'dim', 'nyi');
      h += '<div class="irc-sec">Manage</div>' + item('manage', 'Manage cases', 'folder') + item('advanced', 'Advanced', 'sliders', 'nyi') + item('help', 'Help', 'help', 'nyi');
      h += '</div><div class="irc-sidefoot">Kestrel SOC<br>IR Case Desk (training simulation)</div></aside>';
      return h;
    }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var done = scn.guide.filter(function (g) { return g.check && st.done[g.check]; }).length;
      var open = ui.guideOpen == null ? done < scn.guide.length : ui.guideOpen;
      return '<details class="irc-guide"' + (open ? ' open' : '') + '><summary data-act="guidetoggle"><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="irc-muted">' + done + ' of ' + scn.guide.length + ' done</span><span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-sm" data-act="reset">Reset scenario</button></summary>' + (scn.intro ? '<p>' + esc(scn.intro) + '</p>' : '') + '<ol>' + scn.guide.map(function (g) { return '<li class="' + (g.check && st.done[g.check] ? 'irc-gdone' : '') + '">' + esc(g.text) + '</li>'; }).join('') + '</ol></details>';
    }

    function viewHome() {
      var s = K.stats(scn, st, now(), ME);
      var h = '<div class="irc-band"><h1 class="irc-bandh">Dashboard</h1><button type="button" class="irc-btn irc-btn-ghostw" data-act="newcase">' + ic('plus') + ' Create new case</button></div>';
      h += '<div class="irc-card irc-tiles"><div class="irc-tile">' + ic('activity', 'irc-tic irc-tic-g') + '<div><span>Cases (open / all)</span><strong>' + s.casesOpen + ' / ' + s.casesAll + '</strong></div></div><div class="irc-tile">' + ic('folder', 'irc-tic irc-tic-o') + '<div><span>Attributed open cases</span><strong>' + s.myCases + '</strong></div></div><div class="irc-tile">' + ic('tasks', 'irc-tic irc-tic-g') + '<div><span>Attributed open tasks</span><strong>' + s.myTasks + '</strong></div></div><div class="irc-tile">' + ic('alert', 'irc-tic irc-tic-g') + '<div><a href="#" data-act="mine" class="irc-tlink">Assigned alerts ' + ic('link') + '</a><strong>' + s.assignedToMe + '</strong></div></div></div>';
      var mine = st.cases.filter(function (c) { return !c.closed && c.owner === ME; });
      h += '<div class="irc-card"><div class="irc-cardh"><h3>Attributed open cases</h3></div><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Case</th><th>Description</th><th>Customer</th><th>Opening date</th><th>Tags</th></tr></thead><tbody>';
      if (!mine.length) h += '<tr><td colspan="5" class="irc-empty">No data available in table</td></tr>';
      mine.forEach(function (c) { h += '<tr><td><a href="#" data-act="opencase" data-id="' + c.id + '">#' + c.id + ' - ' + esc(c.name) + '</a></td><td class="irc-clip">' + esc(String(c.description).replace(/[#*_`]/g, '').slice(0, 110)) + '</td><td>' + esc(c.customer) + '</td><td>' + esc(K.fmtDay(c.opened)) + '</td><td>' + tagChips(c.tags) + '</td></tr>'; });
      h += '</tbody></table></div></div>';
      var tasks = [];
      st.cases.forEach(function (c) { if (!c.closed) c.tasks.forEach(function (t) { if (t.assignee === ME && t.status !== 'Done' && t.status !== 'Canceled') tasks.push([c, t]); }); });
      h += '<div class="irc-card"><div class="irc-cardh"><h3>Attributed open tasks</h3></div><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Title</th><th>Description</th><th>Status</th><th>Case</th><th>Last update</th><th>Tags</th></tr></thead><tbody>';
      if (!tasks.length) h += '<tr><td colspan="6" class="irc-empty">No data available in table</td></tr>';
      tasks.forEach(function (p) { h += '<tr><td>' + esc(p[1].title) + '</td><td>' + esc(p[1].description) + '</td><td><span class="irc-pill ' + stCls(p[1].status) + '">' + esc(p[1].status) + '</span></td><td><a href="#" data-act="opencase" data-id="' + p[0].id + '" data-t="tasks">#' + p[0].id + '</a></td><td>' + esc(K.fmtDay(p[1].updated)) + '</td><td>' + tagChips(p[1].tags) + '</td></tr>'; });
      h += '</tbody></table></div></div>';
      h += '<div class="irc-card"><div class="irc-cardh"><h3>Global tasks</h3><span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-sm" data-act="nyi" data-what="Add global task">Add global task</button><button type="button" class="irc-btn irc-btn-sm" data-act="refresh">Refresh</button></div><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Title</th><th>Description</th><th>Status</th><th>Assigned to</th><th>Last update</th><th>Tags</th></tr></thead><tbody><tr><td colspan="6" class="irc-empty">No data available in table</td></tr></tbody></table></div></div>';
      return h;
    }

    function breakdown(title, map, total, order) {
      var keys = Object.keys(map);
      if (order) keys.sort(function (a, b) { return order.indexOf(b) - order.indexOf(a); });
      var h = '<div class="irc-card irc-stat"><div class="irc-stath">' + esc(title) + '</div>';
      if (!keys.length) h += '<p class="irc-muted">No data available</p>';
      keys.forEach(function (k) { var p = total ? Math.round(1000 * map[k] / total) / 10 : 0; h += '<div class="irc-bar"><span class="irc-barl">' + esc(k) + ' (' + map[k] + ' | ' + p.toFixed(1) + '%)</span><span class="irc-bart"><i class="' + sevCls(k) + ' ' + stCls(k) + '" style="width:' + p + '%"></i></span></div>'; });
      return h + '</div>';
    }
    function viewStats() {
      var s = K.stats(scn, st, now(), ME);
      mark('stats');
      var h = '<div class="irc-card"><div class="irc-cardh"><h3>Statistics filters</h3></div><div class="irc-cardb irc-sfilters"><label>Start<input type="text" placeholder="mm/dd/yyyy" disabled></label><label>End<input type="text" placeholder="mm/dd/yyyy" disabled></label><label>Customer<select disabled><option>All customers</option></select></label><label>Severity<select disabled><option>All severities</option></select></label><label>Case status<select disabled><option>All statuses</option></select></label><div class="irc-sfbtns"><button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="nyi" data-what="Statistics filters">Apply</button><button type="button" class="irc-btn irc-btn-sm" data-act="nyi" data-what="Statistics filters">Reset</button></div><div class="irc-presets"><span>Preset ranges</span>' + ['Last 15 minutes', 'Last hour', 'Last 12 hours', 'Last 7 days', 'Last 30 days', 'Last 90 days'].map(function (p) { return '<button type="button" class="irc-preset" data-act="nyi" data-what="Preset ranges">' + p + '</button>'; }).join('') + '</div></div></div>';
      h += '<h2 class="irc-sech">Alerts</h2><div class="irc-statgrid">';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Queue size</div><div class="irc-big">' + s.queue + '</div><div class="irc-muted">Alerts not closed, merged or escalated</div></div>';
      h += '<div class="irc-card irc-stat irc-hpu"><div class="irc-stath">High priority unattended</div><div class="irc-muted">Counts of critical/high alerts without an owner or remaining in status New.</div><div class="irc-kv"><span>Last 2h</span><strong>' + s.hpu2 + '</strong></div><div class="irc-kv"><span>Last 24h</span><strong>' + s.hpu24 + '</strong></div><button type="button" class="irc-btn irc-btn-sm" data-act="preset" data-v="hpu">Show these alerts</button></div>';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">New alerts</div><div class="irc-kv"><span>Last 2h</span><strong>' + s.new2 + '</strong></div><div class="irc-kv"><span>Last 24h</span><strong>' + s.new24 + '</strong></div><div class="irc-kv"><span>Last 48h</span><strong>' + s.new48 + '</strong></div></div>';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Unassigned alerts</div><div class="irc-kv"><span>Last 2h</span><strong>' + s.un2 + '</strong></div><div class="irc-kv"><span>Last 24h</span><strong>' + s.un24 + '</strong></div><div class="irc-kv"><span>Last 48h</span><strong>' + s.un48 + '</strong></div></div>';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Resolution unknown/unset</div><div class="irc-big">' + s.resUnset + '</div><div class="irc-muted">' + (s.alerts ? (100 * s.resUnset / s.alerts).toFixed(1) : '0.0') + '%</div></div>';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Status new</div><div class="irc-big">' + s.statusNew + '</div><div class="irc-muted">' + (s.alerts ? (100 * s.statusNew / s.alerts).toFixed(1) : '0.0') + '%</div></div>';
      h += breakdown('Alert severity', s.bySeverity, s.alerts, K.SEVERITIES) + breakdown('Alert status', s.byStatus, s.alerts) + breakdown('Alert resolution status', s.byResolution, s.alerts);
      h += '</div><h2 class="irc-sech">Cases <span class="irc-muted irc-small">Opened: ' + s.casesAll + ' | Resolved: ' + s.casesResolved + '</span></h2><div class="irc-statgrid">';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Mean time to respond</div><div class="irc-big">' + (s.mttr == null ? 'N/A' : s.mttr.toFixed(1) + ' h') + '</div><div class="irc-muted">Opening to closing, closed cases</div></div>';
      h += '<div class="irc-card irc-stat"><div class="irc-stath">Cases resolved</div><div class="irc-big">' + s.casesResolved + '</div></div><div class="irc-card irc-stat"><div class="irc-stath">Cases opened</div><div class="irc-big">' + s.casesAll + '</div></div><div class="irc-card irc-stat"><div class="irc-stath">False positive</div><div class="irc-big">' + s.fpCases + '</div><div class="irc-muted">Closed cases with outcome False Positive</div></div>';
      h += breakdown('Case severity', s.caseSeverity, s.casesAll, K.SEVERITIES) + '</div>';
      return h;
    }

    function sortedAlerts() {
      var f = ui.f;
      var list = K.filterAlerts(scn, st, f, ME);
      list.sort(function (x, y) { var a = x.created, b = y.created; var r = a < b ? -1 : a > b ? 1 : (x.a.id - y.a.id); return ui.sortAsc ? r : -r; });
      return list;
    }
    function selectedIds() { return Object.keys(ui.sel).filter(function (k) { return ui.sel[k]; }).map(function (k) { return isNaN(+k) ? k : +k; }); }
    function viewAlerts() {
      var list = sortedAlerts(), total = list.length;
      var pages = Math.max(1, Math.ceil(total / ui.perPage));
      if (ui.page >= pages) ui.page = pages - 1;
      var shown = list.slice(ui.page * ui.perPage, ui.page * ui.perPage + ui.perPage);
      var h = '<div class="irc-ahead-row"><h1 class="irc-h1">' + total + ' Alerts</h1></div>';
      h += '<div class="irc-abar"><button type="button" class="irc-btn' + (ui.filterOpen ? ' irc-btn-on' : '') + '" data-act="filtertoggle">Filter</button><select class="irc-sel" data-inp="preset" aria-label="Select preset filter">' + opt('', ui.f.preset || '', 'Select preset filter') + opt('new', ui.f.preset, 'New alerts') + opt('open', ui.f.preset, 'Open alerts (not closed, merged or escalated)') + opt('mine', ui.f.preset, 'Alerts assigned to me') + opt('hpu', ui.f.preset, 'High priority unattended') + '</select></div>';
      h += '<div class="irc-abar"><button type="button" class="irc-btn' + (ui.selMode ? ' irc-btn-on' : '') + '" data-act="selmode">Select</button><button type="button" class="irc-btn" data-act="sort" title="Sort by date (' + (ui.sortAsc ? 'oldest first' : 'newest first') + ')" aria-label="Sort by date">' + ic('sort') + '</button><button type="button" class="irc-btn" data-act="expandall">' + (ui.expandAll ? 'Collapse All' : 'Expand All') + '</button><button type="button" class="irc-btn" data-act="refresh">Refresh</button><label class="irc-perpage">Alerts per page: <select class="irc-sel" data-inp="perpage">' + [10, 20, 50, 100].map(function (n) { return opt(n, ui.perPage); }).join('') + '</select></label></div>';
      if (ui.filterOpen) h += filterPanel();
      if (ui.selMode) {
        var n = selectedIds().length;
        h += '<div class="irc-bulk"><span><strong>' + n + '</strong> selected</span><button type="button" class="irc-btn irc-btn-sm" data-act="selall">Select page</button><button type="button" class="irc-btn irc-btn-sm" data-act="selnone">Clear</button><span class="irc-grow"></span><button type="button" class="irc-abtn" data-act="merge" data-ids="sel"' + (n ? '' : ' disabled') + '>Merge</button><button type="button" class="irc-abtn" data-act="assignme" data-ids="sel"' + (n ? '' : ' disabled') + '>Assign to me</button><div class="irc-mwrap"><button type="button" class="irc-abtn" data-act="menu" data-m="status:sel"' + (n ? '' : ' disabled') + '>Set status ' + ic('caret') + '</button>' + (ui.menu === 'status:sel' ? statusMenu('sel') : '') + '</div><button type="button" class="irc-abtn irc-abtn-red" data-act="close" data-ids="sel" data-note="1"' + (n ? '' : ' disabled') + '>Close with note</button></div>';
      }
      if (!shown.length) h += '<div class="irc-card irc-empty">No alerts match the current filter.</div>';
      shown.forEach(function (v) { h += alertCard(v); });
      if (pages > 1) {
        h += '<div class="irc-pager">';
        for (var i = 0; i < pages; i++) h += '<button type="button" class="irc-pbtn' + (i === ui.page ? ' irc-on' : '') + '" data-act="page" data-v="' + i + '">' + (i + 1) + '</button>';
        h += '</div>';
      }
      return h;
    }
    function filterPanel() {
      var f = ui.f, srcs = [];
      (scn.alerts || []).forEach(function (a) { if (srcs.indexOf(a.source) < 0) srcs.push(a.source); });
      var h = '<form class="irc-card irc-fpanel" data-form="filter"><label>Title or text<input type="text" name="title" value="' + esc(f.title || '') + '"></label>';
      h += '<label>Severity<select name="severity">' + opt('', f.severity, 'Any') + K.SEVERITIES.map(function (s) { return opt(s, f.severity); }).join('') + '</select></label>';
      h += '<label>Status<select name="status">' + opt('', f.status, 'Any') + K.ALERT_STATUSES.map(function (s) { return opt(s, f.status); }).join('') + '</select></label>';
      h += '<label>Source<select name="source">' + opt('', f.source, 'Any') + srcs.map(function (s) { return opt(s, f.source); }).join('') + '</select></label>';
      h += '<label>Owner<select name="owner">' + opt('', f.owner, 'Any') + opt('__none', f.owner, 'Unassigned') + users.map(function (u) { return opt(u, f.owner); }).join('') + '</select></label>';
      h += '<label>Resolution status<select name="resolution">' + opt('', f.resolution, 'Any') + opt('__none', f.resolution, 'Unset') + K.RESOLUTIONS.map(function (s) { return opt(s, f.resolution); }).join('') + '</select></label>';
      h += '<label>Tags<input type="text" name="tag" value="' + esc(f.tag || '') + '"></label>';
      h += '<div class="irc-fbtns"><button type="submit" class="irc-btn irc-primary">Apply filter</button><button type="button" class="irc-btn" data-act="filterclear">Clear filter</button></div></form>';
      return h;
    }
    function statusMenu(target) {
      return '<div class="irc-menu">' + K.SET_STATUSES.map(function (s) { return '<button type="button" data-act="setstatus" data-ids="' + esc(target) + '" data-v="' + esc(s) + '">' + esc(s) + '</button>'; }).join('') + '</div>';
    }
    function assignMenu(target) {
      return '<div class="irc-menu"><button type="button" data-act="assign" data-ids="' + esc(target) + '" data-v="' + esc(ME) + '">Assign to me</button>' + users.filter(function (u) { return u !== ME; }).map(function (u) { return '<button type="button" data-act="assign" data-ids="' + esc(target) + '" data-v="' + esc(u) + '">' + esc(u) + '</button>'; }).join('') + '<button type="button" data-act="assign" data-ids="' + esc(target) + '" data-v="">Unassign</button></div>';
    }
    function alertCard(v) {
      var a = v.a, ex = ui.expandAll || ui.expanded[a.id], sel = ui.sel[a.id];
      var h = '<div class="irc-acard' + (ex ? ' irc-aexp' : '') + (sel ? ' irc-asel' : '') + '" data-aid="' + a.id + '">';
      h += '<div class="irc-atop">' + (ui.selMode ? '<input type="checkbox" class="irc-acheck" data-act="selone" data-id="' + a.id + '"' + (sel ? ' checked' : '') + ' aria-label="Select alert #' + a.id + '">' : '') + '<span class="irc-aav ' + sevCls(a.severity) + '">' + ic('shield') + '<i>' + ic('hand') + '</i></span><div class="irc-atitlewrap"><a href="#" class="irc-atitle" data-act="drawer" data-id="' + a.id + '">' + esc(a.title) + '</a><div class="irc-auuid">#' + a.id + ' - ' + esc(a.uuid || '') + '</div></div><div class="irc-aicons"><button type="button" class="irc-tbtn" data-act="drawer" data-id="' + a.id + '" data-sec="comments" title="Comments" aria-label="Comments">' + ic('comment') + '</button><button type="button" class="irc-tbtn" data-act="drawer" data-id="' + a.id + '" title="Edit / details" aria-label="Alert details">' + ic('pencil') + '</button><button type="button" class="irc-tbtn" data-act="drawer" data-id="' + a.id + '" title="More" aria-label="More">' + ic('kebab') + '</button></div></div>';
      h += '<div class="irc-aactions"><button type="button" class="irc-abtn" data-act="merge" data-ids="' + a.id + '">Merge</button><div class="irc-mwrap"><button type="button" class="irc-abtn" data-act="menu" data-m="assign:' + a.id + '">Assign ' + ic('caret') + '</button>' + (ui.menu === 'assign:' + a.id ? assignMenu(String(a.id)) : '') + '</div><div class="irc-mwrap"><button type="button" class="irc-abtn" data-act="menu" data-m="status:' + a.id + '">Set status ' + ic('caret') + '</button>' + (ui.menu === 'status:' + a.id ? statusMenu(String(a.id)) : '') + '</div>';
      if (v.status === 'Closed') h += '<button type="button" class="irc-abtn" data-act="setstatus" data-ids="' + a.id + '" data-v="In progress">Set in progress</button>';
      else h += '<button type="button" class="irc-abtn irc-abtn-red" data-act="close" data-ids="' + a.id + '" data-note="1">Close with note</button><button type="button" class="irc-abtn irc-abtn-red" data-act="close" data-ids="' + a.id + '">Close</button>';
      h += '</div><div class="irc-abody" data-act="expand" data-id="' + a.id + '">' + esc(a.description || '') + '</div>';
      if (ex) {
        if (a.mitre && a.mitre.ids && a.mitre.ids.length) h += '<div class="irc-amitre"><strong>MITRE</strong> ' + a.mitre.ids.map(function (m, i) { return '<span class="irc-mitre">' + esc(m) + (a.mitre.techniques && a.mitre.techniques[i] ? ' ' + esc(a.mitre.techniques[i]) : '') + '</span>'; }).join('') + '</div>';
        h += '<div class="irc-asec"><strong>IOCs</strong> ' + ((a.iocs || []).length ? a.iocs.map(function (o) { return '<span class="irc-ioc"><em>' + esc(o.type) + '</em> ' + esc(o.value) + '</span>'; }).join('') : '<span class="irc-muted">None</span>') + '</div>';
        h += '<div class="irc-asec"><strong>Assets</strong> ' + ((a.assets || []).length ? a.assets.map(function (o) { return '<span class="irc-ioc"><em>' + esc(o.type) + '</em> ' + esc(o.name) + (o.ip ? ' (' + esc(o.ip) + ')' : '') + '</span>'; }).join('') : '<span class="irc-muted">None</span>') + '</div>';
        h += '<details class="irc-raw"><summary>Source content</summary><pre>' + esc(typeof a.content === 'string' ? a.content : JSON.stringify(a.content || {}, null, 2)) + '</pre></details>';
      }
      if (v.caseId) h += '<a href="#" class="irc-alink" data-act="opencase" data-id="' + v.caseId + '">' + ic('link') + '#' + v.caseId + '</a>';
      h += '<div class="irc-achips"><span class="irc-pill ' + stCls(v.status) + '">' + esc(v.status) + '</span><span class="irc-chip">' + ic('cal') + esc(K.fmtIris(v.created)) + '</span><span class="irc-chip ' + sevCls(a.severity) + '">' + ic('bolt') + esc(a.severity) + '</span><span class="irc-chip">' + ic('cloud') + esc(a.source) + '</span><span class="irc-chip">' + ic('customer') + esc(a.customer || scn.customer || '') + '</span>' + (v.owner ? '<span class="irc-chip">' + ic('user') + esc(v.owner) + '</span>' : '') + (v.resolution ? '<span class="irc-pill irc-res">' + esc(v.resolution) + '</span>' : '') + tagChips(v.tags) + '</div>';
      return h + '</div>';
    }

    function drawerHtml() {
      var a = K.alert(scn, ui.drawer);
      if (!a) return '';
      var v = K.alertView(scn, st, a);
      mark('detail');
      var rows = [['Alert ID', '#' + a.id], ['UUID', a.uuid || ''], ['Status', v.status], ['Severity', a.severity], ['Owner', v.owner || 'Unassigned'], ['Source', a.source], ['Source reference', a.sourceRef || ''], ['Source event time', K.fmtIris(a.sourceTime || v.created)], ['Creation time', K.fmtIris(v.created)], ['Customer', a.customer || scn.customer || ''], ['Resolution status', v.resolution || 'Unset'], ['Linked case', v.caseId ? '#' + v.caseId : 'None']];
      var h = '<div class="irc-scrim" data-act="drawerclose"></div><aside class="irc-drawer" role="dialog" aria-label="Alert #' + a.id + ' details"><div class="irc-dhead"><div><div class="irc-dkick">Alert #' + a.id + '</div><h2>' + esc(a.title) + '</h2></div><button type="button" class="irc-tbtn" data-act="drawerclose" aria-label="Close">' + ic('x') + '</button></div><div class="irc-dbody">';
      h += '<div class="irc-dactions"><button type="button" class="irc-abtn" data-act="merge" data-ids="' + a.id + '">Merge</button>' + (v.owner !== ME ? '<button type="button" class="irc-abtn" data-act="assign" data-ids="' + a.id + '" data-v="' + esc(ME) + '">Assign to me</button>' : '') + (v.status !== 'Closed' ? '<button type="button" class="irc-abtn irc-abtn-red" data-act="close" data-ids="' + a.id + '" data-note="1">Close with note</button>' : '') + '</div>';
      h += '<table class="irc-kvtbl">' + rows.map(function (r) { return '<tr><th>' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '<tr><th>Tags</th><td>' + (tagChips(v.tags) || '<span class="irc-muted">None</span>') + '</td></tr></table>';
      h += '<h3 class="irc-dh">Description</h3><div class="irc-pre">' + esc(a.description || '') + '</div>';
      if (v.note) h += '<h3 class="irc-dh">Closing note</h3><div class="irc-pre">' + esc(v.note) + '</div>';
      if (a.mitre && a.mitre.ids && a.mitre.ids.length) h += '<h3 class="irc-dh">MITRE ATT&amp;CK</h3><table class="irc-tbl irc-tbl-s"><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th></tr></thead><tbody>' + a.mitre.ids.map(function (m, i) { return '<tr><td>' + esc(m) + '</td><td>' + esc((a.mitre.techniques || [])[i] || '') + '</td><td>' + esc((a.mitre.tactics || [])[i] || '') + '</td></tr>'; }).join('') + '</tbody></table>';
      h += '<h3 class="irc-dh">IOCs (' + (a.iocs || []).length + ')</h3><div class="irc-tblwrap"><table class="irc-tbl irc-tbl-s"><thead><tr><th>Value</th><th>Type</th><th>Description</th><th>TLP</th><th>Tags</th></tr></thead><tbody>' + ((a.iocs || []).length ? a.iocs.map(function (o) { return '<tr><td class="irc-mono">' + esc(o.value) + '</td><td>' + esc(o.type) + '</td><td>' + esc(o.description || '') + '</td><td>' + tlpPill(o.tlp || 'amber') + '</td><td>' + tagChips(o.tags) + '</td></tr>'; }).join('') : '<tr><td colspan="5" class="irc-empty">No IOCs</td></tr>') + '</tbody></table></div>';
      h += '<h3 class="irc-dh">Assets (' + (a.assets || []).length + ')</h3><div class="irc-tblwrap"><table class="irc-tbl irc-tbl-s"><thead><tr><th>Name</th><th>Type</th><th>IP</th><th>Description</th></tr></thead><tbody>' + ((a.assets || []).length ? a.assets.map(function (o) { return '<tr><td>' + esc(o.name) + '</td><td>' + esc(o.type) + '</td><td class="irc-mono">' + esc(o.ip || '') + '</td><td>' + esc(o.description || '') + '</td></tr>'; }).join('') : '<tr><td colspan="4" class="irc-empty">No assets</td></tr>') + '</tbody></table></div>';
      h += '<h3 class="irc-dh">Source content</h3><pre class="irc-code">' + esc(typeof a.content === 'string' ? a.content : JSON.stringify(a.content || {}, null, 2)) + '</pre>';
      h += '<h3 class="irc-dh" id="irc-comments">Comments</h3><p class="irc-muted">No comments yet. Comments are not part of this lab; use Close with note or the case Notes tab.</p>';
      return h + '</div></aside>';
    }

    function viewCase(cs) {
      var t = ui.tab;
      if (t === 'summary') return caseSummary(cs);
      if (t === 'notes') return caseNotes(cs);
      if (t === 'assets') return caseAssets(cs);
      if (t === 'ioc') return caseIocs(cs);
      if (t === 'timeline') return caseTimeline(cs);
      if (t === 'tasks') return caseTasks(cs);
      if (t === 'evidence') return caseEvidence(cs);
      return '<div class="irc-card"><div class="irc-cardb"><h3>Graph</h3><p class="irc-muted">The graph view (assets and IOCs linked by timeline events, drawn as a network) is not part of this lab. Use the Timeline tab to link events to assets and IOCs.</p></div></div>';
    }
    function caseSummary(cs) {
      var h = '<div class="irc-band irc-caseband"><div class="irc-cbmain"><h1 class="irc-bandh">#' + cs.id + ' - ' + esc(cs.name) + '</h1><div class="irc-cbmeta">Open on ' + esc(K.fmtDay(cs.opened)) + ' by ' + esc(cs.openedBy || '') + '<br>Owned by ' + esc(cs.owner || 'nobody') + (cs.closed ? '<br>Closed on ' + esc(K.fmtDay(cs.closed)) : '') + '</div></div><div class="irc-cbside"><div><span class="irc-pill ' + sevCls(cs.severity) + '">' + esc(cs.severity) + '</span><span class="irc-pill irc-outc">' + esc(cs.outcome) + '</span></div><div>Customer: ' + esc(cs.customer) + '</div><div>SOC ID: ' + esc(cs.socId || '-') + '</div></div></div>';
      h += '<div class="irc-cpills"><button type="button" class="irc-pill irc-statebtn ' + (cs.closed ? 'irc-st-closed' : 'irc-st-open') + '" data-act="casemgr" title="Case information">' + esc(cs.closed ? 'Closed' : 'Open') + '</button>' + (cs.state !== 'Open' && cs.state !== 'Closed' ? '<span class="irc-pill irc-st-inprogress">' + esc(cs.state) + '</span>' : '') + (cs.classification ? '<span class="irc-pill irc-classp">' + esc(K.classLabel(cs.classification)) + '</span>' : '<span class="irc-pill irc-classp irc-unset">Unclassified</span>') + '<span class="irc-pill irc-alertsp">' + cs.alerts.length + ' related alert' + (cs.alerts.length === 1 ? '' : 's') + '</span>' + tagChips(cs.tags) + '</div>';
      h += '<div class="irc-cbtns"><button type="button" class="irc-btn irc-btn-sm" data-act="casemgr">Manage</button><button type="button" class="irc-btn irc-btn-sm" data-act="nyi" data-what="Processors">Processors</button><button type="button" class="irc-btn irc-btn-sm" data-act="nyi" data-what="Pipelines">Pipelines</button><button type="button" class="irc-btn irc-btn-sm" data-act="nyi" data-what="Request review">Request review</button><button type="button" class="irc-btn irc-btn-sm irc-dark" data-act="nyi" data-what="Generate report">Generate report</button><button type="button" class="irc-btn irc-btn-sm irc-dark" data-act="nyi" data-what="Activity report">Activity report</button></div>';
      if (cs.closed) h += '<div class="irc-closedbar">This case is closed (' + esc(K.classLabel(cs.classification)) + ', outcome ' + esc(cs.outcome) + '). <button type="button" class="irc-btn irc-btn-sm" data-act="reopen">Reopen case</button></div>';
      h += '<div class="irc-card"><div class="irc-cardh"><h3>Case summary</h3><span class="irc-grow"></span>' + (ui.editSummary ? '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="sumsave">Save</button><button type="button" class="irc-btn irc-btn-sm" data-act="sumcancel">Cancel</button>' : '<span class="irc-pill irc-st-saved">Changes saved</span><button type="button" class="irc-btn irc-btn-sm" data-act="sumedit">Edit</button><button type="button" class="irc-btn irc-btn-sm" data-act="refresh">Refresh</button>') + '</div><div class="irc-cardb">';
      if (ui.editSummary) h += '<div class="irc-mdsplit"><textarea class="irc-mdin" data-inp="summary" aria-label="Case summary (Markdown)" rows="16">' + esc(cs.description) + '</textarea><div class="irc-md irc-mdprev">' + K.md(cs.description) + '</div></div><p class="irc-muted irc-small">Markdown: # heading, **bold**, *italic*, - list, `code`.</p>';
      else h += '<div class="irc-md">' + (cs.description ? K.md(cs.description) : '<p class="irc-muted">No summary yet. Select Edit.</p>') + '</div>';
      h += '</div></div>';
      if (cs.closeNote) h += '<div class="irc-card"><div class="irc-cardh"><h3>Closing note</h3></div><div class="irc-cardb"><div class="irc-pre">' + esc(cs.closeNote) + '</div></div></div>';
      return h;
    }
    function tabHead(title, btns) { return '<div class="irc-card irc-tabhead"><h2 class="irc-h2">' + title + '</h2><span class="irc-grow"></span>' + btns + '<button type="button" class="irc-btn irc-btn-sm" data-act="refresh">Refresh</button></div>'; }
    function caseNotes(cs) {
      var h = tabHead('Notes', '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="notedir">+ Add directory</button>');
      var sel = null;
      cs.noteDirs.forEach(function (d) { d.notes.forEach(function (n) { if (n.id === ui.noteSel) sel = n; }); });
      h += '<div class="irc-notes"><div class="irc-card irc-notetree">';
      if (!cs.noteDirs.length) h += '<p class="irc-muted">No directories. Add one, then add notes to it.</p>';
      cs.noteDirs.forEach(function (d) {
        h += '<div class="irc-ndir"><div class="irc-ndirh">' + ic('folder') + '<strong>' + esc(d.name) + '</strong><span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-xs" data-act="addnote" data-id="' + d.id + '">+ Note</button></div>';
        d.notes.forEach(function (n) { h += '<button type="button" class="irc-nitem' + (sel === n ? ' irc-on' : '') + '" data-act="selnote" data-id="' + n.id + '">' + ic('activity') + esc(n.title) + '</button>'; });
        h += '</div>';
      });
      h += '</div><div class="irc-card irc-noteed">';
      if (!sel) h += '<p class="irc-muted">Select a note, or add one with + Note.</p>';
      else h += '<form data-form="note" data-id="' + sel.id + '"><input type="text" name="title" class="irc-in irc-ntitle" value="' + esc(sel.title) + '" aria-label="Note title"><div class="irc-mdsplit"><textarea name="content" class="irc-mdin" rows="14" aria-label="Note content (Markdown)">' + esc(sel.content) + '</textarea><div class="irc-md irc-mdprev">' + K.md(sel.content) + '</div></div><div class="irc-muted irc-small">Last edited ' + esc(K.fmtTs(sel.at)) + ' by ' + esc(sel.by || '') + '</div><div class="irc-mfoot"><button type="button" class="irc-btn irc-danger" data-act="delnote" data-id="' + sel.id + '">Delete</button><span class="irc-grow"></span><button type="submit" class="irc-btn irc-primary">Save</button></div></form>';
      return h + '</div></div>';
    }
    function linkedLinks(cs, kind, item, tab, long) {
      var l = K.linkedCases(st, cs, kind, item);
      if (!l.length) return long ? '<p class="irc-muted">Not seen in any other case.</p>' : '<span class="irc-muted">-</span>';
      if (long) return '<ul class="irc-linkedlist">' + l.map(function (c) { return '<li><a href="#" data-act="opencase" data-linked="1" data-id="' + c.id + '" data-t="' + tab + '">#' + c.id + ' - ' + esc(c.name) + '</a> <span class="irc-muted">' + esc(c.closed ? 'Closed' : c.state) + ', ' + esc(c.severity) + '</span></li>'; }).join('') + '</ul>';
      return l.map(function (c) { return '<a href="#" data-act="opencase" data-linked="1" data-id="' + c.id + '" data-t="' + tab + '" title="' + esc(c.name) + '">#' + c.id + '</a>'; }).join(', ');
    }
    function caseAssets(cs) {
      var h = tabHead('Case assets', '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="asset">+ Add assets</button>');
      h += '<div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Name</th><th>Type</th><th>Description</th><th>IP</th><th>Domain</th><th>Compromised</th><th>Analysis</th><th>IOC</th><th>Linked cases</th><th>Tags</th></tr></thead><tbody>';
      if (!cs.assets.length) h += '<tr><td colspan="10" class="irc-empty">No data available in table</td></tr>';
      cs.assets.forEach(function (a) {
        h += '<tr><td><a href="#" data-act="modal" data-k="asset" data-id="' + a.id + '">' + esc(a.name) + '</a></td><td>' + esc(a.type) + '</td><td class="irc-clip">' + esc(a.description) + '</td><td class="irc-mono">' + esc(a.ip) + '</td><td>' + esc(a.domain) + '</td><td><span class="irc-pill ' + stCls(a.compromised) + '">' + esc(a.compromised) + '</span></td><td>' + esc(a.analysis) + '</td><td>' + a.iocs.map(function (id) { var i = cs.iocs.filter(function (x) { return x.id === id; })[0]; return i ? '<span class="irc-ioc">' + esc(i.value) + '</span>' : ''; }).join('') + '</td><td>' + linkedLinks(cs, 'asset', a, 'assets') + '</td><td>' + tagChips(a.tags) + '</td></tr>';
      });
      return h + '</tbody></table></div></div>';
    }
    function caseIocs(cs) {
      var h = tabHead('Case IOC', '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="ioc">+ Add IOC</button>');
      h += '<div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Value</th><th>Type</th><th>Description</th><th>Tags</th><th>Linked cases</th><th>TLP</th></tr></thead><tbody>';
      if (!cs.iocs.length) h += '<tr><td colspan="6" class="irc-empty">No data available in table</td></tr>';
      cs.iocs.forEach(function (o) {
        h += '<tr><td class="irc-mono"><a href="#" data-act="modal" data-k="ioc" data-id="' + o.id + '">' + esc(o.value) + '</a></td><td>' + esc(o.type) + '</td><td class="irc-clip">' + esc(o.description) + '</td><td>' + tagChips(o.tags) + '</td><td>' + linkedLinks(cs, 'ioc', o, 'ioc') + '</td><td>' + tlpPill(o.tlp) + '</td></tr>';
      });
      return h + '</tbody></table></div></div>';
    }
    function caseTimeline(cs) {
      var h = tabHead('Timeline', '<input type="text" class="irc-in irc-tlq" data-inp="tlq" value="' + esc(ui.tlq) + '" placeholder="Filter events" aria-label="Filter timeline events"><button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="event">+ Add event</button>');
      var q = ui.tlq.toLowerCase(), evs = cs.events.filter(function (e) { return !q || (e.title + ' ' + e.description + ' ' + e.source + ' ' + e.category).toLowerCase().indexOf(q) >= 0; });
      h += '<div class="irc-card irc-tl">';
      if (!evs.length) h += '<p class="irc-muted">' + (cs.events.length ? 'No events match the filter.' : 'No events yet. Add one, or merge an alert with "Add alert as event in the timeline".') + '</p>';
      var day = '';
      evs.forEach(function (e) {
        if (K.fmtDay(e.at) !== day) { day = K.fmtDay(e.at); h += '<div class="irc-tlday">' + esc(day) + '</div>'; }
        var as = e.assets.map(function (id) { var x = cs.assets.filter(function (a) { return a.id === id; })[0]; return x ? '<span class="irc-tlasset">' + esc(x.name) + '</span>' : ''; }).join('');
        var is = e.iocs.map(function (id) { var x = cs.iocs.filter(function (a) { return a.id === id; })[0]; return x ? '<span class="irc-ioc">' + esc(x.value) + '</span>' : ''; }).join('');
        h += '<div class="irc-tlev"><div class="irc-tltime">' + esc(String(e.at).slice(11, 19)) + '<span>UTC</span></div><div class="irc-tldot irc-cat-' + esc(e.category.toLowerCase().replace(/[^a-z]+/g, '')) + '"></div><div class="irc-tlbody"><div class="irc-tltitle"><a href="#" data-act="modal" data-k="event" data-id="' + e.id + '">' + esc(e.title) + '</a><span class="irc-pill irc-catp">' + esc(e.category) + '</span></div>' + (e.source ? '<div class="irc-muted irc-small">Source: ' + esc(e.source) + '</div>' : '') + (e.description ? '<div class="irc-tldesc">' + esc(String(e.description).length > 400 ? String(e.description).slice(0, 400).replace(/\s+\S*$/, '') + ' …' : e.description) + '</div>' : '') + (as || is ? '<div class="irc-tllinks">' + as + is + '</div>' : '') + '</div></div>';
      });
      return h + '</div>';
    }
    function caseTasks(cs) {
      var h = tabHead('Tasks', '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="task">+ Add task</button>');
      h += '<div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Title</th><th>Description</th><th>Status</th><th>Assigned to</th><th>Open date</th><th>Tags</th></tr></thead><tbody>';
      if (!cs.tasks.length) h += '<tr><td colspan="6" class="irc-empty">No data available in table</td></tr>';
      cs.tasks.forEach(function (t) {
        h += '<tr><td><a href="#" data-act="modal" data-k="task" data-id="' + t.id + '">' + esc(t.title) + '</a></td><td class="irc-clip">' + esc(t.description) + '</td><td><select class="irc-sel irc-sel-s ' + stCls(t.status) + '" data-inp="taskstatus" data-id="' + t.id + '" aria-label="Status of ' + esc(t.title) + '">' + K.TASK_STATUSES.map(function (s) { return opt(s, t.status); }).join('') + '</select></td><td><select class="irc-sel irc-sel-s" data-inp="taskassign" data-id="' + t.id + '" aria-label="Assignee of ' + esc(t.title) + '">' + opt('', t.assignee, 'Unassigned') + users.map(function (u) { return opt(u, t.assignee); }).join('') + '</select></td><td>' + esc(K.fmtDay(t.opened)) + '</td><td>' + tagChips(t.tags) + '</td></tr>';
      });
      return h + '</tbody></table></div></div>';
    }
    function caseEvidence(cs) {
      var h = tabHead('Evidence', '<button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="modal" data-k="evidence">+ Register evidence</button>');
      h += '<div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Filename</th><th>Date</th><th>Size</th><th>Hash</th><th>Type</th><th>Description</th><th>Added by</th></tr></thead><tbody>';
      if (!cs.evidence.length) h += '<tr><td colspan="7" class="irc-empty">No data available in table</td></tr>';
      cs.evidence.forEach(function (e) { h += '<tr><td><a href="#" data-act="modal" data-k="evidence" data-id="' + e.id + '">' + esc(e.filename) + '</a></td><td>' + esc(K.fmtTs(e.added)) + '</td><td>' + esc(K.fmtSize(e.size)) + '</td><td class="irc-mono irc-hash">' + esc(e.hash) + '</td><td>' + esc(e.type) + '</td><td class="irc-clip">' + esc(e.description) + '</td><td>' + esc(e.by) + '</td></tr>'; });
      return h + '</tbody></table></div></div><p class="irc-muted irc-small">Evidence registration records a file you hold elsewhere (name, size, hash). Nothing is uploaded.</p>';
    }

    function viewManage() {
      var h = '<div class="irc-card irc-tabhead"><h2 class="irc-h2">Manage cases</h2><span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-sm irc-primary" data-act="newcase">+ Add case</button></div><div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>#</th><th>Name</th><th>Description</th><th>Customer</th><th>State</th><th>Owner</th><th>Opening date</th><th>Closing date</th><th>Outcome</th><th></th></tr></thead><tbody>';
      st.cases.slice().sort(function (a, b) { return b.id - a.id; }).forEach(function (c) {
        h += '<tr><td>' + c.id + '</td><td><a href="#" data-act="opencase" data-id="' + c.id + '">' + esc(c.name) + '</a></td><td class="irc-clip">' + esc(String(c.description).replace(/[#*_`]/g, '').slice(0, 90)) + '</td><td>' + esc(c.customer) + '</td><td><span class="irc-pill ' + (c.closed ? 'irc-st-closed' : 'irc-st-open') + '">' + esc(c.state) + '</span></td><td>' + esc(c.owner) + '</td><td>' + esc(K.fmtDay(c.opened)) + '</td><td>' + esc(K.fmtDay(c.closed)) + '</td><td>' + esc(c.outcome) + '</td><td><button type="button" class="irc-btn irc-btn-xs" data-act="opencase" data-id="' + c.id + '">Switch to</button></td></tr>';
      });
      return h + '</tbody></table></div></div>';
    }
    function viewActivities() {
      var h = '<div class="irc-card irc-tabhead"><h2 class="irc-h2">Activities</h2></div><div class="irc-card"><div class="irc-tblwrap"><table class="irc-tbl"><thead><tr><th>Date</th><th>User</th><th>Case</th><th>Activity</th></tr></thead><tbody>';
      var list = st.activity.slice().reverse();
      if (!list.length) h += '<tr><td colspan="4" class="irc-empty">No activity yet</td></tr>';
      list.forEach(function (x) { h += '<tr><td class="irc-nowrap">' + esc(K.fmtTs(x.at)) + '</td><td>' + esc(x.by) + '</td><td>' + (x.cid ? '#' + x.cid : '') + '</td><td>' + esc(x.text) + '</td></tr>'; });
      return h + '</tbody></table></div></div>';
    }

    function modalWrap(title, body, foot, wide) {
      return '<div class="irc-scrim irc-scrim-m"></div><div class="irc-modal' + (wide ? ' irc-modal-w' : '') + '" role="dialog" aria-modal="true" aria-label="' + esc(title) + '"><div class="irc-mhead"><h2>' + esc(title) + '</h2><button type="button" class="irc-tbtn" data-act="mclose" aria-label="Close">' + ic('x') + '</button></div>' + body + '</div>';
    }
    function err() { return '<span class="irc-err" data-err role="alert"></span>'; }
    function modalHtml() {
      var m = ui.modal, cs = ctxCase();
      if (m.kind === 'merge') return mergeModal(m);
      if (m.kind === 'close') {
        var tg = [];
        m.ids.forEach(function (id) { var v = st.alerts[id]; ((v && v.tags) || []).forEach(function (t) { if (tg.indexOf(t) < 0) tg.push(t); }); });
        var body = '<form data-form="closealert" class="irc-mform"><div class="irc-fl"><span>Resolution status</span><div class="irc-seg" role="radiogroup">' + K.RESOLUTIONS.map(function (r) { return '<label><input type="radio" name="resolution" value="' + esc(r) + '"><span>' + esc(r) + '</span></label>'; }).join('') + '</div></div>';
        if (m.note) body += '<label class="irc-fl"><span>Note</span><textarea name="note" rows="4"></textarea></label>';
        body += '<div class="irc-fl"><span>Tags</span>' + tagEditor('tags', tg) + '</div><div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Close alert' + (m.ids.length > 1 ? 's' : '') + '</button></div></form>';
        return modalWrap('Close alert' + (m.ids.length > 1 ? 's ' : ' ') + m.ids.map(function (i) { return '#' + i; }).join(', '), body, '', true);
      }
      if (m.kind === 'switch') {
        var b = '<form data-form="switch" class="irc-mform"><label class="irc-fl"><span>Select the case to switch to</span><select name="cid" size="8" class="irc-listbox">' + st.cases.slice().sort(function (a, b2) { return b2.id - a.id; }).map(function (c) { return opt(c.id, st.ctx, '#' + c.id + ' ' + c.name + (c.closed ? ' (closed)' : '')); }).join('') + '</select></label><div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Switch</button></div></form>';
        return modalWrap('Switch context', b);
      }
      if (m.kind === 'casemgr' && cs) return caseMgrModal(cs, m);
      if (m.kind === 'closecase' && cs) {
        var p = m.pending || {};
        var b2 = '<form data-form="closecase" class="irc-mform"><p>Closing case <strong>#' + cs.id + ' - ' + esc(cs.name) + '</strong>. Check the classification and outcome, and write a closing note.</p>' + classSelect(p.classification != null ? p.classification : cs.classification) + '<label class="irc-fl"><span>Outcome</span><select name="outcome">' + K.OUTCOMES.map(function (o) { return opt(o, p.outcome || cs.outcome); }).join('') + '</select></label><label class="irc-fl"><span>Severity</span><select name="severity">' + K.SEVERITIES.map(function (o) { return opt(o, p.severity || cs.severity); }).join('') + '</select></label><label class="irc-fl"><span>Closing note</span><textarea name="note" rows="4" placeholder="What happened, scope, and what was done"></textarea></label><div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">OK</button></div></form>';
        return modalWrap('Close case #' + cs.id + '?', b2);
      }
      if (m.kind === 'newcase') {
        var b3 = '<form data-form="newcase" class="irc-mform"><label class="irc-fl"><span>Customer *</span><select name="customer">' + opt(scn.customer || 'Kestrel Manufacturing', '') + '</select></label><label class="irc-fl"><span>Template</span><select name="template">' + opt('', '', 'Select a template') + K.TEMPLATES.map(function (t) { return opt(t.id, '', t.name); }).join('') + '</select></label><label class="irc-fl"><span>Case name *</span><input type="text" name="name"></label><label class="irc-fl"><span>Short description *</span><textarea name="description" rows="3"></textarea></label><label class="irc-fl"><span>SOC ticket ID</span><input type="text" name="socId"></label><div class="irc-fl"><span>Case tags</span>' + tagEditor('tags', []) + '</div><div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Create</button></div></form>';
        return modalWrap('Create case', b3, '', true);
      }
      if (!cs) return '';
      if (m.kind === 'ioc') {
        var o = m.id ? cs.iocs.filter(function (x) { return x.id === m.id; })[0] : null;
        var b4 = '<form data-form="ioc" class="irc-mform"' + (o ? ' data-id="' + o.id + '"' : '') + '><label class="irc-fl"><span>Type *</span><select name="type">' + K.IOC_TYPES.map(function (t) { return opt(t, o ? o.type : 'ip-dst'); }).join('') + '</select></label><label class="irc-fl"><span>Value *</span><input type="text" name="value" class="irc-mono" value="' + esc(o ? o.value : '') + '" placeholder="Defanged values (hxxp, [.]) are accepted"></label><label class="irc-fl"><span>Description</span><textarea name="description" rows="3">' + esc(o ? o.description : '') + '</textarea></label><label class="irc-fl"><span>TLP *</span><select name="tlp">' + K.TLPS.map(function (t) { return opt(t, o ? o.tlp : 'amber'); }).join('') + '</select></label><div class="irc-fl"><span>Tags</span>' + tagEditor('tags', o ? o.tags : []) + '</div>' + (o ? '<div class="irc-fl"><span>Other cases with this IOC</span>' + linkedLinks(cs, 'ioc', o, 'ioc', true) + '</div>' : '') + '<div class="irc-mfoot">' + (o ? '<button type="button" class="irc-btn irc-danger" data-act="delioc" data-id="' + o.id + '">Delete</button>' : '') + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">' + (o ? 'Update' : 'Save') + '</button></div></form>';
        return modalWrap(o ? 'IOC ' + o.value : 'Add IOC', b4, '', true);
      }
      if (m.kind === 'asset') {
        var a = m.id ? cs.assets.filter(function (x) { return x.id === m.id; })[0] : null;
        var b5 = '<form data-form="asset" class="irc-mform irc-grid2"' + (a ? ' data-id="' + a.id + '"' : '') + '><label class="irc-fl"><span>Asset type *</span><select name="type">' + K.ASSET_TYPES.map(function (t) { return opt(t, a ? a.type : 'Windows - Computer'); }).join('') + '</select></label><label class="irc-fl"><span>Asset name *</span><input type="text" name="name" value="' + esc(a ? a.name : '') + '"></label><label class="irc-fl irc-span2"><span>Description</span><textarea name="description" rows="3">' + esc(a ? a.description : '') + '</textarea></label><label class="irc-fl"><span>Domain</span><input type="text" name="domain" value="' + esc(a ? a.domain : '') + '"></label><label class="irc-fl"><span>IP</span><input type="text" name="ip" class="irc-mono" value="' + esc(a ? a.ip : '') + '"></label><label class="irc-fl"><span>Compromise status</span><select name="compromised">' + K.COMPROMISE.map(function (t) { return opt(t, a ? a.compromised : 'To be determined'); }).join('') + '</select></label><label class="irc-fl"><span>Analysis status</span><select name="analysis">' + K.ANALYSIS.map(function (t) { return opt(t, a ? a.analysis : 'Unspecified'); }).join('') + '</select></label><div class="irc-fl irc-span2"><span>Related IOC</span><div class="irc-checks">' + (cs.iocs.length ? cs.iocs.map(function (i) { return '<label><input type="checkbox" name="iocs" value="' + i.id + '"' + (a && a.iocs.indexOf(i.id) >= 0 ? ' checked' : '') + '> ' + esc(i.value) + '</label>'; }).join('') : '<span class="irc-muted">No IOC in this case yet</span>') + '</div></div><div class="irc-fl irc-span2"><span>Tags</span>' + tagEditor('tags', a ? a.tags : []) + '</div>' + (a ? '<div class="irc-fl irc-span2"><span>Other cases with this asset</span>' + linkedLinks(cs, 'asset', a, 'assets', true) + '</div>' : '') + '<div class="irc-mfoot irc-span2">' + (a ? '<button type="button" class="irc-btn irc-danger" data-act="delasset" data-id="' + a.id + '">Delete</button>' : '') + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">' + (a ? 'Update' : 'Save') + '</button></div></form>';
        return modalWrap(a ? 'Asset ' + a.name : 'Add asset', b5, '', true);
      }
      if (m.kind === 'event') {
        var e = m.id ? cs.events.filter(function (x) { return x.id === m.id; })[0] : null;
        var at = e ? e.at : now();
        var b6 = '<form data-form="event" class="irc-mform irc-grid2"' + (e ? ' data-id="' + e.id + '"' : '') + '><label class="irc-fl irc-span2"><span>Event title *</span><input type="text" name="title" value="' + esc(e ? e.title : '') + '"></label><label class="irc-fl"><span>Event date *</span><input type="text" name="date" class="irc-mono" value="' + esc(String(at).slice(0, 10)) + '" placeholder="YYYY-MM-DD"></label><label class="irc-fl"><span>Event time *</span><input type="text" name="time" class="irc-mono" value="' + esc(String(at).slice(11, 19)) + '" placeholder="HH:MM:SS"></label><label class="irc-fl"><span>Timezone</span><select name="tz">' + opt('+00:00', '+00:00', '+00:00 (UTC)') + opt('-06:00', '', '-06:00 (CST, Kansas City in winter)') + opt('-05:00', '', '-05:00 (CDT, Kansas City in summer)') + '</select></label><label class="irc-fl"><span>Event category</span><select name="category">' + K.EVENT_CATEGORIES.map(function (c) { return opt(c, e ? e.category : 'Unspecified'); }).join('') + '</select></label><label class="irc-fl irc-span2"><span>Event source</span><input type="text" name="source" value="' + esc(e ? e.source : '') + '" placeholder="Where the event was seen (EDR, firewall, analyst)"></label>';
        b6 += '<div class="irc-fl"><span>Link to assets</span><div class="irc-checks">' + (cs.assets.length ? cs.assets.map(function (x) { return '<label><input type="checkbox" name="assets" value="' + x.id + '"' + (e && e.assets.indexOf(x.id) >= 0 ? ' checked' : '') + '> ' + esc(x.name) + '</label>'; }).join('') : '<span class="irc-muted">No assets in this case</span>') + '</div></div><div class="irc-fl"><span>Link to IOCs</span><div class="irc-checks">' + (cs.iocs.length ? cs.iocs.map(function (x) { return '<label><input type="checkbox" name="iocs" value="' + x.id + '"' + (e && e.iocs.indexOf(x.id) >= 0 ? ' checked' : '') + '> ' + esc(x.value) + '</label>'; }).join('') : '<span class="irc-muted">No IOCs in this case</span>') + '</div></div>';
        b6 += '<label class="irc-fl irc-span2"><span>Event description</span><textarea name="description" rows="3">' + esc(e ? e.description : '') + '</textarea></label><label class="irc-fl irc-span2"><span>Event raw data</span><textarea name="raw" rows="3" class="irc-mono">' + esc(e ? e.raw : '') + '</textarea></label><label class="irc-chk"><input type="checkbox" name="summary"' + (e && e.summary ? ' checked' : '') + '> Add to summary</label><label class="irc-chk"><input type="checkbox" name="graph"' + (!e || e.graph ? ' checked' : '') + '> Display in graph</label><div class="irc-mfoot irc-span2">' + (e ? '<button type="button" class="irc-btn irc-danger" data-act="delevent" data-id="' + e.id + '">Delete</button>' : '') + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">' + (e ? 'Update' : 'Save') + '</button></div></form>';
        return modalWrap(e ? 'Event: ' + e.title : 'Add event', b6, '', true);
      }
      if (m.kind === 'task') {
        var t = m.id ? cs.tasks.filter(function (x) { return x.id === m.id; })[0] : null;
        var b7 = '<form data-form="task" class="irc-mform"' + (t ? ' data-id="' + t.id + '"' : '') + '><label class="irc-fl"><span>Title *</span><input type="text" name="title" value="' + esc(t ? t.title : '') + '"></label><label class="irc-fl"><span>Description</span><textarea name="description" rows="3">' + esc(t ? t.description : '') + '</textarea></label><label class="irc-fl"><span>Status</span><select name="status">' + K.TASK_STATUSES.map(function (s) { return opt(s, t ? t.status : 'To do'); }).join('') + '</select></label><label class="irc-fl"><span>Assigned to</span><select name="assignee">' + opt('', t ? t.assignee : '', 'Unassigned') + users.map(function (u) { return opt(u, t ? t.assignee : ''); }).join('') + '</select></label><div class="irc-fl"><span>Tags</span>' + tagEditor('tags', t ? t.tags : []) + '</div><div class="irc-mfoot">' + (t ? '<button type="button" class="irc-btn irc-danger" data-act="deltask" data-id="' + t.id + '">Delete</button>' : '') + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">' + (t ? 'Update' : 'Save') + '</button></div></form>';
        return modalWrap(t ? 'Task: ' + t.title : 'Add task', b7, '', true);
      }
      if (m.kind === 'evidence') {
        var v = m.id ? cs.evidence.filter(function (x) { return x.id === m.id; })[0] : null;
        var b8 = '<form data-form="evidence" class="irc-mform"' + (v ? ' data-id="' + v.id + '"' : '') + '><label class="irc-fl"><span>Filename *</span><input type="text" name="filename" value="' + esc(v ? v.filename : '') + '"></label><label class="irc-fl"><span>File size (bytes)</span><input type="text" name="size" class="irc-mono" value="' + esc(v ? v.size : '') + '"></label><label class="irc-fl"><span>File hash</span><input type="text" name="hash" class="irc-mono" value="' + esc(v ? v.hash : '') + '" placeholder="MD5, SHA-1 or SHA-256"></label><label class="irc-fl"><span>Evidence type</span><select name="type">' + K.EVIDENCE_TYPES.map(function (s) { return opt(s, v ? v.type : 'Unspecified'); }).join('') + '</select></label><label class="irc-fl"><span>Description</span><textarea name="description" rows="3">' + esc(v ? v.description : '') + '</textarea></label><div class="irc-mfoot">' + (v ? '<button type="button" class="irc-btn irc-danger" data-act="delevidence" data-id="' + v.id + '">Delete</button>' : '') + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">' + (v ? 'Update' : 'Save') + '</button></div></form>';
        return modalWrap(v ? 'Evidence ' + v.filename : 'Register evidence', b8, '', true);
      }
      if (m.kind === 'notedir' || m.kind === 'note') {
        var b9 = '<form data-form="' + m.kind + '" class="irc-mform"' + (m.dir ? ' data-dir="' + m.dir + '"' : '') + '><label class="irc-fl"><span>' + (m.kind === 'notedir' ? 'Directory name' : 'Note title') + ' *</span><input type="text" name="name"></label><div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Save</button></div></form>';
        return modalWrap(m.kind === 'notedir' ? 'Add directory' : 'Add note', b9);
      }
      return '';
    }
    function classSelect(cur) {
      return '<label class="irc-fl"><span>Classification</span><select name="classification">' + opt('', cur, 'Select a classification') + K.CLASSIFICATIONS.map(function (g) { return '<optgroup label="' + esc(g[0]) + '">' + g[1].map(function (c) { return opt(c[0], cur, K.classLabel(c[0])); }).join('') + '</optgroup>'; }).join('') + '</select></label>';
    }
    function caseMgrModal(cs) {
      var b = '<form data-form="casemgr" class="irc-mform irc-grid2"><label class="irc-fl irc-span2"><span>Case name *</span><input type="text" name="name" value="' + esc(cs.name) + '"></label><label class="irc-fl"><span>SOC ticket ID</span><input type="text" name="socId" value="' + esc(cs.socId) + '"></label><label class="irc-fl"><span>Customer</span><select name="customer">' + opt(cs.customer || scn.customer || '', cs.customer) + '</select></label>' + classSelect(cs.classification) + '<label class="irc-fl"><span>State</span><select name="state"' + (cs.closed ? ' disabled' : '') + '>' + K.STATES.filter(function (s) { return s !== 'Closed' || cs.closed; }).map(function (s) { return opt(s, cs.state); }).join('') + '</select></label><label class="irc-fl"><span>Severity</span><select name="severity">' + K.SEVERITIES.map(function (s) { return opt(s, cs.severity); }).join('') + '</select></label><label class="irc-fl"><span>Outcome</span><select name="outcome">' + K.OUTCOMES.map(function (s) { return opt(s, cs.outcome); }).join('') + '</select></label><label class="irc-fl"><span>Owner</span><select name="owner">' + users.map(function (u) { return opt(u, cs.owner); }).join('') + (users.indexOf(cs.owner) < 0 && cs.owner ? opt(cs.owner, cs.owner) : '') + '</select></label><label class="irc-fl"><span>Reviewer</span><select name="reviewer">' + opt('', cs.reviewer, 'None') + users.map(function (u) { return opt(u, cs.reviewer); }).join('') + '</select></label><div class="irc-fl irc-span2"><span>Case tags</span>' + tagEditor('tags', cs.tags) + '</div>';
      b += '<p class="irc-muted irc-small irc-span2">Opened ' + esc(K.fmtTs(cs.opened)) + ' by ' + esc(cs.openedBy) + (cs.template ? ' from template ' + esc(cs.template) : '') + (cs.closed ? '. Closed ' + esc(K.fmtTs(cs.closed)) : '') + '.</p>';
      b += '<div class="irc-mfoot irc-span2">' + (cs.closed ? '<button type="button" class="irc-btn irc-dark" data-act="reopen">Reopen case</button>' : '<button type="button" class="irc-btn irc-danger" data-act="closecase">Close case</button>') + '<button type="button" class="irc-btn" data-act="nyi" data-what="Delete case">Delete case</button>' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Save</button></div></form>';
      return modalWrap('Case #' + cs.id + ' information', b, '', true);
    }
    function mergeModal(m) {
      var alerts = m.ids.map(function (id) { return K.alert(scn, id); }).filter(Boolean);
      var first = alerts[0];
      var tags = [];
      alerts.forEach(function (a) { var v = st.alerts[a.id]; ((v && v.tags) || a.tags || []).forEach(function (t) { if (tags.indexOf(t) < 0) tags.push(t); }); });
      var open = st.cases.filter(function (c) { return !c.closed; }).sort(function (a, b) { return b.id - a.id; });
      var iocList = '', assetList = '';
      alerts.forEach(function (a) {
        (a.iocs || []).forEach(function (o, i) { iocList += '<label><input type="checkbox" name="iocs" value="' + a.id + ':' + i + '" checked> <span class="irc-mono">' + esc(o.value) + '</span> <em>' + esc(o.type) + '</em>' + (alerts.length > 1 ? ' <span class="irc-muted">#' + a.id + '</span>' : '') + '</label>'; });
        (a.assets || []).forEach(function (o, i) { assetList += '<label><input type="checkbox" name="assets" value="' + a.id + ':' + i + '" checked> ' + esc(o.name) + ' <em>' + esc(o.type) + '</em>' + (alerts.length > 1 ? ' <span class="irc-muted">#' + a.id + '</span>' : '') + '</label>'; });
      });
      var mode = m.mode || 'new';
      var b = '<form data-form="merge" class="irc-mform"><div class="irc-mtitle">Alert title: <strong>' + esc(first ? first.title : '') + '</strong>' + (alerts.length > 1 ? ' and ' + (alerts.length - 1) + ' more' : '') + '</div>';
      b += '<div class="irc-mtabs" role="tablist"><button type="button" role="tab" class="irc-mtab' + (mode === 'new' ? ' irc-on' : '') + '" data-act="mergemode" data-v="new">Merge into a new case</button><button type="button" role="tab" class="irc-mtab' + (mode === 'existing' ? ' irc-on' : '') + '" data-act="mergemode" data-v="existing">Merge into existing case</button></div>';
      b += '<div data-pane="new"' + (mode === 'new' ? '' : ' hidden') + '><p class="irc-muted">This alert will be escalated into a new case. Set a title and select the IOCs and Assets to escalate into the case.</p><label class="irc-fl"><span>New case title *</span><input type="text" name="title" value="' + esc(first ? '[ALERT] ' + first.title : '') + '"></label><label class="irc-fl"><span>Select case template</span><select name="template">' + opt('', '', 'Select a template') + K.TEMPLATES.map(function (t) { return opt(t.id, '', t.name); }).join('') + '</select></label></div>';
      b += '<div data-pane="existing"' + (mode === 'existing' ? '' : ' hidden') + '><p class="irc-muted">This alert will be merged into an existing open case. Select the case and the IOCs and Assets to add to it.</p><label class="irc-fl"><span>Select case *</span><select name="caseId">' + opt('', '', 'Select a case') + open.map(function (c) { return opt(c.id, m.caseId || '', '#' + c.id + ' - ' + c.name); }).join('') + '</select></label></div>';
      b += '<div class="irc-fl"><span class="irc-flrow">IOCs to import<span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-xs" data-act="toggleall" data-n="iocs">Deselect All</button></span><div class="irc-checks irc-checks-box">' + (iocList || '<span class="irc-muted">This alert has no IOCs</span>') + '</div></div>';
      b += '<div class="irc-fl"><span class="irc-flrow">Assets to import<span class="irc-grow"></span><button type="button" class="irc-btn irc-btn-xs" data-act="toggleall" data-n="assets">Deselect All</button></span><div class="irc-checks irc-checks-box">' + (assetList || '<span class="irc-muted">This alert has no assets</span>') + '</div></div>';
      b += '<label class="irc-fl"><span>Escalation note</span><textarea name="note" rows="3"></textarea></label><div class="irc-fl"><span>Case tags</span>' + tagEditor('tags', tags) + '</div><label class="irc-chk"><input type="checkbox" name="timeline" checked> Add alert as event in the timeline</label>';
      b += '<div class="irc-mfoot">' + err() + '<span class="irc-grow"></span><button type="button" class="irc-btn irc-dark" data-act="mclose">Cancel</button><button type="submit" class="irc-btn irc-primary">Merge</button></div></form>';
      var title = alerts.length > 1 ? 'Merge ' + alerts.length + ' alerts (' + alerts.map(function (a) { return '#' + a.id; }).join(', ') + ')' : 'Merge alert #' + (first ? first.id : '') + (mode === 'new' ? ' in a new case' : ' in an existing case');
      return modalWrap(title, b, '', true);
    }

    function formData(form) {
      var o = {};
      Array.prototype.forEach.call(form.elements, function (el) {
        if (!el.name) return;
        if (el.type === 'checkbox') {
          if (['iocs', 'assets'].indexOf(el.name) >= 0) { o[el.name] = o[el.name] || []; if (el.checked) o[el.name].push(el.value); }
          else o[el.name] = el.checked;
        } else if (el.type === 'radio') { if (el.checked) o[el.name] = el.value; }
        else o[el.name] = el.value;
      });
      return o;
    }
    function showErr(form, msg) { var e = form.querySelector('[data-err]'); if (e) e.textContent = msg; else toast(msg, 'err'); }
    function parseIds(s) {
      if (s === 'sel') return selectedIds();
      return String(s || '').split(',').filter(Boolean).map(function (x) { return isNaN(+x) ? x : +x; });
    }
    function openModal(m) { ui.modal = m; ui.menu = null; draw(); var f = host.querySelector('.irc-modal input[type="text"]:not([disabled]), .irc-modal select, .irc-modal textarea'); if (f) try { f.focus(); } catch (x) {} }
    function closeModal() { ui.modal = null; draw(); }

    host.onclick = function (e) {
      var el = e.target.closest ? e.target.closest('[data-act]') : null;
      if (!el || !host.contains(el)) {
        if (ui.menu || ui.userMenu) { ui.menu = null; ui.userMenu = false; draw(); }
        return;
      }
      var act = el.getAttribute('data-act'), cs = ctxCase(), at = now();
      if (act === 'selone') { ui.sel[el.getAttribute('data-id')] = el.checked; draw(); return; }
      if (el.tagName === 'A' || el.tagName === 'BUTTON' || el.tagName === 'DIV' || el.tagName === 'SUMMARY') e.preventDefault();
      if (act !== 'menu' && act !== 'usermenu') { ui.menu = null; ui.userMenu = false; }
      switch (act) {
        case 'nyi': nyi(el.getAttribute('data-what') || 'This'); draw(); break;
        case 'burger': ui.side = !ui.side; draw(); break;
        case 'guidetoggle': var gd = el.parentNode; ui.guideOpen = !(gd && gd.open); draw(); break;
        case 'usermenu': ui.userMenu = !ui.userMenu; draw(); break;
        case 'nav': go(el.getAttribute('data-v')); if (ui.view === 'alerts') mark('alerts'); break;
        case 'gocase':
          if (!ctxCase()) { toast('No case selected. Use Switch case in the top bar.'); break; }
          ui.tab = 'summary'; go('case'); break;
        case 'opencase':
          if (el.getAttribute('data-linked')) { mark('linked_case'); log('open linked case', '#' + el.getAttribute('data-id') + ' from #' + st.ctx); }
          st.ctx = +el.getAttribute('data-id'); save(); ui.modal = null; ui.tab = el.getAttribute('data-t') || 'summary'; go('case'); break;
        case 'tab': ui.tab = el.getAttribute('data-t'); ui.editSummary = false; ui.keepScroll = false; draw(); break;
        case 'refresh': toast('Refreshed.'); draw(); break;
        case 'mine': ui.f = { preset: 'mine' }; ui.page = 0; go('alerts'); break;
        case 'preset': ui.f = { preset: el.getAttribute('data-v') }; ui.page = 0; go('alerts'); break;
        case 'filtertoggle': ui.filterOpen = !ui.filterOpen; draw(); break;
        case 'filterclear': ui.f = {}; ui.page = 0; draw(); break;
        case 'selmode': ui.selMode = !ui.selMode; if (!ui.selMode) ui.sel = {}; draw(); break;
        case 'selall': sortedAlerts().slice(ui.page * ui.perPage, ui.page * ui.perPage + ui.perPage).forEach(function (v) { ui.sel[v.a.id] = true; }); draw(); break;
        case 'selnone': ui.sel = {}; draw(); break;
        case 'sort': ui.sortAsc = !ui.sortAsc; draw(); break;
        case 'expandall': ui.expandAll = !ui.expandAll; ui.expanded = {}; draw(); break;
        case 'expand': var xid = el.getAttribute('data-id'); ui.expanded[xid] = !ui.expanded[xid]; draw(); break;
        case 'page': ui.page = +el.getAttribute('data-v'); ui.keepScroll = false; draw(); break;
        case 'menu': var mm = el.getAttribute('data-m'); ui.menu = ui.menu === mm ? null : mm; draw(); break;
        case 'drawer': ui.drawer = el.getAttribute('data-id'); ui.drawer = isNaN(+ui.drawer) ? ui.drawer : +ui.drawer; draw(); if (el.getAttribute('data-sec') === 'comments') { var cm = host.querySelector('#irc-comments'); if (cm) cm.scrollIntoView(); } break;
        case 'drawerclose': ui.drawer = null; draw(); break;
        case 'assign': case 'assignme':
          var ids = parseIds(el.getAttribute('data-ids')), who = act === 'assignme' ? ME : el.getAttribute('data-v');
          if (!ids.length) break;
          K.assign(st, ids, who, at, ME); save(); if (who === ME) mark('assign');
          log('assign alert', ids.join(',') + ' -> ' + (who || 'unassigned'));
          toast('Operation succeeded', 'ok'); draw(); break;
        case 'setstatus':
          var ids2 = parseIds(el.getAttribute('data-ids')), sv = el.getAttribute('data-v');
          if (!ids2.length) break;
          if (sv === 'Closed') { openModal({ kind: 'close', ids: ids2, note: false }); break; }
          if (sv === 'Merged') { openModal({ kind: 'merge', ids: ids2, mode: 'existing' }); break; }
          K.setStatus(st, ids2, sv, at, ME); save(); mark('status'); log('set alert status', ids2.join(',') + ' = ' + sv); toast('Operation succeeded', 'ok'); draw(); break;
        case 'close':
          var ids3 = parseIds(el.getAttribute('data-ids'));
          if (ids3.length) openModal({ kind: 'close', ids: ids3, note: el.getAttribute('data-note') === '1' }); break;
        case 'merge':
          var ids4 = parseIds(el.getAttribute('data-ids'));
          if (ids4.length) openModal({ kind: 'merge', ids: ids4, mode: 'new' }); break;
        case 'mergemode':
          var md = el.getAttribute('data-v'), form = el.closest('form');
          ui.modal.mode = md;
          Array.prototype.forEach.call(form.querySelectorAll('[data-pane]'), function (p) { p.hidden = p.getAttribute('data-pane') !== md; });
          Array.prototype.forEach.call(form.querySelectorAll('.irc-mtab'), function (b) { b.classList.toggle('irc-on', b.getAttribute('data-v') === md); });
          var mh = host.querySelector('.irc-mhead h2');
          if (mh && ui.modal.ids.length === 1) mh.textContent = 'Merge alert #' + ui.modal.ids[0] + (md === 'new' ? ' in a new case' : ' in an existing case');
          break;
        case 'toggleall':
          var nm = el.getAttribute('data-n'), boxes = el.closest('form').querySelectorAll('input[name="' + nm + '"]');
          var anyOn = Array.prototype.some.call(boxes, function (b) { return b.checked; });
          Array.prototype.forEach.call(boxes, function (b) { b.checked = !anyOn; });
          el.textContent = anyOn ? 'Select All' : 'Deselect All';
          break;
        case 'tagrm': var chip = el.closest('.irc-tagchip'); if (chip) chip.parentNode.removeChild(chip); break;
        case 'mclose': closeModal(); break;
        case 'switch': openModal({ kind: 'switch' }); break;
        case 'newcase': openModal({ kind: 'newcase' }); break;
        case 'casemgr': if (cs) openModal({ kind: 'casemgr' }); break;
        case 'closecase':
          if (!cs) break;
          var mf = host.querySelector('[data-form="casemgr"]'), pend = mf ? formData(mf) : {};
          openModal({ kind: 'closecase', pending: { classification: pend.classification, outcome: pend.outcome, severity: pend.severity } }); break;
        case 'reopen':
          if (!cs) break;
          var rr = K.reopenCase(st, cs, at, ME);
          if (rr.error) { toast(rr.error, 'err'); break; }
          save(); mark('reopened'); log('reopen case', '#' + cs.id); ui.modal = null; toast('Case reopened', 'ok'); draw(); break;
        case 'sumedit': ui.editSummary = true; draw(); var ta = host.querySelector('.irc-mdin'); if (ta) ta.focus(); break;
        case 'sumcancel': ui.editSummary = false; draw(); break;
        case 'sumsave':
          if (!cs) break;
          var tx = host.querySelector('[data-inp="summary"]');
          if (tx && tx.value !== cs.description) { cs.description = tx.value; K.act(st, at, ME, 'Case #' + cs.id + ' summary updated', cs.id); save(); mark('summary'); log('edit summary', '#' + cs.id + ' ' + tx.value.length + ' chars'); }
          ui.editSummary = false; toast('Changes saved', 'ok'); draw(); break;
        case 'modal': if (cs) openModal({ kind: el.getAttribute('data-k'), id: el.getAttribute('data-id') || null }); break;
        case 'addnote': openModal({ kind: 'note', dir: el.getAttribute('data-id') }); break;
        case 'selnote': ui.noteSel = el.getAttribute('data-id'); draw(); break;
        case 'delnote':
          if (!cs) break;
          cs.noteDirs.forEach(function (d) { d.notes = d.notes.filter(function (n) { return n.id !== el.getAttribute('data-id'); }); });
          ui.noteSel = null; save(); draw(); break;
        case 'delioc': case 'delasset': case 'delevent': case 'deltask': case 'delevidence':
          if (!cs) break;
          var key = { delioc: 'iocs', delasset: 'assets', delevent: 'events', deltask: 'tasks', delevidence: 'evidence' }[act], did = el.getAttribute('data-id');
          cs[key] = cs[key].filter(function (x) { return x.id !== did; });
          if (key === 'iocs') { cs.assets.forEach(function (a) { a.iocs = a.iocs.filter(function (i) { return i !== did; }); }); cs.events.forEach(function (ev) { ev.iocs = ev.iocs.filter(function (i) { return i !== did; }); }); }
          if (key === 'assets') cs.events.forEach(function (ev) { ev.assets = ev.assets.filter(function (i) { return i !== did; }); });
          K.act(st, at, ME, 'Case #' + cs.id + ': deleted from ' + key, cs.id); save(); log('delete ' + key, '#' + cs.id); ui.modal = null; toast('Deleted', 'ok'); draw(); break;
        case 'reset':
          if (!window.confirm('Reset this scenario? Your cases, IOCs and alert changes in it are removed.')) break;
          var fresh = K.init(scn); Object.keys(st).forEach(function (k) { delete st[k]; }); for (var k in fresh) st[k] = fresh[k];
          save(); log('reset scenario', sid); ui.view = 'alerts'; ui.modal = null; ui.drawer = null; ui.sel = {}; ui.f = {}; toast('Scenario reset', 'ok'); draw(); break;
      }
    };
    host.onchange = function (e) {
      var t = e.target, k = t.getAttribute('data-inp'), cs = ctxCase(), at = now();
      if (k === 'preset') { ui.f = { preset: t.value }; ui.page = 0; if (t.value) mark('filter'); draw(); return; }
      if (k === 'perpage') { ui.perPage = +t.value; ui.page = 0; draw(); return; }
      if ((k === 'taskstatus' || k === 'taskassign') && cs) {
        var task = cs.tasks.filter(function (x) { return x.id === t.getAttribute('data-id'); })[0];
        if (!task) return;
        if (k === 'taskstatus') { task.status = t.value; mark('task_status'); } else task.assignee = t.value;
        task.updated = at;
        K.act(st, at, ME, 'Case #' + cs.id + ' task "' + task.title + '" ' + (k === 'taskstatus' ? 'status' : 'assignee') + ' set to ' + (t.value || 'Unassigned'), cs.id);
        save(); log('task ' + (k === 'taskstatus' ? 'status' : 'assignee'), '#' + cs.id + ' ' + task.title + ' = ' + t.value); toast('Operation succeeded', 'ok'); draw();
      }
    };
    host.oninput = function (e) {
      var t = e.target, k = t.getAttribute('data-inp'), er = t.form ? t.form.querySelector('[data-err]') : null;
      if (er) er.textContent = '';
      if (k === 'summary' || (t.name === 'content' && t.closest('[data-form="note"]'))) {
        var prev = t.parentNode.querySelector('.irc-mdprev');
        if (prev) prev.innerHTML = K.md(t.value);
      }
      if (k === 'tlq') { ui.tlq = t.value; var pos = t.selectionStart; draw(); var n = host.querySelector('[data-inp="tlq"]'); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch (x) {} } }
    };
    host.onkeydown = function (e) {
      var t = e.target;
      if (t.classList && t.classList.contains('irc-taginp') && (e.key === 'Enter' || e.key === ',')) {
        e.preventDefault();
        var v = t.value.trim().replace(/,$/, '');
        if (!v) return;
        var box = t.parentNode;
        if (!box.querySelector('[data-tag="' + v.replace(/"/g, '') + '"]')) {
          var span = document.createElement('span');
          span.className = 'irc-tagchip'; span.setAttribute('data-tag', v);
          span.innerHTML = esc(v) + '<button type="button" data-act="tagrm" aria-label="Remove tag ' + esc(v) + '">&times;</button>';
          box.insertBefore(span, t);
        }
        t.value = '';
        return;
      }
      if (e.key === 'Escape' && (ui.modal || ui.drawer != null)) { ui.modal = null; ui.drawer = null; draw(); }
    };
    host.onsubmit = function (e) {
      var form = e.target, kind = form.getAttribute('data-form');
      if (!kind) return;
      e.preventDefault();
      var o = formData(form), cs = ctxCase(), at = now(), m = ui.modal, r;
      if (kind === 'filter') {
        ui.f = { title: o.title, severity: o.severity, status: o.status, source: o.source, owner: o.owner, resolution: o.resolution, tag: o.tag };
        ui.page = 0; mark('filter'); log('filter alerts', JSON.stringify(ui.f).slice(0, 200)); draw(); return;
      }
      if (kind === 'closealert') {
        var tags = readTags(form, 'tags');
        if (!o.resolution) return showErr(form, 'Select a resolution status.');
        if (m.note && String(o.note || '').trim().length < 10) return showErr(form, 'Write a note of at least one short sentence, or use Close instead.');
        K.closeAlerts(st, m.ids, o.resolution, String(o.note || '').trim(), tags, at, ME);
        save(); mark('close_alert'); if (m.note) mark('close_note');
        m.ids.forEach(function (id) { mark('closed_' + id); });
        log('close alert', m.ids.join(',') + ' ' + o.resolution + (o.note ? ': ' + String(o.note).slice(0, 120) : ''));
        ui.modal = null; ui.sel = {}; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'merge') {
        var opts = { iocs: o.iocs || [], assets: o.assets || [], note: o.note, tags: readTags(form, 'tags'), timeline: !!o.timeline };
        if ((m.mode || 'new') === 'new') {
          opts.title = o.title; opts.template = o.template;
          r = K.mergeNew(st, scn, m.ids, opts, at, ME);
          if (r.error) return showErr(form, r.error);
          mark('merge_new'); if (m.ids.length > 1) mark('merge_multi');
          log('merge into new case', m.ids.join(',') + ' -> #' + r.caseId + ' ' + r.case.name);
        } else {
          if (!o.caseId) return showErr(form, 'Select the case to merge into.');
          r = K.mergeExisting(st, scn, m.ids, +o.caseId, opts, at, ME);
          if (r.error) return showErr(form, r.error);
          mark('merge_existing'); mark('merge_existing_' + r.caseId);
          log('merge into existing case', m.ids.join(',') + ' -> #' + r.caseId);
        }
        save(); ui.modal = null; ui.sel = {}; ui.drawer = null;
        toast('Operation succeeded. Case #' + r.caseId + ': ' + r.iocsAdded + ' IOC added' + (r.iocsDup ? ', ' + r.iocsDup + ' already present' : '') + '; ' + r.assetsAdded + ' asset added' + (r.assetsDup ? ', ' + r.assetsDup + ' already present' : '') + '.', 'ok');
        draw(); return;
      }
      if (kind === 'switch') {
        var c2 = K.getCase(st, o.cid);
        if (!c2) return showErr(form, 'Select a case.');
        st.ctx = c2.id; save(); mark('switch'); log('switch case', '#' + c2.id);
        ui.modal = null; ui.tab = 'summary'; toast('Context switched to #' + c2.id, 'ok'); go('case'); return;
      }
      if (kind === 'newcase') {
        if (String(o.name || '').trim().length < 4) return showErr(form, 'Enter a case name.');
        if (String(o.description || '').trim().length < 4) return showErr(form, 'Enter a short description.');
        var nc = K.newCase(st, { name: o.name, template: o.template, description: o.description, socId: o.socId, customer: o.customer, tags: readTags(form, 'tags') }, at, ME);
        st.ctx = nc.id; save(); mark('case_created'); log('create case', '#' + nc.id + ' ' + nc.name);
        ui.modal = null; ui.tab = 'summary'; toast('Case #' + nc.id + ' created', 'ok'); go('case'); return;
      }
      if (!cs) return;
      if (kind === 'casemgr') {
        r = K.updateCase(cs, { name: o.name, socId: o.socId, customer: o.customer, classification: o.classification, state: cs.closed ? null : o.state, severity: o.severity, outcome: o.outcome, owner: o.owner, reviewer: o.reviewer, tags: readTags(form, 'tags') });
        if (r.error) return showErr(form, r.error);
        if (r.changed.length) { K.act(st, at, ME, 'Case #' + cs.id + ' updated: ' + r.changed.join(', '), cs.id); log('update case', '#' + cs.id + ' ' + r.changed.map(function (k) { return k + '=' + (k === 'tags' ? cs.tags.join('|') : k === 'description' ? '' : cs[k]); }).join(', ')); mark('case_saved'); if (r.changed.indexOf('classification') >= 0) mark('classified'); }
        save(); ui.modal = null; toast(r.changed.length ? 'Case updated' : 'No changes', 'ok'); draw(); return;
      }
      if (kind === 'closecase') {
        r = K.closeCase(st, cs, { classification: o.classification, outcome: o.outcome, severity: o.severity, note: o.note }, at, ME);
        if (r.error) return showErr(form, r.error);
        save(); mark('case_closed'); log('close case', '#' + cs.id + ' ' + cs.classification + ' / ' + cs.outcome + ' / ' + cs.severity + ': ' + String(o.note).slice(0, 120));
        ui.modal = null; ui.tab = 'summary'; toast('Case #' + cs.id + ' closed', 'ok'); draw(); return;
      }
      if (kind === 'ioc') {
        var tagsI = readTags(form, 'tags'), id = form.getAttribute('data-id');
        if (id) {
          var ex = cs.iocs.filter(function (x) { return x.id === id; })[0];
          var nv = K.normalizeIoc(o.type, o.value), msg = K.validateIoc(o.type, nv);
          if (msg) return showErr(form, msg);
          var dup = cs.iocs.filter(function (x) { return x !== ex && K.iocKey(x) === K.iocKey({ type: o.type, value: nv }); })[0];
          if (dup) return showErr(form, 'This case already has that IOC.');
          ex.type = o.type; ex.value = nv; ex.description = o.description; ex.tlp = o.tlp; ex.tags = tagsI;
          K.act(st, at, ME, 'Case #' + cs.id + ' IOC updated: ' + nv, cs.id); log('update ioc', '#' + cs.id + ' ' + o.type + ' ' + nv + ' TLP:' + o.tlp); mark('ioc_edit');
        } else {
          r = K.addIoc(cs, { type: o.type, value: o.value, description: o.description, tlp: o.tlp, tags: tagsI }, at, ME);
          if (r.error) return showErr(form, r.error);
          if (!r.added) return showErr(form, 'This case already has that IOC (' + r.ioc.type + ' ' + r.ioc.value + '). Open it from the table to edit it.');
          K.act(st, at, ME, 'Case #' + cs.id + ' IOC added: ' + r.ioc.value, cs.id); log('add ioc', '#' + cs.id + ' ' + o.type + ' ' + r.ioc.value + ' TLP:' + o.tlp); mark('ioc_added');
        }
        save(); ui.modal = null; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'asset') {
        var tagsA = readTags(form, 'tags'), aid = form.getAttribute('data-id');
        if (aid) {
          var ax = cs.assets.filter(function (x) { return x.id === aid; })[0];
          if (!String(o.name || '').trim()) return showErr(form, 'Asset name is empty.');
          if (o.ip && K.validateIoc('ip-any', o.ip.trim())) return showErr(form, 'The IP field is not a valid IP address.');
          var before = ax.compromised;
          ax.type = o.type; ax.name = o.name.trim(); ax.description = o.description; ax.domain = o.domain; ax.ip = o.ip.trim(); ax.compromised = o.compromised; ax.analysis = o.analysis; ax.iocs = o.iocs || []; ax.tags = tagsA;
          K.act(st, at, ME, 'Case #' + cs.id + ' asset updated: ' + ax.name, cs.id); log('update asset', '#' + cs.id + ' ' + ax.name + ' compromised=' + ax.compromised + ' analysis=' + ax.analysis); mark('asset_edit');
          if (before !== ax.compromised) mark('asset_compromise');
        } else {
          r = K.addAsset(cs, { type: o.type, name: o.name, description: o.description, domain: o.domain, ip: o.ip, compromised: o.compromised, analysis: o.analysis, iocs: o.iocs || [], tags: tagsA }, at, ME);
          if (r.error) return showErr(form, r.error);
          if (!r.added) return showErr(form, 'This case already has the asset ' + r.asset.name + ' (' + r.asset.type + '). Open it from the table to edit it.');
          K.act(st, at, ME, 'Case #' + cs.id + ' asset added: ' + r.asset.name, cs.id); log('add asset', '#' + cs.id + ' ' + o.type + ' ' + r.asset.name); mark('asset_added');
        }
        save(); ui.modal = null; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'event') {
        var when = K.toUtc(o.date, o.time, o.tz), eid = form.getAttribute('data-id');
        if (!when) return showErr(form, 'Enter the date as YYYY-MM-DD and the time as HH:MM:SS.');
        var evd = { at: when, title: o.title, source: o.source, category: o.category, description: o.description, raw: o.raw, assets: o.assets || [], iocs: o.iocs || [], summary: !!o.summary, graph: !!o.graph };
        if (eid) {
          if (String(o.title || '').trim().length < 3) return showErr(form, 'Give the event a title.');
          var ev = cs.events.filter(function (x) { return x.id === eid; })[0];
          for (var kk in evd) ev[kk] = kk === 'title' ? String(evd[kk]).trim() : evd[kk];
          cs.events.sort(function (a, b) { return a.at < b.at ? -1 : a.at > b.at ? 1 : 0; });
          K.act(st, at, ME, 'Case #' + cs.id + ' event updated: ' + ev.title, cs.id); log('update event', '#' + cs.id + ' ' + when + ' ' + ev.title); mark('event_edit');
        } else {
          r = K.addEvent(cs, evd);
          if (r.error) return showErr(form, r.error);
          K.act(st, at, ME, 'Case #' + cs.id + ' event added: ' + r.event.title, cs.id); log('add event', '#' + cs.id + ' ' + when + ' [' + o.category + '] ' + r.event.title); mark('event_added');
          if (o.tz !== '+00:00') mark('event_tz');
          if ((o.assets || []).length || (o.iocs || []).length) mark('event_linked');
        }
        save(); ui.modal = null; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'task') {
        var tid = form.getAttribute('data-id'), tagsT = readTags(form, 'tags');
        if (tid) {
          if (String(o.title || '').trim().length < 3) return showErr(form, 'Give the task a title.');
          var tk = cs.tasks.filter(function (x) { return x.id === tid; })[0];
          if (tk.status !== o.status) mark('task_status');
          tk.title = o.title.trim(); tk.description = o.description; tk.status = o.status; tk.assignee = o.assignee; tk.tags = tagsT; tk.updated = at;
          K.act(st, at, ME, 'Case #' + cs.id + ' task updated: ' + tk.title + ' (' + tk.status + ')', cs.id); log('update task', '#' + cs.id + ' ' + tk.title + ' = ' + tk.status);
        } else {
          r = K.addTask(cs, { title: o.title, description: o.description, status: o.status, assignee: o.assignee, tags: tagsT }, at);
          if (r.error) return showErr(form, r.error);
          K.act(st, at, ME, 'Case #' + cs.id + ' task added: ' + r.task.title, cs.id); log('add task', '#' + cs.id + ' ' + r.task.title); mark('task_added');
        }
        save(); ui.modal = null; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'evidence') {
        var vid = form.getAttribute('data-id');
        if (vid) {
          var tmp = { iocs: [], evidence: [], seq: 1 };
          r = K.addEvidence(tmp, o, at, ME);
          if (r.error) return showErr(form, r.error);
          var vx = cs.evidence.filter(function (x) { return x.id === vid; })[0];
          vx.filename = r.evidence.filename; vx.size = r.evidence.size; vx.hash = r.evidence.hash; vx.type = r.evidence.type; vx.description = r.evidence.description;
          log('update evidence', '#' + cs.id + ' ' + vx.filename);
        } else {
          r = K.addEvidence(cs, o, at, ME);
          if (r.error) return showErr(form, r.error);
          K.act(st, at, ME, 'Case #' + cs.id + ' evidence registered: ' + r.evidence.filename, cs.id); log('register evidence', '#' + cs.id + ' ' + r.evidence.filename + ' ' + r.evidence.hash); mark('evidence');
        }
        save(); ui.modal = null; toast('Operation succeeded', 'ok'); draw(); return;
      }
      if (kind === 'notedir') {
        if (!String(o.name || '').trim()) return showErr(form, 'Enter a name.');
        cs.seq = cs.seq || 1;
        cs.noteDirs.push({ id: 'd' + (cs.seq++), name: o.name.trim(), notes: [] });
        save(); ui.modal = null; draw(); return;
      }
      if (kind === 'note' && m && m.kind === 'note') {
        if (!String(o.name || '').trim()) return showErr(form, 'Enter a title.');
        var dir = cs.noteDirs.filter(function (d) { return d.id === m.dir; })[0];
        if (!dir) return;
        var nn = { id: 'n' + (cs.seq++), title: o.name.trim(), content: '', at: at, by: ME };
        dir.notes.push(nn); ui.noteSel = nn.id;
        K.act(st, at, ME, 'Case #' + cs.id + ' note added: ' + nn.title, cs.id); save(); mark('note_added'); log('add note', '#' + cs.id + ' ' + nn.title);
        ui.modal = null; draw(); return;
      }
      if (kind === 'note') {
        var nid = form.getAttribute('data-id'), note = null;
        cs.noteDirs.forEach(function (d) { d.notes.forEach(function (n) { if (n.id === nid) note = n; }); });
        if (!note) return;
        note.title = String(o.title || '').trim() || note.title; note.content = o.content; note.at = at; note.by = ME;
        K.act(st, at, ME, 'Case #' + cs.id + ' note saved: ' + note.title, cs.id); save(); mark('note_saved'); log('save note', '#' + cs.id + ' ' + note.title + ' ' + String(o.content).length + ' chars');
        toast('Note saved', 'ok'); draw(); return;
      }
    };

    if (params.alert) { ui.drawer = isNaN(+params.alert) ? params.alert : +params.alert; }
    if (params.view === 'case' && params['case']) st.ctx = +params['case'];
    if (window.innerWidth < 760) ui.side = false;
    draw();
  }

  T.register({
    id: 'ircase',
    name: 'Kestrel IR Case Desk',
    category: 'Case management',
    description: 'Incident response case management in the DFIR-IRIS layout: alert queue with merge and close, cases with summary, notes, assets, IOCs, timeline, tasks and evidence, and statistics.',
    render: render
  });
})();
