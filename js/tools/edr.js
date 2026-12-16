(function () {
  'use strict';

  var TYPES = ['process', 'file', 'registry', 'network', 'dns', 'logon', 'module', 'access', 'sensor'];
  var TYPE_LABEL = { process: 'Process', file: 'File', registry: 'Registry', network: 'Network', dns: 'DNS', logon: 'Logon', module: 'Module load', access: 'Process access', sensor: 'Sensor', persistence: 'Persistence' };
  var DEFAULT_ACTION = { process: 'start', file: 'create', registry: 'set', network: 'connect', dns: 'query', logon: 'logon', module: 'load', access: 'open', sensor: 'info' };
  var SEV = ['critical', 'high', 'medium', 'low', 'informational'];
  var DET_STATUS = [['new', 'New'], ['in_progress', 'In progress'], ['true_positive', 'True positive'], ['benign', 'Benign true positive'], ['false_positive', 'False positive']];
  var ISO_DELAY = 20000;
  var COST = { isolate: 60, release: 60, kill: 30, quarantine: 60, triage: 480, lr: 0 };
  var DELAY = { isolate: 1600, release: 1200, kill: 900, quarantine: 1400, triage: 3200, lr: 450 };
  var hasOwn = Object.prototype.hasOwnProperty;

  function ext(a, b) { for (var k in b) if (hasOwn.call(b, k)) a[k] = b[k]; return a; }
  function lc(s) { return String(s == null ? '' : s).toLowerCase(); }
  function base(p) { return String(p || '').split(/[\\/]/).pop(); }
  function dirOf(p) { var s = String(p || ''); var i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i < 0 ? '' : s.slice(0, i); }
  function normPath(p) {
    var s = String(p == null ? '' : p).trim().replace(/^"+|"+$/g, '').replace(/\//g, '\\').replace(/\\+/g, '\\');
    if (s.length > 1) s = s.replace(/\\$/, '');
    return lc(s);
  }
  function lowerKeys(o) { var r = {}; for (var k in o) if (hasOwn.call(o, k)) r[k.toLowerCase()] = o[k]; return r; }
  function fnv(s) { var h = 2166136261; s = String(s); for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
  function fakeHex(seed, n) { var out = '', i = 0; while (out.length < n) out += ('00000000' + fnv(seed + '|' + (i++)).toString(16)).slice(-8); return out.slice(0, n); }
  function isIp(s) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(s || '')); }
  function isHash(s) { return /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(String(s || '')); }
  function comma(n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function hsize(n) { if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB'; if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB'; if (n >= 1024) return (n / 1024).toFixed(1) + ' KB'; return n + ' B'; }
  function padR(s, n) { s = String(s == null ? '' : s); while (s.length < n) s += ' '; return s; }
  function padL(s, n) { s = String(s == null ? '' : s); while (s.length < n) s = ' ' + s; return s; }

  function ts(v) { if (typeof v === 'number') return v; if (!v) return 0; var t = Date.parse(v); return isNaN(t) ? 0 : t; }
  function p2(n) { return (n < 10 ? '0' : '') + n; }
  function nthSunday(y, m, n) { var d = new Date(Date.UTC(y, m, 1)).getUTCDay(); return 1 + ((7 - d) % 7) + 7 * (n - 1); }
  function chicagoOffset(t) {
    var y = new Date(t).getUTCFullYear();
    var s = Date.UTC(y, 2, nthSunday(y, 2, 2), 8), e = Date.UTC(y, 10, nthSunday(y, 10, 1), 7);
    return (t >= s && t < e) ? -300 : -360;
  }
  function shift(t, zone) { return new Date(t + (zone === 'local' ? chicagoOffset(t) : 0) * 60000); }
  function fmtTime(t, zone) {
    if (t == null || t === Infinity || isNaN(t)) return '';
    var d = shift(t, zone);
    return d.getUTCFullYear() + '-' + p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ':' + p2(d.getUTCSeconds());
  }
  function zoneLabel(t, zone) { return zone === 'local' ? (chicagoOffset(t) === -300 ? 'CDT' : 'CST') : 'UTC'; }
  function parseZoned(str, zone) {
    var m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?Z?$/.exec(String(str || '').trim());
    if (!m) return null;
    var u = Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0));
    if (zone === 'local') u -= chicagoOffset(u + 21600000) * 60000;
    return u;
  }
  function ago(ms) {
    if (ms < 0) ms = 0;
    var m = Math.floor(ms / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return m + ' min ago';
    var h = Math.floor(m / 60);
    if (h < 48) return h + ' h ago';
    return Math.floor(h / 24) + ' days ago';
  }

  var FIELD_ALIASES = {
    hostname: ['host'], computer: ['host'], device: ['host'],
    process: ['image'], proc: ['image'], processname: ['image'], name: ['image', 'entry'],
    commandline: ['cmd'], command: ['cmd'], cmdline: ['cmd'], command_line: ['cmd'],
    parentimage: ['parent'], parent_image: ['parent'],
    hash: ['sha256', 'md5'], sha: ['sha256'],
    file: ['path'], filename: ['path'], filepath: ['path'], dll: ['path'],
    ip: ['raddr', 'laddr', 'src', 'answer'], remoteip: ['raddr'], remote_ip: ['raddr'], dst: ['raddr'], localip: ['laddr'], srcip: ['src'],
    port: ['rport', 'lport'], remoteport: ['rport'], remote_port: ['rport'], dport: ['rport'], localport: ['lport'], sport: ['lport'],
    domain: ['query', 'domain'], dns: ['query'],
    time: ['t'], event: ['type'], eventtype: ['type'], event_type: ['type'],
    account: ['user'], username: ['user'],
    regkey: ['key'], registry: ['key'], target: ['targetimage', 'target'],
    launchstring: ['launch'], launch_string: ['launch'], imagepath: ['image']
  };
  var CANON_FIELDS = ['t', 'host', 'type', 'action', 'pid', 'ppid', 'image', 'parent', 'cmd', 'user', 'integrity', 'signer', 'sha256', 'md5', 'path', 'size', 'key', 'value', 'data', 'proto', 'laddr', 'lport', 'raddr', 'rport', 'domain', 'query', 'qtype', 'answer', 'logontype', 'src', 'authpackage', 'targetimage', 'targetpid', 'grantedaccess', 'calltrace', 'category', 'location', 'entry', 'launch', 'profile', 'description', 'company', 'version', 'reputation', 'text', 'bytesout', 'bytesin', 'logonid', 'sid'];
  var PATH_FIELDS = { image: 1, parent: 1, path: 1, targetimage: 1, target: 1 };
  var KNOWN = {};
  CANON_FIELDS.forEach(function (f) { KNOWN[f] = 1; });
  Object.keys(FIELD_ALIASES).forEach(function (f) { KNOWN[f] = 1; });

  function readQuoted(s, i) {
    var v = '';
    i++;
    while (i < s.length && s[i] !== '"') { if (s[i] === '\\' && s[i + 1] === '"') { v += '"'; i += 2; continue; } v += s[i++]; }
    return { v: v, i: i + 1 };
  }
  function tokenize(q) {
    var toks = [], i = 0, s = String(q || '');
    while (i < s.length) {
      var c = s[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')') { toks.push({ t: c }); i++; continue; }
      var field = null, val = '', quoted = false;
      if (c === '"') { var r = readQuoted(s, i); val = r.v; i = r.i; quoted = true; }
      else {
        var w = '';
        while (i < s.length && !/[\s()]/.test(s[i])) {
          if (s[i] === ':' && field === null && /^[A-Za-z_][\w.]*$/.test(w) && KNOWN[w.toLowerCase()]) {
            field = w.toLowerCase(); w = ''; i++;
            if (s[i] === '"') { var r2 = readQuoted(s, i); w = r2.v; i = r2.i; quoted = true; break; }
            continue;
          }
          if (s[i] === '"' && w === '') { var r3 = readQuoted(s, i); w = r3.v; i = r3.i; quoted = true; break; }
          w += s[i]; i++;
        }
        val = w;
      }
      if (!field && !quoted && /^(AND|OR|NOT)$/i.test(val)) { toks.push({ t: val.toUpperCase() }); continue; }
      if (!field && !quoted && val === '&&') { toks.push({ t: 'AND' }); continue; }
      if (!field && !quoted && val === '||') { toks.push({ t: 'OR' }); continue; }
      if (!field && !quoted && val.charAt(0) === '-' && val.length > 1 && /^-[A-Za-z_]+:/.test(val)) { toks.push({ t: 'NOT' }); var sub = tokenize(val.slice(1)); toks = toks.concat(sub); continue; }
      toks.push({ t: 'TERM', field: field, v: val, q: quoted });
    }
    return toks;
  }
  function wildRe(v, anchored) {
    var body = v.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[\\s\\S]*').replace(/\?/g, '[\\s\\S]');
    return new RegExp(anchored ? '^' + body + '$' : body, 'i');
  }
  function compileTerm(tk) {
    var n = { op: 'term', field: tk.field, raw: tk.v };
    var v = tk.v;
    var m = !tk.q && tk.field ? /^(>=|<=|>|<)(.+)$/.exec(v) : null;
    if (m) { n.cmp = m[1]; n.cv = m[2]; n.num = Number(m[2]); n.tv = parseZoned(m[2], 'utc'); return n; }
    if (tk.field && v === '*') { n.exists = true; return n; }
    if (/[*?]/.test(v)) n.re = wildRe(v, !!tk.field);
    else n.lc = v.toLowerCase();
    return n;
  }
  function parseQuery(q) {
    if (/\b(EventType|SrcProc\w+|TgtProc\w+|TgtFile\w+|DstIP|DstPort|SrcIP|DNSRequest|AgentName|EndpointName|RegistryKeyPath)\s*(=|!=|\bcontains\b|\bcontainscis\b|\bstartswith\b|\bendswith\b|\bin\b)/i.test(String(q || ''))) {
      throw new Error('This is the real console\'s query syntax (Field Operator "value", for example EventType = "Process Creation" AND TgtProcName Contains "powershell"). Kestrel Event Search writes the same hunt as field:value terms: type:process image:*powershell*. Common translations: TgtProcName = image, SrcProcName (parent of a new process) = parent, TgtProcCmdLine = cmd, DstIP = raddr, DstPort = rport, DNSRequest = query, TgtFilePath = path, EndpointName = host.');
    }
    var toks = tokenize(q), pos = 0;
    if (!toks.length) return { op: 'all' };
    function peek() { return toks[pos]; }
    function pOr() {
      var a = pAnd();
      while (peek() && peek().t === 'OR') { pos++; a = { op: 'or', a: a, b: pAnd() }; }
      return a;
    }
    function pAnd() {
      var a = pNot();
      while (peek() && peek().t !== 'OR' && peek().t !== ')') {
        if (peek().t === 'AND') pos++;
        a = { op: 'and', a: a, b: pNot() };
      }
      return a;
    }
    function pNot() {
      var t = peek();
      if (!t) throw new Error('The query ends too early.');
      if (t.t === 'NOT') { pos++; return { op: 'not', a: pNot() }; }
      return pPrim();
    }
    function pPrim() {
      var t = peek();
      if (!t) throw new Error('The query ends too early.');
      if (t.t === '(') { pos++; var a = pOr(); if (!peek() || peek().t !== ')') throw new Error('Missing a closing parenthesis.'); pos++; return a; }
      if (t.t === 'TERM') { pos++; return compileTerm(t); }
      throw new Error('Unexpected "' + (t.t === 'TERM' ? t.v : t.t) + '".');
    }
    var ast = pOr();
    if (pos < toks.length) throw new Error('Unexpected "' + (toks[pos].v || toks[pos].t) + '".');
    return ast;
  }
  function fieldVals(rec, f) {
    var keys = FIELD_ALIASES[f] || [f], out = [];
    for (var i = 0; i < keys.length; i++) {
      var v = rec[keys[i]];
      if (v == null || v === '') continue;
      if (keys[i] === 't') { out.push(v); continue; }
      if (Array.isArray(v)) { for (var j = 0; j < v.length; j++) out.push(String(v[j])); }
      else out.push(String(v));
    }
    return out;
  }
  function recText(rec) {
    if (rec._text != null) return rec._text;
    var parts = [];
    for (var k in rec) {
      if (!hasOwn.call(rec, k) || k.charAt(0) === '_' || k === 't' || k === 'repeat') continue;
      var v = rec[k];
      if (v == null || typeof v === 'object' && !Array.isArray(v)) continue;
      parts.push(Array.isArray(v) ? v.join(' ') : String(v));
    }
    rec._text = parts.join('\n').toLowerCase();
    return rec._text;
  }
  function matchTerm(n, rec) {
    if (!n.field) {
      var txt = recText(rec);
      return n.re ? n.re.test(txt) : txt.indexOf(n.lc) >= 0;
    }
    var vals = fieldVals(rec, n.field);
    if (!vals.length) return false;
    var keys = FIELD_ALIASES[n.field] || [n.field];
    var isPath = keys.some(function (k) { return PATH_FIELDS[k]; });
    for (var i = 0; i < vals.length; i++) {
      var v = vals[i];
      if (n.exists) return true;
      if (n.cmp) {
        var a, b;
        if (n.field === 't' || n.field === 'time') { a = v; b = n.tv; if (b == null) return false; }
        else { a = Number(v); b = n.num; if (isNaN(a) || isNaN(b)) continue; }
        if ((n.cmp === '>' && a > b) || (n.cmp === '<' && a < b) || (n.cmp === '>=' && a >= b) || (n.cmp === '<=' && a <= b)) return true;
        continue;
      }
      if (n.field === 't' || n.field === 'time') v = fmtTime(v, 'utc');
      if (n.re) { if (n.re.test(v) || (isPath && n.re.test(base(v)))) return true; }
      else { var lv = v.toLowerCase(); if (lv === n.lc || (isPath && base(lv) === n.lc)) return true; }
    }
    return false;
  }
  function evalQuery(n, rec) {
    switch (n.op) {
      case 'all': return true;
      case 'and': return evalQuery(n.a, rec) && evalQuery(n.b, rec);
      case 'or': return evalQuery(n.a, rec) || evalQuery(n.b, rec);
      case 'not': return !evalQuery(n.a, rec);
      case 'term': return matchTerm(n, rec);
    }
    return false;
  }

  function addProc(M, hid, p0, startOverride) {
    var p = lowerKeys(p0);
    p.host = hid;
    p.start = startOverride != null ? startOverride : ts(p.start);
    p.end = p.end ? ts(p.end) : null;
    p.pid = Number(p.pid);
    p.ppid = p.ppid == null || p.ppid === '' ? null : Number(p.ppid);
    p.name = p.name || base(p.image);
    p.uid = hid + ':' + p.pid + ':' + p.start;
    (M.pidIdx[hid][p.pid] = M.pidIdx[hid][p.pid] || []).push(p);
    return p;
  }
  function resolveIn(list, pid, t) {
    if (!list || !list.length) return null;
    var best = null;
    for (var i = 0; i < list.length; i++) if (list[i].start <= t + 1000 && (!best || list[i].start > best.start)) best = list[i];
    return best;
  }
  function resolveProc(M, hid, pid, t, extra) {
    if (pid == null || !M.pidIdx[hid]) return null;
    var l = M.pidIdx[hid][Number(pid)] || [];
    if (extra) l = l.concat(extra.filter(function (p) { return p.pid === Number(pid); }));
    return resolveIn(l, pid, t) || l[0] || null;
  }
  function linkParent(M, p, extra) {
    var par = p.ppid != null ? resolveProc(M, p.host, p.ppid, p.start, extra) : null;
    p._parent = (par && par !== p && par.start <= p.start + 1000) ? par : null;
  }
  function procEvent(p) {
    return { t: p.start, host: p.host, type: 'process', action: 'start', pid: p.pid, ppid: p.ppid, image: p.image, cmd: p.cmd, user: p.user, integrity: p.integrity, signer: p.signer, sha256: p.sha256, md5: p.md5, reputation: p.reputation, parent: p._parent ? p._parent.image : (p.parentimage || ''), _proc: p };
  }
  function normEvent(M, e0, t, extraProcs) {
    var e = lowerKeys(e0);
    delete e.repeat; delete e.time; delete e.offset;
    e.t = t;
    e.type = lc(e.type || 'process');
    e.action = lc(e.action || DEFAULT_ACTION[e.type] || '');
    if (e.pid != null) e.pid = Number(e.pid);
    var p = e.pid != null ? resolveProc(M, e.host, e.pid, e.t, extraProcs) : null;
    if (p) {
      e._proc = p;
      if (!e.image) e.image = p.image;
      if (!e.user) e.user = p.user;
      if (e.ppid == null) e.ppid = p.ppid;
      if (!e.parent && p._parent) e.parent = p._parent.image;
    }
    if (typeof e.answer === 'string') e.answer = e.answer.split(/\s*[,;]\s*/).filter(Boolean);
    if (e.type === 'dns' && !e.domain && e.query) e.domain = e.query;
    return e;
  }
  function expandEvent(M, e0, extraProcs) {
    var host = e0.host;
    if (!M.hostById[host]) return [];
    var r = e0.repeat, t0 = ts(e0.t || e0.time);
    if (!r) return [normEvent(M, e0, t0, extraProcs)];
    var out = [], every = (Number(r.every) || 60) * 1000;
    var until = r.until ? ts(r.until) : t0 + every * ((Number(r.count) || 1) - 1);
    var j = (Number(r.jitter) || 0) * 1000, step = r.lportStep == null ? 1 : Number(r.lportStep);
    for (var k = 0, t = t0; t <= until && k < 20000; k++, t += every) {
      var jt = j ? Math.round((((fnv(host + '|' + t0 + '|' + k) % 2001) / 1000) - 1) * j) : 0;
      var e = normEvent(M, e0, t + jt, extraProcs);
      if (e.lport != null && step) { var lp = Number(e.lport) + k * step; if (lp > 65535) lp = 49152 + ((lp - 49152) % 16383); e.lport = lp; }
      out.push(e);
    }
    return out;
  }
  function normCmd(s) {
    var t = String(s || '').trim().replace(/\s+/g, ' ');
    var m = /^(\S+)\s*([\s\S]*)$/.exec(t);
    if (!m) return '';
    var verb = lc(m[1]), rest = m[2];
    var alias = { tasklist: 'ps', 'get-process': 'ps', gps: 'ps', ss: 'netstat', 'get-nettcpconnection': 'netstat', ls: 'dir', 'get-childitem': 'dir', gci: 'dir', 'get-filehash': 'hash', sha256sum: 'hash', filehash: 'hash', type: 'cat', 'get-content': 'cat', gc: 'cat' };
    verb = alias[verb] || verb;
    if (verb === 'ps' || verb === 'netstat' || verb === 'help') return verb;
    if (verb === 'reg') {
      var mq = /^query\s+([\s\S]*)$/i.exec(rest);
      if (!mq) return 'reg ' + lc(rest);
      verb = 'reg query'; rest = mq[1];
      var rec = /(^|\s)\/s(\s|$)/i.test(rest);
      rest = rest.replace(/(^|\s)\/[a-z]+(?=\s|$)/gi, ' ').trim();
      return verb + ' ' + normKey(rest) + (rec ? ' /s' : '');
    }
    rest = rest.replace(/(^|\s)-algorithm\s+\S+/i, ' ').replace(/(^|\s)-(path|literalpath|force|recurse)(?=\s|$)/gi, ' ');
    rest = rest.replace(/(^|\s)-[a-z]+(?=\s|$)/gi, ' ').replace(/(^|\s)\/[a-z](?=\s|$)/gi, ' ').trim();
    return verb + ' ' + normPath(rest);
  }
  function normKey(k) {
    var s = String(k || '').trim().replace(/^"+|"+$/g, '').replace(/\\+$/, '');
    s = s.replace(/^HKEY_LOCAL_MACHINE/i, 'HKLM').replace(/^HKEY_CURRENT_USER/i, 'HKCU').replace(/^HKEY_USERS/i, 'HKU').replace(/^HKEY_CLASSES_ROOT/i, 'HKCR').replace(/^(HKLM|HKCU|HKU|HKCR):/i, '$1');
    return lc(s);
  }
  function longKey(k) {
    return String(k).replace(/^HKLM(?=\\|$)/i, 'HKEY_LOCAL_MACHINE').replace(/^HKCU(?=\\|$)/i, 'HKEY_CURRENT_USER').replace(/^HKU(?=\\|$)/i, 'HKEY_USERS').replace(/^HKCR(?=\\|$)/i, 'HKEY_CLASSES_ROOT');
  }

  function prepare(raw, sid) {
    var M = { id: sid, raw: raw, title: raw.title || sid, start: ts(raw.start), hosts: [], hostById: {}, procs: {}, pidIdx: {}, events: [], evByHost: {}, persist: [], persistByHost: {}, dets: [], detById: {}, rules: [], lr: {}, triage: raw.triage || {}, n: 0 };
    (raw.hosts || []).forEach(function (h0) {
      var h = lowerKeys(h0);
      h.id = h.id || h.hostname;
      h.family = lc(h.osfamily || (/(linux|ubuntu|debian|rhel|centos|red hat|rocky|alma)/i.test(h.os || '') ? 'linux' : 'windows'));
      h.lastseen = h.lastseen ? ts(h.lastseen) : null;
      h.sensor = lc(h.sensor || 'online');
      h.criticality = lc(h.criticality || 'medium');
      h.tags = h.tags || [];
      M.hosts.push(h); M.hostById[h.id] = h;
      M.procs[h.id] = []; M.pidIdx[h.id] = {}; M.evByHost[h.id] = []; M.persistByHost[h.id] = []; M.lr[h.id] = {};
    });
    var P = raw.processes || {};
    Object.keys(P).forEach(function (hid) {
      if (!M.hostById[hid]) return;
      P[hid].forEach(function (p0) { M.procs[hid].push(addProc(M, hid, p0)); });
    });
    M.hosts.forEach(function (h) {
      M.procs[h.id].sort(function (a, b) { return a.start - b.start || a.pid - b.pid; });
      M.procs[h.id].forEach(function (p) { linkParent(M, p); });
      M.procs[h.id].forEach(function (p) { if (!p.noevent) M.events.push(procEvent(p)); });
    });
    (raw.events || []).forEach(function (e0) { expandEvent(M, e0).forEach(function (e) { M.events.push(e); }); });
    M.events.sort(function (a, b) { return a.t - b.t; });
    M.events.forEach(function (e) { e._n = M.n++; M.evByHost[e.host].push(e); });
    var PS = raw.persistence || {};
    Object.keys(PS).forEach(function (hid) {
      if (!M.hostById[hid]) return;
      PS[hid].forEach(function (x0) {
        var x = lowerKeys(x0);
        x.host = hid; x.type = 'persistence'; x.t = x.time ? ts(x.time) : null; delete x.time; x._n = M.n++;
        M.persist.push(x); M.persistByHost[hid].push(x);
      });
    });
    (raw.detections || []).forEach(function (d0) {
      var d = lowerKeys(d0);
      d.t = ts(d.time);
      d.severity = lc(d.severity || 'medium');
      d.pids = (d.pids || []).concat(d.pid != null ? [d.pid] : []).map(Number);
      d._procs = d.pids.map(function (pid) { return resolveProc(M, d.host, pid, d.t); }).filter(Boolean);
      M.dets.push(d); M.detById[d.id] = d;
    });
    M.dets.sort(function (a, b) { return b.t - a.t; });
    (raw.rules || []).forEach(function (r) { var x = lowerKeys(r); x.on = lc(x.on); M.rules.push(x); });
    var LR = raw.liveResponse || raw.liveresponse || {};
    Object.keys(LR).forEach(function (hid) {
      if (!M.lr[hid]) return;
      Object.keys(LR[hid]).forEach(function (k) { M.lr[hid][normCmd(k)] = LR[hid][k]; });
    });
    return M;
  }

  function effects(M, st) {
    var clock = M.start + (Number(st.clock) || 0) * 1000;
    var E = { clock: clock, iso: {}, pendingIso: {}, killed: {}, quar: {}, hides: [], hideDet: {}, synth: [], addProcs: {}, msgs: {}, _sup: {}, _hev: {} };
    var sn = 0;
    function synth(host, t, type, action, o) { var e = ext({ t: t, host: host, type: type, action: action, _n: 1e8 + (sn++), _synth: true }, o || {}); E.synth.push(e); return e; }
    (st.actions || []).forEach(function (a) {
      var h = M.hostById[a.host];
      if (!h || a.ok === false) return;
      if (a.type === 'isolate') {
        if (h.sensor === 'offline') E.pendingIso[a.host] = a.at;
        else { (E.iso[a.host] = E.iso[a.host] || []).push([a.at + ISO_DELAY, Infinity]); synth(a.host, a.at + ISO_DELAY, 'sensor', 'contain', { text: 'Network containment enabled by analyst. Only the sensor management channel stays open.' }); }
      } else if (a.type === 'release') {
        delete E.pendingIso[a.host];
        var l = E.iso[a.host];
        if (l && l.length && l[l.length - 1][1] === Infinity) { l[l.length - 1][1] = a.at + ISO_DELAY; synth(a.host, a.at + ISO_DELAY, 'sensor', 'release', { text: 'Network containment lifted by analyst.' }); }
      } else if (a.type === 'kill') {
        (E.killed[a.host] = E.killed[a.host] || {})[a.uid] = a.at;
        synth(a.host, a.at, 'process', 'terminate', { pid: a.pid, image: a.path, text: 'Process terminated by analyst (response action)', user: 'NT AUTHORITY\\SYSTEM' });
      } else if (a.type === 'quarantine') {
        (E.quar[a.host] = E.quar[a.host] || []).push({ path: normPath(a.path), at: a.at });
        synth(a.host, a.at, 'file', 'quarantine', { path: a.path, sha256: a.sha256 || '', text: 'File quarantined by analyst (response action)' });
      }
      M.rules.forEach(function (r) {
        if (r.on !== a.type) return;
        if (r.host && r.host !== a.host) return;
        if (r.pid != null && Number(r.pid) !== Number(a.pid)) return;
        if (r.path && normPath(r.path) !== normPath(a.path)) return;
        if (r.before && a.at > ts(r.before)) return;
        if (r.after && a.at < ts(r.after)) return;
        if (r.message) (E.msgs[a.n] = E.msgs[a.n] || []).push(r.message);
        if (r.hide) { try { E.hides.push({ host: r.hidehost || a.host, after: a.at, node: parseQuery(r.hide) }); } catch (err) {} }
        (r.hidedetections || []).forEach(function (id) { if (E.hideDet[id] == null || E.hideDet[id] > a.at) E.hideDet[id] = a.at; });
        (r.addprocesses || []).forEach(function (p0) {
          var hid = p0.host || a.host;
          if (!M.hostById[hid]) return;
          var list = E.addProcs[hid] = E.addProcs[hid] || [];
          var p = addProcLite(hid, p0, a.at + (Number(p0.offset) || 0) * 1000);
          list.push(p);
          linkParent(M, p, list);
          E.synth.push(ext(procEvent(p), { _n: 1e8 + (sn++), _synth: true }));
        });
        (r.add || []).forEach(function (e0) {
          var hid = e0.host || a.host;
          if (!M.hostById[hid]) return;
          var copy = ext({}, e0); copy.host = hid; copy.t = a.at + (Number(e0.offset) || 0) * 1000;
          expandEvent(M, copy, E.addProcs[hid]).forEach(function (e) { e._n = 1e8 + (sn++); e._synth = true; E.synth.push(e); });
        });
      });
    });
    return E;
  }
  function addProcLite(hid, p0, start) {
    var p = lowerKeys(p0);
    delete p.offset; delete p.host;
    p.host = hid; p.start = start; p.end = p.end ? ts(p.end) : null; p.pid = Number(p.pid);
    p.ppid = p.ppid == null ? null : Number(p.ppid); p.name = p.name || base(p.image); p.uid = hid + ':' + p.pid + ':' + p.start;
    return p;
  }
  function quarAt(E, hid, path) {
    var l = E.quar[hid];
    if (!l || !path) return null;
    var n = normPath(path), r = null;
    l.forEach(function (x) { if (x.path === n && (r == null || x.at < r)) r = x.at; });
    return r;
  }
  function analystEnd(E, p) {
    var r = null, k = E.killed[p.host] && E.killed[p.host][p.uid];
    if (k != null && k >= p.start) r = k;
    var q = quarAt(E, p.host, p.image);
    if (q != null && q >= p.start && (r == null || q < r)) r = q;
    return r;
  }
  function procEnd(E, p) { var e = p.end || Infinity, a = analystEnd(E, p); return a != null && a < e ? a : e; }
  function suppressed(E, p) {
    if (hasOwn.call(E._sup, p.uid)) return E._sup[p.uid];
    E._sup[p.uid] = false;
    var q = quarAt(E, p.host, p.image), r = q != null && q < p.start;
    if (!r && p._parent) { var ae = analystEnd(E, p._parent); r = (ae != null && ae < p.start) || suppressed(E, p._parent); }
    E._sup[p.uid] = r;
    return r;
  }
  function procVisible(E, p) { return p.start <= E.clock && !suppressed(E, p); }
  function procRunning(E, p) { return procVisible(E, p) && procEnd(E, p) > E.clock; }
  function inIso(E, hid, t) { var l = E.iso[hid]; if (!l) return false; for (var i = 0; i < l.length; i++) if (t >= l[i][0] && t < l[i][1]) return true; return false; }
  function isoByIp(M, E, ip, t) { for (var hid in E.iso) if (M.hostById[hid] && M.hostById[hid].ip === ip && inIso(E, hid, t)) return true; return false; }
  var ST_OK = { blocked: false }, ST_BLOCKED = { blocked: true };
  function evState(M, E, e) {
    if (e.t > E.clock) return null;
    var p = e._proc;
    if (p && !e._synth) {
      if (suppressed(E, p)) return null;
      if (!(e.type === 'process' && e.action === 'start')) { var ae = analystEnd(E, p); if (ae != null && e.t > ae) return null; }
    }
    for (var i = 0; i < E.hides.length; i++) { var h = E.hides[i]; if (h.host === e.host && e.t > h.after && evalQuery(h.node, e)) return null; }
    if ((e.type === 'network' || e.type === 'dns') && !e.allowwhenisolated && e.action !== 'listen') {
      if (inIso(E, e.host, e.t) || (e.raddr && isoByIp(M, E, e.raddr, e.t))) return ST_BLOCKED;
    }
    return ST_OK;
  }
  function hostEvents(M, E, hid) {
    if (E._hev[hid]) return E._hev[hid];
    var out = [];
    M.evByHost[hid].forEach(function (e) { var s = evState(M, E, e); if (s) out.push({ e: e, blocked: s.blocked }); });
    E.synth.forEach(function (e) { if (e.host === hid) { var s = evState(M, E, e); if (s) out.push({ e: e, blocked: s.blocked }); } });
    out.sort(function (a, b) { return a.e.t - b.e.t || a.e._n - b.e._n; });
    E._hev[hid] = out;
    return out;
  }
  function allEvents(M, E) {
    var out = [];
    M.hosts.forEach(function (h) { out = out.concat(hostEvents(M, E, h.id)); });
    out.sort(function (a, b) { return a.e.t - b.e.t || a.e._n - b.e._n; });
    return out;
  }
  function hostProcs(M, E, hid) {
    var l = M.procs[hid] || [];
    if (E.addProcs[hid]) l = l.concat(E.addProcs[hid]);
    return l.filter(function (p) { return procVisible(E, p); });
  }
  function visibleDets(M, E) {
    return M.dets.filter(function (d) { return d.t <= E.clock && !(E.hideDet[d.id] != null && E.hideDet[d.id] < d.t); });
  }
  function isolation(M, E, hid) {
    if (E.pendingIso[hid] != null) return 'pending';
    return inIso(E, hid, E.clock) ? 'isolated' : (E.iso[hid] && E.iso[hid].length && E.iso[hid][E.iso[hid].length - 1][0] > E.clock ? 'pending' : 'normal');
  }

  function knownFiles(M, E, hid) {
    var F = {};
    function put(path, o) {
      if (!path || !/^([a-z]:\\|\/|\\\\)/i.test(String(path).trim())) return;
      var k = normPath(path), cur = F[k];
      if (!cur) cur = F[k] = { path: String(path).trim(), t: null, size: null, sha256: null, deleted: false, owner: null };
      if (o.sha256 && !cur.sha256) cur.sha256 = o.sha256;
      if (o.size != null && cur.size == null) cur.size = Number(o.size);
      if (o.t != null && (cur.t == null || o.t < cur.t) && !o.weak) cur.t = o.t;
      if (o.owner && !cur.owner) cur.owner = o.owner;
    }
    hostProcs(M, E, hid).forEach(function (p) { put(p.image, { sha256: p.sha256, weak: true }); });
    (M.persistByHost[hid] || []).forEach(function (x) {
      put(x.image, { sha256: x.sha256, t: x.t, weak: true });
      if (/^[a-z]:\\.*\\startup$/i.test(x.location || '') && x.entry) put(x.location + '\\' + x.entry, { t: x.t });
    });
    hostEvents(M, E, hid).forEach(function (r) {
      var e = r.e;
      if (e.type === 'module') put(e.path, { sha256: e.sha256, weak: true });
      if (e.type !== 'file' || !e.path) return;
      var k = normPath(e.path);
      if (e.action === 'delete' || e.action === 'quarantine') { put(e.path, {}); F[k].deleted = true; if (e.sha256 && !F[k].sha256) F[k].sha256 = e.sha256; return; }
      if (e.action === 'rename' && e.target) { put(e.path, {}); F[k].deleted = true; put(e.target, { sha256: e.sha256, size: e.size, t: e.t, owner: e.owner }); F[normPath(e.target)].deleted = false; return; }
      put(e.path, { sha256: e.sha256, size: e.size, t: e.t, owner: e.owner });
      F[k].deleted = false;
      if (e.sha256) F[k].sha256 = e.sha256;
      if (e.size != null) F[k].size = Number(e.size);
      F[k].t = e.t;
    });
    return F;
  }
  function fileSize(f) { return f.size != null ? f.size : 20480 + (fnv(normPath(f.path)) % 900) * 1024; }
  function fileTime(f) { return f.t != null ? f.t : Date.UTC(2026, 5, 12, 14, 41) + (fnv(normPath(f.path)) % 3000) * 60000; }

  function lrHelp(h) {
    if (h.family === 'linux') return ['Available read-only commands on ' + h.id + ':', '  ps                 running processes (ps -ef)', '  netstat            sockets and connections (ss -tunap)', '  ls <path>          list a directory (ls -la)', '  cat <file>         print a text file', '  sha256sum <file>   hash a file', '  help               this list'].join('\n');
    return ['Available read-only commands on ' + h.id + ':', '  ps                 running processes', '  netstat            connections and listening ports (netstat -ano)', '  dir <path>         list a directory', '  reg query <key>    read a registry key (add /s for subkeys)', '  hash <file>        SHA-256 of a file (Get-FileHash)', '  help               this list'].join('\n');
  }
  function lrPs(M, E, h) {
    var ps = hostProcs(M, E, h.id).filter(function (p) { return procEnd(E, p) > E.clock; }).sort(function (a, b) { return a.pid - b.pid; });
    if (h.family === 'linux') {
      var o = ['UID          PID    PPID  C STIME TTY          TIME CMD'];
      ps.forEach(function (p) { var d = new Date(p.start); var st = (E.clock - p.start > 86400000) ? ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()] + p2(d.getUTCDate()) : p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()); o.push(padR(String(p.user || 'root').split('\\').pop().slice(0, 8), 8) + padL(p.pid, 8) + padL(p.ppid == null ? 0 : p.ppid, 8) + '  0 ' + padR(st, 5) + ' ?        00:00:00 ' + (p.cmd || p.image)); });
      return o.join('\n');
    }
    var out = [padR('PID', 7) + padR('PPID', 7) + padR('User', 30) + padR('Name', 26) + 'Path'];
    out.push(padR('---', 7) + padR('----', 7) + padR('----', 30) + padR('----', 26) + '----');
    ps.forEach(function (p) { out.push(padR(p.pid, 7) + padR(p.ppid == null ? '' : p.ppid, 7) + padR(p.user || '', 30) + padR(p.name, 26) + (p.image || '')); });
    return out.join('\n');
  }
  function lrNetstat(M, E, h) {
    var evs = hostEvents(M, E, h.id), listen = {}, conns = [];
    evs.forEach(function (r) {
      var e = r.e;
      if (e.type !== 'network') return;
      if (e.action === 'listen') { listen[(e.proto || 'tcp') + '|' + (e.laddr || '0.0.0.0') + '|' + e.lport] = e; return; }
      var p = e._proc;
      if (p && procEnd(E, p) <= E.clock) return;
      var age = E.clock - e.t, dur = (Number(e.duration) || 90) * 1000;
      if (age < 0) return;
      var state = null;
      if (r.blocked) { if (age < 30000) state = 'SYN_SENT'; }
      else if (age < dur) state = 'ESTABLISHED';
      else if (age < dur + 120000 && lc(e.proto || 'tcp') === 'tcp') state = 'TIME_WAIT';
      if (state) conns.push({ e: e, state: state });
    });
    var rows = [];
    Object.keys(listen).forEach(function (k) { var e = listen[k]; rows.push({ proto: (e.proto || 'tcp').toUpperCase(), l: (e.laddr || '0.0.0.0') + ':' + e.lport, r: lc(e.proto) === 'udp' ? '*:*' : '0.0.0.0:0', state: lc(e.proto) === 'udp' ? '' : 'LISTENING', pid: e.pid, name: base(e.image) }); });
    conns.forEach(function (c) { var e = c.e; rows.push({ proto: (e.proto || 'tcp').toUpperCase(), l: (e.laddr || h.ip) + ':' + (e.lport || ''), r: e.raddr + ':' + e.rport, state: c.state === 'TIME_WAIT' ? 'TIME_WAIT' : c.state, pid: c.state === 'TIME_WAIT' ? 0 : e.pid, name: base(e.image) }); });
    if (h.family === 'linux') {
      var o = ['Netid State      Local Address:Port        Peer Address:Port     Process'];
      rows.forEach(function (r) { o.push(padR(lc(r.proto), 6) + padR(r.state === 'LISTENING' ? 'LISTEN' : r.state === 'ESTABLISHED' ? 'ESTAB' : r.state || 'UNCONN', 11) + padR(r.l, 26) + padR(r.r === '0.0.0.0:0' ? '0.0.0.0:*' : r.r, 22) + (r.pid ? 'users:(("' + r.name + '",pid=' + r.pid + '))' : '')); });
      return o.join('\n');
    }
    var out = ['', 'Active Connections', '', '  Proto  Local Address          Foreign Address        State           PID'];
    rows.forEach(function (r) { out.push('  ' + padR(r.proto, 7) + padR(r.l, 23) + padR(r.r, 23) + padR(r.state, 16) + (r.pid || 0)); });
    return out.join('\n');
  }
  function winDate(t) {
    var d = shift(t, 'local'), h = d.getUTCHours(), ap = h >= 12 ? 'PM' : 'AM', h12 = h % 12 || 12;
    return p2(d.getUTCMonth() + 1) + '/' + p2(d.getUTCDate()) + '/' + d.getUTCFullYear() + '  ' + p2(h12) + ':' + p2(d.getUTCMinutes()) + ' ' + ap;
  }
  var LX_NOW = 0;
  function lxDate(t) { var d = new Date(t); return ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()] + ' ' + padL(d.getUTCDate(), 2) + ' ' + (LX_NOW && Math.abs(LX_NOW - t) > 15724800000 ? ' ' + d.getUTCFullYear() : p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes())); }
  function lrDir(M, E, h, arg) {
    var F = knownFiles(M, E, h.id), dir = normPath(arg), files = [], dirs = {}, display = null;
    Object.keys(F).forEach(function (k) {
      var f = F[k];
      if (f.deleted) return;
      var d = normPath(dirOf(f.path));
      if (d === dir) { files.push(f); if (!display) display = dirOf(f.path); return; }
      if (k.indexOf(dir + '\\') === 0) {
        var seg = String(f.path).replace(/\//g, '\\').slice(dir.length + 1).split('\\')[0];
        if (!dirs[lc(seg)]) dirs[lc(seg)] = { name: seg, t: fileTime(f) };
        else if (fileTime(f) > dirs[lc(seg)].t) dirs[lc(seg)].t = fileTime(f);
        if (!display) display = String(f.path).slice(0, dir.length) || arg;
      }
    });
    if (!files.length && !Object.keys(dirs).length) return h.family === 'linux' ? 'ls: no data: this simulated host has no recorded files under ' + arg : 'No data: this simulated host has no recorded files under ' + arg;
    display = display || arg;
    files.sort(function (a, b) { return lc(base(a.path)) < lc(base(b.path)) ? -1 : 1; });
    var dl = Object.keys(dirs).sort().map(function (k) { return dirs[k]; });
    var newest = Math.max.apply(null, dl.map(function (d) { return d.t; }).concat(files.map(fileTime)));
    if (h.family === 'linux') {
      var tot = 0, o = [];
      LX_NOW = E.clock;
      o.push('drwxr-xr-x ' + padL(2 + dl.length, 2) + ' root root ' + padL(4096, 9) + ' ' + lxDate(newest) + ' .');
      o.push('drwxr-xr-x ' + padL(4, 2) + ' root root ' + padL(4096, 9) + ' ' + lxDate(Date.UTC(2026, 5, 12, 9, 38)) + ' ..');
      dl.forEach(function (d) { o.push('drwxr-xr-x ' + padL(2, 2) + ' root root ' + padL(4096, 9) + ' ' + lxDate(d.t) + ' ' + d.name); });
      files.forEach(function (f) {
        var sz = fileSize(f); tot += sz;
        var own = f.owner || 'root root', mode = /\.(sh|py)$|\/bin\/|\/sbin\//.test(f.path) || !/\.[a-z0-9]{1,5}$/i.test(base(f.path)) ? '-rwxr-xr-x' : '-rw-r--r--';
        o.push(mode + ' ' + padL(1, 2) + ' ' + padR(own, 9) + ' ' + padL(sz, 9) + ' ' + lxDate(fileTime(f)) + ' ' + base(f.path));
      });
      LX_NOW = 0;
      return 'total ' + (Math.ceil(tot / 4096) * 4 + 8) + '\n' + o.join('\n');
    }
    var out = [' Volume in drive ' + (display.charAt(0).toUpperCase() || 'C') + ' has no label.', ' Directory of ' + display, ''];
    var tb = 0;
    out.push(winDate(newest) + '    <DIR>          .');
    out.push(winDate(newest) + '    <DIR>          ..');
    dl.forEach(function (d) { out.push(winDate(d.t) + '    <DIR>          ' + d.name); });
    files.forEach(function (f) { var sz = fileSize(f); tb += sz; out.push(winDate(fileTime(f)) + ' ' + padL(comma(sz), 17) + ' ' + base(f.path)); });
    out.push(padL(files.length, 16) + ' File(s) ' + padL(comma(tb), 14) + ' bytes');
    out.push(padL(dl.length + 2, 16) + ' Dir(s)');
    return out.join('\n');
  }
  function shortKey(h, k) {
    var s = String(k || '').trim().replace(/^"+|"+$/g, '').replace(/\\+$/, '');
    s = s.replace(/^HKEY_LOCAL_MACHINE/i, 'HKLM').replace(/^HKEY_CURRENT_USER/i, 'HKCU').replace(/^HKEY_USERS/i, 'HKU').replace(/^HKEY_CLASSES_ROOT/i, 'HKCR').replace(/^(HKLM|HKCU|HKU|HKCR):/i, '$1');
    s = s.replace(/^(HKLM|HKCU|HKU|HKCR)(?=\\|$)/i, function (m) { return m.toUpperCase(); });
    if (h.usersid && lc(s).indexOf('hku\\' + lc(h.usersid)) === 0) s = 'HKCU' + s.slice(4 + h.usersid.length);
    return s;
  }
  function regStore(M, E, h) {
    var K = {};
    function key(k) { return lc(shortKey(h, k)); }
    function put(k, name, type, data, del) {
      var n = key(k);
      var o = K[n] = K[n] || { name: n, orig: shortKey(h, k), values: {}, order: [] };
      if (del) { delete o.values[lc(name)]; return; }
      if (name == null) return;
      if (!o.values[lc(name)]) o.order.push(lc(name));
      o.values[lc(name)] = { name: name, type: type || 'REG_SZ', data: data == null ? '' : data };
    }
    (M.persistByHost[h.id] || []).forEach(function (x) {
      if (!/^HK/i.test(x.location || '')) return;
      if (x.category === 'Services') put(x.location + '\\' + x.entry, 'ImagePath', 'REG_EXPAND_SZ', x.launch);
      else if (x.category === 'Image Hijacks') put(x.location + '\\' + x.entry, 'Debugger', 'REG_SZ', x.launch);
      else if (x.category === 'Logon' || x.category === 'Winlogon') put(x.location, x.entry, 'REG_SZ', x.launch);
      else if (x.category === 'COM') put(x.location, '', 'REG_SZ', x.image);
    });
    hostEvents(M, E, h.id).forEach(function (r) {
      var e = r.e;
      if (e.type !== 'registry' || !e.key) return;
      if (e.action === 'delete' && e.value == null) { delete K[key(e.key)]; return; }
      if (e.action === 'delete') { put(e.key, e.value, null, null, true); return; }
      put(e.key, e.value == null ? null : e.value, e.datatype || e.regtype, e.data);
    });
    return K;
  }
  function lrReg(M, E, h, arg, rec) {
    if (h.family === 'linux') return 'reg: command not found';
    var K = regStore(M, E, h), sk = shortKey(h, arg), want = lc(sk);
    var keys = Object.keys(K), subs = {}, found = !!K[want], disp = K[want] ? K[want].orig : null;
    keys.forEach(function (k) {
      if (k.indexOf(want + '\\') !== 0) return;
      found = true;
      var orig = K[k].orig, seg = orig.slice(want.length + 1).split('\\')[0];
      subs[lc(seg)] = seg;
      if (!disp) disp = orig.slice(0, want.length);
    });
    if (!found) return 'No data: this key is not in the simulated registry snapshot of ' + h.id + '.';
    disp = longKey(disp || sk);
    var out = [];
    function dump(k, label) {
      var o = K[k];
      out.push('');
      out.push(label);
      if (o) o.order.forEach(function (n) { var v = o.values[n]; if (v) out.push('    ' + (v.name === '' || lc(v.name) === '(default)' ? '(Default)' : v.name) + '    ' + v.type + '    ' + v.data); });
    }
    dump(want, disp);
    if (rec) {
      keys.filter(function (k) { return k.indexOf(want + '\\') === 0; }).sort().forEach(function (k) { dump(k, longKey(K[k].orig)); });
    } else {
      out.push('');
      Object.keys(subs).sort().forEach(function (s) { out.push(disp + '\\' + subs[s]); });
    }
    return out.join('\n').replace(/^\n/, '');
  }
  function lrHash(M, E, h, arg) {
    var F = knownFiles(M, E, h.id), f = F[normPath(arg)];
    if (!f || f.deleted) return h.family === 'linux' ? 'sha256sum: ' + arg + ': No such file or directory' : 'Get-FileHash: Cannot find path \'' + arg + '\' because it does not exist.';
    var sha = f.sha256 || fakeHex('file|' + h.id + '|' + normPath(arg), 64);
    if (h.family === 'linux') return sha + '  ' + f.path;
    return '\nAlgorithm       Hash                                                                   Path\n---------       ----                                                                   ----\nSHA256          ' + sha.toUpperCase() + '       ' + f.path;
  }
  function lrRun(M, E, hid, cmdline) {
    var h = M.hostById[hid];
    if (!h) return { ok: false, out: 'Unknown host.' };
    if (h.sensor === 'offline') return { ok: false, out: 'Live response session could not be established: the sensor on ' + hid + ' is offline (last seen ' + fmtTime(h.lastseen, 'utc') + ' UTC).' };
    var n = normCmd(cmdline);
    if (!n) return { ok: false, out: '' };
    var canned = M.lr[hid] && M.lr[hid][n];
    if (canned != null) return { ok: true, out: canned };
    var sp = n.indexOf(' '), verb = sp < 0 ? n : n.slice(0, sp), raw = String(cmdline).trim().replace(/\s+/g, ' ');
    var rawArg = raw.replace(/^\S+\s*/, '');
    if (/^reg query/.test(n)) {
      var rec = / \/s$/.test(n);
      var karg = rawArg.replace(/^query\s+/i, '').replace(/(^|\s)\/[a-z]+(?=\s|$)/gi, ' ').trim();
      return { ok: true, out: lrReg(M, E, h, karg, rec) };
    }
    var parg = rawArg.replace(/(^|\s)-algorithm\s+\S+/i, ' ').replace(/(^|\s)-[a-z]+(?=\s|$)/gi, ' ').replace(/(^|\s)\/[a-z](?=\s|$)/gi, ' ').trim().replace(/^"+|"+$/g, '');
    switch (verb) {
      case 'help': return { ok: true, out: lrHelp(h) };
      case 'ps': return { ok: true, out: lrPs(M, E, h) };
      case 'netstat': return { ok: true, out: lrNetstat(M, E, h) };
      case 'dir': if (!parg) return { ok: false, out: 'Give a path, for example ' + (h.family === 'linux' ? 'ls -la /tmp' : 'dir C:\\Users\\Public') }; return { ok: true, out: lrDir(M, E, h, parg) };
      case 'hash': if (!parg) return { ok: false, out: 'Give a file path.' }; return { ok: true, out: lrHash(M, E, h, parg) };
      case 'cat': if (h.family !== 'linux') return { ok: false, out: 'Not available in this console. Use dir, reg query or hash.' }; return { ok: true, out: 'No data: ' + parg + ' was not collected in this simulation.' };
    }
    return { ok: false, out: '\'' + raw.split(' ')[0] + '\' is not an available live response command. Type help for the list. Live response here is read-only.' };
  }

  var TRIAGE_WIN = [
    ['C/$MFT', 262144000], ['C/$Extend/$UsnJrnl_$J', 41943040], ['C/$LogFile', 67108864],
    ['C/Windows/System32/config/SYSTEM', 18874368], ['C/Windows/System32/config/SOFTWARE', 92274688], ['C/Windows/System32/config/SAM', 65536], ['C/Windows/System32/config/SECURITY', 65536], ['C/Windows/System32/config/DEFAULT', 524288],
    ['C/Windows/System32/winevt/Logs/Security.evtx', 20975616], ['C/Windows/System32/winevt/Logs/System.evtx', 20975616], ['C/Windows/System32/winevt/Logs/Application.evtx', 20975616],
    ['C/Windows/System32/winevt/Logs/Microsoft-Windows-PowerShell%4Operational.evtx', 15732736], ['C/Windows/System32/winevt/Logs/Windows PowerShell.evtx', 15732736],
    ['C/Windows/System32/winevt/Logs/Microsoft-Windows-TaskScheduler%4Operational.evtx', 10489856], ['C/Windows/System32/winevt/Logs/Microsoft-Windows-WMI-Activity%4Operational.evtx', 1052672],
    ['C/Windows/System32/winevt/Logs/Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx', 1052672], ['C/Windows/System32/winevt/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx', 1052672],
    ['C/Windows/AppCompat/Programs/Amcache.hve', 3407872],
    ['C/Windows/System32/wbem/Repository/OBJECTS.DATA', 28311552], ['C/Windows/System32/wbem/Repository/INDEX.BTR', 4718592],
    ['C/Windows/System32/sru/SRUDB.dat', 33554432]
  ];
  var TRIAGE_LX = [
    ['var/log/auth.log', 2097152], ['var/log/auth.log.1', 4194304], ['var/log/syslog', 8388608], ['var/log/syslog.1', 16777216], ['var/log/wtmp', 393216], ['var/log/btmp', 65536], ['var/log/lastlog', 292292], ['var/log/audit/audit.log', 6291456],
    ['var/log/journal/system.journal', 67108864], ['etc/passwd', 2412], ['etc/group', 1013], ['etc/shadow', 1356], ['etc/sudoers', 1800], ['etc/crontab', 1136], ['etc/hosts', 221], ['etc/ssh/sshd_config', 3254],
    ['root/.bash_history', 18211], ['root/.ssh/authorized_keys', 742]
  ];
  function triagePackage(M, E, hid, at) {
    var h = M.hostById[hid], files = [];
    function add(p, s) { files.push({ path: p, size: s != null ? s : 4096 + fnv(hid + p) % 2000000 }); }
    var stamp = fmtTime(at, 'utc').replace(/[-: ]/g, '').replace(/^(\d{8})(\d{6})$/, '$1T$2Z');
    if (h.family === 'linux') {
      TRIAGE_LX.forEach(function (x) { add(x[0], x[1] + fnv(hid + x[0]) % 4096); });
      (M.persistByHost[hid] || []).forEach(function (x) { if (/^\//.test(x.path || '')) add(String(x.path).slice(1), 300 + fnv(x.path) % 2000); });
      hostEvents(M, E, hid).forEach(function (r) { var e = r.e; if (e.type === 'logon' && e.user && !/^root$/i.test(e.user)) { var u = String(e.user).split('@')[0].split('\\').pop(); add('home/' + u + '/.bash_history', 2000 + fnv(u) % 30000); } });
      add('live/ps-ef.txt', 18000); add('live/ss-tunap.txt', 6000); add('live/lsmod.txt', 4200); add('live/systemctl-list-timers.txt', 2400);
    } else {
      TRIAGE_WIN.forEach(function (x) { add(x[0], x[1]); });
      if (/sysmon/i.test((h.tags || []).join(' ')) || hostProcs(M, E, hid).some(function (p) { return /sysmon/i.test(p.name); })) add('C/Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx', 67112960);
      var users = {};
      if (h.user) users[String(h.user).split('\\').pop()] = 1;
      hostProcs(M, E, hid).forEach(function (p) { var u = String(p.user || ''); if (/^KESTREL\\/i.test(u)) users[u.split('\\').pop()] = 1; });
      Object.keys(users).sort().forEach(function (u) {
        add('C/Users/' + u + '/NTUSER.DAT', 3145728 + fnv(u) % 2000000);
        add('C/Users/' + u + '/AppData/Local/Microsoft/Windows/UsrClass.dat', 1048576 + fnv(u + 'c') % 900000);
        add('C/Users/' + u + '/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt', 900 + fnv(u + 'p') % 9000);
        add('C/Users/' + u + '/AppData/Local/Microsoft/Edge/User Data/Default/History', 2097152 + fnv(u + 'h') % 4000000);
      });
      var seen = {};
      hostProcs(M, E, hid).forEach(function (p) {
        var nm = String(p.name || '').toUpperCase();
        if (!nm || seen[nm] || /^(SYSTEM|REGISTRY|MEMORY COMPRESSION|SECURE SYSTEM)$/.test(nm)) return;
        seen[nm] = 1;
        add('C/Windows/Prefetch/' + nm + '-' + fakeHex('pf' + lc(p.image), 8).toUpperCase() + '.pf', 4000 + fnv(nm) % 60000);
      });
      (M.persistByHost[hid] || []).forEach(function (x) {
        if (x.category === 'Tasks' && /^\\/.test(x.entry || '')) add('C/Windows/System32/Tasks' + String(x.entry).replace(/\\/g, '/'), 2000 + fnv(x.entry) % 3000);
        if (/Startup$/i.test(x.location || '')) add(String(x.location).replace(/^([A-Z]):\\/i, '$1/').replace(/\\/g, '/') + '/' + x.entry, 1200 + fnv(x.entry) % 2000);
      });
      add('live/processes.csv', 64000); add('live/netstat.csv', 9000); add('live/autoruns.csv', 180000); add('live/dns-cache.txt', 7000); add('live/services.csv', 22000);
    }
    (M.triage[hid] || []).forEach(function (x) { add(x.path, x.size); });
    files.sort(function (a, b) { return a.path < b.path ? -1 : 1; });
    var total = files.reduce(function (s, f) { return s + f.size; }, 0);
    return { name: hid + '_triage_' + stamp + '.zip', sha256: fakeHex('triage|' + hid + '|' + at, 64), files: files, total: total };
  }

  function summary(e) {
    switch (e.type) {
      case 'process': return e.action === 'start' ? (e.cmd || e.image || '') : ((e.text || e.action) + ': ' + base(e.image) + (e.pid != null ? ' (PID ' + e.pid + ')' : ''));
      case 'file': return e.action + ' ' + (e.path || '') + (e.target ? ' -> ' + e.target : '');
      case 'registry': return e.action + ' ' + (e.key || '') + (e.value != null ? '\\' + (e.value === '' ? '(Default)' : e.value) : '') + (e.data != null && e.data !== '' ? ' = ' + e.data : '');
      case 'network': return e.action + ' ' + String(e.proto || 'tcp').toUpperCase() + ' ' + (e.laddr || '') + ':' + (e.lport == null ? '' : e.lport) + (e.action === 'listen' ? '' : ' -> ' + (e.raddr || '') + ':' + (e.rport == null ? '' : e.rport)) + (e.domain ? ' (' + e.domain + ')' : '');
      case 'dns': return 'query ' + (e.query || '') + (e.qtype ? ' ' + e.qtype : '') + (e.answer && e.answer.length ? ' -> ' + e.answer.join(', ') : '');
      case 'logon': return e.action + ' ' + (e.user || '') + (e.logontype != null ? ' type ' + e.logontype : '') + (e.src ? ' from ' + e.src : '') + (e.authpackage ? ' (' + e.authpackage + ')' : '');
      case 'module': return 'loaded ' + (e.path || '') + (e.signer ? ' [' + e.signer + ']' : '');
      case 'access': return 'opened ' + (e.targetimage || '') + (e.targetpid != null ? ' (PID ' + e.targetpid + ')' : '') + (e.grantedaccess ? ' access ' + e.grantedaccess : '');
      case 'sensor': return e.text || e.action;
    }
    return e.text || '';
  }

  function pivotHash(M, E, v) {
    var k = lc(v), hits = [];
    M.hosts.forEach(function (h) {
      hostProcs(M, E, h.id).forEach(function (p) { if (lc(p.sha256) === k || lc(p.md5) === k) hits.push({ host: h.id, kind: 'Process', t: p.start, name: p.image, detail: 'PID ' + p.pid + ' ' + (p.user || ''), pid: p.pid }); });
      hostEvents(M, E, h.id).forEach(function (r) { var e = r.e; if (e.type !== 'process' && (lc(e.sha256) === k || lc(e.md5) === k)) hits.push({ host: h.id, kind: TYPE_LABEL[e.type] + ' ' + e.action, t: e.t, name: e.path || e.image, detail: base(e.image) + (e.pid != null ? ' PID ' + e.pid : ''), pid: e.pid }); });
      (M.persistByHost[h.id] || []).forEach(function (x) { if (lc(x.sha256) === k) hits.push({ host: h.id, kind: 'Persistence (' + x.category + ')', t: x.t, name: x.image, detail: x.entry }); });
    });
    return hits;
  }
  function pivotIp(M, E, v) {
    var hits = [];
    M.hosts.forEach(function (h) {
      if (h.ip === v) hits.push({ host: h.id, kind: 'Host address', t: null, name: h.id, detail: h.os || '' });
      hostEvents(M, E, h.id).forEach(function (r) {
        var e = r.e;
        if (e.type === 'network' && (e.raddr === v || (e.laddr === v && e.action === 'accept'))) hits.push({ host: h.id, kind: 'Network ' + e.action + (r.blocked ? ' (blocked)' : ''), t: e.t, name: base(e.image) + (e.pid != null ? ' PID ' + e.pid : ''), detail: (e.raddr === v ? 'to ' : 'from ') + (e.raddr || '') + ':' + (e.rport || '') + (e.domain ? ' ' + e.domain : ''), pid: e.pid });
        else if (e.type === 'dns' && e.answer && e.answer.indexOf(v) >= 0) hits.push({ host: h.id, kind: 'DNS answer', t: e.t, name: e.query, detail: base(e.image), pid: e.pid });
        else if (e.type === 'logon' && e.src === v) hits.push({ host: h.id, kind: 'Logon ' + e.action, t: e.t, name: e.user, detail: 'type ' + (e.logontype == null ? '' : e.logontype) });
      });
    });
    return hits;
  }
  function pivotDomain(M, E, v) {
    var k = lc(v), hits = [];
    M.hosts.forEach(function (h) {
      hostEvents(M, E, h.id).forEach(function (r) {
        var e = r.e;
        if ((e.type === 'dns' && lc(e.query) === k) || (e.type === 'network' && lc(e.domain) === k)) hits.push({ host: h.id, kind: TYPE_LABEL[e.type] + (r.blocked ? ' (blocked)' : ''), t: e.t, name: base(e.image) + (e.pid != null ? ' PID ' + e.pid : ''), detail: summary(e), pid: e.pid });
      });
    });
    return hits;
  }

  var Core = {
    prepare: prepare, effects: effects, parseQuery: parseQuery, evalQuery: evalQuery, tokenize: tokenize, hostEvents: hostEvents, allEvents: allEvents,
    hostProcs: hostProcs, procEnd: procEnd, procRunning: procRunning, visibleDets: visibleDets, isolation: isolation, lrRun: lrRun, normCmd: normCmd,
    triagePackage: triagePackage, summary: summary, pivotHash: pivotHash, pivotIp: pivotIp, pivotDomain: pivotDomain, fmtTime: fmtTime, parseZoned: parseZoned,
    chicagoOffset: chicagoOffset, knownFiles: knownFiles, COST: COST, ISO_DELAY: ISO_DELAY
  };
  if (typeof module === 'object' && module.exports) module.exports = Core;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;

  var T = window.SOC_TOOLS, esc = T.esc;
  var CACHE = {}, UIS = {}, OPENED = {};
  var PROTECTED = /^(system|registry|smss\.exe|csrss\.exe|wininit\.exe|services\.exe|lsass\.exe|winlogon\.exe|memory compression|secure system|edrsensor\.exe|edragent\.exe|systemd|init|kthreadd)$/i;
  var VERDICTS = [['undefined', 'Undefined'], ['true_positive', 'True positive'], ['suspicious', 'Suspicious'], ['false_positive', 'False positive']];
  var ISTAT = [['unresolved', 'Unresolved'], ['in_progress', 'In progress'], ['resolved', 'Resolved']];
  var RELABEL = [[/\bOpen process tree\b/g, 'the Storyline tab'], [/\bProcess tree\b/g, 'Storyline'], [/\bResponse log\b/g, 'Activity log'], [/\bHosts page\b/g, 'Sentinels page'], [/\bOpen Detections\b/g, 'Open Incidents > Threats'], [/\bResponse tab\b/g, 'Remote Shell tab'], [/\b[Ll]ive response\b/g, 'Remote Shell']];
  var ICONS = {
    dash: '<rect x="3.5" y="3.5" width="7" height="7" rx="1"/><rect x="13.5" y="3.5" width="7" height="7" rx="1"/><rect x="3.5" y="13.5" width="7" height="7" rx="1"/><rect x="13.5" y="13.5" width="7" height="7" rx="1"/>',
    shield: '<path d="M12 3l8 3v6c0 4.6-3.4 8.3-8 9-4.6-.7-8-4.4-8-9V6z"/>',
    shieldok: '<path d="M12 3l8 3v6c0 4.6-3.4 8.3-8 9-4.6-.7-8-4.4-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    shieldx: '<path d="M12 3l8 3v6c0 4.6-3.4 8.3-8 9-4.6-.7-8-4.4-8-9V6z"/><path d="M12 8v5M12 16v.5"/>',
    monitor: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    pulse: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
    report: '<path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 12h7M9 16h7"/>',
    bolt: '<path d="M13 2L5 13h6l-1 9 8-11h-6z"/>',
    gear: '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>',
    help: '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.5 2.5 0 014.9.6c0 1.7-2.5 2-2.5 3.8M12 17h.01"/>',
    bell: '<path d="M6 16v-5a6 6 0 0112 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 004 0"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4.5 4.5-6.5 8-6.5s7 2 8 6.5"/>',
    caret: '<path d="M7 10l5 5 5-5"/>',
    back: '<path d="M15 5l-7 7 7 7"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    plug: '<path d="M9 3v5M15 3v5M7 8h10v3a5 5 0 01-10 0zM12 16v5"/>',
    term: '<rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M7 9l3 3-3 3M12 15h5"/>',
    box: '<path d="M3.5 7.5L12 3l8.5 4.5v9L12 21l-8.5-4.5z"/><path d="M3.5 7.5L12 12l8.5-4.5M12 12v9"/>',
    kill: '<circle cx="12" cy="12" r="8.5"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="1.5"/><path d="M8 11V8a4 4 0 018 0v3"/>',
    undo: '<path d="M9 7H4V2"/><path d="M4.5 7A8 8 0 1112 20"/>',
    wrench: '<path d="M14.5 6.5a4 4 0 00-5.3 5.3L3.5 17.5l3 3 5.7-5.7a4 4 0 005.3-5.3l-2.6 2.6-2.4-.6-.6-2.4z"/>',
    proc: '<rect x="4" y="5" width="16" height="14" rx="1.5"/><path d="M4 9h16"/>',
    note: '<path d="M5 3h10l4 4v14H5z"/><path d="M9 10h6M9 14h6M9 18h3"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3 2"/>',
    tree: '<rect x="3" y="3" width="6" height="5" rx="1"/><rect x="15" y="10" width="6" height="5" rx="1"/><rect x="15" y="17" width="6" height="4" rx="1"/><path d="M6 8v11h9M6 12.5h9"/>'
  };
  function icon(n, cls) { return '<svg class="edr-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + (ICONS[n] || '') + '</svg>'; }
  function relabel(s) { s = String(s == null ? '' : s); RELABEL.forEach(function (r) { s = s.replace(r[0], r[1]); }); return s; }

  function getState(sid) {
    var st = T.state('edr', sid);
    if (!st.actions) st.actions = [];
    if (st.clock == null) st.clock = 0;
    if (!st.det) st.det = {};
    if (!st.verdict) st.verdict = {};
    if (!st.zone) st.zone = 'utc';
    if (!st.guide) st.guide = {};
    return st;
  }
  function uiState(sid) {
    return UIS[sid] || (UIS[sid] = { collapsed: {}, groups: {}, tl: {}, lr: {}, sort: {}, pages: {}, open: {}, hostF: {}, detF: {}, tree: { range: '24h', q: '' }, sel: {} });
  }

  function render(el, params) {
    el.innerHTML = '<div class="edr"><div class="edr-loading">Loading Kestrel EDR...</div></div>';
    if (!params.scenario) { renderStart(el, params); return; }
    var sid = params.scenario;
    T.loadData('edr', sid).then(function (raw) {
      if (!el.isConnected) return;
      var M = CACHE[sid] || (CACHE[sid] = prepare(raw, sid));
      if (!OPENED[sid]) { OPENED[sid] = 1; T.log('edr', 'open scenario', sid); }
      renderConsole(el, M, params);
    }, function (err) {
      el.innerHTML = '<div class="edr"><div class="notice">Could not load scenario "' + esc(sid) + '": ' + esc(err.message) + '. <a href="' + esc(T.href('edr', { back: params.back })) + '">Choose another scenario</a></div></div>';
    });
  }

  function renderStart(el, params) {
    T.loadCatalog('edr').then(function (list) {
      if (!el.isConnected) return;
      var h = '<div class="edr edr-app"><div class="edr-main edr-main-solo"><header class="edr-top"><span class="edr-prod">Kestrel EDR</span><span class="edr-scope edr-scope-static">' + icon('globe') + 'Global</span></header>';
      h += '<div class="edr-body"><div class="edr-ph"><h1>Practice scenarios</h1></div><p class="edr-muted">Kestrel EDR is a simulated endpoint detection and response console laid out like the Singularity-style consoles used in many SOCs. Every endpoint, process and event comes from a scenario file, and response actions only change this simulation. Pick a scenario (a site) to open its console.</p>';
      if (!list.length) h += '<div class="notice">No practice scenarios are listed yet.</div>';
      h += '<div class="edr-cards">';
      list.forEach(function (s) {
        h += '<a class="edr-card edr-scard" href="' + esc(T.href('edr', { scenario: s.id, back: params.back })) + '"><div class="edr-eyebrow">' + (s.week ? 'Week ' + esc(s.week) : 'Practice') + '</div><h3>' + esc(s.title) + '</h3><p class="edr-muted edr-small">' + esc(s.summary || '') + '</p></a>';
      });
      h += '</div></div></div></div>';
      el.innerHTML = h;
      el.querySelector('.edr').classList.add('edr-ready');
    });
  }

  function makeCtx(el, M, params) {
    var st = getState(M.id), ui = uiState(M.id);
    var E = effects(M, st);
    return { el: el, M: M, sid: M.id, st: st, ui: ui, E: E, params: params, zone: st.zone };
  }
  function href(ctx, p) { return T.href('edr', ext({ scenario: ctx.sid, back: ctx.params.back }, p || {})); }
  function go(ctx, p) { location.hash = href(ctx, p); }
  function ft(ctx, t) { return t == null ? '' : fmtTime(t, ctx.zone); }
  function zl(ctx) { return zoneLabel(ctx.E.clock, ctx.zone); }
  function hostLink(ctx, hid) { return '<a href="' + esc(href(ctx, { view: 'host', host: hid })) + '">' + esc(hid) + '</a>'; }
  function hashLink(ctx, v) { return v ? '<a class="edr-mono edr-pv" title="Pivot on this hash" href="' + esc(href(ctx, { view: 'pivot', kind: 'hash', v: v })) + '">' + esc(v) + '</a>' : ''; }
  function ipLink(ctx, v) { return v && isIp(v) ? '<a class="edr-mono edr-pv" title="Pivot on this IP" href="' + esc(href(ctx, { view: 'pivot', kind: 'ip', v: v })) + '">' + esc(v) + '</a>' : esc(v || ''); }
  function domLink(ctx, v) { return v ? '<a class="edr-mono edr-pv" title="Pivot on this domain" href="' + esc(href(ctx, { view: 'pivot', kind: 'domain', v: v })) + '">' + esc(v) + '</a>' : ''; }
  function procLink(ctx, hid, pid, label) { return '<a href="' + esc(href(ctx, { view: 'host', host: hid, tab: 'tree', pid: pid })) + '">' + esc(label) + '</a>'; }
  function sevTag(s) { return '<span class="edr-sev edr-sev-' + esc(s) + '">' + esc(s === 'informational' ? 'Info' : s.charAt(0).toUpperCase() + s.slice(1)) + '</span>'; }
  function stOf(ctx, d) {
    var raw = ctx.st.det[d.id] || 'new', legacy = raw === 'true_positive' || raw === 'benign' || raw === 'false_positive';
    var v = (ctx.st.verdict && ctx.st.verdict[d.id]) || (legacy ? (raw === 'benign' ? 'true_positive' : raw) : 'undefined');
    return { s: legacy ? 'resolved' : raw, v: v };
  }
  function detStatus(ctx, d) { return stOf(ctx, d).s; }
  function verdictOf(o) { return o.v; }
  function istatOf(o) { return o.s === 'new' ? 'unresolved' : o.s; }
  function pairLabel(list, v) { for (var i = 0; i < list.length; i++) if (list[i][0] === v) return list[i][1]; return v; }
  function statusLabel(o) { return pairLabel(ISTAT, istatOf(o)) + (o.v !== 'undefined' ? ' (' + pairLabel(VERDICTS, o.v) + ')' : ''); }
  function verdictTag(s) { var v = verdictOf(s); return '<span class="edr-verdict edr-verdict-' + esc(v) + '">' + esc(pairLabel(VERDICTS, v)) + '</span>'; }
  function istatTag(s) { var v = istatOf(s); return '<span class="edr-istat edr-istat-' + esc(v) + '"><span class="edr-istat-dot"></span>' + esc(pairLabel(ISTAT, v)) + '</span>'; }
  function confOf(d) { return d.severity === 'critical' || d.severity === 'high' ? 'Malicious' : 'Suspicious'; }
  function confTag(d) { var c = confOf(d); return '<span class="edr-conf edr-conf-' + c.toLowerCase() + '" title="AI Confidence Level: set by the agent engine (Malicious or Suspicious). It is not the analyst verdict and analysts cannot change it.">' + c + '</span>'; }
  function mitigated(ctx, d) {
    return ctx.st.actions.some(function (a) {
      if (a.ok === false || a.host !== d.host) return false;
      if (a.type === 'kill') return d._procs.some(function (p) { return p.uid === a.uid; });
      if (a.type === 'quarantine') return d._procs.some(function (p) { return p.image && normPath(p.image) === normPath(a.path); });
      return false;
    });
  }
  function mitTag(ctx, d, withText) { var m = mitigated(ctx, d); return '<span class="edr-mit edr-mit-' + (m ? 'ok' : 'no') + '" title="' + (m ? 'Mitigated' : 'Not mitigated') + '">' + icon(m ? 'shieldok' : 'shieldx') + (withText ? (m ? 'Mitigated' : 'Not mitigated') : '') + '</span>'; }
  function flaggedUids(ctx, hid) {
    var m = {};
    visibleDets(ctx.M, ctx.E).forEach(function (d) { if (d.host === hid) d._procs.forEach(function (p) { (m[p.uid] = m[p.uid] || []).push(d); }); });
    return m;
  }
  function netStatus(s) { return s === 'isolated' ? 'Disconnected' : s === 'pending' ? 'Disconnecting' : 'Connected'; }
  function netTag(s) { return '<span class="edr-net edr-net-' + esc(s) + '">' + icon(s === 'normal' ? 'globe' : 'plug') + esc(netStatus(s)) + '</span>'; }
  function menu(id, label, items, cls) {
    var h = '<div class="edr-dd' + (cls ? ' ' + cls : '') + '"><button type="button" class="edr-btn' + (cls && /primary/.test(cls) ? ' edr-btn-primary' : '') + '" data-act="menu" data-menu="' + esc(id) + '" aria-haspopup="true" aria-expanded="false">' + label + icon('caret', 'edr-caret') + '</button><div class="edr-menu" data-menu-id="' + esc(id) + '" role="menu">';
    items.forEach(function (it) {
      if (it.head) { h += '<div class="edr-menu-h">' + esc(it.head) + '</div>'; return; }
      var attrs = it.attrs || '';
      if (it.href) h += '<a role="menuitem" class="edr-mi" href="' + esc(it.href) + '">' + (it.icon ? icon(it.icon) : '') + esc(it.label) + '</a>';
      else h += '<button type="button" role="menuitem" class="edr-mi' + (it.danger ? ' edr-mi-danger' : '') + '"' + (it.disabled ? ' disabled title="' + esc(it.disabled) + '"' : '') + ' data-act="' + esc(it.act) + '" ' + attrs + '>' + (it.icon ? icon(it.icon) : '') + esc(it.label) + '</button>';
    });
    return h + '</div></div>';
  }

  function renderConsole(el, M, params) {
    var ctx = makeCtx(el, M, params);
    var view = params.view || 'hosts';
    var dets = visibleDets(M, ctx.E), newCount = dets.filter(function (d) { return detStatus(ctx, d) === 'new'; }).length;
    var nav = [['dash', 'dash', 'Dashboard'], ['detections', 'shield', 'Incidents'], ['hosts', 'monitor', 'Sentinels'], ['search', 'search', 'Event Search'], ['actions', 'pulse', 'Activity'], ['reports', 'report', 'Reports'], ['automation', 'bolt', 'RemoteOps']];
    var navView = view === 'host' ? 'hosts' : view === 'det' ? 'detections' : view === 'pivot' ? 'search' : view;
    var h = '<div class="edr edr-app" data-sid="' + esc(M.id) + '">';
    h += '<nav class="edr-rail" aria-label="Kestrel EDR"><div class="edr-rail-brand" title="Kestrel EDR">K</div>';
    nav.forEach(function (n) {
      var real = VIEWS[n[0]] && n[0] !== 'dash';
      var inner = icon(n[1]) + '<span class="edr-rail-l">' + n[2] + '</span>' + (n[0] === 'detections' && newCount ? '<span class="edr-count">' + newCount + '</span>' : '');
      h += real ? '<a class="edr-rail-i' + (navView === n[0] ? ' on' : '') + '" href="' + esc(href(ctx, { view: n[0] })) + '" title="' + n[2] + '">' + inner + '</a>' : '<button type="button" class="edr-rail-i" data-act="nyi" title="' + n[2] + '">' + inner + '</button>';
    });
    h += '<span class="edr-rail-sp"></span><button type="button" class="edr-rail-i" data-act="nyi" title="Settings">' + icon('gear') + '<span class="edr-rail-l">Settings</span></button><button type="button" class="edr-rail-i" data-act="nyi" title="Help">' + icon('help') + '<span class="edr-rail-l">Help</span></button></nav>';
    h += '<div class="edr-main"><header class="edr-top"><span class="edr-prod">Kestrel EDR</span>';
    h += '<div class="edr-dd edr-scopedd"><button type="button" class="edr-scope" data-act="menu" data-menu="scope" aria-haspopup="true" aria-expanded="false">' + icon('globe') + '<span class="edr-scope-path">Global / Kestrel Manufacturing / </span><strong>' + esc(M.title) + '</strong>' + icon('caret', 'edr-caret') + '</button><div class="edr-menu" data-menu-id="scope" role="menu"><div class="edr-menu-h">Site (scenario)</div><div class="edr-menu-t">' + esc(M.title) + '</div><a role="menuitem" class="edr-mi" href="' + esc(T.href('edr', { back: params.back })) + '">Change scenario</a></div></div>';
    h += '<form class="edr-gsearch" id="edr-gsearch" role="search">' + icon('search') + '<input type="search" class="edr-gs-in" name="gq" placeholder="Search endpoints, hashes, IPs, domains" aria-label="Global search (opens Event Search)"></form>';
    h += '<div class="edr-clock"><span class="edr-clock-l">' + icon('clock') + 'Console time</span> <strong class="edr-mono">' + esc(ft(ctx, ctx.E.clock)) + ' ' + zl(ctx) + '</strong>';
    h += '<select class="edr-zone" data-in="zone" aria-label="Time zone"><option value="utc"' + (ctx.zone === 'utc' ? ' selected' : '') + '>UTC</option><option value="local"' + (ctx.zone === 'local' ? ' selected' : '') + '>Kestrel local time</option></select>';
    h += '<select class="edr-adv" data-in="advance" aria-label="Advance the console clock"><option value="">Advance clock</option><option value="300">+5 minutes</option><option value="900">+15 minutes</option><option value="3600">+1 hour</option></select></div>';
    h += '<div class="edr-topicons"><button type="button" class="edr-ticon" data-act="nyi" title="Notifications">' + icon('bell') + '</button><button type="button" class="edr-ticon" data-act="nyi" title="Help">' + icon('help') + '</button><button type="button" class="edr-ticon edr-avatar" data-act="nyi" title="Analyst account">' + icon('user') + '</button></div></header>';
    if (M.raw.notice) h += '<div class="edr-notice">' + esc(relabel(M.raw.notice)) + '</div>';
    h += '<div class="edr-body" id="edr-body"></div></div></div>';
    el.innerHTML = h;
    ctx.root = el.querySelector('.edr');
    ctx.body = el.querySelector('#edr-body');
    wireRoot(ctx);
    var fn = VIEWS[view] || VIEWS.hosts;
    fn(ctx);
  }

  function closeMenus(root, except) {
    root.querySelectorAll('.edr-dd.open').forEach(function (d) { if (d !== except) { d.classList.remove('open'); var b = d.querySelector('[data-act="menu"]'); if (b) b.setAttribute('aria-expanded', 'false'); } });
  }
  function wireRoot(ctx) {
    var root = ctx.root;
    root.addEventListener('change', function (ev) {
      var t = ev.target, k = t.getAttribute('data-in');
      if (k === 'zone') { ctx.st.zone = t.value; T.saveState(); rerender(ctx); }
      if (k === 'advance' && t.value) {
        var s = Number(t.value);
        ctx.st.clock = (Number(ctx.st.clock) || 0) + s;
        T.saveState(); T.log('edr', 'advance clock', ctx.sid + ' +' + Math.round(s / 60) + ' min');
        rerender(ctx);
      }
    });
    root.addEventListener('click', function (ev) {
      var t = ev.target.closest ? ev.target.closest('[data-act]') : null;
      var dd = ev.target.closest ? ev.target.closest('.edr-dd') : null;
      closeMenus(root, t && t.getAttribute('data-act') === 'menu' ? dd : null);
      if (!t || !root.contains(t)) return;
      var fn = ACTS[t.getAttribute('data-act')];
      if (fn) { ev.preventDefault(); fn(ctx, t, ev); }
    });
    root.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') closeMenus(root, null); });
    var gs = root.querySelector('#edr-gsearch');
    if (gs) gs.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var v = gs.gq.value.trim();
      if (!v) return;
      var hostHit = ctx.M.hosts.filter(function (x) { return lc(x.id) === lc(v); })[0];
      if (hostHit) { go(ctx, { view: 'host', host: hostHit.id }); return; }
      if (isHash(v)) { go(ctx, { view: 'pivot', kind: 'hash', v: v }); return; }
      if (isIp(v)) { go(ctx, { view: 'pivot', kind: 'ip', v: v }); return; }
      go(ctx, { view: 'search', q: /[:*"()]/.test(v) ? v : '"' + v.replace(/"/g, '') + '"' });
    });
  }
  function rerender(ctx) {
    if (!ctx.el.isConnected) return;
    var y = window.scrollY;
    var p = T.parseHash(location.hash);
    renderConsole(ctx.el, ctx.M, p && p.id === 'edr' ? p.params : ctx.params);
    window.scrollTo(0, y);
  }

  function filterInput(attr, val, ph, extra) { return '<input type="text" class="edr-in" ' + attr + ' value="' + esc(val || '') + '" placeholder="' + esc(ph) + '"' + (extra || '') + '>'; }
  function selectBox(attr, opts, cur, label) {
    var h = '<select class="edr-in edr-sel" ' + attr + ' aria-label="' + esc(label) + '">';
    opts.forEach(function (o) { h += '<option value="' + esc(o[0]) + '"' + (String(cur || '') === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; });
    return h + '</select>';
  }
  function filterBar(inner) { return '<div class="edr-fbar"><span class="edr-fbar-ic">' + icon('search') + '</span>' + inner + '</div>'; }
  function debounce(fn, ms) { var t; return function () { var a = arguments, self = this; clearTimeout(t); t = setTimeout(function () { fn.apply(self, a); }, ms); }; }
  function sortRows(rows, key, dir, get) {
    var d = dir === 'asc' ? 1 : -1;
    return rows.slice().sort(function (a, b) {
      var x = get(a, key), y = get(b, key);
      if (typeof x === 'number' && typeof y === 'number') return (x - y) * d;
      x = lc(x); y = lc(y);
      return x < y ? -d : x > y ? d : 0;
    });
  }
  function th(ctx, table, key, label, cls) {
    var s = ctx.ui.sort[table] || {};
    var mark = s.key === key ? (s.dir === 'asc' ? ' edr-asc' : ' edr-desc') : '';
    return '<th class="edr-sortable' + mark + (cls ? ' ' + cls : '') + '" data-act="sort" data-table="' + table + '" data-key="' + key + '" tabindex="0" role="button" aria-label="Sort by ' + esc(label) + '">' + esc(label) + '</th>';
  }
  function pager(table, shown, total) {
    if (shown >= total) return '<div class="edr-pager edr-muted edr-small">' + comma(total) + ' item' + (total === 1 ? '' : 's') + '</div>';
    return '<div class="edr-pager"><span class="edr-muted edr-small">Showing ' + comma(shown) + ' of ' + comma(total) + '</span> <button type="button" class="edr-btn edr-btn-sm" data-act="more" data-table="' + table + '">Show more</button></div>';
  }
  function pageHead(title, sub, tabs, right) {
    var h = '<div class="edr-ph"><div class="edr-ph-row"><h1>' + title + '</h1>' + (sub ? '<span class="edr-ph-sub">' + sub + '</span>' : '') + (right ? '<div class="edr-ph-right">' + right + '</div>' : '') + '</div>';
    if (tabs) {
      h += '<nav class="edr-ptabs">';
      tabs.forEach(function (t) { h += t[1] ? '<a class="' + (t[2] ? 'on' : '') + '" href="' + esc(t[1]) + '">' + esc(t[0]) + '</a>' : '<button type="button" data-act="nyi">' + esc(t[0]) + '</button>'; });
      h += '</nav>';
    }
    return h + '</div>';
  }

  var VIEWS = {};

  VIEWS.hosts = function (ctx) {
    var M = ctx.M, f = ctx.ui.hostF, h = '';
    h += pageHead('Sentinels', M.hosts.length + ' endpoints in this site', [['Endpoints', href(ctx, { view: 'hosts' }), true], ['Policy'], ['Blocklist'], ['Exclusions'], ['Packages']]);
    if (M.raw.guide && M.raw.guide.length) h += guidePanel(ctx);
    h += '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-f="q"', f.q, 'Search endpoint name, IP, user, OS, tag', ' aria-label="Search endpoints"') +
      selectBox('data-f="os"', [['', 'OS: all'], ['windows', 'Windows'], ['linux', 'Linux']], f.os, 'OS') +
      selectBox('data-f="sensor"', [['', 'Agent status: any'], ['online', 'Online'], ['degraded', 'Degraded'], ['offline', 'Offline']], f.sensor, 'Agent status') +
      selectBox('data-f="crit"', [['', 'Criticality: any'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], f.crit, 'Criticality') +
      selectBox('data-f="iso"', [['', 'Network status: any'], ['normal', 'Connected'], ['isolated', 'Disconnected'], ['pending', 'Disconnecting']], f.iso, 'Network status'));
    h += '<div id="edr-hosts"></div></div>';
    ctx.body.innerHTML = h;
    var box = ctx.body.querySelector('#edr-hosts');
    ctx.redraw = function () {
      var dets = visibleDets(M, ctx.E), dc = {};
      dets.forEach(function (d) { if (detStatus(ctx, d) === 'new' || detStatus(ctx, d) === 'in_progress') dc[d.host] = (dc[d.host] || 0) + 1; });
      var q = lc(f.q || '');
      var rows = M.hosts.filter(function (x) {
        if (f.os && x.family !== f.os) return false;
        if (f.sensor && x.sensor !== f.sensor) return false;
        if (f.crit && x.criticality !== f.crit) return false;
        if (f.iso && isolation(M, ctx.E, x.id) !== f.iso) return false;
        if (q && lc([x.id, x.ip, x.user, x.os, x.type, x.ou, (x.tags || []).join(' ')].join(' ')).indexOf(q) < 0) return false;
        return true;
      });
      var s = ctx.ui.sort.hosts || { key: 'id', dir: 'asc' };
      var critRank = { critical: 4, high: 3, medium: 2, low: 1 };
      rows = sortRows(rows, s.key, s.dir, function (x, k) { return k === 'crit' ? critRank[x.criticality] || 0 : k === 'seen' ? lastSeen(ctx, x) : k === 'dets' ? dc[x.id] || 0 : k === 'iso' ? isolation(M, ctx.E, x.id) : x[k]; });
      var t = '<div class="edr-tbar"><span>' + comma(rows.length) + ' of ' + comma(M.hosts.length) + ' endpoints</span><span class="edr-tbar-r">' + menu('hostsact', 'Actions', [{ head: 'Select one endpoint first' }, { label: 'Disconnect from network', act: 'nyi', icon: 'plug', disabled: 'Open an endpoint, then use its Actions menu' }, { label: 'Initiate scan', act: 'nyi', icon: 'search' }, { label: 'Fetch logs', act: 'nyi', icon: 'report' }]) + '<button type="button" class="edr-btn edr-btn-sm" data-act="nyi">Export</button><button type="button" class="edr-btn edr-btn-sm" data-act="nyi">Columns</button></span></div>';
      t += '<div class="edr-scroll"><table class="edr-tbl"><thead><tr>' + th(ctx, 'hosts', 'id', 'Endpoint Name') + th(ctx, 'hosts', 'sensor', 'Agent Status') + th(ctx, 'hosts', 'iso', 'Network Status') + th(ctx, 'hosts', 'dets', 'Threats') + th(ctx, 'hosts', 'user', 'Last Logged In User') + th(ctx, 'hosts', 'ip', 'Endpoint IP') + th(ctx, 'hosts', 'os', 'OS') + th(ctx, 'hosts', 'seen', 'Last Active') + th(ctx, 'hosts', 'crit', 'Criticality') + '</tr></thead><tbody>';
      rows.forEach(function (x) {
        var iso = isolation(M, ctx.E, x.id);
        t += '<tr><td class="edr-nowrap"><span class="edr-osic">' + icon('monitor') + '</span><strong>' + hostLink(ctx, x.id) + '</strong></td><td class="edr-nowrap">' + sensorTag(x) + '</td><td class="edr-nowrap">' + netTag(iso) + '</td><td>' + (dc[x.id] ? '<a class="edr-threatn" href="' + esc(href(ctx, { view: 'detections', host: x.id })) + '">' + dc[x.id] + '</a>' : '<span class="edr-muted">0</span>') + '</td><td class="edr-mono edr-small">' + esc(x.user || '') + '</td><td class="edr-mono">' + ipLink(ctx, x.ip) + '</td><td class="edr-small">' + esc(x.os || '') + '</td><td class="edr-nowrap" title="' + esc(ft(ctx, lastSeen(ctx, x))) + '">' + esc(ago(ctx.E.clock - lastSeen(ctx, x))) + '</td><td>' + critTag(x.criticality) + '</td></tr>';
      });
      if (!rows.length) t += '<tr><td colspan="9" class="edr-muted">No endpoints match these filters.</td></tr>';
      box.innerHTML = t + '</tbody></table></div>';
    };
    wireFilters(ctx, ctx.body, f);
    ctx.redraw();
  };
  function lastSeen(ctx, x) {
    if (x.sensor === 'offline' || !x.lastseen && x.sensor !== 'online') return x.lastseen || ctx.M.start;
    var back = (fnv(x.id + '|' + Math.floor(ctx.E.clock / 60000)) % 50) * 1000 + 5000;
    return Math.max(x.lastseen || 0, ctx.E.clock - back);
  }
  function sensorTag(x) { return '<span class="edr-dot edr-dot-' + esc(x.sensor) + '"></span>' + esc(x.sensor.charAt(0).toUpperCase() + x.sensor.slice(1)); }
  function critTag(c) { return '<span class="edr-crit edr-crit-' + esc(c) + '">' + esc(c) + '</span>'; }
  function wireFilters(ctx, scope, f) {
    var redraw = debounce(function () { ctx.redraw(); }, 160);
    scope.querySelectorAll('[data-f]').forEach(function (inp) {
      var k = inp.getAttribute('data-f');
      var on = function () { f[k] = inp.type === 'checkbox' ? inp.checked : inp.value; if (ctx.ui.pages[ctx.pageKey]) ctx.ui.pages[ctx.pageKey] = 0; (inp.tagName === 'SELECT' || inp.type === 'checkbox' ? function () { ctx.redraw(); } : redraw)(); };
      inp.addEventListener(inp.tagName === 'SELECT' || inp.type === 'checkbox' ? 'change' : 'input', on);
    });
  }

  function guidePanel(ctx) {
    var g = ctx.M.raw.guide, done = ctx.st.guide, n = g.filter(function (_, i) { return done[i]; }).length;
    var open = ctx.ui.guideOpen !== false;
    var h = '<div class="edr-card edr-guide"><div class="edr-head"><h3>Guided walkthrough</h3><span class="edr-muted edr-small">' + n + ' of ' + g.length + ' done</span><button type="button" class="edr-btn edr-btn-sm" data-act="guidetoggle">' + (open ? 'Hide' : 'Show') + '</button></div>';
    if (open) {
      h += '<ol class="edr-steps">';
      g.forEach(function (s, i) { h += '<li class="' + (done[i] ? 'edr-done' : '') + '"><label><input type="checkbox" data-act="guide" data-i="' + i + '"' + (done[i] ? ' checked' : '') + '> <span>' + esc(relabel(s)) + '</span></label></li>'; });
      h += '</ol>';
    }
    return h + '</div>';
  }

  VIEWS.detections = function (ctx) {
    var M = ctx.M, f = ctx.ui.detF;
    if (ctx.params.host && f._from !== ctx.params.host) { f.host = ctx.params.host; f._from = ctx.params.host; }
    var h = pageHead('Incidents', null, [['Threats', href(ctx, { view: 'detections' }), true], ['Alerts'], ['Exclusions'], ['Blocklist']]);
    h += '<div class="edr-pivots" id="edr-pivots"></div>';
    h += '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-f="q"', f.q, 'Search or select filter: threat name, technique, endpoint, process', ' aria-label="Search threats"') +
      selectBox('data-f="sev"', [['', 'Severity: any']].concat(SEV.map(function (s) { return [s, s.charAt(0).toUpperCase() + s.slice(1)]; })), f.sev, 'Severity') +
      selectBox('data-f="status"', [['', 'Incident status: any'], ['open', 'Unresolved or in progress'], ['new', 'Unresolved'], ['in_progress', 'In progress'], ['resolved', 'Resolved']], f.status, 'Incident status') +
      selectBox('data-f="verdict"', [['', 'Analyst verdict: any']].concat(VERDICTS), f.verdict, 'Analyst verdict') +
      selectBox('data-f="host"', [['', 'Endpoint: all']].concat(M.hosts.map(function (x) { return [x.id, x.id]; })), f.host, 'Endpoint'));
    h += '<div id="edr-dets"></div></div>';
    ctx.body.innerHTML = h;
    var box = ctx.body.querySelector('#edr-dets'), piv = ctx.body.querySelector('#edr-pivots');
    ctx.redraw = function () {
      var q = lc(f.q || '');
      var all = visibleDets(M, ctx.E);
      var cnt = { new: 0, in_progress: 0, resolved: 0, notmit: 0 };
      all.forEach(function (d) { var s = detStatus(ctx, d); if (s === 'new') cnt.new++; else if (s === 'in_progress') cnt.in_progress++; else cnt.resolved++; if (!mitigated(ctx, d)) cnt.notmit++; });
      piv.innerHTML = [['new', 'Unresolved', cnt.new], ['in_progress', 'In progress', cnt.in_progress], ['resolved', 'Resolved', cnt.resolved], ['', 'All threats', all.length]].map(function (p) { return '<button type="button" class="edr-pivot' + ((f.status || '') === p[0] ? ' on' : '') + '" data-act="pivotf" data-v="' + p[0] + '"><span class="edr-pivot-n">' + p[2] + '</span><span class="edr-pivot-l">' + p[1] + '</span></button>'; }).join('') + '<div class="edr-pivot edr-pivot-static"><span class="edr-pivot-n edr-pivot-red">' + cnt.notmit + '</span><span class="edr-pivot-l">Not mitigated</span></div>';
      var rows = all.filter(function (d) {
        var s = detStatus(ctx, d);
        if (f.sev && d.severity !== f.sev) return false;
        if (f.status === 'open' && !(s === 'new' || s === 'in_progress')) return false;
        if (f.status === 'resolved' && (s === 'new' || s === 'in_progress')) return false;
        if (f.status && f.status !== 'open' && s !== f.status) return false;
        if (f.verdict && stOf(ctx, d).v !== f.verdict) return false;
        if (f.host && d.host !== f.host) return false;
        if (q && lc([d.title, d.technique, d.techniquename, d.tactic, d.host, d._procs.map(function (p) { return p.name; }).join(' ')].join(' ')).indexOf(q) < 0) return false;
        return true;
      });
      var s = ctx.ui.sort.dets || { key: 't', dir: 'desc' };
      rows = sortRows(rows, s.key, s.dir, function (d, k) { return k === 'sev' ? 5 - SEV.indexOf(d.severity) : k === 'status' ? istatOf(stOf(ctx, d)) : k === 'verdict' ? stOf(ctx, d).v : k === 'conf' ? confOf(d) : d[k]; });
      var t = '<div class="edr-tbar"><span>' + comma(rows.length) + ' threats</span><span class="edr-tbar-r edr-muted edr-small">Times in ' + zl(ctx) + '<button type="button" class="edr-btn edr-btn-sm" data-act="nyi">Export</button></span></div>';
      t += '<div class="edr-scroll"><table class="edr-tbl edr-threats"><thead><tr><th class="edr-mitcol" title="Mitigation status"></th>' + th(ctx, 'dets', 'title', 'Threat Details') + th(ctx, 'dets', 'conf', 'AI Confidence Level') + th(ctx, 'dets', 'sev', 'Severity') + th(ctx, 'dets', 'verdict', 'Analyst Verdict') + th(ctx, 'dets', 'status', 'Incident Status') + th(ctx, 'dets', 'host', 'Endpoint') + th(ctx, 'dets', 'tactic', 'Classification') + th(ctx, 'dets', 't', 'Reported Time') + '</tr></thead><tbody>';
      rows.forEach(function (d) {
        var p = d._procs[0], st = stOf(ctx, d);
        t += '<tr class="edr-click" data-act="opendet" data-id="' + esc(d.id) + '"><td class="edr-mitcol">' + mitTag(ctx, d) + '</td><td class="edr-tdet"><a class="edr-tname" href="' + esc(href(ctx, { view: 'det', id: d.id })) + '">' + esc(d.title) + '</a><div class="edr-tsub edr-mono">' + (p ? esc(p.name + ' (PID ' + p.pid + ')') + ' &middot; ' : '') + esc(d.technique || '') + '</div></td><td>' + confTag(d) + '</td><td>' + sevTag(d.severity) + '</td><td>' + verdictTag(st) + '</td><td class="edr-nowrap">' + istatTag(st) + '</td><td class="edr-nowrap">' + esc(d.host) + '</td><td class="edr-small">' + esc(d.tactic || '') + '</td><td class="edr-nowrap edr-mono edr-small">' + esc(ft(ctx, d.t)) + '</td></tr>';
      });
      if (!rows.length) t += '<tr><td colspan="9" class="edr-muted">No threats match.</td></tr>';
      box.innerHTML = t + '</tbody></table></div>';
    };
    wireFilters(ctx, ctx.body, f);
    ctx.redraw();
  };

  function threatActions(ctx, d) {
    var p = d._procs[0], running = p && procEnd(ctx.E, p) > ctx.E.clock, iso = isolation(ctx.M, ctx.E, d.host);
    var items = [{ head: 'Mitigation actions' }];
    items.push({ label: 'Kill', act: 'kill', icon: 'kill', danger: true, disabled: p && running ? '' : 'The process is not running', attrs: p ? 'data-host="' + esc(d.host) + '" data-uid="' + esc(p.uid) + '"' : '' });
    items.push({ label: 'Quarantine', act: 'quarantine', icon: 'lock', danger: true, disabled: p && p.image ? '' : 'No file to quarantine', attrs: p ? 'data-host="' + esc(d.host) + '" data-path="' + esc(p.image || '') + '" data-sha="' + esc(p.sha256 || '') + '"' : '' });
    items.push({ label: 'Remediate', act: 'nyi', icon: 'wrench', attrs: 'data-why="Remediate is not available in this training console. In the real console it kills and quarantines the threat and also reverses the file, registry and scheduled task changes its Storyline made (it includes Kill and Quarantine). Here, use Kill and Quarantine, then remove persistence from the Remote Shell and record it in your notes."' });
    items.push({ label: 'Rollback', act: 'nyi', icon: 'undo', attrs: 'data-why="Rollback is not available in this training console. In the real console it is Windows only: it restores files the threat changed or encrypted from Volume Shadow Copy snapshots, so it fails if the attacker deleted the shadow copies (vssadmin delete shadows)."' });
    items.push({ head: 'Endpoint' });
    items.push(iso === 'normal' ? { label: 'Disconnect from network', act: 'isolate', icon: 'plug', danger: true, attrs: 'data-host="' + esc(d.host) + '"' } : { label: 'Reconnect to network', act: 'release', icon: 'globe', attrs: 'data-host="' + esc(d.host) + '"' });
    items.push({ label: 'Add to blocklist', act: 'nyi', icon: 'shield' });
    items.push({ label: 'Add to exclusions', act: 'nyi', icon: 'shieldok' });
    return menu('threatact', 'Threat Actions', items, 'edr-dd-primary edr-dd-right');
  }

  VIEWS.det = function (ctx) {
    var M = ctx.M, d = M.detById[ctx.params.id];
    if (!d || visibleDets(M, ctx.E).indexOf(d) < 0) { ctx.body.innerHTML = '<div class="notice">That threat is not available at the current console time. <a href="' + esc(href(ctx, { view: 'detections' })) + '">All threats</a></div>'; return; }
    var p = d._procs[0], s = stOf(ctx, d), x = M.hostById[d.host] || {}, iso = isolation(M, ctx.E, d.host), h = '';
    var dtab = ctx.params.dtab || 'overview';
    h += '<div class="edr-crumbs"><a href="' + esc(href(ctx, { view: 'detections' })) + '">' + icon('back') + 'Incidents</a> <span>/</span> <a href="' + esc(href(ctx, { view: 'detections' })) + '">Threats</a> <span>/</span> ' + esc(d.id) + '</div>';
    h += '<div class="edr-card edr-thead"><div class="edr-thead-main"><span class="edr-thead-ic edr-conf-' + confOf(d).toLowerCase() + '">' + icon('shield') + '</span><div class="edr-thead-txt"><h2>' + esc(d.title) + '</h2><div class="edr-thead-meta">' + confTag(d) + sevTag(d.severity) + mitTag(ctx, d, true) + '<span class="edr-muted edr-small">' + esc(d.host) + ' &middot; ' + esc(ft(ctx, d.t) + ' ' + zl(ctx)) + '</span></div></div></div>';
    h += '<div class="edr-thead-ctl"><label class="edr-ctl"><span>Analyst Verdict</span>' + selectBox('data-in="verdict" data-id="' + esc(d.id) + '"', VERDICTS, verdictOf(s), 'Analyst verdict') + '</label><label class="edr-ctl"><span>Incident Status</span>' + selectBox('data-in="istat" data-id="' + esc(d.id) + '"', ISTAT, istatOf(s), 'Incident status') + '</label>' + threatActions(ctx, d) + '</div></div>';
    var tabs = [['overview', 'Overview'], ['storyline', 'Storyline'], ['timeline', 'Timeline'], ['notes', 'Notes']];
    h += '<nav class="edr-tabs" aria-label="Threat views">';
    tabs.forEach(function (t) { h += '<a class="' + (dtab === t[0] ? 'on' : '') + '" href="' + esc(href(ctx, { view: 'det', id: d.id, dtab: t[0] })) + '">' + t[1] + '</a>'; });
    h += '</nav>';
    if (dtab === 'storyline') h += detStoryline(ctx, d, p);
    else if (dtab === 'timeline') h += detTimeline(ctx, d);
    else if (dtab === 'notes') h += detNotes(ctx, d);
    else h += detOverview(ctx, d, p, x, iso);
    ctx.body.innerHTML = h;
    ctx.body.querySelectorAll('[data-in="verdict"],[data-in="istat"]').forEach(function (sel) {
      sel.addEventListener('change', function (ev) {
        ev.stopPropagation();
        var cur = stOf(ctx, d), v = sel.value;
        ctx.st.verdict = ctx.st.verdict || {};
        if (sel.getAttribute('data-in') === 'verdict') {
          if (v === cur.v) return;
          if (v === 'undefined' && cur.s === 'resolved') { toast(ctx, 'A resolved threat keeps its Analyst Verdict. Set Incident Status to Unresolved or In progress first.', 'fail'); sel.value = cur.v; return; }
          ctx.st.verdict[d.id] = v; ctx.st.det[d.id] = cur.s;
          T.saveState(); T.log('edr', 'analyst verdict', ctx.sid + ' ' + d.id + ' -> ' + v);
        } else {
          var next = v === 'unresolved' ? 'new' : v;
          if (next === cur.s) return;
          if (next === 'resolved' && cur.v === 'undefined') { toast(ctx, 'Set an Analyst Verdict before you resolve this threat.', 'fail'); sel.value = istatOf(cur); return; }
          ctx.st.verdict[d.id] = cur.v; ctx.st.det[d.id] = next;
          T.saveState(); T.log('edr', 'detection status', ctx.sid + ' ' + d.id + ' -> ' + next);
        }
        rerender(ctx);
      });
    });
  };
  function detOverview(ctx, d, p, x, iso) {
    var M = ctx.M, h = '<div class="edr-ovgrid"><div class="edr-card"><h3 class="edr-ctitle">Threat file</h3><table class="edr-kv"><tbody>';
    if (p) {
      h += kv('Threat file name', '<strong class="edr-mono">' + esc(p.name) + '</strong>') + kv('Path', '<span class="edr-mono">' + esc(p.image || '') + '</span>') + kv('Command line', '<code class="edr-cmd">' + esc(p.cmd || '') + '</code>');
      h += kv('Process', procLink(ctx, d.host, p.pid, p.name + ' (PID ' + p.pid + ')')) + kv('Initiated by', esc(p.user || '')) + kv('Originating process', p._parent ? procLink(ctx, d.host, p._parent.pid, p._parent.name + ' (PID ' + p._parent.pid + ')') : esc(p.parentimage ? base(p.parentimage) : 'none recorded'));
      h += kv('Signature verification', esc(p.signer || 'Not recorded')) + kv('SHA256', hashLink(ctx, p.sha256)) + (p.md5 ? kv('MD5', hashLink(ctx, p.md5)) : '');
    } else h += kv('Threat file name', '<span class="edr-muted">No process recorded</span>');
    h += kv('Detection ID', esc(d.id)) + kv('Reported time', esc(ft(ctx, d.t) + ' ' + zl(ctx)));
    h += '</tbody></table></div>';
    h += '<div class="edr-ovside"><div class="edr-card"><h3 class="edr-ctitle">Endpoint</h3><div class="edr-epname">' + icon('monitor') + hostLink(ctx, d.host) + '</div><table class="edr-kv edr-kv-sm"><tbody>' + kv('OS', esc(x.os || '')) + kv('Endpoint IP', ipLink(ctx, x.ip)) + kv('Last logged in user', esc(x.user || '')) + kv('Agent', sensorTag(x) + (x.sensorversion ? ' <span class="edr-muted">' + esc(x.sensorversion) + '</span>' : '')) + kv('Network status', netTag(iso)) + '</tbody></table><div class="edr-btnrow">';
    h += iso === 'normal' ? '<button type="button" class="edr-btn edr-btn-danger" data-act="isolate" data-host="' + esc(d.host) + '">' + icon('plug') + 'Disconnect from network</button>' : '<button type="button" class="edr-btn" data-act="release" data-host="' + esc(d.host) + '">' + icon('globe') + 'Reconnect to network</button>';
    h += '</div></div>';
    h += '<div class="edr-card"><h3 class="edr-ctitle">Indicators</h3><div class="edr-ind"><span class="edr-ind-tac">' + esc(d.tactic || 'Unclassified') + '</span><div><span class="edr-mono edr-tech">' + esc(d.technique || '') + '</span> ' + esc(d.techniquename || techName(d.technique)) + '</div>' + (d.description ? '<p class="edr-small">' + esc(d.description) + '</p>' : '') + '</div></div></div></div>';
    var others = visibleDets(M, ctx.E).filter(function (o) { return o.host === d.host && o !== d; });
    if (others.length) {
      h += '<div class="edr-card"><h3 class="edr-ctitle">Other threats on ' + esc(d.host) + '</h3><ul class="edr-list">';
      others.forEach(function (o) { h += '<li>' + sevTag(o.severity) + ' <a href="' + esc(href(ctx, { view: 'det', id: o.id })) + '">' + esc(o.title) + '</a> <span class="edr-muted edr-small">' + esc(ft(ctx, o.t)) + ' &middot; ' + esc(statusLabel(stOf(ctx, o))) + '</span></li>'; });
      h += '</ul></div>';
    }
    return h;
  }
  function detStoryline(ctx, d, p) {
    if (!p) return '<div class="edr-card"><p class="edr-muted">No process is linked to this threat.</p></div>';
    var chain = [], c = p, flags = flaggedUids(ctx, d.host);
    while (c && chain.length < 12) { chain.unshift(c); c = c._parent; }
    var kids = hostProcs(ctx.M, ctx.E, d.host).filter(function (k) { return k._parent === p; });
    var h = '<div class="edr-card"><div class="edr-head"><h3 class="edr-ctitle">Storyline</h3><span class="edr-muted edr-small">Ancestry of the threat process and what it started. Select a process to open it in the endpoint Storyline.</span><a class="edr-btn edr-btn-primary edr-btn-sm" href="' + esc(href(ctx, { view: 'host', host: d.host, tab: 'tree', pid: p.pid })) + '">' + icon('tree') + 'Open full Storyline</a></div><ol class="edr-story">';
    function node(n, depth, isThreat) {
      var fl = flags[n.uid], ended = procEnd(ctx.E, n) <= ctx.E.clock;
      return '<li style="--d:' + depth + '"><a class="edr-snode' + (isThreat ? ' edr-snode-threat' : fl ? ' edr-snode-flag' : '') + (ended ? ' edr-snode-ended' : '') + '" href="' + esc(href(ctx, { view: 'host', host: d.host, tab: 'tree', pid: n.pid })) + '"><span class="edr-snode-ic">' + icon('proc') + '</span><span class="edr-snode-t"><span class="edr-snode-l"><strong>' + esc(n.name) + '</strong> <span class="edr-pid">PID ' + n.pid + '</span>' + (isThreat ? ' <span class="edr-flag">threat</span>' : fl ? ' <span class="edr-flag edr-flag-o">detection</span>' : '') + '</span><span class="edr-snode-cmd edr-mono">' + esc(n.cmd || n.image || '') + '</span><span class="edr-snode-u">' + esc(n.user || '') + ' &middot; ' + esc(ft(ctx, n.start)) + (ended ? ' &middot; exited' : '') + '</span></span></a></li>';
    }
    chain.forEach(function (n, i) { h += node(n, i, n === p); });
    kids.slice(0, 40).forEach(function (k) { h += node(k, chain.length, false); });
    h += '</ol>' + (kids.length > 40 ? '<p class="edr-muted edr-small">' + (kids.length - 40) + ' more child processes. Open the full Storyline to see them.</p>' : '') + '</div>';
    return h;
  }
  function detTimeline(ctx, d) {
    var pidSet = {};
    d._procs.forEach(function (x) { pidSet[x.uid] = 1; });
    var rel = hostEvents(ctx.M, ctx.E, d.host).filter(function (r) { return r.e._proc && pidSet[r.e._proc.uid] && r.e.t >= d.t - 600000 && r.e.t <= d.t + 1800000; }).slice(0, 60);
    return '<div class="edr-card"><div class="edr-head"><h3 class="edr-ctitle">Events from the threat process</h3><span class="edr-muted edr-small">10 minutes before to 30 minutes after the threat</span><a class="edr-btn edr-btn-sm" href="' + esc(href(ctx, { view: 'host', host: d.host, tab: 'timeline', around: d.t })) + '">Endpoint timeline around this time</a></div>' + eventTable(ctx, rel, 'detev', { noHost: true }) + '</div>';
  }
  function detNotes(ctx, d) {
    var acts = ctx.st.actions.filter(function (a) { return a.host === d.host && a.reason; }).slice().reverse();
    var h = '<div class="edr-card"><h3 class="edr-ctitle">Notes</h3><p class="edr-muted edr-small">The reasons you typed when you took actions on ' + esc(d.host) + ' appear here. Write your case notes in the lab or the Case Manager.</p>';
    if (acts.length) { h += '<ul class="edr-notes">'; acts.forEach(function (a) { h += '<li><div class="edr-note-h">' + icon('note') + '<strong>Analyst</strong> <span class="edr-muted edr-small">' + esc(ft(ctx, a.at) + ' ' + zl(ctx)) + ' &middot; ' + esc(ACT_LABEL[a.type] || a.type) + '</span></div><div>' + esc(a.reason) + '</div></li>'; }); h += '</ul>'; }
    else if (!(ctx.st.notes && ctx.st.notes[d.id] || []).length) h += '<p class="edr-muted">No notes yet.</p>';
    var mine = (ctx.st.notes && ctx.st.notes[d.id] || []).slice().reverse();
    if (mine.length) { h += '<ul class="edr-notes">'; mine.forEach(function (x) { h += '<li><div class="edr-note-h">' + icon('note') + '<strong>Analyst</strong> <span class="edr-muted edr-small">' + esc(ft(ctx, x.at) + ' ' + zl(ctx)) + ' &middot; Note</span></div><div>' + esc(x.text) + '</div></li>'; }); h += '</ul>'; }
    h += '<div class="edr-noteadd"><textarea class="edr-in edr-notetext" rows="2" placeholder="Add a note" aria-label="Add a note"></textarea><button type="button" class="edr-btn" data-act="addnote" data-id="' + esc(d.id) + '">Add Note</button></div></div>';
    return h;
  }
  function techName(id) {
    var l = window.SOC_TECHNIQUES;
    if (!id || !l) return '';
    for (var i = 0; i < l.length; i++) if (l[i].id === id) return String(l[i].name || '').replace(/^T[\d.]+\s*/, '');
    return '';
  }
  function kv(k, v) { return '<tr><th>' + esc(k) + '</th><td>' + v + '</td></tr>'; }

  function eventTable(ctx, rows, key, opt) {
    opt = opt || {};
    var flags = opt.flags || {};
    var limit = (ctx.ui.pages[key] || 0) + (opt.pageSize || 200);
    var shown = rows.slice(0, limit);
    var t = '<div class="edr-scroll"><table class="edr-tbl edr-evtbl"><thead><tr>';
    if (opt.sortable) t += th(ctx, key, 't', 'Event Time (' + zl(ctx) + ')') + (opt.noHost ? '' : th(ctx, key, 'host', 'Endpoint Name')) + th(ctx, key, 'type', 'Event Type') + th(ctx, key, 'proc', 'Source Process') + th(ctx, key, 'sum', 'Details');
    else t += '<th>Event Time (' + zl(ctx) + ')</th>' + (opt.noHost ? '' : '<th>Endpoint Name</th>') + '<th>Event Type</th><th>Source Process</th><th>Details</th>';
    t += '</tr></thead><tbody>';
    shown.forEach(function (r) {
      var e = r.e, id = key + ':' + e._n, open = ctx.ui.open[id];
      var fl = e._proc && flags[e._proc.uid];
      t += '<tr class="edr-click' + (r.blocked ? ' edr-blocked' : '') + (open ? ' edr-open' : '') + '" data-act="evtoggle" data-id="' + esc(id) + '"><td class="edr-nowrap edr-mono"><span class="edr-exp' + (open ? ' edr-exp-open' : '') + '" aria-hidden="true"></span>' + esc(ft(ctx, e.t)) + '</td>' + (opt.noHost ? '' : '<td class="edr-nowrap">' + esc(e.host) + '</td>') + '<td><span class="edr-type edr-type-' + esc(e.type) + '">' + esc(TYPE_LABEL[e.type] || e.type) + '</span></td><td class="edr-mono edr-nowrap">' + esc(e.image ? base(e.image) : '') + (e.pid != null ? ' <span class="edr-muted">' + esc(e.pid) + '</span>' : '') + (fl ? ' <span class="edr-flag" title="Referenced by a threat">det</span>' : '') + '</td><td class="edr-mono edr-wrap">' + (r.blocked ? '<span class="edr-blk">Blocked (disconnected)</span> ' : '') + esc(summary(e)) + '</td></tr>';
      if (open) t += '<tr class="edr-detrow"><td colspan="' + (opt.noHost ? 4 : 5) + '">' + eventDetail(ctx, e) + '</td></tr>';
    });
    if (!rows.length) t += '<tr><td colspan="5" class="edr-muted">No events.</td></tr>';
    t += '</tbody></table></div>';
    return t + pager(key, shown.length, rows.length);
  }
  function eventDetail(ctx, e) {
    var order = ['type', 'action', 'host', 'pid', 'ppid', 'image', 'parent', 'cmd', 'user', 'integrity', 'signer', 'sha256', 'md5', 'path', 'target', 'size', 'key', 'value', 'data', 'proto', 'laddr', 'lport', 'raddr', 'rport', 'domain', 'query', 'qtype', 'answer', 'bytesout', 'bytesin', 'logontype', 'src', 'authpackage', 'logonid', 'targetimage', 'targetpid', 'grantedaccess', 'calltrace', 'reputation', 'text'];
    var seen = {}, h = '<table class="edr-kv edr-kv-sm"><tbody>';
    h += kv('Time', esc(fmtTime(e.t, 'utc') + ' UTC / ' + fmtTime(e.t, 'local') + ' ' + zoneLabel(e.t, 'local')));
    function val(k, v) {
      if (k === 'host') return hostLink(ctx, v);
      if (k === 'sha256' || k === 'md5') return hashLink(ctx, v);
      if (k === 'raddr' || k === 'laddr' || k === 'src') return ipLink(ctx, v);
      if (k === 'answer') return (Array.isArray(v) ? v : [v]).map(function (x) { return ipLink(ctx, x); }).join(', ');
      if (k === 'domain' || k === 'query') return domLink(ctx, v);
      if (k === 'pid' && e.host) return procLink(ctx, e.host, v, String(v));
      if (k === 'value' && v === '') return '(Default)';
      return '<span class="edr-mono">' + esc(v) + '</span>';
    }
    order.concat(Object.keys(e)).forEach(function (k) {
      if (seen[k] || k.charAt(0) === '_' || k === 't') return;
      seen[k] = 1;
      var v = e[k];
      if (v == null || v === '' && k !== 'value' || typeof v === 'object' && !Array.isArray(v) || typeof v === 'boolean') return;
      h += kv(k, val(k, v));
    });
    return h + '</tbody></table>';
  }

  VIEWS.host = function (ctx) {
    var M = ctx.M, x = M.hostById[ctx.params.host];
    if (!x) { ctx.body.innerHTML = '<div class="notice">Unknown endpoint. <a href="' + esc(href(ctx, { view: 'hosts' })) + '">All endpoints</a></div>'; return; }
    var tab = ctx.params.tab || 'overview', iso = isolation(M, ctx.E, x.id);
    var h = '<div class="edr-crumbs"><a href="' + esc(href(ctx, { view: 'hosts' })) + '">' + icon('back') + 'Sentinels</a> <span>/</span> <a href="' + esc(href(ctx, { view: 'hosts' })) + '">Endpoints</a> <span>/</span> ' + esc(x.id) + '</div>';
    var acts = [{ head: 'Response' }];
    acts.push(iso === 'normal' ? { label: 'Disconnect from network', act: 'isolate', icon: 'plug', danger: true, attrs: 'data-host="' + esc(x.id) + '"' } : { label: 'Reconnect to network', act: 'release', icon: 'globe', attrs: 'data-host="' + esc(x.id) + '"' });
    acts.push({ label: 'Collect triage package', act: 'triage', icon: 'box', attrs: 'data-host="' + esc(x.id) + '"' });
    acts.push({ label: 'Remote Shell', href: href(ctx, { view: 'host', host: x.id, tab: 'response' }), icon: 'term' });
    acts.push({ head: 'Agent' });
    acts.push({ label: 'Initiate scan', act: 'nyi', icon: 'search' });
    acts.push({ label: 'Fetch logs', act: 'nyi', icon: 'report' });
    acts.push({ label: 'Restart agent', act: 'nyi', icon: 'undo' });
    h += '<div class="edr-card edr-hosthead"><div class="edr-hosttitle"><span class="edr-hostic">' + icon('monitor') + '</span><div><h2>' + esc(x.id) + '</h2><div class="edr-hostchips">' + sensorTag(x) + netTag(iso) + critTag(x.criticality) + '</div></div></div>';
    h += '<div class="edr-hostact">' + (iso === 'normal' ? '<button type="button" class="edr-btn edr-btn-danger" data-act="isolate" data-host="' + esc(x.id) + '">' + icon('plug') + 'Disconnect from network</button>' : '<button type="button" class="edr-btn" data-act="release" data-host="' + esc(x.id) + '">' + icon('globe') + 'Reconnect to network</button>') + menu('hostact', 'Actions', acts, 'edr-dd-primary edr-dd-right') + '</div>';
    h += '<dl class="edr-facts">' + fact('OS', x.os) + fact('Endpoint IP', ipLink(ctx, x.ip), true) + fact('Last logged in user', x.user) + fact('Last active', ago(ctx.E.clock - lastSeen(ctx, x)) + ' (' + ft(ctx, lastSeen(ctx, x)) + ' ' + zl(ctx) + ')') + fact('Device type', x.type) + fact('Domain / OU', [x.domain, x.ou].filter(Boolean).join(' / ')) + fact('Agent version', x.sensorversion) + fact('MAC', x.mac) + (x.tags.length ? fact('Tags', x.tags.join(', ')) : '') + '</dl></div>';
    var tabs = [['overview', 'Overview'], ['tree', 'Storyline'], ['timeline', 'Timeline'], ['network', 'Network'], ['files', 'Files and registry'], ['persistence', 'Persistence'], ['response', 'Remote Shell']];
    h += '<nav class="edr-tabs" aria-label="Endpoint views">';
    tabs.forEach(function (t) { h += '<a class="' + (tab === t[0] ? 'on' : '') + '" href="' + esc(href(ctx, { view: 'host', host: x.id, tab: t[0] })) + '">' + t[1] + '</a>'; });
    h += '</nav><div id="edr-tab"></div>';
    ctx.body.innerHTML = h;
    ctx.tabEl = ctx.body.querySelector('#edr-tab');
    ctx.hostRec = x;
    (TABS[tab] || TABS.overview)(ctx, x);
  };
  function fact(k, v, raw) { if (v == null || v === '') return ''; return '<div><dt>' + esc(k) + '</dt><dd>' + (raw ? v : esc(v)) + '</dd></div>'; }

  var TABS = {};
  TABS.overview = function (ctx, x) {
    var M = ctx.M, evs = hostEvents(M, ctx.E, x.id), counts = {};
    evs.forEach(function (r) { counts[r.e.type] = (counts[r.e.type] || 0) + 1; });
    var dets = visibleDets(M, ctx.E).filter(function (d) { return d.host === x.id; });
    var h = '<div class="edr-grid2"><div class="edr-card"><h3 class="edr-ctitle">Threats</h3>';
    if (!dets.length) h += '<p class="edr-muted">No threats on this endpoint.</p>';
    else { h += '<ul class="edr-list">'; dets.forEach(function (d) { h += '<li>' + mitTag(ctx, d) + sevTag(d.severity) + ' <a href="' + esc(href(ctx, { view: 'det', id: d.id })) + '">' + esc(d.title) + '</a> <span class="edr-muted edr-small">' + esc(ft(ctx, d.t)) + ' &middot; ' + esc(statusLabel(stOf(ctx, d))) + '</span></li>'; }); h += '</ul>'; }
    h += '</div><div class="edr-card"><h3 class="edr-ctitle">Telemetry on this endpoint</h3><table class="edr-kv"><tbody>';
    TYPES.forEach(function (t) { if (counts[t]) h += kv(TYPE_LABEL[t], '<a href="' + esc(href(ctx, { view: 'host', host: x.id, tab: 'timeline', types: t })) + '">' + comma(counts[t]) + '</a>'); });
    var running = hostProcs(M, ctx.E, x.id).filter(function (p) { return procEnd(ctx.E, p) > ctx.E.clock; }).length;
    h += kv('Running processes', comma(running)) + kv('Persistence entries', comma((M.persistByHost[x.id] || []).length));
    if (evs.length) h += kv('Telemetry window', esc(ft(ctx, evs[0].e.t) + ' to ' + ft(ctx, evs[evs.length - 1].e.t) + ' ' + zl(ctx)));
    h += '</tbody></table></div></div>';
    h += '<div class="edr-card"><h3 class="edr-ctitle">Response actions on this endpoint</h3>' + actionTable(ctx, x.id) + '</div>';
    ctx.tabEl.innerHTML = h;
  };

  TABS.tree = function (ctx, x) {
    var M = ctx.M, ui = ctx.ui, tr = ui.tree;
    var all = hostProcs(M, ctx.E, x.id);
    var selUid = ui.sel[x.id];
    if (ctx.params.pid != null && ctx.params.pid !== '' && ui._pidFrom !== x.id + ':' + ctx.params.pid) {
      ui._pidFrom = x.id + ':' + ctx.params.pid;
      var cands = all.filter(function (p) { return p.pid === Number(ctx.params.pid); });
      if (cands.length) {
        var pick = cands[cands.length - 1];
        selUid = ui.sel[x.id] = pick.uid;
        if (!inRange(ctx, pick, tr.range)) tr.range = 'all';
        for (var a = pick._parent; a; a = a._parent) delete ui.collapsed[a.uid];
      }
    }
    var h = '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-tf="q"', tr.q, 'Filter by name, PID, user or command line', ' aria-label="Filter processes"') + selectBox('data-tf="range"', [['now', 'Running now'], ['24h', 'Running or exited in the last 24 hours'], ['all', 'Everything in the telemetry window']], tr.range, 'Time range') + '<button type="button" class="edr-btn edr-btn-sm" data-act="treeall" data-v="open">Expand all</button><button type="button" class="edr-btn edr-btn-sm" data-act="treeall" data-v="close">Collapse all</button>');
    h += '<div class="edr-split"><div class="edr-treebox" id="edr-tree"></div><div class="edr-detail" id="edr-pdetail"></div></div></div>';
    ctx.tabEl.innerHTML = h;
    var treeEl = ctx.tabEl.querySelector('#edr-tree'), detEl = ctx.tabEl.querySelector('#edr-pdetail');
    var flags = flaggedUids(ctx, x.id);
    ctx.redraw = function () {
      var vis = all.filter(function (p) { return inRange(ctx, p, tr.range); });
      var q = lc(tr.q || '');
      var inSet = {};
      vis.forEach(function (p) { inSet[p.uid] = p; });
      if (q) {
        var keep = {};
        vis.forEach(function (p) {
          if (lc([p.name, p.pid, p.user, p.cmd, p.image].join(' ')).indexOf(q) >= 0) { for (var c = p; c && inSet[c.uid]; c = c._parent) keep[c.uid] = 1; }
        });
        vis = vis.filter(function (p) { return keep[p.uid]; });
        inSet = {}; vis.forEach(function (p) { inSet[p.uid] = p; });
      }
      var kids = {}, roots = [];
      vis.forEach(function (p) { if (p._parent && inSet[p._parent.uid]) (kids[p._parent.uid] = kids[p._parent.uid] || []).push(p); else roots.push(p); });
      var rows = [];
      function walk(list, depth) {
        list.sort(function (a, b) { return a.start - b.start || a.pid - b.pid; });
        var groups = {}, order = [];
        list.forEach(function (p) {
          var k = lc(p.image) + '|' + lc(p.cmd);
          if (!groups[k]) { groups[k] = []; order.push(k); }
          groups[k].push(p);
        });
        order.forEach(function (k) {
          var g = groups[k];
          var groupable = g.length >= 4 && g.every(function (p) { return !kids[p.uid]; }) && !q;
          if (groupable) {
            var gk = (g[0]._parent ? g[0]._parent.uid : 'root') + '|' + k;
            rows.push({ group: g, depth: depth, key: gk });
            if (ctx.ui.groups[gk]) g.forEach(function (p) { rows.push({ p: p, depth: depth + 1 }); });
          } else g.forEach(function (p) {
            rows.push({ p: p, depth: depth });
            if (kids[p.uid] && (q || !ctx.ui.collapsed[p.uid])) walk(kids[p.uid], depth + 1);
          });
        });
      }
      walk(roots, 0);
      var t = '<table class="edr-tbl edr-treetbl"><thead><tr><th>Process</th><th>User</th><th>Started (' + zl(ctx) + ')</th></tr></thead><tbody>';
      rows.slice(0, 1500).forEach(function (r) {
        var pad = 8 + r.depth * 18;
        if (r.group) {
          var g = r.group, open = ctx.ui.groups[r.key], gf = g.some(function (p) { return flags[p.uid]; });
          t += '<tr class="edr-click edr-grouprow" data-act="grouptog" data-key="' + esc(r.key) + '"><td style="padding-left:' + pad + 'px" class="edr-tnode" data-depth="' + r.depth + '"><span class="edr-tog ' + (open ? 'edr-tog-open' : '') + '" aria-hidden="true"></span><span class="edr-pchip">' + icon('proc') + '<span class="edr-pname">' + esc(g[0].name) + '</span></span> <span class="edr-groupn">x' + g.length + '</span>' + (gf ? ' <span class="edr-flag">detection</span>' : '') + '<div class="edr-mono edr-small edr-cmdline">' + esc(g[0].cmd || '') + '</div></td><td class="edr-small">' + esc(g[0].user || '') + '</td><td class="edr-nowrap edr-mono edr-small">' + esc(ft(ctx, g[0].start).slice(5)) + '<div class="edr-muted">to ' + esc(ft(ctx, g[g.length - 1].start).slice(5)) + '</div></td></tr>';
          return;
        }
        var p = r.p, hasKids = !!kids[p.uid], ended = procEnd(ctx.E, p) <= ctx.E.clock, fl = flags[p.uid];
        t += '<tr class="edr-click' + (selUid === p.uid ? ' edr-selrow' : '') + (ended ? ' edr-exited' : '') + (fl ? ' edr-flagrow edr-flag-' + esc(fl[0].severity) : '') + '" data-act="selproc" data-uid="' + esc(p.uid) + '"><td style="padding-left:' + pad + 'px" class="edr-tnode" data-depth="' + r.depth + '">';
        t += hasKids ? '<button type="button" class="edr-tog' + (ctx.ui.collapsed[p.uid] && !q ? '' : ' edr-tog-open') + '" data-act="tog" data-uid="' + esc(p.uid) + '" aria-label="Expand or collapse"></button>' : '<span class="edr-tog-sp"></span>';
        t += '<span class="edr-pchip">' + icon('proc') + '<span class="edr-pname">' + esc(p.name) + '</span></span> <span class="edr-pid">' + p.pid + '</span>' + (fl ? ' <span class="edr-flag" title="' + esc(fl.map(function (d) { return d.title; }).join('; ')) + '">detection</span>' : '') + (ended ? ' <span class="edr-muted edr-small">exited</span>' : '') + '<div class="edr-mono edr-small edr-cmdline">' + esc(p.cmd || p.image || '') + '</div></td><td class="edr-small">' + esc(p.user || '') + '</td><td class="edr-nowrap edr-mono edr-small" title="' + esc(ft(ctx, p.start)) + '">' + esc(ft(ctx, p.start).slice(5)) + '</td></tr>';
      });
      if (!rows.length) t += '<tr><td colspan="3" class="edr-muted">No processes in this range.</td></tr>';
      t += '</tbody></table>';
      if (rows.length > 1500) t += '<p class="edr-muted edr-small">Showing the first 1,500 rows. Narrow the range or filter.</p>';
      treeEl.innerHTML = t;
      drawProcDetail(ctx, x, detEl, all, flags);
    };
    ctx.tabEl.querySelectorAll('[data-tf]').forEach(function (inp) {
      var k = inp.getAttribute('data-tf');
      var d = debounce(function () { ctx.redraw(); }, 180);
      inp.addEventListener(inp.tagName === 'SELECT' ? 'change' : 'input', function () { tr[k] = inp.value; if (inp.tagName === 'SELECT') ctx.redraw(); else d(); });
    });
    ctx.redraw();
    var selRow = treeEl.querySelector('.edr-selrow');
    if (selRow && ctx.params.pid) setTimeout(function () { selRow.scrollIntoView({ block: 'center' }); }, 30);
  };
  function inRange(ctx, p, range) {
    var end = procEnd(ctx.E, p);
    if (range === 'now') return end > ctx.E.clock;
    if (range === '24h') return end > ctx.E.clock - 86400000;
    return true;
  }
  function drawProcDetail(ctx, x, el, all, flags) {
    var uid = ctx.ui.sel[x.id], p = null;
    for (var i = 0; i < all.length; i++) if (all[i].uid === uid) { p = all[i]; break; }
    if (!p) { el.innerHTML = '<div class="edr-empty">' + icon('tree') + '<div>Select a process in the Storyline to see its details.</div></div>'; return; }
    var end = procEnd(ctx.E, p), running = end > ctx.E.clock, fl = flags[p.uid];
    var h = '<div class="edr-pdh"><span class="edr-pdh-ic">' + icon('proc') + '</span><div><h3>' + esc(p.name) + '</h3><span class="edr-muted edr-small">PID ' + p.pid + ' &middot; ' + (running ? '<span class="edr-run">Running</span>' : 'Exited') + '</span></div></div>';
    if (fl) h += '<div class="edr-flagbox">' + fl.map(function (d) { return sevTag(d.severity) + ' <a href="' + esc(href(ctx, { view: 'det', id: d.id })) + '">' + esc(d.title) + '</a>'; }).join('<br>') + '</div>';
    h += '<div class="edr-btnrow">';
    if (running) h += '<button type="button" class="edr-btn edr-btn-danger" data-act="kill" data-host="' + esc(x.id) + '" data-uid="' + esc(p.uid) + '">' + icon('kill') + 'Kill</button>';
    if (p.image) h += '<button type="button" class="edr-btn" data-act="quarantine" data-host="' + esc(x.id) + '" data-path="' + esc(p.image) + '" data-sha="' + esc(p.sha256 || '') + '">' + icon('lock') + 'Quarantine</button>';
    h += '<a class="edr-btn" href="' + esc(href(ctx, { view: 'host', host: x.id, tab: 'timeline', q: 'pid:' + p.pid })) + '">Events in timeline</a></div>';
    h += '<table class="edr-kv edr-kv-sm"><tbody>';
    h += kv('Image path', '<span class="edr-mono">' + esc(p.image || '') + '</span>') + kv('Command line', '<code class="edr-cmd">' + esc(p.cmd || '') + '</code>') + kv('User', esc(p.user || '')) + kv('PID / PPID', esc(p.pid + ' / ' + (p.ppid == null ? '' : p.ppid)));
    h += kv('Parent', p._parent ? '<a href="#" data-act="selproc" data-uid="' + esc(p._parent.uid) + '">' + esc(p._parent.name) + '</a> <span class="edr-muted">(' + p._parent.pid + ')</span>' : esc(p.parentimage ? base(p.parentimage) + ' (exited before telemetry)' : 'none recorded'));
    h += kv('Integrity', esc(p.integrity || '')) + kv('Signer', esc(p.signer || '')) + (p.reputation ? kv('Reputation', esc(p.reputation)) : '') + kv('SHA-256', hashLink(ctx, p.sha256)) + kv('MD5', hashLink(ctx, p.md5));
    h += kv('Started', esc(ft(ctx, p.start) + ' ' + zl(ctx))) + kv('Ended', running ? '<span class="edr-run">running</span>' : esc(ft(ctx, end) + ' ' + zl(ctx)));
    h += '</tbody></table>';
    var kidsL = all.filter(function (c) { return c._parent === p; });
    if (kidsL.length) h += '<div class="edr-small edr-kids"><strong>Children:</strong> ' + kidsL.slice(0, 30).map(function (c) { return '<a href="#" data-act="selproc" data-uid="' + esc(c.uid) + '">' + esc(c.name) + '</a> <span class="edr-muted">(' + c.pid + ')</span>'; }).join(', ') + (kidsL.length > 30 ? ' and ' + (kidsL.length - 30) + ' more' : '') + '</div>';
    var evs = hostEvents(ctx.M, ctx.E, x.id).filter(function (r) { return r.e._proc === p && !(r.e.type === 'process' && r.e.action === 'start'); });
    var cnt = {};
    evs.forEach(function (r) { cnt[r.e.type] = (cnt[r.e.type] || 0) + 1; });
    h += '<div class="edr-small edr-evcount"><strong>Activity:</strong> ' + (Object.keys(cnt).length ? Object.keys(cnt).map(function (k) { return esc(TYPE_LABEL[k] || k) + ' ' + cnt[k]; }).join(' &middot; ') : 'no file, registry, network or module events recorded') + '</div>';
    if (evs.length) h += '<h4 class="edr-sub">Recent activity</h4>' + eventTable(ctx, evs.slice(-25).reverse(), 'pev', { noHost: true, pageSize: 25 });
    el.innerHTML = h;
  }

  TABS.timeline = function (ctx, x) {
    var M = ctx.M, tl = ctx.ui.tl[x.id] = ctx.ui.tl[x.id] || { types: {}, q: '', from: '', to: '', dir: 'desc' };
    var key = 'tl-' + x.id;
    if (ctx.params.types && tl._p !== ctx.params.types) { tl._p = ctx.params.types; tl.types = {}; String(ctx.params.types).split(',').forEach(function (t) { tl.types[t] = 1; }); }
    if (ctx.params.q != null && tl._q !== ctx.params.q) { tl._q = ctx.params.q; tl.q = ctx.params.q; }
    if (ctx.params.around && tl._a !== ctx.params.around) { tl._a = ctx.params.around; var a = Number(ctx.params.around); tl.from = fmtTime(a - 1800000, ctx.zone).slice(0, 16); tl.to = fmtTime(a + 3600000, ctx.zone).slice(0, 16); tl.dir = 'asc'; }
    var evs = hostEvents(M, ctx.E, x.id), present = {};
    evs.forEach(function (r) { present[r.e.type] = 1; });
    var h = '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-tl="q"', tl.q, 'Filter: query syntax, for example image:powershell.exe OR raddr:198.51.100.*', ' aria-label="Filter events"') + '<label class="edr-lbl">From ' + filterInput('data-tl="from"', tl.from, 'YYYY-MM-DD HH:MM', ' aria-label="From time" style="width:150px"') + '</label><label class="edr-lbl">To ' + filterInput('data-tl="to"', tl.to, 'YYYY-MM-DD HH:MM', ' aria-label="To time" style="width:150px"') + '</label>' + selectBox('data-tl="dir"', [['desc', 'Newest first'], ['asc', 'Oldest first']], tl.dir, 'Sort order'));
    h += '<div class="edr-filters edr-types" role="group" aria-label="Event types"><span class="edr-types-l">Event types</span>';
    TYPES.forEach(function (t) { if (present[t]) h += '<label class="edr-chk"><input type="checkbox" data-type="' + t + '"' + (tl.types[t] || !Object.keys(tl.types).length ? ' checked' : '') + '> ' + TYPE_LABEL[t] + '</label>'; });
    h += '</div><div class="edr-qerr" id="edr-qerr"></div><div id="edr-tl"></div></div>';
    ctx.tabEl.innerHTML = h;
    var box = ctx.tabEl.querySelector('#edr-tl'), err = ctx.tabEl.querySelector('#edr-qerr');
    ctx.pageKey = key;
    ctx.redraw = function () {
      var node;
      try { node = parseQuery(tl.q); err.textContent = ''; } catch (e) { err.textContent = 'Query error: ' + e.message; node = { op: 'all' }; }
      var any = Object.keys(tl.types).length, from = tl.from ? parseZoned(tl.from, ctx.zone) : null, to = tl.to ? parseZoned(tl.to, ctx.zone) : null;
      if (tl.to && to != null && !/\d:\d\d:\d\d/.test(tl.to)) to += 59999;
      var rows = evs.filter(function (r) {
        var e = r.e;
        if (any && !tl.types[e.type]) return false;
        if (from != null && e.t < from) return false;
        if (to != null && e.t > to) return false;
        return evalQuery(node, e);
      });
      var s = ctx.ui.sort[key];
      if (s && s.key !== 't') rows = sortRows(rows, s.key, s.dir, evSortGet);
      else { var dir = s ? s.dir : tl.dir; if (dir === 'desc') rows = rows.slice().reverse(); }
      box.innerHTML = '<div class="edr-tbar"><span>' + comma(rows.length) + ' of ' + comma(evs.length) + ' events</span></div>' + eventTable(ctx, rows, key, { noHost: true, sortable: true, flags: flaggedUids(ctx, x.id) });
    };
    var d = debounce(function () { ctx.redraw(); }, 250);
    ctx.tabEl.querySelectorAll('[data-tl]').forEach(function (inp) {
      var k = inp.getAttribute('data-tl');
      inp.addEventListener(inp.tagName === 'SELECT' ? 'change' : 'input', function () { tl[k] = inp.value; ctx.ui.pages[key] = 0; if (k === 'dir') { delete ctx.ui.sort[key]; ctx.redraw(); } else d(); });
    });
    ctx.tabEl.querySelectorAll('[data-type]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        var sel = {};
        ctx.tabEl.querySelectorAll('[data-type]').forEach(function (c) { if (c.checked) sel[c.getAttribute('data-type')] = 1; });
        tl.types = Object.keys(sel).length === ctx.tabEl.querySelectorAll('[data-type]').length ? {} : sel;
        if (!Object.keys(sel).length) tl.types = { none: 1 };
        ctx.ui.pages[key] = 0;
        ctx.redraw();
      });
    });
    ctx.redraw();
  };
  function evSortGet(r, k) {
    var e = r.e;
    if (k === 't') return e.t;
    if (k === 'proc') return base(e.image) + ' ' + (e.pid == null ? '' : e.pid);
    if (k === 'sum') return summary(e);
    return e[k] == null ? '' : e[k];
  }

  TABS.network = function (ctx, x) {
    var M = ctx.M, nf = ctx.ui.net = ctx.ui.net || {};
    var key = 'net-' + x.id;
    var evs = hostEvents(M, ctx.E, x.id).filter(function (r) { return r.e.type === 'network'; });
    var h = '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-f="q"', nf.q, 'Filter by IP, port, domain or process', ' aria-label="Filter connections"') + '<label class="edr-chk"><input type="checkbox" data-f="ext"' + (nf.ext ? ' checked' : '') + '> Outside addresses only</label>') + '<div class="edr-pad"><h3 class="edr-sub">Remote endpoints</h3><div id="edr-netsum"></div><h3 class="edr-sub">Connections</h3><div id="edr-net"></div></div></div>';
    ctx.tabEl.innerHTML = h;
    var sumEl = ctx.tabEl.querySelector('#edr-netsum'), box = ctx.tabEl.querySelector('#edr-net');
    ctx.pageKey = key;
    ctx.redraw = function () {
      var q = lc(nf.q || '');
      var rows = evs.filter(function (r) {
        var e = r.e;
        if (nf.ext && (!e.raddr || isPrivate(e.raddr))) return false;
        if (q && lc([e.raddr, e.rport, e.laddr, e.lport, e.domain, e.image, e.pid, e.action].join(' ')).indexOf(q) < 0) return false;
        return true;
      });
      var agg = {}, order = [];
      rows.forEach(function (r) {
        var e = r.e;
        if (e.action === 'listen') return;
        var k = e.raddr + '|' + e.rport + '|' + e.action;
        var a = agg[k];
        if (!a) { a = agg[k] = { raddr: e.raddr, rport: e.rport, action: e.action, domains: {}, procs: {}, n: 0, blocked: 0, first: e.t, last: e.t, bout: 0 }; order.push(k); }
        a.n++; if (r.blocked) a.blocked++;
        if (e.domain) a.domains[e.domain] = 1;
        if (e.image) a.procs[base(e.image)] = 1;
        a.first = Math.min(a.first, e.t); a.last = Math.max(a.last, e.t);
        a.bout += Number(e.bytesout) || 0;
      });
      var S = ctx.ui.sort['netsum-' + x.id] || { key: 'n', dir: 'desc' };
      var list = sortRows(order.map(function (k) { return agg[k]; }), S.key, S.dir, function (a, k) { return k === 'raddr' ? a.raddr.split('.').map(function (n) { return ('00' + n).slice(-3); }).join('.') : a[k]; });
      var t = '<div class="edr-scroll"><table class="edr-tbl"><thead><tr>' + th(ctx, 'netsum-' + x.id, 'raddr', 'Remote address') + th(ctx, 'netsum-' + x.id, 'rport', 'Port') + '<th>Direction</th><th>Domain</th><th>Processes</th>' + th(ctx, 'netsum-' + x.id, 'n', 'Connections') + th(ctx, 'netsum-' + x.id, 'first', 'First (' + zl(ctx) + ')') + th(ctx, 'netsum-' + x.id, 'last', 'Last') + '</tr></thead><tbody>';
      list.slice(0, 300).forEach(function (a) {
        t += '<tr><td class="edr-mono">' + ipLink(ctx, a.raddr) + '</td><td class="edr-mono">' + esc(a.rport) + '</td><td>' + (a.action === 'accept' ? 'inbound' : 'outbound') + '</td><td class="edr-mono">' + Object.keys(a.domains).map(function (d) { return domLink(ctx, d); }).join(', ') + '</td><td class="edr-mono">' + esc(Object.keys(a.procs).join(', ')) + '</td><td>' + comma(a.n) + (a.blocked ? ' <span class="edr-blk">' + a.blocked + ' blocked</span>' : '') + '</td><td class="edr-mono edr-nowrap">' + esc(ft(ctx, a.first)) + '</td><td class="edr-mono edr-nowrap">' + esc(ft(ctx, a.last)) + '</td></tr>';
      });
      if (!list.length) t += '<tr><td colspan="8" class="edr-muted">No connections.</td></tr>';
      sumEl.innerHTML = t + '</tbody></table></div>';
      var limit = (ctx.ui.pages[key] || 0) + 200, rev = rows.slice().reverse();
      var c = '<div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Time (' + zl(ctx) + ')</th><th>Process</th><th>Action</th><th>Protocol</th><th>Local</th><th>Remote</th><th>Domain</th><th>Status</th></tr></thead><tbody>';
      rev.slice(0, limit).forEach(function (r) {
        var e = r.e;
        c += '<tr' + (r.blocked ? ' class="edr-blocked"' : '') + '><td class="edr-mono edr-nowrap">' + esc(ft(ctx, e.t)) + '</td><td class="edr-mono edr-nowrap">' + (e.pid != null ? procLink(ctx, x.id, e.pid, base(e.image) + ' (' + e.pid + ')') : esc(base(e.image))) + '</td><td>' + esc(e.action) + '</td><td>' + esc(String(e.proto || 'tcp').toUpperCase()) + '</td><td class="edr-mono">' + esc((e.laddr || '') + ':' + (e.lport == null ? '' : e.lport)) + '</td><td class="edr-mono">' + (e.action === 'listen' ? '' : ipLink(ctx, e.raddr) + ':' + esc(e.rport)) + '</td><td class="edr-mono">' + domLink(ctx, e.domain) + '</td><td>' + (r.blocked ? '<span class="edr-blk">Blocked (disconnected)</span>' : 'Allowed') + '</td></tr>';
      });
      if (!rows.length) c += '<tr><td colspan="8" class="edr-muted">No connections.</td></tr>';
      box.innerHTML = c + '</tbody></table></div>' + pager(key, Math.min(limit, rows.length), rows.length);
    };
    wireFilters(ctx, ctx.tabEl, nf);
    ctx.redraw();
  };
  function isPrivate(ip) { return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0|169\.254\.)/.test(ip) || ip === '::1'; }

  TABS.files = function (ctx, x) {
    var M = ctx.M, ff = ctx.ui.files = ctx.ui.files || {};
    var evs = hostEvents(M, ctx.E, x.id);
    var files = evs.filter(function (r) { return r.e.type === 'file'; }).reverse(), regs = evs.filter(function (r) { return r.e.type === 'registry'; }).reverse();
    var h = '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-f="q"', ff.q, 'Filter paths, keys, values, data or process', ' aria-label="Filter file and registry changes"')) + '<div class="edr-pad"><h3 class="edr-sub">File changes</h3><div id="edr-files"></div><h3 class="edr-sub">Registry changes</h3><div id="edr-regs"></div></div></div>';
    ctx.tabEl.innerHTML = h;
    var fEl = ctx.tabEl.querySelector('#edr-files'), rEl = ctx.tabEl.querySelector('#edr-regs');
    ctx.redraw = function () {
      var q = lc(ff.q || '');
      function m(r) { return !q || recText(r.e).indexOf(q) >= 0 || lc(base(r.e.image)).indexOf(q) >= 0; }
      var fr = files.filter(m), rr = regs.filter(m);
      var fk = 'files-' + x.id, rk = 'regs-' + x.id, fl = (ctx.ui.pages[fk] || 0) + 200, rl = (ctx.ui.pages[rk] || 0) + 200;
      var t = '<div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Time (' + zl(ctx) + ')</th><th>Action</th><th>Path</th><th>SHA-256</th><th>Size</th><th>Process</th></tr></thead><tbody>';
      fr.slice(0, fl).forEach(function (r) { var e = r.e; t += '<tr><td class="edr-mono edr-nowrap">' + esc(ft(ctx, e.t)) + '</td><td>' + esc(e.action) + '</td><td class="edr-mono edr-wrap">' + esc(e.path || '') + (e.target ? ' &rarr; ' + esc(e.target) : '') + '</td><td class="edr-hashcell">' + hashLink(ctx, e.sha256) + '</td><td class="edr-nowrap">' + (e.size != null ? esc(hsize(Number(e.size))) : '') + '</td><td class="edr-mono">' + (e.pid != null ? procLink(ctx, x.id, e.pid, base(e.image) + ' (' + e.pid + ')') : esc(e.image ? base(e.image) : '')) + '</td></tr>'; });
      if (!fr.length) t += '<tr><td colspan="6" class="edr-muted">No file changes.</td></tr>';
      fEl.innerHTML = t + '</tbody></table></div>' + pager(fk, Math.min(fl, fr.length), fr.length);
      var u = '<div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Time (' + zl(ctx) + ')</th><th>Action</th><th>Key</th><th>Value</th><th>Data</th><th>Process</th></tr></thead><tbody>';
      rr.slice(0, rl).forEach(function (r) { var e = r.e; u += '<tr><td class="edr-mono edr-nowrap">' + esc(ft(ctx, e.t)) + '</td><td>' + esc(e.action) + '</td><td class="edr-mono edr-wrap">' + esc(e.key || '') + '</td><td class="edr-mono">' + esc(e.value === '' ? '(Default)' : e.value == null ? '' : e.value) + '</td><td class="edr-mono edr-wrap">' + esc(e.data == null ? '' : e.data) + '</td><td class="edr-mono">' + (e.pid != null ? procLink(ctx, x.id, e.pid, base(e.image) + ' (' + e.pid + ')') : '') + '</td></tr>'; });
      if (!rr.length) u += '<tr><td colspan="6" class="edr-muted">No registry changes.</td></tr>';
      rEl.innerHTML = u + '</tbody></table></div>' + pager(rk, Math.min(rl, rr.length), rr.length);
    };
    wireFilters(ctx, ctx.tabEl, ff);
    ctx.redraw();
  };

  TABS.persistence = function (ctx, x) {
    var M = ctx.M, pf = ctx.ui.pers = ctx.ui.pers || {};
    var list = M.persistByHost[x.id] || [], cats = {};
    list.forEach(function (p) { cats[p.category] = (cats[p.category] || 0) + 1; });
    var h = '<div class="edr-card edr-card-flush">' + filterBar(filterInput('data-f="q"', pf.q, 'Filter entry, location, image, launch string, signer', ' aria-label="Filter persistence"') + selectBox('data-f="cat"', [['', 'All categories (' + list.length + ')']].concat(Object.keys(cats).sort().map(function (c) { return [c, c + ' (' + cats[c] + ')']; })), pf.cat, 'Category') + '<label class="edr-chk"><input type="checkbox" data-f="hidems"' + (pf.hidems ? ' checked' : '') + '> Hide Microsoft-signed entries</label>');
    h += '<div class="edr-pad"><p class="edr-muted edr-small">Autostart entries collected by the agent. Times are when the entry\'s key or file was last written.</p><div id="edr-pers"></div></div></div>';
    ctx.tabEl.innerHTML = h;
    var box = ctx.tabEl.querySelector('#edr-pers');
    ctx.redraw = function () {
      var q = lc(pf.q || '');
      var rows = list.filter(function (p) {
        if (pf.cat && p.category !== pf.cat) return false;
        if (pf.hidems && /^\(Verified\) Microsoft/i.test(p.signer || '')) return false;
        if (q && recText(p).indexOf(q) < 0) return false;
        return true;
      });
      var tk = 'pers-' + x.id, s = ctx.ui.sort[tk];
      if (s) rows = sortRows(rows, s.key, s.dir, function (p, k) { return p[k] == null ? '' : p[k]; });
      box.innerHTML = persTable(ctx, rows, tk, false);
    };
    wireFilters(ctx, ctx.tabEl, pf);
    ctx.redraw();
  };
  function persTable(ctx, rows, tk, withHost) {
    var t = '<div class="edr-scroll"><table class="edr-tbl edr-perstbl"><thead><tr>' + (withHost ? th(ctx, tk, 'host', 'Endpoint Name') : '') + th(ctx, tk, 't', 'Time (' + zl(ctx) + ')') + th(ctx, tk, 'category', 'Category') + th(ctx, tk, 'location', 'Location') + th(ctx, tk, 'entry', 'Entry') + th(ctx, tk, 'image', 'Image path') + '<th>Launch string</th>' + th(ctx, tk, 'signer', 'Signer') + '<th>SHA-256</th>' + th(ctx, tk, 'profile', 'Profile') + '</tr></thead><tbody>';
    var limit = (ctx.ui.pages[tk] || 0) + 300;
    rows.slice(0, limit).forEach(function (p) {
      t += '<tr>' + (withHost ? '<td class="edr-nowrap">' + hostLink(ctx, p.host) + '</td>' : '') + '<td class="edr-mono edr-nowrap">' + esc(ft(ctx, p.t)) + '</td><td>' + esc(p.category || '') + '</td><td class="edr-mono edr-wrap edr-small">' + esc(p.location || '') + '</td><td class="edr-mono edr-wrap">' + esc(p.entry || '') + (p.enabled && lc(p.enabled) !== 'enabled' ? ' <span class="edr-muted">(' + esc(p.enabled) + ')</span>' : '') + '</td><td class="edr-mono edr-wrap edr-small">' + esc(p.image || '') + '</td><td class="edr-mono edr-wrap edr-small">' + esc(p.launch || '') + '</td><td class="edr-small">' + esc(p.signer || '') + '</td><td class="edr-hashcell">' + hashLink(ctx, p.sha256) + '</td><td class="edr-small">' + esc(p.profile || '') + '</td></tr>';
    });
    if (!rows.length) t += '<tr><td colspan="10" class="edr-muted">No entries match.</td></tr>';
    return t + '</tbody></table></div>' + pager(tk, Math.min(limit, rows.length), rows.length);
  }

  TABS.response = function (ctx, x) {
    var iso = isolation(ctx.M, ctx.E, x.id);
    var prompt = x.family === 'linux' ? 'root@' + lc(x.id) + ':~#' : 'C:\\>';
    var h = '<div class="edr-card edr-rs"><div class="edr-rs-bar"><span class="edr-rs-t">' + icon('term') + 'Remote Shell &middot; ' + esc(x.id) + '</span><span class="edr-rs-s"><span class="edr-dot edr-dot-online"></span>Connected as SYSTEM, read-only</span><span class="edr-rs-r">';
    h += iso === 'normal' ? '<button type="button" class="edr-btn edr-btn-sm edr-btn-danger" data-act="isolate" data-host="' + esc(x.id) + '">Disconnect from network</button>' : '<button type="button" class="edr-btn edr-btn-sm" data-act="release" data-host="' + esc(x.id) + '">Reconnect to network</button>';
    h += '<button type="button" class="edr-btn edr-btn-sm" data-act="triage" data-host="' + esc(x.id) + '">Collect triage package</button></span></div>';
    h += '<div class="edr-term" id="edr-term" tabindex="0" aria-live="polite">' + esc(ctx.ui.lr[x.id] || ('Kestrel EDR Remote Shell. Connected to ' + x.id + ' (' + (x.ip || '') + ').\nType help for available commands.\n')) + '</div>';
    h += '<form class="edr-termin" id="edr-lrform"><span class="edr-prompt">' + esc(prompt) + '</span><input type="text" class="edr-in edr-mono" id="edr-lrcmd" autocomplete="off" spellcheck="false" aria-label="Remote Shell command"><button class="edr-btn edr-btn-primary edr-btn-sm" type="submit">Run</button></form>';
    h += '<p class="edr-muted edr-small edr-pad">Kill a process or quarantine a file from the Storyline tab. Every action needs confirmation and is recorded below and in Activity.</p></div>';
    var tri = ctx.st.actions.filter(function (a) { return a.host === x.id && a.type === 'triage' && a.ok !== false; });
    if (tri.length) {
      h += '<div class="edr-card"><h3 class="edr-ctitle">Triage packages</h3>';
      tri.forEach(function (a) { h += triageBlock(ctx, a); });
      h += '</div>';
    }
    h += '<div class="edr-card"><h3 class="edr-ctitle">Action log for ' + esc(x.id) + '</h3>' + actionTable(ctx, x.id) + '</div>';
    ctx.tabEl.innerHTML = h;
    var term = ctx.tabEl.querySelector('#edr-term'), form = ctx.tabEl.querySelector('#edr-lrform'), inp = ctx.tabEl.querySelector('#edr-lrcmd');
    term.scrollTop = term.scrollHeight;
    var hist = ctx.ui.lrHist = ctx.ui.lrHist || [], hi = hist.length;
    inp.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowUp' && hi > 0) { hi--; inp.value = hist[hi]; ev.preventDefault(); }
      if (ev.key === 'ArrowDown') { if (hi < hist.length - 1) { hi++; inp.value = hist[hi]; } else { hi = hist.length; inp.value = ''; } ev.preventDefault(); }
    });
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var cmd = inp.value.trim();
      if (!cmd) return;
      hist.push(cmd); hi = hist.length;
      inp.value = ''; inp.disabled = true;
      var cur = (ctx.ui.lr[x.id] || term.textContent) + prompt + ' ' + cmd + '\n';
      term.textContent = cur + '...';
      setTimeout(function () {
        var r = lrRun(ctx.M, ctx.E, x.id, cmd);
        ctx.ui.lr[x.id] = cur + (r.out ? r.out.replace(/\n?$/, '\n') : '') + '\n';
        if (ctx.ui.lr[x.id].length > 200000) ctx.ui.lr[x.id] = ctx.ui.lr[x.id].slice(-150000);
        term.textContent = ctx.ui.lr[x.id];
        term.scrollTop = term.scrollHeight;
        inp.disabled = false; inp.focus();
        if (!/^help$/i.test(cmd)) {
          recordAction(ctx, { type: 'lr', host: x.id, cmd: cmd.slice(0, 200), ok: r.ok, res: r.ok ? 'Command completed' : 'Command not run' }, true);
          T.log('edr', 'live response', ctx.sid + ' ' + x.id + ' > ' + cmd);
        }
      }, DELAY.lr);
    });
  };
  function triageBlock(ctx, a) {
    var pkg = triagePackage(ctx.M, ctx.E, a.host, a.at), id = 'tri-' + a.n, open = ctx.ui.open[id];
    var h = '<div class="edr-tri"><div><strong class="edr-mono">' + esc(pkg.name) + '</strong> <span class="edr-muted edr-small">' + pkg.files.length + ' files, ' + hsize(pkg.total) + ' &middot; collected ' + esc(ft(ctx, a.at)) + ' ' + zl(ctx) + '</span></div>';
    h += '<div class="edr-small">SHA-256 <span class="edr-mono">' + esc(pkg.sha256) + '</span></div><button type="button" class="linkbtn small" data-act="tritoggle" data-id="' + esc(id) + '">' + (open ? 'Hide file listing' : 'Show file listing') + '</button>';
    if (open) {
      h += '<div class="edr-scroll edr-trilist"><table class="edr-tbl"><thead><tr><th>Path in package</th><th>Size</th></tr></thead><tbody>';
      pkg.files.forEach(function (f) { h += '<tr><td class="edr-mono edr-small">' + esc(f.path) + '</td><td class="edr-nowrap">' + hsize(f.size) + '</td></tr>'; });
      h += '</tbody></table></div>';
    }
    return h + '</div>';
  }
  var ACT_LABEL = { isolate: 'Disconnect from network', release: 'Reconnect to network', kill: 'Kill', quarantine: 'Quarantine', triage: 'Collect triage package', lr: 'Remote Shell command' };
  function actionTable(ctx, hid) {
    var rows = ctx.st.actions.filter(function (a) { return !hid || a.host === hid; }).slice().reverse();
    if (!rows.length) return '<p class="edr-muted">No response actions yet.</p>';
    var t = '<div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Console time (' + zl(ctx) + ')</th>' + (hid ? '' : '<th>Endpoint</th>') + '<th>Activity</th><th>Target</th><th>Result</th><th>Analyst note</th></tr></thead><tbody>';
    rows.slice(0, 300).forEach(function (a) {
      var target = a.type === 'kill' ? (a.name || '') + ' (PID ' + a.pid + ')' : a.type === 'quarantine' ? a.path : a.type === 'lr' ? a.cmd : a.type === 'triage' ? a.pkg || '' : '';
      var msgs = relabel((ctx.E.msgs[a.n] || []).join(' '));
      t += '<tr><td class="edr-mono edr-nowrap">' + esc(ft(ctx, a.at)) + '</td>' + (hid ? '' : '<td>' + hostLink(ctx, a.host) + '</td>') + '<td class="edr-nowrap"><span class="edr-actdot edr-actdot-' + (a.ok === false ? 'fail' : 'ok') + '"></span>' + esc(ACT_LABEL[a.type] || a.type) + '</td><td class="edr-mono edr-wrap edr-small">' + esc(target) + '</td><td class="' + (a.ok === false ? 'edr-fail' : '') + '">' + esc(a.res || '') + (msgs ? '<div class="edr-small edr-rulemsg">' + esc(msgs) + '</div>' : '') + '</td><td class="edr-small">' + esc(a.reason || '') + '</td></tr>';
    });
    return t + '</tbody></table></div>';
  }

  VIEWS.actions = function (ctx) {
    var h = pageHead('Activity', 'Response actions and Remote Shell commands in this site, newest first', null, '<button type="button" class="edr-btn" data-act="reset">Reset this scenario</button>');
    h += '<div class="edr-card"><p class="edr-muted edr-small">Resetting clears actions, threat verdicts and statuses, and the console clock.</p>' + actionTable(ctx, null) + '</div>';
    ctx.body.innerHTML = h;
  };

  VIEWS.search = function (ctx) {
    var M = ctx.M, p = ctx.params, scope = p.scope || 'events', q = p.q || '', range = p.range || 'all';
    var h = pageHead('Event Search', 'Deep visibility across every endpoint in this site', [['Events', href(ctx, { view: 'search', scope: 'events', q: q, range: range }), scope !== 'persistence'], ['Persistence', href(ctx, { view: 'search', scope: 'persistence', q: q, range: range }), scope === 'persistence'], ['Saved queries'], ['Hunting library']]);
    h += '<div class="edr-card edr-qcard"><form class="edr-search" id="edr-sform">' + selectBox('name="scope"', [['events', 'Events'], ['persistence', 'Persistence entries']], scope, 'Search scope');
    h += '<div class="edr-qwrap">' + icon('search') + '<input type="text" class="edr-in edr-mono edr-q" name="q" value="' + esc(q) + '" placeholder="type:process AND image:powershell.exe AND NOT user:*svc_*" aria-label="Query"></div>';
    h += selectBox('name="range"', [['all', 'All time'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']], range, 'Time range');
    h += '<button class="edr-btn edr-btn-primary" type="submit">Search</button></form>';
    h += '<details class="edr-help"><summary>Query syntax</summary><div class="edr-small"><p><code>field:value</code> matches a field exactly (case does not matter). Paths also match on the file name, so <code>image:powershell.exe</code> finds the full path. Use <code>*</code> and <code>?</code> as wildcards: <code>cmd:*-enc*</code>, <code>raddr:198.51.100.*</code>. Combine terms with <code>AND</code>, <code>OR</code>, <code>NOT</code> and parentheses; terms side by side mean AND. A word without a field searches every field. Quote values with spaces: <code>path:"C:\\Program Files\\*"</code>. Numbers compare with <code>&gt;</code> and <code>&lt;</code>: <code>rport:&gt;1024</code>. <code>field:*</code> means the field exists.</p>';
    h += '<p><strong>Fields:</strong> host, type (process, file, registry, network, dns, logon, module, access, sensor), action, pid, ppid, image, parent, cmd, user, integrity, signer, sha256, md5, hash, path, key, value, data, proto, laddr, lport, raddr, rport, ip, port, domain, query, answer, logontype, src, targetimage, grantedaccess. Persistence scope: category, location, entry, image, launch, signer, sha256, profile.</p></div></details></div>';
    h += '<div class="edr-card" id="edr-sres"></div>';
    ctx.body.innerHTML = h;
    var form = ctx.body.querySelector('#edr-sform');
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var nq = form.q.value.trim();
      T.log('edr', 'search', ctx.sid + ' [' + form.scope.value + '] ' + nq);
      ctx.ui.pages['search'] = 0;
      ctx.ui._ranSearch = ctx.sid + '|' + form.scope.value + '|' + nq + '|' + form.range.value;
      var np = { view: 'search', scope: form.scope.value, q: nq, range: form.range.value };
      var target = href(ctx, np);
      if (location.hash === target) rerender(ctx); else location.hash = target;
    });
    var res = ctx.body.querySelector('#edr-sres');
    if (!q && p.q == null) { res.innerHTML = '<p class="edr-muted">Enter a query and select Search. Examples: <code>type:network AND NOT raddr:10.*</code>, <code>type:process AND parent:winword.exe</code>, Persistence scope with <code>category:WMI</code>.</p>'; return; }
    var node;
    try { node = parseQuery(q); } catch (e) { res.innerHTML = '<div class="edr-qerr">Query error: ' + esc(e.message) + '</div>'; return; }
    var since = range === '1h' ? ctx.E.clock - 3600000 : range === '24h' ? ctx.E.clock - 86400000 : range === '7d' ? ctx.E.clock - 604800000 : null;
    ctx.pageKey = 'search';
    ctx.redraw = function () {
      var rows, hostsHit = {};
      if (scope === 'persistence') {
        rows = M.persist.filter(function (x) { return (since == null || (x.t != null && x.t >= since)) && evalQuery(node, x); });
        rows.forEach(function (x) { hostsHit[x.host] = 1; });
        var s = ctx.ui.sort.search;
        if (s) rows = sortRows(rows, s.key, s.dir, function (x, k) { return x[k] == null ? '' : x[k]; });
        res.innerHTML = '<div class="edr-tbar edr-tbar-res"><span><strong>' + comma(rows.length) + '</strong> persistence entries on <strong>' + Object.keys(hostsHit).length + '</strong> endpoints</span></div>' + persTable(ctx, rows, 'search', true);
        return;
      }
      rows = allEvents(M, ctx.E).filter(function (r) { return (since == null || r.e.t >= since) && evalQuery(node, r.e); });
      rows.forEach(function (r) { hostsHit[r.e.host] = 1; });
      var s2 = ctx.ui.sort.search;
      rows = s2 ? sortRows(rows, s2.key, s2.dir, evSortGet) : rows.slice().reverse();
      res.innerHTML = '<div class="edr-tbar edr-tbar-res"><span><strong>' + comma(rows.length) + '</strong> events on <strong>' + Object.keys(hostsHit).length + '</strong> endpoints</span></div>' + eventTable(ctx, rows, 'search', { sortable: true });
    };
    ctx.redraw();
  };

  VIEWS.pivot = function (ctx) {
    var M = ctx.M, kind = ctx.params.kind, v = ctx.params.v || '';
    var key = kind + ':' + v;
    if (ctx.ui._pv !== key) { ctx.ui._pv = key; T.log('edr', 'pivot', ctx.sid + ' ' + kind + ' ' + v); }
    var hits = kind === 'hash' ? pivotHash(M, ctx.E, v) : kind === 'ip' ? pivotIp(M, ctx.E, v) : kind === 'domain' ? pivotDomain(M, ctx.E, v) : [];
    var hosts = {}, first = null, last = null;
    hits.forEach(function (x) { var o = hosts[x.host] = hosts[x.host] || { n: 0, first: null, last: null }; o.n++; if (x.t != null) { o.first = o.first == null ? x.t : Math.min(o.first, x.t); o.last = o.last == null ? x.t : Math.max(o.last, x.t); first = first == null ? x.t : Math.min(first, x.t); last = last == null ? x.t : Math.max(last, x.t); } });
    var hc = Object.keys(hosts).length;
    var label = kind === 'hash' ? 'File hash' : kind === 'ip' ? 'IP address' : 'Domain';
    var h = '<div class="edr-crumbs"><a href="' + esc(href(ctx, { view: 'search' })) + '">' + icon('back') + 'Event Search</a> <span>/</span> ' + esc(label) + ' pivot</div>';
    h += '<div class="edr-card"><div class="edr-eyebrow">' + esc(label) + ' pivot</div><h2 class="edr-mono edr-break">' + esc(v) + '</h2>';
    h += '<div class="edr-prev"><div><span class="edr-big">' + hc + '</span> of ' + M.hosts.length + ' endpoints</div><div><span class="edr-big">' + comma(hits.length) + '</span> sightings</div>' + (first != null ? '<div>First seen <strong class="edr-mono">' + esc(ft(ctx, first)) + '</strong><br>Last seen <strong class="edr-mono">' + esc(ft(ctx, last)) + '</strong> ' + zl(ctx) + '</div>' : '') + '</div>';
    if (kind === 'ip' && isIp(v)) h += '<p class="edr-small"><a href="' + esc(href(ctx, { view: 'search', q: 'ip:' + v })) + '">Search all events for this IP</a></p>';
    if (kind === 'hash') h += '<p class="edr-small"><a href="' + esc(href(ctx, { view: 'search', q: 'hash:' + v })) + '">Search events for this hash</a> &middot; <a href="' + esc(href(ctx, { view: 'search', scope: 'persistence', q: 'sha256:' + v })) + '">Search persistence entries</a></p>';
    h += '</div><div class="edr-card"><h3 class="edr-ctitle">Prevalence by endpoint</h3><div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Endpoint Name</th><th>Endpoint IP</th><th>Sightings</th><th>First (' + zl(ctx) + ')</th><th>Last</th></tr></thead><tbody>';
    Object.keys(hosts).sort().forEach(function (hid) { var o = hosts[hid]; h += '<tr><td>' + hostLink(ctx, hid) + '</td><td class="edr-mono">' + esc((M.hostById[hid] || {}).ip || '') + '</td><td>' + comma(o.n) + '</td><td class="edr-mono edr-nowrap">' + esc(ft(ctx, o.first)) + '</td><td class="edr-mono edr-nowrap">' + esc(ft(ctx, o.last)) + '</td></tr>'; });
    if (!hc) h += '<tr><td colspan="5" class="edr-muted">Not seen on any endpoint in this scenario.</td></tr>';
    h += '</tbody></table></div></div>';
    var limit = (ctx.ui.pages.pivot || 0) + 300;
    var sorted = hits.slice().sort(function (a, b) { return (b.t || 0) - (a.t || 0); });
    h += '<div class="edr-card"><h3 class="edr-ctitle">Every sighting</h3><div class="edr-scroll"><table class="edr-tbl"><thead><tr><th>Time (' + zl(ctx) + ')</th><th>Endpoint</th><th>Where</th><th>Name</th><th>Detail</th></tr></thead><tbody>';
    sorted.slice(0, limit).forEach(function (x) { h += '<tr><td class="edr-mono edr-nowrap">' + esc(ft(ctx, x.t)) + '</td><td class="edr-nowrap">' + hostLink(ctx, x.host) + '</td><td>' + esc(x.kind) + '</td><td class="edr-mono edr-wrap">' + (x.pid != null ? procLink(ctx, x.host, x.pid, x.name || '') : esc(x.name || '')) + '</td><td class="edr-mono edr-wrap edr-small">' + esc(x.detail || '') + '</td></tr>'; });
    h += '</tbody></table></div>' + pager('pivot', Math.min(limit, hits.length), hits.length) + '</div>';
    ctx.body.innerHTML = h;
    ctx.redraw = function () { VIEWS.pivot(ctx); };
  };

  function modal(ctx, o, onOk) {
    var wrap = document.createElement('div');
    wrap.className = 'edr-modal';
    var note = ctx.M.raw.confirmNote || ctx.M.raw.confirmnote;
    wrap.innerHTML = '<div class="edr-dialog" role="dialog" aria-modal="true" aria-labelledby="edr-dt"><div class="edr-dialog-h"><h3 id="edr-dt">' + esc(o.title) + '</h3></div><div class="edr-dialog-b"><div class="edr-dbody">' + o.body + '</div>' + (note && o.containment ? '<div class="edr-dnote">' + esc(relabel(note)) + '</div>' : '') + '<label class="edr-reason"><span class="edr-small">Reason or ticket number (recorded in Activity)</span><input type="text" class="edr-in" maxlength="140"></label></div><div class="edr-btnrow edr-dbtns"><button type="button" class="edr-btn" data-m="cancel">Cancel</button><button type="button" class="edr-btn ' + (o.danger ? 'edr-btn-danger' : 'edr-btn-primary') + '" data-m="ok">' + esc(o.ok || 'Confirm') + '</button></div></div>';
    ctx.root.appendChild(wrap);
    var inp = wrap.querySelector('input'), prev = document.activeElement;
    function close() { wrap.remove(); document.removeEventListener('keydown', key); if (prev && prev.focus) try { prev.focus(); } catch (e) {} }
    function key(ev) { if (ev.key === 'Escape') close(); }
    document.addEventListener('keydown', key);
    wrap.addEventListener('click', function (ev) {
      ev.stopPropagation();
      if (ev.target === wrap) { close(); return; }
      var b = ev.target.closest('[data-m]');
      if (!b) return;
      var reason = inp.value.trim();
      close();
      if (b.getAttribute('data-m') === 'ok') onOk(reason);
    });
    inp.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); wrap.querySelector('[data-m="ok"]').click(); } });
    setTimeout(function () { inp.focus(); }, 20);
  }
  function toast(ctx, html, kind) {
    var t = document.createElement('div');
    t.className = 'edr-toast' + (kind ? ' edr-toast-' + kind : '');
    t.setAttribute('role', 'status');
    t.innerHTML = html;
    document.body.appendChild(t);
    var life = kind === 'busy' ? 99999 : Math.max(kind === 'info' ? 2200 : 5200, String(html).length * 45);
    setTimeout(function () { t.classList.add('edr-toast-out'); }, life);
    setTimeout(function () { t.remove(); }, life + 600);
    return t;
  }
  function recordAction(ctx, a, quiet) {
    var st = ctx.st;
    a.n = (st.seq = (st.seq || 0) + 1);
    a.at = ctx.M.start + (Number(st.clock) || 0) * 1000;
    st.actions.push(a);
    if (st.actions.length > 300) st.actions.splice(0, st.actions.length - 300);
    if (a.ok !== false && COST[a.type]) st.clock = (Number(st.clock) || 0) + COST[a.type];
    T.saveState();
    if (!quiet) rerender(ctx);
    return a;
  }
  function runAction(ctx, spec, reason) {
    var busy = toast(ctx, '<span class="edr-spin" aria-hidden="true"></span> Sending ' + esc(spec.label) + ' to the agent on ' + esc(spec.host) + '...', 'busy');
    setTimeout(function () {
      busy.remove();
      var E = effects(ctx.M, ctx.st);
      var r = spec.exec(E);
      var a = ext({ type: spec.type, host: spec.host, reason: reason }, r.rec || {});
      a.ok = r.ok; a.res = r.res;
      recordAction(ctx, a, true);
      T.log('edr', spec.type, ctx.sid + ' ' + spec.host + (r.target ? ' ' + r.target : '') + ' -> ' + (r.ok ? 'ok' : 'refused') + (reason ? ' (' + reason + ')' : ''));
      var E2 = effects(ctx.M, ctx.st), msgs = relabel((E2.msgs[a.n] || []).join(' '));
      toast(ctx, esc(r.res) + (msgs ? '<div class="edr-small">' + esc(msgs) + '</div>' : ''), r.ok ? 'ok' : 'fail');
      rerender(ctx);
    }, DELAY[spec.type] || 1000);
  }

  var ACTS = {};
  ACTS.nyi = function (ctx, t) { var why = t && t.getAttribute && t.getAttribute('data-why'); toast(ctx, why || 'Not available in this training console.', 'info'); };
  ACTS.addnote = function (ctx, t) {
    var box = ctx.body.querySelector('.edr-notetext'), text = box ? box.value.trim() : '', id = t.getAttribute('data-id');
    if (!text) { toast(ctx, 'Type a note first.', 'fail'); return; }
    ctx.st.notes = ctx.st.notes || {};
    (ctx.st.notes[id] = ctx.st.notes[id] || []).push({ at: ctx.E.clock, text: text.slice(0, 2000) });
    T.saveState(); T.log('edr', 'add note', ctx.sid + ' ' + id);
    rerender(ctx);
  };
  ACTS.menu = function (ctx, t) {
    var dd = t.closest('.edr-dd');
    var open = !dd.classList.contains('open');
    dd.classList.toggle('open', open);
    t.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) { var first = dd.querySelector('.edr-mi:not([disabled])'); if (first) setTimeout(function () { try { first.focus(); } catch (e) {} }, 10); }
  };
  ACTS.pivotf = function (ctx, t) { ctx.ui.detF.status = t.getAttribute('data-v'); var sel = ctx.body.querySelector('[data-f="status"]'); if (sel) sel.value = ctx.ui.detF.status; ctx.redraw(); };
  ACTS.sort = function (ctx, t) {
    var tb = t.getAttribute('data-table'), k = t.getAttribute('data-key'), s = ctx.ui.sort[tb];
    ctx.ui.sort[tb] = s && s.key === k ? { key: k, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key: k, dir: k === 't' || k === 'n' || k === 'dets' || k === 'crit' || k === 'sev' ? 'desc' : 'asc' };
    if (ctx.redraw) ctx.redraw();
  };
  ACTS.more = function (ctx, t) { var k = t.getAttribute('data-table'); ctx.ui.pages[k] = (ctx.ui.pages[k] || 0) + 200; if (ctx.redraw) ctx.redraw(); else rerender(ctx); };
  ACTS.opendet = function (ctx, t, ev) { if (ev.target.closest('a')) { location.hash = ev.target.closest('a').getAttribute('href'); return; } go(ctx, { view: 'det', id: t.getAttribute('data-id') }); };
  ACTS.evtoggle = function (ctx, t, ev) {
    if (ev.target.closest('a')) { location.hash = ev.target.closest('a').getAttribute('href'); return; }
    var id = t.getAttribute('data-id');
    ctx.ui.open[id] = !ctx.ui.open[id];
    if (ctx.redraw) ctx.redraw(); else rerender(ctx);
  };
  ACTS.tritoggle = function (ctx, t) { var id = t.getAttribute('data-id'); ctx.ui.open[id] = !ctx.ui.open[id]; rerender(ctx); };
  ACTS.tog = function (ctx, t) { var u = t.getAttribute('data-uid'); ctx.ui.collapsed[u] = !ctx.ui.collapsed[u]; ctx.redraw(); };
  ACTS.grouptog = function (ctx, t) { var k = t.getAttribute('data-key'); ctx.ui.groups[k] = !ctx.ui.groups[k]; ctx.redraw(); };
  ACTS.treeall = function (ctx, t) {
    var x = ctx.hostRec, open = t.getAttribute('data-v') === 'open';
    hostProcs(ctx.M, ctx.E, x.id).forEach(function (p) { if (open) delete ctx.ui.collapsed[p.uid]; else ctx.ui.collapsed[p.uid] = true; });
    ctx.redraw();
  };
  ACTS.selproc = function (ctx, t) { ctx.ui.sel[ctx.hostRec.id] = t.getAttribute('data-uid'); ctx.redraw(); };
  ACTS.guidetoggle = function (ctx) { ctx.ui.guideOpen = ctx.ui.guideOpen === false; rerender(ctx); };
  ACTS.guide = function (ctx, t) {
    var i = t.getAttribute('data-i');
    ctx.st.guide[i] = !ctx.st.guide[i];
    T.saveState();
    if (ctx.st.guide[i]) T.log('edr', 'guide step', ctx.sid + ' step ' + (Number(i) + 1));
    rerender(ctx);
  };
  ACTS.reset = function (ctx) {
    modal(ctx, { title: 'Reset this scenario?', body: '<p>This clears every response action, Remote Shell command, threat verdict and status, and the console clock for <strong>' + esc(ctx.M.title) + '</strong>. The scenario data itself does not change.</p>', ok: 'Reset scenario', danger: true }, function (reason) {
      ctx.st.actions = []; ctx.st.clock = 0; ctx.st.det = {}; ctx.st.verdict = {}; ctx.st.notes = {}; ctx.st.guide = {}; ctx.st.seq = 0;
      ctx.ui.lr = {};
      T.saveState(); T.log('edr', 'reset scenario', ctx.sid + (reason ? ' (' + reason + ')' : ''));
      rerender(ctx);
    });
  };
  ACTS.isolate = function (ctx, t) {
    var hid = t.getAttribute('data-host'), x = ctx.M.hostById[hid];
    var warn = x.criticality === 'critical' || /server|domain controller/i.test(x.type || '') ? '<p class="edr-warnline">' + esc(hid) + ' is a ' + esc(x.criticality) + '-criticality ' + esc(x.type || 'host') + '. Disconnecting it cuts off every service it provides to other hosts.</p>' : '';
    modal(ctx, { title: 'Disconnect ' + hid + ' from the network?', body: '<p>Network quarantine blocks all inbound and outbound traffic on ' + esc(hid) + ' (' + esc(x.ip || '') + ') except the agent\'s channel to the console. Remote Shell keeps working. Users on the endpoint lose network access.</p>' + warn, ok: 'Disconnect', danger: true, containment: true }, function (reason) {
      runAction(ctx, { type: 'isolate', host: hid, label: 'network quarantine', exec: function (E) {
        if (isolation(ctx.M, E, hid) !== 'normal') return { ok: false, res: hid + ' is already disconnected or disconnecting.' };
        if (x.sensor === 'offline') return { ok: true, res: 'Network quarantine queued. The agent on ' + hid + ' is offline (last seen ' + fmtTime(x.lastseen, 'utc') + ' UTC); it disconnects when it next checks in.' };
        return { ok: true, res: hid + ' disconnected from the network. Only the agent management channel remains open.' };
      } }, reason);
    });
  };
  ACTS.release = function (ctx, t) {
    var hid = t.getAttribute('data-host');
    modal(ctx, { title: 'Reconnect ' + hid + ' to the network?', body: '<p>Normal network access returns to ' + esc(hid) + '. Make sure the threat on this endpoint is removed before you reconnect it.</p>', ok: 'Reconnect', containment: true }, function (reason) {
      runAction(ctx, { type: 'release', host: hid, label: 'reconnect to network', exec: function (E) {
        if (isolation(ctx.M, E, hid) === 'normal') return { ok: false, res: hid + ' is not disconnected.' };
        return { ok: true, res: hid + ' reconnected to the network.' };
      } }, reason);
    });
  };
  ACTS.kill = function (ctx, t) {
    var hid = t.getAttribute('data-host'), uid = t.getAttribute('data-uid');
    var p = hostProcs(ctx.M, ctx.E, hid).filter(function (x) { return x.uid === uid; })[0];
    if (!p) return;
    modal(ctx, { title: 'Kill ' + p.name + ' (PID ' + p.pid + ')?', body: '<p>The agent terminates this process on ' + esc(hid) + '. Child processes keep running. Killing a process does not remove whatever started it.</p><code class="edr-cmd">' + esc(p.cmd || p.image || '') + '</code>', ok: 'Kill', danger: true, containment: true }, function (reason) {
      runAction(ctx, { type: 'kill', host: hid, label: 'kill', exec: function (E) {
        var rec = { uid: uid, pid: p.pid, name: p.name, path: p.image };
        if (ctx.M.hostById[hid].sensor === 'offline') return { ok: false, rec: rec, target: p.name + ' ' + p.pid, res: 'Failed: the agent on ' + hid + ' is offline.' };
        if (PROTECTED.test(p.name) || p.pid <= 4) return { ok: false, rec: rec, target: p.name + ' ' + p.pid, res: 'Refused: ' + p.name + ' is a protected system process. Terminating it would crash or destabilize the host.' };
        if (procEnd(E, p) <= E.clock) return { ok: false, rec: rec, target: p.name + ' ' + p.pid, res: 'Failed: process ' + p.pid + ' is no longer running.' };
        return { ok: true, rec: rec, target: p.name + ' ' + p.pid, res: 'Process ' + p.name + ' (PID ' + p.pid + ') killed on ' + hid + '.' };
      } }, reason);
    });
  };
  ACTS.quarantine = function (ctx, t) {
    var hid = t.getAttribute('data-host'), path = t.getAttribute('data-path'), sha = t.getAttribute('data-sha');
    modal(ctx, { title: 'Quarantine this file?', body: '<p>The agent moves the file into an encrypted quarantine store on ' + esc(hid) + ' and blocks it from running. Running processes that use it are terminated.</p><code class="edr-cmd">' + esc(path) + '</code>', ok: 'Quarantine', danger: true, containment: true }, function (reason) {
      runAction(ctx, { type: 'quarantine', host: hid, label: 'quarantine', exec: function (E) {
        var rec = { path: path, sha256: sha };
        var x = ctx.M.hostById[hid];
        if (x.sensor === 'offline') return { ok: false, rec: rec, target: path, res: 'Failed: the agent on ' + hid + ' is offline.' };
        var np = normPath(path);
        if (/^c:\\windows\\(system32|syswow64|winsxs|explorer\.exe)/.test(np) || /^\\(usr\\)?(s?bin|lib|lib64)\\/.test(np) || /^c:\\windows\\[^\\]+\.exe$/.test(np)) return { ok: false, rec: rec, target: path, res: 'Refused: ' + base(path) + ' is a protected operating system file. Remove the persistence or process that abuses it instead.' };
        var F = knownFiles(ctx.M, E, hid), f = F[np];
        if (!f || f.deleted) return { ok: false, rec: rec, target: path, res: 'Failed: ' + path + ' was not found on the host.' };
        var running = hostProcs(ctx.M, E, hid).filter(function (p) { return normPath(p.image) === np && procEnd(E, p) > E.clock; }).length;
        return { ok: true, rec: rec, target: path, res: base(path) + ' quarantined on ' + hid + '.' + (running ? ' ' + running + ' running process' + (running > 1 ? 'es' : '') + ' using it ' + (running > 1 ? 'were' : 'was') + ' terminated.' : '') };
      } }, reason);
    });
  };
  ACTS.triage = function (ctx, t) {
    var hid = t.getAttribute('data-host'), x = ctx.M.hostById[hid];
    modal(ctx, { title: 'Collect a triage package from ' + hid + '?', body: '<p>The agent gathers event logs, registry hives, ' + (x.family === 'linux' ? 'auth logs, cron and systemd units, shell histories' : 'the $MFT, prefetch, Amcache, scheduled tasks, the WMI repository') + ' and live process and network state into one zip file. Collection is read-only and takes several minutes of console time.</p>', ok: 'Collect package' }, function (reason) {
      runAction(ctx, { type: 'triage', host: hid, label: 'triage collection', exec: function (E) {
        if (x.sensor === 'offline') return { ok: false, res: 'Failed: the agent on ' + hid + ' is offline.' };
        var pkg = triagePackage(ctx.M, E, hid, E.clock);
        return { ok: true, rec: { pkg: pkg.name }, target: pkg.name, res: 'Triage package ' + pkg.name + ' collected: ' + pkg.files.length + ' files, ' + hsize(pkg.total) + '. See the Remote Shell tab for the listing.' };
      } }, reason);
    });
  };

  T.register({
    id: 'edr',
    name: 'Kestrel EDR',
    category: 'Endpoint',
    description: 'Endpoint detection and response console laid out like a Singularity-style EDR: Incidents > Threats with threat details and Storyline, Sentinels endpoint list, Event Search, hash and IP pivots, and response actions (kill, quarantine, network quarantine, Remote Shell).',
    render: render
  });
})();
