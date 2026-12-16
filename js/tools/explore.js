(function () {
  var T = window.SOC_TOOLS;
  var E = window.KST_EXPLORE = {};
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  E.esc = esc;

  E.SEV = [
    { k: 'critical', name: 'Critical', risk: 99, color: '#E7664C' },
    { k: 'high', name: 'High', risk: 73, color: '#DA8B45' },
    { k: 'medium', name: 'Medium', risk: 47, color: '#D6BF57' },
    { k: 'low', name: 'Low', risk: 21, color: '#54B399' }
  ];
  E.sevInfo = function (k) { for (var i = 0; i < E.SEV.length; i++) if (E.SEV[i].k === k) return E.SEV[i]; return E.SEV[3]; };
  E.PALETTE = ['#54B399', '#6092C0', '#D36086', '#9170B8', '#CA8EAE', '#D6BF57', '#B9A888', '#DA8B45', '#AA6556', '#E7664C'];
  E.RULE_TYPES = { query: 'Custom query', threshold: 'Threshold', eql: 'Event Correlation', esql: 'ES|QL', threat_match: 'Indicator Match', new_terms: 'New Terms', machine_learning: 'Machine Learning' };
  E.LANG = { kuery: 'KQL', lucene: 'Lucene', eql: 'EQL', esql: 'ES|QL' };

  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function p2(n) { return (n < 10 ? '0' : '') + n; }
  function p3(n) { return n < 10 ? '00' + n : n < 100 ? '0' + n : '' + n; }
  E.fmt = function (ms) {
    var d = new Date(ms);
    if (ms == null || isNaN(d.getTime())) return '';
    return MON[d.getUTCMonth()] + ' ' + d.getUTCDate() + ', ' + d.getUTCFullYear() + ' @ ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ':' + p2(d.getUTCSeconds()) + '.' + p3(d.getUTCMilliseconds());
  };
  E.iso = function (ms) { return new Date(ms).toISOString(); };
  E.fmtShort = function (ms, span) {
    var d = new Date(ms);
    var hm = p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes());
    if (span <= 2 * 3600000) return hm + ':' + p2(d.getUTCSeconds());
    if (span <= 2 * 86400000) return hm;
    return MON[d.getUTCMonth()] + ' ' + p2(d.getUTCDate()) + (span <= 8 * 86400000 ? ' ' + hm : '');
  };
  E.parseDate = function (s) {
    if (typeof s === 'number') return s;
    s = String(s == null ? '' : s).trim();
    if (!s) return NaN;
    if (/^\d{10,13}$/.test(s)) return Number(s.length === 10 ? s + '000' : s);
    var m = /^([A-Za-z]{3})[a-z]*\.? (\d{1,2}),? (\d{4})(?:\s*@?\s*(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?)?$/.exec(s);
    if (m) {
      var mi = -1;
      MON.forEach(function (x, i) { if (x.toLowerCase() === m[1].toLowerCase()) mi = i; });
      if (mi < 0) return NaN;
      return Date.UTC(+m[3], mi, +m[2], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0), +((m[7] || '0') + '00').slice(0, 3));
    }
    m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3})\d*)?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i.exec(s);
    if (m) {
      var t = Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0), +((m[7] || '0') + '00').slice(0, 3));
      if (m[8] && m[8].toUpperCase() !== 'Z') {
        var z = m[8].replace(':', ''), off = (+z.slice(1, 3)) * 60 + (+z.slice(3, 5));
        t -= (z.charAt(0) === '-' ? -1 : 1) * off * 60000;
      }
      return t;
    }
    return NaN;
  };

  var UNIT = { s: 1000, m: 60000, h: 3600000, d: 86400000, w: 604800000, M: 2592000000, y: 31536000000 };
  var UNIT_NAME = { s: 'second', m: 'minute', h: 'hour', d: 'day', w: 'week', M: 'month', y: 'year' };
  E.UNIT_NAME = UNIT_NAME;
  E.resolveTime = function (spec, now, roundUp) {
    spec = String(spec || '').trim();
    var m = /^now(?:([+-])(\d+)([smhdwMy]))?(?:\/([smhdwMy]))?$/.exec(spec);
    if (m) {
      var t = now;
      if (m[1]) t += (m[1] === '-' ? -1 : 1) * Number(m[2]) * UNIT[m[3]];
      if (m[4]) {
        var d = new Date(t);
        if (m[4] === 'd') t = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
        else if (m[4] === 'w') { var dd = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()); t = dd - ((d.getUTCDay() + 6) % 7) * 86400000; }
        else if (m[4] === 'h') t = Math.floor(t / 3600000) * 3600000;
        if (roundUp) t += (m[4] === 'w' ? 7 : m[4] === 'd' ? 1 : 0) * 86400000 + (m[4] === 'h' ? 3600000 : 0) - 1;
      }
      return t;
    }
    return E.parseDate(spec);
  };
  E.QUICK = [['now/d', 'now/d', 'Today'], ['now/w', 'now/w', 'This week'], ['now-15m', 'now', 'Last 15 minutes'], ['now-30m', 'now', 'Last 30 minutes'], ['now-1h', 'now', 'Last 1 hour'], ['now-24h', 'now', 'Last 24 hours'], ['now-7d', 'now', 'Last 7 days'], ['now-30d', 'now', 'Last 30 days'], ['now-90d', 'now', 'Last 90 days'], ['now-1y', 'now', 'Last 1 year']];
  E.rangeLabel = function (from, to) {
    for (var i = 0; i < E.QUICK.length; i++) if (E.QUICK[i][0] === from && E.QUICK[i][1] === to) return E.QUICK[i][2];
    var m = /^now-(\d+)([smhdwMy])$/.exec(from);
    if (m && to === 'now') return 'Last ' + m[1] + ' ' + UNIT_NAME[m[2]] + (m[1] === '1' ? '' : 's');
    return null;
  };
  E.timeText = function (spec, now) {
    if (spec === 'now') return 'now';
    var m = /^now-(\d+)([smhdwMy])$/.exec(spec);
    if (m) return '~ ' + m[1] + ' ' + UNIT_NAME[m[2]] + (m[1] === '1' ? '' : 's') + ' ago';
    var t = E.resolveTime(spec, now);
    return isNaN(t) ? spec : E.fmt(t);
  };

  function fnv(s) {
    var h = 2166136261;
    s = String(s);
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }
  E.fnv = fnv;
  E.hex = function (s, n) {
    var out = '', i = 0;
    while (out.length < n) { out += ('00000000' + fnv(s + '#' + i).toString(16)).slice(-8); i++; }
    return out.slice(0, n);
  };
  E.docId = function (s) {
    var a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', out = '', h = fnv(s);
    for (var i = 0; i < 20; i++) { h = fnv(h + '|' + s + '|' + i); out += a.charAt(h % 64); }
    return out;
  };
  function reEsc(s) { return String(s).replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }
  E.nf = function (n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); };

  E.NUMERIC = { long: 1, integer: 1, short: 1, byte: 1, double: 1, float: 1, half_float: 1, scaled_float: 1, unsigned_long: 1 };
  E.STRINGY = { keyword: 1, text: 1, wildcard: 1, constant_keyword: 1, match_only_text: 1 };

  E.ip2n = function (s) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());
    if (!m) return NaN;
    var p = [m[1], m[2], m[3], m[4]].map(Number);
    if (p.some(function (x) { return x > 255; })) return NaN;
    return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
  };
  E.cidr = function (ip, c) {
    var m = /^([\d.]+)\/(\d{1,2})$/.exec(String(c).trim());
    var a = E.ip2n(ip);
    if (!m) return a === E.ip2n(c);
    var b = E.ip2n(m[1]), bits = +m[2];
    if (isNaN(a) || isNaN(b) || bits > 32) return false;
    var size = Math.pow(2, 32 - bits);
    return Math.floor(a / size) === Math.floor(b / size);
  };

  E.decode = function (ix) {
    var cols = ix.cols, dict = ix.dict || {}, out = [];
    (ix.rows || []).forEach(function (r) {
      var f = {};
      for (var c = 0; c < cols.length; c++) {
        var v = r[c];
        if (v == null || v === '') continue;
        if (dict[c]) { if (v === 0) continue; v = dict[c][v - 1]; }
        if (v == null || v === '') continue;
        f[cols[c]] = v;
      }
      out.push(f);
    });
    (ix.docs || []).forEach(function (d) { out.push(E.flatten(d)); });
    return out;
  };
  E.flatten = function (obj) {
    var out = {};
    (function walk(o, pre) {
      Object.keys(o).forEach(function (k) {
        var v = o[k], p = pre ? pre + '.' + k : k;
        if (v && typeof v === 'object' && !Array.isArray(v)) walk(v, p);
        else if (v != null && v !== '') out[p] = v;
      });
    })(obj, '');
    return out;
  };
  E.nest = function (flat) {
    var out = {};
    Object.keys(flat).sort().forEach(function (k) {
      if (k.charAt(0) === '_') return;
      var parts = k.split('.'), o = out;
      for (var i = 0; i < parts.length - 1; i++) {
        if (o[parts[i]] == null || typeof o[parts[i]] !== 'object' || Array.isArray(o[parts[i]])) {
          if (o[parts[i]] != null) { o[parts.slice(i).join('.')] = flat[k]; return; }
          o[parts[i]] = {};
        }
        o = o[parts[i]];
      }
      o[parts[parts.length - 1]] = flat[k];
    });
    return out;
  };

  E.alertReason = function (f, rule) {
    var cat = f['event.category'] || (f['process.name'] ? 'process' : f['event.code'] === '4625' || f['event.code'] === '4624' ? 'authentication' : f['source.bytes'] ? 'network' : '');
    var parts = [];
    if (f['process.name']) parts.push('process ' + f['process.name']);
    if (f['process.parent.name']) parts.push('parent process ' + f['process.parent.name']);
    if (f['service.name']) parts.push('service ' + f['service.name']);
    if (f['winlog.event_data.TaskName']) parts.push('task ' + f['winlog.event_data.TaskName']);
    if (f['source.ip']) parts.push('source ' + f['source.ip']);
    if (f['destination.ip']) parts.push('destination ' + f['destination.ip'] + (f['destination.port'] ? ':' + f['destination.port'] : ''));
    if (f['user.target.name']) parts.push('target user ' + f['user.target.name']);
    var who = f['user.name'] ? ' by ' + f['user.name'] : '';
    var where = f['host.name'] ? ' on ' + f['host.name'] : '';
    return (cat ? cat + ' event' : 'event') + (parts.length ? ' with ' + parts.join(', ') + ',' : '') + who + where + ' created ' + (f['kibana.alert.severity'] || (rule && rule.severity) || 'low') + ' alert ' + (f['kibana.alert.rule.name'] || (rule && rule.name) || '') + '.';
  };

  E.load = function (scn) {
    if (scn._E) return scn._E;
    var all = [], byIndex = {}, rulesByName = {};
    (scn.rules || []).forEach(function (r) {
      r.uuid = r.uuid || [E.hex('rule' + r.id, 8), E.hex('r1' + r.id, 4), '4' + E.hex('r2' + r.id, 3), '8' + E.hex('r3' + r.id, 3), E.hex('r4' + r.id, 12)].join('-');
      r.risk_score = r.risk_score != null ? r.risk_score : E.sevInfo(r.severity).risk;
      rulesByName[r.name] = r;
    });
    (scn.indices || []).forEach(function (ix) {
      var types = ix.types || {}, list = E.decode(ix), I = { name: ix.name, kind: ix.kind || 'data_stream', types: types, docs: [], timeField: ix.timeField === undefined ? '@timestamp' : ix.timeField, alerts: !!ix.alerts };
      list.forEach(function (f, k) {
        if (I.alerts) {
          var r = rulesByName[f['kibana.alert.rule.name']];
          if (r) {
            if (!f['kibana.alert.severity']) f['kibana.alert.severity'] = r.severity;
            f['kibana.alert.risk_score'] = r.risk_score;
            f['kibana.alert.rule.uuid'] = r.uuid;
            f['kibana.alert.rule.rule_id'] = r.rule_id || r.uuid;
            f['kibana.alert.rule.type'] = r.type;
            f['kibana.alert.rule.category'] = E.RULE_TYPES[r.type] + ' Rule';
          }
          if (!f['kibana.alert.original_time'] && f['@timestamp']) f['kibana.alert.original_time'] = f['@timestamp'];
          if (!f['kibana.alert.reason']) f['kibana.alert.reason'] = E.alertReason(f, r);
          f['kibana.alert.uuid'] = f['kibana.alert.uuid'] || E.hex('alert|' + ix.name + '|' + (f.alert_id || k + '|' + f['@timestamp']), 64);
          f['kibana.alert.workflow_status'] = f['kibana.alert.workflow_status'] || 'open';
          f['kibana.alert.status'] = f['kibana.alert.status'] || 'active';
          f['event.kind'] = f['event.kind'] || 'signal';
        }
        var t = I.timeField ? E.parseDate(f[I.timeField]) : NaN;
        var dt = new Date(isNaN(t) ? 0 : t);
        var backing = I.kind === 'data_stream' ? '.ds-' + ix.name + '-' + dt.getUTCFullYear() + '.' + p2(dt.getUTCMonth() + 1) + '.' + p2(dt.getUTCDate()) + '-000001' : I.alerts ? '.internal' + ix.name + '-000001' : ix.name;
        var d = { f: f, t: t, ix: I, i: all.length, k: k, _index: backing, _id: I.alerts ? f['kibana.alert.uuid'] : E.docId(ix.name + '|' + k) };
        I.docs.push(d);
        all.push(d);
      });
      Object.keys(types).forEach(function (fk) { I.types[fk] = types[fk]; });
      I.docs.forEach(function (d) { Object.keys(d.f).forEach(function (fk) { if (!I.types[fk]) I.types[fk] = typeof d.f[fk] === 'number' ? (Math.floor(d.f[fk]) === d.f[fk] ? 'long' : 'double') : typeof d.f[fk] === 'boolean' ? 'boolean' : 'keyword'; }); });
      if (I.timeField) I.types[I.timeField] = 'date';
      Object.keys(I.types).forEach(function (fk) {
        var ty = I.types[fk];
        if (ty === 'date') I.docs.forEach(function (d) { if (d.f[fk] != null && typeof d.f[fk] !== 'number') { var x = E.parseDate(d.f[fk]); if (!isNaN(x)) d.f[fk] = new Date(x).toISOString(); } });
        if (E.NUMERIC[ty]) I.docs.forEach(function (d) { var v = d.f[fk]; if (v != null && typeof v !== 'number' && v !== '' && isFinite(Number(v))) d.f[fk] = Number(v); });
      });
      byIndex[ix.name] = I;
    });
    var dvs = (scn.dataViews || []).map(function (dv) {
      var ixs = Object.keys(byIndex).filter(function (n) { return E.matchPattern(dv.title, n); }).map(function (n) { return byIndex[n]; });
      var types = {}, docs = [];
      ixs.forEach(function (I) { Object.keys(I.types).forEach(function (k) { if (!types[k]) types[k] = I.types[k]; }); docs = docs.concat(I.docs); });
      var tf = dv.timeField === undefined ? '@timestamp' : dv.timeField;
      docs.sort(function (a, b) { return (b.t - a.t) || (a.i - b.i); });
      return { id: dv.id || dv.title, title: dv.title, name: dv.name || dv.title, timeField: tf, indices: ixs, types: types, docs: docs, managed: !!dv.managed };
    });
    scn._E = { all: all, indices: byIndex, dataViews: dvs, rulesByName: rulesByName };
    return scn._E;
  };

  E.matchPattern = function (pattern, name) {
    return String(pattern).split(',').some(function (p) {
      p = p.trim();
      if (!p) return false;
      if (name.charAt(0) === '.' && p.charAt(0) !== '.') return false;
      var re = new RegExp('^' + p.split('*').map(reEsc).join('.*') + '$');
      return re.test(name);
    });
  };

  E.fieldType = function (schema, f) { return (schema && schema.types && schema.types[f]) || null; };
  function leafList(v) {
    if (v == null || v === '') return [];
    return Array.isArray(v) ? v.filter(function (x) { return x != null && x !== ''; }) : [v];
  }
  E.leaves = function (d, f) {
    if (f.indexOf('*') < 0) return leafList(d.f[f]);
    var re = new RegExp('^' + f.split('*').map(reEsc).join('.*') + '$'), out = [];
    Object.keys(d.f).forEach(function (k) { if (re.test(k)) out = out.concat(leafList(d.f[k])); });
    return out;
  };

  var WILD = '\u0001';
  function KqlError(msg, pos) { var e = new Error(msg); e.pos = pos; e.kql = true; return e; }
  E.tokenize = function (q) {
    var toks = [], i = 0, n = q.length, c;
    while (i < n) {
      c = q.charAt(i);
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')') { toks.push({ t: c, p: i }); i++; continue; }
      if (c === '{' || c === '}') throw KqlError('Nested field queries with { } are not part of this lab. Write the full field name instead, for example user.name: dlang.', i);
      if (c === ':') { toks.push({ t: ':', p: i }); i++; continue; }
      if (c === '<' || c === '>') {
        var op = c + (q.charAt(i + 1) === '=' ? '=' : '');
        toks.push({ t: 'op', v: op, p: i }); i += op.length; continue;
      }
      if (c === '"') {
        var s = '', st = i;
        i++;
        while (i < n && q.charAt(i) !== '"') {
          if (q.charAt(i) === '\\' && (q.charAt(i + 1) === '"' || q.charAt(i + 1) === '\\')) { s += q.charAt(i + 1); i += 2; continue; }
          s += q.charAt(i); i++;
        }
        if (i >= n) throw KqlError('Expected """ but end of input found. A quoted value is missing its closing double quote.', st);
        i++;
        toks.push({ t: 'str', v: s, raw: q.slice(st, i), p: st });
        continue;
      }
      var v = '', raw = '', start = i;
      while (i < n) {
        c = q.charAt(i);
        if (/\s/.test(c) || '():<>"{}'.indexOf(c) >= 0) break;
        if (c === '\\') {
          var nx = q.charAt(i + 1);
          if (!nx) throw KqlError('Expected "(", "*", "\\\\" or a value but end of input found. A value cannot end with a single backslash.', i);
          if ('\\():<>"*{} '.indexOf(nx) < 0) {
            if (nx === 't' || nx === 'r' || nx === 'n') { v += nx === 't' ? '\t' : nx === 'r' ? '\r' : '\n'; raw += c + nx; i += 2; continue; }
            throw KqlError('Expected "(", "{", value, whitespace but "\\" found. A backslash in an unquoted value must be written twice (\\\\), or put the value in double quotes: process.executable: "C:\\\\Windows\\\\System32\\\\cmd.exe".', i);
          }
          v += nx; raw += c + nx; i += 2; continue;
        }
        v += c === '*' ? WILD : c;
        raw += c; i++;
      }
      var low = raw.toLowerCase();
      if (low === 'and' || low === 'or' || low === 'not') toks.push({ t: low, p: start });
      else toks.push({ t: 'word', v: v, raw: raw, p: start });
    }
    return toks;
  };

  E.parse = function (q) {
    q = String(q == null ? '' : q);
    var toks = E.tokenize(q), i = 0, len = q.length;
    if (!toks.length) return null;
    function peek(o) { return toks[i + (o || 0)]; }
    function at() { return peek() ? peek().p : len; }
    function startsTerm(tk) { return tk && (tk.t === 'word' || tk.t === 'str' || tk.t === '(' || tk.t === 'not'); }
    function what(tk) { return !tk ? 'end of input' : tk.t === 'word' || tk.t === 'str' ? '"' + tk.raw + '"' : tk.t === 'op' ? '"' + tk.v + '"' : '"' + tk.t + '"'; }
    function pOr() {
      var parts = [pAnd()];
      while (peek() && (peek().t === 'or' || startsTerm(peek()))) {
        if (peek().t === 'or') { i++; if (!startsTerm(peek())) throw KqlError('Expected "(", NOT, field name, value but ' + what(peek()) + ' found.', at()); }
        parts.push(pAnd());
      }
      return parts.length === 1 ? parts[0] : { op: 'or', a: parts };
    }
    function pAnd() {
      var parts = [pNot()];
      while (peek() && peek().t === 'and') {
        i++;
        if (!startsTerm(peek())) throw KqlError('Expected "(", NOT, field name, value but ' + what(peek()) + ' found.', at());
        parts.push(pNot());
      }
      return parts.length === 1 ? parts[0] : { op: 'and', a: parts };
    }
    function pNot() {
      if (peek() && peek().t === 'not') {
        i++;
        if (!startsTerm(peek())) throw KqlError('Expected "(", field name, value but ' + what(peek()) + ' found.', at());
        return { op: 'not', a: pNot() };
      }
      return pPrim();
    }
    function value(field, tk) {
      if (tk.t === 'word' && tk.v === WILD) return { op: 'exists', f: field };
      return { op: 'eq', f: field, v: tk.v, quoted: tk.t === 'str' };
    }
    function vOr(field) {
      var parts = [vAnd(field)];
      while (peek() && (peek().t === 'or' || peek().t === 'word' || peek().t === 'str' || peek().t === '(' || peek().t === 'not')) {
        if (peek().t === 'or') i++;
        parts.push(vAnd(field));
      }
      return parts.length === 1 ? parts[0] : { op: 'or', a: parts };
    }
    function vAnd(field) {
      var parts = [vNot(field)];
      while (peek() && peek().t === 'and') { i++; parts.push(vNot(field)); }
      return parts.length === 1 ? parts[0] : { op: 'and', a: parts };
    }
    function vNot(field) {
      var tk = peek();
      if (!tk) throw KqlError('Expected ")" but end of input found. The value list for ' + field + ' is missing a closing parenthesis.', len);
      if (tk.t === 'not') { i++; return { op: 'not', a: vNot(field) }; }
      if (tk.t === '(') { i++; var e = vOr(field); if (!peek() || peek().t !== ')') throw KqlError('Expected ")" but ' + what(peek()) + ' found.', at()); i++; return e; }
      if (tk.t === 'word' || tk.t === 'str') { i++; return value(field, tk); }
      throw KqlError('Expected value but ' + what(tk) + ' found.', at());
    }
    function pPrim() {
      var tk = peek();
      if (!tk) throw KqlError('Expected "(", NOT, field name, value but end of input found.', len);
      if (tk.t === '(') {
        i++;
        var e = pOr();
        if (!peek() || peek().t !== ')') throw KqlError('Expected AND, OR, ")" but ' + what(peek()) + ' found.', at());
        i++;
        return e;
      }
      if (tk.t === 'word' || tk.t === 'str') {
        var nx = peek(1);
        if (nx && nx.t === ':') {
          i += 2;
          var field = tk.t === 'str' ? tk.v : tk.raw, vt = peek(), node;
          if (!vt) throw KqlError('Expected "(", "{", value, whitespace but end of input found.', len);
          if (vt.t === '(') { i++; node = vOr(field); if (!peek() || peek().t !== ')') throw KqlError('Expected AND, OR, ")" but ' + what(peek()) + ' found.', at()); i++; }
          else if (vt.t === 'word' || vt.t === 'str') { i++; node = value(field, vt); }
          else throw KqlError('Expected "(", "{", value, whitespace but ' + what(vt) + ' found.', vt.p);
          if (peek() && peek().t === ':') throw KqlError('Expected AND, OR, end of input, whitespace but ":" found. A value that contains a colon must be in double quotes or escaped, for example process.executable: "C:\\\\Windows\\\\System32\\\\cmd.exe".', peek().p);
          return node;
        }
        if (nx && nx.t === 'op') {
          i += 2;
          var vv = peek();
          if (!vv || (vv.t !== 'word' && vv.t !== 'str')) throw KqlError('Expected literal value but ' + what(vv) + ' found.', at());
          i++;
          return { op: 'cmp', f: tk.t === 'str' ? tk.v : tk.raw, cmp: nx.v, v: vv.v.split(WILD).join('*') };
        }
        i++;
        if (tk.t === 'word' && tk.v === WILD) return { op: 'all' };
        return { op: 'free', v: tk.v, quoted: tk.t === 'str' };
      }
      if (tk.t === ')') throw KqlError('Expected "(", NOT, field name, value but ")" found.', tk.p);
      if (tk.t === ':') throw KqlError('Expected "(", NOT, field name, value but ":" found.', tk.p);
      if (tk.t === 'op') throw KqlError('Expected "(", NOT, field name, value but "' + tk.v + '" found.', tk.p);
      throw KqlError('Expected "(", NOT, field name, value but ' + what(tk) + ' found.', tk.p);
    }
    var ast = pOr();
    if (i < toks.length) throw KqlError('Expected AND, OR, end of input, whitespace but ' + what(toks[i]) + ' found.', toks[i].p);
    return ast;
  };

  function wildRe(v, flags) { return new RegExp('^' + v.split(WILD).map(reEsc).join('[\\s\\S]*') + '$', flags || ''); }
  function words(s) { return String(s).toLowerCase().split(/[^a-z0-9_@.\-]+|(?:\.(?=\s|$))/i).filter(Boolean); }
  function textMatcher(v, quoted) {
    if (quoted) {
      var lv = String(v).toLowerCase();
      return function (x) { return String(x).toLowerCase().indexOf(lv) >= 0; };
    }
    var pat = v.split(WILD).map(reEsc).join('\\S*');
    var re = new RegExp('(^|[^A-Za-z0-9_])' + pat + '(?=$|[^A-Za-z0-9_])', 'i');
    return function (x) { return re.test(String(x)); };
  }
  function wildErr(f, type) { return KqlError('failed to create query: Can only use wildcard queries on keyword, text and wildcard fields - not on [' + f + '] which is of type [' + type + ']', 0); }
  function eqMatcher(f, type, v, quoted) {
    var wild = !quoted && v.indexOf(WILD) >= 0;
    if (quoted) v = v.split(WILD).join('*');
    if (type === 'text' || type === 'match_only_text') return textMatcher(v, quoted);
    if (type === 'ip') {
      if (wild) throw wildErr(f, 'ip');
      if (isNaN(E.ip2n(String(v).split('/')[0]))) throw KqlError('failed to create query: \'' + v + '\' is not an IP string literal.', 0);
      return function (x) { return E.cidr(x, v); };
    }
    if (E.NUMERIC[type]) {
      if (wild) throw wildErr(f, type);
      var nv = Number(v);
      if (String(v).trim() === '' || !isFinite(nv)) throw KqlError('failed to create query: For input string: "' + v + '"', 0);
      return function (x) { return Number(x) === nv; };
    }
    if (type === 'boolean') { var bv = String(v).toLowerCase(); return function (x) { return String(x).toLowerCase() === bv; }; }
    if (type === 'date') {
      if (wild) throw wildErr(f, 'date');
      var dv = E.parseDate(v);
      if (isNaN(dv)) throw KqlError('failed to parse date field [' + v + ']. Use a form like 2027-02-01T14:00:00 or "Feb 1, 2027 @ 14:00:00.000".', 0);
      var dayOnly = /^\d{4}-\d{2}-\d{2}$/.test(String(v).trim());
      return function (x) { var t = E.parseDate(x); return dayOnly ? t >= dv && t < dv + 86400000 : t === dv; };
    }
    if (wild) { var re = wildRe(v); return function (x) { return re.test(String(x)); }; }
    return function (x) { return String(x) === v; };
  }
  function cmpPair(type, x, v, now) {
    if (type === 'date') return [E.parseDate(x), /^now/.test(v) ? E.resolveTime(v, now) : E.parseDate(v)];
    if (type === 'ip') return [E.ip2n(x), E.ip2n(v)];
    if (E.NUMERIC[type]) return [Number(x), Number(v)];
    var a = Number(x), b = Number(v);
    if (!type && String(x).trim() !== '' && String(v).trim() !== '' && isFinite(a) && isFinite(b)) return [a, b];
    return [String(x), String(v)];
  }
  function fieldsFor(schema, f) {
    if (f.indexOf('*') < 0) return [f];
    var re = new RegExp('^' + f.split('*').map(reEsc).join('.*') + '$');
    return Object.keys(schema.types || {}).filter(function (k) { return re.test(k); });
  }
  function compileNode(n, schema, now) {
    switch (n.op) {
      case 'all': return function () { return true; };
      case 'and': var A = n.a.map(function (x) { return compileNode(x, schema, now); }); return function (d) { for (var i = 0; i < A.length; i++) if (!A[i](d)) return false; return true; };
      case 'or': var O = n.a.map(function (x) { return compileNode(x, schema, now); }); return function (d) { for (var i = 0; i < O.length; i++) if (O[i](d)) return true; return false; };
      case 'not': var N = compileNode(n.a, schema, now); return function (d) { return !N(d); };
      case 'exists': return function (d) { return E.leaves(d, n.f).length > 0; };
      case 'eq':
        var fl = fieldsFor(schema, n.f);
        var ms = fl.map(function (f) { var ty = E.fieldType(schema, f) || 'keyword'; if (n.f.indexOf('*') >= 0 && (ty === 'ip' || E.NUMERIC[ty] || ty === 'date')) { try { return [f, eqMatcher(f, ty, n.v, n.quoted)]; } catch (e) { return [f, function () { return false; }]; } } return [f, eqMatcher(f, ty, n.v, n.quoted)]; });
        return function (d) {
          for (var j = 0; j < ms.length; j++) {
            var L = leafList(d.f[ms[j][0]]);
            for (var k = 0; k < L.length; k++) if (ms[j][1](L[k])) return true;
          }
          return false;
        };
      case 'free':
        var types = schema.types || {}, fk = Object.keys(types), fm = [];
        var isWild = !n.quoted && n.v.indexOf(WILD) >= 0;
        fk.forEach(function (f) {
          var ty = types[f];
          if (ty === 'text' || ty === 'match_only_text') fm.push([f, textMatcher(n.quoted ? n.v.split(WILD).join('*') : n.v, n.quoted)]);
          else if (E.STRINGY[ty]) fm.push([f, isWild ? (function (re) { return function (x) { return re.test(String(x)); }; })(wildRe(n.v)) : (function (v) { return function (x) { return String(x) === v; }; })(n.quoted ? n.v.split(WILD).join('*') : n.v)]);
          else if (!isWild && ty === 'ip' && !isNaN(E.ip2n(n.v))) fm.push([f, (function (v) { return function (x) { return x === v; }; })(n.v)]);
          else if (!isWild && E.NUMERIC[ty] && isFinite(Number(n.v)) && String(n.v).trim() !== '') fm.push([f, (function (v) { return function (x) { return Number(x) === v; }; })(Number(n.v))]);
        });
        return function (d) {
          for (var j = 0; j < fm.length; j++) {
            var L = leafList(d.f[fm[j][0]]);
            for (var k = 0; k < L.length; k++) if (fm[j][1](L[k])) return true;
          }
          return false;
        };
      case 'cmp':
        var cf = fieldsFor(schema, n.f);
        cf.forEach(function (f) { if (E.fieldType(schema, f) === 'date' && !/^now/.test(n.v) && isNaN(E.parseDate(n.v))) throw KqlError('failed to parse date field [' + n.v + ']. Use a form like 2027-02-01T14:00:00 or now-1h.', 0); });
        return function (d) {
          for (var j = 0; j < cf.length; j++) {
            var ty = E.fieldType(schema, cf[j]), L = leafList(d.f[cf[j]]);
            for (var i = 0; i < L.length; i++) {
              var p = cmpPair(ty, L[i], n.v, now), a = p[0], b = p[1];
              if (typeof a === 'number' && (isNaN(a) || isNaN(b))) continue;
              if (n.cmp === '>' ? a > b : n.cmp === '>=' ? a >= b : n.cmp === '<' ? a < b : a <= b) return true;
            }
          }
          return false;
        };
    }
    throw new Error('Unknown node ' + n.op);
  }
  E.compile = function (q, schema, now) {
    var ast = E.parse(q);
    var fn = ast ? compileNode(ast, schema || { types: {} }, now || Date.now()) : function () { return true; };
    return { ast: ast, test: fn };
  };
  E.check = function (q, schema) {
    try { E.compile(q, schema); return ''; } catch (e) { return e.message; }
  };
  E.unknownFields = function (ast, schema) {
    var out = [];
    (function walk(n) {
      if (!n) return;
      if (n.a) { (Array.isArray(n.a) ? n.a : [n.a]).forEach(walk); return; }
      if (n.f && !fieldsFor(schema, n.f).length && out.indexOf(n.f) < 0) out.push(n.f);
      if (n.f && n.f.indexOf('*') < 0 && !(schema.types || {})[n.f] && out.indexOf(n.f) < 0) out.push(n.f);
    })(ast);
    return out;
  };

  E.filterNode = function (f) {
    var n;
    if (f.type === 'exists') n = { op: 'exists', f: f.field };
    else if (f.type === 'range') {
      var parts = [];
      if (f.gte != null && f.gte !== '') parts.push({ op: 'cmp', f: f.field, cmp: '>=', v: String(f.gte) });
      if (f.lt != null && f.lt !== '') parts.push({ op: 'cmp', f: f.field, cmp: '<', v: String(f.lt) });
      if (f.lte != null && f.lte !== '') parts.push({ op: 'cmp', f: f.field, cmp: '<=', v: String(f.lte) });
      n = parts.length === 1 ? parts[0] : { op: 'and', a: parts.length ? parts : [{ op: 'all' }] };
    } else if (f.type === 'phrases') n = { op: 'or', a: f.values.map(function (v) { return { op: 'eq', f: f.field, v: String(v), quoted: true }; }) };
    else n = { op: 'eq', f: f.field, v: String(f.value), quoted: true };
    return f.negate ? { op: 'not', a: n } : n;
  };
  E.filterLabel = function (f) {
    var v;
    if (f.type === 'exists') v = 'exists';
    else if (f.type === 'phrases') v = 'is one of ' + f.values.join(', ');
    else if (f.type === 'range') v = (f.gte != null && f.gte !== '' ? f.gte : '-\u221e') + ' to ' + (f.lte != null && f.lte !== '' ? f.lte : f.lt != null && f.lt !== '' ? f.lt : '+\u221e');
    else v = String(f.value);
    return (f.negate ? 'NOT ' : '') + f.field + ': ' + v;
  };

  E.search = function (docs, o) {
    o = o || {};
    var schema = o.schema || { types: {} };
    var test = o.query ? E.compile(o.query, schema, o.now).test : null;
    var fl = (o.filters || []).filter(function (f) { return !f.disabled; }).map(function (f) { return compileNode(E.filterNode(f), schema, o.now || Date.now()); });
    return docs.filter(function (d) {
      if (o.from != null && !(d.t >= o.from)) return false;
      if (o.to != null && !(d.t <= o.to)) return false;
      for (var i = 0; i < fl.length; i++) if (!fl[i](d)) return false;
      return !test || test(d);
    });
  };
  E.top = function (docs, f, n) {
    var c = {}, withF = 0;
    docs.forEach(function (d) {
      var L = E.leaves(d, f), seen = {};
      if (L.length) withF++;
      L.forEach(function (v) { var k = String(v); if (!seen[k]) { seen[k] = 1; c[k] = (c[k] || 0) + 1; } });
    });
    var out = Object.keys(c).map(function (k) { return [k, c[k]]; }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); });
    out.withField = withF;
    return n ? (function () { var s = out.slice(0, n); s.withField = withF; s.distinct = out.length; return s; })() : out;
  };
  var IVS = [[15 * 60000, 30000, '30 seconds'], [3600000, 60000, '1 minute'], [5 * 3600000, 300000, '5 minutes'], [12 * 3600000, 600000, '10 minutes'], [2 * 86400000, 1800000, '30 minutes'], [8 * 86400000, 3 * 3600000, '3 hours'], [31 * 86400000, 12 * 3600000, '12 hours'], [Infinity, 86400000, '1 day']];
  E.FIXED_IV = { s: [1000, 'second'], m: [60000, 'minute'], h: [3600000, 'hour'], d: [86400000, 'day'], w: [604800000, 'week'] };
  E.interval = function (span, fixed) {
    if (fixed && E.FIXED_IV[fixed]) {
      var ms = E.FIXED_IV[fixed][0];
      if (span / ms <= 600) return { ms: ms, name: E.FIXED_IV[fixed][1], scaled: false };
    }
    for (var i = 0; i < IVS.length; i++) if (span <= IVS[i][0]) return { ms: IVS[i][1], name: IVS[i][2], scaled: !!fixed };
  };
  E.hist = function (docs, from, to, split, keys, fixed) {
    var iv = E.interval(to - from, fixed), start = Math.floor(from / iv.ms) * iv.ms, b = [];
    for (var t = start; t <= to; t += iv.ms) b.push({ t: t, n: 0, by: {} });
    docs.forEach(function (d) {
      var k = Math.floor((d.t - start) / iv.ms);
      if (k < 0 || k >= b.length) return;
      b[k].n++;
      if (split) {
        var L = E.leaves(d, split), seen = {};
        if (!L.length) L = ['__other__'];
        L.forEach(function (v) { v = String(v); if (seen[v]) return; seen[v] = 1; if (keys && keys.indexOf(v) < 0) v = '__other__'; b[k].by[v] = (b[k].by[v] || 0) + 1; });
      }
    });
    return { iv: iv, buckets: b, from: from, to: to };
  };

  /* ES|QL */
  var Q = E.esql = {};
  function QErr(msg, pos) { var e = new Error(msg); e.pos = pos; e.esql = true; return e; }
  var KW = { AND: 1, OR: 1, NOT: 1, IN: 1, IS: 1, NULL: 1, LIKE: 1, RLIKE: 1, AS: 1, BY: 1, ASC: 1, DESC: 1, NULLS: 1, FIRST: 1, LAST: 1, TRUE: 1, FALSE: 1 };
  var DUR = { millisecond: 1, milliseconds: 1, ms: 1, second: 1000, seconds: 1000, sec: 1000, s: 1000, minute: 60000, minutes: 60000, min: 60000, hour: 3600000, hours: 3600000, h: 3600000, day: 86400000, days: 86400000, d: 86400000, week: 604800000, weeks: 604800000, w: 604800000, month: 2592000000, months: 2592000000, year: 31536000000, years: 31536000000 };
  var AGGS = { COUNT: 1, COUNT_DISTINCT: 1, MIN: 1, MAX: 1, AVG: 1, SUM: 1, VALUES: 1, MEDIAN: 1 };
  Q.COMMANDS = ['FROM', 'WHERE', 'EVAL', 'STATS', 'SORT', 'LIMIT', 'KEEP', 'DROP', 'RENAME'];
  Q.FUNCTIONS = ['COUNT', 'COUNT_DISTINCT', 'MIN', 'MAX', 'AVG', 'SUM', 'VALUES', 'MEDIAN', 'TO_LOWER', 'TO_UPPER', 'LENGTH', 'CONCAT', 'SUBSTRING', 'LEFT', 'RIGHT', 'TRIM', 'REPLACE', 'STARTS_WITH', 'ENDS_WITH', 'LOCATE', 'ROUND', 'ABS', 'FLOOR', 'CEIL', 'TO_STRING', 'TO_INTEGER', 'TO_LONG', 'TO_DOUBLE', 'TO_DATETIME', 'TO_IP', 'DATE_TRUNC', 'BUCKET', 'DATE_FORMAT', 'DATE_EXTRACT', 'NOW', 'COALESCE', 'CASE', 'CIDR_MATCH', 'MV_COUNT'];

  function lineCol(src, pos) {
    var pre = src.slice(0, pos), lines = pre.split('\n');
    return 'line ' + lines.length + ':' + (lines[lines.length - 1].length + 1);
  }
  Q.split = function (q) {
    var parts = [], cur = '', start = 0, i = 0, n = q.length;
    while (i < n) {
      var c = q.charAt(i);
      if (c === '"') {
        if (q.substr(i, 3) === '"""') { var e3 = q.indexOf('"""', i + 3); if (e3 < 0) throw QErr('Unterminated triple-quoted string.', i); cur += q.slice(i, e3 + 3); i = e3 + 3; continue; }
        var j = i + 1;
        while (j < n && q.charAt(j) !== '"') { if (q.charAt(j) === '\\') j++; j++; }
        if (j >= n) throw QErr('Unterminated string. A string literal is missing its closing double quote.', i);
        cur += q.slice(i, j + 1); i = j + 1; continue;
      }
      if (c === '/' && q.charAt(i + 1) === '/') { var nl = q.indexOf('\n', i); cur += ' '.repeat((nl < 0 ? n : nl) - i); i = nl < 0 ? n : nl; continue; }
      if (c === '/' && q.charAt(i + 1) === '*') { var ce = q.indexOf('*/', i + 2); if (ce < 0) throw QErr('Unterminated comment.', i); cur += ' '.repeat(ce + 2 - i); i = ce + 2; continue; }
      if (c === '|') { parts.push({ text: cur, pos: start }); cur = ''; i++; start = i; continue; }
      cur += c; i++;
    }
    parts.push({ text: cur, pos: start });
    return parts;
  };
  Q.lex = function (s, base, starIds) {
    var toks = [], i = 0, n = s.length;
    while (i < n) {
      var c = s.charAt(i);
      if (/\s/.test(c)) { i++; continue; }
      var p = base + i;
      if (c === '"') {
        if (s.substr(i, 3) === '"""') { var e3 = s.indexOf('"""', i + 3); toks.push({ t: 'str', v: s.slice(i + 3, e3), p: p, e: base + e3 + 3 }); i = e3 + 3; continue; }
        var v = '', j = i + 1;
        while (j < n && s.charAt(j) !== '"') {
          if (s.charAt(j) === '\\') {
            var nx = s.charAt(j + 1);
            v += nx === 'n' ? '\n' : nx === 't' ? '\t' : nx === 'r' ? '\r' : nx;
            j += 2; continue;
          }
          v += s.charAt(j); j++;
        }
        toks.push({ t: 'str', v: v, p: p, e: base + j + 1 }); i = j + 1; continue;
      }
      if (c === '`') {
        var k = s.indexOf('`', i + 1);
        if (k < 0) throw QErr('Unterminated quoted identifier (`).', p);
        toks.push({ t: 'id', v: s.slice(i + 1, k), p: p, e: base + k + 1, q: true }); i = k + 1; continue;
      }
      if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(s.charAt(i + 1)))) {
        var m = /^(\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+)/.exec(s.slice(i));
        toks.push({ t: 'num', v: Number(m[1]), dec: /[.eE]/.test(m[1]), p: p, e: p + m[1].length }); i += m[1].length; continue;
      }
      if (starIds ? /[A-Za-z_@*]/.test(c) : /[A-Za-z_@]/.test(c)) {
        var w = (starIds ? /^[A-Za-z_@*][A-Za-z0-9_@.*]*/ : /^[A-Za-z_@][A-Za-z0-9_@.]*/).exec(s.slice(i))[0];
        w = w.replace(/\.+$/, '');
        var up = w.toUpperCase();
        if (KW[up]) toks.push({ t: 'kw', v: up, p: p, e: p + w.length });
        else toks.push({ t: 'id', v: w, p: p, e: p + w.length });
        i += w.length; continue;
      }
      var two = s.substr(i, 2);
      if (two === '==' || two === '!=' || two === '<=' || two === '>=') { toks.push({ t: 'op', v: two, p: p, e: p + 2 }); i += 2; continue; }
      if ('<>+-/%=(),'.indexOf(c) >= 0) { toks.push({ t: c === '(' || c === ')' || c === ',' ? c : 'op', v: c, p: p, e: p + 1 }); i++; continue; }
      if (c === '*') { toks.push({ t: 'op', v: '*', p: p, e: p + 1 }); i++; continue; }
      throw QErr('token recognition error at: \'' + c + '\'', p);
    }
    return toks;
  };

  function Parser(toks, src, end) {
    this.k = toks; this.i = 0; this.src = src; this.end = end;
  }
  Parser.prototype.peek = function (o) { return this.k[this.i + (o || 0)]; };
  Parser.prototype.at = function () { var t = this.peek(); return t ? t.p : this.end; };
  Parser.prototype.isKw = function (v, o) { var t = this.peek(o); return t && t.t === 'kw' && t.v === v; };
  Parser.prototype.err = function (msg, pos) { throw QErr(msg, pos == null ? this.at() : pos); };
  Parser.prototype.desc = function (t) { return !t ? '<EOF>' : t.t === 'str' ? '"' + t.v + '"' : String(t.v); };
  Parser.prototype.expect = function (type, v) {
    var t = this.peek();
    if (!t || t.t !== type || (v != null && t.v !== v)) this.err('mismatched input \'' + this.desc(t) + '\' expecting ' + (v || type));
    this.i++;
    return t;
  };
  Parser.prototype.text = function (a, b) { return this.src.slice(a, b).replace(/\s+/g, ' ').trim(); };
  Parser.prototype.expr = function () { return this.or(); };
  Parser.prototype.or = function () {
    var a = this.and();
    while (this.isKw('OR')) { this.i++; var b = this.and(); a = { k: 'bin', op: 'OR', a: a, b: b, s: a.s, e: b.e }; }
    return a;
  };
  Parser.prototype.and = function () {
    var a = this.not();
    while (this.isKw('AND')) { this.i++; var b = this.not(); a = { k: 'bin', op: 'AND', a: a, b: b, s: a.s, e: b.e }; }
    return a;
  };
  Parser.prototype.not = function () {
    if (this.isKw('NOT')) { var t = this.peek(); this.i++; var a = this.not(); return { k: 'not', a: a, s: t.p, e: a.e }; }
    return this.cmp();
  };
  Parser.prototype.cmp = function () {
    var a = this.add(), t = this.peek();
    if (t && t.t === 'op' && /^(==|!=|<|<=|>|>=)$/.test(t.v)) { this.i++; var b = this.add(); return { k: 'bin', op: t.v, a: a, b: b, s: a.s, e: b.e }; }
    if (t && t.t === 'op' && t.v === '=') this.err('Use == to compare values in ES|QL; a single = only assigns a name in EVAL and STATS.', t.p);
    var neg = false;
    if (this.isKw('NOT') && (this.isKw('IN', 1) || this.isKw('LIKE', 1) || this.isKw('RLIKE', 1))) { this.i++; neg = true; t = this.peek(); }
    if (this.isKw('IN')) {
      this.i++; this.expect('(');
      var list = [this.add()];
      while (this.peek() && this.peek().t === ',') { this.i++; list.push(this.add()); }
      var cl = this.expect(')');
      return { k: 'in', a: a, list: list, not: neg, s: a.s, e: cl.e };
    }
    if (this.isKw('LIKE') || this.isKw('RLIKE')) {
      var rl = this.peek().v === 'RLIKE'; this.i++;
      var pt = this.peek();
      if (!pt || pt.t !== 'str') this.err('LIKE and RLIKE need a pattern in double quotes, for example process.name LIKE "*shell*".');
      this.i++;
      return { k: 'like', a: a, pat: pt.v, re: rl, not: neg, s: a.s, e: pt.e };
    }
    if (this.isKw('IS')) {
      this.i++; var nn = false;
      if (this.isKw('NOT')) { this.i++; nn = true; }
      var nt = this.peek();
      if (!this.isKw('NULL')) this.err('mismatched input \'' + this.desc(nt) + '\' expecting NULL');
      this.i++;
      return { k: 'isnull', a: a, not: nn, s: a.s, e: nt.e };
    }
    return a;
  };
  Parser.prototype.add = function () {
    var a = this.mul();
    while (this.peek() && this.peek().t === 'op' && (this.peek().v === '+' || this.peek().v === '-')) { var o = this.peek().v; this.i++; var b = this.mul(); a = { k: 'bin', op: o, a: a, b: b, s: a.s, e: b.e }; }
    return a;
  };
  Parser.prototype.mul = function () {
    var a = this.unary();
    while (this.peek() && this.peek().t === 'op' && (this.peek().v === '*' || this.peek().v === '/' || this.peek().v === '%')) { var o = this.peek().v; this.i++; var b = this.unary(); a = { k: 'bin', op: o, a: a, b: b, s: a.s, e: b.e }; }
    return a;
  };
  Parser.prototype.unary = function () {
    var t = this.peek();
    if (t && t.t === 'op' && t.v === '-') { this.i++; var a = this.unary(); return { k: 'neg', a: a, s: t.p, e: a.e }; }
    if (t && t.t === 'op' && t.v === '+') { this.i++; return this.unary(); }
    return this.prim();
  };
  Parser.prototype.prim = function () {
    var t = this.peek();
    if (!t) this.err('mismatched input \'<EOF>\' expecting an expression');
    if (t.t === '(') { this.i++; var e = this.expr(); var c = this.expect(')'); e.s = t.p; e.e = c.e; e.paren = true; return e; }
    if (t.t === 'num') {
      this.i++;
      var nx = this.peek();
      if (nx && nx.t === 'id' && DUR[nx.v.toLowerCase()] != null) { this.i++; return { k: 'lit', v: t.v * DUR[nx.v.toLowerCase()], ty: 'duration', s: t.p, e: nx.e }; }
      return { k: 'lit', v: t.v, ty: t.dec ? 'double' : 'integer', s: t.p, e: t.e };
    }
    if (t.t === 'str') { this.i++; return { k: 'lit', v: t.v, ty: 'keyword', s: t.p, e: t.e }; }
    if (t.t === 'kw' && (t.v === 'TRUE' || t.v === 'FALSE')) { this.i++; return { k: 'lit', v: t.v === 'TRUE', ty: 'boolean', s: t.p, e: t.e }; }
    if (t.t === 'kw' && t.v === 'NULL') { this.i++; return { k: 'lit', v: null, ty: 'null', s: t.p, e: t.e }; }
    if (t.t === 'id') {
      this.i++;
      var nx2 = this.peek();
      if (!t.q && nx2 && nx2.t === '(') {
        this.i++;
        var name = t.v.toUpperCase(), args = [], star = false;
        if (this.peek() && this.peek().t === 'op' && this.peek().v === '*' && this.peek(1) && this.peek(1).t === ')') { this.i++; star = true; }
        else if (this.peek() && this.peek().t !== ')') {
          args.push(this.expr());
          while (this.peek() && this.peek().t === ',') { this.i++; args.push(this.expr()); }
        }
        var cp = this.expect(')');
        return { k: 'fn', name: name, args: args, star: star, s: t.p, e: cp.e };
      }
      if (t.v === '*') this.err('mismatched input \'*\' expecting an expression', t.p);
      return { k: 'col', name: t.v, s: t.p, e: t.e };
    }
    this.err('extraneous input \'' + this.desc(t) + '\' expecting an expression', t.p);
  };
  Parser.prototype.done = function () {
    var t = this.peek();
    if (t) this.err('extraneous input \'' + this.desc(t) + '\' expecting <EOF> or |', t.p);
  };
  Parser.prototype.named = function () {
    var t = this.peek(), t2 = this.peek(1);
    if (t && t.t === 'id' && t2 && t2.t === 'op' && t2.v === '=') { this.i += 2; var e = this.expr(); return { name: t.v, expr: e }; }
    var ex = this.expr();
    return { name: this.text(ex.s, ex.e), expr: ex };
  };
  Parser.prototype.namelist = function () {
    var out = [], t = this.peek();
    if (!t) this.err('mismatched input \'<EOF>\' expecting a column name');
    while (true) {
      t = this.peek();
      if (!t || t.t !== 'id') this.err('mismatched input \'' + this.desc(t) + '\' expecting a column name');
      out.push(t.v); this.i++;
      if (this.peek() && this.peek().t === ',') { this.i++; continue; }
      break;
    }
    return out;
  };

  Q.parse = function (q) {
    q = String(q == null ? '' : q);
    var segs = Q.split(q), cmds = [];
    segs.forEach(function (sg, si) {
      var m = /^\s*([A-Za-z_]+)/.exec(sg.text);
      if (!m) {
        if (!sg.text.trim()) throw QErr(si === 0 ? 'Write a query that starts with FROM, for example FROM logs-* | LIMIT 10.' : 'mismatched input \'|\' expecting a command after the pipe.', sg.pos);
        throw QErr('mismatched input \'' + sg.text.trim().split(/\s+/)[0] + '\' expecting a command', sg.pos);
      }
      var name = m[1].toUpperCase(), body = sg.text.slice(m[0].length), bpos = sg.pos + m[0].length;
      if (si === 0 && name !== 'FROM') {
        if (name === 'ROW' || name === 'SHOW' || name === 'METRICS' || name === 'TS') throw QErr(name + ' is not part of this lab. Start the query with FROM <index pattern>.', sg.pos);
        throw QErr('mismatched input \'' + m[1] + '\' expecting FROM. Every query in this lab starts with FROM <index pattern>.', sg.pos);
      }
      if (si > 0 && name === 'FROM') throw QErr('FROM can only be the first command.', sg.pos);
      if (/^(DISSECT|GROK|ENRICH|MV_EXPAND|LOOKUP|INLINESTATS|CHANGE_POINT|FORK|COMPLETION|RERANK|SAMPLE|JOIN|LOOKUP_JOIN|FUSE)$/.test(name)) throw QErr(name + ' is a real ES|QL command, but it is not part of this lab. Supported here: ' + Q.COMMANDS.join(', ') + '.', sg.pos);
      if (Q.COMMANDS.indexOf(name) < 0) throw QErr('mismatched input \'' + m[1] + '\' expecting {FROM, WHERE, EVAL, STATS, SORT, LIMIT, KEEP, DROP, RENAME}' + (/^(stats|where|eval|sort)$/i.test(m[1]) ? '' : (name === 'TABLE' || name === 'FIELDS' ? '. Use KEEP to choose columns.' : name === 'HEAD' ? '. Use LIMIT.' : name === 'SEARCH' ? '. Use WHERE.' : '')), sg.pos);
      var src = q, end = sg.pos + sg.text.length;
      if (name === 'FROM') {
        var mm = /^([\s\S]*?)(?:\s+METADATA\s+([\s\S]*))?$/i.exec(body);
        var pats = mm[1].split(',').map(function (x) { return x.trim().replace(/^"|"$/g, ''); }).filter(Boolean);
        if (!pats.length) throw QErr('mismatched input \'<EOF>\' expecting an index pattern, for example FROM logs-*', end);
        pats.forEach(function (p) { if (!/^[A-Za-z0-9_.*\-:]+$/.test(p)) throw QErr('Invalid index pattern [' + p + ']. Use names such as logs-* or .alerts-security.alerts-default, separated by commas.', bpos); });
        var meta = mm[2] ? mm[2].split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [];
        meta.forEach(function (x) { if (['_id', '_index', '_score', '_version'].indexOf(x) < 0) throw QErr('unsupported metadata field [' + x + ']', bpos); });
        cmds.push({ cmd: 'FROM', patterns: pats, meta: meta, pos: sg.pos, text: sg.text.trim() });
        return;
      }
      var P = new Parser(Q.lex(body, bpos, name === 'KEEP' || name === 'DROP'), src, end), c = { cmd: name, pos: sg.pos, text: sg.text.trim() };
      if (!P.peek() && name !== 'STATS') throw QErr('mismatched input \'<EOF>\' expecting an argument for ' + name + '.', end);
      if (name === 'WHERE') c.expr = P.expr();
      else if (name === 'EVAL') { c.items = [P.named()]; while (P.peek() && P.peek().t === ',') { P.i++; c.items.push(P.named()); } }
      else if (name === 'STATS') {
        c.aggs = []; c.by = [];
        if (P.peek() && !P.isKw('BY')) { c.aggs.push(P.named()); while (P.peek() && P.peek().t === ',') { P.i++; c.aggs.push(P.named()); } }
        if (P.isKw('BY')) { P.i++; c.by.push(P.named()); while (P.peek() && P.peek().t === ',') { P.i++; c.by.push(P.named()); } }
        if (!c.aggs.length && !c.by.length) throw QErr('STATS needs at least one aggregation or a BY clause, for example STATS COUNT(*) BY host.name.', end);
      } else if (name === 'SORT') {
        c.keys = [];
        while (true) {
          var tk = P.peek();
          if (!tk || tk.t !== 'id') P.err('mismatched input \'' + P.desc(tk) + '\' expecting a column name');
          P.i++;
          var key = { name: tk.v, desc: false, nulls: null };
          if (P.isKw('ASC')) P.i++; else if (P.isKw('DESC')) { P.i++; key.desc = true; }
          if (P.isKw('NULLS')) { P.i++; if (P.isKw('FIRST')) { key.nulls = 'first'; P.i++; } else if (P.isKw('LAST')) { key.nulls = 'last'; P.i++; } else P.err('expecting FIRST or LAST after NULLS'); }
          c.keys.push(key);
          if (P.peek() && P.peek().t === ',') { P.i++; continue; }
          break;
        }
      } else if (name === 'LIMIT') {
        var nt = P.peek();
        if (!nt || nt.t !== 'num' || nt.dec) P.err('LIMIT needs a whole number, for example LIMIT 10.');
        P.i++; c.n = nt.v;
      } else if (name === 'KEEP' || name === 'DROP') c.cols = P.namelist();
      else if (name === 'RENAME') {
        c.pairs = [];
        while (true) {
          var a = P.peek();
          if (!a || a.t !== 'id') P.err('mismatched input \'' + P.desc(a) + '\' expecting a column name');
          P.i++;
          if (P.isKw('AS')) P.i++;
          else if (P.peek() && P.peek().t === 'op' && P.peek().v === '=') P.err('Write RENAME old_name AS new_name.');
          else P.err('mismatched input \'' + P.desc(P.peek()) + '\' expecting AS');
          var b = P.peek();
          if (!b || b.t !== 'id') P.err('mismatched input \'' + P.desc(b) + '\' expecting a column name');
          P.i++;
          c.pairs.push([a.v, b.v]);
          if (P.peek() && P.peek().t === ',') { P.i++; continue; }
          break;
        }
      }
      P.done();
      cmds.push(c);
    });
    return cmds;
  };

  function isNum(t) { return t === 'integer' || t === 'long' || t === 'double' || t === 'unsigned_long'; }
  function isStr(t) { return t === 'keyword' || t === 'text'; }
  function TYPE(t) { return t === 'text' ? 'TEXT' : String(t).toUpperCase(); }
  function normType(t) {
    if (!t) return 'keyword';
    if (t === 'wildcard' || t === 'constant_keyword' || t === 'match_only_text') return t === 'match_only_text' ? 'text' : 'keyword';
    if (t === 'short' || t === 'byte') return 'integer';
    if (t === 'float' || t === 'half_float' || t === 'scaled_float') return 'double';
    return t;
  }
  Q.normType = normType;
  function compat(a, b) {
    if (a === 'null' || b === 'null') return true;
    if (isNum(a) && isNum(b)) return true;
    if (isStr(a) && isStr(b)) return true;
    return a === b;
  }

  function typeErr(node, src, side, ta, tb) {
    return QErr('first argument of [' + src + '] is [' + (ta === 'integer' ? 'integer' : ta) + '] so second argument must also be [' + ta + '] but was [' + tb + ']', node.s);
  }

  Q.check = function (node, cols, src, ctx) {
    ctx = ctx || {};
    function ty(n) { return Q.check(n, cols, src, ctx); }
    function txt(n) { return src.slice(n.s, n.e).replace(/\s+/g, ' ').trim(); }
    switch (node.k) {
      case 'lit': return node.ty;
      case 'col':
        if (ctx.groups && ctx.groups[node.name]) return ctx.groups[node.name];
        if (!(node.name in cols)) {
          var near = Object.keys(cols).filter(function (k) { return k.toLowerCase() === node.name.toLowerCase(); })[0];
          throw QErr('Unknown column [' + node.name + ']' + (near ? ', did you mean [' + near + ']?' : ''), node.s);
        }
        if (ctx.agg === 'outside' && !ctx.inAgg) throw QErr('column [' + node.name + '] must appear in the STATS BY clause or be used in an aggregate function', node.s);
        return cols[node.name];
      case 'not':
        var tn = ty(node.a);
        if (tn !== 'boolean' && tn !== 'null') throw QErr('argument of [' + txt(node) + '] must be [boolean], found value [' + txt(node.a) + '] type [' + tn + ']', node.s);
        return 'boolean';
      case 'neg':
        var tg = ty(node.a);
        if (!isNum(tg) && tg !== 'duration' && tg !== 'null') throw QErr('argument of [' + txt(node) + '] must be [numeric], found value [' + txt(node.a) + '] type [' + tg + ']', node.s);
        return tg;
      case 'isnull': ty(node.a); return 'boolean';
      case 'like':
        var tl = ty(node.a);
        if (!isStr(tl) && tl !== 'null') throw QErr('argument of [' + txt(node) + '] must be [string], found value [' + txt(node.a) + '] type [' + tl + ']', node.s);
        return 'boolean';
      case 'in':
        var ti = ty(node.a);
        node.list.forEach(function (x) { var tx = ty(x); if (!compat(ti, tx) && !((ti === 'date' || ti === 'ip') && isStr(tx) && x.k === 'lit')) throw QErr('1st argument of [' + txt(node) + '] must be [' + ti + '], found value [' + txt(x) + '] type [' + tx + ']', x.s); if ((ti === 'date' || ti === 'ip') && x.k === 'lit' && isStr(tx)) x.cast = ti; });
        return 'boolean';
      case 'bin':
        var a = ty(node.a), b = ty(node.b), op = node.op;
        if (op === 'AND' || op === 'OR') {
          [[a, node.a], [b, node.b]].forEach(function (p) { if (p[0] !== 'boolean' && p[0] !== 'null') throw QErr('argument of [' + txt(node) + '] must be [boolean], found value [' + txt(p[1]) + '] type [' + p[0] + ']', p[1].s); });
          return 'boolean';
        }
        if (/^(==|!=|<|<=|>|>=)$/.test(op)) {
          if ((a === 'date' || a === 'ip') && isStr(b) && node.b.k === 'lit') { node.b.cast = a; return 'boolean'; }
          if ((b === 'date' || b === 'ip') && isStr(a) && node.a.k === 'lit') { node.a.cast = b; return 'boolean'; }
          if (!compat(a, b)) throw typeErr(node, txt(node), 0, a, b);
          return 'boolean';
        }
        if (op === '+' || op === '-') {
          if (a === 'date' && b === 'duration') return 'date';
          if (a === 'duration' && b === 'date' && op === '+') return 'date';
          if (a === 'date' && isStr(b) && op === '-') throw QErr('[' + txt(node) + '] has arguments with incompatible types [datetime] and [' + b + ']', node.s);
        }
        if (a === 'null' || b === 'null') return 'null';
        if (!isNum(a) || !isNum(b)) throw QErr('[' + op + '] has arguments with incompatible types [' + (a === 'date' ? 'datetime' : a) + '] and [' + (b === 'date' ? 'datetime' : b) + ']', node.s);
        if (a === 'double' || b === 'double' || (op === '/' && false)) return 'double';
        return a === 'long' || b === 'long' ? 'long' : 'integer';
      case 'fn': return checkFn(node, cols, src, ctx, ty, txt);
    }
    throw QErr('Unsupported expression', node.s);
  };
  function checkFn(node, cols, src, ctx, ty, txt) {
    var n = node.name, A = node.args;
    function arity(min, max) { if (A.length < min || A.length > max) throw QErr('error building [' + n.toLowerCase() + ']: expects ' + (min === max ? 'exactly ' + min : min + ' to ' + max) + ' argument' + (max === 1 ? '' : 's'), node.s); }
    function want(i, pred, what) { var t = ty(A[i]); if (t !== 'null' && !pred(t)) throw QErr((i === 0 ? 'first' : i === 1 ? 'second' : 'third') + ' argument of [' + txt(node) + '] must be [' + what + '], found value [' + txt(A[i]) + '] type [' + t + ']', A[i].s); return t; }
    if (AGGS[n]) {
      if (!ctx.agg) throw QErr('aggregate function [' + txt(node) + '] not allowed outside STATS command', node.s);
      if (ctx.inAgg) throw QErr('The aggregation [' + txt(node) + '] cannot be nested inside another aggregation', node.s);
      if (node.star && n !== 'COUNT') throw QErr('[' + n + '] does not support * as an argument', node.s);
      var sub = { agg: ctx.agg, inAgg: true, groups: null };
      if (n === 'COUNT') { if (!node.star) { if (A.length !== 1) throw QErr('COUNT expects one argument or *', node.s); Q.check(A[0], cols, src, sub); } return 'long'; }
      if (A.length !== 1 && !(n === 'COUNT_DISTINCT' && A.length === 2)) throw QErr('error building [' + n.toLowerCase() + ']: expects exactly one argument', node.s);
      var t0 = Q.check(A[0], cols, src, sub);
      if (n === 'COUNT_DISTINCT') return 'long';
      if (n === 'SUM') { if (!isNum(t0)) throw QErr('first argument of [' + txt(node) + '] must be [numeric except unsigned_long or counter types], found value [' + txt(A[0]) + '] type [' + t0 + ']', A[0].s); return t0 === 'double' ? 'double' : 'long'; }
      if (n === 'AVG' || n === 'MEDIAN') { if (!isNum(t0)) throw QErr('first argument of [' + txt(node) + '] must be [numeric except unsigned_long or counter types], found value [' + txt(A[0]) + '] type [' + t0 + ']', A[0].s); return 'double'; }
      return t0;
    }
    switch (n) {
      case 'TO_LOWER': case 'TO_UPPER': case 'TRIM': arity(1, 1); want(0, isStr, 'string'); return 'keyword';
      case 'LENGTH': arity(1, 1); want(0, isStr, 'string'); return 'integer';
      case 'CONCAT': if (A.length < 2) throw QErr('error building [concat]: expects at least two arguments', node.s); A.forEach(function (x, i) { want(i, isStr, 'string'); }); return 'keyword';
      case 'SUBSTRING': arity(2, 3); want(0, isStr, 'string'); want(1, isNum, 'integer'); if (A[2]) want(2, isNum, 'integer'); return 'keyword';
      case 'LEFT': case 'RIGHT': arity(2, 2); want(0, isStr, 'string'); want(1, isNum, 'integer'); return 'keyword';
      case 'REPLACE': arity(3, 3); want(0, isStr, 'string'); want(1, isStr, 'string'); want(2, isStr, 'string'); return 'keyword';
      case 'STARTS_WITH': case 'ENDS_WITH': arity(2, 2); want(0, isStr, 'string'); want(1, isStr, 'string'); return 'boolean';
      case 'LOCATE': arity(2, 3); want(0, isStr, 'string'); want(1, isStr, 'string'); return 'integer';
      case 'ROUND': arity(1, 2); var tr = want(0, isNum, 'numeric'); if (A[1]) want(1, isNum, 'integer'); return tr;
      case 'ABS': case 'FLOOR': case 'CEIL': arity(1, 1); return want(0, isNum, 'numeric');
      case 'TO_STRING': arity(1, 1); ty(A[0]); return 'keyword';
      case 'TO_INTEGER': arity(1, 1); ty(A[0]); return 'integer';
      case 'TO_LONG': arity(1, 1); ty(A[0]); return 'long';
      case 'TO_DOUBLE': arity(1, 1); ty(A[0]); return 'double';
      case 'TO_DATETIME': arity(1, 1); ty(A[0]); return 'date';
      case 'TO_IP': arity(1, 1); ty(A[0]); return 'ip';
      case 'MV_COUNT': arity(1, 1); ty(A[0]); return 'integer';
      case 'NOW': arity(0, 0); return 'date';
      case 'DATE_TRUNC': arity(2, 2); want(0, function (t) { return t === 'duration'; }, 'dateperiod or timeduration'); want(1, function (t) { return t === 'date'; }, 'datetime'); return 'date';
      case 'BUCKET':
        if (A.length !== 2) throw QErr('BUCKET in this lab takes two arguments, a date column and a time span: BUCKET(@timestamp, 1 hour).', node.s);
        want(0, function (t) { return t === 'date'; }, 'datetime'); want(1, function (t) { return t === 'duration'; }, 'dateperiod or timeduration');
        if (!ctx.agg) throw QErr('BUCKET can only be used in STATS ... BY in this lab, for example STATS COUNT(*) BY hour = BUCKET(@timestamp, 1 hour).', node.s);
        return 'date';
      case 'DATE_FORMAT': arity(1, 2); if (A.length === 2) { want(0, isStr, 'string'); want(1, function (t) { return t === 'date'; }, 'datetime'); } else want(0, function (t) { return t === 'date'; }, 'datetime'); return 'keyword';
      case 'DATE_EXTRACT': arity(2, 2); want(0, isStr, 'string'); want(1, function (t) { return t === 'date'; }, 'datetime'); return 'long';
      case 'COALESCE': if (!A.length) throw QErr('error building [coalesce]: expects at least one argument', node.s); var tc = 'null'; A.forEach(function (x) { var t = ty(x); if (tc === 'null') tc = t; }); return tc;
      case 'CASE':
        if (A.length < 2) throw QErr('error building [case]: expects at least two arguments', node.s);
        var out = 'null';
        for (var i = 0; i < A.length; i++) {
          if (i % 2 === 0 && i < A.length - 1) { want(i, function (t) { return t === 'boolean'; }, 'boolean'); }
          else { var tv = ty(A[i]); if (out === 'null') out = tv; }
        }
        return out;
      case 'CIDR_MATCH': if (A.length < 2) throw QErr('error building [cidr_match]: expects at least two arguments', node.s); want(0, function (t) { return t === 'ip'; }, 'ip'); for (var j = 1; j < A.length; j++) want(j, isStr, 'string'); return 'boolean';
    }
    throw QErr('Unknown function [' + n.toLowerCase() + ']', node.s);
  }

  function likeRe(p) {
    var out = '';
    for (var i = 0; i < p.length; i++) {
      var c = p.charAt(i);
      if (c === '\\' && i + 1 < p.length) { out += reEsc(p.charAt(i + 1)); i++; continue; }
      out += c === '*' ? '[\\s\\S]*' : c === '?' ? '[\\s\\S]' : reEsc(c);
    }
    return new RegExp('^' + out + '$');
  }
  function castLit(v, to) {
    if (v == null) return null;
    if (to === 'date') { var t = E.parseDate(v); if (isNaN(t)) throw QErr('Cannot convert string [' + v + '] to [DATETIME], error [failed to parse date field [' + v + ']]', 0); return t; }
    if (to === 'ip') { if (isNaN(E.ip2n(v))) throw QErr('Cannot convert string [' + v + '] to [IP]', 0); return v; }
    return v;
  }
  function cmpVals(a, b, ta) {
    if (ta === 'ip') { a = E.ip2n(a); b = E.ip2n(b); }
    return a < b ? -1 : a > b ? 1 : 0;
  }
  function eqVals(a, b, ta) {
    if (Array.isArray(a)) return a.some(function (x) { return eqVals(x, b, ta); });
    if (ta === 'ip') return E.ip2n(a) === E.ip2n(b);
    return a === b || (typeof a === 'number' && typeof b === 'number' && a === b);
  }
  function truncDate(t, ms) {
    if (ms >= 2592000000 && ms < 31536000000) { var d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1); }
    if (ms >= 31536000000) { var y = new Date(t); return Date.UTC(y.getUTCFullYear(), 0, 1); }
    if (ms === 604800000) { var w = new Date(t), dd = Date.UTC(w.getUTCFullYear(), w.getUTCMonth(), w.getUTCDate()); return dd - ((w.getUTCDay() + 6) % 7) * 86400000; }
    return Math.floor(t / ms) * ms;
  }
  Q.fmtDate = function (fmt, t) {
    var d = new Date(t);
    var map = { yyyy: d.getUTCFullYear(), MM: p2(d.getUTCMonth() + 1), dd: p2(d.getUTCDate()), HH: p2(d.getUTCHours()), mm: p2(d.getUTCMinutes()), ss: p2(d.getUTCSeconds()), SSS: p3(d.getUTCMilliseconds()) };
    return String(fmt).replace(/'([^']*)'|yyyy|MM|dd|HH|mm|ss|SSS/g, function (m, lit) { return lit != null ? lit : map[m]; });
  };

  Q.ev = function (node, row, ctx) {
    var v, a, b;
    switch (node.k) {
      case 'lit': return node.cast ? castLit(node.v, node.cast) : node.v;
      case 'col': return ctx && ctx.groupRow && node.name in ctx.groupRow ? ctx.groupRow[node.name] : row[node.name] === undefined ? null : row[node.name];
      case 'not': v = Q.ev(node.a, row, ctx); return v == null ? null : !v;
      case 'neg': v = Q.ev(node.a, row, ctx); return v == null ? null : -v;
      case 'isnull': v = Q.ev(node.a, row, ctx); return node.not ? v != null : v == null;
      case 'like':
        v = Q.ev(node.a, row, ctx);
        if (v == null) return null;
        if (!node._re) node._re = node.re ? new RegExp('^(?:' + node.pat + ')$') : likeRe(node.pat);
        var hit = Array.isArray(v) ? v.some(function (x) { return node._re.test(String(x)); }) : node._re.test(String(v));
        return node.not ? !hit : hit;
      case 'in':
        v = Q.ev(node.a, row, ctx);
        if (v == null) return null;
        var any = false, sawNull = false;
        node.list.forEach(function (x) { var w = Q.ev(x, row, ctx); if (w == null) sawNull = true; else if (eqVals(v, w, node.a._t)) any = true; });
        if (any) return !node.not;
        return sawNull ? null : !!node.not;
      case 'bin':
        if (node.op === 'AND') { a = Q.ev(node.a, row, ctx); if (a === false) return false; b = Q.ev(node.b, row, ctx); if (b === false) return false; return a == null || b == null ? null : true; }
        if (node.op === 'OR') { a = Q.ev(node.a, row, ctx); if (a === true) return true; b = Q.ev(node.b, row, ctx); if (b === true) return true; return a == null || b == null ? null : false; }
        a = Q.ev(node.a, row, ctx); b = Q.ev(node.b, row, ctx);
        if (a == null || b == null) return null;
        var ta = node.a._t === 'ip' || node.b._t === 'ip' ? 'ip' : null;
        switch (node.op) {
          case '==': return eqVals(a, b, ta);
          case '!=': return Array.isArray(a) ? !a.every(function (x) { return eqVals(x, b, ta); }) : !eqVals(a, b, ta);
          case '<': return cmpVals(a, b, ta) < 0;
          case '<=': return cmpVals(a, b, ta) <= 0;
          case '>': return cmpVals(a, b, ta) > 0;
          case '>=': return cmpVals(a, b, ta) >= 0;
          case '+': return a + b;
          case '-': return a - b;
          case '*': return a * b;
          case '/': if (b === 0) return null; return node._int ? Math.trunc(a / b) : a / b;
          case '%': if (b === 0) return null; return a % b;
        }
        return null;
      case 'fn':
        if (AGGS[node.name]) return ctx && ctx.aggVals ? ctx.aggVals[node._id] : null;
        return evFn(node, row, ctx);
    }
    return null;
  };
  function evFn(node, row, ctx) {
    var A = node.args.map(function (x) { return function () { return Q.ev(x, row, ctx); }; });
    var a, b, c;
    switch (node.name) {
      case 'TO_LOWER': a = A[0](); return a == null ? null : Array.isArray(a) ? a.map(function (x) { return String(x).toLowerCase(); }) : String(a).toLowerCase();
      case 'TO_UPPER': a = A[0](); return a == null ? null : Array.isArray(a) ? a.map(function (x) { return String(x).toUpperCase(); }) : String(a).toUpperCase();
      case 'TRIM': a = A[0](); return a == null ? null : String(a).trim();
      case 'LENGTH': a = A[0](); return a == null ? null : String(a).length;
      case 'CONCAT': var parts = node.args.map(function (x) { return Q.ev(x, row, ctx); }); return parts.some(function (x) { return x == null; }) ? null : parts.join('');
      case 'SUBSTRING': a = A[0](); b = A[1](); c = A[2] ? A[2]() : null; if (a == null || b == null) return null; a = String(a); var st = b > 0 ? b - 1 : Math.max(0, a.length + b); return c == null ? a.slice(st) : a.substr(st, c);
      case 'LEFT': a = A[0](); b = A[1](); return a == null || b == null ? null : String(a).slice(0, b);
      case 'RIGHT': a = A[0](); b = A[1](); return a == null || b == null ? null : (b <= 0 ? '' : String(a).slice(-b));
      case 'REPLACE': a = A[0](); b = A[1](); c = A[2](); if (a == null || b == null || c == null) return null; try { return String(a).replace(new RegExp(b, 'g'), c); } catch (e) { throw QErr('Invalid regex [' + b + ']', node.s); }
      case 'STARTS_WITH': a = A[0](); b = A[1](); return a == null || b == null ? null : String(a).indexOf(b) === 0;
      case 'ENDS_WITH': a = A[0](); b = A[1](); return a == null || b == null ? null : String(a).slice(-String(b).length) === String(b) || b === '';
      case 'LOCATE': a = A[0](); b = A[1](); return a == null || b == null ? null : String(a).indexOf(b) + 1;
      case 'ROUND': a = A[0](); b = A[1] ? A[1]() : 0; if (a == null) return null; var f = Math.pow(10, b || 0); return Math.round(a * f) / f;
      case 'ABS': a = A[0](); return a == null ? null : Math.abs(a);
      case 'FLOOR': a = A[0](); return a == null ? null : Math.floor(a);
      case 'CEIL': a = A[0](); return a == null ? null : Math.ceil(a);
      case 'TO_STRING': a = A[0](); if (a == null) return null; return node.args[0]._t === 'date' ? new Date(a).toISOString() : String(a);
      case 'TO_INTEGER': case 'TO_LONG': a = A[0](); if (a == null) return null; if (node.args[0]._t === 'date') return a; a = Number(a); return isFinite(a) ? Math.trunc(a) : null;
      case 'TO_DOUBLE': a = A[0](); if (a == null) return null; a = Number(a); return isFinite(a) ? a : null;
      case 'TO_DATETIME': a = A[0](); if (a == null) return null; if (typeof a === 'number') return a; a = E.parseDate(a); return isNaN(a) ? null : a;
      case 'TO_IP': a = A[0](); return a == null || isNaN(E.ip2n(a)) ? null : String(a);
      case 'MV_COUNT': a = A[0](); return a == null ? null : Array.isArray(a) ? a.length : 1;
      case 'NOW': return ctx && ctx.now != null ? ctx.now : Date.now();
      case 'DATE_TRUNC': a = A[0](); b = A[1](); return a == null || b == null ? null : truncDate(b, a);
      case 'BUCKET': a = A[0](); b = A[1](); return a == null || b == null ? null : truncDate(a, b);
      case 'DATE_FORMAT': if (node.args.length === 1) { a = A[0](); return a == null ? null : new Date(a).toISOString(); } a = A[0](); b = A[1](); return a == null || b == null ? null : Q.fmtDate(a, b);
      case 'DATE_EXTRACT': a = A[0](); b = A[1](); if (a == null || b == null) return null; var d = new Date(b), part = String(a).toUpperCase(); return part === 'HOUR_OF_DAY' ? d.getUTCHours() : part === 'DAY_OF_MONTH' ? d.getUTCDate() : part === 'MONTH_OF_YEAR' ? d.getUTCMonth() + 1 : part === 'YEAR' ? d.getUTCFullYear() : part === 'MINUTE_OF_HOUR' ? d.getUTCMinutes() : part === 'DAY_OF_WEEK' ? (d.getUTCDay() || 7) : null;
      case 'COALESCE': for (var i = 0; i < A.length; i++) { a = A[i](); if (a != null) return a; } return null;
      case 'CASE':
        for (var j = 0; j + 1 < A.length; j += 2) if (A[j]() === true) return A[j + 1]();
        return A.length % 2 === 1 ? A[A.length - 1]() : null;
      case 'CIDR_MATCH': a = A[0](); if (a == null) return null; for (var k = 1; k < A.length; k++) { if (E.cidr(a, A[k]())) return true; } return false;
    }
    return null;
  }
  function annotate(node, cols, ctx) {
    if (!node || typeof node !== 'object') return;
    ['a', 'b'].forEach(function (k) { if (node[k]) annotate(node[k], cols, ctx); });
    (node.args || []).forEach(function (x) { annotate(x, cols, ctx); });
    (node.list || []).forEach(function (x) { annotate(x, cols, ctx); });
    if (node.k === 'col') node._t = (ctx && ctx.groups && ctx.groups[node.name]) || cols[node.name];
    if (node.k === 'fn' && (node.name === 'TO_STRING' || node.name === 'TO_INTEGER' || node.name === 'TO_LONG') && node.args[0]) node.args[0]._t = node.args[0]._t || (node.args[0].k === 'col' ? cols[node.args[0].name] : null);
    if (node.k === 'bin' && node.op === '/') { var ta = typeOfQuick(node.a, cols), tb = typeOfQuick(node.b, cols); node._int = !(ta === 'double' || tb === 'double'); }
  }
  function typeOfQuick(n, cols) {
    if (n.k === 'lit') return n.ty;
    if (n.k === 'col') return cols[n.name];
    if (n.k === 'bin' && /^[-+*\/%]$/.test(n.op)) { var a = typeOfQuick(n.a, cols), b = typeOfQuick(n.b, cols); return a === 'double' || b === 'double' ? 'double' : a; }
    if (n.k === 'neg') return typeOfQuick(n.a, cols);
    if (n.k === 'fn') return n._rt || (n.name === 'AVG' || n.name === 'TO_DOUBLE' || n.name === 'MEDIAN' ? 'double' : n.name === 'ROUND' ? typeOfQuick(n.args[0], cols) : 'long');
    return null;
  }

  function aggCollect(node, list) {
    if (!node || typeof node !== 'object') return list;
    if (node.k === 'fn' && AGGS[node.name]) { list.push(node); return list; }
    ['a', 'b'].forEach(function (k) { if (node[k]) aggCollect(node[k], list); });
    (node.args || []).forEach(function (x) { aggCollect(x, list); });
    (node.list || []).forEach(function (x) { aggCollect(x, list); });
    return list;
  }
  function aggCompute(node, rows, ctx) {
    var n = node.name;
    if (n === 'COUNT' && node.star) return rows.length;
    var vals = [];
    rows.forEach(function (r) { var v = Q.ev(node.args[0], r, ctx); if (v == null) return; if (Array.isArray(v)) vals = vals.concat(v); else vals.push(v); });
    switch (n) {
      case 'COUNT': return vals.length;
      case 'COUNT_DISTINCT': var s = {}; vals.forEach(function (v) { s[typeof v + ':' + v] = 1; }); return Object.keys(s).length;
      case 'MIN': if (!vals.length) return null; return vals.reduce(function (a, b) { return cmpVals(b, a, node.args[0]._t) < 0 ? b : a; });
      case 'MAX': if (!vals.length) return null; return vals.reduce(function (a, b) { return cmpVals(b, a, node.args[0]._t) > 0 ? b : a; });
      case 'SUM': if (!vals.length) return null; return vals.reduce(function (a, b) { return a + Number(b); }, 0);
      case 'AVG': if (!vals.length) return null; return vals.reduce(function (a, b) { return a + Number(b); }, 0) / vals.length;
      case 'MEDIAN': if (!vals.length) return null; var sv = vals.map(Number).sort(function (a, b) { return a - b; }), m = sv.length >> 1; return sv.length % 2 ? sv[m] : (sv[m - 1] + sv[m]) / 2;
      case 'VALUES': var seen = {}, out = []; vals.forEach(function (v) { var k = typeof v + ':' + v; if (!seen[k]) { seen[k] = 1; out.push(v); } }); out.sort(function (a, b) { return a < b ? -1 : a > b ? 1 : 0; }); return out.length === 1 ? out[0] : out;
    }
    return null;
  }

  function wildMatch(p, name) { return p.indexOf('*') < 0 ? p === name : new RegExp('^' + p.split('*').map(reEsc).join('.*') + '$').test(name); }

  Q.run = function (q, ctx) {
    ctx = ctx || {};
    var cmds = Q.parse(q), src = String(q);
    var idx = ctx.indices || {}, names = Object.keys(idx);
    var from = cmds[0], hit = [];
    from.patterns.forEach(function (p) {
      var m = names.filter(function (n) { return E.matchPattern(p, n); });
      if (!m.length && p.indexOf('*') < 0) throw QErr('Unknown index [' + p + ']', from.pos + 5);
      m.forEach(function (n) { if (hit.indexOf(n) < 0) hit.push(n); });
    });
    if (!hit.length) throw QErr('Unknown index [' + from.patterns.join(',') + ']', from.pos + 5);
    var cols = {}, order = [], rows = [], timeOk = true;
    hit.forEach(function (n) { var I = idx[n]; Object.keys(I.types).forEach(function (k) { if (!(k in cols)) { cols[k] = normType(I.types[k]); order.push(k); } }); if (!I.timeField) timeOk = false; });
    order.sort();
    var dateCols = order.filter(function (k) { return cols[k] === 'date'; });
    from.meta.forEach(function (m) { cols[m] = m === '_score' ? 'double' : m === '_version' ? 'long' : 'keyword'; order.push(m); });
    hit.forEach(function (n) {
      idx[n].docs.forEach(function (d) {
        if (timeOk && ctx.from != null && !(d.t >= ctx.from)) return;
        if (timeOk && ctx.to != null && !(d.t <= ctx.to)) return;
        var r = {};
        for (var k in d.f) r[k] = d.f[k];
        dateCols.forEach(function (k) { if (r[k] != null) r[k] = E.parseDate(r[k]); });
        if (from.meta.indexOf('_id') >= 0) r._id = d._id;
        if (from.meta.indexOf('_index') >= 0) r._index = d._index;
        if (from.meta.indexOf('_score') >= 0) r._score = 0;
        Object.defineProperty(r, '__d', { value: d, enumerable: false, writable: true });
        rows.push(r);
      });
    });
    var limited = null, hadLimit = false, hadStats = false;
    for (var ci = 1; ci < cmds.length; ci++) {
      var c = cmds[ci];
      if (c.cmd === 'WHERE') {
        var tw = Q.check(c.expr, cols, src, {});
        if (tw !== 'boolean' && tw !== 'null') throw QErr('Condition expression needs to be boolean, found [' + TYPE(tw) + ']', c.expr.s);
        annotate(c.expr, cols);
        rows = rows.filter(function (r) { return Q.ev(c.expr, r, ctx) === true; });
      } else if (c.cmd === 'EVAL') {
        c.items.forEach(function (it) {
          var t = Q.check(it.expr, cols, src, {});
          annotate(it.expr, cols);
          rows = rows.map(function (r) { var o = {}; for (var k in r) o[k] = r[k]; if (r.__d) Object.defineProperty(o, '__d', { value: r.__d, enumerable: false }); o[it.name] = Q.ev(it.expr, r, ctx); return o; });
          if (it.name in cols) order.splice(order.indexOf(it.name), 1);
          cols[it.name] = t === 'null' ? 'null' : t; order.push(it.name);
        });
      } else if (c.cmd === 'STATS') {
        hadStats = true;
        var gtypes = {}, gctx = { agg: 'by' };
        c.by.forEach(function (g) { gtypes[g.name] = Q.check(g.expr, cols, src, gctx); annotate(g.expr, cols, gctx); if (g.expr.k === 'col') g.name = g.expr.name; });
        var aggNodes = [], atypes = {};
        c.aggs.forEach(function (ag, ai) {
          var t = Q.check(ag.expr, cols, src, { agg: 'outside', groups: gtypes });
          annotate(ag.expr, cols, { groups: gtypes });
          var list = aggCollect(ag.expr, []);
          if (!list.length && !(ag.expr.k === 'col' && gtypes[ag.expr.name])) throw QErr('expected an aggregate function but found [' + src.slice(ag.expr.s, ag.expr.e) + ']', ag.expr.s);
          list.forEach(function (fnn, k) { fnn._id = ai + ':' + k; aggNodes.push(fnn); });
          atypes[ag.name] = t;
        });
        var groups = {}, gorder = [];
        rows.forEach(function (r) {
          var keys = [[]];
          c.by.forEach(function (g) {
            var v = Q.ev(g.expr, r, ctx), vs = Array.isArray(v) ? v : [v], next = [];
            keys.forEach(function (kk) { vs.forEach(function (x) { next.push(kk.concat([x])); }); });
            keys = next;
          });
          keys.forEach(function (kv) {
            var key = JSON.stringify(kv);
            if (!groups[key]) { groups[key] = { kv: kv, rows: [] }; gorder.push(key); }
            groups[key].rows.push(r);
          });
        });
        if (!c.by.length && !gorder.length) { groups['[]'] = { kv: [], rows: [] }; gorder.push('[]'); }
        var out = [];
        gorder.forEach(function (key) {
          var g = groups[key], grow = {}, aggVals = {};
          c.by.forEach(function (b, bi) { grow[b.name] = g.kv[bi]; });
          aggNodes.forEach(function (an) { aggVals[an._id] = aggCompute(an, g.rows, ctx); });
          var o = {};
          c.aggs.forEach(function (ag) { o[ag.name] = Q.ev(ag.expr, {}, { aggVals: aggVals, groupRow: grow, now: ctx.now }); });
          c.by.forEach(function (b) { o[b.name] = grow[b.name]; });
          out.push(o);
        });
        rows = out;
        cols = {}; order = [];
        c.aggs.forEach(function (ag) { if (!(ag.name in cols)) order.push(ag.name); cols[ag.name] = atypes[ag.name]; });
        c.by.forEach(function (b) { if (!(b.name in cols)) order.push(b.name); else order.push(order.splice(order.indexOf(b.name), 1)[0]); cols[b.name] = gtypes[b.name]; });
      } else if (c.cmd === 'SORT') {
        c.keys.forEach(function (k) { if (!(k.name in cols)) throw QErr('Unknown column [' + k.name + ']', c.pos); });
        var keys = c.keys.slice();
        rows = rows.map(function (r, i) { return [r, i]; }).sort(function (x, y) {
          for (var i = 0; i < keys.length; i++) {
            var k = keys[i], a = x[0][k.name], b = y[0][k.name], an = a == null, bn = b == null;
            var nullsFirst = k.nulls ? k.nulls === 'first' : k.desc;
            if (an || bn) { if (an && bn) continue; return (an ? -1 : 1) * (nullsFirst ? 1 : -1); }
            if (Array.isArray(a)) a = a[0];
            if (Array.isArray(b)) b = b[0];
            var r = cmpVals(a, b, cols[k.name] === 'ip' ? 'ip' : null);
            if (r) return k.desc ? -r : r;
          }
          return x[1] - y[1];
        }).map(function (p) { return p[0]; });
      } else if (c.cmd === 'LIMIT') {
        hadLimit = true;
        var n = Math.min(c.n, 10000);
        if (c.n > 10000) limited = 'LIMIT is capped at 10,000 rows.';
        rows = rows.slice(0, n);
      } else if (c.cmd === 'KEEP') {
        var keep = [];
        c.cols.forEach(function (p) {
          var m = order.filter(function (k) { return wildMatch(p, k); });
          if (!m.length && p.indexOf('*') < 0) throw QErr('Unknown column [' + p + ']', c.pos + 5);
          m.forEach(function (k) { var at = keep.indexOf(k); if (at >= 0 && p.indexOf('*') < 0) keep.splice(at, 1); if (keep.indexOf(k) < 0) keep.push(k); });
        });
        order = keep;
        var nc = {}; keep.forEach(function (k) { nc[k] = cols[k]; }); cols = nc;
      } else if (c.cmd === 'DROP') {
        c.cols.forEach(function (p) {
          var m = order.filter(function (k) { return wildMatch(p, k); });
          if (!m.length && p.indexOf('*') < 0) throw QErr('Unknown column [' + p + ']', c.pos + 5);
          order = order.filter(function (k) { return m.indexOf(k) < 0; });
          m.forEach(function (k) { delete cols[k]; });
        });
      } else if (c.cmd === 'RENAME') {
        c.pairs.forEach(function (pr) {
          if (!(pr[0] in cols)) throw QErr('Unknown column [' + pr[0] + ']', c.pos + 7);
          var t = cols[pr[0]];
          delete cols[pr[0]];
          if (pr[1] in cols) order.splice(order.indexOf(pr[1]), 1);
          order[order.indexOf(pr[0])] = pr[1];
          cols[pr[1]] = t;
          rows = rows.map(function (r) { var o = {}; for (var k in r) o[k === pr[0] ? pr[1] : k] = r[k]; if (pr[0] !== pr[1]) delete o[pr[0]]; if (r.__d) Object.defineProperty(o, '__d', { value: r.__d, enumerable: false }); return o; });
        });
      }
    }
    var total = rows.length, warning = limited;
    if (!hadLimit && rows.length > 1000) { rows = rows.slice(0, 1000); warning = 'No limit defined, adding default limit of [1000]. Showing the first 1,000 of ' + E.nf(total) + ' rows. Add LIMIT to change it (maximum 10,000).'; }
    rows = rows.map(function (r) { var o = {}; order.forEach(function (k) { o[k] = r[k] === undefined ? null : r[k]; }); if (r.__d) Object.defineProperty(o, '__d', { value: r.__d, enumerable: false }); return o; });
    return { columns: order.map(function (k) { return { name: k, type: cols[k] }; }), rows: rows, warning: warning, stats: hadStats, indices: hit, timeFiltered: timeOk };
  };
  Q.errorText = function (e, q) {
    if (e && e.pos != null && q != null) return 'Found 1 problem\n' + lineCol(String(q), e.pos) + ': ' + e.message;
    return e && e.message ? e.message : String(e);
  };
  Q.fmtValue = function (v, type) {
    if (v == null) return 'null';
    if (Array.isArray(v)) return v.map(function (x) { return Q.fmtValue(x, type); }).join(', ');
    if (type === 'date') return E.fmt(v);
    if (typeof v === 'number' && type === 'double') return String(Math.round(v * 1e6) / 1e6);
    return String(v);
  };

  if (!T) return;

  var SVG = {
    menu: '<path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.5" fill="none"/>',
    search: '<circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.4 10.4l3.6 3.6" stroke="currentColor" stroke-width="1.4"/>',
    cal: '<rect x="2" y="3" width="12" height="11" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M2 6.5h12M5 1.5v3M11 1.5v3" stroke="currentColor" stroke-width="1.3"/>',
    refresh: '<path d="M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    plus: '<path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.5"/>',
    plusc: '<circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M8 5v6M5 8h6" stroke="currentColor" stroke-width="1.3"/>',
    minusc: '<circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M5 8h6" stroke="currentColor" stroke-width="1.3"/>',
    minus: '<path d="M3 8h10" stroke="currentColor" stroke-width="1.5"/>',
    x: '<path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.5"/>',
    filter: '<path d="M2 3h12l-4.5 5.5V13l-3-1.5v-3z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    expand: '<path d="M9.5 2.5H13.5V6.5M13.5 2.5L8.5 7.5M6.5 13.5H2.5V9.5M2.5 13.5L7.5 8.5" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    cols: '<rect x="2" y="2.5" width="12" height="11" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M6 2.5v11M10 2.5v11" stroke="currentColor" stroke-width="1.3"/>',
    dots: '<circle cx="3" cy="8" r="1.3" fill="currentColor"/><circle cx="8" cy="8" r="1.3" fill="currentColor"/><circle cx="13" cy="8" r="1.3" fill="currentColor"/>',
    help: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M6.2 6.3a1.9 1.9 0 1 1 2.6 1.8c-.6.3-.8.7-.8 1.3v.4M8 11.3v.6" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    news: '<path d="M3 3h8v10H4a1 1 0 0 1-1-1zM11 6h2v6a1 1 0 0 1-2 0M5 5.5h4M5 8h4M5 10.5h3" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    down: '<path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    right: '<path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    left: '<path d="M10 4L6 8l4 4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    save: '<path d="M3 2h8l2 2v10H3z M5 2v4h5V2M5 14V9h6v5" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    clock: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 4.5V8l2.5 1.5" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    sortu: '<path d="M8 3l4 5H4z" fill="currentColor"/>',
    sortd: '<path d="M8 13l4-5H4z" fill="currentColor"/>',
    arrowd: '<path d="M8 2.5v10M4.5 9L8 12.5 11.5 9" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    arrowu: '<path d="M8 13.5v-10M4.5 7L8 3.5 11.5 7" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    copy: '<rect x="5" y="5" width="8.5" height="8.5" rx="1" fill="none" stroke="currentColor" stroke-width="1.2"/><path d="M3 10.5V3a.5.5 0 0 1 .5-.5H11" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    exists: '<circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M10.4 10.4l3.6 3.6M7 5v4M5 7h4" stroke="currentColor" stroke-width="1.3"/>',
    pin: '<path d="M9.5 1.5l5 5-2 .5-3 3 .5 3-1.5 1-3-3-3.5 3.5-.5-.5 3.5-3.5-3-3 1-1.5 3 .5 3-3z" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    gear: '<circle cx="8" cy="8" r="2.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4" stroke="currentColor" stroke-width="1.3"/>',
    full: '<path d="M2 6V2h4M10 2h4v4M14 10v4h-4M6 14H2v-4" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    grid: '<path d="M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    disc: '<circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.4 10.4l3.6 3.6M5 8.5l1.5-2 1.3 1.3L9.5 5" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    shield: '<path d="M8 1.5l5.5 2v4c0 3.5-2.4 6-5.5 7-3.1-1-5.5-3.5-5.5-7v-4z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    bell: '<path d="M4 11V7a4 4 0 0 1 8 0v4l1.5 1.5h-11zM6.5 13.5a1.5 1.5 0 0 0 3 0" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    list: '<path d="M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.5M2.5 8h.5M2.5 12h.5" stroke="currentColor" stroke-width="1.5"/>',
    chart: '<path d="M2 13.5h12M4 11V7M7 11V4M10 11V8M13 11V5.5" stroke="currentColor" stroke-width="1.5"/>',
    code: '<path d="M5.5 4L2 8l3.5 4M10.5 4L14 8l-3.5 4" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    eye: '<path d="M1 8s2.5-4.5 7-4.5S15 8 15 8s-2.5 4.5-7 4.5S1 8 1 8z" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="8" cy="8" r="2" fill="currentColor"/>',
    link: '<path d="M6.5 9.5l3-3M7 4.5l1-1a2.5 2.5 0 0 1 3.5 3.5l-1 1M9 11.5l-1 1A2.5 2.5 0 0 1 4.5 9l1-1" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    doc: '<path d="M3.5 1.5h6l3 3v10h-9z M9.5 1.5v3h3" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    history: '<path d="M2.5 8a5.5 5.5 0 1 0 1.6-3.9M2.5 2.5v2.5H5M8 5v3l2 1.5" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    play: '<path d="M5 3.5l7 4.5-7 4.5z" fill="currentColor"/>',
    timeline: '<path d="M2 4h12M2 8h8M2 12h10" stroke="currentColor" stroke-width="1.5"/>',
    mark: '<circle cx="8" cy="8" r="6.5" fill="#343741"/><path d="M4.5 10.5l2.2-5 1.6 3.2 1.2-1.7 2 3.5" fill="none" stroke="#fff" stroke-width="1.3" stroke-linejoin="round"/>'
  };
  function ic(n, cls) { return '<svg class="exp-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + (SVG[n] || '') + '</svg>'; }
  var nf = E.nf;

  var GNAV = [
    ['Analytics', [['Discover', 'discover'], 'Dashboards', 'Visualize Library', 'Maps', 'Machine Learning']],
    ['Security', ['Overview', ['Alerts', 'alerts'], ['Rules', 'rules'], 'Findings', 'Cases', 'Timelines', 'Intelligence', 'Explore', 'Assets']],
    ['Observability', ['Overview', 'Logs', 'Infrastructure', 'APM', 'Synthetics']],
    ['Management', ['Integrations', 'Fleet', 'Osquery', 'Stack Monitoring', 'Stack Management', 'Dev Tools']]
  ];
  var SNAV = [['Dashboards'], ['Rules', 'rules'], ['Alerts', 'alerts'], ['Attack discovery'], ['Findings'], ['Cases'], ['Investigations'], ['Intelligence'], ['Explore'], ['Assets'], ['Machine learning']];
  var ALERT_COLS = [['@timestamp', '@timestamp'], ['kibana.alert.rule.name', 'Rule'], ['kibana.alert.severity', 'Severity'], ['kibana.alert.risk_score', 'Risk Score'], ['kibana.alert.reason', 'Reason'], ['host.name', 'host.name'], ['user.name', 'user.name'], ['process.name', 'process.name'], ['source.ip', 'source.ip'], ['destination.ip', 'destination.ip']];
  var TOKEN = { keyword: ['k', 'exp-tk-k'], wildcard: ['k', 'exp-tk-k'], constant_keyword: ['k', 'exp-tk-k'], text: ['t', 'exp-tk-t'], match_only_text: ['t', 'exp-tk-t'], long: ['#', 'exp-tk-n'], integer: ['#', 'exp-tk-n'], double: ['#', 'exp-tk-n'], float: ['#', 'exp-tk-n'], date: ['', 'exp-tk-d'], ip: ['IP', 'exp-tk-ip'], boolean: ['b', 'exp-tk-b'], 'null': ['?', 'exp-tk-u'] };
  function token(type) {
    var t = TOKEN[type] || ['?', 'exp-tk-u'];
    return '<span class="exp-tk ' + t[1] + '" title="' + esc(type || 'unknown') + '">' + (type === 'date' ? ic('clock', 'exp-ic-xs') : esc(t[0])) + '</span>';
  }

  T.register({
    id: 'explore',
    name: 'Kestrel Explore',
    category: 'SIEM',
    description: 'Elastic-style SIEM console: Discover with KQL and ES|QL, the Security alerts queue and the detection rules list.',
    render: render
  });

  function render(host, params) {
    host.innerHTML = '<div class="exp-app"><div class="exp-pad exp-muted">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('explore', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('explore', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }
  function startScreen(host, params) {
    T.loadCatalog('explore').then(function (list) {
      var h = '<div class="exp-app"><div class="exp-hdr1"><span class="exp-brand">' + ic('mark', 'exp-mark') + 'Kestrel Explore</span></div><div class="exp-pad"><h2 class="exp-h1">Practice scenarios</h2><p class="exp-muted">Each scenario is a separate Elastic deployment with its own data views, alerts and rules. Alert status changes and walkthrough progress are saved per scenario.</p><div class="exp-cat">';
      if (!list.length) h += '<p class="exp-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="exp-catitem" href="' + esc(T.href('explore', { scenario: c.id, back: params.back })) + '"><span class="exp-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="exp-muted exp-small">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario, st = T.state('explore', sid);
    st.done = st.done || {};
    st.wf = st.wf || {};
    st.hist = st.hist || [];
    var X = E.load(scn), NOW = Date.parse(scn.now), DVS = X.dataViews;
    var ALERTIX = X.indices[scn.alertsIndex || '.alerts-security.alerts-default'];
    var ALERTS = ALERTIX ? ALERTIX.docs.slice().sort(function (a, b) { return b.t - a.t || a.i - b.i; }) : [];
    var RULES = scn.rules || [];
    function alertKey(d) { return d.f.alert_id || d._id.slice(0, 16); }
    ALERTS.forEach(function (d) { var s = st.wf[alertKey(d)]; d.f['kibana.alert.workflow_status'] = s === 'a' ? 'acknowledged' : s === 'c' ? 'closed' : 'open'; });
    function dvById(id) { for (var i = 0; i < DVS.length; i++) if (DVS[i].id === id || DVS[i].title === id) return DVS[i]; return null; }
    var defDv = dvById(scn.defaultDataView) || DVS[0];
    var ui = {
      view: 'discover', nav: false, pop: null, fly: null, flyTab: 'table', flyQ: '', focus: null, side: false,
      dv: defDv ? defDv.id : null, mode: 'kql', q: '', qDraft: '', qErr: '', filters: [],
      esql: '', esqlDraft: '', esqlErr: '', esqlRes: null, esqlAt: 0,
      from: 'now-' + (scn.defaultRange || '15m'), to: 'now', showDates: false,
      cols: {}, sort: { f: null, dir: 'desc' }, page: 0, per: 100, sample: 500, fieldQ: '', tab: 'documents', interval: 'auto', breakdown: '', chart: true, secOpen: {},
      al: { q: '', qDraft: '', qErr: '', from: 'now-' + (scn.alertsRange || '24h'), to: 'now', showDates: false, status: 'open', sev: [], host: [], user: [], rule: '', page: 0, per: 50, sel: {}, chart: 'summary', sort: { f: '@timestamp', dir: 'desc' } },
      rl: { q: '', tab: 'installed', en: '', page: 0 }, ruleId: null, ruleTab: 'alerts'
    };
    if (params.view && /^(discover|alerts|rules|rule)$/.test(params.view)) ui.view = params.view;
    if (params.dv && dvById(params.dv)) ui.dv = dvById(params.dv).id;
    if (params.from) { ui.from = params.from; ui.al.from = params.from; }
    if (params.to) { ui.to = params.to; ui.al.to = params.to; }
    if (params.cols) ui.cols[ui.dv] = params.cols.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
    if (params.q) { ui.qDraft = params.q; ui.qErr = E.check(params.q, dv()); if (!ui.qErr) ui.q = params.q; }
    if (params.esql) { ui.mode = 'esql'; ui.esqlDraft = params.esql; }
    if (params.status && /^(open|acknowledged|closed|all)$/.test(params.status)) ui.al.status = params.status;
    if (params.aq) { ui.al.qDraft = params.aq; if (!E.check(params.aq, alertSchema())) ui.al.q = params.aq; }
    if (params.rule) { var rr = ruleById(params.rule); if (rr) { ui.ruleId = rr.id; if (!params.view) ui.view = 'rule'; } }
    if (params.view === 'alerts' && params.rulename) ui.al.rule = params.rulename;

    function dv() { return dvById(ui.dv) || DVS[0]; }
    function alertSchema() { return ALERTIX ? { types: ALERTIX.types } : { types: {} }; }
    function ruleById(id) { for (var i = 0; i < RULES.length; i++) if (RULES[i].id === id || RULES[i].uuid === id || RULES[i].name === id) return RULES[i]; return null; }
    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function log(a, d) { T.log('explore', a, d); }
    function range(o) { o = o || ui; return [E.resolveTime(o.from, NOW), E.resolveTime(o.to, NOW, true)]; }

    var toastT;
    function toast(msg) {
      var t = host.querySelector('.exp-toast');
      if (!t) { t = document.createElement('div'); t.className = 'exp-toast'; t.setAttribute('role', 'status'); host.appendChild(t); }
      t.textContent = msg; t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 3400);
    }
    function nyi(what) { toast((what || 'This feature') + ' is not part of this lab.'); }

    function docsResult() {
      var D = dv(), r = range();
      var res = E.search(D.docs, { query: ui.q, filters: ui.filters, schema: D, now: NOW, from: D.timeField ? r[0] : null, to: D.timeField ? r[1] : null });
      return res;
    }
    function sortDocs(list) {
      var f = ui.sort.f, D = dv();
      if (!f || f === D.timeField) { if (ui.sort.dir === 'asc') return list.slice().sort(function (a, b) { return a.t - b.t || a.i - b.i; }); return list; }
      var dir = ui.sort.dir === 'asc' ? 1 : -1, ty = D.types[f];
      return list.slice().sort(function (a, b) {
        var x = E.leaves(a, f)[0], y = E.leaves(b, f)[0];
        if (x == null && y == null) return a.i - b.i;
        if (x == null) return 1;
        if (y == null) return -1;
        if (E.NUMERIC[ty]) { x = Number(x); y = Number(y); } else if (ty === 'ip') { x = E.ip2n(x); y = E.ip2n(y); } else { x = String(x); y = String(y); }
        return (x < y ? -1 : x > y ? 1 : 0) * dir || (b.t - a.t) || (a.i - b.i);
      });
    }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var checks = scn.guide.filter(function (g) { return g.check; }), done = checks.filter(function (g) { return st.done[g.check]; }).length;
      var open = ui.guideOpen != null ? ui.guideOpen : done < checks.length && (window.innerWidth || 1000) >= 640;
      return '<details class="exp-guide"' + (open ? ' open' : '') + '><summary><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="exp-muted exp-small">' + (checks.length ? done + ' of ' + checks.length + ' done' : '') + '</span></summary>' + (scn.intro ? '<p class="exp-small">' + esc(scn.intro) + '</p>' : '') + '<ol>' + scn.guide.map(function (g) { return '<li class="' + (g.check && st.done[g.check] ? 'exp-gdone' : '') + '">' + esc(g.text) + '</li>'; }).join('') + '</ol></details>';
    }

    function crumbs() {
      var c;
      if (ui.view === 'discover') c = [['Discover']];
      else if (ui.view === 'alerts') c = [['Security', 'alerts'], ['Alerts']];
      else if (ui.view === 'rules') c = [['Security', 'alerts'], ['Rules']];
      else { var r = ruleById(ui.ruleId); c = [['Security', 'alerts'], ['Rules', 'rules'], [r ? r.name : 'Rule']]; }
      return c.map(function (x, i) { return (i ? '<span class="exp-crumb-sep" aria-hidden="true">/</span>' : '') + (x[1] ? '<button type="button" class="exp-crumb" data-act="nav" data-v="' + x[1] + '">' + esc(x[0]) + '</button>' : '<span class="exp-crumb exp-crumb-last" aria-current="page">' + esc(x[0]) + '</span>'); }).join('');
    }
    function appMenu() {
      if (ui.view === 'discover') {
        var h = '<button type="button" class="exp-amb" data-act="newsearch">New</button><button type="button" class="exp-amb" data-act="nyi" data-what="Saved searches">Open</button><button type="button" class="exp-amb" data-act="nyi" data-what="Sharing">Share</button><button type="button" class="exp-amb" data-act="nyi" data-what="Alert rules from Discover">Alerts</button><button type="button" class="exp-amb" data-act="nyi" data-what="Inspect">Inspect</button>';
        h += ui.mode === 'esql' ? '<button type="button" class="exp-amb exp-amb-esql" data-act="mode" data-v="kql">Switch to classic</button>' : '<button type="button" class="exp-amb exp-amb-esql" data-act="mode" data-v="esql">' + ic('code', 'exp-ic-s') + ' Try ES|QL</button>';
        return h + '<button type="button" class="exp-amb exp-amb-save" data-act="nyi" data-what="Saving searches">' + ic('save', 'exp-ic-s') + ' Save</button>';
      }
      return '<button type="button" class="exp-amb" data-act="nyi" data-what="Adding integrations">' + ic('plus', 'exp-ic-s') + ' Add integrations</button>';
    }
    function header() {
      var h = '<div class="exp-scnbar"><span><strong>' + esc(scn.title || sid) + '</strong> · <a href="' + esc(T.href('explore', { back: params.back })) + '">Change scenario</a></span><span class="exp-grow"></span><span class="exp-clock" title="All times are shown in UTC. The scenario clock is fixed.">' + ic('clock') + ' Scenario time ' + esc(E.fmt(NOW).slice(0, -4)) + ' UTC</span></div>';
      h += '<div class="exp-hdr1"><span class="exp-brand">' + ic('mark', 'exp-mark') + 'Kestrel Explore</span><button type="button" class="exp-gsearch" data-act="nyi" data-what="Global search">' + ic('search') + '<span>Find apps, content, and more.</span><kbd>/</kbd></button><span class="exp-grow"></span><button type="button" class="exp-hbtn" data-act="nyi" data-what="Help" aria-label="Help menu">' + ic('help') + '</button><button type="button" class="exp-hbtn" data-act="nyi" data-what="News feed" aria-label="News feed">' + ic('news') + '</button><span class="exp-avatar" title="analyst">a</span></div>';
      h += '<div class="exp-hdr2"><button type="button" class="exp-hbtn exp-navbtn" data-act="gnav" aria-label="Toggle primary navigation" aria-expanded="' + ui.nav + '">' + ic('menu') + '</button><nav class="exp-crumbs" aria-label="Breadcrumb">' + crumbs() + '</nav><span class="exp-grow"></span><div class="exp-appmenu">' + appMenu() + '</div></div>';
      return h;
    }
    function gnav() {
      if (!ui.nav) return '';
      var h = '<div class="exp-scrim" data-act="gnav"></div><nav class="exp-gnav" aria-label="Primary"><div class="exp-gnav-top"><button type="button" class="exp-gnav-home" data-act="nyi" data-what="Home">' + ic('mark', 'exp-mark') + 'Home</button><button type="button" class="exp-hbtn" data-act="gnav" aria-label="Close navigation">' + ic('x') + '</button></div><div class="exp-gnav-sec"><div class="exp-gnav-h">' + ic('history', 'exp-ic-s') + ' Recently viewed</div><button type="button" class="exp-gnav-it" data-act="nav" data-v="discover">Discover</button><button type="button" class="exp-gnav-it" data-act="nav" data-v="alerts">Alerts - Security</button></div>';
      GNAV.forEach(function (sec) {
        h += '<details class="exp-gnav-sec" open><summary class="exp-gnav-h">' + esc(sec[0]) + '</summary>';
        sec[1].forEach(function (it) {
          if (Array.isArray(it)) h += '<button type="button" class="exp-gnav-it' + (ui.view === it[1] || (it[1] === 'rules' && ui.view === 'rule') ? ' exp-on' : '') + '" data-act="nav" data-v="' + it[1] + '">' + esc(it[0]) + '</button>';
          else h += '<button type="button" class="exp-gnav-it" data-act="nyi" data-what="' + esc(it) + '">' + esc(it) + '</button>';
        });
        h += '</details>';
      });
      return h + '<div class="exp-gnav-foot"><button type="button" class="exp-gnav-it" data-act="nyi" data-what="Docking the navigation">Dock navigation</button></div></nav>';
    }
    function snav() {
      var h = '<nav class="exp-snav" aria-label="Security"><div class="exp-snav-t">' + ic('shield', 'exp-ic-s') + ' Security</div>';
      SNAV.forEach(function (it) {
        var on = it[1] && (ui.view === it[1] || (it[1] === 'rules' && ui.view === 'rule'));
        h += '<button type="button" class="exp-snav-it' + (on ? ' exp-on' : '') + '" data-act="' + (it[1] ? 'nav' : 'nyi') + '" data-v="' + (it[1] || '') + '" data-what="' + esc(it[0]) + '">' + esc(it[0]) + '</button>';
      });
      return h + '<span class="exp-grow"></span><button type="button" class="exp-snav-it" data-act="nyi" data-what="Get started">Get started</button><button type="button" class="exp-snav-it" data-act="nyi" data-what="Manage">Manage</button></nav>';
    }

    function timePicker(o, pfx) {
      var lbl = E.rangeLabel(o.from, o.to);
      var h = '<div class="exp-time"><button type="button" class="exp-tqs" data-act="pop" data-v="' + pfx + 'time" aria-label="Date quick select">' + ic('cal') + ic('down', 'exp-ic-xs') + '</button>';
      if (o.showDates || !lbl) h += '<button type="button" class="exp-tdate" data-act="pop" data-v="' + pfx + 'date" data-w="from">' + esc(E.timeText(o.from, NOW)) + '</button><span class="exp-tarrow">&rarr;</span><button type="button" class="exp-tdate" data-act="pop" data-v="' + pfx + 'date" data-w="to">' + esc(E.timeText(o.to, NOW)) + '</button>';
      else h += '<span class="exp-tlabel">' + esc(lbl) + '</span><button type="button" class="exp-tshow" data-act="showdates" data-v="' + pfx + '">Show dates</button>';
      return h + '</div>';
    }
    function pills(list, pfx) {
      var h = '';
      list.forEach(function (f, i) {
        h += '<span class="exp-pill' + (f.negate ? ' exp-pill-neg' : '') + (f.disabled ? ' exp-pill-off' : '') + '"><button type="button" class="exp-pill-b" data-act="pop" data-v="' + pfx + 'pill" data-i="' + i + '" title="' + esc(E.filterLabel(f)) + '">' + (f.negate ? '<span class="exp-pill-not">NOT </span>' : '') + esc(E.filterLabel(f).replace(/^NOT /, '')) + '</button><button type="button" class="exp-pill-x" data-act="pillx" data-v="' + pfx + '" data-i="' + i + '" aria-label="Delete ' + esc(E.filterLabel(f)) + '">' + ic('x') + '</button></span>';
      });
      return h;
    }
    function errorPanel(title, msg, q, pos) {
      var h = '<div class="exp-errpanel" role="alert"><div class="exp-err-t">' + ic('help') + ' ' + esc(title) + '</div><pre class="exp-err-m">' + esc(msg);
      if (q != null && pos != null && q.indexOf('\n') < 0) h += '\n' + esc(q) + '\n' + ' '.repeat(Math.max(0, pos)) + '^';
      return h + '</pre></div>';
    }

    function queryRow() {
      var D = dv(), h = '<div class="exp-qrow">';
      if (ui.mode === 'esql') {
        h += '<span class="exp-dvbtn exp-dvbtn-esql">ES|QL</span>';
        h += '<div class="exp-esqlwrap"><div class="exp-esqlbox' + (ui.esqlErr ? ' exp-qbad' : '') + '"><div class="exp-lnums" aria-hidden="true">' + ui.esqlDraft.split('\n').map(function (x, i) { return '<span>' + (i + 1) + '</span>'; }).join('') + '</div><textarea class="exp-esql" data-inp="esql" rows="' + Math.min(10, Math.max(3, ui.esqlDraft.split('\n').length)) + '" spellcheck="false" autocomplete="off" aria-label="ES|QL query">' + esc(ui.esqlDraft) + '</textarea></div>';
        h += '<div class="exp-esqlfoot"><span>' + ui.esqlDraft.split('\n').length + ' line' + (ui.esqlDraft.split('\n').length === 1 ? '' : 's') + '</span>' + (ui.esqlErr ? '<span class="exp-esqlerrs">1 error</span>' : '') + '<span class="exp-grow"></span><button type="button" class="exp-lnk" data-act="pop" data-v="history">' + ic('history', 'exp-ic-s') + ' Recent queries</button><button type="button" class="exp-lnk" data-act="pop" data-v="esqldoc">' + ic('doc', 'exp-ic-s') + ' Documentation</button><span class="exp-kbd-hint">Run query <kbd>Ctrl</kbd> + <kbd>Enter</kbd></span></div></div>';
      } else {
        h += '<button type="button" class="exp-dvbtn" data-act="pop" data-v="dv" aria-label="Data view">' + ic('down', 'exp-ic-xs exp-dvdown') + '<span class="exp-dvlbl">Data view</span><span class="exp-dvname">' + esc(D.name) + '</span></button>';
        h += '<div class="exp-qbox' + (ui.qErr ? ' exp-qbad' : '') + '"><button type="button" class="exp-qmenu" data-act="pop" data-v="qmenu" aria-label="Show saved query and filter menu">' + ic('filter') + ic('down', 'exp-ic-xs') + '</button><input type="text" class="exp-q" data-inp="q" value="' + esc(ui.qDraft) + '" placeholder="Filter your data using KQL syntax" aria-label="Search with KQL" spellcheck="false" autocomplete="off"><button type="button" class="exp-qlang" data-act="pop" data-v="lang">KQL</button><button type="button" class="exp-qadd" data-act="pop" data-v="addf" aria-label="Add filter" title="Add filter">' + ic('plus') + '</button></div>';
      }
      h += timePicker(ui, '');
      var dirty = ui.mode === 'esql' ? ui.esqlDraft !== ui.esql || !ui.esqlRes : ui.qDraft !== ui.q;
      h += '<button type="button" class="exp-update' + (dirty ? ' exp-update-dirty' : '') + '" data-act="apply">' + ic(ui.mode === 'esql' ? 'play' : 'refresh') + ' <span>' + (ui.mode === 'esql' ? 'Run' : dirty ? 'Update' : 'Refresh') + '</span></button></div>';
      if (ui.mode !== 'esql' && ui.filters.length) h += '<div class="exp-frow">' + pills(ui.filters, '') + '</div>';
      return h;
    }

    function fieldsSidebar(res, cols, esqlCols) {
      var D = dv(), seen = {}, selected = ui.mode === 'esql' ? [] : (ui.cols[ui.dv] || []);
      var all;
      if (esqlCols) { all = esqlCols.map(function (c) { return { name: c.name, type: c.type }; }); all.forEach(function (c) { seen[c.name] = 1; }); }
      else {
        res.forEach(function (d) { for (var k in d.f) seen[k] = (seen[k] || 0) + 1; });
        all = Object.keys(D.types).sort().map(function (k) { return { name: k, type: D.types[k] }; });
      }
      var q = ui.fieldQ.toLowerCase();
      var match = function (f) { return !q || f.name.toLowerCase().indexOf(q) >= 0; };
      var avail = all.filter(function (f) { return seen[f.name] && selected.indexOf(f.name) < 0 && match(f); });
      var empty = esqlCols ? [] : all.filter(function (f) { return !seen[f.name] && match(f); });
      var meta = esqlCols ? [] : ['_id', '_index', '_score', '_source'].filter(function (k) { return !q || k.indexOf(q) >= 0; });
      var popular = esqlCols ? [] : ['host.name', 'user.name', 'event.code', 'kibana.alert.rule.name'].filter(function (k) { return seen[k] && D.types[k] && selected.indexOf(k) < 0 && match({ name: k }); });
      function item(f, sel) {
        return '<li class="exp-fitem' + (ui.pop && ui.pop.kind === 'field' && ui.pop.f === f.name ? ' exp-fitem-on' : '') + '">' + token(esqlCols ? f.type : D.types[f.name]) + '<button type="button" class="exp-fname" data-act="pop" data-v="field" data-f="' + esc(f.name) + '" title="' + esc(f.name) + '">' + esc(f.name) + '</button>' + (esqlCols ? '' : '<button type="button" class="exp-fadd' + (sel ? ' exp-fadd-on' : '') + '" data-act="' + (sel ? 'colx' : 'coladd') + '" data-f="' + esc(f.name) + '" aria-label="' + (sel ? 'Remove field from table' : 'Add field as column') + ': ' + esc(f.name) + '" title="' + (sel ? 'Remove field from table' : 'Add field as column') + '">' + ic(sel ? 'x' : 'plus') + '</button>') + '</li>';
      }
      function sec(key, title, list, sel, open) {
        if (!list.length && key !== 'avail') return '';
        var isOpen = ui.secOpen[key] != null ? ui.secOpen[key] : open;
        return '<details class="exp-fsec"' + (isOpen ? ' open' : '') + ' data-sec="' + key + '"><summary><span class="exp-fsec-t">' + esc(title) + '</span><span class="exp-badge">' + list.length + '</span></summary><ul class="exp-flist">' + list.map(function (f) { return item(typeof f === 'string' ? { name: f, type: 'keyword' } : f, sel); }).join('') + '</ul></details>';
      }
      var h = '<aside class="exp-side' + (ui.side ? ' exp-side-open' : '') + '" aria-label="Fields"><div class="exp-side-top"><div class="exp-fsearch">' + ic('search', 'exp-ic-s') + '<input type="search" data-inp="fieldq" value="' + esc(ui.fieldQ) + '" placeholder="Search field names" aria-label="Search field names"></div><button type="button" class="exp-ftype" data-act="nyi" data-what="Filter by type">' + ic('filter', 'exp-ic-s') + '<span class="exp-badge">0</span></button></div><div class="exp-side-scroll">';
      if (esqlCols) h += sec('avail', 'Available fields', avail, false, true);
      else {
        if (selected.length) h += sec('sel', 'Selected fields', selected.map(function (k) { return { name: k, type: D.types[k] }; }).filter(match), true, true);
        h += sec('pop', 'Popular fields', popular.map(function (k) { return { name: k }; }), false, true);
        h += sec('avail', 'Available fields', avail, false, true);
        h += sec('empty', 'Empty fields', empty, false, false);
        h += sec('meta', 'Meta fields', meta.map(function (k) { return { name: k }; }), false, false);
      }
      return h + '</div><button type="button" class="exp-addfield" data-act="nyi" data-what="Adding runtime fields">' + ic('plus', 'exp-ic-s') + ' Add a field</button></aside>';
    }

    function histogram(docs, r, opt) {
      opt = opt || {};
      var split = ui.breakdown || '', keys = null, series = null;
      if (split) {
        var tp = E.top(docs, split, 5);
        keys = tp.map(function (x) { return x[0]; });
        series = keys.map(function (k, i) { return { k: k, label: k, color: E.PALETTE[i] }; });
        series.push({ k: '__other__', label: 'Other', color: '#D3DAE6' });
      }
      var hs = E.hist(docs, r[0], r[1], split || null, keys, ui.interval === 'auto' ? null : ui.interval);
      return { hs: hs, svg: bars(hs, series, { label: 'Document count over time', w: opt.w || chartW(300), h: opt.h || 150 }) };
    }
    function chartW(side) { var w = host.clientWidth || 1000; return Math.max(320, Math.min(1200, w - (w > 900 ? side : 40))); }
    function bars(hs, series, opt) {
      opt = opt || {};
      var W = opt.w || 640, H = opt.h || 160, L = 42, B = 22, R = 6, Tp = 8;
      var max = 0;
      hs.buckets.forEach(function (b) { if (b.n > max) max = b.n; });
      var step = max <= 5 ? 1 : max <= 10 ? 2 : max <= 25 ? 5 : max <= 50 ? 10 : max <= 100 ? 20 : max <= 250 ? 50 : max <= 500 ? 100 : max <= 1000 ? 200 : max <= 2500 ? 500 : 1000;
      var top = Math.max(step, Math.ceil(max / step) * step), n = hs.buckets.length, bw = (W - L - R) / Math.max(1, n), span = hs.to - hs.from;
      var h = '<svg class="exp-bars" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="' + esc(opt.label || 'Histogram') + '">';
      for (var y = 0; y <= top; y += step) { var yy = Tp + (H - Tp - B) * (1 - y / top); h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '" class="exp-gridl"/><text x="' + (L - 5) + '" y="' + (yy + 3).toFixed(1) + '" text-anchor="end" class="exp-axis">' + y + '</text>'; }
      var every = Math.max(1, Math.ceil(n / 8));
      hs.buckets.forEach(function (b, i) {
        var x = L + i * bw, base = H - B;
        if (b.n) {
          if (series) {
            series.forEach(function (s) {
              var c = b.by[s.k] || 0;
              if (!c) return;
              var hh = (H - Tp - B) * c / top;
              base -= hh;
              h += '<rect x="' + (x + bw * 0.08).toFixed(1) + '" y="' + base.toFixed(1) + '" width="' + Math.max(1, bw * 0.84).toFixed(1) + '" height="' + hh.toFixed(1) + '" fill="' + s.color + '" class="exp-clk" data-act="zoom" data-a="' + b.t + '" data-b="' + (b.t + hs.iv.ms - 1) + '"><title>' + esc(E.fmt(b.t) + '\n' + s.label + ': ' + c) + '</title></rect>';
            });
          } else {
            var hh2 = (H - Tp - B) * b.n / top;
            h += '<rect x="' + (x + bw * 0.08).toFixed(1) + '" y="' + (base - hh2).toFixed(1) + '" width="' + Math.max(1, bw * 0.84).toFixed(1) + '" height="' + hh2.toFixed(1) + '" fill="#54B399" class="exp-clk" data-act="zoom" data-a="' + b.t + '" data-b="' + (b.t + hs.iv.ms - 1) + '"><title>' + esc(E.fmt(b.t) + '\nCount: ' + b.n) + '</title></rect>';
          }
        }
        if (i % every === 0) h += '<text x="' + (x + bw / 2).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle" class="exp-axis">' + esc(E.fmtShort(b.t, span)) + '</text>';
      });
      h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + (H - B) + '" y2="' + (H - B) + '" class="exp-basel"/></svg>';
      if (series) h += '<ul class="exp-legend">' + series.map(function (s) { return '<li><span class="exp-sw" style="background:' + s.color + '"></span>' + esc(s.label) + '</li>'; }).join('') + '</ul>';
      return h;
    }
    function pager(cur, pages, act) {
      var h = '<button type="button" class="exp-pg" data-act="' + act + '" data-v="' + (cur - 1) + '"' + (cur <= 0 ? ' disabled' : '') + ' aria-label="Previous page">' + ic('left', 'exp-ic-s') + '</button>';
      var from = Math.max(0, Math.min(cur - 2, pages - 5)), to = Math.min(pages, from + 5);
      for (var i = from; i < to; i++) h += '<button type="button" class="exp-pg' + (i === cur ? ' exp-pg-on' : '') + '" data-act="' + act + '" data-v="' + i + '"' + (i === cur ? ' aria-current="page"' : '') + '>' + (i + 1) + '</button>';
      return h + '<button type="button" class="exp-pg" data-act="' + act + '" data-v="' + (cur + 1) + '"' + (cur >= pages - 1 ? ' disabled' : '') + ' aria-label="Next page">' + ic('right', 'exp-ic-s') + '</button>';
    }
    function valText(d, f) {
      if (f === '_id') return d._id;
      if (f === '_index') return d._index;
      if (f === dv().timeField || (dv().types[f] === 'date')) { var L0 = E.leaves(d, f); return L0.length ? E.fmt(E.parseDate(L0[0])) : ''; }
      return E.leaves(d, f).map(String).join(', ');
    }
    function summary(d) {
      var keys = Object.keys(d.f).filter(function (k) { return k !== dv().timeField; }).sort();
      var h = '';
      keys.forEach(function (k) { h += '<span class="exp-sk">' + esc(k) + '</span><span class="exp-sv">' + esc(dv().types[k] === 'date' ? E.fmt(E.parseDate(d.f[k])) : Array.isArray(d.f[k]) ? d.f[k].join(', ') : d.f[k]) + '</span> '; });
      h += '<span class="exp-sk">_id</span><span class="exp-sv">' + esc(d._id) + '</span> <span class="exp-sk">_index</span><span class="exp-sv">' + esc(d._index) + '</span>';
      return h;
    }
    function cellActs(i, f, kind) {
      return '<span class="exp-cact"><button type="button" class="exp-cbtn" data-act="cellfor" data-k="' + kind + '" data-i="' + i + '" data-f="' + esc(f) + '" aria-label="Filter for this value" title="Filter for this value">' + ic('plusc') + '</button><button type="button" class="exp-cbtn" data-act="cellout" data-k="' + kind + '" data-i="' + i + '" data-f="' + esc(f) + '" aria-label="Filter out this value" title="Filter out this value">' + ic('minusc') + '</button></span>';
    }

    function viewDiscover() {
      mark('discover');
      var h = guideBox() + queryRow();
      if (ui.mode === 'esql') return h + esqlBody();
      var D = dv(), res, err = '';
      if (ui.qErr) err = ui.qErr;
      try { res = docsResult(); } catch (e) { res = []; err = e.message; }
      var cols = (ui.cols[ui.dv] || []).filter(function (c) { return D.types[c] || c === '_id' || c === '_index'; });
      h += '<div class="exp-dbody">' + fieldsSidebar(res, cols) + '<section class="exp-dmain">';
      h += '<button type="button" class="exp-sidetoggle" data-act="side">' + ic('list', 'exp-ic-s') + (ui.side ? ' Hide fields' : ' Fields') + '</button>';
      if (err) return h + errorPanel('We couldn\'t search your data', (/^(Expected|failed)/.test(err) ? 'KQLSyntaxError: ' : '') + err, ui.qDraft, ui.qErrPos) + '</section></div>';
      var unknown = [];
      try { if (ui.q) unknown = E.unknownFields(E.parse(ui.q), D); } catch (e2) { unknown = []; }
      var r = range();
      h += '<div class="exp-hitsbar"><span class="exp-hits"><strong>' + nf(res.length) + '</strong> ' + (res.length === 1 ? 'hit' : 'hits') + '</span><span class="exp-grow"></span>';
      if (D.timeField) h += '<label class="exp-sel"><span class="exp-sr">Interval</span><select data-inp="interval" aria-label="Interval"><option value="auto"' + (ui.interval === 'auto' ? ' selected' : '') + '>Auto</option>' + [['s', 'Second'], ['m', 'Minute'], ['h', 'Hour'], ['d', 'Day'], ['w', 'Week']].map(function (o) { return '<option value="' + o[0] + '"' + (ui.interval === o[0] ? ' selected' : '') + '>' + o[1] + '</option>'; }).join('') + '</select></label><label class="exp-sel"><span class="exp-sr">Break down by</span><select data-inp="breakdown" aria-label="Break down by"><option value="">Break down by</option>' + Object.keys(D.types).filter(function (k) { return E.STRINGY[D.types[k]] && D.types[k] !== 'text' && D.types[k] !== 'wildcard'; }).sort().map(function (k) { return '<option' + (ui.breakdown === k ? ' selected' : '') + '>' + esc(k) + '</option>'; }).join('') + '</select></label><button type="button" class="exp-hbtn" data-act="chart" aria-label="' + (ui.chart ? 'Hide chart' : 'Show chart') + '" title="' + (ui.chart ? 'Hide chart' : 'Show chart') + '">' + ic('chart') + '</button>';
      h += '</div>';
      if (unknown.length) h += '<div class="exp-callout exp-callout-w">' + esc(unknown.join(', ')) + (unknown.length === 1 ? ' is' : ' are') + ' not a field in the ' + esc(D.name) + ' data view, so ' + (unknown.length === 1 ? 'that part' : 'those parts') + ' of the query match nothing. Check the spelling in the field list.</div>';
      if (D.timeField && ui.chart) {
        var hg = histogram(res, r);
        h += '<div class="exp-chart">' + hg.svg + '<div class="exp-chartcap exp-muted exp-small">' + esc(E.fmt(r[0])) + ' - ' + esc(E.fmt(r[1])) + ' (interval: ' + (ui.interval === 'auto' ? 'Auto - ' : '') + esc(hg.hs.iv.name) + ')' + (hg.hs.iv.scaled ? '. This interval creates too many buckets; scaled to ' + esc(hg.hs.iv.name) + '.' : '') + '</div></div>';
      }
      h += '<div class="exp-tabs" role="tablist"><button type="button" role="tab" class="exp-tab' + (ui.tab === 'documents' ? ' exp-tab-on' : '') + '" data-act="dtab" data-v="documents" aria-selected="' + (ui.tab === 'documents') + '">Documents (' + nf(res.length) + ')</button><button type="button" role="tab" class="exp-tab" data-act="nyi" data-what="Log pattern analysis" aria-selected="false">Patterns</button><button type="button" role="tab" class="exp-tab' + (ui.tab === 'stats' ? ' exp-tab-on' : '') + '" data-act="dtab" data-v="stats" aria-selected="' + (ui.tab === 'stats') + '">Field statistics</button></div>';
      if (ui.tab === 'stats') return h + fieldStats(res) + '</section></div>';
      var list = sortDocs(res), sample = list.slice(0, ui.sample), pages = Math.max(1, Math.ceil(sample.length / ui.per));
      if (ui.page >= pages) ui.page = pages - 1;
      var rows = sample.slice(ui.page * ui.per, ui.page * ui.per + ui.per);
      var tf = D.timeField;
      h += '<div class="exp-gridbar"><button type="button" class="exp-lnk" data-act="pop" data-v="cols">' + ic('cols', 'exp-ic-s') + ' Columns <span class="exp-badge">' + ((tf ? 1 : 0) + (cols.length || 1)) + '</span></button><button type="button" class="exp-lnk" data-act="pop" data-v="sortpop">' + ic('sortd', 'exp-ic-s') + ' Sort fields <span class="exp-badge">1</span></button><span class="exp-grow"></span><button type="button" class="exp-hbtn" data-act="pop" data-v="display" aria-label="Display options" title="Display options">' + ic('gear') + '</button><button type="button" class="exp-hbtn" data-act="nyi" data-what="Full screen" aria-label="Full screen" title="Full screen">' + ic('full') + '</button></div>';
      var gcols = (tf ? [tf] : []).concat(cols.length ? cols : ['__doc']);
      h += '<div class="exp-tscroll"><table class="exp-grid"><thead><tr><th class="exp-gctl"><span class="exp-sr">Expand</span></th>' + gcols.map(function (f, ci) {
        var lbl = f === '__doc' ? 'Summary' : f;
        var sorted = (ui.sort.f || tf) === f;
        return '<th class="' + (f === '__doc' ? 'exp-gdoc' : '') + '"><button type="button" class="exp-th" data-act="pop" data-v="colhead" data-f="' + esc(f) + '" data-c="' + ci + '">' + esc(lbl) + (sorted && f !== '__doc' ? ic(ui.sort.dir === 'asc' ? 'arrowu' : 'arrowd', 'exp-ic-s exp-sorti') : '') + ic('down', 'exp-ic-xs exp-thdown') + '</button></th>';
      }).join('') + '</tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="' + (gcols.length + 1) + '" class="exp-empty"><strong>No results match your search criteria</strong><br>Expand your time range, adjust your query or remove filters.</td></tr>';
      rows.forEach(function (d) {
        h += '<tr' + (ui.fly && ui.fly.kind === 'doc' && ui.fly.i === d.i ? ' class="exp-rowon"' : '') + '><td class="exp-gctl"><button type="button" class="exp-ibtn" data-act="inspect" data-i="' + d.i + '" aria-label="Toggle dialog with details" title="Toggle dialog with details">' + ic('expand') + '</button></td>' + gcols.map(function (f) {
          if (f === '__doc') return '<td class="exp-gdoc"><div class="exp-sum">' + summary(d) + '</div></td>';
          var v = valText(d, f);
          return '<td class="exp-cell' + (f === tf ? ' exp-nowrap' : '') + '"><span class="exp-cv">' + (v === '' ? '<span class="exp-dash">-</span>' : esc(v)) + '</span>' + (v !== '' && f !== '_id' && f !== '_index' ? cellActs(d.i, f, 'doc') : '') + '</td>';
        }).join('') + '</tr>';
      });
      h += '</tbody></table></div>';
      h += '<div class="exp-pager"><label class="exp-muted exp-small">Rows per page: <select data-inp="per">' + [25, 50, 100].map(function (n) { return '<option' + (n === ui.per ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label><span class="exp-grow"></span>' + pager(ui.page, pages, 'page') + '</div>';
      if (res.length > ui.sample) h += '<p class="exp-samplenote">Search results are limited to ' + nf(ui.sample) + ' documents. Add more search terms to narrow your search, or raise the sample size in Display options.</p>';
      return h + '</section></div>';
    }
    function fieldStats(res) {
      var D = dv(), keys = Object.keys(D.types).sort();
      var h = '<div class="exp-tscroll"><table class="exp-table"><thead><tr><th>Type</th><th>Name</th><th>Documents (%)</th><th>Distinct values</th><th>Top values</th></tr></thead><tbody>';
      keys.forEach(function (k) {
        var tp = E.top(res, k);
        if (!tp.withField) return;
        h += '<tr><td>' + token(D.types[k]) + '</td><td class="exp-mono">' + esc(k) + '</td><td>' + nf(tp.withField) + ' (' + (100 * tp.withField / Math.max(1, res.length)).toFixed(1) + '%)</td><td>' + nf(tp.length) + '</td><td class="exp-small">' + tp.slice(0, 3).map(function (x) { return esc(x[0].length > 40 ? x[0].slice(0, 40) + '…' : x[0]) + ' <span class="exp-muted">(' + x[1] + ')</span>'; }).join('<br>') + '</td></tr>';
      });
      return h + '</tbody></table></div>';
    }

    function runEsql() {
      var q = ui.esqlDraft, r = range();
      ui.esql = q;
      try {
        var res = E.esql.run(q, { indices: X.indices, from: r[0], to: r[1], now: NOW });
        ui.esqlRes = res; ui.esqlErr = ''; ui.esqlPos = null; ui.page = 0;
        mark('esql');
        if (res.stats) mark('stats');
        log('esql', q.replace(/\s+/g, ' '));
        st.hist = [q].concat(st.hist.filter(function (x) { return x !== q; })).slice(0, 10); save();
      } catch (e) {
        ui.esqlRes = null; ui.esqlErr = E.esql.errorText(e, q); ui.esqlPos = e.pos;
        log('esql error', q.replace(/\s+/g, ' ') + ' -> ' + e.message);
      }
    }
    function esqlBody() {
      var h = '';
      if (ui.esqlErr) return h + errorPanel('Unable to run the query', ui.esqlErr);
      var res = ui.esqlRes;
      if (!res) return h + '<div class="exp-callout">Write an ES|QL query and select <strong>Run</strong>. Every query in this lab starts with <code>FROM</code> and an index pattern, for example <code>FROM logs-* | LIMIT 10</code>. The time picker also applies when the index has an <code>@timestamp</code> field.</div>';
      var docsRows = res.rows.filter(function (r) { return r.__d; }).map(function (r) { return r.__d; });
      var showDocCol = !res.stats && res.columns.length > 12;
      h += '<div class="exp-dbody">' + fieldsSidebar([], null, res.columns) + '<section class="exp-dmain"><button type="button" class="exp-sidetoggle" data-act="side">' + ic('list', 'exp-ic-s') + (ui.side ? ' Hide fields' : ' Fields') + '</button>';
      h += '<div class="exp-hitsbar"><span class="exp-hits"><strong>' + nf(res.rows.length) + '</strong> ' + (res.rows.length === 1 ? 'result' : 'results') + '</span><span class="exp-grow"></span><span class="exp-muted exp-small">' + esc(res.indices.join(', ')) + (res.timeFiltered ? ' · time picker applied to @timestamp' : ' · no @timestamp, time picker not applied') + '</span></div>';
      if (res.warning) h += '<div class="exp-callout exp-callout-w">' + esc(res.warning) + '</div>';
      if (!res.stats && docsRows.length && res.timeFiltered && ui.chart) { var r = range(); h += '<div class="exp-chart">' + histogram(docsRows, r).svg + '</div>'; }
      if (res.stats) h += statsChart(res);
      var cols = showDocCol ? (res.columns.some(function (c) { return c.name === '@timestamp'; }) ? ['@timestamp', '__doc'] : ['__doc']) : res.columns.map(function (c) { return c.name; });
      var types = {}; res.columns.forEach(function (c) { types[c.name] = c.type; });
      var pages = Math.max(1, Math.ceil(res.rows.length / ui.per));
      if (ui.page >= pages) ui.page = pages - 1;
      var rows = res.rows.slice(ui.page * ui.per, ui.page * ui.per + ui.per);
      h += '<div class="exp-gridbar"><span class="exp-muted exp-small">' + res.columns.length + ' column' + (res.columns.length === 1 ? '' : 's') + '</span><span class="exp-grow"></span><button type="button" class="exp-hbtn" data-act="nyi" data-what="Full screen" aria-label="Full screen">' + ic('full') + '</button></div>';
      h += '<div class="exp-tscroll"><table class="exp-grid"><thead><tr><th class="exp-gctl"><span class="exp-sr">Expand</span></th>' + cols.map(function (c) { return '<th class="' + (c === '__doc' ? 'exp-gdoc' : '') + '"><span class="exp-th exp-th-static">' + (c === '__doc' ? 'Summary' : token(types[c]) + ' ' + esc(c)) + '</span></th>'; }).join('') + '</tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="' + (cols.length + 1) + '" class="exp-empty"><strong>No results match your search criteria</strong><br>Check the WHERE conditions (values are case-sensitive) and the time range.</td></tr>';
      rows.forEach(function (row, ri) {
        var idx = ui.page * ui.per + ri;
        h += '<tr><td class="exp-gctl"><button type="button" class="exp-ibtn" data-act="inspectrow" data-r="' + idx + '" aria-label="Toggle dialog with details" title="Toggle dialog with details">' + ic('expand') + '</button></td>' + cols.map(function (c) {
          if (c === '__doc') {
            var hh = '';
            res.columns.forEach(function (cc) { if (cc.name === '@timestamp' || row[cc.name] == null) return; hh += '<span class="exp-sk">' + esc(cc.name) + '</span><span class="exp-sv">' + esc(E.esql.fmtValue(row[cc.name], cc.type)) + '</span> '; });
            return '<td class="exp-gdoc"><div class="exp-sum">' + hh + '</div></td>';
          }
          var v = row[c], txt = E.esql.fmtValue(v, types[c]);
          return '<td class="exp-cell' + (types[c] === 'date' ? ' exp-nowrap' : '') + (E.esql.normType(types[c]) === 'long' || types[c] === 'double' || types[c] === 'integer' ? ' exp-num' : '') + '"><span class="exp-cv">' + (v == null ? '<span class="exp-dash">null</span>' : esc(txt)) + '</span>' + (v != null && !Array.isArray(v) ? cellActs(idx, c, 'row') : '') + '</td>';
        }).join('') + '</tr>';
      });
      h += '</tbody></table></div><div class="exp-pager"><label class="exp-muted exp-small">Rows per page: <select data-inp="per">' + [25, 50, 100].map(function (n) { return '<option' + (n === ui.per ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label><span class="exp-grow"></span>' + pager(ui.page, pages, 'page') + '</div>';
      return h + '</section></div>';
    }
    function statsChart(res) {
      var num = res.columns.filter(function (c) { return /^(long|integer|double)$/.test(c.type); });
      var grp = res.columns.filter(function (c) { return !/^(long|integer|double)$/.test(c.type); });
      if (!num.length || grp.length !== 1 || res.rows.length < 1 || res.rows.length > 50 || !ui.chart) return '';
      var nc = num[0].name, gc = grp[0].name, max = 0;
      res.rows.forEach(function (r) { if (Number(r[nc]) > max) max = Number(r[nc]); });
      if (!max) return '';
      var rows = res.rows.slice(0, 20);
      var h = '<div class="exp-chart exp-hbars" role="img" aria-label="' + esc(nc + ' by ' + gc) + '"><div class="exp-small exp-muted">' + esc(nc) + ' by ' + esc(gc) + (res.rows.length > 20 ? ' (first 20 rows)' : '') + '</div>';
      rows.forEach(function (r) { var v = Number(r[nc]) || 0; h += '<div class="exp-hbar"><span class="exp-hbar-l" title="' + esc(E.esql.fmtValue(r[gc], grp[0].type)) + '">' + esc(E.esql.fmtValue(r[gc], grp[0].type)) + '</span><span class="exp-hbar-t"><span style="width:' + (100 * v / max).toFixed(1) + '%"></span></span><span class="exp-hbar-n">' + esc(E.esql.fmtValue(r[nc], num[0].type)) + '</span></div>'; });
      return h + '</div>';
    }

    function alertResults(extra) {
      var r = range(ui.al), A = ui.al, S = alertSchema();
      var list = E.search(ALERTS, { query: A.q, schema: S, now: NOW, from: r[0], to: r[1], filters: extra || [] });
      return list;
    }
    function alertFiltered(base, skip) {
      var A = ui.al;
      return base.filter(function (d) {
        var f = d.f;
        if (skip !== 'status' && A.status !== 'all' && f['kibana.alert.workflow_status'] !== A.status) return false;
        if (skip !== 'sev' && A.sev.length && A.sev.indexOf(f['kibana.alert.severity']) < 0) return false;
        if (skip !== 'host' && A.host.length && A.host.indexOf(f['host.name'] || '(empty)') < 0) return false;
        if (skip !== 'user' && A.user.length && A.user.indexOf(f['user.name'] || '(empty)') < 0) return false;
        if (skip !== 'rule' && A.rule && f['kibana.alert.rule.name'] !== A.rule) return false;
        return true;
      });
    }
    function sevBadge(s) { var x = E.sevInfo(s); return '<span class="exp-sev"><span class="exp-dot" style="background:' + x.color + '"></span>' + esc(x.name) + '</span>'; }
    function statusBadge(s) { return '<span class="exp-st exp-st-' + esc(s) + '">' + esc(s.charAt(0).toUpperCase() + s.slice(1)) + '</span>'; }
    function viewAlerts() {
      mark('alerts');
      var A = ui.al, err = '', base;
      try { base = alertResults(); } catch (e) { base = []; err = e.message; }
      var list = alertFiltered(base);
      var h = guideBox() + '<div class="exp-phead"><h1 class="exp-h1">Alerts</h1><span class="exp-grow"></span><button type="button" class="exp-btn" data-act="nyi" data-what="Alert assignees">Assignees ' + ic('down', 'exp-ic-xs') + '</button><button type="button" class="exp-btn" data-act="nav" data-v="rules">' + ic('gear', 'exp-ic-s') + ' Manage rules</button></div>';
      h += '<div class="exp-qrow"><div class="exp-qbox' + (A.qErr ? ' exp-qbad' : '') + '"><button type="button" class="exp-qmenu" data-act="nyi" data-what="Saved queries" aria-label="Saved queries">' + ic('filter') + ic('down', 'exp-ic-xs') + '</button><input type="text" class="exp-q" data-inp="aq" value="' + esc(A.qDraft) + '" placeholder="Filter your data using KQL syntax" aria-label="Filter alerts with KQL" spellcheck="false" autocomplete="off"><span class="exp-qlang exp-qlang-static">KQL</span></div>' + timePicker(A, 'a') + '<button type="button" class="exp-update' + (A.qDraft !== A.q ? ' exp-update-dirty' : '') + '" data-act="aapply">' + ic('refresh') + ' <span>' + (A.qDraft !== A.q ? 'Update' : 'Refresh') + '</span></button></div>';
      if (A.qErr || err) h += errorPanel('Invalid KQL query', 'KQLSyntaxError: ' + (A.qErr || err));
      var ctl = [['status', 'Status'], ['sev', 'Severity'], ['user', 'User'], ['host', 'Host']];
      h += '<div class="exp-ctls">' + ctl.map(function (c) {
        var v = c[0] === 'status' ? (A.status === 'all' ? 'Any' : A.status.charAt(0).toUpperCase() + A.status.slice(1)) : A[c[0]].length ? A[c[0]].length + ' selected' : 'Any';
        return '<button type="button" class="exp-ctl' + ((c[0] === 'status' && A.status !== 'all') || (c[0] !== 'status' && A[c[0]].length) ? ' exp-ctl-on' : '') + '" data-act="pop" data-v="ctl" data-c="' + c[0] + '"><span class="exp-ctl-l">' + c[1] + '</span><span class="exp-ctl-v">' + esc(v) + '</span>' + ic('down', 'exp-ic-xs') + '</button>';
      }).join('') + (A.rule ? '<span class="exp-pill"><button type="button" class="exp-pill-b" data-act="nyi" data-what="Editing this filter">kibana.alert.rule.name: ' + esc(A.rule) + '</button><button type="button" class="exp-pill-x" data-act="arulex" aria-label="Remove rule filter">' + ic('x') + '</button></span>' : '') + '</div>';
      h += '<section class="exp-panel exp-apanel"><div class="exp-achartbar"><div class="exp-bgroup" role="group" aria-label="Chart view">' + [['summary', 'Summary'], ['trend', 'Trend'], ['counts', 'Counts'], ['treemap', 'Treemap']].map(function (x) { return '<button type="button" class="exp-bg' + (A.chart === x[0] ? ' exp-bg-on' : '') + '" data-act="' + (x[0] === 'treemap' ? 'nyi' : 'achart') + '" data-v="' + x[0] + '" data-what="Treemap" aria-pressed="' + (A.chart === x[0]) + '">' + x[1] + '</button>'; }).join('') + '</div><span class="exp-grow"></span>' + (A.chart !== 'summary' && A.chart !== 'none' ? '<span class="exp-muted exp-small">Group by kibana.alert.rule.name</span>' : '') + '<button type="button" class="exp-hbtn" data-act="achart" data-v="' + (A.chart === 'none' ? 'summary' : 'none') + '" aria-label="' + (A.chart === 'none' ? 'Show charts' : 'Hide charts') + '">' + ic(A.chart === 'none' ? 'down' : 'minus') + '</button></div>';
      if (A.chart === 'summary') h += alertSummary(list);
      else if (A.chart === 'trend') { var r = range(A), rk = E.top(list, 'kibana.alert.rule.name', 6), keys = rk.map(function (x) { return x[0]; }); var hs = E.hist(list, r[0], r[1], 'kibana.alert.rule.name', keys); h += bars(hs, keys.map(function (k, i) { return { k: k, label: k, color: E.PALETTE[i] }; }).concat([{ k: '__other__', label: 'Other', color: '#D3DAE6' }]), { label: 'Alert trend by rule', w: chartW(120), h: 170 }); }
      else if (A.chart === 'counts') { var rc = E.top(list, 'kibana.alert.rule.name'); h += '<div class="exp-tscroll"><table class="exp-table"><thead><tr><th>kibana.alert.rule.name</th><th>Count of records</th></tr></thead><tbody>' + rc.map(function (x) { return '<tr><td>' + esc(x[0]) + '</td><td>' + nf(x[1]) + '</td></tr>'; }).join('') + '</tbody></table></div>'; }
      h += '</section>';
      h += alertTable(list);
      return h;
    }
    function alertSummary(list) {
      var sev = {}, h = '<div class="exp-asum">';
      list.forEach(function (d) { var s = d.f['kibana.alert.severity']; sev[s] = (sev[s] || 0) + 1; });
      var tot = list.length, C = 2 * Math.PI * 40, off = 0;
      var donut = '<svg class="exp-donut" viewBox="0 0 110 110" role="img" aria-label="Severity levels"><circle cx="55" cy="55" r="40" fill="none" stroke="#EEF0F3" stroke-width="14"/>';
      E.SEV.forEach(function (s) { var n = sev[s.k] || 0; if (!n || !tot) return; var len = C * n / tot; donut += '<circle cx="55" cy="55" r="40" fill="none" stroke="' + s.color + '" stroke-width="14" stroke-dasharray="' + len.toFixed(2) + ' ' + (C - len).toFixed(2) + '" stroke-dashoffset="' + (-off).toFixed(2) + '" transform="rotate(-90 55 55)"><title>' + esc(s.name + ': ' + n) + '</title></circle>'; off += len; });
      donut += '<text x="55" y="53" text-anchor="middle" class="exp-donut-n">' + nf(tot) + '</text><text x="55" y="68" text-anchor="middle" class="exp-donut-l">alerts</text></svg>';
      h += '<div class="exp-acard"><h3 class="exp-h3">Severity levels</h3><div class="exp-sevwrap">' + donut + '<table class="exp-table exp-table-c"><thead><tr><th>Severity</th><th>Alerts</th></tr></thead><tbody>' + E.SEV.slice().reverse().map(function (s) { return '<tr class="exp-clkrow" data-act="sevpick" data-v="' + s.k + '" tabindex="0"><td>' + sevBadge(s.k) + '</td><td>' + nf(sev[s.k] || 0) + '</td></tr>'; }).join('') + '</tbody></table></div></div>';
      var rn = E.top(list, 'kibana.alert.rule.name', 10);
      h += '<div class="exp-acard"><h3 class="exp-h3">Alerts by name</h3><div class="exp-tscroll exp-acard-sc"><table class="exp-table exp-table-c"><thead><tr><th>Rule name</th><th>Count</th></tr></thead><tbody>' + (rn.length ? rn.map(function (x) { return '<tr class="exp-clkrow" data-act="rulepick" data-v="' + esc(x[0]) + '" tabindex="0"><td class="exp-trunc" title="' + esc(x[0]) + '">' + esc(x[0]) + '<span class="exp-pbar"><span style="width:' + (100 * x[1] / Math.max(1, tot)).toFixed(1) + '%"></span></span></td><td>' + nf(x[1]) + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="exp-empty">No alerts</td></tr>') + '</tbody></table></div></div>';
      var th = E.top(list, 'host.name', 8), mx = th.length ? th[0][1] : 1;
      h += '<div class="exp-acard"><h3 class="exp-h3">Top alerts by <span class="exp-mono">host.name</span></h3>' + (th.length ? th.map(function (x) { return '<div class="exp-hbar"><span class="exp-hbar-l" title="' + esc(x[0]) + '">' + esc(x[0]) + '</span><span class="exp-hbar-t"><span style="width:' + (100 * x[1] / mx).toFixed(1) + '%"></span></span><span class="exp-hbar-n">' + nf(x[1]) + '</span></div>'; }).join('') : '<div class="exp-empty">No alerts</div>') + '</div>';
      return h + '</div>';
    }
    function alertTable(list) {
      var A = ui.al;
      var dir = A.sort.dir === 'asc' ? 1 : -1, sf = A.sort.f;
      if (sf !== '@timestamp' || A.sort.dir !== 'desc') list = list.slice().sort(function (a, b) { var x = sf === '@timestamp' ? a.t : sf === 'kibana.alert.risk_score' ? a.f[sf] : String(a.f[sf] || ''), y = sf === '@timestamp' ? b.t : sf === 'kibana.alert.risk_score' ? b.f[sf] : String(b.f[sf] || ''); return (x < y ? -1 : x > y ? 1 : 0) * dir || b.t - a.t; });
      var pages = Math.max(1, Math.ceil(list.length / A.per));
      if (A.page >= pages) A.page = pages - 1;
      var rows = list.slice(A.page * A.per, A.page * A.per + A.per);
      var nsel = Object.keys(A.sel).length;
      var h = '<section class="exp-panel exp-atable"><div class="exp-gridbar">';
      if (nsel) h += '<span class="exp-small"><strong>Selected ' + nf(nsel) + ' alert' + (nsel === 1 ? '' : 's') + '</strong></span>' + (nsel < list.length && list.length <= 500 ? '<button type="button" class="exp-lnk" data-act="selall">Select all ' + nf(list.length) + ' alerts</button>' : '') + '<button type="button" class="exp-lnk" data-act="selnone">Clear selection</button><button type="button" class="exp-lnk exp-lnk-strong" data-act="pop" data-v="bulk">Take actions ' + ic('down', 'exp-ic-xs') + '</button>';
      else h += '<span class="exp-small">Showing ' + nf(list.length) + ' alert' + (list.length === 1 ? '' : 's') + '</span>';
      h += '<span class="exp-grow"></span><button type="button" class="exp-lnk" data-act="nyi" data-what="Grouping alerts">Group alerts by: None ' + ic('down', 'exp-ic-xs') + '</button><button type="button" class="exp-lnk" data-act="nyi" data-what="Changing alert table fields">' + ic('cols', 'exp-ic-s') + ' Fields</button><button type="button" class="exp-lnk" data-act="nyi" data-what="Additional filters">Additional filters ' + ic('down', 'exp-ic-xs') + '</button></div>';
      var allOn = rows.length && rows.every(function (d) { return A.sel[alertKey(d)]; });
      h += '<div class="exp-tscroll"><table class="exp-grid exp-agrid"><thead><tr><th class="exp-gctl"><input type="checkbox" data-act="selpage" aria-label="Select all visible alerts"' + (allOn ? ' checked' : '') + '></th><th class="exp-gctl2"><span class="exp-sr">Actions</span></th>' + ALERT_COLS.map(function (c) { var on = A.sort.f === c[0]; return '<th' + (c[0] === 'kibana.alert.reason' ? ' class="exp-areason"' : '') + '><button type="button" class="exp-th" data-act="asort" data-f="' + c[0] + '">' + esc(c[1]) + (on ? ic(A.sort.dir === 'asc' ? 'arrowu' : 'arrowd', 'exp-ic-s exp-sorti') : '') + '</button></th>'; }).join('') + '</tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="' + (ALERT_COLS.length + 2) + '" class="exp-empty"><strong>No results match your search criteria</strong><br>Try searching over a longer period of time, changing the status filter or modifying your search.</td></tr>';
      rows.forEach(function (d) {
        var k = alertKey(d);
        h += '<tr class="' + (A.sel[k] ? 'exp-rowsel' : '') + (ui.fly && ui.fly.kind === 'alert' && ui.fly.i === d.i ? ' exp-rowon' : '') + '"><td class="exp-gctl"><input type="checkbox" data-act="selone" data-k="' + esc(k) + '" aria-label="Select alert"' + (A.sel[k] ? ' checked' : '') + '></td><td class="exp-gctl2 exp-nowrap"><button type="button" class="exp-ibtn" data-act="ainspect" data-i="' + d.i + '" aria-label="View details" title="View details">' + ic('expand') + '</button><button type="button" class="exp-ibtn" data-act="pop" data-v="arow" data-i="' + d.i + '" aria-label="More actions" title="More actions">' + ic('dots') + '</button></td>';
        ALERT_COLS.forEach(function (c) {
          var f = c[0], v = d.f[f];
          if (f === '@timestamp') h += '<td class="exp-nowrap">' + esc(E.fmt(d.t)) + '</td>';
          else if (f === 'kibana.alert.rule.name') h += '<td class="exp-nowrap"><button type="button" class="exp-link" data-act="openrule" data-v="' + esc(v) + '">' + esc(v) + '</button></td>';
          else if (f === 'kibana.alert.severity') h += '<td class="exp-nowrap">' + sevBadge(v) + '</td>';
          else if (f === 'kibana.alert.reason') h += '<td class="exp-areason"><span class="exp-reason">' + esc(v) + '</span></td>';
          else h += '<td class="exp-cell' + (f === 'kibana.alert.risk_score' ? ' exp-num' : '') + '"><span class="exp-cv">' + (v == null ? '<span class="exp-dash">—</span>' : esc(v)) + '</span>' + (v != null && f !== 'kibana.alert.risk_score' ? cellActs(d.i, f, 'alert') : '') + '</td>';
        });
        h += '</tr>';
      });
      h += '</tbody></table></div><div class="exp-pager"><span class="exp-muted exp-small">Rows per page: ' + A.per + '</span><span class="exp-grow"></span>' + pager(A.page, pages, 'apage') + '</div></section>';
      return h + '<div class="exp-tlbar"><button type="button" class="exp-tlbtn" data-act="nyi" data-what="Timelines">' + ic('plus', 'exp-ic-s') + ' Untitled timeline</button></div>';
    }

    function ruleStats(r) {
      var n = ALERTS.filter(function (d) { return d.f['kibana.alert.rule.name'] === r.name; });
      return { n: n.length, last: n.length ? n[0].t : null, list: n };
    }
    function intervalMs(s) { var m = /^(\d+)([smhd])$/.exec(s || '5m'); return m ? +m[1] * UNIT[m[2]] : 300000; }
    function lastRun(r) { var iv = intervalMs(r.interval), off = (E.fnv(r.id) % 60) * 1000; return Math.floor((NOW - off) / iv) * iv + off; }
    function ago(t) { var s = Math.round((NOW - t) / 1000); if (s < 60) return s + ' seconds ago'; var m = Math.round(s / 60); if (m < 60) return m + ' minute' + (m === 1 ? '' : 's') + ' ago'; var hh = Math.round(m / 60); if (hh < 48) return hh + ' hour' + (hh === 1 ? '' : 's') + ' ago'; var dd = Math.round(hh / 24); return dd + ' day' + (dd === 1 ? '' : 's') + ' ago'; }
    function viewRules() {
      mark('rules');
      var R = ui.rl, q = R.q.toLowerCase();
      var list = RULES.filter(function (r) {
        if (R.en === 'on' && !r.enabled) return false;
        if (R.en === 'off' && r.enabled) return false;
        if (!q) return true;
        var hay = [r.name, (r.index || []).join(' '), (r.tags || []).join(' '), E.RULE_TYPES[r.type]].concat((r.threat || []).map(function (t) { return t.tactic.name + ' ' + t.tactic.id + ' ' + t.technique.map(function (x) { return x.id + ' ' + x.name + ' ' + (x.subtechnique || []).map(function (s) { return s.id + ' ' + s.name; }).join(' '); }).join(' '); })).join(' ').toLowerCase();
        return hay.indexOf(q) >= 0;
      });
      var h = guideBox() + '<div class="exp-phead"><div><h1 class="exp-h1">Rules</h1></div><span class="exp-grow"></span><button type="button" class="exp-btn" data-act="nyi" data-what="Installing prebuilt rules">' + ic('plus', 'exp-ic-s') + ' Add prebuilt rules</button><button type="button" class="exp-btn" data-act="nyi" data-what="Rule snoozing">' + ic('bell', 'exp-ic-s') + ' Manage value lists</button><button type="button" class="exp-btn" data-act="nyi" data-what="Importing rules">Import rules</button><button type="button" class="exp-btn exp-btn-p" data-act="nyi" data-what="Creating rules">' + ic('plus', 'exp-ic-s') + ' Create new rule</button></div>';
      h += '<div class="exp-tabs exp-tabs-page" role="tablist"><button type="button" role="tab" class="exp-tab' + (R.tab === 'installed' ? ' exp-tab-on' : '') + '" data-act="rtab" data-v="installed" aria-selected="' + (R.tab === 'installed') + '">Installed Rules</button><button type="button" role="tab" class="exp-tab' + (R.tab === 'monitoring' ? ' exp-tab-on' : '') + '" data-act="rtab" data-v="monitoring" aria-selected="' + (R.tab === 'monitoring') + '">Rule Monitoring</button></div>';
      h += '<div class="exp-rfilters"><div class="exp-qbox exp-rsearch">' + ic('search', 'exp-ic-s exp-rsi') + '<input type="search" class="exp-q" data-inp="rq" value="' + esc(R.q) + '" placeholder="Rule name, index pattern (e.g., &quot;logs-*&quot;), or MITRE ATT&amp;CK tactic or technique (e.g., &quot;Credential Access&quot; or &quot;TA0006&quot;)" aria-label="Search rules"></div><button type="button" class="exp-btn" data-act="nyi" data-what="Tag filters">Tags ' + ic('down', 'exp-ic-xs') + '</button><div class="exp-bgroup" role="group"><button type="button" class="exp-bg" data-act="nyi" data-what="Prebuilt rules">Prebuilt rules</button><button type="button" class="exp-bg exp-bg-on">Custom rules <span class="exp-badge">' + RULES.length + '</span></button></div><div class="exp-bgroup" role="group"><button type="button" class="exp-bg' + (R.en === 'on' ? ' exp-bg-on' : '') + '" data-act="ren" data-v="on">Enabled rules</button><button type="button" class="exp-bg' + (R.en === 'off' ? ' exp-bg-on' : '') + '" data-act="ren" data-v="off">Disabled rules</button></div></div>';
      h += '<section class="exp-panel"><div class="exp-gridbar"><span class="exp-small">Showing 1-' + list.length + ' of ' + list.length + ' rule' + (list.length === 1 ? '' : 's') + '</span><button type="button" class="exp-lnk" data-act="nyi" data-what="Bulk rule actions">Select all ' + list.length + ' rules</button><button type="button" class="exp-lnk" data-act="rrefresh">' + ic('refresh', 'exp-ic-s') + ' Refresh</button><span class="exp-grow"></span><span class="exp-muted exp-small">Updated just now</span></div><div class="exp-tscroll"><table class="exp-table exp-rtable"><thead><tr><th class="exp-gctl"><input type="checkbox" data-act="nyi" data-what="Bulk rule actions" aria-label="Select all rules"></th>';
      if (R.tab === 'monitoring') h += '<th>Rule</th><th>Indexing time (ms)</th><th>Query time (ms)</th><th>Last gap (if any)</th><th>Last run</th><th>Last response</th><th>Enabled</th>';
      else h += '<th>Rule</th><th>Integrations</th><th>Risk score</th><th>Severity</th><th>Last run</th><th>Last response</th><th>Last updated</th><th>Enabled</th><th><span class="exp-sr">Actions</span></th>';
      h += '</tr></thead><tbody>';
      list.forEach(function (r) {
        var lr = r.enabled ? lastRun(r) : null;
        h += '<tr><td class="exp-gctl"><input type="checkbox" data-act="nyi" data-what="Bulk rule actions" aria-label="Select ' + esc(r.name) + '"></td><td class="exp-rname"><button type="button" class="exp-link" data-act="openrule" data-v="' + esc(r.id) + '">' + esc(r.name) + '</button><div class="exp-muted exp-small">' + esc(E.RULE_TYPES[r.type] || r.type) + ' · <span class="exp-tagc">' + (r.tags || []).length + ' tags</span></div></td>';
        if (R.tab === 'monitoring') h += '<td>' + (r.enabled ? (E.fnv('ix' + r.id) % 40 + 3) : '-') + '</td><td>' + (r.enabled ? (E.fnv('q' + r.id) % 180 + 12) : '-') + '</td><td>-</td><td class="exp-nowrap">' + (lr ? esc(ago(lr)) : '-') + '</td><td>' + (lr ? '<span class="exp-st exp-st-ok">Succeeded</span>' : '-') + '</td>';
        else h += '<td><span class="exp-muted">-</span></td><td>' + r.risk_score + '</td><td>' + sevBadge(r.severity) + '</td><td class="exp-nowrap">' + (lr ? esc(ago(lr)) : '-') + '</td><td>' + (lr ? '<span class="exp-st exp-st-ok">Succeeded</span>' : '-') + '</td><td class="exp-nowrap">' + esc(ago(Date.parse(r.updated))) + '</td>';
        h += '<td><button type="button" class="exp-switch' + (r.enabled ? ' exp-switch-on' : '') + '" role="switch" aria-checked="' + !!r.enabled + '" aria-label="' + (r.enabled ? 'Disable' : 'Enable') + ' ' + esc(r.name) + '" data-act="rswitch"><span></span></button></td>' + (R.tab === 'monitoring' ? '' : '<td><button type="button" class="exp-ibtn" data-act="nyi" data-what="Rule actions (duplicate, export, delete)" aria-label="All actions">' + ic('dots') + '</button></td>') + '</tr>';
      });
      if (!list.length) h += '<tr><td colspan="10" class="exp-empty">No rules match your search.</td></tr>';
      return h + '</tbody></table></div></section>';
    }
    function dl(items) { return '<dl class="exp-dl">' + items.filter(function (x) { return x && x[1] !== '' && x[1] != null; }).map(function (x) { return '<dt>' + esc(x[0]) + '</dt><dd>' + (x[2] ? x[1] : esc(x[1])) + '</dd>'; }).join('') + '</dl>'; }
    function threatHtml(th) {
      var byTac = [], at = {};
      (th || []).forEach(function (t) {
        if (at[t.tactic.id] == null) { at[t.tactic.id] = byTac.length; byTac.push({ tactic: t.tactic, technique: [] }); }
        var g = byTac[at[t.tactic.id]];
        t.technique.forEach(function (x) { if (!g.technique.some(function (y) { return y.id === x.id; })) g.technique.push(x); });
      });
      return byTac.map(function (t) { return '<div class="exp-thr"><span class="exp-thr-tac">' + esc(t.tactic.name + ' (' + t.tactic.id + ')') + '</span>' + t.technique.map(function (x) { return '<div class="exp-thr-tech">' + esc(x.name + ' (' + x.id + ')') + (x.subtechnique || []).map(function (s) { return '<div class="exp-thr-sub">' + esc(s.name + ' (' + s.id + ')') + '</div>'; }).join('') + '</div>'; }).join('') + '</div>'; }).join('');
    }
    function viewRule() {
      var r = ruleById(ui.ruleId);
      if (!r) return '<div class="exp-pad">Rule not found. <button type="button" class="exp-link" data-act="nav" data-v="rules">Back to rules</button></div>';
      mark('rule');
      var s = ruleStats(r), lr = r.enabled ? lastRun(r) : null;
      var h = guideBox() + '<div class="exp-rhead"><button type="button" class="exp-link exp-small" data-act="nav" data-v="rules">' + ic('left', 'exp-ic-xs') + ' Rules</button><div class="exp-phead"><h1 class="exp-h1">' + esc(r.name) + '</h1><span class="exp-grow"></span><span class="exp-rswitch"><button type="button" class="exp-switch' + (r.enabled ? ' exp-switch-on' : '') + '" role="switch" aria-checked="' + !!r.enabled + '" data-act="rswitch" aria-label="Enable rule"><span></span></button> Enable</span><button type="button" class="exp-btn" data-act="nyi" data-what="Editing rules">' + ic('gear', 'exp-ic-s') + ' Edit rule settings</button><button type="button" class="exp-ibtn" data-act="nyi" data-what="Rule actions (duplicate, export, delete)" aria-label="All actions">' + ic('dots') + '</button></div>';
      h += '<p class="exp-muted exp-small">Created by: ' + esc(r.created_by || 'elastic') + ' on ' + esc(E.fmt(Date.parse(r.created))) + ' &nbsp; Updated by: ' + esc(r.created_by || 'elastic') + ' on ' + esc(E.fmt(Date.parse(r.updated))) + '</p>';
      h += '<p class="exp-small">' + (lr ? '<span class="exp-muted">Last response:</span> <span class="exp-st exp-st-ok">Succeeded</span> <span class="exp-muted">at ' + esc(E.fmt(lr)) + '</span>' : '<span class="exp-st exp-st-off">Disabled</span> <span class="exp-muted">This rule is not running.</span>') + '</p></div>';
      h += '<div class="exp-rgrid"><section class="exp-panel"><h2 class="exp-h2">About</h2><p>' + esc(r.description) + '</p>' + dl([
        ['Author', (r.author || []).join(', ')], ['Severity', sevBadge(r.severity), 1], ['Risk score', r.risk_score],
        ['MITRE ATT&CK\u2122', threatHtml(r.threat), 1], ['False positive examples', (r.false_positives || []).map(function (x) { return '<div>' + esc(x) + '</div>'; }).join(''), 1],
        ['Tags', (r.tags || []).map(function (t) { return '<span class="exp-chip">' + esc(t) + '</span>'; }).join(' '), 1]
      ]) + '</section>';
      var def = [['Index patterns', (r.index || []).map(function (x) { return '<span class="exp-chip">' + esc(x) + '</span>'; }).join(' '), 1]];
      var qlabel = r.type === 'eql' ? 'EQL query' : r.type === 'esql' ? 'ES|QL query' : 'Custom query';
      if (r.query) def.push([qlabel, '<pre class="exp-code">' + esc(r.query) + '</pre>', 1]);
      def.push(['Rule type', E.RULE_TYPES[r.type] || r.type]);
      if (r.type === 'threshold' && r.threshold) def.push(['Threshold', 'Results aggregated by ' + esc(r.threshold.field.join(', ')) + ' &gt;= ' + r.threshold.value + (r.threshold.cardinality || []).map(function (c) { return '<br>Count (distinct) ' + esc(c.field) + ' &gt;= ' + c.value; }).join(''), 1]);
      if (r.type === 'threat_match') { def.push(['Indicator index patterns', (r.threat_index || []).join(', ')]); def.push(['Indicator mapping', (r.threat_mapping || []).map(function (m) { return esc(m.field + ' MATCHES ' + m.value); }).join('<br>'), 1]); def.push(['Indicator index query', r.threat_query]); }
      if (r.type === 'new_terms') { def.push(['Fields', (r.new_terms_fields || []).join(', ')]); def.push(['History window size', (r.history_window_start || '').replace('now-', '')]); }
      if (r.type === 'machine_learning') { def.push(['Anomaly score threshold', r.anomaly_threshold]); def.push(['Machine Learning job', (r.machine_learning_job_id || []).join(', ')]); }
      def.push(['Timeline template', 'None']);
      if (r.language && r.type !== 'esql' && r.type !== 'eql') def.push(['Query language', E.LANG[r.language] || r.language]);
      h += '<section class="exp-panel"><h2 class="exp-h2">Definition</h2>' + dl(def) + '</section>';
      var look = Math.max(0, (E.resolveTime('now', 0) - E.resolveTime(r.from || 'now-6m', 0)) - intervalMs(r.interval));
      h += '<section class="exp-panel"><h2 class="exp-h2">Schedule</h2>' + dl([['Runs every', r.interval || '5m'], ['Additional look-back time', look >= 3600000 ? look / 3600000 + 'h' : look / 60000 + 'm']]) + '</section></div>';
      h += '<div class="exp-tabs exp-tabs-page" role="tablist">' + [['alerts', 'Alerts'], ['exceptions', 'Rule exceptions'], ['execution', 'Execution results']].map(function (t) { return '<button type="button" role="tab" class="exp-tab' + (ui.ruleTab === t[0] ? ' exp-tab-on' : '') + '" data-act="ruletab" data-v="' + t[0] + '" aria-selected="' + (ui.ruleTab === t[0]) + '">' + t[1] + '</button>'; }).join('') + '</div>';
      if (ui.ruleTab === 'exceptions') h += '<section class="exp-panel exp-emptystate"><h3 class="exp-h3">Add exceptions to this rule</h3><p class="exp-muted">There are no exceptions for this rule. Create your first rule exception.</p><button type="button" class="exp-btn" data-act="nyi" data-what="Adding rule exceptions">Add rule exception</button></section>';
      else if (ui.ruleTab === 'execution') {
        h += '<section class="exp-panel"><div class="exp-tscroll"><table class="exp-table"><thead><tr><th>Status</th><th>Timestamp</th><th>Duration</th><th>Message</th></tr></thead><tbody>';
        if (!lr) h += '<tr><td colspan="4" class="exp-empty">No executions. The rule is disabled.</td></tr>';
        else for (var k = 0; k < 8; k++) { var t = lr - k * intervalMs(r.interval); h += '<tr><td><span class="exp-st exp-st-ok">Succeeded</span></td><td class="exp-nowrap">' + esc(E.fmt(t)) + '</td><td>00:00:0' + (E.fnv(r.id + k) % 3 + 1) + '</td><td class="exp-small">Rule execution completed successfully</td></tr>'; }
        h += '</tbody></table></div></section>';
      } else {
        h += '<section class="exp-panel"><div class="exp-gridbar"><span class="exp-small"><strong>' + nf(s.n) + '</strong> alert' + (s.n === 1 ? '' : 's') + ' from this rule in this deployment</span><span class="exp-grow"></span><button type="button" class="exp-btn" data-act="rulealerts" data-v="' + esc(r.name) + '"' + (s.n ? '' : ' disabled') + '>View all in Alerts</button></div>';
        if (s.n) h += '<div class="exp-tscroll"><table class="exp-table"><thead><tr><th>@timestamp</th><th>Severity</th><th>host.name</th><th>user.name</th><th>Reason</th></tr></thead><tbody>' + s.list.slice(0, 10).map(function (d) { return '<tr class="exp-clkrow" data-act="ainspect" data-i="' + d.i + '" tabindex="0"><td class="exp-nowrap">' + esc(E.fmt(d.t)) + '</td><td>' + sevBadge(d.f['kibana.alert.severity']) + '</td><td>' + esc(d.f['host.name'] || '—') + '</td><td>' + esc(d.f['user.name'] || '—') + '</td><td class="exp-small">' + esc(d.f['kibana.alert.reason']) + '</td></tr>'; }).join('') + '</tbody></table></div><p class="exp-muted exp-small">The 10 most recent alerts. Use Alerts for filters, status and the full list.</p>';
        else h += '<p class="exp-muted">' + (r.enabled ? 'This rule has not created any alerts in the stored data.' : 'Disabled rules do not create alerts.') + '</p>';
        h += '</section>';
      }
      return h;
    }

    function popover() {
      var p = ui.pop;
      if (!p) return '';
      var h = '<div class="exp-pop exp-pop-' + p.kind + '" role="dialog" aria-label="' + esc(p.kind) + '">';
      var A = ui.al;
      if (p.kind === 'dv') {
        h += '<div class="exp-pop-t">Data views</div><input type="search" data-inp="dvq" value="' + esc(p.q || '') + '" placeholder="Find a data view" aria-label="Find a data view"><div class="exp-dvlist">';
        DVS.filter(function (d) { return !p.q || (d.name + ' ' + d.title).toLowerCase().indexOf(p.q.toLowerCase()) >= 0; }).forEach(function (d) { h += '<button type="button" class="exp-dvit' + (d.id === ui.dv ? ' exp-on' : '') + '" data-act="dvpick" data-v="' + esc(d.id) + '"><span>' + esc(d.name) + '</span>' + (d.name !== d.title ? '<span class="exp-muted exp-small">' + esc(d.title) + '</span>' : '') + (d.timeField ? '' : '<span class="exp-muted exp-small">No time field</span>') + '</button>'; });
        h += '</div><div class="exp-pop-foot"><button type="button" class="exp-lnk" data-act="nyi" data-what="Creating data views">' + ic('plus', 'exp-ic-s') + ' Create a data view</button><button type="button" class="exp-btn exp-btn-s" data-act="mode" data-v="esql">' + ic('code', 'exp-ic-s') + ' Try ES|QL</button></div>';
      } else if (p.kind === 'qmenu') {
        h += '<div class="exp-menu"><div class="exp-pop-t">Filters</div><button type="button" data-act="pop" data-v="addf">Add filter</button><button type="button" data-act="fall" data-v="dis"' + (ui.filters.length ? '' : ' disabled') + '>Temporarily disable all</button><button type="button" data-act="fall" data-v="inv"' + (ui.filters.length ? '' : ' disabled') + '>Invert inclusion</button><button type="button" data-act="fall" data-v="del"' + (ui.filters.length ? '' : ' disabled') + '>Remove all</button><div class="exp-pop-t">Saved queries</div><button type="button" data-act="nyi" data-what="Saved queries">Load query</button><button type="button" data-act="nyi" data-what="Saved queries">Save query</button><div class="exp-pop-t">Language</div><button type="button" data-act="pop" data-v="lang">KQL ' + ic('right', 'exp-ic-xs') + '</button></div>';
      } else if (p.kind === 'lang') {
        h += '<div class="exp-pop-t">Syntax options</div><p class="exp-small">The Kibana Query Language (KQL) offers a simplified query syntax and support for scripted fields. KQL values on keyword fields are case-sensitive.</p><ul class="exp-small exp-help"><li><code>event.code: 4625 and source.ip: 10.10.30.77</code></li><li><code>process.name: (powershell.exe or PowerShell.exe)</code></li><li><code>not user.name: adm_*</code></li><li><code>process.command_line: *-enc*</code></li><li><code>source.bytes &gt; 104857600</code></li><li><code>destination.ip: "10.0.0.0/8"</code></li><li><code>process.parent.name: *</code> (field exists)</li></ul><div class="exp-pop-row"><label class="exp-radio"><input type="radio" checked> KQL</label><label class="exp-radio"><input type="radio" data-act="nyi" data-what="Lucene query syntax"> Lucene</label></div>';
      } else if (p.kind === 'time' || p.kind === 'atime') {
        var o = p.kind === 'atime' ? A : ui;
        var m = /^now-(\d+)([smhdwMy])$/.exec(o.from) || [0, '15', 'm'];
        h += '<div class="exp-pop-t">Quick select</div><div class="exp-qs"><select data-inp="qsdir" aria-label="Direction"><option>Last</option></select><input type="number" min="1" data-inp="qsn" value="' + esc(m[1]) + '" aria-label="Amount"><select data-inp="qsu" aria-label="Unit">' + ['s', 'm', 'h', 'd', 'w', 'M', 'y'].map(function (u) { return '<option value="' + u + '"' + (u === m[2] ? ' selected' : '') + '>' + E.UNIT_NAME[u] + 's</option>'; }).join('') + '</select><button type="button" class="exp-btn exp-btn-p exp-btn-s" data-act="qsapply" data-v="' + (p.kind === 'atime' ? 'a' : '') + '">Apply</button></div><div class="exp-pop-t">Commonly used</div><div class="exp-common">';
        E.QUICK.forEach(function (q) { h += '<button type="button" class="exp-link" data-act="tset" data-v="' + (p.kind === 'atime' ? 'a' : '') + '" data-a="' + q[0] + '" data-b="' + q[1] + '">' + esc(q[2]) + '</button>'; });
        if (scn.ranges && scn.ranges.length) { h += '</div><div class="exp-pop-t">Lab windows (UTC)</div><div class="exp-common exp-common-1">'; scn.ranges.forEach(function (rg) { h += '<button type="button" class="exp-link" data-act="tset" data-v="' + (p.kind === 'atime' ? 'a' : '') + '" data-a="' + esc(rg.from) + '" data-b="' + esc(rg.to) + '">' + esc(rg.label) + '</button>'; }); }
        h += '</div><p class="exp-muted exp-small">"now" is the scenario clock: ' + esc(E.fmt(NOW)) + ' UTC.</p>';
      } else if (p.kind === 'date' || p.kind === 'adate') {
        var oo = p.kind === 'adate' ? A : ui, cur = p.w === 'from' ? oo.from : oo.to, t = E.resolveTime(cur, NOW, p.w === 'to');
        h += '<div class="exp-tabs exp-tabs-s"><span class="exp-tab exp-tab-on">Absolute</span><button type="button" class="exp-tab" data-act="nyi" data-what="Relative dates">Relative</button><button type="button" class="exp-tab" data-act="dnow" data-v="' + (p.kind === 'adate' ? 'a' : '') + '">Now</button></div><div class="exp-pop-t">' + (p.w === 'from' ? 'Start date' : 'End date') + ' (UTC)</div><input type="text" class="exp-dinp" data-inp="dval" value="' + esc(p.val != null ? p.val : E.fmt(t)) + '" aria-label="Date"><div class="exp-pop-row"><button type="button" class="exp-btn exp-btn-p exp-btn-s" data-act="dset" data-v="' + (p.kind === 'adate' ? 'a' : '') + '">Set date</button></div>' + (p.err ? '<div class="exp-err">' + esc(p.err) + '</div>' : '') + '<p class="exp-muted exp-small">Format: Feb 1, 2027 @ 14:00:00.000 or 2027-02-01T14:00:00</p>';
      } else if (p.kind === 'addf' || p.kind === 'edit') {
        var f = p.f, D = dv();
        var ops = [['is', 'is'], ['isnot', 'is not'], ['oneof', 'is one of'], ['notoneof', 'is not one of'], ['between', 'is between'], ['notbetween', 'is not between'], ['exists', 'exists'], ['notexists', 'does not exist']];
        h += '<div class="exp-pop-t">' + (p.kind === 'edit' ? 'Edit filter' : 'Add filter') + '</div><div class="exp-fl2"><label class="exp-fl">Field<input list="exp-fields" data-inp="af-field" value="' + esc(f.field) + '" placeholder="Select a field first" aria-label="Field" autocomplete="off"></label><label class="exp-fl">Operator<select data-inp="af-op" aria-label="Operator">' + ops.map(function (o2) { return '<option value="' + o2[0] + '"' + (o2[0] === f.op ? ' selected' : '') + '>' + o2[1] + '</option>'; }).join('') + '</select></label></div><datalist id="exp-fields">' + Object.keys(D.types).sort().map(function (x) { return '<option value="' + esc(x) + '">'; }).join('') + '</datalist>';
        if (f.op === 'between' || f.op === 'notbetween') h += '<div class="exp-fl2"><label class="exp-fl">Start of the range<input data-inp="af-lo" value="' + esc(f.lo || '') + '"></label><label class="exp-fl">End of the range<input data-inp="af-hi" value="' + esc(f.hi || '') + '"></label></div>';
        else if (f.op !== 'exists' && f.op !== 'notexists') h += '<label class="exp-fl">' + (f.op === 'oneof' || f.op === 'notoneof' ? 'Values (separate with commas)' : 'Value') + '<input data-inp="af-val" value="' + esc(f.val || '') + '" aria-label="Value" list="exp-vals" autocomplete="off"></label><datalist id="exp-vals">' + (f.field && D.types[f.field] ? E.top(D.docs.slice(0, 3000), f.field, 30).map(function (x) { return '<option value="' + esc(x[0]) + '">'; }).join('') : '') + '</datalist>';
        if (p.err) h += '<div class="exp-err">' + esc(p.err) + '</div>';
        h += '<div class="exp-pop-row exp-pop-end"><button type="button" class="exp-btn exp-btn-s" data-act="popclose">Cancel</button><button type="button" class="exp-btn exp-btn-p exp-btn-s" data-act="afsave">' + (p.kind === 'edit' ? 'Update filter' : 'Add filter') + '</button></div>';
      } else if (p.kind === 'pill') {
        var fp = ui.filters[p.i];
        if (!fp) return '';
        h += '<div class="exp-pop-t">' + esc(E.filterLabel(fp)) + '</div><div class="exp-menu"><button type="button" data-act="pilledit" data-i="' + p.i + '">Edit filter</button><button type="button" data-act="pillneg" data-i="' + p.i + '">' + (fp.negate ? 'Include results' : 'Exclude results') + '</button><button type="button" data-act="pilldis" data-i="' + p.i + '">' + (fp.disabled ? 'Re-enable' : 'Temporarily disable') + '</button><button type="button" data-act="pillx" data-v="" data-i="' + p.i + '">Delete</button></div>';
      } else if (p.kind === 'field') {
        var DD = dv(), fn = p.f, isEs = ui.mode === 'esql', tp, total;
        if (isEs && ui.esqlRes) {
          var cnt = {}, with_ = 0, colT = (ui.esqlRes.columns.filter(function (c) { return c.name === fn; })[0] || {}).type;
          ui.esqlRes.rows.forEach(function (r) { var v = r[fn]; if (v == null) return; with_++; (Array.isArray(v) ? v : [v]).forEach(function (x) { var k = E.esql.fmtValue(x, colT); cnt[k] = (cnt[k] || 0) + 1; }); });
          tp = Object.keys(cnt).map(function (k) { return [k, cnt[k]]; }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : 1); });
          total = ui.esqlRes.rows.length; tp.withField = with_;
        } else { var res0 = docsResult(); tp = E.top(res0, fn); total = res0.length; }
        h += '<div class="exp-fp-head">' + token(isEs ? null : DD.types[fn]) + '<strong class="exp-mono">' + esc(fn) + '</strong><span class="exp-grow"></span>' + (isEs ? '' : '<button type="button" class="exp-ibtn" data-act="fexists" data-f="' + esc(fn) + '" aria-label="Filter for field present" title="Filter for field present">' + ic('exists') + '</button><button type="button" class="exp-ibtn" data-act="' + ((ui.cols[ui.dv] || []).indexOf(fn) >= 0 ? 'colx' : 'coladd') + '" data-f="' + esc(fn) + '" aria-label="Toggle column in table" title="Toggle column in table">' + ic('cols') + '</button>') + '</div>';
        h += '<div class="exp-tabs exp-tabs-s"><span class="exp-tab exp-tab-on">Top values</span><button type="button" class="exp-tab" data-act="nyi" data-what="Field distribution">Distribution</button></div>';
        if (!tp.length) h += '<p class="exp-muted exp-small">This field is not present in the current results.</p>';
        tp.slice(0, 5).forEach(function (x) {
          var pct = 100 * x[1] / Math.max(1, total);
          h += '<div class="exp-tv"><div class="exp-tv-row"><span class="exp-tv-v" title="' + esc(x[0]) + '">' + esc(x[0] === '' ? '(empty)' : x[0]) + '</span><span class="exp-tv-p">' + (pct < 0.1 ? '<0.1' : pct.toFixed(1)) + '%</span>' + '<button type="button" class="exp-ibtn" data-act="tvfor" data-f="' + esc(fn) + '" data-v="' + esc(x[0]) + '" aria-label="Filter for ' + esc(fn) + ': ' + esc(x[0]) + '" title="Filter for value">' + ic('plusc') + '</button><button type="button" class="exp-ibtn" data-act="tvout" data-f="' + esc(fn) + '" data-v="' + esc(x[0]) + '" aria-label="Filter out ' + esc(fn) + ': ' + esc(x[0]) + '" title="Filter out value">' + ic('minusc') + '</button></div><div class="exp-tv-bar"><span style="width:' + pct.toFixed(1) + '%"></span></div></div>';
        });
        if (tp.length > 5) h += '<p class="exp-muted exp-small">' + nf(tp.length - 5) + ' more value' + (tp.length - 5 === 1 ? '' : 's') + ' not shown. Other: ' + (100 * tp.slice(5).reduce(function (s2, x) { return s2 + x[1]; }, 0) / Math.max(1, total)).toFixed(1) + '%</p>';
        h += '<div class="exp-pop-foot"><span class="exp-muted exp-small">Calculated from ' + nf(total) + ' record' + (total === 1 ? '' : 's') + '.' + (tp.withField != null && tp.withField < total ? ' ' + nf(tp.withField) + ' have this field.' : '') + '</span><button type="button" class="exp-btn exp-btn-s" data-act="nyi" data-what="Visualize in Lens">Visualize</button></div>';
      } else if (p.kind === 'cols') {
        var q2 = (p.q || '').toLowerCase(), cs = ui.cols[ui.dv] || [];
        h += '<div class="exp-pop-t">Columns</div><input type="search" data-inp="colq" value="' + esc(p.q || '') + '" placeholder="Search" aria-label="Search columns"><div class="exp-colsl">';
        Object.keys(dv().types).sort().filter(function (x) { return x !== dv().timeField && (!q2 || x.toLowerCase().indexOf(q2) >= 0); }).slice(0, 120).forEach(function (x) { h += '<label><input type="checkbox" data-act="colt" data-f="' + esc(x) + '"' + (cs.indexOf(x) >= 0 ? ' checked' : '') + '> ' + esc(x) + '</label>'; });
        h += '</div><div class="exp-pop-row"><button type="button" class="exp-btn exp-btn-s" data-act="colreset">Reset to Summary</button></div>';
      } else if (p.kind === 'sortpop') {
        var sf = ui.sort.f || dv().timeField || '_doc';
        h += '<div class="exp-pop-t">Sort fields</div><p class="exp-small exp-mono">' + esc(sf) + '</p><div class="exp-pop-row"><button type="button" class="exp-btn exp-btn-s' + (ui.sort.dir === 'asc' ? ' exp-btn-p' : '') + '" data-act="sortdir" data-v="asc">' + (sf === dv().timeField ? 'Old-New' : 'A-Z') + '</button><button type="button" class="exp-btn exp-btn-s' + (ui.sort.dir === 'desc' ? ' exp-btn-p' : '') + '" data-act="sortdir" data-v="desc">' + (sf === dv().timeField ? 'New-Old' : 'Z-A') + '</button></div><p class="exp-muted exp-small">To sort by another field, open its column header menu.</p>';
      } else if (p.kind === 'colhead') {
        var cf = p.f;
        if (cf === '__doc') h += '<div class="exp-menu"><button type="button" data-act="pop" data-v="cols">Choose columns</button></div>';
        else h += '<div class="exp-menu"><button type="button" data-act="colsort" data-f="' + esc(cf) + '" data-v="asc">' + ic('arrowu', 'exp-ic-s') + ' Sort ' + (cf === dv().timeField ? 'Old-New' : 'A-Z / Low-High') + '</button><button type="button" data-act="colsort" data-f="' + esc(cf) + '" data-v="desc">' + ic('arrowd', 'exp-ic-s') + ' Sort ' + (cf === dv().timeField ? 'New-Old' : 'Z-A / High-Low') + '</button>' + (cf !== dv().timeField ? '<button type="button" data-act="colmove" data-f="' + esc(cf) + '" data-v="-1">' + ic('left', 'exp-ic-s') + ' Move left</button><button type="button" data-act="colmove" data-f="' + esc(cf) + '" data-v="1">' + ic('right', 'exp-ic-s') + ' Move right</button><button type="button" data-act="colx" data-f="' + esc(cf) + '">' + ic('x', 'exp-ic-s') + ' Remove column</button>' : '') + '<button type="button" data-act="nyi" data-what="Copying names">' + ic('copy', 'exp-ic-s') + ' Copy name</button></div>';
      } else if (p.kind === 'display') {
        h += '<div class="exp-pop-t">Display options</div><label class="exp-fl">Sample size<select data-inp="sample">' + [100, 250, 500, 1000, 5000, 10000].map(function (n) { return '<option' + (n === ui.sample ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label><p class="exp-muted exp-small">How many documents Discover loads into the table.</p>';
      } else if (p.kind === 'history') {
        h += '<div class="exp-pop-t">Recent queries</div>' + (st.hist.length ? '<div class="exp-menu">' + st.hist.map(function (q, i) { return '<button type="button" class="exp-mono exp-small" data-act="histpick" data-i="' + i + '">' + esc(q.replace(/\s+/g, ' ').slice(0, 120)) + '</button>'; }).join('') + '</div>' : '<p class="exp-muted exp-small">Queries you run appear here.</p>');
      } else if (p.kind === 'esqldoc') {
        h += '<div class="exp-pop-t">ES|QL in this lab</div><div class="exp-small exp-doc"><p>A query is a <code>FROM</code> source followed by commands joined with <code>|</code>. Strings use double quotes and are case-sensitive.</p><p><strong>Commands:</strong> FROM index-pattern [METADATA _id, _index] · WHERE · EVAL · STATS agg [BY field] · SORT field [ASC|DESC] · LIMIT n · KEEP · DROP · RENAME a AS b</p><p><strong>Aggregations:</strong> COUNT(*) · COUNT(field) · COUNT_DISTINCT · MIN · MAX · AVG · SUM · MEDIAN · VALUES</p><p><strong>Operators:</strong> == != &lt; &lt;= &gt; &gt;= AND OR NOT · IN (...) · IS NULL / IS NOT NULL · LIKE "*x*" · RLIKE "regex" · + - * / %</p><p><strong>Functions:</strong> TO_LOWER · TO_UPPER · LENGTH · CONCAT · SUBSTRING · LEFT · RIGHT · TRIM · REPLACE · STARTS_WITH · ENDS_WITH · ROUND · ABS · TO_STRING · TO_INTEGER · TO_DOUBLE · TO_DATETIME · DATE_TRUNC(1 hour, @timestamp) · BUCKET(@timestamp, 1 hour) · DATE_FORMAT · NOW() · COALESCE · CASE · CIDR_MATCH</p><p><strong>Index patterns here:</strong> ' + Object.keys(X.indices).map(esc).join(', ') + '</p><pre class="exp-code">FROM logs-*\n| WHERE event.code == "4625"\n| STATS failures = COUNT(*) BY source.ip\n| SORT failures DESC\n| LIMIT 5</pre></div>';
      } else if (p.kind === 'ctl') {
        var c = p.c, base = []; try { base = alertFiltered(alertResults(), c); } catch (e) { base = []; }
        if (c === 'status') {
          h += '<div class="exp-pop-t">Status</div><div class="exp-menu">' + ['open', 'acknowledged', 'closed', 'all'].map(function (s) { var n = s === 'all' ? base.length : base.filter(function (d) { return d.f['kibana.alert.workflow_status'] === s; }).length; return '<button type="button" class="' + (A.status === s ? 'exp-on' : '') + '" data-act="ctlstatus" data-v="' + s + '"><span>' + (s === 'all' ? 'Any status' : s.charAt(0).toUpperCase() + s.slice(1)) + '</span><span class="exp-badge">' + nf(n) + '</span></button>'; }).join('') + '</div>';
        } else {
          var field = c === 'sev' ? 'kibana.alert.severity' : c === 'host' ? 'host.name' : 'user.name';
          var tv = E.top(base, field);
          var none = base.length - (tv.withField || 0);
          if (none > 0 && c !== 'sev') tv.push(['(empty)', none]);
          h += '<div class="exp-pop-t">' + (c === 'sev' ? 'Severity' : c === 'host' ? 'Host' : 'User') + '</div>' + (c !== 'sev' ? '<input type="search" data-inp="ctlq" value="' + esc(p.q || '') + '" placeholder="Search" aria-label="Search options">' : '') + '<div class="exp-menu exp-menu-sc">';
          tv.filter(function (x) { return !p.q || x[0].toLowerCase().indexOf(p.q.toLowerCase()) >= 0; }).slice(0, 60).forEach(function (x) { var on = A[c].indexOf(x[0]) >= 0; h += '<button type="button" class="' + (on ? 'exp-on' : '') + '" data-act="ctlpick" data-c="' + c + '" data-v="' + esc(x[0]) + '"><span>' + (on ? '&#10003; ' : '') + (c === 'sev' ? sevBadge(x[0]) : esc(x[0])) + '</span><span class="exp-badge">' + nf(x[1]) + '</span></button>'; });
          h += '</div>' + (A[c].length ? '<div class="exp-pop-row"><button type="button" class="exp-btn exp-btn-s" data-act="ctlclear" data-c="' + c + '">Clear selections</button></div>' : '');
        }
      } else if (p.kind === 'arow' || p.kind === 'bulk' || p.kind === 'ata') {
        var cur2 = p.kind === 'bulk' ? null : (X.all[p.i] || {}).f;
        var stt = cur2 ? cur2['kibana.alert.workflow_status'] : null;
        h += '<div class="exp-menu">';
        ['open', 'acknowledged', 'closed'].forEach(function (s) { if (s !== stt) h += '<button type="button" data-act="wf" data-v="' + s + '" data-k="' + p.kind + '" data-i="' + (p.i == null ? '' : p.i) + '">Mark as ' + s + '</button>'; });
        h += '<button type="button" data-act="nyi" data-what="Cases">Add to new case</button><button type="button" data-act="nyi" data-what="Cases">Add to existing case</button><button type="button" data-act="nyi" data-what="Rule exceptions">Add rule exception</button><button type="button" data-act="nyi" data-what="Endpoint exceptions">Add Endpoint exception</button><button type="button" data-act="nyi" data-what="Investigating in Timeline">Investigate in timeline</button><button type="button" data-act="nyi" data-what="Alert tags">Apply alert tags</button><button type="button" data-act="nyi" data-what="Assigning alerts">Assign alert</button></div>';
      } else if (p.kind === 'flystatus') {
        var cs2 = (X.all[p.i] || {}).f['kibana.alert.workflow_status'];
        h += '<div class="exp-menu">' + ['open', 'acknowledged', 'closed'].filter(function (s) { return s !== cs2; }).map(function (s) { return '<button type="button" data-act="wf" data-v="' + s + '" data-k="ata" data-i="' + p.i + '">Mark as ' + s + '</button>'; }).join('') + '</div>';
      }
      return h + '</div>';
    }

    function docTable(d, fieldsOrder, types, getVal, actions) {
      var q = ui.flyQ.toLowerCase();
      var h = '<input type="search" class="exp-flyq" data-inp="flyq" value="' + esc(ui.flyQ) + '" placeholder="Search field names" aria-label="Search field names"><table class="exp-table exp-dtable"><thead><tr><th>Field</th><th>Value</th>' + (actions ? '<th><span class="exp-sr">Actions</span></th>' : '') + '</tr></thead><tbody>';
      fieldsOrder.forEach(function (k) {
        var v = getVal(k);
        if (v === '' || v == null) return;
        if (q && (k + ' ' + v).toLowerCase().indexOf(q) < 0) return;
        h += '<tr><td class="exp-dfield">' + token(types[k]) + '<span>' + esc(k) + '</span></td><td class="exp-dval">' + esc(v) + '</td>' + (actions ? '<td class="exp-nowrap exp-dacts">' + (k.charAt(0) === '_' ? '' : actions(k)) + '</td>' : '') + '</tr>';
      });
      return h + '</tbody></table>';
    }
    function flyout() {
      var F = ui.fly;
      if (!F) return '';
      var h = '<div class="exp-scrim exp-scrim-fly" data-act="flyclose"></div><aside class="exp-fly" role="dialog" aria-label="' + (F.kind === 'alert' ? 'Alert details' : 'Document details') + '">';
      if (F.kind === 'alert') return h + alertFlyout(F) + '</aside>';
      var d = F.kind === 'doc' ? X.all[F.i] : null, row = F.kind === 'row' && ui.esqlRes ? ui.esqlRes.rows[F.r] : null;
      if (row && row.__d && !ui.esqlRes.stats) { d = row.__d; }
      if (!d && !row) return '';
      var D = d ? (d.ix ? { types: d.ix.types, timeField: d.ix.timeField } : dv()) : null;
      var navList = F.list || [], pos = navList.indexOf(F.kind === 'doc' ? F.i : F.r);
      h += '<div class="exp-fly-head"><div><h2 class="exp-h2">' + (d ? 'Document' : 'Result') + '</h2>' + (d ? '<div class="exp-muted exp-small">Index: ' + esc(d._index) + '</div>' : '') + '</div><span class="exp-grow"></span>' + (navList.length > 1 ? '<span class="exp-flynav"><button type="button" class="exp-ibtn" data-act="flynav" data-v="-1"' + (pos <= 0 ? ' disabled' : '') + ' aria-label="Previous document">' + ic('left') + '</button><span class="exp-small">' + (pos + 1) + ' of ' + nf(navList.length) + '</span><button type="button" class="exp-ibtn" data-act="flynav" data-v="1"' + (pos >= navList.length - 1 ? ' disabled' : '') + ' aria-label="Next document">' + ic('right') + '</button></span>' : '') + '<button type="button" class="exp-hbtn" data-act="flyclose" aria-label="Close this dialog">' + ic('x') + '</button></div>';
      if (d) h += '<div class="exp-fly-links"><button type="button" class="exp-link" data-act="nyi" data-what="Surrounding documents">View surrounding documents</button><button type="button" class="exp-link" data-act="nyi" data-what="Single document view">View single document</button></div>';
      h += '<div class="exp-tabs exp-fly-tabs" role="tablist"><button type="button" role="tab" class="exp-tab' + (ui.flyTab === 'table' ? ' exp-tab-on' : '') + '" data-act="flytab" data-v="table" aria-selected="' + (ui.flyTab === 'table') + '">Table</button><button type="button" role="tab" class="exp-tab' + (ui.flyTab === 'json' ? ' exp-tab-on' : '') + '" data-act="flytab" data-v="json" aria-selected="' + (ui.flyTab === 'json') + '">JSON</button></div><div class="exp-fly-body">';
      if (d) {
        if (ui.flyTab === 'json') {
          var src = E.nest(d.f), body = { _index: d._index, _id: d._id, _version: 1, _score: null, _source: src };
          if (d.ix.timeField) { body.fields = {}; body.fields[d.ix.timeField] = [new Date(d.t).toISOString()]; body.sort = [d.t]; }
          h += '<pre class="exp-json">' + esc(JSON.stringify(body, null, 2)) + '</pre>';
        } else {
          var keys = ['_id', '_index'].concat(Object.keys(d.f).sort());
          var types = Object.assign({ _id: 'keyword', _index: 'keyword' }, D.types);
          var esMode = ui.mode === 'esql';
          h += docTable(d, keys, types, function (k) { return k === '_id' ? d._id : k === '_index' ? d._index : types[k] === 'date' ? E.fmt(E.parseDate(d.f[k])) : Array.isArray(d.f[k]) ? d.f[k].join(', ') : String(d.f[k]); }, function (k) {
            return '<button type="button" class="exp-ibtn" data-act="ffor" data-f="' + esc(k) + '" aria-label="Filter for value" title="Filter for value">' + ic('plusc') + '</button><button type="button" class="exp-ibtn" data-act="fout" data-f="' + esc(k) + '" aria-label="Filter out value" title="Filter out value">' + ic('minusc') + '</button>' + (esMode || F.alert ? '' : '<button type="button" class="exp-ibtn' + ((ui.cols[ui.dv] || []).indexOf(k) >= 0 ? ' exp-ibtn-on' : '') + '" data-act="fcol" data-f="' + esc(k) + '" aria-label="Toggle column in table" title="Toggle column in table">' + ic('cols') + '</button><button type="button" class="exp-ibtn" data-act="fexists" data-f="' + esc(k) + '" aria-label="Filter for field present" title="Filter for field present">' + ic('exists') + '</button>');
          });
        }
      } else {
        var cols = ui.esqlRes.columns, ty = {}; cols.forEach(function (c) { ty[c.name] = c.type; });
        if (ui.flyTab === 'json') { var o = {}; cols.forEach(function (c) { o[c.name] = row[c.name] != null && c.type === 'date' ? new Date(row[c.name]).toISOString() : row[c.name]; }); h += '<pre class="exp-json">' + esc(JSON.stringify(o, null, 2)) + '</pre>'; }
        else h += docTable(null, cols.map(function (c) { return c.name; }), ty, function (k) { return row[k] == null ? 'null' : E.esql.fmtValue(row[k], ty[k]); }, null);
      }
      return h + '</div></aside>';
    }
    function alertFlyout(F) {
      var d = X.all[F.i];
      if (!d) return '';
      var f = d.f, r = X.rulesByName[f['kibana.alert.rule.name']], tab = ui.flyTab;
      var h = '<div class="exp-fly-head exp-afly-head"><div class="exp-afly-t"><div class="exp-muted exp-small">' + esc(E.fmt(d.t)) + '</div><h2 class="exp-h2"><button type="button" class="exp-link exp-link-h" data-act="openrule" data-v="' + esc(f['kibana.alert.rule.name']) + '">' + esc(f['kibana.alert.rule.name']) + ' ' + ic('link', 'exp-ic-s') + '</button></h2></div><span class="exp-grow"></span><button type="button" class="exp-hbtn" data-act="flyclose" aria-label="Close this dialog">' + ic('x') + '</button></div>';
      h += '<div class="exp-afly-meta"><div><span class="exp-muted exp-small">Status</span><button type="button" class="exp-link exp-afly-status" data-act="pop" data-v="flystatus" data-i="' + d.i + '">' + statusBadge(f['kibana.alert.workflow_status']) + ic('down', 'exp-ic-xs') + '</button></div><div><span class="exp-muted exp-small">Risk score</span><strong>' + esc(f['kibana.alert.risk_score']) + '</strong></div><div><span class="exp-muted exp-small">Severity</span>' + sevBadge(f['kibana.alert.severity']) + '</div><div><span class="exp-muted exp-small">Assignees</span><span class="exp-muted">—</span></div></div>';
      h += '<div class="exp-tabs exp-fly-tabs" role="tablist">' + [['overview', 'Overview'], ['table', 'Table'], ['json', 'JSON']].map(function (t) { return '<button type="button" role="tab" class="exp-tab' + (tab === t[0] ? ' exp-tab-on' : '') + '" data-act="flytab" data-v="' + t[0] + '" aria-selected="' + (tab === t[0]) + '">' + t[1] + '</button>'; }).join('') + '</div><div class="exp-fly-body">';
      if (tab === 'json') {
        h += '<pre class="exp-json">' + esc(JSON.stringify({ _index: d._index, _id: d._id, _version: 1, _score: null, _source: E.nest(f) }, null, 2)) + '</pre>';
      } else if (tab === 'table') {
        var keys = ['_id', '_index'].concat(Object.keys(f).sort()), types = Object.assign({ _id: 'keyword', _index: 'keyword' }, ALERTIX.types);
        h += docTable(d, keys, types, function (k) { return k === '_id' ? d._id : k === '_index' ? d._index : types[k] === 'date' ? E.fmt(E.parseDate(f[k])) : String(f[k]); }, function (k) { return '<button type="button" class="exp-ibtn" data-act="affor" data-f="' + esc(k) + '" aria-label="Filter for value" title="Filter for value">' + ic('plusc') + '</button><button type="button" class="exp-ibtn" data-act="afout" data-f="' + esc(k) + '" aria-label="Filter out value" title="Filter out value">' + ic('minusc') + '</button>'; });
      } else {
        h += '<details class="exp-asec" open><summary>About</summary><p class="exp-small">' + esc(r ? r.description : '') + '</p><div class="exp-reasonbox"><div class="exp-muted exp-small">Alert reason</div>' + esc(f['kibana.alert.reason']) + '</div>' + (r && r.threat && r.threat.length ? '<div class="exp-muted exp-small">MITRE ATT&amp;CK\u2122</div>' + threatHtml(r.threat) : '') + '</details>';
        var hl = ['host.name', 'user.name', 'user.target.name', 'group.name', 'source.ip', 'destination.ip', 'destination.port', 'source.bytes', 'event.code', 'process.name', 'process.executable', 'process.parent.name', 'process.command_line', 'service.name', 'winlog.event_data.TaskName', 'kibana.alert.threshold_result.count', 'alert_id'].filter(function (k) { return f[k] != null; });
        h += '<details class="exp-asec" open><summary>Investigation</summary><div class="exp-muted exp-small">Highlighted fields</div><table class="exp-table exp-dtable"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>' + hl.map(function (k) { return '<tr><td class="exp-mono exp-small">' + esc(k) + '</td><td class="exp-dval">' + esc(f[k]) + '</td></tr>'; }).join('') + '</tbody></table><div class="exp-pop-row"><button type="button" class="exp-btn exp-btn-s" data-act="nyi" data-what="Investigating in Timeline">' + ic('timeline', 'exp-ic-s') + ' Investigate in timeline</button></div></details>';
        var sameHost = f['host.name'] ? ALERTS.filter(function (x) { return x.f['host.name'] === f['host.name']; }).length : 0;
        var sameUser = f['user.name'] ? ALERTS.filter(function (x) { return x.f['user.name'] === f['user.name']; }).length : 0;
        var sameSrc = f['source.ip'] ? ALERTS.filter(function (x) { return x.f['source.ip'] === f['source.ip']; }).length : 0;
        h += '<details class="exp-asec" open><summary>Insights</summary><div class="exp-ins">' + (f['host.name'] ? '<div><span class="exp-muted exp-small">Host</span><strong>' + esc(f['host.name']) + '</strong><span class="exp-small">' + nf(sameHost) + ' alerts on this host</span></div>' : '') + (f['user.name'] ? '<div><span class="exp-muted exp-small">User</span><strong>' + esc(f['user.name']) + '</strong><span class="exp-small">' + nf(sameUser) + ' alerts for this user</span></div>' : '') + (f['source.ip'] ? '<div><span class="exp-muted exp-small">Source IP</span><strong>' + esc(f['source.ip']) + '</strong><span class="exp-small">' + nf(sameSrc) + ' alerts from this address</span></div>' : '') + '</div><p class="exp-muted exp-small">Counts cover every alert stored in this deployment, whatever the status or time range.</p></details>';
        h += '<details class="exp-asec"><summary>Response</summary><p class="exp-muted exp-small">Response actions are not part of this lab.</p></details>';
      }
      h += '</div><div class="exp-fly-foot"><span class="exp-grow"></span><button type="button" class="exp-btn exp-btn-p" data-act="pop" data-v="ata" data-i="' + d.i + '">Take action ' + ic('down', 'exp-ic-xs') + '</button></div>';
      return h;
    }

    function draw() {
      var body = ui.view === 'discover' ? viewDiscover() : ui.view === 'alerts' ? viewAlerts() : ui.view === 'rules' ? viewRules() : viewRule();
      var sec = ui.view !== 'discover';
      var sy = window.scrollY, tEl = host.querySelector('.exp-toast');
      host.innerHTML ='<div class="exp-app' + (sec ? ' exp-app-sec' : '') + '">' + header() + '<div class="exp-body">' + (sec ? snav() : '') + '<div class="exp-content">' + body + '</div></div>' + gnav() + popover() + flyout() + '</div>';
      if (tEl) host.appendChild(tEl);
      placePop();
      if (ui.focus) {
        var el = host.querySelector('[data-inp="' + ui.focus + '"]');
        if (el) { el.focus(); if (el.setSelectionRange && el.type !== 'number' && el.type !== 'search' || el.tagName === 'TEXTAREA') try { var pos = ui.caret != null ? ui.caret : el.value.length; el.setSelectionRange(pos, pos); } catch (e) {} }
        ui.focus = null; ui.caret = null;
      }
      if (Math.abs(window.scrollY - sy) > 2) window.scrollTo(0, sy);
    }
    function placePop() {
      var pop = host.querySelector('.exp-pop');
      if (!pop || !ui.pop || !ui.pop.anchor) return;
      var a = host.querySelector(ui.pop.anchor), app2 = host.querySelector('.exp-app');
      if (!a || !app2) return;
      var ar = a.getBoundingClientRect(), hr = app2.getBoundingClientRect();
      var left = ui.pop.kind === 'field' ? ar.right - hr.left + 6 : ar.left - hr.left, maxL = hr.width - pop.offsetWidth - 8;
      if (ui.pop.kind === 'field' && left > maxL) left = ar.left - hr.left;
      pop.style.top = (ui.pop.kind === 'field' ? ar.top - hr.top - 6 : ar.bottom - hr.top + 6) + 'px';
      pop.style.left = Math.max(8, Math.min(left, maxL)) + 'px';
      if (ui.pop.right) { pop.style.left = Math.max(8, Math.min(ar.right - hr.left - pop.offsetWidth, maxL)) + 'px'; }
    }

    function go(view) {
      ui.view = view; ui.nav = false; ui.pop = null; ui.fly = null; ui.page = 0;
      log('view', view + (view === 'rule' ? ' ' + ui.ruleId : ''));
      draw(); var top = host.getBoundingClientRect().top + window.scrollY - 60; if (window.scrollY > top) window.scrollTo(0, Math.max(0, top));
    }
    function addFilter(f, why) {
      var dup = ui.filters.filter(function (x) { return x.field === f.field && x.type === f.type && String(x.value) === String(f.value) && !!x.negate === !!f.negate && x.gte === f.gte && x.lte === f.lte; })[0];
      if (!dup) ui.filters.push(f);
      ui.page = 0;
      mark('filter');
      log('filter', (why ? why + ': ' : '') + E.filterLabel(f));
    }
    function valueFilter(d, f, negate) {
      var L = E.leaves(d, f);
      if (!L.length) return null;
      if (dv().types[f] === 'date') { var t = E.parseDate(L[0]); return { field: f, type: 'range', gte: E.iso(t), lte: E.iso(t), negate: negate }; }
      return L.length === 1 ? { field: f, type: 'phrase', value: String(L[0]), negate: negate } : { field: f, type: 'phrases', values: L.map(String), negate: negate };
    }
    function esqlLit(v, type) {
      if (v == null) return 'null';
      if (typeof v === 'number' && type !== 'date') return String(v);
      if (type === 'date') return '"' + new Date(v).toISOString() + '"';
      return '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    }
    function esqlAppend(field, v, type, neg) {
      var col = /^[A-Za-z_@][A-Za-z0-9_@.]*$/.test(field) ? field : '`' + field + '`';
      ui.esqlDraft = ui.esqlDraft.replace(/\s+$/, '') + '\n| WHERE ' + col + (neg ? ' != ' : ' == ') + esqlLit(v, type);
      runEsql();
      mark('filter');
    }
    function applyQuery() {
      var err = E.check(ui.qDraft, dv());
      if (err) { ui.qErr = err; try { E.parse(ui.qDraft); ui.qErrPos = null; } catch (e) { ui.qErrPos = e.pos; } log('kql error', ui.qDraft + ' -> ' + err); draw(); return; }
      ui.qErr = ''; ui.q = ui.qDraft; ui.page = 0;
      if (ui.q.trim()) { mark('kql'); log('kql', dv().title + ': ' + ui.q); }
      draw();
    }
    function applyAlertQuery() {
      var A = ui.al, err = E.check(A.qDraft, alertSchema());
      if (err) { A.qErr = err; log('alerts kql error', A.qDraft + ' -> ' + err); draw(); return; }
      A.qErr = ''; A.q = A.qDraft; A.page = 0;
      if (A.q.trim()) log('alerts kql', A.q);
      draw();
    }
    function openPop(kind, btn, extra) {
      var anchor = null;
      if (btn) {
        var v = btn.getAttribute('data-v'), i = btn.getAttribute('data-i'), f = btn.getAttribute('data-f'), w = btn.getAttribute('data-w'), c = btn.getAttribute('data-c');
        anchor = '[data-act="' + btn.getAttribute('data-act') + '"][data-v="' + v + '"]' + (i != null ? '[data-i="' + i + '"]' : '') + (w ? '[data-w="' + w + '"]' : '') + (c != null ? '[data-c="' + c + '"]' : '') + (f ? '[data-f="' + String(f).replace(/["\\]/g, '\\$&') + '"]' : '');
      }
      ui.pop = { kind: kind, anchor: anchor };
      for (var k in (extra || {})) ui.pop[k] = extra[k];
      draw();
    }
    function readAF() {
      var f = ui.pop.f;
      var g = function (n) { var el = host.querySelector('[data-inp="' + n + '"]'); return el ? el.value : undefined; };
      if (g('af-field') != null) f.field = g('af-field').trim();
      if (g('af-op') != null) f.op = g('af-op');
      if (g('af-val') != null) f.val = g('af-val');
      if (g('af-lo') != null) f.lo = g('af-lo');
      if (g('af-hi') != null) f.hi = g('af-hi');
    }
    function buildFilter(f) {
      if (!f.field) return 'Select a field.';
      if (!dv().types[f.field]) return 'The field "' + f.field + '" is not in this data view. Pick one from the list.';
      var neg = /^(isnot|notoneof|notbetween|notexists)$/.test(f.op);
      if (f.op === 'exists' || f.op === 'notexists') return { field: f.field, type: 'exists', negate: neg };
      if (f.op === 'between' || f.op === 'notbetween') { if (!f.lo && !f.hi) return 'Enter the start or the end of the range.'; return { field: f.field, type: 'range', gte: f.lo || '', lte: f.hi || '', negate: neg }; }
      if (f.op === 'oneof' || f.op === 'notoneof') { var vs = String(f.val || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean); if (!vs.length) return 'Enter at least one value.'; return { field: f.field, type: 'phrases', values: vs, negate: neg }; }
      if (!String(f.val || '').trim()) return 'Enter a value.';
      return { field: f.field, type: 'phrase', value: String(f.val).trim(), negate: neg };
    }
    function toEdit(fl) {
      var op = fl.type === 'exists' ? 'exists' : fl.type === 'range' ? 'between' : fl.type === 'phrases' ? 'oneof' : 'is';
      if (fl.negate) op = { exists: 'notexists', between: 'notbetween', oneof: 'notoneof', is: 'isnot' }[op];
      return { field: fl.field, op: op, val: fl.type === 'phrases' ? fl.values.join(', ') : fl.value, lo: fl.gte, hi: fl.lte };
    }
    function setWf(keys, status, why) {
      var code = status === 'acknowledged' ? 'a' : status === 'closed' ? 'c' : null, n = 0;
      keys.forEach(function (d) {
        var k = alertKey(d);
        if (code) st.wf[k] = code; else delete st.wf[k];
        if (d.f['kibana.alert.workflow_status'] !== status) n++;
        d.f['kibana.alert.workflow_status'] = status;
      });
      var stored = Object.keys(st.wf).length;
      if (stored > 1500) { toast('Status changes are saved for at most 1,500 alerts per scenario. Some older changes will not be kept.'); Object.keys(st.wf).slice(0, stored - 1500).forEach(function (k) { delete st.wf[k]; }); }
      save();
      mark('status');
      log('alert status', status + ' x' + keys.length + (why ? ' (' + why + ')' : '') + (keys.length <= 3 ? ': ' + keys.map(alertKey).join(', ') : ''));
      toast('Successfully marked ' + nf(keys.length) + ' alert' + (keys.length === 1 ? '' : 's') + ' as ' + status + '.');
      return n;
    }

    host.onclick = function (e) {
      var b = e.target.closest ? e.target.closest('[data-act]') : null;
      var gs = e.target.closest && e.target.closest('.exp-guide > summary');
      if (gs) { ui.guideOpen = !gs.parentNode.open; return; }
      var fs = e.target.closest && e.target.closest('.exp-fsec > summary');
      if (fs) { var k0 = fs.parentNode.getAttribute('data-sec'); ui.secOpen[k0] = !fs.parentNode.open; return; }
      if (ui.pop && !e.target.closest('.exp-pop') && !(b && (b.getAttribute('data-act') === 'pop'))) {
        ui.pop = null;
        if (!b) { draw(); return; }
      }
      if (!b || !host.contains(b)) return;
      var act = b.getAttribute('data-act'), v = b.getAttribute('data-v'), fld = b.getAttribute('data-f'), idx = +b.getAttribute('data-i');
      if (b.tagName === 'INPUT' && b.type === 'checkbox' && act !== 'colt' && act !== 'selone' && act !== 'selpage') { e.preventDefault(); }
      var A = ui.al, d;
      switch (act) {
        case 'nyi': nyi(b.getAttribute('data-what')); if (b.tagName === 'INPUT') { b.checked = !b.checked; } return;
        case 'gnav': ui.nav = !ui.nav; ui.pop = null; draw(); return;
        case 'nav': if (v === 'rules' || v === 'alerts' || v === 'discover') go(v); return;
        case 'side': ui.side = !ui.side; draw(); return;
        case 'pop':
          if (ui.pop && ui.pop.kind === (v === 'pill' || v === 'apill' ? 'pill' : v) && ui.pop.i === (b.getAttribute('data-i') == null ? undefined : idx) && ui.pop.f === (fld || undefined) && ui.pop.c === (b.getAttribute('data-c') || undefined) && ui.pop.w === (b.getAttribute('data-w') || undefined)) { ui.pop = null; draw(); return; }
          if (v === 'addf') { openPop('addf', host.querySelector('[data-act="pop"][data-v="addf"]') ? null : null, { f: { field: '', op: 'is', val: '' }, anchor: '.exp-qbox' }); ui.pop.anchor = '.exp-qbox'; draw(); return; }
          if (v === 'pill') { openPop('pill', b, { i: idx }); return; }
          if (v === 'field') { openPop('field', b, { f: fld }); mark('field'); log('field details', fld); return; }
          if (v === 'date' || v === 'adate') { openPop(v, b, { w: b.getAttribute('data-w') }); return; }
          if (v === 'colhead') { openPop('colhead', b, { f: fld }); return; }
          if (v === 'ctl') { openPop('ctl', b, { c: b.getAttribute('data-c') }); return; }
          if (v === 'arow' || v === 'ata' || v === 'flystatus') { openPop(v, b, { i: idx, right: v !== 'flystatus' }); return; }
          openPop(v, b, { right: v === 'display' || v === 'bulk' || v === 'esqldoc' || v === 'history' });
          return;
        case 'popclose': ui.pop = null; draw(); return;
        case 'mode':
          ui.pop = null; ui.fly = null; ui.page = 0;
          if (v === 'esql') {
            ui.mode = 'esql';
            if (!ui.esqlDraft) ui.esqlDraft = 'FROM ' + dv().title + (ui.q ? '\n| WHERE ' + '/* add conditions */ TRUE' : '') + '\n| LIMIT 10';
            if (ui.q) ui.esqlDraft = 'FROM ' + dv().title + '\n| LIMIT 10';
            runEsql(); log('mode', 'ES|QL');
          } else { ui.mode = 'kql'; log('mode', 'classic'); }
          draw(); return;
        case 'newsearch': ui.q = ui.qDraft = ''; ui.qErr = ''; ui.filters = []; ui.cols[ui.dv] = []; ui.sort = { f: null, dir: 'desc' }; ui.page = 0; if (ui.mode === 'esql') { ui.esqlDraft = 'FROM ' + dv().title + '\n| LIMIT 10'; runEsql(); } draw(); return;
        case 'dvpick': ui.dv = v; ui.pop = null; ui.page = 0; ui.sort = { f: null, dir: 'desc' }; ui.fly = null; ui.breakdown = ''; mark('dv'); mark('dv' + v); var e1 = E.check(ui.q, dv()); if (e1) { ui.q = ''; ui.qDraft = ''; } log('data view', dv().title); draw(); return;
        case 'apply':
          if (ui.mode === 'esql') { var ta = host.querySelector('[data-inp="esql"]'); if (ta) ui.esqlDraft = ta.value; runEsql(); draw(); return; }
          var qi = host.querySelector('[data-inp="q"]'); if (qi) ui.qDraft = qi.value;
          applyQuery(); return;
        case 'aapply': var aqi = host.querySelector('[data-inp="aq"]'); if (aqi) A.qDraft = aqi.value; applyAlertQuery(); return;
        case 'showdates': if (v === 'a') A.showDates = true; else ui.showDates = true; draw(); return;
        case 'tset': var o = v === 'a' ? A : ui; o.from = b.getAttribute('data-a'); o.to = b.getAttribute('data-b'); o.showDates = false; ui.pop = null; o.page = 0; if (v !== 'a') ui.page = 0; mark('time'); log('time range', (v === 'a' ? 'alerts ' : '') + o.from + ' to ' + o.to); if (v !== 'a' && ui.mode === 'esql' && ui.esql) runEsql(); draw(); return;
        case 'qsapply':
          var o2 = v === 'a' ? A : ui, n = +(host.querySelector('[data-inp="qsn"]') || {}).value, u = (host.querySelector('[data-inp="qsu"]') || {}).value;
          if (n > 0 && u) { o2.from = 'now-' + n + u; o2.to = 'now'; o2.showDates = false; ui.pop = null; mark('time'); log('time range', o2.from); if (v !== 'a' && ui.mode === 'esql' && ui.esql) runEsql(); }
          draw(); return;
        case 'dset':
          var o3 = v === 'a' ? A : ui, val = (host.querySelector('[data-inp="dval"]') || {}).value || '', t = E.parseDate(val);
          if (isNaN(t)) { ui.pop.err = 'Invalid date. Use Feb 1, 2027 @ 14:00:00.000 or 2027-02-01T14:00:00.'; ui.pop.val = val; draw(); return; }
          o3[ui.pop.w] = E.iso(t); o3.showDates = true; ui.pop = null; mark('time'); log('time range', o3.from + ' to ' + o3.to); if (v !== 'a' && ui.mode === 'esql' && ui.esql) runEsql(); draw(); return;
        case 'dnow': var o4 = v === 'a' ? A : ui; o4[ui.pop.w] = 'now'; o4.showDates = true; ui.pop = null; draw(); return;
        case 'zoom': ui.from = E.iso(+b.getAttribute('data-a')); ui.to = E.iso(+b.getAttribute('data-b')); ui.showDates = true; ui.page = 0; log('zoom', ui.from); if (ui.mode === 'esql' && ui.esql) runEsql(); draw(); return;
        case 'chart': ui.chart = !ui.chart; draw(); return;
        case 'dtab': ui.tab = v; draw(); return;
        case 'page': ui.page = Math.max(0, +v); draw(); return;
        case 'apage': A.page = Math.max(0, +v); draw(); return;
        case 'coladd': case 'fcol':
          var cl = ui.cols[ui.dv] || (ui.cols[ui.dv] = []);
          if (act === 'fcol' && cl.indexOf(fld) >= 0) cl.splice(cl.indexOf(fld), 1);
          else if (cl.indexOf(fld) < 0) { cl.push(fld); mark('column'); log('add column', fld); }
          if (act === 'coladd') ui.pop = null;
          draw(); return;
        case 'colx': var cx = ui.cols[ui.dv] || []; if (cx.indexOf(fld) >= 0) cx.splice(cx.indexOf(fld), 1); ui.pop = null; draw(); return;
        case 'colt': var ct = ui.cols[ui.dv] || (ui.cols[ui.dv] = []); if (ct.indexOf(fld) >= 0) ct.splice(ct.indexOf(fld), 1); else { ct.push(fld); mark('column'); } draw(); return;
        case 'colreset': ui.cols[ui.dv] = []; ui.pop = null; draw(); return;
        case 'colsort': ui.sort = { f: fld, dir: v }; ui.pop = null; ui.page = 0; mark('sort'); log('sort', fld + ' ' + v); draw(); return;
        case 'sortdir': ui.sort.dir = v; ui.pop = null; ui.page = 0; mark('sort'); draw(); return;
        case 'colmove': var cm = ui.cols[ui.dv] || [], ci = cm.indexOf(fld), nj = ci + (+v); if (ci >= 0 && nj >= 0 && nj < cm.length) { cm.splice(ci, 1); cm.splice(nj, 0, fld); } ui.pop = null; draw(); return;
        case 'inspect':
          d = X.all[idx]; if (!d) return;
          var lst = sortDocs(docsResult()).slice(0, ui.sample).map(function (x) { return x.i; });
          ui.fly = { kind: 'doc', i: idx, list: lst }; ui.flyQ = ''; ui.flyTab = ui.flyTab === 'overview' ? 'table' : ui.flyTab; ui.pop = null;
          mark('doc'); log('inspect', d._index + ' ' + (d.f['@timestamp'] || '') + ' ' + (d.f['host.name'] || '')); draw(); return;
        case 'inspectrow':
          var rr = +b.getAttribute('data-r');
          ui.fly = { kind: 'row', r: rr, list: ui.esqlRes.rows.map(function (x, i) { return i; }) }; ui.flyQ = ''; if (ui.flyTab === 'overview') ui.flyTab = 'table'; ui.pop = null; mark('doc'); draw(); return;
        case 'flynav':
          var F = ui.fly, L2 = F.list || [], p0 = L2.indexOf(F.kind === 'doc' ? F.i : F.r), np = p0 + (+v);
          if (np >= 0 && np < L2.length) { if (F.kind === 'doc') F.i = L2[np]; else F.r = L2[np]; }
          draw(); return;
        case 'flyclose': ui.fly = null; ui.pop = null; draw(); return;
        case 'flytab': ui.flyTab = v; ui.pop = null; if (v === 'json') mark('json'); draw(); return;
        case 'ffor': case 'fout':
          d = ui.fly && ui.fly.kind === 'doc' ? X.all[ui.fly.i] : ui.fly && ui.fly.kind === 'row' && ui.esqlRes && ui.esqlRes.rows[ui.fly.r] ? ui.esqlRes.rows[ui.fly.r].__d : null;
          if (!d) return;
          if (ui.mode === 'esql') { var ty0 = (ui.esqlRes.columns.filter(function (c) { return c.name === fld; })[0] || {}).type; var rv = ui.esqlRes.rows[ui.fly.r]; var vv0 = rv && fld in rv ? rv[fld] : d.f[fld]; if (vv0 == null || Array.isArray(vv0)) { toast('This value cannot be added as a filter.'); return; } ui.fly = null; esqlAppend(fld, vv0, ty0 || (dv().types[fld] === 'date' ? 'date' : null), act === 'fout'); draw(); return; }
          var vf = valueFilter(d, fld, act === 'fout'); if (vf) { addFilter(vf, 'document'); ui.fly = null; } draw(); return;
        case 'fexists': ui.pop = null; addFilter({ field: fld, type: 'exists' }, 'field present'); ui.fly = null; draw(); return;
        case 'cellfor': case 'cellout':
          var kind = b.getAttribute('data-k'), neg = act === 'cellout';
          if (kind === 'doc') { var vf2 = valueFilter(X.all[idx], fld, neg); if (vf2) addFilter(vf2, 'cell'); draw(); return; }
          if (kind === 'row') { var row = ui.esqlRes.rows[idx], cty = (ui.esqlRes.columns.filter(function (c) { return c.name === fld; })[0] || {}).type; esqlAppend(fld, row[fld], cty, neg); draw(); return; }
          if (kind === 'alert') { d = X.all[idx]; var av = d.f[fld]; var cur = A.qDraft.trim(); var clause = (neg ? 'not ' : '') + fld + ': "' + String(av).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; A.qDraft = cur ? '(' + cur + ') and ' + clause : clause; applyAlertQuery(); mark('filter'); return; }
          return;
        case 'tvfor': case 'tvout':
          ui.pop = null;
          if (ui.mode === 'esql') { var tcol = (ui.esqlRes.columns.filter(function (c) { return c.name === fld; })[0] || {}); var raw = v; if (/^(long|integer|double)$/.test(tcol.type) && isFinite(Number(v))) raw = Number(v); if (tcol.type === 'date') raw = E.parseDate(v); esqlAppend(fld, raw, tcol.type, act === 'tvout'); draw(); return; }
          addFilter({ field: fld, type: 'phrase', value: v, negate: act === 'tvout' }, 'field popover'); draw(); return;
        case 'afsave':
          readAF();
          var res = buildFilter(ui.pop.f);
          if (typeof res === 'string') { ui.pop.err = res; draw(); return; }
          if (ui.pop.kind === 'edit') { ui.filters[ui.pop.i] = res; log('filter', 'edit: ' + E.filterLabel(res)); } else addFilter(res, 'add filter');
          ui.pop = null; draw(); return;
        case 'pilledit': var pf = ui.filters[idx]; ui.pop = { kind: 'edit', i: idx, f: toEdit(pf), anchor: '.exp-qbox' }; draw(); return;
        case 'pillneg': ui.filters[idx].negate = !ui.filters[idx].negate; ui.pop = null; draw(); return;
        case 'pilldis': ui.filters[idx].disabled = !ui.filters[idx].disabled; ui.pop = null; draw(); return;
        case 'pillx': ui.filters.splice(idx, 1); ui.pop = null; ui.page = 0; draw(); return;
        case 'fall': if (v === 'del') ui.filters = []; else ui.filters.forEach(function (f) { if (v === 'dis') f.disabled = true; else f.negate = !f.negate; }); ui.pop = null; draw(); return;
        case 'histpick': ui.esqlDraft = st.hist[idx] || ui.esqlDraft; ui.pop = null; runEsql(); draw(); return;
        case 'achart': A.chart = v; draw(); return;
        case 'sevpick': A.sev = [v]; A.page = 0; draw(); return;
        case 'rulepick': A.rule = v; A.page = 0; log('alerts rule filter', v); draw(); return;
        case 'arulex': A.rule = ''; draw(); return;
        case 'ctlstatus': A.status = v; A.page = 0; A.sel = {}; ui.pop = null; log('alerts status filter', v); draw(); return;
        case 'ctlpick': var c3 = b.getAttribute('data-c'), arr = A[c3], at = arr.indexOf(v); if (at >= 0) arr.splice(at, 1); else arr.push(v); A.page = 0; draw(); return;
        case 'ctlclear': A[b.getAttribute('data-c')] = []; ui.pop = null; draw(); return;
        case 'asort': if (A.sort.f === fld) A.sort.dir = A.sort.dir === 'asc' ? 'desc' : 'asc'; else A.sort = { f: fld, dir: fld === '@timestamp' || fld === 'kibana.alert.risk_score' ? 'desc' : 'asc' }; A.page = 0; draw(); return;
        case 'selone': var sk = b.getAttribute('data-k'); if (A.sel[sk]) delete A.sel[sk]; else A.sel[sk] = 1; draw(); return;
        case 'selpage':
          var list0 = []; try { list0 = alertFiltered(alertResults()); } catch (e2) { list0 = []; }
          var pageRows = list0.slice(A.page * A.per, A.page * A.per + A.per), allOn = pageRows.every(function (x) { return A.sel[alertKey(x)]; });
          pageRows.forEach(function (x) { if (allOn) delete A.sel[alertKey(x)]; else A.sel[alertKey(x)] = 1; }); draw(); return;
        case 'selall': try { alertFiltered(alertResults()).forEach(function (x) { A.sel[alertKey(x)] = 1; }); } catch (e3) {} draw(); return;
        case 'selnone': A.sel = {}; draw(); return;
        case 'wf':
          var k2 = b.getAttribute('data-k'), targets;
          if (k2 === 'bulk') targets = ALERTS.filter(function (x) { return A.sel[alertKey(x)]; });
          else targets = [X.all[+b.getAttribute('data-i')]].filter(Boolean);
          setWf(targets, v, k2 === 'bulk' ? 'bulk' : k2 === 'ata' ? 'flyout' : 'row');
          if (k2 === 'bulk') A.sel = {};
          ui.pop = null; draw(); return;
        case 'ainspect': d = X.all[idx]; if (!d) return; ui.fly = { kind: 'alert', i: idx }; ui.flyTab = 'overview'; ui.flyQ = ''; ui.pop = null; mark('alertfly'); log('alert details', (d.f.alert_id || d._id) + ' ' + d.f['kibana.alert.rule.name']); draw(); return;
        case 'affor': case 'afout':
          d = X.all[ui.fly.i]; var af = d.f[fld]; if (af == null) return;
          var cl2 = (act === 'afout' ? 'not ' : '') + fld + ': "' + String(af).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
          A.qDraft = A.qDraft.trim() ? '(' + A.qDraft.trim() + ') and ' + cl2 : cl2; ui.fly = null; mark('filter'); applyAlertQuery(); return;
        case 'openrule': var r0 = ruleById(v); if (r0) { ui.ruleId = r0.id; ui.ruleTab = 'alerts'; go('rule'); } return;
        case 'rulealerts': A.rule = v; A.status = 'all'; A.from = 'now-' + (scn.defaultRange || '7d'); A.to = 'now'; A.page = 0; go('alerts'); return;
        case 'ruletab': ui.ruleTab = v; draw(); return;
        case 'rtab': ui.rl.tab = v; draw(); return;
        case 'ren': ui.rl.en = ui.rl.en === v ? '' : v; draw(); return;
        case 'rrefresh': toast('Rules refreshed.'); return;
        case 'rswitch': nyi('Enabling or disabling rules'); return;
      }
    };
    host.onkeydown = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (e.key === 'Escape') { if (ui.pop) { ui.pop = null; draw(); return; } if (ui.fly) { ui.fly = null; draw(); return; } if (ui.nav) { ui.nav = false; draw(); } return; }
      if (inp === 'esql' && e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); ui.esqlDraft = t.value; runEsql(); draw(); return; }
      if (e.key !== 'Enter') { if ((e.key === ' ' || e.key === 'Enter') && t.classList && t.classList.contains('exp-clkrow')) { e.preventDefault(); t.click(); } return; }
      if (t.classList && t.classList.contains('exp-clkrow')) { e.preventDefault(); t.click(); return; }
      if (inp === 'q') { e.preventDefault(); ui.qDraft = t.value; applyQuery(); }
      else if (inp === 'aq') { e.preventDefault(); ui.al.qDraft = t.value; applyAlertQuery(); }
      else if (inp === 'qsn') { e.preventDefault(); var bb = host.querySelector('[data-act="qsapply"]'); if (bb) bb.click(); }
      else if (inp === 'dval') { e.preventDefault(); var bd = host.querySelector('[data-act="dset"]'); if (bd) bd.click(); }
      else if (inp === 'af-val' || inp === 'af-lo' || inp === 'af-hi') { e.preventDefault(); var bs = host.querySelector('[data-act="afsave"]'); if (bs) bs.click(); }
    };
    host.oninput = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (inp === 'q') { ui.qDraft = t.value; var up = host.querySelector('.exp-update span'); if (up) up.textContent = ui.qDraft !== ui.q ? 'Update' : 'Refresh'; }
      else if (inp === 'aq') ui.al.qDraft = t.value;
      else if (inp === 'esql') {
        ui.esqlDraft = t.value;
        var ln = host.querySelector('.exp-lnums'); if (ln) ln.innerHTML = t.value.split('\n').map(function (x, i) { return '<span>' + (i + 1) + '</span>'; }).join('');
        var rows = Math.min(10, Math.max(3, t.value.split('\n').length)); if (t.rows !== rows) t.rows = rows;
      }
      else if (inp === 'flyq') { ui.flyQ = t.value; ui.focus = 'flyq'; draw(); }
      else if (inp === 'fieldq') { ui.fieldQ = t.value; ui.focus = 'fieldq'; draw(); }
      else if (inp === 'colq') { ui.pop.q = t.value; ui.focus = 'colq'; draw(); }
      else if (inp === 'dvq') { ui.pop.q = t.value; ui.focus = 'dvq'; draw(); }
      else if (inp === 'ctlq') { ui.pop.q = t.value; ui.focus = 'ctlq'; draw(); }
      else if (inp === 'rq') { ui.rl.q = t.value; ui.focus = 'rq'; draw(); }
    };
    host.onchange = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (inp === 'per') { ui.per = +t.value; ui.page = 0; draw(); }
      else if (inp === 'interval') { ui.interval = t.value; draw(); }
      else if (inp === 'breakdown') { ui.breakdown = t.value; if (t.value) log('break down by', t.value); draw(); }
      else if (inp === 'sample') { ui.sample = +t.value; ui.page = 0; ui.pop = null; draw(); }
      else if (inp === 'af-op' || inp === 'af-field') { readAF(); ui.pop.err = ''; draw(); }
    };

    if (params.esql) runEsql();
    if (ui.view === 'rule' && !ruleById(ui.ruleId)) ui.view = 'rules';
    if (ui.view === 'discover') mark('dv' + ui.dv);
    log('open', sid + ' ' + ui.view);
    draw();
  }
})();
