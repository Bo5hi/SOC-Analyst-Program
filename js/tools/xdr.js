(function () {
  var T = window.SOC_TOOLS;
  var E = window.KST_XDR = {};
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  E.esc = esc;

  E.BANDS = [
    { k: 'critical', name: 'Critical', min: 15, max: null, color: '#BD271E', label: 'Rule level 15 or higher' },
    { k: 'high', name: 'High', min: 12, max: 14, color: '#B88514', label: 'Rule level 12 to 14' },
    { k: 'medium', name: 'Medium', min: 7, max: 11, color: '#006BB8', label: 'Rule level 7 to 11' },
    { k: 'low', name: 'Low', min: 0, max: 6, color: '#00807A', label: 'Rule level 0 to 6' }
  ];
  E.band = function (level) {
    level = Number(level);
    if (level >= 15) return 'critical';
    if (level >= 12) return 'high';
    if (level >= 7) return 'medium';
    return 'low';
  };
  E.PALETTE = ['#54B399', '#6092C0', '#D36086', '#9170B8', '#CA8EAE', '#D6BF57', '#B9A888', '#DA8B45', '#AA6556', '#E7664C'];
  E.TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
  E.TEXT = { full_log: 1, 'data.win.system.message': 1 };

  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function p2(n) { return (n < 10 ? '0' : '') + n; }
  function p3(n) { return n < 10 ? '00' + n : n < 100 ? '0' + n : '' + n; }
  E.fmt = function (ms) {
    var d = new Date(ms);
    if (isNaN(d.getTime())) return '';
    return MON[d.getUTCMonth()] + ' ' + p2(d.getUTCDate()) + ', ' + d.getUTCFullYear() + ' @ ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ':' + p2(d.getUTCSeconds()) + '.' + p3(d.getUTCMilliseconds());
  };
  E.fmtShort = function (ms, span) {
    var d = new Date(ms);
    var hm = p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes());
    if (span <= 2 * 3600000) return hm + ':' + p2(d.getUTCSeconds());
    if (span <= 2 * 86400000) return hm;
    return MON[d.getUTCMonth()] + ' ' + p2(d.getUTCDate()) + (span <= 8 * 86400000 ? ' ' + hm : '');
  };
  E.parseTs = function (s) {
    return Date.parse(String(s).replace(/([+-]\d{2})(\d{2})$/, '$1:$2'));
  };
  E.parseDate = function (s) {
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
  function docId(s) {
    var a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', out = '', h = fnv(s);
    for (var i = 0; i < 20; i++) { h = fnv(h + '|' + s + '|' + i); out += a.charAt(h % 64); }
    return out;
  }

  E.flatten = function (obj) {
    var out = {};
    (function walk(o, pre) {
      Object.keys(o).forEach(function (k) {
        var v = o[k], p = pre ? pre + '.' + k : k;
        if (v && typeof v === 'object' && !Array.isArray(v)) walk(v, p);
        else out[p] = v;
      });
    })(obj, '');
    return out;
  };
  E.prep = function (alerts) {
    return alerts.map(function (d, i) {
      if (!d.full_log && d.decoder && d.decoder.name === 'windows_eventchannel' && d.data && d.data.win) d.full_log = JSON.stringify({ win: d.data.win });
      var t = E.parseTs(d.timestamp), dt = new Date(t);
      var w = { d: d, i: i, t: t, idx: 'wazuh-alerts-4.x-' + dt.getUTCFullYear() + '.' + p2(dt.getUTCMonth() + 1) + '.' + p2(dt.getUTCDate()), id: docId(d.id || i) };
      w.f = E.flatten(d);
      w.f._index = w.idx;
      w.f._id = w.id;
      return w;
    });
  };
  E.get = function (w, f) {
    if (w.f) return w.f[f];
    var o = w;
    f.split('.').forEach(function (k) { o = o == null ? undefined : o[k]; });
    return o;
  };
  function leafList(v) {
    if (v == null || v === '') return [];
    return Array.isArray(v) ? v.filter(function (x) { return x != null && x !== ''; }) : [v];
  }
  E.leaves = function (w, f) {
    if (f.indexOf('*') < 0) return leafList(w.f[f]);
    var re = new RegExp('^' + f.split('*').map(reEsc).join('.*') + '$', 'i'), out = [];
    Object.keys(w.f).forEach(function (k) { if (k.charAt(0) !== '_' && re.test(k)) out = out.concat(leafList(w.f[k])); });
    return out;
  };
  E.fieldList = function (list) {
    var seen = {};
    list.forEach(function (w) { Object.keys(w.f).forEach(function (k) { if (k.charAt(0) !== '_') seen[k] = typeof w.f[k] === 'number' ? 'number' : 'string'; }); });
    seen.timestamp = 'date';
    return Object.keys(seen).sort().map(function (k) { return { name: k, type: seen[k] }; });
  };
  function reEsc(s) { return String(s).replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }

  var WILD = '\u0001';
  function DqlError(msg, pos) { var e = new Error(msg); e.pos = pos; e.dql = true; return e; }
  E.tokenize = function (q) {
    var toks = [], i = 0, n = q.length, c;
    while (i < n) {
      c = q.charAt(i);
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')') { toks.push({ t: c, p: i }); i++; continue; }
      if (c === ':') {
        toks.push({ t: ':', p: i }); i++;
        var j = i;
        while (j < n && /\s/.test(q.charAt(j))) j++;
        var b = q.charAt(j);
        if (b === '[' || b === '{') {
          var k = j + 1;
          while (k < n && q.charAt(k) !== ']' && q.charAt(k) !== '}') k++;
          if (k >= n) throw DqlError('A range that starts with ' + b + ' needs a closing ] or }.', j);
          var mm = /^\s*("?)([^"\s]*)\1\s+to\s+("?)([^"\s]*)\3\s*$/i.exec(q.slice(j + 1, k));
          if (!mm || !mm[2] || !mm[4]) throw DqlError('Write a range as [low TO high], for example rule.level:[12 TO 15].', j);
          toks.push({ t: 'range', lo: mm[2], hi: mm[4], il: b === '[', ih: q.charAt(k) === ']', p: j });
          i = k + 1;
        }
        continue;
      }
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
        if (i >= n) throw DqlError('A quoted value is missing its closing double quote (").', st);
        i++;
        toks.push({ t: 'str', v: s, raw: q.slice(st, i), p: st });
        continue;
      }
      if (c === '{' || c === '}' || c === '[' || c === ']') throw DqlError('The character ' + c + ' must be inside double quotes, for example field:"' + c + '...".', i);
      var v = '', raw = '', start = i;
      while (i < n) {
        c = q.charAt(i);
        if (/\s/.test(c) || '():<>"{}'.indexOf(c) >= 0) break;
        if (c === '\\') {
          var nx = q.charAt(i + 1);
          if (!nx) throw DqlError('A value cannot end with a single backslash. Put the value in double quotes.', i);
          if ('\\():<>"*{} '.indexOf(nx) < 0) throw DqlError('Values that contain a backslash (\\) must be in double quotes, for example data.win.eventdata.image:"C:\\Windows\\System32\\cmd.exe".', i);
          v += nx; raw += c + nx; i += 2; continue;
        }
        v += c === '*' ? WILD : c;
        raw += c; i++;
      }
      if (c === '{' || c === '}') throw DqlError('The character ' + c + ' must be inside double quotes.', i);
      var low = raw.toLowerCase();
      if (low === 'and' || low === 'or' || low === 'not') toks.push({ t: low, p: start });
      else toks.push({ t: 'word', v: v, raw: raw, p: start });
    }
    return toks;
  };

  E.parse = function (q) {
    var toks = E.tokenize(String(q == null ? '' : q)), i = 0, len = String(q || '').length;
    if (!toks.length) return null;
    function peek(o) { return toks[i + (o || 0)]; }
    function at() { return peek() ? peek().p : len; }
    function startsTerm(tk) { return tk && (tk.t === 'word' || tk.t === 'str' || tk.t === '(' || tk.t === 'not'); }
    function what(tk) { return !tk ? 'the end of the query' : tk.t === 'word' || tk.t === 'str' ? '"' + tk.raw + '"' : tk.t === 'op' ? '"' + tk.v + '"' : tk.t === 'range' ? 'a range' : '"' + tk.t + '"'; }
    function pOr() {
      var parts = [pAnd()];
      while (peek() && (peek().t === 'or' || startsTerm(peek()))) {
        if (peek().t === 'or') { i++; if (!startsTerm(peek())) throw DqlError('Expected a search term after "or" but found ' + what(peek()) + '.', at()); }
        parts.push(pAnd());
      }
      return parts.length === 1 ? parts[0] : { op: 'or', a: parts };
    }
    function pAnd() {
      var parts = [pNot()];
      while (peek() && peek().t === 'and') {
        i++;
        if (!startsTerm(peek())) throw DqlError('Expected a search term after "and" but found ' + what(peek()) + '.', at());
        parts.push(pNot());
      }
      return parts.length === 1 ? parts[0] : { op: 'and', a: parts };
    }
    function pNot() {
      if (peek() && peek().t === 'not') {
        i++;
        if (!startsTerm(peek())) throw DqlError('Expected a search term after "not" but found ' + what(peek()) + '.', at());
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
      if (!tk) throw DqlError('The value list for ' + field + ' is missing a closing parenthesis.', len);
      if (tk.t === 'not') { i++; return { op: 'not', a: vNot(field) }; }
      if (tk.t === '(') { i++; var e = vOr(field); if (!peek() || peek().t !== ')') throw DqlError('Missing a closing parenthesis.', at()); i++; return e; }
      if (tk.t === 'word' || tk.t === 'str') { i++; return value(field, tk); }
      throw DqlError('Expected a value for ' + field + ' but found ' + what(tk) + '.', at());
    }
    function pPrim() {
      var tk = peek();
      if (!tk) throw DqlError('The query ended early. Expected a field, a value or "(".', len);
      if (tk.t === '(') {
        i++;
        var e = pOr();
        if (!peek() || peek().t !== ')') throw DqlError('Missing a closing parenthesis.', at());
        i++;
        return e;
      }
      if (tk.t === 'word' || tk.t === 'str') {
        var nx = peek(1);
        if (nx && nx.t === ':') {
          if (tk.t === 'str') throw DqlError('Field names are not quoted. Write field:value, for example agent.name:KST-DC-01.', tk.p);
          i += 2;
          var field = tk.raw, vt = peek(), node;
          if (!vt) throw DqlError('Expected a value after "' + field + ':".', len);
          if (vt.t === 'range') { i++; node = { op: 'range', f: field, lo: vt.lo, hi: vt.hi, il: vt.il, ih: vt.ih }; }
          else if (vt.t === '(') { i++; node = vOr(field); if (!peek() || peek().t !== ')') throw DqlError('The value list for ' + field + ' is missing a closing parenthesis.', at()); i++; }
          else if (vt.t === 'word' || vt.t === 'str') { i++; node = value(field, vt); }
          else throw DqlError('Expected a value after "' + field + ':" but found ' + what(vt) + '.', vt.p);
          if (peek() && peek().t === ':') throw DqlError('Values that contain a colon (:) must be in double quotes, for example data.win.eventdata.image:"C:\\Windows\\System32\\cmd.exe".', peek().p);
          return node;
        }
        if (nx && nx.t === 'op') {
          if (tk.t === 'str') throw DqlError('Field names are not quoted.', tk.p);
          i += 2;
          var vv = peek();
          if (!vv || (vv.t !== 'word' && vv.t !== 'str')) throw DqlError('Expected a value after "' + tk.raw + ' ' + nx.v + '".', at());
          i++;
          return { op: 'cmp', f: tk.raw, cmp: nx.v, v: vv.v.split(WILD).join('*') };
        }
        i++;
        if (tk.t === 'word' && tk.v === WILD) return { op: 'all' };
        return { op: 'free', v: tk.v, quoted: tk.t === 'str' };
      }
      if (tk.t === ')') throw DqlError('There is a ) without a matching (.', tk.p);
      if (tk.t === ':') throw DqlError('Expected a field name before ":".', tk.p);
      if (tk.t === 'op') throw DqlError('Expected a field name before "' + tk.v + '".', tk.p);
      throw DqlError('Unexpected ' + what(tk) + '.', tk.p);
    }
    var ast = pOr();
    if (i < toks.length) throw DqlError(toks[i].t === ')' ? 'There is a ) without a matching (.' : 'Unexpected ' + what(toks[i]) + '.', toks[i].p);
    return ast;
  };

  function kwMatcher(v) {
    if (v.indexOf(WILD) < 0) { var lv = v.toLowerCase(); return function (x) { return String(x).toLowerCase() === lv; }; }
    var re = new RegExp('^' + v.split(WILD).map(reEsc).join('[\\s\\S]*') + '$', 'i');
    return function (x) { return re.test(String(x)); };
  }
  function textMatcher(v) {
    var pat = v.split(WILD).map(reEsc).join('\\S*');
    var re = new RegExp('(^|[^A-Za-z0-9_])' + pat + '(?=$|[^A-Za-z0-9_])', 'i');
    return function (x) { return re.test(String(x)); };
  }
  function isText(f) { return !!E.TEXT[f]; }
  function cmpVal(f, x, w, v) {
    if (f === 'timestamp') return [w.t, E.parseDate(v)];
    var a = Number(x), b = Number(v);
    if (String(x).trim() !== '' && String(v).trim() !== '' && isFinite(a) && isFinite(b)) return [a, b];
    return [String(x).toLowerCase(), String(v).toLowerCase()];
  }
  function checkDate(f, v) {
    if (f === 'timestamp' && v !== '*' && isNaN(E.parseDate(v))) throw DqlError('Could not read "' + v + '" as a date. Use a form like 2027-01-13T14:00:00 or "Jan 13, 2027 @ 14:00:00.000".', 0);
  }
  function compileNode(n) {
    switch (n.op) {
      case 'all': return function () { return true; };
      case 'and': var A = n.a.map(compileNode); return function (w) { for (var i = 0; i < A.length; i++) if (!A[i](w)) return false; return true; };
      case 'or': var O = n.a.map(compileNode); return function (w) { for (var i = 0; i < O.length; i++) if (O[i](w)) return true; return false; };
      case 'not': var N = compileNode(n.a); return function (w) { return !N(w); };
      case 'exists': return function (w) { return E.leaves(w, n.f).length > 0; };
      case 'eq':
        var km = kwMatcher(n.v), tm = textMatcher(n.v), wild = n.f.indexOf('*') >= 0;
        if (n.f === 'timestamp' && n.v.indexOf(WILD) < 0) { checkDate('timestamp', n.v); var day = E.parseDate(n.v); return function (w) { return w.t === day; }; }
        return function (w) {
          if (!wild) { var L = leafList(w.f[n.f]), m = isText(n.f) ? tm : km; for (var i = 0; i < L.length; i++) if (m(L[i])) return true; return false; }
          var re = new RegExp('^' + n.f.split('*').map(reEsc).join('.*') + '$', 'i'), ks = Object.keys(w.f);
          for (var j = 0; j < ks.length; j++) {
            if (ks[j].charAt(0) === '_' || !re.test(ks[j])) continue;
            var LL = leafList(w.f[ks[j]]), mm = isText(ks[j]) ? tm : km;
            for (var k = 0; k < LL.length; k++) if (mm(LL[k])) return true;
          }
          return false;
        };
      case 'free':
        var fk = kwMatcher(n.v), ft = textMatcher(n.v);
        return function (w) {
          var ks = Object.keys(w.f);
          for (var j = 0; j < ks.length; j++) {
            if (ks[j].charAt(0) === '_') continue;
            var L = leafList(w.f[ks[j]]), m = isText(ks[j]) ? ft : fk;
            for (var k = 0; k < L.length; k++) if (m(L[k])) return true;
          }
          return false;
        };
      case 'cmp':
        checkDate(n.f, n.v);
        return function (w) {
          var L = n.f === 'timestamp' ? [w.t] : E.leaves(w, n.f);
          for (var i = 0; i < L.length; i++) {
            var p = cmpVal(n.f, L[i], w, n.v), a = p[0], b = p[1];
            if (n.cmp === '>' ? a > b : n.cmp === '>=' ? a >= b : n.cmp === '<' ? a < b : a <= b) return true;
          }
          return false;
        };
      case 'range':
        checkDate(n.f, n.lo); checkDate(n.f, n.hi);
        return function (w) {
          var L = n.f === 'timestamp' ? [w.t] : E.leaves(w, n.f);
          for (var i = 0; i < L.length; i++) {
            var ok = true;
            if (n.lo !== '*') { var p = cmpVal(n.f, L[i], w, n.lo); ok = n.il ? p[0] >= p[1] : p[0] > p[1]; }
            if (ok && n.hi !== '*') { var q = cmpVal(n.f, L[i], w, n.hi); ok = n.ih ? q[0] <= q[1] : q[0] < q[1]; }
            if (ok) return true;
          }
          return false;
        };
    }
    throw new Error('Unknown node ' + n.op);
  }
  E.compile = function (q) {
    var ast = E.parse(q);
    var fn = ast ? compileNode(ast) : function () { return true; };
    return { ast: ast, test: fn };
  };
  E.check = function (q) {
    try { E.compile(q); return ''; } catch (e) { return e.message; }
  };

  E.filterTest = function (f, w) {
    var r;
    if (f.type === 'exists') r = E.leaves(w, f.field).length > 0;
    else if (f.type === 'range') {
      var L = f.field === 'timestamp' ? [w.t] : E.leaves(w, f.field);
      r = L.some(function (x) {
        var lo = f.gte != null && f.gte !== '' ? cmpVal(f.field, x, w, String(f.gte)) : null, hi = f.lte != null && f.lte !== '' ? cmpVal(f.field, x, w, String(f.lte)) : null;
        return (!lo || lo[0] >= lo[1]) && (!hi || hi[0] <= hi[1]);
      });
    } else {
      var vals = f.type === 'phrases' ? f.values : [f.value];
      var L2 = E.leaves(w, f.field);
      r = vals.some(function (v) {
        var sv = String(v).toLowerCase();
        return L2.some(function (x) { return isText(f.field) ? String(x).toLowerCase().indexOf(sv) >= 0 : String(x).toLowerCase() === sv; });
      });
    }
    return f.negate ? !r : r;
  };
  E.filterLabel = function (f) {
    var v;
    if (f.type === 'exists') v = 'exists';
    else if (f.type === 'phrases') v = 'is one of ' + f.values.join(', ');
    else if (f.type === 'range') v = (f.gte != null && f.gte !== '' ? f.gte : '-\u221e') + ' to ' + (f.lte != null && f.lte !== '' ? f.lte : '+\u221e');
    else v = String(f.value);
    return (f.negate ? 'NOT ' : '') + f.field + ': ' + v;
  };

  E.search = function (list, o) {
    o = o || {};
    var test = o.query ? E.compile(o.query).test : null;
    var fl = (o.filters || []).filter(function (f) { return !f.disabled; });
    return list.filter(function (w) {
      if (o.from != null && w.t < o.from) return false;
      if (o.to != null && w.t > o.to) return false;
      for (var i = 0; i < fl.length; i++) if (!E.filterTest(fl[i], w)) return false;
      return !test || test(w);
    });
  };
  E.top = function (list, f, n) {
    var c = {};
    list.forEach(function (w) {
      var L = E.leaves(w, f), seen = {};
      L.forEach(function (v) { var k = String(v); if (!seen[k]) { seen[k] = 1; c[k] = (c[k] || 0) + 1; } });
    });
    var out = Object.keys(c).map(function (k) { return [k, c[k]]; }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); });
    return n ? out.slice(0, n) : out;
  };
  var IVS = [[15 * 60000, 30000, '30 seconds'], [3600000, 60000, '1 minute'], [4 * 3600000, 300000, '5 minutes'], [12 * 3600000, 600000, '10 minutes'], [2 * 86400000, 1800000, '30 minutes'], [8 * 86400000, 3 * 3600000, '3 hours'], [31 * 86400000, 12 * 3600000, '12 hours'], [Infinity, 86400000, '1 day']];
  E.interval = function (span) {
    for (var i = 0; i < IVS.length; i++) if (span <= IVS[i][0]) return { ms: IVS[i][1], name: IVS[i][2] };
  };
  E.hist = function (list, from, to, split, keys) {
    var iv = E.interval(to - from), start = Math.floor(from / iv.ms) * iv.ms, b = [];
    for (var t = start; t <= to; t += iv.ms) b.push({ t: t, n: 0, by: {} });
    list.forEach(function (w) {
      var k = Math.floor((w.t - start) / iv.ms);
      if (k < 0 || k >= b.length) return;
      b[k].n++;
      if (split) {
        var L = E.leaves(w, split), seen = {};
        L.forEach(function (v) { v = String(v); if (seen[v] || (keys && keys.indexOf(v) < 0)) return; seen[v] = 1; b[k].by[v] = (b[k].by[v] || 0) + 1; });
      }
    });
    return { iv: iv, buckets: b, from: from, to: to };
  };

  E.AGENT_FIELDS = ['id', 'name', 'ip', 'status', 'group', 'os.name', 'os.platform', 'os.version', 'version', 'node_name', 'dateAdd', 'lastKeepAlive'];
  function agentVal(a, f) {
    if (f === 'node_name') return a.node;
    if (f === 'group') return a.group || [];
    if (f.indexOf('os.') === 0) return (a.os || {})[f.slice(3)];
    return a[f];
  }
  E.wql = function (q) {
    q = String(q || '').trim();
    if (!q) return function () { return true; };
    var parts = q.split(/\s+(and|or)\s+|\s*([;,])\s*/i).filter(function (x) { return x != null && x !== ''; });
    if (parts.length % 2 === 0) parts.pop();
    var terms = [], ops = [];
    parts.forEach(function (p, i) {
      var low = p.toLowerCase();
      if (i % 2 === 1) { ops.push(low === 'and' || low === ';' ? 'and' : 'or'); return; }
      var m = /^([\w.]+)\s*(!=|=|~|<|>)\s*(.*)$/.exec(p);
      if (m) {
        if (E.AGENT_FIELDS.indexOf(m[1]) < 0) throw new Error('Field "' + m[1] + '" is not valid. Use one of: ' + E.AGENT_FIELDS.join(', ') + '.');
        var val = m[3].replace(/^"(.*)"$/, '$1').toLowerCase();
        terms.push(function (a) {
          var L = [].concat(agentVal(a, m[1]) == null ? [] : agentVal(a, m[1])).map(function (x) { return String(x).toLowerCase(); });
          if (m[2] === '=') return L.indexOf(val) >= 0;
          if (m[2] === '!=') return L.indexOf(val) < 0;
          if (m[2] === '~') return L.some(function (x) { return x.indexOf(val) >= 0; });
          return L.some(function (x) { return m[2] === '<' ? x < val : x > val; });
        });
      } else {
        var s = p.toLowerCase();
        terms.push(function (a) { return [a.id, a.name, a.ip, a.status, (a.os || {}).name, a.version].concat(a.group || []).some(function (x) { return String(x || '').toLowerCase().indexOf(s) >= 0; }); });
      }
    });
    return function (a) {
      var groups = [[terms[0]]];
      ops.forEach(function (o, i) { if (o === 'and') groups[groups.length - 1].push(terms[i + 1]); else groups.push([terms[i + 1]]); });
      return groups.some(function (g) { return g.every(function (fn) { return fn(a); }); });
    };
  };

  if (!T) return;

  var SVG = {
    menu: '<path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.5" fill="none"/>',
    search: '<circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.4 10.4l3.6 3.6" stroke="currentColor" stroke-width="1.4"/>',
    cal: '<rect x="2" y="3" width="12" height="11" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M2 6.5h12M5 1.5v3M11 1.5v3" stroke="currentColor" stroke-width="1.3"/>',
    refresh: '<path d="M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    plus: '<path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.5"/>',
    minus: '<path d="M3 8h10" stroke="currentColor" stroke-width="1.5"/>',
    x: '<path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.5"/>',
    filter: '<path d="M2 3h12l-4.5 5.5V13l-3-1.5v-3z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    pin: '<path d="M9.5 1.5l5 5-2 .5-3 3 .5 3-1.5 1-3-3-3.5 3.5-.5-.5 3.5-3.5-3-3 1-1.5 3 .5 3-3z" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    expand: '<path d="M2 6V2h4M10 2h4v4M14 10v4h-4M6 14H2v-4" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    cols: '<rect x="2" y="2.5" width="12" height="11" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M6 2.5v11M10 2.5v11" stroke="currentColor" stroke-width="1.3"/>',
    info: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 7v4.5M8 4.5v.5" stroke="currentColor" stroke-width="1.6"/>',
    eye: '<path d="M1 8s2.5-4.5 7-4.5S15 8 15 8s-2.5 4.5-7 4.5S1 8 1 8z" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="8" cy="8" r="2" fill="currentColor"/>',
    dots: '<circle cx="3" cy="8" r="1.3" fill="currentColor"/><circle cx="8" cy="8" r="1.3" fill="currentColor"/><circle cx="13" cy="8" r="1.3" fill="currentColor"/>',
    help: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M6.2 6.3a1.9 1.9 0 1 1 2.6 1.8c-.6.3-.8.7-.8 1.3v.4M8 11.3v.6" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    down: '<path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    right: '<path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    save: '<path d="M3 2h8l2 2v10H3z M5 2v4h5V2M5 14V9h6v5" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    win: '<path d="M1.5 3l5.3-.8v5.3H1.5zM7.8 2.1L14.5 1v6.5H7.8zM1.5 8.5h5.3v5.3l-5.3-.8zM7.8 8.5h6.7V15l-6.7-1z" fill="#00A4EF"/>',
    linux: '<circle cx="8" cy="8" r="6.5" fill="#E95420"/><circle cx="8" cy="8" r="3" fill="none" stroke="#fff" stroke-width="1.3"/><circle cx="12.2" cy="8" r="1.2" fill="#fff"/><circle cx="5.9" cy="4.4" r="1.2" fill="#fff"/><circle cx="5.9" cy="11.6" r="1.2" fill="#fff"/>',
    star: '<path d="M8 1.8l1.8 4 4.4.4-3.3 2.9 1 4.3L8 11.1l-3.9 2.3 1-4.3L1.8 6.2l4.4-.4z" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    table: '<path d="M2 3h12v10H2zM2 6.5h12M2 10h12M6.5 3v10" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    json: '<path d="M5.5 2.5c-2 0-1.5 2.5-1.5 4S2.5 8 2.5 8 4 8 4 9.5s-.5 4 1.5 4M10.5 2.5c2 0 1.5 2.5 1.5 4s1.5 1.5 1.5 1.5S12 8 12 9.5s.5 4-1.5 4" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    exists: '<path d="M8 2.5v11M3.2 5.2l9.6 5.6M12.8 5.2l-9.6 5.6" stroke="currentColor" stroke-width="1.4"/>',
    shield: '<path d="M8 1.5l5.5 2v4c0 3.5-2.4 6-5.5 7-3.1-1-5.5-3.5-5.5-7v-4z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    hunt: '<circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="8" cy="8" r="2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 0.8v3M8 12.2v3M0.8 8h3M12.2 8h3" stroke="currentColor" stroke-width="1.3"/>',
    grid: '<path d="M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z" fill="none" stroke="currentColor" stroke-width="1.2"/>',
    bug: '<ellipse cx="8" cy="9" rx="3.5" ry="4.5" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 4.5v9M2.5 7h2M11.5 7h2M2.5 11h2M11.5 11h2M6 3l-1-1.5M10 3l1-1.5" stroke="currentColor" stroke-width="1.2"/>',
    file: '<path d="M3.5 1.5h6l3 3v10h-9z M9.5 1.5v3h3" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    check: '<path d="M2.5 8.5l3.5 3.5 7.5-8" fill="none" stroke="currentColor" stroke-width="1.6"/>',
    cloud: '<path d="M4.5 12.5a3 3 0 0 1-.3-6 4 4 0 0 1 7.6-1 3.5 3.5 0 0 1 .2 7z" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    clock: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 4.5V8l2.5 1.5" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    sortu: '<path d="M8 3l4 5H4z" fill="currentColor"/>',
    sortd: '<path d="M8 13l4-5H4z" fill="currentColor"/>'
  };
  function ic(n, cls) { return '<svg class="xdr-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + SVG[n] + '</svg>'; }
  function attrs(o) { return Object.keys(o || {}).map(function (k) { return ' data-' + k + '="' + esc(o[k]) + '"'; }).join(''); }
  function nf(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }

  var STATUS_COLOR = { active: '#00A69B', disconnected: '#BD271E', pending: '#D6BF57', never_connected: '#646A77' };
  var STATUS_NAME = { active: 'Active', disconnected: 'Disconnected', pending: 'Pending', never_connected: 'Never connected' };
  var DEFAULT_COLS = ['agent.name', 'rule.mitre.id', 'rule.mitre.tactic', 'rule.description', 'rule.level', 'rule.id'];
  var MENU = [
    ['Home', [['Overview', 'overview']]],
    ['Explore', ['Discover', 'Dashboards', 'Visualize', 'Reporting', 'Alerting', 'Anomaly Detection', 'Maps', 'Notifications']],
    ['Endpoint security', ['Configuration Assessment', 'Malware Detection', 'File Integrity Monitoring']],
    ['Threat intelligence', [['Threat Hunting', 'hunting'], 'Vulnerability Detection', ['MITRE ATT&CK', 'mitre']]],
    ['Security operations', ['IT Hygiene', 'PCI DSS', 'GDPR', 'HIPAA', 'NIST 800-53', 'TSC']],
    ['Cloud security', ['Docker', 'Amazon Web Services', 'Google Cloud', 'GitHub', 'Office 365']],
    ['Agents management', [['Summary', 'endpoints'], 'Groups', 'Remote commands']],
    ['Server management', ['Status', 'Cluster', 'Statistics', 'Logs', 'Rules', 'Decoders', 'CDB Lists', 'Settings']],
    ['Observability', ['Logs', 'Metrics', 'Traces']]
  ];
  var MODULES = [
    ['ENDPOINT SECURITY', [['Configuration Assessment', 'check', 'Check endpoint settings against hardening benchmarks such as CIS.'], ['Malware Detection', 'bug', 'Indicators of compromise raised by malware, rootkits and suspicious files.'], ['File Integrity Monitoring', 'file', 'Changes to monitored files: content, permissions, ownership and attributes.']]],
    ['THREAT INTELLIGENCE', [['Threat Hunting', 'hunt', 'Browse and search every security alert from your agents.', 'hunting'], ['Vulnerability Detection', 'shield', 'Installed applications that are affected by known vulnerabilities.'], ['MITRE ATT&CK', 'grid', 'Alerts mapped to adversary tactics and techniques.', 'mitre']]],
    ['SECURITY OPERATIONS', [['IT Hygiene', 'table', 'Inventory of packages, processes, ports and users on each endpoint.'], ['PCI DSS', 'shield', 'Alerts related to the Payment Card Industry Data Security Standard.'], ['NIST 800-53', 'shield', 'Alerts mapped to NIST 800-53 security controls.']]],
    ['CLOUD SECURITY', [['Docker', 'cloud', 'Container and image activity from Docker hosts.'], ['Amazon Web Services', 'cloud', 'Security events from AWS services.'], ['Office 365', 'cloud', 'Audit events from Microsoft 365 tenants.']]]
  ];

  function render(host, params) {
    host.innerHTML = '<div class="xdr-app"><div class="xdr-pad xdr-muted">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('xdr', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('xdr', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }
  function startScreen(host, params) {
    T.loadCatalog('xdr').then(function (list) {
      var h = '<div class="xdr-app"><div class="xdr-hdr"><span class="xdr-brand">Kestrel XDR</span></div><div class="xdr-pad"><h2 class="xdr-h">Practice scenarios</h2><p class="xdr-muted">Each scenario is a separate set of agents and alerts. Your walkthrough progress and pinned agent are saved per scenario.</p><div class="xdr-cat">';
      if (!list.length) h += '<p class="xdr-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="xdr-catitem" href="' + esc(T.href('xdr', { scenario: c.id, back: params.back })) + '"><span class="xdr-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="xdr-muted xdr-small">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario, st = T.state('xdr', sid);
    st.done = st.done || {};
    if (!scn._w) scn._w = E.prep(scn.alerts || []);
    var ALL = scn._w, NOW = Date.parse(scn.now), AG = scn.agents || [];
    var FIELDS = E.fieldList(ALL);
    var defFrom = 'now-' + (scn.defaultRange || '24h');
    var ui = {
      view: 'overview', tab: 'dashboard', agentId: null, menu: false, pop: null, fly: null, flyTab: 'table', flyQ: '', modal: null,
      q: '', qDraft: '', qErr: '', filters: [], from: defFrom, to: 'now', showDates: false,
      sort: { f: 'timestamp', dir: 'desc' }, page: 0, per: 25, cols: (st.cols || DEFAULT_COLS).slice(),
      agQ: '', agQDraft: '', agErr: '', agSort: { f: 'id', dir: 'asc' }, agPage: 0,
      mitreSel: {}, mitreHide: true, mitreQ: '', tech: null, inspected: {}, focus: null, recent: []
    };
    var PIN = function () { return st.pin ? AG.filter(function (a) { return a.id === st.pin; })[0] || null : null; };
    if (params.pin) { var pa = AG.filter(function (a) { return a.id === params.pin || a.name.toLowerCase() === String(params.pin).toLowerCase(); })[0]; if (pa) st.pin = pa.id; }
    if (params.view && /^(overview|endpoints|hunting|mitre|agent)$/.test(params.view)) ui.view = params.view;
    if (params.tab && /^(dashboard|events|framework)$/.test(params.tab)) ui.tab = params.tab;
    if (params.agent) { var ag0 = AG.filter(function (a) { return a.id === params.agent || a.name.toLowerCase() === String(params.agent).toLowerCase(); })[0]; if (ag0) { ui.agentId = ag0.id; if (!params.view) ui.view = 'agent'; } }
    if (params.q) { ui.q = ui.qDraft = params.q; ui.qErr = E.check(ui.q); if (ui.qErr) ui.q = ''; }
    if (params.from) ui.from = params.from;

    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function log(a, d) { T.log('xdr', a, d); }
    function range() { return [E.resolveTime(ui.from, NOW), E.resolveTime(ui.to, NOW, true)]; }
    function agentById(id) { return AG.filter(function (a) { return a.id === id; })[0]; }
    function implicit() {
      var out = [{ field: 'manager.name', type: 'phrase', value: (scn.manager || {}).name || 'KST-XDR-01', locked: 'manager' }];
      var p = PIN();
      if (p) out.push({ field: 'agent.id', type: 'phrase', value: p.id, locked: 'pin' });
      if (ui.view === 'mitre') out.push({ field: 'rule.mitre.id', type: 'exists', locked: 'module' });
      return out;
    }
    function results(extra) {
      var r = range();
      var base = E.search(ALL, { query: ui.q, filters: implicit().concat(ui.filters).concat(extra || []), from: r[0], to: r[1] });
      return base;
    }
    function sorted(list) {
      var f = ui.sort.f, dir = ui.sort.dir === 'asc' ? 1 : -1;
      return list.slice().sort(function (a, b) {
        var x, y;
        if (f === 'timestamp') { x = a.t; y = b.t; }
        else { x = E.leaves(a, f).join(', '); y = E.leaves(b, f).join(', '); var nx = Number(x), ny = Number(y); if (x !== '' && y !== '' && isFinite(nx) && isFinite(ny)) { x = nx; y = ny; } else { x = String(x).toLowerCase(); y = String(y).toLowerCase(); } }
        return (x < y ? -1 : x > y ? 1 : 0) * dir || (a.t - b.t) * dir || (a.i - b.i) * dir;
      });
    }

    var toastT;
    function toast(msg) {
      var t = host.querySelector('.xdr-toast');
      if (!t) { t = document.createElement('div'); t.className = 'xdr-toast'; t.setAttribute('role', 'status'); host.appendChild(t); }
      t.textContent = msg; t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 3200);
    }
    function nyi(what) { toast((what || 'This feature') + ' is not part of this lab.'); }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var done = scn.guide.filter(function (g) { return g.check && st.done[g.check]; }).length;
      return '<details class="xdr-guide"' + ((ui.view === 'overview' || ui.guideOpen) && done < scn.guide.filter(function (g) { return g.check; }).length ? ' open' : '') + '><summary><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="xdr-muted xdr-small">' + done + ' of ' + scn.guide.filter(function (g) { return g.check; }).length + ' done</span></summary>' + (scn.intro ? '<p class="xdr-small">' + esc(scn.intro) + '</p>' : '') + '<ol>' + scn.guide.map(function (g) { return '<li class="' + (g.check && st.done[g.check] ? 'xdr-gdone' : '') + '">' + esc(g.text) + '</li>'; }).join('') + '</ol></details>';
    }

    function crumbs() {
      var c = { overview: ['Overview'], endpoints: ['Endpoints'], hunting: ['Threat Hunting'], mitre: ['MITRE ATT&CK'] }[ui.view];
      if (ui.view === 'agent') { var a = agentById(ui.agentId); c = ['Endpoints', a ? a.name : '']; }
      return c.map(function (x, i) { return '<span class="xdr-crumb' + (i === c.length - 1 ? ' xdr-crumb-last' : '') + '"' + (i < c.length - 1 ? ' data-act="nav" data-v="endpoints" role="button" tabindex="0"' : '') + '>' + esc(x) + '</span>'; }).join('');
    }
    function header() {
      var h = '<div class="xdr-scnbar"><span><strong>' + esc(scn.title || sid) + '</strong> · <a href="' + esc(T.href('xdr', { back: params.back })) + '">Change scenario</a></span><span class="xdr-grow"></span><span class="xdr-clock" title="All times are UTC. The scenario clock is fixed.">' + ic('clock') + ' Scenario time ' + esc(E.fmt(NOW).slice(0, 20)) + ' UTC</span></div>';
      h += '<div class="xdr-hdr"><button type="button" class="xdr-hbtn" data-act="menu" aria-label="Open menu" aria-expanded="' + ui.menu + '">' + ic('menu') + '</button><span class="xdr-brand">Kestrel XDR</span><nav class="xdr-crumbs" aria-label="Breadcrumb">' + crumbs() + '</nav><span class="xdr-grow"></span><button type="button" class="xdr-ask" data-act="nyi" data-what="The assistant">Ask a question <kbd>Ctrl + /</kbd></button><button type="button" class="xdr-hbtn" data-act="nyi" data-what="Help" aria-label="Help">' + ic('help') + '</button><span class="xdr-avatar" title="analyst">a</span></div>';
      return h;
    }
    function drawer() {
      if (!ui.menu) return '';
      var h = '<div class="xdr-scrim" data-act="menu"></div><nav class="xdr-drawer" aria-label="Main menu"><div class="xdr-drawer-top"><span class="xdr-brand">Kestrel XDR</span><button type="button" class="xdr-hbtn" data-act="menu" aria-label="Close menu">' + ic('x') + '</button></div><div class="xdr-drawer-sec xdr-muted xdr-small">Recently viewed</div>';
      ui.recent.slice(0, 3).forEach(function (r) { h += '<button type="button" class="xdr-mitem xdr-mrecent" data-act="nav" data-v="' + r[1] + '">' + ic('clock') + esc(r[0]) + '</button>'; });
      MENU.forEach(function (sec) {
        h += '<details class="xdr-msec" open><summary>' + esc(sec[0]) + '</summary>';
        sec[1].forEach(function (it) {
          if (Array.isArray(it)) h += '<button type="button" class="xdr-mitem' + (ui.view === it[1] ? ' xdr-mon' : '') + '" data-act="nav" data-v="' + it[1] + '">' + esc(it[0]) + '</button>';
          else h += '<button type="button" class="xdr-mitem" data-act="nyi" data-what="' + esc(it) + '">' + esc(it) + '</button>';
        });
        h += '</details>';
      });
      return h + '</nav>';
    }

    function donut(items, opt) {
      opt = opt || {};
      var tot = items.reduce(function (s, x) { return s + x.n; }, 0);
      if (!tot) return '<div class="xdr-empty">No results found</div>';
      var C = 2 * Math.PI * 42, off = 0, h = '<div class="xdr-donutwrap"><svg class="xdr-donut" viewBox="0 0 120 120" role="img" aria-label="' + esc(opt.label || 'Chart') + '"><circle cx="60" cy="60" r="42" fill="none" stroke="#EEF0F3" stroke-width="20"/>';
      items.forEach(function (x) {
        if (!x.n) return;
        var len = C * x.n / tot;
        h += '<circle cx="60" cy="60" r="42" fill="none" stroke="' + x.color + '" stroke-width="20" stroke-dasharray="' + len.toFixed(2) + ' ' + (C - len).toFixed(2) + '" stroke-dashoffset="' + (-off).toFixed(2) + '" transform="rotate(-90 60 60)"' + (x.act ? attrs(x.act) + ' class="xdr-clk"' : '') + '><title>' + esc(x.label + ': ' + x.n) + '</title></circle>';
        off += len;
      });
      if (opt.center != null) h += '<text x="60" y="66" text-anchor="middle" class="xdr-donut-c">' + esc(opt.center) + '</text>';
      h += '</svg><ul class="xdr-legend">';
      items.forEach(function (x) {
        h += '<li' + (x.act ? attrs(x.act) + ' class="xdr-clk" role="button" tabindex="0"' : '') + '><span class="xdr-sw" style="background:' + x.color + '"></span><span class="xdr-lg-l">' + esc(x.label) + '</span>' + (opt.counts ? '<span class="xdr-lg-n">' + x.n + '</span>' : '') + '</li>';
      });
      return h + '</ul></div>';
    }
    function bars(hs, series, opt) {
      opt = opt || {};
      var W = opt.w || 640, H = opt.h || 190, L = 36, B = 24, R = 8, Tp = 8;
      var max = 0;
      hs.buckets.forEach(function (b) { if (b.n > max) max = b.n; });
      if (!max) return '<div class="xdr-empty">No results found</div>';
      var step = max <= 5 ? 1 : max <= 10 ? 2 : max <= 25 ? 5 : max <= 50 ? 10 : max <= 100 ? 20 : max <= 250 ? 50 : 100;
      var top = Math.ceil(max / step) * step, n = hs.buckets.length, bw = (W - L - R) / n, span = hs.to - hs.from;
      var h = '<svg class="xdr-bars" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(opt.label || 'Histogram') + '">';
      for (var y = 0; y <= top; y += step) { var yy = Tp + (H - Tp - B) * (1 - y / top); h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + yy.toFixed(1) + '" y2="' + yy.toFixed(1) + '" class="xdr-grid"/><text x="' + (L - 4) + '" y="' + (yy + 3).toFixed(1) + '" text-anchor="end" class="xdr-axis">' + y + '</text>'; }
      var every = Math.max(1, Math.ceil(n / 7));
      hs.buckets.forEach(function (b, i) {
        var x = L + i * bw, base = H - B;
        if (b.n) {
          if (series && series.length) {
            series.forEach(function (s) {
              var c = b.by[s.k] || 0;
              if (!c) return;
              var hh = (H - Tp - B) * c / top;
              base -= hh;
              h += '<rect x="' + (x + bw * 0.12).toFixed(1) + '" y="' + base.toFixed(1) + '" width="' + Math.max(1, bw * 0.76).toFixed(1) + '" height="' + hh.toFixed(1) + '" fill="' + s.color + '" class="xdr-clk" data-act="zoom" data-a="' + b.t + '" data-b="' + (b.t + hs.iv.ms - 1) + '"><title>' + esc(E.fmt(b.t) + '\n' + s.label + ': ' + c) + '</title></rect>';
            });
          } else {
            var hh2 = (H - Tp - B) * b.n / top;
            h += '<rect x="' + (x + bw * 0.12).toFixed(1) + '" y="' + (base - hh2).toFixed(1) + '" width="' + Math.max(1, bw * 0.76).toFixed(1) + '" height="' + hh2.toFixed(1) + '" fill="#54B399" class="xdr-clk" data-act="zoom" data-a="' + b.t + '" data-b="' + (b.t + hs.iv.ms - 1) + '"><title>' + esc(E.fmt(b.t) + '\nCount: ' + b.n) + '</title></rect>';
          }
        }
        if (i % every === 0) h += '<text x="' + (x + bw / 2).toFixed(1) + '" y="' + (H - 7) + '" text-anchor="middle" class="xdr-axis">' + esc(E.fmtShort(b.t, span)) + '</text>';
      });
      h += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + (H - B) + '" y2="' + (H - B) + '" class="xdr-base"/></svg>';
      if (series && series.length) h += '<ul class="xdr-legend xdr-legend-row">' + series.map(function (s) { return '<li><span class="xdr-sw" style="background:' + s.color + '"></span>' + esc(s.label) + '</li>'; }).join('') + '</ul>';
      return h;
    }
    function panel(title, body, cls) { return '<section class="xdr-panel' + (cls ? ' ' + cls : '') + '"><h3 class="xdr-ptitle">' + esc(title) + '</h3>' + body + '</section>'; }
    function fieldset(label, body, cls) { return '<section class="xdr-fs' + (cls ? ' ' + cls : '') + '"><h3 class="xdr-fs-label">' + esc(label) + '</h3>' + body + '</section>'; }

    function viewOverview() {
      mark('overview');
      var counts = { active: 0, disconnected: 0, pending: 0, never_connected: 0 };
      AG.forEach(function (a) { counts[a.status] = (counts[a.status] || 0) + 1; });
      var h = guideBox() + '<div class="xdr-ovrow">';
      h += fieldset('AGENTS SUMMARY', donut(['active', 'disconnected', 'pending', 'never_connected'].map(function (k) { return { label: STATUS_NAME[k], n: counts[k] || 0, color: STATUS_COLOR[k], act: { act: 'agst', v: k } }; }), { counts: true, label: 'Agents by status', center: AG.length }), 'xdr-fs-agents');
      var last = E.search(ALL, { filters: implicit().filter(function (f) { return f.locked === 'manager'; }), from: NOW - 86400000, to: NOW });
      h += fieldset('LAST 24 HOURS ALERTS', '<div class="xdr-sevs">' + E.BANDS.map(function (b) {
        var n = last.filter(function (w) { return E.band(w.d.rule.level) === b.k; }).length;
        return '<button type="button" class="xdr-sev" data-act="band" data-v="' + b.k + '"><span class="xdr-sev-t">' + b.name + ' severity</span><span class="xdr-sev-n" style="color:' + b.color + '">' + n + '</span><span class="xdr-sev-l">' + b.label + '</span></button>';
      }).join('') + '</div>', 'xdr-fs-alerts');
      h += '</div>';
      MODULES.forEach(function (sec) {
        h += fieldset(sec[0], '<div class="xdr-mods">' + sec[1].map(function (m) {
          return '<button type="button" class="xdr-mod" data-act="' + (m[3] ? 'nav' : 'nyi') + '" data-v="' + (m[3] || '') + '" data-what="' + esc(m[0]) + '"><span class="xdr-mod-ic">' + ic(m[1]) + '</span><span><strong>' + esc(m[0]) + '</strong><span class="xdr-muted xdr-small">' + esc(m[2]) + '</span></span></button>';
        }).join('') + '</div>');
      });
      return h;
    }

    function osIcon(a) { return ic(a.os && a.os.platform === 'windows' ? 'win' : 'linux', 'xdr-os'); }
    function statusDot(s) { return '<span class="xdr-dot" style="background:' + (STATUS_COLOR[s] || '#999') + '"></span>' + esc(STATUS_NAME[s] || s); }
    function viewEndpoints() {
      var counts = {};
      AG.forEach(function (a) { counts[a.status] = (counts[a.status] || 0) + 1; });
      var osc = {}, grc = {};
      AG.forEach(function (a) { var o = a.os.name; osc[o] = (osc[o] || 0) + 1; (a.group || []).forEach(function (g) { grc[g] = (grc[g] || 0) + 1; }); });
      function top5(o, f) { return Object.keys(o).sort(function (a, b) { return o[b] - o[a] || (a < b ? -1 : 1); }).slice(0, 5).map(function (k, i) { return { label: k, n: o[k], color: E.PALETTE[i], act: { act: 'agq', v: f + '=' + k } }; }); }
      var h = guideBox() + '<div class="xdr-ovrow xdr-ovrow3">';
      h += fieldset('AGENTS BY STATUS', donut(['active', 'disconnected', 'pending', 'never_connected'].map(function (k) { return { label: STATUS_NAME[k], n: counts[k] || 0, color: STATUS_COLOR[k], act: { act: 'agst', v: k } }; }), { counts: true, label: 'Agents by status' }));
      h += fieldset('TOP 5 OS', donut(top5(osc, 'os.name'), { counts: true, label: 'Top 5 operating systems' }));
      h += fieldset('TOP 5 GROUPS', donut(top5(grc, 'group'), { counts: true, label: 'Top 5 groups' }));
      h += '</div>';
      var fn;
      try { fn = E.wql(ui.agQ); ui.agErr = ''; } catch (e) { fn = function () { return true; }; ui.agErr = e.message; }
      var list = AG.filter(fn), sf = ui.agSort.f, dir = ui.agSort.dir === 'asc' ? 1 : -1;
      list.sort(function (a, b) { var x = String(agentVal(a, sf) || '').toLowerCase(), y = String(agentVal(b, sf) || '').toLowerCase(); return (x < y ? -1 : x > y ? 1 : 0) * dir; });
      var per = 10, pages = Math.max(1, Math.ceil(list.length / per));
      if (ui.agPage >= pages) ui.agPage = pages - 1;
      var rows = list.slice(ui.agPage * per, ui.agPage * per + per);
      h += '<section class="xdr-panel"><div class="xdr-ag-head"><h2 class="xdr-h3">Agents (' + list.length + ')</h2><span class="xdr-grow"></span><button type="button" class="xdr-lnk" data-act="nyi" data-what="Deploying agents">' + ic('plus') + ' Deploy new agent</button><button type="button" class="xdr-lnk" data-act="agrefresh">' + ic('refresh') + ' Refresh</button><button type="button" class="xdr-lnk" data-act="nyi" data-what="Export">Export formatted</button><button type="button" class="xdr-lnk" data-act="nyi" data-what="Bulk actions">More ' + ic('down') + '</button></div>';
      h += '<div class="xdr-wql"><span class="xdr-wql-l">WQL</span><input type="search" data-inp="agq" value="' + esc(ui.agQDraft) + '" placeholder="Search, for example status=active" aria-label="Search agents"><button type="button" class="xdr-btn" data-act="agsearch">' + ic('search') + ' Search</button></div>';
      if (ui.agErr) h += '<div class="xdr-err" role="alert">' + esc(ui.agErr) + '</div>';
      var cols = [['id', 'ID'], ['name', 'Name'], ['ip', 'IP address'], ['group', 'Group(s)'], ['os.name', 'Operating system'], ['node_name', 'Cluster node'], ['version', 'Version'], ['status', 'Status']];
      h += '<div class="xdr-tscroll"><table class="xdr-table xdr-agtable"><thead><tr><th class="xdr-cb"><input type="checkbox" aria-label="Select all" data-act="nyi" data-what="Bulk selection"></th>' + cols.map(function (c) { return '<th><button type="button" class="xdr-th" data-act="agsort" data-f="' + c[0] + '">' + esc(c[1]) + (ui.agSort.f === c[0] ? ic(ui.agSort.dir === 'asc' ? 'sortu' : 'sortd', 'xdr-sorti') : '') + '</button></th>'; }).join('') + '<th>Actions</th></tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="10" class="xdr-empty">No agents match the search.</td></tr>';
      rows.forEach(function (a) {
        h += '<tr><td class="xdr-cb"><input type="checkbox" aria-label="Select ' + esc(a.name) + '" data-act="nyi" data-what="Bulk selection"></td><td>' + esc(a.id) + '</td><td class="xdr-nowrap"><button type="button" class="xdr-link" data-act="agent" data-id="' + a.id + '">' + esc(a.name) + '</button></td><td>' + esc(a.ip) + '</td><td>' + (a.group || []).map(function (g) { return '<span class="xdr-chip">' + esc(g) + '</span>'; }).join(' ') + '</td><td class="xdr-nowrap">' + osIcon(a) + ' ' + esc(a.os.name + ' ' + a.os.version) + '</td><td>' + esc(a.node) + '</td><td class="xdr-nowrap">' + esc(a.version) + '</td><td class="xdr-nowrap">' + statusDot(a.status) + '</td><td class="xdr-nowrap"><button type="button" class="xdr-ibtn" data-act="agent" data-id="' + a.id + '" aria-label="Open ' + esc(a.name) + '" title="Open summary">' + ic('eye') + '</button><button type="button" class="xdr-ibtn" data-act="aghunt" data-id="' + a.id + '" aria-label="Threat Hunting for ' + esc(a.name) + '" title="Threat Hunting">' + ic('hunt') + '</button><button type="button" class="xdr-ibtn" data-act="nyi" data-what="Agent actions" aria-label="More actions">' + ic('dots') + '</button></td></tr>';
      });
      h += '</tbody></table></div><div class="xdr-pager"><span class="xdr-muted xdr-small">Rows per page: 10</span><span class="xdr-grow"></span>' + pager(ui.agPage, pages, 'agpage') + '</div></section>';
      return h;
    }
    function pager(cur, pages, act) {
      var h = '<button type="button" class="xdr-pg" data-act="' + act + '" data-v="' + (cur - 1) + '"' + (cur <= 0 ? ' disabled' : '') + ' aria-label="Previous page">&lsaquo;</button>';
      var from = Math.max(0, Math.min(cur - 2, pages - 5)), to = Math.min(pages, from + 5);
      for (var i = from; i < to; i++) h += '<button type="button" class="xdr-pg' + (i === cur ? ' xdr-pg-on' : '') + '" data-act="' + act + '" data-v="' + i + '"' + (i === cur ? ' aria-current="page"' : '') + '>' + (i + 1) + '</button>';
      return h + '<button type="button" class="xdr-pg" data-act="' + act + '" data-v="' + (cur + 1) + '"' + (cur >= pages - 1 ? ' disabled' : '') + ' aria-label="Next page">&rsaquo;</button>';
    }

    function viewAgent() {
      var a = agentById(ui.agentId);
      if (!a) return '<div class="xdr-pad">Agent not found.</div>';
      mark('agent');
      var mine = E.search(ALL, { filters: [{ field: 'agent.id', type: 'phrase', value: a.id }], from: NOW - 86400000, to: NOW });
      var h = guideBox() + '<section class="xdr-panel"><div class="xdr-ag-title"><h2 class="xdr-h3">' + osIcon(a) + ' ' + esc(a.name) + '</h2><span class="xdr-grow"></span><button type="button" class="xdr-btn" data-act="aghunt" data-id="' + a.id + '">' + ic('hunt') + ' Threat Hunting</button><button type="button" class="xdr-btn" data-act="agmitre" data-id="' + a.id + '">' + ic('grid') + ' MITRE ATT&amp;CK</button><button type="button" class="xdr-btn" data-act="nyi" data-what="Inventory data">' + ic('table') + ' Inventory data</button></div><dl class="xdr-agmeta">';
      [['ID', a.id], ['Status', statusDot(a.status), 1], ['IP address', a.ip], ['Version', a.version], ['Group(s)', (a.group || []).map(function (g) { return '<span class="xdr-chip">' + esc(g) + '</span>'; }).join(' '), 1], ['Operating system', osIcon(a) + ' ' + esc(a.os.name + ' ' + a.os.version), 1], ['Cluster node', a.node], ['Registration date', E.fmt(Date.parse(a.dateAdd))], ['Last keep alive', E.fmt(Date.parse(a.lastKeepAlive))]].forEach(function (x) { h += '<div><dt>' + esc(x[0]) + '</dt><dd>' + (x[2] ? x[1] : esc(x[1])) + '</dd></div>'; });
      h += '</dl></section><div class="xdr-grid2">';
      h += panel('Events count evolution (last 24 hours)', bars(E.hist(mine, NOW - 86400000, NOW), null, { label: 'Events for ' + a.name }));
      var tac = E.top(mine, 'rule.mitre.tactic', 5);
      h += panel('MITRE ATT&CK (last 24 hours)', tac.length ? '<ul class="xdr-toplist">' + tac.map(function (t) { return '<li><span>' + esc(t[0]) + '</span><strong>' + t[1] + '</strong></li>'; }).join('') + '</ul>' : '<div class="xdr-empty">No results found</div>');
      var sca = mine.filter(function (w) { return w.d.rule.id === '19007'; });
      var pol = E.top(sca, 'data.sca.policy');
      h += panel('SCA: Latest scans', pol.length ? '<table class="xdr-table"><thead><tr><th>Policy</th><th>Failed checks seen</th></tr></thead><tbody>' + pol.map(function (p) { return '<tr><td>' + esc(p[0]) + '</td><td>' + p[1] + '</td></tr>'; }).join('') + '</tbody></table>' : '<div class="xdr-empty">No scan results in the last 24 hours</div>');
      var hi = mine.filter(function (w) { return w.d.rule.level >= 7; }).sort(function (x, y) { return y.t - x.t; }).slice(0, 6);
      h += panel('Recent alerts, level 7 or above', hi.length ? '<table class="xdr-table"><thead><tr><th>Time</th><th>Description</th><th>Level</th></tr></thead><tbody>' + hi.map(function (w) { return '<tr><td class="xdr-nowrap">' + esc(E.fmt(w.t)) + '</td><td><button type="button" class="xdr-link" data-act="inspect" data-i="' + w.i + '">' + esc(w.d.rule.description) + '</button></td><td>' + w.d.rule.level + '</td></tr>'; }).join('') + '</tbody></table>' : '<div class="xdr-empty">No results found</div>');
      return h + '</div>';
    }

    function searchBar() {
      var r = range(), lbl = E.rangeLabel(ui.from, ui.to);
      var h = '<div class="xdr-qrow"><div class="xdr-qbox' + (ui.qErr ? ' xdr-qbad' : '') + '"><button type="button" class="xdr-qsave" data-act="nyi" data-what="Saved queries" aria-label="Saved queries">' + ic('save') + '</button><input type="text" class="xdr-q" data-inp="q" value="' + esc(ui.qDraft) + '" placeholder="Search" aria-label="Search alerts with DQL" spellcheck="false" autocomplete="off"><button type="button" class="xdr-dql" data-act="pop" data-v="dql">DQL</button></div>';
      h += '<div class="xdr-time"><button type="button" class="xdr-tbtn" data-act="pop" data-v="time" aria-label="Quick select time range">' + ic('cal') + ic('down', 'xdr-ic-s') + '</button>';
      if (ui.showDates || !lbl) h += '<button type="button" class="xdr-tdate" data-act="pop" data-v="date" data-w="from">' + esc(E.timeText(ui.from, NOW)) + '</button><span class="xdr-tarrow">&rarr;</span><button type="button" class="xdr-tdate" data-act="pop" data-v="date" data-w="to">' + esc(E.timeText(ui.to, NOW)) + '</button>';
      else h += '<span class="xdr-tlabel">' + esc(lbl) + '</span><button type="button" class="xdr-tshow" data-act="showdates">Show dates</button>';
      h += '</div><button type="button" class="xdr-update" data-act="apply">' + ic('refresh') + ' <span>' + (ui.qDraft !== ui.q ? 'Update' : 'Refresh') + '</span></button></div>';
      if (ui.qErr) h += '<div class="xdr-err" role="alert"><strong>DQL syntax error.</strong> ' + esc(ui.qErr) + '</div>';
      h += '<div class="xdr-frow">' + ic('filter', 'xdr-fic');
      implicit().forEach(function (f) { h += '<span class="xdr-pill xdr-pill-lock" data-act="locked" data-v="' + f.locked + '" role="button" tabindex="0" title="' + esc(f.locked === 'pin' ? 'Pinned agent. Unpin it with Explore agent.' : 'Set by this module') + '">' + (f.locked === 'pin' ? ic('pin', 'xdr-ic-s') : '') + esc(E.filterLabel(f)) + '</span>'; });
      ui.filters.forEach(function (f, i) {
        h += '<span class="xdr-pill' + (f.negate ? ' xdr-pill-neg' : '') + (f.disabled ? ' xdr-pill-off' : '') + '"><button type="button" class="xdr-pill-b" data-act="pop" data-v="pill" data-i="' + i + '" title="' + esc(E.filterLabel(f)) + '">' + esc(E.filterLabel(f)) + '</button><button type="button" class="xdr-pill-x" data-act="pillx" data-i="' + i + '" aria-label="Delete filter ' + esc(E.filterLabel(f)) + '">' + ic('x') + '</button></span>';
      });
      h += '<button type="button" class="xdr-addf" data-act="pop" data-v="addf">+ Add filter</button></div>';
      return h;
    }
    function moduleHead(tabs) {
      var p = PIN();
      var h = '<div class="xdr-mhead"><div class="xdr-tabs" role="tablist">' + tabs.map(function (t) { return '<button type="button" role="tab" class="xdr-tab' + (ui.tab === t[0] ? ' xdr-tab-on' : '') + '" aria-selected="' + (ui.tab === t[0]) + '" data-act="' + (t[2] ? 'nyi' : 'tab') + '" data-v="' + t[0] + '" data-what="' + esc(t[1]) + '">' + esc(t[1]) + '</button>'; }).join('') + '</div><span class="xdr-grow"></span>';
      if (p) h += '<span class="xdr-pinchip">' + ic('pin', 'xdr-ic-s') + '<button type="button" class="xdr-link" data-act="explore">' + esc(p.name + ' (' + p.id + ')') + '</button><button type="button" class="xdr-pill-x" data-act="unpin" aria-label="Unpin agent">' + ic('x') + '</button></span>';
      else h += '<button type="button" class="xdr-lnk" data-act="explore">' + ic('pin') + ' Explore agent</button>';
      return h + '<button type="button" class="xdr-lnk" data-act="nyi" data-what="Reports">' + ic('file') + ' Generate report</button></div>';
    }
    function viewHunting() {
      mark('hunting');
      var h = guideBox() + moduleHead([['dashboard', 'Dashboard'], ['events', 'Events']]) + searchBar();
      var res = results(), r = range();
      if (ui.tab === 'events') return h + eventsGrid(res);
      var fail = res.filter(function (w) { return (w.d.rule.groups || []).some(function (g) { return g === 'authentication_failed' || g === 'authentication_failures' || g === 'win_authentication_failed'; }); }).length;
      var ok = res.filter(function (w) { return (w.d.rule.groups || []).indexOf('authentication_success') >= 0; }).length;
      var l12 = res.filter(function (w) { return w.d.rule.level >= 12; }).length;
      h += '<div class="xdr-tiles">' + [['total', 'Total', res.length, '#007871'], ['l12', 'Level 12 or above alerts', l12, '#BD271E'], ['fail', 'Authentication failure', fail, '#BD271E'], ['ok', 'Authentication success', ok, '#007871']].map(function (t) {
        return '<button type="button" class="xdr-tile" data-act="tile" data-v="' + t[0] + '"><span class="xdr-tile-n" style="color:' + t[3] + '">' + nf(t[2]) + '</span><span class="xdr-tile-l">' + esc(t[1]) + '</span></button>';
      }).join('') + '</div>';
      var lv = E.top(res, 'rule.level', 10).sort(function (a, b) { return Number(b[0]) - Number(a[0]); });
      var lvS = lv.map(function (x, i) { return { k: x[0], label: 'Level ' + x[0], color: E.PALETTE[i % 10] }; });
      var mt = E.top(res, 'rule.mitre.technique', 10);
      var ta = E.top(res, 'agent.name', 5);
      var taS = ta.map(function (x, i) { return { k: x[0], label: x[0], color: E.PALETTE[i] }; });
      h += '<div class="xdr-grid2">';
      h += panel('Top 10 Alert level evolution', bars(E.hist(res, r[0], r[1], 'rule.level', lv.map(function (x) { return x[0]; })), lvS, { label: 'Alert level evolution' }));
      h += panel('Top 10 MITRE ATT&CKS', donut(mt.map(function (x, i) { return { label: x[0], n: x[1], color: E.PALETTE[i % 10], act: { act: 'seg', f: 'rule.mitre.technique', v: x[0] } }; }), { label: 'Top MITRE techniques' }));
      h += panel('Top 5 agents', donut(ta.map(function (x, i) { return { label: x[0], n: x[1], color: E.PALETTE[i], act: { act: 'seg', f: 'agent.name', v: x[0] } }; }), { label: 'Top 5 agents' }));
      h += panel('Alerts evolution - Top 5 agents', bars(E.hist(res, r[0], r[1], 'agent.name', ta.map(function (x) { return x[0]; })), taS, { label: 'Alerts by agent' }));
      h += '</div>';
      var rules = {};
      res.forEach(function (w) { var k = w.d.rule.id; if (!rules[k]) rules[k] = { id: k, d: w.d.rule.description, l: w.d.rule.level, n: 0 }; rules[k].n++; });
      var rl = Object.keys(rules).map(function (k) { return rules[k]; }).sort(function (a, b) { return b.l - a.l || b.n - a.n || (a.id < b.id ? -1 : 1); });
      h += panel('Alerts summary', rl.length ? '<div class="xdr-tscroll"><table class="xdr-table"><thead><tr><th>Rule ID</th><th>Description</th><th>Level</th><th>Count</th></tr></thead><tbody>' + rl.slice(0, 15).map(function (x) { return '<tr class="xdr-clkrow" data-act="seg" data-f="rule.id" data-v="' + esc(x.id) + '" tabindex="0"><td>' + esc(x.id) + '</td><td>' + esc(x.d) + '</td><td><span class="xdr-lvl xdr-lvl-' + E.band(x.l) + '">' + x.l + '</span></td><td>' + x.n + '</td></tr>'; }).join('') + '</tbody></table></div>' + (rl.length > 15 ? '<p class="xdr-muted xdr-small">Showing the 15 highest of ' + rl.length + ' rules. Use the Events tab for the rest.</p>' : '') : '<div class="xdr-empty">No results found</div>');
      return h;
    }

    function cellText(w, f) {
      if (f === 'timestamp') return E.fmt(w.t);
      return E.leaves(w, f).map(String).join(', ');
    }
    function eventsGrid(res) {
      var r = range(), hs = E.hist(res, r[0], r[1]);
      var h = '<section class="xdr-panel xdr-evpanel"><div class="xdr-hits"><strong>' + nf(res.length) + '</strong> hits<span class="xdr-grow"></span><span class="xdr-muted xdr-small">' + esc(E.fmt(r[0])) + ' - ' + esc(E.fmt(r[1])) + ' (UTC) · Interval: ' + esc(hs.iv.name) + '</span></div>' + bars(hs, null, { label: 'Alert count over time', w: 960, h: 160 });
      var list = sorted(res), pages = Math.max(1, Math.ceil(list.length / ui.per));
      if (ui.page >= pages) ui.page = pages - 1;
      var rows = list.slice(ui.page * ui.per, ui.page * ui.per + ui.per);
      h += '<div class="xdr-gridbar"><button type="button" class="xdr-lnk" data-act="pop" data-v="cols">' + ic('cols') + ' Columns <span class="xdr-cnt">' + (ui.cols.length + 1) + '</span></button><button type="button" class="xdr-lnk" data-act="pop" data-v="sortpop">' + ic('sortd') + ' Sort fields <span class="xdr-cnt">1</span></button><span class="xdr-grow"></span><button type="button" class="xdr-lnk" data-act="nyi" data-what="Export">Export formatted</button></div>';
      var cols = ['timestamp'].concat(ui.cols);
      h += '<div class="xdr-tscroll"><table class="xdr-table xdr-evtable"><thead><tr><th class="xdr-insp-h"><span class="xdr-sr">Inspect</span></th>' + cols.map(function (f) {
        return '<th><span class="xdr-thwrap"><button type="button" class="xdr-th" data-act="sort" data-f="' + esc(f) + '" title="Sort by ' + esc(f) + '">' + esc(f) + (ui.sort.f === f ? ic(ui.sort.dir === 'asc' ? 'sortu' : 'sortd', 'xdr-sorti') : '') + '</button>' + (f !== 'timestamp' ? '<button type="button" class="xdr-colx" data-act="colx" data-f="' + esc(f) + '" aria-label="Remove column ' + esc(f) + '">' + ic('x') + '</button>' : '') + '</span></th>';
      }).join('') + '</tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="' + (cols.length + 1) + '" class="xdr-empty">No results match your search criteria. Expand the time range or change the query.</td></tr>';
      rows.forEach(function (w) {
        h += '<tr' + (ui.fly === w.i ? ' class="xdr-rowon"' : '') + '><td class="xdr-insp"><button type="button" class="xdr-ibtn" data-act="inspect" data-i="' + w.i + '" aria-label="Inspect document details" title="Inspect document details">' + ic('expand') + '</button></td>' + cols.map(function (f) {
          var v = cellText(w, f);
          var lvl = f === 'rule.level' ? '<span class="xdr-lvl xdr-lvl-' + E.band(w.d.rule.level) + '">' + esc(v) + '</span>' : esc(v);
          return '<td class="xdr-cell' + (f === 'rule.description' ? ' xdr-cell-wide' : '') + '"><span class="xdr-cv">' + lvl + '</span>' + (v !== '' ? '<span class="xdr-cact"><button type="button" class="xdr-cbtn" data-act="cellfor" data-i="' + w.i + '" data-f="' + esc(f) + '" aria-label="Filter for this value" title="Filter for value">' + ic('plus') + '</button><button type="button" class="xdr-cbtn" data-act="cellout" data-i="' + w.i + '" data-f="' + esc(f) + '" aria-label="Filter out this value" title="Filter out value">' + ic('minus') + '</button></span>' : '') + '</td>';
        }).join('') + '</tr>';
      });
      h += '</tbody></table></div><div class="xdr-pager"><label class="xdr-muted xdr-small">Rows per page: <select data-inp="per">' + [10, 25, 50, 100].map(function (n) { return '<option' + (n === ui.per ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label><span class="xdr-grow"></span>' + pager(ui.page, pages, 'page') + '</div></section>';
      return h;
    }

    function viewMitre() {
      var h = guideBox() + moduleHead([['dashboard', 'Dashboard'], ['intel', 'Intelligence', 1], ['framework', 'Framework'], ['events', 'Events']]) + searchBar();
      var res = results(), r = range();
      if (ui.tab === 'events') return h + eventsGrid(res);
      if (ui.tab === 'framework') return h + framework(res);
      var tac = E.top(res, 'rule.mitre.tactic', 10), tS = tac.map(function (x, i) { return { k: x[0], label: x[0], color: E.PALETTE[i % 10] }; });
      h += '<div class="xdr-grid2">';
      h += panel('Alerts evolution over time', bars(E.hist(res, r[0], r[1], 'rule.mitre.tactic', tac.map(function (x) { return x[0]; })), tS, { label: 'Alerts by tactic over time' }));
      h += panel('Top tactics', donut(tac.map(function (x, i) { return { label: x[0], n: x[1], color: E.PALETTE[i % 10], act: { act: 'seg', f: 'rule.mitre.tactic', v: x[0] } }; }), { counts: true, label: 'Top tactics' }));
      var tech = {};
      res.forEach(function (w) { var m = w.d.rule.mitre || {}; (m.id || []).forEach(function (id, k) { if (!tech[id]) tech[id] = { id: id, name: (m.technique || [])[k] || '', n: 0 }; tech[id].n++; }); });
      var tl = Object.keys(tech).map(function (k) { return tech[k]; }).sort(function (a, b) { return b.n - a.n || (a.id < b.id ? -1 : 1); });
      h += panel('Attacks by technique', tl.length ? '<div class="xdr-tscroll"><table class="xdr-table"><thead><tr><th>Technique ID</th><th>Technique</th><th>Count</th></tr></thead><tbody>' + tl.map(function (x) { return '<tr class="xdr-clkrow" data-act="seg" data-f="rule.mitre.id" data-v="' + esc(x.id) + '" tabindex="0"><td>' + esc(x.id) + '</td><td>' + esc(x.name) + '</td><td>' + x.n + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="xdr-empty">No results found</div>');
      var ag = E.top(res, 'agent.name', 5);
      h += panel('Top tactics by agent', ag.length ? '<div class="xdr-tscroll"><table class="xdr-table"><thead><tr><th>Agent</th><th>Tactics (count)</th></tr></thead><tbody>' + ag.map(function (a) { var sub = res.filter(function (w) { return w.d.agent.name === a[0]; }); return '<tr><td>' + esc(a[0]) + '</td><td>' + E.top(sub, 'rule.mitre.tactic', 4).map(function (t) { return esc(t[0]) + ' (' + t[1] + ')'; }).join(', ') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="xdr-empty">No results found</div>');
      return h + '</div>';
    }
    var ATT = null;
    function framework(res) {
      mark('mitre');
      if (!ATT) {
        ATT = 'loading';
        T.loadData('attack', 'enterprise').then(function (d) { ATT = d; draw(); }, function () { ATT = 'none'; draw(); });
      }
      var cnt = {}, tcnt = {};
      res.forEach(function (w) {
        var m = w.d.rule.mitre || {};
        (m.tactic || []).forEach(function (t) { tcnt[t] = (tcnt[t] || 0) + 1; });
        (m.id || []).forEach(function (id) { cnt[id] = (cnt[id] || 0) + 1; });
      });
      var sel = Object.keys(ui.mitreSel).filter(function (k) { return ui.mitreSel[k]; });
      var h = '<div class="xdr-fw"><section class="xdr-panel xdr-fw-tac"><h3 class="xdr-ptitle">Tactics</h3><ul>';
      E.TACTICS.forEach(function (t) { h += '<li><label><input type="checkbox" data-act="mtac" data-v="' + esc(t) + '"' + (ui.mitreSel[t] ? ' checked' : '') + '> <span>' + esc(t) + '</span></label><span class="xdr-cnt' + (tcnt[t] ? ' xdr-cnt-hot' : '') + '">' + (tcnt[t] || 0) + '</span></li>'; });
      h += '</ul></section><section class="xdr-panel xdr-fw-tech"><div class="xdr-fw-bar"><input type="search" data-inp="mitreq" value="' + esc(ui.mitreQ) + '" placeholder="Filter techniques of selected tactic(s)" aria-label="Filter techniques"><label class="xdr-switch"><input type="checkbox" data-act="mhide"' + (ui.mitreHide ? ' checked' : '') + '> Hide techniques with no alerts</label></div>';
      var techs = [];
      var TACMAP = {};
      if (ATT && typeof ATT === 'object') {
        var codes = {};
        ATT.tactics.forEach(function (t) { codes[t[1]] = t[3]; });
        ATT.techniques.forEach(function (t) {
          var tacs = String(t[2]).split(/[ ,]+/).map(function (c) { return codes[c]; }).filter(Boolean);
          TACMAP[t[0]] = { name: t[1], tac: tacs };
          (t[4] || []).forEach(function (s) { TACMAP[t[0] + '.' + s[0]] = { name: s[1], tac: tacs, parent: t[1] }; });
        });
      }
      var seen = {};
      res.forEach(function (w) { var m = w.d.rule.mitre || {}; (m.id || []).forEach(function (id, k) { if (!seen[id]) seen[id] = { id: id, name: (m.technique || [])[k] || '', tac: {} }; (m.tactic || []).forEach(function (t) { seen[id].tac[t] = 1; }); }); });
      Object.keys(seen).forEach(function (id) { var x = seen[id]; techs.push({ id: id, name: x.name, tac: Object.keys(x.tac), n: cnt[id] }); });
      if (!ui.mitreHide && ATT && typeof ATT === 'object') Object.keys(TACMAP).forEach(function (id) { if (!seen[id] && id.indexOf('.') < 0) techs.push({ id: id, name: TACMAP[id].name, tac: TACMAP[id].tac, n: 0 }); });
      var q = ui.mitreQ.toLowerCase();
      techs = techs.filter(function (t) { return (!sel.length || t.tac.some(function (x) { return sel.indexOf(x) >= 0; })) && (!q || (t.id + ' ' + t.name).toLowerCase().indexOf(q) >= 0); }).sort(function (a, b) { return b.n - a.n || (a.id < b.id ? -1 : 1); });
      if (!ui.mitreHide && ATT === 'loading') h += '<p class="xdr-muted">Loading the ATT&amp;CK matrix…</p>';
      h += '<p class="xdr-muted xdr-small">' + (sel.length ? 'Tactics: ' + esc(sel.join(', ')) : 'All tactics') + ' · ' + techs.length + ' techniques</p><div class="xdr-techs">';
      techs.slice(0, 240).forEach(function (t) { h += '<button type="button" class="xdr-techt' + (t.n ? ' xdr-techt-hot' : '') + '" data-act="mtech" data-v="' + esc(t.id) + '"><span>' + esc(t.id) + ' - ' + esc(t.name) + '</span><span class="xdr-cnt' + (t.n ? ' xdr-cnt-hot' : '') + '">' + (t.n || 0) + '</span></button>'; });
      if (!techs.length) h += '<div class="xdr-empty">No techniques match.</div>';
      return h + '</div></section></div>';
    }

    function popover() {
      var p = ui.pop;
      if (!p) return '';
      var h = '<div class="xdr-pop xdr-pop-' + p.kind + '" role="dialog" aria-label="' + esc(p.kind) + '">';
      if (p.kind === 'time') {
        var m = /^now-(\d+)([smhdwMy])$/.exec(ui.from) || [0, '24', 'h'];
        h += '<div class="xdr-pop-t">Quick select</div><div class="xdr-qs"><span>Last</span><input type="number" min="1" data-inp="qsn" value="' + esc(m[1]) + '" aria-label="Amount"><select data-inp="qsu" aria-label="Unit">' + ['s', 'm', 'h', 'd', 'w', 'M', 'y'].map(function (u) { return '<option value="' + u + '"' + (u === m[2] ? ' selected' : '') + '>' + UNIT_NAME[u] + 's</option>'; }).join('') + '</select><button type="button" class="xdr-btn xdr-btn-p" data-act="qsapply">Apply</button></div><div class="xdr-pop-t">Commonly used</div><div class="xdr-common">';
        E.QUICK.forEach(function (q) { h += '<button type="button" class="xdr-link" data-act="tset" data-a="' + q[0] + '" data-b="' + q[1] + '">' + esc(q[2]) + '</button>'; });
        h += '</div><p class="xdr-muted xdr-small">"now" is the scenario clock: ' + esc(E.fmt(NOW)) + ' UTC.</p>';
      } else if (p.kind === 'date') {
        var cur = p.w === 'from' ? ui.from : ui.to, t = E.resolveTime(cur, NOW, p.w === 'to');
        h += '<div class="xdr-pop-t">' + (p.w === 'from' ? 'Start date' : 'End date') + ' (absolute, UTC)</div><input type="text" class="xdr-dinp" data-inp="dval" value="' + esc(p.val != null ? p.val : E.fmt(t)) + '" aria-label="Date"><div class="xdr-pop-row"><button type="button" class="xdr-btn xdr-btn-p" data-act="dset">Set date</button><button type="button" class="xdr-btn" data-act="dnow">Set to now</button></div>' + (p.err ? '<div class="xdr-err">' + esc(p.err) + '</div>' : '') + '<p class="xdr-muted xdr-small">Format: Jan 13, 2027 @ 14:00:00.000 or 2027-01-13T14:00:00</p>';
      } else if (p.kind === 'dql') {
        h += '<div class="xdr-pop-t">Syntax options</div><p class="xdr-small">The Dashboards Query Language (DQL) offers a simplified query syntax and support for scripted fields.</p><ul class="xdr-small xdr-dqlhelp"><li><code>rule.level &gt;= 12</code></li><li><code>agent.name:KST-DC-01 and not rule.id:60106</code></li><li><code>rule.groups:(sysmon_event_3 or sysmon_event_22)</code></li><li><code>data.win.eventdata.image:*powershell.exe</code></li><li><code>data.win.eventdata.image:"C:\\Windows\\System32\\cmd.exe"</code></li><li><code>rule.mitre.id:*</code> (field exists)</li></ul><label class="xdr-switch"><input type="checkbox" checked data-act="nyi" data-what="Lucene query syntax"> Dashboards Query Language</label>';
      } else if (p.kind === 'addf' || p.kind === 'edit') {
        var f = p.f;
        var ops = [['is', 'is'], ['isnot', 'is not'], ['oneof', 'is one of'], ['notoneof', 'is not one of'], ['between', 'is between'], ['notbetween', 'is not between'], ['exists', 'exists'], ['notexists', 'does not exist']];
        h += '<div class="xdr-pop-t">' + (p.kind === 'edit' ? 'Edit filter' : 'Add filter') + '</div><label class="xdr-fl">Field<input list="xdr-fields" data-inp="af-field" value="' + esc(f.field) + '" placeholder="Select a field first" aria-label="Field" autocomplete="off"></label><datalist id="xdr-fields">' + FIELDS.map(function (x) { return '<option value="' + esc(x.name) + '">'; }).join('') + '</datalist>';
        h += '<label class="xdr-fl">Operator<select data-inp="af-op" aria-label="Operator">' + ops.map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === f.op ? ' selected' : '') + '>' + o[1] + '</option>'; }).join('') + '</select></label>';
        if (f.op === 'between' || f.op === 'notbetween') h += '<div class="xdr-fl2"><label class="xdr-fl">Start of the range<input data-inp="af-lo" value="' + esc(f.lo || '') + '"></label><label class="xdr-fl">End of the range<input data-inp="af-hi" value="' + esc(f.hi || '') + '"></label></div>';
        else if (f.op !== 'exists' && f.op !== 'notexists') h += '<label class="xdr-fl">' + (f.op === 'oneof' || f.op === 'notoneof' ? 'Values (separate with commas)' : 'Value') + '<input data-inp="af-val" value="' + esc(f.val || '') + '" aria-label="Value" list="xdr-vals" autocomplete="off"></label><datalist id="xdr-vals">' + (f.field ? E.top(results(), f.field, 30).map(function (x) { return '<option value="' + esc(x[0]) + '">'; }).join('') : '') + '</datalist>';
        if (p.err) h += '<div class="xdr-err">' + esc(p.err) + '</div>';
        h += '<div class="xdr-pop-row xdr-pop-end"><button type="button" class="xdr-btn" data-act="popclose">Cancel</button><button type="button" class="xdr-btn xdr-btn-p" data-act="afsave">Save</button></div>';
      } else if (p.kind === 'pill') {
        var fp = ui.filters[p.i];
        if (!fp) return '';
        h += '<div class="xdr-pop-t">' + esc(E.filterLabel(fp)) + '</div><div class="xdr-menu"><button type="button" data-act="pilledit" data-i="' + p.i + '">Edit filter</button><button type="button" data-act="pillneg" data-i="' + p.i + '">' + (fp.negate ? 'Include results' : 'Exclude results') + '</button><button type="button" data-act="pilldis" data-i="' + p.i + '">' + (fp.disabled ? 'Re-enable' : 'Temporarily disable') + '</button><button type="button" data-act="pillx" data-i="' + p.i + '">Delete</button></div>';
      } else if (p.kind === 'cols') {
        var q2 = (p.q || '').toLowerCase();
        h += '<div class="xdr-pop-t">Columns</div><input type="search" data-inp="colq" value="' + esc(p.q || '') + '" placeholder="Search fields" aria-label="Search fields"><div class="xdr-colsl">';
        FIELDS.filter(function (x) { return x.name !== 'timestamp' && (!q2 || x.name.toLowerCase().indexOf(q2) >= 0); }).slice(0, 80).forEach(function (x) { h += '<label><input type="checkbox" data-act="colt" data-f="' + esc(x.name) + '"' + (ui.cols.indexOf(x.name) >= 0 ? ' checked' : '') + '> ' + esc(x.name) + '</label>'; });
        h += '</div><div class="xdr-pop-row"><button type="button" class="xdr-btn" data-act="colreset">Reset to default</button></div>';
      } else if (p.kind === 'sortpop') {
        h += '<div class="xdr-pop-t">Sort fields</div><p class="xdr-small">' + esc(ui.sort.f) + ': ' + (ui.sort.dir === 'asc' ? 'Old-New / Low-High' : 'New-Old / High-Low') + '</p><div class="xdr-pop-row"><button type="button" class="xdr-btn' + (ui.sort.dir === 'asc' ? ' xdr-btn-p' : '') + '" data-act="sortdir" data-v="asc">' + (ui.sort.f === 'timestamp' ? 'Old-New' : 'A-Z / Low-High') + '</button><button type="button" class="xdr-btn' + (ui.sort.dir === 'desc' ? ' xdr-btn-p' : '') + '" data-act="sortdir" data-v="desc">' + (ui.sort.f === 'timestamp' ? 'New-Old' : 'Z-A / High-Low') + '</button></div><p class="xdr-muted xdr-small">Select a column header to sort by that column.</p>';
      }
      return h + '</div>';
    }

    function flyout() {
      if (ui.fly == null) return '';
      var w = ALL[ui.fly];
      if (!w) return '';
      var h = '<div class="xdr-scrim xdr-scrim-fly" data-act="flyclose"></div><aside class="xdr-fly" role="dialog" aria-label="Document details"><div class="xdr-fly-head"><h2 class="xdr-h3">Document details</h2><button type="button" class="xdr-hbtn" data-act="flyclose" aria-label="Close document details">' + ic('x') + '</button></div><div class="xdr-fly-links"><button type="button" class="xdr-link" data-act="nyi" data-what="Surrounding documents">View surrounding documents</button><button type="button" class="xdr-link" data-act="nyi" data-what="Single document view">View single document</button></div>';
      h += '<div class="xdr-tabs xdr-fly-tabs" role="tablist"><button type="button" role="tab" class="xdr-tab' + (ui.flyTab === 'table' ? ' xdr-tab-on' : '') + '" data-act="flytab" data-v="table" aria-selected="' + (ui.flyTab === 'table') + '">Table</button><button type="button" role="tab" class="xdr-tab' + (ui.flyTab === 'json' ? ' xdr-tab-on' : '') + '" data-act="flytab" data-v="json" aria-selected="' + (ui.flyTab === 'json') + '">JSON</button></div><div class="xdr-fly-body">';
      if (ui.flyTab === 'json') {
        var doc = { _index: w.idx, _id: w.id, _version: 1, _score: null, _source: w.d, fields: { timestamp: [new Date(w.t).toISOString()] }, sort: [w.t] };
        h += '<pre class="xdr-json">' + esc(JSON.stringify(doc, null, 2)) + '</pre>';
      } else {
        var q = ui.flyQ.toLowerCase();
        var keys = Object.keys(w.f).sort(function (a, b) { var ua = a.charAt(0) === '_', ub = b.charAt(0) === '_'; return ua !== ub ? (ua ? -1 : 1) : a < b ? -1 : a > b ? 1 : 0; });
        h += '<input type="search" class="xdr-flyq" data-inp="flyq" value="' + esc(ui.flyQ) + '" placeholder="Filter by field or value" aria-label="Filter fields"><table class="xdr-table xdr-dtable"><thead><tr><th>Actions</th><th>Field</th><th>Value</th></tr></thead><tbody>';
        keys.forEach(function (k) {
          var v = k === 'timestamp' ? E.fmt(w.t) : Array.isArray(w.f[k]) ? w.f[k].join(', ') : String(w.f[k]);
          if (q && (k + ' ' + v).toLowerCase().indexOf(q) < 0) return;
          var meta = k.charAt(0) === '_', type = k === 'timestamp' ? 'clock' : typeof w.f[k] === 'number' ? '#' : 't';
          h += '<tr><td class="xdr-nowrap">' + (meta ? '' : '<button type="button" class="xdr-ibtn" data-act="ffor" data-f="' + esc(k) + '" aria-label="Filter for value" title="Filter for value">' + ic('plus') + '</button><button type="button" class="xdr-ibtn" data-act="fout" data-f="' + esc(k) + '" aria-label="Filter out value" title="Filter out value">' + ic('minus') + '</button><button type="button" class="xdr-ibtn' + (ui.cols.indexOf(k) >= 0 ? ' xdr-ibtn-on' : '') + '" data-act="fcol" data-f="' + esc(k) + '" aria-label="Toggle column in table" title="Toggle column in table">' + ic('cols') + '</button><button type="button" class="xdr-ibtn" data-act="fexists" data-f="' + esc(k) + '" aria-label="Filter for field present" title="Filter for field present">' + ic('exists') + '</button>') + '</td><td class="xdr-fname"><span class="xdr-ftype">' + (type === 'clock' ? ic('clock') : type) + '</span>' + esc(k) + '</td><td class="xdr-fval' + (k === 'full_log' || /message$/.test(k) ? ' xdr-fval-pre' : '') + '">' + esc(v) + '</td></tr>';
        });
        h += '</tbody></table>';
      }
      return h + '</div></aside>';
    }

    function modal() {
      if (!ui.modal) return '';
      if (ui.modal.kind === 'explore') {
        var q = (ui.modal.q || '').toLowerCase();
        var list = AG.filter(function (a) { return !q || (a.id + ' ' + a.name + ' ' + a.ip + ' ' + a.status + ' ' + a.os.name).toLowerCase().indexOf(q) >= 0; });
        var h = '<div class="xdr-scrim" data-act="modalclose"></div><div class="xdr-modal" role="dialog" aria-label="Explore agent"><div class="xdr-fly-head"><h2 class="xdr-h3">Explore agent</h2><button type="button" class="xdr-hbtn" data-act="modalclose" aria-label="Close">' + ic('x') + '</button></div><input type="search" data-inp="exq" value="' + esc(ui.modal.q || '') + '" placeholder="Search by ID, name, IP address or status" aria-label="Search agents"><div class="xdr-tscroll"><table class="xdr-table"><thead><tr><th>ID</th><th>Name</th><th>IP address</th><th>Status</th><th>Operating system</th></tr></thead><tbody>';
        list.forEach(function (a) { h += '<tr class="xdr-clkrow' + (st.pin === a.id ? ' xdr-rowon' : '') + '" data-act="pinpick" data-id="' + a.id + '" tabindex="0"><td>' + esc(a.id) + '</td><td>' + esc(a.name) + '</td><td>' + esc(a.ip) + '</td><td class="xdr-nowrap">' + statusDot(a.status) + '</td><td class="xdr-nowrap">' + osIcon(a) + ' ' + esc(a.os.name) + '</td></tr>'; });
        h += '</tbody></table></div>' + (st.pin ? '<div class="xdr-pop-row"><button type="button" class="xdr-btn" data-act="unpin">Unpin agent</button></div>' : '') + '</div>';
        return h;
      }
      if (ui.modal.kind === 'tech') {
        var id = ui.modal.id, ev = results([{ field: 'rule.mitre.id', type: 'phrase', value: id }]).sort(function (a, b) { return b.t - a.t; });
        var nm = ev.length ? (function () { var m = ev[0].d.rule.mitre; return m.technique[m.id.indexOf(id)] || ''; })() : '';
        var tc = ev.length ? E.top(ev, 'rule.mitre.tactic').map(function (x) { return x[0]; }).join(', ') : '';
        var h2 = '<div class="xdr-scrim xdr-scrim-fly" data-act="modalclose"></div><aside class="xdr-fly" role="dialog" aria-label="Technique details"><div class="xdr-fly-head"><h2 class="xdr-h3">' + esc(id) + (nm ? ' - ' + esc(nm) : '') + '</h2><button type="button" class="xdr-hbtn" data-act="modalclose" aria-label="Close">' + ic('x') + '</button></div><div class="xdr-fly-body">';
        h2 += '<p class="xdr-small">' + (tc ? 'Tactics: ' + esc(tc) + '. ' : '') + 'Open the ATT&amp;CK Navigator or the MITRE site for the full technique description.</p><h3 class="xdr-ptitle">Recent events (' + ev.length + ')</h3>';
        h2 += ev.length ? '<table class="xdr-table"><thead><tr><th>Time</th><th>Agent</th><th>Description</th><th>Level</th></tr></thead><tbody>' + ev.slice(0, 50).map(function (w) { return '<tr class="xdr-clkrow" data-act="inspect" data-i="' + w.i + '" tabindex="0"><td class="xdr-nowrap">' + esc(E.fmt(w.t)) + '</td><td>' + esc(w.d.agent.name) + '</td><td>' + esc(w.d.rule.description) + '</td><td>' + w.d.rule.level + '</td></tr>'; }).join('') + '</tbody></table>' : '<div class="xdr-empty">No alerts for this technique in the selected time range.</div>';
        return h2 + '</div></aside>';
      }
      return '';
    }

    function draw() {
      var body = ui.view === 'overview' ? viewOverview() : ui.view === 'endpoints' ? viewEndpoints() : ui.view === 'agent' ? viewAgent() : ui.view === 'hunting' ? viewHunting() : viewMitre();
      host.innerHTML = '<div class="xdr-app">' + header() + '<div class="xdr-body">' + body + '</div>' + drawer() + popover() + flyout() + modal() + '</div>';
      placePop();
      if (ui.focus) {
        var el = host.querySelector('[data-inp="' + ui.focus + '"]');
        if (el) { el.focus(); if (el.setSelectionRange && el.type !== 'number') try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) {} }
        ui.focus = null;
      }
    }
    function placePop() {
      var pop = host.querySelector('.xdr-pop');
      if (!pop || !ui.pop || !ui.pop.anchor) return;
      var a = host.querySelector(ui.pop.anchor), app2 = host.querySelector('.xdr-app');
      if (!a || !app2) return;
      var ar = a.getBoundingClientRect(), hr = app2.getBoundingClientRect();
      var left = ar.left - hr.left, maxL = hr.width - pop.offsetWidth - 8;
      pop.style.top = (ar.bottom - hr.top + 6) + 'px';
      pop.style.left = Math.max(8, Math.min(left, maxL)) + 'px';
    }

    function go(view, tab) {
      ui.view = view; ui.menu = false; ui.pop = null; ui.page = 0;
      if (tab) ui.tab = tab;
      else if (view === 'hunting' || view === 'mitre') ui.tab = 'dashboard';
      var nm = { overview: 'Overview', endpoints: 'Endpoints', hunting: 'Threat Hunting', mitre: 'MITRE ATT&CK' }[view];
      if (nm) { ui.recent = [[nm, view]].concat(ui.recent.filter(function (r) { return r[1] !== view; })).slice(0, 3); }
      log('view', view + (ui.tab && (view === 'hunting' || view === 'mitre') ? ' / ' + ui.tab : ''));
      draw(); window.scrollTo(0, 0);
    }
    function addFilter(f, why) {
      var dup = ui.filters.filter(function (x) { return x.field === f.field && x.type === f.type && String(x.value) === String(f.value) && !!x.negate === !!f.negate && x.gte === f.gte && x.lte === f.lte; })[0];
      if (!dup) ui.filters.push(f);
      ui.page = 0;
      log('filter', (why ? why + ': ' : '') + E.filterLabel(f));
    }
    function valueFilter(w, f, negate) {
      var L = E.leaves(w, f);
      if (f === 'timestamp') return { field: 'timestamp', type: 'range', gte: E.fmt(w.t), lte: E.fmt(w.t), negate: negate };
      if (!L.length) return null;
      return L.length === 1 ? { field: f, type: 'phrase', value: String(L[0]), negate: negate } : { field: f, type: 'phrases', values: L.map(String), negate: negate };
    }
    function applyQuery() {
      var err = E.check(ui.qDraft);
      if (err) { ui.qErr = err; log('search error', ui.qDraft + ' -> ' + err); draw(); return; }
      ui.qErr = ''; ui.q = ui.qDraft; ui.page = 0;
      if (ui.q.trim()) { mark('dql'); log('search', ui.q); }
      draw();
    }
    function openPop(kind, btn, extra) {
      var anchor = btn ? (btn.getAttribute('data-v') === 'pill' ? '[data-act="pop"][data-v="pill"][data-i="' + btn.getAttribute('data-i') + '"]' : kind === 'date' ? '[data-v="date"][data-w="' + btn.getAttribute('data-w') + '"]' : '[data-act="pop"][data-v="' + kind + '"]') : null;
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
      if (!FIELDS.some(function (x) { return x.name === f.field; })) return 'The field "' + f.field + '" is not in this index. Pick one from the list.';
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
    function inspect(i) {
      var w = ALL[i];
      if (!w) return;
      ui.fly = i; ui.modal = ui.modal && ui.modal.kind === 'tech' ? null : ui.modal; ui.flyQ = '';
      log('inspect', w.d.timestamp + ' ' + w.d.agent.name + ' rule ' + w.d.rule.id + ' L' + w.d.rule.level);
      if (w.d.rule.level >= 12) { ui.inspected[i] = 1; if (Object.keys(ui.inspected).length >= 2) mark('inspect'); }
      draw();
    }

    host.onclick = function (e) {
      var b = e.target.closest ? e.target.closest('[data-act]') : null;
      var gs = e.target.closest && e.target.closest('.xdr-guide > summary');
      if (gs) { ui.guideOpen = !gs.parentNode.open; return; }
      var closed = false;
      if (ui.pop && !e.target.closest('.xdr-pop') && !(b && b.getAttribute('data-act') === 'pop')) {
        ui.pop = null; closed = true;
        if (!b) { draw(); return; }
      }
      if (!b || !host.contains(b)) return;
      var act = b.getAttribute('data-act'), v = b.getAttribute('data-v'), fld = b.getAttribute('data-f'), idx = +b.getAttribute('data-i');
      switch (act) {
        case 'menu': ui.menu = !ui.menu; draw(); return;
        case 'nav': go(v); return;
        case 'nyi': if (b.tagName === 'INPUT') e.preventDefault(); if (closed) draw(); nyi(b.getAttribute('data-what')); return;
        case 'tab': ui.tab = v; ui.page = 0; log('tab', ui.view + ' / ' + v); draw(); return;
        case 'agst': ui.agQ = ui.agQDraft = 'status=' + v; ui.agPage = 0; go('endpoints'); return;
        case 'agq': ui.agQ = ui.agQDraft = v; ui.agPage = 0; draw(); return;
        case 'agsearch': ui.agQ = ui.agQDraft; ui.agPage = 0; log('agent search', ui.agQ); draw(); return;
        case 'agrefresh': draw(); toast('Agent list refreshed.'); return;
        case 'agsort': ui.agSort = { f: fld, dir: ui.agSort.f === fld && ui.agSort.dir === 'asc' ? 'desc' : 'asc' }; draw(); return;
        case 'agpage': ui.agPage = +v; draw(); return;
        case 'agent': ui.agentId = b.getAttribute('data-id'); ui.fly = null; go('agent'); return;
        case 'aghunt': case 'agmitre':
          st.pin = b.getAttribute('data-id'); save(); mark('pin'); log('pin agent', st.pin);
          go(act === 'aghunt' ? 'hunting' : 'mitre'); return;
        case 'band':
          var bd = E.BANDS.filter(function (x) { return x.k === v; })[0];
          ui.filters = [{ field: 'rule.level', type: 'range', gte: String(bd.min), lte: bd.max == null ? '' : String(bd.max) }];
          ui.from = 'now-24h'; ui.to = 'now'; log('overview severity', bd.name);
          go('hunting', 'events'); return;
        case 'pop':
          if (ui.pop && ui.pop.kind === v && (v !== 'pill' || ui.pop.i === idx) && (v !== 'date' || ui.pop.w === b.getAttribute('data-w'))) { ui.pop = null; draw(); return; }
          if (v === 'addf') openPop('addf', b, { f: { field: '', op: 'is', val: '' } });
          else if (v === 'pill') openPop('pill', b, { i: idx });
          else if (v === 'date') openPop('date', b, { w: b.getAttribute('data-w') });
          else openPop(v, b);
          return;
        case 'popclose': ui.pop = null; draw(); return;
        case 'showdates': ui.showDates = true; draw(); return;
        case 'tset': ui.from = b.getAttribute('data-a'); ui.to = b.getAttribute('data-b'); ui.pop = null; ui.page = 0; log('time range', ui.from + ' to ' + ui.to); draw(); return;
        case 'qsapply':
          var n = Math.max(1, parseInt(host.querySelector('[data-inp="qsn"]').value, 10) || 1), u = host.querySelector('[data-inp="qsu"]').value;
          ui.from = 'now-' + n + u; ui.to = 'now'; ui.pop = null; ui.page = 0; log('time range', ui.from + ' to now'); draw(); return;
        case 'dset':
          var raw = host.querySelector('[data-inp="dval"]').value, t = E.parseDate(raw);
          if (isNaN(t)) { ui.pop.val = raw; ui.pop.err = 'Could not read that date.'; draw(); return; }
          if (ui.pop.w === 'from') ui.from = new Date(t).toISOString(); else ui.to = new Date(t).toISOString();
          ui.showDates = true; log('time range', ui.from + ' to ' + ui.to); ui.pop = null; ui.page = 0; draw(); return;
        case 'dnow': if (ui.pop.w === 'from') ui.from = 'now'; else ui.to = 'now'; ui.pop = null; draw(); return;
        case 'apply': ui.qDraft = (host.querySelector('[data-inp="q"]') || {}).value || ''; applyQuery(); return;
        case 'locked':
          toast(v === 'pin' ? 'This filter comes from the pinned agent. Unpin the agent to remove it.' : v === 'module' ? 'The MITRE ATT&CK module only shows alerts that have a technique.' : 'This filter limits results to the alerts of this manager. It cannot be changed.'); return;
        case 'pillx': ui.filters.splice(idx, 1); ui.pop = null; ui.page = 0; log('remove filter', idx); draw(); return;
        case 'pillneg': ui.filters[idx].negate = !ui.filters[idx].negate; ui.pop = null; log('negate filter', E.filterLabel(ui.filters[idx])); draw(); return;
        case 'pilldis': ui.filters[idx].disabled = !ui.filters[idx].disabled; ui.pop = null; draw(); return;
        case 'pilledit': ui.pop = { kind: 'edit', i: idx, anchor: '.xdr-addf', f: toEdit(ui.filters[idx]) }; draw(); return;
        case 'afsave':
          readAF();
          var nfl = buildFilter(ui.pop.f);
          if (typeof nfl === 'string') { ui.pop.err = nfl; draw(); return; }
          if (ui.pop.kind === 'edit') { ui.filters[ui.pop.i] = nfl; log('edit filter', E.filterLabel(nfl)); } else addFilter(nfl, 'add filter');
          ui.pop = null; draw(); return;
        case 'explore': ui.modal = { kind: 'explore', q: '' }; ui.focus = 'exq'; draw(); return;
        case 'modalclose': ui.modal = null; draw(); return;
        case 'pinpick':
          st.pin = b.getAttribute('data-id'); save(); mark('pin'); ui.modal = null; ui.page = 0;
          log('pin agent', st.pin + ' ' + (agentById(st.pin) || {}).name); draw(); return;
        case 'unpin': log('unpin agent', st.pin); st.pin = null; save(); ui.modal = null; draw(); return;
        case 'tile':
          if (v === 'l12') { addFilter({ field: 'rule.level', type: 'range', gte: '12', lte: '' }, 'tile'); mark('level12'); }
          else if (v === 'fail') addFilter({ field: 'rule.groups', type: 'phrases', values: ['win_authentication_failed', 'authentication_failed', 'authentication_failures'] }, 'tile');
          else if (v === 'ok') addFilter({ field: 'rule.groups', type: 'phrase', value: 'authentication_success' }, 'tile');
          ui.tab = 'events'; ui.page = 0; draw(); return;
        case 'seg': addFilter({ field: fld, type: 'phrase', value: v }, 'chart'); draw(); return;
        case 'zoom':
          ui.from = new Date(+b.getAttribute('data-a')).toISOString(); ui.to = new Date(+b.getAttribute('data-b')).toISOString(); ui.showDates = true; ui.page = 0;
          log('time range', 'zoom ' + ui.from + ' to ' + ui.to); draw(); return;
        case 'inspect': inspect(idx); return;
        case 'flyclose': ui.fly = null; draw(); return;
        case 'flytab': ui.flyTab = v; if (v === 'json') mark('json'); log('document view', v); draw(); return;
        case 'ffor': case 'fout':
          var fw = ALL[ui.fly], vf = valueFilter(fw, fld, act === 'fout');
          if (vf) { addFilter(vf, 'document'); mark('filter'); }
          ui.fly = null; draw(); toast('Filter added: ' + E.filterLabel(vf || { field: fld, type: 'exists' })); return;
        case 'fexists': addFilter({ field: fld, type: 'exists' }, 'document'); mark('filter'); ui.fly = null; draw(); return;
        case 'fcol': case 'colt':
          var ci = ui.cols.indexOf(fld);
          if (ci >= 0) ui.cols.splice(ci, 1); else ui.cols.push(fld);
          st.cols = ui.cols.slice(); save(); log('toggle column', fld); draw(); return;
        case 'colx': ui.cols.splice(ui.cols.indexOf(fld), 1); st.cols = ui.cols.slice(); save(); draw(); return;
        case 'colreset': ui.cols = DEFAULT_COLS.slice(); st.cols = null; save(); draw(); return;
        case 'cellfor': case 'cellout':
          var cf = valueFilter(ALL[idx], fld, act === 'cellout');
          if (cf) { addFilter(cf, 'table cell'); mark('filter'); }
          draw(); return;
        case 'sort':
          ui.sort = { f: fld, dir: ui.sort.f === fld ? (ui.sort.dir === 'asc' ? 'desc' : 'asc') : (fld === 'timestamp' ? 'desc' : 'asc') };
          if (fld === 'timestamp' && ui.sort.dir === 'asc') mark('sort');
          log('sort', fld + ' ' + ui.sort.dir); ui.page = 0; draw(); return;
        case 'sortdir': ui.sort.dir = v; if (ui.sort.f === 'timestamp' && v === 'asc') mark('sort'); ui.pop = null; ui.page = 0; draw(); return;
        case 'page': ui.page = +v; draw(); return;
        case 'mtac': ui.mitreSel[v] = !ui.mitreSel[v]; draw(); return;
        case 'mhide': ui.mitreHide = !ui.mitreHide; draw(); return;
        case 'mtech': ui.modal = { kind: 'tech', id: v }; log('technique', v); draw(); return;
      }
    };
    host.onkeydown = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (e.key === 'Escape') {
        if (ui.pop) { ui.pop = null; draw(); return; }
        if (ui.modal) { ui.modal = null; draw(); return; }
        if (ui.fly != null) { ui.fly = null; draw(); return; }
        if (ui.menu) { ui.menu = false; draw(); return; }
      }
      if (e.key === 'Enter') {
        if (inp === 'q') { e.preventDefault(); ui.qDraft = t.value; applyQuery(); return; }
        if (inp === 'agq') { e.preventDefault(); ui.agQ = ui.agQDraft = t.value; ui.agPage = 0; log('agent search', ui.agQ); ui.focus = 'agq'; draw(); return; }
        if (inp === 'dval') { e.preventDefault(); var d = host.querySelector('[data-act="dset"]'); if (d) d.click(); return; }
        if (inp && inp.indexOf('af-') === 0) { e.preventDefault(); var s = host.querySelector('[data-act="afsave"]'); if (s) s.click(); return; }
        var r = t.closest && t.closest('[data-act]');
        if (r && (r.getAttribute('role') === 'button' || r.tagName === 'TR')) { e.preventDefault(); r.click(); }
      }
    };
    host.oninput = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (inp === 'q') {
        ui.qDraft = t.value;
        var up = host.querySelector('.xdr-update span');
        if (up) up.textContent = ui.qDraft !== ui.q ? 'Update' : 'Refresh';
      } else if (inp === 'agq') ui.agQDraft = t.value;
      else if (inp === 'flyq') { ui.flyQ = t.value; ui.focus = 'flyq'; draw(); }
      else if (inp === 'exq') { ui.modal.q = t.value; ui.focus = 'exq'; draw(); }
      else if (inp === 'colq') { ui.pop.q = t.value; ui.focus = 'colq'; draw(); }
      else if (inp === 'mitreq') { ui.mitreQ = t.value; ui.focus = 'mitreq'; draw(); }
    };
    host.onchange = function (e) {
      var t = e.target, inp = t.getAttribute && t.getAttribute('data-inp');
      if (inp === 'per') { ui.per = +t.value; ui.page = 0; draw(); }
      else if (inp === 'af-op' || inp === 'af-field') { readAF(); ui.pop.err = ''; draw(); }
    };

    draw();
  }

  T.register({
    id: 'xdr',
    name: 'Kestrel XDR Console',
    category: 'SIEM / XDR',
    description: 'Agents, Threat Hunting dashboards and events, DQL search with filters and time ranges, document details in table and JSON, and a MITRE ATT&CK view.',
    render: render
  });
})();
