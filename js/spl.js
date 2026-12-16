(function (root) {
  'use strict';

  function SplError(msg) { var e = new Error(msg); e.isSpl = true; return e; }

  var NUM_RE = /^\s*[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?\s*$/;
  function isNumStr(s) { return typeof s === 'string' && s.length < 32 && NUM_RE.test(s); }
  function num(v) {
    if (Array.isArray(v)) v = v[0];
    if (typeof v === 'number') return isFinite(v) ? v : null;
    if (typeof v === 'string' && isNumStr(v)) return Number(v);
    return null;
  }
  function fmtNum(n) {
    if (!isFinite(n)) return String(n);
    if (Number.isInteger(n)) return String(n);
    return String(Number(n.toPrecision(15)));
  }
  function str(v) {
    if (v === undefined || v === null) return '';
    if (Array.isArray(v)) return v.map(str).join('\n');
    if (typeof v === 'number') return fmtNum(v);
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    return String(v);
  }
  function sval(v) {
    if (v === undefined || v === null) return null;
    if (Array.isArray(v)) { if (!v.length) return null; v = v[0]; }
    return str(v);
  }
  function rowText(r) {
    var out = [];
    for (var k in r) out.push(str(r[k]));
    return out.join(' ');
  }
  function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }
  function wildRe(v, anchored, flags) {
    var src = v.split('*').map(escRe).join('[\\s\\S]*');
    return new RegExp(anchored ? '^' + src + '$' : src, flags === undefined ? 'i' : flags);
  }
  function termRe(v) {
    var src = v.split('*').map(escRe).join('[\\s\\S]*');
    if (/^[A-Za-z0-9]/.test(v)) src = '(?<![A-Za-z0-9])' + src;
    if (/[A-Za-z0-9]$/.test(v)) src += '(?![A-Za-z0-9])';
    return new RegExp(src, 'i');
  }

  var MONS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  var MONS_LONG = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  var DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  var DAYS_LONG = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  var MON_IDX = {};
  MONS.forEach(function (m, i) { MON_IDX[m.toLowerCase()] = i; });
  MONS_LONG.forEach(function (m, i) { MON_IDX[m.toLowerCase()] = i; });
  function p2(n) { return (n < 10 ? '0' : '') + n; }
  function p3(n) { return n < 10 ? '00' + n : n < 100 ? '0' + n : '' + n; }

  function parseTime(s, fmt, year) {
    if (s === undefined || s === null || s === '') return NaN;
    if (typeof s === 'number') return s;
    s = String(s).trim();
    var m;
    if (fmt === 'epoch' || /^\d{9,10}(\.\d+)?$/.test(s)) return Number(s);
    if ((m = /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?)?\s*(Z|[+-]\d\d:?\d\d)?$/i.exec(s))) {
      var t = Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) / 1000;
      if (m[7]) t += Number('0.' + m[7]);
      if (m[8] && m[8].toUpperCase() !== 'Z') {
        var o = m[8].replace(':', ''), sg = o[0] === '-' ? -1 : 1;
        t -= sg * (Number(o.substr(1, 2)) * 3600 + Number(o.substr(3, 2)) * 60);
      }
      return t;
    }
    if ((m = /^(\d\d?)\/([A-Za-z]{3})\/(\d{4}):(\d\d):(\d\d):(\d\d)(?:\s*([+-])(\d\d)(\d\d))?$/.exec(s))) {
      var t2 = Date.UTC(+m[3], MON_IDX[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6]) / 1000;
      if (m[7]) t2 -= (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 3600 + Number(m[9]) * 60);
      return t2;
    }
    if ((m = /^([A-Za-z]{3})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)$/.exec(s)) && MON_IDX[m[1].toLowerCase()] !== undefined) {
      return Date.UTC(year || 2027, MON_IDX[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]) / 1000;
    }
    if ((m = /^(\d\d?)\/(\d\d?)\/(\d{4})(?:[: ](\d\d?):(\d\d):(\d\d))?$/.exec(s))) {
      return Date.UTC(+m[3], +m[1] - 1, +m[2], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) / 1000;
    }
    return NaN;
  }

  function fmtTime(t, withMs) {
    if (t === null || t === undefined || isNaN(t)) return '';
    var ms = Math.round(t * 1000), d = new Date(ms);
    var s = d.getUTCFullYear() + '-' + p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ':' + p2(d.getUTCSeconds());
    var frac = ((ms % 1000) + 1000) % 1000;
    if (withMs === true || (withMs !== false && frac)) s += '.' + p3(frac);
    return s;
  }

  function strftime(t, f) {
    t = num(t);
    if (t === null || f === null || f === undefined) return null;
    var ms = Math.round(t * 1000), d = new Date(ms);
    var Y = d.getUTCFullYear(), mo = d.getUTCMonth(), D = d.getUTCDate(), H = d.getUTCHours(), M = d.getUTCMinutes(), S = d.getUTCSeconds(), wd = d.getUTCDay();
    var frac = ((ms % 1000) + 1000) % 1000;
    return String(f).replace(/%(\d?)([a-zA-Z%])/g, function (m0, w, c) {
      switch (c) {
        case 'Y': return String(Y);
        case 'y': return p2(Y % 100);
        case 'm': return p2(mo + 1);
        case 'd': return p2(D);
        case 'e': return (D < 10 ? ' ' : '') + D;
        case 'H': return p2(H);
        case 'k': return (H < 10 ? ' ' : '') + H;
        case 'I': return p2(H % 12 || 12);
        case 'l': return String(H % 12 || 12);
        case 'p': return H < 12 ? 'AM' : 'PM';
        case 'M': return p2(M);
        case 'S': return p2(S);
        case 'b': case 'h': return MONS[mo];
        case 'B': return MONS_LONG[mo];
        case 'a': return DAYS[wd];
        case 'A': return DAYS_LONG[wd];
        case 'w': return String(wd);
        case 'u': return String(wd || 7);
        case 'j': return p3(Math.floor((Date.UTC(Y, mo, D) - Date.UTC(Y, 0, 1)) / 86400000) + 1);
        case 'Z': return 'UTC';
        case 'z': return '+0000';
        case 's': return String(Math.floor(t));
        case 'F': return Y + '-' + p2(mo + 1) + '-' + p2(D);
        case 'T': return p2(H) + ':' + p2(M) + ':' + p2(S);
        case 'R': return p2(H) + ':' + p2(M);
        case 'c': return DAYS[wd] + ' ' + MONS[mo] + ' ' + D + ' ' + p2(H) + ':' + p2(M) + ':' + p2(S) + ' ' + Y;
        case 'N': case 'Q': case 'f': {
          var digits = w ? Number(w) : (c === 'Q' ? 3 : c === 'f' ? 6 : 9);
          return (p3(frac) + '000000').substr(0, digits);
        }
        case '%': return '%';
        default: return m0;
      }
    });
  }

  function strptime(s, f) {
    if (s === null || s === undefined || f === null || f === undefined) return null;
    s = sval(s);
    var keys = [], re = '';
    String(f).replace(/%(\d?)([a-zA-Z%])|([^%]+)/g, function (m0, w, c, lit) {
      if (lit) { re += escRe(lit).replace(/\s+/g, '\\s+'); return ''; }
      switch (c) {
        case 'Y': re += '(\\d{4})'; keys.push('Y'); break;
        case 'y': re += '(\\d{2})'; keys.push('y'); break;
        case 'm': re += '(\\d{1,2})'; keys.push('m'); break;
        case 'd': case 'e': re += '\\s?(\\d{1,2})'; keys.push('d'); break;
        case 'H': case 'k': case 'I': case 'l': re += '\\s?(\\d{1,2})'; keys.push(c === 'I' || c === 'l' ? 'I' : 'H'); break;
        case 'M': re += '(\\d{2})'; keys.push('M'); break;
        case 'S': re += '(\\d{2})'; keys.push('S'); break;
        case 'b': case 'h': case 'B': re += '([A-Za-z]+)'; keys.push('b'); break;
        case 'a': case 'A': re += '[A-Za-z]+'; break;
        case 'p': re += '([AaPp][Mm])'; keys.push('p'); break;
        case 'z': re += '(Z|[+-]\\d\\d:?\\d\\d)'; keys.push('z'); break;
        case 'Z': re += '[A-Za-z]+'; break;
        case 'N': case 'Q': case 'f': re += '(\\d+)'; keys.push('frac'); break;
        case 's': re += '(\\d+(?:\\.\\d+)?)'; keys.push('s'); break;
        case 'F': re += '(\\d{4})-(\\d{1,2})-(\\d{1,2})'; keys.push('Y', 'm', 'd'); break;
        case 'T': re += '(\\d{1,2}):(\\d{2}):(\\d{2})'; keys.push('H', 'M', 'S'); break;
        case '%': re += '%'; break;
        default: re += escRe(m0);
      }
      return '';
    });
    var m = new RegExp('^\\s*' + re).exec(s);
    if (!m) return null;
    var p = { Y: 1970, m: 1, d: 1, H: 0, M: 0, S: 0, frac: 0, off: 0 }, pm = null;
    for (var i = 0; i < keys.length; i++) {
      var v = m[i + 1], k = keys[i];
      if (k === 's') return Number(v);
      if (k === 'y') p.Y = 2000 + Number(v);
      else if (k === 'b') { var mi = MON_IDX[v.toLowerCase()]; if (mi === undefined) mi = MON_IDX[v.substr(0, 3).toLowerCase()]; if (mi === undefined) return null; p.m = mi + 1; }
      else if (k === 'p') pm = v.toUpperCase() === 'PM';
      else if (k === 'I') p.H = Number(v) % 12;
      else if (k === 'frac') p.frac = Number('0.' + v);
      else if (k === 'z') { if (v.toUpperCase() !== 'Z') { var o = v.replace(':', ''); p.off = (o[0] === '-' ? -1 : 1) * (Number(o.substr(1, 2)) * 3600 + Number(o.substr(3, 2)) * 60); } }
      else p[k] = Number(v);
    }
    if (pm === true && p.H < 12) p.H += 12;
    return Date.UTC(p.Y, p.m - 1, p.d, p.H, p.M, p.S) / 1000 + p.frac - p.off;
  }

  var UNITS = { s: 's', sec: 's', secs: 's', second: 's', seconds: 's', m: 'm', min: 'm', mins: 'm', minute: 'm', minutes: 'm', h: 'h', hr: 'h', hrs: 'h', hour: 'h', hours: 'h', d: 'd', day: 'd', days: 'd', w: 'w', wk: 'w', week: 'w', weeks: 'w', mon: 'mon', month: 'mon', months: 'mon', q: 'q', qtr: 'q', quarter: 'q', quarters: 'q', y: 'y', yr: 'y', year: 'y', years: 'y' };
  var UNIT_SEC = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  function addUnit(t, n, u) {
    if (UNIT_SEC[u]) return t + n * UNIT_SEC[u];
    var d = new Date(Math.round(t * 1000)), months = u === 'mon' ? n : u === 'q' ? 3 * n : 12 * n;
    d.setUTCMonth(d.getUTCMonth() + months);
    return d.getTime() / 1000;
  }
  function snap(t, u, wd) {
    if (u === 's' || u === 'm' || u === 'h' || u === 'd') return Math.floor(t / UNIT_SEC[u]) * UNIT_SEC[u];
    var d = new Date(Math.floor(t) * 1000);
    if (u === 'w') {
      var day = Math.floor(t / 86400) * 86400, target = wd === '' || wd === undefined ? 0 : Number(wd);
      var cur = new Date(day * 1000).getUTCDay(), back = (cur - target + 7) % 7;
      return day - back * 86400;
    }
    if (u === 'mon') return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000;
    if (u === 'q') return Date.UTC(d.getUTCFullYear(), Math.floor(d.getUTCMonth() / 3) * 3, 1) / 1000;
    return Date.UTC(d.getUTCFullYear(), 0, 1) / 1000;
  }
  function parseTimeModifier(s, now) {
    if (s === null || s === undefined) return null;
    if (typeof s === 'number') return s;
    s = String(s).trim();
    if (!s) return null;
    if (/^now$/i.test(s)) return now;
    if (/^\d+(\.\d+)?$/.test(s)) return Number(s);
    var abs = parseTime(s);
    if (!isNaN(abs)) return abs;
    var re = /([+-])(\d*)([a-zA-Z]+)|@([a-zA-Z]+)(\d?)/g, t = now, pos = 0, m;
    while ((m = re.exec(s))) {
      if (m.index !== pos) break;
      pos = re.lastIndex;
      if (m[1]) {
        var u = UNITS[m[3].toLowerCase()];
        if (!u) throw SplError('Invalid time modifier "' + s + '": unknown unit "' + m[3] + '".');
        t = addUnit(t, (m[1] === '-' ? -1 : 1) * (m[2] === '' ? 1 : Number(m[2])), u);
      } else {
        var u2 = UNITS[m[4].toLowerCase()];
        if (!u2) throw SplError('Invalid time modifier "' + s + '": cannot snap to "' + m[4] + '".');
        t = snap(t, u2, m[5]);
      }
    }
    if (pos !== s.length || !pos) throw SplError('Invalid time modifier "' + s + '". Use forms such as -24h, -1d@d, @d, now, or 01/25/2027:08:00:00.');
    return t;
  }

  function parseSpan(s) {
    var m = /^(\d+(?:\.\d+)?)?\s*([a-zA-Z]+)?$/.exec(String(s).trim());
    if (!m || (!m[1] && !m[2])) throw SplError('Invalid span "' + s + '". Use values such as 30s, 10m, 1h or 1d.');
    var n = m[1] ? Number(m[1]) : 1, u = m[2] ? UNITS[m[2].toLowerCase()] : 's';
    if (!u) throw SplError('Invalid span "' + s + '": unknown unit "' + m[2] + '".');
    if (u === 'mon' || u === 'q' || u === 'y') return { mon: n * (u === 'q' ? 3 : u === 'y' ? 12 : 1), label: s };
    if (!(n > 0)) throw SplError('Span must be greater than zero.');
    return { sec: n * UNIT_SEC[u], label: s };
  }
  function parseDuration(s) {
    if (s === undefined || s === null) return -1;
    s = String(s).trim();
    if (s === '-1') return -1;
    if (/^\d+(\.\d+)?$/.test(s)) return Number(s);
    var sp = parseSpan(s);
    return sp.sec || sp.mon * 2592000;
  }
  var AUTO_SPANS = [1, 10, 30, 60, 300, 600, 1800, 3600, 10800, 43200, 86400, 604800, 2592000];
  function autoSpan(range, maxBins) {
    maxBins = maxBins || 100;
    for (var i = 0; i < AUTO_SPANS.length; i++) if (range / AUTO_SPANS[i] <= maxBins) return { sec: AUTO_SPANS[i] };
    return { sec: 31536000 };
  }
  function binTime(t, span) {
    if (span.sec) return Math.floor(t / span.sec) * span.sec;
    var d = new Date(Math.floor(t) * 1000), mo = d.getUTCFullYear() * 12 + d.getUTCMonth();
    mo = Math.floor(mo / span.mon) * span.mon;
    return Date.UTC(Math.floor(mo / 12), mo % 12, 1) / 1000;
  }
  function nextBin(t, span) {
    if (span.sec) return t + span.sec;
    return addUnit(t, span.mon, 'mon');
  }

  function unquote(raw) {
    var out = '', inQ = false;
    for (var i = 0; i < raw.length; i++) {
      var c = raw[i];
      if (inQ && c === '\\' && i + 1 < raw.length && (raw[i + 1] === '"' || raw[i + 1] === '\\')) { out += raw[++i]; continue; }
      if (c === '"') { inQ = !inQ; continue; }
      out += c;
    }
    return out;
  }

  function lexSearch(s) {
    var toks = [], i = 0, n = s.length;
    while (i < n) {
      var c = s[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')' || c === ',') { toks.push({ t: c }); i++; continue; }
      var st = i;
      while (i < n) {
        c = s[i];
        if (c === '"') {
          i++;
          while (i < n && s[i] !== '"') { if (s[i] === '\\' && i + 1 < n) i++; i++; }
          if (i >= n) throw SplError('A quoted string is missing its closing quote.');
          i++;
          continue;
        }
        if (/[\s(),]/.test(c)) break;
        i++;
      }
      toks.push({ t: 'w', raw: s.slice(st, i) });
    }
    return toks;
  }

  var TERM_RE = /^([^\s=!<>"()]+?)(::|!=|>=|<=|=|>|<)([\s\S]*)$/;
  function termFromWord(raw, mods) {
    if (raw[0] !== '"') {
      var m = TERM_RE.exec(raw);
      if (m) {
        var f = m[1], op = m[2] === '::' ? '=' : m[2], v = unquote(m[3]);
        if ((f === 'earliest' || f === 'latest') && op === '=') { mods[f] = v; return { type: 'true' }; }
        if (/^(_index_earliest|_index_latest|timeformat|starttime|endtime)$/.test(f)) return { type: 'true' };
        return { type: 'cmp', field: f, op: op, value: v };
      }
    }
    return { type: 'kw', value: unquote(raw) };
  }

  function parseSearch(str) {
    var toks = lexSearch(str), pos = 0, mods = {};
    function isOp(tk, name) { return tk && tk.t === 'w' && tk.raw === name; }
    function parseAnd() {
      var items = [];
      while (pos < toks.length) {
        var tk = toks[pos];
        if (tk.t === ')') break;
        if (isOp(tk, 'AND')) { pos++; continue; }
        if (isOp(tk, 'OR')) throw SplError('OR must have a search term on each side.');
        items.push(parseOr());
      }
      if (!items.length) return { type: 'true' };
      return items.length === 1 ? items[0] : { type: 'and', items: items };
    }
    function parseOr() {
      var items = [parseNot()];
      while (isOp(toks[pos], 'OR')) {
        pos++;
        if (!toks[pos] || toks[pos].t === ')') throw SplError('OR must have a search term on each side.');
        items.push(parseNot());
      }
      return items.length === 1 ? items[0] : { type: 'or', items: items };
    }
    function parseNot() {
      if (isOp(toks[pos], 'NOT')) {
        pos++;
        if (!toks[pos] || toks[pos].t === ')') throw SplError('NOT must be followed by a search term.');
        return { type: 'not', item: parseNot() };
      }
      return parsePrimary();
    }
    function parsePrimary() {
      var tk = toks[pos++];
      if (tk.t === '(') {
        var e = parseAnd();
        if (!toks[pos] || toks[pos].t !== ')') throw SplError('A parenthesis is not closed in the search.');
        pos++;
        return e;
      }
      if (tk.t === ',') return { type: 'true' };
      if (isOp(toks[pos], 'IN') && toks[pos + 1] && toks[pos + 1].t === '(') {
        pos += 2;
        var vals = [];
        while (pos < toks.length && toks[pos].t !== ')') {
          if (toks[pos].t === 'w') vals.push(unquote(toks[pos].raw));
          pos++;
        }
        if (pos >= toks.length) throw SplError('The IN list is missing its closing parenthesis.');
        pos++;
        if (!vals.length) throw SplError('The IN list is empty.');
        return { type: 'in', field: unquote(tk.raw), values: vals };
      }
      return termFromWord(tk.raw, mods);
    }
    var ast = parseAnd();
    if (pos < toks.length) throw SplError('There is a closing parenthesis without a matching opening one.');
    return { ast: ast, earliest: mods.earliest, latest: mods.latest, text: str };
  }

  function valueTest(value) {
    if (value === '*') return function () { return true; };
    if (value.indexOf('*') >= 0) { var re = wildRe(value, true); return function (s) { return re.test(str(s)); }; }
    if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(value)) return function (s) { return cidrMatch(value, str(s)); };
    var lv = value.toLowerCase(), nv = isNumStr(value) ? Number(value) : null;
    return function (s) {
      if (typeof s === 'number') return nv !== null ? s === nv : fmtNum(s).toLowerCase() === lv;
      var ls = String(s).toLowerCase();
      if (ls === lv) return true;
      return nv !== null && isNumStr(ls) && Number(ls) === nv;
    };
  }
  function anyOf(v, test) {
    if (Array.isArray(v)) { for (var i = 0; i < v.length; i++) if (v[i] !== null && v[i] !== undefined && test(v[i])) return true; return false; }
    return test(v);
  }
  function compileMatch(n) {
    switch (n.type) {
      case 'true': return function () { return true; };
      case 'and': {
        var fs = n.items.map(compileMatch);
        return function (r) { for (var i = 0; i < fs.length; i++) if (!fs[i](r)) return false; return true; };
      }
      case 'or': {
        var f0 = n.items[0].field;
        if (n.items.length > 8 && n.items.every(function (x) { return x.type === 'cmp' && x.op === '=' && x.field === f0 && x.value.indexOf('*') < 0 && x.value.indexOf('/') < 0; })) {
          var sset = new Set(), nset = new Set();
          n.items.forEach(function (x) { sset.add(x.value.toLowerCase()); if (isNumStr(x.value)) nset.add(Number(x.value)); });
          var inSet = function (s) { if (typeof s === 'number') return nset.has(s) || sset.has(fmtNum(s).toLowerCase()); var ls = String(s).toLowerCase(); return sset.has(ls) || (nset.size > 0 && isNumStr(ls) && nset.has(Number(ls))); };
          return function (r) { var v = r[f0]; return v !== undefined && v !== null && anyOf(v, inSet); };
        }
        var os = n.items.map(compileMatch);
        return function (r) { for (var i = 0; i < os.length; i++) if (os[i](r)) return true; return false; };
      }
      case 'not': { var f = compileMatch(n.item); return function (r) { return !f(r); }; }
      case 'kw': {
        if (n.value === '*' || n.value === '') return function () { return true; };
        var re = termRe(n.value);
        return function (r) { var raw = r._raw; if (raw === undefined || raw === null) raw = rowText(r); return re.test(raw); };
      }
      case 'in': {
        var tests = n.values.map(valueTest), fld = n.field;
        return function (r) {
          var v = r[fld];
          if (v === undefined || v === null) return false;
          for (var i = 0; i < tests.length; i++) if (anyOf(v, tests[i])) return true;
          return false;
        };
      }
      case 'cmp': {
        var field = n.field, op = n.op, value = n.value;
        if (op === '=' || op === '!=') {
          var t = valueTest(value);
          if (op === '=') return function (r) { var v = r[field]; return v !== undefined && v !== null && anyOf(v, t); };
          return function (r) { var v = r[field]; return v !== undefined && v !== null && !anyOf(v, t); };
        }
        var nv = num(value), lv = value.toLowerCase();
        var cmp = function (x) {
          var nx = num(x), c;
          if (nv !== null && nx !== null) c = nx - nv;
          else { var sx = str(x).toLowerCase(); c = sx < lv ? -1 : sx > lv ? 1 : 0; }
          return op === '>' ? c > 0 : op === '<' ? c < 0 : op === '>=' ? c >= 0 : c <= 0;
        };
        return function (r) { var v = r[field]; return v !== undefined && v !== null && anyOf(v, cmp); };
      }
    }
    throw SplError('Cannot read the search.');
  }

  var META_FIELDS = { index: 1, sourcetype: 1, source: 1, host: 1 };
  function metaEval(n, m) {
    switch (n.type) {
      case 'true': return true;
      case 'kw': return null;
      case 'and': {
        var r = true;
        for (var i = 0; i < n.items.length; i++) { var v = metaEval(n.items[i], m); if (v === false) return false; if (v === null) r = null; }
        return r;
      }
      case 'or': {
        var o = false;
        for (var j = 0; j < n.items.length; j++) { var w = metaEval(n.items[j], m); if (w === true) return true; if (w === null) o = null; }
        return o;
      }
      case 'not': { var x = metaEval(n.item, m); return x === null ? null : !x; }
      case 'cmp': case 'in': {
        if (!META_FIELDS[n.field]) return null;
        var f = compileMatch(n);
        if (n.field === 'host') {
          var hosts = m.hosts || [];
          if (!hosts.length) return null;
          var hits = hosts.filter(function (h) { return f({ host: h }); }).length;
          if (hits === hosts.length && !m.hostsTruncated) return true;
          if (!hits && !m.hostsTruncated) return false;
          return null;
        }
        var o2 = {}; o2[n.field] = m[n.field];
        return f(o2);
      }
    }
    return null;
  }
  function astFields(n, out) {
    out = out || [];
    if (n.field) out.push(n.field);
    if (n.items) n.items.forEach(function (x) { astFields(x, out); });
    if (n.item) astFields(n.item, out);
    if (n.type === 'kw' && n.value !== '*') out.push('_raw');
    return out;
  }

  function lexEval(s) {
    var toks = [], i = 0, n = s.length, m;
    var ID = /[A-Za-z_@][\w@]*(?:\{\})?(?:\.[A-Za-z_@][\w@]*(?:\{\})?)*/y;
    var NUMR = /(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?/y;
    while (i < n) {
      var c = s[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '"') {
        var v = '';
        i++;
        while (i < n && s[i] !== '"') {
          if (s[i] === '\\' && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === '\\')) { v += s[i + 1]; i += 2; }
          else v += s[i++];
        }
        if (i >= n) throw SplError('A quoted string in the expression is missing its closing quote.');
        i++;
        toks.push({ t: 'str', v: v });
        continue;
      }
      if (c === "'") {
        var j = s.indexOf("'", i + 1);
        if (j < 0) throw SplError('A single-quoted field name is missing its closing quote.');
        toks.push({ t: 'id', v: s.slice(i + 1, j), q: true });
        i = j + 1;
        continue;
      }
      if (/\d/.test(c) || (c === '.' && /\d/.test(s[i + 1] || ''))) {
        NUMR.lastIndex = i;
        m = NUMR.exec(s);
        toks.push({ t: 'num', v: Number(m[0]) });
        i += m[0].length;
        continue;
      }
      ID.lastIndex = i;
      if ((m = ID.exec(s))) { toks.push({ t: 'id', v: m[0] }); i += m[0].length; continue; }
      var two = s.substr(i, 2);
      if (two === '==' || two === '!=' || two === '<=' || two === '>=' || two === '<>') { toks.push({ t: 'op', v: two === '<>' ? '!=' : two }); i += 2; continue; }
      if ('=<>+-*/%.'.indexOf(c) >= 0) { toks.push({ t: 'op', v: c }); i++; continue; }
      if (c === '(' || c === ')' || c === ',') { toks.push({ t: c }); i++; continue; }
      throw SplError('Unexpected character "' + c + '" in the expression "' + s + '".');
    }
    return toks;
  }

  function fieldRef(name) {
    if (EVAL_FIELDS) EVAL_FIELDS.push(name);
    return function (r) {
      var v = r[name];
      if (v === undefined) return null;
      if (typeof v === 'string' && isNumStr(v)) return Number(v);
      return v;
    };
  }
  function cmpVals(a, b) {
    if (a === null || a === undefined || b === null || b === undefined) return null;
    if (Array.isArray(a)) a = a[0];
    if (Array.isArray(b)) b = b[0];
    if (typeof a === 'boolean' || typeof b === 'boolean') { a = str(a); b = str(b); }
    var na = num(a), nb = num(b);
    if (na !== null && nb !== null) return na < nb ? -1 : na > nb ? 1 : 0;
    a = str(a); b = str(b);
    return a < b ? -1 : a > b ? 1 : 0;
  }
  function eqAny(a, b) {
    if (Array.isArray(a)) { for (var i = 0; i < a.length; i++) if (cmpVals(a[i], b) === 0) return true; return false; }
    return cmpVals(a, b) === 0;
  }
  function likeRe(p) {
    var src = '';
    for (var i = 0; i < p.length; i++) {
      var c = p[i];
      src += c === '%' ? '[\\s\\S]*' : c === '_' ? '[\\s\\S]' : escRe(c);
    }
    return new RegExp('^' + src + '$');
  }
  var reCache = new Map();
  function toRegex(src, flags) {
    var key = (flags || '') + '\u0001' + src;
    if (reCache.has(key)) return reCache.get(key);
    var f = flags || '';
    var s = String(src).replace(/\(\?P<([A-Za-z_]\w*)>/g, '(?<$1>');
    var m = /^\(\?([imsx]+)\)/.exec(s);
    if (m) { s = s.slice(m[0].length); if (m[1].indexOf('i') >= 0 && f.indexOf('i') < 0) f += 'i'; if (m[1].indexOf('s') >= 0 && f.indexOf('s') < 0) f += 's'; if (m[1].indexOf('m') >= 0 && f.indexOf('m') < 0) f += 'm'; }
    s = s.replace(/\\A/g, '^').replace(/\\[zZ]/g, '$');
    var re;
    try { re = new RegExp(s, f); } catch (e) { throw SplError('Invalid regular expression "' + src + '": ' + e.message.replace(/^Invalid regular expression: /, '')); }
    if (reCache.size > 500) reCache.clear();
    reCache.set(key, re);
    return re;
  }
  function ipToInt(ip) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip).trim());
    if (!m) return null;
    for (var i = 1; i <= 4; i++) if (+m[i] > 255) return null;
    return ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + (+m[4]);
  }
  function cidrMatch(cidr, ip) {
    var parts = String(cidr).split('/'), base = ipToInt(parts[0]), bits = parts.length > 1 ? Number(parts[1]) : 32, v = ipToInt(ip);
    if (base === null || v === null || !(bits >= 0 && bits <= 32)) return false;
    if (bits === 0) return true;
    var mask = bits === 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
    return ((base & mask) >>> 0) === ((v & mask) >>> 0);
  }
  function urldecode(s) {
    s = s.replace(/\+/g, ' ');
    try { return decodeURIComponent(s); } catch (e) {
      return s.replace(/%([0-9a-fA-F]{2})/g, function (m0, h) { return String.fromCharCode(parseInt(h, 16)); });
    }
  }
  function toMv(v) { return v === null || v === undefined ? [] : Array.isArray(v) ? v : [v]; }
  function fromMv(a) { return !a.length ? null : a.length === 1 ? a[0] : a; }
  function mapMv(v, fn) { if (v === null || v === undefined) return null; if (Array.isArray(v)) return v.map(function (x) { return fn(str(x)); }); return fn(str(v)); }
  function sedReplace(s, expr) {
    var m = /^s(.)([\s\S]*)$/.exec(expr);
    if (!m) {
      var y = /^y(.)([\s\S]*)$/.exec(expr);
      if (y) {
        var yp = y[2].split(y[1]);
        if (yp.length < 2 || yp[0].length !== yp[1].length) throw SplError('Invalid sed expression "' + expr + '".');
        return s.replace(/[\s\S]/g, function (ch) { var k = yp[0].indexOf(ch); return k >= 0 ? yp[1][k] : ch; });
      }
      throw SplError('mode=sed needs an expression such as "s/pattern/replacement/g".');
    }
    var d = m[1], parts = [], cur = '', rest = m[2];
    for (var i = 0; i < rest.length; i++) {
      if (rest[i] === '\\' && rest[i + 1] === d) { cur += d; i++; continue; }
      if (rest[i] === d) { parts.push(cur); cur = ''; continue; }
      cur += rest[i];
    }
    parts.push(cur);
    if (parts.length < 3) throw SplError('Invalid sed expression "' + expr + '".');
    var flags = parts[2], g = flags.indexOf('g') >= 0, nth = /\d+/.exec(flags);
    var re = toRegex(parts[0], (g || nth ? 'g' : '') + (flags.indexOf('i') >= 0 ? 'i' : ''));
    var rep = parts[1].replace(/\$/g, '$$$$').replace(/\\(\d)/g, '$$$1');
    if (nth) { var count = 0, want = Number(nth[0]); re.lastIndex = 0; return s.replace(re, function () { count++; if (count === want) { var args = arguments; return rep.replace(/\$(\d)/g, function (m0, k) { return args[Number(k)] || ''; }).replace(/\$\$/g, '$'); } return arguments[0]; }); }
    return s.replace(re, rep);
  }
  function toStringFmt(v, f) {
    if (v === null || v === undefined) return null;
    if (f === undefined || f === null) return Array.isArray(v) ? v.map(str) : str(v);
    var n = num(v);
    if (n === null) return str(v);
    if (f === 'commas') {
      var r = Math.round(n * 100) / 100, parts = String(Math.abs(r)).split('.');
      parts[0] = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      return (r < 0 ? '-' : '') + parts.join('.');
    }
    if (f === 'hex') return '0x' + Math.floor(n).toString(16).toUpperCase();
    if (f === 'duration') {
      var t = Math.floor(Math.abs(n)), d = Math.floor(t / 86400), h = Math.floor(t % 86400 / 3600), mi = Math.floor(t % 3600 / 60), se = t % 60;
      return (n < 0 ? '-' : '') + (d ? d + '+' : '') + p2(h) + ':' + p2(mi) + ':' + p2(se);
    }
    return str(v);
  }

  function utf8(s) { var b = [], e = unescape(encodeURIComponent(s)); for (var i = 0; i < e.length; i++) b.push(e.charCodeAt(i)); return b; }
  function hex32(w, le) { var h = ''; for (var i = 0; i < 4; i++) { var sh = le ? i * 8 : 24 - i * 8; h += ((w >>> sh) & 255).toString(16).padStart(2, '0'); } return h; }
  function padMsg(b, le) {
    var n = b.length, bits = n * 8, m = b.slice();
    m.push(0x80);
    while (m.length % 64 !== 56) m.push(0);
    var lo = bits >>> 0, hi = Math.floor(bits / 4294967296);
    var L = [lo & 255, (lo >>> 8) & 255, (lo >>> 16) & 255, lo >>> 24, hi & 255, (hi >>> 8) & 255, (hi >>> 16) & 255, hi >>> 24];
    return m.concat(le ? L : L.reverse());
  }
  function rotl(x, n) { return (x << n) | (x >>> (32 - n)); }
  function md5(s) {
    var m = padMsg(utf8(s), true), K = [], S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    for (var i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    var h0 = 0x67452301, h1 = 0xefcdab89 | 0, h2 = 0x98badcfe | 0, h3 = 0x10325476;
    for (var o = 0; o < m.length; o += 64) {
      var W = [];
      for (var j = 0; j < 16; j++) W[j] = m[o + j * 4] | (m[o + j * 4 + 1] << 8) | (m[o + j * 4 + 2] << 16) | (m[o + j * 4 + 3] << 24);
      var a = h0, b = h1, c = h2, d = h3;
      for (var k = 0; k < 64; k++) {
        var f, g, r = k >> 4;
        if (r === 0) { f = (b & c) | (~b & d); g = k; } else if (r === 1) { f = (d & b) | (~d & c); g = (5 * k + 1) % 16; } else if (r === 2) { f = b ^ c ^ d; g = (3 * k + 5) % 16; } else { f = c ^ (b | ~d); g = (7 * k) % 16; }
        var t = d; d = c; c = b;
        b = (b + rotl((a + f + K[k] + W[g]) | 0, S[r * 4 + (k & 3)])) | 0;
        a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    }
    return hex32(h0, true) + hex32(h1, true) + hex32(h2, true) + hex32(h3, true);
  }
  function sha1(s) {
    var m = padMsg(utf8(s), false), H = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0];
    for (var o = 0; o < m.length; o += 64) {
      var W = [];
      for (var j = 0; j < 80; j++) W[j] = j < 16 ? (m[o + j * 4] << 24) | (m[o + j * 4 + 1] << 16) | (m[o + j * 4 + 2] << 8) | m[o + j * 4 + 3] : rotl(W[j - 3] ^ W[j - 8] ^ W[j - 14] ^ W[j - 16], 1);
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4];
      for (var k = 0; k < 80; k++) {
        var f = k < 20 ? (b & c) | (~b & d) : k < 40 ? b ^ c ^ d : k < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
        var K = k < 20 ? 0x5a827999 : k < 40 ? 0x6ed9eba1 : k < 60 ? 0x8f1bbcdc | 0 : 0xca62c1d6 | 0;
        var t = (rotl(a, 5) + f + e + K + W[k]) | 0;
        e = d; d = c; c = rotl(b, 30); b = a; a = t;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
    }
    return H.map(function (w) { return hex32(w); }).join('');
  }
  var K256 = [];
  (function () {
    var p = [], n = 2;
    while (p.length < 64) { if (p.every(function (q) { return n % q; })) p.push(n); n++; }
    p.forEach(function (q, i) { var c = Math.cbrt(q); K256[i] = Math.floor((c - Math.floor(c)) * 4294967296) | 0; });
  })();
  function sha256(s) {
    var m = padMsg(utf8(s), false), H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19].map(function (x) { return x | 0; });
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (var o = 0; o < m.length; o += 64) {
      var W = [];
      for (var j = 0; j < 64; j++) {
        if (j < 16) W[j] = (m[o + j * 4] << 24) | (m[o + j * 4 + 1] << 16) | (m[o + j * 4 + 2] << 8) | m[o + j * 4 + 3];
        else { var s0 = rotr(W[j - 15], 7) ^ rotr(W[j - 15], 18) ^ (W[j - 15] >>> 3), s1 = rotr(W[j - 2], 17) ^ rotr(W[j - 2], 19) ^ (W[j - 2] >>> 10); W[j] = (W[j - 16] + s0 + W[j - 7] + s1) | 0; }
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var k = 0; k < 64; k++) {
        var t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[k] + W[k]) | 0;
        var t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H = [H[0] + a, H[1] + b, H[2] + c, H[3] + d, H[4] + e, H[5] + f, H[6] + g, H[7] + h].map(function (x) { return x | 0; });
    }
    return H.map(function (w) { return hex32(w); }).join('');
  }
  function printfFmt(fmt, args) {
    var i = 0;
    return fmt.replace(/%([-+ 0#']*)(\d+)?(?:\.(\d+))?([sdiufeExXoc%])/g, function (m0, flags, width, prec, conv) {
      if (conv === '%') return '%';
      var v = args[i++], s;
      if (v === undefined || v === null) v = '';
      if (conv === 's') { s = str(v); if (prec !== undefined) s = s.slice(0, Number(prec)); }
      else if (conv === 'c') s = str(v).charAt(0);
      else {
        var n = num(v);
        if (n === null) n = 0;
        if (conv === 'd' || conv === 'i' || conv === 'u') { s = String(Math.trunc(n)); if (flags.indexOf("'") >= 0) s = s.replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
        else if (conv === 'f') { s = n.toFixed(prec === undefined ? 6 : Number(prec)); if (flags.indexOf("'") >= 0) { var pp = s.split('.'); s = pp[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (pp[1] !== undefined ? '.' + pp[1] : ''); } }
        else if (conv === 'e' || conv === 'E') { s = n.toExponential(prec === undefined ? 6 : Number(prec)).replace(/e([+-])(\d)$/, 'e$10$2'); if (conv === 'E') s = s.toUpperCase(); }
        else if (conv === 'x' || conv === 'X') { s = (Math.trunc(n) >>> 0).toString(16); if (conv === 'X') s = s.toUpperCase(); if (flags.indexOf('#') >= 0) s = (conv === 'X' ? '0X' : '0x') + s; }
        else if (conv === 'o') s = (Math.trunc(n) >>> 0).toString(8);
        if (flags.indexOf('+') >= 0 && n >= 0) s = '+' + s;
        else if (flags.indexOf(' ') >= 0 && n >= 0) s = ' ' + s;
      }
      var w = width ? Number(width) : 0;
      if (s.length < w) {
        if (flags.indexOf('-') >= 0) s = s + ' '.repeat(w - s.length);
        else if (flags.indexOf('0') >= 0 && conv !== 's') { var sign = /^[+\- ]/.test(s) ? s[0] : ''; s = sign + '0'.repeat(w - s.length) + s.slice(sign.length); }
        else s = ' '.repeat(w - s.length) + s;
      }
      return s;
    });
  }
  function jsonPath(text, path) {
    var obj;
    try { obj = typeof text === 'string' ? JSON.parse(text) : text; } catch (e) { return null; }
    var parts = String(path).match(/[^.{}]+|\{\d*\}/g) || [], cur = [obj];
    parts.forEach(function (p) {
      var next = [];
      cur.forEach(function (o) {
        if (o === null || o === undefined) return;
        if (p === '{}') { if (Array.isArray(o)) next = next.concat(o); }
        else if (/^\{\d+\}$/.test(p)) { if (Array.isArray(o)) { var k = Number(p.slice(1, -1)); if (o[k] !== undefined) next.push(o[k]); } }
        else if (Array.isArray(o)) o.forEach(function (x) { if (x && typeof x === 'object' && x[p] !== undefined) next.push(x[p]); });
        else if (typeof o === 'object' && o[p] !== undefined) next.push(o[p]);
      });
      cur = next;
    });
    var out = [];
    cur.forEach(function (v) { if (Array.isArray(v)) v.forEach(function (x) { out.push(typeof x === 'object' && x !== null ? JSON.stringify(x) : String(x)); }); else if (v !== null && v !== undefined) out.push(typeof v === 'object' ? JSON.stringify(v) : String(v)); });
    return fromMv(out);
  }

  var F = {}, EVAL_FIELDS = null;
  function def(name, min, max, fn) { F[name] = { min: min, max: max, fn: fn }; }
  function E(a, i, r, c) { return a[i] ? a[i](r, c) : null; }
  def('if', 3, 3, function (a, r, c) { return E(a, 0, r, c) === true ? E(a, 1, r, c) : E(a, 2, r, c); });
  def('case', 2, 100, function (a, r, c) {
    if (a.length % 2) throw SplError('case() needs pairs of condition and value.');
    for (var i = 0; i < a.length; i += 2) if (a[i](r, c) === true) return a[i + 1](r, c);
    return null;
  });
  def('coalesce', 1, 100, function (a, r, c) {
    for (var i = 0; i < a.length; i++) { var v = a[i](r, c); if (v !== null && v !== undefined && v !== '') return v; }
    return null;
  });
  def('nullif', 2, 2, function (a, r, c) { var x = E(a, 0, r, c); return cmpVals(x, E(a, 1, r, c)) === 0 ? null : x; });
  def('validate', 2, 100, function (a, r, c) {
    for (var i = 0; i < a.length; i += 2) if (a[i](r, c) !== true) return a[i + 1] ? a[i + 1](r, c) : null;
    return null;
  });
  def('lower', 1, 1, function (a, r, c) { return mapMv(E(a, 0, r, c), function (s) { return s.toLowerCase(); }); });
  def('upper', 1, 1, function (a, r, c) { return mapMv(E(a, 0, r, c), function (s) { return s.toUpperCase(); }); });
  def('len', 1, 1, function (a, r, c) { var s = sval(E(a, 0, r, c)); return s === null ? null : s.length; });
  def('substr', 2, 3, function (a, r, c) {
    var s = sval(E(a, 0, r, c)), st = num(E(a, 1, r, c)), ln = a[2] ? num(E(a, 2, r, c)) : null;
    if (s === null || st === null) return null;
    var i0 = st > 0 ? st - 1 : st < 0 ? Math.max(0, s.length + st) : 0;
    return ln === null ? s.substr(i0) : s.substr(i0, Math.max(0, ln));
  });
  def('replace', 3, 3, function (a, r, c) {
    var s = E(a, 0, r, c), re = sval(E(a, 1, r, c)), rep = sval(E(a, 2, r, c));
    if (s === null || re === null || rep === null) return null;
    var rx = toRegex(re, 'g'), rp = rep.replace(/\$/g, '$$$$').replace(/\\(\d)/g, '$$$1');
    return mapMv(s, function (x) { rx.lastIndex = 0; return x.replace(rx, rp); });
  });
  function trimFn(mode) {
    return function (a, r, c) {
      var s = sval(E(a, 0, r, c)), ch = a[1] ? sval(E(a, 1, r, c)) : ' \t\r\n';
      if (s === null) return null;
      var set = ch || '';
      var i = 0, j = s.length;
      if (mode !== 'r') while (i < j && set.indexOf(s[i]) >= 0) i++;
      if (mode !== 'l') while (j > i && set.indexOf(s[j - 1]) >= 0) j--;
      return s.slice(i, j);
    };
  }
  def('trim', 1, 2, trimFn('b'));
  def('ltrim', 1, 2, trimFn('l'));
  def('rtrim', 1, 2, trimFn('r'));
  def('round', 1, 2, function (a, r, c) {
    var x = num(E(a, 0, r, c)), d = a[1] ? num(E(a, 1, r, c)) || 0 : 0;
    if (x === null) return null;
    var p = Math.pow(10, d), v = Math.round(Math.abs(x) * p + 1e-9) / p;
    return x < 0 ? -v : v;
  });
  function math1(fn) { return function (a, r, c) { var x = num(E(a, 0, r, c)); return x === null ? null : fn(x); }; }
  def('floor', 1, 1, math1(Math.floor));
  def('ceil', 1, 1, math1(Math.ceil));
  def('ceiling', 1, 1, math1(Math.ceil));
  def('abs', 1, 1, math1(Math.abs));
  def('sqrt', 1, 1, math1(Math.sqrt));
  def('exp', 1, 1, math1(Math.exp));
  def('ln', 1, 1, math1(Math.log));
  def('log', 1, 2, function (a, r, c) { var x = num(E(a, 0, r, c)), b = a[1] ? num(E(a, 1, r, c)) : 10; return x === null || b === null ? null : Math.log(x) / Math.log(b); });
  def('pow', 2, 2, function (a, r, c) { var x = num(E(a, 0, r, c)), y = num(E(a, 1, r, c)); return x === null || y === null ? null : Math.pow(x, y); });
  def('pi', 0, 0, function () { return Math.PI; });
  def('random', 0, 0, function () { return Math.floor(Math.random() * 2147483647); });
  function minmax(isMax) {
    return function (a, r, c) {
      var best = null;
      a.forEach(function (f) { toMv(f(r, c)).forEach(function (v) { if (v === null) return; if (best === null || (isMax ? cmpVals(v, best) > 0 : cmpVals(v, best) < 0)) best = v; }); });
      return best;
    };
  }
  def('min', 1, 100, minmax(false));
  def('max', 1, 100, minmax(true));
  def('tonumber', 1, 2, function (a, r, c) {
    var v = E(a, 0, r, c);
    if (v === null) return null;
    if (typeof v === 'number') return v;
    var s = sval(v).trim(), b = a[1] ? num(E(a, 1, r, c)) : 10;
    if (b === 10) return isNumStr(s) ? Number(s) : null;
    var n = parseInt(s.replace(/^0x/i, ''), b);
    return isNaN(n) ? null : n;
  });
  def('tostring', 1, 2, function (a, r, c) { return toStringFmt(E(a, 0, r, c), a[1] ? sval(E(a, 1, r, c)) : null); });
  def('isnull', 1, 1, function (a, r, c) { var v = E(a, 0, r, c); return v === null || v === undefined; });
  def('isnotnull', 1, 1, function (a, r, c) { var v = E(a, 0, r, c); return v !== null && v !== undefined; });
  def('isnum', 1, 1, function (a, r, c) { return num(E(a, 0, r, c)) !== null; });
  def('isint', 1, 1, function (a, r, c) { var n = num(E(a, 0, r, c)); return n !== null && Number.isInteger(n); });
  def('isstr', 1, 1, function (a, r, c) { var v = E(a, 0, r, c); return typeof v === 'string' && !isNumStr(v); });
  def('isbool', 1, 1, function (a, r, c) { return typeof E(a, 0, r, c) === 'boolean'; });
  def('typeof', 1, 1, function (a, r, c) { var v = E(a, 0, r, c); return v === null || v === undefined ? 'Invalid' : typeof v === 'number' ? 'Number' : typeof v === 'boolean' ? 'Boolean' : Array.isArray(v) ? 'Multivalue' : 'String'; });
  def('null', 0, 0, function () { return null; });
  def('true', 0, 0, function () { return true; });
  def('false', 0, 0, function () { return false; });
  def('like', 2, 2, function (a, r, c) {
    var s = E(a, 0, r, c), p = sval(E(a, 1, r, c));
    if (s === null || p === null) return false;
    var re = likeRe(p);
    return toMv(s).some(function (x) { return re.test(str(x)); });
  });
  def('match', 2, 2, function (a, r, c) {
    var s = E(a, 0, r, c), p = sval(E(a, 1, r, c));
    if (s === null || p === null) return false;
    var re = toRegex(p);
    return toMv(s).some(function (x) { return re.test(str(x)); });
  });
  def('cidrmatch', 2, 2, function (a, r, c) {
    var cidr = sval(E(a, 0, r, c)), ip = E(a, 1, r, c);
    if (cidr === null || ip === null) return false;
    return toMv(ip).some(function (x) { return cidrMatch(cidr, str(x)); });
  });
  def('in', 2, 100, function (a, r, c) {
    var v = E(a, 0, r, c);
    if (v === null) return false;
    for (var i = 1; i < a.length; i++) if (eqAny(v, a[i](r, c))) return true;
    return false;
  });
  var smCache = new Map();
  def('searchmatch', 1, 1, function (a, r, c) {
    var q = sval(E(a, 0, r, c));
    if (q === null) return false;
    var f = smCache.get(q);
    if (!f) { f = compileMatch(parseSearch(q).ast); smCache.set(q, f); }
    return f(r);
  });
  def('strftime', 2, 2, function (a, r, c) { return strftime(E(a, 0, r, c), sval(E(a, 1, r, c))); });
  def('strptime', 2, 2, function (a, r, c) { return strptime(E(a, 0, r, c), sval(E(a, 1, r, c))); });
  def('now', 0, 0, function (a, r, c) { return c.now; });
  def('time', 0, 0, function (a, r, c) { return c.now; });
  def('relative_time', 2, 2, function (a, r, c) {
    var t = num(E(a, 0, r, c)), s = sval(E(a, 1, r, c));
    if (t === null || s === null) return null;
    return parseTimeModifier(s, t);
  });
  def('urldecode', 1, 1, function (a, r, c) { return mapMv(E(a, 0, r, c), urldecode); });
  def('split', 2, 2, function (a, r, c) {
    var s = sval(E(a, 0, r, c)), d = sval(E(a, 1, r, c));
    if (s === null || d === null) return null;
    return fromMv(d === '' ? s.split('') : s.split(d));
  });
  def('mvindex', 2, 3, function (a, r, c) {
    var mv = toMv(E(a, 0, r, c)), s = num(E(a, 1, r, c)), e = a[2] ? num(E(a, 2, r, c)) : null;
    if (s === null || !mv.length) return null;
    if (s < 0) s += mv.length;
    if (e === null) return s >= 0 && s < mv.length ? mv[s] : null;
    if (e < 0) e += mv.length;
    return fromMv(mv.slice(Math.max(0, s), e + 1));
  });
  def('mvcount', 1, 1, function (a, r, c) { var v = E(a, 0, r, c); return v === null ? null : toMv(v).length; });
  def('mvjoin', 2, 2, function (a, r, c) { var v = E(a, 0, r, c), d = sval(E(a, 1, r, c)); return v === null ? null : toMv(v).map(str).join(d === null ? '' : d); });
  def('mvappend', 1, 100, function (a, r, c) { var out = []; a.forEach(function (f) { out = out.concat(toMv(f(r, c))); }); return fromMv(out); });
  def('mvdedup', 1, 1, function (a, r, c) { var seen = new Set(), out = []; toMv(E(a, 0, r, c)).forEach(function (x) { var k = str(x); if (!seen.has(k)) { seen.add(k); out.push(x); } }); return fromMv(out); });
  def('mvsort', 1, 1, function (a, r, c) { return fromMv(toMv(E(a, 0, r, c)).map(str).sort()); });
  def('exact', 1, 1, function (a, r, c) { return E(a, 0, r, c); });
  def('md5', 1, 1, function (a, r, c) { var s = sval(E(a, 0, r, c)); return s === null ? null : md5(s); });
  def('sha1', 1, 1, function (a, r, c) { var s = sval(E(a, 0, r, c)); return s === null ? null : sha1(s); });
  def('sha256', 1, 1, function (a, r, c) { var s = sval(E(a, 0, r, c)); return s === null ? null : sha256(s); });
  def('printf', 1, 100, function (a, r, c) { var f = sval(E(a, 0, r, c)); if (f === null) return null; return printfFmt(f, a.slice(1).map(function (x) { return x(r, c); })); });
  function withVal(r, f, v) { var o = Object.create(r); o[f] = v; return o; }
  def('mvfilter', 1, 1, function (a, r, c) {
    var f = a.fields && a.fields[0];
    if (!f) throw SplError('mvfilter() needs an expression that uses a field, for example mvfilter(match(email, "@kestrel"))');
    var out = toMv(r[f]).filter(function (v) { return a[0](withVal(r, f, v), c) === true; });
    return fromMv(out);
  });
  def('mvmap', 2, 2, function (a, r, c) {
    var f = a.fields && a.fields[0];
    if (!f) return null;
    return fromMv(toMv(r[f]).map(function (v) { return a[1](withVal(r, f, v), c); }).filter(function (v) { return v !== null && v !== undefined; }));
  });
  def('mvfind', 2, 2, function (a, r, c) {
    var mv = toMv(E(a, 0, r, c)), re = toRegex(sval(E(a, 1, r, c)) || '');
    for (var i = 0; i < mv.length; i++) if (re.test(str(mv[i]))) return i;
    return null;
  });
  def('mvzip', 2, 3, function (a, r, c) {
    var x = toMv(E(a, 0, r, c)), y = toMv(E(a, 1, r, c)), d = a[2] ? sval(E(a, 2, r, c)) : ',', out = [];
    for (var i = 0; i < Math.min(x.length, y.length); i++) out.push(str(x[i]) + d + str(y[i]));
    return fromMv(out);
  });
  def('mvrange', 2, 3, function (a, r, c) {
    var s = num(E(a, 0, r, c)), e = num(E(a, 1, r, c)), st = a[2] ? num(E(a, 2, r, c)) : 1, out = [];
    if (s === null || e === null || !st) return null;
    for (var v = s; st > 0 ? v < e : v > e; v += st) { out.push(v); if (out.length > 10000) break; }
    return fromMv(out);
  });
  def('spath', 2, 2, function (a, r, c) { var s = sval(E(a, 0, r, c)), p = sval(E(a, 1, r, c)); return s === null || p === null ? null : jsonPath(s, p); });
  def('json_extract', 1, 2, function (a, r, c) { var s = sval(E(a, 0, r, c)), p = a[1] ? sval(E(a, 1, r, c)) : ''; if (s === null) return null; return p ? jsonPath(s, p) : s; });
  def('ipmask', 2, 2, function (a, r, c) {
    var m = ipToInt(sval(E(a, 0, r, c)) || ''), ip = ipToInt(sval(E(a, 1, r, c)) || '');
    if (m === null || ip === null) return null;
    var v = (m & ip) >>> 0;
    return [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
  });
  def('sigfig', 1, 1, function (a, r, c) { var x = num(E(a, 0, r, c)); return x === null ? null : Number(x.toPrecision(Math.max(1, String(Math.abs(x)).replace(/^0\.0*|\./g, '').length))); });

  function compileEval(src) {
    var toks = lexEval(src), pos = 0;
    if (!toks.length) throw SplError('An expression is missing.');
    function peek() { return toks[pos]; }
    function kw(t, w) { return t && t.t === 'id' && !t.q && t.v.toUpperCase() === w; }
    function isOp(t, v) { return t && t.t === 'op' && t.v === v; }
    function pOr() {
      var a = pXor();
      while (kw(peek(), 'OR')) { pos++; a = (function (x, y) { return function (r, c) { return x(r, c) === true || y(r, c) === true; }; })(a, pXor()); }
      return a;
    }
    function pXor() {
      var a = pAnd();
      while (kw(peek(), 'XOR')) { pos++; a = (function (x, y) { return function (r, c) { return (x(r, c) === true) !== (y(r, c) === true); }; })(a, pAnd()); }
      return a;
    }
    function pAnd() {
      var a = pNot();
      while (kw(peek(), 'AND')) { pos++; a = (function (x, y) { return function (r, c) { return x(r, c) === true && y(r, c) === true; }; })(a, pNot()); }
      return a;
    }
    function pNot() {
      if (kw(peek(), 'NOT')) {
        pos++;
        var a = pNot();
        return function (r, c) { return a(r, c) !== true; };
      }
      return pCmp();
    }
    function pCmp() {
      var a = pAdd(), t = peek();
      if (t && t.t === 'op' && (t.v === '=' || t.v === '==' || t.v === '!=' || t.v === '<' || t.v === '>' || t.v === '<=' || t.v === '>=')) {
        pos++;
        var b = pAdd(), op = t.v;
        return function (r, c) {
          var x = a(r, c), y = b(r, c);
          if (op === '=' || op === '==') return x !== null && y !== null && eqAny(x, y);
          if (op === '!=') return x !== null && y !== null && !eqAny(x, y);
          var k = cmpVals(x, y);
          if (k === null) return false;
          return op === '<' ? k < 0 : op === '>' ? k > 0 : op === '<=' ? k <= 0 : k >= 0;
        };
      }
      if (kw(t, 'LIKE')) {
        pos++;
        var p = pAdd();
        return function (r, c) { var s = a(r, c), pat = sval(p(r, c)); if (s === null || pat === null) return false; var re = likeRe(pat); return toMv(s).some(function (x) { return re.test(str(x)); }); };
      }
      if (kw(t, 'IN') && toks[pos + 1] && toks[pos + 1].t === '(') {
        pos += 2;
        var list = [];
        if (peek() && peek().t !== ')') {
          list.push(pOr());
          while (peek() && peek().t === ',') { pos++; list.push(pOr()); }
        }
        if (!peek() || peek().t !== ')') throw SplError('The IN list is missing its closing parenthesis.');
        pos++;
        return function (r, c) { var v = a(r, c); if (v === null) return false; for (var i = 0; i < list.length; i++) if (eqAny(v, list[i](r, c))) return true; return false; };
      }
      return a;
    }
    function pAdd() {
      var a = pMul();
      for (;;) {
        var t = peek();
        if (!(t && t.t === 'op' && (t.v === '+' || t.v === '-' || t.v === '.'))) return a;
        pos++;
        a = (function (x, y, op) {
          return function (r, c) {
            var u = x(r, c), v = y(r, c);
            if (u === null || v === null || u === undefined || v === undefined) return null;
            if (op === '.') return str(Array.isArray(u) ? u[0] : u) + str(Array.isArray(v) ? v[0] : v);
            var nu = num(u), nv = num(v);
            if (op === '+') {
              if (nu !== null && nv !== null) return nu + nv;
              if (typeof u === 'string' && typeof v === 'string') return u + v;
              return null;
            }
            return nu !== null && nv !== null ? nu - nv : null;
          };
        })(a, pMul(), t.v);
      }
    }
    function pMul() {
      var a = pUnary();
      for (;;) {
        var t = peek();
        if (!(t && t.t === 'op' && (t.v === '*' || t.v === '/' || t.v === '%'))) return a;
        pos++;
        a = (function (x, y, op) {
          return function (r, c) {
            var u = num(x(r, c)), v = num(y(r, c));
            if (u === null || v === null) return null;
            if (op === '*') return u * v;
            if (v === 0) return null;
            return op === '/' ? u / v : u % v;
          };
        })(a, pUnary(), t.v);
      }
    }
    function pUnary() {
      var t = peek();
      if (isOp(t, '-')) { pos++; var a = pUnary(); return function (r, c) { var v = num(a(r, c)); return v === null ? null : -v; }; }
      if (isOp(t, '+')) { pos++; return pUnary(); }
      return pPrimary();
    }
    function pPrimary() {
      var t = toks[pos++];
      if (!t) throw SplError('The expression "' + src + '" ends too early.');
      if (t.t === 'num') { var nv = t.v; return function () { return nv; }; }
      if (t.t === 'str') { var sv = t.v; return function () { return sv; }; }
      if (t.t === '(') {
        var e = pOr();
        if (!peek() || peek().t !== ')') throw SplError('A parenthesis is not closed in "' + src + '".');
        pos++;
        return e;
      }
      if (t.t === 'id') {
        if (!t.q && peek() && peek().t === '(') {
          var name = t.v.toLowerCase(), fdef = F[name];
          if (!fdef) throw SplError('The eval function "' + t.v + '()" is not supported in Kestrel Search.');
          pos++;
          var args = [], outerFields = EVAL_FIELDS;
          EVAL_FIELDS = [];
          try {
            if (peek() && peek().t !== ')') {
              args.push(pOr());
              while (peek() && peek().t === ',') { pos++; args.push(pOr()); }
            }
          } finally {
            args.fields = EVAL_FIELDS;
            EVAL_FIELDS = outerFields;
            if (outerFields) args.fields.forEach(function (f) { outerFields.push(f); });
          }
          if (!peek() || peek().t !== ')') throw SplError('The call to ' + t.v + '() is missing its closing parenthesis.');
          pos++;
          if (args.length < fdef.min || args.length > fdef.max) throw SplError(t.v + '() takes ' + (fdef.min === fdef.max ? fdef.min : fdef.min + ' to ' + fdef.max) + ' argument' + (fdef.max === 1 ? '' : 's') + '.');
          var fn = fdef.fn;
          return function (r, c) { return fn(args, r, c); };
        }
        return fieldRef(t.v);
      }
      throw SplError('Unexpected "' + (t.v || t.t) + '" in the expression "' + src + '".');
    }
    var out = pOr();
    if (pos < toks.length) throw SplError('Unexpected "' + (toks[pos].v !== undefined ? toks[pos].v : toks[pos].t) + '" in the expression "' + src + '".');
    return out;
  }

  function scanTop(s, cb) {
    var depth = 0, q = null;
    for (var i = 0; i < s.length; i++) {
      var c = s[i];
      if (q) { if (c === '\\' && q === '"') { i++; continue; } if (c === q) q = null; continue; }
      if (c === '"' || c === "'") { q = c; continue; }
      if (c === '(') { depth++; continue; }
      if (c === ')') { depth--; continue; }
      if (depth === 0) { var r = cb(i, c); if (r === false) return; }
    }
  }
  function splitTop(s, sep) {
    var out = [], last = 0;
    scanTop(s, function (i, c) { if (c === sep) { out.push(s.slice(last, i)); last = i + 1; } });
    out.push(s.slice(last));
    return out;
  }
  function findKeyword(s, word) {
    var re = new RegExp('^\\s' + word + '\\s', 'i'), at = -1;
    scanTop(' ' + s + ' ', function (i) { if (re.test((' ' + s + ' ').substr(i, word.length + 2))) { at = i; return false; } });
    return at;
  }
  function splitKeyword(s, word) {
    var at = findKeyword(s, word);
    if (at < 0) return [s, null];
    return [s.slice(0, at), s.slice(at + word.length)];
  }
  function stripOptions(s, names, out) {
    var re = new RegExp('^(' + names.join('|') + ')\\s*=\\s*("(?:[^"\\\\]|\\\\.)*"|[^\\s,]+)', 'i'), result = '', last = 0, cuts = [];
    scanTop(s, function (i) {
      if (i > 0 && !/[\s,]/.test(s[i - 1])) return;
      var m = re.exec(s.slice(i));
      if (m) cuts.push([i, i + m[0].length, m[1].toLowerCase(), unquote(m[2])]);
    });
    cuts.forEach(function (c) {
      if (c[0] < last) return;
      result += s.slice(last, c[0]);
      last = c[1];
      out[c[2]] = c[3];
    });
    result += s.slice(last);
    return result;
  }
  function fieldList(s) {
    if (!s) return [];
    var out = [];
    var re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s,]+)/g, m;
    while ((m = re.exec(s))) out.push(m[1] !== undefined ? unquote('"' + m[1] + '"') : m[2] !== undefined ? m[2] : m[3]);
    return out;
  }
  function bool(v, dflt) {
    if (v === undefined) return dflt;
    return /^(t|true|1|yes)$/i.test(String(v));
  }

  var AGG_ALIAS = { c: 'count', count: 'count', dc: 'dc', distinct_count: 'dc', estdc: 'dc', estdc_error: 'dc', sum: 'sum', avg: 'avg', mean: 'avg', min: 'min', max: 'max', range: 'range', values: 'values', list: 'list', first: 'first', last: 'last', earliest: 'earliest', latest: 'latest', earliest_time: 'earliest_time', latest_time: 'latest_time', stdev: 'stdev', stdevp: 'stdevp', var: 'var', varp: 'varp', median: 'median', mode: 'mode', sumsq: 'sumsq' };
  function parseAggs(s, cmdName) {
    var out = [], i = 0, n = s.length;
    function skip() { while (i < n && /[\s,]/.test(s[i])) i++; }
    skip();
    while (i < n) {
      var m = /^[A-Za-z_]\w*/.exec(s.slice(i));
      if (!m) throw SplError('Cannot read "' + s.slice(i).trim() + '" in the ' + cmdName + ' command. Use functions such as count, dc(field) or avg(field).');
      var raw = m[0], lname = raw.toLowerCase(), fn = AGG_ALIAS[lname], pct = null;
      var pm = /^(?:p|perc|exactperc|upperperc)(\d+(?:\.\d+)?)$/.exec(lname);
      if (!fn && pm) { fn = 'perc'; pct = Number(pm[1]); }
      if (!fn) throw SplError('Unknown function "' + raw + '" in the ' + cmdName + ' command.');
      i += raw.length;
      while (i < n && s[i] === ' ') i++;
      var arg = null;
      if (s[i] === '(') {
        var depth = 0, j = i, q = false;
        for (; j < n; j++) {
          var c = s[j];
          if (q) { if (c === '\\') { j++; continue; } if (c === '"') q = false; continue; }
          if (c === '"') { q = true; continue; }
          if (c === '(') depth++;
          else if (c === ')') { depth--; if (!depth) break; }
        }
        if (j >= n) throw SplError('A parenthesis is not closed in the ' + cmdName + ' command.');
        arg = s.slice(i + 1, j).trim();
        i = j + 1;
      }
      var save = i;
      while (i < n && /\s/.test(s[i])) i++;
      var as = null, am = /^as\s+("(?:[^"\\]|\\.)*"|'[^']*'|[^\s,]+)/i.exec(s.slice(i));
      if (am) { as = am[1][0] === "'" ? am[1].slice(1, -1) : unquote(am[1]); i += am[0].length; } else i = save;
      var spec = { fn: fn, pct: pct, field: null, evalFn: null, name: as || (arg === null ? raw : raw + '(' + arg + ')') };
      if (arg !== null && arg !== '') {
        var em = /^eval\s*\(([\s\S]*)\)$/i.exec(arg);
        if (em) spec.evalFn = compileEval(em[1]);
        else spec.field = arg.replace(/^"|"$/g, '').replace(/^'|'$/g, '');
      } else if (fn !== 'count') throw SplError(raw + '() needs a field, for example ' + raw + '(bytes).');
      out.push(spec);
      skip();
    }
    if (!out.length) throw SplError('The ' + cmdName + ' command needs at least one function, such as count.');
    return out;
  }

  function makeAgg(fn, pct) {
    var n = 0, nn = 0, mean = 0, m2 = 0, sum = 0, sumsq = 0, nmin = null, nmax = null, smin = null, smax = null;
    var set = null, list = null, nums = null, freq = null, first = null, hasFirst = false, last = null, et = Infinity, ev = null, lt = -Infinity, lv = null;
    if (fn === 'dc' || fn === 'values') set = new Set();
    if (fn === 'list') list = [];
    if (fn === 'median' || fn === 'perc') nums = [];
    if (fn === 'mode') freq = new Map();
    return {
      add: function (v, t) {
        n++;
        if (set) { set.add(typeof v === 'string' ? v : str(v)); return; }
        if (list) { if (list.length < 100) list.push(v); return; }
        if (freq) { var k = str(v); freq.set(k, (freq.get(k) || 0) + 1); return; }
        if (fn === 'count') return;
        if (fn === 'first') { if (!hasFirst) { first = v; hasFirst = true; } return; }
        if (fn === 'last') { last = v; return; }
        if (fn === 'earliest' || fn === 'earliest_time') { if (t < et) { et = t; ev = v; } return; }
        if (fn === 'latest' || fn === 'latest_time') { if (t >= lt) { lt = t; lv = v; } return; }
        var x = num(v);
        if (x === null) {
          if (fn === 'min' || fn === 'max') { var sv = str(v); if (smin === null || sv < smin) smin = sv; if (smax === null || sv > smax) smax = sv; }
          return;
        }
        nn++; sum += x; sumsq += x * x;
        var d = x - mean; mean += d / nn; m2 += d * (x - mean);
        if (nmin === null || x < nmin) nmin = x;
        if (nmax === null || x > nmax) nmax = x;
        if (nums) nums.push(x);
      },
      result: function () {
        switch (fn) {
          case 'count': return n;
          case 'dc': return set.size;
          case 'values': return Array.from(set).sort();
          case 'list': return list.slice();
          case 'sum': return nn ? sum : null;
          case 'sumsq': return nn ? sumsq : null;
          case 'avg': return nn ? sum / nn : null;
          case 'min': return nmin !== null ? nmin : smin;
          case 'max': return nmax !== null ? nmax : smax;
          case 'range': return nn ? nmax - nmin : null;
          case 'stdev': return nn > 1 ? Math.sqrt(m2 / (nn - 1)) : null;
          case 'stdevp': return nn ? Math.sqrt(m2 / nn) : null;
          case 'var': return nn > 1 ? m2 / (nn - 1) : null;
          case 'varp': return nn ? m2 / nn : null;
          case 'first': return hasFirst ? first : null;
          case 'last': return n ? last : null;
          case 'earliest': return et < Infinity ? ev : null;
          case 'latest': return lt > -Infinity ? lv : null;
          case 'earliest_time': return et < Infinity ? et : null;
          case 'latest_time': return lt > -Infinity ? lt : null;
          case 'median': case 'perc': {
            if (!nums.length) return null;
            var a = nums.slice().sort(function (x, y) { return x - y; }), p = fn === 'median' ? 50 : pct;
            var idx = Math.min(a.length - 1, Math.max(0, Math.round(p / 100 * (a.length - 1))));
            return a[idx];
          }
          case 'mode': {
            var best = null, bc = 0;
            freq.forEach(function (cnt, k) { if (cnt > bc) { bc = cnt; best = k; } });
            return best;
          }
        }
        return null;
      }
    };
  }
  function feed(spec, agg, row, ctx) {
    var v;
    if (spec.evalFn) {
      v = spec.evalFn(row, ctx);
      if (spec.fn === 'count') { if (v !== null && v !== undefined && v !== false) agg.add(1, row._time); return; }
    } else if (spec.field) v = row[spec.field];
    else { agg.add(1, row._time); return; }
    if (v === undefined || v === null) return;
    if (Array.isArray(v)) { for (var i = 0; i < v.length; i++) agg.add(v[i], row._time); }
    else agg.add(v, row._time);
  }
  function byCombos(row, by) {
    if (by.length === 1) {
      var v = row[by[0]];
      if (v === undefined || v === null) return null;
      if (Array.isArray(v)) return v.length ? v.map(function (x) { return [x]; }) : null;
      return [[v]];
    }
    var combos = [[]];
    for (var i = 0; i < by.length; i++) {
      var w = row[by[i]];
      if (w === undefined || w === null) return null;
      var vals = Array.isArray(w) ? w : [w];
      if (!vals.length) return null;
      var next = [];
      combos.forEach(function (c) { vals.forEach(function (x) { next.push(c.concat([x])); }); });
      combos = next;
    }
    return combos;
  }
  function keyOf(vals) {
    if (vals.length === 1) return typeof vals[0] === 'string' ? vals[0] : str(vals[0]);
    return vals.map(str).join('\u0001');
  }
  function groupAggregate(rows, by, aggs, ctx) {
    var groups = new Map(), order = [];
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i], combos = by.length ? byCombos(row, by) : [[]];
      if (!combos) continue;
      for (var k = 0; k < combos.length; k++) {
        var key = keyOf(combos[k]), g = groups.get(key);
        if (!g) { g = { vals: combos[k], aggs: aggs.map(function (s) { return makeAgg(s.fn, s.pct); }) }; groups.set(key, g); order.push(g); }
        for (var a = 0; a < aggs.length; a++) feed(aggs[a], g.aggs[a], row, ctx);
      }
    }
    return { groups: groups, order: order };
  }
  function cmpAuto(a, b) {
    var an = a === null || a === undefined || a === '', bn = b === null || b === undefined || b === '';
    if (an || bn) return an && bn ? 0 : an ? 1 : -1;
    if (Array.isArray(a)) a = a[0];
    if (Array.isArray(b)) b = b[0];
    var na = num(a), nb = num(b);
    if (na !== null && nb !== null) return na - nb;
    if (na !== null) return -1;
    if (nb !== null) return 1;
    a = str(a); b = str(b);
    return a < b ? -1 : a > b ? 1 : 0;
  }
  function own(rows, ctx) {
    if (!ctx.shared) return rows;
    ctx.shared = false;
    return rows.map(function (r) { var o = {}; for (var k in r) o[k] = r[k]; return o; });
  }
  function setVal(row, k, v) {
    if (v === null || v === undefined) delete row[k];
    else row[k] = v;
  }
  function allKeys(rows, ctx) {
    var seen = new Set(), out = [];
    (ctx.columns || []).forEach(function (k) { if (!seen.has(k)) { seen.add(k); out.push(k); } });
    for (var i = 0; i < rows.length; i++) for (var k in rows[i]) if (!seen.has(k)) { seen.add(k); out.push(k); }
    return out;
  }
  function expandFields(list, keys) {
    var out = [], seen = new Set();
    list.forEach(function (f) {
      if (f.indexOf('*') >= 0) {
        var re = wildRe(f, true, '');
        keys.forEach(function (k) { if (re.test(k) && !seen.has(k)) { seen.add(k); out.push(k); } });
      } else if (!seen.has(f)) { seen.add(f); out.push(f); }
    });
    return out;
  }

  var CMDS = {}, GENERATING = { inputlookup: 1, tstats: 1, makeresults: 1, metadata: 1, eventcount: 1 };
  function cmd(names, fn) { names.split(' ').forEach(function (n) { CMDS[n] = fn; }); }
  var UNSUPPORTED = 'map collect outputlookup outputcsv sendemail delete localize predict anomalydetection anomalies cluster kmeans datamodel from rest geostats foreach multisearch union erex extract kvform xmlkv loadjob savedsearch sistats sitimechart sichart sitop sirare summaryindex tscollect mstats metasearch typeahead dbinspect set selfjoin reltime xpath abstract highlight sendalert script run scrub outlier associate correlate contingency diff concurrency trendline x11 setfields tags typer walklex redistribute inputcsv iconify gauge geom findtypes makecontinuous relevancy searchtxn overlap pivot gentimes lookup_table require bucketdir arules audit analyzefields history makejson tojson fromjson'.split(' ');
  var UNSUP = {};
  UNSUPPORTED.forEach(function (n) { UNSUP[n] = 1; });

  cmd('search', function (args) {
    var p = parseSearch(args), m = compileMatch(p.ast);
    return {
      run: function (rows, ctx) {
        var e = p.earliest !== undefined ? parseTimeModifier(p.earliest, ctx.now) : null, l = p.latest !== undefined ? parseTimeModifier(p.latest, ctx.now) : null;
        return rows.filter(function (r) {
          if (e !== null && !(r._time >= e)) return false;
          if (l !== null && !(r._time < l)) return false;
          return m(r);
        });
      }
    };
  });
  cmd('where', function (args) {
    if (!args.trim()) throw SplError('where needs an expression, for example | where count>=10');
    var f = compileEval(args);
    return { run: function (rows, ctx) { return rows.filter(function (r) { return f(r, ctx) === true; }); } };
  });
  cmd('eval', function (args) {
    var parts = splitTop(args, ',').map(function (s) { return s.trim(); }).filter(Boolean);
    if (!parts.length) throw SplError('eval needs an assignment, for example | eval mb=bytes/1024/1024');
    var assigns = parts.map(function (p) {
      var at = -1;
      scanTop(p, function (i, c) {
        if (c === '=' && p[i + 1] !== '=' && !/[!<>=]/.test(p[i - 1] || '')) { at = i; return false; }
      });
      if (at < 1) throw SplError('Each eval assignment needs the form field=expression. Cannot read "' + p + '".');
      var name = p.slice(0, at).trim(), quoted = false;
      if (/^'.*'$/.test(name) || /^".*"$/.test(name)) { name = name.slice(1, -1); quoted = true; }
      if (!name || (!quoted && !/^[^\s=]+$/.test(name))) throw SplError('Invalid field name "' + name + '" in eval.');
      return { name: name, fn: compileEval(p.slice(at + 1)) };
    });
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        for (var i = 0; i < rows.length; i++) {
          for (var k = 0; k < assigns.length; k++) {
            var v = assigns[k].fn(rows[i], ctx);
            if (typeof v === 'boolean') throw SplError('Error in eval: fields cannot be assigned a true/false result ("' + assigns[k].name + '"). Wrap the test in if(), for example if(bytes>1000, "big", "small").');
            setVal(rows[i], assigns[k].name, v);
          }
        }
        return rows;
      }
    };
  });

  function statsParse(args, name, extraOpts) {
    var opts = {};
    var s = stripOptions(args, ['allnum', 'delim', 'partitions', 'dedup_splitvals'].concat(extraOpts || []), opts);
    var parts = splitKeyword(s, 'by');
    if (parts[1] !== null && /(^|\s)span\s*=/i.test(parts[1])) throw SplError('The ' + name + ' command does not take span=. Bin the time first: | bin _time span=1h | ' + name + ' count BY _time, or use | timechart span=1h count.');
    if (parts[1] !== null && !fieldList(parts[1]).length) throw SplError('The BY clause of ' + name + ' needs at least one field.');
    return { aggs: parseAggs(parts[0], name), by: fieldList(parts[1]), opts: opts };
  }
  function statsRows(rows, p, ctx) {
    var res = groupAggregate(rows, p.by, p.aggs, ctx), out = [];
    if (!p.by.length && !res.order.length) res.order.push({ vals: [], aggs: p.aggs.map(function (s) { return makeAgg(s.fn, s.pct); }) });
    res.order.forEach(function (g) {
      var o = {};
      p.by.forEach(function (b, i) { o[b] = g.vals[i]; });
      p.aggs.forEach(function (s, i) { setVal(o, s.name, g.aggs[i].result()); });
      out.push(o);
    });
    if (p.by.length) out.sort(function (a, b) { for (var i = 0; i < p.by.length; i++) { var c = cmpAuto(a[p.by[i]], b[p.by[i]]); if (c) return c; } return 0; });
    return out;
  }
  cmd('stats', function (args) {
    var p = statsParse(args, 'stats');
    return {
      run: function (rows, ctx) {
        var out = statsRows(rows, p, ctx);
        ctx.mode = 'table';
        ctx.columns = p.by.concat(p.aggs.map(function (s) { return s.name; }));
        ctx.chart = null;
        ctx.shared = false;
        return out;
      }
    };
  });
  cmd('eventstats', function (args) {
    var p = statsParse(args, 'eventstats');
    return {
      run: function (rows, ctx) {
        var res = groupAggregate(rows, p.by, p.aggs, ctx), results = new Map();
        res.groups.forEach(function (g, k) { results.set(k, p.aggs.map(function (s, i) { return g.aggs[i].result(); })); });
        if (!p.by.length && !results.size) results.set('', p.aggs.map(function (s) { return makeAgg(s.fn, s.pct).result(); }));
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var combos = p.by.length ? byCombos(r, p.by) : [[]];
          if (!combos) return;
          var vals = results.get(keyOf(combos[0]));
          if (vals) p.aggs.forEach(function (s, i) { setVal(r, s.name, vals[i]); });
        });
        return rows;
      }
    };
  });
  cmd('streamstats', function (args) {
    var p = statsParse(args, 'streamstats', ['current', 'window', 'global', 'reset_on_change', 'time_window']);
    var current = bool(p.opts.current, true), win = p.opts.window ? Number(p.opts.window) : 0;
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        var state = new Map();
        rows.forEach(function (r) {
          var combos = p.by.length ? byCombos(r, p.by) : [[]];
          if (!combos) return;
          var key = keyOf(combos[0]), st = state.get(key);
          if (!st) { st = { aggs: p.aggs.map(function (s) { return makeAgg(s.fn, s.pct); }), buf: [] }; state.set(key, st); }
          var vals;
          if (win > 0) {
            var buf = current ? st.buf.concat([r]).slice(-win) : st.buf.slice(-win);
            vals = p.aggs.map(function (s) { var a = makeAgg(s.fn, s.pct); buf.forEach(function (x) { feed(s, a, x, ctx); }); return a.result(); });
            st.buf.push(r);
            if (st.buf.length > win) st.buf.shift();
          } else {
            if (current) p.aggs.forEach(function (s, i) { feed(s, st.aggs[i], r, ctx); });
            vals = st.aggs.map(function (a) { return a.result(); });
            if (!current) p.aggs.forEach(function (s, i) { feed(s, st.aggs[i], r, ctx); });
          }
          p.aggs.forEach(function (s, i) { setVal(r, s.name, vals[i]); });
        });
        return rows;
      }
    };
  });

  cmd('table', function (args) {
    var list = fieldList(args);
    if (!list.length) throw SplError('table needs at least one field name.');
    return {
      run: function (rows, ctx) {
        var cols = expandFields(list, allKeys(rows, ctx));
        ctx.mode = 'table';
        ctx.columns = cols;
        ctx.shared = false;
        return rows.map(function (r) { var o = {}; cols.forEach(function (c) { if (r[c] !== undefined && r[c] !== null) o[c] = r[c]; }); return o; });
      }
    };
  });
  cmd('fields', function (args) {
    var s = args.trim(), remove = false;
    if (/^-/.test(s)) { remove = true; s = s.replace(/^-\s*/, ''); }
    else if (/^\+/.test(s)) s = s.replace(/^\+\s*/, '');
    var list = fieldList(s);
    if (!list.length) throw SplError('fields needs at least one field name.');
    return {
      run: function (rows, ctx) {
        var keys = allKeys(rows, ctx), sel = expandFields(list, keys);
        if (remove) {
          var drop = new Set(sel);
          if (ctx.columns) ctx.columns = ctx.columns.filter(function (c) { return !drop.has(c); });
          ctx.shared = false;
          return rows.map(function (r) { var o = {}; for (var k in r) if (!drop.has(k)) o[k] = r[k]; return o; });
        }
        var keep = new Set(sel);
        if (ctx.mode === 'events') { keep.add('_time'); keep.add('_raw'); }
        if (ctx.mode === 'table') ctx.columns = sel.slice();
        ctx.shared = false;
        return rows.map(function (r) { var o = {}; for (var k in r) if (keep.has(k)) o[k] = r[k]; return o; });
      }
    };
  });
  cmd('rename', function (args) {
    var toks = fieldList(args), pairs = [];
    for (var i = 0; i < toks.length;) {
      if (!toks[i + 1] || toks[i + 1].toUpperCase() !== 'AS' || toks[i + 2] === undefined) throw SplError('rename needs the form: rename old AS new, old2 AS new2');
      pairs.push([toks[i], toks[i + 2]]);
      i += 3;
    }
    if (!pairs.length) throw SplError('rename needs the form: rename old AS new');
    var compiled = pairs.map(function (p) {
      if (p[0].indexOf('*') < 0) return { from: p[0], to: p[1] };
      return { re: new RegExp('^' + p[0].split('*').map(escRe).join('(.*)') + '$'), to: p[1] };
    });
    function mapName(k) {
      for (var i = 0; i < compiled.length; i++) {
        var c = compiled[i];
        if (c.from !== undefined) { if (k === c.from) return c.to; }
        else {
          var m = c.re.exec(k);
          if (m) { var j = 1; return c.to.replace(/\*/g, function () { return m[j++] || ''; }); }
        }
      }
      return k;
    }
    return {
      run: function (rows, ctx) {
        if (ctx.columns) ctx.columns = ctx.columns.map(mapName);
        ctx.shared = false;
        return rows.map(function (r) { var o = {}; for (var k in r) o[mapName(k)] = r[k]; return o; });
      }
    };
  });
  function ipKey(v) { var n = ipToInt(str(v)); return n === null ? null : n; }
  cmd('sort', function (args) {
    var opts = {}, s = stripOptions(args, ['limit'], opts), limit = opts.limit !== undefined ? Number(opts.limit) : 10000;
    var toks = fieldList(s), keys = [], sign = 1, reverse = false;
    if (toks.length && /^\d+$/.test(toks[0])) { limit = Number(toks.shift()); }
    toks.forEach(function (t, i) {
      if (t === '-' || t === '+') { sign = t === '-' ? -1 : 1; return; }
      if (i === toks.length - 1 && /^(d|desc)$/i.test(t) && keys.length) { reverse = true; return; }
      var sg = sign;
      sign = 1;
      if (t[0] === '-' || t[0] === '+') { sg = t[0] === '-' ? -1 : 1; t = t.slice(1); }
      var m = /^(num|str|ip|auto)\((.+)\)$/i.exec(t), mode = 'auto';
      if (m) { mode = m[1].toLowerCase(); t = m[2]; }
      keys.push({ f: t, sign: sg, mode: mode });
    });
    if (!keys.length) throw SplError('sort needs at least one field, for example | sort - count');
    if (reverse) keys.forEach(function (k) { k.sign = -k.sign; });
    function cmpKey(k, a, b) {
      var x = a[k.f], y = b[k.f], xn = x === undefined || x === null, yn = y === undefined || y === null;
      if (xn || yn) return xn && yn ? 0 : xn ? 1 : -1;
      var c;
      if (k.mode === 'str') { x = str(x); y = str(y); c = x < y ? -1 : x > y ? 1 : 0; }
      else if (k.mode === 'num') { var nx = num(x), ny = num(y); c = nx === null || ny === null ? (nx === null) - (ny === null) : nx - ny; }
      else if (k.mode === 'ip') { var ix = ipKey(x), iy = ipKey(y); c = ix === null || iy === null ? cmpAuto(x, y) : ix - iy; }
      else c = cmpAuto(x, y);
      return c * k.sign;
    }
    return {
      run: function (rows, ctx) {
        var out = rows.slice().sort(function (a, b) { for (var i = 0; i < keys.length; i++) { var c = cmpKey(keys[i], a, b); if (c) return c; } return 0; });
        if (limit > 0 && out.length > limit) { out = out.slice(0, limit); ctx.warnings.push('sort kept only the first ' + limit + ' results. Use sort 0 to keep every result.'); }
        return out;
      }
    };
  });
  cmd('head tail', function (args, name) {
    var opts = {}, s = stripOptions(args, ['limit', 'keeplast', 'null'], opts), t = s.trim();
    var n = opts.limit !== undefined ? Number(opts.limit) : t ? Number(t) : 10;
    if (!(n >= 0) || !Number.isFinite(n)) throw SplError(name + ' takes a number, for example | ' + name + ' 20');
    return { run: function (rows) { return name === 'head' ? rows.slice(0, n) : rows.slice(Math.max(0, rows.length - n)).reverse(); } };
  });
  cmd('reverse', function () { return { run: function (rows) { return rows.slice().reverse(); } }; });
  cmd('dedup', function (args) {
    var parts = splitKeyword(args, 'sortby'), opts = {};
    var s = stripOptions(parts[0], ['keepempty', 'consecutive', 'keepevents'], opts), toks = fieldList(s), n = 1;
    if (toks.length && /^\d+$/.test(toks[0])) n = Number(toks.shift());
    if (!toks.length) throw SplError('dedup needs at least one field name.');
    var keepEmpty = bool(opts.keepempty, false), consecutive = bool(opts.consecutive, false);
    var sorter = parts[1] ? CMDS.sort(parts[1], 'sort') : null;
    return {
      run: function (rows, ctx) {
        var seen = new Map(), out = [], prev = null;
        rows.forEach(function (r) {
          var vals = [];
          for (var i = 0; i < toks.length; i++) {
            var v = r[toks[i]];
            if (v === undefined || v === null) { if (keepEmpty) out.push(r); return; }
            vals.push(str(v));
          }
          var key = vals.join('\u0001');
          if (consecutive) { if (key !== prev) out.push(r); prev = key; return; }
          var c = seen.get(key) || 0;
          if (c < n) { out.push(r); seen.set(key, c + 1); }
        });
        return sorter ? sorter.run(out, ctx) : out;
      }
    };
  });
  cmd('top rare', function (args, name) {
    var opts = {};
    var s = stripOptions(args, ['limit', 'countfield', 'percentfield', 'showcount', 'showperc', 'useother', 'otherstr'], opts);
    var parts = splitKeyword(s, 'by'), fields = fieldList(parts[0]), by = fieldList(parts[1]);
    if (fields.length > 1 && /^\d+$/.test(fields[0]) && opts.limit === undefined) opts.limit = fields.shift();
    if (!fields.length) throw SplError(name + ' needs a field, for example | ' + name + ' limit=5 useragent');
    var limit = opts.limit !== undefined ? Number(opts.limit) : 10, cf = opts.countfield || 'count', pf = opts.percentfield || 'percent';
    var showCount = bool(opts.showcount, true), showPerc = bool(opts.showperc, true), useOther = bool(opts.useother, false), otherStr = opts.otherstr || 'OTHER';
    return {
      run: function (rows, ctx) {
        var groups = new Map(), order = [];
        rows.forEach(function (r) {
          var bc = by.length ? byCombos(r, by) : [[]];
          if (!bc) return;
          var fc = byCombos(r, fields);
          if (!fc) return;
          var gk = keyOf(bc[0]), g = groups.get(gk);
          if (!g) { g = { vals: bc[0], counts: new Map(), total: 0 }; groups.set(gk, g); order.push(g); }
          g.total++;
          fc.forEach(function (combo) {
            var k = keyOf(combo), e = g.counts.get(k);
            if (!e) { e = { vals: combo, n: 0 }; g.counts.set(k, e); }
            e.n++;
          });
        });
        var out = [];
        if (by.length) order.sort(function (a, b) { for (var i = 0; i < by.length; i++) { var c = cmpAuto(a.vals[i], b.vals[i]); if (c) return c; } return 0; });
        order.forEach(function (g) {
          var list = Array.from(g.counts.values());
          list.sort(function (a, b) { return name === 'top' ? b.n - a.n : a.n - b.n; });
          var kept = limit > 0 ? list.slice(0, limit) : list, rest = limit > 0 ? list.slice(limit) : [];
          function emit(vals, n) {
            var o = {};
            by.forEach(function (b, i) { o[b] = g.vals[i]; });
            fields.forEach(function (f, i) { o[f] = vals[i]; });
            if (showCount) o[cf] = n;
            if (showPerc) o[pf] = Math.round(n / g.total * 100 * 1e6) / 1e6;
            out.push(o);
          }
          kept.forEach(function (e) { emit(e.vals, e.n); });
          if (useOther && rest.length) emit(fields.map(function () { return otherStr; }), rest.reduce(function (s2, e) { return s2 + e.n; }, 0));
        });
        ctx.mode = 'table';
        ctx.columns = by.concat(fields).concat(showCount ? [cf] : []).concat(showPerc ? [pf] : []);
        ctx.chart = null;
        ctx.shared = false;
        return out;
      }
    };
  });

  function timeRange(rows, ctx) {
    var lo = Infinity, hi = -Infinity;
    rows.forEach(function (r) { var t = r._time; if (typeof t === 'number') { if (t < lo) lo = t; if (t > hi) hi = t; } });
    var e = ctx.earliest !== null && ctx.earliest !== undefined && ctx.earliest > 0 ? ctx.earliest : lo;
    var l = ctx.latest !== null && ctx.latest !== undefined ? ctx.latest : hi + 1;
    if (!(e < Infinity) || !(l > -Infinity)) return null;
    if (lo < Infinity && lo < e) e = lo;
    if (hi > -Infinity && hi >= l) l = hi + 1;
    return { e: e, l: l };
  }
  function pivot(rows, ctx, p) {
    var isTime = p.x === '_time';
    var span = p.span, buckets = null;
    if (isTime) {
      var tr = timeRange(rows, ctx);
      if (!span) span = autoSpan(tr ? tr.l - tr.e : 3600);
      buckets = [];
      if (tr) {
        for (var b = binTime(tr.e, span); b < tr.l; b = nextBin(b, span)) {
          buckets.push(b);
          if (buckets.length > 10000) throw SplError('This timechart would need more than 10,000 time buckets. Use a larger span or a shorter time range.');
        }
      }
    }
    function xOf(r) {
      if (isTime) { var t = r._time; return typeof t === 'number' ? binTime(t, span) : null; }
      var v = r[p.x];
      return v === undefined || v === null ? null : Array.isArray(v) ? v[0] : v;
    }
    var cells = new Map(), xs = new Map(), series = new Map();
    function sv(r) { if (!p.split) return ''; var v = r[p.split]; if (v === undefined || v === null) return p.usenull ? 'NULL' : null; return str(Array.isArray(v) ? v[0] : v); }
    rows.forEach(function (r) {
      var x = xOf(r);
      if (x === null) return;
      var s = sv(r);
      if (s === null) return;
      var xk = str(x);
      if (!xs.has(xk)) xs.set(xk, x);
      var ck = xk + '\u0001' + s, c = cells.get(ck);
      if (!c) { c = p.aggs.map(function (a) { return makeAgg(a.fn, a.pct); }); cells.set(ck, c); }
      if (!series.has(s)) series.set(s, 0);
      p.aggs.forEach(function (a, i) { feed(a, c[i], r, ctx); });
    });
    var names = Array.from(series.keys());
    if (p.split) {
      names.forEach(function (s) {
        var tot = 0;
        xs.forEach(function (x, xk) { var c = cells.get(xk + '\u0001' + s); if (c) { var v = num(c[0].result()); if (v !== null) tot += v; } });
        series.set(s, tot);
      });
      names.sort(function (a, b) { return series.get(b) - series.get(a) || cmpAuto(a, b); });
      var limit = p.limit === undefined ? 10 : p.limit, other = [];
      if (limit > 0 && names.length > limit) { other = names.slice(limit); names = names.slice(0, limit); }
      names.sort(cmpAuto);
      if (other.length && p.useother) {
        var oset = new Set(other);
        rows.forEach(function (r) {
          var s = sv(r);
          if (s === null || !oset.has(s)) return;
          var x = xOf(r);
          if (x === null) return;
          var ck = str(x) + '\u0001\u0002OTHER', c = cells.get(ck);
          if (!c) { c = p.aggs.map(function (a) { return makeAgg(a.fn, a.pct); }); cells.set(ck, c); }
          p.aggs.forEach(function (a, i) { feed(a, c[i], r, ctx); });
        });
        names.push('\u0002OTHER');
      }
    }
    var xList = isTime ? buckets : Array.from(xs.values()).sort(cmpAuto);
    var cols = [p.x], colDefs = [];
    if (p.split) {
      names.forEach(function (s) { p.aggs.forEach(function (a, i) { var label = s === '\u0002OTHER' ? 'OTHER' : s; colDefs.push({ name: p.aggs.length > 1 ? a.name + ': ' + label : label, s: s, i: i, a: a }); }); });
    } else p.aggs.forEach(function (a, i) { colDefs.push({ name: a.name, s: '', i: i, a: a }); });
    colDefs.forEach(function (d) { cols.push(d.name); });
    var out = xList.map(function (x) {
      var o = {}, xk = str(x);
      o[p.x] = x;
      colDefs.forEach(function (d) {
        var c = cells.get(xk + '\u0001' + d.s), v = c ? c[d.i].result() : null;
        if ((v === null || v === undefined) && (d.a.fn === 'count' || d.a.fn === 'dc')) v = 0;
        setVal(o, d.name, v);
      });
      return o;
    });
    ctx.mode = 'table';
    ctx.columns = cols;
    ctx.chart = { type: isTime ? 'time' : 'category', x: p.x, series: cols.slice(1), span: span || null };
    ctx.shared = false;
    return out;
  }
  var PIVOT_OPTS = ['span', 'limit', 'useother', 'usenull', 'bins', 'cont', 'partial', 'fixedrange', 'minspan', 'otherstr', 'nullstr', 'agg', 'format', 'sep'];
  cmd('timechart', function (args) {
    var opts = {}, s = stripOptions(args, PIVOT_OPTS, opts), parts = splitKeyword(s, 'by');
    var aggs = parseAggs(parts[0], 'timechart'), split = fieldList(parts[1]);
    if (split.length > 1) throw SplError('timechart can split by one field only.');
    var span = opts.span ? parseSpan(opts.span) : null;
    return {
      run: function (rows, ctx) {
        return pivot(rows, ctx, { x: '_time', split: split[0] || null, aggs: aggs, span: span, limit: opts.limit !== undefined ? Number(opts.limit) : 10, useother: bool(opts.useother, true), usenull: bool(opts.usenull, false) });
      }
    };
  });
  cmd('chart', function (args) {
    var opts = {}, s = stripOptions(args, PIVOT_OPTS, opts), x = null, split = null, aggPart;
    var o = splitKeyword(s, 'over');
    if (o[1] !== null) {
      aggPart = o[0];
      var ob = splitKeyword(o[1], 'by');
      x = fieldList(ob[0])[0];
      split = ob[1] !== null ? fieldList(ob[1])[0] : null;
    } else {
      var b = splitKeyword(s, 'by');
      aggPart = b[0];
      var bys = fieldList(b[1]);
      x = bys[0] || null;
      split = bys[1] || null;
    }
    var aggs = parseAggs(aggPart, 'chart');
    return {
      run: function (rows, ctx) {
        if (!x) { var out = statsRows(rows, { aggs: aggs, by: [] }, ctx); ctx.mode = 'table'; ctx.columns = aggs.map(function (a) { return a.name; }); ctx.chart = null; ctx.shared = false; return out; }
        return pivot(rows, ctx, { x: x, split: split, aggs: aggs, limit: opts.limit !== undefined ? Number(opts.limit) : 10, useother: bool(opts.useother, true), usenull: bool(opts.usenull, false) });
      }
    };
  });
  function niceStep(raw) {
    var p = Math.pow(10, Math.floor(Math.log10(raw))), m = raw / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
  }
  cmd('bin bucket', function (args) {
    var opts = {}, s = stripOptions(args, ['span', 'bins', 'minspan', 'start', 'end', 'aligntime'], opts);
    var toks = fieldList(s);
    if (!toks.length) throw SplError('bin needs a field, for example | bin _time span=10m');
    var field = toks[0], as = toks[1] && toks[1].toUpperCase() === 'AS' ? toks[2] : null;
    var span = opts.span ? (field === '_time' ? parseSpan(opts.span) : null) : null, numSpan = opts.span && field !== '_time' ? Number(opts.span) : null;
    if (opts.span && field !== '_time' && !(numSpan > 0)) throw SplError('For a numeric field, span must be a number, for example | bin bytes span=1000');
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        var target = as || field;
        if (field === '_time') {
          var sp = span;
          if (!sp) { var tr = timeRange(rows, ctx); sp = autoSpan(tr ? tr.l - tr.e : 3600, opts.bins ? Number(opts.bins) : 100); }
          rows.forEach(function (r) { if (typeof r._time === 'number') r[target] = binTime(r._time, sp); });
          return rows;
        }
        var step = numSpan;
        if (!step) {
          var lo = Infinity, hi = -Infinity;
          rows.forEach(function (r) { var v = num(r[field]); if (v !== null) { if (v < lo) lo = v; if (v > hi) hi = v; } });
          step = lo < Infinity ? niceStep(Math.max(1e-9, (hi - lo) / (opts.bins ? Number(opts.bins) : 100))) : 1;
        }
        rows.forEach(function (r) {
          var v = num(r[field]);
          if (v === null) return;
          var b = Math.floor(v / step) * step;
          r[target] = fmtNum(b) + '-' + fmtNum(b + step);
        });
        return rows;
      }
    };
  });

  function readArgs(s) {
    var out = [], i = 0, n = s.length;
    while (i < n) {
      while (i < n && /\s/.test(s[i])) i++;
      if (i >= n) break;
      var st = i, quoted = s[i] === '"';
      while (i < n && !/\s/.test(s[i])) {
        if (s[i] === '"') { i++; while (i < n && s[i] !== '"') { if (s[i] === '\\' && i + 1 < n) i++; i++; } if (i >= n) throw SplError('A quoted string is missing its closing quote.'); }
        i++;
      }
      out.push({ raw: s.slice(st, i), quoted: quoted });
    }
    return out;
  }
  cmd('rex', function (args) {
    var toks = readArgs(args), opts = { field: '_raw', max_match: '1', mode: '' }, pattern = null;
    toks.forEach(function (t) {
      var m = /^(field|max_match|mode|offset_field)=([\s\S]*)$/i.exec(t.raw);
      if (m && !t.quoted) opts[m[1].toLowerCase()] = unquote(m[2]);
      else if (pattern === null) pattern = unquote(t.raw);
      else throw SplError('rex takes one quoted regular expression. Put the whole pattern in double quotes.');
    });
    if (pattern === null) throw SplError('rex needs a regular expression in double quotes, for example | rex field=query "(?<domain>[^.]+\\.[^.]+)$"');
    var field = opts.field, max = Number(opts.max_match), sed = /^sed$/i.test(opts.mode);
    if (sed) return { run: function (rows, ctx) { rows = own(rows, ctx); rows.forEach(function (r) { var v = r[field]; if (v === undefined || v === null) return; r[field] = mapMv(v, function (x) { return sedReplace(x, pattern); }); }); return rows; } };
    var re = toRegex(pattern), names = [], gm, gre = /\(\?<([A-Za-z_]\w*)>/g;
    while ((gm = gre.exec(re.source))) names.push(gm[1]);
    if (!names.length) throw SplError('The rex pattern needs at least one named group, for example (?<domain>...).');
    var gRe = toRegex(pattern, (re.flags.replace('g', '')) + 'g');
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var v = r[field];
          if (v === undefined || v === null) return;
          var s = str(Array.isArray(v) ? v[0] : v);
          if (max === 1) {
            var m = re.exec(s);
            if (m) names.forEach(function (nm) { if (m.groups[nm] !== undefined) r[nm] = m.groups[nm]; });
            return;
          }
          var acc = {}, count = 0, mm;
          gRe.lastIndex = 0;
          while ((mm = gRe.exec(s))) {
            if (mm[0] === '') gRe.lastIndex++;
            names.forEach(function (nm) { if (mm.groups[nm] !== undefined) (acc[nm] = acc[nm] || []).push(mm.groups[nm]); });
            count++;
            if (max > 0 && count >= max) break;
          }
          names.forEach(function (nm) { if (acc[nm]) r[nm] = fromMv(acc[nm]); });
        });
        return rows;
      }
    };
  });
  cmd('regex', function (args) {
    var m = /^\s*([^\s=!"]+)\s*(!=|=)\s*("[\s\S]*")\s*$/.exec(args), field = '_raw', neg = false, pat;
    if (m) { field = m[1]; neg = m[2] === '!='; pat = unquote(m[3]); }
    else { var q = /^\s*("[\s\S]*")\s*$/.exec(args); if (!q) throw SplError('regex needs the form | regex field="pattern" or | regex field!="pattern".'); pat = unquote(q[1]); }
    var re = toRegex(pat);
    return {
      run: function (rows) {
        return rows.filter(function (r) {
          var v = r[field];
          var hit = v !== undefined && v !== null && toMv(v).some(function (x) { return re.test(str(x)); });
          return neg ? !hit : hit;
        });
      }
    };
  });
  function lookupName(n) { return String(n).replace(/\.csv$/i, ''); }
  cmd('lookup', function (args) {
    var opts = {}, s = stripOptions(args, ['local', 'update', 'event_time_field'], opts);
    var om = /\s(OUTPUTNEW|OUTPUT)\s/i.exec(' ' + s + ' '), matchPart = s, outPart = null, outNew = false;
    if (om) { matchPart = (' ' + s + ' ').slice(0, om.index); outPart = (' ' + s + ' ').slice(om.index + om[0].length); outNew = om[1].toUpperCase() === 'OUTPUTNEW'; }
    var mt = fieldList(matchPart);
    if (!mt.length) throw SplError('lookup needs a lookup name and a field, for example | lookup kestrel_assets ip AS IpAddress OUTPUT host');
    var table = lookupName(mt.shift()), matches = [];
    for (var i = 0; i < mt.length;) {
      if (mt[i + 1] && mt[i + 1].toUpperCase() === 'AS') { matches.push({ lf: mt[i], ef: mt[i + 2] }); i += 3; }
      else { matches.push({ lf: mt[i], ef: mt[i] }); i++; }
    }
    if (!matches.length) throw SplError('lookup needs at least one field to match on, for example | lookup ' + table + ' ip AS IpAddress');
    var outs = [];
    if (outPart !== null) {
      var ot = fieldList(outPart);
      for (var j = 0; j < ot.length;) {
        if (ot[j + 1] && ot[j + 1].toUpperCase() === 'AS') { outs.push({ lf: ot[j], ef: ot[j + 2] }); j += 3; }
        else { outs.push({ lf: ot[j], ef: ot[j] }); j++; }
      }
    }
    return {
      lookupName: table,
      run: function (rows, ctx) {
        var lk = ctx.getLookup(table);
        matches.forEach(function (m) { if (lk.fields.indexOf(m.lf) < 0) throw SplError('The lookup table "' + table + '" has no field "' + m.lf + '". Its fields are: ' + lk.fields.join(', ') + '.'); });
        var o2 = outs.length ? outs : lk.fields.filter(function (f) { return !matches.some(function (m) { return m.lf === f; }); }).map(function (f) { return { lf: f, ef: f }; });
        o2.forEach(function (o) { if (lk.fields.indexOf(o.lf) < 0) throw SplError('The lookup table "' + table + '" has no field "' + o.lf + '". Its fields are: ' + lk.fields.join(', ') + '.'); });
        var index = new Map();
        lk.rows.forEach(function (lr) {
          var k = matches.map(function (m) { return lr[m.lf] === undefined ? '' : str(lr[m.lf]); }).join('\u0001');
          var a = index.get(k);
          if (!a) index.set(k, a = []);
          a.push(lr);
        });
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var hits = [];
          if (matches.length === 1) {
            var v = r[matches[0].ef];
            if (v === undefined || v === null) return;
            toMv(v).forEach(function (x) { var a = index.get(str(x)); if (a) hits = hits.concat(a); });
          } else {
            var key = [];
            for (var i2 = 0; i2 < matches.length; i2++) { var w = r[matches[i2].ef]; if (w === undefined || w === null) return; key.push(str(Array.isArray(w) ? w[0] : w)); }
            hits = index.get(key.join('\u0001')) || [];
          }
          if (!hits.length) return;
          o2.forEach(function (o) {
            if (outNew && r[o.ef] !== undefined && r[o.ef] !== null) return;
            var vals = [], seen = new Set();
            hits.forEach(function (h) { var x = h[o.lf]; if (x !== undefined && x !== null && x !== '' && !seen.has(x)) { seen.add(x); vals.push(x); } });
            setVal(r, o.ef, fromMv(vals));
          });
        });
        return rows;
      }
    };
  });
  cmd('inputlookup', function (args) {
    var opts = {}, s = stripOptions(args, ['append', 'start', 'max'], opts), parts = splitKeyword(s, 'where');
    var names = fieldList(parts[0]);
    if (names.length !== 1) throw SplError('inputlookup needs one lookup name, for example | inputlookup kestrel_assets');
    var table = lookupName(names[0]), m = parts[1] !== null ? compileMatch(parseSearch(parts[1]).ast) : null;
    var start = opts.start ? Number(opts.start) : 0, max = opts.max ? Number(opts.max) : 0;
    return {
      lookupName: table,
      run: function (rows, ctx) {
        var lk = ctx.getLookup(table), out = lk.rows.map(function (r) { var o = {}; for (var k in r) if (r[k] !== '' && r[k] !== undefined) o[k] = r[k]; return o; });
        if (m) out = out.filter(m);
        out = out.slice(start, max ? start + max : undefined);
        ctx.mode = 'table';
        ctx.columns = lk.fields.slice();
        ctx.chart = null;
        ctx.shared = false;
        return bool(opts.append, false) ? rows.concat(out) : out;
      }
    };
  });
  cmd('makeresults', function (args) {
    var opts = {};
    stripOptions(args, ['count', 'annotate', 'splunk_server', 'splunk_server_group'], opts);
    var n = opts.count ? Number(opts.count) : 1;
    return { run: function (rows, ctx) { var out = []; for (var i = 0; i < n; i++) out.push({ _time: Math.floor(ctx.now) }); ctx.mode = 'table'; ctx.columns = ['_time']; ctx.shared = false; return out; } };
  });
  cmd('fillnull', function (args) {
    var opts = {}, s = stripOptions(args, ['value'], opts), list = fieldList(s), value = opts.value !== undefined ? opts.value : '0';
    return {
      run: function (rows, ctx) {
        var fields = list.length ? list : allKeys(rows, ctx).filter(function (k) { return k !== '_raw'; });
        rows = own(rows, ctx);
        rows.forEach(function (r) { fields.forEach(function (f) { if (r[f] === undefined || r[f] === null || r[f] === '') r[f] = value; }); });
        if (ctx.mode === 'table' && list.length) list.forEach(function (f) { if (ctx.columns && ctx.columns.indexOf(f) < 0) ctx.columns.push(f); });
        return rows;
      }
    };
  });
  cmd('mvexpand', function (args) {
    var opts = {}, s = stripOptions(args, ['limit'], opts), f = fieldList(s)[0], limit = opts.limit ? Number(opts.limit) : 0;
    if (!f) throw SplError('mvexpand needs a field name.');
    return {
      run: function (rows, ctx) {
        var out = [];
        rows.forEach(function (r) {
          var v = r[f];
          if (!Array.isArray(v)) { out.push(r); return; }
          (limit ? v.slice(0, limit) : v).forEach(function (x) { var o = {}; for (var k in r) o[k] = r[k]; o[f] = x; out.push(o); });
        });
        ctx.shared = false;
        return out;
      }
    };
  });
  cmd('transaction', function (args) {
    var toks = readArgs(args), fields = [], opts = {};
    toks.forEach(function (t) {
      var m = /^(maxspan|maxpause|maxevents|startswith|endswith|keepevicted|mvlist|keeporphans|unifyends|connected|delim|nullstr|mvraw)=([\s\S]*)$/i.exec(t.raw);
      if (m && !t.quoted) opts[m[1].toLowerCase()] = unquote(m[2]);
      else fields = fields.concat(fieldList(unquote(t.raw)));
    });
    function cond(s) {
      if (s === undefined) return null;
      var em = /^eval\(([\s\S]*)\)$/i.exec(s.trim());
      if (em) { var f = compileEval(em[1]); return function (r, c) { return f(r, c) === true; }; }
      var m = compileMatch(parseSearch(s).ast);
      return function (r) { return m(r); };
    }
    var maxspan = parseDuration(opts.maxspan), maxpause = parseDuration(opts.maxpause), maxevents = opts.maxevents ? Number(opts.maxevents) : 1000;
    var sw = cond(opts.startswith), ew = cond(opts.endswith), keepEvicted = bool(opts.keepevicted, false);
    return {
      run: function (rows, ctx) {
        var sorted = rows.filter(function (r) { return typeof r._time === 'number'; }).slice().sort(function (a, b) { return a._time - b._time; });
        var open = new Map(), done = [];
        function close(key, tx, complete) {
          open.delete(key);
          if (!complete && (sw || ew) && !keepEvicted) return;
          if (ew && !tx.ended && !keepEvicted) return;
          done.push(tx);
        }
        sorted.forEach(function (r) {
          var key = '';
          if (fields.length) {
            var vals = [];
            for (var i = 0; i < fields.length; i++) { var v = r[fields[i]]; if (v === undefined || v === null) return; vals.push(str(v)); }
            key = vals.join('\u0001');
          }
          var tx = open.get(key), t = r._time;
          if (tx && ((maxpause >= 0 && t - tx.last > maxpause) || (maxspan >= 0 && t - tx.start > maxspan) || (maxevents > 0 && tx.events.length >= maxevents) || (sw && sw(r, ctx)))) { close(key, tx, !ew); tx = null; }
          if (!tx) {
            if (sw && !sw(r, ctx)) return;
            tx = { start: t, last: t, events: [], ended: false };
            open.set(key, tx);
          }
          tx.events.push(r);
          tx.last = t;
          if (ew && ew(r, ctx)) { tx.ended = true; close(key, tx, true); }
        });
        open.forEach(function (tx, key) { close(key, tx, !ew); });
        var out = done.map(function (tx) {
          var o = {}, vals = {};
          tx.events.forEach(function (e) {
            for (var k in e) {
              if (k === '_time' || k === '_raw') continue;
              var list = vals[k] || (vals[k] = { seen: new Set(), list: [] });
              toMv(e[k]).forEach(function (x) { var s = str(x); if (!list.seen.has(s)) { list.seen.add(s); list.list.push(x); } });
            }
          });
          for (var k in vals) o[k] = fromMv(vals[k].list);
          o._time = tx.start;
          o._raw = tx.events.map(function (e) { return e._raw !== undefined ? e._raw : rowText(e); }).join('\n');
          o.duration = Math.round((tx.last - tx.start) * 1000) / 1000;
          o.eventcount = tx.events.length;
          return o;
        });
        out.sort(function (a, b) { return b._time - a._time; });
        ctx.mode = 'events';
        ctx.columns = null;
        ctx.shared = false;
        return out;
      }
    };
  });
  cmd('tstats', function (args) {
    if (/\bfrom\s+datamodel\s*=/i.test(args) || /\bdatamodel\s*=/i.test(args)) throw SplError('Kestrel Search has no accelerated data models in this training environment. Use | tstats count where index=... by sourcetype, host, source or _time instead.');
    var opts = {}, s = stripOptions(args, ['summariesonly', 'prestats', 'allow_old_summaries', 'local', 'append', 'chunk_size', 'fillnull_value', 'include_reduced_buckets'], opts);
    var w = splitKeyword(s, 'where'), aggPart, wherePart = null, byPart = null;
    if (w[1] !== null) { aggPart = w[0]; var wb = splitKeyword(w[1], 'by'); wherePart = wb[0]; byPart = wb[1]; }
    else { var b = splitKeyword(s, 'by'); aggPart = b[0]; byPart = b[1]; }
    var aggs = parseAggs(aggPart, 'tstats'), byOpts = {};
    var by = fieldList(byPart !== null ? stripOptions(byPart, ['span'], byOpts) : '');
    var where = wherePart !== null ? parseSearch(wherePart) : { ast: { type: 'true' } };
    var span = byOpts.span ? parseSpan(byOpts.span) : null;
    var allowed = { _time: 1, index: 1, sourcetype: 1, source: 1, host: 1 };
    var used = astFields(where.ast).concat(by).concat(aggs.map(function (a) { return a.field; }).filter(Boolean));
    var bad = used.filter(function (f) { return !allowed[f]; });
    return {
      where: where,
      run: function (rows, ctx) {
        if (bad.length) ctx.warnings.push('tstats can only see indexed fields (_time, index, sourcetype, source, host). It found no values for: ' + bad.filter(function (x, i) { return bad.indexOf(x) === i; }).join(', ') + '.');
        var e = where.earliest !== undefined ? parseTimeModifier(where.earliest, ctx.now) : ctx.earliest, l = where.latest !== undefined ? parseTimeModifier(where.latest, ctx.now) : ctx.latest;
        var m = compileMatch(where.ast), pseudo = [];
        (ctx.datasets || []).forEach(function (ds) {
          if (ds.kind !== 'events') return;
          var mv = metaEval(where.ast, ds.meta);
          if (mv === false) return;
          ds.events.forEach(function (ev) {
            var t = ev._time;
            if (e !== null && e !== undefined && t < e) return;
            if (l !== null && l !== undefined && t >= l) return;
            var o = { _time: t, index: ev.index, sourcetype: ev.sourcetype, source: ev.source, host: ev.host };
            if (mv === true || m(o)) pseudo.push(o);
          });
        });
        ctx.scanned += pseudo.length;
        if (by.indexOf('_time') >= 0) {
          var sp = span;
          if (!sp) { var tr = timeRange(pseudo, { earliest: e, latest: l }); sp = autoSpan(tr ? tr.l - tr.e : 3600); }
          pseudo.forEach(function (o) { o._time = binTime(o._time, sp); });
        }
        var out = statsRows(pseudo, { aggs: aggs, by: by }, ctx);
        ctx.mode = 'table';
        ctx.columns = by.concat(aggs.map(function (a) { return a.name; }));
        ctx.chart = null;
        ctx.shared = false;
        return out;
      }
    };
  });

  var SUB_RE = /\u0001ks_sub_(\d+)\u0001/, SUB_RE_G = /\u0001ks_sub_(\d+)\u0001/g, CUR_SUBS = null;
  function takeSub(args, name) {
    var m = SUB_RE.exec(args);
    if (!m || !CUR_SUBS) throw SplError('The ' + name + ' command needs a subsearch in square brackets, for example | ' + name + (name === 'join' ? ' src_ip' : '') + ' [search index=kestrel sourcetype=kestrel:fw | fields src_ip, action]');
    return { text: CUR_SUBS[Number(m[1])], rest: args.replace(SUB_RE_G, ' ') };
  }
  function subSearch(text) {
    var t = String(text).trim();
    if (/^search(\s|$)/i.test(t)) t = t.replace(/^search\s*/i, '');
    if (!t) throw SplError('A subsearch is empty. Put a search inside the brackets, for example [search index=kestrel user=jdoe | fields src_ip].');
    return parse(t);
  }
  function unionColumns(ctx, cols) {
    var list = (ctx.columns || []).slice();
    (cols || []).forEach(function (c) { if (list.indexOf(c) < 0) list.push(c); });
    ctx.columns = list;
  }
  function copyRow(r) { var o = {}; for (var k in r) o[k] = r[k]; return o; }
  function formatRows(rows, maxResults) {
    var parts = [];
    rows.slice(0, maxResults || rows.length).forEach(function (r) {
      var terms = [];
      Object.keys(r).forEach(function (k) {
        if (k[0] === '_') return;
        var v = r[k];
        if (v === undefined || v === null || v === '') return;
        if (k === 'search') { terms.push(str(v)); return; }
        if (k === 'query') { terms.push(toMv(v).map(function (x) { return quoteValue(str(x)); }).join(' OR ')); return; }
        var vals = toMv(v).map(function (x) { return k + '=' + quoteValue(str(x)); });
        terms.push(vals.length > 1 ? '( ' + vals.join(' OR ') + ' )' : vals[0]);
      });
      if (terms.length) parts.push('( ' + terms.join(' AND ') + ' )');
    });
    return parts.length ? '( ' + parts.join(' OR ') + ' )' : 'NOT ()';
  }
  cmd('format', function (args) {
    var opts = {}, s = stripOptions(args, ['maxresults', 'mvsep', 'emptystr'], opts), max = opts.maxresults ? Number(opts.maxresults) : 0;
    if (s.trim()) throw SplError('Kestrel Search supports format with maxresults= only, for example | format maxresults=100');
    return { run: function (rows, ctx) { ctx.mode = 'table'; ctx.columns = ['search']; ctx.shared = false; return [{ search: formatRows(rows, max) }]; } };
  });
  cmd('return', function (args) {
    var toks = fieldList(args), n = 1;
    if (toks.length && /^\d+$/.test(toks[0])) n = Number(toks.shift());
    if (!toks.length) throw SplError('return needs a field, for example | return 10 src_ip or | return $src_ip');
    return {
      run: function (rows, ctx) {
        var parts = rows.slice(0, n).map(function (r) {
          return toks.map(function (t) {
            if (t[0] === '$') { var v = r[t.slice(1)]; return v === undefined || v === null ? '' : quoteValue(str(toMv(v)[0])); }
            var eq = t.indexOf('='), alias = eq > 0 ? t.slice(0, eq) : t, f = eq > 0 ? t.slice(eq + 1) : t, w = r[f];
            return w === undefined || w === null ? '' : alias + '=' + quoteValue(str(toMv(w)[0]));
          }).filter(Boolean).join(' ');
        }).filter(Boolean);
        ctx.mode = 'table'; ctx.columns = ['search']; ctx.shared = false;
        return [{ search: parts.length > 1 ? parts.map(function (p) { return '(' + p + ')'; }).join(' OR ') : parts.length ? parts[0] : 'NOT ()' }];
      }
    };
  });
  cmd('join', function (args) {
    var sub = takeSub(args, 'join'), opts = {}, s = stripOptions(sub.rest, ['type', 'usetime', 'earlier', 'overwrite', 'max', 'left', 'right'], opts);
    var fields = fieldList(s), type = String(opts.type || 'inner').toLowerCase(), max = opts.max !== undefined ? Number(opts.max) : 1, overwrite = bool(opts.overwrite, true);
    if (type === 'outer') type = 'left';
    if (type !== 'inner' && type !== 'left') throw SplError('join type must be inner, left or outer.');
    var parsedSub = subSearch(sub.text);
    return {
      sub: parsedSub,
      run: function (rows, ctx) {
        var res = ctx.runSub(parsedSub), right = res.rows.slice(0, 50000), keys = fields;
        if (res.rows.length > 50000) ctx.warnings.push('The join subsearch returned ' + res.rows.length + ' results; join used only the first 50,000.');
        if (!keys.length) {
          var rk = new Set(); right.forEach(function (r) { for (var k in r) if (k[0] !== '_') rk.add(k); });
          var lk = new Set(); rows.forEach(function (r) { for (var k in r) if (rk.has(k)) lk.add(k); });
          keys = Array.from(lk);
          if (!keys.length) throw SplError('join found no field in common between the main search and the subsearch. Name the join field, for example | join src_ip [ ... ]');
        }
        var idx = new Map();
        right.forEach(function (r) {
          var combos = byCombos(r, keys);
          if (!combos) return;
          combos.forEach(function (cmb) { var k = keyOf(cmb), a = idx.get(k); if (!a) idx.set(k, a = []); a.push(r); });
        });
        var out = [];
        rows.forEach(function (l) {
          var combos = byCombos(l, keys), hits = [];
          if (combos) combos.forEach(function (cmb) { var a = idx.get(keyOf(cmb)); if (a) hits = hits.concat(a); });
          if (!hits.length) { if (type === 'left') out.push(l); return; }
          (max > 0 ? hits.slice(0, max) : hits).forEach(function (m) {
            var o = copyRow(l);
            for (var k in m) { if (k === '_time' || k === '_raw') continue; if (overwrite || o[k] === undefined) o[k] = m[k]; }
            out.push(o);
          });
        });
        if (ctx.mode === 'table') unionColumns(ctx, res.columns || []);
        ctx.shared = false;
        return out;
      }
    };
  });
  cmd('append appendcols appendpipe', function (args, name) {
    var sub = takeSub(args, name), opts = {};
    stripOptions(sub.rest, ['extendtimerange', 'maxtime', 'maxout', 'timeout', 'override', 'run_in_preview'], opts);
    var parsedSub = name === 'appendpipe' ? parse('| makeresults | ' + sub.text.trim().replace(/^\|\s*/, '')) : subSearch(sub.text);
    return {
      sub: parsedSub,
      run: function (rows, ctx) {
        if (name === 'appendpipe') {
          var sc = ctx.child(), extra = rows.map(copyRow);
          sc.mode = ctx.mode; sc.columns = ctx.columns ? ctx.columns.slice() : null; sc.shared = false;
          for (var i = 1; i < parsedSub.cmds.length; i++) extra = parsedSub.cmds[i].run(extra, sc);
          if (ctx.mode === 'table') unionColumns(ctx, sc.columns || []);
          ctx.shared = false;
          return rows.concat(extra);
        }
        var res = ctx.runSub(parsedSub);
        if (name === 'appendcols') {
          var override = bool(opts.override, false), out = rows.map(copyRow);
          res.rows.forEach(function (r, i) {
            if (!out[i]) return;
            for (var k in r) if (k !== '_raw' && (override || out[i][k] === undefined)) out[i][k] = r[k];
          });
          if (ctx.mode === 'table') unionColumns(ctx, res.columns || []);
          ctx.shared = false;
          return out;
        }
        if (ctx.mode === 'table' || res.mode === 'table') {
          if (ctx.mode !== 'table') { ctx.mode = 'table'; ctx.columns = []; }
          unionColumns(ctx, res.columns || []);
        }
        ctx.shared = false;
        return rows.concat(res.rows);
      }
    };
  });
  var CONVERT_FN = {
    ctime: function (v, fmt) { var n = num(v); return n === null ? v : strftime(n, fmt); },
    mktime: function (v, fmt) { var t = strptime(str(v), fmt); return t === null || t === undefined || isNaN(t) ? v : t; },
    dur2sec: function (v) { var m = /^(?:(\d+)\+)?(\d+):(\d{1,2}):(\d{1,2}(?:\.\d+)?)$/.exec(str(v).trim()); return m ? (Number(m[1] || 0) * 86400 + Number(m[2]) * 3600 + Number(m[3]) * 60 + Number(m[4])) : v; },
    num: function (v) { var s = str(v).trim(); if (isNumStr(s)) return Number(s); var m = /^([-+]?\d+(?:\.\d+)?)/.exec(s.replace(/,/g, '')); return m ? Number(m[1]) : null; },
    rmunit: function (v) { var m = /^\s*([-+]?\d+(?:\.\d+)?)/.exec(str(v)); return m ? Number(m[1]) : null; },
    rmcomma: function (v) { var s = str(v).replace(/,/g, ''); return isNumStr(s) ? Number(s) : s; },
    memk: function (v) { var m = /^\s*(\d+(?:\.\d+)?)\s*([kmg])?/i.exec(str(v)); if (!m) return null; var u = (m[2] || 'k').toLowerCase(); return Number(m[1]) * (u === 'm' ? 1024 : u === 'g' ? 1048576 : 1); },
    auto: function (v) { var s = str(v).trim(); return isNumStr(s) ? Number(s) : v; },
    none: function (v) { return v; }
  };
  cmd('convert', function (args) {
    var opts = {}, s = stripOptions(args, ['timeformat'], opts), fmt = opts.timeformat || '%m/%d/%Y %H:%M:%S', items = [];
    var re = /([A-Za-z0-9_]+)\(\s*([^)]*?)\s*\)(?:\s+as\s+("[^"]*"|[^\s,]+))?/gi, m, left = s;
    while ((m = re.exec(s))) {
      var fn = m[1].toLowerCase();
      if (!CONVERT_FN[fn]) throw SplError('convert does not have a function named ' + m[1] + '(). Use ctime, mktime, dur2sec, num, rmunit, rmcomma, memk, auto or none.');
      items.push({ fn: fn, field: m[2] || '*', as: m[3] ? unquote(m[3]) : null });
      left = left.replace(m[0], '');
    }
    if (!items.length || left.replace(/[\s,]/g, '')) throw SplError('convert needs a conversion function, for example | convert ctime(first) ctime(last) or | convert timeformat="%Y-%m-%d %H:%M:%S" ctime(_time) AS time');
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        var keys = allKeys(rows, ctx);
        items.forEach(function (it) {
          var fields = it.field.indexOf('*') >= 0 ? expandFields([it.field], keys).filter(function (k) { return k !== '_raw'; }) : [it.field];
          rows.forEach(function (r) {
            fields.forEach(function (f) {
              var v = r[f];
              if (v === undefined || v === null) return;
              var out = Array.isArray(v) ? v.map(function (x) { return CONVERT_FN[it.fn](x, fmt); }) : CONVERT_FN[it.fn](v, fmt);
              setVal(r, it.as && fields.length === 1 ? it.as : f, out);
            });
          });
          if (it.as && ctx.mode === 'table') unionColumns(ctx, [it.as]);
        });
        return rows;
      }
    };
  });
  cmd('spath', function (args) {
    var opts = {}, s = stripOptions(args, ['input', 'output', 'path'], opts), rest = fieldList(s);
    var path = opts.path || rest[0] || null, input = opts.input || '_raw', output = opts.output || path;
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var text = sval(r[input]);
          if (text === null) return;
          if (path) { setVal(r, output, jsonPath(text, path)); return; }
          var obj;
          try { obj = JSON.parse(text); } catch (e) { return; }
          var rec = {};
          flatten(obj, '', rec);
          for (var k in rec) if (r[k] === undefined) r[k] = rec[k];
        });
        if (output && ctx.mode === 'table') unionColumns(ctx, [output]);
        return rows;
      }
    };
  });
  cmd('strcat', function (args) {
    var opts = {}, s = stripOptions(args, ['allrequired'], opts), toks = [], re = /"((?:[^"\\]|\\.)*)"|([^\s,]+)/g, m;
    while ((m = re.exec(s))) toks.push(m[1] !== undefined ? { lit: unquote('"' + m[1] + '"') } : { f: m[2] });
    if (toks.length < 2 || toks[toks.length - 1].lit !== undefined) throw SplError('strcat needs source fields or quoted strings, then the new field name, for example | strcat user "@" src_ip login');
    var dest = toks.pop().f, req = bool(opts.allrequired, false);
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var out = '', miss = false;
          toks.forEach(function (t) { if (t.lit !== undefined) out += t.lit; else { var v = r[t.f]; if (v === undefined || v === null) miss = true; else out += str(toMv(v)[0]); } });
          if (!(req && miss)) r[dest] = out;
        });
        if (ctx.mode === 'table') unionColumns(ctx, [dest]);
        return rows;
      }
    };
  });
  cmd('makemv nomv', function (args, name) {
    var opts = {}, s = stripOptions(args, ['delim', 'tokenizer', 'allowempty', 'setsv'], opts), f = fieldList(s)[0];
    if (!f) throw SplError(name + ' needs a field name, for example | ' + name + (name === 'makemv' ? ' delim="," recipients' : ' recipients'));
    var tok = opts.tokenizer ? toRegex(opts.tokenizer, 'g') : null, delim = opts.delim !== undefined ? opts.delim : ' ', empty = bool(opts.allowempty, false);
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          var v = r[f];
          if (v === undefined || v === null) return;
          if (name === 'nomv') { r[f] = toMv(v).map(str).join('\n'); return; }
          var s2 = str(toMv(v).join(delim)), parts;
          if (tok) { parts = []; var mm; tok.lastIndex = 0; while ((mm = tok.exec(s2))) { parts.push(mm[1] !== undefined ? mm[1] : mm[0]); if (!mm[0]) tok.lastIndex++; } }
          else parts = s2.split(delim);
          if (!empty) parts = parts.filter(function (x) { return x !== ''; });
          setVal(r, f, fromMv(parts));
        });
        return rows;
      }
    };
  });
  cmd('mvcombine', function (args) {
    var opts = {}, s = stripOptions(args, ['delim'], opts), f = fieldList(s)[0];
    if (!f) throw SplError('mvcombine needs a field name, for example | mvcombine src_ip');
    return {
      run: function (rows, ctx) {
        var groups = new Map(), out = [];
        rows.forEach(function (r) {
          var key = Object.keys(r).filter(function (k) { return k !== f && k !== '_raw' && k !== '_time'; }).sort().map(function (k) { return k + '\u0002' + str(r[k]); }).join('\u0001');
          var g = groups.get(key);
          if (!g) { g = copyRow(r); g[f] = []; groups.set(key, g); out.push(g); }
          toMv(r[f]).forEach(function (v) { if (g[f].indexOf(v) < 0) g[f].push(v); });
        });
        out.forEach(function (g) { setVal(g, f, fromMv(g[f])); });
        ctx.shared = false;
        return out;
      }
    };
  });
  function numericFields(rows, ctx, list) {
    var keys = allKeys(rows, ctx).filter(function (k) { return k[0] !== '_'; });
    var cand = list.length ? expandFields(list, keys) : keys;
    return cand.filter(function (k) { return rows.some(function (r) { return num(r[k]) !== null; }); });
  }
  cmd('addtotals addcoltotals', function (args, name) {
    var opts = {}, s = stripOptions(args, ['row', 'col', 'labelfield', 'label', 'fieldname'], opts), list = fieldList(s);
    var doRow = name === 'addtotals' && bool(opts.row, true), doCol = name === 'addcoltotals' || bool(opts.col, false), total = opts.fieldname || 'Total', label = opts.label || 'Total';
    return {
      run: function (rows, ctx) {
        rows = rows.map(copyRow);
        var fields = numericFields(rows, ctx, list);
        if (doRow) {
          rows.forEach(function (r) { var t = 0, any = false; fields.forEach(function (f) { if (f === total) return; var n = num(r[f]); if (n !== null) { t += n; any = true; } }); if (any) r[total] = Number(t.toPrecision(15)); });
          if (ctx.mode === 'table') unionColumns(ctx, [total]);
        }
        if (doCol) {
          var o = {};
          numericFields(rows, ctx, list).forEach(function (f) { var t = 0; rows.forEach(function (r) { var n = num(r[f]); if (n !== null) t += n; }); o[f] = Number(t.toPrecision(15)); });
          if (opts.labelfield) { o[opts.labelfield] = label; if (ctx.mode === 'table') unionColumns(ctx, [opts.labelfield]); }
          rows.push(o);
        }
        ctx.shared = false;
        return rows;
      }
    };
  });
  function fieldAs(args, name, extra) {
    var opts = {}, s = stripOptions(args, extra || [], opts), t = fieldList(s);
    if (!t.length) throw SplError(name + ' needs a field name, for example | ' + name + ' bytes');
    var as = t.length >= 3 && t[1].toUpperCase() === 'AS' ? t[2] : null;
    return { f: t[0], as: as, opts: opts };
  }
  cmd('delta accum', function (args, name) {
    var p = fieldAs(args, name, ['p']), lag = p.opts.p ? Number(p.opts.p) : 1, dest = p.as || (name === 'delta' ? 'delta(' + p.f + ')' : p.f);
    return {
      run: function (rows, ctx) {
        rows = rows.map(copyRow);
        var hist = [], acc = 0;
        rows.forEach(function (r) {
          var n = num(r[p.f]);
          if (name === 'accum') { if (n !== null) { acc += n; r[dest] = Number(acc.toPrecision(15)); } return; }
          if (n !== null && hist.length >= lag && hist[hist.length - lag] !== null) r[dest] = Number((n - hist[hist.length - lag]).toPrecision(15));
          hist.push(n);
        });
        if (ctx.mode === 'table') unionColumns(ctx, [dest]);
        ctx.shared = false;
        return rows;
      }
    };
  });
  cmd('autoregress', function (args) {
    var p = fieldAs(args, 'autoregress', ['p']), rng = String(p.opts.p || '1').split('-').map(Number), lo = rng[0], hi = rng[1] || rng[0];
    if (!(lo >= 1) || !(hi >= lo)) throw SplError('autoregress p= takes a number or a range, for example p=1 or p=2-4');
    return {
      run: function (rows, ctx) {
        rows = rows.map(copyRow);
        var vals = rows.map(function (r) { return r[p.f]; }), names = [];
        for (var k = lo; k <= hi; k++) names.push(p.as && lo === hi ? p.as : p.f + '_p' + k);
        rows.forEach(function (r, i) { for (var k = lo; k <= hi; k++) { var v = vals[i - k]; if (i - k >= 0 && v !== undefined && v !== null) r[names[k - lo]] = v; } });
        if (ctx.mode === 'table') unionColumns(ctx, names);
        ctx.shared = false;
        return rows;
      }
    };
  });
  cmd('filldown', function (args) {
    var list = fieldList(args);
    return {
      run: function (rows, ctx) {
        rows = rows.map(copyRow);
        var fields = list.length ? expandFields(list, allKeys(rows, ctx)) : allKeys(rows, ctx).filter(function (k) { return k !== '_raw'; }), last = {};
        rows.forEach(function (r) { fields.forEach(function (f) { if (r[f] === undefined || r[f] === null || r[f] === '') { if (last[f] !== undefined) r[f] = last[f]; } else last[f] = r[f]; }); });
        ctx.shared = false;
        return rows;
      }
    };
  });
  cmd('transpose', function (args) {
    var opts = {}, s = stripOptions(args, ['column_name', 'header_field', 'include_empty'], opts), t = fieldList(s), n = t.length && /^\d+$/.test(t[0]) ? Number(t[0]) : 5;
    var cname = opts.column_name || 'column', hf = opts.header_field || null, inclEmpty = bool(opts.include_empty, true);
    return {
      run: function (rows, ctx) {
        var src = n > 0 ? rows.slice(0, n) : rows, keys = allKeys(rows, ctx).filter(function (k) { return k !== '_raw' && k !== hf && (k[0] !== '_' || k === '_time'); });
        var heads = src.map(function (r, i) { return hf && r[hf] !== undefined ? str(r[hf]) : 'row ' + (i + 1); });
        var out = [];
        keys.forEach(function (k) {
          var o = {}, any = false;
          o[cname] = k;
          src.forEach(function (r, i) { if (r[k] !== undefined && r[k] !== null) { o[heads[i]] = k === '_time' && typeof r[k] === 'number' ? fmtTime(r[k], false) : r[k]; any = true; } });
          if (any || inclEmpty) out.push(o);
        });
        ctx.mode = 'table'; ctx.columns = [cname].concat(heads); ctx.chart = null; ctx.shared = false;
        return out;
      }
    };
  });
  cmd('xyseries', function (args) {
    var opts = {}, s = stripOptions(args, ['grouped', 'sep', 'format'], opts), t = fieldList(s);
    if (t.length < 3) throw SplError('xyseries needs three fields: the row field, the column field and the value field, for example | xyseries src_ip action count');
    var x = t[0], yName = t[1], data = t.slice(2), sep = opts.sep !== undefined ? opts.sep : ': ';
    return {
      run: function (rows, ctx) {
        var byX = new Map(), cols = [];
        rows.forEach(function (r) {
          if (r[x] === undefined || r[x] === null || r[yName] === undefined || r[yName] === null) return;
          var xk = str(r[x]), o = byX.get(xk);
          if (!o) { o = {}; o[x] = r[x]; byX.set(xk, o); }
          data.forEach(function (d) {
            var col = data.length > 1 ? d + sep + str(r[yName]) : str(r[yName]);
            if (cols.indexOf(col) < 0) cols.push(col);
            if (r[d] !== undefined && r[d] !== null) o[col] = r[d];
          });
        });
        ctx.mode = 'table'; ctx.columns = [x].concat(cols); ctx.chart = null; ctx.shared = false;
        return Array.from(byX.values());
      }
    };
  });
  cmd('untable', function (args) {
    var t = fieldList(args);
    if (t.length !== 3) throw SplError('untable needs three field names: the row field, the name field and the value field, for example | untable _time sourcetype count');
    return {
      run: function (rows, ctx) {
        var out = [], keys = allKeys(rows, ctx).filter(function (k) { return k !== t[0] && k !== '_raw'; });
        rows.forEach(function (r) { keys.forEach(function (k) { if (r[k] === undefined || r[k] === null) return; var o = {}; o[t[0]] = r[t[0]]; o[t[1]] = k; o[t[2]] = r[k]; out.push(o); }); });
        ctx.mode = 'table'; ctx.columns = t.slice(); ctx.chart = null; ctx.shared = false;
        return out;
      }
    };
  });
  cmd('replace', function (args) {
    var parts = splitKeyword(args, 'IN'), pairs = [], toks = fieldList(parts[0]);
    for (var i = 0; i < toks.length; i += 3) {
      if (!toks[i + 1] || toks[i + 1].toUpperCase() !== 'WITH' || toks[i + 2] === undefined) throw SplError('replace needs the form: replace "old" WITH "new" IN field, for example | replace "4625" WITH "failed logon" IN EventCode');
      var from = toks[i], to = toks[i + 2];
      pairs.push({ re: new RegExp('^' + from.split('*').map(escRe).join('(.*)') + '$'), to: to, wild: from.indexOf('*') >= 0 });
    }
    var list = fieldList(parts[1]);
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        var fields = list.length ? expandFields(list, allKeys(rows, ctx)) : allKeys(rows, ctx).filter(function (k) { return k[0] !== '_'; });
        function rep(v) {
          var s2 = str(v);
          for (var j = 0; j < pairs.length; j++) { var m = pairs[j].re.exec(s2); if (m) { var g = 1; return pairs[j].to.replace(/\*/g, function () { return m[g++] || ''; }); } }
          return v;
        }
        rows.forEach(function (r) { fields.forEach(function (f) { var v = r[f]; if (v === undefined || v === null) return; r[f] = Array.isArray(v) ? v.map(rep) : rep(v); }); });
        return rows;
      }
    };
  });
  cmd('rangemap', function (args) {
    var opts = {}, re = /([A-Za-z_][\w]*)\s*=\s*("[^"]*"|[^\s,]+)/g, m, ranges = [], field = null, dflt = 'None';
    while ((m = re.exec(args))) {
      var k = m[1], v = unquote(m[2]);
      if (k.toLowerCase() === 'field') field = v;
      else if (k.toLowerCase() === 'default') dflt = v;
      else { var mm = /^(-?\d+(?:\.\d+)?)-(-?\d+(?:\.\d+)?)$/.exec(v); if (!mm) throw SplError('rangemap ranges use the form name=low-high, for example low=0-10 elevated=11-50 default=severe'); ranges.push({ name: k, lo: Number(mm[1]), hi: Number(mm[2]) }); }
    }
    if (!field) throw SplError('rangemap needs field=, for example | rangemap field=count low=0-10 elevated=11-50 default=severe');
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) { var n = num(r[field]), hit = []; if (n !== null) ranges.forEach(function (g) { if (n >= g.lo && n <= g.hi) hit.push(g.name); }); r.range = hit.length ? fromMv(hit) : dflt; });
        if (ctx.mode === 'table') unionColumns(ctx, ['range']);
        return rows;
      }
    };
  });
  cmd('fieldformat', function (args) { return CMDS.eval(args, 'eval'); });
  cmd('iplocation', function (args) {
    var opts = {}, s = stripOptions(args, ['prefix', 'allfields', 'lang'], opts), f = fieldList(s)[0];
    if (!f) throw SplError('iplocation needs an IP address field, for example | iplocation src_ip');
    var pre = opts.prefix || '', names = ['City', 'Country', 'Region', 'lat', 'lon'].concat(bool(opts.allfields, false) ? ['Continent', 'MetroCode', 'Timezone'] : []).map(function (n) { return pre + n; });
    return {
      run: function (rows, ctx) {
        if (rows.some(function (r) { return r[f] !== undefined; })) ctx.warnings.push('iplocation: Kestrel Search has no IP location database in this training environment, so ' + names.join(', ') + ' stay empty. Lab addresses are private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which have no location in a real geolocation database either.');
        if (ctx.mode === 'table') unionColumns(ctx, names);
        return rows;
      }
    };
  });
  function catalogBundles(ast) {
    return SIEM.catalog().bundles.filter(function (b) { return b.kind === 'events' && metaEval(ast, { index: b.index, sourcetype: b.sourcetype, source: b.source, hosts: b.hosts, hostsTruncated: b.hostsTruncated }) !== false; });
  }
  cmd('metadata', function (args) {
    var opts = {}, s = stripOptions(args, ['type', 'splunk_server', 'splunk_server_group', 'datatype'], opts), type = String(opts.type || '').toLowerCase();
    var key = { hosts: 'host', sources: 'source', sourcetypes: 'sourcetype' }[type];
    if (!key) throw SplError('metadata needs type=hosts, type=sources or type=sourcetypes, for example | metadata type=sourcetypes index=kestrel');
    var where = parseSearch(s.trim() || 'index=*');
    return {
      run: function (rows, ctx) {
        var g = new Map();
        catalogBundles(where.ast).forEach(function (b) {
          var vals = key === 'host' ? Object.keys(b.hostCounts || {}).map(function (h) { return [h, b.hostCounts[h]]; }) : [[b[key], b.count]];
          vals.forEach(function (v) {
            var o = g.get(v[0]);
            if (!o) { o = { firstTime: b.earliest, lastTime: b.latest, recentTime: b.latest, totalCount: 0, type: type }; o[key] = v[0]; g.set(v[0], o); }
            o.firstTime = Math.min(o.firstTime, b.earliest); o.lastTime = Math.max(o.lastTime, b.latest); o.recentTime = o.lastTime; o.totalCount += v[1];
          });
        });
        ctx.mode = 'table'; ctx.columns = ['firstTime', 'lastTime', 'recentTime', key, 'totalCount', 'type']; ctx.chart = null; ctx.shared = false;
        return Array.from(g.values()).sort(function (a, b) { return cmpAuto(a[key], b[key]); });
      }
    };
  });
  cmd('eventcount', function (args) {
    var opts = {}, s = stripOptions(args, ['summarize', 'report_size', 'list_vix'], opts), summarize = bool(opts.summarize, true), where = parseSearch(s.trim() || 'index=*');
    return {
      run: function (rows, ctx) {
        var g = new Map();
        catalogBundles(where.ast).forEach(function (b) { g.set(b.index, (g.get(b.index) || 0) + b.count); });
        ctx.mode = 'table'; ctx.chart = null; ctx.shared = false;
        if (summarize) { ctx.columns = ['count']; var t = 0; g.forEach(function (v) { t += v; }); return [{ count: t }]; }
        ctx.columns = ['count', 'index', 'server'];
        return Array.from(g.keys()).sort().map(function (k) { return { count: g.get(k), index: k, server: 'kestrel-search' }; });
      }
    };
  });
  cmd('fieldsummary', function (args) {
    var opts = {}, s = stripOptions(args, ['maxvals'], opts), list = fieldList(s), maxv = opts.maxvals !== undefined ? Number(opts.maxvals) : 100;
    return {
      run: function (rows, ctx) {
        var keys = allKeys(rows, ctx).filter(function (k) { return k !== '_raw'; });
        if (list.length) keys = expandFields(list, keys);
        var out = keys.map(function (k) {
          var c = 0, nc = 0, sum = 0, sq = 0, mn = null, mx = null, smin = null, smax = null, freq = new Map();
          rows.forEach(function (r) {
            var v = r[k];
            if (v === undefined || v === null) return;
            c++;
            toMv(v).forEach(function (x) {
              var sx = str(x), n = num(x);
              freq.set(sx, (freq.get(sx) || 0) + 1);
              if (n !== null) { nc++; sum += n; sq += n * n; mn = mn === null ? n : Math.min(mn, n); mx = mx === null ? n : Math.max(mx, n); }
              else { smin = smin === null || sx < smin ? sx : smin; smax = smax === null || sx > smax ? sx : smax; }
            });
          });
          var vals = Array.from(freq.entries()).sort(function (a, b) { return b[1] - a[1] || cmpAuto(a[0], b[0]); }).slice(0, maxv).map(function (e) { return { value: e[0], count: e[1] }; });
          var o = { field: k, count: c, distinct_count: freq.size, is_exact: 1, numeric_count: nc, values: JSON.stringify(vals) };
          if (nc) { o.max = mx; o.min = mn; o.mean = Number((sum / nc).toPrecision(15)); if (nc > 1) o.stdev = Number(Math.sqrt(Math.max(0, (sq - sum * sum / nc) / (nc - 1))).toPrecision(15)); }
          else { if (smax !== null) o.max = smax; if (smin !== null) o.min = smin; }
          return o;
        });
        ctx.mode = 'table'; ctx.columns = ['field', 'count', 'distinct_count', 'is_exact', 'max', 'mean', 'min', 'numeric_count', 'stdev', 'values']; ctx.chart = null; ctx.shared = false;
        return out;
      }
    };
  });
  cmd('addinfo', function () {
    return {
      run: function (rows, ctx) {
        rows = own(rows, ctx);
        rows.forEach(function (r) {
          r.info_min_time = ctx.earliest !== null && ctx.earliest !== undefined ? ctx.earliest : 0;
          r.info_max_time = ctx.latest !== null && ctx.latest !== undefined ? ctx.latest : '+Infinity';
          r.info_search_time = ctx.now;
          r.info_sid = 'kestrel_' + Math.floor(ctx.now);
        });
        if (ctx.mode === 'table') unionColumns(ctx, ['info_min_time', 'info_max_time', 'info_search_time', 'info_sid']);
        return rows;
      }
    };
  });
  cmd('uniq', function () {
    return {
      run: function (rows) {
        var prev = null;
        return rows.filter(function (r) { var k = JSON.stringify(r); if (k === prev) return false; prev = k; return true; });
      }
    };
  });

  function splitPipes(q) {
    var parts = [], cur = '', inQ = false;
    for (var i = 0; i < q.length; i++) {
      var c = q[i];
      if (inQ) {
        cur += c;
        if (c === '\\' && i + 1 < q.length) { cur += q[++i]; continue; }
        if (c === '"') inQ = false;
        continue;
      }
      if (c === '"') { inQ = true; cur += c; continue; }
      if (c === '`') throw SplError('Search macros (names in backticks) are not defined in Kestrel Search. Type the full search instead, for example index=kestrel sourcetype=kestrel:winauth.');
      if (c === '|') { parts.push(cur); cur = ''; continue; }
      cur += c;
    }
    if (inQ) throw SplError('A quoted string is missing its closing quote.');
    parts.push(cur);
    return parts;
  }

  function extractSubs(q) {
    var out = '', subs = [], inQ = false, depth = 0, start = -1;
    for (var i = 0; i < q.length; i++) {
      var c = q[i];
      if (inQ) {
        if (depth === 0) out += c;
        if (c === '\\' && i + 1 < q.length) { if (depth === 0) out += q[i + 1]; i++; continue; }
        if (c === '"') inQ = false;
        continue;
      }
      if (c === '"') { inQ = true; if (depth === 0) out += c; continue; }
      if (c === '[') { if (depth === 0) start = i; depth++; continue; }
      if (c === ']') {
        if (depth === 0) throw SplError('There is a ] without a matching [ in the search.');
        if (--depth === 0) { subs.push(q.slice(start + 1, i)); out += ' \u0001ks_sub_' + (subs.length - 1) + '\u0001 '; }
        continue;
      }
      if (depth === 0) out += c;
    }
    if (depth) throw SplError('A subsearch is missing its closing square bracket ].');
    return { text: out, subs: subs };
  }
  var SUB_CMDS = { join: 1, append: 1, appendcols: 1, appendpipe: 1 };
  function parse(q) {
    q = String(q === undefined || q === null ? '' : q).trim();
    if (!q) throw SplError('Type a search, for example index=kestrel sourcetype=kestrel:winauth EventCode=4625');
    if (q.indexOf('[') >= 0) {
      var ex = extractSubs(q);
      if (ex.subs.length) {
        var textSubs = {}, hasText = false;
        splitPipes(ex.text).forEach(function (p, i) {
          var m = /^\s*([A-Za-z_]\w*)/.exec(p), owned = i > 0 && m && SUB_CMDS[m[1].toLowerCase()];
          var mm, re = new RegExp(SUB_RE_G.source, 'g');
          while ((mm = re.exec(p))) if (!owned) { textSubs[mm[1]] = subSearch(ex.subs[Number(mm[1])]); hasText = true; }
        });
        var saved = CUR_SUBS, res;
        CUR_SUBS = ex.subs;
        try {
          if (!hasText) res = parseFlat(ex.text);
          else {
            res = parseFlat(ex.text.replace(SUB_RE_G, function (m0, n) { return textSubs[n] ? '*' : m0; }));
            res.deferred = { template: ex.text, subs: ex.subs, textSubs: textSubs };
          }
        } finally { CUR_SUBS = saved; }
        res.text = q;
        return res;
      }
    }
    var keep = CUR_SUBS;
    CUR_SUBS = null;
    try { return parseFlat(q); } finally { CUR_SUBS = keep; }
  }
  function parseFlat(q) {
    var parts = splitPipes(q), base = null, generating = false, cmds = [];
    var first = parts[0].trim();
    if (first === '') {
      if (parts.length < 2 || !parts[1].trim()) throw SplError('A search that starts with | needs a generating command such as inputlookup, tstats or makeresults.');
      generating = true;
      parts.shift();
    } else {
      if (/^search(\s|$)/i.test(first)) first = first.replace(/^search\s*/i, '');
      base = parseSearch(first);
      parts.shift();
    }
    parts.forEach(function (p, i) {
      p = p.trim();
      if (!p) throw SplError('There is an empty command after a pipe (|).');
      var m = /^([A-Za-z_]\w*)\s*([\s\S]*)$/.exec(p);
      if (!m) throw SplError('Cannot read the command "' + p + '".');
      var name = m[1].toLowerCase(), args = m[2];
      if (!CMDS[name]) {
        if (UNSUP[name]) throw SplError('Kestrel Search does not support the ' + name + ' command in this training environment.');
        throw SplError('Unknown search command "' + m[1] + '".');
      }
      if (generating && i === 0 && !GENERATING[name]) throw SplError('The ' + name + ' command cannot start a search. Start with a base search, or with | inputlookup, | tstats or | makeresults.');
      if (GENERATING[name] && !(generating && i === 0)) {
        if (name === 'inputlookup' && /\bappend\s*=\s*t/i.test(args)) {} else throw SplError('The ' + name + ' command must be the first command in the search, after a leading pipe: | ' + name + ' ...');
      }
      var c = CMDS[name](args, name);
      c.name = name;
      cmds.push(c);
    });
    var tw = generating && cmds[0].name === 'tstats' ? cmds[0].where : null;
    return {
      text: q,
      base: base,
      generating: generating,
      cmds: cmds,
      earliest: base ? base.earliest : tw ? tw.earliest : undefined,
      latest: base ? base.latest : tw ? tw.latest : undefined
    };
  }

  function resolveTime(parsed, opts) {
    var now = opts.now !== undefined && opts.now !== null ? opts.now : Date.now() / 1000;
    var e = opts.earliest !== undefined ? opts.earliest : null, l = opts.latest !== undefined ? opts.latest : null;
    if (typeof e === 'string') e = parseTimeModifier(e, now);
    if (typeof l === 'string') l = parseTimeModifier(l, now);
    if (parsed.earliest !== undefined) e = parseTimeModifier(parsed.earliest, now);
    if (parsed.latest !== undefined) l = parseTimeModifier(parsed.latest, now);
    if (e === 0) e = null;
    return { now: now, earliest: e, latest: l };
  }

  var DATE_RE = /\bdate_(hour|mday|minute|month|second|wday|year|zone)\b/;
  function withDateFields(ev) {
    var o = copyRow(ev), d = new Date(Math.round(ev._time * 1000));
    o.date_hour = String(d.getUTCHours()); o.date_mday = String(d.getUTCDate()); o.date_minute = String(d.getUTCMinutes());
    o.date_month = MONS_LONG[d.getUTCMonth()].toLowerCase(); o.date_second = String(d.getUTCSeconds()); o.date_wday = DAYS_LONG[d.getUTCDay()].toLowerCase();
    o.date_year = String(d.getUTCFullYear()); o.date_zone = '0';
    return o;
  }
  var SUBSEARCH_MAXOUT = 10000;
  function run(parsed, opts) {
    opts = opts || {};
    var t0 = Date.now();
    if (typeof parsed === 'string') parsed = parse(parsed);
    var warnings = [];
    if (parsed.deferred) {
      var d = parsed.deferred, texts = {};
      Object.keys(d.textSubs).forEach(function (n) {
        var res = run(d.textSubs[n], opts), rows0 = res.rows;
        res.warnings.forEach(function (w) { warnings.push(w); });
        if (rows0.length > SUBSEARCH_MAXOUT) { warnings.push('Subsearch produced ' + rows0.length + ' results, truncating to maxout ' + SUBSEARCH_MAXOUT + '.'); rows0 = rows0.slice(0, SUBSEARCH_MAXOUT); }
        texts[n] = formatRows(rows0);
      });
      var finalText = d.template.replace(SUB_RE_G, function (m0, n) { return texts[n] !== undefined ? ' ' + texts[n] + ' ' : m0; }), saved = CUR_SUBS, fin;
      CUR_SUBS = d.subs;
      try { fin = parseFlat(finalText); } finally { CUR_SUBS = saved; }
      fin.text = parsed.text;
      var out = run(fin, opts);
      out.warnings = warnings.concat(out.warnings);
      out.elapsed = (Date.now() - t0) / 1000;
      return out;
    }
    var tr = resolveTime(parsed, opts);
    var datasets = (opts.datasets || []).map(function (d) { return typeof d === 'string' ? SIEM.dataset(d) : d; });
    var ctx = {
      now: tr.now, earliest: tr.earliest, latest: tr.latest, datasets: datasets, warnings: warnings, mode: 'events', columns: null, chart: null, shared: true, scanned: 0,
      getLookup: function (name) {
        var lk = (opts.lookups && opts.lookups[name]) || SIEM.lookup(name);
        if (!lk) {
          var names = SIEM.lookupNames();
          throw SplError('The lookup table "' + name + '" does not exist' + (names.length ? '. Lookups loaded: ' + names.join(', ') + '.' : '.'));
        }
        return lk;
      },
      runSub: function (p) {
        var res = run(p, opts);
        res.warnings.forEach(function (w) { warnings.push(w); });
        ctx.scanned += res.scanned;
        return res;
      },
      child: function () {
        var c = {};
        for (var k in ctx) c[k] = ctx[k];
        c.chart = null;
        return c;
      }
    };
    var rows = [];
    if (!parsed.generating) {
      var match = compileMatch(parsed.base.ast), e = tr.earliest, l = tr.latest, dates = DATE_RE.test(parsed.text || '');
      if (dates) { var m0 = match; match = null; }
      datasets.forEach(function (ds) {
        if (!ds || ds.kind !== 'events') return;
        var mv = metaEval(parsed.base.ast, ds.meta);
        if (mv === false) return;
        if (e !== null && ds.maxTime < e) return;
        if (l !== null && ds.minTime >= l) return;
        var evs = ds.events;
        for (var i = 0; i < evs.length; i++) {
          var ev = evs[i], t = ev._time;
          if (e !== null && t < e) continue;
          if (l !== null && t >= l) continue;
          ctx.scanned++;
          if (dates) { var dv = withDateFields(ev); if (m0(dv)) rows.push(dv); }
          else if (match(ev)) rows.push(ev);
        }
      });
      if (dates) ctx.shared = false;
      if (datasets.length > 1) rows.sort(function (a, b) { return b._time - a._time; });
    }
    ctx.matched = rows.length;
    for (var k = 0; k < parsed.cmds.length; k++) rows = parsed.cmds[k].run(rows, ctx);
    var columns = null;
    if (ctx.mode === 'table') {
      var cols = (ctx.columns || []).slice(), seen = new Set(cols);
      for (var i = 0; i < rows.length; i++) for (var key in rows[i]) if (!seen.has(key) && key[0] !== '_') { seen.add(key); cols.push(key); }
      columns = cols;
    }
    return { rows: rows, mode: ctx.mode, columns: columns, chart: ctx.chart, earliest: tr.earliest, latest: tr.latest, now: tr.now, scanned: ctx.scanned, matched: ctx.matched, warnings: ctx.warnings, elapsed: (Date.now() - t0) / 1000 };
  }

  function plan(parsed, catalog, opts) {
    opts = opts || {};
    if (typeof parsed === 'string') parsed = parse(parsed);
    var tr = resolveTime(parsed, opts), ast = null, needEvents = true;
    if (parsed.generating) {
      var first = parsed.cmds[0];
      if (first.name === 'tstats') ast = first.where.ast;
      else needEvents = false;
    } else ast = parsed.base.ast;
    var bundles = (catalog && catalog.bundles) || [];
    var ds = !needEvents ? [] : bundles.filter(function (b) {
      if (b.kind !== 'events') return false;
      if (metaEval(ast, { index: b.index, sourcetype: b.sourcetype, source: b.source, hosts: b.hosts, hostsTruncated: b.hostsTruncated }) === false) return false;
      if (tr.earliest !== null && b.latest < tr.earliest) return false;
      if (tr.latest !== null && b.earliest >= tr.latest) return false;
      return true;
    });
    var names = [];
    parsed.cmds.forEach(function (c) { if (c.lookupName && names.indexOf(c.lookupName) < 0) names.push(c.lookupName); });
    var lks = bundles.filter(function (b) { return b.kind === 'lookup' && names.indexOf(b.lookup) >= 0; });
    var out = {
      datasets: ds.map(function (b) { return b.id; }),
      lookups: lks.map(function (b) { return b.id; }),
      missingLookups: names.filter(function (n) { return !lks.some(function (b) { return b.lookup === n; }); }),
      earliest: tr.earliest, latest: tr.latest, now: tr.now
    };
    var subs = [];
    if (parsed.deferred) Object.keys(parsed.deferred.textSubs).forEach(function (n) { subs.push(parsed.deferred.textSubs[n]); });
    parsed.cmds.forEach(function (c) { if (c.sub) subs.push(c.sub); });
    subs.forEach(function (sp) {
      var p2 = plan(sp, catalog, { now: tr.now, earliest: opts.earliest, latest: opts.latest });
      ['datasets', 'lookups', 'missingLookups'].forEach(function (k) { p2[k].forEach(function (x) { if (out[k].indexOf(x) < 0) out[k].push(x); }); });
    });
    return out;
  }

  function summarize(rows) {
    var info = new Map();
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      for (var k in r) {
        if (k === '_raw' || k === '_time') continue;
        var v = r[k];
        if (v === undefined || v === null) continue;
        var f = info.get(k);
        if (!f) { f = { name: k, count: 0, vals: new Set(), over: false, numeric: true }; info.set(k, f); }
        f.count++;
        if (!f.over) {
          var s = typeof v === 'string' ? v : str(v);
          if (!f.vals.has(s)) { if (f.vals.size < 100) f.vals.add(s); else f.over = true; }
        }
        if (f.numeric && num(v) === null) f.numeric = false;
      }
    }
    return Array.from(info.values()).map(function (f) { return { name: f.name, count: f.count, distinct: f.vals.size, distinctOver: f.over, numeric: f.numeric }; });
  }
  function topValues(rows, field, n) {
    var counts = new Map(), total = 0;
    rows.forEach(function (r) {
      var v = r[field];
      if (v === undefined || v === null) return;
      total++;
      toMv(v).forEach(function (x) { var s = str(x); counts.set(s, (counts.get(s) || 0) + 1); });
    });
    var list = Array.from(counts.entries()).map(function (e) { return { value: e[0], count: e[1], pct: total ? e[1] / total * 100 : 0 }; });
    list.sort(function (a, b) { return b.count - a.count || cmpAuto(a.value, b.value); });
    return { total: total, distinct: counts.size, values: list.slice(0, n || 10) };
  }
  function histogram(rows, e, l) {
    var lo = Infinity, hi = -Infinity;
    rows.forEach(function (r) { var t = r._time; if (typeof t === 'number') { if (t < lo) lo = t; if (t > hi) hi = t; } });
    var start = e !== null && e !== undefined && e > 0 ? e : lo, end = l !== null && l !== undefined ? l : hi + 1;
    if (!(start < Infinity) || !(end > -Infinity) || end <= start) return null;
    var span = autoSpan(end - start, 120), b0 = binTime(start, span), buckets = [], idx = new Map();
    for (var b = b0; b < end && buckets.length < 2000; b = nextBin(b, span)) { idx.set(b, buckets.length); buckets.push({ t: b, count: 0 }); }
    rows.forEach(function (r) { if (typeof r._time !== 'number') return; var k = idx.get(binTime(r._time, span)); if (k !== undefined) buckets[k].count++; });
    return { span: span, buckets: buckets, start: b0, end: end };
  }
  function quoteValue(v) {
    v = String(v);
    return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }

  function csvRecords(text, delim) {
    var recs = [], i = 0, n = text.length, d = delim || ',';
    while (i < n) {
      var st = i, cols = [], cell = '', inQ = false;
      for (;;) {
        if (i >= n) { cols.push(cell); break; }
        var c = text[i];
        if (inQ) {
          if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i += 2; continue; } inQ = false; i++; continue; }
          cell += c; i++; continue;
        }
        if (c === '"' && cell === '') { inQ = true; i++; continue; }
        if (c === d) { cols.push(cell); cell = ''; i++; continue; }
        if (c === '\n' || c === '\r') { cols.push(cell); break; }
        cell += c; i++;
      }
      var raw = text.slice(st, i);
      if (text[i] === '\r') i++;
      if (text[i] === '\n') i++;
      if (raw.trim() !== '') recs.push({ cols: cols, raw: raw });
    }
    return recs;
  }
  var NGINX_RE = /^(\S+) (\S+) (\S+) \[([^\]]+)\] "(\S+) (\S+?)(?: (HTTP\/[\d.]+))?" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;
  var RESERVED = { index: 1, sourcetype: 1, source: 1, host: 1, _time: 1, _raw: 1 };
  function addField(rec, k, v) {
    if (v === undefined || v === null || v === '') return;
    if (rec[k] === undefined) rec[k] = v;
    else if (Array.isArray(rec[k])) rec[k].push(v);
    else rec[k] = [rec[k], v];
  }
  function flatten(o, prefix, rec) {
    if (o === null || o === undefined) return;
    if (Array.isArray(o)) {
      o.forEach(function (el) {
        if (el !== null && typeof el === 'object') flatten(el, prefix + '{}', rec);
        else if (el !== null && el !== undefined) addField(rec, prefix + '{}', String(el));
      });
      return;
    }
    if (typeof o === 'object') {
      for (var k in o) {
        var key = prefix ? prefix + '.' + k : k, v = o[k];
        if (v === null || v === undefined) continue;
        if (typeof v === 'object') flatten(v, key, rec);
        else addField(rec, key, String(v));
      }
      return;
    }
    addField(rec, prefix || 'value', String(o));
  }
  function syslogFields(msg, rec) {
    var m;
    if ((m = /^(Failed|Accepted) (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)/.exec(msg))) {
      rec.action = m[1] === 'Failed' ? 'failure' : 'success'; rec.auth_method = m[2]; rec.user = m[4]; rec.src = m[5]; rec.src_port = m[6];
      if (m[3]) rec.invalid_user = 'true';
    } else if ((m = /^Invalid user (\S*) from (\S+)(?: port (\d+))?/.exec(msg))) {
      rec.action = 'failure'; rec.user = m[1]; rec.src = m[2]; if (m[3]) rec.src_port = m[3]; rec.invalid_user = 'true';
    } else if ((m = /^\s*(\S+) : (.*)$/.exec(msg)) && /COMMAND=/.test(msg)) {
      rec.user = m[1];
      m[2].split(' ; ').forEach(function (kv) { var j = kv.indexOf('='); if (j > 0) rec[kv.slice(0, j).trim()] = kv.slice(j + 1).trim(); });
    } else if ((m = /session (opened|closed) for user (\S+?)(?:\(|\s|$)/.exec(msg))) {
      rec.session = m[1]; rec.user = m[2];
    } else if ((m = /Disconnected from (?:invalid |authenticating )?user (\S+) (\S+) port (\d+)/.exec(msg))) {
      rec.user = m[1]; rec.src = m[2]; rec.src_port = m[3];
    }
    var re = /(\w[\w.]*)=([^\s;]+)/g, kv;
    while ((kv = re.exec(msg))) if (rec[kv[1]] === undefined && !RESERVED[kv[1]]) rec[kv[1]] = kv[2];
  }
  function records(spec) {
    var text = spec.text.replace(/^\uFEFF/, ''), fmt = spec.format, out = [];
    if (fmt === 'csv' || fmt === 'tsv') {
      var recs = csvRecords(text, spec.delimiter || (fmt === 'tsv' ? '\t' : ',')), header = recs.length ? recs[0].cols.map(function (h) { return h.trim(); }) : [];
      for (var i = 1; i < recs.length; i++) {
        var rec = {}, cols = recs[i].cols;
        for (var k = 0; k < header.length; k++) if (cols[k] !== undefined && cols[k] !== '') rec[header[k]] = cols[k];
        out.push({ raw: recs[i].raw, rec: rec });
      }
      out.header = header;
    } else if (fmt === 'nginx') {
      text.split(/\r?\n/).forEach(function (line) {
        if (!line.trim()) return;
        var m = NGINX_RE.exec(line), rec = {};
        if (m) {
          rec.clientip = m[1];
          if (m[2] !== '-') rec.ident = m[2];
          if (m[3] !== '-') rec.user = m[3];
          rec.timestamp = m[4];
          rec.method = m[5];
          rec.uri = m[6];
          var q = m[6].indexOf('?');
          rec.uri_path = q >= 0 ? m[6].slice(0, q) : m[6];
          if (q >= 0) rec.uri_query = m[6].slice(q + 1);
          var fileM = /\/([^\/]+)$/.exec(rec.uri_path);
          if (fileM) rec.file = fileM[1];
          if (m[7]) rec.version = m[7];
          rec.status = m[8];
          if (m[9] !== '-') rec.bytes = m[9];
          if (m[10] !== undefined) rec.referer = m[10];
          if (m[11] !== undefined) rec.useragent = m[11];
        }
        out.push({ raw: line, rec: rec });
      });
    } else if (fmt === 'json') {
      var obj = JSON.parse(text), list = Array.isArray(obj) ? obj : obj && Array.isArray(obj.Records) ? obj.Records : [obj];
      list.forEach(function (o) { var rec = {}; flatten(o, '', rec); out.push({ raw: JSON.stringify(o), rec: rec }); });
    } else if (fmt === 'jsonl') {
      text.split(/\r?\n/).forEach(function (line) {
        if (!line.trim()) return;
        var rec = {};
        flatten(JSON.parse(line), '', rec);
        out.push({ raw: line, rec: rec });
      });
    } else if (fmt === 'zeek') {
      var sep = '\t', fields = null, unset = '-', empty = '(empty)';
      text.split(/\r?\n/).forEach(function (line) {
        if (!line) return;
        if (line[0] === '#') {
          var hm = /^#(\w+)\s(.*)$/.exec(line);
          if (!hm) return;
          if (hm[1] === 'separator') sep = hm[2].replace(/\\x([0-9a-fA-F]{2})/g, function (m0, h) { return String.fromCharCode(parseInt(h, 16)); });
          else if (hm[1] === 'fields') fields = hm[2].split(sep);
          else if (hm[1] === 'unset_field') unset = hm[2];
          else if (hm[1] === 'empty_field') empty = hm[2];
          return;
        }
        if (!fields) return;
        var cols = line.split(sep), rec = {};
        fields.forEach(function (f, j) { var v = cols[j]; if (v !== undefined && v !== unset && v !== empty && v !== '') rec[f] = v; });
        out.push({ raw: line, rec: rec });
      });
    } else if (fmt === 'kv') {
      text.split(/\r?\n/).forEach(function (line) {
        if (!line.trim()) return;
        var rec = {}, re = /([A-Za-z_][\w.]*)=("([^"]*)"|\S+)/g, m;
        while ((m = re.exec(line))) rec[m[1]] = m[3] !== undefined ? m[3] : m[2];
        out.push({ raw: line, rec: rec });
      });
    } else if (fmt === 'syslog') {
      text.split(/\r?\n/).forEach(function (line) {
        if (!line.trim()) return;
        var m = /^([A-Za-z]{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([^\[:\s]+)(?:\[(\d+)\])?: ?(.*)$/.exec(line), rec = {};
        if (m) { rec.timestamp = m[1]; rec.syslog_host = m[2]; rec.process = m[3]; if (m[4]) rec.pid = m[4]; rec.message = m[5]; syslogFields(m[5], rec); }
        out.push({ raw: line, rec: rec });
      });
    } else throw new Error('Unknown format ' + fmt);
    return out;
  }
  function parseEvents(spec) {
    var recs = records(spec), events = [], bad = 0;
    var tf = spec.timeField || (spec.format === 'nginx' || spec.format === 'syslog' ? 'timestamp' : spec.format === 'zeek' ? 'ts' : 'timestamp');
    recs.forEach(function (r) {
      var rec = r.rec, t = parseTime(rec[tf], spec.timeFormat, spec.year);
      if (isNaN(t)) { bad++; return; }
      var ev = { _time: t, _raw: r.raw, index: spec.index, sourcetype: spec.sourcetype, source: spec.source, host: spec.host };
      var hv = spec.hostField ? rec[spec.hostField] : spec.format === 'syslog' ? rec.syslog_host : null;
      for (var k in rec) ev[RESERVED[k] ? 'extracted_' + k : k] = rec[k];
      if (hv !== undefined && hv !== null && hv !== '') ev.host = Array.isArray(hv) ? hv[0] : hv;
      if (!ev.host) ev.host = spec.host || 'unknown';
      events.push(ev);
    });
    var idx = events.map(function (e, i) { return i; });
    idx.sort(function (a, b) { return events[b]._time - events[a]._time || b - a; });
    events = idx.map(function (i) { return events[i]; });
    return { events: events, bad: bad };
  }
  function parseLookup(spec) {
    var recs = records(spec), fields = recs.header ? recs.header.slice() : [];
    var rows = recs.map(function (r) { return r.rec; });
    if (!recs.header) { var seen = new Set(); rows.forEach(function (r) { for (var k in r) if (!seen.has(k)) { seen.add(k); fields.push(k); } }); }
    return { fields: fields, rows: rows };
  }

  var SIEM = root.SOC_SIEM = root.SOC_SIEM || {};
  SIEM.sets = SIEM.sets || {};
  SIEM.parsed = SIEM.parsed || {};
  SIEM.base = SIEM.base || 'data/siem/';
  SIEM.register = function (spec) { SIEM.sets[spec.id] = spec; delete SIEM.parsed[spec.id]; };
  SIEM.catalog = function () { return root.SOC_SIEM_CATALOG || { bundles: [] }; };
  SIEM.entry = function (id) { return SIEM.catalog().bundles.filter(function (b) { return b.id === id; })[0] || null; };
  SIEM.entryForPath = function (path) { path = String(path).replace(/\\/g, '/'); return SIEM.catalog().bundles.filter(function (b) { return b.path === path; })[0] || null; };
  SIEM.dataset = function (id) {
    if (SIEM.parsed[id]) return SIEM.parsed[id];
    var spec = SIEM.sets[id];
    if (!spec) return null;
    var out = { id: id, kind: spec.kind || 'events', spec: spec };
    if (out.kind === 'events') {
      var p = parseEvents(spec), hosts = new Set(), lo = Infinity, hi = -Infinity;
      p.events.forEach(function (e) { hosts.add(e.host); if (e._time < lo) lo = e._time; if (e._time > hi) hi = e._time; });
      out.events = p.events;
      out.bad = p.bad;
      out.minTime = lo;
      out.maxTime = hi;
      var hl = Array.from(hosts);
      out.meta = { index: spec.index, sourcetype: spec.sourcetype, source: spec.source, hosts: hl };
    } else if (out.kind === 'lookup') {
      var l = parseLookup(spec);
      out.name = spec.lookup;
      out.fields = l.fields;
      out.rows = l.rows;
    } else out.text = spec.text;
    SIEM.parsed[id] = out;
    return out;
  };
  SIEM.lookup = function (name) {
    name = lookupName(name);
    for (var id in SIEM.sets) {
      var s = SIEM.sets[id];
      if (s.kind === 'lookup' && (s.lookup === name || (s.name && lookupName(s.name) === name))) return SIEM.dataset(id);
    }
    return null;
  };
  SIEM.lookupNames = function () { var out = []; for (var id in SIEM.sets) if (SIEM.sets[id].kind === 'lookup') out.push(SIEM.sets[id].lookup); return out.sort(); };
  SIEM.load = function (ids, cb) {
    var need = (ids || []).filter(function (id) { return !SIEM.sets[id]; });
    if (!need.length) { cb(null); return; }
    if (typeof document === 'undefined') {
      try { need.forEach(function (id) { require(SIEM.dir + '/' + id + '.js'); }); } catch (e) { cb(e); return; }
      cb(null);
      return;
    }
    var left = need.length, failed = [];
    need.forEach(function (id) {
      var s = document.createElement('script');
      s.src = SIEM.base + id + '.js';
      s.async = true;
      s.onload = function () { if (!SIEM.sets[id]) failed.push(id); done(); };
      s.onerror = function () { failed.push(id); done(); };
      document.head.appendChild(s);
    });
    function done() { if (--left === 0) cb(failed.length ? new Error('Could not load ' + failed.join(', ')) : null); }
  };

  root.SOC_SPL = {
    parse: parse, run: run, plan: plan, parseSearch: parseSearch, compileEval: compileEval,
    parseTime: parseTime, parseTimeModifier: parseTimeModifier, fmtTime: fmtTime, strftime: strftime, strptime: strptime,
    str: str, num: num, summarize: summarize, topValues: topValues, histogram: histogram, autoSpan: autoSpan, quoteValue: quoteValue,
    parseEvents: parseEvents, parseLookup: parseLookup, csvRecords: csvRecords, commands: Object.keys(CMDS).sort(), unsupported: UNSUPPORTED.slice()
  };
})(typeof window !== 'undefined' ? window : global);
