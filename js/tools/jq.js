(function () {
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};

  function JqError(msg, value) { this.message = msg; this.value = value; }
  function fail(msg) { throw new JqError(msg); }

  var OPS = ['?//', '//=', '|=', '+=', '-=', '*=', '/=', '%=', '==', '!=', '<=', '>=', '//', '..', '|', ',', '+', '-', '*', '/', '%', '=', '<', '>', '(', ')', '[', ']', '{', '}', ':', ';', '?', '.'];

  function lex(src, start, inInterp) {
    var i = start, toks = [], depth = 0;
    while (i < src.length) {
      var c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
      if (c === '"') { var s = lexString(src, i); toks.push({ t: 'str', parts: s.parts, pos: i }); i = s.end; continue; }
      if (c === '.' && /[A-Za-z_]/.test(src[i + 1] || '')) { var fm = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i + 1)); toks.push({ t: 'field', v: fm[0], pos: i }); i += 1 + fm[0].length; continue; }
      if (/[0-9]/.test(c)) { var nm = /^\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(src.slice(i)); toks.push({ t: 'num', v: parseFloat(nm[0]), pos: i }); i += nm[0].length; continue; }
      if (/[A-Za-z_]/.test(c)) { var id = /^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*/.exec(src.slice(i)); toks.push({ t: 'ident', v: id[0], pos: i }); i += id[0].length; continue; }
      if (c === '$') { var vm = /^\$(__loc__|[A-Za-z_][A-Za-z0-9_]*)/.exec(src.slice(i)); if (!vm) fail('syntax error: $ must be followed by a variable name, at position ' + i); toks.push({ t: 'var', v: vm[1], pos: i }); i += vm[0].length; continue; }
      if (c === '@') { var at = /^@[A-Za-z0-9_]+/.exec(src.slice(i)); if (!at) fail('syntax error: @ must be followed by a format name such as @csv, at position ' + i); toks.push({ t: 'format', v: at[0], pos: i }); i += at[0].length; continue; }
      if (c === "'") fail('syntax error: unexpected \' at position ' + i + '. jq strings use double quotes; single quotes are only shell quoting around the whole filter.');
      var op = null;
      for (var k = 0; k < OPS.length; k++) if (src.substr(i, OPS[k].length) === OPS[k]) { op = OPS[k]; break; }
      if (!op) fail('syntax error: unexpected character "' + c + '" at position ' + i);
      if (inInterp) {
        if (op === '(') depth++;
        else if (op === ')') { if (depth === 0) return { toks: toks, end: i + 1 }; depth--; }
      }
      toks.push({ t: 'op', v: op, pos: i });
      i += op.length;
    }
    if (inInterp) fail('syntax error: unterminated \\( in string interpolation');
    toks.push({ t: 'eof', pos: i });
    return { toks: toks, end: i };
  }

  function lexString(src, i) {
    var parts = [], buf = '';
    i++;
    while (i < src.length) {
      var c = src[i];
      if (c === '"') { if (buf || !parts.length) parts.push(buf); return { parts: parts, end: i + 1 }; }
      if (c === '\\') {
        var n = src[i + 1];
        if (n === '(') {
          if (buf) parts.push(buf);
          buf = '';
          var r = lex(src, i + 2, true);
          r.toks.push({ t: 'eof', pos: r.end });
          parts.push({ toks: r.toks });
          i = r.end;
          continue;
        }
        var map = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', '\\': '\\', '/': '/' };
        if (map.hasOwnProperty(n)) { buf += map[n]; i += 2; continue; }
        if (n === 'u' && /^[0-9a-fA-F]{4}$/.test(src.substr(i + 2, 4))) { buf += String.fromCharCode(parseInt(src.substr(i + 2, 4), 16)); i += 6; continue; }
        fail('syntax error: invalid escape \\' + (n || '') + ' in string at position ' + i);
      }
      buf += c; i++;
    }
    fail('syntax error: unterminated string (missing closing ")');
  }

  var KW = { 'if': 1, then: 1, elif: 1, 'else': 1, end: 1, as: 1, reduce: 1, foreach: 1, 'try': 1, 'catch': 1, and: 1, or: 1, def: 1, label: 1, 'import': 1, include: 1 };

  function parse(src) {
    var toks = lex(src, 0, false).toks;
    return parseToks(toks, src);
  }
  function parseToks(toks, src) {
    var p = 0;
    function peek() { return toks[p]; }
    function next() { return toks[p++]; }
    function isOp(v) { var t = toks[p]; return t.t === 'op' && t.v === v; }
    function isKw(v) { var t = toks[p]; return t.t === 'ident' && t.v === v; }
    function where(t) { return t.t === 'eof' ? 'at the end of the filter' : 'at position ' + t.pos; }
    function show(t) { return t.t === 'eof' ? 'end of filter' : t.t === 'str' ? 'a string' : t.t === 'field' ? '".' + t.v + '"' : t.t === 'var' ? '"$' + t.v + '"' : '"' + t.v + '"'; }
    function expectOp(v) {
      var t = next();
      if (t.t === 'op' && t.v === v) return t;
      fail('syntax error: unexpected ' + show(t) + ' ' + where(t) + ', expecting "' + v + '"');
    }
    function expectKw(v) {
      var t = next();
      if (t.t === 'ident' && t.v === v) return t;
      fail('syntax error: unexpected ' + show(t) + ' ' + where(t) + ', expecting "' + v + '"');
    }

    function parsePipe() {
      if (isKw('def')) fail('syntax error: def (defining your own functions) is not supported in Kestrel JSON Query');
      var lhs = parseComma();
      if (isKw('as')) {
        next();
        var v = next();
        if (v.t !== 'var') fail('syntax error: expecting a $variable after "as" ' + where(v) + ' (destructuring patterns are not supported)');
        expectOp('|');
        return { k: 'as', src: lhs, name: v.v, body: parsePipe() };
      }
      if (isOp('|')) { next(); return { k: 'pipe', a: lhs, b: parsePipe() }; }
      return lhs;
    }
    function parsePipeNoComma() {
      var lhs = parseAlt();
      if (isOp('|')) { next(); return { k: 'pipe', a: lhs, b: parsePipeNoComma() }; }
      return lhs;
    }
    function parseComma() {
      var a = parseAlt();
      while (isOp(',')) { next(); a = { k: 'comma', a: a, b: parseAlt() }; }
      return a;
    }
    function parseAlt() {
      var a = parseOr();
      var t = peek();
      if (t.t === 'op' && ['=', '|=', '+=', '-=', '*=', '/=', '%=', '//='].indexOf(t.v) >= 0) fail('assignment (' + t.v + ') is not supported in Kestrel JSON Query ' + where(t) + '. Build a new value instead, for example with {...}, map(...) or + {key: value}. If you meant a comparison, use ==.');
      if (isOp('//')) { next(); return { k: 'alt', a: a, b: parseAlt() }; }
      return a;
    }
    function parseOr() {
      var a = parseAnd();
      while (isKw('or')) { next(); a = { k: 'or', a: a, b: parseAnd() }; }
      return a;
    }
    function parseAnd() {
      var a = parseCmp();
      while (isKw('and')) { next(); a = { k: 'and', a: a, b: parseCmp() }; }
      return a;
    }
    function parseCmp() {
      var a = parseAdd(), t = peek();
      if (t.t === 'op' && ['==', '!=', '<', '<=', '>', '>='].indexOf(t.v) >= 0) {
        next();
        var b = parseAdd(), t2 = peek();
        if (t2.t === 'op' && ['==', '!=', '<', '<=', '>', '>='].indexOf(t2.v) >= 0) fail('syntax error: comparisons cannot be chained ' + where(t2) + '; combine them with and');
        return { k: 'cmp', op: t.v, a: a, b: b };
      }
      return a;
    }
    function parseAdd() {
      var a = parseMul();
      while (isOp('+') || isOp('-')) { var o = next().v; a = { k: 'arith', op: o, a: a, b: parseMul() }; }
      return a;
    }
    function parseMul() {
      var a = parseUnary();
      while (isOp('*') || isOp('/') || isOp('%')) { var o = next().v; a = { k: 'arith', op: o, a: a, b: parseUnary() }; }
      return a;
    }
    function parseUnary() {
      if (isOp('-')) { next(); return { k: 'neg', a: parsePostfix() }; }
      return parsePostfix();
    }
    function parsePostfix() {
      var t = parseTerm();
      for (;;) {
        var n = peek();
        if (n.t === 'field') { next(); t = { k: 'index', target: t, key: { k: 'lit', v: n.v } }; continue; }
        if (n.t === 'op' && n.v === '.' && toks[p + 1].t === 'str') { next(); var st = next(); t = { k: 'index', target: t, key: strNode(st) }; continue; }
        if (n.t === 'op' && n.v === '.' && toks[p + 1].t === 'op' && toks[p + 1].v === '[') { next(); continue; }
        if (n.t === 'op' && n.v === '[') { next(); t = bracket(t); continue; }
        if (n.t === 'op' && n.v === '?') { next(); t = { k: 'try', body: t, handler: null }; continue; }
        return t;
      }
    }
    function bracket(target) {
      if (isOp(']')) { next(); return { k: 'iter', target: target }; }
      if (isOp(':')) { next(); var hi = parsePipe(); expectOp(']'); return { k: 'slice', target: target, lo: null, hi: hi }; }
      var e = parsePipe();
      if (isOp(':')) {
        next();
        if (isOp(']')) { next(); return { k: 'slice', target: target, lo: e, hi: null }; }
        var h = parsePipe(); expectOp(']');
        return { k: 'slice', target: target, lo: e, hi: h };
      }
      expectOp(']');
      return { k: 'index', target: target, key: e };
    }
    function strNode(t, fmt) {
      var parts = t.parts.map(function (pt) { return typeof pt === 'string' ? pt : parseToks(pt.toks, src); });
      if (parts.length === 1 && typeof parts[0] === 'string') return { k: 'lit', v: parts[0] };
      return { k: 'interp', parts: parts, fmt: fmt || null };
    }
    function parseTerm() {
      var t = next();
      if (t.t === 'op') {
        if (t.v === '.') {
          if (peek().t === 'str') { var s = next(); return { k: 'index', target: { k: 'id' }, key: strNode(s) }; }
          return { k: 'id' };
        }
        if (t.v === '..') return { k: 'call', name: 'recurse', args: [] };
        if (t.v === '(') { var e = parsePipe(); expectOp(')'); return e; }
        if (t.v === '[') {
          if (isOp(']')) { next(); return { k: 'arr', body: null }; }
          var b = parsePipe(); expectOp(']'); return { k: 'arr', body: b };
        }
        if (t.v === '{') return parseObject();
        if (t.v === '-') return { k: 'neg', a: parsePostfix() };
        fail('syntax error: unexpected ' + show(t) + ' ' + where(t) + (t.v === '|' ? ' (nothing before the pipe)' : t.v === ')' || t.v === ']' || t.v === '}' ? ' (unbalanced brackets?)' : ''));
      }
      if (t.t === 'field') return { k: 'index', target: { k: 'id' }, key: { k: 'lit', v: t.v } };
      if (t.t === 'num') return { k: 'lit', v: t.v };
      if (t.t === 'str') return strNode(t);
      if (t.t === 'format') {
        if (peek().t === 'str') return strNode(next(), t.v);
        return { k: 'format', fmt: t.v };
      }
      if (t.t === 'var') return { k: 'var', name: t.v };
      if (t.t === 'ident') {
        if (t.v === 'if') return parseIf();
        if (t.v === 'try') {
          var body = parsePostfixOrTerm();
          var handler = null;
          if (isKw('catch')) { next(); handler = parsePostfixOrTerm(); }
          return { k: 'try', body: body, handler: handler };
        }
        if (t.v === 'reduce') {
          var srcT = parsePostfix();
          expectKw('as');
          var v = next();
          if (v.t !== 'var') fail('syntax error: expecting $name after "reduce ... as"');
          expectOp('(');
          var init = parsePipe(); expectOp(';');
          var upd = parsePipe(); expectOp(')');
          return { k: 'reduce', src: srcT, name: v.v, init: init, update: upd };
        }
        if (t.v === 'foreach' || t.v === 'label' || t.v === 'def' || t.v === 'import' || t.v === 'include') fail(t.v + ' is valid jq but not supported in Kestrel JSON Query');
        if (t.v === 'true') return { k: 'lit', v: true };
        if (t.v === 'false') return { k: 'lit', v: false };
        if (t.v === 'null') return { k: 'lit', v: null };
        if (KW[t.v]) fail('syntax error: unexpected keyword "' + t.v + '" ' + where(t));
        var args = [];
        if (isOp('(')) {
          next();
          args.push(parsePipe());
          while (isOp(';')) { next(); args.push(parsePipe()); }
          if (isOp(',') ) fail('syntax error ' + where(peek()) + ': function arguments are separated with ; not , (for example test("x"; "i"))');
          expectOp(')');
        }
        return { k: 'call', name: t.v, args: args, pos: t.pos };
      }
      fail('syntax error: unexpected ' + show(t) + ' ' + where(t));
    }
    function parsePostfixOrTerm() { return parsePostfix(); }
    function parseIf() {
      var cond = parsePipe(); expectKw('then');
      var then = parsePipe(), elifs = [], els = null;
      while (isKw('elif')) { next(); var c = parsePipe(); expectKw('then'); elifs.push([c, parsePipe()]); }
      if (isKw('else')) { next(); els = parsePipe(); }
      expectKw('end');
      return { k: 'if', cond: cond, then: then, elifs: elifs, els: els };
    }
    function parseObject() {
      var entries = [];
      if (isOp('}')) { next(); return { k: 'obj', entries: entries }; }
      for (;;) {
        var t = next(), key, val = null;
        if (t.t === 'ident') {
          key = { k: 'lit', v: t.v };
          if (isOp(':')) { next(); val = parseObjVal(); } else val = { k: 'index', target: { k: 'id' }, key: { k: 'lit', v: t.v } };
        } else if (t.t === 'var') {
          key = { k: 'lit', v: t.v };
          if (isOp(':')) { next(); val = parseObjVal(); } else val = { k: 'var', name: t.v };
        } else if (t.t === 'str') {
          key = strNode(t);
          if (isOp(':')) { next(); val = parseObjVal(); } else val = { k: 'index', target: { k: 'id' }, key: key };
        } else if (t.t === 'num') {
          fail('syntax error: object keys must be strings, not numbers ' + where(t) + '. Write "' + t.v + '" in quotes');
        } else if (t.t === 'op' && t.v === '(') {
          key = parsePipe(); expectOp(')'); expectOp(':'); val = parseObjVal();
        } else if (t.t === 'format') {
          key = { k: 'format', fmt: t.v }; expectOp(':'); val = parseObjVal();
        } else fail('syntax error in object: unexpected ' + show(t) + ' ' + where(t) + '. Keys are written as name, "name", $var or (expression)');
        entries.push({ key: key, val: val });
        var n = next();
        if (n.t === 'op' && n.v === '}') break;
        if (!(n.t === 'op' && n.v === ',')) fail('syntax error in object: unexpected ' + show(n) + ' ' + where(n) + ', expecting "," or "}"');
      }
      return { k: 'obj', entries: entries };
    }
    function parseObjVal() { return parsePipeNoComma(); }

    var ast = parsePipe();
    if (peek().t !== 'eof') {
      var t = peek();
      fail('syntax error: unexpected ' + show(t) + ' ' + where(t) + (t.t === 'op' && t.v === ')' ? ' (unbalanced parentheses)' : ' (missing | between two steps?)'));
    }
    return ast;
  }

  function typeOf(v) {
    if (v === null) return 'null';
    if (Array.isArray(v)) return 'array';
    return typeof v === 'object' ? 'object' : typeof v;
  }
  function brief(v) {
    var s = JSON.stringify(v);
    if (s === undefined) s = String(v);
    return s.length > 40 ? s.slice(0, 37) + '...' : s;
  }
  function desc(v) { return typeOf(v) + ' (' + brief(v) + ')'; }
  var ORDER = { 'null': 0, 'boolean': 1, number: 3, string: 4, array: 5, object: 6 };
  function rank(v) { if (v === false) return 1; if (v === true) return 2; return ORDER[typeOf(v)]; }
  function cmp(a, b) {
    var ra = rank(a), rb = rank(b);
    if (ra !== rb) return ra < rb ? -1 : 1;
    var t = typeOf(a);
    if (t === 'number') return a < b ? -1 : a > b ? 1 : 0;
    if (t === 'string') return a < b ? -1 : a > b ? 1 : 0;
    if (t === 'array') {
      for (var i = 0; i < Math.min(a.length, b.length); i++) { var c = cmp(a[i], b[i]); if (c) return c; }
      return a.length - b.length < 0 ? -1 : a.length > b.length ? 1 : 0;
    }
    if (t === 'object') {
      var ka = Object.keys(a).sort(), kb = Object.keys(b).sort(), ck = cmp(ka, kb);
      if (ck) return ck;
      for (var j = 0; j < ka.length; j++) { var cv = cmp(a[ka[j]], b[ka[j]]); if (cv) return cv; }
      return 0;
    }
    return 0;
  }
  function truthy(v) { return v !== null && v !== false; }
  function clone(v) { return v === null || typeof v !== 'object' ? v : JSON.parse(JSON.stringify(v)); }

  function add(a, b) {
    if (a === null) return b;
    if (b === null) return a;
    var ta = typeOf(a), tb = typeOf(b);
    if (ta === 'number' && tb === 'number') return a + b;
    if (ta === 'string' && tb === 'string') return a + b;
    if (ta === 'array' && tb === 'array') return a.concat(b);
    if (ta === 'object' && tb === 'object') { var o = {}, k; for (k in a) o[k] = a[k]; for (k in b) o[k] = b[k]; return o; }
    fail(desc(a) + ' and ' + desc(b) + ' cannot be added');
  }
  function deepMerge(a, b) {
    var o = {}, k;
    for (k in a) o[k] = a[k];
    for (k in b) o[k] = typeOf(o[k]) === 'object' && typeOf(b[k]) === 'object' ? deepMerge(o[k], b[k]) : b[k];
    return o;
  }
  function arith(op, a, b) {
    if (op === '+') return add(a, b);
    var ta = typeOf(a), tb = typeOf(b);
    if (op === '-') {
      if (ta === 'number' && tb === 'number') return a - b;
      if (ta === 'array' && tb === 'array') return a.filter(function (x) { return !b.some(function (y) { return cmp(x, y) === 0; }); });
      fail(desc(a) + ' and ' + desc(b) + ' cannot be subtracted');
    }
    if (op === '*') {
      if (ta === 'number' && tb === 'number') return a * b;
      if (ta === 'string' && tb === 'number' || ta === 'number' && tb === 'string') { var s = ta === 'string' ? a : b, n = ta === 'number' ? a : b; return n <= 0 ? null : new Array(Math.ceil(n) + 1).join(s); }
      if (ta === 'object' && tb === 'object') return deepMerge(a, b);
      fail(desc(a) + ' and ' + desc(b) + ' cannot be multiplied');
    }
    if (op === '/') {
      if (ta === 'number' && tb === 'number') { if (b === 0) fail(desc(a) + ' and ' + desc(b) + ' cannot be divided because the divisor is zero'); return a / b; }
      if (ta === 'string' && tb === 'string') return a.split(b);
      fail(desc(a) + ' and ' + desc(b) + ' cannot be divided');
    }
    if (ta === 'number' && tb === 'number') { var bi = Math.trunc(b); if (bi === 0) fail(desc(a) + ' and ' + desc(b) + ' cannot be divided because the divisor is zero'); return Math.trunc(a) % bi; }
    fail(desc(a) + ' and ' + desc(b) + ' cannot be divided');
  }

  function index(v, k) {
    var tv = typeOf(v), tk = typeOf(k);
    if (v === null) { if (tk === 'string' || tk === 'number' || tk === 'null') return null; }
    if (tv === 'object' && tk === 'string') return Object.prototype.hasOwnProperty.call(v, k) ? v[k] : null;
    if (tv === 'array' && tk === 'number') { var i = Math.floor(k); if (i < 0) i += v.length; return i >= 0 && i < v.length ? v[i] : null; }
    if (tv === 'array' && tk === 'array') { var out = []; for (var s = 0; s + k.length <= v.length; s++) { var okk = true; for (var j = 0; j < k.length; j++) if (cmp(v[s + j], k[j]) !== 0) { okk = false; break; } if (okk) out.push(s); } return out; }
    if (tk === 'string') fail('Cannot index ' + tv + ' with "' + k + '"');
    fail('Cannot index ' + tv + ' with ' + tk);
  }
  function iterate(v) {
    if (Array.isArray(v)) return v.slice();
    if (typeOf(v) === 'object') return Object.keys(v).map(function (k) { return v[k]; });
    fail('Cannot iterate over ' + (v === null ? 'null' : desc(v)));
  }

  function fmtValue(fmt, v) {
    var t = typeOf(v);
    switch (fmt) {
      case '@text': return t === 'string' ? v : JSON.stringify(v);
      case '@json': return JSON.stringify(v);
      case '@csv':
      case '@tsv':
        if (t !== 'array') fail(desc(v) + ' cannot be ' + fmt.slice(1) + '-formatted, only an array can be');
        return v.map(function (x) {
          var tx = typeOf(x);
          if (tx === 'array' || tx === 'object') fail(desc(x) + ' is not valid in a ' + fmt.slice(1) + ' row');
          if (x === null) return '';
          if (tx === 'string') return fmt === '@csv' ? '"' + x.replace(/"/g, '""') + '"' : x.replace(/\\/g, '\\\\').replace(/\t/g, '\\t').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
          return String(x);
        }).join(fmt === '@csv' ? ',' : '\t');
      case '@html': return (t === 'string' ? v : JSON.stringify(v)).replace(/[<>&'"]/g, function (c) { return { '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&#39;', '"': '&quot;' }[c]; });
      case '@uri': return utf8bytes(t === 'string' ? v : JSON.stringify(v)).map(function (b) { var ch = String.fromCharCode(b); return /[A-Za-z0-9\-_.~]/.test(ch) ? ch : '%' + (b < 16 ? '0' : '') + b.toString(16).toUpperCase(); }).join('');
      case '@sh':
        var q = function (x) { var tx = typeOf(x); if (tx === 'array' || tx === 'object') fail(desc(x) + ' can not be escaped for shell'); return tx === 'string' ? "'" + x.replace(/'/g, "'\\''") + "'" : String(x); };
        return t === 'array' ? v.map(q).join(' ') : q(v);
      case '@base64': return b64enc(utf8bytes(t === 'string' ? v : JSON.stringify(v)));
      case '@base64d': if (t !== 'string') fail(desc(v) + ' is not valid base64 data'); return utf8str(b64dec(v));
    }
    fail(fmt + ' is not a valid format');
  }
  function utf8bytes(s) { var b = [], e = unescape(encodeURIComponent(s)); for (var i = 0; i < e.length; i++) b.push(e.charCodeAt(i)); return b; }
  function utf8str(b) { var s = String.fromCharCode.apply(null, b); try { return decodeURIComponent(escape(s)); } catch (e) { return s; } }
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64enc(b) {
    var o = '', i;
    for (i = 0; i + 2 < b.length; i += 3) { var n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2]; o += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63]; }
    if (b.length - i === 1) { var n1 = b[i] << 16; o += B64[n1 >> 18] + B64[(n1 >> 12) & 63] + '=='; }
    else if (b.length - i === 2) { var n2 = (b[i] << 16) | (b[i + 1] << 8); o += B64[n2 >> 18] + B64[(n2 >> 12) & 63] + B64[(n2 >> 6) & 63] + '='; }
    return o;
  }
  function b64dec(s) {
    s = s.replace(/[^A-Za-z0-9+\/]/g, '');
    var out = [], buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) { buf = ((buf << 6) | B64.indexOf(s[i])) & 0xFFFFFF; bits += 6; if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); } }
    return out;
  }
  function tostring(v) { return typeof v === 'string' ? v : JSON.stringify(v); }

  function reFlags(flags) {
    var f = typeof flags === 'string' ? flags : '', g = false, js = '';
    for (var i = 0; i < f.length; i++) {
      var c = f[i];
      if (c === 'g') g = true;
      else if (c === 'i') js += 'i';
      else if (c === 's') js += 's';
      else if ('xnlp'.indexOf(c) < 0) fail(f + ' is not a valid modifier string');
    }
    return { g: g, js: js };
  }
  function mkRe(re, flags, needG) {
    if (typeof re !== 'string') fail(desc(re) + ' cannot be matched, as it is not a string');
    var f = reFlags(flags);
    try { return { re: new RegExp(re, f.js + (needG || f.g ? 'g' : '')), g: f.g }; }
    catch (e) { fail(re + ' (at offset 0) is not a valid regex: ' + String(e.message).replace(/^Invalid regular expression: /, '')); }
  }
  function matchObjs(input, re, flags, forceG) {
    if (typeof input !== 'string') fail(desc(input) + ' cannot be matched, as it is not a string');
    var R = mkRe(re, flags, true), out = [], m, src = re, groupNames = [];
    for (var i = 0, gi = 0, cls = false; i < src.length; i++) {
      var c = src[i];
      if (c === '\\') { i++; continue; }
      if (cls) { if (c === ']') cls = false; continue; }
      if (c === '[') { cls = true; continue; }
      if (c === '(') {
        if (src[i + 1] !== '?') groupNames[++gi] = null;
        else if (src[i + 2] === '<' && src[i + 3] !== '=' && src[i + 3] !== '!') { groupNames[++gi] = /^\(\?<([^>]+)>/.exec(src.slice(i))[1]; }
      }
    }
    while ((m = R.re.exec(input)) !== null) {
      var caps = [];
      for (var g = 1; g < m.length; g++) caps.push({ offset: m[g] == null ? -1 : input.indexOf(m[g], m.index), length: m[g] == null ? 0 : m[g].length, string: m[g] == null ? null : m[g], name: groupNames[g] || null });
      out.push({ offset: m.index, length: m[0].length, string: m[0], captures: caps });
      if (m[0] === '') R.re.lastIndex++;
      if (!(R.g || forceG)) break;
    }
    return out;
  }
  function captureObj(mo) { var o = {}; mo.captures.forEach(function (c) { if (c.name) o[c.name] = c.string; }); return o; }

  function isoDate(sec) {
    if (typeof sec !== 'number') fail('strftime/1 requires parsed datetime inputs');
    var d = new Date(Math.floor(sec) * 1000), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + 'T' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds()) + 'Z';
  }
  function fromIso(s) {
    if (typeof s !== 'string') fail('strptime/1 requires string inputs and arguments');
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/.exec(s);
    if (!m) fail('date "' + s + '" does not match format "%Y-%m-%dT%H:%M:%SZ"');
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
  }

  function sortByKeys(arr, keys) {
    var idx = arr.map(function (v, i) { return { v: v, k: keys[i], i: i }; });
    idx.sort(function (a, b) { return cmp(a.k, b.k) || a.i - b.i; });
    return idx;
  }

  function Ctx(opts) { this.steps = 0; this.warnings = []; this.limit = (opts && opts.maxSteps) || 2000000; }
  Ctx.prototype.tick = function () { if (++this.steps > this.limit) fail('stopped: the filter did too much work (possible endless loop, for example range with a huge number)'); };
  Ctx.prototype.warn = function (key, w) { this.wkeys = this.wkeys || {}; if (!this.wkeys[key] && this.warnings.length < 5) { this.wkeys[key] = 1; this.warnings.push(w); } };

  function ev(n, input, env, C) {
    C.tick();
    switch (n.k) {
      case 'id': return [input];
      case 'lit': return [n.v];
      case 'pipe': { var out = []; ev(n.a, input, env, C).forEach(function (v) { push(out, ev(n.b, v, env, C)); }); return out; }
      case 'comma': return ev(n.a, input, env, C).concat(ev(n.b, input, env, C));
      case 'as': {
        var o2 = [];
        ev(n.src, input, env, C).forEach(function (v) { var e2 = Object.create(env); e2['$' + n.name] = v; push(o2, ev(n.body, input, e2, C)); });
        return o2;
      }
      case 'var': {
        if (n.name === '__loc__') return [{ file: '<filter>', line: 1 }];
        if (n.name === 'ENV') return [{}];
        if (!(('$' + n.name) in env)) fail('$' + n.name + ' is not defined');
        return [env['$' + n.name]];
      }
      case 'index': {
        var r = [];
        ev(n.target, input, env, C).forEach(function (t) { ev(n.key, input, env, C).forEach(function (k) { r.push(index(t, k)); }); });
        return r;
      }
      case 'slice': {
        var rs = [];
        ev(n.target, input, env, C).forEach(function (t) {
          var los = n.lo ? ev(n.lo, input, env, C) : [null], his = n.hi ? ev(n.hi, input, env, C) : [null];
          los.forEach(function (lo) { his.forEach(function (hi) {
            if (t === null) { rs.push(null); return; }
            var tt = typeOf(t);
            if (tt !== 'array' && tt !== 'string') fail('Cannot index ' + tt + ' with object');
            var len = t.length, a = lo === null ? 0 : lo, b = hi === null ? len : hi;
            if (a < 0) a = Math.max(0, len + a); if (b < 0) b = Math.max(0, len + b);
            rs.push(t.slice(Math.floor(a), Math.ceil(b)));
          }); });
        });
        return rs;
      }
      case 'iter': { var ri = []; ev(n.target, input, env, C).forEach(function (t) { push(ri, iterate(t)); }); return ri; }
      case 'arr': return [n.body ? ev(n.body, input, env, C) : []];
      case 'obj': {
        var acc = [{}];
        n.entries.forEach(function (e) {
          var keys = e.key.k === 'format' ? [e.key.fmt] : ev(e.key, input, env, C), vals = ev(e.val, input, env, C), nacc = [];
          acc.forEach(function (o) { keys.forEach(function (k) {
            if (typeof k !== 'string') fail('Object keys must be strings: cannot use ' + desc(k) + ' as object key');
            vals.forEach(function (v) { var c = {}; for (var kk in o) c[kk] = o[kk]; c[k] = v; nacc.push(c); });
          }); });
          acc = nacc;
        });
        return acc;
      }
      case 'interp': {
        var res = [''];
        n.parts.forEach(function (pt) {
          if (typeof pt === 'string') { res = res.map(function (s) { return s + pt; }); return; }
          var vals = ev(pt, input, env, C), nr = [];
          res.forEach(function (s) { vals.forEach(function (v) { nr.push(s + (n.fmt ? fmtValue(n.fmt, v) : tostring(v))); }); });
          res = nr;
        });
        return res;
      }
      case 'format': return [fmtValue(n.fmt, input)];
      case 'neg': return ev(n.a, input, env, C).map(function (v) { if (typeof v !== 'number') fail(desc(v) + ' cannot be negated'); return -v; });
      case 'arith': {
        var ra = [], bs = ev(n.b, input, env, C);
        ev(n.a, input, env, C).forEach(function (a) { bs.forEach(function (b) { ra.push(arith(n.op, a, b)); }); });
        return ra;
      }
      case 'cmp': {
        var rc = [], cb = ev(n.b, input, env, C);
        ev(n.a, input, env, C).forEach(function (a) { cb.forEach(function (b) {
          if (n.op !== '==' && n.op !== '!=' && ((typeof a === 'string' && typeof b === 'number') || (typeof a === 'number' && typeof b === 'string'))) C.warn('strnum', 'You compared a string with a number (' + brief(a) + ' ' + n.op + ' ' + brief(b) + '). jq does not convert types: every string sorts after every number, so "0" >= 10 is true. Convert first with tonumber.');
          if ((n.op === '==' || n.op === '!=') && ((typeof a === 'string' && typeof b === 'number') || (typeof a === 'number' && typeof b === 'string')) && String(a) === String(b)) C.warn('streq', 'You compared ' + brief(a) + ' with ' + brief(b) + ': one is a string and one is a number, so they are never equal. Quote the number or use tonumber.');
          var c = cmp(a, b);
          rc.push(n.op === '==' ? c === 0 : n.op === '!=' ? c !== 0 : n.op === '<' ? c < 0 : n.op === '<=' ? c <= 0 : n.op === '>' ? c > 0 : c >= 0);
        }); });
        return rc;
      }
      case 'and': case 'or': {
        var rl = [];
        ev(n.a, input, env, C).forEach(function (a) {
          if (n.k === 'and' && !truthy(a)) { rl.push(false); return; }
          if (n.k === 'or' && truthy(a)) { rl.push(true); return; }
          ev(n.b, input, env, C).forEach(function (b) { rl.push(truthy(b)); });
        });
        return rl;
      }
      case 'alt': {
        var good = [];
        try { ev(n.a, input, env, C).forEach(function (v) { if (truthy(v)) good.push(v); }); } catch (e) { if (!(e instanceof JqError)) throw e; }
        return good.length ? good : ev(n.b, input, env, C);
      }
      case 'if': {
        var ro = [];
        ev(n.cond, input, env, C).forEach(function (c) {
          if (truthy(c)) { push(ro, ev(n.then, input, env, C)); return; }
          for (var i = 0; i < n.elifs.length; i++) {
            var conds = ev(n.elifs[i][0], input, env, C);
            if (conds.some(truthy)) { push(ro, ev(n.elifs[i][1], input, env, C)); return; }
          }
          push(ro, n.els ? ev(n.els, input, env, C) : [input]);
        });
        return ro;
      }
      case 'try': {
        try { return ev(n.body, input, env, C); }
        catch (e) {
          if (!(e instanceof JqError)) throw e;
          if (e.isBreak) throw e;
          return n.handler ? ev(n.handler, e.value !== undefined ? e.value : e.message, env, C) : [];
        }
      }
      case 'reduce': {
        var accs = ev(n.init, input, env, C);
        ev(n.src, input, env, C).forEach(function (v) {
          var e2 = Object.create(env); e2['$' + n.name] = v;
          var nxt = [];
          accs.forEach(function (a) { push(nxt, ev(n.update, a, e2, C)); });
          accs = nxt.length ? [nxt[nxt.length - 1]] : [null];
        });
        return accs;
      }
      case 'call': return call(n, input, env, C);
    }
    fail('internal: unknown node ' + n.k);
  }
  function push(a, b) { for (var i = 0; i < b.length; i++) a.push(b[i]); }
  function one(n, input, env, C) { return ev(n, input, env, C); }

  function needArr(v, fn) { if (!Array.isArray(v)) fail('Cannot ' + fn + ' ' + desc(v) + (fn === 'sort' || /_by$/.test(fn) ? ', as it is not an array' : '')); return v; }
  function needStr(v, fn) { if (typeof v !== 'string') fail(desc(v) + ' cannot be ' + fn + ', as it is not a string'); return v; }

  function keyed(fn, n, input, env, C) {
    if (!Array.isArray(input)) fail('Cannot index ' + typeOf(input) + ' with number' + (input === null ? ' (' + fn + ' needs an array; the input is null)' : ''));
    return input.map(function (x) { return ev(n.args[0], x, env, C); });
  }

  function call(n, input, env, C) {
    var A = n.args, name = n.name + '/' + A.length, arg = function (i, inp) { return ev(A[i], inp === undefined ? input : inp, env, C); };
    var each = function (i, f) { var out = []; arg(i).forEach(function (v) { push(out, f(v)); }); return out; };
    switch (name) {
      case 'empty/0': return [];
      case 'not/0': return [!truthy(input)];
      case 'error/0': throw new JqError(typeof input === 'string' ? input : JSON.stringify(input) + ' (not a string)', input);
      case 'error/1': return each(0, function (m) { throw new JqError(typeof m === 'string' ? m : JSON.stringify(m), m); });
      case 'length/0': {
        var t = typeOf(input);
        if (t === 'null') return [0];
        if (t === 'boolean') fail(desc(input) + ' has no length');
        if (t === 'number') return [Math.abs(input)];
        if (t === 'object') return [Object.keys(input).length];
        return [input.length];
      }
      case 'utf8bytelength/0': return [utf8bytes(needStr(input, 'measured')).length];
      case 'keys/0': case 'keys_unsorted/0':
        if (Array.isArray(input)) return [input.map(function (_, i) { return i; })];
        if (typeOf(input) !== 'object') fail(desc(input) + ' has no keys');
        return [n.name === 'keys' ? Object.keys(input).sort() : Object.keys(input)];
      case 'values/0': return input === null ? [] : [input];
      case 'has/1': return each(0, function (k) {
        if (typeOf(input) === 'object' && typeof k === 'string') return [Object.prototype.hasOwnProperty.call(input, k)];
        if (Array.isArray(input) && typeof k === 'number') return [k >= 0 && k < input.length];
        fail('Cannot check whether ' + typeOf(input) + ' has a ' + typeOf(k) + ' key');
      });
      case 'in/1': return each(0, function (o) { return call({ name: 'has', args: [{ k: 'lit', v: input }] }, o, env, C); });
      case 'contains/1': return each(0, function (b) { return [contains(input, b)]; });
      case 'inside/1': return each(0, function (b) { return [contains(b, input)]; });
      case 'select/1': return arg(0).filter(truthy).map(function () { return input; });
      case 'map/1': { var mo = []; iterate(input).forEach(function (x) { push(mo, arg(0, x)); }); return [mo]; }
      case 'map_values/1': {
        if (Array.isArray(input)) return [input.map(function (x) { var r = arg(0, x); return r.length ? r[0] : undefined; }).filter(function (x) { return x !== undefined; })];
        if (typeOf(input) !== 'object') fail('Cannot iterate over ' + desc(input));
        var mv = {}; Object.keys(input).forEach(function (k) { var r = arg(0, input[k]); if (r.length) mv[k] = r[0]; });
        return [mv];
      }
      case 'add/0': { if (input === null) return [null]; var it = iterate(input), s = null; it.forEach(function (x) { s = add(s, x); }); return [s]; }
      case 'any/0': return [iterate(input).some(truthy)];
      case 'all/0': return [iterate(input).every(truthy)];
      case 'any/1': return [iterate(input).some(function (x) { return arg(0, x).some(truthy); })];
      case 'all/1': return [iterate(input).every(function (x) { return arg(0, x).every(truthy); })];
      case 'any/2': return [arg(0).some(function (x) { return arg(1, x).some(truthy); })];
      case 'all/2': return [arg(0).every(function (x) { return arg(1, x).every(truthy); })];
      case 'IN/1': return [arg(0).some(function (x) { return cmp(x, input) === 0; })];
      case 'isempty/1': return [arg(0).length === 0];
      case 'range/1': return each(0, function (m) { var o = []; for (var i = 0; i < m; i++) { C.tick(); o.push(i); } return o; });
      case 'range/2': { var o2 = []; arg(0).forEach(function (a) { arg(1).forEach(function (b) { for (var i = a; i < b; i++) { C.tick(); o2.push(i); } }); }); return o2; }
      case 'range/3': { var o3 = []; arg(0).forEach(function (a) { arg(1).forEach(function (b) { arg(2).forEach(function (s) { if (s > 0) for (var i = a; i < b; i += s) { C.tick(); o3.push(i); } else if (s < 0) for (var j = a; j > b; j += s) { C.tick(); o3.push(j); } }); }); }); return o3; }
      case 'floor/0': case 'ceil/0': case 'round/0': case 'sqrt/0': case 'fabs/0': case 'abs/0':
        if (typeof input !== 'number') fail(desc(input) + ' number required');
        return [{ floor: Math.floor, ceil: Math.ceil, round: Math.round, sqrt: Math.sqrt, fabs: Math.abs, abs: Math.abs }[n.name](input)];
      case 'pow/2': { var po = []; arg(0).forEach(function (a) { arg(1).forEach(function (b) { po.push(Math.pow(a, b)); }); }); return po; }
      case 'log/0': return [Math.log(input)];
      case 'tostring/0': return [tostring(input)];
      case 'tonumber/0':
        if (typeof input === 'number') return [input];
        if (typeof input === 'string' && /^\s*-?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*$/.test(input)) return [parseFloat(input)];
        fail('Cannot parse ' + JSON.stringify(input) + ' as a number');
      case 'type/0': return [typeOf(input)];
      case 'ascii_downcase/0': return [needStr(input, 'lower-cased').replace(/[A-Z]/g, function (c) { return c.toLowerCase(); })];
      case 'ascii_upcase/0': return [needStr(input, 'upper-cased').replace(/[a-z]/g, function (c) { return c.toUpperCase(); })];
      case 'trim/0': return [needStr(input, 'trimmed').trim()];
      case 'ltrim/0': return [needStr(input, 'trimmed').replace(/^\s+/, '')];
      case 'rtrim/0': return [needStr(input, 'trimmed').replace(/\s+$/, '')];
      case 'explode/0': return [Array.from(needStr(input, 'exploded')).map(function (c) { return c.codePointAt(0); })];
      case 'implode/0': return [needArr(input, 'implode').map(function (c) { return String.fromCodePoint(c); }).join('')];
      case 'ltrimstr/1': return each(0, function (s) { return [typeof input === 'string' && typeof s === 'string' && input.indexOf(s) === 0 ? input.slice(s.length) : input]; });
      case 'rtrimstr/1': return each(0, function (s) { return [typeof input === 'string' && typeof s === 'string' && s.length && input.slice(-s.length) === s ? input.slice(0, -s.length) : input]; });
      case 'startswith/1': return each(0, function (s) { if (typeof input !== 'string' || typeof s !== 'string') fail('startswith() requires string inputs'); return [input.indexOf(s) === 0]; });
      case 'endswith/1': return each(0, function (s) { if (typeof input !== 'string' || typeof s !== 'string') fail('endswith() requires string inputs'); return [s.length === 0 || input.slice(-s.length) === s]; });
      case 'split/1': return each(0, function (s) { if (typeof input !== 'string' || typeof s !== 'string') fail('split input and separator must be strings'); return [s === '' ? Array.from(input) : input.split(s)]; });
      case 'split/2': { var sp = []; arg(0).forEach(function (re) { arg(1).forEach(function (fl) { var R = mkRe(re, fl, true); sp.push(needStr(input, 'split').split(R.re)); }); }); return sp; }
      case 'join/1': return each(0, function (sep) {
        if (!Array.isArray(input)) fail('Cannot iterate over ' + desc(input));
        return [input.map(function (x) { var t = typeOf(x); if (t === 'array' || t === 'object') fail('Cannot join with ' + t); return x === null ? '' : String(x); }).join(sep)];
      });
      case 'index/1': case 'rindex/1': case 'indices/1': return each(0, function (s) {
        if (input === null) return [null];
        var idx = [];
        if (typeof input === 'string') { if (typeof s !== 'string') fail('Cannot determine indices of ' + typeOf(s) + ' in a string'); if (s !== '') for (var i = input.indexOf(s); i >= 0; i = input.indexOf(s, i + 1)) idx.push(i); }
        else if (Array.isArray(input)) idx = index(input, Array.isArray(s) ? s : [s]);
        else fail('Cannot determine indices in ' + desc(input));
        if (n.name === 'indices') return [idx];
        return [idx.length ? (n.name === 'index' ? idx[0] : idx[idx.length - 1]) : null];
      });
      case 'test/1': case 'test/2': case 'match/1': case 'match/2': case 'capture/1': case 'capture/2': case 'scan/1': case 'scan/2': {
        var outm = [];
        arg(0).forEach(function (re) {
          var fls = A.length > 1 ? arg(1) : [null];
          fls.forEach(function (fl) {
            if (n.name === 'test') { var R = mkRe(re, fl, false); needStrM(input); R.re.lastIndex = 0; outm.push(R.re.test(input)); return; }
            var ms = matchObjs(input, re, fl, n.name === 'scan');
            if (n.name === 'match') push(outm, ms);
            else if (n.name === 'capture') push(outm, ms.map(captureObj));
            else push(outm, ms.map(function (m) { return m.captures.length ? m.captures.map(function (c) { return c.string; }) : m.string; }));
          });
        });
        return outm;
      }
      case 'sub/2': case 'sub/3': case 'gsub/2': case 'gsub/3': {
        var outs = [];
        arg(0).forEach(function (re) {
          var fls = A.length > 2 ? arg(2) : [null];
          fls.forEach(function (fl) {
            var ms = matchObjs(input, re, (fl || '') + (n.name === 'gsub' ? 'g' : ''), false);
            var results = [''], last = 0;
            ms.forEach(function (m) {
              var pre = input.slice(last, m.offset), reps = arg(1, captureObj(m)), nr = [];
              results.forEach(function (r) { reps.forEach(function (rep) { if (typeof rep !== 'string') fail(desc(rep) + ' cannot be added to a string'); nr.push(r + pre + rep); }); });
              results = nr; last = m.offset + m.length;
            });
            push(outs, results.map(function (r) { return r + input.slice(last); }));
          });
        });
        return outs;
      }
      case 'ascii/0': return [String.fromCharCode(input)];
      case 'tojson/0': return [JSON.stringify(input)];
      case 'fromjson/0': try { return [JSON.parse(needStr(input, 'parsed'))]; } catch (e) { if (e instanceof JqError) throw e; fail(String(e.message) + ' (while parsing ' + brief(input) + ')'); }
      case 'todate/0': case 'todateiso8601/0': return [isoDate(input)];
      case 'fromdate/0': case 'fromdateiso8601/0': return [fromIso(input)];
      case 'reverse/0': if (input === null) return [[]]; if (typeof input === 'string') return [Array.from(input).reverse().join('')]; return [needArr(input, 'reverse').slice().reverse()];
      case 'sort/0': return [needArr(input, 'sort').slice().sort(cmp)];
      case 'sort_by/1': { var ks = keyed('sort_by', n, input, env, C); return [sortByKeys(input, ks).map(function (x) { return x.v; })]; }
      case 'group_by/1': {
        var kg = keyed('group_by', n, input, env, C), sg = sortByKeys(input, kg), groups = [];
        sg.forEach(function (x, i) { if (i && cmp(x.k, sg[i - 1].k) === 0) groups[groups.length - 1].push(x.v); else groups.push([x.v]); });
        return [groups];
      }
      case 'unique/0': { var su = needArr(input, 'sort').slice().sort(cmp); return [su.filter(function (x, i) { return !i || cmp(x, su[i - 1]) !== 0; })]; }
      case 'unique_by/1': { var ku = keyed('unique_by', n, input, env, C), sb = sortByKeys(input, ku); return [sb.filter(function (x, i) { return !i || cmp(x.k, sb[i - 1].k) !== 0; }).map(function (x) { return x.v; })]; }
      case 'min/0': case 'max/0': { var arr = needArr(input, n.name); if (!arr.length) return [null]; var best = arr[0]; arr.forEach(function (x) { var c = cmp(x, best); if (n.name === 'min' ? c < 0 : c >= 0) best = x; }); return [best]; }
      case 'min_by/1': case 'max_by/1': {
        var kb = keyed(n.name, n, input, env, C); if (!input.length) return [null];
        var bi = 0; kb.forEach(function (k, i) { var c = cmp(k, kb[bi]); if (n.name === 'min_by' ? c < 0 : c >= 0) bi = i; });
        return [input[bi]];
      }
      case 'flatten/0': case 'flatten/1': {
        var depth = A.length ? arg(0)[0] : 1e9;
        if (depth < 0) fail('flatten depth must not be negative');
        var fl = function (a, d) { var o = []; a.forEach(function (x) { if (Array.isArray(x) && d > 0) push(o, fl(x, d - 1)); else o.push(x); }); return o; };
        return [fl(needArr(input, 'flatten'), depth)];
      }
      case 'first/0': return [index(input, 0)];
      case 'last/0': return [index(input, -1)];
      case 'nth/1': return each(0, function (i) { return [index(input, i)]; });
      case 'first/1': { var f1 = arg(0); return f1.length ? [f1[0]] : []; }
      case 'last/1': { var l1 = arg(0); return l1.length ? [l1[l1.length - 1]] : []; }
      case 'nth/2': return each(0, function (i) { var r = arg(1); return i < r.length ? [r[i]] : []; });
      case 'limit/2': return each(0, function (m) { return m <= 0 ? [] : arg(1).slice(0, m); });
      case 'until/2': { var u = input, guard = 0; while (!arg(0, u).some(truthy)) { var nx = arg(1, u); u = nx[nx.length - 1]; if (++guard > 100000) fail('until: too many iterations'); } return [u]; }
      case 'recurse/0': { var rv = []; (function walk(v) { C.tick(); rv.push(v); var t = typeOf(v); if (t === 'array' || t === 'object') iterate(v).forEach(walk); })(input); return rv; }
      case 'recurse/1': { var rr = []; (function walk(v, d) { if (d > 1000) fail('recurse: too deep'); C.tick(); rr.push(v); var nx; try { nx = arg(0, v); } catch (e) { if (e instanceof JqError) nx = []; else throw e; } nx.forEach(function (x) { walk(x, d + 1); }); })(input, 0); return rr; }
      case 'walk/1': {
        var walkFn = function (v) {
          var t = typeOf(v), nv = v;
          if (t === 'array') nv = v.map(walkFn);
          else if (t === 'object') { nv = {}; Object.keys(v).forEach(function (k) { nv[k] = walkFn(v[k]); }); }
          var r = arg(0, nv); return r.length ? r[r.length - 1] : null;
        };
        return [walkFn(input)];
      }
      case 'to_entries/0': if (typeOf(input) !== 'object') fail(desc(input) + ' has no keys'); return [Object.keys(input).map(function (k) { return { key: k, value: input[k] }; })];
      case 'from_entries/0': {
        var fo = {};
        needArr(input, 'iterate over').forEach(function (e) {
          var k = e.key !== undefined ? e.key : e.k !== undefined ? e.k : e.name !== undefined ? e.name : e.Name !== undefined ? e.Name : e.Key !== undefined ? e.Key : e.K;
          var v = e.value !== undefined ? e.value : e.v !== undefined ? e.v : e.Value;
          if (k === undefined || k === null) fail('Cannot use null (null) as object key');
          fo[typeof k === 'string' ? k : JSON.stringify(k)] = v === undefined ? null : v;
        });
        return [fo];
      }
      case 'with_entries/1': {
        var ents = call({ name: 'to_entries', args: [] }, input, env, C)[0], mapped = [];
        ents.forEach(function (e) { push(mapped, arg(0, e)); });
        return call({ name: 'from_entries', args: [] }, mapped, env, C);
      }
      case 'getpath/1': return each(0, function (pth) { var v = input; for (var i = 0; i < pth.length; i++) { if (v === null) return [null]; v = index(v, pth[i]); } return [v]; });
      case 'del/1': {
        var paths = simplePaths(A[0], input, env, C), copy = clone(input);
        paths.sort(function (a, b) { return cmp(b, a); }).forEach(function (pth) {
          var parent = copy;
          for (var i = 0; i < pth.length - 1; i++) { if (parent === null) return; parent = index(parent, pth[i]); }
          if (parent === null || parent === undefined) return;
          var last = pth[pth.length - 1];
          if (Array.isArray(parent) && typeof last === 'number') parent.splice(last < 0 ? parent.length + last : last, 1);
          else if (typeOf(parent) === 'object' && typeof last === 'string') delete parent[last];
          else fail('Cannot delete field at ' + typeOf(last) + ' index of ' + typeOf(parent));
        });
        return [copy];
      }
      case 'nulls/0': return input === null ? [input] : [];
      case 'booleans/0': return typeof input === 'boolean' ? [input] : [];
      case 'numbers/0': return typeof input === 'number' ? [input] : [];
      case 'strings/0': return typeof input === 'string' ? [input] : [];
      case 'arrays/0': return Array.isArray(input) ? [input] : [];
      case 'objects/0': return typeOf(input) === 'object' ? [input] : [];
      case 'iterables/0': return Array.isArray(input) || typeOf(input) === 'object' ? [input] : [];
      case 'scalars/0': return Array.isArray(input) || typeOf(input) === 'object' ? [] : [input];
      case 'env/0': return [{}];
      case 'input_filename/0': return [null];
      case 'splits/1': case 'splits/2': return call({ name: 'split', args: A.length === 1 ? [A[0], { k: 'lit', v: null }] : A }, input, env, C).reduce(function (a, b) { return a.concat(b); }, []);
      case 'tostream/0': case 'input/0': case 'inputs/0': case 'now/0': case 'path/1': case 'paths/0': case 'setpath/2': case 'foreach/0':
        fail(n.name + ' is valid jq but not supported in Kestrel JSON Query' + (n.name === 'inputs' || n.name === 'input' ? '; turn on Slurp (-s) to get every input in one array instead' : ''));
    }
    var known = BUILTIN_NAMES.filter(function (b) { return b.split('/')[0] === n.name; });
    if (known.length) fail(n.name + '/' + A.length + ' is not defined. ' + n.name + ' takes ' + known.map(function (b) { var k = +b.split('/')[1]; return k === 0 ? 'no arguments' : k + ' argument' + (k > 1 ? 's separated by ;' : ''); }).join(' or ') + '.');
    fail(n.name + '/' + A.length + ' is not defined');
  }
  function needStrM(v) { if (typeof v !== 'string') fail(desc(v) + ' cannot be matched, as it is not a string'); }
  var BUILTIN_NAMES = ['empty/0', 'not/0', 'error/0', 'error/1', 'length/0', 'utf8bytelength/0', 'keys/0', 'keys_unsorted/0', 'values/0', 'has/1', 'in/1', 'contains/1', 'inside/1', 'select/1', 'map/1', 'map_values/1', 'add/0', 'any/0', 'any/1', 'any/2', 'all/0', 'all/1', 'all/2', 'IN/1', 'isempty/1', 'range/1', 'range/2', 'range/3', 'floor/0', 'ceil/0', 'round/0', 'sqrt/0', 'fabs/0', 'abs/0', 'pow/2', 'log/0', 'tostring/0', 'tonumber/0', 'type/0', 'ascii_downcase/0', 'ascii_upcase/0', 'trim/0', 'ltrim/0', 'rtrim/0', 'explode/0', 'implode/0', 'ltrimstr/1', 'rtrimstr/1', 'startswith/1', 'endswith/1', 'split/1', 'split/2', 'join/1', 'index/1', 'rindex/1', 'indices/1', 'test/1', 'test/2', 'match/1', 'match/2', 'capture/1', 'capture/2', 'scan/1', 'scan/2', 'sub/2', 'sub/3', 'gsub/2', 'gsub/3', 'ascii/0', 'tojson/0', 'fromjson/0', 'todate/0', 'todateiso8601/0', 'fromdate/0', 'fromdateiso8601/0', 'reverse/0', 'sort/0', 'sort_by/1', 'group_by/1', 'unique/0', 'unique_by/1', 'min/0', 'max/0', 'min_by/1', 'max_by/1', 'flatten/0', 'flatten/1', 'first/0', 'last/0', 'nth/1', 'first/1', 'last/1', 'nth/2', 'limit/2', 'until/2', 'recurse/0', 'recurse/1', 'walk/1', 'to_entries/0', 'from_entries/0', 'with_entries/1', 'getpath/1', 'del/1', 'nulls/0', 'booleans/0', 'numbers/0', 'strings/0', 'arrays/0', 'objects/0', 'iterables/0', 'scalars/0', 'env/0', 'splits/1', 'splits/2'];

  var UNSUPPORTED = ['tostream/0', 'input/0', 'inputs/0', 'now/0', 'path/1', 'paths/0', 'setpath/2'];
  function validate(n) {
    if (!n || typeof n !== 'object') return;
    if (Array.isArray(n)) { n.forEach(validate); return; }
    if (n.k === 'call') {
      var sig = n.name + '/' + n.args.length;
      if (BUILTIN_NAMES.indexOf(sig) < 0 && UNSUPPORTED.indexOf(sig) < 0) {
        var known = BUILTIN_NAMES.filter(function (b) { return b.split('/')[0] === n.name; });
        if (known.length) fail(sig + ' is not defined. ' + n.name + ' takes ' + known.map(function (b) { var k = +b.split('/')[1]; return k === 0 ? 'no arguments' : k + ' argument' + (k > 1 ? 's separated by ;' : ''); }).join(' or ') + '.');
        fail(sig + ' is not defined');
      }
    }
    for (var k in n) if (k !== 'k' && n[k] && typeof n[k] === 'object') validate(n[k]);
  }

  function simplePaths(n, input, env, C) {
    if (n.k === 'comma') return simplePaths(n.a, input, env, C).concat(simplePaths(n.b, input, env, C));
    if (n.k === 'id') return [[]];
    if (n.k === 'index') {
      var bases = simplePaths(n.target, input, env, C), out = [];
      bases.forEach(function (b) { ev(n.key, input, env, C).forEach(function (k) { out.push(b.concat([k])); }); });
      return out;
    }
    if (n.k === 'iter') {
      var bs = simplePaths(n.target, input, env, C), o2 = [];
      bs.forEach(function (b) { var v = input; for (var i = 0; i < b.length; i++) v = index(v, b[i]); if (Array.isArray(v)) v.forEach(function (_, i) { o2.push(b.concat([i])); }); else if (typeOf(v) === 'object') Object.keys(v).forEach(function (k) { o2.push(b.concat([k])); }); });
      return o2;
    }
    if (n.k === 'call' && n.name === 'select' && n.args.length === 1) return ev(n.args[0], input, env, C).some(truthy) ? [[]] : [];
    if (n.k === 'pipe') {
      var first = simplePaths(n.a, input, env, C), o3 = [];
      first.forEach(function (pfx) { var v = input; for (var i = 0; i < pfx.length; i++) v = index(v, pfx[i]); simplePaths(n.b, v, env, C).forEach(function (s) { o3.push(pfx.concat(s)); }); });
      return o3;
    }
    fail('Invalid path expression in del(): use paths such as .key, .[0], .a.b or .[] | select(...)');
  }

  function contains(a, b) {
    var ta = typeOf(a), tb = typeOf(b);
    if (ta !== tb) fail(desc(a) + ' and ' + desc(b) + ' cannot have their containment checked');
    if (ta === 'string') return a.indexOf(b) >= 0;
    if (ta === 'array') return b.every(function (y) { return a.some(function (x) { return typeOf(x) === typeOf(y) && contains(x, y); }); });
    if (ta === 'object') return Object.keys(b).every(function (k) { return Object.prototype.hasOwnProperty.call(a, k) && typeOf(a[k]) === typeOf(b[k]) && contains(a[k], b[k]); });
    return cmp(a, b) === 0;
  }

  function parseInputs(text) {
    var s = String(text == null ? '' : text);
    if (!s.trim()) return [];
    var lineAt = function (pos) { var k = 1; for (var q = 0; q < pos; q++) if (s.charCodeAt(q) === 10) k++; return k; };
    try { var one = [JSON.parse(s)]; one.ends = [lineAt(s.replace(/\s+$/, '').length)]; return one; } catch (e) {}
    var out = [], i = 0, n = s.length;
    out.ends = [];
    while (i < n) {
      while (i < n && /\s/.test(s[i])) i++;
      if (i >= n) break;
      var start = i, depth = 0, inStr = false;
      if (s[i] === '{' || s[i] === '[') {
        for (; i < n; i++) {
          var c = s[i];
          if (inStr) { if (c === '\\') i++; else if (c === '"') inStr = false; continue; }
          if (c === '"') inStr = true;
          else if (c === '{' || c === '[') depth++;
          else if (c === '}' || c === ']') { depth--; if (depth === 0) { i++; break; } }
        }
      } else if (s[i] === '"') { i++; for (; i < n; i++) { if (s[i] === '\\') i++; else if (s[i] === '"') { i++; break; } } }
      else { while (i < n && !/[\s{\["]/.test(s[i])) i++; }
      var chunk = s.slice(start, i);
      try { out.push(JSON.parse(chunk)); out.ends.push(lineAt(i)); }
      catch (e2) {
        var line = s.slice(0, start).split('\n').length;
        var m = /position (\d+)/.exec(e2.message), extra = '';
        if (m) { var abs = start + (+m[1]); line = s.slice(0, abs).split('\n').length; extra = ', column ' + (abs - s.lastIndexOf('\n', abs - 1)); }
        var err = new JqError(String(e2.message).replace(/ in JSON at position \d+.*$/, '').replace(/^JSON\.parse: /, '').replace(/\s*\(line \d+ column \d+\)$/, '') + ' at line ' + line + (extra || ', column 0'));
        err.inputError = true; err.line = line;
        throw err;
      }
    }
    return out;
  }

  function prepFilter(f) {
    var notes = [], opts = {}, s = String(f == null ? '' : f).trim();
    var m = /^jq\s+((?:-{1,2}[A-Za-z-]+\s+)*)([\s\S]*)$/.exec(s);
    if (m) {
      (m[1].match(/-{1,2}[A-Za-z-]+/g) || []).forEach(function (fl) {
        var SH = { r: 'raw', c: 'compact', s: 'slurp', j: 'raw', n: 'nullin', R: 'rawin', S: 'sortkeys' }, LG = { '--raw-output': 'raw', '--compact-output': 'compact', '--slurp': 'slurp', '--null-input': 'nullin', '--raw-input': 'rawin', '--sort-keys': 'sortkeys', '--join-output': 'raw' };
        if (/^-[a-zA-Z]+$/.test(fl)) fl.slice(1).split('').forEach(function (c) { if (SH[c]) opts[SH[c]] = true; });
        else if (LG[fl]) opts[LG[fl]] = true;
      });
      s = m[2].trim();
      var fileM = /^(['"])([\s\S]*)\1\s+[\w.\/-]+$/.exec(s);
      if (fileM) { s = fileM[1] + fileM[2] + fileM[1]; notes.push('Ignored the file name at the end: the input box is the input.'); }
      notes.push('Read the jq command line: ' + (Object.keys(opts).length ? 'set ' + Object.keys(opts).map(function (k) { return { raw: '-r', compact: '-c', slurp: '-s', nullin: '-n', rawin: '-R', sortkeys: '-S' }[k]; }).join(' ') + ' and ' : '') + 'used the quoted filter.');
    }
    if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") { s = s.slice(1, -1); notes.push('Removed the single quotes around the filter (they are shell quoting, not part of jq).'); }
    return { filter: s, opts: opts, notes: notes };
  }

  function runJq(filter, inputText, opts) {
    opts = opts || {};
    var pf = prepFilter(filter), o = {};
    ['raw', 'compact', 'slurp', 'nullin', 'rawin', 'sortkeys'].forEach(function (k) { o[k] = pf.opts[k] != null ? pf.opts[k] : !!opts[k]; });
    var result = { outputs: [], text: '', notes: pf.notes, warnings: [], opts: o, filter: pf.filter };
    var ast, inputs, ends;
    try { ast = parse(pf.filter.trim() === '' ? '.' : pf.filter); validate(ast); }
    catch (e) { if (!(e instanceof JqError)) throw e; result.error = 'jq: error: ' + e.message + ' at <top-level>, line 1:\n' + pf.filter + '\njq: 1 compile error'; result.kind = 'compile'; result.explain = explain(e.message, 'compile'); return result; }
    if (o.nullin) { inputs = [null]; ends = [0]; }
    else if (o.rawin) {
      var txt = String(inputText == null ? '' : inputText);
      if (o.slurp) { inputs = [txt]; ends = [txt.split('\n').length]; }
      else { inputs = txt.replace(/\n$/, '').split('\n'); if (!txt) inputs = []; ends = inputs.map(function (_, k) { return k + 1; }); }
    } else {
      try { inputs = parseInputs(inputText); ends = inputs.ends || []; }
      catch (e) { if (!(e instanceof JqError)) throw e; result.error = 'jq: parse error: ' + e.message; result.kind = 'input'; result.explain = explain(e.message, 'input'); return result; }
      if (o.slurp) { ends = [ends.length ? ends[ends.length - 1] : 0]; inputs = [inputs]; }
    }
    var C = new Ctx(opts);
    for (var i = 0; i < inputs.length; i++) {
      try { push(result.outputs, ev(ast, inputs[i], {}, C)); }
      catch (e) {
        if (!(e instanceof JqError)) { if (e instanceof RangeError) e = new JqError('the filter recursed too deeply'); else throw e; }
        result.error = 'jq: error (at <stdin>:' + (ends[i] != null ? ends[i] : 0) + '): ' + e.message;
        result.kind = 'runtime'; result.explain = explain(e.message, 'runtime');
        break;
      }
      if (result.outputs.length > 20000) { result.error = 'Stopped after 20,000 outputs.'; break; }
    }
    result.warnings = C.warnings;
    var sortDeep = function (v) {
      if (Array.isArray(v)) return v.map(sortDeep);
      if (v === null || typeof v !== 'object') return v;
      var so = {}; Object.keys(v).sort().forEach(function (k) { so[k] = sortDeep(v[k]); }); return so;
    };
    result.text = result.outputs.map(function (v) { if (o.sortkeys) v = sortDeep(v); return o.raw && typeof v === 'string' ? v : o.compact ? JSON.stringify(v) : JSON.stringify(v, null, 2); }).join('\n');
    return result;
  }

  var EXPLAIN = [
    [/Cannot index array with "([^"]+)"/, 'The input at this step is an array (a list), and you asked for its field "$1". A list has positions, not fields. Step into the list first: .[] | .$1 gives the field of every element, and map(.$1) gives them as one array.'],
    [/Cannot index object with number/, 'The input is an object, so it has fields, not positions. Use a field name such as .ioc, or .[] to get every value.'],
    [/Cannot index (string|number|boolean) with "([^"]+)"/, 'The value here is a $1, not an object, so it has no field "$2". Check what the previous step returns: run the filter up to that point, or add | type.'],
    [/Cannot index (\w+) with (\w+)/, 'The kind of index does not fit the value: arrays take numbers (.[0]), objects take strings (.name or .["name"]).'],
    [/Cannot iterate over null/, '.[] (or map, add, any, all) got null. Usually a field name is misspelled or missing, so the step before returned null. Check the real key names with keys, or add ? (.field[]?) to skip missing values.'],
    [/Cannot iterate over (string|number|boolean)/, '.[] works only on arrays and objects. The value here is a $1. Remove the [] or select the array field first.'],
    [/cannot be added/, '+ needs two values of the same kind (number + number, string + string, array + array, object + object). To put a number into a string, use string interpolation "\\(.score)" or tostring.'],
    [/cannot be (subtracted|multiplied|divided)/, 'Arithmetic needs numbers. If the field holds a number in quotes (for example "52"), convert it with tonumber.'],
    [/is not valid in a (csv|tsv) row/, '@csv and @tsv need an array of plain values (strings, numbers, booleans, null). Build the row explicitly, for example [.ioc, .score] | @csv, and turn on Raw output so the quotes are not escaped.'],
    [/cannot be (csv|tsv)-formatted/, '@csv and @tsv format one array as one line. Build an array first: [.a, .b] | @csv. To format many objects, use .[] | [.a, .b] | @csv.'],
    [/cannot be matched, as it is not a string/, 'test(), match(), capture(), sub() and gsub() work on strings only. Select the string field first (.req | test("...")) or convert with tostring.'],
    [/Cannot parse .* as a number/, 'tonumber needs text that looks like a number, such as "52". A value like "LOOKUP_FAILED" is not one. Skip those first, for example select(.mal != "LOOKUP_FAILED") | .mal | tonumber, or use (.mal | tonumber?) to drop the ones that fail.'],
    [/has no keys/, 'keys and to_entries work only on objects (and keys on arrays). Check the input type with type.'],
    [/has no length/, 'length works on strings, arrays, objects, numbers and null, not on true or false.'],
    [/is not defined/, 'That function or variable does not exist with this number of arguments. Check the spelling and the arguments (arguments are separated with ;, not ,). The cheat sheet lists what is supported.'],
    [/unexpected '|single quotes|double quotes/, 'jq strings use double quotes: select(.type == "ip"). The single quotes you see around filters in the lab are shell quoting around the whole filter.'],
    [/syntax error/, 'Check for: a missing | between two steps, unbalanced ( ) [ ] { }, = where you meant ==, commas inside function arguments (use ;), and keys that need quotes because they contain spaces (.["Command line"]).'],
    [/assignment/, 'This tool runs read-only filters. To change a value, build a new one: {ioc, score: (.score + 1)} or . + {checked: true}.'],
    [/Invalid JSON input/, 'The input is not valid JSON. Common causes: a trailing comma, single quotes instead of double quotes, or text that is not JSON (CSV, a log line). JSON Lines (one object per line) is fine.'],
    [/Object keys must be strings/, 'Object keys must be strings. Convert with tostring, for example {(.seq | tostring): .status}.'],
    [/cannot have their containment checked/, 'contains compares values of the same kind: string with string, array with array. For one string inside an array use index("x") != null or any(.[]; . == "x").'],
    [/requires string inputs/, 'startswith and endswith need a string input and a string argument.'],
    [/not supported in Kestrel JSON Query/, 'This tool covers the jq features used in SOC work. The cheat sheet lists them; real jq on the lab range has the rest.']
  ];
  function explain(msg, kind) {
    if (kind === 'input') return EXPLAIN[18][1];
    for (var i = 0; i < EXPLAIN.length; i++) {
      var m = EXPLAIN[i][0].exec(msg);
      if (m) return EXPLAIN[i][1].replace(/\$(\d)/g, function (x, d) { return m[+d] || ''; });
    }
    return kind === 'compile' ? EXPLAIN[16][1] : '';
  }

  LIB.jq = { run: runJq, parse: parse, parseInputs: parseInputs, prepFilter: prepFilter, cmp: cmp, explain: explain };

  var T = root.SOC_TOOLS;
  if (!T || !root.document) return;
  var esc = T.esc, TOOL = 'jq';

  var CHEAT = [
    ['Navigate', [['.', 'the whole input'], ['.ioc  .["Command line"]', 'a field (quote keys with spaces or dashes)'], ['.[0]  .[-1]  .[2:4]', 'element, last element, slice'], ['.[]', 'every element (or every value of an object)'], ['.a.b  .a[0].b', 'chain steps'], ['.field?', 'no error if the step does not apply']]],
    ['Combine', [['a | b', 'feed every output of a into b'], ['a, b', 'output both'], ['[ ... ]', 'collect outputs into one array'], ['{ioc, s: .score}', 'build an object ({ioc} is {ioc: .ioc})'], ['"\\(.ioc) scored \\(.score)"', 'string interpolation'], ['a // b', 'a, or b if a is null, false or an error']]],
    ['Filter and test', [['select(.score >= 60)', 'keep inputs where the test is true'], ['== != < <= > >=', 'compare (strings and numbers never convert)'], ['and  or  not', 'logic (not is used as: . | not)'], ['has("key")  contains("x")', 'key present / substring or subset'], ['test("re"; "i")', 'regex test, flags after ;'], ['startswith("x")  endswith("x")', 'string checks']]],
    ['Transform', [['map(f)  map_values(f)', 'apply f to each element / value'], ['length  keys  type', 'size, key names, kind of value'], ['sort  sort_by(.f)  reverse', 'order (ascending)'], ['group_by(.f)  unique  unique_by(.f)', 'group and deduplicate'], ['min_by(.f)  max_by(.f)  add', 'pick extremes, sum or concatenate'], ['ascii_downcase  tostring  tonumber', 'convert'], ['split("/")  join(", ")  ltrimstr("x")', 'strings'], ['to_entries  from_entries  with_entries(f)', 'objects as {key, value} lists'], ['if . then a elif b then c else d end', 'conditionals'], ['reduce .[] as $x (0; . + $x)', 'accumulate'], ['first  last  limit(n; f)', 'take some outputs']]],
    ['Output', [['@csv  @tsv', 'an array as one CSV / TSV line (use with -r)'], ['@json  @text  @base64  @base64d  @uri', 'other formats'], ['-r (Raw output)', 'strings without quotes'], ['-c (Compact)', 'one line per output'], ['-s (Slurp)', 'read every input (JSON Lines) into one array'], ['-n (Null input)', 'run the filter once with null as input'], ['-R (Raw input)', 'each line is a string (with -s: the whole text)'], ['-S (Sort keys)', 'print object keys in sorted order']]]
  ];

  function startScreen(host, params) {
    host.innerHTML = '<div class="jq-loading muted">Loading scenarios...</div>';
    T.loadCatalog(TOOL).then(function (items) {
      var html = '<section class="jq-start"><div class="jq-start-head"><div class="eyebrow">Analyst toolkit</div><h1>Kestrel JSON Query</h1>' +
        '<p class="muted">A jq-compatible query tool for the JSON that EDR, SIEM and enrichment APIs return. Write a filter, see the output update, and get plain-English explanations when jq complains.</p>' +
        '<a class="btn btn-primary btn-sm" href="' + esc(T.href(TOOL, { scenario: 'scratch', back: params.back })) + '">Open an empty workspace</a></div>';
      html += '<h3 class="jq-start-sub">Practice scenarios</h3><div class="jq-cat">';
      items.forEach(function (s) {
        html += '<a class="card jq-cat-card" href="' + esc(T.href(TOOL, { scenario: s.id, back: params.back })) + '"><div class="eyebrow">' + esc(s.week ? 'Week ' + s.week : 'Tutorial') + '</div><h3>' + esc(s.title) + '</h3><p class="muted small">' + esc(s.summary || '') + '</p></a>';
      });
      if (!items.length) html += '<p class="muted">No practice scenarios are installed.</p>';
      html += '</div></section>';
      host.innerHTML = html;
    });
  }

  function render(host, params) {
    var sid = params.scenario;
    if (!sid) return startScreen(host, params);
    if (sid === 'scratch') return workspace(host, params, null, 'scratch');
    host.innerHTML = '<div class="jq-loading muted">Loading scenario...</div>';
    T.loadData(TOOL, sid).then(function (d) { workspace(host, params, d, sid); }, function () {
      host.innerHTML = '<div class="notice">Scenario "' + esc(sid) + '" could not be loaded. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">See all scenarios</a></div>';
    });
  }

  function workspace(host, params, data, sid) {
    var LJ = LIB.jq, st = T.state(TOOL, sid);
    var origInput = data ? (data.input || '') : '[\n  {"ioc": "198.51.100.47", "type": "ip", "score": 92}\n]';
    var filter = st.filter != null ? st.filter : (data && data.filter) || '.';
    var opts = st.opts || (data && data.options) || {};
    var input = st.input != null ? st.input : origInput;
    var timer = null, logTimer = null, lastLogged = '';

    var OPTS = [['compact', 'Compact Output', '-c'], ['nullin', 'Null Input', '-n'], ['rawin', 'Raw Input', '-R'], ['raw', 'Raw Output', '-r'], ['slurp', 'Slurp', '-s'], ['sortkeys', 'Sort Keys', '-S']];
    var html = '<div class="jq-wrap jq-app"><div class="jq-nav"><span class="jq-brand"><span class="jq-brand-mark" aria-hidden="true">{ }</span>Kestrel JSON Query</span><nav class="jq-navlinks"><a href="' + esc(T.href(TOOL, { back: params.back })) + '">Scenarios</a><button type="button" class="jq-navbtn" data-act="cheat">Cheatsheet</button><button type="button" class="jq-navbtn" data-na="Share snippet">Share</button></nav></div>';
    html += '<div class="jq-page"><p class="jq-scen">' + esc(data ? data.title : 'Empty workspace') + '</p>';
    if (data && data.brief) html += '<details class="jq-brief" open><summary>Briefing</summary><div class="jq-brief-body">' + data.brief + '</div></details>';
    html += '<div class="jq-filterbar"><div class="jq-fhead"><label class="jq-label" for="jq-f-' + sid + '">Filter</label><span class="jq-opts">' + OPTS.map(function (o) { return '<label title="' + o[2] + '"><input type="checkbox" data-opt="' + o[0] + '"' + '> ' + o[1] + '</label>'; }).join('') + '</span></div><textarea id="jq-f-' + sid + '" class="jq-filter" rows="2" spellcheck="false" autocomplete="off" aria-label="jq filter"></textarea>';
    if (data && data.examples && data.examples.length) html += '<div class="jq-ex"><span class="jq-ex-l">Examples:</span>' + data.examples.map(function (e, i) { return '<button type="button" class="jq-exbtn" data-i="' + i + '" title="' + esc(e.filter) + '">' + esc(e.label) + '</button>'; }).join('') + '</div>';
    html += '<div class="jq-notes"></div></div>';
    html += '<div class="jq-grid"><section class="jq-pane"><div class="jq-pane-head"><strong>JSON</strong><span class="jq-in-meta"></span><button type="button" class="jq-mini" data-act="reset">Reset input</button></div><textarea class="jq-input" spellcheck="false" wrap="off" aria-label="JSON input"></textarea></section>';
    html += '<section class="jq-pane"><div class="jq-pane-head"><strong>Result</strong><span class="jq-out-meta"></span><button type="button" class="jq-mini" data-act="copy">Copy</button></div><div class="jq-err" hidden></div><div class="jq-warn" hidden></div><pre class="jq-output" tabindex="0" aria-label="Output"></pre></section></div>';
    html += '<div class="jq-cmd"><div class="jq-cmd-h">Command Line</div><pre class="jq-cmdline"></pre></div>';
    html += '<details class="jq-cheat"><summary>Cheatsheet</summary><div class="jq-cheat-grid">' + CHEAT.map(function (sec) { return '<div><h4 class="jq-h">' + esc(sec[0]) + '</h4><table>' + sec[1].map(function (r) { return '<tr><td><code>' + esc(r[0]) + '</code></td><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '</table></div>'; }).join('') + '</div></details></div><div class="jq-toast" role="status" hidden></div></div>';
    host.innerHTML = html;

    var $ = function (s) { return host.querySelector(s); };
    var fEl = $('.jq-filter'), inEl = $('.jq-input'), outEl = $('.jq-output'), errEl = $('.jq-err'), warnEl = $('.jq-warn'), toastEl = $('.jq-toast'), toastT = null;
    function toast(m) { toastEl.textContent = m; toastEl.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { toastEl.hidden = true; }, 2800); }
    function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
    fEl.value = filter; inEl.value = input;
    function setBoxes() { Array.prototype.forEach.call(host.querySelectorAll('[data-opt]'), function (b) { b.checked = !!opts[b.getAttribute('data-opt')]; }); }
    setBoxes();

    function update() {
      var r = LJ.run(fEl.value, inEl.value, opts);
      if (r.opts) { var changed = false; ['raw', 'compact', 'slurp', 'nullin', 'rawin', 'sortkeys'].forEach(function (k) { if (!!opts[k] !== !!r.opts[k]) { opts[k] = r.opts[k]; changed = true; } }); if (changed) setBoxes(); }
      $('.jq-notes').textContent = r.notes.join(' ');
      if (r.error) {
        errEl.hidden = false;
        errEl.innerHTML = '<code>' + esc(r.error) + '</code>' + (r.explain ? '<p>' + esc(r.explain) + '</p>' : '');
      } else errEl.hidden = true;
      if (r.warnings.length) { warnEl.hidden = false; warnEl.innerHTML = r.warnings.map(function (w) { return '<p>' + esc(w) + '</p>'; }).join(''); }
      else warnEl.hidden = true;
      outEl.textContent = r.text;
      $('.jq-out-meta').textContent = r.outputs.length + ' output' + (r.outputs.length === 1 ? '' : 's');
      $('.jq-cmdline').textContent = 'jq' + (opts.compact ? ' --compact-output' : '') + (opts.nullin ? ' --null-input' : '') + (opts.rawin ? ' --raw-input' : '') + (opts.raw ? ' --raw-output' : '') + (opts.slurp ? ' --slurp' : '') + (opts.sortkeys ? ' --sort-keys' : '') + ' ' + shq(r.filter != null ? r.filter : fEl.value);
      var inLines = inEl.value ? inEl.value.split('\n').length : 0;
      $('.jq-in-meta').textContent = inLines + ' line' + (inLines === 1 ? '' : 's');
      st.filter = fEl.value; st.opts = { raw: !!opts.raw, compact: !!opts.compact, slurp: !!opts.slurp, nullin: !!opts.nullin, rawin: !!opts.rawin, sortkeys: !!opts.sortkeys };
      st.input = inEl.value !== origInput && inEl.value.length < 30000 ? inEl.value : undefined;
      T.saveState();
      clearTimeout(logTimer);
      logTimer = setTimeout(function () {
        var sig = fEl.value.trim() + (opts.raw ? ' -r' : '') + (opts.slurp ? ' -s' : '') + (opts.nullin ? ' -n' : '') + (opts.rawin ? ' -R' : '');
        if (sig && sig !== lastLogged) { lastLogged = sig; T.log(TOOL, 'filter run', sid + ': ' + sig + (r.error ? ' -> error' : ' -> ' + r.outputs.length + ' outputs')); }
      }, 5000);
    }
    function schedule() { clearTimeout(timer); timer = setTimeout(update, 200); }
    fEl.addEventListener('input', schedule);
    inEl.addEventListener('input', schedule);
    fEl.addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); update(); } });
    host.addEventListener('change', function (e) {
      var o = e.target.getAttribute && e.target.getAttribute('data-opt');
      if (o && e.target.hasAttribute('data-na')) { e.target.checked = false; toast(e.target.getAttribute('data-na') + ': not used in this course.'); return; }
      if (o) { opts[o] = e.target.checked; update(); }
    });
    host.addEventListener('click', function (e) {
      var t = e.target.closest('button');
      if (!t || !host.contains(t)) return;
      if (t.classList.contains('jq-exbtn')) {
        var ex = data.examples[parseInt(t.getAttribute('data-i'), 10)];
        fEl.value = ex.filter;
        if (ex.options) Object.keys(ex.options).forEach(function (k) { opts[k] = ex.options[k]; });
        setBoxes(); update();
        T.log(TOOL, 'example', sid + ': ' + ex.label);
        return;
      }
      if (t.hasAttribute('data-na')) { toast(t.getAttribute('data-na') + ': not used in this course.'); return; }
      var act = t.getAttribute('data-act');
      if (act === 'cheat') { var ch = $('.jq-cheat'); ch.open = true; if (ch.scrollIntoView) ch.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
      if (act === 'reset') { inEl.value = origInput; update(); }
      else if (act === 'copy') {
        var ta = document.createElement('textarea'); ta.value = outEl.textContent; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); } catch (err) {}
        document.body.removeChild(ta);
        toast('Result copied to the clipboard.');
      }
    });
    update();
    if (sid !== 'scratch') T.log(TOOL, 'scenario opened', sid);
  }

  T.register({ id: TOOL, name: 'Kestrel JSON Query', category: 'Analyst toolkit', description: 'Query and reshape JSON with jq syntax: select, map, sort_by, group_by, @csv, string interpolation, with explained errors.', render: render });
})();
