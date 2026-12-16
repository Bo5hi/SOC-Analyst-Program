(function () {
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};

  function YaraError(msg, line, rule) { this.message = msg; this.line = line; this.rule = rule; }

  var MODS = { nocase: 1, wide: 1, ascii: 1, fullword: 1, 'private': 1, xor: 1, base64: 1, base64wide: 1 };
  var KEYWORDS = { all: 1, and: 1, any: 1, ascii: 1, at: 1, condition: 1, contains: 1, entrypoint: 1, 'false': 1, filesize: 1, fullword: 1, 'for': 1, global: 1, 'in': 1, 'import': 1, include: 1, matches: 1, meta: 1, nocase: 1, none: 1, not: 1, of: 1, or: 1, 'private': 1, rule: 1, strings: 1, them: 1, 'true': 1, wide: 1 };
  var INTFN = { uint8: [1, false, false], uint16: [2, false, false], uint32: [4, false, false], int8: [1, true, false], int16: [2, true, false], int32: [4, true, false], uint8be: [1, false, true], uint16be: [2, false, true], uint32be: [4, false, true], int8be: [1, true, true], int16be: [2, true, true], int32be: [4, true, true] };

  function utf8(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xC0 | (c >> 6), 0x80 | (c & 63));
      else out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return out;
  }

  function compile(src) {
    src = String(src == null ? '' : src).replace(/\r\n?/g, '\n');
    var p = 0, line = 1, curRule = null;
    function err(msg, ln) { throw new YaraError(msg, ln || line, curRule); }
    function skip() {
      for (;;) {
        var c = src[p];
        if (c === '\n') { line++; p++; }
        else if (c === ' ' || c === '\t' || c === '\f' || c === '\v') p++;
        else if (c === '/' && src[p + 1] === '/') { while (p < src.length && src[p] !== '\n') p++; }
        else if (c === '/' && src[p + 1] === '*') {
          var start = line; p += 2;
          while (p < src.length && !(src[p] === '*' && src[p + 1] === '/')) { if (src[p] === '\n') line++; p++; }
          if (p >= src.length) err('unterminated comment (/* without */)', start);
          p += 2;
        } else return;
      }
    }
    function tok() {
      skip();
      var start = p, ln = line, c = src[p];
      if (p >= src.length) return { t: 'eof', v: 'end of file', line: ln, start: start };
      var m;
      if (/[A-Za-z_]/.test(c)) { m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(p)); p += m[0].length; return { t: 'id', v: m[0], line: ln, start: start }; }
      if (/[0-9]/.test(c)) {
        m = /^(0x[0-9a-fA-F]+|\d+)(KB|MB)?/.exec(src.slice(p));
        p += m[0].length;
        if (/^[A-Za-z_]/.test(src[p] || '')) err('invalid number "' + m[0] + src.slice(p).match(/^\w*/)[0] + '"', ln);
        var n = m[1].indexOf('0x') === 0 ? parseInt(m[1], 16) : parseInt(m[1], 10);
        if (m[2] === 'KB') n *= 1024; else if (m[2] === 'MB') n *= 1048576;
        return { t: 'num', v: n, raw: m[0], line: ln, start: start };
      }
      if (c === '$') { m = /^\$[A-Za-z0-9_]*\*?/.exec(src.slice(p)); p += m[0].length; return { t: 'sid', v: m[0], line: ln, start: start }; }
      if ((c === '#' || c === '@') && /[A-Za-z0-9_]/.test(src[p + 1] || '')) { m = /^[#@][A-Za-z0-9_]+/.exec(src.slice(p)); p += m[0].length; return { t: c === '#' ? 'cnt' : 'off', v: '$' + m[0].slice(1), line: ln, start: start }; }
      if (c === '!' && /[A-Za-z0-9_]/.test(src[p + 1] || '')) { m = /^![A-Za-z0-9_]+/.exec(src.slice(p)); p += m[0].length; return { t: 'len', v: '$' + m[0].slice(1), line: ln, start: start }; }
      if (c === '"') { p++; return { t: 'str', v: readTextBody(ln), line: ln, start: start }; }
      var two = src.substr(p, 2);
      if (['==', '!=', '<=', '>=', '<<', '>>', '..'].indexOf(two) >= 0) { p += 2; return { t: 'op', v: two, line: ln, start: start }; }
      if ('{}()[]:=,<>+-*\\%&|^~.'.indexOf(c) >= 0) { p++; return { t: 'op', v: c, line: ln, start: start }; }
      err('unexpected character "' + c + '"', ln);
    }
    function peek() { var sp = p, sl = line; var t = tok(); p = sp; line = sl; return t; }
    function peek2() { var sp = p, sl = line; tok(); var t = tok(); p = sp; line = sl; return t; }
    function isOp(t, v) { return t.t === 'op' && t.v === v; }
    function isId(t, v) { return t.t === 'id' && t.v === v; }
    function expect(v, what) {
      var t = tok();
      if (t.t === 'op' && t.v === v) return t;
      if (t.t === 'id' && t.v === v) return t;
      err('syntax error, unexpected ' + desc(t) + ', expecting ' + (what || '"' + v + '"'), t.line);
    }
    function desc(t) { return t.t === 'eof' ? 'end of file' : t.t === 'str' ? 'text string' : '"' + (t.raw || t.v) + '"'; }

    function readTextBody(ln) {
      var bytes = [], text = '';
      for (;;) {
        if (p >= src.length || src[p] === '\n') err('unterminated string (a text string must close with " on the same line)', ln);
        var c = src[p++];
        if (c === '"') break;
        if (c === '\\') {
          var e = src[p++];
          if (e === '"' || e === '\\') { bytes.push(e.charCodeAt(0)); text += e; }
          else if (e === 'n') { bytes.push(10); text += '\n'; }
          else if (e === 'r') { bytes.push(13); text += '\r'; }
          else if (e === 't') { bytes.push(9); text += '\t'; }
          else if (e === 'x' && /^[0-9a-fA-F]{2}$/.test(src.substr(p, 2))) { var b = parseInt(src.substr(p, 2), 16); bytes.push(b); text += String.fromCharCode(b); p += 2; }
          else err('illegal escape sequence "\\' + (e || '') + '" in text string (use \\" \\\\ \\n \\r \\t or \\xHH)', ln);
        } else { var u = utf8(c); bytes = bytes.concat(u); text += c; }
      }
      return { bytes: bytes, text: text };
    }

    function readHex(ln) {
      p++;
      var startLine = line, body = '';
      while (p < src.length && src[p] !== '}') { if (src[p] === '\n') line++; body += src[p++]; }
      if (p >= src.length) err('unterminated hex string (missing })', startLine);
      p++;
      var q = 0, curLine = startLine;
      function hexErr(m) { err(m, curLine); }
      function skipH() {
        for (;;) {
          var c = body[q];
          if (c === '\n') { curLine++; q++; }
          else if (c === ' ' || c === '\t' || c === '\r') q++;
          else if (c === '/' && body[q + 1] === '/') { while (q < body.length && body[q] !== '\n') q++; }
          else if (c === '/' && body[q + 1] === '*') { q += 2; while (q < body.length && !(body[q] === '*' && body[q + 1] === '/')) { if (body[q] === '\n') curLine++; q++; } q += 2; }
          else return;
        }
      }
      function seq(inAlt) {
        var items = [];
        for (;;) {
          skipH();
          if (q >= body.length) break;
          var c = body[q];
          if (c === '|' || c === ')') { if (!inAlt) hexErr('unexpected "' + c + '" in hex string (alternatives must be inside parentheses)'); break; }
          if (c === '(') {
            q++;
            var opts = [seq(true)];
            skipH();
            while (body[q] === '|') { q++; opts.push(seq(true)); skipH(); }
            if (body[q] !== ')') hexErr('missing ) in hex string alternative');
            q++;
            opts.forEach(function (o) { if (!o.length) hexErr('empty alternative in hex string'); });
            items.push({ t: 'alt', opts: opts });
            continue;
          }
          if (c === '[') {
            var m = /^\[\s*(\d*)\s*(?:(-)\s*(\d*)\s*)?\]/.exec(body.slice(q));
            if (!m || (m[1] === '' && !m[2])) hexErr('invalid jump in hex string; use [n], [n-m], [n-] or [-]');
            q += m[0].length;
            var min = m[1] === '' ? 0 : +m[1], max = m[2] ? (m[3] === '' ? Infinity : +m[3]) : min;
            if (max < min) hexErr('invalid jump [' + min + '-' + max + ']: the first number must not be larger than the second');
            items.push({ t: 'jump', min: min, max: max });
            continue;
          }
          var pair = body.substr(q, 2);
          if (/^[0-9A-Fa-f?]{2}$/.test(pair)) {
            var v = 0, mask = 0;
            for (var k = 0; k < 2; k++) {
              var ch = pair[k];
              v <<= 4; mask <<= 4;
              if (ch !== '?') { v |= parseInt(ch, 16); mask |= 15; }
            }
            items.push({ t: 'byte', v: v, mask: mask });
            q += 2;
            continue;
          }
          if (/^[0-9A-Fa-f?]$/.test(c)) hexErr('odd number of hex digits: "' + c + '" needs a second digit (bytes are always two digits, e.g. 0A)');
          hexErr('invalid character "' + c + '" in hex string');
        }
        return items;
      }
      var items = seq(false);
      if (!items.length) err('empty hex string', startLine);
      if (items[0].t === 'jump' || items[items.length - 1].t === 'jump') err('a hex string cannot start or end with a jump', startLine);
      if (!items.some(function (x) { return x.t === 'byte' && x.mask === 255 || x.t === 'alt'; })) err('a hex string needs at least one fixed byte (it cannot be only wildcards)', startLine);
      return items;
    }

    function readRegex(ln) {
      p++;
      var body = '';
      for (;;) {
        if (p >= src.length || src[p] === '\n') err('unterminated regular expression (missing closing /)', ln);
        var c = src[p++];
        if (c === '\\') { body += c + src[p++]; continue; }
        if (c === '/') break;
        body += c;
      }
      var fl = /^[is]*/.exec(src.slice(p))[0];
      p += fl.length;
      if (!body) err('empty regular expression', ln);
      try { new RegExp(body, (fl.indexOf('i') >= 0 ? 'i' : '') + (fl.indexOf('s') >= 0 ? 's' : '')); }
      catch (e) { err('invalid regular expression /' + body + '/: ' + String(e.message).replace(/^Invalid regular expression: \/.*\/[a-z]*: /, ''), ln); }
      return { body: body, flags: fl };
    }

    var rules = [], ruleNames = {}, imports = [];
    for (;;) {
      var t = peek();
      if (t.t === 'eof') break;
      if (isId(t, 'import') || isId(t, 'include')) {
        tok();
        var mod = tok();
        if (t.v === 'include') err('include is not available in Kestrel YARA Lab: put every rule in this editor', t.line);
        err('module "' + (mod.v && mod.v.text || '') + '" is not available in Kestrel YARA Lab. Use direct checks instead, for example uint16(0) == 0x5A4D for the MZ header', t.line);
      }
      var flags = {};
      while (isId(t, 'private') || isId(t, 'global')) { tok(); flags[t.v] = true; t = peek(); }
      if (!isId(t, 'rule')) err('syntax error, unexpected ' + desc(t) + ', expecting "rule"', t.line);
      tok();
      var nameT = tok();
      if (nameT.t !== 'id') err('syntax error, expecting a rule name after "rule"', nameT.line);
      if (KEYWORDS[nameT.v]) err('"' + nameT.v + '" is a reserved word and cannot be a rule name', nameT.line);
      if (ruleNames[nameT.v]) err('duplicated identifier "' + nameT.v + '": two rules have the same name', nameT.line);
      var rule = { name: nameT.v, line: nameT.line, tags: [], meta: [], strings: [], cond: null, flags: flags };
      curRule = rule.name;
      if (isOp(peek(), ':')) {
        tok();
        while (peek().t === 'id' && !isOp(peek(), '{')) { var tg = tok(); rule.tags.push(tg.v); }
        if (!rule.tags.length) err('expecting at least one tag after ":"', nameT.line);
      }
      expect('{', '"{" to open the rule body');
      var sawCond = false, sawStrings = false, sawMeta = false;
      for (;;) {
        var s = peek();
        if (isOp(s, '}')) { tok(); break; }
        if (s.t === 'eof') err('unexpected end of file: rule "' + rule.name + '" is missing its closing }', s.line);
        if (isId(s, 'meta')) {
          if (sawMeta || sawStrings || sawCond) err('the meta section must come first and only once', s.line);
          sawMeta = true; tok(); expect(':', '":" after meta');
          while (peek().t === 'id' && isOp(peek2(), '=')) {
            var k = tok(); tok();
            var v = tok(), neg = false;
            if (isOp(v, '-')) { neg = true; v = tok(); }
            if (v.t === 'str') rule.meta.push([k.v, v.v.text]);
            else if (v.t === 'num') rule.meta.push([k.v, neg ? -v.v : v.v]);
            else if (isId(v, 'true') || isId(v, 'false')) rule.meta.push([k.v, v.v === 'true']);
            else err('meta value for "' + k.v + '" must be a "text", a number, true or false', v.line);
          }
          continue;
        }
        if (isId(s, 'strings')) {
          if (sawStrings || sawCond) err('the strings section must come before condition, and only once', s.line);
          sawStrings = true; tok(); expect(':', '":" after strings');
          var anon = 0;
          while (peek().t === 'sid') {
            var idT = tok();
            if (/\*$/.test(idT.v)) err('a string identifier cannot end with *', idT.line);
            var sid = idT.v;
            if (sid === '$') sid = '$' + '•' + (++anon);
            else if (rule.strings.some(function (x) { return x.id === sid; })) err('duplicated string identifier "' + sid + '"', idT.line);
            expect('=', '"=" after ' + idT.v);
            skip();
            var c0 = src[p], def = { id: sid, anon: idT.v === '$', line: idT.line, mods: {} };
            if (c0 === '"') { p++; var tb = readTextBody(idT.line); if (!tb.bytes.length) err('empty text string ' + idT.v, idT.line); def.type = 'text'; def.bytes = tb.bytes; def.text = tb.text; }
            else if (c0 === '{') { def.type = 'hex'; def.hex = readHex(idT.line); def.src = src.slice(src.lastIndexOf('{', p - 1), p); }
            else if (c0 === '/') { def.type = 'regex'; var rx = readRegex(idT.line); def.re = rx.body; def.reFlags = rx.flags; }
            else err('syntax error after "' + idT.v + ' =": expecting a "text string", a { hex string } or a /regular expression/', idT.line);
            for (;;) {
              var mt = peek();
              if (mt.t !== 'id' || isId(mt, 'condition')) break;
              if (!MODS[mt.v]) {
                if (peek2().t === 'op' && isOp(peek2(), '=')) err('syntax error, unexpected "' + mt.v + '": string identifiers must start with $', mt.line);
                err('unknown string modifier "' + mt.v + '" (valid: nocase, wide, ascii, fullword, private)', mt.line);
              }
              tok();
              if (mt.v === 'xor' || mt.v === 'base64' || mt.v === 'base64wide') err('the ' + mt.v + ' modifier is valid YARA but is not supported in Kestrel YARA Lab', mt.line);
              if (def.mods[mt.v]) err('duplicated modifier "' + mt.v + '" on ' + idT.v, mt.line);
              if (def.type === 'hex' && mt.v !== 'private') err('the ' + mt.v + ' modifier cannot be used on a hex string', mt.line);
              if (def.type === 'regex' && mt.v === 'wide') err('wide on a regular expression is not supported in Kestrel YARA Lab; use a text string with wide, or write the 00 bytes into the regex', mt.line);
              def.mods[mt.v] = true;
            }
            rule.strings.push(def);
          }
          if (!rule.strings.length) err('the strings section is empty', s.line);
          continue;
        }
        if (isId(s, 'condition')) {
          if (sawCond) err('only one condition section is allowed', s.line);
          sawCond = true; tok(); expect(':', '":" after condition');
          var nt = peek();
          if (isOp(nt, '}') || nt.t === 'eof') err('the condition section is empty', nt.line);
          rule.cond = parseOr(rule);
          var after = peek();
          if (after.t === 'eof') err('unexpected end of file: rule "' + rule.name + '" is missing its closing }', after.line);
          if (!isOp(after, '}')) err('syntax error, unexpected ' + desc(after) + ' in condition (missing and / or?)', after.line);
          continue;
        }
        err('syntax error, unexpected ' + desc(s) + ' inside rule "' + rule.name + '" (expecting meta:, strings:, condition: or })', s.line);
      }
      if (!sawCond) err('rule "' + rule.name + '" has no condition section (every rule needs condition:)', rule.line);
      rule.strings.forEach(function (d) {
        if (!d.used && !d.anon) err('unreferenced string "' + d.id + '": every string must be used in the condition (or covered by them / a wildcard set)', d.line);
        if (!d.used && d.anon) err('anonymous string "$" must be used through them or a set such as any of ($*)', d.line);
      });
      ruleNames[rule.name] = true;
      rules.push(rule);
      curRule = null;
    }
    if (!rules.length) err('no rules found: start with  rule Name { condition: ... }', 1);
    return { rules: rules };

    function findStrings(rule, sid, ln) {
      if (/\*$/.test(sid)) {
        var pre = sid.slice(0, -1), hit = rule.strings.filter(function (d) { return d.id.indexOf(pre) === 0; });
        if (!hit.length) err('undefined string identifier "' + sid + '"', ln);
        return hit;
      }
      var d = rule.strings.filter(function (x) { return x.id === sid; })[0];
      if (!d) err('undefined string identifier "' + sid + '"' + (rule.strings.length ? '' : ' (this rule has no strings section)'), ln);
      return [d];
    }
    function use(rule, sid, ln) { var ds = findStrings(rule, sid, ln); ds.forEach(function (d) { d.used = true; }); return ds; }

    function parseOr(rule) {
      var a = parseAnd(rule);
      while (isId(peek(), 'or')) { tok(); a = { k: 'or', a: a, b: parseAnd(rule) }; }
      return a;
    }
    function parseAnd(rule) {
      var a = parseNot(rule);
      while (isId(peek(), 'and')) { tok(); a = { k: 'and', a: a, b: parseNot(rule) }; }
      return a;
    }
    function parseNot(rule) {
      if (isId(peek(), 'not')) { tok(); return { k: 'not', a: parseNot(rule) }; }
      return parseRel(rule);
    }
    function parseRel(rule) {
      var a = parseBor(rule), t = peek();
      if (t.t === 'op' && ['==', '!=', '<', '<=', '>', '>='].indexOf(t.v) >= 0) { tok(); return { k: 'cmp', op: t.v, a: a, b: parseBor(rule), line: t.line }; }
      if (t.t === 'id' && (t.v === 'contains' || t.v === 'matches' || t.v === 'icontains' || t.v === 'startswith' || t.v === 'endswith')) err('the ' + t.v + ' operator works on module text fields, which Kestrel YARA Lab does not have', t.line);
      return a;
    }
    function binOp(rule, next, ops) {
      var a = next(rule);
      for (;;) {
        var t = peek();
        if (t.t === 'op' && ops.indexOf(t.v) >= 0) {
          if (t.v === '%' && isId(peek2(), 'of')) return a;
          tok(); a = { k: 'bin', op: t.v, a: a, b: next(rule) };
        } else return a;
      }
    }
    function parseUnary(rule) {
      var t = peek();
      if (isOp(t, '-')) { tok(); return { k: 'neg', a: parseUnary(rule) }; }
      if (isOp(t, '~')) { tok(); return { k: 'bnot', a: parseUnary(rule) }; }
      return parsePrimary(rule);
    }
    function parseMul(rule) { return binOp(rule, parseUnary, ['*', '\\', '%']); }
    function parseAdd(rule) { return binOp(rule, parseMul, ['+', '-']); }
    function parseShift(rule) { return binOp(rule, parseAdd, ['<<', '>>']); }
    function parseBand(rule) { return binOp(rule, parseShift, ['&']); }
    function parseXor(rule) { return binOp(rule, parseBand, ['^']); }
    function parseBor(rule) { return binOp(rule, parseXor, ['|']); }

    function parseRange(rule) {
      expect('(', '"(" to open a range such as (0..100)');
      var lo = parseBor(rule);
      expect('..', '".." in the range');
      var hi = parseBor(rule);
      expect(')', '")" to close the range');
      return { lo: lo, hi: hi };
    }
    function parseSet(rule, ln) {
      var t = tok();
      if (isId(t, 'them')) { rule.strings.forEach(function (d) { d.used = true; }); if (!rule.strings.length) err('"them" used in a rule that has no strings', t.line); return rule.strings.map(function (d) { return d.id; }); }
      if (!isOp(t, '(')) err('syntax error, expecting "them" or a list of strings such as ($a, $b*) after "of"', t.line);
      var ids = [];
      for (;;) {
        var s = tok();
        if (s.t !== 'sid') err('syntax error in string set: expecting a string identifier such as $a or $a*, got ' + desc(s), s.line);
        var ds = s.v === '$*' ? rule.strings : use(rule, s.v, s.line);
        if (s.v === '$*') ds.forEach(function (d) { d.used = true; });
        ds.forEach(function (d) { if (ids.indexOf(d.id) < 0) ids.push(d.id); });
        var n = tok();
        if (isOp(n, ')')) break;
        if (!isOp(n, ',')) err('syntax error in string set: expecting "," or ")", got ' + desc(n), n.line);
      }
      return ids;
    }
    function parseOf(rule, q, ln) {
      expect('of', '"of"');
      var set = parseSet(rule, ln);
      if (isId(peek(), 'in')) err('"of ... in (range)" is not supported in Kestrel YARA Lab', peek().line);
      return { k: 'of', q: q, set: set, line: ln };
    }
    function parsePrimary(rule) {
      var t = tok();
      if (isOp(t, '(')) { var e = parseOr(rule); expect(')', '")"'); return e; }
      if (isId(t, 'true') || isId(t, 'false')) return { k: 'bool', v: t.v === 'true' };
      if (isId(t, 'filesize')) return { k: 'filesize' };
      if (isId(t, 'entrypoint')) err('entrypoint is deprecated in YARA and not available here; use the pe module in real YARA', t.line);
      if (isId(t, 'all') || isId(t, 'any') || isId(t, 'none')) return parseOf(rule, t.v, t.line);
      if (isId(t, 'for')) err('for loops are valid YARA but not supported in Kestrel YARA Lab; use N of (...) or #a > N instead', t.line);
      if (t.t === 'num') {
        var nx = peek();
        if (isId(nx, 'of')) return parseOf(rule, t.v, t.line);
        if (isOp(nx, '%') && isId(peek2(), 'of')) { tok(); return parseOf(rule, { pct: t.v }, t.line); }
        return { k: 'num', v: t.v };
      }
      if (t.t === 'sid') {
        if (t.v === '$' || /\*$/.test(t.v)) err('"' + t.v + '" can only be used inside a set such as any of (' + (t.v === '$' ? '$*' : t.v) + ')', t.line);
        use(rule, t.v, t.line);
        var n = { k: 'str', id: t.v };
        if (isId(peek(), 'at')) { tok(); n.at = parseUnary(rule); }
        else if (isId(peek(), 'in')) { tok(); n.range = parseRange(rule); }
        return n;
      }
      if (t.t === 'cnt') {
        use(rule, t.v, t.line);
        var cn = { k: 'count', id: t.v };
        if (isId(peek(), 'in')) { tok(); cn.range = parseRange(rule); }
        return cn;
      }
      if (t.t === 'off' || t.t === 'len') {
        use(rule, t.v, t.line);
        var on = { k: t.t, id: t.v, idx: { k: 'num', v: 1 } };
        if (isOp(peek(), '[')) { tok(); on.idx = parseBor(rule); expect(']', '"]"'); }
        return on;
      }
      if (t.t === 'id' && INTFN[t.v]) {
        expect('(', '"(" after ' + t.v);
        var arg = parseBor(rule);
        expect(')', '")"');
        return { k: 'int', fn: t.v, arg: arg };
      }
      if (t.t === 'id' && ruleNames[t.v]) return { k: 'rule', name: t.v };
      if (t.t === 'id' && t.v === rule.name) err('rule "' + t.v + '" cannot refer to itself', t.line);
      if (t.t === 'id' && /^(pe|elf|math|hash|dotnet|cuckoo|magic|time|console|string)$/.test(t.v)) err('the ' + t.v + ' module is not available in Kestrel YARA Lab', t.line);
      if (t.t === 'id') err('undefined identifier "' + t.v + '"' + (/^[a-z]+$/i.test(t.v) && /^(and|or|not)$/i.test(t.v) ? ' (keywords are lower case)' : '') + '. If it is a rule, it must be defined above this one', t.line);
      if (t.t === 'str') err('a text string cannot be used directly in a condition; define it in strings: and use its $identifier', t.line);
      err('syntax error, unexpected ' + desc(t) + ' in condition', t.line);
    }
  }

  function lowerByte(b) { return b >= 65 && b <= 90 ? b + 32 : b; }
  function isAlnum(b) { return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122); }

  function searchBytes(data, pat, nocase, fullword, wide, out, cap, variant) {
    var n = data.length, m = pat.length;
    if (!m || m > n) return;
    var f0 = pat[0], f1 = nocase ? (f0 >= 97 && f0 <= 122 ? f0 - 32 : f0 >= 65 && f0 <= 90 ? f0 + 32 : f0) : f0;
    var lp = nocase ? pat.map(lowerByte) : pat;
    for (var i = 0; i <= n - m; i++) {
      var b = data[i];
      if (b !== f0 && b !== f1) continue;
      var ok = true;
      if (nocase) { for (var j = 1; j < m; j++) if (lowerByte(data[i + j]) !== lp[j]) { ok = false; break; } }
      else { for (var k = 1; k < m; k++) if (data[i + k] !== pat[k]) { ok = false; break; } }
      if (!ok) continue;
      if (fullword) {
        var step = wide ? 2 : 1;
        var before = i - step >= 0 ? data[i - step] : 0, after = i + m < n ? data[i + m] : 0;
        if (wide && i - 1 >= 0 && data[i - 1] !== 0) before = 0;
        if (isAlnum(before) || isAlnum(after)) continue;
      }
      out.push({ offset: i, length: m, variant: variant });
      if (out.length >= cap) return;
    }
  }

  function hexMatchAt(data, items, idx, pos) {
    if (idx === items.length) return pos;
    var it = items[idx];
    if (it.t === 'byte') {
      if (pos >= data.length || (data[pos] & it.mask) !== it.v) return -1;
      return hexMatchAt(data, items, idx + 1, pos + 1);
    }
    if (it.t === 'jump') {
      var max = Math.min(it.max, data.length - pos);
      for (var j = it.min; j <= max; j++) { var r = hexMatchAt(data, items, idx + 1, pos + j); if (r >= 0) return r; }
      return -1;
    }
    for (var o = 0; o < it.opts.length; o++) {
      var e = hexMatchAt(data, it.opts[o], 0, pos);
      if (e >= 0) { var r2 = hexMatchAt(data, items, idx + 1, e); if (r2 >= 0) return r2; }
    }
    return -1;
  }
  function searchHex(data, items, out, cap) {
    var first = items[0], fixed = first.t === 'byte' && first.mask === 255 ? first.v : -1;
    for (var i = 0; i < data.length; i++) {
      if (fixed >= 0) { i = data.indexOf(fixed, i); if (i < 0) break; }
      var e = hexMatchAt(data, items, 0, i);
      if (e >= 0) { out.push({ offset: i, length: e - i, variant: 'hex' }); if (out.length >= cap) return; }
    }
  }

  function latin1(data) {
    var parts = [];
    for (var i = 0; i < data.length; i += 8192) parts.push(String.fromCharCode.apply(null, Array.prototype.slice.call(data, i, i + 8192)));
    return parts.join('');
  }

  function scanString(def, file, cap) {
    var data = file.data, out = [];
    if (def.type === 'text') {
      var wide = !!def.mods.wide, ascii = !!def.mods.ascii || !wide;
      if (ascii) searchBytes(data, def.bytes, def.mods.nocase, def.mods.fullword, false, out, cap, 'ascii');
      if (wide) {
        var w = [];
        def.bytes.forEach(function (b) { w.push(b, 0); });
        searchBytes(data, w, def.mods.nocase, def.mods.fullword, true, out, cap, 'wide');
      }
    } else if (def.type === 'hex') searchHex(data, def.hex, out, cap);
    else {
      var s = file.text || (file.text = latin1(data));
      var re = new RegExp(def.re, 'g' + (def.reFlags.indexOf('i') >= 0 || def.mods.nocase ? 'i' : '') + (def.reFlags.indexOf('s') >= 0 ? 's' : ''));
      var m;
      while ((m = re.exec(s)) !== null) {
        if (m[0] === '') { re.lastIndex++; continue; }
        if (def.mods.fullword) {
          var bf = m.index > 0 ? data[m.index - 1] : 0, af = m.index + m[0].length < data.length ? data[m.index + m[0].length] : 0;
          if (isAlnum(bf) || isAlnum(af)) { re.lastIndex = m.index + 1; continue; }
        }
        out.push({ offset: m.index, length: m[0].length, variant: 'regex' });
        if (out.length >= cap) break;
      }
    }
    out.sort(function (a, b) { return a.offset - b.offset || a.length - b.length; });
    return out;
  }

  function readInt(data, off, spec) {
    if (off == null || off < 0 || off + spec[0] > data.length) return null;
    var v = 0;
    for (var i = 0; i < spec[0]; i++) {
      var b = data[off + (spec[2] ? i : spec[0] - 1 - i)];
      v = v * 256 + b;
    }
    if (spec[1]) { var lim = Math.pow(2, spec[0] * 8 - 1); if (v >= lim) v -= lim * 2; }
    return v;
  }

  function evaluate(node, ctx) {
    var ev = function (n) { return evaluate(n, ctx); };
    var truthy = function (v) { return v === true || (typeof v === 'number' && v !== 0); };
    switch (node.k) {
      case 'or': return truthy(ev(node.a)) || truthy(ev(node.b));
      case 'and': return truthy(ev(node.a)) && truthy(ev(node.b));
      case 'not': { var x = ev(node.a); return x === null ? false : !truthy(x); }
      case 'cmp': {
        var a = ev(node.a), b = ev(node.b);
        if (a === null || b === null) return false;
        if (typeof a === 'boolean') a = a ? 1 : 0;
        if (typeof b === 'boolean') b = b ? 1 : 0;
        switch (node.op) { case '==': return a === b; case '!=': return a !== b; case '<': return a < b; case '<=': return a <= b; case '>': return a > b; default: return a >= b; }
      }
      case 'bin': {
        var l = ev(node.a), r = ev(node.b);
        if (l === null || r === null || typeof l !== 'number' || typeof r !== 'number') return null;
        switch (node.op) {
          case '+': return l + r; case '-': return l - r; case '*': return l * r;
          case '\\': return r === 0 ? null : Math.trunc(l / r);
          case '%': return r === 0 ? null : l % r;
          case '&': return Number(BigInt.asIntN(64, BigInt(l) & BigInt(r)));
          case '|': return Number(BigInt.asIntN(64, BigInt(l) | BigInt(r)));
          case '^': return Number(BigInt.asIntN(64, BigInt(l) ^ BigInt(r)));
          case '<<': return Number(BigInt.asIntN(64, BigInt(l) << BigInt(r)));
          default: return Number(BigInt.asIntN(64, BigInt(l) >> BigInt(r)));
        }
      }
      case 'neg': { var nv = ev(node.a); return typeof nv === 'number' ? -nv : null; }
      case 'bnot': { var bv = ev(node.a); return typeof bv === 'number' ? Number(~BigInt(bv)) : null; }
      case 'num': return node.v;
      case 'bool': return node.v;
      case 'filesize': return ctx.file.data.length;
      case 'int': return readInt(ctx.file.data, ev(node.arg), INTFN[node.fn]);
      case 'rule': return !!ctx.ruleResults[node.name];
      case 'str': {
        var ms = ctx.matches[node.id];
        if (node.at) { var at = ev(node.at); return at !== null && ms.some(function (m) { return m.offset === at; }); }
        if (node.range) { var lo = ev(node.range.lo), hi = ev(node.range.hi); return lo !== null && hi !== null && ms.some(function (m) { return m.offset >= lo && m.offset <= hi; }); }
        return ms.length > 0;
      }
      case 'count': {
        var cm = ctx.matches[node.id];
        if (node.range) { var clo = ev(node.range.lo), chi = ev(node.range.hi); if (clo === null || chi === null) return null; return cm.filter(function (m) { return m.offset >= clo && m.offset <= chi; }).length; }
        return cm.length;
      }
      case 'off': case 'len': {
        var i = ev(node.idx), om = ctx.matches[node.id];
        if (typeof i !== 'number' || i < 1 || i > om.length) return null;
        return node.k === 'off' ? om[i - 1].offset : om[i - 1].length;
      }
      case 'of': {
        var hits = node.set.filter(function (id) { return ctx.matches[id].length > 0; }).length, total = node.set.length;
        if (node.q === 'all') return hits === total;
        if (node.q === 'any') return hits >= 1;
        if (node.q === 'none') return hits === 0;
        if (typeof node.q === 'object') return hits >= Math.ceil(total * node.q.pct / 100);
        return hits >= node.q;
      }
    }
    return null;
  }

  function scan(compiled, files, cap) {
    cap = cap || 10000;
    return files.map(function (f) {
      var ruleResults = {}, out = [];
      compiled.rules.forEach(function (rule) {
        var matches = {};
        rule.strings.forEach(function (d) { matches[d.id] = scanString(d, f, cap); });
        var res = !!evaluate(rule.cond, { file: f, matches: matches, ruleResults: ruleResults });
        ruleResults[rule.name] = res;
        out.push({ rule: rule.name, tags: rule.tags, meta: rule.meta, matched: res, isPrivate: !!rule.flags['private'], strings: rule.strings.map(function (d) { return { id: d.id, anon: d.anon, type: d.type, isPrivate: !!d.mods['private'], matches: matches[d.id] }; }) });
      });
      var globals = compiled.rules.filter(function (r) { return r.flags.global; });
      if (globals.some(function (g) { return !ruleResults[g.name]; })) out.forEach(function (o) { o.matched = false; o.blockedByGlobal = true; });
      return { name: f.name, size: f.data.length, results: out };
    });
  }

  function xorshift(seed) {
    var x = (seed >>> 0) || 0x9E3779B9;
    return function () { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x & 255; };
  }
  function hashSeed(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; } return h; }
  function writeBytes(buf, at, arr) { for (var i = 0; i < arr.length && at + i < buf.length; i++) buf[at + i] = arr[i]; }
  function asciiBytes(s) { var o = []; for (var i = 0; i < s.length; i++) o.push(s.charCodeAt(i) & 255); return o; }
  function wideBytes(s) { var o = []; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); o.push(c & 255, c >> 8); } return o; }
  function hexBytes(s) { return (String(s).replace(/[^0-9a-fA-F]/g, '').match(/../g) || []).map(function (h) { return parseInt(h, 16); }); }

  function buildFile(spec) {
    var size = spec.size | 0, buf = new Uint8Array(size), rnd = xorshift(spec.seed != null ? spec.seed : hashSeed(spec.name || 'file'));
    var fill = spec.fill || 'zero', i;
    if (fill === 'random') for (i = 0; i < size; i++) buf[i] = rnd();
    else if (fill === 'code') {
      for (i = 0; i < size; i++) { var r = rnd(); buf[i] = r < 90 ? 0 : r < 140 ? (0x80 + (r & 0x7f)) : (r & 0x1f); }
    } else if (fill === 'text') {
      var ft = asciiBytes(spec.fillText || 'Kestrel Manufacturing. ');
      for (i = 0; i < size; i++) buf[i] = ft[i % ft.length];
    }
    if (spec.pe) {
      var pe = spec.pe === true ? {} : spec.pe;
      writeBytes(buf, 0, [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0x40]);
      for (i = 25; i < 0x3C; i++) buf[i] = 0;
      writeBytes(buf, 0x3C, [0x80, 0, 0, 0]);
      for (i = 0x40; i < 0x80; i++) buf[i] = 0;
      writeBytes(buf, 0x40, [0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21]);
      writeBytes(buf, 0x4E, asciiBytes('This program cannot be run in DOS mode.\r\r\n$'));
      var secs = pe.sections || ['.text', '.rdata', '.data', '.rsrc'];
      var hdr = 0x80;
      for (i = hdr; i < hdr + 0x18 + 0xE0 + 40 * secs.length; i++) buf[i] = 0;
      writeBytes(buf, hdr, [0x50, 0x45, 0, 0, 0x4C, 0x01, secs.length & 255, 0]);
      var ts = pe.timestamp || 0;
      writeBytes(buf, hdr + 8, [ts & 255, (ts >>> 8) & 255, (ts >>> 16) & 255, (ts >>> 24) & 255]);
      writeBytes(buf, hdr + 0x14, [0xE0, 0x00, pe.dll ? 0x02 : 0x02, pe.dll ? 0x21 : 0x01]);
      writeBytes(buf, hdr + 0x18, [0x0B, 0x01]);
      secs.forEach(function (nm, k) { writeBytes(buf, hdr + 0x18 + 0xE0 + 40 * k, asciiBytes(nm.slice(0, 8))); });
    }
    (spec.parts || []).forEach(function (pt) {
      var at = pt.at | 0;
      if (pt.ascii != null) writeBytes(buf, at, asciiBytes(pt.ascii));
      else if (pt.wide != null) writeBytes(buf, at, wideBytes(pt.wide));
      else if (pt.hex != null) writeBytes(buf, at, hexBytes(pt.hex));
    });
    return buf;
  }

  function metaText(meta) {
    return '[' + (meta || []).map(function (kv) { return typeof kv[1] === 'string' ? kv[0] + '="' + kv[1] + '"' : typeof kv[1] === 'boolean' ? kv[0] + '=' + kv[1] : kv[0] + ' =' + kv[1]; }).join(',') + ']';
  }
  function cliOutput(scanRes, opts) {
    if (typeof opts !== 'object' || !opts) opts = { s: !!opts };
    var lines = [], prefix = opts.prefix || '';
    scanRes.forEach(function (f) {
      var path = prefix + f.name, count = 0;
      f.results.forEach(function (r) {
        if (r.isPrivate) return;
        if (opts.n ? r.matched : !r.matched) return;
        if (opts.i && r.rule !== opts.i) return;
        if (opts.t && r.tags.indexOf(opts.t) < 0) return;
        count++;
        if (opts.c) return;
        lines.push((opts.e ? 'default:' : '') + r.rule + ' ' + (opts.g ? '[' + r.tags.join(',') + '] ' : '') + (opts.m ? metaText(r.meta) + ' ' : '') + path);
        if (opts.s && !opts.n) r.strings.forEach(function (s) {
          if (s.isPrivate) return;
          s.matches.forEach(function (m) { lines.push('0x' + m.offset.toString(16) + ':' + (opts.L ? m.length + ':' : '') + (s.anon ? '$' : s.id) + ': ' + (m.data != null ? m.data : '')); });
        });
      });
      if (opts.c) lines.push(opts.single ? String(count) : path + ': ' + count);
    });
    return lines.join('\n');
  }
  function matchData(data, m, isHex) {
    var out = '', n = Math.min(m.length, isHex ? 64 : 512), hx2 = function (b) { return (b < 16 ? '0' : '') + b.toString(16).toUpperCase(); };
    for (var i = 0; i < n; i++) {
      var b = data[m.offset + i];
      if (isHex) out += (i ? ' ' : '') + hx2(b);
      else out += b >= 32 && b <= 126 ? String.fromCharCode(b) : '\\x' + hx2(b);
    }
    return out + (isHex && m.length > n ? ' ...' : '');
  }

  LIB.yara = { compile: function (src) { try { return compile(src); } catch (e) { if (e instanceof YaraError) return { error: e.message, line: e.line, rule: e.rule || null }; throw e; } }, scan: scan, buildFile: buildFile, cliOutput: cliOutput, matchData: matchData, metaText: metaText, latin1: latin1 };

  var T = root.SOC_TOOLS;
  if (!T || !root.document) return;
  var esc = T.esc, TOOL = 'yara';

  function startScreen(host, params) {
    host.innerHTML = '<div class="yara-loading muted">Loading scenarios...</div>';
    T.loadCatalog(TOOL).then(function (items) {
      var html = '<section class="yara-start"><div class="yara-start-head"><div class="eyebrow">Analyst toolkit</div><h1>Kestrel YARA Lab</h1>' +
        '<p class="muted">Write YARA rules and run them against a scenario\'s sample files. See which files match, which strings hit at which offsets, and why a condition passed or failed. The samples are harmless synthetic byte arrays shaped like the real thing.</p></div>';
      html += '<h3 class="yara-start-sub">Practice scenarios</h3><div class="yara-cat">';
      items.forEach(function (s) {
        html += '<a class="card yara-cat-card" href="' + esc(T.href(TOOL, { scenario: s.id, back: params.back })) + '"><div class="eyebrow">' + esc(s.week ? 'Week ' + s.week : 'Tutorial') + '</div><h3>' + esc(s.title) + '</h3><p class="muted small">' + esc(s.summary || '') + '</p></a>';
      });
      if (!items.length) html += '<p class="muted">No practice scenarios are installed.</p>';
      html += '</div></section>';
      host.innerHTML = html;
    });
  }

  function render(host, params) {
    var sid = params.scenario;
    if (!sid) return startScreen(host, params);
    host.innerHTML = '<div class="yara-loading muted">Loading scenario...</div>';
    T.loadData(TOOL, sid).then(function (d) { workspace(host, params, d, sid); }, function () {
      host.innerHTML = '<div class="notice">Scenario "' + esc(sid) + '" could not be loaded. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">See all scenarios</a></div>';
    });
  }

  function hx(n, w) { var s = n.toString(16).toUpperCase(); while (s.length < (w || 2)) s = '0' + s; return s; }
  function fmtSize(n) { return n >= 1024 ? (Math.round(n / 102.4) / 10) + ' KB' : n + ' B'; }

  var HL_KW = { all: 1, and: 1, any: 1, ascii: 1, at: 1, contains: 1, entrypoint: 1, 'false': 1, filesize: 1, fullword: 1, 'for': 1, global: 1, 'in': 1, 'import': 1, include: 1, matches: 1, nocase: 1, none: 1, not: 1, of: 1, or: 1, 'private': 1, them: 1, 'true': 1, wide: 1, xor: 1, base64: 1, base64wide: 1, rule: 1 };
  function highlight(src, errLine) {
    var re = /(\/\*[\s\S]*?(?:\*\/|$))|(\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*"?)|(=\s*)(\{[^}]*\}?)|(\/(?:[^\/\\\n]|\\.)+\/[is]*)|([$#@!][A-Za-z0-9_]*\*?)|(\b(?:meta|strings|condition)\s*:)|(\b0x[0-9A-Fa-f]+\b|\b\d+(?:KB|MB)?\b)|([A-Za-z_][A-Za-z0-9_]*)/g;
    var out = '', last = 0, m, prevWord = '';
    var wrap = function (cls, s) { return '<span class="' + cls + '">' + esc(s).replace(/\n/g, '</span>\n<span class="' + cls + '">') + '</span>'; };
    while ((m = re.exec(src))) {
      out += esc(src.slice(last, m.index));
      last = re.lastIndex;
      if (m[1] || m[2]) out += wrap('yara-t-com', m[0]);
      else if (m[3]) out += wrap('yara-t-str', m[3]);
      else if (m[5] != null) out += esc(m[4]) + wrap('yara-t-hex', m[5]);
      else if (m[6]) out += wrap('yara-t-re', m[6]);
      else if (m[7]) out += wrap('yara-t-var', m[7]);
      else if (m[8]) out += wrap('yara-t-sec', m[8]);
      else if (m[9]) out += wrap('yara-t-num', m[9]);
      else if (m[10]) {
        var w = m[10];
        if (prevWord === 'rule') out += wrap('yara-t-name', w);
        else if (HL_KW[w]) out += wrap(w === 'rule' || w === 'private' || w === 'global' || w === 'import' ? 'yara-t-decl' : 'yara-t-kw', w);
        else if (/^u?int(8|16|32)(be)?$/.test(w)) out += wrap('yara-t-fn', w);
        else out += esc(w);
        prevWord = w;
        continue;
      }
      prevWord = '';
    }
    out += esc(src.slice(last));
    return out.split('\n').map(function (l, i) { return '<span class="yara-ln' + (i + 1 === errLine ? ' yara-ln-err' : '') + '">' + l + '</span>'; }).join('\n') + '\n';
  }

  var YARA_HELP = ['YARA 4.5.2, the pattern matching swiss army knife.', 'Usage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID', '', 'Mandatory arguments to long options are mandatory for short options too.', '',
    '  -c,  --count                       print only number of matches',
    '  -g,  --print-tags                  print tags',
    '  -i,  --identifier=IDENTIFIER       print only rules named IDENTIFIER',
    '  -L,  --print-string-length         print length of matched strings',
    '  -m,  --print-meta                  print metadata',
    '  -n,  --negate                      print only not satisfied rules (negate)',
    '  -r,  --recursive                   recursively search directories',
    '  -s,  --print-strings               print matching strings',
    '  -t,  --tag=TAG                     print only rules tagged as TAG',
    '  -e,  --print-namespace             print rules\' namespace',
    '  -w,  --no-warnings                 disable warnings',
    '  -v,  --version                     show version information',
    '  -h,  --help                        show this help and exit', '',
    'Kestrel YARA Lab supports the options above. Example: yara -s -m rule.yar samples/'];

  function workspace(host, params, data, sid) {
    var LY = LIB.yara, st = T.state(TOOL, sid);
    var files = (data.files || []).map(function (spec) { return { name: spec.name, desc: spec.desc || '', data: LY.buildFile(spec) }; });
    var ruleText = typeof st.rule === 'string' ? st.rule : (data.rule || '');
    var last = null, selFile = 0, view = 'matches', ptab = 'terminal', hexPage = 0, hexHl = null, strFilter = '', errLine = 0, errCount = 0;
    var PAGE = 512, folder = String(sid).toUpperCase(), promptTxt = 'analyst@kst-sandbox-01:~/' + sid + '$ ';
    var ico = {
      files: '<svg viewBox="0 0 24 24" width="24" height="24"><path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z M14 3v5h5" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>',
      search: '<svg viewBox="0 0 24 24" width="24" height="24"><circle cx="10.5" cy="10.5" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M15 15l5.5 5.5" stroke="currentColor" stroke-width="1.4"/></svg>',
      scm: '<svg viewBox="0 0 24 24" width="24" height="24"><circle cx="7" cy="5.5" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="7" cy="18.5" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="17" cy="8.5" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M7 7.5v9M17 10.5c0 4-10 2-10 6" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>',
      run: '<svg viewBox="0 0 24 24" width="24" height="24"><path d="M8 5l11 7-11 7z" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>',
      ext: '<svg viewBox="0 0 24 24" width="24" height="24"><path d="M4 9h6v6H4zM10 15h6v6h-6zM4 15h6v6H4zM14 3h7v7h-7z" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>'
    };

    var html = '<div class="yara-wrap yara-app"><div class="yara-lab"><span class="yara-lab-name">Kestrel YARA Lab</span><span class="yara-lab-sub">' + esc(data.title) + '</span><a class="yara-lab-link" href="' + esc(T.href(TOOL, { back: params.back })) + '">Scenarios</a></div>';
    if (data.brief) html += '<details class="yara-brief" open><summary>Briefing</summary><div class="yara-brief-body">' + data.brief + '</div></details>';
    html += '<div class="yara-win"><div class="yara-titlebar"><span class="yara-appmark" aria-hidden="true">&#x276E;&#x276F;</span><nav class="yara-menubar">' + ['File', 'Edit', 'Selection', 'View', 'Go', 'Run', 'Terminal', 'Help'].map(function (m) { return '<button type="button" data-na="The ' + m + ' menu">' + m + '</button>'; }).join('') + '</nav><div class="yara-wtitle">rule.yar - ' + esc(sid) + ' - Kestrel YARA Lab</div><div class="yara-winctl" aria-hidden="true"><span>&#x2014;</span><span>&#x25A1;</span><span>&#x2715;</span></div></div>';
    html += '<div class="yara-body"><nav class="yara-activity"><button type="button" class="yara-act-on yara-act-exp" title="Explorer" aria-label="Explorer">' + ico.files + '</button><button type="button" data-na="Search" title="Search" aria-label="Search">' + ico.search + '</button><button type="button" data-na="Source Control" title="Source Control" aria-label="Source Control">' + ico.scm + '</button><button type="button" data-na="Run and Debug" title="Run and Debug" aria-label="Run and Debug">' + ico.run + '</button><button type="button" data-na="Extensions" title="Extensions" aria-label="Extensions">' + ico.ext + '</button></nav>';
    html += '<aside class="yara-explorer"><div class="yara-exp-h">Explorer</div><div class="yara-exp-folder"><span class="yara-chev">&#x25BE;</span>' + esc(folder) + '</div><div class="yara-exp-item yara-exp-on"><span class="yara-fi yara-fi-yar">{}</span>rule.yar</div><div class="yara-exp-item yara-exp-dir"><span class="yara-chev">&#x25BE;</span>samples</div><div class="yara-exp-files"></div></aside>';
    html += '<section class="yara-edgroup"><div class="yara-tabs"><div class="yara-etab"><span class="yara-fi yara-fi-yar">{}</span>rule.yar<span class="yara-etab-x" aria-hidden="true">&#x2715;</span></div><div class="yara-etab-actions"><button type="button" class="yara-run" title="Run rule (Ctrl+Enter)"><span aria-hidden="true">&#x25B7;</span> Run rule</button><button type="button" class="yara-mini" data-act="reset" title="Reset to scenario rule">Reset to scenario rule</button></div></div>';
    html += '<div class="yara-crumbs">' + esc(sid) + ' &#x203A; <span class="yara-fi yara-fi-yar">{}</span> rule.yar</div>';
    html += '<div class="yara-editor"><pre class="yara-gutter" aria-hidden="true"></pre><div class="yara-code"><pre class="yara-hl" aria-hidden="true"></pre><textarea class="yara-src" spellcheck="false" wrap="off" aria-label="YARA rule"></textarea></div></div>';
    html += '<div class="yara-panel"><div class="yara-ptabs" role="tablist">' + [['problems', 'Problems'], ['terminal', 'Terminal'], ['results', 'Results'], ['matches', 'Matches'], ['strings', 'Strings'], ['hex', 'Hex']].map(function (t) { return '<button type="button" role="tab" class="yara-ptab' + (/^(matches|strings|hex)$/.test(t[0]) ? ' yara-vtab' : '') + '" data-p="' + t[0] + '"' + (/^(matches|strings|hex)$/.test(t[0]) ? ' data-view="' + t[0] + '"' : '') + '>' + t[1] + (t[0] === 'problems' ? '<span class="yara-pcount"></span>' : '') + '</button>'; }).join('') + '<label class="yara-filepick"><span>File</span><select class="yara-filesel" aria-label="Sample file">' + files.map(function (f, i) { return '<option value="' + i + '">' + esc(f.name) + '</option>'; }).join('') + '</select></label></div>';
    html += '<div class="yara-pbody"><div class="yara-pp" data-pp="problems"><div class="yara-msg" aria-live="polite"></div></div>';
    html += '<div class="yara-pp" data-pp="terminal"><pre class="yara-cli-out"></pre></div>';
    html += '<div class="yara-pp" data-pp="results"><div class="yara-sumline"><span class="yara-sum"></span></div><div class="yara-table-wrap"></div></div>';
    html += '<div class="yara-pp yara-viewer" data-pp="viewer"><div class="yara-vhead"><strong class="yara-vname"></strong><span class="yara-vdesc"></span></div><div class="yara-vbody"></div></div></div></div>';
    html += '</section></div><div class="yara-status"><span class="yara-st-err"></span><span class="yara-st-run"></span><span class="yara-st-r"><span class="yara-st-pos">Ln 1, Col 1</span><span>Spaces: 4</span><span>UTF-8</span><span>LF</span><span>YARA</span></span></div></div><div class="yara-toast" role="status" hidden></div></div>';
    host.innerHTML = html;

    var $ = function (s) { return host.querySelector(s); };
    var srcEl = $('.yara-src'), gut = $('.yara-gutter'), hl = $('.yara-hl'), msg = $('.yara-msg'), toastEl = $('.yara-toast'), toastT = null;
    srcEl.value = ruleText;
    function toast(m) { toastEl.textContent = m; toastEl.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { toastEl.hidden = true; }, 2800); }

    function drawGutter(errL) {
      if (errL != null) errLine = errL;
      var n = srcEl.value.split('\n').length, h = '';
      for (var i = 1; i <= n; i++) h += (i === errLine ? '<span class="yara-errline">' + i + '</span>' : i) + '\n';
      gut.innerHTML = h;
      hl.innerHTML = highlight(srcEl.value, errLine);
      syncScroll();
    }
    function syncScroll() { gut.scrollTop = srcEl.scrollTop; hl.scrollTop = srcEl.scrollTop; hl.scrollLeft = srcEl.scrollLeft; }
    function setPos() {
      var p = srcEl.selectionStart || 0, before = srcEl.value.slice(0, p), ln = before.split('\n').length, col = p - before.lastIndexOf('\n');
      $('.yara-st-pos').textContent = 'Ln ' + ln + ', Col ' + col;
    }
    function showPanel(p) {
      ptab = p;
      Array.prototype.forEach.call(host.querySelectorAll('.yara-ptab'), function (b) { var on = b.getAttribute('data-p') === p; b.classList.toggle('yara-ptab-on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
      var vp = /^(matches|strings|hex)$/.test(p) ? 'viewer' : p;
      Array.prototype.forEach.call(host.querySelectorAll('.yara-pp'), function (d) { d.hidden = d.getAttribute('data-pp') !== vp; });
      $('.yara-filepick').hidden = vp !== 'viewer';
      if (vp === 'viewer') { view = p; drawViewer(); }
    }
    function drawFiles() {
      $('.yara-exp-files').innerHTML = files.map(function (f, i) {
        var hit = last && last.res[i].results.some(function (r) { return r.matched && !r.isPrivate; });
        return '<button type="button" class="yara-file yara-exp-item yara-exp-file' + (i === selFile ? ' yara-exp-sel' : '') + (hit ? ' yara-exp-hit' : '') + '" data-i="' + i + '" title="' + esc(f.desc) + '"><span class="yara-fi yara-fi-bin">01</span><span class="yara-exp-name">' + esc(f.name) + '</span>' + (hit ? '<span class="yara-exp-badge" title="Matched by the rule"></span>' : '') + '</button>';
      }).join('');
      $('.yara-filesel').value = String(selFile);
    }
    var termHist = [], cmdHist = [], cmdPos = 0;
    function compileError(c) { return c.rule ? 'error: rule "' + c.rule + '" in rule.yar(' + c.line + '): ' + c.error : 'rule.yar(' + c.line + '): error: ' + c.error; }
    function yaraCmd(args) {
      var o = {}, pos = [], longs = { count: 'c', 'print-tags': 'g', 'print-string-length': 'L', 'print-meta': 'm', negate: 'n', recursive: 'r', 'print-strings': 's', 'print-namespace': 'e', 'no-warnings': 'w', version: 'v', help: 'h', 'fast-scan': 'f', identifier: 'i', tag: 't', threads: 'p', timeout: 'a', 'max-rules': 'l', 'skip-larger': 'z', 'stack-size': 'k' };
      var withArg = { i: 1, t: 1, p: 1, a: 1, l: 1, z: 1, k: 1, d: 1 };
      for (var k = 0; k < args.length; k++) {
        var a = args[k];
        if (/^--/.test(a)) {
          var kv = a.slice(2).split('='), sh = longs[kv[0]];
          if (!sh) return ['yara: unrecognized option \'' + a + '\'', 'Usage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID', 'Try `--help` for more options'];
          if (withArg[sh]) { var v = kv.length > 1 ? kv.slice(1).join('=') : args[++k]; if (v == null) return ['yara: option \'--' + kv[0] + '\' requires an argument']; o[sh] = v; } else o[sh] = true;
        } else if (/^-./.test(a)) {
          for (var q = 1; q < a.length; q++) {
            var ch = a[q];
            if (!/[cgLmnrsewvhfitpalzkd]/.test(ch)) return ['yara: unknown option \'-' + ch + '\'', 'Usage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID', 'Try `--help` for more options'];
            if (withArg[ch]) { var v2 = a.slice(q + 1) || args[++k]; if (v2 == null) return ['yara: option requires an argument -- \'' + ch + '\'']; o[ch] = v2; break; }
            o[ch] = true;
          }
        } else pos.push(a);
      }
      if (o.h) return YARA_HELP;
      if (o.v) return ['4.5.2'];
      if (pos.length < 2) return ['yara: wrong number of arguments', 'Usage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID', '', 'Try `--help` for more options'];
      var target = pos[pos.length - 1], rulesFiles = pos.slice(0, -1);
      for (var r = 0; r < rulesFiles.length; r++) if (rulesFiles[r].replace(/^\.\//, '') !== 'rule.yar') return ['error: could not open file: ' + rulesFiles[r]];
      var c = LY.compile(srcEl.value);
      if (c.error) return [compileError(c)];
      var t = target.replace(/^\.\//, ''), pick = null, single = false;
      if (/^samples\/?$/.test(t)) pick = files.map(function (f, i) { return i; });
      else {
        var fi = /^samples\//.test(t) ? files.map(function (f) { return f.name; }).indexOf(t.slice(8)) : -1;
        if (fi < 0) return ['error scanning ' + target + ': could not open file' + (/\s/.test(t) ? '' : '. Sample files are in samples/ (try ls samples); quote names that contain spaces')];
        pick = [fi]; single = true;
      }
      var res = LY.scan(c, pick.map(function (i) { return files[i]; }), 10000);
      res.forEach(function (f, j) { f.results.forEach(function (rr) { rr.strings.forEach(function (s) { s.matches.forEach(function (m) { m.data = LY.matchData(files[pick[j]].data, m, s.type === 'hex'); }); }); }); });
      var out = LY.cliOutput(res, { s: o.s, m: o.m, g: o.g, L: o.L, c: o.c, n: o.n, e: o.e, i: o.i, t: o.t, prefix: 'samples/', single: single });
      return out ? out.split('\n') : [];
    }
    function shellCmd(line) {
      var args = [], cur = null, qch = null;
      for (var i = 0; i < line.length; i++) {
        var ch = line[i];
        if (qch) { if (ch === qch) qch = null; else cur += ch; continue; }
        if (ch === '"' || ch === "'") { qch = ch; if (cur == null) cur = ''; continue; }
        if (ch === '\\' && i + 1 < line.length) { cur = (cur || '') + line[++i]; continue; }
        if (/\s/.test(ch)) { if (cur != null) args.push(cur); cur = null; continue; }
        cur = (cur || '') + ch;
      }
      if (cur != null) args.push(cur);
      if (!args.length) return [];
      var cmd = args[0];
      if (cmd === 'yara' || cmd === 'yara64' || cmd === 'yara64.exe' || cmd === 'yara.exe') return yaraCmd(args.slice(1));
      if (cmd === 'clear' || cmd === 'cls') { termHist = []; return null; }
      if (cmd === 'ls' || cmd === 'dir') {
        var d = (args[1] || '').replace(/\/$/, '');
        if (!d || d === '.') return ['rule.yar  samples'];
        if (d === 'samples') return files.map(function (f) { return f.name; });
        return ['ls: cannot access \'' + args[1] + '\': No such file or directory'];
      }
      if (cmd === 'cat' && args[1] === 'rule.yar') return srcEl.value.split('\n');
      if (cmd === 'pwd') return ['/home/analyst/' + sid];
      if (cmd === 'help') return ['Commands here: yara [OPTIONS] rule.yar samples/  (or samples/<file>), yara -h, ls samples, cat rule.yar, clear.', 'Run rule in the editor runs: yara -s -m rule.yar samples/'];
      return [cmd + ': command not found (this terminal runs yara, ls, cat, pwd and clear)'];
    }
    function term(cmd, lines) {
      if (cmd != null) {
        termHist.push('<span class="yara-tp">' + esc(promptTxt) + '</span>' + esc(cmd));
        (lines || []).forEach(function (l) { termHist.push(/^0x[0-9a-f]+:/.test(l) ? '<span class="yara-to">' + esc(l) + '</span>' : /(^|: )error[: ]|^yara: /.test(l) ? '<span class="yara-terr">' + esc(l) + '</span>' : '<span class="yara-trule">' + esc(l) + '</span>'); });
        if (termHist.length > 1500) termHist.splice(0, termHist.length - 1500);
      }
      var out = $('.yara-cli-out');
      out.innerHTML = termHist.join('\n') + (termHist.length ? '\n' : '') + '<span class="yara-pline"><span class="yara-tp">' + esc(promptTxt) + '</span><input type="text" class="yara-cmd" spellcheck="false" autocomplete="off" aria-label="Terminal command"></span>';
      var pp = out.parentNode; if (pp) pp.scrollTop = pp.scrollHeight;
    }

    function runRule(logIt) {
      var c = LY.compile(srcEl.value);
      st.rule = srcEl.value; T.saveState();
      if (c.error) {
        errCount = 1;
        msg.className = 'yara-msg yara-msg-err';
        msg.innerHTML = '<div class="yara-prob-file"><span class="yara-fi yara-fi-yar">{}</span>rule.yar <span class="yara-prob-dir">' + esc(sid) + '</span> <span class="yara-pcount-in">1</span></div><div class="yara-prob"><span class="yara-prob-ico" aria-hidden="true">&#x2297;</span><span>error: line ' + c.line + ': ' + esc(c.error) + '</span><span class="yara-prob-src">yara</span><span class="yara-prob-ln">[Ln ' + c.line + ']</span></div>';
        drawGutter(c.line);
        last = null;
        $('.yara-table-wrap').innerHTML = '<p class="yara-dim">Fix the error to run the rule.</p>';
        $('.yara-sum').textContent = '';
        term('yara -s -m rule.yar samples/', [compileError(c)]);
        $('.yara-pcount').textContent = '1';
        $('.yara-st-err').innerHTML = '<span aria-hidden="true">&#x2297;</span> 1  <span aria-hidden="true">&#x26A0;</span> 0';
        $('.yara-st-run').textContent = 'Compile failed';
        drawFiles();
        if (logIt) { T.log(TOOL, 'rule error', sid + ': line ' + c.line + ': ' + c.error); showPanel('problems'); }
        return;
      }
      errCount = 0;
      drawGutter(0);
      var t0 = Date.now();
      var res = LY.scan(c, files, 10000);
      res.forEach(function (f, i) { f.results.forEach(function (r) { r.strings.forEach(function (s) { s.matches.forEach(function (m) { m.data = LY.matchData(files[i].data, m, s.type === 'hex'); }); }); }); });
      last = { compiled: c, res: res, ms: Date.now() - t0 };
      var nRules = c.rules.length, hitFiles = res.filter(function (f) { return f.results.some(function (r) { return r.matched && !r.isPrivate; }); }).length;
      msg.className = 'yara-msg yara-msg-ok';
      msg.textContent = 'No problems have been detected in the workspace.';
      $('.yara-pcount').textContent = '';
      $('.yara-st-err').innerHTML = '<span aria-hidden="true">&#x2297;</span> 0  <span aria-hidden="true">&#x26A0;</span> 0';
      $('.yara-st-run').textContent = 'Compiled ' + nRules + ' rule' + (nRules === 1 ? '' : 's') + ', scanned ' + files.length + ' files in ' + last.ms + ' ms';
      $('.yara-sum').textContent = hitFiles + ' of ' + files.length + ' files matched';
      drawTable();
      var cli = LY.cliOutput(res, { s: true, m: true, prefix: 'samples/' });
      term('yara -s -m rule.yar samples/', cli ? cli.split('\n') : []);
      drawFiles();
      if (ptab === 'problems' && logIt) showPanel('terminal');
      else if (/^(matches|strings|hex)$/.test(ptab)) drawViewer();
      if (logIt) T.log(TOOL, 'rule run', sid + ': ' + c.rules.map(function (r) { return r.name; }).join(',') + ' -> ' + res.filter(function (f) { return f.results.some(function (r) { return r.matched; }); }).map(function (f) { return f.name; }).join(', '));
    }

    function drawTable() {
      if (!last) return;
      var rules = last.compiled.rules.filter(function (r) { return !r.flags['private']; });
      var h = '<table class="yara-table"><thead><tr><th>File</th><th>Size</th><th>First bytes</th>' + rules.map(function (r) { return '<th>' + esc(r.name) + '</th>'; }).join('') + '</tr></thead><tbody>';
      last.res.forEach(function (f, i) {
        var d = files[i].data, fb = [];
        for (var k = 0; k < Math.min(4, d.length); k++) fb.push(hx(d[k]));
        h += '<tr class="' + (i === selFile ? 'yara-sel' : '') + '" data-i="' + i + '"><td><button type="button" class="yara-file" data-i="' + i + '">' + esc(f.name) + '</button></td><td>' + fmtSize(f.size) + '</td><td><code>' + fb.join(' ') + '</code></td>';
        rules.forEach(function (rule) {
          var r = f.results.filter(function (x) { return x.rule === rule.name; })[0];
          var hits = r.strings.filter(function (s) { return s.matches.length; }).map(function (s) { return (s.anon ? '$' : s.id) + (s.matches.length > 1 ? ' x' + s.matches.length : ''); });
          h += '<td>' + (r.matched ? '<span class="yara-hit">MATCH</span>' : '<span class="yara-miss">no match</span>') + (hits.length ? '<div class="yara-hits">' + esc(hits.join(', ')) + '</div>' : '') + '</td>';
        });
        h += '</tr>';
      });
      h += '</tbody></table>';
      $('.yara-table-wrap').innerHTML = h;
    }

    function fileMatches(i) {
      var out = [];
      if (!last) return out;
      last.res[i].results.forEach(function (r) { r.strings.forEach(function (s) { s.matches.forEach(function (m) { out.push({ rule: r.rule, id: s.anon ? '$' : s.id, m: m }); }); }); });
      out.sort(function (a, b) { return a.m.offset - b.m.offset; });
      return out;
    }

    function drawViewer() {
      var f = files[selFile];
      if (!f) return;
      $('.yara-vname').textContent = 'samples/' + f.name + ' (' + f.data.length.toLocaleString('en-US') + ' bytes)';
      $('.yara-vdesc').textContent = f.desc;
      var body = $('.yara-vbody'), h = '';
      if (view === 'matches') {
        var fm = fileMatches(selFile);
        if (!last) h = '<p class="yara-dim">Run the rule to see string matches.</p>';
        else if (!fm.length) h = '<p class="yara-dim">No string in any rule was found in this file.</p>';
        else {
          h = '<div class="yara-scroll"><table class="yara-mtable"><thead><tr><th>Offset</th><th>Rule</th><th>String</th><th>Form</th><th>Length</th><th>Data</th></tr></thead><tbody>';
          fm.slice(0, 500).forEach(function (x) { h += '<tr><td><button type="button" class="yara-off" data-off="' + x.m.offset + '" data-len="' + x.m.length + '">0x' + hx(x.m.offset, 1) + '</button></td><td>' + esc(x.rule) + '</td><td><code>' + esc(x.id) + '</code></td><td>' + esc(x.m.variant) + '</td><td>' + x.m.length + '</td><td><code>' + esc(x.m.data) + '</code></td></tr>'; });
          h += '</tbody></table></div>';
          if (fm.length > 500) h += '<p class="yara-dim">Showing the first 500 of ' + fm.length + ' matches.</p>';
        }
      } else if (view === 'strings') {
        if (!f.strings) {
          var list = [], d = f.data, run = '', start = 0, i2;
          for (i2 = 0; i2 <= d.length; i2++) {
            var b = i2 < d.length ? d[i2] : 0;
            if (b >= 32 && b < 127) { if (!run) start = i2; run += String.fromCharCode(b); }
            else { if (run.length >= 5) list.push({ off: start, s: run, w: false }); run = ''; }
          }
          run = '';
          for (i2 = 0; i2 + 1 < d.length; i2 += 1) {
            if (d[i2] >= 32 && d[i2] < 127 && d[i2 + 1] === 0) { if (!run) start = i2; run += String.fromCharCode(d[i2]); i2++; }
            else { if (run.length >= 5) list.push({ off: start, s: run, w: true }); run = ''; }
          }
          if (run.length >= 5) list.push({ off: start, s: run, w: true });
          list.sort(function (a, b2) { return a.off - b2.off; });
          f.strings = list;
        }
        var fl = strFilter.toLowerCase(), shown = f.strings.filter(function (x) { return !fl || x.s.toLowerCase().indexOf(fl) >= 0; });
        h = '<div class="yara-sfilter"><input type="text" class="yara-strfilter" placeholder="Filter strings" value="' + esc(strFilter) + '" aria-label="Filter strings"><span class="yara-dim">' + shown.length + ' of ' + f.strings.length + ' strings (5+ printable characters, like strings and strings -el)</span></div>';
        h += '<div class="yara-scroll yara-strings"><table class="yara-mtable"><tbody>' + shown.slice(0, 1500).map(function (x) { return '<tr><td><button type="button" class="yara-off" data-off="' + x.off + '" data-len="' + (x.w ? x.s.length * 2 : x.s.length) + '">0x' + hx(x.off, 1) + '</button></td><td>' + (x.w ? 'UTF-16LE' : 'ASCII') + '</td><td><code>' + esc(x.s.length > 200 ? x.s.slice(0, 200) + '...' : x.s) + '</code></td></tr>'; }).join('') + '</tbody></table></div>';
      } else {
        var dd = f.data, pages = Math.max(1, Math.ceil(dd.length / PAGE));
        if (hexPage >= pages) hexPage = pages - 1;
        var base = hexPage * PAGE, ranges = fileMatches(selFile).map(function (x) { return [x.m.offset, x.m.offset + x.m.length]; });
        var inR = function (o) { if (hexHl && o >= hexHl[0] && o < hexHl[1]) return 2; for (var q = 0; q < ranges.length; q++) if (o >= ranges[q][0] && o < ranges[q][1]) return 1; return 0; };
        h = '<div class="yara-hexnav"><button type="button" class="yara-mini" data-act="pprev">Previous</button><span>0x' + hx(base, 1) + ' to 0x' + hx(Math.min(dd.length, base + PAGE) - 1, 1) + ' (page ' + (hexPage + 1) + ' of ' + pages + ')</span><button type="button" class="yara-mini" data-act="pnext">Next</button><label>Go to offset <input type="text" class="yara-goto" placeholder="0x1F40 or 8000" aria-label="Go to offset"></label></div>';
        h += '<div class="yara-scroll"><pre class="yara-hex"><span class="yara-hexhead">Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  Decoded text</span>\n';
        for (var o = base; o < Math.min(dd.length, base + PAGE); o += 16) {
          var line = '<span class="yara-hexoff">' + hx(o, 8) + '</span>  ', asc = '';
          for (var j = 0; j < 16; j++) {
            if (o + j < dd.length) {
              var by = dd[o + j], hlv = inR(o + j), cell = hx(by), ch = by >= 32 && by < 127 ? esc(String.fromCharCode(by)) : '.';
              line += (hlv ? '<span class="yara-hl' + hlv + '">' + cell + '</span>' : (by ? cell : '<span class="yara-hex0">' + cell + '</span>')) + ' ';
              asc += hlv ? '<span class="yara-hl' + hlv + '">' + ch + '</span>' : ch;
            } else line += '   ';
            if (j === 7) line += ' ';
          }
          h += line + ' ' + asc + '\n';
        }
        h += '</pre></div>';
      }
      body.innerHTML = h;
      var sfi = body.querySelector('.yara-strfilter');
      if (sfi) {
        sfi.addEventListener('input', function () { strFilter = sfi.value; var pos = sfi.selectionStart; drawViewer(); var n = body.querySelector('.yara-strfilter'); n.focus(); n.setSelectionRange(pos, pos); });
      }
      var gt = body.querySelector('.yara-goto');
      if (gt) gt.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter') return;
        var v = gt.value.trim(), off = /^0x/i.test(v) ? parseInt(v, 16) : parseInt(v, 10);
        if (!isNaN(off) && off >= 0 && off < f.data.length) { hexPage = Math.floor(off / PAGE); hexHl = [off, off + 1]; drawViewer(); }
      });
    }
    function pickFile(i) {
      selFile = i; hexPage = 0; hexHl = null; drawTable(); drawFiles();
      if (!/^(matches|strings|hex)$/.test(ptab)) showPanel('matches'); else drawViewer();
    }

    host.addEventListener('click', function (e) {
      var t = e.target.closest('button');
      if (!t || !host.contains(t)) return;
      if (t.hasAttribute('data-na')) { toast(t.getAttribute('data-na') + ': not used in this course. Edit rule.yar and press Run rule.'); return; }
      if (t.classList.contains('yara-act-exp')) { var ex = $('.yara-explorer'); ex.hidden = !ex.hidden; t.classList.toggle('yara-act-on', !ex.hidden); return; }
      if (t.classList.contains('yara-run')) { runRule(true); return; }
      if (t.classList.contains('yara-file')) { pickFile(parseInt(t.getAttribute('data-i'), 10)); return; }
      if (t.classList.contains('yara-ptab')) { showPanel(t.getAttribute('data-p')); return; }
      if (t.classList.contains('yara-off')) {
        var off = parseInt(t.getAttribute('data-off'), 10), len = parseInt(t.getAttribute('data-len'), 10) || 1;
        hexHl = [off, off + len]; hexPage = Math.floor(off / PAGE); showPanel('hex');
        return;
      }
      var act = t.getAttribute('data-act');
      if (act === 'reset') { srcEl.value = data.rule || ''; runRule(false); T.log(TOOL, 'rule reset', sid); }
      else if (act === 'pprev') { hexPage = Math.max(0, hexPage - 1); drawViewer(); }
      else if (act === 'pnext') { hexPage++; drawViewer(); }
    });
    $('.yara-filesel').addEventListener('change', function () { pickFile(parseInt(this.value, 10) || 0); });
    srcEl.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runRule(true); }
      else if (e.key === 'Tab') {
        e.preventDefault();
        var s = srcEl.selectionStart, en = srcEl.selectionEnd;
        srcEl.value = srcEl.value.slice(0, s) + '    ' + srcEl.value.slice(en);
        srcEl.selectionStart = srcEl.selectionEnd = s + 4;
        drawGutter(0);
      }
    });
    $('.yara-cli-out').addEventListener('keydown', function (e) {
      var inp = e.target;
      if (!inp.classList || !inp.classList.contains('yara-cmd')) return;
      if (e.key === 'Enter') {
        e.preventDefault();
        var line = inp.value, out = shellCmd(line);
        if (line.trim()) { cmdHist.push(line); cmdPos = cmdHist.length; T.log(TOOL, 'terminal', sid + ': ' + line.slice(0, 120)); }
        if (out === null) term(); else term(line, out);
        var ni = host.querySelector('.yara-cmd'); if (ni) ni.focus();
      } else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
        e.preventDefault();
        cmdPos = Math.max(0, Math.min(cmdHist.length, cmdPos + (e.key === 'ArrowUp' ? -1 : 1)));
        inp.value = cmdHist[cmdPos] || '';
      } else if (e.key === 'Tab') {
        e.preventDefault();
        var m = /(^|\s)(samples\/)?([^\s]*)$/.exec(inp.value);
        if (m && m[2]) {
          var cands = files.map(function (f) { return f.name.replace(/ /g, '\\ '); }).filter(function (n) { return n.indexOf(m[3]) === 0; });
          if (cands.length === 1) inp.value = inp.value.slice(0, inp.value.length - m[3].length) + cands[0];
          else if (cands.length > 1) term(inp.value, cands);
        }
      } else if (e.key === 'l' && e.ctrlKey) { e.preventDefault(); termHist = []; term(); host.querySelector('.yara-cmd').focus(); }
    });
    $('.yara-pp[data-pp="terminal"]').addEventListener('click', function (e) { if (e.target.tagName !== 'INPUT' && !String(window.getSelection && window.getSelection())) { var ci = host.querySelector('.yara-cmd'); if (ci) ci.focus(); } });
    srcEl.addEventListener('input', function () { drawGutter(0); setPos(); });
    srcEl.addEventListener('keyup', setPos);
    srcEl.addEventListener('click', setPos);
    srcEl.addEventListener('scroll', syncScroll);
    drawGutter(0);
    showPanel('terminal');
    runRule(false);
    T.log(TOOL, 'scenario opened', sid);
  }

  T.register({ id: TOOL, name: 'Kestrel YARA Lab', category: 'Analyst toolkit', description: 'Write YARA rules and run them against sample files: matches per file, string hits by offset, hex and strings views, clear syntax errors.', render: render });
})();
