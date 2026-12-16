(function () {
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};

  var FLAVOR_NAMES = { pcre2: 'PCRE2', ecmascript: 'ECMAScript', python: 'Python', golang: 'Golang' };
  function convert(pattern, flags, flavor) {
    var notes = [], p = String(pattern == null ? '' : pattern), f = String(flags || '');
    if (flavor === 'ecmascript') {
      f = f.split('').filter(function (c, i, a) { return 'dgimsuyv'.indexOf(c) >= 0 && a.indexOf(c) === i; }).join('');
      var py = /\(\?P[<=]|^\(\?[aiLmsux]+\)|\\[AZ]/.exec(p);
      return { pattern: p, flags: f, notes: notes, pyHint: py ? py[0] : null };
    }
    if (flavor === 'golang') {
      var bad = /\(\?<?[=!]|\\[1-9]|\\k<|\\Z|\(\?>|[*+?}]\+/.exec(p.replace(/\\\\/g, '  '));
      if (bad) return { pattern: p, flags: f, notes: notes, error: 'error parsing regexp: ' + (/^\\[1-9Zk]/.test(bad[0]) ? 'invalid escape sequence: `' + bad[0].replace(/<$/, '') + '`' : /[*+?}]\+/.test(bad[0]) ? 'invalid nested repetition operator: `' + bad[0] + '`' : 'invalid or unsupported Perl syntax: `' + bad[0] + '`') };
      if (/\\z/.test(p)) { p = p.replace(/\\z/g, '$'); notes.push('Go \\z (end of text) runs as $ here.'); }
    }
    if (flavor === 'python') {
      var pyBad = /\(\?<(?![=!])/.exec(p);
      if (pyBad) return { pattern: p, flags: f, notes: notes, error: 'unknown extension ?<' + (p[pyBad.index + 3] || '') + ' at position ' + (pyBad.index + 1) + ' (Python named groups are written (?P<name>...))' };
      var lbm = /\(\?<[=!]((?:[^()\\]|\\.)*)\)/.exec(p);
      if (lbm && /[*+?]|\{\d+,\d*\}/.test(lbm[1].replace(/\\./g, 'x'))) return { pattern: p, flags: f, notes: notes, error: 'look-behind requires fixed-width pattern' };
    }
    var lead = /^\(\?([aiLmsux]+)\)/.exec(p);
    if (lead) {
      p = p.slice(lead[0].length);
      lead[1].split('').forEach(function (c) {
        if ('ims'.indexOf(c) >= 0 && f.indexOf(c) < 0) f += c;
        if (c === 'x') notes.push('The Python verbose flag (?x) has no JavaScript equivalent; whitespace in the pattern is treated literally here.');
      });
      notes.push('Converted the Python inline flags (?' + lead[1] + ') at the start of the pattern into flags.');
    }
    if (/\(\?P</.test(p)) { p = p.replace(/\(\?P</g, '(?<'); notes.push('Converted Python named groups (?P<name>...) to (?<name>...).'); }
    if (/\(\?P=(\w+)\)/.test(p)) { p = p.replace(/\(\?P=(\w+)\)/g, '\\k<$1>'); notes.push('Converted Python backreference (?P=name) to \\k<name>.'); }
    if (/\\A/.test(p) || /\\Z/.test(p)) { p = p.replace(/\\A/g, '^').replace(/\\Z/g, '$'); notes.push('Converted Python \\A and \\Z anchors to ^ and $ (without the m flag they mean the same).'); }
    f = f.split('').filter(function (c, i, a) { return 'dgimsuyv'.indexOf(c) >= 0 && a.indexOf(c) === i; }).join('');
    if (flavor) notes = notes.filter(function (n) { return n.indexOf('Converted') !== 0; });
    return { pattern: p, flags: f, notes: notes };
  }

  function compile(pattern, flags, flavor) {
    var c = convert(pattern, flags, flavor);
    if (c.error) return c;
    try { c.re = new RegExp(c.pattern, c.flags); }
    catch (e) {
      c.error = String(e.message || e).replace(/^Invalid regular expression: /, '');
      if (c.pyHint) c.error += '. "' + c.pyHint + '" is Python/PCRE syntax: switch the flavor to Python or PCRE2, or write it the JavaScript way ((?<name>...), \\k<name>, flags after the closing /).';
    }
    return c;
  }

  function run(pattern, flags, text, max, flavor) {
    var c = compile(pattern, flags, flavor);
    if (c.error) return { error: c.error, notes: c.notes, matches: [] };
    max = max || 5000;
    var global = c.flags.indexOf('g') >= 0 || c.flags.indexOf('y') >= 0;
    var fl = c.flags.indexOf('g') >= 0 ? c.flags : c.flags + 'g';
    var withD = null;
    try { withD = new RegExp(c.pattern, fl + 'd'); } catch (e) { withD = null; }
    var re = withD || new RegExp(c.pattern, fl), m, out = [], names = [], truncated = false;
    text = String(text == null ? '' : text);
    var guard = 0;
    while ((m = re.exec(text)) !== null) {
      var groups = [];
      for (var i = 1; i < m.length; i++) groups.push({ value: m[i], start: m.indices && m.indices[i] ? m.indices[i][0] : null });
      if (m.groups) Object.keys(m.groups).forEach(function (n) {
        if (names.indexOf(n) < 0) names.push(n);
      });
      out.push({ index: m.index, end: m.index + m[0].length, text: m[0], groups: groups, named: m.groups || null });
      if (m[0] === '') re.lastIndex++;
      if (!global) break;
      if (out.length >= max) { truncated = true; break; }
      if (++guard > 200000) break;
    }
    var groupNames = [];
    if (names.length) {
      var src = c.pattern, idx = 0, gi = 0, inClass = false;
      for (idx = 0; idx < src.length; idx++) {
        var ch = src[idx];
        if (ch === '\\') { idx++; continue; }
        if (inClass) { if (ch === ']') inClass = false; continue; }
        if (ch === '[') { inClass = true; continue; }
        if (ch === '(') {
          if (src[idx + 1] !== '?') { gi++; groupNames[gi] = ''; }
          else if (src[idx + 2] === '<' && src[idx + 3] !== '=' && src[idx + 3] !== '!') { gi++; groupNames[gi] = /^\(\?<([A-Za-z_$][\w$]*)>/.exec(src.slice(idx))[1]; }
        }
      }
    }
    return { matches: out, truncated: truncated, notes: c.notes, groupNames: groupNames, global: global, pattern: c.pattern, flags: c.flags };
  }

  var ESC_DESC = {
    d: 'a digit (0-9)', D: 'any character that is not a digit', w: 'a word character (A-Z, a-z, 0-9 or _)', W: 'any character that is not a word character',
    s: 'whitespace (space, tab, newline...)', S: 'any character that is not whitespace', b: 'a word boundary (the edge between a word character and a non-word character)',
    B: 'a position that is not a word boundary', n: 'a newline', r: 'a carriage return', t: 'a tab', f: 'a form feed', v: 'a vertical tab', '0': 'a null character'
  };

  function parse(src) {
    var pos = 0, groupNo = 0;
    function peek() { return src[pos]; }
    function node(type, start, extra) { var n = { type: type, src: src.slice(start, pos), start: start }; for (var k in extra) n[k] = extra[k]; return n; }
    function parseAlt(stopParen) {
      var start = pos, branches = [parseSeq()];
      while (peek() === '|') { pos++; branches.push(parseSeq()); }
      if (branches.length === 1) return branches[0];
      return node('alt', start, { branches: branches });
    }
    function parseSeq() {
      var start = pos, items = [];
      while (pos < src.length && peek() !== '|' && peek() !== ')') {
        var a = parseAtom();
        var q = parseQuant();
        if (q) { q.target = a; q.start = a.start; q.src = src.slice(a.start, pos); items.push(q); } else items.push(a);
      }
      return node('seq', start, { items: items });
    }
    function parseQuant() {
      var start = pos, c = peek(), min, max;
      if (c === '*') { pos++; min = 0; max = Infinity; }
      else if (c === '+') { pos++; min = 1; max = Infinity; }
      else if (c === '?') { pos++; min = 0; max = 1; }
      else if (c === '{') {
        var m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(pos));
        if (!m) return null;
        pos += m[0].length; min = +m[1]; max = m[2] ? (m[3] === '' ? Infinity : +m[3]) : min;
      } else return null;
      var lazy = false;
      if (peek() === '?') { lazy = true; pos++; }
      return { type: 'quant', min: min, max: max, lazy: lazy, qsrc: src.slice(start, pos) };
    }
    function parseAtom() {
      var start = pos, c = src[pos++];
      if (c === '(') {
        var kind = 'group', name = null, num = null;
        if (src.substr(pos, 2) === '?:') { kind = 'noncap'; pos += 2; }
        else if (src.substr(pos, 2) === '?=') { kind = 'lookahead'; pos += 2; }
        else if (src.substr(pos, 2) === '?!') { kind = 'neglookahead'; pos += 2; }
        else if (src.substr(pos, 3) === '?<=') { kind = 'lookbehind'; pos += 3; }
        else if (src.substr(pos, 3) === '?<!') { kind = 'neglookbehind'; pos += 3; }
        else if (src.substr(pos, 2) === '?<') { var nm = /^\?<([^>]+)>/.exec(src.slice(pos)); kind = 'named'; name = nm ? nm[1] : ''; pos += nm ? nm[0].length : 2; num = ++groupNo; }
        else num = ++groupNo;
        var body = parseAlt();
        if (peek() === ')') pos++;
        return node(kind, start, { body: body, name: name, num: num });
      }
      if (c === '[') {
        var neg = false, items = [];
        if (peek() === '^') { neg = true; pos++; }
        while (pos < src.length && peek() !== ']') {
          var s = pos, ch = src[pos++];
          if (ch === '\\') { pos++; if (/[xu]/.test(src[pos - 1])) { var hx = /^(?:[0-9a-fA-F]{2,4}|\{[0-9a-fA-F]+\})/.exec(src.slice(pos)); if (hx) pos += hx[0].length; } }
          if (peek() === '-' && src[pos + 1] && src[pos + 1] !== ']') {
            pos++;
            var e = pos, ch2 = src[pos++];
            if (ch2 === '\\') pos++;
            items.push({ range: true, from: src.slice(s, e - 1), to: src.slice(e, pos) });
          } else items.push({ range: false, ch: src.slice(s, pos) });
        }
        if (peek() === ']') pos++;
        return node('class', start, { neg: neg, items: items });
      }
      if (c === '\\') {
        var d = src[pos++];
        if (d === undefined) return node('literal', start, { ch: '\\' });
        if (/[1-9]/.test(d)) { while (/\d/.test(peek() || '')) pos++; return node('backref', start, {}); }
        if (d === 'k' && peek() === '<') { var kn = /^<([^>]+)>/.exec(src.slice(pos)); if (kn) pos += kn[0].length; return node('backref', start, { name: kn ? kn[1] : '' }); }
        if (d === 'x') { var x2 = /^[0-9a-fA-F]{2}/.exec(src.slice(pos)); if (x2) pos += 2; return node('escape', start, { ch: 'x' }); }
        if (d === 'u') { var u4 = /^(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})/.exec(src.slice(pos)); if (u4) pos += u4[0].length; return node('escape', start, { ch: 'u' }); }
        if ((d === 'p' || d === 'P') && peek() === '{') { var pp = /^\{[^}]*\}/.exec(src.slice(pos)); if (pp) pos += pp[0].length; return node('escape', start, { ch: d }); }
        if (d === 'c') { pos++; return node('escape', start, { ch: 'c' }); }
        if (ESC_DESC[d]) return node(d === 'b' || d === 'B' ? 'boundary' : 'escape', start, { ch: d });
        return node('literal', start, { ch: d, escaped: true });
      }
      if (c === '.') return node('dot', start, {});
      if (c === '^') return node('bol', start, {});
      if (c === '$') return node('eol', start, {});
      return node('literal', start, { ch: c });
    }
    var tree = parseAlt();
    return { tree: tree, groups: groupNo, rest: src.slice(pos) };
  }

  function quantText(q) {
    var t;
    if (q.min === 0 && q.max === Infinity) t = 'zero or more times';
    else if (q.min === 1 && q.max === Infinity) t = 'one or more times';
    else if (q.min === 0 && q.max === 1) t = 'optional (zero or one time)';
    else if (q.max === Infinity) t = q.min + ' or more times';
    else if (q.min === q.max) t = 'exactly ' + q.min + ' time' + (q.min === 1 ? '' : 's');
    else t = 'between ' + q.min + ' and ' + q.max + ' times';
    if (q.min !== q.max) t += q.lazy ? ', as few as possible (lazy)' : ', as many as possible (greedy)';
    return t;
  }
  function classText(n) {
    var parts = n.items.map(function (it) {
      if (it.range) return it.from + ' to ' + it.to;
      if (it.ch === '\\b') return 'a backspace character (\\b means backspace inside [ ])';
      if (it.ch.length === 2 && it.ch[0] === '\\' && ESC_DESC[it.ch[1]]) return ESC_DESC[it.ch[1]];
      return '"' + it.ch.replace(/^\\/, '') + '"';
    });
    return (n.neg ? 'any one character EXCEPT: ' : 'one character from: ') + (parts.join(', ') || '(nothing)');
  }

  function explain(pattern, flags, flavor) {
    var c = convert(pattern, flags, flavor), P = parse(c.pattern), rows = [];
    var jsEol = !flavor || flavor === 'ecmascript';
    var f = c.flags;
    function walk(n, depth) {
      if (!n) return;
      if (n.type === 'seq') {
        var buf = null;
        n.items.forEach(function (it) {
          if (it.type === 'literal') {
            if (buf) { buf.src += it.src; buf.text += it.ch; return; }
            buf = { depth: depth, src: it.src, text: it.ch };
            rows.push(buf);
            return;
          }
          buf = null;
          walk(it, depth);
        });
        rows.forEach(function (r) { if (r.text != null && r.desc == null) { r.desc = 'the literal text "' + r.text + '"' + (f.indexOf('i') >= 0 ? ' (any case)' : ''); delete r.text; } });
        return;
      }
      if (n.type === 'alt') {
        rows.push({ depth: depth, src: n.src, desc: 'one of ' + n.branches.length + ' alternatives, tried left to right (first one that fits wins):' });
        n.branches.forEach(function (b, i) { rows.push({ depth: depth + 1, src: b.src || '(empty)', desc: 'alternative ' + (i + 1) }); walk(b, depth + 2); });
        return;
      }
      if (n.type === 'quant') {
        rows.push({ depth: depth, src: n.src, desc: 'the item below, ' + quantText(n) });
        walk(n.target, depth + 1);
        return;
      }
      var d;
      switch (n.type) {
        case 'group': d = 'capturing group ' + n.num + ': matches the pattern inside and remembers it as group ' + n.num; break;
        case 'named': d = 'named capturing group "' + n.name + '" (group ' + n.num + ')'; break;
        case 'noncap': d = 'non-capturing group: groups the pattern inside without remembering it'; break;
        case 'lookahead': d = 'lookahead: the text that follows must match this, but it is not consumed'; break;
        case 'neglookahead': d = 'negative lookahead: the text that follows must NOT match this'; break;
        case 'lookbehind': d = 'lookbehind: the text just before must match this'; break;
        case 'neglookbehind': d = 'negative lookbehind: the text just before must NOT match this'; break;
        case 'class': d = classText(n) + (f.indexOf('i') >= 0 ? ' (any case)' : ''); break;
        case 'escape': d = n.ch === 'x' || n.ch === 'u' ? 'the character with that code' : (n.ch === 'p' || n.ch === 'P') ? 'a Unicode property class (needs the u flag)' : ESC_DESC[n.ch] || 'escaped character'; break;
        case 'boundary': d = ESC_DESC[n.ch]; break;
        case 'backref': d = 'the same text that group ' + (n.name || n.src.replace(/^\\k?<?|>$/g, '')) + ' matched earlier'; break;
        case 'dot': d = 'ANY single character' + (f.indexOf('s') >= 0 ? ' (including newline, s flag)' : ' except a newline') + '. To match a literal dot, write \\.'; break;
        case 'bol': d = f.indexOf('m') >= 0 ? 'the start of a line (m flag)' : 'the start of the whole text'; break;
        case 'eol': d = f.indexOf('m') >= 0 ? 'the end of a line (m flag)' : 'the end of the whole text' + (jsEol ? '' : ' (or just before a newline at the very end)'); break;
        case 'literal': d = 'the literal character "' + n.ch + '"'; break;
        default: d = n.type;
      }
      rows.push({ depth: depth, src: n.src, desc: d });
      if (n.body) walk(n.body, depth + 1);
    }
    walk(P.tree, 0);
    return { rows: rows, notes: c.notes, groups: P.groups };
  }

  function flatten(n, out) {
    out = out || [];
    if (!n) return out;
    out.push(n);
    if (n.type === 'seq') n.items.forEach(function (i) { flatten(i, out); });
    else if (n.type === 'alt') n.branches.forEach(function (b) { flatten(b, out); });
    else if (n.type === 'quant') flatten(n.target, out);
    else if (n.body) flatten(n.body, out);
    return out;
  }
  function firstAtom(n) {
    while (n) {
      if (n.type === 'seq') { if (!n.items.length) return null; n = n.items[0]; }
      else if (n.type === 'noncap' || n.type === 'group' || n.type === 'named') n = n.body;
      else return n;
    }
    return null;
  }
  function lastAtom(n) {
    while (n) {
      if (n.type === 'seq') { if (!n.items.length) return null; n = n.items[n.items.length - 1]; }
      else if (n.type === 'noncap' || n.type === 'group' || n.type === 'named') n = n.body;
      else return n;
    }
    return null;
  }
  function isBound(n) { return n && (n.type === 'boundary' && n.ch === 'b' || n.type === 'bol' || n.type === 'eol' || /look/.test(n.type)); }
  function containsQuantMany(n) {
    return flatten(n).some(function (x) { return x.type === 'quant' && x.max === Infinity; });
  }

  function warnings(pattern, flags, flavor) {
    var c = convert(pattern, flags, flavor), out = [], f = c.flags;
    if (c.error) return out;
    var add = function (level, key, text) { if (!out.some(function (o) { return o.key === key; })) out.push({ level: level, key: key, text: text }); };
    if (!c.pattern) return out;
    var P = parse(c.pattern), all = flatten(P.tree);
    all.forEach(function (n) {
      if (n.type === 'seq') {
        n.items.forEach(function (it, i) {
          if (it.type === 'dot') {
            var prev = n.items[i - 1], next = n.items[i + 1];
            var near = function (x) { return x && (x.type === 'literal' || x.type === 'class' || x.type === 'escape' || (x.type === 'quant' && x.target && x.target.type !== 'dot')); };
            if (near(prev) && near(next)) add('warn', 'dot', 'Unescaped dot: "' + (prev ? prev.src : '') + '.' + (next ? next.src : '') + '" uses . which matches ANY character, so 10a0b0c1 or kestrelmfgXexample would match too. For the dot in an IP address, domain or file name, write \\. instead.');
          }
          if (it.type === 'quant' && it.target && it.target.type === 'dot' && it.max === Infinity && !it.lazy && i < n.items.length - 1) {
            add('warn', 'greedy', 'Greedy ' + it.src + ': it runs to the end of the line, then backs up only as far as needed, so it reaches the LAST place the rest of the pattern fits. On host="KST-FIN-WS-014" user="dlang", host=".*" matches through dlang". Use a lazy ' + it.src + '? or a negated class such as [^"]* to stop at the first delimiter.');
          }
        });
      }
      if (n.type === 'quant' && (n.target.type === 'group' || n.target.type === 'named') && n.max > 1) {
        add('info', 'repgroup', 'Repeated capturing group ' + n.src + ': only the last repetition is kept in the group, and Python re.findall returns the group instead of the whole match (for example "100." instead of an IP). Use a non-capturing group (?:...) when you only need the repetition.');
      }
      if (n.type === 'quant' && n.max === Infinity && (n.target.type === 'group' || n.target.type === 'noncap' || n.target.type === 'named') && containsQuantMany(n.target.body)) {
        add('warn', 'nested', 'Nested quantifiers ' + n.src + ': a repeated group that itself contains + or * can take exponential time on text that almost matches (catastrophic backtracking). Make the inner part more specific.');
      }
      if (n.type === 'class') {
        var txt = n.src;
        if (/a-f/.test(txt) && !/A-F/.test(txt) && f.indexOf('i') < 0) add('info', 'hexcase', 'The class ' + txt + ' allows only lower-case a-f. Hashes printed in upper case (3F87...) will not match. Add A-F or the i flag.');
        if (/A-z/.test(txt)) add('warn', 'Az', 'The range A-z also includes [ \\ ] ^ _ and `. Use A-Za-z.');
      }
      if (n.type === 'lookbehind' || n.type === 'neglookbehind' || n.type === 'lookahead' || n.type === 'neglookahead') add('info', 'look', 'Lookaround works here and in Python, but RE2-based engines (Go, and many cloud log search tools) do not support it. Switch the flavor to Golang to see the error they give.');
    });
    var octet = /\\d\{1,3\}|\\d\+|\[0-9\]\{1,3\}|\[0-9\]\+/;
    if (/\\\./.test(c.pattern) && octet.test(c.pattern) && !/25\[0-5\]/.test(c.pattern) && /(\\d|\[0-9\])[^]*\\\.[^]*(\\d|\[0-9\])/.test(c.pattern)) add('warn', 'octet', 'This IPv4 pattern accepts any 1-3 digit number per octet, so 198.51.100.300 and 999.999.999.999 match. Validate each octet with 25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d, or check the values after extracting.');
    var counted = all.some(function (n) { return n.type === 'quant' && n.min === n.max && n.min >= 8 && (n.target.type === 'class' || n.target.type === 'escape'); });
    var fa = firstAtom(P.tree), la = lastAtom(P.tree);
    if (counted && !isBound(fa) && !isBound(la)) add('warn', 'bounds', 'No \\b or anchors around a fixed-length pattern: it also matches a run of that length inside a longer string, for example 32 hex characters inside a 64-character SHA-256. Wrap it in \\b...\\b.');
    else if (P.tree.type === 'seq' && !isBound(fa) && !isBound(la) && /^[A-Za-z0-9]/.test(c.pattern) && /[A-Za-z0-9]$/.test(c.pattern) && /^[\w-]+$/.test(c.pattern) && c.pattern.length >= 3) add('info', 'word', 'This literal also matches inside longer words (for example "admin" inside "sysadmin"). Use \\b on both sides to match whole words.');
    if (P.tree.type === 'alt' && (/^\^/.test(c.pattern) || /\$$/.test(c.pattern))) add('info', 'altanchor', 'The | has the lowest precedence: in ^a|b$ the ^ belongs only to the first alternative and $ only to the last. Use ^(?:a|b)$.');
    if (/^\s|\s$/.test(c.pattern)) add('info', 'space', 'The pattern starts or ends with whitespace. That space is part of the pattern.');
    if (f.indexOf('g') < 0 && f.indexOf('y') < 0) add('info', 'noglobal', 'Without the g flag only the first match is reported (like Python re.search). Turn on g to find every match (like re.findall).');
    var cc = compile(pattern, flags, flavor);
    if (!cc.error) {
      try { if (new RegExp('^(?:' + cc.pattern + ')$', cc.flags.replace(/[gy]/g, '')).test('')) add('warn', 'empty', 'This pattern can match an empty string, so it "matches" between every character. Check for a * or ? that should be a +.'); } catch (e) {}
    }
    var rank = { warn: 0, info: 1 };
    out.sort(function (a, b) { return rank[a.level] - rank[b.level]; });
    return out;
  }

  function jsTemplate(tpl, flavor) {
    var s = String(tpl == null ? '' : tpl), out = '';
    for (var i = 0; i < s.length; i++) {
      var ch = s[i], nx = s[i + 1], rest = s.slice(i), m;
      if (ch === '\\' && nx === 'n') { out += '\n'; i++; continue; }
      if (ch === '\\' && nx === 't') { out += '\t'; i++; continue; }
      if (!flavor || flavor === 'ecmascript') { out += ch; continue; }
      if (flavor === 'python' && (m = /^\\g<(\w+)>/.exec(rest))) { out += m[1] === '0' ? '$&' : /^\d+$/.test(m[1]) ? '$' + m[1] : '$<' + m[1] + '>'; i += m[0].length - 1; continue; }
      if (flavor !== 'golang' && (m = /^\\(\d{1,2})/.exec(rest))) { out += m[1] === '0' ? '$&' : '$' + m[1]; i += m[0].length - 1; continue; }
      if (ch === '\\' && nx === '\\') { out += '\\'; i++; continue; }
      if (ch === '$') {
        if (flavor === 'python') { out += '$$'; continue; }
        m = /^\$\{(\w+)\}/.exec(rest) || /^\$(\d+)/.exec(rest) || (flavor === 'golang' ? /^\$([A-Za-z_]\w*)/.exec(rest) : null);
        if (m) { out += m[1] === '0' ? '$&' : /^\d+$/.test(m[1]) ? '$' + m[1] : '$<' + m[1] + '>'; i += m[0].length - 1; continue; }
        out += '$$'; continue;
      }
      out += ch;
    }
    return out;
  }
  function substitute(pattern, flags, text, tpl, flavor) {
    var c = compile(pattern, flags, flavor);
    if (c.error) return { error: c.error };
    return { text: String(text == null ? '' : text).replace(new RegExp(c.pattern, c.flags), jsTemplate(tpl, flavor)) };
  }
  function listMatches(res, tpl, flavor) {
    var t = jsTemplate(tpl, flavor);
    return (res.matches || []).map(function (m) {
      return t.replace(/\$(\$|&|<(\w+)>|(\d{1,2}))/g, function (x, a, name, num) {
        if (a === '$') return '$';
        if (a === '&') return m.text;
        if (name) return m.named && m.named[name] != null ? m.named[name] : '';
        var g = m.groups[Number(num) - 1];
        return g && g.value != null ? g.value : '';
      });
    }).join('');
  }

  LIB.regex = { convert: convert, compile: compile, run: run, explain: explain, warnings: warnings, parse: parse, substitute: substitute, listMatches: listMatches, jsTemplate: jsTemplate };

  var T = root.SOC_TOOLS;
  if (!T || !root.document) return;
  var esc = T.esc, TOOL = 'regex';

  var CHEAT = [
    ['Anchors and boundaries', [['^', 'start of text (or line with m)'], ['$', 'end of text (or line with m)'], ['\\b', 'word boundary'], ['\\B', 'not a word boundary']]],
    ['Character classes', [['.', 'any character except newline'], ['\\d \\D', 'digit / not a digit'], ['\\w \\W', 'word character / not'], ['\\s \\S', 'whitespace / not'], ['[abc]', 'one of a, b or c'], ['[^abc]', 'anything except a, b or c'], ['[a-f0-9]', 'a range'], ['\\.', 'a literal dot (escape . * + ? ( ) [ ] { } | \\ ^ $)']]],
    ['Quantifiers', [['*', '0 or more'], ['+', '1 or more'], ['?', '0 or 1'], ['{n}', 'exactly n'], ['{n,m}', 'n to m'], ['{n,}', 'n or more'], ['*? +? {n,m}?', 'lazy: as few as possible']]],
    ['Groups and lookaround', [['(...)', 'capture group'], ['(?:...)', 'group without capturing'], ['(?<name>...)', 'named group (Python: (?P<name>...))'], ['a|b', 'a or b'], ['\\1', 'same text as group 1'], ['(?=...) (?!...)', 'followed by / not followed by'], ['(?<=...) (?<!...)', 'preceded by / not preceded by']]],
    ['Flags', [['g', 'all matches (re.findall)'], ['i', 'ignore case (re.IGNORECASE)'], ['m', '^ and $ at every line (re.MULTILINE)'], ['s', '. also matches newline (re.DOTALL)'], ['u', 'Unicode mode']]]
  ];
  var RECIPES = [
    ['IPv4 (validated octets)', '\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b', 'g'],
    ['MD5', '\\b[a-fA-F0-9]{32}\\b', 'g'],
    ['SHA-1', '\\b[a-fA-F0-9]{40}\\b', 'g'],
    ['SHA-256', '\\b[a-fA-F0-9]{64}\\b', 'g'],
    ['Domain ending .example or .test', '\\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+(?:example|test)\\b', 'gi'],
    ['Email address', '\\b[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+\\b', 'g'],
    ['URL (http/https)', 'https?://[^\\s"\'<>]+', 'gi'],
    ['Defanged dot', '\\[\\.\\]|\\(\\.\\)', 'g'],
    ['Windows path', '[A-Za-z]:\\\\(?:[^\\\\\\s]+\\\\)*[^\\\\\\s]+', 'g'],
    ['Base64 run (20+ chars)', '[A-Za-z0-9+/]{20,}={0,2}', 'g'],
    ['Key=value pairs', '(\\w+)=("[^"]*"|\\S+)', 'g']
  ];

  function startScreen(host, params) {
    host.innerHTML = '<div class="rx-loading muted">Loading scenarios...</div>';
    T.loadCatalog(TOOL).then(function (items) {
      var html = '<section class="rx-start"><div class="rx-start-head"><div class="eyebrow">Analyst toolkit</div><h1>Kestrel Regex Tester</h1>' +
        '<p class="muted">Write a pattern, see every match highlighted in the text, read the capture groups, and get a plain-English explanation of each token. Warnings point out the mistakes that cost analysts real IOCs: unescaped dots, missing word boundaries, greedy wildcards and octets over 255.</p>' +
        '<a class="btn btn-primary btn-sm" href="' + esc(T.href(TOOL, { scenario: 'scratch', back: params.back })) + '">Open an empty tester</a></div>';
      html += '<h3 class="rx-start-sub">Practice scenarios</h3><div class="rx-cat">';
      items.forEach(function (s) {
        html += '<a class="card rx-cat-card" href="' + esc(T.href(TOOL, { scenario: s.id, back: params.back })) + '"><div class="eyebrow">' + esc(s.week ? 'Week ' + s.week : 'Tutorial') + '</div><h3>' + esc(s.title) + '</h3><p class="muted small">' + esc(s.summary || '') + '</p></a>';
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
    host.innerHTML = '<div class="rx-loading muted">Loading scenario...</div>';
    T.loadData(TOOL, sid).then(function (d) { workspace(host, params, d, sid); }, function () {
      host.innerHTML = '<div class="notice">Scenario "' + esc(sid) + '" could not be loaded. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">See all scenarios</a></div>';
    });
  }

  function workspace(host, params, data, sid) {
    var LR = LIB.regex, st = T.state(TOOL, sid);
    var texts = data ? (data.texts || (data.text != null ? [{ label: 'Test string', text: data.text }] : [])) : [];
    var ti = typeof st.textIdx === 'number' && texts[st.textIdx] ? st.textIdx : 0;
    var pattern = st.pattern != null ? st.pattern : (data && data.pattern) || '';
    var flags = st.flags != null ? st.flags : (data && data.flags != null ? data.flags : 'g');
    var text = st.text != null ? st.text : (texts[ti] ? texts[ti].text : '');
    var side = 'explain', timer = null, lastRes = null, logTimer = null, lastLogged = '';
    var flavor = st.flavor || (data && data.flavor) || 'ecmascript', fn = st.fn || 'match';
    var subTpl = st.sub != null ? st.sub : (data && data.substitution) || '';

    var FLAVORS = [['PCRE2 (PHP >=7.3)', 'pcre2'], ['PCRE (PHP <7.3)', 0], ['ECMAScript (JavaScript)', 'ecmascript'], ['Python', 'python'], ['Golang', 'golang'], ['Java 8', 0], ['.NET (C#)', 0], ['Rust', 0]];
    var DELIM = { pcre2: ['/', '/'], ecmascript: ['/', '/'], python: ['r"', '"'], golang: ['`', '`'] };
    var sbSec = function (title, items) { return '<div class="rx-sb-h">' + title + '</div><ul class="rx-sb-list">' + items + '</ul>'; };
    var html = '<div class="rx-wrap rx-app"><div class="rx-topbar"><span class="rx-brand"><span class="rx-brand-mark" aria-hidden="true">.*</span>Kestrel Regex Tester</span><span class="rx-scen">' + esc(data ? data.title : 'Empty tester') + '</span><nav class="rx-topnav"><a href="' + esc(T.href(TOOL, { back: params.back })) + '">Scenarios</a><button type="button" class="rx-na" data-na="Regex library">Library</button><button type="button" class="rx-na" data-na="Account">Sign in</button></nav></div>';
    if (data && data.brief) html += '<details class="rx-brief" open><summary>Briefing</summary><div class="rx-brief-body">' + data.brief + '</div></details>';
    html += '<div class="rx-grid"><aside class="rx-sidebar">' +
      sbSec('Flavor', FLAVORS.map(function (f) { return '<li><button type="button" class="rx-sb-item' + (f[1] ? '' : ' rx-na') + '"' + (f[1] ? ' data-flavor="' + f[1] + '"' : ' data-na="The ' + esc(f[0]) + ' flavor"') + '>' + esc(f[0]) + '</button></li>'; }).join('')) +
      sbSec('Function', [['Match', 'match'], ['Substitution', 'substitution'], ['List', 'list'], ['Unit Tests', 0]].map(function (f) { return '<li><button type="button" class="rx-sb-item' + (f[1] ? '' : ' rx-na') + '"' + (f[1] ? ' data-fn="' + f[1] + '"' : ' data-na="' + f[0] + '"') + '>' + f[0] + '</button></li>'; }).join('')) +
      sbSec('Tools', ['Code Generator', 'Regex Debugger', 'Export Matches'].map(function (f) { return '<li><button type="button" class="rx-sb-item rx-na" data-na="' + f + '">' + f + '</button></li>'; }).join('')) +
      '<p class="rx-sb-note">Every flavor runs on the browser\'s JavaScript engine. PCRE2, Python and Golang accept their own syntax ((?P&lt;name&gt;...), a leading (?i), \\A); Golang rejects lookaround and backreferences like RE2; Python rejects variable-width lookbehind.</p></aside>';
    html += '<div class="rx-main"><div class="rx-patrow"><div class="rx-sec-h"><label for="rx-pat-' + sid + '">Regular Expression</label><span class="rx-count" aria-live="polite"></span></div>' +
      '<div class="rx-patline"><span class="rx-slash rx-d1">/</span><input type="text" id="rx-pat-' + sid + '" class="rx-pat" spellcheck="false" autocomplete="off" aria-label="Pattern" placeholder="insert your regular expression here"><span class="rx-slash rx-d2">/</span><input type="text" class="rx-flags" spellcheck="false" autocomplete="off" aria-label="Flags" maxlength="8"><button type="button" class="rx-flagbtn" aria-expanded="false" aria-label="Regex flags" title="Regex flags">&#x2691;</button>' +
      '<div class="rx-flagboxes" hidden><div class="rx-flagmenu-h">Regex flags</div>' + [['g', 'global', "Don't return after first match"], ['m', 'multi line', '^ and $ match start/end of line'], ['i', 'insensitive', 'Case insensitive match'], ['s', 'single line', 'Dot matches newline'], ['u', 'unicode', 'Match with full unicode']].map(function (x) { return '<label><input type="checkbox" data-flag="' + x[0] + '"><span><b>' + x[1] + '</b> <code>' + x[0] + '</code><small>' + x[2] + '</small></span></label>'; }).join('') + '</div></div>';
    if (data && data.patterns && data.patterns.length) html += '<div class="rx-presets"><span class="rx-presets-l">Patterns:</span>' + data.patterns.map(function (p, i) { return '<button type="button" class="rx-preset" data-i="' + i + '" title="' + esc(p.note || '') + '">' + esc(p.label) + '</button>'; }).join('') + '</div>';
    html += '<div class="rx-err" hidden></div><div class="rx-notes"></div></div>';
    html += '<div class="rx-sec-h rx-texthead"><span>Test String</span>';
    if (texts.length > 1) html += '<select class="rx-textsel" aria-label="Test string">' + texts.map(function (t, i) { return '<option value="' + i + '"' + (i === ti ? ' selected' : '') + '>' + esc(t.label) + '</option>'; }).join('') + '</select>';
    if (texts.length) html += '<button type="button" class="rx-mini" data-act="reset">Reset text</button>';
    html += '</div>';
    html += '<div class="rx-editor"><pre class="rx-backdrop" aria-hidden="true"></pre><textarea class="rx-text" spellcheck="false" aria-label="Test string" wrap="soft"></textarea></div>';
    html += '<div class="rx-subwrap" hidden><div class="rx-sec-h"><label class="rx-sub-l" for="rx-sub-' + sid + '">Substitution</label><span class="rx-sub-hint rx-dim"></span></div><input type="text" id="rx-sub-' + sid + '" class="rx-sub" spellcheck="false" autocomplete="off"><pre class="rx-subout" aria-live="polite"></pre></div></div>';
    html += '<aside class="rx-side">' +
      '<section class="rx-panel"><div class="rx-panel-h">Explanation</div><div class="rx-panel-b rx-explain-b"></div></section>' +
      '<section class="rx-panel"><div class="rx-panel-h rx-warn-h">Warnings</div><div class="rx-panel-b rx-warn-b"></div></section>' +
      '<section class="rx-panel"><div class="rx-panel-h">Match Information</div><div class="rx-panel-b rx-matches"></div></section>' +
      '<details class="rx-panel rx-qref"><summary class="rx-panel-h">Quick Reference</summary><div class="rx-panel-b rx-qref-b"></div></details>' +
      '</aside></div><div class="rx-toast" role="status" hidden></div></div>';
    host.innerHTML = html;

    var $ = function (s) { return host.querySelector(s); };
    var patEl = $('.rx-pat'), flagEl = $('.rx-flags'), textEl = $('.rx-text'), back = $('.rx-backdrop'), toastEl = $('.rx-toast'), toastT = null;
    function toast(m) { toastEl.textContent = m; toastEl.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { toastEl.hidden = true; }, 2800); }
    document.addEventListener('mousedown', function onDoc(e) {
      var fb = host.querySelector('.rx-flagboxes');
      if (!fb) { document.removeEventListener('mousedown', onDoc); return; }
      if (!fb.hidden && !fb.contains(e.target) && !(e.target.closest && e.target.closest('.rx-flagbtn'))) { fb.hidden = true; host.querySelector('.rx-flagbtn').setAttribute('aria-expanded', 'false'); }
    });
    patEl.value = pattern; flagEl.value = flags; textEl.value = text;

    function syncBoxes() {
      Array.prototype.forEach.call(host.querySelectorAll('[data-flag]'), function (b) { b.checked = flagEl.value.indexOf(b.getAttribute('data-flag')) >= 0; });
    }
    var subEl = $('.rx-sub');
    subEl.value = subTpl;
    function syncModes() {
      Array.prototype.forEach.call(host.querySelectorAll('[data-flavor]'), function (b) { b.classList.toggle('rx-sb-on', b.getAttribute('data-flavor') === flavor); });
      Array.prototype.forEach.call(host.querySelectorAll('[data-fn]'), function (b) { b.classList.toggle('rx-sb-on', b.getAttribute('data-fn') === fn); });
      $('.rx-d1').textContent = DELIM[flavor][0]; $('.rx-d2').textContent = DELIM[flavor][1];
      $('.rx-subwrap').hidden = fn === 'match';
      $('.rx-sub-l').textContent = fn === 'list' ? 'List' : 'Substitution';
      var hints = { ecmascript: '$1, $<name>, $& (whole match), $$ for a dollar sign', pcre2: '$1, ${1}, \\1, $0 (whole match)', python: '\\1, \\g<1>, \\g<name>, \\g<0> (whole match)', golang: '$1, ${1}, ${name}, $0 (whole match)' };
      $('.rx-sub-hint').textContent = (fn === 'list' ? 'Template for each match, joined. ' : '') + hints[flavor] + '; \\n for a new line';
      subEl.placeholder = fn === 'list' ? (flavor === 'python' ? '\\g<0>\\n' : '$&\\n') : 'replacement text';
    }
    function persist() {
      st.pattern = patEl.value; st.flags = flagEl.value; st.textIdx = ti; st.flavor = flavor; st.fn = fn; st.sub = subEl.value;
      var orig = texts[ti] ? texts[ti].text : '';
      st.text = textEl.value !== orig && textEl.value.length < 20000 ? textEl.value : undefined;
      T.saveState();
    }

    function highlight(res) {
      var s = textEl.value, h = '', p = 0;
      if (res && !res.error) {
        res.matches.forEach(function (m, i) {
          if (m.index < p) return;
          h += esc(s.slice(p, m.index));
          h += m.end > m.index ? '<mark class="rx-m' + (i % 2) + '" data-i="' + i + '">' + esc(s.slice(m.index, m.end)) + '</mark>' : '<mark class="rx-mz"></mark>';
          p = m.end;
        });
      }
      h += esc(s.slice(p)) + '\n ';
      back.innerHTML = h;
      back.scrollTop = textEl.scrollTop;
    }

    function drawMatches(res) {
      var el = $('.rx-matches');
      if (!res || res.error) { el.innerHTML = ''; $('.rx-count').textContent = ''; return; }
      var n = res.matches.length;
      $('.rx-count').textContent = n + ' match' + (n === 1 ? '' : 'es') + (res.truncated ? ' (stopped at ' + n + ')' : '') + (!res.global && n ? ' (first only: g is off)' : '') + (res.ms != null ? ' (' + res.ms + 'ms)' : '');
      if (!n) { el.innerHTML = '<p class="rx-dim">' + (patEl.value ? 'Your regular expression does not match the subject string.' : 'Detailed match information will be displayed here automatically.') + '</p>'; return; }
      var show = res.matches.slice(0, 1000);
      var h = '<table class="rx-table"><tbody>';
      show.forEach(function (m, i) {
        h += '<tr data-i="' + i + '" class="rx-mrow rx-mrow-' + (i % 2) + '"><th><span class="rx-sw rx-sw-m' + (i % 2) + '"></span>Match ' + (i + 1) + '</th><td class="rx-pos">' + m.index + '-' + m.end + '</td><td><code>' + (m.text === '' ? '<span class="rx-null">null</span>' : esc(m.text)) + '</code></td></tr>';
        m.groups.forEach(function (gv, k) {
          var gn = res.groupNames[k + 1];
          h += '<tr data-i="' + i + '" class="rx-grow"><th><span class="rx-sw rx-sw-g' + (k % 4) + '"></span>Group ' + (k + 1) + (gn ? ' <span class="rx-gname">' + esc(gn) + '</span>' : '') + '</th><td class="rx-pos">' + (gv.value == null || gv.start == null ? 'n/a' : gv.start + '-' + (gv.start + gv.value.length)) + '</td><td>' + (gv.value == null ? '<span class="rx-null">null</span>' : '<code>' + esc(gv.value) + '</code>') + '</td></tr>';
        });
      });
      h += '</tbody></table>';
      if (res.matches.length > 1000) h += '<p class="rx-dim">Showing the first 1000 matches.</p>';
      el.innerHTML = h;
    }

    function drawSide() {
      var w = LR.warnings(patEl.value, flagEl.value, flavor);
      host.querySelector('.rx-warn-h').innerHTML = 'Warnings' + (w.length ? ' <span class="rx-badge' + (w.some(function (x) { return x.level === 'warn'; }) ? ' rx-badge-warn' : '') + '">' + w.length + '</span>' : '');
      var h = '';
      if (!patEl.value) h = '<p class="rx-dim">An explanation of your regex will be automatically generated as you type.</p>';
      else {
        var ex = LR.explain(patEl.value, flagEl.value, flavor);
        h = '<div class="rx-ex-top"><code>' + esc(DELIM[flavor][0] + patEl.value + DELIM[flavor][1] + flagEl.value) + '</code></div><ul class="rx-explain">' + ex.rows.map(function (r) { return '<li style="margin-left:' + Math.min(r.depth, 8) * 14 + 'px"><code class="rx-tok">' + esc(r.src) + '</code> <span>' + esc(r.desc) + '</span></li>'; }).join('') + '</ul>';
        if (ex.groups) h += '<p class="rx-dim">' + ex.groups + ' capturing group' + (ex.groups === 1 ? '' : 's') + '.</p>';
        var fl = flagEl.value.split('').map(function (c) { return { g: 'g modifier: global. All matches (don\'t return after first match)', i: 'i modifier: insensitive. Case insensitive match', m: 'm modifier: multi line. Causes ^ and $ to match the begin/end of each line', s: 's modifier: single line. Dot matches newline characters', u: 'u modifier: unicode. Match with full unicode', y: 'y modifier: sticky. Anchor to the start position', d: 'd modifier: indices' }[c]; }).filter(Boolean);
        if (fl.length) h += '<div class="rx-ex-glob"><div class="rx-ex-gh">Global pattern flags</div>' + fl.map(function (x) { return '<div>' + esc(x) + '</div>'; }).join('') + '</div>';
      }
      host.querySelector('.rx-explain-b').innerHTML = h;
      host.querySelector('.rx-warn-b').innerHTML = w.length ? '<ul class="rx-warns">' + w.map(function (x) { return '<li class="rx-w-' + x.level + '"><span class="rx-lvl">' + (x.level === 'warn' ? 'warning' : 'note') + '</span>' + esc(x.text) + '</li>'; }).join('') + '</ul>' : '<p class="rx-dim">No common pitfalls spotted. That does not prove the pattern is right: check the matches against the text.</p>';
    }
    host.querySelector('.rx-qref-b').innerHTML = CHEAT.map(function (sec) { return '<h4 class="rx-h">' + esc(sec[0]) + '</h4><table class="rx-cheat">' + sec[1].map(function (r) { return '<tr><td><code>' + esc(r[0]) + '</code></td><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '</table>'; }).join('') +
      '<h4 class="rx-h">Analyst patterns</h4><table class="rx-cheat">' + RECIPES.map(function (r, i) { return '<tr><td>' + esc(r[0]) + '<div><code class="rx-recipe">' + esc(r[1]) + '</code></div></td><td><button type="button" class="rx-mini" data-act="use" data-i="' + i + '">Use</button></td></tr>'; }).join('') + '</table>';
    function update() {
      syncBoxes();
      syncModes();
      var t0 = Date.now(), res = LR.run(patEl.value, flagEl.value, textEl.value, 5000, flavor);
      res.ms = Date.now() - t0;
      if (!patEl.value) res = { matches: [], global: true, notes: [], groupNames: [] };
      lastRes = res;
      var err = $('.rx-err');
      if (res.error) { err.hidden = false; err.textContent = 'Pattern error: ' + res.error; patEl.classList.add('rx-bad'); }
      else { err.hidden = true; patEl.classList.remove('rx-bad'); }
      $('.rx-notes').textContent = (res.notes || []).join(' ');
      if (fn !== 'match') {
        var so = $('.rx-subout');
        if (res.error) so.textContent = '';
        else if (!patEl.value) so.textContent = textEl.value;
        else if (fn === 'substitution') { var sr = LR.substitute(patEl.value, flagEl.value, textEl.value, subEl.value, flavor); so.textContent = sr.error ? '' : sr.text; }
        else so.textContent = LR.listMatches(res, subEl.value || (flavor === 'python' ? '\\g<0>\\n' : '$&\\n'), flavor);
      }
      highlight(res); drawMatches(res); drawSide(); persist();
      clearTimeout(logTimer);
      logTimer = setTimeout(function () {
        var sig = '/' + patEl.value + '/' + flagEl.value;
        if (patEl.value && sig !== lastLogged && !res.error) { lastLogged = sig; T.log(TOOL, 'pattern tested', sid + ': ' + sig + ' -> ' + res.matches.length + ' matches'); }
      }, 5000);
    }
    function schedule() { clearTimeout(timer); timer = setTimeout(update, 160); }

    patEl.addEventListener('input', schedule);
    flagEl.addEventListener('input', schedule);
    textEl.addEventListener('input', schedule);
    subEl.addEventListener('input', schedule);
    textEl.addEventListener('scroll', function () { back.scrollTop = textEl.scrollTop; back.scrollLeft = textEl.scrollLeft; });
    host.addEventListener('change', function (e) {
      var fb = e.target.getAttribute && e.target.getAttribute('data-flag');
      if (fb) {
        var f = flagEl.value.replace(fb, '');
        if (e.target.checked) f += fb;
        flagEl.value = f; update();
      } else if (e.target.classList.contains('rx-textsel')) {
        ti = parseInt(e.target.value, 10) || 0; textEl.value = texts[ti].text; textEl.scrollTop = 0; update();
      }
    });
    host.addEventListener('click', function (e) {
      var t = e.target.closest('button');
      if (!t || !host.contains(t)) return;
      if (t.hasAttribute('data-na')) { toast(t.getAttribute('data-na') + ': not used in this course. This tester offers the PCRE2, ECMAScript, Python and Golang flavors.'); return; }
      if (t.hasAttribute('data-flavor')) { flavor = t.getAttribute('data-flavor'); update(); T.log(TOOL, 'flavor', sid + ': ' + flavor); return; }
      if (t.hasAttribute('data-fn')) { fn = t.getAttribute('data-fn'); update(); if (fn !== 'match') subEl.focus(); T.log(TOOL, 'function', sid + ': ' + fn); return; }
      if (t.classList.contains('rx-flagbtn')) { var fb = host.querySelector('.rx-flagboxes'); fb.hidden = !fb.hidden; t.setAttribute('aria-expanded', fb.hidden ? 'false' : 'true'); return; }
      if (t.classList.contains('rx-preset')) {
        var p = data.patterns[parseInt(t.getAttribute('data-i'), 10)];
        patEl.value = p.pattern; flagEl.value = p.flags != null ? p.flags : flagEl.value;
        if (p.text != null) { var k = parseInt(p.text, 10); if (texts[k]) { ti = k; textEl.value = texts[k].text; var ts = $('.rx-textsel'); if (ts) ts.value = String(k); } }
        update();
        T.log(TOOL, 'preset pattern', sid + ': ' + p.label);
        return;
      }
      var act = t.getAttribute('data-act');
      if (act === 'reset' && texts[ti]) { textEl.value = texts[ti].text; update(); }
      else if (act === 'use') { var r = RECIPES[parseInt(t.getAttribute('data-i'), 10)]; patEl.value = r[1]; flagEl.value = r[2]; update(); }
    });
    $('.rx-matches').addEventListener('click', function (e) {
      var tr = e.target.closest('tr[data-i]');
      if (!tr || !lastRes) return;
      var m = lastRes.matches[parseInt(tr.getAttribute('data-i'), 10)];
      if (!m) return;
      textEl.focus();
      textEl.setSelectionRange(m.index, m.end);
      var mk = back.querySelector('mark[data-i="' + tr.getAttribute('data-i') + '"]');
      if (mk) textEl.scrollTop = Math.max(0, mk.offsetTop - 40);
    });
    update();
    if (sid !== 'scratch') T.log(TOOL, 'scenario opened', sid);
  }

  T.register({ id: TOOL, name: 'Kestrel Regex Tester', category: 'Analyst toolkit', description: 'Test regular expressions against log and report text: highlighted matches, capture groups, token-by-token explanation and analyst pitfall warnings.', render: render });
})();
