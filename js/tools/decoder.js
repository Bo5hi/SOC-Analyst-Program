(function () {
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};

  function utf8Encode(s) {
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.length) {
        var d = s.charCodeAt(i + 1);
        if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); i++; }
      }
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xC0 | (c >> 6), 0x80 | (c & 63));
      else if (c < 0x10000) out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      else out.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
  }

  function codesToString(codes) {
    var parts = [];
    for (var i = 0; i < codes.length; i += 8192) parts.push(String.fromCharCode.apply(null, codes.slice(i, i + 8192)));
    return parts.join('');
  }

  function utf8Decode(b) {
    var codes = [], i = 0, n = b.length;
    while (i < n) {
      var c = b[i], cp;
      if (c < 0x80) { codes.push(c); i++; continue; }
      if (c >= 0xC2 && c < 0xE0) {
        if (i + 1 >= n || (b[i + 1] & 0xC0) !== 0x80) return null;
        codes.push(((c & 31) << 6) | (b[i + 1] & 63)); i += 2; continue;
      }
      if (c >= 0xE0 && c < 0xF0) {
        if (i + 2 >= n || (b[i + 1] & 0xC0) !== 0x80 || (b[i + 2] & 0xC0) !== 0x80) return null;
        cp = ((c & 15) << 12) | ((b[i + 1] & 63) << 6) | (b[i + 2] & 63);
        if (cp < 0x800 || (cp >= 0xD800 && cp < 0xE000)) return null;
        codes.push(cp); i += 3; continue;
      }
      if (c >= 0xF0 && c < 0xF5) {
        if (i + 3 >= n || (b[i + 1] & 0xC0) !== 0x80 || (b[i + 2] & 0xC0) !== 0x80 || (b[i + 3] & 0xC0) !== 0x80) return null;
        cp = ((c & 7) << 18) | ((b[i + 1] & 63) << 12) | ((b[i + 2] & 63) << 6) | (b[i + 3] & 63);
        if (cp < 0x10000 || cp > 0x10FFFF) return null;
        cp -= 0x10000; codes.push(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023)); i += 4; continue;
      }
      return null;
    }
    return codesToString(codes);
  }

  function latin1(b) {
    var parts = [];
    for (var i = 0; i < b.length; i += 8192) parts.push(String.fromCharCode.apply(null, Array.prototype.slice.call(b, i, i + 8192)));
    return parts.join('');
  }
  function latin1Bytes(s) {
    var b = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 255;
    return b;
  }

  function S(v) { return { t: 's', v: String(v) }; }
  function B(v) { return { t: 'b', v: v instanceof Uint8Array ? v : new Uint8Array(v) }; }
  function str(d) {
    if (d.t === 's') return d.v;
    var u = utf8Decode(d.v);
    return u == null ? latin1(d.v) : u;
  }
  function bytes(d) { return d.t === 'b' ? d.v : utf8Encode(d.v); }

  function unescapeArg(s) {
    return String(s == null ? '' : s).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[nrt0\\])/g, function (m, c) {
      if (c[0] === 'x' || c[0] === 'u') return String.fromCharCode(parseInt(c.slice(1), 16));
      return { n: '\n', r: '\r', t: '\t', '0': '\0', '\\': '\\' }[c];
    });
  }
  var DELIMS = { 'Line feed': '\n', 'CRLF': '\r\n', 'Space': ' ', 'Comma': ',', 'Semi-colon': ';', 'Colon': ':', 'Tab': '\t', 'Nothing': '' };
  var DELIM_LIST = ['Line feed', 'Comma', 'Space', 'Semi-colon', 'Colon', 'Tab', 'CRLF'];
  function delim(name) { return DELIMS.hasOwnProperty(name) ? DELIMS[name] : unescapeArg(name); }
  function splitBy(s, name) {
    if (name === 'Line feed') return s.split(/\r?\n/);
    var d = delim(name);
    return d === '' ? s.split('') : s.split(d);
  }

  var B64STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  function b64decode(s, urlSafe, strip) {
    var alpha = urlSafe ? B64URL : B64STD;
    var cls = urlSafe ? 'A-Za-z0-9\\-_' : 'A-Za-z0-9+/';
    s = String(s).replace(/\s+/g, '');
    if (strip) s = s.replace(new RegExp('[^' + cls + '=]', 'g'), '');
    else {
      var bad = new RegExp('[^' + cls + '=]').exec(s);
      if (bad) throw new Error('Invalid Base64 character "' + bad[0] + '" at position ' + bad.index + '. Turn on "Remove non-alphabet chars", or try the other alphabet.');
    }
    s = s.replace(/=+$/, '');
    if (strip) s = s.replace(/=/g, '');
    else if (s.indexOf('=') >= 0) throw new Error('Padding "=" found in the middle of the data. Is this two Base64 strings joined together?');
    var out = [], buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) {
      var v = alpha.indexOf(s[i]);
      if (v < 0) continue;
      buf = ((buf << 6) | v) & 0xFFFFFF; bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
    }
    return new Uint8Array(out);
  }
  function b64encode(b, urlSafe) {
    var alpha = urlSafe ? B64URL : B64STD, out = '', i;
    for (i = 0; i + 2 < b.length; i += 3) {
      var n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
      out += alpha[n >> 18] + alpha[(n >> 12) & 63] + alpha[(n >> 6) & 63] + alpha[n & 63];
    }
    var r = b.length - i;
    if (r === 1) { var n1 = b[i] << 16; out += alpha[n1 >> 18] + alpha[(n1 >> 12) & 63] + (urlSafe ? '' : '=='); }
    else if (r === 2) { var n2 = (b[i] << 16) | (b[i + 1] << 8); out += alpha[n2 >> 18] + alpha[(n2 >> 12) & 63] + alpha[(n2 >> 6) & 63] + (urlSafe ? '' : '='); }
    return out;
  }

  function hexDecode(s) {
    var h = String(s).replace(/0x|\\x/gi, '').replace(/[^0-9a-fA-F]/g, '');
    if (h.length % 2) throw new Error('Odd number of hex digits (' + h.length + '). A byte is always two hex digits; check for a missing or extra character.');
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function hex2(n) { return (n < 16 ? '0' : '') + n.toString(16); }
  function hexEncode(b, mode, perLine) {
    var parts = [];
    for (var i = 0; i < b.length; i++) {
      var h = hex2(b[i]);
      parts.push(mode === '0x with comma' ? '0x' + h : mode === '\\x' ? '\\x' + h : h);
    }
    var sep = { 'Space': ' ', 'None': '', 'Comma': ',', 'Colon': ':', 'Line feed': '\n', '0x with comma': ',', '\\x': '' }[mode];
    if (sep == null) sep = ' ';
    perLine = parseInt(perLine, 10) || 0;
    if (perLine > 0 && mode !== 'Line feed') {
      var lines = [];
      for (var j = 0; j < parts.length; j += perLine) lines.push(parts.slice(j, j + perLine).join(sep));
      return lines.join('\n');
    }
    return parts.join(sep);
  }

  function urlDecode(s, plus) {
    if (plus) s = s.replace(/\+/g, ' ');
    var b = [], u = utf8Encode(s);
    for (var i = 0; i < u.length; i++) {
      if (u[i] === 37 && i + 2 < u.length && /^[0-9a-fA-F]{2}$/.test(String.fromCharCode(u[i + 1], u[i + 2]))) {
        b.push(parseInt(String.fromCharCode(u[i + 1], u[i + 2]), 16)); i += 2;
      } else b.push(u[i]);
    }
    var arr = new Uint8Array(b), t = utf8Decode(arr);
    return t == null ? latin1(arr) : t;
  }
  function urlEncode(s, all) {
    if (!all) return encodeURI(s);
    return encodeURIComponent(s).replace(/[!'()*]/g, function (c) { return '%' + c.charCodeAt(0).toString(16).toUpperCase(); });
  }

  var ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', bull: '•', middot: '·', euro: '€', pound: '£', yen: '¥', cent: '¢', sect: '§', deg: '°', times: '×', divide: '÷', laquo: '«', raquo: '»', iexcl: '¡', iquest: '¿', shy: '­', colon: ':', sol: '/', period: '.', comma: ',', lpar: '(', rpar: ')', commat: '@', num: '#', excl: '!', quest: '?', equals: '=', percnt: '%', plus: '+', semi: ';', grave: '`', Tab: '\t', NewLine: '\n' };
  function htmlDecode(s) {
    return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z][A-Za-z0-9]*);?/g, function (m, e) {
      if (e[0] === '#') {
        var n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        if (!(n >= 0 && n <= 0x10FFFF)) return m;
        return fromCodePoint(n);
      }
      return ENT.hasOwnProperty(e) ? ENT[e] : m;
    });
  }
  function fromCodePoint(n) {
    if (n < 0x10000) return String.fromCharCode(n);
    n -= 0x10000; return String.fromCharCode(0xD800 + (n >> 10), 0xDC00 + (n & 1023));
  }
  function htmlEncode(s) {
    return s.replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }

  function fromCharcode(s, dname, base) {
    base = parseInt(base, 10) || 10;
    var toks;
    if (dname === 'Auto') {
      var re = base === 16 ? /(?:0x)?[0-9a-fA-F]+/g : base === 8 ? /[0-7]+/g : /\d+/g;
      if (base === 16) s = s.replace(/\b(?:chr[wb]?|char|fromcharcode)\b/gi, ' ');
      toks = s.match(re) || [];
    } else {
      toks = splitBy(s, dname).map(function (t) { return t.trim(); }).filter(function (t) { return t !== ''; });
    }
    var out = '';
    toks.forEach(function (t) {
      var n = parseInt(t.replace(/^0x/i, ''), base);
      if (isNaN(n)) throw new Error('"' + t + '" is not a base-' + base + ' number. Pick another delimiter, or use Find / Replace to strip the extra text first.');
      if (n > 0x10FFFF) throw new Error(t + ' is larger than the highest Unicode code point.');
      out += fromCodePoint(n);
    });
    return out;
  }
  function toCharcode(s, dname, base) {
    base = parseInt(base, 10) || 10;
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.length) { c = 0x10000 + ((c - 0xD800) << 10) + (s.charCodeAt(i + 1) - 0xDC00); i++; }
      out.push(c.toString(base));
    }
    return out.join(delim(dname));
  }

  function rot(s, n, lower, upper, nums) {
    n = parseInt(n, 10); if (isNaN(n)) n = 13;
    var l = ((n % 26) + 26) % 26, d = ((n % 10) + 10) % 10;
    return s.replace(/[A-Za-z0-9]/g, function (c) {
      var k = c.charCodeAt(0);
      if (upper && k >= 65 && k <= 90) return String.fromCharCode(65 + (k - 65 + l) % 26);
      if (lower && k >= 97 && k <= 122) return String.fromCharCode(97 + (k - 97 + l) % 26);
      if (nums && k >= 48 && k <= 57) return String.fromCharCode(48 + (k - 48 + d) % 10);
      return c;
    });
  }

  function parseKey(key, fmt) {
    key = String(key == null ? '' : key);
    if (fmt === 'Hex') return hexDecode(key);
    if (fmt === 'Decimal') return new Uint8Array((key.match(/\d+/g) || []).map(function (x) { return parseInt(x, 10) & 255; }));
    if (fmt === 'Base64') return b64decode(key, false, true);
    if (fmt === 'Latin-1') return latin1Bytes(key);
    return utf8Encode(key);
  }
  function xorBytes(b, key) {
    if (!key.length) return b;
    var out = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) out[i] = b[i] ^ key[i % key.length];
    return out;
  }

  function decodeText(b, enc) {
    if (/^UTF-16LE/.test(enc) || /^UTF-16BE/.test(enc)) {
      var be = /BE/.test(enc), codes = [];
      for (var i = 0; i + 1 < b.length; i += 2) codes.push(be ? (b[i] << 8) | b[i + 1] : b[i] | (b[i + 1] << 8));
      var t = codesToString(codes);
      return t.charCodeAt(0) === 0xFEFF ? t.slice(1) : t;
    }
    if (/^Latin-1/.test(enc)) return latin1(b);
    var u = utf8Decode(b);
    if (u == null) throw new Error('The bytes are not valid UTF-8. Try UTF-16LE (PowerShell -enc) or Latin-1.');
    return u;
  }
  function encodeText(s, enc) {
    if (/^UTF-16/.test(enc)) {
      var be = /BE/.test(enc), out = new Uint8Array(s.length * 2);
      for (var i = 0; i < s.length; i++) {
        var c = s.charCodeAt(i);
        if (be) { out[i * 2] = c >> 8; out[i * 2 + 1] = c & 255; } else { out[i * 2] = c & 255; out[i * 2 + 1] = c >> 8; }
      }
      return out;
    }
    if (/^Latin-1/.test(enc)) return latin1Bytes(s);
    return utf8Encode(s);
  }

  var LBASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  var LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  var DBASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  var DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  var CLORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

  function huff(lengths, n) {
    var count = [], offs = [], symbol = [], len, s;
    for (len = 0; len < 16; len++) count[len] = 0;
    for (s = 0; s < n; s++) count[lengths[s]]++;
    count[0] = 0;
    offs[1] = 0;
    for (len = 1; len < 15; len++) offs[len + 1] = offs[len] + count[len];
    for (s = 0; s < n; s++) if (lengths[s]) symbol[offs[lengths[s]]++] = s;
    return { count: count, symbol: symbol };
  }

  function inflateRaw(src, start) {
    var p = start || 0, bitbuf = 0, bitcnt = 0, out = [], olen = 0;
    var cap = 64 * 1024 * 1024;
    function bits(n) {
      while (bitcnt < n) {
        if (p >= src.length) throw new Error('Unexpected end of compressed data. The input may be truncated, or it is not deflate data.');
        bitbuf |= src[p++] << bitcnt; bitcnt += 8;
      }
      var v = bitbuf & ((1 << n) - 1);
      bitbuf >>>= n; bitcnt -= n;
      return v;
    }
    function decode(h) {
      var code = 0, first = 0, index = 0;
      for (var len = 1; len < 16; len++) {
        code |= bits(1);
        var c = h.count[len];
        if (code - c < first) return h.symbol[index + (code - first)];
        index += c; first += c; first <<= 1; code <<= 1;
      }
      throw new Error('Invalid Huffman code in deflate stream. This is not deflate data, or it is corrupted.');
    }
    function codes(lc, dc) {
      for (;;) {
        var sym = decode(lc);
        if (sym < 256) { out[olen++] = sym; }
        else if (sym === 256) return;
        else {
          sym -= 257;
          if (sym >= 29) throw new Error('Invalid length code in deflate stream.');
          var len = LBASE[sym] + bits(LEXT[sym]);
          var ds = decode(dc);
          if (ds >= 30) throw new Error('Invalid distance code in deflate stream.');
          var dist = DBASE[ds] + bits(DEXT[ds]);
          if (dist > olen) throw new Error('Deflate stream refers back past the start of the output. The data is corrupted or not deflate.');
          for (var k = 0; k < len; k++) { out[olen] = out[olen - dist]; olen++; }
        }
        if (olen > cap) throw new Error('Decompressed output is larger than 64 MB; stopping.');
      }
    }
    var fixedL, fixedD;
    var last;
    do {
      last = bits(1);
      var type = bits(2);
      if (type === 0) {
        bitbuf = 0; bitcnt = 0;
        if (p + 4 > src.length) throw new Error('Unexpected end of data in a stored block.');
        var ln = src[p] | (src[p + 1] << 8), nln = src[p + 2] | (src[p + 3] << 8);
        p += 4;
        if (ln !== (~nln & 0xFFFF)) throw new Error('Stored block length check failed. This is not deflate data.');
        if (p + ln > src.length) throw new Error('Unexpected end of data in a stored block.');
        for (var q = 0; q < ln; q++) out[olen++] = src[p++];
      } else if (type === 1) {
        if (!fixedL) {
          var l = [], i;
          for (i = 0; i < 144; i++) l[i] = 8;
          for (; i < 256; i++) l[i] = 9;
          for (; i < 280; i++) l[i] = 7;
          for (; i < 288; i++) l[i] = 8;
          fixedL = huff(l, 288);
          var dl = [];
          for (i = 0; i < 30; i++) dl[i] = 5;
          fixedD = huff(dl, 30);
        }
        codes(fixedL, fixedD);
      } else if (type === 2) {
        var nlen = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;
        if (nlen > 286 || ndist > 30) throw new Error('Bad dynamic block header.');
        var lengths = [], idx;
        for (idx = 0; idx < 19; idx++) lengths[idx] = 0;
        for (idx = 0; idx < ncode; idx++) lengths[CLORDER[idx]] = bits(3);
        var lencode = huff(lengths, 19);
        var all = [];
        idx = 0;
        while (idx < nlen + ndist) {
          var sym = decode(lencode);
          if (sym < 16) all[idx++] = sym;
          else {
            var rep, val = 0;
            if (sym === 16) { if (idx === 0) throw new Error('Bad code lengths.'); val = all[idx - 1]; rep = 3 + bits(2); }
            else if (sym === 17) rep = 3 + bits(3);
            else rep = 11 + bits(7);
            if (idx + rep > nlen + ndist) throw new Error('Too many code lengths.');
            while (rep--) all[idx++] = val;
          }
        }
        var dynL = huff(all.slice(0, nlen), nlen), dynD = huff(all.slice(nlen), ndist);
        codes(dynL, dynD);
      } else throw new Error('Invalid deflate block type 3. This is not deflate data.');
    } while (!last);
    return { data: new Uint8Array(out), end: p };
  }

  var CRC_T = null;
  function crc32(b) {
    if (!CRC_T) {
      CRC_T = [];
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
        CRC_T[n] = c >>> 0;
      }
    }
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < b.length; i++) crc = CRC_T[(crc ^ b[i]) & 255] ^ (crc >>> 8);
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  function gunzip(b) {
    if (b.length < 18 || b[0] !== 0x1f || b[1] !== 0x8b) throw new Error('Not gzip data: gzip starts with the bytes 1f 8b (Base64 "H4sI"). Did you decode it from Base64 first?');
    if (b[2] !== 8) throw new Error('Unknown gzip compression method ' + b[2] + '.');
    var flg = b[3], p = 10;
    if (flg & 4) { var xlen = b[p] | (b[p + 1] << 8); p += 2 + xlen; }
    if (flg & 8) { while (p < b.length && b[p] !== 0) p++; p++; }
    if (flg & 16) { while (p < b.length && b[p] !== 0) p++; p++; }
    if (flg & 2) p += 2;
    var r = inflateRaw(b, p);
    if (r.end + 8 <= b.length) {
      var e = r.end;
      var crc = (b[e] | (b[e + 1] << 8) | (b[e + 2] << 16) | (b[e + 3] << 24)) >>> 0;
      if (crc !== crc32(r.data)) throw new Error('gzip CRC check failed: the data is corrupted.');
    }
    return r.data;
  }
  function zlibInflate(b) {
    if (b.length < 2 || (b[0] & 15) !== 8 || ((b[0] << 8) | b[1]) % 31 !== 0) throw new Error('Not zlib data: zlib usually starts with 78 01, 78 9c or 78 da. Try Raw inflate or Gunzip.');
    return inflateRaw(b, 2).data;
  }

  function md5(b) {
    var K = [], s = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    for (var i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    var l = b.length, total = ((l + 8) >> 6) + 1, m = new Uint8Array(total * 64);
    m.set(b); m[l] = 0x80;
    var bitsLo = (l * 8) >>> 0, bitsHi = Math.floor(l / 0x20000000);
    var o = total * 64 - 8;
    m[o] = bitsLo & 255; m[o + 1] = (bitsLo >>> 8) & 255; m[o + 2] = (bitsLo >>> 16) & 255; m[o + 3] = bitsLo >>> 24;
    m[o + 4] = bitsHi & 255; m[o + 5] = (bitsHi >>> 8) & 255; m[o + 6] = (bitsHi >>> 16) & 255; m[o + 7] = bitsHi >>> 24;
    var a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476, M = [];
    for (var c = 0; c < total; c++) {
      for (var j = 0; j < 16; j++) { var q = c * 64 + j * 4; M[j] = m[q] | (m[q + 1] << 8) | (m[q + 2] << 16) | (m[q + 3] << 24); }
      var A = a0, Bv = b0, C = c0, D = d0;
      for (var t = 0; t < 64; t++) {
        var F, g;
        if (t < 16) { F = (Bv & C) | (~Bv & D); g = t; }
        else if (t < 32) { F = (D & Bv) | (~D & C); g = (5 * t + 1) % 16; }
        else if (t < 48) { F = Bv ^ C ^ D; g = (3 * t + 5) % 16; }
        else { F = C ^ (Bv | ~D); g = (7 * t) % 16; }
        F = (F + A + K[t] + M[g]) | 0;
        A = D; D = C; C = Bv;
        Bv = (Bv + ((F << s[t]) | (F >>> (32 - s[t])))) | 0;
      }
      a0 = (a0 + A) | 0; b0 = (b0 + Bv) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
    }
    var outh = '';
    [a0, b0, c0, d0].forEach(function (w) { for (var k = 0; k < 4; k++) outh += hex2((w >>> (8 * k)) & 255); });
    return outh;
  }

  function padBE(b) {
    var l = b.length, total = ((l + 8) >> 6) + 1, m = new Uint8Array(total * 64);
    m.set(b); m[l] = 0x80;
    var bitsLo = (l * 8) >>> 0, bitsHi = Math.floor(l / 0x20000000), o = total * 64 - 8;
    m[o] = bitsHi >>> 24; m[o + 1] = (bitsHi >>> 16) & 255; m[o + 2] = (bitsHi >>> 8) & 255; m[o + 3] = bitsHi & 255;
    m[o + 4] = bitsLo >>> 24; m[o + 5] = (bitsLo >>> 16) & 255; m[o + 6] = (bitsLo >>> 8) & 255; m[o + 7] = bitsLo & 255;
    return { m: m, blocks: total };
  }
  function wordsHex(ws) {
    var out = '';
    ws.forEach(function (w) { for (var k = 3; k >= 0; k--) out += hex2((w >>> (8 * k)) & 255); });
    return out;
  }
  function sha1(b) {
    var P = padBE(b), m = P.m, H = [0x67452301, 0xEFCDAB89 | 0, 0x98BADCFE | 0, 0x10325476, 0xC3D2E1F0 | 0], W = [];
    for (var c = 0; c < P.blocks; c++) {
      var t;
      for (t = 0; t < 16; t++) { var q = c * 64 + t * 4; W[t] = (m[q] << 24) | (m[q + 1] << 16) | (m[q + 2] << 8) | m[q + 3]; }
      for (t = 16; t < 80; t++) { var x = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16]; W[t] = (x << 1) | (x >>> 31); }
      var a = H[0], bb = H[1], cc = H[2], d = H[3], e = H[4];
      for (t = 0; t < 80; t++) {
        var f, k;
        if (t < 20) { f = (bb & cc) | (~bb & d); k = 0x5A827999; }
        else if (t < 40) { f = bb ^ cc ^ d; k = 0x6ED9EBA1; }
        else if (t < 60) { f = (bb & cc) | (bb & d) | (cc & d); k = 0x8F1BBCDC | 0; }
        else { f = bb ^ cc ^ d; k = 0xCA62C1D6 | 0; }
        var tmp = (((a << 5) | (a >>> 27)) + f + e + k + W[t]) | 0;
        e = d; d = cc; cc = (bb << 30) | (bb >>> 2); bb = a; a = tmp;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + cc) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
    }
    return wordsHex(H);
  }
  var K256 = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256(b) {
    var P = padBE(b), m = P.m, W = [];
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19].map(function (x) { return x | 0; });
    for (var c = 0; c < P.blocks; c++) {
      var t;
      for (t = 0; t < 16; t++) { var q = c * 64 + t * 4; W[t] = (m[q] << 24) | (m[q + 1] << 16) | (m[q + 2] << 8) | m[q + 3]; }
      for (t = 16; t < 64; t++) {
        var w15 = W[t - 15], w2 = W[t - 2];
        var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
      }
      var a = H[0], bb = H[1], cc = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K256[t] + W[t]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var mj = (a & bb) ^ (a & cc) ^ (bb & cc);
        var t2 = (S0 + mj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = cc; cc = bb; bb = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + cc) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return wordsHex(H);
  }

  var PUNY = { base: 36, tmin: 1, tmax: 26, skew: 38, damp: 700, ibias: 72, in: 128 };
  function adapt(delta, num, first) {
    delta = first ? Math.floor(delta / PUNY.damp) : delta >> 1;
    delta += Math.floor(delta / num);
    var k = 0;
    while (delta > ((PUNY.base - PUNY.tmin) * PUNY.tmax) >> 1) { delta = Math.floor(delta / (PUNY.base - PUNY.tmin)); k += PUNY.base; }
    return k + Math.floor((PUNY.base - PUNY.tmin + 1) * delta / (delta + PUNY.skew));
  }
  function punyDecodeLabel(s) {
    var out = [], i = 0, n = PUNY.in, bias = PUNY.ibias, b = s.lastIndexOf('-');
    if (b < 0) b = 0;
    for (var j = 0; j < b; j++) out.push(s.charCodeAt(j));
    for (var idx = b > 0 ? b + 1 : 0; idx < s.length;) {
      var oldi = i, w = 1;
      for (var k = PUNY.base; ; k += PUNY.base) {
        if (idx >= s.length) throw new Error('Punycode label "' + s + '" is truncated.');
        var c = s.charCodeAt(idx++);
        var digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : PUNY.base;
        if (digit >= PUNY.base) throw new Error('Invalid punycode character in "' + s + '".');
        i += digit * w;
        var t = k <= bias ? PUNY.tmin : k >= bias + PUNY.tmax ? PUNY.tmax : k - bias;
        if (digit < t) break;
        w *= PUNY.base - t;
      }
      bias = adapt(i - oldi, out.length + 1, oldi === 0);
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    return out.map(fromCodePoint).join('');
  }
  function punyEncodeLabel(input) {
    var cps = [], i;
    for (i = 0; i < input.length; i++) {
      var c = input.charCodeAt(i);
      if (c >= 0xD800 && c < 0xDC00 && i + 1 < input.length) { c = 0x10000 + ((c - 0xD800) << 10) + (input.charCodeAt(i + 1) - 0xDC00); i++; }
      cps.push(c);
    }
    var n = PUNY.in, delta = 0, bias = PUNY.ibias, out = '';
    cps.forEach(function (c) { if (c < 128) out += String.fromCharCode(c); });
    var h = out.length, b = h;
    if (b === cps.length) return input;
    if (b) out += '-';
    function digitChar(d) { return String.fromCharCode(d + 22 + 75 * (d < 26)); }
    while (h < cps.length) {
      var m = Infinity;
      cps.forEach(function (c) { if (c >= n && c < m) m = c; });
      delta += (m - n) * (h + 1); n = m;
      cps.forEach(function (c) {
        if (c < n) delta++;
        if (c === n) {
          var q = delta;
          for (var k = PUNY.base; ; k += PUNY.base) {
            var t = k <= bias ? PUNY.tmin : k >= bias + PUNY.tmax ? PUNY.tmax : k - bias;
            if (q < t) break;
            out += digitChar(t + (q - t) % (PUNY.base - t));
            q = Math.floor((q - t) / (PUNY.base - t));
          }
          out += digitChar(q);
          bias = adapt(delta, h + 1, h === b); delta = 0; h++;
        }
      });
      delta++; n++;
    }
    return 'xn--' + out;
  }
  function punyDecode(s) {
    return s.replace(/[A-Za-z0-9.-]*xn--[A-Za-z0-9.-]+/g, function (dom) {
      return dom.split('.').map(function (lab) { return /^xn--/i.test(lab) ? punyDecodeLabel(lab.slice(4).toLowerCase()) : lab; }).join('.');
    });
  }
  function punyEncode(s) {
    return s.replace(/[^\s\/:@?#\[\]"'<>]+/g, function (tok) {
      if (!/[^\x00-\x7f]/.test(tok)) return tok;
      return tok.split('.').map(function (lab) { return /[^\x00-\x7f]/.test(lab) ? punyEncodeLabel(lab.toLowerCase()) : lab; }).join('.');
    });
  }

  var IPV4 = '(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
  function ipv4Re() { return new RegExp('(?<![\\d.])' + IPV4 + '(?!\\.?\\d)', 'g'); }
  var IPV6_SRC = '(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![0-9A-Fa-f:])';
  var DOMAIN_SRC = '\\b(?:(?=[a-z0-9-]{1,63}\\.)(?:xn--)?[a-z0-9]+(?:-[a-z0-9]+)*\\.)+[a-z]{2,63}\\b';
  var EMAIL_SRC = '[a-z0-9!#$%&\'*+/=?^_`{|}~-]+(?:\\.[a-z0-9!#$%&\'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,63}\\b';
  var URL_SRC = '\\b[a-z][a-z0-9+.-]{1,15}:\\/\\/[^\\s"\'<>`]+';
  function trimUrl(u) { return u.replace(/[.,;:!?)\]}>]+$/, ''); }

  function isPrivate4(ip) {
    var p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || p[0] === 0;
  }
  function listOut(arr, a) {
    if (a.unique) { var seen = {}; arr = arr.filter(function (x) { if (seen['$' + x]) return false; seen['$' + x] = 1; return true; }); }
    if (a.sort) arr = arr.slice().sort();
    var s = arr.join('\n');
    return a.total ? 'Total found: ' + arr.length + '\n\n' + s : s;
  }

  function refang(s) {
    return s.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, '.')
      .replace(/\[:\/\/\]/g, '://').replace(/\[:\]/g, ':')
      .replace(/\[@\]|\(@\)|\{@\}|\[at\]|\(at\)/gi, '@')
      .replace(/\bh(xx|XX)p(s?)\b/g, function (m, x, sx) { return 'h' + (x === 'XX' ? 'TT' : 'tt') + 'p' + sx; })
      .replace(/\bf(x|X)p\b/g, function (m, x) { return 'f' + (x === 'X' ? 'T' : 't') + 'p'; });
  }
  function defangUrls(s, a) {
    var hostOnly = a.dots !== 'Every dot';
    var parts = ['(' + URL_SRC + ')'];
    var more = a.process !== 'Full URLs only';
    if (more) parts.push('(' + EMAIL_SRC + ')', '(' + IPV4 + ')', '(' + DOMAIN_SRC + ')');
    var re = new RegExp(parts.join('|'), 'gi');
    return s.replace(re, function (m, url, email, ip, dom) {
      if (url) {
        var tail = m.slice(trimUrl(m).length);
        var u = trimUrl(m);
        var mm = /^([a-z][a-z0-9+.-]*)(:\/\/)([^\/?#]*)([\s\S]*)$/i.exec(u);
        if (!mm) return m;
        var scheme = mm[1], sep = mm[2], host = mm[3], rest = mm[4];
        if (a.scheme) scheme = scheme.replace(/^(h)(tt)(p)/i, function (x, h, t, p) { return h + (t === 'TT' ? 'XX' : 'xx') + p; }).replace(/^(f)(t)(p)$/i, function (x, f, t, p) { return f + (t === 'T' ? 'X' : 'x') + p; });
        if (a.colon) sep = '[://]';
        host = host.replace(/\./g, '[.]');
        if (!hostOnly) rest = rest.replace(/\./g, '[.]');
        return scheme + sep + host + rest + tail;
      }
      if (email) { var at = m.lastIndexOf('@'); return m.slice(0, at) + '[@]' + m.slice(at + 1).replace(/\./g, '[.]'); }
      return m.replace(/\./g, '[.]');
    });
  }

  function parseUrl(s) {
    var u = s.trim();
    var m = /^([a-z][a-z0-9+.-]*):\/\/(?:([^@\/?#]*)@)?(\[[^\]]+\]|[^:\/?#]*)(?::(\d*))?([^?#]*)(?:\?([^#]*))?(?:#([\s\S]*))?$/i.exec(u);
    if (!m) {
      if (/hxxp|\[\.\]/i.test(u)) throw new Error('This URL is defanged. Add "Refang URL / IP" before Parse URL.');
      throw new Error('Not a URL. Parse URL expects one full URL such as https://host.example/path?x=1');
    }
    var lines = ['Protocol:  ' + m[1].toLowerCase()];
    if (m[2]) lines.push('User info: ' + m[2]);
    lines.push('Hostname:  ' + m[3]);
    var defPort = { http: '80', https: '443', ftp: '21' }[m[1].toLowerCase()];
    lines.push('Port:      ' + (m[4] ? m[4] : (defPort ? defPort + ' (default)' : '')));
    lines.push('Path:      ' + (m[5] || '/'));
    if (m[6] != null) {
      lines.push('Query string:');
      m[6].split('&').forEach(function (kv) {
        if (!kv) return;
        var i = kv.indexOf('='), k = i < 0 ? kv : kv.slice(0, i), v = i < 0 ? '' : kv.slice(i + 1);
        var dv = urlDecode(v, true);
        lines.push('    ' + urlDecode(k, true) + ' = ' + dv);
      });
    }
    if (m[7] != null) lines.push('Fragment:  ' + m[7]);
    return lines.join('\n');
  }

  function strings(b, min, enc) {
    min = parseInt(min, 10) || 4;
    var out = [], run = '', i;
    if (enc !== 'UTF-16LE') {
      for (i = 0; i <= b.length; i++) {
        var c = i < b.length ? b[i] : 0;
        if (c >= 32 && c < 127 || c === 9) run += String.fromCharCode(c);
        else { if (run.length >= min) out.push(run); run = ''; }
      }
    }
    if (enc !== 'ASCII') {
      run = '';
      for (i = 0; i + 1 <= b.length; i += 2) {
        var lo = i < b.length ? b[i] : 0, hi = i + 1 < b.length ? b[i + 1] : 1;
        if (hi === 0 && (lo >= 32 && lo < 127 || lo === 9)) run += String.fromCharCode(lo);
        else { if (run.length >= min) out.push(run); run = ''; }
      }
      if (run.length >= min) out.push(run);
    }
    return out.join('\n');
  }

  function compareIp(a, b) {
    var pa = a.split('.'), pb = b.split('.');
    for (var i = 0; i < 4; i++) { var d = (parseInt(pa[i], 10) || 0) - (parseInt(pb[i], 10) || 0); if (d) return d; }
    return a < b ? -1 : a > b ? 1 : 0;
  }

  var MAGIC_BYTES = [
    { sig: [0x50, 0x4B, 0x03, 0x04], name: 'ZIP archive (PK..). Office OpenXML files (.docx, .xlsx) are ZIP too.' },
    { sig: [0x4D, 0x5A], name: 'Windows executable (MZ header: PE .exe or .dll)' },
    { sig: [0x25, 0x50, 0x44, 0x46], name: 'PDF document (%PDF)' },
    { sig: [0x1F, 0x8B], name: 'gzip compressed data (try Gunzip)' },
    { sig: [0x89, 0x50, 0x4E, 0x47], name: 'PNG image' },
    { sig: [0xFF, 0xD8, 0xFF], name: 'JPEG image' },
    { sig: [0x47, 0x49, 0x46, 0x38], name: 'GIF image' },
    { sig: [0xD0, 0xCF, 0x11, 0xE0], name: 'OLE2 compound file (legacy .doc, .xls, .msi)' },
    { sig: [0x7F, 0x45, 0x4C, 0x46], name: 'ELF executable (Linux)' },
    { sig: [0x52, 0x61, 0x72, 0x21], name: 'RAR archive' },
    { sig: [0x37, 0x7A, 0xBC, 0xAF], name: '7-Zip archive' },
    { sig: [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], name: 'Windows shortcut (.lnk)' },
    { sig: [0x78, 0x9C], name: 'zlib compressed data (try Zlib inflate)' },
    { sig: [0x78, 0xDA], name: 'zlib compressed data (try Zlib inflate)' },
    { sig: [0x78, 0x01], name: 'zlib compressed data (try Zlib inflate)' }
  ];
  function fileType(b) {
    for (var i = 0; i < MAGIC_BYTES.length; i++) {
      var s = MAGIC_BYTES[i].sig, ok = b.length >= s.length;
      for (var j = 0; ok && j < s.length; j++) if (b[j] !== s[j]) ok = false;
      if (ok) return MAGIC_BYTES[i].name;
    }
    return null;
  }

  var OPS = [], OPS_BY = {};
  function op(o) { OPS.push(o); OPS_BY[o.id] = o; }
  var sel = function (k, label, options, def) { return { k: k, label: label, type: 'select', options: options, def: def == null ? options[0] : def }; };
  var txt = function (k, label, def) { return { k: k, label: label, type: 'text', def: def == null ? '' : def }; };
  var num = function (k, label, def) { return { k: k, label: label, type: 'num', def: def }; };
  var chk = function (k, label, def) { return { k: k, label: label, type: 'bool', def: !!def }; };

  op({ id: 'from_base64', name: 'From Base64', cat: 'Encoding', kw: 'b64 decode atob', desc: 'Decodes Base64 text to the original bytes. Base64 uses A-Z, a-z, 0-9, + and / with = padding; the URL-safe form uses - and _.', args: [sel('alphabet', 'Alphabet', ['Standard', 'URL-safe']), chk('strip', 'Remove non-alphabet chars', true)], fn: function (d, a) { return B(b64decode(str(d), a.alphabet === 'URL-safe', a.strip)); } });
  op({ id: 'to_base64', name: 'To Base64', cat: 'Encoding', kw: 'b64 encode btoa', desc: 'Encodes bytes as Base64 text.', args: [sel('alphabet', 'Alphabet', ['Standard', 'URL-safe'])], fn: function (d, a) { return S(b64encode(bytes(d), a.alphabet === 'URL-safe')); } });
  op({ id: 'from_hex', name: 'From Hex', cat: 'Encoding', kw: 'hexadecimal bytes 0x \\x', desc: 'Turns hex pairs (4d 5a, 0x4d,0x5a, \\x4d\\x5a) back into bytes. Delimiters and 0x or \\x prefixes are ignored.', args: [], fn: function (d) { return B(hexDecode(str(d))); } });
  op({ id: 'to_hex', name: 'To Hex', cat: 'Encoding', kw: 'hexadecimal bytes dump', desc: 'Shows each byte as two hex digits.', args: [sel('delim', 'Delimiter', ['Space', 'None', 'Comma', 'Colon', 'Line feed', '0x with comma', '\\x']), num('perLine', 'Bytes per line (0 = no wrap)', 0)], fn: function (d, a) { return S(hexEncode(bytes(d), a.delim, a.perLine)); } });
  op({ id: 'url_decode', name: 'URL Decode', cat: 'Encoding', kw: 'percent %20 unescape uri', desc: 'Turns %XX escapes back into characters (%3A is :, %2F is /).', args: [chk('plus', 'Treat + as space', true)], fn: function (d, a) { return S(urlDecode(str(d), a.plus)); } });
  op({ id: 'url_encode', name: 'URL Encode', cat: 'Encoding', kw: 'percent escape uri', desc: 'Percent-encodes characters that are not allowed in a URL.', args: [chk('all', 'Encode all special chars', false)], fn: function (d, a) { return S(urlEncode(str(d), a.all)); } });
  op({ id: 'html_entity_decode', name: 'HTML Entity Decode', cat: 'Encoding', kw: '&amp; &#x html entities unescape', desc: 'Turns &amp;lt; &amp;#104; &amp;#x68; and similar entities back into characters.', args: [], fn: function (d) { return S(htmlDecode(str(d))); } });
  op({ id: 'html_entity_encode', name: 'HTML Entity Encode', cat: 'Encoding', kw: 'escape html', desc: 'Escapes & < > " and \' as HTML entities.', args: [], fn: function (d) { return S(htmlEncode(str(d))); } });
  op({ id: 'from_charcode', name: 'From Charcode', cat: 'Encoding', kw: 'from decimal chr char code ascii fromcharcode', desc: 'Turns character codes (109 115 104 or Chr(109) & Chr(115)) into text. Auto finds every number and ignores the rest.', args: [sel('delim', 'Delimiter', ['Auto', 'Space', 'Comma', 'Semi-colon', 'Colon', 'Line feed']), sel('base', 'Base', ['10', '16', '8'])], fn: function (d, a) { return S(fromCharcode(str(d), a.delim, a.base)); } });
  op({ id: 'to_charcode', name: 'To Charcode', cat: 'Encoding', kw: 'to decimal char code ascii', desc: 'Shows the code of each character.', args: [sel('delim', 'Delimiter', ['Space', 'Comma', 'Semi-colon', 'Colon', 'Line feed']), sel('base', 'Base', ['10', '16', '8'])], fn: function (d, a) { return S(toCharcode(str(d), a.delim, a.base)); } });
  op({ id: 'decode_text', name: 'Decode text', cat: 'Encoding', kw: 'utf-16le utf16 unicode powershell -enc encodedcommand 1200 wide', desc: 'Interprets bytes as text in a given encoding. PowerShell -EncodedCommand is Base64 of UTF-16LE text, so use From Base64 then Decode text (UTF-16LE).', args: [sel('enc', 'Encoding', ['UTF-16LE (1200)', 'UTF-16BE (1201)', 'UTF-8 (65001)', 'Latin-1 (28591)'])], fn: function (d, a) { return S(decodeText(bytes(d), a.enc)); } });
  op({ id: 'encode_text', name: 'Encode text', cat: 'Encoding', kw: 'utf-16le utf16 powershell', desc: 'Turns text into bytes in a given encoding (UTF-16LE then To Base64 builds a PowerShell -enc string).', args: [sel('enc', 'Encoding', ['UTF-16LE (1200)', 'UTF-16BE (1201)', 'UTF-8 (65001)', 'Latin-1 (28591)'])], fn: function (d, a) { return B(encodeText(str(d), a.enc)); } });
  op({ id: 'from_punycode', name: 'From Punycode (IDN)', cat: 'Encoding', kw: 'xn-- idn homoglyph unicode domain', desc: 'Decodes internationalized domain labels (xn--...) to Unicode so homoglyphs become visible.', args: [], fn: function (d) { return S(punyDecode(str(d))); } });
  op({ id: 'to_punycode', name: 'To Punycode (IDN)', cat: 'Encoding', kw: 'xn-- idn unicode domain', desc: 'Encodes Unicode domain labels as xn-- punycode.', args: [], fn: function (d) { return S(punyEncode(str(d))); } });

  op({ id: 'rot13', name: 'ROT13 / ROT-N', cat: 'Ciphers', kw: 'caesar rotate shift rot47', desc: 'Rotates letters by N places (13 by default, which is its own inverse).', args: [num('amount', 'Amount', 13), chk('lower', 'Rotate lower case', true), chk('upper', 'Rotate upper case', true), chk('nums', 'Rotate numbers', false)], fn: function (d, a) { return S(rot(str(d), a.amount, a.lower, a.upper, a.nums)); } });
  op({ id: 'xor', name: 'XOR', cat: 'Ciphers', kw: 'xor key single byte', desc: 'XORs every byte with the key, repeating the key. XOR with the same key twice gives back the original.', args: [txt('key', 'Key', ''), sel('fmt', 'Key format', ['Hex', 'UTF8', 'Decimal', 'Base64', 'Latin-1'])], fn: function (d, a) { return B(xorBytes(bytes(d), parseKey(a.key, a.fmt))); } });
  op({ id: 'reverse', name: 'Reverse', cat: 'Ciphers', kw: 'backwards flip', desc: 'Reverses the input by character, byte or line.', args: [sel('by', 'By', ['Character', 'Line', 'Byte'])], fn: function (d, a) {
    if (a.by === 'Byte') { var b = bytes(d), o = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) o[i] = b[b.length - 1 - i]; return B(o); }
    if (a.by === 'Line') return S(str(d).split(/\r?\n/).reverse().join('\n'));
    return S(Array.from(str(d)).reverse().join(''));
  } });

  op({ id: 'gunzip', name: 'Gunzip', cat: 'Compression', kw: 'gzip decompress h4si 1f8b gzipstream', desc: 'Decompresses gzip data (starts with bytes 1f 8b; in Base64 it starts with H4sI). PowerShell loaders often wrap scripts in IO.Compression.GzipStream.', args: [], fn: function (d) { return B(gunzip(bytes(d))); } });
  op({ id: 'raw_inflate', name: 'Raw Inflate', cat: 'Compression', kw: 'deflate decompress deflatestream', desc: 'Decompresses raw deflate data with no header (PowerShell IO.Compression.DeflateStream).', args: [], fn: function (d) { return B(inflateRaw(bytes(d), 0).data); } });
  op({ id: 'zlib_inflate', name: 'Zlib Inflate', cat: 'Compression', kw: 'zlib decompress 789c', desc: 'Decompresses zlib data (deflate with a 2-byte header, usually 78 9c).', args: [], fn: function (d) { return B(zlibInflate(bytes(d))); } });

  op({ id: 'defang_url', name: 'Defang URL', cat: 'IOCs', kw: 'hxxp [.] safe neutralize', desc: 'Makes URLs, domains, IPs and emails unclickable. Kestrel standard: scheme to hxxp, every dot in the host to [.], path unchanged.', args: [chk('scheme', 'Escape http to hxxp', true), sel('dots', 'Escape dots', ['Host only (Kestrel standard)', 'Every dot']), chk('colon', 'Escape :// as [://]', false), sel('process', 'Process', ['URLs, domains, IPs and emails', 'Full URLs only'])], fn: function (d, a) { return S(defangUrls(str(d), a)); } });
  op({ id: 'defang_ip', name: 'Defang IP Addresses', cat: 'IOCs', kw: '[.] ipv4 ipv6 safe', desc: 'Replaces the dots in IPv4 addresses with [.] and the colons in IPv6 addresses with [:].', args: [], fn: function (d) {
    var s = str(d).replace(ipv4Re(), function (m) { return m.replace(/\./g, '[.]'); });
    return S(s.replace(new RegExp(IPV6_SRC, 'g'), function (m) { return m.length > 4 ? m.replace(/:/g, '[:]') : m; }));
  } });
  op({ id: 'refang', name: 'Refang URL / IP', cat: 'IOCs', kw: 'fang refang [.] hxxp [@] (.) restore', desc: 'Reverses defanging: [.] (.) {.} [dot] to a dot, hxxp to http, [@] [at] to @, [:] to :. Do this before extracting IOCs.', args: [], fn: function (d) { return S(refang(str(d))); } });
  op({ id: 'extract_urls', name: 'Extract URLs', cat: 'IOCs', kw: 'links url', desc: 'Lists every URL with a scheme (http://, https://, ...). Refang first, or defanged URLs are missed.', args: [chk('unique', 'Unique', false), chk('sort', 'Sort', false), chk('total', 'Display total', false)], fn: function (d, a) { return S(listOut((str(d).match(new RegExp(URL_SRC, 'gi')) || []).map(trimUrl), a)); } });
  op({ id: 'extract_ips', name: 'Extract IP addresses', cat: 'IOCs', kw: 'ipv4 ipv6 addresses', desc: 'Lists IPv4 addresses with every octet 0-255 (so 198.51.100.300 is not an address). A :port is not part of the address.', args: [chk('ipv6', 'Include IPv6', false), chk('removeLocal', 'Remove private and loopback IPv4', false), chk('unique', 'Unique', false), chk('sort', 'Sort', false), chk('total', 'Display total', false)], fn: function (d, a) {
    var s = str(d), out = s.match(ipv4Re()) || [];
    if (a.removeLocal) out = out.filter(function (ip) { return !isPrivate4(ip); });
    if (a.ipv6) out = out.concat((s.match(new RegExp(IPV6_SRC, 'g')) || []).filter(function (x) { return x.length > 4 && /:.*:/.test(x); }));
    var r = listOut(out, { unique: a.unique, total: false });
    if (a.sort) r = r.split('\n').sort(compareIp).join('\n');
    var n = r ? r.split('\n').length : 0;
    return S(a.total ? 'Total found: ' + n + '\n\n' + r : r);
  } });
  op({ id: 'extract_domains', name: 'Extract domains', cat: 'IOCs', kw: 'fqdn hostnames', desc: 'Lists anything shaped like a domain name. File names like invoice.php or KB5031.msi look like domains too, so review the list.', args: [chk('lower', 'Lower case', false), chk('unique', 'Unique', false), chk('sort', 'Sort', false), chk('total', 'Display total', false)], fn: function (d, a) {
    var out = str(d).match(new RegExp(DOMAIN_SRC, 'gi')) || [];
    if (a.lower) out = out.map(function (x) { return x.toLowerCase(); });
    return S(listOut(out, a));
  } });
  op({ id: 'extract_emails', name: 'Extract email addresses', cat: 'IOCs', kw: 'mail address', desc: 'Lists email addresses. Refang [@] first.', args: [chk('unique', 'Unique', false), chk('sort', 'Sort', false), chk('total', 'Display total', false)], fn: function (d, a) { return S(listOut(str(d).match(new RegExp(EMAIL_SRC, 'gi')) || [], a)); } });
  op({ id: 'extract_hashes', name: 'Extract hashes', cat: 'IOCs', kw: 'md5 sha1 sha256 sha512 hash', desc: 'Lists hex strings of hash length (MD5 32, SHA-1 40, SHA-256 64, SHA-512 128) with word boundaries, so a SHA-256 is never counted as two MD5s.', args: [chk('md5', 'MD5 (32)', true), chk('sha1', 'SHA-1 (40)', true), chk('sha256', 'SHA-256 (64)', true), chk('sha512', 'SHA-512 (128)', false), chk('label', 'Show hash type', false), chk('lower', 'Lower case', false), chk('unique', 'Unique', false), chk('total', 'Display total', false)], fn: function (d, a) {
    var lens = [], names = { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256', 128: 'SHA-512' };
    if (a.md5) lens.push(32); if (a.sha1) lens.push(40); if (a.sha256) lens.push(64); if (a.sha512) lens.push(128);
    var all = str(d).match(/\b[a-fA-F0-9]{32,128}\b/g) || [];
    var out = all.filter(function (h) { return lens.indexOf(h.length) >= 0; }).map(function (h) { return a.lower ? h.toLowerCase() : h; });
    if (a.unique) { var seen = {}; out = out.filter(function (x) { if (seen[x]) return false; seen[x] = 1; return true; }); }
    var lines = out.map(function (h) { return a.label ? names[h.length] + '  ' + h : h; });
    return S((a.total ? 'Total found: ' + lines.length + '\n\n' : '') + lines.join('\n'));
  } });
  op({ id: 'parse_url', name: 'Parse URL', cat: 'IOCs', kw: 'query string parameters host path', desc: 'Splits one URL into protocol, host, port, path, decoded query parameters and fragment.', args: [], fn: function (d) { return S(parseUrl(str(d))); } });

  op({ id: 'md5', name: 'MD5', cat: 'Hashing', kw: 'hash digest', desc: 'MD5 hash of the bytes (32 hex characters).', args: [], fn: function (d) { return S(md5(bytes(d))); } });
  op({ id: 'sha1', name: 'SHA-1', cat: 'Hashing', kw: 'hash digest sha1', desc: 'SHA-1 hash of the bytes (40 hex characters).', args: [], fn: function (d) { return S(sha1(bytes(d))); } });
  op({ id: 'sha256', name: 'SHA-256', cat: 'Hashing', kw: 'hash digest sha2', desc: 'SHA-256 hash of the bytes (64 hex characters).', args: [], fn: function (d) { return S(sha256(bytes(d))); } });

  function mkRe(src, flags) {
    try { return new RegExp(src, flags); } catch (e) { throw new Error('Invalid regular expression: ' + e.message.replace(/^Invalid regular expression: /, '')); }
  }
  op({ id: 'regex_extract', name: 'Regular expression', cat: 'Text', kw: 'regex extract match grep pattern', desc: 'Runs a regex over the input (always global) and lists the matches, the capture groups, or the count.', args: [txt('regex', 'Regex', ''), chk('ci', 'Case insensitive', false), chk('multi', '^ and $ match at newlines', true), chk('dotall', 'Dot matches all', false), sel('output', 'Output', ['List matches', 'List capture groups', 'List matches with capture groups', 'Count matches'])], fn: function (d, a) {
    if (!a.regex) return S(str(d));
    var re = mkRe(a.regex, 'g' + (a.ci ? 'i' : '') + (a.multi ? 'm' : '') + (a.dotall ? 's' : '')), s = str(d), m, out = [], n = 0;
    while ((m = re.exec(s)) !== null) {
      if (m[0] === '') { re.lastIndex++; if (re.lastIndex > s.length) break; }
      n++;
      if (a.output === 'List matches') out.push(m[0]);
      else if (a.output === 'List capture groups') out.push(m.slice(1).map(function (g) { return g == null ? '' : g; }).join('\t'));
      else if (a.output === 'List matches with capture groups') { out.push(m[0]); m.slice(1).forEach(function (g, i) { out.push('  group ' + (i + 1) + ': ' + (g == null ? '' : g)); }); }
      if (n > 100000) break;
    }
    return S(a.output === 'Count matches' ? String(n) : out.join('\n'));
  } });
  op({ id: 'find_replace', name: 'Find / Replace', cat: 'Text', kw: 'substitute sed replace', desc: 'Replaces text. In Regex mode use $1 in the replacement for a capture group; Extended mode understands \\n, \\t and \\xHH.', args: [txt('find', 'Find', ''), sel('mode', 'Find as', ['Regex', 'Simple string', 'Extended (\\n, \\t, \\x..)']), txt('replace', 'Replace with', ''), chk('global', 'Global', true), chk('ci', 'Case insensitive', false), chk('multi', 'Multiline', true)], fn: function (d, a) {
    var s = str(d);
    if (!a.find) return S(s);
    var flags = (a.global ? 'g' : '') + (a.ci ? 'i' : '') + (a.multi ? 'm' : '');
    if (a.mode === 'Regex') return S(s.replace(mkRe(a.find, flags), a.replace));
    var f = a.mode === 'Simple string' ? a.find : unescapeArg(a.find);
    var r = a.mode === 'Simple string' ? a.replace : unescapeArg(a.replace);
    var re = new RegExp(f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), flags);
    return S(s.replace(re, function () { return r; }));
  } });
  op({ id: 'remove_whitespace', name: 'Remove whitespace', cat: 'Text', kw: 'strip spaces newlines tabs', desc: 'Removes spaces, carriage returns, line feeds and tabs.', args: [chk('spaces', 'Spaces', true), chk('cr', 'Carriage returns (\\r)', true), chk('lf', 'Line feeds (\\n)', true), chk('tabs', 'Tabs', true), chk('ff', 'Form feeds (\\f)', true)], fn: function (d, a) {
    var s = str(d);
    if (a.spaces) s = s.replace(/ /g, ''); if (a.cr) s = s.replace(/\r/g, ''); if (a.lf) s = s.replace(/\n/g, ''); if (a.tabs) s = s.replace(/\t/g, ''); if (a.ff) s = s.replace(/\f/g, '');
    return S(s);
  } });
  op({ id: 'remove_null', name: 'Remove null bytes', cat: 'Text', kw: '\\0 00 nul wide utf-16', desc: 'Deletes every 00 byte. A quick way to read UTF-16LE text that is mostly ASCII.', args: [], fn: function (d) { return B(Array.prototype.filter.call(bytes(d), function (x) { return x !== 0; })); } });
  op({ id: 'strings', name: 'Strings', cat: 'Text', kw: 'printable floss strings', desc: 'Lists runs of printable characters, like the strings utility (ASCII, UTF-16LE or both).', args: [num('min', 'Minimum length', 4), sel('enc', 'Encoding', ['ASCII', 'UTF-16LE', 'Both'])], fn: function (d, a) { return S(strings(bytes(d), a.min, a.enc)); } });
  op({ id: 'split', name: 'Split', cat: 'Text', kw: 'delimiter separate lines', desc: 'Splits on one delimiter and joins with another (for example split on "," and join with \\n to get one item per line).', args: [txt('split', 'Split delimiter', ','), txt('join', 'Join delimiter', '\\n')], fn: function (d, a) {
    var sp = unescapeArg(a.split);
    return S((sp === '' ? str(d).split('') : str(d).split(sp)).join(unescapeArg(a.join)));
  } });
  op({ id: 'join_lines', name: 'Join lines', cat: 'Text', kw: 'merge combine one line', desc: 'Joins all lines into one, with a delimiter between them.', args: [txt('join', 'Join delimiter', ','), chk('skipEmpty', 'Skip empty lines', true)], fn: function (d, a) {
    var lines = str(d).split(/\r?\n/);
    if (a.skipEmpty) lines = lines.filter(function (l) { return l.trim() !== ''; });
    return S(lines.join(unescapeArg(a.join)));
  } });
  op({ id: 'sort', name: 'Sort', cat: 'Text', kw: 'order alphabetical numeric', desc: 'Sorts items split on a delimiter.', args: [sel('delim', 'Delimiter', DELIM_LIST), chk('reverse', 'Reverse', false), sel('order', 'Order', ['Alphabetical (case sensitive)', 'Alphabetical (case insensitive)', 'Numeric', 'IP address', 'Length'])], fn: function (d, a) {
    var items = splitBy(str(d), a.delim), f;
    if (a.order === 'Numeric') f = function (x, y) { return parseFloat(x) - parseFloat(y); };
    else if (a.order === 'IP address') f = compareIp;
    else if (a.order === 'Length') f = function (x, y) { return x.length - y.length; };
    else if (a.order === 'Alphabetical (case insensitive)') f = function (x, y) { var p = x.toLowerCase(), q = y.toLowerCase(); return p < q ? -1 : p > q ? 1 : 0; };
    else f = function (x, y) { return x < y ? -1 : x > y ? 1 : 0; };
    items.sort(f);
    if (a.reverse) items.reverse();
    return S(items.join(delim(a.delim)));
  } });
  op({ id: 'unique', name: 'Unique', cat: 'Text', kw: 'dedupe deduplicate distinct uniq', desc: 'Removes repeated items (exact match: 3F87 and 3f87 are different until you lower-case them).', args: [sel('delim', 'Delimiter', DELIM_LIST), chk('count', 'Display count', false), chk('skipEmpty', 'Skip empty items', true)], fn: function (d, a) {
    var items = splitBy(str(d), a.delim), order = [], counts = {};
    items.forEach(function (x) {
      if (a.skipEmpty && x.trim() === '') return;
      if (!counts.hasOwnProperty('$' + x)) { counts['$' + x] = 0; order.push(x); }
      counts['$' + x]++;
    });
    return S(order.map(function (x) { return a.count ? pad(String(counts['$' + x]), 5) + ' ' + x : x; }).join(delim(a.delim)));
  } });
  op({ id: 'count_occurrences', name: 'Count occurrences', cat: 'Text', kw: 'count matches number', desc: 'Counts how many times a string or regex occurs.', args: [txt('search', 'Search', ''), sel('mode', 'Search as', ['Simple string', 'Regex']), chk('ci', 'Case insensitive', false)], fn: function (d, a) {
    if (!a.search) return S('0');
    var src = a.mode === 'Regex' ? a.search : a.search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    var m = str(d).match(mkRe(src, 'g' + (a.ci ? 'i' : '')));
    return S(String(m ? m.length : 0));
  } });
  op({ id: 'filter', name: 'Filter lines', cat: 'Text', kw: 'grep keep lines regex', desc: 'Keeps only the lines (or items) that match a regex, or with Invert, the ones that do not.', args: [sel('delim', 'Delimiter', DELIM_LIST), txt('regex', 'Regex', ''), chk('ci', 'Case insensitive', false), chk('invert', 'Invert (drop matching lines)', false)], fn: function (d, a) {
    var re = mkRe(a.regex || '', a.ci ? 'i' : '');
    return S(splitBy(str(d), a.delim).filter(function (l) { return re.test(l) !== a.invert; }).join(delim(a.delim)));
  } });
  op({ id: 'to_upper', name: 'To Upper case', cat: 'Text', kw: 'uppercase caps', desc: 'Upper-cases all letters.', args: [], fn: function (d) { return S(str(d).toUpperCase()); } });
  op({ id: 'to_lower', name: 'To Lower case', cat: 'Text', kw: 'lowercase normalize', desc: 'Lower-cases all letters (normalize hashes and domains before Unique).', args: [], fn: function (d) { return S(str(d).toLowerCase()); } });
  op({ id: 'json_beautify', name: 'JSON Beautify', cat: 'Text', kw: 'pretty print format json', desc: 'Indents JSON so it is readable. JSON Lines (one object per line) are beautified line by line.', args: [sel('indent', 'Indent', ['2 spaces', '4 spaces', 'Tab'])], fn: function (d, a) {
    var ind = a.indent === 'Tab' ? '\t' : a.indent === '4 spaces' ? '    ' : '  ', s = str(d).trim();
    if (!s) return S('');
    try { return S(JSON.stringify(JSON.parse(s), null, ind)); }
    catch (e) {
      var lines = s.split(/\r?\n/).filter(function (l) { return l.trim(); });
      if (lines.length > 1) {
        try { return S(lines.map(function (l) { return JSON.stringify(JSON.parse(l), null, ind); }).join('\n')); } catch (e2) {}
      }
      throw new Error('Not valid JSON: ' + e.message);
    }
  } });
  op({ id: 'json_minify', name: 'JSON Minify', cat: 'Text', kw: 'compact json', desc: 'Removes the whitespace from JSON.', args: [], fn: function (d) {
    try { return S(JSON.stringify(JSON.parse(str(d)))); } catch (e) { throw new Error('Not valid JSON: ' + e.message); }
  } });
  op({ id: 'magic', name: 'Detect encoding (Magic)', cat: 'Analysis', kw: 'magic auto detect guess identify', desc: 'Tries common decodings up to three steps deep and reports the ones that produce readable output. The Detect button under the output does the same and lets you add a suggestion to the recipe.', args: [num('depth', 'Depth', 3)], fn: function (d, a) {
    var res = magic(d, a.depth);
    if (!res.length) return S('No likely decoding found. The data may be encrypted, compressed with a format this tool does not handle, or already plain text.');
    return S(res.map(function (r, i) { return (i + 1) + '. ' + r.ops.map(function (o) { return OPS_BY[o.op].name + argNote(o); }).join(' > ') + '\n   ' + (r.note ? r.note + '\n   ' : '') + r.preview; }).join('\n\n'));
  } });

  function pad(s, n) { while (s.length < n) s = ' ' + s; return s; }
  function argNote(o) {
    if (!o.args) return '';
    var ks = Object.keys(o.args);
    return ks.length ? ' (' + ks.map(function (k) { return o.args[k]; }).join(', ') + ')' : '';
  }

  function fillArgs(def, args) {
    var out = {};
    (def.args || []).forEach(function (a) {
      var v = args && args.hasOwnProperty(a.k) ? args[a.k] : a.def;
      if (a.type === 'bool') v = v === true || v === 'true';
      else if (a.type === 'num') v = v === '' || v == null ? a.def : Number(v);
      else if (a.type === 'select' && a.options.indexOf(v) < 0) {
        var hit = a.options.filter(function (o) { return o.toLowerCase().indexOf(String(v).toLowerCase()) === 0; })[0];
        v = hit || a.def;
      } else if (v == null) v = '';
      out[a.k] = v;
    });
    return out;
  }

  function run(input, recipe) {
    var d = typeof input === 'string' ? S(input) : B(input), steps = [];
    for (var i = 0; i < recipe.length; i++) {
      var r = recipe[i];
      if (r.off) { steps.push(null); continue; }
      var def = OPS_BY[r.op];
      if (!def) return { dish: d, error: 'Unknown operation "' + r.op + '"', errorAt: i, steps: steps };
      try { d = def.fn(d, fillArgs(def, r.args)); steps.push(d); }
      catch (e) { return { dish: d, error: e.message || String(e), errorAt: i, steps: steps }; }
    }
    return { dish: d, steps: steps };
  }

  function printableScore(s) {
    if (!s.length) return 0;
    var n = Math.min(s.length, 4000), good = 0;
    for (var i = 0; i < n; i++) {
      var c = s.charCodeAt(i);
      if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || (c >= 0xA0 && c < 0xD800 && c !== 0xFFFD)) good++;
    }
    return good / n;
  }
  var WORDS = /\b(?:the|and|you|your|http|https|www|powershell|cmd|exe|dll|iex|invoke|new-object|webclient|downloadstring|function|return|password|user|login|select|from|invoice|wire|urgent|today|mailto|com|example|test|script|start|run|shell|net|system|windows|users|appdata|temp|sign|account|payment)\b/gi;
  function textScore(s) {
    var p = printableScore(s);
    var w = (s.slice(0, 4000).match(WORDS) || []).length;
    var letters = (s.slice(0, 4000).match(/[A-Za-z]/g) || []).length / Math.max(1, Math.min(s.length, 4000));
    return p * 0.7 + Math.min(0.25, w * 0.05) + letters * 0.1;
  }
  function dishScore(d) {
    if (d.t === 'b') {
      var ft = fileType(d.v);
      if (ft && d.v.length > 3) return { score: 0.92, note: 'Detected file type: ' + ft };
      var u = utf8Decode(d.v);
      if (u == null) return { score: textScore(latin1(d.v)) * 0.6 };
      return { score: textScore(u) };
    }
    return { score: textScore(d.v) };
  }
  function preview(d) {
    var s;
    if (d.t === 'b') { var u = utf8Decode(d.v); s = u == null ? latin1(d.v) : u; } else s = d.v;
    s = s.slice(0, 160).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, '.').replace(/\r?\n/g, ' ↵ ');
    return s;
  }
  var B64RUN = /[A-Za-z0-9+\/]{20,}={0,2}/;
  var MAGIC = [
    { o: { op: 'refang' }, t: function (s) { return /\[\.\]|\(\.\)|\bhxxps?\b|\[@\]|\[:\/\/\]/i.test(s); } },
    { o: { op: 'regex_extract', args: { regex: '[A-Za-z0-9+/]{20,}={0,2}', output: 'List matches' } }, t: function (s) { var m = s.match(B64RUN); return m && m[0].length < s.replace(/\s/g, '').length - 4; } },
    { o: { op: 'from_base64' }, t: function (s) { var c = s.replace(/\s+/g, ''); return c.length >= 8 && /^[A-Za-z0-9+\/]+={0,2}$/.test(c) && c.length % 4 !== 1 && !/^[0-9a-fA-F]+$/.test(c) && !/^\d+$/.test(c); } },
    { o: { op: 'from_base64', args: { alphabet: 'URL-safe' } }, t: function (s) { var c = s.replace(/\s+/g, ''); return c.length >= 8 && /^[A-Za-z0-9\-_]+={0,2}$/.test(c) && /[-_]/.test(c); } },
    { o: { op: 'from_hex' }, t: function (s) { var c = s.replace(/0x|\\x/gi, ''); return /^[\s,:;]*(?:[0-9a-fA-F]{2}[\s,:;]*){4,}$/.test(c) && c.replace(/[^0-9a-fA-F]/g, '').length % 2 === 0; } },
    { o: { op: 'url_decode' }, t: function (s) { return /%[0-9a-fA-F]{2}/.test(s); } },
    { o: { op: 'html_entity_decode' }, t: function (s) { return /&(?:#\d{2,7}|#x[0-9a-fA-F]{2,6}|[a-zA-Z]{2,8});/.test(s); } },
    { o: { op: 'from_charcode' }, t: function (s) { return /^[\s,;:]*(?:\d{2,3}[\s,;:]+){3,}\d{2,3}[\s,;:]*$/.test(s) || /chr[wb]?\s*\(\s*\d+\s*\)|fromcharcode\s*\(|\[char\]\s*\d+/i.test(s); } },
    { o: { op: 'from_punycode' }, t: function (s) { return /\bxn--[a-z0-9-]+/i.test(s); } },
    { o: { op: 'decode_text', args: { enc: 'UTF-16LE (1200)' } }, b: function (b) {
      if (b.length < 4 || b.length % 2) return false;
      var z = 0, n = Math.min(b.length, 2000);
      for (var i = 1; i < n; i += 2) if (b[i] === 0) z++;
      return z / (n / 2) > 0.6;
    } },
    { o: { op: 'gunzip' }, b: function (b) { return b.length > 10 && b[0] === 0x1f && b[1] === 0x8b; } },
    { o: { op: 'zlib_inflate' }, b: function (b) { return b.length > 4 && b[0] === 0x78 && ((b[0] << 8) | b[1]) % 31 === 0; } },
    { o: { op: 'raw_inflate' }, b: function (b) { return b.length > 8 && utf8Decode(b) == null && !fileType(b); } },
    { o: { op: 'rot13' }, t: function (s) { return /^[\x20-\x7e\s]+$/.test(s) && /[a-zA-Z]{4,}/.test(s) && s.length < 20000; }, onlyIfBetter: 0.08 }
  ];
  function magic(d0, depth) {
    depth = Math.max(1, Math.min(4, parseInt(depth, 10) || 3));
    var start = dishScore(d0), results = [], queue = [{ d: d0, ops: [], score: start.score }], seen = {}, nodes = 0;
    while (queue.length && nodes < 80) {
      var node = queue.shift();
      if (node.ops.length >= depth) continue;
      var s = node.d.t === 's' ? node.d.v : (utf8Decode(node.d.v) || latin1(node.d.v));
      var b = node.d.t === 'b' ? node.d.v : null;
      for (var i = 0; i < MAGIC.length; i++) {
        var c = MAGIC[i];
        var last = node.ops[node.ops.length - 1];
        if (last && last.op === c.o.op && c.o.op !== 'from_base64') continue;
        var ok = false;
        try { ok = c.b ? !!(b && c.b(b)) : !!c.t(s); } catch (e) { ok = false; }
        if (!ok) continue;
        var def = OPS_BY[c.o.op], out;
        try { out = def.fn(node.d, fillArgs(def, c.o.args)); } catch (e) { continue; }
        nodes++;
        var key = out.t + ':' + (out.t === 's' ? out.v.slice(0, 400) : latin1(out.v.subarray(0, 300)));
        if (seen[key]) continue;
        seen[key] = 1;
        var sc = dishScore(out), ops = node.ops.concat([c.o]);
        if (c.onlyIfBetter && sc.score < node.score + c.onlyIfBetter) continue;
        var item = { ops: ops, score: sc.score - ops.length * 0.01, note: sc.note || '', preview: preview(out), dish: out };
        if (sc.score > start.score + 0.03 || sc.note) results.push(item);
        queue.push({ d: out, ops: ops, score: sc.score });
      }
    }
    results.sort(function (x, y) { return y.score - x.score; });
    var shown = [], keys = {};
    results.forEach(function (r) {
      var k = r.preview.slice(0, 60);
      if (keys[k] || shown.length >= 6) return;
      keys[k] = 1; shown.push(r);
    });
    return shown;
  }

  function recipeText(recipe) {
    return recipe.filter(function (r) { return !r.off; }).map(function (r, i) {
      var def = OPS_BY[r.op];
      if (!def) return (i + 1) + '. ' + r.op;
      var a = fillArgs(def, r.args), bits = [];
      (def.args || []).forEach(function (x) {
        if (x.type === 'bool') { if (a[x.k] !== x.def) bits.push(x.label + ': ' + (a[x.k] ? 'on' : 'off')); }
        else if (a[x.k] !== x.def || x.type === 'text') { if (a[x.k] !== '') bits.push(x.label + ': ' + a[x.k]); }
      });
      return (i + 1) + '. ' + def.name + (bits.length ? ' (' + bits.join('; ') + ')' : '');
    }).join('\n');
  }

  LIB.decoder = {
    ops: OPS, byId: OPS_BY, run: run, magic: magic, fillArgs: fillArgs, recipeText: recipeText,
    str: str, bytes: bytes, utf8Encode: utf8Encode, utf8Decode: utf8Decode, latin1: latin1,
    b64decode: b64decode, b64encode: b64encode, inflateRaw: inflateRaw, gunzip: gunzip, crc32: crc32,
    md5: md5, sha1: sha1, sha256: sha256, punyDecode: punyDecode, punyEncode: punyEncode, fileType: fileType, refang: refang
  };

  var T = root.SOC_TOOLS;
  if (!T || !root.document) return;
  var esc = T.esc;
  var TOOL = 'decoder';
  var CC = 'vendor/cyberchef/CyberChef_v11.5.0.html';

  function b64utf8(s) {
    var bytes = utf8Encode(String(s)), bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return root.btoa(bin).replace(/=+$/, '');
  }
  function ccSrc(input, recipe) {
    var parts = [];
    if (recipe) parts.push('recipe=' + recipe);
    if (input) parts.push('input=' + encodeURIComponent(b64utf8(input)));
    return CC + (parts.length ? '#' + parts.join('&') : '');
  }
  function fitFrame(frame) {
    function size() {
      if (!document.body.contains(frame)) { root.removeEventListener('resize', size); return; }
      frame.style.height = Math.max(root.innerWidth < 760 ? 520 : 600, root.innerHeight - 84) + 'px';
    }
    size();
    root.addEventListener('resize', size);
    frame.addEventListener('load', function () {
      try {
        var d = frame.contentDocument, s = d.createElement('style');
        s.textContent = '#banner a[data-target="#download-modal"]{display:none!important}';
        d.head.appendChild(s);
      } catch (e) {}
      themeFrame(frame);
    });
  }
  // Follow the site's dark mode with CyberChef's own Dark theme (Classic in light mode).
  function siteTheme() { return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'classic'; }
  function themeFrame(frame) {
    var tries = 0;
    (function apply() {
      if (!document.body.contains(frame)) return;
      var w; try { w = frame.contentWindow; } catch (e) { return; }
      var opt = w && w.app && w.app.manager && w.app.manager.options;
      if (!opt || !opt.changeTheme) { if (++tries < 60) setTimeout(apply, 250); return; }
      // light mode: whatever theme the student picked in CyberChef's own Options (default Classic)
      try { opt.changeTheme(siteTheme() === 'dark' ? 'dark' : ((w.app.options && w.app.options.theme) || 'classic')); } catch (e) {}
    })();
  }
  var themeWatch = null;
  function watchTheme(getFrame) {
    if (themeWatch) themeWatch.disconnect();
    if (!window.MutationObserver) return;
    themeWatch = new MutationObserver(function () {
      var f = getFrame();
      if (!f || !document.body.contains(f)) { themeWatch.disconnect(); themeWatch = null; return; }
      themeFrame(f);
    });
    themeWatch.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  }
  function evPreview(s) {
    s = String(s || '');
    return s.length > 180 ? s.slice(0, 180) + ' ... (' + s.length.toLocaleString('en-US') + ' characters)' : s;
  }

  function render(host, params) {
    var sid = params.scenario || '';
    if (!sid || sid === 'scratch') return page(host, params, sid, null);
    host.innerHTML = '<div class="notice">Loading the evidence...</div>';
    T.loadData(TOOL, sid).then(function (data) { page(host, params, sid, data); }, function () {
      host.innerHTML = '<div class="notice">Scenario "' + esc(sid) + '" could not be loaded. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">Open an empty CyberChef</a></div>';
    });
  }

  function page(host, params, sid, data) {
    var items = data ? (data.samples || (data.input != null ? [{ label: 'Input', text: data.input }] : [])) : [];
    var first = items[0] ? ccSrc(items[0].text, items[0].recipe || '') : CC;
    var html = '<section class="emb emb-dec"><div class="emb-head"><div><div class="eyebrow">Analyst toolkit</div><h1 class="emb-title">CyberChef</h1>' +
      '<div class="emb-sub muted small">' + esc(data ? data.title : 'Empty workspace: paste your input into the Input pane') + '</div></div>' +
      '<div class="emb-actions"><button type="button" class="btn btn-ghost btn-sm" data-act="empty">Empty CyberChef</button><a class="btn btn-ghost btn-sm emb-newtab" target="_blank" rel="noopener" href="' + esc(first) + '">Open in a new tab</a></div></div>';
    if (!sid) html += '<div class="emb-chips muted small">Practice evidence: <span class="emb-cat">loading...</span></div>';
    html += '<p class="emb-phone small">CyberChef is built for a laptop or desktop screen. On a phone it still works, but a laptop is much easier.</p>';
    html += '<div class="emb-dec-grid' + (data ? '' : ' emb-dec-nodata') + '">';
    if (data) {
      html += '<aside class="emb-dec-side">' + (data.brief ? '<details class="emb-brief" open><summary>Task brief</summary>' + data.brief + '</details>' : '') +
        '<div class="emb-ev-head">Evidence <span class="muted small">(Load restarts CyberChef with that item as the input' + (items.some(function (x) { return x.recipe; }) ? ' and a starting recipe' : '') + '. To keep the recipe you built, use Copy and paste into the Input pane instead.)</span></div>';
      items.forEach(function (it, i) {
        html += '<div class="emb-ev' + (i === 0 ? ' emb-ev-on' : '') + '"><div class="emb-ev-label">' + esc(it.label) + '</div>' + (it.note ? '<div class="emb-ev-note small">' + esc(it.note) + '</div>' : '') +
          '<pre class="emb-ev-text">' + esc(evPreview(it.text)) + '</pre><div class="emb-ev-btns"><button type="button" class="btn btn-primary btn-sm" data-load="' + i + '">Load into CyberChef</button><button type="button" class="btn btn-ghost btn-sm" data-copy="' + i + '">Copy</button></div></div>';
      });
      html += '</aside>';
    }
    html += '<div class="emb-frame-wrap"><iframe class="emb-frame" title="CyberChef" src="' + esc(first) + '"></iframe></div></div>' +
      '<p class="emb-attrib muted small">CyberChef by GCHQ, Apache License 2.0.</p></section>';
    host.innerHTML = html;

    var frame = host.querySelector('.emb-frame');
    fitFrame(frame);
    watchTheme(function () { return frame; });
    function load(input, recipe) {
      var n = frame.cloneNode(false);
      n.src = ccSrc(input, recipe);
      frame.parentNode.replaceChild(n, frame);
      frame = n;
      fitFrame(frame);
      var nt = host.querySelector('.emb-newtab');
      if (nt) nt.href = ccSrc(input, recipe);
    }
    host.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b || !host.contains(b)) return;
      if (b.getAttribute('data-act') === 'empty') { load('', ''); T.log(TOOL, 'empty workspace', sid || 'scratch'); return; }
      var li = b.getAttribute('data-load'), ci = b.getAttribute('data-copy');
      if (li != null) {
        var it = items[+li];
        load(it.text, it.recipe || '');
        host.querySelectorAll('.emb-ev').forEach(function (el, k) { el.classList.toggle('emb-ev-on', k === +li); });
        T.log(TOOL, 'evidence loaded', sid + ': ' + it.label);
      } else if (ci != null) {
        var txt = items[+ci].text, done = function () { var o = b.textContent; b.textContent = 'Copied'; setTimeout(function () { b.textContent = o; }, 1500); };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, function () { fallbackCopy(txt); done(); });
        else { fallbackCopy(txt); done(); }
      }
    });
    if (!sid) T.loadCatalog(TOOL).then(function (cat) {
      var box = host.querySelector('.emb-cat');
      if (!box) return;
      box.outerHTML = cat.length ? cat.map(function (c) { return '<a class="emb-chip" href="' + esc(T.href(TOOL, { scenario: c.id, back: params.back })) + '">' + esc(c.title) + '</a>'; }).join('') : 'none installed';
    });
    T.log(TOOL, 'cyberchef opened', sid || 'scratch');
  }

  function fallbackCopy(txt) {
    var ta = document.createElement('textarea');
    ta.value = txt; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.left = '-9999px';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  }

  T.register({ id: TOOL, name: 'CyberChef', category: 'Analyst toolkit', description: 'The real CyberChef, inside the site: Base64, hex, URL, charcodes, XOR, gzip, PowerShell -enc, defang and fang, IOC extraction and hashing, with each lab\'s evidence ready to load.', render: render });
})();
