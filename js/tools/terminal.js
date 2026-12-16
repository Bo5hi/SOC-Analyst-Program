(function (root) {
  'use strict';
  var hasOwn = Object.prototype.hasOwnProperty;
  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  var WDAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  var ESC = '\x1b[';

  function has(o, k) { return o != null && hasOwn.call(o, k); }
  function str(v) { return v == null ? '' : String(v); }
  function rep(c, n) { var s = ''; while (n-- > 0) s += c; return s; }
  function padL(s, n, c) { s = str(s); return s.length >= n ? s : rep(c || ' ', n - s.length) + s; }
  function padR(s, n, c) { s = str(s); return s.length >= n ? s : s + rep(c || ' ', n - s.length); }
  function two(n) { return n < 10 ? '0' + n : '' + n; }
  function lines(text) {
    if (text == null || text === '') return [];
    var a = String(text).split('\n');
    if (a[a.length - 1] === '') a.pop();
    return a;
  }
  function joinLines(a) { return a.length ? a.join('\n') + '\n' : ''; }
  function stripAnsi(s) { return String(s).replace(/\x1b\[[0-9;]*m/g, ''); }
  function color(on, code, s) { return on ? ESC + code + 'm' + s + ESC + '0m' : s; }
  function reEsc(s) { return String(s).replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }
  function isNumStr(s) { return /^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$/.test(String(s)); }
  function toNum(s) {
    if (typeof s === 'number') return s;
    var m = /^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?/.exec(String(s));
    return m ? parseFloat(m[0]) : 0;
  }

  function utf8(s) { return unescape(encodeURIComponent(s)); }
  function fromUtf8(b) { try { return decodeURIComponent(escape(b)); } catch (e) { return b; } }

  function sha256(s) {
    var b = utf8(s), K = [], H = [], i, j;
    function isPrime(n) { for (var f = 2; f * f <= n; f++) if (n % f === 0) return false; return true; }
    function frac(x) { return ((x - Math.floor(x)) * 4294967296) | 0; }
    for (i = 2, j = 0; j < 64; i++) if (isPrime(i)) { if (j < 8) H[j] = frac(Math.pow(i, 1 / 2)); K[j++] = frac(Math.pow(i, 1 / 3)); }
    var l = b.length, words = [];
    for (i = 0; i < l; i++) words[i >> 2] |= b.charCodeAt(i) << ((3 - i % 4) * 8);
    words[l >> 2] |= 0x80 << ((3 - l % 4) * 8);
    var nw = ((l + 8) >> 6) * 16 + 16;
    for (i = words.length; i < nw; i++) words[i] = words[i] | 0;
    words[nw - 1] = l * 8; words[nw - 2] = Math.floor(l / 536870912);
    var w = [], a, bb, c, d, e, f, g, h, t1, t2;
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (i = 0; i < nw; i += 16) {
      a = H[0]; bb = H[1]; c = H[2]; d = H[3]; e = H[4]; f = H[5]; g = H[6]; h = H[7];
      for (j = 0; j < 64; j++) {
        if (j < 16) w[j] = words[i + j] | 0;
        else w[j] = (w[j - 16] + (rr(w[j - 15], 7) ^ rr(w[j - 15], 18) ^ (w[j - 15] >>> 3)) + w[j - 7] + (rr(w[j - 2], 17) ^ rr(w[j - 2], 19) ^ (w[j - 2] >>> 10))) | 0;
        t1 = (h + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K[j] + w[j]) | 0;
        t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    var out = '';
    for (i = 0; i < 8; i++) out += padL((H[i] >>> 0).toString(16), 8, '0');
    return out;
  }

  function sha1(s) {
    var b = utf8(s), l = b.length, words = [], i, j;
    for (i = 0; i < l; i++) words[i >> 2] |= b.charCodeAt(i) << ((3 - i % 4) * 8);
    words[l >> 2] |= 0x80 << ((3 - l % 4) * 8);
    var nw = ((l + 8) >> 6) * 16 + 16;
    for (i = words.length; i < nw; i++) words[i] = words[i] | 0;
    words[nw - 1] = l * 8; words[nw - 2] = Math.floor(l / 536870912);
    var H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], w = [];
    function rl(x, n) { return (x << n) | (x >>> (32 - n)); }
    for (i = 0; i < nw; i += 16) {
      var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], t;
      for (j = 0; j < 80; j++) {
        w[j] = j < 16 ? words[i + j] | 0 : rl(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
        var f, k;
        if (j < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; }
        else if (j < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
        else if (j < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
        t = (rl(a, 5) + f + e + k + w[j]) | 0;
        e = d; d = c; c = rl(bb, 30); bb = a; a = t;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0;
    }
    var out = '';
    for (i = 0; i < 5; i++) out += padL((H[i] >>> 0).toString(16), 8, '0');
    return out;
  }

  function sha512(s, is384) {
    if (typeof BigInt !== 'function') return null;
    var M = (BigInt(1) << BigInt(64)) - BigInt(1), K = [], H, i, j;
    var KH = '428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f e9b5dba58189dbbc 3956c25bf348b538 59f111f1b605d019 923f82a4af194f9b ab1c5ed5da6d8118 d807aa98a3030242 12835b0145706fbe 243185be4ee4b28c 550c7dc3d5ffb4e2 72be5d74f27b896f 80deb1fe3b1696b1 9bdc06a725c71235 c19bf174cf692694 e49b69c19ef14ad2 efbe4786384f25e3 0fc19dc68b8cd5b5 240ca1cc77ac9c65 2de92c6f592b0275 4a7484aa6ea6e483 5cb0a9dcbd41fbd4 76f988da831153b5 983e5152ee66dfab a831c66d2db43210 b00327c898fb213f bf597fc7beef0ee4 c6e00bf33da88fc2 d5a79147930aa725 06ca6351e003826f 142929670a0e6e70 27b70a8546d22ffc 2e1b21385c26c926 4d2c6dfc5ac42aed 53380d139d95b3df 650a73548baf63de 766a0abb3c77b2a8 81c2c92e47edaee6 92722c851482353b a2bfe8a14cf10364 a81a664bbc423001 c24b8b70d0f89791 c76c51a30654be30 d192e819d6ef5218 d69906245565a910 f40e35855771202a 106aa07032bbd1b8 19a4c116b8d2d0c8 1e376c085141ab53 2748774cdf8eeb99 34b0bcb5e19b48a8 391c0cb3c5c95a63 4ed8aa4ae3418acb 5b9cca4f7763e373 682e6ff3d6b2b8a3 748f82ee5defb2fc 78a5636f43172f60 84c87814a1f0ab72 8cc702081a6439ec 90befffa23631e28 a4506cebde82bde9 bef9a3f7b2c67915 c67178f2e372532b ca273eceea26619c d186b8c721c0c207 eada7dd6cde0eb1e f57d4f7fee6ed178 06f067aa72176fba 0a637dc5a2c898a6 113f9804bef90dae 1b710b35131c471b 28db77f523047d84 32caab7b40c72493 3c9ebe0a15c9bebc 431d67c49c100d4c 4cc5d4becb3e42b6 597f299cfc657e2a 5fcb6fab3ad6faec 6c44198c4a475817'.split(' ');
    for (i = 0; i < 80; i++) K.push(BigInt('0x' + KH[i]));
    H = (is384 ? 'cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939 67332667ffc00b31 8eb44a8768581511 db0c2e0d64f98fa7 47b5481dbefa4fa4' : '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179').split(' ').map(function (h) { return BigInt('0x' + h); });
    var b = utf8(s), bytes = [];
    for (i = 0; i < b.length; i++) bytes.push(b.charCodeAt(i) & 255);
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 128 !== 112) bytes.push(0);
    for (i = 0; i < 8; i++) bytes.push(0);
    for (i = 7; i >= 0; i--) bytes.push(Math.floor(bitLen / Math.pow(2, 8 * i)) & 255);
    function rr(x, n) { n = BigInt(n); return ((x >> n) | (x << (BigInt(64) - n))) & M; }
    var W = new Array(80);
    for (var off = 0; off < bytes.length; off += 128) {
      for (i = 0; i < 16; i++) { var w = BigInt(0); for (j = 0; j < 8; j++) w = (w << BigInt(8)) | BigInt(bytes[off + i * 8 + j]); W[i] = w; }
      for (i = 16; i < 80; i++) {
        var s0 = rr(W[i - 15], 1) ^ rr(W[i - 15], 8) ^ (W[i - 15] >> BigInt(7));
        var s1 = rr(W[i - 2], 19) ^ rr(W[i - 2], 61) ^ (W[i - 2] >> BigInt(6));
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & M;
      }
      var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 80; i++) {
        var S1 = rr(e, 14) ^ rr(e, 18) ^ rr(e, 41), ch = (e & f) ^ (~e & M & g);
        var t1 = (h + S1 + ch + K[i] + W[i]) & M;
        var S0 = rr(a, 28) ^ rr(a, 34) ^ rr(a, 39), mj = (a & bb) ^ (a & c) ^ (bb & c);
        var t2 = (S0 + mj) & M;
        h = g; g = f; f = e; e = (d + t1) & M; d = c; c = bb; bb = a; a = (t1 + t2) & M;
      }
      H = [H[0] + a, H[1] + bb, H[2] + c, H[3] + d, H[4] + e, H[5] + f, H[6] + g, H[7] + h].map(function (x) { return x & M; });
    }
    return H.slice(0, is384 ? 6 : 8).map(function (x) { return padL(x.toString(16), 16, '0'); }).join('');
  }
  function md5(s) {
    var b = utf8(s), l = b.length, words = [], i;
    for (i = 0; i < l; i++) words[i >> 2] |= b.charCodeAt(i) << ((i % 4) * 8);
    words[l >> 2] |= 0x80 << ((l % 4) * 8);
    var nw = ((l + 8) >> 6) * 16 + 16;
    for (i = words.length; i < nw; i++) words[i] = words[i] | 0;
    words[nw - 2] = l * 8; words[nw - 1] = Math.floor(l / 536870912);
    var S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    var K = [];
    for (i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    var a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;
    for (var x = 0; x < nw; x += 16) {
      var A = a0, B = b0, C = c0, D = d0, F, g;
      for (i = 0; i < 64; i++) {
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        var tmp = D; D = C; C = B;
        var sum = (A + F + K[i] + (words[x + g] | 0)) | 0;
        B = (B + ((sum << S[i]) | (sum >>> (32 - S[i])))) | 0;
        A = tmp;
      }
      a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
    }
    var out = '';
    [a0, b0, c0, d0].forEach(function (v) { for (var k = 0; k < 4; k++) out += padL(((v >>> (k * 8)) & 255).toString(16), 2, '0'); });
    return out;
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64enc(bin) {
    var out = '', i;
    for (i = 0; i < bin.length; i += 3) {
      var n = (bin.charCodeAt(i) << 16) | ((bin.charCodeAt(i + 1) || 0) << 8) | (bin.charCodeAt(i + 2) || 0);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (i + 1 < bin.length ? B64[(n >> 6) & 63] : '=') + (i + 2 < bin.length ? B64[n & 63] : '=');
    }
    return out;
  }
  function b64dec(s) {
    s = String(s).replace(/[\s=]/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (/[^A-Za-z0-9+\/]/.test(s)) return null;
    var out = '', buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) {
      buf = (buf << 6) | B64.indexOf(s[i]); bits += 6;
      if (bits >= 8) { bits -= 8; out += String.fromCharCode((buf >> bits) & 255); }
    }
    return out;
  }
  function fakeHex(seed, len) {
    var h = '', i = 0;
    while (h.length < len) h += sha256(seed + '#' + (i++));
    return h.slice(0, len);
  }

  function parseTime(v) {
    if (v == null || v === '') return null;
    if (typeof v === 'number') return v;
    var m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d)(?:\.(\d+))?)?)?\s*(Z|UTC)?$/.exec(String(v).trim());
    if (!m) { var t = Date.parse(v); return isNaN(t) ? null : t; }
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0), m[7] ? Math.round(+('0.' + m[7]) * 1000) : 0);
  }
  function tparts(ms, off) {
    var d = new Date(ms + (off || 0) * 60000);
    return { Y: d.getUTCFullYear(), M: d.getUTCMonth(), D: d.getUTCDate(), h: d.getUTCHours(), m: d.getUTCMinutes(), s: d.getUTCSeconds(), ms: d.getUTCMilliseconds(), wd: d.getUTCDay() };
  }
  function isoTime(ms, off) {
    var p = tparts(ms, off);
    return p.Y + '-' + two(p.M + 1) + '-' + two(p.D) + ' ' + two(p.h) + ':' + two(p.m) + ':' + two(p.s);
  }
  function offStr(off, colon) {
    var sgn = off < 0 ? '-' : '+', a = Math.abs(off || 0);
    return sgn + two(Math.floor(a / 60)) + (colon ? ':' : '') + two(a % 60);
  }
  function strftime(fmt, ms, off, tzName) {
    var p = tparts(ms, off);
    return fmt.replace(/%([a-zA-Z%])/g, function (x, c) {
      switch (c) {
        case 'Y': return p.Y; case 'm': return two(p.M + 1); case 'd': return two(p.D); case 'e': return padL(p.D, 2);
        case 'H': return two(p.h); case 'M': return two(p.m); case 'S': return two(p.s);
        case 'I': return two(p.h % 12 || 12); case 'p': return p.h < 12 ? 'AM' : 'PM';
        case 's': return Math.floor(ms / 1000); case 'F': return p.Y + '-' + two(p.M + 1) + '-' + two(p.D);
        case 'T': return two(p.h) + ':' + two(p.m) + ':' + two(p.s); case 'Z': return tzName || 'UTC';
        case 'z': return offStr(off); case 'a': return WDAY[p.wd]; case 'b': case 'h': return MON[p.M];
        case 'y': return two(p.Y % 100); case 'j': return padL(Math.floor((Date.UTC(p.Y, p.M, p.D) - Date.UTC(p.Y, 0, 1)) / 864e5) + 1, 3, '0');
        case 'n': return '\n'; case 't': return '\t'; case '%': return '%';
        default: return x;
      }
    });
  }

  function fmtNum(n) {
    if (typeof n !== 'number') return str(n);
    if (isFinite(n) && Math.floor(n) === n && Math.abs(n) < 1e16) return String(n);
    var s = n.toPrecision(6);
    if (s.indexOf('e') < 0 && s.indexOf('.') >= 0) s = s.replace(/0+$/, '').replace(/\.$/, '');
    return s.replace(/e\+?(-?)(\d)$/, 'e$1' + '0$2').replace(/e(\+?)(\d\d)$/, 'e+$2');
  }

  function sprintf(fmt, args) {
    var ai = 0;
    function next() { return ai < args.length ? args[ai++] : ''; }
    return String(fmt).replace(/%([-+ 0#]*)(\*|\d+)?(?:\.(\*|\d+))?([diouxXeEfgGcs%])/g, function (all, flags, width, prec, conv) {
      if (conv === '%') return '%';
      if (width === '*') width = toNum(next());
      if (prec === '*') prec = toNum(next());
      width = width ? +width : 0;
      var left = flags.indexOf('-') >= 0, zero = flags.indexOf('0') >= 0 && !left, plus = flags.indexOf('+') >= 0, space = flags.indexOf(' ') >= 0;
      var v = next(), s;
      switch (conv) {
        case 'd': case 'i': {
          var n = Math.trunc ? Math.trunc(toNum(v)) : (toNum(v) < 0 ? Math.ceil(toNum(v)) : Math.floor(toNum(v)));
          s = String(Math.abs(n));
          if (prec != null && prec !== '') s = padL(s, +prec, '0');
          s = (n < 0 ? '-' : plus ? '+' : space ? ' ' : '') + s;
          break;
        }
        case 'o': s = (toNum(v) >>> 0).toString(8); break;
        case 'u': s = String(Math.floor(Math.abs(toNum(v)))); break;
        case 'x': s = (Math.floor(toNum(v)) >>> 0).toString(16); break;
        case 'X': s = (Math.floor(toNum(v)) >>> 0).toString(16).toUpperCase(); break;
        case 'e': case 'E': s = toNum(v).toExponential(prec != null && prec !== '' ? +prec : 6).replace(/e([+-])(\d)$/, 'e$10$2'); if (conv === 'E') s = s.toUpperCase(); if (plus && toNum(v) >= 0) s = '+' + s; break;
        case 'f': s = toNum(v).toFixed(prec != null && prec !== '' ? +prec : 6); if (plus && toNum(v) >= 0) s = '+' + s; break;
        case 'g': case 'G': {
          var p = prec != null && prec !== '' ? +prec || 1 : 6, nv = toNum(v);
          s = nv.toPrecision(p);
          if (s.indexOf('e') < 0 && s.indexOf('.') >= 0) s = s.replace(/0+$/, '').replace(/\.$/, '');
          s = s.replace(/e([+-])(\d)$/, 'e$10$2');
          if (conv === 'G') s = s.toUpperCase();
          break;
        }
        case 'c': s = typeof v === 'number' ? String.fromCharCode(v) : str(v).charAt(0); break;
        default: s = str(typeof v === 'number' ? fmtNum(v) : v); if (prec != null && prec !== '') s = s.slice(0, +prec);
      }
      if (s.length < width) {
        if (left) s = padR(s, width);
        else if (zero && /[diouxXeEfgG]/.test(conv)) { var sg = /^[-+ ]/.test(s) ? s[0] : ''; s = sg + padL(s.slice(sg.length), width - sg.length, '0'); }
        else s = padL(s, width);
      }
      return s;
    });
  }
  function unescapeC(s) {
    return String(s).replace(/\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[abefnrtv\\'"])/g, function (m, c) {
      if (c[0] === 'x') return String.fromCharCode(parseInt(c.slice(1), 16));
      if (c[0] === '0') return String.fromCharCode(parseInt(c, 8) || 0);
      return { a: '\x07', b: '\b', e: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"' }[c];
    });
  }

  function globToRe(g, ci, dotAll) {
    var re = '', i = 0;
    while (i < g.length) {
      var c = g[i];
      if (c === '\\' && i + 1 < g.length) { re += reEsc(g[i + 1]); i += 2; continue; }
      if (c === '*') re += dotAll ? '.*' : '[^/]*';
      else if (c === '?') re += dotAll ? '.' : '[^/]';
      else if (c === '[') {
        var j = g.indexOf(']', i + 2);
        if (j < 0) re += '\\[';
        else {
          var body = g.slice(i + 1, j);
          if (body[0] === '!') body = '^' + body.slice(1);
          re += '[' + body.replace(/\\/g, '\\\\') + ']';
          i = j;
        }
      } else re += reEsc(c);
      i++;
    }
    return new RegExp('^' + re + '$', ci ? 'i' : '');
  }
  function hasGlob(s) { return /[*?[]/.test(s); }

  function parseMode(m, dflt) {
    if (m == null) return dflt;
    if (typeof m === 'number') return m;
    return parseInt(String(m), 8);
  }
  function modeStr(n) {
    var t = n.type === 'd' ? 'd' : n.type === 'l' ? 'l' : '-';
    var m = n.type === 'l' ? 511 : n.mode;
    var s = t;
    var bits = 'rwxrwxrwx';
    for (var i = 0; i < 9; i++) s += (m & (256 >> i)) ? bits[i] : '-';
    s = s.split('');
    if (m & 2048) s[3] = s[3] === 'x' ? 's' : 'S';
    if (m & 1024) s[6] = s[6] === 'x' ? 's' : 'S';
    if (m & 512) s[9] = s[9] === 'x' ? 't' : 'T';
    return s.join('');
  }
  function human(n) {
    if (n < 1024) return String(n);
    var u = ['K', 'M', 'G', 'T', 'P'], i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return (n < 10 ? (Math.ceil(n * 10) / 10).toFixed(1) : String(Math.ceil(n))) + u[i];
  }

  function VFS(opt) {
    this.win = !!opt.windows;
    this.ci = this.win;
    this.inode = 100000;
    this.root = this.mk('', 'd', { mode: 493, owner: 'root', group: 'root', mtime: opt.mtime });
    this.defaults = opt.defaults || {};
    this.writable = [];
    this.blobs = opt.blobs || {};
  }
  VFS.prototype.key = function (name) { return this.ci ? name.toLowerCase() : name; };
  VFS.prototype.mk = function (name, type, o) {
    o = o || {};
    var n = { name: name, type: type, mode: o.mode != null ? o.mode : (type === 'd' ? 493 : 420), owner: o.owner || 'root', group: o.group || o.owner || 'root', mtime: o.mtime || 0, inode: o.inode || ++this.inode };
    if (type === 'd') n.children = {};
    return n;
  };
  VFS.prototype.split = function (p, cwd, home) {
    p = String(p);
    var segs;
    if (this.win) {
      p = p.replace(/\//g, '\\');
      if (/^~(\\|$)/.test(p)) { segs = home.slice(); p = p.slice(1); }
      else if (/^[A-Za-z]:/.test(p)) { segs = [p.slice(0, 2).toUpperCase()]; p = p.slice(2); }
      else if (p[0] === '\\') segs = [cwd[0] || 'C:'];
      else segs = cwd.slice();
      p.split('\\').forEach(function (s) {
        if (!s || s === '.') return;
        if (s === '..') { if (segs.length > 1) segs.pop(); return; }
        segs.push(s);
      });
      return segs;
    }
    if (p === '~' || p.indexOf('~/') === 0) { segs = home.slice(); p = p.slice(1); }
    else if (p[0] === '/') segs = [];
    else segs = cwd.slice();
    p.split('/').forEach(function (s) {
      if (!s || s === '.') return;
      if (s === '..') { segs.pop(); return; }
      segs.push(s);
    });
    return segs;
  };
  VFS.prototype.str = function (segs) {
    if (this.win) return (segs[0] || 'C:') + '\\' + segs.slice(1).join('\\');
    return '/' + segs.join('/');
  };
  VFS.prototype.child = function (dir, name) {
    if (!dir || dir.type !== 'd') return null;
    return dir.children[this.key(name)] || null;
  };
  VFS.prototype.walk = function (segs, follow, user, depth) {
    depth = depth || 0;
    var node = this.root, real = [];
    for (var i = 0; i < segs.length; i++) {
      if (node.type === 'l') {
        if (depth > 8) return { err: 'ELOOP' };
        var r = this.walk(this.split(node.target, real.slice(0, -1), []), true, user, depth + 1);
        if (r.err) return r;
        node = r.node; real = r.segs;
      }
      if (node.type !== 'd') return { err: 'ENOTDIR' };
      if (user && !this.can(node, user, 1)) return { err: 'EACCES' };
      var c = this.child(node, segs[i]);
      if (!c) return { err: 'ENOENT', parent: i === segs.length - 1 ? node : null };
      node = c; real.push(c.name);
    }
    if (follow && node.type === 'l') {
      if (depth > 8) return { err: 'ELOOP' };
      var r2 = this.walk(this.split(node.target, real.slice(0, -1), []), true, user, depth + 1);
      if (r2.err) return r2;
      return r2;
    }
    return { node: node, segs: real };
  };
  VFS.prototype.can = function (node, user, bit) {
    if (this.win || !user || user.uid === 0) return true;
    var m = node.mode;
    if (node.owner === user.name) return !!((m >> 6) & bit);
    if (user.groups && user.groups.indexOf(node.group) >= 0) return !!((m >> 3) & bit);
    return !!(m & bit);
  };
  VFS.prototype.ensureDir = function (segs, o) {
    var node = this.root;
    for (var i = 0; i < segs.length; i++) {
      var c = this.child(node, segs[i]);
      if (!c) {
        c = this.mk(segs[i], 'd', o || this.dirDefaults());
        node.children[this.key(segs[i])] = c;
      }
      node = c;
    }
    return node;
  };
  VFS.prototype.dirDefaults = function () {
    var d = this.defaults;
    return { mode: parseMode(d.dirMode, 493), owner: d.owner || (this.win ? 'BUILTIN\\Administrators' : 'root'), group: d.group || d.owner || 'root', mtime: parseTime(d.mtime) || 0 };
  };
  VFS.prototype.content = function (n) {
    if (n.type !== 'f') return '';
    if (n.content == null && n.blob) {
      var b = this.blobs[n.blob];
      n.content = b == null ? '' : typeof b === 'string' ? b : (b.text || '');
    }
    return n.content == null ? '' : n.content;
  };
  VFS.prototype.isBinary = function (n) { return n.type === 'f' && n.binary; };
  VFS.prototype.size = function (n) {
    if (n.size != null) return n.size;
    if (n.type === 'd') return this.win ? 0 : 4096;
    if (n.type === 'l') return n.target.length;
    n.size = utf8(this.content(n)).length;
    return n.size;
  };
  VFS.prototype.list = function (dir) {
    var self = this;
    return Object.keys(dir.children).map(function (k) { return dir.children[k]; }).sort(function (a, b) { return self.cmpName(a.name, b.name); });
  };
  VFS.prototype.cmpName = function (a, b) {
    var x = a.replace(/^[._]+/, '').toLowerCase(), y = b.replace(/^[._]+/, '').toLowerCase();
    if (x < y) return -1; if (x > y) return 1;
    return a < b ? -1 : a > b ? 1 : 0;
  };
  VFS.prototype.isWritable = function (segs) {
    var p = this.str(segs), self = this;
    if (self.ci) p = p.toLowerCase();
    return this.writable.some(function (w) {
      if (self.ci) w = w.toLowerCase();
      return p === w || p.indexOf(w + (self.win ? '\\' : '/')) === 0;
    });
  };
  VFS.prototype.add = function (path, spec) {
    var segs = this.split(path, [], []);
    var isDir = /[\/\\]$/.test(path) || (spec && typeof spec === 'object' && (spec.dir || spec.type === 'dir'));
    if (typeof spec === 'string') spec = { content: spec };
    spec = spec || {};
    var d = this.defaults, n;
    var props = {
      mode: parseMode(spec.mode, isDir ? parseMode(d.dirMode, 493) : parseMode(d.fileMode, 420)),
      owner: spec.owner || d.owner || (this.win ? 'BUILTIN\\Administrators' : 'root'),
      group: spec.group || spec.owner || d.group || d.owner || 'root',
      mtime: parseTime(spec.mtime) || parseTime(d.mtime) || 0,
      inode: spec.inode
    };
    var parent = this.ensureDir(segs.slice(0, -1));
    var name = segs[segs.length - 1];
    if (!name) { n = this.root; }
    else {
      var existing = this.child(parent, name);
      if (existing && existing.type === 'd' && isDir) n = existing;
      else {
        n = this.mk(name, isDir ? 'd' : spec.link ? 'l' : 'f', props);
        parent.children[this.key(name)] = n;
      }
    }
    n.mode = props.mode; n.owner = props.owner; n.group = props.group; n.mtime = props.mtime;
    if (spec.inode) n.inode = spec.inode;
    if (spec.link) n.target = spec.link;
    if (!isDir && !spec.link) {
      if (spec.lines) n.content = joinLines(spec.lines);
      else if (spec.content != null) n.content = String(spec.content);
      if (spec.blob) n.blob = spec.blob;
      if (spec.gen) n.gen = spec.gen;
      if (spec.binary || spec.type === 'binary' || (spec.content == null && spec.lines == null && !spec.blob && !spec.gen && spec.size != null)) n.binary = true;
    }
    ['size', 'fileType', 'sha256', 'md5', 'sha1', 'strings', 'hex', 'attrs', 'hidden', 'readonly', 'version', 'company', 'description'].forEach(function (k) { if (spec[k] != null) n[k] = spec[k]; });
    ['atime', 'ctime', 'birth'].forEach(function (k) { if (spec[k] != null) n[k] = parseTime(spec[k]); });
    return n;
  };
  VFS.prototype.writeFile = function (segs, text, append, owner, now) {
    var parentR = this.walk(segs.slice(0, -1), true);
    if (parentR.err || parentR.node.type !== 'd') return 'ENOENT';
    var name = segs[segs.length - 1];
    var n = this.child(parentR.node, name);
    if (n && n.type === 'd') return 'EISDIR';
    if (!n) {
      n = this.mk(name, 'f', { mode: 420, owner: owner, group: owner, mtime: now });
      parentR.node.children[this.key(name)] = n;
      n.content = '';
    }
    var cur = this.content(n);
    n.content = append ? cur + text : text;
    n.size = null; n.binary = false; n.sha256 = n.md5 = n.sha1 = null;
    n.mtime = now;
    return null;
  };

  function R(out, err, code) { return { out: out || '', err: err || '', code: code == null ? (err ? 1 : 0) : code }; }

  var REAL_OPTS = {
    ls: 'aAbBcCdDfFgGhHiIklLmnNopqQrRsStTuUvwxXZ1', cat: 'AbeEnstTuv', grep: 'AaBbCcDdEeFfGHhIiLlmnoPqRrsTUVvwxyZz', egrep: 'AaBbCcDdEeFfGHhIiLlmnoPqRrsTUVvwxyZz', fgrep: 'AaBbCcDdEeFfGHhIiLlmnoPqRrsTUVvwxyZz',
    wc: 'clmwL', sort: 'bcCdfghikMmnoRrsStTuVz', uniq: 'cdDfisuwz', cut: 'bcdfnsz', tr: 'cCdst', head: 'cnqvz', tail: 'cfFnqsvz',
    column: 'cdeHiJlLnNOoRrstTWx', xargs: '0aEedIiLlnoPprstx', tee: 'aip', file: 'bcCdeEfFhiklLmNnprsSvzZ0', stat: 'cfLtZ', strings: 'adefnostTUw',
    base64: 'diw', hexdump: 'bcCdeLnosvx', id: 'agGnruzZ', date: 'dfIRrsu', uname: 'asnrvmpio', mkdir: 'mpvZ', rm: 'dfiIrRv', cp: 'aAbdfHiLlnPprRsStTuvxZ',
    mv: 'bfintTuvSZ', sed: 'bEefilnrsuz', paste: 'dsz', diff: 'abBdeEfiIlnNpqrsStTuUvwWxXy', sha256sum: 'bctwz', sha1sum: 'bctwz', md5sum: 'bctwz'
  };
  var INVALID_CODE = { ls: 2, grep: 2, egrep: 2, fgrep: 2, sort: 2, diff: 2, base64: 1 };
  function getopt(name, args, spec) {
    var o = {}, rest = [], stop = false, f = spec.f || '', v = spec.v || '', m = spec.m || '';
    function set(k, val) { if (m.indexOf(k) >= 0) (o[k] = o[k] || []).push(val); else o[k] = val; }
    for (var i = 0; i < args.length; i++) {
      var a = args[i];
      if (stop || a === '-' || a[0] !== '-' || a.length === 1 || (spec.negNum && /^-\d/.test(a) && !spec.num)) { rest.push(a); if (spec.posix) stop = true; continue; }
      if (a === '--') { stop = true; continue; }
      if (a.slice(0, 2) === '--') {
        var eq = a.indexOf('='), nm = eq > 0 ? a.slice(2, eq) : a.slice(2), val = eq > 0 ? a.slice(eq + 1) : null;
        if (nm === 'help') return { help: true };
        var t = spec.l ? spec.l[nm] : null;
        if (t == null) return { err: name + ": unsupported option '" + a + "'" };
        if (t === '') continue;
        if (v.indexOf(t) >= 0) {
          if (val == null) { val = args[++i]; if (val == null) return { err: name + ": option '--" + nm + "' requires an argument" }; }
          set(t, val);
        } else set(t, true);
        continue;
      }
      if (spec.num && /^-\d+$/.test(a)) { set(spec.num, a.slice(1)); continue; }
      for (var k = 1; k < a.length; k++) {
        var ch = a[k];
        if (v.indexOf(ch) >= 0) {
          var vv = a.slice(k + 1);
          if (!vv) { vv = args[++i]; if (vv == null) return { err: name + ": option requires an argument -- '" + ch + "'" }; }
          set(ch, vv);
          break;
        }
        if (f.indexOf(ch) >= 0) { set(ch, true); continue; }
        if (has(REAL_OPTS, name) && REAL_OPTS[name].indexOf(ch) < 0) return { err: name + ": invalid option -- '" + ch + "'", invalid: true };
        return { err: name + ": unsupported option -- '" + ch + "'" };
      }
    }
    return { o: o, rest: rest };
  }

  var POSIX_CLASS = { alpha: 'a-zA-Z', digit: '0-9', alnum: 'a-zA-Z0-9', upper: 'A-Z', lower: 'a-z', space: '\\s', blank: ' \\t', punct: '!-\\/:-@\\[-`{-~', xdigit: '0-9A-Fa-f', print: '\\x20-\\x7e', graph: '\\x21-\\x7e', cntrl: '\\x00-\\x1f\\x7f', word: '\\w' };
  function convBracket(p, i) {
    var j = i + 1, out = '[';
    if (p[j] === '^') { out += '^'; j++; }
    if (p[j] === ']') { out += '\\]'; j++; }
    while (j < p.length && p[j] !== ']') {
      if (p[j] === '[' && p[j + 1] === ':') {
        var e = p.indexOf(':]', j + 2);
        if (e > 0) { var cls = p.slice(j + 2, e); out += POSIX_CLASS[cls] || ''; j = e + 2; continue; }
      }
      if (p[j] === '\\') { out += '\\\\'; j++; continue; }
      if (p[j] === '[' || p[j] === '/') { out += '\\' + p[j]; j++; continue; }
      out += p[j++];
    }
    if (j >= p.length) return null;
    return { re: out + ']', end: j };
  }
  function bre2js(p) {
    var out = '', i = 0;
    while (i < p.length) {
      var c = p[i];
      if (c === '\\' && i + 1 < p.length) {
        var d = p[i + 1];
        if ('(){}|+?'.indexOf(d) >= 0) out += d;
        else if (d === '<' || d === '>') out += '\\b';
        else out += '\\' + d;
        i += 2; continue;
      }
      if (c === '[') { var b = convBracket(p, i); if (!b) throw new Error('Unmatched [, [^, [:, [., or [='); out += b.re; i = b.end + 1; continue; }
      if ('(){}|+?/'.indexOf(c) >= 0) { out += '\\' + c; i++; continue; }
      if (c === '*' && (i === 0 || out === '^')) { out += '\\*'; i++; continue; }
      out += c; i++;
    }
    return out;
  }
  function ere2js(p) {
    var out = '', i = 0;
    while (i < p.length) {
      var c = p[i];
      if (c === '\\' && i + 1 < p.length) {
        var d = p[i + 1];
        out += (d === '<' || d === '>') ? '\\b' : '\\' + d;
        i += 2; continue;
      }
      if (c === '[') { var b = convBracket(p, i); if (!b) throw new Error('Unmatched [, [^, [:, [., or [='); out += b.re; i = b.end + 1; continue; }
      if (c === '/') { out += '\\/'; i++; continue; }
      if (c === '{' && !/^\{\d*(,\d*)?\}/.test(p.slice(i))) { out += '\\{'; i++; continue; }
      out += c; i++;
    }
    return out;
  }

  function readBalanced(line, i, open, close) {
    var depth = 1, q = null, j = i;
    for (; j < line.length; j++) {
      var c = line[j];
      if (q) { if (c === q) q = null; else if (c === '\\' && q === '"') j++; continue; }
      if (c === "'" || c === '"') { q = c; continue; }
      if (c === open) depth++;
      else if (c === close && --depth === 0) return { text: line.slice(i, j), end: j };
    }
    return null;
  }

  function lexBash(line) {
    var toks = [], i = 0, n = line.length, word = null;
    function sw() { if (!word) word = { t: 'w', segs: [] }; }
    function add(s, q) {
      sw();
      var last = word.segs[word.segs.length - 1];
      if (last && last.q === q && last.sub == null) last.s += s; else word.segs.push({ s: s, q: q });
    }
    function end() { if (word) { toks.push(word); word = null; } }
    while (i < n) {
      var c = line[i];
      if (c === ' ' || c === '\t') { end(); i++; continue; }
      if (c === '#' && !word) break;
      if (c === "'") {
        var j = line.indexOf("'", i + 1);
        if (j < 0) throw new Error("unexpected EOF while looking for matching `''");
        add(line.slice(i + 1, j), 1); i = j + 1; continue;
      }
      if (c === '"') {
        i++; sw();
        var buf = '', had = word.segs.length;
        while (i < n && line[i] !== '"') {
          if (line[i] === '\\' && i + 1 < n && '"\\$`'.indexOf(line[i + 1]) >= 0) {
            if (buf) { add(buf, 2); buf = ''; }
            add(line[i + 1], 1); i += 2; continue;
          }
          if (line[i] === '$' && line[i + 1] === '(' && line[i + 2] === '(') {
            var ra = readBalanced(line, i + 2, '(', ')');
            if (ra && /^\(.*\)$/.test(ra.text)) { if (buf) { add(buf, 2); buf = ''; } word.segs.push({ arith: ra.text.slice(1, -1), q: 2 }); i = ra.end + 1; continue; }
          }
          if (line[i] === '$' && line[i + 1] === '(') {
            var rb = readBalanced(line, i + 2, '(', ')');
            if (!rb) throw new Error("unexpected EOF while looking for matching `)'");
            if (buf) { add(buf, 2); buf = ''; }
            word.segs.push({ sub: rb.text, q: 2 }); i = rb.end + 1; continue;
          }
          if (line[i] === '`') {
            var bk = line.indexOf('`', i + 1);
            if (bk < 0) throw new Error("unexpected EOF while looking for matching ``'");
            if (buf) { add(buf, 2); buf = ''; }
            word.segs.push({ sub: line.slice(i + 1, bk), q: 2 }); i = bk + 1; continue;
          }
          buf += line[i++];
        }
        if (i >= n) throw new Error('unexpected EOF while looking for matching `"\'');
        if (buf || word.segs.length === had) add(buf, 2);
        i++; continue;
      }
      if (c === '\\') { if (i + 1 < n) { add(line[i + 1], 1); i += 2; } else i++; continue; }
      if (c === '$' && line[i + 1] === "'") {
        var ae = i + 2, araw = '';
        while (ae < n && line[ae] !== "'") { if (line[ae] === '\\' && ae + 1 < n) { araw += line[ae] + line[ae + 1]; ae += 2; continue; } araw += line[ae++]; }
        if (ae >= n) throw new Error("unexpected EOF while looking for matching `''");
        add(unescapeC(araw.replace(/\\'/g, "'")), 1); i = ae + 1; continue;
      }
      if (c === '$' && line[i + 1] === '(' && line[i + 2] === '(') {
        var ar = readBalanced(line, i + 2, '(', ')');
        if (ar && /^\(.*\)$/.test(ar.text)) { sw(); word.segs.push({ arith: ar.text.slice(1, -1), q: 0 }); i = ar.end + 1; continue; }
      }
      if (c === '$' && line[i + 1] === '(') {
        var r = readBalanced(line, i + 2, '(', ')');
        if (!r) throw new Error("unexpected EOF while looking for matching `)'");
        sw(); word.segs.push({ sub: r.text, q: 0 }); i = r.end + 1; continue;
      }
      if (c === '`') {
        var k = line.indexOf('`', i + 1);
        if (k < 0) throw new Error("unexpected EOF while looking for matching ``'");
        sw(); word.segs.push({ sub: line.slice(i + 1, k), q: 0 }); i = k + 1; continue;
      }
      if (c === '>' || c === '<') {
        var fd = '';
        if (word && word.segs.length === 1 && word.segs[0].q === 0 && /^[012]$/.test(word.segs[0].s) && c === '>') { fd = word.segs[0].s; word = null; }
        end();
        if (c === '<' && line.slice(i, i + 3) === '<<<') { toks.push({ t: 'r', op: '<<<' }); i += 3; continue; }
        if (c === '<' && line[i + 1] === '<') throw new Error('here-documents (<<) are not supported in Kestrel Terminal; use a here-string (<<< "text") or a file');
        if (c === '<' && line[i + 1] === '(') throw new Error('process substitution <(...) is not supported in Kestrel Terminal; write the output to a file in /tmp first');
        if (c === '<') { toks.push({ t: 'r', op: '<' }); i++; continue; }
        var op = '>';
        if (line[i + 1] === '>') { op = '>>'; i++; }
        if (line[i + 1] === '&' && /[12]/.test(line[i + 2] || '')) { toks.push({ t: 'r', op: (fd || '1') + '>&' + line[i + 2] }); i += 3; continue; }
        toks.push({ t: 'r', op: (fd === '1' ? '' : fd) + op }); i++; continue;
      }
      if (c === '&' && line[i + 1] === '>') { end(); toks.push({ t: 'r', op: '&>' }); i += 2; continue; }
      if (c === '|' || c === ';' || c === '&') {
        end();
        if (c === '|' && line[i + 1] === '|') { toks.push({ t: 'o', v: '||' }); i += 2; continue; }
        if (c === '&' && line[i + 1] === '&') { toks.push({ t: 'o', v: '&&' }); i += 2; continue; }
        if (c === '|' && line[i + 1] === '&') { toks.push({ t: 'o', v: '|&' }); i += 2; continue; }
        toks.push({ t: 'o', v: c }); i++; continue;
      }
      add(c, 0); i++;
    }
    end();
    return toks;
  }

  var BASH_KW = { 'for': 1, 'while': 1, 'until': 1, 'if': 1, 'then': 1, 'elif': 1, 'else': 1, 'fi': 1, 'do': 1, 'done': 1 };
  function kwOf(t) { return t && t.t === 'w' && t.segs.length === 1 && t.segs[0].q === 0 && t.segs[0].sub == null && t.segs[0].arith == null ? t.segs[0].s : null; }
  function parseBash(toks) {
    var i = 0;
    function bad(t) { throw new Error("syntax error near unexpected token `" + t + "'"); }
    function tokStr(t) { return !t ? 'newline' : t.t === 'w' ? (kwOf(t) || 'word') : (t.v || t.op); }
    function expectKw(k) { if (kwOf(toks[i]) !== k) { if (i >= toks.length) throw new Error('syntax error: unexpected end of file'); bad(tokStr(toks[i])); } i++; }
    function compound(k) {
      i++;
      if (k === 'for') {
        var nameT = toks[i++], name = kwOf(nameT);
        if (!name || !/^[A-Za-z_]\w*$/.test(name)) bad(tokStr(nameT));
        var words = null;
        if (kwOf(toks[i]) === 'in') { i++; words = []; while (toks[i] && toks[i].t === 'w' && kwOf(toks[i]) !== 'do') words.push(toks[i++]); }
        while (toks[i] && toks[i].t === 'o' && toks[i].v === ';') i++;
        expectKw('do');
        var body = parseList(['done']); expectKw('done');
        return { type: 'for', name: name, words: words, body: body };
      }
      if (k === 'while' || k === 'until') {
        var cond = parseList(['do']); expectKw('do');
        var b = parseList(['done']); expectKw('done');
        return { type: k, cond: cond, body: b };
      }
      var arms = [], els = null, c, t;
      c = parseList(['then']); expectKw('then');
      t = parseList(['elif', 'else', 'fi']); arms.push({ cond: c, body: t });
      while (kwOf(toks[i]) === 'elif') { i++; c = parseList(['then']); expectKw('then'); t = parseList(['elif', 'else', 'fi']); arms.push({ cond: c, body: t }); }
      if (kwOf(toks[i]) === 'else') { i++; els = parseList(['fi']); }
      expectKw('fi');
      return { type: 'if', arms: arms, els: els };
    }
    function parseList(stops) {
      var items = [], pipe = [], cmd = { words: [], redirs: [] }, sep = ';';
      function empty() { return !cmd.words.length && !cmd.redirs.length && !cmd.compound; }
      function endCmd(tokv) { if (empty()) bad(tokv); pipe.push(cmd); cmd = { words: [], redirs: [] }; }
      for (; i < toks.length; i++) {
        var t = toks[i];
        if (t.t === 'w') {
          var k = kwOf(t);
          if (!cmd.words.length && !cmd.compound && k && BASH_KW[k]) {
            if (stops && stops.indexOf(k) >= 0) break;
            if (k === 'for' || k === 'while' || k === 'until' || k === 'if') { cmd.compound = compound(k); i--; continue; }
            bad(k);
          }
          if (cmd.compound) bad(tokStr(t));
          cmd.words.push(t); continue;
        }
        if (t.t === 'r') {
          if (/>&/.test(t.op)) { cmd.redirs.push({ op: t.op }); continue; }
          var target = toks[++i];
          if (!target || target.t !== 'w') bad(target ? (target.v || target.op) : 'newline');
          cmd.redirs.push({ op: t.op, target: target });
          continue;
        }
        if (t.v === '|' || t.v === '|&') { if (t.v === '|&') cmd.redirs.push({ op: '2>&1' }); endCmd(t.v); continue; }
        if (empty() && !pipe.length) { if (t.v === ';' && !items.length) bad(';'); if (t.v !== ';') bad(t.v); continue; }
        endCmd(t.v);
        items.push({ sep: sep, pipe: pipe });
        pipe = []; sep = t.v === '&' ? ';' : t.v;
      }
      if (stops && i >= toks.length) throw new Error('syntax error: unexpected end of file');
      if (!empty()) { pipe.push(cmd); items.push({ sep: sep, pipe: pipe }); }
      else if (pipe.length) throw new Error('syntax error: unexpected end of file');
      else if (sep === '&&' || sep === '||') throw new Error('syntax error: unexpected end of file');
      return items;
    }
    return parseList(null);
  }

  function Session(sc, opt) {
    opt = opt || {};
    this.sc = sc;
    this.ps = /^(ps|powershell|pwsh)$/i.test(sc.flavor || '');
    this.flavor = this.ps ? 'powershell' : 'bash';
    this.ps51 = this.ps && !/PowerShell 7/.test([].concat(sc.motd || []).join('\n'));
    this.off = sc.utcOffset || 0;
    this.tz = sc.tzName || (this.off ? offStr(this.off) : 'UTC');
    this.now0 = parseTime(sc.now) || Date.UTC(2027, 0, 11, 14, 0, 0);
    this.clock = opt.clock || function () { return 0; };
    this.cols = opt.cols || 120;
    this.hist = (opt.history || []).slice();
    this.lastCode = 0;
    this.userStack = [];
    this.vars = {};
    this.programs = {};
    var self = this;
    Object.keys(sc.programs || {}).forEach(function (k) { self.programs[self.ps ? k.toLowerCase() : k] = sc.programs[k]; });
    this.fs = new VFS({ windows: this.ps, defaults: sc.defaults || {}, blobs: opt.blobs || {} });
    this.buildFs();
    this.buildUsers();
    this.cwd = this.fs.split(sc.cwd || this.home, this.homeSegs, this.homeSegs);
    var cw = this.fs.walk(this.cwd, true);
    if (cw.err || cw.node.type !== 'd') this.cwd = this.homeSegs.slice();
    this.oldpwd = this.cwd.slice();
    this.env = this.ps ? {
      USERNAME: this.user.name, USERPROFILE: this.home, COMPUTERNAME: String(sc.hostname || 'KST-HOST').toUpperCase(), HOMEDRIVE: 'C:', HOMEPATH: this.home.slice(2),
      OS: 'Windows_NT', PROCESSOR_ARCHITECTURE: 'AMD64', SystemRoot: 'C:\\Windows', windir: 'C:\\Windows', TEMP: this.home + '\\AppData\\Local\\Temp', TMP: this.home + '\\AppData\\Local\\Temp',
      USERDOMAIN: sc.domain || String(sc.hostname || '').toUpperCase(), Path: 'C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\;C:\\Tools'
    } : {
      HOME: this.home, USER: this.user.name, LOGNAME: this.user.name, SHELL: '/bin/bash', PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      LANG: 'C.UTF-8', TERM: 'xterm-256color', HOSTNAME: sc.hostname || 'localhost'
    };
    Object.keys(sc.env || {}).forEach(function (k) { self.env[k] = String(sc.env[k]); });
  }

  Session.prototype.now = function () { return this.now0 + Math.floor(this.clock()); };
  Session.prototype.isRoot = function () { return !this.ps && this.user.uid === 0; };
  Session.prototype.cwdStr = function () { return this.fs.str(this.cwd); };
  Session.prototype.prompt = function () {
    if (this.ps) return 'PS ' + this.cwdStr() + '> ';
    var p = this.cwdStr(), h = (this.users[this.user.name] && this.users[this.user.name].home) || this.home;
    if (p === h) p = '~'; else if (p.indexOf(h + '/') === 0) p = '~' + p.slice(h.length);
    var host = String(this.sc.hostname || 'localhost').split('.')[0];
    return this.user.name + '@' + host + ':' + p + (this.user.uid === 0 ? '# ' : '$ ');
  };

  Session.prototype.buildFs = function () {
    var sc = this.sc, fs = this.fs, self = this;
    var spec = sc.fs || {};
    fs.root.mtime = parseTime((sc.defaults || {}).mtime) || 0;
    Object.keys(spec).forEach(function (p) { fs.add(p, spec[p]); });
    this.user0 = sc.user || (this.ps ? 'analyst' : 'analyst');
    this.home = sc.home || (this.ps ? 'C:\\Users\\' + this.user0 : (this.user0 === 'root' ? '/root' : '/home/' + this.user0));
    this.homeSegs = fs.split(this.home, [], []);
    var hn = fs.walk(this.homeSegs, true);
    if (hn.err) fs.add(this.home + (this.ps ? '\\' : '/'), { owner: this.user0, group: this.user0, mode: '750' });
    var writable = sc.writable || (this.ps ? [this.home] : ['/tmp', this.home]);
    fs.writable = writable.map(function (w) { var s = fs.split(w, [], []); fs.ensureDir(s); return fs.str(s); });
    if (!this.ps) {
      var tmp = fs.walk(['tmp']);
      if (!tmp.err && tmp.node.type === 'd' && !spec['/tmp/'] && !spec['/tmp']) tmp.node.mode = 1023;
      ['bin', 'sbin', 'lib'].forEach(function (d) { if (!fs.child(fs.root, d)) { var l = fs.add('/' + d, { link: 'usr/' + d, mtime: (sc.defaults || {}).mtime }); l.mode = 511; } });
      ['usr/bin', 'usr/sbin', 'usr/lib'].forEach(function (d) { fs.ensureDir(d.split('/')); });
      if (sc.autoBin !== false) {
        var names = BASH_EXTERNAL.concat(Object.keys(sc.programs || {}).filter(function (k) { return k.indexOf('/') < 0; }));
        names.forEach(function (nm) {
          var pg = (sc.programs || {})[nm];
          var path = (pg && pg.path) || (/^(ausearch|aureport|auditctl|useradd|usermod|lastlog|iptables|ss|ip|sshd|nginx|cron)$/.test(nm) ? '/usr/sbin/' : '/usr/bin/') + nm;
          if (pg && pg.path === false) return;
          var segs = fs.split(path, [], []);
          if (fs.walk(segs).err) {
            var n = fs.add(path, { mode: '755', size: 20000 + parseInt(sha256(nm).slice(0, 5), 16) % 300000, mtime: (sc.defaults || {}).mtime, fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped' });
            n.binary = true; n.auto = true;
          }
        });
      }
    }
    var walkGen = function (node, segs) {
      if (node.type === 'd') { Object.keys(node.children).forEach(function (k) { walkGen(node.children[k], segs.concat(node.children[k].name)); }); return; }
      if (node.gen && GENERATORS[node.gen]) { node.content = GENERATORS[node.gen](self); }
    };
    walkGen(fs.root, []);
  };

  Session.prototype.buildUsers = function () {
    var sc = this.sc, fs = this.fs, users = {}, groups = {}, self = this;
    if (!this.ps) {
      var pw = fs.walk(['etc', 'passwd']), gr = fs.walk(['etc', 'group']);
      if (!pw.err) lines(fs.content(pw.node)).forEach(function (l) { var f = l.split(':'); if (f.length >= 7) users[f[0]] = { name: f[0], uid: +f[2], gid: +f[3], home: f[5], shell: f[6], gecos: f[4] }; });
      if (!gr.err) lines(fs.content(gr.node)).forEach(function (l) { var f = l.split(':'); if (f.length >= 4) groups[f[0]] = { name: f[0], gid: +f[2], members: f[3] ? f[3].split(',') : [] }; });
    }
    (sc.users || []).forEach(function (u) { users[u.name] = { name: u.name, uid: u.uid, gid: u.gid != null ? u.gid : u.uid, home: u.home, shell: u.shell || '/bin/bash' }; });
    if (!users.root) users.root = { name: 'root', uid: 0, gid: 0, home: '/root', shell: '/bin/bash' };
    if (!groups.root) groups.root = { name: 'root', gid: 0, members: [] };
    var me = this.user0;
    if (!users[me]) users[me] = { name: me, uid: 1000, gid: 1000, home: this.home, shell: '/bin/bash' };
    Object.keys(users).forEach(function (n) {
      var u = users[n];
      if (!Object.keys(groups).some(function (g) { return groups[g].gid === u.gid; })) groups[n] = { name: n, gid: u.gid, members: [] };
    });
    this.users = users; this.groups = groups;
    this.user = this.mkUser(me);
  };
  Session.prototype.mkUser = function (name) {
    var u = this.users[name], self = this;
    var prim = this.groupName(u.gid);
    var gs = [prim];
    Object.keys(this.groups).forEach(function (g) { if (self.groups[g].members.indexOf(name) >= 0 && gs.indexOf(g) < 0) gs.push(g); });
    (this.sc.extraGroups || []).forEach(function (g) { if (name === self.user0 && gs.indexOf(g) < 0) gs.push(g); });
    return { name: name, uid: u.uid, gid: u.gid, groups: gs, home: u.home };
  };
  Session.prototype.groupName = function (gid) {
    var g = this.groups, k;
    for (k in g) if (g[k].gid === gid) return k;
    return String(gid);
  };
  Session.prototype.uidOf = function (name) { return this.users[name] ? this.users[name].uid : (/^\d+$/.test(name) ? +name : 1000); };
  Session.prototype.gidOf = function (name) { return this.groups[name] ? this.groups[name].gid : (/^\d+$/.test(name) ? +name : 1000); };

  Session.prototype.resolve = function (p) { return this.fs.split(p, this.cwd, this.homeSegs); };
  Session.prototype.lookup = function (p, nofollow) {
    var segs = this.resolve(p);
    var r = this.fs.walk(segs, !nofollow, this.user);
    if (r.err) return { err: r.err === 'EACCES' ? 'Permission denied' : r.err === 'ENOTDIR' ? 'Not a directory' : r.err === 'ELOOP' ? 'Too many levels of symbolic links' : 'No such file or directory', segs: segs };
    return { node: r.node, segs: nofollow ? segs : r.segs };
  };
  Session.prototype.readFile = function (p) {
    var r = this.lookup(p);
    if (r.err) return r;
    if (r.node.type === 'd') return { err: 'Is a directory', node: r.node };
    if (!this.fs.can(r.node, this.user, 4)) return { err: 'Permission denied', node: r.node };
    return { text: this.fileText(r.node), node: r.node, segs: r.segs };
  };
  Session.prototype.fileText = function (n) {
    if (!n.binary) return this.fs.content(n);
    if (n.content != null && !n.synth) return n.content;
    var ft = n.fileType || '', head = '';
    if (/ELF/.test(ft)) head = '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00';
    else if (/PE32|MS-DOS|DLL|executable.*Windows/i.test(ft)) head = 'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00';
    else if (/JPEG/.test(ft)) head = '\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01';
    else if (/PNG/.test(ft)) head = '\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR';
    else if (/gzip/.test(ft)) head = '\x1f\x8b\x08\x00';
    else if (/Zip/i.test(ft)) head = 'PK\x03\x04\x14\x00';
    else head = '\x00\x00\x00\x00';
    var seed = n.name + n.size, body = '', ss = n.strings || [];
    for (var i = 0; i < ss.length; i++) body += '\x00\x01' + fakeHex(seed + i, 4).replace(/[0-9a-f]{2}/g, function (h) { return String.fromCharCode(128 + (parseInt(h, 16) % 120)); }) + '\x00' + ss[i];
    n.content = head + body + '\x00';
    n.synth = true;
    return n.content;
  };
  Session.prototype.hashOf = function (n, alg, segs) {
    if (n[alg]) return String(n[alg]).toLowerCase();
    var L = { md5: 32, sha1: 40, sha256: 64, sha384: 96, sha512: 128 }[alg] || 64;
    if (n.binary) return fakeHex(alg + ':' + this.fs.str(segs || []) + ':' + this.fs.size(n), L);
    var t = this.fs.content(n);
    if (alg === 'sha384' || alg === 'sha512') return sha512(t, alg === 'sha384') || fakeHex(alg + ':' + t.length, L);
    return alg === 'md5' ? md5(t) : alg === 'sha1' ? sha1(t) : sha256(t);
  };
  Session.prototype.writePath = function (p, text, append) {
    var segs = this.resolve(p);
    var disp = this.fs.str(segs);
    if (!this.ps && (disp === '/dev/null')) return null;
    var ex = this.fs.walk(segs, true);
    if (!ex.err && ex.node.type === 'd') return 'Is a directory';
    if (!this.fs.isWritable(segs)) return this.isRoot() ? 'Read-only file system' : (this.ps ? 'Access to the path \'' + disp + '\' is denied.' : 'Permission denied');
    var e = this.fs.writeFile(segs, text, append, this.ps ? this.user.name : this.user.name, this.now());
    if (e === 'ENOENT') return 'No such file or directory';
    if (e === 'EISDIR') return 'Is a directory';
    return null;
  };

  Session.prototype.expandVars = function (s) {
    var self = this;
    return s.replace(/\$(\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([?$#0-9]))/g, function (m, a, br, nm, sp) {
      var k = br != null ? br : nm != null ? nm : sp;
      if (br != null) {
        var pm = /^(#?)([A-Za-z_][A-Za-z0-9_]*|[?#0-9])(?::?([-=+])(.*))?$/.exec(br);
        if (!pm) throw new Error(m + ': bad substitution');
        var val = self.expandVars('$' + pm[2]);
        if (pm[1]) return String(val.length);
        if (pm[3] === '-') return val === '' ? self.expandVars(pm[4]) : val;
        if (pm[3] === '=') { if (val === '') { val = self.expandVars(pm[4]); self.vars[pm[2]] = val; } return val; }
        if (pm[3] === '+') return val === '' ? '' : self.expandVars(pm[4]);
        return val;
      }
      if (k === '?') return String(self.lastCode);
      if (k === '$') return '4242';
      if (k === '#') return '0';
      if (k === '0') return 'bash';
      if (/^\d$/.test(k)) return '';
      if (k === 'PWD') return self.cwdStr();
      if (k === 'OLDPWD') return self.fs.str(self.oldpwd);
      if (k === 'RANDOM') return '17733';
      if (k === 'UID') return String(self.user.uid);
      if (k === 'EUID') return String(self.user.uid);
      if (has(self.vars, k)) return self.vars[k];
      if (has(self.env, k)) return self.env[k];
      return '';
    });
  };
  Session.prototype.expandWord = function (w, noGlob) {
    var self = this, fields = [{ t: '', p: '', g: false }];
    function cur() { return fields[fields.length - 1]; }
    w.segs.forEach(function (seg, idx) {
      var f = cur();
      if (seg.arith != null) { var av = String(self.arith(seg.arith)); f.t += av; f.p += av; return; }
      if (seg.sub != null) {
        var r = self.runCapture(seg.sub).replace(/\n+$/, '');
        if (seg.q === 2) { f.t += r; f.p += r.replace(/[*?[\\]/g, '\\$&'); return; }
        var parts = r.split(/[ \t\n]+/);
        parts.forEach(function (pt, k) {
          if (k > 0) fields.push({ t: '', p: '', g: false, split: true });
          var ff = cur(); ff.t += pt; ff.p += pt; if (hasGlob(pt)) ff.g = true;
        });
        return;
      }
      if (seg.q === 1) { f.t += seg.s; f.p += seg.s.replace(/[*?[\\]/g, '\\$&'); return; }
      var s = seg.s;
      if (seg.q === 0 && idx === 0 && /^~(\/|$)/.test(s)) s = self.home + s.slice(1);
      else if (seg.q === 0 && idx === 0 && /^~[a-z_][a-z0-9_-]*(\/|$)/.test(s)) {
        var un = /^~([a-z_][a-z0-9_-]*)/.exec(s)[1];
        if (self.users[un]) s = self.users[un].home + s.slice(un.length + 1);
      }
      var e = self.expandVars(s);
      f.t += e;
      if (seg.q === 2) f.p += e.replace(/[*?[\\]/g, '\\$&');
      else { f.p += e; if (hasGlob(e)) f.g = true; }
    });
    var out = [];
    fields.forEach(function (f) {
      if (f.split && f.t === '') return;
      if (f.g && !noGlob) {
        var m = self.glob(f.p);
        if (m.length) { out.push.apply(out, m); return; }
      }
      out.push(f.t);
    });
    if (out.length === 1 && out[0] === '' && w.segs.every(function (s) { return s.q === 0 && s.sub == null && self.expandVars(s.s) === ''; }) && w.segs.some(function (s) { return /\$/.test(s.s); })) return [];
    return out;
  };
  Session.prototype.glob = function (pat) {
    var fs = this.fs, self = this, sep = this.ps ? /[\\\/]/ : /\//;
    var abs = this.ps ? /^([A-Za-z]:)?[\\\/]/.test(pat) || /^[A-Za-z]:/.test(pat) : pat[0] === '/';
    var parts = pat.split(sep);
    var start, disp;
    if (this.ps && /^[A-Za-z]:/.test(parts[0])) { start = [parts[0].toUpperCase()]; disp = parts[0] + '\\'; parts = parts.slice(1); }
    else if (abs) { start = this.ps ? [this.cwd[0]] : []; disp = this.ps ? '\\' : '/'; parts = parts.slice(1); }
    else { start = this.cwd.slice(); disp = ''; }
    var res = [{ segs: start, disp: disp }], dsep = this.ps ? '\\' : '/';
    parts.forEach(function (part, idx) {
      if (part === '' ) return;
      var next = [];
      res.forEach(function (r) {
        var join = r.disp === '' || /[\\\/]$/.test(r.disp) ? r.disp : r.disp + dsep;
        if (!hasGlob(part)) {
          var s2 = part === '..' ? r.segs.slice(0, -1) : part === '.' ? r.segs : r.segs.concat(part);
          next.push({ segs: s2, disp: join + part.replace(/\\(.)/g, '$1') });
          return;
        }
        var w = fs.walk(r.segs, true, self.user);
        if (w.err || w.node.type !== 'd' || !fs.can(w.node, self.user, 4)) return;
        var re = globToRe(part, fs.ci);
        fs.list(w.node).forEach(function (c) {
          if (c.name[0] === '.' && part[0] !== '.') return;
          if (re.test(c.name)) next.push({ segs: r.segs.concat(c.name), disp: join + c.name });
        });
      });
      res = next;
    });
    var dirOnly = !this.ps && /\/$/.test(pat) && pat.length > 1;
    return res.filter(function (r) { var w = fs.walk(r.segs, dirOnly); return !w.err && (!dirOnly || w.node.type === 'd'); }).map(function (r) { return r.disp + (dirOnly ? '/' : ''); }).sort(function (a, b) { return fs.cmpName(a, b); });
  };

  Session.prototype.runCapture = function (line) {
    var res = this.execBash(line, true);
    return res.out;
  };

  Session.prototype.run = function (line) {
    var out = { chunks: [], clear: false, delay: 0 };
    line = String(line == null ? '' : line).replace(/\r/g, '').replace(/\n+/g, ' ');
    var original = line;
    var HX = /!(!|-?\d+|\$|[A-Za-z_.\/][^\s;|&()<>'"=]*)/g;
    if (!this.ps && /!(!|-?\d+|\$|[A-Za-z_.\/])/.test(line) && !/'[^']*!/.test(line)) {
      var self = this, failed = null;
      line = line.replace(HX, function (m, k) {
        var h = self.hist, v = null;
        if (k === '!') v = h[h.length - 1];
        else if (k === '$') { var pl = h[h.length - 1]; v = pl == null ? null : pl.trim().split(/\s+/).pop(); }
        else if (/^-?\d+$/.test(k)) { var n = +k; v = n < 0 ? h[h.length + n] : h[n - 1]; }
        else { for (var hi = h.length - 1; hi >= 0; hi--) if (h[hi].indexOf(k) === 0) { v = h[hi]; break; } }
        if (v == null) { failed = m; return m; }
        return v;
      });
      if (failed) { out.chunks.push({ s: 'bash: ' + failed + ': event not found\n', err: true }); return out; }
      if (line !== original) out.chunks.push({ s: line + '\n', err: false });
    }
    if (line.trim()) { this.hist.push(line); if (this.hist.length > 500) this.hist.shift(); }
    var r;
    try {
      r = this.ps ? this.execPs(line) : this.execBash(line, false);
    } catch (e) {
      r = { out: '', err: (this.ps ? '' : 'bash: ') + (e && e.message ? e.message : String(e)) + '\n', code: 2, chunks: null };
      if (!this.ps && e && !e.message) r.err = 'bash: internal error\n';
    }
    if (r.chunks) out.chunks = out.chunks.concat(r.chunks);
    else {
      if (r.err) out.chunks.push({ s: r.err, err: true });
      if (r.out) out.chunks.push({ s: r.out, err: false });
    }
    out.clear = !!r.clear; out.delay = r.delay || 0; out.exit = !!r.exit;
    return out;
  };

  Session.prototype.arith = function (src) {
    var self = this, s = this.expandVars(String(src)), toks = [], m, re = /\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\*\*|<=|>=|==|!=|&&|\|\||<<|>>|[-+*\/%()<>!?:~&|^,])/y;
    re.lastIndex = 0;
    while (re.lastIndex < s.length) {
      var st = re.lastIndex;
      m = re.exec(s);
      if (!m) { if (/^\s*$/.test(s.slice(st))) break; throw new Error(s + ': syntax error: invalid arithmetic operator (error token is "' + s.slice(st).trim() + '")'); }
      toks.push(m[1]);
    }
    var p = 0;
    function num(t) { if (/^0x/i.test(t)) return parseInt(t, 16); if (/^\d/.test(t)) return /^0\d/.test(t) ? parseInt(t, 8) : parseInt(t, 10); var v = has(self.vars, t) ? self.vars[t] : has(self.env, t) ? self.env[t] : ''; v = String(v).trim(); return v === '' ? 0 : (isNaN(+v) ? 0 : Math.trunc(+v)); }
    var BIN = [['||'], ['&&'], ['|'], ['^'], ['&'], ['==', '!='], ['<', '>', '<=', '>='], ['<<', '>>'], ['+', '-'], ['*', '/', '%']];
    function bin(level) {
      if (level >= BIN.length) return pw();
      var l = bin(level + 1);
      while (p < toks.length && BIN[level].indexOf(toks[p]) >= 0) {
        var op = toks[p++], r = bin(level + 1);
        switch (op) {
          case '||': l = (l || r) ? 1 : 0; break; case '&&': l = (l && r) ? 1 : 0; break;
          case '|': l = l | r; break; case '^': l = l ^ r; break; case '&': l = l & r; break;
          case '==': l = l === r ? 1 : 0; break; case '!=': l = l !== r ? 1 : 0; break;
          case '<': l = l < r ? 1 : 0; break; case '>': l = l > r ? 1 : 0; break; case '<=': l = l <= r ? 1 : 0; break; case '>=': l = l >= r ? 1 : 0; break;
          case '<<': l = l << r; break; case '>>': l = l >> r; break;
          case '+': l = l + r; break; case '-': l = l - r; break; case '*': l = l * r; break;
          case '/': case '%': if (r === 0) throw new Error(s + ': division by 0 (error token is "' + s.split(op).pop().trim() + '")'); l = op === '/' ? Math.trunc(l / r) : l % r; break;
        }
      }
      return l;
    }
    function pw() { var b = un(); if (toks[p] === '**') { p++; return Math.pow(b, pw()); } return b; }
    function un() {
      var t = toks[p];
      if (t === '-') { p++; return -un(); } if (t === '+') { p++; return un(); }
      if (t === '!') { p++; return un() ? 0 : 1; } if (t === '~') { p++; return ~un(); }
      if (t === '(') { p++; var v = tern(); if (toks[p] !== ')') throw new Error(s + ': missing `)\''); p++; return v; }
      if (t == null) throw new Error(s + ': syntax error: operand expected');
      p++; return num(t);
    }
    function tern() { var c = bin(0); if (toks[p] === '?') { p++; var a = tern(); if (toks[p] !== ':') throw new Error(s + ": expected `:'"); p++; var b = tern(); return c ? a : b; } return c; }
    if (!toks.length) return 0;
    var v = tern();
    while (toks[p] === ',') { p++; v = tern(); }
    if (p < toks.length) throw new Error(s + ': syntax error in expression (error token is "' + toks.slice(p).join(' ') + '")');
    return v;
  };

  Session.prototype.execBash = function (line, capture) {
    var toks = lexBash(line);
    if (!toks.length) return { out: '', chunks: [] };
    return this.execItems(parseBash(toks), capture);
  };
  Session.prototype.execItems = function (items, capture) {
    var chunks = [], self = this, allOut = '', delay = 0, clear = false, exit = false;
    items.forEach(function (it) {
      if (self.loopCtl) return;
      if (it.sep === '&&' && self.lastCode !== 0) return;
      if (it.sep === '||' && self.lastCode === 0) return;
      var r = self.runPipeline(it.pipe, capture);
      r.errs.forEach(function (e) { if (e) chunks.push({ s: e, err: true }); });
      if (r.out) { chunks.push({ s: r.out, err: false }); allOut += r.out; }
      if (r.clear) { chunks = []; clear = true; }
      if (r.exit) exit = true;
      delay += r.delay || 0;
      self.lastCode = r.code;
    });
    return { chunks: chunks, out: allOut, delay: delay, clear: clear, exit: exit };
  };

  Session.prototype.runPipeline = function (pipe, capture) {
    var self = this, input = null, errs = [], res = { code: 0 }, delay = 0, clear = false, exit = false;
    for (var i = 0; i < pipe.length; i++) {
      var cmd = pipe[i], last = i === pipe.length - 1;
      var words = [], dbl = kwOf(cmd.words[0]) === '[[';
      cmd.words.forEach(function (w) { words.push.apply(words, self.expandWord(w, dbl)); });
      var assigns = {};
      while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]) && cmd.words.length) {
        var eq = words[0].indexOf('=');
        assigns[words[0].slice(0, eq)] = words[0].slice(eq + 1);
        words.shift();
      }
      var outFile = null, errFile = null, append = false, errAppend = false, merge = false, toErr = false, inErr = null;
      cmd.redirs.forEach(function (rd) {
        if (rd.op === '2>&1') { merge = true; return; }
        if (rd.op === '1>&2') { toErr = true; return; }
        var t = self.expandWord(rd.target, true).join(' ');
        if (rd.op === '<<<') { input = t + '\n'; return; }
        if (rd.op === '<') {
          var rf = self.readFile(t);
          if (rf.err) inErr = 'bash: ' + t + ': ' + rf.err + '\n'; else input = rf.text;
        } else if (rd.op === '>' || rd.op === '>>') { outFile = t; append = rd.op === '>>'; }
        else if (rd.op === '2>' || rd.op === '2>>') { errFile = t; errAppend = rd.op === '2>>'; }
        else if (rd.op === '&>') { outFile = t; merge = true; }
      });
      if (inErr) { errs.push(inErr); res = { out: '', code: 1 }; input = ''; continue; }
      if (!words.length && !cmd.compound) {
        Object.keys(assigns).forEach(function (k) { self.vars[k] = assigns[k]; });
        if (outFile) { var we0 = self.writePath(outFile, '', append); if (we0) errs.push('bash: ' + outFile + ': ' + we0 + '\n'); }
        res = { out: '', code: 0 };
        continue;
      }
      var tty = last && !outFile && !capture;
      var saved = {};
      Object.keys(assigns).forEach(function (k) { saved[k] = self.env[k]; self.env[k] = assigns[k]; });
      var r = cmd.compound ? self.runCompound(cmd.compound, input) : self.runCommand(words, { stdin: input, tty: tty, cols: self.cols });
      Object.keys(saved).forEach(function (k) { if (saved[k] == null) delete self.env[k]; else self.env[k] = saved[k]; });
      var out = r.out || '', err = r.err || '';
      if (err && !/\n$/.test(err)) err += '\n';
      if (merge) { out = out + err; err = ''; }
      if (toErr) { err = err + out; out = ''; }
      if (errFile) {
        var we = self.writePath(errFile, err, errAppend);
        if (we) errs.push('bash: ' + errFile + ': ' + we + '\n');
        err = '';
      }
      if (outFile) {
        var wo = self.writePath(outFile, out, append);
        if (wo) { errs.push('bash: ' + outFile + ': ' + wo + '\n'); r.code = 1; }
        out = '';
      }
      if (err) errs.push(err);
      delay += r.delay || 0;
      if (r.clear) clear = true;
      if (r.exit) exit = true;
      input = out;
      res = { out: out, code: r.code || 0 };
    }
    return { out: res.out || '', errs: errs, code: res.code, delay: delay, clear: clear, exit: exit };
  };

  Session.prototype.runCompound = function (c, stdin) {
    var self = this, out = '', err = '', guard = 0, savedIn = this.loopIn;
    if (stdin != null) this.loopIn = { lines: lines(stdin), pos: 0 };
    function list(items) {
      var r = self.execItems(items, true);
      r.chunks.forEach(function (ch) { if (ch.err) err += ch.s; else out += ch.s; });
      return self.lastCode;
    }
    function body(items) {
      self.loopDepth = (self.loopDepth || 0) + 1;
      try { list(items); } finally { self.loopDepth--; }
      var ctl = self.loopCtl; self.loopCtl = null;
      return ctl === 'break';
    }
    var code = 0;
    try {
      if (c.type === 'for') {
        var vals = [];
        if (c.words) c.words.forEach(function (w) { vals.push.apply(vals, self.expandWord(w)); });
        for (var k = 0; k < vals.length; k++) {
          self.vars[c.name] = vals[k];
          if (++guard > 20000) { err += 'Kestrel Terminal: loop stopped after 20000 iterations\n'; break; }
          if (body(c.body)) break;
        }
        code = vals.length ? self.lastCode : 0;
      } else if (c.type === 'while' || c.type === 'until') {
        for (;;) {
          var cc = list(c.cond);
          if ((cc === 0) !== (c.type === 'while')) break;
          if (++guard > 10000) { err += 'Kestrel Terminal: loop stopped after 10000 iterations (in a real shell this one would run forever; press Ctrl+C there)\n'; break; }
          if (body(c.body)) break;
        }
        code = 0;
      } else {
        var done = false;
        for (var a = 0; a < c.arms.length && !done; a++) {
          if (list(c.arms[a].cond) === 0) { list(c.arms[a].body); done = true; code = self.lastCode; }
        }
        if (!done) { if (c.els) { list(c.els); code = self.lastCode; } else code = 0; }
      }
    } finally { this.loopIn = savedIn; }
    return { out: out, err: err, code: code };
  };

  Session.prototype.findProgram = function (name) {
    var k = this.ps ? name.toLowerCase() : name;
    if (has(this.programs, k)) return this.programs[k];
    if (!this.ps && name.indexOf('/') >= 0) {
      var base = name.split('/').pop();
      if (has(this.programs, base)) {
        var r = this.lookup(name);
        if (!r.err) return this.programs[base];
      }
    }
    return null;
  };

  Session.prototype.runCommand = function (words, io) {
    var name = words[0], args = words.slice(1), self = this;
    io.sh = this;
    if (name === 'sudo') return this.sudo(args, io);
    var prog = this.findProgram(name);
    if (prog) return this.runProgram(name, prog, args, io);
    var base = name.indexOf('/') >= 0 ? name.split('/').pop() : name;
    var b = BASH[base];
    if (b && name.indexOf('/') >= 0) {
      var lr = this.lookup(name);
      if (lr.err) return R('', 'bash: ' + name + ': ' + lr.err, 127);
    }
    if (b) {
      if (args[0] === '--help' && b.usage) return R('Usage: ' + b.usage + '\n' + (b.desc ? b.desc + '\n' : '') + (b.flags ? 'Supported here: ' + b.flags + '\n' : ''));
      try { return b.fn(args, io, this); }
      catch (e) { return R('', base + ': ' + (e && e.message ? e.message : 'error'), 2); }
    }
    if (name.indexOf('/') >= 0) {
      var r = this.lookup(name);
      if (r.err) return R('', 'bash: ' + name + ': ' + r.err, 127);
      if (r.node.type === 'd') return R('', 'bash: ' + name + ': Is a directory', 126);
      if (!(r.node.mode & 73)) return R('', 'bash: ' + name + ': Permission denied', 126);
      return R('', 'bash: ' + name + ': running programs from the evidence is disabled in Kestrel Terminal.\nExamine it instead: file, stat, strings, sha256sum.', 126);
    }
    if (has(APT_ONLY, name)) return R('', "Command '" + name + "' not found, but can be installed with:\n\nsudo apt install " + APT_ONLY[name] + '\n\nKestrel Terminal: nothing can be installed in this lab. ' + (name === 'jq' ? 'For JSON, use Kestrel JSON Query (Tools).' : 'Type help to see the commands this lab supports.'), 127);
    if (has(LINUX_KNOWN, name)) return R('', name + ': not simulated on this host in Kestrel Terminal (a real Ubuntu system has it). Type help to see the commands this lab supports.', 127);
    return R('', name + ': command not found', 127);
  };
  var APT_ONLY = { jq: 'jq', tshark: 'tshark', tcpdump: 'tcpdump', zeek: 'zeek', yara: 'yara', nmap: 'nmap', whois: 'whois', dig: 'bind9-dnsutils', nslookup: 'bind9-dnsutils', python: 'python3', exiftool: 'libimage-exiftool-perl', binwalk: 'binwalk', '7z': 'p7zip-full', unzip: 'unzip', zip: 'zip' };
  var LINUX_KNOWN = {};
  'ps ss netstat lsof top htop uptime du df free ip ifconfig systemctl service kill pkill pgrep comm join od gzip gunzip zcat zgrep tar vi vim nano w who last lastb lastlog crontab journalctl ausearch aureport dpkg apt apt-get curl wget nc ncat ssh scp ping traceroute host python3 perl chmod chown ln readlink realpath split shuf fold expand watch timeout locate updatedb ldd objdump readelf getent passwd useradd usermod mount lsblk dmesg'.split(' ').forEach(function (k) { LINUX_KNOWN[k] = 1; });

  Session.prototype.sudo = function (args, io) {
    var cfg = this.sc.sudo;
    if (this.user.uid === 0) {
      if (!args.length) return R('', 'usage: sudo command');
      return this.runCommand(args.filter(function (a, i) { return !(i === 0 && /^-[EHn]$/.test(a)); }), io);
    }
    if (!cfg) return R('', '[sudo] password for ' + this.user.name + ': \nSorry, ' + this.user.name + ' may not run sudo on ' + (this.sc.hostname || 'localhost') + '.', 1);
    var a = args.slice();
    while (a.length && /^-[EHnkSb]$/.test(a[0])) a.shift();
    if (!a.length) return R('', 'usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABknS] [-g group] [-h host] [-p prompt] [-u user]\nusage: sudo -l [-ABknS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command]\nusage: sudo [-ABbEHknPS] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i|-s] [<command>]', 1);
    if (a[0] === '-l' || a[0] === '-ll') {
      return R('Matching Defaults entries for ' + this.user.name + ' on ' + (this.sc.hostname || 'localhost') + ':\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\nUser ' + this.user.name + ' may run the following commands on ' + (this.sc.hostname || 'localhost') + ':\n    ' + (cfg.rule || '(ALL) NOPASSWD: ALL') + '\n');
    }
    if (a[0] === '-i' || a[0] === '-s' || a[0] === 'su' || a[0] === 'bash' || a[0] === '/bin/bash' || a[0] === 'sh' || (a[0] === 'su' && a[1] === '-')) {
      this.pushUser('root', a[0] === '-i' || (a[0] === 'su' && a[1] === '-'));
      return R('');
    }
    if (a[0] === '-u') {
      var who = a[1];
      if (!this.users[who]) return R('', 'sudo: unknown user ' + who, 1);
      a = a.slice(2);
      var prevU = this.user;
      this.user = this.mkUser(who);
      var r0 = a.length ? this.runCommand(a, io) : R('');
      this.user = prevU;
      return r0;
    }
    var prev = this.user;
    this.user = this.mkUser('root');
    var r;
    try { r = this.runCommand(a, io); } finally { this.user = prev; }
    if (r && r.code === 127 && /command not found/.test(r.err)) r.err = 'sudo: ' + a[0] + ': command not found';
    return r;
  };
  Session.prototype.pushUser = function (name, login) {
    this.userStack.push({ user: this.user, cwd: this.cwd.slice(), env: { HOME: this.env.HOME, USER: this.env.USER, LOGNAME: this.env.LOGNAME } });
    this.user = this.mkUser(name);
    this.env.USER = this.env.LOGNAME = name;
    if (login) { this.env.HOME = this.users[name].home; this.cwd = this.fs.split(this.users[name].home, [], []); }
  };

  Session.prototype.runProgram = function (name, prog, args, io) {
    var self = this;
    if (prog.root && !this.isRoot()) return R('', prog.rootMessage || (name + ': you must be root to run this command (try: sudo ' + name + ')'), 1);
    var ctx = this.progCtx(name, args, io);
    var r;
    if (typeof prog.fn === 'function') r = prog.fn(args, ctx);
    else if (prog.engine && ENGINES[prog.engine]) r = ENGINES[prog.engine](args, ctx, prog);
    else if (prog.alias) return this.runCommand([prog.alias].concat(args), io);
    else r = this.matchCases(name, prog, args, ctx);
    if (r == null) r = '';
    if (typeof r === 'string') r = { out: r };
    if (Array.isArray(r)) r = { out: joinLines(r) };
    if (r.out && typeof r.out !== 'string') r.out = Array.isArray(r.out) ? joinLines(r.out) : String(r.out);
    if (r.out && !/\n$/.test(r.out)) r.out += '\n';
    if (r.delay == null) r.delay = prog.delay || 0;
    if (r.code == null) r.code = r.err ? 1 : 0;
    return r;
  };
  Session.prototype.progCtx = function (name, args, io) {
    var self = this;
    return {
      name: name, args: args, stdin: io.stdin, tty: io.tty, sh: this, sc: this.sc, data: this.sc.data || {},
      user: this.user, isRoot: this.isRoot(), now: function () { return self.now(); },
      cwd: function () { return self.cwdStr(); },
      read: function (p) { var r = self.readFile(p); return r.err ? null : r.text; },
      readRaw: function (p) { var w = self.fs.walk(self.resolve(p), true); return w.err || w.node.type !== 'f' ? null : self.fileText(w.node); },
      exists: function (p) { return !self.lookup(p).err; },
      write: function (p, text, opt) {
        var e = self.writePath(p, text, false);
        if (!e && opt) { var w = self.fs.walk(self.resolve(p), true); if (!w.err) { ['sha256', 'md5', 'sha1', 'size', 'fileType', 'strings'].forEach(function (k) { if (opt[k] != null) w.node[k] = opt[k]; }); if (opt.binary) w.node.binary = true; } }
        return e;
      },
      resolve: function (p) { return self.fs.str(self.resolve(p)); },
      isWritable: function (p) { return self.fs.isWritable(self.resolve(p)); },
      table: function (rows, cols, opt) { return textTable(rows, cols, opt); },
      fmtTime: function (ms, fmt) { return strftime(fmt || '%Y-%m-%d %H:%M:%S', ms, self.off, self.tz); },
      parseTime: parseTime, sprintf: sprintf, getopt: getopt, pad: padR, padL: padL, lines: lines, sha256: sha256, fakeHex: fakeHex
    };
  };
  function normFlags(s) {
    return String(s).trim().split(/\s+/).map(function (t) { return /^-[a-zA-Z]{2,}$/.test(t) ? '-' + t.slice(1).split('').sort().join('') : t; }).join(' ');
  }
  Session.prototype.matchCases = function (name, prog, args, ctx) {
    var a = args.join(' ').replace(/\s+/g, ' ').trim(), cases = prog.cases || [], self = this;
    var sortF = prog.sortFlags !== false && !this.ps;
    var an = sortF ? normFlags(a) : a;
    for (var i = 0; i < cases.length; i++) {
      var c = cases[i], ok = false;
      if (c.args != null) {
        var list = Array.isArray(c.args) ? c.args : [c.args];
        ok = list.some(function (x) {
          x = String(x).replace(/\s+/g, ' ').trim();
          if (self.ps) return x.toLowerCase() === a.toLowerCase();
          return x === a || (sortF && normFlags(x) === an);
        });
      }
      if (!ok && c.match != null) {
        var re = c.match instanceof RegExp ? c.match : new RegExp(c.match, this.ps ? 'i' : '');
        ok = re.test(a);
      }
      if (!ok && c.any) ok = true;
      if (!ok) continue;
      if (c.root && !this.isRoot()) return { err: c.rootMessage || (name + ': permission denied (try: sudo ' + name + ' ' + a + ')'), code: 1 };
      var out;
      if (typeof c.run === 'function') return c.run(args, ctx);
      if (c.file) { var t = ctx.readRaw(c.file); out = t == null ? '' : t; }
      else if (c.rows) return { rows: c.rows, columns: c.columns, out: this.ps ? null : textTable(c.rows, c.columns), delay: c.delay };
      else out = Array.isArray(c.out) ? joinLines(c.out) : str(c.out);
      return { out: out, err: c.err ? (Array.isArray(c.err) ? c.err.join('\n') : c.err) : '', code: c.code != null ? c.code : (c.err && !c.out ? 1 : 0), delay: c.delay };
    }
    if (!a && prog.noArgs != null) return { out: Array.isArray(prog.noArgs) ? joinLines(prog.noArgs) : prog.noArgs };
    var tries = cases.filter(function (c) { return c.args != null && !c.hide; }).map(function (c) { return name + (Array.isArray(c.args) ? (c.args[0] ? ' ' + c.args[0] : '') : (c.args ? ' ' + c.args : '')); });
    var msg = prog.unsupported || (name + ': that option or argument is not available in this lab.');
    if (tries.length) msg += '\nTry: ' + tries.slice(0, 8).join('   ');
    else if (prog.usage) msg += '\nUsage: ' + prog.usage;
    return { err: msg, code: 2 };
  };

  function textTable(rows, cols, opt) {
    opt = opt || {};
    if (!rows || !rows.length) return '';
    cols = cols || Object.keys(rows[0]);
    var w = cols.map(function (c) { return String(c).length; });
    rows.forEach(function (r) { cols.forEach(function (c, i) { w[i] = Math.max(w[i], str(r[c]).length); }); });
    var gap = opt.gap || '  ';
    var out = [cols.map(function (c, i) { return i === cols.length - 1 ? c : padR(c, w[i]); }).join(gap)];
    rows.forEach(function (r) { out.push(cols.map(function (c, i) { return i === cols.length - 1 ? str(r[c]) : padR(str(r[c]), w[i]); }).join(gap)); });
    return joinLines(out);
  }

  var BASH = {};
  var BASH_EXTERNAL = ['ls', 'cat', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'wc', 'sort', 'uniq', 'cut', 'awk', 'gawk', 'mawk', 'sed', 'tr', 'find', 'file', 'stat', 'sha256sum', 'sha1sum', 'md5sum', 'strings', 'base64', 'echo', 'printf', 'less', 'more', 'whoami', 'id', 'groups', 'hostname', 'date', 'uname', 'env', 'printenv', 'which', 'column', 'xargs', 'tee', 'clear', 'true', 'false', 'sleep', 'touch', 'mkdir', 'rm', 'cp', 'mv', 'zeek-cut', 'xxd', 'hexdump', 'basename', 'dirname', 'seq', 'rev', 'nl', 'sudo', 'su', 'man', 'bash', 'sh', 'dash', 'pwd', 'tac', 'paste', 'diff', 'test', 'sha512sum', 'sha384sum'];
  var CATS = ['Navigation and files', 'Reading files', 'Searching and text', 'Hashes, encoding and file types', 'Session and system'];
  function def(name, cat, usage, desc, flags, fn) { BASH[name] = { name: name, cat: cat, usage: usage, desc: desc, flags: flags, fn: fn }; }
  function bad(g, name) {
    if (g.help) return R('Usage: ' + BASH[name].usage + '\n' + BASH[name].desc + '\nSupported here: ' + BASH[name].flags + '\n');
    if (g.invalid) return R('', g.err + "\nTry '" + name + " --help' for more information.", INVALID_CODE[name] || 1);
    return R('', g.err + '\nKestrel Terminal supports: ' + BASH[name].usage + (BASH[name].flags ? '  (' + BASH[name].flags + ')' : ''), 2);
  }
  function eachInput(sh, name, files, io, fn) {
    var errs = [];
    if (!files.length) files = ['-'];
    files.forEach(function (f) {
      if (f === '-') { fn(io.stdin == null ? '' : io.stdin, '(standard input)', null, f); return; }
      var r = sh.readFile(f);
      if (r.err) { errs.push(name + ': ' + f + ': ' + r.err); return; }
      fn(r.text, f, r.node, f);
    });
    return errs;
  }
  function errJoin(errs) { return errs.length ? errs.join('\n') + '\n' : ''; }

  function lsColor(n, sh) {
    if (n.type === 'd') return (n.mode & 512) && (n.mode & 2) ? '30;42' : (n.mode & 2) ? '34;42' : '01;34';
    if (n.type === 'l') return '01;36';
    if (n.mode & 2048) return '37;41';
    if (n.mode & 1024) return '30;43';
    if (n.mode & 73) return '01;32';
    if (/\.(tgz|tar|gz|zip|7z|bz2|xz|deb|rpm)$/i.test(n.name)) return '01;31';
    if (/\.(jpg|jpeg|png|gif|svg|bmp)$/i.test(n.name)) return '01;35';
    return null;
  }
  function lsDate(ms, now, off) {
    var p = tparts(ms, off);
    var recent = Math.abs(now - ms) < 182 * 864e5;
    return MON[p.M] + ' ' + padL(p.D, 2) + ' ' + (recent ? two(p.h) + ':' + two(p.m) : ' ' + p.Y);
  }

  def('pwd', 0, 'pwd', 'Print the current directory.', '', function (a, io, sh) { return R(sh.cwdStr() + '\n'); });
  def('cd', 0, 'cd [DIR]', 'Change the current directory. cd - goes back, cd alone goes home.', 'cd -, cd ~', function (a, io, sh) {
    if (a.length > 1) return R('', 'bash: cd: too many arguments', 1);
    var t = a[0], out = '';
    if (t == null || t === '') t = sh.home;
    if (t === '-') { t = sh.fs.str(sh.oldpwd); out = t + '\n'; }
    var r = sh.lookup(t);
    if (r.err) return R('', 'bash: cd: ' + a[0] + ': ' + r.err, 1);
    if (r.node.type !== 'd') return R('', 'bash: cd: ' + a[0] + ': Not a directory', 1);
    if (!sh.fs.can(r.node, sh.user, 1)) return R('', 'bash: cd: ' + a[0] + ': Permission denied', 1);
    sh.oldpwd = sh.cwd; sh.cwd = sh.resolve(t);
    return R(out);
  });
  function lsRun(a, io, sh, extra) {
    var g = getopt('ls', extra.concat(a), { f: 'lahtrRS1dAiFnCG', l: { all: 'a', 'almost-all': 'A', 'human-readable': 'h', recursive: 'R', directory: 'd', inode: 'i', reverse: 'r', classify: 'F', 'numeric-uid-gid': 'n', color: '', 'group-directories-first': '' } });
    if (g.err || g.help) return bad(g, 'ls');
    var o = g.o, fs = sh.fs, now = sh.now(), errs = [], code = 0, col = io.tty;
    if (o.n) o.l = true;
    var targets = g.rest.length ? g.rest : ['.'];
    var files = [], dirs = [];
    targets.forEach(function (t) {
      var r = sh.lookup(t, true);
      if (r.err) { errs.push("ls: cannot access '" + t + "': " + r.err); code = 2; return; }
      var n = r.node;
      if (n.type === 'l' && !o.l && !o.d) { var f = sh.lookup(t); if (!f.err) n = f.node; }
      if (n.type === 'd' && !o.d) dirs.push({ name: t, node: n, segs: r.segs });
      else files.push({ name: t, node: n });
    });
    function sortE(list) {
      list.sort(function (x, y) {
        if (o.t) { var d = y.node.mtime - x.node.mtime; if (d) return d; }
        if (o.S) { var s = fs.size(y.node) - fs.size(x.node); if (s) return s; }
        return fs.cmpName(x.name, y.name);
      });
      if (o.r) list.reverse();
      return list;
    }
    function nameOf(e) {
      var nm = e.name, n = e.node, c = col ? lsColor(n, sh) : null;
      var s = c ? ESC + c + 'm' + nm + ESC + '0m' : nm;
      if (o.F) s += n.type === 'd' ? '/' : n.type === 'l' ? '@' : (n.mode & 73) ? '*' : '';
      if (o.l && n.type === 'l') s += ' -> ' + n.target;
      return s;
    }
    function fmt(list, isDir) {
      if (!list.length) return isDir && o.l ? 'total 0\n' : '';
      if (o.l) {
        var rows = list.map(function (e) {
          var n = e.node;
          var links = n.type === 'd' ? 2 + Object.keys(n.children).filter(function (k) { return n.children[k].type === 'd'; }).length : 1;
          var sz = fs.size(n);
          return [o.i ? String(n.inode) : null, modeStr(n), String(n.links || links), o.n ? String(sh.uidOf(n.owner)) : n.owner, o.n ? String(sh.gidOf(n.group)) : n.group, o.h ? human(sz) : String(sz), lsDate(n.mtime, now, sh.off), nameOf(e)];
        });
        var w = [0, 0, 0, 0, 0, 0];
        rows.forEach(function (r) { for (var i = 0; i < 6; i++) w[i] = Math.max(w[i], str(r[i]).length); });
        var tot = 0;
        list.forEach(function (e) { if (e.name !== '.' && e.name !== '..' || true) tot += e.node.type === 'd' ? 4 : Math.ceil(fs.size(e.node) / 4096) * 4; });
        var out = isDir ? ['total ' + (o.h ? human(tot * 1024) : tot)] : [];
        rows.forEach(function (r) {
          out.push((o.i ? padL(r[0], w[0]) + ' ' : '') + r[1] + ' ' + padL(r[2], w[2]) + ' ' + padR(r[3], w[3]) + ' ' + padR(r[4], w[4]) + ' ' + padL(r[5], w[5]) + ' ' + r[6] + ' ' + r[7]);
        });
        return joinLines(out);
      }
      var names = list.map(function (e) { return { raw: (o.i ? e.node.inode + ' ' : '') + e.name + (o.F ? 'x' : ''), s: (o.i ? e.node.inode + ' ' : '') + nameOf(e) }; });
      if (!io.tty || o['1']) return joinLines(names.map(function (x) { return x.s; }));
      var cols = io.cols || 120, n = names.length, best = 1;
      for (var nc = Math.min(n, 12); nc >= 1; nc--) {
        var rowsN = Math.ceil(n / nc), total = 0, ok = true;
        for (var c = 0; c < nc; c++) {
          var mw = 0;
          for (var r = 0; r < rowsN; r++) { var idx = c * rowsN + r; if (idx < n) mw = Math.max(mw, names[idx].raw.length); }
          total += mw + (c < nc - 1 ? 2 : 0);
        }
        if (total <= cols) { best = nc; ok = true; break; }
      }
      var rowsB = Math.ceil(n / best), widths = [];
      for (var c2 = 0; c2 < best; c2++) { var m = 0; for (var r2 = 0; r2 < rowsB; r2++) { var ix = c2 * rowsB + r2; if (ix < n) m = Math.max(m, names[ix].raw.length); } widths.push(m); }
      var outl = [];
      for (var r3 = 0; r3 < rowsB; r3++) {
        var line = '';
        for (var c3 = 0; c3 < best; c3++) {
          var i3 = c3 * rowsB + r3;
          if (i3 >= n) continue;
          var nx = (c3 + 1) * rowsB + r3 < n;
          line += names[i3].s + (nx ? rep(' ', widths[c3] - names[i3].raw.length + 2) : '');
        }
        outl.push(line);
      }
      return joinLines(outl);
    }
    var parts = [];
    var fo = fmt(sortE(files), false);
    if (fo) parts.push(fo);
    var showHead = dirs.length + files.length > 1 || o.R;
    function listDir(d, label) {
      if (!fs.can(d.node, sh.user, 4)) { errs.push("ls: cannot open directory '" + label + "': Permission denied"); code = 2; return; }
      var kids = fs.list(d.node).filter(function (c) { return o.a || o.A || c.name[0] !== '.'; }).map(function (c) { return { name: c.name, node: c }; });
      kids = sortE(kids);
      if (o.a) {
        var par = fs.walk(d.segs.slice(0, -1)).node || d.node;
        kids = [{ name: '.', node: d.node }, { name: '..', node: par }].concat(kids);
      }
      parts.push((showHead ? label + ':\n' : '') + fmt(kids, true));
      if (o.R) kids.forEach(function (k) {
        if (k.name === '.' || k.name === '..' || k.node.type !== 'd') return;
        listDir({ node: k.node, segs: d.segs.concat(k.name) }, label.replace(/\/$/, '') + '/' + k.name);
      });
    }
    sortE(dirs).forEach(function (d) { listDir(d, d.name); });
    return R(parts.join('\n'), errJoin(errs), code);
  }
  def('ls', 0, 'ls [-lahtrRS1dAiF] [FILE...]', 'List directory contents. -l long format, -a include hidden files, -h human sizes, -t newest first, -R recursive.', '-l -a -A -h -t -r -R -S -1 -d -i -F -n', function (a, io, sh) { return lsRun(a, io, sh, []); });
  def('ll', 0, 'll [FILE...]', 'Alias for ls -alF.', '', function (a, io, sh) { return lsRun(a, io, sh, ['-alF']); });
  def('la', 0, 'la [FILE...]', 'Alias for ls -A.', '', function (a, io, sh) { return lsRun(a, io, sh, ['-A']); });

  def('cat', 1, 'cat [-n] [FILE...]', 'Print files (or standard input).', '-n', function (a, io, sh) {
    var g = getopt('cat', a, { f: 'nAvEsb' });
    if (g.err || g.help) return bad(g, 'cat');
    var out = '';
    var errs = eachInput(sh, 'cat', g.rest, io, function (t) { out += t; });
    if (g.o.n || g.o.b) { var k = 0; out = joinLines(lines(out).map(function (l) { return (g.o.b && !l) ? l : padL(++k, 6) + '\t' + l; })); }
    if (g.o.A || g.o.E) out = joinLines(lines(out).map(function (l) { return l.replace(/\t/g, g.o.A ? '^I' : '\t') + '$'; }));
    return R(out, errJoin(errs), errs.length ? 1 : 0);
  });
  def('less', 1, 'less FILE', 'Page through a file. Here it prints the whole file; scroll the terminal.', '', function (a, io, sh) { return BASH.cat.fn(a.filter(function (x) { return x[0] !== '-' || x === '-'; }), io, sh); });
  def('more', 1, 'more FILE', 'Same as less here.', '', function (a, io, sh) { return BASH.cat.fn(a.filter(function (x) { return x[0] !== '-' || x === '-'; }), io, sh); });
  function headTail(isHead) {
    var nm = isHead ? 'head' : 'tail';
    return function (a, io, sh) {
      var g = getopt(nm, a, { f: 'qvfF', v: 'nc', num: 'n', l: { lines: 'n', bytes: 'c', quiet: 'q', follow: 'f' } });
      if (g.err || g.help) return bad(g, nm);
      if (g.o.f || g.o.F) return R('', 'tail: -f follows a file as it grows. The evidence in this lab is a static copy, so use tail -n instead.', 1);
      var n = g.o.n != null ? String(g.o.n) : '10', fromStart = false, byBytes = g.o.c != null;
      if (byBytes) n = String(g.o.c);
      if (n[0] === '+') { fromStart = true; n = n.slice(1); }
      var neg = n[0] === '-'; if (neg) n = n.slice(1);
      if (!/^\d+$/.test(n)) return R('', nm + ": invalid number of lines: '" + (g.o.n || g.o.c) + "'", 1);
      var k = +n, out = [], multi = g.rest.length > 1 && !g.o.q;
      var errs = eachInput(sh, nm, g.rest, io, function (t, name) {
        var res;
        if (byBytes) res = isHead ? (neg ? t.slice(0, Math.max(0, t.length - k)) : t.slice(0, k)) : (fromStart ? t.slice(Math.max(0, k - 1)) : t.slice(Math.max(0, t.length - k)));
        else {
          var L = lines(t);
          var sel = isHead ? (neg ? L.slice(0, Math.max(0, L.length - k)) : L.slice(0, k)) : (fromStart ? L.slice(Math.max(0, k - 1)) : (k === 0 ? [] : L.slice(-k)));
          res = joinLines(sel);
        }
        out.push((multi ? (out.length ? '\n' : '') + '==> ' + name + ' <==\n' : '') + res);
      });
      return R(out.join(''), errJoin(errs), errs.length ? 1 : 0);
    };
  }
  def('head', 1, 'head [-n N] [FILE...]', 'First lines of a file (10 by default). head -n 20, head -20, head -n -5 (all but the last 5).', '-n N, -N, -c N', headTail(true));
  def('tail', 1, 'tail [-n N] [FILE...]', 'Last lines of a file (10 by default). tail -n 20, tail -n +100 (from line 100).', '-n N, -N, -n +N, -c N', headTail(false));

  function grepRun(a, io, sh, mode) {
    var g = getopt('grep', a, { f: 'ivcnEFrRolLhHwxqsaPIzZbU', v: 'meABCf12', m: 'e12', l: { 'ignore-case': 'i', 'invert-match': 'v', count: 'c', 'line-number': 'n', 'extended-regexp': 'E', 'fixed-strings': 'F', 'perl-regexp': 'P', recursive: 'r', 'dereference-recursive': 'R', 'only-matching': 'o', 'files-with-matches': 'l', 'files-without-match': 'L', 'no-filename': 'h', 'with-filename': 'H', 'word-regexp': 'w', 'line-regexp': 'x', quiet: 'q', silent: 'q', 'no-messages': 's', 'max-count': 'm', regexp: 'e', 'after-context': 'A', 'before-context': 'B', context: 'C', color: '', colour: '', text: 'a', include: '1', exclude: '2', 'binary-files': '', file: 'f' } });
    if (g.err || g.help) return bad(g, 'grep');
    var o = g.o, rest = g.rest.slice();
    if (mode === 'E') o.E = true; if (mode === 'F') o.F = true;
    var pats = o.e ? o.e.slice() : [];
    if (o.f) { var pf = sh.readFile(o.f); if (pf.err) return R('', 'grep: ' + o.f + ': ' + pf.err, 2); pats = pats.concat(lines(pf.text)); }
    if (!pats.length) { if (!rest.length) return R('', 'Usage: grep [OPTION]... PATTERNS [FILE]...\nTry \'grep --help\' for more information.', 2); pats = String(rest.shift()).split('\n'); }
    var src;
    try {
      src = pats.map(function (p) { return '(?:' + (o.F ? reEsc(p) : (o.E || o.P) ? (o.P ? p : ere2js(p)) : bre2js(p)) + ')'; }).join('|');
      if (o.w) src = '(?<![A-Za-z0-9_])(?:' + src + ')(?![A-Za-z0-9_])';
      if (o.x) src = '^(?:' + src + ')$';
      new RegExp(src);
    } catch (e) { return R('', 'grep: ' + (e.message && /Unmatched/.test(e.message) ? e.message : 'invalid regular expression: ' + pats.join(' ')), 2); }
    var re = new RegExp(src, o.i ? 'i' : ''), reg = new RegExp(src, 'g' + (o.i ? 'i' : ''));
    var A = +(o.A || o.C || 0), B = +(o.B || o.C || 0), maxc = o.m != null ? +o.m : Infinity;
    var recursive = o.r || o.R, errs = [], targets = [];
    var inc = o['1'] ? o['1'].map(function (x) { return globToRe(x, false, true); }) : null, exc = o['2'] ? o['2'].map(function (x) { return globToRe(x, false, true); }) : null;
    function walkDir(node, label) {
      if (!sh.fs.can(node, sh.user, 4) || !sh.fs.can(node, sh.user, 1)) { errs.push('grep: ' + (label || '.') + ': Permission denied'); return; }
      sh.fs.list(node).forEach(function (c) {
        var p = label ? (label.replace(/\/$/, '') + '/' + c.name) : c.name;
        if (c.type === 'd') walkDir(c, p);
        else if (c.type === 'f') {
          if (inc && !inc.some(function (r) { return r.test(c.name); })) return;
          if (exc && exc.some(function (r) { return r.test(c.name); })) return;
          targets.push({ name: p, node: c });
        }
      });
    }
    if (recursive && !rest.length) { var cwdN = sh.fs.walk(sh.cwd, true).node; walkDir(cwdN, ''); }
    else if (!rest.length) targets.push({ name: '(standard input)', stdin: true });
    rest.forEach(function (f) {
      if (f === '-') { targets.push({ name: '(standard input)', stdin: true }); return; }
      var r = sh.lookup(f);
      if (r.err) { errs.push('grep: ' + f + ': ' + r.err); return; }
      if (r.node.type === 'd') { if (recursive) walkDir(r.node, f); else errs.push('grep: ' + f + ': Is a directory'); return; }
      targets.push({ name: f, node: r.node });
    });
    var multi = (targets.length > 1 || recursive) && !o.h || o.H;
    var col = io.tty, out = [], any = false;
    function C(c, s) { return col ? ESC + c + 'm' + s + ESC + '0m' + (c === '35' || c === '32' || c === '36' ? '' : '') : s; }
    function hl(line) { return col ? line.replace(reg, function (m) { return m ? ESC + '01;31m' + m + ESC + '0m' : m; }) : line; }
    targets.forEach(function (t) {
      var text;
      if (t.stdin) text = io.stdin == null ? '' : io.stdin;
      else {
        if (!sh.fs.can(t.node, sh.user, 4)) { errs.push('grep: ' + t.name + ': Permission denied'); return; }
        text = sh.fileText(t.node);
      }
      var L = lines(text), count = 0, binary = !o.a && text.indexOf('\x00') >= 0;
      var pre = function (i, sep) { return (multi ? C('35', t.name) + C('36', sep) : '') + (o.n ? C('32', String(i + 1)) + C('36', sep) : ''); };
      var lastOut = -1, after = 0, selected = [];
      for (var i = 0; i < L.length && count < maxc; i++) {
        var ln = L[i], m = re.test(ln);
        if (o.v) m = !m;
        if (m) { selected.push(i); count++; }
      }
      if (count) any = true;
      if (o.q) return;
      if (o.l) { if (count) out.push(C('35', t.name)); return; }
      if (o.L) { if (!count) out.push(C('35', t.name)); return; }
      if (o.c) { out.push((multi ? C('35', t.name) + C('36', ':') : '') + count); return; }
      if (binary) { if (count) out.push('Binary file ' + t.name + ' matches'); return; }
      var sel = {};
      selected.forEach(function (i) { sel[i] = true; });
      selected.forEach(function (i) {
        if (o.o) {
          if (o.v) return;
          var mm, rg = new RegExp(src, 'g' + (o.i ? 'i' : ''));
          while ((mm = rg.exec(L[i]))) { if (!mm[0]) { rg.lastIndex++; continue; } out.push(pre(i, ':') + (col ? ESC + '01;31m' + mm[0] + ESC + '0m' : mm[0])); }
          return;
        }
        if (A || B) {
          var from = Math.max(lastOut + 1, i - B);
          if (lastOut >= 0 && from > lastOut + 1) out.push(C('36', '--'));
          for (var j = from; j < i; j++) out.push(pre(j, '-') + L[j]);
        }
        out.push(pre(i, ':') + (o.v ? L[i] : hl(L[i])));
        lastOut = i;
        if (A) {
          for (var k = i + 1; k <= i + A && k < L.length; k++) {
            if (sel[k]) break;
            out.push(pre(k, '-') + L[k]); lastOut = k;
          }
        }
      });
    });
    var err = o.s ? '' : errJoin(errs);
    return R(joinLines(out), err, errs.length && !(o.q && any) ? 2 : any ? 0 : 1);
  }
  def('grep', 2, 'grep [OPTIONS] PATTERN [FILE...]', 'Print lines matching a pattern (basic regex; -E for extended regex, -F for fixed strings).', '-i -v -c -n -E -F -P -r -R -o -l -L -h -H -w -x -q -s -m N -e PAT -f FILE -A N -B N -C N --include=GLOB --exclude=GLOB', function (a, io, sh) { return grepRun(a, io, sh); });
  def('egrep', 2, 'egrep PATTERN [FILE...]', 'Same as grep -E.', '', function (a, io, sh) { return grepRun(a, io, sh, 'E'); });
  def('fgrep', 2, 'fgrep STRING [FILE...]', 'Same as grep -F.', '', function (a, io, sh) { return grepRun(a, io, sh, 'F'); });

  def('wc', 2, 'wc [-lwcm] [FILE...]', 'Count lines, words and bytes.', '-l -w -c -m', function (a, io, sh) {
    var g = getopt('wc', a, { f: 'lwcmL', l: { lines: 'l', words: 'w', bytes: 'c', chars: 'm' } });
    if (g.err || g.help) return bad(g, 'wc');
    var o = g.o; if (!o.l && !o.w && !o.c && !o.m && !o.L) o.l = o.w = o.c = true;
    var rows = [], tot = [0, 0, 0, 0, 0];
    var errs = eachInput(sh, 'wc', g.rest, io, function (t, name, node, f) {
      var v = [(t.match(/\n/g) || []).length, (t.match(/\S+/g) || []).length, t.length, utf8(t).length, Math.max.apply(null, [0].concat(lines(t).map(function (l) { return l.length; })))];
      for (var i = 0; i < 5; i++) tot[i] = i === 4 ? Math.max(tot[i], v[i]) : tot[i] + v[i];
      rows.push({ v: v, name: f === '-' ? '' : f });
    });
    if (rows.length > 1) rows.push({ v: tot, name: 'total' });
    var pick = function (v) { var r = []; if (o.l) r.push(v[0]); if (o.w) r.push(v[1]); if (o.m) r.push(v[2]); if (o.c) r.push(v[3]); if (o.L) r.push(v[4]); return r; };
    var fromStdin = !g.rest.length || (g.rest.length === 1 && g.rest[0] === '-');
    var nsel = pick(tot).length, width;
    if (fromStdin) width = nsel === 1 ? 0 : 7;
    else width = nsel === 1 && rows.length === 1 ? 0 : String(Math.max.apply(null, [1].concat(rows.map(function (r) { return Math.max.apply(null, pick(r.v)); })))).length;
    var out = rows.map(function (r) { return pick(r.v).map(function (x) { return padL(x, width); }).join(' ') + (r.name ? ' ' + r.name : ''); });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });

  function splitFields(line, sep) {
    if (sep != null) return line.split(sep);
    var t = line.replace(/^\s+/, '');
    return t ? t.split(/\s+/) : [];
  }
  function humanVal(s) {
    var m = /^\s*([-+]?\d*\.?\d+)\s*([KMGTPE])?/i.exec(s);
    if (!m) return 0;
    var mult = { K: 1, M: 2, G: 3, T: 4, P: 5, E: 6 }[String(m[2] || '').toUpperCase()] || 0;
    return parseFloat(m[1]) * Math.pow(1024, mult);
  }
  function verCmp(a, b) {
    var x = a.match(/\d+|\D+/g) || [], y = b.match(/\d+|\D+/g) || [];
    for (var i = 0; i < Math.max(x.length, y.length); i++) {
      if (x[i] == null) return -1; if (y[i] == null) return 1;
      if (/^\d/.test(x[i]) && /^\d/.test(y[i])) { var d = +x[i] - +y[i]; if (d) return d; }
      else if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
    }
    return 0;
  }
  def('sort', 2, 'sort [-nrufhV] [-t SEP] [-k KEY] [FILE...]', 'Sort lines. -n numeric, -r reverse, -u unique, -k2,2 sort by field 2, -t: field separator.', '-n -r -u -f -h -V -s -t SEP -k F[,F][nr] -o FILE', function (a, io, sh) {
    var g = getopt('sort', a, { f: 'nrufhVsbcM', v: 'kto', m: 'k', l: { numeric: 'n', 'numeric-sort': 'n', reverse: 'r', unique: 'u', 'ignore-case': 'f', 'human-numeric-sort': 'h', 'version-sort': 'V', key: 'k', 'field-separator': 't', output: 'o', stable: 's' } });
    if (g.err || g.help) return bad(g, 'sort');
    var o = g.o, sep = o.t != null ? unescapeC(o.t) : null;
    if (sep === '') sep = null;
    var keys = (o.k || []).map(function (k) {
      var m = /^(\d+)(?:\.(\d+))?([a-zA-Z]*)(?:,(\d+)(?:\.(\d+))?([a-zA-Z]*))?$/.exec(k);
      if (!m) throw new Error("invalid key '" + k + "'");
      var fl = (m[3] || '') + (m[6] || '');
      return { s: +m[1], e: m[4] ? +m[4] : null, n: /n/.test(fl), r: /r/.test(fl), h: /h/.test(fl), f: /f/.test(fl), V: /V/.test(fl), g: !fl };
    });
    var all = '';
    var errs = eachInput(sh, 'sort', g.rest, io, function (t) { all += t && !/\n$/.test(t) ? t + '\n' : t; });
    var L = lines(all);
    function keyOf(line, k) {
      var f = splitFields(line, sep), e = k.e == null ? f.length : k.e;
      return f.slice(k.s - 1, e).join(sep != null ? sep : ' ');
    }
    function cmpVal(x, y, k) {
      var num = k.g ? o.n : k.n, hum = k.g ? o.h : k.h, fold = k.g ? o.f : k.f, ver = k.g ? o.V : k.V;
      var d;
      if (num) d = toNum(x) - toNum(y);
      else if (hum) d = humanVal(x) - humanVal(y);
      else if (ver) d = verCmp(x, y);
      else { if (fold) { x = x.toUpperCase(); y = y.toUpperCase(); } d = x < y ? -1 : x > y ? 1 : 0; }
      var rv = k.g ? o.r : k.r;
      return rv ? -d : d;
    }
    var gk = { g: true };
    var idx = L.map(function (l, i) { return i; });
    idx.sort(function (i, j) {
      var x = L[i], y = L[j], d;
      if (keys.length) {
        for (var q = 0; q < keys.length; q++) { d = cmpVal(keyOf(x, keys[q]), keyOf(y, keys[q]), keys[q]); if (d) return d; }
      } else { d = cmpVal(x, y, gk); if (d) return d; }
      if (o.s || o.u) return i - j;
      d = x < y ? -1 : x > y ? 1 : 0;
      return (o.r ? -d : d) || i - j;
    });
    var outL = [], prev = null;
    idx.forEach(function (i) {
      var l = L[i];
      if (o.u) {
        var kk = keys.length ? keys.map(function (k) { return keyOf(l, k); }).join('\x01') : l;
        if (o.n && !keys.length) kk = String(toNum(l));
        if (o.f) kk = kk.toUpperCase();
        if (kk === prev) return;
        prev = kk;
      }
      outL.push(l);
    });
    if (o.c) {
      for (var z = 1; z < L.length; z++) if (L[z] !== outL[z]) return R('', 'sort: -:' + (z + 1) + ': disorder: ' + L[z], 1);
      return R('');
    }
    var out = joinLines(outL);
    if (o.o) { var we = sh.writePath(o.o, out); if (we) return R('', 'sort: cannot create ' + o.o + ': ' + we, 2); return R('', errJoin(errs)); }
    return R(out, errJoin(errs), errs.length ? 2 : 0);
  });
  def('uniq', 2, 'uniq [-c] [-d] [-u] [-i] [FILE]', 'Collapse adjacent duplicate lines (sort first). -c prefixes counts.', '-c -d -u -i -f N', function (a, io, sh) {
    var g = getopt('uniq', a, { f: 'cdui', v: 'fs', l: { count: 'c', repeated: 'd', unique: 'u', 'ignore-case': 'i', 'skip-fields': 'f' } });
    if (g.err || g.help) return bad(g, 'uniq');
    var o = g.o, t = '';
    var errs = eachInput(sh, 'uniq', g.rest.slice(0, 1), io, function (x) { t = x; });
    var L = lines(t), out = [], i = 0;
    function k(l) { var s = l; if (o.f) s = splitFields(s).slice(+o.f).join(' '); if (o.s) s = s.slice(+o.s); return o.i ? s.toLowerCase() : s; }
    while (i < L.length) {
      var j = i + 1;
      while (j < L.length && k(L[j]) === k(L[i])) j++;
      var n = j - i;
      if (!(o.d && n < 2) && !(o.u && n > 1)) out.push(o.c ? padL(n, 7) + ' ' + L[i] : L[i]);
      i = j;
    }
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  function parseList(s) {
    return String(s).split(',').map(function (p) {
      var m = /^(\d*)(-?)(\d*)$/.exec(p);
      if (!m || (!m[1] && !m[3])) throw new Error('invalid field range');
      var a = m[1] ? +m[1] : 1, b = m[2] ? (m[3] ? +m[3] : Infinity) : a;
      return [a, b];
    });
  }
  function inList(list, i) { return list.some(function (r) { return i >= r[0] && i <= r[1]; }); }
  def('cut', 2, 'cut -d DELIM -f LIST [FILE...]  |  cut -c LIST', 'Select fields or characters from each line. -d: -f1,3  -f2-  -c1-10', '-d C -f LIST -c LIST -s --output-delimiter=S', function (a, io, sh) {
    var g = getopt('cut', a, { f: 's', v: 'dfcbO', l: { delimiter: 'd', fields: 'f', characters: 'c', bytes: 'b', 'only-delimited': 's', 'output-delimiter': 'O' } });
    if (g.err || g.help) return bad(g, 'cut');
    var o = g.o;
    if (!o.f && !o.c && !o.b) return R('', 'cut: you must specify a list of bytes, characters, or fields\nTry \'cut --help\' for more information.', 1);
    var d = o.d != null ? unescapeC(o.d) : '\t';
    if (d.length !== 1) return R('', 'cut: the delimiter must be a single character', 1);
    var list = parseList(o.f || o.c || o.b), od = o.O != null ? o.O : d, out = [];
    var errs = eachInput(sh, 'cut', g.rest, io, function (t) {
      lines(t).forEach(function (l) {
        if (o.c || o.b) { var cs = ''; for (var i = 0; i < l.length; i++) if (inList(list, i + 1)) cs += l[i]; out.push(cs); return; }
        if (l.indexOf(d) < 0) { if (!o.s) out.push(l); return; }
        var f = l.split(d), sel = [];
        for (var j = 0; j < f.length; j++) if (inList(list, j + 1)) sel.push(f[j]);
        out.push(sel.join(od));
      });
    });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  function trSet(s) {
    s = String(s);
    var out = '', i = 0;
    var CLS = { upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', lower: 'abcdefghijklmnopqrstuvwxyz', digit: '0123456789', space: ' \t\n\r\f\v', blank: ' \t', punct: '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~' };
    CLS.alpha = CLS.upper + CLS.lower; CLS.alnum = CLS.alpha + CLS.digit; CLS.xdigit = '0123456789ABCDEFabcdef';
    while (i < s.length) {
      if (s[i] === '[' && s[i + 1] === ':') { var e = s.indexOf(':]', i); if (e > 0 && CLS[s.slice(i + 2, e)]) { out += CLS[s.slice(i + 2, e)]; i = e + 2; continue; } }
      var c = s[i];
      if (c === '\\' && i + 1 < s.length) { c = unescapeC('\\' + s[i + 1]); i += 2; }
      else i++;
      if (s[i] === '-' && i + 1 < s.length) {
        var d = s[i + 1]; i += 2;
        if (d === '\\' && i < s.length) { d = unescapeC('\\' + s[i]); i++; }
        for (var k = c.charCodeAt(0); k <= d.charCodeAt(0); k++) out += String.fromCharCode(k);
        continue;
      }
      out += c;
    }
    return out;
  }
  def('tr', 2, "tr [-d] [-s] [-c] SET1 [SET2]", "Translate or delete characters. tr 'a-z' 'A-Z', tr -d '\\r', tr -s ' ', tr ',' '\\n'.", '-d -s -c, ranges a-z, classes [:upper:] [:lower:] [:digit:] [:space:]', function (a, io, sh) {
    var g = getopt('tr', a, { f: 'dscC', l: { delete: 'd', 'squeeze-repeats': 's', complement: 'c' } });
    if (g.err || g.help) return bad(g, 'tr');
    var o = g.o, s1 = trSet(g.rest[0] || ''), s2 = g.rest[1] != null ? trSet(g.rest[1]) : null, t = io.stdin || '', out = '';
    if (!g.rest.length) return R('', 'tr: missing operand', 1);
    var comp = o.c || o.C;
    function in1(ch) { var x = s1.indexOf(ch) >= 0; return comp ? !x : x; }
    if (o.d) {
      for (var i = 0; i < t.length; i++) if (!in1(t[i])) out += t[i];
      if (o.s && s2) { var r = '', p = null; for (var j = 0; j < out.length; j++) { if (out[j] === p && s2.indexOf(out[j]) >= 0) continue; r += out[j]; p = out[j]; } out = r; }
      return R(out);
    }
    var last = null;
    for (var k = 0; k < t.length; k++) {
      var ch = t[k], m = ch;
      if (s2 != null && s2.length) {
        if (comp) { if (in1(ch)) m = s2[s2.length - 1]; }
        else { var ix = s1.indexOf(ch); if (ix >= 0) m = s2[Math.min(ix, s2.length - 1)]; }
      }
      var sq = s2 != null ? s2 : s1;
      if (o.s && m === last && (s2 != null ? sq.indexOf(m) >= 0 : in1(m))) continue;
      out += m; last = m;
    }
    return R(out);
  });
  def('column', 2, 'column -t [-s SEP] [FILE]', 'Align text into columns.', '-t -s SEP -o SEP', function (a, io, sh) {
    var g = getopt('column', a, { f: 'tnx', v: 'soc', l: { table: 't', separator: 's', 'output-separator': 'o' } });
    if (g.err || g.help) return bad(g, 'column');
    var t = '';
    var errs = eachInput(sh, 'column', g.rest, io, function (x) { t += x; });
    if (!g.o.t) return R(t, errJoin(errs));
    var sepRe = g.o.s != null ? new RegExp('[' + reEsc(unescapeC(g.o.s)) + ']+') : /\s+/;
    var rows = lines(t).filter(function (l) { return l.trim(); }).map(function (l) { return (g.o.s != null ? l : l.trim()).split(sepRe); });
    var w = [];
    rows.forEach(function (r) { r.forEach(function (c, i) { w[i] = Math.max(w[i] || 0, c.length); }); });
    var os = g.o.o != null ? g.o.o : '  ';
    return R(joinLines(rows.map(function (r) { return r.map(function (c, i) { return i === r.length - 1 ? c : padR(c, w[i]); }).join(os); })), errJoin(errs));
  });
  def('xargs', 2, 'xargs [-I {}] [-n N] COMMAND [ARGS...]', 'Build command lines from standard input. ... | xargs sha256sum, ... | xargs -I{} grep x {}', '-I STR -n N -L N -0 -d DELIM -r', function (a, io, sh) {
    var g = getopt('xargs', a, { f: '0rt', v: 'InLdP', posix: true, l: { 'null': '0', 'no-run-if-empty': 'r', 'max-args': 'n', delimiter: 'd', replace: 'I' } });
    if (g.err || g.help) return bad(g, 'xargs');
    var o = g.o, cmd = g.rest.length ? g.rest : ['echo'], t = io.stdin || '';
    var items;
    if (o['0']) items = t.split('\x00').filter(function (x) { return x !== ''; });
    else if (o.d != null) items = t.split(unescapeC(o.d)).filter(function (x) { return x !== ''; });
    else if (o.I || o.L) items = lines(t).map(function (l) { return l.trim(); }).filter(Boolean);
    else items = (t.match(/"[^"]*"|'[^']*'|\S+/g) || []).map(function (x) { return x.replace(/^(["'])(.*)\1$/, '$2'); });
    if (!items.length && (o.r || o.I)) return R('');
    var runs = [];
    if (o.I) items.forEach(function (it) { runs.push(cmd.map(function (c) { return c.split(o.I).join(it); })); });
    else {
      var n = o.n ? +o.n : o.L ? +o.L : items.length || 1;
      for (var i = 0; i < Math.max(items.length, 1); i += n) runs.push(cmd.concat(items.slice(i, i + n)));
    }
    if (runs.length > 2000) return R('', 'xargs: too many command lines for this lab (' + runs.length + ')', 1);
    var out = '', err = '', code = 0;
    runs.forEach(function (w) {
      if (o.t) err += w.join(' ') + '\n';
      var r = sh.runCommand(w, { stdin: '', tty: false, cols: io.cols });
      out += r.out || ''; if (r.err) err += r.err.replace(/\n?$/, '\n');
      if (r.code) code = r.code === 127 ? 127 : 123;
    });
    return R(out, err, code);
  });
  def('tee', 2, 'tee [-a] FILE...', 'Copy standard input to files (in writable folders) and to the screen.', '-a', function (a, io, sh) {
    var g = getopt('tee', a, { f: 'a', l: { append: 'a' } });
    if (g.err || g.help) return bad(g, 'tee');
    var t = io.stdin || '', errs = [];
    g.rest.forEach(function (f) { var e = sh.writePath(f, t, g.o.a); if (e) errs.push('tee: ' + f + ': ' + e); });
    return R(t, errJoin(errs), errs.length ? 1 : 0);
  });
  def('rev', 2, 'rev [FILE]', 'Reverse each line.', '', function (a, io, sh) {
    var out = [];
    var errs = eachInput(sh, 'rev', a, io, function (t) { lines(t).forEach(function (l) { out.push(l.split('').reverse().join('')); }); });
    return R(joinLines(out), errJoin(errs));
  });
  def('nl', 2, 'nl [FILE]', 'Number non-empty lines.', '', function (a, io, sh) {
    var out = [], k = 0;
    var errs = eachInput(sh, 'nl', a.filter(function (x) { return x[0] !== '-'; }), io, function (t) { lines(t).forEach(function (l) { out.push(l.trim() ? padL(++k, 6) + '\t' + l : '      \t'); }); });
    return R(joinLines(out), errJoin(errs));
  });
  def('seq', 2, 'seq [FIRST [STEP]] LAST', 'Print a sequence of numbers.', '', function (a) {
    var n = a.map(Number), f = 1, s = 1, l;
    if (n.length === 1) l = n[0]; else if (n.length === 2) { f = n[0]; l = n[1]; } else { f = n[0]; s = n[1]; l = n[2]; }
    if (n.some(isNaN) || !n.length) return R('', 'seq: invalid argument', 1);
    var out = [];
    for (var x = f; s > 0 ? x <= l : x >= l; x += s) { out.push(fmtNum(x)); if (out.length > 100000) break; }
    return R(joinLines(out));
  });
  def('echo', 4, 'echo [-n] [-e] [TEXT...]', 'Print text.', '-n -e', function (a) {
    var n = false, e = false, i = 0;
    while (i < a.length && /^-[neE]+$/.test(a[i])) { if (a[i].indexOf('n') >= 0) n = true; if (a[i].indexOf('e') >= 0) e = true; i++; }
    var s = a.slice(i).join(' ');
    if (e) s = unescapeC(s);
    return R(s + (n ? '' : '\n'));
  });
  def('printf', 4, "printf FORMAT [ARGS...]", "Formatted output, like printf '%s\\n' text.", '%s %d %f %x %c, \\n \\t', function (a) {
    if (!a.length) return R('', 'printf: usage: printf format [arguments]', 2);
    var fmt = unescapeC(a[0]), args = a.slice(1), out = '';
    var nconv = (fmt.match(/%[^%]/g) || []).length;
    if (!nconv) return R(fmt);
    do { var chunk = args.splice(0, nconv); out += sprintf(fmt, chunk); } while (args.length);
    return R(out);
  });

  def('find', 0, 'find [PATH...] [EXPRESSION]', 'Search for files. Tests: -name -iname -path -type f|d|l -perm -4000|/6000|644 -user -group -size -mtime -mmin -newer -empty -maxdepth -mindepth. Actions: -print -ls -exec CMD {} \\; -quit. Operators: ! -not -a -o ( ).', '-name -iname -path -type -perm -user -group -size -mtime -mmin -newer -empty -maxdepth -mindepth -xdev -print -ls -exec -quit -not -o', function (a, io, sh) {
    var paths = [], i = 0;
    while (i < a.length && (a[i][0] !== '-' || a[i] === '-') && a[i] !== '(' && a[i] !== '!' ) paths.push(a[i++]);
    if (!paths.length) paths = ['.'];
    var toks = a.slice(i), p = 0, maxd = Infinity, mind = 0, hasAction = false, now = sh.now(), quit = false;
    var outL = [], errs = [], execErr = '';
    function parseExpr() { var l = parseAnd(); while (toks[p] === '-o' || toks[p] === '-or') { p++; var r = parseAnd(); l = (function (x, y) { return function (n) { return x(n) || y(n); }; })(l, r); } return l; }
    function parseAnd() {
      var l = parseNot();
      while (p < toks.length && toks[p] !== '-o' && toks[p] !== '-or' && toks[p] !== ')') {
        if (toks[p] === '-a' || toks[p] === '-and') p++;
        var r = parseNot();
        l = (function (x, y) { return function (n) { return x(n) && y(n); }; })(l, r);
      }
      return l;
    }
    function parseNot() { if (toks[p] === '!' || toks[p] === '-not') { p++; var x = parseNot(); return function (n) { return !x(n); }; } return parsePrim(); }
    function need(t) { var v = toks[++p]; if (v == null) throw new Error("missing argument to `" + t + "'"); return v; }
    function numTest(spec, val) {
      var m = /^([+-]?)(\d+)$/.exec(spec);
      if (!m) throw new Error("invalid argument `" + spec + "'");
      var k = +m[2];
      return m[1] === '+' ? val > k : m[1] === '-' ? val < k : val === k;
    }
    function parsePrim() {
      var t = toks[p];
      if (t === '(') { p++; var e = parseExpr(); if (toks[p] !== ')') throw new Error('invalid expression; expected )'); p++; return e; }
      var v, re;
      switch (t) {
        case '-name': case '-iname': v = need(t); p++; re = globToRe(v, t === '-iname', true); return function (n) { return re.test(n.node.name || '/'); };
        case '-path': case '-ipath': case '-wholename': v = need(t); p++; re = globToRe(v, t === '-ipath', true); return function (n) { return re.test(n.disp); };
        case '-regex': v = need(t); p++; re = new RegExp('^(?:' + v + ')$'); return function (n) { return re.test(n.disp); };
        case '-type': v = need(t); p++; return function (n) { var ty = n.node.type === 'd' ? 'd' : n.node.type === 'l' ? 'l' : 'f'; return v.split(',').indexOf(ty) >= 0; };
        case '-perm': {
          v = need(t); p++;
          var mode = 0, kind = '';
          if (v[0] === '-' || v[0] === '/' || v[0] === '+') { kind = v[0] === '+' ? '/' : v[0]; v = v.slice(1); }
          if (/^[0-7]+$/.test(v)) mode = parseInt(v, 8);
          else {
            v.split(',').forEach(function (cl) {
              var mm = /^([ugoa]*)[=+]([rwxst]*)$/.exec(cl); if (!mm) throw new Error("invalid mode `" + v + "'");
              var who = mm[1] || 'a';
              mm[2].split('').forEach(function (b) {
                if (b === 's') { if (/[ua]/.test(who)) mode |= 2048; if (/[ga]/.test(who)) mode |= 1024; return; }
                if (b === 't') { mode |= 512; return; }
                var bit = { r: 4, w: 2, x: 1 }[b];
                if (/[ua]/.test(who)) mode |= bit << 6; if (/[ga]/.test(who)) mode |= bit << 3; if (/[oa]/.test(who)) mode |= bit;
              });
            });
          }
          return function (n) { var m = n.node.type === 'l' ? 511 : n.node.mode & 4095; return kind === '-' ? (m & mode) === mode : kind === '/' ? (mode === 0 || (m & mode) !== 0) : m === mode; };
        }
        case '-user': v = need(t); p++; return function (n) { return n.node.owner === v || String(sh.uidOf(n.node.owner)) === v; };
        case '-group': v = need(t); p++; return function (n) { return n.node.group === v || String(sh.gidOf(n.node.group)) === v; };
        case '-nouser': p++; return function (n) { return !sh.users[n.node.owner]; };
        case '-size': {
          v = need(t); p++;
          var sm = /^([+-]?)(\d+)([bckMG]?)$/.exec(v); if (!sm) throw new Error("invalid argument `" + v + "' to `-size'");
          var unit = { '': 512, b: 512, c: 1, k: 1024, M: 1048576, G: 1073741824 }[sm[3]];
          return function (n) { var s = Math.ceil(sh.fs.size(n.node) / unit); return numTest(sm[1] + sm[2], s); };
        }
        case '-mtime': case '-atime': case '-ctime': v = need(t); p++; return function (n) { var tm = t === '-mtime' ? n.node.mtime : (n.node[t.slice(1)] || n.node.mtime); return numTest(v, Math.floor((now - tm) / 864e5)); };
        case '-mmin': case '-amin': case '-cmin': v = need(t); p++; return function (n) { var tm = t === '-mmin' ? n.node.mtime : (n.node[t.charAt(1) + 'time'] || n.node.mtime); return numTest(v, Math.ceil((now - tm) / 6e4)); };
        case '-newer': case '-cnewer': case '-anewer': {
          v = need(t); p++;
          var ref = sh.lookup(v);
          if (ref.err) throw new Error("'" + v + "': " + ref.err);
          var rt = ref.node.mtime;
          return function (n) { return n.node.mtime > rt; };
        }
        case '-empty': p++; return function (n) { return n.node.type === 'd' ? !Object.keys(n.node.children).length : sh.fs.size(n.node) === 0; };
        case '-executable': p++; return function (n) { return sh.fs.can(n.node, sh.user, 1) && n.node.type !== 'd'; };
        case '-readable': p++; return function (n) { return sh.fs.can(n.node, sh.user, 4); };
        case '-writable': p++; return function (n) { return sh.fs.isWritable(n.segs); };
        case '-maxdepth': maxd = +need(t); p++; return function () { return true; };
        case '-mindepth': mind = +need(t); p++; return function () { return true; };
        case '-xdev': case '-mount': case '-depth': case '-follow': case '-noleaf': case '-true': p++; return function () { return true; };
        case '-false': p++; return function () { return false; };
        case '-print': p++; hasAction = true; return function (n) { outL.push(n.disp); return true; };
        case '-print0': p++; hasAction = true; return function (n) { outL.push(n.disp + '\x00'); return true; };
        case '-ls': p++; hasAction = true; return function (n) {
          var nd = n.node, sz = sh.fs.size(nd);
          outL.push(padL(nd.inode, 9) + ' ' + padL(nd.type === 'd' ? 4 : Math.ceil(sz / 4096) * 4, 6) + ' ' + modeStr(nd) + ' ' + padL(1, 3) + ' ' + padR(nd.owner, 8) + ' ' + padR(nd.group, 8) + ' ' + padL(sz, 12) + ' ' + lsDate(nd.mtime, now, sh.off) + ' ' + n.disp + (nd.type === 'l' ? ' -> ' + nd.target : ''));
          return true;
        };
        case '-quit': p++; hasAction = true; return function () { quit = true; return true; };
        case '-delete': throw new Error('-delete is disabled: the evidence is read-only');
        case '-exec': case '-ok': case '-execdir': {
          var cmd = [], end;
          p++;
          while (p < toks.length && toks[p] !== ';' && toks[p] !== '+') cmd.push(toks[p++]);
          if (p >= toks.length) throw new Error("missing argument to `" + t + "'");
          end = toks[p++]; hasAction = true;
          if (!cmd.length) throw new Error("missing argument to `" + t + "'");
          if (end === '+') {
            var batch = [];
            batchRuns.push(function () { if (!batch.length) return; var w = []; cmd.forEach(function (c) { if (c === '{}') w.push.apply(w, batch); else w.push(c); }); runExec(w); });
            return function (n) { batch.push(n.disp); return true; };
          }
          return function (n) { var w = cmd.map(function (c) { return c.split('{}').join(n.disp); }); return runExec(w) === 0; };
        }
        default:
          throw new Error(t && t[0] === '-' ? "unknown predicate `" + t + "'" : "paths must precede expression: `" + t + "'");
      }
    }
    var batchRuns = [], execCount = 0;
    function runExec(w) {
      if (++execCount > 3000) { quit = true; return 1; }
      var r = sh.runCommand(w, { stdin: '', tty: false, cols: io.cols });
      if (r.out) outL.push(r.out.replace(/\n$/, ''));
      if (r.err) execErr += r.err.replace(/\n?$/, '\n');
      return r.code || 0;
    }
    var test;
    try { test = toks.length ? parseExpr() : function () { return true; }; if (p < toks.length) throw new Error("unexpected `" + toks[p] + "'"); }
    catch (e) { return R('', 'find: ' + e.message, 1); }
    function visit(node, disp, segs, depth) {
      if (quit) return;
      var n = { node: node, disp: disp, segs: segs };
      if (depth >= mind) { var ok = test(n); if (ok && !hasAction) outL.push(disp); }
      if (node.type === 'd' && depth < maxd && !quit) {
        if (!sh.fs.can(node, sh.user, 4) || !sh.fs.can(node, sh.user, 1)) { errs.push("find: '" + disp + "': Permission denied"); return; }
        sh.fs.list(node).forEach(function (c) { visit(c, (disp === '/' ? '' : disp.replace(/\/$/, '')) + '/' + c.name, segs.concat(c.name), depth + 1); });
      }
    }
    paths.forEach(function (pt) {
      var r = sh.lookup(pt, true);
      if (r.err) { errs.push("find: '" + pt + "': " + r.err); return; }
      var node = r.node;
      if (node.type === 'l' && /\/$/.test(pt)) { var f = sh.lookup(pt); if (!f.err) node = f.node; }
      visit(node, pt, r.segs, 0);
    });
    batchRuns.forEach(function (f) { f(); });
    return R(outL.length ? joinLines(outL).replace(/\x00\n/g, '\x00') : '', errJoin(errs) + execErr, errs.length ? 1 : 0);
  });

  function fileType(sh, n, segs) {
    if (n.type === 'd') return 'directory';
    if (n.type === 'l') return 'symbolic link to ' + n.target;
    if (n.fileType) return n.fileType;
    if (n.binary) return 'data';
    var t = sh.fs.content(n);
    if (!t.length) return 'empty';
    if (t.indexOf('\x00') >= 0) return 'data';
    var L = lines(t), long = Math.max.apply(null, [0].concat(L.map(function (l) { return l.length; })));
    var nonAscii = /[^\x00-\x7f]/.test(t), crlf = /\r\n/.test(t), base = nonAscii ? 'Unicode text, UTF-8 text' : 'ASCII text';
    var suffix = (long > 300 ? ', with very long lines (' + long + ')' : '') + (crlf ? ', with CRLF line terminators' : '') + (!/\n/.test(t) ? ', with no line terminators' : '');
    var first = L[0] || '';
    var shebang = /^#!\s*(\S+)(?:\s+(\S+))?/.exec(first);
    if (shebang) {
      var interp = /env$/.test(shebang[1]) ? shebang[2] : shebang[1].split('/').pop();
      var kind = /^bash/.test(interp) ? 'Bourne-Again shell script' : /^(sh|dash)$/.test(interp) ? 'POSIX shell script' : /^python/.test(interp) ? 'Python script' : /^perl/.test(interp) ? 'Perl script text' : interp + ' script';
      return kind + ', ' + base + ' executable' + suffix;
    }
    if (/^\s*<\?php/.test(t)) return 'PHP script, ' + base + suffix;
    if (/^\s*[\[{]/.test(t)) { try { JSON.parse(t); return 'JSON text data'; } catch (e) { if (L.every(function (l) { try { JSON.parse(l); return true; } catch (x) { return !l.trim(); } })) return 'New Line Delimited JSON text data'; } }
    if (/^\s*<(!DOCTYPE html|html)/i.test(t)) return 'HTML document, ' + base + suffix;
    if (/^\s*<svg|^\s*<\?xml[^>]*>\s*<svg/i.test(t)) return 'SVG Scalable Vector Graphics image';
    if (/^\s*<\?xml/.test(t)) return 'XML 1.0 document, ' + base + suffix;
    return base + suffix;
  }
  def('file', 3, 'file [-b] FILE...', 'Identify file types from their content.', '-b -L', function (a, io, sh) {
    var g = getopt('file', a, { f: 'bLhz', l: { brief: 'b', dereference: 'L' } });
    if (g.err || g.help) return bad(g, 'file');
    if (!g.rest.length) return R('', 'Usage: file [-bL] file ...', 1);
    var out = g.rest.map(function (f) {
      var r = sh.lookup(f, !g.o.L);
      var ty;
      if (r.err) ty = "cannot open `" + f + "' (" + r.err + ')';
      else if (r.node.type === 'f' && !sh.fs.can(r.node, sh.user, 4)) ty = 'regular file, no read permission';
      else ty = fileType(sh, r.node, r.segs);
      if (!r.err && r.node.type === 'f' && (r.node.mode & 2048) && !/setuid/.test(ty)) ty = 'setuid ' + ty;
      return g.o.b ? ty : f + ': ' + ty;
    });
    return R(joinLines(out));
  });
  def('stat', 3, 'stat [-c FORMAT] FILE...', 'Show size, owner, permissions, inode and timestamps.', '-c FORMAT (%n %s %U %G %a %A %i %y %x %z %w %F), -L', function (a, io, sh) {
    var g = getopt('stat', a, { f: 'Lt', v: 'c', l: { format: 'c', dereference: 'L' } });
    if (g.err || g.help) return bad(g, 'stat');
    if (!g.rest.length) return R('', "stat: missing operand\nTry 'stat --help' for more information.", 1);
    var out = [], errs = [];
    function ts(ms) { return ms == null ? '-' : strftime('%Y-%m-%d %H:%M:%S', ms, sh.off) + '.' + padL((ms % 1000) * 1000000, 9, '0') + ' ' + offStr(sh.off); }
    g.rest.forEach(function (f) {
      var r = sh.lookup(f, !g.o.L);
      if (r.err) { errs.push("stat: cannot statx '" + f + "': " + r.err); return; }
      var n = r.node, sz = sh.fs.size(n), mode = n.type === 'l' ? 511 : n.mode & 4095;
      var kind = n.type === 'd' ? 'directory' : n.type === 'l' ? 'symbolic link' : sz === 0 ? 'regular empty file' : 'regular file';
      var uid = sh.uidOf(n.owner), gid = sh.gidOf(n.group), m = n.mtime;
      if (g.o.c) {
        out.push(g.o.c.replace(/%([nsUGaAiyxzwFuogX Y])/g, function (x, c) {
          return { n: f, s: sz, U: n.owner, G: n.group, u: uid, g: gid, a: mode.toString(8), A: modeStr(n), i: n.inode, y: ts(m), x: ts(n.atime || m), z: ts(n.ctime || m), w: n.birth ? ts(n.birth) : '-', F: kind, X: Math.floor((n.atime || m) / 1000), Y: Math.floor(m / 1000) }[c];
        }));
        return;
      }
      out.push('  File: ' + f + (n.type === 'l' ? ' -> ' + n.target : ''));
      out.push('  Size: ' + padR(sz, 15) + 'Blocks: ' + padR(n.type === 'd' ? 8 : Math.ceil(sz / 4096) * 8, 10) + ' IO Block: 4096   ' + kind);
      out.push('Device: fc01h/64513d\tInode: ' + padR(n.inode, 11) + ' Links: ' + (n.type === 'd' ? 2 : 1));
      out.push('Access: (' + padL(mode.toString(8), 4, '0') + '/' + modeStr(n) + ')  Uid: (' + padL(uid, 5) + '/' + padL(n.owner, 8) + ')   Gid: (' + padL(gid, 5) + '/' + padL(n.group, 8) + ')');
      out.push('Access: ' + ts(n.atime || m));
      out.push('Modify: ' + ts(m));
      out.push('Change: ' + ts(n.ctime || m));
      out.push(' Birth: ' + (n.birth ? ts(n.birth) : '-'));
    });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  function hashCmd(alg, name) {
    return function (a, io, sh) {
      var g = getopt(name, a, { f: 'cbt', l: { check: 'c', binary: 'b', text: 't', quiet: '', status: '' } });
      if (g.err || g.help) return bad(g, name);
      var out = [], errs = [], bad2 = 0;
      if (g.o.c) {
        eachInput(sh, name, g.rest, io, function (t) {
          lines(t).forEach(function (l) {
            var m = /^([0-9a-fA-F]+)\s+\*?(.+)$/.exec(l); if (!m) return;
            var r = sh.lookup(m[2]);
            if (r.err || r.node.type !== 'f') { out.push(m[2] + ': FAILED open or read'); bad2++; return; }
            var ok = sh.hashOf(r.node, alg, r.segs) === m[1].toLowerCase();
            if (!ok) bad2++;
            out.push(m[2] + ': ' + (ok ? 'OK' : 'FAILED'));
          });
        });
        if (bad2) errs.push(name + ': WARNING: ' + bad2 + ' computed checksum' + (bad2 > 1 ? 's' : '') + ' did NOT match');
        return R(joinLines(out), errJoin(errs), bad2 ? 1 : 0);
      }
      var files = g.rest.length ? g.rest : ['-'];
      var delay = 0;
      files.forEach(function (f) {
        if (f === '-') { var t = io.stdin || ''; out.push((alg === 'md5' ? md5(t) : alg === 'sha1' ? sha1(t) : alg === 'sha512' || alg === 'sha384' ? sha512(t, alg === 'sha384') : sha256(t)) + '  -'); return; }
        var r = sh.lookup(f);
        if (r.err) { errs.push(name + ': ' + f + ': ' + r.err); return; }
        if (r.node.type === 'd') { errs.push(name + ': ' + f + ': Is a directory'); return; }
        if (!sh.fs.can(r.node, sh.user, 4)) { errs.push(name + ': ' + f + ': Permission denied'); return; }
        delay += Math.min(3000, sh.fs.size(r.node) / 4e6);
        out.push(sh.hashOf(r.node, alg, r.segs) + '  ' + f);
      });
      var res = R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
      res.delay = Math.round(Math.min(delay, 4000));
      return res;
    };
  }
  def('sha256sum', 3, 'sha256sum FILE...', 'SHA-256 hash of files (64 hex characters). -c checks a list.', '-c', hashCmd('sha256', 'sha256sum'));
  def('sha1sum', 3, 'sha1sum FILE...', 'SHA-1 hash (40 hex characters).', '-c', hashCmd('sha1', 'sha1sum'));
  def('md5sum', 3, 'md5sum FILE...', 'MD5 hash (32 hex characters).', '-c', hashCmd('md5', 'md5sum'));
  def('sha512sum', 3, 'sha512sum FILE...', 'SHA-512 hash (128 hex characters).', '-c', hashCmd('sha512', 'sha512sum'));
  def('sha384sum', 3, 'sha384sum FILE...', 'SHA-384 hash (96 hex characters).', '-c', hashCmd('sha384', 'sha384sum'));
  def('strings', 3, 'strings [-n MIN] FILE...', 'Print runs of printable characters (4 or more by default) from binary files.', '-n N -a', function (a, io, sh) {
    var g = getopt('strings', a, { f: 'a', v: 'nt', num: 'n', l: { 'bytes': 'n', all: 'a' } });
    if (g.err || g.help) return bad(g, 'strings');
    var n = +(g.o.n || 4), out = [];
    var errs = eachInput(sh, 'strings', g.rest, io, function (t) {
      var re = new RegExp('[\\x20-\\x7e\\t]{' + n + ',}', 'g'), m;
      while ((m = re.exec(t))) out.push(m[0]);
    });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  def('base64', 3, 'base64 [-d] [-w COLS] [FILE]', 'Encode to or decode from Base64. echo aGVsbG8= | base64 -d', '-d -w N -i', function (a, io, sh) {
    var g = getopt('base64', a, { f: 'di', v: 'w', l: { decode: 'd', wrap: 'w', 'ignore-garbage': 'i' } });
    if (g.err || g.help) return bad(g, 'base64');
    var t = '';
    var errs = eachInput(sh, 'base64', g.rest.slice(0, 1), io, function (x) { t = x; });
    if (errs.length) return R('', errJoin(errs), 1);
    if (g.o.d) {
      var clean = g.o.i ? t.replace(/[^A-Za-z0-9+\/=]/g, '') : t;
      var d = b64dec(clean);
      if (d == null) {
        var part = b64dec(clean.replace(/[^A-Za-z0-9+\/=\s].*$/, ''));
        return R(part ? fromUtf8(part) : '', 'base64: invalid input', 1);
      }
      return R(fromUtf8(d));
    }
    var enc = b64enc(utf8(t)), w = g.o.w != null ? +g.o.w : 76;
    if (w > 0) enc = enc.replace(new RegExp('(.{' + w + '})', 'g'), '$1\n').replace(/\n$/, '');
    return R(enc + '\n');
  });
  function hexdump(t, xxd, len) {
    var b = utf8(t); if (len != null) b = b.slice(0, len);
    var out = [];
    for (var i = 0; i < b.length; i += 16) {
      var chunk = b.slice(i, i + 16), hex = '', asc = '';
      for (var j = 0; j < 16; j++) {
        if (j < chunk.length) {
          var c = chunk.charCodeAt(j), h = padL(c.toString(16), 2, '0');
          hex += xxd ? h + (j % 2 ? ' ' : '') : h + ' ' + (j === 7 ? ' ' : '');
          asc += c >= 32 && c < 127 ? chunk[j] : '.';
        } else hex += xxd ? '  ' + (j % 2 ? ' ' : '') : '   ' + (j === 7 ? ' ' : '');
      }
      out.push(xxd ? padL(i.toString(16), 8, '0') + ': ' + hex + ' ' + asc : padL(i.toString(16), 8, '0') + '  ' + hex + ' |' + asc + '|');
    }
    if (!xxd) out.push(padL(b.length.toString(16), 8, '0'));
    return joinLines(out);
  }
  def('xxd', 3, 'xxd [-l LEN] FILE', 'Hex dump. Use it to read magic bytes: xxd -l 16 FILE', '-l N', function (a, io, sh) {
    var g = getopt('xxd', a, { v: 'ls', l: { len: 'l' } });
    if (g.err || g.help) return bad(g, 'xxd');
    var t = '';
    var errs = eachInput(sh, 'xxd', g.rest.slice(0, 1), io, function (x) { t = x; });
    return R(errs.length ? '' : hexdump(t, true, g.o.l != null ? +g.o.l : 4096), errJoin(errs), errs.length ? 2 : 0);
  });
  def('hexdump', 3, 'hexdump -C [-n LEN] FILE', 'Canonical hex and ASCII dump.', '-C -n N', function (a, io, sh) {
    var g = getopt('hexdump', a, { f: 'C', v: 'ns' });
    if (g.err || g.help) return bad(g, 'hexdump');
    var t = '';
    var errs = eachInput(sh, 'hexdump', g.rest.slice(0, 1), io, function (x) { t = x; });
    return R(errs.length ? '' : hexdump(t, false, g.o.n != null ? +g.o.n : 4096), errJoin(errs), errs.length ? 1 : 0);
  });
  def('basename', 2, 'basename PATH [SUFFIX]', 'Strip directories from a path.', '', function (a) { var b = String(a[0] || '').replace(/\/+$/, '').split('/').pop(); if (a[1] && b.slice(-a[1].length) === a[1]) b = b.slice(0, -a[1].length); return R(b + '\n'); });
  def('dirname', 2, 'dirname PATH', 'Strip the last part of a path.', '', function (a) { var p = String(a[0] || '').replace(/\/+$/, ''); var i = p.lastIndexOf('/'); return R((i < 0 ? '.' : i === 0 ? '/' : p.slice(0, i)) + '\n'); });

  def('history', 4, 'history [N] [-c]', 'Show the commands typed in this session (persisted for this scenario).', 'N, -c', function (a, io, sh) {
    if (a[0] === '-c') { sh.hist = []; return R(''); }
    var h = sh.hist, start = 0;
    if (a[0] && /^\d+$/.test(a[0])) start = Math.max(0, h.length - +a[0]);
    var out = [];
    for (var i = start; i < h.length; i++) out.push(padL(i + 1, 5) + '  ' + h[i]);
    return R(joinLines(out));
  });
  def('whoami', 4, 'whoami', 'Print the current user name.', '', function (a, io, sh) { return R(sh.user.name + '\n'); });
  function idStr(sh, u) {
    var gs = u.groups.map(function (g) { return sh.gidOf(g) + '(' + g + ')'; });
    return 'uid=' + u.uid + '(' + u.name + ') gid=' + u.gid + '(' + sh.groupName(u.gid) + ') groups=' + gs.join(',');
  }
  def('id', 4, 'id [-u|-g|-G|-n] [USER]', 'Print user and group IDs.', '-u -g -G -n', function (a, io, sh) {
    var g = getopt('id', a, { f: 'ugGnr' });
    if (g.err || g.help) return bad(g, 'id');
    var u = sh.user;
    if (g.rest[0]) { if (!sh.users[g.rest[0]]) return R('', "id: '" + g.rest[0] + "': no such user", 1); u = sh.mkUser(g.rest[0]); }
    if (g.o.u) return R((g.o.n ? u.name : u.uid) + '\n');
    if (g.o.g) return R((g.o.n ? sh.groupName(u.gid) : u.gid) + '\n');
    if (g.o.G) return R(u.groups.map(function (x) { return g.o.n ? x : sh.gidOf(x); }).join(' ') + '\n');
    return R(idStr(sh, u) + '\n');
  });
  def('groups', 4, 'groups [USER]', 'Print group memberships.', '', function (a, io, sh) {
    var u = a[0] ? (sh.users[a[0]] ? sh.mkUser(a[0]) : null) : sh.user;
    if (!u) return R('', "groups: '" + a[0] + "': no such user", 1);
    return R((a[0] ? a[0] + ' : ' : '') + u.groups.join(' ') + '\n');
  });
  def('hostname', 4, 'hostname [-I] [-f]', 'Print the host name (-I addresses, -f full name).', '-I -f -s', function (a, io, sh) {
    var h = sh.sc.hostname || 'localhost';
    if (a[0] === '-I' || a[0] === '-i') return R((sh.sc.ip || '127.0.1.1') + ' \n');
    if (a[0] === '-f' || a[0] === '--fqdn') return R((sh.sc.fqdn || h) + '\n');
    if (a[0] && a[0] !== '-s') return R('', 'hostname: you must be root to change the host name', 1);
    return R(h + '\n');
  });
  def('date', 4, "date [-u] [-d DATE|@EPOCH] [+FORMAT]", "Print the date. date -u, date -d @1803355101 (convert epoch seconds), date +%s.", '-u -d STRING -R -I +FORMAT', function (a, io, sh) {
    var g = getopt('date', a, { f: 'uRI', v: 'd', l: { utc: 'u', date: 'd', 'rfc-email': 'R', 'iso-8601': 'I' } });
    if (g.err || g.help) return bad(g, 'date');
    var ms = sh.now(), off = g.o.u ? 0 : sh.off, tz = g.o.u ? 'UTC' : sh.tz;
    if (g.o.d != null) {
      var d = String(g.o.d).trim();
      if (/^@-?\d+(\.\d+)?$/.test(d)) ms = Math.floor(parseFloat(d.slice(1)) * 1000);
      else if (d === 'now') ms = sh.now();
      else if (d === 'yesterday') ms = sh.now() - 864e5;
      else if (d === 'tomorrow') ms = sh.now() + 864e5;
      else {
        var t = parseTime(d.replace(/ UTC$/, ''));
        if (t == null) return R('', "date: invalid date '" + d + "'", 1);
        ms = t - (/UTC$/.test(d) ? 0 : off * 60000);
      }
    }
    var fmt = g.rest[0] && g.rest[0][0] === '+' ? g.rest[0].slice(1) : g.o.R ? '%a, %d %b %Y %H:%M:%S %z' : g.o.I ? '%Y-%m-%d' : '%a %b %e %H:%M:%S %Z %Y';
    return R(strftime(fmt, ms, off, tz) + '\n');
  });
  def('uname', 4, 'uname [-a] [-r] [-n] [-m]', 'Print kernel and system information.', '-a -s -n -r -v -m -o', function (a, io, sh) {
    var g = getopt('uname', a, { f: 'asnrvmpio', l: { all: 'a', 'kernel-release': 'r' } });
    if (g.err || g.help) return bad(g, 'uname');
    var u = sh.sc.uname || {}, o = g.o;
    var f = { s: u.kernel || 'Linux', n: sh.sc.hostname || 'localhost', r: u.release || '5.15.0-131-generic', v: u.version || '#141-Ubuntu SMP Fri Jan 15 12:00:00 UTC 2027', m: u.machine || 'x86_64', o: u.os || 'GNU/Linux' };
    var keys = o.a ? ['s', 'n', 'r', 'v', 'm', 'm2', 'm3', 'o'] : ['s', 'n', 'r', 'v', 'm', 'o'].filter(function (k) { return o[k]; });
    if (!keys.length) keys = ['s'];
    return R(keys.map(function (k) { return k === 'm2' || k === 'm3' ? f.m : f[k]; }).join(' ') + '\n');
  });
  def('env', 4, 'env', 'Print environment variables.', '', function (a, io, sh) {
    if (a.length) return R('', 'env: running commands through env is not supported here', 1);
    return R(joinLines(Object.keys(sh.env).map(function (k) { return k + '=' + sh.env[k]; }).concat(['PWD=' + sh.cwdStr(), 'OLDPWD=' + sh.fs.str(sh.oldpwd)])));
  });
  def('printenv', 4, 'printenv [VAR]', 'Print environment variables.', '', function (a, io, sh) {
    if (a[0]) return has(sh.env, a[0]) ? R(sh.env[a[0]] + '\n') : a[0] === 'PWD' ? R(sh.cwdStr() + '\n') : R('', '', 1);
    return BASH.env.fn([], io, sh);
  });
  def('export', 4, 'export NAME=VALUE', 'Set an environment variable for this session.', '', function (a, io, sh) {
    if (!a.length) return R(joinLines(Object.keys(sh.env).map(function (k) { return 'declare -x ' + k + '="' + sh.env[k] + '"'; })));
    a.forEach(function (x) { var i = x.indexOf('='); if (i > 0) sh.env[x.slice(0, i)] = x.slice(i + 1); else if (has(sh.vars, x)) sh.env[x] = sh.vars[x]; });
    return R('');
  });
  def('unset', 4, 'unset NAME', 'Remove a variable.', '', function (a, io, sh) { a.forEach(function (k) { delete sh.env[k]; delete sh.vars[k]; }); return R(''); });
  function whichOne(sh, nm, all) {
    var found = [];
    if (nm.indexOf('/') >= 0) { var r0 = sh.lookup(nm); return !r0.err && r0.node.type === 'f' && (r0.node.mode & 73) ? [nm] : []; }
    String(sh.env.PATH || '').split(':').forEach(function (d) {
      if (!d || (found.length && !all)) return;
      var r = sh.lookup(d.replace(/\/$/, '') + '/' + nm);
      if (!r.err && r.node.type === 'f' && (r.node.mode & 73)) found.push(d.replace(/\/$/, '') + '/' + nm);
    });
    return found;
  }
  var SHELL_BUILTINS = ['cd', 'pwd', 'echo', 'printf', 'history', 'export', 'unset', 'type', 'help', 'exit', 'logout', 'true', 'false', 'alias'];
  def('which', 4, 'which [-a] COMMAND...', 'Show the full path of a command.', '-a', function (a, io, sh) {
    var all = a[0] === '-a', names = a.filter(function (x) { return x[0] !== '-'; }), out = [], code = 0;
    names.forEach(function (nm) { var f = whichOne(sh, nm, all); if (!f.length) code = 1; out.push.apply(out, f); });
    return R(joinLines(out), '', code);
  });
  def('type', 4, 'type NAME', 'Describe how a command name is resolved.', '', function (a, io, sh) {
    var out = [], errs = [];
    a.forEach(function (nm) {
      if (nm === 'ls') out.push("ls is aliased to `ls --color=auto'");
      else if (nm === 'grep') out.push("grep is aliased to `grep --color=auto'");
      else if (nm === 'll') out.push("ll is aliased to `ls -alF'");
      else if (SHELL_BUILTINS.indexOf(nm) >= 0) out.push(nm + ' is a shell builtin');
      else { var f = whichOne(sh, nm); if (f.length) out.push(nm + ' is ' + f[0]); else if (BASH[nm] || sh.findProgram(nm)) out.push(nm + ' is /usr/bin/' + nm); else errs.push('bash: type: ' + nm + ': not found'); }
    });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  def('clear', 4, 'clear', 'Clear the screen (also Ctrl+L).', '', function () { var r = R(''); r.clear = true; return r; });
  def('true', 4, 'true', 'Do nothing, successfully.', '', function () { return R(''); });
  def('false', 4, 'false', 'Do nothing, unsuccessfully.', '', function () { return R('', '', 1); });
  def('sleep', 4, 'sleep SECONDS', 'Wait.', '', function (a) { var r = R(''); r.delay = Math.min(10000, toNum(a[0] || 0) * 1000); return r; });
  function testRun(nm, args, sh, dbl) {
    var p = 0, U = /^-[efdsrwxLhznpS]$/, B = ['=', '==', '!=', '<', '>', '-eq', '-ne', '-lt', '-le', '-gt', '-ge', '=~', '-nt', '-ot'];
    function int(v) { if (!/^\s*-?\d+\s*$/.test(v)) throw new Error(v + ': integer expression expected'); return parseInt(v, 10); }
    function file(op, f) {
      var r = sh.lookup(f, op === '-L' || op === '-h');
      if (r.err) return false;
      var n = r.node;
      switch (op) {
        case '-e': return true; case '-f': return n.type === 'f'; case '-d': return n.type === 'd'; case '-L': case '-h': return n.type === 'l';
        case '-s': return sh.fs.size(n) > 0; case '-r': return sh.fs.can(n, sh.user, 4); case '-w': return sh.fs.isWritable(r.segs) || sh.isRoot();
        case '-x': return sh.fs.can(n, sh.user, 1) && (n.type === 'd' || !!(n.mode & 73));
      }
      return false;
    }
    function prim() {
      var a = args[p];
      if (a === '(') { p++; var v = or(); if (args[p] !== ')') throw new Error("`)' expected"); p++; return v; }
      if (p + 2 <= args.length - 1 && B.indexOf(args[p + 1]) >= 0) {
        var op = args[p + 1], b = args[p + 2]; p += 3;
        switch (op) {
          case '=': case '==': return dbl && hasGlob(b) ? globToRe(b, false, true).test(a) : a === b;
          case '!=': return dbl && hasGlob(b) ? !globToRe(b, false, true).test(a) : a !== b;
          case '<': return a < b; case '>': return a > b;
          case '=~': if (!dbl) throw new Error('=~: binary operator expected'); return new RegExp(ere2js(b)).test(a);
          case '-eq': return int(a) === int(b); case '-ne': return int(a) !== int(b); case '-lt': return int(a) < int(b);
          case '-le': return int(a) <= int(b); case '-gt': return int(a) > int(b); case '-ge': return int(a) >= int(b);
          default: return false;
        }
      }
      if (U.test(a) && p + 1 < args.length) {
        p += 2;
        if (a === '-z') return args[p - 1] === ''; if (a === '-n') return args[p - 1] !== '';
        return file(a, args[p - 1]);
      }
      p++;
      return a != null && a !== '';
    }
    function not() { if (args[p] === '!') { p++; return !not(); } return prim(); }
    function and() { var v = not(); while (args[p] === '-a' || (dbl && args[p] === '&&')) { p++; var r = not(); v = v && r; } return v; }
    function or() { var v = and(); while (args[p] === '-o' || (dbl && args[p] === '||')) { p++; var r = and(); v = v || r; } return v; }
    try {
      if (!args.length) return R('', '', 1);
      var res = or();
      if (p < args.length) throw new Error(args[p] + ': ' + (B.indexOf(args[p]) >= 0 || U.test(args[p]) ? 'unary operator expected' : 'binary operator expected'));
      return R('', '', res ? 0 : 1);
    } catch (e) { return R('', 'bash: ' + nm + ': ' + e.message, 2); }
  }
  def('test', 4, 'test EXPRESSION', 'Check a condition: -f FILE, -d DIR, -e PATH, -s FILE, -z STR, -n STR, A = B, A != B, N -eq M, -ne -lt -le -gt -ge, ! -a -o. Exit code 0 means true.', '', function (a, io, sh) { return testRun('test', a, sh, false); });
  def('[', 4, '[ EXPRESSION ]', 'Same as test. The closing ] is required.', '', function (a, io, sh) {
    if (a[a.length - 1] !== ']') return R('', "bash: [: missing `]'", 2);
    return testRun('[', a.slice(0, -1), sh, false);
  });
  def('[[', 4, '[[ EXPRESSION ]]', 'bash test with pattern matching: [[ $f == *.log ]], [[ $ip =~ ^10\\. ]].', '', function (a, io, sh) {
    if (a[a.length - 1] !== ']]') return R('', "bash: syntax error in conditional expression", 2);
    return testRun('[[', a.slice(0, -1), sh, true);
  });
  def('read', 4, 'read [-r] [-p PROMPT] NAME...', 'Read one line of input into variables (use with while read ...; do ...; done < FILE).', '-r -p', function (a, io, sh) {
    var names = [], i = 0;
    for (; i < a.length; i++) { if (a[i] === '-r' || a[i] === '-s') continue; if (a[i] === '-p') { i++; continue; } names.push(a[i]); }
    if (!names.length) names = ['REPLY'];
    var src = io.stdin != null ? { lines: lines(io.stdin), pos: 0 } : sh.loopIn;
    if (!src || src.pos >= src.lines.length) { names.forEach(function (n) { sh.vars[n] = ''; }); return R('', '', 1); }
    var line = src.lines[src.pos++], ifs = has(sh.vars, 'IFS') ? sh.vars.IFS : ' \t\n';
    var ws = /^[ \t\n]*$/.test(ifs);
    var rest = ws ? line.replace(/^[ \t]+|[ \t]+$/g, '') : line;
    names.forEach(function (n, k) {
      if (k === names.length - 1) { sh.vars[n] = rest; return; }
      var m = ws ? /^(\S*)[ \t]*([\s\S]*)$/.exec(rest) : new RegExp('^([^' + reEsc(ifs) + ']*)[' + reEsc(ifs) + ']?([\\s\\S]*)$').exec(rest);
      sh.vars[n] = m[1]; rest = m[2];
    });
    return R('');
  });
  function loopCtl(kind) {
    return function (a, io, sh) {
      if (!sh.loopDepth) return R('', 'bash: ' + kind + ": only meaningful in a `for', `while', or `until' loop", 0);
      sh.loopCtl = kind;
      return R('');
    };
  }
  def('break', 4, 'break', 'Leave the current for or while loop.', '', loopCtl('break'));
  def('continue', 4, 'continue', 'Skip to the next loop iteration.', '', loopCtl('continue'));
  def('tac', 2, 'tac [FILE...]', 'Print files with the last line first (newest log lines first).', '', function (a, io, sh) {
    var out = [];
    var errs = eachInput(sh, 'tac', a, io, function (t) { out = out.concat(lines(t).reverse()); });
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  def('paste', 2, 'paste [-s] [-d DELIMS] FILE...', 'Join lines side by side, or with -s join all lines of each file into one (paste -sd, - turns a column into a comma list).', '-s -d', function (a, io, sh) {
    var g = getopt('paste', a, { f: 'sz', v: 'd', l: { serial: 's', delimiters: 'd' } });
    if (g.err || g.help) return bad(g, 'paste');
    var d = unescapeC(g.o.d != null ? g.o.d : '\t') || '', cols = [];
    var errs = eachInput(sh, 'paste', g.rest, io, function (t) { cols.push(lines(t)); });
    function dl(k) { return d.length ? d[k % d.length] : ''; }
    var out = [];
    if (g.o.s) cols.forEach(function (c) { out.push(c.reduce(function (acc, x, k) { return k ? acc + dl(k - 1) + x : x; }, '')); });
    else {
      var n = Math.max.apply(null, [0].concat(cols.map(function (c) { return c.length; })));
      for (var r = 0; r < n; r++) out.push(cols.reduce(function (acc, c, k) { return (k ? acc + dl(k - 1) : '') + (c[r] != null ? c[r] : ''); }, ''));
    }
    return R(joinLines(out), errJoin(errs), errs.length ? 1 : 0);
  });
  def('diff', 2, 'diff FILE1 FILE2', 'Compare two files line by line (normal diff format: < lines only in FILE1, > lines only in FILE2). Exit code 1 means they differ.', '-q -s -i -w', function (a, io, sh) {
    var g = getopt('diff', a, { f: 'qsiwbuB' });
    if (g.err || g.help) return bad(g, 'diff');
    if (g.o.u) return R('', 'diff: -u (unified format) is not available in Kestrel Terminal; use plain diff FILE1 FILE2', 2);
    if (g.rest.length !== 2) return R('', g.rest.length < 2 ? "diff: missing operand after '" + (g.rest[0] || 'diff') + "'\ndiff: Try 'diff --help' for more information." : "diff: extra operand '" + g.rest[2] + "'\ndiff: Try 'diff --help' for more information.", 2);
    var T = [];
    for (var f = 0; f < 2; f++) {
      if (g.rest[f] === '-') { T.push(io.stdin || ''); continue; }
      var rf = sh.readFile(g.rest[f]);
      if (rf.err) return R('', 'diff: ' + g.rest[f] + ': ' + rf.err, 2);
      T.push(rf.text);
    }
    var A = lines(T[0]), Bl = lines(T[1]);
    function key(x) { if (g.o.w) x = x.replace(/\s+/g, ''); else if (g.o.b) x = x.replace(/\s+/g, ' ').trim(); return g.o.i ? x.toLowerCase() : x; }
    var n = A.length, m = Bl.length;
    if (n * m > 4e6) return R('', 'diff: files too large to compare in Kestrel Terminal', 2);
    var L = [];
    for (var i = n; i >= 0; i--) { L[i] = new Int32Array(m + 1); for (var j = m - 1; j >= 0 && i < n; j--) L[i][j] = key(A[i]) === key(Bl[j]) ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]); }
    var hunks = [], x = 0, y = 0, cur = null;
    while (x < n || y < m) {
      if (x < n && y < m && key(A[x]) === key(Bl[y])) { if (cur) { hunks.push(cur); cur = null; } x++; y++; continue; }
      if (!cur) cur = { a0: x, b0: y, del: [], add: [] };
      if (y >= m || (x < n && L[x + 1][y] >= L[x][y + 1])) cur.del.push(A[x++]); else cur.add.push(Bl[y++]);
    }
    if (cur) hunks.push(cur);
    if (!hunks.length) return R(g.o.s ? 'Files ' + g.rest[0] + ' and ' + g.rest[1] + ' are identical\n' : '', '', 0);
    if (g.o.q) return R('Files ' + g.rest[0] + ' and ' + g.rest[1] + ' differ\n', '', 1);
    function rng(s, k) { return k <= 1 ? String(s + (k ? 1 : 0)) : (s + 1) + ',' + (s + k); }
    var out = [];
    hunks.forEach(function (h) {
      var op = h.del.length && h.add.length ? 'c' : h.del.length ? 'd' : 'a';
      out.push((op === 'a' ? String(h.a0) : rng(h.a0, h.del.length)) + op + (op === 'd' ? String(h.b0) : rng(h.b0, h.add.length)));
      h.del.forEach(function (l) { out.push('< ' + l); });
      if (op === 'c') out.push('---');
      h.add.forEach(function (l) { out.push('> ' + l); });
    });
    return R(joinLines(out), '', 1);
  });
  function exitFn(a, io, sh) {
    if (sh.userStack.length) {
      var s = sh.userStack.pop();
      sh.user = s.user; sh.cwd = s.cwd; sh.env.HOME = s.env.HOME; sh.env.USER = s.env.USER; sh.env.LOGNAME = s.env.LOGNAME;
      return R('logout\n');
    }
    var r = R('logout\n'); r.exit = true; return r;
  }
  def('exit', 4, 'exit', 'Leave a root shell (or restart this session).', '', exitFn);
  def('logout', 4, 'logout', 'Same as exit.', '', exitFn);
  def('su', 4, 'su [-] [USER]', 'Switch user. Use sudo -i in this lab.', '', function (a, io, sh) {
    if (sh.user.uid === 0) { var u = a.filter(function (x) { return x !== '-' && x !== '-l'; })[0] || 'root'; if (!sh.users[u]) return R('', 'su: user ' + u + ' does not exist or the user entry does not contain all the required fields', 1); sh.pushUser(u, a.indexOf('-') >= 0); return R(''); }
    return R('', 'Password: \nsu: Authentication failure', 1);
  });
  function shellFn(a, io, sh) {
    if (a[0] === '-c' && a[1] != null) return sh.execBashR(a[1]);
    if (a.length && a[0] !== '-p' && a[0] !== '-i' && a[0] !== '-l') {
      var r = sh.readFile(a[0]);
      if (r.err) return R('', 'bash: ' + a[0] + ': ' + r.err, 127);
      return R('', 'bash: running scripts is disabled in Kestrel Terminal. Read it with cat instead.', 126);
    }
    return R('', 'Kestrel Terminal: you are already in an interactive shell.', 0);
  }
  def('bash', 4, 'bash -c "COMMANDS"', 'Run a command string.', '-c', shellFn);
  def('sh', 4, 'sh -c "COMMANDS"', 'Run a command string.', '-c', shellFn);
  def('dash', 4, 'dash -c "COMMANDS"', 'Run a command string.', '-c', shellFn);
  def('alias', 4, 'alias', 'Show aliases.', '', function () { return R("alias grep='grep --color=auto'\nalias l='ls -CF'\nalias la='ls -A'\nalias ll='ls -alF'\nalias ls='ls --color=auto'\n"); });
  def('help', 4, 'help', 'List the commands available in this lab.', '', function (a, io, sh) {
    var h = sh.help(), out = ['Kestrel Terminal (bash). Commands available in this lab:', ''];
    h.groups.forEach(function (gr) { out.push(gr.title + ':'); out.push('  ' + gr.items.map(function (x) { return x.name; }).join('  ')); out.push(''); });
    out.push('Type COMMAND --help for the options supported here, or open the Commands panel.');
    return R(joinLines(out));
  });
  def('man', 4, 'man COMMAND', 'Short manual for a command in this lab.', '', function (a, io, sh) {
    if (!a[0]) return R('', 'What manual page do you want?\nFor example, try \'man man\'.', 1);
    var b = BASH[a[0]], p = sh.findProgram(a[0]);
    if (p) return R(a[0] + ' (scenario program)\n\n  ' + (p.summary || '') + '\n\nUsage: ' + (p.usage || a[0]) + '\n');
    if (!b) return R('', 'No manual entry for ' + a[0], 16);
    return R(a[0].toUpperCase() + '\n\nUsage: ' + b.usage + '\n\n' + b.desc + '\n\nOptions supported in Kestrel Terminal: ' + (b.flags || 'none') + '\n');
  });
  function wrGuard(sh, p, verb) {
    var segs = sh.resolve(p);
    if (!sh.fs.isWritable(segs)) return verb + " '" + p + "': " + (sh.isRoot() ? 'Read-only file system' : 'Permission denied');
    return null;
  }
  def('touch', 0, 'touch FILE...', 'Create an empty file (only in /tmp or your home folder).', '', function (a, io, sh) {
    var errs = [];
    a.forEach(function (f) {
      var e = wrGuard(sh, f, 'touch: cannot touch'); if (e) { errs.push(e); return; }
      var r = sh.lookup(f); if (!r.err) { r.node.mtime = sh.now(); return; }
      var we = sh.writePath(f, '', true); if (we) errs.push("touch: cannot touch '" + f + "': " + we);
    });
    return R('', errJoin(errs), errs.length ? 1 : 0);
  });
  def('mkdir', 0, 'mkdir [-p] DIR...', 'Create directories (only in /tmp or your home folder).', '-p', function (a, io, sh) {
    var g = getopt('mkdir', a, { f: 'pv', v: 'm' });
    if (g.err || g.help) return bad(g, 'mkdir');
    var errs = [];
    g.rest.forEach(function (d) {
      var segs = sh.resolve(d);
      var e = wrGuard(sh, d, 'mkdir: cannot create directory'); if (e) { errs.push(e); return; }
      if (!sh.fs.walk(segs).err) { if (!g.o.p) errs.push("mkdir: cannot create directory '" + d + "': File exists"); return; }
      if (!g.o.p && sh.fs.walk(segs.slice(0, -1)).err) { errs.push("mkdir: cannot create directory '" + d + "': No such file or directory"); return; }
      sh.fs.ensureDir(segs, { mode: 509, owner: sh.user.name, group: sh.groupName(sh.user.gid), mtime: sh.now() });
    });
    return R('', errJoin(errs), errs.length ? 1 : 0);
  });
  def('rm', 0, 'rm [-r] [-f] FILE...', 'Remove files you created in /tmp or your home folder. Evidence cannot be removed.', '-r -f', function (a, io, sh) {
    var g = getopt('rm', a, { f: 'rRfiv', l: { recursive: 'r', force: 'f' } });
    if (g.err || g.help) return bad(g, 'rm');
    var errs = [];
    g.rest.forEach(function (f) {
      var r = sh.lookup(f, true);
      if (r.err) { if (!g.o.f) errs.push("rm: cannot remove '" + f + "': " + r.err); return; }
      if (!sh.fs.isWritable(r.segs) || sh.fs.isWritable(r.segs) && sh.fs.writable.indexOf(sh.fs.str(r.segs)) >= 0) { errs.push("rm: cannot remove '" + f + "': " + (sh.isRoot() ? 'Read-only file system' : 'Permission denied')); return; }
      if (r.node.type === 'd' && !(g.o.r || g.o.R)) { errs.push("rm: cannot remove '" + f + "': Is a directory"); return; }
      var par = sh.fs.walk(r.segs.slice(0, -1)).node;
      delete par.children[sh.fs.key(r.node.name)];
    });
    return R('', errJoin(errs), errs.length ? 1 : 0);
  });
  def('cp', 0, 'cp SOURCE DEST', 'Copy a file into /tmp or your home folder.', '', function (a, io, sh) {
    var g = getopt('cp', a, { f: 'rRpaivf' });
    if (g.err || g.help) return bad(g, 'cp');
    if (g.rest.length < 2) return R('', 'cp: missing destination file operand', 1);
    var dest = g.rest.pop(), errs = [];
    var dr = sh.lookup(dest), isDir = !dr.err && dr.node.type === 'd';
    g.rest.forEach(function (s) {
      var r = sh.lookup(s);
      if (r.err) { errs.push("cp: cannot stat '" + s + "': " + r.err); return; }
      if (r.node.type === 'd') { errs.push("cp: -r not specified; omitting directory '" + s + "'"); return; }
      if (!sh.fs.can(r.node, sh.user, 4)) { errs.push("cp: cannot open '" + s + "' for reading: Permission denied"); return; }
      var target = isDir ? dest.replace(/\/$/, '') + '/' + r.node.name : dest;
      var e = sh.writePath(target, sh.fileText(r.node), false);
      if (e) { errs.push("cp: cannot create regular file '" + target + "': " + e); return; }
      var t = sh.lookup(target).node;
      ['binary', 'fileType', 'sha256', 'md5', 'sha1', 'strings', 'size', 'synth'].forEach(function (k) { if (r.node[k] != null) t[k] = r.node[k]; });
    });
    return R('', errJoin(errs), errs.length ? 1 : 0);
  });
  def('mv', 0, 'mv SOURCE DEST', 'Rename a file you created in /tmp or your home folder.', '', function (a, io, sh) {
    if (a.length !== 2) return R('', 'mv: needs a source and a destination', 1);
    var r = sh.lookup(a[0], true);
    if (r.err) return R('', "mv: cannot stat '" + a[0] + "': " + r.err, 1);
    if (!sh.fs.isWritable(r.segs)) return R('', "mv: cannot move '" + a[0] + "': " + (sh.isRoot() ? 'Read-only file system' : 'Permission denied'), 1);
    var c = BASH.cp.fn(a, io, sh); if (c.code) return c;
    var par = sh.fs.walk(r.segs.slice(0, -1)).node; delete par.children[sh.fs.key(r.node.name)];
    return R('');
  });

  def('zeek-cut', 2, 'zeek-cut [-d] [-u] [-c] [-n] [FIELD...] < LOG', 'Select columns from a Zeek TSV log by field name. cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p', '-d -u -c -n -F SEP -D FMT', function (a, io, sh) {
    var g = getopt('zeek-cut', a, { f: 'acdnuUC', v: 'FD', l: {} });
    if (g.err || g.help) return bad(g, 'zeek-cut');
    var o = g.o, want = g.rest, t = io.stdin || '', fields = null, types = null, sep = '\t', out = [], outSep = o.F != null ? unescapeC(o.F) : '\t';
    if (o.d === true) o.d = true;
    lines(t).forEach(function (l) {
      if (l[0] === '#') {
        if (/^#separator /.test(l)) sep = unescapeC(l.slice(11).trim());
        var parts = l.split(sep);
        if (parts[0] === '#fields') fields = parts.slice(1);
        if (parts[0] === '#types') types = parts.slice(1);
        if (o.c || o.C) {
          if (parts[0] === '#fields' || parts[0] === '#types') {
            var idx0 = sel(); out.push([parts[0]].concat(idx0.map(function (i) { return parts[i + 1]; })).join(sep));
          } else out.push(l);
        }
        return;
      }
      if (!fields) return;
      var f = l.split(sep), idx = sel();
      out.push(idx.map(function (i) {
        var v = f[i] == null ? '-' : f[i];
        if ((o.d || o.u || o.D) && types && types[i] === 'time' && /^\d/.test(v)) {
          var ms = Math.round(parseFloat(v) * 1000);
          v = o.D ? strftime(o.D, ms, o.u ? 0 : sh.off) : strftime('%Y-%m-%dT%H:%M:%S', ms, o.u ? 0 : sh.off) + offStr(o.u ? 0 : sh.off);
        }
        return v;
      }).join(outSep));
    });
    function sel() {
      if (!want.length) return fields.map(function (x, i) { return i; });
      if (o.n) return fields.map(function (x, i) { return i; }).filter(function (i) { return want.indexOf(fields[i]) < 0; });
      return want.map(function (w) { return fields.indexOf(w); }).map(function (i) { return i; }).filter(function (i) { return true; });
    }
    return R(joinLines(out));
  });

  var AWK_KW = { BEGIN: 1, END: 1, 'if': 1, 'else': 1, 'while': 1, 'for': 1, 'do': 1, 'in': 1, next: 1, nextfile: 1, exit: 1, print: 1, printf: 1, 'delete': 1, getline: 1, 'function': 1, 'return': 1, 'break': 1, 'continue': 1 };
  var AWK_FN = { length: 1, substr: 1, index: 1, split: 1, sub: 1, gsub: 1, match: 1, sprintf: 1, tolower: 1, toupper: 1, 'int': 1, sqrt: 1, log: 1, exp: 1, sin: 1, cos: 1, atan2: 1, rand: 1, srand: 1, system: 1, close: 1, strftime: 1, systime: 1, fflush: 1 };
  var AWK_OPS = ['**=', '+=', '-=', '*=', '/=', '%=', '^=', '==', '<=', '>=', '!=', '++', '--', '&&', '||', '!~', '>>', '**', '+', '-', '*', '/', '%', '^', '!', '>', '<', '|', '?', ':', '~', '$', '=', '(', ')', '{', '}', '[', ']', ';', ','];

  function awkLex(src) {
    var toks = [], i = 0, n = src.length;
    function last() { return toks[toks.length - 1]; }
    function regexOk() {
      var t = last();
      if (!t) return true;
      if (t.t === 'num' || t.t === 'str' || t.t === 'name' || t.t === 'fn' || t.t === 're') return false;
      if (t.t === 'op' && (t.v === ')' || t.v === ']' || t.v === '$' || t.v === '++' || t.v === '--')) return false;
      if (t.t === 'kw' && t.v === 'getline') return false;
      return true;
    }
    while (i < n) {
      var c = src[i];
      if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
      if (c === '\\' && src[i + 1] === '\n') { i += 2; continue; }
      if (c === '\n') { toks.push({ t: 'nl' }); i++; continue; }
      if (c === '#') { while (i < n && src[i] !== '\n') i++; continue; }
      if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
        var m = /^(0[xX][0-9a-fA-F]+|(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?)/.exec(src.slice(i));
        toks.push({ t: 'num', v: Number(m[0]) }); i += m[0].length; continue;
      }
      if (c === '"') {
        var s = '', j = i + 1;
        while (j < n && src[j] !== '"') {
          if (src[j] === '\\' && j + 1 < n) {
            var d = src[j + 1];
            if (d === '/') { s += '/'; j += 2; continue; }
            var esc = /^\\([0-7]{1,3}|[abfnrtv\\"])/.exec(src.slice(j));
            if (esc) { s += unescapeC(esc[0]); j += esc[0].length; continue; }
            s += '\\' + d; j += 2; continue;
          }
          s += src[j++];
        }
        if (j >= n) throw new Error('runaway string constant "' + s.slice(0, 10) + ' ...');
        toks.push({ t: 'str', v: s }); i = j + 1; continue;
      }
      if (c === '/' && regexOk()) {
        var r = '', k = i + 1, br = false;
        while (k < n && (src[k] !== '/' || br)) {
          if (src[k] === '\\' && k + 1 < n) { r += src[k] + src[k + 1]; k += 2; continue; }
          if (src[k] === '[') br = true; else if (src[k] === ']') br = false;
          if (src[k] === '\n') throw new Error('newline in regex');
          r += src[k++];
        }
        if (k >= n) throw new Error('unterminated regexp');
        toks.push({ t: 're', v: r }); i = k + 1; continue;
      }
      if (/[A-Za-z_]/.test(c)) {
        var w = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i))[0];
        i += w.length;
        if (AWK_KW[w]) toks.push({ t: 'kw', v: w });
        else if (AWK_FN[w]) toks.push({ t: 'fn', v: w });
        else toks.push({ t: 'name', v: w });
        continue;
      }
      var op = null;
      for (var q = 0; q < AWK_OPS.length; q++) if (src.substr(i, AWK_OPS[q].length) === AWK_OPS[q]) { op = AWK_OPS[q]; break; }
      if (!op) throw new Error("syntax error at source line 1: unexpected character '" + c + "'");
      toks.push({ t: 'op', v: op === '**' ? '^' : op === '**=' ? '^=' : op }); i += op.length;
    }
    toks.push({ t: 'eof' });
    return toks;
  }

  function awkParse(src) {
    var T = awkLex(src), p = 0;
    function pk(o) { return T[p + (o || 0)]; }
    function is(t, v) { var x = T[p]; return x.t === t && (v == null || x.v === v); }
    function isOp(v) { return is('op', v); }
    function eat(t, v) { if (!is(t, v)) throw new Error('syntax error near ' + desc(T[p])); return T[p++]; }
    function desc(t) { return t.t === 'eof' ? 'end of program' : t.t === 'nl' ? 'newline' : "'" + (t.v != null ? t.v : t.t) + "'"; }
    function nls() { while (is('nl')) p++; }
    function optNl() { while (is('nl') || isOp(';')) p++; }
    var prog = { begin: [], end: [], rules: [] };
    optNl();
    while (!is('eof')) {
      if (is('kw', 'BEGIN')) { p++; nls(); prog.begin.push(block()); }
      else if (is('kw', 'END')) { p++; nls(); prog.end.push(block()); }
      else if (is('kw', 'function')) throw new Error('user-defined functions are not supported in Kestrel Terminal');
      else {
        var rule = { pat: null, pat2: null, act: null };
        if (!isOp('{')) {
          rule.pat = expr();
          if (isOp(',')) { p++; nls(); rule.pat2 = expr(); }
        }
        if (isOp('{')) rule.act = block();
        prog.rules.push(rule);
      }
      optNl();
    }
    return prog;

    function block() {
      eat('op', '{');
      var list = [];
      optNl();
      while (!isOp('}')) { list.push(stmt()); optNl(); }
      eat('op', '}');
      return { k: 'block', s: list };
    }
    function simpleEnd() { if (isOp(';') || is('nl')) { p++; return; } if (isOp('}') || is('eof')) return; throw new Error('syntax error near ' + desc(T[p])); }
    function stmtBody() { nls(); if (isOp(';')) { p++; return { k: 'block', s: [] }; } return stmt(); }
    function stmt() {
      if (isOp('{')) return block();
      if (is('kw', 'if')) {
        p++; eat('op', '('); var c = expr(); eat('op', ')');
        var th = stmtBody(), el = null;
        var save = p; optNl();
        if (is('kw', 'else')) { p++; el = stmtBody(); } else p = save;
        return { k: 'if', c: c, t: th, e: el };
      }
      if (is('kw', 'while')) { p++; eat('op', '('); var wc = expr(); eat('op', ')'); if (isOp(';')) { p++; return { k: 'while', c: wc, b: { k: 'block', s: [] } }; } return { k: 'while', c: wc, b: stmtBody() }; }
      if (is('kw', 'do')) { p++; var db = stmtBody(); optNl(); eat('kw', 'while'); eat('op', '('); var dc = expr(); eat('op', ')'); simpleEnd(); return { k: 'do', b: db, c: dc }; }
      if (is('kw', 'for')) {
        p++; eat('op', '(');
        if (is('name') && pk(1).t === 'kw' && pk(1).v === 'in' && pk(2).t === 'name' && pk(3).t === 'op' && pk(3).v === ')') {
          var vn = T[p].v, an = T[p + 2].v; p += 4;
          return { k: 'forin', v: vn, a: an, b: stmtBody() };
        }
        var init = isOp(';') ? null : simpleStmt(); eat('op', ';'); nls();
        var cond = isOp(';') ? null : expr(); eat('op', ';'); nls();
        var step = isOp(')') ? null : simpleStmt(); eat('op', ')');
        if (isOp(';')) { p++; return { k: 'for', i: init, c: cond, s: step, b: { k: 'block', s: [] } }; }
        return { k: 'for', i: init, c: cond, s: step, b: stmtBody() };
      }
      if (isOp(';')) { p++; return { k: 'block', s: [] }; }
      var s = simpleStmt();
      simpleEnd();
      return s;
    }
    function simpleStmt() {
      if (is('kw', 'print') || is('kw', 'printf')) {
        var pf = T[p++].v === 'printf', args = [];
        if (isOp('(')) {
          var save = p;
          try {
            p++;
            var list = [expr(false)];
            while (isOp(',')) { p++; nls(); list.push(expr(false)); }
            eat('op', ')');
            if (isOp(';') || is('nl') || isOp('}') || is('eof') || isOp('>') || isOp('>>') || isOp('|')) args = list;
            else { p = save; args = exprList(); }
          } catch (e) { p = save; args = exprList(); }
        } else if (!(isOp(';') || is('nl') || isOp('}') || is('eof') || isOp('>') || isOp('>>') || isOp('|'))) args = exprList();
        var redir = null;
        if (isOp('>') || isOp('>>') || isOp('|')) { var rop = T[p++].v; redir = { op: rop, e: primaryish() }; }
        return { k: 'print', pf: pf, args: args, redir: redir };
      }
      if (is('kw', 'next')) { p++; return { k: 'next' }; }
      if (is('kw', 'nextfile')) { p++; return { k: 'next' }; }
      if (is('kw', 'break')) { p++; return { k: 'break' }; }
      if (is('kw', 'continue')) { p++; return { k: 'continue' }; }
      if (is('kw', 'exit')) { p++; var ee = (isOp(';') || is('nl') || isOp('}') || is('eof')) ? null : expr(); return { k: 'exit', e: ee }; }
      if (is('kw', 'return')) throw new Error('return outside function');
      if (is('kw', 'getline')) throw new Error('getline is not supported in Kestrel Terminal');
      if (is('kw', 'delete')) {
        p++; var nm = eat('name').v;
        if (isOp('[')) { p++; var subs = [expr()]; while (isOp(',')) { p++; subs.push(expr()); } eat('op', ']'); return { k: 'delete', n: nm, subs: subs }; }
        return { k: 'delete', n: nm, subs: null };
      }
      return { k: 'expr', e: expr() };
    }
    function exprList() { var l = [expr(true)]; while (isOp(',')) { p++; nls(); l.push(expr(true)); } return l; }
    function primaryish() { return concat(true); }
    function expr(noGt) { return ternary(noGt); }
    function isLv(e) { return e.k === 'var' || e.k === 'field' || e.k === 'idx'; }
    function ternary(noGt) {
      var c = orE(noGt);
      if (isOp('?')) { p++; nls(); var a = ternary(noGt); nls(); eat('op', ':'); nls(); var b = ternary(noGt); return { k: 'cond', c: c, a: a, b: b }; }
      if (isLv(c) && is('op') && /^(=|\+=|-=|\*=|\/=|%=|\^=)$/.test(T[p].v)) { var op = T[p++].v; nls(); var rhs = ternary(noGt); return { k: 'assign', op: op, lv: c, e: rhs }; }
      return c;
    }
    function orE(noGt) { var l = andE(noGt); while (isOp('||')) { p++; nls(); l = { k: 'or', l: l, r: andE(noGt) }; } return l; }
    function andE(noGt) { var l = inE(noGt); while (isOp('&&')) { p++; nls(); l = { k: 'and', l: l, r: inE(noGt) }; } return l; }
    function inE(noGt) { var l = matchE(noGt); while (is('kw', 'in')) { p++; var a = eat('name').v; l = { k: 'in', subs: l.k === 'glist' ? l.list : [l], a: a }; } return l; }
    function matchE(noGt) { var l = rel(noGt); while (isOp('~') || isOp('!~')) { var neg = T[p++].v === '!~'; l = { k: 'match', neg: neg, l: l, r: rel(noGt) }; } return l; }
    function rel(noGt) {
      var l = concat(noGt);
      if (is('op') && /^(<|<=|==|!=|>=|>)$/.test(T[p].v) && !(noGt && T[p].v === '>')) { var op = T[p++].v; return { k: 'cmp', op: op, l: l, r: concat(noGt) }; }
      return l;
    }
    function startsPrimary() {
      var t = T[p];
      if (t.t === 'num' || t.t === 'str' || t.t === 're' || t.t === 'name' || t.t === 'fn') return true;
      if (t.t === 'op' && (t.v === '$' || t.v === '(' || t.v === '!' || t.v === '++' || t.v === '--' || t.v === '-' && false)) return t.v !== '!';
      return false;
    }
    function concat(noGt) {
      var l = additive();
      while (startsPrimary() && !(is('kw', 'in'))) l = { k: 'cat', l: l, r: additive() };
      return l;
    }
    function additive() { var l = mul(); while (isOp('+') || isOp('-')) { var op = T[p++].v; l = { k: 'bin', op: op, l: l, r: mul() }; } return l; }
    function mul() { var l = unary(); while (isOp('*') || isOp('/') || isOp('%')) { var op = T[p++].v; l = { k: 'bin', op: op, l: l, r: unary() }; } return l; }
    function unary() {
      if (isOp('!')) { p++; return { k: 'not', e: unary() }; }
      if (isOp('-')) { p++; return { k: 'neg', e: unary() }; }
      if (isOp('+')) { p++; return { k: 'pos', e: unary() }; }
      return pow();
    }
    function pow() {
      var b = postfix();
      if (isOp('^')) { p++; var e = isOp('-') ? (p++, { k: 'neg', e: pow() }) : pow(); return { k: 'bin', op: '^', l: b, r: e }; }
      return b;
    }
    function postfix() {
      var e = primary();
      if (isLv(e) && (isOp('++') || isOp('--'))) return { k: 'post', op: T[p++].v, lv: e };
      return e;
    }
    function primary() {
      var t = T[p];
      if (t.t === 'num') { p++; return { k: 'num', v: t.v }; }
      if (t.t === 'str') { p++; return { k: 'str', v: t.v }; }
      if (t.t === 're') { p++; return { k: 're', v: t.v }; }
      if (t.t === 'op' && t.v === '$') { p++; var fe; if (isOp('++') || isOp('--')) { var o0 = T[p++].v; fe = { k: 'pre', op: o0, lv: primary() }; } else if (isOp('-')) { p++; fe = { k: 'neg', e: primary() }; } else fe = primary(); return { k: 'field', e: fe }; }
      if (t.t === 'op' && (t.v === '++' || t.v === '--')) { p++; var lv = primary(); if (!isLv(lv)) throw new Error('syntax error: ' + t.v + ' needs a variable'); return { k: 'pre', op: t.v, lv: lv }; }
      if (t.t === 'op' && t.v === '-') { p++; return { k: 'neg', e: primary() }; }
      if (t.t === 'op' && t.v === '!') { p++; return { k: 'not', e: primary() }; }
      if (t.t === 'op' && t.v === '(') {
        p++; nls();
        var e = expr(false);
        if (isOp(',')) { var list = [e]; while (isOp(',')) { p++; nls(); list.push(expr(false)); } eat('op', ')'); return { k: 'glist', list: list }; }
        nls(); eat('op', ')');
        return { k: 'group', e: e };
      }
      if (t.t === 'fn') {
        p++;
        if (t.v === 'length' && !isOp('(')) return { k: 'call', f: 'length', args: [] };
        eat('op', '(');
        var args = [];
        nls();
        if (!isOp(')')) { args.push(expr(false)); while (isOp(',')) { p++; nls(); args.push(expr(false)); } }
        eat('op', ')');
        return { k: 'call', f: t.v, args: args };
      }
      if (t.t === 'name') {
        p++;
        if (isOp('[')) { p++; var subs = [expr(false)]; while (isOp(',')) { p++; subs.push(expr(false)); } eat('op', ']'); return { k: 'idx', n: t.v, subs: subs }; }
        return { k: 'var', n: t.v };
      }
      if (t.t === 'kw' && t.v === 'getline') throw new Error('getline is not supported in Kestrel Terminal');
      throw new Error('syntax error near ' + desc(t));
    }
  }

  function AwkRun(prog, opts) {
    this.prog = prog; this.out = []; this.vars = { FS: ' ', OFS: ' ', ORS: '\n', RS: '\n', NR: 0, NF: 0, FNR: 0, FILENAME: '', SUBSEP: '\x1c', RSTART: 0, RLENGTH: -1, CONVFMT: '%.6g', OFMT: '%.6g' };
    this.arrays = {}; this.fields = ['']; this.steps = 0; this.reCache = {}; this.seed = 0; this.opts = opts || {};
    this.ENV = opts.env || {};
    this.now = opts.now || 0;
  }
  var A_NEXT = {}, A_BREAK = {}, A_CONT = {};
  function AwkExit(code) { this.code = code; }
  AwkRun.prototype.str = function (v) { return typeof v === 'number' ? fmtNum(v) : v == null ? '' : String(v); };
  AwkRun.prototype.num = function (v) { return typeof v === 'number' ? v : toNum(v); };
  AwkRun.prototype.re = function (v) {
    var s = typeof v === 'object' && v && v.re != null ? v.re : this.str(v);
    if (!this.reCache[s]) this.reCache[s] = new RegExp(ere2js(s));
    return this.reCache[s];
  };
  AwkRun.prototype.arr = function (n) {
    if (has(this.vars, n) && n !== 'ENVIRON') throw new Error("can't use scalar " + n + ' as array');
    if (n === 'ENVIRON' && !this.arrays.ENVIRON) { var m = new Map(), e = this.ENV; Object.keys(e).forEach(function (k) { m.set(k, e[k]); }); this.arrays.ENVIRON = m; }
    return this.arrays[n] || (this.arrays[n] = new Map());
  };
  AwkRun.prototype.setRecord = function (s) {
    this.fields = [s];
    var fs = this.str(this.vars.FS), parts;
    if (fs === ' ') { var t = s.replace(/^[ \t\n]+|[ \t\n]+$/g, ''); parts = t ? t.split(/[ \t\n]+/) : []; }
    else if (s === '') parts = [];
    else if (fs.length === 1 && fs !== '\\') parts = s.split(fs);
    else parts = s.split(new RegExp(ere2js(fs)));
    for (var i = 0; i < parts.length; i++) this.fields[i + 1] = parts[i];
    this.vars.NF = parts.length;
  };
  AwkRun.prototype.rebuild = function () {
    var nf = this.num(this.vars.NF), a = [];
    for (var i = 1; i <= nf; i++) a.push(this.fields[i] == null ? '' : this.fields[i]);
    this.fields.length = nf + 1;
    this.fields[0] = a.join(this.str(this.vars.OFS));
  };
  AwkRun.prototype.getField = function (i) {
    i = Math.floor(this.num(i));
    if (i < 0) throw new Error('trying to access out of range field ' + i);
    if (i === 0) return this.fields[0];
    return this.fields[i] == null ? '' : this.fields[i];
  };
  AwkRun.prototype.setField = function (i, v) {
    i = Math.floor(this.num(i));
    if (i === 0) { this.setRecord(this.str(v)); return; }
    this.fields[i] = this.str(v);
    if (i > this.vars.NF) { for (var k = this.vars.NF + 1; k < i; k++) if (this.fields[k] == null) this.fields[k] = ''; this.vars.NF = i; }
    this.rebuild();
  };
  AwkRun.prototype.key = function (subs) { var self = this; return subs.map(function (s) { return self.str(self.ev(s)); }).join(this.str(this.vars.SUBSEP)); };
  AwkRun.prototype.get = function (lv) {
    if (lv.k === 'var') {
      if (lv.n === 'NF') return this.vars.NF;
      if (this.arrays[lv.n]) throw new Error("attempt to use array " + lv.n + ' in a scalar context');
      return has(this.vars, lv.n) ? this.vars[lv.n] : '';
    }
    if (lv.k === 'field') return this.getField(this.ev(lv.e));
    var a = this.arr(lv.n), k = this.key(lv.subs);
    if (!a.has(k)) a.set(k, '');
    return a.get(k);
  };
  AwkRun.prototype.set = function (lv, v) {
    if (lv.k === 'var') {
      if (this.arrays[lv.n]) throw new Error("can't assign to " + lv.n + '; it is an array name');
      this.vars[lv.n] = v;
      if (lv.n === 'NF') { this.vars.NF = Math.max(0, Math.floor(this.num(v))); this.rebuild(); }
      return v;
    }
    if (lv.k === 'field') { this.setField(this.ev(lv.e), v); return v; }
    this.arr(lv.n).set(this.key(lv.subs), v);
    return v;
  };
  AwkRun.prototype.strLike = function (node) { return node.k === 'str' || node.k === 'cat' || (node.k === 'call' && /^(substr|sprintf|tolower|toupper)$/.test(node.f)) || (node.k === 'group' && this.strLike(node.e)); };
  AwkRun.prototype.truth = function (node, v) {
    if (typeof v === 'number') return v !== 0;
    if (node && node.k !== 'str' && node.k !== 'cat' && isNumStr(v)) return toNum(v) !== 0;
    return v !== '';
  };
  AwkRun.prototype.ev = function (e) {
    if (++this.steps > 30000000) throw new Error('program ran too long (stopped by Kestrel Terminal)');
    var v, l, r, self = this;
    switch (e.k) {
      case 'num': return e.v;
      case 'str': return e.v;
      case 're': return this.re({ re: e.v }).test(this.fields[0]) ? 1 : 0;
      case 'group': return this.ev(e.e);
      case 'glist': return this.key(e.list);
      case 'var': case 'field': case 'idx': return this.get(e);
      case 'assign': {
        var rv = this.ev(e.e);
        if (e.op !== '=') {
          var cur = this.num(this.get(e.lv)), n2 = this.num(rv);
          rv = e.op === '+=' ? cur + n2 : e.op === '-=' ? cur - n2 : e.op === '*=' ? cur * n2 : e.op === '/=' ? (n2 === 0 ? this.div0() : cur / n2) : e.op === '%=' ? cur % n2 : Math.pow(cur, n2);
        }
        return this.set(e.lv, rv);
      }
      case 'cond': return this.truth(e.c, this.ev(e.c)) ? this.ev(e.a) : this.ev(e.b);
      case 'or': return this.truth(e.l, this.ev(e.l)) || this.truth(e.r, this.ev(e.r)) ? 1 : 0;
      case 'and': return this.truth(e.l, this.ev(e.l)) && this.truth(e.r, this.ev(e.r)) ? 1 : 0;
      case 'in': return this.arr(e.a).has(this.key(e.subs)) ? 1 : 0;
      case 'match': {
        l = this.str(this.ev(e.l));
        var re = e.r.k === 're' ? this.re({ re: e.r.v }) : this.re(this.ev(e.r));
        v = re.test(l);
        return (e.neg ? !v : v) ? 1 : 0;
      }
      case 'cmp': {
        l = this.ev(e.l); r = this.ev(e.r);
        var numeric = !this.strLike(e.l) && !this.strLike(e.r) && (typeof l === 'number' || isNumStr(l)) && (typeof r === 'number' || isNumStr(r));
        var a = numeric ? this.num(l) : this.str(l), b = numeric ? this.num(r) : this.str(r);
        switch (e.op) { case '<': return a < b ? 1 : 0; case '<=': return a <= b ? 1 : 0; case '>': return a > b ? 1 : 0; case '>=': return a >= b ? 1 : 0; case '==': return a === b ? 1 : 0; default: return a !== b ? 1 : 0; }
      }
      case 'cat': return this.str(this.ev(e.l)) + this.str(this.ev(e.r));
      case 'bin': {
        l = this.num(this.ev(e.l)); r = this.num(this.ev(e.r));
        switch (e.op) { case '+': return l + r; case '-': return l - r; case '*': return l * r; case '/': return r === 0 ? this.div0() : l / r; case '%': return r === 0 ? this.div0() : l % r; default: return Math.pow(l, r); }
      }
      case 'neg': return -this.num(this.ev(e.e));
      case 'pos': return this.num(this.ev(e.e));
      case 'not': v = this.ev(e.e); return this.truth(e.e, v) ? 0 : 1;
      case 'pre': v = this.num(this.get(e.lv)) + (e.op === '++' ? 1 : -1); this.set(e.lv, v); return v;
      case 'post': v = this.num(this.get(e.lv)); this.set(e.lv, v + (e.op === '++' ? 1 : -1)); return v;
      case 'call': return this.call(e);
    }
    throw new Error('internal: ' + e.k);
  };
  AwkRun.prototype.div0 = function () { throw new Error('division by zero'); };
  AwkRun.prototype.call = function (e) {
    var a = e.args, self = this, s, t, re, n;
    function A(i) { return self.ev(a[i]); }
    switch (e.f) {
      case 'length':
        if (!a.length) return this.fields[0].length;
        if (a[0].k === 'var' && this.arrays[a[0].n]) return this.arrays[a[0].n].size;
        return this.str(A(0)).length;
      case 'substr': {
        s = this.str(A(0));
        var m = this.num(A(1)), ln = a.length > 2 ? this.num(A(2)) : Infinity;
        var start = Math.round(m), end = ln === Infinity ? Infinity : Math.round(m + ln);
        if (start < 1) start = 1;
        if (end > s.length + 1) end = s.length + 1;
        return end <= start ? '' : s.slice(start - 1, end - 1);
      }
      case 'index': s = this.str(A(0)); t = this.str(A(1)); return s.indexOf(t) + 1;
      case 'split': {
        s = this.str(A(0));
        if (a[1].k !== 'var') throw new Error('split: second argument is not an array');
        var arr = this.arrays[a[1].n] = new Map(), parts, fs = a.length > 2 ? (a[2].k === 're' ? { re: a[2].v } : A(2)) : this.vars.FS;
        if (typeof fs === 'object') parts = s === '' ? [] : s.split(this.re(fs));
        else { fs = this.str(fs); if (fs === ' ') { var tt = s.trim(); parts = tt ? tt.split(/\s+/) : []; } else if (s === '') parts = []; else if (fs.length === 1) parts = s.split(fs); else parts = s.split(this.re(fs)); }
        parts.forEach(function (x, i) { arr.set(String(i + 1), x); });
        return parts.length;
      }
      case 'sub': case 'gsub': {
        re = a[0].k === 're' ? this.re({ re: a[0].v }) : this.re(A(0));
        var repl = this.str(A(1)), target = a.length > 2 ? a[2] : { k: 'field', e: { k: 'num', v: 0 } };
        s = this.str(this.ev(target));
        var count = 0, g = e.f === 'gsub';
        var rg = new RegExp(re.source, 'g');
        var res = s.replace(rg, function (mt) {
          if (!g && count) return mt;
          count++;
          return repl.replace(/\\\\|\\&|&/g, function (x) { return x === '&' ? mt : x === '\\&' ? '&' : '\\'; });
        });
        if (count) this.set(target, res);
        return count;
      }
      case 'match': {
        s = this.str(A(0));
        re = a[1].k === 're' ? this.re({ re: a[1].v }) : this.re(A(1));
        var mm = re.exec(s);
        this.vars.RSTART = mm ? mm.index + 1 : 0; this.vars.RLENGTH = mm ? mm[0].length : -1;
        return this.vars.RSTART;
      }
      case 'sprintf': return sprintf(this.str(A(0)), a.slice(1).map(function (x) { return self.ev(x); }));
      case 'tolower': return this.str(A(0)).toLowerCase();
      case 'toupper': return this.str(A(0)).toUpperCase();
      case 'int': n = this.num(A(0)); return n < 0 ? Math.ceil(n) : Math.floor(n);
      case 'sqrt': return Math.sqrt(this.num(A(0)));
      case 'log': return Math.log(this.num(A(0)));
      case 'exp': return Math.exp(this.num(A(0)));
      case 'sin': return Math.sin(this.num(A(0)));
      case 'cos': return Math.cos(this.num(A(0)));
      case 'atan2': return Math.atan2(this.num(A(0)), this.num(A(1)));
      case 'rand': this.seed = (this.seed * 1103515245 + 12345) % 2147483648; return this.seed / 2147483648;
      case 'srand': var old = this.seed; this.seed = a.length ? this.num(A(0)) : 0; return old;
      case 'systime': return Math.floor(this.now / 1000);
      case 'strftime': {
        var fmt = a.length ? this.str(A(0)) : '%a %b %e %H:%M:%S %Z %Y', ts = a.length > 1 ? this.num(A(1)) : Math.floor(this.now / 1000);
        var utc = a.length > 2 && this.truth(a[2], A(2));
        return strftime(fmt, ts * 1000, utc ? 0 : (this.opts.off || 0), utc ? 'UTC' : this.opts.tz);
      }
      case 'close': case 'fflush': return 0;
      case 'system': throw new Error('system() is disabled in Kestrel Terminal');
    }
    throw new Error('function ' + e.f + ' not supported');
  };
  AwkRun.prototype.exec = function (s) {
    var self = this;
    if (++this.steps > 30000000) throw new Error('program ran too long (stopped by Kestrel Terminal)');
    switch (s.k) {
      case 'block': for (var i = 0; i < s.s.length; i++) this.exec(s.s[i]); return;
      case 'expr': this.ev(s.e); return;
      case 'print': {
        if (s.redir) throw new Error('output redirection inside awk is disabled here; redirect the whole command instead: awk ... > /tmp/out.txt');
        if (s.pf) {
          if (!s.args.length) throw new Error('printf: no format');
          var vals = s.args.map(function (x) { return self.ev(x); });
          this.out.push(sprintf(this.str(vals[0]), vals.slice(1).map(function (v) { return typeof v === 'number' ? v : v; })));
          return;
        }
        var parts = s.args.length ? s.args.map(function (x) { var v = self.ev(x); return typeof v === 'number' ? fmtNum(v) : self.str(v); }) : [this.fields[0]];
        this.out.push(parts.join(this.str(this.vars.OFS)) + this.str(this.vars.ORS));
        return;
      }
      case 'if': if (this.truth(s.c, this.ev(s.c))) this.exec(s.t); else if (s.e) this.exec(s.e); return;
      case 'while': while (this.truth(s.c, this.ev(s.c))) { try { this.exec(s.b); } catch (x) { if (x === A_BREAK) break; if (x !== A_CONT) throw x; } } return;
      case 'do': do { try { this.exec(s.b); } catch (x2) { if (x2 === A_BREAK) break; if (x2 !== A_CONT) throw x2; } } while (this.truth(s.c, this.ev(s.c))); return;
      case 'for':
        if (s.i) this.exec(s.i);
        while (!s.c || this.truth(s.c, this.ev(s.c))) {
          try { this.exec(s.b); } catch (x3) { if (x3 === A_BREAK) break; if (x3 !== A_CONT) throw x3; }
          if (s.s) this.exec(s.s);
        }
        return;
      case 'forin': {
        var keys = Array.from(this.arr(s.a).keys());
        for (var k = 0; k < keys.length; k++) {
          this.set({ k: 'var', n: s.v }, keys[k]);
          try { this.exec(s.b); } catch (x4) { if (x4 === A_BREAK) break; if (x4 !== A_CONT) throw x4; }
        }
        return;
      }
      case 'next': throw A_NEXT;
      case 'break': throw A_BREAK;
      case 'continue': throw A_CONT;
      case 'exit': throw new AwkExit(s.e ? this.num(this.ev(s.e)) : 0);
      case 'delete': {
        if (!s.subs) { this.arrays[s.n] = new Map(); return; }
        this.arr(s.n).delete(this.key(s.subs));
        return;
      }
    }
  };
  AwkRun.prototype.run = function (inputs) {
    var P = this.prog, self = this, code = 0, exiting = false;
    try {
      P.begin.forEach(function (b) { self.exec(b); });
    } catch (x) { if (x instanceof AwkExit) { code = x.code; exiting = true; } else if (x === A_NEXT) throw new Error('next used in BEGIN'); else throw x; }
    if (!exiting && (P.rules.length || P.end.length)) {
      var range = P.rules.map(function () { return false; });
      try {
        for (var f = 0; f < inputs.length; f++) {
          var inp = inputs[f];
          this.vars.FILENAME = inp.name; this.vars.FNR = 0;
          var L = lines(inp.text);
          for (var i = 0; i < L.length; i++) {
            this.vars.NR = this.num(this.vars.NR) + 1; this.vars.FNR = this.num(this.vars.FNR) + 1;
            this.setRecord(L[i]);
            try {
              for (var r = 0; r < P.rules.length; r++) {
                var rule = P.rules[r], hit;
                if (!rule.pat) hit = true;
                else if (rule.pat2) {
                  if (range[r]) { hit = true; if (this.truth(rule.pat2, this.ev(rule.pat2))) range[r] = false; }
                  else if (this.truth(rule.pat, this.ev(rule.pat))) { hit = true; if (!this.truth(rule.pat2, this.ev(rule.pat2))) range[r] = true; }
                  else hit = false;
                } else hit = this.truth(rule.pat, this.ev(rule.pat));
                if (!hit) continue;
                if (rule.act) this.exec(rule.act); else this.out.push(this.fields[0] + this.str(this.vars.ORS));
              }
            } catch (x) { if (x !== A_NEXT) throw x; }
          }
        }
      } catch (x) { if (x instanceof AwkExit) code = x.code; else throw x; }
    }
    try { P.end.forEach(function (b) { self.exec(b); }); }
    catch (x) { if (x instanceof AwkExit) code = x.code; else throw x; }
    return { out: this.out.join(''), code: code };
  };

  function awkCmd(a, io, sh) {
    var i = 0, fsv = null, assigns = [], progText = null;
    while (i < a.length && a[i][0] === '-' && a[i] !== '-') {
      var x = a[i];
      if (x === '--') { i++; break; }
      if (x === '--help') return R('Usage: ' + BASH.awk.usage + '\n' + BASH.awk.desc + '\n');
      if (x.slice(0, 2) === '-F') { fsv = x.length > 2 ? x.slice(2) : a[++i]; i++; continue; }
      if (x.slice(0, 2) === '-v') { assigns.push(x.length > 2 ? x.slice(2) : a[++i]); i++; continue; }
      if (x.slice(0, 2) === '-f') { var pf = x.length > 2 ? x.slice(2) : a[++i]; var rf = sh.readFile(pf); if (rf.err) return R('', 'awk: can\'t open file ' + pf, 2); progText = rf.text; i++; continue; }
      return R('', "awk: unsupported option '" + x + "'\nKestrel Terminal supports: awk [-F SEP] [-v VAR=VALUE] [-f FILE] 'PROGRAM' [FILE...]", 2);
    }
    if (progText == null) {
      if (i >= a.length) return R('', "usage: awk [-F fs][-v var=value] ['prog' | -f progfile][file ...]", 2);
      progText = a[i++];
    }
    var files = a.slice(i), prog;
    try { prog = awkParse(progText); } catch (e) { return R('', 'awk: ' + e.message + '\n awk: ' + progText.split('\n')[0].slice(0, 120), 2); }
    var run = new AwkRun(prog, { env: sh.env, now: sh.now(), off: sh.off, tz: sh.tz });
    if (fsv != null) run.vars.FS = fsv === 't' ? '\t' : unescapeC(fsv);
    var bad2 = null;
    assigns.forEach(function (as) { var k = as.indexOf('='); if (k < 1) bad2 = as; else run.vars[as.slice(0, k)] = unescapeC(as.slice(k + 1)); });
    if (bad2) return R('', "awk: invalid -v argument '" + bad2 + "'", 2);
    var inputs = [], errs = [];
    var fileArgs = files.filter(function (f) { return !/^[A-Za-z_][A-Za-z0-9_]*=/.test(f); });
    files.forEach(function (f) { if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(f)) { var k = f.indexOf('='); run.vars[f.slice(0, k)] = unescapeC(f.slice(k + 1)); } });
    if (!fileArgs.length) inputs.push({ name: '', text: io.stdin || '' });
    fileArgs.forEach(function (f) {
      if (f === '-') { inputs.push({ name: '-', text: io.stdin || '' }); return; }
      var r = sh.readFile(f);
      if (r.err) errs.push("awk: cannot open \"" + f + "\" (" + r.err + ')'); else inputs.push({ name: f, text: r.text });
    });
    if (errs.length && !inputs.length) return R('', errJoin(errs), 2);
    try {
      var res = run.run(inputs);
      return R(res.out, errJoin(errs), errs.length ? 2 : res.code);
    } catch (e) {
      return R(run.out.join(''), 'awk: ' + (e && e.message ? e.message : String(e)) + '\n' + errJoin(errs), 2);
    }
  }
  def('awk', 2, "awk [-F SEP] [-v VAR=VALUE] 'PROGRAM' [FILE...]", "Pattern scanning and field processing. awk '{print $1}', awk -F: '$3==0', awk '$9==404 {print $7}', awk '{c[$1]++} END {for (k in c) print c[k], k}'.", "-F SEP, -v VAR=VALUE, -f FILE; BEGIN/END, $N, $NF, $(NF-1), NR, NF, FS, OFS, arrays, if/for/while, ~ !~, printf, length substr index split sub gsub match tolower toupper int sprintf strftime", awkCmd);
  BASH.gawk = { name: 'gawk', cat: 2, usage: BASH.awk.usage, desc: 'GNU awk; same as awk here.', flags: BASH.awk.flags, fn: awkCmd, hide: true };
  BASH.mawk = { name: 'mawk', cat: 2, usage: BASH.awk.usage, desc: 'Same as awk here.', flags: BASH.awk.flags, fn: awkCmd, hide: true };

  function sedParse(script, ere) {
    var cmds = [], i = 0, n = script.length;
    function ws() { while (i < n && /[ \t]/.test(script[i])) i++; }
    function delim(d) {
      var s = '';
      while (i < n && script[i] !== d) {
        if (script[i] === '\\' && i + 1 < n) { if (script[i + 1] === d) { s += d; i += 2; continue; } if (script[i + 1] === 'n') { s += '\\n'; i += 2; continue; } s += script[i] + script[i + 1]; i += 2; continue; }
        if (script[i] === '\n') throw new Error('unterminated `s\' command');
        s += script[i++];
      }
      if (i >= n) throw new Error('unterminated `s\' command');
      i++;
      return s;
    }
    function conv(p) { return ere ? ere2js(p) : bre2js(p); }
    function addr() {
      ws();
      if (/[0-9]/.test(script[i] || '')) { var m = /^\d+/.exec(script.slice(i)); i += m[0].length; return { line: +m[0] }; }
      if (script[i] === '$') { i++; return { last: true }; }
      if (script[i] === '/' || script[i] === '\\') {
        var d = script[i] === '\\' ? script[++i] : '/'; i++;
        var re = delim(d), fl = '';
        if (script[i] === 'I') { fl = 'i'; i++; }
        return { re: new RegExp(conv(re), fl) };
      }
      return null;
    }
    while (i < n) {
      ws();
      if (script[i] === ';' || script[i] === '\n') { i++; continue; }
      if (i >= n) break;
      var c = { a1: addr(), a2: null, neg: false };
      if (c.a1) { ws(); if (script[i] === ',') { i++; c.a2 = addr(); if (!c.a2) throw new Error('unexpected `,\''); } }
      ws();
      if (script[i] === '!') { c.neg = true; i++; ws(); }
      var op = script[i++];
      c.op = op;
      if (op === 's') {
        var d = script[i++];
        var pat = delim(d), rep2 = delim(d), flags = '';
        while (i < n && /[gpiI0-9]/.test(script[i])) flags += script[i++];
        ws();
        if (script[i] === 'w') throw new Error('the w flag (write to file) is disabled here');
        c.re = new RegExp(pat === '' ? '(?:)' : conv(pat), (/[iI]/.test(flags) ? 'i' : '') + 'g');
        c.g = /g/.test(flags); c.p = /p/.test(flags); c.nth = +(flags.replace(/\D/g, '') || 0);
        c.rep = rep2;
      } else if (op === 'y') {
        var d2 = script[i++], src = unescapeC(delim(d2)), dst = unescapeC(delim(d2));
        if (src.length !== dst.length) throw new Error('strings for `y\' command are different lengths');
        c.src = src; c.dst = dst;
      } else if (op === 'a' || op === 'i' || op === 'c') {
        ws(); if (script[i] === '\\') { i++; if (script[i] === '\n') i++; }
        var t = ''; while (i < n && script[i] !== '\n' && script[i] !== ';') t += script[i++];
        c.text = unescapeC(t.replace(/^\s+/, ''));
      } else if (op === 'q' || op === 'Q') {
        ws(); var qm = /^\d+/.exec(script.slice(i)); if (qm) { c.code = +qm[0]; i += qm[0].length; }
      } else if (!/^[dpPn=lDNhHgGxz]$/.test(op || '')) throw new Error('unknown command: `' + op + "'");
      cmds.push(c);
    }
    return cmds;
  }
  function sedRepl(rep, m, groups) {
    var out = '';
    for (var i = 0; i < rep.length; i++) {
      var ch = rep[i];
      if (ch === '\\' && i + 1 < rep.length) {
        var d = rep[++i];
        if (/[0-9]/.test(d)) out += groups[+d] == null ? '' : groups[+d];
        else if (d === 'n') out += '\n'; else if (d === 't') out += '\t'; else if (d === '&') out += '&'; else out += d;
      } else if (ch === '&') out += m;
      else out += ch;
    }
    return out;
  }
  def('sed', 2, "sed [-n] [-E] 'SCRIPT' [FILE...]", "Stream editor. sed 's/old/new/g', sed -n '10,20p', sed '/^#/d', sed -n '/start/,/end/p'.", "-n -E -r -e SCRIPT; commands s///[gpiN] d p q = y; addresses N, $, /re/, N,M", function (a, io, sh) {
    var g = getopt('sed', a, { f: 'nErsuzi', v: 'ef', m: 'e', l: { quiet: 'n', silent: 'n', 'regexp-extended': 'E', expression: 'e', 'in-place': 'i' } });
    if (g.err || g.help) return bad(g, 'sed');
    var o = g.o, rest = g.rest.slice();
    if (o.i) return R('', 'sed: -i edits files in place and the evidence here is read-only.\nRedirect the output instead: sed ... FILE > /tmp/out.txt', 1);
    var script = o.e ? o.e.join('\n') : null;
    if (o.f) { var sf = sh.readFile(o.f); if (sf.err) return R('', 'sed: couldn\'t open file ' + o.f + ': ' + sf.err, 1); script = (script ? script + '\n' : '') + sf.text; }
    if (script == null) { if (!rest.length) return R('', 'Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...', 1); script = rest.shift(); }
    var cmds;
    try { cmds = sedParse(script, o.E || o.r); } catch (e) { return R('', 'sed: -e expression #1: ' + e.message, 1); }
    var all = [];
    var errs = eachInput(sh, 'sed', rest, io, function (t) { all = all.concat(lines(t)); });
    var out = [], active = cmds.map(function () { return false; }), quit = false, code = 0;
    function matchA(ad, ln, idx) { return ad.line != null ? idx + 1 === ad.line : ad.last ? idx === all.length - 1 : ad.re.test(ln); }
    for (var idx = 0; idx < all.length && !quit; idx++) {
      var ps = all[idx], deleted = false, appendT = [];
      for (var c = 0; c < cmds.length; c++) {
        var cm = cmds[c], sel;
        if (!cm.a1) sel = true;
        else if (!cm.a2) sel = matchA(cm.a1, ps, idx);
        else {
          if (active[c]) { sel = true; if (cm.a2.line != null ? idx + 1 >= cm.a2.line : matchA(cm.a2, ps, idx)) active[c] = false; }
          else if (matchA(cm.a1, ps, idx)) { sel = true; active[c] = !(cm.a2.line != null ? idx + 1 >= cm.a2.line : false); }
          else sel = false;
        }
        if (cm.neg) sel = !sel;
        if (!sel) continue;
        if (cm.op === 's') {
          var cnt = 0, did = false;
          cm.re.lastIndex = 0;
          ps = ps.replace(cm.re, function () {
            var args = Array.prototype.slice.call(arguments), m = args[0], grp = args.slice(0, -2);
            cnt++;
            if (cm.nth ? cnt === cm.nth || (cm.g && cnt > cm.nth) : (cm.g || cnt === 1)) { did = true; return sedRepl(cm.rep, m, grp); }
            return m;
          });
          if (did && cm.p) out.push(ps);
        } else if (cm.op === 'd') { deleted = true; break; }
        else if (cm.op === 'p') out.push(ps);
        else if (cm.op === '=') out.push(String(idx + 1));
        else if (cm.op === 'q') { quit = true; code = cm.code || 0; break; }
        else if (cm.op === 'Q') { quit = true; deleted = true; code = cm.code || 0; break; }
        else if (cm.op === 'y') { var y = ''; for (var k = 0; k < ps.length; k++) { var ix = cm.src.indexOf(ps[k]); y += ix >= 0 ? cm.dst[ix] : ps[k]; } ps = y; }
        else if (cm.op === 'a') appendT.push(cm.text);
        else if (cm.op === 'i') out.push(cm.text);
        else if (cm.op === 'c') { out.push(cm.text); deleted = true; break; }
        else if (cm.op === 'l') out.push(ps.replace(/\t/g, '\\t') + '$');
      }
      if (!deleted && !o.n) out.push(ps);
      out = out.concat(appendT);
    }
    return R(joinLines(out), errJoin(errs), errs.length ? 2 : code);
  });

  function PSDate(ms, off) { this.ms = ms; this.off = off || 0; }
  PSDate.prototype.valueOf = function () { return this.ms; };
  PSDate.prototype.toString = function () { var p = tparts(this.ms, this.off); return (p.M + 1) + '/' + p.D + '/' + p.Y + ' ' + (p.h % 12 || 12) + ':' + two(p.m) + ':' + two(p.s) + ' ' + (p.h < 12 ? 'AM' : 'PM'); };
  PSDate.prototype.fmt = function (f) {
    var p = tparts(this.ms, this.off);
    return String(f).replace(/yyyy|yy|MMMM|MMM|MM|M|dddd|ddd|dd|d|HH|H|hh|h|mm|m|ss|s|fff|tt|zzz|K/g, function (t) {
      switch (t) {
        case 'yyyy': return p.Y; case 'yy': return two(p.Y % 100); case 'MMMM': return ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'][p.M]; case 'MMM': return MON[p.M];
        case 'MM': return two(p.M + 1); case 'M': return p.M + 1; case 'dddd': return ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][p.wd]; case 'ddd': return WDAY[p.wd];
        case 'dd': return two(p.D); case 'd': return p.D; case 'HH': return two(p.h); case 'H': return p.h; case 'hh': return two(p.h % 12 || 12); case 'h': return p.h % 12 || 12;
        case 'mm': return two(p.m); case 'm': return p.m; case 'ss': return two(p.s); case 's': return p.s; case 'fff': return padL(p.ms, 3, '0'); case 'tt': return p.h < 12 ? 'AM' : 'PM';
        case 'zzz': case 'K': return offStr(this && this.off || 0, true);
      }
      return t;
    });
  };
  function isScalar(v) { return v == null || typeof v !== 'object' || v instanceof PSDate; }
  function psStr(v) {
    if (v == null) return '';
    if (v === true) return 'True';
    if (v === false) return 'False';
    if (Array.isArray(v)) return v.map(psStr).join(' ');
    if (typeof v === 'number') return fmtPsNum(v);
    if (typeof v === 'object' && !(v instanceof PSDate)) {
      if (v.__t === 'FileInfo' || v.__t === 'DirectoryInfo') return v.FullName;
      if (v.__block != null) return v.__block;
      if (v.__expr != null) return v.__expr;
      if (v.__t === 'Hashtable') return 'System.Collections.Hashtable';
      if (v.__t === 'Version') return [v.Major, v.Minor, v.Build, v.Revision].join('.');
      if (v.__t === 'SemVer') return [v.Major, v.Minor, v.Patch].join('.');
      if (v.__t === 'MatchInfo') return matchInfoStr(v);
      if (v.__fmt != null) return v.__fmt;
      return '@{' + psProps(v).map(function (k) { return k + '=' + psStr(v[k]); }).join('; ') + '}';
    }
    return String(v);
  }
  function hashArg(h) {
    return '@{' + psProps(h).map(function (k) { var v = h[k]; return k + '=' + (Array.isArray(v) ? v.map(psStr).join(',') : v && v.__block != null ? '{' + v.__block + '}' : psStr(v)); }).join('; ') + '}';
  }
  function fmtPsNum(n) { if (Math.floor(n) === n) return String(n); return String(Math.round(n * 1e10) / 1e10); }
  function psCell(v) {
    if (Array.isArray(v)) { var s = '{' + v.map(function (x) { return psStr(x); }).join(', ') + '}'; return s.length > 40 ? s.slice(0, 37) + '...' : s; }
    return psStr(v);
  }
  function psProps(o) {
    if (o.__cols) return o.__cols;
    return Object.keys(o).filter(function (k) { return k.slice(0, 2) !== '__' && o[k] !== undefined; });
  }
  function getProp(o, name) {
    if (o == null) return null;
    var lname = String(name).toLowerCase();
    if (Array.isArray(o)) {
      if (lname === 'count' || lname === 'length') return o.length;
      var vals = [];
      o.forEach(function (x) { var v = getProp(x, name); if (v != null) { if (Array.isArray(v)) vals.push.apply(vals, v); else vals.push(v); } });
      return vals;
    }
    if (typeof o === 'string') { if (lname === 'length') return o.length; if (lname === 'count') return 1; return null; }
    if (o instanceof PSDate) {
      var p = tparts(o.ms, o.off);
      return { year: p.Y, month: p.M + 1, day: p.D, hour: p.h, minute: p.m, second: p.s, dayofweek: ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][p.wd], date: new PSDate(o.ms - ((p.h * 3600 + p.m * 60 + p.s) * 1000 + p.ms), o.off) }[lname];
    }
    if (typeof o !== 'object') return lname === 'count' ? 1 : null;
    for (var k in o) if (k.toLowerCase() === lname) return o[k];
    if (lname === 'count') return 1;
    return null;
  }
  function matchInfoStr(m) {
    if (m.__stdin) return (m.__pre ? m.__pre.map(function (l) { return '  ' + l; }).join('\n') + '\n' : '') + (m.__ctx ? '> ' : '') + m.Line + (m.__post ? '\n' + m.__post.map(function (l) { return '  ' + l; }).join('\n') : '');
    var pfx = m.__rel + ':';
    if (m.__ctx) {
      var a = [];
      (m.__pre || []).forEach(function (l, i) { a.push('  ' + pfx + (m.LineNumber - m.__pre.length + i) + ':' + l); });
      a.push('> ' + pfx + m.LineNumber + ':' + m.Line);
      (m.__post || []).forEach(function (l, i) { a.push('  ' + pfx + (m.LineNumber + 1 + i) + ':' + l); });
      return a.join('\n');
    }
    return pfx + m.LineNumber + ':' + m.Line;
  }

  function psTable(rows, cols, right) {
    if (!rows.length) return '';
    var cells = rows.map(function (r) { return cols.map(function (c) { var s = psCell(getProp(r, c)), nl = s.indexOf('\n'); return nl >= 0 ? s.slice(0, nl).replace(/\r$/, '') + '...' : s; }); });
    var num = cols.map(function (c, i) { return right && right.indexOf(c) >= 0 || rows.every(function (r) { var v = getProp(r, c); return v == null || v === '' || typeof v === 'number'; }) && rows.some(function (r) { return typeof getProp(r, c) === 'number'; }); });
    var w = cols.map(function (c, i) { return Math.max(String(c).length, Math.max.apply(null, cells.map(function (r) { return r[i].length; }))); });
    function line(vals) { return vals.map(function (v, i) { return i === vals.length - 1 && !num[i] ? v : num[i] ? padL(v, w[i]) : padR(v, w[i]); }).join(' ').replace(/\s+$/, ''); }
    var out = ['', line(cols), line(cols.map(function (c) { return rep('-', String(c).length); }))];
    cells.forEach(function (r) { out.push(line(r)); });
    out.push('');
    return out.join('\n') + '\n';
  }
  function psList(rows, cols) {
    var out = [''];
    rows.forEach(function (r) {
      var cs = cols || psProps(r);
      var w = Math.max.apply(null, [0].concat(cs.map(function (c) { return c.length; })));
      cs.forEach(function (c) { out.push(padR(c, w) + ' : ' + psCell(getProp(r, c))); });
      out.push('');
    });
    return out.join('\n') + '\n';
  }
  var PS_VIEWS = {
    Hash: ['Algorithm', 'Hash', 'Path'], GroupInfo: ['Count', 'Name', 'Group'], TextMeasure: ['Lines', 'Words', 'Characters', 'Property'],
    History: ['Id', 'CommandLine'], PathInfo: ['Path'], CommandInfo: ['CommandType', 'Name', 'Version', 'Source']
  };
  function psModeStr(o) {
    var n = o.__node, d = n.type === 'd';
    return (d ? 'd' : n.type === 'l' ? 'l' : '-') + (d ? '-' : 'a') + (n.readonly ? 'r' : '-') + (n.hidden || n.name[0] === '.' && false ? 'h' : '-') + '-';
  }
  function psDirListing(group, sh) {
    var out = [], cur = null;
    group.forEach(function (o) {
      var dir = o.__parent;
      if (dir !== cur) {
        if (cur !== null) out.push('');
        out.push('', '    Directory: ' + dir, '');
        out.push(padR('Mode', 9) + padL('LastWriteTime', 25) + padL('Length', 15) + ' Name');
        out.push(padR('----', 9) + padL('-------------', 25) + padL('------', 15) + ' ----');
        cur = dir;
      }
      var p = tparts(o.__node.mtime, sh.off);
      var ds = (p.M + 1) + '/' + p.D + '/' + p.Y + ' ' + padL((p.h % 12 || 12) + ':' + two(p.m) + ' ' + (p.h < 12 ? 'AM' : 'PM'), 8);
      out.push(padR(o.Mode, 9) + padL(ds, 25) + padL(o.PSIsContainer ? '' : o.Length, 15) + ' ' + o.Name);
    });
    out.push('');
    return out.join('\n') + '\n';
  }
  function psRender(items, sh) {
    var out = '', i = 0;
    while (i < items.length) {
      var it = items[i];
      if (it == null) { i++; continue; }
      if (it instanceof PSDate) { out += '\n' + it.fmt('dddd, MMMM d, yyyy h:mm:ss tt') + '\n\n'; i++; continue; }
      if (isScalar(it)) { out += psStr(it) + '\n'; i++; continue; }
      if (Array.isArray(it)) { out += psRender(it, sh); i++; continue; }
      if (it.__fmt != null) { out += it.__fmt; i++; continue; }
      var keyOf = function (x) { return x.__t === 'DirectoryInfo' || x.__t === 'FileInfo' ? 'FileInfo' : x.__t === 'MatchInfo' ? 'MatchInfo' : (x.__t || 'obj') + (x.__cols ? '|' + x.__cols.join(',') : '|' + psProps(x).join(',')); };
      var key = keyOf(it);
      var grp = [];
      while (i < items.length && items[i] && !isScalar(items[i]) && !Array.isArray(items[i]) && items[i].__fmt == null && keyOf(items[i]) === key) grp.push(items[i++]);
      out += psRenderGroup(grp, sh);
    }
    return out;
  }
  function psRenderGroup(grp, sh) {
    var t = grp[0].__t;
    if (t === 'FileInfo' || t === 'DirectoryInfo') return psDirListing(grp, sh);
    if (t === 'MatchInfo') return '\n' + grp.map(matchInfoStr).join('\n') + '\n\n';
    if (t === 'Measure') return psList(grp, ['Count', 'Average', 'Sum', 'Maximum', 'Minimum', 'Property']);
    if (t === 'Hashtable') {
      var hl = ['', padR('Name', 30) + ' Value', padR('----', 30) + ' -----'];
      grp.forEach(function (h) { psProps(h).forEach(function (k) { hl.push(padR(k, 30) + ' ' + (Array.isArray(h[k]) ? '{' + h[k].map(psStr).join(', ') + '}' : psCell(h[k]))); }); });
      return hl.join('\n') + '\n\n';
    }
    if (t === 'Version' || t === 'SemVer') return psTable(grp, grp[0].__cols, ['Major', 'Minor', 'Build', 'Revision', 'Patch']);
    if (grp[0].ProviderName != null && grp[0].__cols && grp[0].__cols.join() === 'TimeCreated,Id,LevelDisplayName,Message') {
      var gout = '', gi = 0;
      while (gi < grp.length) {
        var pn = grp[gi].ProviderName, sub = [];
        while (gi < grp.length && grp[gi].ProviderName === pn) sub.push(grp[gi++]);
        gout += '\n   ProviderName: ' + pn + '\n' + psTable(sub, grp[0].__cols, ['Id']);
      }
      return gout;
    }
    if (t === 'MemberDef') {
      return '\n   TypeName: ' + grp[0].__type + '\n' + psTable(grp, ['Name', 'MemberType', 'Definition']);
    }
    var cols = PS_VIEWS[t] || grp[0].__cols || psProps(grp[0]);
    if (cols.length > 4 && !grp[0].__table) return psList(grp, cols);
    return psTable(grp, cols, t === 'GroupInfo' ? ['Count'] : t === 'History' ? ['Id'] : null);
  }

  function lexPs(line) {
    var toks = [], i = 0, n = line.length;
    function memberPath() {
      var path = [];
      while (line[i] === '.' && /[A-Za-z_]/.test(line[i + 1] || '')) { var m = /^\.([A-Za-z_][A-Za-z0-9_]*)/.exec(line.slice(i)); path.push(m[1]); i += m[0].length; }
      return path;
    }
    while (i < n) {
      var c = line[i], start = i;
      if (/\s/.test(c)) { i++; continue; }
      if (c === '#') break;
      if (c === '|') { if (line[i + 1] === '|') { toks.push({ t: 'oror' }); i += 2; } else { toks.push({ t: 'pipe' }); i++; } continue; }
      if (c === '&' && line[i + 1] === '&') { toks.push({ t: 'andand' }); i += 2; continue; }
      if (c === '&') { i++; continue; }
      if (c === ';') { toks.push({ t: 'semi' }); i++; continue; }
      if (c === ',') { toks.push({ t: 'comma' }); i++; continue; }
      if (c === '>' || (c === '2' && line[i + 1] === '>') || (c === '*' && line[i + 1] === '>')) {
        var m = /^(2>&1|\*>&1|2>>|2>|\*>|>>|>)/.exec(line.slice(i));
        toks.push({ t: 'redir', v: m[0] }); i += m[0].length; continue;
      }
      if (c === "'") {
        var s = '', j = i + 1;
        while (j < n) { if (line[j] === "'") { if (line[j + 1] === "'") { s += "'"; j += 2; continue; } break; } s += line[j++]; }
        if (j >= n) throw new Error("The string is missing the terminator: '.");
        i = j + 1; toks.push({ t: 'str', v: s, q: 1, raw: line.slice(start, i) }); continue;
      }
      if (c === '"') {
        var d = '', k = i + 1;
        while (k < n) {
          if (line[k] === '`' && k + 1 < n) { d += { n: '\n', t: '\t', '0': '\0', '"': '"', '`': '`', '$': '`$' }[line[k + 1]] || line[k + 1]; k += 2; continue; }
          if (line[k] === '"') { if (line[k + 1] === '"') { d += '"'; k += 2; continue; } break; }
          if (line[k] === '$' && line[k + 1] === '(') { var rb = readBalanced(line, k + 2, '(', ')'); if (rb) { d += line.slice(k, rb.end + 1); k = rb.end + 1; continue; } }
          d += line[k++];
        }
        if (k >= n) throw new Error('The string is missing the terminator: ".');
        i = k + 1; toks.push({ t: 'str', v: d, q: 2, raw: line.slice(start, i) }); continue;
      }
      if (c === '{') {
        var b = readBalanced(line, i + 1, '{', '}');
        if (!b) throw new Error("Missing closing '}' in statement block or type definition.");
        i = b.end + 1; toks.push({ t: 'block', v: b.text, raw: line.slice(start, i) }); continue;
      }
      if (c === '(' || (c === '@' && line[i + 1] === '(') || (c === '$' && line[i + 1] === '(')) {
        var off = c === '(' ? 1 : 2;
        var pr = readBalanced(line, i + off, '(', ')');
        if (!pr) throw new Error("Missing closing ')' in expression.");
        i = pr.end + 1;
        toks.push({ t: 'paren', v: pr.text, path: memberPath(), arr: c === '@', raw: line.slice(start, i) }); continue;
      }
      if (c === '@' && line[i + 1] === '{') {
        var hb = readBalanced(line, i + 2, '{', '}');
        if (!hb) throw new Error('Missing closing \'}\' in statement block or type definition.');
        i = hb.end + 1; toks.push({ t: 'hash', v: hb.text, raw: line.slice(start, i) }); continue;
      }
      if (c === '$') {
        var vm = /^\$(\{[^}]+\}|env:[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|_|\?)/i.exec(line.slice(i));
        if (!vm) { toks.push({ t: 'word', v: '$', raw: '$' }); i++; continue; }
        i += vm[0].length;
        var vn = vm[1].replace(/^\{|\}$/g, '');
        var path = memberPath();
        var idx = null;
        if (line[i] === '[') { var ib = readBalanced(line, i + 1, '[', ']'); if (ib) { idx = ib.text; i = ib.end + 1; path = path.concat(memberPath()); } }
        if (line[i] === '=' && line[i + 1] !== '=' && !toks.length) { toks.push({ t: 'assign', v: vn }); i++; continue; }
        if (/^\s*=[^=]/.test(line.slice(i)) && !toks.length) { toks.push({ t: 'assign', v: vn }); i = line.indexOf('=', i) + 1; continue; }
        toks.push({ t: 'var', v: vn, path: path, idx: idx, raw: line.slice(start, i) }); continue;
      }
      var w = '';
      while (i < n && !/[\s|;,(){}]/.test(line[i])) {
        if (line[i] === "'" || line[i] === '"') {
          var q = line[i], e = line.indexOf(q, i + 1);
          if (e < 0) throw new Error('The string is missing the terminator: ' + q + '.');
          w += line.slice(i + 1, e); i = e + 1; continue;
        }
        if (line[i] === '`' && i + 1 < n) { w += line[i + 1]; i += 2; continue; }
        if (line[i] === '>' && w) break;
        w += line[i++];
      }
      var raw = line.slice(start, i);
      if (/^-[A-Za-z][A-Za-z0-9_-]*:?$/.test(w) || /^-[A-Za-z][A-Za-z0-9_-]*:.+$/.test(w)) {
        var ci = w.indexOf(':');
        toks.push({ t: 'param', v: ci > 0 ? w.slice(1, ci) : w.slice(1), colon: ci > 0 ? w.slice(ci + 1) : null, raw: raw });
        continue;
      }
      var nm = /^(-?\d+(?:\.\d+)?)(kb|mb|gb|tb)?$/i.exec(w);
      if (nm) { toks.push({ t: 'num', v: parseFloat(nm[1]) * ({ kb: 1024, mb: 1048576, gb: 1073741824, tb: 1099511627776 }[String(nm[2] || '').toLowerCase()] || 1), raw: raw }); continue; }
      toks.push({ t: 'word', v: w, raw: raw });
    }
    return toks;
  }

  var PS_ALIAS = { ls: 'get-childitem', dir: 'get-childitem', gci: 'get-childitem', cat: 'get-content', type: 'get-content', gc: 'get-content', sls: 'select-string', cd: 'set-location', sl: 'set-location', chdir: 'set-location', pwd: 'get-location', gl: 'get-location', echo: 'write-output', write: 'write-output', cls: 'clear-host', clear: 'clear-host', where: 'where-object', '?': 'where-object', foreach: 'foreach-object', '%': 'foreach-object', select: 'select-object', sort: 'sort-object', group: 'group-object', measure: 'measure-object', ft: 'format-table', fl: 'format-list', history: 'get-history', h: 'get-history', ghy: 'get-history', ipcsv: 'import-csv', epcsv: 'export-csv', gcm: 'get-command', man: 'get-help', help: 'get-help', gm: 'get-member', gi: 'get-item', mkdir: 'new-item', md: 'new-item', ni: 'new-item', rm: 'remove-item', del: 'remove-item', ri: 'remove-item', erase: 'remove-item', copy: 'copy-item', cp: 'copy-item', cpi: 'copy-item', tee: 'tee-object', sc: 'set-content', ac: 'add-content', oh: 'out-host', 'exit': 'exit' };
  var PS_HINT = { grep: 'Select-String (sls)', egrep: 'Select-String', head: 'Get-Content -TotalCount N, or Select-Object -First N', tail: 'Get-Content -Tail N', wc: 'Measure-Object -Line', sort: 'Sort-Object', uniq: 'Sort-Object -Unique, or Group-Object', sha256sum: 'Get-FileHash', md5sum: 'Get-FileHash -Algorithm MD5', awk: 'ForEach-Object or Select-Object', cut: 'Select-Object -Property', find: 'Get-ChildItem -Recurse -Filter', touch: 'New-Item', less: 'Get-Content', more: 'Get-Content', file: 'Get-Item', strings: 'Select-String -Pattern', base64: '[Convert]::FromBase64String is not available here; use the Kestrel Decoder tool', whoami: 'whoami' };

  var PS_KNOWN = {};
  'get-process get-service get-nettcpconnection get-netudpconnection get-localuser get-localgroup get-localgroupmember get-wmiobject get-ciminstance get-scheduledtask get-scheduledtaskinfo get-itemproperty get-authenticodesignature get-eventlog get-winevent get-aduser get-adcomputer get-adgroupmember get-mpcomputerstatus get-mpthreatdetection get-mppreference get-netipaddress get-netipconfiguration get-dnsclientcache resolve-dnsname test-netconnection invoke-webrequest invoke-restmethod start-process stop-process get-acl get-hotfix get-smbshare get-smbsession get-computerinfo get-netfirewallrule get-psdrive get-volume tasklist reg schtasks ipconfig netstat wevtutil systeminfo net nslookup ping wmic sc quser qwinsta arp route'.split(' ').forEach(function (k) { PS_KNOWN[k] = 1; });
  var PSC = {};
  function psdef(name, cat, usage, desc, params, fn) { PSC[name.toLowerCase()] = { name: name, cat: cat, usage: usage, desc: desc, params: params, fn: fn }; }

  Session.prototype.psErr = function (cmd, msg) { return (cmd ? cmd + ': ' : '') + msg; };
  Session.prototype.expandPsString = function (s) {
    var self = this;
    return s.replace(/\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|\$(env:[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|_)(?:\.([A-Za-z_][A-Za-z0-9_]*))?/gi, function (m, sub, v, prop) {
      if (sub != null) { var r = self.psEvalStatement(sub, null); return psStr(r.length === 1 ? r[0] : r); }
      var val = self.psVar(v);
      if (prop && self.curItem !== undefined && v === '_') return psStr(getProp(val, prop));
      return psStr(val) + (prop ? '.' + prop : '');
    }).replace(/`\$/g, '$');
  };
  Session.prototype.psVar = function (v) {
    var lv = v.toLowerCase();
    if (lv === '_' || lv === 'psitem') return this.curItem;
    if (lv === 'true') return true;
    if (lv === 'false') return false;
    if (lv === 'null') return null;
    if (lv === 'pwd') return { __t: 'PathInfo', Path: this.cwdStr() };
    if (lv === 'home') return this.home;
    if (lv === 'psversiontable') {
      var p7 = !this.ps51, ver = p7 ? [7, 4, 6, -1] : [5, 1, 22621, 4391];
      var pv = { __t: 'Version', Major: ver[0], Minor: ver[1], Build: ver[2], Revision: ver[3], __cols: ['Major', 'Minor', 'Build', 'Revision'] };
      if (p7) pv = { __t: 'SemVer', Major: 7, Minor: 4, Patch: 6, PreReleaseLabel: null, BuildLabel: null, __cols: ['Major', 'Minor', 'Patch', 'PreReleaseLabel', 'BuildLabel'], __fmt0: '7.4.6' };
      return p7 ? { __t: 'Hashtable', PSVersion: pv, PSEdition: 'Core', GitCommitId: '7.4.6', OS: 'Microsoft Windows 10.0.22631', Platform: 'Win32NT', PSCompatibleVersions: ['1.0', '2.0', '3.0', '4.0', '5.0', '5.1', '6.0', '7.0'], PSRemotingProtocolVersion: '2.3', SerializationVersion: '1.1.0.1', WSManStackVersion: '3.0' }
        : { __t: 'Hashtable', PSVersion: pv, PSEdition: 'Desktop', PSCompatibleVersions: ['1.0', '2.0', '3.0', '4.0', '5.0', '5.1.22621.4391'], BuildVersion: '10.0.22621.4391', CLRVersion: '4.0.30319.42000', WSManStackVersion: '3.0', PSRemotingProtocolVersion: '2.3', SerializationVersion: '1.1.0.1' };
    }
    if (lv === '?') return this.lastCode === 0;
    if (lv.indexOf('env:') === 0) { var k = v.slice(4), e = this.env; for (var x in e) if (x.toLowerCase() === k.toLowerCase()) return e[x]; return null; }
    for (var y in this.vars) if (y.toLowerCase() === lv) return this.vars[y];
    return null;
  };
  Session.prototype.psTokVal = function (t) {
    var self = this, v;
    if (t.t === 'str') return t.q === 2 ? this.expandPsString(t.v) : t.v;
    if (t.t === 'num') return t.v;
    if (t.t === 'word') return t.v;
    if (t.t === 'block') return { __block: t.v };
    if (t.t === 'hash') return this.psHash(t.v);
    if (t.t === 'var') {
      v = this.psVar(t.v);
      if (t.idx != null) { var ix = this.psEvalExpr(t.idx, undefined); if (Array.isArray(v)) v = v[ix < 0 ? v.length + ix : ix]; else if (typeof v === 'string') v = v[ix]; else v = ix === 0 ? v : null; }
      t.path.forEach(function (p) { v = getProp(v, p); });
      return v;
    }
    if (t.t === 'paren') {
      var r = this.psEvalStatement(t.v, null);
      v = t.arr ? r : r.length === 1 ? r[0] : r;
      if (t.path.length && !Array.isArray(v) && t.path[0].toLowerCase() === 'count') v = v == null ? 0 : 1;
      t.path.forEach(function (p, i) { v = (i === 0 && Array.isArray(v)) ? getProp(v, p) : getProp(v, p); });
      return v;
    }
    if (t.t === 'param') return '-' + t.v + (t.colon != null ? ':' + t.colon : '');
    return null;
  };
  Session.prototype.psHash = function (text) {
    var parts = [], cur = '', depth = 0, q = null, self = this;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (q) { cur += c; if (c === q) q = null; continue; }
      if (c === "'" || c === '"') { q = c; cur += c; continue; }
      if ('({['.indexOf(c) >= 0) depth++;
      if (')}]'.indexOf(c) >= 0) depth--;
      if ((c === ';' || c === '\n') && depth === 0) { parts.push(cur); cur = ''; continue; }
      cur += c;
    }
    parts.push(cur);
    var o = { __t: 'Hashtable' };
    parts.forEach(function (p) {
      p = p.trim();
      if (!p) return;
      var m = /^(?:'([^']*)'|"([^"]*)"|([A-Za-z_][\w.-]*))\s*=\s*([\s\S]*)$/.exec(p);
      if (!m) throw new Error("Missing '=' operator after key in hash literal.");
      var key = m[1] != null ? m[1] : m[2] != null ? m[2] : m[3], vt = m[4].trim(), val;
      if (/^\{[\s\S]*\}$/.test(vt)) val = { __block: vt.slice(1, -1) };
      else if (vt === '') throw new Error("Missing statement after '=' in hash literal.");
      else {
        try { val = self.psEvalExpr(vt, undefined); }
        catch (e) { val = { __expr: vt, __err: e.message }; }
      }
      o[key] = val;
    });
    return o;
  };
  function calcProps(sh, b, items) {
    var raw = b.Property != null ? asList(b.Property) : [];
    if (!raw.some(function (p) { return p && p.__t === 'Hashtable'; })) return items;
    var all = items[0] && typeof items[0] === 'object' ? psProps(items[0]) : [];
    var specs = raw.map(function (p) {
      if (!(p && p.__t === 'Hashtable')) { var s = psStr(p); return { name: all.filter(function (a) { return a.toLowerCase() === s.toLowerCase(); })[0] || s }; }
      var nm = null, ex = null;
      psProps(p).forEach(function (k) { var lk = k.toLowerCase(); if ('name'.indexOf(lk) === 0 || 'label'.indexOf(lk) === 0) nm = p[k]; else if ('expression'.indexOf(lk) === 0) ex = p[k]; });
      if (ex == null) throw new Error('The Expression key is missing from the calculated property: use @{Name=\'Label\'; Expression={ $_.Property }}.');
      return { name: nm != null ? psStr(nm) : (ex.__block != null ? ex.__block.trim() : psStr(ex)), ex: ex };
    });
    var names = specs.map(function (s) { return s.name; });
    b.Property = names;
    return items.map(function (x) {
      var o = { __t: 'Selected' };
      specs.forEach(function (s) {
        if (!s.ex) { o[s.name] = x && typeof x === 'object' ? getProp(x, s.name) : null; return; }
        var v = s.ex.__block != null ? sh.psEvalExpr(s.ex.__block, x) : getProp(x, psStr(s.ex));
        o[s.name] = v;
      });
      o.__cols = names;
      return o;
    });
  }
  Session.prototype.psEvalStatement = function (text, input) {
    var toks = lexPs(text);
    var r = this.psRunTokens(toks, true);
    return r.out;
  };

  function ps51Err(e, line) {
    var m = /^([A-Za-z][\w.]*(?:-[A-Za-z][\w]*)?): ([\s\S]*)$/.exec(e);
    if (!m || /Kestrel Terminal/.test(m[2])) return e;
    var cmd = m[1], msg = m[2], hint = '';
    var hm = /\n(Kestrel hint:[\s\S]*)$/.exec(msg);
    if (hm) { hint = '\n' + hm[1]; msg = msg.slice(0, hm.index); }
    var nf = /^The term '([^']+)' is not recognized as a name of a cmdlet, function, script file, or executable program\.\nCheck the spelling/.exec(msg);
    if (!nf && cmd.indexOf('-') < 0) return e;
    var pos = line.toLowerCase().indexOf(cmd.toLowerCase()), start = pos < 0 ? 0 : pos, len = cmd.length, cls = 'Microsoft.PowerShell.Commands.' + cmd.replace(/-/g, '') + 'Command';
    var seg = line.slice(start).split('|')[0].replace(/\s+$/, '');
    var cat, fq;
    if (nf) {
      msg = "The term '" + nf[1] + "' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.";
      cat = 'ObjectNotFound: (' + nf[1] + ':String) [], CommandNotFoundException'; fq = 'CommandNotFoundException';
    } else {
      var pm;
      len = seg.length;
      if ((pm = /^Cannot find path '([^']*)' because it does not exist\./.exec(msg))) { cat = 'ObjectNotFound: (' + pm[1] + ':String) [' + cmd + '], ItemNotFoundException'; fq = 'PathNotFound,' + cls; }
      else if ((pm = /^A parameter cannot be found that matches parameter name '([^']*)'\./.exec(msg))) {
        var pi = line.toLowerCase().indexOf('-' + pm[1].toLowerCase(), start);
        if (pi >= 0) { start = pi; len = pm[1].length + 1; }
        cat = 'InvalidArgument: (:) [' + cmd + '], ParameterBindingException'; fq = 'NamedParameterNotFound,' + cls;
      }
      else if (/^A positional parameter cannot be found/.test(msg)) { cat = 'InvalidArgument: (:) [' + cmd + '], ParameterBindingException'; fq = 'PositionalParameterNotFound,' + cls; }
      else if (/^Missing an argument for parameter/.test(msg)) { cat = 'InvalidArgument: (:) [' + cmd + '], ParameterBindingException'; fq = 'MissingArgument,' + cls; }
      else if (/^Cannot validate argument on parameter/.test(msg)) { cat = 'InvalidData: (:) [' + cmd + '], ParameterBindingValidationException'; fq = 'ParameterArgumentValidationError,' + cls; }
      else { cat = 'NotSpecified: (:) [' + cmd + '], Exception'; fq = 'System.Exception,' + cls; }
    }
    return cmd + ' : ' + msg + '\nAt line:1 char:' + (start + 1) + '\n+ ' + line + '\n+ ' + rep(' ', start) + rep('~', Math.max(1, len)) +
      '\n    + CategoryInfo          : ' + cat + '\n    + FullyQualifiedErrorId : ' + fq + '\n ' + hint;
  }
  Session.prototype.execPs = function (line) {
    var toks = lexPs(line);
    if (!toks.length) return { chunks: [] };
    var stmts = [], cur = [];
    toks.forEach(function (t) { if (t.t === 'semi') { if (cur.length) stmts.push(cur); cur = []; } else cur.push(t); });
    if (cur.length) stmts.push(cur);
    var chunks = [], delay = 0, clear = false, self = this, skip = false;
    stmts.forEach(function (st) {
      var parts = [], c2 = [], ops = [];
      st.forEach(function (t) { if (t.t === 'andand' || t.t === 'oror') { parts.push(c2); ops.push(t.t); c2 = []; } else c2.push(t); });
      parts.push(c2);
      parts.forEach(function (p, i) {
        if (i > 0 && ((ops[i - 1] === 'andand' && self.lastCode !== 0) || (ops[i - 1] === 'oror' && self.lastCode === 0))) return;
        var r = self.psRunTokens(p, false);
        r.err.forEach(function (e) { chunks.push({ s: (self.ps51 ? ps51Err(e, line) : e).replace(/\n?$/, '\n'), err: true }); });
        var text = r.text != null ? r.text : psRender(r.out, self);
        if (text) chunks.push({ s: text, err: false });
        if (r.clear) { chunks = []; clear = true; }
        delay += r.delay || 0;
        self.lastCode = r.err.length && !r.out.length ? 1 : 0;
        if (r.code != null) self.lastCode = r.code;
      });
    });
    return { chunks: chunks, delay: delay, clear: clear };
  };

  Session.prototype.psRunTokens = function (toks, capture) {
    var self = this, assign = null;
    if (toks.length && toks[0].t === 'assign') { assign = toks[0].v; toks = toks.slice(1); }
    var elems = [], cur = [], redir = null;
    for (var i = 0; i < toks.length; i++) {
      var t = toks[i];
      if (t.t === 'pipe') { if (!cur.length) throw new Error('An empty pipe element is not allowed.'); elems.push(cur); cur = []; continue; }
      if (t.t === 'redir') {
        if (t.v === '2>&1' || t.v === '*>&1') continue;
        var target = toks[i + 1];
        if (!target) throw new Error('Missing file specification after redirection operator.');
        redir = { op: t.v, path: psStr(this.psTokVal(target)) };
        i++; continue;
      }
      cur.push(t);
    }
    if (cur.length) elems.push(cur);
    else if (elems.length) throw new Error('An empty pipe element is not allowed.');
    var data = null, errs = [], delay = 0, clear = false, code = null;
    for (var e = 0; e < elems.length; e++) {
      var el = elems[e], first = el[0];
      var exprWord = first.t === 'word' && /^(-?\d+\.\.|\[[A-Za-z][\w.]*(\[\])?\])/.test(first.v);
      if (first.t !== 'word' || exprWord) {
        if (e > 0) { errs.push('Expressions are only allowed as the first element of a pipeline.'); data = []; break; }
        var vals = [];
        var exprToks = el;
        if (exprToks.length > 1 && exprToks.every(function (x, k) { return k % 2 ? x.t === 'comma' : x.t !== 'comma'; })) {
          exprToks.forEach(function (x) { if (x.t !== 'comma') vals.push(self.psTokVal(x)); });
        } else if (exprToks.length === 1 && !exprWord) {
          var v = this.psTokVal(first);
          if (Array.isArray(v)) vals = v; else if (v !== undefined && !(v === null && first.t === 'var' && false)) vals = v == null && first.t === 'var' ? [] : [v];
        } else {
          var ev = this.psEvalExpr(el.map(function (x) { return x.raw != null ? x.raw : x.t === 'comma' ? ',' : ''; }).join(' '), undefined);
          vals = Array.isArray(ev) ? ev : [ev];
        }
        data = vals;
        continue;
      }
      var r = this.psInvoke(el, data == null ? null : data, e === elems.length - 1);
      if (r.err) errs.push.apply(errs, r.err);
      if (r.fatal) { data = r.out || []; break; }
      data = r.out || [];
      delay += r.delay || 0;
      if (r.clear) clear = true;
      if (r.code != null) code = r.code;
    }
    if (data == null) data = [];
    if (assign) { this.vars[assign] = data.length === 1 ? data[0] : data; return { out: [], err: errs, delay: delay }; }
    if (redir) {
      if (/^2/.test(redir.op)) { if (!/^\$null$/i.test(redir.path)) this.writePath(redir.path, errs.join('\n') + (errs.length ? '\n' : ''), redir.op === '2>>'); errs = []; }
      else if (!/^\$null$/i.test(redir.path)) {
        var we = this.writePath(redir.path, psRender(data, this), redir.op === '>>');
        if (we) errs.push('out-file: ' + we);
        data = [];
      } else data = [];
    }
    return { out: data, err: errs, delay: delay, clear: clear, code: code };
  };

  Session.prototype.psArgs = function (toks) {
    var args = [], self = this;
    for (var i = 0; i < toks.length; i++) {
      var t = toks[i];
      if (t.t === 'param') { args.push({ param: t.v, colon: t.colon, raw: t.raw }); continue; }
      if (t.t === 'comma') {
        var prev = args[args.length - 1], nx = toks[i + 1];
        if (!prev || prev.param != null || !nx) throw new Error('Missing argument in parameter list.');
        var nv = this.psTokVal(nx);
        prev.val = (Array.isArray(prev.val) && prev.list ? prev.val : [prev.val]).concat(Array.isArray(nv) ? nv : [nv]);
        prev.list = true; prev.raw += ',' + (nx.raw || '');
        i++; continue;
      }
      args.push({ val: this.psTokVal(t), raw: t.raw != null ? t.raw : String(t.v), tok: t });
    }
    return args;
  };
  function psBind(spec, args, cmdName) {
    var bound = {}, pos = [], names = Object.keys(spec.params || {});
    function resolve(p) {
      var lp = p.toLowerCase(), exact = names.filter(function (n) { return n.toLowerCase() === lp || (spec.params[n].alias || []).some(function (a) { return a.toLowerCase() === lp; }); });
      if (exact.length) return exact[0];
      var pre = names.filter(function (n) { return n.toLowerCase().indexOf(lp) === 0; });
      if (pre.length === 1) return pre[0];
      if (pre.length > 1) throw new Error(cmdName + ": Parameter cannot be processed because the parameter name '" + p + "' is ambiguous. Possible matches include: " + pre.map(function (x) { return '-' + x; }).join(' ') + '.');
      var common = { verbose: 1, debug: 1, erroraction: 1, warningaction: 1, ea: 1, outvariable: 1 };
      if (common[lp]) return '__common';
      throw new Error(cmdName + ": A parameter cannot be found that matches parameter name '" + p + "'.");
    }
    for (var i = 0; i < args.length; i++) {
      var a = args[i];
      if (a.param != null) {
        var nm = resolve(a.param);
        if (nm === '__common') { if (!/^(verbose|debug)$/i.test(a.param) && a.colon == null) i++; continue; }
        var ps = spec.params[nm];
        if (ps.sw) { bound[nm] = a.colon != null ? !/^(\$false|false|0)$/i.test(a.colon) : true; continue; }
        if (a.colon != null && a.colon !== '') { bound[nm] = a.colon; continue; }
        var nx = args[i + 1];
        if (!nx || nx.param != null) throw new Error(cmdName + ": Missing an argument for parameter '" + nm + "'. Specify a parameter of type '" + (ps.type || 'System.String') + "' and try again.");
        bound[nm] = nx.val; i++;
        continue;
      }
      pos.push(a);
    }
    var posParams = names.filter(function (n) { return spec.params[n].pos != null; }).sort(function (x, y) { return spec.params[x].pos - spec.params[y].pos; });
    pos.forEach(function (a) {
      var target = posParams.filter(function (n) { return bound[n] === undefined; })[0];
      if (!target) throw new Error(cmdName + ": A positional parameter cannot be found that accepts argument '" + psStr(a.val) + "'.");
      bound[target] = a.val;
    });
    return bound;
  }
  function asList(v) { return v == null ? [] : Array.isArray(v) ? v : [v]; }

  Session.prototype.psInvoke = function (el, input, isLast) {
    var nameTok = el[0], name = nameTok.v, lname = name.toLowerCase(), self = this;
    var argToks = el.slice(1);
    if (lname === 'exit') return { out: [], err: ['Kestrel Terminal: this is the only shell in this lab, so exit is ignored.'] };
    var prog = this.findProgram(lname) || this.findProgram(lname.replace(/\.(exe|py)$/, ''));
    if (prog) {
      var rawArgs = [];
      argToks.forEach(function (t) {
        if (t.t === 'comma') { rawArgs[rawArgs.length - 1] += ','; return; }
        var v = t.t === 'param' ? t.raw : t.t === 'word' ? t.v : t.t === 'hash' ? hashArg(self.psTokVal(t)) : psStr(self.psTokVal(t));
        if (rawArgs.length && /,$/.test(rawArgs[rawArgs.length - 1])) rawArgs[rawArgs.length - 1] += v; else rawArgs.push(v);
      });
      var stdin = input == null ? null : psRender(input, this);
      var r = this.runProgram(name.replace(/\.(exe)$/i, ''), prog, rawArgs, { stdin: stdin, tty: isLast, cols: this.cols });
      var out;
      if (r.rows) out = r.rows.map(function (row) { var o = {}; Object.keys(row).forEach(function (k) { var v = row[k]; o[k] = typeof v === 'string' && /^\d{1,2}\/\d{1,2}\/\d{4} \d{1,2}:\d\d:\d\d [AP]M$/.test(v) ? new PSDate(parseLocal(v, self.off), self.off) : v; }); o.__t = 'Row'; o.__cols = r.columns || Object.keys(row); o.__table = !!r.table; return o; });
      else out = lines(r.out || '');
      return { out: out, err: r.err ? [r.err.replace(/\n$/, '')] : [], delay: r.delay, code: r.code };
    }
    var cname = PS_ALIAS[lname] || lname;
    var c = PSC[cname];
    if (!c && PSC[cname + '.exe']) c = PSC[cname + '.exe'];
    if (!c && PS_KNOWN[lname.replace(/\.exe$/, '')]) return { out: [], err: [name + ': Kestrel Terminal does not simulate ' + name + ' on this host (a real Windows system has it). Get-Command lists the commands this lab supports.'], fatal: true, code: 1 };
    if (!c) {
      var hint = PS_HINT[lname] ? '\nKestrel hint: this is a PowerShell session. Try ' + PS_HINT[lname] + '.' : (BASH[lname] && !PSC[lname] ? '\nKestrel hint: this is a PowerShell session, not bash.' : '');
      return { out: [], err: [name + ": The term '" + name + "' is not recognized as a name of a cmdlet, function, script file, or executable program.\nCheck the spelling of the name, or if a path was included, verify that the path is correct and try again." + hint], fatal: true, code: 1 };
    }
    var args, bound;
    try {
      args = this.psArgs(argToks);
      if (args.some(function (a) { return a.param && /^(\?|help)$/i.test(a.param); }) && cname !== 'get-help') return { out: [{ __fmt: this.psHelpText(c) + '\n' }], err: [] };
      bound = psBind(c, args, c.name);
    } catch (e) { return { out: [], err: [e.message], fatal: true, code: 1 }; }
    try {
      var res = c.fn.call(this, bound, input, { last: isLast, args: args, name: c.name, invoked: lname });
      if (Array.isArray(res)) res = { out: res };
      res.err = res.err || [];
      return res;
    } catch (e2) { return { out: [], err: [c.name + ': ' + (e2 && e2.message ? e2.message : String(e2))], fatal: true, code: 1 }; }
  };
  Session.prototype.psHelpText = function (c) {
    return '\nNAME\n    ' + c.name + '\n\nSYNTAX\n    ' + c.usage + '\n\nDESCRIPTION\n    ' + c.desc + '\n\nPARAMETERS SUPPORTED IN KESTREL TERMINAL\n    ' + Object.keys(c.params || {}).map(function (p) { return '-' + p; }).join(' ') + '\n';
  };

  Session.prototype.psPaths = function (spec, cmd, opts) {
    var self = this, res = [], errs = [];
    asList(spec).forEach(function (p) {
      p = psStr(p);
      if (p && typeof p === 'object') return;
      if (hasGlob(p)) {
        var m = self.glob(p);
        if (!m.length && !(opts && opts.quietGlob)) return;
        m.forEach(function (x) { var r = self.lookup(x); if (!r.err) res.push({ node: r.node, segs: r.segs, given: x }); });
        return;
      }
      var r = self.lookup(p);
      if (r.err) { errs.push(cmd + ": Cannot find path '" + self.fs.str(self.resolve(p)) + "' because it does not exist."); return; }
      res.push({ node: r.node, segs: r.segs, given: p });
    });
    return { items: res, errs: errs };
  };
  Session.prototype.psFileObj = function (node, segs) {
    var full = this.fs.str(segs), isDir = node.type === 'd', name = node.name, dot = name.lastIndexOf('.');
    var o = {
      __t: isDir ? 'DirectoryInfo' : 'FileInfo', __node: node, __segs: segs, __parent: this.fs.str(segs.slice(0, -1)),
      Mode: null, LastWriteTime: new PSDate(node.mtime, this.off), Length: isDir ? undefined : this.fs.size(node), Name: name, FullName: full,
      Extension: isDir ? '' : dot > 0 ? name.slice(dot) : '', BaseName: !isDir && dot > 0 ? name.slice(0, dot) : name,
      CreationTime: new PSDate(node.birth || node.mtime, this.off), LastAccessTime: new PSDate(node.atime || node.mtime, this.off),
      Attributes: isDir ? 'Directory' : (node.readonly ? 'ReadOnly, ' : '') + (node.hidden ? 'Hidden, ' : '') + 'Archive', PSIsContainer: isDir
    };
    if (!isDir) o.DirectoryName = o.__parent;
    o.Mode = psModeStr(o);
    if (node.version) o.VersionInfo = node.version;
    return o;
  };

  psdef('Get-ChildItem', 0, 'Get-ChildItem [[-Path] <string[]>] [[-Filter] <string>] [-Recurse] [-Depth <int>] [-Force] [-File] [-Directory] [-Name] [-Include <string[]>] [-Exclude <string[]>]', 'Lists the files and folders in a location. Aliases: ls, dir, gci.', { Path: { pos: 0 }, Filter: { pos: 1 }, Recurse: { sw: true, alias: ['s'] }, Depth: {}, Force: { sw: true }, File: { sw: true }, Directory: { sw: true, alias: ['ad'] }, Name: { sw: true }, Include: {}, Exclude: {}, LiteralPath: {}, Hidden: { sw: true, alias: ['h', 'ah'] }, Attributes: {} }, function (b, input) {
    var self = this, out = [], errs = [];
    var paths = b.Path != null ? b.Path : b.LiteralPath != null ? b.LiteralPath : (input && input.length ? input.map(function (x) { return x && x.FullName ? x.FullName : psStr(x); }) : '.');
    var filt = b.Filter ? globToRe(psStr(b.Filter), true, true) : null;
    var inc = b.Include ? asList(b.Include).map(function (x) { return globToRe(psStr(x), true, true); }) : null;
    var exc = b.Exclude ? asList(b.Exclude).map(function (x) { return globToRe(psStr(x), true, true); }) : null;
    var depthMax = b.Depth != null ? +b.Depth : (b.Recurse ? Infinity : 0);
    function keep(n) {
      if (n.hidden && !b.Force && !b.Hidden) return false;
      if (b.Hidden && !n.hidden) return false;
      if (b.File && n.type === 'd') return false;
      if (b.Directory && n.type !== 'd') return false;
      if (filt && !filt.test(n.name)) return false;
      if (inc && !inc.some(function (r) { return r.test(n.name); })) return false;
      if (exc && exc.some(function (r) { return r.test(n.name); })) return false;
      return true;
    }
    function walk(node, segs, depth, rel) {
      self.fs.list(node).filter(function (c) { return !(c.hidden && !b.Force && !b.Hidden); }).sort(function (x, y) { return (x.type === 'd' ? 0 : 1) - (y.type === 'd' ? 0 : 1) || self.fs.cmpName(x.name, y.name); }).forEach(function (c) {
        if (keep(c)) out.push(b.Name ? (rel ? rel + '\\' : '') + c.name : self.psFileObj(c, segs.concat(c.name)));
      });
      if (depth < depthMax) self.fs.list(node).filter(function (c) { return c.type === 'd' && !(c.hidden && !b.Force && !b.Hidden); }).forEach(function (c) { walk(c, segs.concat(c.name), depth + 1, (rel ? rel + '\\' : '') + c.name); });
    }
    asList(paths).forEach(function (p) {
      p = psStr(p);
      var targets;
      if (hasGlob(p)) {
        var m = self.glob(p);
        if (!m.length) return;
        targets = m.map(function (x) { var r = self.lookup(x); return r; }).filter(function (r) { return !r.err; });
        targets.forEach(function (r) { if (r.node.type === 'd' && !b.Recurse) { if (keep(r.node)) out.push(b.Name ? r.node.name : self.psFileObj(r.node, r.segs)); } else if (r.node.type === 'd') walk(r.node, r.segs, 0, ''); else if (keep(r.node)) out.push(b.Name ? r.node.name : self.psFileObj(r.node, r.segs)); });
        return;
      }
      var r = self.lookup(p);
      if (r.err) { errs.push("Get-ChildItem: Cannot find path '" + self.fs.str(self.resolve(p)) + "' because it does not exist."); return; }
      if (r.node.type !== 'd') { out.push(b.Name ? r.node.name : self.psFileObj(r.node, r.segs)); return; }
      walk(r.node, r.segs, 0, '');
    });
    return { out: out, err: errs };
  });
  psdef('Get-Item', 0, 'Get-Item [-Path] <string[]> [-Force]', 'Gets a file or folder object.', { Path: { pos: 0 }, Force: { sw: true }, Stream: {} }, function (b) {
    var r = this.psPaths(b.Path, 'Get-Item'), self = this;
    if (b.Stream) return { out: [], err: ['Get-Item: Alternate data streams are not modeled in this lab.'] };
    return { out: r.items.map(function (x) { return self.psFileObj(x.node, x.segs); }), err: r.errs };
  });
  psdef('Set-Location', 0, 'Set-Location [[-Path] <string>]', 'Changes the current folder. Aliases: cd, sl, chdir.', { Path: { pos: 0 }, LiteralPath: {} }, function (b) {
    var p = psStr(b.Path != null ? b.Path : b.LiteralPath != null ? b.LiteralPath : this.home);
    if (p === '-') { var t0 = this.cwd; this.cwd = this.oldpwd; this.oldpwd = t0; return []; }
    if (p === '~') p = this.home;
    var r = this.lookup(p);
    if (r.err) return { out: [], err: ["Set-Location: Cannot find path '" + this.fs.str(this.resolve(p)) + "' because it does not exist."] };
    if (r.node.type !== 'd') return { out: [], err: ["Set-Location: Cannot find path '" + this.fs.str(r.segs) + "' because it is a file, not a folder."] };
    this.oldpwd = this.cwd; this.cwd = r.segs;
    return [];
  });
  psdef('Get-Location', 0, 'Get-Location', 'Shows the current folder. Aliases: pwd, gl.', {}, function () { return [{ __t: 'PathInfo', Path: this.cwdStr() }]; });
  psdef('Get-Content', 1, 'Get-Content [-Path] <string[]> [-TotalCount <int>] [-Tail <int>] [-Raw]', 'Reads a text file line by line. Aliases: cat, type, gc. -TotalCount (alias -Head, -First) for the first N lines, -Tail N for the last N.', { Path: { pos: 0 }, TotalCount: { alias: ['Head', 'First'] }, Tail: { alias: ['Last'] }, Raw: { sw: true }, Encoding: {}, ReadCount: {}, Wait: { sw: true }, Delimiter: {}, LiteralPath: {}, Stream: {} }, function (b, input) {
    if (b.Wait) return { out: [], err: ['Get-Content: -Wait follows a growing file; the evidence here is a static copy. Use -Tail N instead.'] };
    if (b.Stream) return { out: [], err: ['Get-Content: Alternate data streams are not modeled in this lab.'] };
    var spec = b.Path != null ? b.Path : b.LiteralPath != null ? b.LiteralPath : (input && input.length ? input.map(function (x) { return x && x.FullName ? x.FullName : psStr(x); }) : null);
    if (spec == null) return { out: [], err: ['Get-Content: Cannot bind argument to parameter \'Path\' because it is null.'] };
    var r = this.psPaths(spec, 'Get-Content'), out = [], errs = r.errs, self = this;
    r.items.forEach(function (it) {
      if (it.node.type === 'd') { errs.push("Get-Content: Unable to get content because it is a directory: '" + self.fs.str(it.segs) + "'. Please use 'Get-ChildItem' instead."); return; }
      if (it.node.binary && self.fs.size(it.node) > 50e6) { errs.push('Get-Content: ' + it.node.name + ' is a ' + human(self.fs.size(it.node)) + 'B binary file. Reading it as text is not useful; use Get-FileHash, Format-Hex or a forensic tool.'); return; }
      var t = self.fileText(it.node);
      if (b.Raw) { out.push(t); return; }
      var L = lines(t.replace(/\r/g, ''));
      if (b.TotalCount != null) L = L.slice(0, +b.TotalCount);
      if (b.Tail != null) L = +b.Tail === 0 ? [] : L.slice(-(+b.Tail));
      out.push.apply(out, L);
    });
    return { out: out, err: errs };
  });
  psdef('Format-Hex', 1, 'Format-Hex [-Path] <string> [-Count <int>]', 'Shows the bytes of a file in hex.', { Path: { pos: 0 }, Count: {}, InputObject: {} }, function (b, input) {
    var t = b.Path != null ? null : (input || []).map(psStr).join('\n');
    if (t == null) { var r = this.readFile(psStr(b.Path)); if (r.err) return { out: [], err: ['Format-Hex: Cannot find path \'' + psStr(b.Path) + '\'.'] }; t = this.fileText(r.node); }
    var hd = hexdump(t, false, b.Count != null ? +b.Count : 256).split('\n').filter(Boolean);
    hd.pop();
    var out = ['', '   Label: ' + (b.Path ? psStr(b.Path) : 'String'), '', '          Offset Bytes                                           Ascii', '                 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F', '          ------ ----------------------------------------------- -----'];
    hd.forEach(function (l) { var m = /^([0-9a-f]{8})  (.{48})\s*\|(.*)\|$/.exec(l); if (m) out.push(padL(m[1].toUpperCase(), 16, '0') + ' ' + m[2].replace(/  /g, ' ').toUpperCase().trim() + ' ' + m[3]); });
    return { out: [{ __fmt: out.join('\n') + '\n\n' }] };
  });
  psdef('Select-String', 2, 'Select-String [-Pattern] <string[]> [[-Path] <string[]>] [-SimpleMatch] [-CaseSensitive] [-NotMatch] [-AllMatches] [-Context <int[]>] [-List] [-Quiet]', 'Finds text in files or in piped strings (like grep). Alias: sls. Patterns are regular expressions unless -SimpleMatch.', { Pattern: { pos: 0 }, Path: { pos: 1 }, SimpleMatch: { sw: true }, CaseSensitive: { sw: true }, NotMatch: { sw: true }, AllMatches: { sw: true }, Context: {}, List: { sw: true }, Quiet: { sw: true }, InputObject: {}, Raw: { sw: true }, Encoding: {}, Include: {}, Exclude: {}, LiteralPath: {} }, function (b, input) {
    var self = this;
    if (b.Pattern == null) return { out: [], err: ["Select-String: Missing an argument for parameter 'Pattern'."] };
    var pats = asList(b.Pattern).map(psStr), src;
    try { src = pats.map(function (p) { return b.SimpleMatch ? reEsc(p) : p; }).join('|'); new RegExp(src); }
    catch (e) { return { out: [], err: ["Select-String: The string '" + pats.join(' ') + "' is not a valid regular expression."] }; }
    var re = new RegExp(src, b.CaseSensitive ? '' : 'i'), out = [], errs = [], any = false;
    var ctx = b.Context != null ? asList(b.Context).map(Number) : null, pre = ctx ? ctx[0] : 0, post = ctx ? (ctx.length > 1 ? ctx[1] : ctx[0]) : 0;
    function scan(L, path, rel, stdin) {
      for (var i = 0; i < L.length; i++) {
        var m = re.test(L[i]);
        if (b.NotMatch) m = !m;
        if (!m) continue;
        any = true;
        if (b.Quiet) return;
        var mi = { __t: 'MatchInfo', IgnoreCase: !b.CaseSensitive, LineNumber: i + 1, Line: L[i], Filename: stdin ? 'InputStream' : path.split('\\').pop(), Path: stdin ? 'InputStream' : path, Pattern: pats[0], __rel: rel, __stdin: stdin };
        if (!b.NotMatch) {
          var gre = new RegExp(src, b.CaseSensitive ? 'g' : 'gi'), mm, ms = [];
          while ((mm = gre.exec(L[i]))) {
            ms.push({ __t: 'Match', Groups: mm.map(function (g, gi) { return { __t: 'Group', Name: String(gi), Value: g == null ? '' : g, Success: g != null }; }), Success: true, Name: '0', Index: mm.index, Length: mm[0].length, Value: mm[0], __cols: ['Groups', 'Success', 'Name', 'Captures', 'Index', 'Length', 'Value'] });
            if (!b.AllMatches || !mm[0].length) break;
          }
          mi.Matches = ms;
        }
        if (ctx) { mi.__ctx = true; mi.__pre = L.slice(Math.max(0, i - pre), i); mi.__post = L.slice(i + 1, i + 1 + post); }
        if (b.Raw) out.push(L[i]); else out.push(mi);
        if (b.List) return;
      }
    }
    var spec = b.Path != null ? b.Path : b.LiteralPath;
    if (spec != null) {
      var r = this.psPaths(spec, 'Select-String');
      errs = r.errs;
      r.items.forEach(function (it) {
        if (it.node.type === 'd') { errs.push("Select-String: The file " + self.fs.str(it.segs) + " cannot be read: Access to the path '" + self.fs.str(it.segs) + "' is denied."); return; }
        var full = self.fs.str(it.segs), cw = self.cwdStr();
        var rel = self.fs.ci && full.toLowerCase().indexOf(cw.toLowerCase() + '\\') === 0 ? full.slice(cw.length + 1) : full;
        scan(lines(self.fileText(it.node).replace(/\r/g, '')), full, rel, false);
      });
    } else {
      var items = input != null ? input : asList(b.InputObject);
      var strs = [];
      items.forEach(function (x) {
        if (x && (x.__t === 'FileInfo')) {
          var full = x.FullName, cw = self.cwdStr();
          scan(lines(self.fileText(x.__node).replace(/\r/g, '')), full, full.toLowerCase().indexOf(cw.toLowerCase() + '\\') === 0 ? full.slice(cw.length + 1) : full, false);
        } else strs.push(psStr(x));
      });
      if (strs.length) scan(strs, '', '', true);
    }
    if (b.Quiet) return { out: [any], err: errs };
    return { out: out, err: errs };
  });
  psdef('Get-FileHash', 3, 'Get-FileHash [-Path] <string[]> [-Algorithm SHA256|SHA1|MD5]', 'Computes the hash of a file (SHA256 by default).', { Path: { pos: 0 }, Algorithm: {}, LiteralPath: {}, InputStream: {} }, function (b, input) {
    var alg = String(b.Algorithm || 'SHA256').toUpperCase(), self = this;
    var map = { SHA256: 'sha256', SHA1: 'sha1', MD5: 'md5', SHA384: 'sha384', SHA512: 'sha512' };
    if (!map[alg]) return { out: [], err: ["Get-FileHash: Cannot validate argument on parameter 'Algorithm'. The argument \"" + b.Algorithm + "\" does not belong to the set \"SHA1,SHA256,SHA384,SHA512,MD5\" specified by the ValidateSet attribute. Supply an argument that is in the set and then try the command again."] };
    var spec = b.Path != null ? b.Path : b.LiteralPath != null ? b.LiteralPath : (input && input.length ? input.map(function (x) { return x && x.FullName ? x.FullName : psStr(x); }) : null);
    if (spec == null) return { out: [], err: ['Get-FileHash: Specify -Path.'] };
    var r = this.psPaths(spec, 'Get-FileHash'), delay = 0, out = [];
    r.items.forEach(function (it) {
      if (it.node.type === 'd') return;
      delay += Math.min(4000, self.fs.size(it.node) / 1e7);
      out.push({ __t: 'Hash', Algorithm: alg, Hash: self.hashOf(it.node, map[alg], it.segs).toUpperCase(), Path: self.fs.str(it.segs) });
    });
    return { out: out, err: r.errs, delay: Math.round(Math.min(delay, 5000)) };
  });
  psdef('certutil', 3, 'certutil -hashfile <file> [SHA256|SHA1|MD5]', 'Windows certificate utility; here only -hashfile.', { a: { pos: 0 }, b: { pos: 1 }, c: { pos: 2 }, hashfile: { sw: true } }, function (b) {
    if (!b.hashfile) return { out: [], err: ['CertUtil: only -hashfile is available in this lab.'] };
    var file = psStr(b.a), alg = String(b.b || 'SHA1').toUpperCase(), map = { SHA256: 'sha256', SHA1: 'sha1', MD5: 'md5' };
    if (!map[alg]) return { out: [], err: ['CertUtil: -hashfile command FAILED: 0x80090008 (-2146893816 NTE_BAD_ALGID)'] };
    var r = this.readFile(file);
    if (r.err) return { out: [], err: ['CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\nCertUtil: The system cannot find the file specified.'] };
    return { out: [alg + ' hash of ' + this.fs.str(r.segs) + ':', this.hashOf(r.node, map[alg], r.segs), 'CertUtil: -hashfile command completed successfully.'], delay: Math.min(4000, this.fs.size(r.node) / 1e7) };
  });

  Session.prototype.psEvalExpr = function (text, item) {
    var saved = this.curItem, self = this;
    if (item !== undefined) this.curItem = item;
    try { return psExpr(this, text); } finally { this.curItem = saved; }
  };
  function psExpr(sh, text) {
    var toks = [], i = 0, n = text.length;
    while (i < n) {
      var c = text[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '(' || c === ')') { toks.push({ t: c, pos: i }); i++; continue; }
      if (c === '@' && text[i + 1] === '(') { toks.push({ t: '(', pos: i + 1, arr: true }); i += 2; continue; }
      if (c === '.' && text[i + 1] === '.') { toks.push({ t: 'op', v: '..' }); i += 2; continue; }
      if (c === '.' && /[A-Za-z_]/.test(text[i + 1] || '')) { var mb = /^\.([A-Za-z_]\w*)/.exec(text.slice(i)); toks.push({ t: 'member', v: mb[1] }); i += mb[0].length; continue; }
      if (c === '[' && toks.length && /^(\)|member|var|str)$/.test(toks[toks.length - 1].t)) {
        var ixb = readBalanced(text, i + 1, '[', ']');
        if (!ixb) throw new Error("Array index expression is missing or not valid.");
        toks.push({ t: 'index', v: ixb.text }); i = ixb.end + 1; continue;
      }
      if (c === '[' && /^\[[A-Za-z][\w.]*(\[\])?\]/.test(text.slice(i))) { var cm = /^\[([A-Za-z][\w.]*(?:\[\])?)\]/.exec(text.slice(i)); toks.push({ t: 'cast', v: cm[1].toLowerCase() }); i += cm[0].length; continue; }
      if (c === '!') { toks.push({ t: 'op', v: '-not' }); i++; continue; }
      if (c === ',') { toks.push({ t: ',' }); i++; continue; }
      if (/[+*\/]/.test(c) || (c === '-' && /[\s\d(]/.test(text[i + 1] || ' ') && !/^-\d/.test(text.slice(i)) )) { toks.push({ t: 'op', v: c }); i++; continue; }
      if (c === '-' && /[A-Za-z]/.test(text[i + 1] || '')) { var m = /^-([A-Za-z]+)/.exec(text.slice(i)); toks.push({ t: 'op', v: '-' + m[1].toLowerCase() }); i += m[0].length; continue; }
      if (c === "'" || c === '"') {
        var q = c, s = '', j = i + 1;
        while (j < n && !(text[j] === q && text[j + 1] !== q)) { if (text[j] === q) { s += q; j += 2; continue; } if (q === '"' && text[j] === '`' && j + 1 < n) { s += { n: '\n', t: '\t' }[text[j + 1]] || text[j + 1]; j += 2; continue; } s += text[j++]; }
        toks.push({ t: 'str', v: s, q: q }); i = j + 1; continue;
      }
      if (c === '$') {
        var vm = /^\$(env:[A-Za-z_]\w*|[A-Za-z_]\w*|_)((?:\.[A-Za-z_]\w*)*)/i.exec(text.slice(i));
        if (!vm) throw new Error("Unexpected token '$'");
        toks.push({ t: 'var', v: vm[1], path: vm[2] ? vm[2].slice(1).split('.') : [] }); i += vm[0].length; continue;
      }
      var nm = /^-?\d+(\.\d+)?(kb|mb|gb|tb)?/i.exec(text.slice(i));
      if (nm) { toks.push({ t: 'num', v: parseFloat(nm[0]) * ({ kb: 1024, mb: 1048576, gb: 1073741824, tb: 1099511627776 }[String(nm[2] || '').toLowerCase()] || 1) }); i += nm[0].length; continue; }
      var wm = /^[^\s()'",]+/.exec(text.slice(i));
      toks.push({ t: 'word', v: wm[0] }); i += wm[0].length;
    }
    var p = 0;
    function pk() { return toks[p]; }
    function orE() { var l = andE(); while (pk() && pk().t === 'op' && (pk().v === '-or' || pk().v === '-xor')) { var op = toks[p++].v; var r = andE(); l = op === '-or' ? (truthy(l) || truthy(r)) : (truthy(l) !== truthy(r)); } return l; }
    function andE() { var l = notE(); while (pk() && pk().t === 'op' && pk().v === '-and') { p++; var r = notE(); l = truthy(l) && truthy(r); } return l; }
    function notE() { if (pk() && pk().t === 'op' && pk().v === '-not') { p++; return !truthy(notE()); } return cmpE(); }
    var CMP = /^-(c|i)?(eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin)$/;
    var noComma = 0;
    function listE() {
      var l = rangeE();
      if (noComma || !(pk() && pk().t === ',')) return l;
      var out = [l];
      while (pk() && pk().t === ',') { p++; out.push(rangeE()); }
      return out;
    }
    function cmpE() {
      var l = listE();
      while (pk() && pk().t === 'op' && CMP.test(pk().v)) { var op = toks[p++].v; var r = listE(); l = psCompare(op, l, r); }
      return l;
    }
    function rangeE() {
      var l = addE();
      if (pk() && pk().t === 'op' && pk().v === '..') {
        p++; var r = addE(), a = Math.round(toNum(l)), b = Math.round(toNum(r)), out = [];
        if (Math.abs(b - a) > 100000) throw new Error('The range is too large for Kestrel Terminal.');
        for (var k = a; a <= b ? k <= b : k >= b; k += a <= b ? 1 : -1) out.push(k);
        return out;
      }
      return l;
    }
    function callMethod(v, name, args) {
      var ln = name.toLowerCase(), s = typeof v === 'string' ? v : null, a0 = args[0];
      if (v instanceof PSDate) {
        var unit = { addseconds: 1e3, addminutes: 6e4, addhours: 36e5, adddays: 864e5, addmilliseconds: 1 }[ln];
        if (unit) return new PSDate(v.ms + toNum(a0) * unit, v.off);
        if (ln === 'tostring') return a0 != null ? v.fmt(psStr(a0)) : v.toString();
        if (ln === 'touniversaltime') return new PSDate(v.ms, 0);
      }
      if (Array.isArray(v)) {
        if (ln === 'contains') return v.some(function (x) { return psStr(x) === psStr(a0); });
        if (ln === 'count' || ln === 'getlength') return v.length;
        if (ln === 'indexof') { for (var q = 0; q < v.length; q++) if (psStr(v[q]) === psStr(a0)) return q; return -1; }
      }
      if (ln === 'tostring' && s == null) return typeof v === 'number' && a0 != null && /^x/i.test(psStr(a0)) ? (/^X/.test(psStr(a0)) ? v.toString(16).toUpperCase() : v.toString(16)) : psStr(v);
      if (s == null) s = psStr(v);
      switch (ln) {
        case 'toupper': case 'toupperinvariant': return s.toUpperCase();
        case 'tolower': case 'tolowerinvariant': return s.toLowerCase();
        case 'trim': return a0 != null ? s.replace(new RegExp('^[' + reEsc(psStr(a0)) + ']+|[' + reEsc(psStr(a0)) + ']+$', 'g'), '') : s.trim();
        case 'trimstart': return a0 != null ? s.replace(new RegExp('^[' + reEsc(psStr(a0)) + ']+'), '') : s.replace(/^\s+/, '');
        case 'trimend': return a0 != null ? s.replace(new RegExp('[' + reEsc(psStr(a0)) + ']+$'), '') : s.replace(/\s+$/, '');
        case 'split': if (a0 == null) return s.split(/\s/); var seps = psStr(a0).split(''); return s.split(new RegExp('[' + seps.map(reEsc).join('') + ']'));
        case 'replace': return s.split(psStr(a0)).join(psStr(args[1]));
        case 'substring': return args.length > 1 ? s.substr(toNum(a0), toNum(args[1])) : s.slice(toNum(a0));
        case 'contains': return s.indexOf(psStr(a0)) >= 0;
        case 'startswith': return s.indexOf(psStr(a0)) === 0;
        case 'endswith': return s.length >= psStr(a0).length && s.slice(s.length - psStr(a0).length) === psStr(a0);
        case 'indexof': return s.indexOf(psStr(a0));
        case 'lastindexof': return s.lastIndexOf(psStr(a0));
        case 'padleft': return padL(s, toNum(a0), a0 != null && args[1] != null ? psStr(args[1]) : ' ');
        case 'padright': return padR(s, toNum(a0), args[1] != null ? psStr(args[1]) : ' ');
        case 'tostring': return s;
        case 'tochararray': return s.split('');
        case 'toxml': throw new Error('Kestrel Terminal does not build event XML. Read the fields with Format-List or match the Message text with -match.');
      }
      throw new Error('Method invocation failed because [' + (typeof v === 'string' ? 'System.String' : typeof v === 'number' ? 'System.Int32' : Array.isArray(v) ? 'System.Object[]' : 'System.Management.Automation.PSCustomObject') + "] does not contain a method named '" + name + "'.");
    }
    function argList() {
      p++;
      var args = [];
      if (pk() && pk().t === ')') { p++; return args; }
      for (;;) {
        noComma++; try { args.push(orE()); } finally { noComma--; }
        if (pk() && pk().t === ',') { p++; continue; }
        if (!pk() || pk().t !== ')') throw new Error("Missing closing ')' in expression.");
        p++; return args;
      }
    }
    function postfix(v) {
      while (pk() && (pk().t === 'member' || pk().t === 'index')) {
        if (pk().t === 'index') {
          var ix = Math.round(toNum(sh.psEvalExpr(toks[p++].v, undefined)));
          if (Array.isArray(v)) v = v[ix < 0 ? v.length + ix : ix];
          else if (typeof v === 'string') v = v[ix < 0 ? v.length + ix : ix];
          else v = ix === 0 || ix === -1 ? v : null;
          if (v === undefined) v = null;
          continue;
        }
        var nm = toks[p++].v;
        if (pk() && pk().t === '(') v = callMethod(v, nm, argList());
        else v = getProp(v, nm);
      }
      return v;
    }
    function castTo(type, v) {
      switch (type) {
        case 'int': case 'int32': case 'int64': case 'long': return Math.round(toNum(v));
        case 'double': case 'decimal': case 'float': return toNum(v);
        case 'string': return psStr(v);
        case 'bool': case 'boolean': return truthy(v);
        case 'datetime': return v instanceof PSDate ? v : new PSDate(parseLocal(v, sh.off), sh.off);
        case 'array': case 'object[]': case 'string[]': case 'int[]': return asList(v);
        case 'xml': throw new Error('Kestrel Terminal does not parse XML. Read the event fields with Format-List or match the Message text with -match.');
        case 'pscustomobject': return v;
      }
      throw new Error('Unable to find type [' + type + '].');
    }
    function addE() { var l = mulE(); while (pk() && pk().t === 'op' && (pk().v === '+' || pk().v === '-')) { var op = toks[p++].v, r = mulE(); if (op === '+' && typeof l === 'string') l = l + psStr(r); else l = op === '+' ? toNum(l) + toNum(r) : toNum(l) - toNum(r); } return l; }
    function mulE() { var l = prim(); while (pk() && pk().t === 'op' && (pk().v === '*' || pk().v === '/')) { var op = toks[p++].v, r = prim(); l = op === '*' ? toNum(l) * toNum(r) : toNum(l) / toNum(r); } return l; }
    function prim() {
      var t = toks[p++];
      if (!t) throw new Error('You must provide a value expression following the operator.');
      if (t.t === '(') {
        var nx = pk();
        if (nx && nx.t === 'word' && /^[A-Za-z]+-[A-Za-z]+$/.test(nx.v)) {
          var depth = 1, q2 = p;
          while (q2 < toks.length && depth) { if (toks[q2].t === '(') depth++; else if (toks[q2].t === ')') depth--; q2++; }
          if (depth) throw new Error("Missing closing ')' in expression.");
          var rr = sh.psEvalStatement(text.slice(t.pos + 1, toks[q2 - 1].pos), null);
          p = q2;
          return postfix(t.arr ? rr : rr.length === 1 ? rr[0] : rr);
        }
        if (t.arr && nx && nx.t === ')') { p++; return postfix([]); }
        var nc = noComma; noComma = 0;
        try { var v = orE(); } finally { noComma = nc; }
        if (!pk() || pk().t !== ')') throw new Error("Missing closing ')' in expression."); p++; return postfix(t.arr ? asList(v) : v);
      }
      if (t.t === 'cast') return castTo(t.v, prim());
      if (t.t === 'num') return postfix(t.v);
      if (t.t === 'str') return postfix(t.q === '"' ? sh.expandPsString(t.v) : t.v);
      if (t.t === 'var') {
        var x = sh.psVar(t.v), path = t.path.slice(), meth = null;
        if (path.length && pk() && pk().t === '(') meth = path.pop();
        path.forEach(function (pp) { x = getProp(x, pp); });
        if (meth) x = callMethod(x, meth, argList());
        return postfix(x);
      }
      if (t.t === 'word') return t.v;
      throw new Error("Unexpected token '" + (t.v || t.t) + "' in expression or statement.");
    }
    var v = orE();
    var list = [v];
    while (pk() && pk().t === ',') { p++; list.push(orE()); }
    if (p < toks.length) throw new Error("Unexpected token '" + (toks[p].v || toks[p].t) + "' in expression or statement.");
    return list.length > 1 ? list : v;
  }
  function truthy(v) { if (Array.isArray(v)) return v.length > 0; if (v instanceof PSDate) return true; return !!v && v !== '0' || v === '0'; }
  function psCompare(op, l, r) {
    var m = /^-(c|i)?(eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin)$/.exec(op);
    if (!m) throw new Error("Unexpected token '" + op + "'");
    var cs = m[1] === 'c', k = m[2];
    if (Array.isArray(l) && !/^(contains|notcontains|in|notin)$/.test(k)) return l.filter(function (x) { return psCompare(op, x, r); });
    function norm(a, b) {
      if (a instanceof PSDate || b instanceof PSDate) {
        var x = a instanceof PSDate ? a.ms : parseLocal(a, (b && b.off) || 0), y = b instanceof PSDate ? b.ms : parseLocal(b, (a && a.off) || 0);
        return [x, y];
      }
      if (typeof a === 'number' || typeof a === 'boolean') return [Number(a), toNum(b)];
      if (typeof b === 'number' && isNumStr(a)) return [toNum(a), b];
      var sa = psStr(a), sb = psStr(b);
      return cs ? [sa, sb] : [sa.toLowerCase(), sb.toLowerCase()];
    }
    var v;
    switch (k) {
      case 'eq': v = norm(l, r); return v[0] === v[1];
      case 'ne': v = norm(l, r); return v[0] !== v[1];
      case 'gt': v = norm(l, r); return v[0] > v[1];
      case 'ge': v = norm(l, r); return v[0] >= v[1];
      case 'lt': v = norm(l, r); return v[0] < v[1];
      case 'le': v = norm(l, r); return v[0] <= v[1];
      case 'like': return psWild(psStr(r), !cs).test(psStr(l));
      case 'notlike': return !psWild(psStr(r), !cs).test(psStr(l));
      case 'match': return new RegExp(psStr(r), cs ? '' : 'i').test(psStr(l));
      case 'notmatch': return !new RegExp(psStr(r), cs ? '' : 'i').test(psStr(l));
      case 'contains': return asList(l).some(function (x) { var q = norm(x, r); return q[0] === q[1]; });
      case 'notcontains': return !asList(l).some(function (x) { var q = norm(x, r); return q[0] === q[1]; });
      case 'in': return asList(r).some(function (x) { var q = norm(l, x); return q[0] === q[1]; });
      case 'notin': return !asList(r).some(function (x) { var q = norm(l, x); return q[0] === q[1]; });
    }
    throw new Error("Unexpected token '" + op + "'");
  }
  function psWild(p, ci) {
    var re = '', i = 0;
    while (i < p.length) {
      var c = p[i];
      if (c === '`' && i + 1 < p.length) { re += reEsc(p[i + 1]); i += 2; continue; }
      if (c === '*') re += '[\\s\\S]*';
      else if (c === '?') re += '[\\s\\S]';
      else if (c === '[') { var j = p.indexOf(']', i + 1); if (j < 0) re += '\\['; else { re += '[' + p.slice(i + 1, j).replace(/\\/g, '\\\\') + ']'; i = j; } }
      else re += reEsc(c);
      i++;
    }
    return new RegExp('^' + re + '$', ci ? 'i' : '');
  }
  function parseLocal(s, off) {
    s = psStr(s);
    var m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*(AM|PM)?)?$/i.exec(s.trim());
    if (m) { var h = +(m[4] || 0); if (m[7]) { if (/PM/i.test(m[7]) && h < 12) h += 12; if (/AM/i.test(m[7]) && h === 12) h = 0; } return Date.UTC(+m[3], +m[1] - 1, +m[2], h, +(m[5] || 0), +(m[6] || 0)) - off * 60000; }
    var t = parseTime(s);
    return t == null ? NaN : t - off * 60000;
  }

  psdef('Where-Object', 2, 'Where-Object { $_.Property -eq <value> }   |   Where-Object Property -eq <value>', 'Filters objects. Operators: -eq -ne -gt -ge -lt -le -like -notlike -match -notmatch -contains -in, joined with -and -or -not. Aliases: where, ?.', { FilterScript: { pos: 0 }, Property: {}, Value: { pos: 1 }, EQ: { sw: true }, NE: { sw: true }, GT: { sw: true }, GE: { sw: true }, LT: { sw: true }, LE: { sw: true }, Like: { sw: true }, NotLike: { sw: true }, Match: { sw: true }, NotMatch: { sw: true }, Contains: { sw: true }, In: { sw: true }, CEQ: { sw: true } }, function (b, input) {
    var self = this, items = input || [];
    var blk = b.FilterScript && b.FilterScript.__block != null ? b.FilterScript.__block : null;
    var ops = ['EQ', 'NE', 'GT', 'GE', 'LT', 'LE', 'Like', 'NotLike', 'Match', 'NotMatch', 'Contains', 'In', 'CEQ'];
    var op = ops.filter(function (o) { return b[o]; })[0];
    var prop = b.Property != null ? psStr(b.Property) : (blk == null && b.FilterScript != null ? psStr(b.FilterScript) : null);
    if (blk == null && prop == null) return { out: [], err: ['Where-Object: Provide a script block such as { $_.Name -like "*.csv" } or a property, an operator and a value.'] };
    var out = items.filter(function (it) {
      if (blk != null) return truthy(self.psEvalExpr(blk, it));
      var v = getProp(it, prop);
      if (!op) return truthy(v);
      return truthy(psCompare('-' + op.toLowerCase(), v, b.Value));
    });
    return out;
  });
  psdef('ForEach-Object', 2, 'ForEach-Object { $_.Property }   |   ForEach-Object -MemberName Property', 'Runs an expression for each object. Aliases: foreach, %.', { Process: { pos: 0 }, MemberName: {}, Begin: {}, End: {} }, function (b, input) {
    var self = this, out = [];
    (input || []).forEach(function (it) {
      var v;
      if (b.Process && b.Process.__block != null) {
        var parts = b.Process.__block.split(';').map(function (x) { return x.trim(); }).filter(Boolean);
        parts.forEach(function (pt) { v = self.psEvalExpr(pt, it); if (v != null) { if (Array.isArray(v)) out.push.apply(out, v); else out.push(v); } });
        return;
      }
      var m = b.MemberName != null ? psStr(b.MemberName) : psStr(b.Process);
      v = getProp(it, m);
      if (v != null) out.push(v);
    });
    return out;
  });
  function propList(b, sample) {
    var props = b.Property != null ? asList(b.Property).map(psStr) : null;
    if (!props) return null;
    var all = sample && typeof sample === 'object' ? psProps(sample) : [];
    var res = [];
    props.forEach(function (p) {
      if (hasGlob(p)) { var re = globToRe(p, true, true); all.forEach(function (a) { if (re.test(a) && res.indexOf(a) < 0) res.push(a); }); }
      else res.push(all.filter(function (a) { return a.toLowerCase() === p.toLowerCase(); })[0] || p);
    });
    return res;
  }
  psdef('Select-Object', 2, 'Select-Object [[-Property] <string[]>] [-First <int>] [-Last <int>] [-Skip <int>] [-Unique] [-ExpandProperty <string>]', 'Selects properties, or the first or last N objects. Alias: select.', { Property: { pos: 0 }, First: {}, Last: {}, Skip: {}, Unique: { sw: true }, ExpandProperty: {}, Index: {} }, function (b, input) {
    var items = (input || []).slice(), self = this;
    if (b.Unique) { var seen = {}; items = items.filter(function (x) { var k = psStr(x).toLowerCase(); if (seen[k]) return false; seen[k] = 1; return true; }); }
    if (b.Skip != null) items = items.slice(+b.Skip);
    if (b.Index != null) items = asList(b.Index).map(function (k) { return items[+k]; }).filter(function (x) { return x !== undefined; });
    if (b.First != null || b.Last != null) {
      var f = b.First != null ? items.slice(0, +b.First) : [];
      var l = b.Last != null ? (+b.Last ? items.slice(-(+b.Last)) : []) : [];
      items = b.First != null && b.Last != null ? f.concat(l) : b.First != null ? f : l;
    }
    if (b.ExpandProperty != null) {
      var ep = psStr(b.ExpandProperty), out = [];
      items.forEach(function (x) { var v = getProp(x, ep); if (v == null) return; if (Array.isArray(v)) out.push.apply(out, v); else out.push(v); });
      return out;
    }
    var hadCalc = asList(b.Property).some(function (p) { return p && p.__t === 'Hashtable'; });
    items = calcProps(this, b, items);
    if (hadCalc) return items;
    var props = propList(b, items[0]);
    if (!props) return items;
    return items.map(function (x) {
      var o = { __t: 'Selected' };
      props.forEach(function (p) { o[p] = typeof x === 'object' && x ? getProp(x, p) : (p.toLowerCase() === 'length' && typeof x === 'string' ? x.length : null); });
      o.__cols = props;
      return o;
    });
  });
  function psSortKey(v) { if (v instanceof PSDate) return v.ms; return v; }
  function psCmpVals(a, b) {
    a = psSortKey(a); b = psSortKey(b);
    if (a == null && b == null) return 0; if (a == null) return -1; if (b == null) return 1;
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    if (typeof a === 'boolean' || typeof b === 'boolean') return Number(a) - Number(b);
    var x = psStr(a).toLowerCase(), y = psStr(b).toLowerCase();
    return x < y ? -1 : x > y ? 1 : 0;
  }
  function propVal(sh, x, p) {
    if (p && p.__block != null) return sh.psEvalExpr(p.__block, x);
    if (p && p.__t === 'Hashtable') { var ek = psProps(p).filter(function (k) { return 'expression'.indexOf(k.toLowerCase()) === 0; })[0]; return ek ? propVal(sh, x, p[ek]) : null; }
    return getProp(x, psStr(p));
  }
  psdef('Sort-Object', 2, 'Sort-Object [[-Property] <string[]>] [-Descending] [-Unique]', 'Sorts objects by property values. Alias: sort.', { Property: { pos: 0 }, Descending: { sw: true }, Unique: { sw: true }, CaseSensitive: { sw: true }, Top: {}, Bottom: {} }, function (b, input) {
    var items = (input || []).slice(), props = b.Property != null ? asList(b.Property) : null, self = this;
    var idx = items.map(function (x, i) { return i; });
    var keys = props ? items.map(function (x) { return props.map(function (p) { return propVal(self, x, p); }); }) : null;
    var desc = props ? props.map(function (p) { var dk = p && p.__t === 'Hashtable' ? psProps(p).filter(function (k) { return /^desc/i.test(k) || /^asc/i.test(k); })[0] : null; return dk ? (/^desc/i.test(dk) ? truthy(p[dk]) : !truthy(p[dk])) !== !!b.Descending : null; }) : null;
    idx.sort(function (i, j) {
      var d = 0;
      if (props) { for (var k = 0; k < props.length && !d; k++) { d = psCmpVals(keys[i][k], keys[j][k]); if (desc[k] != null) { if (desc[k] !== !!b.Descending) d = -d; } } }
      else d = psCmpVals(items[i], items[j]);
      if (b.Descending) d = -d;
      return d || i - j;
    });
    var out = idx.map(function (i) { return items[i]; });
    if (b.Unique) { var seen = {}; out = out.filter(function (x) { var k = props ? props.map(function (p) { return psStr(propVal(self, x, p)).toLowerCase(); }).join('\x01') : psStr(x).toLowerCase(); if (seen[k]) return false; seen[k] = 1; return true; }); }
    if (b.Top != null) out = out.slice(0, +b.Top);
    if (b.Bottom != null) out = out.slice(-(+b.Bottom));
    return out;
  });
  psdef('Group-Object', 2, 'Group-Object [-Property] <string[]> [-NoElement]', 'Groups objects that share a property value and counts them. Alias: group.', { Property: { pos: 0 }, NoElement: { sw: true }, CaseSensitive: { sw: true } }, function (b, input) {
    var props = b.Property != null ? asList(b.Property) : null, groups = [], map = {}, self = this;
    (input || []).forEach(function (x) {
      var name = props ? props.map(function (p) { return psStr(propVal(self, x, p)); }).join(', ') : psStr(x);
      var k = b.CaseSensitive ? name : name.toLowerCase();
      if (!map[k]) { map[k] = { __t: 'GroupInfo', Count: 0, Name: name, Group: [] }; groups.push(map[k]); }
      map[k].Count++; map[k].Group.push(x);
    });
    if (b.NoElement) groups.forEach(function (g) { g.__cols = ['Count', 'Name']; delete g.Group; g.__t = 'GroupInfoNoElement'; });
    return groups;
  });
  psdef('Measure-Object', 2, 'Measure-Object [-Line] [-Word] [-Character] | [[-Property] <string>] [-Sum] [-Average] [-Maximum] [-Minimum]', 'Counts objects or lines, words and characters, or sums a property. Alias: measure.', { Property: { pos: 0 }, Line: { sw: true }, Word: { sw: true }, Character: { sw: true }, Sum: { sw: true }, Average: { sw: true }, Maximum: { sw: true }, Minimum: { sw: true }, AllStats: { sw: true } }, function (b, input) {
    var items = input || [];
    if (b.Line || b.Word || b.Character) {
      var L = 0, W = 0, C = 0;
      items.forEach(function (x) { var s = psStr(x); L += lines(s).length || 1; W += (s.match(/\S+/g) || []).length; C += s.length; });
      var o = { __t: 'TextMeasure', Lines: b.Line ? L : '', Words: b.Word ? W : '', Characters: b.Character ? C : '', Property: '' };
      return [o];
    }
    var vals = b.Property != null ? items.map(function (x) { return getProp(x, psStr(b.Property)); }).filter(function (v) { return v != null; }) : items;
    var nums = vals.map(function (v) { return typeof v === 'number' ? v : toNum(v); });
    var all = b.AllStats;
    var res = { __t: 'Measure', Count: vals.length, Average: '', Sum: '', Maximum: '', Minimum: '', Property: b.Property != null ? psStr(b.Property) : '' };
    if ((b.Sum || all) && nums.length) res.Sum = nums.reduce(function (a, c) { return a + c; }, 0);
    if ((b.Average || all) && nums.length) res.Average = nums.reduce(function (a, c) { return a + c; }, 0) / nums.length;
    if ((b.Maximum || all) && nums.length) res.Maximum = Math.max.apply(null, nums);
    if ((b.Minimum || all) && nums.length) res.Minimum = Math.min.apply(null, nums);
    return [res];
  });
  psdef('Format-Table', 4, 'Format-Table [[-Property] <string[]>] [-AutoSize] [-Wrap]', 'Shows objects as a table. Alias: ft.', { Property: { pos: 0 }, AutoSize: { sw: true }, Wrap: { sw: true }, HideTableHeaders: { sw: true }, GroupBy: {} }, function (b, input) {
    var items = (input || []).filter(function (x) { return x != null; });
    if (!items.length) return [];
    if (items.every(isScalar)) return [{ __fmt: psRender(items, this) }];
    items = calcProps(this, b, items);
    var props = propList(b, items[0]) || PS_VIEWS[items[0].__t] || (items[0].__t === 'FileInfo' || items[0].__t === 'DirectoryInfo' ? ['Mode', 'LastWriteTime', 'Length', 'Name'] : items[0].__cols || psProps(items[0]));
    return [{ __fmt: psTable(items, props, items[0].__t === 'GroupInfo' ? ['Count'] : null) }];
  });
  psdef('Format-List', 4, 'Format-List [[-Property] <string[]>]', 'Shows each object as a list of property: value lines. Use Format-List * for every property. Alias: fl.', { Property: { pos: 0 } }, function (b, input) {
    var items = (input || []).filter(function (x) { return x != null; });
    if (!items.length) return [];
    if (items.every(isScalar)) return [{ __fmt: psRender(items, this) }];
    items = calcProps(this, b, items);
    var props = propList(b, items[0]);
    if (props && props.length === 1 && props[0] === '*') props = null;
    if (!props && items[0].__t === 'FileInfo') props = b.Property ? psProps(items[0]) : ['Name', 'Length', 'CreationTime', 'LastWriteTime', 'LastAccessTime', 'Mode', 'FullName'];
    if (!props && items[0].__t === 'MatchInfo') props = ['IgnoreCase', 'LineNumber', 'Line', 'Filename', 'Path', 'Pattern'];
    return [{ __fmt: psList(items, props || null) }];
  });
  psdef('Out-String', 4, 'Out-String', 'Converts objects to the text the console would show.', { Stream: { sw: true }, Width: {} }, function (b, input) {
    var t = psRender(input || [], this);
    return b.Stream ? lines(t) : [t];
  });
  psdef('Out-Host', 4, 'Out-Host', 'Sends output to the console.', { Paging: { sw: true } }, function (b, input) { return input || []; });
  psdef('Out-File', 4, 'Out-File [-FilePath] <string> [-Append]', 'Writes output to a file in a writable folder (your home folder or the case work folder).', { FilePath: { pos: 0, alias: ['Path'] }, Append: { sw: true }, Encoding: {}, NoClobber: { sw: true } }, function (b, input) {
    var e = this.writePath(psStr(b.FilePath), psRender(input || [], this), !!b.Append);
    return { out: [], err: e ? ['Out-File: ' + e] : [] };
  });
  function setContent(append) {
    return function (b, input) {
      var vals = b.Value != null ? asList(b.Value) : (input || []);
      var t = vals.map(psStr).join('\n') + '\n';
      var e = this.writePath(psStr(b.Path), t, append);
      return { out: [], err: e ? [(append ? 'Add-Content: ' : 'Set-Content: ') + e] : [] };
    };
  }
  psdef('Set-Content', 4, 'Set-Content [-Path] <string> [-Value] <object[]>', 'Writes text to a file in a writable folder.', { Path: { pos: 0 }, Value: { pos: 1 }, Encoding: {} }, setContent(false));
  psdef('Add-Content', 4, 'Add-Content [-Path] <string> [-Value] <object[]>', 'Appends text to a file in a writable folder.', { Path: { pos: 0 }, Value: { pos: 1 }, Encoding: {} }, setContent(true));
  psdef('Tee-Object', 4, 'Tee-Object [-FilePath] <string>', 'Saves output to a file and passes it on.', { FilePath: { pos: 0, alias: ['Path'] }, Append: { sw: true } }, function (b, input) {
    var e = this.writePath(psStr(b.FilePath), psRender(input || [], this), !!b.Append);
    return { out: input || [], err: e ? ['Tee-Object: ' + e] : [] };
  });
  function parseCsv(text, delim) {
    var rows = [], row = [], f = '', q = false, i = 0;
    delim = delim || ',';
    text = text.replace(/^\ufeff/, '');
    for (; i < text.length; i++) {
      var c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; continue; }
      if (c === '"') { q = true; continue; }
      if (c === delim) { row.push(f); f = ''; continue; }
      if (c === '\r') continue;
      if (c === '\n') { row.push(f); rows.push(row); row = []; f = ''; continue; }
      f += c;
    }
    if (f !== '' || row.length) { row.push(f); rows.push(row); }
    return rows;
  }
  function csvObjects(text, delim, header) {
    var rows = parseCsv(text, delim);
    if (rows.length && /^#TYPE/.test(rows[0][0])) rows.shift();
    var hdr = header ? asList(header).map(psStr) : rows.shift() || [];
    hdr = hdr.map(function (h, i) { return h || 'H' + (i + 1); });
    return rows.filter(function (r) { return r.length > 1 || r[0] !== ''; }).map(function (r) {
      var o = { __t: 'Csv', __cols: hdr };
      hdr.forEach(function (h, i) { o[h] = r[i] == null ? null : r[i]; });
      return o;
    });
  }
  psdef('Import-Csv', 1, 'Import-Csv [-Path] <string> [-Delimiter <char>] [-Header <string[]>]', 'Reads a CSV file into objects with one property per column. Alias: ipcsv.', { Path: { pos: 0 }, Delimiter: { pos: 1 }, Header: {}, Encoding: {}, LiteralPath: {} }, function (b) {
    var r = this.psPaths(b.Path != null ? b.Path : b.LiteralPath, 'Import-Csv'), out = [], self = this;
    r.items.forEach(function (it) { out = out.concat(csvObjects(self.fileText(it.node), b.Delimiter ? psStr(b.Delimiter) : ',', b.Header)); });
    return { out: out, err: r.errs.map(function (e) { return e.replace(/^Import-Csv: Cannot find path/, "Import-Csv: Could not find file"); }) };
  });
  psdef('ConvertFrom-Csv', 1, 'ConvertFrom-Csv [-Delimiter <char>] [-Header <string[]>]', 'Turns CSV text from the pipeline into objects.', { InputObject: { pos: 0 }, Delimiter: {}, Header: {} }, function (b, input) {
    var t = (input || asList(b.InputObject)).map(psStr).join('\n');
    return csvObjects(t, b.Delimiter ? psStr(b.Delimiter) : ',', b.Header);
  });
  psdef('Export-Csv', 4, 'Export-Csv [-Path] <string> [-NoTypeInformation]', 'Writes objects to a CSV file in a writable folder.', { Path: { pos: 0 }, NoTypeInformation: { sw: true, alias: ['NTI'] }, Delimiter: {}, Append: { sw: true }, Encoding: {} }, function (b, input) {
    var items = (input || []).filter(function (x) { return x && typeof x === 'object'; });
    if (!items.length) return [];
    var cols = items[0].__t === 'FileInfo' ? ['Name', 'Length', 'LastWriteTime', 'FullName'] : psProps(items[0]);
    var q = function (v) { return '"' + psStr(v).replace(/"/g, '""') + '"'; };
    var t = [cols.map(q).join(',')].concat(items.map(function (o) { return cols.map(function (c) { return q(getProp(o, c)); }).join(','); })).join('\n') + '\n';
    var e = this.writePath(psStr(b.Path), t, !!b.Append);
    return { out: [], err: e ? ['Export-Csv: ' + e] : [] };
  });
  psdef('Write-Output', 4, 'Write-Output <object[]>', 'Writes objects to the pipeline. Aliases: echo, write.', { InputObject: { pos: 0 } }, function (b, input, ctx) {
    var vals = [];
    ctx.args.forEach(function (a) { if (a.param == null) { if (Array.isArray(a.val)) vals.push.apply(vals, a.val); else vals.push(a.val); } });
    return vals;
  });
  psdef('Write-Host', 4, 'Write-Host <object[]>', 'Writes text to the console.', { Object: { pos: 0 }, ForegroundColor: {}, NoNewline: { sw: true } }, function (b, input, ctx) {
    var vals = [];
    ctx.args.forEach(function (a, i) { if (a.param == null && !(i > 0 && ctx.args[i - 1].param && /^f/i.test(ctx.args[i - 1].param))) vals.push(psStr(a.val)); });
    return [vals.join(' ')];
  });
  psdef('Clear-Host', 4, 'Clear-Host', 'Clears the screen. Aliases: cls, clear.', {}, function () { return { out: [], clear: true }; });
  psdef('Get-History', 4, 'Get-History [[-Count] <int>]', 'Commands typed in this session. Aliases: history, h.', { Count: { pos: 0 } }, function (b) {
    var h = this.hist.slice(0, -1), start = b.Count != null ? Math.max(0, h.length - +b.Count) : 0, out = [];
    for (var i = start; i < h.length; i++) out.push({ __t: 'History', Id: i + 1, CommandLine: h[i] });
    return out;
  });
  psdef('Get-Date', 4, 'Get-Date [-Format <string>] [-UFormat <string>] [-AsUTC]', 'Current date and time.', { Date: { pos: 0 }, Format: {}, UFormat: {}, AsUTC: { sw: true } }, function (b) {
    var ms = this.now(), off = b.AsUTC ? 0 : this.off;
    if (b.Date != null) { ms = parseLocal(b.Date, this.off); if (isNaN(ms)) return { out: [], err: ["Get-Date: Cannot bind parameter 'Date'. Cannot convert value \"" + psStr(b.Date) + "\" to type \"System.DateTime\"."] }; }
    var d = new PSDate(ms, off);
    if (b.Format) return [d.fmt(psStr(b.Format))];
    if (b.UFormat) return [strftime(psStr(b.UFormat), ms, off)];
    return [d];
  });
  psdef('whoami', 4, 'whoami', 'Shows the current user as host\\user.', { all: { sw: true }, groups: { sw: true }, priv: { sw: true } }, function () { return [String(this.sc.domain || this.sc.hostname || 'host').toLowerCase() + '\\' + this.user.name]; });
  psdef('hostname', 4, 'hostname', 'Shows the computer name.', {}, function () { return [String(this.sc.hostname || 'HOST').toUpperCase()]; });
  psdef('Test-Path', 0, 'Test-Path [-Path] <string>', 'True if the path exists.', { Path: { pos: 0 }, PathType: {} }, function (b) {
    var r = this.lookup(psStr(b.Path));
    if (r.err) return [false];
    if (b.PathType) { var pt = psStr(b.PathType).toLowerCase(); return [pt === 'container' ? r.node.type === 'd' : pt === 'leaf' ? r.node.type !== 'd' : true]; }
    return [true];
  });
  psdef('New-Item', 0, 'New-Item [-Path] <string> [-ItemType File|Directory] [-Value <string>]', 'Creates a file or folder in a writable location. Aliases: ni, mkdir, md.', { Path: { pos: 0 }, Name: {}, ItemType: { alias: ['Type'] }, Value: {}, Force: { sw: true } }, function (b, input, ctx) {
    if (b.Path == null) return { out: [], err: ['New-Item: Specify a path, for example New-Item -ItemType Directory notes'] };
    var p = psStr(b.Path) + (b.Name ? '\\' + psStr(b.Name) : ''), isDir = /^(mkdir|md)$/i.test(ctx.invoked) || /^d/i.test(psStr(b.ItemType || ''));
    var segs = this.resolve(p);
    if (!this.fs.isWritable(segs)) return { out: [], err: ["New-Item: Access to the path '" + this.fs.str(segs) + "' is denied."] };
    if (!this.fs.walk(segs).err) return { out: [], err: ["New-Item: An item with the specified name " + this.fs.str(segs) + " already exists."] };
    if (isDir) this.fs.ensureDir(segs, { mode: 493, owner: this.user.name, mtime: this.now() });
    else { var e = this.writePath(p, b.Value != null ? psStr(b.Value) : '', false); if (e) return { out: [], err: ['New-Item: ' + e] }; }
    var w = this.fs.walk(segs);
    return [this.psFileObj(w.node, segs)];
  });
  psdef('Remove-Item', 0, 'Remove-Item [-Path] <string[]> [-Recurse]', 'Deletes files you created in a writable folder. Evidence cannot be deleted.', { Path: { pos: 0 }, Recurse: { sw: true }, Force: { sw: true } }, function (b) {
    var r = this.psPaths(b.Path, 'Remove-Item'), self = this, errs = r.errs;
    r.items.forEach(function (it) {
      if (!self.fs.isWritable(it.segs) || self.fs.writable.some(function (w) { return w.toLowerCase() === self.fs.str(it.segs).toLowerCase(); })) { errs.push("Remove-Item: Access to the path '" + self.fs.str(it.segs) + "' is denied."); return; }
      var par = self.fs.walk(it.segs.slice(0, -1)).node; delete par.children[self.fs.key(it.node.name)];
    });
    return { out: [], err: errs };
  });
  psdef('Copy-Item', 0, 'Copy-Item [-Path] <string> [-Destination] <string>', 'Copies a file into a writable folder.', { Path: { pos: 0 }, Destination: { pos: 1 }, Force: { sw: true } }, function (b) {
    var src = this.readFile(psStr(b.Path));
    if (src.err) return { out: [], err: ["Copy-Item: Cannot find path '" + psStr(b.Path) + "' because it does not exist."] };
    var dest = psStr(b.Destination), dr = this.lookup(dest);
    if (!dr.err && dr.node.type === 'd') dest = dest.replace(/[\\\/]$/, '') + '\\' + src.node.name;
    var e = this.writePath(dest, src.text, false);
    if (e) return { out: [], err: ['Copy-Item: ' + e] };
    var t = this.lookup(dest).node;
    ['binary', 'fileType', 'sha256', 'md5', 'sha1', 'strings', 'size', 'synth'].forEach(function (k) { if (src.node[k] != null) t[k] = src.node[k]; });
    return [];
  });
  psdef('Get-Command', 4, 'Get-Command [[-Name] <string>]', 'Lists the commands available in this lab. Alias: gcm.', { Name: { pos: 0 }, Module: {}, Verb: {}, Noun: {} }, function (b) {
    var self = this, re = b.Name != null ? globToRe(psStr(b.Name), true, true) : null, out = [];
    Object.keys(PSC).forEach(function (k) { var c = PSC[k]; if (!re || re.test(c.name)) out.push({ __t: 'CommandInfo', CommandType: /\.exe$|^certutil$|^whoami$|^hostname$/i.test(c.name) ? 'Application' : 'Cmdlet', Name: c.name, Version: /^(whoami|hostname|certutil)$/i.test(c.name) ? '10.0.22621' : '7.4.6.0', Source: /^(whoami|hostname|certutil)$/i.test(c.name) ? 'C:\\Windows\\system32\\' + c.name + '.exe' : 'Microsoft.PowerShell.' + (c.cat === 0 || c.cat === 1 ? 'Management' : 'Utility') }); });
    Object.keys(this.programs).forEach(function (k) { var pg = self.programs[k]; if (!re || re.test(k)) out.push({ __t: 'CommandInfo', CommandType: pg.cmdlet ? 'Cmdlet' : 'Application', Name: pg.displayName || k, Version: pg.version || '', Source: pg.source || '' }); });
    if (b.Name != null && !out.length) return { out: [], err: ["Get-Command: The term '" + psStr(b.Name) + "' is not recognized as a name of a cmdlet, function, script file, or executable program."] };
    return out.sort(function (x, y) { return x.Name.toLowerCase() < y.Name.toLowerCase() ? -1 : 1; });
  });
  psdef('Get-Help', 4, 'Get-Help [[-Name] <string>]', 'Shows help for a command. Aliases: help, man.', { Name: { pos: 0 }, Full: { sw: true }, Examples: { sw: true }, Detailed: { sw: true } }, function (b) {
    if (b.Name == null) return [{ __fmt: '\nKestrel Terminal (PowerShell). Get-Command lists every command available in this lab.\nGet-Help <command> shows its syntax. The Commands panel lists them too.\n\n' }];
    var n = psStr(b.Name).toLowerCase(), c = PSC[PS_ALIAS[n] || n], pg = this.findProgram(n);
    if (pg) return [{ __fmt: '\nNAME\n    ' + (pg.displayName || n) + '\n\nSYNTAX\n    ' + (pg.usage || n) + '\n\nDESCRIPTION\n    ' + (pg.summary || '') + '\n\n' }];
    if (!c) return { out: [], err: ["Get-Help: Get-Help could not find " + psStr(b.Name) + " in a help file in this session."] };
    return [{ __fmt: this.psHelpText(c) + '\n' }];
  });
  psdef('Get-Member', 4, 'Get-Member', 'Lists the properties of the objects in the pipeline. Alias: gm.', { Name: { pos: 0 }, MemberType: {} }, function (b, input) {
    var items = (input || []).filter(function (x) { return x != null; }), out = [], seen = {};
    items.forEach(function (x) {
      var tn = typeof x === 'string' ? 'System.String' : typeof x === 'number' ? 'System.Int64' : typeof x === 'boolean' ? 'System.Boolean' : x instanceof PSDate ? 'System.DateTime' : { FileInfo: 'System.IO.FileInfo', DirectoryInfo: 'System.IO.DirectoryInfo', MatchInfo: 'Microsoft.PowerShell.Commands.MatchInfo', Hash: 'Microsoft.Powershell.Utility.FileHash', GroupInfo: 'Microsoft.PowerShell.Commands.GroupInfo', Csv: 'System.Management.Automation.PSCustomObject', Selected: 'Selected.System.Management.Automation.PSCustomObject', Row: 'System.Management.Automation.PSCustomObject' }[x.__t] || 'System.Management.Automation.PSCustomObject';
      if (seen[tn]) return; seen[tn] = 1;
      var props = typeof x === 'string' ? [['Length', 'Property', 'int Length {get;}']] : typeof x !== 'object' || x instanceof PSDate ? [] : psProps(x).concat(x.__t === 'FileInfo' ? ['DirectoryName', 'BaseName', 'Extension', 'Attributes'] : []).filter(function (v, i, a) { return a.indexOf(v) === i; }).map(function (k) {
        var v = x[k], ty = typeof v === 'number' ? 'long' : typeof v === 'boolean' ? 'bool' : v instanceof PSDate ? 'datetime' : Array.isArray(v) ? 'Object[]' : 'string';
        return [k, x.__t === 'Csv' || x.__t === 'Row' || x.__t === 'Selected' ? 'NoteProperty' : 'Property', ty + ' ' + k + (x.__t === 'Csv' ? '=' + psStr(v) : ' {get;}')];
      });
      props.sort(function (p, q) { return p[0].toLowerCase() < q[0].toLowerCase() ? -1 : 1; });
      [['Equals', 'Method', 'bool Equals(System.Object obj)'], ['GetHashCode', 'Method', 'int GetHashCode()'], ['GetType', 'Method', 'type GetType()'], ['ToString', 'Method', 'string ToString()']].concat(props).forEach(function (p) { out.push({ __t: 'MemberDef', __type: tn, Name: p[0], MemberType: p[1], Definition: p[2] }); });
    });
    return out;
  });

  var ENGINES = {}, GENERATORS = {};

  function alignTable(header, rows, opt) {
    opt = opt || {};
    var r = opt.renderer || 'aligned';
    if (r === 'csv') {
      var q = function (v) { v = str(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
      return joinLines([['TreeDepth'].concat(header).map(q).join(',')].concat(rows.map(function (x) { return [x.__depth || 0].concat(x).map(q).join(','); })));
    }
    if (r === 'json') {
      return JSON.stringify(rows.map(function (x) { var o = {}; header.forEach(function (h, i) { o[h] = x[i] === 'N/A' || x[i] === '-' ? null : /^\d+$/.test(str(x[i])) ? +x[i] : x[i]; }); o.__children = []; return o; }), null, 4) + '\n';
    }
    if (r === 'quick') return joinLines([header.join('\t'), ''].concat(rows.map(function (x) { return x.map(str).join('\t'); })));
    var w = header.map(function (h, i) { return Math.max(h.length, Math.max.apply(null, [0].concat(rows.map(function (x) { return str(x[i]).length; })))); });
    var sep = r === 'pretty' ? ' | ' : '  ';
    var loose = opt.loose != null ? opt.loose : header.length;
    var fmt = function (x) { return x.map(function (v, i) { return i === x.length - 1 || i >= loose ? str(v) : padR(str(v), w[i]); }).join(sep).replace(/\s+$/, ''); };
    return joinLines([fmt(header)].concat(rows.map(fmt)));
  }

  ENGINES.volatility = function (args, ctx, prog) {
    var sh = ctx.sh, mem = ctx.data[prog.memory || 'memory'];
    var ver = (mem && mem.version) || '2.7.0', banner = 'Volatility 3 Framework ' + ver + '\n';
    var file = null, renderer = null, outdir = null, plugin = null, pargs = [], i = 0, quiet = false;
    var usage = 'usage: vol [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]] [-e EXTEND] [-p PLUGIN_DIRS] [-s SYMBOL_DIRS] [-v] [-l LOG] [-o OUTPUT_DIR] [-q] [-r RENDERER] [-f FILE] [--write-config] [--save-config SAVE_CONFIG] [--clear-cache] [--cache-path CACHE_PATH] [--offline] [--single-location SINGLE_LOCATION] [--stackers [STACKERS ...]] [--single-swap-locations [SINGLE_SWAP_LOCATIONS ...]] plugin ...';
    var PL = ['windows.info.Info', 'windows.pslist.PsList', 'windows.pstree.PsTree', 'windows.psscan.PsScan', 'windows.cmdline.CmdLine', 'windows.netscan.NetScan', 'windows.malfind.Malfind', 'windows.dlllist.DllList', 'windows.handles.Handles', 'windows.svcscan.SvcScan'];
    for (; i < args.length; i++) {
      var a = args[i], m;
      if (plugin) { pargs.push(a); continue; }
      if (a === '-f' || a === '--file' || a === '--single-location') { file = args[++i]; continue; }
      if ((m = /^(?:-f|--file)=(.+)$/.exec(a))) { file = m[1]; continue; }
      if (a === '-r' || a === '--renderer') { renderer = args[++i]; continue; }
      if (a === '-o' || a === '--output-dir') { outdir = args[++i]; continue; }
      if (a === '-q' || a === '--quiet') { quiet = true; continue; }
      if (a === '-v' || a === '-vv' || a === '-vvv' || a === '--offline' || a === '--clear-cache') continue;
      if (a === '-h' || a === '--help') return { out: banner + usage + '\n\nPlugins available in this lab:\n' + PL.map(function (p) { return '    ' + p; }).join('\n') + '\n' };
      if (a[0] === '-') return { out: banner, err: usage + '\nvol: error: unrecognized arguments: ' + a, code: 2 };
      plugin = a;
    }
    if (!plugin) return { out: banner, err: usage + '\nvol: error: the following arguments are required: plugin', code: 2 };
    var pl = PL.filter(function (p) { return p === plugin || p.toLowerCase() === plugin.toLowerCase() || p.split('.').slice(0, 2).join('.').toLowerCase() === plugin.toLowerCase(); })[0];
    if (!pl) {
      var other = /^(linux|mac)\./.test(plugin) ? '\nKestrel note: this image is from Windows, so use the windows.* plugins.' : '';
      return { out: banner, err: usage + '\nvol: error: argument plugin: invalid choice ' + plugin + ' (choose from ' + PL.join(', ') + ')' + other, code: 2 };
    }
    if (renderer && !/^(quick|pretty|csv|json|jsonl|none)$/.test(renderer)) return { out: banner, err: usage + "\nvol: error: argument -r/--renderer: invalid choice: '" + renderer + "' (choose from 'quick', 'none', 'csv', 'pretty', 'json', 'jsonl')", code: 2 };
    var pid = null, dump = false, physical = false, pa;
    for (var j = 0; j < pargs.length; j++) {
      pa = pargs[j];
      if (pa === '--pid') { pid = []; while (j + 1 < pargs.length && /^\d+$/.test(pargs[j + 1])) pid.push(+pargs[++j]); if (!pid.length) return { out: banner, err: 'vol: error: argument --pid: expected at least one argument', code: 2 }; continue; }
      if (pa === '--dump') { dump = true; continue; }
      if (pa === '--physical') { physical = true; continue; }
      if (pa === '-h' || pa === '--help') return { out: banner + 'usage: vol ' + pl + ' [-h] [--pid [PID ...]] [--dump]\n\noptions:\n  -h, --help     show this help message and exit\n  --pid [PID ...]  Process IDs to include (all other processes are excluded)\n  --dump         Extract listed items\n' };
      return { out: banner, err: usage + '\nvol: error: unrecognized arguments: ' + pa, code: 2 };
    }
    if (!file) return { out: banner, err: 'Unsatisfied requirement plugins.' + pl.split('.').slice(1).join('.').replace(/^[a-z]+\./, '') + '.kernel.layer_name: \nUnsatisfied requirement plugins.' + pl.split('.').pop() + '.kernel.symbol_table_name: \n\nA translation layer requirement was not fulfilled.  Please verify that:\n\tA file was provided to create this layer (by -f, --single-location or by config)\n\tThe file exists and is readable\n\tThe file is a valid memory image and was acquired cleanly', code: 1 };
    var fr = sh.lookup(file);
    if (fr.err) return { out: banner, err: usage + '\nvol: error: File does not exist: ' + file, code: 2 };
    var imgName = mem ? String(mem.image).split(/[\\\/]/).pop().toLowerCase() : null;
    if (!mem || fr.node.name.toLowerCase() !== imgName) return { out: banner + 'Progress:  100.00\t\tStacking attempts finished\n', err: 'Unsatisfied requirement plugins.' + pl.split('.').slice(1).join('.') + '.kernel.layer_name: \n\nA translation layer requirement was not fulfilled.  Please verify that:\n\tThe file is a valid memory image and was acquired cleanly' + (mem ? '\nKestrel note: the memory image in this lab is ' + mem.image : ''), code: 1, delay: 900 };
    var procs = mem.processes || [], short = function (n) { return String(n).slice(0, 14); };
    var dt = function (s) { return s ? String(s).replace(/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(\.\d+)?$/, function (x, a2, b2) { return a2 + (b2 ? (b2 + '000000').slice(0, 7) : '.000000'); }) + ' UTC' : 'N/A'; };
    var dumpDir = outdir || '.', written = [];
    function dumpFile(name, size, sha) {
      var target = dumpDir.replace(/[\\\/]$/, '') + (sh.ps ? '\\' : '/') + name;
      if (!ctx.isWritable(target)) return { err: 'PermissionError: [Errno 13] Permission denied: \'' + ctx.resolve(target) + '\'' };
      ctx.write(target, '', { binary: true, size: size, sha256: sha || fakeHex('dump:' + name, 64), md5: fakeHex('md5:' + name, 32), sha1: fakeHex('sha1:' + name, 40), fileType: /\.dll|\.exe|vad/.test(name) ? 'PE32+ executable (DLL) (GUI) x86-64, for MS Windows' : 'data' });
      written.push(name);
      return { name: name };
    }
    var sel = function (p) { return !pid || pid.indexOf(p.pid) >= 0; };
    var hdr, rows = [], extra = '', err = '';
    var active = procs.filter(function (p) { return !p.exit && !p.hidden; });
    switch (pl) {
      case 'windows.info.Info':
        hdr = ['Variable', 'Value'];
        rows = (mem.info || []).map(function (x) { return [x[0], x[1]]; });
        break;
      case 'windows.pslist.PsList':
        hdr = ['PID', 'PPID', 'ImageFileName', 'Offset(V)', 'Threads', 'Handles', 'SessionId', 'Wow64', 'CreateTime', 'ExitTime', 'File output'];
        active.filter(sel).forEach(function (p) {
          var fo = 'Disabled';
          if (dump) { var d = dumpFile('pid.' + p.pid + '.' + (p.base || '0x7ff6' + fakeHex('b' + p.pid, 8)) + '.dmp', p.imageSize || 98304, p.dumpSha256); fo = d.err ? 'Error outputting file' : d.name; if (d.err) err = d.err; }
          rows.push([p.pid, p.ppid, short(p.name), p.offset, p.threads, p.handles == null ? '-' : p.handles, p.session == null ? 'N/A' : p.session, p.wow64 ? 'True' : 'False', dt(p.create), p.exit ? dt(p.exit) : 'N/A', fo]);
        });
        break;
      case 'windows.pstree.PsTree': {
        hdr = ['PID', 'PPID', 'ImageFileName', 'Offset(V)', 'Threads', 'Handles', 'SessionId', 'Wow64', 'CreateTime', 'ExitTime', 'Audit', 'Cmd', 'Path'];
        var byPid = {};
        active.forEach(function (p) { byPid[p.pid] = p; });
        var kids = {};
        active.forEach(function (p) { if (byPid[p.ppid] && p.ppid !== p.pid) (kids[p.ppid] = kids[p.ppid] || []).push(p); });
        var emit = function (p, depth) {
          if (sel(p) || !pid) rows.push([rep('*', depth) + (depth ? ' ' : '') + p.pid, p.ppid, short(p.name), p.offset, p.threads, p.handles == null ? '-' : p.handles, p.session == null ? 'N/A' : p.session, p.wow64 ? 'True' : 'False', dt(p.create), 'N/A', p.audit || (p.path ? '\\Device\\HarddiskVolume3' + p.path.slice(2) : '-'), p.cmdline || '-', p.path || '-']);
          (kids[p.pid] || []).forEach(function (c) { emit(c, depth + 1); });
        };
        active.forEach(function (p) { if (!byPid[p.ppid] || p.ppid === p.pid) emit(p, 0); });
        if (pid) {
          rows = [];
          var chain = function (p, depth) { rows.push([rep('*', depth) + (depth ? ' ' : '') + p.pid, p.ppid, short(p.name), p.offset, p.threads, p.handles == null ? '-' : p.handles, p.session == null ? 'N/A' : p.session, p.wow64 ? 'True' : 'False', dt(p.create), 'N/A', p.audit || (p.path ? '\\Device\\HarddiskVolume3' + p.path.slice(2) : '-'), p.cmdline || '-', p.path || '-']); (kids[p.pid] || []).forEach(function (c) { chain(c, depth + 1); }); };
          active.filter(sel).forEach(function (p) { chain(p, 0); });
        }
        break;
      }
      case 'windows.psscan.PsScan': {
        hdr = ['PID', 'PPID', 'ImageFileName', 'Offset(P)', 'Threads', 'Handles', 'SessionId', 'Wow64', 'CreateTime', 'ExitTime', 'File output'];
        procs.filter(sel).slice().sort(function (x, y) { return parseInt(x.poffset, 16) - parseInt(y.poffset, 16); }).forEach(function (p) {
          rows.push([p.pid, p.ppid, short(p.name), p.poffset, p.exit ? 0 : p.threads, p.exit ? '-' : (p.handles == null ? '-' : p.handles), p.exit && p.session == null ? 'N/A' : (p.session == null ? 'N/A' : p.session), p.wow64 ? 'True' : 'False', dt(p.create), p.exit ? dt(p.exit) : 'N/A', 'Disabled']);
        });
        break;
      }
      case 'windows.cmdline.CmdLine':
        hdr = ['PID', 'Process', 'Args'];
        active.filter(sel).forEach(function (p) { rows.push([p.pid, short(p.name), p.cmdline || (p.pid === 4 || p.name === 'Registry' ? 'Required memory at 0x20 is not valid (process exited?)' : '-')]); });
        break;
      case 'windows.netscan.NetScan':
        hdr = ['Offset', 'Proto', 'LocalAddr', 'LocalPort', 'ForeignAddr', 'ForeignPort', 'State', 'PID', 'Owner', 'Created'];
        (mem.netscan || []).forEach(function (c) { if (!pid || pid.indexOf(+c[7]) >= 0) rows.push(c.slice(0, 9).concat([c[9] ? dt(c[9]).replace('.000000', '') : 'N/A'])); });
        break;
      case 'windows.dlllist.DllList':
        hdr = ['PID', 'Process', 'Base', 'Size', 'Name', 'Path', 'LoadTime', 'File output'];
        active.filter(sel).forEach(function (p) {
          (p.dlls || []).forEach(function (d) {
            var fo = 'Disabled';
            if (dump) { var r = dumpFile('pid.' + p.pid + '.' + d[2] + '.' + d[0] + '.dmp', parseInt(d[1], 16) || 65536, d[5]); fo = r.err ? 'Error outputting file' : r.name; if (r.err) err = r.err; }
            rows.push([p.pid, short(p.name), d[0], d[1], d[2], d[3], d[4] ? dt(d[4]) : 'N/A', fo]);
          });
        });
        break;
      case 'windows.handles.Handles':
        hdr = ['PID', 'Process', 'Offset', 'HandleValue', 'Type', 'GrantedAccess', 'Name'];
        active.filter(sel).forEach(function (p) { (p.handleList || []).forEach(function (h) { rows.push([p.pid, short(p.name)].concat(h)); }); });
        if (!pid && rows.length > 400) rows = rows.slice(0, 400);
        break;
      case 'windows.svcscan.SvcScan':
        hdr = ['Offset', 'Order', 'PID', 'Start', 'State', 'Type', 'Name', 'Display', 'Binary'];
        rows = (mem.services || []).filter(function (s) { return !pid || pid.indexOf(+s[2]) >= 0; }).map(function (s) { return s.slice(); });
        break;
      case 'windows.malfind.Malfind': {
        var hits = (mem.malfind || []).filter(function (h) { return !pid || pid.indexOf(h.pid) >= 0; });
        var hdrM = ['PID', 'Process', 'Start VPN', 'End VPN', 'Tag', 'Protection', 'CommitCharge', 'PrivateMemory', 'File output'];
        if (renderer === 'csv' || renderer === 'json') {
          rows = hits.map(function (h) { var pr = procs.filter(function (p) { return p.pid === h.pid; })[0]; return [h.pid, short(pr ? pr.name : '?'), h.start, h.end, h.tag, h.protection, h.commit, h.priv, 'Disabled', (h.hex || []).join(' '), (h.disasm || []).join(' ')]; });
          return { out: banner + alignTable(hdrM.concat(['Hexdump', 'Disasm']), rows, { renderer: renderer }), delay: 1800 };
        }
        var outM = [hdrM.join('\t'), ''];
        hits.forEach(function (h) {
          var pr = procs.filter(function (p) { return p.pid === h.pid; })[0], fo = 'Disabled';
          if (dump) { var d = dumpFile('pid.' + h.pid + '.vad.' + h.start + '-' + h.end + '.dmp', parseInt(h.end, 16) - parseInt(h.start, 16) + 1, h.dumpSha256); fo = d.err ? 'Error outputting file' : d.name; if (d.err) err = d.err; }
          outM.push([h.pid, short(pr ? pr.name : '?'), h.start, h.end, h.tag, h.protection, h.commit, h.priv, fo].join('\t'));
          outM.push('');
          (h.hex || []).forEach(function (l) { outM.push(l); });
          (h.disasm || []).forEach(function (l) { outM.push(l); });
          outM.push('');
        });
        return { out: banner + (quiet ? '' : 'Progress:  100.00\t\tPDB scanning finished\n') + joinLines(outM), err: err, delay: 2200 };
      }
    }
    var body = alignTable(hdr, rows, { renderer: renderer || 'aligned', loose: pl === 'windows.pstree.PsTree' ? 10 : pl === 'windows.cmdline.CmdLine' ? 2 : pl === 'windows.svcscan.SvcScan' ? 7 : pl === 'windows.dlllist.DllList' ? 5 : null });
    if (!renderer || renderer === 'quick' || renderer === 'pretty') body = body.replace(/^(.*\n)/, '$1\n');
    return { out: banner + (quiet || renderer === 'csv' || renderer === 'json' ? '' : 'Progress:  100.00\t\tPDB scanning finished\n') + body, err: err, delay: pl === 'windows.info.Info' ? 1200 : 1600 };
  };

  function auditEpoch(ev) { return parseTime(ev.time); }
  function auditStamp(ev) { var ms = auditEpoch(ev); return Math.floor(ms / 1000) + '.' + padL(ms % 1000, 3, '0') + ':' + ev.serial; }
  var SYSCALLS = { execve: 59, openat: 257, fchmodat: 268, chmod: 90, fchmod: 91, unlink: 87, unlinkat: 263, rename: 82, renameat: 264, write: 1, connect: 42 };
  function auditRecords(ev, sh, interp) {
    var recs = [], stamp = interp ? strftime('%m/%d/%Y %H:%M:%S', auditEpoch(ev), 0) + '.' + padL(auditEpoch(ev) % 1000, 3, '0') + ':' + ev.serial : auditStamp(ev);
    var u = function (id) { if (!interp) return String(id); if (id === 4294967295 || id === -1) return 'unset'; var nm = null; Object.keys(sh.users).forEach(function (k) { if (sh.users[k].uid === id) nm = k; }); return nm || String(id); };
    var g = function (id) { if (!interp) return String(id); return sh.groupName(id); };
    var hexq = function (s) { return /[\s"\x00-\x1f\x7f-\xff]/.test(s) ? utf8(s).split('').map(function (c) { return padL(c.charCodeAt(0).toString(16).toUpperCase(), 2, '0'); }).join('') : '"' + s + '"'; };
    var gid = ev.gid != null ? ev.gid : ev.uid;
    var sc = SYSCALLS[ev.syscall] || 0;
    var argsHex = ev.a || ['55d1c0a2e0b0', '55d1c0a2e1f8', '55d1c0a2e340', '0'];
    var sys = 'arch=' + (interp ? 'x86_64' : 'c000003e') + ' syscall=' + (interp ? ev.syscall : sc) + ' success=' + (ev.success === false ? 'no' : 'yes') + ' exit=' + (ev.exit != null ? ev.exit : 0) + ' a0=' + argsHex[0] + ' a1=' + argsHex[1] + ' a2=' + argsHex[2] + ' a3=' + argsHex[3] + ' items=' + ((ev.paths || []).length) +
      ' ppid=' + ev.ppid + ' pid=' + ev.pid + ' auid=' + u(ev.auid) + ' uid=' + u(ev.uid) + ' gid=' + g(gid) + ' euid=' + u(ev.euid != null ? ev.euid : ev.uid) + ' suid=' + u(ev.euid != null ? ev.euid : ev.uid) + ' fsuid=' + u(ev.euid != null ? ev.euid : ev.uid) +
      ' egid=' + g(gid) + ' sgid=' + g(gid) + ' fsgid=' + g(gid) + ' tty=' + (ev.tty || '(none)') + ' ses=' + (ev.ses != null ? ev.ses : 4294967295) + ' comm=' + (interp ? ev.comm : '"' + ev.comm + '"') + ' exe=' + (interp ? ev.exe : '"' + ev.exe + '"') + ' subj=unconfined key=' + (interp ? ev.key : '"' + ev.key + '"');
    recs.push({ type: 'SYSCALL', body: sys });
    if (ev.argv) recs.push({ type: 'EXECVE', body: 'argc=' + ev.argv.length + ' ' + ev.argv.map(function (x, i) { return 'a' + i + '=' + (interp ? x : hexq(x)); }).join(' ') });
    if (ev.cwd) recs.push({ type: 'CWD', body: 'cwd=' + (interp ? ev.cwd : '"' + ev.cwd + '"') });
    (ev.paths || []).forEach(function (p, i) {
      var mode = p.mode || 'file,644', isDir = /^dir/.test(mode), perm = mode.split(',')[1] || '644';
      recs.push({ type: 'PATH', body: 'item=' + i + ' name=' + (interp ? p.name : '"' + p.name + '"') + ' inode=' + p.inode + ' dev=fc:01 mode=' + (interp ? mode : (isDir ? '040' : '0100') + perm) + ' ouid=' + u(p.ouid || 0) + ' ogid=' + g(p.ogid || 0) + ' rdev=00:00 nametype=' + (p.nametype || 'NORMAL') + ' cap_fp=' + (interp ? 'none' : '0') + ' cap_fi=' + (interp ? 'none' : '0') + ' cap_fe=0 cap_fver=0 cap_frootid=0' });
    });
    recs.push({ type: 'PROCTITLE', body: 'proctitle=' + (interp ? ev.proctitle : hexq(String(ev.proctitle).replace(/ /g, '\x00'))) });
    return recs.map(function (r) { return 'type=' + r.type + ' msg=audit(' + stamp + ')' + (interp ? ' : ' : ': ') + r.body; });
  }
  GENERATORS.auditlog = function (sh) {
    var evs = (sh.sc.data && sh.sc.data.audit) || [];
    var out = [];
    evs.slice().sort(function (a, b) { return auditEpoch(a) - auditEpoch(b) || a.serial - b.serial; }).forEach(function (ev) { out = out.concat(auditRecords(ev, sh, false)); });
    return joinLines(out);
  };
  function auditTime(s, d, sh) {
    if (s == null) return null;
    if (s === 'now') return sh.now();
    if (s === 'today') { var p = tparts(sh.now(), 0); return Date.UTC(p.Y, p.M, p.D); }
    if (s === 'yesterday') { var q = tparts(sh.now() - 864e5, 0); return Date.UTC(q.Y, q.M, q.D); }
    if (s === 'recent') return sh.now() - 600000;
    if (s === 'this-week' || s === 'week-ago') return sh.now() - 7 * 864e5;
    var m = /^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/.exec(s);
    if (!m) return NaN;
    var y = +m[3]; if (y < 100) y += 2000;
    var t = d ? /^(\d{1,2}):(\d\d)(?::(\d\d))?$/.exec(d) : null;
    return Date.UTC(y, +m[1] - 1, +m[2], t ? +t[1] : 0, t ? +t[2] : 0, t && t[3] ? +t[3] : 0);
  }
  ENGINES.ausearch = function (args, ctx, prog) {
    var sh = ctx.sh, evs = (ctx.data.audit || []).slice().sort(function (a, b) { return auditEpoch(a) - auditEpoch(b) || a.serial - b.serial; });
    if (!ctx.isRoot) return { err: 'Error opening /var/log/audit/audit.log (Permission denied)', code: 1 };
    var o = { i: false }, i = 0, f = [];
    function val() { return args[++i]; }
    for (; i < args.length; i++) {
      var a = args[i];
      switch (a) {
        case '-i': case '--interpret': o.i = true; break;
        case '-k': case '--key': o.k = val(); break;
        case '-ts': case '--start': o.ts = auditTime(val(), /^\d/.test(args[i + 1] || '') && /:/.test(args[i + 1]) ? args[++i] : null, sh); break;
        case '-te': case '--end': o.te = auditTime(val(), /^\d/.test(args[i + 1] || '') && /:/.test(args[i + 1]) ? args[++i] : null, sh); break;
        case '-ua': o.ua = val(); break;
        case '-ui': case '--uid': o.ui = val(); break;
        case '-ul': case '--loginuid': o.ul = val(); break;
        case '-x': case '--executable': o.x = val(); break;
        case '-f': case '--file': o.f = val(); break;
        case '-p': case '--pid': o.p = val(); break;
        case '-pp': case '--ppid': o.pp = val(); break;
        case '-sc': case '--syscall': o.sc = val(); break;
        case '-m': case '--message': o.m = val(); break;
        case '-c': case '--comm': o.c = val(); break;
        case '--raw': case '-r': o.raw = true; break;
        case '--format': o.fmt = val(); break;
        case '-sv': case '--success': o.sv = val(); break;
        case '--input-logs': case '-l': break;
        case '-h': case '--help': return { out: 'usage: ausearch [options]\n\t-c,--comm <Comm name>\t\tsearch based on command line name\n\t-f,--file <File name>\t\tsearch based on file name\n\t-i,--interpret\t\t\tInterpret results to be human readable\n\t-k,--key <key string>\t\tsearch based on key field\n\t-m,--message <msg type>\t\tsearch based on message type\n\t-p,--pid <Process id>\t\tsearch based on process id\n\t-sc,--syscall <SysCall name>\tsearch based on syscall name or number\n\t-ts,--start [start date] [start time]\tsearch for events with time stamps equal to or after a given start time\n\t-te,--end [end date] [end time]\tsearch for events with time stamps equal to or before a given end time\n\t-ua,--uid-all <all User id>\tsearch based on the user id, effective user id, or login user id\n\t-ui,--uid <User Id>\t\tsearch based on user id\n\t-ul,--loginuid <login id>\tsearch based on the User\'s Login id\n\t-x,--executable <executable name>\tsearch based on executable name\n\t--raw\t\t\t\toutput is completely unformatted\n' };
        default: return { err: 'Unrecognized option ' + a + '\nusage: ausearch [options] (try ausearch --help)', code: 1 };
      }
    }
    if (o.ts !== undefined && isNaN(o.ts)) return { err: 'Invalid start date. Use MM/DD/YYYY (and optional HH:MM:SS), today, yesterday or recent.', code: 1 };
    var uidOf = function (s) { return /^\d+$/.test(s) ? +s : sh.users[s] ? sh.users[s].uid : -2; };
    var hit = evs.filter(function (e) {
      var t = auditEpoch(e);
      if (o.k && e.key !== o.k) return false;
      if (o.ts != null && t < o.ts) return false;
      if (o.te != null && t > o.te + 999) return false;
      if (o.ua != null) { var u = uidOf(o.ua); if (e.auid !== u && e.uid !== u && (e.euid != null ? e.euid : e.uid) !== u) return false; }
      if (o.ui != null && e.uid !== uidOf(o.ui)) return false;
      if (o.ul != null && e.auid !== uidOf(o.ul)) return false;
      if (o.x && e.exe !== o.x && e.exe.split('/').pop() !== o.x && e.comm !== o.x) return false;
      if (o.c && e.comm !== o.c) return false;
      if (o.f && !(e.paths || []).some(function (p) { return p.name === o.f || p.name.indexOf(o.f) >= 0; }) && !(e.argv || []).some(function (x) { return x === o.f; })) return false;
      if (o.p && String(e.pid) !== String(o.p)) return false;
      if (o.pp && String(e.ppid) !== String(o.pp)) return false;
      if (o.sc && e.syscall !== o.sc && String(SYSCALLS[e.syscall]) !== String(o.sc)) return false;
      if (o.m && !(o.m === 'SYSCALL' || o.m === 'PROCTITLE' || (o.m === 'EXECVE' && e.argv) || (o.m === 'PATH' && e.paths) || (o.m === 'CWD' && e.cwd))) return false;
      if (o.sv && ((o.sv === 'no') !== (e.success === false))) return false;
      return true;
    });
    if (!hit.length) return { err: '<no matches>', code: 1 };
    var out = [];
    hit.forEach(function (e) {
      var recs = auditRecords(e, sh, o.i);
      if (o.raw) { out = out.concat(recs); return; }
      out.push('----');
      if (o.i) out = out.concat(recs.slice().reverse());
      else { out.push('time->' + strftime('%a %b %e %H:%M:%S %Y', auditEpoch(e), 0)); out = out.concat(recs); }
    });
    return { out: joinLines(out) };
  };
  ENGINES.aureport = function (args, ctx) {
    var sh = ctx.sh, evs = ctx.data.audit || [];
    if (!ctx.isRoot) return { err: 'Error opening /var/log/audit/audit.log (Permission denied)', code: 1 };
    var a = args.join(' ');
    if (/(^|\s)(-k|--key)(\s|$)/.test(a)) {
      if (/--summary/.test(a)) {
        var c = {}; evs.forEach(function (e) { c[e.key] = (c[e.key] || 0) + 1; });
        return { out: '\nKey Summary Report\n===========================\ntotal  key\n===========================\n' + joinLines(Object.keys(c).sort(function (x, y) { return c[y] - c[x]; }).map(function (k) { return c[k] + '  ' + k; })) };
      }
      return { out: '\nKey Report\n===============================================\n# date time key success exe auid event\n===============================================\n' + joinLines(evs.map(function (e, i) { return (i + 1) + '. ' + strftime('%m/%d/%Y %H:%M:%S', auditEpoch(e), 0) + ' ' + e.key + ' ' + (e.success === false ? 'no' : 'yes') + ' ' + e.exe + ' ' + (Object.keys(sh.users).filter(function (k) { return sh.users[k].uid === e.auid; })[0] || e.auid) + ' ' + e.serial; })) };
    }
    if (/(^|\s)-x(\s|$)/.test(a)) {
      if (/--summary/.test(a)) { var x = {}; evs.forEach(function (e) { x[e.exe] = (x[e.exe] || 0) + 1; }); return { out: '\nExecutable Summary Report\n=================================\ntotal  file\n=================================\n' + joinLines(Object.keys(x).sort(function (p, q) { return x[q] - x[p]; }).map(function (k) { return x[k] + '  ' + k; })) }; }
      return { out: '\nExecutable Report\n====================================\n# date time exe term host auid event\n====================================\n' + joinLines(evs.map(function (e, i) { return (i + 1) + '. ' + strftime('%m/%d/%Y %H:%M:%S', auditEpoch(e), 0) + ' ' + e.exe + ' ' + (e.tty || '(none)') + ' ? ' + e.auid + ' ' + e.serial; })) };
    }
    if (!a || /--summary/.test(a)) {
      var first = evs.length ? strftime('%m/%d/%Y %H:%M:%S', Math.min.apply(null, evs.map(auditEpoch)), 0) : '-', last = evs.length ? strftime('%m/%d/%Y %H:%M:%S', Math.max.apply(null, evs.map(auditEpoch)), 0) : '-';
      var keys = {}; evs.forEach(function (e) { keys[e.key] = 1; });
      return { out: '\nSummary Report\n======================\nRange of time in logs: ' + first + ' - ' + last + '\nSelected time for report: ' + first + ' - ' + last + '\nNumber of changes in configuration: 0\nNumber of changes to accounts, groups, or roles: ' + evs.filter(function (e) { return e.key === 'identity'; }).length + '\nNumber of logins: 0\nNumber of failed logins: 0\nNumber of authentications: 0\nNumber of failed authentications: 0\nNumber of users: ' + Object.keys(evs.reduce(function (m, e) { m[e.auid] = 1; return m; }, {})).length + '\nNumber of terminals: 2\nNumber of host names: 0\nNumber of executables: ' + Object.keys(evs.reduce(function (m, e) { m[e.exe] = 1; return m; }, {})).length + '\nNumber of commands: ' + Object.keys(evs.reduce(function (m, e) { m[e.comm] = 1; return m; }, {})).length + '\nNumber of files: ' + evs.filter(function (e) { return e.paths; }).length + '\nNumber of AVC\'s: 0\nNumber of MAC events: 0\nNumber of failed syscalls: 0\nNumber of anomaly events: 0\nNumber of responses to anomaly events: 0\nNumber of crypto events: 0\nNumber of integrity events: 0\nNumber of virt events: 0\nNumber of keys: ' + Object.keys(keys).length + '\nNumber of process IDs: ' + Object.keys(evs.reduce(function (m, e) { m[e.pid] = 1; return m; }, {})).length + '\nNumber of events: ' + evs.length + '\n' };
    }
    return { err: 'aureport: in this lab try aureport --summary, aureport -k --summary, aureport -k, aureport -x --summary', code: 1 };
  };

  var SYSLOG_RE = /^(\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\S+) ([^\[:\s]+)(?:\[(\d+)\])?: (.*)$/;
  ENGINES.journalctl = function (args, ctx, prog) {
    var sh = ctx.sh, year = prog.year || tparts(sh.now(), 0).Y, entries = [], seq = 0;
    (prog.sources || []).forEach(function (src) {
      var t = ctx.readRaw(src);
      if (t == null) return;
      lines(t).forEach(function (l) { var m = SYSLOG_RE.exec(l); if (m) entries.push({ m: m, line: l, n: seq++ }); });
    });
    (prog.extra || []).forEach(function (l) { var m = SYSLOG_RE.exec(l); if (m) entries.push({ m: m, line: l, n: seq++ }); });
    var UNIT = prog.units || { sshd: 'ssh.service', CRON: 'cron.service', cron: 'cron.service', nginx: 'nginx.service', 'systemd-logind': 'systemd-logind.service', 'php-fpm8.1': 'php8.1-fpm.service', auditd: 'auditd.service', kernel: '' };
    entries.forEach(function (e) {
      var m = e.m;
      e.ms = Date.UTC(year, MON.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]) + e.n % 1000 / 1000;
      e.comm = m[7]; e.unit = has(UNIT, m[7]) ? UNIT[m[7]] : ''; e.pid = m[8]; e.msg = m[9];
    });
    entries.sort(function (a, b) { return a.ms - b.ms || a.n - b.n; });
    var o = { units: [], n: null }, i = 0;
    function tm(s) {
      if (s == null) return NaN;
      s = String(s).trim();
      if (s === 'today') { var p = tparts(sh.now(), sh.off); return Date.UTC(p.Y, p.M, p.D) - sh.off * 6e4; }
      if (s === 'yesterday') { var q = tparts(sh.now() - 864e5, sh.off); return Date.UTC(q.Y, q.M, q.D) - sh.off * 6e4; }
      if (s === 'now') return sh.now();
      var rel = /^-(\d+)\s*(s|sec|m|min|h|hour|hours|d|day|days)$/.exec(s);
      if (rel) return sh.now() - +rel[1] * ({ s: 1, sec: 1, m: 60, min: 60, h: 3600, hour: 3600, hours: 3600, d: 86400, day: 86400, days: 86400 }[rel[2]]) * 1000;
      var t = parseTime(s);
      return t == null ? NaN : t - (o.utc ? 0 : sh.off * 6e4);
    }
    for (; i < args.length; i++) {
      var a = args[i], m2;
      if (a === '-u' || a === '--unit') { o.units.push(args[++i]); continue; }
      if ((m2 = /^--unit=(.+)$/.exec(a)) || (m2 = /^-u(.+)$/.exec(a))) { o.units.push(m2[1]); continue; }
      if (a === '--since' || a === '-S') { o.since = args[++i]; continue; }
      if (a === '--until' || a === '-U') { o.until = args[++i]; continue; }
      if ((m2 = /^--since=(.+)$/.exec(a))) { o.since = m2[1]; continue; }
      if ((m2 = /^--until=(.+)$/.exec(a))) { o.until = m2[1]; continue; }
      if (a === '-n' || a === '--lines') { o.n = /^\d+$/.test(args[i + 1] || '') ? +args[++i] : 10; continue; }
      if ((m2 = /^-n(\d+)$/.exec(a)) || (m2 = /^--lines=(\d+)$/.exec(a))) { o.n = +m2[1]; continue; }
      if (a === '-r' || a === '--reverse') { o.r = true; continue; }
      if (a === '--utc') { o.utc = true; continue; }
      if (a === '--no-pager' || a === '-b' || a === '--boot' || a === '-a' || a === '--all' || a === '-x' || a === '-q' || a === '--no-hostname') { if (a === '--no-hostname') o.nohost = true; continue; }
      if (a === '-o' || a === '--output') { o.out = args[++i]; continue; }
      if ((m2 = /^-o(.+)$/.exec(a)) || (m2 = /^--output=(.+)$/.exec(a))) { o.out = m2[1]; continue; }
      if (a === '-p' || a === '--priority') { o.p = args[++i]; continue; }
      if (a === '-k' || a === '--dmesg') { o.k = true; continue; }
      if (a === '-t' || a === '--identifier') { o.t = args[++i]; continue; }
      if (a === '-g' || a === '--grep') { o.g = args[++i]; continue; }
      if (a === '-f' || a === '--follow') return { err: 'journalctl: -f follows new entries; this lab is a static copy. Use -n N or --since instead.', code: 1 };
      if ((m2 = /^(_COMM|_SYSTEMD_UNIT|SYSLOG_IDENTIFIER|_PID)=(.+)$/.exec(a))) { (o.match = o.match || []).push([m2[1], m2[2]]); continue; }
      if (a === '-h' || a === '--help') return { out: 'journalctl [OPTIONS...] [MATCHES...]\n\nOptions supported in this lab:\n  -u --unit=UNIT          Show logs from the specified unit (ssh, cron, nginx)\n  -S --since=DATE         Show entries not older than the specified date\n  -U --until=DATE         Show entries not newer than the specified date\n  -n --lines[=INTEGER]    Number of journal entries to show\n  -r --reverse            Show the newest entries first\n  -t --identifier=STRING  Show entries with the specified syslog identifier\n  -g --grep=PATTERN       Show entries with MESSAGE matching PATTERN\n  -o --output=STRING      short, short-iso, cat, json\n     --utc                Express time in Coordinated Universal Time\n  _COMM=NAME  _SYSTEMD_UNIT=UNIT.service  _PID=N\n' };
      return { err: "journalctl: unrecognized option '" + a + "'\nTry: journalctl -u ssh, journalctl -u cron --since \"2027-02-23 04:00\", journalctl _COMM=sudo, journalctl -n 20", code: 1 };
    }
    var since = o.since != null ? tm(o.since) : null, until = o.until != null ? tm(o.until) : null;
    if ((o.since != null && isNaN(since)) || (o.until != null && isNaN(until))) return { err: 'Failed to parse timestamp: ' + (isNaN(since) ? o.since : o.until), code: 1 };
    var units = o.units.map(function (u) { u = u.replace(/\.service$/, ''); if (u === 'sshd') u = 'ssh'; return u + '.service'; });
    var res = entries.filter(function (e) {
      if (o.k) return e.comm === 'kernel';
      if (units.length && units.indexOf(e.unit) < 0) return false;
      if (since != null && e.ms < since) return false;
      if (until != null && e.ms > until + 999) return false;
      if (o.t && e.comm !== o.t) return false;
      if (o.p && /^(0|1|2|3|emerg|alert|crit|err)$/.test(o.p) && !/error|fail|fatal|crit/i.test(e.msg)) return false;
      if (o.g && !new RegExp(o.g, 'i').test(e.msg)) return false;
      if (o.match && !o.match.every(function (mm) { return mm[0] === '_COMM' || mm[0] === 'SYSLOG_IDENTIFIER' ? e.comm === mm[1] : mm[0] === '_PID' ? e.pid === mm[1] : e.unit === mm[1] || e.unit === mm[1] + '.service'; })) return false;
      return true;
    });
    if (o.n != null) res = res.slice(-o.n);
    if (o.r) res = res.slice().reverse();
    if (!res.length) return { out: '-- No entries --' };
    var host = sh.sc.hostname || 'localhost';
    var out = res.map(function (e) {
      var ts = o.out === 'short-iso' ? strftime('%Y-%m-%dT%H:%M:%S', e.ms, o.utc ? 0 : sh.off) + offStr(o.utc ? 0 : sh.off) : strftime('%b %d %H:%M:%S', e.ms, o.utc ? 0 : sh.off);
      if (o.out === 'cat') return e.msg;
      if (o.out === 'json') return JSON.stringify({ __REALTIME_TIMESTAMP: String(Math.floor(e.ms) * 1000), _HOSTNAME: host, SYSLOG_IDENTIFIER: e.comm, _PID: e.pid, _SYSTEMD_UNIT: e.unit || undefined, MESSAGE: e.msg });
      return ts + ' ' + (o.nohost ? '' : host + ' ') + e.comm + (e.pid ? '[' + e.pid + ']' : '') + ': ' + e.msg;
    });
    return { out: joinLines(out) };
  };

  Session.prototype.help = function () {
    var self = this, groups = [];
    var progs = Object.keys(this.programs).filter(function (k) { return !self.programs[k].hide; }).sort().map(function (k) { var p = self.programs[k]; return { name: p.displayName || k, usage: p.usage || k, desc: p.summary || '' }; });
    if (progs.length) groups.push({ title: 'Lab programs', items: progs });
    if (this.ps) {
      var pc = ['Files and folders', 'Reading files', 'Filtering and sorting', 'Hashing', 'Output and session'];
      pc.forEach(function (t, i) {
        var items = Object.keys(PSC).map(function (k) { return PSC[k]; }).filter(function (c) { return c.cat === i; }).map(function (c) {
          var al = Object.keys(PS_ALIAS).filter(function (a) { return PS_ALIAS[a] === c.name.toLowerCase(); });
          return { name: c.name, usage: c.usage, desc: c.desc + (al.length ? '' : '') , aliases: al };
        });
        if (items.length) groups.push({ title: t, items: items });
      });
    } else {
      CATS.forEach(function (t, i) {
        var items = Object.keys(BASH).map(function (k) { return BASH[k]; }).filter(function (b) { return b.cat === i && !b.hide; }).map(function (b) { return { name: b.name, usage: b.usage, desc: b.desc, flags: b.flags }; });
        if (items.length) groups.push({ title: t, items: items });
      });
    }
    return { flavor: this.flavor, groups: groups };
  };

  Session.prototype.commandNames = function () {
    var names = Object.keys(this.programs).map(function (k) { return k; });
    if (this.ps) names = names.concat(Object.keys(PSC).map(function (k) { return PSC[k].name; }), Object.keys(PS_ALIAS));
    else names = names.concat(Object.keys(BASH), ['sudo']);
    var seen = {};
    return names.filter(function (n) { if (seen[n]) return false; seen[n] = 1; return true; }).sort();
  };
  Session.prototype.complete = function (line) {
    var self = this, ps = this.ps;
    var m = /(^|[|;&]\s*|\s)([^\s|;&]*)$/.exec(line);
    var word = m ? m[2] : '', before = line.slice(0, line.length - word.length);
    var q = '';
    if (/^['"]/.test(word)) { q = word[0]; word = word.slice(1); }
    var isCmd = /(^|[|;&]\s*|(?:^|\s)sudo\s+)\s*$/.test(before) && !/\S\s+\S*$/.test(before.replace(/(^|[|;&])\s*(sudo\s+)?$/, '')) ;
    isCmd = /(^|[|;]|&&|\|\||(^|\s)sudo)\s*$/.test(before);
    var cands = [];
    if (isCmd && word.indexOf('/') < 0 && word.indexOf('\\') < 0 && !/^\./.test(word)) {
      var lw = word.toLowerCase();
      cands = this.commandNames().filter(function (n) { return ps ? n.toLowerCase().indexOf(lw) === 0 : n.indexOf(word) === 0; }).map(function (n) { return { v: n, add: ' ' }; });
    } else if (ps && word[0] === '-') {
      var cm = /([A-Za-z][\w-]*)[^|;]*$/.exec(before.replace(/^.*[|;]\s*/, ''));
      var cn = cm ? cm[1].toLowerCase() : '', c = PSC[PS_ALIAS[cn] || cn];
      if (c) cands = Object.keys(c.params).filter(function (p) { return p.toLowerCase().indexOf(word.slice(1).toLowerCase()) === 0; }).map(function (p) { return { v: '-' + p, add: ' ' }; });
    } else {
      var sepRe = ps ? /[\\\/]/ : /\//;
      var idx = Math.max(word.lastIndexOf('/'), ps ? word.lastIndexOf('\\') : -1);
      var dirPart = idx >= 0 ? word.slice(0, idx + 1) : '', base = idx >= 0 ? word.slice(idx + 1) : word;
      var dirPath = dirPart || '.';
      if (!ps && dirPath[0] === '~') dirPath = this.home + dirPath.slice(1);
      var r = this.lookup(dirPath.replace(/(.)[\\\/]$/, '$1'));
      if (!r.err && r.node.type === 'd' && this.fs.can(r.node, this.user, 4)) {
        var lb = base.toLowerCase();
        cands = this.fs.list(r.node).filter(function (c2) {
          if (!ps && c2.name[0] === '.' && base[0] !== '.') return false;
          if (ps && c2.hidden) return false;
          return ps ? c2.name.toLowerCase().indexOf(lb) === 0 : c2.name.indexOf(base) === 0;
        }).map(function (c2) {
          var isDir = c2.type === 'd' || (c2.type === 'l' && !self.fs.walk(r.segs.concat(c2.name), true).err && self.fs.walk(r.segs.concat(c2.name), true).node.type === 'd');
          return { v: dirPart + c2.name, add: isDir ? (ps ? '\\' : '/') : ' ', dir: isDir, name: c2.name + (isDir ? (ps ? '\\' : '/') : '') };
        });
      }
    }
    if (!cands.length) return { line: line, options: [] };
    function quote(v) {
      if (!/\s/.test(v)) return (q || '') + v;
      if (ps) return "'" + v.replace(/^'/, '');
      return v.replace(/ /g, '\\ ');
    }
    if (cands.length === 1) {
      var c1 = cands[0], v1 = quote(c1.v);
      var closing = (q || (ps && /\s/.test(c1.v))) && !c1.dir ? (q || "'") : '';
      return { line: before + v1 + (c1.dir ? c1.add : closing + c1.add), options: [] };
    }
    var common = cands[0].v;
    cands.forEach(function (c3) { var k = 0; while (k < common.length && k < c3.v.length && (ps ? common[k].toLowerCase() === c3.v[k].toLowerCase() : common[k] === c3.v[k])) k++; common = common.slice(0, k); });
    return { line: before + quote(common.length >= word.length ? common : word), options: cands.map(function (c4) { return c4.name || c4.v; }) };
  };

  Session.prototype.execBashR = function (line) {
    var r = this.execBash(line, true), out = '', err = '';
    (r.chunks || []).forEach(function (c) { if (c.err) err += c.s; else out += c.s; });
    return { out: out, err: err, code: this.lastCode };
  };

  function blobIds(sc) {
    var ids = [];
    Object.keys(sc.fs || {}).forEach(function (k) { var s = sc.fs[k]; if (s && typeof s === 'object' && s.blob && ids.indexOf(s.blob) < 0) ids.push(s.blob); });
    return ids;
  }

  var KT = {
    Session: Session, VFS: VFS, create: function (sc, opt) { return new Session(sc, opt); }, blobIds: blobIds,
    awkParse: awkParse, AwkRun: AwkRun, lexBash: lexBash, parseBash: parseBash, lexPs: lexPs, psRender: psRender,
    sha256: sha256, sha1: sha1, md5: md5, sha512: sha512, b64enc: b64enc, b64dec: b64dec, bre2js: bre2js, ere2js: ere2js, sprintf: sprintf,
    stripAnsi: stripAnsi, ENGINES: ENGINES, GENERATORS: GENERATORS, BASH: BASH, PSC: PSC, parseTime: parseTime, strftime: strftime
  };
  root.KestrelTerminal = KT;
  if (typeof module !== 'undefined' && module.exports) module.exports = KT;

  if (!root.SOC_TOOLS || !root.document) return;
  var TK = root.SOC_TOOLS, esc = TK.esc, TOOL = 'terminal';

  function ansiHtml(s) {
    s = String(s).replace(/\x00/g, '').replace(/[\x01-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]/g, '�');
    var out = '', open = false, re = /\x1b\[([0-9;]*)m/g, last = 0, m;
    while ((m = re.exec(s))) {
      out += esc(s.slice(last, m.index));
      last = re.lastIndex;
      if (open) { out += '</span>'; open = false; }
      var codes = m[1].split(';').filter(Boolean), cls = [];
      codes.forEach(function (c) {
        var n = +c;
        if (n === 1) cls.push('terminal-b');
        else if (n >= 30 && n <= 37) cls.push('terminal-f' + (n - 30));
        else if (n >= 40 && n <= 47) cls.push('terminal-k' + (n - 40));
      });
      if (cls.length) { out += '<span class="' + cls.join(' ') + '">'; open = true; }
    }
    out += esc(s.slice(last));
    if (open) out += '</span>';
    return out;
  }

  function copyText(text, done) {
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.left = '-9999px';
      document.body.appendChild(ta); ta.select();
      var ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta); done(ok);
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
      else fallback();
    } catch (e) { fallback(); }
  }

  function renderStart(host) {
    host.innerHTML = '<section class="page-head"><div class="eyebrow">Analyst tools</div><h1>Kestrel Terminal</h1><p class="muted">A simulated bash and PowerShell command line that runs in this page. Each practice scenario has its own host, files, logs and analyst programs. Nothing is installed and nothing leaves your browser.</p></section><div class="terminal-cat" id="terminal-cat"><p class="muted">Loading practice scenarios...</p></div>';
    TK.loadCatalog(TOOL).then(function (list) {
      var el = host.querySelector('#terminal-cat');
      if (!el) return;
      if (!list.length) { el.innerHTML = '<div class="notice">No practice scenarios are available yet.</div>'; return; }
      el.innerHTML = list.map(function (s) {
        return '<a class="card terminal-card" href="' + esc(TK.href(TOOL, { scenario: s.id })) + '"><div class="eyebrow">' + esc((s.week ? 'Week ' + s.week : 'Practice') + (s.shell ? ' · ' + s.shell : '')) + '</div><h3>' + esc(s.title) + '</h3><p class="muted">' + esc(s.summary || '') + '</p><span class="terminal-card-host">' + esc(s.prompt || '') + '</span></a>';
      }).join('');
    });
  }

  function render(host, params) {
    params = params || {};
    var sid = params.scenario;
    if (!sid) { renderStart(host); return; }
    host.innerHTML = '<div class="terminal-loading muted">Starting Kestrel Terminal...</div>';
    TK.loadData(TOOL, sid).then(function (sc) {
      var ids = blobIds(sc);
      return Promise.all(ids.map(function (id) { return TK.loadData(TOOL, id).then(function (d) { return [id, d]; }); })).then(function (pairs) {
        var blobs = {};
        pairs.forEach(function (p) { blobs[p[0]] = typeof p[1] === 'string' ? p[1] : p[1].text; });
        build(host, sc, sid, blobs, params);
      });
    }).catch(function (e) {
      host.innerHTML = '<div class="notice">Kestrel Terminal could not load the scenario "' + esc(sid) + '". ' + esc(e && e.message ? e.message : '') + ' <a href="' + esc(TK.href(TOOL)) + '">See practice scenarios</a></div>';
    });
  }

  function build(host, sc, sid, blobs, params) {
    var st = TK.state(TOOL, sid);
    var hist = Array.isArray(st.history) ? st.history.slice(-200) : [];
    var t0 = Date.now();
    var sh, running = null, hIdx = null, draft = '';
    var ps = /^(ps|powershell|pwsh)$/i.test(sc.flavor || '');
    function newSession() {
      sh = new Session(sc, { blobs: blobs, history: hist, clock: function () { return Date.now() - t0; }, cols: 120 });
    }
    newSession();
    var title = sc.title || sid;
    var pwsh7 = ps && /PowerShell 7/.test([].concat(sc.motd || []).join('\n'));
    var profName = ps ? (pwsh7 ? 'PowerShell' : 'Windows PowerShell') : 'Ubuntu', otherName = ps ? 'Ubuntu' : 'PowerShell';
    var ico = function (p) { return '<span class="terminal-ico terminal-ico-' + (p ? 'ps' : 'sh') + '" aria-hidden="true">' + (p ? '&gt;_' : '$_') + '</span>'; };
    host.innerHTML =
      '<div class="terminal' + (ps ? ' terminal-ps' + (pwsh7 ? ' terminal-pwsh7' : '') : ' terminal-bash') + '">' +
        '<div class="terminal-lab"><span class="terminal-lab-name">Kestrel Terminal</span><span class="terminal-lab-sub">' + esc(title) + '</span></div>' +
        (sc.brief ? '<details class="terminal-brief" open><summary>Briefing</summary><div class="terminal-brief-body">' + sc.brief + '</div></details>' : '') +
        '<div class="terminal-win">' +
          '<div class="terminal-titlebar">' +
            '<div class="terminal-tabs" role="tablist">' +
              '<div class="terminal-tab" role="tab" aria-selected="true">' + ico(ps) + '<span class="terminal-tabtitle">' + esc(profName) + '</span><button type="button" class="terminal-tabx" data-act="na" data-na="Close tab" aria-label="Close tab">&#x2715;</button></div>' +
              '<button type="button" class="terminal-tbtn terminal-newtab" data-act="na" data-na="New tab" aria-label="New tab">+</button>' +
              '<button type="button" class="terminal-tbtn terminal-drop" data-act="menu" aria-haspopup="menu" aria-expanded="false" aria-label="Open the menu"><svg viewBox="0 0 12 12" width="12" height="12" aria-hidden="true"><path d="M2.5 4.5 6 8l3.5-3.5" fill="none" stroke="currentColor" stroke-width="1.3"/></svg></button>' +
            '</div>' +
            '<button type="button" class="terminal-snip" data-act="help" aria-expanded="false" title="Commands in this lab (snippets pane)">Commands</button>' +
            '<div class="terminal-winctl" aria-hidden="true"><button type="button" tabindex="-1" data-act="na" data-na="Minimize">&#x2014;</button><button type="button" tabindex="-1" data-act="na" data-na="Maximize">&#x25A1;</button><button type="button" tabindex="-1" class="terminal-winx" data-act="na" data-na="Close window">&#x2715;</button></div>' +
          '</div>' +
          '<div class="terminal-menu" role="menu" hidden>' +
            '<button type="button" role="menuitem" class="terminal-mi terminal-mi-on" data-act="menu-close">' + ico(ps) + '<span>' + esc(profName) + '</span><kbd>Ctrl+Shift+1</kbd></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="na" data-na="' + esc(otherName) + ' profile">' + ico(!ps) + '<span>' + esc(otherName) + '</span><kbd>Ctrl+Shift+2</kbd></button>' +
            '<hr>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="help"><span class="terminal-mi-g" aria-hidden="true">&#x2630;</span><span>Commands in this lab</span></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="copy"><span class="terminal-mi-g" aria-hidden="true">&#x29C9;</span><span>Copy output</span></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="clear"><span class="terminal-mi-g" aria-hidden="true">&#x232B;</span><span>Clear buffer</span><kbd>Ctrl+L</kbd></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="reset" title="Start a fresh shell (files you created are discarded)"><span class="terminal-mi-g" aria-hidden="true">&#x21BB;</span><span>Restart session</span></button>' +
            '<hr>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="na" data-na="Settings"><span class="terminal-mi-g" aria-hidden="true">&#x2699;</span><span>Settings</span><kbd>Ctrl+,</kbd></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="na" data-na="Command palette"><span class="terminal-mi-g" aria-hidden="true">&#x276F;</span><span>Command palette</span><kbd>Ctrl+Shift+P</kbd></button>' +
            '<button type="button" role="menuitem" class="terminal-mi" data-act="na" data-na="About"><span class="terminal-mi-g" aria-hidden="true">?</span><span>About</span></button>' +
          '</div>' +
          '<div class="terminal-body">' +
            '<div class="terminal-screen" role="log" aria-label="Terminal output">' +
              '<div class="terminal-out"></div>' +
              '<div class="terminal-line"><span class="terminal-prompt"></span><input class="terminal-input" type="text" aria-label="Command" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"><span class="terminal-busy" hidden></span></div>' +
            '</div>' +
            '<aside class="terminal-help" hidden></aside>' +
          '</div>' +
        '</div>' +
        '<div class="terminal-toast" role="status" hidden></div>' +
      '</div>';
    var root2 = host.querySelector('.terminal'), screen = root2.querySelector('.terminal-screen'), outEl = root2.querySelector('.terminal-out');
    var input = root2.querySelector('.terminal-input'), promptEl = root2.querySelector('.terminal-prompt'), help = root2.querySelector('.terminal-help');
    var lineEl = root2.querySelector('.terminal-line'), busy = root2.querySelector('.terminal-busy');
    var menu = root2.querySelector('.terminal-menu'), tabTitle = root2.querySelector('.terminal-tabtitle'), toastEl = root2.querySelector('.terminal-toast'), toastTimer = null;
    function toast(msg) {
      toastEl.textContent = msg; toastEl.hidden = false;
      clearTimeout(toastTimer); toastTimer = setTimeout(function () { toastEl.hidden = true; }, 2600);
    }
    function showMenu(show) {
      menu.hidden = !show;
      var d = root2.querySelector('.terminal-drop'); if (d) d.setAttribute('aria-expanded', show ? 'true' : 'false');
    }
    document.addEventListener('mousedown', function onDoc(e) {
      if (!document.body.contains(root2)) { document.removeEventListener('mousedown', onDoc); return; }
      if (!menu.hidden && !menu.contains(e.target) && !(e.target.closest && e.target.closest('.terminal-drop'))) showMenu(false);
    });

    function measureCols() {
      var probe = document.createElement('span');
      probe.className = 'terminal-probe'; probe.textContent = 'MMMMMMMMMM';
      outEl.appendChild(probe);
      var w = probe.getBoundingClientRect().width / 10;
      outEl.removeChild(probe);
      var cols = w ? Math.floor((screen.clientWidth - 24) / w) : 120;
      sh.cols = Math.max(40, Math.min(220, cols));
    }
    function setPrompt() {
      var p = sh.prompt();
      if (ps) promptEl.innerHTML = esc(p);
      else {
        var m = /^([^@]+@[^:]+):(.*)([$#] )$/.exec(p);
        promptEl.innerHTML = m ? '<span class="terminal-pu">' + esc(m[1]) + '</span>:<span class="terminal-pp">' + esc(m[2]) + '</span>' + esc(m[3]) : esc(p);
        if (m) tabTitle.textContent = m[1] + ': ' + m[2];
      }
    }
    var totalLen = 0;
    function trim() {
      while (outEl.childNodes.length > 1500 || (totalLen > 6e6 && outEl.childNodes.length > 1)) {
        var f = outEl.firstChild; totalLen -= (f.textContent || '').length; outEl.removeChild(f);
      }
    }
    function addBlock(html, cls, len) {
      var d = document.createElement('div');
      d.className = 'terminal-block' + (cls ? ' ' + cls : '');
      d.innerHTML = html;
      outEl.appendChild(d);
      totalLen += len || 0;
      trim();
      return d;
    }
    function print(text, cls) {
      if (!text) return;
      var t = String(text).replace(/\n$/, '');
      addBlock(ansiHtml(t), cls, t.length);
    }
    function echoCmd(line, suffix) {
      addBlock('<span class="terminal-prompt">' + promptEl.innerHTML + '</span>' + esc(line) + (suffix ? '<span class="terminal-ctl">' + esc(suffix) + '</span>' : ''), 'terminal-echo', line.length);
    }
    function scrollEnd() { screen.scrollTop = screen.scrollHeight; }
    function clearScreen() { outEl.innerHTML = ''; totalLen = 0; }
    function banner() {
      var motd = sc.motd == null ? '' : Array.isArray(sc.motd) ? sc.motd.join('\n') : String(sc.motd);
      if (motd) print(motd, 'terminal-motd');
      print(ps ? 'Kestrel Terminal (PowerShell). Get-Command lists what this lab supports; Get-Help <command> shows syntax.' : 'Kestrel Terminal (bash). Type help for the commands this lab supports, or COMMAND --help.', 'terminal-note');
    }
    function persist(line) {
      if (!line.trim()) return;
      hist.push(line);
      if (hist.length > 200) hist.splice(0, hist.length - 200);
      st.history = hist.slice(-100);
      st.lastRun = new Date().toISOString();
      TK.saveState();
      TK.log(TOOL, 'command', '[' + sid + '] ' + line);
    }
    function finish(res) {
      if (res.clear) clearScreen();
      (res.chunks || []).forEach(function (c) { print(c.s, c.err ? 'terminal-err' : ''); });
      if (res.exit) { newSession(); print('Session restarted. Files you created were discarded.', 'terminal-note'); }
      setPrompt();
      scrollEnd();
    }
    function run(line) {
      hIdx = null; draft = '';
      echoCmd(line);
      persist(line);
      var res;
      try { res = sh.run(line); } catch (e) { res = { chunks: [{ s: 'Kestrel Terminal error: ' + (e && e.message ? e.message : e) + '\n', err: true }] }; }
      if (res.delay > 0) {
        lineEl.classList.add('terminal-running');
        busy.hidden = false;
        var token = {};
        running = token;
        token.timer = setTimeout(function () {
          if (running !== token) return;
          running = null; lineEl.classList.remove('terminal-running'); busy.hidden = true;
          finish(res);
        }, Math.min(res.delay, 6000));
        scrollEnd();
        return;
      }
      finish(res);
    }
    function interrupt() {
      if (running) {
        clearTimeout(running.timer); running = null;
        lineEl.classList.remove('terminal-running'); busy.hidden = true;
        print('^C', 'terminal-ctl');
        setPrompt(); scrollEnd();
        return;
      }
      echoCmd(input.value, '^C');
      input.value = ''; hIdx = null;
      scrollEnd();
    }
    function showOptions(opts) {
      var w = Math.max.apply(null, opts.map(function (o) { return o.length; })) + 2, per = Math.max(1, Math.floor(sh.cols / w));
      var rows = [];
      for (var i = 0; i < opts.length; i += per) rows.push(opts.slice(i, i + per).map(function (o, k) { return k === per - 1 ? o : (o + new Array(w - o.length + 1).join(' ')); }).join('').replace(/\s+$/, ''));
      echoCmd(input.value);
      print(rows.slice(0, 40).join('\n') + (rows.length > 40 ? '\n(' + opts.length + ' possibilities)' : ''));
      scrollEnd();
    }
    var lastTab = 0;
    input.addEventListener('keydown', function (e) {
      var k = e.key;
      if ((e.ctrlKey || e.metaKey) && (k === 'c' || k === 'C')) {
        var sel = window.getSelection ? String(window.getSelection()) : '';
        if (sel || (input.selectionStart !== input.selectionEnd)) return;
        e.preventDefault(); interrupt(); return;
      }
      if (e.ctrlKey && (k === 'l' || k === 'L')) { e.preventDefault(); clearScreen(); return; }
      if (running) { if (k !== 'Shift' && !e.ctrlKey) e.preventDefault(); return; }
      if (e.ctrlKey && (k === 'u' || k === 'U')) { e.preventDefault(); input.value = input.value.slice(input.selectionStart); input.setSelectionRange(0, 0); return; }
      if (e.ctrlKey && (k === 'a' || k === 'A') && !e.shiftKey) { e.preventDefault(); input.setSelectionRange(0, 0); return; }
      if (e.ctrlKey && (k === 'e' || k === 'E')) { e.preventDefault(); input.setSelectionRange(input.value.length, input.value.length); return; }
      if (k === 'Enter') { e.preventDefault(); var v = input.value; input.value = ''; run(v); return; }
      if (k === 'ArrowUp' || k === 'ArrowDown') {
        e.preventDefault();
        var h = sh.hist;
        if (!h.length) return;
        if (hIdx == null) { if (k === 'ArrowDown') return; draft = input.value; hIdx = h.length; }
        hIdx += k === 'ArrowUp' ? -1 : 1;
        if (hIdx < 0) hIdx = 0;
        if (hIdx >= h.length) { hIdx = null; input.value = draft; }
        else input.value = h[hIdx];
        var L = input.value.length; setTimeout(function () { input.setSelectionRange(L, L); }, 0);
        return;
      }
      if (k === 'Tab') {
        e.preventDefault();
        var pos = input.selectionStart, head = input.value.slice(0, pos), tail = input.value.slice(pos);
        var r = sh.complete(head);
        if (r.line !== head) { input.value = r.line + tail; input.setSelectionRange(r.line.length, r.line.length); lastTab = 0; return; }
        if (r.options.length) { var now = Date.now(); if (now - lastTab < 900 || r.options.length <= 60) showOptions(r.options); lastTab = now; }
        return;
      }
    });
    screen.addEventListener('mouseup', function () {
      var sel = window.getSelection ? String(window.getSelection()) : '';
      if (!sel) input.focus({ preventScroll: true });
    });
    function renderHelp() {
      var h = sh.help(), html = '<div class="terminal-help-head"><strong>Commands in this lab</strong><button type="button" class="terminal-panex" data-act="help-close" aria-label="Close commands">&#x2715;</button></div><p class="terminal-help-tip">Click a command to put it on the prompt, then edit it and press Enter.</p>';
      if (sc.hints && sc.hints.length) {
        html += '<div class="terminal-help-group"><h4>Good places to start</h4><ul class="terminal-help-list">' + sc.hints.map(function (x) {
          var cmd = typeof x === 'string' ? x : x.cmd, note = typeof x === 'string' ? '' : x.note;
          return '<li><button type="button" class="terminal-help-cmd" data-cmd="' + esc(cmd) + '"><code>' + esc(cmd) + '</code></button>' + (note ? '<span class="terminal-help-desc">' + esc(note) + '</span>' : '') + '</li>';
        }).join('') + '</ul></div>';
      }
      h.groups.forEach(function (g) {
        html += '<div class="terminal-help-group"><h4>' + esc(g.title) + '</h4><ul class="terminal-help-list">' + g.items.map(function (it) {
          return '<li><button type="button" class="terminal-help-cmd" data-cmd="' + esc(it.name) + ' "><code>' + esc(it.name) + '</code></button>' + (it.aliases && it.aliases.length ? '<span class="terminal-help-alias">' + esc(it.aliases.join(', ')) + '</span>' : '') + '<span class="terminal-help-usage">' + esc(it.usage) + '</span>' + (it.desc ? '<span class="terminal-help-desc">' + esc(it.desc) + '</span>' : '') + (it.flags ? '<span class="terminal-help-flags">' + esc(it.flags) + '</span>' : '') + '</li>';
        }).join('') + '</ul></div>';
      });
      html += '<div class="terminal-help-group"><h4>Keys</h4><ul class="terminal-help-keys"><li><kbd>Tab</kbd> complete a command or path</li><li><kbd>Up</kbd> <kbd>Down</kbd> command history</li><li><kbd>Ctrl</kbd>+<kbd>C</kbd> cancel (copies if text is selected)</li><li><kbd>Ctrl</kbd>+<kbd>L</kbd> clear the screen</li><li><kbd>Ctrl</kbd>+<kbd>U</kbd> clear the line</li></ul></div>';
      help.innerHTML = html;
    }
    function toggleHelp(force) {
      var show = force != null ? force : help.hidden;
      if (show) renderHelp();
      help.hidden = !show;
      root2.classList.toggle('terminal-with-help', show);
      var b = root2.querySelector('[data-act="help"]'); if (b) b.setAttribute('aria-expanded', show ? 'true' : 'false');
      setTimeout(measureCols, 0);
    }
    root2.addEventListener('click', function (e) {
      var b = e.target.closest ? e.target.closest('[data-act],[data-cmd]') : null;
      if (!b) return;
      var act = b.getAttribute('data-act');
      if (act === 'menu') { showMenu(menu.hidden); return; }
      if (menu.contains(b)) showMenu(false);
      if (act === 'na') { toast((b.getAttribute('data-na') || 'This') + ': not used in this course.'); return; }
      if (act === 'menu-close') return;
      if (b.hasAttribute('data-cmd')) { input.value = b.getAttribute('data-cmd'); input.focus(); var L = input.value.length; input.setSelectionRange(L, L); if (window.innerWidth < 860) toggleHelp(false); return; }
      if (act === 'help') toggleHelp();
      else if (act === 'help-close') toggleHelp(false);
      else if (act === 'clear') { clearScreen(); input.focus(); }
      else if (act === 'reset') { if (running) { clearTimeout(running.timer); running = null; lineEl.classList.remove('terminal-running'); busy.hidden = true; } newSession(); clearScreen(); banner(); setPrompt(); input.focus(); TK.log(TOOL, 'restart', sid); }
      else if (act === 'copy') {
        var text = outEl.innerText.replace(/ /g, ' ');
        copyText(text, function (ok) { toast(ok ? 'Output copied to the clipboard.' : 'Select the text and press Ctrl+C to copy.'); });
      }
    });
    var onResize = function () { if (!document.body.contains(root2)) { window.removeEventListener('resize', onResize); return; } measureCols(); };
    window.addEventListener('resize', onResize);
    banner();
    setPrompt();
    measureCols();
    TK.log(TOOL, 'open', sid);
    setTimeout(function () { try { input.focus({ preventScroll: true }); } catch (e) { input.focus(); } }, 30);
  }

  TK.register({
    id: TOOL,
    name: 'Kestrel Terminal',
    category: 'Command line',
    description: 'A simulated bash and PowerShell command line with a lab filesystem, real text tools (grep, awk, sort, Select-String, Get-FileHash) and analyst programs such as ausearch, journalctl and Volatility 3.',
    render: render
  });
})(typeof window !== 'undefined' ? window : globalThis);
