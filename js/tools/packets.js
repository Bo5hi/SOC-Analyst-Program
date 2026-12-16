(function () {
  'use strict';
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};
  var TOOL = 'packets';

  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  var DAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  var ARW = ' → ';

  function pad(n, w) { n = String(n); while (n.length < w) n = '0' + n; return n; }
  function hex(n, w) { var s = (n >>> 0).toString(16); while (s.length < (w || 2)) s = '0' + s; return s; }
  function hexStr(a, max) { var n = Math.min(a.length, max || a.length), s = ''; for (var i = 0; i < n; i++) s += hex(a[i]); return n < a.length ? s + '…' : s; }
  function hexColon(a) { var s = []; for (var i = 0; i < a.length; i++) s.push(hex(a[i])); return s.join(':'); }
  function commas(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function ipNum(s) {
    var p = String(s).split('.'); if (p.length !== 4) return NaN;
    var n = 0; for (var i = 0; i < 4; i++) { if (!/^\d{1,3}$/.test(p[i]) || +p[i] > 255) return NaN; n = n * 256 + (+p[i]); }
    return n;
  }
  function ipStr(n) { return ((n >>> 24) & 255) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 8) & 255) + '.' + (n & 255); }
  function ipArr(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]; }
  function isPriv(n) { return (n >>> 24) === 10 || (n >>> 20) === 0xac1 || (n >>> 16) === 0xc0a8; }
  function fnv(s) { var h = 2166136261; s = String(s); for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
  function mix(a, b) { var h = Math.imul(((a ^ 0x5bd1e995) + Math.imul(b + 1, 0x9e3779b1)) | 0, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); return (h ^ (h >>> 16)) >>> 0; }
  function prng(seed) { var a = seed | 0; return function () { a = (a + 0x6d2b79f5) | 0; var t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  function rbytes(r, n) { var a = []; for (var i = 0; i < n; i++) a.push((r() * 256) | 0); return a; }
  var CHUNK = 1024;
  function randRange(seed, off, n) {
    var out = new Uint8Array(Math.max(0, n)); if (n <= 0) return out;
    var c0 = Math.floor(off / CHUNK), c1 = Math.floor((off + n - 1) / CHUNK);
    for (var c = c0; c <= c1; c++) {
      var r = prng(mix(seed, c)), s = c * CHUNK, a = Math.max(off, s), b = Math.min(off + n, s + CHUNK);
      for (var i = s; i < b; i += 4) {
        var v = (r() * 4294967296) >>> 0;
        for (var k = 0; k < 4; k++) { var j = i + k; if (j >= a && j < b) out[j - off] = (v >>> (k * 8)) & 255; }
      }
    }
    return out;
  }
  function strBytes(s) { s = String(s); var a = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); a[i] = c < 256 ? c : 63; } return a; }
  function bytesStr(a, o, n) { o = o || 0; n = n == null ? a.length - o : n; var s = '', e = o + n; for (var i = o; i < e; i += 8192) s += String.fromCharCode.apply(null, Array.prototype.slice.call(a.subarray ? a.subarray(i, Math.min(e, i + 8192)) : a.slice(i, Math.min(e, i + 8192)))); return s; }
  function u16arr(s) { var a = []; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); a.push(c & 255, (c >>> 8) & 255); } return a; }
  function findSeq(a, q, from) { outer: for (var i = from || 0; i <= a.length - q.length; i++) { for (var k = 0; k < q.length; k++) if (a[i + k] !== q[k]) continue outer; return i; } return -1; }
  function clone(o) { var c = {}; for (var k in o) c[k] = o[k]; return c; }

  function tparts(t) { var us = Math.round(t * 1e6), s = Math.floor(us / 1e6); return { d: new Date(s * 1000), us: us - s * 1e6 }; }
  function fmtUTC(t, date) {
    var x = tparts(t), d = x.d, s = pad(d.getUTCHours(), 2) + ':' + pad(d.getUTCMinutes(), 2) + ':' + pad(d.getUTCSeconds(), 2) + '.' + pad(x.us, 6);
    return date ? d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1, 2) + '-' + pad(d.getUTCDate(), 2) + ' ' + s : s;
  }
  function fmtLong(t) { var x = tparts(t), d = x.d; return MON[d.getUTCMonth()] + ' ' + pad(d.getUTCDate(), 2) + ', ' + d.getUTCFullYear() + ' ' + pad(d.getUTCHours(), 2) + ':' + pad(d.getUTCMinutes(), 2) + ':' + pad(d.getUTCSeconds(), 2) + '.' + pad(x.us, 6) + '000 UTC'; }
  function fmtHttpDate(t) { var d = new Date(Math.floor(t) * 1000); return DAY[d.getUTCDay()] + ', ' + pad(d.getUTCDate(), 2) + ' ' + MON[d.getUTCMonth()] + ' ' + d.getUTCFullYear() + ' ' + pad(d.getUTCHours(), 2) + ':' + pad(d.getUTCMinutes(), 2) + ':' + pad(d.getUTCSeconds(), 2) + ' GMT'; }
  function fmtEpoch(t) { var us = Math.round(t * 1e6); return Math.floor(us / 1e6) + '.' + pad(us % 1e6, 6); }
  function fmtSec(x) { return (Math.round(x * 1e6) / 1e6).toFixed(6); }
  function parseTime(s) {
    s = String(s).trim().replace(/\s+UTC$/i, '').replace(/Z$/i, '');
    var m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?$/.exec(s), y, mo, d, h, mi, se, fr;
    if (m) { y = +m[1]; mo = +m[2] - 1; d = +m[3]; h = +(m[4] || 0); mi = +(m[5] || 0); se = +(m[6] || 0); fr = m[7] || ''; }
    else {
      m = /^([A-Za-z]{3})\s+(\d{1,2}),\s*(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?$/.exec(s);
      if (!m) return NaN;
      mo = MON.indexOf(m[1].charAt(0).toUpperCase() + m[1].slice(1).toLowerCase()); if (mo < 0) return NaN;
      d = +m[2]; y = +m[3]; h = +(m[4] || 0); mi = +(m[5] || 0); se = +(m[6] || 0); fr = m[7] || '';
    }
    if (mo > 11 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60) return NaN;
    return Date.UTC(y, mo, d, h, mi, se) / 1000 + (fr ? +('0.' + fr) : 0);
  }
  function durTxt(s) {
    var o = [], h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    if (h) o.push(h + ' hour' + (h > 1 ? 's' : '')); if (m) o.push(m + ' minute' + (m > 1 ? 's' : '')); if (x || !o.length) o.push(x + ' second' + (x !== 1 ? 's' : ''));
    return o.join(', ');
  }
  function bitStr(v, w, mask) { var s = ''; for (var i = w - 1; i >= 0; i--) { s += (mask >>> i) & 1 ? ((v >>> i) & 1 ? '1' : '0') : '.'; if (i && i % 4 === 0) s += ' '; } return s; }

  var K256 = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256(m) {
    var l = m.length, nb = ((l + 9 + 63) >> 6) << 6, b = new Uint8Array(nb), i;
    b.set(m); b[l] = 0x80;
    var hi = Math.floor(l / 536870912), lo = (l * 8) >>> 0;
    b[nb - 8] = (hi >>> 24) & 255; b[nb - 7] = (hi >>> 16) & 255; b[nb - 6] = (hi >>> 8) & 255; b[nb - 5] = hi & 255;
    b[nb - 4] = (lo >>> 24) & 255; b[nb - 3] = (lo >>> 16) & 255; b[nb - 2] = (lo >>> 8) & 255; b[nb - 1] = lo & 255;
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], W = new Int32Array(64);
    for (var o = 0; o < nb; o += 64) {
      for (i = 0; i < 16; i++) W[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
      for (i = 16; i < 64; i++) {
        var x = W[i - 15], y = W[i - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3), s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      var a = H[0], bb = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)), ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K256[i] + W[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)), mj = (a & bb) ^ (a & c) ^ (bb & c);
        var t2 = (S0 + mj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H.map(function (v) { return hex(v, 8); }).join('');
  }
  function csum(b, o, n, init) {
    var s = init || 0;
    for (var i = 0; i + 1 < n; i += 2) s += (b[o + i] << 8) | b[o + i + 1];
    if (n & 1) s += b[o + n - 1] << 8;
    while (s >>> 16) s = (s & 0xffff) + (s >>> 16);
    return s;
  }

  function Enc() { this.a = []; this.root = { c: [] }; this.cur = this.root; this.stk = []; }
  Enc.prototype = {
    pos: function () { return this.a.length; },
    u8: function (v) { var o = this.a.length; this.a.push(v & 255); return o; },
    u16: function (v) { var o = this.a.length; this.a.push((v >>> 8) & 255, v & 255); return o; },
    u24: function (v) { var o = this.a.length; this.a.push((v >>> 16) & 255, (v >>> 8) & 255, v & 255); return o; },
    u32: function (v) { var o = this.a.length; this.a.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255); return o; },
    u16le: function (v) { var o = this.a.length; this.a.push(v & 255, (v >>> 8) & 255); return o; },
    u32le: function (v) { var o = this.a.length; this.a.push(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255); return o; },
    u64le: function (v) { var o = this.a.length; this.u32le((v % 4294967296) >>> 0); this.u32le(Math.floor(v / 4294967296) >>> 0); return o; },
    raw: function (b) { var o = this.a.length; for (var i = 0; i < b.length; i++) this.a.push(b[i] & 255); return o; },
    str: function (s) { var o = this.a.length; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); this.a.push(c < 256 ? c : 63); } return o; },
    u16s: function (s) { return this.raw(u16arr(s)); },
    zero: function (n) { var o = this.a.length; for (var i = 0; i < n; i++) this.a.push(0); return o; },
    set16: function (o, v) { this.a[o] = (v >>> 8) & 255; this.a[o + 1] = v & 255; },
    set24: function (o, v) { this.a[o] = (v >>> 16) & 255; this.a[o + 1] = (v >>> 8) & 255; this.a[o + 2] = v & 255; },
    set16le: function (o, v) { this.a[o] = v & 255; this.a[o + 1] = (v >>> 8) & 255; },
    set32le: function (o, v) { this.a[o] = v & 255; this.a[o + 1] = (v >>> 8) & 255; this.a[o + 2] = (v >>> 16) & 255; this.a[o + 3] = (v >>> 24) & 255; },
    add: function (l, ab, o, n, v, fl) {
      var x = { l: l, a: ab || null, o: o, n: n, v: v };
      if (fl) { if (fl.indexOf('h') >= 0) x.h = 1; if (fl.indexOf('g') >= 0) x.g = 1; }
      (this.cur.c || (this.cur.c = [])).push(x);
      return x;
    },
    open: function (l, ab, o, v) { var x = this.add(l, ab, o, 0, v === undefined && ab ? true : v); x.c = []; this.stk.push(this.cur); this.cur = x; return x; },
    close: function (x, end) { x.n = (end == null ? this.a.length : end) - x.o; this.cur = this.stk.pop(); },
    bytes: function () { return new Uint8Array(this.a); }
  };
  function rangeThunk(pdu, o, n) { return function () { return pduBytes(pdu, o, n); }; }
  function fvOf(nodes, pdu, out) {
    out = out || {};
    for (var i = 0; i < nodes.length; i++) {
      var x = nodes[i];
      if (x.a && x.v !== undefined) { var v = x.v; if (v && v.R) v = rangeThunk(pdu, v.R[0], v.R[1]); (out[x.a] || (out[x.a] = [])).push(v); }
      if (x.c) fvOf(x.c, pdu, out);
    }
    return out;
  }
  function shiftTree(nodes, d) { nodes.forEach(function (x) { x.o += d; if (x.c) shiftTree(x.c, d); }); return nodes; }

  function bodyLen(b) { if (b == null) return 0; if (typeof b === 'string') return b.length; if (b.gen === 'text') return (b.text || '').length; return b.size || 0; }
  function peHead(b) {
    var a = new Uint8Array(1024);
    a.set([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, 0, 0, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0x40], 0);
    a[0x3c] = 0x80;
    a.set([0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21], 0x40);
    a.set(strBytes('This program cannot be run in DOS mode.\r\r\n$'), 0x4e);
    var ts = (b.ts || 0x67a1c2d3) >>> 0;
    a.set([0x50, 0x45, 0, 0, 0x64, 0x86, 5, 0, ts & 255, (ts >>> 8) & 255, (ts >>> 16) & 255, (ts >>> 24) & 255], 0x80);
    a.set([0xf0, 0x00, 0x22, 0x00, 0x0b, 0x02], 0x94);
    ['.text', '.rdata', '.data', '.pdata', '.rsrc'].forEach(function (nm, i) { a.set(strBytes(nm), 0x188 + i * 40); });
    return a;
  }
  function bodyHead(b) {
    if (b._h) return b._h;
    var g = b.gen || 'random', h, r = prng((b.seed || 7) ^ 0x51ed);
    if (g === 'pe') h = peHead(b);
    else if (g === 'zip') { var nm = strBytes(b.inner || 'document.pdf'); h = new Uint8Array(30 + nm.length); h.set([0x50, 0x4b, 3, 4, 20, 0, 0, 0, 8, 0, 0x2a, 0x6b, 0x4a, 0x5a].concat(rbytes(r, 12), [nm.length, 0, 0, 0])); h.set(nm, 30); }
    else if (g === 'pdf') h = strBytes('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n4 0 obj\n<< /Length 4096 /Filter /FlateDecode >>\nstream\n');
    else if (g === 'png') h = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0x49, 0x48, 0x44, 0x52, 0, 0, 1, 0, 0, 0, 0, 0x80, 8, 6, 0, 0, 0].concat(rbytes(r, 4)));
    else if (g === 'text') h = strBytes(b.text || '');
    else h = new Uint8Array(0);
    if (b.strings && b.strings.length && g !== 'text') {
      var parts = [h]; b.strings.forEach(function (s) { parts.push(new Uint8Array(rbytes(r, 48)), new Uint8Array(1), strBytes(s), new Uint8Array(1)); });
      var len = 0; parts.forEach(function (x) { len += x.length; }); var c = new Uint8Array(len), o = 0; parts.forEach(function (x) { c.set(x, o); o += x.length; }); h = c;
    }
    try { Object.defineProperty(b, '_h', { value: h, enumerable: false, configurable: true }); } catch (e) { b._h = h; }
    return h;
  }
  function bodyRange(b, off, n) {
    if (typeof b === 'string') return strBytes(b.substr(off, n));
    var h = bodyHead(b), out = b.gen === 'text' ? new Uint8Array(n) : randRange((b.seed || 7) >>> 0, off, n);
    for (var i = off; i < off + n && i < h.length; i++) out[i - off] = h[i];
    return out;
  }
  function magicOf(a) {
    if (!a || !a.length) return 'empty';
    var s = bytesStr(a, 0, Math.min(16, a.length));
    if (s.slice(0, 2) === 'MZ') return 'MZ: Windows PE executable';
    if (s.slice(0, 4) === 'PK\x03\x04') return 'PK: ZIP archive (also DOCX, XLSX, JAR)';
    if (s.slice(0, 5) === '%PDF-') return '%PDF: PDF document';
    if (s.slice(0, 8) === '\x89PNG\r\n\x1a\n') return 'PNG image';
    if (s.slice(0, 4) === 'GIF8') return 'GIF image';
    if (s.slice(0, 4) === '\x7fELF') return 'ELF executable';
    var pr = 0, n = Math.min(a.length, 512); for (var i = 0; i < n; i++) { var c = a[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) pr++; }
    if (pr / n > 0.95) return /^\s*</.test(bytesStr(a, 0, n)) ? 'Text (HTML or XML markup)' : 'Text';
    return 'Binary data (no known magic number)';
  }

  var QT = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, ANY: 255 }, QTN = {};
  Object.keys(QT).forEach(function (k) { QTN[QT[k]] = k; });
  var QTD = { 1: 'Host Address', 2: 'authoritative Name Server', 5: 'Canonical NAME for an alias', 12: 'domain name PoinTeR', 15: 'Mail eXchange', 16: 'Text strings', 28: 'IP6 Address', 33: 'Server Selection' };
  var RCN = { 0: 'No error', 1: 'Format error', 2: 'Server failure', 3: 'No such name', 4: 'Not implemented', 5: 'Refused' };
  function qtNum(q) { return typeof q === 'number' ? q : (QT[String(q || 'A').toUpperCase()] || 1); }
  function qtLabel(t) { return (QTN[t] || 'Unknown') + ' (' + t + ')' + (QTD[t] ? ' (' + QTD[t] + ')' : ''); }
  function encName(w, name) { var o = w.pos(); String(name).split('.').forEach(function (l) { if (!l) return; w.u8(l.length); w.str(l); }); w.u8(0); return w.pos() - o; }

  function encDNS(d) {
    var w = new Enc(), resp = !!d.r, id = (d.id || 0) & 0xffff, rc = resp ? (d.rc || 0) : 0, qt = qtNum(d.qt), q = String(d.q || ''), ans = resp ? (d.an || []) : [];
    var P = w.open('Domain Name System (' + (resp ? 'response' : 'query') + ')', 'dns', 0);
    w.add('Transaction ID: 0x' + hex(id, 4), 'dns.id', w.u16(id), 2, id);
    var fl = resp ? (0x8180 | rc) : 0x0100, o = w.u16(fl);
    var F = w.open('Flags: 0x' + hex(fl, 4) + ' Standard query' + (resp ? ' response, ' + RCN[rc] : ''), 'dns.flags', o, fl);
    w.add(bitStr(fl, 16, 0x8000) + ' = Response: Message is a ' + (resp ? 'response' : 'query'), 'dns.flags.response', o, 2, resp ? 1 : 0);
    w.add(bitStr(fl, 16, 0x7800) + ' = Opcode: Standard query (0)', 'dns.flags.opcode', o, 2, 0);
    if (resp) w.add(bitStr(fl, 16, 0x0400) + ' = Authoritative: Server is not an authority for domain', 'dns.flags.authoritative', o, 2, 0);
    w.add(bitStr(fl, 16, 0x0200) + ' = Truncated: Message is not truncated', 'dns.flags.truncated', o, 2, 0);
    w.add(bitStr(fl, 16, 0x0100) + ' = Recursion desired: Do query recursively', 'dns.flags.recdesired', o, 2, 1);
    if (resp) w.add(bitStr(fl, 16, 0x0080) + ' = Recursion available: Server can do recursive queries', 'dns.flags.recavail', o, 2, 1);
    w.add(bitStr(fl, 16, 0x0040) + ' = Z: reserved (0)', 'dns.flags.z', o, 2, 0);
    if (resp) w.add(bitStr(fl, 16, 0x000f) + ' = Reply code: ' + RCN[rc] + ' (' + rc + ')', 'dns.flags.rcode', o, 2, rc);
    w.close(F, o + 2);
    w.add('Questions: 1', 'dns.count.queries', w.u16(1), 2, 1);
    w.add('Answer RRs: ' + ans.length, 'dns.count.answers', w.u16(ans.length), 2, ans.length);
    w.add('Authority RRs: 0', 'dns.count.auth_rr', w.u16(0), 2, 0);
    w.add('Additional RRs: 0', 'dns.count.add_rr', w.u16(0), 2, 0);
    var qo = w.pos(), nl = encName(w, q); w.u16(qt); w.u16(1);
    var Q = w.open('Queries', null, qo);
    var QN = w.open(q + ': type ' + (QTN[qt] || qt) + ', class IN', null, qo);
    w.add('Name: ' + q, 'dns.qry.name', qo, nl, q);
    w.add('[Name Length: ' + q.length + ']', 'dns.qry.name.len', qo, nl, q.length, 'g');
    w.add('[Label Count: ' + q.split('.').filter(Boolean).length + ']', 'dns.count.labels', qo, nl, q.split('.').filter(Boolean).length, 'g');
    w.add('Type: ' + qtLabel(qt), 'dns.qry.type', qo + nl, 2, qt);
    w.add('Class: IN (0x0001)', 'dns.qry.class', qo + nl + 2, 2, 1);
    w.close(QN, qo + nl + 4); w.close(Q, qo + nl + 4);
    var info = 'Standard query ' + (resp ? 'response ' : '') + '0x' + hex(id, 4) + ' ' + (rc ? RCN[rc] + ' ' : '') + (QTN[qt] || qt) + ' ' + q;
    if (ans.length) {
      var A = w.open('Answers', null, w.pos()), owner = q, ttl = d.ttl != null ? d.ttl : 300;
      ans.forEach(function (a) {
        var ao = w.pos(), typ, data = a, nlen;
        if (typeof a === 'object') { typ = qtNum(a.t); data = a.d; } else typ = isFinite(ipNum(a)) ? 1 : 5;
        if (owner === q) { w.u16(0xc00c); nlen = 2; } else nlen = encName(w, owner);
        w.u16(typ); w.u16(1); w.u32(ttl);
        var rlo = w.u16(0), ro = w.pos();
        if (typ === 1) w.raw(ipArr(ipNum(data))); else if (typ === 16) { w.u8(String(data).length); w.str(String(data)); } else encName(w, data);
        var rl = w.pos() - ro; w.set16(rlo, rl);
        var AN = w.open(owner + ': type ' + (QTN[typ] || typ) + ', class IN, ' + (typ === 1 ? 'addr ' + data : typ === 5 ? 'cname ' + data : typ === 16 ? 'TXT' : 'data'), null, ao);
        w.add('Name: ' + owner, 'dns.resp.name', ao, nlen, owner);
        w.add('Type: ' + qtLabel(typ), 'dns.resp.type', ao + nlen, 2, typ);
        w.add('Class: IN (0x0001)', 'dns.resp.class', ao + nlen + 2, 2, 1);
        w.add('Time to live: ' + ttl + ' (' + durTxt(ttl) + ')', 'dns.resp.ttl', ao + nlen + 4, 4, ttl);
        w.add('Data length: ' + rl, 'dns.resp.len', rlo, 2, rl);
        if (typ === 1) w.add('Address: ' + data, 'dns.a', ro, 4, ipNum(data));
        else if (typ === 5) w.add('CNAME: ' + data, 'dns.cname', ro, rl, String(data));
        else if (typ === 16) w.add('TXT: ' + data, 'dns.txt', ro + 1, rl - 1, String(data));
        w.close(AN);
        info += ' ' + (QTN[typ] || typ) + ' ' + data;
        if (typ === 5) owner = String(data);
      });
      w.close(A);
    }
    w.close(P);
    return { w: w, info: info, proto: 'DNS', protos: ['dns'] };
  }

  var HDRF = { 'host': 'http.host', 'user-agent': 'http.user_agent', 'accept': 'http.accept', 'accept-encoding': 'http.accept_encoding', 'accept-language': 'http.accept_language', 'connection': 'http.connection', 'referer': 'http.referer', 'cookie': 'http.cookie', 'content-type': 'http.content_type', 'server': 'http.server', 'date': 'http.date', 'location': 'http.location', 'cache-control': 'http.cache_control', 'set-cookie': 'http.set_cookie', 'last-modified': 'http.last_modified' };
  var HSTAT = { 200: 'OK', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable' };
  function encHTTP(d, seed, ctx) {
    var w = new Enc(), req = !!d.m, P = w.open('Hypertext Transfer Protocol', 'http', 0), info, hd, body = d.body, blen = bodyLen(body);
    var lit = typeof body === 'string' || (body && body.gen === 'text'), lineAb = req ? 'http.request.line' : 'http.response.line', protos = ['http'];
    if (req) {
      var ver = d.v || 'HTTP/1.1', line = d.m + ' ' + d.u + ' ' + ver, o = w.str(line + '\r\n');
      var L = w.open(line + '\\r\\n', null, o);
      w.add('Request Method: ' + d.m, 'http.request.method', o, d.m.length, d.m);
      w.add('Request URI: ' + d.u, 'http.request.uri', o + d.m.length + 1, d.u.length, d.u);
      w.add('Request Version: ' + ver, 'http.request.version', o + d.m.length + d.u.length + 2, ver.length, ver);
      w.close(L, o + line.length + 2);
      w.add('[Request: True]', 'http.request', o, 0, 1, 'h');
      info = line;
      hd = [['Host', d.h]];
      if (d.ua) hd.push(['User-Agent', d.ua]);
      (d.hd || [['Accept', '*/*'], ['Connection', 'Keep-Alive']]).forEach(function (x) { hd.push(x); });
      if (blen && !hd.some(function (x) { return /^content-length$/i.test(x[0]); })) hd.push(['Content-Length', String(blen)]);
    } else {
      var code = d.c || 200, ph = d.ph != null ? d.ph : (HSTAT[code] || ''), v2 = d.v || 'HTTP/1.1', sl = v2 + ' ' + code + (ph ? ' ' + ph : ''), o2 = w.str(sl + '\r\n');
      var S = w.open(sl + '\\r\\n', null, o2);
      w.add('Response Version: ' + v2, 'http.response.version', o2, v2.length, v2);
      w.add('Status Code: ' + code, 'http.response.code', o2 + v2.length + 1, 3, code);
      w.add('[Status Code Description: ' + ph + ']', 'http.response.code.desc', o2 + v2.length + 1, 3, ph, 'g');
      if (ph) w.add('Response Phrase: ' + ph, 'http.response.phrase', o2 + v2.length + 5, ph.length, ph);
      w.close(S, o2 + sl.length + 2);
      w.add('[Response: True]', 'http.response', o2, 0, 1, 'h');
      info = sl + (blen && d.ct ? '  (' + d.ct + ')' : '');
      if (d.hd) hd = d.hd.slice();
      else {
        hd = [['Server', d.srv || 'nginx'], ['Date', fmtHttpDate(ctx.t || 0)]];
        if (d.ct) hd.push(['Content-Type', d.ct]);
        hd.push(['Content-Length', String(blen)]);
        if (d.lm) hd.push(['Last-Modified', d.lm]);
        if (d.loc) hd.push(['Location', d.loc]);
        hd.push(['Connection', 'keep-alive']);
      }
    }
    hd.forEach(function (x) {
      var ln = x[0] + ': ' + x[1], o = w.str(ln + '\r\n'), k = x[0].toLowerCase(), ab = HDRF[k] || null;
      if (k === 'content-length') {
        var H = w.open(ln + '\\r\\n', 'http.content_length_header', o, String(x[1]));
        w.add('[Content length: ' + x[1] + ']', 'http.content_length', o + x[0].length + 2, String(x[1]).length, +x[1], 'g');
        w.close(H, o + ln.length + 2);
      } else w.add(ln + '\\r\\n', ab, o, ln.length + 2, ab ? String(x[1]) : undefined);
      w.add('', lineAb, o, ln.length + 2, ln + '\r\n', 'h');
    });
    var eo = w.str('\r\n'); w.add('\\r\\n', null, eo, 2);
    if (req) w.add('[Full request URI: http://' + d.h + d.u + ']', 'http.request.full_uri', 0, 0, 'http://' + d.h + d.u, 'g');
    var hl = w.pos(), tail = null;
    if (blen) {
      if (lit) w.raw(typeof body === 'string' ? strBytes(body) : bodyHead(body)); else tail = { t: 'body', b: body, base: 0 };
      w.add('File Data: ' + blen + ' bytes', 'http.file_data', hl, blen, { R: [hl, blen] });
      w.close(P, hl + blen);
      var ct = d.ct || (req ? '' : 'application/octet-stream');
      if (lit && /^text\//.test(ct)) {
        var txt = typeof body === 'string' ? body : body.text, lines = txt.split('\n'), lo = hl;
        var LT = w.open('Line-based text data: ' + ct + ' (' + lines.length + ' lines)', 'data-text-lines', hl);
        lines.slice(0, 400).forEach(function (s, i) { var ln = s + (i < lines.length - 1 ? '\n' : ''); w.add(s.replace(/\r/g, '\\r') + (i < lines.length - 1 ? '\\n' : ''), null, lo, ln.length); lo += ln.length; });
        w.close(LT, hl + blen); protos.push('data-text-lines');
      } else {
        var MT = w.open('Media Type', 'media', hl);
        w.add('Media type: ' + ct + ' (' + blen + ' bytes)', 'media.type', hl, blen, ct);
        w.close(MT, hl + blen); protos.push('media');
      }
    } else w.close(P);
    return { w: w, info: info, proto: 'HTTP', protos: protos, tail: tail, len: hl + blen, bo: hl };
  }

  var TLSV = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
  var CTN = { 20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data' };
  var HSN = { 1: 'Client Hello', 2: 'Server Hello', 4: 'New Session Ticket', 11: 'Certificate', 12: 'Server Key Exchange', 14: 'Server Hello Done', 16: 'Client Key Exchange', 20: 'Finished' };
  var CSN = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256', 0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA', 0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384', 0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA', 0x009f: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', 0x009e: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', 0xc024: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384', 0xc023: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256', 0xc028: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 0xc027: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 0xc00a: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA', 0xc009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', 0x003d: 'TLS_RSA_WITH_AES_256_CBC_SHA256', 0x003c: 'TLS_RSA_WITH_AES_128_CBC_SHA256', 0x000a: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA' };
  var CS13 = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
  var CS12 = [0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009f, 0x009e, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x000a];
  var GRP = { 0x001d: 'x25519', 0x0017: 'secp256r1', 0x0018: 'secp384r1' };
  var SIGA = { 0x0403: 'ecdsa_secp256r1_sha256', 0x0804: 'rsa_pss_rsae_sha256', 0x0401: 'rsa_pkcs1_sha256', 0x0503: 'ecdsa_secp384r1_sha384', 0x0805: 'rsa_pss_rsae_sha384', 0x0501: 'rsa_pkcs1_sha384', 0x0806: 'rsa_pss_rsae_sha512', 0x0601: 'rsa_pkcs1_sha512', 0x0201: 'rsa_pkcs1_sha1' };
  var EXTN = { 0: 'server_name', 5: 'status_request', 10: 'supported_groups', 11: 'ec_point_formats', 13: 'signature_algorithms', 16: 'application_layer_protocol_negotiation', 23: 'extended_master_secret', 35: 'session_ticket', 43: 'supported_versions', 45: 'psk_key_exchange_modes', 51: 'key_share', 65281: 'renegotiation_info' };
  function verLabel(v) { return (TLSV[v] || 'Unknown') + ' (0x' + hex(v, 4) + ')'; }
  function isV13(v) { return v === '1.3' || v === 13 || v === 1.3 || v === 'TLSv1.3' || v === 'TLSv13'; }

  function tlv(tag, c) { var n = c.length, h = [tag]; if (n < 128) h.push(n); else if (n < 256) h.push(0x81, n); else h.push(0x82, n >>> 8, n & 255); return h.concat(c); }
  function cat() { var o = []; for (var i = 0; i < arguments.length; i++) o = o.concat(arguments[i]); return o; }
  function oidB(s) { var p = s.split('.').map(Number), o = [40 * p[0] + p[1]]; for (var i = 2; i < p.length; i++) { var v = p[i], t = [v & 127]; v = Math.floor(v / 128); while (v) { t.unshift((v & 127) | 128); v = Math.floor(v / 128); } o = o.concat(t); } return tlv(6, o); }
  function asc(s) { return Array.prototype.map.call(String(s), function (c) { return c.charCodeAt(0) & 255; }); }
  function dname(cn, org) { var r = []; if (org) r = r.concat(tlv(0x31, tlv(0x30, cat(oidB('2.5.4.10'), tlv(0x0c, asc(org)))))); r = r.concat(tlv(0x31, tlv(0x30, cat(oidB('2.5.4.3'), tlv(0x0c, asc(cn)))))); return tlv(0x30, r); }
  function utcT(t) { var d = new Date(Math.floor(t) * 1000); return pad(d.getUTCFullYear() % 100, 2) + pad(d.getUTCMonth() + 1, 2) + pad(d.getUTCDate(), 2) + pad(d.getUTCHours(), 2) + pad(d.getUTCMinutes(), 2) + pad(d.getUTCSeconds(), 2) + 'Z'; }
  function utcLbl(t) { var d = new Date(Math.floor(t) * 1000); return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1, 2) + '-' + pad(d.getUTCDate(), 2) + ' ' + pad(d.getUTCHours(), 2) + ':' + pad(d.getUTCMinutes(), 2) + ':' + pad(d.getUTCSeconds(), 2) + ' (UTC)'; }
  function makeCert(d, r, ctx) {
    var cn = d.cn || ctx.sni || 'localhost', self = !!d.self, icn = self ? cn : (d.issuer || 'Sample Public TLS CA 01'), iorg = self ? null : (d.iorg || 'Sample Trust Services');
    var serial = rbytes(r, 16); serial[0] &= 0x7f; serial[0] |= 0x10;
    var nb = (d.nb != null ? d.nb : (ctx.t || 0) - 86400 * 20), na = nb + 86400 * (self ? 3650 : 365);
    var alg = tlv(0x30, cat(oidB('1.2.840.113549.1.1.11'), [5, 0]));
    var spki = tlv(0x30, cat(tlv(0x30, cat(oidB('1.2.840.113549.1.1.1'), [5, 0])), tlv(3, cat([0], rbytes(r, 270)))));
    var san = self ? null : (d.san || cn);
    var ext = san ? tlv(0xa3, tlv(0x30, tlv(0x30, cat(oidB('2.5.29.17'), tlv(4, tlv(0x30, tlv(0x82, asc(san)))))))) : [];
    var iss = dname(icn, iorg), sub = dname(cn, null), val = tlv(0x30, cat(tlv(0x17, asc(utcT(nb))), tlv(0x17, asc(utcT(na)))));
    var tbs = tlv(0x30, cat(tlv(0xa0, tlv(2, [2])), tlv(2, serial), alg, iss, val, sub, spki, ext));
    var der = tlv(0x30, cat(tbs, alg, tlv(3, cat([0], rbytes(r, 256)))));
    var o = {}, tb = der.length > 255 ? 4 : 3;
    o.tbs = tb; o.tbsLen = tbs.length; o.ver = tb + (tbs.length > 255 ? 4 : 3);
    o.serial = findSeq(der, serial, 0); o.alg = o.serial + 16; o.iss = o.alg + alg.length; o.val = o.iss + iss.length; o.sub = o.val + val.length; o.spki = o.sub + sub.length; o.ext = o.spki + spki.length;
    o.icn = findSeq(der, cat([0x0c, icn.length], asc(icn)), o.iss); o.cn = findSeq(der, cat([0x0c, cn.length], asc(cn)), o.sub);
    o.org = iorg ? findSeq(der, cat([0x0c, iorg.length], asc(iorg)), o.iss) : -1;
    o.san = san ? findSeq(der, cat([0x82, san.length], asc(san)), o.ext) : -1;
    o.sig = o.tbs + tbs.length;
    return { bytes: der, cn: cn, icn: icn, iorg: iorg, san: san, serial: serial, nb: nb, na: na, off: o, issLen: iss.length, subLen: sub.length, valLen: val.length, spkiLen: spki.length, extLen: ext.length, algLen: alg.length };
  }
  function certTree(w, co, C) {
    var o = C.off;
    var N = w.open('Certificate: ' + hexStr(C.bytes.slice(0, 12)) + '… (id-at-commonName=' + C.cn + ')', 'tls.handshake.certificate', co, new Uint8Array(C.bytes));
    var SC = w.open('signedCertificate', null, co + o.tbs);
    w.add('version: v3 (2)', null, co + o.ver, 5);
    w.add('serialNumber: 0x' + hexStr(C.serial), 'x509af.serialNumber', co + o.serial, 16, new Uint8Array(C.serial));
    var SG = w.open('signature (sha256WithRSAEncryption)', null, co + o.alg);
    w.add('Algorithm Id: 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)', 'x509af.algorithm.id', co + o.alg + 2, 11, '1.2.840.113549.1.1.11');
    w.close(SG, co + o.alg + C.algLen);
    function rdn(title, start, len, cnOff, cn, orgOff, org) {
      var R = w.open(title + ': rdnSequence (0)', null, start);
      var RS = w.open('rdnSequence: ' + (org ? 2 : 1) + ' item' + (org ? 's' : '') + ' (id-at-commonName=' + cn + (org ? ',id-at-organizationName=' + org : '') + ')', null, start);
      if (org) { var RO = w.open('RelativeDistinguishedName item (id-at-organizationName=' + org + ')', null, orgOff - 7); w.add('Id: 2.5.4.10 (id-at-organizationName)', null, orgOff - 5, 5); w.add('uTF8String: ' + org, 'x509sat.uTF8String', orgOff + 2, org.length, org); w.close(RO, orgOff + 2 + org.length); }
      var RC = w.open('RelativeDistinguishedName item (id-at-commonName=' + cn + ')', null, cnOff - 7);
      w.add('Id: 2.5.4.3 (id-at-commonName)', null, cnOff - 5, 5);
      w.add('uTF8String: ' + cn, 'x509sat.uTF8String', cnOff + 2, cn.length, cn);
      w.close(RC, cnOff + 2 + cn.length);
      w.close(RS, start + len); w.close(R, start + len);
    }
    rdn('issuer', co + o.iss, C.issLen, co + o.icn, C.icn, co + o.org, C.iorg);
    var V = w.open('validity', null, co + o.val);
    var NB = w.open('notBefore: utcTime (0)', null, co + o.val + 2); w.add('utcTime: ' + utcLbl(C.nb), 'x509af.utcTime', co + o.val + 4, 13, utcLbl(C.nb)); w.close(NB, co + o.val + 17);
    var NA = w.open('notAfter: utcTime (0)', null, co + o.val + 17); w.add('utcTime: ' + utcLbl(C.na), 'x509af.utcTime', co + o.val + 19, 13, utcLbl(C.na)); w.close(NA, co + o.val + 32);
    w.close(V, co + o.val + C.valLen);
    rdn('subject', co + o.sub, C.subLen, co + o.cn, C.cn, 0, null);
    w.add('subjectPublicKeyInfo (rsaEncryption, 2160 bits)', null, co + o.spki, C.spkiLen);
    if (C.san) {
      var X = w.open('extensions: 1 item', null, co + o.ext);
      var XS = w.open('Extension (id-ce-subjectAltName)', null, co + o.ext + 4);
      w.add('Extension Id: 2.5.29.17 (id-ce-subjectAltName)', null, co + o.ext + 6, 5);
      var GN = w.open('GeneralName: dNSName (2)', null, co + o.san);
      w.add('dNSName: ' + C.san, 'x509ce.dNSName', co + o.san + 2, C.san.length, C.san);
      w.close(GN, co + o.san + 2 + C.san.length); w.close(XS, co + o.ext + C.extLen); w.close(X, co + o.ext + C.extLen);
    }
    w.close(SC, co + o.sig);
    w.add('algorithmIdentifier (sha256WithRSAEncryption)', null, co + o.sig, C.algLen);
    w.add('Padding: 0', null, co + o.sig + C.algLen + 4, 1);
    w.add('encrypted: ' + hexStr(C.bytes.slice(C.bytes.length - 256, C.bytes.length - 236)) + '…', null, co + C.bytes.length - 256, 256);
    w.close(N, co + C.bytes.length);
  }

  function encTLSApp(len, v13, seed) {
    var w = new Enc(), pv = v13 ? 'TLSv1.3' : 'TLSv1.2', rl = Math.max(1, Math.min(16408, len - 5));
    var P = w.open('Transport Layer Security', 'tls', 0);
    w.u8(23); w.u16(0x0303); w.u16(rl);
    var R = w.open(pv + ' Record Layer: Application Data Protocol: Application Data', 'tls.record', 0);
    if (v13) w.add('Opaque Type: Application Data (23)', 'tls.record.opaque_type', 0, 1, 23); else w.add('Content Type: Application Data (23)', 'tls.record.content_type', 0, 1, 23);
    w.add('Version: TLS 1.2 (0x0303)', 'tls.record.version', 1, 2, 0x0303);
    w.add('Length: ' + rl, 'tls.record.length', 3, 2, rl);
    w.add('Encrypted Application Data: ' + hexStr(randRange(seed, 5, 24)) + '…', 'tls.app_data', 5, rl, { R: [5, rl] });
    w.close(R, 5 + rl); w.close(P, 5 + rl);
    return { w: w, info: 'Application Data', proto: pv, protos: ['tls'], tail: { t: 'tlsapp', s: seed }, len: Math.max(6, len) };
  }

  function encTLS(d, seed, ctx) {
    var v13 = isV13(d.v || ctx.v), pv = v13 ? 'TLSv1.3' : 'TLSv1.2';
    if (d.app != null) return encTLSApp(d.app, v13, seed);
    var w = new Enc(), r = prng(seed), parts = [], P = w.open('Transport Layer Security', 'tls', 0);
    function rec(ct, rv, title, body) {
      var o = w.pos(); w.u8(ct); w.u16(rv); var lo = w.u16(0);
      var R = w.open(pv + ' Record Layer: ' + title, 'tls.record', o);
      w.add('Content Type: ' + CTN[ct] + ' (' + ct + ')', 'tls.record.content_type', o, 1, ct);
      w.add('Version: ' + verLabel(rv), 'tls.record.version', o + 1, 2, rv);
      var L = w.add('', 'tls.record.length', lo, 2, 0);
      var s = w.pos(); body(); var len = w.pos() - s; w.set16(lo, len); L.l = 'Length: ' + len; L.v = len;
      w.close(R);
    }
    function hs(type, body) {
      var o = w.pos(); w.u8(type); var lo = w.u24(0);
      var H = w.open('Handshake Protocol: ' + HSN[type], 'tls.handshake', o);
      w.add('Handshake Type: ' + HSN[type] + ' (' + type + ')', 'tls.handshake.type', o, 1, type);
      var L = w.add('', 'tls.handshake.length', lo, 3, 0);
      var s = w.pos(); body(); var len = w.pos() - s; w.set24(lo, len); L.l = 'Length: ' + len; L.v = len;
      w.close(H);
    }
    function ext(type, body, suffix) {
      var o = w.pos(), name = EXTN[type] || 'Unknown type ' + type; w.u16(type); var lo = w.u16(0);
      var X = w.open('Extension: ' + name, null, o);
      w.add('Type: ' + name + ' (' + type + ')', 'tls.handshake.extension.type', o, 2, type);
      var LN = w.add('', 'tls.handshake.extension.len', lo, 2, 0);
      var s = w.pos(); if (body) body(); var len = w.pos() - s; w.set16(lo, len); LN.l = 'Length: ' + len; LN.v = len;
      X.l = 'Extension: ' + name + ' (len=' + len + ')' + (suffix || '');
      w.close(X);
    }
    function exts(list) {
      var lo = w.u16(0), EL = w.add('', 'tls.handshake.extensions_length', lo, 2, 0), s = w.pos();
      list.forEach(function (f) { f(); });
      var len = w.pos() - s; w.set16(lo, len); EL.l = 'Extensions Length: ' + len; EL.v = len;
    }
    function rnd(lbl, ab, n) { var b = rbytes(r, n), o = w.raw(b); w.add(lbl + ': ' + hexStr(b), ab, o, n, new Uint8Array(b)); return b; }
    function sidf(n) { w.add('Session ID Length: ' + n, 'tls.handshake.session_id_length', w.u8(n), 1, n); if (n) rnd('Session ID', 'tls.handshake.session_id', n); }
    function eSni() {
      if (!d.sni) return;
      ext(0, function () {
        var o = w.pos(), n = d.sni.length, S = w.open('Server Name Indication extension', null, o);
        w.add('Server Name list length: ' + (n + 3), 'tls.handshake.extensions_server_name_list_len', w.u16(n + 3), 2, n + 3);
        w.add('Server Name Type: host_name (0)', 'tls.handshake.extensions_server_name_type', w.u8(0), 1, 0);
        w.add('Server Name length: ' + n, 'tls.handshake.extensions_server_name_len', w.u16(n), 2, n);
        w.add('Server Name: ' + d.sni, 'tls.handshake.extensions_server_name', w.str(d.sni), n, d.sni);
        w.close(S);
      }, ' name=' + d.sni);
    }
    function eGroups(list) { ext(10, function () { w.add('Supported Groups List Length: ' + list.length * 2, null, w.u16(list.length * 2), 2); var G = w.open('Supported Groups (' + list.length + ' groups)', null, w.pos()); list.forEach(function (g) { w.add('Supported Group: ' + GRP[g] + ' (0x' + hex(g, 4) + ')', 'tls.handshake.extensions_supported_group', w.u16(g), 2, g); }); w.close(G); }); }
    function ePoint() { ext(11, function () { w.add('EC point formats Length: 1', null, w.u8(1), 1); var E = w.open('Elliptic curves point formats (1)', null, w.pos()); w.add('EC point format: uncompressed (0)', 'tls.handshake.extensions_ec_point_format', w.u8(0), 1, 0); w.close(E); }); }
    function eSig(list) { ext(13, function () { w.add('Signature Hash Algorithms Length: ' + list.length * 2, null, w.u16(list.length * 2), 2); var S = w.open('Signature Hash Algorithms (' + list.length + ' algorithms)', null, w.pos()); list.forEach(function (a) { w.add('Signature Algorithm: ' + SIGA[a] + ' (0x' + hex(a, 4) + ')', 'tls.handshake.sig_hash_alg', w.u16(a), 2, a); }); w.close(S); }); }
    function eAlpn(list) {
      ext(16, function () {
        var tot = 0; list.forEach(function (s) { tot += s.length + 1; });
        w.add('ALPN Extension Length: ' + tot, null, w.u16(tot), 2);
        var A = w.open('ALPN Protocol', null, w.pos());
        list.forEach(function (s) { w.add('ALPN string length: ' + s.length, null, w.u8(s.length), 1); w.add('ALPN Next Protocol: ' + s, 'tls.handshake.extensions_alpn_str', w.str(s), s.length, s); });
        w.close(A);
      });
    }
    function eReneg() { ext(65281, function () { var R = w.open('Renegotiation Info extension', null, w.pos()); w.add('Renegotiation info extension length: 0', null, w.u8(0), 1); w.close(R); }); }
    function eKeyShare(server) {
      ext(51, function () {
        var K = w.open('Key Share extension', null, w.pos());
        if (!server) w.add('Client Key Share Length: 36', null, w.u16(36), 2);
        var o = w.pos(), E = w.open('Key Share Entry: Group: x25519, Key Exchange length: 32', null, o);
        w.add('Group: x25519 (29)', 'tls.handshake.extensions_key_share_group', w.u16(29), 2, 29);
        w.add('Key Exchange Length: 32', null, w.u16(32), 2);
        rnd('Key Exchange', 'tls.handshake.extensions_key_share_key_exchange', 32);
        w.close(E); w.close(K);
      });
    }
    function eVersions(server) {
      ext(43, function () {
        if (server) { w.add('Supported Version: TLS 1.3 (0x0304)', 'tls.handshake.extensions.supported_version', w.u16(0x0304), 2, 0x0304); return; }
        w.add('Supported Versions length: 4', null, w.u8(4), 1);
        w.add('Supported Version: TLS 1.3 (0x0304)', 'tls.handshake.extensions.supported_version', w.u16(0x0304), 2, 0x0304);
        w.add('Supported Version: TLS 1.2 (0x0303)', 'tls.handshake.extensions.supported_version', w.u16(0x0303), 2, 0x0303);
      });
    }
    function ccs() { rec(20, 0x0303, 'Change Cipher Spec Protocol: Change Cipher Spec', function () { w.add('Change Cipher Spec Message', 'tls.change_cipher_spec', w.u8(1), 1, true); }); }
    function encHs(n) { rec(22, 0x0303, 'Handshake Protocol: Encrypted Handshake Message', function () { var b = rbytes(r, n), o = w.raw(b); w.add('Handshake Protocol: Encrypted Handshake Message', null, o, n); }); }
    function appRec(n) {
      var o = w.pos(); w.u8(23); w.u16(0x0303); w.u16(n);
      var R = w.open(pv + ' Record Layer: Application Data Protocol: Application Data', 'tls.record', o);
      if (v13) w.add('Opaque Type: Application Data (23)', 'tls.record.opaque_type', o, 1, 23); else w.add('Content Type: Application Data (23)', 'tls.record.content_type', o, 1, 23);
      w.add('Version: TLS 1.2 (0x0303)', 'tls.record.version', o + 1, 2, 0x0303);
      w.add('Length: ' + n, 'tls.record.length', o + 3, 2, n);
      rnd('Encrypted Application Data', 'tls.app_data', n);
      w.close(R);
    }
    if (d.hs === 'ch') {
      rec(22, 0x0301, 'Handshake Protocol: Client Hello', function () {
        hs(1, function () {
          w.add('Version: TLS 1.2 (0x0303)', 'tls.handshake.version', w.u16(0x0303), 2, 0x0303);
          rnd('Random', 'tls.handshake.random', 32);
          sidf(v13 ? 32 : 0);
          var cs = d.cs || (v13 ? CS13 : CS12);
          w.add('Cipher Suites Length: ' + cs.length * 2, 'tls.handshake.cipher_suites_length', w.u16(cs.length * 2), 2, cs.length * 2);
          var C = w.open('Cipher Suites (' + cs.length + ' suites)', 'tls.handshake.ciphersuites', w.pos());
          cs.forEach(function (c) { w.add('Cipher Suite: ' + (CSN[c] || 'Unknown') + ' (0x' + hex(c, 4) + ')', 'tls.handshake.ciphersuite', w.u16(c), 2, c); });
          w.close(C);
          w.add('Compression Methods Length: 1', 'tls.handshake.comp_methods_length', w.u8(1), 1, 1);
          var CM = w.open('Compression Methods (1 method)', null, w.pos()); w.add('Compression Method: null (0)', 'tls.handshake.comp_method', w.u8(0), 1, 0); w.close(CM);
          var alpn = d.alpn === false ? null : (d.alpn || (v13 ? ['h2', 'http/1.1'] : null));
          if (v13) exts([eSni, function () { ext(23); }, eReneg, function () { eGroups([0x1d, 0x17, 0x18]); }, ePoint, function () { ext(35); }, function () { if (alpn) eAlpn(alpn); }, function () { ext(5, function () { w.add('Certificate Status Type: OCSP (1)', null, w.u8(1), 1); w.add('Responder ID list Length: 0', null, w.u16(0), 2); w.add('Request Extensions Length: 0', null, w.u16(0), 2); }); }, function () { eSig([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]); }, function () { eKeyShare(false); }, function () { ext(45, function () { w.add('PSK Key Exchange Modes Length: 1', null, w.u8(1), 1); w.add('PSK Key Exchange Mode: PSK with (EC)DHE key establishment (psk_dhe_ke) (1)', null, w.u8(1), 1); }); }, function () { eVersions(false); }]);
          else exts([eSni, function () { eGroups([0x1d, 0x17, 0x18]); }, ePoint, function () { eSig([0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0201]); }, function () { if (alpn) eAlpn(alpn); }, function () { ext(35); }, function () { ext(23); }, eReneg]);
        });
      });
      parts.push('Client Hello' + (d.sni ? ' (SNI=' + d.sni + ')' : ''));
    } else if (d.hs === 'sh') {
      var cs1 = d.cs || (v13 ? 0x1301 : 0xc030);
      rec(22, 0x0303, 'Handshake Protocol: Server Hello', function () {
        hs(2, function () {
          w.add('Version: TLS 1.2 (0x0303)', 'tls.handshake.version', w.u16(0x0303), 2, 0x0303);
          rnd('Random', 'tls.handshake.random', 32);
          sidf(32);
          w.add('Cipher Suite: ' + CSN[cs1] + ' (0x' + hex(cs1, 4) + ')', 'tls.handshake.ciphersuite', w.u16(cs1), 2, cs1);
          w.add('Compression Method: null (0)', 'tls.handshake.comp_method', w.u8(0), 1, 0);
          if (v13) exts([function () { eKeyShare(true); }, function () { eVersions(true); }]);
          else exts([eReneg, ePoint, function () { ext(23); }]);
        });
      });
      parts.push('Server Hello');
      if (v13) { ccs(); appRec(d.enc || 2400); parts.push('Change Cipher Spec', 'Application Data'); }
      else {
        var C2 = makeCert(d, d.certSeed ? prng(d.certSeed) : r, ctx);
        rec(22, 0x0303, 'Handshake Protocol: Certificate', function () {
          hs(11, function () {
            var tl = C2.bytes.length + 3;
            w.add('Certificates Length: ' + tl, 'tls.handshake.certificates_length', w.u24(tl), 3, tl);
            var CL = w.open('Certificates (' + tl + ' bytes)', null, w.pos());
            w.add('Certificate Length: ' + C2.bytes.length, 'tls.handshake.certificate_length', w.u24(C2.bytes.length), 3, C2.bytes.length);
            var co = w.raw(C2.bytes); certTree(w, co, C2);
            w.close(CL);
          });
        });
        rec(22, 0x0303, 'Handshake Protocol: Server Key Exchange', function () {
          hs(12, function () {
            var E = w.open('EC Diffie-Hellman Server Params', null, w.pos());
            w.add('Curve Type: named_curve (0x03)', null, w.u8(3), 1);
            w.add('Named Curve: secp256r1 (0x0017)', null, w.u16(0x17), 2);
            w.add('Pubkey Length: 65', null, w.u8(65), 1);
            var pk = [4].concat(rbytes(r, 64)), o = w.raw(pk); w.add('Pubkey: ' + hexStr(pk, 24), 'tls.handshake.server_point', o, 65, new Uint8Array(pk));
            w.add('Signature Algorithm: rsa_pkcs1_sha256 (0x0401)', 'tls.handshake.sig_hash_alg', w.u16(0x0401), 2, 0x0401);
            w.add('Signature Length: 256', null, w.u16(256), 2);
            rnd('Signature', 'tls.handshake.sig', 256);
            w.close(E);
          });
        });
        rec(22, 0x0303, 'Handshake Protocol: Server Hello Done', function () { hs(14, function () {}); });
        parts.push('Certificate', 'Server Key Exchange', 'Server Hello Done');
      }
    } else if (d.hs === 'cf') {
      if (v13) { ccs(); appRec(53); parts.push('Change Cipher Spec', 'Application Data'); }
      else {
        rec(22, 0x0303, 'Handshake Protocol: Client Key Exchange', function () {
          hs(16, function () {
            var E = w.open('EC Diffie-Hellman Client Params', null, w.pos());
            w.add('Pubkey Length: 65', null, w.u8(65), 1);
            var pk = [4].concat(rbytes(r, 64)), o = w.raw(pk); w.add('Pubkey: ' + hexStr(pk, 24), 'tls.handshake.client_point', o, 65, new Uint8Array(pk));
            w.close(E);
          });
        });
        ccs(); encHs(40);
        parts.push('Client Key Exchange', 'Change Cipher Spec', 'Encrypted Handshake Message');
      }
    } else if (d.hs === 'sf') {
      ccs(); encHs(40); parts.push('Change Cipher Spec', 'Encrypted Handshake Message');
    } else if (d.hs === 'alert') {
      rec(21, 0x0303, 'Encrypted Alert', function () { var b = rbytes(r, 26), o = w.raw(b); w.add('Alert Message: Encrypted Alert', null, o, 26); });
      parts.push('Encrypted Alert');
    }
    w.close(P);
    return { w: w, info: parts.join(', '), proto: pv, protos: ['tls'] };
  }

  var SMBC = { negotiate: [0, 'Negotiate Protocol'], session_setup: [1, 'Session Setup'], logoff: [2, 'Session Logoff'], tree_connect: [3, 'Tree Connect'], tree_disconnect: [4, 'Tree Disconnect'], create: [5, 'Create'], close: [6, 'Close'], read: [8, 'Read'], write: [9, 'Write'], ioctl: [11, 'Ioctl'] };
  var NTS = { 0: 'STATUS_SUCCESS', 0xc0000016: 'STATUS_MORE_PROCESSING_REQUIRED', 0xc0000022: 'STATUS_ACCESS_DENIED', 0xc0000034: 'STATUS_OBJECT_NAME_NOT_FOUND', 0xc000006d: 'STATUS_LOGON_FAILURE', 0x80000005: 'STATUS_BUFFER_OVERFLOW', 0xc00000cc: 'STATUS_BAD_NETWORK_NAME' };
  var DIAL = { 0x0202: 'SMB 2.0.2', 0x0210: 'SMB 2.1', 0x0300: 'SMB 3.0', 0x0302: 'SMB 3.0.2', 0x0311: 'SMB 3.1.1' };
  var IFACE = { svcctl: ['367abb81-9844-35f1-ad32-98f038001003', 2, 'SVCCTL', 'Service Control', '\\PIPE\\ntsvcs'], srvsvc: ['4b324fc8-1670-01d3-1278-5a47bf6ee188', 3, 'SRVSVC', 'Server Service', '\\PIPE\\srvsvc'] };
  var OPS = { svcctl: { 0: 'CloseServiceHandle', 2: 'DeleteService', 12: 'CreateServiceW', 15: 'OpenSCManagerW', 16: 'OpenServiceW', 19: 'StartServiceW' }, srvsvc: { 15: 'NetrShareEnum', 21: 'NetrServerGetInfo' } };
  var NDR = '8a885d04-1ceb-11c9-9fe8-08002b104860';
  function uuidBytes(s) { var h = s.replace(/-/g, ''), b = []; for (var i = 0; i < 16; i++) b.push(parseInt(h.substr(i * 2, 2), 16)); return [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]].concat(b.slice(8)); }
  function guidOf(b) { var h = function (i, n, rev) { var s = ''; for (var k = 0; k < n; k++) s += hex(b[rev ? i + n - 1 - k : i + k]); return s; }; return h(0, 4, 1) + '-' + h(4, 2, 1) + '-' + h(6, 2, 1) + '-' + h(8, 2) + '-' + h(10, 6); }
  function fileTime(t) { return Math.floor((t + 11644473600) * 1e7); }

  function encNTLM(w, n, r) {
    var o = w.pos(), MT = { 1: 'NTLMSSP_NEGOTIATE', 2: 'NTLMSSP_CHALLENGE', 3: 'NTLMSSP_AUTH' }[n.t];
    var N = w.open('NTLM Secure Service Provider', 'ntlmssp', o);
    w.str('NTLMSSP\0'); w.add('NTLMSSP identifier: NTLMSSP', 'ntlmssp.identifier', o, 8, 'NTLMSSP');
    w.add('NTLM Message Type: ' + MT + ' (0x' + hex(n.t, 8) + ')', 'ntlmssp.messagetype', w.u32le(n.t), 4, n.t);
    var ver = [10, 0, 0x61, 0x4a, 0, 0, 0, 15];
    function secbuf(len, off) { var p = w.pos(); w.u16le(len); w.u16le(len); w.u32le(off); return p; }
    if (n.t === 1) {
      w.add('Negotiate Flags: 0xe2088297', 'ntlmssp.negotiateflags', w.u32le(0xe2088297), 4, 0xe2088297);
      w.add('Calling workstation domain: NULL', null, secbuf(0, 0), 8);
      w.add('Calling workstation name: NULL', null, secbuf(0, 0), 8);
      w.add('Version 10.0 (Build 19041); NTLM Current Revision 15', null, w.raw(ver), 8);
    } else if (n.t === 2) {
      var dom = n.dom || 'KESTREL', srv = n.srv || 'SERVER', dnsd = n.dnsd || 'corp.kestrelmfg.example', tn = u16arr(dom);
      var av = []; function avp(id, s) { var b = u16arr(s); av.push(id & 255, id >> 8, b.length & 255, b.length >> 8); av = av.concat(b); }
      avp(2, dom); avp(1, srv); avp(4, dnsd); avp(3, srv + '.' + dnsd); avp(5, dnsd);
      av.push(7, 0, 8, 0); av = av.concat(rbytes(r, 8)); av.push(0, 0, 0, 0);
      var tno = secbuf(tn.length, 56); w.add('Target Name: ' + dom, null, tno, 8);
      w.add('Negotiate Flags: 0xe2898215', 'ntlmssp.negotiateflags', w.u32le(0xe2898215), 4, 0xe2898215);
      var ch = rbytes(r, 8), co = w.raw(ch); w.add('NTLM Server Challenge: ' + hexStr(ch), 'ntlmssp.ntlmserverchallenge', co, 8, new Uint8Array(ch));
      w.add('Reserved: 0000000000000000', null, w.zero(8), 8);
      var tio = secbuf(av.length, 56 + tn.length);
      w.add('Version 10.0 (Build 20348); NTLM Current Revision 15', null, w.raw([10, 0, 0x7c, 0x4f, 0, 0, 0, 15]), 8);
      w.raw(tn);
      var TI = w.open('Target Info', null, tio);
      var ao = w.raw(av);
      w.add('Attribute: NetBIOS domain name: ' + dom, null, ao, 4 + dom.length * 2);
      w.add('Attribute: NetBIOS computer name: ' + srv, null, ao + 4 + dom.length * 2, 4 + srv.length * 2);
      w.add('Attribute: DNS domain name: ' + dnsd, null, ao + 8 + dom.length * 2 + srv.length * 2, 4 + dnsd.length * 2);
      w.close(TI, tio + 8);
    } else {
      var user = n.user || 'user', dm = n.dom || 'KESTREL', host = n.host || 'HOST', D = u16arr(dm), U = u16arr(user), Hh = u16arr(host), lm = new Array(24).fill(0), nt = rbytes(r, 16).concat([1, 1, 0, 0, 0, 0, 0, 0], rbytes(r, 16), [0, 0, 0, 0], rbytes(r, 80)), sk = rbytes(r, 16);
      var off = 88, oD = off, oU = oD + D.length, oH = oU + U.length, oL = oH + Hh.length, oN = oL + 24, oS = oN + nt.length;
      w.add('Lan Manager Response: 000000000000000000000000…', null, secbuf(24, oL), 8);
      w.add('NTLM Response: ' + hexStr(nt, 16), null, secbuf(nt.length, oN), 8);
      secbuf(D.length, oD); secbuf(U.length, oU); secbuf(Hh.length, oH); secbuf(16, oS);
      w.add('Negotiate Flags: 0xe2888215', 'ntlmssp.negotiateflags', w.u32le(0xe2888215), 4, 0xe2888215);
      w.add('Version 10.0 (Build 19041); NTLM Current Revision 15', null, w.raw(ver), 8);
      var mic = rbytes(r, 16); w.add('MIC: ' + hexStr(mic), null, w.raw(mic), 16);
      w.raw(D); w.raw(U); w.raw(Hh); w.raw(lm); w.raw(nt); w.raw(sk);
      w.add('Domain name: ' + dm, 'ntlmssp.auth.domain', o + oD, D.length, dm);
      w.add('User name: ' + user, 'ntlmssp.auth.username', o + oU, U.length, user);
      w.add('Host name: ' + host, 'ntlmssp.auth.hostname', o + oH, Hh.length, host);
      w.add('Session Key: ' + hexStr(sk), null, o + oS, 16);
    }
    w.close(N);
    return MT;
  }

  function ndrStr(w, label, s) {
    var o = w.pos(), n = s.length + 1;
    w.u32le(0x00020000); w.u32le(n); w.u32le(0); w.u32le(n); w.u16s(s); w.u16le(0);
    while ((w.pos() - o) % 4) w.u8(0);
    w.add(label + ': ' + s, null, o, w.pos() - o);
  }
  function encRPC(w, x, r) {
    var o = w.pos(), pt = { req: 0, resp: 2, bind: 11, bind_ack: 12 }[x.t], PTN = { 0: 'Request', 2: 'Response', 11: 'Bind', 12: 'Bind_ack' }, I = IFACE[x.iface || 'svcctl'], call = x.call || 1;
    w.u8(5); w.u8(0); w.u8(pt); w.u8(3); w.raw([0x10, 0, 0, 0]); var fl = w.u16le(0); w.u16le(0); w.u32le(call);
    var D = w.open('', 'dcerpc', o), info, iname = I[2];
    w.add('Version: 5', 'dcerpc.ver', o, 1, 5);
    w.add('Version (minor): 0', 'dcerpc.ver_minor', o + 1, 1, 0);
    w.add('Packet type: ' + PTN[pt] + ' (' + pt + ')', 'dcerpc.pkt_type', o + 2, 1, pt);
    w.add('Packet Flags: 0x03', 'dcerpc.cn_flags', o + 3, 1, 3);
    w.add('Data Representation: 10000000 (Order: Little-endian, Char: ASCII, Float: IEEE)', 'dcerpc.drep', o + 4, 4, new Uint8Array([0x10, 0, 0, 0]));
    var FL = w.add('', 'dcerpc.cn_frag_len', fl, 2, 0);
    w.add('Auth Length: 0', 'dcerpc.cn_auth_len', o + 10, 2, 0);
    w.add('Call ID: ' + call, 'dcerpc.cn_call_id', o + 12, 4, call);
    var opn = x.op || 0, opName = (OPS[x.iface || 'svcctl'] || {})[opn] || ('Unknown operation ' + opn), stubStart, tail = '';
    if (pt === 11) {
      w.add('Max Xmit Frag: 4280', 'dcerpc.cn_max_xmit', w.u16le(4280), 2, 4280);
      w.add('Max Recv Frag: 4280', 'dcerpc.cn_max_recv', w.u16le(4280), 2, 4280);
      w.add('Assoc Group: 0x00000000', 'dcerpc.cn_assoc_group', w.u32le(0), 4, 0);
      w.add('Num Ctx Items: 1', 'dcerpc.cn_num_ctx_items', w.u8(1), 1, 1); w.zero(3);
      var co = w.pos(), C = w.open('Ctx Item[1]: Context ID:0, ' + iname + ', 32bit NDR', null, co);
      w.add('Context ID: 0', 'dcerpc.cn_ctx_id', w.u16le(0), 2, 0); w.add('Num Trans Items: 1', null, w.u8(1), 1); w.u8(0);
      var ao = w.raw(uuidBytes(I[0])); w.u16le(I[1]); w.u16le(0);
      var AS = w.open('Abstract Syntax: ' + iname + ' V' + I[1] + '.0', null, ao);
      w.add('Interface: ' + iname + ' UUID: ' + I[0], 'dcerpc.cn_bind_to_uuid', ao, 16, I[0]);
      w.add('Interface Ver: ' + I[1], 'dcerpc.cn_bind_if_ver', ao + 16, 2, I[1]);
      w.add('Interface Ver Minor: 0', null, ao + 18, 2);
      w.close(AS);
      var to = w.raw(uuidBytes(NDR)); w.u32le(2); w.add('Transfer Syntax[1]: 32bit NDR V2', null, to, 20);
      w.close(C);
      info = 'Bind: call_id: ' + call + ', Fragment: Single, 1 context items: ' + iname + ' V' + I[1] + '.0 (32bit NDR)';
    } else if (pt === 12) {
      w.add('Max Xmit Frag: 4280', 'dcerpc.cn_max_xmit', w.u16le(4280), 2, 4280);
      w.add('Max Recv Frag: 4280', 'dcerpc.cn_max_recv', w.u16le(4280), 2, 4280);
      var ag = 0x0000a000 + (call & 0xff); w.add('Assoc Group: 0x' + hex(ag, 8), 'dcerpc.cn_assoc_group', w.u32le(ag), 4, ag);
      var sa = I[4] + '\0', so = w.pos(); w.u16le(sa.length); w.str(sa); w.add('Scndry Addr: ' + I[4], null, so, 2 + sa.length);
      while ((w.pos() - o) % 4) w.u8(0);
      w.add('Num results: 1', null, w.u8(1), 1); w.zero(3);
      var ro = w.pos(); w.u16le(0); w.u16le(0); w.raw(uuidBytes(NDR)); w.u32le(2);
      w.add('Ctx Item[1]: Acceptance, 32bit NDR', null, ro, 24);
      info = 'Bind_ack: call_id: ' + call + ', Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance';
      iname = null;
    } else {
      var ah = w.u32le(0);
      w.add('Alloc hint: 0', 'dcerpc.cn_alloc_hint', ah, 4, 0);
      w.add('Context ID: 0', 'dcerpc.cn_ctx_id', w.u16le(0), 2, 0);
      if (pt === 0) w.add('Opnum: ' + opn, 'dcerpc.opnum', w.u16le(opn), 2, opn); else { w.add('Cancel count: 0', null, w.u8(0), 1); w.u8(0); }
      stubStart = w.pos();
      info = opName + (pt === 0 ? ' request' : ' response');
    }
    w.close(D);
    var protos = ['dcerpc'];
    if (stubStart != null) {
      var S = w.open(I[3] + ', ' + opName, x.iface || 'svcctl', stubStart);
      w.add('Operation: ' + opName + ' (' + opn + ')', (x.iface || 'svcctl') + '.opnum', stubStart, 0, opn);
      (x.stub || []).forEach(function (it) {
        if (it.str != null) ndrStr(w, it.s, it.str);
        else if (it.h) { var hb = rbytes(r, 20); w.add((it.s || 'Context Handle') + ': ' + hexStr(hb), null, w.raw(hb), 20); }
        else if (it.err != null) w.add('Windows Error: ' + (it.err ? 'WERR_ERROR (0x' + hex(it.err, 8) + ')' : 'WERR_OK (0x00000000)'), null, w.u32le(it.err), 4);
        else if (it.u32 != null) w.add(it.s + ': ' + (it.txt || '0x' + hex(it.u32, 8)), null, w.u32le(it.u32), 4);
        else if (it.nul) w.add(it.s + ': NULL', null, w.u32le(0), 4);
      });
      w.close(S);
      var stubLen = w.pos() - stubStart; w.set32le(o + 16, stubLen); D.c.forEach(function (c) { if (c.a === 'dcerpc.cn_alloc_hint') { c.v = stubLen; c.l = 'Alloc hint: ' + stubLen; } });
      protos.push(x.iface || 'svcctl');
    }
    var flen = w.pos() - o; w.set16le(fl, flen); FL.l = 'Frag Length: ' + flen; FL.v = flen;
    D.l = 'Distributed Computing Environment / Remote Procedure Call (DCE/RPC) ' + PTN[pt] + ', Fragment: Single, FragLen: ' + flen + ', Call: ' + call + (pt < 11 ? ', Ctx: 0' : '');
    D.n = flen;
    return { info: info, proto: iname && stubStart != null ? iname : 'DCERPC', protos: protos };
  }

  function encSMB2(d, seed, ctx) {
    var w = new Enc(), r = prng(seed), resp = !!d.r, info, protos = ['nbss', 'smb2'], proto = 'SMB2', tail = null, bo = 0, len;
    w.u8(0); w.u24(0);
    var NB = w.open('NetBIOS Session Service', 'nbss', 0);
    w.add('Message Type: Session message (0x00)', 'nbss.type', 0, 1, 0);
    var NBL = w.add('', 'nbss.length', 1, 3, 0);
    w.close(NB, 4);
    var S = w.open('SMB2 (Server Message Block Protocol version 2)', 'smb2', 4), sid = d.sid || 0;
    function sidLabel(v) { return 'Session Id: 0x' + hex(Math.floor(v / 4294967296), 8) + hex(v >>> 0, 8); }
    if (d.cmd === 'encrypted') {
      var T = w.open('SMB2 Transform Header', null, 4);
      w.raw([0xfd, 0x53, 0x4d, 0x42]); w.add('ProtocolId: 0xfd534d42', 'smb2.protocol_id', 4, 4, 0xfd534d42);
      var sg = rbytes(r, 16); w.add('Signature: ' + hexStr(sg), null, w.raw(sg), 16);
      var nc = rbytes(r, 11).concat([0, 0, 0, 0, 0]); w.add('Nonce: ' + hexStr(nc), null, w.raw(nc), 16);
      var total = Math.max(60, d.len || 200), ms = total - 56;
      w.add('Message size: ' + ms, null, w.u32le(ms), 4);
      w.add('Reserved: 0000', null, w.u16le(0), 2);
      w.add('Flags: 0x0001, Encrypted', null, w.u16le(1), 2);
      w.add(sidLabel(sid), 'smb2.sesid', w.u64le(sid), 8, sid);
      w.close(T);
      w.add('Encrypted SMB3 data', null, w.pos(), ms);
      w.close(S, total);
      w.set24(1, total - 4); NBL.l = 'Length: ' + (total - 4); NBL.v = total - 4;
      return { w: w, info: 'Encrypted SMB3', proto: 'SMB2', protos: protos, tail: { t: 'rand', s: seed }, len: total };
    }
    var C = SMBC[d.cmd] || SMBC.negotiate, cmd = C[0], cname = C[1], st = resp ? ((d.st || 0) >>> 0) : 0;
    var H = w.open('SMB2 Header', null, 4);
    w.raw([0xfe, 0x53, 0x4d, 0x42]); w.add('ProtocolId: 0xfe534d42', 'smb2.protocol_id', 4, 4, 0xfe534d42);
    w.add('Header Length: 64', 'smb2.header_len', w.u16le(64), 2, 64);
    var cc = d.cmd === 'write' || d.cmd === 'read' ? Math.max(1, Math.ceil((d.len || 1) / 65536)) : (d.cmd === 'negotiate' ? 0 : 1);
    w.add('Credit Charge: ' + cc, 'smb2.credit.charge', w.u16le(cc), 2, cc);
    if (resp) w.add('NT Status: ' + (NTS[st] || 'Unknown') + ' (0x' + hex(st, 8) + ')', 'smb2.nt_status', w.u32le(st), 4, st);
    else { w.add('Channel Sequence: 0', null, w.u16le(0), 2); w.add('Reserved: 0000', null, w.u16le(0), 2); }
    w.add('Command: ' + cname + ' (' + cmd + ')', 'smb2.cmd', w.u16le(cmd), 2, cmd);
    var cr = d.cr || 1;
    if (resp) w.add('Credits granted: ' + cr, 'smb2.credits.granted', w.u16le(cr), 2, cr); else w.add('Credits requested: ' + cr, 'smb2.credits.requested', w.u16le(cr), 2, cr);
    var fl = resp ? 1 : 0, fo = w.u32le(fl);
    var FLn = w.open('Flags: 0x' + hex(fl, 8) + (resp ? ', Response' : ''), 'smb2.flags', fo, fl);
    w.add('.... .... .... .... .... .... .... ...' + (resp ? '1' : '0') + ' = Response: ' + (resp ? 'This is a RESPONSE' : 'This is a REQUEST'), 'smb2.flags.response', fo, 4, resp ? 1 : 0);
    w.close(FLn, fo + 4);
    w.add('Chain Offset: 0x00000000', 'smb2.chain_offset', w.u32le(0), 4, 0);
    var mid = d.mid || 0; w.add('Message ID: ' + mid, 'smb2.msg_id', w.u64le(mid), 8, mid);
    w.add('Process Id: 0x0000feff', 'smb2.pid', w.u32le(0xfeff), 4, 0xfeff);
    var tid = d.tid || 0, to = w.u32le(tid); var TI = w.open('Tree Id: 0x' + hex(tid, 8), 'smb2.tid', to, tid);
    if (d.tree && d.cmd !== 'tree_connect') w.add('[Tree: ' + d.tree + ']', 'smb2.tree', to, 4, d.tree, 'g');
    w.close(TI, to + 4);
    w.add(sidLabel(sid), 'smb2.sesid', w.u64le(sid), 8, sid);
    var sgn = new Array(16).fill(0); w.add('Signature: 00000000000000000000000000000000', 'smb2.signature', w.raw(sgn), 16, new Uint8Array(16));
    w.close(H);
    var bs = w.pos(), B = w.open(cname + (resp ? ' Response' : ' Request') + ' (0x' + hex(cmd, 2) + ')', null, bs);
    function ss(v) { w.add('StructureSize: 0x' + hex(v, 4), 'smb2.buffer_code', w.u16le(v), 2, v); }
    function fid() { var f = randRange(fnv((d.file || '') + ':' + (d.fidseed || sid)), 0, 16), fo2 = w.raw(f), g = guidOf(f); var F = w.open('File Id: ' + g, 'smb2.fid', fo2, g); if (d.file) w.add('[File Name: ' + d.file + ']', 'smb2.filename', fo2, 16, d.file, 'g'); w.close(F, fo2 + 16); }
    function blob(bytesOrNtlm) {
      var bo2 = w.pos();
      if (bytesOrNtlm && bytesOrNtlm.t) { var SB = w.open('Security Blob: ', 'smb2.security_blob', bo2, true); var mt = encNTLM(w, bytesOrNtlm, r); SB.l = 'Security Blob: ' + hexStr(w.a.slice(bo2, bo2 + 12)) + '…'; SB.v = new Uint8Array(w.a.slice(bo2)); w.close(SB); return mt; }
      var n = bytesOrNtlm || 0; if (!n) return null; var b = [0x60, 0x82, (n - 4) >> 8, (n - 4) & 255].concat(rbytes(r, n - 4)); w.raw(b); w.add('Security Blob: ' + hexStr(b, 12), 'smb2.security_blob', bo2, n, new Uint8Array(b)); return null;
    }
    var file = d.file || '', mtype = null;
    switch (d.cmd) {
      case 'negotiate':
        if (!resp) {
          var dl = d.dialects || [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
          ss(36); w.add('Dialect count: ' + dl.length, 'smb2.dialect_count', w.u16le(dl.length), 2, dl.length);
          w.add('Security mode: 0x01, Signing enabled', null, w.u16le(1), 2); w.u16le(0);
          w.add('Capabilities: 0x0000007f', null, w.u32le(0x7f), 4);
          w.add('Client Guid: ' + guidOf(rbytes(r, 16)), null, w.raw(rbytes(r, 16)), 16); w.zero(8);
          var DL = w.open('Dialects', null, w.pos()); dl.forEach(function (x) { w.add('Dialect: ' + DIAL[x] + ' (0x' + hex(x, 4) + ')', 'smb2.dialect', w.u16le(x), 2, x); }); w.close(DL);
          info = 'Negotiate Protocol Request';
        } else {
          var dia = d.dialect || 0x0311;
          ss(65); w.add('Security mode: 0x01, Signing enabled', null, w.u16le(1), 2);
          w.add('Dialect: ' + DIAL[dia] + ' (0x' + hex(dia, 4) + ')', 'smb2.dialect', w.u16le(dia), 2, dia); w.u16le(0);
          w.add('Server Guid: ' + guidOf(rbytes(r, 16)), null, w.raw(rbytes(r, 16)), 16);
          w.add('Capabilities: 0x0000002f', null, w.u32le(0x2f), 4);
          w.add('Max Transaction Size: 8388608', null, w.u32le(8388608), 4); w.add('Max Read Size: 8388608', null, w.u32le(8388608), 4); w.add('Max Write Size: 8388608', null, w.u32le(8388608), 4);
          w.add('Current Time: ' + fmtLong(ctx.t || 0), null, w.u64le(fileTime(ctx.t || 0)), 8); w.add('Boot Time: No time specified (0)', null, w.u64le(0), 8);
          w.u16le(0x80); w.u16le(74); w.u32le(0);
          blob(74);
          info = 'Negotiate Protocol Response';
        }
        break;
      case 'session_setup':
        if (!resp) {
          ss(25); w.add('Flags: 0', null, w.u8(0), 1); w.add('Security mode: 0x01, Signing enabled', null, w.u8(1), 1);
          w.add('Capabilities: 0x00000001', null, w.u32le(1), 4); w.add('Channel: None (0x00000000)', null, w.u32le(0), 4);
          var lp = w.pos(); w.u16le(0x58); w.u16le(0); w.add('Previous Session Id: 0x0000000000000000', null, w.u64le(0), 8);
          var b0 = w.pos(); mtype = blob(d.ntlm || d.blob || 1650); w.set16le(lp + 2, w.pos() - b0);
          if (d.ntlm && d.ntlm.t === 3) { w.add('[Account: ' + d.ntlm.user + ']', 'smb2.acct', b0, 0, d.ntlm.user, 'g'); w.add('[Domain: ' + (d.ntlm.dom || 'KESTREL') + ']', 'smb2.domain', b0, 0, d.ntlm.dom || 'KESTREL', 'g'); w.add('[Host: ' + d.ntlm.host + ']', 'smb2.host', b0, 0, d.ntlm.host, 'g'); }
          info = 'Session Setup Request' + (mtype ? ', ' + mtype + (d.ntlm.t === 3 ? ', User: ' + (d.ntlm.dom || 'KESTREL') + '\\' + d.ntlm.user : '') : '');
        } else {
          ss(9); w.add('Session Flags: 0x0000', null, w.u16le(0), 2);
          var lp2 = w.pos(); w.u16le(0x48); w.u16le(0);
          var b1 = w.pos(); mtype = d.ntlm ? blob(d.ntlm) : (d.blob ? blob(d.blob) : (w.raw([0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00]), w.add('Security Blob: a1073005a0030a0100', 'smb2.security_blob', b1, 9, new Uint8Array([0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00])), null));
          w.set16le(lp2 + 2, w.pos() - b1);
          info = 'Session Setup Response' + (st ? ', Error: ' + NTS[st] : '') + (mtype ? ', ' + mtype : '');
        }
        if (mtype) protos.push('ntlmssp');
        break;
      case 'tree_connect':
        if (!resp) {
          ss(9); w.add('Flags: 0x0000', null, w.u16le(0), 2);
          var pth = d.path || d.tree || '', pb = u16arr(pth);
          w.add('Blob Offset: 0x00000048', null, w.u16le(0x48), 2); w.add('Blob Length: ' + pb.length, null, w.u16le(pb.length), 2);
          w.add('Tree: ' + pth, 'smb2.tree', w.raw(pb), pb.length, pth);
          info = 'Tree Connect Request Tree: ' + pth;
        } else {
          var stp = d.share === 'pipe' ? 2 : 1;
          ss(16); w.add('Share Type: ' + (stp === 2 ? 'Named pipe' : 'Physical disk') + ' (0x0' + stp + ')', 'smb2.share_type', w.u8(stp), 1, stp); w.u8(0);
          w.add('Share flags: 0x00000000', null, w.u32le(0), 4); w.add('Share Capabilities: 0x00000000', null, w.u32le(0), 4);
          w.add('Maximal Access: 0x001f01ff', null, w.u32le(0x001f01ff), 4);
          info = 'Tree Connect Response' + (st ? ', Error: ' + NTS[st] : '');
        }
        break;
      case 'create':
        if (!resp) {
          ss(57); w.u8(0); w.add('Oplock: No oplock (0x00)', null, w.u8(0), 1); w.add('Impersonation level: Impersonation (2)', null, w.u32le(2), 4);
          w.zero(16); w.add('Access Mask: 0x' + hex(d.access || 0x0012019f, 8), null, w.u32le(d.access || 0x0012019f), 4);
          w.add('File Attributes: 0x00000080', null, w.u32le(0x80), 4); w.add('Share Access: 0x00000007, Read, Write, Delete', null, w.u32le(7), 4);
          var disp = d.disp || 1; w.add('Disposition: ' + (disp === 5 ? 'Overwrite if (overwrite existing else create it) (5)' : 'Open (if file exists open it, else fail) (1)'), null, w.u32le(disp), 4);
          w.add('Create Options: 0x00000044', null, w.u32le(0x44), 4);
          var fb = u16arr(file); w.add('Blob Offset: 0x00000078', null, w.u16le(0x78), 2); w.add('Blob Length: ' + fb.length, null, w.u16le(fb.length), 2); w.u32le(0); w.u32le(0);
          w.add('Filename: ' + file, 'smb2.filename', w.raw(fb), fb.length, file);
          info = 'Create Request File: ' + file;
        } else {
          ss(89); w.add('Oplock: No oplock (0x00)', null, w.u8(0), 1); w.u8(0);
          var act = d.action || 1; w.add('Create Action: ' + (act === 2 ? 'The file was created' : 'The file existed and was opened') + ' (' + act + ')', 'smb2.create.action', w.u32le(act), 4, act);
          var ft = fileTime(ctx.t || 0); ['Create', 'Last Access', 'Last Write', 'Last Change'].forEach(function (nm) { w.add(nm + ': ' + fmtLong(ctx.t || 0), null, w.u64le(ft), 8); });
          var eof = d.eof || 0; w.add('Allocation Size: ' + eof, null, w.u64le(eof), 8); w.add('End Of File: ' + eof, 'smb2.end_of_file', w.u64le(eof), 8, eof);
          w.add('File Attributes: 0x00000080', null, w.u32le(0x80), 4); w.u32le(0);
          fid(); w.u32le(0); w.u32le(0);
          info = 'Create Response' + (st ? ', Error: ' + NTS[st] : ' File: ' + file);
        }
        break;
      case 'close':
        if (!resp) { ss(24); w.add('Close Flags: 0x0000', null, w.u16le(0), 2); w.u32le(0); fid(); info = 'Close Request File: ' + file; }
        else { ss(60); w.add('Close Flags: 0x0000', null, w.u16le(0), 2); w.u32le(0); w.zero(52); info = 'Close Response'; }
        break;
      case 'write': case 'read': case 'ioctl':
        var isW = d.cmd === 'write', isR = d.cmd === 'read', isI = d.cmd === 'ioctl', carry = (isW && !resp) || (isR && resp) || isI, dlen = 0, dataOff;
        if (isW && !resp) { ss(49); dataOff = w.u16le(0x70); var lenO = w.u32le(0); var offv = d.off || 0; var LNode = w.add('', 'smb2.write_length', lenO, 4, 0); w.add('File Offset: ' + offv, 'smb2.file_offset', w.u64le(offv), 8, offv); fid(); w.zero(16); }
        else if (isW) { ss(17); w.u16le(0); w.add('Write Count: ' + (d.len || 0), null, w.u32le(d.len || 0), 4); w.add('Write Remaining: 0', null, w.u32le(0), 4); w.zero(4); info = 'Write Response'; }
        else if (isR && !resp) { ss(49); w.u8(0x50); w.u8(0); var rl = d.len || 1024; w.add('Read Length: ' + rl, 'smb2.read_length', w.u32le(rl), 4, rl); var ro = d.off || 0; w.add('File Offset: ' + ro, 'smb2.file_offset', w.u64le(ro), 8, ro); fid(); w.add('Min Count: 0', null, w.u32le(0), 4); w.zero(13); info = 'Read Request Len:' + rl + ' Off:' + ro + ' File: ' + file; }
        else if (isR) { ss(17); w.u8(0x50); w.u8(0); var lenO2 = w.u32le(0); var RLn = w.add('', null, lenO2, 4); w.add('Read Remaining: 0', null, w.u32le(0), 4); w.u32le(0); }
        else if (!resp) { ss(57); w.u16le(0); w.add('Function: FSCTL_PIPE_TRANSCEIVE (0x0011c017)', 'smb2.ioctl.function', w.u32le(0x0011c017), 4, 0x0011c017); fid(); var inO = w.pos(); w.u32le(0x78); w.u32le(0); w.u32le(0); w.u32le(0x78); w.u32le(0); w.u32le(1024); w.add('Flags: 0x00000001', null, w.u32le(1), 4); w.u32le(0); }
        else { ss(49); w.u16le(0); w.add('Function: FSCTL_PIPE_TRANSCEIVE (0x0011c017)', 'smb2.ioctl.function', w.u32le(0x0011c017), 4, 0x0011c017); fid(); w.u32le(0x70); w.u32le(0); var outO = w.pos(); w.u32le(0x70); w.u32le(0); w.u32le(0); w.u32le(0); }
        w.close(B);
        if (carry) {
          var ds = w.pos();
          if (d.rpc) {
            w.close(S, ds);
            var R = encRPC(w, d.rpc, r); dlen = w.pos() - ds; proto = R.proto; protos = protos.concat(R.protos);
            info = (isW ? 'Write Request Len:' + dlen + ' Off:' + (d.off || 0) + ' File: ' + file : isR ? 'Read Response' : 'Ioctl ' + (resp ? 'Response' : 'Request') + ' FSCTL_PIPE_TRANSCEIVE File: ' + file) + '; ' + R.info;
            S.n = w.pos() - S.o;
          } else {
            dlen = d.len || 0;
            var dspec = d.data || { gen: 'random', size: dlen, seed: seed };
            tail = { t: 'body', b: dspec, base: d.off || 0 }; bo = ds;
            w.add((isW ? 'Write Data' : 'Read Data') + ' (' + dlen + ' bytes)', isW ? 'smb2.write_data' : 'smb2.read_data', ds, dlen, { R: [ds, dlen] });
            w.close(S, ds + dlen);
            info = isW ? 'Write Request Len:' + dlen + ' Off:' + (d.off || 0) + ' File: ' + file : 'Read Response';
          }
          if (isW && !resp) { w.set32le(lenO, dlen); LNode.l = 'Write Length: ' + dlen; LNode.v = dlen; }
          if (isR && resp) { w.set32le(lenO2, dlen); RLn.l = 'Read Length: ' + dlen; }
          if (isI && !resp) w.set32le(inO + 4, dlen);
          if (isI && resp) w.set32le(outO + 4, dlen);
          len = ds + dlen;
          w.set24(1, len - 4); NBL.l = 'Length: ' + (len - 4); NBL.v = len - 4;
          return { w: w, info: info, proto: proto, protos: protos, tail: tail, len: len, bo: bo };
        }
        w.close(S);
        len = w.pos(); w.set24(1, len - 4); NBL.l = 'Length: ' + (len - 4); NBL.v = len - 4;
        return { w: w, info: info, proto: proto, protos: protos, len: len };
      case 'tree_disconnect': case 'logoff':
        ss(4); w.u16le(0); info = cname + (resp ? ' Response' : ' Request');
        break;
    }
    w.close(B); w.close(S);
    len = w.pos(); w.set24(1, len - 4); NBL.l = 'Length: ' + (len - 4); NBL.v = len - 4;
    return { w: w, info: info, proto: proto, protos: protos, len: len };
  }

  var ICMPT = { 0: 'Echo (ping) reply', 3: 'Destination unreachable', 8: 'Echo (ping) request', 11: 'Time-to-live exceeded' };
  function encICMP(d) {
    var w = new Enc(), type = d.type != null ? d.type : 8, code = d.code || 0, id = d.id != null ? d.id : 1, sq = d.seq != null ? d.seq : 1;
    var data = d.data != null ? strBytes(d.data) : strBytes('abcdefghijklmnopqrstuvwabcdefghi');
    var P = w.open('Internet Control Message Protocol', 'icmp', 0);
    w.add('Type: ' + type + ' (' + (ICMPT[type] || 'Unknown') + ')', 'icmp.type', w.u8(type), 1, type);
    w.add('Code: ' + code, 'icmp.code', w.u8(code), 1, code);
    var co = w.u16(0), CK = w.add('', 'icmp.checksum', co, 2, 0);
    var swap = function (v) { return ((v & 255) << 8) | (v >>> 8); };
    w.add('Identifier (BE): ' + id + ' (0x' + hex(id, 4) + ')', 'icmp.ident', w.u16(id), 2, id);
    w.add('Identifier (LE): ' + swap(id) + ' (0x' + hex(swap(id), 4) + ')', 'icmp.ident_le', 4, 2, swap(id));
    w.add('Sequence Number (BE): ' + sq + ' (0x' + hex(sq, 4) + ')', 'icmp.seq', w.u16(sq), 2, sq);
    w.add('Sequence Number (LE): ' + swap(sq) + ' (0x' + hex(swap(sq), 4) + ')', 'icmp.seq_le', 6, 2, swap(sq));
    var dofs = w.raw(data);
    w.close(P);
    var D = w.open('Data (' + data.length + ' bytes)', 'data', dofs);
    w.add('Data: ' + hexStr(data, 48), 'data.data', dofs, data.length, new Uint8Array(data));
    w.add('[Length: ' + data.length + ']', 'data.len', dofs, data.length, data.length, 'g');
    w.close(D);
    P.n = w.pos();
    var c = (~csum(w.a, 0, w.a.length)) & 0xffff; w.set16(co, c); CK.l = 'Checksum: 0x' + hex(c, 4) + ' [correct]'; CK.v = c;
    w.add('[Checksum Status: Good]', null, co, 2);
    return { w: w, info: (ICMPT[type] || 'ICMP') + '  id=0x' + hex(id, 4) + ', seq=' + sq + '/' + swap(sq), proto: 'ICMP', protos: ['icmp', 'data'] };
  }
  function encData(b, n, seed) {
    var w = new Enc(), len = b ? b.length : n, prev = b || randRange(seed, 0, Math.min(24, len));
    var D = w.open('Data (' + len + ' bytes)', 'data', 0);
    if (b) w.raw(b);
    w.add('Data: ' + hexStr(prev, 24) + (!b && len > 24 ? '…' : ''), 'data.data', 0, len, { R: [0, len] });
    w.add('[Length: ' + len + ']', 'data.len', 0, len, len, 'g');
    w.close(D, len);
    return { w: w, info: null, proto: null, protos: ['data'], tail: b ? null : { t: 'rand', s: seed }, len: len };
  }

  function encBody(b) {
    var w = new Enc(), len = bodyLen(b), lit = typeof b === 'string' || b.gen === 'text';
    var D = w.open('Data (' + len + ' bytes)', 'data', 0);
    if (lit) w.raw(typeof b === 'string' ? strBytes(b) : bodyHead(b));
    w.add('Data: ' + hexStr(bodyRange(b, 0, Math.min(24, len)), 24) + (len > 24 ? '…' : ''), 'data.data', 0, len, { R: [0, len] });
    w.add('[Length: ' + len + ']', 'data.len', 0, len, len, 'g');
    w.close(D, len);
    return { w: w, info: null, proto: null, protos: ['data'], tail: lit ? null : { t: 'body', b: b, base: 0 }, len: len, bo: 0 };
  }
  var FTPR = { 110: 'Restart marker reply', 120: 'Service ready in nnn minutes', 125: 'Data connection already open; transfer starting', 150: 'File status okay; about to open data connection', 200: 'Command okay', 202: 'Command not implemented, superfluous at this site', 211: 'System status, or system help reply', 212: 'Directory status', 213: 'File status', 214: 'Help message', 215: 'NAME system type', 220: 'Service ready for new user', 221: 'Service closing control connection', 225: 'Data connection open; no transfer in progress', 226: 'Closing data connection', 227: 'Entering Passive Mode', 229: 'Entering Extended Passive Mode', 230: 'User logged in, proceed', 250: 'Requested file action okay, completed', 257: 'PATHNAME created', 331: 'User name okay, need password', 332: 'Need account for login', 350: 'Requested file action pending further information', 421: 'Service not available, closing control connection', 425: 'Can\'t open data connection', 426: 'Connection closed; transfer aborted', 450: 'Requested file action not taken', 451: 'Requested action aborted: local error in processing', 452: 'Requested action not taken. Insufficient storage space in system', 500: 'Syntax error, command unrecognized', 501: 'Syntax error in parameters or arguments', 502: 'Command not implemented', 503: 'Bad sequence of commands', 504: 'Command not implemented for that parameter', 530: 'Not logged in', 532: 'Need account for storing files', 550: 'Requested action not taken: File unavailable', 551: 'Requested action aborted: page type unknown', 552: 'Requested file action aborted: Exceeded storage allocation', 553: 'Requested action not taken: File name not allowed' };
  function encFTP(text, req) {
    var w = new Enc(), P = w.open('File Transfer Protocol (FTP)', 'ftp', 0), info = [];
    (String(text).match(/[^\n]*\n|[^\n]+$/g) || []).forEach(function (ln) {
      var o = w.str(ln), body = ln.replace(/\r?\n$/, ''), L = w.open(ln.replace(/\r/g, '\\r').replace(/\n/g, '\\n'), null, o);
      if (req) {
        var sp = body.indexOf(' '), cmd = sp < 0 ? body : body.slice(0, sp), arg = sp < 0 ? '' : body.slice(sp + 1);
        w.add('Request command: ' + cmd, 'ftp.request.command', o, cmd.length, cmd);
        if (sp >= 0) w.add('Request arg: ' + arg, 'ftp.request.arg', o + sp + 1, arg.length, arg);
        info.push('Request: ' + body);
      } else {
        var mm = /^(\d{3})[ -]?(.*)$/.exec(body), code = mm ? +mm[1] : 0, rarg = mm ? mm[2] : body;
        if (mm) w.add('Response code: ' + (FTPR[code] || 'Unknown') + ' (' + code + ')', 'ftp.response.code', o, 3, code);
        if (rarg) w.add('Response arg: ' + rarg, 'ftp.response.arg', o + body.length - rarg.length, rarg.length, rarg);
        var pm = code === 227 && /\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)/.exec(rarg);
        if (pm) {
          var po = o + body.indexOf('(') + 1, ipt = pm.slice(1, 5).join(','), ipn = ipNum(pm.slice(1, 5).join('.')), port = (+pm[5]) * 256 + (+pm[6]);
          w.add('Passive IP address: ' + ipStr(ipn), 'ftp.passive.ip', po, ipt.length, ipn);
          w.add('Passive port: ' + port, 'ftp.passive.port', po + ipt.length + 1, pm[5].length + pm[6].length + 1, port);
        }
        info.push('Response: ' + body);
      }
      w.close(L, o + ln.length);
    });
    w.add('', req ? 'ftp.request' : 'ftp.response', 0, w.pos(), 1, 'h');
    w.close(P);
    return { w: w, info: info.join(' '), proto: 'FTP', protos: ['ftp'] };
  }

  function encodeMsg(m, seed, ctx) {
    if (m.dns) return encDNS(m.dns);
    if (m.http) return encHTTP(m.http, seed, ctx);
    if (m.tls) return encTLS(m.tls, seed, ctx);
    if (m.smb2) return encSMB2(m.smb2, seed, ctx);
    if (m.icmp) return encICMP(m.icmp);
    if (m.text != null && ctx && ctx.ftp) return encFTP(m.text, m.d ? m.d !== 's' : ctx.ftp === 'c');
    if (m.data != null) return encBody(m.data);
    if (m.text != null) return encData(strBytes(m.text), 0, seed);
    if (m.len) return encData(null, m.len, seed);
    return null;
  }
  function makePDU(m, seed, ctx) {
    var e = encodeMsg(m, seed, ctx); if (!e) return null;
    var head = e.w.bytes(), pdu = { m: m, s: seed, ctx: ctx, head: head, len: e.len != null ? Math.max(e.len, head.length) : head.length, tail: e.tail || null, info: e.info, proto: e.proto, protos: e.protos, bo: e.bo != null ? e.bo : head.length, cap: 0 };
    pdu.fv = fvOf(e.w.root.c, pdu);
    return pdu;
  }
  function pduTree(pdu) { return encodeMsg(pdu.m, pdu.s, pdu.ctx).w.root.c; }
  function pduBytes(pdu, off, n) {
    var out = new Uint8Array(Math.max(0, n)), h = pdu.head, hl = h.length, i = 0;
    for (; i < n && off + i < hl; i++) out[i] = h[off + i];
    if (i < n && pdu.tail) out.set(tailRange(pdu, off + i, n - i), i);
    return out;
  }
  function tailRange(pdu, s, m) {
    var T = pdu.tail;
    if (T.t === 'rand') return randRange(T.s, s, m);
    if (T.t === 'body') return bodyRange(T.b, T.base + s - pdu.bo, m);
    if (T.t === 'tlsapp') {
      var out = randRange(T.s, s, m), RL = 16413;
      for (var rr = Math.floor(s / RL); rr * RL < s + m; rr++) {
        var ro = rr * RL, rl = Math.max(1, Math.min(RL, pdu.len - ro) - 5), hb = [23, 3, 3, (rl >>> 8) & 255, rl & 255];
        for (var k = 0; k < 5; k++) { var j = ro + k; if (j >= s && j < s + m) out[j - s] = hb[k]; }
      }
      return out;
    }
    return new Uint8Array(m);
  }

  var EPC = {};
  function ep(s) {
    if (EPC[s]) return EPC[s];
    var m = /^(\d+\.\d+\.\d+\.\d+)(?::(\d+))?$/.exec(String(s).trim());
    if (!m || !isFinite(ipNum(m[1]))) throw new Error('Bad endpoint "' + s + '" (use ip or ip:port)');
    return (EPC[s] = { ip: m[1], n: ipNum(m[1]), port: m[2] ? +m[2] : 0 });
  }
  function parseFlags(s) { if (typeof s === 'number') return s; var f = 0; String(s || '').toUpperCase().split('').forEach(function (c) { f |= { F: 1, S: 2, R: 4, P: 8, A: 16, U: 32, E: 64, C: 128 }[c] || 0; }); return f; }
  function flagNames(f) { var n = []; if (f & 1) n.push('FIN'); if (f & 2) n.push('SYN'); if (f & 4) n.push('RST'); if (f & 8) n.push('PSH'); if (f & 16) n.push('ACK'); if (f & 32) n.push('URG'); if (f & 64) n.push('ECE'); if (f & 128) n.push('CWR'); return n.join(', ') || '<None>'; }
  function flagStr(f) { var c = ['C', 'E', 'U', 'A', 'P', 'R', 'S', 'F'], s = '····'; for (var i = 0; i < 8; i++) s += (f >>> (7 - i)) & 1 ? c[i] : '·'; return s; }
  function adjKind(m, ctx) { if (m.len != null && !m.dns && !m.http && !m.tls && !m.smb2) return 'len'; if (m.tls && m.tls.app != null) return 'app'; if (m.smb2 && m.smb2.cmd === 'encrypted') return 'smb'; if (m.tls && m.tls.hs === 'sh' && isV13(m.tls.v || ctx.v)) return 'enc'; return null; }
  function getLen(m, k) { return k === 'len' ? m.len : k === 'app' ? m.tls.app : k === 'smb' ? (m.smb2.len || 200) : (m.tls.enc || 2400); }
  function setLen(m, k, v) { var c = clone(m); if (k === 'len') c.len = v; else if (k === 'smb') { c.smb2 = clone(m.smb2); c.smb2.len = v; } else { c.tls = clone(m.tls); c.tls[k === 'app' ? 'app' : 'enc'] = v; } return c; }
  function tlsMsgs(T) {
    var m = [{ d: 'c', tls: { hs: 'ch', sni: T.sni, alpn: T.alpn } }, { d: 's', tls: { hs: 'sh', cn: T.cn, self: T.self, san: T.san, issuer: T.issuer, enc: T.enc, cs: T.cs, certSeed: T.certSeed, nb: T.nb } }, { d: 'c', tls: { hs: 'cf' } }];
    if (!isV13(T.v)) m.push({ d: 's', tls: { hs: 'sf' } });
    m.push({ d: 'c', tls: { app: T.req || 517 }, span: T.span }, { d: 's', tls: { app: T.resp || 1460 }, span: T.sspan });
    return m;
  }

  function expandSession(S, base, out, idx, D) {
    var c = ep(S.c), s = ep(S.sv), t0 = base + (+S.t || 0), priv = isPriv(c.n) && isPriv(s.n);
    var rtt = S.rtt != null ? +S.rtt : (priv ? 0.0006 : 0.018 + (fnv(s.ip) % 40) / 1000);
    var mss = S.mss || 1460, cap = S.cap != null ? +S.cap : D.cap, seed = mix(D.seed, idx + 1), sub = 0, scan = !!S.scan;
    var ctx = { v: S.v || (S.tls && S.tls.v) || '1.2', t: t0, sni: S.tls && S.tls.sni, ftp: s.port === 21 }, W = [1026, 2053];
    function P(t, dir, fl, x) { var p = { t: t, s: dir ? s : c, d: dir ? c : s, pr: 6, fl: fl, ord: idx, sub: sub++ }; if (x) for (var k in x) p[k] = x[k]; out.push(p); return p; }
    var open = S.open || 'hs', so = scan ? 'mss' : 'full', cw = scan ? 1024 : 64240, i;
    if (open === 's0') { var n = S.syns || 2, tt = 0, step = 1; for (i = 0; i < n; i++) { P(t0 + tt, 0, 2, { opt: so, win: cw, retrans: i > 0 }); tt += step; step *= 2; } return; }
    if (open === 'rej') { P(t0, 0, 2, { opt: so, win: cw }); P(t0 + rtt, 1, 20, { win: 0 }); return; }
    var cur = t0;
    if (open === 'hs') { P(t0, 0, 2, { opt: so, win: cw }); P(t0 + rtt, 1, 18, { opt: so, win: 65535 }); P(t0 + rtt + 0.00005, 0, 16, { win: W[0] }); cur = t0 + rtt + 0.00005; }
    var msgs = S.x ? S.x.slice() : (S.tls ? tlsMsgs(S.tls) : []), E = [];
    if (!ctx.sni) msgs.forEach(function (m) { if (m.tls && m.tls.sni && !ctx.sni) ctx.sni = m.tls.sni; });
    function enc(j) { E[j] = makePDU(msgs[j], mix(seed, j + 7), ctx); }
    for (i = 0; i < msgs.length; i++) enc(i);
    if (S.bytes) {
      for (var dir = 0; dir < 2; dir++) {
        var target = S.bytes[dir]; if (target == null) continue;
        var sum = 0, cand = [];
        for (i = 0; i < msgs.length; i++) { if ((msgs[i].d === 's' ? 1 : 0) !== dir || !E[i]) continue; sum += E[i].len; if (adjKind(msgs[i], ctx)) cand.push(i); }
        var diff = target - sum;
        if (!diff) continue;
        if (!cand.length) { if (diff > 0) { msgs.push({ d: dir ? 's' : 'c', len: diff }); enc(msgs.length - 1); } continue; }
        for (var k = cand.length - 1; k >= 0 && diff; k--) {
          var j = cand[k], kind = adjKind(msgs[j], ctx), cl = getLen(msgs[j], kind), nl = diff > 0 ? cl + diff : Math.max(kind === 'enc' ? 64 : 22, cl + diff);
          if (nl === cl) continue;
          msgs[j] = setLen(msgs[j], kind, nl); enc(j); diff -= nl - cl;
        }
      }
    }
    var plan = [], prev = -1, lastMsg = [-1, -1];
    for (i = 0; i < msgs.length; i++) {
      var m = msgs[i], pdu = E[i]; if (!pdu) continue;
      var d = m.d === 's' ? 1 : 0, gap = m.dt != null ? +m.dt : (prev < 0 ? 0.0004 : d !== prev ? (d ? rtt : 0.0009) : 0.0002);
      var tm = m.at != null ? t0 + (+m.at) : cur + gap, L = pdu.len, nseg = Math.max(1, Math.ceil(L / mss)), sp = m.span ? m.span / nseg : (priv ? 0.00009 : 0.0011);
      plan.push({ tm: tm, d: d, pdu: pdu, L: L, nseg: nseg, sp: sp });
      lastMsg[d] = plan.length - 1;
      cur = Math.max(cur, tm + (nseg - 1) * sp); prev = d;
    }
    var cum = [0, 0], drop = [0, 0];
    plan.forEach(function (g, gi) {
      var kim = 0, nx = plan[gi + 1];
      for (var q = 0; q < g.nseg; q++) {
        var n = Math.min(mss, g.L - q * mss), last = q === g.nseg - 1, isEnd = last && gi === lastMsg[g.d];
        var keep = !cap || cum[g.d] < cap || isEnd;
        cum[g.d] += n;
        if (!keep) { drop[g.d] += n; continue; }
        kim++;
        var t = g.tm + q * g.sp;
        P(t, g.d, last ? 24 : 16, { pl: { pdu: g.pdu, off: q * mss, n: n }, skip: drop[g.d], win: W[g.d] });
        drop[g.d] = 0;
        var soon = last && nx && nx.d !== g.d && nx.tm - t < 0.25;
        if ((kim % 2 === 0 && !last) || (last && !soon)) P(t + (g.d ? 0.00015 : rtt), 1 - g.d, 16, { win: W[1 - g.d] });
      }
    });
    var cls = S.close || 'fin', tc = Math.max(cur + 0.0008 + (plan.length && !plan[plan.length - 1].d ? rtt : 0), S.dur != null ? t0 + (+S.dur) - (cls === 'fin' || cls === 'fins' ? rtt : 0) : 0);
    if (cls === 'fin') { P(tc, 0, 17, { win: W[0] }); P(tc + rtt, 1, 17, { win: W[1] }); P(tc + rtt + 0.00005, 0, 16, { win: W[0] }); }
    else if (cls === 'fins') { P(tc, 1, 17, { win: W[1] }); P(tc + 0.0002, 0, 17, { win: W[0] }); P(tc + 0.0002 + rtt, 1, 16, { win: W[1] }); }
    else if (cls === 'rst') P(tc, 0, 4, { win: 0 });
    else if (cls === 'rsta') P(tc, 0, 20, { win: 0 });
    else if (cls === 'rsts') P(tc, 1, 20, { win: 0 });
  }
  function whole(pdu) { return pdu ? { pdu: pdu, off: 0, n: pdu.len } : null; }
  function expandDns(S, base, out, idx, D) {
    var c = ep(S.c), s = ep(S.sv), t0 = base + (+S.t || 0), q = S.dns, rtt = S.rtt != null ? +S.rtt : 0.0012 + (idx % 17) / 1000;
    var id = q.id != null ? q.id : mix(D.seed, idx) & 0xffff, ctx = { t: t0 };
    out.push({ t: t0, s: c, d: s, pr: 17, ord: idx, sub: 0, pl: whole(makePDU({ dns: { id: id, q: q.q, qt: q.qt } }, mix(D.seed, idx), ctx)) });
    if (!S.nr) out.push({ t: t0 + rtt, s: s, d: c, pr: 17, ord: idx, sub: 1, pl: whole(makePDU({ dns: { id: id, q: q.q, qt: q.qt, r: 1, an: q.an || [], rc: q.rc || 0, ttl: q.ttl } }, mix(D.seed, idx + 0x7fff), ctx)) });
  }
  function rawPkt(R, base, out, idx, D) {
    var s = ep(R.s), d = ep(R.d), pr = R.p === 'udp' ? 17 : (R.p === 'icmp' || R.icmp) ? 1 : (R.p === 'tcp' || R.f != null) ? 6 : R.dns ? 17 : 6;
    var p = { t: base + (+R.t || 0), s: s, d: d, pr: pr, ord: idx, sub: 0, fl: pr === 6 ? parseFlags(R.f || 'A') : 0, win: R.win, opt: R.opt, retrans: R.retrans, skip: R.skip || 0, ttl: R.ttl };
    var pdu = makePDU(R, mix(D.seed, idx), { v: R.v || '1.2', t: p.t, sni: R.tls && R.tls.sni, ftp: d.port === 21 ? 'c' : s.port === 21 ? 's' : null });
    if (pdu) p.pl = whole(pdu);
    if (pr === 6 && (p.fl & 2) && p.opt == null) p.opt = 'full';
    out.push(p);
  }
  function macOf(n) { return '02:4b:' + ipArr(n).map(function (x) { return hex(x); }).join(':'); }

  function tcpPass(p, S, M) {
    var a = p.s.ip + ':' + p.s.port, b = p.d.ip + ':' + p.d.port, key = a < b ? a + '|' + b : b + '|' + a, st = S[key], synOnly = (p.fl & 18) === 2;
    if (!st || (synOnly && !p.retrans && st.done)) {
      var id = M.tcp.length, h = fnv(key);
      st = S[key] = { id: id, c: a, A: p.s, B: p.d, isn: [mix(h, id), mix(h, id + 99991)], nxt: [null, null], base: [null, null], syn: [0, 0], ws: [-1, -1], t0: p.t, tl: p.t, done: 0, last: [0, 0] };
      M.tcp.push(st);
    }
    var d = a === st.c ? 0 : 1, o = 1 - d, seq;
    p.stream = st.id; p.dir = d; p.trel = p.t - st.t0; p.tdel = p.t - st.tl; st.tl = p.t;
    if (p.fl & 2) {
      seq = st.isn[d]; if (st.syn[d]) p.an = { retrans: 1 };
      st.syn[d] = 1; st.nxt[d] = (seq + 1) >>> 0; if (st.base[d] == null) st.base[d] = seq;
      st.ws[d] = p.opt === 'full' ? 8 : -2;
    } else {
      if (st.nxt[d] == null) { st.nxt[d] = st.isn[d]; st.base[d] = (st.isn[d] - 1) >>> 0; }
      if (p.retrans) { seq = st.last[d]; p.an = { retrans: 1 }; }
      else { if (p.skip) { st.nxt[d] = (st.nxt[d] + p.skip) >>> 0; p.an = { lost: 1, skip: p.skip }; } seq = st.nxt[d]; st.nxt[d] = (seq + p.plen + (p.fl & 1 ? 1 : 0)) >>> 0; }
    }
    st.last[d] = seq;
    var ack = 0;
    if (p.fl & 16) { if (st.nxt[o] == null) { st.nxt[o] = st.isn[o]; st.base[o] = (st.isn[o] - 1) >>> 0; } ack = st.nxt[o]; }
    p.seq = seq >>> 0; p.ack = ack >>> 0; p.rseq = (seq - st.base[d]) >>> 0; p.rack = p.fl & 16 ? ((ack - st.base[o]) >>> 0) : 0;
    p.rnxt = (p.rseq + p.plen + (p.fl & 3 ? 1 : 0)) >>> 0;
    if (p.win == null) p.win = p.fl & 4 ? 0 : (p.fl & 2) ? (d ? 65535 : 64240) : (d ? 2053 : 1026);
    if (p.fl & 2) { p.wsf = null; p.wsz = p.win; }
    else { var f = st.syn[0] && st.syn[1] ? (st.ws[0] >= 0 && st.ws[1] >= 0 ? 1 << st.ws[d] : -2) : -1; p.wsf = f; p.wsz = f > 0 ? p.win * f : p.win; }
    if (p.fl & 5) st.done = 1;
  }
  function udpPass(p, S, M) {
    var a = p.s.ip + ':' + p.s.port, b = p.d.ip + ':' + p.d.port, key = a < b ? a + '|' + b : b + '|' + a, st = S[key];
    if (!st) { st = S[key] = { id: M.udp.length, c: a, A: p.s, B: p.d, t0: p.t, tl: p.t }; M.udp.push(st); }
    p.stream = st.id; p.dir = a === st.c ? 0 : 1; p.trel = p.t - st.t0; p.tdel = p.t - st.tl; st.tl = p.t;
  }
  function lk(p, k, v) { (p.lk || (p.lk = {}))[k] = v; }
  function tcpSum(p) {
    var s = p.sp + ARW + p.dp + ' [' + flagNames(p.fl) + '] Seq=' + p.rseq + (p.fl & 16 ? ' Ack=' + p.rack : '') + ' Win=' + p.wsz + ' Len=' + p.plen;
    if (p.fl & 2) s += p.opt === 'mss' ? ' MSS=1460' : p.opt === 'none' ? '' : ' MSS=1460 WS=256 SACK_PERM';
    return s;
  }
  function protosOf(p) {
    var a = ['eth', 'ethertype', 'ip'];
    if (p.pr === 6) a.push('tcp'); else if (p.pr === 17) a.push('udp');
    if (p.plen && p.fd) a.push('ftp-data');
    else if (p.pl && p.pl.off === 0) a = a.concat(p.pl.pdu.protos);
    else if (p.plen && rawData(p)) a.push('data');
    return a.join(':');
  }
  function rawData(p) { var u = p.pl && p.pl.pdu; return !!u && !u.proto && u.protos.length === 1 && u.protos[0] === 'data'; }
  function wholeSeg(p) { return !!p.fd || rawData(p); }
  function ftpData(raw) {
    var pasv = {}, last = {};
    raw.forEach(function (p) {
      if (p.pr !== 6) return;
      var fv = p.pl && p.pl.off === 0 && p.pl.pdu.fv;
      if (fv && fv.ftp) {
        if (fv['ftp.passive.port']) last[p.stream] = pasv[ipStr(fv['ftp.passive.ip'][0]) + ':' + fv['ftp.passive.port'][0]] = { 'ftp-data.setup-frame': p.no, 'ftp-data.setup-method': 'PASV' };
        var cmd = fv['ftp.request.command'] && fv['ftp.request.command'][0], e = last[p.stream];
        if (e && cmd && /^(STOR|STOU|APPE|RETR|LIST|NLST|MLSD)$/i.test(cmd) && !e['ftp-data.command']) { e['ftp-data.command'] = cmd + (fv['ftp.request.arg'] ? ' ' + fv['ftp.request.arg'][0] : ''); e['ftp-data.command-frame'] = p.no; }
        return;
      }
      var hit = pasv[p.dst + ':' + p.dp] || pasv[p.src + ':' + p.sp];
      if (hit && hit['ftp-data.setup-frame'] < p.no) p.fd = hit;
    });
  }

  function build(sc) {
    var t0 = Date.now(), base = Date.parse(sc.start || '2027-01-11T00:00:00Z') / 1000; if (!isFinite(base)) base = 0;
    var raw = [], D = { cap: sc.cutoff || 0, seed: fnv(sc.id || sc.title || 'kestrel') };
    (sc.packets || []).forEach(function (it, i) {
      if (it.sv && it.dns) expandDns(it, base, raw, i, D);
      else if (it.sv) expandSession(it, base, raw, i, D);
      else rawPkt(it, base, raw, i, D);
    });
    raw.sort(function (a, b) { return a.t - b.t || a.ord - b.ord || a.sub - b.sub; });
    var M = { sc: sc, pk: raw, t0: raw.length ? raw[0].t : base, tcp: [], udp: [], marks: {}, names: {} };
    var tcpS = {}, udpS = {}, ipid = {}, hosts = sc.hosts || {}, gw = sc.gateway || '02:4b:fe:00:00:01';
    for (var i = 0; i < raw.length; i++) {
      var p = raw[i]; p.no = i + 1; p.dt = i ? p.t - raw[i - 1].t : 0;
      p.src = p.s.ip; p.dst = p.d.ip; p.sn = p.s.n; p.dn = p.d.n; p.sp = p.s.port; p.dp = p.d.port;
      var hs = hosts[p.src] || {}, hd = hosts[p.dst] || {};
      if (!p.ttl) p.ttl = hs.ttl || (isPriv(p.sn) ? 128 : 64 - (fnv(p.src) % 14));
      p.smac = hs.mac || (isPriv(p.sn) ? macOf(p.sn) : gw); p.dmac = hd.mac || (isPriv(p.dn) ? macOf(p.dn) : gw);
      var id = ipid[p.src]; if (id == null) id = fnv(p.src + '#id') & 0xffff; p.ipid = id; ipid[p.src] = (id + 1) & 0xffff;
      p.plen = p.pl ? p.pl.n : 0;
      if (p.pl) { var u = p.pl.pdu; u.cap += p.plen; if (p.pl.off === 0) u.first = p.no; u.last = p.no; }
      if (p.pr === 6) tcpPass(p, tcpS, M); else if (p.pr === 17) udpPass(p, udpS, M);
      p.thl = p.pr === 6 ? 20 + (p.fl & 2 ? (p.opt === 'mss' ? 4 : p.opt === 'none' ? 0 : 12) : 0) : p.pr === 17 ? 8 : 0;
      p.iplen = 20 + p.thl + p.plen; var fl = 14 + p.iplen; p.pad = fl < 60 ? 60 - fl : 0; p.len = fl + p.pad;
    }
    M.t1 = raw.length ? raw[raw.length - 1].t : M.t0;
    var dq = {}, hq = {}, iq = {};
    raw.forEach(function (p) {
      if (!p.pl || p.pl.off !== 0) return;
      var fv = p.pl.pdu.fv;
      if (fv.dns) {
        var resp = fv['dns.flags.response'][0], key = (resp ? p.dst + ':' + p.dp + '>' + p.src : p.src + ':' + p.sp + '>' + p.dst) + '#' + fv['dns.id'][0];
        if (!resp) dq[key] = p;
        else { var q = dq[key]; if (q) { lk(q, 'dns.response_in', p.no); lk(p, 'dns.response_to', q.no); lk(p, 'dns.time', p.t - q.t); delete dq[key]; } }
        if (resp && fv['dns.a']) { var nm = fv['dns.qry.name'][0]; fv['dns.a'].forEach(function (a) { if (!M.names[ipStr(a)]) M.names[ipStr(a)] = nm; }); }
      }
      if (fv['http.request']) (hq[p.stream] || (hq[p.stream] = [])).push(p);
      else if (fv['http.response']) { var arr = hq[p.stream], rq = arr && arr.shift(); if (rq) { lk(rq, 'http.response_in', p.no); lk(p, 'http.request_in', rq.no); lk(p, 'http.time', p.t - rq.t); var rf = rq.pl.pdu.fv; lk(p, 'http.response_for.uri', rf['http.request.full_uri'][0]); p.req = rq; } }
      if (fv.icmp) {
        var ty = fv['icmp.type'][0], ik = fv['icmp.ident'][0] + ':' + fv['icmp.seq'][0];
        if (ty === 8) iq[p.src + '>' + p.dst + '#' + ik] = p;
        else if (ty === 0) { var rq2 = iq[p.dst + '>' + p.src + '#' + ik]; if (rq2) { lk(rq2, 'icmp.resp_in', p.no); lk(p, 'icmp.resp_to', rq2.no); lk(p, 'icmp.resptime', (p.t - rq2.t) * 1000); } }
      }
    });
    ftpData(raw);
    Object.keys(hosts).forEach(function (ip) { if (hosts[ip].name) M.names[ip] = hosts[ip].name; });
    raw.forEach(function (p) {
      var pre = p.an ? (p.an.retrans ? '[TCP Retransmission] ' : p.an.lost ? '[TCP Previous segment not captured] ' : '') : '', u = p.pl && p.pl.pdu;
      if (p.fd && p.plen) { p.proto = 'FTP-DATA'; p.info = pre + 'FTP Data: ' + p.plen + ' bytes (' + p.fd['ftp-data.setup-method'] + ')' + (p.fd['ftp-data.command'] ? ' (' + p.fd['ftp-data.command'] + ')' : ''); }
      else if (u && p.pl.off === 0 && u.proto) {
        p.proto = u.proto; p.info = pre + u.info;
        if (p.pr === 1) p.info += ', ttl=' + p.ttl + (p.lk && p.lk['icmp.resp_in'] ? ' (reply in ' + p.lk['icmp.resp_in'] + ')' : p.lk && p.lk['icmp.resp_to'] ? ' (request in ' + p.lk['icmp.resp_to'] + ')' : ' (no response found!)');
      } else if (p.pr === 6) { p.proto = 'TCP'; p.info = pre + tcpSum(p) + (u && p.pl.off > 0 && u.proto ? ' [TCP segment of a reassembled PDU]' : ''); }
      else if (p.pr === 17) { p.proto = 'UDP'; p.info = p.sp + ARW + p.dp + ' Len=' + p.plen; }
      else { p.proto = 'IPv4'; p.info = ''; }
    });
    M.objects = buildObjects(M);
    M.colorRules = COLOR_RULES.map(function (r) { return { name: r[0], f: r[1], cls: r[2], fn: compile(r[1]).test }; });
    raw.forEach(function (p) { for (var k = 0; k < M.colorRules.length; k++) if (M.colorRules[k].fn(p, M)) { p.cr = k; return; } p.cr = -1; });
    M.buildMs = Date.now() - t0;
    return M;
  }

  function buildObjects(M) {
    var http = [], smb = [], smbBy = {}, ftp = [], ftpBy = {};
    M.pk.forEach(function (p) {
      if (p.fd && p.plen) {
        var fo = ftpBy[p.stream], cm = p.fd['ftp-data.command'] || '';
        if (!fo) { var ts = M.tcp[p.stream]; fo = ftpBy[p.stream] = { kind: 'ftp', no: p.no, first: p.no, host: ts.B.ip, ct: 'FTP file', size: 0, name: cm.replace(/^\S+\s*/, '').split('/').pop() || cm, uri: cm, body: p.pl.pdu.m.data != null ? p.pl.pdu.m.data : null, captured: 0, client: ts.A.ip, server: ts.B.ip }; ftp.push(fo); }
        fo.captured += p.plen; fo.size = Math.max(fo.size, p.rnxt - 1 - (p.fl & 3 ? 1 : 0)); fo.no = p.no;
      }
      if (!p.pl || p.pl.off !== 0) return;
      var u = p.pl.pdu, fv = u.fv;
      if (fv['http.response'] && u.m.http && u.m.http.body != null) {
        var rq = p.req, uri = rq ? rq.pl.pdu.fv['http.request.uri'][0] : '', host = rq ? rq.pl.pdu.fv['http.host'][0] : p.src;
        var path = uri.split('?')[0], name = decodeURIComponent(path.slice(path.lastIndexOf('/') + 1)) || '%2f', b = u.m.http.body, size = bodyLen(b);
        http.push({ kind: 'http', no: u.last || p.no, first: p.no, host: host, ct: u.m.http.ct || '', size: size, name: name, uri: uri, body: b, captured: Math.max(0, Math.min(size, u.cap - u.bo)), declared: typeof b === 'object' ? b.sha256 : null, client: p.dst, server: p.src });
      }
      if (fv.smb2 && u.m.smb2 && u.m.smb2.cmd === 'write' && !u.m.smb2.r && !u.m.smb2.rpc) {
        var sd = u.m.smb2, key = p.stream + '|' + sd.file, o = smbBy[key];
        if (!o) { o = smbBy[key] = { kind: 'smb', no: p.no, first: p.no, host: sd.tree || ('\\\\' + p.dst), ct: 'FILE', size: 0, name: sd.file, uri: (sd.tree || '') + '\\' + sd.file, body: sd.data, captured: 0, declared: sd.data && sd.data.sha256, client: p.src, server: p.dst }; smb.push(o); }
        o.size = Math.max(o.size, (sd.off || 0) + (sd.len || 0)); o.captured += Math.max(0, Math.min(sd.len || 0, u.cap - u.bo)); o.no = u.last || p.no;
      }
    });
    return { http: http, smb: smb, ftp: ftp };
  }
  function objectBytes(o, max) { var n = Math.min(o.size, max == null ? o.size : max); return o.body == null ? new Uint8Array(0) : (typeof o.body === 'string' ? strBytes(o.body.slice(0, n)) : bodyRange(o.body, 0, n)); }
  function objectHash(o) {
    if (o.sha256 !== undefined) return o.sha256;
    if (o.captured < o.size || o.body == null) return (o.sha256 = null);
    if (o.declared) return (o.sha256 = o.declared);
    return (o.sha256 = sha256(objectBytes(o)));
  }

  function macArr(s) { return s.split(':').map(function (x) { return parseInt(x, 16); }); }
  function frameBytes(p) {
    var b = new Uint8Array(p.len);
    b.set(macArr(p.dmac), 0); b.set(macArr(p.smac), 6); b[12] = 8; b[13] = 0;
    b.set([0x45, 0, p.iplen >>> 8, p.iplen & 255, p.ipid >>> 8, p.ipid & 255, 0x40, 0, p.ttl, p.pr, 0, 0].concat(ipArr(p.sn), ipArr(p.dn)), 14);
    var ic = (~csum(b, 14, 20)) & 0xffff; b[24] = ic >>> 8; b[25] = ic & 255;
    var o = 34;
    if (p.pr === 6) {
      b.set([p.sp >>> 8, p.sp & 255, p.dp >>> 8, p.dp & 255, (p.seq >>> 24) & 255, (p.seq >>> 16) & 255, (p.seq >>> 8) & 255, p.seq & 255, (p.ack >>> 24) & 255, (p.ack >>> 16) & 255, (p.ack >>> 8) & 255, p.ack & 255, (p.thl / 4) << 4, p.fl, (p.win >>> 8) & 255, p.win & 255, 0, 0, 0, 0], o);
      if (p.thl === 32) b.set([2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2], o + 20); else if (p.thl === 24) b.set([2, 4, 5, 0xb4], o + 20);
    } else if (p.pr === 17) { var ul = 8 + p.plen; b.set([p.sp >>> 8, p.sp & 255, p.dp >>> 8, p.dp & 255, ul >>> 8, ul & 255, 0, 0], o); }
    if (p.pl) b.set(pduBytes(p.pl.pdu, p.pl.off, p.pl.n), o + p.thl);
    if (p.pr === 6 || p.pr === 17) {
      var tl = p.thl + p.plen, ps = csum(b, 26, 8) + p.pr + tl, cs = (~csum(b, o, tl, ps)) & 0xffff;
      if (p.pr === 17 && cs === 0) cs = 0xffff;
      b[o + (p.pr === 6 ? 16 : 6)] = cs >>> 8; b[o + (p.pr === 6 ? 17 : 7)] = cs & 255;
    }
    return b;
  }

  function dissect(p, M) {
    var bytes = frameBytes(p), w = new Enc(), L = p.len, rule = M.colorRules && p.cr >= 0 ? M.colorRules[p.cr] : null, prev = M.pk[p.no - 2];
    var F = w.open('Frame ' + p.no + ': ' + L + ' bytes on wire (' + L * 8 + ' bits), ' + L + ' bytes captured (' + L * 8 + ' bits)', 'frame', 0);
    w.add('Encapsulation type: Ethernet (1)', 'frame.encap_type', 0, 0, 1);
    w.add('Arrival Time: ' + fmtLong(p.t), 'frame.time', 0, 0, p.t);
    w.add('Epoch Arrival Time: ' + fmtEpoch(p.t) + '000', 'frame.time_epoch', 0, 0, p.t);
    w.add('[Time delta from previous captured frame: ' + fmtSec(p.dt) + ' seconds]', 'frame.time_delta', 0, 0, p.dt, 'g');
    w.add('[Time since reference or first frame: ' + fmtSec(p.t - M.t0) + ' seconds]', 'frame.time_relative', 0, 0, p.t - M.t0, 'g');
    w.add('Frame Number: ' + p.no, 'frame.number', 0, 0, p.no);
    w.add('Frame Length: ' + L + ' bytes (' + L * 8 + ' bits)', 'frame.len', 0, 0, L);
    w.add('Capture Length: ' + L + ' bytes (' + L * 8 + ' bits)', 'frame.cap_len', 0, 0, L);
    w.add('[Frame is marked: ' + (M.marks[p.no] ? 'True' : 'False') + ']', 'frame.marked', 0, 0, M.marks[p.no] ? 1 : 0, 'g');
    w.add('[Protocols in frame: ' + protosOf(p) + ']', 'frame.protocols', 0, 0, protosOf(p), 'g');
    if (rule) { w.add('[Coloring Rule Name: ' + rule.name + ']', 'frame.coloring_rule.name', 0, 0, rule.name, 'g'); w.add('[Coloring Rule String: ' + rule.f + ']', 'frame.coloring_rule.string', 0, 0, rule.f, 'g'); }
    w.close(F, L);
    var E = w.open('Ethernet II, Src: ' + p.smac + ', Dst: ' + p.dmac, 'eth', 0);
    var Dn = w.open('Destination: ' + p.dmac, 'eth.dst', 0, p.dmac); w.add('Address: ' + p.dmac, 'eth.addr', 0, 6, p.dmac); w.close(Dn, 6);
    var Sn = w.open('Source: ' + p.smac, 'eth.src', 6, p.smac); w.add('Address: ' + p.smac, 'eth.addr', 6, 6, p.smac); w.close(Sn, 12);
    w.add('Type: IPv4 (0x0800)', 'eth.type', 12, 2, 0x0800);
    if (p.pad) w.add('Padding: ' + hexStr(new Uint8Array(p.pad)), 'eth.padding', L - p.pad, p.pad, new Uint8Array(p.pad));
    w.close(E, 14); E.n = 14;
    var ipc = (bytes[24] << 8) | bytes[25], PRN = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };
    var I = w.open('Internet Protocol Version 4, Src: ' + p.src + ', Dst: ' + p.dst, 'ip', 14);
    w.add('0100 .... = Version: 4', 'ip.version', 14, 1, 4);
    w.add('.... 0101 = Header Length: 20 bytes (5)', 'ip.hdr_len', 14, 1, 20);
    var DS = w.open('Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)', 'ip.dsfield', 15, 0);
    w.add('0000 00.. = Differentiated Services Codepoint: Default (0)', 'ip.dsfield.dscp', 15, 1, 0);
    w.add('.... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)', 'ip.dsfield.ecn', 15, 1, 0);
    w.close(DS, 16);
    w.add('Total Length: ' + p.iplen, 'ip.len', 16, 2, p.iplen);
    w.add('Identification: 0x' + hex(p.ipid, 4) + ' (' + p.ipid + ')', 'ip.id', 18, 2, p.ipid);
    var IF = w.open('010. .... = Flags: 0x2, Don\'t fragment', 'ip.flags', 20, 2);
    w.add('0... .... = Reserved bit: Not set', 'ip.flags.rb', 20, 1, 0);
    w.add('.1.. .... = Don\'t fragment: Set', 'ip.flags.df', 20, 1, 1);
    w.add('..0. .... = More fragments: Not set', 'ip.flags.mf', 20, 1, 0);
    w.close(IF, 21);
    w.add('...0 0000 0000 0000 = Fragment Offset: 0', 'ip.frag_offset', 20, 2, 0);
    w.add('Time to Live: ' + p.ttl, 'ip.ttl', 22, 1, p.ttl);
    w.add('Protocol: ' + (PRN[p.pr] || 'Unknown') + ' (' + p.pr + ')', 'ip.proto', 23, 1, p.pr);
    w.add('Header Checksum: 0x' + hex(ipc, 4) + ' [validation disabled]', 'ip.checksum', 24, 2, ipc);
    w.add('[Header checksum status: Unverified]', 'ip.checksum.status', 24, 2, 2, 'g');
    w.add('Source Address: ' + p.src, 'ip.src', 26, 4, p.sn);
    w.add('Destination Address: ' + p.dst, 'ip.dst', 30, 4, p.dn);
    w.add('', 'ip.addr', 26, 4, p.sn, 'h'); w.add('', 'ip.addr', 30, 4, p.dn, 'h');
    w.close(I, 34);
    var po = 34 + p.thl, T;
    if (p.pr === 6) {
      var tck = (bytes[50] << 8) | bytes[51];
      T = w.open('Transmission Control Protocol, Src Port: ' + p.sp + ', Dst Port: ' + p.dp + ', Seq: ' + p.rseq + (p.fl & 16 ? ', Ack: ' + p.rack : '') + ', Len: ' + p.plen, 'tcp', 34);
      w.add('Source Port: ' + p.sp, 'tcp.srcport', 34, 2, p.sp);
      w.add('Destination Port: ' + p.dp, 'tcp.dstport', 36, 2, p.dp);
      w.add('', 'tcp.port', 34, 2, p.sp, 'h'); w.add('', 'tcp.port', 36, 2, p.dp, 'h');
      w.add('[Stream index: ' + p.stream + ']', 'tcp.stream', 34, 0, p.stream, 'g');
      w.add('[TCP Segment Len: ' + p.plen + ']', 'tcp.len', 46, 1, p.plen, 'g');
      w.add('Sequence Number: ' + p.rseq + '    (relative sequence number)', 'tcp.seq', 38, 4, p.rseq);
      w.add('Sequence Number (raw): ' + p.seq, 'tcp.seq_raw', 38, 4, p.seq);
      w.add('[Next Sequence Number: ' + p.rnxt + '    (relative sequence number)]', 'tcp.nxtseq', 38, 0, p.rnxt, 'g');
      if (p.fl & 16) w.add('Acknowledgment Number: ' + p.rack + '    (relative ack number)', 'tcp.ack', 42, 4, p.rack); else w.add('Acknowledgment Number: 0', null, 42, 4);
      w.add('Acknowledgment number (raw): ' + p.ack, 'tcp.ack_raw', 42, 4, p.ack);
      w.add(bitStr(p.thl / 4, 4, 0xf) + ' .... = Header Length: ' + p.thl + ' bytes (' + p.thl / 4 + ')', 'tcp.hdr_len', 46, 1, p.thl);
      var TF = w.open('Flags: 0x' + hex(p.fl, 3) + ' (' + flagNames(p.fl) + ')', 'tcp.flags', 46, p.fl);
      w.add('000. .... .... = Reserved: Not set', 'tcp.flags.res', 46, 2, 0);
      [['tcp.flags.cwr', 128, 'Congestion Window Reduced'], ['tcp.flags.ece', 64, 'ECN-Echo'], ['tcp.flags.urg', 32, 'Urgent'], ['tcp.flags.ack', 16, 'Acknowledgment'], ['tcp.flags.push', 8, 'Push'], ['tcp.flags.reset', 4, 'Reset'], ['tcp.flags.syn', 2, 'Syn'], ['tcp.flags.fin', 1, 'Fin']].forEach(function (x) {
        var on = p.fl & x[1] ? 1 : 0; w.add(bitStr(p.fl, 12, x[1]) + ' = ' + x[2] + ': ' + (on ? 'Set' : 'Not set'), x[0], 46, 2, on);
      });
      w.add('[TCP Flags: ' + flagStr(p.fl) + ']', 'tcp.flags.str', 46, 2, flagStr(p.fl), 'g');
      w.close(TF, 48);
      w.add('Window: ' + p.win, 'tcp.window_size_value', 48, 2, p.win);
      w.add('[Calculated window size: ' + p.wsz + ']', 'tcp.window_size', 48, 2, p.wsz, 'g');
      if (p.wsf != null) w.add('[Window size scaling factor: ' + p.wsf + (p.wsf === -1 ? ' (unknown)' : p.wsf === -2 ? ' (no window scaling used)' : '') + ']', 'tcp.window_size_scalefactor', 48, 2, p.wsf, 'g');
      w.add('Checksum: 0x' + hex(tck, 4) + ' [unverified]', 'tcp.checksum', 50, 2, tck);
      w.add('[Checksum Status: Unverified]', 'tcp.checksum.status', 50, 2, 2, 'g');
      w.add('Urgent Pointer: 0', 'tcp.urgent_pointer', 52, 2, 0);
      if (p.thl > 20) {
        var full = p.thl === 32, OP = w.open('Options: (' + (p.thl - 20) + ' bytes), Maximum segment size' + (full ? ', No-Operation (NOP), Window scale, No-Operation (NOP), No-Operation (NOP), SACK permitted' : ''), 'tcp.options', 54, new Uint8Array(bytes.subarray(54, 34 + p.thl)));
        var MO = w.open('TCP Option - Maximum segment size: 1460 bytes', null, 54); w.add('Kind: Maximum Segment Size (2)', 'tcp.option_kind', 54, 1, 2); w.add('Length: 4', 'tcp.option_len', 55, 1, 4); w.add('MSS Value: 1460', 'tcp.options.mss_val', 56, 2, 1460); w.close(MO, 58);
        if (full) {
          var nop = function (o) { var N = w.open('TCP Option - No-Operation (NOP)', 'tcp.options.nop', o, true); w.add('Kind: No-Operation (1)', 'tcp.option_kind', o, 1, 1); w.close(N, o + 1); };
          nop(58);
          var WS = w.open('TCP Option - Window scale: 8 (multiply by 256)', null, 59); w.add('Kind: Window Scale (3)', 'tcp.option_kind', 59, 1, 3); w.add('Length: 3', 'tcp.option_len', 60, 1, 3); w.add('Shift count: 8', 'tcp.options.wscale.shift', 61, 1, 8); w.add('[Multiplier: 256]', 'tcp.options.wscale.multiplier', 61, 1, 256, 'g'); w.close(WS, 62);
          nop(62); nop(63);
          var SP = w.open('TCP Option - SACK permitted', 'tcp.options.sack_perm', 64, true); w.add('Kind: SACK Permitted (4)', 'tcp.option_kind', 64, 1, 4); w.add('Length: 2', 'tcp.option_len', 65, 1, 2); w.close(SP, 66);
        }
        w.close(OP, 34 + p.thl);
      }
      var TS = w.open('[Timestamps]', null, 34);
      w.add('[Time since first frame in this TCP stream: ' + fmtSec(p.trel) + ' seconds]', 'tcp.time_relative', 34, 0, p.trel, 'g');
      w.add('[Time since previous frame in this TCP stream: ' + fmtSec(p.tdel) + ' seconds]', 'tcp.time_delta', 34, 0, p.tdel, 'g');
      w.close(TS, 34);
      if (p.an) {
        var AN = w.open('[SEQ/ACK analysis]', 'tcp.analysis', 34);
        var AF = w.open('[TCP Analysis Flags]', 'tcp.analysis.flags', 34);
        if (p.an.retrans) w.add('[Expert Info (Note/Sequence): This frame is a (suspected) retransmission]', 'tcp.analysis.retransmission', 34, 0, true, 'g');
        if (p.an.lost) w.add('[Expert Info (Warning/Sequence): Previous segment(s) not captured (common at capture start). ' + commas(p.an.skip) + ' bytes are missing before this segment]', 'tcp.analysis.lost_segment', 34, 0, true, 'g');
        w.close(AF, 34); w.close(AN, 34);
      }
      if (p.plen) {
        if (p.pl.off === 0 || wholeSeg(p)) w.add('TCP payload (' + p.plen + ' bytes)', 'tcp.payload', po, p.plen, new Uint8Array(bytes.subarray(po, po + p.plen)));
        else w.add('TCP segment data (' + p.plen + ' bytes)', 'tcp.segment_data', po, p.plen, new Uint8Array(bytes.subarray(po, po + p.plen)));
      }
      w.close(T, po);
    } else if (p.pr === 17) {
      var uck = (bytes[40] << 8) | bytes[41];
      T = w.open('User Datagram Protocol, Src Port: ' + p.sp + ', Dst Port: ' + p.dp, 'udp', 34);
      w.add('Source Port: ' + p.sp, 'udp.srcport', 34, 2, p.sp);
      w.add('Destination Port: ' + p.dp, 'udp.dstport', 36, 2, p.dp);
      w.add('', 'udp.port', 34, 2, p.sp, 'h'); w.add('', 'udp.port', 36, 2, p.dp, 'h');
      w.add('Length: ' + (8 + p.plen), 'udp.length', 38, 2, 8 + p.plen);
      w.add('Checksum: 0x' + hex(uck, 4) + ' [unverified]', 'udp.checksum', 40, 2, uck);
      w.add('[Checksum Status: Unverified]', 'udp.checksum.status', 40, 2, 2, 'g');
      w.add('[Stream index: ' + p.stream + ']', 'udp.stream', 34, 0, p.stream, 'g');
      var US = w.open('[Timestamps]', null, 34);
      w.add('[Time since first frame: ' + fmtSec(p.trel) + ' seconds]', 'udp.time_relative', 34, 0, p.trel, 'g');
      w.add('[Time since previous frame: ' + fmtSec(p.tdel) + ' seconds]', 'udp.time_delta', 34, 0, p.tdel, 'g');
      w.close(US, 34);
      if (p.plen) w.add('UDP payload (' + p.plen + ' bytes)', 'udp.payload', 42, p.plen, new Uint8Array(bytes.subarray(42, 42 + p.plen)));
      w.close(T, 42);
    }
    if (p.plen && wholeSeg(p)) {
      var seg = new Uint8Array(bytes.subarray(po, po + p.plen));
      if (p.fd) {
        var FD = w.open('FTP Data (' + p.plen + ' bytes data)', 'ftp-data', po);
        w.add('[Setup frame: ' + p.fd['ftp-data.setup-frame'] + ']', 'ftp-data.setup-frame', po, 0, p.fd['ftp-data.setup-frame'], 'g');
        w.add('[Setup method: ' + p.fd['ftp-data.setup-method'] + ']', 'ftp-data.setup-method', po, 0, p.fd['ftp-data.setup-method'], 'g');
        if (p.fd['ftp-data.command']) { w.add('[Command: ' + p.fd['ftp-data.command'] + ']', 'ftp-data.command', po, 0, p.fd['ftp-data.command'], 'g'); w.add('Command frame: ' + p.fd['ftp-data.command-frame'], 'ftp-data.command-frame', po, 0, p.fd['ftp-data.command-frame'], 'g'); }
        w.add('Data: ' + hexStr(seg, 24), null, po, p.plen);
        w.close(FD, po + p.plen);
      } else {
        var DD = w.open('Data (' + p.plen + ' bytes)', 'data', po);
        w.add('Data: ' + hexStr(seg, 24), 'data.data', po, p.plen, seg);
        w.add('[Length: ' + p.plen + ']', 'data.len', po, p.plen, p.plen, 'g');
        w.close(DD, po + p.plen);
      }
    }
    var nodes = w.root.c;
    if (p.pl && p.pl.off === 0 && !wholeSeg(p)) {
      var app = pduTree(p.pl.pdu);
      (function bind(list) { list.forEach(function (x) { if (x.v && x.v.R) x.v = rangeThunk(p.pl.pdu, x.v.R[0], x.v.R[1]); if (x.c) bind(x.c); }); })(app);
      shiftTree(app, po);
      var gen = { 'dns.response_in': '[Response In: %]', 'dns.response_to': '[Request In: %]', 'dns.time': '[Time: % seconds]', 'http.response_in': '[Response in frame: %]', 'http.request_in': '[Request in frame: %]', 'http.time': '[Time since request: % seconds]', 'http.response_for.uri': '[Request URI: %]', 'icmp.resp_in': '[Response frame: %]', 'icmp.resp_to': '[Request frame: %]', 'icmp.resptime': '[Response time: % ms]' };
      if (p.lk) Object.keys(p.lk).forEach(function (k) {
        var top = k.split('.')[0], tgt = null; app.forEach(function (x) { if (x.a === top) tgt = x; });
        if (!tgt) return; var v = p.lk[k];
        tgt.c.push({ l: gen[k].replace('%', typeof v === 'number' && k.indexOf('time') >= 0 ? (k === 'icmp.resptime' ? v.toFixed(3) : fmtSec(v)) : v), a: k, o: tgt.o, n: 0, v: v, g: 1 });
      });
      nodes = nodes.concat(app);
    }
    return { bytes: bytes, tree: nodes };
  }
  function flatVals(nodes, f, out) { for (var i = 0; i < nodes.length; i++) { var x = nodes[i]; if (x.a === f && x.v !== undefined) out.push(x.v); if (x.c) flatVals(x.c, f, out); } return out; }

  var FIELDS = {}, TYN = { P: 'Label', B: 'Boolean', U: 'Unsigned integer', D: 'Floating point (seconds or ms)', T: 'Date and time (UTC)', I: 'IPv4 address', E: 'Ethernet (MAC) address', S: 'Character string', Y: 'Byte sequence' };
  [
    'frame|P|Frame', 'frame.number|U|Frame Number', 'frame.len|U|Frame length on the wire', 'frame.cap_len|U|Frame length stored into the capture file', 'frame.time|T|Arrival Time', 'frame.time_epoch|D|Epoch Arrival Time', 'frame.time_delta|D|Time delta from previous captured frame', 'frame.time_relative|D|Time since reference or first frame', 'frame.marked|B|Frame is marked', 'frame.protocols|S|Protocols in frame', 'frame.encap_type|U|Encapsulation type', 'frame.coloring_rule.name|S|Coloring Rule Name', 'frame.coloring_rule.string|S|Coloring Rule String',
    'eth|P|Ethernet', 'eth.dst|E|Destination', 'eth.src|E|Source', 'eth.addr|E|Address', 'eth.type|U|Type', 'eth.padding|Y|Padding',
    'ip|P|Internet Protocol Version 4', 'ip.version|U|Version', 'ip.hdr_len|U|Header Length', 'ip.dsfield|U|Differentiated Services Field', 'ip.dsfield.dscp|U|Differentiated Services Codepoint', 'ip.dsfield.ecn|U|Explicit Congestion Notification', 'ip.len|U|Total Length', 'ip.id|U|Identification', 'ip.flags|U|Flags', 'ip.flags.rb|B|Reserved bit', 'ip.flags.df|B|Don\'t fragment', 'ip.flags.mf|B|More fragments', 'ip.frag_offset|U|Fragment Offset', 'ip.ttl|U|Time to Live', 'ip.proto|U|Protocol', 'ip.checksum|U|Header Checksum', 'ip.checksum.status|U|Header checksum status', 'ip.src|I|Source Address', 'ip.dst|I|Destination Address', 'ip.addr|I|Source or Destination Address',
    'tcp|P|Transmission Control Protocol', 'tcp.srcport|U|Source Port', 'tcp.dstport|U|Destination Port', 'tcp.port|U|Source or Destination Port', 'tcp.stream|U|Stream index', 'tcp.len|U|TCP Segment Len', 'tcp.seq|U|Sequence Number (relative)', 'tcp.seq_raw|U|Sequence Number (raw)', 'tcp.nxtseq|U|Next Sequence Number', 'tcp.ack|U|Acknowledgment Number (relative)', 'tcp.ack_raw|U|Acknowledgment number (raw)', 'tcp.hdr_len|U|Header Length', 'tcp.flags|U|Flags', 'tcp.flags.res|B|Reserved', 'tcp.flags.cwr|B|Congestion Window Reduced', 'tcp.flags.ece|B|ECN-Echo', 'tcp.flags.urg|B|Urgent', 'tcp.flags.ack|B|Acknowledgment', 'tcp.flags.push|B|Push', 'tcp.flags.reset|B|Reset', 'tcp.flags.syn|B|Syn', 'tcp.flags.fin|B|Fin', 'tcp.flags.str|S|TCP Flags', 'tcp.window_size_value|U|Window', 'tcp.window_size|U|Calculated window size', 'tcp.window_size_scalefactor|D|Window size scaling factor', 'tcp.checksum|U|Checksum', 'tcp.checksum.status|U|Checksum Status', 'tcp.urgent_pointer|U|Urgent Pointer', 'tcp.options|Y|TCP Options', 'tcp.option_kind|U|Kind', 'tcp.option_len|U|Length', 'tcp.options.mss_val|U|MSS Value', 'tcp.options.nop|P|TCP Option - No-Operation (NOP)', 'tcp.options.wscale.shift|U|Shift count', 'tcp.options.wscale.multiplier|U|Multiplier', 'tcp.options.sack_perm|P|TCP Option - SACK permitted', 'tcp.analysis|P|SEQ/ACK analysis', 'tcp.analysis.flags|P|TCP Analysis Flags', 'tcp.analysis.retransmission|P|Retransmission', 'tcp.analysis.lost_segment|P|Previous segment(s) not captured', 'tcp.time_relative|D|Time since first frame in this TCP stream', 'tcp.time_delta|D|Time since previous frame in this TCP stream', 'tcp.payload|Y|TCP payload', 'tcp.segment_data|Y|TCP segment data',
    'udp|P|User Datagram Protocol', 'udp.srcport|U|Source Port', 'udp.dstport|U|Destination Port', 'udp.port|U|Source or Destination Port', 'udp.length|U|Length', 'udp.checksum|U|Checksum', 'udp.checksum.status|U|Checksum Status', 'udp.stream|U|Stream index', 'udp.payload|Y|Payload', 'udp.time_relative|D|Time since first frame', 'udp.time_delta|D|Time since previous frame',
    'icmp|P|Internet Control Message Protocol', 'icmp.type|U|Type', 'icmp.code|U|Code', 'icmp.checksum|U|Checksum', 'icmp.ident|U|Identifier (BE)', 'icmp.ident_le|U|Identifier (LE)', 'icmp.seq|U|Sequence Number (BE)', 'icmp.seq_le|U|Sequence Number (LE)', 'icmp.resp_in|U|Response frame', 'icmp.resp_to|U|Request frame', 'icmp.resptime|D|Response time (ms)',
    'data|P|Data', 'data.data|Y|Data', 'data.len|U|Length',
    'dns|P|Domain Name System', 'dns.id|U|Transaction ID', 'dns.flags|U|Flags', 'dns.flags.response|B|Response', 'dns.flags.opcode|U|Opcode', 'dns.flags.authoritative|B|Authoritative', 'dns.flags.truncated|B|Truncated', 'dns.flags.recdesired|B|Recursion desired', 'dns.flags.recavail|B|Recursion available', 'dns.flags.z|B|Z', 'dns.flags.rcode|U|Reply code', 'dns.count.queries|U|Questions', 'dns.count.answers|U|Answer RRs', 'dns.count.auth_rr|U|Authority RRs', 'dns.count.add_rr|U|Additional RRs', 'dns.qry.name|S|Name', 'dns.qry.name.len|U|Name Length', 'dns.count.labels|U|Label Count', 'dns.qry.type|U|Type', 'dns.qry.class|U|Class', 'dns.resp.name|S|Name', 'dns.resp.type|U|Type', 'dns.resp.class|U|Class', 'dns.resp.ttl|U|Time to live', 'dns.resp.len|U|Data length', 'dns.a|I|Address', 'dns.cname|S|CNAME', 'dns.txt|S|TXT', 'dns.response_in|U|Response In', 'dns.response_to|U|Request In', 'dns.time|D|Time',
    'http|P|Hypertext Transfer Protocol', 'http.request|B|Request', 'http.response|B|Response', 'http.request.method|S|Request Method', 'http.request.uri|S|Request URI', 'http.request.version|S|Request Version', 'http.request.line|S|Request line', 'http.request.full_uri|S|Full request URI', 'http.host|S|Host', 'http.user_agent|S|User-Agent', 'http.accept|S|Accept', 'http.accept_encoding|S|Accept Encoding', 'http.accept_language|S|Accept-Language', 'http.connection|S|Connection', 'http.referer|S|Referer', 'http.cookie|S|Cookie', 'http.response.version|S|Response Version', 'http.response.code|U|Status Code', 'http.response.code.desc|S|Status Code Description', 'http.response.phrase|S|Response Phrase', 'http.response.line|S|Response line', 'http.content_type|S|Content-Type', 'http.content_length_header|S|Content-Length', 'http.content_length|U|Content length', 'http.server|S|Server', 'http.date|S|Date', 'http.location|S|Location', 'http.cache_control|S|Cache-Control', 'http.set_cookie|S|Set-Cookie', 'http.last_modified|S|Last-Modified', 'http.response_in|U|Response in frame', 'http.request_in|U|Request in frame', 'http.time|D|Time since request', 'http.response_for.uri|S|Request URI', 'http.file_data|Y|File Data', 'data-text-lines|P|Line-based text data', 'media|P|Media Type', 'media.type|S|Media type',
    'tls|P|Transport Layer Security', 'tls.record|P|Record Layer', 'tls.record.content_type|U|Content Type', 'tls.record.opaque_type|U|Opaque Type', 'tls.record.version|U|Version', 'tls.record.length|U|Length', 'tls.handshake|P|Handshake Protocol', 'tls.handshake.type|U|Handshake Type', 'tls.handshake.length|U|Length', 'tls.handshake.version|U|Version', 'tls.handshake.random|Y|Random', 'tls.handshake.session_id_length|U|Session ID Length', 'tls.handshake.session_id|Y|Session ID', 'tls.handshake.cipher_suites_length|U|Cipher Suites Length', 'tls.handshake.ciphersuites|P|Cipher Suites', 'tls.handshake.ciphersuite|U|Cipher Suite', 'tls.handshake.comp_methods_length|U|Compression Methods Length', 'tls.handshake.comp_method|U|Compression Method', 'tls.handshake.extensions_length|U|Extensions Length', 'tls.handshake.extension.type|U|Type', 'tls.handshake.extension.len|U|Length', 'tls.handshake.extensions_server_name_list_len|U|Server Name list length', 'tls.handshake.extensions_server_name_type|U|Server Name Type', 'tls.handshake.extensions_server_name_len|U|Server Name length', 'tls.handshake.extensions_server_name|S|Server Name', 'tls.handshake.extensions_supported_group|U|Supported Group', 'tls.handshake.extensions_ec_point_format|U|EC point format', 'tls.handshake.sig_hash_alg|U|Signature Algorithm', 'tls.handshake.extensions_alpn_str|S|ALPN Next Protocol', 'tls.handshake.extensions.supported_version|U|Supported Version', 'tls.handshake.extensions_key_share_group|U|Group', 'tls.handshake.extensions_key_share_key_exchange|Y|Key Exchange', 'tls.handshake.certificates_length|U|Certificates Length', 'tls.handshake.certificate_length|U|Certificate Length', 'tls.handshake.certificate|Y|Certificate', 'tls.handshake.server_point|Y|Pubkey', 'tls.handshake.client_point|Y|Pubkey', 'tls.handshake.sig|Y|Signature', 'tls.change_cipher_spec|P|Change Cipher Spec Message', 'tls.app_data|Y|Encrypted Application Data',
    'x509af.serialNumber|Y|serialNumber', 'x509af.algorithm.id|S|Algorithm Id', 'x509af.utcTime|S|utcTime', 'x509sat.uTF8String|S|uTF8String', 'x509ce.dNSName|S|dNSName',
    'nbss|P|NetBIOS Session Service', 'nbss.type|U|Message Type', 'nbss.length|U|Length',
    'smb2|P|SMB2 (Server Message Block Protocol version 2)', 'smb2.protocol_id|U|ProtocolId', 'smb2.header_len|U|Header Length', 'smb2.credit.charge|U|Credit Charge', 'smb2.nt_status|U|NT Status', 'smb2.cmd|U|Command', 'smb2.credits.requested|U|Credits requested', 'smb2.credits.granted|U|Credits granted', 'smb2.flags|U|Flags', 'smb2.flags.response|B|Response', 'smb2.chain_offset|U|Chain Offset', 'smb2.msg_id|U|Message ID', 'smb2.pid|U|Process Id', 'smb2.tid|U|Tree Id', 'smb2.sesid|U|Session Id', 'smb2.signature|Y|Signature', 'smb2.buffer_code|U|StructureSize', 'smb2.dialect|U|Dialect', 'smb2.dialect_count|U|Dialect count', 'smb2.security_blob|Y|Security Blob', 'smb2.tree|S|Tree', 'smb2.share_type|U|Share Type', 'smb2.filename|S|Filename', 'smb2.create.action|U|Create Action', 'smb2.end_of_file|U|End Of File', 'smb2.fid|S|File Id', 'smb2.write_length|U|Write Length', 'smb2.read_length|U|Read Length', 'smb2.file_offset|U|File Offset', 'smb2.write_data|Y|Write Data', 'smb2.read_data|Y|Read Data', 'smb2.ioctl.function|U|Function', 'smb2.acct|S|Account', 'smb2.domain|S|Domain', 'smb2.host|S|Host',
    'ntlmssp|P|NTLM Secure Service Provider', 'ntlmssp.identifier|S|NTLMSSP identifier', 'ntlmssp.messagetype|U|NTLM Message Type', 'ntlmssp.negotiateflags|U|Negotiate Flags', 'ntlmssp.ntlmserverchallenge|Y|NTLM Server Challenge', 'ntlmssp.auth.domain|S|Domain name', 'ntlmssp.auth.username|S|User name', 'ntlmssp.auth.hostname|S|Host name',
    'dcerpc|P|Distributed Computing Environment / Remote Procedure Call (DCE/RPC)', 'dcerpc.ver|U|Version', 'dcerpc.ver_minor|U|Version (minor)', 'dcerpc.pkt_type|U|Packet type', 'dcerpc.cn_flags|U|Packet Flags', 'dcerpc.drep|Y|Data Representation', 'dcerpc.cn_frag_len|U|Frag Length', 'dcerpc.cn_auth_len|U|Auth Length', 'dcerpc.cn_call_id|U|Call ID', 'dcerpc.cn_alloc_hint|U|Alloc hint', 'dcerpc.cn_ctx_id|U|Context ID', 'dcerpc.opnum|U|Opnum', 'dcerpc.cn_bind_to_uuid|S|Interface UUID', 'dcerpc.cn_bind_if_ver|U|Interface Ver', 'dcerpc.cn_max_xmit|U|Max Xmit Frag', 'dcerpc.cn_max_recv|U|Max Recv Frag', 'dcerpc.cn_assoc_group|U|Assoc Group', 'dcerpc.cn_num_ctx_items|U|Num Ctx Items',
    'svcctl|P|Microsoft Service Control', 'svcctl.opnum|U|Operation', 'srvsvc|P|Microsoft Server Service', 'srvsvc.opnum|U|Operation'
  ].forEach(function (s) { var p = s.split('|'); FIELDS[p[0]] = { t: p[1], n: p[2] }; });
  [
    'http.x_forwarded_for|S|X-Forwarded-For', 'http.authorization|S|Authorization', 'http.content_encoding|S|Content-Encoding', 'http.transfer_encoding|S|Transfer-Encoding', 'http.www_authenticate|S|WWW-Authenticate', 'http.upgrade|S|Upgrade',
    'ftp|P|File Transfer Protocol (FTP)', 'ftp.request|B|Request', 'ftp.response|B|Response', 'ftp.request.command|S|Request command', 'ftp.request.arg|S|Request arg', 'ftp.response.code|U|Response code', 'ftp.response.arg|S|Response arg', 'ftp.passive.ip|I|Passive IP address', 'ftp.passive.port|U|Passive port', 'ftp.current-working-directory|S|Current working directory',
    'ftp-data|P|FTP Data', 'ftp-data.setup-frame|U|Setup frame', 'ftp-data.setup-method|S|Setup method', 'ftp-data.command|S|Command', 'ftp-data.command-frame|U|Command frame'
  ].forEach(function (s) { var p = s.split('|'); FIELDS[p[0]] = { t: p[1], n: p[2] }; });
  [
    'arp|P|Address Resolution Protocol', 'arp.opcode|U|Opcode', 'arp.src.hw_mac|E|Sender MAC address', 'arp.src.proto_ipv4|I|Sender IP address', 'arp.dst.hw_mac|E|Target MAC address', 'arp.dst.proto_ipv4|I|Target IP address',
    'ipv6|P|Internet Protocol Version 6', 'ipv6.addr|S|Source or Destination Address', 'ipv6.src|S|Source Address', 'ipv6.dst|S|Destination Address', 'icmpv6|P|Internet Control Message Protocol v6', 'icmpv6.type|U|Type',
    'tcp.analysis.window_update|P|Window update', 'tcp.analysis.keep_alive|P|Keep-Alive', 'tcp.analysis.keep_alive_ack|P|Keep-Alive ACK', 'tcp.analysis.duplicate_ack|P|Duplicate ACK', 'tcp.analysis.zero_window|P|Zero window', 'tcp.analysis.window_full|P|Window full', 'tcp.analysis.out_of_order|P|Out-Of-Order segment', 'tcp.analysis.fast_retransmission|P|Fast retransmission', 'tcp.analysis.ack_lost_segment|P|ACKed segment that wasn\'t captured',
    'smb|P|SMB (Server Message Block Protocol)', 'smb.cmd|U|SMB Command', 'nbns|P|NetBIOS Name Service', 'netbios|P|NetBIOS', 'nbdgm|P|NetBIOS Datagram Service', 'browser|P|Microsoft Windows Browser Protocol', 'llmnr|P|Link-local Multicast Name Resolution', 'mdns|P|Multicast Domain Name System', 'ssdp|P|Simple Service Discovery Protocol',
    'dhcp|P|Dynamic Host Configuration Protocol', 'dhcp.option.hostname|S|Host Name', 'dhcpv6|P|DHCPv6', 'kerberos|P|Kerberos', 'kerberos.CNameString|S|CNameString', 'kerberos.msg_type|U|msg-type', 'ldap|P|Lightweight Directory Access Protocol',
    'ssh|P|SSH Protocol', 'ssh.protocol|S|Protocol', 'telnet|P|Telnet', 'smtp|P|Simple Mail Transfer Protocol', 'smtp.req.command|S|Command', 'smtp.req.parameter|S|Request parameter', 'smtp.response.code|U|Response code', 'imap|P|Internet Message Access Protocol', 'pop|P|Post Office Protocol', 'irc|P|Internet Relay Chat', 'tftp|P|Trivial File Transfer Protocol',
    'ntp|P|Network Time Protocol', 'snmp|P|Simple Network Management Protocol', 'syslog|P|Syslog message', 'radius|P|RADIUS Protocol', 'sip|P|Session Initiation Protocol', 'rtp|P|Real-Time Transport Protocol', 'rdp|P|Remote Desktop Protocol', 'http2|P|HyperText Transfer Protocol 2', 'quic|P|QUIC IETF', 'mysql|P|MySQL Protocol', 'pgsql|P|PostgreSQL', 'tds|P|Tabular Data Stream',
    'mbtcp|P|Modbus/TCP', 'modbus|P|Modbus', 's7comm|P|S7 Communication', 'dnp3|P|Distributed Network Protocol 3.0', 'igmp|P|Internet Group Management Protocol', 'pim|P|Protocol Independent Multicast', 'ospf|P|Open Shortest Path First', 'ospf.msg|U|Message Type', 'eigrp|P|Cisco EIGRP', 'bgp|P|Border Gateway Protocol', 'rip|P|Routing Information Protocol',
    'vrrp|P|Virtual Router Redundancy Protocol', 'carp|P|Common Address Redundancy Protocol', 'hsrp|P|Cisco Hot Standby Router Protocol', 'hsrp.state|U|State', 'glbp|P|Gateway Load Balancing Protocol', 'gvrp|P|GARP VLAN Registration Protocol', 'ismp|P|InterSwitch Message Protocol', 'cdp|P|Cisco Discovery Protocol', 'lldp|P|Link Layer Discovery Protocol', 'stp|P|Spanning Tree Protocol', 'stp.type|U|BPDU Type',
    'sctp|P|Stream Control Transmission Protocol', 'sctp.chunk_type|U|Chunk type', 'gre|P|Generic Routing Encapsulation', 'esp|P|Encapsulating Security Payload', 'vlan|P|802.1Q Virtual LAN', 'vlan.id|U|ID', 'wlan|P|IEEE 802.11 wireless LAN', 'vxlan|P|Virtual eXtensible Local Area Network', 'systemd_journal|P|systemd Journal Export', 'sysdig|P|Sysdig Event'
  ].forEach(function (s) { var p = s.split('|'); FIELDS[p[0]] = { t: p[1], n: p[2], abs: 1 }; });
  var CORE = { frame: 1, eth: 1, ip: 1, tcp: 1, udp: 1 };

  function one(v) { return [v]; }
  function T6(f) { return function (p, M) { return p.pr === 6 ? f(p, M) : undefined; }; }
  function U17(f) { return function (p, M) { return p.pr === 17 ? f(p, M) : undefined; }; }
  function payloadThunk(p) { return function () { return pduBytes(p.pl.pdu, p.pl.off, p.pl.n); }; }
  var FAST = {
    'frame': function () { return [true]; }, 'frame.number': function (p) { return one(p.no); }, 'frame.len': function (p) { return one(p.len); }, 'frame.cap_len': function (p) { return one(p.len); },
    'frame.time': function (p) { return one(p.t); }, 'frame.time_epoch': function (p) { return one(p.t); }, 'frame.time_delta': function (p) { return one(p.dt); }, 'frame.time_relative': function (p, M) { return one(p.t - M.t0); },
    'frame.marked': function (p, M) { return one(M.marks[p.no] ? 1 : 0); }, 'frame.protocols': function (p) { return one(protosOf(p)); }, 'frame.encap_type': function () { return [1]; },
    'frame.coloring_rule.name': function (p, M) { return M.colorRules && p.cr >= 0 ? [M.colorRules[p.cr].name] : undefined; },
    'eth': function () { return [true]; }, 'eth.src': function (p) { return one(p.smac); }, 'eth.dst': function (p) { return one(p.dmac); }, 'eth.addr': function (p) { return [p.dmac, p.smac]; }, 'eth.type': function () { return [0x0800]; },
    'eth.padding': function (p) { return p.pad ? [new Uint8Array(p.pad)] : undefined; },
    'ip': function () { return [true]; }, 'ip.src': function (p) { return one(p.sn); }, 'ip.dst': function (p) { return one(p.dn); }, 'ip.addr': function (p) { return [p.sn, p.dn]; },
    'ip.version': function () { return [4]; }, 'ip.hdr_len': function () { return [20]; }, 'ip.len': function (p) { return one(p.iplen); }, 'ip.id': function (p) { return one(p.ipid); }, 'ip.ttl': function (p) { return one(p.ttl); }, 'ip.proto': function (p) { return one(p.pr); },
    'ip.flags': function () { return [2]; }, 'ip.flags.df': function () { return [1]; }, 'ip.flags.rb': function () { return [0]; }, 'ip.flags.mf': function () { return [0]; }, 'ip.frag_offset': function () { return [0]; },
    'ip.dsfield': function () { return [0]; }, 'ip.dsfield.dscp': function () { return [0]; }, 'ip.dsfield.ecn': function () { return [0]; },
    'tcp': T6(function () { return [true]; }), 'tcp.srcport': T6(function (p) { return one(p.sp); }), 'tcp.dstport': T6(function (p) { return one(p.dp); }), 'tcp.port': T6(function (p) { return [p.sp, p.dp]; }),
    'tcp.stream': T6(function (p) { return one(p.stream); }), 'tcp.len': T6(function (p) { return one(p.plen); }), 'tcp.seq': T6(function (p) { return one(p.rseq); }), 'tcp.seq_raw': T6(function (p) { return one(p.seq); }),
    'tcp.nxtseq': T6(function (p) { return one(p.rnxt); }), 'tcp.ack': T6(function (p) { return p.fl & 16 ? one(p.rack) : undefined; }), 'tcp.ack_raw': T6(function (p) { return one(p.ack); }), 'tcp.hdr_len': T6(function (p) { return one(p.thl); }),
    'tcp.flags': T6(function (p) { return one(p.fl); }), 'tcp.flags.res': T6(function () { return [0]; }), 'tcp.flags.str': T6(function (p) { return one(flagStr(p.fl)); }),
    'tcp.window_size_value': T6(function (p) { return one(p.win); }), 'tcp.window_size': T6(function (p) { return one(p.wsz); }), 'tcp.window_size_scalefactor': T6(function (p) { return p.wsf != null ? one(p.wsf) : undefined; }),
    'tcp.urgent_pointer': T6(function () { return [0]; }), 'tcp.options.mss_val': T6(function (p) { return p.thl > 20 ? [1460] : undefined; }),
    'tcp.analysis': T6(function (p) { return p.an ? [true] : undefined; }), 'tcp.analysis.flags': T6(function (p) { return p.an ? [true] : undefined; }),
    'tcp.analysis.retransmission': T6(function (p) { return p.an && p.an.retrans ? [true] : undefined; }), 'tcp.analysis.lost_segment': T6(function (p) { return p.an && p.an.lost ? [true] : undefined; }),
    'tcp.time_relative': T6(function (p) { return one(p.trel); }), 'tcp.time_delta': T6(function (p) { return one(p.tdel); }),
    'tcp.payload': T6(function (p) { return p.plen && (p.pl.off === 0 || wholeSeg(p)) ? [payloadThunk(p)] : undefined; }), 'tcp.segment_data': T6(function (p) { return p.plen && p.pl.off > 0 && !wholeSeg(p) ? [payloadThunk(p)] : undefined; }),
    'udp': U17(function () { return [true]; }), 'udp.srcport': U17(function (p) { return one(p.sp); }), 'udp.dstport': U17(function (p) { return one(p.dp); }), 'udp.port': U17(function (p) { return [p.sp, p.dp]; }),
    'udp.length': U17(function (p) { return one(8 + p.plen); }), 'udp.stream': U17(function (p) { return one(p.stream); }), 'udp.payload': U17(function (p) { return p.plen ? [payloadThunk(p)] : undefined; }),
    'udp.time_relative': U17(function (p) { return one(p.trel); }), 'udp.time_delta': U17(function (p) { return one(p.tdel); })
  };
  [['tcp.flags.fin', 1], ['tcp.flags.syn', 2], ['tcp.flags.reset', 4], ['tcp.flags.push', 8], ['tcp.flags.ack', 16], ['tcp.flags.urg', 32], ['tcp.flags.ece', 64], ['tcp.flags.cwr', 128]].forEach(function (x) { FAST[x[0]] = T6(function (p) { return [p.fl & x[1] ? 1 : 0]; }); });

  function vals(p, f, M) {
    if (p.lk && p.lk[f] !== undefined) return [p.lk[f]];
    var g = FAST[f]; if (g) return g(p, M);
    if (FIELDS[f] && FIELDS[f].abs) return undefined;
    if (!CORE[f.split('.')[0]]) {
      if (p.plen && p.fd) return f === 'ftp-data' ? [true] : p.fd[f] != null ? [p.fd[f]] : undefined;
      if (p.plen && rawData(p)) return f === 'data' ? [true] : f === 'data.data' ? [payloadThunk(p)] : f === 'data.len' ? [p.plen] : undefined;
      return p.pl && p.pl.off === 0 ? p.pl.pdu.fv[f] : undefined;
    }
    var cache = M._dc;
    if (!cache || cache.no !== p.no) cache = M._dc = { no: p.no, r: dissect(p, M) };
    var out = flatVals(cache.r.tree, f, []);
    return out.length ? out : undefined;
  }
  function has(p, f, M) { var v = vals(p, f, M); return !!(v && v.length); }
  function layerBytes(p, f, M) {
    if (f === 'frame' || f === 'eth') return frameBytes(p);
    if (f === 'ip') return frameBytes(p).subarray(14);
    if (f === 'tcp' || f === 'udp') return frameBytes(p).subarray(34);
    return p.pl ? pduBytes(p.pl.pdu, p.pl.off, p.pl.n) : null;
  }
  function resolveV(v) { return typeof v === 'function' ? v() : v; }
  function bytesEq(a, b) { if (!a || a.length !== b.length) return false; for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
  function bytesHas(a, b) { if (!a) return false; if (!b.length) return true; var f = b[0]; outer: for (var i = 0; i <= a.length - b.length; i++) { if (a[i] !== f) continue; for (var k = 1; k < b.length; k++) if (a[i + k] !== b[k]) continue outer; return true; } return false; }

  function DFE(msg, pos) { this.msg = msg; this.pos = pos; this.dfe = true; }
  var KW = { and: '&&', or: '||', not: '!', xor: 'xor', eq: '==', any_eq: '==', ne: '!=', all_ne: '!=', all_eq: '===', any_ne: '!==', gt: '>', lt: '<', ge: '>=', le: '<=', contains: 'contains', matches: 'matches', 'in': 'in', bitand: '&' };
  var FUNCS = { len: 1, count: 1, lower: 1, upper: 1 };
  function lex(s) {
    var T = [], i = 0, n = s.length;
    while (i < n) {
      var c = s.charAt(i);
      if (/\s/.test(c)) { i++; continue; }
      if ('(){},[]'.indexOf(c) >= 0) { T.push({ k: c, p: i }); i++; continue; }
      var three = s.substr(i, 3), two = s.substr(i, 2);
      if (three === '===' || three === '!==') { T.push({ k: three, p: i, raw: three }); i += 3; continue; }
      if (two === '~=') { T.push({ k: '!==', p: i, raw: two, dep: 1 }); i += 2; continue; }
      if (two === '^^') { T.push({ k: 'xor', p: i, raw: two }); i += 2; continue; }
      if (two === '==' || two === '!=' || two === '>=' || two === '<=' || two === '&&' || two === '||') { T.push({ k: two, p: i, raw: two }); i += 2; continue; }
      if (c === '>' || c === '<' || c === '!' || c === '~' || c === '&') { T.push({ k: c === '~' ? 'matches' : c, p: i, raw: c }); i++; continue; }
      if (c === '=') throw new DFE('"=" is not a valid operator. Did you mean "=="?', i);
      if (c === '|') throw new DFE('"|" is not a valid operator. Did you mean "||"?', i);
      var rawStr = (c === 'r' || c === 'R') && s.charAt(i + 1) === '"';
      if (rawStr) { i++; c = '"'; }
      if (c === '"' || c === '\'') {
        var st = i, v = ''; i++;
        while (i < n && s.charAt(i) !== c) {
          if (!rawStr && s.charAt(i) === '\\' && i + 1 < n) {
            var e = s.charAt(i + 1);
            if (e === 'x' && /^[0-9a-fA-F]{2}$/.test(s.substr(i + 2, 2))) { v += String.fromCharCode(parseInt(s.substr(i + 2, 2), 16)); i += 4; continue; }
            v += e === 'n' ? '\n' : e === 'r' ? '\r' : e === 't' ? '\t' : e === '\\' || e === '"' || e === '\'' ? e : '\\' + e; i += 2; continue;
          }
          if (rawStr && s.charAt(i) === '\\' && s.charAt(i + 1) === '"') { v += '\\"'; i += 2; continue; }
          v += s.charAt(i++);
        }
        if (i >= n) throw new DFE('The string starting here is missing its closing quote.', st);
        i++; T.push({ k: 'str', v: v, p: st }); continue;
      }
      var m = /^[A-Za-z0-9_.:\-\/]+/.exec(s.slice(i));
      if (!m) throw new DFE('"' + c + '" was unexpected in this context.', i);
      var w = m[0], kw = KW[w.toLowerCase()];
      T.push(kw ? { k: kw, p: i, raw: w } : { k: 'w', v: w, p: i });
      i += w.length;
    }
    return T;
  }
  var REL = { '==': 1, '!=': 1, '===': 1, '!==': 1, '>': 1, '<': 1, '>=': 1, '<=': 1, contains: 1, matches: 1, 'in': 1 };
  var MIXW = 'Mixed "and" and "or" without parentheses: "and" is applied first. Add parentheses to say exactly what you mean.';
  function parse(s) {
    var T = lex(s), i = 0, warn = null, end = s.length;
    function peek(o) { return T[i + (o || 0)]; }
    function tokTxt(t) { return t.raw || t.v || t.k; }
    function bare(x) { return x.t === 'and' && !x.par; }
    function orE() {
      var l = xorE();
      while (peek() && peek().k === '||') { i++; var r = xorE(); if (bare(l) || bare(r)) warn = MIXW; l = { t: 'or', a: l, b: r }; }
      return l;
    }
    function xorE() {
      var l = andE();
      while (peek() && peek().k === 'xor') { i++; l = { t: 'xor', a: l, b: andE() }; }
      return l;
    }
    function andE() { var l = notE(); while (peek() && peek().k === '&&') { i++; l = { t: 'and', a: l, b: notE() }; } return l; }
    function notE() { if (peek() && peek().k === '!') { i++; return { t: 'not', a: notE() }; } return prim(); }
    function value() {
      var v = T[i++];
      if (!v) throw new DFE('Unexpected end of filter expression.', end);
      if (v.k !== 'w' && v.k !== 'str') throw new DFE('"' + tokTxt(v) + '" was unexpected in this context. A value was expected.', v.p);
      return v;
    }
    function operand() {
      var tk = value(), o = { tk: tk };
      if (tk.k === 'w' && peek() && peek().k === '(') {
        i++; o.fn = tk.v; o.args = [];
        while (peek() && peek().k !== ')') { if (peek().k === ',') { i++; continue; } o.args.push(operand()); }
        if (!peek()) throw new DFE('Missing closing parenthesis after the arguments of ' + tk.v + '().', end);
        i++;
      } else if (tk.k === 'w' && peek() && peek().k === '[') {
        var ob = T[i++]; o.slice = [];
        while (peek() && peek().k !== ']') { if (peek().k === ',') { i++; continue; } var r = T[i++]; if (r.k !== 'w') throw new DFE('"' + tokTxt(r) + '" is not a valid slice range.', r.p); o.slice.push(r); }
        if (!peek()) throw new DFE('Missing closing "]" in the slice.', end);
        i++;
        if (!o.slice.length) throw new DFE('The slice is empty. Use [start:length], for example eth.src[0:3].', ob.p);
      }
      if (peek() && peek().k === '&') { o.maskTok = T[i++]; o.mask = value(); }
      return o;
    }
    function prim() {
      var tk = peek();
      if (!tk) throw new DFE('Unexpected end of filter expression.', end);
      if (tk.k === '(') {
        i++;
        var e = orE(), c = T[i++];
        if (!c || c.k !== ')') throw new DFE('Missing closing parenthesis.', c ? c.p : end);
        e.par = 1; return e;
      }
      if (tk.k !== 'w' && tk.k !== 'str') { i++; throw new DFE('"' + tokTxt(tk) + '" was unexpected in this context.', tk.p); }
      var L = operand(), op = peek(), neg = false;
      if (op && op.k === '!' && peek(1) && peek(1).k === 'in') { i++; op = peek(); neg = true; }
      if (op && REL[op.k]) {
        i++;
        if (op.k === 'in') {
          var ob = T[i++]; if (!ob || ob.k !== '{') throw new DFE('Expected "{" after "in".', ob ? ob.p : end);
          var items = [], comma = true;
          while (peek() && peek().k !== '}') {
            if (peek().k === ',') { if (comma) throw new DFE('"," was unexpected in this context.', peek().p); comma = true; i++; continue; }
            if (!comma) throw new DFE('Set elements must be separated by commas, for example ' + (L.tk.v || 'tcp.port') + ' in {80, 443}.', peek().p);
            var lo = value(), hi = null;
            if (peek() && peek().k === 'w' && peek().v === '..') { i++; hi = value(); }
            items.push({ lo: lo, hi: hi }); comma = false;
          }
          if (!peek()) throw new DFE('Missing closing "}".', end);
          i++;
          if (!items.length) throw new DFE('The set after "in" is empty.', ob.p);
          return { t: 'rel', op: 'in', l: L, items: items, opTok: op, neg: neg };
        }
        return { t: 'rel', op: op.k, l: L, r: operand(), opTok: op };
      }
      return { t: 'exist', l: L };
    }
    if (!T.length) return { e: null };
    var e = orE();
    if (i < T.length) throw new DFE('"' + tokTxt(T[i]) + '" was unexpected in this context.', T[i].p);
    return { e: e, warn: warn };
  }
  var CW = [];
  function fieldOf(tk) {
    if (tk.k === 'w' && FIELDS[tk.v]) return tk.v;
    var v = tk.v;
    if (tk.k === 'str') throw new DFE('"' + v + '" is a string, not a field. Put a field on the left, for example http.host == "' + v + '".', tk.p);
    var al = /^(ssl|bootp)(\..+)?$/.exec(v);
    if (al) {
      var nv = (al[1] === 'ssl' ? 'tls' : 'dhcp') + (al[2] || '');
      if (FIELDS[nv]) { CW.push('"' + v + '" is deprecated or may have unexpected results. Use "' + nv + '".'); return nv; }
    }
    if (/^tls\.handshake\.ja[34]/.test(v)) throw new DFE('"' + v + '": this analyzer does not compute JA3 or JA4 fingerprints. Match the server address and the SNI (tls.handshake.extensions_server_name) instead.', tk.p);
    var hint = suggest(v, 1)[0];
    throw new DFE('"' + v + '" is neither a field nor a protocol name.' + (hint && hint !== v ? ' Did you mean "' + hint + '"?' : ''), tk.p);
  }
  function litVal(ft, tk, f) {
    var s = tk.v, q = tk.k === 'str', n;
    switch (ft) {
      case 'U': case 'D':
        n = /^0x[0-9a-f]+$/i.test(s) ? parseInt(s, 16) : /^-?\d+(\.\d+)?(e[-+]?\d+)?$/i.test(s) ? parseFloat(s) : NaN;
        if (ft === 'U' && isFinite(n) && (n < 0 || n % 1)) n = NaN;
        if (s.toLowerCase() === 'true' && ft === 'U') n = 1; if (s.toLowerCase() === 'false' && ft === 'U') n = 0;
        if (!isFinite(n)) throw new DFE('"' + s + '" is not a valid number for ' + f + '.', tk.p);
        return n;
      case 'B':
        s = s.toLowerCase(); if (s === '1' || s === 'true') return 1; if (s === '0' || s === 'false') return 0;
        throw new DFE('"' + tk.v + '" is not a valid boolean. Use 1 or 0 (or True or False).', tk.p);
      case 'T':
        n = parseTime(s);
        if (!isFinite(n)) throw new DFE('"' + s + '" is not a valid absolute time. Use quotes and UTC, for example frame.time >= "2027-02-10 14:06:00" or "Feb 10, 2027 14:06:00".', tk.p);
        return n;
      case 'I':
        var m = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d{1,2}))?$/.exec(s);
        if (!m || !isFinite(ipNum(m[1])) || (m[2] && +m[2] > 32)) throw new DFE('"' + s + '" is not a valid IPv4 address or CIDR block.', tk.p);
        var bits = m[2] ? +m[2] : 32, size = Math.pow(2, 32 - bits), lo = Math.floor(ipNum(m[1]) / size) * size;
        return { lo: lo, hi: lo + size - 1 };
      case 'E':
        var mac = s.toLowerCase().replace(/-/g, ':');
        if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) throw new DFE('"' + s + '" is not a valid Ethernet address.', tk.p);
        return mac;
      case 'S': return s;
      default:
        if (!q && /^0x[0-9a-f]{1,2}$/i.test(s)) return new Uint8Array([parseInt(s, 16)]);
        if (!q && /^[0-9a-f]$/i.test(s)) return new Uint8Array([parseInt(s, 16)]);
        if (!q && /^[0-9a-f]{2}([:.\-]?[0-9a-f]{2})*$/i.test(s)) { var h = s.replace(/[:.\-]/g, ''), b = new Uint8Array(h.length / 2); for (var i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16); return b; }
        return strBytes(s);
    }
  }
  function eqv(ft, v, L) {
    switch (ft) {
      case 'I': return v >= L.lo && v <= L.hi;
      case 'T': case 'D': return Math.abs(v - L) < 5e-7;
      case 'E': return String(v).toLowerCase() === L;
      case 'Y': case 'P': v = resolveV(v); return !!v && v.length !== undefined && bytesEq(v, L);
      default: return v === L;
    }
  }
  function ordv(ft, v, L, op) {
    var b = ft === 'I' ? (op === '>' || op === '<=' ? L.hi : L.lo) : L;
    if (op === '>') return v > b; if (op === '<') return v < b; if (op === '>=') return v >= b; return v <= b;
  }
  function quant(op, vs, f) {
    if (!vs || !vs.length) return false;
    var i;
    if (op === '!=') { for (i = 0; i < vs.length; i++) if (f(vs[i])) return false; return true; }
    if (op === '===') { for (i = 0; i < vs.length; i++) if (!f(vs[i])) return false; return true; }
    if (op === '!==') { for (i = 0; i < vs.length; i++) if (!f(vs[i])) return true; return false; }
    for (i = 0; i < vs.length; i++) if (f(vs[i])) return true;
    return false;
  }
  var TNAME = { P: 'Protocol', B: 'Boolean', U: 'Unsigned integer', D: 'Floating point', T: 'Absolute time', I: 'IPv4 address', E: 'Ethernet', S: 'Character string', Y: 'Byte sequence' };
  var FLIP = { '>': '<', '<': '>', '>=': '<=', '<=': '>=', '==': '==', '!=': '!=', '===': '===', '!==': '!==' };
  function bytesOf(v, ft) {
    v = resolveV(v);
    if (ft === 'S') return strBytes(v);
    if (ft === 'I') return new Uint8Array(ipArr(v));
    if (ft === 'E') return new Uint8Array(macArr(v));
    return v && v.length !== undefined && typeof v !== 'string' ? v : null;
  }
  function sliceSpec(toks) {
    return toks.map(function (t) {
      var s = t.v, m;
      if ((m = /^(-?\d+):(\d+)$/.exec(s))) return [+m[1], 'len', +m[2]];
      if ((m = /^(-?\d+):$/.exec(s))) return [+m[1], 'end'];
      if ((m = /^:(\d+)$/.exec(s))) return [0, 'len', +m[1]];
      if ((m = /^(-?\d+)-(\d+)$/.exec(s))) return [+m[1], 'to', +m[2]];
      if ((m = /^(-?\d+)$/.exec(s))) return [+m[1], 'len', 1];
      throw new DFE('"' + s + '" is not a valid slice range. Use [start:length], [start-end] or [offset], for example eth.src[0:3].', t.p);
    });
  }
  function doSlice(b, spec) {
    var L = b.length, parts = [], tot = 0;
    for (var k = 0; k < spec.length; k++) {
      var r = spec[k], s = r[0] < 0 ? L + r[0] : r[0], e = r[1] === 'end' ? L : r[1] === 'len' ? s + r[2] : r[2] + 1;
      if (s < 0 || s >= L || e > L || e <= s) return null;
      parts.push(b.subarray(s, e)); tot += e - s;
    }
    if (parts.length === 1) return parts[0];
    var out = new Uint8Array(tot), o = 0; parts.forEach(function (x) { out.set(x, o); o += x.length; });
    return out;
  }
  function isFieldOp(o) { return !!(o.fn || o.slice || (o.tk.k === 'w' && FIELDS[o.tk.v])); }
  function opnd(o, used) {
    var tk = o.tk, r;
    if (o.fn) {
      var fn = tk.v.toLowerCase();
      if (!FUNCS[fn]) throw new DFE('The function "' + tk.v + '" does not exist in this analyzer. Use len(), count(), lower() or upper().', tk.p);
      if (o.args.length !== 1) throw new DFE('Function ' + fn + '() takes exactly one argument.', tk.p);
      var a = opnd(o.args[0], used);
      if (!a.field) throw new DFE('The argument of ' + fn + '() must be a field.', o.args[0].tk.p);
      if (fn === 'count') r = { t: 'U', get: function (p, M) { var v = a.get(p, M); return v && v.length ? [v.length] : undefined; } };
      else if (fn === 'len') {
        if ('SYPEI'.indexOf(a.t) < 0) throw new DFE(a.f + ' (type=' + TNAME[a.t] + ') has no length. len() works on strings, byte sequences, addresses and protocols.', tk.p);
        r = { t: 'U', get: function (p, M) {
          var v = a.get(p, M); if (!v || !v.length) return undefined;
          if (a.t === 'P') { var b = layerBytes(p, a.f, M); return b ? [b.length] : undefined; }
          return v.map(function (x) { x = resolveV(x); return a.t === 'I' ? 4 : a.t === 'E' ? 6 : x.length; });
        } };
      } else {
        if (a.t !== 'S') throw new DFE(fn + '() needs a string field; ' + a.f + ' is a ' + TNAME[a.t] + '.', tk.p);
        r = { t: 'S', get: function (p, M) { var v = a.get(p, M); return v && v.map(function (x) { return fn === 'lower' ? String(x).toLowerCase() : String(x).toUpperCase(); }); } };
      }
      r.f = fn + '(' + a.f + ')'; r.field = 1;
    } else {
      var f = fieldOf(tk), ft = FIELDS[f].t; used.push(f);
      r = { t: ft, f: f, field: 1, plain: !o.slice, get: function (p, M) { return vals(p, f, M); } };
      if (o.slice) {
        if (ft === 'U' || ft === 'D' || ft === 'B' || ft === 'T') throw new DFE(f + ' (type=' + TNAME[ft] + ') cannot be sliced.', tk.p);
        var spec = sliceSpec(o.slice);
        r = { t: 'Y', f: f + '[' + o.slice.map(function (x) { return x.v; }).join(',') + ']', field: 1, get: function (p, M) {
          if (ft === 'P') { if (!has(p, f, M)) return undefined; var lb = layerBytes(p, f, M), x = lb && doSlice(lb, spec); return x ? [x] : undefined; }
          var vs = vals(p, f, M); if (!vs) return undefined;
          var out = []; for (var i = 0; i < vs.length; i++) { var b = bytesOf(vs[i], ft), y = b && doSlice(b, spec); if (y) out.push(y); }
          return out.length ? out : undefined;
        } };
      }
    }
    if (o.mask) {
      if (r.t !== 'U' && r.t !== 'Y') throw new DFE(r.f + ' (type=' + TNAME[r.t] + ') cannot participate in a bitwise "&" operation.', o.maskTok.p);
      var mk = litVal('U', o.mask, r.f), inner = r;
      r = { t: 'U', f: inner.f, field: 1, masked: 1, get: function (p, M) {
        var v = inner.get(p, M); if (!v) return undefined;
        return v.map(function (x) { x = resolveV(x); if (inner.t === 'Y') { var n = 0; for (var q = 0; q < x.length && q < 4; q++) n = n * 256 + x[q]; x = n; } return (x & mk) >>> 0; });
      } };
    }
    return r;
  }
  function regexOf(R, A) {
    if (R.tk.k !== 'str' || R.fn || R.slice) throw new DFE('A regular expression must be a quoted string, for example ' + A.f + ' matches "pulse".', R.tk.p);
    var src = R.tk.v, fl = 'i', m = /^\(\?([a-zA-Z\-]+)\)/.exec(src);
    if (m) {
      src = src.slice(m[0].length);
      var on = true;
      m[1].split('').forEach(function (c) { if (c === '-') on = false; else if (c === 'i') fl = on ? 'i' : ''; else if ((c === 's' || c === 'm') && on && fl.indexOf(c) < 0) fl += c; });
    }
    try { return new RegExp(src, fl); } catch (x) { throw new DFE('"' + R.tk.v + '" could not be compiled as a regular expression: ' + x.message, R.tk.p); }
  }
  function relFn(e, used) {
    var op = e.op, L = e.l, R = e.r, raw = e.opTok ? e.opTok.raw : op;
    if (R && !isFieldOp(L) && isFieldOp(R) && FLIP[op]) { var tmp = L; L = R; R = tmp; op = FLIP[op]; }
    if (e.opTok && e.opTok.dep) CW.push('"~=" is deprecated and will be removed in a future version. Use "!==", which has the same meaning.');
    var A = opnd(L, used), ft = A.t, f = A.f, get = A.get, plainP = ft === 'P' && A.plain;
    if (ft === 'P' && op !== 'contains' && op !== 'matches') throw new DFE(f + ' (type=' + (f.indexOf('.') < 0 ? 'Protocol' : 'Label') + ') cannot participate in "' + raw + '" comparison. Use the name alone to test that it is present.', L.tk.p);
    if (op === 'matches') {
      if (ft !== 'S' && ft !== 'P' && ft !== 'Y') throw new DFE(f + ' (type=' + TNAME[ft] + ') cannot participate in "matches" comparison.', L.tk.p);
      var re = regexOf(R, A);
      return function (p, M) {
        if (plainP) { if (!has(p, f, M)) return false; var b = layerBytes(p, f, M); return !!b && re.test(bytesStr(b)); }
        var vs = get(p, M); if (!vs) return false;
        for (var i = 0; i < vs.length; i++) { var v = resolveV(vs[i]); if (re.test(typeof v === 'string' ? v : bytesStr(v))) return true; }
        return false;
      };
    }
    if (op === 'contains') {
      if (R.fn || R.slice) throw new DFE('"contains" needs a value on the right, for example ' + f + ' contains "text".', R.tk.p);
      if (ft === 'S') { var sub = R.tk.v; return function (p, M) { var vs = get(p, M); if (!vs) return false; for (var i = 0; i < vs.length; i++) if (String(vs[i]).indexOf(sub) >= 0) return true; return false; }; }
      if (ft !== 'Y' && ft !== 'P') throw new DFE(f + ' (type=' + TNAME[ft] + ') cannot participate in "contains" comparison.', L.tk.p);
      var nb = R.tk.k === 'str' ? strBytes(R.tk.v) : litVal('Y', R.tk, f);
      return function (p, M) {
        if (plainP) { if (!has(p, f, M)) return false; return bytesHas(layerBytes(p, f, M), nb); }
        var vs = get(p, M); if (!vs) return false;
        for (var i = 0; i < vs.length; i++) { var v = resolveV(vs[i]); if (v && v.length !== undefined && typeof v !== 'string' && bytesHas(v, nb)) return true; }
        return false;
      };
    }
    if (op === 'in') {
      var num = ft === 'U' || ft === 'D' || ft === 'I' || ft === 'T';
      var set = e.items.map(function (it) {
        var rm = !it.hi && it.lo.k === 'w' && /^(.+?)\.\.(.+)$/.exec(it.lo.v);
        if (rm) it = { lo: { k: 'w', v: rm[1], p: it.lo.p }, hi: { k: 'w', v: rm[2], p: it.lo.p } };
        if (it.hi) { if (!num) throw new DFE('A range ("..") needs a number, address or time field; ' + f + ' is a ' + TNAME[ft] + '.', it.lo.p); return { r: [litVal(ft, it.lo, f), litVal(ft, it.hi, f)] }; }
        return { v: litVal(ft, it.lo, f) };
      });
      var neg = !!e.neg;
      return function (p, M) {
        var vs = get(p, M); if (!vs || !vs.length) return false;
        for (var i = 0; i < vs.length; i++) for (var k = 0; k < set.length; k++) {
          var it = set[k];
          if (it.r ? (ft === 'I' ? vs[i] >= it.r[0].lo && vs[i] <= it.r[1].hi : vs[i] >= it.r[0] && vs[i] <= it.r[1]) : eqv(ft, vs[i], it.v)) return !neg;
        }
        return neg;
      };
    }
    var ordered = op === '>' || op === '<' || op === '>=' || op === '<=';
    if (isFieldOp(R) && !(ft === 'S' && !R.fn && !R.slice && !/\./.test(R.tk.v))) {
      var B = opnd(R, used), gt = B.t;
      if (gt !== ft && !((gt === 'U' || gt === 'D' || gt === 'B') && (ft === 'U' || ft === 'D' || ft === 'B'))) throw new DFE(f + ' and ' + B.f + ' are different types (' + TNAME[ft] + ', ' + TNAME[gt] + ') and cannot be compared.', R.tk.p);
      if (ordered && (ft === 'Y' || ft === 'E')) throw new DFE(f + ' (type=' + TNAME[ft] + ') cannot participate in "' + raw + '" comparison.', L.tk.p);
      return function (p, M) {
        var a = get(p, M), b = B.get(p, M); if (!a || !b) return false;
        var pairs = [];
        for (var i = 0; i < a.length; i++) for (var k = 0; k < b.length; k++) {
          var x = resolveV(a[i]), y = resolveV(b[k]);
          if (ordered) { if (ordv('U', x, y, op)) return true; } else pairs.push(ft === 'Y' ? bytesEq(x, y) : x === y);
        }
        return ordered ? false : quant(op, pairs, function (q) { return q; });
      };
    }
    if (ordered && (ft === 'Y' || ft === 'E')) throw new DFE(f + ' (type=' + TNAME[ft] + ') cannot participate in "' + raw + '" comparison.', L.tk.p);
    if (R.fn || R.slice) throw new DFE('"' + R.tk.v + '" is not a field.', R.tk.p);
    var lit = litVal(ft, R.tk, f);
    if (ordered) return function (p, M) { var vs = get(p, M); if (!vs) return false; for (var i = 0; i < vs.length; i++) if (ordv(ft, vs[i], lit, op)) return true; return false; };
    return function (p, M) { return quant(op, get(p, M), function (v) { return eqv(ft, v, lit); }); };
  }
  function cmp(e, used) {
    var a, b;
    if (e.t === 'and') { a = cmp(e.a, used); b = cmp(e.b, used); return function (p, M) { return a(p, M) && b(p, M); }; }
    if (e.t === 'or') { a = cmp(e.a, used); b = cmp(e.b, used); return function (p, M) { return a(p, M) || b(p, M); }; }
    if (e.t === 'xor') { a = cmp(e.a, used); b = cmp(e.b, used); return function (p, M) { return !a(p, M) !== !b(p, M); }; }
    if (e.t === 'not') { a = cmp(e.a, used); return function (p, M) { return !a(p, M); }; }
    if (e.t === 'exist') {
      var A = opnd(e.l, used);
      if (A.plain) { var f = A.f; return function (p, M) { return has(p, f, M); }; }
      if (A.masked) return function (p, M) { var v = A.get(p, M); if (!v) return false; for (var i = 0; i < v.length; i++) if (v[i]) return true; return false; };
      return function (p, M) { var v = A.get(p, M); return !!(v && v.length); };
    }
    return relFn(e, used);
  }
  var CCACHE = {};
  function compile(expr) {
    expr = String(expr == null ? '' : expr).trim();
    if (!expr) return { ok: true, empty: true, test: function () { return true; }, fields: [] };
    if (CCACHE[expr]) return CCACHE[expr];
    var res;
    CW = [];
    try {
      var P = parse(expr), used = [];
      if (P.e) { var fn = cmp(P.e, used), w = CW.concat(P.warn ? [P.warn] : []); res = { ok: true, test: fn, warn: w.length ? w.join(' ') : null, fields: used }; }
      else res = { ok: true, empty: true, test: function () { return true; }, fields: [] };
    } catch (x) {
      if (!x || !x.dfe) throw x;
      res = { ok: false, error: x.msg, pos: x.pos };
    }
    CCACHE[expr] = res;
    return res;
  }
  function suggest(prefix, max) {
    prefix = String(prefix || '').toLowerCase(); if (!prefix) return [];
    var out = [], keys = Object.keys(FIELDS);
    keys.forEach(function (k) { if (k.indexOf(prefix) === 0) out.push(k); });
    if (!out.length) keys.forEach(function (k) { if (k.indexOf(prefix) > 0) out.push(k); });
    if (!out.length && prefix.length > 3) { var best = null, bd = 1e9; keys.forEach(function (k) { var d = lev(prefix, k); if (d < bd) { bd = d; best = k; } }); if (best && bd <= 3) out.push(best); }
    out.sort(function (a, b) { return a.length - b.length || (a < b ? -1 : 1); });
    return out.slice(0, max || 12);
  }
  function lev(a, b) { var m = a.length, n = b.length, d = []; for (var i = 0; i <= m; i++) { d[i] = [i]; } for (var j = 1; j <= n; j++) d[0][j] = j; for (i = 1; i <= m; i++) for (j = 1; j <= n; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[m][n]; }
  function applyFilter(M, expr) {
    var c = compile(expr); if (!c.ok) return c;
    var out = [];
    for (var i = 0; i < M.pk.length; i++) if (c.empty || c.test(M.pk[i], M)) out.push(i);
    M._dc = null;
    return { ok: true, idx: out, warn: c.warn };
  }

  var COLOR_RULES = [
    ['Bad TCP', 'tcp.analysis.flags && !tcp.analysis.window_update && !tcp.analysis.keep_alive && !tcp.analysis.keep_alive_ack', 'pk-c-bad'],
    ['ICMP errors', 'icmp.type in { 3..5, 11 } || icmpv6.type in { 1..4 }', 'pk-c-icmperr'],
    ['ICMP', 'icmp || icmpv6', 'pk-c-icmp'],
    ['TCP RST', 'tcp.flags.reset eq 1', 'pk-c-rst'],
    ['IPv4 TTL low or unexpected', '(ip.dst != 224.0.0.0/4 && ip.ttl < 5 && !(pim || ospf || eigrp || bgp || tcp.port==179)) || (ip.dst == 224.0.0.0/24 && ip.dst != 224.0.0.251 && ip.ttl != 1 && !(vrrp || carp || eigrp || rip || glbp))', 'pk-c-ttl'],
    ['SMB', 'smb || nbss || nbns || netbios', 'pk-c-smb'],
    ['HTTP', 'http || tcp.port == 80 || http2', 'pk-c-http'],
    ['DCERPC', 'dcerpc', 'pk-c-rpc'],
    ['TCP SYN/FIN', 'tcp.flags & 0x02 || tcp.flags.fin == 1', 'pk-c-syn'],
    ['TCP', 'tcp', 'pk-c-tcp'],
    ['UDP', 'udp', 'pk-c-udp']
  ];
  function listOf(M, idx) { return idx ? idx.map(function (i) { return M.pk[i]; }) : M.pk; }
  function conversations(M, idx, kind) {
    var map = {}, out = [];
    listOf(M, idx).forEach(function (p) {
      if (kind !== 'ip' && p.pr !== (kind === 'tcp' ? 6 : 17)) return;
      var key = kind === 'ip' ? (p.sn < p.dn ? p.sn + '-' + p.dn : p.dn + '-' + p.sn) : p.stream, c = map[key];
      if (!c) { var st = kind === 'tcp' ? M.tcp[p.stream] : kind === 'udp' ? M.udp[p.stream] : null; c = map[key] = { a: st ? st.A.ip : p.src, b: st ? st.B.ip : p.dst, pa: st ? st.A.port : null, pb: st ? st.B.port : null, pk: 0, by: 0, pab: 0, bab: 0, pba: 0, bba: 0, t0: p.t, t1: p.t, stream: kind === 'ip' ? null : p.stream, dab: 0, dba: 0 }; out.push(c); }
      var ab = kind === 'ip' ? p.src === c.a : p.dir === 0;
      c.pk++; c.by += p.len; if (ab) { c.pab++; c.bab += p.len; } else { c.pba++; c.bba += p.len; }
      if (p.t < c.t0) c.t0 = p.t; if (p.t > c.t1) c.t1 = p.t;
      if (kind === 'tcp' && p.plen) { var e = p.rseq + p.plen - 1; if (ab) c.dab = Math.max(c.dab, e); else c.dba = Math.max(c.dba, e); }
    });
    out.forEach(function (c) { c.rel = c.t0 - M.t0; c.dur = c.t1 - c.t0; });
    return out;
  }
  function endpoints(M, idx, kind) {
    var map = {}, out = [];
    function hit(ip, port, p, tx) {
      var key = kind === 'ip' ? ip : ip + ':' + port, e = map[key];
      if (!e) { e = map[key] = { addr: ip, port: kind === 'ip' ? null : port, pk: 0, by: 0, txp: 0, txb: 0, rxp: 0, rxb: 0, name: M.names[ip] || '' }; out.push(e); }
      e.pk++; e.by += p.len; if (tx) { e.txp++; e.txb += p.len; } else { e.rxp++; e.rxb += p.len; }
    }
    listOf(M, idx).forEach(function (p) {
      if (kind !== 'ip' && p.pr !== (kind === 'tcp' ? 6 : 17)) return;
      hit(p.src, p.sp, p, true); hit(p.dst, p.dp, p, false);
    });
    return out;
  }
  var PHN = { eth: 'Ethernet', ip: 'Internet Protocol Version 4', tcp: 'Transmission Control Protocol', udp: 'User Datagram Protocol', tls: 'Transport Layer Security', http: 'Hypertext Transfer Protocol', dns: 'Domain Name System', nbss: 'NetBIOS Session Service', smb2: 'SMB2 (Server Message Block Protocol version 2)', ntlmssp: 'NTLM Secure Service Provider', dcerpc: 'DCE/RPC', svcctl: 'Microsoft Service Control', srvsvc: 'Microsoft Server Service', icmp: 'Internet Control Message Protocol', ftp: 'File Transfer Protocol (FTP)', 'ftp-data': 'FTP Data', data: 'Data', media: 'Media Type', 'data-text-lines': 'Line-based text data' };
  function hierarchy(M, idx) {
    var root = { k: 'frame', name: 'Frame', pk: 0, by: 0, end: 0, endBy: 0, ch: [] }, tot = 0, totB = 0;
    listOf(M, idx).forEach(function (p) {
      var path = protosOf(p).split(':').filter(function (x) { return x !== 'ethertype'; }), node = root;
      root.pk++; root.by += p.len; tot++; totB += p.len;
      path.forEach(function (k) {
        var c = null; for (var i = 0; i < node.ch.length; i++) if (node.ch[i].k === k) c = node.ch[i];
        if (!c) { c = { k: k, name: PHN[k] || k, pk: 0, by: 0, end: 0, endBy: 0, ch: [] }; node.ch.push(c); }
        c.pk++; c.by += p.len; node = c;
      });
      node.end++; node.endBy += p.len;
    });
    var rows = [];
    (function walk(n, d) { rows.push({ name: n.name, k: n.k, d: d, pk: n.pk, by: n.by, end: n.end, endBy: n.endBy, ppk: tot ? n.pk / tot * 100 : 0, pby: totB ? n.by / totB * 100 : 0 }); n.ch.sort(function (a, b) { return b.pk - a.pk; }).forEach(function (c) { walk(c, d + 1); }); })(root, 0);
    return rows;
  }
  function ioBins(M, idx, iv) {
    var n = Math.max(1, Math.ceil((M.t1 - M.t0) / iv) + 1), pk = new Array(n).fill(0), by = new Array(n).fill(0);
    listOf(M, idx).forEach(function (p) { var b = Math.floor((p.t - M.t0) / iv); pk[b]++; by[b] += p.len; });
    return { n: n, iv: iv, pk: pk, by: by };
  }
  function dnsStats(M, idx) {
    var map = {}, out = [];
    listOf(M, idx).forEach(function (p) {
      if (!p.pl || p.pl.off !== 0 || !p.pl.pdu.fv.dns) return;
      var fv = p.pl.pdu.fv, nm = fv['dns.qry.name'][0], ty = fv['dns.qry.type'][0], key = nm + '|' + ty, e = map[key];
      if (!e) { e = map[key] = { name: nm, type: QTN[ty] || String(ty), q: 0, r: 0, rc: {}, ans: {}, cli: {}, t0: p.t, t1: p.t }; out.push(e); }
      if (fv['dns.flags.response'][0]) { e.r++; var rc = RCN[fv['dns.flags.rcode'][0]] || fv['dns.flags.rcode'][0]; e.rc[rc] = (e.rc[rc] || 0) + 1; (fv['dns.a'] || []).forEach(function (a) { e.ans[ipStr(a)] = 1; }); (fv['dns.cname'] || []).forEach(function (c) { e.ans[c] = 1; }); }
      else { e.q++; e.cli[p.src] = 1; }
      e.t1 = p.t;
    });
    out.forEach(function (e) { e.answers = Object.keys(e.ans); e.clients = Object.keys(e.cli); e.rcodes = Object.keys(e.rc).map(function (k) { return k + ' (' + e.rc[k] + ')'; }).join(', '); });
    return out;
  }
  function httpRequests(M, idx) {
    var out = [];
    listOf(M, idx).forEach(function (p) {
      if (!p.pl || p.pl.off !== 0) return;
      var fv = p.pl.pdu.fv; if (!fv['http.request']) return;
      var rs = p.lk && p.lk['http.response_in'] ? M.pk[p.lk['http.response_in'] - 1] : null, rf = rs && rs.pl.pdu.fv;
      out.push({ no: p.no, t: p.t, client: p.src, server: p.dst, host: fv['http.host'] ? fv['http.host'][0] : '', method: fv['http.request.method'][0], uri: fv['http.request.uri'][0], ua: fv['http.user_agent'] ? fv['http.user_agent'][0] : '', status: rf ? rf['http.response.code'][0] : '', ct: rf && rf['http.content_type'] ? rf['http.content_type'][0] : '', len: rf && rf['http.content_length'] ? rf['http.content_length'][0] : '' });
    });
    return out;
  }
  function followStream(M, kind, sid, maxBytes) {
    var pr = kind === 'udp' ? 17 : 6, pieces = [], tot = [0, 0], miss = [0, 0], shown = 0, cut = false, st = (kind === 'udp' ? M.udp : M.tcp)[sid], pk = 0;
    if (!st) return null;
    M.pk.forEach(function (p) {
      if (p.pr !== pr || p.stream !== sid) return;
      pk++;
      if (p.an && p.an.lost) { pieces.push({ dir: p.dir, gap: p.an.skip }); miss[p.dir] += p.an.skip; }
      if (!p.plen || (p.an && p.an.retrans)) return;
      tot[p.dir] += p.plen;
      if (shown >= (maxBytes || 400000)) { cut = true; return; }
      var b = pduBytes(p.pl.pdu, p.pl.off, p.pl.n), last = pieces[pieces.length - 1];
      shown += b.length;
      if (last && !last.gap && last.dir === p.dir) { last.parts.push(b); last.n += b.length; } else pieces.push({ dir: p.dir, parts: [b], n: b.length, no: p.no });
    });
    pieces.forEach(function (x) { if (x.parts) { var a = new Uint8Array(x.n), o = 0; x.parts.forEach(function (b) { a.set(b, o); o += b.length; }); x.bytes = a; delete x.parts; } });
    return { kind: kind, stream: sid, a: st.A, b: st.B, pieces: pieces, tot: tot, miss: miss, cut: cut, packets: pk };
  }
  function printable(b) { var s = ''; for (var i = 0; i < b.length; i++) { var c = b[i]; s += (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ? String.fromCharCode(c) : '.'; } return s; }
  function hexDump(b, base, indent) {
    var lines = [];
    for (var o = 0; o < b.length; o += 16) {
      var h = '', a = '';
      for (var k = 0; k < 16; k++) { if (o + k < b.length) { h += hex(b[o + k]) + ' '; var c = b[o + k]; a += c >= 32 && c < 127 ? String.fromCharCode(c) : '.'; } else h += '   '; if (k === 7) h += ' '; }
      lines.push((indent || '') + hex(base + o, 8) + '  ' + h + ' ' + a);
    }
    return lines.join('\n');
  }

  LIB.packets = {
    build: build, compile: compile, applyFilter: applyFilter, vals: vals, dissect: dissect, frameBytes: frameBytes, pduBytes: pduBytes, fields: FIELDS, suggest: suggest,
    conversations: conversations, endpoints: endpoints, hierarchy: hierarchy, ioBins: ioBins, dnsStats: dnsStats, httpRequests: httpRequests, followStream: followStream,
    objectBytes: objectBytes, objectHash: objectHash, sha256: sha256, magicOf: magicOf, fmtUTC: fmtUTC, fmtLong: fmtLong, parseTime: parseTime, ipStr: ipStr, ipNum: ipNum, hexDump: hexDump, printable: printable, bodyRange: bodyRange
  };

  var T = root.SOC_TOOLS;
  if (!T || typeof document === 'undefined') return;
  var esc = T.esc, CACHE = {}, ROWH = 19, APP = 'Kestrel Packet Analyzer';
  var TFS = [['rel', 'Seconds Since Beginning of Capture'], ['delta', 'Seconds Since Previous Captured Packet'], ['ddelta', 'Seconds Since Previous Displayed Packet'], ['utc', 'UTC Date and Time of Day'], ['utctime', 'UTC Time of Day'], ['epoch', 'Seconds Since 1970-01-01']];
  var TFMENU = [['local', 'Date and Time of Day (1970-01-01 01:02:03.123456)', 'Ctrl+Alt+1'], ['localdoy', 'Year, Day of Year, and Time of Day (1970/001 01:02:03.123456)', ''], ['localtime', 'Time of Day (01:02:03.123456)', 'Ctrl+Alt+2'], ['epoch', 'Seconds Since 1970-01-01', 'Ctrl+Alt+3'], ['rel', 'Seconds Since Beginning of Capture', 'Ctrl+Alt+4'], ['delta', 'Seconds Since Previous Captured Packet', 'Ctrl+Alt+5'], ['ddelta', 'Seconds Since Previous Displayed Packet', 'Ctrl+Alt+6'], ['utc', 'UTC Date and Time of Day (1970-01-01 01:02:03.123456)', 'Ctrl+Alt+7'], ['utcdoy', 'UTC Year, Day of Year, and Time of Day (1970/001 01:02:03.123456)', ''], ['utctime', 'UTC Time of Day (01:02:03.123456)', 'Ctrl+Alt+8']];
  var COLS = [{ k: 'no', t: 'No.', w: 62, r: 1 }, { k: 'time', t: 'Time', w: 110 }, { k: 'src', t: 'Source', w: 130 }, { k: 'dst', t: 'Destination', w: 130 }, { k: 'proto', t: 'Protocol', w: 74 }, { k: 'len', t: 'Length', w: 58, r: 1 }, { k: 'stream', t: 'Stream', w: 58, r: 1, opt: 'showStream' }, { k: 'info', t: 'Info', w: 0 }];
  var STARTERS = [['DNS only', 'dns'], ['HTTP requests', 'http.request'], ['TLS Client Hellos', 'tls.handshake.type == 1'], ['New TCP connections', 'tcp.flags.syn == 1 && tcp.flags.ack == 0'], ['TCP resets', 'tcp.flags.reset == 1'], ['SMB and RPC', 'smb2 || dcerpc'], ['TCP problems', 'tcp.analysis.flags'], ['Not internal-to-internal', '!(ip.src == 10.0.0.0/8 && ip.dst == 10.0.0.0/8)']];
  var LINKS = { 'dns.response_in': 'resp', 'http.response_in': 'resp', 'icmp.resp_in': 'resp', 'dns.response_to': 'req', 'http.request_in': 'req', 'icmp.resp_to': 'req' };
  var CLR = {
    'Bad TCP': ['#f78787', '#12272e'], 'HSRP State Change': ['#fffc9c', '#12272e'], 'Spanning Tree Topology  Change': ['#fffc9c', '#12272e'], 'OSPF State Change': ['#fffc9c', '#12272e'],
    'ICMP errors': ['#b7f774', '#12272e'], 'ARP': ['#12272e', '#faf0d7'], 'ICMP': ['#12272e', '#fce0ff'], 'TCP RST': ['#fffc9c', '#a40000'], 'SCTP ABORT': ['#fffc9c', '#a40000'],
    'IPv4 TTL low or unexpected': ['#ecf0eb', '#a40000'], 'IPv6 hop limit low or unexpected': ['#ecf0eb', '#a40000'], 'Checksum Errors': ['#f78787', '#12272e'], 'SMB': ['#12272e', '#feffd0'], 'HTTP': ['#12272e', '#e4ffc7'], 'DCERPC': ['#12272e', '#c797ff'],
    'Routing': ['#12272e', '#fff3d6'], 'TCP SYN/FIN': ['#12272e', '#a0a0a0'], 'TCP': ['#12272e', '#e7e6ff'], 'UDP': ['#12272e', '#daeeff'], 'Broadcast': ['#babdb6', '#ffffff'], 'System Event': ['#2d6f9a', '#e6e6e6']
  };
  var RULE_LIST = [['Bad TCP'], ['HSRP State Change', 'hsrp.state != 8 && hsrp.state != 16'], ['Spanning Tree Topology  Change', 'stp.type == 0x80'], ['OSPF State Change', 'ospf.msg != 1'], ['ICMP errors'], ['ARP', 'arp'], ['ICMP'], ['TCP RST'], ['SCTP ABORT', 'sctp.chunk_type eq ABORT'], ['IPv4 TTL low or unexpected'], ['IPv6 hop limit low or unexpected', '(ipv6.dst != ff00::/8 && ipv6.hlim < 5 && !( ospf|| bgp || tcp.port==179)) || (ipv6.dst==ff00::/8 && ipv6.hlim not in {1, 64, 255})'], ['Checksum Errors', 'eth.fcs.status=="Bad" || ip.checksum.status=="Bad" || tcp.checksum.status=="Bad" || udp.checksum.status=="Bad" || sctp.checksum.status=="Bad" || mstp.checksum.status=="Bad" || cdp.checksum.status=="Bad" || edp.checksum.status=="Bad" || wlan.fcs.status=="Bad" || stt.checksum.status=="Bad"'], ['SMB'], ['HTTP'], ['DCERPC'], ['Routing', 'hsrp || eigrp || ospf || bgp || cdp || vrrp || carp || gvrp || igmp || ismp'], ['TCP SYN/FIN'], ['TCP'], ['UDP'], ['Broadcast', 'eth[0] & 1'], ['System Event', 'systemd_journal || sysdig']];
  var SEV = { Error: 5, Warning: 4, Note: 3, Chat: 2, Comment: 1 };
  var NU = 'Not used in this course.', NULIVE = 'Not used in this course: you analyze saved captures, not live traffic.', NUSAVE = 'Saving files is disabled in this lab. Look at objects in the viewer and use their SHA-256.';
  function fmtNum(n) { return commas(Math.round(n)); }
  function fmtSize(n) { if (n < 1000) return n + ' bytes'; var u = ['kB', 'MB', 'GB', 'TB'], k = -1; do { n /= 1000; k++; } while (n >= 999.5 && k < 3); return Math.round(n) + ' ' + u[k]; }
  function fmtDur(s) { return s < 10 ? s.toFixed(4) : s.toFixed(1); }
  function hms(s) { s = Math.round(s); return pad(Math.floor(s / 3600), 2) + ':' + pad(Math.floor(s % 3600 / 60), 2) + ':' + pad(s % 60, 2); }
  function svg(p, sz) { return '<svg viewBox="0 0 16 16" width="' + (sz || 16) + '" height="' + (sz || 16) + '" aria-hidden="true" focusable="false">' + p + '</svg>'; }
  var DROP = 'M8 1.5c2.5 2.6 4.5 6.4 4.5 9.5 0 2-1.6 3.5-4.5 3.5S3.5 13 3.5 11C3.5 7.9 5.5 4.1 8 1.5z';
  var ICO = {
    app: '<rect x="1" y="1" width="14" height="14" rx="3" fill="#2f6db5"/><path d="M4 5h8M4 8h8M4 11h5" stroke="#fff" stroke-width="1.6"/>',
    start: '<path d="' + DROP + '" fill="#3a7bd5"/>',
    stop: '<rect x="3" y="3" width="10" height="10" rx="1" fill="#d6453d"/>',
    restart: '<path d="' + DROP + '" fill="#4caf50"/><path d="M6 11a2 2 0 1 0 2-2" fill="none" stroke="#fff" stroke-width="1.3"/>',
    opts: '<circle cx="8" cy="8" r="5.6" fill="none" stroke="#7a7a7a" stroke-width="2.4" stroke-dasharray="2.2 2.2"/><circle cx="8" cy="8" r="3.8" fill="#7a7a7a"/><circle cx="8" cy="8" r="1.6" fill="#f5f5f5"/>',
    open: '<path d="M1.5 4h4.5l1.5 1.5h7v8h-13z" fill="#ebbd52" stroke="#b8891f" stroke-width=".8"/>',
    save: '<path d="M3 1.5h7l3 3v10H3z" fill="#fff" stroke="#5b7fb5"/><path d="M5 8h6M5 10h6M5 12h6" stroke="#5b7fb5"/>',
    close: '<path d="M3 1.5h7l3 3v10H3z" fill="#fff" stroke="#888"/><path d="M5.5 7l5 5M10.5 7l-5 5" stroke="#d6453d" stroke-width="1.6"/>',
    reload: '<path d="M12.5 8a4.5 4.5 0 1 1-1.3-3.2" fill="none" stroke="#3f9a45" stroke-width="1.8"/><path d="M12.8 2.2v3.6H9.2z" fill="#3f9a45"/>',
    find: '<circle cx="6.5" cy="6.5" r="4" fill="none" stroke="#555" stroke-width="1.6"/><path d="M9.5 9.5l4.5 4.5" stroke="#555" stroke-width="2"/>',
    back: '<path d="M14 8H4M7.5 4L3.5 8l4 4" fill="none" stroke="#4a78b8" stroke-width="2"/>',
    fwd: '<path d="M2 8h10M8.5 4l4 4-4 4" fill="none" stroke="#4a78b8" stroke-width="2"/>',
    go: '<path d="M2 2.5h12M2 13.5h12" stroke="#999" stroke-width="1.4"/><path d="M2 8h9M8 5l3 3-3 3" fill="none" stroke="#4a78b8" stroke-width="1.8"/>',
    first: '<path d="M2.5 2.5h11" stroke="#4a78b8" stroke-width="2"/><path d="M8 14V5.5M4.5 9 8 5.5 11.5 9" fill="none" stroke="#4a78b8" stroke-width="1.8"/>',
    last: '<path d="M2.5 13.5h11" stroke="#4a78b8" stroke-width="2"/><path d="M8 2v8.5M4.5 7 8 10.5 11.5 7" fill="none" stroke="#4a78b8" stroke-width="1.8"/>',
    auto: '<path d="M1.5 3h8M1.5 6h8M1.5 9h5" stroke="#999" stroke-width="1.4"/><path d="M12.5 3v10M10 10.5l2.5 2.5 2.5-2.5" fill="none" stroke="#4a78b8" stroke-width="1.6"/>',
    color: '<rect x="1.5" y="2" width="13" height="3.2" fill="#daeeff" stroke="#888" stroke-width=".6"/><rect x="1.5" y="6.4" width="13" height="3.2" fill="#e4ffc7" stroke="#888" stroke-width=".6"/><rect x="1.5" y="10.8" width="13" height="3.2" fill="#fffc9c" stroke="#888" stroke-width=".6"/>',
    zin: '<circle cx="6.5" cy="6.5" r="4.4" fill="#fff" stroke="#555" stroke-width="1.5"/><path d="M9.7 9.7l4.3 4.3" stroke="#555" stroke-width="2"/><path d="M4.4 6.5h4.2M6.5 4.4v4.2" stroke="#555" stroke-width="1.3"/>',
    zout: '<circle cx="6.5" cy="6.5" r="4.4" fill="#fff" stroke="#555" stroke-width="1.5"/><path d="M9.7 9.7l4.3 4.3" stroke="#555" stroke-width="2"/><path d="M4.4 6.5h4.2" stroke="#555" stroke-width="1.3"/>',
    znorm: '<circle cx="6.5" cy="6.5" r="4.4" fill="#fff" stroke="#555" stroke-width="1.5"/><path d="M9.7 9.7l4.3 4.3" stroke="#555" stroke-width="2"/><path d="M4.6 5.6h3.8M4.6 7.6h3.8" stroke="#555" stroke-width="1.1"/>',
    resize: '<path d="M1.5 2v12M14.5 2v12" stroke="#888" stroke-width="1.4"/><path d="M4 8h8M6 6 4 8l2 2M10 6l2 2-2 2" fill="none" stroke="#4a78b8" stroke-width="1.4"/>',
    bm: '<path d="M4 1.5h8v13l-4-3-4 3z" fill="#fff" stroke="#555" stroke-width="1.3"/>',
    arrow: '<path d="M2 8h10M8 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="2"/>',
    clear: '<circle cx="8" cy="8" r="6.5" fill="#a0a0a0"/><path d="M5.5 5.5l5 5M10.5 5.5l-5 5" stroke="#fff" stroke-width="1.6"/>',
    plus: '<path d="M8 3v10M3 8h10" stroke="#555" stroke-width="1.8"/>',
    pencil: '<path d="M3 13l1-3.5 6.5-6.5 2.5 2.5L6.5 12z" fill="#fff" stroke="#777" stroke-width="1.2"/>'
  };
  var TOOLBAR = [['start', 'Start capturing packets', 'live'], ['stop', 'Stop capturing packets', 'dis'], ['restart', 'Restart current capture', 'dis'], ['opts', 'Capture options', 'live'], 0,
    ['open', 'Open a capture file', 'open'], ['save', 'Save this capture file', 'save'], ['close', 'Close this capture file', 'nu'], ['reload', 'Reload this file', 'nu'], 0,
    ['find', 'Find a packet', 'find'], ['back', 'Go back in packet history', 'hback'], ['fwd', 'Go forward in packet history', 'hfwd'], ['go', 'Go to specified packet', 'goto'], ['first', 'Go to the first packet', 'first'], ['last', 'Go to the last packet', 'last'], ['auto', 'Automatically scroll to the last packet during a live capture', 'live'], 0,
    ['color', 'Draw packets using your coloring rules', 'color'], 0,
    ['zin', 'Enlarge the main window text', 'zin'], ['zout', 'Shrink the main window text', 'zout'], ['znorm', 'Return the main window text to its normal size', 'znorm'], ['resize', 'Resize packet list columns to fit contents', 'nu']];
  var MENU_NAMES = ['File', 'Edit', 'View', 'Go', 'Capture', 'Analyze', 'Statistics', 'Telephony', 'Wireless', 'Tools', 'Help'];

  function chrome(title, file) {
    return '<div class="pk-win"><span class="pk-wico">' + svg(ICO.app, 14) + '</span><span class="pk-wtitle">' + esc(file ? file + ' · ' + APP : APP) + '</span><span class="pk-wbtns" aria-hidden="true"><i class="pk-wmin"></i><i class="pk-wmax"></i><i class="pk-wx"></i></span></div>' +
      '<div class="pk-menubar" role="menubar">' + MENU_NAMES.map(function (m) { return '<button type="button" class="pk-mb" data-menu="' + m + '">' + m + '</button>'; }).join('') + '</div>' +
      '<div class="pk-toolbar" role="toolbar">' + TOOLBAR.map(function (b) { return b ? '<button type="button" class="pk-ib' + (b[2] === 'dis' ? ' pk-ibdis' : '') + (b[2] === 'color' ? ' pk-ibon' : '') + '" data-act="' + b[2] + '" title="' + esc(b[1]) + '" aria-label="' + esc(b[1]) + '">' + svg(ICO[b[0]]) + '</button>' : '<span class="pk-tsep"></span>'; }).join('') + '</div>' +
      '<div class="pk-fbar"><button type="button" class="pk-fb pk-bmb" title="Manage saved bookmarks." aria-label="Filter bookmarks">' + svg(ICO.bm) + '</button>' +
      '<div class="pk-fwrap"><input type="text" class="pk-filter" spellcheck="false" autocomplete="off" placeholder="Apply a display filter … <Ctrl-/>" aria-label="Display filter"><button type="button" class="pk-fin pk-fclr" title="Clear display filter" aria-label="Clear display filter" hidden>' + svg(ICO.clear, 14) + '</button><button type="button" class="pk-fin pk-fapply" title="Apply display filter" aria-label="Apply display filter">' + svg(ICO.arrow, 14) + '</button><button type="button" class="pk-fin pk-fhist" title="Recent display filters" aria-label="Recent display filters">▾</button><div class="pk-sugg" hidden></div></div>' +
      '<button type="button" class="pk-fb pk-fplus" title="Add a display filter button." aria-label="Add a display filter button">' + svg(ICO.plus) + '</button></div>';
  }

  function renderStart(host, params) {
    host.innerHTML = '<div class="pk-app pk-busy"><div class="pk-loading">Loading captures…</div></div>';
    T.loadCatalog(TOOL).then(function (list) {
      var files = (list || []).map(function (c) { return '<a class="pk-wlink" href="' + esc(T.href(TOOL, { scenario: c.id, back: params.back })) + '"><span class="pk-wfile">' + esc(c.title) + '</span> <span class="pk-wmeta">(' + (c.week ? 'Week ' + esc(c.week) : 'Practice') + ') ' + esc(c.summary || '') + '</span></a>'; }).join('') || '<div class="pk-wmeta">No practice captures are installed.</div>';
      var ifs = ['Ethernet', 'Wi-Fi', 'Local Area Connection* 1', 'Adapter for loopback traffic capture'];
      host.innerHTML = '<div class="pk-app pk-start">' + chrome() +
        '<div class="pk-welcome"><div class="pk-wtop">Welcome to ' + APP + '</div><div class="pk-wbody">' +
        '<h3>Open</h3><div class="pk-wfiles">' + files + '</div>' +
        '<h3>Capture</h3><div class="pk-wcap"><label>…using this filter: <input type="text" class="pk-wcf" placeholder="Enter a capture filter …" disabled></label><div class="pk-wifs">' + ifs.map(function (n, i) { return '<button type="button" class="pk-wif" data-act="live"><span>' + esc(n) + '</span><svg viewBox="0 0 80 12" width="80" height="12" aria-hidden="true"><polyline points="0,11 ' + (i === 1 ? '20,11 24,4 28,11 50,11 54,7 58,11 80,11' : '80,11') + '" fill="none" stroke="#3b78c4"/></svg></button>'; }).join('') + '</div></div>' +
        '<h3>Learn</h3><div class="pk-wlearn"><button type="button" class="linkbtn" data-act="nu">User\'s Guide</button> · <button type="button" class="linkbtn" data-act="nu">Wiki</button> · <button type="button" class="linkbtn" data-act="nu">Questions and Answers</button> · <button type="button" class="linkbtn" data-act="nu">Mailing Lists</button></div>' +
        '<p class="pk-wver">Captures from the Kestrel sensors open here, simulated in your browser. Nothing to install.</p></div></div>' +
        '<div class="pk-status"><span class="pk-eb pk-eb0" title="No expert information"></span><span class="pk-sl">Ready to load or capture</span><span class="pk-sr">No Packets</span><span class="pk-prof">Profile: Default</span></div><div class="pk-toast" hidden></div></div>';
      var app = host.querySelector('.pk-app'), toastEl = app.querySelector('.pk-toast'), tt = 0;
      function toast(m) { toastEl.textContent = m; toastEl.hidden = false; clearTimeout(tt); tt = setTimeout(function () { toastEl.hidden = true; }, 2600); }
      app.addEventListener('click', function (e) {
        var b = e.target.closest('[data-act],.pk-mb,.pk-fb,.pk-fin'); if (!b) return;
        var a = b.getAttribute('data-act');
        if (a === 'open') { var f = app.querySelector('.pk-wlink'); if (f) f.focus(); toast('Choose a capture under Open.'); }
        else if (a === 'live' || a === 'dis') toast(NULIVE);
        else if (b.classList.contains('pk-mb') && b.getAttribute('data-menu') === 'File') toast('File > Open: choose a capture under Open below.');
        else toast(a === 'nu' ? NU : 'Open a capture first.');
      });
    });
  }

  function render(host, params) {
    params = params || {};
    if (!params.scenario) { renderStart(host, params); return; }
    var sid = params.scenario;
    host.innerHTML = '<div class="pk-app pk-busy"><div class="pk-loading">Loading capture ' + esc(sid) + '… (building packets and layers)</div></div>';
    T.loadData(TOOL, sid).then(function (sc) {
      setTimeout(function () {
        try {
          var M = CACHE[sid];
          if (!M) { M = CACHE[sid] = build(sc); M.id = sid; T.log(TOOL, 'open', sid + ' (' + M.pk.length + ' packets)'); }
          ui(host, M, params);
        } catch (e) { host.innerHTML = '<div class="notice">This capture could not be built: ' + esc(e.message) + '</div>'; }
      }, 30);
    }, function (e) {
      host.innerHTML = '<div class="notice">Could not load capture "' + esc(sid) + '": ' + esc(e.message) + '. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">Choose another capture</a></div>';
    });
  }

  function nodeFilter(x) {
    if (!x || !x.a || !FIELDS[x.a]) return null;
    var ft = FIELDS[x.a].t, v = x.v;
    if (ft === 'P' || v === true || v === undefined) return x.a;
    switch (ft) {
      case 'I': return x.a + ' == ' + ipStr(v);
      case 'S': return x.a + ' == "' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n') + '"';
      case 'T': return x.a + ' == "' + fmtLong(v) + '"';
      case 'E': return x.a + ' == ' + v;
      case 'B': return x.a + ' == ' + (v ? 1 : 0);
      case 'D': return x.a + ' == ' + (Math.round(v * 1e6) / 1e6);
      case 'Y': v = resolveV(v); return v && v.length && v.length <= 64 ? x.a + ' == ' + hexColon(v) : x.a;
      default: return x.a + ' == ' + (/: 0x[0-9a-f]+/i.test(x.l) ? '0x' + hex(v, v > 0xffff ? 8 : v > 0xff ? 4 : 2) : v);
    }
  }
  function fmtField(f, list) {
    if (!list || !list.length) return '';
    var t = FIELDS[f] ? FIELDS[f].t : 'U';
    return list.slice(0, 8).map(function (v) {
      v = resolveV(v);
      if (v === true) return 'True';
      switch (t) {
        case 'I': return ipStr(v);
        case 'T': return fmtLong(v);
        case 'B': return v ? 'True' : 'False';
        case 'D': return typeof v === 'number' ? fmtSec(v) : String(v);
        case 'Y': return v && v.length ? hexColon(v.length > 24 ? v.subarray(0, 24) : v) + (v.length > 24 ? '…' : '') : '';
        default: return String(v);
      }
    }).join(',');
  }

  function ui(host, M, params) {
    var sid = M.id, sc = M.sc, S = T.state(TOOL, sid), G = T.state(TOOL, '_global');
    G.bm = G.bm || []; G.hist = G.hist || [];
    M.marks = {}; (S.marks || []).forEach(function (n) { M.marks[n] = 1; });
    ROWH = 19;
    var st = { view: [], pos: null, sort: null, sel: -1, tf: S.tf || 'rel', filter: '', applied: '', showStream: S.cols === 1, resolve: !!S.res, color: S.color !== 0, exp: {}, node: null, dis: null, prevT: null, warn: null, err: null, msg: '', cc: (S.cc || []).filter(function (f) { return FIELDS[f]; }), hide: {}, conv: null, role: {}, hist: [], hpos: -1, zoom: 0, view3: { list: 1, tree: 1, hex: 1, tb: 1, fb: 1, sb: 1 } };
    var N = M.pk.length, FILE = sc.file || sid;
    host.innerHTML =
      '<div class="pk-app">' + chrome(sc.title, FILE) +
      '<div class="pk-gobar" hidden><label>Go to packet: <input type="text" inputmode="numeric" class="pk-goin" aria-label="Go to packet number"></label><button type="button" class="pk-btn pk-gogo">Go to packet</button><button type="button" class="pk-btn pk-gox">Cancel</button></div>' +
      '<div class="pk-findbar" hidden><select class="pk-fw" aria-label="Search in"><option value="list">Packet list</option><option value="tree">Packet details</option><option value="bytes">Packet bytes</option></select>' +
      '<select class="pk-fcw" aria-label="Character width"><option>Narrow (UTF-8 / ASCII)</option><option>Wide (UTF-16)</option><option>Narrow &amp; Wide</option></select><label class="pk-fcs"><input type="checkbox" class="pk-fcase"> Case sensitive</label>' +
      '<select class="pk-ft" aria-label="Search type"><option value="df">Display filter</option><option value="hex">Hex value</option><option value="str">String</option><option value="re">Regular Expression</option></select>' +
      '<input type="text" class="pk-fq" spellcheck="false" placeholder="Enter a display filter …" aria-label="Search for"><button type="button" class="pk-btn pk-fgo">Find</button><button type="button" class="pk-btn pk-fx">Cancel</button></div>' +
      '<div class="pk-panes">' +
      '<div class="pk-list"><div class="pk-lbody" tabindex="0" aria-label="Packet list"><div class="pk-linner"><div class="pk-lhead"></div><div class="pk-lcanvas"><div class="pk-lrows"></div></div></div></div></div>' +
      '<div class="pk-split" data-s="0" title="Drag to resize"></div>' +
      '<div class="pk-tree" tabindex="0" aria-label="Packet details"></div>' +
      '<div class="pk-split" data-s="1" title="Drag to resize"></div>' +
      '<div class="pk-hex" tabindex="0" aria-label="Packet bytes"></div>' +
      '</div>' +
      '<div class="pk-status"><button type="button" class="pk-eb" aria-label="Expert information"></button><button type="button" class="pk-cmt" title="Open the Capture File Properties dialog" aria-label="Capture file properties">' + svg(ICO.pencil, 14) + '</button><span class="pk-sl"></span><span class="pk-sr"></span><button type="button" class="pk-prof" title="Click to change configuration profile">Profile: Default</button></div>' +
      '<div class="pk-dlg" hidden><div class="pk-dlg-card" role="dialog" aria-modal="true"><div class="pk-dlg-head"><span class="pk-wico">' + svg(ICO.app, 14) + '</span><h3></h3><button type="button" class="pk-dlg-x" aria-label="Close" title="Close"></button></div><div class="pk-dlg-body"></div><div class="pk-dlg-foot"></div></div></div>' +
      '<div class="pk-toast" role="status" hidden></div>' +
      '</div>';
    var app = host.querySelector('.pk-app');
    function q(s) { return app.querySelector(s); }
    var el = { lbody: q('.pk-lbody'), linner: q('.pk-linner'), lhead: q('.pk-lhead'), lcanvas: q('.pk-lcanvas'), lrows: q('.pk-lrows'), tree: q('.pk-tree'), hex: q('.pk-hex'), sl: q('.pk-sl'), sr: q('.pk-sr'), fin: q('.pk-filter'), sugg: q('.pk-sugg'), dlg: q('.pk-dlg'), dh: q('.pk-dlg-head h3'), db: q('.pk-dlg-body'), df: q('.pk-dlg-foot'), list: q('.pk-list'), goin: q('.pk-goin'), gobar: q('.pk-gobar'), findbar: q('.pk-findbar'), fq: q('.pk-fq'), ft: q('.pk-ft'), fw: q('.pk-fw'), fcase: q('.pk-fcase'), eb: q('.pk-eb'), toast: q('.pk-toast'), fclr: q('.pk-fclr'), panes: q('.pk-panes') };

    function save() { S.marks = Object.keys(M.marks).map(Number).filter(function (n) { return M.marks[n]; }).slice(0, 500); S.tf = st.tf; S.cols = st.showStream ? 1 : 0; S.res = st.resolve ? 1 : 0; S.color = st.color ? 1 : 0; S.cc = st.cc.slice(0, 8); T.saveState(); }
    var toastT = 0;
    function toast(m) { el.toast.textContent = m; el.toast.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { el.toast.hidden = true; }, 2800); }
    function notUsed(m) { toast(typeof m === 'string' ? m : NU); }
    function addr(ip) { return st.resolve && M.names[ip] ? M.names[ip] : ip; }
    function timeOf(p) {
      switch (st.tf) {
        case 'rel': return fmtSec(p.t - M.t0);
        case 'delta': return fmtSec(p.dt);
        case 'ddelta': var pt = st.prevT ? st.prevT[p.no - 1] : NaN; return fmtSec(isFinite(pt) ? p.t - pt : 0);
        case 'utc': return fmtUTC(p.t, true);
        case 'utctime': return fmtUTC(p.t);
        default: return fmtEpoch(p.t);
      }
    }
    function colW(c) { return c.k === 'time' ? (st.tf === 'utc' ? 206 : st.tf === 'epoch' ? 150 : 110) : c.w; }
    function cols() {
      var out = COLS.filter(function (c) { return (!c.opt || st[c.opt]) && !st.hide[c.k]; }), info = out.pop();
      st.cc.forEach(function (f) { out.push({ k: 'cf:' + f, f: f, t: FIELDS[f].n, w: 170 }); });
      if (info && info.k === 'info') out.push(info); else if (info) out.push(info);
      return out;
    }
    function cellVal(p, k) {
      switch (k) {
        case 'no': return p.no; case 'time': return timeOf(p); case 'src': return addr(p.src); case 'dst': return addr(p.dst); case 'proto': return p.proto; case 'len': return p.len;
        case 'stream': return p.pr === 6 || p.pr === 17 ? p.stream : ''; case 'info': return p.info;
        default: var f = k.slice(3); try { return fmtField(f, vals(p, f, M)); } catch (e) { return ''; }
      }
    }
    function minW() { var w = 0; cols().forEach(function (c) { w += colW(c) || 420; }); return w; }
    function renderHead() {
      el.linner.style.minWidth = minW() + 'px';
      el.lhead.innerHTML = cols().map(function (c) {
        var w = colW(c), arrow = st.sort && st.sort.k === c.k ? '<span class="pk-sarw">' + (st.sort.d > 0 ? '˄' : '˅') + '</span>' : '';
        return '<div class="pk-hc' + (c.r ? ' pk-r' : '') + '" data-k="' + esc(c.k) + '" style="' + (w ? 'width:' + w + 'px;flex:0 0 ' + w + 'px' : 'flex:1 1 auto') + '">' + arrow + esc(c.t) + '</div>';
      }).join('');
    }
    function relHtml(p) {
      var c = st.conv, out = '';
      if (c && p.no >= c.first && p.no <= c.last) {
        var cls = c.first === c.last ? 'pk-rs' : p.no === c.first ? 'pk-rf' : p.no === c.last ? 'pk-rl' : (p.pr === c.pr && p.stream === c.stream ? 'pk-rm' : 'pk-rd');
        out = '<i class="pk-rel ' + cls + '"></i>';
      }
      if (st.role[p.no]) out += '<b class="pk-rarw">' + st.role[p.no] + '</b>';
      return out;
    }
    function rowHtml(i) {
      var p = M.pk[i], cls = 'pk-row';
      if (st.color && p.cr >= 0) cls += ' ' + M.colorRules[p.cr].cls;
      if (M.marks[p.no]) cls += ' pk-mark';
      if (i === st.sel) cls += ' pk-sel';
      return '<div class="' + cls + '" data-i="' + i + '">' + cols().map(function (c) { var w = colW(c); return '<span class="pk-c' + (c.r ? ' pk-r' : '') + (c.k === 'no' ? ' pk-cno' : '') + '"' + (w ? ' style="width:' + w + 'px;flex:0 0 ' + w + 'px"' : '') + '>' + (c.k === 'no' ? relHtml(p) : '') + esc(cellVal(p, c.k)) + '</span>'; }).join('') + '</div>';
    }
    var rq = 0;
    function renderRows() {
      rq = 0;
      var n = st.view.length, top = el.lbody.scrollTop, h = el.lbody.clientHeight;
      el.lcanvas.style.height = Math.max(n * ROWH, 1) + 'px';
      var s = Math.max(0, Math.floor(top / ROWH) - 15), e = Math.min(n, s + Math.ceil(h / ROWH) + 35), out = [];
      for (var k = s; k < e; k++) out.push(rowHtml(st.view[k]));
      el.lrows.style.transform = 'translateY(' + s * ROWH + 'px)';
      el.lrows.innerHTML = out.join('');
    }
    function schedRows() { if (!rq) rq = (window.requestAnimationFrame || setTimeout)(renderRows); }
    el.lbody.addEventListener('scroll', schedRows);

    function sortKey(k) {
      if (k === 'src' || k === 'dst') return function (p) { return k === 'src' ? p.sn : p.dn; };
      if (k === 'time') return function (p) { return st.tf === 'delta' ? p.dt : st.tf === 'ddelta' ? p.t - (st.prevT[p.no - 1] || p.t) : p.t; };
      if (k === 'proto') return function (p) { return p.proto; };
      if (k === 'info') return function (p) { return p.info; };
      if (k === 'len') return function (p) { return p.len; };
      if (k === 'stream') return function (p) { return p.pr === 6 || p.pr === 17 ? p.pr * 1e7 + p.stream : -1; };
      if (k.indexOf('cf:') === 0) { var f = k.slice(3); return function (p) { var v = vals(p, f, M); v = v && v.length ? resolveV(v[0]) : null; return v == null ? '' : typeof v === 'number' ? v : typeof v === 'boolean' ? (v ? 1 : 0) : String(v); }; }
      return function (p) { return p.no; };
    }
    function computeView() {
      var v = st.disp.slice();
      if (st.sort) {
        var d = st.sort.d, key = sortKey(st.sort.k), kv = {};
        v.forEach(function (i) { kv[i] = key(M.pk[i]); });
        v.sort(function (a, b) { var x = kv[a], y = kv[b]; return (x < y ? -1 : x > y ? 1 : a - b) * d; });
      }
      st.view = v;
      st.pos = new Int32Array(N).fill(-1);
      v.forEach(function (i, k) { st.pos[i] = k; });
    }
    function setDisplayed(idx) {
      st.disp = idx;
      st.prevT = new Float64Array(N).fill(NaN);
      for (var k = 1; k < idx.length; k++) st.prevT[idx[k]] = M.pk[idx[k - 1]].t;
      if (idx.length) st.prevT[idx[0]] = M.pk[idx[0]].t;
      computeView();
      renderHead();
      if (st.sel >= 0 && st.pos[st.sel] < 0) { st.sel = -1; st.dis = null; st.node = null; st.conv = null; st.role = {}; renderTree(); renderHex(); }
      renderRows();
      if (st.sel >= 0) scrollToSel(true);
      status();
    }
    function scrollToSel(center) {
      var k = st.pos[st.sel]; if (k < 0) return;
      var top = k * ROWH, b = el.lbody, vis = b.clientHeight - ROWH;
      if (center) b.scrollTop = Math.max(0, top - vis / 2);
      else if (top < b.scrollTop + ROWH) b.scrollTop = Math.max(0, top - ROWH);
      else if (top + ROWH > b.scrollTop + vis) b.scrollTop = top + ROWH - vis;
      renderRows();
    }
    var expMax = null;
    function expertMax() {
      if (expMax) return expMax;
      var m = 0; M.pk.forEach(function (p) { if (p.pr !== 6) return; if (p.an && p.an.lost || (p.fl & 4)) m = Math.max(m, 4); else if (p.an && p.an.retrans) m = Math.max(m, 3); else if (p.fl & 3) m = Math.max(m, 2); });
      if (!m && M.pk.some(function (p) { return p.pl && p.pl.off === 0 && (p.pl.pdu.fv['http.request.method'] || p.pl.pdu.fv['http.response.code']); })) m = 2;
      return (expMax = m);
    }
    function status() {
      var marked = Object.keys(M.marks).filter(function (n) { return M.marks[n]; }).length, d = st.disp ? st.disp.length : N;
      el.sr.textContent = 'Packets: ' + N + (st.applied ? ' · Displayed: ' + d + ' (' + (N ? (d / N * 100).toFixed(1) : '0') + '%)' : '') + (marked ? ' · Marked: ' + marked + ' (' + (marked / N * 100).toFixed(1) + '%)' : '');
      var msg = st.msg;
      if (!msg && st.node) { var x = st.node, f = x.a && FIELDS[x.a]; msg = (f ? f.n + ' (' + x.a + ')' : x.l.replace(/\s+/g, ' ').slice(0, 120)) + (x.n ? ', ' + x.n + ' byte' + (x.n > 1 ? 's' : '') : ''); }
      el.sl.textContent = msg || FILE;
      el.sl.className = 'pk-sl' + (st.err ? ' pk-sl-err' : st.warn ? ' pk-sl-warn' : '');
    }
    (function () { var m = expertMax(), nm = ['', 'Comment', 'Chat', 'Note', 'Warning', 'Error'][m]; el.eb.className = 'pk-eb pk-eb' + m; el.eb.title = m ? nm.toUpperCase() + ' is the highest expert information level' : 'No expert information'; })();

    var spans = null;
    function convSpan(p) {
      if (p.pr !== 6 && p.pr !== 17) return null;
      if (!spans) { spans = {}; M.pk.forEach(function (x) { if (x.pr !== 6 && x.pr !== 17) return; var k = x.pr + ':' + x.stream, s = spans[k]; if (!s) spans[k] = { pr: x.pr, stream: x.stream, first: x.no, last: x.no }; else s.last = x.no; }); }
      return spans[p.pr + ':' + p.stream];
    }
    function selectPacket(i, opts) {
      if (i < 0 || i >= N) return;
      var p = M.pk[i];
      st.sel = i; st.dis = dissect(p, M); st.node = null; st.msg = ''; st.err = null;
      st.conv = convSpan(p); st.role = {};
      if (p.lk) Object.keys(p.lk).forEach(function (k) { if (LINKS[k]) st.role[p.lk[k]] = LINKS[k] === 'resp' ? '←' : '→'; });
      if (!opts || !opts.nohist) { st.hist = st.hist.slice(0, st.hpos + 1); if (st.hist[st.hist.length - 1] !== i) st.hist.push(i); st.hpos = st.hist.length - 1; }
      renderRows(); if (!opts || !opts.noScroll) scrollToSel(opts && opts.center);
      renderTree(); renderHex(); status();
    }
    function moveSel(delta) {
      if (!st.view.length) return;
      var k = st.sel >= 0 ? st.pos[st.sel] : -1;
      k = Math.max(0, Math.min(st.view.length - 1, k < 0 ? 0 : k + delta));
      selectPacket(st.view[k]);
    }
    function histGo(d) {
      var k = st.hpos + d;
      while (k >= 0 && k < st.hist.length && st.pos[st.hist[k]] < 0) k += d;
      if (k < 0 || k >= st.hist.length) { toast(d < 0 ? 'No earlier packet in the history.' : 'No later packet in the history.'); return; }
      st.hpos = k; selectPacket(st.hist[k], { nohist: 1, center: true });
    }
    function convStep(d) {
      var p = curPkt(); if (!p || (p.pr !== 6 && p.pr !== 17)) { toast('Select a TCP or UDP packet first.'); return; }
      var k = st.pos[st.sel];
      for (var j = k + d; j >= 0 && j < st.view.length; j += d) { var x = M.pk[st.view[j]]; if (x.pr === p.pr && x.stream === p.stream) { selectPacket(st.view[j]); return; } }
      toast('No ' + (d > 0 ? 'next' : 'previous') + ' packet in this conversation is displayed.');
    }
    el.lrows.addEventListener('mousedown', function (e) { if (e.button === 2) return; var r = e.target.closest('.pk-row'); if (!r) return; selectPacket(+r.getAttribute('data-i'), { noScroll: true }); el.lbody.focus({ preventScroll: true }); });
    el.lrows.addEventListener('contextmenu', function (e) {
      var r = e.target.closest('.pk-row'); if (!r) return; e.preventDefault();
      selectPacket(+r.getAttribute('data-i'), { noScroll: true });
      var cells = r.querySelectorAll('.pk-c'), ci = Array.prototype.indexOf.call(cells, e.target.closest('.pk-c'));
      packetMenu(e.clientX, e.clientY, ci >= 0 ? cols()[ci] : null);
    });
    el.lhead.addEventListener('click', function (e) {
      var h = e.target.closest('.pk-hc'); if (!h) return;
      var k = h.getAttribute('data-k');
      if (!st.sort || st.sort.k !== k) st.sort = { k: k, d: 1 }; else if (st.sort.d > 0) st.sort.d = -1; else st.sort = null;
      computeView(); renderHead(); renderRows(); if (st.sel >= 0) scrollToSel(true);
    });
    el.lhead.addEventListener('contextmenu', function (e) {
      var h = e.target.closest('.pk-hc'); if (!h) return; e.preventDefault();
      var k = h.getAttribute('data-k'), items = [{ label: 'Align Left', nu: 1 }, { label: 'Align Center', nu: 1 }, { label: 'Align Right', nu: 1 }, { sep: 1 }, { label: 'Column Preferences…', nu: 1 }, { label: 'Edit Column', nu: 1 }, { label: 'Resize to Contents', nu: 1 }, { label: 'Resolve Names', check: st.resolve, disabled: k !== 'src' && k !== 'dst', fn: toggleResolve }, { sep: 1 }];
      COLS.forEach(function (c) { var on = c.opt ? st[c.opt] : !st.hide[c.k]; items.push({ label: c.t, check: on, disabled: c.k === 'info' || c.k === 'no', fn: function () { if (c.opt) st[c.opt] = !st[c.opt]; else if (st.hide[c.k]) delete st.hide[c.k]; else st.hide[c.k] = 1; save(); renderHead(); renderRows(); } }); });
      st.cc.forEach(function (f) { items.push({ label: FIELDS[f].n, check: true, fn: function () { removeCol(f); } }); });
      items.push({ sep: 1 }, { label: 'Remove this Column', disabled: k === 'info' || k === 'no', fn: function () { if (k.indexOf('cf:') === 0) removeCol(k.slice(3)); else { var c = COLS.filter(function (x) { return x.k === k; })[0]; if (c && c.opt) st[c.opt] = false; else st.hide[k] = 1; save(); renderHead(); renderRows(); } } });
      showMenu(items, e.clientX, e.clientY);
    });
    function removeCol(f) { st.cc = st.cc.filter(function (x) { return x !== f; }); if (st.sort && st.sort.k === 'cf:' + f) { st.sort = null; computeView(); } save(); renderHead(); renderRows(); }
    function applyColumn() {
      var x = st.node; if (!x || !x.a || !FIELDS[x.a] || FIELDS[x.a].t === 'P') { toast('Select a field in the packet details first.'); return; }
      if (st.cc.indexOf(x.a) < 0) st.cc.push(x.a);
      save(); renderHead(); renderRows(); T.log(TOOL, 'column', sid + ': ' + x.a);
      st.msg = 'Added column: ' + FIELDS[x.a].n + ' (' + x.a + ')'; status();
    }
    el.lbody.addEventListener('keydown', function (e) {
      var pg = Math.max(1, Math.floor(el.lbody.clientHeight / ROWH) - 2), k = e.key;
      if (k === 'ArrowDown') moveSel(1); else if (k === 'ArrowUp') moveSel(-1); else if (k === 'PageDown') moveSel(pg); else if (k === 'PageUp') moveSel(-pg);
      else if (k === 'Home') moveSel(-1e9); else if (k === 'End') moveSel(1e9); else return;
      e.preventDefault();
    });

    var tnodes = [];
    function keyOf(path, x) { return path + '/' + (x.a || x.l.split(':')[0].replace(/[\d.]+/g, '#')); }
    function sevOf(x) {
      if (x._sv !== undefined) return x._sv;
      var m = /^\[Expert Info \((\w+)\//.exec(x.l), s = m ? SEV[m[1]] || 0 : 0;
      if (x.c) x.c.forEach(function (y) { s = Math.max(s, sevOf(y)); });
      return (x._sv = s);
    }
    function renderTree() {
      tnodes = [];
      if (!st.dis) { el.tree.innerHTML = ''; return; }
      var html = [];
      (function walk(list, depth, path) {
        list.forEach(function (x) {
          if (x.h) return;
          var key = keyOf(path, x), kids = x.c && x.c.some(function (y) { return !y.h; }), open = kids && st.exp[key], id = tnodes.length, sv = sevOf(x);
          tnodes.push(x); x._k = key;
          html.push('<div class="pk-tn' + (st.node === x ? ' pk-tsel' : '') + (sv && depth ? ' pk-sv' + sv : '') + (x.a && LINKS[x.a] ? ' pk-tlink' : '') + '" data-n="' + id + '" style="padding-left:' + (2 + depth * 18) + 'px"><span class="pk-tw' + (kids ? (open ? ' pk-two' : ' pk-twc') : '') + '"></span><span class="pk-tl">' + esc(x.l) + '</span></div>');
          if (open) walk(x.c, depth + 1, key);
        });
      })(st.dis.tree, 0, '');
      el.tree.innerHTML = html.join('');
      var s = el.tree.querySelector('.pk-tsel'); if (s && s.scrollIntoView) { var r = s.getBoundingClientRect(), t = el.tree.getBoundingClientRect(); if (r.top < t.top || r.bottom > t.bottom) s.scrollIntoView({ block: 'nearest' }); }
    }
    function setAll(open, list, path) { if (!st.dis) return; (list || st.dis.tree).forEach(function (x) { var key = keyOf(path || '', x); if (x.c && x.c.length) { if (open) st.exp[key] = 1; else delete st.exp[key]; setAll(open, x.c, key); } }); }
    function selectNode(x) { st.node = x; st.msg = ''; st.err = null; renderTree(); renderHex(); status(); }
    function linked() { var x = st.node, p = curPkt(); return x && p && x.a && LINKS[x.a] && p.lk && p.lk[x.a] ? p.lk[x.a] : 0; }
    el.tree.addEventListener('click', function (e) {
      var n = e.target.closest('.pk-tn'); if (!n) return;
      var x = tnodes[+n.getAttribute('data-n')];
      if (e.target.classList.contains('pk-tw') && x.c && x.c.length) { if (st.exp[x._k]) delete st.exp[x._k]; else st.exp[x._k] = 1; }
      selectNode(x);
    });
    el.tree.addEventListener('dblclick', function (e) {
      var n = e.target.closest('.pk-tn'); if (!n) return; var x = tnodes[+n.getAttribute('data-n')];
      if (x.c && x.c.length) { if (st.exp[x._k]) delete st.exp[x._k]; else st.exp[x._k] = 1; renderTree(); }
      else { st.node = x; var l = linked(); if (l) goTo(l); }
    });
    el.tree.addEventListener('contextmenu', function (e) { var n = e.target.closest('.pk-tn'); if (!n) return; e.preventDefault(); selectNode(tnodes[+n.getAttribute('data-n')]); fieldMenu(e.clientX, e.clientY); });
    el.tree.addEventListener('keydown', function (e) {
      if (!st.node) return;
      var i = tnodes.indexOf(st.node), x = st.node;
      if (e.key === 'ArrowDown' && i < tnodes.length - 1) selectNode(tnodes[i + 1]);
      else if (e.key === 'ArrowUp' && i > 0) selectNode(tnodes[i - 1]);
      else if (e.key === 'ArrowRight' && x.c && x.c.length) { st.exp[x._k] = 1; if (e.shiftKey) setAll(true, x.c, x._k); renderTree(); }
      else if (e.key === 'ArrowLeft' && x.c) { delete st.exp[x._k]; if (e.shiftKey) setAll(false, x.c, x._k); renderTree(); }
      else return;
      e.preventDefault();
    });

    function layerOf(x) { if (!x || !st.dis) return null; var top = null; st.dis.tree.forEach(function (t) { if (top || t.h) return; (function has(n) { if (n === x) return true; return n.c ? n.c.some(has) : false; })(t) && (top = t); }); return top; }
    function renderHex() {
      if (!st.dis) { el.hex.innerHTML = ''; return; }
      var b = st.dis.bytes, x = st.node, lo = x && x.n ? x.o : -1, hi = x && x.n ? x.o + x.n : -1, L = layerOf(x), plo = L && L !== x && L.n ? L.o : -1, phi = L && L !== x && L.n ? L.o + L.n : -1, rows = [];
      for (var o = 0; o < b.length; o += 16) {
        var h = '', a = '';
        for (var k = 0; k < 16; k++) {
          var i = o + k;
          if (i < b.length) { var c = i >= lo && i < hi ? ' class="pk-hl"' : i >= plo && i < phi ? ' class="pk-hp"' : ''; h += '<span data-o="' + i + '"' + c + '>' + hex(b[i]) + '</span>'; a += '<span data-o="' + i + '"' + c + '>' + (b[i] >= 32 && b[i] < 127 ? esc(String.fromCharCode(b[i])) : '.') + '</span>'; }
          else h += '<span class="pk-hpad">  </span>';
          if (k === 7) { h += '<i class="pk-hsp"></i>'; a += '<i class="pk-asp"></i>'; }
        }
        rows.push('<div class="pk-hr"><span class="pk-ho">' + hex(o, 4) + '</span><span class="pk-hh">' + h + '</span><span class="pk-ha">' + a + '</span></div>');
      }
      el.hex.innerHTML = rows.join('');
      var f = el.hex.querySelector('.pk-hl'); if (f && f.scrollIntoView) { var r = f.getBoundingClientRect(), t = el.hex.getBoundingClientRect(); if (r.top < t.top || r.bottom > t.bottom) f.scrollIntoView({ block: 'nearest' }); }
    }
    function fieldAt(off) {
      var best = null, bestChain = null;
      (function walk(list, path, anc) {
        list.forEach(function (x) {
          if (x.h) return;
          var key = keyOf(path, x);
          if (x.n > 0 && off >= x.o && off < x.o + x.n && x.a !== 'frame') { best = x; bestChain = anc.slice(); }
          if (x.c) walk(x.c, key, anc.concat([key]));
        });
      })(st.dis.tree, '', []);
      return best ? { x: best, chain: bestChain } : null;
    }
    el.hex.addEventListener('click', function (e) {
      var s = e.target.closest('[data-o]'); if (!s || !st.dis) return;
      var r = fieldAt(+s.getAttribute('data-o')); if (!r) return;
      r.chain.forEach(function (k) { st.exp[k] = 1; });
      selectNode(r.x);
    });
    el.hex.addEventListener('mouseover', function (e) {
      var s = e.target.closest('[data-o]'); if (!s || !st.dis) return;
      var r = fieldAt(+s.getAttribute('data-o')); if (!r) return;
      var f = r.x.a && FIELDS[r.x.a]; el.sl.textContent = f ? f.n + ' (' + r.x.a + ')' : r.x.l.slice(0, 120);
    });
    el.hex.addEventListener('mouseleave', status);

    var compiledT = null;
    function validate() {
      var v = el.fin.value, c = compile(v);
      el.fin.classList.remove('pk-ok', 'pk-bad', 'pk-warnf');
      if (v.trim()) el.fin.classList.add(c.ok ? (c.warn ? 'pk-warnf' : 'pk-ok') : 'pk-bad');
      el.fclr.hidden = !v;
      st.err = c.ok ? null : c.error; st.warn = c.ok ? c.warn : null; st.msg = st.err || st.warn || '';
      el.fin.title = st.msg || '';
      status();
      return c;
    }
    function applyFilterExpr(expr, quiet) {
      el.fin.value = expr; var c = validate();
      if (!c.ok) { el.fin.focus(); return false; }
      clearTimeout(compiledT);
      compiledT = setTimeout(function () {
        var r = applyFilter(M, expr);
        st.applied = expr.trim(); st.filter = st.applied;
        setDisplayed(r.idx);
        if (st.applied) {
          G.hist = [st.applied].concat(G.hist.filter(function (h) { return h !== st.applied; })).slice(0, 20);
          if (!quiet) T.log(TOOL, 'filter', sid + ': ' + st.applied + ' => ' + r.idx.length);
        }
        S.filter = st.applied; save();
        st.msg = st.warn || ''; status();
      }, 10);
      hideSugg();
      return true;
    }
    function lastTok() { var v = el.fin.value, pos = el.fin.selectionStart || v.length, m = /[A-Za-z0-9_.\-]+$/.exec(v.slice(0, pos)); return m ? { s: m[0], at: pos - m[0].length, end: pos } : null; }
    var suggSel = -1;
    function showSugg() {
      var t = lastTok(); if (!t || t.s.length < 2 || /^\d/.test(t.s)) { hideSugg(); return; }
      var list = suggest(t.s, 12).filter(function (f) { return f !== t.s; });
      if (!list.length) { hideSugg(); return; }
      suggSel = -1;
      el.sugg.innerHTML = list.map(function (f, i) { return '<div class="pk-sg" data-f="' + esc(f) + '" data-i="' + i + '"><b>' + esc(f) + '</b><span>' + esc(FIELDS[f].n) + '</span></div>'; }).join('');
      el.sugg.hidden = false;
    }
    function hideSugg() { el.sugg.hidden = true; suggSel = -1; }
    function takeSugg(f) { var t = lastTok(); if (!t) return; var v = el.fin.value; el.fin.value = v.slice(0, t.at) + f + v.slice(t.end); var p = t.at + f.length; el.fin.setSelectionRange(p, p); el.fin.focus(); hideSugg(); validate(); }
    el.fin.addEventListener('input', function () { validate(); showSugg(); });
    el.fin.addEventListener('keydown', function (e) {
      var items = el.sugg.hidden ? [] : el.sugg.querySelectorAll('.pk-sg');
      if (items.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { suggSel = (suggSel + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length; items.forEach(function (x, i) { x.classList.toggle('pk-sgon', i === suggSel); }); e.preventDefault(); return; }
      if (items.length && (e.key === 'Tab' || (e.key === 'Enter' && suggSel >= 0))) { takeSugg(items[Math.max(0, suggSel)].getAttribute('data-f')); e.preventDefault(); return; }
      if (e.key === 'Escape') { hideSugg(); return; }
      if (e.key === 'Enter') { e.preventDefault(); applyFilterExpr(el.fin.value); }
    });
    el.fin.addEventListener('blur', function () { setTimeout(hideSugg, 150); });
    el.sugg.addEventListener('mousedown', function (e) { var s = e.target.closest('.pk-sg'); if (s) { e.preventDefault(); takeSugg(s.getAttribute('data-f')); } });
    q('.pk-fapply').addEventListener('click', function () { applyFilterExpr(el.fin.value); });
    el.fclr.addEventListener('click', function () { applyFilterExpr(''); el.fin.focus(); });
    q('.pk-fhist').addEventListener('click', function (e) {
      var r = q('.pk-fwrap').getBoundingClientRect();
      var items = G.hist.length ? G.hist.map(function (h) { return { label: h, mono: 1, fn: function () { applyFilterExpr(h); } }; }) : [{ label: 'No recent display filters', disabled: 1 }];
      showMenu(items, r.left, r.bottom, 0, null, r.width);
    });
    function bookmarkItems() {
      var cur = el.fin.value.trim(), c = compile(cur), items = [];
      items.push({ label: 'Save this filter', disabled: !cur || !c.ok || G.bm.some(function (b) { return b.f === cur; }), fn: function () { G.bm.push({ f: cur }); G.bm = G.bm.slice(-30); T.saveState(); st.msg = 'Saved filter: ' + cur; status(); } });
      items.push({ label: 'Remove this filter', disabled: !G.bm.some(function (b) { return b.f === cur; }), fn: function () { G.bm = G.bm.filter(function (b) { return b.f !== cur; }); T.saveState(); } });
      items.push({ label: 'Manage Display Filters', nu: 1 }, { label: 'Manage Filter Expressions', nu: 1 }, { label: 'Display Filter Expression…', fn: exprDialog }, { sep: 1 });
      G.bm.forEach(function (b) { items.push({ label: b.f, mono: 1, fn: function () { applyFilterExpr(b.f); } }); });
      if (G.bm.length) items.push({ sep: 1 });
      STARTERS.forEach(function (s) { items.push({ label: s[0], note: s[1], fn: function () { applyFilterExpr(s[1]); } }); });
      return items;
    }
    q('.pk-bmb').addEventListener('click', function (e) { var r = e.currentTarget.getBoundingClientRect(); showMenu(bookmarkItems(), r.left, r.bottom); });
    q('.pk-fplus').addEventListener('click', function () { notUsed('Filter buttons are not used in this course. Save filters with the bookmark at the left of the filter bar.'); });

    var pops = [], menuOpen = null;
    function closeMenus(from) {
      from = from || 0;
      while (pops.length > from) pops.pop().remove();
      if (!from) { menuOpen = null; app.querySelectorAll('.pk-mbon').forEach(function (b) { b.classList.remove('pk-mbon'); }); }
    }
    function showMenu(items, x, y, level, anchor, minw) {
      level = level || 0; closeMenus(level);
      var d = document.createElement('div'); d.className = 'pk-pop'; d.setAttribute('role', 'menu');
      d.innerHTML = items.map(function (it, i) {
        if (it.sep) return '<div class="pk-msep"></div>';
        if (it.head) return '<div class="pk-mhead">' + esc(it.head) + '</div>';
        return '<div class="pk-mi' + (it.disabled ? ' pk-mdis' : '') + (it.mono ? ' pk-mmono' : '') + '" data-i="' + i + '" role="menuitem"><span class="pk-mck">' + (it.check ? '✓' : '') + '</span><span class="pk-ml">' + esc(it.label) + (it.note ? '<em>' + esc(it.note) + '</em>' : '') + '</span><span class="pk-mk">' + (it.key ? esc(it.key) : '') + '</span><span class="pk-msub">' + (it.sub ? '›' : '') + '</span></div>';
      }).join('');
      if (minw) d.style.minWidth = minw + 'px';
      app.appendChild(d); pops.push(d);
      var w = d.offsetWidth, h = d.offsetHeight, W = window.innerWidth, H = window.innerHeight;
      if (anchor) { x = anchor.right - 3; y = anchor.top - 4; if (x + w > W - 4) x = Math.max(4, anchor.left - w + 3); }
      d.style.left = Math.max(4, Math.min(x, W - w - 4)) + 'px';
      d.style.top = Math.max(4, Math.min(y, H - h - 4)) + 'px';
      function openSub(b, it) {
        if (b.classList.contains('pk-mion') && pops.length > level + 1) return;
        d.querySelectorAll('.pk-mion').forEach(function (z) { z.classList.remove('pk-mion'); });
        b.classList.add('pk-mion');
        showMenu(typeof it.sub === 'function' ? it.sub() : it.sub, 0, 0, level + 1, b.getBoundingClientRect());
      }
      d.addEventListener('mouseover', function (e) {
        var b = e.target.closest('.pk-mi'); if (!b) return; var it = items[+b.getAttribute('data-i')];
        if (it.sub && !it.disabled) openSub(b, it);
        else { d.querySelectorAll('.pk-mion').forEach(function (z) { z.classList.remove('pk-mion'); }); closeMenus(level + 1); }
      });
      d.addEventListener('click', function (e) {
        var b = e.target.closest('.pk-mi'); if (!b) return; var it = items[+b.getAttribute('data-i')];
        if (it.disabled) return;
        if (it.sub) { openSub(b, it); return; }
        closeMenus(0);
        if (it.nu) notUsed(it.nu); else if (it.fn) it.fn();
      });
      return d;
    }
    function docDown(e) {
      if (!app.isConnected) { document.removeEventListener('mousedown', docDown, true); document.removeEventListener('keydown', docKey, true); return; }
      if (pops.length && !e.target.closest('.pk-pop') && !e.target.closest('.pk-mb')) closeMenus(0);
    }
    document.addEventListener('mousedown', docDown, true);

    function curPkt() { return st.sel >= 0 ? M.pk[st.sel] : null; }
    function isHttp(p) { return p && p.pr === 6 && (p.sp === 80 || p.dp === 80 || M.pk.some(function (x) { return x.stream === p.stream && x.pr === 6 && x.pl && x.pl.off === 0 && x.pl.pdu.fv.http; })); }
    function isTls(p) { return p && p.pr === 6 && M.pk.some(function (x) { return x.stream === p.stream && x.pr === 6 && x.pl && x.pl.off === 0 && x.pl.pdu.fv.tls; }); }
    function toggleMark() { var p = curPkt(); if (!p) return; M.marks[p.no] = M.marks[p.no] ? 0 : 1; if (!M.marks[p.no]) delete M.marks[p.no]; save(); renderRows(); status(); T.log(TOOL, 'mark', sid + ' #' + p.no + (M.marks[p.no] ? ' marked' : ' unmarked')); }
    function markAll(on) { st.disp.forEach(function (i) { var n = M.pk[i].no; if (on) M.marks[n] = 1; else delete M.marks[n]; }); save(); renderRows(); status(); }
    function convFilter(kind) {
      var p = curPkt(); if (!p) return;
      if (kind === 'eth') applyFilterExpr('eth.addr == ' + p.smac + ' && eth.addr == ' + p.dmac);
      else if (kind === 'ip') applyFilterExpr('ip.addr == ' + p.src + ' && ip.addr == ' + p.dst);
      else applyFilterExpr(kind + '.stream eq ' + p.stream);
    }
    function toggleResolve() { st.resolve = !st.resolve; save(); renderRows(); }
    function colFilter(p, c) {
      if (!c) return null;
      switch (c.k) {
        case 'no': return 'frame.number == ' + p.no;
        case 'src': return 'ip.src == ' + p.src;
        case 'dst': return 'ip.dst == ' + p.dst;
        case 'len': return 'frame.len == ' + p.len;
        case 'stream': return p.pr === 6 ? 'tcp.stream eq ' + p.stream : p.pr === 17 ? 'udp.stream eq ' + p.stream : null;
        case 'proto': var pr = p.proto.toLowerCase().replace(/v[\d.]+$/, ''); return FIELDS[pr] ? pr : null;
        default: if (c.f) { var v = vals(p, c.f, M); return v && v.length ? nodeFilter({ a: c.f, v: v[0], l: '' }) : null; } return null;
      }
    }
    function filterSub(f, prepare) {
      var dis = !f, go = function (x) { if (prepare) { el.fin.value = x; validate(); el.fin.focus(); } else applyFilterExpr(x); };
      return [
        { label: 'Selected', disabled: dis, fn: function () { go(f); } },
        { label: 'Not Selected', disabled: dis, fn: function () { go('!(' + f + ')'); } },
        { label: '…and Selected', disabled: dis, fn: function () { go(combine('&&', f)); } },
        { label: '…or Selected', disabled: dis, fn: function () { go(combine('||', f)); } },
        { label: '…and not Selected', disabled: dis, fn: function () { go(combine('&&!', f)); } },
        { label: '…or not Selected', disabled: dis, fn: function () { go(combine('||!', f)); } }
      ];
    }
    function convSub() {
      var p = curPkt();
      return [{ label: 'Ethernet', disabled: !p, fn: function () { convFilter('eth'); } }, { label: 'IPv4', disabled: !p, fn: function () { convFilter('ip'); } }, { label: 'IPv6', disabled: true }, { label: 'TCP', disabled: !p || p.pr !== 6, fn: function () { convFilter('tcp'); } }, { label: 'UDP', disabled: !p || p.pr !== 17, fn: function () { convFilter('udp'); } }];
    }
    function followSub() {
      var p = curPkt();
      return [
        { label: 'TCP Stream', key: 'Ctrl+Alt+Shift+T', disabled: !p || p.pr !== 6, fn: function () { follow('tcp', p.stream); } },
        { label: 'UDP Stream', key: 'Ctrl+Alt+Shift+U', disabled: !p || p.pr !== 17, fn: function () { follow('udp', p.stream); } },
        { label: 'DCCP Stream', disabled: true },
        { label: 'TLS Stream', key: 'Ctrl+Alt+Shift+S', disabled: !isTls(p), nu: 'Not used in this course: following a TLS stream needs the session keys, which these captures do not have. Use Follow TCP Stream to see the encrypted records.' },
        { label: 'HTTP Stream', key: 'Ctrl+Alt+Shift+H', disabled: !isHttp(p), fn: function () { follow('tcp', p.stream, 'HTTP'); } },
        { label: 'HTTP/2 Stream', disabled: true }, { label: 'QUIC Stream', disabled: true }, { label: 'SIP Call', disabled: true }
      ];
    }
    function copySub(p, f) {
      return [
        { label: 'Summary as Text', disabled: !p, fn: function () { copy([p.no, timeOf(p), p.src, p.dst, p.proto, p.len, p.info].join('\t')); } },
        { label: '…as CSV', disabled: !p, fn: function () { copy([p.no, timeOf(p), p.src, p.dst, p.proto, p.len, p.info].map(function (x) { return '"' + String(x).replace(/"/g, '""') + '"'; }).join(',')); } },
        { sep: 1 },
        { label: 'Description', disabled: !st.node, fn: function () { copy(st.node.l); } },
        { label: 'Field Name', disabled: !(st.node && st.node.a), fn: function () { copy(st.node.a); } },
        { label: 'Value', disabled: !st.node, fn: function () { copy(st.node.l.replace(/^[^:]*:\s*/, '')); } },
        { label: 'As Filter', key: 'Ctrl+Shift+C', disabled: !f, fn: function () { copy(f); } },
        { sep: 1 },
        { label: 'Bytes as Hex + ASCII Dump', disabled: !st.dis, fn: function () { copy(hexDump(st.dis.bytes, 0)); } },
        { label: '…as Hex Stream', disabled: !st.dis, fn: function () { var s = ''; for (var i = 0; i < st.dis.bytes.length; i++) s += hex(st.dis.bytes[i]); copy(s); } }
      ];
    }
    function packetMenu(x, y, col) {
      var p = curPkt(); if (!p) return;
      var f = colFilter(p, col);
      showMenu([
        { label: 'Mark/Unmark Packet', key: 'Ctrl+M', fn: toggleMark },
        { label: 'Ignore/Unignore Packet', key: 'Ctrl+D', nu: 1 },
        { label: 'Set/Unset Time Reference', key: 'Ctrl+T', nu: 1 },
        { label: 'Time Shift…', key: 'Ctrl+Shift+T', nu: 1 },
        { label: 'Packet Comments', sub: [{ label: 'Add New Comment…', nu: 1 }] },
        { sep: 1 },
        { label: 'Edit Resolved Name', nu: 1 },
        { sep: 1 },
        { label: 'Apply as Filter', sub: function () { return filterSub(f, false); } },
        { label: 'Prepare as Filter', sub: function () { return filterSub(f, true); } },
        { label: 'Conversation Filter', sub: convSub },
        { label: 'Colorize Conversation', sub: [{ label: 'Ethernet', nu: 1 }, { label: 'IPv4', nu: 1 }, { label: 'TCP', nu: 1 }, { label: 'UDP', nu: 1 }] },
        { label: 'SCTP', sub: [{ label: 'Analyse this Association', disabled: true }] },
        { label: 'Follow', sub: followSub },
        { sep: 1 },
        { label: 'Copy', sub: function () { return copySub(p, f); } },
        { sep: 1 },
        { label: 'Protocol Preferences', sub: [{ label: 'Open Protocol Preferences…', nu: 1 }] },
        { label: 'Decode As…', nu: 1 },
        { label: 'Show Packet in New Window', nu: 1 }
      ], x, y);
    }
    function combine(op, f) { var cur = el.fin.value.trim(); if (!cur) return op === '!' ? '!(' + f + ')' : op === '&&!' || op === '||!' ? '!(' + f + ')' : f; return op === '&&' ? '(' + cur + ') && (' + f + ')' : op === '||' ? '(' + cur + ') || (' + f + ')' : op === '&&!' ? '(' + cur + ') && !(' + f + ')' : op === '||!' ? '(' + cur + ') || !(' + f + ')' : '!(' + f + ')'; }
    function fieldMenu(x, y) {
      var f = nodeFilter(st.node), kids = st.node && st.node.c && st.node.c.length;
      showMenu([
        { label: 'Expand Subtrees', key: 'Shift+Right', disabled: !kids, fn: function () { st.exp[st.node._k] = 1; setAll(true, st.node.c, st.node._k); renderTree(); } },
        { label: 'Collapse Subtrees', key: 'Shift+Left', disabled: !kids, fn: function () { delete st.exp[st.node._k]; setAll(false, st.node.c, st.node._k); renderTree(); } },
        { label: 'Expand All', key: 'Ctrl+Right', fn: function () { setAll(true); renderTree(); } },
        { label: 'Collapse All', key: 'Ctrl+Left', fn: function () { setAll(false); renderTree(); } },
        { sep: 1 },
        { label: 'Apply as Column', key: 'Ctrl+Shift+I', disabled: !(st.node && st.node.a && FIELDS[st.node.a] && FIELDS[st.node.a].t !== 'P'), fn: applyColumn },
        { sep: 1 },
        { label: 'Apply as Filter', sub: function () { return filterSub(f, false); } },
        { label: 'Prepare as Filter', sub: function () { return filterSub(f, true); } },
        { label: 'Conversation Filter', sub: convSub },
        { label: 'Colorize with Filter', sub: [{ label: 'New Coloring Rule…', nu: 1 }] },
        { label: 'Follow', sub: followSub },
        { sep: 1 },
        { label: 'Copy', sub: function () { return copySub(curPkt(), f); } },
        { label: 'Show Packet Bytes…', key: 'Ctrl+Shift+O', nu: 1 },
        { label: 'Export Packet Bytes…', key: 'Ctrl+Shift+X', nu: NUSAVE },
        { sep: 1 },
        { label: 'Wiki Protocol Page', nu: 1 },
        { label: 'Filter Field Reference', fn: exprDialog },
        { label: 'Protocol Preferences', sub: [{ label: 'Open Protocol Preferences…', nu: 1 }] },
        { sep: 1 },
        { label: 'Decode As…', key: 'Ctrl+Shift+U', nu: 1 },
        { label: 'Go to Linked Packet', disabled: !linked(), fn: function () { goTo(linked()); } },
        { label: 'Show Linked Packet in New Window', disabled: true }
      ], x, y);
    }
    function copy(s) { try { navigator.clipboard.writeText(s).then(function () { st.msg = 'Copied: ' + s.slice(0, 80); status(); }, function () { toast('The browser blocked copying.'); }); } catch (e) { toast('The browser blocked copying.'); } }
    function goTo(n) {
      n = parseInt(n, 10);
      if (!(n >= 1 && n <= N)) { st.msg = 'There is no packet ' + (isNaN(n) ? '' : n + ' ') + '(1 to ' + N + ').'; status(); return false; }
      if (st.pos[n - 1] < 0) { st.msg = 'Packet ' + n + ' is hidden by the display filter. Clear the filter to go to it.'; status(); return false; }
      selectPacket(n - 1, { center: true }); T.log(TOOL, 'goto', sid + ' #' + n); return true;
    }
    function nextMarked(dir) {
      var k0 = st.sel >= 0 ? st.pos[st.sel] : -1;
      for (var s = 1; s <= st.view.length; s++) { var k = ((k0 + dir * s) % st.view.length + st.view.length) % st.view.length; if (M.marks[M.pk[st.view[k]].no]) { selectPacket(st.view[k], { center: true }); return; } }
      st.msg = 'No marked packets are displayed.'; status();
    }
    function showGo() { el.findbar.hidden = true; el.gobar.hidden = false; el.goin.value = ''; el.goin.focus(); }
    function showFind() { el.gobar.hidden = true; el.findbar.hidden = false; el.fq.focus(); el.fq.select(); }
    el.goin.addEventListener('keydown', function (e) { if (e.key === 'Enter') { if (goTo(el.goin.value)) { el.gobar.hidden = true; el.lbody.focus({ preventScroll: true }); } } else if (e.key === 'Escape') el.gobar.hidden = true; });
    q('.pk-gogo').addEventListener('click', function () { if (goTo(el.goin.value)) el.gobar.hidden = true; });
    q('.pk-gox').addEventListener('click', function () { el.gobar.hidden = true; });

    var findRun = 0;
    function findValidate() {
      var t = el.ft.value; el.fq.classList.remove('pk-ok', 'pk-bad');
      el.fq.placeholder = t === 'df' ? 'Enter a display filter …' : t === 'hex' ? 'Enter a hex value, for example 4d 5a' : t === 're' ? 'Enter a regular expression …' : 'Enter a string …';
      if (t === 'df' && el.fq.value.trim()) el.fq.classList.add(compile(el.fq.value).ok ? 'pk-ok' : 'pk-bad');
      el.fw.disabled = t === 'df' || t === 'hex';
    }
    el.ft.addEventListener('change', findValidate);
    el.fq.addEventListener('input', findValidate);
    el.fq.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); findPacket(1); } else if (e.key === 'Escape') el.findbar.hidden = true; });
    q('.pk-fgo').addEventListener('click', function () { findPacket(1); });
    q('.pk-fx').addEventListener('click', function () { el.findbar.hidden = true; findRun++; });
    function walkNodes(list, fn, path, chain) { list.forEach(function (x) { if (x.h) return; var k = keyOf(path || '', x); fn(x, chain || []); if (x.c) walkNodes(x.c, fn, k, (chain || []).concat([k])); }); }
    function findPacket(dir) {
      var type = el.ft.value, qv = el.fq.value, where = el.fw.value, cs = el.fcase.checked, test, re = null;
      if (!el.findbar.hidden && !qv.trim()) { toast('Enter something to search for.'); return; }
      if (el.findbar.hidden) { showFind(); return; }
      if (type === 'df') { var c = compile(qv); if (!c.ok) { st.err = c.error; st.msg = c.error; status(); return; } test = function (p) { return c.test(p, M); }; }
      else if (type === 'hex') {
        var hx = qv.replace(/0x/gi, '').replace(/[^0-9a-f]/gi, '');
        if (!hx || hx.length % 2) { toast('Enter an even number of hex digits.'); return; }
        var nd = hx.match(/../g).map(function (h) { return parseInt(h, 16); });
        test = function (p) { var b = frameBytes(p); outer: for (var i = 0; i <= b.length - nd.length; i++) { for (var j = 0; j < nd.length; j++) if (b[i + j] !== nd[j]) continue outer; return true; } return false; };
      } else {
        if (type === 're') { try { re = new RegExp(qv, cs ? '' : 'i'); } catch (e) { st.msg = 'Invalid regular expression: ' + e.message; st.err = st.msg; status(); return; } }
        else { var s0 = cs ? qv : qv.toLowerCase(); re = { test: function (t) { return (cs ? t : t.toLowerCase()).indexOf(s0) >= 0; } }; }
        if (where === 'list') test = function (p) { return re.test(cols().map(function (c) { return String(cellVal(p, c.k)); }).join(' ')); };
        else if (where === 'bytes') test = function (p) { return re.test(bytesStr(frameBytes(p))); };
        else test = function (p) { var d = dissect(p, M), hit = false; walkNodes(d.tree, function (x) { if (!hit && re.test(x.l)) hit = true; }); return hit; };
      }
      var n = st.view.length, k0 = st.sel >= 0 ? st.pos[st.sel] : -1, s = 1, run = ++findRun;
      if (!n) return;
      st.msg = 'Searching for ' + qv + '…'; st.err = null; status();
      (function chunk() {
        if (run !== findRun) return;
        var end = Math.min(n, s + 2500);
        for (; s <= end; s++) {
          var k = ((k0 + dir * s) % n + n) % n, i = st.view[k];
          if (test(M.pk[i])) {
            selectPacket(i, { center: true });
            if (type !== 'df' && type !== 'hex' && where === 'tree') { var hit = null; walkNodes(st.dis.tree, function (x, ch) { if (!hit && re.test(x.l)) hit = { x: x, ch: ch }; }); if (hit) { hit.ch.forEach(function (kk) { st.exp[kk] = 1; }); selectNode(hit.x); } }
            T.log(TOOL, 'find', sid + ': ' + type + ' ' + qv + ' => #' + M.pk[i].no);
            return;
          }
        }
        if (s > n) { st.msg = type === 'df' ? 'No packet matched that display filter.' : type === 'hex' ? 'No packet contained those bytes.' : 'No packet contained that string in its ' + (where === 'list' ? 'packet list columns.' : where === 'bytes' ? 'bytes.' : 'details.'); status(); return; }
        setTimeout(chunk, 0);
      })();
    }

    function setTF(v) { st.tf = v; save(); renderHead(); renderRows(); }
    function zoom(d) { st.zoom = d === 0 ? 0 : Math.max(-3, Math.min(5, st.zoom + d)); var fs = 12 + st.zoom; ROWH = Math.round(fs * 1.55); app.style.setProperty('--pk-fs', fs + 'px'); app.style.setProperty('--pk-rowh', ROWH + 'px'); renderRows(); }
    function toggleView(k) {
      st.view3[k] = !st.view3[k];
      var map = { list: '.pk-list', tree: '.pk-tree', hex: '.pk-hex', tb: '.pk-toolbar', fb: '.pk-fbar', sb: '.pk-status' };
      q(map[k]).hidden = !st.view3[k];
      var sp = app.querySelectorAll('.pk-split'); sp[0].hidden = !(st.view3.list && (st.view3.tree || st.view3.hex)); sp[1].hidden = !(st.view3.tree && st.view3.hex);
      schedRows();
    }
    function resetLayout() { el.list.style.flex = ''; el.tree.style.flex = ''; Object.keys(st.view3).forEach(function (k) { if (!st.view3[k]) toggleView(k); }); zoom(0); }
    function tfItems() {
      return TFMENU.map(function (x) { var ok = TFS.some(function (y) { return y[0] === x[0]; }); return { label: x[1], key: x[2], check: st.tf === x[0], nu: ok ? 0 : 'Not used in this course: capture times are shown in UTC. Choose UTC Date and Time of Day.', fn: ok ? function () { setTF(x[0]); } : null }; }).concat([{ sep: 1 }, { label: 'Automatic (from capture file)', check: true, fn: function () {} }, { label: 'Seconds', nu: 1 }, { label: 'Milliseconds', nu: 1 }, { label: 'Microseconds', nu: 1 }, { sep: 1 }, { label: 'Display Seconds With Hours and Minutes', key: 'Ctrl+Alt+0', nu: 1 }]);
    }
    function exportSub() { return [{ label: 'DICOM…', nu: 1 }, { label: 'FTP-DATA…', fn: function () { exportObjects('ftp'); } }, { label: 'HTTP…', fn: function () { exportObjects('http'); } }, { label: 'IMF…', nu: 1 }, { label: 'SMB…', fn: function () { exportObjects('smb'); } }, { label: 'TFTP…', nu: 1 }]; }
    function nuList(names) { return names.map(function (n) { return n === '-' ? { sep: 1 } : n.slice(-1) === '>' ? { label: n.slice(0, -1).trim(), sub: [{ label: '(not used in this course)', disabled: true }] } : { label: n, nu: 1 }; }); }
    var MENUS = {
      File: function () { return [
        { label: 'Open…', key: 'Ctrl+O', fn: openOther },
        { label: 'Open Recent', sub: function () { return [{ label: FILE, fn: function () {} }, { sep: 1 }, { label: 'Clear Menu', nu: 1 }]; } },
        { label: 'Merge…', nu: 1 }, { label: 'Import from Hex Dump…', nu: 1 }, { label: 'Close', key: 'Ctrl+W', nu: 1 },
        { sep: 1 },
        { label: 'Save', key: 'Ctrl+S', nu: NUSAVE }, { label: 'Save As…', key: 'Ctrl+Shift+S', nu: NUSAVE }, { label: 'File Set', sub: [{ label: 'List Files', disabled: true }] },
        { sep: 1 },
        { label: 'Export Specified Packets…', nu: NUSAVE }, { label: 'Export Packet Dissections', sub: [{ label: 'As Plain Text…', nu: NUSAVE }, { label: 'As CSV…', nu: NUSAVE }, { label: 'As JSON…', nu: NUSAVE }] },
        { label: 'Export Packet Bytes…', key: 'Ctrl+Shift+X', nu: NUSAVE }, { label: 'Export PDUs to File…', nu: NUSAVE }, { label: 'Strip Headers…', nu: 1 }, { label: 'Export TLS Session Keys…', nu: 1 },
        { label: 'Export Objects', sub: exportSub },
        { sep: 1 },
        { label: 'Print…', key: 'Ctrl+P', nu: 1 },
        { sep: 1 },
        { label: 'Quit', key: 'Ctrl+Q', nu: params.back ? 'Use Back to the lab above the window to leave the capture.' : NU }
      ]; },
      Edit: function () { var p = curPkt(); return [
        { label: 'Copy', sub: function () { return copySub(p, nodeFilter(st.node)); } },
        { label: 'Find Packet…', key: 'Ctrl+F', fn: showFind },
        { label: 'Find Next', key: 'Ctrl+N', fn: function () { if (el.fq.value) findPacket(1); else showFind(); } },
        { label: 'Find Previous', key: 'Ctrl+B', fn: function () { if (el.fq.value) findPacket(-1); else showFind(); } },
        { sep: 1 },
        { label: 'Mark/Unmark Packet', key: 'Ctrl+M', disabled: !p, fn: toggleMark },
        { label: 'Mark All Displayed', key: 'Ctrl+Shift+M', fn: function () { markAll(true); } },
        { label: 'Unmark All Displayed', key: 'Ctrl+Alt+M', fn: function () { markAll(false); } },
        { label: 'Next Mark', key: 'Ctrl+Shift+N', fn: function () { nextMarked(1); } },
        { label: 'Previous Mark', key: 'Ctrl+Shift+B', fn: function () { nextMarked(-1); } },
        { sep: 1 },
        { label: 'Ignore/Unignore Packet', key: 'Ctrl+D', nu: 1 }, { label: 'Ignore All Displayed', key: 'Ctrl+Shift+D', nu: 1 }, { label: 'Unignore All Displayed', key: 'Ctrl+Alt+D', nu: 1 },
        { sep: 1 },
        { label: 'Set/Unset Time Reference', key: 'Ctrl+T', nu: 1 }, { label: 'Unset All Time References', key: 'Ctrl+Alt+T', nu: 1 }, { label: 'Next Time Reference', key: 'Ctrl+Alt+N', nu: 1 }, { label: 'Previous Time Reference', key: 'Ctrl+Alt+B', nu: 1 },
        { label: 'Time Shift…', key: 'Ctrl+Shift+T', nu: 1 },
        { label: 'Packet Comments', sub: [{ label: 'Add New Comment…', nu: 1 }] }, { label: 'Delete All Packet Comments', nu: 1 },
        { sep: 1 },
        { label: 'Configuration Profiles…', key: 'Ctrl+Shift+A', nu: 1 },
        { label: 'Preferences…', key: 'Ctrl+Shift+P', nu: 1 }
      ]; },
      View: function () { return [
        { label: 'Main Toolbar', check: st.view3.tb, fn: function () { toggleView('tb'); } },
        { label: 'Filter Toolbar', check: st.view3.fb, fn: function () { toggleView('fb'); } },
        { label: 'Wireless Toolbar', nu: 1 },
        { label: 'Status Bar', check: st.view3.sb, fn: function () { toggleView('sb'); } },
        { sep: 1 },
        { label: 'Full Screen', key: 'F11', nu: 1 },
        { sep: 1 },
        { label: 'Packet List', check: st.view3.list, fn: function () { toggleView('list'); } },
        { label: 'Packet Details', check: st.view3.tree, fn: function () { toggleView('tree'); } },
        { label: 'Packet Bytes', check: st.view3.hex, fn: function () { toggleView('hex'); } },
        { label: 'Packet Diagram', nu: 1 },
        { sep: 1 },
        { label: 'Time Display Format', sub: tfItems },
        { label: 'Name Resolution', sub: function () { return [{ label: 'Edit Resolved Name', nu: 1 }, { sep: 1 }, { label: 'Resolve Physical Addresses', nu: 1 }, { label: 'Resolve Network Addresses', check: st.resolve, fn: toggleResolve }, { label: 'Resolve Transport Addresses', nu: 1 }]; } },
        { label: 'Zoom', sub: [{ label: 'Zoom In', key: 'Ctrl++', fn: function () { zoom(1); } }, { label: 'Zoom Out', key: 'Ctrl+-', fn: function () { zoom(-1); } }, { label: 'Normal Size', key: 'Ctrl+0', fn: function () { zoom(0); } }] },
        { sep: 1 },
        { label: 'Expand Subtrees', key: 'Shift+Right', disabled: !(st.node && st.node.c && st.node.c.length), fn: function () { st.exp[st.node._k] = 1; setAll(true, st.node.c, st.node._k); renderTree(); } },
        { label: 'Collapse Subtrees', key: 'Shift+Left', disabled: !(st.node && st.node.c && st.node.c.length), fn: function () { delete st.exp[st.node._k]; setAll(false, st.node.c, st.node._k); renderTree(); } },
        { label: 'Expand All', key: 'Ctrl+Right', disabled: !st.dis, fn: function () { setAll(true); renderTree(); } },
        { label: 'Collapse All', key: 'Ctrl+Left', disabled: !st.dis, fn: function () { setAll(false); renderTree(); } },
        { sep: 1 },
        { label: 'Colorize Packet List', check: st.color, fn: toggleColor },
        { label: 'Coloring Rules…', fn: coloring },
        { label: 'Colorize Conversation', sub: [{ label: 'Ethernet', nu: 1 }, { label: 'IPv4', nu: 1 }, { label: 'TCP', nu: 1 }, { label: 'UDP', nu: 1 }] },
        { label: 'Reset Colorization', key: 'Ctrl+Space', nu: 1 },
        { label: 'Resize Columns', key: 'Ctrl+Shift+R', nu: 1 },
        { label: 'Reset Layout', key: 'Ctrl+Shift+W', fn: resetLayout },
        { sep: 1 },
        { label: 'Show Packet in New Window', nu: 1 },
        { label: 'Reload as File Format/Capture', key: 'Ctrl+Shift+F', nu: 1 },
        { label: 'Reload', key: 'Ctrl+R', nu: 1 }
      ]; },
      Go: function () { var p = curPkt(); return [
        { label: 'Go to Packet…', key: 'Ctrl+G', fn: showGo },
        { label: 'Go to Linked Packet', disabled: !linked(), fn: function () { goTo(linked()); } },
        { label: 'Next Packet in Conversation', key: 'Ctrl+.', disabled: !p, fn: function () { convStep(1); } },
        { label: 'Previous Packet in Conversation', key: 'Ctrl+,', disabled: !p, fn: function () { convStep(-1); } },
        { label: 'Next Packet In History', key: 'Alt+Right', fn: function () { histGo(1); } },
        { label: 'Previous Packet In History', key: 'Alt+Left', fn: function () { histGo(-1); } },
        { sep: 1 },
        { label: 'Next Packet', key: 'Ctrl+Down', fn: function () { moveSel(1); } },
        { label: 'Previous Packet', key: 'Ctrl+Up', fn: function () { moveSel(-1); } },
        { label: 'First Packet', key: 'Ctrl+Home', fn: function () { moveSel(-1e9); } },
        { label: 'Last Packet', key: 'Ctrl+End', fn: function () { moveSel(1e9); } },
        { sep: 1 },
        { label: 'Auto Scroll in Live Capture', nu: NULIVE }
      ]; },
      Capture: function () { return [{ label: 'Options…', key: 'Ctrl+K', nu: NULIVE }, { label: 'Start', key: 'Ctrl+E', nu: NULIVE }, { label: 'Stop', key: 'Ctrl+E', disabled: true }, { label: 'Restart', key: 'Ctrl+R', disabled: true }, { label: 'Capture Filters…', nu: NULIVE }, { label: 'Refresh Interfaces', key: 'F5', nu: NULIVE }]; },
      Analyze: function () { var f = nodeFilter(st.node); return [
        { label: 'Display Filters…', nu: 'Not used in this course: save filters with the bookmark at the left of the filter bar.' },
        { label: 'Display Filter Macros…', nu: 1 },
        { label: 'Display Filter Expression…', fn: exprDialog },
        { sep: 1 },
        { label: 'Apply as Column', key: 'Ctrl+Shift+I', disabled: !(st.node && st.node.a && FIELDS[st.node.a] && FIELDS[st.node.a].t !== 'P'), fn: applyColumn },
        { label: 'Apply as Filter', sub: function () { return filterSub(f, false); } },
        { label: 'Prepare as Filter', sub: function () { return filterSub(f, true); } },
        { label: 'Conversation Filter', sub: convSub },
        { label: 'Enabled Protocols…', key: 'Ctrl+Shift+E', nu: 1 },
        { label: 'Decode As…', key: 'Ctrl+Shift+U', nu: 1 },
        { label: 'Reload Lua Plugins', key: 'Ctrl+Shift+L', nu: 1 },
        { label: 'SCTP', sub: [{ label: 'Analyse this Association', disabled: true }] },
        { label: 'Follow', sub: followSub },
        { label: 'Show Packet Bytes…', key: 'Ctrl+Shift+O', nu: 1 },
        { label: 'Expert Information', fn: expertDialog }
      ]; },
      Statistics: function () { return [
        { label: 'Capture File Properties', key: 'Ctrl+Alt+Shift+C', fn: props },
        { label: 'Resolved Addresses', fn: resolvedDialog },
        { label: 'Protocol Hierarchy', fn: phs },
        { label: 'Conversations', fn: function () { convDialog('ip'); } },
        { label: 'Endpoints', fn: function () { endDialog('ip'); } },
        { label: 'Packet Lengths', nu: 1 },
        { label: 'I/O Graphs', fn: ioDialog },
        { label: 'Service Response Time', sub: nuList(['DCE-RPC', 'LDAP', 'SMB2']) },
        { sep: 1 }
      ].concat(nuList(['DHCP (BOOTP) Statistics', 'NetPerfMeter Statistics', 'ONC-RPC Programs', '29West >', 'ANCP', 'BACnet >', 'Collectd'])).concat([
        { label: 'DNS', fn: dnsDialog }
      ]).concat(nuList(['Flow Graph', 'HART-IP', 'HPFEEDS'])).concat([
        { label: 'HTTP', sub: [{ label: 'Packet Counter', nu: 1 }, { label: 'Requests', fn: httpDialog }, { label: 'Load Distribution', nu: 1 }, { label: 'Request Sequences', nu: 1 }] }
      ]).concat(nuList(['HTTP2', 'Sametime', 'TCP Stream Graphs >', 'UDP Multicast Streams', 'Reliable Server Pooling (RSerPool) >', 'F5 >', 'IPv4 Statistics >', 'IPv6 Statistics >'])); },
      Telephony: function () { return nuList(['VoIP Calls', 'ANSI >', 'GSM >', 'IAX2 Stream Analysis', 'ISUP Messages', 'LTE >', 'MTP3 >', 'Osmux >', 'RTP >', 'RTSP >', 'SCTP >', 'SMPP Operations', 'UCP Messages', 'F1AP', 'NGAP', 'H.225', 'SIP Call Flows', 'SIP Statistics', 'WAP-WSP Packet Counter']); },
      Wireless: function () { return nuList(['Bluetooth ATT Server Attributes', 'Bluetooth Devices', 'Bluetooth HCI Summary', '-', 'WLAN Traffic']); },
      Tools: function () { return nuList(['Firewall ACL Rules', 'Credentials', 'MAC Address Blocks', 'TLS Keylog Launcher', 'Lua >']); },
      Help: function () { return [
        { label: 'Capture Notes and Exercises', fn: notes },
        { sep: 1 },
        { label: 'Contents', key: 'F1', fn: notes },
        { label: 'Manual Pages', sub: nuList(['tshark', 'dumpcap', 'editcap', 'mergecap', 'capinfos']) },
        { sep: 1 }
      ].concat(nuList(['Website', 'FAQs', 'Downloads', '-', 'Wiki', 'Sample Captures', '-'])).concat([{ label: 'About ' + APP, fn: about }]); }
    };
    function openMenu(b) { var r = b.getBoundingClientRect(), name = b.getAttribute('data-menu'); closeMenus(0); showMenu(MENUS[name](), r.left, r.bottom); menuOpen = name; b.classList.add('pk-mbon'); }
    app.querySelectorAll('.pk-mb').forEach(function (b) {
      b.addEventListener('click', function (e) { e.stopPropagation(); if (menuOpen === b.getAttribute('data-menu')) closeMenus(0); else openMenu(b); });
      b.addEventListener('mouseenter', function () { if (menuOpen && menuOpen !== b.getAttribute('data-menu')) openMenu(b); });
    });
    function toggleColor() { st.color = !st.color; save(); renderRows(); q('.pk-ib[data-act="color"]').classList.toggle('pk-ibon', st.color); }
    q('.pk-toolbar').addEventListener('click', function (e) {
      var b = e.target.closest('.pk-ib'); if (!b) return;
      var a = b.getAttribute('data-act');
      switch (a) {
        case 'live': notUsed(NULIVE); break;
        case 'dis': break;
        case 'open': openOther(); break;
        case 'save': notUsed(NUSAVE); break;
        case 'find': if (el.findbar.hidden) showFind(); else el.findbar.hidden = true; break;
        case 'hback': histGo(-1); break;
        case 'hfwd': histGo(1); break;
        case 'goto': showGo(); break;
        case 'first': moveSel(-1e9); break;
        case 'last': moveSel(1e9); break;
        case 'color': toggleColor(); break;
        case 'zin': zoom(1); break;
        case 'zout': zoom(-1); break;
        case 'znorm': zoom(0); break;
        default: notUsed(NU);
      }
    });
    q('.pk-ib[data-act="color"]').classList.toggle('pk-ibon', st.color);
    el.eb.addEventListener('click', expertDialog);
    q('.pk-cmt').addEventListener('click', props);
    q('.pk-prof').addEventListener('click', function () { notUsed('Not used in this course: everyone uses the Default profile.'); });
    q('.pk-win').addEventListener('click', function (e) { if (e.target.closest('.pk-wbtns')) notUsed('This window stays inside the course page.'); });
    function docKey(e) {
      if (!app.isConnected) return;
      if (e.key === 'Escape') { if (pops.length) closeMenus(0); else if (!el.dlg.hidden) closeDlg(); else if (!el.gobar.hidden) el.gobar.hidden = true; else if (!el.findbar.hidden) el.findbar.hidden = true; return; }
      if (!el.dlg.hidden) return;
      var k = e.key.toLowerCase(), c = e.ctrlKey || e.metaKey, inp = /input|select|textarea/i.test(e.target.tagName);
      if (e.altKey && !c && !inp && (k === 'arrowleft' || k === 'arrowright')) { histGo(k === 'arrowleft' ? -1 : 1); e.preventDefault(); return; }
      if (!c) return;
      if (e.altKey && e.shiftKey) {
        var p = curPkt();
        if (k === 't' && p && p.pr === 6) follow('tcp', p.stream); else if (k === 'u' && p && p.pr === 17) follow('udp', p.stream); else if (k === 'h' && isHttp(p)) follow('tcp', p.stream, 'HTTP'); else if (k === 'c') props(); else return;
        e.preventDefault(); return;
      }
      if (e.altKey && /^[1-8]$/.test(e.key)) { var tm = { 3: 'epoch', 4: 'rel', 5: 'delta', 6: 'ddelta', 7: 'utc', 8: 'utctime' }[e.key]; if (tm) setTF(tm); else notUsed('Not used in this course: capture times are shown in UTC.'); e.preventDefault(); return; }
      if (k === '/') { el.fin.focus(); el.fin.select(); }
      else if (k === 'g') showGo();
      else if (k === 'f') showFind();
      else if (k === 'o') openOther();
      else if (k === 'i' && e.shiftKey) applyColumn();
      else if (k === 'm' && !inp) { if (e.shiftKey) markAll(true); else toggleMark(); }
      else if (k === '.' && !inp) convStep(1);
      else if (k === ',' && !inp) convStep(-1);
      else if ((k === 'arrowright' || k === 'arrowleft') && !inp) { setAll(k === 'arrowright'); renderTree(); }
      else return;
      e.preventDefault();
    }
    document.addEventListener('keydown', docKey, true);

    app.querySelectorAll('.pk-split').forEach(function (sp) {
      sp.addEventListener('mousedown', function (e) {
        e.preventDefault();
        var i = +sp.getAttribute('data-s'), tgt = i ? el.tree : el.list, y0 = e.clientY, h0 = tgt.getBoundingClientRect().height;
        function mv(ev) { tgt.style.flex = '0 0 ' + Math.max(60, h0 + ev.clientY - y0) + 'px'; if (!i) schedRows(); }
        function up() { document.removeEventListener('mousemove', mv); document.removeEventListener('mouseup', up); schedRows(); }
        document.addEventListener('mousemove', mv); document.addEventListener('mouseup', up);
      });
    });

    var dlgClose = null;
    function closeDlg() { el.dlg.hidden = true; el.db.innerHTML = ''; el.df.innerHTML = ''; var f = dlgClose; dlgClose = null; if (f) f(); }
    function dlg(title, html, opts) {
      opts = opts || {};
      if (!el.dlg.hidden) closeDlg();
      el.dh.textContent = APP + ' · ' + title + ' · ' + FILE;
      el.db.innerHTML = html; el.dlg.hidden = false;
      el.dlg.firstChild.className = 'pk-dlg-card' + (opts.wide ? ' pk-wide' : '');
      var btns = (opts.buttons || []).concat([{ label: 'Close', fn: closeDlg, def: 1 }, { label: 'Help', nu: 1 }]);
      el.df.innerHTML = (opts.footLeft || '') + (btns.some(function (b) { return b.sep; }) ? '' : '<span class="pk-grow"></span>') + btns.map(function (b, i) { return b.sep ? '<span class="pk-grow"></span>' : '<button type="button" class="pk-btn' + (b.def ? ' pk-btndef' : '') + (b.cls ? ' ' + b.cls : '') + '" data-b="' + i + '"' + (b.disabled ? ' disabled' : '') + '>' + esc(b.label) + '</button>'; }).join('');
      el.df.onclick = function (e) { var b = e.target.closest('[data-b]'); if (!b || b.disabled) return; var x = btns[+b.getAttribute('data-b')]; if (x.nu) notUsed(x.nu); else if (x.fn) x.fn(e); };
      dlgClose = opts.onClose || null;
      el.db.scrollTop = 0;
      return el.db;
    }
    q('.pk-dlg-x').addEventListener('click', closeDlg);

    function grid(box, cols2, rows, opts) {
      var sort = opts && opts.sort ? opts.sort.slice() : null, sel = -1;
      function draw() {
        var r = rows.slice();
        if (sort) r.sort(function (a, b) { var x = a[sort[0]], y = b[sort[0]]; if (x == null) x = ''; if (y == null) y = ''; return (x < y ? -1 : x > y ? 1 : 0) * sort[1]; });
        var h = '<table class="pk-grid"><thead><tr>' + cols2.map(function (c) { return '<th data-k="' + c.k + '"' + (c.num ? ' class="pk-r"' : '') + (c.tip ? ' title="' + esc(c.tip) + '"' : '') + '>' + (sort && sort[0] === c.k ? '<span class="pk-sarw">' + (sort[1] > 0 ? '˄' : '˅') + '</span>' : '') + esc(c.t) + '</th>'; }).join('') + '</tr></thead><tbody>';
        var lim = Math.min(r.length, 3000);
        for (var i = 0; i < lim; i++) h += '<tr data-i="' + rows.indexOf(r[i]) + '"' + (rows.indexOf(r[i]) === sel ? ' class="pk-gsel"' : '') + '>' + cols2.map(function (c) { var v = r[i][c.k]; return '<td' + (c.num ? ' class="pk-r"' : '') + (c.sz && v != null ? ' title="' + commas(v) + ' bytes"' : '') + '>' + (c.html ? c.html(v, r[i]) : esc(c.fmt ? c.fmt(v, r[i]) : v == null ? '' : v)) + '</td>'; }).join('') + '</tr>';
        h += '</tbody></table>' + (r.length > lim ? '<p class="pk-note">Showing the first ' + lim + ' of ' + commas(r.length) + ' rows. Sort or filter to see others.</p>' : '');
        box.innerHTML = h;
      }
      box.onclick = function (e) {
        var th = e.target.closest('th'); if (th) { var k = th.getAttribute('data-k'); var c = cols2.filter(function (x) { return x.k === k; })[0]; sort = sort && sort[0] === k ? [k, -sort[1]] : [k, c.num ? -1 : 1]; draw(); return; }
        var tr = e.target.closest('tr[data-i]'); if (!tr) return; sel = +tr.getAttribute('data-i'); draw(); if (opts && opts.onSelect) opts.onSelect(rows[sel]);
      };
      box.ondblclick = function (e) { var tr = e.target.closest('tr[data-i]'); if (tr && opts && opts.onActivate) opts.onActivate(rows[+tr.getAttribute('data-i')]); };
      box.oncontextmenu = function (e) { var tr = e.target.closest('tr[data-i]'); if (!tr || !opts || !opts.onMenu) return; e.preventDefault(); sel = +tr.getAttribute('data-i'); draw(); if (opts.onSelect) opts.onSelect(rows[sel]); opts.onMenu(rows[sel], e.clientX, e.clientY); };
      draw();
    }
    function csv(cols2, rows) { return [cols2.map(function (c) { return '"' + c.t + '"'; }).join(',')].concat(rows.map(function (r) { return cols2.map(function (c) { var v = c.fmt && !c.sz ? c.fmt(r[c.k], r) : r[c.k]; return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; }).join(','); })).join('\n'); }
    function limitIdx(on) { return on && st.applied ? st.disp : null; }
    function tabs(names, active) { return '<div class="pk-tabs">' + names.map(function (n) { return '<button type="button" class="pk-tab' + (n[0] === active ? ' pk-tabon' : '') + (n[2] ? ' pk-tabdis' : '') + '" data-t="' + n[0] + '">' + esc(n[1]) + '</button>'; }).join('') + '</div>'; }
    var limitOn = false, nameRes = false, absTime = false;
    function limitBox() { return '<label class="pk-chk"><input type="checkbox" class="pk-lim"' + (limitOn ? ' checked' : '') + (st.applied ? '' : ' disabled') + '> Limit to display filter</label>'; }
    function nm(ip) { return nameRes && M.names[ip] ? M.names[ip] : ip; }
    function ethConv(idx) {
      var map = {}, out = [];
      listOf(M, idx).forEach(function (p) {
        var key = p.smac < p.dmac ? p.smac + '-' + p.dmac : p.dmac + '-' + p.smac, c = map[key];
        if (!c) { c = map[key] = { a: p.smac, b: p.dmac, pk: 0, by: 0, pab: 0, bab: 0, pba: 0, bba: 0, t0: p.t, t1: p.t }; out.push(c); }
        var ab = p.smac === c.a; c.pk++; c.by += p.len; if (ab) { c.pab++; c.bab += p.len; } else { c.pba++; c.bba += p.len; }
        if (p.t > c.t1) c.t1 = p.t;
      });
      out.forEach(function (c) { c.rel = c.t0 - M.t0; c.dur = c.t1 - c.t0; });
      return out;
    }
    function ethEnd(idx) {
      var map = {}, out = [];
      function hit(m, p, tx) { var e = map[m]; if (!e) { e = map[m] = { addr: m, pk: 0, by: 0, txp: 0, txb: 0, rxp: 0, rxb: 0 }; out.push(e); } e.pk++; e.by += p.len; if (tx) { e.txp++; e.txb += p.len; } else { e.rxp++; e.rxb += p.len; } }
      listOf(M, idx).forEach(function (p) { hit(p.smac, p, true); hit(p.dmac, p, false); });
      return out;
    }
    function bps(b, d) { return d > 0 ? fmtNum(b * 8 / d) : 'N/A'; }
    function convDialog(kind) {
      T.log(TOOL, 'stats', sid + ': conversations ' + kind);
      var idx = limitIdx(limitOn), ce = ethConv(idx), c4 = conversations(M, idx, 'ip'), ct = conversations(M, idx, 'tcp'), cu = conversations(M, idx, 'udp');
      var rows = kind === 'eth' ? ce : kind === 'ip' ? c4 : kind === 'tcp' ? ct : kind === 'udp' ? cu : [], selRow = null, cols2;
      var b = dlg('Conversations', '<div class="pk-split2"><div class="pk-main2">' + tabs([['eth', 'Ethernet · ' + ce.length], ['ip', 'IPv4 · ' + c4.length], ['ip6', 'IPv6', 1], ['tcp', 'TCP · ' + ct.length], ['udp', 'UDP · ' + cu.length]], kind) +
        '<div class="pk-gbox"></div>' + (kind === 'tcp' ? '<p class="pk-note">Bytes count the frames stored in this capture. <b>Seq bytes</b> are the payload bytes each side sent according to its TCP sequence numbers, including data the sensor did not store.</p>' : '') + '</div>' +
        '<div class="pk-side"><fieldset><legend>Conversation Settings</legend><label class="pk-chk"><input type="checkbox" class="pk-nres"' + (nameRes ? ' checked' : '') + (kind === 'eth' ? ' disabled' : '') + '> Name resolution</label><label class="pk-chk"><input type="checkbox" class="pk-abs"' + (absTime ? ' checked' : '') + '> Absolute start time</label>' + limitBox() + '</fieldset>' +
        '<fieldset><legend>Protocol</legend>' + ['Ethernet', 'IPv4', 'IPv6', 'TCP', 'UDP'].map(function (n) { return '<label class="pk-chk"><input type="checkbox" checked disabled> ' + n + '</label>'; }).join('') + '</fieldset>' + (st.applied && limitOn ? '<p class="pk-note">Display filter: <code>' + esc(st.applied) + '</code></p>' : '') + '</div></div>',
        { wide: 1, buttons: [{ label: 'Follow Stream…', cls: 'pk-cfo', disabled: 1, fn: function () { if (selRow && kind !== 'ip' && kind !== 'eth') { follow(kind, selRow.stream); } } }, { label: 'Graph…', nu: 1 }, { label: 'Copy', fn: function () { copy(csv(cols2, rows)); } }, { sep: 1 }] });
      var adr = kind === 'eth' ? function (v) { return v; } : nm;
      cols2 = [{ k: 'a', t: 'Address A', fmt: adr }];
      if (kind === 'tcp' || kind === 'udp') cols2.push({ k: 'pa', t: 'Port A', num: 1 });
      cols2.push({ k: 'b', t: 'Address B', fmt: adr });
      if (kind === 'tcp' || kind === 'udp') cols2.push({ k: 'pb', t: 'Port B', num: 1 });
      cols2.push({ k: 'pk', t: 'Packets', num: 1, fmt: fmtNum }, { k: 'by', t: 'Bytes', num: 1, fmt: fmtSize, sz: 1 });
      if (kind === 'tcp' || kind === 'udp') cols2.push({ k: 'stream', t: 'Stream ID', num: 1 });
      cols2 = cols2.concat([{ k: 'pab', t: 'Packets A → B', num: 1, fmt: fmtNum }, { k: 'bab', t: 'Bytes A → B', num: 1, fmt: fmtSize, sz: 1 }, { k: 'pba', t: 'Packets B → A', num: 1, fmt: fmtNum }, { k: 'bba', t: 'Bytes B → A', num: 1, fmt: fmtSize, sz: 1 }]);
      if (kind === 'tcp') cols2.push({ k: 'dab', t: 'Seq bytes A → B', num: 1, fmt: fmtNum, tip: 'Payload bytes A sent, from TCP sequence numbers' }, { k: 'dba', t: 'Seq bytes B → A', num: 1, fmt: fmtNum, tip: 'Payload bytes B sent, from TCP sequence numbers' });
      cols2.push(absTime ? { k: 't0', t: 'Abs Start', num: 1, fmt: function (v) { return fmtUTC(v, true); } } : { k: 'rel', t: 'Rel Start', num: 1, fmt: function (v) { return v.toFixed(6); } }, { k: 'dur', t: 'Duration', num: 1, fmt: fmtDur });
      cols2.push({ k: 'bab', t: 'Bits/s A → B', num: 1, fmt: function (v, r) { return bps(r.bab, r.dur); } }, { k: 'bba', t: 'Bits/s B → A', num: 1, fmt: function (v, r) { return bps(r.bba, r.dur); } });
      function fexpr(r, how) {
        var a = r.a, z = r.b, f = kind === 'eth' ? 'eth' : 'ip';
        if (kind === 'tcp' || kind === 'udp') { if (how === 'ab') return kind + '.stream eq ' + r.stream; }
        if (how === 'ab') return f + '.addr == ' + a + ' && ' + f + '.addr == ' + z;
        if (how === 'a2b') return f + '.src == ' + a + ' && ' + f + '.dst == ' + z;
        if (how === 'b2a') return f + '.src == ' + z + ' && ' + f + '.dst == ' + a;
        if (how === 'a') return f + '.addr == ' + a;
        return f + '.addr == ' + z;
      }
      function act(r) { applyFilterExpr(kind === 'ip' ? 'ip.addr == ' + r.a + ' && ip.addr == ' + r.b : kind === 'eth' ? fexpr(r, 'ab') : kind + '.stream eq ' + r.stream); closeDlg(); }
      function sub(r, prep) { return [['ab', 'A ↔ B'], ['a2b', 'A → B'], ['b2a', 'B → A'], ['a', 'A ↔ Any'], ['b', 'Any ↔ B']].map(function (x) { return { label: x[1], fn: function () { var f = fexpr(r, x[0]); closeDlg(); if (prep) { el.fin.value = f; validate(); el.fin.focus(); } else applyFilterExpr(f); } }; }); }
      if (kind === 'ip6') b.querySelector('.pk-gbox').innerHTML = '<p class="pk-note">No IPv6 conversations in this capture.</p>';
      else grid(b.querySelector('.pk-gbox'), cols2, rows, { sort: ['by', -1], onSelect: function (r) { selRow = r; var fo = el.df.querySelector('.pk-cfo'); if (fo) fo.disabled = kind === 'ip' || kind === 'eth'; }, onActivate: act, onMenu: function (r, x, y) { showMenu([{ label: 'Apply as Filter', sub: [{ label: 'Selected', sub: sub(r, false) }, { label: 'Not Selected', sub: [{ label: 'A ↔ B', fn: function () { var f = fexpr(r, 'ab'); closeDlg(); applyFilterExpr('!(' + f + ')'); } }] }] }, { label: 'Prepare as Filter', sub: [{ label: 'Selected', sub: sub(r, true) }] }, { label: 'Find', sub: [{ label: 'Find Packet', nu: 1 }] }, { label: 'Colorize', sub: [{ label: 'Color 1', nu: 1 }] }, { sep: 1 }, { label: 'Copy', sub: [{ label: 'as CSV', fn: function () { copy(csv(cols2, rows)); } }] }], x, y); } });
      b.querySelectorAll('.pk-tab').forEach(function (t) { t.onclick = function () { convDialog(t.getAttribute('data-t')); }; });
      b.querySelector('.pk-lim').onchange = function (e) { limitOn = e.target.checked; convDialog(kind); };
      b.querySelector('.pk-nres').onchange = function (e) { nameRes = e.target.checked; convDialog(kind); };
      b.querySelector('.pk-abs').onchange = function (e) { absTime = e.target.checked; convDialog(kind); };
    }
    function endDialog(kind) {
      T.log(TOOL, 'stats', sid + ': endpoints ' + kind);
      var idx = limitIdx(limitOn), ee = ethEnd(idx), e4 = endpoints(M, idx, 'ip'), et = endpoints(M, idx, 'tcp'), eu = endpoints(M, idx, 'udp'), rows = kind === 'eth' ? ee : kind === 'ip' ? e4 : kind === 'tcp' ? et : kind === 'udp' ? eu : [], cols2;
      var b = dlg('Endpoints', '<div class="pk-split2"><div class="pk-main2">' + tabs([['eth', 'Ethernet · ' + ee.length], ['ip', 'IPv4 · ' + e4.length], ['ip6', 'IPv6', 1], ['tcp', 'TCP · ' + et.length], ['udp', 'UDP · ' + eu.length]], kind) + '<div class="pk-gbox"></div><p class="pk-note">Double-click a row to filter on that endpoint.</p></div>' +
        '<div class="pk-side"><fieldset><legend>Endpoint Settings</legend><label class="pk-chk"><input type="checkbox" class="pk-nres"' + (nameRes ? ' checked' : '') + (kind === 'eth' ? ' disabled' : '') + '> Name resolution</label>' + limitBox() + '</fieldset><fieldset><legend>Protocol</legend>' + ['Ethernet', 'IPv4', 'IPv6', 'TCP', 'UDP'].map(function (n) { return '<label class="pk-chk"><input type="checkbox" checked disabled> ' + n + '</label>'; }).join('') + '</fieldset></div></div>',
        { wide: 1, buttons: [{ label: 'Map', nu: 'Not used in this course: maps need a GeoIP database.' }, { label: 'Copy', fn: function () { copy(csv(cols2, rows)); } }, { sep: 1 }] });
      cols2 = [{ k: 'addr', t: 'Address', fmt: kind === 'eth' ? null : nm }];
      if (kind === 'tcp' || kind === 'udp') cols2.push({ k: 'port', t: 'Port', num: 1 });
      cols2 = cols2.concat([{ k: 'pk', t: 'Packets', num: 1, fmt: fmtNum }, { k: 'by', t: 'Bytes', num: 1, fmt: fmtSize, sz: 1 }, { k: 'txp', t: 'Tx Packets', num: 1, fmt: fmtNum }, { k: 'txb', t: 'Tx Bytes', num: 1, fmt: fmtSize, sz: 1 }, { k: 'rxp', t: 'Rx Packets', num: 1, fmt: fmtNum }, { k: 'rxb', t: 'Rx Bytes', num: 1, fmt: fmtSize, sz: 1 }]);
      if (kind !== 'eth') cols2 = cols2.concat([{ k: 'cc', t: 'Country' }, { k: 'city', t: 'City' }, { k: 'asn', t: 'AS Number' }, { k: 'aso', t: 'AS Organization' }]);
      if (kind === 'ip6') b.querySelector('.pk-gbox').innerHTML = '<p class="pk-note">No IPv6 endpoints in this capture.</p>';
      else grid(b.querySelector('.pk-gbox'), cols2, rows, { sort: ['pk', -1], onActivate: function (r) { applyFilterExpr(kind === 'eth' ? 'eth.addr == ' + r.addr : kind === 'ip' ? 'ip.addr == ' + r.addr : 'ip.addr == ' + r.addr + ' && ' + kind + '.port == ' + r.port); closeDlg(); } });
      b.querySelectorAll('.pk-tab').forEach(function (t) { t.onclick = function () { endDialog(t.getAttribute('data-t')); }; });
      b.querySelector('.pk-lim').onchange = function (e) { limitOn = e.target.checked; endDialog(kind); };
      b.querySelector('.pk-nres').onchange = function (e) { nameRes = e.target.checked; endDialog(kind); };
    }
    function phs() {
      T.log(TOOL, 'stats', sid + ': protocol hierarchy');
      var idx = st.applied ? st.disp : null, rows = hierarchy(M, idx), list = listOf(M, idx), dur = list.length > 1 ? list[list.length - 1].t - list[0].t : 0, shut = {};
      function bits(b) { return dur > 0 ? fmtNum(b * 8 / dur) : '0'; }
      var b = dlg('Protocol Hierarchy Statistics', '<div class="pk-plabel">Display filter: ' + (st.applied ? esc(st.applied) : 'none') + '</div><div class="pk-gbox pk-phsbox"></div>', { wide: 1, buttons: [{ label: 'Copy', fn: function () { copy(rows.map(function (r) { return new Array(r.d + 1).join('  ') + r.name + '\t' + r.ppk.toFixed(1) + '\t' + r.pk + '\t' + r.pby.toFixed(1) + '\t' + r.by; }).join('\n')); } }, { sep: 1 }] });
      function draw() {
        var h = '<table class="pk-grid pk-phs"><thead><tr><th>Protocol</th><th>Percent Packets</th><th class="pk-r">Packets</th><th class="pk-r">Percent Bytes</th><th class="pk-r">Bytes</th><th class="pk-r">Bits/s</th><th class="pk-r">End Packets</th><th class="pk-r">End Bytes</th><th class="pk-r">End Bits/s</th><th class="pk-r">PDUs</th></tr></thead><tbody>', hideD = 99;
        rows.forEach(function (r, i) {
          if (r.d > hideD) return; hideD = 99;
          var kids = rows[i + 1] && rows[i + 1].d > r.d;
          if (shut[i]) hideD = r.d;
          h += '<tr data-i="' + i + '"><td style="padding-left:' + (4 + r.d * 16) + 'px"><span class="pk-tw' + (kids ? (shut[i] ? ' pk-twc' : ' pk-two') : '') + '"></span>' + esc(r.name) + '</td><td class="pk-pct"><span class="pk-bar"><i style="width:' + r.ppk.toFixed(1) + '%"></i></span><span>' + r.ppk.toFixed(1) + '</span></td><td class="pk-r">' + r.pk + '</td><td class="pk-r">' + r.pby.toFixed(1) + '</td><td class="pk-r">' + r.by + '</td><td class="pk-r">' + bits(r.by) + '</td><td class="pk-r">' + r.end + '</td><td class="pk-r">' + r.endBy + '</td><td class="pk-r">' + bits(r.endBy) + '</td><td class="pk-r">' + r.pk + '</td></tr>';
        });
        b.querySelector('.pk-gbox').innerHTML = h + '</tbody></table>';
      }
      b.querySelector('.pk-gbox').onclick = function (e) { var tr = e.target.closest('tr[data-i]'); if (!tr || !e.target.classList.contains('pk-tw')) return; var i = +tr.getAttribute('data-i'); shut[i] = !shut[i]; draw(); };
      b.querySelector('.pk-gbox').oncontextmenu = function (e) {
        var tr = e.target.closest('tr[data-i]'); if (!tr) return; e.preventDefault(); var r = rows[+tr.getAttribute('data-i')], f = r.k !== 'frame' && FIELDS[r.k] ? r.k : null;
        showMenu([{ label: 'Apply as Filter', sub: [{ label: 'Selected', disabled: !f, fn: function () { closeDlg(); applyFilterExpr(f); } }, { label: 'Not Selected', disabled: !f, fn: function () { closeDlg(); applyFilterExpr('!' + f); } }] }, { label: 'Prepare as Filter', sub: [{ label: 'Selected', disabled: !f, fn: function () { closeDlg(); el.fin.value = f; validate(); el.fin.focus(); } }] }, { sep: 1 }, { label: 'Copy', sub: [{ label: 'as CSV', nu: 1 }] }], e.clientX, e.clientY);
      };
      draw();
    }
    function props() {
      var tb = 0; M.pk.forEach(function (p) { tb += p.len; });
      var el2 = M.t1 - M.t0, d = st.disp ? st.disp.length : N, mk = Object.keys(M.marks).filter(function (n) { return M.marks[n]; }).map(Number);
      function statsOf(list) { var by = 0; list.forEach(function (p) { by += p.len; }); var span = list.length > 1 ? list[list.length - 1].t - list[0].t : 0; return { n: list.length, span: span, pps: span ? list.length / span : 0, avg: list.length ? by / list.length : 0, by: by, bps: span ? by / span : 0 }; }
      var A = statsOf(M.pk), D = statsOf(st.disp.map(function (i) { return M.pk[i]; })), K = statsOf(mk.sort(function (a, b) { return a - b; }).map(function (n) { return M.pk[n - 1]; }));
      function f1(v, dp) { return v ? v.toFixed(dp == null ? 1 : dp) : '—'; }
      function row(lbl, fn) { return '<tr><td>' + lbl + '</td><td>' + fn(A) + '</td><td>' + (st.applied ? fn(D) : fn(A)) + '</td><td>' + (K.n ? fn(K) : '—') + '</td></tr>'; }
      var cmt = (sc.title ? sc.title + '\n\n' : '') + (sc.description || '') + '\n\n' + (sc.cutoff ? 'Session slicing: first ' + commas(sc.cutoff) + ' bytes per direction per connection, plus the last data segment and closing packets.' : 'Session slicing: none (every packet stored).');
      dlg('Capture File Properties', '<div class="pk-props">' +
        '<h4>Details</h4><table class="pk-kv"><tr><th>Name:</th><td>' + esc(FILE) + '</td></tr><tr><th>Length:</th><td>' + commas(tb + N * 32 + 400) + ' bytes</td></tr><tr><th>Format:</th><td>pcapng</td></tr><tr><th>Encapsulation:</th><td>Ethernet</td></tr><tr><th>Snapshot length:</th><td>262144</td></tr></table>' +
        '<h4>Time</h4><table class="pk-kv"><tr><th>First packet:</th><td>' + fmtUTC(M.t0, true) + ' UTC</td></tr><tr><th>Last packet:</th><td>' + fmtUTC(M.t1, true) + ' UTC</td></tr><tr><th>Elapsed:</th><td>' + hms(el2) + '</td></tr></table>' +
        '<h4>Capture</h4><table class="pk-kv"><tr><th>Hardware:</th><td>Unknown</td></tr><tr><th>OS:</th><td>Unknown</td></tr><tr><th>Application:</th><td>Kestrel network sensor</td></tr></table>' +
        '<h4>Interfaces</h4><table class="pk-grid pk-ptab"><thead><tr><th>Interface</th><th>Dropped packets</th><th>Capture filter</th><th>Link type</th><th>Packet size limit (snaplen)</th></tr></thead><tbody><tr><td>Unknown</td><td>Unknown</td><td>none</td><td>Ethernet</td><td>262144 bytes</td></tr></tbody></table>' +
        '<h4>Statistics</h4><table class="pk-grid pk-ptab"><thead><tr><th>Measurement</th><th>Captured</th><th>Displayed</th><th>Marked</th></tr></thead><tbody>' +
        '<tr><td>Packets</td><td>' + N + '</td><td>' + d + ' (' + (N ? (d / N * 100).toFixed(1) : '0') + '%)</td><td>' + (K.n ? K.n + ' (' + (K.n / N * 100).toFixed(1) + '%)' : '—') + '</td></tr>' +
        row('Time span, s', function (x) { return f1(x.span, 3); }) + row('Average pps', function (x) { return f1(x.pps); }) + row('Average packet size, B', function (x) { return x.n ? Math.round(x.avg) : '—'; }) + row('Bytes', function (x) { return x.by; }) + row('Average bytes/s', function (x) { return x.bps ? fmtNum(x.bps) : '—'; }) + row('Average bits/s', function (x) { return x.bps ? fmtNum(x.bps * 8) : '—'; }) +
        '</tbody></table>' + (st.applied ? '<p class="pk-note">Display filter: ' + esc(st.applied) + '</p>' : '') +
        '<h4>Capture file comments</h4><textarea class="pk-cmtbox" readonly rows="7">' + esc(cmt) + '</textarea>' +
        '<p class="pk-note">TCP streams: ' + commas(M.tcp.length) + ' · UDP streams: ' + commas(M.udp.length) + ' · Times are UTC.</p></div>',
        { wide: 1, buttons: [{ label: 'Refresh', fn: props }, { label: 'Save Comments', nu: NUSAVE }, { label: 'Copy To Clipboard', fn: function () { copy(el.db.innerText); } }, { sep: 1 }] });
      T.log(TOOL, 'stats', sid + ': capture file properties');
    }
    function resolvedDialog() {
      var ips = Object.keys(M.names);
      dlg('Resolved Addresses', '<p class="pk-note"># Resolved addresses found in ' + esc(FILE) + '</p><pre class="pk-fpre">' + esc(['# Hosts information', '#'].concat(ips.map(function (ip) { return ip + '\t' + M.names[ip]; })).join('\n')) + '</pre>', {});
    }
    function ioDialog() {
      T.log(TOOL, 'stats', sid + ': io graph');
      var span = Math.max(0.001, M.t1 - M.t0), ivs = [0.01, 0.1, 1, 10, 60, 600, 3600], auto = ivs.filter(function (v) { return span / v <= 400; })[0] || 3600;
      function ivLbl(v) { return v < 1 ? v * 1000 + ' ms' : v < 60 ? v + ' sec' : v < 3600 ? v / 60 + ' min' : v / 3600 + ' hour'; }
      var iv = auto, tod = false, errIdx = applyFilter(M, 'tcp.analysis.flags').idx;
      var G3 = [{ on: true, n: 'All Packets', f: '', c: '#3d7f3a', style: 'Line', ya: 'pk', idx: null }, { on: true, n: 'TCP Errors', f: 'tcp.analysis.flags', c: '#d93b2b', style: 'Bar', ya: 'pk', idx: errIdx }, { on: !!st.applied, n: 'Graph 3', f: st.applied || '', c: '#2a63b8', style: 'Line', ya: 'pk', idx: st.applied ? st.disp : null, edit: 1 }];
      var b = dlg('I/O Graphs', '<div class="pk-io"></div><table class="pk-grid pk-iot"><thead><tr><th>Enabled</th><th>Graph Name</th><th>Display Filter</th><th>Color</th><th>Style</th><th>Y Axis</th><th>Y Field</th><th>SMA Period</th><th>Y Axis Factor</th></tr></thead><tbody>' +
        G3.map(function (g, i) { return '<tr data-g="' + i + '"><td><input type="checkbox" class="pk-gon"' + (g.on ? ' checked' : '') + '></td><td>' + esc(g.n) + '</td><td>' + (g.edit ? '<input type="text" class="pk-g3" spellcheck="false" value="' + esc(g.f) + '" placeholder="Enter a display filter, then press Enter">' : '<code>' + esc(g.f) + '</code>') + '</td><td><i class="pk-sw" style="background:' + g.c + '"></i></td><td>' + g.style + '</td><td><select class="pk-gya"><option value="pk">Packets</option><option value="by">Bytes</option><option value="bi">Bits</option></select></td><td></td><td>None</td><td>1</td></tr>'; }).join('') +
        '</tbody></table><div class="pk-dtools"><span class="pk-grow"></span><label>Interval <select class="pk-iv">' + ivs.map(function (v) { return '<option value="' + v + '"' + (v === auto ? ' selected' : '') + '>' + ivLbl(v) + '</option>'; }).join('') + '</select></label><label class="pk-chk"><input type="checkbox" class="pk-tod"> Time of day</label><label class="pk-chk"><input type="checkbox" class="pk-log" disabled> Log scale</label></div><p class="pk-note">Click the graph to jump to the first packet in that interval. Times of day are UTC.</p>',
        { wide: 1, buttons: [{ label: 'Reset', fn: ioDialog }, { label: 'Copy', nu: 1 }, { label: 'Save As…', nu: NUSAVE }, { sep: 1 }] });
      function draw() {
        var W = 920, H = 280, L = 64, R = 16, Tm = 14, B = 40, n = 0, mx = 1, on = G3.filter(function (g) { return g.on; });
        on.forEach(function (g) { g.d = ioBins(M, g.idx, iv); n = g.d.n; g.v = g.ya === 'pk' ? g.d.pk : g.d.by.map(function (x) { return g.ya === 'bi' ? x * 8 : x; }); g.v.forEach(function (v) { if (v > mx) mx = v; }); });
        if (!n) n = ioBins(M, [], iv).n;
        var nice = Math.pow(10, Math.floor(Math.log10(mx))), top = Math.ceil(mx / nice) * nice;
        var x = function (i) { return L + (W - L - R) * (n <= 1 ? 0 : i / (n - 1)); }, y = function (v) { return Tm + (H - Tm - B) * (1 - v / top); };
        var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" class="pk-svg" role="img" aria-label="I/O graph"><rect x="' + L + '" y="' + Tm + '" width="' + (W - L - R) + '" height="' + (H - Tm - B) + '" fill="#fff" stroke="#999"/>';
        for (var k = 0; k <= 4; k++) { var v = top * k / 4, yy = y(v); s += '<line x1="' + (L - 4) + '" x2="' + L + '" y1="' + yy + '" y2="' + yy + '" class="pk-gl"/><text x="' + (L - 6) + '" y="' + (yy + 4) + '" text-anchor="end" class="pk-gt">' + fmtNum(v) + '</text>'; }
        for (k = 0; k <= 6; k++) { var bi = Math.round((n - 1) * k / 6), tt = M.t0 + bi * iv, xx = x(bi); s += '<line x1="' + xx + '" x2="' + xx + '" y1="' + (H - B) + '" y2="' + (H - B + 5) + '" class="pk-gl"/><text x="' + xx + '" y="' + (H - B + 18) + '" text-anchor="middle" class="pk-gt">' + (tod ? fmtUTC(tt).slice(0, 8) : fmtSec(bi * iv).replace(/0+$/, '').replace(/\.$/, '')) + '</text>'; }
        on.forEach(function (g) {
          if (g.style === 'Bar') { var bw = Math.max(1, (W - L - R) / Math.max(1, n) * 0.8); g.v.forEach(function (v, i) { if (v) s += '<rect x="' + (x(i) - bw / 2).toFixed(1) + '" y="' + y(v).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + (y(0) - y(v)).toFixed(1) + '" fill="' + g.c + '"/>'; }); }
          else s += '<polyline points="' + g.v.map(function (v, i) { return x(i).toFixed(1) + ',' + y(v).toFixed(1); }).join(' ') + '" fill="none" stroke="' + g.c + '" stroke-width="1.5"/>';
        });
        s += '<text x="' + ((W + L) / 2) + '" y="' + (H - 4) + '" text-anchor="middle" class="pk-gt">' + (tod ? 'Time of day (UTC)' : 'Time (s)') + '</text><text x="14" y="' + ((H - B) / 2) + '" transform="rotate(-90 14 ' + ((H - B) / 2) + ')" text-anchor="middle" class="pk-gt">' + (on[0] && on[0].ya === 'by' ? 'Bytes' : on[0] && on[0].ya === 'bi' ? 'Bits' : 'Packets') + '/' + ivLbl(iv) + '</text></svg>';
        var box = b.querySelector('.pk-io'); box.innerHTML = s;
        box.querySelector('svg').onclick = function (e) {
          var r = this.getBoundingClientRect(), fx = (e.clientX - r.left) / r.width * W, i = Math.max(0, Math.min(n - 1, Math.round((fx - L) / (W - L - R) * (n - 1)))), t = M.t0 + i * iv;
          for (var j = 0; j < st.disp.length; j++) { var p = M.pk[st.disp[j]]; if (p && p.t >= t) { selectPacket(st.disp[j], { center: true }); st.msg = 'Jumped to packet ' + p.no + ' (' + fmtUTC(p.t, true) + ').'; status(); return; } }
        };
      }
      b.querySelectorAll('tr[data-g]').forEach(function (tr) {
        var g = G3[+tr.getAttribute('data-g')];
        tr.querySelector('.pk-gon').onchange = function (e) { g.on = e.target.checked; draw(); };
        tr.querySelector('.pk-gya').onchange = function (e) { g.ya = e.target.value; draw(); };
        var inp = tr.querySelector('.pk-g3');
        if (inp) inp.onkeydown = function (e) { if (e.key !== 'Enter') return; var v = inp.value.trim(); if (!v) { g.idx = null; g.f = ''; g.on = false; inp.className = 'pk-g3'; tr.querySelector('.pk-gon').checked = false; draw(); return; } var r = applyFilter(M, v); inp.className = 'pk-g3 ' + (r.ok ? 'pk-ok' : 'pk-bad'); inp.title = r.ok ? '' : r.error; if (r.ok) { g.idx = r.idx; g.f = v; g.on = true; tr.querySelector('.pk-gon').checked = true; draw(); } };
      });
      b.querySelector('.pk-iv').onchange = function (e) { iv = +e.target.value; if ((M.t1 - M.t0) / iv > 20000) { iv = auto; e.target.value = auto; toast('That interval would draw too many points for this capture.'); } draw(); };
      b.querySelector('.pk-tod').onchange = function (e) { tod = e.target.checked; draw(); };
      draw();
    }
    function dnsDialog() {
      T.log(TOOL, 'stats', sid + ': dns');
      var rows = dnsStats(M, st.applied ? st.disp : null);
      var b = dlg('DNS', '<div class="pk-dtools"><label>Display filter: <input type="text" class="pk-qf" placeholder="Filter query names (substring)"></label><span class="pk-grow"></span><span class="pk-note">' + rows.length + ' names' + (st.applied ? ' in packets matching ' + esc(st.applied) : '') + '. Double-click a row to filter on it.</span></div><div class="pk-gbox"></div>', { wide: 1, buttons: [{ label: 'Copy', fn: function () { copy(rows.map(function (r) { return r.name + '\t' + r.type + '\t' + r.q + '\t' + r.r; }).join('\n')); } }, { label: 'Save as…', nu: NUSAVE }, { sep: 1 }] });
      var cols2 = [{ k: 'name', t: 'Query Name' }, { k: 'type', t: 'Type' }, { k: 'q', t: 'Queries', num: 1 }, { k: 'r', t: 'Responses', num: 1 }, { k: 'rcodes', t: 'Reply Codes' }, { k: 'answers', t: 'Answers', fmt: function (v) { return v.join(', '); } }, { k: 'clients', t: 'Clients', fmt: function (v) { return v.length + ': ' + v.slice(0, 4).join(', ') + (v.length > 4 ? ' …' : ''); } }, { k: 't0', t: 'First Seen (UTC)', fmt: function (v) { return fmtUTC(v, true).slice(0, 19); } }, { k: 't1', t: 'Last Seen (UTC)', fmt: function (v) { return fmtUTC(v, true).slice(0, 19); } }];
      function draw(f) { grid(b.querySelector('.pk-gbox'), cols2, rows.filter(function (r) { return !f || r.name.indexOf(f) >= 0; }), { sort: ['q', -1], onActivate: function (r) { applyFilterExpr('dns.qry.name == "' + r.name + '"'); closeDlg(); } }); }
      b.querySelector('.pk-qf').oninput = function (e) { draw(e.target.value.trim().toLowerCase()); };
      draw('');
    }
    function httpDialog() {
      T.log(TOOL, 'stats', sid + ': http requests');
      var rows = httpRequests(M, st.applied ? st.disp : null), hosts = {}, order = [], dur = Math.max(0.001, (M.t1 - M.t0) * 1000);
      rows.forEach(function (r) { if (!hosts[r.host]) { hosts[r.host] = { n: 0, u: {}, uo: [] }; order.push(r.host); } var h = hosts[r.host]; h.n++; if (!h.u[r.uri]) { h.u[r.uri] = 0; h.uo.push(r.uri); } h.u[r.uri]++; });
      function tr(lbl, n, tot, d) { return '<tr><td style="padding-left:' + (4 + d * 16) + 'px"><span class="pk-tw' + (d < 2 ? ' pk-two' : '') + '"></span><span title="' + esc(lbl) + '">' + esc(lbl.length > 90 ? lbl.slice(0, 90) + '\u2026' : lbl) + '</span></td><td class="pk-r">' + n + '</td><td></td><td></td><td></td><td class="pk-r">' + (n / dur).toFixed(4) + '</td><td class="pk-r">' + (tot ? (n / tot * 100).toFixed(2) + '%' : '100%') + '</td><td></td><td></td></tr>'; }
      var t = '<table class="pk-grid pk-phs"><thead><tr><th>Topic / Item</th><th class="pk-r">Count</th><th>Average</th><th>Min Val</th><th>Max Val</th><th class="pk-r">Rate (ms)</th><th class="pk-r">Percent</th><th>Burst Rate</th><th>Burst Start</th></tr></thead><tbody>' + tr('HTTP Requests by HTTP Host', rows.length, 0, 0);
      order.forEach(function (h) { t += tr(h, hosts[h].n, rows.length, 1); hosts[h].uo.slice(0, 200).forEach(function (u) { t += tr(u, hosts[h].u[u], hosts[h].n, 2); }); });
      var b = dlg('HTTP Requests', '<div class="pk-gbox pk-phsbox">' + t + '</tbody></table></div><h4 class="pk-h4">Request list</h4><p class="pk-note">Every request with its response, in capture order. Click a row to go to the request.</p><div class="pk-gbox"></div>' +
        '', { wide: 1, footLeft: '<label class="pk-dfl">Display filter: <input type="text" readonly value="' + esc(st.applied || '') + '" placeholder="Enter a display filter …"></label>', buttons: [{ label: 'Copy', nu: 1 }, { label: 'Save as…', nu: NUSAVE }, { sep: 1 }] });
      grid(b.querySelectorAll('.pk-gbox')[1], [{ k: 'no', t: 'No.', num: 1 }, { k: 't', t: 'Time (UTC)', fmt: function (v) { return fmtUTC(v, true); } }, { k: 'client', t: 'Client' }, { k: 'host', t: 'Host' }, { k: 'method', t: 'Method' }, { k: 'uri', t: 'URI' }, { k: 'status', t: 'Status', num: 1 }, { k: 'ct', t: 'Content-Type' }, { k: 'len', t: 'Length', num: 1, fmt: function (v) { return v === '' ? '' : fmtNum(v); } }, { k: 'ua', t: 'User-Agent' }], rows, { sort: ['no', 1], onSelect: function (r) { goTo(r.no); } });
    }
    function exportObjects(kind) {
      T.log(TOOL, 'export', sid + ': list ' + kind);
      var all = M.objects[kind].map(function (o) { return { o: o, no: o.no, host: o.host, ct: o.ct, size: o.size, name: o.name, hash: objectHash(o), cap: o.captured }; }), sel = null, tf = '', ctf = '', KN = kind === 'ftp' ? 'FTP-DATA' : kind.toUpperCase();
      var types = {}; all.forEach(function (r) { types[r.ct] = 1; });
      var b = dlg('Export · ' + KN + ' object list', '<div class="pk-dtools"><label>Text Filter: <input type="text" class="pk-qf" spellcheck="false"></label><label>Content Type: <select class="pk-ctf"><option value="">All Content-Types</option>' + Object.keys(types).map(function (t) { return '<option>' + esc(t) + '</option>'; }).join('') + '</select></label></div><div class="pk-gbox"></div><div class="pk-objv"><p class="pk-note">Select an object to preview it here. Saving files is disabled in this lab; use the SHA-256 for reputation lookups. A hash is shown only when every byte of the object is in the capture.</p></div>',
        { wide: 1, buttons: [{ label: 'Save', nu: NUSAVE }, { label: 'Save All', nu: NUSAVE }, { label: 'Preview', fn: function () { if (sel) viewObj(sel.o); else toast('Select an object first.'); } }, { sep: 1 }] });
      var cols2 = [{ k: 'no', t: 'Packet', num: 1 }, { k: 'host', t: 'Hostname' }, { k: 'ct', t: 'Content Type' }, { k: 'size', t: 'Size', num: 1, fmt: function (v) { return fmtNum(v) + ' bytes'; } }, { k: 'name', t: 'Filename' }, { k: 'hash', t: 'SHA-256', html: function (v, r) { return v ? '<span class="pk-hash">' + esc(v) + '</span>' : '<span class="pk-inc">incomplete: ' + fmtNum(r.cap) + ' of ' + fmtNum(r.size) + ' bytes captured</span>'; } }];
      function draw() {
        var rows = all.filter(function (r) { return (!ctf || r.ct === ctf) && (!tf || (r.name + ' ' + r.host + ' ' + r.ct).toLowerCase().indexOf(tf) >= 0); });
        if (!all.length) { b.querySelector('.pk-gbox').innerHTML = '<p class="pk-note">No ' + KN + ' objects in this capture.</p>'; return; }
        grid(b.querySelector('.pk-gbox'), cols2, rows, { sort: ['no', 1], onSelect: function (r) { sel = r; viewObj(r.o); } });
      }
      b.querySelector('.pk-qf').oninput = function (e) { tf = e.target.value.trim().toLowerCase(); draw(); };
      b.querySelector('.pk-ctf').onchange = function (e) { ctf = e.target.value; draw(); };
      draw();
      function viewObj(o) {
        var head = objectBytes(o, Math.min(o.captured || o.size, 65536)), mg = magicOf(head), text = /^Text/.test(mg);
        T.log(TOOL, 'export', sid + ': view ' + o.name);
        var v = '<div class="pk-objh"><b>' + esc(o.name) + '</b> · ' + fmtNum(o.size) + ' bytes · declared type <code>' + esc(o.ct) + '</code> · file signature: <b>' + esc(mg) + '</b> · <button type="button" class="linkbtn pk-objgo">Go to packet ' + o.first + '</button></div>';
        v += text ? '<pre class="pk-objpre">' + esc(bytesStr(head, 0, Math.min(head.length, 20000))) + '</pre>' : '<pre class="pk-objpre">' + esc(hexDump(head.subarray(0, Math.min(head.length, 1024)), 0)) + (head.length > 1024 ? '\n… (first 1,024 bytes shown)' : '') + '</pre>';
        var strs = []; if (!text) { var m2 = bytesStr(head).match(/[\x20-\x7e]{6,}/g) || []; strs = m2.slice(0, 40); }
        if (strs.length) v += '<div class="pk-objh">Printable strings (6+ characters) in the first ' + fmtNum(head.length) + ' bytes:</div><pre class="pk-objpre">' + esc(strs.join('\n')) + '</pre>';
        var box = b.querySelector('.pk-objv'); box.innerHTML = v;
        box.querySelector('.pk-objgo').onclick = function () { closeDlg(); if (st.pos[o.first - 1] < 0) applyFilterExpr(''); setTimeout(function () { goTo(o.first); }, 40); };
      }
    }
    function follow(kind, sidx, label) {
      var prevF = st.applied, mode = 'ascii', dsel = 'both', base = (kind === 'udp' ? 'udp' : 'tcp') + '.stream eq ', lastHit = -1;
      applyFilterExpr(base + sidx, true);
      T.log(TOOL, 'follow', sid + ': ' + (label || kind.toUpperCase()) + ' stream ' + sidx);
      function counts() {
        var pr = kind === 'udp' ? 17 : 6, c = [0, 0], turns = 0, last = -1;
        M.pk.forEach(function (p) { if (p.pr !== pr || p.stream !== sidx || !p.plen || (p.an && p.an.retrans)) return; c[p.dir]++; if (last >= 0 && p.dir !== last) turns++; last = p.dir; });
        return c[0] + ' client pkt' + (c[0] === 1 ? '' : 's') + ', ' + c[1] + ' server pkt' + (c[1] === 1 ? '' : 's') + ', ' + turns + ' turn' + (turns === 1 ? '' : 's') + '.';
      }
      function draw() {
        var F = followStream(M, kind, sidx); if (!F) return;
        var a = F.a.ip + ':' + F.a.port, z = F.b.ip + ':' + F.b.port, out = [], off = [0, 0];
        F.pieces.forEach(function (x) {
          if (dsel !== 'both' && String(x.dir) !== dsel) return;
          if (x.gap) { out.push('<span class="pk-fgap">[' + commas(x.gap) + ' bytes ' + (x.dir ? 'from server' : 'from client') + ' missing in capture file]</span>\n'); off[x.dir] += x.gap; return; }
          var cls = x.dir ? 'pk-fs' : 'pk-fc', txt;
          if (mode === 'ascii') txt = printable(x.bytes);
          else if (mode === 'hex') txt = hexDump(x.bytes, off[x.dir], x.dir ? '    ' : '') + '\n';
          else { var hx = ''; for (var i = 0; i < x.bytes.length; i++) hx += hex(x.bytes[i]); txt = hx.replace(/(.{64})/g, '$1\n') + '\n'; }
          off[x.dir] += x.bytes.length;
          out.push('<span class="' + cls + '">' + esc(txt) + '</span>');
        });
        var ttl = 'Follow ' + (label || kind.toUpperCase()) + ' Stream (' + base + sidx + ')';
        var b = dlg(ttl, '<pre class="pk-fpre" tabindex="0">' + (out.join('') || '<span class="pk-note">This stream carried no payload bytes.</span>') + (F.cut ? '\n<span class="pk-fgap">[display stops after 400,000 bytes]</span>' : '') + '</pre>' +
          '<div class="pk-fstat">' + counts() + (F.miss[0] + F.miss[1] ? ' ' + commas(F.miss[0] + F.miss[1]) + ' bytes are missing in the capture file (sliced).' : '') + ' <span class="pk-fc">' + esc(a) + '</span> → <span class="pk-fs">' + esc(z) + '</span></div>' +
          '<div class="pk-dtools"><select class="pk-fdir"><option value="both">Entire conversation (' + commas(F.tot[0] + F.tot[1]) + ' bytes)</option><option value="0">' + esc(a) + ' → ' + esc(z) + ' (' + commas(F.tot[0]) + ' bytes)</option><option value="1">' + esc(z) + ' → ' + esc(a) + ' (' + commas(F.tot[1]) + ' bytes)</option></select>' +
          '<label>Show data as <select class="pk-fmode"><option value="ascii">ASCII</option><option value="hex">Hex Dump</option><option value="raw">Raw</option></select></label><span class="pk-grow"></span>' +
          '<label>Stream <input type="number" class="pk-fnum" min="0" max="' + ((kind === 'udp' ? M.udp : M.tcp).length - 1) + '" value="' + sidx + '"></label></div>' +
          '<div class="pk-dtools"><label class="pk-grow pk-findl">Find: <input type="text" class="pk-ffind" spellcheck="false"></label><button type="button" class="pk-btn pk-ffn">Find Next</button></div>',
          { wide: 1, buttons: [{ label: 'Filter Out This Stream', fn: function () { closeDlg(); applyFilterExpr(prevF ? '(' + prevF + ') && !(' + base + sidx + ')' : '!(' + base + sidx + ')'); } }, { label: 'Print', nu: 1 }, { label: 'Save as…', nu: NUSAVE }, { label: 'Back', fn: function () { closeDlg(); applyFilterExpr(prevF || ''); } }, { sep: 1 }] });
        b.querySelector('.pk-fdir').value = dsel; b.querySelector('.pk-fmode').value = mode;
        b.querySelector('.pk-fdir').onchange = function (e) { dsel = e.target.value; draw(); };
        b.querySelector('.pk-fmode').onchange = function (e) { mode = e.target.value; draw(); };
        b.querySelector('.pk-fnum').onchange = function (e) { var v = parseInt(e.target.value, 10), max = (kind === 'udp' ? M.udp : M.tcp).length - 1; if (v >= 0 && v <= max) { sidx = v; applyFilterExpr(base + sidx, true); draw(); } };
        var fi = b.querySelector('.pk-ffind');
        function findNext() {
          var pre = b.querySelector('.pk-fpre'), needle = fi.value; if (!needle) return;
          var text = pre.textContent, at = text.toLowerCase().indexOf(needle.toLowerCase(), lastHit + 1);
          if (at < 0) at = text.toLowerCase().indexOf(needle.toLowerCase());
          if (at < 0) { fi.className = 'pk-ffind pk-bad'; return; }
          fi.className = 'pk-ffind pk-ok'; lastHit = at;
          var walker = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT), pos = 0, nd, sN = null, sO = 0, eN = null, eO = 0, end = at + needle.length;
          while ((nd = walker.nextNode())) { var L = nd.nodeValue.length; if (!sN && at < pos + L) { sN = nd; sO = at - pos; } if (sN && end <= pos + L) { eN = nd; eO = end - pos; break; } pos += L; }
          if (!sN || !eN) return;
          var rg = document.createRange(); rg.setStart(sN, sO); rg.setEnd(eN, eO);
          var sel2 = window.getSelection(); sel2.removeAllRanges(); sel2.addRange(rg);
          var rr = rg.getBoundingClientRect(), pr = pre.getBoundingClientRect(); pre.scrollTop += rr.top - pr.top - pre.clientHeight / 3;
        }
        b.querySelector('.pk-ffn').onclick = findNext;
        fi.onkeydown = function (e) { if (e.key === 'Enter') { e.preventDefault(); findNext(); } };
        fi.oninput = function () { lastHit = -1; fi.className = 'pk-ffind'; };
      }
      draw();
    }
    function expertItems(idx) {
      var groups = {}, out = [];
      function add(sev, sum, grp, proto, p) { var key = sev + '|' + sum + '|' + proto, g = groups[key]; if (!g) { g = groups[key] = { sev: sev, sum: sum, grp: grp, proto: proto, pk: [] }; out.push(g); } g.pk.push(p); }
      listOf(M, idx).forEach(function (p) {
        if (p.pr === 6) {
          if (p.an && p.an.lost) add('Warning', 'Previous segment(s) not captured (common at capture start)', 'Sequence', 'TCP', p);
          if (p.an && p.an.retrans) add('Note', 'This frame is a (suspected) retransmission', 'Sequence', 'TCP', p);
          if (p.fl & 4) add('Warning', 'Connection reset (RST)', 'Sequence', 'TCP', p);
          if ((p.fl & 2) && !(p.fl & 16)) add('Chat', 'Connection establish request (SYN): server port ' + p.dp, 'Sequence', 'TCP', p);
          if ((p.fl & 2) && (p.fl & 16)) add('Chat', 'Connection establish acknowledge (SYN+ACK): server port ' + p.sp, 'Sequence', 'TCP', p);
          if (p.fl & 1) add('Chat', 'Connection finish (FIN)', 'Sequence', 'TCP', p);
        }
        var fv = p.pl && p.pl.off === 0 ? p.pl.pdu.fv : null;
        if (fv && fv['http.request.method']) add('Chat', fv['http.request.method'][0] + ' ' + fv['http.request.uri'][0] + ' ' + (fv['http.request.version'] ? fv['http.request.version'][0] : 'HTTP/1.1') + '\\r\\n', 'Sequence', 'HTTP', p);
        else if (fv && fv['http.response.code']) add('Chat', (fv['http.response.version'] ? fv['http.response.version'][0] : 'HTTP/1.1') + ' ' + fv['http.response.code'][0] + (fv['http.response.phrase'] ? ' ' + fv['http.response.phrase'][0] : '') + '\\r\\n', 'Sequence', 'HTTP', p);
      });
      out.sort(function (a, b) { return SEV[b.sev] - SEV[a.sev] || b.pk.length - a.pk.length; });
      return out;
    }
    function expertDialog() {
      T.log(TOOL, 'stats', sid + ': expert information');
      var lim = false, show = { Error: 1, Warning: 1, Note: 1, Chat: 1, Comment: 1 }, open = {}, srch = '';
      var b = dlg('Expert Information', '<div class="pk-gbox pk-expbox"></div>', { wide: 1, footLeft: '<label class="pk-chk"><input type="checkbox" class="pk-elim"' + (st.applied ? '' : ' disabled') + '> Limit to Display Filter</label><label class="pk-chk"><input type="checkbox" checked disabled> Group by summary</label><label class="pk-dfl">Search: <input type="text" class="pk-esrch"></label><button type="button" class="pk-btn pk-eshow">Show… ▾</button>' });
      function draw() {
        var items = expertItems(lim && st.applied ? st.disp : null).filter(function (g) { return show[g.sev] && (!srch || g.sum.toLowerCase().indexOf(srch) >= 0); });
        var h = '<table class="pk-grid pk-exp"><thead><tr><th>Severity</th><th>Summary</th><th>Group</th><th>Protocol</th><th class="pk-r">Count</th></tr></thead><tbody>';
        items.forEach(function (g, i) {
          var k = g.sev + g.sum;
          h += '<tr class="pk-ex' + SEV[g.sev] + '" data-g="' + esc(k) + '"><td><span class="pk-tw ' + (open[k] ? 'pk-two' : 'pk-twc') + '"></span>' + g.sev + '</td><td>' + esc(g.sum) + '</td><td>' + g.grp + '</td><td>' + g.proto + '</td><td class="pk-r">' + g.pk.length + '</td></tr>';
          if (open[k]) g.pk.slice(0, 1000).forEach(function (p) { h += '<tr class="pk-exc" data-no="' + p.no + '"><td style="padding-left:30px">' + p.no + '</td><td>' + esc(g.sum) + '</td><td>' + g.grp + '</td><td>' + g.proto + '</td><td></td></tr>'; });
        });
        b.querySelector('.pk-gbox').innerHTML = h + '</tbody></table>' + (items.length ? '' : '<p class="pk-note">No expert information.</p>');
      }
      b.querySelector('.pk-gbox').onclick = function (e) { var tr = e.target.closest('tr'); if (!tr) return; if (tr.hasAttribute('data-g')) { var k = tr.getAttribute('data-g'); open[k] = !open[k]; draw(); } else if (tr.hasAttribute('data-no')) { b.querySelectorAll('.pk-gsel').forEach(function (x) { x.classList.remove('pk-gsel'); }); tr.classList.add('pk-gsel'); var n = +tr.getAttribute('data-no'); if (st.pos[n - 1] < 0) applyFilterExpr(''); setTimeout(function () { goTo(n); }, 30); } };
      el.df.querySelector('.pk-elim').onchange = function (e) { lim = e.target.checked; draw(); };
      el.df.querySelector('.pk-esrch').oninput = function (e) { srch = e.target.value.trim().toLowerCase(); draw(); };
      el.df.querySelector('.pk-eshow').onclick = function (e) { var r = e.currentTarget.getBoundingClientRect(); showMenu(Object.keys(SEV).map(function (s) { return { label: s, check: show[s], fn: function () { show[s] = show[s] ? 0 : 1; draw(); } }; }), r.left, r.top - 130); };
      draw();
    }
    function exprDialog() {
      var keys = Object.keys(FIELDS), protos = [], byP = {}, openP = {}, field = null, rel = 'is present', srch = '';
      keys.forEach(function (k) { var p = k.split('.')[0]; if (!byP[p]) { byP[p] = []; protos.push(p); } if (k !== p) byP[p].push(k); });
      var RELS = ['is present', '==', '!=', '===', '!==', '>', '<', '>=', '<=', 'contains', 'matches', 'in'];
      var b = dlg('Display Filter Expression', '<div class="pk-expr"><div class="pk-ecol"><div class="pk-elbl">Field Name</div><div class="pk-etree" tabindex="0"></div><label class="pk-dfl">Search: <input type="text" class="pk-qf" spellcheck="false" placeholder="sni, user, ttl, port"></label></div>' +
        '<div class="pk-ecol pk-ecol2"><div class="pk-elbl">Relation</div><div class="pk-erel">' + RELS.map(function (r) { return '<div class="pk-eri" data-r="' + esc(r) + '">' + esc(r) + '</div>'; }).join('') + '</div><div class="pk-elbl pk-evl">Value</div><input type="text" class="pk-eval" spellcheck="false" disabled><div class="pk-elbl">Predefined Values</div><div class="pk-epre"></div><div class="pk-elbl">Range (offset:length)</div><input type="text" class="pk-erng" spellcheck="false" placeholder="0:3"></div></div>' +
        '<div class="pk-eout"><input type="text" class="pk-eres pk-filter" readonly placeholder="Select a field"></div><p class="pk-note">' + keys.length + ' fields. Logic: <code>&amp;&amp;</code> <code>||</code> <code>!</code> and parentheses. Set members need commas: <code>tcp.port in {80, 443}</code>. Strings in double quotes, times in quotes and UTC. A field on its own tests that it is present.</p>',
        { wide: 1, buttons: [{ label: 'OK', def: 1, fn: function () { var v = res(); if (!v) return; var cur = el.fin.value.trim(); el.fin.value = cur ? cur + ' && ' + v : v; validate(); closeDlg(); el.fin.focus(); } }, { label: 'Cancel', fn: function () { closeDlg(); } }] });
      el.df.querySelectorAll('.pk-btn').forEach(function (x) { if (x.textContent === 'Close') x.remove(); });
      function res() {
        if (!field) return '';
        var rg = b.querySelector('.pk-erng').value.trim().replace(/^\[|\]$/g, ''), fx = rg ? field + '[' + rg + ']' : field;
        if (rel === 'is present') return fx;
        var v = b.querySelector('.pk-eval').value.trim(), t = FIELDS[field].t;
        if (!v) return fx + ' ' + rel + ' ';
        if (rel === 'in') return fx + ' in {' + v.replace(/^\{|\}$/g, '').replace(/\s*\.\.\s*/g, '..').trim().split(/[\s,]+/).join(', ') + '}';
        if (((t === 'S' && !rg) || rel === 'contains' || rel === 'matches') && !/^".*"$/.test(v) && t !== 'Y') v = '"' + v.replace(/"/g, '\\"') + '"';
        return fx + ' ' + rel + ' ' + v;
      }
      function upd() {
        var r = res(), o = b.querySelector('.pk-eres'); o.value = r;
        o.classList.remove('pk-ok', 'pk-bad'); if (r) o.classList.add(compile(r).ok ? 'pk-ok' : 'pk-bad');
        b.querySelector('.pk-eval').disabled = !field || rel === 'is present';
        b.querySelector('.pk-evl').textContent = 'Value' + (field ? ' (' + TYN[FIELDS[field].t] + ')' : '');
        b.querySelectorAll('.pk-eri').forEach(function (x) { x.classList.toggle('pk-gsel', x.getAttribute('data-r') === rel); });
      }
      function drawTree() {
        var h = '';
        protos.forEach(function (p) {
          var fl = byP[p].filter(function (k) { return !srch || k.indexOf(srch) >= 0 || FIELDS[k].n.toLowerCase().indexOf(srch) >= 0; }), pm = !srch || p.indexOf(srch) >= 0 || (FIELDS[p] && FIELDS[p].n.toLowerCase().indexOf(srch) >= 0);
          if (!pm && !fl.length) return;
          var op = openP[p] || (srch && fl.length);
          h += '<div class="pk-tn pk-et' + (field === p ? ' pk-tsel' : '') + '" data-f="' + esc(p) + '" data-p="1"><span class="pk-tw ' + (byP[p].length ? (op ? 'pk-two' : 'pk-twc') : '') + '"></span>' + esc(p) + ' · ' + esc(FIELDS[p] ? FIELDS[p].n : p) + '</div>';
          if (op) (srch ? fl : byP[p]).forEach(function (k) { h += '<div class="pk-tn pk-et' + (field === k ? ' pk-tsel' : '') + '" data-f="' + esc(k) + '" style="padding-left:24px"><span class="pk-tw"></span>' + esc(k) + ' · ' + esc(FIELDS[k].n) + '</div>'; });
        });
        b.querySelector('.pk-etree').innerHTML = h || '<p class="pk-note">No fields match.</p>';
      }
      b.querySelector('.pk-etree').onclick = function (e) {
        var n = e.target.closest('.pk-et'); if (!n) return; var f = n.getAttribute('data-f');
        if (n.hasAttribute('data-p') && (e.target.classList.contains('pk-tw') || field === f)) openP[f] = !openP[f];
        field = f; if (FIELDS[f].t === 'P' && rel !== 'is present' && rel !== 'contains' && rel !== 'matches') rel = 'is present';
        drawTree(); upd();
      };
      b.querySelector('.pk-erel').onclick = function (e) { var r = e.target.closest('.pk-eri'); if (!r) return; rel = r.getAttribute('data-r'); upd(); if (rel !== 'is present') b.querySelector('.pk-eval').focus(); };
      b.querySelector('.pk-eval').oninput = upd; b.querySelector('.pk-erng').oninput = upd;
      b.querySelector('.pk-qf').oninput = function (e) { srch = e.target.value.trim().toLowerCase(); drawTree(); };
      drawTree(); upd();
      setTimeout(function () { var i = b.querySelector('.pk-qf'); if (i) i.focus(); }, 30);
    }
    function coloring() {
      var active = {}; M.colorRules.forEach(function (r) { active[r.name] = r; });
      dlg('Coloring Rules Default', '<p class="pk-note">Double click to edit. Drag to move. Rules are processed in order until a match is found. Open Frame in the details pane to see which rule matched a packet.</p><div class="pk-gbox"><table class="pk-grid pk-crt"><thead><tr><th>Name</th><th>Filter</th></tr></thead><tbody>' +
        RULE_LIST.map(function (r) { var a = active[r[0]], c = CLR[r[0]]; return '<tr style="color:' + c[0] + ';background:' + c[1] + '"><td><input type="checkbox" checked disabled> ' + esc(r[0]) + '</td><td>' + esc(a ? a.f : r[1]) + (a ? '' : ' <i class="pk-crn">(no matching traffic in course captures)</i>') + '</td></tr>'; }).join('') +
        '<tr class="pk-mark"><td>Marked packet (Ctrl+M)</td><td></td></tr></tbody></table></div>',
        { wide: 1, footLeft: '<button type="button" class="pk-btn" data-nu="1">+</button><button type="button" class="pk-btn" data-nu="1">−</button><button type="button" class="pk-btn" data-nu="1">Foreground</button><button type="button" class="pk-btn" data-nu="1">Background</button>', buttons: [{ label: 'Import…', nu: 1 }, { label: 'Export…', nu: 1 }, { sep: 1 }, { label: 'OK', fn: closeDlg }, { label: 'Cancel', fn: closeDlg }] });
      el.df.querySelectorAll('[data-nu]').forEach(function (x) { x.onclick = function () { notUsed(); }; });
      el.df.querySelectorAll('.pk-btn').forEach(function (x) { if (x.textContent === 'Close') x.remove(); });
    }
    function notes() {
      S.seen = 1; T.saveState();
      var g = (sc.guide || []).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('');
      dlg('Capture Notes and Exercises', '<div class="pk-props"><p><b>' + esc(sc.title || sid) + '</b></p><p>' + esc(sc.description || '') + '</p>' + (g ? '<h4>Try this</h4><ol class="pk-guide">' + g + '</ol>' : '') +
        '<h4>Getting around</h4><ul class="pk-guide"><li>The window works like the desktop packet analyzer: menu bar, main toolbar, display filter bar, then three panes (packet list, packet details, packet bytes) and the status bar.</li><li>Packet list: click a column title to sort; right-click a row for Follow (TCP Stream, HTTP Stream), Conversation Filter and Apply as Filter; right-click a column title to show or hide columns.</li><li>Packet details: click a field to light up its bytes and see its filter name in the status bar; right-click it for Apply as Filter, Prepare as Filter and Apply as Column.</li><li>Packet bytes: click a byte to find the field it belongs to.</li><li>Statistics menu: Capture File Properties, Protocol Hierarchy, Conversations, Endpoints, I/O Graphs, DNS, HTTP. File, Export Objects for files. The colored dot at the bottom left opens Expert Information.</li><li>Keys: Ctrl+/ filter bar, Ctrl+G go to packet, Ctrl+F find packet, Ctrl+M mark packet, arrow keys move through the list.</li><li>Reopen these notes with Help, Capture Notes and Exercises.</li></ul></div>', { wide: 1 });
    }
    function about() { dlg('About ' + APP, '<div class="pk-props"><p><b>' + APP + '</b></p><p>A training simulation of a desktop packet analyzer, built for the MCCoE SOC Analyst Program. Its windows, menus and filter syntax follow the open-source analyzer used across the industry so the skills transfer; it is not affiliated with or endorsed by that project.</p><p>Captures are generated in your browser from the course scenarios. Nothing is downloaded or installed.</p></div>', {}); }
    function openOther() {
      T.loadCatalog(TOOL).then(function (list) {
        dlg('Open Capture File', '<div class="pk-dtools"><span>Look in: <b>Kestrel sensor captures</b></span></div><div class="pk-gbox"><table class="pk-grid"><thead><tr><th>Name</th><th>Week</th><th>Description</th></tr></thead><tbody>' + list.map(function (c) { return '<tr' + (c.id === sid ? ' class="pk-gsel"' : '') + '><td><a href="' + esc(T.href(TOOL, { scenario: c.id, back: params.back })) + '">' + esc(c.title) + '</a>' + (c.id === sid ? ' (open now)' : '') + '</td><td>' + (c.week ? esc(c.week) : 'Practice') + '</td><td>' + esc(c.summary || '') + '</td></tr>'; }).join('') + '</tbody></table></div>', { wide: 1 });
      });
    }

    renderHead();
    var init = params.filter != null ? params.filter : (S.filter || '');
    st.disp = []; for (var i0 = 0; i0 < N; i0++) st.disp.push(i0);
    setDisplayed(st.disp);
    if (init) applyFilterExpr(init, true);
    if (params.packet) setTimeout(function () { goTo(params.packet); }, 60);
    if (!S.seen && !params.filter) notes();
  }

  T.register({ id: TOOL, name: 'Kestrel Packet Analyzer', category: 'Network', description: 'Packet capture analysis: display filters, protocol layers down to the bytes, follow TCP and HTTP streams, conversations, endpoints, I/O graphs, expert information and export objects.', render: render });
})();
