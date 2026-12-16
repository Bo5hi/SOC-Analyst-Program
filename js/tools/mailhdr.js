(function () {
  var root = typeof window !== 'undefined' ? window : this;
  var LIB = root.SOC_TOOLLIB = root.SOC_TOOLLIB || {};

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64bytes(s) {
    s = s.replace(/[^A-Za-z0-9+\/]/g, '');
    var out = [], buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) {
      buf = ((buf << 6) | B64.indexOf(s[i])) & 0xFFFFFF; bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
    }
    return out;
  }
  function bytesToText(bytes, charset) {
    var bin = String.fromCharCode.apply(null, bytes);
    if (/utf-?8/i.test(charset || 'utf-8')) {
      try { return decodeURIComponent(escape(bin)); } catch (e) { return bin; }
    }
    return bin;
  }
  function decodeWords(s) {
    if (!/=\?[^?]+\?[BbQq]\?/.test(s)) return s;
    s = s.replace(/(=\?[^?]+\?[BbQq]\?[^?]*\?=)\s+(?==\?[^?]+\?[BbQq]\?)/g, '$1');
    return s.replace(/=\?([^?*]+)(?:\*[^?]*)?\?([BbQq])\?([^?]*)\?=/g, function (m, cs, enc, txt) {
      var bytes;
      if (enc === 'B' || enc === 'b') bytes = b64bytes(txt);
      else {
        bytes = [];
        txt = txt.replace(/_/g, ' ');
        for (var i = 0; i < txt.length; i++) {
          if (txt[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(txt.substr(i + 1, 2))) { bytes.push(parseInt(txt.substr(i + 1, 2), 16)); i += 2; }
          else bytes.push(txt.charCodeAt(i) & 255);
        }
      }
      return bytesToText(bytes, cs);
    });
  }

  function parseHeaders(raw) {
    var text = String(raw || '').replace(/\r\n?/g, '\n').replace(/^﻿/, '');
    var lines = text.split('\n'), i = 0;
    while (i < lines.length && /^\s*$/.test(lines[i])) i++;
    if (i < lines.length && /^From \S/.test(lines[i]) && lines[i].indexOf(':') !== 4) i++;
    var headers = [], cur = null, unparsed = [], body = '';
    for (; i < lines.length; i++) {
      var l = lines[i];
      if (/^\s*$/.test(l)) {
        if (headers.length) { body = lines.slice(i + 1).join('\n'); break; }
        continue;
      }
      if (/^[ \t]/.test(l) && cur) { cur.value += ' ' + l.replace(/^\s+/, ''); cur.lines++; continue; }
      var m = /^([!-9;-~]+):[ \t]?(.*)$/.exec(l);
      if (m) { cur = { name: m[1], lname: m[1].toLowerCase(), value: m[2], index: headers.length, line: i + 1, lines: 1 }; headers.push(cur); }
      else unparsed.push(i + 1);
    }
    headers.forEach(function (h) { h.value = h.value.replace(/\s+$/, ''); });
    return { headers: headers, body: body, unparsed: unparsed };
  }

  function splitTop(s, sep) {
    var out = [], depth = 0, q = false, buf = '';
    for (var i = 0; i < s.length; i++) {
      var c = s[i];
      if (c === '"' && s[i - 1] !== '\\') q = !q;
      if (!q) { if (c === '(' || c === '<' || c === '[') depth++; else if ((c === ')' || c === '>' || c === ']') && depth > 0) depth--; }
      if (c === sep && depth === 0 && !q) { out.push(buf); buf = ''; } else buf += c;
    }
    out.push(buf);
    return out;
  }

  function parseAddressList(v) {
    if (!v) return [];
    var out = [];
    splitTop(v, ',').forEach(function (part) {
      part = part.trim();
      if (!part) return;
      part = part.replace(/^[^:<>"@]+:\s*/, '').replace(/;\s*$/, '');
      if (!part) return;
      var name = '', addr = '';
      var m = /^(.*?)<\s*([^>]*)\s*>(.*)$/.exec(part);
      if (m) { name = m[1].trim(); addr = m[2].trim(); }
      else {
        var c = /^([^\s(]+@[^\s(]+)\s*(?:\((.*)\))?$/.exec(part);
        if (c) { addr = c[1]; name = (c[2] || '').trim(); } else addr = part;
      }
      name = decodeWords(name.replace(/^"(.*)"$/, '$1').replace(/\\"/g, '"')).trim();
      addr = addr.replace(/^mailto:/i, '').trim();
      var at = addr.lastIndexOf('@');
      out.push({ name: name, addr: addr, domain: at >= 0 ? addr.slice(at + 1).toLowerCase().replace(/[>\s]+$/, '') : '', local: at >= 0 ? addr.slice(0, at) : addr });
    });
    return out;
  }

  var SUFFIX2 = ['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'ne.jp', 'com.br', 'com.mx', 'co.za', 'com.cn', 'com.tw', 'co.in', 'co.kr', 'com.sg', 'com.tr'];
  function orgDomain(d) {
    d = String(d || '').toLowerCase().replace(/\.$/, '');
    var p = d.split('.');
    if (p.length <= 2) return d;
    var last2 = p.slice(-2).join('.');
    return SUFFIX2.indexOf(last2) >= 0 ? p.slice(-3).join('.') : last2;
  }
  function domainOf(s) {
    s = String(s || '').replace(/^<|>$/g, '').trim();
    var at = s.lastIndexOf('@');
    return (at >= 0 ? s.slice(at + 1) : s).toLowerCase().replace(/[>;,\s].*$/, '');
  }

  var MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  var ZONES = { ut: 0, utc: 0, gmt: 0, z: 0, est: -300, edt: -240, cst: -360, cdt: -300, mst: -420, mdt: -360, pst: -480, pdt: -420 };
  function parseDate(s) {
    if (!s) return null;
    var t = String(s).replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim();
    var m = /(?:[A-Za-z]{3},?\s*)?(\d{1,2})\s+([A-Za-z]{3})[a-z]*\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*([+-]\d{4}|[A-Za-z]{1,5}\b)?/.exec(t);
    var y, mo, d, h, mi, se, off = 0, tz = true;
    if (m && MONTHS.hasOwnProperty(m[2].toLowerCase())) {
      d = +m[1]; mo = MONTHS[m[2].toLowerCase()]; y = +m[3]; h = +m[4]; mi = +m[5]; se = m[6] ? +m[6] : 0;
      if (y < 100) y += y < 50 ? 2000 : 1900;
      if (m[7]) {
        if (/^[+-]\d{4}$/.test(m[7])) off = (m[7][0] === '-' ? -1 : 1) * (parseInt(m[7].substr(1, 2), 10) * 60 + parseInt(m[7].substr(3, 2), 10));
        else if (ZONES.hasOwnProperty(m[7].toLowerCase())) off = ZONES[m[7].toLowerCase()];
        else tz = false;
      } else tz = false;
    } else {
      m = /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?/.exec(t);
      if (!m) return null;
      y = +m[1]; mo = +m[2] - 1; d = +m[3]; h = +m[4]; mi = +m[5]; se = m[6] ? +m[6] : 0;
      if (m[7] && m[7] !== 'Z') { var z = m[7].replace(':', ''); off = (z[0] === '-' ? -1 : 1) * (parseInt(z.substr(1, 2), 10) * 60 + parseInt(z.substr(3, 2), 10)); }
      else if (!m[7]) tz = false;
    }
    var ms = Date.UTC(y, mo, d, h, mi, se) - off * 60000;
    if (isNaN(ms)) return null;
    return { ms: ms, offset: off, hasZone: tz };
  }
  function fmtUTC(ms) {
    if (ms == null) return '';
    var d = new Date(ms), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + ' ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds());
  }
  function fmtDelay(sec) {
    if (sec == null) return '';
    var neg = sec < 0, a = Math.abs(sec), out;
    if (a < 60) out = a + 's';
    else if (a < 3600) out = Math.floor(a / 60) + 'm ' + (a % 60 < 10 ? '0' : '') + (a % 60) + 's';
    else if (a < 86400) out = Math.floor(a / 3600) + 'h ' + Math.floor((a % 3600) / 60) + 'm';
    else out = Math.floor(a / 86400) + 'd ' + Math.floor((a % 86400) / 3600) + 'h';
    return (neg ? '-' : '+') + out;
  }

  var IP4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;
  function isPrivateIp(ip) {
    if (!ip) return false;
    if (/:/.test(ip)) return /^(?:fe80|fc|fd|::1$)/i.test(ip);
    var p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
  }

  var KW = { from: 1, by: 1, via: 1, with: 1, id: 1, 'for': 1 };
  function receivedTokens(main) {
    var toks = [], buf = '', depth = 0;
    for (var i = 0; i < main.length; i++) {
      var c = main[i];
      if (c === '(' || c === '[' || c === '<') depth++;
      else if ((c === ')' || c === ']' || c === '>') && depth > 0) depth--;
      if (/\s/.test(c) && depth === 0) { if (buf) toks.push(buf); buf = ''; }
      else buf += c;
    }
    if (buf) toks.push(buf);
    return toks;
  }
  function parseReceived(v) {
    var r = { raw: v, from: null, by: null, with: null, id: null, forAddr: null, via: null };
    var parts = splitTop(v, ';'), dateStr = '', main = v;
    if (parts.length > 1) {
      var lastPart = parts[parts.length - 1].trim();
      if (parseDate(lastPart)) { dateStr = lastPart; main = parts.slice(0, -1).join(';'); }
    }
    r.dateStr = dateStr;
    var pd = parseDate(dateStr);
    r.time = pd ? pd.ms : null;
    r.tzMissing = pd ? !pd.hasZone : false;
    var toks = receivedTokens(main), clauses = {}, cur = 'pre';
    clauses.pre = [];
    toks.forEach(function (t) {
      var k = t.toLowerCase();
      if (KW[k] && !clauses[k]) { cur = k; clauses[cur] = []; }
      else (clauses[cur] = clauses[cur] || []).push(t);
    });
    if (clauses.from) {
      var f = clauses.from, ftext = f.join(' '), comments = f.slice(1).join(' ');
      var o = { helo: f[0] || '', rdns: null, ip: null, text: ftext };
      var ipm = /\[(?:IPv6:)?([0-9a-fA-F:.]+)\]/i.exec(comments) || /\(\s*(?:IPv6:)?([0-9a-fA-F]*:[0-9a-fA-F:.]+|\d+\.\d+\.\d+\.\d+)\s*\)/i.exec(comments);
      if (!ipm) { var bare = IP4.exec(comments); if (bare) ipm = [bare[0], bare[0]]; }
      if (!ipm) ipm = /^\[(?:IPv6:)?([0-9a-fA-F:.]+)\]$/i.exec(o.helo);
      if (ipm) o.ip = ipm[1];
      var heloM = /\bhelo[= ]+([^\s)\]]+)/i.exec(comments);
      var rd = /\(\s*([A-Za-z0-9._-]+)\s+\[/.exec(comments);
      if (rd && rd[1].toLowerCase() !== 'unknown' && !/^helo$/i.test(rd[1])) o.rdns = rd[1];
      if (heloM) {
        if (!/^\[/.test(o.helo) && o.helo.toLowerCase() !== 'unknown' && !o.rdns) o.rdns = o.helo;
        o.helo = heloM[1];
      }
      if (/\bmay be forged\b/i.test(comments)) o.forged = true;
      if (/\bunknown\b/i.test(comments) && !o.rdns) o.noRdns = true;
      r.from = o;
    }
    if (clauses.by) {
      var b = clauses.by, btext = b.slice(1).join(' ');
      var bip = /\[(?:IPv6:)?([0-9a-fA-F:.]+)\]/.exec(btext) || /\(\s*([0-9a-fA-F]*:[0-9a-fA-F:.]+|\d+\.\d+\.\d+\.\d+)\s*\)/.exec(btext);
      var notes = (btext.match(/\(([^()]*)\)/g) || []).map(function (x) { return x.slice(1, -1).trim(); }).filter(function (x) { return x && !/^\[?[0-9a-fA-F:.]+\]?$/.test(x); });
      r.by = { host: (b[0] || '').replace(/^\[|\]$/g, ''), ip: bip ? bip[1] : null, note: notes[0] || '' };
    }
    if (clauses['with']) {
      var w = clauses['with'].join(' ');
      var proto = clauses['with'][0] || '';
      if (/^Microsoft SMTP Server/i.test(w)) proto = 'Microsoft SMTP Server';
      var tls = /version=(TLS[\w.]+)/i.exec(w) || /\((TLS[\w.]*)\)/i.exec(w) || /\btls\s+(TLS_[\w]+)/i.exec(w) || /version=(TLS[\w.]+)/i.exec(main);
      r.with = { proto: proto, text: w, tls: tls ? tls[1] : (/^(?:ESMTPS|ESMTPSA|UTF8SMTPS|HTTPS|LMTPS)$/i.test(proto) ? 'yes' : '') };
      var ef = /envelope-from\s+<([^>]*)>/i.exec(w);
      if (ef) r.envelopeFrom = ef[1];
    }
    if (clauses.id) r.id = (clauses.id[0] || '').replace(/^<|>$/g, '');
    if (clauses['for']) r.forAddr = (clauses['for'][0] || '').replace(/^<|>$/g, '');
    if (clauses.via) r.via = clauses.via.join(' ');
    if (clauses.pre.length) r.pre = clauses.pre.join(' ');
    return r;
  }

  var METHODS = /^(spf|dkim|dmarc|arc|compauth|auth|iprev|bimi|dkim-atps|smime|domainkeys|sender-id|rrvs|vbr|x-[\w-]+)$/i;
  function parseAuthResults(v) {
    var res = { authserv: null, instance: null, results: [] };
    var segs = splitTop(v, ';'), seenMethod = false;
    segs.forEach(function (seg) {
      seg = seg.trim();
      if (!seg) return;
      var m = /^([a-z0-9_-]+)\s*=\s*([a-z]+)/i.exec(seg);
      if (!m || !METHODS.test(m[1])) {
        if (seenMethod) return;
        var inst = /^i\s*=\s*(\d+)$/i.exec(seg);
        if (inst) { res.instance = +inst[1]; return; }
        if (/^none$/i.test(seg)) return;
        res.authserv = seg.split(/\s+/)[0];
        return;
      }
      seenMethod = true;
      var rest = seg.slice(m[0].length), comments = [];
      rest = rest.replace(/\(((?:[^()]|\([^()]*\))*)\)/g, function (x, c) { comments.push(c.trim()); return ' '; });
      var props = {};
      rest.replace(/([a-z][\w.-]*)\s*=\s*("[^"]*"|[^\s;]+)/gi, function (x, k, val) { props[k.toLowerCase()] = val.replace(/^"|"$/g, ''); return ''; });
      var pol = {};
      comments.concat([rest]).join(' ').replace(/\b(p|sp|dis|pct)=([A-Za-z0-9]+)/g, function (x, k, val) { pol[k] = val.toLowerCase(); return ''; });
      res.results.push({ method: m[1].toLowerCase(), result: m[2].toLowerCase(), props: props, comments: comments, policy: pol, raw: seg });
    });
    return res;
  }

  function parseTags(v) {
    var tags = {};
    v.split(';').forEach(function (p) {
      var i = p.indexOf('=');
      if (i < 0) return;
      tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).replace(/\s+/g, '');
    });
    return tags;
  }

  function parseReceivedSpf(v) {
    var m = /^\s*(\w+)/.exec(v), props = {};
    v.replace(/\(([^()]*)\)/g, ' ').replace(/([a-z][\w.-]*)\s*=\s*("[^"]*"|[^\s;]+)/gi, function (x, k, val) { props[k.toLowerCase()] = val.replace(/^"|"$/g, ''); return ''; });
    return { result: m ? m[1].toLowerCase() : '', props: props, raw: v };
  }

  var CONFUSE = { '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', '8': 'b', '9': 'g', 'i': 'l', '|': 'l', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'l' };
  function skeleton(s) {
    s = String(s).toLowerCase().replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
    var out = '';
    for (var i = 0; i < s.length; i++) out += CONFUSE[s[i]] || s[i];
    return out.replace(/[-_.]/g, '');
  }
  function lev(a, b) {
    if (Math.abs(a.length - b.length) > 3) return 99;
    var prev = [], cur, i, j;
    for (j = 0; j <= b.length; j++) prev[j] = j;
    for (i = 1; i <= a.length; i++) {
      cur = [i];
      for (j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
    return prev[b.length];
  }
  function lookalike(dom, refs) {
    dom = String(dom || '').toLowerCase();
    if (!dom) return null;
    var dl = orgDomain(dom).split('.')[0];
    for (var i = 0; i < refs.length; i++) {
      var r = String(refs[i]).toLowerCase();
      if (!r || dom === r || dom.slice(-(r.length + 1)) === '.' + r) continue;
      var rl = orgDomain(r).split('.')[0];
      if (orgDomain(dom) === orgDomain(r)) continue;
      if (dl.replace(/-/g, '') === rl.replace(/-/g, '')) return { ref: r, why: 'differs only by a hyphen' };
      if (skeleton(dl) === skeleton(rl)) return { ref: r, why: 'uses look-alike characters' };
      if (rl.length >= 6 && lev(dl, rl) <= 2) return { ref: r, why: 'is ' + lev(dl, rl) + ' character' + (lev(dl, rl) === 1 ? '' : 's') + ' away from it' };
      if (rl.length >= 5 && dl !== rl && (dl.indexOf(rl) >= 0 || dl.replace(/-/g, '').indexOf(rl.replace(/-/g, '')) >= 0)) return { ref: r, why: 'contains its name' };
    }
    return null;
  }

  function aligned(a, b, strict) {
    if (!a || !b) return false;
    a = a.toLowerCase(); b = b.toLowerCase();
    return strict ? a === b : orgDomain(a) === orgDomain(b);
  }

  function analyze(raw, opts) {
    opts = opts || {};
    var P = parseHeaders(raw), H = P.headers;
    var get = function (n) { n = n.toLowerCase(); for (var i = 0; i < H.length; i++) if (H[i].lname === n) return H[i]; return null; };
    var all = function (n) { n = n.toLowerCase(); return H.filter(function (h) { return h.lname === n; }); };
    var R = { headers: H, body: P.body, unparsed: P.unparsed, flags: [] };
    if (!H.length) { R.empty = true; return R; }

    var fromH = get('from'), from = fromH ? parseAddressList(fromH.value)[0] || null : null;
    var replyTo = get('reply-to') ? parseAddressList(get('reply-to').value) : [];
    var rpH = get('return-path'), returnPath = rpH ? (rpH.value.match(/<([^>]*)>/) || [null, rpH.value.trim()])[1] : null;
    var sender = get('sender') ? parseAddressList(get('sender').value)[0] : null;
    var to = get('to') ? parseAddressList(get('to').value) : [];
    var cc = get('cc') ? parseAddressList(get('cc').value) : [];
    var subjH = get('subject'), dateH = get('date'), midH = get('message-id');
    var subject = subjH ? decodeWords(subjH.value) : null;
    var dateP = dateH ? parseDate(dateH.value) : null;
    var mid = midH ? midH.value.trim().replace(/^<|>$/g, '') : null;
    var midDomain = mid && mid.indexOf('@') >= 0 ? mid.slice(mid.lastIndexOf('@') + 1).toLowerCase() : null;
    R.summary = {
      from: from, replyTo: replyTo, returnPath: returnPath, returnPathDomain: returnPath ? domainOf(returnPath) : null, sender: sender, to: to, cc: cc,
      subject: subject, subjectRaw: subjH ? subjH.value : null, subjectEncoded: !!(subjH && subject !== subjH.value),
      date: dateH ? dateH.value : null, dateUTC: dateP ? fmtUTC(dateP.ms) : null, dateMs: dateP ? dateP.ms : null,
      messageId: mid, messageIdDomain: midDomain,
      xMailer: (get('x-mailer') || get('user-agent') || {}).value || null
    };

    var recs = all('received').map(function (h) { var r = parseReceived(h.value); r.headerIndex = h.index; return r; });
    var hops = recs.slice().reverse();
    var org = (opts.orgDomains || []).map(function (d) { return String(d).toLowerCase().trim(); }).filter(Boolean);
    if (!org.length) {
      var guess = [];
      if (recs[0] && recs[0].by && recs[0].by.host && /\./.test(recs[0].by.host)) guess.push(orgDomain(recs[0].by.host));
      to.forEach(function (t) { if (t.domain && guess.indexOf(orgDomain(t.domain)) < 0) guess.push(orgDomain(t.domain)); });
      org = guess.slice(0, 2);
      R.orgGuessed = true;
    }
    R.orgDomains = org;
    var inOrg = function (h) {
      h = String(h || '').toLowerCase();
      return !!h && org.some(function (d) { return h === d || h.slice(-(d.length + 1)) === '.' + d; });
    };
    var prevT = dateP ? dateP.ms : null;
    hops.forEach(function (h, i) {
      h.n = i + 1;
      h.byOrg = h.by ? inOrg(h.by.host) : false;
      h.fromOrg = h.from ? (inOrg(h.from.helo) || inOrg(h.from.rdns)) : false;
      if (h.time != null && prevT != null) h.delay = Math.round((h.time - prevT) / 1000);
      if (i === 0) h.delayFromDate = true;
      if (h.time != null) prevT = h.time;
      h.timeUTC = fmtUTC(h.time);
    });
    var entry = null;
    for (var e = 0; e < hops.length; e++) {
      var hp = hops[e];
      if (hp.byOrg && hp.from && !hp.fromOrg && !(hp.from.ip && isPrivateIp(hp.from.ip) && e > 0 && hops[e - 1].byOrg)) { entry = hp; break; }
      if (hp.byOrg && hp.fromOrg) break;
    }
    hops.forEach(function (h) {
      if (!entry) h.zone = h.byOrg ? 'inside' : '';
      else h.zone = h.n < entry.n ? 'outside' : h.n === entry.n ? 'entry' : 'inside';
    });
    R.hops = hops;
    R.entry = entry;

    var arH = all('authentication-results'), ars = arH.map(function (h) { var a = parseAuthResults(h.value); a.headerIndex = h.index; return a; });
    var ownAr = ars.filter(function (a) { return a.authserv ? inOrg(a.authserv) : false; });
    var useAr = ownAr.length ? ownAr : ars;
    R.authResults = ars;
    R.arcResults = all('arc-authentication-results').map(function (h) { return parseAuthResults(h.value); });
    R.receivedSpf = all('received-spf').map(function (h) { return parseReceivedSpf(h.value); });
    R.dkimSigs = all('dkim-signature').map(function (h) {
      var t = parseTags(h.value);
      return { d: t.d || '', s: t.s || '', a: t.a || '', c: t.c || '', h: t.h || '', i: t.i || '', t: t.t || '', bh: t.bh || '', b: (t.b || '').slice(0, 16), keyName: (t.s && t.d) ? t.s + '._domainkey.' + t.d : '' };
    });

    var pick = function (method) { var out = []; useAr.forEach(function (a) { a.results.forEach(function (r) { if (r.method === method) out.push(r); }); }); return out; };
    var fromDomain = from ? from.domain : '';
    var spfR = pick('spf')[0] || null;
    var spf = null;
    if (spfR) {
      var mf = spfR.props['smtp.mailfrom'] || '', helo = spfR.props['smtp.helo'] || '';
      spf = { result: spfR.result, domain: mf ? domainOf(mf) : helo ? domainOf(helo) : (returnPath ? domainOf(returnPath) : ''), identity: mf ? 'smtp.mailfrom' : helo ? 'smtp.helo' : 'Return-Path', comment: spfR.comments.join('; ') };
    } else if (R.receivedSpf.length) {
      var rs = R.receivedSpf[0];
      spf = { result: rs.result, domain: domainOf(rs.props['envelope-from'] || rs.props['smtp.mailfrom'] || returnPath || ''), identity: 'Received-SPF', comment: '' };
    }
    if (spf) {
      spf.alignedRelaxed = aligned(spf.domain, fromDomain, false);
      spf.alignedStrict = aligned(spf.domain, fromDomain, true);
    }
    var dkim = pick('dkim').map(function (r) {
      var d = r.props['header.d'] || (r.props['header.i'] ? domainOf(r.props['header.i']) : '');
      var sig = R.dkimSigs.filter(function (s) { return s.d.toLowerCase() === d.toLowerCase(); })[0];
      var sel = r.props['header.s'] || (sig ? sig.s : '');
      return { result: r.result, domain: d.toLowerCase(), selector: sel, keyName: sel && d ? sel + '._domainkey.' + d.toLowerCase() : '', alignedRelaxed: aligned(d, fromDomain, false), alignedStrict: aligned(d, fromDomain, true), comment: r.comments.join('; ') };
    });
    var dmarcR = pick('dmarc')[0] || null;
    var dmarc = dmarcR ? { result: dmarcR.result, headerFrom: (dmarcR.props['header.from'] || '').toLowerCase(), policy: dmarcR.policy.p || null, subPolicy: dmarcR.policy.sp || null, disposition: dmarcR.policy.dis || dmarcR.props.action || null, comment: dmarcR.comments.join('; ') } : null;
    var compR = pick('compauth')[0];
    R.auth = { spf: spf, dkim: dkim, dmarc: dmarc, compauth: compR ? { result: compR.result, reason: compR.props.reason || '' } : null, authserv: useAr[0] ? useAr[0].authserv : null, fromDomain: fromDomain };
    var spfAl = spf && spf.result === 'pass' && spf.alignedRelaxed;
    var dkimAl = dkim.some(function (d) { return d.result === 'pass' && d.alignedRelaxed; });
    R.auth.alignedPass = !!(spfAl || dkimAl);
    R.auth.alignedBy = [spfAl ? 'SPF' : null, dkimAl ? 'DKIM' : null].filter(Boolean);

    var xh = H.filter(function (h) { return /^x-/i.test(h.name); });
    R.xHeaders = xh;

    var F = R.flags, add = function (level, text, key) { F.push({ level: level, text: text, key: key || '' }); };
    var known = (opts.knownDomains || []).map(function (d) { return String(d).toLowerCase(); });
    if (!fromH) add('high', 'There is no From header.', 'nofrom');
    if (from && replyTo.length) {
      replyTo.forEach(function (rt) {
        if (rt.domain && fromDomain && orgDomain(rt.domain) !== orgDomain(fromDomain)) add('high', 'Reply-To (' + rt.addr + ') is in a different domain from From (' + fromDomain + '). Replies would go to ' + rt.domain + ', not to the sender the user sees.', 'replyto');
      });
    }
    if (from && returnPath && returnPath !== '' && R.summary.returnPathDomain && orgDomain(R.summary.returnPathDomain) !== orgDomain(fromDomain)) {
      add(R.auth.alignedPass ? 'info' : 'medium', 'Return-Path (envelope sender) is in ' + R.summary.returnPathDomain + ', From is in ' + fromDomain + '. Normal for mailing services and lists; it only matters for DMARC if nothing else aligns.', 'returnpath');
    }
    if (from && from.name) {
      var em = /[\w.+-]+@[\w.-]+\.[a-z]{2,}/i.exec(from.name);
      if (em && em[0].toLowerCase() !== from.addr.toLowerCase()) add('high', 'The display name contains a different address (' + em[0] + ') from the real one (' + from.addr + ').', 'displayaddr');
      (opts.knownNames || []).forEach(function (n) {
        if (from.name.toLowerCase().indexOf(String(n).toLowerCase()) >= 0 && !inOrg(fromDomain)) add('high', 'The display name "' + from.name + '" matches a known person, but the address is outside your organization (' + fromDomain + ').', 'displayname');
      });
    }
    if (spf) {
      if (spf.result === 'fail') add('high', 'SPF failed for ' + (spf.domain || 'the envelope sender') + ': the connecting server is not authorized to send for that domain.', 'spf');
      else if (spf.result === 'softfail') add('medium', 'SPF softfail for ' + spf.domain + ' (~all): the server is not listed, and the domain asks receivers to accept but mark it.', 'spf');
      else if (spf.result === 'permerror' || spf.result === 'temperror') add('medium', 'SPF ' + spf.result + ' for ' + spf.domain + ': the record could not be evaluated.', 'spf');
      else if (spf.result === 'none') add('info', 'SPF none: ' + (spf.domain || 'the sending domain') + ' publishes no SPF record.', 'spf');
      else if (spf.result === 'neutral') add('info', 'SPF neutral (?all) for ' + spf.domain + '.', 'spf');
    }
    dkim.forEach(function (d) {
      if (d.result === 'fail') add('medium', 'DKIM failed for d=' + d.domain + ': the signature did not verify (the message changed in transit, or the signature is forged).', 'dkim');
      else if (d.result === 'none') add('info', 'DKIM none: the message is not signed.', 'dkim');
    });
    if (dmarc) {
      if (dmarc.result === 'fail') add('high', 'DMARC failed for ' + (dmarc.headerFrom || fromDomain) + (dmarc.policy ? ' (policy p=' + dmarc.policy + ')' : '') + ': neither SPF nor DKIM produced a pass that aligns with the From domain.', 'dmarc');
      else if (dmarc.result === 'none') add('info', 'DMARC none: ' + (dmarc.headerFrom || fromDomain) + ' publishes no DMARC record.', 'dmarc');
    }
    if (!ars.length && !R.receivedSpf.length) add('info', 'No Authentication-Results header was found. Check whether these are the full headers as received.', 'noauth');
    if (fromDomain && inOrg(fromDomain) && entry && entry.from && !isPrivateIp(entry.from.ip)) add('high', 'From claims your own domain (' + fromDomain + '), but the message entered your network from an outside server (' + (entry.from.ip || entry.from.helo) + ').', 'ownspoof');
    var lk = lookalike(fromDomain, org.concat(known));
    if (lk) add('high', 'The From domain ' + fromDomain + ' looks like ' + lk.ref + ' (it ' + lk.why + ').', 'lookalike');
    replyTo.forEach(function (rt) { var l2 = lookalike(rt.domain, org.concat(known)); if (l2) add('high', 'The Reply-To domain ' + rt.domain + ' looks like ' + l2.ref + ' (it ' + l2.why + ').', 'lookalike'); });
    if (/(^|\.)xn--/i.test(fromDomain)) add('medium', 'The From domain uses punycode (xn--), so it may contain look-alike Unicode characters.', 'puny');
    if (midDomain && fromDomain && orgDomain(midDomain) !== orgDomain(fromDomain)) {
      if (!/\./.test(midDomain)) add('medium', 'The Message-ID was generated by a host named "' + midDomain + '" (no domain), which looks like a workstation rather than a mail server.', 'msgid');
      else add('info', 'The Message-ID domain (' + midDomain + ') differs from the From domain (' + fromDomain + ').', 'msgid');
    }
    if (!midH) add('medium', 'There is no Message-ID header.', 'msgid');
    if (!dateH) add('medium', 'There is no Date header.', 'date');
    hops.forEach(function (h) {
      if (h.delay != null && h.delay < -60 && !h.delayFromDate) add('medium', 'Hop ' + h.n + ' is stamped ' + fmtDelay(h.delay).slice(1) + ' before the hop below it. Clock skew, or a forged Received header.', 'skew');
      if (h.delay != null && h.delay > 3600 && !h.delayFromDate) add('info', 'Hop ' + h.n + ' took ' + fmtDelay(h.delay).slice(1) + ' (queued or delayed).', 'delay');
      if (h.from && h.from.forged) add('medium', 'Hop ' + h.n + ': the receiving server noted the sender\'s name "may be forged" (HELO and reverse DNS disagree).', 'forged');
    });
    var bottom = hops[0];
    if (bottom && bottom.from && /^(?:WIN-|DESKTOP-|LAPTOP-)/i.test(bottom.from.helo)) add('info', 'The first hop came from a Windows machine name (' + bottom.from.helo + '), so the message was sent from a client, not a mail server.', 'workstation');
    if (entry && entry.from && !entry.from.rdns && entry.from.ip && !isPrivateIp(entry.from.ip)) add('medium', 'The server that delivered to you (' + entry.from.ip + ', HELO ' + entry.from.helo + ') has no reverse DNS name.', 'nordns');
    if (R.summary.subjectEncoded) add('info', 'The Subject is encoded (RFC 2047). Decoded: "' + subject + '". Encoding plain text hides keywords from simple filters.', 'subject');
    if (get('list-unsubscribe')) add('info', 'List-Unsubscribe is present: this was sent as bulk or marketing mail.', 'bulk');
    if (P.unparsed.length) add('info', P.unparsed.length + ' line' + (P.unparsed.length === 1 ? '' : 's') + ' could not be read as headers (line ' + P.unparsed.slice(0, 5).join(', ') + '). Check that the paste is complete.', 'unparsed');
    var rank = { high: 0, medium: 1, info: 2 };
    F.sort(function (a, b) { return rank[a.level] - rank[b.level]; });
    return R;
  }

  LIB.mailhdr = { analyze: analyze, parseHeaders: parseHeaders, parseReceived: parseReceived, parseAuthResults: parseAuthResults, parseAddressList: parseAddressList, parseDate: parseDate, decodeWords: decodeWords, orgDomain: orgDomain, fmtUTC: fmtUTC, fmtDelay: fmtDelay, lookalike: lookalike };

  var T = root.SOC_TOOLS;
  if (!T || !root.document) return;
  var esc = T.esc, TOOL = 'mailhdr';

  function startScreen(host, params) {
    host.innerHTML = '<div class="mh-loading muted">Loading scenarios...</div>';
    T.loadCatalog(TOOL).then(function (items) {
      var html = '<section class="mh-start"><div class="mh-start-head"><div class="eyebrow">Analyst toolkit</div><h1>Kestrel Header Analyzer</h1>' +
        '<p class="muted">Paste the raw headers of a suspicious email. The analyzer orders the Received chain into a hop table, compares the sender addresses, explains SPF, DKIM and DMARC alignment, and lists red flags. It reads the headers only: it never contacts any server.</p>' +
        '<a class="btn btn-primary btn-sm" href="' + esc(T.href(TOOL, { scenario: 'scratch', back: params.back })) + '">Paste your own headers</a></div>';
      html += '<h3 class="mh-start-sub">Practice scenarios</h3><div class="mh-cat">';
      items.forEach(function (s) {
        html += '<a class="card mh-cat-card" href="' + esc(T.href(TOOL, { scenario: s.id, back: params.back })) + '"><div class="eyebrow">' + esc(s.week ? 'Week ' + s.week : 'Tutorial') + '</div><h3>' + esc(s.title) + '</h3><p class="muted small">' + esc(s.summary || '') + '</p></a>';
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
    host.innerHTML = '<div class="mh-loading muted">Loading scenario...</div>';
    T.loadData(TOOL, sid).then(function (d) { workspace(host, params, d, sid); }, function () {
      host.innerHTML = '<div class="notice">Scenario "' + esc(sid) + '" could not be loaded. <a href="' + esc(T.href(TOOL, { back: params.back })) + '">See all scenarios</a></div>';
    });
  }

  function resultTag(r) {
    var cls = r === 'pass' ? 'mh-ok' : (r === 'fail' || r === 'permerror') ? 'mh-bad' : (r === 'softfail' || r === 'temperror') ? 'mh-warn' : 'mh-neutral';
    return '<span class="mh-res ' + cls + '">' + esc(r || 'not present') + '</span>';
  }
  function addrCell(a) {
    if (!a) return '<span class="muted">(none)</span>';
    return (a.name ? esc(a.name) + ' ' : '') + '<code>' + esc(a.addr) + '</code>';
  }

  function workspace(host, params, data, sid) {
    var LM = LIB.mailhdr, st = T.state(TOOL, sid);
    var msgs = data ? (data.messages || []) : [];
    var cur = typeof st.msg === 'number' && msgs[st.msg] ? st.msg : 0;
    var orgFor = function (i) { var m = msgs[i] || {}; return (m.orgDomains || (data && data.orgDomains) || []).join(', '); };
    var orgText = data ? orgFor(cur) : (st.org || '');
    var raw = msgs[cur] ? msgs[cur].raw : (st.raw || '');
    var tab = 'summary', R = null, timer = null;

    var html = '<div class="mh-wrap mh-app"><div class="mh-topbar"><span class="mh-brand"><span class="mh-brand-mark" aria-hidden="true"><svg viewBox="0 0 20 14" width="20" height="14"><rect x="0.75" y="0.75" width="18.5" height="12.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M1.5 1.8 10 8l8.5-6.2" fill="none" stroke="currentColor" stroke-width="1.5"/></svg></span>Kestrel Header Analyzer</span><nav class="mh-topnav"><a href="' + esc(T.href(TOOL, { back: params.back })) + '">Scenarios</a><button type="button" class="mh-navbtn" data-na="Blacklist check">Blacklists</button><button type="button" class="mh-navbtn" data-na="DNS lookup">DNS lookup</button><button type="button" class="mh-navbtn" data-na="Domain health">Domain health</button></nav></div>';
    html += '<div class="mh-page"><h2 class="mh-title">Email Header Analyzer</h2><p class="mh-scen">' + esc(data ? data.title : 'Paste your own headers') + '</p>';
    if (data && data.brief) html += '<details class="mh-brief" open><summary>Briefing</summary><div class="mh-brief-body">' + data.brief + '</div></details>';
    html += '<div class="mh-input"><div class="mh-input-top">';
    if (msgs.length) html += '<label class="mh-pick"><span>Message</span><select class="mh-msg">' + msgs.map(function (m, i) { return '<option value="' + i + '"' + (i === cur ? ' selected' : '') + '>' + esc(m.label) + '</option>'; }).join('') + '</select></label>';
    html += '<label class="mh-org"><span>Your organization\'s domains</span><input type="text" class="mh-orgin" value="' + esc(orgText) + '" placeholder="e.g. kestrelmfg.example" spellcheck="false"></label></div>';
    html += '<div class="mh-note"></div><label class="mh-pastelbl" for="mh-raw-' + esc(sid) + '">Paste email header:</label><textarea id="mh-raw-' + esc(sid) + '" class="mh-raw" spellcheck="false" wrap="off" aria-label="Raw headers" placeholder="Paste the full raw headers here (in Outlook: File, Properties, Internet headers; in Gmail: Show original)."></textarea>';
    html += '<div class="mh-actions"><button type="button" class="mh-analyze">Analyze Header</button><button type="button" class="mh-toggle">Hide raw headers</button><span class="mh-howto">Headers only: nothing is looked up or sent anywhere.</span></div></div>';
    html += '<div class="mh-results"><div class="mh-tabs" role="tablist">' + [['summary', 'Summary'], ['hops', 'Received hops'], ['auth', 'Authentication'], ['x', 'X-headers'], ['all', 'All headers']].map(function (t) { return '<button type="button" role="tab" class="mh-tab" data-tab="' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div>';
    html += '<div class="mh-out" aria-live="polite"></div></div></div><div class="mh-toast" role="status" hidden></div></div>';
    host.innerHTML = html;

    var $ = function (s) { return host.querySelector(s); };
    var rawEl = $('.mh-raw'), outEl = $('.mh-out'), orgEl = $('.mh-orgin'), toastEl = $('.mh-toast'), toastT = null;
    function toast(m) { toastEl.textContent = m; toastEl.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { toastEl.hidden = true; }, 2800); }
    rawEl.value = raw;
    function note() { $('.mh-note').textContent = msgs[cur] && msgs[cur].note ? msgs[cur].note : ''; }
    note();

    function orgList() { return orgEl.value.split(/[\s,;]+/).map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean); }

    function run() {
      R = LM.analyze(rawEl.value, { orgDomains: orgList(), knownDomains: data && data.knownDomains || [], knownNames: data && data.knownNames || [] });
      if (R.orgGuessed && !orgEl.value.trim() && R.orgDomains.length) orgEl.placeholder = 'guessed: ' + R.orgDomains.join(', ');
      draw();
      if (sid === 'scratch') { st.raw = rawEl.value.length < 30000 ? rawEl.value : ''; st.org = orgEl.value; T.saveState(); }
    }

    function draw() {
      Array.prototype.forEach.call(host.querySelectorAll('.mh-tab'), function (b) { var on = b.getAttribute('data-tab') === tab; b.classList.toggle('mh-tab-on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
      if (!R || R.empty) { outEl.innerHTML = '<p class="muted">Paste headers above to analyze them.</p>'; return; }
      var h = '';
      if (tab === 'summary') h = drawSummary();
      else if (tab === 'hops') h = drawHops();
      else if (tab === 'auth') h = drawAuth();
      else if (tab === 'x') h = drawX();
      else h = drawAll();
      outEl.innerHTML = h;
    }

    function drawSummary() {
      var s = R.summary, A = R.auth, h = '';
      var lastHop = R.hops.length ? R.hops[R.hops.length - 1] : null;
      var ttd = lastHop && lastHop.time != null && s.dateMs != null ? Math.round((lastHop.time - s.dateMs) / 1000) : null;
      var spfOk = !!(A.spf && A.spf.result === 'pass'), spfAl = !!(A.spf && A.spf.alignedRelaxed);
      var dkOk = A.dkim.some(function (d) { return d.result === 'pass'; }), dkAl = A.dkim.some(function (d) { return d.result === 'pass' && d.alignedRelaxed; });
      var dmOk = A.alignedPass;
      h += '<div class="mh-sum-top"><table class="mh-std mh-gtable"><tbody>';
      h += '<tr><th>Message ID</th><td><code>' + esc(s.messageId || '(none)') + '</code></td></tr>';
      h += '<tr><th>Created at</th><td>' + esc(s.date || '(none)') + (s.dateUTC ? ' <span class="mh-dim">(' + esc(s.dateUTC) + ' UTC, sender\'s clock)</span>' : '') + '</td></tr>';
      h += '<tr><th>From</th><td>' + addrCell(s.from) + '</td></tr>';
      h += '<tr><th>To</th><td>' + (s.to.length ? s.to.map(addrCell).join(', ') : '<span class="muted">(none)</span>') + '</td></tr>';
      h += '<tr><th>Subject</th><td>' + esc(s.subject == null ? '(none)' : s.subject) + '</td></tr>';
      h += '<tr><th>Time to deliver</th><td>' + (ttd != null ? esc(LM.fmtDelay(ttd)) + ' <span class="mh-dim">(Date header to the last hop, ' + R.hops.length + ' hop' + (R.hops.length === 1 ? '' : 's') + ')</span>' : '<span class="muted">unknown</span>') + '</td></tr>';
      h += '<tr><th>SPF</th><td>' + mark(A.spf ? A.spf.result : '') + (A.spf ? ' <span class="mh-dim">for</span> <code>' + esc(A.spf.domain) + '</code>' + (R.entry && R.entry.from && R.entry.from.ip ? ' <span class="mh-dim">with IP</span> <code>' + esc(R.entry.from.ip) + '</code>' : '') : '') + '</td></tr>';
      h += '<tr><th>DKIM</th><td>' + (A.dkim.length ? A.dkim.map(function (d) { return mark(d.result) + (d.domain ? ' <span class="mh-dim">with domain</span> <code>' + esc(d.domain) + '</code>' : ''); }).join('<br>') : mark('')) + '</td></tr>';
      h += '<tr><th>DMARC</th><td>' + mark(A.dmarc ? A.dmarc.result : '') + (A.dmarc && A.dmarc.policy ? ' <span class="mh-dim">p=' + esc(A.dmarc.policy) + '</span>' : '') + '</td></tr>';
      h += '</tbody></table>';
      h += '<div class="mh-deliv"><h3 class="mh-sec">Delivery Information</h3><ul class="mh-checks">' +
        chk(dmOk, 'DMARC Compliant', (A.alignedBy.length ? 'aligned pass: ' + A.alignedBy.join(' and ') : 'no aligned pass') + (A.dmarc ? '; reported dmarc=' + A.dmarc.result : '')) +
        chk(spfAl, 'SPF Alignment', A.spf ? A.spf.domain + ' vs ' + (A.fromDomain || '?') : 'no SPF result') +
        chk(spfOk, 'SPF Authenticated', A.spf ? A.spf.result : 'no SPF result') +
        chk(dkAl, 'DKIM Alignment', A.dkim.length ? A.dkim.map(function (d) { return d.domain; }).join(', ') + ' vs ' + (A.fromDomain || '?') : 'no DKIM result') +
        chk(dkOk, 'DKIM Authenticated', A.dkim.length ? A.dkim.map(function (d) { return d.result; }).join(', ') : 'no DKIM result') +
        '</ul><p class="mh-dim mh-small">See the Authentication tab for which domain each check used and why DMARC passed or failed.</p></div></div>';
      h += '<div class="mh-sum-grid"><div>';
      h += '<h3 class="mh-sec">Sender and recipient</h3><table class="mh-kv mh-std">';
      h += '<tr><th>From</th><td>' + addrCell(s.from) + '</td></tr>';
      h += '<tr><th>Reply-To</th><td>' + (s.replyTo.length ? s.replyTo.map(addrCell).join('<br>') : '<span class="muted">(none: replies go to From)</span>') + '</td></tr>';
      h += '<tr><th>Return-Path</th><td>' + (s.returnPath != null ? '<code>' + esc(s.returnPath || '<>') + '</code> <span class="muted small">envelope sender (MAIL FROM), checked by SPF</span>' : '<span class="muted">(none)</span>') + '</td></tr>';
      if (s.sender) h += '<tr><th>Sender</th><td>' + addrCell(s.sender) + '</td></tr>';
      h += '<tr><th>To</th><td>' + (s.to.length ? s.to.map(addrCell).join('<br>') : '<span class="muted">(none)</span>') + '</td></tr>';
      if (s.cc.length) h += '<tr><th>Cc</th><td>' + s.cc.map(addrCell).join('<br>') + '</td></tr>';
      h += '<tr><th>Subject</th><td>' + esc(s.subject == null ? '(none)' : s.subject) + (s.subjectEncoded ? '<div class="small muted">Raw: <code>' + esc(s.subjectRaw) + '</code></div>' : '') + '</td></tr>';
      h += '<tr><th>Date</th><td>' + esc(s.date || '(none)') + (s.dateUTC ? '<div class="small muted">' + esc(s.dateUTC) + ' UTC (sender\'s clock)</div>' : '') + '</td></tr>';
      h += '<tr><th>Message-ID</th><td><code>' + esc(s.messageId || '(none)') + '</code>' + (s.messageIdDomain ? '<div class="small muted">Generated by: ' + esc(s.messageIdDomain) + '</div>' : '') + '</td></tr>';
      if (s.xMailer) h += '<tr><th>Mail client</th><td>' + esc(s.xMailer) + '</td></tr>';
      h += '</table>';
      var fd = R.auth.fromDomain;
      h += '<h3 class="mh-sec">Domains side by side</h3><table class="mh-cmp mh-std"><tr><th>Header</th><th>Domain</th><th>Same organization as From?</th></tr>';
      var row = function (label, dom) {
        if (!dom) return '';
        var same = LM.orgDomain(dom) === LM.orgDomain(fd);
        return '<tr><td>' + esc(label) + '</td><td><code>' + esc(dom) + '</code></td><td>' + (label === 'From' ? '' : same ? '<span class="mh-res mh-ok">yes</span>' : '<span class="mh-res mh-warn">no</span>') + '</td></tr>';
      };
      h += row('From', fd);
      s.replyTo.forEach(function (r) { h += row('Reply-To', r.domain); });
      h += row('Return-Path', s.returnPathDomain);
      h += row('Message-ID', s.messageIdDomain);
      R.auth.dkim.forEach(function (d) { h += row('DKIM d=', d.domain); });
      h += '</table></div><div>';
      h += '<h3 class="mh-sec">Red flags and notes</h3>';
      if (!R.flags.length) h += '<p class="muted">Nothing stands out in the headers. Headers can only tell you so much: check the links, attachments and the request itself.</p>';
      h += '<ul class="mh-flags">' + R.flags.map(function (f) { return '<li class="mh-flag mh-flag-' + f.level + '"><span class="mh-lvl">' + (f.level === 'info' ? 'note' : f.level) + '</span>' + esc(f.text) + '</li>'; }).join('') + '</ul>';
      h += '</div></div>';
      return h;
    }
    function mark(r) {
      var cls = r === 'pass' ? 'ok' : (r === 'fail' || r === 'permerror') ? 'bad' : (r === 'softfail' || r === 'temperror' || r === 'neutral') ? 'warn' : 'na';
      var g = cls === 'ok' ? '&#x2713;' : cls === 'bad' ? '&#x2715;' : cls === 'warn' ? '!' : '&#x2013;';
      return '<span class="mh-mark mh-mark-' + cls + '" aria-hidden="true">' + g + '</span><span class="mh-mtext mh-mtext-' + cls + '">' + esc(r ? r.toUpperCase() : 'NOT PRESENT') + '</span>';
    }
    function chk(ok, label, why) {
      return '<li><span class="mh-mark mh-mark-' + (ok ? 'ok' : 'bad') + '" aria-hidden="true">' + (ok ? '&#x2713;' : '&#x2715;') + '</span><span class="mh-chk-l">' + esc(label) + '</span><span class="mh-chk-w">' + esc(why) + '</span></li>';
    }

    function drawHops() {
      if (!R.hops.length) return '<p class="muted">No Received headers were found.</p>';
      var lastHop = R.hops[R.hops.length - 1], ttd = lastHop.time != null && R.summary.dateMs != null ? Math.round((lastHop.time - R.summary.dateMs) / 1000) : null;
      var maxD = 1;
      R.hops.forEach(function (x) { if (x.delay != null && Math.abs(x.delay) > maxD) maxD = Math.abs(x.delay); });
      var h = '<h3 class="mh-sec">Relay Information</h3><p class="mh-relay-sum">Received Delay: <strong>' + (ttd != null ? esc(LM.fmtDelay(ttd)) : 'unknown') + '</strong> <span class="mh-dim">across ' + R.hops.length + ' hop' + (R.hops.length === 1 ? '' : 's') + '</span></p>';
      h += '<p class="mh-dim mh-small">Received headers are added at the top by each server, so the chain is read bottom-up. Hop 1 is the oldest. ';
      h += 'Hops are marked against your organization\'s domains (' + esc(R.orgDomains.join(', ') || 'none set') + (R.orgGuessed ? ', guessed' : '') + '): a header written by a server you do not run can be forged by the sender.</p>';
      h += '<div class="mh-scroll"><table class="mh-hops mh-std"><thead><tr><th>Hop</th><th>Delay</th><th>From</th><th>By</th><th>With</th><th>Time (UTC)</th><th>Written by</th></tr></thead><tbody>';
      if (R.summary.dateUTC) h += '<tr class="mh-hop-date"><td>0</td><td></td><td colspan="3">Date header (the sender\'s own clock, not a server)</td><td>' + esc(R.summary.dateUTC) + '</td><td>sender</td></tr>';
      R.hops.forEach(function (x) {
        var zone = x.zone === 'outside' ? 'outside servers' : x.zone === 'entry' ? 'your server (first)' : x.zone === 'inside' ? 'your servers' : '';
        var bad = x.delay != null && x.delay < -60 && !x.delayFromDate;
        var bw = x.delay != null && x.delay > 0 ? Math.max(3, Math.round(Math.min(1, x.delay / maxD) * 60)) : 0;
        h += '<tr class="mh-zone-' + (x.zone || 'none') + '"><td class="mh-hopn">' + x.n + '</td><td class="mh-delay' + (bad ? ' mh-negdelay' : '') + '"><span>' + esc(LM.fmtDelay(x.delay)) + '</span>' + (bw ? '<i class="mh-bar" style="width:' + bw + 'px"></i>' : '') + '</td>';
        h += '<td>';
        if (x.from) {
          h += '<div class="mh-host">' + esc(x.from.helo || '(no HELO)') + '</div><div class="mh-sub">' + (x.from.rdns ? esc(x.from.rdns) : '<span class="muted">rDNS ' + (x.from.noRdns ? 'unknown' : '-') + '</span>') + (x.from.ip ? ' <code>[' + esc(x.from.ip) + ']</code>' : '') + (x.from.forged ? ' <span class="mh-res mh-warn">may be forged</span>' : '') + '</div>';
        } else h += x.pre ? '<span class="muted small">' + esc(x.pre) + '</span>' : '<span class="muted">-</span>';
        h += '</td>';
        h += '<td>' + (x.by ? '<div class="mh-host">' + esc(x.by.host) + '</div>' + (x.by.ip ? '<div class="mh-sub"><code>' + esc(x.by.ip) + '</code></div>' : '') + (x.by.note ? '<div class="mh-sub muted">' + esc(x.by.note) + '</div>' : '') : '') + '</td>';
        h += '<td>' + (x['with'] ? esc(x['with'].proto) + (x['with'].tls ? '<div class="mh-sub muted">TLS ' + esc(x['with'].tls === 'yes' ? '' : x['with'].tls) + '</div>' : '') : '') + '</td>';
        h += '<td class="mh-nowrap">' + esc(x.timeUTC || '') + (x.tzMissing ? ' <span class="small muted">(no zone)</span>' : '') + '</td><td class="mh-zone">' + esc(zone) + '</td></tr>';
      });
      h += '</tbody></table></div>';
      h += '<details class="mh-rawhops"><summary>Raw Received headers (top to bottom, as in the message)</summary><ol>' + R.hops.slice().reverse().map(function (x) { return '<li><code>' + esc(x.raw) + '</code></li>'; }).join('') + '</ol></details>';
      return h;
    }

    function drawAuth() {
      var A = R.auth, fd = A.fromDomain, h = '<h3 class="mh-sec">SPF, DKIM and DMARC Information</h3>';
      h += '<p class="small muted">DMARC passes when SPF or DKIM <em>passes</em> for a domain that <em>aligns</em> with the From domain. Relaxed alignment (the default) means the same organizational domain; strict means exactly the same name. ' + (A.authserv ? 'Results below were written by <code>' + esc(A.authserv) + '</code>.' : '') + '</p>';
      h += '<div class="mh-auth-grid">';
      h += '<div class="mh-auth-card"><h3 class="mh-h">SPF ' + (A.spf ? resultTag(A.spf.result) : resultTag('')) + '</h3>';
      if (A.spf) {
        h += '<p>Checked domain: <code>' + esc(A.spf.domain || '?') + '</code> <span class="small muted">(' + esc(A.spf.identity) + ')</span></p>';
        h += '<p>Aligned with From (<code>' + esc(fd) + '</code>)? ' + (A.spf.alignedRelaxed ? '<span class="mh-res mh-ok">yes</span>' + (A.spf.alignedStrict ? '' : ' <span class="small muted">relaxed only</span>') : '<span class="mh-res mh-warn">no</span>') + '</p>';
        if (A.spf.comment) h += '<p class="small muted">' + esc(A.spf.comment) + '</p>';
        h += '<p class="small">SPF asks: is the connecting IP allowed to send for the envelope sender\'s domain? It never looks at the From header the user sees.</p>';
      } else h += '<p class="muted small">No SPF result in these headers.</p>';
      h += '</div><div class="mh-auth-card"><h3 class="mh-h">DKIM</h3>';
      if (A.dkim.length) A.dkim.forEach(function (d) {
        h += '<div class="mh-dkim">' + resultTag(d.result) + (d.domain ? ' signing domain d=<code>' + esc(d.domain) + '</code>' : '') + (d.selector ? ', selector s=<code>' + esc(d.selector) + '</code>' : '');
        if (d.keyName) h += '<div class="small">Public key published at: <code>' + esc(d.keyName) + '</code> (TXT)</div>';
        if (d.domain) h += '<div class="small">Aligned with From? ' + (d.alignedRelaxed ? '<span class="mh-res mh-ok">yes</span>' + (d.alignedStrict ? '' : ' <span class="muted">relaxed only</span>') : '<span class="mh-res mh-warn">no</span>') + '</div>';
        if (d.comment) h += '<div class="small muted">' + esc(d.comment) + '</div>';
        h += '</div>';
      });
      else h += '<p class="muted small">No DKIM result in these headers.</p>';
      if (R.dkimSigs.length) h += '<p class="small">DKIM-Signature headers in the message: ' + R.dkimSigs.map(function (s) { return 'd=<code>' + esc(s.d) + '</code> s=<code>' + esc(s.s) + '</code> a=' + esc(s.a) + (s.h ? ', signs ' + esc(s.h.split(':').length) + ' headers' : ''); }).join('; ') + '</p>';
      h += '</div><div class="mh-auth-card"><h3 class="mh-h">DMARC ' + (A.dmarc ? resultTag(A.dmarc.result) : resultTag('')) + '</h3>';
      if (A.dmarc) {
        h += '<p>From domain: <code>' + esc(A.dmarc.headerFrom || fd) + '</code>' + (A.dmarc.policy ? '. Published policy: <strong>p=' + esc(A.dmarc.policy) + '</strong>' : '') + (A.dmarc.disposition ? ', applied: ' + esc(A.dmarc.disposition) : '') + '</p>';
      }
      h += '<p>Aligned passes found: ' + (A.alignedBy.length ? A.alignedBy.join(' and ') : '<strong>none</strong>') + '.</p>';
      var expect = A.alignedPass ? 'pass' : 'fail';
      if (A.dmarc && A.dmarc.result !== 'none' && A.dmarc.result !== expect) h += '<p class="small mh-warnline">The reported DMARC result (' + esc(A.dmarc.result) + ') is not what these SPF and DKIM results would give (' + expect + '). The domain may use strict alignment, or the results came from different servers.</p>';
      h += '<p class="small">A DMARC pass proves the message really came from the From domain. It says nothing about whether that domain is trustworthy: attackers pass DMARC easily for domains they own.</p>';
      if (A.compauth) h += '<p class="small">Microsoft composite authentication: ' + resultTag(A.compauth.result) + (A.compauth.reason ? ' reason ' + esc(A.compauth.reason) : '') + '</p>';
      h += '</div></div>';
      if (R.authResults.length > 1 || R.arcResults.length || R.receivedSpf.length) {
        h += '<details class="mh-rawhops"><summary>All authentication headers (' + (R.authResults.length + R.arcResults.length + R.receivedSpf.length) + ')</summary><ul>';
        R.authResults.forEach(function (a) { h += '<li><strong>Authentication-Results</strong> by ' + esc(a.authserv || '(no server id)') + ': ' + a.results.map(function (r) { return esc(r.method + '=' + r.result); }).join(', ') + '</li>'; });
        R.arcResults.forEach(function (a) { h += '<li><strong>ARC-Authentication-Results</strong> i=' + esc(a.instance) + ' by ' + esc(a.authserv || '') + ': ' + a.results.map(function (r) { return esc(r.method + '=' + r.result); }).join(', ') + '</li>'; });
        R.receivedSpf.forEach(function (r) { h += '<li><strong>Received-SPF</strong>: ' + esc(r.result) + (r.props['client-ip'] ? ' client-ip ' + esc(r.props['client-ip']) : '') + '</li>'; });
        h += '</ul></details>';
      }
      return h;
    }

    function drawX() {
      if (!R.xHeaders.length) return '<p class="muted">No X- headers.</p>';
      return '<p class="small muted">X- headers are added by mail clients, gateways and filters. They are not standardized, so read them as hints. Your own gateway\'s X- headers are trustworthy; ones added before your gateway are not.</p><div class="mh-scroll"><h3 class="mh-sec">X- Headers Found</h3><table class="mh-all mh-std"><tr><th>Header Name</th><th>Header Value</th></tr>' + R.xHeaders.map(function (x) { return '<tr><td>' + esc(x.name) + '</td><td><code>' + esc(x.value) + '</code></td></tr>'; }).join('') + '</table></div>';
    }
    function drawAll() {
      return '<h3 class="mh-sec">Headers Found</h3><p class="small muted">' + R.headers.length + ' headers in the order they appear (top first).</p><div class="mh-scroll"><table class="mh-all mh-std"><tr><th>#</th><th>Header Name</th><th>Header Value</th></tr>' + R.headers.map(function (x, i) { return '<tr><td>' + (i + 1) + '</td><td>' + esc(x.name) + '</td><td><code>' + esc(x.value) + '</code></td></tr>'; }).join('') + '</table></div>';
    }

    host.addEventListener('click', function (e) {
      var t = e.target.closest('button');
      if (!t || !host.contains(t)) return;
      if (t.hasAttribute('data-na')) { toast(t.getAttribute('data-na') + ': not used in this course. This analyzer reads the headers only.'); return; }
      if (t.classList.contains('mh-analyze')) { run(); T.log(TOOL, 'analyze', sid); var rs = host.querySelector('.mh-results'); if (rs && rs.scrollIntoView) rs.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
      if (t.classList.contains('mh-tab')) { tab = t.getAttribute('data-tab'); draw(); T.log(TOOL, 'tab', sid + ': ' + tab); }
      else if (t.classList.contains('mh-toggle')) {
        rawEl.hidden = !rawEl.hidden;
        $('.mh-pastelbl').hidden = rawEl.hidden;
        t.textContent = rawEl.hidden ? 'Show raw headers' : 'Hide raw headers';
      }
    });
    rawEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(run, 250); });
    rawEl.addEventListener('paste', function () { setTimeout(function () { T.log(TOOL, 'headers pasted', sid + ': ' + rawEl.value.length + ' chars'); }, 0); });
    orgEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(run, 300); });
    var msgSel = $('.mh-msg');
    if (msgSel) msgSel.addEventListener('change', function () {
      cur = parseInt(this.value, 10) || 0;
      rawEl.value = msgs[cur].raw; orgEl.value = orgFor(cur); st.msg = cur; T.saveState(); note(); run();
      T.log(TOOL, 'message opened', sid + ': ' + msgs[cur].label);
    });
    run();
    if (sid !== 'scratch') T.log(TOOL, 'scenario opened', sid);
  }

  T.register({ id: TOOL, name: 'Kestrel Header Analyzer', category: 'Analyst toolkit', description: 'Parse raw email headers: Received hop table, address mismatches, SPF, DKIM and DMARC alignment, and red flags.', render: render });
})();
