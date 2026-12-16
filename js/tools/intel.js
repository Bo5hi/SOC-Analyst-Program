(function () {
  var T = window.SOC_TOOLS;
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  var L = window.KST_INTEL = {};

  var CATS = ['Internal reference', 'Targeting data', 'Antivirus detection', 'Payload delivery', 'Artifacts dropped', 'Payload installation', 'Persistence mechanism', 'Network activity', 'Payload type', 'Attribution', 'External analysis', 'Financial fraud', 'Support Tool', 'Social network', 'Person', 'Other'];
  var HASHCATS = ['Payload delivery', 'Artifacts dropped', 'Payload installation', 'External analysis'];
  var TYPES = {
    'ip-dst': { cats: ['Network activity', 'External analysis'], ids: true, check: 'ip', help: 'Destination IP the victim connected to (C2, download, exfiltration)' },
    'ip-src': { cats: ['Network activity', 'External analysis'], ids: true, check: 'ip', help: 'Source IP of attacker traffic (scanning, sign-ins, sending server)' },
    'domain': { cats: ['Network activity', 'External analysis'], ids: true, check: 'domain', help: 'Domain name' },
    'hostname': { cats: ['Network activity', 'External analysis'], ids: true, check: 'domain', help: 'Fully qualified host name' },
    'url': { cats: ['Network activity', 'Payload delivery', 'External analysis'], ids: true, check: 'url', help: 'Full URL with scheme' },
    'md5': { cats: HASHCATS, ids: true, check: 'md5', help: '32 hex characters' },
    'sha1': { cats: HASHCATS, ids: true, check: 'sha1', help: '40 hex characters' },
    'sha256': { cats: HASHCATS, ids: true, check: 'sha256', help: '64 hex characters' },
    'filename': { cats: ['Payload delivery', 'Artifacts dropped', 'Payload installation', 'Persistence mechanism', 'External analysis'], ids: true, check: 'line', help: 'File name, optionally with path' },
    'email-src': { cats: ['Payload delivery', 'Network activity', 'Social network'], ids: true, check: 'email', help: 'Sender address of a malicious email' },
    'email-dst': { cats: ['Network activity', 'Payload delivery', 'Social network'], ids: true, check: 'email', help: 'Recipient address' },
    'email-subject': { cats: ['Payload delivery', 'Network activity'], ids: false, check: 'line', help: 'Subject line of an email' },
    'user-agent': { cats: ['Network activity', 'Payload delivery'], ids: false, check: 'line', help: 'HTTP User-Agent header' },
    'regkey': { cats: ['Persistence mechanism', 'Artifacts dropped'], ids: true, check: 'regkey', help: 'Registry key, starting with HKLM, HKCU...' },
    'mutex': { cats: ['Artifacts dropped'], ids: true, check: 'line', help: 'Mutex name' },
    'vulnerability': { cats: ['Payload delivery', 'External analysis'], ids: false, check: 'cve', help: 'CVE identifier' },
    'link': { cats: ['External analysis', 'Internal reference'], ids: false, check: 'url', help: 'Reference link' },
    'text': { cats: ['Other', 'Internal reference', 'External analysis', 'Attribution'], ids: false, check: 'text', help: 'Free text' }
  };
  var TYPE_ORDER = ['ip-dst', 'ip-src', 'domain', 'hostname', 'url', 'sha256', 'sha1', 'md5', 'filename', 'email-src', 'email-dst', 'email-subject', 'user-agent', 'regkey', 'mutex', 'vulnerability', 'link', 'text'];
  var TLP = ['tlp:clear', 'tlp:green', 'tlp:amber', 'tlp:amber+strict', 'tlp:red'];
  var TAGS = [
    ['Traffic Light Protocol 2.0', TLP],
    ['PAP', ['PAP:CLEAR', 'PAP:GREEN', 'PAP:AMBER', 'PAP:RED']],
    ['Admiralty: source reliability', ['a', 'b', 'c', 'd', 'e', 'f'].map(function (x) { return 'admiralty-scale:source-reliability="' + x + '"'; })],
    ['Admiralty: information credibility', ['1', '2', '3', '4', '5', '6'].map(function (x) { return 'admiralty-scale:information-credibility="' + x + '"'; })],
    ['Confidence', ['high', 'moderate', 'low'].map(function (x) { return 'estimative-language:confidence-in-analytic-judgment="' + x + '"'; })],
    ['Workflow', ['draft', 'incomplete', 'complete'].map(function (x) { return 'workflow:state="' + x + '"'; })]
  ];
  var DIST = ['Your organisation only', 'This community only', 'Connected communities', 'All communities', 'Sharing group'];
  var THREAT = { 1: 'High', 2: 'Medium', 3: 'Low', 4: 'Undefined' };
  var ANALYSIS = ['Initial', 'Ongoing', 'Completed'];
  var SIGHT = ['Sighting', 'False positive', 'Expiration'];
  var GALAXY_NAMES = { 'threat-actor': 'Threat Actor', 'malware': 'Malware', 'mitre-attack-pattern': 'Attack Pattern', 'tool': 'Tool' };
  var OWN_ORG = 'Kestrel SOC';
  var TLP_STIX = {
    'tlp:clear': ['94868c89-83c2-464b-929b-a1a8aa3c8487', 'clear'],
    'tlp:green': ['bab4a63c-aed9-4cf5-a766-dfca5abac2bb', 'green'],
    'tlp:amber': ['55d920b0-5e8b-4f79-9ee9-91f868d9b421', 'amber'],
    'tlp:amber+strict': ['939a9414-2ddd-4d32-a0cd-375ea402b003', 'amber+strict'],
    'tlp:red': ['e828b379-4e03-4974-9ac4-e53a884c97c1', 'red']
  };
  var STIX_NS = '00abedb4-aa42-466c-9c01-fed23315a9b7';
  L.TYPES = TYPES; L.TLP = TLP; L.DIST = DIST;

  function hash32(s, seed) {
    var h = seed >>> 0;
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    h ^= h >>> 13; h = Math.imul(h, 0x5bd1e995) >>> 0; h ^= h >>> 15;
    return h >>> 0;
  }
  function fmtUuid(hex) { return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20, 32); }
  function uuidFrom(s) {
    var hex = '';
    for (var k = 0; k < 4; k++) hex += ('00000000' + hash32(s, (2166136261 ^ Math.imul(k + 1, 0x9e3779b9)) >>> 0).toString(16)).slice(-8);
    hex = hex.slice(0, 12) + '4' + hex.slice(13, 16) + ((parseInt(hex.charAt(16), 16) & 3) | 8).toString(16) + hex.slice(17);
    return fmtUuid(hex);
  }
  L.uuidFrom = uuidFrom;

  function utf8(s) {
    var b = [], u = unescape(encodeURIComponent(s));
    for (var i = 0; i < u.length; i++) b.push(u.charCodeAt(i));
    return b;
  }
  function sha1(bytes) {
    var h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    var ml = bytes.length, msg = bytes.slice();
    msg.push(0x80);
    while (msg.length % 64 !== 56) msg.push(0);
    var bits = ml * 8;
    msg.push(0, 0, 0, 0, (bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);
    var w = new Array(80);
    for (var off = 0; off < msg.length; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = (msg[off + i * 4] << 24) | (msg[off + i * 4 + 1] << 16) | (msg[off + i * 4 + 2] << 8) | msg[off + i * 4 + 3];
      for (i = 16; i < 80; i++) { var x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
      var a = h0, b = h1, c = h2, d = h3, e = h4;
      for (i = 0; i < 80; i++) {
        var f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        var t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    var out = [];
    [h0, h1, h2, h3, h4].forEach(function (v) { out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255); });
    return out;
  }
  function hexOf(bytes) { return bytes.map(function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  L.sha1hex = function (s) { return hexOf(sha1(utf8(s))); };
  function uuid5(ns, name) {
    var nb = [], hx = ns.replace(/-/g, '');
    for (var i = 0; i < 32; i += 2) nb.push(parseInt(hx.substr(i, 2), 16));
    var h = sha1(nb.concat(utf8(name))).slice(0, 16);
    h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
    return fmtUuid(hexOf(h));
  }
  L.uuid5 = uuid5;
  function canon(o) {
    if (o === null || typeof o !== 'object') return JSON.stringify(o);
    if (Array.isArray(o)) return '[' + o.map(canon).join(',') + ']';
    return '{' + Object.keys(o).sort().map(function (k) { return JSON.stringify(k) + ':' + canon(o[k]); }).join(',') + '}';
  }

  function refang(s) {
    return String(s == null ? '' : s).trim()
      .replace(/^hxxp/i, 'http').replace(/^fxp/i, 'ftp')
      .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
      .replace(/\[:\]/g, ':').replace(/\[@\]|\[at\]|\(at\)/gi, '@').replace(/\[\/\]/g, '/');
  }
  L.refang = refang;
  var RE = {
    ip4: /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/,
    ip6: /^(?=.*:)[0-9a-f:]{2,39}$/i,
    domain: /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i,
    url: /^[a-z][a-z0-9+.-]*:\/\/[^\s/?#]+[^\s]*$/i,
    md5: /^[a-f0-9]{32}$/i, sha1: /^[a-f0-9]{40}$/i, sha256: /^[a-f0-9]{64}$/i,
    email: /^[^\s@]+@([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i,
    regkey: /^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)\\./i,
    cve: /^CVE-\d{4}-\d{4,}$/i,
    file: /\.(exe|dll|iso|img|lnk|docm|doc|docx|xls|xlsm|xlsx|js|jse|vbs|vbe|ps1|bat|cmd|hta|scr|msi|zip|rar|7z|tmp|pdf|sys|jar|one|html?)$/i
  };
  function isIp(v) { return RE.ip4.test(v) || RE.ip6.test(v); }
  L.detectType = function (raw) {
    var v = refang(raw);
    if (!v) return null;
    if (RE.cve.test(v)) return 'vulnerability';
    if (isIp(v)) return 'ip-dst';
    if (RE.sha256.test(v)) return 'sha256';
    if (RE.sha1.test(v)) return 'sha1';
    if (RE.md5.test(v)) return 'md5';
    if (RE.url.test(v)) return 'url';
    if (RE.email.test(v)) return 'email-src';
    if (RE.regkey.test(v)) return 'regkey';
    if (RE.file.test(v) && !/[\/]/.test(v) && v.length < 200) return 'filename';
    if (RE.domain.test(v)) return 'domain';
    if (/^(mozilla|opera)\/\d|^[\w.-]+\/\d[\w.]*( \(|$)/i.test(v)) return 'user-agent';
    return 'text';
  };
  L.validate = function (type, value) {
    var t = TYPES[type];
    if (!t) return 'Unknown attribute type.';
    var v = String(value == null ? '' : value);
    if (!v.trim()) return 'Value is empty.';
    if (t.check !== 'text' && /[\r\n]/.test(v)) return 'Value must be a single line.';
    switch (t.check) {
      case 'ip': return isIp(v) ? '' : 'Not a valid IP address. Refang it first (198.51.100[.]5 becomes 198.51.100.5).';
      case 'domain': return RE.domain.test(v) && !isIp(v) ? '' : 'Not a valid domain name (letters, digits and hyphens, with a dot and a TLD, no scheme or path).';
      case 'url': return RE.url.test(v) ? '' : 'A URL needs a scheme such as https:// and a host.';
      case 'md5': return RE.md5.test(v) ? '' : 'An MD5 hash is exactly 32 hexadecimal characters (found ' + v.length + ').';
      case 'sha1': return RE.sha1.test(v) ? '' : 'A SHA-1 hash is exactly 40 hexadecimal characters (found ' + v.length + ').';
      case 'sha256': return RE.sha256.test(v) ? '' : 'A SHA-256 hash is exactly 64 hexadecimal characters (found ' + v.length + ').';
      case 'email': return RE.email.test(v) ? '' : 'Not a valid email address.';
      case 'regkey': return RE.regkey.test(v) ? '' : 'Registry keys start with a hive such as HKLM\\ or HKCU\\.';
      case 'cve': return RE.cve.test(v) ? '' : 'Use the CVE-YYYY-NNNN format.';
      default: return v.length > 1024 ? 'Value is too long.' : '';
    }
  };
  L.normalize = function (type, v) {
    v = refang(v);
    if (/^(md5|sha1|sha256|domain|hostname|email-src|email-dst)$/.test(type)) v = v.toLowerCase();
    if (type === 'vulnerability') v = v.toUpperCase();
    return v;
  };
  L.freetext = function (text) {
    var seen = {}, out = [];
    String(text || '').split(/\r?\n/).forEach(function (line) {
      var v = refang(line);
      if (!v || seen[v.toLowerCase()]) return;
      seen[v.toLowerCase()] = 1;
      var type = L.detectType(v);
      v = L.normalize(type, v);
      out.push({ value: v, type: type, category: TYPES[type].cats[0], to_ids: TYPES[type].ids });
    });
    return out;
  };

  function cidrHas(cidr, ip) {
    var p = cidr.split('/'), bits = p.length > 1 ? +p[1] : 32;
    if (!RE.ip4.test(ip) || !RE.ip4.test(p[0])) return false;
    function n(x) { return x.split('.').reduce(function (a, o) { return a * 256 + (+o); }, 0); }
    var div = Math.pow(2, 32 - bits);
    return Math.floor(n(ip) / div) === Math.floor(n(p[0]) / div);
  }
  var BUILTIN_WL = [{ name: 'List of RFC 1918 CIDR blocks', type: 'cidr', values: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], description: 'Private address space. These are never attacker infrastructure on the internet.' }];
  L.warnings = function (attr, lists) {
    var hits = [], v = String(attr.value).toLowerCase();
    (lists || []).concat(BUILTIN_WL).forEach(function (w) {
      var hit = w.values.some(function (x) {
        x = String(x).toLowerCase();
        if (w.type === 'cidr') return cidrHas(x, v) || (attr.type === 'url' && cidrHas(x, (v.split('://')[1] || '').split(/[\/:]/)[0]));
        if (w.type === 'hostname') return v === x || v.slice(-(x.length + 1)) === '.' + x || (attr.type === 'url' && (v.split('://')[1] || '').split(/[\/:]/)[0] === x);
        return v === x;
      });
      if (hit) hits.push(w.name);
    });
    return hits;
  };

  function allAttrs(ev) {
    var out = [];
    (ev.attributes || []).forEach(function (a) { out.push(a); });
    (ev.objects || []).forEach(function (o) { (o.attributes || []).forEach(function (a) { out.push(a); }); });
    return out;
  }
  L.allAttrs = allAttrs;

  L.normEvent = function (e, extra) {
    var ev = JSON.parse(JSON.stringify(e));
    for (var k in extra || {}) ev[k] = extra[k];
    ev.uuid = ev.uuid || uuidFrom('event|' + ev.id + '|' + ev.info);
    ev.org = ev.org || ev.orgc || OWN_ORG;
    ev.orgc = ev.orgc || ev.org;
    ev.tags = ev.tags || [];
    ev.galaxies = ev.galaxies || [];
    ev.attributes = ev.attributes || [];
    ev.objects = ev.objects || [];
    ev.threat_level = ev.threat_level || 4;
    ev.analysis = ev.analysis == null ? 0 : ev.analysis;
    ev.distribution = ev.distribution == null ? 0 : ev.distribution;
    ev.attributes.forEach(function (a, i) { fillAttr(a, ev, 'a' + i); });
    ev.objects.forEach(function (o, j) {
      o.uuid = o.uuid || uuidFrom(ev.uuid + '|object|' + j + '|' + o.name);
      (o.attributes || []).forEach(function (a, i) { fillAttr(a, ev, 'o' + j + '.' + i); a.object = o.uuid; });
    });
    return ev;
  };
  function fillAttr(a, ev, key) {
    a.type = a.type || L.detectType(a.value);
    a.uuid = a.uuid || uuidFrom(ev.uuid + '|' + key + '|' + a.type + '|' + a.value);
    a.category = a.category || TYPES[a.type].cats[0];
    if (a.to_ids == null) a.to_ids = TYPES[a.type].ids;
    a.comment = a.comment || '';
    a.date = a.date || ev.date;
  }

  L.correlations = function (events) {
    var idx = {};
    events.forEach(function (ev) {
      allAttrs(ev).forEach(function (a) {
        if (a.type === 'text' || a.type === 'link' || a.disable_correlation) return;
        var k = String(a.value).toLowerCase();
        (idx[k] = idx[k] || []).push({ eid: ev.id, uuid: a.uuid });
      });
    });
    return idx;
  };
  L.related = function (idx, ev, a) {
    var seen = {}, out = [];
    (idx[String(a.value).toLowerCase()] || []).forEach(function (x) {
      if (x.eid !== ev.id && !seen[x.eid]) { seen[x.eid] = 1; out.push(x.eid); }
    });
    return out;
  };

  function tlpOf(ev) {
    var t = null;
    ev.tags.forEach(function (g) { if (TLP.indexOf(String(g).toLowerCase()) >= 0) t = String(g).toLowerCase(); });
    return t;
  }
  L.tlpOf = tlpOf;
  function ts(date) { return (date || '2027-01-01') + 'T00:00:00.000Z'; }
  function seenTs(v, fallback) {
    if (!v) return fallback;
    return /T/.test(v) ? v.replace(/Z?$/, 'Z').replace(/(\.\d+)?Z$/, function (m) { return /\./.test(m) ? m : '.000Z'; }) : v + 'T00:00:00.000Z';
  }

  L.mispJson = function (ev, ctx) {
    ctx = ctx || {};
    var sight = ctx.sightings || {};
    function attrOut(a, i) {
      var o = { id: String(ev.id * 1000 + i + 1), uuid: a.uuid, event_id: String(ev.id), category: a.category, type: a.type, value: a.value, to_ids: !!a.to_ids, comment: a.comment || '', distribution: '5', timestamp: String(Math.floor(Date.parse(ts(a.date || ev.date)) / 1000)) };
      if (a.object_relation) o.object_relation = a.object_relation;
      if (a.first_seen) o.first_seen = seenTs(a.first_seen);
      if (a.last_seen) o.last_seen = seenTs(a.last_seen);
      var s = sight[a.uuid];
      if (s && s.length) o.Sighting = s.map(function (x) { return { type: String(x.type), source: x.source || '', Organisation: { name: x.org }, date_sighting: String(Math.floor(Date.parse(seenTs(x.date, ts(ev.date))) / 1000)) }; });
      return o;
    }
    var n = 0;
    var gal = {};
    (ev.galaxies || []).forEach(function (g) {
      var c = (ctx.clusters || {})[g.cluster] || { galaxy: 'mitre-attack-pattern', name: g.cluster, id: g.cluster };
      var gt = c.galaxy;
      var val = gt === 'mitre-attack-pattern' ? c.name + ' - ' + c.id : c.name;
      (gal[gt] = gal[gt] || []).push({ value: val, type: gt, tag_name: 'misp-galaxy:' + gt + '="' + val + '"' });
    });
    var out = {
      Event: {
        id: String(ev.id), uuid: ev.uuid, info: ev.info, date: ev.date,
        threat_level_id: String(ev.threat_level), analysis: String(ev.analysis), distribution: String(ev.distribution),
        published: !!ev.published, publish_timestamp: ev.published ? String(Math.floor(Date.parse(ev.publish_ts || ts(ev.date)) / 1000)) : '0',
        timestamp: String(Math.floor(Date.parse(ts(ev.date)) / 1000)),
        attribute_count: String(allAttrs(ev).length),
        Org: { name: ev.org }, Orgc: { name: ev.orgc },
        Tag: ev.tags.map(function (t) { return { name: t }; }),
        Galaxy: Object.keys(gal).map(function (k) { return { name: GALAXY_NAMES[k] || k, type: k, GalaxyCluster: gal[k] }; }),
        Attribute: ev.attributes.map(function (a) { return attrOut(a, n++); }),
        Object: ev.objects.map(function (o) {
          return { name: o.name, 'meta-category': o.meta || o.name, uuid: o.uuid, comment: o.comment || '', distribution: '5', Attribute: o.attributes.map(function (a) { return attrOut(a, n++); }) };
        })
      }
    };
    if (ev.report) out.Event.EventReport = [{ name: 'Report: ' + ev.info, content: ev.report }];
    return out;
  };

  function patternFor(a) {
    var v = String(a.value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
    switch (a.type) {
      case 'ip-dst': case 'ip-src': return '[' + (RE.ip6.test(a.value) && !RE.ip4.test(a.value) ? 'ipv6-addr' : 'ipv4-addr') + ':value = \'' + v + '\']';
      case 'domain': case 'hostname': return '[domain-name:value = \'' + v + '\']';
      case 'url': return '[url:value = \'' + v + '\']';
      case 'md5': return '[file:hashes.MD5 = \'' + v + '\']';
      case 'sha1': return '[file:hashes.\'SHA-1\' = \'' + v + '\']';
      case 'sha256': return '[file:hashes.\'SHA-256\' = \'' + v + '\']';
      case 'filename': return '[file:name = \'' + v + '\']';
      case 'email-src': return '[email-message:from_ref.value = \'' + v + '\']';
      case 'email-dst': return '[email-message:to_refs[*].value = \'' + v + '\']';
      case 'email-subject': return '[email-message:subject = \'' + v + '\']';
      case 'user-agent': return '[network-traffic:extensions.\'http-request-ext\'.request_header.\'User-Agent\' = \'' + v + '\']';
      case 'regkey': return '[windows-registry-key:key = \'' + v + '\']';
      case 'mutex': return '[mutex:name = \'' + v + '\']';
      default: return null;
    }
  }
  L.patternFor = patternFor;
  function scoFor(a) {
    var t, props;
    switch (a.type) {
      case 'ip-dst': case 'ip-src': t = RE.ip4.test(a.value) ? 'ipv4-addr' : 'ipv6-addr'; props = { value: a.value }; break;
      case 'domain': case 'hostname': t = 'domain-name'; props = { value: a.value }; break;
      case 'url': t = 'url'; props = { value: a.value }; break;
      case 'email-src': case 'email-dst': t = 'email-addr'; props = { value: a.value }; break;
      case 'md5': t = 'file'; props = { hashes: { MD5: a.value } }; break;
      case 'sha1': t = 'file'; props = { hashes: { 'SHA-1': a.value } }; break;
      case 'sha256': t = 'file'; props = { hashes: { 'SHA-256': a.value } }; break;
      case 'filename': t = 'file'; props = { name: a.value }; break;
      case 'regkey': t = 'windows-registry-key'; props = { key: a.value }; break;
      case 'mutex': t = 'mutex'; props = { name: a.value }; break;
      default: return null;
    }
    var o = { type: t, spec_version: '2.1', id: t + '--' + uuid5(STIX_NS, canon(props)) };
    for (var k in props) o[k] = props[k];
    return o;
  }
  function tacticPhases(c) {
    return String(c.tactic || '').split(/\s*,\s*/).filter(Boolean).map(function (p) { return { kill_chain_name: 'mitre-attack', phase_name: p.toLowerCase().replace(/\s+/g, '-') }; });
  }
  L.stixBundle = function (ev, ctx) {
    ctx = ctx || {};
    var clusters = ctx.clusters || {}, sight = ctx.sightings || {};
    var created = ev.published && ev.publish_ts ? seenTs(ev.publish_ts) : ts(ev.date);
    var idn = { type: 'identity', spec_version: '2.1', id: 'identity--' + uuidFrom('org|' + ev.orgc), created: ts('2027-01-01'), modified: ts('2027-01-01'), name: ev.orgc, identity_class: 'organization' };
    var objs = [idn], refs = [], extraIds = {};
    var tlp = tlpOf(ev), marking = null;
    if (tlp && TLP_STIX[tlp]) {
      marking = { type: 'marking-definition', spec_version: '2.1', id: 'marking-definition--' + TLP_STIX[tlp][0], created: '2022-10-01T00:00:00.000Z', name: 'TLP:' + tlp.slice(4).toUpperCase(), extensions: { 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d': { extension_type: 'property-extension', tlp_2_0: TLP_STIX[tlp][1] } } };
      objs.push(marking);
    }
    function sdo(type, key, props) {
      var o = { type: type, spec_version: '2.1', id: type + '--' + uuidFrom(ev.uuid + '|' + type + '|' + key), created: created, modified: created, created_by_ref: idn.id };
      for (var k in props) if (props[k] != null) o[k] = props[k];
      if (marking) o.object_marking_refs = [marking.id];
      objs.push(o); refs.push(o.id);
      return o;
    }
    var actors = [], malware = [];
    (ev.galaxies || []).forEach(function (g) {
      var c = clusters[g.cluster] || { id: g.cluster, galaxy: /^T\d{4}/.test(g.cluster) ? 'mitre-attack-pattern' : 'tool', name: g.cluster };
      if (c.galaxy === 'threat-actor') actors.push(sdo('intrusion-set', c.id, { name: c.name, description: c.description || undefined, aliases: c.synonyms && c.synonyms.length ? c.synonyms : undefined, primary_motivation: c.stix_motivation }));
      else if (c.galaxy === 'malware') malware.push(sdo('malware', c.id, { name: c.name, description: c.description || undefined, is_family: true, malware_types: c.malware_types }));
      else if (c.galaxy === 'mitre-attack-pattern') {
        var path = c.id.replace('.', '/');
        var ap = sdo('attack-pattern', c.id, { name: c.name, description: g.comment || undefined, kill_chain_phases: tacticPhases(c).length ? tacticPhases(c) : undefined, external_references: [{ source_name: 'mitre-attack', external_id: c.id, url: 'https://attack.mitre.org/techniques/' + path + '/' }] });
        extraIds[c.id] = ap;
      } else sdo('tool', c.id, { name: c.name });
    });
    var uses = function (src, tgt, desc) { sdo('relationship', src.id + '|uses|' + tgt.id, { relationship_type: 'uses', source_ref: src.id, target_ref: tgt.id, description: desc }); };
    actors.forEach(function (ac) {
      (ev.galaxies || []).forEach(function (g) { if (extraIds[g.cluster]) uses(ac, extraIds[g.cluster], g.comment || undefined); });
      malware.forEach(function (m) { uses(ac, m); });
    });
    allAttrs(ev).forEach(function (a) {
      var pat = a.to_ids ? patternFor(a) : null;
      if (pat) {
        var ind = sdo('indicator', a.uuid, {
          name: a.type + ': ' + a.value, description: a.comment || undefined, indicator_types: ['malicious-activity'],
          pattern: pat, pattern_type: 'stix', pattern_version: '2.1',
          valid_from: seenTs(a.first_seen, ts(ev.date)), valid_until: a.valid_until ? seenTs(a.valid_until) : undefined,
          labels: [a.category.toLowerCase().replace(/\s+/g, '-')]
        });
        actors.concat(malware).forEach(function (t) { sdo('relationship', ind.id + '|indicates|' + t.id, { relationship_type: 'indicates', source_ref: ind.id, target_ref: t.id }); });
        var s = (sight[a.uuid] || []).filter(function (x) { return +x.type === 0; });
        if (s.length) {
          var orgs = {};
          s.forEach(function (x) { orgs[x.org] = 1; });
          var where = Object.keys(orgs).map(function (o) {
            var oid = 'identity--' + uuidFrom('org|' + o);
            if (!objs.some(function (x) { return x.id === oid; })) objs.push({ type: 'identity', spec_version: '2.1', id: oid, created: ts('2027-01-01'), modified: ts('2027-01-01'), name: o, identity_class: 'organization' });
            return oid;
          });
          var dates = s.map(function (x) { return seenTs(x.date, ts(ev.date)); }).sort();
          sdo('sighting', a.uuid + '|sighting', { sighting_of_ref: ind.id, count: s.length, first_seen: dates[0], last_seen: dates[dates.length - 1], where_sighted_refs: where });
        }
      } else {
        var sco = scoFor(a);
        if (sco) {
          if (!objs.some(function (x) { return x.id === sco.id; })) { if (marking) sco.object_marking_refs = [marking.id]; objs.push(sco); refs.push(sco.id); }
        } else {
          sdo('note', a.uuid, { abstract: a.type, content: a.value + (a.comment ? ' (' + a.comment + ')' : ''), object_refs: ['report--' + ev.uuid] });
        }
      }
    });
    var rep = { type: 'report', spec_version: '2.1', id: 'report--' + ev.uuid, created: created, modified: created, created_by_ref: idn.id, name: ev.info, report_types: ['threat-report'], published: created, object_refs: refs.length ? refs.slice() : [idn.id] };
    var labels = ev.tags.filter(function (t) { return TLP.indexOf(String(t).toLowerCase()) < 0; });
    if (labels.length) rep.labels = labels;
    if (ev.report) rep.description = String(ev.report).replace(/<[^>]+>/g, '').slice(0, 600);
    if (marking) rep.object_marking_refs = [marking.id];
    objs.push(rep);
    return { type: 'bundle', id: 'bundle--' + uuidFrom(ev.uuid + '|bundle|' + objs.length), objects: objs };
  };

  L.csv = function (ev, idsOnly) {
    var q = function (v) { v = String(v == null ? '' : v); return /[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var rows = ['uuid,event_id,category,type,value,comment,to_ids,date,object_relation,object_name'];
    var objName = {};
    (ev.objects || []).forEach(function (o) { objName[o.uuid] = o.name; });
    allAttrs(ev).forEach(function (a) {
      if (idsOnly && !a.to_ids) return;
      rows.push([a.uuid, ev.id, a.category, a.type, a.value, a.comment, a.to_ids ? 1 : 0, (a.date || ev.date).replace(/-/g, ''), a.object_relation || '', objName[a.object] || ''].map(q).join(','));
    });
    return rows.join('\n');
  };

  L.visible = function (scn, st) {
    var out = [];
    (scn.events || []).forEach(function (e) { out.push(L.normEvent(e, { source: 'local' })); });
    (scn.feeds || []).forEach(function (f) {
      var fs = (st.feeds || {})[f.id] || {};
      var fetched = fs.fetched != null ? fs.fetched : !!f.fetched;
      if (fetched) (f.events || []).forEach(function (e) { out.push(L.normEvent(e, { source: f.name, feed: f.id })); });
    });
    (st.events || []).forEach(function (e) { e.own = true; out.push(e); });
    out.sort(function (a, b) { return b.id - a.id; });
    return out;
  };

  if (!T) return;

  function fmtDate(d) { return d ? String(d).slice(0, 10) : ''; }
  function tagChip(t) {
    var low = String(t).toLowerCase(), cls = 'intel-tag';
    if (/^(tlp|pap):/.test(low)) cls += ' intel-tc-' + low.split(':')[1].replace('+', '-');
    else if (/^admiralty-scale|^estimative-language/.test(low)) cls += ' intel-tc-tax';
    else if (/^workflow/.test(low)) cls += ' intel-tc-wf';
    return '<span class="' + cls + '">' + esc(t) + '</span>';
  }
  var SVG = {
    up: '<path d="M2 7h3v7H2zM6 7.2l2.7-5c1.1 0 1.9.9 1.6 2L9.8 6.5h3.6c.9 0 1.6.9 1.4 1.7l-1.2 5c-.2.8-.9 1.3-1.6 1.3H6z" fill="currentColor"/>',
    down: '<g transform="rotate(180 8 8)"><path d="M2 7h3v7H2zM6 7.2l2.7-5c1.1 0 1.9.9 1.6 2L9.8 6.5h3.6c.9 0 1.6.9 1.4 1.7l-1.2 5c-.2.8-.9 1.3-1.6 1.3H6z" fill="currentColor"/></g>',
    clock: '<circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 4.5V8l2.5 1.6" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    trash: '<path d="M2.5 4h11M6 4V2.4h4V4M4 4l.8 10h6.4L12 4" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    pencil: '<path d="M2.2 13.8l.9-3.6 7.7-7.7 2.7 2.7-7.7 7.7z" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    plus: '<path d="M8 2.5v11M2.5 8h11" stroke="currentColor" stroke-width="2.2"/>',
    check: '<path d="M2.2 8.6l3.7 3.7 7.9-8.6" fill="none" stroke="currentColor" stroke-width="2.4"/>',
    cross: '<path d="M3.5 3.5l9 9M12.5 3.5l-9 9" stroke="currentColor" stroke-width="2.4"/>',
    mail: '<rect x="1.5" y="3.5" width="13" height="9" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2 4l6 5 6-5" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    eye: '<path d="M1 8s2.6-4.6 7-4.6S15 8 15 8s-2.6 4.6-7 4.6S1 8 1 8z" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="8" cy="8" r="2.1" fill="currentColor"/>',
    file: '<path d="M3.5 1.5h6l3 3v10h-9z M9.5 1.5v3h3" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    cube: '<path d="M8 1.5l6 3v7l-6 3-6-3v-7zM2 4.5l6 3 6-3M8 7.5v7" fill="none" stroke="currentColor" stroke-width="1.3"/>',
    graph: '<circle cx="3.5" cy="8" r="2" fill="currentColor"/><circle cx="12.5" cy="3.5" r="2" fill="currentColor"/><circle cx="12.5" cy="12.5" r="2" fill="currentColor"/><path d="M3.5 8l9-4.5M3.5 8l9 4.5" stroke="currentColor" stroke-width="1.3"/>',
    warn: '<path d="M8 1.6l6.8 12.2H1.2z" fill="currentColor"/><path d="M8 6v3.6M8 11.2v1" stroke="#fff" stroke-width="1.5"/>',
    caret: '<path d="M4 6l4 4 4-4z" fill="currentColor"/>'
  };
  function ic(n, cls) { return '<svg class="intel-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + SVG[n] + '</svg>'; }
  function attrs(o) { var s = ''; for (var k in o || {}) s += ' data-' + k + '="' + esc(o[k]) + '"'; return s; }

  function render(host, params) {
    host.innerHTML = '<div class="intel-app"><div class="intel-main muted">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('intel', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('intel', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }

  function startScreen(host, params) {
    T.loadCatalog('intel').then(function (list) {
      var h = '<div class="intel-app"><div class="intel-top"><span class="intel-brand">Kestrel Intel</span></div><div class="intel-main">';
      h += '<h2 class="intel-h">Practice scenarios</h2><p class="intel-muted">Each scenario loads its own events, feeds and galaxies. Your events, sightings and feed settings are saved per scenario.</p><div class="intel-cat">';
      if (!list.length) h += '<p class="intel-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="intel-catitem" href="' + esc(T.href('intel', { scenario: c.id, back: params.back })) + '"><span class="intel-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="intel-muted small">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario;
    var st = T.state('intel', sid);
    st.events = st.events || [];
    st.sightings = st.sightings || {};
    st.feeds = st.feeds || {};
    st.done = st.done || {};
    var ui = { view: 'events', eid: null, hl: null, panel: null, q: '', list: '', exp: 'misp', idsOnly: true, msg: '', freerows: null, attrFilter: '', fetching: null, cluster: null, results: null, hideRep: false };
    var clusters = {};
    (scn.galaxy || []).forEach(function (c) { clusters[c.id] = c; });
    (window.SOC_TECHNIQUES || []).forEach(function (t) {
      if (/^T\d{4}/.test(t.id) && !clusters[t.id]) clusters[t.id] = { id: t.id, galaxy: 'mitre-attack-pattern', name: t.name.replace(/^T[\d.]+\s+/, ''), tactic: '' };
    });

    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function events() { return L.visible(scn, st); }
    function getEv(id) { return events().filter(function (e) { return e.id === +id; })[0]; }
    function ownEv(id) { return st.events.filter(function (e) { return e.id === +id; })[0]; }
    function sightingsAll() {
      var m = {};
      events().forEach(function (ev) {
        var s = ev.sightings || {};
        allAttrs(ev).forEach(function (a) {
          var list = [];
          (s[a.value] || s[a.uuid] || []).forEach(function (x) { list.push(x); });
          (st.sightings[a.uuid] || []).forEach(function (x) { list.push(x); });
          if (list.length) m[a.uuid] = list;
        });
      });
      return m;
    }
    function ctx() { return { clusters: clusters, sightings: sightingsAll() }; }
    function clusterLabel(id) {
      var c = clusters[id];
      if (!c) return id;
      return c.galaxy === 'mitre-attack-pattern' ? c.id + ' ' + c.name : c.name;
    }
    function today() { return scn.today || '2027-01-11'; }
    function touch(ev) { if (ev.published) { ev.published = false; ui.msg = 'Event changed: it is now unpublished until you publish again.'; } }

    var MENUS = [
      ['Home', 'nav', { v: 'events' }],
      ['Event Actions', [['List Events', 'nav', { v: 'events' }], ['Add Event', 'nav', { v: 'add' }], ['Import from…', 'nyi'], ['REST client', 'nyi'], '-', ['List Attributes', 'nyi'], ['Search Attributes', 'nav', { v: 'search' }], '-', ['View Proposals', 'nyi'], ['Events with proposals', 'nyi'], '-', ['Export', 'export-menu'], ['Automation', 'nyi']]],
      ['Dashboard', 'nyi'],
      ['Galaxies', [['List Galaxies', 'nav', { v: 'galaxies' }], ['Galaxy Relationships', 'nyi']]],
      ['Input Filters', [['Import Regexp', 'nyi'], ['Signature Allowedlist', 'nyi'], ['List Warninglists', 'nav', { v: 'warninglists' }], ['List Noticelists', 'nyi'], ['List Correlation Exclusions', 'nyi']]],
      ['Global Actions', [['News', 'nyi'], ['My Profile', 'nyi'], ['My Settings', 'nyi'], ['Organisations', 'nyi'], ['Role Permissions', 'nyi'], ['List Object Templates', 'nyi'], ['List Taxonomies', 'nyi']]],
      ['Sync Actions', [['List Servers', 'nyi'], ['List Feeds', 'nav', { v: 'feeds' }], ['Search Feed Caches', 'nyi'], ['List Sharing Groups', 'nyi'], ['List Communities', 'nyi']]],
      ['Administration', 'nyi'],
      ['Logs', 'nyi'],
      ['API', 'nyi']
    ];
    function section() {
      var v = ui.view;
      if (v === 'galaxies' || v === 'cluster') return 'Galaxies';
      if (v === 'feeds') return 'Sync Actions';
      if (v === 'warninglists') return 'Input Filters';
      return 'Event Actions';
    }
    function navbar() {
      var h = '<div class="intel-top"><span class="intel-brand">Kestrel Intel</span><nav class="intel-menus" aria-label="Main menu">', sec = section();
      MENUS.forEach(function (m) {
        if (Array.isArray(m[1])) {
          h += '<div class="intel-dd"><button type="button" class="intel-mbtn' + (m[0] === sec ? ' intel-on' : '') + '" aria-haspopup="true">' + esc(m[0]) + ic('caret', 'intel-car') + '</button><div class="intel-ddm" role="menu">';
          m[1].forEach(function (it) {
            if (it === '-') { h += '<div class="intel-ddsep"></div>'; return; }
            h += '<button type="button" role="menuitem" class="intel-ddi" data-act="' + it[1] + '"' + attrs(it[2]) + ' data-what="' + esc(it[0]) + '">' + esc(it[0]) + '</button>';
          });
          h += '</div></div>';
        } else h += '<button type="button" class="intel-mbtn" data-act="' + m[1] + '"' + attrs(m[2]) + ' data-what="' + esc(m[0]) + '">' + esc(m[0]) + '</button>';
      });
      h += '</nav><div class="intel-right"><span class="intel-org">Kestrel SOC</span><button type="button" class="intel-mbtn" data-act="nyi" data-what="Notifications" title="Notifications">' + ic('mail') + '</button><button type="button" class="intel-mbtn" data-act="nyi" data-what="Log out">Log out</button></div></div>';
      return h;
    }
    function mi(t, act, data, on, cls) { return '<button type="button" class="intel-sm' + (on ? ' intel-sm-on' : '') + (cls ? ' ' + cls : '') + '" data-act="' + act + '"' + attrs(data) + ' data-what="' + esc(t) + '">' + esc(t) + '</button>'; }
    var SEP = '<div class="intel-smsep"></div>';
    function sideMenu() {
      var v = ui.view, h = '<aside class="intel-side" aria-label="Side menu">';
      if ((v === 'event' || v === 'export' || v === 'graph') && getEv(ui.eid)) {
        var ev = getEv(ui.eid), own = !!ev.own;
        h += mi('View Event', 'open', { id: ev.id }, v === 'event') + mi('View Correlation Graph', 'graph', {}, v === 'graph') + mi('View Event History', 'nyi') + SEP;
        if (own) h += mi('Edit Event', 'panel', { p: 'edit' }) + mi('Delete Event', 'del-event') + mi('Add Attribute', 'panel', { p: 'attr' }) + mi('Add Object', 'nyi') + mi('Add Attachment', 'nyi') + mi('Add Event Report', 'nyi') + mi('Populate from... (Freetext Import)', 'panel', { p: 'free' });
        h += mi('Enrich Event', 'nyi') + SEP;
        if (own) h += ev.published ? '<span class="intel-sm intel-sm-note">' + ic('check') + ' Event published</span>' : mi('Publish Event', 'publish', {}, false, 'intel-sm-pub');
        h += mi('Contact Reporter', 'nyi') + mi('Download as...', 'export', {}, v === 'export') + SEP + mi('List Events', 'nav', { v: 'events' }) + mi('Add Event', 'nav', { v: 'add' });
      } else if (v === 'feeds') {
        h += mi('List Feeds', 'nav', { v: 'feeds' }, true) + mi('Search Feed Caches', 'nyi') + mi('Add Feed', 'nyi') + mi('Import Feeds from JSON', 'nyi') + mi('Feed overlap analysis matrix', 'nyi') + mi('Export Feed settings', 'nyi');
      } else if (v === 'galaxies' || v === 'cluster') {
        h += mi('List Galaxies', 'nav', { v: 'galaxies' }, v === 'galaxies') + (v === 'cluster' ? mi('View Cluster', 'cluster', { id: ui.cluster }, true) : '') + mi('Galaxy Relationships', 'nyi') + mi('Update Galaxies', 'nyi');
      } else if (v === 'warninglists') {
        h += mi('List Warninglists', 'nav', { v: 'warninglists' }, true) + mi('Search in Warninglists', 'nyi');
      } else {
        h += mi('List Events', 'nav', { v: 'events' }, v === 'events') + mi('Add Event', 'nav', { v: 'add' }, v === 'add') + mi('Import from…', 'nyi') + mi('REST client', 'nyi') + SEP + mi('List Attributes', 'nyi') + mi('Search Attributes', 'nav', { v: 'search' }, v === 'search') + SEP + mi('View Proposals', 'nyi') + mi('Events with proposals', 'nyi') + SEP + mi('Export', 'export-menu') + mi('Automation', 'nyi');
      }
      return h + '</aside>';
    }

    function draw() {
      var h = '<div class="intel-app">' + navbar() + '<div class="intel-shell">' + sideMenu() + '<div class="intel-main">';
      h += '<div class="intel-scnbar">Training scenario: <strong>' + esc(scn.title || sid) + '</strong> · <a href="' + esc(T.href('intel', { back: params.back })) + '">Change scenario</a></div>';
      var msg = ui.msg;
      if (msg) h += '<div class="intel-msg" role="status">' + esc(msg) + '</div>';
      ui.msg = '';
      if (ui.view === 'events') h += viewEvents();
      else if (ui.view === 'event') h += viewEvent();
      else if (ui.view === 'graph') h += viewGraph();
      else if (ui.view === 'export') h += viewExport();
      else if (ui.view === 'add') h += viewAdd();
      else if (ui.view === 'search') h += viewSearch();
      else if (ui.view === 'galaxies') h += viewGalaxies();
      else if (ui.view === 'cluster') h += viewCluster();
      else if (ui.view === 'feeds') h += viewFeeds();
      else if (ui.view === 'warninglists') h += viewWarn();
      h += '</div></div>';
      var pev = ui.view === 'event' && ui.panel ? ownEv(ui.eid) : null;
      if (pev) h += '<div class="intel-modalbg"><div class="intel-modal" role="dialog" aria-modal="true">' + (msg ? '<div class="intel-msg intel-mmsg" role="status">' + esc(msg) + '</div>' : '') + panel(pev) + '</div></div>';
      h += '</div>';
      host.innerHTML = h;
      if (ui.hl) {
        var row = host.querySelector('[data-row="' + ui.hl + '"]');
        if (row && row.scrollIntoView) row.scrollIntoView({ block: 'center' });
      }
    }
    var toastT;
    function toast(msg) {
      var t = host.querySelector('.intel-toast');
      if (!t) { t = document.createElement('div'); t.className = 'intel-toast'; t.setAttribute('role', 'status'); host.appendChild(t); }
      t.textContent = msg; t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 2800);
    }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var done = scn.guide.filter(function (g) { return g.check && st.done[g.check]; }).length;
      var h = '<details class="intel-guide"' + (done < scn.guide.length ? ' open' : '') + '><summary><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="intel-muted small">' + done + ' of ' + scn.guide.length + ' done</span></summary><ol>';
      scn.guide.forEach(function (g) { h += '<li class="' + (g.check && st.done[g.check] ? 'intel-gdone' : '') + '">' + esc(g.text) + '</li>'; });
      return h + '</ol></details>';
    }
    function pager(n) {
      return '<div class="intel-pager"><span class="intel-pg"><span class="intel-pgoff">« previous</span><span class="intel-pgcur">1</span><span class="intel-pgoff">next »</span></span><span class="intel-muted small">Page 1 of 1, showing ' + n + ' record' + (n === 1 ? '' : 's') + ' out of ' + n + ' total</span></div>';
    }
    function distLabel(d) { return DIST[d] || ''; }

    function viewEvents() {
      var all = events(), list = all, q = ui.list.toLowerCase(), idx = L.correlations(all);
      if (ui.scope === 'mine') list = list.filter(function (e) { return !!e.own; });
      else if (ui.scope === 'org') list = list.filter(function (e) { return e.orgc === OWN_ORG; });
      if (q) list = list.filter(function (e) { return (e.info + ' ' + e.orgc + ' ' + e.tags.join(' ') + ' ' + e.id).toLowerCase().indexOf(q) >= 0; });
      var h = guideBox() + (scn.intro ? '<p class="intel-intro">' + esc(scn.intro) + '</p>' : '');
      h += '<h2 class="intel-h">Events</h2>' + pager(list.length);
      h += '<div class="intel-filterbar"><span class="intel-btngrp"><button class="intel-btn intel-btn-sm' + (!ui.scope || ui.scope === 'all' ? ' intel-btn-on' : '') + '" data-act="lscope" data-f="all">All Events</button><button class="intel-btn intel-btn-sm' + (ui.scope === 'mine' ? ' intel-btn-on' : '') + '" data-act="lscope" data-f="mine" title="Events you created in this exercise">My Events</button><button class="intel-btn intel-btn-sm' + (ui.scope === 'org' ? ' intel-btn-on' : '') + '" data-act="lscope" data-f="org" title="Events created by ' + OWN_ORG + '">Org Events</button></span><span class="intel-search"><input type="text" data-inp="list" placeholder="Enter value to search" value="' + esc(ui.list) + '" aria-label="Filter events"><button class="intel-btn intel-btn-sm" data-act="lfilter" title="The list filters as you type">Filter</button></span></div>';
      h += '<div class="intel-scroll"><table class="intel-table intel-index"><thead><tr><th>Published</th><th>Creator org</th><th>ID</th><th>Clusters</th><th>Tags</th><th>#Attr.</th><th>#Corr.</th><th>Date</th><th>Info</th><th>Distribution</th><th>Actions</th></tr></thead><tbody>';
      if (!list.length) h += '<tr><td colspan="11" class="intel-muted">No events match.</td></tr>';
      list.forEach(function (e) {
        var rel = {};
        allAttrs(e).forEach(function (a) { L.related(idx, e, a).forEach(function (id) { rel[id] = 1; }); });
        var cl = e.galaxies.map(function (g) { var c = clusters[g.cluster]; return '<span class="intel-gchip">' + esc(c ? (c.galaxy === 'mitre-attack-pattern' ? c.id : c.name) : g.cluster) + '</span>'; });
        h += '<tr class="intel-click" data-act="open" data-id="' + e.id + '"><td class="intel-c">' + (e.published ? '<span class="intel-yes" title="Published">' + ic('check') + '</span>' : '<span class="intel-no" title="Not published">' + ic('cross') + '</span>') + '</td>';
        h += '<td><span class="intel-orgb">' + esc(e.orgc) + '</span></td><td><a href="#" data-act="open" data-id="' + e.id + '">' + e.id + '</a></td>';
        h += '<td class="intel-clcell">' + cl.slice(0, 3).join(' ') + (cl.length > 3 ? ' <span class="intel-muted small">+' + (cl.length - 3) + '</span>' : '') + '</td><td class="intel-tagcell">' + e.tags.map(tagChip).join(' ') + '</td>';
        h += '<td class="intel-c">' + allAttrs(e).length + '</td><td class="intel-c">' + (Object.keys(rel).length ? '<span class="intel-ccount">' + Object.keys(rel).length + '</span>' : '') + '</td><td class="intel-nowrap">' + esc(e.date) + '</td><td class="intel-info">' + esc(e.info) + '</td><td class="small">' + distLabel(e.distribution) + '</td>';
        h += '<td class="intel-nowrap"><button class="intel-ibtn" data-act="open" data-id="' + e.id + '" title="View">' + ic('eye') + '</button></td></tr>';
      });
      return h + '</tbody></table></div>' + pager(list.length);
    }

    function viewAdd() {
      var h = '<h2 class="intel-h">Add Event</h2><p class="intel-muted small">Creator org: ' + OWN_ORG + '. The event starts unpublished. Add attributes, tags and galaxy clusters after you save it.</p>';
      h += '<form class="intel-form intel-formbox" data-form="add-event">' + eventFields({ date: today(), distribution: 0, threat_level: 2, analysis: 0, info: '' });
      h += '<div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button><span class="intel-err" data-err></span></div></form>';
      return h;
    }
    function eventFields(e) {
      var h = '<label class="intel-fl"><span>Date</span><input type="text" name="date" value="' + esc(e.date) + '" placeholder="YYYY-MM-DD"></label>';
      h += '<label class="intel-fl"><span>Distribution</span><select name="distribution">' + DIST.map(function (d, i) { return '<option value="' + i + '"' + (+e.distribution === i ? ' selected' : '') + '>' + d + '</option>'; }).join('') + '</select></label>';
      h += '<label class="intel-fl"><span>Threat Level</span><select name="threat_level">' + [1, 2, 3, 4].map(function (i) { return '<option value="' + i + '"' + (+e.threat_level === i ? ' selected' : '') + '>' + THREAT[i] + '</option>'; }).join('') + '</select></label>';
      h += '<label class="intel-fl"><span>Analysis</span><select name="analysis">' + ANALYSIS.map(function (d, i) { return '<option value="' + i + '"' + (+e.analysis === i ? ' selected' : '') + '>' + d + '</option>'; }).join('') + '</select></label>';
      h += '<label class="intel-fl intel-wide"><span>Event Info</span><input type="text" name="info" value="' + esc(e.info) + '" placeholder="Quick Event Description or Tracking Info"></label>';
      return h;
    }

    function viewEvent() {
      var ev = getEv(ui.eid);
      if (!ev) { ui.view = 'events'; return viewEvents(); }
      var own = !!ev.own, all = allAttrs(ev), idx = L.correlations(events()), sights = sightingsAll();
      var h = guideBox();
      h += '<h2 class="intel-h intel-evh">' + esc(ev.info) + '</h2>';
      if (!own) h += '<p class="intel-ro">Read-only: created by ' + esc(ev.orgc) + (ev.orgc === OWN_ORG ? ' before this exercise' : '') + '. You can add sightings and export it; to build on it, create your own event (Event Actions &gt; Add Event).</p>';
      var nObj = ev.objects.length, sc = [0, 0, 0];
      all.forEach(function (a) { (sights[a.uuid] || []).forEach(function (x) { sc[+x.type] = (sc[+x.type] || 0) + 1; }); });
      h += '<div class="intel-evgrid"><table class="intel-meta"><tbody>';
      var rows = [['Event ID', ev.id], ['UUID', ev.uuid], ['Creator org', ev.orgc], ['Owner org', ev.org]];
      rows.forEach(function (r) { h += '<tr><th>' + r[0] + '</th><td>' + esc(r[1]) + '</td></tr>'; });
      h += '<tr><th>Tags</th><td>' + ev.tags.map(function (t) { return '<span class="intel-tagwrap">' + tagChip(t) + (own ? '<button class="intel-x" title="Remove tag" data-act="rm-tag" data-t="' + esc(t) + '">' + ic('cross') + '</button>' : '') + '</span>'; }).join(' ') + (own ? ' <button class="intel-plus" data-act="panel" data-p="tag" title="Add a tag">' + ic('plus') + '</button>' : '') + (!ev.tags.length && !own ? '<span class="intel-muted">None</span>' : '') + '</td></tr>';
      [['Date', ev.date], ['Threat Level', THREAT[ev.threat_level]], ['Analysis', ANALYSIS[ev.analysis]], ['Distribution', DIST[ev.distribution]], ['Info', ev.info]].forEach(function (r) { h += '<tr><th>' + r[0] + '</th><td>' + esc(r[1]) + '</td></tr>'; });
      h += '<tr><th>Published</th><td>' + (ev.published ? '<span class="intel-pubyes">Yes</span>' : '<span class="intel-pubno">No</span>') + '</td></tr>';
      h += '<tr><th>#Attributes</th><td>' + all.length + (nObj ? ' (' + nObj + ' Object' + (nObj === 1 ? '' : 's') + ')' : '') + ' <span class="intel-muted small">' + all.filter(function (a) { return a.to_ids; }).length + ' with IDS flag</span></td></tr>';
      h += '<tr><th>Source</th><td>' + esc(ev.feed ? 'Feed: ' + ev.source : ev.own ? 'Created by you' : 'Local') + '</td></tr>';
      h += '<tr><th>Sightings</th><td>' + (sc[0] + sc[1] + sc[2]) + ' (' + sc[0] + ') <span class="intel-muted small">sightings / false positives / expirations: ' + sc.join('/') + '</span></td></tr>';
      h += '</tbody></table><div class="intel-evside">';
      var rel = {};
      all.forEach(function (a) { L.related(idx, ev, a).forEach(function (id) { rel[id] = (rel[id] || 0) + 1; }); });
      h += '<div class="intel-box"><div class="intel-boxh">Related Events</div>';
      if (!Object.keys(rel).length) h += '<div class="intel-muted small intel-boxb">No correlations.</div>';
      else h += '<div class="intel-relgrid">' + Object.keys(rel).map(function (id) { var r = getEv(id) || {}; return '<a href="#" class="intel-reltile" data-act="open" data-id="' + id + '"><span class="intel-relhd">' + esc(r.date || '') + ' <strong>' + esc(r.orgc || '') + '</strong></span><span class="intel-relinfo">' + esc(r.info || '') + '</span><span class="intel-relid">#' + id + ' · ' + rel[id] + ' shared value' + (rel[id] === 1 ? '' : 's') + '</span></a>'; }).join('') + '</div>';
      h += '</div><div class="intel-box"><div class="intel-boxh">Galaxies' + (own ? '<button class="intel-plus" data-act="panel" data-p="tag" title="Add a galaxy cluster">' + ic('plus') + '</button>' : '') + '</div><div class="intel-boxb">';
      if (!ev.galaxies.length) h += '<p class="intel-muted small">No galaxy clusters attached.</p>';
      var byG = {};
      ev.galaxies.forEach(function (g) { var c = clusters[g.cluster] || { galaxy: 'mitre-attack-pattern' }; (byG[c.galaxy] = byG[c.galaxy] || []).push(g); });
      Object.keys(byG).forEach(function (gt) {
        h += '<div class="intel-galgrp"><div class="intel-galname">' + esc(GALAXY_NAMES[gt] || gt) + '</div>';
        byG[gt].forEach(function (g) {
          h += '<div class="intel-galrow"><a href="#" class="intel-galclu" data-act="cluster" data-id="' + esc(g.cluster) + '">' + esc(clusterLabel(g.cluster)) + '</a>' + (own ? '<button class="intel-x" title="Remove cluster" data-act="rm-cluster" data-id="' + esc(g.cluster) + '">' + ic('cross') + '</button>' : '') + (g.comment ? '<div class="intel-muted small">' + esc(g.comment) + '</div>' : '') + '</div>';
        });
        h += '</div>';
      });
      h += '</div></div></div></div>';
      h += '<div class="intel-toggles">' + [['Pivots', 'nyi'], ['Galaxy', 'nyi'], ['Event graph', 'nyi'], ['Event timeline', 'nyi'], ['Correlation graph', 'graph'], ['ATT&CK matrix', 'nyi'], ['Event reports', 'toggle-rep'], ['Attributes', 'noop'], ['Discussion', 'nyi']].map(function (t) {
        var on = t[1] === 'noop' || (t[1] === 'toggle-rep' && !ui.hideRep && ev.report);
        return '<button class="intel-tog' + (on ? ' intel-tog-on' : '') + '" data-act="' + t[1] + '" data-what="' + esc(t[0]) + '">' + esc(t[0]) + '</button>';
      }).join('') + '</div>';
      if (ev.report && !ui.hideRep) h += '<div class="intel-box intel-reports"><div class="intel-boxh">Event Reports</div><details class="intel-report"><summary>' + ic('file') + ' Report: ' + esc(ev.info) + '</summary><div class="intel-reptext">' + String(ev.report).split(/\n\n+/).map(function (p) { return '<p>' + esc(p) + '</p>'; }).join('') + '</div></details></div>';
      var f = ui.attrFilter;
      h += '<div class="intel-attrbar">';
      if (own) h += '<span class="intel-btngrp"><button class="intel-ibtn intel-ibtn-b" data-act="panel" data-p="attr" title="Add an attribute">' + ic('plus') + '</button><button class="intel-ibtn intel-ibtn-b" data-act="nyi" data-what="Add an object" title="Add an object">' + ic('cube') + '</button><button class="intel-btn intel-btn-sm" data-act="panel" data-p="free" title="Populate using the freetext import tool">' + ic('file') + ' Freetext Import</button></span>';
      h += '<span class="intel-btngrp intel-pills">' + [['', 'All'], ['file', 'File'], ['net', 'Network'], ['fin', 'Financial'], ['prop', 'Proposal'], ['corr', 'Correlation'], ['warn', 'Warning']].map(function (p) {
        var nyi = p[0] === 'fin' || p[0] === 'prop';
        return '<button class="intel-btn intel-btn-sm' + (f === p[0] ? ' intel-btn-on' : '') + '" data-act="' + (nyi ? 'nyi' : 'afilter') + '" data-f="' + p[0] + '" data-what="' + p[1] + ' filter">' + p[1] + '</button>';
      }).join('') + '</span>';
      h += '<select data-inp="attrFilter" aria-label="More filters"><option value="">More filters…</option><option value="ids"' + (f === 'ids' ? ' selected' : '') + '>IDS flag on</option><option value="noids"' + (f === 'noids' ? ' selected' : '') + '>IDS flag off</option><option value="corr"' + (f === 'corr' ? ' selected' : '') + '>Correlating</option><option value="warn"' + (f === 'warn' ? ' selected' : '') + '>Warninglist hits</option>';
      var typesHere = {};
      all.forEach(function (a) { typesHere[a.type] = 1; });
      Object.keys(typesHere).sort().forEach(function (t) { h += '<option value="type:' + t + '"' + (f === 'type:' + t ? ' selected' : '') + '>Type: ' + t + '</option>'; });
      h += '</select></div>';
      var COLS = 12, body = '', shown = 0;
      function attrRow(a, inObj) {
        var rel = L.related(idx, ev, a), wl = L.warnings(a, scn.warninglists);
        if (f === 'ids' && !a.to_ids) return '';
        if (f === 'noids' && a.to_ids) return '';
        if (f === 'corr' && !rel.length) return '';
        if (f === 'warn' && !wl.length) return '';
        if (f === 'file' && !/^(md5|sha1|sha256|filename)$/.test(a.type)) return '';
        if (f === 'net' && !/^(ip-dst|ip-src|domain|hostname|url|email-src|email-dst|user-agent)$/.test(a.type)) return '';
        if (f.indexOf('type:') === 0 && a.type !== f.slice(5)) return '';
        shown++;
        var s = sights[a.uuid] || [], cnt = [0, 0, 0];
        s.forEach(function (x) { cnt[+x.type] = (cnt[+x.type] || 0) + 1; });
        var corrOn = a.type !== 'text' && a.type !== 'link' && !a.disable_correlation;
        var r = '<tr data-row="' + a.uuid + '" class="' + (ui.hl === a.uuid ? 'intel-hl' : '') + (inObj ? ' intel-objattr' : '') + '">';
        r += '<td class="intel-nowrap">' + esc(fmtDate(a.date || ev.date)) + (a.first_seen || a.last_seen ? '<div class="intel-seen">First seen ' + esc(fmtDate(a.first_seen) || '-') + '<br>Last seen ' + esc(fmtDate(a.last_seen) || '-') + '</div>' : '') + '</td>';
        r += '<td class="small"><span class="intel-orgcell" title="' + esc(ev.orgc) + '">' + esc(ev.orgc) + '</span></td><td>' + esc(a.category) + '</td><td class="intel-mono">' + esc(a.type) + (a.object_relation ? '<div class="intel-muted small">' + esc(a.object_relation) + '</div>' : '') + '</td>';
        r += '<td class="intel-val">' + esc(a.value) + (wl.length ? '<div class="intel-wl" title="Warning: potential false positive">' + ic('warn') + ' Warninglist: ' + esc(wl.join('; ')) + '</div>' : '') + '</td><td class="intel-cmt">' + esc(a.comment) + '</td>';
        r += '<td class="intel-c"><input type="checkbox" disabled' + (corrOn ? ' checked' : '') + ' aria-label="Correlate"></td>';
        r += '<td>' + (rel.length ? rel.map(function (id) { return '<button class="intel-corr" data-act="corr" data-id="' + id + '" data-val="' + esc(a.value) + '" title="' + esc((getEv(id) || {}).info || '') + '">' + id + '</button>'; }).join(' ') : '') + '</td>';
        r += '<td class="intel-c">' + (own ? '<input type="checkbox" data-act="ids" data-u="' + a.uuid + '"' + (a.to_ids ? ' checked' : '') + ' aria-label="IDS flag">' : '<input type="checkbox" disabled' + (a.to_ids ? ' checked' : '') + ' aria-label="IDS flag ' + (a.to_ids ? 'on' : 'off') + '">') + '</td>';
        r += '<td class="small">Inherit</td>';
        r += '<td class="intel-nowrap"><span class="intel-sight"><button class="intel-sbtn intel-s0" title="Add sighting" data-act="sight" data-u="' + a.uuid + '" data-t="0">' + ic('up') + '</button><button class="intel-sbtn intel-s1" title="Add false-positive sighting" data-act="sight" data-u="' + a.uuid + '" data-t="1">' + ic('down') + '</button><button class="intel-sbtn intel-s2" title="Add expiration sighting" data-act="sight" data-u="' + a.uuid + '" data-t="2">' + ic('clock') + '</button></span><span class="intel-scnt">(' + cnt[0] + '/' + cnt[1] + '/' + cnt[2] + ')</span>';
        if (s.length) r += '<div class="intel-muted small intel-sightlist">' + s.slice(-3).map(function (x) { return esc(SIGHT[+x.type] + ' by ' + x.org + ' ' + fmtDate(x.date)); }).join('<br>') + '</div>';
        r += '</td><td class="intel-nowrap">' + (own ? '<button class="intel-ibtn" data-act="nyi" data-what="Edit attribute" title="Edit">' + ic('pencil') + '</button><button class="intel-ibtn intel-ibtn-del" title="Delete attribute" data-act="del-attr" data-u="' + a.uuid + '">' + ic('trash') + '</button>' : '') + '</td>';
        return r + '</tr>';
      }
      ev.attributes.forEach(function (a) { body += attrRow(a, false); });
      ev.objects.forEach(function (o) {
        var inner = o.attributes.map(function (a) { return attrRow(a, true); }).join('');
        if (inner) body += '<tr class="intel-objhead"><td colspan="' + COLS + '">Object name: <strong>' + esc(o.name) + '</strong> <span class="intel-muted small">' + esc(o.meta || o.name) + (o.comment ? ' · ' + esc(o.comment) : '') + ' · References: 0</span></td></tr>' + inner;
      });
      if (!shown) body += '<tr><td colspan="' + COLS + '" class="intel-muted">' + (all.length ? 'No attributes match this filter.' : 'No attributes yet.' + (own ? ' Use Add Attribute or Freetext Import.' : '')) + '</td></tr>';
      h += pager(shown);
      h += '<div class="intel-scroll"><table class="intel-table intel-attrs"><thead><tr><th>Date</th><th>Org</th><th>Category</th><th>Type</th><th>Value</th><th>Comment</th><th>Correlate</th><th>Related Events</th><th>IDS</th><th>Distribution</th><th>Sightings</th><th>Actions</th></tr></thead><tbody>' + body;
      h += '</tbody></table></div><p class="intel-muted small">Sightings: thumbs up = sighting, thumbs down = false positive, clock = expiration; counts (sightings/false positives/expirations). Related Events lists other events that hold the same value; click an ID to open it.</p>';
      return h;
    }

    function viewGraph() {
      var ev = getEv(ui.eid);
      if (!ev) { ui.view = 'events'; return viewEvents(); }
      var idx = L.correlations(events()), links = [], evs = {};
      allAttrs(ev).forEach(function (a) { var rel = L.related(idx, ev, a); if (rel.length) { links.push({ a: a, rel: rel }); rel.forEach(function (id) { evs[id] = 1; }); } });
      var h = '<h2 class="intel-h">Correlation graph: event ' + ev.id + '</h2><p class="intel-muted small">' + esc(ev.info) + '</p>';
      if (!links.length) return h + '<p class="intel-muted">This event has no correlations with other events in this instance.</p>';
      var W = 960, H = 600, cx = W / 2, cy = H / 2, ids = Object.keys(evs), pos = {}, s = '';
      var short = function (t, n) { t = String(t); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
      ids.forEach(function (id, i) { var ang = -Math.PI / 2 + (2 * Math.PI * i) / ids.length; pos[id] = [cx + Math.cos(ang) * 390, cy + Math.sin(ang) * 245]; });
      links.forEach(function (l, i) {
        var ang = -Math.PI / 2 + (2 * Math.PI * (i + 0.5)) / links.length;
        l.p = [cx + Math.cos(ang) * 190, cy + Math.sin(ang) * 140];
        s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + l.p[0].toFixed(1) + '" y2="' + l.p[1].toFixed(1) + '" class="intel-gl"/>';
        l.rel.forEach(function (id) { s += '<line x1="' + l.p[0].toFixed(1) + '" y1="' + l.p[1].toFixed(1) + '" x2="' + pos[id][0].toFixed(1) + '" y2="' + pos[id][1].toFixed(1) + '" class="intel-gl"/>'; });
      });
      links.forEach(function (l) {
        s += '<g class="intel-gattr" data-act="corr" data-id="' + l.rel[0] + '" data-val="' + esc(l.a.value) + '"><title>' + esc(l.a.type + ': ' + l.a.value) + '</title><circle cx="' + l.p[0].toFixed(1) + '" cy="' + l.p[1].toFixed(1) + '" r="9"/><text x="' + l.p[0].toFixed(1) + '" y="' + (l.p[1] + 22).toFixed(1) + '" text-anchor="middle">' + esc(short(l.a.value, 30)) + '</text><text class="intel-gsub" x="' + l.p[0].toFixed(1) + '" y="' + (l.p[1] + 34).toFixed(1) + '" text-anchor="middle">' + esc(l.a.type) + '</text></g>';
      });
      ids.forEach(function (id) {
        var r = getEv(id) || {}, p = pos[id], lk = links.filter(function (l) { return l.rel.indexOf(+id) >= 0 || l.rel.indexOf(id) >= 0; })[0];
        s += '<g class="intel-gev" data-act="corr" data-id="' + id + '" data-val="' + esc(lk ? lk.a.value : '') + '"><title>' + esc(r.info || '') + '</title><rect x="' + (p[0] - 16).toFixed(1) + '" y="' + (p[1] - 16).toFixed(1) + '" width="32" height="32" rx="5"/><text class="intel-gid" x="' + p[0].toFixed(1) + '" y="' + (p[1] + 4).toFixed(1) + '" text-anchor="middle">' + id + '</text><text x="' + p[0].toFixed(1) + '" y="' + (p[1] + 30).toFixed(1) + '" text-anchor="middle">' + esc(short(r.orgc || '', 26)) + '</text><text class="intel-gsub" x="' + p[0].toFixed(1) + '" y="' + (p[1] + 42).toFixed(1) + '" text-anchor="middle">' + esc(short(r.info || '', 34)) + '</text></g>';
      });
      s += '<g class="intel-gev intel-gme"><rect x="' + (cx - 20) + '" y="' + (cy - 20) + '" width="40" height="40" rx="6"/><text class="intel-gid" x="' + cx + '" y="' + (cy + 5) + '" text-anchor="middle">' + ev.id + '</text><text x="' + cx + '" y="' + (cy + 36) + '" text-anchor="middle">' + esc(short(ev.orgc, 26)) + '</text></g>';
      h += '<div class="intel-graphbar"><span class="intel-leg"><i class="intel-lev"></i> Event</span><span class="intel-leg"><i class="intel-lat"></i> Attribute (shared value)</span><span class="intel-muted small">Click a node to open the related event at the shared value.</span></div>';
      return h + '<div class="intel-graph"><svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Correlation graph">' + s + '</svg></div>';
    }

    function panel(ev) {
      var h = '<div class="intel-panel">';
      var close = '<button type="button" class="intel-mclose" data-act="panel" data-p="" title="Close">' + ic('cross') + '</button>';
      if (ui.panel === 'attr') {
        var t = ui.attrType || 'ip-dst';
        h += '<div class="intel-mhead">Add Attribute' + close + '</div><form class="intel-form" data-form="add-attr">';
        h += '<label class="intel-fl"><span>Category</span><select name="category">' + TYPES[t].cats.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('') + '</select></label>';
        h += '<label class="intel-fl"><span>Type</span><select name="type" data-inp="attrType">' + TYPE_ORDER.map(function (k) { return '<option' + (k === t ? ' selected' : '') + '>' + k + '</option>'; }).join('') + '</select></label>';
        h += '<label class="intel-fl"><span>Distribution</span><select disabled><option>Inherit event</option></select></label>';
        h += '<label class="intel-fl intel-wide"><span>Value (one per line to add several of the same type)</span><textarea name="value" rows="3" placeholder="' + esc(TYPES[t].help) + '"></textarea></label>';
        h += '<label class="intel-fl intel-wide"><span>Contextual Comment</span><input type="text" name="comment"></label>';
        h += '<label class="intel-check intel-wide"><input type="checkbox" name="to_ids"' + (TYPES[t].ids ? ' checked' : '') + '> For Intrusion Detection System</label>';
        h += '<label class="intel-fl"><span>First seen</span><input type="text" name="first_seen" placeholder="YYYY-MM-DD"></label><label class="intel-fl"><span>Last seen</span><input type="text" name="last_seen" placeholder="YYYY-MM-DD"></label>';
        h += '<div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button><button class="intel-btn" type="button" data-act="panel" data-p="">Cancel</button></div><div class="intel-err" data-err></div></form>';
      } else if (ui.panel === 'free') {
        if (!ui.freerows) {
          h += '<div class="intel-mhead">Freetext Import Tool' + close + '</div><p class="intel-muted small">Paste indicators, one per line. Defanged values (hxxps, [.]) are refanged. The tool suggests a type, category and IDS default for each; review every row before you import.</p>';
          h += '<form class="intel-form" data-form="free-parse"><textarea name="text" rows="7" class="intel-mono intel-wide"></textarea><div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button><button class="intel-btn" type="button" data-act="panel" data-p="">Cancel</button></div></form>';
        } else {
          h += '<div class="intel-mhead">Freetext Import Results' + close + '</div><form class="intel-form" data-form="free-save"><div class="intel-scroll intel-wide"><table class="intel-table"><thead><tr><th>Import</th><th>Value</th><th>Type</th><th>Category</th><th>IDS</th><th>Comment</th><th>Check</th></tr></thead><tbody>';
          ui.freerows.forEach(function (r, i) {
            var err = L.validate(r.type, r.value), wl = L.warnings(r, scn.warninglists);
            h += '<tr><td><input type="checkbox" name="imp' + i + '" checked></td><td class="intel-val">' + esc(r.value) + '</td>';
            h += '<td><select name="type' + i + '" data-free="' + i + '">' + TYPE_ORDER.map(function (k) { return '<option' + (k === r.type ? ' selected' : '') + '>' + k + '</option>'; }).join('') + '</select></td>';
            h += '<td><select name="cat' + i + '">' + TYPES[r.type].cats.map(function (c) { return '<option' + (c === r.category ? ' selected' : '') + '>' + esc(c) + '</option>'; }).join('') + '</select></td>';
            h += '<td><input type="checkbox" name="ids' + i + '"' + (r.to_ids ? ' checked' : '') + '></td><td><input type="text" name="cmt' + i + '" value="' + esc(r.comment || '') + '"></td>';
            h += '<td class="small">' + (err ? '<span class="intel-bad">' + esc(err) + '</span>' : '<span class="intel-good">Valid</span>') + (wl.length ? '<div class="intel-wl">' + ic('warn') + ' Warninglist: ' + esc(wl.join('; ')) + '</div>' : '') + '</td></tr>';
          });
          h += '</tbody></table></div><div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Import checked rows</button><button class="intel-btn" type="button" data-act="free-cancel">Start over</button></div><div class="intel-err" data-err></div></form>';
        }
      } else if (ui.panel === 'tag') {
        h += '<div class="intel-mhead">Add Tag' + close + '</div><form class="intel-form" data-form="add-tag"><label class="intel-fl intel-wide"><span>Taxonomy tag</span><select name="tag"><option value="">Choose a tag</option>';
        TAGS.forEach(function (g) { h += '<optgroup label="' + esc(g[0]) + '">' + g[1].map(function (t) { return '<option>' + esc(t) + '</option>'; }).join('') + '</optgroup>'; });
        h += '</select></label><div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button></div></form>';
        h += '<div class="intel-mhead intel-mhead2">Add Galaxy Cluster</div><form class="intel-form" data-form="add-cluster"><label class="intel-fl intel-wide"><span>Cluster</span><select name="cluster"><option value="">Choose a cluster</option>';
        var groups = {};
        Object.keys(clusters).forEach(function (k) { var c = clusters[k]; (groups[c.galaxy] = groups[c.galaxy] || []).push(c); });
        Object.keys(groups).forEach(function (g) {
          h += '<optgroup label="' + esc(GALAXY_NAMES[g] || g) + '">' + groups[g].sort(function (a, b) { return a.id < b.id ? -1 : 1; }).map(function (c) { return '<option value="' + esc(c.id) + '">' + esc(clusterLabel(c.id)) + '</option>'; }).join('') + '</optgroup>';
        });
        h += '</select></label><label class="intel-fl"><span>or ATT&amp;CK ID</span><input type="text" name="tid" placeholder="T1053.005"></label><label class="intel-fl intel-wide"><span>How the actor uses it (optional)</span><input type="text" name="comment"></label>';
        h += '<div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button><button class="intel-btn" type="button" data-act="panel" data-p="">Close</button></div><div class="intel-err" data-err></div></form>';
      } else if (ui.panel === 'edit') {
        h += '<div class="intel-mhead">Edit Event' + close + '</div><form class="intel-form" data-form="edit-event">' + eventFields(ev) + '<div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Submit</button><button class="intel-btn" type="button" data-act="panel" data-p="">Cancel</button></div><div class="intel-err" data-err></div></form>';
      }
      return h + '</div>';
    }

    function viewExport() {
      var ev = getEv(ui.eid);
      if (!ev) { ui.view = 'events'; return viewEvents(); }
      var h = '<h2 class="intel-h">Download event ' + ev.id + ' as…</h2><p class="intel-muted small">' + esc(ev.info) + '</p>';
      h += '<div class="intel-tabs">' + [['misp', 'MISP JSON'], ['stix', 'STIX 2.1'], ['csv', 'CSV']].map(function (t) { return '<button class="intel-tab' + (ui.exp === t[0] ? ' intel-on' : '') + '" data-act="exp" data-f="' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div>';
      var text, note;
      if (ui.exp === 'misp') { text = JSON.stringify(L.mispJson(ev, ctx()), null, 2); note = 'The full event in MISP\'s JSON format, as returned by GET /events/view/' + ev.id + '. Attributes inherit the event distribution (5).'; }
      else if (ui.exp === 'stix') { text = JSON.stringify(L.stixBundle(ev, ctx()), null, 2); note = 'Attributes with the IDS flag become indicator objects with STIX patterns. Attributes without it become cyber-observable objects (or notes for free text). Threat actor clusters become an intrusion-set, ATT&CK clusters become attack-pattern objects, and relationship objects link them. The TLP tag becomes a TLP 2.0 marking definition.'; }
      else { text = L.csv(ev, ui.idsOnly); note = 'Comma-separated attribute list, the format detection tools and SIEM lookups usually ingest.'; h += '<label class="intel-check"><input type="checkbox" data-act="idsonly"' + (ui.idsOnly ? ' checked' : '') + '> IDS flag on only (to_ids = 1)</label>'; }
      h += '<p class="intel-muted small">' + esc(note) + ' Shown here instead of downloaded.</p><pre class="intel-code" tabindex="0">' + esc(text) + '</pre>';
      return h;
    }

    function viewSearch() {
      var h = '<h2 class="intel-h">Search Attributes</h2><p class="intel-muted small">You can search for attributes based on contained expression within the value, event ID, submitting organisation, category and type.</p><form class="intel-form intel-formbox" data-form="search"><label class="intel-fl intel-wide"><span>Containing the following expressions</span><input type="text" name="q" value="' + esc(ui.q) + '" placeholder="Value, part of a value, event info, tag or cluster name (defanged values are refanged)"></label><div class="intel-actions"><button class="intel-btn intel-primary" type="submit">Search</button></div></form>';
      if (ui.results) {
        var r = ui.results;
        h += '<h3 class="intel-sub">Attributes (' + r.attrs.length + ')</h3>';
        if (r.attrs.length) {
          h += '<div class="intel-scroll"><table class="intel-table"><thead><tr><th>Event</th><th>Org</th><th>Category</th><th>Type</th><th>Value</th><th>Comment</th><th>IDS</th></tr></thead><tbody>';
          r.attrs.forEach(function (x) {
            h += '<tr class="intel-click" data-act="corr" data-id="' + x.ev.id + '" data-u="' + x.a.uuid + '"><td><a href="#" data-act="corr" data-id="' + x.ev.id + '" data-u="' + x.a.uuid + '">' + x.ev.id + '</a></td><td>' + esc(x.ev.orgc) + '</td><td>' + esc(x.a.category) + '</td><td class="intel-mono">' + esc(x.a.type) + '</td><td class="intel-val">' + esc(x.a.value) + '</td><td>' + esc(x.a.comment) + '</td><td class="intel-c">' + (x.a.to_ids ? '<span class="intel-yes">' + ic('check') + '</span>' : '<span class="intel-no">' + ic('cross') + '</span>') + '</td></tr>';
          });
          h += '</tbody></table></div>';
        } else h += '<p class="intel-muted">No attribute values match.</p>';
        h += '<h3 class="intel-sub">Events (' + r.events.length + ')</h3>';
        if (r.events.length) h += '<ul class="intel-list">' + r.events.map(function (e) { return '<li><a href="#" data-act="open" data-id="' + e.id + '">Event ' + e.id + '</a> ' + esc(e.info) + ' <span class="intel-muted small">' + esc(e.orgc) + ' · ' + esc(e.why) + '</span></li>'; }).join('') + '</ul>';
        else h += '<p class="intel-muted">No event info, tags or clusters match.</p>';
      }
      return h;
    }
    function doSearch(q) {
      var term = refang(q).toLowerCase(), attrs = [], evs = [];
      if (!term) { ui.results = null; return; }
      events().forEach(function (ev) {
        allAttrs(ev).forEach(function (a) { if (String(a.value).toLowerCase().indexOf(term) >= 0 || String(a.comment).toLowerCase().indexOf(term) >= 0) attrs.push({ ev: ev, a: a }); });
        var why = [];
        if (ev.info.toLowerCase().indexOf(term) >= 0) why.push('info');
        if (ev.tags.some(function (t) { return t.toLowerCase().indexOf(term) >= 0; })) why.push('tag');
        if (ev.galaxies.some(function (g) { return clusterLabel(g.cluster).toLowerCase().indexOf(term) >= 0; })) why.push('galaxy cluster');
        if (ev.report && String(ev.report).toLowerCase().indexOf(term) >= 0) why.push('event report');
        if (why.length) evs.push({ id: ev.id, info: ev.info, orgc: ev.orgc, why: 'matched ' + why.join(', ') });
      });
      ui.results = { attrs: attrs, events: evs };
      T.log('intel', 'search', q + ' -> ' + attrs.length + ' attributes, ' + evs.length + ' events');
      mark('search');
    }

    function viewGalaxies() {
      var use = {};
      events().forEach(function (ev) { ev.galaxies.forEach(function (g) { (use[g.cluster] = use[g.cluster] || []).push(ev.id); }); });
      var h = '<h2 class="intel-h">Galaxies</h2><p class="intel-muted small">Clusters used by at least one event in this instance, by galaxy. Click a cluster to see its description and every event it is attached to.</p>';
      var groups = {};
      Object.keys(use).forEach(function (k) { var c = clusters[k] || { id: k, galaxy: 'mitre-attack-pattern', name: k }; (groups[c.galaxy] = groups[c.galaxy] || []).push(c); });
      if (!Object.keys(groups).length) h += '<p class="intel-muted">No clusters are attached to any event yet.</p>';
      ['threat-actor', 'malware', 'tool', 'mitre-attack-pattern'].forEach(function (g) {
        if (!groups[g]) return;
        h += '<h3 class="intel-galh">' + esc(GALAXY_NAMES[g]) + ' <span class="intel-muted small">misp-galaxy:' + g + '</span></h3><div class="intel-scroll"><table class="intel-table"><thead><tr><th>Value</th>' + (g === 'mitre-attack-pattern' ? '<th>Tactic</th>' : '<th>Synonyms</th>') + '<th>#Events</th><th>Description</th><th>Actions</th></tr></thead><tbody>';
        groups[g].sort(function (a, b) { return a.id < b.id ? -1 : 1; }).forEach(function (c) {
          h += '<tr><td><a href="#" data-act="cluster" data-id="' + esc(c.id) + '">' + esc(clusterLabel(c.id)) + '</a></td>' + (g === 'mitre-attack-pattern' ? '<td>' + esc(c.tactic || '') + '</td>' : '<td class="small">' + esc((c.synonyms || []).join(', ')) + '</td>') + '<td class="intel-c">' + use[c.id].length + '</td><td class="small intel-desc">' + esc(String(c.description || '').slice(0, 160)) + (String(c.description || '').length > 160 ? '…' : '') + '</td><td><button class="intel-ibtn" data-act="cluster" data-id="' + esc(c.id) + '" title="View">' + ic('eye') + '</button></td></tr>';
        });
        h += '</tbody></table></div>';
      });
      return h;
    }
    function viewCluster() {
      var c = clusters[ui.cluster] || { id: ui.cluster, name: ui.cluster, galaxy: 'mitre-attack-pattern' };
      var h = '<h2 class="intel-h">' + esc(GALAXY_NAMES[c.galaxy] || c.galaxy) + ': ' + esc(clusterLabel(c.id)) + '</h2>';
      h += '<table class="intel-meta"><tbody>';
      h += '<tr><th>Cluster ID</th><td>' + esc(c.id) + '</td></tr><tr><th>Name</th><td>' + esc(c.name) + '</td></tr><tr><th>Parent Galaxy</th><td>' + esc(GALAXY_NAMES[c.galaxy] || c.galaxy) + '</td></tr>';
      h += '<tr><th>Tag</th><td class="intel-mono">misp-galaxy:' + esc(c.galaxy) + '="' + esc(c.galaxy === 'mitre-attack-pattern' ? c.name + ' - ' + c.id : c.name) + '"</td></tr>';
      if (c.tactic) h += '<tr><th>Tactic</th><td>' + esc(c.tactic) + '</td></tr>';
      if (c.description) h += '<tr><th>Description</th><td>' + esc(c.description) + '</td></tr>';
      Object.keys(c.meta || {}).forEach(function (k) { h += '<tr><th>' + esc(k) + '</th><td>' + esc([].concat(c.meta[k]).join(', ')) + '</td></tr>'; });
      if (c.synonyms && c.synonyms.length) h += '<tr><th>Synonyms</th><td>' + esc(c.synonyms.join(', ')) + '</td></tr>';
      h += '</tbody></table><h3 class="intel-sub">Events tagged with this cluster</h3><div class="intel-scroll"><table class="intel-table"><thead><tr><th>Event</th><th>Org</th><th>Date</th><th>Info</th><th>How it is used</th></tr></thead><tbody>';
      var n = 0;
      events().forEach(function (ev) {
        ev.galaxies.forEach(function (g) {
          if (g.cluster !== c.id) return;
          n++;
          h += '<tr class="intel-click" data-act="open" data-id="' + ev.id + '"><td><a href="#" data-act="open" data-id="' + ev.id + '">' + ev.id + '</a></td><td>' + esc(ev.orgc) + '</td><td class="intel-nowrap">' + esc(ev.date) + '</td><td>' + esc(ev.info) + '</td><td>' + esc(g.comment || '') + '</td></tr>';
        });
      });
      if (!n) h += '<tr><td colspan="5" class="intel-muted">No events.</td></tr>';
      return h + '</tbody></table></div>';
    }

    function feedState(f) {
      var s = st.feeds[f.id] || {};
      return { enabled: s.enabled != null ? s.enabled : !!f.enabled, fetched: s.fetched != null ? s.fetched : !!f.fetched, at: s.at || (f.fetched ? f.lastFetch || '' : '') };
    }
    function viewFeeds() {
      var feeds = scn.feeds || [];
      var h = '<h2 class="intel-h">Feeds</h2><p class="intel-muted small">Generate feed lookup caches or fetch feed data (enabled feeds only). Enable a feed, then fetch it to import its events. Preview shows what a feed holds without importing it.</p>';
      h += '<div class="intel-filterbar"><span class="intel-btngrp"><button class="intel-btn intel-btn-sm" data-act="nyi" data-what="Fetch and store all feed data">Fetch and store all feed data</button><button class="intel-btn intel-btn-sm" data-act="nyi" data-what="Cache all feeds">Cache all feeds</button><button class="intel-btn intel-btn-sm" data-act="nyi" data-what="Cache freetext/CSV feeds">Cache freetext/CSV feeds</button><button class="intel-btn intel-btn-sm" data-act="nyi" data-what="Cache MISP feeds">Cache MISP feeds</button></span></div>';
      h += pager(feeds.length);
      h += '<div class="intel-scroll"><table class="intel-table"><thead><tr><th>Id</th><th>Enabled</th><th>Name</th><th>Format</th><th>Provider</th><th>Input</th><th>URL</th><th>Tag</th><th>Events</th><th>Last fetch</th><th>Actions</th></tr></thead><tbody>';
      feeds.forEach(function (f, i) {
        var s = feedState(f);
        h += '<tr><td>' + (i + 1) + '</td><td class="intel-c"><input type="checkbox" data-act="feed-toggle" data-id="' + esc(f.id) + '"' + (s.enabled ? ' checked' : '') + ' aria-label="Enable feed"></td><td><strong>' + esc(f.name) + '</strong>' + (f.description ? '<div class="intel-muted small">' + esc(f.description) + '</div>' : '') + '</td><td>' + esc(f.format || 'misp') + '</td><td>' + esc(f.provider) + '</td><td>Network</td><td class="intel-mono small">' + esc(f.url || '') + '</td><td>' + (f.tag ? tagChip(f.tag) : '') + '</td><td class="intel-c">' + (f.events || []).length + '</td><td class="small">' + (ui.fetching === f.id ? 'Fetching…' : s.fetched ? esc(s.at || 'cached') : '<span class="intel-muted">Never</span>') + '</td>';
        h += '<td class="intel-nowrap"><button class="intel-btn intel-btn-sm intel-primary" data-act="feed-fetch" data-id="' + esc(f.id) + '"' + (ui.fetching ? ' disabled' : '') + ' title="Fetch all events">Fetch and store</button> <button class="intel-btn intel-btn-sm" data-act="feed-preview" data-id="' + esc(f.id) + '" title="Explore the events remotely">' + ic('eye') + ' Preview</button></td></tr>';
        if (ui.preview === f.id) {
          h += '<tr><td colspan="11"><div class="intel-preview"><strong>Preview of ' + esc(f.name) + '</strong>';
          (f.events || []).forEach(function (e) {
            var ne = L.normEvent(e, {});
            h += '<div class="small"><strong>' + esc(ne.info) + '</strong> (' + esc(ne.date) + ', ' + allAttrs(ne).length + ' attributes)</div><div class="intel-mono small">' + allAttrs(ne).slice(0, 12).map(function (a) { return esc(a.type + '  ' + a.value); }).join('<br>') + (allAttrs(ne).length > 12 ? '<br>…' : '') + '</div>';
          });
          h += '</div></td></tr>';
        }
      });
      if (!feeds.length) h += '<tr><td colspan="11" class="intel-muted">No feeds configured in this scenario.</td></tr>';
      return h + '</tbody></table></div>';
    }
    function viewWarn() {
      var lists = (scn.warninglists || []).concat(BUILTIN_WL);
      var h = '<h2 class="intel-h">Warninglists</h2><p class="intel-muted small">Values that are known to be benign or noisy. The platform flags any attribute that matches one, so analysts think twice before setting the IDS flag.</p>' + pager(lists.length);
      h += '<div class="intel-scroll"><table class="intel-table"><thead><tr><th>Id</th><th>Name</th><th>Type</th><th>Entries</th><th>Enabled</th></tr></thead><tbody>';
      lists.forEach(function (w, i) {
        h += '<tr><td>' + (i + 1) + '</td><td><details class="intel-wlbox"><summary><strong>' + esc(w.name) + '</strong></summary>' + (w.description ? '<p class="small">' + esc(w.description) + '</p>' : '') + '<pre class="intel-code">' + esc(w.values.join('\n')) + '</pre></details></td><td>' + esc(w.type) + '</td><td class="intel-c">' + w.values.length + '</td><td class="intel-c"><span class="intel-yes">' + ic('check') + '</span></td></tr>';
      });
      return h + '</tbody></table></div>';
    }

    function formData(form) {
      var o = {};
      Array.prototype.forEach.call(form.elements, function (el) {
        if (!el.name) return;
        o[el.name] = el.type === 'checkbox' ? el.checked : el.value;
      });
      return o;
    }
    function showErr(form, msg) { var e = form.querySelector('[data-err]'); if (e) e.textContent = msg; }
    function dateOk(d) { return !d || /^\d{4}-\d{2}-\d{2}$/.test(d); }
    function readEventForm(o) {
      return { info: String(o.info || '').trim(), date: String(o.date || '').trim(), distribution: +o.distribution, threat_level: +o.threat_level, analysis: +o.analysis };
    }
    function addAttr(ev, a) {
      var exists = allAttrs(ev).some(function (x) { return x.type === a.type && String(x.value).toLowerCase() === String(a.value).toLowerCase(); });
      if (exists) return false;
      a.uuid = uuidFrom(ev.uuid + '|' + a.type + '|' + a.value + '|' + Date.now() + '|' + Math.random());
      a.date = today();
      ev.attributes.push(a);
      return true;
    }

    host.onclick = function (e) {
      var el = e.target.closest ? e.target.closest('[data-act]') : null;
      if (!el || !host.contains(el)) return;
      var act = el.getAttribute('data-act');
      if (el.tagName === 'A' || el.tagName === 'BUTTON' || el.tagName === 'TR') e.preventDefault();
      var ev;
      switch (act) {
        case 'nyi': if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); toast((el.getAttribute('data-what') || 'This') + ': not used in this course.'); break;
        case 'noop': break;
        case 'nav': ui.view = el.getAttribute('data-v'); ui.panel = null; ui.hl = null; if (ui.view === 'galaxies') mark('galaxies'); draw(); window.scrollTo(0, 0); break;
        case 'open': ui.view = 'event'; ui.eid = +el.getAttribute('data-id'); ui.panel = null; ui.hl = null; ui.attrFilter = ''; mark('opened'); draw(); window.scrollTo(0, 0); break;
        case 'graph': ui.view = 'graph'; ui.panel = null; T.log('intel', 'correlation graph', 'event ' + ui.eid); draw(); window.scrollTo(0, 0); break;
        case 'toggle-rep': ui.hideRep = !ui.hideRep; draw(); break;
        case 'afilter': ui.attrFilter = el.getAttribute('data-f'); draw(); break;
        case 'lscope': ui.scope = el.getAttribute('data-f'); draw(); break;
        case 'lfilter': var lf = host.querySelector('[data-inp="list"]'); if (lf) { ui.list = lf.value; draw(); } break;
        case 'export-menu':
          if (ui.eid && getEv(ui.eid) && /^(event|export|graph)$/.test(ui.view)) { ui.view = 'export'; mark('export'); T.log('intel', 'export view', 'event ' + ui.eid); draw(); window.scrollTo(0, 0); }
          else { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); toast('Open an event first, then choose Download as... in its side menu.'); }
          break;
        case 'corr':
          var target = getEv(el.getAttribute('data-id'));
          if (!target) break;
          var val = el.getAttribute('data-val'), u = el.getAttribute('data-u');
          if (!u && val) { var m = allAttrs(target).filter(function (a) { return String(a.value).toLowerCase() === val.toLowerCase(); })[0]; u = m && m.uuid; }
          if (val) { mark('correlation'); T.log('intel', 'follow correlation', val + ' -> event ' + target.id); }
          ui.view = 'event'; ui.eid = target.id; ui.hl = u || null; ui.panel = null; ui.attrFilter = ''; draw(); break;
        case 'cluster': ui.view = 'cluster'; ui.cluster = el.getAttribute('data-id'); mark('galaxies'); draw(); window.scrollTo(0, 0); break;
        case 'panel': ui.panel = el.getAttribute('data-p') || null; ui.freerows = null; if (ui.panel && ui.view !== 'event') ui.view = 'event'; draw(); break;
        case 'export': ui.view = 'export'; mark('export'); T.log('intel', 'export view', 'event ' + ui.eid); draw(); window.scrollTo(0, 0); break;
        case 'exp': ui.exp = el.getAttribute('data-f'); mark('export_' + ui.exp); draw(); break;
        case 'idsonly': ui.idsOnly = el.checked; draw(); break;
        case 'sight':
          var uu = el.getAttribute('data-u'), ty = +el.getAttribute('data-t');
          (st.sightings[uu] = st.sightings[uu] || []).push({ type: ty, org: OWN_ORG, date: today(), source: 'analyst' });
          save(); mark('sighting');
          var sa = null;
          events().forEach(function (x) { allAttrs(x).forEach(function (a) { if (a.uuid === uu) sa = a; }); });
          T.log('intel', 'add sighting', SIGHT[ty] + ' on ' + (sa ? sa.type + ' ' + sa.value : uu));
          ui.msg = SIGHT[ty] + ' recorded' + (sa ? ' for ' + sa.value : '') + '.';
          ui.hl = uu; draw(); break;
        case 'ids':
          ev = ownEv(ui.eid); if (!ev) break;
          allAttrs(ev).forEach(function (a) { if (a.uuid === el.getAttribute('data-u')) { a.to_ids = el.checked; if (!a.to_ids) mark('idsoff'); T.log('intel', 'set to_ids', a.value + ' = ' + (a.to_ids ? 1 : 0)); } });
          touch(ev); save(); ui.hl = el.getAttribute('data-u'); draw(); break;
        case 'del-attr':
          ev = ownEv(ui.eid); if (!ev) break;
          ev.attributes = ev.attributes.filter(function (a) { return a.uuid !== el.getAttribute('data-u'); });
          touch(ev); save(); draw(); break;
        case 'rm-tag':
          ev = ownEv(ui.eid); if (!ev) break;
          ev.tags = ev.tags.filter(function (t) { return t !== el.getAttribute('data-t'); });
          touch(ev); save(); draw(); break;
        case 'rm-cluster':
          ev = ownEv(ui.eid); if (!ev) break;
          ev.galaxies = ev.galaxies.filter(function (g) { return g.cluster !== el.getAttribute('data-id'); });
          touch(ev); save(); draw(); break;
        case 'publish':
          ev = ownEv(ui.eid); if (!ev) break;
          ui.view = 'event';
          if (!allAttrs(ev).length) { ui.msg = 'Add at least one attribute before publishing.'; draw(); break; }
          if (!L.tlpOf(ev)) { ui.msg = 'Kestrel requires a TLP tag on every event before it is published.'; draw(); break; }
          ev.published = true; ev.publish_ts = new Date().toISOString();
          save(); mark('published'); T.log('intel', 'publish event', ev.id + ' ' + ev.info + ' (' + allAttrs(ev).filter(function (a) { return a.to_ids; }).length + ' IDS attributes)');
          ui.msg = 'Event ' + ev.id + ' published. Detection exports now include its ' + allAttrs(ev).filter(function (a) { return a.to_ids; }).length + ' attributes with the IDS flag.'; draw(); break;
        case 'del-event':
          ev = ownEv(ui.eid); if (!ev) break;
          if (!window.confirm('Delete event ' + ev.id + ' and all its attributes?')) break;
          st.events = st.events.filter(function (x) { return x !== ev; });
          save(); T.log('intel', 'delete event', ev.id + ' ' + ev.info); ui.view = 'events'; ui.msg = 'Event deleted.'; draw(); break;
        case 'free-cancel': ui.freerows = null; draw(); break;
        case 'feed-toggle':
          var f1 = (scn.feeds || []).filter(function (f) { return f.id === el.getAttribute('data-id'); })[0];
          var s1 = st.feeds[f1.id] = st.feeds[f1.id] || {};
          s1.enabled = el.checked; save(); T.log('intel', el.checked ? 'enable feed' : 'disable feed', f1.name); draw(); break;
        case 'feed-preview': ui.preview = ui.preview === el.getAttribute('data-id') ? null : el.getAttribute('data-id'); draw(); break;
        case 'feed-fetch':
          var f2 = (scn.feeds || []).filter(function (f) { return f.id === el.getAttribute('data-id'); })[0];
          if (!feedState(f2).enabled) { ui.msg = 'Enable "' + f2.name + '" before fetching it.'; draw(); break; }
          ui.fetching = f2.id; draw();
          setTimeout(function () {
            var s2 = st.feeds[f2.id] = st.feeds[f2.id] || {};
            s2.fetched = true; s2.enabled = true; s2.at = today() + ' ' + new Date().toTimeString().slice(0, 5);
            ui.fetching = null; save(); mark('feed');
            T.log('intel', 'fetch feed', f2.name + ' (' + (f2.events || []).length + ' events)');
            ui.msg = 'Fetched "' + f2.name + '": ' + (f2.events || []).length + ' event(s) stored. They now appear in the event list and take part in correlation.';
            if (host.isConnected !== false) draw();
          }, 900);
          break;
        case 'reset':
          if (!window.confirm('Remove your events, sightings and feed changes in this scenario?')) break;
          st.events = []; st.sightings = {}; st.feeds = {}; st.done = {}; save(); ui.view = 'events'; draw(); break;
      }
    };

    host.oninput = function (e) {
      var k = e.target.getAttribute && e.target.getAttribute('data-inp');
      if (k === 'list') { ui.list = e.target.value; var pos = e.target.selectionStart; draw(); var n = host.querySelector('[data-inp="list"]'); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch (x) {} } }
    };
    host.onchange = function (e) {
      var t = e.target, k = t.getAttribute && t.getAttribute('data-inp');
      if (k === 'attrFilter') { ui.attrFilter = t.value; draw(); }
      else if (k === 'attrType') {
        ui.attrType = t.value;
        var form = t.form, cat = form.querySelector('[name="category"]'), ids = form.querySelector('[name="to_ids"]'), val = form.querySelector('[name="value"]');
        cat.innerHTML = TYPES[t.value].cats.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
        ids.checked = TYPES[t.value].ids; val.placeholder = TYPES[t.value].help;
      } else if (t.hasAttribute && t.hasAttribute('data-free')) {
        var i = +t.getAttribute('data-free'), row = ui.freerows[i];
        var fm = t.form;
        ui.freerows.forEach(function (r, j) {
          if (!fm.querySelector('[name="cmt' + j + '"]')) return;
          r.comment = fm.querySelector('[name="cmt' + j + '"]').value;
          r.to_ids = fm.querySelector('[name="ids' + j + '"]').checked;
          r.skip = !fm.querySelector('[name="imp' + j + '"]').checked;
        });
        row.type = t.value; row.category = TYPES[t.value].cats[0]; row.to_ids = TYPES[t.value].ids; row.value = L.normalize(t.value, row.value);
        draw();
        ui.freerows.forEach(function (r, j) { var c = host.querySelector('[name="imp' + j + '"]'); if (c && r.skip) c.checked = false; });
      }
    };
    host.onsubmit = function (e) {
      var form = e.target, kind = form.getAttribute('data-form');
      if (!kind) return;
      e.preventDefault();
      var o = formData(form), ev;
      if (kind === 'add-event' || kind === 'edit-event') {
        var d = readEventForm(o);
        if (d.info.length < 5) return showErr(form, 'Write an event info line of at least a few words.');
        if (!dateOk(d.date) || !d.date) return showErr(form, 'Date must be YYYY-MM-DD.');
        if (kind === 'add-event') {
          var maxId = 0;
          events().forEach(function (x) { if (x.id > maxId) maxId = x.id; });
          var id = Math.max(maxId, st.nextId || 0) + 1;
          st.nextId = id;
          ev = L.normEvent({ id: id, info: d.info, date: d.date, distribution: d.distribution, threat_level: d.threat_level, analysis: d.analysis, org: OWN_ORG, orgc: OWN_ORG, published: false });
          ev.uuid = uuidFrom('student|' + sid + '|' + id + '|' + Date.now());
          ev.own = true;
          st.events.push(ev); save(); mark('created');
          T.log('intel', 'create event', id + ' ' + d.info);
          ui.view = 'event'; ui.eid = id; ui.panel = 'attr'; ui.msg = 'Event ' + id + ' created. Add attributes next.';
        } else {
          ev = ownEv(ui.eid); if (!ev) return;
          ev.info = d.info; ev.date = d.date; ev.distribution = d.distribution; ev.threat_level = d.threat_level; ev.analysis = d.analysis;
          touch(ev); save(); ui.panel = null;
          T.log('intel', 'edit event', ev.id + ' distribution=' + DIST[d.distribution]);
        }
        draw();
      } else if (kind === 'add-attr') {
        ev = ownEv(ui.eid); if (!ev) return;
        var type = o.type, vals = String(o.value || '').split(/\r?\n/).map(function (v) { return v.trim(); }).filter(Boolean);
        if (!vals.length) return showErr(form, 'Enter a value.');
        if (TYPES[type].cats.indexOf(o.category) < 0) return showErr(form, 'Category "' + o.category + '" is not allowed for type ' + type + '.');
        if (!dateOk(o.first_seen) || !dateOk(o.last_seen)) return showErr(form, 'First and last seen must be YYYY-MM-DD.');
        if (o.first_seen && o.last_seen && o.first_seen > o.last_seen) return showErr(form, 'Last seen is earlier than first seen.');
        var errs = [];
        vals.forEach(function (v) { var nv = L.normalize(type, v), er = L.validate(type, nv); if (er) errs.push(v + ': ' + er); });
        if (errs.length) return showErr(form, 'Not added. ' + errs.join(' '));
        var added = 0, dup = 0;
        vals.forEach(function (v) {
          var a = { type: type, category: o.category, value: L.normalize(type, v), to_ids: !!o.to_ids, comment: o.comment || '', first_seen: o.first_seen || '', last_seen: o.last_seen || '' };
          if (addAttr(ev, a)) { added++; T.log('intel', 'add attribute', type + ' ' + a.value + ' ids=' + (a.to_ids ? 1 : 0)); } else dup++;
        });
        touch(ev); save(); mark('attr');
        ui.msg = added + ' attribute(s) added' + (dup ? ', ' + dup + ' skipped because the event already has that value' : '') + '.';
        draw();
      } else if (kind === 'free-parse') {
        ui.freerows = L.freetext(o.text);
        if (!ui.freerows.length) { ui.msg = 'Nothing to import.'; ui.freerows = null; }
        draw();
      } else if (kind === 'free-save') {
        ev = ownEv(ui.eid); if (!ev) return;
        var bad = [], n = 0, dups = 0;
        ui.freerows.forEach(function (r, i) {
          if (!o['imp' + i]) return;
          var t2 = o['type' + i], cat2 = o['cat' + i];
          var v2 = L.normalize(t2, r.value), er2 = L.validate(t2, v2);
          if (er2) { bad.push(r.value + ': ' + er2); return; }
          if (TYPES[t2].cats.indexOf(cat2) < 0) cat2 = TYPES[t2].cats[0];
          if (addAttr(ev, { type: t2, category: cat2, value: v2, to_ids: !!o['ids' + i], comment: o['cmt' + i] || '' })) n++; else dups++;
        });
        if (bad.length) return showErr(form, 'Fix or untick these rows first: ' + bad.join(' | '));
        touch(ev); save(); mark('attr');
        T.log('intel', 'freetext import', n + ' attributes into event ' + ev.id);
        ui.freerows = null; ui.panel = null; ui.msg = n + ' attribute(s) imported' + (dups ? ', ' + dups + ' duplicate(s) skipped' : '') + '.';
        draw();
      } else if (kind === 'add-tag') {
        ev = ownEv(ui.eid); if (!ev || !o.tag) return;
        var low = o.tag.toLowerCase(), note = '';
        if (low.indexOf('tlp:') === 0) {
          var had = ev.tags.filter(function (t) { return t.toLowerCase().indexOf('tlp:') === 0; });
          if (had.length) note = ' TLP is exclusive: replaced ' + had.join(', ') + '.';
          ev.tags = ev.tags.filter(function (t) { return t.toLowerCase().indexOf('tlp:') !== 0; });
          mark('tlp');
        }
        var pref = o.tag.split('=')[0];
        if (/^admiralty-scale|^estimative-language|^workflow:state|^PAP:/i.test(pref)) {
          var px = /^PAP:/i.test(pref) ? 'pap:' : pref.toLowerCase();
          ev.tags = ev.tags.filter(function (t) { var tp = t.split('=')[0].toLowerCase(); return px === 'pap:' ? tp.indexOf('pap:') !== 0 : tp !== px; });
        }
        if (ev.tags.indexOf(o.tag) < 0) ev.tags.push(o.tag);
        touch(ev); save(); T.log('intel', 'add tag', ev.id + ' ' + o.tag);
        ui.msg = 'Tag ' + o.tag + ' added.' + note; draw();
      } else if (kind === 'add-cluster') {
        ev = ownEv(ui.eid); if (!ev) return;
        var cid = o.cluster;
        var tid = String(o.tid || '').trim().toUpperCase();
        if (tid) {
          if (!/^T\d{4}(\.\d{3})?$/.test(tid)) return showErr(form, 'ATT&CK IDs look like T1053 or T1053.005.');
          cid = tid;
          if (!clusters[cid]) clusters[cid] = { id: cid, galaxy: 'mitre-attack-pattern', name: '(name not in this instance\'s galaxy)' };
        }
        if (!cid) return showErr(form, 'Choose a cluster or type an ATT&CK ID.');
        if (ev.galaxies.some(function (g) { return g.cluster === cid; })) return showErr(form, 'That cluster is already attached.');
        ev.galaxies.push({ cluster: cid, comment: String(o.comment || '').trim() });
        touch(ev); save(); mark('cluster'); T.log('intel', 'attach cluster', ev.id + ' ' + cid);
        ui.msg = 'Attached ' + clusterLabel(cid) + '.'; draw();
      } else if (kind === 'search') {
        ui.q = o.q; doSearch(o.q); draw();
      }
    };

    draw();
  }

  T.register({
    id: 'intel',
    name: 'Kestrel Threat Intel Platform',
    category: 'Threat intelligence',
    description: 'Events, attributes, tags, galaxies, correlations, sightings, feeds, and MISP JSON, STIX 2.1 and CSV exports.',
    render: render
  });
})();
