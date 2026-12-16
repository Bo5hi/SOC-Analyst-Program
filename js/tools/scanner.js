(function () {
  var SE = (function () {
    var POLICIES = [
      { id: 'discovery', name: 'Host discovery', creds: false, desc: 'Finds live hosts and open ports and identifies services and operating systems. No vulnerability tests are run.' },
      { id: 'full', name: 'Full and fast (non-credentialed)', creds: false, desc: 'Port scan, service detection and every remote vulnerability test that is safe for production. It sees only what the network exposes: banners, protocol behavior and remote checks.' },
      { id: 'full-cred', name: 'Full and fast (credentialed)', creds: true, desc: 'Everything in the non-credentialed scan plus local security checks: the scanner logs in over SSH or SMB and reads installed packages, registry keys and file versions. A banner check is dropped when a local check proves the installed package is fixed.' },
      { id: 'webapp', name: 'Web application tests', creds: false, desc: 'Crawls the web services on the targets and runs web application checks: forms, cookies, headers, directory listings and known JavaScript library versions.' }
    ];
    var ALIVE = { 'default': 'ICMP and TCP-ACK ping', consider: 'Consider alive (no ping)' };

    function ipToInt(s) {
      var p = String(s).trim().split('.');
      if (p.length !== 4) return null;
      var n = 0;
      for (var i = 0; i < 4; i++) {
        if (!/^\d{1,3}$/.test(p[i]) || +p[i] > 255) return null;
        n = n * 256 + (+p[i]);
      }
      return n;
    }
    function parseEntry(e) {
      e = String(e || '').trim();
      if (!e) return null;
      var m = e.match(/^([\d.]+)\/(\d{1,2})$/);
      if (m) {
        var b = ipToInt(m[1]), bits = +m[2];
        if (b == null || bits > 32) return { error: e };
        var size = Math.pow(2, 32 - bits), lo = Math.floor(b / size) * size;
        return { lo: lo, hi: lo + size - 1, text: e };
      }
      m = e.match(/^([\d.]+)-(\d{1,3})$/);
      if (m) {
        var a = ipToInt(m[1]);
        if (a == null) return { error: e };
        var hi = a - (a % 256) + (+m[2]);
        if (+m[2] > 255 || hi < a) return { error: e };
        return { lo: a, hi: hi, text: e };
      }
      var one = ipToInt(e);
      if (one == null) return { error: e };
      return { lo: one, hi: one, text: e };
    }
    function parseTargets(str) {
      var out = { ranges: [], errors: [] };
      String(str || '').split(/[\s,;]+/).forEach(function (e) {
        var r = parseEntry(e);
        if (!r) return;
        if (r.error) out.errors.push(r.error); else out.ranges.push(r);
      });
      return out;
    }
    function inRanges(ip, ranges) {
      var n = ipToInt(ip);
      return ranges.some(function (r) { return n >= r.lo && n <= r.hi; });
    }
    function countAddrs(ranges, excl) {
      var total = 0, ex = 0;
      ranges.forEach(function (r) { total += r.hi - r.lo + 1; });
      excl.forEach(function (x) {
        ranges.forEach(function (r) {
          var lo = Math.max(r.lo, x.lo), hi = Math.min(r.hi, x.hi);
          if (hi >= lo) ex += hi - lo + 1;
        });
      });
      return { total: total, excluded: ex, scanned: Math.max(0, total - ex) };
    }
    function severityOf(cvss) { return cvss >= 9 ? 'Critical' : cvss >= 7 ? 'High' : cvss >= 4 ? 'Medium' : cvss > 0 ? 'Low' : 'Log'; }
    function keyOf(r) { return r.host + '|' + r.oid + '|' + r.port; }
    function policy(id) { return POLICIES.filter(function (p) { return p.id === id; })[0] || POLICIES[1]; }

    function duration(pol, n) {
      var per = { discovery: 7.5, full: 9, 'full-cred': 19, webapp: 14 }[pol] || 9;
      return Math.round(4 + per * Math.max(1, n));
    }

    function autoOid(scen, name, fallback) {
      var f = (scen.findings || []).filter(function (x) { return x.name === name; })[0];
      return f ? f.oid : fallback;
    }

    function hostLogs(scen, h, pol, loginOk, triedTypes) {
      var sc = scen.scanner || { ip: '10.20.5.40' };
      var out = [];
      var L = function (name, fallback, result, port, qod) {
        out.push({ host: h.ip, port: port || 'general/tcp', oid: autoOid(scen, name, fallback), name: name, cvss: 0, qod: qod || 80, solutionType: '', family: 'Product detection', method: 'log', summary: '', result: result, solution: '', cves: [] });
      };
      if (!h.ports || !h.ports.length) {
        L('Host Alive With No Open Ports', '1.3.6.1.4.1.25623.1.0.990009', 'The host was treated as alive, but no TCP port answered. All 65535 ports are filtered from ' + sc.ip + '.', 'general/tcp', 80);
        return out;
      }
      L('OS Detection Consolidation and Reporting', '1.3.6.1.4.1.25623.1.0.990001', 'Best matching OS: ' + h.os);
      L('Services', '1.3.6.1.4.1.25623.1.0.990002', 'Open ports and services: ' + h.ports.map(function (p) { return p[0] + '/' + p[1] + ' ' + p[2] + (p[3] ? ' (' + p[3] + ')' : ''); }).join('; '));
      if (pol === 'discovery') return out;
      L('Traceroute', '1.3.6.1.4.1.25623.1.0.990003', 'Network route from scanner (' + sc.ip + ') to target (' + h.ip + '): ' + sc.ip + '; ' + h.ip);
      if (pol === 'full-cred') {
        if (loginOk) L(h.family === 'windows' ? 'Authenticated Scan / LSC Info Consolidation (Windows SMB Login)' : 'Authenticated Scan / LSC Info Consolidation (Linux/Unix SSH Login)', h.family === 'windows' ? '1.3.6.1.4.1.25623.1.0.990005' : '1.3.6.1.4.1.25623.1.0.990004', 'Login as svc_scan succeeded; local security checks enabled.');
        else if (triedTypes) L(h.family === 'windows' ? 'SMB Login Failed For Authenticated Checks' : 'SSH Login Failed For Authenticated Checks', h.family === 'windows' ? '1.3.6.1.4.1.25623.1.0.990007' : '1.3.6.1.4.1.25623.1.0.990006', 'It was not possible to log in with the provided credentials. Hence authenticated checks are not enabled.');
      }
      return out;
    }

    function credTypeFor(h) { return h.family === 'windows' ? 'smb' : h.family === 'linux' ? 'ssh' : null; }

    function runScan(scen, cfg) {
      var pol = cfg.policy;
      var tg = parseTargets(cfg.targets);
      var ex = parseTargets((cfg.exclusions || []).join(','));
      var addr = countAddrs(tg.ranges, ex.ranges);
      var start = cfg.start || scen.clock || '';
      var day = String(start).slice(0, 10);
      var credTypes = {};
      (cfg.creds || []).forEach(function (id) { var c = (scen.credentials || []).filter(function (x) { return x.id === id; })[0]; if (c) credTypes[c.type] = true; });
      var res = { hosts: [], results: [], warnings: [], log: [], addresses: addr, targetErrors: tg.errors.concat(ex.errors) };
      var inTarget = (scen.hosts || []).filter(function (h) { return inRanges(h.ip, tg.ranges) && !inRanges(h.ip, ex.ranges); });
      var alive = inTarget.filter(function (h) { return h.alive === true || (h.alive === 'noping' && cfg.alive === 'consider'); });
      res.log.push('Target: ' + addr.total + ' addresses, ' + addr.excluded + ' excluded, ' + addr.scanned + ' to scan.');
      res.log.push('Alive test (' + (ALIVE[cfg.alive] || ALIVE['default']) + '): ' + alive.length + ' hosts up.');
      alive.forEach(function (h) {
        var type = credTypeFor(h);
        var tried = pol === 'full-cred' && type && credTypes[type];
        var loginOk = !!(tried && !h.loginFail);
        var auth = pol !== 'full-cred' ? 'n/a' : !type ? 'not supported' : !tried ? 'no credential' : loginOk ? 'success' : 'failure';
        var own = (scen.findings || []).filter(function (f) {
          if (f.host !== h.ip) return false;
          if (f.since && day < f.since) return false;
          if (f.until && day >= f.until) return false;
          return true;
        });
        var picked;
        if (pol === 'discovery') picked = [];
        else if (pol === 'webapp') picked = own.filter(function (f) { return f.scans.indexOf('webapp') >= 0; });
        else if (pol === 'full-cred' && loginOk) picked = own.filter(function (f) { return f.scans.indexOf('full-cred') >= 0; });
        else if (pol === 'full-cred') picked = own.filter(function (f) { return f.scans.indexOf('full') >= 0 || (tried && f.scans.indexOf('cred-fail') >= 0); });
        else picked = own.filter(function (f) { return f.scans.indexOf('full') >= 0; });
        var rows = picked.map(function (f) {
          var credUsed = pol === 'full-cred' && loginOk && f.cred;
          var r = {
            host: f.host, port: f.port, oid: f.oid, name: f.name, cvss: credUsed && f.cred.cvss != null ? f.cred.cvss : f.cvss,
            qod: credUsed && f.cred.qod != null ? f.cred.qod : f.qod, solutionType: f.solutionType || '', family: f.family || '',
            method: credUsed && f.credMethod ? f.credMethod : (f.method || ''), summary: f.summary || '', insight: f.insight || '',
            result: credUsed && f.cred.result ? f.cred.result : (f.result || ''), solution: f.solution || '', cves: f.cves || [], refs: f.refs || [], vector: f.vector || ''
          };
          return r;
        });
        var hasExplicitLogs = own.some(function (f) { return f.cvss === 0 && f.name === 'Services'; });
        if (pol === 'discovery' || (pol !== 'webapp' && !hasExplicitLogs)) rows = hostLogs(scen, h, pol, loginOk, tried).concat(rows);
        if (h.fragile && pol !== 'discovery') {
          res.warnings.push(h.ip + (h.name ? ' (' + h.name + ')' : '') + ': ' + h.fragile);
          rows.push({ host: h.ip, port: 'general/tcp', oid: '1.3.6.1.4.1.25623.1.0.990008', name: 'Host Stopped Responding During Scan', cvss: 0, qod: 80, solutionType: '', family: 'General', method: 'log', summary: 'The target stopped answering while vulnerability tests were running.', result: h.fragile, solution: 'Find the owner. Fragile and OT devices belong on the exclusion list and are assessed passively or from vendor information.', cves: [], refs: [] });
        }
        rows.forEach(function (r) { r.hostname = h.name || ''; r.severity = severityOf(r.cvss); r.key = keyOf(r); });
        res.results = res.results.concat(rows);
        res.hosts.push({ ip: h.ip, name: h.name || '', os: h.os, family: h.family, ports: h.ports || [], auth: auth });
      });
      if (pol === 'webapp') res.log.push('Web services crawled on ' + alive.filter(function (h) { return (h.ports || []).some(function (p) { return /http/.test(p[2]); }); }).length + ' hosts.');
      if (inTarget.some(function (h) { return h.alive === 'noping'; }) && cfg.alive !== 'consider') res.log.push('Some addresses did not answer the alive test. Hosts that block ping are only found with "Consider alive".');
      res.results.sort(function (a, b) { return b.cvss - a.cvss || ipToInt(a.host) - ipToInt(b.host) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0); });
      return res;
    }

    function delta(a, b) {
      var A = {}, B = {}, out = [];
      a.results.forEach(function (r) { A[r.key] = r; });
      b.results.forEach(function (r) { B[r.key] = r; });
      Object.keys(A).forEach(function (k) {
        if (!B[k]) out.push({ status: 'Gone', r: A[k] });
        else if (A[k].cvss !== B[k].cvss || A[k].qod !== B[k].qod || A[k].result !== B[k].result) out.push({ status: 'Changed', r: B[k], old: A[k] });
        else out.push({ status: 'Same', r: B[k] });
      });
      Object.keys(B).forEach(function (k) { if (!A[k]) out.push({ status: 'New', r: B[k] }); });
      var order = { New: 0, Changed: 1, Gone: 2, Same: 3 };
      out.sort(function (x, y) { return order[x.status] - order[y.status] || y.r.cvss - x.r.cvss || (x.r.host < y.r.host ? -1 : 1); });
      return out;
    }

    function counts(results, fps) {
      var c = { Critical: 0, High: 0, Medium: 0, Low: 0, Log: 0, FP: 0, total: results.length };
      results.forEach(function (r) { if (fps && isFP(fps, r)) c.FP++; else c[r.severity]++; });
      return c;
    }
    function isFP(fps, r) { return !!(fps && (fps[r.key] || fps['*|' + r.oid])); }

    return { POLICIES: POLICIES, ALIVE: ALIVE, ipToInt: ipToInt, parseTargets: parseTargets, inRanges: inRanges, countAddrs: countAddrs, severityOf: severityOf, keyOf: keyOf, policy: policy, duration: duration, runScan: runScan, delta: delta, counts: counts, isFP: isFP };
  })();

  if (typeof module !== 'undefined' && module.exports) module.exports = SE;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;

  var T = window.SOC_TOOLS, esc = T.esc;
  var SEVS = ['Critical', 'High', 'Medium', 'Low', 'Log'];
  var SEVN = { Critical: 'Critical', High: 'High', Medium: 'Medium', Low: 'Low', Log: 'Info', FP: 'False positive' };
  var TPL = { discovery: 'Host Discovery', full: 'Basic Network Scan', 'full-cred': 'Credentialed Patch Audit', webapp: 'Web Application Tests' };
  var TEMPLATES = [
    { sec: 'Discovery', items: [['Host Discovery', 'discovery', 'Find live hosts and the ports they have open.']] },
    { sec: 'Vulnerabilities', items: [['Basic Network Scan', 'full', 'Full scan of any host with the recommended settings.'], ['Advanced Scan', '', 'Build a scan from scratch without recommendations.'], ['Advanced Dynamic Scan', '', 'Pick plugins with dynamic filters.'], ['Malware Scan', '', 'Look for malware on Windows and Unix hosts.'], ['Mobile Device Scan', '', 'Assess phones through a mail server or MDM.'], ['Web Application Tests', 'webapp', 'Look for known and unknown web flaws.'], ['Credentialed Patch Audit', 'full-cred', 'Log in to hosts and list missing updates.']] },
    { sec: 'Compliance', items: [['Audit Cloud Infrastructure', '', 'Audit cloud service settings.'], ['Policy Compliance Auditing', '', 'Audit settings against a known baseline.'], ['SCAP and OVAL Auditing', '', 'Audit hosts with SCAP and OVAL content.']] }
  ];
  var ICON = {
    logo: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2l9 5v10l-9 5-9-5V7z" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 9l4 3-4 3M13 15h4" fill="none" stroke="currentColor" stroke-width="2"/></svg>',
    folder: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M1 3.5h5l1.4 1.8H15V13H1z" fill="currentColor"/></svg>',
    trash: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 4.5h9l-.8 10h-7.4zM2 2.5h12V4H2zM6 1h4v1.5H6z" fill="currentColor"/></svg>',
    policy: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 1h7l3 3v11H3z" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5 7.5h6M5 10.5h6" stroke="currentColor" stroke-width="1.3"/></svg>',
    rules: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.4"/><circle cx="5" cy="4" r="1.8" fill="currentColor"/><circle cx="10" cy="8" r="1.8" fill="currentColor"/><circle cx="7" cy="12" r="1.8" fill="currentColor"/></svg>',
    gear: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="2.4" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 1v2.2M8 12.8V15M1 8h2.2M12.8 8H15M3 3l1.6 1.6M11.4 11.4L13 13M3 13l1.6-1.6M11.4 4.6L13 3" stroke="currentColor" stroke-width="1.5"/></svg>',
    bell: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5a4 4 0 0 0-4 4V9L2.5 11.5h11L12 9V5.5a4 4 0 0 0-4-4zM6.3 13a1.8 1.8 0 0 0 3.4 0z" fill="currentColor"/></svg>',
    user: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="5" r="3" fill="currentColor"/><path d="M2 15a6 6 0 0 1 12 0z" fill="currentColor"/></svg>',
    search: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="6.8" cy="6.8" r="4.6" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.3 10.3L14.5 14.5" stroke="currentColor" stroke-width="1.8"/></svg>',
    check: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M4.6 8.2l2.3 2.3 4.5-4.6" fill="none" stroke="#fff" stroke-width="1.8"/></svg>',
    play: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4.5 2.5v11l9-5.5z" fill="currentColor"/></svg>',
    x: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 3.5l9 9M12.5 3.5l-9 9" stroke="currentColor" stroke-width="1.8"/></svg>',
    chev: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M10 3L5 8l5 5" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>',
    caret: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>',
    filter: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M1.5 2.5h13L9.5 8.5v5l-3-1.5V8.5z" fill="currentColor"/></svg>',
    plus: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.5v11M2.5 8h11" stroke="currentColor" stroke-width="2"/></svg>',
    host: '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="1.5" y="2" width="13" height="9" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5 14h6M8 11v3" stroke="currentColor" stroke-width="1.4"/></svg>',
    tpl: '<svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" fill="none" stroke="currentColor" stroke-width="2"/><path d="M10 16h12M16 10v12" stroke="currentColor" stroke-width="2"/></svg>',
    tplOn: '<svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="14.5" cy="14.5" r="5.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M18.5 18.5l5 5" stroke="currentColor" stroke-width="2.4"/></svg>'
  };

  function addMin(iso, min) { var d = new Date(Date.parse(iso) + min * 60000); return d.toISOString().replace(/\.\d{3}Z$/, 'Z'); }
  function fmtTime(iso) { return iso ? String(iso).replace('T', ' ').replace(/:\d\dZ$/, ' UTC').replace('Z', ' UTC') : ''; }
  function elapsed(a, b) {
    var m = Math.round((Date.parse(b) - Date.parse(a)) / 60000);
    if (isNaN(m)) return '';
    return m >= 60 ? Math.floor(m / 60) + ' hr ' + (m % 60) + ' min' : m + ' minutes';
  }
  function sevPill(sev, fp) {
    if (fp) return '<span class="scn-pill scn-pill-fp">False pos.</span>';
    return '<span class="scn-pill scn-pill-' + sev.toLowerCase() + '">' + SEVN[sev] + '</span>';
  }
  function sevBadge(sev, cvss, fp) {
    if (fp) return '<span class="scn-pill scn-pill-fp">False pos.</span>';
    return '<span class="scn-pill scn-pill-' + sev.toLowerCase() + '">' + (sev === 'Log' ? 'Info' : cvss.toFixed(1) + ' ' + sev) + '</span>';
  }
  function sevBar(c) {
    var segs = SEVS.filter(function (k) { return c[k] > 0; });
    if (!segs.length) return '<div class="scn-sbar scn-sbar-empty">0</div>';
    return '<div class="scn-sbar" title="' + SEVS.map(function (k) { return SEVN[k] + ' ' + c[k]; }).join(', ') + '">' + segs.map(function (k) { return '<span class="scn-sb scn-sb-' + k.toLowerCase() + '" style="flex-grow:' + c[k] + '">' + c[k] + '</span>'; }).join('') + '</div>';
  }
  function donut(c) {
    var total = SEVS.reduce(function (a, k) { return a + c[k]; }, 0);
    var R = 15.915, off = 25, svg = '<svg viewBox="0 0 42 42" class="scn-donut" aria-hidden="true"><circle cx="21" cy="21" r="' + R + '" fill="none" stroke="#e3e7ec" stroke-width="6"/>';
    if (total) SEVS.forEach(function (k) {
      if (!c[k]) return;
      var pct = c[k] / total * 100;
      svg += '<circle class="scn-dn-' + k.toLowerCase() + '" cx="21" cy="21" r="' + R + '" fill="none" stroke-width="6" stroke-dasharray="' + pct.toFixed(3) + ' ' + (100 - pct).toFixed(3) + '" stroke-dashoffset="' + off.toFixed(3) + '"/>';
      off -= pct;
    });
    svg += '</svg>';
    return '<div class="scn-donutwrap">' + svg + '<ul class="scn-legend">' + SEVS.map(function (k) { return '<li><span class="scn-lg scn-lg-' + k.toLowerCase() + '"></span>' + SEVN[k] + '<b>' + c[k] + '</b></li>'; }).join('') + (c.FP ? '<li><span class="scn-lg scn-lg-fp"></span>False positive<b>' + c.FP + '</b></li>' : '') + '</ul></div>';
  }
  function qodText(q) {
    if (q >= 99) return 'Confirmed by an exploit or a vulnerable response';
    if (q >= 98) return 'Remote application or protocol check';
    if (q >= 97) return 'Local package or registry check (authenticated)';
    if (q >= 95) return 'Active remote check';
    if (q >= 80) return 'Version taken from a banner, header or file version; may miss distribution backports';
    if (q >= 70) return 'Remote analysis';
    return 'Unreliable detection; hidden by the default filter (minimum QoD 70)';
  }
  function kv(rows) {
    return '<dl class="scn-dl">' + rows.filter(function (r) { return r && r[1] !== '' && r[1] != null; }).map(function (r) { return '<dt>' + esc(r[0]) + ':</dt><dd>' + r[1] + '</dd>'; }).join('') + '</dl>';
  }
  function box(title, inner) { return '<div class="scn-box"><div class="scn-boxh">' + esc(title) + '</div><div class="scn-boxb">' + inner + '</div></div>'; }

  function render(host, params) {
    var scen = params.scenario || '';
    if (!scen) return start();
    host.innerHTML = '<div class="notice">Connecting to the scanner...</div>';
    T.loadData('scanner', scen).then(app, function (e) {
      host.innerHTML = '<div class="notice">Could not load scenario "' + esc(scen) + '": ' + esc(e.message) + '. <a href="' + esc(T.href('scanner', { back: params.back })) + '">See all scenarios</a></div>';
    });

    function start() {
      host.innerHTML = '<div class="scn-app"><div class="scn-console"><header class="scn-hdr"><div class="scn-logo">' + ICON.logo + '<span>Kestrel Scanner</span></div><nav class="scn-hnav"><span class="scn-hnav-on">Scans</span></nav></header><div class="scn-startpage"><h1>Choose a scanner scenario</h1><p>Each scenario is a different Kestrel network with its own scan history. The console follows the layout of a commercial network vulnerability scanner: My Scans, scan templates, Hosts, Vulnerabilities, Remediations and History tabs, plugin details and plugin rules.</p><div class="scn-startgrid"><div class="scn-muted">Loading scenarios...</div></div></div></div></div>';
      T.loadCatalog('scanner').then(function (cat) {
        var box2 = host.querySelector('.scn-startgrid');
        if (!box2) return;
        box2.innerHTML = cat.length ? cat.map(function (c) {
          return '<a class="scn-startcard" href="' + esc(T.href('scanner', { scenario: c.id, back: params.back })) + '"><span class="scn-startwk">' + esc(c.week ? 'Week ' + c.week : 'Practice') + '</span><strong>' + esc(c.title) + '</strong><span>' + esc(c.summary || '') + '</span></a>';
        }).join('') : '<p class="scn-muted">No scenarios are installed.</p>';
      });
    }

    function app(S) {
      var st = T.state('scanner', scen);
      if (!st.scans) st.scans = [];
      if (!st.fps) st.fps = {};
      if (!st.exclusions) st.exclusions = (S.exclusions || []).map(function (x) { return { target: x.target, reason: x.reason }; });
      if (!st.groups) st.groups = [];
      var page = 'list', folder = 'my', cur = null, tab = 'hosts', hostSel = '', vulnSel = null, filterOpen = false, setTab = 'about', polOpen = null;
      var running = null, cache = {}, seenIdx = null, toastTimer = null;
      var rv = { q: '', sev: { Critical: true, High: true, Medium: true, Low: true, Log: true, FP: true }, host: '', minQod: 70, sort: 'sev', dir: 1 };
      var hv = { q: '' }, lv = { q: '' };
      var cv = { a: null, b: null, show: { New: true, Changed: true, Gone: true, Same: false }, sort: 'status', open: null };
      var nf = null, tplTab = 'scanner';
      var scannerName = (S.scanner && S.scanner.name) || 'KST-VSCAN-01', scannerIp = (S.scanner && S.scanner.ip) || '';

      function allScans() {
        return (S.history || []).map(function (h) { var o = JSON.parse(JSON.stringify(h)); o.builtin = true; return o; }).concat(st.scans);
      }
      function byStart() { return allScans().slice().sort(function (a, b) { return a.start < b.start ? -1 : a.start > b.start ? 1 : 0; }); }
      function scanById(id) { return allScans().filter(function (s) { return s.id === id; })[0]; }
      function results(s) {
        if (!s) return null;
        if (!cache[s.id]) cache[s.id] = SE.runScan(S, s);
        return cache[s.id];
      }
      function groupsAll() { return (S.groups || []).concat(st.groups); }
      function save() { T.saveState(); }
      function fps() { return st.fps; }
      function seenIndex() {
        if (seenIdx) return seenIdx;
        var idx = {};
        byStart().forEach(function (s) {
          results(s).results.forEach(function (r) {
            var e = idx[r.key] || (idx[r.key] = { first: s, last: s, n: 0 });
            e.last = s; e.n++;
          });
        });
        return (seenIdx = idx);
      }

      var html = '<div class="scn-app"><div class="scn-brief">';
      html += S.intro ? '<details><summary>Scenario brief: ' + esc(S.title) + '</summary>' + S.intro.split(/\n\n/).map(function (p) { return '<p>' + esc(p) + '</p>'; }).join('') + '</details>' : '<strong>' + esc(S.title) + '</strong>';
      html += '<a class="scn-allscen" href="' + esc(T.href('scanner', { back: params.back })) + '">All scenarios</a></div>';
      html += '<div class="scn-console"><header class="scn-hdr"><div class="scn-logo">' + ICON.logo + '<span>Kestrel Scanner</span></div><nav class="scn-hnav"><button type="button" data-top="scans">Scans</button><button type="button" data-top="settings">Settings</button></nav>';
      html += '<div class="scn-hright"><span class="scn-hmeta">' + esc(scannerName) + ' &middot; UTC</span><button type="button" class="scn-hicon" data-nu="Notifications" title="Notifications" aria-label="Notifications">' + ICON.bell + '</button><button type="button" class="scn-huser" data-nu="Account menu" aria-label="Account menu">' + ICON.user + '<span>analyst</span></button></div></header>';
      html += '<div class="scn-shell"><aside class="scn-side"></aside><section class="scn-main"></section></div><div class="scn-toast" role="status" hidden></div></div></div>';
      host.innerHTML = html;
      var side = host.querySelector('.scn-side'), main = host.querySelector('.scn-main'), toastEl = host.querySelector('.scn-toast');
      var body = main;

      function toast(text) {
        toastEl.textContent = text; toastEl.hidden = false;
        clearTimeout(toastTimer); toastTimer = setTimeout(function () { toastEl.hidden = true; }, 2600);
      }
      function inSettings() { return page === 'settings'; }

      function draw() {
        Array.prototype.forEach.call(host.querySelectorAll('.scn-hnav button'), function (b) { b.classList.toggle('scn-hnav-on', (b.getAttribute('data-top') === 'settings') === inSettings()); });
        drawSide();
        if (page === 'scan') drawScan();
        else if (page === 'report') drawReport();
        else if (page === 'templates') drawTemplates();
        else if (page === 'newscan') drawNewScan();
        else if (page === 'policies') drawPolicies();
        else if (page === 'rules') drawRules();
        else if (page === 'settings') drawSettings();
        else drawList();
      }

      function sItem(key, label, icon, n, on) {
        return '<button type="button" class="scn-sitem' + (on ? ' scn-sitem-on' : '') + '" data-side="' + key + '">' + icon + '<span>' + esc(label) + '</span>' + (n != null ? '<span class="scn-sn">' + n + '</span>' : '') + '</button>';
      }
      function drawSide() {
        var h = '';
        if (inSettings()) {
          h += '<div class="scn-shead">Settings</div>' + [['about', 'About'], ['groups', 'Target Groups'], ['credentials', 'Credentials'], ['exclusions', 'Exclusions'], ['nu:Advanced', 'Advanced'], ['nu:Proxy Server', 'Proxy Server'], ['nu:SMTP Server', 'SMTP Server']].map(function (x) { return sItem(x[0], x[1], ICON.gear, null, setTab === x[0]); }).join('');
          h += '<div class="scn-shead">Accounts</div>' + sItem('nu:My Account', 'My Account', ICON.user, null, false) + sItem('nu:Users', 'Users', ICON.user, null, false);
        } else {
          var fOn = page === 'list' || page === 'scan' || page === 'report' || page === 'templates' || page === 'newscan';
          h += '<div class="scn-shead">Folders</div>' + sItem('my', 'My Scans', ICON.folder, allScans().length, fOn && folder === 'my') + sItem('all', 'All Scans', ICON.folder, null, fOn && folder === 'all') + sItem('trash', 'Trash', ICON.trash, null, page === 'list' && folder === 'trash');
          h += '<div class="scn-shead">Resources</div>' + sItem('policies', 'Policies', ICON.policy, null, page === 'policies') + sItem('rules', 'Plugin Rules', ICON.rules, Object.keys(st.fps).length || null, page === 'rules');
        }
        h += '<div class="scn-snews"><div class="scn-snewsh">Scanner</div><div>' + esc(scannerName) + (scannerIp ? ' (' + esc(scannerIp) + ')' : '') + '</div><div>Lab clock ' + esc(fmtTime(S.clock || '').slice(0, 10)) + '</div><div>All times UTC</div></div>';
        side.innerHTML = h;
      }

      function pageHead(title, actions) {
        return '<div class="scn-phead"><h1>' + title + '</h1>' + (actions ? '<div class="scn-pact">' + actions + '</div>' : '') + '</div>';
      }
      function nuBtn(label, extra) { return '<button type="button" class="scn-btn" data-nu="' + esc(label) + '">' + esc(label) + (extra || '') + '</button>'; }
      function backLink(key, label) { return '<button type="button" class="scn-back" data-back="' + key + '">' + ICON.chev + esc(label) + '</button>'; }

      function drawList() {
        var title = folder === 'all' ? 'All Scans' : folder === 'trash' ? 'Trash' : 'My Scans';
        var h = pageHead(esc(title), folder === 'trash' ? '' : nuBtn('Import') + nuBtn('New Folder') + '<button type="button" class="scn-btn scn-btn-pri" data-act="newscan">' + ICON.plus + 'New Scan</button>');
        if (folder === 'trash') { body.innerHTML = h + '<div class="scn-empty">This folder is empty. Scans you delete in this course are removed at once.</div>'; return; }
        if (running) h += '<div class="scn-running"></div>';
        var q = lv.q.toLowerCase().trim();
        var list = allScans().slice().reverse().filter(function (s) { return !q || s.name.toLowerCase().indexOf(q) >= 0; });
        h += '<div class="scn-tools"><div class="scn-search">' + ICON.search + '<input type="text" class="scn-l-q" placeholder="Search Scans" value="' + esc(lv.q) + '" spellcheck="false" aria-label="Search Scans"></div><span class="scn-count">' + list.length + ' Scan' + (list.length === 1 ? '' : 's') + '</span></div>';
        h += '<div class="scn-tw"><table class="scn-tbl scn-scanlist"><thead><tr><th>Name</th><th>Schedule</th><th>Last Modified</th><th class="scn-ract"></th></tr></thead><tbody>';
        list.forEach(function (s) {
          var g = groupsAll().filter(function (x) { return x.id === s.group; })[0];
          h += '<tr class="scn-click" data-openscan="' + esc(s.id) + '" tabindex="0"><td><div class="scn-sname">' + esc(s.name) + '</div><div class="scn-ssub">' + esc(SE.policy(s.policy).name) + ' &middot; ' + esc(g ? g.name : s.targets) + '</div></td><td class="scn-nowrap">On Demand</td><td class="scn-nowrap"><span class="scn-okic">' + ICON.check + '</span>' + esc(fmtTime(s.end)) + '</td><td class="scn-ract scn-nowrap"><button type="button" class="scn-ib" data-nu="Launch" title="Launch" aria-label="Launch">' + ICON.play + '</button>' + (s.builtin ? '<button type="button" class="scn-ib" data-nu="Move to Trash" title="Move to Trash" aria-label="Move to Trash">' + ICON.x + '</button>' : '<button type="button" class="scn-ib" data-delscan="' + esc(s.id) + '" title="Move to Trash" aria-label="Move to Trash">' + ICON.x + '</button>') + '</td></tr>';
        });
        if (!list.length) h += '<tr><td colspan="4" class="scn-muted">No scans match.</td></tr>';
        h += '</tbody></table></div>';
        body.innerHTML = h;
        if (running) drawRunning();
      }

      function drawRunning() {
        var b = body.querySelector('.scn-running');
        if (!b || !running) return;
        var pct = Math.round((running.f || 0) * 100);
        b.innerHTML = '<div class="scn-runhead"><span class="scn-spin"></span><strong>' + esc(running.cfg.name) + '</strong><span class="scn-muted">' + esc(SE.policy(running.cfg.policy).name) + ' &middot; Running ' + pct + '%</span></div><div class="scn-progress"><div class="scn-progressbar" style="width:' + pct + '%"></div></div><pre class="scn-log">' + esc(running.lines.join('\n')) + '</pre>';
      }

      function filtered(r) {
        var f = fps(), q = rv.q.toLowerCase(), hsel = hostSel || rv.host;
        return r.results.filter(function (x) {
          var fp = SE.isFP(f, x);
          if (fp ? !rv.sev.FP : !rv.sev[x.severity]) return false;
          if (hsel && x.host !== hsel) return false;
          if (x.qod < rv.minQod) return false;
          if (q) {
            var hay = (x.name + ' ' + x.host + ' ' + x.hostname + ' ' + x.port + ' ' + x.oid + ' ' + x.cves.join(' ') + ' ' + x.result + ' ' + x.family + ' ' + x.method).toLowerCase();
            if (hay.indexOf(q) < 0) return false;
          }
          return true;
        });
      }
      function groupVulns(rows) {
        var g = {}, order = [], f = fps();
        rows.forEach(function (x) {
          var e = g[x.oid];
          if (!e) { e = g[x.oid] = { oid: x.oid, name: x.name, family: x.family || 'General', cvss: x.cvss, sev: x.severity, items: [] }; order.push(x.oid); }
          e.items.push(x);
          if (x.cvss > e.cvss) { e.cvss = x.cvss; e.sev = x.severity; }
        });
        var out = order.map(function (k) { var e = g[k]; e.fp = e.items.every(function (x) { return SE.isFP(f, x); }); return e; });
        var d = rv.dir, nm = function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; };
        var by = {
          sev: function (a, b) { return d * ((a.fp - b.fp) || (b.cvss - a.cvss) || (b.items.length - a.items.length) || nm(a, b)); },
          cvss: function (a, b) { return d * ((b.cvss - a.cvss) || nm(a, b)); },
          name: function (a, b) { return d * nm(a, b); },
          family: function (a, b) { return d * ((a.family < b.family ? -1 : a.family > b.family ? 1 : 0) || (b.cvss - a.cvss)); },
          count: function (a, b) { return d * ((b.items.length - a.items.length) || (b.cvss - a.cvss)); }
        }[rv.sort] || function () { return 0; };
        return out.sort(by);
      }
      function remediations(r) {
        var f = fps(), g = {}, order = [];
        r.results.forEach(function (x) {
          if (x.cvss <= 0 || !x.solution || SE.isFP(f, x)) return;
          var e = g[x.solution];
          if (!e) { e = g[x.solution] = { text: x.solution, type: x.solutionType, oids: {}, hosts: {}, n: 0, cvss: 0 }; order.push(x.solution); }
          e.oids[x.oid] = 1; e.hosts[x.host] = 1; e.n++; if (x.cvss > e.cvss) e.cvss = x.cvss;
        });
        return order.map(function (k) { return g[k]; }).sort(function (a, b) { return b.n - a.n || b.cvss - a.cvss; });
      }
      function notes(s, r) {
        var out = r.warnings.map(function (w) { return ['Scan warning', w]; });
        r.hosts.forEach(function (x) { if (x.auth === 'failure') out.push(['Credentialed checks: no', x.ip + (x.name ? ' (' + x.name + ')' : '') + ': the scan credential did not log in, so only remote checks ran on this host.']); });
        r.log.forEach(function (l) { if (/did not answer/.test(l)) out.push(['Host discovery', l]); });
        return out;
      }

      function drawScan() {
        var s = scanById(cur);
        if (!s) { page = 'list'; draw(); return; }
        var r = results(s);
        if (hostSel && !r.hosts.some(function (x) { return x.ip === hostSel; })) hostSel = '';
        var nts = notes(s, r);
        if (tab === 'notes' && !nts.length) tab = 'hosts';
        if (hostSel && tab !== 'vulns') tab = 'vulns';
        var h = vulnSel ? backLink('vuln', 'Back to Vulnerabilities') : hostSel ? backLink('host', 'Back to Hosts') : backLink('list', folder === 'all' ? 'Back to All Scans' : 'Back to My Scans');
        h += pageHead(esc(s.name) + (hostSel ? '<span class="scn-crumb"> / ' + esc(hostSel) + '</span>' : ''), nuBtn('Configure') + nuBtn('Audit Trail') + nuBtn('Launch', ICON.caret) + '<button type="button" class="scn-btn" data-act="report">Report</button>' + nuBtn('Export', ICON.caret));
        var tabs;
        var hostRows = hostSel ? r.results.filter(function (x) { return x.host === hostSel; }) : r.results;
        var nV = Object.keys(hostRows.reduce(function (o, x) { o[x.oid] = 1; return o; }, {})).length;
        if (hostSel) tabs = [['vulns', 'Vulnerabilities', nV]];
        else {
          tabs = [['hosts', 'Hosts', r.hosts.length], ['vulns', 'Vulnerabilities', nV], ['remed', 'Remediations', remediations(r).length]];
          if (nts.length) tabs.push(['notes', 'Notes', nts.length]);
          tabs.push(['history', 'History', allScans().length]);
        }
        h += '<div class="scn-tabs" role="tablist">' + tabs.map(function (t) { return '<button type="button" role="tab" class="scn-tab' + (tab === t[0] ? ' scn-tab-on' : '') + '" data-tab="' + t[0] + '">' + t[1] + ' <span class="scn-tabn">' + t[2] + '</span></button>'; }).join('') + '</div>';
        h += '<div class="scn-split' + (tab === 'history' ? ' scn-split-wide' : '') + '"><div class="scn-pane"></div><aside class="scn-aside"></aside></div>';
        body.innerHTML = h;
        var pane = body.querySelector('.scn-pane'), aside = body.querySelector('.scn-aside');
        if (vulnSel && tab === 'vulns') { var d = detail(s, r); pane.innerHTML = d[0]; aside.innerHTML = d[1]; return; }
        if (tab === 'hosts') pane.innerHTML = hostsPane(s, r);
        else if (tab === 'vulns') pane.innerHTML = vulnsPane(s, r);
        else if (tab === 'remed') pane.innerHTML = remedPane(s, r);
        else if (tab === 'notes') pane.innerHTML = '<div class="scn-notes">' + nts.map(function (n) { return '<div class="scn-note"><strong>' + esc(n[0]) + '</strong><p>' + esc(n[1]) + '</p></div>'; }).join('') + '</div>';
        else pane.innerHTML = historyPane(s);
        aside.innerHTML = hostSel ? hostAside(s, r) : tab === 'history' ? '' : scanAside(s, r);
      }

      function scanAside(s, r) {
        var g = groupsAll().filter(function (x) { return x.id === s.group; })[0];
        var credN = (s.creds || []).length;
        var ok = r.hosts.filter(function (x) { return x.auth === 'success'; }).length, bad = r.hosts.filter(function (x) { return x.auth === 'failure'; }).length;
        var d = kv([['Policy', esc(SE.policy(s.policy).name)], ['Status', '<span class="scn-okic">' + ICON.check + '</span>Completed'], ['Severity Base', 'CVSS v3.1'], ['Scanner', esc(scannerName)], ['Targets', esc(g ? g.name : s.targets)], ['Alive test', esc(SE.ALIVE[s.alive] || SE.ALIVE['default'])], ['Credentials', s.policy === 'full-cred' ? credN + (credN === 1 ? ' credential' : ' credentials') + ': ' + ok + ' logged in' + (bad ? ', ' + bad + ' failed' : '') : 'none'], ['Start', esc(fmtTime(s.start))], ['End', esc(fmtTime(s.end))], ['Elapsed', esc(elapsed(s.start, s.end))]]);
        return box('Scan Details', d) + box('Vulnerabilities', donut(SE.counts(r.results, fps())));
      }
      function hostAside(s, r) {
        var x = r.hosts.filter(function (y) { return y.ip === hostSel; })[0];
        if (!x) return '';
        var d = kv([['IP', esc(x.ip)], ['DNS', x.name ? esc(x.name) : '<span class="scn-muted">no DNS name</span>'], ['OS', esc(x.os || '')], ['Auth', esc(authText(x.auth))], ['Start', esc(fmtTime(s.start))], ['End', esc(fmtTime(s.end))], ['Elapsed', esc(elapsed(s.start, s.end))]]);
        var ports = '<table class="scn-mini"><thead><tr><th>Port</th><th>Service</th><th>Version</th></tr></thead><tbody>' + (x.ports.length ? x.ports.map(function (p) { return '<tr><td class="scn-nowrap">' + p[0] + ' / ' + esc(p[1]) + '</td><td>' + esc(p[2]) + '</td><td>' + esc(p[3]) + '</td></tr>'; }).join('') : '<tr><td colspan="3" class="scn-muted">No open ports found.</td></tr>') + '</tbody></table>';
        return box('Host Details', d) + box('Open Ports', ports) + box('Vulnerabilities', donut(SE.counts(r.results.filter(function (y) { return y.host === x.ip; }), fps())));
      }
      function authText(a) { return { success: 'Success', failure: 'Fail', 'no credential': 'No credential', 'not supported': 'Not supported', 'n/a': 'n/a' }[a] || a; }

      function hostsPane(s, r) {
        var q = hv.q.toLowerCase().trim(), f = fps();
        var portHit = function (p) { return (p[0] + '/' + p[1] + ' ' + p[2] + ' ' + p[3]).toLowerCase().indexOf(q) >= 0 || String(p[0]) === q; };
        var list = r.hosts.filter(function (h2) { return !q || (h2.ip + ' ' + h2.name + ' ' + h2.os).toLowerCase().indexOf(q) >= 0 || h2.ports.some(portHit); });
        var h = '<div class="scn-tools"><button type="button" class="scn-btn scn-btn-filter" data-nu="Host filters">' + ICON.filter + 'Filter' + ICON.caret + '</button><div class="scn-search">' + ICON.search + '<input type="text" class="scn-h-q" placeholder="Search Hosts (IP, name, OS, port or service)" value="' + esc(hv.q) + '" spellcheck="false" aria-label="Search Hosts"></div><span class="scn-count">' + list.length + ' Host' + (list.length === 1 ? '' : 's') + '</span></div>';
        h += '<p class="scn-summary">' + r.addresses.scanned + ' addresses scanned, ' + r.hosts.length + ' hosts up. Target ' + esc(s.targets) + (s.exclusions && s.exclusions.length ? ', excluded ' + esc(s.exclusions.join(', ')) : ', no exclusions') + '.</p>';
        h += '<div class="scn-tw"><table class="scn-tbl scn-hosts"><thead><tr><th>Host</th><th>Auth</th><th class="scn-vcol">Vulnerabilities</th></tr></thead><tbody>';
        list.forEach(function (x) {
          var c = SE.counts(r.results.filter(function (y) { return y.host === x.ip; }), f);
          var match = q ? x.ports.filter(portHit) : [];
          var au = x.auth;
          h += '<tr class="scn-click" data-hopen="' + esc(x.ip) + '" tabindex="0"><td><div class="scn-hname">' + esc(x.ip) + '</div><div class="scn-ssub">' + (x.name ? esc(x.name.split('.')[0]) + ' &middot; ' : '') + esc(x.os || '') + ' &middot; ' + x.ports.length + ' open port' + (x.ports.length === 1 ? '' : 's') + '</div>' + (match.length ? '<div class="scn-match">' + match.map(function (p) { return esc(p[0] + '/' + p[1] + ' ' + p[2] + (p[3] ? ' ' + p[3] : '')); }).join('<br>') + '</div>' : '') + '</td><td class="scn-nowrap"><span class="scn-auth scn-auth-' + (au === 'success' ? 'ok' : au === 'failure' ? 'bad' : 'na') + '">' + esc(authText(au)) + '</span></td><td class="scn-vcol">' + sevBar(c) + '</td></tr>';
        });
        if (!list.length) h += '<tr><td colspan="3" class="scn-muted">No hosts match.</td></tr>';
        return h + '</tbody></table></div>';
      }

      function filterPanel(r, all) {
        var hostsList = r.hosts.map(function (x) { return '<option value="' + esc(x.ip) + '"' + (rv.host === x.ip ? ' selected' : '') + '>' + esc(x.ip + (x.name ? ' ' + x.name.split('.')[0] : '')) + '</option>'; }).join('');
        return '<div class="scn-fpanel"><div class="scn-fprow"><span class="scn-fplabel">Severity is</span><div class="scn-fpopts">' + SEVS.concat(['FP']).map(function (k) { return '<label class="scn-chk scn-chk-' + k.toLowerCase() + '"><input type="checkbox" class="scn-r-sev" value="' + k + '"' + (rv.sev[k] ? ' checked' : '') + '> ' + SEVN[k] + ' <span class="scn-muted">(' + all[k] + ')</span></label>'; }).join('') + '</div></div>' +
          (hostSel ? '' : '<div class="scn-fprow"><span class="scn-fplabel">Host is</span><select class="scn-r-host"><option value="">All hosts</option>' + hostsList + '</select></div>') +
          '<div class="scn-fprow"><span class="scn-fplabel">QoD is at least</span><input type="number" class="scn-r-qod" min="0" max="100" value="' + rv.minQod + '"><span class="scn-muted">% (default 70)</span></div><div class="scn-fprow"><span class="scn-fplabel"></span><button type="button" class="scn-linkbtn" data-act="clearfilter">Clear Filters</button></div></div>';
      }
      function vulnsPane(s, r) {
        var f = fps(), rows = filtered(r);
        var base = hostSel ? r.results.filter(function (x) { return x.host === hostSel; }) : r.results;
        var all = SE.counts(base, f), shown = SE.counts(rows, f);
        var groups = groupVulns(rows);
        var nonDefault = SEVS.concat(['FP']).some(function (k) { return !rv.sev[k]; }) || rv.minQod !== 70 || (!hostSel && rv.host);
        var h = '<div class="scn-tools"><button type="button" class="scn-btn scn-btn-filter' + (filterOpen ? ' scn-btn-on' : '') + '" data-act="filter" aria-expanded="' + filterOpen + '">' + ICON.filter + 'Filter' + ICON.caret + '</button><div class="scn-search">' + ICON.search + '<input type="text" class="scn-r-q" placeholder="Search Vulnerabilities (name, host, CVE, OID, port, output)" value="' + esc(rv.q) + '" spellcheck="false" aria-label="Search Vulnerabilities"></div><span class="scn-count">' + groups.length + ' Vulnerabilit' + (groups.length === 1 ? 'y' : 'ies') + '</span></div>';
        if (filterOpen) h += filterPanel(r, all);
        if (nonDefault) h += '<div class="scn-chips">' + (SEVS.concat(['FP']).some(function (k) { return !rv.sev[k]; }) ? '<span class="scn-chipf">Severity is ' + esc(SEVS.concat(['FP']).filter(function (k) { return rv.sev[k]; }).map(function (k) { return SEVN[k]; }).join(', ') || 'nothing') + '</span>' : '') + (!hostSel && rv.host ? '<span class="scn-chipf">Host is ' + esc(rv.host) + '</span>' : '') + (rv.minQod !== 70 ? '<span class="scn-chipf">QoD is at least ' + rv.minQod + '%</span>' : '') + '<button type="button" class="scn-linkbtn" data-act="clearfilter">Clear Filters</button></div>';
        h += '<p class="scn-summary">Showing <strong>' + rows.length + '</strong> of ' + base.length + ' results: ' + shown.Critical + ' Critical, ' + shown.High + ' High, ' + shown.Medium + ' Medium, ' + shown.Low + ' Low, ' + shown.Log + ' Info' + (shown.FP ? ', ' + shown.FP + ' false positive' : '') + '.' + (S.note ? ' <span class="scn-muted">' + esc(S.note) + '</span>' : '') + '</p>';
        if (r.warnings.length && !hostSel) h += '<div class="scn-warn">' + r.warnings.map(function (w) { return '<div>Scan warning: ' + esc(w) + '</div>'; }).join('') + '</div>';
        var cols = [['sev', 'Sev'], ['cvss', 'CVSS'], ['name', 'Name'], ['family', 'Family'], ['count', 'Count']];
        h += '<div class="scn-tw"><table class="scn-tbl scn-vulns"><thead><tr>' + cols.map(function (c) { var on = rv.sort === c[0]; return '<th class="scn-th-' + c[0] + '"><button type="button" class="scn-sort' + (on ? ' scn-sort-on' : '') + '" data-sort="' + c[0] + '">' + c[1] + (on ? '<span class="scn-sortar">' + (rv.dir === 1 ? '&#9660;' : '&#9650;') + '</span>' : '') + '</button></th>'; }).join('') + '</tr></thead><tbody>';
        h += groups.map(function (g) {
          return '<tr class="scn-click' + (g.fp ? ' scn-row-fp' : '') + '" data-vopen="' + esc(g.oid) + '" tabindex="0"><td class="scn-nowrap">' + sevPill(g.sev, g.fp) + '</td><td>' + (g.cvss > 0 ? g.cvss.toFixed(1) : '') + '</td><td class="scn-vname">' + esc(g.name) + '</td><td>' + esc(g.family) + '</td><td>' + g.items.length + '</td></tr>';
        }).join('');
        h += '</tbody></table>' + (groups.length ? '' : '<p class="scn-muted scn-pad">No vulnerabilities match the filter.</p>') + '</div>';
        return h;
      }

      function portFmt(x) {
        var m = String(x.port).match(/^(\d+)\/(\w+)$/);
        if (!m) return esc(String(x.port).replace('/', ' / '));
        var hh = (results(scanById(cur)).hosts.filter(function (y) { return y.ip === x.host; })[0] || { ports: [] });
        var p = hh.ports.filter(function (q) { return String(q[0]) === m[1]; })[0];
        return esc(m[1] + ' / ' + m[2] + (p ? ' / ' + p[2] : ''));
      }
      function detail(s, r) {
        var f = fps();
        var items = r.results.filter(function (x) { return x.oid === vulnSel && (!hostSel || x.host === hostSel); });
        if (!items.length) return ['<p class="scn-muted">This vulnerability is not in this scan.</p>', ''];
        var x0 = items.reduce(function (a, b) { return b.cvss > a.cvss ? b : a; }, items[0]);
        var allFP = items.every(function (x) { return SE.isFP(f, x); });
        var h = '<div class="scn-vtitle">' + sevPill(x0.severity, allFP) + '<h2>' + esc(x0.name) + '</h2></div>';
        h += '<h3 class="scn-sec">Description</h3><p>' + esc(x0.summary || 'No description.') + '</p>' + (x0.insight ? '<p>' + esc(x0.insight) + '</p>' : '');
        h += '<h3 class="scn-sec">Solution</h3>' + (x0.solutionType ? '<p class="scn-soltype">Solution type: <strong>' + esc(x0.solutionType) + '</strong></p>' : '') + '<p>' + esc(x0.solution || 'n/a') + '</p>';
        if ((x0.refs || []).length) h += '<h3 class="scn-sec">See Also</h3><ul class="scn-refs">' + x0.refs.map(function (c) { return '<li>' + esc(c) + '</li>'; }).join('') + '</ul>';
        h += '<h3 class="scn-sec">Output</h3>';
        var outs = {}, oorder = [];
        items.forEach(function (x) { var k = x.result || 'Vulnerability was detected according to the detection method.'; if (!outs[k]) { outs[k] = []; oorder.push(k); } outs[k].push(x); });
        h += oorder.map(function (k) {
          return '<pre class="scn-out">' + esc(k) + '</pre><table class="scn-ptbl"><thead><tr><th>Port &#9650;</th><th>Hosts</th></tr></thead><tbody>' + outs[k].map(function (x) {
            var fp = SE.isFP(f, x);
            return '<tr><td class="scn-nowrap">' + portFmt(x) + '</td><td>' + esc(x.host) + (x.hostname ? ' <span class="scn-muted">' + esc(x.hostname.split('.')[0]) + '</span>' : '') + ' <span class="scn-qod">QoD ' + x.qod + '% &middot; ' + esc(x.method || 'remote check') + '</span>' + (fp ? ' <span class="scn-fpbadge">False positive</span>' : '') + '</td></tr>';
          }).join('') + '</tbody></table>';
        }).join('');
        h += '<h3 class="scn-sec">Plugin Rule (false positive)</h3>';
        var ruled = [];
        items.forEach(function (x) { var k = f[x.key] ? x.key : f['*|' + x.oid] ? '*|' + x.oid : null; if (k && ruled.indexOf(k) < 0) ruled.push(k); });
        h += ruled.map(function (k) { var e = f[k], x = items.filter(function (y) { return y.key === k; })[0]; return '<div class="scn-rule"><p>Marked as a false positive ' + (k.indexOf('*|') === 0 ? 'for every host' : 'for ' + esc(x.host + ' ' + x.port)) + ' on ' + esc(String(e.at).slice(0, 10)) + ': ' + esc(e.reason) + '</p><button type="button" class="scn-btn" data-unfp="' + esc(k) + '">Remove override</button></div>'; }).join('');
        var open = items.filter(function (x) { return !SE.isFP(f, x); });
        if (open.length) {
          h += '<div class="scn-ruleform"><label class="scn-field"><span>Applies to</span><select class="scn-fp-scope">' + open.map(function (x) { return '<option value="' + esc(x.key) + '">This host and port: ' + esc(x.host + ' ' + x.port) + '</option>'; }).join('') + '<option value="all">Every host (this plugin)</option></select></label><label class="scn-field"><span>Reason and evidence (required)</span><textarea class="scn-fp-reason" rows="3" maxlength="400" placeholder="For example: installed package 1:8.9p1-3ubuntu0.13 is newer than the fixed package 1:8.9p1-3ubuntu0.10 (backport)."></textarea></label><div class="scn-bar"><button type="button" class="scn-btn scn-btn-pri" data-act="markfp">Mark as false positive</button><span class="scn-fp-msg"></span></div></div>';
        }
        var seen = seenIndex(), first = null, last = null, n = 0;
        items.forEach(function (x) { var e = seen[x.key]; if (!e) return; if (!first || e.first.start < first.start) first = e.first; if (!last || e.last.start > last.start) last = e.last; n = Math.max(n, e.n); });
        var cvssList = items.map(function (x) { return x.cvss; }).filter(function (v, i, a) { return a.indexOf(v) === i; });
        var a = box('Plugin Details', kv([['Severity', allFP ? 'False positive (original ' + SEVN[x0.severity] + ')' : SEVN[x0.severity]], ['ID', '<code>' + esc(x0.oid) + '</code>'], ['Detection method', esc(x0.method || 'remote check')], ['QoD', x0.qod + '%: ' + esc(qodText(x0.qod))], ['Family', esc(x0.family || 'General')], ['Hosts', String(Object.keys(items.reduce(function (o, x) { o[x.host] = 1; return o; }, {})).length)]]));
        a += box('Risk Information', kv([['Risk Factor', SEVN[x0.severity]], ['CVSS Base Score', cvssList.map(function (v) { return v.toFixed(1); }).join(' / ')], ['CVSS Vector', x0.vector ? '<code>' + esc(x0.vector) + '</code>' : ''], ['Severity classes', 'Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9, Info 0.0']]));
        a += box('Vulnerability Information', kv([['First seen', first ? esc(fmtTime(first.start)) + ' (' + esc(first.name) + ')' : ''], ['Last seen', last ? esc(fmtTime(last.start)) + ' (' + esc(last.name) + '), in ' + n + ' scan' + (n === 1 ? '' : 's') : ''], ['Solution type', esc(x0.solutionType || '')]]));
        if (x0.cves.length) a += box('Reference Information', kv([['CVE', x0.cves.map(esc).join('<br>')]]));
        return [h, a];
      }

      function remedPane(s, r) {
        var list = remediations(r);
        var hostsN = Object.keys(list.reduce(function (o, e) { Object.keys(e.hosts).forEach(function (k) { o[k] = 1; }); return o; }, {})).length;
        var total = r.results.filter(function (x) { return x.cvss > 0 && !SE.isFP(fps(), x); }).length, covered = list.reduce(function (a, e) { return a + e.n; }, 0);
        var h = '<p class="scn-summary">Taking the following actions across ' + hostsN + ' host' + (hostsN === 1 ? '' : 's') + ' would resolve ' + (total ? Math.round(covered / total * 100) : 0) + '% of the vulnerabilities on the network.</p>';
        h += '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Action to take</th><th>Vulns</th><th>Hosts</th></tr></thead><tbody>' + list.map(function (e) { return '<tr><td>' + esc(e.text) + (e.type ? ' <span class="scn-muted">(' + esc(e.type) + ')</span>' : '') + '</td><td>' + e.n + '</td><td>' + Object.keys(e.hosts).length + '</td></tr>'; }).join('') + (list.length ? '' : '<tr><td colspan="3" class="scn-muted">No remediations.</td></tr>') + '</tbody></table></div>';
        return h;
      }

      function historyPane(s) {
        var all = byStart();
        if (!cv.b || !scanById(cv.b)) cv.b = s.id;
        if (!cv.a || !scanById(cv.a)) { var i = all.map(function (x) { return x.id; }).indexOf(cv.b); cv.a = i > 0 ? all[i - 1].id : all[0].id; }
        var A = scanById(cv.a), B = scanById(cv.b);
        var h = '<p class="scn-summary">Every run in this scanner, oldest first. Pick a base run (older) and a run to compare with (newer) to see what is New, Changed, Gone and Same. In the real product the same comparison is called Diff: tick two results on a scan\'s History tab, select Diff and choose the primary (base) result.</p>';
        h += '<div class="scn-tw"><table class="scn-tbl scn-hist"><thead><tr><th>Base (older)</th><th>Compare with (newer)</th><th>Start Time</th><th>End Time</th><th>Scan</th><th>Status</th></tr></thead><tbody>' + all.map(function (x) {
          return '<tr' + (x.id === s.id ? ' class="scn-row-cur"' : '') + '><td><input type="radio" name="scn-ca" class="scn-c-a" value="' + esc(x.id) + '"' + (x.id === cv.a ? ' checked' : '') + ' aria-label="Base"></td><td><input type="radio" name="scn-cb" class="scn-c-b" value="' + esc(x.id) + '"' + (x.id === cv.b ? ' checked' : '') + ' aria-label="Compare with"></td><td class="scn-nowrap">' + esc(fmtTime(x.start)) + '</td><td class="scn-nowrap">' + esc(fmtTime(x.end)) + '</td><td>' + esc(x.name) + '<div class="scn-ssub">' + esc(SE.policy(x.policy).name) + '</div></td><td class="scn-nowrap"><span class="scn-okic">' + ICON.check + '</span>Completed</td></tr>';
        }).join('') + '</tbody></table></div>';
        h += '<h3 class="scn-sec">Compare: ' + esc(A.name) + ' &rarr; ' + esc(B.name) + '</h3>';
        var d = SE.delta(results(A), results(B));
        var c = { New: 0, Changed: 0, Gone: 0, Same: 0 };
        d.forEach(function (x) { c[x.status]++; });
        h += '<div class="scn-fpopts scn-deltaf">' + ['New', 'Changed', 'Gone', 'Same'].map(function (k) { return '<label class="scn-chk"><input type="checkbox" class="scn-c-show" value="' + k + '"' + (cv.show[k] ? ' checked' : '') + '> ' + (k === 'Same' ? 'Same (persisting)' : k === 'Gone' ? 'Gone (fixed or no longer detected)' : k) + ' <span class="scn-muted">(' + c[k] + ')</span></label>'; }).join('') + '</div>';
        var diffs = [];
        if (A.policy !== B.policy) diffs.push('policy (' + SE.policy(A.policy).name + ' vs ' + SE.policy(B.policy).name + ')');
        if ((A.creds || []).join() !== (B.creds || []).join()) diffs.push('credentials');
        if (A.targets !== B.targets) diffs.push('targets');
        if ((A.exclusions || []).join() !== (B.exclusions || []).join()) diffs.push('exclusions');
        if ((A.alive || 'default') !== (B.alive || 'default')) diffs.push('alive test');
        if (diffs.length) h += '<div class="scn-warn">These two scans used different settings: ' + esc(diffs.join(', ')) + '. A result can be Gone or New because of the settings rather than a change on the host. Gone does not prove that something was fixed.</div>';
        if (A.id === B.id) h += '<div class="scn-warn">You are comparing a scan with itself.</div>';
        if (A.start > B.start) h += '<div class="scn-warn">The base run is newer than the run you compare it with, so New and Gone are reversed.</div>';
        var rows = d.filter(function (x) { return cv.show[x.status]; });
        if (cv.sort === 'cvss') rows.sort(function (x, y) { return y.r.cvss - x.r.cvss || (x.r.host < y.r.host ? -1 : 1); });
        h += '<div class="scn-tw"><table class="scn-tbl scn-deltatbl"><thead><tr><th><button type="button" class="scn-sort' + (cv.sort === 'status' ? ' scn-sort-on' : '') + '" data-csort="status">Delta</button></th><th><button type="button" class="scn-sort' + (cv.sort === 'cvss' ? ' scn-sort-on' : '') + '" data-csort="cvss">CVSS</button></th><th>Name</th><th>Host</th><th>Port</th><th>QoD</th></tr></thead><tbody>' + rows.map(function (x) {
          var k = x.status + '|' + x.r.key, on = cv.open === k;
          var tr = '<tr class="scn-click' + (on ? ' scn-row-on' : '') + '" data-copen="' + esc(k) + '" tabindex="0"><td><span class="scn-delta scn-delta-' + x.status.toLowerCase() + '">' + x.status + '</span></td><td class="scn-nowrap">' + sevBadge(x.r.severity, x.r.cvss, false) + (x.old && x.old.cvss !== x.r.cvss ? '<div class="scn-ssub">was ' + x.old.cvss.toFixed(1) + '</div>' : '') + '</td><td>' + esc(x.r.name) + (x.old && x.old.qod !== x.r.qod ? '<div class="scn-ssub">QoD ' + x.old.qod + '% to ' + x.r.qod + '%</div>' : '') + (x.old && x.old.result !== x.r.result ? '<div class="scn-ssub">Output changed</div>' : '') + '</td><td class="scn-nowrap">' + esc(x.r.host) + '</td><td class="scn-nowrap">' + esc(x.r.port) + '</td><td>' + x.r.qod + '%</td></tr>';
          if (on) tr += '<tr class="scn-cdetail"><td colspan="6">' + kv([['Found in', esc(x.status === 'Gone' ? A.name : B.name)], ['Detection method', esc(x.r.method || 'remote check')], ['QoD', x.r.qod + '%: ' + esc(qodText(x.r.qod))], ['Family', esc(x.r.family || 'General')], ['ID', '<code>' + esc(x.r.oid) + '</code>'], ['CVE', esc(x.r.cves.join(', '))]]) + '<div class="scn-sublabel">Output</div><pre class="scn-out">' + esc(x.r.result || '') + '</pre>' + (x.old && x.old.result !== x.r.result ? '<div class="scn-sublabel">Output in ' + esc(A.name) + '</div><pre class="scn-out">' + esc(x.old.result || '') + '</pre>' : '') + (x.r.solution ? '<div class="scn-sublabel">Solution' + (x.r.solutionType ? ' (' + esc(x.r.solutionType) + ')' : '') + '</div><p>' + esc(x.r.solution) + '</p>' : '') + '</td></tr>';
          return tr;
        }).join('') + '</tbody></table>' + (rows.length ? '' : '<p class="scn-muted scn-pad">Nothing to show with these filters.</p>') + '</div>';
        return h;
      }

      function drawReport() {
        var s = scanById(cur);
        if (!s) { page = 'list'; draw(); return; }
        var r = results(s), f = fps(), c = SE.counts(r.results, f);
        var live = r.results.filter(function (x) { return !SE.isFP(f, x); });
        var g = groupsAll().filter(function (x) { return x.id === s.group; })[0];
        var credNames = (s.creds || []).map(function (id) { var cc = (S.credentials || []).filter(function (x) { return x.id === id; })[0]; return cc ? cc.name : id; });
        var h = backLink('scan', 'Back to ' + s.name);
        h += pageHead('Report', '<label class="scn-inl">Scan <select class="scn-p-scan">' + allScans().map(function (x) { return '<option value="' + esc(x.id) + '"' + (x.id === s.id ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select></label>');
        h += '<div class="scn-report"><div class="scn-rephead"><div class="scn-replogo">' + ICON.logo + '<span>Kestrel Scanner</span></div><h2>' + esc(s.name) + '</h2><p>Kestrel Manufacturing, ' + esc(scannerName) + '. Report generated from the scan results; plugin rules (false positives) are listed separately.</p></div>';
        h += kv([['Policy', esc(SE.policy(s.policy).name)], ['Target', esc((g ? g.name + ': ' : '') + s.targets)], ['Exclusions', esc((s.exclusions || []).join(', ') || 'none')], ['Alive test', esc(SE.ALIVE[s.alive] || SE.ALIVE['default'])], ['Credentials', esc(credNames.join(', ') || 'none')], ['Started', esc(fmtTime(s.start))], ['Finished', esc(fmtTime(s.end)) + ' (' + Math.round((Date.parse(s.end) - Date.parse(s.start)) / 60000) + ' minutes)'], ['Hosts scanned', r.hosts.length + ' of ' + r.addresses.scanned + ' addresses']]);
        h += '<div class="scn-repcounts">' + [['Critical', c.Critical], ['High', c.High], ['Medium', c.Medium], ['Low', c.Low], ['Log', c.Log], ['FP', c.FP]].map(function (x) { return '<div class="scn-repbox scn-rep-' + x[0].toLowerCase() + '"><div class="scn-repn">' + x[1] + '</div><div>' + SEVN[x[0]] + '</div></div>'; }).join('') + '</div>';
        if (r.warnings.length) h += '<div class="scn-warn">' + r.warnings.map(function (w) { return '<div>' + esc(w) + '</div>'; }).join('') + '</div>';
        if (s.policy === 'full-cred') {
          var ok = r.hosts.filter(function (x) { return x.auth === 'success'; }).length, bad = r.hosts.filter(function (x) { return x.auth === 'failure'; });
          h += '<p>Authenticated checks: ' + ok + ' of ' + r.hosts.length + ' hosts logged in.' + (bad.length ? ' Login failed on ' + bad.map(function (x) { return esc(x.ip); }).join(', ') + ': results for ' + (bad.length === 1 ? 'that host are' : 'those hosts are') + ' unauthenticated only.' : '') + '</p>';
        }
        h += '<h3 class="scn-sec">Hosts</h3><div class="scn-tw"><table class="scn-tbl"><thead><tr><th>IP</th><th>Hostname</th><th>OS</th><th>Auth</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead><tbody>' + r.hosts.map(function (x) {
          var cc = SE.counts(live.filter(function (y) { return y.host === x.ip; }));
          return '<tr><td>' + esc(x.ip) + '</td><td>' + esc(x.name || '') + '</td><td>' + esc(x.os) + '</td><td>' + esc(authText(x.auth)) + '</td><td>' + cc.Critical + '</td><td>' + cc.High + '</td><td>' + cc.Medium + '</td><td>' + cc.Low + '</td><td>' + cc.Log + '</td></tr>';
        }).join('') + '</tbody></table></div>';
        var top = live.filter(function (x) { return x.cvss > 0; }).slice(0, 10);
        h += '<h3 class="scn-sec">Top findings</h3>' + (top.length ? '<ol class="scn-top10">' + top.map(function (x) { return '<li>' + sevBadge(x.severity, x.cvss, false) + ' ' + esc(x.name) + ' on ' + esc(x.host) + ' ' + esc(x.port) + (x.cves.length ? ' (' + esc(x.cves.join(', ')) + ')' : '') + '</li>'; }).join('') + '</ol>' : '<p class="scn-muted">No vulnerabilities.</p>');
        var fpl = r.results.filter(function (x) { return SE.isFP(f, x); });
        if (fpl.length) h += '<h3 class="scn-sec">False positives (plugin rules)</h3><ul>' + fpl.map(function (x) { var e = f[x.key] || f['*|' + x.oid]; return '<li>' + esc(x.name) + ' on ' + esc(x.host) + ': ' + esc(e.reason) + '</li>'; }).join('') + '</ul>';
        h += '<h3 class="scn-sec">All results by host</h3>' + r.hosts.map(function (x) {
          var rows = live.filter(function (y) { return y.host === x.ip; });
          return '<details class="scn-rephost"><summary>' + esc(x.ip + (x.name ? ' ' + x.name : '')) + ' (' + rows.length + ')</summary><div class="scn-tw"><table class="scn-tbl"><tbody>' + rows.map(function (y) { return '<tr><td class="scn-nowrap">' + sevBadge(y.severity, y.cvss, false) + '</td><td>' + esc(y.name) + '</td><td>' + esc(y.port) + '</td><td>' + y.qod + '%</td></tr>'; }).join('') + '</tbody></table></div></details>';
        }).join('') + '</div>';
        body.innerHTML = h;
      }

      function drawTemplates() {
        var h = backLink('list', 'Back to Scans') + pageHead('Scan Templates', '');
        h += '<div class="scn-tabs"><button type="button" class="scn-tab' + (tplTab === 'scanner' ? ' scn-tab-on' : '') + '" data-tpltab="scanner">Scanner</button><button type="button" class="scn-tab' + (tplTab === 'user' ? ' scn-tab-on' : '') + '" data-tpltab="user">User Defined</button></div>';
        if (tplTab === 'scanner') {
          h += TEMPLATES.map(function (sec) {
            return '<div class="scn-tplsec">' + esc(sec.sec) + '</div><div class="scn-tpls">' + sec.items.map(function (t) {
              return '<button type="button" class="scn-tpl' + (t[1] ? '' : ' scn-tpl-off') + '" ' + (t[1] ? 'data-tpl="' + t[1] + '"' : 'data-nu="' + esc(t[0]) + ' template"') + '><span class="scn-tplic">' + (t[1] ? ICON.tplOn : ICON.tpl) + '</span><strong>' + esc(t[0]) + '</strong><span>' + esc(t[2]) + '</span>' + (t[1] ? '' : '<em>Not used in this course</em>') + '</button>';
            }).join('') + '</div>';
          }).join('');
        } else {
          h += '<div class="scn-tplsec">Kestrel scan policies</div><div class="scn-tpls">' + SE.POLICIES.map(function (p) { return '<button type="button" class="scn-tpl" data-tpl="' + p.id + '"><span class="scn-tplic">' + ICON.tplOn + '</span><strong>' + esc(p.name) + '</strong><span>' + esc(p.desc) + '</span></button>'; }).join('') + '</div>';
        }
        body.innerHTML = h;
      }

      function drawNewScan() {
        var groups = groupsAll(), n = st.scans.length + 1, p = SE.policy(nf.policy);
        var h = backLink('templates', 'Back to Scan Templates') + pageHead('New Scan <span class="scn-crumb">/ ' + esc(nf.template) + '</span>', '');
        h += '<div class="scn-tabs">' + [['settings', 'Settings'], ['credentials', 'Credentials'], ['plugins', 'Plugins']].map(function (t) { return '<button type="button" class="scn-tab' + (nf.ftab === t[0] ? ' scn-tab-on' : '') + '" data-ftab="' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div>';
        var secs = [['BASIC', [['general', 'General'], ['schedule', 'Schedule'], ['notifications', 'Notifications']]], ['DISCOVERY', [['discovery', 'Host Discovery']]], ['ASSESSMENT', [['assessment', 'General']]], ['REPORT', [['report', 'Output']]], ['ADVANCED', [['advanced', 'General']]]];
        h += '<div class="scn-newform"><div class="scn-ftab" data-fpart="settings"' + (nf.ftab === 'settings' ? '' : ' hidden') + '><nav class="scn-fnav">' + secs.map(function (g) { return '<div class="scn-fnavh">' + g[0] + '</div>' + g[1].map(function (x) { return '<button type="button" class="scn-fnavi' + (nf.sec === x[0] ? ' scn-fnavi-on' : '') + '" data-fsec="' + x[0] + '">' + x[1] + '</button>'; }).join(''); }).join('') + '</nav><div class="scn-fbody">';
        h += '<div data-sec="general"' + (nf.sec === 'general' ? '' : ' hidden') + '>' +
          '<label class="scn-frow"><span>Name</span><input type="text" class="scn-f-name" maxlength="60" value="My scan ' + n + '"></label>' +
          '<label class="scn-frow"><span>Description</span><textarea rows="2" class="scn-f-desc"></textarea></label>' +
          '<label class="scn-frow"><span>Folder</span><select><option>My Scans</option></select></label>' +
          '<label class="scn-frow"><span>Policy</span><select class="scn-f-policy">' + SE.POLICIES.map(function (q) { return '<option value="' + q.id + '"' + (q.id === nf.policy ? ' selected' : '') + '>' + esc(q.name) + '</option>'; }).join('') + '</select></label><p class="scn-fhelp scn-f-poldesc"></p>' +
          '<label class="scn-frow"><span>Target group</span><select class="scn-f-group">' + groups.map(function (g) { return '<option value="' + esc(g.id) + '">' + esc(g.name) + '</option>'; }).join('') + '<option value="custom">Custom target list</option></select></label>' +
          '<label class="scn-frow"><span>Targets</span><textarea rows="2" class="scn-f-custom" spellcheck="false" placeholder="IPs, CIDR ranges or a.b.c.d-e, comma separated"></textarea></label>' +
          '<div class="scn-frow"><span>Exclusions</span><div><label class="scn-chk"><input type="checkbox" class="scn-f-useex" checked> Apply the global exclusion list (' + st.exclusions.length + ': ' + esc(st.exclusions.map(function (x) { return x.target; }).join(', ') || 'empty') + ')</label><input type="text" class="scn-f-extra" spellcheck="false" placeholder="Extra exclusions for this scan, for example 10.20.7.77" aria-label="Extra exclusions for this scan"></div></div></div>';
        h += '<div data-sec="schedule"' + (nf.sec === 'schedule' ? '' : ' hidden') + '><div class="scn-frow"><span>Enabled</span><div><label class="scn-chk"><input type="checkbox" disabled> Off</label><p class="scn-fhelp">Kestrel scans in this course run On Demand when you save them.</p></div></div></div>';
        h += '<div data-sec="notifications"' + (nf.sec === 'notifications' ? '' : ' hidden') + '><div class="scn-frow"><span>Email Recipient(s)</span><div><input type="text" disabled placeholder="Not used in this course"></div></div></div>';
        h += '<div data-sec="discovery"' + (nf.sec === 'discovery' ? '' : ' hidden') + '><label class="scn-frow"><span>Alive test</span><select class="scn-f-alive">' + Object.keys(SE.ALIVE).map(function (k) { return '<option value="' + k + '">' + esc(SE.ALIVE[k]) + '</option>'; }).join('') + '</select></label><p class="scn-fhelp">"Consider alive" skips the ping and treats every address as up, like Nmap -Pn: it finds hosts that block ping, at the cost of probing every empty address.</p></div>';
        ['assessment', 'report', 'advanced'].forEach(function (k) { h += '<div data-sec="' + k + '"' + (nf.sec === k ? '' : ' hidden') + '><p class="scn-fhelp">These settings come from the policy (' + esc(p.name) + ') and are not changed in this course.</p></div>'; });
        h += '</div></div>';
        h += '<div class="scn-ftab" data-fpart="credentials"' + (nf.ftab === 'credentials' ? '' : ' hidden') + '><nav class="scn-fnav"><div class="scn-fnavh">HOST</div><button type="button" class="scn-fnavi scn-fnavi-on" data-nu="Credential categories">SSH</button><button type="button" class="scn-fnavi scn-fnavi-on" data-nu="Credential categories">Windows</button></nav><div class="scn-fbody"><p class="scn-fhelp scn-f-credhelp"></p>' + (S.credentials || []).map(function (c) { return '<label class="scn-chk scn-credrow"><input type="checkbox" class="scn-f-cred" value="' + esc(c.id) + '" checked> <strong>' + esc(c.type === 'smb' ? 'Windows' : 'SSH') + '</strong> ' + esc(c.name) + (c.note ? ' <span class="scn-muted">' + esc(c.note) + '</span>' : '') + '</label>'; }).join('') + '</div></div>';
        var fams = Object.keys((S.findings || []).reduce(function (o, x) { o[x.family || 'General'] = 1; return o; }, {})).sort();
        h += '<div class="scn-ftab" data-fpart="plugins"' + (nf.ftab === 'plugins' ? '' : ' hidden') + '><div class="scn-fbody scn-fbody-full"><p class="scn-fhelp">Plugin families are set by the policy. ' + (nf.policy === 'discovery' ? 'Host discovery runs no vulnerability plugins.' : '') + '</p><table class="scn-tbl"><thead><tr><th>Status</th><th>Plugin Family</th></tr></thead><tbody>' + fams.map(function (x) { return '<tr><td><span class="scn-en' + (nf.policy === 'discovery' ? ' scn-en-off' : '') + '">' + (nf.policy === 'discovery' ? 'DISABLED' : 'ENABLED') + '</span></td><td>' + esc(x) + '</td></tr>'; }).join('') + '</tbody></table></div></div></div>';
        h += '<div class="scn-formbtns"><span class="scn-split-btn"><button type="button" class="scn-btn scn-btn-pri" data-act="launch">Save</button><button type="button" class="scn-btn scn-btn-pri scn-caretbtn" data-act="savemenu" aria-label="More save options">' + ICON.caret + '</button><span class="scn-menu" hidden><button type="button" data-act="launch">Launch</button></span></span><button type="button" class="scn-btn" data-act="cancelnew">Cancel</button><span class="scn-f-msg"></span></div>';
        body.innerHTML = h;
        var pol = body.querySelector('.scn-f-policy'), grp = body.querySelector('.scn-f-group'), cust = body.querySelector('.scn-f-custom');
        function sync() {
          var pp = SE.policy(pol.value);
          nf.policy = pp.id;
          body.querySelector('.scn-f-poldesc').textContent = pp.desc;
          body.querySelector('.scn-f-credhelp').textContent = pp.creds ? 'The credentialed policy tries the SSH credential on Linux and Unix hosts and the Windows (SMB) credential on Windows hosts.' : 'Credentials are only used by the credentialed policy. Choose "Full and fast (credentialed)" on the Settings tab to use them.';
          Array.prototype.forEach.call(body.querySelectorAll('.scn-f-cred'), function (c) { c.disabled = !pp.creds; });
          var g = groupsAll().filter(function (x) { return x.id === grp.value; })[0];
          if (grp.value === 'custom') { cust.readOnly = false; if (cust.getAttribute('data-auto')) { cust.value = ''; cust.removeAttribute('data-auto'); } }
          else { cust.readOnly = true; cust.value = g ? g.targets : ''; cust.setAttribute('data-auto', '1'); }
        }
        pol.addEventListener('change', sync); grp.addEventListener('change', sync); sync();
      }

      function launch() {
        if (running) { toast('A scan is already running.'); return; }
        var q = function (s2) { return body.querySelector(s2); };
        var msg = q('.scn-f-msg');
        var showSec = function (sec) { nf.ftab = 'settings'; nf.sec = sec; Array.prototype.forEach.call(body.querySelectorAll('[data-fpart]'), function (e) { e.hidden = e.getAttribute('data-fpart') !== 'settings'; }); Array.prototype.forEach.call(body.querySelectorAll('[data-sec]'), function (e) { e.hidden = e.getAttribute('data-sec') !== sec; }); Array.prototype.forEach.call(body.querySelectorAll('[data-ftab]'), function (e) { e.classList.toggle('scn-tab-on', e.getAttribute('data-ftab') === 'settings'); }); Array.prototype.forEach.call(body.querySelectorAll('[data-fsec]'), function (e) { e.classList.toggle('scn-fnavi-on', e.getAttribute('data-fsec') === sec); }); };
        var gid = q('.scn-f-group').value, g = groupsAll().filter(function (x) { return x.id === gid; })[0];
        var targets = gid === 'custom' ? q('.scn-f-custom').value.trim() : g.targets;
        var pt = SE.parseTargets(targets);
        if (!pt.ranges.length) { showSec('general'); msg.textContent = 'Enter at least one valid target.'; return; }
        if (pt.errors.length) { showSec('general'); msg.textContent = 'Not a valid target: ' + pt.errors.join(', '); return; }
        var extra = q('.scn-f-extra').value.trim();
        var pe = SE.parseTargets(extra);
        if (pe.errors.length) { showSec('general'); msg.textContent = 'Not a valid exclusion: ' + pe.errors.join(', '); return; }
        var polId = q('.scn-f-policy').value;
        var creds = SE.policy(polId).creds ? Array.prototype.filter.call(body.querySelectorAll('.scn-f-cred'), function (c) { return c.checked; }).map(function (c) { return c.value; }) : [];
        if (SE.policy(polId).creds && !creds.length) { msg.textContent = 'A credentialed scan needs at least one credential (Credentials tab).'; return; }
        var excl = (q('.scn-f-useex').checked ? st.exclusions.map(function (x) { return x.target; }) : []).concat(pe.ranges.map(function (r) { return r.text; }));
        var prev = st.scans.length ? st.scans[st.scans.length - 1].end : S.clock;
        var startAt = addMin(prev > S.clock ? prev : S.clock, 10);
        var cfg = { id: 'u' + Date.now().toString(36), name: (q('.scn-f-name').value.trim() || 'My scan').slice(0, 60), policy: polId, group: gid === 'custom' ? '' : gid, targets: targets, exclusions: excl, creds: creds, alive: q('.scn-f-alive').value, start: startAt };
        var r = SE.runScan(S, cfg);
        cfg.end = addMin(startAt, SE.duration(polId, r.hosts.length));
        T.log('scanner', 'launch scan', cfg.name + ' | ' + SE.policy(polId).name + ' | ' + targets + ' | excl ' + excl.join(',') + ' | creds ' + creds.join(',') + ' | alive ' + cfg.alive);
        var phases = ['Host discovery', 'Port scan', 'Service and OS detection'];
        if (polId === 'full' || polId === 'full-cred') phases.push('Remote vulnerability tests');
        if (polId === 'full-cred') phases.push('Local security checks (SSH/SMB login)');
        if (polId === 'webapp') phases.push('Web crawl', 'Web application tests');
        phases.push('Writing report');
        var total = Math.min(9000, 2500 + r.hosts.length * 250 + (polId === 'discovery' ? 0 : 1500));
        running = { cfg: cfg, r: r, phases: phases, t0: Date.now(), total: total, lines: [] };
        nf = null; page = 'list'; folder = 'my';
        draw();
        var lastPhase = -1;
        var timer = setInterval(function () {
          if (!running) { clearInterval(timer); return; }
          var f = Math.min(1, (Date.now() - running.t0) / running.total);
          var ph = Math.min(phases.length - 1, Math.floor(f * phases.length));
          if (ph !== lastPhase) {
            lastPhase = ph;
            var line = phases[ph];
            if (ph === 0) line += ': ' + r.addresses.scanned + ' addresses, ' + r.hosts.length + ' hosts up';
            if (phases[ph] === 'Local security checks (SSH/SMB login)') line += ': ' + r.hosts.filter(function (x) { return x.auth === 'success'; }).length + ' logins succeeded, ' + r.hosts.filter(function (x) { return x.auth === 'failure'; }).length + ' failed';
            running.lines.push(line);
            r.warnings.forEach(function (w) { if (ph === phases.length - 2 && running.lines.indexOf('Warning: ' + w) < 0) running.lines.push('Warning: ' + w); });
          }
          running.f = f;
          if (document.body.contains(host) && page === 'list') drawRunning();
          if (f >= 1) {
            clearInterval(timer);
            st.scans.push(cfg); save();
            cache[cfg.id] = r; seenIdx = null;
            var c = SE.counts(r.results);
            T.log('scanner', 'scan complete', cfg.name + ': ' + r.hosts.length + ' hosts, ' + r.results.length + ' results (C' + c.Critical + ' H' + c.High + ' M' + c.Medium + ' L' + c.Low + ')');
            running = null;
            if (document.body.contains(host)) { if (page === 'list') draw(); else drawSide(); toast('Scan "' + cfg.name + '" completed.'); }
          }
        }, 150);
      }

      function drawPolicies() {
        var h = pageHead('Policies', nuBtn('Import') + '<button type="button" class="scn-btn scn-btn-pri" data-nu="New Policy">' + ICON.plus + 'New Policy</button>');
        h += '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Name</th><th>Template</th><th>Credentials</th></tr></thead><tbody>' + SE.POLICIES.map(function (p) {
          return '<tr class="scn-click" data-polopen="' + p.id + '" tabindex="0"><td><div class="scn-sname">' + esc(p.name) + '</div>' + (polOpen === p.id ? '<p class="scn-poldesc">' + esc(p.desc) + '</p>' : '') + '</td><td>' + esc(TPL[p.id]) + '</td><td>' + (p.creds ? 'Needs credentials' : 'None') + '</td></tr>';
        }).join('') + '</tbody></table></div><p class="scn-muted scn-pad">Select a policy to read what it does. New Scan uses these policies (Scan Templates, User Defined tab).</p>';
        body.innerHTML = h;
      }

      function drawRules() {
        var f = fps(), keys = Object.keys(f);
        var h = pageHead('Plugin Rules', '<button type="button" class="scn-btn scn-btn-pri" data-nu="New Rule">' + ICON.plus + 'New Rule</button>');
        h += '<p class="scn-summary">A plugin rule hides a result you have proved is a false positive. Create rules from the Output section of a vulnerability, scoped to one host and port wherever you can.</p>';
        h += '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Host</th><th>Plugin</th><th>Rule</th><th>Reason and evidence</th><th>Created</th><th></th></tr></thead><tbody>' + keys.map(function (k) {
          var e = f[k], parts = k.split('|');
          return '<tr><td class="scn-nowrap">' + esc(parts[0] === '*' ? 'Every host' : parts[0] + ' ' + (parts[2] || '')) + '</td><td>' + esc(e.name || '') + '<div class="scn-ssub"><code>' + esc(parts[1]) + '</code></div></td><td class="scn-nowrap">Hide (false positive)</td><td>' + esc(e.reason) + '</td><td class="scn-nowrap">' + esc(String(e.at).slice(0, 10)) + '</td><td><button type="button" class="scn-btn" data-unfp="' + esc(k) + '">Delete</button></td></tr>';
        }).join('') + (keys.length ? '' : '<tr><td colspan="6" class="scn-muted">No plugin rules yet.</td></tr>') + '</tbody></table></div>';
        body.innerHTML = h;
      }

      function drawSettings() {
        var h = '';
        if (setTab === 'about') {
          h += pageHead('About', '') + '<div class="scn-card">' + kv([['Scanner', esc(scannerName)], ['IP address', esc(scannerIp)], ['Plugin feed', 'Scenario feed (fixed for this lab)'], ['Lab clock', esc(fmtTime(S.clock || ''))], ['Time zone', 'All times in this console are UTC']]) + '</div>';
        } else if (setTab === 'groups') {
          h += pageHead('Target Groups', '') + '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Name</th><th>Hosts and ranges</th><th>Note</th><th></th></tr></thead><tbody>' + groupsAll().map(function (g) {
            var custom = st.groups.indexOf(g) >= 0;
            return '<tr><td><strong>' + esc(g.name) + '</strong></td><td class="scn-wrap"><code>' + esc(g.targets) + '</code></td><td>' + esc(g.note || '') + '</td><td>' + (custom ? '<button type="button" class="scn-btn" data-delgroup="' + esc(g.id) + '">Delete</button>' : '') + '</td></tr>';
          }).join('') + '</tbody></table></div>';
          h += '<div class="scn-card"><h3 class="scn-sec">New Target Group</h3><label class="scn-frow"><span>Name</span><input type="text" class="scn-g-name" maxlength="60"></label><label class="scn-frow"><span>Targets</span><input type="text" class="scn-g-targets" spellcheck="false" placeholder="IPs, CIDR, a.b.c.d-e"></label><div class="scn-bar"><button type="button" class="scn-btn scn-btn-pri" data-act="addgroup">Add target group</button><span class="scn-g-msg"></span></div></div>';
        } else if (setTab === 'credentials') {
          h += pageHead('Credentials', '') + '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Name</th><th>Type</th><th>Note</th></tr></thead><tbody>' + (S.credentials || []).map(function (c) { return '<tr><td><strong>' + esc(c.name) + '</strong></td><td>' + esc(c.type === 'smb' ? 'Windows (SMB)' : c.type.toUpperCase()) + '</td><td>' + esc(c.note || '') + '</td></tr>'; }).join('') + '</tbody></table></div><p class="scn-muted scn-pad">Credentials are stored by the scanner and never shown. A credentialed scan tries the SSH credential on Linux and Unix hosts and the Windows (SMB) credential on Windows hosts. Appliances, hypervisors and embedded devices are scanned without a login.</p>';
        } else {
          h += pageHead('Exclusions', '') + '<p class="scn-summary">The global exclusion list is applied to every new scan unless you turn it off in the scan settings. Exclude the scanner itself, fragile devices (OT, medical, old printers) and anything the asset owner has not approved for scanning.</p>';
          h += '<div class="scn-tw"><table class="scn-tbl"><thead><tr><th>Excluded</th><th>Reason</th><th></th></tr></thead><tbody>' + st.exclusions.map(function (x, i) { return '<tr><td><code>' + esc(x.target) + '</code></td><td>' + esc(x.reason) + '</td><td><button type="button" class="scn-btn" data-delex="' + i + '">Remove</button></td></tr>'; }).join('') + (st.exclusions.length ? '' : '<tr><td colspan="3" class="scn-muted">No exclusions.</td></tr>') + '</tbody></table></div>';
          h += '<div class="scn-card"><h3 class="scn-sec">Add Exclusion</h3><label class="scn-frow"><span>IP or range</span><input type="text" class="scn-x-target" spellcheck="false"></label><label class="scn-frow"><span>Reason</span><input type="text" class="scn-x-reason" maxlength="120"></label><div class="scn-bar"><button type="button" class="scn-btn scn-btn-pri" data-act="addex">Add exclusion</button><button type="button" class="scn-btn" data-act="resetex">Restore defaults</button><span class="scn-x-msg"></span></div></div>';
        }
        body.innerHTML = h;
      }

      function openScan(id, t) { cur = id; page = 'scan'; tab = t || 'hosts'; hostSel = ''; vulnSel = null; cv.a = null; cv.b = null; cv.open = null; draw(); }

      host.addEventListener('click', function (ev) {
        var t = ev.target.closest ? ev.target.closest('button, tr[data-openscan], tr[data-hopen], tr[data-vopen], tr[data-copen], tr[data-polopen]') : null;
        if (!t || !host.contains(t)) return;
        var menu = body.querySelector('.scn-menu');
        if (menu && !menu.hidden && t.getAttribute('data-act') !== 'savemenu') menu.hidden = true;
        if (t.hasAttribute('data-nu')) { toast(t.getAttribute('data-nu') + ': not used in this course.'); return; }
        if (t.hasAttribute('data-top')) { page = t.getAttribute('data-top') === 'settings' ? 'settings' : 'list'; if (page === 'settings') setTab = 'about'; draw(); return; }
        if (t.hasAttribute('data-side')) {
          var k = t.getAttribute('data-side');
          if (k.indexOf('nu:') === 0) { toast(k.slice(3) + ': not used in this course.'); return; }
          if (inSettings()) { setTab = k; drawSide(); drawSettings(); return; }
          if (k === 'policies' || k === 'rules') page = k; else { page = 'list'; folder = k; }
          draw(); return;
        }
        if (t.hasAttribute('data-back')) {
          var b = t.getAttribute('data-back');
          if (b === 'vuln') { vulnSel = null; drawScan(); }
          else if (b === 'host') { hostSel = ''; vulnSel = null; tab = 'hosts'; drawScan(); }
          else if (b === 'scan') { page = 'scan'; draw(); }
          else if (b === 'templates') { page = 'templates'; draw(); }
          else { page = 'list'; draw(); }
          return;
        }
        if (t.hasAttribute('data-openscan')) { if (ev.target.closest('button')) return; openScan(t.getAttribute('data-openscan')); return; }
        if (t.hasAttribute('data-tab')) { tab = t.getAttribute('data-tab'); vulnSel = null; drawScan(); return; }
        if (t.hasAttribute('data-hopen')) { hostSel = t.getAttribute('data-hopen'); tab = 'vulns'; vulnSel = null; drawScan(); return; }
        if (t.hasAttribute('data-vopen')) { vulnSel = t.getAttribute('data-vopen'); drawScan(); main.scrollTop = 0; var tb = body.querySelector('.scn-tabs'); if (tb && tb.getBoundingClientRect().top < 0) tb.scrollIntoView({ block: 'start' }); return; }
        if (t.hasAttribute('data-copen')) { var ck = t.getAttribute('data-copen'); cv.open = cv.open === ck ? null : ck; drawScan(); return; }
        if (t.hasAttribute('data-csort')) { cv.sort = t.getAttribute('data-csort'); drawScan(); return; }
        if (t.hasAttribute('data-sort')) { var so = t.getAttribute('data-sort'); if (rv.sort === so) rv.dir = -rv.dir; else { rv.sort = so; rv.dir = 1; } drawScan(); return; }
        if (t.hasAttribute('data-polopen')) { var pid = t.getAttribute('data-polopen'); polOpen = polOpen === pid ? null : pid; drawPolicies(); return; }
        if (t.hasAttribute('data-tpltab')) { tplTab = t.getAttribute('data-tpltab'); drawTemplates(); return; }
        if (t.hasAttribute('data-tpl')) { var tp = t.getAttribute('data-tpl'); nf = { policy: tp, template: tplTab === 'user' ? SE.policy(tp).name : TPL[tp], ftab: 'settings', sec: 'general' }; page = 'newscan'; draw(); return; }
        if (t.hasAttribute('data-ftab')) { nf.ftab = t.getAttribute('data-ftab'); Array.prototype.forEach.call(body.querySelectorAll('[data-fpart]'), function (e) { e.hidden = e.getAttribute('data-fpart') !== nf.ftab; }); Array.prototype.forEach.call(body.querySelectorAll('[data-ftab]'), function (e) { e.classList.toggle('scn-tab-on', e.getAttribute('data-ftab') === nf.ftab); }); return; }
        if (t.hasAttribute('data-fsec')) { nf.sec = t.getAttribute('data-fsec'); Array.prototype.forEach.call(body.querySelectorAll('[data-sec]'), function (e) { e.hidden = e.getAttribute('data-sec') !== nf.sec; }); Array.prototype.forEach.call(body.querySelectorAll('[data-fsec]'), function (e) { e.classList.toggle('scn-fnavi-on', e.getAttribute('data-fsec') === nf.sec); }); return; }
        if (t.hasAttribute('data-delscan')) {
          var sid = t.getAttribute('data-delscan');
          if (!window.confirm('Move this scan to the Trash? Its results are deleted.')) return;
          st.scans = st.scans.filter(function (s) { return s.id !== sid; }); delete cache[sid]; seenIdx = null; save();
          T.log('scanner', 'delete scan', sid); draw(); return;
        }
        if (t.hasAttribute('data-unfp')) {
          var fk = t.getAttribute('data-unfp'), fe = st.fps[fk];
          delete st.fps[fk]; save();
          T.log('scanner', 'remove false positive', (fe && fe.name ? fe.name : fk) + ' on ' + (fk.indexOf('*|') === 0 ? 'all hosts' : fk.split('|')[0]));
          if (page === 'rules') { drawSide(); drawRules(); } else { drawSide(); drawScan(); }
          return;
        }
        if (t.hasAttribute('data-delgroup')) { var gid = t.getAttribute('data-delgroup'); st.groups = st.groups.filter(function (g2) { return g2.id !== gid; }); save(); drawSettings(); return; }
        if (t.hasAttribute('data-delex')) { var rm = st.exclusions.splice(+t.getAttribute('data-delex'), 1)[0]; save(); T.log('scanner', 'remove exclusion', rm && rm.target); drawSettings(); return; }
        var act = t.getAttribute('data-act');
        if (act === 'newscan') { if (running) { toast('Wait for the running scan to finish.'); return; } tplTab = 'scanner'; page = 'templates'; draw(); return; }
        if (act === 'cancelnew') { nf = null; page = 'list'; draw(); return; }
        if (act === 'savemenu') { var m = body.querySelector('.scn-menu'); if (m) m.hidden = !m.hidden; return; }
        if (act === 'launch') { launch(); return; }
        if (act === 'report') { page = 'report'; T.log('scanner', 'view report', cur); draw(); return; }
        if (act === 'filter') { filterOpen = !filterOpen; drawScan(); return; }
        if (act === 'clearfilter') { rv.sev = { Critical: true, High: true, Medium: true, Low: true, Log: true, FP: true }; rv.host = ''; rv.minQod = 70; drawScan(); return; }
        if (act === 'markfp') {
          var reason = body.querySelector('.scn-fp-reason').value.trim();
          var msg = body.querySelector('.scn-fp-msg');
          if (reason.length < 15) { msg.textContent = 'Write the evidence that shows this is a false positive (at least a sentence).'; return; }
          var scope = body.querySelector('.scn-fp-scope').value;
          var rs = results(scanById(cur)).results;
          var x = scope === 'all' ? rs.filter(function (y) { return y.oid === vulnSel; })[0] : rs.filter(function (y) { return y.key === scope; })[0];
          if (!x) return;
          st.fps[scope === 'all' ? '*|' + x.oid : x.key] = { reason: reason, at: new Date().toISOString(), name: x.name };
          save(); T.log('scanner', 'mark false positive', x.name + ' on ' + (scope === 'all' ? 'all hosts' : x.host + ' ' + x.port) + ': ' + reason);
          drawSide(); drawScan(); return;
        }
        if (act === 'addgroup') {
          var nm = body.querySelector('.scn-g-name').value.trim(), tg = body.querySelector('.scn-g-targets').value.trim(), gm = body.querySelector('.scn-g-msg');
          var pt = SE.parseTargets(tg);
          if (!nm || !pt.ranges.length) { gm.textContent = 'Give the group a name and at least one target.'; return; }
          if (pt.errors.length) { gm.textContent = 'Not valid: ' + pt.errors.join(', '); return; }
          st.groups.push({ id: 'g' + Date.now().toString(36), name: nm.slice(0, 60), targets: pt.ranges.map(function (r) { return r.text; }).join(', '), note: 'Created by you' });
          save(); T.log('scanner', 'add target group', nm + ': ' + tg); drawSettings(); return;
        }
        if (act === 'addex') {
          var xt = body.querySelector('.scn-x-target').value.trim(), xr = body.querySelector('.scn-x-reason').value.trim(), xm = body.querySelector('.scn-x-msg');
          var px = SE.parseTargets(xt);
          if (!px.ranges.length || px.errors.length) { xm.textContent = 'Enter a valid IP or range.'; return; }
          if (!xr) { xm.textContent = 'Every exclusion needs a reason.'; return; }
          px.ranges.forEach(function (r) { st.exclusions.push({ target: r.text, reason: xr.slice(0, 120) }); });
          save(); T.log('scanner', 'add exclusion', xt + ': ' + xr); drawSettings(); return;
        }
        if (act === 'resetex') { st.exclusions = (S.exclusions || []).map(function (x) { return { target: x.target, reason: x.reason }; }); save(); drawSettings(); return; }
      });

      host.addEventListener('change', function (ev) {
        var el = ev.target, c = el.classList;
        if (!c) return;
        if (c.contains('scn-r-host')) { rv.host = el.value; drawScan(); }
        else if (c.contains('scn-r-qod')) { var v = Number(el.value); rv.minQod = isNaN(v) ? 70 : v; drawScan(); }
        else if (c.contains('scn-r-sev')) { rv.sev[el.value] = el.checked; drawScan(); }
        else if (c.contains('scn-c-a')) { cv.a = el.value; cv.open = null; drawScan(); T.log('scanner', 'compare scans', cv.a + ' vs ' + cv.b); }
        else if (c.contains('scn-c-b')) { cv.b = el.value; cv.open = null; drawScan(); T.log('scanner', 'compare scans', cv.a + ' vs ' + cv.b); }
        else if (c.contains('scn-c-show')) { cv.show[el.value] = el.checked; drawScan(); }
        else if (c.contains('scn-p-scan')) { cur = el.value; hostSel = ''; vulnSel = null; drawReport(); T.log('scanner', 'view report', cur); }
      });
      var qTimer = null;
      host.addEventListener('input', function (ev) {
        var el = ev.target;
        if (!el.classList) return;
        var cls = el.classList.contains('scn-r-q') ? 'scn-r-q' : el.classList.contains('scn-h-q') ? 'scn-h-q' : el.classList.contains('scn-l-q') ? 'scn-l-q' : null;
        if (!cls) return;
        clearTimeout(qTimer);
        qTimer = setTimeout(function () {
          var pos = el.selectionStart;
          if (cls === 'scn-r-q') { rv.q = el.value; drawScan(); }
          else if (cls === 'scn-h-q') { hv.q = el.value; drawScan(); }
          else { lv.q = el.value; drawList(); }
          var n = body.querySelector('.' + cls);
          if (n) { n.focus(); n.setSelectionRange(pos, pos); }
        }, 250);
      });
      host.addEventListener('keydown', function (ev) {
        var el = ev.target;
        if (ev.key === 'Enter' && el.classList && (el.classList.contains('scn-r-q') || el.classList.contains('scn-h-q')) && el.value) T.log('scanner', 'filter', el.value);
        if ((ev.key === 'Enter' || ev.key === ' ') && el.tagName === 'TR' && (el.hasAttribute('data-openscan') || el.hasAttribute('data-hopen') || el.hasAttribute('data-vopen') || el.hasAttribute('data-copen') || el.hasAttribute('data-polopen'))) { ev.preventDefault(); el.click(); }
      });

      draw();
    }
  }

  T.register({
    id: 'scanner',
    name: 'Kestrel Vulnerability Scanner',
    category: 'Vulnerability and frameworks',
    description: 'Network vulnerability scanner console: scan templates and policies, credentials and exclusions; run scans, then read hosts, vulnerabilities, plugin output and remediations, compare runs, record plugin rules and report.',
    render: render
  });
})();
