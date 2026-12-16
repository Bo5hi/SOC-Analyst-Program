(function () {
  var KEY = '5be1c0d29a7f4e3b8c6d1a2f9e0b7c44';
  var PDNS_KEY = '9d02b6e4f1a87c35e0b94d6a2c71f8e3';
  var API = 'api.threatrep.test';

  var DB = {
    ip: {
      '198.51.100.47': { score: 92, verdict: 'malicious', tags: ['c2'], last_reported: '2027-03-16' },
      '203.0.113.88': { score: 71, verdict: 'malicious', tags: ['phishing'], last_reported: '2027-03-15' },
      '203.0.113.89': { score: 35, verdict: 'suspicious', tags: ['smtp-relay'], last_reported: '2027-03-14' },
      '192.0.2.15': { score: 12, verdict: 'low', tags: [], last_reported: '2027-02-02' },
      '192.0.2.16': { score: 64, verdict: 'suspicious', tags: ['staging'], last_reported: '2027-03-15' }
    },
    domain: {
      'cdn-update.test': { score: 88, verdict: 'malicious', tags: ['malware', 'c2'] },
      'login.vendor-payments.example': { score: 95, verdict: 'malicious', tags: ['phishing'] },
      'files.cdn-update.test': { score: 40, verdict: 'suspicious', tags: ['malware'] },
      'vendor-payments.example': { score: 81, verdict: 'malicious', tags: ['phishing'] },
      'smtp.invoicing-portal.example': { score: 66, verdict: 'suspicious', tags: ['smtp-relay'] }
    },
    file: {
      '3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f': { score: 90, verdict: 'malicious', detections: 52, engines: 70, names: ['invoice_0315.pdf.js'] },
      '0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442': { score: 86, verdict: 'malicious', detections: 41, engines: 70, names: ['KB5031.msi'] }
    },
    whois: {
      'cdn-update.test': { created: '2027-03-06', registrar: 'Example Registrar LLC', registrant: 'REDACTED FOR PRIVACY' },
      'vendor-payments.example': { created: '2026-11-02', registrar: 'Example Registrar LLC', registrant: 'REDACTED FOR PRIVACY' },
      'invoicing-portal.example': { created: '2027-02-27', registrar: 'Example Registrar LLC', registrant: 'REDACTED FOR PRIVACY' }
    },
    pdns: {
      'login.vendor-payments.example': [
        { ip: '203.0.113.88', first_seen: '2027-03-07', last_seen: '2027-03-16' },
        { ip: '198.51.100.47', first_seen: '2027-03-05', last_seen: '2027-03-07' },
        { ip: '203.0.113.68', first_seen: '2027-03-02', last_seen: '2027-03-05' },
        { ip: '203.0.113.88', first_seen: '2027-02-26', last_seen: '2027-03-01' },
        { ip: '203.0.113.69', first_seen: '2027-02-20', last_seen: '2027-02-26' },
        { ip: '203.0.113.68', first_seen: '2027-02-14', last_seen: '2027-02-20' },
        { ip: '198.51.100.47', first_seen: '2027-02-09', last_seen: '2027-02-14' },
        { ip: '203.0.113.140', first_seen: '2027-02-01', last_seen: '2027-02-09' },
        { ip: '203.0.113.69', first_seen: '2027-01-22', last_seen: '2027-02-01' },
        { ip: '203.0.113.72', first_seen: '2027-01-15', last_seen: '2027-01-22' }
      ]
    }
  };
  var CURSORS = { 'eyJvIjo0fQ': 4, 'eyJvIjo4fQ': 8 };
  function cursorFor(o) { for (var k in CURSORS) if (CURSORS[k] === o) return k; return null; }

  var REASON = { 200: 'OK', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 429: 'Too Many Requests' };

  function parseArgs(args) {
    var o = { headers: [], include: false, silent: false, showErr: false, verbose: false, method: 'GET', out: null, wfmt: null, url: null, data: null, bad: null };
    for (var i = 0; i < args.length; i++) {
      var a = args[i];
      if (a === '-H' || a === '--header') { o.headers.push(args[++i] || ''); continue; }
      if (a === '-X' || a === '--request') { o.method = String(args[++i] || 'GET').toUpperCase(); continue; }
      if (a === '-o' || a === '--output') { o.out = args[++i]; continue; }
      if (a === '-w' || a === '--write-out') { o.wfmt = args[++i] || ''; continue; }
      if (a === '-d' || a === '--data' || a === '--data-raw') { o.data = args[++i] || ''; continue; }
      if (a === '--include') { o.include = true; continue; }
      if (a === '--silent') { o.silent = true; continue; }
      if (a === '--show-error') { o.showErr = true; continue; }
      if (a === '--verbose') { o.verbose = true; continue; }
      if (a === '--location' || a === '--get' || a === '--compressed' || a === '--fail') continue;
      if (/^-[a-zA-Z]+$/.test(a)) {
        var fl = a.slice(1).split('');
        for (var j = 0; j < fl.length; j++) {
          var c = fl[j];
          if (c === 'i') o.include = true;
          else if (c === 's') o.silent = true;
          else if (c === 'S') o.showErr = true;
          else if (c === 'v') o.verbose = true;
          else if (c === 'L' || c === 'G' || c === 'f' || c === 'k') { }
          else if ((c === 'H' || c === 'o' || c === 'w' || c === 'X') && j === fl.length - 1) {
            var v = args[++i] || '';
            if (c === 'H') o.headers.push(v); else if (c === 'o') o.out = v; else if (c === 'w') o.wfmt = v; else o.method = v.toUpperCase();
          }
          else { o.bad = a; break; }
        }
        if (o.bad) break;
        continue;
      }
      if (/^-/.test(a)) { o.bad = a; break; }
      if (!o.url) o.url = a;
    }
    return o;
  }

  function api(o, ctx) {
    var m = /^(https?):\/\/([^\/?#]+)(\/[^?#]*)?(?:\?([^#]*))?/i.exec(o.url);
    if (!m) return { curlErr: 'curl: (3) URL using bad/illegal format or missing URL' };
    var host = m[2].toLowerCase().replace(/:\d+$/, '');
    if (host !== API) return { curlErr: 'curl: (6) Could not resolve host: ' + host + '\n(Kestrel Terminal: this workstation can reach only ' + API + ')' };
    var p = m[3] || '/', q = {};
    (m[4] || '').split('&').forEach(function (kv) { if (!kv) return; var i = kv.indexOf('='); q[decodeURIComponent(i < 0 ? kv : kv.slice(0, i))] = decodeURIComponent(i < 0 ? '' : kv.slice(i + 1)); });
    var key = null;
    o.headers.forEach(function (h) { var mm = /^\s*x-apikey\s*:\s*(.*)$/i.exec(h); if (mm) key = mm[1].trim(); });
    if (key == null && q.apikey) key = q.apikey;
    if (o.method !== 'GET') return { status: 405, body: { error: 'method not allowed', hint: 'this API is read-only: use GET' } };
    if (key == null || key === '') return { status: 401, body: { error: 'missing API key', hint: 'send your key in the x-apikey header' } };
    if (key !== KEY && key !== PDNS_KEY) return { status: 401, body: { error: 'invalid API key' } };
    var seg = p.split('/').filter(Boolean);
    if (seg[0] !== 'v1' || seg.length < 3) return { status: 404, body: { error: 'unknown endpoint', endpoints: ['/v1/ip/{ip}', '/v1/domain/{domain}', '/v1/file/{sha256}', '/v1/whois/{domain}', '/v1/pdns/{domain}?limit=&cursor='] } };
    var kind = seg[1], val = decodeURIComponent(seg.slice(2).join('/')).toLowerCase();
    if (['ip', 'domain', 'file', 'whois', 'pdns'].indexOf(kind) < 0) return { status: 404, body: { error: 'unknown endpoint' } };
    if (kind === 'pdns' && key !== PDNS_KEY) return { status: 403, body: { error: 'your plan does not include this endpoint' } };
    if (kind !== 'pdns' && key === PDNS_KEY) return { status: 403, body: { error: 'this key is scoped to /v1/pdns only' } };

    var st = ctx.sh.__threatrep || (ctx.sh.__threatrep = {});
    var limit = key === PDNS_KEY ? 10 : 4;
    var now = ctx.now(), win = Math.floor(now / 60000), id = key + '|' + win;
    st[id] = (st[id] || 0) + 1;
    var remaining = Math.max(0, limit - st[id]);
    var rl = { limit: limit, remaining: remaining };
    if (st[id] > limit) {
      var ra = Math.max(1, 60 - Math.floor((now % 60000) / 1000));
      return { status: 429, retryAfter: ra, rl: rl, body: { error: 'rate limit exceeded', limit_per_minute: limit } };
    }
    if (kind === 'ip') {
      if (!/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(val) || val.split('.').some(function (x) { return +x > 255; })) return { status: 400, rl: rl, body: { error: 'not a valid IPv4 address' } };
      var r = DB.ip[val];
      return r ? { status: 200, rl: rl, body: { ioc: val, type: 'ip', score: r.score, verdict: r.verdict, tags: r.tags, last_reported: r.last_reported } } : { status: 404, rl: rl, body: { error: 'not found' } };
    }
    if (kind === 'domain') {
      var d = DB.domain[val];
      return d ? { status: 200, rl: rl, body: { ioc: val, type: 'domain', score: d.score, verdict: d.verdict, tags: d.tags } } : { status: 404, rl: rl, body: { error: 'not found' } };
    }
    if (kind === 'file') {
      if (!/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(val)) return { status: 400, rl: rl, body: { error: 'not a valid MD5, SHA1 or SHA256 hash' } };
      var f = DB.file[val];
      return f ? { status: 200, rl: rl, body: { ioc: val, type: 'file', score: f.score, verdict: f.verdict, detections: f.detections, engines: f.engines, names: f.names } } : { status: 404, rl: rl, body: { error: 'not found' } };
    }
    if (kind === 'whois') {
      var w = DB.whois[val];
      if (!w && DB.domain[val]) return { status: 404, rl: rl, body: { error: 'no WHOIS record for a subdomain; query the registered domain' } };
      return w ? { status: 200, rl: rl, body: { domain: val, created: w.created, registrar: w.registrar, registrant: w.registrant } } : { status: 404, rl: rl, body: { error: 'not found' } };
    }
    var all = DB.pdns[val];
    if (!all) return { status: 200, rl: rl, body: { data: [], next: null } };
    var lim = Math.min(4, Math.max(1, parseInt(q.limit, 10) || 4));
    var off = 0;
    if (q.cursor) { if (!(q.cursor in CURSORS)) return { status: 400, rl: rl, body: { error: 'invalid cursor' } }; off = CURSORS[q.cursor]; }
    var page = all.slice(off, off + lim);
    var next = off + lim < all.length ? cursorFor(off + lim) : null;
    if (off + lim < all.length && !next) next = null;
    return { status: 200, rl: rl, body: { data: page, next: next, note: 'plan maximum is 4 records per page' } };
  }

  function curl(args, ctx) {
    if (!args.length) return { err: "curl: try 'curl --help' for more information", code: 2 };
    if (args[0] === '--help' || args[0] === '-h') return [
      'Usage: curl [options...] <url>   (Kestrel Terminal subset)',
      ' -H, --header <header>    Pass a header, for example -H "x-apikey: $THREATREP_KEY"',
      ' -i, --include            Include the status line and response headers',
      ' -s, --silent             Silent mode;  -S shows errors even with -s',
      ' -o, --output <file>      Write the body to <file>',
      ' -w, --write-out <fmt>    Print %{http_code} after the transfer',
      ' -v, --verbose            Show the request and response headers',
      ' -X, --request <method>   Request method (this API only accepts GET)',
      'Quote any URL that contains & or ? so the shell does not split it.'
    ];
    if (args[0] === '--version' || args[0] === '-V') return 'curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2';
    var o = parseArgs(args);
    if (o.bad) return { err: 'curl: option ' + o.bad + ': is unknown in this lab\ncurl: try \'curl --help\' for more information', code: 2 };
    if (!o.url) return { err: 'curl: no URL specified!', code: 2 };
    var r = api(o, ctx);
    if (r.curlErr) return { err: o.silent && !o.showErr ? '' : r.curlErr, code: 6 };
    var body = JSON.stringify(r.body);
    var head = ['HTTP/1.1 ' + r.status + ' ' + (REASON[r.status] || ''), 'date: ' + new Date(ctx.now()).toUTCString(), 'content-type: application/json', 'content-length: ' + (body.length + 1)];
    if (r.rl) { head.push('x-ratelimit-limit: ' + r.rl.limit); head.push('x-ratelimit-remaining: ' + r.rl.remaining); }
    if (r.retryAfter) head.push('retry-after: ' + r.retryAfter);
    var lines = [];
    if (o.verbose) {
      var u = /^https?:\/\/[^\/]+(\/[^#]*)?/i.exec(o.url);
      lines.push('* Connected to ' + API + ' (192.0.2.250) port 443', '> ' + o.method + ' ' + ((u && u[1]) || '/') + ' HTTP/1.1', '> Host: ' + API, '> User-Agent: curl/7.81.0', '> Accept: */*');
      o.headers.forEach(function (h) { var mm = /^\s*([^:]+):\s*(.*)$/.exec(h); if (mm) lines.push('> ' + mm[1] + ': ' + mm[2]); });
      lines.push('>');
      head.forEach(function (h) { lines.push('< ' + h); });
      lines.push('<');
    } else if (o.include) { lines = head.concat(['']); }
    var outText;
    if (o.out) {
      var e = ctx.write(o.out, body + '\n');
      if (e) return { err: 'curl: (23) Failure writing output to destination', code: 23 };
      outText = lines.join('\n');
    } else outText = lines.concat([body]).join('\n');
    if (o.wfmt != null) outText = (outText ? outText + (o.out ? '' : '\n') : '') + o.wfmt.replace(/%\{http_code\}/g, String(r.status)).replace(/%\{response_code\}/g, String(r.status)).replace(/\\n/g, '\n');
    return { out: outText, code: 0, delay: 350 };
  }

  function refuse(msg) { return { summary: msg, usage: '', hide: true, fn: function () { return { err: msg, code: 1 }; } }; }

  SOC_TOOLS.registerData('terminal', 'w10-api-shell', {
    title: 'Week 10 Tuesday: call the ThreatRep API from KST-IT-WS-008',
    flavor: 'bash',
    hostname: 'kst-it-ws-008',
    fqdn: 'kst-it-ws-008.corp.kestrelmfg.example',
    ip: '10.10.40.18',
    user: 'analyst',
    now: '2027-03-16 15:05:00',
    uname: { release: '5.15.153.1-microsoft-standard-WSL2', version: '#1 SMP Fri Mar 29 23:14:13 UTC 2024' },
    brief: '<p>Tuesday 2027-03-16. kst_enrich.py version 1 is paused after this morning\'s run. Test the ThreatRep API by hand with <code>curl</code>: your key is in <code>$THREATREP_KEY</code> (4 requests per minute, shared with the SOAR) and Marcus has provisioned a passive DNS key in <code>$THREATREP_PDNS_KEY</code>. The run log and results file are in <code>~/enrich</code>. Start with <code>cat README.txt</code>.</p>',
    motd: [
      'Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.153.1-microsoft-standard-WSL2 x86_64)',
      '',
      ' KST-IT-WS-008  SOC analysis shell (WSL)   Kestrel Manufacturing',
      ' Outbound access from this shell: https://api.threatrep.test only.',
      ''
    ],
    hints: [
      { cmd: 'cat README.txt', note: 'The exercises' },
      { cmd: 'curl -i https://api.threatrep.test/v1/ip/198.51.100.47', note: 'What happens with no key?' },
      { cmd: 'curl -s -H "x-apikey: $THREATREP_KEY" https://api.threatrep.test/v1/ip/198.51.100.47', note: 'Key in a header, from the environment' },
      { cmd: "grep -c '\"status\":429' enrich/kst-enrich-run.jsonl", note: 'Count 429s in the run log' },
      { cmd: 'cat enrich/enrichment-results.csv', note: 'What version 1 recorded' }
    ],
    defaults: { owner: 'root', group: 'root', mtime: '2027-03-01 09:00' },
    env: { THREATREP_KEY: KEY, THREATREP_PDNS_KEY: PDNS_KEY, THREATREP_URL: 'https://api.threatrep.test/v1' },
    fs: {
      '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\n',
      '/etc/group': 'root:x:0:\nanalyst:x:1000:\n',
      '/home/analyst/': { owner: 'analyst', group: 'analyst', mode: '750' },
      '/home/analyst/README.txt': { owner: 'analyst', group: 'analyst', mtime: '2027-03-16 14:40', lines: [
        'Week 10 Tuesday: the ThreatRep API by hand',
        '',
        'API base:  https://api.threatrep.test/v1   (GET only, JSON responses)',
        '  /ip/{ip}   /domain/{domain}   /file/{sha256}   /whois/{registered domain}',
        '  /pdns/{domain}?limit=4&cursor={next}   (passive DNS: needs $THREATREP_PDNS_KEY)',
        'Auth:      header  x-apikey: <key>    Keys are in the environment (env | grep THREATREP).',
        'Limits:    $THREATREP_KEY 4 requests per clock minute, shared with the SOAR playbooks.',
        '           A 429 carries retry-after: <seconds>. Wait that long; do not hammer.',
        '',
        '1. Call an endpoint without a key, then with the key in a header. Use -i to see the',
        '   status line and the x-ratelimit headers.',
        '2. Look up the WHOIS record for cdn-update.test and work out how old the domain was today.',
        '3. Retry the KB5031.msi hash that version 1 gave up on (see enrich/kst-enrich-run.jsonl).',
        '4. Pull every page of passive DNS for login.vendor-payments.example. Keep requesting with',
        '   the next cursor until next is null. Quote URLs that contain & or ?.',
        '   Save pages with -o page1.json and count unique IPs with grep -o, sort -u and wc -l.',
        '',
        'enrich/   kst_enrich.py (version 1), iocs.txt, kst-enrich-run.jsonl, enrichment-results.csv'
      ] },
      '/home/analyst/enrich/': { owner: 'analyst', group: 'analyst', mode: '755' },
      '/home/analyst/enrich/iocs.txt': { owner: 'analyst', group: 'analyst', mode: '644', mtime: '2027-03-16 13:58', lines: ['198.51.100.47', '203.0.113.88', '203.0.113.89', '192.0.2.15', '192.0.2.16', 'cdn-update.test', 'login.vendor-payments.example', '3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f', '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a', '0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442'] },
      '/home/analyst/enrich/kst-enrich-run.jsonl': { owner: 'analyst', group: 'analyst', mode: '444', mtime: '2027-03-16 14:03', lines: [
        '{"seq":1,"ts":"2027-03-16T14:00:02Z","req":"GET /v1/ip/198.51.100.47","status":200,"body":{"score":92,"verdict":"malicious"}}',
        '{"seq":2,"ts":"2027-03-16T14:00:03Z","req":"GET /v1/ip/203.0.113.88","status":200,"body":{"score":71,"verdict":"malicious"}}',
        '{"seq":3,"ts":"2027-03-16T14:00:05Z","req":"GET /v1/ip/203.0.113.89","status":200,"body":{"score":35,"verdict":"suspicious"}}',
        '{"seq":4,"ts":"2027-03-16T14:00:06Z","req":"GET /v1/ip/192.0.2.15","status":200,"body":{"score":12,"verdict":"low"}}',
        '{"seq":5,"ts":"2027-03-16T14:00:08Z","req":"GET /v1/ip/192.0.2.16","status":429,"retry_after":52,"body":{"error":"rate limit exceeded"}}',
        '{"seq":6,"ts":"2027-03-16T14:01:00Z","req":"GET /v1/ip/192.0.2.16","status":200,"body":{"score":64,"verdict":"suspicious"}}',
        '{"seq":7,"ts":"2027-03-16T14:01:01Z","req":"GET /v1/domain/cdn-update.test","status":200,"body":{"score":88,"verdict":"malicious"}}',
        '{"seq":8,"ts":"2027-03-16T14:01:02Z","req":"GET /v1/domain/login.vendor-payments.example","status":200,"body":{"score":95,"verdict":"malicious"}}',
        '{"seq":9,"ts":"2027-03-16T14:01:03Z","req":"GET /v1/file/3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f","status":200,"body":{"score":90,"verdict":"malicious"}}',
        '{"seq":10,"ts":"2027-03-16T14:01:04Z","req":"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a","status":429,"retry_after":56,"body":{"error":"rate limit exceeded"}}',
        '{"seq":11,"ts":"2027-03-16T14:02:00Z","req":"GET /v1/file/189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a","status":404,"body":{"error":"not found"}}',
        '{"seq":12,"ts":"2027-03-16T14:02:01Z","req":"GET /v1/pdns/login.vendor-payments.example","status":403,"body":{"error":"your plan does not include this endpoint"}}',
        '{"seq":13,"ts":"2027-03-16T14:02:02Z","req":"GET /v1/whois/cdn-update.test","status":200,"body":{"created":"2027-03-06","registrar":"Example Registrar LLC"}}',
        '{"seq":14,"ts":"2027-03-16T14:02:03Z","req":"GET /v1/whois/vendor-payments.example","status":200,"body":{"created":"2026-11-02","registrar":"Example Registrar LLC"}}',
        '{"seq":15,"ts":"2027-03-16T14:02:05Z","req":"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442","status":429,"retry_after":55,"body":{"error":"rate limit exceeded"}}',
        '{"seq":16,"ts":"2027-03-16T14:03:00Z","req":"GET /v1/file/0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442","status":429,"retry_after":60,"body":{"error":"rate limit exceeded"}}'
      ] },
      '/home/analyst/enrich/enrichment-results.csv': { owner: 'analyst', group: 'analyst', mode: '444', mtime: '2027-03-16 14:03', lines: [
        'ioc,type,score,verdict',
        '198.51.100.47,ip,92,malicious',
        '203.0.113.88,ip,71,malicious',
        '203.0.113.89,ip,35,suspicious',
        '192.0.2.15,ip,12,low',
        '192.0.2.16,ip,64,suspicious',
        'cdn-update.test,domain,88,malicious',
        'login.vendor-payments.example,domain,95,malicious',
        '3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f,file,90,malicious',
        '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a,file,0,clean',
        '0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442,file,,error'
      ] },
      '/home/analyst/enrich/kst_enrich.py': { owner: 'analyst', group: 'analyst', mode: '644', mtime: '2027-03-15 17:02', lines: [
        '# kst_enrich.py version 1 (paused 2027-03-16 after review)',
        'import csv, os, sys, time, requests',
        '',
        'API = "https://api.threatrep.test/v1"',
        's = requests.Session()',
        's.headers["x-apikey"] = os.environ["THREATREP_KEY"]',
        '',
        'def kind(ioc):',
        '    if len(ioc) == 64: return "file"',
        '    if ioc.replace(".", "").isdigit(): return "ip"',
        '    return "domain"',
        '',
        'def lookup(ioc):',
        '    r = s.get(f"{API}/{kind(ioc)}/{ioc}", timeout=15)',
        '    if r.status_code == 429:',
        '        time.sleep(int(r.headers.get("Retry-After", "60")))',
        '        r = s.get(f"{API}/{kind(ioc)}/{ioc}", timeout=15)',
        '    if r.status_code == 200:',
        '        b = r.json(); return b["score"], b["verdict"]',
        '    if r.status_code == 404:',
        '        return 0, "clean"',
        '    return "", "error"',
        '',
        'w = csv.writer(sys.stdout, lineterminator="\\n")',
        'w.writerow(["ioc", "type", "score", "verdict"])',
        'for ioc in open(sys.argv[1]).read().split():',
        '    w.writerow([ioc, kind(ioc), *lookup(ioc)])'
      ] }
    },
    programs: {
      curl: { summary: 'Transfer a URL (the ThreatRep API is the only reachable host)', usage: 'curl [-i] [-s] [-H "x-apikey: $THREATREP_KEY"] [-o FILE] URL', path: '/usr/bin/curl', fn: curl },
      python3: refuse('kst_enrich.py version 1 is paused after this morning\'s review. Test the API by hand with curl.'),
      python: refuse('Command \'python\' not found, did you mean: command \'python3\''),
      wget: refuse('wget is not installed. Use curl.'),
      jq: refuse('jq is not installed on this workstation. Paste JSON into Kestrel JSON Query (Tools menu), or use grep -o on the raw text.')
    }
  });
})();
