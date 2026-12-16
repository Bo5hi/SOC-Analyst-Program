(function () {
  var FLASH = [
    '==== PASTED FROM TCM-ISAC FLASH 2027-031 (PDF copy, formatting lost) ====',
    'TLP:AMBER   Issued 2027-03-15 06:40 UTC',
    'Campaign: PUMPKIN WIRE (invoice fraud + loader), targeting manufacturers in MO/KS',
    '',
    '1. Delivery',
    'Lures claim to be overdue invoices. Links point to',
    'hxxps://login[.]vendor-payments[.]example/portal/invoice.php and the',
    'reply-to is billing[@]vendor-payments[.]example. Mail was relayed through',
    'smtp(.)invoicing-portal(.)example [203.0.113.89].',
    '',
    '2. Payload',
    'invoice_0315.pdf.js  SHA256 3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f',
    '                     SHA1   661b65919033d3ed8584008863b3745293259870',
    '                     MD5    a8ae4b39b7f011234fa54bae6043fbe6',
    'The .js downloads a second stage from hxxp://cdn-update[.]test/kb/KB5031.msi',
    '(SHA256 0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442),',
    'which drops svchelper.dll',
    '(SHA256 189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a).',
    '',
    '3. C2 / infrastructure (member submissions, NOT deduplicated)',
    '  member A: 198[.]51[.]100[.]47:8080        beacon every 300s',
    '  member B: 198.51.100.47                    same host',
    '  member C: 203.0.113.88                     hosts the payment portal',
    '  member C: 192.0.2.15, 192.0.2.16, 192.0.2.15    staging',
    '  member D: 198.51.100.300                   (typo, see correction)',
    '  member D correction: 198.51.100.30',
    '  member D: Cdn-Update.TEST and files.cdn-update.test',
    '  member E: loader hash as printed by their EDR:',
    '            3F8749DAF6281794D5EBA15BBBD12AF0FA4AD8264799124AA876121A270F619F',
    '  member E: loader version string v2.4.1 (not an IOC)',
    '',
    '==== KESTREL ANALYST NOTES (mchen, 2027-03-15 16:10 CDT) ====',
    'Proxy shows 10.10.20.15 (KST-FIN-WS-014, dlang) fetched hxxp://cdn-update[.]test/kb/KB5031.msi',
    'at 2027-03-15 20:58 UTC. Our egress 203.0.113.5 appears in their portal logs.',
    'Same host also queried files.cdn-update.test. dlang reported the lure to',
    'phishing@kestrelmfg.example. Lookups from 10.10.20.15 to KST-DC-01 (10.20.1.10) are normal.',
    'TODO: block domains + IPs, sweep for hashes, enrich everything.'
  ];

  var SCRIPT = [
    'import csv, re, sys',
    '',
    'OCTET = r"(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)"',
    'IPV4 = re.compile(rf"\\b(?:{OCTET}\\.){{3}}{OCTET}\\b")',
    'DOMAIN = re.compile(r"\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:example|test)\\b", re.I)',
    'SHA256 = re.compile(r"\\b[a-fA-F0-9]{64}\\b")',
    '',
    'def refang(s):',
    '    s = re.sub(r"hxxp", "http", s, flags=re.I)',
    '    for old in ("[.]", "(.)", "{.}", "[dot]"):',
    '        s = s.replace(old, ".")',
    '    return s.replace("[@]", "@")',
    '',
    'def own_ip(ip):',
    '    a, b, c, d = (int(x) for x in ip.split("."))',
    '    return a == 10 or ((a, b, c) == (203, 0, 113) and d in range(1, 21))',
    '',
    'def own_domain(d):',
    '    return d == "kestrelmfg.example" or d.endswith(".kestrelmfg.example")',
    '',
    'text = refang(open(sys.argv[1], encoding="utf-8").read())',
    'ips = sorted({ip for ip in IPV4.findall(text) if not own_ip(ip)})',
    'domains = sorted({d.lower() for d in DOMAIN.findall(text) if not own_domain(d.lower())})',
    'hashes = sorted({h.lower() for h in SHA256.findall(text)})',
    '',
    'with open("iocs.csv", "w", newline="", encoding="utf-8") as f:',
    '    w = csv.writer(f, lineterminator="\\n")',
    '    w.writerow(["type", "ioc"])',
    '    w.writerows([("ipv4", x) for x in ips] + [("domain", x) for x in domains] + [("sha256", x) for x in hashes])',
    'print(len(ips), "external IPv4,", len(domains), "domains,", len(hashes), "SHA256")'
  ];
  var SCRIPT_TEXT = SCRIPT.join('\n') + '\n';

  function uniqSorted(list) {
    var seen = {}, out = [];
    list.forEach(function (x) { if (!seen[x]) { seen[x] = 1; out.push(x); } });
    return out.sort();
  }
  function extract(text) {
    text = text.replace(/hxxp/gi, 'http');
    ['[.]', '(.)', '{.}', '[dot]'].forEach(function (o) { text = text.split(o).join('.'); });
    text = text.split('[@]').join('@');
    var oct = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
    var ipv4 = new RegExp('\\b(?:' + oct + '\\.){3}' + oct + '\\b', 'g');
    var dom = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:example|test)\b/gi;
    var sha = /\b[a-fA-F0-9]{64}\b/g;
    var ownIp = function (ip) { var p = ip.split('.').map(Number); return p[0] === 10 || (p[0] === 203 && p[1] === 0 && p[2] === 113 && p[3] >= 1 && p[3] <= 20); };
    var ownDom = function (d) { return d === 'kestrelmfg.example' || /\.kestrelmfg\.example$/.test(d); };
    var ips = uniqSorted((text.match(ipv4) || []).filter(function (x) { return !ownIp(x); }));
    var doms = uniqSorted((text.match(dom) || []).map(function (x) { return x.toLowerCase(); }).filter(function (x) { return !ownDom(x); }));
    var hs = uniqSorted((text.match(sha) || []).map(function (x) { return x.toLowerCase(); }));
    return { ips: ips, domains: doms, hashes: hs };
  }

  function python3(args, ctx) {
    if (!args.length) return { err: 'Interactive Python is not available in this lab. Run a script, for example:\n  python3 scripts/ioc_extract.py reports/pumpkin-wire-flash.txt', code: 1 };
    if (args[0] === '--version' || args[0] === '-V') return 'Python 3.10.12';
    if (args[0] === '-c' || args[0] === '-m') return { err: 'python3 ' + args[0] + ' is not available in this lab. Run one of the scripts in ~/scripts.', code: 2 };
    var script = args[0], full = ctx.resolve(script);
    var src = ctx.read(script);
    if (src == null) return { err: "python3: can't open file '" + full + "': [Errno 2] No such file or directory", code: 2 };
    if (src !== SCRIPT_TEXT) return { err: 'Kestrel Terminal runs the shipped analyst scripts only, unchanged. Run ~/scripts/ioc_extract.py, or copy it with cp and keep it identical.', code: 1 };
    var tb = function (line, code, err) {
      return { err: ['Traceback (most recent call last):', '  File "' + full + '", line ' + line + ', in <module>', '    ' + code, err].join('\n'), code: 1 };
    };
    if (args.length < 2) return tb(21, 'text = refang(open(sys.argv[1], encoding="utf-8").read())', 'IndexError: list index out of range');
    var input = ctx.read(args[1]);
    if (input == null) {
      if (ctx.exists(args[1])) return tb(21, 'text = refang(open(sys.argv[1], encoding="utf-8").read())', "IsADirectoryError: [Errno 21] Is a directory: '" + args[1] + "'");
      return tb(21, 'text = refang(open(sys.argv[1], encoding="utf-8").read())', "FileNotFoundError: [Errno 2] No such file or directory: '" + args[1] + "'");
    }
    var r = extract(input);
    var rows = ['type,ioc'];
    r.ips.forEach(function (x) { rows.push('ipv4,' + x); });
    r.domains.forEach(function (x) { rows.push('domain,' + x); });
    r.hashes.forEach(function (x) { rows.push('sha256,' + x); });
    var e = ctx.write('iocs.csv', rows.join('\n') + '\n');
    if (e) return tb(26, 'with open("iocs.csv", "w", newline="", encoding="utf-8") as f:', "PermissionError: [Errno 13] Permission denied: 'iocs.csv'");
    return r.ips.length + ' external IPv4, ' + r.domains.length + ' domains, ' + r.hashes.length + ' SHA256';
  }

  function refuse(msg) { return { summary: msg, usage: '', hide: true, fn: function () { return { err: msg, code: 1 }; } }; }

  SOC_TOOLS.registerData('terminal', 'w10-ioc-shell', {
    title: 'Week 10 Monday: IOC extraction on KST-IT-WS-008',
    flavor: 'bash',
    hostname: 'kst-it-ws-008',
    fqdn: 'kst-it-ws-008.corp.kestrelmfg.example',
    ip: '10.10.40.18',
    user: 'analyst',
    now: '2027-03-15 21:20:00',
    uname: { release: '5.15.153.1-microsoft-standard-WSL2', version: '#1 SMP Fri Mar 29 23:14:13 UTC 2024' },
    brief: '<p>Monday 2027-03-15. You are on the SOC analysis shell of KST-IT-WS-008 (Ubuntu under WSL). The PUMPKIN WIRE flash report is in <code>~/reports</code>, the lesson\'s extraction script is in <code>~/scripts</code>, and today\'s proxy log is in <code>~/logs</code>. Start with <code>cat README.txt</code>.</p>',
    motd: [
      'Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.153.1-microsoft-standard-WSL2 x86_64)',
      '',
      ' KST-IT-WS-008  SOC analysis shell (WSL)   Kestrel Manufacturing',
      ' Outbound internet access from this shell is disabled.',
      ''
    ],
    hints: [
      { cmd: 'cat README.txt', note: 'The exercises' },
      { cmd: 'grep -n "SHA256" reports/pumpkin-wire-flash.txt', note: 'Lines that mention SHA256' },
      { cmd: "sed -e 's/\\[\\.\\]/./g' -e 's/(\\.)/./g' -e 's/\\[@\\]/@/g' reports/pumpkin-wire-flash.txt > /tmp/flash.txt", note: 'Refang into a copy' },
      { cmd: 'cat scripts/ioc_extract.py', note: 'Read the script before you run it' },
      { cmd: 'head -5 logs/proxy-2027-03-15.log', note: 'Proxy log format' }
    ],
    defaults: { owner: 'root', group: 'root', mtime: '2027-03-01 09:00' },
    env: { EDITOR: 'nano' },
    fs: {
      '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\n',
      '/etc/group': 'root:x:0:\nanalyst:x:1000:\n',
      '/home/analyst/': { owner: 'analyst', group: 'analyst', mode: '750' },
      '/home/analyst/README.txt': { owner: 'analyst', group: 'analyst', mtime: '2027-03-15 21:12', lines: [
        'Week 10 Monday: PUMPKIN WIRE IOC extraction',
        '',
        'reports/pumpkin-wire-flash.txt   the ISAC flash report exactly as pasted into the ticket',
        'scripts/ioc_extract.py           the lesson script: refang, extract, normalize, dedupe, write iocs.csv',
        'logs/proxy-2027-03-15.log        Kestrel proxy log, 2027-03-15 13:00-21:15 UTC',
        '                                 fields: time src_ip src_host user method url status bytes',
        '',
        '1. Refang a copy of the report with sed (the original is read-only; write to /tmp or ~).',
        '2. Count unique valid IPv4 addresses with grep -oE, sort -u and wc -l. Octets 0-255 only,',
        '   and remember grep -E has no \\d: use [0-9].',
        '3. Count unique SHA256 values. Hashes come in two cases: normalize with tr before sort -u.',
        '4. Run the script:  python3 scripts/ioc_extract.py reports/pumpkin-wire-flash.txt',
        '   Compare its counts with yours, then look at iocs.csv.',
        '5. Sweep the proxy log for the external IOCs: build a pattern file from iocs.csv',
        '   (cut and tail are enough) and use grep -F -f. Then think about -w.'
      ] },
      '/home/analyst/reports/': { owner: 'analyst', group: 'analyst', mode: '755' },
      '/home/analyst/reports/pumpkin-wire-flash.txt': { owner: 'analyst', group: 'analyst', mode: '444', mtime: '2027-03-15 16:10', lines: FLASH },
      '/home/analyst/scripts/': { owner: 'analyst', group: 'analyst', mode: '755' },
      '/home/analyst/scripts/ioc_extract.py': { owner: 'analyst', group: 'analyst', mode: '644', mtime: '2027-03-12 16:40', content: SCRIPT_TEXT },
      '/home/analyst/logs/': { owner: 'analyst', group: 'analyst', mode: '755' },
      '/home/analyst/logs/proxy-2027-03-15.log': { owner: 'analyst', group: 'analyst', mode: '444', mtime: '2027-03-15 21:15', blob: 'w10-ioc-shell--proxy' }
    },
    programs: {
      python3: { summary: 'Run a Python 3 script from ~/scripts', usage: 'python3 SCRIPT.py [ARGS]', path: '/usr/bin/python3', fn: python3 },
      python: refuse('Command \'python\' not found, did you mean: command \'python3\''),
      curl: refuse('Kestrel Terminal: outbound network access is disabled on this shell. Tomorrow\'s lab gives you an API to call.'),
      wget: refuse('Kestrel Terminal: outbound network access is disabled on this shell.'),
      jq: refuse('jq is not installed on this workstation. Use Kestrel JSON Query (Tools menu) for JSON.')
    }
  });
})();
