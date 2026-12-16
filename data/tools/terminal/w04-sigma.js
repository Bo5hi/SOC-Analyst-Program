(function () {
  var SYSMON_ST = 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational';

  function yamlScalar(s, ln) {
    s = s.trim();
    if (s === '' || s === '~' || s === 'null') return null;
    if (s[0] === "'") {
      if (s.length < 2 || s[s.length - 1] !== "'") throw new Error('line ' + ln + ': a single-quoted value is not closed');
      return s.slice(1, -1).replace(/''/g, "'");
    }
    if (s[0] === '"') {
      if (s.length < 2 || s[s.length - 1] !== '"') throw new Error('line ' + ln + ': a double-quoted value is not closed');
      return s.slice(1, -1).replace(/\\(["\\nt])/g, function (m, c) { return c === 'n' ? '\n' : c === 't' ? '\t' : c; });
    }
    if (s[0] === '[' && s[s.length - 1] === ']') return s.slice(1, -1).split(',').map(function (x) { return yamlScalar(x, ln); }).filter(function (x) { return x !== null; });
    return s;
  }
  function stripComment(t) {
    var q = null;
    for (var i = 0; i < t.length; i++) {
      var c = t[i];
      if (q) { if (c === q) q = null; continue; }
      if (c === "'" || c === '"') { if (i === 0 || /[\s:\-\[,]/.test(t[i - 1])) q = c; continue; }
      if (c === '#' && (i === 0 || /\s/.test(t[i - 1]))) return t.slice(0, i);
    }
    return t;
  }
  function parseYaml(text) {
    var L = [];
    String(text).split(/\r?\n/).forEach(function (raw, i) {
      if (/^ *\t/.test(raw)) throw new Error('line ' + (i + 1) + ': tabs are not allowed for indentation in YAML');
      var t = stripComment(raw).replace(/\s+$/, '');
      if (!t.trim() || t.trim() === '---') return;
      L.push({ ind: t.match(/^ */)[0].length, text: t.trim(), ln: i + 1 });
    });
    var pos = 0;
    function keyVal(text, ln) {
      var m = /^("[^"]*"|'[^']*'|[^:'"][^:]*?):(?:\s+(.*)|$)/.exec(text);
      if (!m) throw new Error('line ' + ln + ': expected "key: value" but found "' + text + '"');
      return [yamlScalar(m[1], ln), m[2] === undefined ? '' : m[2]];
    }
    function block(ind) {
      if (pos >= L.length) return null;
      var first = L[pos];
      if (first.ind !== ind) throw new Error('line ' + first.ln + ': unexpected indentation');
      if (/^-(\s|$)/.test(first.text)) {
        var arr = [];
        while (pos < L.length && L[pos].ind === ind && /^-(\s|$)/.test(L[pos].text)) {
          var ln = L[pos], rest = ln.text.replace(/^-\s*/, '');
          pos++;
          if (rest === '') { arr.push(pos < L.length && L[pos].ind > ind ? block(L[pos].ind) : null); continue; }
          if (/^[^'"\s][^:]*:(\s|$)/.test(rest) || /^("[^"]*"|'[^']*'):(\s|$)/.test(rest)) {
            var obj = {}, kv = keyVal(rest, ln.ln), sub = ind + 2;
            obj[kv[0]] = kv[1] === '' ? (pos < L.length && L[pos].ind > sub ? block(L[pos].ind) : null) : yamlScalar(kv[1], ln.ln);
            if (pos < L.length && L[pos].ind === sub && !/^-(\s|$)/.test(L[pos].text)) { var more = block(sub); Object.keys(more).forEach(function (k) { obj[k] = more[k]; }); }
            arr.push(obj);
            continue;
          }
          arr.push(yamlScalar(rest, ln.ln));
        }
        if (pos < L.length && L[pos].ind > ind) throw new Error('line ' + L[pos].ln + ': unexpected indentation');
        return arr;
      }
      var map = {};
      while (pos < L.length && L[pos].ind === ind) {
        var cur = L[pos];
        if (/^-(\s|$)/.test(cur.text)) throw new Error('line ' + cur.ln + ': a list item where a "key: value" was expected');
        var p = keyVal(cur.text, cur.ln);
        pos++;
        if (Object.prototype.hasOwnProperty.call(map, p[0])) throw new Error('line ' + cur.ln + ': duplicate key "' + p[0] + '"');
        if (p[1] === '') {
          if (pos < L.length && (L[pos].ind > ind || (L[pos].ind === ind && /^-(\s|$)/.test(L[pos].text)))) map[p[0]] = block(L[pos].ind);
          else map[p[0]] = null;
        } else map[p[0]] = yamlScalar(p[1], cur.ln);
      }
      if (pos < L.length && L[pos].ind > ind) throw new Error('line ' + L[pos].ln + ': unexpected indentation');
      return map;
    }
    if (!L.length) throw new Error('the file is empty');
    var doc = block(L[0].ind);
    if (pos < L.length) throw new Error('line ' + L[pos].ln + ': unexpected indentation');
    return doc;
  }

  var MODS = { contains: 1, startswith: 1, endswith: 1, all: 1, windash: 1, cidr: 1 };
  var UNSUPPORTED = { re: 1, base64: 1, base64offset: 1, wide: 1, utf16le: 1, utf16be: 1, utf16: 1, exists: 1, fieldref: 1, gt: 1, gte: 1, lt: 1, lte: 1, expand: 1, i: 1, m: 1, s: 1, cased: 1 };

  function sigmaError(msg) { var e = new Error(msg); e.sigma = true; return e; }

  function fieldCond(key, val) {
    var parts = String(key).split('|'), field = parts[0], mods = parts.slice(1);
    if (!field) throw sigmaError('a detection field name is empty in "' + key + '"');
    mods.forEach(function (m) {
      if (UNSUPPORTED[m]) throw sigmaError('modifier "' + m + '" is valid Sigma but is not available in the Kestrel lab build of sigma-cli');
      if (!MODS[m]) throw sigmaError('unknown modifier "' + m + '" in "' + key + '"');
    });
    var vals = Array.isArray(val) ? val : [val];
    var kind = mods.indexOf('cidr') >= 0 ? 'cidr' : mods.indexOf('contains') >= 0 ? 'contains' : mods.indexOf('startswith') >= 0 ? 'startswith' : mods.indexOf('endswith') >= 0 ? 'endswith' : 'exact';
    var items = [];
    vals.forEach(function (v) {
      v = v === null ? '' : String(v);
      var variants = [v];
      if (mods.indexOf('windash') >= 0) {
        var alt = v.replace(/(^|\s)-/g, '$1/'), alt2 = v.replace(/(^|\s)-/g, '$1\u2013');
        if (alt !== v) variants.push(alt, alt2);
      }
      var group = variants.map(function (x) { return { m: true, field: field, kind: kind, value: x }; });
      items.push(group.length === 1 ? group[0] : { op: 'or', items: group });
    });
    if (items.length === 1) return items[0];
    return { op: mods.indexOf('all') >= 0 ? 'and' : 'or', items: items };
  }
  function itemAst(name, def) {
    if (def && typeof def === 'object' && !Array.isArray(def)) {
      var keys = Object.keys(def);
      if (!keys.length) throw sigmaError('detection item "' + name + '" is empty');
      var parts = keys.map(function (k) { return fieldCond(k, def[k]); });
      return parts.length === 1 ? parts[0] : { op: 'and', items: parts };
    }
    if (Array.isArray(def) && def.length && def.every(function (x) { return x && typeof x === 'object' && !Array.isArray(x); })) {
      var alts = def.map(function (x, i) { return itemAst(name + '[' + i + ']', x); });
      return alts.length === 1 ? alts[0] : { op: 'or', items: alts };
    }
    throw sigmaError('detection item "' + name + '" is a keyword list; keyword searches are not used in Kestrel rules (use a field such as CommandLine)');
  }
  function parseCondition(cond, items) {
    var toks = String(cond).match(/\(|\)|[^\s()]+/g) || [], p = 0, used = {};
    if (!toks.length) throw sigmaError('the condition is empty');
    function peek() { return toks[p] && toks[p].toLowerCase(); }
    function expr() { var a = andE(); var list = [a]; while (peek() === 'or') { p++; list.push(andE()); } return list.length === 1 ? a : { op: 'or', items: list }; }
    function andE() { var a = notE(); var list = [a]; while (peek() === 'and') { p++; list.push(notE()); } return list.length === 1 ? a : { op: 'and', items: list }; }
    function notE() { if (peek() === 'not') { p++; return { op: 'not', item: notE() }; } return prim(); }
    function prim() {
      var t = toks[p];
      if (t === undefined) throw sigmaError('the condition "' + cond + '" ends too early');
      if (t === '(') { p++; var e = expr(); if (toks[p] !== ')') throw sigmaError('a parenthesis in the condition is not closed'); p++; return e; }
      if (t === ')') throw sigmaError('unexpected ")" in the condition');
      var lt = t.toLowerCase();
      if ((lt === '1' || lt === 'all' || lt === 'any') && (toks[p + 1] || '').toLowerCase() === 'of') {
        var target = toks[p + 2];
        if (!target) throw sigmaError('"' + t + ' of" needs a target in the condition');
        p += 3;
        var names = Object.keys(items).filter(function (n) {
          if (target.toLowerCase() === 'them') return n.charAt(0) !== '_';
          var re = new RegExp('^' + target.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
          return re.test(n);
        });
        if (!names.length) throw sigmaError('condition "' + t + ' of ' + target + '" matches no detection item');
        names.forEach(function (n) { used[n] = 1; });
        var asts = names.map(function (n) { return items[n]; });
        return asts.length === 1 ? asts[0] : { op: lt === 'all' ? 'and' : 'or', items: asts };
      }
      if (lt === 'and' || lt === 'or' || lt === 'of') throw sigmaError('unexpected "' + t + '" in the condition');
      if (!Object.prototype.hasOwnProperty.call(items, t)) { var e2 = sigmaError('condition references unknown detection item \'' + t + '\''); e2.ident = t; throw e2; }
      p++;
      used[t] = 1;
      return items[t];
    }
    var ast = expr();
    if (p < toks.length) throw sigmaError('unexpected "' + toks[p] + '" in the condition');
    return { ast: ast, used: used };
  }

  function loadRule(text) {
    var doc;
    try { doc = parseYaml(text); } catch (e) { throw sigmaError('YAML error: ' + e.message); }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw sigmaError('a Sigma rule must be a YAML mapping');
    if (!doc.detection || typeof doc.detection !== 'object' || Array.isArray(doc.detection)) throw sigmaError('the rule has no detection section');
    if (!doc.detection.condition) throw sigmaError('the detection section has no condition');
    if (!doc.logsource || typeof doc.logsource !== 'object') throw sigmaError('the rule has no logsource section');
    var items = {};
    Object.keys(doc.detection).forEach(function (k) { if (k !== 'condition' && k !== 'timeframe') items[k] = itemAst(k, doc.detection[k]); });
    var cond = Array.isArray(doc.detection.condition) ? doc.detection.condition.join(' or ') : doc.detection.condition;
    var c = parseCondition(cond, items);
    return { doc: doc, ast: c.ast, used: c.used, items: items };
  }

  var ECS = { Image: 'process.executable', ParentImage: 'process.parent.executable', CommandLine: 'process.command_line', ParentCommandLine: 'process.parent.command_line', OriginalFileName: 'process.pe.original_file_name', User: 'user.name', EventID: 'event.code', SourceImage: 'process.executable', TargetUserName: 'user.name', IpAddress: 'source.ip', ServiceName: 'service.name', DestinationIp: 'destination.ip', DestinationPort: 'destination.port', SourceIp: 'source.ip', Hashes: 'process.hash.sha256', CurrentDirectory: 'process.working_directory', TargetFilename: 'file.path', QueryName: 'dns.question.name' };
  function mapField(f, pipes) {
    var out = f;
    if (pipes.ecs) out = ECS[f] || ('winlog.event_data.' + f);
    if (pipes.splunk && f === 'EventID') out = 'EventCode';
    return out;
  }
  function splunkPrefix(ls) {
    var cat = (ls.category || '').toLowerCase(), svc = (ls.service || '').toLowerCase(), prod = (ls.product || '').toLowerCase();
    if (prod !== 'windows') throw sigmaError('pipeline kestrel_splunk: no Kestrel index for product "' + (ls.product || '') + '"');
    var sys = 'index=wineventlog sourcetype="' + SYSMON_ST + '"';
    if (cat === 'process_creation') return sys + ' EventCode=1';
    if (cat === 'network_connection') return sys + ' EventCode=3';
    if (cat === 'process_access') return sys + ' EventCode=10';
    if (cat === 'file_event') return sys + ' EventCode=11';
    if (cat === 'registry_set') return sys + ' EventCode=13';
    if (cat === 'dns_query') return sys + ' EventCode=22';
    if (cat) throw sigmaError('pipeline kestrel_splunk: no Kestrel index for category "' + ls.category + '"');
    if (svc === 'security') return 'index=wineventlog sourcetype="WinEventLog:Security"';
    if (svc === 'system') return 'index=wineventlog sourcetype="WinEventLog:System"';
    if (svc === 'sysmon') return sys;
    throw sigmaError('pipeline kestrel_splunk: logsource needs a category or a service (security, system, sysmon)');
  }

  function patOf(m) {
    var v = m.value;
    if (m.kind === 'contains') return '*' + v + '*';
    if (m.kind === 'startswith') return v + '*';
    if (m.kind === 'endswith') return '*' + v;
    return v;
  }
  function isOr(n) { return n.op === 'or'; }
  function sameFieldOr(n) {
    return isOr(n) && n.items.every(function (x) { return x.m && x.kind !== 'cidr' && x.field === n.items[0].field; });
  }

  function splQ(s) { return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }
  function splVal(field, v) { return /^\d+$/.test(v) && /^(EventCode|EventID|event\.code)$/.test(field) ? v : splQ(v); }
  function toSpl(n, pipes) {
    if (n.m) { var f = mapField(n.field, pipes); return f + '=' + splVal(f, patOf(n)); }
    if (n.op === 'not') { var s = toSpl(n.item, pipes); return 'NOT ' + (n.item.m ? s : (n.item.op === 'or' && !sameFieldOr(n.item) ? s : '(' + s + ')')); }
    if (sameFieldOr(n)) { var ff = mapField(n.items[0].field, pipes); return ff + ' IN (' + n.items.map(function (x) { return splVal(ff, patOf(x)); }).join(', ') + ')'; }
    if (n.op === 'or') return '(' + n.items.map(function (x) { return toSpl(x, pipes); }).join(' OR ') + ')';
    return n.items.map(function (x) { var s = toSpl(x, pipes); return x.op === 'and' ? '(' + s + ')' : s; }).join(' ');
  }

  function luceneEsc(s) { return s.replace(/([+\-=&|><!(){}\[\]^"~?:\\\/ ])/g, '\\$1'); }
  function luceneVal(m) { return patOf(m).split('*').map(luceneEsc).join('*'); }
  function toLucene(n, pipes) {
    if (n.m) return mapField(n.field, pipes) + ':' + luceneVal(n);
    if (n.op === 'not') return 'NOT ' + (n.item.m ? toLucene(n.item, pipes) : '(' + toLucene(n.item, pipes) + ')');
    if (sameFieldOr(n)) return mapField(n.items[0].field, pipes) + ':(' + n.items.map(luceneVal).join(' OR ') + ')';
    if (n.op === 'or') return '(' + n.items.map(function (x) { return toLucene(x, pipes); }).join(' OR ') + ')';
    return n.items.map(function (x) { var s = toLucene(x, pipes); return x.op === 'and' ? '(' + s + ')' : s; }).join(' AND ');
  }

  function esqStr(s) { return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'; }
  function esqLike(s) { return '"' + s.toLowerCase().replace(/\\/g, '\\\\\\\\').replace(/"/g, '\\"') + '"'; }
  function toEsql(n, pipes) {
    if (n.m) {
      var f = mapField(n.field, pipes), v = n.value;
      if (/^\d+$/.test(v) && n.kind === 'exact') return f + ' == ' + esqStr(v);
      var lf = 'TO_LOWER(' + f + ')', inner = v.indexOf('*') >= 0;
      if (n.kind === 'cidr') return 'CIDR_MATCH(' + f + ', ' + esqStr(v) + ')';
      if (!inner && n.kind === 'exact') return lf + ' == ' + esqStr(v.toLowerCase());
      if (!inner && n.kind === 'endswith') return 'ENDS_WITH(' + lf + ', ' + esqStr(v.toLowerCase()) + ')';
      if (!inner && n.kind === 'startswith') return 'STARTS_WITH(' + lf + ', ' + esqStr(v.toLowerCase()) + ')';
      return lf + ' LIKE ' + esqLike(patOf(n));
    }
    if (n.op === 'not') return 'NOT (' + toEsql(n.item, pipes) + ')';
    if (n.op === 'or') return '(' + n.items.map(function (x) { return toEsql(x, pipes); }).join(' OR ') + ')';
    return n.items.map(function (x) { var s = toEsql(x, pipes); return x.op === 'and' ? '(' + s + ')' : s; }).join(' AND ');
  }

  var PIPELINES = {
    splunk_windows: { splunk: true, desc: 'Sigma Windows field names to Splunk Windows add-on names (EventID becomes EventCode)' },
    kestrel_splunk: { splunk: true, kestrel: true, desc: 'splunk_windows plus Kestrel\'s index and sourcetype for each log source (pipelines/kestrel_splunk.yml)' },
    ecs_windows: { ecs: true, desc: 'Sigma Windows field names to Elastic Common Schema names (Image becomes process.executable)' }
  };
  var TARGETS = { splunk: 'Splunk SPL (Kestrel Search runs this)', lucene: 'Elasticsearch Lucene query (Kibana Lucene mode, custom query rules)', esql: 'Elasticsearch ES|QL query (Discover ES|QL mode, ES|QL rules)' };

  function yamlFiles(ctx, p) {
    var sh = ctx.sh, w = sh.fs.walk(sh.resolve(p), true);
    if (w.err) return { err: p + ': no such file or directory' };
    if (w.node.type !== 'd') return { files: [p] };
    var out = [];
    (function rec(node, prefix) {
      sh.fs.list(node).forEach(function (c) {
        var q = prefix.replace(/\/+$/, '') + '/' + c.name;
        if (c.type === 'd') rec(c, q); else if (/\.ya?ml$/i.test(c.name)) out.push(q);
      });
    })(w.node, p);
    return { files: out };
  }
  function gather(ctx, paths) {
    var files = [], errs = [];
    paths.forEach(function (p) { var r = yamlFiles(ctx, p); if (r.err) errs.push(r.err); else files = files.concat(r.files); });
    return { files: files, errs: errs };
  }

  var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  var STATUS = ['experimental', 'test', 'stable', 'deprecated', 'unsupported'];
  var LEVEL = ['informational', 'low', 'medium', 'high', 'critical'];

  function check(ctx, paths) {
    if (!paths.length) return { err: 'Usage: sigma check RULE_FILE_OR_DIRECTORY...', code: 2 };
    var g = gather(ctx, paths), out = [], nErr = 0, nIssue = 0, ids = {};
    g.errs.forEach(function (e) { out.push('ERROR  ' + e); nErr++; });
    g.files.forEach(function (f) {
      var text = ctx.read(f);
      if (text == null) { out.push('ERROR  ' + f + ': cannot read the file'); nErr++; return; }
      var rule;
      try { rule = loadRule(text); } catch (e) { out.push('ERROR  ' + f + ': ' + e.message); nErr++; return; }
      var d = rule.doc;
      ['title', 'id', 'status', 'level'].forEach(function (k) { if (!d[k]) { out.push('ISSUE  ' + f + ': missing "' + k + '"'); nIssue++; } });
      if (d.id && !UUID.test(d.id)) { out.push('ERROR  ' + f + ': id "' + d.id + '" is not a valid UUID v4'); nErr++; }
      if (d.id && ids[d.id]) { out.push('ERROR  ' + f + ': id ' + d.id + ' is already used by ' + ids[d.id]); nErr++; }
      if (d.id) ids[d.id] = f;
      if (d.status && STATUS.indexOf(String(d.status)) < 0) { out.push('ERROR  ' + f + ': status "' + d.status + '" is not one of ' + STATUS.join(', ')); nErr++; }
      if (d.level && LEVEL.indexOf(String(d.level)) < 0) { out.push('ERROR  ' + f + ': level "' + d.level + '" is not one of ' + LEVEL.join(', ')); nErr++; }
      (Array.isArray(d.tags) ? d.tags : d.tags ? [d.tags] : []).forEach(function (t) {
        if (!/^(attack\.(t\d{4}(\.\d{3})?|g\d{4}|s\d{4}|[a-z]+(-[a-z]+)*|[a-z]+(_[a-z]+)*)|cve\.\d{4}-\d+|car\.[\w.-]+|detection\.[\w-]+|tlp\.[\w-]+)$/.test(String(t))) { out.push('ISSUE  ' + f + ': tag "' + t + '" is not a valid Sigma tag (expected lowercase, for example attack.t1059.001)'); nIssue++; }
      });
      Object.keys(rule.items).forEach(function (k) { if (!rule.used[k]) { out.push('ISSUE  ' + f + ': detection item \'' + k + '\' is defined but never used in the condition'); nIssue++; } });
    });
    var head = 'Checked ' + g.files.length + ' rule' + (g.files.length === 1 ? '' : 's') + '.';
    var tail = 'Found ' + nErr + ' error' + (nErr === 1 ? '' : 's') + ' and ' + nIssue + ' issue' + (nIssue === 1 ? '' : 's') + '.';
    return { out: [head].concat(out, [tail]), code: nErr ? 1 : 0 };
  }

  function convert(ctx, args) {
    var target = null, pipes = [], without = false, outFile = null, paths = [], fmt = null;
    for (var i = 0; i < args.length; i++) {
      var a = args[i];
      if (a === '-t' || a === '--target') target = args[++i];
      else if (/^--target=/.test(a)) target = a.slice(9);
      else if (a === '-p' || a === '--pipeline') pipes.push(args[++i]);
      else if (/^--pipeline=/.test(a)) pipes.push(a.slice(11));
      else if (a === '--without-pipeline') without = true;
      else if (a === '-o' || a === '--output') outFile = args[++i];
      else if (a === '-f' || a === '--format') fmt = args[++i];
      else if (a === '-s' || a === '--skip-unsupported') { }
      else if (/^-/.test(a)) return { err: 'Error: no such option: ' + a + '\nUsage: sigma convert -t TARGET [-p PIPELINE]... [--without-pipeline] [-o FILE] RULE...', code: 2 };
      else paths.push(a);
    }
    if (!target) return { err: 'Error: missing option "-t" / "--target". Choose from: ' + Object.keys(TARGETS).join(', ') + '\nUsage: sigma convert -t TARGET [-p PIPELINE]... RULE...', code: 2 };
    if (!TARGETS[target]) return { err: 'Error: invalid value for "-t" / "--target": "' + target + '" is not one of ' + Object.keys(TARGETS).join(', ') + '.', code: 2 };
    if (fmt && fmt !== 'default') return { err: 'Error: output format "' + fmt + '" is not available in the Kestrel lab build. Use the default format.', code: 2 };
    if (!paths.length) return { err: 'Error: no rule files given.\nUsage: sigma convert -t TARGET [-p PIPELINE]... RULE...', code: 2 };
    var on = {};
    for (var j = 0; j < pipes.length; j++) {
      var pn = String(pipes[j] || '').replace(/^.*\//, '').replace(/\.ya?ml$/i, '');
      if (!PIPELINES[pn]) return { err: 'Error: pipeline "' + pipes[j] + '" not found. Run: sigma list pipelines', code: 2 };
      Object.keys(PIPELINES[pn]).forEach(function (k) { if (k !== 'desc') on[k] = true; });
    }
    if (!pipes.length && !without) return { err: 'Error: Processing pipeline required by backend "' + target + '". Choose one with -p (sigma list pipelines), or add --without-pipeline to keep the Sigma field names unchanged.', code: 1 };
    var g = gather(ctx, paths), lines = [], errs = g.errs.slice();
    g.files.forEach(function (f) {
      var text = ctx.read(f);
      if (text == null) { errs.push(f + ': cannot read the file'); return; }
      try {
        var rule = loadRule(text), body;
        if (target === 'splunk') {
          body = toSpl(rule.ast, on);
          if (rule.ast.op === 'or' && !sameFieldOr(rule.ast)) body = body;
          lines.push(on.kestrel ? splunkPrefix(rule.doc.logsource) + ' ' + body : body);
        } else if (target === 'lucene') lines.push(toLucene(rule.ast, on));
        else lines.push('FROM logs-* | WHERE ' + toEsql(rule.ast, on));
      } catch (e) { errs.push('Error while converting ' + f + ': ' + e.message); }
    });
    var res = { out: lines.length ? lines.join('\n') : '', err: errs.join('\n'), code: errs.length ? 1 : 0, delay: 350 };
    if (outFile && lines.length) {
      var we = ctx.write(outFile, lines.join('\n') + '\n');
      if (we) return { err: 'Error: cannot write ' + outFile + ': ' + we, code: 1 };
      res.out = 'Wrote ' + lines.length + ' quer' + (lines.length === 1 ? 'y' : 'ies') + ' to ' + outFile;
    }
    return res;
  }

  function sigma(args, ctx) {
    var a = args.slice(), cmd = a.shift();
    if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') return [
      'Usage: sigma [OPTIONS] COMMAND [ARGS]...',
      '',
      '  sigma-cli 1.0.4 (Kestrel lab build). Validate and convert Sigma rules.',
      '  The lab build supports the splunk, lucene and esql targets. Its output is',
      '  simplified: real backends add more escaping and log source conditions.',
      '',
      'Commands:',
      '  check     Check rules for errors and issues:   sigma check rules/',
      '  convert   Convert rules to a query language:   sigma convert -t splunk -p kestrel_splunk rules/FILE.yml',
      '  list      List targets, pipelines or formats:  sigma list targets | pipelines',
      '  plugin    Show installed backend plugins:      sigma plugin list',
      '  version   Print the version'
    ];
    if (cmd === 'version' || cmd === '--version') return 'sigma-cli 1.0.4 (Kestrel lab build), pySigma 0.11';
    if (cmd === 'plugin') return a[0] === 'list' ? ['Installed plugins:', '  splunk          pySigma-backend-splunk         targets: splunk', '  elasticsearch   pySigma-backend-elasticsearch  targets: lucene, esql', 'No network access on this host: plugin install and update are disabled.'] : { err: 'Usage: sigma plugin list', code: 2 };
    if (cmd === 'list') {
      if (a[0] === 'targets') return ['Identifier  Description'].concat(Object.keys(TARGETS).map(function (k) { return (k + '          ').slice(0, 12) + TARGETS[k]; }));
      if (a[0] === 'pipelines') return ['Identifier       Description'].concat(Object.keys(PIPELINES).map(function (k) { return (k + '                 ').slice(0, 17) + PIPELINES[k].desc; }));
      if (a[0] === 'formats') return ['Format   Description', 'default  One plain query per rule (the only format in the lab build)'];
      return { err: 'Usage: sigma list targets | pipelines | formats', code: 2 };
    }
    if (cmd === 'check') return check(ctx, a);
    if (cmd === 'convert') return convert(ctx, a);
    return { err: 'Error: no such command "' + cmd + '". Try: sigma --help', code: 2 };
  }

  var R = '/home/analyst/kestrel-detections/';
  var own = { owner: 'analyst', group: 'analyst', mtime: '2027-02-02 17:48' };
  function file(lines, extra) { var o = { lines: lines }; Object.keys(own).forEach(function (k) { o[k] = own[k]; }); Object.keys(extra || {}).forEach(function (k) { o[k] = extra[k]; }); return o; }

  var fs = {
    '/etc/hostname': 'kst-elastic-01\n',
    '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nelasticsearch:x:997:997::/usr/share/elasticsearch:/usr/sbin/nologin\nanalyst:x:1000:1000:SOC analyst,,,:/home/analyst:/bin/bash\n',
    '/etc/group': 'root:x:0:\nelasticsearch:x:997:\nanalyst:x:1000:\n',
    '/home/analyst/': { owner: 'analyst', group: 'analyst', mode: '750' },
    '/home/analyst/work/': { owner: 'analyst', group: 'analyst', mtime: '2027-02-02 18:10' },
    '/home/analyst/.bashrc': { owner: 'analyst', group: 'analyst', content: 'alias ll=\'ls -alF\'\nexport PATH=$PATH:/usr/local/bin\n' },
    '/home/analyst/kestrel-detections/': { owner: 'analyst', group: 'analyst', mode: '755' },
    '/home/analyst/kestrel-detections/rules/': { owner: 'analyst', group: 'analyst', mode: '755' }
  };
  fs[R + 'README.md'] = file([
    '# kestrel-detections',
    '',
    'Kestrel SOC detection rules in Sigma. One rule per file under rules/.',
    '',
    '## Review workflow (until CI is set up)',
    '',
    '1. Validate structure:        sigma check rules/',
    '2. Convert for Splunk:        sigma convert -t splunk -p kestrel_splunk rules/FILE.yml',
    '3. Convert for Elastic:       sigma convert -t esql -p ecs_windows rules/FILE.yml',
    '                              sigma convert -t lucene -p ecs_windows rules/FILE.yml',
    '4. Back-test: paste the Splunk query into Kestrel Search with the',
    '   kestrel-sysmon-2027-02-02 dataset loaded. Every rule must match its',
    '   validation test in tests/atomic-run-2027-02-02.log and should match',
    '   little else.',
    '',
    'The rules/ folder is read-only on this host. To try a fix, write a copy to',
    '~/work and convert the copy, for example:',
    '',
    '    sed \'s/old/new/\' rules/FILE.yml > ~/work/FILE.yml',
    '    sigma check ~/work/FILE.yml',
    '    sigma convert -t splunk -p kestrel_splunk ~/work/FILE.yml',
    '',
    'sigma check only proves a rule is well formed. It cannot tell you that the',
    'rule looks at the wrong log, uses the wrong modifier or carries the wrong',
    'ATT&CK tag. The back-test and the reviewer catch those.',
    '',
    'kestrel_splunk = splunk_windows field mapping + Kestrel index and sourcetype',
    '(see pipelines/kestrel_splunk.yml).'
  ]);
  fs[R + 'PR-112.txt'] = file([
    'Pull request #112  "Seven new detections"   author: new hire (detection engineering)',
    'Reviewer: you      Status: changes requested before merge',
    '',
    'What each rule is MEANT to do (from the PR description):',
    '',
    '  certutil_urlcache.yml        certutil.exe downloading a file with -urlcache (T1105)',
    '  powershell_enc_not_sccm.yml  encoded PowerShell that the SCCM client did not launch (T1059.001)',
    '  powershell_webclient.yml     PowerShell download cradle: BOTH DownloadString AND Net.WebClient',
    '  svc_failed_logon.yml         Windows event 4625 for any svc_ account, from the Security log',
    '  schtask_powershell.yml       event 4698 scheduled task whose action runs PowerShell (persistence)',
    '  comsvcs_minidump.yml         LSASS dump through comsvcs.dll with rundll32 (T1003.001)',
    '  lsass_access.yml             any process opening LSASS, except Microsoft Defender',
    '',
    'office_child_script.yml is already in production; use it as the model.',
    '',
    'Validation run for this PR: tests/atomic-run-2027-02-02.log (KST-ENG-WS-040).'
  ]);
  fs[R + 'pipelines/kestrel_splunk.yml'] = file([
    'name: kestrel_splunk',
    'priority: 20',
    'description: Kestrel Splunk indexes. Applied after the splunk_windows field mapping.',
    'transformations:',
    '  - id: sysmon_process_creation',
    '    type: add_condition',
    '    conditions: { index: wineventlog, sourcetype: "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", EventCode: 1 }',
    '    rule_conditions: [ { type: logsource, category: process_creation, product: windows } ]',
    '  - id: sysmon_process_access',
    '    type: add_condition',
    '    conditions: { index: wineventlog, sourcetype: "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", EventCode: 10 }',
    '    rule_conditions: [ { type: logsource, category: process_access, product: windows } ]',
    '  - id: windows_security',
    '    type: add_condition',
    '    conditions: { index: wineventlog, sourcetype: "WinEventLog:Security" }',
    '    rule_conditions: [ { type: logsource, product: windows, service: security } ]',
    '  - id: windows_system',
    '    type: add_condition',
    '    conditions: { index: wineventlog, sourcetype: "WinEventLog:System" }',
    '    rule_conditions: [ { type: logsource, product: windows, service: system } ]'
  ]);
  fs[R + 'tests/atomic-run-2027-02-02.log'] = file([
    'Kestrel detection validation run   Tue 2027-02-02   test host KST-ENG-WS-040 (designated, Sysmon on)',
    'Operator: adm_mchen (Marcus Chen)   Change: CHG-4466   SOC shift lead told at 09:55 CST',
    'All times UTC (CST = UTC-6).',
    '',
    '16:02:10  T1105      Invoke-AtomicTest T1105, certutil -urlcache download from atomic-lab.test',
    '16:05:40  T1059.001  Invoke-AtomicTest T1059.001, Net.WebClient DownloadString cradle',
    '16:08:12  T1059.001  Invoke-AtomicTest T1059.001, encoded command (powershell -e)',
    '16:12:30  T1003.001  Invoke-AtomicTest T1003.001, comsvcs.dll MiniDump through rundll32',
    '16:20:05  T1003.001  purple-team variant, by hand: comsvcs.dll export called another way',
    '16:26:44  T1003.001  purple-team variant, by hand: dumping tool copied to a new name',
    '16:31:00  cleanup    Invoke-AtomicTest ... -Cleanup for every test above; test files removed',
    '',
    'Back-test data: Kestrel Search dataset kestrel-sysmon-2027-02-02',
    '(Sysmon from engineering workstations and servers, 14:00-18:00 UTC).'
  ]);
  fs[R + 'rules/office_child_script.yml'] = file([
    'title: Office Application Spawns Script Interpreter',
    'id: 6f1c2b8e-3a4d-4e5f-9b7a-2c8d1e0f4a63',
    'status: stable',
    'description: Detects Word, Excel or PowerPoint starting PowerShell, cmd or wscript, a common result of a malicious macro.',
    'references:',
    '    - https://attack.mitre.org/techniques/T1204/002/',
    'author: Kestrel SOC',
    'date: 2026-11-04',
    'modified: 2027-01-12',
    'tags:',
    '    - attack.execution',
    '    - attack.t1204.002',
    '    - attack.t1059.001',
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    'detection:',
    '    selection_parent:',
    '        ParentImage|endswith:',
    "            - '\\WINWORD.EXE'",
    "            - '\\EXCEL.EXE'",
    "            - '\\POWERPNT.EXE'",
    '    selection_child:',
    '        Image|endswith:',
    "            - '\\powershell.exe'",
    "            - '\\cmd.exe'",
    "            - '\\wscript.exe'",
    '    filter_finance_addin:',
    "        ParentImage|endswith: '\\EXCEL.EXE'",
    "        Image|endswith: '\\cmd.exe'",
    "        CommandLine|contains: 'KST-FS-01\\finance\\recon\\refresh_rates.bat'",
    '    condition: all of selection_* and not filter_finance_addin',
    'falsepositives:',
    '    - Approved finance add-in that runs a batch file from KST-FS-01 (filtered above)',
    'level: high'
  ], { mtime: '2027-01-12 15:20' });
  fs[R + 'rules/certutil_urlcache.yml'] = file([
    'title: Certutil URL Cache Download',
    'id: 0d3c9a71-5b2e-4f8a-a1c4-7e6f5d4c3b2a',
    'status: experimental',
    'description: Detects certutil.exe used to download a file with the urlcache option.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.command_and_control',
    '    - attack.t1105',
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    'detection:',
    '    selection_img:',
    "        Image|startswith: '\\certutil.exe'",
    '    selection_cli:',
    "        CommandLine|contains: 'urlcache'",
    '    condition: all of selection_*',
    'falsepositives:',
    '    - Administrators fetching certificate revocation lists by hand',
    'level: high'
  ]);
  fs[R + 'rules/powershell_enc_not_sccm.yml'] = file([
    'title: Encoded PowerShell Not Launched by the SCCM Client',
    'id: 9b8a7c6d-1e2f-4a3b-8c4d-5e6f7a8b9c0d',
    'status: test',
    'description: Detects PowerShell with an encoded command unless the SCCM client started it.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.execution',
    '    - attack.t1059.001',
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    'detection:',
    '    selection:',
    "        Image|endswith: '\\powershell.exe'",
    '        CommandLine|contains:',
    "            - ' -enc '",
    "            - ' -EncodedCommand '",
    '    filter_sccm:',
    "        ParentImage|endswith: '\\CcmExec.exe'",
    '    condition: selection and not filter',
    'falsepositives:',
    '    - IT administration scripts',
    'level: medium'
  ]);
  fs[R + 'rules/powershell_webclient.yml'] = file([
    'title: PowerShell WebClient DownloadString',
    'id: 4c2e8f1a-7b3d-4e9c-b5a6-1d2f3e4a5b6c',
    'status: experimental',
    'description: Detects the classic PowerShell download cradle. Must contain both strings.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.execution',
    '    - attack.t1059.001',
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    'detection:',
    '    selection:',
    "        Image|endswith: '\\powershell.exe'",
    '        CommandLine|contains:',
    "            - 'DownloadString'",
    "            - 'Net.WebClient'",
    '    condition: selection',
    'falsepositives:',
    '    - Unknown',
    'level: high'
  ]);
  fs[R + 'rules/svc_failed_logon.yml'] = file([
    'title: Failed Logon for a Service Account',
    'id: 7e1d2c3b-4a5f-4b6e-9d8c-0f1e2d3c4b5a',
    'status: experimental',
    'description: Detects failed logons (4625) for Kestrel service accounts.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.credential_access',
    '    - attack.t1110',
    'logsource:',
    '    product: windows',
    '    category: process_creation',
    'detection:',
    '    selection:',
    '        EventID: 4625',
    "        TargetUserName|startswith: 'svc_'",
    '    condition: selection',
    'falsepositives:',
    '    - Service accounts with expired passwords saved in scripts',
    'level: medium'
  ]);
  fs[R + 'rules/schtask_powershell.yml'] = file([
    'title: Scheduled Task Created With PowerShell Action',
    'id: 2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d',
    'status: experimental',
    'description: Detects a new scheduled task (4698) whose action runs PowerShell.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.persistence',
    '    - attack.t1003.001',
    'logsource:',
    '    product: windows',
    '    service: security',
    'detection:',
    '    selection:',
    '        EventID: 4698',
    "        TaskContent|contains: 'powershell'",
    '    condition: selection',
    'falsepositives:',
    '    - Software deployment tools that register PowerShell tasks',
    'level: medium'
  ]);
  fs[R + 'rules/comsvcs_minidump.yml'] = file([
    'title: LSASS Dump With Comsvcs MiniDump',
    'id: 5f4e3d2c-1b0a-4c9d-8e7f-6a5b4c3d2e1f',
    'status: test',
    'description: Detects rundll32 calling the MiniDump export of comsvcs.dll, often used to dump LSASS memory.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.credential_access',
    '    - attack.t1003.001',
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    'detection:',
    '    selection_img:',
    "        Image|endswith: '\\rundll32.exe'",
    '    selection_cli:',
    '        CommandLine|contains|all:',
    "            - 'comsvcs'",
    "            - 'MiniDump'",
    '    condition: all of selection_*',
    'falsepositives:',
    '    - None expected',
    'level: critical'
  ]);
  fs[R + 'rules/lsass_access.yml'] = file([
    'title: LSASS Memory Access',
    'id: 8c7b6a5f-4e3d-4c2b-a1f0-9e8d7c6b5a4f',
    'status: test',
    'description: Detects any process opening LSASS, except Microsoft Defender.',
    'author: Kestrel SOC',
    'date: 2027-02-01',
    'tags:',
    '    - attack.credential_access',
    '    - attack.t1003.001',
    'logsource:',
    '    category: process_access',
    '    product: windows',
    'detection:',
    '    selection:',
    "        TargetImage|endswith: '\\lsass.exe'",
    '    filter_av:',
    "        SourceImage|endswith: '\\MsMpEng.exe'",
    '    condition: selection and not filter_av',
    'falsepositives:',
    '    - EDR sensor and backup agents',
    'level: high'
  ]);

  var NO_NET = function (name) { return { summary: 'Network access is disabled on this host', fn: function () { return { err: name + ': no network access from this lab host. sigma-cli and its splunk and elasticsearch plugins are already installed.', code: 1 }; } }; };
  var NO_EDIT = function (name) { return { summary: 'No interactive editor in this lab', hide: true, fn: function () { return { err: name + ': there is no interactive editor in this lab. Write a fixed copy with sed instead:\n  sed \'s/old/new/\' rules/FILE.yml > ~/work/FILE.yml', code: 1 }; } }; };

  SOC_TOOLS.registerData('terminal', 'w04-sigma', {
    title: 'PR #112: review seven Sigma rules',
    flavor: 'bash', hostname: 'kst-elastic-01', fqdn: 'kst-elastic-01.corp.kestrelmfg.example', ip: '10.20.3.16', user: 'analyst',
    now: '2027-02-02 18:20:00',
    cwd: '/home/analyst/kestrel-detections',
    uname: { release: '5.15.0-127-generic', version: '#137-Ubuntu SMP Fri Nov 13 10:12:44 UTC 2026' },
    writable: ['/tmp', '/home/analyst/work'],
    brief: '<p>You are reviewing pull request #112 in Kestrel\'s detection repository on KST-ELASTIC-01. <code>cat PR-112.txt</code> says what each rule is meant to do. Check the rules with <code>sigma check</code>, write fixed copies to <code>~/work</code> with <code>sed</code>, convert them with <code>sigma convert</code>, and back-test the Splunk output in Kestrel Search against the Tuesday Sysmon data.</p>',
    motd: [
      'Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-127-generic x86_64)',
      '',
      ' KST-ELASTIC-01  Elastic Security, detection engineering workspace  (Kestrel SOC)',
      ' Authorized use only. Activity is logged.',
      '',
      'Last login: Tue Feb  2 17:48:03 2027 from 10.10.40.21'
    ],
    hints: [
      { cmd: 'cat PR-112.txt', note: 'What each rule should do' },
      { cmd: 'ls rules', note: 'The rule files' },
      { cmd: 'sigma check rules/', note: 'Validate every rule' },
      { cmd: 'sigma convert -t splunk -p kestrel_splunk rules/office_child_script.yml', note: 'Convert a rule to SPL' },
      { cmd: 'grep -n "|" rules/certutil_urlcache.yml', note: 'Show the field modifiers' },
      { cmd: 'sigma list pipelines', note: 'Field-mapping pipelines' },
      { cmd: 'cat tests/atomic-run-2027-02-02.log', note: 'The validation run' }
    ],
    defaults: { owner: 'root', group: 'root', mtime: '2027-01-12 09:00' },
    fs: fs,
    programs: {
      sigma: { summary: 'Validate and convert Sigma rules (sigma-cli, lab build)', usage: 'sigma check PATH... | sigma convert -t splunk|lucene|esql -p PIPELINE [--without-pipeline] [-o FILE] PATH... | sigma list targets|pipelines', path: '/usr/local/bin/sigma', fn: sigma },
      git: { summary: 'Version control (read-only here)', cases: [
        { args: ['log', 'log --oneline'], out: ['3f9c2d1 (HEAD -> pr-112) Add seven detections for review', 'b71e0a4 (origin/main) Office child script: add finance add-in filter', '5a2d9e8 Add kestrel_splunk pipeline', '0c41f77 Initial import of production rules'] },
        { args: ['status'], out: ['On branch pr-112', 'nothing to commit, working tree clean'] },
        { args: ['branch'], out: ['  main', '* pr-112'] }
      ], unsupported: 'git: this lab copy is read-only. Try git log --oneline, git status or git branch.' },
      pip: NO_NET('pip'), pip3: NO_NET('pip3'), curl: NO_NET('curl'), wget: NO_NET('wget'),
      nano: NO_EDIT('nano'), vi: NO_EDIT('vi'), vim: NO_EDIT('vim')
    }
  });
})();
