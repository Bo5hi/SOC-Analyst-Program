(function () {
  var T = window.SOC_TOOLS;
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };
  var S = window.KST_SOAR = {};

  var ENRICH_OUT = ['verdict', 'score', 'status', 'count', 'malicious_count', 'results'];
  var ACTIONS = {
    enrich_ip: { label: 'Enrich IP', group: 'Enrichment', kind: 'ip', inputs: [{ k: 'value', label: 'IP address or list', req: true }], outputs: ENRICH_OUT, opts: ['service', 'retries'] },
    enrich_domain: { label: 'Enrich domain', group: 'Enrichment', kind: 'domain', inputs: [{ k: 'value', label: 'Domain or list', req: true }], outputs: ENRICH_OUT, opts: ['service', 'retries'] },
    enrich_url: { label: 'Enrich URL', group: 'Enrichment', kind: 'url', inputs: [{ k: 'value', label: 'URL or list', req: true }], outputs: ENRICH_OUT, opts: ['service', 'retries'] },
    enrich_hash: { label: 'Enrich hash', group: 'Enrichment', kind: 'hash', inputs: [{ k: 'value', label: 'SHA-256 or list', req: true }], outputs: ENRICH_OUT.concat(['detections']), opts: ['service', 'retries'] },
    lookup_user: { label: 'Look up user', group: 'Enrichment', inputs: [{ k: 'user', label: 'Account name', req: true }], outputs: ['found', 'vip', 'title', 'department', 'manager'] },
    siem_count: { label: 'Query SIEM count', group: 'Enrichment', inputs: [{ k: 'value', label: 'Value to count', req: true }], outputs: ['count'], opts: ['field', 'window'] },
    ai_summary: { label: 'AI summary (LLM)', group: 'Enrichment', inputs: [{ k: 'text', label: 'Text to summarize', req: true }], outputs: ['summary'] },
    find_case: { label: 'Find open case', group: 'Case', inputs: [{ k: 'value', label: 'Must contain value', req: true }, { k: 'value2', label: 'And value (optional)', req: false }], outputs: ['found', 'case_id', 'severity'] },
    create_case: { label: 'Create case', group: 'Case', inputs: [], outputs: ['case_id', 'severity'], opts: ['title', 'severity', 'attach'] },
    add_observable: { label: 'Add observable to case', group: 'Case', inputs: [{ k: 'value', label: 'Value', req: true }], outputs: ['added'], opts: ['otype', 'ioc'], needsCase: true },
    merge_alert: { label: 'Add alert to existing case', group: 'Case', inputs: [{ k: 'case', label: 'Case ID', req: true }], outputs: ['case_id'], needsCase: true, disp: 'merged' },
    notify: { label: 'Send notification', group: 'Response', inputs: [], outputs: ['sent'], opts: ['channel', 'message'] },
    block_ioc: { label: 'Block IOC', group: 'Response', inputs: [{ k: 'value', label: 'Value or list', req: true }], outputs: ['blocked'], opts: ['otype'] },
    isolate_host: { label: 'Isolate host (EDR)', group: 'Response', inputs: [{ k: 'host', label: 'Host name', req: true }], outputs: ['status'], opts: ['approval', 'approver', 'timeout'] },
    purge_email: { label: 'Purge email from all mailboxes', group: 'Response', inputs: [{ k: 'message', label: 'Message ID or alert ID', req: false }], outputs: ['status'], opts: ['approver', 'timeout'] },
    close_alert: { label: 'Close alert', group: 'Disposition', inputs: [], outputs: [], opts: ['reason'], disp: 'closed' },
    escalate: { label: 'Escalate', group: 'Disposition', inputs: [], outputs: [], opts: ['priority'], disp: 'escalated' },
    queue_tier1: { label: 'Send to Tier 1 queue', group: 'Disposition', inputs: [], outputs: [], opts: [], disp: 'manual' },
    end: { label: 'End', group: 'Logic', inputs: [], outputs: [] }
  };
  var LOGIC = { 'if': 'Condition (if / else)', 'switch': 'Decision table (first match wins)', 'foreach': 'Loop over a list', 'approval': 'Human approval' };
  var OPS = ['==', '!=', '>=', '>', '<=', '<', 'contains', 'not contains', 'starts with', 'ends with', 'matches', 'in list', 'not in list', 'is true', 'is false', 'is empty', 'is not empty'];
  var UNARY = { 'is true': 1, 'is false': 1, 'is empty': 1, 'is not empty': 1 };
  var VERDICT_RANK = { malicious: 5, suspicious: 4, error: 3, unknown: 2, clean: 1 };
  var LAT = { lookup_user: 350, ai_summary: 2200, find_case: 400, create_case: 600, add_observable: 250, merge_alert: 300, notify: 300, block_ioc: 800, isolate_host: 1200, purge_email: 900, close_alert: 150, escalate: 150, queue_tier1: 150, end: 0 };
  var DISP_LABEL = { closed: 'Auto-closed', escalated: 'Escalated', manual: 'Tier 1 queue', merged: 'Added to existing case', 'case': 'Case created', none: 'No disposition' };
  S.ACTIONS = ACTIONS; S.OPS = OPS;

  function lower(v) { return String(v == null ? '' : v).toLowerCase(); }
  function isNum(v) { return typeof v === 'number' ? isFinite(v) : (typeof v === 'string' && v.trim() !== '' && isFinite(+v)); }
  function truthy(v) { return v === true || lower(v) === 'true' || lower(v) === 'yes'; }
  function empty(v) { return v == null || v === '' || (Array.isArray(v) && !v.length); }
  function listVals(scn, id) { var l = (scn.lists || {})[id]; return l ? l.values || [] : []; }

  S.compare = function (op, a, b, scn) {
    var arr = Array.isArray(a);
    switch (op) {
      case 'is true': return truthy(a);
      case 'is false': return !truthy(a);
      case 'is empty': return empty(a);
      case 'is not empty': return !empty(a);
      case 'in list': case 'not in list':
        var vals = listVals(scn, b).map(lower);
        var hit = (arr ? a : [a]).some(function (x) { return x != null && vals.indexOf(lower(x)) >= 0; });
        return op === 'in list' ? hit : !hit;
      case 'contains': case 'not contains':
        var c = arr ? a.some(function (x) { return lower(x) === lower(b); }) : (a != null && lower(a).indexOf(lower(b)) >= 0);
        return op === 'contains' ? c : !c;
      case 'starts with': return a != null && lower(a).indexOf(lower(b)) === 0;
      case 'ends with': return a != null && lower(a).slice(-lower(b).length) === lower(b);
      case 'matches': try { return a != null && new RegExp(b, 'i').test(String(a)); } catch (e) { return false; }
      case '==': case '!=':
        var eq;
        if (a == null || arr) eq = arr ? false : (b === '' || lower(b) === 'null');
        else if (isNum(a) && isNum(b)) eq = +a === +b;
        else if (typeof a === 'boolean') eq = a === truthy(b);
        else eq = lower(a) === lower(b);
        return op === '==' ? eq : !eq;
      case '>=': case '>': case '<=': case '<':
        if (!isNum(a) || !isNum(b) || a === null) return false;
        a = +a; b = +b;
        return op === '>=' ? a >= b : op === '>' ? a > b : op === '<=' ? a <= b : a < b;
    }
    return false;
  };

  function resolve(ref, ex) {
    if (ref == null) return undefined;
    var s = String(ref).trim();
    if (s.charAt(0) !== '$') return s;
    var parts = s.slice(1).split('.'), root = parts.shift(), v;
    if (root === 'alert') v = ex.alert;
    else if (root === 'item') v = ex.item;
    else v = ex.vars[root];
    for (var i = 0; i < parts.length; i++) v = v == null ? undefined : v[parts[i]];
    return v;
  }
  S.resolve = resolve;
  function fill(text, ex) {
    return String(text || '').replace(/\$[a-z_][a-z0-9_]*(\.[a-z0-9_]+)*/gi, function (m) {
      var v = resolve(m, ex);
      return v == null ? m : Array.isArray(v) ? v.join(', ') : String(v);
    });
  }
  function short(v) {
    if (v == null) return 'null';
    var s = typeof v === 'string' ? v : JSON.stringify(v);
    return s.length > 140 ? s.slice(0, 137) + '...' : s;
  }

  function services(scn, kind) { return (scn.services || []).filter(function (s) { return !kind || (s.kinds || []).indexOf(kind) >= 0; }); }
  function lookupData(svc, kind, value) {
    var m = (svc.data || {})[kind] || {};
    if (m[value] != null) return m[value];
    var lv = lower(value);
    for (var k in m) if (lower(k) === lv) return m[k];
    return null;
  }
  function oneCall(svc, kind, value, now, rc) {
    var key = kind + ':' + lower(value);
    var th = (svc.throttle || []).filter(function (t) { return t.kind === kind && lower(t.value) === lower(value); })[0];
    if (th) {
      var used = rc.used['th:' + svc.id + key] || 0;
      if (used < (th.times || 1)) { rc.used['th:' + svc.id + key] = used + 1; return { http: 429, retryAfter: th.retryAfter || 30, body: { error: 'rate limit exceeded' } }; }
    }
    if (svc.ratePerMin) {
      var wk = svc.id + '@' + Math.floor(now / 60000), c = rc.win[wk] || 0;
      if (c >= svc.ratePerMin) return { http: 429, retryAfter: Math.max(1, Math.ceil((60000 - now % 60000) / 1000)), body: { error: 'rate limit exceeded' } };
      rc.win[wk] = c + 1;
    }
    var er = (svc.errors || {})[key];
    if (er) {
      var eu = rc.used['er:' + svc.id + key] || 0;
      if (!er.times || eu < er.times) { rc.used['er:' + svc.id + key] = eu + 1; return { http: er.status, body: { error: er.message || (er.status === 403 ? 'your plan does not include this endpoint' : 'service unavailable') } }; }
    }
    var d = lookupData(svc, kind, value);
    if (!d) return { http: 404, body: { error: 'not found' } };
    return { http: 200, body: d };
  }
  function enrich(step, ex, scn, rc, entry) {
    var def = ACTIONS[step.action], kind = def.kind;
    var svc = services(scn, kind).filter(function (s) { return s.id === (step.opt || {}).service; })[0] || services(scn, kind)[0];
    var raw = resolve((step['in'] || {}).value, ex);
    var vals = raw == null || raw === '' ? [] : Array.isArray(raw) ? raw : [raw];
    var retries = (step.opt || {}).retries == null ? 2 : +step.opt.retries;
    var res = [], dur = 0;
    if (!svc) { entry.lines.push('No integration supports ' + kind + ' lookups in this scenario.'); return { out: { verdict: 'error', score: null, status: 'error', count: vals.length, malicious_count: 0, results: [] }, dur: 0, status: 'error' }; }
    entry.lines.push('Integration: ' + svc.name + (svc.ratePerMin ? ' (plan limit ' + svc.ratePerMin + ' requests per minute)' : ''));
    if (!vals.length) entry.lines.push('Input is empty: nothing to look up.');
    vals.forEach(function (v) {
      var attempt = 0;
      while (true) {
        var now = ex.t0 + ex.t + dur;
        var r = oneCall(svc, kind, v, now, rc);
        dur += svc.latency || 600;
        var line = 'GET /v1/' + kind + '/' + v + '  ->  ' + r.http;
        if (r.http === 429) line += '  Retry-After: ' + r.retryAfter;
        if (r.http === 200) line += '  ' + JSON.stringify(r.body);
        else line += '  ' + JSON.stringify(r.body);
        entry.lines.push(line);
        if ((r.http === 429 || r.http >= 500) && attempt < retries) {
          var w = r.http === 429 ? r.retryAfter * 1000 : Math.min(60, 2 * Math.pow(2, attempt)) * 1000;
          entry.lines.push('  retry ' + (attempt + 1) + ' of ' + retries + ' after waiting ' + (w / 1000) + ' s');
          dur += w; attempt++;
          continue;
        }
        if ((r.http === 429 || r.http >= 500) && attempt >= retries) entry.lines.push('  giving up: ' + (retries ? 'retry limit reached' : 'retries are set to 0'));
        var b = r.body || {};
        res.push({ value: v, http: r.http, verdict: r.http === 200 ? (b.verdict || 'clean') : r.http === 404 ? 'unknown' : 'error', score: r.http === 200 && b.score != null ? b.score : null, detections: r.http === 200 && b.detections != null ? b.detections : null });
        break;
      }
    });
    var out = { count: res.length, results: res, malicious_count: res.filter(function (x) { return x.verdict === 'malicious'; }).length };
    var best = null;
    res.forEach(function (x) { if (!best || VERDICT_RANK[x.verdict] > VERDICT_RANK[best]) best = x.verdict; });
    out.verdict = best || 'none';
    var sc = res.filter(function (x) { return x.score != null; }).map(function (x) { return x.score; });
    out.score = sc.length ? Math.max.apply(null, sc) : null;
    if (kind === 'hash') { var dt = res.filter(function (x) { return x.detections != null; }).map(function (x) { return x.detections; }); out.detections = dt.length ? Math.max.apply(null, dt) : null; }
    out.status = !res.length ? 'none' : res.some(function (x) { return x.verdict === 'error'; }) ? 'error' : res.every(function (x) { return x.http === 404; }) ? 'not_found' : 'ok';
    if (out.status === 'error') ex.errors++;
    return { out: out, dur: dur, status: out.status === 'error' ? 'error' : 'ok' };
  }
  function approvalOf(scn, ex, timeout) {
    var d = (scn.approvals || {})[ex.alert.id];
    if (!d) return { status: 'pending', wait: 0, note: 'No answer in the test data, so the request stays pending.' };
    if (d.decision === 'none' || (d.afterMin || 0) > timeout) return { status: 'timed_out', wait: timeout * 60000, note: 'No answer within ' + timeout + ' minutes: timed out.' };
    return { status: d.decision === 'approved' ? 'approved' : 'rejected', wait: (d.afterMin || 0) * 60000, note: (d.decision === 'approved' ? 'Approved' : 'Rejected') + ' by ' + (d.by || 'approver') + ' after ' + (d.afterMin || 0) + ' min.' };
  }
  function setDisp(ex, d, label, entry) {
    if (ex.disposition && ex.disposition !== 'case' && ex.disposition !== d) entry.lines.push('Disposition changed from ' + DISP_LABEL[ex.disposition] + ' to ' + DISP_LABEL[d] + '.');
    if (d === 'case' && ex.disposition && ex.disposition !== 'case') return;
    ex.disposition = d; ex.dispLabel = label || '';
  }

  function runAction(step, ex, scn, rc) {
    var def = ACTIONS[step.action], opt = step.opt || {}, inp = step['in'] || {};
    var entry = { at: ex.t, kind: 'action', title: def.label + (step.name ? '  [' + step.name + ']' : ''), lines: [], status: 'ok', stepId: step.id };
    var out = {}, dur = LAT[step.action] || 300, r;
    if (/^enrich_/.test(step.action)) { r = enrich(step, ex, scn, rc, entry); out = r.out; dur = r.dur; entry.status = r.status; }
    else switch (step.action) {
      case 'lookup_user':
        var u = resolve(inp.user, ex), rec = ((scn.directory || {}).users || {})[lower(u)];
        entry.lines.push('Directory lookup: ' + short(u));
        out = rec ? { found: true, vip: !!rec.vip, title: rec.title || '', department: rec.department || '', manager: rec.manager || '' } : { found: false, vip: false, title: '', department: '', manager: '' };
        break;
      case 'siem_count':
        var field = opt.field || ((scn.siem || {}).fields || [''])[0], val = resolve(inp.value, ex), win = opt.window || '24h';
        var key = field + '=' + lower(Array.isArray(val) ? val[0] : val);
        var counts = (scn.siem || {}).counts || {}, n = 0;
        for (var ck in counts) if (lower(ck) === key + '@' + win || lower(ck) === key) n = counts[ck];
        entry.lines.push('Search: ' + ((scn.siem || {}).index || 'index=main') + ' ' + field + '="' + short(val) + '" earliest=-' + win + ' | stats count');
        out = { count: n }; dur = (scn.siem || {}).latency || 2500;
        break;
      case 'ai_summary':
        var txt = resolve(inp.text, ex);
        var sum = ((scn.ai || {})[ex.alert.id]) || (txt ? String(txt).split('. ').slice(0, 2).join('. ') : '');
        out = { summary: sum };
        entry.lines.push('Model output (advisory only): ' + sum);
        break;
      case 'find_case':
        var keys = [resolve(inp.value, ex), resolve(inp.value2, ex)].filter(function (x) { return x != null && x !== ''; }).map(lower);
        var hit = rc.cases.filter(function (c) { return c.open && keys.every(function (k) { return c.obs.indexOf(k) >= 0; }); })[0];
        entry.lines.push('Search open cases containing ' + keys.join(' AND '));
        out = hit ? { found: true, case_id: hit.id, severity: hit.severity } : { found: false, case_id: null, severity: null };
        break;
      case 'create_case':
        var id = '#' + (rc.nextCase++), sev = opt.severity || 'Medium';
        var obs = [];
        if (opt.attach !== false) Object.keys(ex.alert).forEach(function (k) { var v = ex.alert[k]; (Array.isArray(v) ? v : [v]).forEach(function (x) { if (x != null && typeof x !== 'object' && x !== '') obs.push(lower(x)); }); });
        var cs = { id: id, title: fill(opt.title || 'Alert ' + ex.alert.id, ex), severity: sev, obs: obs, open: true, alerts: [ex.alert.id] };
        rc.cases.push(cs); ex.cases.push(id);
        out = { case_id: id, severity: sev };
        entry.lines.push('Created case ' + id + ' "' + cs.title + '" severity ' + sev + (opt.attach !== false ? ', alert fields attached as observables' : ''));
        setDisp(ex, 'case', sev, entry); ex.caseSev = sev;
        break;
      case 'add_observable':
        var cid = ex.cases[ex.cases.length - 1] || ex.mergedCase, c2 = rc.cases.filter(function (c) { return c.id === cid; })[0];
        var ov = resolve(inp.value, ex);
        if (!c2) { entry.status = 'error'; entry.lines.push('No case in this execution to add to.'); ex.errors++; out = { added: 0 }; break; }
        (Array.isArray(ov) ? ov : [ov]).forEach(function (x) { if (x != null) c2.obs.push(lower(x)); });
        out = { added: Array.isArray(ov) ? ov.length : 1 };
        entry.lines.push('Added ' + (opt.otype || 'other') + ' observable ' + short(ov) + ' to ' + cid + (opt.ioc ? ' (IOC)' : ''));
        break;
      case 'merge_alert':
        var mc = resolve(inp['case'], ex), c3 = rc.cases.filter(function (c) { return c.id === mc; })[0];
        if (!c3) { entry.status = 'error'; entry.lines.push('Case ' + short(mc) + ' not found.'); ex.errors++; out = { case_id: null }; break; }
        c3.alerts.push(ex.alert.id); ex.mergedCase = c3.id;
        out = { case_id: c3.id };
        entry.lines.push('Alert added to ' + c3.id + ' as a sighting; task log written.');
        setDisp(ex, 'merged', c3.id, entry);
        break;
      case 'notify':
        out = { sent: true };
        entry.lines.push('To ' + (opt.channel || 'SOC channel') + ': ' + fill(opt.message || 'Playbook notification for ' + ex.alert.id, ex));
        ex.notes.push('Notified ' + (opt.channel || 'SOC channel'));
        break;
      case 'block_ioc':
        var bv = resolve(inp.value, ex), list = Array.isArray(bv) ? bv : bv == null || bv === '' ? [] : [bv];
        out = { blocked: list.length };
        entry.lines.push(list.length ? 'Blocked ' + (opt.otype || 'indicator') + ': ' + list.join(', ') : 'Nothing to block (input empty).');
        ex.blocks += list.length;
        break;
      case 'isolate_host':
        var hst = resolve(inp.host, ex), timeout = +(opt.timeout || 15);
        if (opt.approval === false) {
          out = { status: 'isolated' }; ex.isolations++;
          entry.lines.push('Isolated ' + short(hst) + ' immediately (no approval step).');
        } else {
          ex.approvals++;
          var ap = approvalOf(scn, ex, timeout);
          entry.lines.push('Approval requested from ' + (opt.approver || 'On-call Tier 2') + ': isolate ' + short(hst) + ' (timeout ' + timeout + ' min).');
          entry.lines.push(ap.note);
          dur += ap.wait;
          if (ap.status === 'approved') { ex.isolations++; entry.lines.push('Isolated ' + short(hst) + '.'); out = { status: 'isolated' }; }
          else { out = { status: ap.status }; entry.lines.push('Host not isolated.'); entry.status = ap.status === 'pending' ? 'pending' : 'ok'; }
        }
        break;
      case 'purge_email':
        var to2 = +(opt.timeout || 30);
        ex.approvals++;
        var ap2 = approvalOf(scn, ex, to2);
        entry.lines.push('Approval requested from ' + (opt.approver || 'On-call Tier 2') + ': purge message ' + short(resolve(inp.message, ex) || ex.alert.id) + ' from all mailboxes.');
        entry.lines.push(ap2.note);
        dur += ap2.wait;
        out = { status: ap2.status === 'approved' ? 'purged' : ap2.status };
        if (ap2.status === 'pending') entry.status = 'pending';
        break;
      case 'close_alert':
        setDisp(ex, 'closed', opt.reason || 'Closed', entry); entry.lines.push('Alert closed: ' + (opt.reason || 'Closed'));
        break;
      case 'escalate':
        setDisp(ex, 'escalated', opt.priority || 'P2', entry); entry.lines.push('Escalated as ' + (opt.priority || 'P2'));
        break;
      case 'queue_tier1':
        setDisp(ex, 'manual', 'Tier 1', entry); entry.lines.push('Sent to the Tier 1 manual review queue.');
        break;
      case 'end':
        ex.ended = true; entry.lines.push('Playbook ends here for this alert.');
        break;
    }
    if (step.name) ex.vars[step.name] = out;
    var keysOut = Object.keys(out).filter(function (k) { return k !== 'results'; });
    if (keysOut.length) entry.lines.push('Output: ' + keysOut.map(function (k) { return k + '=' + short(out[k]); }).join('  '));
    entry.dur = dur;
    ex.t += dur;
    ex.log.push(entry);
  }

  function evalCond(cond, ex, scn) {
    cond = cond || { mode: 'all', clauses: [] };
    var parts = (cond.clauses || []).map(function (c) {
      var a = resolve(c.l, ex), b = UNARY[c.op] ? null : (c.op === 'in list' || c.op === 'not in list') ? c.r : resolve(c.r, ex);
      var ok = S.compare(c.op, a, b, scn);
      var rt = (c.op === 'in list' || c.op === 'not in list') ? 'list "' + (((scn.lists || {})[c.r] || {}).name || c.r) + '"' : (c.r === '' || c.r == null ? '""' : c.r);
      return { ok: ok, text: (c.l || '?') + ' ' + c.op + (UNARY[c.op] ? '' : ' ' + rt) + '   [value: ' + short(a) + ']  ->  ' + (ok ? 'true' : 'false') };
    });
    var res = !parts.length ? true : cond.mode === 'any' ? parts.some(function (p) { return p.ok; }) : parts.every(function (p) { return p.ok; });
    return { ok: res, parts: parts };
  }

  function execList(list, ex, scn, rc) {
    for (var i = 0; i < (list || []).length; i++) {
      if (ex.ended) return;
      var st = list[i];
      if (st.type === 'action') runAction(st, ex, scn, rc);
      else if (st.type === 'if') {
        var r = evalCond(st.cond, ex, scn);
        ex.log.push({ at: ex.t, kind: 'cond', title: 'Condition' + (st.name ? ' [' + st.name + ']' : '') + ' (' + (st.cond && st.cond.mode === 'any' ? 'any' : 'all') + ' of): ' + (r.ok ? 'TRUE, take the "then" branch' : 'FALSE, take the "else" branch'), lines: r.parts.map(function (p) { return p.text; }), status: 'ok', stepId: st.id, dur: 5 });
        ex.t += 5;
        ex.path.push((st.name || 'if') + ':' + (r.ok ? 'then' : 'else'));
        execList(r.ok ? st.then : st['else'], ex, scn, rc);
      } else if (st.type === 'switch') {
        var lines = [], taken = null;
        for (var k = 0; k < (st.cases || []).length; k++) {
          var cr = evalCond(st.cases[k].cond, ex, scn);
          lines.push((st.cases[k].label || 'Case ' + (k + 1)) + ': ' + (cr.ok ? 'MATCH' : 'no match'));
          cr.parts.forEach(function (p) { lines.push('    ' + p.text); });
          if (cr.ok) { taken = k; break; }
        }
        var lab = taken == null ? 'default (anything else)' : (st.cases[taken].label || 'Case ' + (taken + 1));
        ex.log.push({ at: ex.t, kind: 'cond', title: 'Decision' + (st.name ? ' [' + st.name + ']' : '') + ': ' + lab, lines: lines, status: 'ok', stepId: st.id, dur: 5 });
        ex.t += 5;
        ex.path.push(lab.replace(/^default.*/, 'default'));
        execList(taken == null ? st.def : st.cases[taken].steps, ex, scn, rc);
      } else if (st.type === 'foreach') {
        var items = resolve((st['in'] || {}).list, ex);
        items = Array.isArray(items) ? items : items == null || items === '' ? [] : [items];
        ex.log.push({ at: ex.t, kind: 'loop', title: 'Loop' + (st.name ? ' [' + st.name + ']' : '') + ' over ' + items.length + ' item(s)', lines: items.map(function (x, n) { return (n + 1) + '. ' + short(x); }), status: 'ok', stepId: st.id, dur: 1 });
        for (var j = 0; j < items.length && !ex.ended; j++) { ex.item = items[j]; execList(st.body, ex, scn, rc); }
        ex.item = undefined;
      } else if (st.type === 'approval') {
        var to = +((st.opt || {}).timeout || 15);
        ex.approvals++;
        var ap = approvalOf(scn, ex, to);
        ex.log.push({ at: ex.t, kind: 'approval', title: 'Human approval' + (st.name ? ' [' + st.name + ']' : '') + ': ' + ap.status.replace('_', ' '), lines: ['Asked ' + ((st.opt || {}).approver || 'On-call Tier 2') + ': ' + fill((st.opt || {}).question || 'Approve?', ex), ap.note], status: ap.status === 'pending' ? 'pending' : 'ok', stepId: st.id, dur: ap.wait });
        ex.t += ap.wait;
        if (st.name) ex.vars[st.name] = { status: ap.status };
        ex.path.push((st.name || 'approval') + ':' + ap.status);
        execList(ap.status === 'approved' ? st.yes : st.no, ex, scn, rc);
      }
    }
  }

  S.alertType = function (scn, id) { return (scn.alertTypes || []).filter(function (t) { return t.id === id; })[0]; };
  S.run = function (pb, scn) {
    var rc = { cases: [], win: {}, used: {}, nextCase: (scn.firstCase || 1001) };
    (scn.openCases || []).forEach(function (c) { rc.cases.push({ id: c.id, title: c.title, severity: c.severity, obs: (c.observables || []).map(lower), open: true, alerts: [] }); });
    var alerts = (scn.alerts || []).filter(function (a) { return a.type === pb.trigger; }).slice().sort(function (a, b) { return Date.parse(a.time) - Date.parse(b.time); });
    var execs = alerts.map(function (a) {
      var ex = { alert: a, t0: Date.parse(a.time), t: 0, log: [], vars: {}, item: undefined, disposition: null, dispLabel: '', path: [], approvals: 0, isolations: 0, errors: 0, blocks: 0, cases: [], mergedCase: null, ended: false, notes: [] };
      ex.log.push({ at: 0, kind: 'trigger', title: 'Trigger: ' + ((S.alertType(scn, pb.trigger) || {}).name || pb.trigger) + ' ' + a.id, lines: Object.keys(a).filter(function (k) { return k !== 'type'; }).map(function (k) { return k + ': ' + short(a[k]); }), status: 'ok', dur: 0 });
      execList(pb.steps, ex, scn, rc);
      if (!ex.disposition) ex.disposition = 'none';
      return ex;
    });
    return { execs: execs, metrics: S.metrics(execs, scn), cases: rc.cases };
  };
  S.metrics = function (execs, scn) {
    var m = { total: execs.length, closed: 0, escalated: 0, manual: 0, merged: 0, cases: 0, none: 0, approvals: 0, isolations: 0, errors: 0, blocks: 0, meanMs: 0 };
    var sum = 0;
    execs.forEach(function (ex) {
      m[ex.disposition === 'case' ? 'cases' : ex.disposition]++;
      if (ex.disposition !== 'case' && ex.cases.length) m.casesExtra = (m.casesExtra || 0) + ex.cases.length;
      m.approvals += ex.approvals; m.isolations += ex.isolations; m.errors += ex.errors; m.blocks += ex.blocks;
      sum += ex.t;
    });
    m.casesCreated = execs.reduce(function (s, ex) { return s + ex.cases.length; }, 0);
    m.meanMs = execs.length ? sum / execs.length : 0;
    if (scn && scn.timeModel) {
      var tm = scn.timeModel;
      m.manualMin = execs.length * tm.manual;
      m.playbookMin = execs.reduce(function (s, ex) { return s + (ex.disposition === 'closed' ? tm.autoClosed : ex.disposition === 'merged' ? tm.merged : tm.newCase); }, 0);
    }
    return m;
  };

  function refsIn(v) {
    var out = [], re = /\$([a-z_][a-z0-9_]*)((?:\.[a-z0-9_]+)*)/gi, m;
    while ((m = re.exec(String(v || '')))) out.push({ root: m[1], path: m[2] ? m[2].slice(1).split('.') : [], text: m[0] });
    return out;
  }
  function eachStep(list, fn) {
    (list || []).forEach(function (s) {
      fn(s);
      if (s.type === 'if') { eachStep(s.then, fn); eachStep(s['else'], fn); }
      if (s.type === 'switch') { (s.cases || []).forEach(function (c) { eachStep(c.steps, fn); }); eachStep(s.def, fn); }
      if (s.type === 'foreach') eachStep(s.body, fn);
      if (s.type === 'approval') { eachStep(s.yes, fn); eachStep(s.no, fn); }
    });
  }
  S.eachStep = eachStep;
  function outputsOf(kind) { return kind === 'approval' ? ['status'] : (ACTIONS[kind] || {}).outputs || []; }
  S.outputsOf = outputsOf;

  S.validate = function (pb, scn) {
    var issues = [], pos = {}, type = S.alertType(scn, pb.trigger);
    var fields = {};
    ((type || {}).fields || []).forEach(function (f) { fields[f.key] = f; });
    function add(level, step, msg) { issues.push({ level: level, stepId: step ? step.id : null, msg: msg }); }
    if (!type) add('error', null, 'Choose a trigger: the alert type that starts this playbook.');
    if (!(pb.steps || []).length) add('error', null, 'The playbook has no steps yet.');
    var names = {};
    eachStep(pb.steps, function (s) {
      if (!s.name) return;
      if (!/^[a-z][a-z0-9_]*$/.test(s.name)) add('error', s, 'Step name "' + s.name + '" must start with a letter and use only lowercase letters, digits and underscores.');
      if (s.name === 'alert' || s.name === 'item') add('error', s, 'Step name "' + s.name + '" is reserved.');
      if (names[s.name]) add('error', s, 'Two steps are named "' + s.name + '". Names must be unique so $' + s.name + ' is unambiguous.');
      names[s.name] = 1;
    });
    var usesStatus = {}, aiInCond = false, closes = false;
    function checkRefs(text, cur, step, isCond) {
      refsIn(text).forEach(function (r) {
        if (r.root === 'alert') {
          if (!r.path.length) add('error', step, r.text + ': name a field, for example $alert.' + (Object.keys(fields)[0] || 'id') + '.');
          else if (!fields[r.path[0]] && r.path[0] !== 'id' && r.path[0] !== 'time') add('error', step, 'Missing input: ' + r.text + ' is not a field of this alert type. Fields: ' + Object.keys(fields).join(', ') + '.');
        } else if (r.root === 'item') {
          if (!cur.inLoop) add('error', step, 'Missing input: ' + r.text + ' only exists inside a loop.');
        } else if (!cur.avail[r.root]) {
          add('error', step, 'Missing input: ' + r.text + ' is not available here. Step "' + r.root + '" ' + (names[r.root] ? 'runs later or in a different branch.' : 'does not exist.'));
        } else {
          var kind = cur.avail[r.root];
          if (r.path.length && outputsOf(kind).indexOf(r.path[0]) < 0) add('error', step, 'Missing input: ' + r.text + ': step "' + r.root + '" has no output "' + r.path[0] + '". Outputs: ' + outputsOf(kind).join(', ') + '.');
          if (isCond && kind === 'ai_summary') aiInCond = true;
          if (isCond && (r.path[0] === 'status')) usesStatus[r.root] = 1;
        }
      });
    }
    function checkCond(cond, cur, step) {
      (cond && cond.clauses || []).forEach(function (c) {
        if (!c.l) add('error', step, 'A condition row has no left-hand value.');
        else checkRefs(c.l, cur, step, true);
        if (!UNARY[c.op]) {
          if (c.op === 'in list' || c.op === 'not in list') { if (!(scn.lists || {})[c.r]) add('error', step, 'Choose which list to compare with.'); }
          else if (c.r == null || c.r === '') add('error', step, 'A condition row has no right-hand value.');
          else { checkRefs(c.r, cur, step, true); if (/^(>=|>|<=|<)$/.test(c.op) && !isNum(c.r) && String(c.r).charAt(0) !== '$') add('error', step, 'Operator ' + c.op + ' needs a number on the right, not "' + c.r + '".'); }
        }
        if (/verdict/.test(c.l || '') && lower(c.r) === 'error') refsIn(c.l).forEach(function (r) { usesStatus[r.root] = 1; });
      });
    }
    function copy(cur) { var a = {}; for (var k in cur.avail) a[k] = cur.avail[k]; return { avail: a, hasCase: cur.hasCase, disposed: cur.disposed, ended: false, inLoop: cur.inLoop }; }
    function merge(base, results) {
      var live = results.filter(function (r) { return !r.ended; });
      var out = copy(base);
      if (!live.length) { out.ended = true; return out; }
      var av = {};
      Object.keys(live[0].avail).forEach(function (k) { if (live.every(function (r) { return r.avail[k]; })) av[k] = live[0].avail[k]; });
      out.avail = av;
      out.hasCase = live.every(function (r) { return r.hasCase; });
      out.disposed = live.every(function (r) { return r.disposed; });
      return out;
    }
    function walk(list, ctx) {
      var cur = copy(ctx);
      (list || []).forEach(function (s) {
        pos[s.id] = { avail: copy(cur).avail, inLoop: cur.inLoop };
        if (cur.ended) { add('error', s, 'Unreachable: this step comes after End in the same branch, so it never runs.'); return; }
        if (s.type === 'action') {
          var def = ACTIONS[s.action];
          if (!def) { add('error', s, 'Unknown action.'); return; }
          def.inputs.forEach(function (i) {
            var v = (s['in'] || {})[i.k];
            if (i.req && (v == null || String(v).trim() === '')) add('error', s, 'Missing input: ' + i.label + '.');
            else if (v) checkRefs(v, cur, s, false);
          });
          ['title', 'message'].forEach(function (k) { if (s.opt && s.opt[k]) checkRefs(s.opt[k], cur, s, false); });
          if (def.needsCase && !cur.hasCase) add('error', s, 'Missing input: no case exists on this path yet. Put Create case or Find open case before this step.');
          if (s.action === 'isolate_host' && s.opt && s.opt.approval === false) add('warning', s, 'Isolates with no human approval. Kestrel allows this only for standard workstations and laptops; servers, OT hosts and domain controllers always need approval.');
          if (s.action === 'siem_count' && !(s.opt || {}).field) add('error', s, 'Choose the SIEM field to count.');
          if (s.action === 'create_case' || s.action === 'find_case') cur.hasCase = true;
          if (s.action === 'close_alert') closes = true;
          if (def.disp) cur.disposed = true;
          if (s.action === 'create_case') cur.disposed = true;
          if (s.action === 'end') { if (!cur.disposed) add('warning', s, 'This branch ends before any disposition (close, escalate, Tier 1 queue or a case).'); cur.ended = true; }
          if (s.name) cur.avail[s.name] = s.action;
        } else if (s.type === 'if') {
          if (!(s.cond && s.cond.clauses && s.cond.clauses.length)) add('warning', s, 'The condition has no rows, so it is always true and the else branch is unreachable.');
          checkCond(s.cond, cur, s);
          if (!(s.then || []).length && !(s['else'] || []).length) add('warning', s, 'Both branches are empty.');
          var a = walk(s.then, cur), b = walk(s['else'], cur);
          cur = merge(cur, [a, b]);
        } else if (s.type === 'switch') {
          var res = [], always = false;
          if (!(s.cases || []).length) add('error', s, 'The decision table has no cases.');
          (s.cases || []).forEach(function (c, i) {
            if (always) add('error', s, 'Unreachable: case "' + (c.label || i + 1) + '" comes after a case with no conditions, which always matches first.');
            checkCond(c.cond, cur, s);
            if (!(c.cond && c.cond.clauses && c.cond.clauses.length)) always = true;
            if (!(c.steps || []).length) add('warning', s, 'Case "' + (c.label || i + 1) + '" has no steps.');
            res.push(walk(c.steps, cur));
          });
          if (always && (s.def || []).length) add('error', s, 'Unreachable: the default branch never runs because a case with no conditions always matches.');
          if (!always) {
            if (!(s.def || []).length) add('warning', s, 'Alerts that match no case fall through with nothing done here. Add steps to the default branch (anything else).');
            res.push(walk(s.def, cur));
          }
          cur = merge(cur, res);
        } else if (s.type === 'foreach') {
          var lv = (s['in'] || {}).list;
          if (!lv) add('error', s, 'Missing input: choose the list to loop over.');
          else {
            checkRefs(lv, cur, s, false);
            var rr = refsIn(lv)[0];
            if (rr && rr.root === 'alert' && fields[rr.path[0]] && fields[rr.path[0]].kind !== 'list') add('error', s, '$alert.' + rr.path[0] + ' is a single value, not a list.');
          }
          if (!(s.body || []).length) add('warning', s, 'The loop body is empty.');
          var inner = copy(cur); inner.inLoop = true;
          walk(s.body, inner);
        } else if (s.type === 'approval') {
          var ya = walk(s.yes, cur), na = walk(s.no, cur);
          if (!(s.yes || []).length) add('warning', s, 'Nothing happens when the request is approved.');
          cur = merge(cur, [ya, na]);
          if (s.name) cur.avail[s.name] = 'approval';
        }
      });
      return cur;
    }
    var end = walk(pb.steps, { avail: {}, hasCase: false, disposed: false, ended: false, inLoop: false });
    if (type && (pb.steps || []).length && !end.ended && !end.disposed) add('warning', null, 'Some alerts can reach the end of the playbook without a disposition (close, escalate, Tier 1 queue or a case). They would sit untouched.');
    if (aiInCond) add('warning', null, 'A condition uses AI summary output. LLM output is advisory and can be steered by text inside the alert (prompt injection); decide with deterministic fields instead.');
    if (closes) eachStep(pb.steps, function (s) {
      if (s.type === 'action' && /^enrich_/.test(s.action) && s.name && !usesStatus[s.name]) add('warning', s, 'No condition checks $' + s.name + '.status. If the lookup fails (429 after retries, 5xx), the alert flows through your rules like a clean result and may be auto-closed. Fail safe: route failed lookups to a human.');
    });
    return { issues: issues, pos: pos, errors: issues.filter(function (i) { return i.level === 'error'; }).length };
  };

  if (!T) return;

  function fmtMs(ms) {
    if (ms < 1000) return Math.round(ms) + ' ms';
    var s = ms / 1000;
    if (s < 60) return s.toFixed(1) + ' s';
    var m = Math.floor(s / 60);
    return m + ' min ' + Math.round(s - m * 60) + ' s';
  }
  function clock(t0, off) { return new Date(t0 + off).toISOString().slice(11, 19); }
  function newId(pb) { pb.seq = (pb.seq || 0) + 1; return 's' + pb.seq + '_' + Math.random().toString(36).slice(2, 6); }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  var SVG = {
    action: '<path d="M9.5 1.5L3 9h4.5L6.5 14.5 13 7H8.5z" fill="currentColor"/>',
    decision: '<path d="M8 1.5l6.5 6.5L8 14.5 1.5 8z" fill="none" stroke="currentColor" stroke-width="1.8"/>',
    utility: '<path d="M10.8 1.7a3.6 3.6 0 0 0-4.4 4.6L1.8 10.9a1.4 1.4 0 0 0 2 2l4.6-4.6a3.6 3.6 0 0 0 4.6-4.4l-2 2-1.9-.4-.4-1.9z" fill="currentColor"/>',
    prompt: '<path d="M2 2.5h12v8H7l-3.5 3v-3H2z" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M8 4.6v2.6M8 8.6v.6" stroke="currentColor" stroke-width="1.6"/>',
    end: '<rect x="4" y="4" width="8" height="8" rx="1" fill="currentColor"/>',
    start: '<path d="M5 3l8 5-8 5z" fill="currentColor"/>',
    filter: '<path d="M1.5 2.5h13L9.5 8.5v5l-3-1.5V8.5z" fill="currentColor"/>',
    format: '<path d="M2 3h12M2 6.5h9M2 10h12M2 13.5h7" stroke="currentColor" stroke-width="1.6"/>',
    code: '<path d="M5.5 4L2 8l3.5 4M10.5 4L14 8l-3.5 4" fill="none" stroke="currentColor" stroke-width="1.7"/>',
    playbook: '<rect x="2" y="2" width="5" height="5" rx="1" fill="currentColor"/><rect x="9" y="9" width="5" height="5" rx="1" fill="currentColor"/><path d="M4.5 7v4.5H9" fill="none" stroke="currentColor" stroke-width="1.5"/>',
    menu: '<path d="M2 3.5h12M2 8h12M2 12.5h12" stroke="currentColor" stroke-width="1.8"/>',
    caret: '<path d="M4 6l4 4 4-4z" fill="currentColor"/>',
    bell: '<path d="M8 1.8a4 4 0 0 0-4 4v3.4L2.6 11.5h10.8L12 9.2V5.8a4 4 0 0 0-4-4zM6.4 13a1.6 1.6 0 0 0 3.2 0" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    help: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M6.2 6.2a1.9 1.9 0 1 1 2.6 1.8c-.6.3-.8.6-.8 1.3M8 11.1v.5" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    search: '<circle cx="6.8" cy="6.8" r="4.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.2 10.2l4 4" stroke="currentColor" stroke-width="1.8"/>',
    up: '<path d="M8 3l4.5 5h-3v5h-3V8h-3z" fill="currentColor"/>',
    down: '<path d="M8 13l4.5-5h-3V3h-3v5h-3z" fill="currentColor"/>',
    x: '<path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="2"/>',
    play: '<path d="M4.5 2.5l9 5.5-9 5.5z" fill="currentColor"/>',
    plus: '<path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="2.2"/>'
  };
  function ic(n, cls) { return '<svg class="soar-ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true">' + SVG[n] + '</svg>'; }
  var KIND_LABEL = { action: 'Action', decision: 'Decision', utility: 'Utility', prompt: 'Prompt', end: 'End' };
  function blockKind(s) {
    if (s.type === 'action') return s.action === 'end' ? 'end' : ACTIONS[s.action].group === 'Disposition' ? 'utility' : 'action';
    if (s.type === 'if' || s.type === 'switch') return 'decision';
    if (s.type === 'approval') return 'prompt';
    return 'utility';
  }

  function render(host, params) {
    host.innerHTML = '<div class="soar-app"><div class="soar-pad soar-muted">Loading…</div></div>';
    if (!params.scenario) { startScreen(host, params); return; }
    T.loadData('soar', params.scenario).then(function (d) { app(host, d, params); }, function (e) {
      host.innerHTML = '<div class="notice">Could not open scenario "' + esc(params.scenario) + '" (' + esc(e.message) + '). <a href="' + esc(T.href('soar', { back: params.back })) + '">Choose a practice scenario</a></div>';
    });
  }
  function startScreen(host, params) {
    T.loadCatalog('soar').then(function (list) {
      var h = '<div class="soar-app"><div class="soar-top"><span class="soar-brand">Kestrel SOAR</span></div><div class="soar-pad"><h2 class="soar-h">Practice scenarios</h2><p class="soar-muted">Each scenario has its own sample events, apps and custom lists. Your playbooks are saved per scenario.</p><div class="soar-cat">';
      if (!list.length) h += '<p class="soar-muted">No scenarios are installed.</p>';
      list.forEach(function (c) {
        h += '<a class="soar-catitem" href="' + esc(T.href('soar', { scenario: c.id, back: params.back })) + '"><span class="soar-wk">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</span><strong>' + esc(c.title) + '</strong><span class="soar-muted small">' + esc(c.summary) + '</span></a>';
      });
      host.innerHTML = h + '</div></div></div>';
    });
  }

  function app(host, scn, params) {
    var sid = params.scenario, st = T.state('soar', sid);
    st.playbooks = st.playbooks || [];
    st.done = st.done || {};
    if (!st.playbooks.length) {
      var first = scn.starter ? clone(scn.starter) : { name: 'New playbook', trigger: (scn.alertTypes[0] || {}).id, steps: [] };
      first.id = 'pb1'; st.playbooks.push(first); st.active = 'pb1';
    }
    var ui = { view: 'build', sel: null, adding: null, run: null, prev: null, exSel: null, msg: '', filter: '', alType: null, alId: null };

    function pb() { return st.playbooks.filter(function (p) { return p.id === st.active; })[0] || st.playbooks[0]; }
    function save() { T.saveState(); }
    function mark(k) { if (!st.done[k]) { st.done[k] = 1; save(); } }
    function listByKey(p, key) {
      if (key === 'root') return p.steps;
      var parts = key.split(':'), s = find(p, parts[0]);
      if (!s) return null;
      var step = s.step;
      if (parts[1] === 'case') return step.cases[+parts[2]].steps;
      var k = parts[1] === 'else' ? 'else' : parts[1];
      return step[k] = step[k] || [];
    }
    function find(p, id) {
      var out = null;
      function scan(list) {
        (list || []).forEach(function (s, i) {
          if (out) return;
          if (s.id === id) { out = { step: s, list: list, index: i }; return; }
          if (s.type === 'if') { scan(s.then); scan(s['else']); }
          if (s.type === 'switch') { (s.cases || []).forEach(function (c) { scan(c.steps); }); scan(s.def); }
          if (s.type === 'foreach') scan(s.body);
          if (s.type === 'approval') { scan(s.yes); scan(s.no); }
        });
      }
      scan(p.steps);
      return out;
    }
    function fields() { return ((S.alertType(scn, pb().trigger) || {}).fields || []); }
    function newStep(kind) {
      var p = pb(), id = newId(p);
      if (LOGIC[kind]) {
        if (kind === 'if') return { id: id, type: 'if', name: '', cond: { mode: 'all', clauses: [{ l: '', op: '==', r: '' }] }, then: [], 'else': [] };
        if (kind === 'switch') return { id: id, type: 'switch', name: '', cases: [{ label: 'Case 1', cond: { mode: 'all', clauses: [{ l: '', op: '==', r: '' }] }, steps: [] }], def: [] };
        if (kind === 'foreach') return { id: id, type: 'foreach', name: '', 'in': { list: '' }, body: [] };
        return { id: id, type: 'approval', name: 'approval' + p.seq, opt: { question: 'Approve this action for $alert.id?', approver: 'On-call Tier 2', timeout: 15 }, yes: [], no: [] };
      }
      var def = ACTIONS[kind], s = { id: id, type: 'action', action: kind, name: '', 'in': {}, opt: {} };
      if (def.outputs.length && kind !== 'notify') {
        var base = kind.replace(/^enrich_/, '') + (kind.indexOf('enrich_') === 0 ? '_rep' : ''), n = base, i = 2, taken = {};
        S.eachStep(p.steps, function (x) { if (x.name) taken[x.name] = 1; });
        while (taken[n]) n = base + i++;
        s.name = n;
      }
      if (def.kind) { var sv = services(scn, def.kind)[0]; if (sv) s.opt.service = sv.id; s.opt.retries = 2; }
      if (kind === 'create_case') { s.opt.severity = 'Medium'; s.opt.title = 'Alert $alert.id'; s.opt.attach = true; }
      if (kind === 'isolate_host') { s.opt.approval = true; s.opt.approver = 'On-call Tier 2'; s.opt.timeout = 15; }
      if (kind === 'purge_email') { s.opt.approver = 'On-call Tier 2'; s.opt.timeout = 30; }
      if (kind === 'escalate') s.opt.priority = 'P2';
      if (kind === 'close_alert') s.opt.reason = 'Benign';
      if (kind === 'notify') { s.opt.channel = 'SOC Teams channel'; s.opt.message = 'Playbook result for $alert.id'; }
      if (kind === 'siem_count') { s.opt.field = ((scn.siem || {}).fields || [])[0] || ''; s.opt.window = '24h'; }
      if (kind === 'add_observable') { s.opt.otype = 'other'; s.opt.ioc = false; }
      return s;
    }

    var MENU = [['Home', 'nyi'], ['Sources', 'nyi'], ['Investigation', 'alerts'], ['Indicators', 'nyi'], ['Reports', 'nyi'], ['Playbooks', 'playbooks'], ['Apps', 'integrations'], ['Custom Lists', 'lists'], ['Administration', 'nyi'], ['Documentation', 'nyi']];
    function section() { return { build: 'Playbooks', playbooks: 'Playbooks', alerts: 'Investigation', container: 'Investigation', integrations: 'Apps', lists: 'Custom Lists' }[ui.view] || 'Home'; }
    function draw() {
      var p = pb(), v = S.validate(p, scn), sec = section();
      var h = '<div class="soar-app"><div class="soar-top"><span class="soar-brand">Kestrel SOAR</span>';
      h += '<div class="soar-dd"><button type="button" class="soar-mm" aria-haspopup="true" title="Main menu">' + ic('menu') + '<span>' + esc(sec) + '</span>' + ic('caret', 'soar-car') + '</button><div class="soar-ddm" role="menu">';
      MENU.forEach(function (m) {
        h += '<button type="button" role="menuitem" class="soar-ddi' + (m[0] === sec ? ' soar-on' : '') + '" data-act="' + (m[1] === 'nyi' ? 'nyi' : 'nav') + '" data-v="' + m[1] + '" data-what="' + esc(m[0]) + '">' + esc(m[0]) + '</button>';
      });
      h += '</div></div>';
      if (ui.view === 'build') h += '<span class="soar-crumb">' + esc(p.name) + '</span>';
      h += '<div class="soar-hright"><button type="button" class="soar-hsearch" data-act="nyi" data-what="Global search">' + ic('search') + '<span>Search</span></button><button type="button" class="soar-hbtn" data-act="nyi" data-what="Notifications" title="Notifications">' + ic('bell') + '</button><button type="button" class="soar-hbtn" data-act="nyi" data-what="Help" title="Help">' + ic('help') + '</button><button type="button" class="soar-user" data-act="nyi" data-what="Account menu"><span class="soar-av">KS</span><span class="soar-uname">Kestrel SOC</span></button></div></div>';
      h += '<div class="soar-scnbar">Training scenario: <strong>' + esc(scn.title || sid) + '</strong> · <a href="' + esc(T.href('soar', { back: params.back })) + '">Change scenario</a></div>';
      if (ui.msg) h += '<div class="soar-msg" role="status">' + esc(ui.msg) + '</div>';
      ui.msg = '';
      if (ui.view === 'build') h += viewBuild(p, v);
      else if (ui.view === 'playbooks') h += '<div class="soar-pad">' + viewPlaybooks() + '</div>';
      else if (ui.view === 'alerts') h += '<div class="soar-pad">' + viewAlerts(p) + '</div>';
      else if (ui.view === 'container') h += '<div class="soar-pad">' + viewContainer() + '</div>';
      else if (ui.view === 'lists') h += '<div class="soar-pad">' + viewLists() + '</div>';
      else h += '<div class="soar-pad">' + viewIntegrations() + '</div>';
      h += '</div>';
      var oc = host.querySelector('.soar-canvas'), keep = oc && ui.view === 'build' && ui.canvasPb === p.id ? [oc.scrollLeft, oc.scrollTop] : null;
      host.innerHTML = h;
      var nc = host.querySelector('.soar-canvas');
      if (nc) {
        if (keep) { nc.scrollLeft = keep[0]; nc.scrollTop = keep[1]; }
        else nc.scrollLeft = Math.max(0, (nc.scrollWidth - nc.clientWidth) / 2);
        ui.canvasPb = p.id;
      } else ui.canvasPb = null;
    }
    var toastT;
    function toast(msg) {
      var t = host.querySelector('.soar-toast');
      if (!t) { t = document.createElement('div'); t.className = 'soar-toast'; t.setAttribute('role', 'status'); host.appendChild(t); }
      t.textContent = msg; t.hidden = false;
      clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true; }, 2800);
    }

    function guideBox() {
      if (!scn.guide || !scn.guide.length) return '';
      var done = scn.guide.filter(function (g) { return g.check && st.done[g.check]; }).length;
      var h = '<details class="soar-guide"' + (done < scn.guide.length ? ' open' : '') + '><summary><strong>' + esc(scn.guideTitle || 'Walkthrough') + '</strong> <span class="soar-muted small">' + done + ' of ' + scn.guide.length + ' done</span></summary>';
      if (scn.intro) h += '<p class="small">' + esc(scn.intro) + '</p>';
      h += '<ol>' + scn.guide.map(function (g) { return '<li class="' + (g.check && st.done[g.check] ? 'soar-gdone' : '') + '">' + esc(g.text) + '</li>'; }).join('') + '</ol></details>';
      return h;
    }

    function viewBuild(p, v) {
      var nAl = (scn.alerts || []).filter(function (a) { return a.type === p.trigger; }).length;
      var nErr = v.errors, nWarn = v.issues.length - v.errors;
      var h = '<div class="soar-pad soar-pad-top">' + guideBox() + '</div>';
      h += '<div class="soar-edbar"><span class="soar-edtitle">Playbook editor</span><label class="soar-inline"><span class="soar-muted small">Playbook</span><select data-inp="pb">' + st.playbooks.map(function (x) { return '<option value="' + esc(x.id) + '"' + (x.id === p.id ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select></label>';
      h += '<input type="text" class="soar-name" data-inp="pbname" value="' + esc(p.name) + '" aria-label="Playbook name">';
      h += '<span class="soar-btngrp"><button class="soar-btn" data-act="pb-new">New</button><button class="soar-btn" data-act="pb-dup">Duplicate</button>';
      if (scn.example) h += '<button class="soar-btn" data-act="pb-example">Load example</button>';
      h += '<button class="soar-btn soar-danger" data-act="pb-del">Delete</button></span><span class="soar-saved">Draft · saved automatically</span></div>';
      h += '<div class="soar-edgrid"><div class="soar-canvas"><div class="soar-root">';
      h += '<div class="soar-startblk"><div class="soar-sbhead">' + ic('start', 'soar-sic') + '<strong>Start</strong></div><label class="soar-sblab"><span>Trigger (event label)</span><select data-inp="trigger"><option value="">Choose an alert type</option>' + (scn.alertTypes || []).map(function (t) { return '<option value="' + esc(t.id) + '"' + (t.id === p.trigger ? ' selected' : '') + '>' + esc(t.name) + '</option>'; }).join('') + '</select></label>';
      h += '<div class="soar-muted soar-sbinfo">' + nAl + ' sample event(s) with this label. Fields: ' + esc(fields().map(function (f) { return '$alert.' + f.key; }).join(', ')) + '</div></div>';
      h += flow(p.steps, 'root', v);
      h += '<div class="soar-item"><div class="soar-endblk">' + ic('end') + ' End</div></div>';
      h += '</div></div><aside class="soar-cfg">' + inspector(p, v) + '</aside></div>';
      h += '<div class="soar-debug"><div class="soar-dbhead"><strong>Debugger</strong><span class="soar-dbstat' + (nErr ? ' soar-dbbad' : nWarn ? ' soar-dbwarn' : ' soar-dbok') + '">' + nErr + ' error(s) · ' + nWarn + ' warning(s)</span><span class="soar-grow"></span><button class="soar-btn soar-primary" data-act="run"' + (nErr ? ' disabled title="Fix the errors first"' : '') + '>' + ic('play') + ' Test: run against ' + nAl + ' sample event(s)</button></div>';
      h += '<div class="soar-valid"><h3 class="soar-sub">Validation</h3>';
      if (!v.issues.length) h += '<p class="soar-ok">No problems found. Every step is reachable and every input is available.</p>';
      else h += '<ul>' + v.issues.map(function (i) {
        var f = i.stepId ? find(p, i.stepId) : null;
        return '<li class="soar-' + i.level + '"><span class="soar-lvl">' + (i.level === 'error' ? 'Error' : 'Warning') + '</span> ' + (f ? '<a href="#" data-act="sel" data-id="' + esc(i.stepId) + '">' + esc(stepTitle(f.step)) + '</a>: ' : '') + esc(i.msg) + '</li>';
      }).join('') + '</ul>';
      h += (nErr ? '<p class="soar-error small">Fix ' + nErr + ' error(s) before running.</p>' : '') + '</div>';
      if (ui.run) h += runHtml(p);
      return h + '</div>';
    }
    function stepTitle(s) {
      if (s.type === 'action') return ACTIONS[s.action].label + (s.name ? ' [' + s.name + ']' : '');
      return LOGIC[s.type] + (s.name ? ' [' + s.name + ']' : '');
    }
    function condText(c) {
      if (!c || !c.clauses || !c.clauses.length) return 'always';
      return c.clauses.map(function (x) { return (x.l || '?') + ' ' + x.op + (UNARY[x.op] ? '' : ' ' + ((x.op === 'in list' || x.op === 'not in list') ? (((scn.lists || {})[x.r] || {}).name || '?') : (x.r === '' ? '?' : x.r))); }).join(c.mode === 'any' ? '  OR  ' : '  AND  ');
    }
    function summary(s) {
      if (s.type === 'action') {
        var a = ACTIONS[s.action], bits = [];
        a.inputs.forEach(function (i) { if ((s['in'] || {})[i.k]) bits.push(s['in'][i.k]); });
        var o = s.opt || {};
        if (o.severity) bits.push('severity ' + o.severity);
        if (o.priority) bits.push(o.priority);
        if (o.reason) bits.push('"' + o.reason + '"');
        if (s.action === 'isolate_host') bits.push(o.approval === false ? 'no approval' : 'needs approval');
        if (o.field) bits.push(o.field + ' (' + (o.window || '24h') + ')');
        return bits.join(' · ');
      }
      if (s.type === 'if') return 'If ' + condText(s.cond);
      if (s.type === 'switch') return (s.cases || []).length + ' case(s), first match wins';
      if (s.type === 'foreach') return 'For each $item in ' + ((s['in'] || {}).list || '?');
      if (s.type === 'approval') return 'Ask ' + ((s.opt || {}).approver || '?') + ', timeout ' + ((s.opt || {}).timeout || 15) + ' min';
      return '';
    }
    function blockHtml(s, v) {
      var iss = v.issues.filter(function (x) { return x.stepId === s.id; }), k = blockKind(s);
      var ne = iss.filter(function (x) { return x.level === 'error'; }).length, nw = iss.length - ne;
      var title = s.name || (s.type === 'action' ? ACTIONS[s.action].label : LOGIC[s.type]);
      var sub = s.type === 'action' ? ACTIONS[s.action].label : LOGIC[s.type];
      if (s.type === 'action' && (s.opt || {}).service) sub += ' · ' + ((services(scn).filter(function (x) { return x.id === s.opt.service; })[0] || {}).name || s.opt.service);
      var h = '<div class="soar-blk soar-k-' + k + (ui.sel === s.id ? ' soar-sel' : '') + (ne ? ' soar-haserr' : nw ? ' soar-haswarn' : '') + '">';
      h += '<div class="soar-bhead" data-act="sel" data-id="' + esc(s.id) + '"><span class="soar-bic">' + ic(k === 'utility' && s.type === 'foreach' ? 'code' : k) + '</span><span class="soar-btxt"><span class="soar-bkind">' + KIND_LABEL[k] + (s.type === 'foreach' ? ' · Loop' : '') + '</span><strong title="' + esc(stepTitle(s)) + '">' + esc(title) + '</strong>' + (s.name && sub ? '<span class="soar-bsub">' + esc(sub) + '</span>' : (s.type === 'action' && (s.opt || {}).service ? '<span class="soar-bsub">' + esc(sub) + '</span>' : '')) + '</span></div>';
      h += '<span class="soar-tools"><button class="soar-mini" title="Move up" data-act="up" data-id="' + esc(s.id) + '">' + ic('up') + '</button><button class="soar-mini" title="Move down" data-act="down" data-id="' + esc(s.id) + '">' + ic('down') + '</button><button class="soar-mini" title="Delete block" data-act="del" data-id="' + esc(s.id) + '">' + ic('x') + '</button></span>';
      var sm = summary(s);
      if (sm) h += '<div class="soar-sum" data-act="sel" data-id="' + esc(s.id) + '">' + esc(sm) + '</div>';
      if (iss.length) h += '<div class="soar-badges" data-act="sel" data-id="' + esc(s.id) + '">' + (ne ? '<span class="soar-bdg soar-bdg-e">' + ne + ' error' + (ne > 1 ? 's' : '') + '</span>' : '') + (nw ? '<span class="soar-bdg soar-bdg-w">' + nw + ' warning' + (nw > 1 ? 's' : '') + '</span>' : '') + '</div>';
      return h + '</div>';
    }
    function col(label, cls, list, key, v) {
      return '<div class="soar-col"><div class="soar-blabel ' + cls + '" title="' + esc(label) + '">' + esc(label) + '</div>' + flow(list, key, v) + '<div class="soar-tail"></div><div class="soar-bot"></div></div>';
    }
    function flow(list, key, v) {
      var h = '<div class="soar-flow">';
      (list || []).forEach(function (s) {
        h += '<div class="soar-item">' + blockHtml(s, v);
        if (s.type === 'if') h += '<div class="soar-branches">' + col('then (true)', 'soar-b-yes', s.then, s.id + ':then', v) + col('else (false)', 'soar-b-no', s['else'], s.id + ':else', v) + '</div>';
        else if (s.type === 'switch') {
          h += '<div class="soar-branches">';
          (s.cases || []).forEach(function (c, ci) { h += col((c.label || 'Case ' + (ci + 1)) + ': ' + condText(c.cond), 'soar-b-case', c.steps, s.id + ':case:' + ci, v); });
          h += col('default (anything else)', 'soar-b-no', s.def, s.id + ':def', v) + '</div>';
        } else if (s.type === 'foreach') h += '<div class="soar-branches">' + col('loop body ($item)', 'soar-b-loop', s.body, s.id + ':body', v) + '</div>';
        else if (s.type === 'approval') h += '<div class="soar-branches">' + col('approved', 'soar-b-yes', s.yes, s.id + ':yes', v) + col('rejected, timed out or pending', 'soar-b-no', s.no, s.id + ':no', v) + '</div>';
        h += '</div>';
      });
      h += '<div class="soar-item soar-additem">' + (ui.adding === key ? addMenu(key) : '<button class="soar-add" data-act="add-open" data-key="' + esc(key) + '" title="Add a block here">' + ic('plus') + '</button>') + '</div>';
      return h + '</div>';
    }
    function addMenu(key) {
      var chip = function (k, label) { return '<button class="soar-chip" data-act="add" data-key="' + esc(key) + '" data-kind="' + k + '">' + esc(label) + '</button>'; };
      var groups = {};
      Object.keys(ACTIONS).forEach(function (k) { (groups[ACTIONS[k].group] = groups[ACTIONS[k].group] || []).push(k); });
      var h = '<div class="soar-addmenu"><div class="soar-addhead">Select a block type<button class="soar-mini" data-act="add-cancel" title="Close">' + ic('x') + '</button></div>';
      h += '<div class="soar-addsec soar-k-action"><div class="soar-addt">' + ic('action') + ' Action</div>' + ['Enrichment', 'Case', 'Response'].map(function (g) { return '<div class="soar-addgrp"><span>' + g + '</span>' + groups[g].map(function (k) { return chip(k, ACTIONS[k].label); }).join('') + '</div>'; }).join('') + '</div>';
      h += '<div class="soar-addsec soar-k-decision"><div class="soar-addt">' + ic('decision') + ' Decision</div><div class="soar-addgrp">' + chip('if', LOGIC['if']) + chip('switch', LOGIC['switch']) + '</div></div>';
      h += '<div class="soar-addsec soar-k-prompt"><div class="soar-addt">' + ic('prompt') + ' Prompt</div><div class="soar-addgrp">' + chip('approval', LOGIC.approval) + '</div></div>';
      h += '<div class="soar-addsec soar-k-utility"><div class="soar-addt">' + ic('utility') + ' Utility</div><div class="soar-addgrp">' + groups.Disposition.map(function (k) { return chip(k, ACTIONS[k].label); }).join('') + chip('foreach', LOGIC.foreach) + '</div></div>';
      h += '<div class="soar-addsec soar-k-end"><div class="soar-addt">' + ic('end') + ' End</div><div class="soar-addgrp">' + chip('end', 'End') + '</div></div>';
      h += '<div class="soar-addsec soar-addoff"><div class="soar-addt">Not used in this course</div><div class="soar-addgrp">' + [['playbook', 'Playbook'], ['code', 'Code'], ['filter', 'Filter'], ['format', 'Format']].map(function (x) { return '<button class="soar-chip soar-chip-off" data-act="nyi" data-what="' + x[1] + ' block">' + ic(x[0]) + ' ' + x[1] + '</button>'; }).join('') + '</div></div>';
      return h + '</div>';
    }

    function varOptions(posInfo) {
      var opts = fields().map(function (f) { return '$alert.' + f.key; });
      opts.push('$alert.id');
      if (posInfo && posInfo.inLoop) opts.push('$item');
      Object.keys((posInfo || {}).avail || {}).forEach(function (n) { S.outputsOf(posInfo.avail[n]).forEach(function (o) { if (o !== 'results') opts.push('$' + n + '.' + o); }); });
      return '<datalist id="soar-dl">' + opts.map(function (o) { return '<option value="' + esc(o) + '">'; }).join('') + '</datalist>';
    }
    function condEditor(cond, path) {
      cond = cond || { mode: 'all', clauses: [] };
      var h = '<div class="soar-cond"><label class="soar-inline small">Match <select data-f="' + path + '.mode"><option value="all"' + (cond.mode !== 'any' ? ' selected' : '') + '>all rows (AND)</option><option value="any"' + (cond.mode === 'any' ? ' selected' : '') + '>any row (OR)</option></select></label>';
      (cond.clauses || []).forEach(function (c, i) {
        var lp = path + '.clauses.' + i;
        h += '<div class="soar-clause"><input type="text" list="soar-dl" data-f="' + lp + '.l" value="' + esc(c.l) + '" placeholder="$alert.field"><select data-f="' + lp + '.op">' + OPS.map(function (o) { return '<option' + (o === c.op ? ' selected' : '') + '>' + o + '</option>'; }).join('') + '</select>';
        if (c.op === 'in list' || c.op === 'not in list') h += '<select data-f="' + lp + '.r"><option value="">Choose a list</option>' + Object.keys(scn.lists || {}).map(function (k) { return '<option value="' + esc(k) + '"' + (k === c.r ? ' selected' : '') + '>' + esc(scn.lists[k].name) + '</option>'; }).join('') + '</select>';
        else if (!UNARY[c.op]) h += '<input type="text" list="soar-dl" data-f="' + lp + '.r" value="' + esc(c.r) + '" placeholder="value or $variable">';
        h += '<button class="soar-mini" title="Remove row" data-act="rm-clause" data-path="' + path + '" data-i="' + i + '">' + ic('x') + '</button></div>';
      });
      return h + '<button class="soar-btn soar-small" data-act="add-clause" data-path="' + path + '">+ Add row</button></div>';
    }
    function inspector(p, v) {
      var f = ui.sel ? find(p, ui.sel) : null;
      if (!f) return '<div class="soar-insp"><div class="soar-ihead"><span class="soar-ikind">Playbook settings</span><strong>' + esc(p.name) + '</strong></div><div class="soar-ibody"><p class="soar-muted small">Select a block on the canvas to configure it, or click + on a connector to add one. Variables: $alert.&lt;field&gt; is the triggering event, $&lt;block name&gt;.&lt;output&gt; is an earlier block\'s output, and $item is the current element inside a loop.</p><p class="small"><strong>Operates on:</strong> ' + esc((S.alertType(scn, p.trigger) || {}).name || 'no label chosen') + '</p><p class="small"><strong>Blocks:</strong> ' + (function () { var n = 0; S.eachStep(p.steps, function () { n++; }); return n; })() + '</p></div></div>';
      var s = f.step, k = blockKind(s), h = '<div class="soar-insp soar-k-' + k + '"><div class="soar-ihead"><span class="soar-bic">' + ic(s.type === 'foreach' ? 'code' : k) + '</span><span><span class="soar-ikind">' + KIND_LABEL[k] + ' block</span><strong>' + esc(stepTitle(s)) + '</strong></span></div><div class="soar-ibody">' + varOptions(v.pos[s.id]);
      v.issues.filter(function (x) { return x.stepId === s.id; }).forEach(function (x) { h += '<div class="soar-ni soar-' + x.level + '">' + esc(x.msg) + '</div>'; });
      h += '<label class="soar-fl"><span>Block name (used as $name)</span><input type="text" data-f="name" value="' + esc(s.name || '') + '" placeholder="optional for logic blocks"></label>';
      if (s.type === 'action') {
        var a = ACTIONS[s.action], o = s.opt || {};
        a.inputs.forEach(function (i) { h += '<label class="soar-fl"><span>' + esc(i.label) + (i.req ? '' : ' (optional)') + '</span><input type="text" list="soar-dl" data-f="in.' + i.k + '" value="' + esc((s['in'] || {})[i.k] || '') + '" placeholder="$alert.field or a fixed value"></label>'; });
        (a.opts || []).forEach(function (k) {
          if (k === 'service') h += '<label class="soar-fl"><span>Asset (app)</span><select data-f="opt.service">' + services(scn, a.kind).map(function (x) { return '<option value="' + esc(x.id) + '"' + (x.id === o.service ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select></label>';
          if (k === 'retries') h += '<label class="soar-fl"><span>Retries on 429 or 5xx (honors Retry-After)</span><input type="number" min="0" max="6" data-f="opt.retries" value="' + esc(o.retries == null ? 2 : o.retries) + '"></label>';
          if (k === 'field') h += '<label class="soar-fl"><span>SIEM field</span><select data-f="opt.field">' + ((scn.siem || {}).fields || []).map(function (x) { return '<option' + (x === o.field ? ' selected' : '') + '>' + esc(x) + '</option>'; }).join('') + '</select></label><label class="soar-fl"><span>Time window</span><select data-f="opt.window">' + ['1h', '24h', '7d', '30d'].map(function (x) { return '<option' + (x === (o.window || '24h') ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></label>';
          if (k === 'title') h += '<label class="soar-fl"><span>Case title ($variables allowed)</span><input type="text" data-f="opt.title" value="' + esc(o.title || '') + '"></label>';
          if (k === 'severity') h += '<label class="soar-fl"><span>Severity</span><select data-f="opt.severity">' + ['Low', 'Medium', 'High', 'Critical'].map(function (x) { return '<option' + (x === o.severity ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></label>';
          if (k === 'attach') h += '<label class="soar-check"><input type="checkbox" data-f="opt.attach"' + (o.attach !== false ? ' checked' : '') + '> Attach the alert fields as observables (lets Find open case match this case later)</label>';
          if (k === 'otype') h += '<label class="soar-fl"><span>Observable type</span><select data-f="opt.otype">' + ['ip', 'domain', 'url', 'hash', 'mail', 'filename', 'hostname', 'user-account', 'other'].map(function (x) { return '<option' + (x === o.otype ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></label>';
          if (k === 'ioc') h += '<label class="soar-check"><input type="checkbox" data-f="opt.ioc"' + (o.ioc ? ' checked' : '') + '> Flag as IOC</label>';
          if (k === 'channel') h += '<label class="soar-fl"><span>Channel</span><select data-f="opt.channel">' + ['SOC Teams channel', 'On-call Tier 2 (page)', 'SOC manager (page)', 'Reporter (email)', 'IT service desk'].map(function (x) { return '<option' + (x === o.channel ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></label>';
          if (k === 'message') h += '<label class="soar-fl"><span>Message ($variables allowed)</span><input type="text" data-f="opt.message" value="' + esc(o.message || '') + '"></label>';
          if (k === 'approval') h += '<label class="soar-check"><input type="checkbox" data-f="opt.approval"' + (o.approval !== false ? ' checked' : '') + '> Require human approval before isolating</label>';
          if (k === 'approver') h += '<label class="soar-fl"><span>Approver (a role, not a person)</span><input type="text" data-f="opt.approver" value="' + esc(o.approver || '') + '"></label>';
          if (k === 'timeout') h += '<label class="soar-fl"><span>Approval timeout (minutes). No answer = do not act.</span><input type="number" min="1" max="240" data-f="opt.timeout" value="' + esc(o.timeout || 15) + '"></label>';
          if (k === 'reason') h += '<label class="soar-fl"><span>Close reason</span><input type="text" data-f="opt.reason" value="' + esc(o.reason || '') + '"></label>';
          if (k === 'priority') h += '<label class="soar-fl"><span>Priority</span><select data-f="opt.priority">' + ['P1', 'P2', 'P3', 'P4'].map(function (x) { return '<option' + (x === o.priority ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></label>';
        });
        if (a.outputs.length) h += '<p class="soar-muted small">Outputs: ' + a.outputs.map(function (x) { return '$' + (s.name || 'name') + '.' + x; }).join(', ') + '</p>';
      } else if (s.type === 'if') {
        h += condEditor(s.cond, 'cond');
      } else if (s.type === 'switch') {
        (s.cases || []).forEach(function (c, i) {
          h += '<div class="soar-casebox"><div class="soar-row"><input type="text" class="soar-caselabel" data-f="cases.' + i + '.label" value="' + esc(c.label || '') + '"><button class="soar-mini" title="Move case up" data-act="case-up" data-i="' + i + '">' + ic('up') + '</button><button class="soar-mini" title="Move case down" data-act="case-down" data-i="' + i + '">' + ic('down') + '</button><button class="soar-mini" title="Delete case" data-act="case-del" data-i="' + i + '">' + ic('x') + '</button></div>' + condEditor(c.cond, 'cases.' + i + '.cond') + '</div>';
        });
        h += '<button class="soar-btn" data-act="case-add">+ Add case</button><p class="soar-muted small">Cases are checked top to bottom and the first match wins (if, else if, ... else). The default branch runs when no case matches. A case with no rows always matches.</p>';
      } else if (s.type === 'foreach') {
        h += '<label class="soar-fl"><span>List to loop over</span><input type="text" list="soar-dl" data-f="in.list" value="' + esc((s['in'] || {}).list || '') + '" placeholder="$alert.urls"></label><p class="soar-muted small">Inside the loop, $item is the current element.</p>';
      } else if (s.type === 'approval') {
        var ao = s.opt || {};
        h += '<label class="soar-fl"><span>Message shown to the approver</span><input type="text" data-f="opt.question" value="' + esc(ao.question || '') + '"></label><label class="soar-fl"><span>Approver (a role)</span><input type="text" data-f="opt.approver" value="' + esc(ao.approver || '') + '"></label><label class="soar-fl"><span>Response time (minutes)</span><input type="number" min="1" data-f="opt.timeout" value="' + esc(ao.timeout || 15) + '"></label><p class="soar-muted small">Output: $' + esc(s.name || 'name') + '.status (approved, rejected, timed_out or pending).</p>';
      }
      return h + '<button class="soar-btn" data-act="sel" data-id="">Done</button></div></div>';
    }

    function runHtml(p) {
      var r = ui.run, m = r.metrics, h = '<div class="soar-results"><h3 class="soar-sub">Run results: ' + esc(r.name) + '</h3>';
      var cards = [['Alerts', m.total], ['Auto-closed', m.closed], ['Escalated', m.escalated], ['Tier 1 queue', m.manual], ['Cases created', m.casesCreated], ['Added to existing case', m.merged], ['Approval requests', m.approvals], ['Hosts isolated', m.isolations], ['Enrichment errors', m.errors], ['No disposition', m.none], ['Mean handling time', fmtMs(m.meanMs)]];
      if (m.manualMin != null) cards.push(['Analyst minutes (manual vs playbook)', m.manualMin + ' vs ' + m.playbookMin]);
      h += '<div class="soar-metrics">' + cards.map(function (c) { return '<div class="soar-metric"><span class="soar-mval">' + esc(c[1]) + '</span><span class="soar-mlab">' + esc(c[0]) + '</span></div>'; }).join('') + '</div>';
      var type = S.alertType(scn, p.trigger) || {}, cols = type.columns || ['id'];
      h += '<div class="soar-scroll"><table class="soar-table"><thead><tr><th>Alert</th>' + cols.slice(1).map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '<th>Path taken</th><th>Disposition</th><th>Approvals</th><th>Time</th>' + (ui.prev ? '<th>Change</th>' : '') + '</tr></thead><tbody>';
      r.execs.forEach(function (ex, i) {
        var prev = ui.prev && ui.prev[ex.alert.id];
        var disp = DISP_LABEL[ex.disposition] + (ex.dispLabel ? ' (' + ex.dispLabel + ')' : '') + (ex.disposition !== 'case' && ex.cases.length ? ' + case ' + ex.cases.join(', ') : '');
        var changed = ui.prev && prev && prev !== disp;
        h += '<tr class="soar-click' + (ui.exSel === i ? ' soar-rowsel' : '') + (changed ? ' soar-changed' : '') + '" data-act="ex" data-i="' + i + '"><td class="soar-mono">' + esc(ex.alert.id) + '</td>' + cols.slice(1).map(function (c) { var v = ex.alert[c]; return '<td>' + esc(Array.isArray(v) ? v.length + ' item(s)' : v === true ? 'yes' : v === false ? 'no' : v) + '</td>'; }).join('');
        h += '<td class="small">' + esc(ex.path.join(' > ') || '(straight through)') + '</td><td><span class="soar-disp soar-d-' + ex.disposition + '">' + esc(disp) + '</span></td><td>' + ex.approvals + '</td><td class="soar-nowrap">' + fmtMs(ex.t) + '</td>' + (ui.prev ? '<td class="small">' + (changed ? 'was: ' + esc(prev) : '') + '</td>' : '') + '</tr>';
      });
      h += '</tbody></table></div>';
      if (ui.exSel != null && r.execs[ui.exSel]) {
        var ex = r.execs[ui.exSel];
        h += '<div class="soar-log"><h3 class="soar-sub">Execution log: ' + esc(ex.alert.id) + '</h3><div class="soar-console">';
        h += '<div class="soar-cl soar-cl-sys">' + esc(new Date(ex.t0).toISOString().replace('T', ' ').slice(0, 19)) + ' UTC: Starting playbook \'' + esc(r.name) + '\' on event \'' + esc(ex.alert.id) + '\'</div>';
        ex.log.forEach(function (e) {
          h += '<div class="soar-le soar-le-' + e.kind + ' soar-ls-' + e.status + '"><div class="soar-cl"><span class="soar-lt">' + clock(ex.t0, e.at) + '</span> <strong>' + esc(e.title) + '</strong>' + (e.dur ? ' <span class="soar-ldur">(' + fmtMs(e.dur) + ')</span>' : '') + (e.status === 'error' ? ' <span class="soar-lfail">failed</span>' : e.status === 'pending' ? ' <span class="soar-lpend">pending</span>' : '') + '</div>';
          if (e.lines.length) h += '<pre class="soar-pre">' + esc(e.lines.join('\n')) + '</pre>';
          h += '</div>';
        });
        h += '<div class="soar-cl soar-cl-sys">Playbook finished. Final disposition: ' + esc(DISP_LABEL[ex.disposition] + (ex.dispLabel ? ' (' + ex.dispLabel + ')' : '')) + '. Total handling time ' + fmtMs(ex.t) + '.</div></div>';
        h += '<p class="small"><strong>Final disposition:</strong> ' + esc(DISP_LABEL[ex.disposition] + (ex.dispLabel ? ' (' + ex.dispLabel + ')' : '')) + '. Total handling time ' + fmtMs(ex.t) + '.</p></div>';
      } else h += '<p class="soar-muted small">Click an event row to see its execution log: every block with its input, output, branch taken and timing.</p>';
      return h + '</div>';
    }

    function curType(p) { return S.alertType(scn, ui.alType || p.trigger) || (scn.alertTypes || [])[0] || {}; }
    function viewAlerts(p) {
      var type = curType(p);
      var list = (scn.alerts || []).filter(function (a) { return a.type === type.id; });
      var h = '<div class="soar-pghead"><h2 class="soar-h">Investigation</h2><span class="soar-grow"></span><label class="soar-inline small">Label <select data-inp="altype">' + (scn.alertTypes || []).map(function (t) { return '<option value="' + esc(t.id) + '"' + (t.id === type.id ? ' selected' : '') + '>' + esc(t.name) + '</option>'; }).join('') + '</select></label></div>';
      h += '<p class="soar-muted small">These events are the sample alerts a playbook test replays, in time order. Open one to see its artifacts; each field is what you reference in a playbook as $alert.&lt;field&gt;.</p>';
      h += '<div class="soar-tabs"><button class="soar-tab soar-on" data-act="noop">Events (' + list.length + ')</button><button class="soar-tab" data-act="nyi" data-what="Cases">Cases</button></div>';
      h += '<div class="soar-scroll"><table class="soar-table soar-evtable"><thead><tr><th>ID</th><th>Name</th><th>Label</th><th>Severity</th><th>Status</th><th>Owner</th><th>Artifacts</th><th>Created</th></tr></thead><tbody>';
      list.forEach(function (a) {
        h += '<tr class="soar-click" data-act="cont" data-id="' + esc(a.id) + '"><td class="soar-mono"><a href="#" data-act="cont" data-id="' + esc(a.id) + '">' + esc(a.id) + '</a></td><td>' + esc(type.name + ': ' + a.id) + '</td><td><span class="soar-label">' + esc(type.id) + '</span></td><td><span class="soar-sev">Medium</span></td><td><span class="soar-status">New</span></td><td class="soar-muted">Unassigned</td><td>' + (type.fields || []).length + '</td><td class="soar-nowrap small">' + esc(String(a.time).replace('T', ' ').replace('Z', ' UTC')) + '</td></tr>';
      });
      if (!list.length) h += '<tr><td colspan="8" class="soar-muted">No events with this label.</td></tr>';
      return h + '</tbody></table></div>';
    }
    function viewContainer() {
      var a = (scn.alerts || []).filter(function (x) { return x.id === ui.alId; })[0];
      if (!a) { ui.view = 'alerts'; return viewAlerts(pb()); }
      var type = S.alertType(scn, a.type) || { fields: [] };
      var h = '<div class="soar-crumbs"><a href="#" data-act="nav" data-v="alerts">Investigation</a> / ' + esc(a.id) + '</div>';
      h += '<div class="soar-conthead"><div><div class="soar-muted small">Event ' + esc(a.id) + '</div><h2 class="soar-h">' + esc(type.name + ': ' + a.id) + '</h2><div class="soar-chips"><span class="soar-label">' + esc(type.id) + '</span><span class="soar-sev">Medium</span><span class="soar-status">New</span><span class="soar-sens">Sensitivity: Amber</span><span class="soar-muted small">Owner: Unassigned · Created ' + esc(String(a.time).replace('T', ' ').replace('Z', ' UTC')) + '</span></div></div>';
      h += '<div class="soar-btngrp"><button class="soar-btn" data-act="nyi" data-what="Run Action (in this course actions run inside playbooks)">Run Action</button><button class="soar-btn' + (ui.contPick ? ' soar-on' : '') + '" data-act="cont-pick">Run Playbook</button><button class="soar-btn" data-act="nyi" data-what="Edit">Edit</button></div></div>';
      if (ui.contPick) {
        var pbs = st.playbooks.filter(function (x) { return x.trigger === a.type; });
        h += '<div class="soar-contpick">' + (pbs.length ? '<label class="soar-inline small">Playbook <select data-inp="contpb">' + pbs.map(function (x) { return '<option value="' + esc(x.id) + '"' + (x.id === (ui.contPb || (pbs.some(function (y) { return y.id === st.active; }) ? st.active : pbs[0].id)) ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select></label><button class="soar-btn soar-primary" data-act="cont-run">Run</button><span class="soar-muted small">Runs the playbook on this event only; the result appears under Activity.</span>' : '<span class="soar-muted small">No playbook operates on the ' + esc(type.name) + ' label yet. Build one under Playbooks and set its trigger to this label.</span>') + '</div>';
      }
      h += '<div class="soar-tabs"><button class="soar-tab soar-on" data-act="noop">Analyst</button><button class="soar-tab" data-act="nyi" data-what="Summary view">Summary</button></div>';
      h += '<div class="soar-contgrid"><div><h3 class="soar-sub">Artifacts (' + (type.fields || []).length + ')</h3><div class="soar-scroll"><table class="soar-table"><thead><tr><th>Artifact</th><th>CEF field</th><th>Value</th><th>Contains</th></tr></thead><tbody>';
      h += '<tr><td>Event</td><td class="soar-mono">$alert.id</td><td class="soar-mono">' + esc(a.id) + '</td><td>id</td></tr><tr><td>Event</td><td class="soar-mono">$alert.time</td><td class="soar-mono">' + esc(a.time) + '</td><td>time</td></tr>';
      (type.fields || []).forEach(function (f) {
        var v = a[f.key];
        h += '<tr><td>' + esc(f.label || f.key) + '</td><td class="soar-mono">$alert.' + esc(f.key) + '</td><td class="soar-mono soar-wrap">' + esc(Array.isArray(v) ? (v.length ? v.join(', ') : '(empty list)') : v === true ? 'true' : v === false ? 'false' : v) + '</td><td>' + esc(f.kind || 'text') + '</td></tr>';
      });
      h += '</tbody></table></div></div><aside class="soar-activity"><div class="soar-acthead">Activity</div><div class="soar-actbody">' + contActivity(a) + '</div></aside></div>';
      return h;
    }
    function contActivity(a) {
      var runs = (ui.contRuns || {})[a.id];
      if (!runs || !runs.length) return '<p class="soar-muted small">No comments or playbook runs on this event yet. Use Run Playbook above, or test a playbook on every sample event from the editor\'s Debugger.</p>';
      return runs.slice().reverse().map(function (r) {
        var ex = r.ex, h = '<div class="soar-actrun"><div class="small"><strong>Playbook run: ' + esc(r.name) + '</strong> <span class="soar-muted">' + esc(new Date(ex.t0).toISOString().replace('T', ' ').slice(0, 19)) + ' UTC</span></div><div class="soar-console">';
        ex.log.forEach(function (e) { h += '<div class="soar-le soar-le-' + e.kind + ' soar-ls-' + e.status + '"><div class="soar-cl"><span class="soar-lt">' + clock(ex.t0, e.at) + '</span> <strong>' + esc(e.title) + '</strong>' + (e.status === 'error' ? ' <span class="soar-lfail">failed</span>' : e.status === 'pending' ? ' <span class="soar-lpend">pending</span>' : '') + '</div>' + (e.lines.length ? '<pre class="soar-pre">' + esc(e.lines.join('\n')) + '</pre>' : '') + '</div>'; });
        return h + '<div class="soar-cl soar-cl-sys">Final disposition: ' + esc(DISP_LABEL[ex.disposition] + (ex.dispLabel ? ' (' + ex.dispLabel + ')' : '')) + '</div></div></div>';
      }).join('');
    }
    function viewPlaybooks() {
      var h = '<div class="soar-pghead"><h2 class="soar-h">Playbooks</h2><span class="soar-grow"></span><button class="soar-btn soar-primary" data-act="pb-new">+ Playbook</button></div>';
      h += '<div class="soar-scroll"><table class="soar-table"><thead><tr><th>Name</th><th>Operates on</th><th>Blocks</th><th>Category</th><th>Status</th><th>Mode</th></tr></thead><tbody>';
      st.playbooks.forEach(function (x) {
        var n = 0; S.eachStep(x.steps, function () { n++; });
        h += '<tr class="soar-click" data-act="pbopen" data-id="' + esc(x.id) + '"><td><a href="#" data-act="pbopen" data-id="' + esc(x.id) + '">' + esc(x.name) + '</a></td><td>' + esc((S.alertType(scn, x.trigger) || {}).name || '') + '</td><td>' + n + '</td><td>Uncategorized</td><td><span class="soar-status">Draft</span></td><td>Automation</td></tr>';
      });
      return h + '</tbody></table></div>';
    }
    function viewIntegrations() {
      var KA = { ip: 'ip reputation', domain: 'domain reputation', url: 'url reputation', hash: 'file reputation' };
      var h = '<div class="soar-pghead"><h2 class="soar-h">Apps</h2></div><div class="soar-tabs"><button class="soar-tab soar-on" data-act="noop">Configured Apps</button><button class="soar-tab" data-act="nyi" data-what="Unconfigured Apps">Unconfigured Apps</button></div>';
      h += '<div class="soar-scroll"><table class="soar-table"><thead><tr><th>App / asset</th><th>Supported actions</th><th>Plan limit</th><th>Latency</th><th>Notes</th></tr></thead><tbody>';
      (scn.services || []).forEach(function (s) { h += '<tr><td><span class="soar-appic">' + esc(String(s.name).slice(0, 2).toUpperCase()) + '</span><strong>' + esc(s.name) + '</strong></td><td>' + esc((s.kinds || []).map(function (k) { return KA[k] || k; }).join(', ')) + '</td><td>' + (s.ratePerMin ? s.ratePerMin + ' requests/minute (fixed window); over the limit returns 429 with Retry-After' : 'none') + '</td><td>' + (s.latency || 600) + ' ms</td><td class="small">' + esc(s.notes || '') + '</td></tr>'; });
      var users = (scn.directory || {}).users || {};
      if (Object.keys(users).length) h += '<tr><td><span class="soar-appic">DI</span><strong>Kestrel Directory</strong></td><td>lookup user (Look up user)</td><td>none</td><td>350 ms</td><td class="small">Account title, department, VIP flag and manager.</td></tr>';
      if (scn.siem) h += '<tr><td><span class="soar-appic">KS</span><strong>Kestrel Search (SIEM)</strong></td><td>run query (Query SIEM count)</td><td>none</td><td>' + (scn.siem.latency || 2500) + ' ms</td><td class="small">' + esc(scn.siem.description || '') + '</td></tr>';
      h += '</tbody></table></div><p class="soar-muted small">Status codes: 200 result, 404 not in the service\'s database (verdict unknown, not clean), 429 rate limited, 403 not allowed by the plan, 5xx service error. Each enrichment block retries 429 and 5xx up to its retry setting; when retries run out the block status is error.</p>';
      if (Object.keys(users).length) {
        h += '<h3 class="soar-sub">Kestrel Directory asset data (Look up user)</h3><div class="soar-scroll"><table class="soar-table"><thead><tr><th>Account</th><th>Title</th><th>Department</th><th>VIP</th></tr></thead><tbody>';
        Object.keys(users).forEach(function (u) { h += '<tr><td class="soar-mono">' + esc(u) + '</td><td>' + esc(users[u].title || '') + '</td><td>' + esc(users[u].department || '') + '</td><td>' + (users[u].vip ? 'Yes' : 'No') + '</td></tr>'; });
        h += '</tbody></table></div>';
      }
      if (scn.siem) h += '<h3 class="soar-sub">Kestrel Search asset (Query SIEM count)</h3><p class="small">Fields: <span class="soar-mono">' + esc((scn.siem.fields || []).join(', ')) + '</span></p>';
      if (scn.timeModel) h += '<h3 class="soar-sub">Time model</h3><p class="small">Manual handling ' + scn.timeModel.manual + ' analyst minutes per alert. With the playbook: auto-closed ' + scn.timeModel.autoClosed + ' min, added to an existing case ' + scn.timeModel.merged + ' min, any other outcome ' + scn.timeModel.newCase + ' min.</p>';
      h += '<p class="small">Custom lists (allowlists, VIPs, executives) are under <a href="#" data-act="nav" data-v="lists">Custom Lists</a>.</p>';
      return h;
    }
    function viewLists() {
      var keys = Object.keys(scn.lists || {});
      var h = '<div class="soar-pghead"><h2 class="soar-h">Custom Lists</h2></div><p class="soar-muted small">Use a list in a Decision block with the "in list" or "not in list" operator.</p>';
      if (!keys.length) h += '<p class="soar-muted">No custom lists in this scenario.</p>';
      h += '<div class="soar-listgrid">';
      keys.forEach(function (k) {
        var l = scn.lists[k];
        h += '<div class="soar-listbox"><div class="soar-listhead"><strong>' + esc(l.name) + '</strong><span class="soar-muted small">' + l.values.length + ' rows · id ' + esc(k) + '</span></div><table class="soar-table soar-grid"><thead><tr><th></th><th>A</th></tr></thead><tbody>' + l.values.map(function (x, i) { return '<tr><td class="soar-rn">' + (i + 1) + '</td><td class="soar-mono">' + esc(x) + '</td></tr>'; }).join('') + '</tbody></table></div>';
      });
      return h + '</div>';
    }

    function setPath(obj, path, val) {
      var parts = path.split('.'), o = obj;
      for (var i = 0; i < parts.length - 1; i++) { var k = parts[i]; if (o[k] == null) o[k] = /^\d+$/.test(parts[i + 1]) ? [] : {}; o = o[k]; }
      o[parts[parts.length - 1]] = val;
    }
    function getPath(obj, path) { return path.split('.').reduce(function (o, k) { return o == null ? o : o[k]; }, obj); }
    function trackProgress(p) {
      if (p.trigger) mark('trigger');
      var kinds = {};
      S.eachStep(p.steps, function (s) { kinds[s.type === 'action' ? s.action : s.type] = 1; if (s.type === 'action' && ACTIONS[s.action].disp) kinds.disp = 1; });
      if (Object.keys(kinds).some(function (k) { return /^enrich_/.test(k); })) mark('enrich');
      if (kinds['if'] || kinds['switch']) mark('condition');
      if (kinds.disp || kinds.create_case) mark('disposition');
      if (kinds.lookup_user) mark('lookup');
      if (kinds['switch']) mark('switch');
      if (kinds.approval || kinds.isolate_host || kinds.purge_email) mark('approval');
      if (kinds.ai_summary) mark('ai');
    }

    host.onclick = function (e) {
      var el = e.target.closest ? e.target.closest('[data-act]') : null;
      if (!el || !host.contains(el)) return;
      var act = el.getAttribute('data-act'), p = pb(), f;
      if (el.tagName === 'A' || el.tagName === 'BUTTON') e.preventDefault();
      e.stopPropagation();
      switch (act) {
        case 'nyi': if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); toast((el.getAttribute('data-what') || 'This') + ': not used in this course.'); break;
        case 'noop': break;
        case 'nav': ui.view = el.getAttribute('data-v'); if (ui.view !== 'build') mark('looked'); draw(); window.scrollTo(0, 0); break;
        case 'cont': ui.view = 'container'; ui.contPick = false; ui.alId = el.getAttribute('data-id'); mark('looked'); draw(); window.scrollTo(0, 0); break;
        case 'pbopen': st.active = el.getAttribute('data-id'); ui.view = 'build'; ui.sel = null; ui.run = null; ui.prev = null; save(); draw(); window.scrollTo(0, 0); break;
        case 'sel': ui.sel = el.getAttribute('data-id') || null; draw(); break;
        case 'add-open': ui.adding = el.getAttribute('data-key'); draw(); break;
        case 'add-cancel': ui.adding = null; draw(); break;
        case 'add':
          var list = listByKey(p, el.getAttribute('data-key'));
          var s = newStep(el.getAttribute('data-kind'));
          list.push(s); ui.adding = null; ui.sel = s.id; save(); trackProgress(p); draw(); break;
        case 'up': case 'down':
          f = find(p, el.getAttribute('data-id'));
          if (f) { var j = f.index + (act === 'up' ? -1 : 1); if (j >= 0 && j < f.list.length) { f.list.splice(f.index, 1); f.list.splice(j, 0, f.step); save(); } }
          draw(); break;
        case 'del':
          f = find(p, el.getAttribute('data-id'));
          if (f && window.confirm('Delete "' + stepTitle(f.step) + '"' + (f.step.type !== 'action' ? ' and every block inside it' : '') + '?')) { f.list.splice(f.index, 1); if (ui.sel === f.step.id) ui.sel = null; save(); }
          draw(); break;
        case 'add-clause': case 'rm-clause':
          f = find(p, ui.sel); if (!f) break;
          var cond = getPath(f.step, el.getAttribute('data-path'));
          if (!cond) { setPath(f.step, el.getAttribute('data-path'), { mode: 'all', clauses: [] }); cond = getPath(f.step, el.getAttribute('data-path')); }
          cond.clauses = cond.clauses || [];
          if (act === 'add-clause') cond.clauses.push({ l: '', op: '==', r: '' }); else cond.clauses.splice(+el.getAttribute('data-i'), 1);
          save(); draw(); break;
        case 'case-add': case 'case-up': case 'case-down': case 'case-del':
          f = find(p, ui.sel); if (!f) break;
          var cs = f.step.cases, ci = +el.getAttribute('data-i');
          if (act === 'case-add') cs.push({ label: 'Case ' + (cs.length + 1), cond: { mode: 'all', clauses: [{ l: '', op: '==', r: '' }] }, steps: [] });
          else if (act === 'case-del') { if (window.confirm('Delete this case and its blocks?')) cs.splice(ci, 1); }
          else { var cj = ci + (act === 'case-up' ? -1 : 1); if (cj >= 0 && cj < cs.length) { var tmp = cs[ci]; cs[ci] = cs[cj]; cs[cj] = tmp; } }
          save(); draw(); break;
        case 'pb-new':
          var np = { id: 'pb' + Date.now().toString(36), name: 'Playbook ' + (st.playbooks.length + 1), trigger: p.trigger, steps: [] };
          st.playbooks.push(np); st.active = np.id; ui.sel = null; ui.run = null; ui.view = 'build'; save(); draw(); break;
        case 'pb-dup':
          var dp = clone(p); dp.id = 'pb' + Date.now().toString(36); dp.name = p.name + ' (copy)';
          st.playbooks.push(dp); st.active = dp.id; ui.sel = null; save(); draw(); break;
        case 'pb-example':
          var ep = clone(scn.example); ep.id = 'pb' + Date.now().toString(36);
          st.playbooks.push(ep); st.active = ep.id; ui.sel = null; ui.run = null; save(); mark('example'); trackProgress(ep);
          T.log('soar', 'load example', ep.name); ui.msg = 'Loaded "' + ep.name + '". Select any block to see how it is configured.'; draw(); break;
        case 'pb-del':
          if (st.playbooks.length < 2) { ui.msg = 'Keep at least one playbook. Create a new one first.'; draw(); break; }
          if (!window.confirm('Delete playbook "' + p.name + '"?')) break;
          st.playbooks = st.playbooks.filter(function (x) { return x !== p; }); st.active = st.playbooks[0].id; ui.sel = null; ui.run = null; save(); draw(); break;
        case 'run':
          var v = S.validate(p, scn);
          if (v.errors) { ui.msg = 'Fix the validation errors first.'; draw(); break; }
          var res = S.run(p, scn);
          if (ui.run && ui.run.pbId === p.id) {
            ui.prev = {};
            ui.run.execs.forEach(function (x) { ui.prev[x.alert.id] = DISP_LABEL[x.disposition] + (x.dispLabel ? ' (' + x.dispLabel + ')' : '') + (x.disposition !== 'case' && x.cases.length ? ' + case ' + x.cases.join(', ') : ''); });
          } else ui.prev = null;
          ui.run = { pbId: p.id, name: p.name, execs: res.execs, metrics: res.metrics }; ui.exSel = null;
          st.runs = (st.runs || 0) + 1; mark('ran'); if (st.runs > 1) mark('rerun'); save();
          var m = res.metrics;
          T.log('soar', 'run playbook', p.name + ': ' + m.total + ' alerts, ' + m.closed + ' closed, ' + m.escalated + ' escalated, ' + m.manual + ' Tier 1, ' + m.casesCreated + ' cases, ' + m.approvals + ' approvals, ' + m.errors + ' errors');
          draw();
          var rs = host.querySelector('.soar-results'); if (rs && rs.scrollIntoView) rs.scrollIntoView({ block: 'start' });
          break;
        case 'cont-pick': ui.contPick = !ui.contPick; draw(); break;
        case 'cont-run':
          var cal = (scn.alerts || []).filter(function (x) { return x.id === ui.alId; })[0], sel = host.querySelector('[data-inp="contpb"]');
          var cp = st.playbooks.filter(function (x) { return x.id === (sel ? sel.value : ui.contPb); })[0];
          if (!cal || !cp) break;
          var cv = S.validate(cp, scn);
          if (cv.errors) { ui.msg = 'Playbook "' + cp.name + '" has validation errors. Open it under Playbooks and fix them in the Debugger first.'; draw(); break; }
          var cr = S.run(cp, Object.assign({}, scn, { alerts: [cal] }));
          ui.contRuns = ui.contRuns || {}; (ui.contRuns[cal.id] = ui.contRuns[cal.id] || []).push({ name: cp.name, ex: cr.execs[0] });
          ui.contPick = false; mark('ran');
          T.log('soar', 'run playbook on event', cp.name + ' on ' + cal.id + ': ' + (cr.execs[0] ? cr.execs[0].disposition : 'no result'));
          draw(); var ab = host.querySelector('.soar-activity'); if (ab && ab.scrollIntoView) ab.scrollIntoView({ block: 'start' });
          break;
        case 'ex': ui.exSel = +el.getAttribute('data-i'); mark('log'); draw(); var lg = host.querySelector('.soar-log'); if (lg && lg.scrollIntoView) lg.scrollIntoView({ block: 'start' }); break;
      }
    };
    host.onchange = function (e) {
      var t = e.target, p = pb();
      var inp = t.getAttribute('data-inp');
      if (inp === 'altype') { ui.alType = t.value; draw(); return; }
      if (inp === 'contpb') { ui.contPb = t.value; return; }
      if (inp === 'pb') { st.active = t.value; ui.sel = null; ui.run = null; ui.prev = null; save(); draw(); return; }
      if (inp === 'pbname') { p.name = t.value.trim() || 'Untitled playbook'; save(); draw(); return; }
      if (inp === 'trigger') { p.trigger = t.value; save(); trackProgress(p); draw(); return; }
      var fp = t.getAttribute('data-f');
      if (!fp) return;
      var f = find(p, ui.sel); if (!f) return;
      var val = t.type === 'checkbox' ? t.checked : t.type === 'number' ? (t.value === '' ? null : +t.value) : t.value;
      if (fp === 'name') val = String(val).trim();
      if (typeof val === 'string' && fp !== 'name') val = val.replace(/^\s+|\s+$/g, '');
      setPath(f.step, fp, val);
      if (/\.op$/.test(fp)) { var cl = getPath(f.step, fp.replace(/\.op$/, '')); if ((val === 'in list' || val === 'not in list') && !(scn.lists || {})[cl.r]) cl.r = ''; if (UNARY[val]) cl.r = ''; }
      save(); trackProgress(p); draw();
    };

    trackProgress(pb());
    draw();
  }

  T.register({
    id: 'soar',
    name: 'Kestrel SOAR',
    category: 'Automation',
    description: 'Build playbooks with enrichment, branches, loops and human approval, then run them against sample alerts and read the execution logs and metrics.',
    render: render
  });
})();
