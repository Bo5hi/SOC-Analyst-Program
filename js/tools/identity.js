(function () {
  var TOOL = 'identity';
  var MIN = 60000, HOUR = 3600000, DAY = 86400000;
  var E = {};

  var RT_DESC = {
    0: '',
    50126: 'Error validating credentials due to invalid username or password.',
    50074: 'Strong Authentication is required.',
    500121: 'Authentication failed during strong authentication request.',
    50140: 'This error occurred due to \'Keep me signed in\' interrupt when the user was signing in.',
    53003: 'Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.',
    50057: 'User account is disabled. The account has been disabled by an administrator.',
    50173: 'The provided grant has expired due to it being revoked. A fresh auth token is needed: the user must sign in again.',
    50079: 'Due to a configuration change made by your administrator, or because you moved to a new location, you must enroll in multi-factor authentication.',
    65001: 'The user or administrator has not consented to use the application.',
    7000112: 'Application is disabled.'
  };
  var PRE_EVAL = { 50126: 1, 50057: 1, 50173: 1, 65001: 1, 7000112: 1, 50074: 1, 500121: 1, 50079: 1 };
  E.RT_DESC = RT_DESC;

  E.status = function (rt) {
    rt = Number(rt);
    if (rt === 0) return 'Success';
    if (rt === 50074 || rt === 50079 || rt === 50140) return 'Interrupted';
    return 'Failure';
  };

  function T(s) { return typeof s === 'number' ? s : Date.parse(s); }
  function iso(ms) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z'); }
  function clone(o) { return o == null ? o : JSON.parse(JSON.stringify(o)); }
  function hash(s) {
    var h = 2166136261;
    s = String(s);
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    return h >>> 0;
  }
  function hex(seed, n) {
    var out = '', h = hash(seed);
    while (out.length < n) { h = Math.imul(h ^ (h >>> 13), 2246822507) >>> 0; h = (h + 0x9e3779b9) >>> 0; out += ('00000000' + h.toString(16)).slice(-8); }
    return out.slice(0, n);
  }
  function uuid(seed) { var h = hex(seed, 32); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-' + '89ab'[hash(seed + 'v') % 4] + h.slice(17, 20) + '-' + h.slice(20, 32); }
  function port(seed) { return 49152 + (hash(seed) % 15800); }
  E.iso = iso;
  E.T = T;

  function upnOf(scn, id) { return id.indexOf('@') > 0 ? id : id + '@' + (scn.domain || 'kestrelmfg.example'); }
  E.upn = upnOf;

  function userFromUpn(scn, upn) {
    var id = String(upn || '').toLowerCase().split('@')[0];
    return id;
  }

  E.actionInfo = {
    revoke: { label: 'Revoke sessions', min: 1 },
    reset: { label: 'Reset password', min: 2 },
    mfaReregister: { label: 'Require MFA re-registration', min: 1 },
    deleteMethod: { label: 'Delete authentication method', min: 1 },
    block: { label: 'Block sign-in', min: 1 },
    unblock: { label: 'Allow sign-in', min: 1 },
    disable: { label: 'Disable account', min: 1 },
    removeRule: { label: 'Remove inbox rule', min: 1 },
    removeForwarding: { label: 'Remove forwarding', min: 1 },
    revokeConsent: { label: 'Revoke app consent', min: 1 },
    disableApp: { label: 'Disable application', min: 1 },
    wait: { label: 'Wait', min: 0 }
  };

  function expandSchedule(scn) {
    var out = [];
    var A = scn.attacker;
    if (!A || !A.schedule) return out;
    A.schedule.forEach(function (s, si) {
      var times = [];
      if (s.times) times = s.times.map(T);
      if (s.every) {
        var t0 = T(s.from), t1 = T(s.until), k = 0;
        for (var t = t0; t <= t1; t += s.every * MIN) { times.push(t + ((hash(si + ':' + k) % 90) - 45) * 1000); k++; }
      }
      times.forEach(function (t, i) { out.push({ t: t, kind: s.kind, user: s.user, app: s.app, ifNoSession: !!s.ifNoSession, seq: si * 1000 + i }); });
    });
    return out;
  }

  function normSignin(scn, r, idx, prefix) {
    var uas = scn.uas || {};
    var s = {
      id: (prefix || 'b') + idx,
      t: T(r.t), user: r.user, app: r.app, client: r.client || 'Browser', ip: r.ip,
      city: r.city || '', state: r.state || '', country: r.country || '',
      rt: Number(r.rt || 0), req: r.req || 'multiFactorAuthentication',
      methods: r.methods == null ? 'Previously satisfied' : r.methods,
      step: r.step == null ? 'MFA requirement satisfied by claim in the token' : r.step,
      dev: r.dev || '', os: r.os || 'Windows10', browser: r.browser || 'Edge 122.0.0',
      ua: uas[r.ua] || r.ua || '', risk: r.risk || 'none', corr: r.corr || uuid('corr' + (prefix || 'b') + idx + r.t),
      ca: r.ca || null, type: r.type || 'interactive', resource: r.resource || ''
    };
    return s;
  }

  E.build = function (scn, actions) {
    actions = actions || [];
    var now = T(scn.now), end = T(scn.end || iso(now + 8 * HOUR));
    var A = scn.attacker || null;
    var users = {}, apps = {}, ast = {};
    (scn.users || []).forEach(function (u) {
      users[u.id] = {
        id: u.id, def: u, enabled: u.enabled !== false,
        methods: clone(u.methods || []), rules: clone(u.rules || []), forwarding: clone(u.forwarding || null),
        revokedAt: null, pwdResetAt: null, mustRegister: false, lastFresh: null, disabledVia: null
      };
    });
    (scn.apps || []).forEach(function (a) { apps[a.id] = { id: a.id, def: a, disabled: !!a.disabled, grants: clone(a.grants || []) }; });
    if (A && A.users) A.users.forEach(function (au) {
      var appTok = {};
      (au.appIds || []).forEach(function (id) { appTok[id] = true; });
      ast[au.user] = {
        def: au, session: T(au.stolenAt) <= now, pwdKnownAt: T(au.passwordAt || au.stolenAt),
        knowsPassword: au.knowsPassword !== false,
        methods: (au.methodIds || []).slice(), rules: (au.ruleIds || []).slice(), appTok: appTok,
        removedRules: [], removedForwarding: null, ownsForwarding: !!au.forwarding
      };
    });
    var attackerIps = {};
    if (A) (A.ips || [A.ip]).forEach(function (ip) { attackerIps[ip] = true; });

    var signIns = [], audit = [], mailbox = [], taken = [], gen = 0;
    var items = [];
    (scn.signIns || []).forEach(function (r, i) {
      var s = normSignin(scn, r, i, 'b');
      if (s.t <= now) {
        signIns.push(s);
        if (users[s.user] && s.rt === 0 && /Password/.test(s.methods)) users[s.user].lastFresh = s.t;
      } else items.push({ t: s.t, rank: 1, seq: i, kind: 'base', row: s });
    });
    (scn.audit || []).forEach(function (r, i) { var x = clone(r); x.t = T(r.t); x.id = 'a' + i; audit.push(x); });
    (scn.mailbox || []).forEach(function (r, i) { var x = clone(r); x.t = T(r.t); x.id = 'm' + i; mailbox.push(x); });
    expandSchedule(scn).forEach(function (a) { if (a.t > now && a.t <= end) items.push({ t: a.t, rank: 2, seq: a.seq, kind: 'att', a: a }); });
    var clock = now;
    actions.forEach(function (a, i) {
      var info = E.actionInfo[a.type] || { min: 1 };
      var d = a.type === 'wait' ? (Number(a.minutes) || 15) : info.min;
      clock = Math.min(end, clock + d * MIN);
      items.push({ t: clock, rank: 0, seq: i, kind: 'act', a: a });
    });
    function sortItems() { items.sort(function (x, y) { return x.t - y.t || x.rank - y.rank || x.seq - y.seq; }); }
    sortItems();

    var actor = scn.responder || { upn: 'adm_soc@' + (scn.domain || 'kestrelmfg.example'), ip: '10.10.40.25' };
    function addAudit(t, op, cat, svc, target, ttype, detail, by, ip) {
      audit.push({ id: 'ga' + (gen++), t: t, op: op, cat: cat, svc: svc, by: by || actor.upn, ip: ip || actor.ip, target: target, ttype: ttype || 'User', result: 'success', detail: detail || '' });
    }
    function addMail(t, user, op, ip, extra) {
      var m = { id: 'gm' + (gen++), t: t, user: upnOf(scn, user), op: op, ip: ip, rt: 'ExchangeItem', status: 'Succeeded', obj: '', params: '' };
      if (extra) for (var k in extra) m[k] = extra[k];
      mailbox.push(m);
    }
    function addSignin(base, rt, methods, step, extra) {
      var s = {
        id: 'g' + (gen++), t: base.t, user: base.user, app: base.app, client: base.client || 'Browser', ip: base.ip,
        city: base.city || '', state: base.state || '', country: base.country || '', rt: rt,
        req: base.req || 'multiFactorAuthentication', methods: methods, step: step, dev: base.dev || '', os: base.os || 'Linux',
        browser: base.browser || '', ua: base.ua || '', risk: base.risk || 'none', corr: base.corr || uuid('g' + gen + base.t),
        ca: null, type: base.type || 'interactive', resource: base.resource || '', gen: true
      };
      if (extra) for (var k in extra) s[k] = extra[k];
      signIns.push(s);
      return s;
    }
    function attBase(t, user, app, type) {
      var P = (ast[user] && ast[user].def) || {};
      function g(k) { return P[k] != null ? P[k] : A[k]; }
      var ua = g('ua');
      return {
        t: t, user: user, app: app || 'Office 365 Exchange Online', client: type === 'nonInteractive' ? 'Mobile Apps and Desktop clients' : 'Browser',
        ip: g('ip'), city: g('city'), state: g('state') || '', country: g('country'), ua: (scn.uas || {})[ua] || ua, os: g('os') || 'Linux',
        browser: g('browser') || '', risk: g('risk') || 'medium', type: type || 'interactive', resource: type === 'nonInteractive' ? 'Microsoft Graph' : ''
      };
    }
    function caGate(s) {
      if (s.rt !== 0) return true;
      var r = E.evalPolicies(scn, s);
      if (r.some(function (x) { return x.state === 'on' && x.result === 'failure'; })) { s.rt = 53003; s.ca = 'failure'; return false; }
      return true;
    }
    function aip(user) { var P = (ast[user] && ast[user].def) || {}; return P.ip || A.ip; }
    function attackerFollowUp(t, user) {
      var a = ast[user], u = users[user], ip = aip(user);
      var n = 1 + (hash(user + t) % 3);
      for (var i = 0; i < n; i++) addMail(t + (40 + i * 70) * 1000, user, 'MailItemsAccessed', ip + ':' + port(user + t + i));
      a.removedRules.forEach(function (rr) {
        if (rr.restored || !rr.rule) return;
        var nr = clone(rr.rule);
        nr.id = rr.rule.id + '-r' + (gen++);
        nr.at = iso(t + 35000); nr.modified = null; nr.from = ip;
        u.rules.push(nr);
        a.rules.push(nr.id);
        rr.restored = true;
        addMail(t + 35000, user, 'New-InboxRule', ip + ':' + port('nr' + t), { rt: 'ExchangeAdmin', status: 'True', obj: user + '\\' + nr.name, params: nr.params || '' });
      });
      a.removedRules = a.removedRules.filter(function (rr) { return !rr.restored; });
      if (a.removedForwarding && !a.removedForwarding.restored) {
        u.forwarding = clone(a.removedForwarding.fwd);
        u.forwarding.at = iso(t + 50000);
        a.removedForwarding.restored = true;
        addMail(t + 50000, user, 'Set-Mailbox', ip + ':' + port('fw' + t), { rt: 'ExchangeAdmin', status: 'True', obj: user, params: JSON.stringify([{ Name: 'ForwardingSmtpAddress', Value: 'smtp:' + u.forwarding.address }, { Name: 'DeliverToMailboxAndForward', Value: u.forwarding.keepCopy ? 'True' : 'False' }]) });
      }
    }
    function regained(a) { a.session = true; for (var k in a.appTok) a.appTok[k] = true; }
    function attempt(kind, user, t, appId, ifNoSession) {
      var u = users[user], a = ast[user];
      if (!u || !a || !A) return;
      if (kind === 'token') {
        var b = attBase(t, user, 'Office 365 Exchange Online');
        if (!u.enabled) addSignin(b, 50057, 'Previously satisfied', 'User account is disabled');
        else if (!a.session) addSignin(b, 50173, 'Previously satisfied', 'Session revoked: the token was issued before the user\'s sessions were revoked');
        else if (caGate(addSignin(b, 0, 'Previously satisfied', 'MFA requirement satisfied by claim in the token'))) attackerFollowUp(t, user);
      } else if (kind === 'password') {
        if (ifNoSession && a.session && u.enabled) return;
        var p = attBase(t, user, 'OfficeHome');
        if (!u.enabled) { addSignin(p, 50057, 'Password', 'User account is disabled', { req: 'singleFactorAuthentication' }); return; }
        if (!a.knowsPassword || (u.pwdResetAt && u.pwdResetAt > a.pwdKnownAt)) { addSignin(p, 50126, 'Password', 'Invalid username or password or Invalid on-premise username or password.', { req: 'singleFactorAuthentication' }); return; }
        var own = u.methods.filter(function (m) { return a.methods.indexOf(m.id) >= 0; });
        var corr = uuid('pw' + user + t);
        p.corr = corr;
        if (own.length) {
          if (caGate(addSignin(p, 0, 'Password; Mobile app notification', 'MFA successfully completed'))) { regained(a); attackerFollowUp(t, user); }
        } else if (u.mustRegister || !u.methods.length) {
          addSignin(p, 50079, 'Password', 'Correct password; user must register security info');
          var mid = 'att-' + (gen++);
          u.methods.push({ id: mid, type: 'Microsoft Authenticator', detail: 'Android device (Authenticator app)', at: iso(t + 60000), isDefault: true });
          a.methods.push(mid);
          u.mustRegister = false;
          addAudit(t + 60000, 'User registered security info', 'UserManagement', 'Authentication Methods', upnOf(scn, user), 'User', 'User registered Authenticator App with Notification and Code', upnOf(scn, user), p.ip);
          var p2 = clone(p); p2.t = t + 75000;
          if (caGate(addSignin(p2, 0, 'Password; Mobile app notification', 'MFA successfully completed'))) { regained(a); attackerFollowUp(t + 75000, user); }
        } else {
          addSignin(p, 50074, 'Password', 'Correct password');
          var p3 = clone(p); p3.t = t + 31000;
          addSignin(p3, 500121, 'Password; Mobile app notification', 'MFA denied; user declined the authentication');
        }
      } else if (kind === 'app') {
        var ap = apps[appId];
        if (!ap) return;
        var nb = attBase(t, user, ap.def.name, 'nonInteractive');
        var grant = ap.grants.filter(function (g) { return g.user === user || g.user === '*'; })[0];
        if (!grant) addSignin(nb, 65001, 'Previously satisfied', 'No consent grant for this user and application');
        else if (ap.disabled) addSignin(nb, 7000112, 'Previously satisfied', 'Application is disabled');
        else if (!u.enabled) addSignin(nb, 50057, 'Previously satisfied', 'User account is disabled');
        else if (!a.appTok[appId]) addSignin(nb, 50173, 'Previously satisfied', 'Refresh token was revoked');
        else {
          addSignin(nb, 0, 'Previously satisfied', 'MFA requirement satisfied by claim in the token');
          var n = 2 + (hash(appId + t) % 3);
          for (var i = 0; i < n; i++) addMail(t + (20 + i * 15) * 1000, user, 'MailItemsAccessed', nb.ip, { app: ap.def.name });
        }
      }
    }
    function legit(row) {
      var u = users[row.user];
      if (!u) { signIns.push(row); return; }
      if (!u.enabled) {
        row.rt = 50057; row.methods = 'Password'; row.step = 'User account is disabled'; row.ca = 'notApplied'; row.changed = true;
        signIns.push(row); return;
      }
      var fresh = /Password/.test(row.methods);
      if (!fresh && row.rt === 0 && u.revokedAt && (!u.lastFresh || u.lastFresh < u.revokedAt)) {
        row.methods = 'Password; Mobile app notification'; row.step = 'MFA successfully completed'; row.changed = true; fresh = true;
      }
      if (fresh && row.rt === 0 && (u.mustRegister || !u.methods.length)) {
        var pre = clone(row); pre.id = row.id + 'r'; pre.rt = 50079; pre.methods = 'Password'; pre.step = 'Correct password; user must register security info'; pre.ca = 'notApplied';
        signIns.push(pre);
        var mid = 'usr-' + (gen++);
        u.methods.push({ id: mid, type: 'Microsoft Authenticator', detail: 'Kestrel-issued phone', at: iso(row.t - 20000), isDefault: true });
        u.mustRegister = false;
        addAudit(row.t - 20000, 'User registered security info', 'UserManagement', 'Authentication Methods', upnOf(scn, row.user), 'User', 'User registered Authenticator App with Notification and Code', upnOf(scn, row.user), row.ip);
      }
      if (fresh && row.rt === 0) u.lastFresh = row.t;
      signIns.push(row);
    }
    function result(a, t, ok, msg) { taken.push({ t: t, type: a.type, target: a.user || a.app || '', label: (E.actionInfo[a.type] || {}).label || a.type, ok: ok, msg: msg }); }
    function doAction(a, t) {
      var u = a.user ? users[a.user] : null, at = a.user ? ast[a.user] : null, upn = a.user ? upnOf(scn, a.user) : '';
      var name = u ? (u.def.name || upn) : '';
      if (a.type === 'wait') { result(a, t, true, 'Clock advanced ' + (a.minutes || 15) + ' minutes.'); return; }
      if (a.user && !u) { result(a, t, false, 'Unknown user.'); return; }
      switch (a.type) {
        case 'revoke':
          u.revokedAt = t;
          if (at) { at.session = false; for (var k in at.appTok) at.appTok[k] = false; }
          addAudit(t, 'Update user', 'UserManagement', 'Core Directory', upn, 'User', 'Modified: StsRefreshTokensValidFrom');
          result(a, t, true, 'Sessions revoked for ' + name + '. Refresh tokens and session cookies issued before ' + iso(t).slice(11, 19) + ' UTC no longer work; every app must sign in again.');
          break;
        case 'reset':
          u.pwdResetAt = t;
          addAudit(t, 'Reset user password', 'UserManagement', 'Core Directory', upn, 'User', 'Admin reset password for user; ForceChangePasswordNextSignIn: True');
          result(a, t, true, 'Temporary password issued for ' + name + '; the user must change it at next sign-in. A reset does not end sessions that already exist.');
          break;
        case 'mfaReregister':
          if (!u.methods.length) { result(a, t, false, name + ' has no registered methods to remove.'); u.mustRegister = true; break; }
          u.methods.forEach(function (m) { addAudit(t, 'Admin deleted security info', 'UserManagement', 'Authentication Methods', upn, 'User', 'Admin deleted ' + m.type + (m.detail ? ' (' + m.detail + ')' : '')); });
          u.methods = []; u.mustRegister = true;
          result(a, t, true, 'All authentication methods removed for ' + name + '. The next sign-in that knows the password must register a new method.');
          break;
        case 'deleteMethod':
          var m = u.methods.filter(function (x) { return x.id === a.method; })[0];
          if (!m) { result(a, t, false, 'That method is no longer registered.'); break; }
          u.methods = u.methods.filter(function (x) { return x.id !== a.method; });
          addAudit(t, 'Admin deleted security info', 'UserManagement', 'Authentication Methods', upn, 'User', 'Admin deleted ' + m.type + (m.detail ? ' (' + m.detail + ')' : ''));
          result(a, t, true, 'Removed ' + m.type + (m.detail ? ' (' + m.detail + ')' : '') + ' registered ' + String(m.at).replace('T', ' ').replace('Z', '') + ' UTC from ' + name + '.');
          break;
        case 'block':
          if (!u.enabled) { result(a, t, false, name + ' is already blocked.'); break; }
          u.enabled = false; u.disabledVia = 'cloud';
          addAudit(t, 'Update user', 'UserManagement', 'Core Directory', upn, 'User', 'Modified: AccountEnabled (True -> False)');
          result(a, t, true, 'Sign-in blocked for ' + name + '. New sign-ins and token refreshes fail with 50057. Already-issued access tokens can work until they expire (up to about an hour).');
          break;
        case 'unblock':
          if (u.enabled) { result(a, t, false, name + ' is not blocked.'); break; }
          u.enabled = true; u.disabledVia = null;
          addAudit(t, 'Update user', 'UserManagement', 'Core Directory', upn, 'User', 'Modified: AccountEnabled (False -> True)');
          result(a, t, true, 'Sign-in allowed again for ' + name + '.');
          break;
        case 'disable':
          var sync = (scn.syncMinutes || 30) * MIN;
          var eff = Math.ceil((t + 1000) / sync) * sync;
          items.push({ t: eff, rank: 0, seq: 9999, kind: 'syncDisable', user: a.user });
          sortItems();
          result(a, t, true, name + ' disabled in Active Directory (' + (scn.adDomain || 'corp.kestrelmfg.example') + '). The change reaches Entra ID at the next directory sync, ' + iso(eff).slice(11, 16) + ' UTC. Use Block sign-in for an immediate stop.');
          break;
        case 'removeRule':
          var rule = u.rules.filter(function (x) { return x.id === a.rule; })[0];
          if (!rule) { result(a, t, false, 'That rule no longer exists.'); break; }
          u.rules = u.rules.filter(function (x) { return x.id !== a.rule; });
          mailbox.push({ id: 'gm' + (gen++), t: t, user: actor.upn, op: 'Remove-InboxRule', ip: actor.ip, rt: 'ExchangeAdmin', status: 'True', obj: a.user + '\\' + rule.name, params: JSON.stringify([{ Name: 'Identity', Value: a.user + '\\' + rule.name }, { Name: 'Confirm', Value: 'False' }]) });
          if (at && at.rules.indexOf(rule.id) >= 0 && (at.def.recreate !== false)) at.removedRules.push({ rule: rule, at: t });
          result(a, t, true, 'Inbox rule "' + rule.name + '" removed from ' + name + '\'s mailbox.');
          break;
        case 'removeForwarding':
          if (!u.forwarding) { result(a, t, false, name + ' has no forwarding set.'); break; }
          var fwd = u.forwarding;
          u.forwarding = null;
          mailbox.push({ id: 'gm' + (gen++), t: t, user: actor.upn, op: 'Set-Mailbox', ip: actor.ip, rt: 'ExchangeAdmin', status: 'True', obj: a.user, params: JSON.stringify([{ Name: 'Identity', Value: a.user }, { Name: 'ForwardingSmtpAddress', Value: '' }, { Name: 'DeliverToMailboxAndForward', Value: 'False' }]) });
          if (at && at.ownsForwarding && at.def.recreate !== false) at.removedForwarding = { fwd: fwd, at: t };
          result(a, t, true, 'Forwarding to ' + fwd.address + ' removed from ' + name + '\'s mailbox.');
          break;
        case 'revokeConsent':
          var ap = apps[a.app];
          if (!ap) { result(a, t, false, 'Unknown application.'); break; }
          var before = ap.grants.length;
          ap.grants = ap.grants.filter(function (g) { return a.user ? g.user !== a.user : false; });
          if (ap.grants.length === before) { result(a, t, false, 'No matching consent grant.'); break; }
          addAudit(t, 'Remove delegated permission grant', 'ApplicationManagement', 'Core Directory', ap.def.name, 'ServicePrincipal', a.user ? 'Grant removed for ' + upn : 'All grants removed');
          result(a, t, true, 'Consent for ' + ap.def.name + ' revoked' + (a.user ? ' for ' + name : ' for all users') + '. The app can no longer get tokens with that grant.');
          break;
        case 'disableApp':
          var ap2 = apps[a.app];
          if (!ap2 || ap2.disabled) { result(a, t, false, 'Application is already disabled.'); break; }
          ap2.disabled = true;
          addAudit(t, 'Update service principal', 'ApplicationManagement', 'Core Directory', ap2.def.name, 'ServicePrincipal', 'Modified: AccountEnabled (True -> False)');
          result(a, t, true, ap2.def.name + ' disabled for sign-in tenant-wide.');
          break;
        default:
          result(a, t, false, 'Unknown action.');
      }
    }
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      if (it.t > clock) break;
      if (it.kind === 'act') doAction(it.a, it.t);
      else if (it.kind === 'syncDisable') {
        var du = users[it.user];
        if (du && du.enabled) {
          du.enabled = false; du.disabledVia = 'ad';
          addAudit(it.t, 'Update user', 'UserManagement', 'Core Directory', upnOf(scn, it.user), 'User', 'Modified: AccountEnabled (True -> False); source: on-premises directory sync', 'Directory sync service', '');
          taken.push({ t: it.t, type: 'sync', target: it.user, label: 'Directory sync', ok: true, msg: 'Directory sync applied: ' + ((du.def && du.def.name) || it.user) + ' is now disabled in Entra ID.' });
        }
      } else if (it.kind === 'base') {
        var r = it.row;
        if (A && attackerIps[r.ip] && ast[r.user]) {
          attempt(/claim in the token/.test(r.step) ? 'token' : 'password', r.user, r.t, null);
        } else legit(r);
      } else if (it.kind === 'att') attempt(it.a.kind, it.a.user, it.t, it.a.app, it.a.ifNoSession);
    }

    signIns = signIns.filter(function (s) { return s.t <= clock; });
    audit = audit.filter(function (s) { return s.t <= clock; });
    mailbox = mailbox.filter(function (s) { return s.t <= clock; });
    signIns.sort(function (a, b) { return b.t - a.t; });
    audit.sort(function (a, b) { return b.t - a.t; });
    mailbox.sort(function (a, b) { return b.t - a.t; });
    return { scn: scn, now: now, end: end, clock: clock, users: users, apps: apps, signIns: signIns, audit: audit, mailbox: mailbox, taken: taken };
  };

  function userGroups(scn, uid) {
    var u = (scn.users || []).filter(function (x) { return x.id === uid; })[0];
    return u ? u.groups || [] : [];
  }
  function userRoles(scn, uid) {
    var u = (scn.users || []).filter(function (x) { return x.id === uid; })[0];
    return u ? u.roles || [] : [];
  }
  function matchPrincipal(scn, list, uid) {
    if (!list) return false;
    if (list === 'all') return true;
    var groups = userGroups(scn, uid), roles = userRoles(scn, uid);
    return list.some(function (x) {
      if (x === 'all') return true;
      if (x.indexOf('group:') === 0) return groups.indexOf(x.slice(6)) >= 0;
      if (x.indexOf('role:') === 0) return roles.indexOf(x.slice(5)) >= 0;
      if (x.indexOf('user:') === 0) return x.slice(5) === uid;
      return x === uid;
    });
  }
  function inLocation(scn, name, s) {
    var loc = (scn.namedLocations || []).filter(function (l) { return l.name === name; })[0];
    if (!loc) return false;
    if (loc.ips && loc.ips.indexOf(s.ip) >= 0) return true;
    if (loc.countries && loc.countries.indexOf(s.country) >= 0) return true;
    return false;
  }
  function deviceOf(scn, s) {
    if (!s.dev) return null;
    var u = (scn.users || []).filter(function (x) { return x.id === s.user; })[0];
    var d = u && (u.devices || []).filter(function (x) { return x.name === s.dev; })[0];
    return d || { name: s.dev, compliant: false, managed: false };
  }
  E.deviceOf = deviceOf;

  E.evalPolicies = function (scn, s) {
    var out = [];
    var dev = deviceOf(scn, s);
    (scn.policies || []).forEach(function (p) {
      if (p.state === 'off') return;
      var applies = true, why = [];
      var inc = p.users && p.users.include, exc = p.users && p.users.exclude;
      if (!matchPrincipal(scn, inc || 'all', s.user)) { applies = false; why.push('user not in scope'); }
      if (exc && matchPrincipal(scn, exc, s.user)) { applies = false; why.push('user excluded'); }
      if (p.apps && p.apps !== 'all' && p.apps.indexOf(s.app) < 0) { applies = false; why.push('app not in scope'); }
      if (p.clientApps && p.clientApps !== 'any' && p.clientApps.indexOf(s.client) < 0) { applies = false; why.push('client app not in scope'); }
      if (p.platforms && p.platforms !== 'any') {
        var os = String(s.os || '').toLowerCase();
        if (!p.platforms.some(function (x) { return os.indexOf(x.toLowerCase()) === 0; })) { applies = false; why.push('platform not in scope'); }
      }
      if (p.locations) {
        if (p.locations.include && p.locations.include !== 'any' && !p.locations.include.some(function (n) { return inLocation(scn, n, s); })) { applies = false; why.push('location not in scope'); }
        if (p.locations.exclude && p.locations.exclude.some(function (n) { return inLocation(scn, n, s); })) { applies = false; why.push('location excluded'); }
      }
      var res;
      if (!applies) res = 'notApplied';
      else if (PRE_EVAL[s.rt]) { res = 'notApplied'; why.push('sign-in did not reach policy evaluation'); }
      else {
        var g = p.grant || {};
        if (g.block) res = 'failure';
        else {
          var checks = (g.controls || []).map(function (c) {
            if (c === 'mfa') return s.req === 'multiFactorAuthentication' && !/^Password$/.test(s.methods);
            if (c === 'compliant') return !!(dev && dev.compliant);
            if (c === 'hybrid') return !!(dev && /Hybrid/i.test(dev.join || ''));
            return true;
          });
          var ok = g.op === 'OR' ? checks.some(Boolean) : checks.every(Boolean);
          res = ok ? 'success' : 'failure';
        }
      }
      if (p.state === 'reportOnly') res = 'reportOnly' + res.charAt(0).toUpperCase() + res.slice(1);
      out.push({ id: p.id, name: p.name, state: p.state, result: res, why: why.join('; ') });
    });
    return out;
  };

  E.caStatus = function (scn, s) {
    if (s.ca) return s.ca;
    var r = E.evalPolicies(scn, s), enforced = r.filter(function (x) { return x.state === 'on'; });
    if (enforced.some(function (x) { return x.result === 'failure'; })) return 'failure';
    if (enforced.some(function (x) { return x.result === 'success'; })) return 'success';
    return 'notApplied';
  };

  E.sessions = function (w, uid) {
    var u = w.users[uid];
    var groups = {}, order = [];
    w.signIns.forEach(function (s) {
      if (s.user !== uid || s.rt !== 0 || s.type === 'nonInteractive' || s.t < w.clock - DAY) return;
      var k = s.ip + '|' + (s.dev || '') + '|' + s.browser + '|' + s.os;
      if (!groups[k]) { groups[k] = { key: k, ip: s.ip, city: s.city, country: s.country, dev: s.dev, browser: s.browser, os: s.os, first: s.t, last: s.t, apps: {}, ua: s.ua }; order.push(k); }
      var g = groups[k];
      g.first = Math.min(g.first, s.t); g.last = Math.max(g.last, s.t); g.apps[s.app] = 1;
    });
    return order.map(function (k) {
      var g = groups[k];
      g.apps = Object.keys(g.apps);
      if (u && u.revokedAt && g.last < u.revokedAt) g.status = 'Revoked';
      else if (u && !u.enabled) g.status = 'Sign-in blocked';
      else g.status = 'Active';
      return g;
    }).sort(function (a, b) { return b.last - a.last; });
  };

  E.unpackParams = function (p) {
    if (!p) return [];
    try { var j = JSON.parse(p); if (Array.isArray(j)) return j.map(function (x) { return [x.Name, x.Value]; }); } catch (e) {}
    return [['Parameters', String(p)]];
  };

  function centralOffset(ms) {
    var d = new Date(ms), y = d.getUTCFullYear();
    function nthSunday(month, n) { var first = new Date(Date.UTC(y, month, 1)); var day = (7 - first.getUTCDay()) % 7; return Date.UTC(y, month, 1 + day + (n - 1) * 7); }
    var start = nthSunday(2, 2) + 8 * HOUR, stop = nthSunday(10, 1) + 7 * HOUR;
    return ms >= start && ms < stop ? -5 : -6;
  }
  E.centralOffset = centralOffset;
  function fmt(ms, tz, short) {
    if (ms == null || isNaN(ms)) return '';
    var off = tz === 'central' ? centralOffset(ms) : 0;
    var s = new Date(ms + off * HOUR).toISOString().replace('T', ' ').slice(0, short ? 16 : 19);
    return s;
  }
  function tzName(ms, tz) { return tz === 'central' ? (centralOffset(ms) === -5 ? 'CDT' : 'CST') : 'UTC'; }
  E.fmt = fmt;

  if (typeof module !== 'undefined' && module.exports) module.exports = E;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;

  var S = window.SOC_TOOLS;
  var esc = S.esc;
  window.KestrelIdentity = E;

  var IC = {
    menu: '<path d="M2 4h12M2 8h12M2 12h12"/>',
    waffle: '<g fill="currentColor" stroke="none"><rect x="2" y="2" width="3" height="3"/><rect x="6.5" y="2" width="3" height="3"/><rect x="11" y="2" width="3" height="3"/><rect x="2" y="6.5" width="3" height="3"/><rect x="6.5" y="6.5" width="3" height="3"/><rect x="11" y="6.5" width="3" height="3"/><rect x="2" y="11" width="3" height="3"/><rect x="6.5" y="11" width="3" height="3"/><rect x="11" y="11" width="3" height="3"/></g>',
    search: '<circle cx="6.8" cy="6.8" r="4.3"/><path d="M10 10l4 4"/>',
    bell: '<path d="M4 11V7.2a4 4 0 0 1 8 0V11l1.3 1.3H2.7zM6.6 13.8a1.5 1.5 0 0 0 2.8 0"/>',
    gear: '<circle cx="8" cy="8" r="2.1"/><path d="M8 1.6v2M8 12.4v2M1.6 8h2M12.4 8h2M3.5 3.5l1.4 1.4M11.1 11.1l1.4 1.4M3.5 12.5l1.4-1.4M11.1 4.9l1.4-1.4"/>',
    help: '<circle cx="8" cy="8" r="6.4"/><path d="M6.2 6.3a1.9 1.9 0 1 1 2.6 1.7c-.5.2-.8.6-.8 1.1v.5"/><circle cx="8" cy="11.5" r=".4" fill="currentColor"/>',
    feedback: '<circle cx="8" cy="8" r="6.4"/><circle cx="6" cy="6.7" r=".4" fill="currentColor"/><circle cx="10" cy="6.7" r=".4" fill="currentColor"/><path d="M5.4 9.6a3 3 0 0 0 5.2 0"/>',
    home: '<path d="M2 7.6L8 2.6l6 5M3.6 6.4v7.1H7V9.6h2v3.9h3.4V6.4"/>',
    star: '<path d="M8 1.9l1.9 3.8 4.2.6-3 3 .7 4.2L8 11.5l-3.8 2 .7-4.2-3-3 4.2-.6z"/>',
    spark: '<path d="M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3M3.4 3.4l2 2M10.6 10.6l2 2M3.4 12.6l2-2M10.6 5.4l2-2"/>',
    wrench: '<path d="M10.4 2.1a3 3 0 0 0-2.6 4L2.6 11.3a1.3 1.3 0 0 0 1.9 1.9l5.2-5.2a3 3 0 0 0 4.1-2.6l-1.8 1.8-1.7-.4-.4-1.7z"/>',
    idcard: '<rect x="1.5" y="3" width="13" height="10" rx="1.5"/><circle cx="5.4" cy="7" r="1.6"/><path d="M3.2 11c.4-1.1 1.2-1.7 2.2-1.7s1.8.6 2.2 1.7M9.6 6.6h3M9.6 9h3"/>',
    user: '<circle cx="8" cy="5.4" r="2.8"/><path d="M2.6 14c.7-2.8 2.9-4.3 5.4-4.3s4.7 1.5 5.4 4.3"/>',
    group: '<circle cx="6" cy="5.6" r="2.3"/><circle cx="11.2" cy="6.4" r="1.8"/><path d="M1.8 13.4c.5-2.4 2.2-3.6 4.2-3.6s3.7 1.2 4.2 3.6M10.6 9.9c1.8 0 3.2 1 3.6 3"/>',
    device: '<rect x="2" y="3" width="12" height="8" rx="1"/><path d="M5.5 13.5h5M8 11v2.5"/>',
    apps: '<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>',
    shield: '<path d="M8 1.6l5.4 2v4c0 3.4-2.2 5.8-5.4 6.9-3.2-1.1-5.4-3.5-5.4-6.9v-4z"/>',
    lock: '<rect x="3" y="7" width="10" height="7" rx="1"/><path d="M5 7V5a3 3 0 0 1 6 0v2"/>',
    pulse: '<path d="M1.5 8.5h3l1.6-4.2 3 8.2 1.8-4.7h3.6"/>',
    list: '<path d="M5.6 4h8M5.6 8h8M5.6 12h8"/><circle cx="2.8" cy="4" r=".5" fill="currentColor"/><circle cx="2.8" cy="8" r=".5" fill="currentColor"/><circle cx="2.8" cy="12" r=".5" fill="currentColor"/>',
    book: '<path d="M2.5 3h4.2c.7 0 1.3.6 1.3 1.3V14c0-.7-.6-1.2-1.3-1.2H2.5zM13.5 3H9.3C8.6 3 8 3.6 8 4.3V14c0-.7.6-1.2 1.3-1.2h4.2z"/>',
    chevD: '<path d="M4 6l4 4 4-4"/>',
    chevU: '<path d="M4 10l4-4 4 4"/>',
    chevR: '<path d="M6 4l4 4-4 4"/>',
    download: '<path d="M8 2v8.4M4.6 7L8 10.4 11.4 7M2.6 13.6h10.8"/>',
    refresh: '<path d="M13 8a5 5 0 1 1-1.5-3.6M13.2 2.6v3h-3"/>',
    columns: '<rect x="2" y="2.5" width="12" height="11" rx="1"/><path d="M6 2.5v11M10 2.5v11"/>',
    exportset: '<path d="M2.5 13.5h11M8 2v8M5 5l3-3 3 3"/>',
    plus: '<path d="M8 3v10M3 8h10"/>',
    filter: '<path d="M2 3h12l-4.6 5.4V13l-2.8-1.4V8.4z"/>',
    close: '<path d="M4 4l8 8M12 4l-8 8"/>',
    ok: '<circle cx="8" cy="8" r="6.6" fill="currentColor" stroke="none"/><path d="M5 8.2l2 2 4-4.2" stroke="#fff" stroke-width="1.6"/>',
    bad: '<circle cx="8" cy="8" r="6.6" fill="currentColor" stroke="none"/><path d="M5.7 5.7l4.6 4.6M10.3 5.7l-4.6 4.6" stroke="#fff" stroke-width="1.6"/>',
    warn: '<circle cx="8" cy="8" r="6.6" fill="currentColor" stroke="none"/><path d="M8 4.6v4.2" stroke="#fff" stroke-width="1.6"/><circle cx="8" cy="11.2" r=".8" fill="#fff" stroke="none"/>',
    key: '<circle cx="5" cy="10.6" r="3"/><path d="M7.2 8.4L13.6 2M11 4.6l1.6 1.6M9.4 6.2l1.2 1.2"/>',
    block: '<circle cx="8" cy="8" r="6.4"/><path d="M3.5 12.5l9-9"/>',
    trash: '<path d="M2.5 4h11M6 4V2.5h4V4M4 4l.7 9.5h6.6L12 4"/>',
    edit: '<path d="M10.6 2.4l3 3-8.1 8.1H2.5v-3z"/>',
    dots: '<g fill="currentColor" stroke="none"><circle cx="3.2" cy="8" r="1.1"/><circle cx="8" cy="8" r="1.1"/><circle cx="12.8" cy="8" r="1.1"/></g>',
    signout: '<path d="M6.5 2.5h-4v11h4M10 5l3 3-3 3M13 8H6"/>',
    clock: '<circle cx="8" cy="8" r="6.4"/><path d="M8 4.4V8l2.4 1.6"/>',
    info: '<circle cx="8" cy="8" r="6.4"/><path d="M8 7.2v4"/><circle cx="8" cy="4.9" r=".5" fill="currentColor"/>',
    globe: '<circle cx="8" cy="8" r="6.4"/><path d="M1.6 8h12.8M8 1.6c1.8 2 2.6 4.1 2.6 6.4S9.8 12.4 8 14.4C6.2 12.4 5.4 10.3 5.4 8S6.2 3.6 8 1.6z"/>',
    save: '<path d="M2.5 2.5h9l2 2v9h-11zM5 2.5v3.5h5V2.5M5 13.5V9h6v4.5"/>',
    undo: '<path d="M4 6.5h6a3.5 3.5 0 0 1 0 7H6M6.5 3.5l-3 3 3 3"/>',
    upload: '<path d="M8 13V4.6M4.6 8L8 4.6 11.4 8M2.6 2.4h10.8"/>',
    flask: '<path d="M6 1.8h4M6.6 1.8v4.4L2.8 12.8c-.5.8.1 1.6 1 1.6h8.4c.9 0 1.5-.8 1-1.6L9.4 6.2V1.8"/>'
  };
  function ic(n, cls) { return '<svg class="idn-i' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round">' + (IC[n] || '') + '</svg>'; }

  function sel(val, opts, attrs) {
    return '<select ' + (attrs || '') + '>' + opts.map(function (o) {
      var v = Array.isArray(o) ? o[0] : o, l = Array.isArray(o) ? o[1] : o;
      return '<option value="' + esc(v) + '"' + (String(v) === String(val) ? ' selected' : '') + '>' + esc(l) + '</option>';
    }).join('') + '</select>';
  }
  function uniq(arr) { var m = {}, out = []; arr.forEach(function (x) { if (x != null && x !== '' && !m[x]) { m[x] = 1; out.push(x); } }); return out.sort(); }
  function statusPill(rt) {
    var st = E.status(rt);
    return '<span class="idn-st idn-st-' + st.toLowerCase() + '">' + ic(st === 'Success' ? 'ok' : st === 'Failure' ? 'bad' : 'warn') + st + '</span>';
  }
  var CA_LABEL = { success: 'Success', failure: 'Failure', notApplied: 'Not Applied', reportOnlySuccess: 'Report-only: Success', reportOnlyFailure: 'Report-only: Failure', reportOnlyNotApplied: 'Report-only: Not applied' };
  function caText(v) { return CA_LABEL[v] || v; }
  function caPill(v) {
    var cls = /failure/i.test(v) ? 'bad' : /success/i.test(v) ? 'ok' : 'na';
    return '<span class="idn-ca idn-ca-' + cls + '">' + esc(caText(v)) + '</span>';
  }
  function riskPill(r) {
    if (!r || r === 'none') return '<span class="idn-muted">none</span>';
    return '<span class="idn-risk idn-risk-' + esc(r) + '">' + esc(r) + '</span>';
  }
  var RISK_STATE = { atRisk: 'At risk', confirmedCompromised: 'Confirmed compromised', remediated: 'Remediated', dismissed: 'Dismissed', confirmedSafe: 'Confirmed safe' };
  function riskState(s) { return RISK_STATE[s || 'atRisk'] || s; }
  function cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1); }
  function initials(name) {
    var p = String(name || '?').replace(/[^A-Za-z0-9 ]/g, ' ').trim().split(/\s+/);
    var a = (p[0] || '?').charAt(0), b = p.length > 1 ? p[p.length - 1].charAt(0) : (p[0] || '').charAt(1);
    return (a + (b || '')).toUpperCase();
  }
  var AV = ['#8a4f2b', '#3d6b2f', '#245f8f', '#7a3e7a', '#9a3a3a', '#2f6f6a', '#5b5fa8', '#7a6020'];
  function avatar(name, cls) { return '<span class="idn-av' + (cls ? ' ' + cls : '') + '" style="background:' + AV[hash(name) % AV.length] + '">' + esc(initials(name)) + '</span>'; }
  function apptile(name) { return '<span class="idn-apptile" style="background:' + AV[hash('a' + name) % AV.length] + '">' + esc(initials(name)) + '</span>'; }
  function dd(label, items, cls) { return '<span class="idn-dd"><button type="button" class="' + (cls || 'idn-cb') + '" data-dd="1">' + label + '</button><div class="idn-pop" hidden>' + items + '</div></span>'; }

  function topBar(scn) {
    var who = scn && scn.responder ? scn.responder.upn : 'adm_soc@kestrelmfg.example';
    var tn = (scn && scn.tenantName) || 'Kestrel Manufacturing';
    function tb(icon, label) { return '<button type="button" class="idn-tb" data-nu="' + esc(label) + '" title="' + esc(label) + '" aria-label="' + esc(label) + '">' + ic(icon) + '</button>'; }
    return '<header class="idn-top">' +
      '<button type="button" class="idn-tb idn-hb" data-navtoggle="1" title="Show portal menu" aria-label="Show portal menu">' + ic('menu') + '</button>' +
      tb('waffle', 'App launcher') +
      '<span class="idn-prod">Kestrel Identity admin center</span>' +
      '<label class="idn-gsearch">' + ic('search') + '<input type="text" id="idn-gs" placeholder="Search resources, services, and docs (G+/)" aria-label="Search resources, services, and docs" autocomplete="off"></label>' +
      '<span class="idn-tsp"></span>' +
      tb('spark', 'Assistant') + tb('bell', 'Notifications') + tb('gear', 'Settings') + tb('help', 'Help + support') + tb('feedback', 'Feedback') +
      '<button type="button" class="idn-acct" data-nu="Account manager" title="Account manager"><span class="idn-acct-t"><b>' + esc(who) + '</b><small>' + esc(tn.toUpperCase()) + '</small></span>' + avatar(who.split('@')[0].replace(/_/g, ' ')) + '</button></header>';
  }
  function notUsed(host, label) {
    var t = host.querySelector('.idn-toast');
    if (!t) return;
    t.className = 'idn-toast idn-toast-nu';
    t.textContent = (label ? label + ': ' : '') + 'Not used in this course.';
    t.hidden = false;
    clearTimeout(t._h);
    t._h = setTimeout(function () { t.hidden = true; }, 2500);
  }

  function render(host, params) {
    var scnId = params.scenario;
    host.innerHTML = '<div class="idn"><div class="idn-loading">Loading Kestrel Identity admin center...</div></div>';
    if (!scnId) { startScreen(host, params); return; }
    S.loadData(TOOL, scnId).then(function (scn) { open(host, params, scnId, scn); }, function (e) {
      host.innerHTML = '<div class="idn"><div class="notice">Could not load scenario "' + esc(scnId) + '": ' + esc(e.message) + '</div><p><a href="' + esc(S.href(TOOL, { back: params.back })) + '">Back to the scenario list</a></p></div>';
    });
  }

  function startScreen(host, params) {
    S.loadCatalog(TOOL).then(function (cat) {
      var h = '<div class="idn idn-startpage">' + topBar(null) + '<div class="idn-start"><div class="idn-crumbs"><span>Home</span></div><div class="idn-bhead"><div class="idn-btitle"><span class="idn-bicon">' + ic('idcard') + '</span><div><h1>Practice scenarios</h1><div class="idn-bsub">Kestrel Identity admin center</div></div></div></div>';
      h += '<p class="idn-lead">Practice identity investigations in a simulated tenant: users, sign-in logs, audit logs, Identity Protection, enterprise applications and Conditional Access, with response actions that change what the attacker can do next. Pick a scenario.</p>';
      h += '<div class="idn-cards">';
      if (!cat.length) h += '<div class="notice">No practice scenarios are installed.</div>';
      cat.forEach(function (c) {
        h += '<a class="idn-card" href="' + esc(S.href(TOOL, { scenario: c.id, back: params.back })) + '"><div class="idn-eyebrow">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</div><h3>' + esc(c.title) + '</h3><p>' + esc(c.summary || '') + '</p><span class="idn-btn idn-btn-primary">Open scenario</span></a>';
      });
      h += '</div></div><div class="idn-toast" hidden></div></div>';
      host.innerHTML = h;
      host.addEventListener('click', function (e) {
        var t = e.target.closest ? e.target.closest('[data-nu]') : null;
        if (t && host.contains(t)) notUsed(host, t.getAttribute('data-nu'));
      });
    });
  }

  function open(host, params, scnId, scn) {
    var st = S.state(TOOL, scnId);
    if (!st.actions) st.actions = [];
    var ui = { view: 'home', tz: 'utc', sf: { range: '24h', tab: 'interactive' }, af: { tab: 'directory', range: 'all' }, page: 0, sfShow: {}, afShow: {},
      navx: { identity: 1, users: 1, applications: 1, protection: 1, monitoring: 1 }, caTab: 'policies', idpTab: 'users', appTab: 'overview', permTab: '', adtab: 'activity' };
    if (params.user) { ui.view = 'user'; ui.user = params.user; ui.userTab = 'overview'; }
    if (params.view) ui.view = params.view;
    var w = E.build(scn, st.actions);
    S.log(TOOL, 'open scenario', scnId);

    function rebuild() { w = E.build(scn, st.actions); }
    function exists(x) { return !!x && (!x.at || T(x.at) <= w.clock); }
    function F(ms, short) { return fmt(ms, ui.tz, short); }
    function tzl(ms) { return tzName(ms == null ? w.clock : ms, ui.tz); }
    function uname(uid) { var u = w.users[uid]; return u ? (u.def.name || uid) : uid; }
    var tenantName = scn.tenantName || 'Kestrel Manufacturing';

    host.innerHTML = '<div class="idn">' + topBar(scn) +
      '<div class="idn-sim" id="idn-clock"></div>' +
      '<div class="idn-body"><nav class="idn-nav" id="idn-nav" aria-label="Portal menu"></nav><section class="idn-main" id="idn-main"></section></div>' +
      '<div class="idn-drawer" id="idn-drawer" hidden></div><div class="idn-modal" id="idn-modal" hidden></div><div class="idn-toast" id="idn-toast" hidden></div></div>';
    var $ = function (id) { return host.querySelector('#' + id); };
    var root = host.querySelector('.idn');
    var mainEl = $('idn-main');

    var NAVT = [
      { k: 'home', label: 'Home', icon: 'home' },
      { nu: 'What\'s new', icon: 'star' },
      { nu: 'Diagnose & solve problems', icon: 'wrench' },
      { g: 'favorites', label: 'Favorites', icon: 'star', items: [] },
      { g: 'identity', label: 'Identity', icon: 'idcard', items: [
        { k: 'overview', label: 'Overview' },
        { g: 'users', label: 'Users', items: [{ k: 'users', label: 'All users' }, { nu: 'Deleted users' }, { nu: 'User settings' }] },
        { nu: 'Groups', chev: 1 },
        { nu: 'Devices', chev: 1 },
        { g: 'applications', label: 'Applications', items: [{ k: 'apps', label: 'Enterprise applications' }, { nu: 'App registrations' }] },
        { nu: 'Roles & admins', chev: 1 },
        { nu: 'Billing', chev: 1 },
        { nu: 'Settings', chev: 1 }
      ] },
      { g: 'protection', label: 'Protection', icon: 'shield', items: [
        { k: 'idp', label: 'Identity Protection' },
        { k: 'ca', label: 'Conditional Access' },
        { nu: 'Authentication methods' },
        { nu: 'Password reset' },
        { nu: 'Security Center' }
      ] },
      { g: 'governance', label: 'Identity governance', icon: 'lock', items: [{ nu: 'Dashboard' }, { nu: 'Entitlement management' }, { nu: 'Access reviews' }, { nu: 'Privileged Identity Management' }] },
      { g: 'monitoring', label: 'Monitoring & health', icon: 'pulse', items: [
        { k: 'signins', label: 'Sign-in logs' },
        { k: 'audit', label: 'Audit logs' },
        { nu: 'Provisioning logs' },
        { nu: 'Health' },
        { nu: 'Log Analytics' },
        { nu: 'Diagnostic settings' },
        { nu: 'Workbooks' },
        { nu: 'Usage & insights' }
      ] },
      { sep: 1 },
      { k: 'actions', label: 'Actions taken', icon: 'list', training: 1 },
      { g: 'learn', label: 'Learn & support', icon: 'book', items: [{ nu: 'Documentation' }, { nu: 'New support request' }] }
    ];
    function navCur() { return { user: 'users', app: 'apps', policy: 'ca' }[ui.view] || ui.view; }
    function navItem(it, depth, cur) {
      var ind = ' idn-d' + depth;
      var lead = depth === 0 ? ic(it.icon || 'list') : '';
      if (it.sep) return '<div class="idn-nsep"></div>';
      if (it.items) {
        var open = !!ui.navx[it.g];
        var h = '<button type="button" class="idn-ni idn-ni-g' + ind + '" data-navgrp="' + it.g + '" aria-expanded="' + open + '">' + lead + '<span class="idn-nl">' + esc(it.label) + '</span>' + ic(open ? 'chevU' : 'chevD', 'idn-chev') + '</button>';
        if (open) h += it.items.length ? it.items.map(function (x) { return navItem(x, depth + 1, cur); }).join('') : '<div class="idn-ni idn-d1 idn-nempty">No favorites yet</div>';
        return h;
      }
      if (it.nu) return '<button type="button" class="idn-ni' + ind + '" data-nu="' + esc(it.nu) + '">' + lead + '<span class="idn-nl">' + esc(it.nu) + '</span>' + (it.chev ? ic('chevD', 'idn-chev') : '') + '</button>';
      var badge = it.k === 'actions' && w.taken.length ? '<span class="idn-count">' + w.taken.length + '</span>' : '';
      return '<button type="button" class="idn-ni' + ind + (cur === it.k ? ' on' : '') + (it.training ? ' idn-ni-train' : '') + '" data-nav="' + it.k + '">' + lead + '<span class="idn-nl">' + esc(it.label) + '</span>' + badge + '</button>';
    }
    function drawNav() {
      var cur = navCur();
      $('idn-nav').innerHTML = NAVT.map(function (n) { return navItem(n, 0, cur); }).join('');
      root.classList.toggle('idn-navopen', !!ui.navOpen);
    }
    function tzSel() { return sel(ui.tz, [['utc', 'UTC'], ['central', 'Local (Central)']], 'data-tzsel="1" aria-label="Show dates as"'); }
    function drawClock() {
      var c = w.clock;
      var other = ui.tz === 'utc' ? fmt(c, 'central', true) + ' ' + tzName(c, 'central') : fmt(c, 'utc', true) + ' UTC';
      var atEnd = c >= w.end;
      $('idn-clock').innerHTML = '<span class="idn-sim-tag">Training scenario</span><span class="idn-sim-title">' + esc(scn.title || scnId) + '</span>' +
        '<span class="idn-sim-clock">' + ic('clock') + '<span class="idn-clock-l">Scenario time</span> <b>' + esc(F(c, true)) + ' ' + tzl(c) + '</b> <span class="idn-muted">(' + esc(other) + ')</span></span>' +
        '<button type="button" class="idn-btn idn-btn-sm" data-wait="15"' + (atEnd ? ' disabled' : '') + '>+15 min</button><button type="button" class="idn-btn idn-btn-sm" data-wait="60"' + (atEnd ? ' disabled' : '') + '>+1 hour</button>' +
        '<label class="idn-sim-tz">Show dates as ' + tzSel() + '</label>' +
        '<a class="idn-sim-link" href="' + esc(S.href(TOOL, { back: params.back })) + '">Scenarios</a>';
    }
    function draw() {
      drawNav(); drawClock();
      var v = ui.view;
      if (v === 'home' || v === 'overview') viewHome();
      else if (v === 'users') viewUsers();
      else if (v === 'user') viewUser();
      else if (v === 'signins') viewSignins();
      else if (v === 'audit') viewAudit();
      else if (v === 'apps') viewApps();
      else if (v === 'app') viewApp();
      else if (v === 'ca') viewCA();
      else if (v === 'policy') viewPolicy();
      else if (v === 'idp') viewIdp();
      else if (v === 'actions') viewActions();
      else viewHome();
    }

    function cb(icon, label, attrs, extra) { return '<button type="button" class="idn-cb' + (extra || '') + '" ' + (attrs || 'data-nu="' + esc(label) + '"') + '>' + ic(icon) + '<span>' + esc(label) + '</span></button>'; }
    function cbAct(icon, type, extra, label) {
      var attrs = 'data-act="' + type + '"';
      for (var k in extra) attrs += ' data-' + k + '="' + esc(extra[k]) + '"';
      return cb(icon, label, attrs);
    }
    var FEEDBACK = function () { return cb('feedback', 'Got feedback?'); };
    function blade(o) {
      var h = '<div class="idn-crumbs">' + (o.crumbs || [['Home', 'home']]).map(function (c) { return c[1] ? '<button type="button" class="idn-crumb" data-nav="' + c[1] + '">' + esc(c[0]) + '</button>' : '<span>' + esc(c[0]) + '</span>'; }).join(ic('chevR', 'idn-crumbsep')) + '</div>';
      h += '<div class="idn-bhead"><div class="idn-btitle">' + (o.avatar ? o.avatar : '<span class="idn-bicon">' + ic(o.icon || 'list') + '</span>') + '<div><h1>' + esc(o.title) + (o.titleSub ? '<span class="idn-tsub"> | ' + esc(o.titleSub) + '</span>' : '') + '</h1>' + (o.sub ? '<div class="idn-bsub">' + o.sub + '</div>' : '') + '</div>' +
        '<button type="button" class="idn-tb2" data-nu="More options" aria-label="More options">' + ic('dots') + '</button></div><button type="button" class="idn-bx" data-nav="home" title="Close" aria-label="Close">' + ic('close') + '</button></div>';
      var inner = (o.cmd && o.cmd.length ? '<div class="idn-cmdbar">' + o.cmd.join('') + '</div>' : '') + (o.body || '');
      if (o.menu) h += '<div class="idn-blade2"><nav class="idn-rmenu" aria-label="Resource menu">' + o.menu + '</nav><div class="idn-bcontent">' + inner + '</div></div>';
      else h += '<div class="idn-bcontent idn-bfull">' + inner + '</div>';
      return h;
    }
    function rmenu(items, cur, attr) {
      return '<label class="idn-rsearch">' + ic('search') + '<input type="text" placeholder="Search" aria-label="Search menu" data-nu-input="1"></label>' + items.map(function (it) {
        if (it.h) return '<div class="idn-rh">' + esc(it.h) + '</div>';
        if (it.nu) return '<button type="button" class="idn-ri" data-nu="' + esc(it.nu) + '">' + ic(it.icon || 'list') + '<span>' + esc(it.nu) + '</span></button>';
        if (it.nav) return '<button type="button" class="idn-ri" data-nav="' + it.nav + '">' + ic(it.icon || 'list') + '<span>' + esc(it.label) + '</span></button>';
        return '<button type="button" class="idn-ri' + (cur === it.k ? ' on' : '') + '" ' + attr + '="' + it.k + '">' + ic(it.icon || 'list') + '<span>' + esc(it.label) + '</span></button>';
      }).join('');
    }
    function pivots(list, cur, attr) { return '<div class="idn-tabs" role="tablist">' + list.map(function (t) { return t[2] ? '<button type="button" data-nu="' + esc(t[1]) + '">' + esc(t[1]) + '</button>' : '<button type="button" role="tab" ' + attr + '="' + t[0] + '" class="' + (cur === t[0] ? 'on' : '') + '">' + esc(t[1]) + '</button>'; }).join('') + '</div>'; }
    function card(title, body, cls) { return '<div class="idn-panel' + (cls ? ' ' + cls : '') + '">' + (title ? '<h3>' + title + '</h3>' : '') + body + '</div>'; }
    function props(pairs) { return '<dl class="idn-props">' + pairs.filter(Boolean).map(function (p) { return '<div><dt>' + esc(p[0]) + '</dt><dd>' + (p[2] ? p[1] : esc(p[1] == null || p[1] === '' ? '--' : p[1])) + '</dd></div>'; }).join('') + '</dl>'; }

    function viewHome() {
      var since = w.clock - DAY;
      var recent = w.signIns.filter(function (s) { return s.t >= since; });
      var fails = recent.filter(function (s) { return E.status(s.rt) !== 'Success'; }).length;
      var risky = recent.filter(function (s) { return s.risk && s.risk !== 'none'; }).length;
      var riskyUsers = Object.keys(w.users).filter(function (k) { var r = w.users[k].def.risk; return r && r.level !== 'none' && exists(r); });
      var groups = uniq([].concat.apply([], (scn.users || []).map(function (u) { return u.groups || []; })));
      var devs = [].concat.apply([], (scn.users || []).map(function (u) { return u.devices || []; }));
      var body = pivots([['ov', 'Overview'], ['mon', 'Monitoring', 1], ['prop', 'Properties', 1], ['rec', 'Recommendations', 1], ['setup', 'Setup guides', 1]], 'ov', 'data-x');
      body += '<label class="idn-sbox idn-sbox-wide">' + ic('search') + '<input type="text" id="idn-ts" placeholder="Search your tenant" aria-label="Search your tenant"></label>';
      body += card('Basic information', '<div class="idn-basic"><div>' + props([['Name', tenantName], ['Tenant ID', uuid('tenant' + (scn.tenant || ''))], ['Primary domain', scn.domain || ''], ['License', 'Premium P2']]) + '</div><div>' +
        '<dl class="idn-props idn-props-n"><div><dt>Users</dt><dd><button type="button" class="idn-link" data-nav="users">' + Object.keys(w.users).length + '</button></dd></div><div><dt>Groups</dt><dd>' + groups.length + '</dd></div><div><dt>Applications</dt><dd><button type="button" class="idn-link" data-nav="apps">' + Object.keys(w.apps).length + '</button></dd></div><div><dt>Devices</dt><dd>' + devs.length + '</dd></div></dl></div></div>');
      if (scn.briefing && scn.briefing.length) body += card('Scenario briefing', scn.briefing.map(function (p) { return '<p>' + esc(p) + '</p>'; }).join(''), 'idn-panel-brief');
      if (scn.tips && scn.tips.length) body += card('Walkthrough', '<ol class="idn-ol">' + scn.tips.map(function (p) { return '<li>' + esc(p) + '</li>'; }).join('') + '</ol>');
      body += '<h2 class="idn-h2">My feed</h2><div class="idn-tiles">' +
        tile('signins', 'Sign-ins (24 h)', recent.length, 'pulse') + tile('signins', 'Failed or interrupted (24 h)', fails, 'bad') + tile('idp', 'Risky sign-ins (24 h)', risky, 'shield') +
        tile('users', 'Users', Object.keys(w.users).length, 'user') + tile('apps', 'Enterprise applications', Object.keys(w.apps).length, 'apps') + tile('actions', 'Actions taken', w.taken.length, 'list') + '</div>';
      if (riskyUsers.length) {
        var t = '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>User</th><th>Risk level</th><th>Risk state</th><th>Risk last updated</th><th>Risk detail</th></tr></thead><tbody>';
        riskyUsers.forEach(function (k) {
          var r = w.users[k].def.risk;
          t += '<tr class="idn-row" data-user="' + esc(k) + '"><td>' + avatar(uname(k), 'idn-av-sm') + '<span class="idn-blue">' + esc(uname(k)) + '</span><div class="idn-muted idn-small idn-indent">' + esc(upnOf(scn, k)) + '</div></td><td>' + riskPill(r.level) + '</td><td>' + esc(riskState(r.state)) + '</td><td class="idn-nowrap">' + esc(r.at ? F(T(r.at)) : '') + '</td><td>' + esc(r.detail || '') + '</td></tr>';
        });
        body += card('Identity Protection: users at risk <button type="button" class="idn-link idn-small" data-nav="idp">View all</button>', t + '</tbody></table></div>');
      }
      body += card('About this console', '<p class="idn-muted">Logs show events up to the scenario time. Response actions take a minute or two of scenario time, and the attacker keeps trying while you work, so the order of your actions matters. Use +15 min or +1 hour in the scenario bar to watch what happens next. Restart the scenario from Actions taken.</p>');
      mainEl.innerHTML = blade({ crumbs: [['Home']], title: tenantName, titleSub: 'Overview', icon: 'idcard', cmd: [cb('plus', 'Add'), cb('gear', 'Manage tenants'), cb('star', 'What\'s new'), cb('flask', 'Preview features'), FEEDBACK()], body: body });
    }
    function tile(nav, label, n, icon) { return '<button type="button" class="idn-tile" data-nav="' + nav + '"><span class="idn-tile-i">' + ic(icon) + '</span><span class="idn-tile-t"><span>' + esc(label) + '</span><b>' + esc(n) + '</b></span></button>'; }

    function usersMenu(cur) {
      return rmenu([{ k: 'all', label: 'All users', icon: 'user' }, { nav: 'audit', label: 'Audit logs', icon: 'list' }, { nav: 'signins', label: 'Sign-in logs', icon: 'pulse' }, { nu: 'Diagnose and solve problems', icon: 'wrench' }, { h: 'Manage' }, { nu: 'Deleted users', icon: 'trash' }, { nu: 'Password reset', icon: 'key' }, { nu: 'User settings', icon: 'gear' }, { nu: 'Bulk operation results', icon: 'list' }, { h: 'Troubleshooting + Support' }, { nu: 'New support request', icon: 'help' }], cur, 'data-x');
    }
    function viewUsers() {
      var q = (ui.uq || '').toLowerCase();
      var list = (scn.users || []).filter(function (u) {
        if (!q) return true;
        return (u.name + ' ' + upnOf(scn, u.id) + ' ' + (u.dept || '') + ' ' + (u.title || '')).toLowerCase().indexOf(q) >= 0;
      });
      var body = '<div class="idn-searchrow"><label class="idn-sbox">' + ic('search') + '<input type="text" id="idn-uq" value="' + esc(ui.uq || '') + '" placeholder="Search" aria-label="Search users"></label><button type="button" class="idn-addf" data-nu="Add filter">' + ic('filter') + '<span>Add filter</span></button></div>';
      body += '<div class="idn-countline">' + list.length + ' user' + (list.length === 1 ? '' : 's') + ' found</div>';
      body += '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th class="idn-chk"><span class="idn-box"></span></th><th>Display name</th><th>User principal name</th><th>User type</th><th>On-premises sync enabled</th><th>Account enabled</th><th>Department</th><th>Job title</th></tr></thead><tbody>';
      list.forEach(function (d) {
        var u = w.users[d.id];
        var acct = u.enabled ? 'Yes' : '<span class="idn-st idn-st-failure">' + ic('bad') + (u.disabledVia === 'ad' ? 'No (disabled in AD)' : 'No (sign-in blocked)') + '</span>';
        body += '<tr class="idn-row" data-user="' + esc(d.id) + '"><td class="idn-chk"><span class="idn-box"></span></td><td class="idn-nowrap">' + avatar(d.name || d.id, 'idn-av-sm') + '<span class="idn-blue">' + esc(d.name || d.id) + '</span></td><td>' + esc(upnOf(scn, d.id)) + '</td><td>Member</td><td>' + (d.synced === false ? 'No' : 'Yes') + '</td><td>' + acct + '</td><td>' + esc(d.dept || '') + '</td><td>' + esc(d.title || '') + '</td></tr>';
      });
      body += '</tbody></table></div>';
      mainEl.innerHTML = blade({ title: 'Users', icon: 'user', menu: usersMenu('all'), cmd: [cb('plus', 'New user'), cb('download', 'Download users'), cb('group', 'Bulk operations'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('columns', 'Manage view'), cb('trash', 'Delete'), cb('lock', 'Per-user MFA'), FEEDBACK()], body: body });
    }
    function actBtn(type, extra, label, danger) {
      var attrs = '';
      for (var k in extra) attrs += ' data-' + k + '="' + esc(extra[k]) + '"';
      return '<button type="button" class="idn-btn' + (danger ? ' idn-btn-danger' : '') + '" data-act="' + type + '"' + attrs + '>' + esc(label) + '</button>';
    }

    var UTABS = [['overview', 'Overview', 'user'], ['audit', 'Audit logs', 'list'], ['signins', 'Sign-in logs', 'pulse'], ['-', 'Diagnose and solve problems', 'wrench'], ['-', 'Custom security attributes', 'list'], ['roles', 'Assigned roles', 'idcard'], ['-', 'Administrative units', 'group'], ['groups', 'Groups', 'group'], ['consents', 'Applications', 'apps'], ['-', 'Licenses', 'idcard'], ['devices', 'Devices', 'device'], ['methods', 'Authentication methods', 'key'], ['h', 'Mail and sessions'], ['mailbox', 'Mailbox', 'list'], ['sessions', 'Sessions', 'clock']];
    function viewUser() {
      var u = w.users[ui.user];
      if (!u) { ui.view = 'users'; viewUsers(); return; }
      var d = u.def, tab = ui.userTab || 'overview';
      var menu = rmenu(UTABS.map(function (t) { return t[0] === 'h' ? { h: t[1] } : t[0] === '-' ? { nu: t[1], icon: t[2] } : { k: t[0], label: t[1], icon: t[2] }; }), tab, 'data-utab');
      var tabLabel = (UTABS.filter(function (t) { return t[0] === tab; })[0] || [0, 'Overview'])[1];
      var cmd = [cb('refresh', 'Refresh', 'data-refresh="1"'), FEEDBACK()];
      if (tab === 'overview') cmd = [cb('edit', 'Edit properties', 'data-editprops="' + esc(d.id) + '"'), cb('trash', 'Delete'), cb('refresh', 'Refresh', 'data-refresh="1"'), cbAct('key', 'reset', { user: d.id }, 'Reset password'), cbAct('signout', 'revoke', { user: d.id }, 'Revoke sessions'),
        cb('columns', 'Manage view'), cbAct('lock', 'disable', { user: d.id }, 'Disable in on-premises AD'), FEEDBACK()];
      else if (tab === 'methods') cmd = [cb('plus', 'Add authentication method'), cbAct('key', 'reset', { user: d.id }, 'Reset password'), cbAct('refresh', 'mfaReregister', { user: d.id }, 'Require re-register multifactor authentication'), cb('signout', 'Revoke multifactor authentication sessions'), FEEDBACK()];
      else if (tab === 'signins' || tab === 'audit') cmd = [cb('download', 'Download'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('columns', 'Columns'), FEEDBACK()];
      var h = '';
      if (!u.enabled) h += '<div class="idn-banner idn-banner-bad">' + ic('bad') + (u.disabledVia === 'ad' ? 'This account is disabled (synced from Active Directory).' : 'Sign-in is blocked for this account.') + '</div>';
      if (tab === 'overview') {
        var last = w.signIns.filter(function (s) { return s.user === d.id && s.rt === 0; })[0];
        var nApps = 0;
        Object.keys(w.apps).forEach(function (k) { w.apps[k].grants.forEach(function (g) { if ((g.user === d.id || g.user === '*') && exists(g)) nApps++; }); });
        h += pivots([['ov', 'Overview'], ['mon', 'Monitoring', 1], ['prop', 'Properties', 1]], 'ov', 'data-x');
        h += '<div class="idn-ucard">' + avatar(d.name || d.id, 'idn-av-xl') + '<div class="idn-ucard-t"><b>' + esc(d.name || d.id) + '</b><span>' + esc(upnOf(scn, d.id)) + '</span><span class="idn-muted">Member</span></div></div>';
        h += '<div class="idn-tiles idn-tiles-sm">' + utile('Account status', u.enabled ? 'Enabled' : (u.disabledVia === 'ad' ? 'Disabled' : 'Sign-in blocked'), u.enabled ? 'ok' : 'bad').replace(' data-x="1"', ' data-editprops="' + esc(d.id) + '" title="Edit properties: Settings, Account enabled"') + utile('Sign-ins', last ? F(last.t, true) + ' ' + tzl(last.t) : 'None', 'pulse', 'signins') + utile('Group memberships', (d.groups || []).length, 'group', 'groups') + utile('Applications', nApps, 'apps', 'consents') + utile('Assigned roles', (d.roles || []).length, 'idcard', 'roles') + utile('Authentication methods', u.methods.filter(exists).length, 'key', 'methods') + '</div>';
        h += '<div class="idn-grid2">' + card('Basic info', props([['User principal name', upnOf(scn, d.id)], ['Object ID', uuid('obj' + d.id)], ['Display name', d.name], ['Account name', (scn.netbios || 'KESTREL') + '\\' + d.id], ['Created date time', d.created], ['User type', 'Member'], ['Identities', scn.domain || ''], ['Job title', d.title], ['Department', d.dept], ['Office location', d.office], ['Manager', d.manager]])) +
          card('Account and sign-in', props([['Account status', u.enabled ? 'Enabled' : (u.disabledVia === 'ad' ? 'Disabled' : 'Sign-in blocked')], ['On-premises sync enabled', d.synced === false ? 'No (cloud only)' : 'Yes, synced from ' + (scn.adDomain || 'corp.kestrelmfg.example')],
            ['Last password change', u.pwdResetAt ? F(u.pwdResetAt) + ' ' + tzl(u.pwdResetAt) + ' (admin reset, change required)' : (d.pwdChanged || '')], ['Sign-in sessions valid from', u.revokedAt ? F(u.revokedAt) + ' ' + tzl(u.revokedAt) : (d.sessionsValidFrom || '')],
            ['Last successful sign-in', last ? F(last.t) + ' ' + tzl(last.t) + ' from ' + last.ip : '']]) +
            '<h3>Identity Protection</h3>' + (d.risk && d.risk.level !== 'none' && exists(d.risk) ? '<p>User risk ' + riskPill(d.risk.level) + ' &middot; ' + esc(riskState(d.risk.state)) + '</p><p class="idn-muted">' + esc(d.risk.detail || '') + '</p>' : '<p class="idn-muted">No user risk detected.</p>')) + '</div>';
      } else if (tab === 'audit') {
        var upn = upnOf(scn, d.id).toLowerCase();
        var ar = w.audit.filter(function (r) { return String(r.target).toLowerCase() === upn || String(r.by).toLowerCase() === upn; });
        h += '<div class="idn-pills">' + pill('Date', 'All available') + pill('Show dates as', tzSel()) + pill('Target or initiated by', esc(upnOf(scn, d.id))) + '</div>';
        h += '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Date (' + tzl() + ')</th><th>Service</th><th>Category</th><th>Activity</th><th>Status</th><th>Target(s)</th><th>Initiated by (actor)</th></tr></thead><tbody>';
        if (!ar.length) h += '<tr><td colspan="7" class="idn-muted">No audit records for this user.</td></tr>';
        ar.forEach(function (r) { h += '<tr class="idn-row" data-audit="' + esc(r.id) + '"><td class="idn-nowrap">' + esc(F(r.t)) + '</td><td>' + esc(r.svc) + '</td><td>' + esc(r.cat) + '</td><td>' + esc(r.op) + '</td><td>' + esc(cap(r.result)) + '</td><td>' + esc(r.target) + '</td><td>' + esc(r.by) + '</td></tr>'; });
        h += '</tbody></table></div>';
      } else if (tab === 'roles') {
        h += '<p class="idn-muted">Directory roles assigned to this user.</p><div class="idn-tw"><table class="idn-table"><thead><tr><th>Role</th><th>Type</th><th>Scope</th></tr></thead><tbody>';
        if (!(d.roles || []).length) h += '<tr><td colspan="3" class="idn-muted">No role assignments found.</td></tr>';
        (d.roles || []).forEach(function (r) { h += '<tr><td>' + esc(r) + '</td><td>Built-in</td><td>Directory</td></tr>'; });
        h += '</tbody></table></div>';
      } else if (tab === 'groups') {
        h += '<div class="idn-countline">' + (d.groups || []).length + ' groups found</div><div class="idn-tw"><table class="idn-table"><thead><tr><th>Name</th><th>Group type</th><th>Membership type</th><th>Source</th></tr></thead><tbody>';
        if (!(d.groups || []).length) h += '<tr><td colspan="4" class="idn-muted">No groups found.</td></tr>';
        (d.groups || []).forEach(function (g) { h += '<tr><td>' + apptile(g) + esc(g) + '</td><td>Security</td><td>Assigned</td><td>' + (d.synced === false ? 'Cloud' : 'Windows Server AD') + '</td></tr>'; });
        h += '</tbody></table></div>';
      } else if (tab === 'methods') {
        var ms = u.methods.filter(exists), def = ms.filter(function (m) { return m.isDefault; })[0];
        if (u.mustRegister) h += '<div class="idn-banner">' + ic('warn') + 'The user must register a method at next sign-in.</div>';
        h += '<p class="idn-muted">Default sign-in method: <b class="idn-ink">' + esc(def ? def.type : 'None') + '</b>. Compare each registration time with the sign-in and audit logs.</p>';
        h += '<h3 class="idn-h3">Usable authentication methods</h3><div class="idn-tw"><table class="idn-table"><thead><tr><th>Authentication method</th><th>Detail</th><th>Registered (' + tzl() + ')</th><th>Default</th><th></th></tr></thead><tbody>';
        h += '<tr><td>' + ic('key', 'idn-ilead') + 'Password</td><td class="idn-muted">' + (u.pwdResetAt ? 'Reset by admin at ' + esc(F(u.pwdResetAt)) : 'Set') + '</td><td>' + esc(u.pwdResetAt ? F(u.pwdResetAt) : (d.pwdChanged || '')) + '</td><td></td><td></td></tr>';
        ms.forEach(function (m) {
          h += '<tr><td>' + ic('device', 'idn-ilead') + esc(m.type) + '</td><td>' + esc(m.detail || '') + '</td><td>' + esc(F(T(m.at))) + '</td><td>' + (m.isDefault ? 'Yes' : '') + '</td><td class="idn-rowact">' + dd(ic('dots'), actBtn('deleteMethod', { user: d.id, method: m.id }, 'Delete') + '<button type="button" data-nu="Set as default">Set as default</button>', 'idn-dots') + '</td></tr>';
        });
        h += '</tbody></table></div><h3 class="idn-h3">Non-usable authentication methods</h3><p class="idn-muted">No non-usable methods.</p>';
      } else if (tab === 'devices') {
        var devs = d.devices || [];
        h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Name</th><th>Device ID</th><th>OS</th><th>Join type</th><th>Compliant</th><th>Managed</th><th>Registered</th></tr></thead><tbody>';
        if (!devs.length) h += '<tr><td colspan="7" class="idn-muted">No devices registered.</td></tr>';
        devs.forEach(function (x) { h += '<tr><td>' + ic('device', 'idn-ilead') + esc(x.name) + '</td><td class="idn-mono">' + esc(x.id || '') + '</td><td>' + esc(x.os || '') + '</td><td>' + esc(x.join || '') + '</td><td>' + (x.compliant ? 'Yes' : 'No') + '</td><td>' + (x.managed ? 'Yes' : 'No') + '</td><td>' + esc(x.registered || '') + '</td></tr>'; });
        h += '</tbody></table></div>';
      } else if (tab === 'signins') {
        var mine = w.signIns.filter(function (s) { return s.user === d.id; });
        h += '<div class="idn-pills">' + pill('Date', 'All available') + pill('Show dates as', tzSel()) + pill('User', esc(upnOf(scn, d.id))) + '</div><p class="idn-muted idn-small">' + mine.length + ' sign-ins (interactive and non-interactive) up to the scenario time. Select a row for details.</p>' + signinTable(mine, true);
      } else if (tab === 'sessions') {
        var ss = E.sessions(w, d.id);
        h += '<p class="idn-muted">Browser and app sessions built from successful interactive sign-ins in the last 24 hours. Revoke sessions invalidates every refresh token and session cookie issued before that moment.</p><div class="idn-tw"><table class="idn-table"><thead><tr><th>Status</th><th>IP address</th><th>Location</th><th>Device</th><th>Browser / OS</th><th>First seen</th><th>Last activity</th><th>Apps</th></tr></thead><tbody>';
        if (!ss.length) h += '<tr><td colspan="8" class="idn-muted">No sessions in the last 24 hours.</td></tr>';
        ss.forEach(function (g) {
          h += '<tr><td><span class="idn-st ' + (g.status === 'Active' ? 'idn-st-success' : 'idn-st-failure') + '">' + ic(g.status === 'Active' ? 'ok' : 'bad') + esc(g.status) + '</span></td><td class="idn-mono">' + esc(g.ip) + '</td><td>' + esc([g.city, g.country].filter(Boolean).join(', ')) + '</td><td>' + esc(g.dev || '(unregistered device)') + '</td><td>' + esc(g.browser + ' / ' + g.os) + '</td><td>' + esc(F(g.first)) + '</td><td>' + esc(F(g.last)) + '</td><td>' + esc(g.apps.join(', ')) + '</td></tr>';
        });
        h += '</tbody></table></div>';
      } else if (tab === 'mailbox') {
        h += '<h3 class="idn-h3">Inbox rules</h3><div class="idn-tw"><table class="idn-table"><thead><tr><th>Name</th><th>Enabled</th><th>Conditions</th><th>Actions</th><th>Created</th><th>Last modified</th><th></th></tr></thead><tbody>';
        var rules = u.rules.filter(exists);
        if (!rules.length) h += '<tr><td colspan="7" class="idn-muted">No inbox rules.</td></tr>';
        rules.forEach(function (r) {
          h += '<tr><td class="idn-mono"><b>' + esc(r.name) + '</b></td><td>' + (r.enabled === false ? 'No' : 'Yes') + '</td><td>' + esc(r.conditions || '') + '</td><td>' + esc(r.actions || '') + '</td><td>' + esc(r.at ? F(T(r.at)) : '') + '</td><td>' + esc(r.modified ? F(T(r.modified)) : '') + '</td><td>' + actBtn('removeRule', { user: d.id, rule: r.id }, 'Remove', true) + '</td></tr>';
        });
        h += '</tbody></table></div>';
        h += '<h3 class="idn-h3">Mailbox forwarding</h3>';
        if (exists(u.forwarding)) h += card('', props([['Forward to', u.forwarding.address], ['Keep a copy in mailbox', u.forwarding.keepCopy ? 'Yes' : 'No'], ['Set', u.forwarding.at ? F(T(u.forwarding.at)) + ' ' + tzl() : '']]) + actBtn('removeForwarding', { user: d.id }, 'Remove forwarding', true));
        else h += '<p class="idn-muted">Forwarding is off.</p>';
      } else if (tab === 'consents') {
        var mineApps = [];
        Object.keys(w.apps).forEach(function (k) { w.apps[k].grants.forEach(function (g) { if ((g.user === d.id || g.user === '*') && exists(g)) mineApps.push({ app: w.apps[k], g: g }); }); });
        h += '<p class="idn-muted">Applications with delegated access to this user\'s data (user consent or admin consent for everyone).</p><div class="idn-tw"><table class="idn-table"><thead><tr><th>Application</th><th>Publisher</th><th>Permissions (delegated)</th><th>Consent type</th><th>Granted</th><th></th></tr></thead><tbody>';
        if (!mineApps.length) h += '<tr><td colspan="6" class="idn-muted">No application consents.</td></tr>';
        mineApps.forEach(function (x) {
          h += '<tr><td>' + apptile(x.app.def.name) + '<button type="button" class="idn-link" data-app="' + esc(x.app.id) + '">' + esc(x.app.def.name) + '</button></td><td>' + esc(x.app.def.publisher || '') + (x.app.def.verified ? ' (verified)' : ' <span class="idn-warn">unverified</span>') + '</td><td class="idn-mono">' + esc(x.g.scopes) + '</td><td>' + (x.g.user === '*' ? 'Admin (all users)' : 'User') + '</td><td>' + esc(x.g.at ? F(T(x.g.at)) : '') + '</td><td>' + (x.g.user === '*' ? '' : actBtn('revokeConsent', { user: d.id, app: x.app.id }, 'Revoke', true)) + '</td></tr>';
        });
        h += '</tbody></table></div>';
      }
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home'], ['Users', 'users']], title: d.name || d.id, titleSub: tabLabel, avatar: avatar(d.name || d.id, 'idn-av-lg'), sub: 'User', menu: menu, cmd: cmd, body: h });
    }
    function utile(label, val, icon, utab) { return '<button type="button" class="idn-tile"' + (utab ? ' data-utab="' + utab + '"' : ' data-x="1"') + '><span class="idn-tile-i' + (icon === 'bad' ? ' idn-tile-bad' : icon === 'ok' ? ' idn-tile-ok' : '') + '">' + ic(icon) + '</span><span class="idn-tile-t"><span>' + esc(label) + '</span><b>' + esc(val) + '</b></span></button>'; }
    function kv(k, v) { return '<tr><th>' + esc(k) + '</th><td>' + esc(v == null ? '' : v) + '</td></tr>'; }

    function signinTable(rows, withUser) {
      var PAGE = 100, pg = ui.page || 0;
      var shown = rows.slice(pg * PAGE, pg * PAGE + PAGE);
      var h = '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Date (' + tzl() + ')</th><th>Request ID</th>' + (withUser !== false ? '<th>User</th>' : '') + '<th>Application</th><th>Status</th><th>IP address</th><th>Location</th><th>Conditional Access</th><th>Client app</th><th>Risk level</th></tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="10" class="idn-muted">No sign-ins found.</td></tr>';
      shown.forEach(function (s) {
        h += '<tr class="idn-row' + (ui.sel === s.id ? ' idn-sel' : '') + '" data-signin="' + esc(s.id) + '"><td class="idn-nowrap">' + esc(F(s.t)) + '</td><td class="idn-mono idn-reqid">' + esc(uuid('req' + s.id).slice(0, 8)) + '...</td>' + (withUser !== false ? '<td>' + esc(upnOf(scn, s.user)) + '</td>' : '') +
          '<td>' + esc(s.app) + '</td><td>' + statusPill(s.rt) + '</td><td class="idn-mono">' + esc(s.ip) + '</td><td>' + esc([s.city, s.country].filter(Boolean).join(', ')) + '</td><td>' + caPill(E.caStatus(scn, s)) + '</td><td>' + esc(s.client) + '</td><td>' + riskPill(s.risk) + '</td></tr>';
      });
      h += '</tbody></table></div>';
      if (rows.length > PAGE) {
        var pages = Math.ceil(rows.length / PAGE);
        h += '<div class="idn-pager">Page ' + (pg + 1) + ' of ' + pages + ' <button type="button" class="idn-btn idn-btn-sm" data-page="' + (pg - 1) + '"' + (pg <= 0 ? ' disabled' : '') + '>&lt; Previous</button> <button type="button" class="idn-btn idn-btn-sm" data-page="' + (pg + 1) + '"' + (pg >= pages - 1 ? ' disabled' : '') + '>Next &gt;</button></div>';
      }
      return h;
    }

    function parseUserTime(s) {
      s = String(s || '').trim();
      if (!s) return null;
      var m = s.match(/^(\d{4}-\d{2}-\d{2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?/);
      if (!m) return NaN;
      var ms = Date.parse(m[1] + 'T' + (m[2] ? ('0' + m[2]).slice(-2) + ':' + m[3] + ':' + (m[4] || '00') : '00:00:00') + 'Z');
      if (ui.tz === 'central') ms -= centralOffset(ms) * HOUR;
      return ms;
    }
    function timeWindow(f) {
      var to = w.clock, from = null;
      var map = { '1h': HOUR, '4h': 4 * HOUR, '24h': DAY, '7d': 7 * DAY };
      if (f.range === 'custom') { from = parseUserTime(f.from); var t2 = parseUserTime(f.to); if (t2 != null && !isNaN(t2)) to = t2; }
      else if (map[f.range]) from = w.clock - map[f.range];
      return [from, to];
    }
    function filterSignins() {
      var f = ui.sf, win = timeWindow(f);
      return w.signIns.filter(function (s) {
        if ((s.type || 'interactive') !== f.tab) return false;
        if (win[0] != null && !isNaN(win[0]) && s.t < win[0]) return false;
        if (s.t > win[1]) return false;
        if (f.user && upnOf(scn, s.user).toLowerCase().indexOf(f.user.toLowerCase()) < 0 && uname(s.user).toLowerCase().indexOf(f.user.toLowerCase()) < 0) return false;
        if (f.app && s.app !== f.app) return false;
        if (f.status && E.status(s.rt) !== f.status) return false;
        if (f.ip && s.ip.indexOf(f.ip.trim()) !== 0) return false;
        if (f.loc && ([s.city, s.state, s.country].join(' ').toLowerCase().indexOf(f.loc.toLowerCase()) < 0)) return false;
        if (f.ca && E.caStatus(scn, s) !== f.ca) return false;
        if (f.client && s.client !== f.client) return false;
        if (f.risk && (f.risk === 'any' ? (!s.risk || s.risk === 'none') : s.risk !== f.risk)) return false;
        if (f.rt && String(s.rt) !== f.rt.trim()) return false;
        return true;
      });
    }
    function pill(label, control, rmAttr) { return '<span class="idn-pill"><span class="idn-pill-l">' + esc(label) + ' :</span><span class="idn-pill-v">' + control + '</span>' + (rmAttr ? '<button type="button" class="idn-pill-x" ' + rmAttr + ' aria-label="Remove filter">' + ic('close') + '</button>' : '') + '</span>'; }
    var SF = [['user', 'User'], ['app', 'Application'], ['status', 'Status'], ['ip', 'IP address'], ['loc', 'Location'], ['ca', 'Conditional Access'], ['client', 'Client app'], ['risk', 'Risk level'], ['rt', 'Error code']];
    function sfControl(k, all) {
      var f = ui.sf;
      if (k === 'app') return sel(f.app || '', [['', 'All']].concat(uniq(all.map(function (s) { return s.app; }))), 'data-sf="app"');
      if (k === 'status') return sel(f.status || '', [['', 'All'], 'Success', 'Failure', 'Interrupted'], 'data-sf="status"');
      if (k === 'ca') return sel(f.ca || '', [['', 'All'], ['success', 'Success'], ['failure', 'Failure'], ['notApplied', 'Not Applied']], 'data-sf="ca"');
      if (k === 'client') return sel(f.client || '', [['', 'All']].concat(uniq(all.map(function (s) { return s.client; }))), 'data-sf="client"');
      if (k === 'risk') return sel(f.risk || '', [['', 'All'], ['any', 'Any risk'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], 'data-sf="risk"');
      var ph = { user: 'name or UPN', ip: '198.51.100.', loc: 'city or country', rt: '50074' }[k] || '';
      return '<input type="text" data-sf="' + k + '" value="' + esc(f[k] || '') + '" placeholder="' + esc(ph) + '">';
    }
    function viewSignins() {
      var f = ui.sf;
      var all = w.signIns;
      var shown = SF.filter(function (x) { return ui.sfShow[x[0]] || f[x[0]]; });
      var avail = SF.filter(function (x) { return shown.indexOf(x) < 0; });
      var body = '<div class="idn-pills">' + pill('Date', sel(f.range, [['1h', 'Last 1 hour'], ['4h', 'Last 4 hours'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['custom', 'Custom time interval']], 'data-sf="range"')) +
        (f.range === 'custom' ? pill('From (' + tzl() + ')', '<input type="text" data-sf="from" value="' + esc(f.from || '') + '" placeholder="2027-03-02 15:00">') + pill('To', '<input type="text" data-sf="to" value="' + esc(f.to || '') + '" placeholder="2027-03-02 16:00">') : '') +
        pill('Show dates as', tzSel()) +
        shown.map(function (x) { return pill(x[1], sfControl(x[0], all), 'data-sfrm="' + x[0] + '"'); }).join('') +
        (avail.length ? dd(ic('plus') + '<span>Add filters</span>', avail.map(function (x) { return '<button type="button" data-sfpick="' + x[0] + '">' + esc(x[1]) + '</button>'; }).join(''), 'idn-addf') : '') +
        '<button type="button" class="idn-linkbtn" data-sfclear="1">Reset filters</button></div>';
      body += pivots([['interactive', 'User sign-ins (interactive)'], ['nonInteractive', 'User sign-ins (non-interactive)'], ['servicePrincipal', 'Service principal sign-ins'], ['managedIdentity', 'Managed identity sign-ins']], f.tab, 'data-stab');
      body += '<div id="idn-sres"></div>';
      mainEl.innerHTML = blade({ title: 'Sign-in logs', icon: 'pulse', sub: 'Sign-ins up to the scenario time. Filters combine with AND; IP address matches from the start of the address.', cmd: [cb('download', 'Download'), cb('gear', 'Export Data Settings'), cb('wrench', 'Troubleshoot'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('columns', 'Columns'), FEEDBACK()], body: body });
      drawSigninResults();
    }
    function drawSigninResults() {
      var el = host.querySelector('#idn-sres');
      if (!el) return;
      var rows = filterSignins();
      el.innerHTML = '<div class="idn-countline">' + rows.length + ' sign-in' + (rows.length === 1 ? '' : 's') + '</div>' + signinTable(rows, true);
    }

    function authSteps(s) {
      var steps = [];
      var m = String(s.methods || '').split(/;\s*/).filter(Boolean);
      var st = E.status(s.rt);
      if (s.rt === 50126) return [['Password', 'Failure', s.step || 'Invalid username or password']];
      if (s.rt === 50057) return [[m[0] || 'Password', 'Failure', s.step || 'User account is disabled']];
      if (s.rt === 50173 || s.rt === 65001 || s.rt === 7000112) return [[m[0] || 'Previously satisfied', 'Failure', s.step]];
      if (m[0] === 'Previously satisfied') return [['Previously satisfied', st === 'Success' ? 'Success' : st, s.step]];
      m.forEach(function (x, i) {
        if (x === 'Password') steps.push(['Password', 'Success', i === m.length - 1 ? (s.step || 'Correct password') : 'Correct password']);
        else steps.push([x, s.rt === 0 ? 'Success' : 'Failure', s.step]);
      });
      if (s.rt === 50074 || s.rt === 50079) steps.push(['(second factor)', 'Interrupted', s.rt === 50079 ? 'User must register a method' : 'MFA required; flow paused']);
      return steps;
    }
    function grantText(p) {
      var g = p.grant || {};
      return g.block ? 'Block access' : (g.controls || []).map(function (c) { return { mfa: 'Require multifactor authentication', compliant: 'Require device to be marked as compliant', hybrid: 'Require hybrid joined device' }[c] || c; }).join(g.op === 'OR' ? ' OR ' : ' AND ');
    }
    function polTable(list) {
      var h = '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Policy Name</th><th>Grant Controls</th><th>Session Controls</th><th>Result</th></tr></thead><tbody>';
      if (!list.length) h += '<tr><td colspan="4" class="idn-muted">No policies.</td></tr>';
      list.forEach(function (p) {
        var pd = (scn.policies || []).filter(function (x) { return x.id === p.id; })[0] || {};
        h += '<tr><td><button type="button" class="idn-link" data-policy="' + esc(p.id) + '">' + esc(p.name) + '</button>' + (p.why ? '<div class="idn-muted idn-small">' + esc(p.why) + '</div>' : '') + '</td><td>' + esc(grantText(pd)) + '</td><td class="idn-muted">--</td><td>' + caPill(p.result) + '</td></tr>';
      });
      return h + '</tbody></table></div>';
    }
    function signinDrawer(id) {
      var s = w.signIns.filter(function (x) { return x.id === id; })[0];
      if (!s) return;
      ui.sel = id;
      var dev = E.deviceOf(scn, s) || {};
      var tabs = [['basic', 'Basic info'], ['loc', 'Location'], ['dev', 'Device info'], ['auth', 'Authentication Details'], ['ca', 'Conditional Access'], ['ro', 'Report-only'], ['more', 'Additional Details']];
      var tab = ui.dtab || 'basic';
      var h = '<div class="idn-dhead"><h2>Activity Details: Sign-ins</h2><button type="button" class="idn-tb2" data-close="1" title="Close" aria-label="Close">' + ic('close') + '</button></div>';
      h += '<div class="idn-tabs idn-tabs-d">' + tabs.map(function (t) { return '<button type="button" data-dtab="' + t[0] + '" class="' + (tab === t[0] ? 'on' : '') + '">' + t[1] + '</button>'; }).join('') + '</div><div class="idn-dbody">';
      if (tab === 'basic') {
        h += props([['Date', F(s.t) + ' ' + tzl(s.t)], ['Request ID', uuid('req' + s.id)], ['Correlation ID', s.corr], ['Authentication requirement', s.req === 'singleFactorAuthentication' ? 'Single-factor authentication' : 'Multifactor authentication'], ['Status', E.status(s.rt)], ['Sign-in error code', s.rt], ['Failure reason', RT_DESC[s.rt] || (s.rt ? 'Other' : '')],
          ['User', uname(s.user)], ['Username', upnOf(scn, s.user)], ['User ID', uuid('obj' + s.user)], ['User type', 'Member'], ['Sign-in event type', s.type === 'nonInteractive' ? 'Non-interactive' : 'Interactive'], ['Application', s.app], s.resource ? ['Resource', s.resource] : null, ['Client app', s.client], ['Conditional Access', caText(E.caStatus(scn, s))], ['Risk level during sign-in', s.risk || 'none']]);
      } else if (tab === 'loc') {
        h += props([['IP address', s.ip], ['Location', [s.city, s.state, s.country].filter(Boolean).join(', ')], ['City', s.city], ['State', s.state], ['Country / region', s.country], ['Named location', (scn.namedLocations || []).filter(function (l) { return (l.ips || []).indexOf(s.ip) >= 0 || (l.countries || []).indexOf(s.country) >= 0; }).map(function (l) { return l.name; }).join(', ') || '(none)']]);
      } else if (tab === 'dev') {
        h += props([['Device ID', dev.id || ''], ['Device name', s.dev || ''], ['Operating System', s.os], ['Browser', s.browser], ['Compliant', dev.compliant ? 'Yes' : 'No'], ['Managed', dev.managed ? 'Yes' : 'No'], ['Join Type', dev.join || '']]);
      } else if (tab === 'auth') {
        h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Date</th><th>Authentication method</th><th>Succeeded</th><th>Result</th><th>Result detail</th></tr></thead><tbody>';
        authSteps(s).forEach(function (x) { h += '<tr><td class="idn-nowrap">' + esc(F(s.t)) + '</td><td>' + esc(x[0]) + '</td><td>' + (x[1] === 'Success' ? 'true' : 'false') + '</td><td>' + esc(x[1]) + '</td><td>' + esc(x[2] || '') + '</td></tr>'; });
        h += '</tbody></table></div><p class="idn-muted idn-small">Authentication requirement: ' + esc(s.req) + '. Methods reported: ' + esc(s.methods || '(none)') + '.</p>';
      } else if (tab === 'ca' || tab === 'ro') {
        var pol = E.evalPolicies(scn, s).filter(function (p) { return tab === 'ro' ? p.state === 'reportOnly' : p.state !== 'reportOnly'; });
        h += (tab === 'ca' ? '<p>Conditional Access: ' + caPill(E.caStatus(scn, s)) + '</p>' : '<p class="idn-muted">Report-only policies are evaluated and logged but never enforced.</p>') + polTable(pol);
      } else {
        h += props([['User agent', s.ua], ['Correlation ID', s.corr], ['Tenant', scn.tenant], ['Cross tenant access type', 'None'], ['Token issuer type', 'Kestrel Identity']]);
      }
      h += '<div class="idn-dfoot"><button type="button" class="idn-btn idn-btn-sm" data-pivot-ip="' + esc(s.ip) + '">All sign-ins from this IP</button> <button type="button" class="idn-btn idn-btn-sm" data-user="' + esc(s.user) + '">Open user</button></div></div>';
      var d = $('idn-drawer');
      d.innerHTML = h; d.hidden = false;
      d.setAttribute('data-kind', 'signin'); d.setAttribute('data-id', id);
    }

    function filterAudit() {
      var f = ui.af, win = timeWindow(f);
      var src = f.tab === 'mailbox' ? w.mailbox : w.audit;
      return src.filter(function (r) {
        if (win[0] != null && !isNaN(win[0]) && r.t < win[0]) return false;
        if (r.t > win[1]) return false;
        if (f.tab === 'mailbox') {
          if (f.op && r.op !== f.op) return false;
          if (f.user && String(r.user).toLowerCase().indexOf(f.user.toLowerCase()) < 0) return false;
          if (f.ip && String(r.ip).indexOf(f.ip.trim()) !== 0) return false;
          if (f.text && (r.obj + ' ' + r.params).toLowerCase().indexOf(f.text.toLowerCase()) < 0) return false;
        } else {
          if (f.svc && r.svc !== f.svc) return false;
          if (f.cat && r.cat !== f.cat) return false;
          if (f.op && r.op !== f.op) return false;
          if (f.by && String(r.by).toLowerCase().indexOf(f.by.toLowerCase()) < 0) return false;
          if (f.target && String(r.target).toLowerCase().indexOf(f.target.toLowerCase()) < 0) return false;
          if (f.ip && String(r.ip).indexOf(f.ip.trim()) !== 0) return false;
        }
        return true;
      });
    }
    var AFD = [['svc', 'Service', 1], ['cat', 'Category', 1], ['op', 'Activity', 1], ['by', 'Initiated by (actor)'], ['target', 'Target'], ['ip', 'IP address']];
    var AFM = [['op', 'Operation', 1], ['user', 'User'], ['ip', 'Client IP'], ['text', 'Object or parameters contain']];
    function afControl(k, src) {
      var f = ui.af;
      if (k === 'svc' || k === 'cat' || k === 'op') return sel(f[k] || '', [['', 'All']].concat(uniq(src.map(function (r) { return r[k]; }))), 'data-af="' + k + '"');
      return '<input type="text" data-af="' + k + '" value="' + esc(f[k] || '') + '">';
    }
    function viewAudit() {
      var f = ui.af, mb = f.tab === 'mailbox';
      var src = mb ? w.mailbox : w.audit;
      var defs = mb ? AFM : AFD;
      var shown = defs.filter(function (x) { return x[2] || ui.afShow[x[0]] || f[x[0]]; });
      var avail = defs.filter(function (x) { return shown.indexOf(x) < 0; });
      var body = pivots([['directory', 'Directory'], ['mailbox', 'Mailbox audit (unified audit log)']], f.tab, 'data-atab');
      body += '<div class="idn-pills">' + pill('Date', sel(f.range, [['all', 'All available'], ['1h', 'Last 1 hour'], ['4h', 'Last 4 hours'], ['24h', 'Last 24 hours'], ['custom', 'Custom time interval']], 'data-af="range"')) +
        (f.range === 'custom' ? pill('From (' + tzl() + ')', '<input type="text" data-af="from" value="' + esc(f.from || '') + '" placeholder="2027-03-02 15:00">') + pill('To', '<input type="text" data-af="to" value="' + esc(f.to || '') + '">') : '') +
        pill('Show dates as', tzSel()) +
        shown.map(function (x) { return pill(x[1], afControl(x[0], src), x[2] ? '' : 'data-afrm="' + x[0] + '"'); }).join('') +
        (avail.length ? dd(ic('plus') + '<span>Add filters</span>', avail.map(function (x) { return '<button type="button" data-afpick="' + x[0] + '">' + esc(x[1]) + '</button>'; }).join(''), 'idn-addf') : '') +
        '<button type="button" class="idn-linkbtn" data-afclear="1">Reset filters</button></div><div id="idn-ares"></div>';
      mainEl.innerHTML = blade({ title: 'Audit logs', icon: 'list', sub: 'Directory changes (users, methods, apps, consents) and the mailbox audit log (inbox rules, mail access, sends). Mailbox ClientIP values often include a port.', cmd: [cb('download', 'Download'), cb('gear', 'Export Data Settings'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('columns', 'Columns'), FEEDBACK()], body: body });
      drawAuditResults();
    }
    function drawAuditResults() {
      var el = host.querySelector('#idn-ares');
      if (!el) return;
      var rows = filterAudit(), mb = ui.af.tab === 'mailbox';
      var h = '<div class="idn-countline">' + rows.length + ' records</div><div class="idn-tw"><table class="idn-table idn-click"><thead>';
      if (mb) h += '<tr><th>Date (' + tzl() + ')</th><th>Operation</th><th>User</th><th>Client IP</th><th>Record type</th><th>Result</th><th>Object</th></tr>';
      else h += '<tr><th>Date (' + tzl() + ')</th><th>Service</th><th>Category</th><th>Activity</th><th>Status</th><th>Status reason</th><th>Target(s)</th><th>Initiated by (actor)</th><th>IP address</th></tr>';
      h += '</thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="9" class="idn-muted">No records found.</td></tr>';
      rows.slice(0, 300).forEach(function (r) {
        if (mb) h += '<tr class="idn-row" data-audit="' + esc(r.id) + '"><td class="idn-nowrap">' + esc(F(r.t)) + '</td><td>' + esc(r.op) + '</td><td>' + esc(r.user) + '</td><td class="idn-mono">' + esc(r.ip) + '</td><td>' + esc(r.rt) + '</td><td>' + esc(r.status) + '</td><td class="idn-mono">' + esc(r.obj || '') + '</td></tr>';
        else h += '<tr class="idn-row" data-audit="' + esc(r.id) + '"><td class="idn-nowrap">' + esc(F(r.t)) + '</td><td>' + esc(r.svc) + '</td><td>' + esc(r.cat) + '</td><td>' + esc(r.op) + '</td><td>' + esc(cap(r.result)) + '</td><td class="idn-muted">--</td><td>' + esc(r.target) + '</td><td>' + esc(r.by) + '</td><td class="idn-mono">' + esc(r.ip) + '</td></tr>';
      });
      h += '</tbody></table></div>' + (rows.length > 300 ? '<p class="idn-muted">Showing the newest 300. Narrow the filters to see more.</p>' : '');
      el.innerHTML = h;
    }
    function modProps(detail) {
      var out = [];
      String(detail || '').replace(/^Modified:\s*/, '').split(/;\s*/).forEach(function (p) {
        var m = p.match(/^([A-Za-z.]+)\s*\((.*?)\s*->\s*(.*?)\)$/);
        if (m) out.push([m[1], m[2], m[3]]);
        else if (/^Modified:/.test(detail) && /^[A-Za-z.]+$/.test(p)) out.push([p, '', '']);
      });
      return out;
    }
    function auditDrawer(id) {
      var mb = id.indexOf('m') === 0 || id.indexOf('gm') === 0;
      var r = (mb ? w.mailbox : w.audit).filter(function (x) { return x.id === id; })[0];
      if (!r) return;
      var h = '<div class="idn-dhead"><h2>' + (mb ? 'Mailbox audit record' : 'Audit Log Details') + '</h2><button type="button" class="idn-tb2" data-close="1" title="Close" aria-label="Close">' + ic('close') + '</button></div>';
      if (mb) {
        h += '<div class="idn-dbody"><h3 class="idn-h3">' + esc(r.op) + '</h3>' + props([['Date', F(r.t) + ' ' + tzl(r.t)], ['Operation', r.op], ['RecordType', r.rt], ['UserId', r.user], ['ClientIP', r.ip], ['ResultStatus', r.status], ['OfficeObjectId', r.obj], r.app ? ['Client application', r.app] : null, ['Workload', 'Exchange']]);
        var ps = E.unpackParams(r.params);
        if (ps.length) { h += '<h4>Parameters</h4><div class="idn-tw"><table class="idn-table"><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody>' + ps.map(function (p) { return '<tr><td>' + esc(p[0]) + '</td><td class="idn-mono">' + esc(p[1]) + '</td></tr>'; }).join('') + '</tbody></table></div><h4>Raw</h4><pre class="idn-pre">' + esc(r.params) + '</pre>'; }
      } else {
        var tab = ui.adtab || 'activity';
        h += '<div class="idn-tabs idn-tabs-d">' + [['activity', 'Activity'], ['targets', 'Target(s)'], ['mods', 'Modified Properties']].map(function (t) { return '<button type="button" data-adtab="' + t[0] + '" class="' + (tab === t[0] ? 'on' : '') + '">' + t[1] + '</button>'; }).join('') + '</div><div class="idn-dbody">';
        if (tab === 'activity') {
          h += '<h4>Activity</h4>' + props([['Date', F(r.t) + ' ' + tzl(r.t)], ['Activity Type', r.op], ['Correlation ID', uuid('acorr' + r.id)], ['Category', r.cat], ['Service', r.svc], ['Status', cap(r.result)], ['Status reason', '']]) +
            '<h4>Initiated by (actor)</h4>' + props([['Type', /@/.test(r.by) ? 'User' : 'Application'], ['UPN', r.by], ['IP address', r.ip]]) +
            '<h4>Additional Details</h4>' + props([['Target', r.target], ['Target type', r.ttype], ['Details', r.detail]]);
        } else if (tab === 'targets') {
          h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Type</th><th>Display name / UPN</th><th>Object ID</th></tr></thead><tbody><tr><td>' + esc(r.ttype || 'User') + '</td><td>' + esc(r.target) + '</td><td class="idn-mono">' + esc(uuid('tobj' + r.target)) + '</td></tr></tbody></table></div>';
        } else {
          var mp = modProps(r.detail);
          h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Property Name</th><th>Old Value</th><th>New Value</th></tr></thead><tbody>' + (mp.length ? mp.map(function (m) { return '<tr><td>' + esc(m[0]) + '</td><td class="idn-mono">' + esc(m[1]) + '</td><td class="idn-mono">' + esc(m[2]) + '</td></tr>'; }).join('') : '<tr><td colspan="3" class="idn-muted">No modified properties. Details: ' + esc(r.detail || '') + '</td></tr>') + '</tbody></table></div>';
        }
      }
      h += '</div>';
      var d = $('idn-drawer'); d.innerHTML = h; d.hidden = false;
      d.setAttribute('data-kind', 'audit'); d.setAttribute('data-id', id);
    }

    function appsMenu(cur) {
      return rmenu([{ nu: 'Overview', icon: 'info' }, { nu: 'Diagnose and solve problems', icon: 'wrench' }, { h: 'Manage' }, { k: 'all', label: 'All applications', icon: 'apps' }, { nu: 'Private Network connectors', icon: 'globe' }, { nu: 'User settings', icon: 'gear' }, { nu: 'App launchers', icon: 'waffle' }, { nu: 'Custom authentication extensions', icon: 'list' }, { h: 'Security' }, { nav: 'ca', label: 'Conditional Access', icon: 'shield' }, { nu: 'Consent and permissions', icon: 'lock' }, { h: 'Activity' }, { nav: 'signins', label: 'Sign-in logs', icon: 'pulse' }, { nu: 'Usage & insights', icon: 'pulse' }, { nav: 'audit', label: 'Audit logs', icon: 'list' }], cur, 'data-x');
    }
    function viewApps() {
      var q = (ui.aq || '').toLowerCase();
      var keys = Object.keys(w.apps).filter(function (k) { var d = w.apps[k].def; return !(d.created && T(d.created) > w.clock) && (!q || (d.name + ' ' + (d.appId || '')).toLowerCase().indexOf(q) >= 0); });
      var body = '<div class="idn-searchrow"><label class="idn-sbox">' + ic('search') + '<input type="text" id="idn-aq" value="' + esc(ui.aq || '') + '" placeholder="Search by application name or object ID" aria-label="Search applications"></label></div>';
      body += '<div class="idn-pills">' + pill('Application type', '== Enterprise Applications') + pill('Application ID starts with', '<span class="idn-muted">any</span>') + '<button type="button" class="idn-addf" data-nu="Add filters">' + ic('plus') + '<span>Add filters</span></button></div>';
      body += '<div class="idn-countline">' + keys.length + ' application' + (keys.length === 1 ? '' : 's') + ' found</div>';
      body += '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Name</th><th>Application ID</th><th>Publisher</th><th>Homepage URL</th><th>Created on</th><th>Consent grants</th><th>Enabled for sign-in</th></tr></thead><tbody>';
      keys.forEach(function (k) {
        var a = w.apps[k], d = a.def;
        body += '<tr class="idn-row" data-app="' + esc(k) + '"><td class="idn-nowrap">' + apptile(d.name) + '<span class="idn-blue">' + esc(d.name) + '</span></td><td class="idn-mono">' + esc(d.appId || '') + '</td><td>' + esc(d.publisher || '') + (d.verified ? ' (verified)' : ' <span class="idn-warn">unverified</span>') + '</td><td>' + esc(d.homepage || '') + '</td><td>' + esc(d.created ? F(T(d.created)) : '') + '</td><td>' + a.grants.length + '</td><td>' + (a.disabled ? 'No' : 'Yes') + '</td></tr>';
      });
      body += '</tbody></table></div>';
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home'], ['Enterprise applications']], title: 'Enterprise applications', titleSub: 'All applications', icon: 'apps', menu: appsMenu('all'), cmd: [cb('plus', 'New application'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('download', 'Download (Export)'), cb('info', 'Preview info'), cb('columns', 'Columns'), cb('flask', 'Preview features'), FEEDBACK()], body: body });
    }
    function viewApp() {
      var a = w.apps[ui.app];
      if (!a) { ui.view = 'apps'; viewApps(); return; }
      var d = a.def, tab = ui.appTab || 'overview';
      var userGrants = a.grants.filter(function (g) { return g.user !== '*'; });
      var menu = rmenu([{ k: 'overview', label: 'Overview', icon: 'info' }, { nu: 'Deployment Plan', icon: 'book' }, { nu: 'Diagnose and solve problems', icon: 'wrench' }, { h: 'Manage' }, { k: 'props', label: 'Properties', icon: 'list' }, { nu: 'Owners', icon: 'user' }, { nu: 'Roles and administrators', icon: 'idcard' }, { nu: 'Users and groups', icon: 'group' }, { nu: 'Single sign-on', icon: 'key' }, { nu: 'Provisioning', icon: 'refresh' }, { nu: 'Self-service', icon: 'user' }, { h: 'Security' }, { nav: 'ca', label: 'Conditional Access', icon: 'shield' }, { k: 'perms', label: 'Permissions', icon: 'lock' }, { nu: 'Token encryption', icon: 'lock' }, { h: 'Activity' }, { k: 'signins', label: 'Sign-in logs', icon: 'pulse' }, { nu: 'Usage & insights', icon: 'pulse' }, { nav: 'audit', label: 'Audit logs', icon: 'list' }], tab, 'data-apptab');
      var label = { overview: 'Overview', props: 'Properties', perms: 'Permissions', signins: 'Sign-in logs' }[tab] || 'Overview';
      var cmd = [cb('refresh', 'Refresh', 'data-refresh="1"'), FEEDBACK()];
      var h = '';
      if (tab === 'overview') {
        h += card('Properties', props([['Name', d.name], ['Application ID', d.appId], ['Object ID', uuid('sp' + a.id)], ['Publisher', (d.publisher || '') + (d.verified ? ' (verified)' : ' (unverified)')], ['Created on', d.created ? F(T(d.created)) + ' ' + tzl() : ''], ['Enabled for users to sign-in?', a.disabled ? 'No' : 'Yes'], ['Description', d.description]]));
        h += '<h2 class="idn-h2">Getting Started</h2><div class="idn-tiles"><button type="button" class="idn-tile" data-apptab="props"><span class="idn-tile-i">' + ic('list') + '</span><span class="idn-tile-t"><span>Properties</span><b class="idn-small">Sign-in settings</b></span></button><button type="button" class="idn-tile" data-apptab="perms"><span class="idn-tile-i">' + ic('lock') + '</span><span class="idn-tile-t"><span>Permissions</span><b>' + a.grants.length + ' grants</b></span></button><button type="button" class="idn-tile" data-apptab="signins"><span class="idn-tile-i">' + ic('pulse') + '</span><span class="idn-tile-t"><span>Sign-in logs</span><b>' + w.signIns.filter(function (s) { return s.app === d.name; }).length + '</b></span></button></div>';
      } else if (tab === 'props') {
        cmd = [cb('save', 'Save'), cb('undo', 'Discard'), cb('trash', 'Delete'), FEEDBACK()];
        h += '<div class="idn-form"><div class="idn-frow"><label>Enabled for users to sign-in?</label><div class="idn-seg">' + (a.disabled ? '<button type="button" data-nu="Re-enable application">Yes</button><button type="button" class="on">No</button>' : '<button type="button" class="on">Yes</button>' + actBtn('disableApp', { app: a.id }, 'No')) + '</div></div>' +
          frow('Name', d.name) + frow('Homepage URL', d.homepage) + frow('Reply URL', d.replyUrl) + frow('Application ID', d.appId) + frow('Object ID', uuid('sp' + a.id)) + frow('Publisher', (d.publisher || '') + (d.verified ? ' (verified)' : ' (unverified)')) + frow('Created on', d.created ? F(T(d.created)) + ' ' + tzl() : '') + frow('Description', d.description) + '</div>';
        h += '<p class="idn-muted idn-small">Setting "Enabled for users to sign-in?" to No disables the application for sign-in tenant-wide.</p>';
      } else if (tab === 'perms') {
        var pt = ui.permTab || (userGrants.length ? 'user' : 'admin');
        cmd = [cb('refresh', 'Refresh', 'data-refresh="1"'), cb('ok', 'Grant admin consent for ' + tenantName), cb('list', 'Review permissions')].concat(userGrants.length ? [cbAct('block', 'revokeConsent', { app: a.id, all: '1' }, 'Revoke all user consents')] : []).concat([FEEDBACK()]);
        h += '<p class="idn-muted">Permissions users or admins have granted this application. Delegated permissions let the app act as the signed-in user, including with refresh tokens.</p>';
        h += pivots([['admin', 'Admin consent'], ['user', 'User consent']], pt, 'data-permtab');
        var list = a.grants.filter(function (g) { return pt === 'admin' ? g.user === '*' : g.user !== '*'; });
        h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Granted for</th><th>Permission</th><th>Type</th><th>Granted through</th><th>Granted</th><th></th></tr></thead><tbody>';
        if (!list.length) h += '<tr><td colspan="6" class="idn-muted">No ' + (pt === 'admin' ? 'admin' : 'user') + ' consent grants.</td></tr>';
        list.forEach(function (g) {
          h += '<tr><td>' + (g.user === '*' ? 'All users (admin consent)' : '<button type="button" class="idn-link" data-user="' + esc(g.user) + '">' + esc(upnOf(scn, g.user)) + '</button>') + '</td><td class="idn-mono">' + esc(g.scopes) + '</td><td>Delegated</td><td>' + (g.user === '*' ? 'Admin consent' : 'User consent') + '</td><td>' + esc(g.at ? F(T(g.at)) : '') + '</td><td>' + (g.user === '*' ? '' : actBtn('revokeConsent', { app: a.id, user: g.user }, 'Revoke', true)) + '</td></tr>';
        });
        h += '</tbody></table></div>';
      } else {
        cmd = [cb('download', 'Download'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('columns', 'Columns'), FEEDBACK()];
        var sis = w.signIns.filter(function (s) { return s.app === d.name; });
        h += '<p class="idn-muted idn-small">' + sis.length + ' sign-ins to this application (interactive and non-interactive).</p>' + signinTable(sis, true);
      }
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home'], ['Enterprise applications', 'apps']], title: d.name, titleSub: label, avatar: apptile(d.name).replace('idn-apptile', 'idn-apptile idn-apptile-lg'), sub: 'Enterprise Application', menu: menu, cmd: cmd, body: h });
    }
    function frow(k, v) { return '<div class="idn-frow"><label>' + esc(k) + '</label><input type="text" readonly value="' + esc(v || '') + '"></div>'; }

    function principalText(u) {
      if (!u) return 'All users';
      var inc = u.include === 'all' || !u.include ? 'All users' : u.include.join(', ');
      return inc + (u.exclude && u.exclude.length ? '; excluding ' + u.exclude.join(', ') : '');
    }
    function targetText(p) {
      var parts = [];
      parts.push(p.apps && p.apps !== 'all' ? p.apps.join(', ') : 'All cloud apps');
      if (p.clientApps && p.clientApps !== 'any') parts.push('client apps: ' + p.clientApps.join(', '));
      if (p.platforms && p.platforms !== 'any') parts.push('platforms: ' + p.platforms.join(', '));
      if (p.locations) {
        if (p.locations.include && p.locations.include !== 'any') parts.push('locations: ' + p.locations.include.join(', '));
        if (p.locations.exclude) parts.push('excluding ' + p.locations.exclude.join(', '));
      }
      return parts.join('; ');
    }
    var STATE_TXT = { on: 'On', reportOnly: 'Report-only', off: 'Off' };
    function caMenu(cur) {
      return rmenu([{ k: 'overview', label: 'Overview', icon: 'info' }, { k: 'policies', label: 'Policies', icon: 'list' }, { nu: 'Insights and reporting', icon: 'pulse' }, { nu: 'Diagnose and solve problems', icon: 'wrench' }, { h: 'Manage' }, { k: 'locations', label: 'Named locations', icon: 'globe' }, { nu: 'Custom controls (Preview)', icon: 'list' }, { nu: 'Terms of use', icon: 'book' }, { nu: 'VPN connectivity', icon: 'lock' }, { nu: 'Authentication contexts', icon: 'key' }, { nu: 'Authentication strengths', icon: 'shield' }, { nu: 'Classic policies', icon: 'list' }, { h: 'Monitoring' }, { nav: 'signins', label: 'Sign-in logs', icon: 'pulse' }, { nav: 'audit', label: 'Audit logs', icon: 'list' }], cur, 'data-catab');
    }
    function viewCA() {
      var tab = ui.caTab || 'policies', h = '', cmd;
      var pols = scn.policies || [];
      if (tab === 'overview') {
        cmd = [cb('plus', 'Create new policy'), cb('refresh', 'Refresh', 'data-refresh="1"'), FEEDBACK()];
        var counts = { on: 0, reportOnly: 0, off: 0 };
        pols.forEach(function (p) { counts[p.state] = (counts[p.state] || 0) + 1; });
        var res = { success: 0, failure: 0, notApplied: 0 };
        w.signIns.filter(function (s) { return s.t >= w.clock - DAY; }).forEach(function (s) { var r = E.caStatus(scn, s); res[r] = (res[r] || 0) + 1; });
        h += '<h2 class="idn-h2">Policy summary</h2><div class="idn-tiles">' + tile2('Enabled (On)', counts.on) + tile2('Report-only', counts.reportOnly) + tile2('Off', counts.off) + '</div>';
        h += '<h2 class="idn-h2">Sign-ins in the last 24 hours</h2><div class="idn-tiles">' + tile2('Conditional Access: Success', res.success) + tile2('Conditional Access: Failure', res.failure) + tile2('Not Applied', res.notApplied) + '</div>';
      } else if (tab === 'locations') {
        cmd = [cb('plus', 'Countries location'), cb('plus', 'IP ranges location'), cb('gear', 'Configure multifactor authentication trusted IPs'), cb('refresh', 'Refresh', 'data-refresh="1"'), FEEDBACK()];
        var nl = scn.namedLocations || [];
        h += '<div class="idn-countline">' + nl.length + ' named locations</div><div class="idn-tw"><table class="idn-table"><thead><tr><th>Name</th><th>Location type</th><th>Trusted</th><th>Values</th></tr></thead><tbody>';
        if (!nl.length) h += '<tr><td colspan="4" class="idn-muted">No named locations.</td></tr>';
        nl.forEach(function (l) { h += '<tr><td>' + ic('globe', 'idn-ilead') + esc(l.name) + '</td><td>' + (l.ips ? 'IP ranges' : 'Countries') + '</td><td>' + (l.trusted ? 'Yes' : 'No') + '</td><td class="idn-mono">' + esc((l.ips || l.countries || []).join(', ')) + '</td></tr>'; });
        h += '</tbody></table></div>';
      } else {
        cmd = [cb('plus', 'New policy'), cb('plus', 'New policy from template'), cb('upload', 'Upload policy file'), cb('flask', 'What If'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('flask', 'Preview features'), FEEDBACK()];
        h += '<div class="idn-searchrow"><label class="idn-sbox">' + ic('search') + '<input type="text" placeholder="Search" aria-label="Search policies" data-nu-input="1"></label><button type="button" class="idn-addf" data-nu="Add filter">' + ic('filter') + '<span>Add filter</span></button></div>';
        h += '<div class="idn-countline">' + pols.length + ' out of ' + pols.length + ' policies found</div><div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Policy name</th><th>State</th><th>Alert</th><th>Creation date</th><th>Modified date</th></tr></thead><tbody>';
        pols.forEach(function (p) {
          h += '<tr class="idn-row" data-policy="' + esc(p.id) + '"><td><span class="idn-blue">' + esc(p.name) + '</span></td><td><span class="idn-state idn-state-' + esc(p.state) + '">' + esc(STATE_TXT[p.state] || p.state) + '</span></td><td></td><td>' + esc(p.created || p.modified || '') + '</td><td>' + esc(p.modified || '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
      }
      var label = { overview: 'Overview', policies: 'Policies', locations: 'Named locations' }[tab];
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home']], title: 'Conditional Access', titleSub: label, icon: 'shield', menu: caMenu(tab), cmd: cmd, body: h });
    }
    function tile2(label, n) { return '<div class="idn-tile idn-tile-static"><span class="idn-tile-t"><span>' + esc(label) + '</span><b>' + esc(n) + '</b></span></div>'; }
    function viewPolicy() {
      var p = (scn.policies || []).filter(function (x) { return x.id === ui.policy; })[0];
      if (!p) { ui.view = 'ca'; viewCA(); return; }
      var counts = {};
      w.signIns.filter(function (s) { return s.t >= w.clock - DAY; }).forEach(function (s) {
        E.evalPolicies(scn, s).forEach(function (r) { if (r.id === p.id) counts[r.result] = (counts[r.result] || 0) + 1; });
      });
      var nCond = (p.clientApps && p.clientApps !== 'any' ? 1 : 0) + (p.platforms && p.platforms !== 'any' ? 1 : 0);
      var loc = p.locations ? ((p.locations.include && p.locations.include !== 'any' ? 'Include ' + p.locations.include.join(', ') : 'Any location') + (p.locations.exclude ? '; exclude ' + p.locations.exclude.join(', ') : '')) : 'Any location';
      var nGrant = p.grant && p.grant.block ? 1 : ((p.grant || {}).controls || []).length;
      function sec(label, summary, detail) { return '<div class="idn-pol-sec"><div class="idn-pol-l">' + esc(label) + '</div><div class="idn-pol-v"><span class="idn-blue">' + esc(summary) + '</span>' + (detail ? '<div class="idn-muted idn-small">' + esc(detail) + '</div>' : '') + '</div></div>'; }
      var h = '<div class="idn-grid2 idn-grid-pol"><div class="idn-panel idn-polform">' + (p.description ? '<p class="idn-muted">' + esc(p.description) + '</p>' : '') +
        '<div class="idn-frow"><label>Name *</label><input type="text" readonly value="' + esc(p.name) + '"></div>' +
        '<h3>Assignments</h3>' + sec('Users', p.users && p.users.include && p.users.include !== 'all' ? 'Specific users included' + (p.users.exclude ? ' and specific users excluded' : '') : 'All users included' + (p.users && p.users.exclude && p.users.exclude.length ? ' and specific users excluded' : ''), principalText(p.users)) +
        sec('Target resources', p.apps && p.apps !== 'all' ? p.apps.length + ' resources included' : 'All resources (formerly All cloud apps)', p.apps && p.apps !== 'all' ? p.apps.join(', ') : '') +
        sec('Network', p.locations ? 'Configured' : 'Not configured', loc) +
        sec('Conditions', nCond + ' condition' + (nCond === 1 ? '' : 's') + ' selected', 'Client apps: ' + (p.clientApps && p.clientApps !== 'any' ? p.clientApps.join(', ') : 'Any') + '; Device platforms: ' + (p.platforms && p.platforms !== 'any' ? p.platforms.join(', ') : 'Any')) +
        '<h3>Access controls</h3>' + sec('Grant', nGrant + ' control' + (nGrant === 1 ? '' : 's') + ' selected', grantText(p) + (p.grant && p.grant.op === 'OR' ? ' (require one of the selected controls)' : '')) + sec('Session', '0 controls selected', '') +
        '<div class="idn-enable"><div class="idn-pol-l">Enable policy</div><div class="idn-seg">' + ['reportOnly', 'on', 'off'].map(function (s) { return '<button type="button" data-nu="Change policy state" class="' + (p.state === s ? 'on' : '') + '">' + STATE_TXT[s] + '</button>'; }).join('') + '</div></div>' +
        '<div class="idn-mfoot idn-mfoot-l"><button type="button" class="idn-btn idn-btn-primary" data-nu="Save">Save</button></div><p class="idn-muted idn-small">Last modified ' + esc(p.modified || '') + '</p></div>';
      h += '<div class="idn-panel"><h3>Policy impact, last 24 hours</h3><div class="idn-tw"><table class="idn-table"><thead><tr><th>Result</th><th>Sign-ins</th></tr></thead><tbody>' + (Object.keys(counts).length ? Object.keys(counts).sort().map(function (k) { return '<tr><td>' + caPill(k) + '</td><td>' + counts[k] + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="idn-muted">No sign-ins.</td></tr>') + '</tbody></table></div><p class="idn-muted idn-small">Filter the sign-in logs and open a sign-in\'s Conditional Access or Report-only tab to see why a policy applied.</p></div></div>';
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home'], ['Conditional Access', 'ca'], ['Policies', 'ca']], title: p.name, icon: 'shield', sub: 'Conditional Access policy', cmd: [cb('trash', 'Delete'), cb('upload', 'Download policy file'), cb('flask', 'View policy information'), FEEDBACK()], body: h });
    }

    function riskyUserList() { return Object.keys(w.users).filter(function (k) { var r = w.users[k].def.risk; return r && r.level !== 'none' && exists(r); }); }
    function viewIdp() {
      var tab = ui.idpTab || 'users', h = '', cmd;
      var menu = rmenu([{ k: 'overview', label: 'Overview', icon: 'info' }, { h: 'Report' }, { k: 'users', label: 'Risky users', icon: 'user' }, { nu: 'Risky workload identities', icon: 'apps' }, { k: 'signins', label: 'Risky sign-ins', icon: 'pulse' }, { k: 'detections', label: 'Risk detections', icon: 'warn' }, { h: 'Settings' }, { nu: 'User risk policy', icon: 'shield' }, { nu: 'Sign-in risk policy', icon: 'shield' }, { nu: 'Multifactor authentication registration policy', icon: 'key' }, { nu: 'Settings', icon: 'gear' }, { h: 'Notify' }, { nu: 'Users at risk detected alerts', icon: 'bell' }, { nu: 'Weekly digest', icon: 'bell' }], tab, 'data-idptab');
      var ru = riskyUserList();
      var rs = w.signIns.filter(function (s) { return s.risk && s.risk !== 'none'; });
      if (tab === 'overview') {
        cmd = [cb('refresh', 'Refresh', 'data-refresh="1"'), FEEDBACK()];
        h += '<div class="idn-tiles">' + '<button type="button" class="idn-tile" data-idptab="users"><span class="idn-tile-i idn-tile-bad">' + ic('user') + '</span><span class="idn-tile-t"><span>Users at risk</span><b>' + ru.length + '</b></span></button>' +
          '<button type="button" class="idn-tile" data-idptab="signins"><span class="idn-tile-i">' + ic('pulse') + '</span><span class="idn-tile-t"><span>Risky sign-ins</span><b>' + rs.length + '</b></span></button>' +
          '<button type="button" class="idn-tile" data-idptab="detections"><span class="idn-tile-i">' + ic('warn') + '</span><span class="idn-tile-t"><span>Risk detections</span><b>' + ru.length + '</b></span></button></div>';
      } else if (tab === 'users') {
        cmd = [cb('key', 'Reset password'), cb('bad', 'Confirm user(s) compromised'), cb('ok', 'Confirm user(s) safe'), cb('close', 'Dismiss user(s) risk'), cb('block', 'Block user'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('download', 'Download'), cb('columns', 'Columns'), FEEDBACK()];
        h += '<div class="idn-pills">' + pill('Show dates as', tzSel()) + pill('Risk state', '2 selected') + pill('Date', 'All') + pill('Risk level', 'All') + '<button type="button" class="idn-addf" data-nu="Add filters">' + ic('plus') + '<span>Add filters</span></button></div>';
        h += '<div class="idn-countline">' + ru.length + ' risky user' + (ru.length === 1 ? '' : 's') + '</div><div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th class="idn-chk"><span class="idn-box"></span></th><th>User</th><th>Risk state</th><th>Risk level</th><th>Risk detail</th><th>Risk last updated (' + tzl() + ')</th></tr></thead><tbody>';
        if (!ru.length) h += '<tr><td colspan="6" class="idn-muted">No risky users.</td></tr>';
        ru.forEach(function (k) {
          var r = w.users[k].def.risk;
          h += '<tr class="idn-row" data-riskuser="' + esc(k) + '"><td class="idn-chk"><span class="idn-box"></span></td><td>' + avatar(uname(k), 'idn-av-sm') + '<span class="idn-blue">' + esc(uname(k)) + '</span></td><td>' + esc(riskState(r.state)) + '</td><td>' + riskPill(r.level) + '</td><td>' + esc(r.detail || '') + '</td><td class="idn-nowrap">' + esc(r.at ? F(T(r.at)) : '') + '</td></tr>';
        });
        h += '</tbody></table></div>';
      } else if (tab === 'signins') {
        cmd = [cb('bad', 'Confirm sign-in(s) compromised'), cb('ok', 'Confirm sign-in(s) safe'), cb('refresh', 'Refresh', 'data-refresh="1"'), cb('download', 'Download'), cb('columns', 'Columns'), FEEDBACK()];
        h += '<div class="idn-pills">' + pill('Show dates as', tzSel()) + pill('Date', 'All available') + pill('Risk state', 'At risk') + '<button type="button" class="idn-addf" data-nu="Add filters">' + ic('plus') + '<span>Add filters</span></button></div>';
        h += '<div class="idn-countline">' + rs.length + ' risky sign-in' + (rs.length === 1 ? '' : 's') + '</div><div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Date (' + tzl() + ')</th><th>User</th><th>Application</th><th>IP address</th><th>Location</th><th>Risk state</th><th>Risk level (aggregate)</th><th>Status</th><th>Conditional Access</th></tr></thead><tbody>';
        if (!rs.length) h += '<tr><td colspan="9" class="idn-muted">No risky sign-ins.</td></tr>';
        rs.slice(0, 300).forEach(function (s) {
          h += '<tr class="idn-row" data-signin="' + esc(s.id) + '"><td class="idn-nowrap">' + esc(F(s.t)) + '</td><td>' + esc(uname(s.user)) + '</td><td>' + esc(s.app) + '</td><td class="idn-mono">' + esc(s.ip) + '</td><td>' + esc([s.city, s.country].filter(Boolean).join(', ')) + '</td><td>At risk</td><td>' + riskPill(s.risk) + '</td><td>' + statusPill(s.rt) + '</td><td>' + caPill(E.caStatus(scn, s)) + '</td></tr>';
        });
        h += '</tbody></table></div>';
      } else {
        cmd = [cb('refresh', 'Refresh', 'data-refresh="1"'), cb('download', 'Download'), cb('columns', 'Columns'), FEEDBACK()];
        h += '<div class="idn-pills">' + pill('Show dates as', tzSel()) + pill('Detection time', 'All') + '<button type="button" class="idn-addf" data-nu="Add filters">' + ic('plus') + '<span>Add filters</span></button></div>';
        h += '<div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Detection time (' + tzl() + ')</th><th>User</th><th>IP address</th><th>Location</th><th>Detection type</th><th>Risk state</th><th>Risk level</th><th>Detection timing</th></tr></thead><tbody>';
        if (!ru.length) h += '<tr><td colspan="8" class="idn-muted">No risk detections.</td></tr>';
        ru.forEach(function (k) {
          var r = w.users[k].def.risk, rt = T(r.at || 0);
          var near = w.signIns.filter(function (s) { return s.user === k && s.risk && s.risk !== 'none' && s.t <= rt && s.t >= rt - 6 * HOUR; }).sort(function (a, b) { return b.t - a.t; })[0];
          h += '<tr class="idn-row" data-riskuser="' + esc(k) + '"><td class="idn-nowrap">' + esc(r.at ? F(rt) : '') + '</td><td>' + esc(uname(k)) + '</td><td class="idn-mono">' + esc(near ? near.ip : '') + '</td><td>' + esc(near ? [near.city, near.country].filter(Boolean).join(', ') : '') + '</td><td>' + esc(r.detail || 'User risk') + '</td><td>' + esc(riskState(r.state)) + '</td><td>' + riskPill(r.level) + '</td><td>Offline</td></tr>';
        });
        h += '</tbody></table></div>';
      }
      var label = { overview: 'Overview', users: 'Risky users', signins: 'Risky sign-ins', detections: 'Risk detections' }[tab];
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home']], title: 'Identity Protection', titleSub: label, icon: 'shield', menu: menu, cmd: cmd, body: h });
    }
    function riskDrawer(k) {
      var u = w.users[k];
      if (!u || !u.def.risk) return;
      var r = u.def.risk, d = u.def;
      var rs = w.signIns.filter(function (s) { return s.user === k && s.risk && s.risk !== 'none'; });
      var h = '<div class="idn-dhead"><h2>' + esc(d.name || k) + '</h2><button type="button" class="idn-tb2" data-close="1" title="Close" aria-label="Close">' + ic('close') + '</button></div>';
      h += '<div class="idn-cmdbar idn-cmdbar-d">' + cb('key', 'Reset password') + cb('bad', 'Confirm user compromised') + cb('ok', 'Confirm user safe') + cb('close', 'Dismiss user risk') + cb('block', 'Block user') + '</div>';
      h += '<div class="idn-tabs idn-tabs-d"><button type="button" class="on">Basic info</button><button type="button" data-nu="Recent risky sign-ins">Recent risky sign-ins</button><button type="button" data-nu="Detections not linked to a sign-in">Detections not linked to a sign-in</button><button type="button" data-nu="Risk history">Risk history</button></div><div class="idn-dbody">';
      h += props([['User', d.name || k], ['Roles', (d.roles || []).join(', ') || 'User'], ['Username', upnOf(scn, k)], ['User ID', uuid('obj' + k)], ['Risk state', riskState(r.state)], ['Risk level', cap(r.level)], ['Risk detail', r.detail || ''], ['Risk last updated', r.at ? F(T(r.at)) + ' ' + tzl() : ''], ['Office location', d.office], ['Department', d.dept]]);
      h += '<h4>Risky sign-ins (' + rs.length + ')</h4><div class="idn-tw"><table class="idn-table idn-click"><thead><tr><th>Date</th><th>IP address</th><th>Location</th><th>Risk level</th></tr></thead><tbody>' + (rs.length ? rs.slice(0, 20).map(function (s) { return '<tr class="idn-row" data-signin="' + esc(s.id) + '"><td class="idn-nowrap">' + esc(F(s.t)) + '</td><td class="idn-mono">' + esc(s.ip) + '</td><td>' + esc([s.city, s.country].filter(Boolean).join(', ')) + '</td><td>' + riskPill(s.risk) + '</td></tr>'; }).join('') : '<tr><td colspan="4" class="idn-muted">None.</td></tr>') + '</tbody></table></div>';
      h += '<div class="idn-dfoot"><button type="button" class="idn-btn idn-btn-sm" data-user="' + esc(k) + '">Open user</button></div></div>';
      var dr = $('idn-drawer'); dr.innerHTML = h; dr.hidden = false;
      dr.setAttribute('data-kind', 'risk'); dr.setAttribute('data-id', k);
    }

    function viewActions() {
      var h = '<p class="idn-muted">Every response action in this scenario, in scenario time, with its result. These are also recorded for your instructor. This page is part of the training simulation, not the real admin center.</p>';
      h += '<div class="idn-tw"><table class="idn-table"><thead><tr><th>Time (' + tzl() + ')</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>';
      if (!w.taken.length) h += '<tr><td colspan="4" class="idn-muted">No actions yet.</td></tr>';
      w.taken.forEach(function (x) { h += '<tr><td class="idn-nowrap">' + esc(F(x.t)) + '</td><td>' + esc(x.label) + '</td><td>' + esc(x.target ? (w.users[x.target] ? upnOf(scn, x.target) : (w.apps[x.target] ? w.apps[x.target].def.name : x.target)) : '') + '</td><td>' + (x.ok ? '' : '<span class="idn-warn">No change.</span> ') + esc(x.msg) + '</td></tr>'; });
      h += '</tbody></table></div>';
      mainEl.innerHTML = blade({ crumbs: [['Home', 'home']], title: 'Actions taken', icon: 'list', sub: 'Training scenario', cmd: [cb('refresh', 'Restart scenario', 'data-restart="1"', ' idn-cb-danger')], body: h });
    }

    var CONFIRM = {
      revoke: function (a) { return ['Revoke all sessions for ' + uname(a.user) + '?', 'Invalidates every refresh token and browser session cookie issued to this user until now, in every app. Stolen cookies and tokens stop working at their next use. The user must sign in again.']; },
      reset: function (a) { return ['Reset password for ' + uname(a.user) + '?', 'Issues a temporary password and forces a change at next sign-in. Anyone who stole the old password can no longer use it. A reset alone does not end sessions or tokens that already exist.']; },
      mfaReregister: function (a) { return ['Require re-register multifactor authentication for ' + uname(a.user) + '?', 'Deletes every registered authentication method. The next sign-in with a correct password must register a new method, so do this only when the password is safe.']; },
      deleteMethod: function (a) { var u = w.users[a.user], m = u && u.methods.filter(function (x) { return x.id === a.method; })[0]; return ['Delete this authentication method?', (m ? m.type + (m.detail ? ' (' + m.detail + ')' : '') + ', registered ' + F(T(m.at)) + ' ' + tzl() + '. ' : '') + 'It can no longer be used to complete MFA for ' + uname(a.user) + '.']; },
      block: function (a) { return ['Block sign-in for ' + uname(a.user) + '?', 'Sets Account enabled to No. New sign-ins and token refreshes fail. Access tokens already issued can keep working until they expire (up to about an hour). The user cannot work until you allow sign-in again.']; },
      unblock: function (a) { return ['Allow sign-in for ' + uname(a.user) + '?', 'The account can sign in again.']; },
      disable: function (a) { return ['Disable ' + uname(a.user) + ' in Active Directory?', 'The account is disabled in ' + (scn.adDomain || 'corp.kestrelmfg.example') + ' (on-premises logons stop now). The cloud directory picks up the change at the next directory sync, every ' + (scn.syncMinutes || 30) + ' minutes.']; },
      removeRule: function (a) { var u = w.users[a.user], r = u && u.rules.filter(function (x) { return x.id === a.rule; })[0]; return ['Remove inbox rule "' + (r ? r.name : '') + '"?', 'Deletes the rule from ' + uname(a.user) + '\'s mailbox. Messages it already moved stay where they are. If the attacker still has access, they can create it again.']; },
      removeForwarding: function (a) { return ['Remove mailbox forwarding for ' + uname(a.user) + '?', 'Clears the forwarding address. Copies already forwarded are not recalled.']; },
      revokeConsent: function (a) { var ap = w.apps[a.app]; return ['Revoke consent for ' + (ap ? ap.def.name : 'this app') + (a.user ? ' for ' + uname(a.user) : ' for all users') + '?', 'Removes the delegated permission grant. The app can no longer obtain tokens with it, even with a refresh token.']; },
      disableApp: function (a) { var ap = w.apps[a.app]; return ['Disable ' + (ap ? ap.def.name : 'this app') + ' for sign-in?', 'Sets "Enabled for users to sign-in?" to No. No user in the tenant can sign in to or obtain tokens for this application until it is re-enabled.']; }
    };

    function confirmAction(a) {
      var c = (CONFIRM[a.type] || function () { return ['Confirm action', '']; })(a);
      var m = $('idn-modal');
      m.innerHTML = '<div class="idn-mbox" role="dialog" aria-modal="true"><h3>' + esc(c[0]) + '</h3><p>' + esc(c[1]) + '</p><p class="idn-muted idn-small">Takes about ' + ((E.actionInfo[a.type] || {}).min || 1) + ' minute(s) of scenario time.</p><div class="idn-mfoot"><button type="button" class="idn-btn idn-btn-primary" data-mok="1">Yes</button> <button type="button" class="idn-btn" data-mcancel="1">No</button></div></div>';
      m.hidden = false;
      m._action = a;
      var ok = m.querySelector('[data-mok]');
      if (ok) ok.focus();
    }
    function runAction(a) {
      var m = $('idn-modal');
      m.innerHTML = '<div class="idn-mbox"><p><span class="idn-spin"></span> Working...</p></div>';
      setTimeout(function () {
        m.hidden = true;
        st.actions.push(a);
        S.saveState();
        var before = w.taken.length;
        rebuild();
        var res = w.taken.slice(before).filter(function (x) { return x.type === a.type; }).pop() || w.taken[w.taken.length - 1];
        S.log(TOOL, (E.actionInfo[a.type] || {}).label || a.type, [scnId, a.user || '', a.app || '', a.rule || a.method || '', res ? (res.ok ? 'ok' : 'no change') : '', fmt(w.clock)].filter(Boolean).join(' | '));
        draw();
        toast(res ? res.msg : 'Done.', res && !res.ok);
      }, 700);
    }
    function toast(msg, warn) {
      var t = $('idn-toast');
      t.className = 'idn-toast' + (warn ? ' idn-toast-warn' : '');
      t.innerHTML = '<span class="idn-toast-i">' + ic(warn ? 'warn' : 'ok') + '</span><span>' + esc(msg) + '</span>';
      t.hidden = false;
      clearTimeout(t._h);
      t._h = setTimeout(function () { t.hidden = true; }, 6000);
    }
    function closeDrawer() { var d = $('idn-drawer'); d.hidden = true; d.innerHTML = ''; d.removeAttribute('data-kind'); ui.sel = null; var r = host.querySelector('.idn-sel'); if (r) r.classList.remove('idn-sel'); }
    function closePops() { Array.prototype.forEach.call(host.querySelectorAll('.idn-pop'), function (p) { p.hidden = true; }); }
    function placePop(btn, pop) {
      var r = btn.getBoundingClientRect();
      pop.style.left = '0px'; pop.style.top = '0px'; pop.hidden = false;
      var pw = pop.offsetWidth, ph = pop.offsetHeight, vw = window.innerWidth, vh = window.innerHeight;
      var left = r.left; if (left + pw > vw - 8) left = Math.max(8, r.right - pw);
      var top = r.bottom + 4; if (top + ph > vh - 8 && r.top - ph - 4 > 8) top = r.top - ph - 4;
      pop.style.left = left + 'px'; pop.style.top = top + 'px';
    }
    function onWinScroll(e) { if (!host.isConnected) { window.removeEventListener('scroll', onWinScroll, true); return; } if (e.target && e.target.closest && e.target.closest('.idn-pop')) return; closePops(); }
    window.addEventListener('scroll', onWinScroll, true);
    function go(view, extra) {
      ui.view = view; ui.page = 0; ui.navOpen = false;
      if (extra) for (var k in extra) ui[k] = extra[k];
      closeDrawer();
      draw();
      mainEl.scrollTop = 0;
    }
    function globalSearch(q) {
      q = String(q || '').trim().toLowerCase();
      if (!q) return;
      var u = (scn.users || []).filter(function (x) { return (x.name + ' ' + upnOf(scn, x.id)).toLowerCase().indexOf(q) >= 0; })[0];
      var pages = [['sign-in', 'signins'], ['signin', 'signins'], ['audit', 'audit'], ['conditional', 'ca'], ['enterprise', 'apps'], ['application', 'apps'], ['risk', 'idp'], ['identity protection', 'idp'], ['users', 'users'], ['overview', 'home']];
      var pg = pages.filter(function (p) { return q.indexOf(p[0]) >= 0 || p[0].indexOf(q) === 0; })[0];
      if (pg) { go(pg[1]); return; }
      if (u) { S.log(TOOL, 'open user', u.id); go('user', { user: u.id, userTab: 'overview' }); return; }
      var ap = Object.keys(w.apps).filter(function (k) { return w.apps[k].def.name.toLowerCase().indexOf(q) >= 0; })[0];
      if (ap) { go('app', { app: ap, appTab: 'overview' }); return; }
      notUsed(host, 'No results for "' + q + '". Search');
    }

    host.addEventListener('click', function (e) {
      var t = e.target.closest ? e.target.closest('button, tr, a') : null;
      if (!t || !host.contains(t)) { closePops(); return; }
      var ds = t.dataset || {};
      if (ds.dd) { var pop = t.parentNode.querySelector('.idn-pop'); var was = pop && !pop.hidden; closePops(); if (pop && !was) placePop(t, pop); return; }
      closePops();
      if (ds.nu) { notUsed(host, ds.nu); return; }
      if (ds.navtoggle) { ui.navOpen = !ui.navOpen; root.classList.toggle('idn-navopen', ui.navOpen); return; }
      if (ds.navgrp) { ui.navx[ds.navgrp] = !ui.navx[ds.navgrp]; drawNav(); return; }
      if (ds.mcancel) { $('idn-modal').hidden = true; return; }
      if (ds.editprops) {
        var eu = w.users[ds.editprops], em = $('idn-modal');
        if (!eu) return;
        em.innerHTML = '<div class="idn-mbox idn-props" role="dialog" aria-modal="true"><h3>Edit properties: ' + esc(uname(ds.editprops)) + '</h3>' +
          '<div class="idn-tabs"><button type="button" class="idn-tab" data-nu="Identity">Identity</button><button type="button" class="idn-tab" data-nu="Contact Information">Contact Information</button><button type="button" class="on" data-x="1">Settings</button><button type="button" class="idn-tab" data-nu="On-premises">On-premises</button></div>' +
          '<p><label class="idn-chkrow"><input type="checkbox" id="idn-acct-enabled"' + (eu.enabled ? ' checked' : '') + (eu.disabledVia === 'ad' ? ' disabled' : '') + '> <b>Account enabled</b></label></p>' +
          '<p class="idn-muted idn-small">' + (eu.disabledVia === 'ad' ? 'This account is disabled in on-premises Active Directory; change it there.' : 'Clear this box to block the user from signing in. New sign-ins and token refreshes fail.') + '</p>' +
          '<p class="idn-small">Usage location <span class="idn-muted">United States</span></p>' +
          '<div class="idn-mfoot"><button type="button" class="idn-btn idn-btn-primary" data-propsave="' + esc(ds.editprops) + '">Save</button> <button type="button" class="idn-btn" data-mcancel="1">Cancel</button></div></div>';
        em.hidden = false; return;
      }
      if (ds.propsave) {
        var pu = w.users[ds.propsave], box = $('idn-acct-enabled');
        if (!pu || !box || box.disabled || box.checked === pu.enabled) { $('idn-modal').hidden = true; if (pu && box && !box.disabled) toast('No changes to save.'); return; }
        runAction({ type: box.checked ? 'unblock' : 'block', user: ds.propsave }); return;
      }
      if (ds.mok) { var act = $('idn-modal')._action; if (act) runAction(act); return; }
      if (ds.close) { closeDrawer(); return; }
      if (ds.wait) { runWait(Number(ds.wait)); return; }
      if (ds.refresh) { var dk = $('idn-drawer').getAttribute('data-kind'); draw(); if (dk) closeDrawer(); toast('Refreshed. Logs show events up to ' + F(w.clock, true) + ' ' + tzl() + '.'); return; }
      if (ds.restart) {
        var m = $('idn-modal');
        m.innerHTML = '<div class="idn-mbox"><h3>Restart this scenario?</h3><p>Clears every action you took and resets the clock to the start.</p><div class="idn-mfoot"><button type="button" class="idn-btn idn-btn-danger" data-mrestart="1">Restart</button> <button type="button" class="idn-btn" data-mcancel="1">Cancel</button></div></div>';
        m.hidden = false; return;
      }
      if (ds.mrestart) { st.actions = []; S.saveState(); S.log(TOOL, 'restart scenario', scnId); rebuild(); $('idn-modal').hidden = true; go('home'); return; }
      if (ds.act) {
        var a = { type: ds.act };
        if (ds.user) a.user = ds.user;
        if (ds.app) a.app = ds.app;
        if (ds.rule) a.rule = ds.rule;
        if (ds.method) a.method = ds.method;
        confirmAction(a); return;
      }
      if (ds.nav) { go(ds.nav); return; }
      if (ds.x) return;
      if (ds.utab) { ui.userTab = ds.utab; ui.page = 0; closeDrawer(); draw(); mainEl.scrollTop = 0; return; }
      if (ds.catab) { ui.caTab = ds.catab; if (ui.view !== 'ca') ui.view = 'ca'; closeDrawer(); draw(); return; }
      if (ds.idptab) { ui.idpTab = ds.idptab; closeDrawer(); draw(); return; }
      if (ds.apptab) { ui.appTab = ds.apptab; ui.page = 0; closeDrawer(); draw(); return; }
      if (ds.permtab) { ui.permTab = ds.permtab; draw(); return; }
      if (ds.stab) { ui.sf.tab = ds.stab; ui.page = 0; closeDrawer(); viewSignins(); return; }
      if (ds.atab) { ui.af = { tab: ds.atab, range: 'all' }; ui.afShow = {}; closeDrawer(); viewAudit(); return; }
      if (ds.dtab) { ui.dtab = ds.dtab; var d = $('idn-drawer'); signinDrawer(d.getAttribute('data-id')); return; }
      if (ds.adtab) { ui.adtab = ds.adtab; auditDrawer($('idn-drawer').getAttribute('data-id')); return; }
      if (ds.page != null && ds.page !== '') { ui.page = Number(ds.page); if (ui.view === 'signins') drawSigninResults(); else draw(); return; }
      if (ds.sfpick) { ui.sfShow[ds.sfpick] = 1; viewSignins(); var fi = host.querySelector('[data-sf="' + ds.sfpick + '"]'); if (fi) fi.focus(); return; }
      if (ds.sfrm) { delete ui.sf[ds.sfrm]; delete ui.sfShow[ds.sfrm]; ui.page = 0; viewSignins(); return; }
      if (ds.afpick) { ui.afShow[ds.afpick] = 1; viewAudit(); var ai = host.querySelector('[data-af="' + ds.afpick + '"]'); if (ai) ai.focus(); return; }
      if (ds.afrm) { delete ui.af[ds.afrm]; delete ui.afShow[ds.afrm]; viewAudit(); return; }
      if (ds.sfclear) { ui.sf = { range: '24h', tab: ui.sf.tab }; ui.sfShow = {}; ui.page = 0; viewSignins(); return; }
      if (ds.afclear) { ui.af = { tab: ui.af.tab, range: 'all' }; ui.afShow = {}; viewAudit(); return; }
      if (ds.pivotIp) { ui.sf = { range: '7d', tab: 'interactive', ip: ds.pivotIp }; S.log(TOOL, 'pivot sign-ins by IP', ds.pivotIp); go('signins'); return; }
      if (ds.signin) { ui.dtab = ui.dtab || 'basic'; var prev = host.querySelector('.idn-sel'); if (prev) prev.classList.remove('idn-sel'); if (t.tagName === 'TR') t.classList.add('idn-sel'); signinDrawer(ds.signin); return; }
      if (ds.audit) { ui.adtab = 'activity'; auditDrawer(ds.audit); return; }
      if (ds.riskuser) { riskDrawer(ds.riskuser); return; }
      if (ds.user) { S.log(TOOL, 'open user', ds.user); go('user', { user: ds.user, userTab: 'overview' }); return; }
      if (ds.app) { go('app', { app: ds.app, appTab: 'overview', permTab: '' }); return; }
      if (ds.policy) { go('policy', { policy: ds.policy }); return; }
    });
    function runWait(min) {
      st.actions.push({ type: 'wait', minutes: min });
      S.saveState();
      rebuild();
      S.log(TOOL, 'advance clock', scnId + ' +' + min + ' min to ' + fmt(w.clock));
      closeDrawer();
      draw();
      toast('Scenario time is now ' + F(w.clock, true) + ' ' + tzl() + '.');
    }
    host.addEventListener('change', function (e) {
      var t = e.target, ds = t.dataset || {};
      if (ds.tzsel) { ui.tz = t.value; closeDrawer(); draw(); return; }
      if (t.id === 'idn-uq') { ui.uq = t.value; viewUsers(); return; }
      if (t.id === 'idn-aq') { ui.aq = t.value; viewApps(); return; }
      if (ds.sf) {
        ui.sf[ds.sf] = t.value; ui.page = 0;
        S.log(TOOL, 'filter sign-ins', Object.keys(ui.sf).filter(function (k) { return ui.sf[k]; }).map(function (k) { return k + '=' + ui.sf[k]; }).join(' '));
        if (ds.sf === 'range') viewSignins(); else drawSigninResults();
        return;
      }
      if (ds.af) {
        ui.af[ds.af] = t.value;
        S.log(TOOL, 'filter audit', Object.keys(ui.af).filter(function (k) { return ui.af[k]; }).map(function (k) { return k + '=' + ui.af[k]; }).join(' '));
        if (ds.af === 'range') viewAudit(); else drawAuditResults();
      }
    });
    host.addEventListener('input', function (e) {
      var t = e.target;
      if (!t.getAttribute || !t.getAttribute('data-nu-input')) return;
      var q = t.value.toLowerCase().trim(), nav = t.closest('.idn-rmenu');
      var items = nav ? nav.querySelectorAll('.idn-ri') : (t.closest('.idn-bcontent') || host).querySelectorAll('tr.idn-row');
      Array.prototype.forEach.call(items, function (el) { el.style.display = !q || el.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none'; });
    });
    host.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { closePops(); if (!$('idn-modal').hidden) $('idn-modal').hidden = true; else closeDrawer(); }
      if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
        if (e.target.id === 'idn-gs') { globalSearch(e.target.value); e.target.value = ''; }
        else if (e.target.id === 'idn-ts') { globalSearch(e.target.value); }
        e.target.blur();
      }
    });
    draw();
  }

  S.register({ id: TOOL, name: 'Kestrel Identity Admin', category: 'Identity and cloud', description: 'Identity admin center: users, sign-in and audit logs, Identity Protection, enterprise apps, Conditional Access, and response actions such as revoking sessions.', render: render });
})();
