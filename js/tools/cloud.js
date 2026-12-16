(function () {
  var TOOL = 'cloud';
  var MIN = 60000, HOUR = 3600000, DAY = 86400000;
  var E = {};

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
  function b32(seed, n) {
    var a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', out = '', h = hash(seed);
    for (var i = 0; i < n; i++) { h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0; h = (h + 0x9e3779b9 + i) >>> 0; out += a[h % 32]; }
    return out;
  }
  function uuid(seed) { var h = hex(seed, 32); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-' + '89ab'[hash(seed + 'v') % 4] + h.slice(17, 20) + '-' + h.slice(20, 32); }
  E.iso = iso; E.T = T;

  E.actionInfo = {
    deactivateKey: { label: 'Deactivate access key', min: 1 },
    activateKey: { label: 'Activate access key', min: 1 },
    deleteKey: { label: 'Delete access key', min: 1 },
    detachPolicy: { label: 'Detach policy', min: 1 },
    attachDenyAll: { label: 'Attach AWSDenyAll', min: 1 },
    deleteLoginProfile: { label: 'Delete login profile', min: 1 },
    stopInstance: { label: 'Stop instance', min: 1 },
    terminateInstance: { label: 'Terminate instance', min: 1 },
    disableTermProtection: { label: 'Disable termination protection', min: 1 },
    blockPublicAccess: { label: 'Block public access', min: 1 },
    startLogging: { label: 'Start logging', min: 1 },
    wait: { label: 'Wait', min: 0 }
  };

  function glob(p, s) {
    p = String(p).toLowerCase(); s = String(s).toLowerCase();
    if (p === '*') return true;
    var re = new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
    return re.test(s);
  }
  function arr(x) { return x == null ? [] : Array.isArray(x) ? x : [x]; }
  var ACTION_MAP = { 's3:ListObjects': 's3:ListBucket', 's3:ListObjectsV2': 's3:ListBucket', 's3:ListBuckets': 's3:ListAllMyBuckets', 'monitoring:GetMetricData': 'cloudwatch:GetMetricData' };
  E.iamAction = function (source, name) {
    var a = String(source).replace('.amazonaws.com', '') + ':' + name;
    return ACTION_MAP[a] || a;
  };
  E.policyDoc = function (scn, arn) {
    var p = (scn.iam.policies || []).filter(function (x) { return x.arn === arn; })[0];
    return p ? p.doc : null;
  };
  E.authorize = function (scn, iamState, userName, action, resource) {
    if (/^sts:GetCallerIdentity$/i.test(action)) return { allowed: true };
    var u = iamState.users[userName];
    if (!u) return { allowed: false, reason: 'implicit' };
    var docs = [];
    u.policies.forEach(function (arn) { var d = E.policyDoc(scn, arn); if (d) docs.push(d); });
    (u.inline || []).forEach(function (p) { docs.push(p.doc); });
    u.groups.forEach(function (g) { var gr = iamState.groups[g]; if (gr) gr.policies.forEach(function (arn) { var d = E.policyDoc(scn, arn); if (d) docs.push(d); }); });
    var allow = false, deny = false;
    docs.forEach(function (d) {
      arr(d.Statement).forEach(function (st) {
        var am = arr(st.Action).some(function (a) { return glob(a, action); });
        if (!am) return;
        var res = arr(st.Resource).map(function (r) { return String(r).replace('${aws:username}', userName); });
        var rm = !resource || res.some(function (r) { return glob(r, resource); });
        if (!rm) return;
        if (st.Effect === 'Deny') deny = true; else if (st.Effect === 'Allow') allow = true;
      });
    });
    if (deny) return { allowed: false, reason: 'explicit' };
    return allow ? { allowed: true } : { allowed: false, reason: 'implicit' };
  };

  function regionOfIam() { return 'us-east-1'; }

  E.build = function (scn, actions) {
    actions = actions || [];
    var now = T(scn.now), end = T(scn.end || iso(now + 6 * HOUR)), acct = scn.account;
    var iam = { users: {}, groups: {}, roles: {} };
    (scn.iam.users || []).forEach(function (u) {
      iam.users[u.name] = { name: u.name, def: u, id: u.id, created: u.created, groups: (u.groups || []).slice(), policies: (u.policies || []).slice(), inline: clone(u.inline || []), console: clone(u.console || null), keys: clone(u.keys || []), mfa: clone(u.mfa || []), createdBy: u.createdBy || '' };
    });
    (scn.iam.groups || []).forEach(function (g) { iam.groups[g.name] = { name: g.name, def: g, policies: (g.policies || []).slice() }; });
    var buckets = {};
    (scn.s3 || []).forEach(function (b) { buckets[b.name] = clone(b); });
    var inst = {};
    (scn.ec2 || []).forEach(function (i) { var x = clone(i); x.history = [[T(i.launched), i.state || 'running']]; inst[i.id] = x; });
    var trails = {};
    (scn.trails || []).forEach(function (t) { trails[t.name] = clone(t); });
    var A = scn.attacker || { schedule: [] };
    var consoleSessions = {};
    var newCreds = [];
    var records = [], taken = [], gen = 0;
    var items = [];
    var keyOwner = {};
    Object.keys(iam.users).forEach(function (n) { iam.users[n].keys.forEach(function (k) { keyOwner[k.id] = n; }); });

    (scn.records || []).forEach(function (r, i) {
      var t = T(r.eventTime);
      if (t <= now) records.push(r);
      else items.push({ t: t, rank: 1, seq: i, kind: 'base', r: r });
    });
    (A.schedule || []).forEach(function (s, si) {
      var times = [];
      if (s.times) times = s.times.map(T);
      if (s.every) { for (var t = T(s.from), k = 0; t <= T(s.until); t += s.every * MIN, k++) times.push(t + ((hash(si + ':' + k) % 120) - 60) * 1000); }
      times.forEach(function (t, i) { if (t > now && t <= end) items.push({ t: t, rank: 2, seq: si * 1000 + i, kind: 'att', s: s }); });
    });
    var clock = now;
    actions.forEach(function (a, i) {
      var d = a.type === 'wait' ? (Number(a.minutes) || 15) : ((E.actionInfo[a.type] || {}).min || 1);
      clock = Math.min(end, clock + d * MIN);
      items.push({ t: clock, rank: 0, seq: i, kind: 'act', a: a });
    });
    items.sort(function (x, y) { return x.t - y.t || x.rank - y.rank || x.seq - y.seq; });

    var R = scn.responder || {};
    var responderId = {
      type: 'AssumedRole', principalId: (R.roleId || 'AROA4KSTSOC7RESP2QWE') + ':' + (R.session || 'adm_soc'),
      arn: 'arn:aws:sts::' + acct + ':assumed-role/' + (R.role || 'kestrel-soc-responder') + '/' + (R.session || 'adm_soc'), accountId: acct, accessKeyId: R.key || 'ASIA4KSTX9SOCR7Q2LMB',
      sessionContext: { sessionIssuer: { type: 'Role', principalId: R.roleId || 'AROA4KSTSOC7RESP2QWE', arn: 'arn:aws:iam::' + acct + ':role/' + (R.role || 'kestrel-soc-responder'), accountId: acct, userName: R.role || 'kestrel-soc-responder' }, attributes: { creationDate: scn.now, mfaAuthenticated: 'true' } }
    };
    function dataLogging(t) { return Object.keys(trails).some(function (k) { var tr = trails[k]; return tr.dataEvents && tr.dataEvents.length && trailOn(tr, t); }); }
    function trailOn(tr, t) { return tr.logging !== false; }
    function rec(o) {
      var mgmt = o.mgmt !== false;
      if (!mgmt && !dataLogging(o.t)) return null;
      var r = {
        eventVersion: mgmt ? '1.09' : '1.10', userIdentity: o.ident, eventTime: iso(o.t), eventSource: o.source, eventName: o.name,
        awsRegion: o.region || scn.homeRegion || 'us-east-2', sourceIPAddress: o.ip, userAgent: o.ua
      };
      if (o.err) { r.errorCode = o.err; r.errorMessage = o.errMsg || ''; }
      r.requestParameters = o.req === undefined ? null : o.req;
      r.responseElements = o.resp === undefined ? null : o.resp;
      if (o.add) r.additionalEventData = o.add;
      r.requestID = uuid('req' + gen + o.t + o.name);
      r.eventID = uuid('evt' + gen + o.t + o.name);
      r.readOnly = !!o.ro;
      if (o.resources) r.resources = o.resources;
      r.eventType = o.type || 'AwsApiCall';
      r.managementEvent = mgmt;
      r.recipientAccountId = acct;
      r.eventCategory = mgmt ? 'Management' : 'Data';
      r._gen = 1;
      gen++;
      records.push(r);
      return r;
    }
    function userIdent(userName, keyId) {
      var u = iam.users[userName];
      var id = { type: 'IAMUser', principalId: u ? u.id : '', arn: 'arn:aws:iam::' + acct + ':user/' + userName, accountId: acct };
      if (keyId) id.accessKeyId = keyId;
      id.userName = userName;
      return id;
    }
    function keyState(keyId) {
      var owner = keyOwner[keyId];
      var u = owner && iam.users[owner];
      var k = u && u.keys.filter(function (x) { return x.id === keyId; })[0];
      if (!u || !k || k.deleted) return { ok: false, owner: owner, why: 'deleted' };
      if (k.status !== 'Active') return { ok: false, owner: owner, why: 'inactive' };
      return { ok: true, owner: owner, key: k };
    }
    function invalidKey(t, keyId, ip, ua, region) {
      var ks = keyState(keyId);
      var ident = ks.why === 'deleted' ? { type: 'IAMUser', accountId: acct, accessKeyId: keyId } : userIdent(ks.owner, keyId);
      rec({ t: t, source: 'sts.amazonaws.com', name: 'GetCallerIdentity', region: region || 'us-east-1', ip: ip, ua: ua, ident: ident, ro: true, err: 'InvalidClientTokenId', errMsg: 'The security token included in the request is invalid.' });
    }
    function denyMsg(userName, action, resource, explicit) {
      return 'User: arn:aws:iam::' + acct + ':user/' + userName + ' is not authorized to perform: ' + action + ' on resource: ' + (resource || '*') + (explicit ? ' with an explicit deny in an identity-based policy' : ' because no identity-based policy allows the ' + action + ' action');
    }
    function attackerInstances(region, states) {
      return Object.keys(inst).map(function (k) { return inst[k]; }).filter(function (i) { return i.attacker && i.region === region && (!states || states.indexOf(i.state) >= 0); });
    }
    function setState(i, t, s) { i.state = s; i.history.push([t, s]); }

    function apiCall(t, cred, ip, ua, step) {
      var who = cred.user, ident = cred.ident;
      var region = step.r || (step.s === 'iam' || step.s === 'sts' ? 'us-east-1' : scn.homeRegion || 'us-east-2');
      var source = step.s + '.amazonaws.com', name = step.n;
      var action = E.iamAction(source, name);
      var o = { t: t, source: source, name: name, region: region, ip: ip, ua: step.ua || ua, ident: ident, ro: /^(Get|List|Describe)/.test(name), req: step.req === undefined ? null : clone(step.req) };
      var resource = null;
      if (step.s === 'iam' && step.user) resource = 'arn:aws:iam::' + acct + ':user/' + step.user;
      if (step.s === 's3' && step.bucket) resource = 'arn:aws:s3:::' + step.bucket + (step.key ? '/' + step.key : '');
      if (step.s === 'ec2') {
        if (name === 'StartInstances' || name === 'RunInstances') {
          var stopped = attackerInstances(region, ['stopped']);
          var alive = attackerInstances(region, ['running', 'pending', 'stopping', 'stopped']);
          if (name === 'StartInstances' && !stopped.length) return 'skip';
          if (name === 'RunInstances' && alive.length) return 'skip';
        }
      }
      var auth = E.authorize(scn, iam, who, action, resource);
      if (!auth.allowed) {
        if (step.s === 'ec2') { o.err = 'Client.UnauthorizedOperation'; o.errMsg = 'You are not authorized to perform this operation.'; }
        else { o.err = 'AccessDenied'; o.errMsg = step.s === 's3' ? 'Access Denied' : denyMsg(who, action, resource, auth.reason === 'explicit'); }
        if (name === 'StartInstances') o.req = { instancesSet: { items: attackerInstances(region, ['stopped']).map(function (i) { return { instanceId: i.id }; }) } };
        if (step.s === 's3') { o.mgmt = step.data ? false : true; o.add = step.data ? { bytesTransferredOut: 0 } : undefined; }
        rec(o);
        return 'denied';
      }
      if (step.s === 's3') {
        o.req = { bucketName: step.bucket, Host: step.bucket + '.s3.' + region + '.amazonaws.com' };
        if (step.key) o.req.key = step.key;
        if (name === 'ListObjects') { o.req.prefix = step.prefix || ''; o.req['list-type'] = '2'; }
        if (step.data) { o.mgmt = false; o.add = { SignatureVersion: 'SigV4', bytesTransferredIn: 0, AuthenticationMethod: 'AuthHeader', bytesTransferredOut: step.bytes || (2000 + hash(step.key || step.bucket) % 900000) }; o.resources = [{ accountId: acct, type: 'AWS::S3::Bucket', ARN: 'arn:aws:s3:::' + step.bucket }]; }
      }
      if (name === 'StartInstances') {
        var st = attackerInstances(region, ['stopped']);
        o.req = { instancesSet: { items: st.map(function (i) { return { instanceId: i.id }; }) } };
        o.resp = { instancesSet: { items: st.map(function (i) { return { instanceId: i.id, currentState: { code: 0, name: 'pending' }, previousState: { code: 80, name: 'stopped' } }; }) } };
        st.forEach(function (i) { setState(i, t, 'pending'); setState(i, t + 40000, 'running'); i.restartedBy = ident.arn; });
      } else if (name === 'RunInstances') {
        var n = step.count || 3, items2 = [];
        var base = attackerInstances(region)[0] || {};
        for (var k = 0; k < n; k++) {
          var id = 'i-0' + hex('run' + region + t + k, 16);
          inst[id] = { id: id, name: '', region: region, az: region + 'a', type: step.type || base.type || 'c5.4xlarge', state: 'pending', launched: iso(t), image: step.ami || base.image || '', keyName: step.keyName || base.keyName || '', privateIp: '172.31.' + (hash(id) % 200 + 20) + '.' + (hash(id + 'b') % 250 + 2), publicIp: '', sg: base.sg || '', termProtection: true, tags: {}, attacker: true, history: [[t, 'pending']] };
          setState(inst[id], t + 45000, 'running');
          items2.push({ instanceId: id, imageId: inst[id].image, instanceState: { code: 0, name: 'pending' }, instanceType: inst[id].type, keyName: inst[id].keyName });
        }
        o.req = { instancesSet: { items: [{ imageId: items2[0].imageId, minCount: n, maxCount: n, keyName: items2[0].keyName }] }, instanceType: items2[0].instanceType, disableApiTermination: true };
        o.resp = { reservationId: 'r-0' + hex('res' + t, 16), ownerId: acct, instancesSet: { items: items2 } };
      } else if (name === 'CreateUser') {
        var nu = step.user;
        if (iam.users[nu]) { o.err = 'EntityAlreadyExists'; o.errMsg = 'User with name ' + nu + ' already exists.'; rec(o); return 'ok'; }
        var uid = 'AIDA4KST' + b32('uid' + nu, 13);
        iam.users[nu] = { name: nu, def: { name: nu }, id: uid, created: iso(t), groups: [], policies: [], inline: [], console: null, keys: [], mfa: [], createdBy: ident.arn };
        o.req = { userName: nu };
        o.resp = { user: { path: '/', userName: nu, userId: uid, arn: 'arn:aws:iam::' + acct + ':user/' + nu, createDate: iso(t) } };
      } else if (name === 'AttachUserPolicy') {
        var tu = iam.users[step.user];
        if (tu && tu.policies.indexOf(step.policy) < 0) tu.policies.push(step.policy);
        o.req = { userName: step.user, policyArn: step.policy };
      } else if (name === 'CreateAccessKey') {
        var ku = iam.users[step.user];
        if (!ku) return 'skip';
        var live = ku.keys.filter(function (x) { return !x.deleted; });
        if (live.length >= 2) { o.err = 'LimitExceeded'; o.errMsg = 'Cannot exceed quota for AccessKeysPerUser: 2'; o.req = { userName: step.user }; rec(o); return 'denied'; }
        var kid = 'AKIA4KST' + b32('key' + step.user + t, 12);
        ku.keys.push({ id: kid, status: 'Active', created: iso(t), attacker: true });
        keyOwner[kid] = step.user;
        newCreds.push(kid);
        o.req = { userName: step.user };
        o.resp = { accessKey: { userName: step.user, accessKeyId: kid, status: 'Active', createDate: iso(t) } };
      } else if (name === 'CreateLoginProfile') {
        var lu = iam.users[step.user];
        if (lu) lu.console = { created: iso(t), mfa: false };
        o.req = { userName: step.user, passwordResetRequired: false };
      } else if (name === 'StopLogging') {
        if (trails[step.trail]) { trails[step.trail].logging = false; trails[step.trail].stoppedAt = iso(t); trails[step.trail].stoppedBy = ident.arn; }
        o.req = { name: step.trail };
      } else if (name === 'DescribeInstances') {
        o.req = { instancesSet: {}, filterSet: {} };
      } else if (name === 'GetCallerIdentity') {
        o.req = null;
      }
      rec(o);
      return 'ok';
    }

    function runWithCreds(t, s) {
      var list = (s.creds || []).concat(s.useNewCreds ? newCreds : []);
      var seen = {}, tt = t;
      for (var i = 0; i < list.length; i++) {
        var c = list[i], cred = null;
        if (seen[c]) continue;
        seen[c] = 1;
        if (String(c).indexOf('console:') === 0) {
          var un = c.slice(8), cs = consoleSessions[un];
          if (cs && iam.users[un]) cred = { user: un, ident: cs.ident };
        } else {
          var ks = keyState(c);
          if (ks.ok) cred = { user: ks.owner, ident: userIdent(ks.owner, c), key: c };
          else if (keyOwner[c]) { invalidKey(tt, c, s.ip, s.ua, 'us-east-1'); tt += 4000; }
        }
        if (!cred) continue;
        var worked = false, tried = false;
        for (var j = 0; j < (s.steps || []).length; j++) {
          var st = s.steps[j];
          var res = apiCall(tt + 6000 + j * 18000, cred, s.ip, s.ua, st);
          if (st.n !== 'GetCallerIdentity' && res !== 'skip') { tried = true; if (res === 'ok') worked = true; }
        }
        tt += 6000 + (s.steps || []).length * 18000;
        if (worked || !tried) return;
      }
    }

    function attackerItem(t, s) {
      if (s.kind === 'console') {
        var u = iam.users[s.user];
        var ok = !!(u && u.console);
        var ident = userIdent(s.user);
        var cr = rec({ t: t, source: 'signin.amazonaws.com', name: 'ConsoleLogin', region: 'us-east-1', ip: s.ip, ua: s.ua, ident: ok ? ident : { type: 'IAMUser', accountId: acct, principalId: u ? u.id : '', userName: s.user }, type: 'AwsConsoleSignIn', resp: { ConsoleLogin: ok ? 'Success' : 'Failure' }, add: { LoginTo: 'https://console.aws.amazon.com/console/home?region=' + (s.region || 'us-west-2'), MobileVersion: 'No', MFAUsed: 'No' } });
        if (!ok) { if (cr) cr.errorMessage = 'Failed authentication'; return; }
        var sk = 'ASIA4KST' + b32('cs' + s.user + t, 12);
        var cid = userIdent(s.user, sk);
        cid.sessionContext = { sessionIssuer: {}, webIdFederationData: {}, attributes: { creationDate: iso(t), mfaAuthenticated: 'false' } };
        consoleSessions[s.user] = { ident: cid, at: t };
        var cu = { user: s.user, ident: cid };
        (s.steps || []).forEach(function (st, i) { apiCall(t + (i + 1) * 25000, cu, s.ip, 'AWS Internal', st); });
        return;
      }
      if (s.kind === 'anon') {
        var b = buckets[s.bucket];
        var pub = b && b.policy && JSON.stringify(b.policy).indexOf('"Principal":"*"') >= 0 && !(b.pab && (b.pab.BlockPublicPolicy || b.pab.RestrictPublicBuckets));
        (s.keys || []).forEach(function (key, i) {
          rec({ t: t + i * 4000, source: 's3.amazonaws.com', name: 'GetObject', region: b ? b.region : 'us-east-2', ip: s.ip, ua: s.ua, ident: { type: 'AWSAccount', principalId: '', accountId: 'anonymous' }, ro: true, mgmt: false,
            req: { bucketName: s.bucket, Host: s.bucket + '.s3.' + (b ? b.region : 'us-east-2') + '.amazonaws.com', key: key },
            add: { SignatureVersion: '', bytesTransferredIn: 0, AuthenticationMethod: '', bytesTransferredOut: pub ? 40000 + hash(key) % 800000 : 243 },
            err: pub ? null : 'AccessDenied', errMsg: pub ? undefined : 'Access Denied',
            resources: [{ type: 'AWS::S3::Object', ARN: 'arn:aws:s3:::' + s.bucket + '/' + key }, { accountId: acct, type: 'AWS::S3::Bucket', ARN: 'arn:aws:s3:::' + s.bucket }] });
        });
        return;
      }
      runWithCreds(t, s);
    }

    function baseItem(r) {
      var k = r.userIdentity && r.userIdentity.accessKeyId;
      if (k && /^AKIA/.test(k) && keyOwner[k]) {
        var ks = keyState(k);
        if (!ks.ok) {
          var x = clone(r);
          x.errorCode = 'InvalidClientTokenId'; x.errorMessage = 'The security token included in the request is invalid.';
          x.responseElements = null; x._changed = 1;
          var last = records[records.length - 1];
          if (last && last._changed && last.userIdentity.accessKeyId === k && T(x.eventTime) - T(last.eventTime) < 3 * MIN) return;
          records.push(x);
          return;
        }
      }
      if (r.userIdentity && r.userIdentity.type === 'IAMUser' && r.eventName === 'ConsoleLogin') {
        var u = iam.users[r.userIdentity.userName];
        if (u && !u.console) { var y = clone(r); y.responseElements = { ConsoleLogin: 'Failure' }; y.errorMessage = 'Failed authentication'; y._changed = 1; records.push(y); return; }
      }
      if (r.eventCategory === 'Data' && !dataLogging(T(r.eventTime))) return;
      records.push(r);
    }

    function result(a, t, ok, msg) { taken.push({ t: t, type: a.type, target: a.key || a.user || a.instance || a.bucket || a.trail || '', label: (E.actionInfo[a.type] || {}).label || a.type, ok: ok, msg: msg }); }
    function resp(t, source, name, region, req, extra) {
      var o = { t: t, source: source, name: name, region: region, ip: R.ip || '203.0.113.5', ua: 'AWS Internal', ident: responderId, req: req };
      if (extra) for (var k in extra) o[k] = extra[k];
      return rec(o);
    }
    function doAction(a, t) {
      var u = a.user ? iam.users[a.user] : null;
      if (a.type === 'wait') { result(a, t, true, 'Clock advanced ' + (a.minutes || 15) + ' minutes.'); return; }
      switch (a.type) {
        case 'deactivateKey':
        case 'activateKey':
          var k = u && u.keys.filter(function (x) { return x.id === a.key && !x.deleted; })[0];
          if (!k) { result(a, t, false, 'Access key not found.'); return; }
          var want = a.type === 'deactivateKey' ? 'Inactive' : 'Active';
          if (k.status === want) { result(a, t, false, 'Key is already ' + want + '.'); return; }
          k.status = want;
          resp(t, 'iam.amazonaws.com', 'UpdateAccessKey', 'us-east-1', { userName: a.user, accessKeyId: a.key, status: want });
          result(a, t, true, 'Access key ' + a.key + ' (' + a.user + ') is now ' + want + '. ' + (want === 'Inactive' ? 'Calls signed with it fail with InvalidClientTokenId.' : ''));
          return;
        case 'deleteKey':
          var dk = u && u.keys.filter(function (x) { return x.id === a.key && !x.deleted; })[0];
          if (!dk) { result(a, t, false, 'Access key not found.'); return; }
          if (dk.status === 'Active') { result(a, t, false, 'Deactivate the key before deleting it.'); return; }
          dk.deleted = true; dk.deletedAt = iso(t);
          resp(t, 'iam.amazonaws.com', 'DeleteAccessKey', 'us-east-1', { userName: a.user, accessKeyId: a.key });
          result(a, t, true, 'Access key ' + a.key + ' deleted from ' + a.user + '. This cannot be undone.');
          return;
        case 'detachPolicy':
          if (!u || u.policies.indexOf(a.policy) < 0) { result(a, t, false, 'Policy is not attached to this user.'); return; }
          u.policies = u.policies.filter(function (p) { return p !== a.policy; });
          resp(t, 'iam.amazonaws.com', 'DetachUserPolicy', 'us-east-1', { userName: a.user, policyArn: a.policy });
          result(a, t, true, a.policy.split('/').pop() + ' detached from ' + a.user + '.');
          return;
        case 'attachDenyAll':
          var arn = 'arn:aws:iam::aws:policy/AWSDenyAll';
          if (!u || u.policies.indexOf(arn) >= 0) { result(a, t, false, 'AWSDenyAll is already attached.'); return; }
          u.policies.push(arn);
          resp(t, 'iam.amazonaws.com', 'AttachUserPolicy', 'us-east-1', { userName: a.user, policyArn: arn });
          result(a, t, true, 'AWSDenyAll attached to ' + a.user + '. An explicit Deny overrides every Allow, for keys and console sessions alike.');
          return;
        case 'deleteLoginProfile':
          if (!u || !u.console) { result(a, t, false, a.user + ' has no console password.'); return; }
          u.console = null;
          resp(t, 'iam.amazonaws.com', 'DeleteLoginProfile', 'us-east-1', { userName: a.user });
          result(a, t, true, 'Console password removed for ' + a.user + '. New console sign-ins fail; a console session that already exists is not ended by this.');
          return;
        case 'stopInstance':
        case 'terminateInstance':
        case 'disableTermProtection':
          var i = inst[a.instance];
          if (!i) { result(a, t, false, 'Instance not found.'); return; }
          if (a.type === 'disableTermProtection') {
            if (!i.termProtection) { result(a, t, false, 'Termination protection is already off.'); return; }
            i.termProtection = false;
            resp(t, 'ec2.amazonaws.com', 'ModifyInstanceAttribute', i.region, { instanceId: i.id, disableApiTermination: { value: false } });
            result(a, t, true, 'Termination protection disabled on ' + i.id + '.');
            return;
          }
          if (i.state === 'terminated' || i.state === 'shutting-down') { result(a, t, false, i.id + ' is already terminated.'); return; }
          if (a.type === 'stopInstance') {
            if (i.state === 'stopped' || i.state === 'stopping') { result(a, t, false, i.id + ' is already stopped.'); return; }
            var prev = i.state;
            setState(i, t, 'stopping'); setState(i, t + 50000, 'stopped');
            resp(t, 'ec2.amazonaws.com', 'StopInstances', i.region, { instancesSet: { items: [{ instanceId: i.id }] }, force: false }, { resp: { instancesSet: { items: [{ instanceId: i.id, currentState: { code: 64, name: 'stopping' }, previousState: { code: 16, name: prev } }] } } });
            result(a, t, true, i.id + ' (' + i.region + ') is stopping. Its EBS volume is kept for evidence.');
            return;
          }
          if (i.termProtection) {
            resp(t, 'ec2.amazonaws.com', 'TerminateInstances', i.region, { instancesSet: { items: [{ instanceId: i.id }] } }, { err: 'OperationNotPermitted', errMsg: 'The instance \'' + i.id + '\' may not be terminated. Modify its \'disableApiTermination\' instance attribute and try again.' });
            result(a, t, false, 'OperationNotPermitted: termination protection is on for ' + i.id + '. Disable it first.');
            return;
          }
          var pv = i.state;
          setState(i, t, 'shutting-down'); setState(i, t + 60000, 'terminated');
          resp(t, 'ec2.amazonaws.com', 'TerminateInstances', i.region, { instancesSet: { items: [{ instanceId: i.id }] } }, { resp: { instancesSet: { items: [{ instanceId: i.id, currentState: { code: 32, name: 'shutting-down' }, previousState: { code: pv === 'stopped' ? 80 : 16, name: pv } }] } } });
          result(a, t, true, i.id + ' is terminating. Its root volume is deleted with it unless you snapshotted it first.');
          return;
        case 'blockPublicAccess':
          var b = buckets[a.bucket];
          if (!b) { result(a, t, false, 'Bucket not found.'); return; }
          var cfg = { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true };
          if (b.pab && b.pab.BlockPublicAcls && b.pab.IgnorePublicAcls && b.pab.BlockPublicPolicy && b.pab.RestrictPublicBuckets) { result(a, t, false, 'All four Block Public Access settings are already on.'); return; }
          b.pab = cfg;
          resp(t, 's3.amazonaws.com', 'PutBucketPublicAccessBlock', b.region, { publicAccessBlock: '', bucketName: b.name, PublicAccessBlockConfiguration: cfg, Host: 's3.' + b.region + '.amazonaws.com' });
          result(a, t, true, 'Block Public Access is on for ' + b.name + '. Public policies and ACLs are now ignored.');
          return;
        case 'startLogging':
          var tr = trails[a.trail];
          if (!tr || tr.org) { result(a, t, false, 'This trail cannot be changed from this account.'); return; }
          if (tr.logging !== false) { result(a, t, false, tr.name + ' is already logging.'); return; }
          tr.logging = true; tr.startedAt = iso(t);
          resp(t, 'cloudtrail.amazonaws.com', 'StartLogging', tr.region, { name: tr.name });
          result(a, t, true, tr.name + ' is logging again' + (tr.dataEvents && tr.dataEvents.length ? ', including its S3 data events.' : '.'));
          return;
      }
      result(a, t, false, 'Unknown action.');
    }

    for (var n = 0; n < items.length; n++) {
      var it = items[n];
      if (it.t > clock) break;
      if (it.kind === 'act') doAction(it.a, it.t);
      else if (it.kind === 'base') baseItem(it.r);
      else if (it.kind === 'att') attackerItem(it.t, it.s);
    }
    records = records.filter(function (r) { return T(r.eventTime) <= clock; });
    records.sort(function (a, b) { return T(b.eventTime) - T(a.eventTime); });
    records.forEach(function (r, i) { if (!r._id) r._id = 'e' + i; });
    Object.keys(inst).forEach(function (k) {
      var i = inst[k], s = i.state;
      i.history.forEach(function (h) { if (h[0] <= clock) s = h[1]; });
      i.stateNow = s;
    });
    return { scn: scn, now: now, end: end, clock: clock, iam: iam, buckets: buckets, inst: inst, trails: trails, records: records, taken: taken, consoleSessions: consoleSessions };
  };

  E.keyLastUsed = function (w, keyId) {
    for (var i = 0; i < w.records.length; i++) {
      var r = w.records[i];
      if (r.userIdentity && r.userIdentity.accessKeyId === keyId && r.errorCode !== 'InvalidClientTokenId') return { t: T(r.eventTime), service: r.eventSource.replace('.amazonaws.com', ''), region: r.awsRegion };
    }
    return null;
  };
  E.launchedBy = function (w, id) {
    for (var i = w.records.length - 1; i >= 0; i--) {
      var r = w.records[i];
      if (r.eventName === 'RunInstances' && r.responseElements && r.responseElements.instancesSet && r.responseElements.instancesSet.items.some(function (x) { return x.instanceId === id; })) return r.userIdentity.arn;
    }
    return null;
  };
  E.isPublic = function (b) {
    var pab = b.pab || {};
    var polPublic = !!(b.policy && JSON.stringify(b.policy).indexOf('"Principal":"*"') >= 0 && JSON.stringify(b.policy).indexOf('"Effect":"Allow"') >= 0);
    if (polPublic && !(pab.BlockPublicPolicy || pab.RestrictPublicBuckets)) return 'Public';
    if (!(pab.BlockPublicAcls && pab.IgnorePublicAcls && pab.BlockPublicPolicy && pab.RestrictPublicBuckets)) return 'Objects can be public';
    return 'Bucket and objects not public';
  };
  E.resourceText = function (r) {
    var out = [];
    var q = r.requestParameters || {};
    if (q.bucketName) out.push(q.bucketName + (q.key ? '/' + q.key : ''));
    if (q.userName) out.push(q.userName);
    if (q.policyArn) out.push(q.policyArn);
    if (q.name) out.push(q.name);
    if (q.instanceId) out.push(q.instanceId);
    if (q.roleName) out.push(q.roleName);
    if (q.accessKeyId) out.push(q.accessKeyId);
    if (q.instancesSet && q.instancesSet.items) q.instancesSet.items.forEach(function (x) { if (x.instanceId) out.push(x.instanceId); });
    var re = r.responseElements || {};
    if (re.instancesSet && re.instancesSet.items) re.instancesSet.items.forEach(function (x) { if (x.instanceId && out.indexOf(x.instanceId) < 0) out.push(x.instanceId); });
    if (re.accessKey && re.accessKey.accessKeyId) out.push(re.accessKey.accessKeyId);
    (r.resources || []).forEach(function (x) { if (x.ARN && out.join(' ').indexOf(x.ARN.split(':::').pop()) < 0) out.push(x.ARN); });
    return out.join(', ');
  };
  E.userName = function (r) {
    var u = r.userIdentity || {};
    if (u.userName) return u.userName;
    if (u.type === 'AssumedRole' && u.arn) return u.arn.split('/').pop();
    if (u.type === 'AWSAccount') return u.accountId === 'anonymous' ? 'ANONYMOUS_PRINCIPAL' : u.accountId;
    if (u.type === 'Root') return 'root';
    return '';
  };

  function centralOffset(ms) {
    var y = new Date(ms).getUTCFullYear();
    function nthSunday(month, n) { var first = new Date(Date.UTC(y, month, 1)); var day = (7 - first.getUTCDay()) % 7; return Date.UTC(y, month, 1 + day + (n - 1) * 7); }
    var start = nthSunday(2, 2) + 8 * HOUR, stop = nthSunday(10, 1) + 7 * HOUR;
    return ms >= start && ms < stop ? -5 : -6;
  }
  function fmt(ms, tz, short) {
    if (ms == null || isNaN(ms)) return '';
    var off = tz === 'central' ? centralOffset(ms) : 0;
    return new Date(ms + off * HOUR).toISOString().replace('T', ' ').slice(0, short ? 16 : 19);
  }
  function tzName(ms, tz) { return tz === 'central' ? (centralOffset(ms) === -5 ? 'CDT' : 'CST') : 'UTC'; }
  E.fmt = fmt; E.centralOffset = centralOffset;

  if (typeof module !== 'undefined' && module.exports) module.exports = E;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;

  var S = window.SOC_TOOLS;
  var esc = S.esc;
  window.KestrelCloud = E;

  var IC = {
    menu: '<path d="M2 4h12M2 8h12M2 12h12"/>',
    grid: '<g fill="currentColor" stroke="none"><rect x="2" y="2" width="3" height="3" rx=".5"/><rect x="6.5" y="2" width="3" height="3" rx=".5"/><rect x="11" y="2" width="3" height="3" rx=".5"/><rect x="2" y="6.5" width="3" height="3" rx=".5"/><rect x="6.5" y="6.5" width="3" height="3" rx=".5"/><rect x="11" y="6.5" width="3" height="3" rx=".5"/><rect x="2" y="11" width="3" height="3" rx=".5"/><rect x="6.5" y="11" width="3" height="3" rx=".5"/><rect x="11" y="11" width="3" height="3" rx=".5"/></g>',
    search: '<circle cx="6.8" cy="6.8" r="4.3"/><path d="M10 10l4 4"/>',
    shell: '<rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M4.5 6.5l2 1.8-2 1.8M8 10.5h3.5"/>',
    bell: '<path d="M4 11V7.2a4 4 0 0 1 8 0V11l1.3 1.3H2.7zM6.6 13.8a1.5 1.5 0 0 0 2.8 0"/>',
    help: '<circle cx="8" cy="8" r="6.4"/><path d="M6.2 6.3a1.9 1.9 0 1 1 2.6 1.7c-.5.2-.8.6-.8 1.1v.5"/><circle cx="8" cy="11.5" r=".4" fill="currentColor"/>',
    gear: '<circle cx="8" cy="8" r="2.1"/><path d="M8 1.6v2M8 12.4v2M1.6 8h2M12.4 8h2M3.5 3.5l1.4 1.4M11.1 11.1l1.4 1.4M3.5 12.5l1.4-1.4M11.1 4.9l1.4-1.4"/>',
    caret: '<path d="M4 6l4 4 4-4" stroke-width="1.8"/>',
    caretR: '<path d="M6 4l4 4-4 4" stroke-width="1.8"/>',
    chevR: '<path d="M6 4l4 4-4 4"/>',
    ext: '<path d="M9 2.5h4.5V7M13.5 2.5L7.5 8.5M11.5 9.5v4h-9v-9h4"/>',
    refresh: '<path d="M13 8a5 5 0 1 1-1.5-3.6M13.2 2.6v3h-3"/>',
    close: '<path d="M4 4l8 8M12 4l-8 8"/>',
    star: '<path d="M8 1.9l1.9 3.8 4.2.6-3 3 .7 4.2L8 11.5l-3.8 2 .7-4.3-3-2.9 4.2-.6z"/>',
    ok: '<circle cx="8" cy="8" r="6.6"/><path d="M5 8.2l2 2 4-4.2" stroke-width="1.6"/>',
    bad: '<circle cx="8" cy="8" r="6.6"/><path d="M5.7 5.7l4.6 4.6M10.3 5.7l-4.6 4.6" stroke-width="1.6"/>',
    stopped: '<circle cx="8" cy="8" r="6.6"/><path d="M5.5 10.5l5-5" stroke-width="1.6"/>',
    warn: '<path d="M8 1.8l6.6 12H1.4z"/><path d="M8 6v3.6" stroke-width="1.6"/><circle cx="8" cy="11.6" r=".5" fill="currentColor"/>',
    info: '<circle cx="8" cy="8" r="6.6"/><path d="M8 7.2v4" stroke-width="1.6"/><circle cx="8" cy="4.9" r=".6" fill="currentColor"/>',
    pend: '<circle cx="8" cy="8" r="6.6" stroke-dasharray="3 2"/>',
    copy: '<rect x="5" y="5" width="8.5" height="8.5" rx="1"/><path d="M11 5V2.5H2.5V11H5"/>',
    plus: '<path d="M8 3v10M3 8h10"/>',
    download: '<path d="M8 2v8.4M4.6 7L8 10.4 11.4 7M2.6 13.6h10.8"/>',
    filter: '<path d="M2 3h12l-4.6 5.4V13l-2.8-1.4V8.4z"/>',
    clock: '<circle cx="8" cy="8" r="6.4"/><path d="M8 4.4V8l2.4 1.6"/>',
    cal: '<rect x="2" y="3" width="12" height="11" rx="1"/><path d="M2 6.5h12M5 1.8v2.4M11 1.8v2.4"/>',
    list: '<path d="M5.6 4h8M5.6 8h8M5.6 12h8"/><circle cx="2.8" cy="4" r=".5" fill="currentColor"/><circle cx="2.8" cy="8" r=".5" fill="currentColor"/><circle cx="2.8" cy="12" r=".5" fill="currentColor"/>',
    trail: '<path d="M3 13.5V2.5M3 3h8l-1.6 2.5L11 8H3"/>',
    server: '<rect x="2.5" y="2.5" width="11" height="4.5" rx="1"/><rect x="2.5" y="9" width="11" height="4.5" rx="1"/><circle cx="5" cy="4.8" r=".5" fill="currentColor"/><circle cx="5" cy="11.3" r=".5" fill="currentColor"/>',
    bucket: '<path d="M2.5 4c0-1 2.5-1.8 5.5-1.8s5.5.8 5.5 1.8-2.5 1.8-5.5 1.8S2.5 5 2.5 4zM2.5 4l1.3 8.6c.2 1 2 1.6 4.2 1.6s4-.6 4.2-1.6L13.5 4"/>',
    shield: '<path d="M8 1.6l5.4 2v4c0 3.4-2.2 5.8-5.4 6.9-3.2-1.1-5.4-3.5-5.4-6.9v-4z"/>',
    key: '<circle cx="5" cy="10.6" r="3"/><path d="M7.2 8.4L13.6 2M11 4.6l1.6 1.6M9.4 6.2l1.2 1.2"/>',
    user: '<circle cx="8" cy="5.4" r="2.8"/><path d="M2.6 14c.7-2.8 2.9-4.3 5.4-4.3s4.7 1.5 5.4 4.3"/>'
  };
  function ic(n, cls) { return '<svg class="cld-i' + (cls ? ' ' + cls : '') + '" viewBox="0 0 16 16" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">' + (IC[n] || '') + '</svg>'; }

  function sel(val, opts, attrs) {
    return '<select ' + (attrs || '') + '>' + opts.map(function (o) {
      var v = Array.isArray(o) ? o[0] : o, l = Array.isArray(o) ? o[1] : o;
      return '<option value="' + esc(v) + '"' + (String(v) === String(val) ? ' selected' : '') + '>' + esc(l) + '</option>';
    }).join('') + '</select>';
  }
  function uniq(a) { var m = {}, out = []; a.forEach(function (x) { if (x != null && x !== '' && !m[x]) { m[x] = 1; out.push(x); } }); return out.sort(); }
  function pretty(o) { return JSON.stringify(o, function (k, v) { return k.charAt(0) === '_' ? undefined : v; }, 2); }
  function stateKind(s) { return s === 'running' ? 'ok' : s === 'stopped' || s === 'terminated' ? 'na' : s === 'Active' ? 'ok' : s === 'Inactive' ? 'na' : 'warn'; }
  function status(text, kind) {
    var icon = { ok: 'ok', bad: 'bad', warn: 'warn', na: 'stopped', pend: 'pend', info: 'info' }[kind] || 'info';
    return '<span class="cld-si cld-si-' + kind + '">' + ic(icon) + '<span>' + esc(text) + '</span></span>';
  }
  function cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1); }
  var GEO = { 'us-east': 'US East', 'us-west': 'US West', 'ca-central': 'Canada', 'eu-west': 'Europe', 'eu-central': 'Europe', 'eu-north': 'Europe', 'eu-south': 'Europe', 'ap-southeast': 'Asia Pacific', 'ap-northeast': 'Asia Pacific', 'ap-south': 'Asia Pacific', 'sa-east': 'South America', 'me-central': 'Middle East', 'af-south': 'Africa' };
  function longRegion(code, name) { var g = GEO[String(code).replace(/-\d+$/, '')] || code; var n = String(name || '').replace(/^Canada\s*/, '') || code; return g + ' (' + n + ')'; }
  var SVC = [
    { id: 'trail', name: 'CloudTrail', desc: 'Track user activity and API usage', color: '#c4297a', icon: 'trail' },
    { id: 'ec2', name: 'EC2', desc: 'Virtual servers in the cloud', color: '#d8711a', icon: 'server' },
    { id: 'gd', name: 'GuardDuty', desc: 'Intelligent threat detection', color: '#cf3a3f', icon: 'shield' },
    { id: 'iam', name: 'IAM', desc: 'Manage access to resources', color: '#cf3a3f', icon: 'key' },
    { id: 's3', name: 'S3', desc: 'Scalable storage in the cloud', color: '#3f8a2f', icon: 'bucket' }
  ];
  function svcIcon(s, big) { return '<span class="cld-svci' + (big ? ' cld-svci-lg' : '') + '" style="background:' + s.color + '">' + ic(s.icon) + '</span>'; }
  function acctFmt(a) { a = String(a || ''); return a.length === 12 ? a.slice(0, 4) + '-' + a.slice(4, 8) + '-' + a.slice(8) : a; }

  function topBar(scn) {
    var who = scn ? (scn.responder && scn.responder.role ? scn.responder.role + '/' + (scn.responder.session || 'adm_soc') : 'adm_soc') + ' @ ' + acctFmt(scn.account) : 'Kestrel Cloud';
    function tn(icon, label) { return '<button type="button" class="cld-tn" data-nu="' + esc(label) + '" title="' + esc(label) + '" aria-label="' + esc(label) + '">' + ic(icon) + '</button>'; }
    var svcMenu = '<div class="cld-pop cld-svcmenu" hidden><div class="cld-pop-h">Recently visited</div>' + SVC.map(function (s) { return '<button type="button" data-nav="' + s.id + '">' + svcIcon(s) + '<span><b>' + esc(s.name) + '</b><small>' + esc(s.desc) + '</small></span></button>'; }).join('') + '<div class="cld-pop-h">All services</div><button type="button" data-nu="All services">' + ic('grid') + '<span><b>View all services</b></span></button></div>';
    return '<header class="cld-top">' +
      '<button type="button" class="cld-tn cld-hb" data-navtoggle="1" title="Open side navigation" aria-label="Open side navigation">' + ic('menu') + '</button>' +
      '<button type="button" class="cld-wm" data-nav="home" title="Console Home">Kestrel Cloud</button>' +
      (scn ? '<span class="cld-dd"><button type="button" class="cld-tn cld-tn-svc" data-dd="1">' + ic('grid') + '<span>Services</span></button>' + svcMenu + '</span>' : '') +
      '<label class="cld-gsearch">' + ic('search') + '<input type="text" id="cld-gs" placeholder="Search" aria-label="Search services" autocomplete="off"><span class="cld-kbd">[Alt+S]</span></label>' +
      '<span class="cld-tsp"></span>' + tn('shell', 'CloudShell') + tn('bell', 'Notifications') + tn('help', 'Support') + tn('gear', 'Settings') +
      '<span id="cld-regwrap"></span>' +
      (scn ? '<span class="cld-dd"><button type="button" class="cld-tn cld-tn-txt cld-acct" data-dd="1"><span>' + esc(who) + '</span>' + ic('caret') + '</button><div class="cld-pop cld-pop-r" hidden><div class="cld-pop-kv"><span>Account ID</span><b>' + esc(acctFmt(scn.account)) + '</b></div><div class="cld-pop-kv"><span>Account alias</span><b>' + esc(scn.alias || '') + '</b></div><div class="cld-pop-kv"><span>Federated user</span><b>' + esc(who.split(' @')[0]) + '</b></div><hr><button type="button" data-nu="Account">Account</button><button type="button" data-nu="Organization">Organization</button><button type="button" data-nu="Service Quotas">Service Quotas</button><button type="button" data-nu="Billing and Cost Management">Billing and Cost Management</button><button type="button" data-nu="Security credentials">Security credentials</button><button type="button" data-nu="Settings">Settings</button><hr><button type="button" data-nu="Sign out">Sign out</button></div></span>' : '') +
      '</header>';
  }
  function notUsed(host, label) {
    var t = host.querySelector('.cld-toast');
    if (!t) return;
    t.className = 'cld-toast cld-toast-nu';
    t.innerHTML = '<span class="cld-flash-i">' + ic('info') + '</span><span>' + esc((label ? label + ': ' : '') + 'Not used in this course.') + '</span>';
    t.hidden = false;
    clearTimeout(t._h);
    t._h = setTimeout(function () { t.hidden = true; }, 2500);
  }

  function render(host, params) {
    var scnId = params.scenario;
    host.innerHTML = '<div class="cld"><div class="cld-loading">Loading Kestrel Cloud Console...</div></div>';
    if (!scnId) { startScreen(host, params); return; }
    S.loadData(TOOL, scnId).then(function (scn) { open(host, params, scnId, scn); }, function (e) {
      host.innerHTML = '<div class="cld"><div class="notice">Could not load scenario "' + esc(scnId) + '": ' + esc(e.message) + '</div><p><a href="' + esc(S.href(TOOL, { back: params.back })) + '">Back to the scenario list</a></p></div>';
    });
  }
  function startScreen(host, params) {
    S.loadCatalog(TOOL).then(function (cat) {
      var h = '<div class="cld cld-startpage">' + topBar(null) + '<div class="cld-start"><div class="cld-ph"><div><h1>Practice scenarios</h1><p class="cld-desc">Practice cloud investigations in a simulated account: IAM users and keys, CloudTrail event history, S3 buckets, EC2 instances in every region and threat findings, with response actions that change what the attacker can do next. Pick a scenario.</p></div></div><div class="cld-cards">';
      if (!cat.length) h += '<div class="notice">No practice scenarios are installed.</div>';
      cat.forEach(function (c) {
        h += '<a class="cld-card" href="' + esc(S.href(TOOL, { scenario: c.id, back: params.back })) + '"><div class="cld-eyebrow">' + (c.week ? 'Week ' + esc(c.week) : 'Tutorial') + '</div><h3>' + esc(c.title) + '</h3><p>' + esc(c.summary || '') + '</p><span class="cld-btn cld-btn-primary">Open scenario</span></a>';
      });
      host.innerHTML = h + '</div></div><div class="cld-toast" hidden></div></div>';
      host.addEventListener('click', function (e) {
        var t = e.target.closest ? e.target.closest('[data-nu]') : null;
        if (t && host.contains(t)) notUsed(host, t.getAttribute('data-nu'));
      });
    });
  }

  function open(host, params, scnId, scn) {
    var st = S.state(TOOL, scnId);
    if (!st.actions) st.actions = [];
    var ui = { view: params.view || 'home', tz: 'utc', region: scn.homeRegion || 'us-east-2', iamTab: 'users', ctTab: 'events', cf: { range: 'all', mgmt: '' }, cfAttr: 'name', page: 0, iuTab: 'permissions', ipTab: 'permissions', irTab: 'permissions', bTab: 'objects', insTab: 'details', ec2Sel: {}, navx: { lake: 0 } };
    if (params.region) ui.region = params.region;
    var w = E.build(scn, st.actions);
    S.log(TOOL, 'open scenario', scnId);
    function rebuild() { w = E.build(scn, st.actions); }
    function F(ms, short) { return fmt(ms, ui.tz, short); }
    function tzl(ms) { return tzName(ms == null ? w.clock : ms, ui.tz); }
    function regionName(r) { var x = (scn.regions || []).filter(function (y) { return y[0] === r; })[0]; return x ? x[1] : r; }
    function regionLong(r) { return longRegion(r, regionName(r)); }
    function exists(x) { return !!x && (!x.created || T(x.created) <= w.clock); }
    function ago(ms) { var d = w.clock - ms; if (d < HOUR) return Math.max(1, Math.round(d / MIN)) + ' minutes ago'; if (d < 2 * DAY) return Math.round(d / HOUR) + ' hours ago'; return Math.round(d / DAY) + ' days ago'; }
    function ageDays(ms) { return Math.max(0, Math.floor((w.clock - ms) / DAY)) + ' days'; }

    host.innerHTML = '<div class="cld">' + topBar(scn) +
      '<div class="cld-favbar">' + ic('star', 'cld-favstar') + SVC.map(function (s) { return '<button type="button" data-nav="' + s.id + '">' + svcIcon(s) + '<span>' + esc(s.name) + '</span></button>'; }).join('') + '</div>' +
      '<div class="cld-sim" id="cld-clock"></div>' +
      '<div class="cld-body"><nav class="cld-nav" id="cld-nav" aria-label="Side navigation"></nav><section class="cld-main"><div class="cld-toast" id="cld-toast" hidden></div><div id="cld-main"></div></section></div><div class="cld-modal" id="cld-modal" hidden></div></div>';
    var $ = function (id) { return host.querySelector('#' + id); };
    var root = host.querySelector('.cld');
    var mainEl = $('cld-main');

    function svcOf(v) { return { iam: 'iam', iamuser: 'iam', iampolicy: 'iam', iamrole: 'iam', trail: 'trail', event: 'trail', s3: 's3', bucket: 's3', ec2: 'ec2', ec2global: 'ec2', instance: 'ec2', gd: 'gd', finding: 'gd' }[v] || ''; }
    var NAVS = {
      trail: { title: 'CloudTrail', items: [{ k: 'ct:dashboard', label: 'Dashboard' }, { k: 'ct:events', label: 'Event history' }, { nu: 'Insights' }, { g: 'lake', label: 'Lake', items: [{ nu: 'Dashboard' }, { nu: 'Query' }, { nu: 'Event data stores' }, { nu: 'Integrations' }] }, { k: 'ct:trails', label: 'Trails' }, { nu: 'Settings' }, { sep: 1 }, { nu: 'Pricing', ext: 1 }, { nu: 'Documentation', ext: 1 }, { nu: 'Forums', ext: 1 }, { nu: 'FAQs', ext: 1 }] },
      iam: { title: 'Identity and Access Management (IAM)', search: 'Search IAM', items: [{ k: 'iam:dash', label: 'Dashboard' }, { h: 'Access management' }, { k: 'iam:groups', label: 'User groups' }, { k: 'iam:users', label: 'Users' }, { k: 'iam:roles', label: 'Roles' }, { k: 'iam:policies', label: 'Policies' }, { nu: 'Identity providers' }, { nu: 'Account settings' }, { nu: 'Root access management' }, { h: 'Access reports' }, { nu: 'Access Analyzer' }, { nu: 'Resource analysis' }, { nu: 'Unused access' }, { nu: 'Credential report' }, { nu: 'Organization activity' }, { nu: 'Service control policies' }, { sep: 1 }, { h: 'Related consoles' }, { nu: 'Identity Center', ext: 1 }, { nu: 'Organizations', ext: 1 }] },
      s3: { title: 'S3', items: [{ k: 's3', label: 'General purpose buckets' }, { nu: 'Directory buckets' }, { nu: 'Table buckets' }, { nu: 'Access Grants' }, { nu: 'Access Points' }, { nu: 'Object Lambda Access Points' }, { nu: 'Multi-Region Access Points' }, { nu: 'Batch Operations' }, { nu: 'IAM Access Analyzer for S3' }, { sep: 1 }, { nu: 'Block Public Access settings for this account' }, { h: 'Storage Lens' }, { nu: 'Dashboards' }, { nu: 'Storage Lens groups' }, { nu: 'Organization settings' }] },
      ec2: { title: 'EC2', items: [{ nu: 'Dashboard' }, { k: 'ec2global', label: 'EC2 Global View' }, { nu: 'Events' }, { h: 'Instances' }, { k: 'ec2', label: 'Instances' }, { nu: 'Instance Types' }, { nu: 'Launch Templates' }, { nu: 'Spot Requests' }, { nu: 'Savings Plans' }, { nu: 'Reserved Instances' }, { nu: 'Dedicated Hosts' }, { nu: 'Capacity Reservations' }, { h: 'Images' }, { nu: 'AMIs' }, { nu: 'AMI Catalog' }, { h: 'Elastic Block Store' }, { nu: 'Volumes' }, { nu: 'Snapshots' }, { nu: 'Lifecycle Manager' }, { h: 'Network & Security' }, { nu: 'Security Groups' }, { nu: 'Elastic IPs' }, { nu: 'Placement Groups' }, { nu: 'Key Pairs' }, { nu: 'Network Interfaces' }] },
      gd: { title: 'GuardDuty', items: [{ nu: 'Summary' }, { k: 'gd', label: 'Findings' }, { nu: 'Usage' }, { h: 'Protection plans' }, { nu: 'S3 Protection' }, { nu: 'EKS Protection' }, { nu: 'Extended Threat Detection' }, { nu: 'Runtime Monitoring' }, { nu: 'Malware Protection' }, { nu: 'RDS Protection' }, { nu: 'Lambda Protection' }, { sep: 1 }, { nu: 'Settings' }, { nu: 'Lists' }, { nu: 'Accounts' }, { nu: 'What\'s New' }, { nu: 'Partners' }] }
    };
    function navCurKey() {
      var v = ui.view;
      if (v === 'trail' || v === 'event') return 'ct:' + (v === 'event' ? 'events' : ui.ctTab);
      if (v === 'iam') return 'iam:' + ui.iamTab;
      if (v === 'iamuser') return 'iam:users';
      if (v === 'iampolicy') return 'iam:policies';
      if (v === 'iamrole') return 'iam:roles';
      if (v === 'bucket') return 's3';
      if (v === 'instance') return 'ec2';
      if (v === 'finding') return 'gd';
      return v;
    }
    function navItem(it, cur, depth) {
      if (it.sep) return '<hr class="cld-nsep">';
      if (it.h) return '<div class="cld-nh">' + esc(it.h) + '</div>';
      if (it.items) { var o = !!ui.navx[it.g]; return '<button type="button" class="cld-ni cld-ni-g" data-navgrp="' + it.g + '">' + ic(o ? 'caret' : 'caretR', 'cld-ncaret') + '<span>' + esc(it.label) + '</span></button>' + (o ? '<div class="cld-nsub">' + it.items.map(function (x) { return navItem(x, cur, depth + 1); }).join('') + '</div>' : ''); }
      if (it.nu) return '<button type="button" class="cld-ni" data-nu="' + esc(it.nu) + '"><span>' + esc(it.nu) + '</span>' + (it.ext ? ic('ext', 'cld-next') : '') + '</button>';
      return '<button type="button" class="cld-ni' + (cur === it.k ? ' on' : '') + '" data-navk="' + it.k + '"><span>' + esc(it.label) + '</span></button>';
    }
    function drawNav() {
      var svc = svcOf(ui.view), n = NAVS[svc];
      root.classList.toggle('cld-nonav', !n);
      root.classList.toggle('cld-navopen', !!ui.navOpen);
      if (!n) { $('cld-nav').innerHTML = ''; return; }
      var cur = navCurKey();
      $('cld-nav').innerHTML = '<div class="cld-nt"><button type="button" class="cld-ntl" data-navk="' + (svc === 'trail' ? 'ct:dashboard' : svc === 'iam' ? 'iam:dash' : svc) + '">' + esc(n.title) + '</button><button type="button" class="cld-nx" data-navtoggle="1" aria-label="Close side navigation">' + ic('close') + '</button></div>' +
        (n.search ? '<label class="cld-nsearch">' + ic('search') + '<input type="text" placeholder="' + esc(n.search) + '" data-nu-input="1" aria-label="' + esc(n.search) + '"></label>' : '') +
        '<div class="cld-nlist">' + n.items.map(function (it) { return navItem(it, cur, 0); }).join('') + '</div>';
    }
    function drawRegion() {
      var wrap = $('cld-regwrap');
      if (!wrap) return;
      var global = svcOf(ui.view) === 'iam' || ui.view === 'home' || ui.view === 'actions';
      if (svcOf(ui.view) === 'iam') { wrap.innerHTML = '<button type="button" class="cld-tn cld-tn-txt cld-reg" data-nu="Global service: IAM does not require Region selection"><span>Global</span>' + ic('caret') + '</button>'; return; }
      var items = (scn.regions || []).map(function (r) { return '<button type="button" data-setregion="' + esc(r[0]) + '" class="' + (r[0] === ui.region ? 'on' : '') + '"><span>' + esc(longRegion(r[0], r[1])) + '</span><span class="cld-muted">' + esc(r[0]) + '</span></button>'; }).join('');
      wrap.innerHTML = '<span class="cld-dd"><button type="button" class="cld-tn cld-tn-txt cld-reg" data-dd="1"><span>' + esc(regionName(ui.region)) + '</span>' + ic('caret') + '</button><div class="cld-pop cld-pop-r cld-regmenu" hidden>' + (global ? '<div class="cld-pop-note">Region applies to regional services such as EC2 and GuardDuty.</div>' : '') + items + '<hr><button type="button" data-nu="Manage Regions">Manage Regions</button></div></span>';
    }
    function tzSel() { return sel(ui.tz, [['utc', 'UTC'], ['central', 'Local (Central)']], 'data-tzsel="1" aria-label="Time zone"'); }
    function drawClock() {
      var c = w.clock, other = ui.tz === 'utc' ? fmt(c, 'central', true) + ' ' + tzName(c, 'central') : fmt(c, 'utc', true) + ' UTC', atEnd = c >= w.end;
      $('cld-clock').innerHTML = '<span class="cld-sim-tag">Training scenario</span><span class="cld-sim-title">' + esc(scn.title || scnId) + '</span><span class="cld-sim-clock">' + ic('clock') + '<span class="cld-clock-l">Scenario time</span> <b>' + esc(F(c, true)) + ' ' + tzl(c) + '</b> <span class="cld-muted">(' + esc(other) + ')</span></span>' +
        '<button type="button" class="cld-btn cld-btn-sm" data-wait="15"' + (atEnd ? ' disabled' : '') + '>+15 min</button><button type="button" class="cld-btn cld-btn-sm" data-wait="60"' + (atEnd ? ' disabled' : '') + '>+1 hour</button>' +
        '<label class="cld-sim-tz">Times ' + tzSel() + '</label><button type="button" class="cld-linkbtn" data-nav="actions">Actions taken' + (w.taken.length ? ' <span class="cld-count">' + w.taken.length + '</span>' : '') + '</button><a class="cld-linkbtn" href="' + esc(S.href(TOOL, { back: params.back })) + '">Scenarios</a>';
    }
    function crumbs(list) { return '<nav class="cld-crumbs" aria-label="Breadcrumbs">' + list.map(function (c, i) { return c[1] && i < list.length - 1 ? '<button type="button" class="cld-crumb" ' + (c[1].indexOf('=') > 0 ? c[1] : 'data-nav="' + c[1] + '"') + '>' + esc(c[0]) + '</button>' : '<span>' + esc(c[0]) + '</span>'; }).join(ic('chevR', 'cld-crumbsep')) + '</nav>'; }
    function info() { return ' <button type="button" class="cld-info" data-nu="Info panel">Info</button>'; }
    function pageHead(title, actions, desc) { return '<div class="cld-ph"><div class="cld-ph-t"><h1>' + esc(title) + info() + '</h1>' + (desc ? '<p class="cld-desc">' + desc + '</p>' : '') + '</div>' + (actions ? '<div class="cld-actions">' + actions + '</div>' : '') + '</div>'; }
    function cont(title, count, actions, body, desc, cls) {
      return '<div class="cld-cont' + (cls ? ' ' + cls : '') + '">' + (title ? '<div class="cld-ch"><div class="cld-ch-t"><h2>' + esc(title) + (count != null ? ' <span class="cld-cnt">(' + esc(count) + ')</span>' : '') + info() + '</h2>' + (desc ? '<p class="cld-desc">' + desc + '</p>' : '') + '</div>' + (actions ? '<div class="cld-actions">' + actions + '</div>' : '') + '</div>' : '') + '<div class="cld-cb">' + body + '</div></div>';
    }
    function btn(label, attrs, primary, icon) { return '<button type="button" class="cld-btn' + (primary ? ' cld-btn-primary' : '') + (icon && !label ? ' cld-btn-icon' : '') + '" ' + (attrs || 'data-nu="' + esc(label) + '"') + (icon && !label ? ' aria-label="Refresh"' : '') + '>' + (icon ? ic(icon) : '') + (label ? '<span>' + esc(label) + '</span>' : '') + '</button>'; }
    function ddBtn(label, items, primary) { return '<span class="cld-dd"><button type="button" class="cld-btn' + (primary ? ' cld-btn-primary' : '') + '" data-dd="1"><span>' + esc(label) + '</span>' + ic('caret') + '</button><div class="cld-pop cld-pop-r" hidden>' + items + '</div></span>'; }
    function mi(label, attrs, disabled) { return disabled ? '<button type="button" class="cld-mi-dis" data-nu="' + esc(label) + ' (' + disabled + ')">' + esc(label) + '</button>' : '<button type="button" ' + attrs + '>' + esc(label) + '</button>'; }
    function actAttrs(type, extra) { var a = 'data-act="' + type + '"'; for (var k in extra) a += ' data-' + k + '="' + esc(extra[k]) + '"'; return a; }
    function actBtn(type, extra, label, danger) { return '<button type="button" class="cld-btn cld-btn-sm" ' + actAttrs(type, extra) + '><span>' + esc(label) + '</span></button>'; }
    function kvg(pairs, cols) { return '<div class="cld-kvg cld-kvg-' + (cols || 3) + '">' + pairs.filter(Boolean).map(function (p) { return '<div class="cld-kvi"><div class="cld-kl">' + esc(p[0]) + '</div><div class="cld-kv">' + (p[2] ? p[1] : esc(p[1] == null || p[1] === '' ? '-' : p[1])) + '</div></div>'; }).join('') + '</div>'; }
    function tabs(list, cur, attr) { return '<div class="cld-tabs" role="tablist">' + list.map(function (t) { return t[2] ? '<button type="button" data-nu="' + esc(t[1]) + '">' + esc(t[1]) + '</button>' : '<button type="button" role="tab" ' + attr + '="' + t[0] + '" class="' + (cur === t[0] ? 'on' : '') + '">' + esc(t[1]) + '</button>'; }).join('') + '</div>'; }
    function pager(pg, pages, attr) {
      attr = attr || 'data-page';
      var h = '<span class="cld-pager"><button type="button" ' + attr + '="' + (pg - 1) + '"' + (pg <= 0 ? ' disabled' : '') + ' aria-label="Previous page">' + ic('chevR', 'cld-flip') + '</button>';
      for (var i = 0; i < pages; i++) { if (pages > 7 && i > 1 && i < pages - 2 && Math.abs(i - pg) > 1) { if (i === 2 || i === pages - 3) h += '<span>...</span>'; continue; } h += '<button type="button" ' + attr + '="' + i + '" class="' + (i === pg ? 'on' : '') + '">' + (i + 1) + '</button>'; }
      return h + '<button type="button" ' + attr + '="' + (pg + 1) + '"' + (pg >= pages - 1 ? ' disabled' : '') + ' aria-label="Next page">' + ic('chevR') + '</button><button type="button" class="cld-pgear" data-nu="Preferences" aria-label="Preferences">' + ic('gear') + '</button></span>';
    }
    function searchBox(ph, attrs) { return '<label class="cld-filter">' + ic('search') + '<input type="text" placeholder="' + esc(ph) + '" ' + (attrs || 'data-nu-input="1"') + ' aria-label="' + esc(ph) + '"></label>'; }
    function draw() {
      drawNav(); drawClock(); drawRegion();
      var v = ui.view;
      ({ home: viewHome, iam: viewIam, iamuser: viewIamUser, iampolicy: viewPolicy, iamrole: viewRole, trail: viewTrail, event: viewEvent, s3: viewS3, bucket: viewBucket, ec2: viewEc2, ec2global: viewEc2Global, instance: viewInstance, gd: viewGd, finding: viewGd, actions: viewActions }[v] || viewHome)();
    }

    function viewHome() {
      var running = Object.keys(w.inst).map(function (k) { return w.inst[k]; }).filter(function (i) { return i.stateNow === 'running' && exists({ created: i.launched }); });
      var regions = uniq(running.map(function (i) { return i.region; }));
      var h = pageHead('Console Home', btn('Reset to default layout') + btn('Add widgets', 'data-nu="Add widgets"', false, 'plus'));
      h += '<div class="cld-widgets">';
      h += cont('Recently visited', null, '', '<div class="cld-recent">' + SVC.map(function (s) { return '<button type="button" data-nav="' + s.id + '">' + svcIcon(s) + '<span class="cld-blue">' + esc(s.name) + '</span></button>'; }).join('') + '</div>', '', 'cld-w');
      h += cont('Account overview', null, '', '<div class="cld-tiles">' + tile('IAM users', Object.keys(w.iam.users).filter(function (k) { return exists(w.iam.users[k]); }).length, 'iam') + tile('Running instances', running.length, 'ec2') + tile('Regions with instances', regions.length, 'ec2global') + tile('S3 buckets', Object.keys(w.buckets).length, 's3') + tile('GuardDuty findings', ((scn.guardduty || {}).findings || []).filter(function (f) { return T(f.createdAt) <= w.clock; }).length, 'gd') + tile('Actions taken', w.taken.length, 'actions') + '</div>', '', 'cld-w');
      if (scn.briefing) h += cont('Scenario briefing', null, '', scn.briefing.map(function (p) { return '<p>' + esc(p) + '</p>'; }).join(''), '', 'cld-w cld-w-wide');
      if (scn.alerts && scn.alerts.length) {
        var al = scn.alerts.filter(function (a) { return T(a.t) <= w.clock; });
        h += cont('Notifications', al.length, '', '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Time (' + tzl() + ')</th><th>Source</th><th>Message</th></tr></thead><tbody>' + al.map(function (a) { return '<tr><td class="cld-nowrap">' + esc(F(T(a.t))) + '</td><td>' + esc(a.source) + '</td><td>' + esc(a.text) + '</td></tr>'; }).join('') + '</tbody></table></div>', '', 'cld-w cld-w-wide');
      }
      if (scn.tips) h += cont('Walkthrough', null, '', '<ol class="cld-ol">' + scn.tips.map(function (p) { return '<li>' + esc(p) + '</li>'; }).join('') + '</ol>', '', 'cld-w cld-w-wide');
      h += cont('About this console', null, '', '<p class="cld-muted">CloudTrail shows events up to the scenario time from every region. IAM and STS events are recorded in us-east-1. Response actions take a minute of scenario time and appear in CloudTrail under the kestrel-soc-responder role. The attacker keeps working while you do, so order matters: use +15 min or +1 hour in the scenario bar to see what happens next.</p>', '', 'cld-w cld-w-wide');
      mainEl.innerHTML = h + '</div>';
    }
    function tile(label, n, nav) { return '<button type="button" class="cld-tile" data-nav="' + nav + '"><span>' + esc(label) + '</span><b>' + esc(n) + '</b></button>'; }

    function userLastActivity(k) {
      var u = w.iam.users[k], last = null;
      u.keys.forEach(function (x) { var l = E.keyLastUsed(w, x.id); if (l && (!last || l.t > last)) last = l.t; });
      w.records.some(function (r) { if (r.eventName === 'ConsoleLogin' && r.userIdentity && r.userIdentity.userName === k && !r.errorMessage) { if (!last || T(r.eventTime) > last) last = T(r.eventTime); return true; } return false; });
      return last;
    }
    function lastConsole(k) { var last = null; w.records.some(function (r) { if (r.eventName === 'ConsoleLogin' && r.userIdentity && r.userIdentity.userName === k && !r.errorMessage) { last = T(r.eventTime); return true; } return false; }); return last; }
    function viewIam() {
      var tab = ui.iamTab, h = '';
      if (tab === 'dash') {
        h += crumbs([['IAM', 'iam'], ['Dashboard']]) + pageHead('IAM Dashboard');
        var noMfa = Object.keys(w.iam.users).filter(function (k) { return exists(w.iam.users[k]) && w.iam.users[k].console && !w.iam.users[k].mfa.length; });
        var oldKeys = [];
        Object.keys(w.iam.users).forEach(function (k) { w.iam.users[k].keys.forEach(function (x) { if (!x.deleted && x.status === 'Active' && exists(x) && w.clock - T(x.created) > 90 * DAY) oldKeys.push(k); }); });
        h += '<div class="cld-grid2">' + cont('Security recommendations', null, '', '<ul class="cld-recs"><li>' + (noMfa.length ? status('Add MFA for ' + noMfa.length + ' user' + (noMfa.length === 1 ? '' : 's') + ' with console access', 'warn') : status('Every console user has MFA', 'ok')) + '</li><li>' + (oldKeys.length ? status('Rotate ' + oldKeys.length + ' active access key' + (oldKeys.length === 1 ? '' : 's') + ' older than 90 days', 'warn') : status('No active access keys older than 90 days', 'ok')) + '</li></ul>') +
          cont('Account', null, '', kvg([['Account ID', acctFmt(scn.account)], ['Account alias', scn.alias], ['Sign-in URL for IAM users in this account', 'https://' + (scn.alias || scn.account) + '.signin.kestrelcloud.example/console']], 1)) + '</div>';
        h += cont('IAM resources', null, '', '<div class="cld-tiles">' + tileK('User groups', Object.keys(w.iam.groups).length, 'groups') + tileK('Users', Object.keys(w.iam.users).filter(function (k) { return exists(w.iam.users[k]); }).length, 'users') + tileK('Roles', (scn.iam.roles || []).length, 'roles') + tileK('Policies', (scn.iam.policies || []).length, 'policies') + '<div class="cld-tile"><span>Identity providers</span><b>0</b></div></div>');
      } else if (tab === 'users') {
        var ks = Object.keys(w.iam.users).sort().filter(function (k) { return exists(w.iam.users[k]); });
        var t = '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box"></span></th><th>User name</th><th>Path</th><th>Groups</th><th>Last activity</th><th>MFA</th><th>Password age</th><th>Console last sign-in</th><th>Access key ID</th><th>Active key age</th><th>Access key last used</th><th>Creation time</th></tr></thead><tbody>';
        ks.forEach(function (k) {
          var u = w.iam.users[k], last = userLastActivity(k), lc = lastConsole(k);
          var keys = u.keys.filter(function (x) { return !x.deleted && exists(x); });
          var act = keys.filter(function (x) { return x.status === 'Active'; });
          var klu = null; keys.forEach(function (x) { var l = E.keyLastUsed(w, x.id); if (l && (!klu || l.t > klu)) klu = l.t; });
          t += '<tr class="cld-row" data-iamuser="' + esc(k) + '"><td class="cld-chk"><span class="cld-box"></span></td><td><span class="cld-blue">' + esc(k) + '</span></td><td>/</td><td title="' + esc(u.groups.join(', ') || 'No groups') + '">' + u.groups.length + '</td><td>' + esc(last ? ago(last) : 'Never') + '</td><td>' + (u.mfa.length ? 'Virtual' : '<span class="cld-warn">-</span>') + '</td><td>' + esc(u.console ? ageDays(T(u.console.created)) : '-') + '</td><td>' + esc(lc ? ago(lc) : (u.console ? 'Never' : '-')) + '</td><td class="cld-keys">' + (keys.length ? keys.map(function (x) { return '<div>' + status(x.status + ' - ' + x.id, stateKind(x.status)) + '</div>'; }).join('') : '-') + '</td><td>' + esc(act.length ? ageDays(T(act[0].created)) : '-') + '</td><td>' + esc(klu ? ago(klu) : (keys.length ? 'Never' : '-')) + '</td><td>' + esc(F(T(u.created), true)) + '</td></tr>';
        });
        t += '</tbody></table></div>';
        h += crumbs([['IAM', 'iam'], ['Users']]) + cont('Users', ks.length, btn('', 'data-refresh="1"', false, 'refresh') + btn('Delete') + btn('Create user', '', true), '<div class="cld-tablebar">' + searchBox('Search') + pager(0, 1, 'data-x') + '</div>' + t, 'An IAM user is an identity with long-term credentials that is used to interact with the account in the console and with the API.');
      } else if (tab === 'groups') {
        var t2 = '<div class="cld-tw"><table class="cld-table"><thead><tr><th class="cld-chk"><span class="cld-box"></span></th><th>Group name</th><th>Users</th><th>Permissions</th><th>Creation time</th></tr></thead><tbody>';
        Object.keys(w.iam.groups).forEach(function (g) {
          var gr = w.iam.groups[g], members = Object.keys(w.iam.users).filter(function (k) { return w.iam.users[k].groups.indexOf(g) >= 0; });
          t2 += '<tr><td class="cld-chk"><span class="cld-box"></span></td><td><b>' + esc(g) + '</b></td><td>' + members.map(function (m) { return '<button type="button" class="cld-link" data-iamuser="' + esc(m) + '">' + esc(m) + '</button>'; }).join(', ') + '</td><td>' + gr.policies.map(function (p) { return '<button type="button" class="cld-link" data-policy="' + esc(p) + '">' + esc(p.split('/').pop()) + '</button>'; }).join(', ') + '</td><td>' + esc(gr.def.created || '') + '</td></tr>';
        });
        h += crumbs([['IAM', 'iam'], ['User groups']]) + cont('User groups', Object.keys(w.iam.groups).length, btn('Delete') + btn('Create group', '', true), '<div class="cld-tablebar">' + searchBox('Search') + pager(0, 1, 'data-x') + '</div>' + t2 + '</tbody></table></div>', 'A user group is a collection of IAM users. Use groups to specify permissions for a collection of users.');
      } else if (tab === 'roles') {
        var t3 = '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box"></span></th><th>Role name</th><th>Trusted entities</th><th>Description</th><th>Creation time</th></tr></thead><tbody>';
        (scn.iam.roles || []).forEach(function (r) { t3 += '<tr class="cld-row" data-role="' + esc(r.name) + '"><td class="cld-chk"><span class="cld-box"></span></td><td><span class="cld-blue">' + esc(r.name) + '</span></td><td>' + esc(r.trusted || '') + '</td><td>' + esc(r.description || '') + '</td><td>' + esc(r.created || '') + '</td></tr>'; });
        h += crumbs([['IAM', 'iam'], ['Roles']]) + cont('Roles', (scn.iam.roles || []).length, btn('Delete') + btn('Create role', '', true), '<div class="cld-tablebar">' + searchBox('Search') + pager(0, 1, 'data-x') + '</div>' + t3 + '</tbody></table></div>', 'An IAM role is an identity you can create that has specific permissions with credentials that are valid for short durations. Roles can be assumed by entities that you trust.');
      } else {
        var t4 = '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box cld-radio"></span></th><th>Policy name</th><th>Type</th><th>Used as</th><th>Attached to</th><th>Description</th></tr></thead><tbody>';
        (scn.iam.policies || []).forEach(function (p) {
          var att = attachedTo(p.arn);
          t4 += '<tr class="cld-row" data-policy="' + esc(p.arn) + '"><td class="cld-chk"><span class="cld-box cld-radio"></span></td><td><span class="cld-blue">' + esc(p.name) + '</span></td><td>' + esc(p.type) + '</td><td>' + (att.length ? 'Permissions policy (' + att.length + ')' : '-') + '</td><td>' + esc(att.map(function (a) { return a[1] === 'User' ? a[0] : a[1].toLowerCase() + ' ' + a[0]; }).join(', ') || '-') + '</td><td>' + esc(p.description || '') + '</td></tr>';
        });
        h += crumbs([['IAM', 'iam'], ['Policies']]) + cont('Policies', (scn.iam.policies || []).length, ddBtn('Actions', mi('Attach', 'data-nu="Attach"') + mi('Detach', 'data-nu="Detach"')) + btn('Delete') + btn('Create policy', '', true), '<div class="cld-tablebar">' + searchBox('Search') + '<span class="cld-selwrap">' + sel('', [['', 'Filter by Type: All types'], ['a', 'Managed policies'], ['c', 'Customer managed']], 'data-nu-sel="1" aria-label="Filter by type"') + '</span>' + pager(0, 1, 'data-x') + '</div>' + t4 + '</tbody></table></div>', 'A policy is an object that defines permissions.');
      }
      mainEl.innerHTML = h;
    }
    function tileK(label, n, tab) { return '<button type="button" class="cld-tile" data-navk="iam:' + tab + '"><span>' + esc(label) + '</span><b class="cld-blue">' + esc(n) + '</b></button>'; }
    function attachedTo(arn) {
      return Object.keys(w.iam.users).filter(function (k) { return w.iam.users[k].policies.indexOf(arn) >= 0; }).map(function (k) { return [k, 'User']; })
        .concat(Object.keys(w.iam.groups).filter(function (g) { return w.iam.groups[g].policies.indexOf(arn) >= 0; }).map(function (g) { return [g, 'Group']; }))
        .concat((scn.iam.roles || []).filter(function (r) { return (r.policies || []).indexOf(arn) >= 0; }).map(function (r) { return [r.name, 'Role']; }));
    }

    function viewIamUser() {
      var u = w.iam.users[ui.iamuser];
      if (!u) { ui.view = 'iam'; viewIam(); return; }
      var arn = 'arn:aws:iam::' + scn.account + ':user/' + u.name;
      var last = lastConsole(u.name);
      var keys = u.keys.filter(function (k) { return !k.deleted && exists(k); });
      function keySum(k) {
        if (!k) return 'Not enabled';
        var l = E.keyLastUsed(w, k.id);
        return k.id + ' - ' + k.status + '. ' + (l ? 'Used ' + ago(l.t) + '. ' : 'Never used. ') + 'Created ' + ago(T(k.created)) + '.';
      }
      var h = crumbs([['IAM', 'iam'], ['Users', 'data-navk="iam:users"'], [u.name]]);
      h += pageHead(u.name, btn('CloudTrail events for this user', 'data-pivot-user="' + esc(u.name) + '"') + btn('Delete'));
      h += cont('Summary', null, '', kvg([['ARN', '<span class="cld-mono">' + esc(arn) + '</span> <button type="button" class="cld-copy" data-copy="' + esc(arn) + '" aria-label="Copy ARN">' + ic('copy') + '</button>', 1], ['Console access', u.console ? (u.mfa.length ? 'Enabled with MFA' : 'Enabled without MFA') : 'Disabled'], ['Access key 1', keySum(keys[0])], ['Created', F(T(u.created)) + ' ' + tzl()], ['Last console sign-in', last ? F(last) + ' ' + tzl() : 'Never'], ['Access key 2', keySum(keys[1])]], 3));
      var tab = ui.iuTab || 'permissions';
      h += tabs([['permissions', 'Permissions'], ['groups', 'Groups'], ['tags', 'Tags'], ['creds', 'Security credentials'], ['access', 'Last Accessed']], tab, 'data-iutab');
      if (tab === 'permissions') {
        var rows = '';
        u.policies.forEach(function (p) { var pd = (scn.iam.policies || []).filter(function (x) { return x.arn === p; })[0]; rows += '<tr><td><button type="button" class="cld-link" data-policy="' + esc(p) + '">' + esc(p.split('/').pop()) + '</button></td><td>' + esc(pd ? pd.type : (p.indexOf(':aws:policy/') > 0 ? 'Managed' : '')) + '</td><td>Directly</td><td>' + actBtn('detachPolicy', { user: u.name, policy: p }, 'Remove') + '</td></tr>'; });
        u.groups.forEach(function (g) { (w.iam.groups[g] ? w.iam.groups[g].policies : []).forEach(function (p) { rows += '<tr><td><button type="button" class="cld-link" data-policy="' + esc(p) + '">' + esc(p.split('/').pop()) + '</button></td><td></td><td>Group ' + esc(g) + '</td><td></td></tr>'; }); });
        (u.inline || []).forEach(function (p) { rows += '<tr><td>' + esc(p.name) + '</td><td>Customer inline</td><td>Inline</td><td></td></tr>'; });
        var n = u.policies.length + (u.inline || []).length + u.groups.reduce(function (s, g) { return s + (w.iam.groups[g] ? w.iam.groups[g].policies.length : 0); }, 0);
        if (!n) rows = '<tr><td colspan="4" class="cld-muted">No permissions.</td></tr>';
        h += cont('Permissions policies', n, btn('Simulate') + ddBtn('Add permissions', mi('Add permissions', 'data-nu="Add permissions"') + mi('Create inline policy', 'data-nu="Create inline policy"') + mi('Attach policy AWSDenyAll', actAttrs('attachDenyAll', { user: u.name }))), '<div class="cld-tablebar">' + searchBox('Search') + '<span class="cld-selwrap">' + sel('', [['', 'Filter by Type: All types']], 'data-nu-sel="1" aria-label="Filter by type"') + '</span></div><div class="cld-tw"><table class="cld-table"><thead><tr><th>Policy name</th><th>Type</th><th>Attached via</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>', 'Permissions are defined by policies attached to the user directly or through groups.');
        h += cont('Permissions boundary', null, btn('Set permissions boundary'), '<p class="cld-muted">Not set.</p>');
      } else if (tab === 'groups') {
        h += cont('User groups membership', u.groups.length, btn('Remove') + btn('Add user to groups'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Group name</th><th>Attached policies</th></tr></thead><tbody>' + (u.groups.length ? u.groups.map(function (g) { var gr = w.iam.groups[g]; return '<tr><td>' + esc(g) + '</td><td>' + (gr ? gr.policies.map(function (p) { return '<button type="button" class="cld-link" data-policy="' + esc(p) + '">' + esc(p.split('/').pop()) + '</button>'; }).join(', ') : '') + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="cld-muted">Not in any group.</td></tr>') + '</tbody></table></div>');
      } else if (tab === 'tags') {
        var tg = u.def.tags || {};
        h += cont('Tags', Object.keys(tg).length, btn('Manage tags'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>' + (Object.keys(tg).length ? Object.keys(tg).map(function (k) { return '<tr><td>' + esc(k) + '</td><td>' + esc(tg[k]) + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="cld-muted">No tags associated with the resource.</td></tr>') + '</tbody></table></div>');
      } else if (tab === 'creds') {
        h += cont('Console sign-in', null, u.console ? btn('Manage console access', actAttrs('deleteLoginProfile', { user: u.name })) : btn('Enable console access'), kvg([['Console sign-in link', 'https://' + (scn.alias || scn.account) + '.signin.kestrelcloud.example/console'], ['Console password', u.console ? 'Updated ' + F(T(u.console.created)) + ' ' + tzl() : 'Not enabled'], ['Last console sign-in', last ? F(last) + ' ' + tzl() : 'Never']], 3));
        h += cont('Multi-factor authentication (MFA)', u.mfa.length, btn('Remove') + btn('Resync') + btn('Assign MFA device'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Type</th><th>Identifier</th><th>Certifications</th><th>Created on</th></tr></thead><tbody>' + (u.mfa.length ? u.mfa.map(function (m) { return '<tr><td>Virtual</td><td class="cld-mono">' + esc(m.serial) + '</td><td>Not applicable</td><td>' + esc(m.at) + '</td></tr>'; }).join('') : '<tr><td colspan="4" class="cld-muted">No MFA devices. Assign an MFA device to improve the security of the account.</td></tr>') + '</tbody></table></div>', 'Use MFA to increase the security of your environment. Signing in with MFA requires an authentication code from an MFA device.');
        var kc = keys.map(function (k) {
          var l = E.keyLastUsed(w, k.id), active = k.status === 'Active';
          var menu = mi('Activate', actAttrs('activateKey', { user: u.name, key: k.id }), active ? 'already active' : '') + mi('Deactivate', actAttrs('deactivateKey', { user: u.name, key: k.id }), active ? '' : 'already inactive') + mi('Delete', actAttrs('deleteKey', { user: u.name, key: k.id }), active ? 'deactivate the key first' : '') + '<hr>' + mi('Show CloudTrail events', 'data-pivot-key="' + esc(k.id) + '"');
          return '<div class="cld-keycard"><div class="cld-keyhead"><div><b class="cld-mono">' + esc(k.id) + '</b></div>' + ddBtn('Actions', menu) + '</div>' + kvg([['Description', '-'], ['Status', status(k.status, stateKind(k.status)), 1], ['Last used', l ? F(l.t) + ' ' + tzl() : 'Never'], ['Created', F(T(k.created)) + ' ' + tzl()], ['Last used region', l ? l.region : 'N/A'], ['Last used service', l ? l.service : 'N/A']], 3) + '</div>';
        }).join('');
        h += cont('Access keys', keys.length, btn('Create access key'), (kc || '<p class="cld-muted">No access keys. As a best practice, avoid using long-term credentials like access keys.</p>'), 'Use access keys to send programmatic calls from the CLI, SDKs or direct API calls. You can have a maximum of two access keys (active or inactive) at a time. Last used comes from CloudTrail: the most recent call signed with the key.');
        h += cont('SSH public keys for CodeCommit', 0, btn('Upload SSH public key'), '<p class="cld-muted">No SSH public keys.</p>');
      } else {
        var svcs = {};
        w.records.forEach(function (r) { if (E.userName(r) === u.name && !r.errorCode) { var t = T(r.eventTime); if (!svcs[r.eventSource] || t > svcs[r.eventSource]) svcs[r.eventSource] = t; } });
        var sk = Object.keys(svcs).sort(function (a, b) { return svcs[b] - svcs[a]; });
        h += cont('Allowed services', sk.length, '', '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Service</th><th>Last accessed</th></tr></thead><tbody>' + (sk.length ? sk.map(function (s) { return '<tr><td>' + esc(s) + '</td><td>' + esc(F(svcs[s]) + ' ' + tzl() + ' (' + ago(svcs[s]) + ')') + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="cld-muted">Not accessed in the tracking period.</td></tr>') + '</tbody></table></div>', 'Last accessed information from CloudTrail for services this user called successfully.');
      }
      mainEl.innerHTML = h;
    }

    function viewPolicy() {
      var p = (scn.iam.policies || []).filter(function (x) { return x.arn === ui.policy; })[0];
      if (!p) { ui.view = 'iam'; viewIam(); return; }
      var tab = ui.ipTab || 'permissions';
      var h = crumbs([['IAM', 'iam'], ['Policies', 'data-navk="iam:policies"'], [p.name]]) + pageHead(p.name, btn('Delete'));
      h += cont('Policy details', null, '', kvg([['Type', p.type], ['Creation time', p.created], ['Default version', p.version || 'v1'], ['ARN', '<span class="cld-mono">' + esc(p.arn) + '</span>', 1], ['Description', p.description]], 3));
      h += tabs([['permissions', 'Permissions'], ['entities', 'Entities attached'], ['tags', 'Tags', 1], ['versions', 'Policy versions', 1], ['access', 'Last Accessed', 1]], tab, 'data-iptab');
      if (tab === 'entities') {
        var att = attachedTo(p.arn);
        h += cont('Entities attached', att.length, btn('Detach') + btn('Attach'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Entity name</th><th>Entity type</th><th>Attached as</th></tr></thead><tbody>' + (att.length ? att.map(function (a) { return '<tr><td>' + (a[1] === 'User' ? '<button type="button" class="cld-link" data-iamuser="' + esc(a[0]) + '">' + esc(a[0]) + '</button>' : a[1] === 'Role' ? '<button type="button" class="cld-link" data-role="' + esc(a[0]) + '">' + esc(a[0]) + '</button>' : esc(a[0])) + '</td><td>' + a[1] + '</td><td>Permissions policy</td></tr>'; }).join('') : '<tr><td colspan="3" class="cld-muted">No entities attached.</td></tr>') + '</tbody></table></div>');
      } else {
        h += cont('Permissions defined in this policy', null, btn('Summary') + btn('Edit'), '<div class="cld-seg"><button type="button" data-nu="Visual">Visual</button><button type="button" class="on">JSON</button></div>' + code(JSON.stringify(p.doc, null, 2)), 'Permissions defined in this policy document specify which actions are allowed or denied.');
      }
      mainEl.innerHTML = h;
    }
    function code(text) {
      var lines = String(text).split('\n');
      return '<div class="cld-code"><div class="cld-code-ln">' + lines.map(function (_, i) { return i + 1; }).join('<br>') + '</div><pre class="cld-pre">' + esc(text) + '</pre></div>';
    }
    function viewRole() {
      var r = (scn.iam.roles || []).filter(function (x) { return x.name === ui.role; })[0];
      if (!r) { ui.view = 'iam'; viewIam(); return; }
      var tab = ui.irTab || 'permissions';
      var h = crumbs([['IAM', 'iam'], ['Roles', 'data-navk="iam:roles"'], [r.name]]) + pageHead(r.name, btn('Delete'));
      h += cont('Summary', null, btn('Edit'), kvg([['Creation date', r.created], ['ARN', '<span class="cld-mono">' + esc('arn:aws:iam::' + scn.account + ':role/' + r.name) + '</span>', 1], ['Role ID', r.id], ['Description', r.description], ['Maximum session duration', r.maxSession || '1 hour'], ['Trusted entities', r.trusted]], 3));
      h += tabs([['permissions', 'Permissions'], ['trust', 'Trust relationships'], ['tags', 'Tags', 1], ['access', 'Last Accessed', 1], ['revoke', 'Revoke sessions', 1]], tab, 'data-irtab');
      if (tab === 'trust') h += cont('Trusted entities', null, btn('Edit trust policy'), code(JSON.stringify(r.trust, null, 2)), 'Entities that can assume this role under specified conditions.');
      else h += cont('Permissions policies', (r.policies || []).length, btn('Simulate') + btn('Remove') + ddBtn('Add permissions', mi('Attach policies', 'data-nu="Attach policies"') + mi('Create inline policy', 'data-nu="Create inline policy"')), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Policy name</th><th>Type</th><th>Attached entities</th></tr></thead><tbody>' + (r.policies || []).map(function (p) { var pd = (scn.iam.policies || []).filter(function (x) { return x.arn === p; })[0]; return '<tr><td><button type="button" class="cld-link" data-policy="' + esc(p) + '">' + esc(p.split('/').pop()) + '</button></td><td>' + esc(pd ? pd.type : 'Managed') + '</td><td>' + attachedTo(p).length + '</td></tr>'; }).join('') + '</tbody></table></div>');
      mainEl.innerHTML = h;
    }

    function cfWindow() {
      var f = ui.cf, to = w.clock, from = null;
      var map = { '1h': HOUR, '6h': 6 * HOUR, '24h': DAY };
      if (f.range === 'custom') {
        var p = function (s) { s = String(s || '').trim(); if (!s) return null; var m = s.match(/^(\d{4}-\d{2}-\d{2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?/); if (!m) return null; var ms = Date.parse(m[1] + 'T' + (m[2] ? ('0' + m[2]).slice(-2) + ':' + m[3] + ':' + (m[4] || '00') : '00:00:00') + 'Z'); if (ui.tz === 'central') ms -= centralOffset(ms) * HOUR; return ms; };
        from = p(f.from); var t2 = p(f.to); if (t2 != null) to = t2;
      } else if (map[f.range]) from = w.clock - map[f.range];
      return [from, to];
    }
    function filterEvents() {
      var f = ui.cf, win = cfWindow();
      return w.records.filter(function (r) {
        var t = T(r.eventTime);
        if (win[0] != null && t < win[0]) return false;
        if (t > win[1]) return false;
        if (f.name && r.eventName.toLowerCase().indexOf(f.name.toLowerCase().trim()) < 0) return false;
        if (f.user && E.userName(r).toLowerCase().indexOf(f.user.toLowerCase().trim()) < 0) return false;
        if (f.key && (r.userIdentity.accessKeyId || '').toUpperCase() !== f.key.toUpperCase().trim()) return false;
        if (f.source && r.eventSource !== f.source) return false;
        if (f.res && E.resourceText(r).toLowerCase().indexOf(f.res.toLowerCase().trim()) < 0) return false;
        if (f.ro && String(r.readOnly) !== f.ro) return false;
        if (f.ip && String(r.sourceIPAddress).indexOf(f.ip.trim()) !== 0) return false;
        if (f.region && r.awsRegion !== f.region) return false;
        if (f.err === 'any' && !r.errorCode && !(r.responseElements && r.responseElements.ConsoleLogin === 'Failure')) return false;
        if (f.err === 'none' && (r.errorCode || (r.responseElements && r.responseElements.ConsoleLogin === 'Failure'))) return false;
        if (f.mgmt && r.eventCategory !== f.mgmt) return false;
        if (f.restype && resType(r) !== f.restype) return false;
        if (f.eid && String(r.eventID || '').toLowerCase() !== f.eid.toLowerCase().trim()) return false;
        return true;
      });
    }
    var LOOKUP = [['ro', 'Read-only'], ['name', 'Event name'], ['user', 'User name'], ['restype', 'Resource type'], ['res', 'Resource name'], ['source', 'Event source'], ['key', 'AWS access key'], ['eid', 'Event ID'], ['ip', 'Source IP address'], ['region', 'Region'], ['err', 'Error code'], ['mgmt', 'Event category']];
    function resType(r) {
      var res = r.resources || [];
      if (res[0] && res[0].type) return res[0].type;
      var q = r.requestParameters || {};
      if (q.bucketName) return 'AWS::S3::Bucket';
      if (q.instanceId || (q.instancesSet && q.instancesSet.items) || (r.responseElements && r.responseElements.instancesSet)) return 'AWS::EC2::Instance';
      if (q.accessKeyId || (r.responseElements && r.responseElements.accessKey)) return 'AWS::IAM::AccessKey';
      if (q.policyArn) return 'AWS::IAM::Policy';
      if (q.roleName) return 'AWS::IAM::Role';
      if (q.userName) return 'AWS::IAM::User';
      if (q.name && /cloudtrail/.test(r.eventSource)) return 'AWS::CloudTrail::Trail';
      return '';
    }
    function lookupControl(k) {
      var f = ui.cf, all = w.records;
      if (k === 'ro') return sel(f.ro || '', [['', 'Any'], ['true', 'true'], ['false', 'false']], 'data-cf="ro" aria-label="Read-only"');
      if (k === 'source') return sel(f.source || '', [['', 'Any event source']].concat(uniq(all.map(function (r) { return r.eventSource; }))), 'data-cf="source" aria-label="Event source"');
      if (k === 'restype') return sel(f.restype || '', [['', 'Any resource type']].concat(uniq(all.map(resType).filter(Boolean))), 'data-cf="restype" aria-label="Resource type"');
      if (k === 'region') return sel(f.region || '', [['', 'All regions']].concat(uniq(all.map(function (r) { return r.awsRegion; }))), 'data-cf="region" aria-label="Region"');
      if (k === 'err') return sel(f.err || '', [['', 'Any'], ['any', 'Has error'], ['none', 'No error']], 'data-cf="err" aria-label="Error code"');
      if (k === 'mgmt') return sel(f.mgmt || '', [['', 'Management and data'], ['Management', 'Management'], ['Data', 'Data']], 'data-cf="mgmt" aria-label="Event category"');
      var ph = { name: 'Enter an event name, for example RunInstances', user: 'Enter a user name', res: 'Enter a resource name (bucket, user, instance)', key: 'Enter an access key ID, for example AKIA...', eid: 'Enter an event ID', ip: 'Enter a source IP address' }[k] || 'Enter a lookup value';
      return '<input type="text" data-cf="' + k + '" value="' + esc(f[k] || '') + '" placeholder="' + esc(ph) + '" aria-label="Lookup value">';
    }
    function cfValText(k, v) { if (k === 'err') return v === 'any' ? 'Has error' : 'No error'; return v; }
    function viewTrail() {
      var tab = ui.ctTab, h = '';
      if (tab === 'trails') {
        var t = '<div class="cld-tw"><table class="cld-table"><thead><tr><th class="cld-chk"><span class="cld-box cld-radio"></span></th><th>Name</th><th>Home region</th><th>Multi-region trail</th><th>Insights</th><th>Organization trail</th><th>S3 bucket</th><th>Data events</th><th>Status</th><th></th></tr></thead><tbody>';
        Object.keys(w.trails).forEach(function (k) {
          var tr = w.trails[k];
          t += '<tr><td class="cld-chk"><span class="cld-box cld-radio"></span></td><td><b class="cld-blue">' + esc(tr.name) + '</b></td><td>' + esc(regionLong(tr.region)) + '</td><td>' + (tr.multiRegion ? 'Yes' : 'No') + '</td><td>Disabled</td><td>' + (tr.org ? 'Yes (managed by ' + esc(tr.orgAccount || 'the management account') + ')' : 'No') + '</td><td class="cld-mono">' + esc(tr.bucket) + '</td><td>' + esc((tr.dataEvents || []).join(', ') || 'None') + '</td><td>' + (tr.logging === false ? status('Off', 'bad') + '<div class="cld-small cld-muted">Stopped ' + esc(tr.stoppedAt ? F(T(tr.stoppedAt)) : '') + '</div>' : status('Logging', 'ok')) + '</td><td>' + (!tr.org && tr.logging === false ? actBtn('startLogging', { trail: tr.name }, 'Start logging') : '') + '</td></tr>';
        });
        h += crumbs([['CloudTrail', 'data-navk="ct:dashboard"'], ['Trails']]) + cont('Trails', Object.keys(w.trails).length, btn('Copy events to Lake') + btn('Delete') + btn('Create trail', '', true), '<div class="cld-tablebar">' + searchBox('Find trails') + pager(0, 1, 'data-x') + '</div>' + t + '</tbody></table></div>');
        mainEl.innerHTML = h; return;
      }
      if (tab === 'dashboard') {
        var recent = w.records.slice(0, 5);
        h += crumbs([['CloudTrail', 'data-navk="ct:dashboard"'], ['Dashboard']]) + pageHead('Dashboard', btn('Create trail', '', true));
        h += '<div class="cld-grid2">' + cont('Trails', Object.keys(w.trails).length, btn('View trails', 'data-navk="ct:trails"'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Name</th><th>Home region</th><th>Status</th></tr></thead><tbody>' + Object.keys(w.trails).map(function (k) { var tr = w.trails[k]; return '<tr><td>' + esc(tr.name) + '</td><td>' + esc(tr.region) + '</td><td>' + (tr.logging === false ? status('Off', 'bad') : status('Logging', 'ok')) + '</td></tr>'; }).join('') + '</tbody></table></div>') +
          cont('Event history', null, btn('View full Event history', 'data-navk="ct:events"'), '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th>Event name</th><th>Event time</th></tr></thead><tbody>' + recent.map(function (r) { return '<tr class="cld-row" data-evt="' + esc(r._id) + '"><td><span class="cld-blue">' + esc(r.eventName) + '</span></td><td>' + esc(F(T(r.eventTime))) + '</td></tr>'; }).join('') + '</tbody></table></div>') + '</div>';
        h += cont('Insights', null, '', '<p class="cld-muted">Insights are not enabled on any trail in this account.</p>');
        mainEl.innerHTML = h; return;
      }
      var f = ui.cf, attr = ui.cfAttr || 'name';
      var tokens = LOOKUP.filter(function (l) { return l[0] !== attr && f[l[0]]; });
      var bar = '<div class="cld-lookup"><div class="cld-lk-l"><label class="cld-lbl">Lookup attributes</label><div class="cld-lk-row"><span class="cld-selwrap">' + sel(attr, LOOKUP, 'data-cfattr="1" aria-label="Lookup attribute"') + '</span><span class="cld-lk-v">' + lookupControl(attr) + '</span></div></div>' +
        '<div class="cld-lk-t"><label class="cld-lbl">Filter by date and time</label><div class="cld-lk-row"><span class="cld-selwrap cld-datesel">' + ic('cal') + sel(f.range, [['all', 'All available (90 days)'], ['1h', 'Last 1 hour'], ['6h', 'Last 6 hours'], ['24h', 'Last 24 hours'], ['custom', 'Absolute range']], 'data-cf="range" aria-label="Filter by date and time"') + '</span>' +
        (f.range === 'custom' ? '<input type="text" class="cld-dt" data-cf="from" value="' + esc(f.from || '') + '" placeholder="Start ' + tzl() + ' 2027-03-03 22:00" aria-label="Start"><input type="text" class="cld-dt" data-cf="to" value="' + esc(f.to || '') + '" placeholder="End" aria-label="End">' : '') + '</div></div></div>';
      if (tokens.length) bar += '<div class="cld-tokens">' + tokens.map(function (l) { return '<span class="cld-token"><span>' + esc(l[1]) + ' = ' + esc(cfValText(l[0], f[l[0]])) + '</span><button type="button" data-cfrm="' + l[0] + '" aria-label="Remove filter">' + ic('close') + '</button></span>'; }).join('') + '<button type="button" class="cld-linkbtn" data-cfclear="1">Clear filters</button></div>';
      else if (f[attr]) bar += '<div class="cld-tokens"><button type="button" class="cld-linkbtn" data-cfclear="1">Clear filters</button></div>';
      h += crumbs([['CloudTrail', 'data-navk="ct:dashboard"'], ['Event history']]);
      h += '<div id="cld-evcont"></div>';
      mainEl.innerHTML = h;
      var head = cont('Event history', filterEvents().length, btn('', 'data-refresh="1"', false, 'refresh') + ddBtn('Download events', mi('Download as CSV', 'data-nu="Download as CSV"') + mi('Download as JSON', 'data-nu="Download as JSON"')) + btn('Create table'), bar + '<div id="cld-cres"></div>', 'Event history shows the last 90 days up to the scenario time. ' + esc(scn.trailNote || '') + ' Training console: this view searches every Region, also holds the S3 data events the trail recorded, and lets you stack lookups (Source IP address, Region, Error code and Event category are training additions). The real Event history shows management events only, for the Region selected in the top bar, one lookup attribute at a time; for data events, source IP or error code you query CloudTrail Lake or Athena.');
      $('cld-evcont').innerHTML = head;
      drawEvents();
    }
    function drawEvents() {
      var el = host.querySelector('#cld-cres');
      if (!el) return;
      var rows = filterEvents(), PAGE = 100, pg = Math.min(ui.page || 0, Math.max(0, Math.ceil(rows.length / PAGE) - 1)), pages = Math.max(1, Math.ceil(rows.length / PAGE));
      var cnt = host.querySelector('#cld-evcont .cld-cnt');
      if (cnt) cnt.textContent = '(' + rows.length + ')';
      var h = '<div class="cld-tablebar"><span class="cld-muted cld-small">' + rows.length + ' events</span>' + pager(pg, pages) + '</div><div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"></th><th>Event name</th><th>Event time (' + tzl() + ')</th><th>User name</th><th>Event source</th><th>Resource type</th><th>Resource name</th><th>Access key</th><th>Source IP address</th><th>Region</th><th>Error code</th></tr></thead><tbody>';
      if (!rows.length) h += '<tr><td colspan="11" class="cld-empty"><b>No matches</b><br><span class="cld-muted">We can\'t find a match.</span></td></tr>';
      rows.slice(pg * PAGE, pg * PAGE + PAGE).forEach(function (r) {
        var err = r.errorCode || (r.responseElements && r.responseElements.ConsoleLogin === 'Failure' ? 'Failure' : '');
        h += '<tr class="cld-row" data-evt="' + esc(r._id) + '"><td class="cld-chk">' + ic('caretR', 'cld-rowcaret') + '</td><td><span class="cld-blue">' + esc(r.eventName) + '</span></td><td class="cld-nowrap">' + esc(F(T(r.eventTime))) + '</td><td>' + esc(E.userName(r)) + '</td><td>' + esc(r.eventSource) + '</td><td class="cld-small">' + esc(resType(r)) + '</td><td class="cld-res">' + esc(E.resourceText(r)) + '</td><td class="cld-mono">' + esc(r.userIdentity.accessKeyId || '') + '</td><td class="cld-mono">' + esc(r.sourceIPAddress) + '</td><td>' + esc(r.awsRegion) + '</td><td>' + (err ? status(err, 'bad') : '') + '</td></tr>';
      });
      h += '</tbody></table></div>';
      el.innerHTML = h;
    }
    function viewEvent() {
      var r = w.records.filter(function (x) { return x._id === ui.evt; })[0];
      if (!r) { ui.view = 'trail'; viewTrail(); return; }
      var h = crumbs([['CloudTrail', 'data-navk="ct:dashboard"'], ['Event history', 'data-navk="ct:events"'], [r.eventName]]);
      h += pageHead(r.eventName, btn('Back to Event history', 'data-navk="ct:events"'));
      var piv = (r.userIdentity.accessKeyId ? btn('Events with this key', 'data-pivot-key="' + esc(r.userIdentity.accessKeyId) + '"') : '') + btn('Events from this IP', 'data-pivot-ip="' + esc(r.sourceIPAddress) + '"') + (r.userIdentity.userName && w.iam.users[r.userIdentity.userName] ? btn('Open IAM user', 'data-iamuser="' + esc(r.userIdentity.userName) + '"') : '');
      h += cont('Details', null, piv, kvg([['Event time', r.eventTime], ['User name', E.userName(r)], ['Event name', r.eventName], ['Event source', r.eventSource], ['Access key', r.userIdentity.accessKeyId || ''], ['Source IP address', r.sourceIPAddress], ['Event ID', r.eventID], ['Request ID', r.requestID || ''], ['Region', r.awsRegion], ['Error code', r.errorCode || ''], ['Read-only', String(r.readOnly)], ['Identity type', r.userIdentity.type]], 3));
      var rt = resType(r), names = E.resourceText(r);
      h += cont('Resources referenced', names ? names.split(', ').length : 0, '', '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Resource type</th><th>Resource name</th><th>Config resource timeline</th></tr></thead><tbody>' + (names ? names.split(', ').map(function (n) { return '<tr><td>' + esc(rt || '-') + '</td><td class="cld-mono">' + esc(n) + '</td><td class="cld-muted">-</td></tr>'; }).join('') : '<tr><td colspan="3" class="cld-muted">No resources referenced.</td></tr>') + '</tbody></table></div>');
      h += cont('Event record', null, btn('Copy', 'data-copyrec="1"', false, 'copy'), code(pretty(r)));
      mainEl.innerHTML = h;
    }

    function viewS3() {
      var ks = Object.keys(w.buckets).sort();
      var t = '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box cld-radio"></span></th><th>Name</th><th>Region</th><th>Access</th><th>Creation date</th></tr></thead><tbody>';
      ks.forEach(function (k) { var b = w.buckets[k]; var acc = E.isPublic(b); t += '<tr class="cld-row" data-bucket="' + esc(k) + '"><td class="cld-chk"><span class="cld-box cld-radio"></span></td><td><span class="cld-blue">' + esc(k) + '</span></td><td>' + esc(regionLong(b.region)) + ' ' + esc(b.region) + '</td><td>' + status(acc, acc === 'Public' ? 'bad' : acc === 'Objects can be public' ? 'warn' : 'ok') + '</td><td>' + esc(b.created || '') + '</td></tr>'; });
      var h = crumbs([['S3', 's3'], ['Buckets']]);
      h += cont('Account snapshot', null, btn('View Storage Lens dashboard'), '<p class="cld-muted">Storage usage and activity metrics are not part of this scenario.</p>');
      h += tabs([['gp', 'General purpose buckets'], ['dir', 'Directory buckets', 1], ['tbl', 'Table buckets', 1]], 'gp', 'data-x');
      h += cont('General purpose buckets', ks.length, btn('', 'data-refresh="1"', false, 'refresh') + btn('Copy ARN') + btn('Empty') + btn('Delete') + btn('Create bucket', '', true), '<div class="cld-tablebar">' + searchBox('Find buckets by name') + pager(0, 1, 'data-x') + '</div>' + t + '</tbody></table></div>', 'Buckets are containers for data stored in S3. Buckets are listed globally but each one lives in one Region. Access shows the effect of bucket policies and Block Public Access together.');
      mainEl.innerHTML = h;
    }
    function viewBucket() {
      var b = w.buckets[ui.bucket];
      if (!b) { ui.view = 's3'; viewS3(); return; }
      var pab = b.pab || {}, tab = ui.bTab || 'objects', acc = E.isPublic(b);
      var allOn = pab.BlockPublicAcls && pab.IgnorePublicAcls && pab.BlockPublicPolicy && pab.RestrictPublicBuckets;
      var h = crumbs([['S3', 's3'], ['Buckets', 's3'], [b.name]]) + pageHead(b.name, btn('CloudTrail events for this bucket', 'data-pivot-res="' + esc(b.name) + '"'));
      if (acc === 'Public') h += '<div class="cld-alert cld-alert-warn">' + ic('warn') + '<div><b>Publicly accessible</b><br>This bucket has public access. Anyone on the internet can read objects that the bucket policy allows.</div></div>';
      h += tabs([['objects', 'Objects'], ['props', 'Properties'], ['perms', 'Permissions'], ['metrics', 'Metrics', 1], ['mgmt', 'Management', 1], ['ap', 'Access Points', 1]], tab, 'data-btab');
      if (tab === 'objects') {
        h += cont('Objects', b.objects || 0, btn('', 'data-refresh="1"', false, 'refresh') + btn('Copy S3 URI') + btn('Copy URL') + btn('Download') + btn('Open') + btn('Delete') + ddBtn('Actions', mi('Rename object', 'data-nu="Rename object"')) + btn('Create folder') + btn('Upload', '', true), '<div class="cld-tablebar">' + searchBox('Find objects by prefix') + '</div><p class="cld-muted">Object listing is not part of this scenario. CloudTrail data events (GetObject, PutObject) show which objects were read or written while a trail with data events was logging.</p>' + btn('CloudTrail events for this bucket', 'data-pivot-res="' + esc(b.name) + '"'), 'Objects are the fundamental entities stored in S3.');
      } else if (tab === 'props') {
        h += cont('Bucket overview', null, '', kvg([['Region', regionLong(b.region) + ' ' + b.region], ['ARN', 'arn:aws:s3:::' + b.name], ['Creation date', b.created]], 3));
        h += '<div class="cld-grid2">' + cont('Bucket Versioning', null, btn('Edit'), kvg([['Bucket Versioning', b.versioning]], 1)) + cont('Default encryption', null, btn('Edit'), kvg([['Encryption type', b.encryption]], 1)) + '</div>';
        h += cont('Tags', b.purpose ? 1 : 0, btn('Edit'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>' + (b.purpose ? '<tr><td>Purpose</td><td>' + esc(b.purpose) + '</td></tr>' : '<tr><td colspan="2" class="cld-muted">No tags.</td></tr>') + '</tbody></table></div>');
      } else {
        h += cont('Permissions overview', null, '', kvg([['Access', status(acc, acc === 'Public' ? 'bad' : acc === 'Objects can be public' ? 'warn' : 'ok'), 1]], 1));
        h += cont('Block public access (bucket settings)', null, allOn ? btn('Edit', 'data-nu="Block public access is already on"') : btn('Edit', actAttrs('blockPublicAccess', { bucket: b.name })), '<div class="cld-bpa-all">' + kvg([['Block all public access', allOn ? status('On', 'ok') : status('Off', 'warn'), 1]], 1) + '</div><div class="cld-bpa">' + ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'].map(function (k) { return '<div class="cld-bpa-row"><span class="cld-mono">' + k + '</span>' + (pab[k] ? status('On', 'ok') : status('Off', 'bad')) + '</div>'; }).join('') + '</div>', 'Public access is granted to buckets and objects through access control lists (ACLs), bucket policies, access point policies, or all. To make sure public access to this bucket and its objects is blocked, turn on Block all public access.');
        h += cont('Bucket policy', null, btn('Edit') + btn('Delete'), (b.policy ? code(JSON.stringify(b.policy, null, 2)) : '<p class="cld-muted">No policy to display.</p>'), 'The bucket policy, written in JSON, provides access to the objects stored in the bucket.');
        h += cont('Object Ownership', null, btn('Edit'), kvg([['Object Ownership', b.ownership || 'Bucket owner enforced (ACLs disabled)']], 1));
      }
      mainEl.innerHTML = h;
    }

    function selIds() { return Object.keys(ui.ec2Sel).filter(function (k) { return ui.ec2Sel[k] && w.inst[k] && w.inst[k].region === ui.region; }); }
    function instStateMenu(ids) {
      var ia = ids.join(',');
      return mi('Stop instance', 'data-act="stopInstance" data-multi="' + esc(ia) + '"', ids.length ? '' : 'select an instance first') + mi('Start instance', 'data-nu="Start instance"') + mi('Reboot instance', 'data-nu="Reboot instance"') + mi('Hibernate instance', 'data-nu="Hibernate instance"') + mi('Terminate (delete) instance', 'data-act="terminateInstance" data-multi="' + esc(ia) + '"', ids.length ? '' : 'select an instance first');
    }
    function instActionsMenu(ids) {
      var one = ids.length === 1 ? w.inst[ids[0]] : null;
      return mi('Connect', 'data-nu="Connect"') + mi('View details', one ? 'data-instance="' + esc(one.id) + '"' : '', one ? '' : 'select one instance') + '<div class="cld-pop-h">Instance settings</div>' + mi('Change termination protection', one ? actAttrs('disableTermProtection', { instance: one.id }) : '', one ? (one.termProtection ? '' : 'protection is already off') : 'select one instance') + '<div class="cld-pop-h">Monitor and troubleshoot</div>' + mi('Show CloudTrail events', one ? 'data-pivot-res="' + esc(one.id) + '"' : '', one ? '' : 'select one instance');
    }
    function viewEc2() {
      var list = Object.keys(w.inst).map(function (k) { return w.inst[k]; }).filter(function (i) { return T(i.launched) <= w.clock; });
      var mine = list.filter(function (i) { return i.region === ui.region; });
      var ids = selIds();
      var t = '<div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box"></span></th><th>Name</th><th>Instance ID</th><th>Instance state</th><th>Instance type</th><th>Availability Zone</th><th>Launch time (' + tzl() + ')</th><th>Key name</th><th>Private IPv4 address</th><th>Launched by (CloudTrail)</th></tr></thead><tbody>';
      if (!mine.length) t += '<tr><td colspan="10" class="cld-empty"><b>No instances</b><br><span class="cld-muted">You do not have any instances in this Region (' + esc(ui.region) + ').</span></td></tr>';
      mine.forEach(function (i) {
        var by = E.launchedBy(w, i.id) || i.launchedBy || '';
        var on = !!ui.ec2Sel[i.id];
        t += '<tr class="cld-row' + (on ? ' cld-sel' : '') + '" data-ec2pick="' + esc(i.id) + '"><td class="cld-chk"><button type="button" class="cld-box' + (on ? ' on' : '') + '" data-ec2chk="' + esc(i.id) + '" aria-label="Select ' + esc(i.id) + '"></button></td><td>' + esc(i.name || '-') + '</td><td><button type="button" class="cld-link cld-mono" data-instance="' + esc(i.id) + '">' + esc(i.id) + '</button></td><td>' + status(cap(i.stateNow), stateKind(i.stateNow)) + '</td><td>' + esc(i.type) + '</td><td>' + esc(i.az) + '</td><td class="cld-nowrap">' + esc(F(T(i.launched))) + '</td><td>' + esc(i.keyName) + '</td><td class="cld-mono">' + esc(i.privateIp) + '</td><td>' + esc(by.split(':').pop()) + '</td></tr>';
      });
      t += '</tbody></table></div>';
      var h = crumbs([['EC2', 'ec2'], ['Instances']]);
      h += '<div class="cld-alert cld-alert-info">' + ic('info') + '<div>Instances are regional. This list shows <b>' + esc(regionLong(ui.region)) + '</b> only. Switch Region in the top navigation bar, or open <button type="button" class="cld-link" data-navk="ec2global">EC2 Global View</button> to see every Region.</div></div>';
      h += cont('Instances', mine.length, btn('', 'data-refresh="1"', false, 'refresh') + btn('Connect') + ddBtn('Instance state', instStateMenu(ids)) + ddBtn('Actions', instActionsMenu(ids)) + btn('Launch instances', '', true), '<div class="cld-tablebar">' + searchBox('Find Instance by attribute or tag (case-sensitive)') + '<span class="cld-selwrap">' + sel('', [['', 'All states']], 'data-nu-sel="1" aria-label="Instance state filter"') + '</span>' + pager(0, 1, 'data-x') + '</div>' + (ids.length ? '<div class="cld-selnote">' + ids.length + ' selected: ' + esc(ids.join(', ')) + ' <button type="button" class="cld-linkbtn" data-ec2clear="1">Clear selection</button></div>' : '') + t);
      mainEl.innerHTML = h;
    }
    function viewEc2Global() {
      var list = Object.keys(w.inst).map(function (k) { return w.inst[k]; }).filter(function (i) { return T(i.launched) <= w.clock; });
      var byRegion = {};
      list.forEach(function (i) { var r = byRegion[i.region] || (byRegion[i.region] = { running: 0, stopped: 0, other: 0 }); if (i.stateNow === 'running' || i.stateNow === 'pending') r.running++; else if (i.stateNow === 'stopped' || i.stateNow === 'stopping') r.stopped++; else r.other++; });
      var tot = { running: 0, stopped: 0, other: 0 };
      Object.keys(byRegion).forEach(function (k) { tot.running += byRegion[k].running; tot.stopped += byRegion[k].stopped; tot.other += byRegion[k].other; });
      var h = crumbs([['EC2', 'ec2'], ['EC2 Global View']]) + pageHead('EC2 Global View', '', 'See instances in every Region on one page. Instances are regional; an attacker often launches them in Regions the company never uses.');
      h += cont('Resource summary', null, '', '<div class="cld-tiles">' + '<div class="cld-tile"><span>Enabled Regions</span><b>' + (scn.regions || []).length + '</b></div><div class="cld-tile"><span>Instances (running)</span><b>' + tot.running + '</b></div><div class="cld-tile"><span>Instances (stopped)</span><b>' + tot.stopped + '</b></div><div class="cld-tile"><span>Regions with instances</span><b>' + Object.keys(byRegion).filter(function (k) { return byRegion[k].running + byRegion[k].stopped; }).length + '</b></div></div>');
      h += tabs([['explorer', 'Region explorer'], ['search', 'Global search', 1]], 'explorer', 'data-x');
      var t = '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Region</th><th>Instances (running)</th><th>Stopped</th><th>Terminated</th><th>GuardDuty</th><th></th></tr></thead><tbody>';
      (scn.regions || []).forEach(function (r) {
        var c = byRegion[r[0]] || { running: 0, stopped: 0, other: 0 };
        var gdOn = ((scn.guardduty || {}).regions || []).indexOf(r[0]) >= 0;
        t += '<tr><td>' + esc(longRegion(r[0], r[1])) + ' <span class="cld-muted">' + esc(r[0]) + '</span></td><td>' + (c.running ? '<b>' + c.running + '</b>' : '0') + '</td><td>' + c.stopped + '</td><td>' + c.other + '</td><td>' + (gdOn ? 'Enabled' : '<span class="cld-muted">Not enabled</span>') + '</td><td><button type="button" class="cld-link" data-goregion="' + esc(r[0]) + '">View instances</button></td></tr>';
      });
      h += cont('Region explorer', (scn.regions || []).length, btn('', 'data-refresh="1"', false, 'refresh'), t + '</tbody></table></div>');
      mainEl.innerHTML = h;
    }
    function viewInstance() {
      var i = w.inst[ui.instance];
      if (!i) { ui.view = 'ec2'; viewEc2(); return; }
      var by = E.launchedBy(w, i.id) || i.launchedBy || '';
      var dead = i.stateNow === 'terminated' || i.stateNow === 'shutting-down';
      var stMenu = mi('Stop instance', 'data-act="stopInstance" data-multi="' + esc(i.id) + '"', dead ? 'instance is terminated' : (i.stateNow === 'stopped' || i.stateNow === 'stopping') ? 'already stopped' : '') + mi('Start instance', 'data-nu="Start instance"') + mi('Reboot instance', 'data-nu="Reboot instance"') + mi('Hibernate instance', 'data-nu="Hibernate instance"') + mi('Terminate (delete) instance', 'data-act="terminateInstance" data-multi="' + esc(i.id) + '"', dead ? 'instance is terminated' : '');
      var acMenu = mi('Connect', 'data-nu="Connect"') + '<div class="cld-pop-h">Instance settings</div>' + mi('Change termination protection', actAttrs('disableTermProtection', { instance: i.id }), dead ? 'instance is terminated' : i.termProtection ? '' : 'protection is already off') + '<div class="cld-pop-h">Monitor and troubleshoot</div>' + mi('Show CloudTrail events', 'data-pivot-res="' + esc(i.id) + '"');
      var h = crumbs([['EC2', 'ec2'], ['Instances', 'ec2'], [i.id]]);
      h += pageHead('Instance summary for ' + i.id + (i.name ? ' (' + i.name + ')' : ''), btn('', 'data-refresh="1"', false, 'refresh') + btn('Connect') + ddBtn('Instance state', stMenu) + ddBtn('Actions', acMenu) + btn('CloudTrail events for this instance', 'data-pivot-res="' + esc(i.id) + '"'), 'Updated less than a minute ago');
      h += cont('', null, '', kvg([['Instance ID', '<span class="cld-mono">' + esc(i.id) + '</span>', 1], ['Public IPv4 address', i.publicIp || '-'], ['Private IPv4 addresses', i.privateIp], ['Instance state', status(cap(i.stateNow), stateKind(i.stateNow)), 1], ['Instance type', i.type], ['Availability Zone', i.az], ['AMI ID', i.image], ['Key pair assigned at launch', i.keyName], ['Launch time', F(T(i.launched)) + ' ' + tzl()], ['Launched by (CloudTrail)', by], ['Security groups', i.sg], ['IAM Role', i.profile || '-'], ['Termination protection', i.termProtection ? 'Enabled' : 'Disabled'], ['Region', regionLong(i.region) + ' ' + i.region]], 3));
      var tab = ui.insTab || 'details';
      h += tabs([['details', 'Details'], ['status', 'Status and alarms', 1], ['mon', 'Monitoring', 1], ['sec', 'Security', 1], ['net', 'Networking', 1], ['stor', 'Storage', 1], ['tags', 'Tags']], tab, 'data-instab');
      if (tab === 'tags') h += cont('Tags', Object.keys(i.tags || {}).length, btn('Manage tags'), '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>' + (Object.keys(i.tags || {}).length ? Object.keys(i.tags).map(function (k) { return '<tr><td>' + esc(k) + '</td><td>' + esc(i.tags[k]) + '</td></tr>'; }).join('') : '<tr><td colspan="2" class="cld-muted">No tags.</td></tr>') + '</tbody></table></div>');
      else h += cont('State history', null, '', '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Time (' + tzl() + ')</th><th>State</th></tr></thead><tbody>' + i.history.filter(function (x) { return x[0] <= w.clock; }).map(function (x) { return '<tr><td>' + esc(F(x[0])) + '</td><td>' + status(cap(x[1]), stateKind(x[1])) + '</td></tr>'; }).join('') + '</tbody></table></div>', 'State changes recorded for this instance up to the scenario time.');
      mainEl.innerHTML = h;
    }

    function sevText(s) { return s >= 7 ? 'High' : s >= 4 ? 'Medium' : 'Low'; }
    function sevIcon(s) { var t = sevText(s); return '<span class="cld-sev cld-sev-' + t.toLowerCase() + '" title="' + t + '"></span>'; }
    function viewGd() {
      var gd = scn.guardduty || {};
      var on = (gd.regions || []).indexOf(ui.region) >= 0;
      var h = crumbs([['GuardDuty', 'gd'], ['Findings']]);
      h += pageHead('Findings', ddBtn('Actions', mi('Archive', 'data-nu="Archive"') + mi('Export', 'data-nu="Export"')) + btn('Suppress findings'), 'GuardDuty is regional. Findings appear only in Regions where it is enabled. Showing ' + esc(regionLong(ui.region)) + '.');
      if (!on) { h += '<div class="cld-alert cld-alert-info">' + ic('info') + '<div><b>GuardDuty is not enabled in ' + esc(ui.region + ' ' + regionName(ui.region)) + '.</b><br>No findings are generated here. Enabled in: ' + esc((gd.regions || []).join(', ') || 'none') + '. Switch Region in the top navigation bar.</div></div>'; mainEl.innerHTML = h; return; }
      var list = (gd.findings || []).filter(function (f) { return f.region === ui.region && T(f.createdAt) <= w.clock; }).sort(function (a, b) { return T(b.updatedAt || b.createdAt) - T(a.updatedAt || a.createdAt); });
      var cur = ui.view === 'finding' ? ui.finding : null;
      var t = '<div class="cld-tablebar"><span class="cld-selwrap">' + sel('', [['', 'Current']], 'data-nu-sel="1" aria-label="Finding status"') + '</span>' + searchBox('Add filter criteria') + pager(0, 1, 'data-x') + '</div><div class="cld-tw"><table class="cld-table cld-click"><thead><tr><th class="cld-chk"><span class="cld-box"></span></th><th></th><th>Finding type</th><th>Resource</th><th>Last seen</th><th>Count</th></tr></thead><tbody>';
      if (!list.length) t += '<tr><td colspan="6" class="cld-empty"><b>No findings</b></td></tr>';
      list.forEach(function (f) {
        var res = f.resource && f.resource.accessKeyDetails ? f.resource.accessKeyDetails.userName + ' (' + f.resource.accessKeyDetails.accessKeyId + ')' : (f.resource && f.resource.resourceType) || '';
        t += '<tr class="cld-row' + (cur === f.id ? ' cld-sel' : '') + '" data-finding="' + esc(f.id) + '"><td class="cld-chk"><span class="cld-box' + (cur === f.id ? ' on' : '') + '"></span></td><td>' + sevIcon(f.severity) + '</td><td><span class="cld-blue">' + esc(f.type) + '</span><div class="cld-small cld-muted">' + esc(f.title) + '</div></td><td>' + esc(res) + '</td><td class="cld-nowrap">' + esc(ago(T(f.service.eventLastSeen))) + '</td><td>' + esc(f.service.count) + '</td></tr>';
      });
      t += '</tbody></table></div>';
      var listHtml = cont('', null, '', t);
      var f = cur ? list.filter(function (x) { return x.id === cur; })[0] : null;
      if (f) {
        var a = f.service.action || {}, call = a.awsApiCallAction || {}, rip = call.remoteIpDetails || {}, ak = (f.resource || {}).accessKeyDetails || {};
        var det = '<div class="cld-split"><div class="cld-split-h"><div>' + sevIcon(f.severity) + ' <b>' + esc(f.type) + '</b></div><button type="button" class="cld-tn cld-tn-dark" data-closefinding="1" aria-label="Close">' + ic('close') + '</button></div><p class="cld-small">' + esc(f.title) + '</p>' +
          '<div class="cld-split-b"><div class="cld-actions cld-actions-l">' + (ak.accessKeyId ? btn('CloudTrail events for this key', 'data-pivot-key="' + esc(ak.accessKeyId) + '"') : '') + (ak.userName && w.iam.users[ak.userName] ? btn('Open IAM user', 'data-iamuser="' + esc(ak.userName) + '"') : '') + '</div>' +
          '<h3>Overview</h3>' + kvg([['Severity', sevText(f.severity) + ' (' + f.severity + ')'], ['Region', f.region], ['Count', f.service.count], ['Account ID', f.accountId], ['Created at', f.createdAt], ['Updated at', f.updatedAt], ['Finding ID', f.id], ['Description', f.description]], 2) +
          '<h3>Resource affected</h3>' + kvg([['Resource type', f.resource.resourceType], ['User name', ak.userName], ['User type', ak.userType], ['Principal ID', ak.principalId], ['Access key ID', ak.accessKeyId]], 2) +
          '<h3>Action</h3>' + kvg([['Action type', a.actionType], ['API', call.api], ['Service name', call.serviceName], ['First seen', f.service.eventFirstSeen], ['Last seen', f.service.eventLastSeen]], 2) +
          '<h3>Actor</h3>' + kvg([['Caller IP', rip.ipAddressV4], ['Location', rip.city ? rip.city + ', ' + rip.country : ''], ['Organization', rip.organization], ['User agent', call.userAgent]], 2) +
          '<details class="cld-json"><summary>Findings JSON</summary>' + code(JSON.stringify(f, null, 2)) + '</details></div></div>';
        h += '<div class="cld-gdsplit">' + listHtml + det + '</div>';
      } else h += listHtml;
      mainEl.innerHTML = h;
    }

    function viewActions() {
      var h = crumbs([['Console Home', 'home'], ['Actions taken']]) + pageHead('Actions taken', btn('Restart scenario', 'data-restart="1"'), 'Every response action in this scenario, in scenario time, with its result. Each one also appears in CloudTrail under the kestrel-soc-responder role, and is recorded for your instructor. This page is part of the training simulation, not the real console.');
      var t = '<div class="cld-tw"><table class="cld-table"><thead><tr><th>Time (' + tzl() + ')</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>';
      if (!w.taken.length) t += '<tr><td colspan="4" class="cld-muted">No actions yet.</td></tr>';
      w.taken.forEach(function (x) { t += '<tr><td class="cld-nowrap">' + esc(F(x.t)) + '</td><td>' + esc(x.label) + '</td><td class="cld-mono">' + esc(x.target) + '</td><td>' + (x.ok ? status('Done', 'ok') : status('No change', 'warn')) + ' ' + esc(x.msg) + '</td></tr>'; });
      mainEl.innerHTML = h + cont('Actions', w.taken.length, '', t + '</tbody></table></div>');
    }

    var CONFIRM = {
      deactivateKey: function (a) { return ['Deactivate ' + a.key + '?', 'Every API call signed with this key fails from now on. Anything legitimate that uses it (scripts, pipelines) also stops, so tell the owner. You can reactivate it.', 'Deactivate']; },
      activateKey: function (a) { return ['Activate ' + a.key + '?', 'The key works again for anyone who holds its secret.', 'Activate']; },
      deleteKey: function (a) { return ['Delete ' + a.key + '?', 'Permanent. Keep the key ID in your ticket; CloudTrail still shows its history.', 'Delete']; },
      detachPolicy: function (a) { return ['Remove ' + a.policy.split('/').pop() + ' from ' + a.user + '?', 'The user loses the permissions this policy granted, for keys and console sessions.', 'Remove policy']; },
      attachDenyAll: function (a) { return ['Attach AWSDenyAll to ' + a.user + '?', 'An explicit Deny on every action. It overrides any Allow, including AdministratorAccess, and applies to existing console sessions too. The user stays in place for evidence.', 'Add permissions']; },
      deleteLoginProfile: function (a) { return ['Manage console access for ' + a.user + ': disable access?', 'Deletes the console password (login profile). New console sign-ins fail. A console session that is already open keeps working until it expires unless the user is also denied.', 'Disable access']; },
      stopInstance: function (a) { return ['Stop instance ' + a.instance + '?', 'The instance shuts down and stops billing for compute. Its EBS volume is kept, so the evidence is preserved. Anyone with valid keys can start it again.', 'Stop']; },
      terminateInstance: function (a) { return ['Terminate (delete) instance ' + a.instance + '?', 'Permanent. The root volume is usually deleted with the instance, so snapshot it first if you need it for evidence.', 'Terminate (delete)']; },
      disableTermProtection: function (a) { return ['Change termination protection for ' + a.instance + '?', 'Turns off termination protection (Enable: unchecked) so the instance can be terminated.', 'Save']; },
      blockPublicAccess: function (a) { return ['Edit Block public access (bucket settings) for ' + a.bucket + '?', 'Turns on Block all public access (all four settings). Any public bucket policy or ACL stops working immediately, including legitimate public use.', 'Confirm']; },
      startLogging: function (a) { return ['Start logging on ' + a.trail + '?', 'The trail resumes delivering events, including its data events, to its S3 bucket.', 'Start logging']; }
    };
    function confirmAction(a, multi) {
      var c;
      if (multi && multi.length > 1) {
        var verb = a.type === 'stopInstance' ? 'Stop' : 'Terminate (delete)';
        c = [verb + ' ' + multi.length + ' instances?', multi.join(', ') + '. ' + (CONFIRM[a.type](Object.assign({}, a, { instance: multi[0] }))[1]), verb];
      } else c = (CONFIRM[a.type] || function () { return ['Confirm action', '', 'Confirm']; })(a);
      var m = $('cld-modal');
      m.innerHTML = '<div class="cld-mbox" role="dialog" aria-modal="true"><div class="cld-mhead"><h3>' + esc(c[0]) + '</h3><button type="button" class="cld-tn cld-tn-dark" data-mcancel="1" aria-label="Close">' + ic('close') + '</button></div><div class="cld-mbody"><p>' + esc(c[1]) + '</p><p class="cld-muted cld-small">Takes about ' + (multi && multi.length > 1 ? multi.length + ' minutes' : 'a minute') + ' of scenario time.</p></div><div class="cld-mfoot"><button type="button" class="cld-linkbtn" data-mcancel="1">Cancel</button> <button type="button" class="cld-btn cld-btn-primary" data-mok="1">' + esc(c[2] || 'Confirm') + '</button></div></div>';
      m.hidden = false; m._action = a; m._multi = multi || null;
      var ok = m.querySelector('[data-mok]'); if (ok) ok.focus();
    }
    function runAction(a, multi) {
      var m = $('cld-modal');
      m.innerHTML = '<div class="cld-mbox"><div class="cld-mbody"><p><span class="cld-spin"></span> Working...</p></div></div>';
      setTimeout(function () {
        m.hidden = true;
        var list = multi && multi.length ? multi.map(function (id) { return { type: a.type, instance: id }; }) : [a];
        var before = w.taken.length;
        list.forEach(function (x) { st.actions.push(x); });
        S.saveState();
        rebuild();
        var res = w.taken.slice(before).filter(function (x) { return x.type === a.type; });
        list.forEach(function (x, i) {
          var r = res[i];
          S.log(TOOL, (E.actionInfo[x.type] || {}).label || x.type, [scnId, x.user || '', x.key || x.instance || x.bucket || x.trail || x.policy || '', r ? (r.ok ? 'ok' : 'no change') : '', fmt(w.clock)].filter(Boolean).join(' | '));
        });
        if (multi) ui.ec2Sel = {};
        draw();
        var last = res[res.length - 1];
        toast(res.length > 1 ? res.map(function (r) { return r.msg; }).join(' ') : (last ? last.msg : 'Done.'), res.some(function (r) { return !r.ok; }));
      }, 700);
    }
    function toast(msg, warn) {
      var t = $('cld-toast');
      t.className = 'cld-toast' + (warn ? ' cld-toast-warn' : '');
      t.innerHTML = '<span class="cld-flash-i">' + ic(warn ? 'warn' : 'ok') + '</span><span class="cld-flash-m">' + esc(msg) + '</span><button type="button" class="cld-flash-x" data-flashx="1" aria-label="Dismiss">' + ic('close') + '</button>';
      t.hidden = false;
      clearTimeout(t._h); t._h = setTimeout(function () { t.hidden = true; }, 8000);
    }
    function closePops() { Array.prototype.forEach.call(host.querySelectorAll('.cld-pop'), function (p) { p.hidden = true; }); }
    function placePop(btn, pop) {
      var r = btn.getBoundingClientRect();
      pop.style.left = '0px'; pop.style.top = '0px'; pop.hidden = false;
      var pw = pop.offsetWidth, ph = pop.offsetHeight, vw = window.innerWidth, vh = window.innerHeight;
      var left = r.left; if (left + pw > vw - 8) left = Math.max(8, r.right - pw);
      var top = r.bottom + 4; if (top + ph > vh - 8 && r.top - ph - 4 > 8) top = r.top - ph - 4;
      pop.style.left = left + 'px'; pop.style.top = top + 'px';
    }
    function onWinScroll(e) { if (!host.isConnected) { window.removeEventListener('scroll', onWinScroll, true); return; } if (e.target && e.target.closest && e.target.closest('.cld-pop')) return; closePops(); }
    window.addEventListener('scroll', onWinScroll, true);
    function go(view, extra) {
      var keepPage = view === 'trail' && ui.view === 'event';
      ui.view = view; if (!keepPage) ui.page = 0; ui.navOpen = false;
      if (extra) for (var k in extra) ui[k] = extra[k];
      draw();
      var sec = host.querySelector('.cld-main'); if (sec) sec.scrollTop = 0;
    }
    function pivot(f, label) { ui.cf = { range: 'all' }; for (var k in f) ui.cf[k] = f[k]; ui.cfAttr = Object.keys(f)[0] || 'name'; ui.ctTab = 'events'; S.log(TOOL, 'pivot CloudTrail', label); go('trail'); }
    function navK(k) {
      if (k.indexOf('ct:') === 0) { ui.ctTab = k.slice(3); go('trail'); return; }
      if (k.indexOf('iam:') === 0) { ui.iamTab = k.slice(4); go('iam'); return; }
      go(k);
    }
    function setRegion(r) { ui.region = r; S.log(TOOL, 'switch region', r); if (ui.view === 'instance') ui.view = 'ec2'; if (ui.view === 'finding') ui.view = 'gd'; draw(); }
    function globalSearch(q) {
      q = String(q || '').trim().toLowerCase();
      if (!q) return;
      var map = [['cloudtrail', 'trail'], ['trail', 'trail'], ['event', 'trail'], ['iam', 'iam'], ['user', 'iam'], ['role', 'iam'], ['polic', 'iam'], ['key', 'iam'], ['s3', 's3'], ['bucket', 's3'], ['ec2', 'ec2'], ['instance', 'ec2'], ['global view', 'ec2global'], ['guardduty', 'gd'], ['finding', 'gd'], ['threat', 'gd']];
      var hit = map.filter(function (m) { return q.indexOf(m[0]) >= 0 || m[0].indexOf(q) === 0; })[0];
      if (hit) { go(hit[1]); return; }
      notUsed(host, 'No services match "' + q + '". Search');
    }

    host.addEventListener('click', function (e) {
      var t = e.target.closest ? e.target.closest('button, tr, a') : null;
      if (!t || !host.contains(t)) { closePops(); return; }
      var ds = t.dataset || {};
      if (ds.dd) { var pop = t.parentNode.querySelector('.cld-pop'); var was = pop && !pop.hidden; closePops(); if (pop && !was) placePop(t, pop); return; }
      closePops();
      if (ds.nu) { notUsed(host, ds.nu); return; }
      if (ds.x) return;
      if (ds.flashx) { $('cld-toast').hidden = true; return; }
      if (ds.navtoggle) { ui.navOpen = !ui.navOpen; root.classList.toggle('cld-navopen', ui.navOpen); return; }
      if (ds.navgrp) { ui.navx[ds.navgrp] = !ui.navx[ds.navgrp]; drawNav(); return; }
      if (ds.mcancel) { $('cld-modal').hidden = true; return; }
      if (ds.mok) { var md = $('cld-modal'), act = md._action; if (act) runAction(act, md._multi); return; }
      if (ds.wait) {
        st.actions.push({ type: 'wait', minutes: Number(ds.wait) }); S.saveState(); rebuild();
        S.log(TOOL, 'advance clock', scnId + ' +' + ds.wait + ' min to ' + fmt(w.clock));
        draw(); toast('Scenario time is now ' + F(w.clock, true) + ' ' + tzl() + '.'); return;
      }
      if (ds.refresh) { draw(); toast('Refreshed. Showing data up to ' + F(w.clock, true) + ' ' + tzl() + '.'); return; }
      if (ds.restart) { var m = $('cld-modal'); m.innerHTML = '<div class="cld-mbox"><div class="cld-mhead"><h3>Restart this scenario?</h3></div><div class="cld-mbody"><p>Clears every action you took and resets the clock to the start.</p></div><div class="cld-mfoot"><button type="button" class="cld-linkbtn" data-mcancel="1">Cancel</button> <button type="button" class="cld-btn cld-btn-primary" data-mrestart="1">Restart</button></div></div>'; m.hidden = false; return; }
      if (ds.mrestart) { st.actions = []; S.saveState(); S.log(TOOL, 'restart scenario', scnId); rebuild(); $('cld-modal').hidden = true; ui.ec2Sel = {}; go('home'); return; }
      if (ds.act) {
        var a = { type: ds.act };
        ['user', 'key', 'policy', 'instance', 'bucket', 'trail'].forEach(function (k) { if (ds[k]) a[k] = ds[k]; });
        var multi = ds.multi ? ds.multi.split(',').filter(Boolean) : null;
        if (multi && multi.length) { a.instance = multi[0]; confirmAction(a, multi.length > 1 ? multi : null); }
        else if (multi) { notUsed(host, 'Select an instance first. Instance state'); }
        else confirmAction(a);
        return;
      }
      if (ds.copy || ds.copyrec) {
        var txt = ds.copy || (function () { var r = w.records.filter(function (x) { return x._id === ui.evt; })[0]; return r ? pretty(r) : ''; })();
        try { navigator.clipboard.writeText(txt).then(function () { toast('Copied to clipboard.'); }, function () { toast('Copy is not available here; select the text instead.', true); }); } catch (err) { toast('Copy is not available here; select the text instead.', true); }
        return;
      }
      if (ds.setregion) { setRegion(ds.setregion); return; }
      if (ds.navk) { navK(ds.navk); return; }
      if (ds.nav) { go(ds.nav); return; }
      if (ds.iutab) { ui.iuTab = ds.iutab; viewIamUser(); return; }
      if (ds.iptab) { ui.ipTab = ds.iptab; viewPolicy(); return; }
      if (ds.irtab) { ui.irTab = ds.irtab; viewRole(); return; }
      if (ds.btab) { ui.bTab = ds.btab; viewBucket(); return; }
      if (ds.instab) { ui.insTab = ds.instab; viewInstance(); return; }
      if (ds.page != null && ds.page !== '') { ui.page = Number(ds.page); drawEvents(); return; }
      if (ds.cfclear) { ui.cf = { range: 'all' }; ui.page = 0; viewTrail(); return; }
      if (ds.cfrm) { delete ui.cf[ds.cfrm]; ui.page = 0; viewTrail(); return; }
      if (ds.pivotKey) { pivot({ key: ds.pivotKey }, 'key ' + ds.pivotKey); return; }
      if (ds.pivotIp) { pivot({ ip: ds.pivotIp }, 'ip ' + ds.pivotIp); return; }
      if (ds.pivotUser) { pivot({ user: ds.pivotUser }, 'user ' + ds.pivotUser); return; }
      if (ds.pivotRes) { pivot({ res: ds.pivotRes }, 'resource ' + ds.pivotRes); return; }
      if (ds.goregion) { ui.region = ds.goregion; S.log(TOOL, 'switch region', ds.goregion); go('ec2'); return; }
      if (ds.ec2clear) { ui.ec2Sel = {}; viewEc2(); return; }
      if (ds.ec2chk) { ui.ec2Sel[ds.ec2chk] = !ui.ec2Sel[ds.ec2chk]; viewEc2(); return; }
      if (ds.ec2pick) { var was2 = ui.ec2Sel[ds.ec2pick] && selIds().length === 1; ui.ec2Sel = {}; if (!was2) ui.ec2Sel[ds.ec2pick] = true; viewEc2(); return; }
      if (ds.closefinding) { ui.view = 'gd'; ui.finding = null; viewGd(); return; }
      if (ds.evt) { S.log(TOOL, 'open CloudTrail event', ds.evt); go('event', { evt: ds.evt }); return; }
      if (ds.iamuser) { S.log(TOOL, 'open IAM user', ds.iamuser); go('iamuser', { iamuser: ds.iamuser, iuTab: 'permissions' }); return; }
      if (ds.policy) { go('iampolicy', { policy: ds.policy, ipTab: 'permissions' }); return; }
      if (ds.role) { go('iamrole', { role: ds.role, irTab: 'permissions' }); return; }
      if (ds.bucket) { go('bucket', { bucket: ds.bucket, bTab: 'objects' }); return; }
      if (ds.instance) { go('instance', { instance: ds.instance, insTab: 'details' }); return; }
      if (ds.finding) { S.log(TOOL, 'open finding', ds.finding); go('finding', { finding: ds.finding }); return; }
    });
    host.addEventListener('change', function (e) {
      var t = e.target, ds = t.dataset || {};
      if (ds.tzsel) { ui.tz = t.value; draw(); return; }
      if (ds.nuSel) { notUsed(host, 'Filter'); t.selectedIndex = 0; return; }
      if (ds.cfattr) { ui.cfAttr = t.value; viewTrail(); var inp = host.querySelector('.cld-lk-v [data-cf]'); if (inp) inp.focus(); return; }
      if (ds.cf) {
        ui.cf[ds.cf] = t.value; ui.page = 0;
        S.log(TOOL, 'filter CloudTrail', Object.keys(ui.cf).filter(function (k) { return ui.cf[k]; }).map(function (k) { return k + '=' + ui.cf[k]; }).join(' '));
        viewTrail();
      }
    });
    host.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { closePops(); if (!$('cld-modal').hidden) $('cld-modal').hidden = true; }
      if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
        if (e.target.id === 'cld-gs') { globalSearch(e.target.value); e.target.value = ''; }
        else if (e.target.getAttribute('data-nu-input')) notUsed(host, 'Search');
        e.target.blur();
      }
    });
    draw();
  }

  S.register({ id: TOOL, name: 'Kestrel Cloud Console', category: 'Identity and cloud', description: 'Cloud management console: IAM users and access keys, CloudTrail event history, S3, EC2 in every region and threat findings, with containment actions.', render: render });
})();
