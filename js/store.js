(function () {
  var cfg = window.SOC_CONFIG;
  var SOC = window.SOC = { user: null, data: {}, db: null, cloud: true, preview: false };

  try {
    if (window.firebase) {
      if (!firebase.apps.length) firebase.initializeApp(cfg.firebase);
      SOC.db = firebase.database();
    }
  } catch (e) { SOC.db = null; }

  function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function lsDel(k) { try { localStorage.removeItem(k); } catch (e) {} }

  function encodePass(str) {
    try { return 'b64:' + btoa(unescape(encodeURIComponent(str || ''))); } catch (e) { return 'p:' + str; }
  }
  function passMatches(entered, stored) {
    if (!stored || !entered) return false;
    return entered === stored || encodePass(entered) === stored;
  }

  SOC.login = function (name, pass, cb) {
    if (!SOC.db) return cb('Cannot reach the MCCoE database. Check your internet connection.');
    SOC.db.ref(cfg.registryPath).once('value').then(function (snap) {
      var found = null;
      snap.forEach(function (child) {
        var d = child.val();
        if (d && d.name && d.name.toLowerCase() === name.toLowerCase()) {
          found = { id: child.key, name: d.name, assignedId: d.assignedId || '', password: d.password, status: d.status || 'approved', mustChange: !!d.mustChangePassword };
        }
      });
      if (!found) return cb('Name not found. Check the spelling or ask your instructor.');
      if (!passMatches(pass, found.password)) return cb('Incorrect password. Try again or ask your instructor to reset it.');
      if (found.status === 'pending') return cb('Your account is waiting for instructor approval.');
      if (found.mustChange) return cb('Sign in to the MCCoE Hub once to set your own password, then come back here.');
      SOC.setUser({ id: found.id, name: found.name, assignedId: found.assignedId });
      cb(null);
    }).catch(function () {
      cb('Cannot reach the MCCoE database. Check your internet connection.');
    });
  };

  SOC.setUser = function (u) {
    SOC.user = u;
    lsSet('soc_session', JSON.stringify(u));
  };

  SOC.restoreSession = function () {
    var p = new URLSearchParams(location.search);
    if (p.get('preview') === '1') {
      SOC.preview = true;
      SOC.user = { id: 'preview', name: 'Instructor Preview', assignedId: '' };
      return true;
    }
    if (p.get('name') && p.get('id')) {
      SOC.setUser({ id: p.get('id'), name: p.get('name'), assignedId: '' });
      history.replaceState(null, '', location.pathname + location.hash);
      return true;
    }
    var s = lsGet('soc_session');
    if (s) {
      try { SOC.user = JSON.parse(s); return !!(SOC.user && SOC.user.id); } catch (e) {}
    }
    return false;
  };

  SOC.signOut = function () {
    lsDel('soc_session');
    SOC.user = null;
    SOC.data = {};
  };

  function localKey() { return 'soc_data_' + SOC.user.id; }

  SOC.load = function (cb) {
    var local = null;
    try { local = JSON.parse(lsGet(localKey()) || 'null'); } catch (e) {}
    if (SOC.preview || !SOC.db) {
      SOC.cloud = !!SOC.db && !SOC.preview;
      SOC.data = local || {};
      return cb();
    }
    SOC.db.ref(cfg.dataPath + '/' + SOC.user.id).once('value').then(function (snap) {
      var remote = snap.val();
      var useRemote = remote && (!local || (remote.lastActivity || '') >= (local.lastActivity || ''));
      SOC.data = useRemote ? remote : (local || {});
      SOC.cloud = true;
      cb();
      if (local && !useRemote) SOC.save();
    }).catch(function () {
      SOC.cloud = false;
      SOC.data = local || {};
      cb();
    });
  };

  SOC.save = function () {
    var d = SOC.data;
    d.name = SOC.user.name;
    d.id = SOC.user.id;
    if (SOC.user.assignedId) d.assignedId = SOC.user.assignedId;
    d.lastActivity = new Date().toISOString();
    lsSet(localKey(), JSON.stringify(d));
    if (SOC.preview || !SOC.db) return;
    SOC.db.ref(cfg.dataPath + '/' + SOC.user.id).set(JSON.parse(JSON.stringify(d))).then(function () {
      if (!SOC.cloud) { SOC.cloud = true; if (SOC.onCloudChange) SOC.onCloudChange(); }
    }).catch(function () {
      if (SOC.cloud) { SOC.cloud = false; if (SOC.onCloudChange) SOC.onCloudChange(); }
    });
  };

  SOC.dayKey = function (w, d) { return 'w' + w + 'd' + d; };
  SOC.day = function (w, d) {
    var days = SOC.data.days || (SOC.data.days = {});
    var k = SOC.dayKey(w, d);
    return days[k] || (days[k] = {});
  };
  SOC.peekDay = function (w, d) {
    return (SOC.data.days && SOC.data.days[SOC.dayKey(w, d)]) || {};
  };
})();
