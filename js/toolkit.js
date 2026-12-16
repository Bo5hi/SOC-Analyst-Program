(function () {
  var T = window.SOC_TOOLS = { list: [], byId: {}, catalogs: {} };
  window.SOC_TOOLDATA = window.SOC_TOOLDATA || {};
  var base = window.SOC_BASE || '';

  function enc(s) { return encodeURIComponent(String(s)); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  T.esc = esc;

  T.register = function (tool) {
    if (!tool || !tool.id || T.byId[tool.id]) return;
    T.byId[tool.id] = tool;
    T.list.push(tool);
  };

  T.registerData = function (toolId, scenarioId, data) {
    var m = window.SOC_TOOLDATA[toolId] || (window.SOC_TOOLDATA[toolId] = {});
    m[scenarioId] = data;
  };

  T.registerCatalog = function (toolId, items) {
    T.catalogs[toolId] = items || [];
  };

  var loaded = {};
  T.loadScript = function (src) {
    src = base + src;
    if (loaded[src]) return loaded[src];
    loaded[src] = new Promise(function (resolve, reject) {
      var s = document.createElement('script');
      s.src = src;
      s.onload = function () { resolve(); };
      s.onerror = function () { delete loaded[src]; reject(new Error('Could not load ' + src)); };
      document.head.appendChild(s);
    });
    return loaded[src];
  };

  T.loadData = function (toolId, scenarioId) {
    var have = window.SOC_TOOLDATA[toolId] && window.SOC_TOOLDATA[toolId][scenarioId];
    if (have) return Promise.resolve(have);
    if (!/^[a-z0-9_-]+$/i.test(scenarioId || '')) return Promise.reject(new Error('Unknown scenario'));
    return T.loadScript('data/tools/' + toolId + '/' + scenarioId + '.js').then(function () {
      var d = window.SOC_TOOLDATA[toolId] && window.SOC_TOOLDATA[toolId][scenarioId];
      if (!d) throw new Error('Scenario ' + scenarioId + ' did not register');
      return d;
    });
  };

  T.loadCatalog = function (toolId) {
    if (T.catalogs[toolId]) return Promise.resolve(T.catalogs[toolId]);
    return T.loadScript('data/tools/' + toolId + '/catalog.js').then(function () { return T.catalogs[toolId] || []; }, function () { return []; });
  };

  T.href = function (id, params) {
    var q = params ? Object.keys(params).filter(function (k) { return params[k] != null && params[k] !== ''; }).map(function (k) { return enc(k) + '=' + enc(params[k]); }).join('&') : '';
    return '#tool/' + id + (q ? '?' + q : '');
  };

  T.parseHash = function (hash) {
    var h = String(hash || '').replace(/^#/, '');
    if (h.indexOf('tool/') !== 0) return null;
    var rest = h.slice(5), qi = rest.indexOf('?');
    var id = qi < 0 ? rest : rest.slice(0, qi), params = {};
    if (qi >= 0) rest.slice(qi + 1).split('&').forEach(function (p) {
      if (!p) return;
      var i = p.indexOf('=');
      var k = decodeURIComponent(i < 0 ? p : p.slice(0, i)), v = i < 0 ? '' : decodeURIComponent(p.slice(i + 1).replace(/\+/g, ' '));
      params[k] = v;
    });
    return { id: decodeURIComponent(id), params: params };
  };

  var saveTimer = null;
  T.log = function (toolId, action, detail) {
    var S = window.SOC;
    if (!S || !S.data) return;
    var l = S.data.toolLog || (S.data.toolLog = []);
    l.push({ tool: toolId, action: String(action).slice(0, 80), detail: String(detail == null ? '' : detail).slice(0, 300), at: new Date().toISOString() });
    if (l.length > 400) l.splice(0, l.length - 400);
    if (S.save && S.user) {
      clearTimeout(saveTimer);
      saveTimer = setTimeout(function () { S.save(); }, 4000);
    }
  };

  T.state = function (toolId, scenarioId) {
    var S = window.SOC;
    if (!S || !S.data) return {};
    var all = S.data.toolState || (S.data.toolState = {});
    var k = toolId + '__' + (scenarioId || 'default');
    return all[k] || (all[k] = {});
  };
  T.saveState = function () {
    var S = window.SOC;
    if (S && S.save && S.user) { clearTimeout(saveTimer); saveTimer = setTimeout(function () { S.save(); }, 1500); }
  };

  T.renderHome = function (main) {
    var html = '<section class="page-head"><div><div class="eyebrow">Analyst tools</div><h1>Tools</h1><p class="muted">Everything a Kestrel SOC analyst uses, built into this site. Labs open the right tool with the right data; you can also open any tool here and practice.</p></div></section>';
    html += '<div class="tool-grid">';
    var extra = window.SOC_EXTRA_TOOLS || [];
    extra.concat(T.list).forEach(function (t) {
      var href = t.href || T.href(t.id);
      html += '<a class="card tool-card" href="' + esc(href) + '"><div class="eyebrow">' + esc(t.category || 'Tool') + '</div><h3>' + esc(t.name) + '</h3><p class="muted">' + esc(t.description || '') + '</p></a>';
    });
    html += '</div>';
    main.innerHTML = html;
  };

  T.renderTool = function (main, id, params) {
    var tool = T.byId[id];
    if (!tool) {
      main.innerHTML = '<div class="notice">That tool is not available. <a href="#tools">See all tools</a></div>';
      return;
    }
    var head = '<div class="tool-bar"><a href="#tools" class="muted small">All tools</a>';
    if (params && params.back && params.back.charAt(0) === '#') head += '<a class="btn btn-ghost btn-sm" href="' + esc(params.back) + '">' + (/^#console/.test(params.back) ? 'Back to the SOC Console' : /^#search/.test(params.back) ? 'Back to Search' : 'Back to the lab') + '</a>';
    head += '</div>';
    var note = tool.realTool ? '' : '<p class="tool-note muted small">Training simulation built for the MCCoE SOC Analyst Program. Its layout follows common industry tools so the skills transfer; it is not affiliated with or endorsed by any vendor.</p>';
    main.innerHTML = head + '<div class="tool-host" id="tool-host"></div>' + note;
    var host = main.querySelector('#tool-host');
    try {
      tool.render(host, params || {});
    } catch (e) {
      host.innerHTML = '<div class="notice">This tool hit an error: ' + esc(e.message) + '</div>';
    }
  };
})();
