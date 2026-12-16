(function () {
  var AL = (function () {
    function buildIndex(ent) {
      var idx = { version: ent.version, attackVersion: ent.attackVersion || '15', note: ent.note || '', platforms: ent.platforms, tactics: [], tacticByCode: {}, byId: {}, list: [] };
      ent.tactics.forEach(function (t) {
        var o = { id: t[0], code: t[1], short: t[2], name: t[3], techs: [] };
        idx.tactics.push(o);
        idx.tacticByCode[t[1]] = o;
      });
      ent.techniques.forEach(function (row) {
        var tech = { id: row[0], name: row[1], tactics: row[2].split(' '), platforms: (row[3] || '').split(''), parent: null, subs: [] };
        idx.byId[tech.id] = tech;
        idx.list.push(tech);
        tech.tactics.forEach(function (c) { if (idx.tacticByCode[c]) idx.tacticByCode[c].techs.push(tech); });
        (row[4] || []).forEach(function (s) {
          var sub = { id: tech.id + '.' + s[0], name: s[1], tactics: tech.tactics, platforms: s[2] ? s[2].split('') : tech.platforms, parent: tech, subs: [] };
          tech.subs.push(sub);
          idx.byId[sub.id] = sub;
          idx.list.push(sub);
        });
      });
      idx.tactics.forEach(function (t) { t.techs.sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; }); });
      return idx;
    }

    function fullName(t) { return t.parent ? t.parent.name + ': ' + t.name : t.name; }

    function hasScore(c) { return !!c && typeof c.score === 'number' && !isNaN(c.score); }
    function isMember(c, minScore) { return hasScore(c) && (minScore == null || c.score >= minScore); }
    function annotated(c) { return !!c && (hasScore(c) || !!c.color || !!c.comment || c.enabled === false); }

    function combine(layers, op, minScore) {
      var ids = {};
      layers.forEach(function (l) { Object.keys(l.cells || {}).forEach(function (id) { if (isMember(l.cells[id], minScore)) ids[id] = true; }); });
      var out = {};
      Object.keys(ids).sort().forEach(function (id) {
        var inL = layers.filter(function (l) { return isMember((l.cells || {})[id], minScore); });
        var keep;
        if (op === 'union') keep = inL.length > 0;
        else if (op === 'intersection') keep = inL.length === layers.length;
        else keep = isMember((layers[0].cells || {})[id], minScore) && inL.length === 1;
        if (!keep) return;
        var comments = inL.filter(function (l) { return l.cells[id].comment; }).map(function (l) { return l.name + ': ' + l.cells[id].comment; });
        out[id] = { score: op === 'difference' ? layers[0].cells[id].score : inL.length };
        if (comments.length) out[id].comment = comments.join(' | ');
      });
      return out;
    }

    function hex8(c) {
      c = String(c || '').replace('#', '');
      if (c.length === 6) c += 'ff';
      return '#' + c.toLowerCase();
    }

    function toNavigator(layer, idx) {
      var techs = [];
      Object.keys(layer.cells || {}).sort().forEach(function (id) {
        var t = idx.byId[id], c = layer.cells[id];
        if (!t || !annotated(c)) return;
        t.tactics.forEach(function (code) {
          var e = { techniqueID: id, tactic: idx.tacticByCode[code].short, color: c.color || '', comment: c.comment || '', enabled: c.enabled !== false, metadata: [], links: [], showSubtechniques: false };
          if (hasScore(c)) e.score = c.score;
          techs.push(e);
        });
      });
      var g = layer.gradient || defaultGradient();
      return {
        name: layer.name,
        versions: { attack: idx.attackVersion, navigator: '4.9.1', layer: '4.5' },
        domain: 'enterprise-attack',
        description: layer.desc || '',
        filters: { platforms: Object.keys(idx.platforms).map(function (k) { return idx.platforms[k]; }) },
        sorting: 0,
        layout: { layout: 'side', aggregateFunction: 'average', showID: false, showName: true, showAggregateScores: false, countUnscored: false, expandedSubtechniques: 'none' },
        hideDisabled: false,
        techniques: techs,
        gradient: { colors: g.colors.map(hex8), minValue: g.min, maxValue: g.max },
        legendItems: (layer.legend || []).map(function (l) { return { label: l.label, color: l.color }; }),
        metadata: [], links: [],
        showTacticRowBackground: false, tacticRowBackground: '#dddddd',
        selectTechniquesAcrossTactics: true, selectSubtechniquesWithParent: false, selectVisibleTechniques: false
      };
    }

    function fromNavigator(obj, idx) {
      var res = { layer: null, unknown: [], errors: [] };
      if (!obj || typeof obj !== 'object' || !Array.isArray(obj.techniques)) { res.errors.push('That is not an ATT&CK Navigator layer: there is no "techniques" list.'); return res; }
      if (obj.domain && obj.domain !== 'enterprise-attack') res.errors.push('Only enterprise-attack layers can be imported (this one is ' + obj.domain + ').');
      if (res.errors.length) return res;
      var cells = {};
      obj.techniques.forEach(function (e) {
        var id = String(e.techniqueID || '').toUpperCase();
        if (!idx.byId[id]) { if (id && res.unknown.indexOf(id) < 0) res.unknown.push(id); return; }
        if (cells[id]) return;
        var c = {};
        if (typeof e.score === 'number') c.score = e.score;
        if (e.color) c.color = String(e.color).slice(0, 7);
        if (e.comment) c.comment = String(e.comment).slice(0, 500);
        if (e.enabled === false) c.enabled = false;
        if (annotated(c)) cells[id] = c;
      });
      var g = obj.gradient && Array.isArray(obj.gradient.colors) && obj.gradient.colors.length ? { min: +obj.gradient.minValue || 0, max: obj.gradient.maxValue == null ? 100 : +obj.gradient.maxValue, colors: obj.gradient.colors.slice(0, 3).map(function (c) { return String(c).slice(0, 7); }) } : defaultGradient();
      res.layer = { name: String(obj.name || 'Imported layer').slice(0, 60), desc: String(obj.description || '').slice(0, 500), cells: cells, gradient: g, legend: (obj.legendItems || []).slice(0, 12).map(function (l) { return { label: String(l.label || '').slice(0, 60), color: String(l.color || '#cccccc').slice(0, 7) }; }) };
      return res;
    }

    function defaultGradient() { return { min: 0, max: 100, colors: ['#ff6666', '#ffe766', '#8ec843'] }; }

    function parseHex(c) { c = String(c || '').replace('#', ''); if (c.length === 3) c = c[0] + c[0] + c[1] + c[1] + c[2] + c[2]; var n = parseInt(c.slice(0, 6), 16); return isNaN(n) ? [255, 255, 255] : [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
    function toHex(rgb) { return '#' + rgb.map(function (v) { var s = Math.round(Math.max(0, Math.min(255, v))).toString(16); return s.length < 2 ? '0' + s : s; }).join(''); }
    function gradientColor(score, g) {
      g = g || defaultGradient();
      var cols = g.colors.length ? g.colors : defaultGradient().colors;
      if (cols.length === 1) return toHex(parseHex(cols[0]));
      var span = g.max - g.min;
      var t = span === 0 ? 1 : (score - g.min) / span;
      t = Math.max(0, Math.min(1, t));
      var seg = t * (cols.length - 1), i = Math.min(Math.floor(seg), cols.length - 2), f = seg - i;
      var a = parseHex(cols[i]), b = parseHex(cols[i + 1]);
      return toHex([a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f]);
    }
    function textColor(bg) { var c = parseHex(bg); var l = (0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]) / 255; return l > 0.6 ? '#1b2130' : '#ffffff'; }

    return { buildIndex: buildIndex, fullName: fullName, hasScore: hasScore, isMember: isMember, annotated: annotated, combine: combine, toNavigator: toNavigator, fromNavigator: fromNavigator, defaultGradient: defaultGradient, gradientColor: gradientColor, textColor: textColor };
  })();

  if (typeof module !== 'undefined' && module.exports) module.exports = AL;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;

  var T = window.SOC_TOOLS, esc = T.esc;
  var NAV = 'vendor/attack-navigator/index.html';

  function layerUrls(sid, data) {
    return ((data && data.layers) || []).map(function (l, i) { return 'layers/kestrel/' + sid + '-' + (i + 1) + '.json'; });
  }
  function navSrc(urls) {
    return NAV + (urls.length ? '#' + urls.map(function (u) { return 'layerURL=' + encodeURIComponent(u); }).join('&') : '');
  }
  function paras(text) {
    return String(text || '').split(/\n\s*\n/).filter(function (p) { return p.trim(); }).map(function (p) { return '<p>' + esc(p.trim()) + '</p>'; }).join('');
  }
  var keep = null;
  function keeper() {
    if (keep) return keep;
    var box = document.createElement('div');
    box.className = 'emb-keep';
    box.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;display:none;z-index:5;';
    document.body.appendChild(box);
    keep = { box: box, frame: null, src: '', slot: null };
    function place() {
      var slot = keep.slot;
      if (!slot || !document.body.contains(slot) || !/^#tool\/attack/.test(window.location.hash)) { box.style.display = 'none'; keep.slot = null; return; }
      var h = Math.max(window.innerWidth < 760 ? 520 : 600, window.innerHeight - 84);
      slot.style.height = h + 'px';
      var r = slot.getBoundingClientRect();
      box.style.display = 'block';
      box.style.left = (r.left + window.scrollX) + 'px';
      box.style.top = (r.top + window.scrollY) + 'px';
      box.style.width = r.width + 'px';
      box.style.height = h + 'px';
    }
    keep.place = place;
    window.addEventListener('resize', place);
    window.addEventListener('hashchange', function () { setTimeout(place, 0); });
    if (window.ResizeObserver) { keep.ro = new ResizeObserver(place); keep.ro.observe(document.body); }
    setInterval(function () { if (keep.slot) place(); }, 1000);
    return keep;
  }
  function attachFrame(slot, src, fresh) {
    var k = keeper();
    if (fresh || !k.frame || k.src !== src) {
      if (k.frame) k.box.removeChild(k.frame);
      var f = document.createElement('iframe');
      f.className = 'emb-frame';
      f.title = 'MITRE ATT&CK Navigator';
      f.style.cssText = 'width:100%;height:100%;border:1px solid var(--line, #d0d4da);border-radius:6px;background:#fff;';
      f.src = src;
      k.box.appendChild(f);
      k.frame = f;
      k.src = src;
    }
    k.slot = slot;
    k.place();
  }

  function render(host, params) {
    var sid = params.scenario || '';
    if (!sid || sid === 'blank') return page(host, params, sid, null);
    host.innerHTML = '<div class="notice">Loading the scenario layers...</div>';
    T.loadData('attack', sid).then(function (d) { page(host, params, sid, d); }, function (e) {
      host.innerHTML = '<div class="notice">Could not load scenario "' + esc(sid) + '": ' + esc(e.message) + '. <a href="' + esc(T.href('attack', { back: params.back })) + '">Open the ATT&amp;CK Navigator without layers</a></div>';
    });
  }

  function page(host, params, sid, data) {
    var urls = layerUrls(sid, data), src = navSrc(urls);
    var served = /^https?:$/.test(window.location.protocol);
    var html = '<section class="emb emb-attack"><div class="emb-head"><div><div class="eyebrow">Frameworks</div><h1 class="emb-title">ATT&amp;CK Navigator</h1>' +
      '<div class="emb-sub muted small">' + esc(data ? data.title : 'No layers loaded: use Create New Layer, Enterprise ATT&CK v20') + '</div></div>' +
      '<div class="emb-actions">' + (served ? '<button type="button" class="btn btn-ghost btn-sm" data-act="reload">' + (urls.length ? 'Reload the scenario layers' : 'Restart the Navigator') + '</button><a class="btn btn-ghost btn-sm" target="_blank" rel="noopener" href="' + esc(src) + '">Open in a new tab</a>' : '') + '</div></div>';
    if (!sid) html += '<div class="emb-chips muted small">Practice layers: <span class="emb-cat">loading...</span></div>';
    if (data) {
      html += '<details class="emb-brief" open><summary>Scenario brief</summary>' + paras(data.intro) +
        '<p class="small"><strong>Layers loaded (one tab each, in this order):</strong></p><ol class="small emb-layers">' + data.layers.map(function (l) { return '<li><strong>' + esc(l.name) + '</strong>' + (l.description ? ': ' + esc(l.description) : '') + '</li>'; }).join('') + '</ol></details>';
    }
    if (served) {
      html += '<p class="emb-warn small"><strong>The Navigator does not save to your account.</strong> Your layers stay open while you move between this page and the lab, but they are lost if you reload or close the browser tab, or open a different scenario. Write your answers down as you go.</p>' +
        '<p class="emb-phone small">The Navigator is built for a laptop or desktop screen. On a phone it still works, but you will scroll a lot; a laptop is much easier.</p>' +
        '<div class="emb-frame-wrap emb-slot"></div>';
    } else {
      html += '<div class="notice emb-fileonly"><strong>The ATT&amp;CK Navigator needs the course site to be served over http.</strong> This page was opened straight from a file (file://), and browsers do not run the Navigator that way. On the hosted course site it opens right here with the scenario layers loaded.<br><br>' +
        'To run it on your own computer, open a terminal in the site folder, run <code>python -m http.server 8000</code> and browse to <code>http://localhost:8000/</code>. (Instructor and developer use; students use the hosted site.)</div>';
    }
    html += '<p class="emb-attrib muted small">MITRE ATT&amp;CK Navigator, Apache License 2.0. ATT&amp;CK data &copy; The MITRE Corporation, used under the ATT&amp;CK Terms of Use.</p></section>';
    host.innerHTML = html;

    var slot = host.querySelector('.emb-slot');
    if (slot) {
      var k = keeper();
      if (k.frame && k.src !== src && !window.confirm('Open these layers? The Navigator layers you were working on in another scenario will be closed.')) {
        window.history.back();
        return;
      }
      attachFrame(slot, src, false);
    }
    var reload = host.querySelector('[data-act="reload"]');
    if (reload) reload.addEventListener('click', function () {
      if (!window.confirm('Reload the Navigator? Every change you made to the layers is lost.')) return;
      attachFrame(slot, navSrc(urls), true);
      T.log('attack', 'layers reloaded', sid || 'blank');
    });
    if (!sid) T.loadCatalog('attack').then(function (cat) {
      var box = host.querySelector('.emb-cat');
      if (!box) return;
      box.outerHTML = cat.length ? cat.map(function (c) { return '<a class="emb-chip" href="' + esc(T.href('attack', { scenario: c.id, back: params.back })) + '">' + esc(c.title) + '</a>'; }).join('') : 'none installed';
    });
    T.log('attack', 'navigator opened', sid || 'blank');
  }

  T.register({
    id: 'attack',
    realTool: true,
    name: 'ATT&CK Navigator',
    category: 'Vulnerability and frameworks',
    description: 'The real MITRE ATT&CK Navigator with the course\'s scenario layers: score, color and comment techniques, filter, sort, and create layers from other layers to find detection coverage and gaps.',
    render: render
  });
})();
