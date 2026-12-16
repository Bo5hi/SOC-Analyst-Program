(function () {
  var P = window.SOC_PLACEMENT = {};

  P.correct = function (item, zone) {
    var z = item.zones || [];
    return z.length ? z.indexOf(zone) >= 0 : !zone;
  };

  P.score = function (sc, placed) {
    placed = placed || {};
    var items = sc.items || [], ok = 0, per = {};
    items.forEach(function (it) { per[it.id] = P.correct(it, placed[it.id] || null); if (per[it.id]) ok++; });
    return { correct: ok, total: items.length, pct: items.length ? Math.round(100 * ok / items.length) : 0, per: per };
  };

  P.answer = function (sc) {
    var out = {}, used = {};
    (sc.items || []).forEach(function (it) {
      var z = (it.zones || []).filter(function (id) {
        var cap = (sc.zones.filter(function (x) { return x.id === id; })[0] || {}).cap || 1;
        return (used[id] || 0) < cap;
      })[0];
      if (z) { out[it.id] = z; used[z] = (used[z] || 0) + 1; }
    });
    return out;
  };

  if (!window.SOC_TOOLS) return;
  var T = window.SOC_TOOLS, esc = T.esc;

  var ICONS = {
    camera: '<rect x="3" y="7" width="13" height="10" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>',
    reader: '<rect x="6" y="3" width="12" height="18" rx="2"/><rect x="9" y="6" width="6" height="4"/><circle cx="12" cy="15" r="2"/>',
    keypad: '<rect x="5" y="2" width="14" height="20" rx="2"/><rect x="8" y="5" width="8" height="3"/><path d="M8 11h2M11 11h2M14 11h2M8 14h2M11 14h2M14 14h2M8 17h2M11 17h2M14 17h2"/>',
    sign: '<path d="M12 3l9 16H3z"/><path d="M12 9v5M12 16.5v.5"/>',
    log: '<rect x="5" y="3" width="14" height="18" rx="1"/><path d="M8 7h8M8 11h8M8 15h5"/>',
    light: '<path d="M9 17h6M10 20h4"/><path d="M12 3a6 6 0 0 0-3 11v3h6v-3a6 6 0 0 0-3-11z"/>',
    bollard: '<rect x="5" y="6" width="4" height="15" rx="2"/><rect x="15" y="6" width="4" height="15" rx="2"/><path d="M5 10h4M15 10h4"/>',
    policy: '<path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 12h7M9 16h7"/>',
    rule: '<rect x="3" y="5" width="18" height="14" rx="1"/><path d="M3 10h18M9 5v14M15 10v9"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    sensor: '<circle cx="12" cy="12" r="3"/><path d="M6 6a8.5 8.5 0 0 0 0 12M18 6a8.5 8.5 0 0 1 0 12"/>'
  };
  function icon(k) {
    return '<svg class="plc-ico" viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[k] || ICONS.lock) + '</svg>';
  }

  function planSvg(sc) {
    var p = sc.plan, s = '<svg class="plc-svg" viewBox="0 0 ' + p.w + ' ' + p.h + '" preserveAspectRatio="xMidYMid meet" aria-hidden="true">';
    (p.areas || []).forEach(function (a) {
      s += '<rect class="plc-area' + (a.outside ? ' plc-outside' : '') + '" x="' + a.x + '" y="' + a.y + '" width="' + a.w + '" height="' + a.h + '"/>';
    });
    (p.rooms || []).forEach(function (r) {
      s += '<rect class="plc-room" x="' + r.x + '" y="' + r.y + '" width="' + r.w + '" height="' + r.h + '"/>';
    });
    (p.doors || []).forEach(function (d) {
      s += '<rect class="plc-door" x="' + d.x + '" y="' + d.y + '" width="' + d.w + '" height="' + d.h + '"/>';
    });
    (p.rooms || []).concat(p.areas || []).forEach(function (r) {
      if (!r.label) return;
      s += '<text class="plc-label" x="' + (r.lx != null ? r.lx : r.x + 10) + '" y="' + (r.ly != null ? r.ly : r.y + 22) + '">' + esc(r.label) + '</text>';
    });
    (p.links || []).forEach(function (l) {
      s += '<line class="plc-link" x1="' + l[0] + '" y1="' + l[1] + '" x2="' + l[2] + '" y2="' + l[3] + '"/>';
    });
    return s + '</svg>';
  }

  function render(host, params) {
    var scId = params.scenario;
    if (!scId) return renderStart(host);
    host.innerHTML = '<div class="plc-loading muted">Loading…</div>';
    T.loadData('placement', scId).then(function (sc) { draw(host, sc, scId); }, function (e) {
      host.innerHTML = '<div class="notice">Could not load this exercise: ' + esc(e.message) + '</div>';
    });
  }

  function renderStart(host) {
    T.loadCatalog('placement').then(function (list) {
      host.innerHTML = '<div class="plc-start"><h2>Kestrel Placement Lab</h2><p class="muted">Performance-based practice: read the requirements, then drag each control or sensor to where it belongs on the plan. Items that do not belong anywhere stay in the tray. Press Score to check your work.</p><ul class="plc-cat">' + list.map(function (c) {
        return '<li><a href="' + esc(T.href('placement', { scenario: c.id })) + '"><strong>' + esc(c.title) + '</strong></a><span class="muted small">' + (c.week ? 'Week ' + c.week + ' · ' : '') + esc(c.summary || '') + '</span></li>';
      }).join('') + '</ul></div>';
    });
  }

  function draw(host, sc, scId) {
    var st = T.state('placement', scId);
    st.placed = st.placed || {};
    st.tries = st.tries || 0;
    st.best = st.best || 0;
    var selected = null, result = st.last != null ? P.score(sc, st.placed) : null, msg = '';
    var byId = {};
    sc.items.forEach(function (it) { byId[it.id] = it; });
    var zoneById = {};
    sc.zones.forEach(function (z) { zoneById[z.id] = z; });

    function chip(it, small) {
      var mark = '';
      if (result && (st.last != null || st.revealed)) mark = result.per[it.id] ? '<span class="plc-mark plc-ok" title="Correct">&#10003;</span>' : '<span class="plc-mark plc-bad" title="Not correct">&#10007;</span>';
      return '<button type="button" class="plc-chip' + (small ? ' plc-chip-sm' : '') + (selected === it.id ? ' plc-sel' : '') + '" draggable="' + (st.revealed ? 'false' : 'true') + '" data-item="' + esc(it.id) + '" title="' + esc(it.label) + '">' + icon(it.icon) + '<span class="plc-chip-text">' + esc(it.label) + '</span>' + mark + '</button>';
    }

    function paint() {
      var p = sc.plan, inZone = {};
      Object.keys(st.placed).forEach(function (iid) { var z = st.placed[iid]; if (byId[iid] && zoneById[z]) (inZone[z] = inZone[z] || []).push(byId[iid]); });
      var tray = sc.items.filter(function (it) { return !st.placed[it.id] || !zoneById[st.placed[it.id]]; });
      var h = '<div class="plc">';
      h += '<div class="plc-head"><div><div class="eyebrow">' + esc(sc.kind || 'Placement') + '</div><h2>' + esc(sc.title) + '</h2></div><div class="plc-head-right"><div class="plc-score">' + (st.best ? 'Best score <strong>' + st.best + '%</strong>' : 'Not scored yet') + (st.tries ? ' · ' + st.tries + ' check' + (st.tries === 1 ? '' : 's') : '') + (st.revealed ? ' · <span class="pill pill-todo">Answer shown</span>' : '') + '</div>' + (st.revealed ? '' : '<div class="plc-actions"><button type="button" class="btn btn-primary" data-act="score">Score</button><button type="button" class="btn btn-ghost" data-act="reset">Reset</button></div>') + '</div></div>';
      h += '<div class="plc-body"><div class="plc-board"><div class="plc-canvas" style="aspect-ratio:' + p.w + ' / ' + p.h + ';width:min(100%, calc((100vh - 190px) * ' + (p.w / p.h).toFixed(4) + '))">' + planSvg(sc);
      sc.zones.forEach(function (z) {
        var items = inZone[z.id] || [], full = items.length >= (z.cap || 1);
        h += '<div class="plc-zone' + (items.length ? ' plc-zone-has' : '') + (full ? ' plc-zone-full' : '') + '" data-zone="' + esc(z.id) + '" style="left:' + (100 * z.x / p.w) + '%;top:' + (100 * z.y / p.h) + '%" role="button" tabindex="0" aria-label="' + esc(z.label) + (items.length ? ': ' + esc(items.map(function (i) { return i.label; }).join(', ')) : ': empty') + '"><span class="plc-dot"></span><span class="plc-zone-label">' + esc(z.label) + '</span><span class="plc-zone-items">' + items.map(function (it) { return chip(it, true); }).join('') + '</span></div>';
      });
      h += '</div></div>';
      h += '<aside class="plc-side"><div class="plc-tray" data-zone="">' + '<div class="eyebrow">' + esc(sc.trayLabel || 'Items') + ' · ' + tray.length + ' in tray</div>' + (tray.length ? tray.map(function (it) { return chip(it); }).join('') : '<p class="muted small">Tray is empty. Drag an item back here to remove it from the plan.</p>') + '</div>';
      h += '<details class="plc-brief"' + (st.briefClosed ? '' : ' open') + '><summary>Requirements</summary>' + sc.brief + '</details>';
      h += '<p class="muted small plc-help">Drag an item onto a spot on the plan, or click an item and then click the spot. Click an item on the plan and then the tray to take it back. Leave items that do not belong on the plan in the tray.</p>';
      h += '<div class="plc-msg" aria-live="polite">' + msg + '</div>';
      if (result && st.last != null) {
        h += '<div class="plc-result' + (result.pct === 100 ? ' plc-result-ok' : '') + '"><strong>' + result.correct + ' of ' + result.total + ' correct (' + result.pct + '%)</strong>' + (result.pct === 100 ? '<p>Every item is where it belongs.</p>' : '<p class="small">Items marked with a cross are in the wrong place, or are on the plan when they belong in the tray. The marks clear when you move something.</p>') + '</div>';
      }
      if (!st.revealed && st.tries >= 2 && st.best < 100) h += '<button type="button" class="linkbtn small" data-act="reveal">Show the answer</button>';
      if (st.best === 100 || st.revealed) {
        h += '<div class="plc-why"><div class="eyebrow">Why each item goes where it does</div><ul>' + sc.items.map(function (it) {
          var where = (it.zones || []).length ? it.zones.map(function (z) { return zoneById[z] ? zoneById[z].label : z; }).join(' or ') : 'Stays in the tray';
          return '<li><strong>' + esc(it.label) + '</strong>: ' + esc(where) + '. ' + esc(it.why || '') + '</li>';
        }).join('') + '</ul></div>';
      }
      h += '</aside></div></div>';
      host.innerHTML = h;
      bind();
    }

    function move(iid, zid) {
      if (st.revealed || !byId[iid]) return;
      var cur = st.placed[iid] || '';
      if (zid === cur) { selected = null; paint(); return; }
      if (zid) {
        var z = zoneById[zid], n = Object.keys(st.placed).filter(function (k) { return st.placed[k] === zid; }).length;
        if (n >= (z.cap || 1)) { msg = esc(z.label) + ' already holds ' + (z.cap || 1) + ' item' + ((z.cap || 1) === 1 ? '' : 's') + '. Move one back to the tray first.'; selected = null; paint(); return; }
        st.placed[iid] = zid;
      } else delete st.placed[iid];
      msg = '';
      st.last = null;
      result = null;
      selected = null;
      T.saveState();
      paint();
    }

    function bind() {
      var b = host.querySelector('.plc-brief');
      if (b) b.addEventListener('toggle', function () { st.briefClosed = !b.open; });
      host.querySelectorAll('.plc-chip').forEach(function (c) {
        c.addEventListener('dragstart', function (e) { e.dataTransfer.setData('text/plain', c.dataset.item); e.dataTransfer.effectAllowed = 'move'; });
        c.addEventListener('click', function (e) {
          e.stopPropagation();
          if (st.revealed) return;
          selected = selected === c.dataset.item ? null : c.dataset.item;
          msg = selected ? 'Selected: ' + esc(byId[selected].label) + '. Now click a spot on the plan, or the tray.' : '';
          paint();
        });
      });
      host.querySelectorAll('[data-zone]').forEach(function (z) {
        z.addEventListener('dragover', function (e) { e.preventDefault(); z.classList.add('plc-over'); });
        z.addEventListener('dragleave', function () { z.classList.remove('plc-over'); });
        z.addEventListener('drop', function (e) { e.preventDefault(); e.stopPropagation(); move(e.dataTransfer.getData('text/plain'), z.dataset.zone); });
        z.addEventListener('click', function () { if (selected) move(selected, z.dataset.zone); });
        z.addEventListener('keydown', function (e) { if ((e.key === 'Enter' || e.key === ' ') && selected) { e.preventDefault(); move(selected, z.dataset.zone); } });
      });
      host.querySelectorAll('[data-act]').forEach(function (btn) {
        btn.onclick = function () {
          var a = btn.dataset.act;
          if (a === 'score') {
            result = P.score(sc, st.placed);
            st.tries++;
            st.last = result.pct;
            if (result.pct > st.best) st.best = result.pct;
            msg = '';
            T.log('placement', 'score', scId + ' ' + result.pct + '%');
          } else if (a === 'reset') {
            st.placed = {};
            st.last = null;
            result = null;
            msg = '';
            T.log('placement', 'reset', scId);
          } else if (a === 'reveal') {
            st.placed = P.answer(sc);
            st.revealed = true;
            st.last = null;
            result = P.score(sc, st.placed);
            T.log('placement', 'reveal', scId);
          }
          T.saveState();
          paint();
        };
      });
    }

    paint();
  }

  T.register({
    id: 'placement',
    name: 'Kestrel Placement Lab',
    category: 'Exam practice',
    description: 'Performance-based practice: place controls on a floor plan or sensors on a network diagram, then score your work.',
    render: render
  });
})();
