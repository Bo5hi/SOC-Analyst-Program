(function () {
  var CV = (function () {
    var V31 = {
      AV: ['N', 'A', 'L', 'P'], AC: ['L', 'H'], PR: ['N', 'L', 'H'], UI: ['N', 'R'], S: ['U', 'C'],
      C: ['N', 'L', 'H'], I: ['N', 'L', 'H'], A: ['N', 'L', 'H'],
      E: ['X', 'U', 'P', 'F', 'H'], RL: ['X', 'O', 'T', 'W', 'U'], RC: ['X', 'U', 'R', 'C'],
      CR: ['X', 'L', 'M', 'H'], IR: ['X', 'L', 'M', 'H'], AR: ['X', 'L', 'M', 'H'],
      MAV: ['X', 'N', 'A', 'L', 'P'], MAC: ['X', 'L', 'H'], MPR: ['X', 'N', 'L', 'H'], MUI: ['X', 'N', 'R'], MS: ['X', 'U', 'C'],
      MC: ['X', 'N', 'L', 'H'], MI: ['X', 'N', 'L', 'H'], MA: ['X', 'N', 'L', 'H']
    };
    var ORDER31 = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A', 'E', 'RL', 'RC', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA'];
    var BASE31 = ORDER31.slice(0, 8);
    var W = {
      AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 },
      PRU: { N: 0.85, L: 0.62, H: 0.27 }, PRC: { N: 0.85, L: 0.68, H: 0.5 },
      UI: { N: 0.85, R: 0.62 }, CIA: { H: 0.56, L: 0.22, N: 0 },
      E: { X: 1, H: 1, F: 0.97, P: 0.94, U: 0.91 }, RL: { X: 1, U: 1, W: 0.97, T: 0.96, O: 0.95 }, RC: { X: 1, C: 1, R: 0.96, U: 0.92 },
      REQ: { X: 1, H: 1.5, M: 1, L: 0.5 }
    };

    function roundup(x) {
      var i = Math.round(x * 100000);
      if (i % 10000 === 0) return i / 100000;
      return (Math.floor(i / 10000) + 1) / 10;
    }
    function round1(x) { return Math.round(x * 10) / 10; }
    function severity(s) {
      if (s === 0) return 'None';
      if (s < 4) return 'Low';
      if (s < 7) return 'Medium';
      if (s < 9) return 'High';
      return 'Critical';
    }

    function parseGeneric(str, prefix, valid, order, base) {
      var res = { ok: false, metrics: {}, errors: [], warnings: [] };
      var s = String(str || '').trim();
      if (!s) { res.errors.push('Enter a vector string.'); return res; }
      var parts = s.split('/');
      if (parts[0].toUpperCase() !== prefix.toUpperCase()) {
        res.errors.push('The vector must start with ' + prefix + '/.');
        return res;
      }
      var seen = [], last = -1, outOfOrder = false;
      for (var i = 1; i < parts.length; i++) {
        var p = parts[i];
        if (!p) { res.errors.push('Empty metric at position ' + i + '.'); continue; }
        var k = p.indexOf(':');
        if (k < 1) { res.errors.push('"' + p + '" is not a metric:value pair.'); continue; }
        var name = p.slice(0, k), val = p.slice(k + 1);
        if (!valid[name]) { res.errors.push('Unknown metric "' + name + '".'); continue; }
        if (valid[name].indexOf(val) < 0) { res.errors.push('"' + val + '" is not a valid value for ' + name + ' (allowed: ' + valid[name].join(', ') + ').'); continue; }
        if (seen.indexOf(name) >= 0) { res.errors.push('Metric ' + name + ' appears more than once.'); continue; }
        seen.push(name);
        var oi = order.indexOf(name);
        if (oi < last) outOfOrder = true;
        last = Math.max(last, oi);
        res.metrics[name] = val;
      }
      base.forEach(function (b) { if (!res.metrics[b]) res.errors.push('Base metric ' + b + ' is missing.'); });
      if (outOfOrder) res.warnings.push('Metrics are not in the order the specification uses. The vector was read, but rebuild it before you publish it.');
      order.forEach(function (m) { if (!res.metrics[m]) res.metrics[m] = 'X'; });
      res.ok = res.errors.length === 0;
      return res;
    }

    function build(prefix, metrics, order, base) {
      var out = [prefix];
      order.forEach(function (m) {
        var v = metrics[m];
        if (v == null) return;
        if (base.indexOf(m) < 0 && v === 'X') return;
        out.push(m + ':' + v);
      });
      return out.join('/');
    }

    function parse31(str) { return parseGeneric(str, 'CVSS:3.1', V31, ORDER31, BASE31); }
    function build31(m) { return build('CVSS:3.1', m, ORDER31, BASE31); }

    function score31(m) {
      var r = {};
      var changed = m.S === 'C';
      var iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
      var impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
      var expl = 8.22 * W.AV[m.AV] * W.AC[m.AC] * (changed ? W.PRC : W.PRU)[m.PR] * W.UI[m.UI];
      var base;
      if (impact <= 0) base = 0;
      else if (changed) base = roundup(Math.min(1.08 * (impact + expl), 10));
      else base = roundup(Math.min(impact + expl, 10));
      r.iss = iss; r.impact = impact; r.exploitability = expl; r.base = base;
      var e = W.E[m.E || 'X'], rl = W.RL[m.RL || 'X'], rc = W.RC[m.RC || 'X'];
      r.temporal = roundup(base * e * rl * rc);
      function mod(k) { var v = m['M' + k]; return v && v !== 'X' ? v : m[k]; }
      var ms = mod('S'), mchanged = ms === 'C';
      var mc = mod('C'), mi = mod('I'), ma = mod('A');
      var miss = Math.min(1 - (1 - W.REQ[m.CR || 'X'] * W.CIA[mc]) * (1 - W.REQ[m.IR || 'X'] * W.CIA[mi]) * (1 - W.REQ[m.AR || 'X'] * W.CIA[ma]), 0.915);
      var mimpact = mchanged ? 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss * 0.9731 - 0.02, 13) : 6.42 * miss;
      var mexpl = 8.22 * W.AV[mod('AV')] * W.AC[mod('AC')] * (mchanged ? W.PRC : W.PRU)[mod('PR')] * W.UI[mod('UI')];
      var env;
      if (mimpact <= 0) env = 0;
      else if (mchanged) env = roundup(roundup(Math.min(1.08 * (mimpact + mexpl), 10)) * e * rl * rc);
      else env = roundup(roundup(Math.min(mimpact + mexpl, 10)) * e * rl * rc);
      r.miss = miss; r.modImpact = mimpact; r.modExploitability = mexpl; r.environmental = env;
      r.weights = { e: e, rl: rl, rc: rc };
      r.temporalDefined = ['E', 'RL', 'RC'].some(function (k) { return m[k] && m[k] !== 'X'; });
      r.envDefined = ORDER31.slice(11).some(function (k) { return m[k] && m[k] !== 'X'; });
      r.severity = severity(base);
      r.overall = r.envDefined ? env : r.temporalDefined ? r.temporal : base;
      r.overallSeverity = severity(r.overall);
      return r;
    }

    var V40 = {
      AV: ['N', 'A', 'L', 'P'], AC: ['L', 'H'], AT: ['N', 'P'], PR: ['N', 'L', 'H'], UI: ['N', 'P', 'A'],
      VC: ['H', 'L', 'N'], VI: ['H', 'L', 'N'], VA: ['H', 'L', 'N'], SC: ['H', 'L', 'N'], SI: ['H', 'L', 'N'], SA: ['H', 'L', 'N'],
      E: ['X', 'A', 'P', 'U'],
      CR: ['X', 'H', 'M', 'L'], IR: ['X', 'H', 'M', 'L'], AR: ['X', 'H', 'M', 'L'],
      MAV: ['X', 'N', 'A', 'L', 'P'], MAC: ['X', 'L', 'H'], MAT: ['X', 'N', 'P'], MPR: ['X', 'N', 'L', 'H'], MUI: ['X', 'N', 'P', 'A'],
      MVC: ['X', 'H', 'L', 'N'], MVI: ['X', 'H', 'L', 'N'], MVA: ['X', 'H', 'L', 'N'],
      MSC: ['X', 'H', 'L', 'N'], MSI: ['X', 'S', 'H', 'L', 'N'], MSA: ['X', 'S', 'H', 'L', 'N'],
      S: ['X', 'N', 'P'], AU: ['X', 'N', 'Y'], R: ['X', 'A', 'U', 'I'], V: ['X', 'D', 'C'], RE: ['X', 'L', 'M', 'H'], U: ['X', 'Clear', 'Green', 'Amber', 'Red']
    };
    var ORDER40 = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA', 'E', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MAT', 'MPR', 'MUI', 'MVC', 'MVI', 'MVA', 'MSC', 'MSI', 'MSA', 'S', 'AU', 'R', 'V', 'RE', 'U'];
    var BASE40 = ORDER40.slice(0, 11);
    var ENV40 = ORDER40.slice(12, 26);
    var SUPP40 = ORDER40.slice(26);

    function parse40(str) { return parseGeneric(str, 'CVSS:4.0', V40, ORDER40, BASE40); }
    function build40(m) { return build('CVSS:4.0', m, ORDER40, BASE40); }

    // CVSS 4.0 scoring (LOOKUP, MAX_COMPOSED, MAX_SEV, macroVector and the interpolation below) is ported from
    // github.com/RedHatProductSecurity/cvss-v4-calculator. Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors.
    // BSD 2-Clause License; full text in js/tools/cvss-v4-LICENSE.txt.

    var LOOKUP = { '000000': 10, '000001': 9.9, '000010': 9.8, '000011': 9.5, '000020': 9.5, '000021': 9.2, '000100': 10, '000101': 9.6, '000110': 9.3, '000111': 8.7, '000120': 9.1, '000121': 8.1, '000200': 9.3, '000201': 9, '000210': 8.9, '000211': 8, '000220': 8.1, '000221': 6.8, '001000': 9.8, '001001': 9.5, '001010': 9.5, '001011': 9.2, '001020': 9, '001021': 8.4, '001100': 9.3, '001101': 9.2, '001110': 8.9, '001111': 8.1, '001120': 8.1, '001121': 6.5, '001200': 8.8, '001201': 8, '001210': 7.8, '001211': 7, '001220': 6.9, '001221': 4.8, '002001': 9.2, '002011': 8.2, '002021': 7.2, '002101': 7.9, '002111': 6.9, '002121': 5, '002201': 6.9, '002211': 5.5, '002221': 2.7, '010000': 9.9, '010001': 9.7, '010010': 9.5, '010011': 9.2, '010020': 9.2, '010021': 8.5, '010100': 9.5, '010101': 9.1, '010110': 9, '010111': 8.3, '010120': 8.4, '010121': 7.1, '010200': 9.2, '010201': 8.1, '010210': 8.2, '010211': 7.1, '010220': 7.2, '010221': 5.3, '011000': 9.5, '011001': 9.3, '011010': 9.2, '011011': 8.5, '011020': 8.5, '011021': 7.3, '011100': 9.2, '011101': 8.2, '011110': 8, '011111': 7.2, '011120': 7, '011121': 5.9, '011200': 8.4, '011201': 7, '011210': 7.1, '011211': 5.2, '011220': 5, '011221': 3, '012001': 8.6, '012011': 7.5, '012021': 5.2, '012101': 7.1, '012111': 5.2, '012121': 2.9, '012201': 6.3, '012211': 2.9, '012221': 1.7, '100000': 9.8, '100001': 9.5, '100010': 9.4, '100011': 8.7, '100020': 9.1, '100021': 8.1, '100100': 9.4, '100101': 8.9, '100110': 8.6, '100111': 7.4, '100120': 7.7, '100121': 6.4, '100200': 8.7, '100201': 7.5, '100210': 7.4, '100211': 6.3, '100220': 6.3, '100221': 4.9, '101000': 9.4, '101001': 8.9, '101010': 8.8, '101011': 7.7, '101020': 7.6, '101021': 6.7, '101100': 8.6, '101101': 7.6, '101110': 7.4, '101111': 5.8, '101120': 5.9, '101121': 5, '101200': 7.2, '101201': 5.7, '101210': 5.7, '101211': 5.2, '101220': 5.2, '101221': 2.5, '102001': 8.3, '102011': 7, '102021': 5.4, '102101': 6.5, '102111': 5.8, '102121': 2.6, '102201': 5.3, '102211': 2.1, '102221': 1.3, '110000': 9.5, '110001': 9, '110010': 8.8, '110011': 7.6, '110020': 7.6, '110021': 7, '110100': 9, '110101': 7.7, '110110': 7.5, '110111': 6.2, '110120': 6.1, '110121': 5.3, '110200': 7.7, '110201': 6.6, '110210': 6.8, '110211': 5.9, '110220': 5.2, '110221': 3, '111000': 8.9, '111001': 7.8, '111010': 7.6, '111011': 6.7, '111020': 6.2, '111021': 5.8, '111100': 7.4, '111101': 5.9, '111110': 5.7, '111111': 5.7, '111120': 4.7, '111121': 2.3, '111200': 6.1, '111201': 5.2, '111210': 5.7, '111211': 2.9, '111220': 2.4, '111221': 1.6, '112001': 7.1, '112011': 5.9, '112021': 3, '112101': 5.8, '112111': 2.6, '112121': 1.5, '112201': 2.3, '112211': 1.3, '112221': 0.6, '200000': 9.3, '200001': 8.7, '200010': 8.6, '200011': 7.2, '200020': 7.5, '200021': 5.8, '200100': 8.6, '200101': 7.4, '200110': 7.4, '200111': 6.1, '200120': 5.6, '200121': 3.4, '200200': 7, '200201': 5.4, '200210': 5.2, '200211': 4, '200220': 4, '200221': 2.2, '201000': 8.5, '201001': 7.5, '201010': 7.4, '201011': 5.5, '201020': 6.2, '201021': 5.1, '201100': 7.2, '201101': 5.7, '201110': 5.5, '201111': 4.1, '201120': 4.6, '201121': 1.9, '201200': 5.3, '201201': 3.6, '201210': 3.4, '201211': 1.9, '201220': 1.9, '201221': 0.8, '202001': 6.4, '202011': 5.1, '202021': 2, '202101': 4.7, '202111': 2.1, '202121': 1.1, '202201': 2.4, '202211': 0.9, '202221': 0.4, '210000': 8.8, '210001': 7.5, '210010': 7.3, '210011': 5.3, '210020': 6, '210021': 5, '210100': 7.3, '210101': 5.5, '210110': 5.9, '210111': 4, '210120': 4.1, '210121': 2, '210200': 5.4, '210201': 4.3, '210210': 4.5, '210211': 2.2, '210220': 2, '210221': 1.1, '211000': 7.5, '211001': 5.5, '211010': 5.8, '211011': 4.5, '211020': 4, '211021': 2.1, '211100': 6.1, '211101': 5.1, '211110': 4.8, '211111': 1.8, '211120': 2, '211121': 0.9, '211200': 4.6, '211201': 1.8, '211210': 1.7, '211211': 0.7, '211220': 0.8, '211221': 0.2, '212001': 5.3, '212011': 2.4, '212021': 1.4, '212101': 2.4, '212111': 1.2, '212121': 0.5, '212201': 1, '212211': 0.3, '212221': 0.1 };
    var MAX_COMPOSED = {
      eq1: { 0: ['AV:N/PR:N/UI:N/'], 1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'], 2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/'] },
      eq2: { 0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/'] },
      eq3: {
        0: { 0: ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'], 1: ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/'] },
        1: { 0: ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'], 1: ['VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/', 'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/', 'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/', 'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/', 'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/'] },
        2: { 1: ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/'] }
      },
      eq4: { 0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/'] },
      eq5: { 0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/'] }
    };
    var MAX_SEV = { eq1: { 0: 1, 1: 4, 2: 5 }, eq2: { 0: 1, 1: 2 }, eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } }, eq4: { 0: 6, 1: 5, 2: 4 } };
    var LV = {
      AV: { N: 0, A: 0.1, L: 0.2, P: 0.3 }, PR: { N: 0, L: 0.1, H: 0.2 }, UI: { N: 0, P: 0.1, A: 0.2 },
      AC: { L: 0, H: 0.1 }, AT: { N: 0, P: 0.1 },
      VC: { H: 0, L: 0.1, N: 0.2 }, VI: { H: 0, L: 0.1, N: 0.2 }, VA: { H: 0, L: 0.1, N: 0.2 },
      SC: { H: 0.1, L: 0.2, N: 0.3 }, SI: { S: 0, H: 0.1, L: 0.2, N: 0.3 }, SA: { S: 0, H: 0.1, L: 0.2, N: 0.3 },
      CR: { H: 0, M: 0.1, L: 0.2 }, IR: { H: 0, M: 0.1, L: 0.2 }, AR: { H: 0, M: 0.1, L: 0.2 }
    };

    function eff(sel, k) {
      var v = sel[k];
      if (k === 'E' && (v === 'X' || v == null)) return 'A';
      if ((k === 'CR' || k === 'IR' || k === 'AR') && (v === 'X' || v == null)) return 'H';
      var mv = sel['M' + k];
      if (mv != null && mv !== 'X') return mv;
      return v;
    }

    function macroVector(sel) {
      var g = function (k) { return eff(sel, k); };
      var eq1, eq2, eq3, eq4, eq5, eq6;
      if (g('AV') === 'N' && g('PR') === 'N' && g('UI') === 'N') eq1 = 0;
      else if ((g('AV') === 'N' || g('PR') === 'N' || g('UI') === 'N') && g('AV') !== 'P') eq1 = 1;
      else eq1 = 2;
      eq2 = (g('AC') === 'L' && g('AT') === 'N') ? 0 : 1;
      if (g('VC') === 'H' && g('VI') === 'H') eq3 = 0;
      else if (g('VC') === 'H' || g('VI') === 'H' || g('VA') === 'H') eq3 = 1;
      else eq3 = 2;
      var msi = sel.MSI, msa = sel.MSA;
      if (msi === 'S' || msa === 'S') eq4 = 0;
      else if (g('SC') === 'H' || g('SI') === 'H' || g('SA') === 'H') eq4 = 1;
      else eq4 = 2;
      var e = g('E');
      eq5 = e === 'A' ? 0 : e === 'P' ? 1 : 2;
      eq6 = ((g('CR') === 'H' && g('VC') === 'H') || (g('IR') === 'H' && g('VI') === 'H') || (g('AR') === 'H' && g('VA') === 'H')) ? 0 : 1;
      return '' + eq1 + eq2 + eq3 + eq4 + eq5 + eq6;
    }

    function parseMax(str) {
      var o = {};
      str.split('/').forEach(function (p) { if (!p) return; var i = p.indexOf(':'); o[p.slice(0, i)] = p.slice(i + 1); });
      return o;
    }

    function score40(sel) {
      var full = {};
      ORDER40.forEach(function (k) { full[k] = sel[k] == null ? 'X' : sel[k]; });
      sel = full;
      var mv = macroVector(sel);
      var out = { macroVector: mv };
      if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every(function (k) { return eff(sel, k) === 'N'; })) {
        out.score = 0; out.severity = 'None'; return finish40(out, sel);
      }
      var value = LOOKUP[mv];
      var eq = mv.split('').map(Number);
      var eq1 = eq[0], eq2 = eq[1], eq3 = eq[2], eq4 = eq[3], eq5 = eq[4], eq6 = eq[5];
      var L = function (a) { return LOOKUP[a.join('')]; };
      var s1 = L([eq1 + 1, eq2, eq3, eq4, eq5, eq6]);
      var s2 = L([eq1, eq2 + 1, eq3, eq4, eq5, eq6]);
      var s36;
      if (eq3 === 1 && eq6 === 1) s36 = L([eq1, eq2, eq3 + 1, eq4, eq5, eq6]);
      else if (eq3 === 0 && eq6 === 1) s36 = L([eq1, eq2, eq3 + 1, eq4, eq5, eq6]);
      else if (eq3 === 1 && eq6 === 0) s36 = L([eq1, eq2, eq3, eq4, eq5, eq6 + 1]);
      else if (eq3 === 0 && eq6 === 0) {
        var left = L([eq1, eq2, eq3, eq4, eq5, eq6 + 1]), right = L([eq1, eq2, eq3 + 1, eq4, eq5, eq6]);
        s36 = left > right ? left : right;
      } else s36 = L([eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1]);
      var s4 = L([eq1, eq2, eq3, eq4 + 1, eq5, eq6]);
      var s5 = L([eq1, eq2, eq3, eq4, eq5 + 1, eq6]);

      var maxes = [];
      MAX_COMPOSED.eq1[eq1].forEach(function (a) {
        MAX_COMPOSED.eq2[eq2].forEach(function (b) {
          MAX_COMPOSED.eq3[eq3][eq6].forEach(function (c) {
            MAX_COMPOSED.eq4[eq4].forEach(function (d) {
              MAX_COMPOSED.eq5[eq5].forEach(function (e) { maxes.push(a + b + c + d + e); });
            });
          });
        });
      });
      var keys = ['AV', 'PR', 'UI', 'AC', 'AT', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA', 'CR', 'IR', 'AR'];
      var dist = {};
      for (var i = 0; i < maxes.length; i++) {
        var mx = parseMax(maxes[i]);
        dist = {};
        var neg = false;
        keys.forEach(function (k) {
          dist[k] = LV[k][eff(sel, k)] - LV[k][mx[k]];
          if (dist[k] < 0) neg = true;
        });
        if (!neg) { out.maxVector = maxes[i]; break; }
      }
      var cur1 = dist.AV + dist.PR + dist.UI;
      var cur2 = dist.AC + dist.AT;
      var cur36 = dist.VC + dist.VI + dist.VA + dist.CR + dist.IR + dist.AR;
      var cur4 = dist.SC + dist.SI + dist.SA;
      var step = 0.1;
      var a1 = value - s1, a2 = value - s2, a36 = value - s36, a4 = value - s4, a5 = value - s5;
      var n = 0, n1 = 0, n2 = 0, n36 = 0, n4 = 0, n5 = 0;
      var m1 = MAX_SEV.eq1[eq1] * step, m2 = MAX_SEV.eq2[eq2] * step, m36 = MAX_SEV.eq3eq6[eq3][eq6] * step, m4 = MAX_SEV.eq4[eq4] * step;
      if (!isNaN(a1)) { n++; n1 = a1 * (cur1 / m1); }
      if (!isNaN(a2)) { n++; n2 = a2 * (cur2 / m2); }
      if (!isNaN(a36)) { n++; n36 = a36 * (cur36 / m36); }
      if (!isNaN(a4)) { n++; n4 = a4 * (cur4 / m4); }
      if (!isNaN(a5)) { n++; n5 = 0; }
      var mean = n === 0 ? 0 : (n1 + n2 + n36 + n4 + n5) / n;
      value -= mean;
      if (value < 0) value = 0;
      if (value > 10) value = 10;
      out.macroScore = LOOKUP[mv];
      out.meanDistance = mean;
      out.score = Math.round(value * 10) / 10;
      out.severity = severity(out.score);
      return finish40(out, sel);
    }

    function nomenclature40(sel) {
      var t = sel.E && sel.E !== 'X';
      var e = ENV40.some(function (k) { return sel[k] && sel[k] !== 'X'; });
      return 'CVSS-B' + (t ? 'T' : '') + (e ? 'E' : '');
    }
    function finish40(out, sel) { out.nomenclature = nomenclature40(sel); return out; }

    return {
      roundup: roundup, round1: round1, severity: severity,
      V31: V31, ORDER31: ORDER31, BASE31: BASE31, parse31: parse31, build31: build31, score31: score31,
      V40: V40, ORDER40: ORDER40, BASE40: BASE40, ENV40: ENV40, SUPP40: SUPP40,
      parse40: parse40, build40: build40, score40: score40, macroVector40: macroVector, nomenclature40: nomenclature40,
      score: function (vec) {
        var s = String(vec || '').trim();
        if (/^CVSS:4\.0\//i.test(s)) { var p4 = parse40(s); if (!p4.ok) return { ok: false, errors: p4.errors }; var r4 = score40(p4.metrics); r4.ok = true; r4.version = '4.0'; return r4; }
        var p = parse31(s); if (!p.ok) return { ok: false, errors: p.errors };
        var r = score31(p.metrics); r.ok = true; r.version = '3.1'; return r;
      }
    };
  })();

  if (typeof module !== 'undefined' && module.exports) module.exports = CV;
  if (typeof window === 'undefined' || !window.SOC_TOOLS) return;
  window.KESTREL_CVSS = CV;

  var T = window.SOC_TOOLS, esc = T.esc;

  var H31 = {
    AV: ['Attack Vector', 'Where the attacker has to be to exploit the flaw. The farther away the attacker can be, the higher the score.', { N: ['Network', 'Exploitable remotely across routed networks, including the internet.'], A: ['Adjacent', 'The attacker must share a physical or logical network with the target: same subnet, Bluetooth, the same VPN segment.'], L: ['Local', 'Not exploitable through the network stack. The attacker needs a local session (console, SSH) or relies on a user to open something locally.'], P: ['Physical', 'The attacker must touch or manipulate the device itself.'] }],
    AC: ['Attack Complexity', 'Conditions outside the attacker\'s control that must exist for the attack to work.', { L: ['Low', 'No special conditions. The attacker can expect repeatable success.'], H: ['High', 'Success depends on something the attacker must prepare or wait for: target-specific knowledge, winning a race, a man-in-the-middle position.'] }],
    PR: ['Privileges Required', 'The level of access the attacker needs before the attack.', { N: ['None', 'No account or authorization is needed.'], L: ['Low', 'An ordinary user account is enough.'], H: ['High', 'Administrative or similarly significant privileges are needed.'] }],
    UI: ['User Interaction', 'Whether a person other than the attacker must do something for the attack to succeed.', { N: ['None', 'No user action is needed.'], R: ['Required', 'A user must act: open a file, click a link, install something.'] }],
    S: ['Scope', 'Whether a successful attack affects resources beyond the security authority of the vulnerable component.', { U: ['Unchanged', 'The impact stays inside the component that has the flaw.'], C: ['Changed', 'The impact crosses into another security authority, for example a guest escaping to the hypervisor, or script injected into a user\'s browser.'] }],
    C: ['Confidentiality', 'Impact on the confidentiality of information in the impacted component.', { H: ['High', 'Total loss of confidentiality, or disclosure of something very valuable such as an administrator password.'], L: ['Low', 'Some information is disclosed, but the attacker does not control what or how much.'], N: ['None', 'No loss of confidentiality.'] }],
    I: ['Integrity', 'Impact on the trustworthiness of information in the impacted component.', { H: ['High', 'Total loss of integrity: the attacker can modify any or critical data.'], L: ['Low', 'Some data can be modified, with limited control or limited consequence.'], N: ['None', 'No loss of integrity.'] }],
    A: ['Availability', 'Impact on the availability of the impacted component.', { H: ['High', 'Total loss of availability, or a sustained, serious denial of service.'], L: ['Low', 'Reduced performance or interruptions, but not a full denial of service.'], N: ['None', 'No impact on availability.'] }],
    E: ['Exploit Code Maturity', 'How mature the available exploit techniques or code are. Temporal: changes over time.', { X: ['Not Defined', 'Not assessed. Treated as High (no change to the score).'], U: ['Unproven', 'No exploit code is available, or the exploit is theoretical.'], P: ['Proof-of-Concept', 'Proof-of-concept code exists but is not practical for most systems.'], F: ['Functional', 'Working exploit code exists and works in most situations.'], H: ['High', 'Functional autonomous code exists, or no exploit is needed; details are widely available.'] }],
    RL: ['Remediation Level', 'The type of fix available. Temporal: usually improves as vendors respond.', { X: ['Not Defined', 'Not assessed. No change to the score.'], O: ['Official Fix', 'A complete vendor patch or upgrade is available.'], T: ['Temporary Fix', 'An official but temporary fix or hotfix is available.'], W: ['Workaround', 'An unofficial, non-vendor mitigation is available.'], U: ['Unavailable', 'No solution is available, or it cannot be applied.'] }],
    RC: ['Report Confidence', 'How confident we are that the vulnerability exists and the technical details are right.', { X: ['Not Defined', 'Not assessed. No change to the score.'], U: ['Unknown', 'Reports conflict or the cause is uncertain.'], R: ['Reasonable', 'Significant details are published, but the root cause is not fully confirmed.'], C: ['Confirmed', 'Detailed reports exist, or the vendor has confirmed the flaw.'] }],
    CR: ['Confidentiality Requirement', 'How much confidentiality matters for this asset in your organization. Environmental.', { X: ['Not Defined', 'Treated as Medium (weight 1.0).'], L: ['Low', 'Loss of confidentiality would have a limited effect.'], M: ['Medium', 'Loss of confidentiality would have a serious effect.'], H: ['High', 'Loss of confidentiality would have a catastrophic effect.'] }],
    IR: ['Integrity Requirement', 'How much integrity matters for this asset. Environmental.', { X: ['Not Defined', 'Treated as Medium.'], L: ['Low', 'Limited effect.'], M: ['Medium', 'Serious effect.'], H: ['High', 'Catastrophic effect.'] }],
    AR: ['Availability Requirement', 'How much availability matters for this asset. Environmental.', { X: ['Not Defined', 'Treated as Medium.'], L: ['Low', 'Limited effect.'], M: ['Medium', 'Serious effect.'], H: ['High', 'Catastrophic effect.'] }]
  };
  ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].forEach(function (k) {
    var b = H31[k], vals = { X: ['Not Defined', 'Use the Base value of ' + k + '.'] };
    Object.keys(b[2]).forEach(function (v) { vals[v] = b[2][v]; });
    H31['M' + k] = ['Modified ' + b[0], 'Overrides the Base ' + b[0] + ' for this environment, for example after a compensating control.', vals];
  });

  var H40 = {
    AV: ['Attack Vector', 'How close the attacker must be to the vulnerable system.', { N: ['Network', 'Exploitable remotely across routed networks.'], A: ['Adjacent', 'Limited to a shared physical or logical network: same subnet, Bluetooth, NFC, a shared VLAN.'], L: ['Local', 'Needs local access (console, a local session) or a user to open something locally.'], P: ['Physical', 'Needs physical access to the device.'] }],
    AC: ['Attack Complexity', 'Whether the attacker must defeat or work around built-in security conditions.', { L: ['Low', 'No target-specific evasion or knowledge is needed.'], H: ['High', 'The attacker must evade a protection such as ASLR or DEP, or obtain a target-specific secret such as a key.'] }],
    AT: ['Attack Requirements', 'New in 4.0. Deployment or execution conditions of the vulnerable system that must be true, which the attacker cannot simply create.', { N: ['None', 'Works regardless of how the system is deployed or running.'], P: ['Present', 'Depends on a condition such as winning a race condition or holding a man-in-the-middle position on the network path.'] }],
    PR: ['Privileges Required', 'Access the attacker needs before the attack.', { N: ['None', 'No authorization needed.'], L: ['Low', 'Basic user privileges.'], H: ['High', 'Administrative privileges.'] }],
    UI: ['User Interaction', 'Whether a human user must take part, and how. 4.0 splits Required into Passive and Active.', { N: ['None', 'No user involvement.'], P: ['Passive', 'Limited, involuntary interaction, such as visiting a page or viewing a message in a preview pane.'], A: ['Active', 'Specific, conscious action, such as opening a file, dismissing a warning or running a command.'] }],
    VC: ['Vulnerable System Confidentiality', 'Confidentiality impact on the system that has the flaw.', { H: ['High', 'Total loss, or loss of something very valuable.'], L: ['Low', 'Some loss, without attacker control over what is disclosed.'], N: ['None', 'No loss.'] }],
    VI: ['Vulnerable System Integrity', 'Integrity impact on the system that has the flaw.', { H: ['High', 'Total loss of integrity.'], L: ['Low', 'Limited modification.'], N: ['None', 'No loss.'] }],
    VA: ['Vulnerable System Availability', 'Availability impact on the system that has the flaw.', { H: ['High', 'Total or sustained loss of availability.'], L: ['Low', 'Reduced performance or interruptions.'], N: ['None', 'No impact.'] }],
    SC: ['Subsequent System Confidentiality', 'Confidentiality impact on other systems reached through the vulnerable one. Replaces the 3.1 Scope metric.', { H: ['High', 'Total loss on subsequent systems.'], L: ['Low', 'Limited loss on subsequent systems.'], N: ['None', 'No impact beyond the vulnerable system.'] }],
    SI: ['Subsequent System Integrity', 'Integrity impact on subsequent systems.', { H: ['High', 'Total loss.'], L: ['Low', 'Limited.'], N: ['None', 'No impact.'] }],
    SA: ['Subsequent System Availability', 'Availability impact on subsequent systems.', { H: ['High', 'Total loss.'], L: ['Low', 'Limited.'], N: ['None', 'No impact.'] }],
    E: ['Exploit Maturity', 'Threat metric. The likelihood the flaw is attacked, based on threat intelligence. Replaces the three 3.1 Temporal metrics.', { X: ['Not Defined', 'No threat data. Scored as Attacked (worst case).'], A: ['Attacked', 'Attacks have been reported, or exploit tools are publicly available.'], P: ['POC', 'Proof-of-concept code is public, but no attacks are known.'], U: ['Unreported', 'No public proof of concept and no reported exploitation.'] }],
    CR: ['Confidentiality Requirement', 'Environmental. Importance of confidentiality for this asset.', { X: ['Not Defined', 'Scored as High.'], H: ['High', 'Catastrophic effect if lost.'], M: ['Medium', 'Serious effect.'], L: ['Low', 'Limited effect.'] }],
    IR: ['Integrity Requirement', 'Environmental. Importance of integrity for this asset.', { X: ['Not Defined', 'Scored as High.'], H: ['High', 'Catastrophic effect.'], M: ['Medium', 'Serious effect.'], L: ['Low', 'Limited effect.'] }],
    AR: ['Availability Requirement', 'Environmental. Importance of availability for this asset.', { X: ['Not Defined', 'Scored as High.'], H: ['High', 'Catastrophic effect.'], M: ['Medium', 'Serious effect.'], L: ['Low', 'Limited effect.'] }],
    S: ['Safety', 'Supplemental. Whether exploitation can cause physical harm (IEC 61508 terms). Never changes the score.', { X: ['Not Defined', 'Not assessed.'], N: ['Negligible', 'Consequences meet the IEC 61508 Negligible category at most.'], P: ['Present', 'Consequences can meet Marginal, Critical or Catastrophic categories.'] }],
    AU: ['Automatable', 'Supplemental. Can an attacker automate all four kill chain steps (reconnaissance, weaponization, delivery, exploitation) across many targets?', { X: ['Not Defined', 'Not assessed.'], N: ['No', 'At least one step cannot be reliably automated.'], Y: ['Yes', 'All four steps can be automated.'] }],
    R: ['Recovery', 'Supplemental. How well the system recovers after an attack.', { X: ['Not Defined', 'Not assessed.'], A: ['Automatic', 'Recovers by itself.'], U: ['User', 'Needs manual action by a user to recover.'], I: ['Irrecoverable', 'Cannot be recovered by the user.'] }],
    V: ['Value Density', 'Supplemental. Resources an attacker gains from one successful exploit.', { X: ['Not Defined', 'Not assessed.'], D: ['Diffuse', 'Limited resources per target, such as one user\'s mailbox.'], C: ['Concentrated', 'Rich in resources, such as a central database server.'] }],
    RE: ['Vulnerability Response Effort', 'Supplemental. How hard it is to respond to the vulnerability.', { X: ['Not Defined', 'Not assessed.'], L: ['Low', 'Low effort, such as a configuration change.'], M: ['Moderate', 'Some effort with minor service impact.'], H: ['High', 'Significant effort, possibly extended downtime or replacement.'] }],
    U: ['Provider Urgency', 'Supplemental. Urgency rating the supplier assigns. A pass-through value, never part of the score.', { X: ['Not Defined', 'Not assessed.'], Clear: ['Clear', 'Low or informational urgency.'], Green: ['Green', 'Reduced urgency.'], Amber: ['Amber', 'Moderate urgency.'], Red: ['Red', 'Highest urgency.'] }]
  };
  ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'].forEach(function (k) {
    var b = H40[k], vals = { X: ['Not Defined', 'Use the Base value of ' + k + '.'] };
    Object.keys(b[2]).forEach(function (v) { vals[v] = b[2][v]; });
    if (k === 'SI' || k === 'SA') vals.S = ['Safety', 'Exploitation of a subsequent system can affect human safety. Only available as an Environmental value.'];
    H40['M' + k] = ['Modified ' + b[0], 'Environmental. Overrides the Base ' + k + ' for this environment.', vals];
  });

  var S31 = [
    { title: 'Base Score', bub: 'base', cols: [['Exploitability Metrics', ['AV', 'AC', 'PR', 'UI']], ['Scope and Impact Metrics', ['S', 'C', 'I', 'A']]] },
    { title: 'Temporal Score', bub: 'temporal', cols: [['', ['E', 'RL', 'RC']]] },
    { title: 'Environmental Score', bub: 'env', cols: [['Exploitability Metrics', ['MAV', 'MAC', 'MPR', 'MUI']], ['Impact Metrics', ['MS', 'MC', 'MI', 'MA']], ['Impact Subscore Modifiers', ['CR', 'IR', 'AR']]] }
  ];
  var S40 = [
    { title: 'Base Metrics', cols: [['Exploitability Metrics', ['AV', 'AC', 'AT', 'PR', 'UI']], ['Vulnerable System Impact Metrics', ['VC', 'VI', 'VA']], ['Subsequent System Impact Metrics', ['SC', 'SI', 'SA']]] },
    { title: 'Supplemental Metrics', note: 'Supplemental metrics never change the score.', cols: [['', ['S', 'AU', 'R', 'V', 'RE', 'U']]] },
    { title: 'Environmental (Modified Base Metrics)', cols: [['Exploitability Metrics', ['MAV', 'MAC', 'MAT', 'MPR', 'MUI']], ['Vulnerable System Impact Metrics', ['MVC', 'MVI', 'MVA']], ['Subsequent System Impact Metrics', ['MSC', 'MSI', 'MSA']]] },
    { title: 'Environmental (Security Requirements)', cols: [['', ['CR', 'IR', 'AR']]] },
    { title: 'Threat Metrics', cols: [['', ['E']]] }
  ];

  function sevClass(s) { return 'cvss-sev-' + String(s || 'none').toLowerCase(); }
  function fmt(x, d) { return (Math.round(x * Math.pow(10, d)) / Math.pow(10, d)).toFixed(d); }

  function partialVector(prefix, order, base, m) {
    var out = [prefix];
    order.forEach(function (k) {
      var v = m[k];
      if (v == null) return;
      if (base.indexOf(k) < 0 && v === 'X') return;
      out.push(k + ':' + v);
    });
    return out.join('/');
  }

  function render(host, params) {
    var scen = params.scenario || '';
    var st = T.state('cvss', scen || 'free');
    if (!scen) {
      draw(null);
      T.loadCatalog('cvss').then(function (cat) {
        var box = host.querySelector('.cvss-catalog');
        if (!box) return;
        if (!cat.length) { box.innerHTML = '<p class="cvss-muted">No practice sets are installed.</p>'; return; }
        box.innerHTML = cat.map(function (c) {
          return '<a class="cvss-cat" href="' + esc(T.href('cvss', { scenario: c.id, back: params.back })) + '"><span class="cvss-catwk">' + esc(c.week ? 'Week ' + c.week : 'Practice') + '</span><strong>' + esc(c.title) + '</strong><span class="cvss-muted">' + esc(c.summary || '') + '</span></a>';
        }).join('');
      });
      return;
    }
    host.innerHTML = '<div class="notice">Loading practice set...</div>';
    T.loadData('cvss', scen).then(function (d) { draw(d); }, function (e) {
      host.innerHTML = '<div class="notice">Could not load practice set "' + esc(scen) + '": ' + esc(e.message) + '. <a href="' + esc(T.href('cvss', { back: params.back })) + '">Open the calculator</a></div>';
    });

    function draw(data) {
      var tab = st.tab === '4.0' ? '4.0' : '3.1';
      var m31 = {}, m40 = {};
      var p31 = st.v31 ? CV.parse31(st.v31) : null, p40 = st.v40 ? CV.parse40(st.v40) : null;
      if (p31 && p31.ok) m31 = p31.metrics;
      if (p40 && p40.ok) m40 = p40.metrics;
      CV.ORDER31.slice(8).forEach(function (k) { if (!m31[k]) m31[k] = 'X'; });
      CV.ORDER40.slice(11).forEach(function (k) { if (!m40[k]) m40[k] = 'X'; });
      var current = null, help = null;

      var html = '<div class="cvss-app">';
      if (data) html += '<div class="cvss-brief">' + (data.intro ? '<details><summary>Practice set: ' + esc(data.title) + '</summary>' + (data.summary ? '<p>' + esc(data.summary) + '</p>' : '') + data.intro.split(/\n\n/).map(function (p) { return '<p>' + esc(p) + '</p>'; }).join('') + '</details>' : '<strong>Practice set: ' + esc(data.title) + '</strong>') + '<a class="cvss-alllink" href="' + esc(T.href('cvss', { back: params.back })) + '">All practice sets</a></div>';
      html += '<div class="cvss-page"><div class="cvss-topbar"><span class="cvss-brand"><span class="cvss-brandmark">K</span>Kestrel CVSS Calculator</span><nav class="cvss-vers" role="tablist"><button type="button" role="tab" data-tab="4.0">CVSS v4.0</button><button type="button" role="tab" data-tab="3.1">CVSS v3.1</button></nav></div>';
      if (!data) html += '<div class="cvss-catalog-wrap"><div class="cvss-sub">Practice sets</div><div class="cvss-catalog"><p class="cvss-muted">Loading...</p></div></div>';
      html += '<div class="cvss-layout' + (data ? ' cvss-has-practice' : '') + '">';
      if (data) html += '<aside class="cvss-practice"><div class="cvss-sub">Practice items</div><div class="cvss-items"></div></aside>';
      html += '<section class="cvss-main"><h1 class="cvss-title"></h1><p class="cvss-lead"></p><div class="cvss-v4head"></div><div class="cvss-vecbar"><label class="cvss-veclabel" for="cvss-vec">Vector String</label><div class="cvss-vecrow"><input id="cvss-vec" class="cvss-vec" type="text" spellcheck="false" autocomplete="off"><button type="button" class="cvss-btn cvss-btn-pri cvss-load">Load vector</button><button type="button" class="cvss-btn cvss-copy">Copy</button><button type="button" class="cvss-btn cvss-clear">Clear</button></div><div class="cvss-msg"></div></div><div class="cvss-task"></div><div class="cvss-jump"></div><div class="cvss-groups"></div></section>';
      html += '<aside class="cvss-side"><div class="cvss-scores"></div><div class="cvss-help"></div></aside>';
      html += '</div></div></div>';
      host.innerHTML = html;

      var groupsEl = host.querySelector('.cvss-groups'), scoresEl = host.querySelector('.cvss-scores'), helpEl = host.querySelector('.cvss-help');
      var vecEl = host.querySelector('.cvss-vec'), msgEl = host.querySelector('.cvss-msg'), taskEl = host.querySelector('.cvss-task');
      var v4El = host.querySelector('.cvss-v4head'), jumpEl = host.querySelector('.cvss-jump');

      function M() { return tab === '3.1' ? m31 : m40; }
      function SEC() { return tab === '3.1' ? S31 : S40; }
      function HH() { return tab === '3.1' ? H31 : H40; }
      function V() { return tab === '3.1' ? CV.V31 : CV.V40; }
      function baseKeys() { return tab === '3.1' ? CV.BASE31 : CV.BASE40; }
      function complete() { var m = M(); return baseKeys().every(function (k) { return !!m[k]; }); }
      function vector() { return tab === '3.1' ? partialVector('CVSS:3.1', CV.ORDER31, CV.BASE31, m31) : partialVector('CVSS:4.0', CV.ORDER40, CV.BASE40, m40); }

      function save() {
        st.tab = tab;
        st.v31 = partialVector('CVSS:3.1', CV.ORDER31, CV.BASE31, m31);
        st.v40 = partialVector('CVSS:4.0', CV.ORDER40, CV.BASE40, m40);
        T.saveState();
      }

      function metricHtml(k) {
        var info = HH()[k], m = M();
        return '<div class="cvss-metric" data-metric="' + k + '"><button type="button" class="cvss-mname" data-help="' + k + '" title="' + esc(info[1]) + '">' + esc(info[0]) + ' (' + k + ')' + (tab === '4.0' ? ':' : '') + '</button><div class="cvss-opts">' +
          V()[k].map(function (val) {
            var on = m[k] === val, vi = info[2][val];
            var label = vi ? vi[0] : val;
            return '<button type="button" class="cvss-opt' + (on ? ' cvss-on' : '') + '" data-m="' + k + '" data-v="' + esc(val) + '" aria-pressed="' + on + '" title="' + esc(vi ? vi[1] : '') + '">' + esc(label) + (label !== val ? ' (' + esc(val) + ')' : '') + '</button>';
          }).join('') + '</div></div>';
      }
      function drawGroups() {
        var secs = SEC();
        jumpEl.innerHTML = tab === '4.0' ? '<div class="cvss-jumpbar">' + secs.map(function (s, i) { return '<button type="button" data-jump="' + i + '">' + esc(s.title) + '</button>'; }).join('') + '</div>' : '';
        groupsEl.innerHTML = secs.map(function (s, i) {
          var head = '<div class="cvss-sechead"><h2>' + esc(s.title) + '</h2>' + (s.bub ? '<div class="cvss-bubble" data-bub="' + s.bub + '"></div>' : '') + '</div>';
          var body = '<div class="cvss-secbody cvss-cols-' + (tab === '3.1' ? s.cols.length : 1) + '">' + s.cols.map(function (c) {
            return '<div class="cvss-col">' + (c[0] ? '<h3>' + esc(c[0]) + '</h3>' : '') + c[1].map(metricHtml).join('') + '</div>';
          }).join('') + '</div>';
          return '<section class="cvss-sec" data-sec="' + i + '">' + head + (s.note ? '<p class="cvss-secnote">' + esc(s.note) + '</p>' : '') + body + '</section>';
        }).join('');
      }

      function drawHelp() {
        var h = HH();
        if (!help || !h[help]) {
          helpEl.innerHTML = '<div class="cvss-boxh">Metric help</div><div class="cvss-boxb"><p class="cvss-muted">Select a metric name or value to see what it means. Hover over a button for a short summary.</p></div>';
          return;
        }
        var info = h[help], m = M();
        helpEl.innerHTML = '<div class="cvss-boxh">Metric help</div><div class="cvss-boxb"><h4>' + esc(info[0]) + ' (' + help + ')</h4><p>' + esc(info[1]) + '</p><dl class="cvss-dl">' +
          Object.keys(info[2]).map(function (val) {
            return '<dt class="' + (m[help] === val ? 'cvss-on' : '') + '">' + esc(info[2][val][0]) + ' (' + esc(val) + ')</dt><dd>' + esc(info[2][val][1]) + '</dd>';
          }).join('') + '</dl></div>';
      }

      function bubble(score, needText) {
        if (score == null) return '<div class="cvss-bub cvss-sev-need">' + esc(needText || 'Select values for all base metrics to generate score') + '</div>';
        var sv = CV.severity(score);
        return '<div class="cvss-bub ' + sevClass(sv) + '"><span class="cvss-bubn">' + score.toFixed(1) + '</span><span class="cvss-bubs">(' + sv + ')</span></div>';
      }
      function setBub(key, inner) { var b = groupsEl.querySelector('[data-bub="' + key + '"]'); if (b) b.innerHTML = inner; }

      function drawScores() {
        vecEl.value = vector();
        var ok = complete();
        var missing = baseKeys().filter(function (k) { return !M()[k]; });
        if (tab === '3.1') {
          v4El.innerHTML = '';
          if (!ok) {
            ['base', 'temporal', 'env'].forEach(function (k) { setBub(k, bubble(null)); });
            scoresEl.innerHTML = '<div class="cvss-boxh">Scores</div><div class="cvss-boxb"><p>Select every Base metric to get a score. Still missing: <strong>' + missing.join(', ') + '</strong>.</p></div>';
            return;
          }
          var r = CV.score31(m31);
          setBub('base', bubble(r.base)); setBub('temporal', bubble(r.temporal)); setBub('env', bubble(r.environmental));
          var h = '<div class="cvss-boxh">CVSS v3.1 scores</div><div class="cvss-boxb"><table class="cvss-sumtbl"><tr><th>Base</th><td>' + sumCell(r.base) + '</td></tr><tr><th>Temporal</th><td>' + (r.temporalDefined ? sumCell(r.temporal) : '<span class="cvss-muted">not set</span>') + '</td></tr><tr><th>Environmental</th><td>' + (r.envDefined ? sumCell(r.environmental) : '<span class="cvss-muted">not set</span>') + '</td></tr></table>';
          h += '<p class="cvss-muted">Report the ' + (r.envDefined ? 'Environmental' : r.temporalDefined ? 'Temporal' : 'Base') + ' score with its vector. Impact subscore ' + (r.impact <= 0 ? '0.0' : fmt(r.impact, 1)) + ', Exploitability subscore ' + fmt(r.exploitability, 1) + '.</p>';
          h += '<details class="cvss-math"><summary>Show the math</summary>' + math31(r) + '</details></div>';
          scoresEl.innerHTML = h;
        } else {
          if (!ok) {
            v4El.innerHTML = '<div class="cvss-v4bar"><span class="cvss-v4lbl">CVSS v4.0 Score:</span>' + bubble(null) + '</div>';
            scoresEl.innerHTML = '<div class="cvss-boxh">Score</div><div class="cvss-boxb"><p>Select every Base metric to get a score. Still missing: <strong>' + missing.join(', ') + '</strong>.</p></div>';
            return;
          }
          var s = CV.score40(m40);
          v4El.innerHTML = '<div class="cvss-v4bar"><span class="cvss-v4lbl">CVSS v4.0 Score:</span><div class="cvss-bub cvss-bub-wide ' + sevClass(s.severity) + '"><span class="cvss-bubn">' + s.score.toFixed(1) + '</span><span class="cvss-bubs">/ ' + s.severity + '</span></div><span class="cvss-v4meta">' + s.nomenclature + ' &middot; Macro vector: <code>' + esc(s.macroVector) + '</code></span></div>';
          var h4 = '<div class="cvss-boxh">CVSS v4.0 score</div><div class="cvss-boxb"><table class="cvss-sumtbl"><tr><th>' + s.nomenclature + '</th><td>' + sumCell(s.score) + '</td></tr></table>';
          h4 += '<p>Nomenclature: <strong>' + s.nomenclature + '</strong>. ' + nomen(s.nomenclature) + '</p>';
          h4 += '<details class="cvss-math"><summary>How 4.0 got this number</summary>' + math40(s) + '</details></div>';
          scoresEl.innerHTML = h4;
        }
      }
      function sumCell(score) { var sv = CV.severity(score); return '<span class="cvss-chip ' + sevClass(sv) + '">' + score.toFixed(1) + ' ' + sv + '</span>'; }
      function nomen(n) {
        return { 'CVSS-B': 'Base metrics only, as published by a vendor or NVD.', 'CVSS-BT': 'Base plus Threat (Exploit Maturity).', 'CVSS-BE': 'Base plus Environmental metrics for your organization.', 'CVSS-BTE': 'Base, Threat and Environmental: the closest CVSS gets to your own risk.' }[n] || '';
      }
      function math31(r) {
        var m = m31, ch = m.S === 'C', PRw = (ch ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[m.PR];
        var w = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV], AC: { L: 0.77, H: 0.44 }[m.AC], UI: { N: 0.85, R: 0.62 }[m.UI] };
        var cia = { H: 0.56, L: 0.22, N: 0 };
        var lines = [];
        lines.push('ISS = 1 - (1 - ' + cia[m.C] + ') x (1 - ' + cia[m.I] + ') x (1 - ' + cia[m.A] + ') = ' + fmt(r.iss, 6));
        lines.push(ch ? 'Impact = 7.52 x (ISS - 0.029) - 3.25 x (ISS - 0.02)^15 = ' + fmt(r.impact, 6) : 'Impact = 6.42 x ISS = ' + fmt(r.impact, 6));
        lines.push('Exploitability = 8.22 x AV ' + w.AV + ' x AC ' + w.AC + ' x PR ' + PRw + ' x UI ' + w.UI + ' = ' + fmt(r.exploitability, 6));
        if (r.impact <= 0) lines.push('Impact <= 0, so Base = 0.0');
        else lines.push('Base = Roundup(Min(' + (ch ? '1.08 x (Impact + Exploitability)' : 'Impact + Exploitability') + ', 10)) = ' + r.base.toFixed(1));
        lines.push('Temporal = Roundup(Base x E ' + r.weights.e + ' x RL ' + r.weights.rl + ' x RC ' + r.weights.rc + ') = ' + r.temporal.toFixed(1));
        lines.push('MISS = Min(1 - (1 - CR x MC) x (1 - IR x MI) x (1 - AR x MA), 0.915) = ' + fmt(r.miss, 6));
        lines.push('Modified Impact = ' + fmt(r.modImpact, 6) + ', Modified Exploitability = ' + fmt(r.modExploitability, 6));
        lines.push('Environmental = Roundup(Roundup(Min(...)) x E x RL x RC) = ' + r.environmental.toFixed(1));
        return '<pre class="cvss-pre">' + esc(lines.join('\n')) + '</pre><p class="cvss-muted">Roundup returns the smallest number with one decimal place that is equal to or higher than its input, computed on integers to avoid floating-point error (CVSS 3.1 specification, Appendix A).</p>';
      }
      function math40(s) {
        var eqs = ['EQ1 (AV, PR, UI)', 'EQ2 (AC, AT)', 'EQ3 (VC, VI, VA)', 'EQ4 (SC, SI, SA)', 'EQ5 (E)', 'EQ6 (CR/IR/AR with VC/VI/VA)'];
        var out = '<p>CVSS 4.0 does not use a formula. The vector is placed in a <strong>macrovector</strong> (one level for each of six equivalence sets), the macrovector score is looked up in the table experts ranked, and the score is lowered by how far this vector sits below the highest vector in its class.</p>';
        out += '<table class="cvss-eq"><tr><th>Set</th><th>Level</th></tr>' + s.macroVector.split('').map(function (d, i) { return '<tr><td>' + eqs[i] + '</td><td>' + d + '</td></tr>'; }).join('') + '</table>';
        if (s.macroScore != null) out += '<p>MacroVector ' + s.macroVector + ' scores ' + s.macroScore.toFixed(1) + '. Mean proportional distance ' + fmt(s.meanDistance, 3) + '. Result rounded to one decimal place the way the FIRST calculator rounds: ' + s.score.toFixed(1) + '.</p>';
        else out += '<p>No impact on any system, so the score is 0.0.</p>';
        out += '<p class="cvss-muted">Implements the scoring method of the FIRST CVSS v4.0 reference calculator and is checked against published test vectors. In class, confirm with the official FIRST calculator.</p>';
        return out;
      }

      function drawTabs() {
        Array.prototype.forEach.call(host.querySelectorAll('.cvss-vers button'), function (b) { b.classList.toggle('cvss-tab-on', b.getAttribute('data-tab') === tab); b.setAttribute('aria-selected', b.getAttribute('data-tab') === tab); });
        host.querySelector('.cvss-title').textContent = 'Common Vulnerability Scoring System Version ' + tab + ' Calculator';
        host.querySelector('.cvss-lead').textContent = tab === '3.1' ? 'Select a value for each metric to build the vector string and score. Base metrics are required; Temporal and Environmental metrics are optional. Select a metric name for help.' : 'Select a value for each Base metric to build the vector string and score. Threat, Environmental and Supplemental metrics are optional. Select a metric name for help.';
      }

      function setMsg(text, kind) { msgEl.textContent = text || ''; msgEl.className = 'cvss-msg' + (kind ? ' cvss-msg-' + kind : ''); }

      function drawTask() {
        if (!current || !current.task) { taskEl.innerHTML = ''; return; }
        taskEl.innerHTML = '<div class="cvss-taskbox"><div class="cvss-sub">Exercise: ' + esc(current.title) + ' (CVSS ' + esc(current.task.version) + ')</div><p>' + esc(current.task.prompt) + '</p><button type="button" class="cvss-btn cvss-btn-pri cvss-check">Check my vector</button> <span class="cvss-checkmsg"></span></div>';
      }

      function drawItems() {
        var box = host.querySelector('.cvss-items');
        if (!box || !data) return;
        var done = st.done || {};
        box.innerHTML = (data.items || []).map(function (it) {
          var on = current && current.id === it.id;
          return '<button type="button" class="cvss-item' + (on ? ' cvss-item-on' : '') + '" data-item="' + esc(it.id) + '"><span class="cvss-itemtop"><strong>' + esc(it.id) + '</strong>' + (done[it.id] ? '<span class="cvss-done">checked</span>' : '') + (it.task ? '<span class="cvss-tag">exercise</span>' : '') + '</span><span class="cvss-itemtitle">' + esc(it.title) + '</span>' + (it.asset ? '<span class="cvss-muted">' + esc(it.asset) + '</span>' : '') + '</button>';
        }).join('');
      }

      function loadInto(version, vec) {
        var p = version === '4.0' ? CV.parse40(vec) : CV.parse31(vec);
        if (!p.ok) return p;
        if (version === '4.0') m40 = p.metrics; else m31 = p.metrics;
        return p;
      }

      function openItem(id) {
        var it = (data.items || []).filter(function (x) { return x.id === id; })[0];
        if (!it) return;
        current = it;
        st.lastItem = id;
        if (it.task) {
          if (it.task.version === '4.0') { m40 = {}; CV.ORDER40.slice(11).forEach(function (k) { m40[k] = 'X'; }); tab = '4.0'; }
          else { m31 = {}; CV.ORDER31.slice(8).forEach(function (k) { m31[k] = 'X'; }); tab = '3.1'; }
          setMsg('Build the vector from the description, then check it.', '');
        } else {
          if (it.v31) loadInto('3.1', it.v31);
          if (it.v40) loadInto('4.0', it.v40);
          if (!it.v31 && it.v40) tab = '4.0';
          if (it.v31 && !it.v40) tab = '3.1';
          setMsg('Loaded ' + it.id + '. ' + (it.note || ''), '');
        }
        T.log('cvss', 'open item', scen + ' ' + it.id);
        refresh();
      }

      function refresh() { drawTabs(); drawGroups(); drawScores(); drawHelp(); drawItems(); drawTask(); save(); }

      host.addEventListener('click', function (ev) {
        var t = ev.target.closest ? ev.target.closest('button') : null;
        if (!t || !host.contains(t)) return;
        if (t.hasAttribute('data-tab')) { tab = t.getAttribute('data-tab'); help = null; setMsg('', ''); refresh(); return; }
        if (t.hasAttribute('data-jump')) { var sec = groupsEl.querySelector('[data-sec="' + t.getAttribute('data-jump') + '"]'); if (sec) sec.scrollIntoView({ block: 'start', behavior: 'smooth' }); return; }
        if (t.hasAttribute('data-m')) {
          var k = t.getAttribute('data-m'), v = t.getAttribute('data-v'), m = M();
          if (m[k] === v && baseKeys().indexOf(k) < 0) m[k] = 'X';
          else m[k] = v;
          help = k; setMsg('', '');
          drawGroups(); drawScores(); drawHelp(); save();
          return;
        }
        if (t.hasAttribute('data-help')) { help = t.getAttribute('data-help'); drawHelp(); return; }
        if (t.hasAttribute('data-item')) { openItem(t.getAttribute('data-item')); return; }
        if (t.classList.contains('cvss-load')) {
          var s = vecEl.value.trim();
          var ver = /^CVSS:4\.0\//i.test(s) ? '4.0' : /^CVSS:3\.1\//i.test(s) ? '3.1' : null;
          if (!ver) { setMsg(/^CVSS:3\.0\//i.test(s) ? 'This is a CVSS 3.0 vector. Change the prefix to CVSS:3.1 only if you have confirmed the metrics still apply; 3.0 and 3.1 use slightly different rounding.' : 'A vector must start with CVSS:3.1/ or CVSS:4.0/.', 'err'); return; }
          var p = loadInto(ver, s);
          if (!p.ok) { setMsg(p.errors.join(' '), 'err'); return; }
          tab = ver;
          setMsg(p.warnings.length ? p.warnings.join(' ') : 'Vector loaded.', p.warnings.length ? 'warn' : 'ok');
          T.log('cvss', 'load vector', s);
          refresh();
          return;
        }
        if (t.classList.contains('cvss-copy')) {
          vecEl.focus(); vecEl.select();
          var ok = false;
          try { ok = document.execCommand('copy'); } catch (e2) {}
          if (ok) { setMsg('Vector copied.', 'ok'); return; }
          var fallback = function () { setMsg('Vector selected: press Ctrl+C to copy.', 'ok'); };
          try {
            if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(vecEl.value).then(function () { setMsg('Vector copied.', 'ok'); }, fallback);
            else fallback();
          } catch (e) { fallback(); }
          return;
        }
        if (t.classList.contains('cvss-clear')) {
          if (tab === '3.1') { m31 = {}; CV.ORDER31.slice(8).forEach(function (k) { m31[k] = 'X'; }); }
          else { m40 = {}; CV.ORDER40.slice(11).forEach(function (k) { m40[k] = 'X'; }); }
          setMsg('Cleared.', ''); refresh(); return;
        }
        if (t.classList.contains('cvss-check') && current && current.task) {
          var exp = current.task.version === '4.0' ? CV.parse40(current.task.expect) : CV.parse31(current.task.expect);
          var mine = current.task.version === '4.0' ? m40 : m31;
          var keys = current.task.version === '4.0' ? CV.ORDER40 : CV.ORDER31;
          var out = host.querySelector('.cvss-checkmsg');
          var diff = keys.filter(function (k) { return (exp.metrics[k] || 'X') !== (mine[k] || 'X'); });
          if (!diff.length) {
            out.textContent = 'Correct. Every metric matches the reference vector.';
            out.className = 'cvss-checkmsg cvss-msg-ok';
            st.done = st.done || {}; st.done[current.id] = true; save(); drawItems();
          } else {
            out.textContent = diff.length + ' metric' + (diff.length > 1 ? 's differ' : ' differs') + ' from the reference vector: ' + diff.join(', ') + '. Reread the description for those metrics.';
            out.className = 'cvss-checkmsg cvss-msg-err';
          }
          T.log('cvss', 'check exercise', current.id + ' differences=' + diff.length);
        }
      });
      vecEl.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); host.querySelector('.cvss-load').click(); } });

      if (data && data.items && data.items.length && st.lastItem) {
        current = data.items.filter(function (x) { return x.id === st.lastItem; })[0] || null;
      }
      refresh();
    }
  }

  T.register({
    id: 'cvss',
    name: 'Kestrel CVSS Calculator',
    category: 'Vulnerability and frameworks',
    description: 'Score CVSS 3.1 (Base, Temporal, Environmental) and build, parse and score CVSS 4.0 vectors, with help for every metric.',
    render: render
  });
})();
