(function () {
  var C = 'C:\\Cases\\KST-IR-2027-0406-01\\';
  var CACHE = 'C:\\ProgramData\\Kestrel\\ezcache\\';
  var PF = [['7ZA.EXE-C40F1E66.pf', 16711, '2027-04-06 15:57:40', '2027-04-06 15:57:40'], ['ACROBAT.EXE-2D68D2C5.pf', 6622, '2026-11-09 17:00:00', '2027-04-06 00:02:00'], ['BACKGROUNDTASKHOST.EXE-0FCC3E61.pf', 23942, '2026-09-16 17:00:00', '2027-04-05 23:54:17'], ['CALC.EXE-A727626D.pf', 20906, '2026-09-21 17:00:00', '2027-04-05 21:18:25'], ['CMD.EXE-0BD30981.pf', 14182, '2026-08-15 10:44:51', '2027-04-06 16:41:00'], ['COMPATTELRUNNER.EXE-333BD63F.pf', 15255, '2026-08-29 17:00:00', '2027-04-05 17:32:13'], ['CONHOST.EXE-A1F226F2.pf', 22805, '2026-08-27 17:00:00', '2027-04-06 12:42:47'], ['CONSENT.EXE-BE4F1047.pf', 11705, '2026-09-11 17:00:00', '2027-04-05 23:45:01'], ['CTFMON.EXE-93DA070C.pf', 29387, '2026-08-31 17:00:00', '2027-04-06 11:00:56'], ['DLLHOST.EXE-7B02BA25.pf', 45452, '2026-10-15 17:00:00', '2027-04-05 18:03:04'], ['DWGVIEWER.EXE-BB1170C2.pf', 9572, '2026-08-20 17:00:00', '2027-04-06 02:03:28'], ['EDRAGENT.EXE-A0ECC093.pf', 33732, '2026-10-26 17:00:00', '2027-04-05 21:53:48'], ['EXCEL.EXE-8CE4FF9E.pf', 9684, '2026-11-05 17:00:00', '2027-04-06 04:46:01'], ['EXPLORER.EXE-349B134A.pf', 57494, '2026-09-12 17:00:00', '2027-04-06 00:31:48'], ['GFXSYNC.EXE-51A9D3E8.pf', 38422, '2027-04-06 16:04:22', '2027-04-06 16:04:22'], ['GPUPDATE.EXE-DCE10B1C.pf', 59494, '2026-10-21 17:00:00', '2027-04-06 13:53:41'], ['IPCONFIG.EXE-709A369F.pf', 13924, '2026-09-03 17:00:00', '2027-04-01 20:00:36'], ['LOGONUI.EXE-CC2C9A5E.pf', 56106, '2026-09-25 17:00:00', '2027-04-06 12:03:53'], ['MOUSOCOREWORKER.EXE-84F9BFB1.pf', 18578, '2026-10-30 17:00:00', '2027-04-06 14:59:08'], ['MS-TEAMS.EXE-32E7CFEF.pf', 24858, '2026-08-16 17:00:00', '2027-04-06 14:24:35'], ['MSEDGE.EXE-FC3C03E7.pf', 11853, '2026-08-30 17:00:00', '2027-04-05 13:54:09'], ['MSIEXEC.EXE-5C8729E2.pf', 36055, '2026-09-21 17:00:00', '2027-04-05 18:03:47'], ['MSPAINT.EXE-86599637.pf', 16506, '2026-08-14 17:00:00', '2027-04-06 02:35:53'], ['NET.EXE-4A246043.pf', 9789, '2027-04-06 15:20:22', '2027-04-06 15:20:22'], ['NET1.EXE-F5B8A2C1.pf', 3702, '2027-04-06 15:20:23', '2027-04-06 15:20:23'], ['NLTEST.EXE-2B7E4C10.pf', 32570, '2027-04-06 15:19:50', '2027-04-06 15:19:50'], ['NOTEPAD.EXE-AE28A02B.pf', 26268, '2026-10-19 17:00:00', '2027-04-06 09:17:18'], ['ONEDRIVE.EXE-6DA5F225.pf', 59976, '2026-08-21 17:00:00', '2027-04-06 00:10:42'], ['OUTLOOK.EXE-0306523F.pf', 59493, '2026-08-15 17:00:00', '2027-04-06 00:22:34'], ['POWERSHELL.EXE-AF151D80.pf', 57649, '2026-11-11 17:00:00', '2027-04-01 19:16:26'], ['PUMPCALC.EXE-D55B2901.pf', 16413, '2026-09-13 17:00:00', '2027-04-06 02:29:59'], ['QUSER.EXE-7C1D0F55.pf', 58158, '2027-04-06 15:22:40', '2027-04-06 15:22:40'], ['REG.EXE-39FA1E1F.pf', 46511, '2026-10-26 17:00:00', '2027-04-01 19:16:59'], ['ROBOCOPY.EXE-88E3B5D7.pf', 6290, '2027-04-06 15:40:11', '2027-04-06 15:40:11'], ['RUNDLL32.EXE-0E7D5B93.pf', 19952, '2027-04-06 15:25:16', '2027-04-06 15:25:16'], ['RUNDLL32.EXE-6C0B2A11.pf', 34962, '2027-04-05 14:04:00', '2027-04-05 14:04:00'], ['RUNDLL32.EXE-A1C27D0E.pf', 13760, '2026-08-15 09:10:12', '2027-04-06 13:02:28'], ['RUNTIMEBROKER.EXE-04A701CE.pf', 25303, '2026-08-25 17:00:00', '2027-04-05 21:00:44'], ['SC.EXE-E2C61B07.pf', 42098, '2027-04-06 16:41:01', '2027-04-06 16:41:08'], ['SEARCHFILTERHOST.EXE-25C09FD5.pf', 25745, '2026-09-18 17:00:00', '2027-04-06 15:17:49'], ['SEARCHHOST.EXE-DBF464CC.pf', 34693, '2026-09-18 17:00:00', '2027-04-06 04:06:52'], ['SEARCHPROTOCOLHOST.EXE-837DF1B8.pf', 36012, '2026-10-05 17:00:00', '2027-04-06 15:07:08'], ['SIHOST.EXE-2E14965B.pf', 58173, '2026-08-29 17:00:00', '2027-04-06 01:36:24'], ['SMARTSCREEN.EXE-BECCD80E.pf', 16268, '2026-10-09 17:00:00', '2027-04-06 05:01:27'], ['SNIPPINGTOOL.EXE-CF4A4A6E.pf', 8282, '2026-10-04 17:00:00', '2027-04-06 00:11:10'], ['SPECVIEWER_SETUP.EXE-3A1F9C42.pf', 30354, '2027-04-05 14:03:51', '2027-04-05 14:04:25'], ['SPPSVC.EXE-EA50BA74.pf', 47055, '2026-10-02 17:00:00', '2027-04-05 15:23:20'], ['TASKHOSTW.EXE-D18D7682.pf', 19870, '2026-09-13 17:00:00', '2027-04-06 08:25:39'], ['TASKMGR.EXE-E30E76AF.pf', 17256, '2026-09-16 17:00:00', '2027-04-06 00:42:30'], ['TIWORKER.EXE-6B4C3514.pf', 28025, '2026-09-24 17:00:00', '2027-04-06 08:53:26'], ['TRUSTEDINSTALLER.EXE-57A02D4F.pf', 7291, '2026-10-26 17:00:00', '2027-04-05 19:47:55'], ['USERINIT.EXE-995FCF79.pf', 49427, '2026-08-28 17:00:00', '2027-04-05 15:36:11'], ['WERFAULT.EXE-B4FF31A5.pf', 8354, '2026-10-01 17:00:00', '2027-04-05 21:34:32'], ['WHOAMI.EXE-9D378BB2.pf', 56406, '2027-04-06 15:18:13', '2027-04-06 15:18:13'], ['WINWORD.EXE-2B007D39.pf', 34590, '2026-10-10 17:00:00', '2027-04-06 05:47:16'], ['WMIPRVSE.EXE-F855009A.pf', 27689, '2026-10-25 17:00:00', '2027-04-06 09:35:53'], ['WUAUCLT.EXE-53FE456C.pf', 32216, '2026-10-26 17:00:00', '2027-04-06 03:40:54']];
  var KX = '602d5a21b77cdbb4a676bd9e98eae39c85e1934c0e83d66d9b7f2dc7f4cd15ef';

  function parseCsv(text) {
    var rows = [], row = [], f = '', q = false, i = 0, c;
    text = String(text || '');
    while (i < text.length) {
      c = text[i];
      if (q) {
        if (c === '"' && text[i + 1] === '"') { f += '"'; i += 2; continue; }
        if (c === '"') { q = false; i++; continue; }
        f += c; i++; continue;
      }
      if (c === '"') { q = true; i++; continue; }
      if (c === ',') { row.push(f); f = ''; i++; continue; }
      if (c === '\r') { i++; continue; }
      if (c === '\n') { row.push(f); rows.push(row); row = []; f = ''; i++; continue; }
      f += c; i++;
    }
    if (f || row.length) { row.push(f); rows.push(row); }
    var cols = rows.shift() || [];
    return { cols: cols, rows: rows.filter(function (r) { return r.length === cols.length; }).map(function (r) { var o = {}; cols.forEach(function (k, j) { o[k] = r[j]; }); return o; }) };
  }
  function toCsv(cols, rows) {
    var q = function (v) { v = v == null ? '' : String(v); return /[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    return [cols.join(',')].concat(rows.map(function (r) { return cols.map(function (k) { return q(r[k]); }).join(','); })).join('\r\n') + '\r\n';
  }
  function n3(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function opts(args, flags) {
    var o = { _: [] };
    for (var i = 0; i < args.length; i++) {
      var a = args[i], k = a.replace(/^--?/, '').toLowerCase();
      if (/^--?/.test(a) && flags[k] === 1) { o[k] = args[i + 1]; i++; }
      else if (/^--?/.test(a) && flags[k] === 0) o[k] = true;
      else if (/^--?/.test(a)) { o._bad = a; }
      else o._.push(a);
    }
    return o;
  }
  function banner(name, ver, line) { return [name + ' version ' + ver, '', 'Author: Eric Zimmerman', '', 'Command line: ' + line, '']; }
  function lowerPath(ctx, p) { return ctx.resolve(p).toLowerCase().replace(/\\+$/, ''); }
  function csvOut(ctx, o, defName, text, extra) {
    var dir = ctx.resolve(o.csv);
    if (!ctx.isWritable(dir)) return { err: 'Unable to create or write to ' + dir + ': Access to the path is denied. Write CSV output to a folder you can write to, such as ' + C + 'work' };
    var segs = ctx.sh.resolve(dir);
    if (!ctx.exists(dir)) ctx.sh.fs.ensureDir(segs);
    var stamp = ctx.fmtTime(ctx.now(), '%Y%m%d%H%M%S');
    var name = o.csvf ? o.csvf : stamp + '_' + defName;
    var full = dir.replace(/\\+$/, '') + '\\' + name;
    var e = ctx.write(full, text);
    if (e) return { err: 'Unable to write ' + full + ': ' + e };
    var out = ['CSV output will be saved to ' + full];
    (extra || []).forEach(function (x) {
      var nm = o.csvf ? o.csvf.replace(/\.csv$/i, '') + '_' + x[0] + '.csv' : stamp + '_' + x[1];
      var f2 = dir.replace(/\\+$/, '') + '\\' + nm;
      ctx.write(f2, x[2]);
      out.push(x[3] + ' will be saved to ' + f2);
    });
    return { lines: out };
  }
  function load(ctx, name) { return parseCsv(ctx.readRaw(CACHE + name)); }
  function noWrite(ctx, o) { return o.csv && !ctx.isWritable(ctx.resolve(o.csv)) ? { err: 'Unable to create or write to ' + ctx.resolve(o.csv) + ': Access to the path is denied. Evidence is read-only; write CSV output to ' + C + 'work\\ez', code: 1 } : null; }

  function pfDetail(r) {
    var runs = [];
    for (var i = 0; i < 7; i++) if (r['PreviousRun' + i]) runs.push(r['PreviousRun' + i]);
    var files = String(r.FilesLoaded || '').split(', ').filter(Boolean);
    var out = ['Created on: ' + r.SourceCreated, 'Modified on: ' + r.SourceModified, 'Last accessed on: ' + r.SourceAccessed, '',
      'Executable name: ' + r.ExecutableName, 'Hash: ' + r.Hash, 'File size (bytes): ' + n3(r.Size), 'Version: ' + r.Version, '',
      'Run count: ' + r.RunCount, 'Last run: ' + r.LastRun];
    if (runs.length) out.push('Other run times: ' + runs.join(', '));
    out.push('', 'Volume information:', '', '#0: Name: ' + r.Volume0Name + ' Serial: ' + r.Volume0Serial + ' Created: ' + r.Volume0Created + ' Directories: 3 File references: ' + files.length, '');
    out.push('Files referenced: ' + files.length);
    files.forEach(function (f, i) { out.push((i < 10 ? '0' : '') + i + ': ' + f); });
    return out;
  }

  var PECMD = {
    summary: 'Eric Zimmerman PECmd: parse Prefetch (.pf) files. PECmd.exe -f FILE | -d DIR [--csv OUTDIR] [--csvf NAME] [-q]',
    usage: 'PECmd.exe -f <file.pf> | -d <directory> [--csv <output folder>] [--csvf <file name>] [-q]', delay: 900,
    fn: function (args, ctx) {
      var o = opts(args, { f: 1, d: 1, csv: 1, csvf: 1, q: 0, k: 1, json: 1, html: 1, vss: 0, mp: 0 });
      var head = banner('PECmd', '1.5.1.0', args.join(' '));
      if (o._bad || (!o.f && !o.d)) return { out: ['PECmd version 1.5.1.0', '', 'Usage: PECmd.exe -f <file.pf> | -d <directory> [--csv <folder>] [--csvf <name>] [-q]', '  -f      File to process', '  -d      Directory to recursively process', '  --csv   Folder to save CSV output to (a _Timeline.csv of every run time is written too)', '  --csvf  File name for the CSV output (default: <timestamp>_PECmd_Output.csv)', '  -q      Do not dump full details to the console', '', 'Examples: PECmd.exe -f "F:\\C\\Windows\\Prefetch\\CMD.EXE-0BD30981.pf"', '          PECmd.exe -d "F:\\C\\Windows\\Prefetch" --csv "' + C + 'work\\ez" -q'], code: o._bad ? 1 : 0 };
      if (o.json || o.html) return { err: 'JSON and HTML output are not available in this lab. Use --csv.', code: 1 };
      if (noWrite(ctx, o)) return noWrite(ctx, o);
      var data = load(ctx, 'pecmd.csv'), list = [];
      if (o.f) {
        var p = lowerPath(ctx, o.f);
        if (!ctx.exists(o.f)) return { out: head.concat(['File \'' + ctx.resolve(o.f) + '\' not found. Exiting']), code: 1 };
        var nm = p.split('\\').pop();
        list = data.rows.filter(function (r) { return r.SourceFilename.split('\\').pop().toLowerCase() === nm; });
        if (!/\.pf$/.test(nm) || !list.length) return { out: head.concat(['Error processing \'' + ctx.resolve(o.f) + '\': not a prefetch file (bad signature)']), code: 1 };
      } else {
        var d = lowerPath(ctx, o.d);
        if (!ctx.exists(o.d)) return { out: head.concat(['Directory \'' + ctx.resolve(o.d) + '\' not found. Exiting']), code: 1 };
        if (d !== 'f:\\c\\windows\\prefetch' && d.indexOf('f:\\c\\windows\\prefetch') !== 0 && 'f:\\c\\windows\\prefetch'.indexOf(d) !== 0) return { out: head.concat(['Looking for prefetch files in ' + ctx.resolve(o.d), '', 'Found 0 Prefetch files']) };
        list = data.rows.slice();
        head = head.concat(['Looking for prefetch files in ' + ctx.resolve(o.d), '', 'Found ' + list.length + ' Prefetch files', '']);
      }
      var out = head.slice();
      list.forEach(function (r) {
        out.push('Processing ' + r.SourceFilename.replace(/^C:/, 'F:\\C'));
        if (!o.q) { out.push(''); out = out.concat(pfDetail(r)); }
        out.push('', '---------- Processed ' + r.SourceFilename.replace(/^C:/, 'F:\\C') + ' in 0.0' + (12 + (r.Size % 70)) + ' seconds ----------', '');
      });
      if (o.d) out.push('Processed ' + list.length + ' out of ' + list.length + ' files in 1.3214 seconds', '');
      if (o.csv) {
        var rows = list.map(function (r) { var x = {}; data.cols.forEach(function (k) { x[k] = r[k]; }); x.SourceFilename = r.SourceFilename.replace(/^C:/, 'F:\\C'); return x; });
        var tl = [];
        list.forEach(function (r) { ['LastRun', 'PreviousRun0', 'PreviousRun1', 'PreviousRun2', 'PreviousRun3', 'PreviousRun4', 'PreviousRun5', 'PreviousRun6'].forEach(function (k) { if (r[k]) tl.push({ RunTime: r[k], ExecutableName: '\\VOLUME{01dad3b6f2c9a8e0-8a2e41f7}\\' + (r.FilesLoaded.split(', ').filter(function (f) { return f.split('\\').pop() === r.ExecutableName; })[0] || r.ExecutableName).split('}\\').pop() }); }); });
        tl.sort(function (a, b) { return a.RunTime < b.RunTime ? 1 : a.RunTime > b.RunTime ? -1 : 0; });
        var w = csvOut(ctx, o, 'PECmd_Output.csv', toCsv(data.cols, rows), [['Timeline', 'PECmd_Output_Timeline.csv', toCsv(['RunTime', 'ExecutableName'], tl), 'CSV time line output']]);
        if (w.err) return { out: out, err: w.err, code: 1 };
        out = out.concat(w.lines);
      }
      return { out: out };
    }
  };

  function mftDetail(rows) {
    var r = rows[0], id = Number(r.EntryNumber), sq = Number(r.SequenceNumber);
    var hx = function (n) { return '0x' + Number(n).toString(16).toUpperCase(); };
    var key = ('00000000' + id.toString(16).toUpperCase()).slice(-8) + '-' + ('00000000' + sq.toString(16).toUpperCase()).slice(-8);
    var out = ['Dumping details for file record with key ' + key, '', 'Entry-seq #: ' + hx(id) + '-' + hx(sq) + ', Offset: ' + hx(id * 1024) + ', Flags: InUse' + (r.IsDirectory === 'True' ? ', IsDirectory' : '') + ', Base Record entry-seq: 0x0-0x0', 'Reference count: ' + hx(r.ReferenceCount), '',
      '**** STANDARD INFO ****', '  Created On:         ' + r.Created0x10, '  Modified On:        ' + r.LastModified0x10, '  Record Modified On: ' + r.LastRecordChange0x10, '  Last Accessed On:   ' + r.LastAccess0x10, '',
      '**** FILE NAME ****', '  Parent entry-seq #: ' + hx(r.ParentEntryNumber) + '-' + hx(r.ParentSequenceNumber), '  Name: ' + r.FileName, '  Created On:         ' + r.Created0x30, '  Modified On:        ' + r.LastModified0x30, '  Record Modified On: ' + r.LastModified0x30, '  Last Accessed On:   ' + r.Created0x30, ''];
    if (r.IsDirectory !== 'True') out.push('**** DATA ****', '  Size: ' + n3(r.FileSize) + ' bytes, Resident: ' + (Number(r.FileSize) < 700 ? 'True' : 'False'), '');
    rows.slice(1).forEach(function (a) { out.push('**** DATA: ' + a.FileName.split(':').pop() + ' ****', '  Size: ' + a.FileSize + ' bytes, Resident: True', '  Contents: ' + a.ZoneIdContents, ''); });
    return out;
  }
  var MFTECMD = {
    summary: 'Eric Zimmerman MFTECmd: parse $MFT. MFTECmd.exe -f \'F:\\C\\$MFT\' [--csv OUTDIR] [--csvf NAME] [--de ENTRY]',
    usage: 'MFTECmd.exe -f <$MFT> [--csv <output folder>] [--csvf <file name>] [--de <entry number>]', delay: 1800,
    fn: function (args, ctx) {
      var o = opts(args, { f: 1, csv: 1, csvf: 1, de: 1, body: 1, json: 1, bdl: 1 });
      var head = banner('MFTECmd', '1.2.2.1', args.join(' '));
      if (o._bad || !o.f) return { out: ['MFTECmd version 1.2.2.1', '', 'Usage: MFTECmd.exe -f <file> [--csv <folder>] [--csvf <name>] [--de <entry>]', '  -f      File to process ($MFT, $J, $LogFile, $Boot). Put a path containing $ in single quotes.', '  --csv   Folder to save CSV output to', '  --csvf  File name for the CSV output (default: <timestamp>_MFTECmd_$MFT_Output.csv)', '  --de    Dump full details for one entry number (decimal or 0x hex)', '', 'Example: MFTECmd.exe -f \'F:\\C\\$MFT\' --csv "' + C + 'work\\ez" --csvf mft.csv'], code: o._bad ? 1 : 0 };
      if (o.body || o.json || o.bdl) return { err: 'Bodyfile and JSON output are not available in this lab. Use --csv.', code: 1 };
      if (noWrite(ctx, o)) return noWrite(ctx, o);
      if (!ctx.exists(o.f)) return { out: head.concat(['File \'' + ctx.resolve(o.f) + '\' not found. Exiting']), code: 1 };
      var p = lowerPath(ctx, o.f);
      if (p !== 'f:\\c\\$mft') return { out: head.concat(['Unable to determine file type for \'' + ctx.resolve(o.f) + '\'. Supported: $MFT, $J, $LogFile, $Boot. In this lab, parse F:\\C\\$MFT.']), code: 1 };
      var data = load(ctx, 'mft.csv');
      var out = head.concat(['File type: Mft', '']);
      if (o.de != null) {
        var n = /^0x/i.test(o.de) ? parseInt(o.de, 16) : parseInt(o.de, 10);
        var rows = data.rows.filter(function (r) { return Number(r.EntryNumber) === n; });
        if (!rows.length) return { out: out.concat(['Entry ' + o.de + ' is not in use or was not found in this $MFT.']), code: 1 };
        rows.sort(function (a, b) { return (a.IsAds === 'True') - (b.IsAds === 'True'); });
        return { out: out.concat(mftDetail(rows)) };
      }
      out.push('Processed \'' + ctx.resolve(o.f) + '\' in 2.0417 seconds', '', ctx.resolve(o.f) + ': FILE records found: ' + n3(data.rows.filter(function (r) { return r.IsAds !== 'True'; }).length) + ' (Free records: 0) File size: 583 KB', '  (This $MFT was trimmed to the records around the incident to keep the lab fast.)', '');
      if (!o.csv) { out.push('No --csv folder given: nothing was written. Add --csv <folder> to save the parsed records, or --de <entry> to view one record.'); return { out: out }; }
      var w = csvOut(ctx, o, 'MFTECmd_$MFT_Output.csv', toCsv(data.cols, data.rows));
      if (w.err) return { out: out, err: w.err, code: 1 };
      return { out: out.concat(w.lines) };
    }
  };

  var AMCACHE = {
    summary: 'Eric Zimmerman AmcacheParser: parse Amcache.hve. AmcacheParser.exe -f FILE --csv OUTDIR [--csvf NAME] [-i]',
    usage: 'AmcacheParser.exe -f <Amcache.hve> --csv <output folder> [--csvf <file name>] [-i]', delay: 1200,
    fn: function (args, ctx) {
      var o = opts(args, { f: 1, csv: 1, csvf: 1, i: 0, nl: 0 });
      var head = banner('AmcacheParser', '1.5.1.0', args.join(' '));
      if (o._bad || !o.f) return { out: ['AmcacheParser version 1.5.1.0', '', 'Usage: AmcacheParser.exe -f <Amcache.hve> --csv <folder> [--csvf <name>] [-i]', '  -f      Amcache.hve file to parse (transaction logs next to it are replayed automatically)', '  --csv   Folder to save CSV output to (required)', '  --csvf  File name for the unassociated file entries CSV', '  -i      Include file entries that are associated with program entries', '', 'Example: AmcacheParser.exe -f "F:\\C\\Windows\\AppCompat\\Programs\\Amcache.hve" --csv "' + C + 'work\\ez" -i'], code: o._bad ? 1 : 0 };
      if (!ctx.exists(o.f)) return { out: head.concat(['File \'' + ctx.resolve(o.f) + '\' not found. Exiting']), code: 1 };
      if (lowerPath(ctx, o.f).split('\\').pop() !== 'amcache.hve') return { out: head.concat(['\'' + ctx.resolve(o.f) + '\' is not an Amcache hive (regf signature not found).']), code: 1 };
      if (!o.csv) return { out: head.concat(['--csv is required. Exiting']), code: 1 };
      if (noWrite(ctx, o)) return noWrite(ctx, o);
      var data = load(ctx, 'amcache.csv');
      var out = head.concat(['Processing hive \'' + ctx.resolve(o.f) + '\'', '', 'Hive is dirty: replaying transaction logs Amcache.hve.LOG1, Amcache.hve.LOG2', '\'' + ctx.resolve(o.f) + '\' is in new format!', '', 'Total file entries found: ' + data.rows.length, 'Found 0 program entries (program inventory was not collected for this lab)', 'Found ' + data.rows.length + ' unassociated file entries', '', 'Results saved to: ' + ctx.resolve(o.csv), '']);
      var w = csvOut(ctx, o, 'Amcache_UnassociatedFileEntries.csv', toCsv(data.cols, data.rows));
      if (w.err) return { out: out, err: w.err, code: 1 };
      return { out: out.concat(w.lines) };
    }
  };

  var LOGS = { 'security.evtx': 'Security.evtx', 'system.evtx': 'System.evtx', 'microsoft-windows-sysmon%4operational.evtx': 'Microsoft-Windows-Sysmon%4Operational.evtx' };
  var EVTX = {
    summary: 'Eric Zimmerman EvtxECmd: parse .evtx logs with maps. EvtxECmd.exe -f FILE | -d DIR --csv OUTDIR [--csvf NAME] [--inc IDS]',
    usage: 'EvtxECmd.exe -f <file.evtx> | -d <directory> --csv <output folder> [--csvf <file name>] [--inc <ids>] [--exc <ids>]', delay: 1500,
    fn: function (args, ctx) {
      var o = opts(args, { f: 1, d: 1, csv: 1, csvf: 1, inc: 1, exc: 1, json: 1, xml: 1, maps: 1 });
      var head = banner('EvtxECmd', '1.5.0.0', args.join(' '));
      if (o._bad || (!o.f && !o.d)) return { out: ['EvtxECmd version 1.5.0.0', '', 'Usage: EvtxECmd.exe -f <file.evtx> | -d <directory> --csv <folder> [--csvf <name>] [--inc <ids>] [--exc <ids>]', '  -f      Event log file to process', '  -d      Directory of event logs to process', '  --csv   Folder to save CSV output to', '  --csvf  File name for the CSV output (default: <timestamp>_EvtxECmd_Output.csv)', '  --inc   Only include these event IDs (comma separated)', '  --exc   Exclude these event IDs (comma separated)', '', 'Example: EvtxECmd.exe -d "F:\\C\\Windows\\System32\\winevt\\Logs" --csv "' + C + 'work\\ez" --csvf evtx.csv'], code: o._bad ? 1 : 0 };
      if (o.json || o.xml) return { err: 'JSON and XML output are not available in this lab. Use --csv.', code: 1 };
      if (noWrite(ctx, o)) return noWrite(ctx, o);
      var target = o.f || o.d;
      if (!ctx.exists(target)) return { out: head.concat([(o.f ? 'File' : 'Directory') + ' \'' + ctx.resolve(target) + '\' not found. Exiting']), code: 1 };
      var data = load(ctx, 'evtx.csv'), files = [];
      var logDir = 'f:\\c\\windows\\system32\\winevt\\logs';
      if (o.f) {
        var p = lowerPath(ctx, o.f), nm = p.split('\\').pop();
        if (!/\.evtx$/.test(nm)) return { out: head.concat(['\'' + ctx.resolve(o.f) + '\' is not an event log (ElfFile signature not found).']), code: 1 };
        if (LOGS[nm]) files = [LOGS[nm]];
      } else {
        var d = lowerPath(ctx, o.d);
        if (d === logDir || logDir.indexOf(d + '\\') === 0 || d === 'f:') files = ['Microsoft-Windows-Sysmon%4Operational.evtx', 'Security.evtx', 'System.evtx'];
      }
      var inc = o.inc ? String(o.inc).split(',').map(function (x) { return x.trim(); }) : null;
      var exc = o.exc ? String(o.exc).split(',').map(function (x) { return x.trim(); }) : null;
      var out = head.concat(['Maps loaded: 448', '']);
      if (o.d) out.push('Looking for event log files in \'' + ctx.resolve(o.d) + '\'', '');
      var kept = [];
      files.forEach(function (f) {
        var rows = data.rows.filter(function (r) { return r.SourceFile.split('\\').pop() === f; });
        var times = rows.map(function (r) { return r.TimeCreated; }).sort();
        var incl = rows.filter(function (r) { return (!inc || inc.indexOf(r.EventId) >= 0) && (!exc || exc.indexOf(r.EventId) < 0); });
        var counts = {};
        rows.forEach(function (r) { counts[r.EventId] = (counts[r.EventId] || 0) + 1; });
        out.push('Processing \'F:\\C\\Windows\\System32\\winevt\\Logs\\' + f + '\'...', 'Chunk count: ' + Math.max(1, Math.ceil(rows.length / 6)) + ', Iterating records...', '', 'Event log details', 'Flags: None', 'Chunk count: ' + Math.max(1, Math.ceil(rows.length / 6)), 'Earliest timestamp: ' + (times[0] || ''), 'Latest timestamp:   ' + (times[times.length - 1] || ''), 'Total event log records found: ' + n3(rows.length), '', 'Records included: ' + n3(incl.length) + ' Errors: 0 Events dropped: ' + (rows.length - incl.length), '', 'Metrics (including dropped events)', 'Event ID\tCount');
        Object.keys(counts).sort(function (a, b) { return Number(a) - Number(b); }).forEach(function (k) { out.push(k + '\t' + counts[k]); });
        out.push('');
        kept = kept.concat(incl);
      });
      if (o.d && !files.length) out.push('Found 0 event log files. In this container the logs are under F:\\C\\Windows\\System32\\winevt\\Logs.');
      if (o.d && files.length) out.push('Processed ' + files.length + ' files in 2.6643 seconds', '');
      if (!o.csv) { out.push('No --csv folder given: nothing was written.'); return { out: out }; }
      kept.sort(function (a, b) { return a.SourceFile < b.SourceFile ? -1 : a.SourceFile > b.SourceFile ? 1 : a.TimeCreated < b.TimeCreated ? -1 : 1; });
      var w = csvOut(ctx, o, 'EvtxECmd_Output.csv', toCsv(data.cols, kept));
      if (w.err) return { out: out, err: w.err, code: 1 };
      return { out: out.concat(w.lines) };
    }
  };

  var STRINGS = {
    summary: 'Sysinternals Strings: print the readable strings in a binary file. strings.exe [-n MIN] [-nobanner] FILE',
    usage: 'strings.exe [-accepteula] [-nobanner] [-n <min length>] <file>', delay: 400,
    fn: function (args, ctx) {
      var o = opts(args, { n: 1, nobanner: 0, accepteula: 0, a: 0, u: 0, o: 0 });
      if (!o._.length) return { out: ['usage: strings [-a] [-n length] [-o] [-u] [-nobanner] <file or directory>'], code: 1 };
      var p = o._[0];
      var w = ctx.sh.fs.walk(ctx.sh.resolve(p), true);
      if (w.err || w.node.type !== 'f') return { err: 'No files matching ' + ctx.resolve(p) + ' found.', code: 1 };
      var min = Number(o.n) || 3;
      var list = w.node.strings ? w.node.strings.slice() : String(ctx.readRaw(p) || '').split(/\r?\n/);
      list = list.filter(function (s) { return s.length >= min; });
      var out = o.nobanner ? [] : ['', 'Strings v2.54 - Search for ANSI and Unicode strings in binary images.', 'Copyright (C) 1999-2021 Mark Russinovich', 'Sysinternals', ''];
      return { out: out.concat(list) };
    }
  };

  var NET = { summary: 'No network on this workstation', fn: function () { return { err: 'This offline forensic workstation has no network connection. Everything you need is in C:\\Cases.', code: 1 }; } };

  var fs = {};
  fs['C:\\Users\\analyst\\'] = { mtime: '2027-04-07 19:20' };
  fs['C:\\Users\\analyst\\Documents\\ez-cheatsheet.txt'] = { lines: [
    'Eric Zimmerman tools (Kestrel SOC quick reference)', '',
    'PECmd.exe -f <file.pf>                       one prefetch file, full details',
    'PECmd.exe -d <Prefetch dir> --csv <out> -q   every .pf to CSV (+ a _Timeline.csv of all run times)',
    'MFTECmd.exe -f \'F:\\C\\$MFT\' --csv <out>     every MFT record to CSV (single quotes: the path has a $)',
    'MFTECmd.exe -f \'F:\\C\\$MFT\' --de <entry>    one record: $STANDARD_INFORMATION and $FILE_NAME times',
    'AmcacheParser.exe -f <Amcache.hve> --csv <out> -i',
    'EvtxECmd.exe -d <winevt\\Logs dir> --csv <out> [--inc 4624,4698]', '',
    'Add --csvf <name.csv> to choose the output file name instead of a timestamp prefix.',
    'All EZ tool times are UTC.', '',
    'Read a CSV:   Import-Csv .\\work\\ez\\pecmd.csv | Where-Object { $_.ExecutableName -like \'*SPEC*\' } | Format-List',
    'Count rows:   (Import-Csv .\\work\\ez\\mft.csv | Where-Object { $_.Copied -eq \'True\' }).Count',
    'Group:        Import-Csv .\\work\\ez\\mft.csv | Group-Object ParentPath | Sort-Object Count -Descending | Select-Object -First 10 Name, Count'] };
  fs[CACHE] = { hidden: true };
  [['pecmd.csv', 'w13-vol--pecmd'], ['mft.csv', 'w13-vol--mft'], ['amcache.csv', 'w13-vol--amcache'], ['evtx.csv', 'w13-vol--evtx']].forEach(function (b) { fs[CACHE + b[0]] = { blob: b[1], hidden: true, readonly: true, mtime: '2027-04-07 09:02' }; });
  fs['C:\\Cases\\'] = {};
  fs[C] = { mtime: '2027-04-07 19:20' };
  fs[C + 'README.txt'] = { mtime: '2027-04-07 19:20', lines: [
    'Case KST-IR-2027-0406-01  KST-ENG-WS-012 (anovak, 10.10.30.42) and KST-FS-01',
    'Offline forensic workstation KST-IT-WS-014. Evidence is read-only.', '',
    'F:\\                item 02, the KAPE triage container (KST-ENG-WS-012_triage.vhdx), mounted read-only',
    '                   KAPE keeps the source drive letter as a folder, so C:\\ on the host is F:\\C\\ here.',
    'evidence\\item01    memory image (Tuesday)',
    'evidence\\item02    the KAPE container file itself',
    'evidence\\item04    kx.exe collected from KST-FS-01 C:\\Windows\\Temp (2027-04-07 15:30 UTC) and its collection record',
    'work\\              your working folder (writable). Write EZ tool CSV output to work\\ez.', '',
    'Tools: C:\\Tools\\EZ (PECmd, MFTECmd, AmcacheParser, EvtxECmd) and C:\\Tools\\Sysinternals (strings).',
    'Run them by name, for example: PECmd.exe -d F:\\C\\Windows\\Prefetch --csv .\\work\\ez -q', '',
    'Notes on this container: the $MFT was trimmed to the records around the incident, and only the',
    'Security, System and Sysmon event logs were kept, so the lab runs fast. Everything else is as KAPE collected it.',
    'All EZ tool output is UTC. This workstation shows file times in CDT (UTC-5).'] };
  fs[C + 'evidence\\'] = { mtime: '2027-04-07 15:40' };
  fs[C + 'evidence\\item01\\KST-ENG-WS-012_mem.raw'] = { size: 34359738368, readonly: true, mtime: '2027-04-06 16:52:14', birth: '2027-04-06 16:47:02', sha256: '13ec4a170bdec25a4de3f739729a3e70e16fa0bfc4ec1d9b693b9957bbca0ee1', fileType: 'data' };
  fs[C + 'evidence\\item02\\KST-ENG-WS-012_triage.vhdx'] = { size: 2914516992, readonly: true, mtime: '2027-04-06 17:31:40', birth: '2027-04-06 17:10:05', sha256: 'a41c7e9f2b05d836e1f4a9c2b7d05e38f6a1c4e9b2d7f0a3c5e8b1d4f7a0c2e6', sha1: '02747f67e8ae6f976cbfb85c8043f26154c84f34', fileType: 'Microsoft Disk Image eXtended, by .NET DiscUtils' };
  fs[C + 'evidence\\item04\\'] = { mtime: '2027-04-07 15:40' };
  fs[C + 'evidence\\item04\\kx.exe'] = { size: 2207744, readonly: true, mtime: '2027-04-06 16:36:02', birth: '2027-04-07 15:30:12', sha256: KX, fileType: 'PE32+ executable (console) x86-64, for MS Windows', strings: [
    '!This program cannot be run in DOS mode.', '.text', '`.rdata', '@.data', '.pdata', '@.reloc', 'KERNEL32.dll', 'ADVAPI32.dll', 'bcrypt.dll', 'RstrtMgr.DLL', 'CryptAcquireContextW', 'BCryptGenRandom', 'FindFirstFileExW', 'FindNextFileW', 'MoveFileExW', 'RmStartSession', 'RmGetList', 'GetLogicalDriveStringsW',
    '--encrypt', '--path', '--threads', '--no-net', 'Global\\KxL-7f3a91', 'vssadmin.exe delete shadows /all /quiet', 'bcdedit /set {default} recoveryenabled No', 'wbadmin delete catalog -quiet',
    '.kxl', 'KXL_RESTORE.txt', 'YOUR FILES ARE ENCRYPTED BY KXL.', 'Your network was breached and your files were copied before encryption.', 'Do not rename .kxl files and do not try third-party recovery tools.', 'Contact us within 72 hours: kxl-support.test/chat/', 'Your ID: %s',
    'C:\\Windows\\', 'C:\\Program Files\\', 'C:\\ProgramData\\Microsoft\\', '$Recycle.Bin', 'System Volume Information', '.exe', '.dll', '.sys', '.lnk', 'NTUSER.DAT', 'Kestrel', 'D:\\Shares', 'RSDS', 'C:\\build\\kx\\x64\\Release\\kx.pdb'] };
  fs[C + 'evidence\\item04\\item04-collection.txt'] = { readonly: true, mtime: '2027-04-07 15:40:05', lines: [
    'Evidence item 04  Case KST-IR-2027-0406-01',
    'Description:  kx.exe, 2,207,744 bytes, from KST-FS-01 C:\\Windows\\Temp\\kx.exe (written over the C$ share 2027-04-06 16:36:02 UTC)',
    'Collected:    2027-04-07 15:30:12 UTC by Marcus Chen via EDR live response session LR-5544 (file get), before KxSvc was deleted',
    'Method:       EDR file retrieval, password-protected archive, extracted on KST-IT-WS-014',
    'Write blocker: N/A (live logical collection)',
    'SHA-256 at collection: ' + KX,
    'Storage:      SOC evidence share, read-only copy mounted here'] };
  fs[C + 'work\\'] = { mtime: '2027-04-07 19:20' };
  fs['C:\\Tools\\EZ\\PECmd.exe'] = { size: 3912704, fileType: 'PE32+ executable (console) x86-64 Mono/.Net assembly, for MS Windows' };
  fs['C:\\Tools\\EZ\\MFTECmd.exe'] = { size: 4157952, fileType: 'PE32+ executable (console) x86-64 Mono/.Net assembly, for MS Windows' };
  fs['C:\\Tools\\EZ\\AmcacheParser.exe'] = { size: 3604480, fileType: 'PE32+ executable (console) x86-64 Mono/.Net assembly, for MS Windows' };
  fs['C:\\Tools\\EZ\\EvtxECmd\\EvtxECmd.exe'] = { size: 5011456, fileType: 'PE32+ executable (console) x86-64 Mono/.Net assembly, for MS Windows' };
  ['Security_4624.map', 'Security_4625.map', 'Security_4672.map', 'Security_4698.map', 'Security_4779.map', 'System_7045.map', 'Sysmon_1.map', 'Sysmon_2.map', 'Sysmon_3.map', 'Sysmon_11.map'].forEach(function (m) { fs['C:\\Tools\\EZ\\EvtxECmd\\Maps\\Microsoft-Windows-' + m.replace('.map', '') + '.map'] = { lines: ['Author: Kestrel SOC (lab copy)', 'Description: ' + m.replace('.map', '') + ' field mapping into PayloadData1-6', 'EventId: ' + m.replace(/\D/g, '')] }; });
  fs['C:\\Tools\\Sysinternals\\strings.exe'] = { size: 371856, fileType: 'PE32+ executable (console) x86-64, for MS Windows' };
  fs['F:\\'] = { readonly: true, mtime: '2027-04-06 17:31' };
  fs['F:\\C\\$MFT'] = { size: 597196, readonly: true, hidden: true, binary: true, fileType: 'data', mtime: '2027-04-06 17:10:12' };
  fs['F:\\C\\$Extend\\$UsnJrnl%3A$J'] = { size: 33554432, readonly: true, hidden: true, binary: true, fileType: 'data', mtime: '2027-04-06 17:10:14' };
  fs['F:\\C\\$LogFile'] = { size: 67108864, readonly: true, hidden: true, binary: true, fileType: 'data', mtime: '2027-04-06 17:10:13' };
  PF.forEach(function (p) { fs['F:\\C\\Windows\\Prefetch\\' + p[0]] = { size: p[1], readonly: true, birth: p[2], mtime: p[3], binary: true, fileType: 'MS Windows 10+ Prefetch (MAM compressed)' }; });
  fs['F:\\C\\Windows\\AppCompat\\Programs\\Amcache.hve'] = { size: 3145728, readonly: true, binary: true, fileType: 'MS Windows registry file, NT/2000 or above', mtime: '2027-04-06 16:04:13' };
  fs['F:\\C\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1'] = { size: 262144, readonly: true, binary: true, fileType: 'data', mtime: '2027-04-06 16:04:13' };
  fs['F:\\C\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2'] = { size: 0, readonly: true, binary: true, fileType: 'empty', mtime: '2026-08-14 16:40:02' };
  [['Security.evtx', 20975616], ['System.evtx', 4194304], ['Microsoft-Windows-Sysmon%4Operational.evtx', 134217728]].forEach(function (l) { fs['F:\\C\\Windows\\System32\\winevt\\Logs\\' + l[0]] = { size: l[1], readonly: true, binary: true, fileType: 'MS Windows Vista Event Log', mtime: '2027-04-06 16:45:30' }; });
  ['SAM', 'SECURITY', 'SOFTWARE', 'SYSTEM'].forEach(function (h) { fs['F:\\C\\Windows\\System32\\config\\' + h] = { size: h === 'SOFTWARE' ? 98566144 : h === 'SYSTEM' ? 18874368 : 65536, readonly: true, binary: true, fileType: 'MS Windows registry file, NT/2000 or above', mtime: '2027-04-06 16:40:00' }; });
  fs['F:\\C\\Windows\\System32\\Tasks\\IntelGfxUpdate'] = { readonly: true, mtime: '2027-04-05 14:05:10', birth: '2027-04-05 14:05:10', lines: ['<?xml version="1.0" encoding="UTF-16"?>', '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">', '  <RegistrationInfo><Author>KESTREL\\anovak</Author><URI>\\IntelGfxUpdate</URI></RegistrationInfo>', '  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>', '  <Principals><Principal id="Author"><UserId>KESTREL\\anovak</UserId><LogonType>InteractiveToken</LogonType></Principal></Principals>', '  <Actions Context="Author"><Exec><Command>C:\\Windows\\System32\\rundll32.exe</Command><Arguments>C:\\ProgramData\\IntelGfx\\gfxsvc.dll,Start</Arguments></Exec></Actions>', '</Task>'] };
  fs['F:\\C\\Users\\anovak\\NTUSER.DAT'] = { size: 3407872, readonly: true, binary: true, hidden: true, fileType: 'MS Windows registry file, NT/2000 or above', mtime: '2027-04-06 16:40:00' };
  fs['F:\\C\\Users\\anovak\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat'] = { size: 1835008, readonly: true, binary: true, hidden: true, fileType: 'MS Windows registry file, NT/2000 or above', mtime: '2027-04-06 16:40:00' };
  fs['F:\\C\\Users\\anovak\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\SpecViewer_Setup.zip.lnk'] = { size: 1312, readonly: true, binary: true, fileType: 'MS Windows shortcut', mtime: '2027-04-05 14:03:20', strings: ['C:\\Users\\anovak\\Downloads\\SpecViewer_Setup.zip', 'kst-eng-ws-012'] };

  SOC_TOOLS.registerData('terminal', 'w13-ez', {
    title: 'Eric Zimmerman tools: KST-ENG-WS-012 triage (Week 13)',
    flavor: 'powershell', hostname: 'KST-IT-WS-014', domain: 'KESTREL', user: 'analyst', now: '2027-04-07 19:30:00', utcOffset: -300, tzName: 'CDT',
    brief: '<p>Case KST-IR-2027-0406-01. You are on the offline forensic workstation <strong>KST-IT-WS-014</strong>. The KAPE triage container from KST-ENG-WS-012 is mounted read-only as <code>F:\\</code> (its C: drive is <code>F:\\C</code>). Parse the raw artifacts with the Eric Zimmerman tools into <code>work\\ez</code>, then read the CSVs with <code>Import-Csv</code>. Start with <code>cd C:\\Cases\\KST-IR-2027-0406-01</code> and <code>Get-Content README.txt</code>.</p>',
    motd: ['PowerShell 7.4.6', 'KST-IT-WS-014  offline forensic workstation (no network)  Kestrel SOC', 'F:\\ is the KAPE container KST-ENG-WS-012_triage.vhdx (read-only). Tools: C:\\Tools\\EZ, C:\\Tools\\Sysinternals.'],
    hints: [
      { cmd: 'cd C:\\Cases\\KST-IR-2027-0406-01', note: 'The case folder' },
      { cmd: 'Get-ChildItem F:\\C\\Windows\\Prefetch | Select-Object -First 10', note: 'Raw Prefetch files in the container' },
      { cmd: 'PECmd.exe -d F:\\C\\Windows\\Prefetch --csv .\\work\\ez --csvf pecmd.csv -q', note: 'Parse every Prefetch file' },
      { cmd: 'MFTECmd.exe -f \'F:\\C\\$MFT\' --csv .\\work\\ez --csvf mft.csv', note: 'Parse the $MFT' },
      { cmd: 'AmcacheParser.exe -f F:\\C\\Windows\\AppCompat\\Programs\\Amcache.hve --csv .\\work\\ez --csvf amcache.csv -i', note: 'Parse Amcache' },
      { cmd: 'EvtxECmd.exe -d F:\\C\\Windows\\System32\\winevt\\Logs --csv .\\work\\ez --csvf evtx.csv', note: 'Parse the event logs' },
      { cmd: 'Get-Content C:\\Users\\analyst\\Documents\\ez-cheatsheet.txt', note: 'Tool and Import-Csv examples' }
    ],
    defaults: { owner: 'BUILTIN\\Administrators', mtime: '2027-04-06 18:00' },
    writable: ['C:\\Users\\analyst', C + 'work'],
    programs: {
      PECmd: PECMD, MFTECmd: MFTECMD, AmcacheParser: AMCACHE, EvtxECmd: EVTX, strings: STRINGS,
      curl: NET, wget: NET, 'Invoke-WebRequest': NET, iwr: NET
    },
    fs: fs
  });
})();
