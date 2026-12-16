(function () {
  var A = 'C:\\Cases\\KST-IR-2027-0315-01\\', B = 'C:\\Cases\\KST-IR-2027-0401-02\\';
  var csv = function (rows) { return rows.map(function (r) { return r.map(function (v) { v = String(v); return /[",]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }).join(','); }).join('\r\n') + '\r\n'; };
  var H = {
    e01: { sha256: 'fe376d68e357df542cf2fa2aede03eb49bf345cc9e74802b68668816399453b8', sha1: '627c021a46790e07102de26b1966e38ff5e00a56', md5: 'f00030ed01ae299459632194748a2e55' },
    data: { sha1: '1dc22b16f9c90d4ea8cd28e14354d588aab4c71f', md5: '3433a24fcfc257c44affe1150ad04472' },
    mem58: { sha256: '815f82f5b3ac99ea86992ddc8440108c3fdea5cae850fd237411f18b51407cf0', sha1: '25e2d46b1bac1334e56237dac38fcb81dda8422e', md5: 'ba774e4a318b2d86f830d25b2883e2e9' },
    vhd58: { sha256: 'df89a88f07964985ea57e094f079d00fb068045bb5aa34741ad13e1e0414974c', sha1: '39c9f56a530bbfb76589a5555ab1d1e009606908', md5: '8cfa872e28c125884492ba3fdae5d698' },
    mem11: { sha256: '7f075abe955390b9f18379847275b70ee06f24e6d7b198e931003e8768a2df48', sha1: 'c18393402cad8623a9fd816e02ae1e305487f77d', md5: 'adc2b17f2cb0b175952bfe74ee155888' },
    vhd11: { sha256: '91c48aa0b4a5b5655391107ec8a1b490a0a8ecd112ba3e9360e6975baa629d97', sha1: '8eacd03589b2aa739abb85c6b234cb3cdf44c201', md5: 'bff3f1b51622dd78e42445f4a8ac6804' }
  };
  var fs = {};
  fs['C:\\Users\\analyst\\'] = { mtime: '2027-04-05 13:20' };
  fs['C:\\Users\\analyst\\Documents\\evidence-checks.txt'] = { lines: [
    'Evidence checks (Kestrel SOC quick reference)', '',
    'Get-FileHash <file>                      SHA-256 (the default)',
    'Get-FileHash <file> -Algorithm SHA1      also MD5, SHA384, SHA512',
    'certutil -hashfile <file> SHA256         the same check with a built-in Windows tool',
    'Import-Csv .\\custody\\transfer-log.csv | Format-Table -AutoSize', '',
    'A transfer log reads like a relay: whoever receives an item in one row releases it in the next row for that item.',
    'An E01 image has two kinds of hash: the hash of the ACQUIRED DATA (FTK Imager prints it in the .E01.txt summary)',
    'and the hash of the .E01 CONTAINER FILE (what Get-FileHash computes). They are never equal. Compare like with like.'] };
  fs['C:\\Cases\\'] = { mtime: '2027-04-05 06:00' };
  fs['C:\\Cases\\README.txt'] = { lines: [
    'KST-IT-WS-014 offline forensic workstation. Evidence copies are read-only.', '',
    'KST-IR-2027-0315-01   case #36  KST-LT-0458 (kfoster, Plant 1)  PDFConvertPro infostealer, host rebuilt 2027-03-31',
    'KST-IR-2027-0401-02   case #38  KST-LT-0311 (tvance, Plant 1)   remote_help.exe, legal hold LH-2027-004', '',
    'Each case has evidence\\itemNN, custody\\ (form and transfer log) and verify\\ (nightly integrity job output).',
    'Locker L-2 badge log and this morning\'s inventory are in C:\\Cases\\locker.'] };

  fs[A] = { mtime: '2027-04-05 06:00' };
  fs[A + 'evidence\\item01\\KST-LT-0458_mem.raw'] = { size: 17179869184, readonly: true, mtime: '2027-03-15 19:02:40', sha256: H.mem58.sha256, sha1: H.mem58.sha1, md5: H.mem58.md5, fileType: 'data' };
  fs[A + 'evidence\\item02\\KST-LT-0458_triage.vhdx'] = { size: 2187329536, readonly: true, mtime: '2027-03-15 19:40:11', sha256: H.vhd58.sha256, sha1: H.vhd58.sha1, md5: H.vhd58.md5, fileType: 'Microsoft Disk Image eXtended, by .NET DiscUtils' };
  fs[A + 'evidence\\item03\\KST-LT-0458_disk.E01'] = { size: 98412231680, readonly: true, mtime: '2027-03-30 18:51:02', sha256: H.e01.sha256, sha1: H.e01.sha1, md5: H.e01.md5, fileType: 'EWF/Expert Witness/EnCase image file format' };
  fs[A + 'evidence\\item03\\KST-LT-0458_disk.E01.txt'] = { readonly: true, mtime: '2027-03-30 18:51:05', lines: [
    'Created By AccessData(R) FTK(R) Imager 4.7.1.2', '',
    'Case Information: ', 'Acquired using: ADI4.7.1.2', 'Case Number: KST-IR-2027-0315-01', 'Evidence Number: 03', 'Unique Description: 256 GB NVMe SSD from KST-LT-0458, S/N 5A2C1190876', 'Examiner: Jordan Smith', 'Notes: Imaged through hardware write blocker WB-2 before the rebuild.', '',
    '--------------------------------------------------------------', '',
    'Information for C:\\Cases\\KST-IR-2027-0315-01\\evidence\\item03\\KST-LT-0458_disk:', '',
    'Physical Evidentiary Item (Source) Information:', '[Device Info]', ' Source Type: Physical', '[Drive Geometry]', ' Bytes per Sector: 512', ' Sector Count: 500,118,192', '[Physical Drive Information]', ' Drive Interface Type: USB (write blocker WB-2)', '',
    '[Computed Hashes]', ' MD5 checksum:    ' + H.data.md5, ' SHA1 checksum:   ' + H.data.sha1, '',
    'Image Information:', ' Acquisition started:   Tue Mar 30 12:02:14 2027', ' Acquisition finished:  Tue Mar 30 13:49:58 2027', ' Segment list:', '  C:\\Cases\\KST-IR-2027-0315-01\\evidence\\item03\\KST-LT-0458_disk.E01', '',
    'Image Verification Results:', ' Verification started:  Tue Mar 30 13:50:03 2027', ' Verification finished: Tue Mar 30 13:51:01 2027', ' MD5 checksum:    ' + H.data.md5 + ' : verified', ' SHA1 checksum:   ' + H.data.sha1 + ' : verified'] };
  fs[A + 'custody\\custody-form.csv'] = { readonly: true, mtime: '2027-03-30 19:05', content: csv([
    ['Item', 'Description', 'Collected', 'Method', 'WriteBlocker', 'AcquisitionDataHash', 'ContainerSHA256AtAcquisition'],
    ['01', 'Memory image KST-LT-0458_mem.raw, 17,179,869,184 bytes', '2027-03-15 19:02 UTC, Marcus Chen, EDR live response LR-5310', 'WinPmem via EDR', 'N/A (live memory)', 'N/A (raw file; data hash = file hash)', H.mem58.sha256],
    ['02', 'KAPE triage container KST-LT-0458_triage.vhdx', '2027-03-15 19:40 UTC, Marcus Chen, EDR live response LR-5310', 'KAPE KapeTriage, VHDX', 'N/A (live logical collection)', 'N/A', H.vhd58.sha256],
    ['03', '256 GB NVMe SSD, S/N 5A2C1190876; image KST-LT-0458_disk.E01', '2027-03-30 17:02 UTC, Jordan Smith, SOC lab bench 2', 'FTK Imager 4.7.1.2, E01, verify on', 'Hardware, WB-2', 'MD5 ' + H.data.md5 + ' / SHA1 ' + H.data.sha1 + ' (FTK, of the acquired data)', H.e01.sha256]]) };
  fs[A + 'custody\\transfer-log.csv'] = { readonly: true, mtime: '2027-03-31 15:10', content: csv([
    ['Row', 'DateTime', 'Items', 'ReleasedBy', 'ReceivedBy', 'Purpose'],
    ['1', '2027-03-15 20:05 UTC', '01, 02', 'Marcus Chen (signed)', 'Dana Whitfield (signed)', 'Store in SOC evidence locker L-2'],
    ['2', '2027-03-30 16:50 UTC', 'SSD (03)', 'Dana Whitfield (signed)', 'Jordan Smith (signed)', 'Imaging on bench 2'],
    ['3', '2027-03-30 19:05 UTC', '03 and its E01 image', 'Jordan Smith (signed)', 'Dana Whitfield (signed)', 'Store in locker L-2'],
    ['4', '2027-03-31 15:10 UTC', 'Laptop chassis (no SSD)', 'Dana Whitfield (signed)', 'Jordan Smith (signed)', 'Rebuild with new SSD and return to user']]) };
  fs[A + 'verify\\integrity-job-2027-04-05.log'] = { readonly: true, mtime: '2027-04-05 11:05', lines: [
    '2027-04-05 06:00:02 CDT  Nightly evidence integrity job v1.3 (EvidenceVerify.ps1)  case KST-IR-2027-0315-01',
    '2027-04-05 06:00:02 CDT  Rule: compute a hash of each evidence file and compare it with the custody form.',
    '2027-04-05 06:00:02 CDT  Algorithm: SHA256 when the form has a container SHA-256 only; SHA1 when the form lists a SHA1 value.',
    '2027-04-05 06:02:51 CDT  item01 KST-LT-0458_mem.raw         SHA256 ' + H.mem58.sha256 + '  expected ' + H.mem58.sha256 + '  OK',
    '2027-04-05 06:03:40 CDT  item02 KST-LT-0458_triage.vhdx     SHA256 ' + H.vhd58.sha256 + '  expected ' + H.vhd58.sha256 + '  OK',
    '2027-04-05 06:59:12 CDT  item03 KST-LT-0458_disk.E01        SHA1   ' + H.e01.sha1 + '  expected ' + H.data.sha1 + '  MISMATCH',
    '2027-04-05 06:59:12 CDT  1 mismatch. Alert raised to the SOC queue.'] };

  fs[B] = { mtime: '2027-04-05 06:00' };
  fs[B + 'evidence\\item01\\KST-LT-0311_mem.raw'] = { size: 17179869184, readonly: true, mtime: '2027-04-01 15:02:18', sha256: H.mem11.sha256, sha1: H.mem11.sha1, md5: H.mem11.md5, fileType: 'data' };
  fs[B + 'evidence\\item02\\KST-LT-0311_triage.vhdx'] = { size: 2451046400, readonly: true, mtime: '2027-04-01 15:31:47', sha256: H.vhd11.sha256, sha1: H.vhd11.sha1, md5: H.vhd11.md5, fileType: 'Microsoft Disk Image eXtended, by .NET DiscUtils' };
  fs[B + 'custody\\custody-form.csv'] = { readonly: true, mtime: '2027-04-02 19:12', content: csv([
    ['Item', 'Description', 'Collected', 'Method', 'WriteBlocker', 'AcquisitionDataHash', 'ContainerSHA256AtAcquisition'],
    ['01', 'Memory image KST-LT-0311_mem.raw on encrypted USB drive EV-USB-07, evidence bag A1187', '2027-04-01 15:00 UTC, Marcus Chen, EDR live response LR-5502', 'WinPmem via EDR', 'N/A (live memory)', 'N/A (raw file; data hash = file hash)', H.mem11.sha256],
    ['02', 'KAPE triage container KST-LT-0311_triage.vhdx', '2027-04-01 15:30 UTC, Marcus Chen, EDR live response LR-5502', 'KAPE KapeTriage, VHDX', 'N/A (live logical collection)', 'N/A', H.vhd11.sha256],
    ['03', 'Laptop KST-LT-0311 with 256 GB SSD, S/N 9D1F2203317, powered off, evidence bag A1188. SSD imaging booked for bench 2 on 2027-04-06. Legal hold LH-2027-004.', '2027-04-01 16:05 UTC, Plant 1 IT (dnoble) to Marcus Chen', 'Physical seizure', 'Required for imaging', 'Not yet imaged', 'Not yet imaged']]) };
  fs[B + 'custody\\transfer-log.csv'] = { readonly: true, mtime: '2027-04-02 19:12', content: csv([
    ['Row', 'DateTime', 'Items', 'ReleasedBy', 'ReceivedBy', 'Purpose'],
    ['1', '2027-04-01 16:05 UTC', '03', 'Daniel Noble, Plant 1 IT (signed)', 'Marcus Chen (signed)', 'Seizure of laptop from Plant 1'],
    ['2', '2027-04-01 16:20 UTC', '01, 02, 03', 'Marcus Chen (signed)', 'Dana Whitfield (signed)', 'Store in SOC evidence locker L-2'],
    ['3', '2027-04-02 19:10 UTC', '01', 'Dana Whitfield (signed)', 'Marcus Chen (signed)', 'Memory analysis on KST-IT-WS-014']]) };
  fs[B + 'verify\\integrity-job-2027-04-05.log'] = { readonly: true, mtime: '2027-04-05 11:05', lines: [
    '2027-04-05 06:00:02 CDT  Nightly evidence integrity job v1.3 (EvidenceVerify.ps1)  case KST-IR-2027-0401-02',
    '2027-04-05 06:01:58 CDT  item01 KST-LT-0311_mem.raw         SHA256 ' + H.mem11.sha256 + '  expected ' + H.mem11.sha256 + '  OK',
    '2027-04-05 06:02:44 CDT  item02 KST-LT-0311_triage.vhdx     SHA256 ' + H.vhd11.sha256 + '  expected ' + H.vhd11.sha256 + '  OK',
    '2027-04-05 06:02:44 CDT  item03 not imaged; skipped',
    '2027-04-05 06:02:44 CDT  0 mismatches.'] };
  fs['C:\\Cases\\locker\\L-2-badge-log.csv'] = { readonly: true, mtime: '2027-04-05 08:10', content: csv([
    ['TimeUTC', 'Door', 'Badge', 'Name', 'Result'],
    ['2027-03-30 16:48:51', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted'],
    ['2027-03-30 19:04:12', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted'],
    ['2027-03-31 15:08:40', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted'],
    ['2027-04-01 16:18:22', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted'],
    ['2027-04-02 19:08:57', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted'],
    ['2027-04-02 22:46:31', 'Locker L-2', '40236', 'Marcus Chen', 'Granted'],
    ['2027-04-03 14:12:09', 'Locker L-2', '40411', 'Jordan Smith', 'Denied'],
    ['2027-04-05 12:40:15', 'Locker L-2', '40117', 'Dana Whitfield', 'Granted']]) };
  fs['C:\\Cases\\locker\\L-2-inventory-2027-04-05.txt'] = { readonly: true, mtime: '2027-04-05 12:55', lines: [
    'Locker L-2 inventory, Monday 2027-04-05 07:40 CDT, Dana Whitfield', '',
    'KST-IR-2027-0315-01  items 01, 02 (USB EV-USB-04, bag A1121, seal intact); item 03 SSD and E01 on EV-HDD-02 (bag A1166, seal intact)',
    'KST-IR-2027-0401-02  item 01 (EV-USB-07, bag A1187, seal intact); item 02 (EV-USB-08, bag A1186, seal intact); item 03 laptop (bag A1188, seal intact, powered off)', '',
    'Note: 0401-02 item 01 is back in the locker, but the transfer log has no return entry after row 3.'] };
  fs['C:\\Windows\\System32\\'] = {};

  var NET = { summary: 'No network on this workstation', fn: function () { return { err: 'This offline forensic workstation has no network connection.', code: 1 }; } };
  SOC_TOOLS.registerData('terminal', 'w13-evidence', {
    title: 'Evidence checks on KST-IT-WS-014 (Week 13 Monday)',
    flavor: 'powershell', hostname: 'KST-IT-WS-014', domain: 'KESTREL', user: 'analyst', now: '2027-04-05 13:30:00', utcOffset: -300, tzName: 'CDT',
    brief: '<p>Monday 2027-04-05. Two evidence tickets are in the queue: a failed nightly integrity check for case KST-IR-2027-0315-01 and a locker checkout with no return for case KST-IR-2027-0401-02. The evidence copies, custody records, job logs and the locker records are under <code>C:\\Cases</code>. Read <code>C:\\Cases\\README.txt</code> first. Hash the evidence yourself before you decide anything.</p>',
    motd: ['PowerShell 7.4.6', 'KST-IT-WS-014  offline forensic workstation (no network)  Kestrel SOC'],
    hints: [
      { cmd: 'Get-Content C:\\Cases\\README.txt', note: 'What is here' },
      { cmd: 'cd C:\\Cases\\KST-IR-2027-0315-01', note: 'Case with the failed integrity check' },
      { cmd: 'Get-Content .\\verify\\integrity-job-2027-04-05.log', note: 'What the job compared' },
      { cmd: 'Import-Csv .\\custody\\custody-form.csv | Format-List', note: 'What was recorded at acquisition' },
      { cmd: 'Get-ChildItem -Recurse -File .\\evidence | Get-FileHash', note: 'Hash every evidence file' },
      { cmd: 'Import-Csv C:\\Cases\\locker\\L-2-badge-log.csv | Format-Table', note: 'Who opened the locker' }
    ],
    defaults: { owner: 'BUILTIN\\Administrators', mtime: '2027-04-01 18:00' },
    writable: ['C:\\Users\\analyst'],
    programs: { curl: NET, wget: NET, 'Invoke-WebRequest': NET, iwr: NET },
    fs: fs
  });
})();
