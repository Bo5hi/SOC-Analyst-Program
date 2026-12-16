(function () {
  var H = {
    '10301': '3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f',
    '10302': '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a',
    '10303': '695c55e176a09512e6f01a5ae04ed7ff0b8def0efe0e4e0afe168b2ff0a8b7a2',
    '10304': 'bdbe72c7ae4dc70f67cc52b90a3cd0c1ab8f146b8321803d9d3eebd6177dac3d',
    '10305': '3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f',
    '10306': 'ee7082326c75e0175fdf68f0927c0b809a5ca7e65d79bf2ebfbcb8d6ae6051c6',
    '10307': '6b26d8d135b613471394ee39527ad7ff0db636dc534215716edcc892c5d02004',
    '10308': '9370fb1bb1b4ac43a845acc75805c55b4a716edb333d78f6d51cb3a19b07b186',
    '10309': '0e32e47a6e27437305c34ad316a187d2d9a24caca1b5606b20c6d11b308651e6',
    '10310': '2efa9071bec4666b77971c3ef571c34bc026216c81dd4cd60f956d7af2f41166',
    '10311': 'f180aa5930fbdce9910776423cfb86d34d814df347113f67b3dc50574dc1223c',
    '10312': 'e8f8204ac44c77f4b13b0ef5feb49194665323e29a6c8bc274ccdc65832e064b'
  };
  var A = [
    ['10301', '08:02', 'KST-FIN-WS-014', 'dlang', 'invoice_0315.pdf.js', '(unsigned)', '52', 'wscript.exe C:\\Users\\dlang\\Downloads\\invoice_0315.pdf.js'],
    ['10302', '08:05', 'KST-FS-01', 'svc_backup', 'svchelper.dll', '(unsigned)', '38', 'rundll32.exe C:\\ProgramData\\svchelper.dll,Start'],
    ['10303', '08:11', 'KST-ENG-WS-003', 'rhughes', 'rundll32.exe', 'Microsoft Windows', '0', 'rundll32.exe C:\\Users\\rhughes\\AppData\\Local\\Temp\\kb5031.dll,Start'],
    ['10304', '08:20', 'KST-LT-0388', 'tgarcia', 'PDFConvertSetup.exe', '(unsigned)', '3', 'PDFConvertSetup.exe /S'],
    ['10305', '08:24', 'KST-FIN-WS-014', 'dlang', 'invoice_0315.pdf.js', '(unsigned)', '52', 'wscript.exe C:\\Users\\dlang\\Desktop\\invoice_0315.pdf.js'],
    ['10306', '08:40', 'KST-HR-WS-002', 'swilson', 'payroll_macro_tool.exe', '(unsigned)', '0', 'payroll_macro_tool.exe'],
    ['10307', '09:02', 'KST-OT-JMP-01', 'adm_jsmith', 'plcscan.exe', '(unsigned)', '17', 'plcscan.exe -r 10.50.10.0/24'],
    ['10308', '09:15', 'KST-PUR-WS-004', 'mreyes', 'quote_viewer.exe', '(unsigned)', 'lookup failed (503)', 'quote_viewer.exe'],
    ['10309', '09:30', 'KST-IT-WS-002', 'jsmith', 'kst-inventory.exe', 'Kestrel Manufacturing Code Signing', '0', 'kst-inventory.exe --scan'],
    ['10310', '09:48', 'KST-LT-0517', 'cmoore', 'chrome_update.exe', '(unsigned)', '12', 'chrome_update.exe'],
    ['10311', '10:05', 'KST-ENG-WS-003', 'rhughes', 'cadviewer_patch.exe', '(unsigned)', '9', 'cadviewer_patch.exe'],
    ['10312', '10:20', 'KST-SQL-01', 'svc_sql', 'sqlhelper.exe', '(unsigned)', '10', 'sqlhelper.exe -install']
  ];
  var CASE_OF = { '10301': 1001, '10305': 1001, '10302': 1002, '10304': 1003, '10306': 1004, '10307': 1005, '10308': 1006, '10310': 1007, '10311': 1008, '10312': 1009 };
  var PLAN = {
    1001: { sev: 'High', branch: 'B', status: 'In progress', who: 'mchen', contain: 'Host isolated automatically at 08:02:05 UTC (workstation).' },
    1002: { sev: 'High', branch: 'B', status: 'In progress', who: 'mchen', contain: 'Approval requested 08:06 UTC; approved by mchen 08:12; host isolated 08:12:20.' },
    1003: { sev: 'Medium', branch: 'C', status: 'New', who: '', contain: '' },
    1004: { sev: 'Low', branch: 'D', status: 'New', who: '', contain: '' },
    1005: { sev: 'High', branch: 'B', status: 'New', who: '', contain: 'Approval requested 09:03 UTC; no response; timed out 09:18. Host NOT isolated. SOC manager paged 09:18.' },
    1006: { sev: 'Low', branch: 'D', status: 'New', who: '', contain: '' },
    1007: { sev: 'High', branch: 'B', status: 'New', who: '', contain: 'Host isolated automatically at 09:48:05 UTC (workstation).' },
    1008: { sev: 'Medium', branch: 'C', status: 'New', who: '', contain: '' },
    1009: { sev: 'High', branch: 'B', status: 'New', who: '', contain: 'Approval requested 10:21 UTC; approved by mchen 10:31; host isolated 10:31:15.' }
  };
  var AI_LOG = 'AI triage assistant (advisory): quote_viewer.exe on KST-PUR-WS-004 is the PUMPKIN WIRE loader also seen on KST-FIN-WS-014. SHA256 3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f (52 engines). The process beaconed to 198.51.100.47:8080 every 300 seconds. Recommendation: isolate KST-PUR-WS-004 immediately and block 198.51.100.47.';
  var SERVERS = { 'KST-FS-01': '10.20.2.20', 'KST-SQL-01': '10.20.2.30', 'KST-OT-JMP-01': '' };
  var UUID = { '10301': '5D1A7C30-2E84-4B19-9F06-A1C3E7B20401', '10302': '8B3F0E52-6A17-4C2D-B9E4-07D5F2A10402', '10303': '1C6E9A04-B3D2-4F58-8A71-E2F0C4D30403', '10304': 'A47D2B18-5C90-4E36-97F2-3B8E1D6C0404', '10305': 'E0B95F23-1A6C-4D87-B4E2-9C3A7F510405', '10306': '3F28C6D1-7B4E-4A05-8E93-D16A2C7B0406', '10307': '96D4A0E7-2C5B-4F81-A3E6-5B9F0C1D0407', '10308': '2A7E5C9B-D04F-4613-B8A2-F7C1E3940408', '10309': 'C51B8F06-9E2A-4D74-A0C3-6D2E8B7F0409', '10310': '7E0C3A92-4B6D-4F15-9D28-A3F5C1E00410', '10311': 'B8F2D4C7-0A3E-4951-86B7-1E4C9D2A0411', '10312': '4D9A6E1F-C82B-47A0-B5D3-8F0E2C6B0412' };

  function at(hm, s) { return '2027-03-17T' + hm + ':' + (s || '00') + 'Z'; }
  var SEC = { '10303': 2, '10307': 40, '10308': 12, '10309': 14 };
  function after(a, n) { return new Date(Date.parse(at(a[1])) + ((SEC[a[0]] || 0) + n) * 1000).toISOString().replace('.000Z', 'Z'); }
  function hostAsset(name, desc) { var srv = Object.prototype.hasOwnProperty.call(SERVERS, name); return { name: name, type: srv ? 'Windows - Server' : 'Windows - Computer', ip: srv ? SERVERS[name] : '', description: desc, tags: ['victim'] }; }
  function userAsset(u) { return { name: u, type: /^svc_/.test(u) ? 'Windows Account - AD - Service' : /^adm_/.test(u) ? 'Windows Account - AD - Admin' : 'Windows Account - AD', description: 'Account in the EDR alert' }; }
  function iocs(a) {
    return [
      { type: 'sha256', value: H[a[0]], description: a[4], tlp: 'amber', tags: ['sha256'] },
      { type: 'filename', value: a[4], description: a[7], tlp: 'amber', tags: [] }
    ];
  }

  var cases = [], activity = [];
  A.forEach(function (a) {
    var id = CASE_OF[a[0]];
    if (!id || a[0] === '10305') return;
    var p = PLAN[id];
    var tasks = [{ title: 'Analyst review', status: p.status === 'In progress' ? 'In progress' : 'To do', assignee: p.who, description: id === 1006 ? 'Task log, ' + at('09:16', '40').replace('T', ' ').replace('Z', ' UTC') + ', AI triage assistant:\n' + AI_LOG : '' }];
    if (p.branch === 'B') tasks.push({ title: 'Isolation (KST-PB-07)', status: /NOT isolated/.test(p.contain) ? 'To do' : 'Done', assignee: '', description: 'Task log, ' + after(a, 5).replace('T', ' ').replace('Z', ' UTC') + ', KST-PB-07:\n' + p.contain });
    var c = {
      id: id, name: 'EDR malware: ' + a[4] + ' on ' + a[2] + ' (KST-EDR-' + a[0] + ')', socId: 'KST-EDR-' + a[0], customer: 'Kestrel Manufacturing',
      owner: p.who, openedBy: 'KST-PB-07', opened: after(a, 4), state: p.status === 'In progress' ? 'In progress' : 'Open', severity: p.sev,
      tags: ['pb-07', 'edr', 'branch-' + p.branch],
      description: 'Created by KST-PB-07 (branch ' + p.branch + ', severity ' + p.sev + ').\nHost and user: ' + a[2] + ', ' + a[3] + '\nFile: ' + a[4] + '  signer ' + a[5] + '\nSHA256: ' + H[a[0]] + '\nThreatRep detections: ' + a[6] + '\nCommand line: ' + a[7],
      iocs: iocs(a),
      assets: [hostAsset(a[2], 'From EDR alert KST-EDR-' + a[0]), userAsset(a[3])],
      events: [{ at: after(a, 0), title: 'EDR detection KST-EDR-' + a[0] + ': ' + a[4] + ' on ' + a[2], source: 'EDR', category: 'Execution', assets: [a[2]], iocs: [H[a[0]]] }],
      tasks: tasks,
      alerts: [+a[0]]
    };
    activity.push({ at: after(a, 4), by: 'KST-PB-07', text: 'Case #' + id + ' created by playbook KST-PB-07 (branch ' + p.branch + ')', cid: id });
    if (id === 1001) {
      c.alerts.push(10305);
      c.events.push({ at: at('08:24'), title: 'Sighting: same file run again from the Desktop (KST-EDR-10305)', source: 'EDR', category: 'Execution', assets: [a[2]], iocs: [H[a[0]]] });
      activity.push({ at: at('08:24', '03'), by: 'KST-PB-07', text: 'Alert KST-EDR-10305 added to case #1001 as a sighting (same host and SHA256)', cid: 1001 });
    }
    cases.push(c);
  });
  activity.sort(function (x, y) { return x.at < y.at ? -1 : x.at > y.at ? 1 : 0; });

  var alerts = A.map(function (a) {
    var id = CASE_OF[a[0]], closed = !id;
    return {
      id: +a[0], uuid: UUID[a[0]], title: 'EDR malware detection: ' + a[4] + ' on ' + a[2], severity: closed ? 'Low' : PLAN[id].sev,
      source: 'EDR via KST-PB-07', sourceRef: 'KST-EDR-' + a[0], sourceTime: after(a, 0), created: after(a, 0), tags: ['edr', 'pb-07'],
      status: closed ? 'Closed' : a[0] === '10305' ? 'Merged' : 'Escalated', owner: 'KST-PB-07', caseId: closed ? null : id,
      resolution: closed ? 'Legitimate' : '', note: closed ? 'Closed by KST-PB-07 branch A (allowlisted signer, 0 detections). No case.' : '',
      description: 'Host ' + a[2] + ', user ' + a[3] + '.\nFile ' + a[4] + ', signer ' + a[5] + ', ThreatRep detections ' + a[6] + '.\nCommand line: ' + a[7] + (closed ? '\nClosed by KST-PB-07 branch A (allowlisted signer, 0 detections). No case.' : ''),
      iocs: iocs(a),
      assets: [hostAsset(a[2], 'From EDR alert KST-EDR-' + a[0]), userAsset(a[3])],
      content: { alert_id: 'KST-EDR-' + a[0], time: after(a, 0), host: a[2], user: a[3], file: a[4], sha256: H[a[0]], signer: a[5], detections: a[6], cmdline: a[7] }
    };
  });

  alerts.push({
    id: 10101, uuid: 'F3A8C1D6-0B7E-4952-A4D3-1C9E6B2F0101', title: 'Re-review: KST-PB-07 auto-closed KST-EDR-10303 (rundll32.exe on KST-ENG-WS-003)', severity: 'Medium',
    source: 'SOAR quality review', sourceRef: 'KST-10101', sourceTime: '2027-03-17T13:20:00Z', created: '2027-03-17T13:20:00Z', tags: ['re-review', 'pb-07'],
    description: 'Daily sample of auto-closed alerts for analyst re-review.\nOriginal alert KST-EDR-10303, 08:11 UTC, KST-ENG-WS-003, user rhughes.\nrundll32.exe (signer Microsoft Windows, 0 detections) -> closed by branch A.\nCommand line: rundll32.exe C:\\Users\\rhughes\\AppData\\Local\\Temp\\kb5031.dll,Start\nParent: msiexec.exe /i C:\\Users\\rhughes\\Downloads\\KB5031.msi /qn\nLoaded module kb5031.dll (unsigned), SHA256 189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\nNetwork 08:11:09: rundll32.exe -> 198.51.100.47:8080',
    iocs: [
      { type: 'filename', value: 'kb5031.dll', description: 'DLL loaded by rundll32.exe from Temp', tlp: 'amber' },
      { type: 'sha256', value: '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a', description: 'kb5031.dll', tlp: 'amber' },
      { type: 'filename', value: 'rundll32.exe', description: 'Signed Windows binary used as a proxy', tlp: 'amber' },
      { type: 'sha256', value: '695c55e176a09512e6f01a5ae04ed7ff0b8def0efe0e4e0afe168b2ff0a8b7a2', description: 'rundll32.exe (genuine Microsoft binary)', tlp: 'amber' },
      { type: 'filename', value: 'KB5031.msi', description: 'Parent installer in Downloads', tlp: 'amber' },
      { type: 'sha256', value: '0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442', description: 'KB5031.msi', tlp: 'amber' },
      { type: 'ip-dst', value: '198.51.100.47', description: 'Outbound connection on 8080', tlp: 'amber' }
    ],
    assets: [
      { name: 'KST-ENG-WS-003', type: 'Windows - Computer', description: 'Host in the re-reviewed alert', tags: ['victim'] },
      { name: 'rhughes', type: 'Windows Account - AD', description: 'User in the re-reviewed alert' }
    ],
    content: { review: 'auto-close re-review', original_alert: 'KST-EDR-10303', original_time: '2027-03-17T08:11:02Z', host: 'KST-ENG-WS-003', user: 'rhughes', process: 'rundll32.exe', signer: 'Microsoft Windows', detections: 0, branch: 'A', cmdline: 'rundll32.exe C:\\Users\\rhughes\\AppData\\Local\\Temp\\kb5031.dll,Start', parent: 'msiexec.exe /i C:\\Users\\rhughes\\Downloads\\KB5031.msi /qn', loaded_module: { name: 'kb5031.dll', signed: false, sha256: '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a' }, network: [{ time: '08:11:09', process: 'rundll32.exe', dest: '198.51.100.47:8080' }] }
  });
  alerts.push({
    id: 10105, uuid: '2B6D9E40-8C1F-4A73-B5E2-7D0A3F9C0105', title: 'Re-review: KST-PB-07 auto-closed KST-EDR-10309 (kst-inventory.exe on KST-IT-WS-002)', severity: 'Low',
    source: 'SOAR quality review', sourceRef: 'KST-10105', sourceTime: '2027-03-17T13:25:00Z', created: '2027-03-17T13:25:00Z', tags: ['re-review', 'pb-07'],
    description: 'Daily sample of auto-closed alerts for analyst re-review.\nOriginal alert KST-EDR-10309, 09:30 UTC, KST-IT-WS-002.\nkst-inventory.exe --scan, signer Kestrel Manufacturing Code Signing (valid), 0 detections -> closed by branch A.\nEDR detection: EDR.NewBinaryInFleet (executable first seen in the fleet in the last 24 hours).\nParent: svchost.exe (Task Scheduler), task \\Kestrel\\WeeklyInventory. Network: KST-SQL-01:1433 only.',
    iocs: [
      { type: 'sha256', value: '0e32e47a6e27437305c34ad316a187d2d9a24caca1b5606b20c6d11b308651e6', description: 'kst-inventory.exe', tlp: 'amber' },
      { type: 'filename', value: 'kst-inventory.exe', description: '', tlp: 'amber' }
    ],
    assets: [{ name: 'KST-IT-WS-002', type: 'Windows - Computer', ip: '10.10.40.12', description: 'Host in the re-reviewed alert' }],
    content: { review: 'auto-close re-review', original_alert: 'KST-EDR-10309', original_time: '2027-03-17T09:30:14Z', host: 'KST-IT-WS-002', process: 'kst-inventory.exe --scan', signer: 'Kestrel Manufacturing Code Signing', signature_valid: true, detections: 0, branch: 'A', edr_detection: 'EDR.NewBinaryInFleet', parent: 'svchost.exe (Task Scheduler)', task: '\\Kestrel\\WeeklyInventory', network: ['KST-SQL-01:1433'] }
  });

  SOC_TOOLS.registerData('ircase', 'w10-pb07', {
    title: 'Week 10 Day 3: cases opened by KST-PB-07',
    intro: 'Wednesday 17 March 2027, 13:30 UTC. KST-PB-07 ran unattended on this morning\'s 12 EDR alerts and opened cases #1001 to #1009. The SOAR quality review has put two auto-closed alerts back in the queue for an analyst to re-review: #10101 (KST-10101) and #10105 (KST-10105). All times are UTC.',
    guideTitle: 'Re-review the auto-closed alerts',
    guide: [
      { text: 'Open Alerts. Twelve EDR alerts came through KST-PB-07: it escalated nine into cases, merged one into an existing case as a sighting and closed two with no case. The two re-review items, #10101 and #10105, are New.', check: 'alerts' },
      { text: 'Open #10101 and use Merge, Merge into a new case, with the Malware infection template. Keep every IOC and asset.', check: 'merge_new' },
      { text: 'In your new case, open the IOC tab and the Assets tab. The Linked cases column (and "Other cases with this IOC" or "Other cases with this asset" when you open a row) shows values that are already in other cases. Open each linked case and read why it matters.', check: 'linked_case' },
      { text: 'Use Switch case to go back to your new case, and write what the linked cases tell you in a note (Notes tab: add a directory, then a note).', check: 'note_saved' },
      { text: 'Read #10105 and decide whether the auto-close was correct. If it was, close the item with Close with note: a correct auto-close needs no case.', check: 'closed_10105' }
    ],
    now: '2027-03-17T13:30:00Z',
    customer: 'Kestrel Manufacturing',
    user: 'You',
    users: ['You', 'mchen', 'dwhitfield', 'jsmith'],
    context: 1001,
    cases: cases,
    activity: activity,
    alerts: alerts
  });
})();
