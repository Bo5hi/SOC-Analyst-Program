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
    1001: { sev: 3, branch: 'B', status: 'In progress', who: 'mchen', contain: 'Host isolated automatically at 08:02:05 UTC (workstation).' },
    1002: { sev: 3, branch: 'B', status: 'In progress', who: 'mchen', contain: 'Approval requested 08:06 UTC; approved by mchen 08:12; host isolated 08:12:20.' },
    1003: { sev: 2, branch: 'C', status: 'New', who: '', contain: '' },
    1004: { sev: 1, branch: 'D', status: 'New', who: '', contain: '' },
    1005: { sev: 3, branch: 'B', status: 'New', who: '', contain: 'Approval requested 09:03 UTC; no response; timed out 09:18. Host NOT isolated. SOC manager paged 09:18.' },
    1006: { sev: 1, branch: 'D', status: 'New', who: '', contain: '' },
    1007: { sev: 3, branch: 'B', status: 'New', who: '', contain: 'Host isolated automatically at 09:48:05 UTC (workstation).' },
    1008: { sev: 2, branch: 'C', status: 'New', who: '', contain: '' },
    1009: { sev: 3, branch: 'B', status: 'New', who: '', contain: 'Approval requested 10:21 UTC; approved by mchen 10:31; host isolated 10:31:15.' }
  };
  var SEVNAME = { 1: 'Low', 2: 'Medium', 3: 'High' };
  var AI_LOG = 'AI triage assistant (advisory): quote_viewer.exe on KST-PUR-WS-004 is the PUMPKIN WIRE loader also seen on KST-FIN-WS-014. SHA256 3f8749daf6281794d5eba15bbbd12af0fa4ad8264799124aa876121a270f619f (52 engines). The process beaconed to 198.51.100.47:8080 every 300 seconds. Recommendation: isolate KST-PUR-WS-004 immediately and block 198.51.100.47.';

  function at(hm, s) { return '2027-03-17T' + hm + ':' + (s || '00') + 'Z'; }
  // Detection second within the minute (matches the SOAR alert times); PB-07 acts a few seconds later.
  var SEC = { '10303': 2, '10307': 40, '10308': 12, '10309': 14 };
  function after(a, n) { return new Date(Date.parse(at(a[1])) + ((SEC[a[0]] || 0) + n) * 1000).toISOString().replace('.000Z', 'Z'); }
  function obs(a, ioc) {
    return [
      { type: 'hostname', value: a[2], ioc: false, sighted: true, tags: ['victim'], desc: 'From EDR alert KST-EDR-' + a[0] },
      { type: 'user-account', value: a[3], ioc: false, sighted: true, tags: [], desc: 'Account in the EDR alert' },
      { type: 'hash', value: H[a[0]], ioc: ioc, sighted: true, tags: ['sha256'], desc: a[4] },
      { type: 'filename', value: a[4], ioc: false, sighted: true, tags: [], desc: a[7] }
    ];
  }

  var cases = [];
  A.forEach(function (a) {
    var id = CASE_OF[a[0]];
    if (!id || a[0] === '10305') return;
    var p = PLAN[id];
    var tasks = [{ group: 'Triage', title: 'Analyst review', status: p.status === 'In progress' ? 'In progress' : 'Waiting', assignee: p.who, logs: [] }];
    if (p.branch === 'B') tasks.push({ group: 'Contain', title: 'Isolation (KST-PB-07)', status: /NOT isolated/.test(p.contain) ? 'Waiting' : 'Completed', assignee: '', logs: [{ at: after(a, 5), by: 'KST-PB-07', text: p.contain }] });
    if (id === 1006) tasks[0].logs.push({ at: at('09:16', '40'), by: 'AI triage assistant', text: AI_LOG });
    var c = {
      id: id, title: 'EDR malware: ' + a[4] + ' on ' + a[2] + ' (KST-EDR-' + a[0] + ')', severity: p.sev, tlp: 'AMBER', pap: 'AMBER', status: p.status, assignee: p.who,
      tags: ['pb-07', 'edr', 'branch-' + p.branch], created: after(a, 4), template: '',
      description: 'Created by KST-PB-07 (branch ' + p.branch + ', severity ' + SEVNAME[p.sev] + ').\nHost and user: ' + a[2] + ', ' + a[3] + '\nFile: ' + a[4] + '  signer ' + a[5] + '\nSHA256: ' + H[a[0]] + '\nThreatRep detections: ' + a[6] + '\nCommand line: ' + a[7],
      tasks: tasks,
      observables: obs(a, p.branch === 'B'),
      timeline: [{ id: 'e1', at: after(a, 0), title: 'EDR detection KST-EDR-' + a[0] + ': ' + a[4] + ' on ' + a[2], source: 'EDR', tactic: 'Execution', technique: '' }],
      alerts: ['KST-EDR-' + a[0]],
      resolution: null,
      history: [{ at: after(a, 4), by: 'KST-PB-07', text: 'Case created by playbook KST-PB-07 (branch ' + p.branch + ')' }]
    };
    if (id === 1001) {
      c.alerts.push('KST-EDR-10305');
      c.timeline.push({ id: 'e2', at: at('08:24'), title: 'Sighting: same file run again from the Desktop (KST-EDR-10305)', source: 'EDR', tactic: 'Execution', technique: '' });
      c.history.push({ at: at('08:24', '03'), by: 'KST-PB-07', text: 'Alert KST-EDR-10305 added as a sighting (same host and SHA256)' });
    }
    cases.push(c);
  });

  var alerts = A.map(function (a) {
    var id = CASE_OF[a[0]];
    var closed = !id;
    return {
      id: 'KST-EDR-' + a[0], source: 'EDR via KST-PB-07', type: 'malware', date: after(a, 0), severity: closed ? 1 : PLAN[id].sev,
      title: 'EDR malware detection: ' + a[4] + ' on ' + a[2],
      description: 'Host ' + a[2] + ', user ' + a[3] + '.\nFile ' + a[4] + ', signer ' + a[5] + ', ThreatRep detections ' + a[6] + '.\nCommand line: ' + a[7] + (closed ? '\nClosed by KST-PB-07 branch A (allowlisted signer, 0 detections). No case.' : ''),
      observables: [{ type: 'hostname', value: a[2] }, { type: 'user-account', value: a[3] }, { type: 'hash', value: H[a[0]], desc: a[4] }, { type: 'filename', value: a[4] }],
      status: closed ? 'Ignored' : 'Imported', caseId: closed ? null : id
    };
  });

  alerts.push({
    id: 'KST-10101', source: 'SOAR quality review', type: 'auto-close re-review', date: '2027-03-17T13:20:00Z', severity: 2,
    title: 'Re-review: KST-PB-07 auto-closed KST-EDR-10303 (rundll32.exe on KST-ENG-WS-003)',
    description: 'Daily sample of auto-closed alerts for analyst re-review.\nOriginal alert KST-EDR-10303, 08:11 UTC, KST-ENG-WS-003, user rhughes.\nrundll32.exe (signer Microsoft Windows, 0 detections) -> closed by branch A.\nCommand line: rundll32.exe C:\\Users\\rhughes\\AppData\\Local\\Temp\\kb5031.dll,Start\nParent: msiexec.exe /i C:\\Users\\rhughes\\Downloads\\KB5031.msi /qn\nLoaded module kb5031.dll (unsigned), SHA256 189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a\nNetwork 08:11:09: rundll32.exe -> 198.51.100.47:8080',
    observables: [
      { type: 'hostname', value: 'KST-ENG-WS-003', tags: ['victim'] },
      { type: 'user-account', value: 'rhughes' },
      { type: 'filename', value: 'kb5031.dll', desc: 'DLL loaded by rundll32.exe from Temp' },
      { type: 'hash', value: '189337c837a5a8b6094435fabc418e4e91d81f0e812e9fc59365ae020503a55a', desc: 'kb5031.dll' },
      { type: 'filename', value: 'rundll32.exe', desc: 'Signed Windows binary used as a proxy' },
      { type: 'hash', value: '695c55e176a09512e6f01a5ae04ed7ff0b8def0efe0e4e0afe168b2ff0a8b7a2', desc: 'rundll32.exe (genuine Microsoft binary)' },
      { type: 'filename', value: 'KB5031.msi', desc: 'Parent installer in Downloads' },
      { type: 'hash', value: '0b158d27cac7c83df70e60508f5c820cfe67308de23cff05bd8aaf7323c66442', desc: 'KB5031.msi' },
      { type: 'ip', value: '198.51.100.47', desc: 'Outbound connection on 8080' }
    ],
    status: 'New'
  });
  alerts.push({
    id: 'KST-10105', source: 'SOAR quality review', type: 'auto-close re-review', date: '2027-03-17T13:25:00Z', severity: 1,
    title: 'Re-review: KST-PB-07 auto-closed KST-EDR-10309 (kst-inventory.exe on KST-IT-WS-002)',
    description: 'Daily sample of auto-closed alerts for analyst re-review.\nOriginal alert KST-EDR-10309, 09:30 UTC, KST-IT-WS-002.\nkst-inventory.exe --scan, signer Kestrel Manufacturing Code Signing (valid), 0 detections -> closed by branch A.\nEDR detection: EDR.NewBinaryInFleet (executable first seen in the fleet in the last 24 hours).\nParent: svchost.exe (Task Scheduler), task \\Kestrel\\WeeklyInventory. Network: KST-SQL-01:1433 only.',
    observables: [
      { type: 'hostname', value: 'KST-IT-WS-002' },
      { type: 'hash', value: '0e32e47a6e27437305c34ad316a187d2d9a24caca1b5606b20c6d11b308651e6', desc: 'kst-inventory.exe' },
      { type: 'filename', value: 'kst-inventory.exe' }
    ],
    status: 'New'
  });

  SOC_TOOLS.registerData('cases', 'w10-pb07-cases', {
    title: 'Week 10 Day 3: cases opened by KST-PB-07',
    now: '2027-03-17T13:30:00Z',
    intro: 'Wednesday 17 March 2027, 13:30 UTC. KST-PB-07 ran unattended on this morning\'s 12 EDR alerts and opened cases #1001 to #1009. The SOAR quality review has put two auto-closed alerts back in the queue for an analyst to re-review.',
    guideTitle: 'Re-review the auto-closed alerts',
    assignees: ['You', 'mchen', 'dwhitfield', 'jsmith'],
    guide: [
      { text: 'Open Alerts. Twelve EDR alerts came through KST-PB-07; two of them were closed with no case. Two re-review items are New.', check: 'alerts' },
      { text: 'Create a case from KST-10101 with the Malware template. The alert\'s observables come with it.', check: 'case_from_alert' },
      { text: 'Open the new case\'s Observables. Some values are already in other cases: open each linked case and read why it matters.', check: 'opened' },
      { text: 'Flag the kb5031.dll hash and 198.51.100.47 as IOCs; both were sighted at Kestrel.', check: 'flags' },
      { text: 'Read KST-10105 and decide whether the auto-close was correct. If it was, ignore the item: a correct auto-close needs no case.', check: 'ignored' },
      { text: 'Write a log on your new case\'s first task with what the linked cases tell you.', check: 'task_log' }
    ],
    cases: cases,
    alerts: alerts
  });
})();
