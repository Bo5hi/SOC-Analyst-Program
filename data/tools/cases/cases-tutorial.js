SOC_TOOLS.registerData('cases', 'cases-tutorial', {
  title: 'Tutorial: alert to case',
  now: '2027-01-11T16:50:00Z',
  intro: 'Monday 11 January 2027, 10:50 CST (16:50 UTC). Three alerts are waiting. One is a DocuSign lookalike reported by HR, one is a second report of the same email, and one is an antivirus test. Case #4 shows what a case looks like while Tier 2 works it.',
  guideTitle: 'Tutorial walkthrough',
  assignees: ['You', 'mchen', 'dwhitfield', 'jsmith'],
  guide: [
    { text: 'Open Alerts and read ALR-1005.', check: 'alerts' },
    { text: 'Create a case from ALR-1005 with the Phishing template. The alert\'s observables and time come with it.', check: 'case_from_alert' },
    { text: 'Merge ALR-1006, a second report of the same email, into your new case. Read how many observables were already there.', check: 'merged' },
    { text: 'ALR-1003 is the approved antivirus test from change CHG-2207: ignore it.', check: 'ignored' },
    { text: 'In your case, open Observables: kestre1-mfg.example is also in case #3. Click #3 to see why, then come back.', check: 'opened' },
    { text: 'Add mlopez@kestrelmfg.example (the third recipient) as a mail observable. Then add kestre1-mfg[.]example as a domain again and watch it merge instead of duplicating.', check: 'dedupe' },
    { text: 'Flag the sender, domain and URL as IOCs. Leave Sighted off for the URL: the proxy shows no Kestrel host visited it.', check: 'flags' },
    { text: 'Assign the case to yourself, write a log on the first task with what you checked, and mark it completed.', check: 'task_done' },
    { text: 'Add timeline events for delivery (16:31 UTC) and the report (16:40 UTC).', check: 'timeline' },
    { text: 'Resolve the case (True positive, No impact) with a summary, then open the Report view.', check: 'report' }
  ],
  cases: [
    {
      id: 3, title: 'Brand watch: lookalike domain kestre1-mfg.example registered', severity: 1, tlp: 'AMBER', pap: 'AMBER', status: 'Resolved', assignee: 'mchen', tags: ['brand-monitoring', 'lookalike'],
      created: '2027-01-09T19:30:00Z', template: '',
      description: 'Brand monitoring flagged a newly registered domain that imitates kestrelmfg.example: kestre1-mfg.example (the digit 1 in place of the letter l).',
      resolution: { status: 'Other', impact: 'No impact', summary: 'Added kestre1-mfg.example to the proxy and DNS watchlist. No Kestrel traffic to it as of closure. Reopen or link if the domain appears in mail.', at: '2027-01-09T20:10:00Z' },
      tasks: [{ group: 'Triage', title: 'Check WHOIS, DNS and Kestrel traffic for the domain', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-01-09T20:05:00Z', by: 'mchen', text: 'Registered 2027-01-09. MX record present, so it can send mail. No proxy or DNS hits from Kestrel hosts.' }] }],
      observables: [{ type: 'domain', value: 'kestre1-mfg.example', ioc: true, sighted: false, tags: ['lookalike'], desc: 'Imitates kestrelmfg.example' }],
      timeline: [{ id: 'e1', at: '2027-01-09T19:28:00Z', title: 'Brand monitoring alert for kestre1-mfg.example', source: 'Brand monitoring', tactic: 'Resource Development', technique: 'T1583.001' }],
      alerts: [],
      history: [{ at: '2027-01-09T20:10:00Z', by: 'mchen', text: 'Resolved as Other (No impact)' }]
    },
    {
      id: 4, title: 'Malware: Invoice_88412.docm launched encoded PowerShell on KST-FIN-WS-014 (KST-1002)', severity: 3, tlp: 'AMBER', pap: 'AMBER', status: 'In progress', assignee: 'mchen', tags: ['malware', 'phishing', 'finance'],
      created: '2027-01-11T15:05:00Z', template: 'Malware',
      description: 'Detection source: EDR alert KST-1002\nHost and user: KST-FIN-WS-014, dlang (Finance)\nFile, path and hash: Invoice_88412.docm from email; C:\\Users\\dlang\\AppData\\Local\\Temp\\upd.dll\nParent process and command line: WINWORD.EXE -> powershell.exe -nop -w hidden -enc ...\nSummary: Macro document from a first-time sender ran a download cradle to 198.51.100.201. Host isolated at 15:09 UTC.',
      tasks: [
        { group: 'Triage', title: 'Confirm the detection and collect the file hash and path', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-01-11T15:12:00Z', by: 'mchen', text: 'Process tree confirms WINWORD.EXE spawned hidden PowerShell. Decoded command downloads from https://198.51.100.201/a. upd.dll written 2 seconds later.' }] },
        { group: 'Triage', title: 'Enrich the hash, domains and IPs', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-01-11T15:20:00Z', by: 'mchen', text: '198.51.100.201 first seen in the environment today. vendor-payments.example is in an MFG-ISAC report from 8 January.' }] },
        { group: 'Scope', title: 'Search EDR for the hash and C2 indicators on other hosts', status: 'In progress', assignee: 'mchen', logs: [] },
        { group: 'Contain', title: 'Isolate affected hosts (servers need approval)', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-01-11T15:09:00Z', by: 'mchen', text: 'KST-FIN-WS-014 isolated through EDR.' }] },
        { group: 'Contain', title: 'Block hashes and C2 at EDR, proxy and firewall', status: 'Waiting', assignee: '', logs: [] },
        { group: 'Close', title: 'Lessons learned and detection improvements', status: 'Waiting', assignee: '', logs: [] }
      ],
      observables: [
        { type: 'hostname', value: 'KST-FIN-WS-014', ioc: false, sighted: true, tags: ['victim'], desc: 'Finance workstation' },
        { type: 'mail', value: 'dlang@kestrelmfg.example', ioc: false, sighted: true, tags: ['victim'], desc: 'Recipient who opened the document' },
        { type: 'mail', value: 'billing@vendor-payments.example', ioc: true, sighted: true, tags: ['sender'], desc: 'First-time sender' },
        { type: 'ip', value: '198.51.100.201', ioc: true, sighted: true, tags: ['c2'], desc: 'Download server' },
        { type: 'url', value: 'https://198.51.100.201/a', ioc: true, sighted: true, tags: ['c2'], desc: 'Decoded download cradle' },
        { type: 'filename', value: 'Invoice_88412.docm', ioc: false, sighted: true, tags: [], desc: 'Lure attachment' },
        { type: 'filename', value: 'upd.dll', ioc: false, sighted: true, tags: [], desc: 'Written to Temp' }
      ],
      timeline: [
        { id: 'e1', at: '2027-01-11T14:58:00Z', title: 'Invoice_88412.docm delivered to dlang', source: 'Email gateway', tactic: 'Initial Access', technique: 'T1566.001' },
        { id: 'e2', at: '2027-01-11T15:02:00Z', title: 'WINWORD.EXE launched encoded PowerShell', source: 'EDR', tactic: 'Execution', technique: 'T1059.001' },
        { id: 'e3', at: '2027-01-11T15:02:00Z', title: 'powershell.exe connected to 198.51.100.201:443; upd.dll written', source: 'EDR', tactic: 'Command and Control', technique: 'T1105' },
        { id: 'e4', at: '2027-01-11T15:09:00Z', title: 'Host isolated', source: 'EDR', tactic: 'Response action', technique: '' }
      ],
      alerts: ['KST-1002'],
      history: [{ at: '2027-01-11T15:05:00Z', by: 'mchen', text: 'Case created from template Malware' }]
    }
  ],
  alerts: [
    { id: 'KST-1002', status: 'Imported', caseId: 4, source: 'EDR', type: 'malware', date: '2027-01-11T15:02:00Z', severity: 3, title: 'Office application spawned encoded PowerShell', description: 'Parent WINWORD.EXE "Invoice_88412.docm", child powershell.exe -nop -w hidden -enc ..., network to 198.51.100.201:443, upd.dll written to Temp.', observables: [{ type: 'hostname', value: 'KST-FIN-WS-014' }, { type: 'ip', value: '198.51.100.201', ioc: true }] },
    { id: 'ALR-1005', source: 'Phishing report mailbox', type: 'user-reported phishing', date: '2027-01-11T16:40:00Z', severity: 2, title: 'User-reported phishing: Please review and sign: 2027 Benefits Enrollment',
      description: 'Reporter: aparker (HR). Recipients: aparker, jtaylor and mlopez in HR.\nFrom: "DocuSign" <no-reply@kestre1-mfg.example>\nSPF fail, DKIM none, DMARC fail. Delivered 16:31 UTC.\nLink: hxxps://kestre1-mfg[.]example/sign/login.php\nProxy: no Kestrel host has visited kestre1-mfg.example.',
      observables: [
        { type: 'mail', value: 'no-reply@kestre1-mfg.example', desc: 'Sender' },
        { type: 'domain', value: 'kestre1-mfg.example', desc: 'Lookalike of kestrelmfg.example' },
        { type: 'url', value: 'https://kestre1-mfg.example/sign/login.php', desc: 'Credential page' },
        { type: 'mail-subject', value: 'Please review and sign: 2027 Benefits Enrollment' },
        { type: 'mail', value: 'aparker@kestrelmfg.example', tags: ['recipient', 'reporter'] }
      ] },
    { id: 'ALR-1006', source: 'Phishing report mailbox', type: 'user-reported phishing', date: '2027-01-11T16:47:00Z', severity: 2, title: 'User-reported phishing: Please review and sign: 2027 Benefits Enrollment',
      description: 'Reporter: jtaylor (HR). Same message as ALR-1005, reported from jtaylor\'s mailbox.\nFrom: "DocuSign" <no-reply@kestre1-mfg.example>\nLink: hxxps://kestre1-mfg[.]example/sign/login.php',
      observables: [
        { type: 'mail', value: 'no-reply@kestre1-mfg.example', desc: 'Sender' },
        { type: 'domain', value: 'kestre1-mfg.example' },
        { type: 'url', value: 'https://kestre1-mfg.example/sign/login.php' },
        { type: 'mail-subject', value: 'Please review and sign: 2027 Benefits Enrollment' },
        { type: 'mail', value: 'jtaylor@kestrelmfg.example', tags: ['recipient', 'reporter'] }
      ] },
    { id: 'ALR-1003', source: 'Antivirus', type: 'malware', date: '2027-01-11T15:30:00Z', severity: 2, title: 'EICAR test file detected and quarantined on KST-IT-WS-002',
      description: 'Detection: EICAR-Test-File (not a virus). Path C:\\Users\\jsmith\\Downloads\\eicar.com.txt. Action: quarantined.\nChange calendar: CHG-2207 "Quarterly AV detection test on IT workstations", approved, 15:00 to 16:00 UTC today, owner jsmith.',
      observables: [{ type: 'hostname', value: 'KST-IT-WS-002' }, { type: 'hash', value: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', desc: 'EICAR test file' }] }
  ]
});
