SOC_TOOLS.registerData('cases', 'w06-invoice', {
  title: 'Week 6: Invoice overdue',
  now: '2027-02-18T16:45:00Z',
  intro: 'Thursday 18 February 2027, 10:45 CST (16:45 UTC). Case #14 was opened at 15:42 UTC from Maria Reyes\'s report of an "Invoice overdue" email from Brightline Steel, and the proxy block for the phishing host went in at 16:40 UTC. Two more reports are in the queue. Kestrel\'s real supplier domain is brightlinesteel.example. Scope the campaign in Kestrel Search (the lab\'s mail trace, proxy and sign-in data), contain it in Identity Admin, and record everything in this case.',
  guideTitle: 'Case checklist (Week 6 Day 4)',
  assignees: ['You', 'mchen', 'dwhitfield', 'jsmith'],
  guide: [
    { text: 'Open case #14, assign it to yourself and start it.', check: 'started' },
    { text: 'On Alerts, decide what to do with ALR-6102 and ALR-6103. Compare each sender domain with the real supplier domain letter by letter before you merge anything.', check: 'merged' },
    { text: 'Work the Phishing tasks while you scope the campaign in Kestrel Search. Log each finding (counts, account names, times in UTC) on the matching task.', check: 'task_log' },
    { text: 'Add the indicators you find (sending IPs, the attacker\'s sign-in IP, the phishing host) as observables with the IOC flag. Mark Sighted only for values that appear in Kestrel\'s own logs.', check: 'flags' },
    { text: 'Add affected accounts as mail observables tagged clicked, submitted or compromised. Check whether any of them appear in earlier cases.', check: 'obs_added' },
    { text: 'Build the timeline in UTC from first delivery to the proxy block at 16:40, with ATT&CK tactics.', check: 'timeline' },
    { text: 'Resolve the case with a summary and open the Report view; it is the backbone of your phishing analysis report.', check: 'report' }
  ],
  cases: [
    {
      id: 12, title: 'Malware: Invoice_88412.docm launched encoded PowerShell on KST-FIN-WS-014 (KST-1002)', severity: 3, tlp: 'AMBER', pap: 'AMBER', status: 'Resolved', assignee: 'mchen', tags: ['malware', 'phishing', 'finance'],
      created: '2027-01-11T15:05:00Z', template: 'Malware',
      description: 'Macro document from billing@vendor-payments.example ran a PowerShell download cradle to 198.51.100.201 on dlang\'s workstation. Host isolated, reimaged and returned on 2027-01-12.',
      resolution: { status: 'True positive', impact: 'With impact', summary: 'One finance workstation infected through a macro document. Contained by isolation within 7 minutes of execution; reimaged. No lateral movement found. Sender domain and download IP blocked.', at: '2027-01-12T21:30:00Z' },
      tasks: [{ group: 'Close', title: 'Lessons learned and detection improvements', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-01-12T21:20:00Z', by: 'mchen', text: 'Macros from internet-sourced documents now blocked by policy for Finance.' }] }],
      observables: [
        { type: 'hostname', value: 'KST-FIN-WS-014', sighted: true, tags: ['victim'] },
        { type: 'mail', value: 'dlang@kestrelmfg.example', sighted: true, tags: ['victim'], desc: 'Opened the document' },
        { type: 'mail', value: 'billing@vendor-payments.example', ioc: true, sighted: true, tags: ['sender'] },
        { type: 'ip', value: '198.51.100.201', ioc: true, sighted: true, tags: ['c2'] }
      ],
      timeline: [{ id: 'e1', at: '2027-01-11T15:02:00Z', title: 'WINWORD.EXE launched encoded PowerShell', source: 'EDR', tactic: 'Execution', technique: 'T1059.001' }],
      alerts: [],
      history: [{ at: '2027-01-12T21:30:00Z', by: 'mchen', text: 'Resolved as True positive (With impact)' }]
    },
    {
      id: 13, title: 'Phishing: DocuSign lookalike kestre1-mfg.example (KST-1005)', severity: 2, tlp: 'AMBER', pap: 'AMBER', status: 'Resolved', assignee: 'You', tags: ['phishing', 'lookalike'],
      created: '2027-01-11T16:52:00Z', template: 'Phishing',
      description: 'Credential phishing to three HR users from a lookalike of Kestrel\'s own domain. Nobody visited the link.',
      resolution: { status: 'True positive', impact: 'No impact', summary: 'Three HR recipients, no clicks, no unusual sign-ins. Message purged and domain blocked.', at: '2027-01-11T18:30:00Z' },
      tasks: [],
      observables: [
        { type: 'mail', value: 'no-reply@kestre1-mfg.example', ioc: true, tags: ['sender'] },
        { type: 'domain', value: 'kestre1-mfg.example', ioc: true, tags: ['lookalike'] },
        { type: 'url', value: 'https://kestre1-mfg.example/sign/login.php', ioc: true }
      ],
      timeline: [], alerts: [], history: []
    },
    {
      id: 14, title: 'Phishing: Invoice overdue: INV-20417 final notice (reported by mreyes)', severity: 2, tlp: 'AMBER', pap: 'AMBER', status: 'New', assignee: '', tags: ['phishing', 'supplier-impersonation'],
      created: '2027-02-18T15:42:10Z', template: 'Phishing',
      description: 'Reported by: Maria Reyes (mreyes, Purchasing) at 15:40 UTC. She says the sign-in page "looked strange after I logged in."\nReceived (UTC): 2027-02-18 14:02:07 (her copy)\nSender and sending IP: billing@brightline-steel.example from 203.0.113.42. Kestrel\'s real supplier is brightlinesteel.example.\nSubject: Invoice overdue: INV-20417 final notice\nLinks and attachments: one link to brightline-invoices.test, no attachment\nSummary: to be completed after scoping.',
      tasks: [
        { group: 'Triage', title: 'Review the reported email, headers and authentication results' },
        { group: 'Triage', title: 'Extract observables: sender, sending IPs, URLs, attachments' },
        { group: 'Scope', title: 'Search the mail trace for every recipient and delivery status' },
        { group: 'Scope', title: 'Identify users who clicked and users who submitted credentials (proxy)' },
        { group: 'Scope', title: 'Review sign-ins for affected accounts and the attacker IP' },
        { group: 'Scope', title: 'Review the Unified Audit Log for post-compromise actions' },
        { group: 'Contain', title: 'Block sender, domains, URLs and sending IPs' },
        { group: 'Contain', title: 'Purge delivered copies from all mailboxes' },
        { group: 'Contain', title: 'Reset credentials and revoke sessions for affected accounts' },
        { group: 'Close', title: 'Notify the reporter and affected users' },
        { group: 'Close', title: 'Lessons learned and detection improvements' }
      ],
      observables: [
        { type: 'mail', value: 'billing@brightline-steel.example', ioc: true, tags: ['sender'], desc: 'Header From and envelope sender' },
        { type: 'domain', value: 'brightline-steel.example', ioc: true, tags: ['lookalike'], desc: 'Lookalike of brightlinesteel.example' },
        { type: 'ip', value: '203.0.113.42', ioc: true, tags: ['sending-server'], desc: 'Sending server of mreyes\'s copy' },
        { type: 'url', value: 'https://brightline-invoices.test/inv/INV-20417?r=b99a', ioc: true, tags: ['lure'], desc: 'View invoice button in mreyes\'s copy' },
        { type: 'domain', value: 'brightline-invoices.test', ioc: true, tags: ['phishing-host'] },
        { type: 'mail-subject', value: 'Invoice overdue: INV-20417 final notice', ioc: false },
        { type: 'other', value: '<INV20417.bc78@brightline-steel.example>', ioc: false, desc: 'Message-ID of mreyes\'s copy' },
        { type: 'mail', value: 'mreyes@kestrelmfg.example', ioc: false, tags: ['reporter'], desc: 'Reporter' }
      ],
      timeline: [
        { id: 'e1', at: '2027-02-18T14:02:07Z', title: 'Invoice overdue email delivered to mreyes', source: 'Mail trace', tactic: 'Initial Access', technique: 'T1566.002' },
        { id: 'e2', at: '2027-02-18T15:40:00Z', title: 'mreyes reported the email', source: 'Phishing report mailbox', tactic: '', technique: '' }
      ],
      alerts: ['ALR-6101'],
      history: [{ at: '2027-02-18T15:42:10Z', by: 'SOAR', text: 'Case created from template Phishing for alert ALR-6101' }]
    }
  ],
  alerts: [
    { id: 'ALR-6101', status: 'Imported', caseId: 14, source: 'Phishing report mailbox', type: 'user-reported phishing', date: '2027-02-18T15:40:00Z', severity: 2, title: 'User-reported phishing: Invoice overdue: INV-20417 final notice',
      description: 'Reporter: mreyes (Purchasing). "The sign-in page looked strange after I logged in."\nFrom: "Brightline Steel Accounts Receivable" <billing@brightline-steel.example>\nSPF pass, DKIM pass, DMARC pass (p=none) for brightline-steel.example.',
      observables: [{ type: 'mail', value: 'billing@brightline-steel.example' }, { type: 'url', value: 'https://brightline-invoices.test/inv/INV-20417?r=b99a' }] },
    { id: 'ALR-6102', source: 'Phishing report mailbox', type: 'user-reported phishing', date: '2027-02-18T15:44:30Z', severity: 2, title: 'User-reported phishing: Invoice overdue: INV-20417 final notice',
      description: 'Reporter: kpatel. "Looks like the Brightline invoice Maria mentioned. I clicked the button but the page wanted my password so I closed it."\nFrom: "Brightline Steel Accounts Receivable" <billing@brightline-steel.example>\nReceived 14:02 UTC. One link to brightline-invoices.test.',
      observables: [
        { type: 'mail', value: 'billing@brightline-steel.example', tags: ['sender'] },
        { type: 'domain', value: 'brightline-steel.example' },
        { type: 'ip', value: '203.0.113.42', desc: 'Sending server of kpatel\'s copy' },
        { type: 'url', value: 'https://brightline-invoices.test/inv/INV-20417?r=b99a' },
        { type: 'domain', value: 'brightline-invoices.test' },
        { type: 'mail-subject', value: 'Invoice overdue: INV-20417 final notice' },
        { type: 'other', value: '<INV20417.bc9d@brightline-steel.example>', desc: 'Message-ID of kpatel\'s copy' },
        { type: 'mail', value: 'kpatel@kestrelmfg.example', tags: ['reporter'], desc: 'Reporter' }
      ] },
    { id: 'ALR-6103', source: 'Phishing report mailbox', type: 'user-reported phishing', date: '2027-02-18T15:38:00Z', severity: 2, title: 'User-reported phishing: Statement for January 2027',
      description: 'Reporter: bnguyen (Accounts payable). "People in Purchasing are talking about a fake Brightline email. Is this statement real?"\nFrom: <ar@brightlinesteel.example>, sending IP 192.0.2.21\nSPF pass, DKIM pass (brightlinesteel.example), DMARC pass (p=reject). Domain registered 2011. No links; statement PDF attachment, sandbox verdict clean.',
      observables: [
        { type: 'mail', value: 'ar@brightlinesteel.example' },
        { type: 'domain', value: 'brightlinesteel.example' },
        { type: 'ip', value: '192.0.2.21' },
        { type: 'mail-subject', value: 'Statement for January 2027' },
        { type: 'mail', value: 'bnguyen@kestrelmfg.example', tags: ['reporter'] }
      ] }
  ]
});
