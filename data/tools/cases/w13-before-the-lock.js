SOC_TOOLS.registerData('cases', 'w13-before-the-lock', {
  title: 'Week 13 Thursday: case KST-IR-2027-0406-01',
  now: '2027-04-08T14:00:00Z',
  intro: 'Thursday 2027-04-08, 09:00 CDT. Case #42 is the SEV1 from Tuesday. Containment, collection and the first eradication steps are logged on its tasks and timeline by the people who did them. Your job: finish scoping with Kestrel EDR, the Terminal and Kestrel Search, record what you find here, work out the metrics from the timeline, and resolve the case. The Report view is the backbone of this week\'s portfolio report.',
  guideTitle: 'Case checklist (Week 13 Thursday)',
  assignees: ['You', 'mchen', 'dwhitfield', 'jsmith', 'General Counsel'],
  guide: [
    { text: 'Open case #42, assign it to yourself and read the description, the completed tasks and the timeline.', check: 'assigned' },
    { text: 'On Alerts, merge the MDR copy of EDR-77310 and the firewall threshold alert into case #42.', check: 'merged' },
    { text: 'As you work each Scope task in EDR, the Terminal and Search, log the finding (with UTC times) on the task and mark it completed.', check: 'task_done' },
    { text: 'Add every indicator you confirm (hashes, IPs, domains, accounts, the service name) as observables. IOC for malicious values; Sighted only for values seen in Kestrel\'s own data.', check: 'flags' },
    { text: 'Merge your Wednesday disk timeline and today\'s findings into the case timeline, with ATT&CK tactics.', check: 'timeline' },
    { text: 'Resolve the case with a summary that states dwell time and time to contain, then open the Report view.', check: 'report' }
  ],
  cases: [
    {
      id: 42, title: 'SEV1: ransomware precursor blocked on KST-FS-01 (KST-IR-2027-0406-01)', severity: 4, tlp: 'AMBER+STRICT', pap: 'RED', status: 'In progress', assignee: 'mchen', tags: ['sev1', 'ransomware-precursor', 'exfiltration', 'domain-admin'],
      created: '2027-04-06T16:45:10Z', template: 'Malware',
      description: 'Detection source: EDR-77310 (critical), KST-FS-01, 2027-04-06 16:41:07 UTC: vssadmin delete shadows blocked; parent cmd.exe started by services.exe.\nIncident commander: Dana Whitfield. Technical lead: Marcus Chen. SEV1 declared 16:45:10 UTC (domain admin account involved, ransomware behavior).\nFoothold: KST-ENG-WS-012 (anovak, 10.10.30.42). Memory (item 01, Tuesday) shows svchost.exe 7524 injected, parent rundll32.exe running C:\\ProgramData\\IntelGfx\\gfxsvc.dll, C2 203.0.113.92. Disk triage (item 02, Wednesday) shows the fake SpecViewer installer, the timestomped DLL, the IntelGfxUpdate task, LSASS dump, staging in C:\\PerfLogs\\Q1 and a renamed rclone.\nStill open: how the attacker reached KST-FS-01 and with which credentials, what else they tried, what left the network and how much, the payload, the full timeline and metrics, root cause.',
      tasks: [
        { group: 'Triage', title: 'Confirm EDR-77310 and set severity', status: 'Completed', assignee: 'dwhitfield', logs: [{ at: '2027-04-06T16:42:30Z', by: 'tier1', text: 'Acknowledged EDR-77310 (auto P1) and escalated to Marcus Chen by phone.' }, { at: '2027-04-06T16:45:10Z', by: 'dwhitfield', text: 'SEV1 declared under plan section 3 (ransomware behavior; domain admin account suspected). I am incident commander. Bridge open.' }] },
        { group: 'Evidence', title: 'Memory of KST-ENG-WS-012 (item 01)', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T16:47:01Z', by: 'mchen', text: 'WinPmem started through EDR live response LR-5521, before isolating the workstation.' }, { at: '2027-04-06T16:52:14Z', by: 'mchen', text: 'Capture finished, SHA-256 13ec4a17... recorded on the custody form.' }] },
        { group: 'Evidence', title: 'KAPE triage of KST-ENG-WS-012 (item 02)', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T17:10:44Z', by: 'mchen', text: 'KAPE KapeTriage to VHDX through live response LR-5521.' }] },
        { group: 'Evidence', title: 'Image the KST-ENG-WS-012 SSD (item 03)', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-04-07T14:05:00Z', by: 'jsmith', text: 'Imaged with FTK Imager, E01. BitLocker key retrieved from Entra ID first.' }] },
        { group: 'Evidence', title: 'Collect the payload from KST-FS-01 (item 04)', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-07T15:30:12Z', by: 'mchen', text: 'Retrieved C:\\Windows\\Temp\\kx.exe through EDR live response LR-5544 before the service was deleted. Copy on KST-IT-WS-014 under evidence\\item04 with its collection record.' }] },
        { group: 'Contain', title: 'Isolate KST-FS-01', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T16:44:05Z', by: 'mchen', text: 'EDR network containment on KST-FS-01, verbal approval from Dana Whitfield (IC from 16:45). File shares offline.' }] },
        { group: 'Contain', title: 'Isolate KST-ENG-WS-012', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T16:52:40Z', by: 'mchen', text: 'EDR network containment, right after the memory capture finished.' }] },
        { group: 'Contain', title: 'Disable accounts', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T16:58:12Z', by: 'mchen', text: 'adm_jsmith disabled in Active Directory (done with adm_mchen; Jordan Smith informed by phone).' }, { at: '2027-04-06T17:01:30Z', by: 'mchen', text: 'anovak disabled; Entra ID sessions revoked.' }] },
        { group: 'Contain', title: 'Block C2 and exfiltration infrastructure', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-04-06T17:05:30Z', by: 'jsmith', text: 'Perimeter blocks for 203.0.113.92 and 203.0.113.93; DNS sinkhole for specviewer-download.example.' }] },
        { group: 'Scope', title: 'Fleet hunt for the known indicators', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-06T17:40:00Z', by: 'mchen', text: 'EDR fleet search for gfxsvc.dll, IntelGfxUpdate, the new service name from KST-FS-01, 203.0.113.92 and 203.0.113.93: no other hosts.' }] },
        { group: 'Scope', title: 'KST-FS-01: how the attacker got in (account, source, authentication package)', status: 'Waiting', description: 'Use the EDR logon events and the server event logs in Kestrel Search.' },
        { group: 'Scope', title: 'Other servers the attacker tried (backup server, domain controllers)', status: 'Waiting', description: 'Failed and successful logons for the same account on the other servers. Why did any attempt fail?' },
        { group: 'Scope', title: 'Exfiltration volume from the perimeter firewall', status: 'Waiting', description: 'Total bytes sent to the exfiltration destination, and how you separated it from C2 and normal traffic.' },
        { group: 'Scope', title: 'Payload: item 04 hash, strings and what it would have done', status: 'Waiting', description: 'Verify item 04 against its collection record and the EDR, then read its strings.' },
        { group: 'Eradicate', title: 'Delete the attacker\'s service on KST-FS-01', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-04-07T15:30:40Z', by: 'jsmith', text: 'Service deleted after item 04 was collected. KST-FS-01 returned to service with heightened monitoring for 14 days.' }] },
        { group: 'Eradicate', title: 'Reset exposed credentials', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-04-07T15:30:00Z', by: 'jsmith', text: 'adm_jsmith and anovak passwords reset.' }] },
        { group: 'Eradicate', title: 'Rebuild KST-ENG-WS-012 from the standard image', status: 'Waiting', assignee: 'jsmith' },
        { group: 'Close', title: 'Metrics: dwell time and time to contain', status: 'Waiting', description: 'Dwell time runs from the first malicious execution to the first alert. Time to contain runs from the alert to the containment of the last affected host. Use this case\'s timeline and Wednesday\'s disk timeline.' },
        { group: 'Close', title: 'Root cause (five whys) and recommendations with owners', status: 'Waiting' },
        { group: 'Close', title: 'Technical report and executive summary', status: 'Waiting' }
      ],
      observables: [
        { type: 'hostname', value: 'KST-FS-01', sighted: true, tags: ['victim', 'server'] },
        { type: 'hostname', value: 'KST-ENG-WS-012', sighted: true, tags: ['foothold'] },
        { type: 'ip', value: '203.0.113.92', ioc: true, sighted: true, tags: ['c2'], desc: 'svchost.exe 7524 beacon (memory, item 01)' },
        { type: 'domain', value: 'specviewer-download.example', ioc: true, sighted: true, tags: ['delivery'] },
        { type: 'filename', value: 'gfxsvc.dll', ioc: true, sighted: true, desc: 'C:\\ProgramData\\IntelGfx' },
        { type: 'user-account', value: 'anovak', sighted: true, tags: ['victim'] }
      ],
      timeline: [
        { id: 'e1', at: '2027-04-06T16:41:07Z', title: 'EDR-77310: shadow copy deletion blocked on KST-FS-01 (alert raised)', source: 'EDR', tactic: 'Impact', technique: 'T1490' },
        { id: 'e2', at: '2027-04-06T16:42:30Z', title: 'Tier 1 acknowledges and escalates to Marcus Chen', source: 'SOC log', tactic: 'Response action', technique: '' },
        { id: 'e3', at: '2027-04-06T16:44:05Z', title: 'KST-FS-01 isolated (EDR network containment)', source: 'EDR response log', tactic: 'Response action', technique: '' },
        { id: 'e4', at: '2027-04-06T16:45:10Z', title: 'SEV1 declared; Dana Whitfield takes incident command', source: 'SOC log', tactic: 'Response action', technique: '' },
        { id: 'e5', at: '2027-04-06T16:47:01Z', title: 'Memory capture of KST-ENG-WS-012 started (item 01)', source: 'EDR live response', tactic: 'Response action', technique: '' },
        { id: 'e6', at: '2027-04-06T16:52:40Z', title: 'KST-ENG-WS-012 isolated (EDR network containment)', source: 'EDR response log', tactic: 'Response action', technique: '' },
        { id: 'e7', at: '2027-04-06T16:58:12Z', title: 'adm_jsmith disabled', source: 'AD', tactic: 'Response action', technique: '' },
        { id: 'e8', at: '2027-04-06T17:01:30Z', title: 'anovak disabled, Entra ID sessions revoked', source: 'AD / Entra ID', tactic: 'Response action', technique: '' },
        { id: 'e9', at: '2027-04-06T17:05:30Z', title: 'C2 and exfiltration IPs blocked; delivery domain sinkholed', source: 'Firewall / DNS', tactic: 'Response action', technique: '' },
        { id: 'e10', at: '2027-04-06T17:40:00Z', title: 'Fleet hunt: no other hosts', source: 'EDR', tactic: 'Response action', technique: '' },
        { id: 'e11', at: '2027-04-07T15:30:40Z', title: 'Attacker service deleted; KST-FS-01 back in service with heightened monitoring', source: 'IT ops', tactic: 'Response action', technique: '' }
      ],
      alerts: ['EDR-77310'],
      history: [{ at: '2027-04-06T16:45:10Z', by: 'dwhitfield', text: 'Case created from EDR-77310 with template Malware; severity Critical' }]
    }
  ],
  alerts: [
    { id: 'EDR-77310', status: 'Imported', caseId: 42, source: 'Kestrel EDR', type: 'edr detection', date: '2027-04-06T16:41:07Z', severity: 4, title: 'Inhibit System Recovery: shadow copy deletion (blocked) on KST-FS-01',
      description: 'vssadmin.exe delete shadows /all /quiet launched by cmd.exe (5528), parent services.exe (712), as LocalSystem. Blocked; vssadmin.exe terminated.',
      observables: [{ type: 'hostname', value: 'KST-FS-01' }] },
    { id: 'MDR-55871', source: 'MDR provider ticket', type: 'mdr notification', date: '2027-04-06T16:43:20Z', severity: 4, title: 'MDR: critical EDR detection on KST-FS-01 (shadow copy deletion blocked)',
      description: 'The MDR provider opened its own ticket for the same detection (EDR-77310) and is standing by. No additional findings.',
      observables: [{ type: 'hostname', value: 'KST-FS-01' }] },
    { id: 'SIEM-FW07-4410', source: 'SIEM (Kestrel Search)', type: 'threshold rule', date: '2027-04-06T17:00:12Z', severity: 3, title: 'FW-07: more than 500 MB sent to one uncategorized destination in an hour',
      description: 'Hourly summary rule FW-07 on the perimeter firewall log (pan:traffic). Source 10.10.30.42, destination 203.0.113.93:443, app ssl, action allow. Open the firewall data in Kestrel Search for the sessions and byte counts.',
      observables: [{ type: 'ip', value: '10.10.30.42' }, { type: 'ip', value: '203.0.113.93' }] }
  ]
});
