SOC_TOOLS.registerData('cases', 'w13-tabletop', {
  title: 'Week 13 Monday: IR desk and ransomware tabletop',
  now: '2027-04-05T14:00:00Z',
  intro: 'Monday 2027-04-05, 09:00 CDT (14:00 UTC). Two real cases are open on the IR desk (#36 and #38). At 09:00 the tabletop exercise TTX-2027-Q2 starts in the training room and runs as case #41: the IR plan sections are its first tasks, and the facilitator releases six injects into the alert queue. The exercise clock is Saturday 2027-04-03, CDT (UTC-5). Answer every inject from the plan, not from instinct.',
  guideTitle: 'Tabletop checklist (Week 13 Monday)',
  assignees: ['You', 'dwhitfield', 'mchen', 'jsmith', 'General Counsel'],
  guide: [
    { text: 'Open case #41, assign it to yourself and start it.', check: 'started' },
    { text: 'Open each "IR plan v4.2" task in case #41 and read the plan section it holds.', check: 'opened' },
    { text: 'On Alerts, merge the six facilitator injects (TTX-1 to TTX-6) into case #41, oldest first.', check: 'merged' },
    { text: 'For each inject, log your decision on the matching Inject task and cite the plan section that decides it.', check: 'task_log' },
    { text: 'Mark each Inject task completed when you have answered it.', check: 'task_done' },
    { text: 'Add every inject and every decision to the timeline in UTC (exercise time is CDT, so add 5 hours).', check: 'timeline' },
    { text: 'Open the Report view of case #41. It is the backbone of your after-action memo.', check: 'report' }
  ],
  cases: [
    {
      id: 36, title: 'Malware: PDFConvertPro infostealer on KST-LT-0458 (Plant 1)', severity: 3, tlp: 'AMBER', pap: 'AMBER', status: 'Resolved', assignee: 'mchen', tags: ['malware', 'infostealer', 'plant1', 'heightened-monitoring'],
      created: '2027-03-15T18:40:00Z', template: 'Malware',
      description: 'Detection source: EDR, unsigned installer from a download site\nHost and user: KST-LT-0458, kfoster (Plant 1 engineer)\nFile: C:\\Users\\kfoster\\OneDrive\\Desktop\\Tools\\PDFConvertPro_Setup.exe (Desktop is redirected into OneDrive)\nSummary: browser credential theft; C2 pdfconvert-cdn.test (198.51.100.231). Host imaged (custody item 03) and rebuilt on 2027-03-31.',
      resolution: { status: 'True positive', impact: 'With impact', summary: 'Infostealer ran on KST-LT-0458 and took saved browser passwords. Contained by isolation; all kfoster passwords reset and sessions revoked. Laptop imaged on 2027-03-30 (item 03) and rebuilt with a new SSD on 2027-03-31. Heightened monitoring with the installer hash on the EDR watchlist until 2027-04-14.', at: '2027-03-31T21:10:00Z' },
      tasks: [
        { group: 'Contain', title: 'Isolate KST-LT-0458', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-03-15T18:46:00Z', by: 'mchen', text: 'Isolated with EDR network containment.' }] },
        { group: 'Eradicate', title: 'Reset kfoster passwords and revoke sessions', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-03-15T19:30:00Z', by: 'jsmith', text: 'AD and Entra ID passwords reset, sessions revoked, saved browser passwords cleared from the profile.' }] },
        { group: 'Eradicate', title: 'Image the SSD (item 03), then rebuild the laptop', status: 'Completed', assignee: 'jsmith', logs: [{ at: '2027-03-30T19:05:00Z', by: 'jsmith', text: 'Imaged on bench 2 through write blocker WB-2, E01 verified.' }, { at: '2027-03-31T16:40:00Z', by: 'jsmith', text: 'Rebuilt from the standard Windows 11 image with a new SSD. User profile and OneDrive re-synced at first sign-in.' }] },
        { group: 'Recover', title: 'Heightened monitoring for 14 days (to 2027-04-14)', status: 'In progress', assignee: 'mchen', logs: [{ at: '2027-03-31T21:00:00Z', by: 'mchen', text: 'Installer SHA-256 added to the EDR watchlist; any execution raises a detection to the SOC queue.' }] },
        { group: 'Close', title: 'Lessons learned and detection improvements', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-03-31T21:05:00Z', by: 'mchen', text: 'Block unsigned installers from the Downloads folder for Plant 1 laptops (CHG raised).' }] }
      ],
      observables: [
        { type: 'hostname', value: 'KST-LT-0458', sighted: true, tags: ['victim'] },
        { type: 'filename', value: 'PDFConvertPro_Setup.exe', ioc: true, sighted: true },
        { type: 'hash', value: 'ceaeab3ea1628c655a3f80249c3fde70dc4bbfacd6ee99aca3e6ec410a611860', ioc: true, sighted: true, tags: ['watchlist'], desc: 'SHA-256 of PDFConvertPro_Setup.exe' },
        { type: 'domain', value: 'pdfconvert-cdn.test', ioc: true, sighted: true, tags: ['c2'] },
        { type: 'ip', value: '198.51.100.231', ioc: true, sighted: true, tags: ['c2'] }
      ],
      timeline: [
        { id: 'e1', at: '2027-03-14T20:12:00Z', title: 'kfoster ran PDFConvertPro_Setup.exe from OneDrive\\Desktop\\Tools', source: 'EDR', tactic: 'Execution', technique: 'T1204.002' },
        { id: 'e2', at: '2027-03-15T18:46:00Z', title: 'KST-LT-0458 isolated', source: 'EDR', tactic: 'Response action', technique: '' },
        { id: 'e3', at: '2027-03-31T16:40:00Z', title: 'Laptop rebuilt with new SSD and returned', source: 'IT ops', tactic: 'Response action', technique: '' }
      ],
      alerts: [], history: [{ at: '2027-03-31T21:10:00Z', by: 'mchen', text: 'Resolved as True positive (With impact)' }]
    },
    {
      id: 38, title: 'Malware: remote_help.exe on KST-LT-0311 (Plant 1)', severity: 3, tlp: 'AMBER', pap: 'AMBER', status: 'In progress', assignee: 'mchen', tags: ['malware', 'remote-access', 'plant1', 'legal-hold'],
      created: '2027-04-01T13:25:00Z', template: 'Malware',
      description: 'Detection source: EDR alert for a remote access tool\nHost and user: KST-LT-0311, tvance (Plant 1)\nFile: C:\\Users\\Public\\remote_help.exe (scheduled task, runs daily at about 02:10 UTC)\nSummary: laptop seized 2027-04-01 and powered off in locker L-2 under legal hold LH-2027-004. Memory (item 01) and KAPE (item 02) collected before seizure. SSD (item 03) not yet imaged.',
      tasks: [
        { group: 'Triage', title: 'Confirm the detection and collect the file hash and path', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-01T13:50:00Z', by: 'mchen', text: 'remote_help.exe first ran 2027-03-29 19:42 UTC; runs daily at about 02:10 UTC from a scheduled task.' }] },
        { group: 'Evidence', title: 'Capture memory (item 01) and KAPE triage (item 02)', status: 'Completed', assignee: 'mchen', logs: [{ at: '2027-04-01T15:31:00Z', by: 'mchen', text: 'Items 01 and 02 collected through EDR live response LR-5502 and hashed. Stored in locker L-2.' }] },
        { group: 'Evidence', title: 'Seize the laptop and image the SSD (item 03)', status: 'In progress', assignee: 'jsmith', logs: [{ at: '2027-04-01T16:05:00Z', by: 'mchen', text: 'Laptop received from Plant 1 IT (dnoble), powered off, bagged A1188, locker L-2.' }, { at: '2027-04-02T14:00:00Z', by: 'jsmith', text: 'SSD imaging booked on bench 2 for Tuesday 2027-04-06 09:00 CDT. Do not power the laptop on before then: it is enrolled in Intune and would receive any pending remote actions.' }] },
        { group: 'Legal', title: 'Legal hold LH-2027-004', status: 'In progress', assignee: 'General Counsel', logs: [{ at: '2027-04-02T15:20:00Z', by: 'General Counsel', text: 'LH-2027-004 issued. Preserve KST-LT-0311 (no wipe, reimage, repair or return), tvance\'s mailbox and OneDrive, and all logs for this case until counsel releases the hold in writing.' }] },
        { group: 'Recover', title: 'Return a clean device to tvance', status: 'Waiting', assignee: 'jsmith', logs: [{ at: '2027-04-02T15:30:00Z', by: 'mchen', text: 'Not before item 03 is imaged and verified AND counsel releases LH-2027-004. tvance is on a loaner until then.' }] }
      ],
      observables: [
        { type: 'hostname', value: 'KST-LT-0311', sighted: true, tags: ['victim'] },
        { type: 'filename', value: 'remote_help.exe', ioc: true, sighted: true },
        { type: 'other', value: 'LH-2027-004', desc: 'Legal hold reference' }
      ],
      timeline: [
        { id: 'e1', at: '2027-03-29T19:42:08Z', title: 'remote_help.exe first ran on KST-LT-0311', source: 'Prefetch', tactic: 'Execution', technique: '' },
        { id: 'e2', at: '2027-04-01T16:05:00Z', title: 'Laptop seized and powered off', source: 'Custody log', tactic: 'Response action', technique: '' }
      ],
      alerts: [], history: [{ at: '2027-04-02T15:20:00Z', by: 'General Counsel', text: 'Legal hold LH-2027-004 attached' }]
    },
    {
      id: 41, title: 'Tabletop TTX-2027-Q2: Saturday at the file server', severity: 1, tlp: 'AMBER', pap: 'AMBER', status: 'New', assignee: '', tags: ['exercise', 'tabletop', 'ransomware'],
      created: '2027-04-05T13:55:00Z', template: '',
      description: 'EXERCISE ONLY. Nothing in this case happened.\nFacilitator: Dana Whitfield. Players sit in their real roles; you are in the SOC seat.\nScenario: ransomware against the file server KST-FS-01 over a weekend. The exercise clock is Saturday 2027-04-03, times in CDT (UTC-5).\nRules: the Kestrel IR plan v4.2 decides every answer. If the plan does not answer a question, write that down as a gap.\nThe plan sections are the first tasks in this case. Injects arrive in the alert queue.',
      tasks: [
        { group: 'IR plan v4.2', title: 'Section 3: Severity levels', status: 'Completed', description: 'Any one criterion is enough. SEV1 Critical: ransomware or other destructive activity on any system; compromise of a domain controller or a domain admin account; any impact on plant (OT) production; confirmed theft of regulated or customer data. SEV2 High: confirmed compromise of one or more hosts or user accounts that does not meet SEV1. SEV3 Medium: suspected compromise under investigation; malware blocked after execution. SEV4 Low: policy violation or blocked attack with no sign of compromise.' },
        { group: 'IR plan v4.2', title: 'Section 4: Roles', status: 'Completed', description: 'Incident commander: SEV1 the SOC manager (Dana Whitfield); SEV2 the Tier 2 lead (Marcus Chen). Technical lead: SEV1 the Tier 2 lead (Marcus Chen); SEV2 the senior Tier 2 analyst on shift. Executive sponsor: SEV1 the CISO (Priya Natarajan); SEV2 CISO informed only. IT operations lead: Jordan Smith. Communications: the Director of Corporate Communications, the only role permitted to speak to news media; staff-wide messages are approved by the IC and General Counsel. Legal: General Counsel, who owns all external notifications and any contact with law enforcement (jointly with the CISO). Human resources: HR Business Partner when an employee\'s conduct or employee data is involved.' },
        { group: 'IR plan v4.2', title: 'Section 5: Escalation', status: 'Completed', description: 'SEV1: incident commander paged within 15 minutes of declaration; CISO within 30 minutes; CIO, executive team and General Counsel within 1 hour. Status updates every 2 hours on the out-of-band phone bridge.' },
        { group: 'IR plan v4.2', title: 'Section 6: Containment rules', status: 'Completed', description: '6.1 Do not power off a suspected or affected host. Use EDR network containment (host isolation), which cuts the host off from the network but keeps it running and keeps the EDR connection, so memory evidence and remote response remain available. 6.2 Disable compromised accounts; do not delete them. 6.3 Coordinate containment of all known affected hosts in one window, approved by the IC; servers are isolated only with the IC\'s approval. 6.4 No one communicates with the threat actor; any decision about contact belongs to the executive team on the advice of General Counsel and outside counsel.' },
        { group: 'IR plan v4.2', title: 'Section 7: External notification', status: 'Completed', description: 'Cyber insurer (claims hotline): any SEV1, within 24 hours of SEV1 declaration, notified by General Counsel. Department of Defense (DIBNet): covered defense information affected, within 72 hours of discovery, General Counsel with the CISO. Contract customers: their data affected, within 5 business days of confirmation, General Counsel. FBI Kansas City field office: ransomware or extortion, decision within 48 hours of SEV1 declaration, CISO and General Counsel. Affected individuals and regulators: personal information involved, as required by law, counsel decides.' },
        { group: 'IR plan v4.2', title: 'Section 8: Recovery', status: 'Completed', description: 'Restore only from an immutable backup copy whose backup job completed before the earliest confirmed attacker activity on that system. Restored systems are monitored at a heightened level for 14 days.' },
        { group: 'IR plan v4.2', title: 'Section 9: Post-incident', status: 'Completed', description: 'A lessons-learned review is held within 10 business days after the incident commander closes the incident. The IC owns the after-action report.' },
        { group: 'Injects', title: 'Inject 1: severity, and the life-cycle phase when the MDR confirms the alert', description: 'Log: the severity and the plan criterion that sets it; the classic four-phase life-cycle phase the team is in.' },
        { group: 'Injects', title: 'Inject 2: the technician wants to pull the power', description: 'Log: what the plan says to do instead, and why it matters for evidence.' },
        { group: 'Injects', title: 'Inject 3: who commands, and who talks to the reporter', description: 'Log: the incident commander by name, and the only role that may speak to news media.' },
        { group: 'Injects', title: 'Inject 4: the earliest external deadline', description: 'Log: which party has the earliest deadline that applies, and the deadline as a date and time in CDT.' },
        { group: 'Injects', title: 'Inject 5: which backup set may be restored', description: 'Log: the newest backup set the recovery rule allows, and why each newer set fails the rule.' },
        { group: 'Injects', title: 'Inject 6: lessons-learned deadline', description: 'Log: the latest date for the lessons-learned review, counting business days.' },
        { group: 'After action', title: 'Hot wash: three gaps the injects exposed', description: 'Decisions nobody owns, contacts that are missing, rules that are unclear. Each gap gets a recommended fix and an owner.' }
      ],
      observables: [{ type: 'hostname', value: 'KST-FS-01', tags: ['exercise'] }],
      timeline: [], alerts: [], history: [{ at: '2027-04-05T13:55:00Z', by: 'dwhitfield', text: 'Exercise case created for TTX-2027-Q2' }]
    }
  ],
  alerts: [
    { id: 'TTX-1', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-03T07:10:00Z', severity: 4, title: 'EXERCISE Inject 1: shadow copies deleted and files renamed on KST-FS-01',
      description: 'EXERCISE. Saturday 2027-04-03 02:10 CDT.\nThe EDR raises an alert on KST-FS-01: vssadmin.exe delete shadows /all /quiet ran as adm_jsmith. Forty seconds later, 3,200 files in the Finance share are renamed with a .kxl extension.\nThe overnight MDR analyst confirms the activity is real and calls the on-call Kestrel analyst (you).',
      observables: [{ type: 'hostname', value: 'KST-FS-01' }, { type: 'user-account', value: 'adm_jsmith' }] },
    { id: 'TTX-2', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-03T07:25:00Z', severity: 4, title: 'EXERCISE Inject 2: on-call technician offers to pull the power',
      description: 'EXERCISE. Saturday 02:25 CDT.\nThe on-call IT technician says: "I can be at the data closet in five minutes. I\'ll pull the power on KST-FS-01 to stop the encryption."' },
    { id: 'TTX-3', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-03T12:15:00Z', severity: 4, title: 'EXERCISE Inject 3: SEV1 declared; a reporter calls',
      description: 'EXERCISE. SEV1 was formally declared at 02:40 CDT Saturday.\nAt 07:15 CDT a reporter from a Kansas City TV station calls the main line asking whether Kestrel "has been hacked." The receptionist forwards the call to the SOC.' },
    { id: 'TTX-4', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-03T14:00:00Z', severity: 4, title: 'EXERCISE Inject 4: General Counsel asks for the first deadline',
      description: 'EXERCISE. Saturday 09:00 CDT.\nGeneral Counsel joins the bridge and asks the SOC which external party in the plan has the earliest deadline that applies to this incident, and what that deadline is.\nWhat is known: ransomware on one file server, a domain admin account involved. No evidence yet that customer data, personal information or covered defense information was touched.' },
    { id: 'TTX-5', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-03T16:30:00Z', severity: 4, title: 'EXERCISE Inject 5: choose the restore point for KST-FS-01',
      description: 'EXERCISE. Saturday 11:30 CDT.\nThe earliest confirmed attacker activity on KST-FS-01 is a logon by adm_jsmith from an unknown workstation at Friday 2027-04-02 23:48 CDT. The backup console shows (times CDT):\nBKP-0331-2300  Immutable (object lock)          started 03-31 23:00  completed 04-01 00:09  Verified\nBKP-0401-2300  Immutable (object lock)          started 04-01 23:00  completed 04-01 23:38  Verified\nBKP-0402-1200  Volume shadow copy on KST-FS-01  started 04-02 12:00  completed 04-02 12:04  Deleted (by vssadmin)\nBKP-0402-2300  Immutable (object lock)          started 04-02 23:00  completed 04-03 00:12  Verified' },
    { id: 'TTX-6', source: 'Tabletop facilitator (dwhitfield)', type: 'exercise inject', date: '2027-04-16T21:00:00Z', severity: 4, title: 'EXERCISE Inject 6: the incident is closed',
      description: 'EXERCISE. The incident commander closes the incident on Friday 2027-04-16. No public holidays fall in the following weeks.' }
  ]
});
