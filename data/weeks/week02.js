window.SOC_addTechniques([
  { id: 'T1110.003', name: 'T1110.003 Brute Force: Password Spraying' },
  { id: 'T1136.001', name: 'T1136.001 Create Account: Local Account' },
  { id: 'T1047', name: 'T1047 Windows Management Instrumentation' },
  { id: 'T1105', name: 'T1105 Ingress Tool Transfer' },
  { id: 'T1543.003', name: 'T1543.003 Create or Modify System Process: Windows Service' },
  { id: 'T1685.005', name: 'T1685.005 Disable or Modify Tools: Clear Windows Event Logs' },
  { id: 'T1558.003', name: 'T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1136', name: 'T1136 Create Account' },
  { id: 'T1053', name: 'T1053 Scheduled Task/Job' },
  { id: 'T1543', name: 'T1543 Create or Modify System Process' },
  { id: 'T1685', name: 'T1685 Disable or Modify Tools' },
  { id: 'T1558', name: 'T1558 Steal or Forge Kerberos Tickets' },
  { id: 'T1098', name: 'T1098 Account Manipulation' },
  { id: 'T1098.007', name: 'T1098.007 Account Manipulation: Additional Local or Domain Groups' }
]);

window.SOC_addAlerts([
  { id: 'w2-queue', week: 2, title: 'Locked out (Thursday queue)', note: 'Thursday 2027-01-21, day shift. Use the Investigate links: the evidence in each ticket is only the starting point. Model answers are shown after each submission.' }
], [
{
  id: 'KST-2101', set: 'w2-queue', time: '2027-01-21 07:23 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'Medium',
  title: 'Account lockout burst: 5 accounts in 60 seconds',
  context: [['Rule', 'DR-18: 5 or more lockouts (4740) within 10 minutes'], ['Domain controller', 'KST-DC-01 (PDC emulator)'], ['Asset criticality', 'Critical (domain controller)']],
  evidence: `13:22:15  KST-DC-01  EventCode 4740  Account locked out: dlang     (Finance)
13:22:18  KST-DC-01  EventCode 4740  Account locked out: pward     (Engineering)
13:22:57  KST-DC-01  EventCode 4740  Account locked out: cnguyen   (HR)
13:23:04  KST-DC-01  EventCode 4740  Account locked out: eshaw     (Purchasing)
13:23:08  KST-DC-01  EventCode 4740  Account locked out: tquinn    (IT)
Times UTC. Threshold reached at 13:23:08. Help desk: 4 calls since 07:22 CST.`,
  pivots: [['Lockout policy', '5 bad passwords within 30 minutes. Service accounts are exempt (fine-grained policy, no lockout).'], ['Help desk', 'Every caller says they typed their password once this morning and were fine until a few minutes ago.']],
  links: [
    { label: 'Search: lockouts by caller computer', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode=4740 | table _time, TargetUserName, TargetDomainName | sort _time', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'Search: failed pre-authentication by source', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode=4771 Status=0x18 | stats count, dc(TargetUserName) AS accounts, min(_time) AS first, max(_time) AS last BY IpAddress | sort - count', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'Search: successful TGTs from the top source', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode=4768 Status=0x0 IpAddress="::ffff:10.10.50.34" | table _time, TargetUserName, IpAddress', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'EDR: the source host', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-HR-WS-004' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1110.003', 'T1110'], escalate: true },
  explain: 'The five lockouts all name KST-HR-WS-004 as the caller computer, and the 4771 search shows 10.10.50.34 (that desktop) failing 749 times against 188 accounts in four passes from 13:06 UTC: a password spray (T1110.003) from an internal host whose EDR sensor has been offline for two days. On its own that is at least P2. The third search turns it into P1: svc_scan, a privileged service account exempt from lockout, received a TGT from the same IP at 13:12:44. Escalate to Marcus Chen now and work KST-2103 next.'
},
{
  id: 'KST-2102', set: 'w2-queue', time: '2027-01-21 05:48 CST', source: 'Windows Security log (KST-DC-01)', toolSeverity: 'Low',
  title: 'Account locked out: tgarcia',
  context: [['User', 'tgarcia (Purchasing, standard user)'], ['Rule', 'DR-11: any lockout of a user account'], ['Asset criticality', 'Standard']],
  evidence: `11:47:12 UTC  KST-DC-01  EventCode 4740  A user account was locked out
  Account Name: tgarcia
12:10:05 UTC  KST-DC-01  EventCode 4767  A user account was unlocked  (Subject: adm_jsmith)`,
  pivots: [['Help desk DESK-7740', 'tgarcia, 05:52 CST: "I changed my password yesterday afternoon and now my laptop keeps locking me out." Unlocked by Jordan Smith at 06:10 CST; she signed out and back in on the laptop.'], ['Asset inventory', 'KST-LT-0388 is tgarcia\'s laptop. She works from home on VPN on Thursdays.']],
  links: [
    { label: 'Search: everything for tgarcia', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" TargetUserName=tgarcia | table _time, host, EventCode, IpAddress, Status, TargetDomainName | sort _time', datasets: ['w02-kst-winsec-2027-01-21'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1110.001', 'T1110'], escalate: false },
  explain: 'The lockout really happened, so the rule was right (question 1: yes), but the search shows five 4771 failures from 10.60.22.31 (the VPN pool) in 32 seconds, caller computer KST-LT-0388 (her own laptop), and a successful TGT from the same address at 12:14 UTC after the unlock. One account, one source, her own device, the day after a password change: a stale saved password, an honest mistake (question 2: expected). Benign true positive, P4. For the technique, none or the guessing the lockout rule watches for (T1110.001) are both accepted. It happened more than an hour before the spray and has nothing to do with it; compare the shape with KST-2101.'
},
{
  id: 'KST-2103', set: 'w2-queue', time: '2027-01-21 07:26 CST', source: 'SIEM correlation (UEBA)', toolSeverity: 'Medium',
  title: 'Service account logon from a host outside its baseline: svc_scan',
  context: [['Account', 'KESTREL\\svc_scan (Greenbone authenticated scans; Workstation-Admins, Server-Admins)'], ['Target', 'KST-FS-01 (file server, 10.20.2.20)'], ['Asset criticality', 'Critical (file server, privileged account)']],
  evidence: `13:26:12 UTC  KST-FS-01  EventCode 4624  Logon type 3  Account: KESTREL\\svc_scan
  Source: 10.10.50.34  Workstation: KST-HR-WS-004  Package: Kerberos  Logon ID: 0x5d2e7a1
13:26:12 UTC  KST-FS-01  EventCode 4672  Special privileges assigned to new logon: svc_scan
Baseline (90 days): svc_scan authenticates only from 10.20.5.40 (KST-VSCAN-01)`,
  pivots: [['Change calendar', 'No scan scheduled today. Next authenticated scan: Monday 2027-01-25 01:00 CST.'], ['Vulnerability team (on call)', 'Nobody is using svc_scan this week. The password is only in the scanner\'s credential store.']],
  links: [
    { label: 'Search: every svc_scan event today', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" (TargetUserName=svc_scan* OR SubjectUserName=svc_scan) | table _time, host, EventCode, Status, IpAddress, ServiceName, CommandLine | sort _time', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'EDR: KST-FS-01', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-FS-01', tab: 'tree' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1078', 'T1078.002', 'T1110.003', 'T1110'], escalate: true },
  explain: 'svc_scan failed once from 10.10.50.34 at 13:06:46, got a TGT from it at 13:12:44 in the middle of the spray, then took a service ticket for KST-FS-01$ and logged on there with admin privileges (4672) at 13:26:12. The search also shows what that session did: commands through WmiPrvSE.exe, a new local account, a download and a scheduled task. Confirmed compromise of a privileged account by valid credentials (T1078) won by spraying: true positive, P1, escalate. Recommend disabling svc_scan (scans pause until it is re-credentialed) and isolating KST-HR-WS-004 at the switch, since its EDR is offline.'
},
{
  id: 'KST-2104', set: 'w2-queue', time: '2027-01-21 07:28 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'Medium',
  title: 'New local account added to Administrators on a server',
  context: [['Host', 'KST-FS-01 (file server)'], ['Rule', 'DR-17: 4720 followed by 4732 to Administrators on the same host within 5 minutes'], ['Asset criticality', 'Critical']],
  evidence: `13:27:41 UTC  KST-FS-01  EventCode 4720  A user account was created
  Subject: KESTREL\\svc_scan  New account: kst_support (KST-FS-01)
  SID: S-1-5-21-2087436551-3907521418-1164398815-1003
13:28:05 UTC  KST-FS-01  EventCode 4732  A member was added to a security-enabled local group
  Subject: KESTREL\\svc_scan  Member SID: S-1-5-21-2087436551-3907521418-1164398815-1003
  Group: Builtin\\Administrators`,
  pivots: [['Ticketing', 'No request mentions an account named kst_support.'], ['Server build standard 4.2', 'Local user accounts are not permitted on Kestrel servers; administration uses domain groups only.']],
  links: [
    { label: 'EDR: process tree on KST-FS-01', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-FS-01', tab: 'tree' },
    { label: 'Search: account and group changes on KST-FS-01', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" host=KST-FS-01 EventCode IN (4688, 4720, 4722, 4732) | table _time, EventCode, SubjectUserName, TargetUserName, MemberSid, ParentProcessName, CommandLine | sort _time', datasets: ['w02-kst-winsec-2027-01-21'] }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1136.001', 'T1136', 'T1078', 'T1078.002', 'T1047'], escalate: true },
  explain: 'The 4732 shows only a SID, which matches the 4720 that created kst_support. The 4688s and the EDR tree show how: WmiPrvSE.exe started cmd.exe /Q /c net user ... with output sent to \\\\127.0.0.1\\ADMIN$\\__1800538060.41, the wmiexec pattern (T1047). A backdoor local admin (T1136.001) created by the compromised svc_scan session. True positive, P1, escalate as part of the same incident. Removing kst_support belongs in containment after the evidence is preserved; resetting svc_scan alone would leave this way back in.'
},
{
  id: 'KST-2105', set: 'w2-queue', time: '2027-01-21 07:29 CST', source: 'EDR', toolSeverity: 'High',
  title: 'Scheduled task created to run as SYSTEM at boot',
  context: [['Host', 'KST-FS-01 (file server)'], ['Detection', 'DET-2304'], ['Asset criticality', 'Critical']],
  evidence: `13:29:20 UTC  schtasks.exe /create /tn "\\Microsoft\\Windows\\Maintenance\\SysHealthCheck"
  /tr "C:\\ProgramData\\SysHealth\\health.exe" /sc onstart /ru SYSTEM /f
User: KESTREL\\svc_scan   Integrity: High
health.exe: unsigned, first seen in Kestrel 13:28:44 UTC, no reputation`,
  pivots: [['Windows baseline', 'There is no SysHealthCheck task in the Microsoft\\Windows\\Maintenance folder on any other Kestrel server.']],
  links: [
    { label: 'EDR: persistence on KST-FS-01', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-FS-01', tab: 'persistence' },
    { label: 'EDR: network on KST-FS-01', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-FS-01', tab: 'network' },
    { label: 'Search: 4698 task content', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode=4698 | table _time, host, SubjectUserName, TaskName, TaskContent', datasets: ['w02-kst-winsec-2027-01-21'] }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1053.005', 'T1053', 'T1105'], escalate: true },
  explain: 'A task hidden under \\Microsoft\\Windows\\Maintenance\\ that runs an unsigned binary from ProgramData as SYSTEM (S-1-5-18) at every boot (T1053.005), created by the compromised svc_scan session. The EDR shows where health.exe came from: certutil.exe -urlcache -f downloaded it from patch-mirror.test (203.0.113.162) a minute earlier (T1105). It has not run yet because the server has not rebooted. True positive, P1, escalate. Collect health.exe and a triage package before anyone deletes the task.'
},
{
  id: 'KST-2106', set: 'w2-queue', time: '2027-01-21 08:05 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'Medium',
  title: 'Member added to local Administrators on database server',
  context: [['Host', 'KST-SQL-01 (10.20.2.30)'], ['Rule', 'DR-16: any 4732 to Builtin\\Administrators on a server'], ['Asset criticality', 'Critical (database server)']],
  evidence: `14:05:40 UTC  KST-SQL-01  EventCode 4732  A member was added to a security-enabled local group
  Subject: KESTREL\\adm_jsmith
  Member: CN=svc_reports,OU=Service Accounts,DC=corp,DC=kestrelmfg,DC=example
  Group: Builtin\\Administrators`,
  pivots: [['Ticketing REQ-5644', '"Grant svc_reports local admin on KST-SQL-01 for the reporting services upgrade." Approved by the DBA lead and the CISO\'s delegate. Implementer: jsmith. Window: today 08:00 to 09:00 CST.'], ['Asset inventory', '10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.']],
  links: [
    { label: 'Search: every 4732 today', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode=4732 | table _time, host, SubjectUserName, MemberName, MemberSid, TargetUserName', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'Search: adm_jsmith on KST-SQL-01', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" host=KST-SQL-01 (TargetUserName=adm_jsmith OR SubjectUserName=adm_jsmith) | table _time, EventCode, LogonType, AuthenticationPackageName, IpAddress, WorkstationName', datasets: ['w02-kst-winsec-2027-01-21'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1098.007', 'T1098'], escalate: false },
  explain: 'Same event ID as KST-2104, opposite answer. DR-16 exists to catch an attacker granting itself admin rights (T1098.007 Additional Local or Domain Groups), and the add really happened. Here the actor is the admin account of the person named in REQ-5644, logging on with Kerberos from his own admin workstation (10.10.40.12) inside the approved window, and the member is a named domain service account, not a fresh local account created a second earlier by a service account. Benign true positive, P4, cite REQ-5644; for the technique, none or T1098.007 are both accepted. The search shows both 4732s side by side: always compare the Subject, the source host and the paperwork.'
},
{
  id: 'KST-2107', set: 'w2-queue', time: '2027-01-21 08:20 CST', source: 'EDR', toolSeverity: 'Medium',
  title: 'New service installed on ERP server',
  context: [['Host', 'KST-ERP-01 (10.20.7.10)'], ['Detection', 'DET-2305'], ['Asset criticality', 'High (ERP)']],
  evidence: `14:20:02 UTC  KST-ERP-01  System 7045  A service was installed in the system
  Service Name: ErpPrintBridge
  Service File Name: "C:\\Program Files\\Kestrel\\ErpPrintBridge\\PrintBridge.exe" --service
  Start type: auto start   Account: LocalSystem
Installed by the Windows Installer service (msiexec.exe)`,
  pivots: [['Change calendar', 'CHG-2241: "Install ERP print bridge 3.2.0 on KST-ERP-01", approved, 08:00 to 09:00 CST today, owner jsmith.'], ['Signature', 'PrintBridge.exe is signed by Kestrel Manufacturing (internal code-signing certificate).']],
  links: [
    { label: 'EDR: KST-ERP-01 process tree', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-ERP-01', tab: 'tree' },
    { label: 'Search: service installs today', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" EventCode IN (4697, 7045) | table _time, host, sourcetype, ServiceName, ServiceFileName, ImagePath', datasets: ['w02-kst-winsec-2027-01-21', 'w02-kst-winsys-2027-01-21'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1543.003', 'T1543'], escalate: false },
  explain: 'A new auto-start service is exactly what attackers install (T1543.003), so the rule is right to fire. The EDR tree shows adm_jsmith\'s RDP session from KST-IT-WS-002 running msiexec /i on \\\\KST-FS-01\\Deploy$\\ErpPrintBridge-3.2.0.msi, the binary lives in Program Files and is signed by Kestrel, and everything matches CHG-2241. Benign true positive, P4, cite the change. Compare with UpdaterSvc on Monday: an unsigned binary in C:\\Windows\\Temp installed by sc.exe from a user\'s session.'
},
{
  id: 'KST-2108', set: 'w2-queue', time: '2027-01-21 08:40 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'High',
  title: 'Security event log cleared',
  context: [['Host', 'KST-IT-WS-003 (10.10.40.23)'], ['Rule', 'DR-14: any 1102 or 104'], ['Asset criticality', 'Low']],
  evidence: `14:39:58 UTC  KST-IT-WS-003  EventCode 1102  The audit log was cleared.
  Subject: KESTREL\\adm_jsmith
14:40:01 UTC  KST-IT-WS-003  System 104  The System log file was cleared.
14:40:03 UTC  KST-IT-WS-003  System 104  The Application log file was cleared.
14:41:30 UTC  EDR sensor offline`,
  pivots: [['Asset inventory', 'KST-IT-WS-003 is the Windows 11 image build VM in the IT/Build OU. No user is assigned to it.'], ['Change calendar', 'CHG-2238: "Build and seal the Q1 engineering image W11-ENG-2027Q1", approved, 08:30 to 10:00 CST today, owner jsmith.']],
  links: [
    { label: 'Search: everything from KST-IT-WS-003', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" host=KST-IT-WS-003 | table _time, sourcetype, EventCode, SubjectUserName, ParentProcessName, CommandLine | sort _time', datasets: ['w02-kst-winsec-2027-01-21', 'w02-kst-winsys-2027-01-21'] },
    { label: 'EDR: KST-IT-WS-003', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-IT-WS-003', tab: 'tree' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1685.005', 'T1685'], escalate: false },
  explain: 'Log clearing is high priority by default (T1685.005), and on a production host it would be an escalation. Here the forwarded events show the whole story: adm_jsmith RDP from KST-IT-WS-002, powershell -File C:\\Build\\Seal-Image.ps1 -Change CHG-2238, wevtutil cl for Security, System and Application, then sysprep /generalize /shutdown, which is why the sensor went offline. Sealing an image clears its logs so they do not ship in every new PC. Benign true positive, P4, cite CHG-2238, and suggest the build OU be documented as an expected source for DR-14.'
},
{
  id: 'KST-2109', set: 'w2-queue', time: '2027-01-21 07:46 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'Medium',
  title: 'Possible brute force against service account svc_sql',
  context: [['Target', 'KST-SQL-01 (database server)'], ['Rule', 'DR-15: 30 or more failed logons for one account in 60 minutes'], ['Asset criticality', 'Critical (database server)']],
  evidence: `12:57:31 to 13:45:51 UTC  KST-SQL-01  EventCode 4625 x30
  Account: svc_sql   Logon type: 3   Package: NTLM
  Source: 10.20.7.10 (KST-ERP-01)   Sub status: 0xc000006a
One attempt every 100 seconds, still continuing`,
  pivots: [['Change calendar', 'CHG-2240: "Rotate passwords of the service accounts exposed in INC-4430, svc_sql first", 06:45 to 07:15 CST today, owner jsmith.'], ['ERP team', 'The ERP connector service on KST-ERP-01 stores svc_sql\'s password in its configuration file.']],
  links: [
    { label: 'Search: svc_sql today', tool: 'search', q: 'index=wineventlog earliest="01/21/2027:00:00:00" latest="01/22/2027:00:00:00" TargetUserName=svc_sql | fillnull value="-" SubjectUserName IpAddress WorkstationName | stats count, min(_time) AS first, max(_time) AS last BY host, EventCode, SubjectUserName, IpAddress, WorkstationName', datasets: ['w02-kst-winsec-2027-01-21'] },
    { label: 'EDR: KST-ERP-01 network', tool: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-ERP-01', tab: 'network' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1110', 'T1110.001'], escalate: false },
  explain: 'Question 1: DR-15 counts failed logons for one account, and those failures really happened (the search shows them on KST-SQL-01, with a matching 4776 check for each on KST-DC-02), so this is not a false positive. Question 2: adm_jsmith reset svc_sql\'s password (4724 on KST-DC-01) at 12:55:10 UTC under the approved CHG-2240, and two minutes later the ERP connector (ErpConnector.exe on KST-ERP-01, signed, running since Saturday) started failing with the old password exactly every 100 seconds: one source, one account, a machine rhythm, and nobody guessing. A stale password after a planned rotation is an expected side effect of authorized work: benign true positive, P4, cite CHG-2240. It is the same reasoning as tgarcia in KST-2102, only the account is a service account. For the technique, none or the brute force the rule watches for (T1110) are both accepted. Tell IT to update the connector\'s stored password (ERP to SQL is broken until they do) and note that the rotation itself is working as planned.'
},
{
  id: 'KST-2110', set: 'w2-queue', time: '2027-01-21 06:10 CST', source: 'SIEM correlation (rule DR-32 back-test)', toolSeverity: 'High',
  title: 'Kerberoasting: one account requested RC4 tickets for several service accounts',
  context: [['Rule', 'DR-32 (new): 3 or more distinct user-account SPNs with RC4 from one account in 60 seconds'], ['Data', 'Back-test over both DCs, 2027-01-20'], ['Asset criticality', 'Critical (domain)']],
  evidence: `2027-01-20 14:31:12 to 14:31:13 UTC  KST-DC-01  EventCode 4769 x5
  Requester: kpham@CORP.KESTRELMFG.EXAMPLE   Source: ::ffff:10.40.12.55
  TicketEncryptionType: 0x17 (RC4)
1 requester matched in the back-test window`,
  pivots: [['Incident INC-4430', 'Opened Wednesday by Marcus Chen: spray from 10.40.12.55 compromised kpham; DCSync by svc_backup; suspected golden ticket. Containment in progress.'], ['CHG-2240', 'Password rotation for the exposed service accounts started at 06:45 CST today.']],
  links: [
    { label: 'Search: RC4 service tickets on Wednesday by requester', tool: 'search', q: 'index=wineventlog earliest="01/20/2027:00:00:00" latest="01/21/2027:00:00:00" EventCode=4769 TicketEncryptionType=0x17 ServiceName!="*$" | stats count, dc(ServiceName) AS spns, values(ServiceName) AS services, min(_time) AS first BY TargetUserName, IpAddress | sort - spns', datasets: ['w02-kst-dc-security-2027-01-20'] }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1558.003', 'T1558'], escalate: true },
  explain: 'One requester, five user-account SPNs (svc_sql, svc_backup, svc_erp, svc_sccm, svc_iis), RC4, within two seconds, from the spray source: Kerberoasting (T1558.003) by the attacker in INC-4430. True positive, P1, escalate by attaching it to INC-4430 rather than opening a new incident. The useful finding for Tier 2: check that all five accounts, and not only svc_sql, are on the CHG-2240 rotation list, since any one of them may already be cracked.'
},
{
  id: 'KST-2111', set: 'w2-queue', time: '2027-01-21 06:10 CST', source: 'SIEM correlation (rule DR-30 back-test)', toolSeverity: 'Medium',
  title: 'RC4 service tickets requested for a user account SPN (47 events)',
  context: [['Rule', 'DR-30 (new): any 4769 with TicketEncryptionType 0x17 for a ServiceName not ending in $'], ['Data', 'Back-test over both DCs, 2027-01-20'], ['Asset criticality', 'Standard']],
  evidence: `2027-01-20 12:24 to 22:00 UTC  EventCode 4769 x47  TicketEncryptionType 0x17
  ServiceName: svc_erp   Requesters: 26 accounts
  (1 of the 47 is kpham at 14:31:13, already in KST-2110)`,
  pivots: [['Service account register', 'svc_erp runs the legacy ERP client integration. It has no AES keys (password last set 2019), so every ticket for it is issued with RC4.'], ['DR-32', 'The Kerberoasting rule (one requester, many SPNs) matched only kpham.']],
  links: [
    { label: 'Search: who asks for svc_erp tickets', tool: 'search', q: 'index=wineventlog earliest="01/20/2027:00:00:00" latest="01/21/2027:00:00:00" EventCode=4769 ServiceName=svc_erp | stats count, dc(IpAddress) AS sources BY TargetUserName, TicketEncryptionType | sort - count', datasets: ['w02-kst-dc-security-2027-01-20'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1558.003', 'T1558'], escalate: false },
  explain: 'RC4 tickets for a user account really were issued, so the rule fired correctly, but 46 of the 47 come from 25 ERP users, each from their own workstation, each asking for that one service a few times a day: the legacy svc_erp pattern, expected because the account has no AES keys, not Kerberoasting. Benign true positive, P4; for the technique, none or the Kerberoasting the rule hunts for (T1558.003) are both accepted. Recommend tuning DR-30 to exclude svc_erp only until the ERP team enables AES for it, and keep DR-32 as the Kerberoasting detection. svc_erp still needs a new password, because the attacker roasted it on Wednesday.'
}
]);

window.SOC_WEEKS.push({
  n: 2,
  status: 'ready',
  title: 'Host and identity logging: Windows, Sysmon, Active Directory',
  goal: 'Rebuild an attacker\'s path on a Windows domain from raw event logs alone.',
  objectives: ['1.1', '1.2'],
  tools: ['Kestrel Terminal (Get-WinEvent, Chainsaw, Hayabusa)', 'Kestrel EDR', 'Kestrel Search', 'SOC Console', 'Sysmon', 'Event Viewer'],
  deliverable: 'Windows event ID cheat sheet + incident ticket',
  days: [
    {
      n: 1,
      title: 'The Windows Security log',
      summary: 'Read the key event IDs (4624, 4625, 4688, 4720, 4732, 4740, 4771, 1102 and more) and find them in exported logs with Get-WinEvent in Kestrel Terminal.',
      learn: { html: `
<p>Almost every attack on a Windows network ends up touching an account: someone logs on, gets a Kerberos ticket, creates a user, adds a user to a group, starts a process or installs something that survives a reboot. Windows writes a record of each of those actions into its event logs. This week you learn to read those records well enough to rebuild an attacker's path from them alone. Today is the foundation: the Windows <strong>Security log</strong>, the event IDs that matter most to a SOC, and how to find them fast.</p>

<h4>Where Windows logs live</h4>
<p>Windows keeps its logs as <code>.evtx</code> files in <code>C:\\Windows\\System32\\winevt\\Logs</code>. The ones you will use most:</p>
<table>
<tr><th>Log</th><th>What it holds</th><th>Who can write to it</th></tr>
<tr><td>Security</td><td>Logons, Kerberos and NTLM authentication, account and group changes, process creation, object access. Controlled by audit policy.</td><td>Only the Local Security Authority (LSASS). Applications cannot write here, which makes it the most trusted log on the box.</td></tr>
<tr><td>System</td><td>Service installs (7045), service start and stop, driver loads, the log-cleared event 104, shutdowns.</td><td>Windows components such as the Service Control Manager.</td></tr>
<tr><td>Application</td><td>Messages from installed programs (antivirus, databases, backup software).</td><td>Any registered application.</td></tr>
<tr><td>Applications and Services Logs</td><td>Per-component logs such as <code>Microsoft-Windows-Sysmon/Operational</code>, <code>Microsoft-Windows-PowerShell/Operational</code>, <code>Microsoft-Windows-TaskScheduler/Operational</code> and <code>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</code>.</td><td>The component that owns the log.</td></tr>
</table>
<p>A <strong>domain controller</strong> (DC) is a server that runs Active Directory and answers authentication requests for the whole domain. At Kestrel those are KST-DC-01 (10.20.1.10) and KST-DC-02 (10.20.1.11). Remember this split, because it decides where you look: the DC records that it <em>checked a password or issued a ticket</em>; the server or workstation the user reached records the <em>logon itself</em>. A user who signs in to KST-FS-01 leaves a Kerberos event on a DC and a 4624 on KST-FS-01.</p>

<h4>Audit policy decides what you get</h4>
<p>The Security log only contains what the <strong>audit policy</strong> asks for. Modern Windows uses Advanced Audit Policy, set by Group Policy under Computer Configuration, Windows Settings, Security Settings, Advanced Audit Policy Configuration. You can see the effective policy on a host with <code>auditpol /get /category:*</code>. Several events this week are off by default, and an analyst who does not know that will wrongly conclude "it didn't happen":</p>
<table>
<tr><th>Event</th><th>Subcategory that must be enabled</th><th>Extra setting</th></tr>
<tr><td>4688 process creation</td><td>Detailed Tracking: Audit Process Creation</td><td>The command line is only recorded if the policy "Include command line in process creation events" is on (Administrative Templates, System, Audit Process Creation).</td></tr>
<tr><td>4697 service installed</td><td>System: Audit Security System Extension</td><td>None. The System log's 7045 is written regardless.</td></tr>
<tr><td>4698 scheduled task created</td><td>Object Access: Audit Other Object Access Events</td><td>None.</td></tr>
<tr><td>4662 directory object access</td><td>DS Access: Audit Directory Service Access</td><td>An auditing entry (SACL) on the object, used on Wednesday for DCSync.</td></tr>
</table>
<p>At Kestrel, Group Policy enables all of the above on servers and workstations, and the Splunk forwarders send the Security, System, Sysmon and PowerShell logs to KST-SPLUNK-01 within seconds.</p>

<h4>Anatomy of an event</h4>
<p>Every event has two halves. The <strong>System</strong> section is the same for all events: provider, event ID, time, computer, and a record number. The <strong>EventData</strong> section holds named fields that differ per event ID. Event Viewer shows a friendly "General" view, but the XML view (Details tab, XML View) shows the real field names, and those names are what Splunk, Elastic, Sigma rules and Get-WinEvent use.</p>
<pre class="data">&lt;Event&gt;
  &lt;System&gt;
    &lt;Provider Name="Microsoft-Windows-Security-Auditing" /&gt;
    &lt;EventID&gt;4624&lt;/EventID&gt;
    &lt;TimeCreated SystemTime="2027-01-18T15:40:11.4821936Z" /&gt;
    &lt;EventRecordID&gt;8812405&lt;/EventRecordID&gt;
    &lt;Channel&gt;Security&lt;/Channel&gt;
    &lt;Computer&gt;KST-FS-01.corp.kestrelmfg.example&lt;/Computer&gt;
  &lt;/System&gt;
  &lt;EventData&gt;
    &lt;Data Name="SubjectUserName"&gt;KST-FS-01$&lt;/Data&gt;
    &lt;Data Name="TargetUserName"&gt;adm_jsmith&lt;/Data&gt;
    &lt;Data Name="TargetDomainName"&gt;KESTREL&lt;/Data&gt;
    &lt;Data Name="TargetLogonId"&gt;0x3a41f2c&lt;/Data&gt;
    &lt;Data Name="LogonType"&gt;10&lt;/Data&gt;
    &lt;Data Name="AuthenticationPackageName"&gt;Negotiate&lt;/Data&gt;
    &lt;Data Name="WorkstationName"&gt;KST-IT-WS-002&lt;/Data&gt;
    &lt;Data Name="IpAddress"&gt;10.10.40.12&lt;/Data&gt;
    &lt;Data Name="ElevatedToken"&gt;%%1842&lt;/Data&gt;
  &lt;/EventData&gt;
&lt;/Event&gt;</pre>
<p>Three things to notice. First, <code>SystemTime</code> ends in <code>Z</code>: the stored time is <strong>UTC</strong>. Event Viewer converts it to the local time zone when it displays it, so a Kestrel analyst sees 09:40:11 (CST, UTC-6) in the General tab and 15:40:11Z in the XML. Always write down which one you used. Second, values such as <code>%%1842</code> are message codes that Event Viewer replaces with text ("Yes"). Third, there are two accounts: the <strong>Subject</strong> is who reported or performed the action, the <strong>Target</strong> is who it was done to. For 4624 the Subject is usually the computer itself and the Target is the user who logged on.</p>

<h4>Logon events: 4624, 4625, 4634, 4647, 4648, 4672</h4>
<div class="lesson-video" data-video="w02d1-windows-events"></div>
<p><strong>4624</strong> means an account successfully logged on to the computer that wrote the event. The most important field is <code>LogonType</code>, which tells you how:</p>
<table>
<tr><th>Type</th><th>Name</th><th>What causes it</th><th>Analyst notes</th></tr>
<tr><td>2</td><td>Interactive</td><td>Keyboard at the console, or a KVM or hypervisor console.</td><td>On a server, someone was physically or virtually at the console.</td></tr>
<tr><td>3</td><td>Network</td><td>Access to a share, a remote admin tool, WMI, WinRM, PsExec-style tools.</td><td>The most common type and the main lateral-movement type. Check the source IP.</td></tr>
<tr><td>4</td><td>Batch</td><td>Scheduled task running as a user.</td><td>A new account running batch logons can mean a new scheduled task.</td></tr>
<tr><td>5</td><td>Service</td><td>A service starting under an account.</td><td>A service account logging on with type 5 on a host it has never used is a pivot.</td></tr>
<tr><td>7</td><td>Unlock</td><td>Unlocking a locked workstation.</td><td>Mostly noise.</td></tr>
<tr><td>8</td><td>NetworkCleartext</td><td>Password sent in clear text to the host (IIS basic auth, some scripts).</td><td>The password crossed the wire; ask why.</td></tr>
<tr><td>9</td><td>NewCredentials</td><td><code>runas /netonly</code> and tools that do the same.</td><td>The local session stays the same user; network access uses other credentials. Attack tools use this.</td></tr>
<tr><td>10</td><td>RemoteInteractive</td><td>Remote Desktop (RDP).</td><td>Pair it with the source IP. RDP into a server from a user workstation is worth a look.</td></tr>
<tr><td>11</td><td>CachedInteractive</td><td>Logon with cached domain credentials when no DC is reachable.</td><td>Normal on laptops off the network.</td></tr>
</table>
<p>Each logon gets a <strong>Logon ID</strong> (<code>TargetLogonId</code>, a hex number such as <code>0x3a41f2c</code>). Every later action in that session (process creation, privilege use, logoff) carries the same Logon ID, so it is the thread you pull to see everything one session did on one host. <strong>4634</strong> is "an account was logged off" and closes the session; <strong>4647</strong> is "user initiated logoff", written when a user actively signs out of an interactive or RDP session. Network logons (type 3) usually show 4634 within seconds and no 4647.</p>
<p><strong>4672</strong>, "special privileges assigned to new logon", is written right after a 4624 when the account holds powerful rights such as <code>SeDebugPrivilege</code>, <code>SeBackupPrivilege</code> or <code>SeTcbPrivilege</code>. In practice it means "an administrator-equivalent account just logged on". A 4672 for an account that should not be an admin is a strong signal.</p>
<p><strong>4648</strong>, "a logon was attempted using explicit credentials", is written on the machine where someone typed or supplied <em>different</em> credentials: <code>runas</code>, a "connect as" prompt, <code>Enter-PSSession -Credential</code>, or an attack tool passing a stolen password. It names both the logged-on user and the account whose credentials were used, plus the target server. It is one of the few events that shows lateral movement from the <em>source</em> side.</p>

<h4>Failed logons: 4625 and its status codes</h4>
<p><strong>4625</strong> means a logon failed. The reason is in two fields, <code>Status</code> and <code>SubStatus</code>. Status <code>0xC000006D</code> just means "bad user name or password"; the SubStatus says which:</p>
<table>
<tr><th>Code</th><th>Meaning</th><th>What it suggests</th></tr>
<tr><td>0xC0000064</td><td>User name does not exist</td><td>Typos, or an attacker guessing user names. Many of these from one source is user enumeration.</td></tr>
<tr><td>0xC000006A</td><td>Correct user name, wrong password</td><td>Typos, a stale saved password, or guessing against a real account.</td></tr>
<tr><td>0xC0000234</td><td>Account is locked out</td><td>Attempts keep coming after lockout: a script or a device with an old password.</td></tr>
<tr><td>0xC0000072</td><td>Account is disabled</td><td>Someone is trying a disabled account, such as a departed employee's.</td></tr>
<tr><td>0xC000006F</td><td>Outside allowed logon hours</td><td>Policy working as designed, or an off-hours attempt.</td></tr>
<tr><td>0xC0000070</td><td>Not allowed from this workstation</td><td>Account restricted to certain hosts.</td></tr>
<tr><td>0xC0000071</td><td>Password expired</td><td>Usually harmless.</td></tr>
<tr><td>0xC0000193</td><td>Account expired</td><td>Contractor or temporary account past its end date.</td></tr>
<tr><td>0xC0000224</td><td>User must change password at next logon</td><td>Usually harmless, fresh reset.</td></tr>
<tr><td>0xC000015B</td><td>Logon type not granted</td><td>For example, a service account denied interactive logon is tried interactively.</td></tr>
</table>
<p>In the XML these values are written in lower case (<code>0xc000006a</code>). That matters when you write an exact-match query.</p>
<div class="callout"><strong>Analyst tip:</strong> Remote Desktop with Network Level Authentication checks the password before the session is built, so a <em>failed</em> RDP attempt is usually logged as 4625 with LogonType 3, not 10. A <em>successful</em> RDP logon shows a type 3 and then a type 10. If you search only for type 10 failures you will miss RDP password guessing.</div>

<h4>Account and group management</h4>
<p>These are written on the computer that holds the account: a DC for domain accounts, the local machine for local accounts.</p>
<table>
<tr><th>ID</th><th>Meaning</th><th>Why the SOC cares</th></tr>
<tr><td>4720</td><td>User account created</td><td>Attackers create accounts for persistence. Check for a ticket.</td></tr>
<tr><td>4722</td><td>User account enabled</td><td>Usually follows 4720 within the same second. Re-enabling an old disabled account is a classic persistence trick.</td></tr>
<tr><td>4723</td><td>User tried to change their own password</td><td>Normal.</td></tr>
<tr><td>4724</td><td>Attempt to reset another account's password</td><td>A help desk action, or an attacker taking over an account.</td></tr>
<tr><td>4725</td><td>User account disabled</td><td>Offboarding, or an attacker locking defenders out.</td></tr>
<tr><td>4726</td><td>User account deleted</td><td>Cleanup by IT, or an attacker removing evidence.</td></tr>
<tr><td>4738</td><td>User account changed</td><td>Look for flags such as "Don't require preauth" being set.</td></tr>
<tr><td>4740</td><td>User account locked out</td><td>Written on the DC that processed the lockout (the PDC emulator holds the authoritative copy). <code>Caller Computer Name</code> tells you where the bad attempts came from.</td></tr>
<tr><td>4767</td><td>User account unlocked</td><td>Help desk action; Subject is who unlocked it.</td></tr>
</table>
<p>Group membership changes are split by the <strong>scope</strong> of the group, which is a favorite exam detail:</p>
<table>
<tr><th>ID</th><th>Group scope</th><th>Examples</th></tr>
<tr><td>4728</td><td>Security-enabled <strong>global</strong> group</td><td>Domain Admins, Finance-AP</td></tr>
<tr><td>4732</td><td>Security-enabled <strong>local</strong> group (domain local on a DC, or a member computer's local group)</td><td>Builtin Administrators, Print Operators, Backup Operators, Remote Desktop Users, a server's local Administrators group</td></tr>
<tr><td>4756</td><td>Security-enabled <strong>universal</strong> group</td><td>Enterprise Admins, Schema Admins, many company-wide groups</td></tr>
</table>
<p>The matching removals are 4729, 4733 and 4757. When a <em>local</em> account is added to a local group, the member name in 4732 is often just "-" with a SID; match the SID to the 4720 that created the account.</p>

<h4>Kerberos and NTLM on the domain controller</h4>
<p>Kerberos is the default authentication protocol in Active Directory. A user first proves who they are to the DC and gets a <strong>ticket-granting ticket (TGT)</strong>. When they want to reach a service (a file share, SQL Server), they show the TGT and get a <strong>service ticket</strong> for that service. Wednesday covers the attacks; today, learn the events:</p>
<table>
<tr><th>ID</th><th>Meaning</th><th>Key fields</th></tr>
<tr><td>4768</td><td>A TGT was requested</td><td><code>TargetUserName</code>, <code>IpAddress</code>, <code>Status</code> (0x0 success, 0x6 user unknown, 0x12 account disabled, locked or expired), <code>TicketEncryptionType</code>, <code>PreAuthType</code></td></tr>
<tr><td>4769</td><td>A service ticket was requested</td><td><code>TargetUserName</code> (who asked), <code>ServiceName</code> (for what), <code>TicketEncryptionType</code> (0x12 AES256, 0x11 AES128, 0x17 RC4)</td></tr>
<tr><td>4771</td><td>Kerberos pre-authentication failed</td><td><code>Status</code> 0x18 means wrong password. This is the Kerberos version of a bad-password 4625.</td></tr>
<tr><td>4776</td><td>The DC validated credentials with NTLM</td><td><code>TargetUserName</code>, <code>Workstation</code>, <code>Status</code> (0x0 success, 0xC000006A bad password, 0xC0000064 no such user)</td></tr>
</table>
<p>Because a wrong domain password usually shows up on the DC as 4771 (Kerberos) or 4776 (NTLM), password attacks against domain accounts are often <em>invisible</em> in 4625 on the DC itself. Look at all three.</p>

<h4>Processes, services and tasks</h4>
<p><strong>4688</strong> records a new process: <code>NewProcessName</code> (full path), <code>ParentProcessName</code> (the creator, shown as "Creator Process Name"), <code>CommandLine</code> if enabled, the Logon ID of the session, and <code>TokenElevationType</code>. That last field tells you whether the process ran elevated: <code>%%1936</code> (type 1, full token with UAC off or a built-in admin), <code>%%1937</code> (type 2, elevated, "Run as administrator") and <code>%%1938</code> (type 3, limited, normal non-elevated). Sysmon event 1 (tomorrow) is richer, but 4688 exists on every Windows host without extra software.</p>
<p><strong>4697</strong> (Security) and <strong>7045</strong> (System) both mean a new service was installed. Attackers love services because they run as SYSTEM and start at boot; PsExec-style tools also create a short-lived service on every target. Read the service file name: a binary in <code>C:\\Windows\\Temp</code>, <code>C:\\Users\\Public</code> or <code>C:\\ProgramData</code>, or a command line containing <code>cmd /c</code> or <code>powershell</code>, is suspicious.</p>
<p><strong>4698</strong> means a scheduled task was created. The event includes the full task XML in <code>TaskContent</code>, so you can read the command, the trigger (boot, logon, time) and the account it runs as. Related: 4699 deleted, 4702 updated.</p>

<h4>Anti-forensics: 1102 and 104</h4>
<p><strong>1102</strong> in the Security log means "the audit log was cleared" and names who cleared it. <strong>104</strong> in the System log means another log (System, Application, and so on) was cleared. Legitimate clearing is rare in a managed environment, so treat either as high priority. The event is written as the first record of the newly empty log, so everything before it on that host is gone. The only copy left is what your forwarders already sent to the SIEM, which is the strongest argument for central log collection you will ever see.</p>

<h4>Finding events: Event Viewer</h4>
<p>In Event Viewer, select a log and choose <strong>Filter Current Log</strong>. You can type a list of IDs (<code>4624,4625,4634</code>) or a range (<code>4720-4726</code>) and pick a time range. For field-level filters, open the XML tab of the filter dialog, choose "Edit query manually", and write XPath:</p>
<pre class="data">&lt;QueryList&gt;
  &lt;Query Id="0" Path="Security"&gt;
    &lt;Select Path="Security"&gt;
      *[System[(EventID=4625)]] and *[EventData[Data[@Name='SubStatus']='0xc000006a']]
    &lt;/Select&gt;
  &lt;/Query&gt;
&lt;/QueryList&gt;</pre>
<p>Save useful filters as a <strong>Custom View</strong>. To open an exported log from another machine, use Action, Open Saved Log, and pick the <code>.evtx</code> file.</p>

<h4>Finding events: Get-WinEvent</h4>
<p>PowerShell's <code>Get-WinEvent</code> is faster than Event Viewer and scriptable. Always filter at the source with <code>-FilterHashtable</code> or <code>-FilterXPath</code> rather than piping everything to <code>Where-Object</code>, which reads every event first and is very slow on a large log.</p>
<pre class="data">Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)}

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4722,4724,4728,4732,4756} -MaxEvents 50

Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='10']]"

Get-WinEvent -FilterHashtable @{Path='C:\\Cases\\KST-FS-01-Security.evtx'; Id=4688}</pre>
<p>To work with the named fields, convert each event to XML and build an object. This example counts failed logons by user and reason:</p>
<pre class="data">Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | ForEach-Object {
  $x = [xml]$_.ToXml(); $d = @{}
  $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{ Time = $_.TimeCreated; User = $d.TargetUserName; Sub = $d.SubStatus; Ip = $d.IpAddress }
} | Group-Object User, Sub | Sort-Object Count -Descending | Select-Object Count, Name</pre>
<p>On a host without PowerShell remoting, the built-in <code>wevtutil</code> does similar work: <code>wevtutil qe Security /q:"*[System[(EventID=4740)]]" /c:10 /rd:true /f:text</code> prints the 10 newest lockouts as text.</p>
<p><strong>DeepBlueCLI</strong> is a free PowerShell script that reads Security, System and PowerShell logs (live or from an <code>.evtx</code> file) and flags common patterns such as log clearing, new admin accounts, password spraying and suspicious service installs: <code>.\\DeepBlue.ps1 .\\Security.evtx</code>. It is a quick first pass, not a substitute for reading the events.</p>

<h4>Exam angle</h4>
<div class="callout"><strong>Exam tip:</strong> CySA+ questions give you a short log excerpt and ask what happened or what to do next. Know the logon types (3 network, 10 RDP, 2 interactive, 5 service), know that 4625 SubStatus 0xC0000064 means the user does not exist and 0xC000006A means the password is wrong, know that 4720 plus 4732 to Administrators is persistence, and know that 1102 means someone is covering tracks. When an answer choice says "check the Security log on the DC" versus "check the Security log on the target server", ask yourself which machine actually wrote the event.</div>
` },
      lab: {
        title: 'Event ID drill: Monday\'s exports in Get-WinEvent',
        intro: `<p>It is Monday 2027-01-18. Your queue has a lockout ticket for Maria Reyes, and Marcus Chen has exported logs from three hosts to the offline forensic workstation KST-IT-WS-014: the Security logs of KST-DC-01 and KST-FS-01, and the Security and System logs of KST-ENG-WS-007, which someone cleared overnight. He also exported what Splunk received from KST-ENG-WS-007 before the clear. Every answer below comes from those files, which you read with <code>Get-WinEvent -Path</code> and <code>Import-Csv</code> in Kestrel Terminal. The workstation runs in UTC; Kestrel is UTC-6, so 15:40Z is 09:40 CST.</p>
<div class="callout"><strong>Analyst tip:</strong> Kestrel Terminal reads exported logs only, so put the file in the hash table: <code>-FilterHashtable @{Path='.\\KST-DC-01_Security.evtx'; Id=4740}</code> (<code>LogName='Security'</code> will not find the exports). You can also filter at the source with <code>-Path</code> and <code>-FilterXPath "*[System[EventID=4740]]"</code> (field filters work too: <code>EventData[Data[@Name='SubStatus']='0xc0000064']</code>), or pipe to <code>Where-Object { $_.Id -eq 4625 -and $_.Message -match 'adm_' }</code>. Use <code>Format-List</code> to read one event in full and <code>Measure-Object</code> or <code>(...).Count</code> to count.</div>`,
        tools: [{ id: 'terminal', scenario: 'w02-security-log', label: 'Open KST-IT-WS-014 in Kestrel Terminal' }],
        data: `<p><strong>Help desk note on the mreyes ticket:</strong> "Maria changed her password Friday afternoon. Laptop KST-LT-0442 was asleep over the weekend and reconnected to VPN this morning."</p>`,
        steps: [
          { text: 'Open the forensic workstation, cd to C:\\Cases\\INC-2027-0118, read README.txt, and run Group-Object Id on each .evtx file to see which event IDs each log holds.', min: 8 },
          { text: 'In KST-DC-01_Security.evtx, filter 4771 and 4740 for mreyes and work out why she was locked out and from where. Answer tasks 1 to 4.', min: 12 },
          { text: 'Filter KST-DC-01 for the account management IDs (4720, 4722, 4725, 4728, 4732, 4756) and name the group scope behind each group add. Answer task 5.', min: 6 },
          { text: 'In KST-FS-01_Security.evtx, find the failures before adm_jsmith\'s logon, then follow Logon ID 0x3a41f2c from the RDP logon to the logoff. Answer tasks 6 to 8.', min: 14 },
          { text: 'Read the first records of the two local KST-ENG-WS-007 exports with -Oldest, then find the service install in the Splunk CSV with Import-Csv. Answer tasks 9 and 10.', min: 12 },
          { text: 'Save the three one-liners you found most useful in your notes, and for each task you missed find the event and field that hold the answer.', min: 6 }
        ],
        tasks: [
          { q: 'How many failed Kerberos pre-authentication events for mreyes led to her lockout in the KST-DC-01 export?', accept: ['5', 'five'], hint: 'Get-WinEvent -Path .\\KST-DC-01_Security.evtx -FilterXPath "*[System[EventID=4771]]" | Where-Object { $_.Message -match \'mreyes\' } | Measure-Object', explain: 'Five 4771 events (13:58:02 to 13:58:31Z), and the 4740 lockout is written in the same second as the fifth. Kestrel\'s lockout threshold is five bad attempts. The export holds three other 4771s for other users, one each: ordinary typos, which is why you filter on the account and not just the ID.' },
          { q: 'What Kerberos failure code do those events show?', accept: ['0x18', '18', '0x00000018', 'KDC_ERR_PREAUTH_FAILED'], hint: 'Read one of the 4771 events with Format-List and look at Failure Code.', explain: '0x18 (KDC_ERR_PREAUTH_FAILED) means the password was wrong. The account exists and is enabled; the password presented was not the current one.' },
          { q: 'Which computer sent the bad passwords that locked mreyes out?', accept: ['KST-LT-0442', 'kst-lt-0442.corp.kestrelmfg.example'], hint: 'The 4740 has a field that names the source computer. In the XML it is stored as TargetDomainName.', explain: 'Caller Computer Name in the 4740 is KST-LT-0442, her own laptop, and the 4771s came from 10.60.14.22 in the VPN pool. Together with the help desk note, this is a stale cached password after Friday\'s change, not an attack. Fix: sign out and back in on the laptop and update saved credentials. Note the XML quirk: 4740 stores the caller computer in TargetDomainName, which is the field name you will search on Thursday.' },
          { q: 'Which account unlocked mreyes and reset her password?', accept: ['adm_jsmith', 'kestrel\\adm_jsmith'], hint: '4767 and 4724 each have a Subject.', explain: 'adm_jsmith is the Subject of both 4767 (unlock, 14:21:05Z) and 4724 (password reset, 14:21:40Z). The Subject is the account that performed the action; the Target is the account it was done to. Her next 4768 at 14:25:12Z succeeds.' },
          { q: 'Which event ID records svc_print being added to Print Operators?', accept: ['4732'], hint: 'Where-Object { $_.Message -match \'Print Operators\' } and read the Id column.', explain: '4732 is the event for security-enabled local groups, which includes the builtin domain local groups on a DC (Administrators, Print Operators, Backup Operators). The same export shows 4728 for the global group Finance-AP and 4756 for the universal group VPN-Remote.' },
          { q: 'Which user name in the KST-FS-01 failures does not exist in the domain?', accept: ['adm_jsmtih', 'kestrel\\adm_jsmtih'], hint: 'Filter 4625 on Sub Status 0xc0000064.', explain: 'adm_jsmtih (a typo) failed with SubStatus 0xc0000064, user name does not exist. The next failure, 0xc000006a, was the real account with a wrong password. Both came from Jordan Smith\'s IT workstation seconds before his successful logon: benign. The other two 4625s in the export (bcole and smills) are single wrong passwords followed by a success.' },
          { q: 'What logon type is adm_jsmith\'s Remote Desktop session on KST-FS-01?', accept: ['10', 'type 10', 'logon type 10', 'remoteinteractive', 'remote interactive'], hint: 'Find the 4624 whose New Logon ID is 0x3a41f2c.', explain: 'LogonType 10 is RemoteInteractive (RDP), with Elevated Token Yes and a 4672 in the same second. The type 3 logon one second earlier is the Network Level Authentication check, and the failures before it are type 3 for the same reason.' },
          { q: 'Whose credentials did adm_jsmith supply explicitly during that session?', accept: ['svc_sql', 'kestrel\\svc_sql'], hint: 'Event 4648 in the KST-FS-01 export.', explain: 'The 4648 shows adm_jsmith\'s session (0x3a41f2c) used KESTREL\\svc_sql credentials to reach KST-SQL-01 on port 5985 (WinRM). It may be legitimate admin work, but an admin using a service account\'s password interactively is worth a question to IT: service account passwords should not be in people\'s hands.' },
          { q: 'What is the name of the service installed on KST-ENG-WS-007?', accept: ['UpdaterSvc'], hint: 'The local logs no longer hold it. Import-Csv the Splunk export and look for 4697 or 7045.', explain: 'UpdaterSvc, running C:\\Windows\\Temp\\upd.exe -svc as LocalSystem with auto start, from 4697 and 7045 at 01:55:47Z in the Splunk copy. The local Security export starts at the 1102 and the local System export at the 104, so neither still holds the install. A service binary in C:\\Windows\\Temp is a strong persistence indicator (T1543.003). Tomorrow you trace how it got there in Kestrel EDR.' },
          { q: 'Which account cleared the Security log on KST-ENG-WS-007?', accept: ['bwells', 'kestrel\\bwells'], hint: 'Get-WinEvent -Path .\\KST-ENG-WS-007_Security.evtx -Oldest -MaxEvents 1 | Format-List', explain: 'The first record of the local Security log is 1102 with Subject KESTREL\\bwells, Logon ID 0x8c31a2, the same session that installed the service in the Splunk copy. That does not prove Brian Wells did it in person; it proves his session was used. Clearing logs is T1685.005, and only the SIEM copy still holds the 4697.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst sees a 4624 event on KST-FS-01 with LogonType 3 and a source address of an engineering workstation. What does LogonType 3 indicate?', options: ['Someone logged on at the server console with a keyboard or a KVM', 'A network logon such as share access or a remote admin tool', 'A Remote Desktop session started from the engineering workstation', 'A scheduled task ran under the account on the file server'], answer: 1, explain: 'Type 3 is Network: SMB share access, WMI, WinRM and PsExec-style tools. Console is type 2, RDP is type 10, scheduled tasks are type 4.' },
        { q: 'A server shows 300 events 4625 in ten minutes from one IP, all with SubStatus 0xC0000064 and a different user name each time. What is the BEST interpretation?', options: ['The accounts are locked out and the source keeps retrying', 'The accounts are outside their allowed logon hours', 'A user\'s device keeps sending a stale saved password', 'Guessing of user names that do not exist (enumeration)'], answer: 3, explain: '0xC0000064 means the user name does not exist. Hundreds of different nonexistent names from one source is user enumeration or a spray built on a guessed name list. A stale password would show 0xC000006A for one real account.' },
        { q: 'An attacker added a compromised account to the domain\'s Domain Admins group. Which event ID should the analyst search for on the domain controllers?', options: ['4732', '4756', '4728', '4720'], answer: 2, explain: 'Domain Admins is a global security group, so the add is 4728. 4732 covers local and builtin domain local groups such as Administrators, 4756 covers universal groups such as Enterprise Admins, and 4720 is account creation.' },
        { q: 'An analyst wants to know whether a suspicious process on a workstation was launched elevated through "Run as administrator". Which 4688 field answers this?', options: ['TokenElevationType', 'SubjectLogonId', 'ParentProcessName', 'TargetUserName'], answer: 0, explain: 'TokenElevationType %%1937 (type 2) means a full elevated token from UAC elevation; %%1938 means a limited token. The Logon ID and parent help tie the process to a session, but do not show elevation.' },
        { q: 'A Tier 1 analyst searches a workstation\'s Security log for evidence of a service installed yesterday and finds no events older than 20 minutes ago. The first event in the log is 1102. What should the analyst do FIRST?', options: ['Close the alert because there is no evidence of a service install in the local log', 'Search the SIEM for events forwarded from that host before the clear, and escalate', 'Re-enable auditing on the host', 'Ask the user whether they cleared the log'], answer: 1, explain: 'The 1102 means the log was cleared, so local absence of evidence is meaningless. The forwarded copy in the SIEM is the evidence, and log clearing on its own justifies escalation. Asking the user may tip off an intruder using their account.' },
        { q: 'Which event is written on the machine where a user supplied different credentials with runas, and is useful for spotting lateral movement from the source side?', options: ['4672', '4776', '4634', '4648'], answer: 3, explain: '4648 (logon attempted using explicit credentials) is recorded on the source machine and names both the current user and the account whose credentials were used, plus the target server.' },
        { q: 'A help desk ticket says a user keeps getting locked out every morning. Which field in event 4740 helps the analyst find the cause fastest?', options: ['Subject Account Name', 'Security ID', 'Caller Computer Name', 'Logon ID'], answer: 2, explain: 'Caller Computer Name is the machine that sent the bad passwords. It often points to a phone, a laptop with a stale saved password, or a mapped drive. The Subject is usually the DC itself.' },
        { q: 'An analyst searches Security logs on all workstations for scheduled task creation and gets zero results for the last 90 days, even though IT creates tasks weekly. What is the MOST likely explanation?', options: ['Audit Other Object Access Events is not enabled, so 4698 is not generated', 'Scheduled tasks are only logged in the System log as 7045, never in the Security log', 'Event 4698 is only written on domain controllers', 'Scheduled tasks never generate events'], answer: 0, explain: '4698 requires the Object Access subcategory "Audit Other Object Access Events". Without it the Security log is silent on task creation. 7045 is service installation, not scheduled tasks.' },
        { q: 'On a domain controller, which event shows that a user typed the wrong password while signing in to a domain-joined workstation using Kerberos?', options: ['4625 with SubStatus 0xC000006A', '4740 with Caller Computer Name', '4769 with encryption type 0x17', '4771 with failure code 0x18'], answer: 3, explain: 'With Kerberos, the DC logs a failed pre-authentication as 4771, and 0x18 means bad password. The 4625 is written on the workstation itself. 4740 is only written if the threshold is reached.' },
        { q: 'An analyst reviewing a 4624 notes the TimeCreated SystemTime value 2027-01-18T15:40:11Z. Kestrel is in America/Chicago during winter. What local time did the logon occur?', options: ['21:40 CST', '15:40 CST', '09:40 CST', '10:40 CST'], answer: 2, explain: 'The Z means UTC. CST is UTC-6 in winter, so 15:40Z is 09:40 CST. Always record which time zone you are using in a ticket.' }
      ] },
      submit: { prompt: 'Write the ticket note you would attach to the KST-ENG-WS-007 events you found today (4697 and 7045 in the Splunk copy, 1102 and 104 at the start of the local logs). Include: a one-sentence summary; what each event (4697, 7045, 1102, 104) tells you and why the order matters; the disposition and priority you would assign under the Kestrel severity standard, with your reason; the two most important things you would check next and where (which log, which host, which tool); and whether you escalate.', minWords: 250, rubric: ['Correctly explains 4697/7045 as a new auto-start SYSTEM service from a suspicious path', 'Explains that 1102 and 104 mean the local logs were cleared and the SIEM copy is the remaining evidence', 'Assigns a defensible priority (P2 or higher) and escalates, with a reason tied to the evidence', 'Names concrete next checks with the right host and log (for example Sysmon on KST-ENG-WS-007, EDR process tree, upd.exe hash)', 'Uses UTC and local time correctly and avoids accusing the user without evidence'] }
    },
    {
      n: 2,
      title: 'Sysmon and process behavior',
      summary: 'Learn what Sysmon records and how it is tested, then rebuild a real attack\'s parent-child process tree in Kestrel EDR.',
      learn: { html: `
<p>Yesterday's Security log tells you who logged on and what accounts changed. It is weak on <em>what happened on the host after that</em>: 4688 gives you a process and its parent, but no file hashes, no network connections, no registry changes and no sign of one process reaching into another. <strong>Sysmon</strong> (System Monitor) fills that gap. It is a free Microsoft Sysinternals tool made of a driver and a service that write detailed host events to their own log. Kestrel runs Sysmon on all servers and on Engineering workstations, alongside the EDR.</p>

<h4>Installing and configuring Sysmon</h4>
<p>Sysmon is configured with an XML file that says which events to record and which to filter out. Without a good configuration it either misses things or floods the SIEM. Most teams start from a community configuration such as SwiftOnSecurity's <code>sysmon-config</code> or Olaf Hartong's <code>sysmon-modular</code>, then tune it.</p>
<pre class="data">sysmon64.exe -accepteula -i sysmonconfig-export.xml     install with a configuration
sysmon64.exe -c sysmonconfig-new.xml                    load a new configuration
sysmon64.exe -c                                         print the running configuration
sysmon64.exe -u                                         uninstall</pre>
<p>Events land in <strong>Applications and Services Logs, Microsoft, Windows, Sysmon, Operational</strong>, whose channel name is <code>Microsoft-Windows-Sysmon/Operational</code>. All Sysmon timestamps are in UTC in the <code>UtcTime</code> field.</p>
<pre class="data">Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 20

Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=3] and EventData[Data[@Name='DestinationPort']='4444']]"</pre>
<p>A configuration rule looks like this. It records network connections made by PowerShell and by anything running from a user's Temp folder:</p>
<pre class="data">&lt;Sysmon schemaversion="4.90"&gt;
  &lt;HashAlgorithms&gt;SHA256,IMPHASH&lt;/HashAlgorithms&gt;
  &lt;EventFiltering&gt;
    &lt;RuleGroup name="" groupRelation="or"&gt;
      &lt;NetworkConnect onmatch="include"&gt;
        &lt;Image condition="end with"&gt;powershell.exe&lt;/Image&gt;
        &lt;Image condition="contains"&gt;\\AppData\\Local\\Temp\\&lt;/Image&gt;
      &lt;/NetworkConnect&gt;
    &lt;/RuleGroup&gt;
  &lt;/EventFiltering&gt;
&lt;/Sysmon&gt;</pre>
<p>An <code>include</code> rule logs only matches; an <code>exclude</code> rule logs everything except matches. Attackers who get admin rights can read the configuration (it is stored in the registry) and choose paths you excluded, so treat exclusions as a weakness to review.</p>

<h4>The Sysmon event IDs you need</h4>
<table>
<tr><th>ID</th><th>Name</th><th>What it gives you</th><th>Typical attacker use it catches</th></tr>
<tr><td>1</td><td>Process creation</td><td><code>Image</code>, <code>CommandLine</code>, <code>ParentImage</code>, <code>ParentCommandLine</code>, <code>User</code>, <code>IntegrityLevel</code>, <code>Hashes</code>, <code>OriginalFileName</code>, <code>ProcessGuid</code>, <code>ParentProcessGuid</code>, <code>LogonId</code></td><td>Malicious execution, living-off-the-land binaries, renamed tools</td></tr>
<tr><td>3</td><td>Network connection</td><td>Process, source and destination IP and port, protocol, <code>Initiated</code> (true for outbound), hostname</td><td>Command and control, downloads, lateral movement</td></tr>
<tr><td>7</td><td>Image loaded</td><td>Which DLL a process loaded, its hash and whether it is signed</td><td>DLL side-loading, unsigned DLLs in odd folders. Very noisy; usually filtered tightly.</td></tr>
<tr><td>8</td><td>CreateRemoteThread</td><td><code>SourceImage</code> started a thread inside <code>TargetImage</code>, with the start address and module</td><td>Process injection</td></tr>
<tr><td>10</td><td>Process access</td><td><code>SourceImage</code> opened <code>TargetImage</code> with <code>GrantedAccess</code> rights and a <code>CallTrace</code></td><td>Credential dumping from lsass.exe</td></tr>
<tr><td>11</td><td>File create</td><td>Process and <code>TargetFilename</code></td><td>Dropped payloads, staged data, startup-folder persistence</td></tr>
<tr><td>12</td><td>Registry object create or delete</td><td>Key created or deleted, by which process</td><td>Persistence and UAC-bypass keys</td></tr>
<tr><td>13</td><td>Registry value set</td><td><code>TargetObject</code> (full value path) and <code>Details</code> (the data written)</td><td>Run keys, service ImagePath, hijacked handlers</td></tr>
<tr><td>14</td><td>Registry key or value rename</td><td>Old and new name</td><td>Rare; some evasion tricks</td></tr>
<tr><td>22</td><td>DNS query</td><td><code>QueryName</code>, <code>QueryResults</code>, the process that asked</td><td>Links a domain to the exact process, which network logs cannot do</td></tr>
<tr><td>23</td><td>File delete (archived)</td><td>Deleted file, its hash, and a saved copy in the configured archive folder</td><td>Attackers deleting their tools; you keep a copy</td></tr>
<tr><td>26</td><td>File delete detected</td><td>Same as 23 but logs only, no copy kept</td><td>Same, with less disk cost</td></tr>
</table>
<p>Others exist (5 process terminated, 6 driver loaded, 15 alternate data stream, 17 and 18 named pipes, 19 to 21 WMI subscriptions, 25 process tampering) and you will meet some later in the course.</p>

<h4>Fields that make Sysmon powerful</h4>
<ul>
<li><strong>ProcessGuid.</strong> Windows reuses process IDs quickly, so PID 4012 at 09:00 and PID 4012 at 09:05 can be different programs. Sysmon gives every process a unique GUID and records the parent's GUID. Build trees with GUIDs, not PIDs.</li>
<li><strong>Hashes.</strong> A SHA256 (and often an import hash) of the executable, which you can search in threat intelligence and across the fleet.</li>
<li><strong>OriginalFileName.</strong> The name compiled into the file's version information. If <code>Image</code> is <code>C:\\Users\\Public\\notepad.exe</code> but <code>OriginalFileName</code> is <code>PowerShell.EXE</code>, someone renamed PowerShell to hide it.</li>
<li><strong>IntegrityLevel.</strong> Low, Medium (a normal user process), High (elevated admin) or System. A process jumping from Medium to High without a consent prompt is a UAC bypass.</li>
<li><strong>LogonId.</strong> Ties the process back to the Security log's 4624 for the same session.</li>
</ul>

<h4>Parent-child process trees</h4>
<p>Most host investigations come down to one question: <em>does this parent normally start this child?</em> Learn the normal Windows family tree, because anything that breaks it stands out.</p>
<table>
<tr><th>Normal relationship</th><th>Why it matters</th></tr>
<tr><td>wininit.exe starts services.exe and lsass.exe</td><td>There is exactly one lsass.exe, in System32, child of wininit.exe. A second one, or one elsewhere, is fake.</td></tr>
<tr><td>services.exe starts svchost.exe (always with <code>-k</code> group)</td><td>svchost.exe with any other parent, or outside System32, is a disguise.</td></tr>
<tr><td>winlogon.exe starts userinit.exe, which starts explorer.exe</td><td>explorer.exe is the parent of most things a user launches by clicking.</td></tr>
<tr><td>explorer.exe starts cmd.exe or powershell.exe</td><td>Normal for IT staff; less normal for finance users. Context decides.</td></tr>
</table>
<table>
<tr><th>Suspicious relationship</th><th>Usual meaning</th></tr>
<tr><td>WINWORD.EXE, EXCEL.EXE or OUTLOOK.EXE starting cmd.exe, powershell.exe, mshta.exe, wscript.exe, rundll32.exe or regsvr32.exe</td><td>A malicious document, attachment or macro</td></tr>
<tr><td>WmiPrvSE.exe starting cmd.exe or powershell.exe</td><td>Remote execution over WMI, a common lateral-movement method</td></tr>
<tr><td>services.exe starting cmd.exe, or a randomly named service binary</td><td>Service-based remote execution (PsExec-style)</td></tr>
<tr><td>w3wp.exe (IIS) or sqlservr.exe starting cmd.exe</td><td>Web shell or SQL command execution</td></tr>
<tr><td>A process from <code>AppData\\Local\\Temp</code>, <code>C:\\Users\\Public</code> or <code>C:\\ProgramData</code> with network connections</td><td>Dropped payload calling home</td></tr>
<tr><td>A known auto-elevating binary (fodhelper.exe, computerdefaults.exe, eventvwr.exe) starting an unusual child at High integrity</td><td>UAC bypass (T1548.002)</td></tr>
</table>
<p>To build a tree, start from the suspicious process, take its <code>ParentProcessGuid</code>, find the event 1 whose <code>ProcessGuid</code> matches, and repeat until you reach explorer.exe, services.exe or another normal root. Then go the other way: search for every event 1 whose <code>ParentProcessGuid</code> is your process, and every event 3, 11, 13 and 22 with its <code>ProcessGuid</code>. Write the result as an indented tree; it is the clearest way to show a Tier 2 lead what happened.</p>

<h4>Reading the high-value events</h4>
<p><strong>Event 10 and lsass.exe.</strong> The Local Security Authority process holds credential material for logged-on users. Tools such as Mimikatz open lsass.exe and read its memory (T1003.001). In Sysmon this is event 10 with <code>TargetImage</code> ending in <code>lsass.exe</code>. <code>GrantedAccess</code> is a bitmask of the rights requested: <code>0x1010</code> is PROCESS_QUERY_LIMITED_INFORMATION (0x1000) plus PROCESS_VM_READ (0x10), enough to read memory, and <code>0x1410</code> adds PROCESS_QUERY_INFORMATION. <code>0x1FFFFF</code> is full access. Antivirus, EDR and some Windows components open lsass legitimately, so baseline the normal <code>SourceImage</code> values and alert on the rest. A <code>CallTrace</code> containing <code>UNKNOWN(...)</code> means the call came from memory not backed by a file on disk, a sign of injected code.</p>
<p><strong>Event 8.</strong> One process starting a thread inside another is how classic process injection works (T1055). Legitimate sources exist (some security and accessibility software), but a dropped binary creating a thread in explorer.exe is not one of them. Watch for the target process later making network connections it never made before.</p>
<p><strong>Events 12 and 13.</strong> Registry persistence and tampering show up here: Run and RunOnce keys, service <code>ImagePath</code> values (written by services.exe when a service is created), Winlogon <code>Shell</code> and <code>Userinit</code>, and UAC-bypass handlers such as <code>ms-settings\\Shell\\Open\\command</code> under the user's Classes key. Sysmon writes HKEY_CURRENT_USER as <code>HKU\\&lt;user SID&gt;</code> and the user's Classes hive as <code>HKU\\&lt;user SID&gt;_Classes</code>.</p>
<p><strong>Event 22.</strong> Network logs show that a host resolved a domain; Sysmon shows <em>which process</em> resolved it. A DNS query for a never-seen domain from powershell.exe tells you far more than the same query from a browser.</p>
<p><strong>Events 23 and 26.</strong> When an attacker deletes the dropper or the attachment, event 23 saves a copy in the archive folder named in the configuration's <code>ArchiveDirectory</code> setting, so you can still hash and analyze it. Event 26 records the deletion without keeping the file, which is cheaper on disk.</p>

<h4>Worked example: one line at a time</h4>
<p>Kestrel's detection engineers keep an isolated test VM, KST-LAB-W11-01, for opening suspicious files safely. These two events came from detonating a spreadsheet that a supplier's compromised mailbox sent to Purchasing:</p>
<pre class="data">Event 1  UtcTime 2027-01-12 15:02:44.310  Host KST-LAB-W11-01
  Image: C:\\Windows\\System32\\rundll32.exe
  CommandLine: rundll32.exe
  ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE
  IntegrityLevel: Medium   User: KST-LAB-W11-01\\labuser
Event 3  UtcTime 2027-01-12 15:02:46.902
  Image: C:\\Windows\\System32\\rundll32.exe   Initiated: true
  DestinationIp: 192.0.2.61   DestinationPort: 443</pre>
<p>Three things are wrong. Excel should not start rundll32.exe. rundll32.exe with no arguments has no DLL to run, which usually means something was injected into it after it started. And it immediately connects to an outside IP. Each alone is a lead; together they are a confirmed malicious process. On a production workstation, that would justify isolating the host at once.</p>

<h4>Atomic Red Team: testing safely</h4>
<p>You cannot learn detection from documentation alone; you need to see the events your own environment produces. <strong>Atomic Red Team</strong>, from Red Canary, is an open library of small tests, each mapped to one ATT&amp;CK technique, that reproduce an attacker behavior in a controlled way. The PowerShell module <strong>Invoke-AtomicRedTeam</strong> runs them.</p>
<pre class="data">Import-Module "C:\\AtomicRedTeam\\invoke-atomicredteam\\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest T1053.005 -ShowDetailsBrief           list the tests for a technique
Invoke-AtomicTest T1053.005 -TestNumbers 1 -ShowDetails  read exactly what test 1 will do
Invoke-AtomicTest T1053.005 -TestNumbers 1 -CheckPrereqs check what the test needs
Invoke-AtomicTest T1053.005 -TestNumbers 1               run it
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup      undo what it changed</pre>
<p>Rules that keep testing safe and professional:</p>
<ul>
<li><strong>Only on a lab VM you own or are authorized to test</strong>, isolated from the production network, with a snapshot taken first. Some atomics dump credentials, disable defenses or download files.</li>
<li><strong>Read the test with <code>-ShowDetails</code> before running it.</strong> Test numbers and contents change between releases.</li>
<li><strong>Tell the SOC first</strong> if the VM reports to a shared SIEM, so nobody opens a real incident on your test.</li>
<li><strong>Run the cleanup</strong> and revert the snapshot when done.</li>
<li><strong>Record the time</strong> you ran each test, then find every event it produced. A test that produced nothing is a detection gap, which is a valuable finding.</li>
</ul>
<p>A good loop for each test: run it, find the Sysmon event 1 for the test command, build the process tree from it, list the 3, 11, 13 and 22 events that share its GUID, map them to the ATT&amp;CK technique, and decide which single event would make the best alert.</p>

<h4>Walkthrough: what a scheduled-task test leaves behind</h4>
<p>Suppose you run a T1053.005 atomic that uses <code>schtasks.exe</code> to create a task that starts a command at logon. On a lab VM with Sysmon and full auditing, expect roughly this trail:</p>
<table>
<tr><th>Source</th><th>Event</th><th>What you see</th></tr>
<tr><td>Sysmon</td><td>1</td><td><code>schtasks.exe /create ...</code> with ParentImage powershell.exe (because Invoke-AtomicTest launched it). The command line holds the task name, the action and the trigger.</td></tr>
<tr><td>Security</td><td>4688</td><td>The same process from the Security log's view, with TokenElevationType.</td></tr>
<tr><td>Security</td><td>4698</td><td>The task XML, including the command and the account it runs as.</td></tr>
<tr><td>Sysmon</td><td>11 and 13</td><td>The task file written under <code>C:\\Windows\\System32\\Tasks</code> and registry values under the TaskCache key, both written by svchost.exe hosting the Schedule service.</td></tr>
<tr><td>Task Scheduler Operational</td><td>106</td><td>"Task registered", in <code>Microsoft-Windows-TaskScheduler/Operational</code> if that log is enabled.</td></tr>
</table>
<p>Then run the cleanup and look again: you should see the task file deleted (Sysmon 23 or 26 if your rules cover that folder) and 4699 (task deleted). If any row is missing, write it down. "Our Sysmon configuration does not record writes to the Tasks folder" is exactly the kind of gap a detection engineer wants to hear about.</p>

<h4>Searching Sysmon in the SIEM</h4>
<p>At Kestrel the Splunk Add-on for Sysmon parses the XML, so the field names match the event exactly. To find Office applications starting shells across all Engineering workstations:</p>
<pre class="data">index=sysmon EventCode=1 (ParentImage="*OUTLOOK.EXE" OR ParentImage="*WINWORD.EXE" OR ParentImage="*EXCEL.EXE")
  (Image="*powershell.exe" OR Image="*cmd.exe" OR Image="*mshta.exe" OR Image="*wscript.exe")
| table _time host User ParentImage Image CommandLine</pre>
<p>In Elastic, the Winlogbeat Sysmon module maps the same data to Elastic Common Schema names, so the KQL looks different but means the same thing:</p>
<pre class="data">event.code: "1" and process.parent.name: ("OUTLOOK.EXE" or "WINWORD.EXE" or "EXCEL.EXE")
  and process.name: ("powershell.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe")</pre>
<p>Detection engineers often write the rule once in <strong>Sigma</strong>, a vendor-neutral YAML format, and convert it to SPL, KQL or ES|QL. You will write Sigma rules later in the course; for now, learn to read one:</p>
<pre class="data">title: Office Application Spawning Script Host
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\\WINWORD.EXE'
      - '\\EXCEL.EXE'
      - '\\OUTLOOK.EXE'
    Image|endswith:
      - '\\powershell.exe'
      - '\\mshta.exe'
      - '\\wscript.exe'
  condition: selection
level: high</pre>
<p>The <code>process_creation</code> category can be mapped to both Sysmon event 1 and Security 4688 (whose <code>NewProcessName</code> becomes <code>Image</code>), which is why field names such as <code>Image</code> and <code>ParentImage</code> matter even when you never touch the raw XML.</p>

<h4>Noise and tuning</h4>
<p>Sysmon can produce more data than the rest of a host's logs combined. Event 7 (every DLL load) and event 3 (every connection) are the usual culprits, followed by event 10 from security tools that open every process. Tuning is a trade: each exclusion lowers cost and alert fatigue but creates a blind spot. Good habits: exclude by full path plus a signature or hash, never by file name alone (an attacker can name a file anything); exclude the narrowest thing possible, such as one <code>SourceImage</code> and <code>TargetImage</code> pair for event 10 rather than all access to lsass.exe; keep the configuration in version control with a reason recorded for each exclusion; and review exclusions whenever a new tool is rolled out. When you investigate and find nothing, check the configuration before you conclude nothing happened.</p>

<h4>Sysmon versus EDR</h4>
<p>EDR products record much of the same data and add response actions (isolate, kill, quarantine). Sysmon still matters: it is free, its schema is the same everywhere, its events go straight into the SIEM where you can correlate them with identity and network logs, and many CySA+ and job-interview questions assume you can read it. In the Kestrel SOC you will often pivot from an EDR alert to the Sysmon events in Splunk to see the full tree.</p>

<h4>Exam angle</h4>
<div class="callout"><strong>Exam tip:</strong> Expect to see a process tree or a Sysmon excerpt and be asked what is malicious. Office or Outlook spawning a script host, WmiPrvSE spawning a shell, any process opening lsass.exe with read access, and a service or Run key pointing into a Temp folder are the patterns to recognize. Know that Sysmon event 1 is process creation, 3 is network, 10 is process access, 11 is file create, 13 is registry value set and 22 is DNS.</div>
` },
      lab: {
        title: 'Rebuild the KST-ENG-WS-007 process tree in Kestrel EDR',
        intro: `<p>Yesterday you found a service named UpdaterSvc on KST-ENG-WS-007 and saw the Security and System logs being cleared. Tier 2 contained the host on Monday at 16:05 UTC and opened case INC-4427. The attacker did not clear the Sysmon log, and the EDR sensor recorded the same activity, so today you rebuild the attack in Kestrel EDR, read-only. It happened on Sunday evening local time; work in UTC. bwells is a member of the workstation's local Administrators group under an Engineering exception.</p>
<p>The EDR shows the same facts Sysmon records, under different names. Keep this mapping next to you, because tonight's write-up and Thursday's exam use the Sysmon event IDs.</p>`,
        data: `<table>
<tr><th>Kestrel EDR</th><th>Sysmon event</th></tr>
<tr><td>Process tree, process details (image, command line, parent, integrity, hash)</td><td>1 Process Create</td></tr>
<tr><td>Network event (connect)</td><td>3 Network connection</td></tr>
<tr><td>Access event, action open, target lsass.exe</td><td>10 Process accessed</td></tr>
<tr><td>Access event, action create remote thread</td><td>8 CreateRemoteThread</td></tr>
<tr><td>File event, create / delete (archived)</td><td>11 File created / 23 File Delete archived</td></tr>
<tr><td>Registry event, create or delete key / set value</td><td>12 Registry object added or deleted / 13 Registry value set</td></tr>
<tr><td>DNS event</td><td>22 DNS query</td></tr>
</table>`,
        tools: [{ id: 'edr', scenario: 'w02-eng-ws-007', view: 'host', host: 'KST-ENG-WS-007', label: 'Open KST-ENG-WS-007 in Kestrel EDR' }, { id: 'xdr', scenario: 'w02-sysmon', view: 'hunting', tab: 'events', label: 'Open the same week in Kestrel XDR Console' }],
        steps: [
          { text: 'Open Kestrel EDR, read the six threats on KST-ENG-WS-007 under Incidents > Threats and set each one\'s Incident Status to In progress. Note which processes they highlight.', min: 6 },
          { text: 'Open the Storyline tab and follow OUTLOOK.EXE down to the last child. For each process record the time, command line, user, integrity level and parent. Answer tasks 1, 4, 6 and 9.', min: 14 },
          { text: 'Now look at the same Sysmon events the way the SIEM sees them. Open Kestrel XDR Console (Threat Hunting > Events) and search agent.name:KST-ENG-WS-007 and data.win.eventdata.processId:8104. Expand each event with the magnifier and read data.win.system.eventID and the data.win.eventdata fields to attach the DNS (22), network (3), file (11) and registry (13) events to the PowerShell process. Answer tasks 2, 3 and 5.', min: 12 },
          { text: 'Search type:access and read both access events. Answer tasks 7 and 8, and find the explorer.exe connections that follow.', min: 8 },
          { text: 'Open the Persistence tab, then use Remote Shell (dir C:\\Windows\\Temp, reg query on the service key, hash) to confirm what is still on disk. Answer task 10.', min: 8 },
          { text: 'Open DET-2207 on rdiaz\'s Engineering workstation, decide whether it is part of INC-4427, and set its status.', min: 4 },
          { text: 'Map each stage of the tree to an ATT&CK technique and a Sysmon event ID and keep the list for Thursday.', min: 6 }
        ],
        tasks: [
          { q: 'Which program launched mshta.exe?', accept: ['OUTLOOK.EXE', 'outlook', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE'], hint: 'Select mshta.exe in the process tree and read its parent.', explain: 'OUTLOOK.EXE (PID 5512) launched mshta.exe on Drawing_Review.hta in the Outlook attachment cache. The user opened an HTML Application attachment (T1204.002), executed through mshta (T1218.005). Outlook should never be the parent of a script host.' },
          { q: 'Which domain did the PowerShell process resolve?', accept: ['cdn-update.test'], hint: 'In the XDR Console add data.win.system.eventID:22 to the search (or type:dns pid:8104 in Kestrel EDR).', explain: 'The DNS event (Sysmon 22 in Splunk) shows powershell.exe PID 8104 querying cdn-update.test at 01:52:13Z. The DNS event ties the domain to the exact process, which a DNS server log could not do.' },
          { q: 'Which external IP address did PowerShell connect to?', accept: ['198.51.100.77', '198.51.100.77:80'], hint: 'Network connection events (Sysmon 3) for PID 8104.', explain: 'powershell.exe connected to 198.51.100.77 on port 80, matching the DNS answer, and downloaded 215,602 bytes. Three seconds later it wrote upd.exe to the user\'s Temp folder. The same IP shows up again from explorer.exe on port 443.' },
          { q: 'Which auto-elevating Windows program did the attacker abuse to get a High integrity process?', accept: ['fodhelper.exe', 'fodhelper', 'C:\\Windows\\System32\\fodhelper.exe'], hint: 'Look at the child of powershell.exe that started right after the registry writes.', explain: 'PowerShell wrote its payload path into ms-settings\\Shell\\Open\\command under the user\'s Classes key, then started fodhelper.exe. fodhelper auto-elevates and reads that handler, so it launched upd.exe at High integrity with no consent prompt: T1548.002 Bypass User Account Control.' },
          { q: 'Besides the default value, which registry value did PowerShell write under the ms-settings command key?', accept: ['DelegateExecute'], hint: 'Registry value set events (Sysmon 13) for PID 8104: read the end of TargetObject in each one (type:registry pid:8104 in Kestrel EDR).', explain: 'DelegateExecute, set to an empty string. With DelegateExecute present and empty, Windows runs the command in the (Default) value instead of the normal Settings handler. The key was deleted at 01:53:43, two seconds after fodhelper ran, to hide the change; only the telemetry still shows it.' },
          { q: 'What integrity level did upd.exe run at?', accept: ['High', 'high integrity'], hint: 'Select upd.exe (PID 2292) in the tree.', explain: 'High. The elevation only worked because bwells is a local administrator: a standard user has no elevated token to steal. The elevated logon session (0x8c31a2) is the one in Monday\'s 4697 and 1102.' },
          { q: 'What GrantedAccess value did upd.exe request on lsass.exe?', accept: ['0x1010', '1010'], hint: 'The access event at 01:56:20.', explain: '0x1010 is query-limited-information plus VM read: enough to read credential material from lsass memory (T1003.001). The UNKNOWN entry in the call trace shows the call came from memory not backed by a file, another sign of malicious code. Treat every account that logged on to this host as exposed.' },
          { q: 'Which process did upd.exe inject a thread into?', accept: ['explorer.exe', 'explorer', 'C:\\Windows\\explorer.exe'], hint: 'The second access event (create remote thread).', explain: 'upd.exe created a remote thread in explorer.exe (PID 4416) with no start module, and 14 seconds later explorer.exe began connecting to 198.51.100.77:443 every five minutes until Tier 2 contained the host. Process injection (T1055) lets the implant hide inside a trusted process, which is why killing upd.exe alone would not have stopped the beacon.' },
          { q: 'Which program is the parent of the cmd.exe that cleared the logs?', accept: ['upd.exe', 'upd', 'C:\\Users\\bwells\\AppData\\Local\\Temp\\upd.exe'], hint: 'Select cmd.exe (PID 7344) and read its parent.', explain: 'upd.exe started cmd.exe, which ran wevtutil cl Security and wevtutil cl System. That matches Monday\'s 1102 at 01:58:12 and 104 at 01:58:14. The full tree: OUTLOOK.EXE, mshta.exe, powershell.exe, fodhelper.exe, upd.exe, then sc.exe and cmd.exe with two wevtutil.exe children.' },
          { q: 'Use Remote Shell to hash C:\\Windows\\Temp\\upd.exe. What are the first 8 characters of its SHA-256?', accept: ['fba5fd7b', 'FBA5FD7B', 'fba5fd7bd28927dfbbf61730fd75d1c40c5b897764c446ae757be30dfc92d4ec'], hint: 'In Remote Shell type: hash C:\\Windows\\Temp\\upd.exe', explain: 'FBA5FD7B..., identical to the upd.exe that ran from the user\'s Temp folder: the service binary is a copy of the same implant, not a second tool. Put the full hash in the ticket so the hunt team can sweep every host for it.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst wants to know which process on a server looked up a suspicious domain. The DNS server logs show only the server\'s IP. Which Sysmon event provides the answer?', options: ['Event 3', 'Event 22', 'Event 11', 'Event 7'], answer: 1, explain: 'Sysmon event 22 records the DNS query with the image of the process that made it. Event 3 shows connections, not lookups.' },
        { q: 'Sysmon shows C:\\Users\\Public\\svchost.exe running with ParentImage C:\\Windows\\explorer.exe. What is the BEST assessment?', options: ['Normal; svchost.exe is a core Windows process and can start from any folder', 'Suspicious only if it makes outbound network connections afterwards', 'Normal as long as the file carries a valid Microsoft signature', 'Suspicious: the real svchost.exe lives in System32 under services.exe'], answer: 3, explain: 'The genuine svchost.exe lives in C:\\Windows\\System32 and its parent is services.exe. A copy in C:\\Users\\Public started by explorer.exe is masquerading.' },
        { q: 'An analyst sees Sysmon event 10 with TargetImage lsass.exe and GrantedAccess 0x1010 from a binary in a user\'s Temp folder. Which technique is MOST likely?', options: ['T1003.001 OS Credential Dumping: LSASS Memory', 'T1055 Process Injection', 'T1543.003 Create or Modify System Process: Windows Service', 'T1685.005 Disable or Modify Tools: Clear Windows Event Logs'], answer: 0, explain: 'Opening lsass.exe with memory-read rights from an untrusted binary is credential dumping from LSASS memory. Process injection would appear as event 8 or as write access.' },
        { q: 'Two Sysmon event 1 records show the same ProcessId 4012 ten minutes apart with different images. How should the analyst link child processes to the correct parent?', options: ['Use the ProcessGuid and ParentProcessGuid fields', 'Use the ProcessId, since it is unique for the life of the system', 'Use the timestamp only', 'Use the LogonId'], answer: 0, explain: 'Windows reuses PIDs. Sysmon assigns a unique ProcessGuid to each process and records the parent\'s GUID, so trees should be built from GUIDs.' },
        { q: 'A purple team wants to verify that Kestrel detects scheduled task persistence. Which approach is MOST appropriate?', options: ['Run the T1053.005 atomic on a production domain controller without notice, since that is where detection matters most', 'Run the T1053.005 atomic on an isolated, snapshotted lab VM after -ShowDetails, tell the SOC, then run -Cleanup', 'Download a real malware sample that uses scheduled tasks and run it on a spare test laptop on the corporate network', 'Read the ATT&CK page for T1053.005 and confirm the SIEM has a rule with that technique ID in its name'], answer: 1, explain: 'Atomic tests are meant to be run in an authorized, controlled lab with the details reviewed first, the SOC notified and cleanup run. Live malware and unannounced production testing are unsafe; reading documentation does not verify detection.' },
        { q: 'Sysmon event 1 shows Image C:\\ProgramData\\tools\\upd.exe with OriginalFileName PowerShell.EXE. What does this indicate?', options: ['The file is a signed Microsoft update that installs a new PowerShell version', 'A PowerShell script was compiled into an executable', 'The Sysmon configuration is corrupted', 'PowerShell was copied and renamed to evade name-based detection'], answer: 3, explain: 'OriginalFileName comes from the file\'s embedded version information. A mismatch between it and the on-disk name is a classic sign of a renamed binary used to slip past rules that match on Image.' },
        { q: 'Which parent-child pair is the STRONGEST indicator of remote command execution over WMI?', options: ['explorer.exe starting cmd.exe', 'services.exe starting svchost.exe', 'WmiPrvSE.exe starting cmd.exe', 'winlogon.exe starting userinit.exe'], answer: 2, explain: 'WmiPrvSE.exe is the WMI provider host. When it spawns cmd.exe or powershell.exe, a command was usually run through WMI, often from another machine. The other pairs are normal Windows behavior.' },
        { q: 'An attacker deleted a dropper after running it. The Sysmon configuration includes FileDelete rules with an ArchiveDirectory. Which event will help the analyst recover the file?', options: ['Event 26', 'Event 11', 'Event 23', 'Event 2'], answer: 2, explain: 'Event 23 (File Delete archived) saves a copy of the deleted file to the archive directory. Event 26 logs deletion only. Event 11 is file creation.' },
        { q: 'Sysmon event 13 shows HKU\\S-1-5-21-...-1187_Classes\\ms-settings\\Shell\\Open\\command\\(Default) set to a path in AppData\\Local\\Temp, followed one second later by fodhelper.exe starting. What should the analyst conclude?', options: ['A user changed the default app for the Settings protocol handler', 'A file association pushed to the user by Group Policy at logon', 'A Windows Update repair of the Settings app registration', 'A UAC bypass attempt to run the payload with high integrity'], answer: 3, explain: 'Hijacking the ms-settings handler and then launching auto-elevating fodhelper.exe is a well-known UAC bypass (T1548.002). Check the integrity level of the resulting child process.' },
        { q: 'Why does Kestrel forward Sysmon events to the SIEM even though EDR runs on the same hosts?', options: ['Sysmon can isolate hosts and kill processes, which the EDR console cannot do on servers', 'The EDR does not record process creation or command lines, so Sysmon is the only source', 'In the SIEM, Sysmon events can be joined with identity and network logs on a stable schema', 'Sysmon replaces the Security log, so forwarding it lets Kestrel turn off Windows auditing'], answer: 2, explain: 'Sysmon adds detailed host telemetry to the SIEM, where it can be joined with Security, DNS, proxy and identity data. It does not take response actions and does not replace the Security log.' }
      ] },
      submit: { prompt: 'Write the process tree for KST-ENG-WS-007 as an indented list (one process per line with time, image, integrity level and key command-line detail), then explain in prose what happened in order. For each stage name the ATT&CK technique ID. Finish with two detections you would ask the detection engineering team to build from this incident, each saying which Sysmon event ID and fields it would use and what normal activity might cause false positives.', minWords: 250, rubric: ['Tree is correct from OUTLOOK.EXE through mshta, powershell, fodhelper, upd.exe and its children', 'Explains the UAC bypass, the lsass access and the injection into explorer.exe correctly', 'Maps stages to correct ATT&CK IDs (for example T1218.005, T1059.001, T1548.002, T1543.003, T1003.001, T1055, T1685.005)', 'Proposes two detections with specific event IDs and fields', 'Names realistic false-positive sources for each detection'] }
    },
    {
      n: 3,
      title: 'Active Directory attacks and fast triage tools',
      summary: 'Sweep the DC logs with Chainsaw and Hayabusa, then confirm password spraying, Kerberoasting, AS-REP roasting, DCSync and a forged ticket in Kestrel Search.',
      learn: { html: `
<p>Active Directory (AD) is the identity system for nearly every Windows company, including Kestrel. If an attacker owns AD, they own every account, every server and every workstation joined to it. That is why ransomware crews spend most of their time between the first foothold and the encryption working on AD. Today you learn the five AD attacks a SOC analyst sees most, the events each one leaves on the domain controllers, and two free tools that sweep thousands of events in seconds so you know where to look.</p>

<h4>Kerberos in five steps</h4>
<div class="lesson-video" data-video="w02d3-ad-attacks"></div>
<p>You met the events on Monday. Here is the conversation behind them, because every attack today abuses one step.</p>
<ol>
<li><strong>AS-REQ.</strong> The user's computer asks the DC's Key Distribution Center (KDC) for a ticket-granting ticket. To prove the user knows the password, it encrypts a timestamp with a key derived from the password. This proof is called <strong>pre-authentication</strong>.</li>
<li><strong>AS-REP.</strong> If the proof is good, the KDC returns a TGT, encrypted with the key of the special <code>krbtgt</code> account so only DCs can read it. Logged as <strong>4768</strong>. If the proof is bad, the DC logs <strong>4771</strong> with code 0x18.</li>
<li><strong>TGS-REQ.</strong> To reach a service, the user presents the TGT and names the service by its <strong>service principal name (SPN)</strong>, for example <code>MSSQLSvc/KST-SQL-01.corp.kestrelmfg.example:1433</code>.</li>
<li><strong>TGS-REP.</strong> The KDC returns a service ticket encrypted with the key of the account that owns that SPN. Logged as <strong>4769</strong>, with the encryption type used.</li>
<li><strong>AP-REQ.</strong> The user presents the service ticket to the server, which decrypts it with its own key and logs the user on (4624 on that server).</li>
</ol>
<p>Two facts drive most attacks. First, step 4 encrypts part of the ticket with the <em>service account's</em> password-derived key, and any authenticated user can ask for a ticket to any SPN. Second, a DC trusts any TGT it can decrypt with the krbtgt key, without checking whether it ever issued that TGT.</p>
<p>Encryption types you will see in 4768 and 4769: <code>0x11</code> AES128, <code>0x12</code> AES256 (normal in a modern domain) and <code>0x17</code> RC4-HMAC (old, and much faster to crack because the key is the account's NT hash).</p>

<h4>Attack 1: password spraying (T1110.003)</h4>
<p>Brute force tries many passwords against one account and trips the lockout policy fast. <strong>Password spraying</strong> flips that: one or two common passwords (<code>Winter2027!</code>, <code>Kestrel2027!</code>) against many accounts, slowly enough to stay under the lockout threshold. With hundreds of users, someone almost always has the guessed password. <strong>Credential stuffing</strong> (T1110.004) is different again: it replays user name and password pairs leaked from other breaches.</p>
<p>What it looks like on the DCs:</p>
<ul>
<li>Many <strong>4771</strong> events with status 0x18 (Kerberos), or <strong>4776</strong> with 0xC000006A (NTLM), or <strong>4625</strong> on servers that accept direct logons, from <strong>one source IP</strong> against <strong>many different accounts</strong> in a short window.</li>
<li><strong>4768 with status 0x6</strong> (unknown principal) for names that do not exist, because the attacker's list was guessed.</li>
<li>Few or no <strong>4740</strong> lockouts, since one try per account stays under the threshold. A careless spray that runs too many rounds does cause lockouts, and the help desk phones are often the first alarm.</li>
<li>Somewhere in the middle, a <strong>4768 with status 0x0 from the same IP</strong>. That is the account the attacker now owns.</li>
</ul>
<p>The key pivot is the ratio: one IP, many accounts, one or two attempts each. A user who mistypes their password shows the opposite: one account, several attempts, from their own workstation.</p>
<pre class="data">index=wineventlog (EventCode=4771 Status=0x18) OR (EventCode=4776 Status=0xc000006a) OR (EventCode=4768 Status=0x6)
| bin _time span=10m
| stats dc(TargetUserName) as accounts count by _time IpAddress
| where accounts &gt; 20</pre>

<h4>Attack 2: Kerberoasting (T1558.003)</h4>
<p>Any domain user can request a service ticket for any SPN. If the SPN belongs to a <em>user</em> account (a service account like <code>svc_sql</code>) rather than a computer account, the ticket is encrypted with a key derived from that human-chosen password. The attacker requests tickets for every service account, takes them offline and cracks them with a GPU. Nothing is sent to the service itself, and no failed logon is ever logged. Tools: Rubeus, Impacket's GetUserSPNs.</p>
<p>What it looks like:</p>
<ul>
<li>One account requesting <strong>4769</strong> tickets for <strong>several different user-account SPNs within seconds</strong>, often for services that account has never used.</li>
<li><code>TicketEncryptionType</code> <strong>0x17</strong> (RC4), because attackers ask for RC4 on purpose: it cracks far faster. In a domain where normal tickets are AES (0x12), RC4 stands out.</li>
<li><code>ServiceName</code> that does <strong>not</strong> end in <code>$</code> (computer accounts end in <code>$</code> and have long random passwords, so they are not worth roasting) and is not <code>krbtgt</code>.</li>
</ul>
<pre class="data">index=wineventlog EventCode=4769 Status=0x0 TicketEncryptionType=0x17 ServiceName!="*$" ServiceName!="krbtgt"
| stats dc(ServiceName) as spns values(ServiceName) as services min(_time) as first by TargetUserName IpAddress
| where spns &gt;= 3</pre>
<p>Watch for legacy noise. An old application whose service account has no AES keys will get RC4 tickets all day from its normal users; at Kestrel that is the ERP system's <code>svc_erp</code>. The difference is the shape: many users each asking for <em>one</em> RC4 service, versus one user asking for <em>many</em> in a burst. Also remember that a careful attacker can request AES tickets instead, so a burst of SPN requests from one account is suspicious even at 0x12. The real fix is long random passwords or group managed service accounts (gMSA), which rotate a 120-character password automatically.</p>

<h4>Attack 3: AS-REP roasting (T1558.004)</h4>
<p>Some accounts have the flag <strong>"Do not require Kerberos preauthentication"</strong> set, usually for an old application. For those accounts the DC skips step 1's proof and returns the AS-REP to anyone who asks, and part of it is encrypted with the user's password key. The attacker does not even need a valid account to request it. Signs: a <strong>4768</strong> with <code>PreAuthType</code> <strong>0</strong> (normal is 2, or 15 for smart cards), usually with encryption <strong>0x17</strong>, from a host that has no reason to log on as that account. Find these accounts before attackers do: in PowerShell, <code>Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'</code>. Setting the flag is recorded as a 4738 account change.</p>

<h4>Attack 4: DCSync (T1003.006)</h4>
<p>Domain controllers copy directory changes to each other through the Directory Replication Service (DRS) protocol. An account with the replication rights <em>Replicating Directory Changes</em> and <em>Replicating Directory Changes All</em> can ask a DC to send it any account's password hash, exactly as another DC would. Mimikatz's <code>lsadump::dcsync</code> and Impacket's secretsdump do this from any workstation. If the attacker pulls the <code>krbtgt</code> hash, they can forge tickets (attack 5). By default only Domain Admins, Enterprise Admins, Administrators and the DCs themselves hold these rights, but misconfigured backup and sync service accounts sometimes do too.</p>
<p>With Audit Directory Service Access enabled and an auditing entry on the domain object, the DC logs <strong>4662</strong> ("an operation was performed on an object") with these GUIDs in <code>Properties</code>:</p>
<table>
<tr><th>GUID</th><th>Right</th></tr>
<tr><td><code>1131f6aa-9c07-11d1-f79f-00c04fc2dcd2</code></td><td>DS-Replication-Get-Changes</td></tr>
<tr><td><code>1131f6ad-9c07-11d1-f79f-00c04fc2dcd2</code></td><td>DS-Replication-Get-Changes-All (needed for secrets)</td></tr>
<tr><td><code>89e95b76-444d-4c62-991a-0facbeda640c</code></td><td>DS-Replication-Get-Changes-In-Filtered-Set</td></tr>
</table>
<p>DCs replicating with each other produce the same events, with a computer account (<code>KST-DC-02$</code>) as the Subject. The alert is <strong>4662 with replication GUIDs and a Subject that is not a domain controller computer account</strong>. Some legitimate tools (for example the directory synchronization account used by Microsoft Entra Connect) also replicate, so keep an allow list of exactly which accounts may do it. On the network side, DRSUAPI traffic from a non-DC IP to a DC is the same signal.</p>

<h4>Attack 5: golden ticket (T1558.001)</h4>
<p>With the krbtgt hash, the attacker can forge their own TGT for any user, with any group memberships and any lifetime, entirely offline. The DC never sees step 1, so there is <strong>no 4768</strong> for that TGT. Signs to look for:</p>
<ul>
<li><strong>4769 requests with no matching 4768</strong> for that account on any DC within the TGT lifetime (10 hours by default, renewable up to 7 days). Check both DCs and a long enough window before calling it.</li>
<li>Account names in 4769 or 4624 that do not exist, are disabled, or have odd domain fields.</li>
<li>TGTs with unusual lifetimes when you inspect a host with <code>klist</code> (Mimikatz's default is 10 years).</li>
<li>Activity that only makes sense after a DCSync or a DC compromise.</li>
</ul>
<p>A <strong>silver ticket</strong> (T1558.002) is the same idea for one service, forged with that service account's key; the DC sees neither 4768 nor 4769, only the target server logs a logon. Response to a confirmed golden ticket: reset the krbtgt password <strong>twice</strong>, with time for replication in between, because AD keeps the current and previous key and both must be replaced.</p>

<h4>Related attacks you will meet</h4>
<p><strong>Pass-the-hash (T1550.002).</strong> NTLM never needs the password itself, only its NT hash, so an attacker who dumped hashes from lsass.exe (Tuesday's event 10) can authenticate as that user without cracking anything. On the target server it looks like a 4624 LogonType 3 with <code>AuthenticationPackageName</code> NTLM, usually from a host the account never uses. When Mimikatz runs pass-the-hash locally, the source machine logs a 4624 with <strong>LogonType 9</strong> and <code>LogonProcessName</code> <code>seclogo</code>, plus Sysmon event 10 against lsass.exe. LogonType 9 also comes from legitimate <code>runas /netonly</code>, so check the process and the user.</p>
<p><strong>Pass-the-ticket (T1550.003).</strong> The attacker steals a Kerberos ticket from memory on one host and injects it on another. The DC sees a 4769 from an IP that does not match the host the TGT was issued to in the 4768. Comparing the <code>IpAddress</code> in a user's 4768 with the IPs in that user's later 4769 events is a useful hunt.</p>
<p><strong>Spraying outside Active Directory.</strong> Attackers also spray the VPN portal, Outlook on the web and Microsoft Entra ID, where the DC never sees it. In Entra ID sign-in logs, error code <strong>50126</strong> means invalid user name or password and <strong>50053</strong> means the account was locked by smart lockout; a single IP producing 50126 for many users is the cloud version of today's pattern. Kestrel's VPN appliance logs failed authentications in its own syslog feed. Week 8 covers cloud identity attacks in depth; for now remember that "no 4771 spike" does not mean "no spray".</p>
<p><strong>Account manipulation after the fact.</strong> Once an attacker has a privileged account, watch for the persistence moves from Monday: 4720 new accounts, 4728 and 4756 adds to Domain Admins or Enterprise Admins, 4738 changes that set "Do not require preauthentication" or add an SPN to a user account (which makes it Kerberoastable on purpose), and changes to the AdminSDHolder object, which pushes its permissions onto every protected admin group every hour.</p>

<h4>Summary table</h4>
<table>
<tr><th>Attack</th><th>ATT&amp;CK</th><th>Event</th><th>Key field values</th></tr>
<tr><td>Password spraying</td><td>T1110.003</td><td>4771, 4776, 4625, 4768</td><td>One IP, many accounts, 0x18 or 0xC000006A, a 0x0 success at the end</td></tr>
<tr><td>Kerberoasting</td><td>T1558.003</td><td>4769</td><td>One requester, many user-account SPNs, 0x17, seconds apart</td></tr>
<tr><td>AS-REP roasting</td><td>T1558.004</td><td>4768</td><td>PreAuthType 0, often 0x17</td></tr>
<tr><td>DCSync</td><td>T1003.006</td><td>4662</td><td>Replication GUIDs, Subject not a DC computer account</td></tr>
<tr><td>Golden ticket</td><td>T1558.001</td><td>4769, 4624</td><td>Service tickets with no TGT ever issued</td></tr>
</table>

<h4>Fast triage tool 1: Chainsaw</h4>
<p><strong>Chainsaw</strong> (WithSecure, open source) searches and hunts through EVTX files from the command line. Its <code>hunt</code> mode applies Sigma rules and Chainsaw's own rules, using a mapping file that translates Sigma field names to Windows event fields, and prints a table per detection with the time, rule name, computer, event ID and key fields:</p>
<pre class="data">chainsaw hunt C:\\Cases\\KST-DC-logs\\ -s sigma\\ --mapping mappings\\sigma-event-logs-all.yml -r rules\\

chainsaw search svc_backup -i C:\\Cases\\KST-DC-logs\\

chainsaw search -t 'Event.System.EventID: =4662' C:\\Cases\\KST-DC-logs\\</pre>
<p><code>search</code> finds a string anywhere (<code>-i</code> ignores case) or matches a field expression with <code>-t</code>. Use hunt to find leads, then search to pull every event for one account or ID.</p>

<h4>Fast triage tool 2: Hayabusa</h4>
<p><strong>Hayabusa</strong> (Yamato Security, open source) builds a single timeline from many EVTX files and tags each event with any Sigma or Hayabusa rule it matches, with a level from informational to critical.</p>
<pre class="data">hayabusa.exe csv-timeline -d C:\\Cases\\KST-DC-logs -o kst-dc-timeline.csv -U
hayabusa.exe logon-summary -d C:\\Cases\\KST-DC-logs
hayabusa.exe eid-metrics -f C:\\Cases\\KST-DC-logs\\Security.evtx</pre>
<p><code>-U</code> writes timestamps in UTC. The CSV's standard columns are Timestamp, RuleTitle, Level, Computer, Channel, EventID, RecordID, Details and ExtraFieldInfo, so analysts load it into a timeline viewer or the SIEM, sort by time, and filter by level. In Kestrel Terminal you read it back with <code>Import-Csv</code> and count it with <code>Group-Object</code>. <code>logon-summary</code> lists successful and failed logons per account, and <code>eid-metrics</code> counts events by ID, which tells you quickly whether a log even contains the auditing you need.</p>
<div class="callout"><strong>Analyst tip:</strong> These tools find leads; they do not close cases. Rules miss things (an attacker requesting AES tickets, a spray slow enough to fall under a threshold), and rules fire on legitimate activity (DC replication, legacy RC4). Always confirm by opening the underlying event and reading the fields yourself, and write the event record IDs in your ticket so others can find the same evidence.</div>

<h4>Confirming by hand</h4>
<p>For each lead, answer four questions from the raw events: <strong>who</strong> (the account, and is it a person, a service or a computer?), <strong>from where</strong> (source IP, and what host owns it?), <strong>how many and how fast</strong> (count and time span), and <strong>what changed after</strong> (did a success, a new logon or a privilege use follow?). Then look for the step before and the step after. A spray success is usually followed by roasting or lateral movement from the same IP; a DCSync is usually preceded by a service account being compromised and followed by forged-ticket use.</p>

<h4>Exam angle</h4>
<div class="callout"><strong>Exam tip:</strong> CySA+ likes to describe the pattern and ask for the attack. "Many accounts, one password, one source" is spraying. "Many service tickets with RC4 from one user" is Kerberoasting. "A non-DC account requesting replication" is DCSync. "Service tickets with no TGT" points to a golden ticket, and the fix is resetting krbtgt twice. Also know the mitigations: long or managed service account passwords against Kerberoasting, removing "do not require preauthentication", tightly controlled replication rights, and MFA plus smart lockout against spraying.</div>
` },
      lab: {
        title: 'Hunt the DC logs: spray, roast, replicate, forge',
        intro: `<p>Wednesday 2027-01-20, late evening. Marcus Chen exported the Security logs of KST-DC-01 and KST-DC-02 (11:30 to 23:30 UTC, events 4624, 4662, 4768, 4769 and 4771 only) after a user reported a locked-out colleague and a strange RC4 alert. You have the same events twice: as <code>.evtx</code> exports on the forensic workstation, where you sweep them with Hayabusa and Chainsaw, and in Kestrel Search, where you confirm and count. In 4769 the <code>TargetUserName</code> is the account that <em>asked</em> for the ticket and <code>ServiceName</code> is the account that owns the SPN.</p>
<p>Context: Kestrel's normal tickets are AES256 (0x12). svc_erp is a legacy service account without AES keys, so ERP users get RC4 tickets for it all day. svc_backup normally authenticates only from KST-BKP-01 (10.20.6.10). When you find a source address, check it against the Kestrel address ranges from Week 1.</p>
<div class="callout"><strong>Analyst tip:</strong> Other weeks' Windows logs share <code>index=wineventlog</code>. The Search button sets the time range to 2027-01-20; if you type your own searches, keep that range or add <code>earliest="01/20/2027:00:00:00" latest="01/21/2027:00:00:00"</code>.</div>`,
        search: { datasets: ['w02-kst-dc-security-2027-01-20'], query: 'index=wineventlog sourcetype="WinEventLog:Security" | stats count by EventCode, Status', earliest: '01/20/2027:00:00:00', latest: '01/21/2027:00:00:00' },
        tools: [{ id: 'terminal', scenario: 'w02-dc-hunt', label: 'Open the DC exports in Kestrel Terminal (Chainsaw, Hayabusa)' }],
        files: [
          { name: 'kst-dc-security-2027-01-20.csv', path: 'data/labs/w02/kst-dc-security-2027-01-20.csv', note: '1,207 events from KST-DC-01 and KST-DC-02, one row per event. Fields that do not apply to an event are "-".' }
        ],
        steps: [
          { text: 'In Kestrel Terminal, run hayabusa eid-metrics and hayabusa csv-timeline on C:\\Cases\\INC-2027-0120 (the case folder is read-only, so write the CSV into its work folder: -o C:\\Cases\\INC-2027-0120\\work\\dc-timeline.csv -U), then count the timeline hits by Level with Import-Csv and Group-Object. Answer task 1.', min: 10 },
          { text: 'Run chainsaw hunt with the Sigma rules and mapping file, list the rules that fired and how often, and write down one lead per rule. Answer task 2.', min: 8 },
          { text: 'In Kestrel Search, count failed Kerberos events (4771 status 0x18 and 4768 status 0x6) by IpAddress and TargetUserName to find the spray and its window, then look at every 4768 from that source, whatever its status, to find its success. Answer tasks 3 to 6.', min: 14 },
          { text: 'Search 4769 with TicketEncryptionType=0x17, exclude ServiceName values ending in $, and compare the svc_erp noise with any burst from a single requester. Answer task 7.', min: 8 },
          { text: 'Search 4768 with PreAuthType=0 and 4662 whose SubjectUserName does not end in $, and confirm each with chainsaw search. Answer tasks 8 and 9.', min: 8 },
          { text: 'List every account that requested 4769 tickets from the spray source and check whether any successful 4768 for it exists in the file. Answer task 10.', min: 8 },
          { text: 'For each of the five attacks, read one raw event in full (chainsaw search or Get-WinEvent | Format-List) and note its record ID for your escalation note.', min: 4 }
        ],
        tasks: [
          { q: 'Hayabusa csv-timeline: how many hits are rated critical?', accept: ['3', 'three'], hint: 'Import-Csv your timeline file | Group-Object Level, or read the Results Summary.', explain: 'Three critical hits, all from the DCSync rule: svc_backup used each of the three replication rights (Get-Changes, Get-Changes-All, Get-Changes-In-Filtered-Set) at 16:10:06. One rule, three events: count events and unique rules separately, as the Results Summary does.' },
          { q: 'chainsaw hunt: how many hits does the RC4 service ticket (possible Kerberoasting) rule produce in total?', accept: ['51', 'fifty-one', 'fifty one'], hint: 'Count the rows under that detection, or read the (N hits) line below it.', explain: '51 hits, and only 5 of them are the attack. The other 46 are ERP users asking for an RC4 ticket to svc_erp, one service each, all day. A rule that only looks at the encryption type cannot tell these apart; the shape (one requester, many SPNs, seconds apart) is what separates Kerberoasting from legacy noise.' },
          { q: 'What source IP address ran the password spray?', accept: ['10.40.12.55', '::ffff:10.40.12.55'], hint: 'index=wineventlog EventCode=4771 Status=0x18 | stats count dc(TargetUserName) as accounts by IpAddress | sort - accounts', explain: '10.40.12.55 produced 59 failures with 0x18 and 5 unknown-user 4768s in about three minutes, each against a different name. The other 8 failures in the file come from 8 different users\' own workstations, one each: ordinary typos.' },
          { q: 'At what UTC time (hh:mm:ss) did the first spray event occur?', accept: ['14:02:07', '2027-01-20 14:02:07', '14:02:07z', '14:02:07 utc', '2027-01-20 14:02:07 utc', '2027-01-20 14:02:07z', '2027-01-20t14:02:07z', '2027-01-20t14:02:07', '01/20/2027 14:02:07', '01/20/2027 14:02:07 utc'], hint: 'Filter on the spray source IP you found in the last task, then add | stats min(_time) or | sort _time | head 1.', explain: 'The spray began at 14:02:07 UTC (08:02 CST) and ended at 14:05:16, one attempt every 2 to 4 seconds. A start time near the beginning of the business day helps an attacker blend in with normal morning logons.' },
          { q: 'How many different user names did the spray source try during the spray, including the name that succeeded (4771 and 4768 events of any status before 14:10)?', accept: ['65', 'sixty-five', 'sixty five'], hint: 'Filter on the source IP (it is stored as ::ffff: followed by the address) and EventCode IN (4768, 4771) with latest="01/20/2027:14:10:00", then | stats dc(TargetUserName).', explain: '65 names: 59 real accounts with a wrong password (4771 0x18), 5 names that do not exist (4768 0x6: test, jdoe, scanner, helpdesk, itadmin), and 1 success. One attempt per name is the signature of spraying, not brute force.' },
          { q: 'Which account\'s password did the spray guess correctly?', accept: ['kpham', 'kestrel\\kpham', 'kpham@corp.kestrelmfg.example'], hint: 'A 4768 with Status 0x0 from the spray IP during the spray itself (14:02 to 14:06). Later successes from that IP are the next steps of the attack.', explain: 'kpham got a TGT (4768, status 0x0) from 10.40.12.55 at 14:05:04, in the middle of the spray. kpham\'s own workstation is 10.10.30.62, so this ticket went to the attacker.' },
          { q: 'How many service accounts were Kerberoasted?', accept: ['5', 'five'], hint: 'EventCode=4769 TicketEncryptionType=0x17 ServiceName!="*$" | stats dc(ServiceName) values(ServiceName) by TargetUserName, IpAddress', explain: 'Five, requested by kpham from 10.40.12.55 between 14:31:12 and 14:31:13: svc_sql, svc_backup, svc_erp, svc_sccm and svc_iis. All five passwords must be treated as exposed and changed, starting with any that hold privileged rights.' },
          { q: 'Which account was AS-REP roasted?', accept: ['svc_ftp', 'kestrel\\svc_ftp'], hint: '4768 with PreAuthType=0, or the high-level Hayabusa hit.', explain: 'svc_ftp: a 4768 at 14:36:40 with PreAuthType 0 and RC4 (0x17) from 10.40.12.55. The account has "Do not require Kerberos preauthentication" set; remove that flag and change its password.' },
          { q: 'Which account performed DCSync?', accept: ['svc_backup', 'kestrel\\svc_backup'], hint: '4662 events whose SubjectUserName does not end in $.', explain: 'svc_backup at 16:10:06, with all three replication GUIDs (T1003.006), one second after logging on to KST-DC-01 from 10.40.12.55 instead of its usual 10.20.6.10. Its password was in the Kerberoast set, so the likely path is roast, crack offline, then replicate. svc_backup should never hold replication rights.' },
          { q: 'Which account requested service tickets from 10.40.12.55 with no successful 4768 for it anywhere in the file?', accept: ['Administrator', 'administrator@corp.kestrelmfg.example', 'kestrel\\administrator'], hint: 'List 4769 requesters from the attacker IP, then search 4768 Status=0x0 for each one.', explain: 'Administrator: three 4769s from 17:48:20 and a 4624 on KST-DC-01, and no TGT issued by either DC. Ninety minutes after a DCSync, that is a strong golden ticket indicator (T1558.001). Confirm by checking earlier logs within the TGT lifetime, then plan a double krbtgt reset with Tier 2.' }
        ]
      },
      check: { questions: [
        { q: 'Splunk shows 240 events 4771 with status 0x18 in 15 minutes from 10.30.8.77, each for a different account, and no lockouts. What is the MOST likely activity?', options: ['Brute force against a single account', 'Password spraying', 'Kerberoasting', 'A user with a stale password on a phone'], answer: 1, explain: 'One source, many accounts, one failure each, under the lockout threshold: that is password spraying (T1110.003). Brute force targets one account; a stale password affects one account.' },
        { q: 'An analyst filters 4769 events for TicketEncryptionType 0x17. Hundreds of users each request one ticket for svc_erp every day, and one user requested tickets for seven different service accounts within four seconds. What should the analyst conclude?', options: ['Both patterns are Kerberoasting, because every RC4 ticket for a user-account SPN is an attack', 'The svc_erp requests are Kerberoasting because of their volume, and the single burst is normal', 'Neither is suspicious, because RC4 is still enabled in the domain and tickets are expected', 'The burst is likely Kerberoasting; the svc_erp pattern is likely legacy RC4 noise'], answer: 3, explain: 'Many users each requesting one familiar service is consistent with a legacy service account lacking AES keys. One account requesting many user-account SPNs in seconds is the Kerberoasting pattern.' },
        { q: 'Event 4662 on a DC lists Properties containing {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}. Which Subject value would make this event MOST concerning?', options: ['KST-DC-02$', 'KST-DC-01$', 'svc_backup', 'The SYSTEM account on KST-DC-01'], answer: 2, explain: 'That GUID is DS-Replication-Get-Changes-All. Domain controller computer accounts replicate normally. A user or service account requesting it, such as svc_backup, indicates DCSync unless it is on a documented allow list.' },
        { q: 'Which mitigation BEST reduces the risk from Kerberoasting?', options: ['Enable account lockout after three failures so offline cracking attempts are stopped', 'Require every user to change their password every 30 days with complexity rules', 'Disable event 4769 auditing on the DCs to reduce the noise that hides the requests', 'Use group managed service accounts or long random passwords for accounts with SPNs'], answer: 3, explain: 'Kerberoasting cracks the service account\'s password offline, so lockout never triggers. gMSAs (120-character rotating passwords) or very long random passwords make cracking impractical.' },
        { q: 'A 4768 event shows PreAuthType 0 and TicketEncryptionType 0x17 for the account svc_ftp from an unknown internal IP. What attack does this indicate?', options: ['AS-REP roasting', 'Golden ticket', 'Pass-the-hash', 'DCSync'], answer: 0, explain: 'PreAuthType 0 means the DC returned an AS-REP without pre-authentication, which only happens for accounts with "Do not require Kerberos preauthentication". Requesting it from an odd host is AS-REP roasting (T1558.004).' },
        { q: 'After confirming that an attacker obtained the krbtgt hash, what is the correct remediation for golden tickets?', options: ['Reset the passwords of all Domain Admins once, then force every user to sign in again', 'Reboot all domain controllers so that every cached Kerberos ticket is cleared', 'Reset the krbtgt account password twice, allowing replication between resets', 'Disable the krbtgt account so the KDC stops accepting tickets signed with its key'], answer: 2, explain: 'AD accepts tickets encrypted with the current or previous krbtgt key, so the password must be reset twice, with replication completing in between, to invalidate forged tickets. The krbtgt account is already disabled by design, and that does not stop the KDC using its keys, so disabling it changes nothing. Domain Admin resets and reboots leave the krbtgt key, and every forged ticket, valid.' },
        { q: 'An analyst runs Hayabusa against DC logs and gets a "critical" hit for possible DCSync. What should the analyst do NEXT?', options: ['Open the 4662 events, check the Subject and its source logon, and compare with the replication allow list', 'Close the alert, because Hayabusa rules are tested by the community and a critical level is rarely wrong', 'Immediately reset krbtgt twice and disable every account with replication rights before checking anything', 'Re-run Hayabusa with a different rule set and only escalate if the same hit appears in both runs'], answer: 0, explain: 'Triage tools produce leads. The analyst confirms by reading the raw event and context (who, from where, is it allowed) before escalating or taking disruptive action like a krbtgt reset.' },
        { q: 'Which Chainsaw command applies Sigma rules to a folder of EVTX files?', options: ['chainsaw search -t \'Event.System.EventID: =4662\' -i evtx\\ --json -o hits.json', 'chainsaw hunt evtx\\ -s sigma\\ --mapping mappings\\sigma-event-logs-all.yml', 'chainsaw dump evtx\\ --json --output C:\\Cases\\dump-with-sigma.json', 'chainsaw timeline -d evtx\\ -o out.csv --rules sigma\\ --level high'], answer: 1, explain: 'chainsaw hunt with -s (Sigma rules) and --mapping (field mapping) runs detection rules. chainsaw search only finds strings or field matches, dump prints raw events without applying any rules, and Chainsaw has no timeline command: a -d folder timeline is Hayabusa\'s csv-timeline.' },
        { q: 'A spray against Kestrel used a list of guessed names. Which DC event shows the attempts against names that do not exist in the domain?', options: ['4771 with failure code 0x18', '4769 with 0x17', '4740', '4768 with status 0x6'], answer: 3, explain: 'When the client principal is unknown, the KDC fails the TGT request with KDC_ERR_C_PRINCIPAL_UNKNOWN (0x6), logged as a failed 4768. 4771 0x18 means the account exists but the password was wrong.' },
        { q: 'An analyst sees several 4769 requests for an account, but cannot find any 4768 for it on either DC in the past two hours. Before concluding it is a golden ticket, what should the analyst check FIRST?', options: ['Whether the account has an SPN registered that makes it a service account', 'Whether the 4769 tickets use AES, since forged tickets always use RC4', 'Whether any DC logged a 4768 for it earlier within the TGT lifetime', 'Whether the user changed their password recently, which would invalidate old tickets'], answer: 2, explain: 'A legitimate TGT can be hours old, so a missing 4768 in a short window is not proof. Search all DCs across the TGT lifetime. If none exists, the forged-ticket hypothesis gets much stronger.' }
      ] },
      submit: { prompt: 'Write the escalation note to Marcus Chen for the 2027-01-20 DC findings. Give a timeline of the attack chain in UTC and CST (spray, success, Kerberoasting, AS-REP roasting, DCSync, suspected golden ticket) with the account and event ID for each step. Then state the three containment actions you would recommend first and why that order, and list every account whose credentials you would treat as compromised.', minWords: 250, rubric: ['Timeline is in correct order with accurate times, accounts and event IDs', 'Correctly identifies 10.40.12.55 as the source and kpham as the first compromised account', 'Lists all exposed accounts (kpham, the five roasted service accounts, svc_ftp, svc_backup, and krbtgt by implication)', 'Containment order is defensible (for example isolate or block the source host, disable or reset svc_backup and remove its replication rights, plan the double krbtgt reset)', 'Distinguishes confirmed facts from inferences such as the golden ticket'] }
    },
    {
      n: 4,
      title: 'Scenario "Locked out"',
      summary: 'Work the Thursday queue across Kestrel Search and Kestrel EDR: a password spray, a service account takeover, a new local admin and a scheduled task among look-alikes. Build the timeline and containment plan.',
      learn: { html: `
<p>This week you learned to read single events. Real incidents arrive as a pile of them, from several hosts, in two time zones, mixed with normal activity. Today's job is to turn that pile into a <strong>timeline</strong>, decide how far the attacker got (<strong>scope</strong>), and recommend <strong>containment</strong> in the right order. The scenario starts the way many identity incidents do at Kestrel: with the help desk phones.</p>

<h4>Building a timeline from Windows events</h4>
<p>A timeline is a table with one row per meaningful action, in time order. It is the backbone of every incident ticket and every report you will write. Build it in five steps:</p>
<ol>
<li><strong>Pick one time zone and say so.</strong> Windows stores UTC; Event Viewer, help desk tickets and people use local time. Convert everything to UTC for the table and add a CST column only where people will read it. Kestrel is UTC-6 in winter.</li>
<li><strong>Find the anchor events.</strong> These are the few events you are sure of: the first lockout, the successful logon, the account creation. Everything else gets placed relative to them.</li>
<li><strong>Pivot outward.</strong> From each anchor, pull related events using the fields that link them: the <strong>source IP</strong> (who else did it talk to?), the <strong>account</strong> (where else did it log on?), the <strong>Logon ID</strong> (what did this one session do on this host?), and for Sysmon the <strong>ProcessGuid</strong> (what did this process start, write or connect to?).</li>
<li><strong>Keep one row per action, not per event.</strong> Six hundred failed pre-authentications are one row ("spray, 150 accounts, 09:10 to 09:25"). A 4720 and its 4722 in the same second are one row ("local account created and enabled").</li>
<li><strong>Cite the evidence.</strong> Each row names the host, the log, the event ID and, when you have it, the record ID, so anyone can verify it.</li>
</ol>
<table>
<tr><th>Time (UTC)</th><th>Host</th><th>Account</th><th>Action</th><th>Evidence</th></tr>
<tr><td>2027-01-18 01:52:10</td><td>KST-ENG-WS-007</td><td>bwells</td><td>Outlook attachment launches mshta.exe</td><td>Sysmon 1</td></tr>
<tr><td>2027-01-18 01:53:42</td><td>KST-ENG-WS-007</td><td>bwells (High)</td><td>UAC bypass via fodhelper.exe runs upd.exe elevated</td><td>Sysmon 12, 13, 1</td></tr>
<tr><td>2027-01-18 01:55:47</td><td>KST-ENG-WS-007</td><td>bwells</td><td>Service UpdaterSvc installed for persistence</td><td>Security 4697, System 7045</td></tr>
</table>
<p>That is the format your deliverable uses today: three rows from Tuesday's case as an example.</p>

<h4>Scoping: how far did it go?</h4>
<p>Containment that misses one foothold is not containment. Before recommending actions, answer these scoping questions with searches, not guesses:</p>
<ul>
<li><strong>Every account the attacker controls.</strong> Successes in the spray (4768 with 0x0, 4624, 4776 with 0x0 from the source), plus anything created or added to a group afterwards.</li>
<li><strong>Every host those accounts touched.</strong> Search 4624 for the account across all servers and workstations, and 4769 on the DCs: each <code>ServiceName</code> ending in <code>$</code> names a computer the account asked to reach.</li>
<li><strong>Every persistence mechanism.</strong> New accounts (4720), group adds (4728, 4732, 4756), services (4697, 7045), scheduled tasks (4698), Run keys (Sysmon 13). Attackers rarely stop at one.</li>
<li><strong>Every outside connection.</strong> Firewall, proxy and Sysmon 3 or 22 for downloads and command and control, so you can block them.</li>
<li><strong>The source host.</strong> A spray from an internal IP means an attacker already controls that machine. How did they get there? That is often a separate, earlier incident.</li>
</ul>

<h4>Why service accounts are prime targets</h4>
<p>Service accounts run scanners, backups, databases and integrations. From an attacker's view they are perfect: they often have broad administrator rights, they cannot use MFA, their passwords rarely change because changing them breaks things, they are frequently exempt from lockout, and nobody gets a phone call when they log on at an odd hour. The defense is a <strong>baseline</strong>: write down where each service account normally authenticates from, when, and to what. Then any deviation (a backup account logging on from a sales laptop on a Saturday night) becomes an obvious alert. Longer term, use group managed service accounts, restrict each account with "Deny log on" rights on hosts it never needs, and remove admin rights it does not use.</p>

<h4>Recognizing remote execution in 4688</h4>
<p>When an attacker with admin credentials runs commands on another machine, the method leaves a parent-process fingerprint on the target:</p>
<table>
<tr><th>Parent of cmd.exe or powershell.exe</th><th>Method</th><th>ATT&amp;CK</th></tr>
<tr><td>WmiPrvSE.exe</td><td>WMI remote execution (for example Impacket wmiexec)</td><td>T1047</td></tr>
<tr><td>services.exe, through a newly installed service</td><td>Service-based execution (PsExec and clones)</td><td>T1569.002</td></tr>
<tr><td>wsmprovhost.exe</td><td>PowerShell remoting over WinRM</td><td>T1021.006</td></tr>
<tr><td>svchost.exe hosting Task Scheduler, after a remote 4698</td><td>Remote scheduled task</td><td>T1053.005</td></tr>
</table>
<p>One well-known pattern: Impacket's wmiexec runs each command as <code>cmd.exe /Q /c &lt;command&gt; 1&gt; \\\\127.0.0.1\\ADMIN$\\__&lt;number&gt; 2&gt;&amp;1</code>, writing the output to a file on the ADMIN$ share so it can read it back. If you see that in a command line, you know both the tool family and that the attacker had admin rights.</p>

<h4>Containment for identity incidents</h4>
<p>NIST SP 800-61 Rev. 3 (2025) places incident response inside the NIST Cybersecurity Framework 2.0 functions; containment, eradication and recovery work falls under <strong>Respond</strong> and <strong>Recover</strong>. In practice, a Tier 1 or Tier 2 analyst recommends actions in this order and explains each one:</p>
<ol>
<li><strong>Stop the source.</strong> Isolate the host the attack came from. If its EDR agent is offline, use the network: disable the switch port, move it to a quarantine VLAN, or block its IP at internal firewalls. Do not power it off; memory evidence is lost.</li>
<li><strong>Take back the accounts.</strong> Disable the compromised accounts first, then reset their passwords. Kerberos tickets already issued can keep working for hours after a password reset, so disabling, plus isolating hosts the account reached, closes the gap faster. For a service account, warn the owning team: disabling a scanner account stops vulnerability scans, which is usually acceptable for a day; disabling a backup or ERP account may need a business decision, which is why the SOC manager and system owner are told immediately.</li>
<li><strong>Preserve evidence, then remove persistence.</strong> Export the relevant logs and collect a triage package and the payload hash before deleting anything. Then remove the attacker's accounts, tasks and services. Deleting a scheduled task first destroys the evidence that tells you what else it touched.</li>
<li><strong>Block indicators.</strong> Outside IPs and domains used for downloads or command and control, at the firewall, proxy and DNS.</li>
<li><strong>Hunt for what you missed.</strong> Search every host for the same persistence names, the same payload hash and logons by the attacker's accounts. Check whether any other spray target logged on successfully.</li>
<li><strong>Fix the root causes.</strong> These go in the recommendations, not the emergency actions: lockout or monitoring for service accounts, least privilege, egress filtering for servers, an EDR health alert for agents that go offline.</li>
</ol>
<div class="callout"><strong>Analyst tip:</strong> Every containment action has a cost. Say what will break ("nightly backups paused until the backup account is re-credentialed") and who must approve it. A recommendation with its trade-offs stated gets approved faster than one without.</div>

<h4>Writing the incident ticket</h4>
<p>Use the same structure as week 1, now with an incident's level of detail: a one-sentence <strong>summary</strong> that says what happened and how bad; <strong>disposition and priority</strong>; <strong>affected accounts and hosts</strong>; the <strong>timeline</strong> table; <strong>ATT&amp;CK mapping</strong> per step; <strong>actions taken</strong> (by you) versus <strong>recommended actions</strong> (for others to approve); and <strong>open questions</strong>. Open questions matter: "How did the attacker gain control of the source workstation?" is a real finding, not a gap in your work.</p>

<h4>Your event ID cheat sheet</h4>
<p>Today's portfolio piece includes a one-page cheat sheet. A good one is organized by question, not by number ("Who logged on, and how?", "Was an account created or given new rights?", "What ran?", "Did something persist?", "Did someone hide tracks?", "Which DC events show credential attacks?"). For each event give the ID, the log, the one or two fields that matter most and one sentence on what it means to an analyst. Include the logon types, the 4625 SubStatus codes, the Kerberos encryption types and the replication GUIDs. You will use this sheet in every remaining week of the course.</p>

<h4>Exam angle</h4>
<div class="callout"><strong>Exam tip:</strong> CySA+ incident questions often ask what to do FIRST. Read the scenario for what is still happening: an active attacker on a host means contain that host first; a confirmed compromised account means disable it; and evidence collection comes before eradication. Answers that delete, reimage or wipe before evidence is preserved are usually wrong, and so are answers that only notify without acting on an active threat.</div>
` },
      lab: {
        title: 'Locked out: work the Thursday queue',
        intro: `<p>Thursday 2027-01-21, 07:31 CST. The help desk escalates: users in different departments have been locked out in the last ten minutes. Dana Whitfield asks you to find out why before the phones get worse, and to clear the rest of the morning queue while you are at it. The <strong>Locked out</strong> queue in the SOC Console holds 11 tickets: the lockouts, what followed them, three approved IT changes that look like attacks, a lockout that is just a lockout, a brute-force alert on a service account, and two hits from new rules Marcus Chen back-tested overnight on Wednesday's DC logs. Every ticket has Investigate links into Kestrel Search and Kestrel EDR. Do not decide from the ticket text alone.</p>
<p>What you know:</p>
<ul>
<li>Lockout policy: 5 bad passwords within 30 minutes locks an account for 30 minutes. Service accounts are under a fine-grained password policy with <strong>no lockout</strong> (a known gap, risk accepted in 2025).</li>
<li>svc_scan is the authenticated-scan account for the Greenbone scanner. It is in the Workstation-Admins and Server-Admins groups (local administrator on every workstation and server). Its baseline: authenticates only from KST-VSCAN-01 (10.20.5.40), during the scheduled scan windows (workstations Monday 01:00 to 03:00 CST, servers Wednesday 05:00 to 07:00 UTC) and approved rescans. Its last normal TGT was 2027-01-20 11:31Z from KST-VSCAN-01, for an approved rescan.</li>
<li>10.10.50.34 is KST-HR-WS-004, an HR desktop. Its EDR sensor has reported offline since 2027-01-19 22:40Z (ticket open with the desktop team).</li>
<li>INC-4430 (Wednesday's DC attack from 10.40.12.55) is open with Tier 2. IT started rotating the exposed service account passwords this morning under CHG-2240.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> Two XML field names catch people out in Search. In 4740 the Caller Computer Name is stored in <code>TargetDomainName</code>. In 4732 the group is <code>TargetUserName</code> and the member is <code>MemberName</code> and <code>MemberSid</code>. Times in Search and EDR are UTC; ticket times are CST.</div>`,
        console: 'w2-queue',
        search: { datasets: ['w02-kst-winsec-2027-01-21', 'w02-kst-winsys-2027-01-21'], query: 'index=wineventlog | stats count by host, sourcetype', earliest: '01/21/2027:00:00:00', latest: '01/22/2027:00:00:00' },
        tools: [{ id: 'edr', scenario: 'w02-locked-out', view: 'host', host: 'KST-FS-01', label: 'Open Kestrel EDR (Locked out)' }],
        files: [
          { name: 'kst-winsec-2027-01-21.csv', path: 'data/labs/w02/kst-winsec-2027-01-21.csv', note: 'Security log events forwarded to Splunk on Thursday from both DCs, KST-FS-01, KST-SQL-01, KST-ERP-01 and KST-IT-WS-003 (11:46 to 15:37 UTC).' },
          { name: 'kst-winsys-2027-01-21.csv', path: 'data/labs/w02/kst-winsys-2027-01-21.csv', note: 'System log events (7045, 7036, 104) from the same hosts.' }
        ],
        steps: [
          { text: 'Read the context above, then scan all 11 tickets in the Locked out queue. Before opening any, write down the order you will work them in and why.', min: 5 },
          { text: 'Work KST-2101 and KST-2102 with their Search links: find the source and the caller computer of each lockout and decide which is an attack. Answer tasks 1 and 2.', min: 12 },
          { text: 'Work KST-2103: find when and from where svc_scan first authenticated successfully, and what it did next. Answer task 3.', min: 8 },
          { text: 'Work KST-2104 and KST-2105 in Kestrel EDR on KST-FS-01: the Storyline under WmiPrvSE.exe, the certutil network event, the scheduled task on the Persistence tab, and net user in Remote Shell. Answer task 4.', min: 14 },
          { text: 'Work the look-alikes KST-2106 to KST-2109. For each, find the change, request or configuration that explains it, and the one fact that would have made it an incident.', min: 16 },
          { text: 'Work the back-test hits KST-2110 and KST-2111 against Wednesday\'s DC logs.', min: 8 },
          { text: 'Draft your containment list for the incident in order, with what each action breaks and who approves it, ready for the write-up.', min: 5 }
        ],
        tasks: [
          { q: 'How many accounts were locked out by the spray (4740 events whose caller computer is the spray source)?', accept: ['9', 'nine'], hint: 'index=wineventlog EventCode=4740 | stats count by TargetDomainName', explain: 'Nine, all in the fourth pass (13:22:15 to 13:24:23 UTC). Each had one typo of its own from its own workstation earlier in the 30-minute window, so four spray attempts pushed it to five. The tenth lockout of the day, tgarcia at 11:47, came from her own laptop KST-LT-0388 (KST-2102). A careful attacker would have stopped at three passes; this one caused the phone calls that exposed the attack.' },
          { q: 'How many different accounts did 10.10.50.34 target?', accept: ['188'], hint: 'EventCode=4771 IpAddress="::ffff:10.10.50.34" | stats dc(TargetUserName)', explain: '188 accounts and 749 failures in four passes (13:06:02 to 13:24:38 UTC). Every one of the 188 names produced a 4771, which the DC only writes for accounts that exist, so the attacker had a list of real user names. That suggests they had already queried AD from the HR workstation.' },
          { q: 'At what UTC time (hh:mm:ss) was svc_scan\'s password first used successfully from the spray source?', accept: ['13:12:44', '2027-01-21 13:12:44', '13:12:44z', '13:12:44 utc', '2027-01-21 13:12:44 utc', '2027-01-21 13:12:44z', '2027-01-21t13:12:44z', '2027-01-21t13:12:44', '01/21/2027 13:12:44', '01/21/2027 13:12:44 utc'], hint: 'EventCode=4768 Status=0x0 TargetUserName=svc_scan', explain: '13:12:44 UTC (07:12:44 CST), during the second pass. Its failure at 13:06:46 was the first pass with a different password. svc_scan was dropped from the list after the success, which is why the third and fourth passes have 187 names. At 13:26:10 it took a fresh TGT and a service ticket for KST-FS-01$.' },
          { q: 'In Kestrel EDR, which external IP address did certutil.exe on KST-FS-01 download from?', accept: ['203.0.113.162', '203.0.113.162:80'], hint: 'Select certutil.exe in the KST-FS-01 tree, or search image:certutil.exe type:network.', explain: 'certutil.exe connected to 203.0.113.162:80 (patch-mirror.test) at 13:28:42 and wrote C:\\ProgramData\\SysHealth\\health.exe, 1.2 MB, unsigned (T1105). Block the IP and domain at the firewall, proxy and DNS, and sweep every host for the health.exe hash.' }
        ]
      },
      check: { title: 'Week 2 exam', questions: [
        { q: 'A server shows 4624 with LogonType 10 from 10.10.40.15. What kind of logon occurred?', options: ['Network share access', 'Remote Desktop', 'Service start', 'Unlock of a workstation'], answer: 1, explain: 'LogonType 10 is RemoteInteractive, which is RDP. Network is 3, service is 5, unlock is 7.' },
        { q: 'A server logs 4625 for the account mreyes every few seconds from one unfamiliar IP, each with SubStatus 0xC000006A, until a 4740 locks the account. The attempts then continue with SubStatus 0xC0000234. Which technique BEST fits?', options: ['T1110.003 Password Spraying', 'T1110.001 Password Guessing', 'T1558.003 Kerberoasting', 'T1136.001 Create Account: Local Account'], answer: 1, explain: 'Many wrong passwords against one real account until lockout is password guessing (brute force). 0xC0000234 means the account is now locked, and a tool that keeps trying anyway is not a person. Spraying is the opposite shape: many accounts, one or two passwords each.' },
        { q: 'Which event shows a domain account being added to the local Administrators group on a member server?', options: ['4728', '4756', '4720', '4732'], answer: 3, explain: 'The local Administrators group is a security-enabled local group, so the add is 4732, written on that server. 4728 is global groups, 4756 universal, 4720 account creation.' },
        { q: 'An analyst finds event 104 in a workstation\'s System log. What does it mean?', options: ['A log other than Security was cleared', 'A service was installed', 'The Security log was cleared by an administrator', 'The audit policy was changed'], answer: 0, explain: 'Event 104 (Eventlog) in the System log records that a log such as System or Application was cleared. Clearing the Security log is 1102. Service installation is 7045.' },
        { q: 'Which Sysmon event would show a credential-dumping tool reading lsass.exe memory?', options: ['Event 8', 'Event 7', 'Event 10', 'Event 13'], answer: 2, explain: 'Event 10 (ProcessAccess) records the source process, target lsass.exe and the access rights granted, such as 0x1010.' },
        { q: 'Sysmon shows sqlservr.exe starting cmd.exe, which runs whoami and then net user. What is the MOST likely explanation?', options: ['Normal SQL Server maintenance jobs, which run cmd.exe under the service account', 'An administrator logged on with RDP and opened a shell from SQL Server Management Studio', 'A Windows Update task that checks the SQL Server patch level with built-in commands', 'Commands executed through the database, such as xp_cmdshell abuse after SQL compromise'], answer: 3, explain: 'SQL Server should not spawn shells running discovery commands. This indicates command execution through the database engine, often after SQL credential theft or injection.' },
        { q: 'A purple team wants to measure whether Sysmon and the SIEM catch common persistence techniques. Which resource is designed for this?', options: ['Atomic Red Team', 'CVSS calculator', 'EPSS', 'Hayabusa logon-summary'], answer: 0, explain: 'Atomic Red Team provides small, ATT&CK-mapped tests to reproduce techniques safely in an authorized lab so detections can be checked.' },
        { q: 'On a DC, an analyst sees one user request 4769 tickets for six service accounts in three seconds, all with TicketEncryptionType 0x17. What should the analyst suspect?', options: ['AS-REP roasting', 'Golden ticket', 'Kerberoasting', 'DCSync'], answer: 2, explain: 'A burst of RC4 service-ticket requests for many user-account SPNs from one account is Kerberoasting (T1558.003).' },
        { q: 'Which combination in event 4662 is the clearest sign of DCSync?', options: ['Replication GUIDs with Subject KST-DC-02$', 'Replication GUIDs with Subject svc_backup', 'AccessMask 0x100 with Subject KST-DC-01$', 'ObjectServer DS with Subject SYSTEM on a DC'], answer: 1, explain: 'Replication rights used by a non-DC account such as svc_backup indicate DCSync. DC computer accounts replicate normally.' },
        { q: 'Which observation MOST strongly suggests a forged golden ticket?', options: ['Many 4771 failures with 0x18 for the same user, followed by a 4768 with status 0x0', 'A 4768 with PreAuthType 0 and RC4 encryption for a service account from a workstation', 'Many 4769 events with AES encryption for computer accounts, all from one domain controller', '4769 requests for an account with no 4768 issued for it on any DC within the TGT lifetime'], answer: 3, explain: 'A forged TGT is created offline, so the DCs never log its issuance. Service tickets requested with no matching TGT are the key indicator.' },
        { q: 'The vulnerability scanner\'s service account, normally used only from the scanner during scheduled scan windows, logs on to a file server from an HR desktop on Thursday. What should a Tier 1 analyst do FIRST?', options: ['Close the alert as scanner activity, since the account belongs to the scanner', 'Reset the passwords of all HR users, since the logon came from an HR desktop', 'Ask the HR user whether they run scans before deciding whether it is malicious', 'Escalate it as a likely compromised privileged account and scope its logons'], answer: 3, explain: 'This is far outside the account\'s baseline and the account is privileged. Escalate and scope. Closing ignores the deviation; contacting the user may tip off an attacker and does not contain anything.' },
        { q: 'A spray came from an internal workstation whose EDR agent is offline. What is the BEST first containment step?', options: ['Power off the workstation at once so the attacker loses control of it', 'Reimage the workstation immediately so the attacker\'s tools are removed', 'Isolate it at the network: disable its switch port or move it to a quarantine VLAN', 'Wait for the EDR agent to reconnect so it can be isolated cleanly from the EDR console'], answer: 2, explain: 'Network isolation stops the activity while preserving memory and disk evidence. Powering off destroys memory; reimaging destroys evidence; waiting lets the attack continue.' },
        { q: 'An analyst builds a timeline from DC events in UTC and help desk tickets in CST. What is the BEST practice?', options: ['Convert all rows to one stated time zone, adding local time only where needed', 'Keep each source in its own time zone and note which zone each row uses', 'Use the help desk\'s local times for every row, because people understand them', 'Remove the times and order the events by record ID across all hosts and logs'], answer: 0, explain: 'A single stated time zone (usually UTC) prevents ordering mistakes. Record IDs are only ordered within one log on one host.' },
        { q: 'A 4688 on a server shows Creator Process Name WmiPrvSE.exe and the command line cmd.exe /Q /c net user backup1 P@ss /add 1> \\\\127.0.0.1\\ADMIN$\\__1700000000.1 2>&1. Which technique does the parent process indicate?', options: ['T1047 Windows Management Instrumentation', 'T1021.001 Remote Desktop Protocol', 'T1569.002 Service Execution', 'T1059.005 Visual Basic'], answer: 0, explain: 'WmiPrvSE.exe as the parent, with output redirected to ADMIN$, is the wmiexec-style pattern for remote execution through WMI (T1047).' },
        { q: 'What does the TaskContent field of event 4698 let an analyst determine?', options: ['Only the task name and the folder it was created in', 'The command the task runs, its trigger and the account it runs as', 'The password of the account that created the task, in encoded form', 'Whether the task has already run and the exit code of its last run'], answer: 1, explain: '4698 includes the full task XML: actions (the command), triggers (boot, logon, time) and the principal it runs as. Whether it has run is in the Task Scheduler Operational log.' },
        { q: 'An analyst confirms a malicious scheduled task and a backdoor local admin on a file server. Which order is BEST?', options: ['Delete the task and the account at once, then collect the logs and a triage package', 'Reimage the server from the last clean backup, then review the logs for the root cause', 'Collect logs, a triage package and the payload hash, then remove the task and account', 'Change only the password of the account that created them and keep monitoring the host'], answer: 2, explain: 'Preserve evidence before eradication, then remove all persistence. Changing one password leaves the backdoor account and task in place.' },
        { q: 'Event 4732 shows a member added to Builtin\\Administrators, but Account Name is "-" and only a SID ending in -1003 is shown. How should the analyst identify the account?', options: ['It is a deleted account, so the SID cannot be resolved to a name any more', 'Match the SID to the 4720 that created a local account with that SID', 'Assume it is the built-in Administrator account, which often shows no name', 'Look up the SID in the DC\'s 4769 events, which list the account behind every SID'], answer: 1, explain: 'For local accounts the member name is often blank. The 4720 that created the account lists its Security ID, so matching the SID identifies it.' },
        { q: 'Nine users are locked out within three minutes. Every 4740 lists the same Caller Computer Name, an HR desktop none of them use. What does this MOST likely indicate?', options: ['Nine users with stale passwords on their phones', 'A domain controller replication fault', 'A password attack running from the HR desktop', 'A misconfigured lockout policy'], answer: 2, explain: 'Caller Computer Name identifies where the bad passwords came from. One unrelated host causing lockouts across departments points to a spray or guessing tool on that host.' },
        { q: 'Which command produces a single CSV timeline from a folder of EVTX files, tagged with Sigma and built-in rule hits?', options: ['chainsaw search -i svc_scan evtx\\ --json -o timeline.json', 'wevtutil qe Security /f:text > timeline.csv', 'Get-WinEvent -Path evtx\\*.evtx | Export-Csv timeline.csv', 'hayabusa.exe csv-timeline -d evtx -o timeline.csv'], answer: 3, explain: 'Hayabusa\'s csv-timeline builds a timeline with rule titles and levels. Chainsaw search pulls events that match one string or field, wevtutil reads one log as text, and Get-WinEvent piped to Export-Csv gives a CSV with no rule tags at all.' },
        { q: 'Why did svc_scan avoid lockout during the spray, even though it failed once and was attacked in several passes?', options: ['Service accounts cannot fail Kerberos pre-authentication, so its failure never counted toward the lockout threshold', 'A fine-grained policy gave service accounts no lockout, and it was guessed in the second pass', 'The attacker switched to NTLM for svc_scan, and NTLM failures do not count toward account lockout', 'Domain controllers never lock out accounts that have SPNs, because that would break the services'], answer: 1, explain: 'Kestrel exempted service accounts from lockout, and svc_scan\'s password was guessed in the second pass. The exemption removes both protection and the help desk signal, which is why service accounts need monitoring baselines.' }
      ] },
      submit: { prompt: 'Portfolio piece: Windows event ID cheat sheet + incident ticket. Part 1, the incident ticket for "Locked out": a one-sentence summary; disposition and priority with a reason; affected accounts and hosts; a UTC timeline of at least 10 rows (time, host, account, action, event ID); ATT&CK mapping for each stage; your containment actions in order, each with what it breaks and who approves it; and at least two open questions. Part 2, a one-page cheat sheet organized by analyst question (who logged on and how, account and group changes, what ran, persistence, log tampering, credential attacks on the DC), giving for each event the ID, the log, the key fields and one sentence on what it means.', minWords: 400, rubric: ['Timeline is accurate, in UTC, ordered, and cites host and event ID for each row (spray, svc_scan success, KST-FS-01 logon, kst_support, Administrators add, download, scheduled task)', 'Scope and affected assets are complete: KST-HR-WS-004, svc_scan, KST-FS-01, kst_support, SysHealthCheck, health.exe, patch-mirror.test and 203.0.113.162', 'Containment order is defensible (isolate the source host, disable svc_scan, preserve evidence before removing persistence, block indicators, hunt) with trade-offs and approvers named', 'ATT&CK mapping is correct (T1110.003, T1078, T1047, T1136.001, T1105, T1053.005)', 'Cheat sheet covers the week\'s event IDs by analyst question with correct key fields, logon types and status codes'], portfolio: true }
    }
  ]
});
