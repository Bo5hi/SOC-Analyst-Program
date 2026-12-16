window.SOC_addTechniques([
  { id: 'T1569.002', name: 'T1569.002 System Services: Service Execution' },
  { id: 'T1021.002', name: 'T1021.002 Remote Services: SMB/Windows Admin Shares' },
  { id: 'T1046', name: 'T1046 Network Service Discovery' },
  { id: 'T1564.008', name: 'T1564.008 Hide Artifacts: Email Hiding Rules' },
  { id: 'T1114.003', name: 'T1114.003 Email Collection: Email Forwarding Rule' },
  { id: 'T1595.003', name: 'T1595.003 Active Scanning: Wordlist Scanning' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1078.004', name: 'T1078.004 Valid Accounts: Cloud Accounts' },
  { id: 'T1566', name: 'T1566 Phishing' },
  { id: 'T1569', name: 'T1569 System Services' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1021.001', name: 'T1021.001 Remote Services: Remote Desktop Protocol' },
  { id: 'T1204', name: 'T1204 User Execution' },
  { id: 'T1486', name: 'T1486 Data Encrypted for Impact' },
  { id: 'T1564', name: 'T1564 Hide Artifacts' },
  { id: 'T1114', name: 'T1114 Email Collection' },
  { id: 'T1052', name: 'T1052 Exfiltration Over Physical Medium' },
  { id: 'T1052.001', name: 'T1052.001 Exfiltration Over Physical Medium: Exfiltration over USB' }
]);

window.SOC_addAlerts([
  { id: 'w1-shift', week: 1, title: 'First shift (Thursday scenario)', note: 'Thursday 2027-01-14, day shift. Some alerts matter more than their tool severity suggests. Model answers are shown after each submission.' }
], [
{
  id: 'KST-1101', set: 'w1-shift', time: '2027-01-14 07:06 CST', source: 'Entra ID Protection', toolSeverity: 'Medium',
  title: 'Impossible travel: sign-in from Amsterdam 22 minutes after Kansas City',
  context: [['User', 'anovak@kestrelmfg.example (Engineering, standard user)'], ['Device', 'KST-LT-0552 (company laptop, compliant)'], ['Asset criticality', 'Standard']],
  evidence: `Sign-in 1  06:44 CST  IP 198.51.100.196  Location: Kansas City, US   App: Outlook      MFA: satisfied (Authenticator)
Sign-in 2  07:06 CST  IP 203.0.113.77    Location: Amsterdam, NL     App: SharePoint   MFA: satisfied (token)
Device ID on both sign-ins: KST-LT-0552 (compliant, Intune-managed)`,
  pivots: [['IP 203.0.113.77 WHOIS', 'Registered to the VPN provider Kestrel contracts for remote users. Same egress as Monday\'s KST-1001.'], ['VPN logs', 'anovak connected to the corporate VPN at 07:03 CST from 198.51.100.196 (his home ISP).'], ['Handoff note', 'TUNE-031 (trust this egress range for impossible travel) is approved but not implemented yet.']],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1078', 'T1078.004'], escalate: false },
  explain: 'Same device, MFA satisfied, and the second IP is Kestrel\'s own VPN provider. anovak did not travel: the rule relied on a location lookup for the VPN egress, so the activity the alert claims never happened. False positive, P4. For the technique, record none, or T1078 Valid Accounts (the misuse an impossible-travel rule is built to catch) if your SOC notes the rule\'s target. Reference TUNE-031 in the ticket so the tuning work has another data point. You should have closed this in under five minutes.'
},
{
  id: 'KST-1102', set: 'w1-shift', time: '2027-01-14 07:24 CST', source: 'Perimeter firewall', toolSeverity: 'Low',
  title: 'Inbound port scan against VPN appliance (blocked)',
  context: [['Target', 'KST-VPN-01 (DMZ, public IP 203.0.113.12)'], ['Source', '198.51.100.66 (internet)'], ['Asset criticality', 'High (internet-facing)']],
  evidence: `07:15:02 to 07:22:47  198.51.100.66 -> 203.0.113.12  TCP SYN to 312 distinct ports
Allowed: 443/tcp (VPN portal) - 2 requests: GET / -> 200, GET /favicon.ico -> 200
Blocked: all other ports by default-deny rule`,
  pivots: [['IP reputation', '198.51.100.66 is listed by two threat feeds as a mass internet scanner, active against thousands of networks this week.'], ['VPN appliance logs', 'No authentication attempts from 198.51.100.66.']],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1595'], escalate: false },
  explain: 'Real, unauthorized scanning (T1595), so true positive: being blocked does not make an attack benign. The firewall stopped everything except the public portal page and there were no login attempts, so P4: document and close. If the same IP later tried to log in to the VPN, that would be a new and more serious alert.'
},
{
  id: 'KST-1103', set: 'w1-shift', time: '2027-01-14 07:52 CST', source: 'Email security gateway', toolSeverity: 'Medium',
  title: 'Malicious attachment quarantined: 12 recipients',
  context: [['Recipients', '12 users in Purchasing and Finance'], ['Sender', 'ap@supplier-invoices.example (first-time sender)'], ['Asset criticality', 'Standard']],
  evidence: `Subject:     Overdue remittance - PO 66120
Attachment:  Remittance_66120.xlsm
SHA256:      4f1c9a77e2b05d3c18a6f0e94b2d7c51a9e3f8062bd4c71e5a0f93d26b8c4e17
Verdict:     Malicious (sandbox: macro launches PowerShell)
Action:      Quarantined before delivery (12 of 12)
SPF: fail   DKIM: none   DMARC: fail`,
  pivots: [['Message trace', '0 of 12 copies delivered. No user has requested release from quarantine.'], ['Proxy logs', 'No Kestrel host has contacted supplier-invoices.example.']],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1566.001', 'T1566'], escalate: false },
  explain: 'A real malicious attachment (T1566.001), so true positive, stopped at the Delivery stage: nothing reached a mailbox. P4. Block the sender domain and add the hash to the blocklist. Compare with a phish that was delivered but not clicked, which Kestrel rates P3.'
},
{
  id: 'KST-1104', set: 'w1-shift', time: '2027-01-14 08:15 CST', source: 'EDR', toolSeverity: 'Medium',
  title: 'PsExec service installed on file server',
  context: [['Actor', 'KESTREL\\adm_jsmith (IT operations admin)'], ['Target', 'KST-FS-01 (file server, 10.20.2.20)'], ['Asset criticality', 'Critical (file server)']],
  evidence: `08:11:40  KST-FS-01  EventID 4624  Logon type 3  Account: KESTREL\\adm_jsmith  Source: 10.10.40.12
08:11:40  KST-FS-01  EventID 7045  Service installed: PSEXESVC
08:11:41  PSEXESVC.exe -> cmd.exe /c "C:\\Patch\\install-kb.cmd"
08:14:05  cmd.exe -> wusa.exe C:\\Patch\\kb-2027-01.msu /quiet /norestart`,
  pivots: [['Asset inventory', '10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.'], ['Change calendar', 'CHG-2231: "January patching of file servers, PsExec deployment from KST-IT-WS-002", approved, 08:00 to 10:00 today, owner jsmith.'], ['adm_jsmith sign-ins', 'Only from KST-IT-WS-002 today, MFA satisfied.']],
  links: [{ label: 'Map what PsExec did in the ATT&CK Navigator', tool: 'attack', scenario: 'blank' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1569.002', 'T1569', 'T1021.002', 'T1021'], escalate: false },
  explain: 'PsExec on a file server is exactly what attackers do, which is why the rule exists. Here the source host, the account, the window and the commands (installing a Windows update package) all match CHG-2231. Benign true positive, P4, cite the change number. Without the change ticket, the same evidence would be an escalation.'
},
{
  id: 'KST-1105', set: 'w1-shift', time: '2027-01-14 08:31 CST', source: 'SIEM correlation (Windows Security log)', toolSeverity: 'Low',
  title: 'Multiple failed logons from one source',
  context: [['Source', '10.40.8.15 (Plant 2 range)'], ['Target', 'KST-DC-01 (domain controller)'], ['Rule', 'DR-04: 50 or more failed logons from one source in 10 minutes']],
  evidence: `08:18:02 to 08:27:44  KST-DC-01  EventID 4625 (logon failed) x 60
  Source network address: 10.40.8.15   Logon type: 3
  60 distinct target accounts, 1 attempt each
  Status: 0xC000006D  Sub status: 0xC000006A (bad password)
08:29:51  KST-DC-01  EventID 4624 (logon success)  Account: KESTREL\\svc_backup  Source: 10.40.8.15  Logon type: 3
08:29:51  KST-DC-01  EventID 4672 (special privileges assigned)  Account: svc_backup`,
  pivots: [['Account baseline', 'svc_backup is a member of Backup Operators. In the last 90 days it has logged on only from KST-BKP-01 (10.20.6.10), never from a workstation. Password last changed in 2023.'], ['Source host', '10.40.8.15 is KST-LT-0711, a Plant 2 laptop assigned to a production planner. It is one of the Plant 2 PCs with no EDR agent.'], ['Follow-on activity', '08:31:10 svc_backup from 10.40.8.15 accessed the share \\\\KST-BKP-01\\Backups$ (EventID 5140).'], ['Change calendar', 'No change today involves svc_backup, KST-BKP-01 or Plant 2.']],
  links: [
    { label: 'Check the targets in the asset inventory (Kestrel Search)', tool: 'search', q: '| inputlookup kestrel_assets | search ip="10.20.1.10" OR ip="10.20.6.10" | table ip, host, owner, dept, criticality', datasets: ['w03-kestrel-assets'] },
    { label: 'Compare password guessing and spraying in the ATT&CK Navigator', tool: 'attack', scenario: 'blank' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1110.003', 'T1110', 'T1078', 'T1078.002'], escalate: true },
  explain: 'This is the first hidden high. The rule only counts failures, so the tool rated it Low. But 60 accounts with one attempt each is a password spray (T1110.003), and it ended in a success for svc_backup, a privileged service account that has never logged on from a workstation, from a Plant 2 laptop with no EDR. It then went straight for the backup share, which is how ransomware crews remove the victim\'s way to recover. Confirmed compromise of a privileged account: true positive, P1, escalate to Marcus Chen immediately. Recommend Tier 2 block the laptop at the network (it has no EDR to isolate it), reset the svc_backup password, and review everything svc_backup touched.'
},
{
  id: 'KST-1106', set: 'w1-shift', time: '2027-01-14 08:58 CST', source: 'DLP', toolSeverity: 'Medium',
  title: 'SSN pattern matches emailed to external domain',
  context: [['User', 'kmorgan (HR, benefits coordinator)'], ['Host', 'KST-HR-WS-004'], ['Asset criticality', 'Standard']],
  evidence: `To:          census@benefits-broker.example
Subject:     2027 open enrollment census - Kestrel
Attachment:  Kestrel_census_2027.xlsx  (1,184 rows, 1,184 SSN pattern matches)
Transport:   TLS enforced (partner connector "Benefits Broker")
DLP policy:  "PII to external" - action: allow (partner exception), alert`,
  pivots: [['Partner register', 'benefits-broker.example is Kestrel\'s contracted benefits broker. Data sharing agreement DSA-019 covers the annual census, approved by HR and Legal.'], ['History', 'kmorgan sent the same file to the same address in January 2026. Exception PEX-007 routes this partner through the enforced-TLS connector.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none'], escalate: false },
  explain: 'Sensitive data really left Kestrel, so the DLP rule was right, but the transfer is covered by DSA-019, goes to the contracted partner, and uses the approved encrypted connector. Benign true positive, P4, cite DSA-019 and PEX-007. Do not suggest disabling the rule: the same data going to any other domain would be a serious incident.'
},
{
  id: 'KST-1107', set: 'w1-shift', time: '2027-01-14 09:40 CST', source: 'Network IDS (Suricata)', toolSeverity: 'High',
  title: 'Internal host scanning server subnets',
  context: [['Source', '10.10.40.12 (IT subnet)'], ['Targets', '10.20.0.0/16 (servers)'], ['Asset criticality', 'High (server subnet)']],
  evidence: `09:31 to 09:39  10.10.40.12 -> 10.20.0.0/16  SYN probes to 1,000 ports on 214 hosts
Service and version detection probes on 22, 80, 443, 445, 1433, 3389
1,946 IDS alerts in 8 minutes across 14 scan signatures`,
  pivots: [['Asset inventory', '10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.'], ['Change calendar', 'CHG-2234: "Quarterly network discovery scan of server VLANs for asset inventory", approved, 09:30 to 11:00 today, owner jsmith, tool Nmap from KST-IT-WS-002.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['T1046', 'none'], escalate: false },
  explain: 'An internal host scanning the server network is a serious signal when unexplained (T1046 Network Service Discovery). This one matches CHG-2234 exactly: source host, tool, targets and time window. Benign true positive, P4. The tool rated it High; the change calendar you read at 07:00 told you it was coming.'
},
{
  id: 'KST-1108', set: 'w1-shift', time: '2027-01-14 10:12 CST', source: 'EDR', toolSeverity: 'Low',
  title: 'Potentially unwanted application blocked',
  context: [['User', 'tgarcia (Purchasing)'], ['Host', 'KST-LT-0388'], ['Asset criticality', 'Standard']],
  evidence: `Detection:  PUA:Win32/BundledToolbar (potentially unwanted application)
File:       C:\\Users\\tgarcia\\Downloads\\FreePDFConvert_setup.exe
Parent:     explorer.exe (user double-clicked the download)
Action:     Blocked and removed before installation completed`,
  pivots: [['EDR timeline', 'No child processes, no persistence, no network connections from the installer.'], ['Proxy', 'Downloaded at 10:09 from downloads.freepdf-tools.example. No further visits.']],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1204.002', 'T1204', 'none'], escalate: false },
  explain: 'The detection was correct and the software was unapproved, so true positive: unauthorized activity stays a true positive even when a control blocks it. The EDR stopped it before it installed and nothing else happened, so P4. Recommend a reminder to the user about the software request process.'
},
{
  id: 'KST-1109', set: 'w1-shift', time: '2027-01-14 10:20 CST', source: 'EDR', toolSeverity: 'High',
  title: 'Ransomware behavior: mass file renames',
  context: [['User', 'rdiaz (Engineering, CAD designer)'], ['Host', 'KST-ENG-WS-112'], ['Asset criticality', 'High (engineering data)']],
  evidence: `10:14:03 to 10:19:58  pdmsync.exe renamed 1,412 files in C:\\PDM\\Vault\\Pump-Line-A\\
Pattern:   *.SLDPRT.tmp -> *.SLDPRT    *.SLDASM.tmp -> *.SLDASM
Entropy:   unchanged before and after rename (files not encrypted)
No ransom note, no shadow copy deletion, no new file extensions`,
  pivots: [['Software inventory', 'pdmsync.exe is the approved CAD vault client, signed by the CAD vendor, installed on all engineering workstations.'], ['IT ticket', 'INC-4417: Engineering IT started a full re-sync of the Pump-Line-A vault at 10:10 after a storage move.']],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1486'], escalate: false },
  explain: 'The rule treats mass renames as ransomware, but ransomware also changes file contents. Here a signed, approved client restored temporary files to their normal names, file entropy did not change, and there is no ransom note or shadow copy deletion. The activity the alert claims, ransomware encrypting files, did not happen; the rule\'s logic matched something it should not have. That is a false positive (not a benign true positive, which needs the claimed activity to be real), P4. Technique: none, or T1486 Data Encrypted for Impact, the behavior the rule was built to catch. Raise a tuning request to exclude signed pdmsync.exe renames of *.tmp back to their original extension, and nothing broader.'
},
{
  id: 'KST-1110', set: 'w1-shift', time: '2027-01-14 10:47 CST', source: 'Microsoft 365 alert policy', toolSeverity: 'Low',
  title: 'New inbox rule created',
  context: [['User', 'mreyes@kestrelmfg.example (Purchasing; approves supplier payments)'], ['Asset criticality', 'Standard']],
  evidence: `10:41 CST  New-InboxRule  Mailbox: mreyes@kestrelmfg.example
  Name:        "."
  Conditions:  SubjectOrBodyContainsWords "invoice", "payment", "bank", "wire"
  Actions:     MoveToFolder "RSS Subscriptions"; MarkAsRead True;
               ForwardTo ap.kestrel@mailbox-secure.example
  Client IP:   203.0.113.161   Client: Outlook on the web`,
  pivots: [['Entra ID sign-ins', '10:36 CST mreyes signed in from 203.0.113.161 (hosting provider), Firefox on Linux, "MFA requirement satisfied by claim in the token." Her usual sign-ins are from 203.0.113.5 (Kestrel office) and 198.51.100.24 (home ISP), Edge on Windows.'], ['Email gateway', 'Yesterday at 16:52 mreyes clicked "Shared document: Q1 supplier price list", which led to hxxps://kestrelmfg-sso[.]example/login. The domain was unrated at the time.'], ['Badge and laptop', 'mreyes badged into HQ at 07:55 and has been active on KST-LT-0442 in Kansas City all morning.']],
  links: [{ label: 'Find the mailbox rule techniques in the ATT&CK Navigator', tool: 'attack', scenario: 'blank' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1564.008', 'T1564', 'T1114.003', 'T1114', 'T1078', 'T1078.004', 'T1566.002', 'T1566'], escalate: true },
  explain: 'The second hidden high. A rule named "." that hides payment emails in a folder nobody reads and forwards them outside is the classic setup for business email compromise (T1564.008 hiding, T1114.003 forwarding). It was created from a hosting-provider IP on Linux while mreyes was at her desk in Kansas City, and the session came from a token, which fits yesterday\'s click on a fake Kestrel sign-in page (T1566.002) that stole her session. Confirmed compromise of a standard account with payment authority: true positive, P2, escalate. Recommend revoking her sessions, removing the rule, resetting her password, and asking Finance to confirm any recent supplier bank detail changes by phone.'
},
{
  id: 'KST-1111', set: 'w1-shift', time: '2027-01-14 11:20 CST', source: 'Endpoint device control', toolSeverity: 'Medium',
  title: 'Unapproved USB storage device: write blocked',
  context: [['User', 'bcole (Finance, budget analyst)'], ['Host', 'KST-FIN-WS-009'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `11:18:44  USB mass storage connected (64 GB, serial 4C530001230816108045)
Policy:    Removable storage is read-only for Finance (writes blocked)
11:18:50  Write blocked: C:\\Users\\bcole\\Documents\\Budget_2027_draft.xlsx -> E:\\
11:19:30  Device removed`,
  pivots: [['Manager call', 'bcole\'s manager, reached by phone, says bcole wanted to work on the budget at home and did not know USB writes were blocked.'], ['History', 'No files were written to the device. No other removable media events for bcole in 90 days.']],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none', 'T1052.001', 'T1052'], escalate: false },
  explain: 'The write attempt really happened and was not authorized, so true positive. It is not a benign true positive: harmless and blocked is not the same as authorized. The control worked, no data left, and there is no sign of compromise or bad intent. Under the Kestrel standard that is P3 (policy violation, no compromise). Technique: none (no adversary), or T1052.001 Exfiltration over USB, the behavior the control exists to stop. Record it, let the manager handle the conversation, and point the user to the approved remote-work option. No escalation.'
},
{
  id: 'KST-1112', set: 'w1-shift', time: '2027-01-14 13:05 CST', source: 'Web server logs (KST-WEB-01 via SIEM)', toolSeverity: 'Medium',
  title: 'Repeated requests to WordPress login page',
  context: [['Target', 'KST-WEB-01 (nginx on Ubuntu, customer portal front end)'], ['Source', '192.0.2.213 (internet)'], ['Asset criticality', 'High (internet-facing)']],
  evidence: `12:51:07 to 13:03:55 CST  192.0.2.213  2,410 requests
  POST /wp-login.php -> 404   (2,180)
  POST /xmlrpc.php   -> 404   (230)
Sample (nginx access.log, UTC):
192.0.2.213 - - [14/Jan/2027:18:51:07 +0000] "POST /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"`,
  pivots: [['Web server', 'KST-WEB-01 runs a custom portal on nginx. There is no WordPress installation; every request returned 404.'], ['IP reputation', '192.0.2.213 is widely reported for automated WordPress login attacks.']],
  links: [{ label: 'Check the Reconnaissance and Credential Access columns in the ATT&CK Navigator', tool: 'attack', scenario: 'blank' }],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1110.001', 'T1110', 'T1595.003', 'T1595'], escalate: false },
  explain: 'Real, unauthorized attack traffic from a bot, so true positive: a failed attack is still an attack. It is aimed at WordPress pages that do not exist on Kestrel\'s server and every request failed with 404. P4. Automated POSTs to a login page are login guessing, so T1110.001 Password Guessing (or its parent T1110) is the best mapping; T1595.003 Wordlist Scanning also fits if you read it as probing for WordPress pages. Note that the log sample is in UTC (18:51 UTC = 12:51 CST). Optionally recommend a rate limit or block for this source at the perimeter.'
},
{
  id: 'KST-1113', set: 'w1-shift', time: '2027-01-14 14:12 CST', source: 'Windows Security log (domain controller)', toolSeverity: 'Medium',
  title: 'Interactive logon to domain controller by admin account',
  context: [['Actor', 'KESTREL\\adm_jsmith (IT operations admin)'], ['Host', 'KST-DC-02'], ['Asset criticality', 'Critical (domain controller)']],
  evidence: `14:09:31  KST-DC-02  EventID 4624  Logon type 10 (RemoteInteractive)  Account: KESTREL\\adm_jsmith  Source: 10.10.40.12
14:10:02  repadmin.exe /showrepl
14:10:40  dcdiag.exe /test:replications`,
  pivots: [['Ticketing system', 'INC-4421: "AD replication warning between KST-DC-01 and KST-DC-02", opened 13:58, assigned to jsmith.'], ['PAM', 'adm_jsmith credential checked out at 14:08 by jsmith for INC-4421, MFA satisfied, session recorded.'], ['Asset inventory', '10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1021.001', 'T1021', 'T1078', 'T1078.002'], escalate: false },
  explain: 'Interactive logons to domain controllers deserve a look every time, because an attacker with a stolen admin password would do exactly this (T1021.001 Remote Desktop Protocol with T1078 Valid Accounts, the techniques the rule is built to catch; none is also accepted for a benign true positive). This one is from the admin\'s normal workstation, through a PAM checkout tied to INC-4421, and the commands are standard replication diagnostics. Benign true positive, P4, cite INC-4421. If the logon had no ticket, came from another host, or ran different commands, it would be an escalation.'
}
]);

window.SOC_WEEKS.push({
  n: 1,
  status: 'ready',
  title: 'SOC foundations, architecture and frameworks',
  goal: 'Take an alert from the queue to a closed or escalated ticket using a written SOP, and name its ATT&CK technique.',
  objectives: ['1.1', '1.5', '3.1'],
  tools: ['SOC Console', 'Kestrel IR Case Desk', 'ATT&CK Navigator', 'CyberChef', 'Kestrel Search', 'Kestrel ticket template'],
  deliverable: 'SOC Triage SOP (1 page)',
  days: [
    {
      n: 1,
      title: 'Inside a SOC',
      learn: { html: `
<p>A Security Operations Center (SOC) is the team that watches an organization's systems around the clock, decides which signals are real attacks, and starts the response. The SOC does not own the firewalls, the laptops or the cloud accounts. It owns the <em>decision</em>: is this activity normal, is it an attack, and who needs to act right now?</p>
<p>For the next 16 weeks you work in the SOC of <strong>Kestrel Manufacturing</strong>, a fictional 1,200-person company in Kansas City, Missouri that makes industrial pump assemblies. Kestrel has a corporate office, two plants (Sedalia and Rolla), Microsoft 365, a customer portal in AWS, and a plant-floor network of machines called the OT (operational technology) network. Every lab, alert and log in this course comes from Kestrel, so by week 16 you will know its network the way a real analyst knows their employer's.</p>

<h4>What a SOC actually does</h4>
<p>People often picture a SOC as a room of screens. The screens are the least important part. A SOC is a set of <strong>functions</strong>, and a small SOC may have one person covering several of them.</p>
<table>
<tr><th>Function</th><th>What it means in practice</th></tr>
<tr><td>Monitoring and triage</td><td>Watching the alert queue, deciding what each alert means, closing noise and escalating real threats. This is where almost every analyst starts.</td></tr>
<tr><td>Incident response</td><td>Containing, investigating and recovering from confirmed incidents, following the incident response plan.</td></tr>
<tr><td>Threat intelligence</td><td>Learning who attacks companies like Kestrel and how, and turning that knowledge into hunts and detections.</td></tr>
<tr><td>Threat hunting</td><td>Searching for attackers that no alert has caught, starting from a hypothesis such as "someone is using stolen VPN credentials."</td></tr>
<tr><td>Detection engineering</td><td>Writing, testing and tuning the rules that create alerts, so that real attacks alert and normal business does not.</td></tr>
<tr><td>Vulnerability management support</td><td>Reading scan results, prioritizing what to fix, and checking whether a vulnerability is being exploited.</td></tr>
<tr><td>Reporting and metrics</td><td>Telling leadership what happened, how fast the SOC responded, and where the risk is.</td></tr>
</table>
<p>CySA+ covers all of these. This course follows the same order a new analyst learns them: triage first (weeks 1 to 4), then network, cloud and threat intelligence (weeks 5 to 9), vulnerability management (weeks 10 to 12), and incident response and reporting (weeks 13 to 16).</p>

<h4>SOC models</h4>
<p>Not every company builds its own SOC. Running one 24 hours a day, 7 days a week takes at least eight to ten analysts once you account for nights, weekends, vacations and training. Many organizations buy some or all of it.</p>
<ul>
<li><strong>In-house SOC:</strong> the company's own staff and tools. Most control and the deepest knowledge of the business, but the highest cost and the hardest to staff overnight.</li>
<li><strong>MSSP (managed security service provider):</strong> a vendor monitors the customer's alerts and notifies the customer when something looks wrong. The customer usually does the response. An MSSP sees many customers, which helps it recognize attack patterns, but it knows little about any one business.</li>
<li><strong>MDR (managed detection and response):</strong> a vendor monitors, hunts, and can take response actions itself, such as isolating a host through the EDR tool or disabling an account. MDR usually brings its own EDR or works through the customer's.</li>
<li><strong>Hybrid:</strong> an in-house team covers business hours and a provider covers nights and weekends, or the provider handles Tier 1 while the in-house team handles Tier 2 and response.</li>
<li><strong>Follow-the-sun:</strong> a large company with teams in several time zones hands the queue from region to region so every team works daytime hours.</li>
</ul>
<table>
<tr><th>Question</th><th>In-house</th><th>MSSP</th><th>MDR</th></tr>
<tr><td>Who watches the alerts?</td><td>Company staff</td><td>Vendor</td><td>Vendor</td></tr>
<tr><td>Who contains a compromised host?</td><td>Company staff</td><td>Usually the company</td><td>Vendor, within agreed limits</td></tr>
<tr><td>Who knows the business best?</td><td>Company staff</td><td>Company staff</td><td>Company staff</td></tr>
<tr><td>Main weakness</td><td>Cost and night coverage</td><td>Slow handoff to the customer</td><td>Limited business context; trust in an outside party</td></tr>
</table>
<p>Kestrel runs a <strong>hybrid</strong> model. The in-house SOC works 07:00 to 17:00 Central time, Monday to Friday. An MDR provider covers nights and weekends, can isolate endpoints, and must phone the on-call Tier 2 analyst for anything rated P1 or P2. Every morning the first thing the day shift reads is the MDR provider's overnight summary.</p>
<div class="callout"><strong>Exam tip:</strong> when a question describes a provider that "monitors and notifies," think MSSP. When it describes a provider that can "isolate," "contain" or "respond on the customer's behalf," think MDR.</div>

<h4>Who does what</h4>
<table>
<tr><th>Role</th><th>Main job</th></tr>
<tr><td>Tier 1 analyst</td><td>Works the alert queue: triage, first investigation, close or escalate, document.</td></tr>
<tr><td>Tier 2 analyst</td><td>Deeper investigation of escalated alerts, scoping (how many hosts and accounts are involved), containment recommendations.</td></tr>
<tr><td>Tier 3 / IR / detection engineering</td><td>Threat hunting, incident response leadership, writing and tuning detections.</td></tr>
<tr><td>Threat intelligence</td><td>Tracks threat actors and turns intel into hunts and detections.</td></tr>
<tr><td>SOC manager</td><td>Staffing, metrics, process, and reporting to leadership.</td></tr>
</table>
<p>At Kestrel the SOC manager is <strong>Dana Whitfield</strong>. The Tier 2 lead is <strong>Marcus Chen</strong>, who is the person you escalate to during the day. The CISO, <strong>Priya Natarajan</strong>, is told about every P1. You are a new Tier 1 analyst. Tier 1 is not a lesser job: Tier 1 sees every alert first, and a Tier 1 analyst who closes a real attack as noise has made the most expensive mistake in the SOC.</p>
<p>The tiers are about <em>depth of investigation</em>, not about importance. A Tier 1 analyst is expected to answer three questions quickly and well: what happened, is it bad, and who needs to know. A Tier 2 analyst then answers the slower questions: how did it start, how far did it spread, and what do we do about it.</p>
<p>Some SOCs say <strong>Level 1 and Level 2</strong> instead of Tier 1 and Tier 2; they mean the same thing. A common career path is Level 1, then Level 2, then incident response or threat hunting.</p>

<h4>Job titles you will see in postings</h4>
<p>Tiers describe how a SOC splits the queue. Job postings use titles instead, and CySA+ expects you to know what each one does.</p>
<table>
<tr><th>Title</th><th>Main job</th></tr>
<tr><td>SOC analyst / cybersecurity analyst</td><td>Monitors and triages alerts, investigates, and decides what needs action. This is the role CySA+ is built around.</td></tr>
<tr><td>Incident response analyst</td><td>Works confirmed incidents: containment, investigation, recovery, and working out how and why the attack happened so it does not happen again.</td></tr>
<tr><td>Threat hunter</td><td>Looks for attackers that no alert has caught, usually by comparing systems against a baseline of what normal looks like.</td></tr>
<tr><td>Threat intelligence analyst</td><td>Profiles threat actors, links tactics seen at many organizations to one group, and turns that knowledge into detections and hunts.</td></tr>
<tr><td>Vulnerability analyst</td><td>Runs and reads scans, prioritizes findings, and tracks the fixes.</td></tr>
<tr><td>Cybersecurity engineer</td><td>Designs, builds and maintains the secure systems and security tools the SOC depends on.</td></tr>
<tr><td>Penetration tester</td><td>Attacks systems with written permission to find weaknesses before a real attacker does.</td></tr>
</table>
<p><strong>Team colors.</strong> The <strong>blue team</strong> defends: it detects, investigates and responds. A SOC is a blue team. The <strong>red team</strong> attacks with permission, as penetration testers and red teamers do. A <strong>purple team</strong> is both working together, so every technique the red team tries is checked against what the blue team actually detected.</p>
<p><strong>What hunting looks like.</strong> Kestrel's engineering workstations are all built from the same image, so they normally run the same set of programs. If a handful of them run two extra programs that the rest do not, a hunter asks why. The answer may be approved software that only that team uses, or it may be the first sign of an attacker that nothing alerted on.</p>

<h4>The SOC tool stack</h4>
<table>
<tr><th>Tool</th><th>What it does</th><th>Where you use it in this course</th></tr>
<tr><td>SIEM (security information and event management)</td><td>Collects logs from many sources, normalizes them, stores them, and runs detection rules across them.</td><td>Kestrel Search</td></tr>
<tr><td>EDR (endpoint detection and response)</td><td>Records process, file and network activity on each host, and can isolate a host.</td><td>The EDR console</td></tr>
<tr><td>XDR (extended detection and response)</td><td>EDR plus other sources (email, identity, cloud, network), usually from one vendor, correlated into a single incident view.</td><td>Concept only</td></tr>
<tr><td>IDS / IPS (intrusion detection / prevention system)</td><td>Matches network traffic against signatures. An IPS can also block the traffic.</td><td>Suricata alerts in Kestrel Search</td></tr>
<tr><td>NDR (network detection and response)</td><td>Watches network traffic for unusual behavior, such as beaconing or a new internal connection, not only known signatures.</td><td>Zeek data in Kestrel Search and the Packet Analyzer</td></tr>
<tr><td>Vulnerability scanner</td><td>Finds missing patches and weak settings.</td><td>The Vulnerability Scanner (weeks 11 and 12)</td></tr>
<tr><td>SOAR and case management</td><td>Automates repeatable steps and keeps each case in one place: evidence, indicators of compromise (IOCs), timeline and tasks.</td><td>SOAR and the Case Manager (from week 10)</td></tr>
</table>
<p>Many SOCs run open-source versions of these tools, such as Wazuh as the SIEM and DFIR-IRIS or TheHive for case management. The screens differ from product to product, but the workflow is the same one you learn here: alert, triage, merge related alerts into a case, investigate, decide, document.</p>

<h4>A day on the Tier 1 desk</h4>
<ol>
<li><strong>Shift handoff.</strong> Read the handoff note from the previous shift (or the MDR overnight summary): open tickets, anything still being watched, any changes planned for today.</li>
<li><strong>Check the change calendar.</strong> Approved changes (patching, scans, migrations) explain a lot of alerts. Knowing them before you open the queue saves time.</li>
<li><strong>Work the queue.</strong> Highest priority first, oldest first within a priority. Each alert ends with a disposition, a priority, a ticket note and either a close or an escalation.</li>
<li><strong>Follow up.</strong> Check escalated tickets for questions from Tier 2, and finish any tuning requests you raised.</li>
<li><strong>Hand off.</strong> Write the handoff note for the next shift. Anything open must say what is known, what is not known, and the next step.</li>
</ol>

<h4>The alert lifecycle</h4>
<ol>
<li><strong>Detect:</strong> a tool (SIEM, EDR, email gateway, firewall, identity provider) raises an alert because something matched a rule or looked unusual.</li>
<li><strong>Triage:</strong> is it real, how bad is it, and does it need someone more senior? Triage should be quick: minutes, not hours.</li>
<li><strong>Investigate:</strong> gather the evidence that proves your answer. Look at the surrounding activity: what happened just before and just after, on the same host and for the same user.</li>
<li><strong>Escalate or close:</strong> hand it up with your findings, or close it with a reason.</li>
<li><strong>Document:</strong> write the ticket so another analyst could pick it up cold.</li>
<li><strong>Improve:</strong> if the alert was noise, suggest a tuning change, such as excluding the vulnerability scanner during its approved window.</li>
</ol>
<p>The last step is the one new analysts skip. A SOC that never tunes drowns in its own alerts. Every false positive you close without a tuning note will fire again tomorrow.</p>
<p>When an alert turns out to be a real incident, the same flow continues past triage. A common way to name the whole SOC workflow is <strong>detection, triage, investigation, response</strong> (containing the threat, such as isolating a host), <strong>eradication and recovery</strong>, and <strong>post-incident improvement</strong>. Week 13 compares this with the formal incident response life cycle.</p>

<h4>Reading an alert in the SOC Console</h4>
<p>The SOC Console in this course shows each alert the way a real SIEM or SOAR (security orchestration, automation and response) tool would. Learn the parts now, because every week uses them.</p>
<table>
<tr><th>Field</th><th>What it tells you</th><th>What to watch for</th></tr>
<tr><td>ID and time</td><td>The ticket number and when the alert fired.</td><td>The time zone. Kestrel alerts show Central time (CST); many raw logs are in UTC (CST plus 6 hours in winter).</td></tr>
<tr><td>Source</td><td>Which tool raised it: EDR, Entra ID, firewall, IDS, DLP.</td><td>Each source sees a different slice. An EDR alert tells you about a process; a firewall alert tells you about a connection.</td></tr>
<tr><td>Tool severity</td><td>How bad the vendor's rule thinks this is.</td><td>The vendor does not know your business. It is a starting point, not your answer.</td></tr>
<tr><td>Context</td><td>The user, host, and asset criticality.</td><td>Privileged accounts, domain controllers, finance systems and anything near the OT network raise the stakes.</td></tr>
<tr><td>Evidence</td><td>The raw events that triggered the alert.</td><td>Read every line. Parent processes, command lines, IPs and file paths are where the answer usually is.</td></tr>
<tr><td>Pivots</td><td>Results of the lookups you would run next: WHOIS, change calendar, other logs.</td><td>A pivot can confirm or overturn your first impression.</td></tr>
</table>

<h4>Outcome vocabulary</h4>
<table>
<tr><th>Outcome</th><th>Meaning</th><th>Kestrel example</th></tr>
<tr><td>True positive</td><td>The activity is malicious or unauthorized, whether it succeeded or was blocked.</td><td>Word launches encoded PowerShell on a finance laptop.</td></tr>
<tr><td>Benign true positive</td><td>The rule fired correctly and the activity really happened, but it was authorized or expected.</td><td>A contracted penetration tester, working under a signed authorization letter, trips the IDS.</td></tr>
<tr><td>False positive</td><td>The rule matched something it should not have, so the activity the alert claims did not happen.</td><td>A threat-intel feed wrongly lists a software vendor's update server as malicious, and every PC that checks for updates raises an alert.</td></tr>
<tr><td>False negative</td><td>An attack happened and nothing alerted.</td><td>An attacker uses a stolen password from a normal location.</td></tr>
<tr><td>True negative</td><td>Nothing bad happened and nothing alerted.</td><td>Normal business.</td></tr>
</table>
<p>The false negative is the dangerous one: nobody is looking at it. That is why threat hunting (week 9) exists.</p>
<p><strong>Other labels for the same outcomes.</strong> Case management tools and exam questions do not all use these exact words. Some split true positives into <em>true positive with impact</em> (the attack did damage or got through) and <em>true positive without impact</em> (real, but blocked or harmless). Some say <em>legitimate</em> or <em>authorized activity</em> where Kestrel says benign true positive. Whatever the label, apply the two-question test below and you will land on the right one.</p>
<p>Kestrel decides every disposition with the same <strong>two-question test</strong>, asked in this order:</p>
<ol>
<li><strong>Did the activity the rule describes actually happen?</strong> Read the rule's logic, not only the alert title, and check the evidence. If the alert rests on something that is not true (a mis-parsed field, a wrong location lookup, a bad threat-intel entry, a signature matching harmless bytes, the wrong host), the answer is no: <strong>false positive</strong>. The detection or its data is broken.</li>
<li><strong>If it happened, was it authorized or expected?</strong> Look for proof: an approved change, a service request, a sanctioned tool, a contracted test, a planned rotation, an honest user mistake. Yes: <strong>benign true positive</strong>. No, or you cannot find proof: <strong>true positive</strong>.</li>
</ol>
<p>Two consequences of this test catch new analysts out:</p>
<ul>
<li><strong>Unauthorized but blocked is still a true positive.</strong> Example: the web application firewall blocks a burst of SQL injection probes against the customer portal from an unknown internet address. The attack was real and nobody authorized it, so it is a true positive, even though nothing got through. What the block changes is the <em>priority</em>: true positive, P4, document and close. "Harmless" never turns unauthorized activity into a benign true positive; it only lowers the priority, usually to P3 or P4, often with no escalation.</li>
<li><strong>Expected side effects of planned work are benign true positives, not false positives.</strong> Example: IT rotates a service account's password under an approved change, and a reporting server that still holds the old password fails to log on every few minutes, tripping a "possible brute force" rule that counts failed logons. The failures really happened, exactly as the rule counts them, so question 1 is yes and this is not a false positive. They are an expected result of the planned change, so question 2 is yes: benign true positive. The fix is to update the stored password, not to tune the rule.</li>
</ul>
<p>"Proof" means something you can cite in the ticket: a change ticket number, a service request, the on-call roster, or a confirmation from the asset owner through a trusted channel. "The user said it was them" in a chat message is not proof, because an attacker who controls the account can also answer the chat.</p>
<p><strong>ATT&amp;CK technique on non-malicious alerts.</strong> For a benign true positive or a false positive, Kestrel tickets record either "none" (no adversary was involved) or the technique the rule was built to detect. Both are accepted in the SOC Console; say which one you used.</p>
<div class="callout"><strong>Analyst tip:</strong> a false positive is a problem with the <em>detection</em> and should lead to a tuning request. A benign true positive is a detection working correctly on legitimate activity; the fix, if any, is an exception scoped as narrowly as possible (one source IP, one time window), never "turn the rule off."</div>

<h4>Alert fatigue</h4>
<p>Alert fatigue is what happens when analysts see so many low-value alerts that they stop reading them carefully. It is one of the most common reasons real attacks are missed: the alert fired, but it was the 400th alert of the day and it looked like the 399 before it. Fighting alert fatigue is everybody's job. Tier 1 contributes by writing precise tuning requests ("rule X fires on scanner 10.20.5.40 during CHG windows; suggest excluding that source during approved scan windows") rather than just closing the same noise every day.</p>

<h4>Tool severity versus SOC priority</h4>
<p>The tool's severity is the vendor's guess. The SOC's <strong>priority</strong> is your decision, and it depends on facts the vendor cannot know:</p>
<ul>
<li><strong>Impact:</strong> what is affected? A domain controller, a privileged account, finance data or the OT network matter more than a kiosk PC.</li>
<li><strong>Confidence:</strong> how sure are you that it is malicious?</li>
<li><strong>Scope:</strong> one host or twenty? One account or a whole department?</li>
<li><strong>Stage:</strong> a blocked scan is early and harmless. Data leaving the company is late and serious.</li>
</ul>
<p>A tool may rate a blocked port scan "High" and a single successful logon "Low." If that logon is a service account signing in from a laptop it has never used, after a password spray, the logon is the real incident. Never sort your thinking by the tool's color.</p>

<h4>Kestrel SOC severity standard</h4>
<table>
<tr><th>Priority</th><th>Respond within</th><th>Typical example</th></tr>
<tr><td>P1 Critical</td><td>15 minutes</td><td>Confirmed compromise of a privileged account; ransomware behavior; data theft still in progress.</td></tr>
<tr><td>P2 High</td><td>1 hour</td><td>Confirmed malware on one host; compromise of a standard account; suspicious activity by a privileged user; a likely data theft by one user that has already stopped.</td></tr>
<tr><td>P3 Medium</td><td>4 hours</td><td>Phishing received but not clicked; policy violation with no sign of compromise.</td></tr>
<tr><td>P4 Low</td><td>Next business day</td><td>Blocked scanning from the internet; authorized activity that needs a record.</td></tr>
</table>
<p>"Respond within" means a qualified person is actively working the incident in that time, not that it is fixed. At night the MDR provider's phone call to the on-call Tier 2 analyst starts that clock.</p>

<h4>When Tier 1 escalates at Kestrel</h4>
<ul>
<li>Any P1 or P2.</li>
<li>Any confirmed compromise of a host or account.</li>
<li>Any unexplained activity involving a privileged account, a domain controller, or the plant (OT) network.</li>
<li>Any sign that data is leaving the company.</li>
<li>You have worked it for 20 minutes and still cannot decide.</li>
</ul>
<p>Activity on a domain controller or by an admin account that is fully explained by a change ticket or the on-call roster is documented with that reference and closed. The escalation rule exists for activity you <em>cannot</em> explain. Over-escalating is a real problem too: if Tier 1 sends everything up, Tier 2 drowns and the real P1 waits in a pile of P4s.</p>

<h4>Ticket anatomy</h4>
<p>Every ticket you write in this course has the same parts: <strong>summary</strong> (one sentence), <strong>disposition</strong> and <strong>severity</strong>, <strong>affected assets and users</strong>, <strong>evidence</strong> (what you saw and where), <strong>timeline</strong>, <strong>ATT&amp;CK mapping</strong>, <strong>actions taken</strong>, and <strong>recommendation</strong>. The test of a good ticket is simple: could another analyst, who has never seen the alert, read your ticket and reach the same conclusion without opening the SIEM?</p>

<h4>Worked example: an account lockout</h4>
<p>At 09:14 CST the SIEM raises "Account locked out: bwells" (Windows event ID 4740 on KST-DC-01). The tool rates it Medium. Here is how a senior analyst works it.</p>
<p><strong>Read the evidence.</strong> Event 4740 names the caller computer: KST-ENG-WS-007, which is Brian Wells's own desktop. Kestrel's lockout policy is 5 bad passwords within 30 minutes. Before the lockout there are 5 failed logons (event ID 4625) for bwells, all from KST-ENG-WS-007, about 4 minutes apart, all with the "bad password" reason.</p>
<p><strong>Pivot.</strong> The help desk log shows bwells changed his password at 08:55. The failures start at 08:57. A desktop that keeps retrying the <em>old</em> password on a schedule (a saved drive mapping or a phone syncing mail) produces exactly this pattern: one source, a steady rhythm, starting right after a password change. A password attack usually looks different: many accounts, or many sources, or a source outside the normal network.</p>
<p><strong>Decide.</strong> Question 1: the failures and the lockout really happened, so the alert is not a false positive. Question 2: the cause is a stale saved credential after the user's own password change, an honest mistake rather than an attacker: benign true positive, P4, no escalation.</p>
<p><strong>Document.</strong></p>
<pre class="data">Summary:     bwells locked out by stale saved credential on own desktop after password change.
Disposition: Benign true positive    Priority: P4    Escalated: No
Assets:      KST-ENG-WS-007 (Engineering desktop), account KESTREL\\bwells
Evidence:    4740 on KST-DC-01 09:14 CST, caller KST-ENG-WS-007. 5 x 4625 (bad password)
             08:57-09:14 from KST-ENG-WS-007 only. Help desk: password changed 08:55.
Timeline:    08:55 password change; 08:57 first failure; 09:14 lockout.
ATT&amp;CK:      None (no adversary activity).
Actions:     Called user at desk extension from directory; user removed saved drive credential.
Recommend:   None. Pattern matches known post-change behavior.</pre>
<p>Notice what the ticket does not say: it does not say "probably fine" or "looks benign." It says what was seen, where, and why that leads to the conclusion.</p>
<div class="callout"><strong>Exam tip:</strong> CySA+ scenario questions often include the tool's severity as a distractor. Base your answer on the asset, the account, the evidence and the business context, not on the color the vendor chose.</div>
` },
      lab: {
        title: 'SOC Console tour: 10 tutorial alerts',
        intro: `<p>Monday, 2027-01-11, 07:00 CST. The MDR provider's overnight summary says the night was quiet, and ten alerts are waiting for the day shift. Work them in the SOC Console exactly as you would on the job. The model answer and its reasoning appear after each submission. ATT&amp;CK mapping is taught on Wednesday; for now, make your best guess from the technique names. Some alerts have an <strong>Investigate</strong> section with buttons that open an in-site tool, such as CyberChef for an encoded command; use them before you decide.</p>`,
        console: 'w1-tutorial',
        tools: [{ id: 'ircase', scenario: 'tutorial', view: 'alerts', label: 'Open the Kestrel IR Case Desk tutorial' }],
        steps: [
          { text: 'Open the SOC Console (top menu) and read the whole queue before opening any alert: ID, time, source and tool severity. Answer tasks 1 and 2.', min: 6 },
          { text: 'Work KST-1001 and KST-1002: read the context, evidence and pivots, choose disposition, priority, technique and escalation, and write a one- or two-sentence analyst note for each. Compare with the model answer.', min: 11 },
          { text: 'Work KST-1003 and KST-1004 the same way. For each, write down which piece of evidence decided your disposition.', min: 11 },
          { text: 'Work KST-1005 and KST-1006. Note where your priority differs from the tool severity and why.', min: 11 },
          { text: 'Work KST-1007 and KST-1008. Answer task 3 from the KST-1007 pivots.', min: 11 },
          { text: 'Work KST-1009 and KST-1010. Answer task 4 from the KST-1010 pivots.', min: 11 },
          { text: 'Review the model answers for all ten alerts and answer tasks 5 to 7.', min: 6 },
          { text: 'Many SOCs work alerts in a case management platform instead of a console like this one. Open the Kestrel IR Case Desk tutorial (button above) and follow its walkthrough: assign alerts, merge related alerts into a new case and into an existing one, close the alerts that need no case with a resolution and a note, then build and close the case. Answer tasks 8 and 9.', min: 18 }
        ],
        tasks: [
          { q: 'Before opening any alert: how many alerts in the queue does the source tool rate High?', accept: ['5', 'five'], hint: 'Count the red High tags in the queue list.', explain: 'KST-1002, 1006, 1008, 1009 and 1010 are rated High by their tools. Only some of them turn out to be serious.' },
          { q: 'Which alert ID is the only one the source tool rates Low?', accept: ['KST-1004', '1004', 'kst1004'], hint: 'Look at the severity tags in the queue.', explain: 'KST-1004, the blocked port scan, is the only Low. It is a real scan (true positive) but stays P4 because nothing got through.' },
          { q: 'In KST-1007, what is the request number that authorized the new domain account?', accept: ['REQ-5531', '5531', 'req5531', 'req 5531'], hint: 'Check the ticketing system pivot.', explain: 'REQ-5531 approved the temporary help desk account. Citing it in the ticket is what turns "probably fine" into a documented benign true positive.' },
          { q: 'In KST-1010, what is the host name of internal source 10.20.5.40?', accept: ['KST-VSCAN-01', 'kst-vscan-01.corp.kestrelmfg.example', 'vscan-01'], hint: 'Check the asset inventory pivot.', explain: '10.20.5.40 is KST-VSCAN-01, Kestrel\'s vulnerability scanner. Knowing the scanner\'s address by heart saves time every month.' },
          { q: 'Across all ten model answers, how many alerts are escalated to Tier 2?', accept: ['4', 'four'], hint: 'Count the model answers with Escalate = Yes.', explain: 'KST-1002 (malware), 1006 (MFA fatigue), 1008 (coin miner) and 1009 (insider upload) are escalated. Six of ten are handled and closed at Tier 1.' },
          { q: 'Which alert ID does the model answer rate P1?', accept: ['KST-1006', '1006', 'kst1006'], hint: 'Only one alert involves a confirmed account takeover with OT access.', explain: 'KST-1006 is an MFA fatigue attack that succeeded against an account with OT remote access. The tool called it High; the SOC calls it P1.' },
          { q: 'How many of the ten model answers are benign true positives?', accept: ['3', 'three'], hint: 'Look for activity that was real but authorized.', explain: 'KST-1003 (EICAR test), 1007 (approved account) and 1010 (approved scan) are benign true positives. Each one is backed by a change or request number.' },
          { q: 'In the IR Case Desk tutorial, which resolution status fits alert #1209 (failed sign-ins followed by success for eburke)?', accept: ['legitimate', 'legitimate activity'], hint: 'Read the enrichment lines: the password reset and the help desk call. Then apply the two-question test.', explain: 'The failures really happened, so it is not a false positive. They came from the user\'s own compliant laptop on the office network, right after a self-service password reset, and the help desk confirms caps lock was on; MFA then succeeded: authorized activity, an honest mistake. In Kestrel terms that is a benign true positive; the case desk calls it Legitimate.' },
          { q: 'Which resolution status fits alert #1210 (the reported "mailbox storage full" email)?', accept: ['true positive without impact', 'true positive w/o impact', 'tp without impact', 'true positive, without impact'], hint: 'Was the email malicious? Did anyone click?', explain: 'The email is a real credential-phishing lure, so it is a true positive. The message trace and proxy show no clicks and no host contacted the domain, so nothing was harmed: true positive without impact. Purge the remaining copy and keep the IOCs.' }
        ]
      },
      check: { questions: [
        { q: 'Which SOC role is primarily responsible for working the alert queue and deciding whether to close or escalate each alert?', options: ['Tier 1 analyst', 'Tier 3 detection engineer', 'SOC manager', 'Threat intelligence analyst'], answer: 0, explain: 'Tier 1 owns the queue: triage, first investigation, and the close-or-escalate decision.' },
        { q: 'An IDS alert fires on SQL injection patterns. The source is Kestrel\'s own vulnerability scanner during its approved scan window. What is the best disposition?', options: ['True positive, low priority', 'Benign true positive', 'False positive', 'False negative'], answer: 1, explain: 'The traffic really contained SQL injection patterns, so the activity the rule describes happened, and it was authorized. That is a benign true positive. It is not a false positive, because the activity really happened, and it is not a true positive, because the scan was approved.' },
        { q: 'Why is a false negative considered the most dangerous outcome?', options: ['It wastes analyst time on alerts that turn out to be noise', 'It creates duplicate tickets that skew the queue counts', 'A real attack is happening and no one is looking at it', 'It lowers the SOC\'s detection metrics in monthly reports'], answer: 2, explain: 'A false negative means an attack went undetected, so no response starts.' },
        { q: 'An "impossible travel" alert fires because a user\'s connection exits a corporate VPN node in another country. The user never left Missouri. What is the disposition?', options: ['True positive', 'Benign true positive', 'False positive', 'True negative'], answer: 2, explain: 'The condition the alert describes (the user travelling impossibly fast) did not happen. The location data was misleading, so it is a false positive, and it should lead to a tuning request for the VPN egress range.' },
        { q: 'Under the Kestrel severity standard, how quickly must a P1 alert get a response?', options: ['15 minutes', '1 hour', '4 hours', 'Next business day'], answer: 0, explain: 'P1 Critical requires a qualified person actively working it within 15 minutes.' },
        { q: 'A company wants a provider that monitors alerts, hunts for threats, and can isolate endpoints on its behalf. Which service model fits best?', options: ['MSSP', 'MDR', 'In-house SOC', 'Penetration testing firm'], answer: 1, explain: 'MDR providers detect and respond, including actions like host isolation. A traditional MSSP mostly monitors and notifies, leaving response to the customer.' },
        { q: 'A vendor says its product watches internal network traffic for unusual behavior, such as a workstation contacting the same outside address every five minutes, and can block the connection. Which category of tool is this?', options: ['NDR', 'EDR', 'SIEM', 'DLP'], answer: 0, explain: 'Network detection and response watches traffic for unusual behavior and can act on it. EDR watches processes on a host, a SIEM correlates logs from many sources, and DLP looks for sensitive data leaving.' },
        { q: 'Which situation requires a Tier 1 analyst at Kestrel to escalate?', options: ['A phishing email to three users that was blocked before delivery', 'A port scan from the internet that the firewall blocked on every port', 'A confirmed sign-in to a domain admin account from an unknown device', 'A password reset by the help desk under an approved service request'], answer: 2, explain: 'Anything unexplained involving a privileged account, plus any confirmed compromise, is escalated. The other three are routine and closed at Tier 1.' },
        { q: 'A SIEM rule rates an alert Low: one successful logon by svc_backup. The logon came from a Plant 2 laptop the account has never used, two minutes after 60 failed logons against other accounts from the same laptop. What should the analyst do?', options: ['Close it as P4, because the tool rated it Low and the logon succeeded', 'Wait for the next correlation run to see whether the tool raises the severity', 'Ask the laptop user in a chat message whether the logon was really them', 'Set the priority from the evidence and Kestrel\'s standard, and escalate'], answer: 3, explain: 'Tool severity is a vendor guess. A service account logging on from a new host right after a spray is a likely compromise of a privileged account, which is P1 and must be escalated. A chat reply is not proof, because the attacker may control the account.' },
        { q: 'An analyst is halfway through investigating a P2 when the shift ends. What BEST ensures the investigation continues without loss?', options: ['Leave the ticket open with a short note and finish the work first thing next morning', 'Close the ticket now and open a fresh one tomorrow with the same evidence attached', 'Escalate it to the CISO so leadership decides who continues the work overnight', 'Update the ticket with findings, open questions and next steps, and hand it off directly'], answer: 3, explain: 'A P2 cannot wait overnight, and a closed ticket loses the history. The ticket plus a direct handoff lets the next analyst continue from exactly where you stopped.' }
      ] },
      submit: {
        prompt: 'Pick one of the tutorial alerts that you escalated and write it up as a full Kestrel ticket: summary, disposition and severity, affected assets and users, evidence, timeline, ATT&CK mapping, actions taken, and recommendation. Aim for 150 to 200 words. (You already wrote short closing notes for the alerts you closed in the IR Case Desk.)',
        minWords: 150,
        rubric: ['The ticket has all eight parts of the Kestrel ticket anatomy.', 'Disposition and priority are justified with specific evidence (IPs, processes, ticket numbers), not opinion.', 'Times include a time zone and the timeline is in order.', 'The recommendation is specific: the next containment or investigation step for this incident.']
      }
    },
    {
      n: 2,
      title: 'Security architecture through an analyst\'s eyes',
      learn: { html: `
<p>You cannot defend what you cannot see. An analyst who does not know where the logs come from will ask the SIEM questions it cannot answer, and will trust silence that means nothing. Today you learn what Kestrel's architecture looks like, which logs tell you what, and how to spot the places where an attacker would be invisible.</p>

<h4>The Kestrel network at a glance</h4>
<table>
<tr><th>Zone</th><th>Addresses</th><th>What lives there</th></tr>
<tr><td>Corporate users</td><td>10.10.0.0/16</td><td>Laptops and desktops. Finance 10.10.20.0/24, Engineering 10.10.30.0/24, IT 10.10.40.0/24, HR 10.10.50.0/24.</td></tr>
<tr><td>Servers</td><td>10.20.0.0/16</td><td>Domain controllers KST-DC-01 and KST-DC-02, file server KST-FS-01, SQL, ERP, backups, Splunk, Elastic, the vulnerability scanner.</td></tr>
<tr><td>DMZ</td><td>172.16.10.0/24</td><td>Public web server KST-WEB-01 (nginx on Ubuntu) and the VPN appliance KST-VPN-01.</td></tr>
<tr><td>Plant 1, Sedalia</td><td>10.30.0.0/16</td><td>Plant office users, connected to corporate over a site-to-site VPN.</td></tr>
<tr><td>Plant 2, Rolla</td><td>10.40.0.0/16</td><td>Acquired in 2026. Its own internet connection and weaker monitoring.</td></tr>
<tr><td>OT network</td><td>10.50.0.0/16</td><td>Jump hosts KST-OT-JMP-01 and 02, HMIs, PLCs (10.50.10.0/24).</td></tr>
<tr><td>VPN pool</td><td>10.60.0.0/16</td><td>Addresses handed to remote users when they connect.</td></tr>
<tr><td>AWS</td><td>10.100.0.0/16</td><td>The customer portal, account 111122223333, region us-east-2.</td></tr>
</table>
<p>Learn the address ranges now. When an alert shows 10.40.x.x, you should know without looking that it is a Plant 2 machine, and that Plant 2 has less telemetry than anywhere else. When you see 10.60.x.x, it is a remote user on the VPN, and the VPN logs will tell you who.</p>

<h4>Network and infrastructure concepts</h4>
<ul>
<li><strong>On-premises, cloud and hybrid:</strong> Kestrel has servers in its own data closet, Microsoft 365 for email and files, and AWS for its customer portal. That makes it a hybrid environment. Each part logs differently and keeps logs for a different length of time.</li>
<li><strong>Segmentation:</strong> dividing the network into zones with VLANs and firewalls, so users, servers, the DMZ and the plant floor cannot all talk to each other freely. Good segmentation limits how far an attacker can move after the first compromise, and it creates choke points where traffic can be logged.</li>
<li><strong>DMZ (demilitarized zone):</strong> the zone for internet-facing servers. If KST-WEB-01 is compromised, the DMZ firewall rules should stop the attacker from reaching the domain controllers directly.</li>
<li><strong>IT/OT separation:</strong> the plant network runs physical machines: PLCs (programmable logic controllers) that drive motors and valves, and HMIs (human-machine interfaces) that operators use to watch them. OT systems are often old, cannot run EDR agents, and cannot be patched or rebooted on short notice. The OT network should talk to corporate IT only through tightly controlled jump hosts.</li>
<li><strong>Zero trust:</strong> a model (described in NIST SP 800-207) built on three ideas: verify every request explicitly, grant least privilege, and assume breach. Being on the internal network earns no trust by itself.</li>
<li><strong>SASE and SD-WAN:</strong> SD-WAN (software-defined WAN) routes branch traffic over whatever links are available. SASE (secure access service edge) combines that networking with cloud-delivered security, such as a secure web gateway and zero trust network access, so remote users and branch offices get the same controls as headquarters.</li>
<li><strong>Virtualization, containers and serverless:</strong> each one changes what you can see. A virtual machine looks like a normal host and can run an EDR agent. A container may live for minutes, so its logs must be shipped off before it disappears. A serverless function has no host to put an agent on at all, so you rely on the cloud provider's logs.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> when a scenario says an attacker moved from a user subnet straight to a sensitive server, the architectural fix is segmentation. When it says the SOC could not tell what happened inside a cloud function, the answer is the provider's logs, not an agent.</div>

<h4>Operating system concepts you will use every week</h4>
<p><strong>Windows.</strong> Attackers live where Windows lets programs run, start automatically, and store settings.</p>
<table>
<tr><th>Concept</th><th>Where it lives</th><th>Why the SOC cares</th></tr>
<tr><td>Processes</td><td>Each has a process ID, a parent process, an image path and a command line.</td><td>The parent-child chain is the single most useful clue on an endpoint. Word should not start PowerShell.</td></tr>
<tr><td>Services</td><td>Programs started by the Service Control Manager, often as SYSTEM.</td><td>A new service is a common way to persist or to run code remotely.</td></tr>
<tr><td>Registry</td><td>A settings database in hives: HKLM (machine-wide) and HKCU (current user) are the two you will read most.</td><td>Run keys such as <code>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</code> start programs at every logon.</td></tr>
<tr><td>File system</td><td><code>C:\\Windows\\System32</code> for the operating system, <code>C:\\Users\\&lt;name&gt;\\AppData</code> for user data, <code>C:\\ProgramData</code> for shared program data.</td><td>System file names in the wrong folder are a classic disguise: a real svchost.exe lives in System32.</td></tr>
<tr><td>Scheduled tasks</td><td>Task Scheduler, stored under <code>C:\\Windows\\System32\\Tasks</code>.</td><td>Persistence and delayed execution.</td></tr>
<tr><td>Event logs</td><td><code>.evtx</code> files under <code>C:\\Windows\\System32\\winevt\\Logs</code>: Security, System, Application, and Sysmon if installed.</td><td>Logons, process starts, account changes. Week 2 is all about them.</td></tr>
</table>
<p><strong>Linux.</strong> Kestrel's web server KST-WEB-01 runs Ubuntu. The layout is different but the questions are the same.</p>
<table>
<tr><th>Concept</th><th>Where it lives</th><th>Why the SOC cares</th></tr>
<tr><td>Configuration</td><td><code>/etc</code>, including <code>/etc/passwd</code> (accounts) and <code>/etc/shadow</code> (password hashes, root-only).</td><td>A new account or a changed config file is a sign of tampering.</td></tr>
<tr><td>Logs</td><td><code>/var/log</code>. On Ubuntu and Debian, logins and sudo use are in <code>/var/log/auth.log</code>; on Red Hat family systems the same events go to <code>/var/log/secure</code>. nginx writes <code>/var/log/nginx/access.log</code>.</td><td>SSH logins, privilege use and web requests.</td></tr>
<tr><td>Services</td><td>systemd units; <code>journalctl</code> reads the systemd journal.</td><td>A new unit file is the Linux version of a new Windows service.</td></tr>
<tr><td>Scheduled jobs</td><td>cron: <code>/etc/crontab</code>, <code>/etc/cron.d</code>, and per-user crontabs.</td><td>Persistence, and the classic home of coin miners on Linux servers.</td></tr>
</table>

<h4>What each log source answers</h4>
<p>Every log source answers a small set of questions well and cannot answer others at all. Knowing which is which is the core skill of today.</p>
<table>
<tr><th>Source</th><th>Question it answers</th><th>What it cannot tell you</th></tr>
<tr><td>Firewall</td><td>Which connections were allowed or blocked between which IPs and ports?</td><td>Which user or process made the connection; what was inside it.</td></tr>
<tr><td>Web proxy</td><td>Which user or host visited which URL, and what was downloaded?</td><td>Anything that bypassed the proxy, such as traffic from a site with direct internet access.</td></tr>
<tr><td>DNS</td><td>Which host looked up which domain name, and when?</td><td>Whether a connection actually followed the lookup.</td></tr>
<tr><td>DHCP</td><td>Which host had a given IP address at a given time?</td><td>Anything about what the host did.</td></tr>
<tr><td>EDR</td><td>Which process ran, what launched it, and what did it touch?</td><td>Anything on a host with no agent.</td></tr>
<tr><td>Windows Security log</td><td>Who logged on where, which accounts and groups changed?</td><td>Cloud sign-ins.</td></tr>
<tr><td>Identity provider (Entra ID)</td><td>Who signed in to cloud apps, from where, and did MFA succeed?</td><td>What the user did after signing in.</td></tr>
<tr><td>Microsoft 365 Unified Audit Log</td><td>What users did inside mailboxes, SharePoint and Teams: rules created, files shared, mail accessed.</td><td>On-premises activity.</td></tr>
<tr><td>Cloud control plane (AWS CloudTrail)</td><td>Who called which AWS API: who changed what in the cloud account?</td><td>Network traffic inside the VPC (that is VPC Flow Logs).</td></tr>
<tr><td>Network sensor (Zeek and Suricata)</td><td>Connection records, DNS, TLS and HTTP metadata, and signature alerts at the point where the sensor sits.</td><td>Anything that does not pass the sensor.</td></tr>
<tr><td>Email gateway</td><td>Who received which message, and what was blocked?</td><td>Whether the user clicked a link later (that needs proxy or EDR).</td></tr>
<tr><td>VPN</td><td>Which user had which VPN address, from which home IP, and when?</td><td>What the user did once connected.</td></tr>
</table>
<p>Investigations chain these sources together. A typical chain: the firewall shows 10.10.20.15 talking to a bad IP; DHCP says 10.10.20.15 was KST-FIN-WS-014 at that minute; EDR on KST-FIN-WS-014 shows which process made the connection; the Windows Security log shows who was logged on. Break any link in that chain and the investigation stalls.</p>

<h4>How logs reach the SIEM</h4>
<p>A SIEM (security information and event management system) such as Splunk or Elastic collects logs from many sources, normalizes them, stores them, and runs detection rules across them. Logs arrive three main ways:</p>
<ul>
<li><strong>Agents</strong> installed on the host, such as a Splunk forwarder or Elastic Agent, which read local logs and send them on.</li>
<li><strong>Syslog</strong>, the standard for network devices and Linux, usually on port 514 (UDP or TCP), or 6514 for syslog over TLS.</li>
<li><strong>API collection</strong> for cloud services such as Entra ID, Microsoft 365 and CloudTrail, where a connector pulls logs on a schedule.</li>
</ul>
<p>Two settings decide whether a log is useful in an investigation. <strong>Forwarding:</strong> a log that stays on the device is invisible to the SIEM, and an attacker who controls the device can delete it. <strong>Retention:</strong> if DNS logs are kept for 14 days and you learn about a compromise 30 days after it started, the DNS evidence is already gone. Average dwell time, the time an attacker is inside before anyone notices, is often measured in weeks, so short retention quietly destroys evidence.</p>

<h4>Time matters</h4>
<p>Every device must sync to the same time source using NTP (Network Time Protocol, UDP port 123). If clocks drift, you cannot line up events across sources. Just as important is the <strong>time zone</strong> each log uses. Many sources, including Windows event logs internally, most cloud logs and most network sensors, record UTC. Some devices write local time. Kestrel is in America/Chicago: CST is UTC minus 6 hours in winter, and CDT is UTC minus 5 hours in summer.</p>
<pre class="data">Firewall (UTC):  2027-01-12 15:22:09  10.10.20.15 -&gt; 192.0.2.44:443 allow
DHCP (CST):      2027-01-12 09:22:09  is the same moment
Firewall (UTC):  2027-01-12 02:30:00
Local (CST):     2027-01-11 20:30:00  (the date changes too)</pre>
<p>Subtract 6 hours to go from UTC to CST in winter. Watch the date: anything before 06:00 UTC is still the previous day in Kansas City. Always write the time zone in your tickets.</p>

<h4>Identity concepts</h4>
<ul>
<li><strong>IAM (identity and access management):</strong> who exists, and what they can access. <strong>MFA (multifactor authentication):</strong> something you know plus something you have or are.</li>
<li><strong>SSO, SAML and OIDC:</strong> with single sign-on, the identity provider (IdP) signs the user in once and vouches for them to each app. In SAML the IdP sends the application (the service provider) a signed assertion. OIDC (OpenID Connect) does the same job on top of OAuth 2.0 and issues an ID token.</li>
<li><strong>Federation:</strong> trusting another organization's IdP, for example letting a partner's users sign in with their own accounts.</li>
<li><strong>PAM (privileged access management):</strong> vaulting admin credentials, checking them out for a limited time, and recording the session. At Kestrel, admin accounts start with <code>adm_</code> and service accounts with <code>svc_</code>.</li>
<li><strong>Passwordless:</strong> passkeys and FIDO2 security keys. They resist phishing because the key will only sign in to the real site it was registered with.</li>
</ul>
<p>Why the SOC cares: once an attacker has a valid session, most of what they do looks like normal user activity. Identity logs are often the only place the attack shows: an odd location, an unfamiliar device, a new MFA method, a sign-in that skipped MFA.</p>

<h4>Encryption and data protection</h4>
<p>Most traffic is encrypted with TLS, which hides content from network tools. Network sensors still see the metadata: IPs, ports, timing, the server name the client asked for, and certificate details where the handshake exposes them. A proxy that does <strong>TLS inspection</strong> decrypts, inspects and re-encrypts traffic, which restores visibility for the traffic that passes through it. <strong>DLP</strong> (data loss prevention) watches for sensitive data leaving, by content patterns or by labels such as "Kestrel Confidential." <strong>PKI</strong> (public key infrastructure) issues the certificates that make TLS and code signing work, and an unsigned or wrongly signed binary is itself a clue.</p>

<h4>Security controls: type and function</h4>
<p>Anything Kestrel does to protect the confidentiality, integrity and availability of its systems and data (the CIA triad, which some material writes as AIC) is a <strong>control</strong>. Leadership decides which controls exist through <strong>governance</strong>: setting direction, writing policies, and holding people accountable. CySA+ describes every control in two ways, and exam questions ask for both.</p>
<p><strong>Type: what the control is made of.</strong></p>
<table>
<tr><th>Type</th><th>Also called</th><th>Kestrel examples</th></tr>
<tr><td>Administrative</td><td>Managerial (policies, risk decisions) and operational (procedures that people carry out)</td><td>Acceptable use policy, security awareness training, the triage SOP, the change approval process</td></tr>
<tr><td>Technical</td><td>Logical</td><td>Firewall rules, EDR, MFA, encryption, the IDS</td></tr>
<tr><td>Physical</td><td></td><td>Badge readers, the locked network closet, cameras, the lobby visitor log, restricted-area signs</td></tr>
</table>
<p>Sources group types differently. Some use administrative, technical and physical; others use managerial, operational, technical and physical. The ideas do not change: a policy or risk decision is managerial, a procedure people follow is operational, anything enforced by hardware or software is technical, and anything that controls physical space is physical.</p>
<p><strong>Function: what the control does about an attack.</strong></p>
<table>
<tr><th>Function</th><th>What it does</th><th>Kestrel examples</th></tr>
<tr><td>Preventive</td><td>Stops the attack from happening or from succeeding.</td><td>Firewall deny rules, MFA, removing local admin rights</td></tr>
<tr><td>Detective</td><td>Notices the attack and raises an alert, but does not stop it.</td><td>IDS signatures, SIEM correlation rules, reviewed camera footage</td></tr>
<tr><td>Responsive</td><td>Acts while the attack is under way, to contain it and limit the damage.</td><td>EDR host isolation, the containment runbook, disabling a stolen account</td></tr>
<tr><td>Corrective</td><td>Puts things right after the damage is done.</td><td>Restoring files from backup, rebuilding a host, resetting passwords</td></tr>
<tr><td>Compensating</td><td>Stands in when the normal control cannot be used.</td><td>An OT machine that cannot be patched is placed on its own VLAN behind strict firewall rules</td></tr>
</table>
<p>If you studied for Security+, note the difference: Security+ also lists deterrent and directive controls, and CySA+ adds <strong>responsive</strong>. Three ideas come up again and again in questions:</p>
<ul>
<li><strong>Every control has a type and a function.</strong> MFA is technical and preventive. Security awareness training is administrative and preventive. A fingerprint reader on the server room door is both physical and technical.</li>
<li><strong>Timing can change the function.</strong> Patching a server before anyone exploits the flaw is preventive. Applying the same patch after an attacker got in through that flaw is corrective.</li>
<li><strong>Responsive versus corrective.</strong> Responsive controls are planned before the incident (runbooks, playbooks, continuity plans) and direct the response: contain, isolate, cut off. Corrective controls repair the damage: restore, rebuild, reset. With no plan in place, limiting damage is corrective.</li>
</ul>
<p><strong>The course of action (CoA) matrix.</strong> A CoA matrix lists the attack steps you expect down the side and your controls across the top, grouped by function. Each cell answers: "if the attacker does this, what do we have that would stop, see, contain or fix it?"</p>
<table>
<tr><th>Attack step</th><th>Preventive</th><th>Detective</th><th>Responsive</th><th>Corrective</th></tr>
<tr><td>Phishing email delivered</td><td>Email gateway filtering</td><td>Gateway alerts, user reports</td><td>Purge the message from every mailbox</td><td>Reset the password of anyone who entered it</td></tr>
<tr><td>Malware runs on a laptop</td><td>Removing local admin rights</td><td>EDR alert</td><td>EDR host isolation</td><td>Reimage the laptop</td></tr>
<tr><td>Malware runs on a Plant 2 PC without EDR</td><td>None</td><td>None</td><td>None</td><td>Reimage the PC</td></tr>
</table>
<p>The empty cells are the point. They show the attack steps where Kestrel has no control of that function, which is the same visibility-gap thinking as the rest of today. The original CoA matrix comes from the Cyber Kill Chain paper you meet on Day 3, where the columns are detect, deny, disrupt, degrade, deceive and destroy.</p>

<h4>Worked example: one attack, two sites</h4>
<p>Walk the same attack through two parts of Kestrel and compare what the SOC would see. The attack: a phishing email carries a malicious document; the user opens it; the document runs a script that downloads a second-stage program; the program beacons to a command-and-control server every few minutes; later the attacker uses stolen credentials to log on to the file server.</p>
<table>
<tr><th>Attack step</th><th>Corporate Finance laptop</th><th>Plant 2 PC without EDR</th></tr>
<tr><td>Email arrives</td><td>Email gateway: sender, subject, attachment hash</td><td>Email gateway: same (mail is central)</td></tr>
<tr><td>Document runs a script</td><td>EDR: WINWORD.EXE starts powershell.exe, with the command line</td><td>Nothing</td></tr>
<tr><td>Second stage downloaded</td><td>Proxy: URL and file; DNS: domain lookup</td><td>Nothing (direct internet, no DNS logs)</td></tr>
<tr><td>Beaconing</td><td>Firewall, Zeek and Suricata at the corporate edge; EDR ties it to a process</td><td>Plant 2 firewall only, kept on the box for 7 days</td></tr>
<tr><td>Logon to KST-FS-01</td><td>Windows Security log on the server and domain controllers</td><td>Windows Security log on the server and domain controllers</td></tr>
</table>
<p>On the corporate laptop the SOC has five or six chances to catch the attack, starting minutes after the email. On the Plant 2 PC the first reliable signal is the logon to the file server, which may be days later and already looks like a normal user. That is what "visibility gap" means in practice: not a missing checkbox, but lost chances to detect, and a longer dwell time. It is also why a mature SOC writes detections for the late, central steps (logons to servers, domain controller activity) and not only for the early, endpoint steps: the central logs cover every site, including the weak ones.</p>

<h4>Finding visibility gaps</h4>
<p>A <strong>visibility gap</strong> is any place where an attacker could act and the SOC would not see it. Finding gaps is not about blame; every organization has them. The method:</p>
<ol>
<li>List each site and system.</li>
<li>For each, list the sources that cover it and whether they reach the SIEM.</li>
<li>Walk an attack through it: initial access, execution, movement, data theft. At each step ask "which log would show this here?"</li>
<li>Where the answer is "none," or "a log that stays on the device," or "a log kept for less time than an attacker usually stays," you have a gap.</li>
<li>Rank the gaps. A simple method is <strong>risk = likelihood x impact</strong>, each scored 1 to 5. Likelihood asks how likely an attacker is to use this blind spot; impact asks how bad it would be if they did.</li>
</ol>
<p>Kestrel's biggest gaps are not secret: Plant 2 was acquired in 2026 and still runs with half its PCs unprotected, a firewall whose logs never leave the box, and direct internet access that bypasses the corporate proxy. That is exactly the kind of place an attacker would choose.</p>
<div class="callout"><strong>Analyst tip:</strong> silence from a source is only evidence if the source was able to see the activity. "No DNS lookups for the bad domain" means nothing for a Plant 2 PC, because Plant 2 has no DNS logging. Before you write "no evidence of X," ask whether you had the data to see X.</div>
` },
      lab: {
        title: 'Map the telemetry at Kestrel',
        intro: `<p>Dana Whitfield wants a telemetry map before the next budget meeting: which sources cover which parts of Kestrel, and where the SOC is blind. Work from the environment brief, the telemetry inventory and the draft gap register below. Risk score = likelihood x impact. The auditors also want the controls in the control review list labeled by type and function.</p>`,
        data: `
<h4>Kestrel environment brief</h4>
<table>
<tr><th>Area</th><th>What is there</th><th>Notes</th></tr>
<tr><td>Corporate office</td><td>600 users, 2 domain controllers, file, SQL, ERP and backup servers</td><td>Browses through the web proxy. DNS through corporate resolvers.</td></tr>
<tr><td>Plant 1 (Sedalia)</td><td>350 users, production scheduling</td><td>Site-to-site VPN to corporate. Uses corporate proxy and DNS.</td></tr>
<tr><td>Plant 2 (Rolla)</td><td>250 users, acquired 2026</td><td>Own internet connection (direct, no proxy). Own DNS resolver with no logging.</td></tr>
<tr><td>Plant OT network</td><td>PLCs, HMIs, jump hosts KST-OT-JMP-01 and 02</td><td>No network monitoring. Jump hosts have no EDR.</td></tr>
<tr><td>Microsoft 365</td><td>Email, Teams, SharePoint, Entra ID</td><td>Sign-in logs collected. Unified Audit Log not collected.</td></tr>
<tr><td>AWS</td><td>Customer portal in us-east-2</td><td>CloudTrail trail covers us-east-2 only. No VPC Flow Logs.</td></tr>
</table>
<h4>Telemetry inventory</h4>
<table>
<tr><th>ID</th><th>Source</th><th>Covers</th><th>In Splunk</th><th>Retention</th><th>Timestamps</th></tr>
<tr><td>S01</td><td>Windows Security log</td><td>KST-DC-01, KST-DC-02</td><td>Yes</td><td>90 days</td><td>UTC</td></tr>
<tr><td>S02</td><td>Windows Security log and Sysmon</td><td>Corporate servers (10.20.0.0/16)</td><td>Yes</td><td>90 days</td><td>UTC</td></tr>
<tr><td>S03</td><td>EDR</td><td>Corporate laptops and desktops, Plant 1 office PCs</td><td>Yes</td><td>30 days</td><td>UTC</td></tr>
<tr><td>S04</td><td>EDR</td><td>Plant 2 PCs (125 of 250 enrolled)</td><td>Yes</td><td>30 days</td><td>UTC</td></tr>
<tr><td>S05</td><td>DHCP server log</td><td>Corporate and Plant 1 scopes</td><td>Yes</td><td>30 days</td><td>CST</td></tr>
<tr><td>S06</td><td>DNS query log</td><td>Corporate resolvers (corporate and Plant 1)</td><td>Yes</td><td>14 days</td><td>CST</td></tr>
<tr><td>S07</td><td>Web proxy</td><td>Corporate and Plant 1 browsing</td><td>Yes</td><td>30 days</td><td>UTC</td></tr>
<tr><td>S08</td><td>Perimeter firewall</td><td>Corporate internet edge and DMZ</td><td>Yes</td><td>60 days</td><td>UTC</td></tr>
<tr><td>S09</td><td>Plant 2 firewall</td><td>Plant 2 internet edge</td><td>No (kept on the device)</td><td>7 days</td><td>CST</td></tr>
<tr><td>S10</td><td>Zeek and Suricata (KST-NSM-01)</td><td>Corporate internet edge</td><td>Yes</td><td>30 days</td><td>UTC</td></tr>
<tr><td>S11</td><td>Email security gateway</td><td>All inbound and outbound mail</td><td>Yes</td><td>90 days</td><td>UTC</td></tr>
<tr><td>S12</td><td>Entra ID sign-in logs</td><td>Cloud sign-ins, MFA results</td><td>Yes</td><td>30 days</td><td>UTC</td></tr>
<tr><td>S13</td><td>Microsoft 365 Unified Audit Log</td><td>Mailbox, SharePoint and Teams actions</td><td>No (not collected)</td><td>Not collected</td><td>UTC</td></tr>
<tr><td>S14</td><td>AWS CloudTrail</td><td>Account 111122223333, us-east-2 only</td><td>Yes</td><td>90 days</td><td>UTC</td></tr>
<tr><td>S15</td><td>VPN appliance KST-VPN-01</td><td>Remote user sessions, pool 10.60.0.0/16</td><td>Yes</td><td>60 days</td><td>UTC</td></tr>
</table>
<h4>Draft gap register</h4>
<table>
<tr><th>Gap</th><th>Description</th><th>Likelihood (1-5)</th><th>Impact (1-5)</th></tr>
<tr><td>G1</td><td>OT network: no monitoring of PLC and HMI traffic; jump hosts have no EDR</td><td>3</td><td>5</td></tr>
<tr><td>G2</td><td>Plant 2 firewall logs not forwarded; 7 days on the device</td><td>4</td><td>4</td></tr>
<tr><td>G3</td><td>Plant 2: half of PCs have no EDR, with direct internet access</td><td>5</td><td>4</td></tr>
<tr><td>G4</td><td>Plant 2: no DNS logging</td><td>4</td><td>3</td></tr>
<tr><td>G5</td><td>Microsoft 365 Unified Audit Log not collected</td><td>4</td><td>4</td></tr>
<tr><td>G6</td><td>CloudTrail covers us-east-2 only</td><td>2</td><td>4</td></tr>
<tr><td>G7</td><td>No VPC Flow Logs in AWS</td><td>2</td><td>3</td></tr>
<tr><td>G8</td><td>DNS logs kept only 14 days</td><td>3</td><td>2</td></tr>
</table>
<h4>Control review list (for the audit appendix)</h4>
<table>
<tr><th>ID</th><th>Control</th></tr>
<tr><td>C1</td><td>Acceptable use policy that every employee signs at hire</td></tr>
<tr><td>C2</td><td>EDR "isolate host" action the MDR provider uses on a confirmed infection</td></tr>
<tr><td>C3</td><td>Suricata signatures on KST-NSM-01 that alert on known exploit traffic</td></tr>
<tr><td>C4</td><td>Badge reader on the corporate network closet door</td></tr>
<tr><td>C5</td><td>Separate VLAN and strict firewall rules for the OT jump hosts, because they cannot run EDR</td></tr>
<tr><td>C6</td><td>Restoring KST-FS-01 shares from the nightly backup after files are encrypted</td></tr>
</table>`,
        steps: [
          { text: 'Read the environment brief and the telemetry inventory. For each of the six areas in the brief, list the source IDs that cover it (some areas have none).', min: 10 },
          { text: 'Answer tasks 1 to 4: count the sources that never reach Splunk, then match three investigative questions to the source that answers them.', min: 10 },
          { text: 'Answer task 5: convert a firewall timestamp to the time zone of the DHCP log you must search next.', min: 4 },
          { text: 'Answer tasks 6 and 7: find the shortest retention and the source that would record mailbox access.', min: 6 },
          { text: 'Score all eight gaps in the gap register (likelihood x impact), rank them highest first, and answer tasks 8 and 9.', min: 12 },
          { text: 'Find one more visibility gap that is not in the register (hint: compare the brief with the inventory), score it, and note where it falls in your ranking. You will use it in the Submit step.', min: 8 },
          { text: 'Read the control review list. For each control, write down its type (administrative, technical or physical) and its function (preventive, detective, responsive, corrective or compensating), then answer tasks 10 to 13.', min: 6 },
          { text: 'Task 14 is a placement exercise, like the performance-based questions on the exam. Open the HQ floor plan, read the CISO\'s seven requirements, drag each physical control to where it meets one, leave anything that is not a physical control in the tray, and press Score until you reach 100 percent.', min: 6 }
        ],
        tasks: [
          { q: 'How many sources in the telemetry inventory are not sent to Splunk?', accept: ['2', 'two'], hint: 'Read the In Splunk column.', explain: 'S09 (Plant 2 firewall) and S13 (Unified Audit Log) never reach Splunk. Both show up again as gaps G2 and G5.' },
          { q: 'Which source ID tells you which workstation held 10.10.20.15 at a given time?', accept: ['S05', 's5', 's-05', 'dhcp', 'dhcp log', 'dhcp logs', 'dhcp server log'], hint: 'Which log maps IP addresses to hosts?', explain: 'DHCP (S05) records which host leased which IP and when. It is usually the first pivot after a firewall or IDS alert that only shows an IP.' },
          { q: 'Which source ID records whether a Microsoft 365 sign-in satisfied MFA?', accept: ['S12', 's-12', 'entra id sign-in logs', 'entra id', 'entra sign-in logs', 'sign-in logs'], hint: 'Identity provider logs.', explain: 'Entra ID sign-in logs (S12) record each cloud sign-in with its location, device, and MFA and conditional access results.' },
          { q: 'Which source ID shows which process on a corporate laptop opened a network connection?', accept: ['S03', 's3', 's-03', 'edr'], hint: 'Firewalls see connections, not processes.', explain: 'EDR (S03) ties network connections to the process that made them. S04 is also EDR, but it covers Plant 2, not corporate laptops.' },
          { q: 'S08 shows 10.10.20.15 connecting to 192.0.2.44 at 2027-01-12 15:22:09 UTC. You now search S05, which logs in CST. What time (hh:mm:ss) do you search for?', accept: ['09:22:09', '9:22:09', '09:22:09 cst', '9:22:09 cst', '2027-01-12 09:22:09', '2027-01-12 09:22:09 cst', '2027-01-12 9:22:09', '2027-01-12 9:22:09 cst', '2027-01-12t09:22:09', '2027-01-12t09:22:09-06:00'], hint: 'CST is UTC minus 6 hours in winter.', explain: '15:22:09 UTC minus 6 hours is 09:22:09 CST on the same date. Searching DHCP at 15:22 CST would find whoever held that address six hours later, which may be a different host.' },
          { q: 'What is the shortest retention, in days, of any source in the inventory?', accept: ['7', 'seven', '7 days'], hint: 'Ignore the source that is not collected at all.', explain: 'S09, the Plant 2 firewall, keeps 7 days on the device and is not forwarded. An incident found two weeks later has no Plant 2 firewall evidence at all.' },
          { q: 'An attacker with a stolen session reads mreyes\'s mailbox in Outlook on the web. Which source ID would record the mailbox access?', accept: ['S13', 's-13', 'unified audit log', 'ual', 'microsoft 365 unified audit log', 'm365 unified audit log'], hint: 'Sign-in logs record the sign-in, not what happened after.', explain: 'Mailbox actions are recorded in the Unified Audit Log (S13). Kestrel does not collect it, so today the SOC would see the sign-in in S12 but not the mailbox access. That is gap G5.' },
          { q: 'Which gap ID has the highest risk score (likelihood x impact)?', accept: ['G3', 'g-3', 'gap 3'], hint: 'Multiply the two columns for each row.', explain: 'G3 scores 5 x 4 = 20: Plant 2 PCs with no EDR and direct internet access are both likely targets and a path into the rest of the company.' },
          { q: 'How many gaps in the register score 15 or higher?', accept: ['4', 'four'], hint: 'Scores: compute all eight.', explain: 'G3 = 20, G2 = 16, G5 = 16 and G1 = 15. G4 = 12, G6 = 8, G7 = 6 and G8 = 6 fall below.' },
          { q: 'What is the control type of C1? (administrative, technical or physical)', accept: ['administrative', 'managerial', 'administrative control', 'managerial control', 'admin'], hint: 'Is it enforced by people and paperwork, by software, or by locks and walls?', explain: 'A signed acceptable use policy is an administrative (managerial) control. Its function is preventive: it sets the rules before anyone breaks them.' },
          { q: 'What is the function of C2? (preventive, detective, responsive, corrective or compensating)', accept: ['responsive', 'responsive control'], hint: 'When is it used: before, during or after the attack?', explain: 'Isolating an infected host acts while the attack is under way to contain it, so it is responsive. It is a technical control.' },
          { q: 'Which control ID is a compensating control?', accept: ['C5', 'c-5', 'c 5'], hint: 'Look for a control that stands in for one that cannot be used.', explain: 'C5 exists because the jump hosts cannot run EDR. The VLAN and firewall rules compensate for the missing endpoint control.' },
          { q: 'Which control ID is corrective?', accept: ['C6', 'c-6', 'c 6'], hint: 'Which one repairs damage after it happened?', explain: 'Restoring encrypted shares from backup puts things right after the damage, so C6 is corrective. C3 is detective and C4 is physical and preventive.' },
          { q: 'Place the physical controls on the Kestrel HQ floor plan and score 100 percent.', pbq: { tool: 'placement', scenario: 'w01-hq-floor', label: 'Open the HQ floor plan' }, accept: ['100%'], explain: 'Each requirement names one spot, and the strongest control goes on the most valuable room: the two-factor reader and the restricted sign on the server room door, a plain badge reader on the network closet. The acceptable use policy (administrative) and the firewall rule (technical) are real controls but have no place on a floor plan.' }
        ]
      },
      check: { questions: [
        { q: 'Which log source BEST shows whether a user\'s Microsoft 365 sign-in satisfied MFA?', options: ['Perimeter firewall logs', 'DHCP server logs', 'Web proxy access logs', 'Entra ID sign-in logs'], answer: 3, explain: 'Entra ID sign-in logs record each cloud sign-in, its location, and the MFA and conditional access results.' },
        { q: 'During a ransomware outbreak, the MDR provider uses the EDR console to isolate three infected laptops from the network. What is the function of this control?', options: ['Preventive', 'Detective', 'Responsive', 'Compensating'], answer: 2, explain: 'Isolation acts while the attack is under way to contain it, so it is a responsive control. Rebuilding the laptops afterward would be corrective.' },
        { q: 'An analyst knows a malicious IP connected at 14:02 and needs to know which workstation held that IP. Which log answers this?', options: ['DHCP logs', 'Email gateway logs', 'CloudTrail', 'Antivirus logs'], answer: 0, explain: 'DHCP logs map IP addresses to hosts at specific times.' },
        { q: 'Which zero trust principle leads Kestrel to monitor traffic between internal servers, not just at the internet edge?', options: ['Implicit trust', 'Perimeter defense', 'Assume breach', 'Security through obscurity'], answer: 2, explain: 'Assume breach means planning as if an attacker is already inside, so internal (east-west) traffic needs monitoring.' },
        { q: 'Most web traffic is encrypted. Which control gives the SOC visibility into the content of HTTPS sessions?', options: ['TLS inspection at the proxy', 'DHCP snooping on access switches', 'Port security on switch ports', 'NTP synchronization on the proxy'], answer: 0, explain: 'A proxy performing TLS inspection decrypts, inspects and re-encrypts traffic that passes through it.' },
        { q: 'In single sign-on using SAML, which component authenticates the user?', options: ['The service provider (the app)', 'The identity provider', 'The user\'s browser', 'The firewall'], answer: 1, explain: 'The identity provider authenticates the user and sends a signed assertion to the app.' },
        { q: 'Kestrel moves part of its portal to serverless functions. What changes for the SOC?', options: ['Nothing changes, because the EDR agent still covers the function code', 'Firewall logs become the main source because every call crosses the edge', 'DNS logging is no longer needed because functions call fixed endpoints', 'There is no host for an agent, so cloud provider logs become the main source'], answer: 3, explain: 'Serverless removes the host. Visibility comes from the provider\'s logs, such as CloudTrail and function logs.' },
        { q: 'Kestrel installs fingerprint readers on the server room doors. How is this control BEST described?', options: ['Administrative and preventive', 'Physical and technical', 'Technical and detective', 'Physical and corrective'], answer: 1, explain: 'A fingerprint reader controls access to a physical space and works through hardware and software, so it is both physical and technical. Its function is preventive.' },
        { q: 'An analyst needs to see recent SSH logins and sudo use on KST-WEB-01, an Ubuntu server. Where should they look first?', options: ['/etc/crontab', '/etc/shadow', '/var/log/auth.log', 'C:\\Windows\\System32\\winevt\\Logs'], answer: 2, explain: 'On Ubuntu and Debian, authentication events including SSH and sudo go to /var/log/auth.log. /etc/shadow stores password hashes, not events, and crontab holds scheduled jobs.' },
        { q: 'The perimeter firewall logs a blocked connection at 2027-01-12 02:30 UTC. What is that in Kestrel local time?', options: ['2027-01-11 20:30 CST', '2027-01-12 08:30 CST', '2027-01-12 02:30 CST', '2027-01-11 21:30 CST'], answer: 0, explain: 'CST is UTC minus 6 hours in winter, which moves 02:30 back to 20:30 on the previous day. Forgetting the date change is a common timeline mistake.' }
      ] },
      submit: {
        prompt: 'Write the telemetry summary for Dana Whitfield. Include a short telemetry map (each area of Kestrel, the source IDs that cover it, and the main question they answer), then your ranked list of the eight gaps plus the one you found yourself, highest risk first, each with one sentence on what an attacker could do there unseen. End with the one change you would fund first and why.',
        minWords: 220,
        rubric: ['The telemetry map covers all six areas, including the ones with no coverage.', 'Gaps are ranked by likelihood x impact and the scores are shown.', 'Each gap names a concrete attacker action the SOC would miss.', 'The funding recommendation is specific and tied to the highest-risk gap.']
      }
    },
    {
      n: 3,
      title: 'Attack frameworks',
      learn: { html: `
<p>Frameworks give the SOC a shared language. When you write "T1566.002" in a ticket, every analyst, every intel report and every detection rule in the world means the same thing: spearphishing with a link. Without a shared language, one analyst writes "phish," another writes "credential harvest," a third writes "malicious URL," and nobody can count how often it happens or whether the SOC can detect it.</p>
<p>Today covers the frameworks CySA+ expects you to know: MITRE ATT&amp;CK, the Lockheed Martin Cyber Kill Chain, the Unified Kill Chain, the Diamond Model of Intrusion Analysis, and two testing methodologies, OWASP and OSSTMM. You will use ATT&amp;CK every day of this course. The others are tools for explaining and analyzing attacks.</p>

<h4>MITRE ATT&amp;CK</h4>
<p>ATT&amp;CK (Adversarial Tactics, Techniques and Common Knowledge) is a free knowledge base, maintained by MITRE, of how real attackers behave after they target an organization. It is built from public reporting on real intrusions, not from theory. It is organized in layers:</p>
<ul>
<li><strong>Tactics</strong> are the attacker's goal at a given moment: the <em>why</em>. Examples: Initial Access, Credential Access, Exfiltration. Tactic IDs start with TA, such as TA0006 for Credential Access.</li>
<li><strong>Techniques</strong> are how the attacker reaches that goal: the <em>how</em>. Example: T1110 Brute Force.</li>
<li><strong>Sub-techniques</strong> are more specific versions of a technique, written with a dot: T1110.003 Password Spraying, T1110.001 Password Guessing.</li>
<li><strong>Procedures</strong> are the specific way a real group or tool carried out a technique, for example "the group sprayed the password Winter2026! against the VPN portal."</li>
</ul>
<p>One technique can serve more than one tactic. A scheduled task (T1053.005) can run code (Execution), survive a reboot (Persistence) or run as SYSTEM (Privilege Escalation). When you map an alert, pick the tactic that matches what the attacker was using it for in <em>this</em> case.</p>
<p>ATT&amp;CK has three matrices: <strong>Enterprise</strong> (Windows, Linux, macOS, cloud, identity providers, network devices, containers), <strong>Mobile</strong>, and <strong>ICS</strong> (industrial control systems, the matrix for Kestrel's plant floor). Besides the matrices, the site has pages for <strong>Groups</strong> (tracked threat actors, IDs starting with G), <strong>Software</strong> (malware and tools, IDs starting with S), <strong>Campaigns</strong>, and <strong>Mitigations</strong> (IDs starting with M). Each technique page explains the technique, lists the groups and software known to use it, and gives detection and mitigation guidance.</p>

<h4>The 15 Enterprise tactics (ATT&amp;CK v20)</h4>
<table>
<tr><th>Tactic</th><th>ID</th><th>The attacker is trying to...</th></tr>
<tr><td>Reconnaissance</td><td>TA0043</td><td>gather information to plan the attack</td></tr>
<tr><td>Resource Development</td><td>TA0042</td><td>set up infrastructure, accounts and tools</td></tr>
<tr><td>Initial Access</td><td>TA0001</td><td>get into the network</td></tr>
<tr><td>Execution</td><td>TA0002</td><td>run malicious code</td></tr>
<tr><td>Persistence</td><td>TA0003</td><td>keep their foothold across reboots and password changes</td></tr>
<tr><td>Privilege Escalation</td><td>TA0004</td><td>gain higher permissions</td></tr>
<tr><td>Stealth</td><td>TA0005</td><td>hide their actions by blending in with normal activity</td></tr>
<tr><td>Defense Impairment</td><td>TA0112</td><td>disable, tamper with or blind security tools and logging</td></tr>
<tr><td>Credential Access</td><td>TA0006</td><td>steal account names and passwords</td></tr>
<tr><td>Discovery</td><td>TA0007</td><td>learn the environment</td></tr>
<tr><td>Lateral Movement</td><td>TA0008</td><td>move through the environment</td></tr>
<tr><td>Collection</td><td>TA0009</td><td>gather data of interest</td></tr>
<tr><td>Command and Control</td><td>TA0011</td><td>communicate with compromised systems</td></tr>
<tr><td>Exfiltration</td><td>TA0010</td><td>steal data</td></tr>
<tr><td>Impact</td><td>TA0040</td><td>disrupt, destroy or manipulate systems and data</td></tr>
</table>
<p>The order is roughly the order of an attack, but real attacks loop: discovery, credential access and lateral movement often repeat many times before the attacker reaches their goal. ATT&amp;CK is updated about twice a year, and techniques are sometimes added, renamed or moved, so always check the current version on the ATT&amp;CK site before you rely on a mapping in a report.</p>
<div class="callout"><strong>Version note:</strong> ATT&amp;CK v20 split the old <strong>Defense Evasion</strong> tactic (TA0005) in two. Hiding techniques such as masquerading, obfuscation and proxy execution through signed binaries (rundll32, mshta) stayed under TA0005, renamed <strong>Stealth</strong>. Techniques that attack the defenses themselves, such as disabling security tools, stopping or clearing logs, moved to the new <strong>Defense Impairment</strong> tactic (TA0112), some with new IDs: clearing Windows event logs went from T1070.001 to T1685.005. This course uses v20 throughout. Exam questions and older reports may still say Defense Evasion and use the old IDs, so recognize both.</div>
<div class="callout"><strong>Exam tip:</strong> if a question asks for the attacker's <em>goal</em>, the answer is a tactic. If it asks <em>how</em> they did it, the answer is a technique or sub-technique. If it describes what one named group did, that is a procedure.</div>

<h4>Mapping an alert to ATT&amp;CK</h4>
<p>Mapping is a skill, and the rule is simple: <strong>map what the evidence shows, not what you assume.</strong> A senior analyst works through four questions.</p>
<ol>
<li><strong>What did the attacker do?</strong> Describe the behavior in plain words: "Word started PowerShell with an encoded command."</li>
<li><strong>Why?</strong> That gives the tactic: running code is Execution.</li>
<li><strong>How?</strong> That gives the technique: Command and Scripting Interpreter (T1059).</li>
<li><strong>Is there evidence for a sub-technique?</strong> The process was powershell.exe, so T1059.001 PowerShell. If you only knew "a script ran," stop at T1059.</li>
</ol>
<p>Most real alerts map to more than one technique, because one alert often captures several steps. Here is how three of Monday's tutorial alerts map.</p>
<table>
<tr><th>Alert</th><th>Evidence</th><th>Mapping</th></tr>
<tr><td>KST-1002</td><td>Macro document from a first-time sender; Word starts encoded PowerShell; download from a new IP</td><td>T1566.001 Spearphishing Attachment (Initial Access), T1204.002 Malicious File (Execution), T1059.001 PowerShell (Execution)</td></tr>
<tr><td>KST-1006</td><td>14 MFA pushes denied, then one approved; new MFA method registered</td><td>T1621 Multi-Factor Authentication Request Generation (Credential Access), T1078 Valid Accounts</td></tr>
<tr><td>KST-1008</td><td>Fake svchost.exe in ProgramData, mining pool traffic, scheduled task</td><td>T1496 Resource Hijacking (Impact), T1053.005 Scheduled Task (Persistence)</td></tr>
</table>
<p>Notice what is <em>not</em> in the KST-1008 mapping: the fake svchost.exe name suggests T1036 Masquerading, which is a fair addition, but nothing in the alert shows how the miner got onto the host, so there is no Initial Access technique. Leaving a gap in the mapping is honest; filling it with a guess misleads the next analyst.</p>
<p><strong>Common mapping mistakes</strong></p>
<ul>
<li><strong>Mapping the tool instead of the behavior.</strong> "PsExec" is not a technique. What PsExec did is: it copied a file over an admin share (T1021.002) and ran it as a service (T1569.002).</li>
<li><strong>Using the parent when the evidence supports the sub-technique.</strong> If you saw powershell.exe, write T1059.001, not just T1059. Precision is what makes counting possible.</li>
<li><strong>Over-mapping.</strong> Listing ten techniques "just in case" hides the one that matters. Map what you can point to in the evidence.</li>
<li><strong>Confusing the tactic with the technique.</strong> "Persistence" is not an answer to "which technique?"</li>
<li><strong>Mapping benign activity.</strong> An approved vulnerability scan is not an adversary using T1595. For benign true positives and false positives, Kestrel records either "none" or the technique the alert was <em>designed</em> to catch, and the ticket says which. For real attacks, a correct sub-technique or its parent technique are both acceptable mappings; prefer the sub-technique when the evidence supports it.</li>
</ul>

<h4>ATT&amp;CK Navigator and coverage</h4>
<p>MITRE's ATT&amp;CK Navigator is a free tool that displays the matrix and lets you build <strong>layers</strong>: you select techniques, give them a score or a color, add comments, and save the layer as JSON to share or load later. In this course you use the real ATT&amp;CK Navigator (version 5.3.2 with ATT&amp;CK v20 data), built into the site, so there is nothing to install. SOCs use layers for three common jobs:</p>
<ul>
<li><strong>Threat profile:</strong> color every technique a threat group that targets your industry is known to use.</li>
<li><strong>Detection coverage:</strong> color every technique you have a working detection for.</li>
<li><strong>Gap analysis:</strong> overlay the two. Techniques the threat uses and you cannot detect are your priority list for new detections.</li>
</ul>
<p>Coverage maps can lie. A colored cell means a rule exists; it does not mean the rule works, that it covers every procedure, or that the log it needs is collected. A rule for T1003.001 LSASS Memory that runs only on hosts with Sysmon covers servers and engineering, not the Plant 2 PCs that have no EDR. Rules that are disabled or in testing do not count as coverage. When you report coverage, say how you counted.</p>
<p>A simple coverage figure is <strong>techniques detected / techniques in the threat profile</strong>. If a threat group uses 20 techniques and you detect 5, coverage against that group is 25%. The number is less important than the list of gaps it produces.</p>

<h4>Lockheed Martin Cyber Kill Chain</h4>
<p>The Cyber Kill Chain, published by Lockheed Martin in 2011, describes an intrusion as seven stages. The idea, borrowed from military targeting, is that the attacker must complete every stage, so the defender only has to break one link.</p>
<table>
<tr><th>Stage</th><th>What happens</th><th>Kestrel example</th></tr>
<tr><td>1. Reconnaissance</td><td>Research the target</td><td>Scraping LinkedIn for Kestrel purchasing staff</td></tr>
<tr><td>2. Weaponization</td><td>Build the attack tool, usually off the target's network</td><td>Building a macro document that downloads a loader</td></tr>
<tr><td>3. Delivery</td><td>Send the weapon to the target</td><td>Emailing "PO_7731.docm" to mreyes</td></tr>
<tr><td>4. Exploitation</td><td>Trigger the code</td><td>mreyes enables macros; the macro runs</td></tr>
<tr><td>5. Installation</td><td>Establish a foothold that persists</td><td>A Run key or scheduled task for the loader</td></tr>
<tr><td>6. Command and Control</td><td>Open a channel to control the host</td><td>HTTPS beacons to an attacker server every five minutes</td></tr>
<tr><td>7. Actions on Objectives</td><td>Do what they came for</td><td>Steal engineering drawings, deploy ransomware</td></tr>
</table>
<p>Use the Kill Chain to answer "where in the attack did we stop them?" and "how early could we have stopped them?" A phishing email blocked at the gateway was stopped at Delivery. Ransomware caught while encrypting was stopped, barely, at Actions on Objectives. The original paper also pairs each stage with defender actions: detect, deny, disrupt, degrade, deceive and destroy.</p>
<p>Its weakness is that it is built around malware delivered from outside. It fits poorly for insiders, for attackers who log in with stolen passwords and never install anything, and for the repeated loops of movement inside a network. Weaponization in particular happens on the attacker's side, where the SOC has no visibility.</p>

<h4>Unified Kill Chain</h4>
<p>The Unified Kill Chain, developed by Paul Pols, combines the Cyber Kill Chain with ATT&amp;CK into 18 phases grouped into three parts: getting in (the initial foothold), moving through the network (propagation), and acting on the objective (out). It explicitly allows the "through" phases to repeat, which matches how ransomware operators work: they land on one PC, then discover, steal credentials and move laterally again and again before they reach the domain controllers and the backups. Use it when you need to explain a long, multi-stage intrusion end to end.</p>

<h4>Diamond Model of Intrusion Analysis</h4>
<p>The Diamond Model describes every intrusion event with four connected vertices:</p>
<ul>
<li><strong>Adversary:</strong> the person or group behind the activity.</li>
<li><strong>Capability:</strong> what they used: malware, an exploit, a stolen password, a tool.</li>
<li><strong>Infrastructure:</strong> what they used to deliver it and control it: IP addresses, domains, email accounts, servers.</li>
<li><strong>Victim:</strong> who or what was targeted: a person, a host, an organization.</li>
</ul>
<p>Each event also carries meta-features such as a timestamp, the attack phase, the result, and the direction. The value of the model is <strong>pivoting</strong>: from one known vertex, find the others. Start with a command-and-control domain (infrastructure). Search DNS logs for other Kestrel hosts that resolved it (more victims). Look up the malware that talks to it (capability). Read intel reports on who runs that malware (adversary). Each pivot widens your picture of the intrusion. Connecting events in order produces an <strong>activity thread</strong>, which is how analysts tie separate alerts into one incident.</p>

<h4>ATT&amp;CK for ICS at Kestrel</h4>
<p>Kestrel's plant floor is a different world. The ICS matrix covers attacks on the systems that run physical processes: PLCs, HMIs, engineering workstations and the jump hosts between IT and OT. It shares many tactics with Enterprise (Initial Access, Execution, Lateral Movement) but adds two that only make sense in a plant: <strong>Inhibit Response Function</strong>, which stops safety and protection systems from doing their job, and <strong>Impair Process Control</strong>, which manipulates the physical process itself. Most attacks on OT start on the IT side, so an attacker who reaches KST-OT-JMP-01 through stolen corporate credentials appears first in the Enterprise matrix and only later in the ICS one. For a SOC, that means corporate detections are also the first line of defense for the plant.</p>

<h4>Worked example: one intrusion, four lenses</h4>
<div class="lesson-video" data-video="w01d3-frameworks"></div>
<p>The frameworks are not competitors. Each answers a different question about the same intrusion. Take a single incident: a purchasing clerk at a manufacturer opens a macro document from a lookalike supplier domain; PowerShell downloads a loader; a scheduled task keeps it running; it beacons to a control server; a week later the attacker uses dumped credentials to RDP to a file server and copies out drawings.</p>
<table>
<tr><th>Lens</th><th>What it says about this incident</th></tr>
<tr><td>ATT&amp;CK</td><td>T1566.001, T1204.002, T1059.001, T1053.005, T1071.001, T1003.001, T1021.001, T1567.002. Tells detection engineering exactly which behaviors to write rules for.</td></tr>
<tr><td>Cyber Kill Chain</td><td>Delivery (email), Exploitation (macro), Installation (scheduled task), C2 (beacon), Actions on Objectives (theft). Tells leadership "we could have stopped it at Delivery, and we did not stop it until Actions on Objectives."</td></tr>
<tr><td>Unified Kill Chain</td><td>Getting in (phish to foothold), moving through (credential dumping, RDP, repeated), acting out (collection and exfiltration). Tells the story of the week between foothold and theft that the Kill Chain compresses into one stage.</td></tr>
<tr><td>Diamond Model</td><td>Victim: the clerk and the file server. Capability: the macro document and loader. Infrastructure: the lookalike domain and the control server IP. Adversary: unknown so far. Tells threat intel where to pivot next: who else received mail from that domain, and who else talks to that IP?</td></tr>
</table>
<p>In a real incident report you would use ATT&amp;CK IDs in the technical timeline, the Kill Chain or Unified Kill Chain in the executive summary, and the Diamond Model in the intelligence section. In week 15 you will write exactly that kind of report.</p>

<h4>Testing methodologies (exam level)</h4>
<ul>
<li><strong>OWASP Web Security Testing Guide (WSTG):</strong> a detailed methodology for testing web applications, covering areas such as authentication, session management, input validation and business logic. Do not confuse it with the OWASP Top 10, which is a ranked awareness list of the most critical web application risks, not a testing method.</li>
<li><strong>OSSTMM (Open Source Security Testing Methodology Manual):</strong> published by ISECOM, a broad methodology for testing operational security across people, processes, physical security, wireless, telecommunications and data networks, with an emphasis on measurable results.</li>
</ul>
<p>A SOC analyst rarely runs these tests, but you will read their results, and the exam expects you to know which one fits which job.</p>

<h4>Which one, when</h4>
<table>
<tr><th>Need</th><th>Use</th></tr>
<tr><td>Map an alert; measure detection coverage; compare against a threat group</td><td>ATT&amp;CK (Navigator for the visual)</td></tr>
<tr><td>Explain where an attack was stopped, or how early it could have been</td><td>Cyber Kill Chain</td></tr>
<tr><td>Describe a long intrusion with repeated movement inside the network</td><td>Unified Kill Chain</td></tr>
<tr><td>Pivot during intel analysis; link events into one campaign</td><td>Diamond Model</td></tr>
<tr><td>Plan a web application test</td><td>OWASP WSTG</td></tr>
<tr><td>Plan a broad operational security test with measurable results</td><td>OSSTMM</td></tr>
<tr><td>Map attacks on PLCs and HMIs</td><td>ATT&amp;CK for ICS</td></tr>
</table>
<div class="callout"><strong>Analyst tip:</strong> put ATT&amp;CK IDs in every ticket, even closed ones. Six months from now, Dana Whitfield can count how many T1566 alerts the SOC handled and how many became incidents, and that number decides where next year's budget goes.</div>
` },
      lab: {
        title: 'ATT&CK coverage layer',
        intro: `<p>Kestrel's threat intelligence feed has published a profile of <strong>Slatewing</strong>, a fictional financially motivated group that has hit three Midwest manufacturers this year: steal engineering data, then deploy ransomware. Marcus Chen wants to know how much of Slatewing's playbook the SOC can detect today. Do the whole lab in the ATT&amp;CK Navigator, which opens with two layers loaded, one per tab: <strong>Slatewing profile</strong> (every technique the group uses, with the observed procedure as the cell comment) and <strong>Kestrel detections</strong> (rules DR-01 to DR-10, with each rule's name and status as the cell comment). Only rules with status <strong>Enabled</strong> count as coverage. The Navigator does not save your work, so keep its page open until you finish. Clear Windows Event Logs is T1685.005 under Defense Impairment (older material calls it T1070.001).</p>`,
        tools: [{ id: 'attack', scenario: 'w01-coverage', label: 'Open the Slatewing layers in the ATT&CK Navigator' }],
        steps: [
          { text: 'Open the ATT&CK Navigator from the button above and click the Slatewing profile tab. In Layer Controls, open layer settings and tick show IDs. Hover cells to read the procedure comments. To count, right-click a scored cell and choose select annotated. Answer tasks 1 and 2.', min: 6 },
          { text: 'Switch to the Kestrel detections layer and read every cell comment: rule ID, name and status. Then, in the Slatewing profile tab, find each technique that has an Enabled rule (search & multiselect), click it and, in Technique Controls, set scoring to 2 and add a comment naming the rule ID.', min: 14 },
          { text: 'Add a comment on the Slatewing cells whose rule is Testing or Disabled, then use color setup in Layer Controls to set a scoring gradient so 1 and 2 are easy to tell apart, and add matching legend items.', min: 8 },
          { text: 'Open a new tab (+), expand Create Layer from Other Layers, choose the domain, and use score expression a > 0 and b > 0 (a and b are the letters on the tabs): covered techniques score 1. Do it again with a > 0 and b == 0 for the gaps. Sort Numerically Descending to read them. Answer tasks 3 to 7.', min: 10 },
          { text: 'Map two Slatewing procedures to the Cyber Kill Chain and the Diamond Model (tasks 8 and 9). The procedures are in the cell comments.', min: 5 },
          { text: 'List the gap technique IDs from your gaps layer in your notes and pick the three gaps you would close first. You will use them in the Submit step.', min: 6 }
        ],
        tasks: [
          { q: 'How many techniques are in the Slatewing profile layer? Count each sub-technique as one.', accept: ['19', 'nineteen'], hint: 'Right-click a scored cell, choose select annotated, and read the number on the deselect button in Selection Controls. It counts a technique once even if it sits in several columns.', explain: 'The layer scores 19 techniques, from T1566.001 to T1490.' },
          { q: 'One Slatewing technique appears in three tactic columns of the matrix. Which technique ID is it?', accept: ['T1053.005', 't1053.005 scheduled task', 'scheduled task', 't1053.005 scheduled task/job: scheduled task'], hint: 'With show IDs on, look for the same scored ID in more than one column.', explain: 'T1053.005 Scheduled Task sits under Execution, Persistence and Privilege Escalation, because a scheduled task can do all three. Slatewing uses it to keep its loader running every 30 minutes, so in a ticket you would map it to Persistence. T1133 and T1547.001 appear in two columns each. The tactic depends on what the attacker used the technique for in this case.' },
          { q: 'How many Slatewing techniques are covered by an Enabled Kestrel rule?', accept: ['6', 'six'], hint: 'Create Layer from Other Layers with score expression a > 0 and b > 0. Count each technique scored 1 once, even if it sits in several columns.', explain: 'T1566.001 (DR-01), T1059.001 (DR-03), T1110.003 (DR-04), T1053.005 (DR-05), T1486 (DR-06) and T1490 (DR-09). DR-02 and DR-10 are enabled but cover techniques Slatewing is not known to use.' },
          { q: 'How many Slatewing techniques are gaps (no Enabled rule)?', accept: ['13', 'thirteen'], hint: 'Create Layer from Other Layers with a > 0 and b == 0 (a = Slatewing profile). It should also equal total minus covered.', explain: '19 - 6 = 13. The Testing and Disabled rules do not count, so T1003.001 and T1685.005 are gaps today.' },
          { q: 'What is Kestrel\'s coverage of the Slatewing profile, as a whole-number percentage?', accept: ['32', '32%', '32 %', '32 percent'], hint: 'Covered / total x 100, rounded.', explain: '6 / 19 = 31.6%, which rounds to 32%. The useful output is not the number but the list of 13 gaps.' },
          { q: 'Which Slatewing technique ID would become covered if the rule in Testing were switched to Enabled?', accept: ['T1003.001', 't1003.001 lsass memory'], hint: 'Read the comments on the grey cells in the Kestrel detections layer.', explain: 'DR-07 watches for LSASS memory reads (T1003.001). Finishing its testing is the cheapest coverage gain on the list.' },
          { q: 'Which Kestrel rule ID covers a Slatewing technique but is Disabled?', accept: ['DR-08', 'dr08', 'dr 08', 'dr-8'], hint: 'Each comment in the Kestrel detections layer ends with the rule\'s status.', explain: 'DR-08 (event ID 1102, Security log cleared) broke during a log migration. Slatewing clears logs before leaving a host, so this rule should be repaired.' },
          { q: 'Slatewing adds a Run key under HKCU for its loader. Which Cyber Kill Chain stage is this?', accept: ['installation', 'stage 5', '5', 'installation (stage 5)'], hint: 'The loader now survives a reboot.', explain: 'Installation is when the attacker establishes a persistent foothold on the host. In ATT&CK the same behavior is T1547.001 under Persistence.' },
          { q: 'In the Diamond Model, which vertex is update-check.cdn-update.test?', accept: ['infrastructure'], hint: 'Find the domain in the comment on T1071.001. Domains and IPs the attacker uses to control hosts belong to one vertex.', explain: 'Domains and IP addresses used for delivery and control are infrastructure. Pivoting from it (who else resolved this domain?) is how you find more victims.' }
        ]
      },
      check: { questions: [
        { q: 'In MITRE ATT&CK, "Credential Access" is an example of a:', options: ['Technique', 'Tactic', 'Procedure', 'Data source'], answer: 1, explain: 'Tactics are the adversary\'s goals. Credential Access (TA0006) is one of the 15 Enterprise tactics in ATT&CK v20 (14 before Defense Evasion was split).' },
        { q: 'An alert shows a scheduled task created by winword.exe. Which ATT&CK ID matches the scheduled task?', options: ['T1059.001', 'T1110.003', 'T1566.002', 'T1053.005'], answer: 3, explain: 'T1053.005 is the Scheduled Task sub-technique of Scheduled Task/Job (T1053). T1059.001 is PowerShell, T1110.003 is Password Spraying and T1566.002 is Spearphishing Link.' },
        { q: 'Which framework is BEST suited to measuring which attacker behaviors the SOC can and cannot detect?', options: ['MITRE ATT&CK', 'OSSTMM', 'Cyber Kill Chain', 'OWASP Testing Guide'], answer: 0, explain: 'ATT&CK\'s technique-level detail makes it the standard for detection coverage mapping. The Kill Chain is too coarse to measure coverage.' },
        { q: 'Malware writes a Run key so it starts at every logon. Which Cyber Kill Chain stage is this?', options: ['Delivery', 'Exploitation', 'Installation', 'Actions on Objectives'], answer: 2, explain: 'Installation is when the attacker establishes a foothold, such as persistence on the host.' },
        { q: 'An analyst takes a command-and-control IP and searches for other organizations that contacted it. Which Diamond Model vertex is the analyst pivoting from?', options: ['Adversary vertex', 'Capability vertex', 'Infrastructure vertex', 'Victim vertex'], answer: 2, explain: 'IP addresses and domains are infrastructure. The pivot leads to more victims.' },
        { q: 'A user clicks a link in an email and enters their password on a fake login page. Which technique fits BEST?', options: ['T1566.002 Spearphishing Link', 'T1566.001 Spearphishing Attachment', 'T1110.003 Password Spraying', 'T1059.001 PowerShell'], answer: 0, explain: 'The lure was a link, so it is Spearphishing Link (T1566.002). There was no attachment and no password guessing.' },
        { q: 'One password is tried against 400 accounts, with only one attempt per account. Which technique is this?', options: ['T1110.001 Password Guessing', 'T1078 Valid Accounts', 'T1110.003 Password Spraying', 'T1621 Multi-Factor Authentication Request Generation'], answer: 2, explain: 'Password spraying tries a few common passwords across many accounts to avoid lockouts. Password guessing targets one account with many passwords.' },
        { q: 'The OWASP Web Security Testing Guide is used to:', options: ['Rank the ten most critical web application risks', 'Configure web application firewall rules', 'Structure incident reports for web breaches', 'Test web applications for security weaknesses'], answer: 3, explain: 'The WSTG is a methodology for testing web application security. It is different from the OWASP Top 10, which is a risk awareness list.' },
        { q: 'A spray from a Plant 2 laptop ends with one successful logon as svc_backup, which then connects to the backup server. Which pair of techniques BEST maps this alert?', options: ['T1566.001 and T1204.002', 'T1595 and T1190', 'T1110.003 and T1078', 'T1486 and T1490'], answer: 2, explain: 'The spray is T1110.003 Password Spraying, and using the guessed password to log on is T1078 Valid Accounts. The other pairs describe phishing, scanning and ransomware, none of which is in the evidence.' },
        { q: 'An instructor says the Cyber Kill Chain fits poorly when attackers move around inside the network many times before acting. Which framework was built to address this by combining kill chain phases with ATT&CK?', options: ['Unified Kill Chain', 'Diamond Model of Intrusion Analysis', 'OSSTMM testing methodology', 'OWASP Testing Guide (WSTG)'], answer: 0, explain: 'The Unified Kill Chain groups 18 phases into getting in, moving through and acting on objectives, and allows the internal phases to repeat.' }
      ] },
      submit: {
        prompt: 'Write a coverage-gap memo to Marcus Chen about Slatewing. State the coverage figure and how you counted it, list the three gaps you would close first with the ATT&CK ID and one sentence each on why (what Slatewing does there and what Kestrel would miss), and name one rule that exists but cannot be counted as coverage, with what it would take to fix it.',
        minWords: 220,
        rubric: ['States 6 of 19 (32%) and explains that only Enabled rules count.', 'Three prioritized gaps, each with a correct ATT&CK ID and a concrete reason tied to Slatewing\'s procedures.', 'Correctly identifies DR-07 or DR-08 as non-counting and gives a practical fix.', 'Written for a Tier 2 lead: short, specific, no filler.']
      }
    },
    {
      n: 4,
      title: 'Process, metrics and the first shift',
      learn: { html: `
<p>A SOC is only as good as its process. Two analysts with the same skills will reach different answers on the same alert if they work it differently. Written procedures make the SOC consistent, and metrics show whether it is getting better. Today you learn both, then work your first full shift and write the SOP you will use for the rest of the course.</p>

<h4>Playbooks, runbooks and SOPs</h4>
<ul>
<li><strong>Playbook:</strong> the overall response plan for a type of incident, such as phishing or ransomware: the decisions, the roles, and when to escalate. "If a user entered credentials, revoke sessions and reset the password; if more than five users clicked, declare an incident."</li>
<li><strong>Runbook:</strong> exact step-by-step technical instructions for one task, such as isolating a host in the EDR console or purging a message from all mailboxes.</li>
<li><strong>SOP (standard operating procedure):</strong> how the SOC always does a routine job, such as triage, shift handoff or ticket writing.</li>
</ul>
<p>The three nest together. Your triage SOP tells you to identify the alert type; for a phishing alert, the phishing playbook tells you what to decide; the purge runbook tells you which buttons to press.</p>

<h4>What goes in a triage SOP</h4>
<p>A good triage SOP fits on one page and answers five questions in order:</p>
<ol>
<li><strong>Before the queue:</strong> what do I read first? (Handoff note, MDR summary, change calendar.)</li>
<li><strong>Order of work:</strong> which alert do I open next? (Priority, then age; and a quick scan for hidden highs.)</li>
<li><strong>For each alert:</strong> what do I check, in what order? (Read evidence, identify user, host and criticality, run the standard pivots, decide whether the activity the rule describes happened, then whether it was authorized or expected.)</li>
<li><strong>Decision:</strong> how do I set disposition and priority, and when do I escalate? (Kestrel's severity standard and escalation rules.)</li>
<li><strong>Record:</strong> what must every ticket contain? (The eight-part ticket anatomy.)</li>
</ol>
<p>Write it in short imperative steps ("Check the change calendar for the source host") so that a tired analyst at 03:00 can follow it without thinking about the wording.</p>

<h4>Finding the hidden highs</h4>
<p>On a busy shift you cannot read every alert in depth before deciding what to open next. Experienced analysts scan the queue for patterns that matter more than the tool's color:</p>
<ul>
<li><strong>Success after failure:</strong> a successful logon right after many failures, especially from the same source.</li>
<li><strong>Privileged or service accounts doing something new:</strong> a new host, a new time, a new kind of logon.</li>
<li><strong>Changes that hide things:</strong> mailbox rules, cleared logs, disabled security tools, new MFA methods.</li>
<li><strong>Weak-visibility sources:</strong> anything from a part of the network you know is poorly monitored, such as Plant 2. One alert there may be the only one you get.</li>
<li><strong>Money and data paths:</strong> purchasing and finance mailboxes, backup servers, file shares with engineering data.</li>
</ul>
<p>Low-severity alerts with these patterns jump the queue. High-severity alerts with an approved change ticket attached can wait a few minutes.</p>
<p><strong>Worked example.</strong> Four alerts arrive at once:</p>
<table>
<tr><th>Tool severity</th><th>Alert</th><th>Quick read</th><th>Order</th></tr>
<tr><td>High</td><td>IDS: SQL injection against KST-WEB-01 from 10.20.5.40</td><td>That is the scanner's address; check the change calendar</td><td>3</td></tr>
<tr><td>High</td><td>Firewall: port scan from the internet, all blocked</td><td>Routine noise</td><td>4</td></tr>
<tr><td>Low</td><td>Entra ID: new MFA method registered for adm_jsmith from a new country</td><td>Privileged account, change that grants access</td><td>1</td></tr>
<tr><td>Medium</td><td>Email: phish delivered to 3 users, no clicks yet</td><td>Real but contained for now; purge before anyone clicks</td><td>2</td></tr>
</table>
<p>The admin MFA change goes first because, if it is malicious, an attacker already holds a privileged account. The delivered phish goes second because every minute it sits in mailboxes is a chance for a click. The two Highs wait, and each takes two minutes once you open it.</p>

<h4>The shift handoff note</h4>
<p>The handoff note is the SOP's last step and the next shift's first. It should be short, factual and complete enough that the incoming analyst does not have to call you:</p>
<pre class="data">Handoff 17:00 CST 2027-01-12, day shift -&gt; MDR night coverage
Open escalations: INC-4402 (P2, malware on KST-ENG-WS-003) with Marcus Chen;
  host isolated 13:40, triage package collected, awaiting Tier 2 analysis.
Unknown: whether the same attachment reached other engineering mailboxes.
Next step: message trace for the attachment hash (requested 16:50).
Watch: CHG-2219 backup job change tonight 22:00-23:00 may trigger
  svc_backup alerts on KST-BKP-01; those are expected in that window only.</pre>

<h4>SOC metrics</h4>
<table>
<tr><th>Metric</th><th>What it measures</th></tr>
<tr><td>Mean time to detect (MTTD)</td><td>Average time from attack start to detection.</td></tr>
<tr><td>Mean time to respond (MTTR)</td><td>Average time from detection to containment.</td></tr>
<tr><td>Time to triage</td><td>How long alerts wait before an analyst decides.</td></tr>
<tr><td>Dwell time</td><td>How long an attacker was inside before being found.</td></tr>
<tr><td>False-positive rate per rule</td><td>Which detections waste the most analyst time.</td></tr>
<tr><td>Escalation rate</td><td>Share of alerts Tier 1 sends up. Too high means Tier 2 drowns; too low may mean misses.</td></tr>
</table>
<p>A quick example: an attacker's first malicious logon is at 02:00, the SOC detects it at 08:00, and the host is contained at 09:30. Time to detect is 6 hours and time to respond is 1.5 hours. Average those across all incidents in a quarter and you have MTTD and MTTR.</p>
<p>Metrics change behavior, not always for the better. If analysts are judged only on how many alerts they close, they will close alerts fast, including the ones that should have been escalated. Good SOC managers pair speed metrics with quality checks, such as reviewing a sample of closed tickets each week.</p>

<h4>Service levels: SLA, SLO and SLI</h4>
<p>Metrics turn into promises when they are written into service levels. Three terms nest inside each other:</p>
<table>
<tr><th>Term</th><th>What it is</th><th>Kestrel example</th></tr>
<tr><td>SLA (service level agreement)</td><td>The formal agreement between a provider and a customer, including what happens when targets are missed.</td><td>Kestrel's contract with its MDR provider.</td></tr>
<tr><td>SLO (service level objective)</td><td>One measurable target inside the SLA.</td><td>"The provider phones the on-call Tier 2 analyst within 15 minutes of any P1."</td></tr>
<tr><td>SLI (service level indicator)</td><td>The actual measurement used to check an SLO.</td><td>For each P1, the minutes between the alert and the logged phone call.</td></tr>
</table>
<p>An SLA contains SLOs, and each SLO is checked with one or more SLIs. A <strong>KPI</strong> (key performance indicator) rolls those measurements up into a number leadership follows, for example "97% of P1 calls made within 15 minutes this quarter." The same idea works inside Kestrel: the "respond within" column of the severity standard is an internal SLO for the SOC, and time to triage is the SLI that checks it.</p>

<h4>Who joins an incident, and when</h4>
<p>When an alert becomes an incident, more people get involved. Week 13 covers incident roles in depth; for now, know who they are. The <strong>incident response manager</strong> (at Kestrel, the incident commander, usually Dana Whitfield) leads the response. <strong>Security analysts</strong> investigate. <strong>IT support</strong> does the hands-on fixes. <strong>Legal and compliance</strong> decides on notification duties. <strong>Public relations</strong> (communications) controls what customers, staff and the media are told. The <strong>executive team</strong> makes the business decisions.</p>
<p>Not every incident needs every role. An incident climbs the <strong>escalation path</strong> only as far as its impact requires:</p>
<ol>
<li><strong>Detection:</strong> an alert or a user report reaches the SOC.</li>
<li><strong>Triage:</strong> Tier 1 decides whether it is real and how serious it is. A minor, contained event, such as one phishing email reported and purged, ends here: documented and closed.</li>
<li><strong>Escalation:</strong> confirmed or serious incidents go to Tier 2 and the incident response manager, who takes ownership.</li>
<li><strong>Executive notification:</strong> incidents with major business impact (every P1 at Kestrel) are briefed to the CISO, who brings in the rest of the executive team.</li>
<li><strong>External reporting:</strong> only when an incident crosses a legal, regulatory or contractual threshold, such as a breach of personal data, do Legal and communications notify regulators, customers, the insurer or law enforcement.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> match the escalation to the impact. Calling legal, PR or regulators about one blocked phishing email is over-escalation. Keeping a confirmed data breach inside the SOC is under-escalation. Both are wrong answers.</div>

<h4>Process improvement</h4>
<ul>
<li><strong>Standardize:</strong> every analyst triages the same way, using the same SOP.</li>
<li><strong>Automate</strong> the repetitive, low-judgment steps, such as IP reputation lookups, WHOIS, and pulling the asset owner for every alert. SOAR tools run these steps as automated workflows and attach the results to the ticket before an analyst opens it.</li>
<li><strong>Integrate</strong> tools into a <strong>single pane of glass</strong> so analysts are not jumping between ten consoles.</li>
<li><strong>Measure, change one thing, measure again.</strong> If a tuning change drops a rule's false-positive rate from 90% to 20% without losing true positives, that is a success you can show.</li>
</ul>
<p>Leave the judgment to people. Deciding whether to shut down a production line, contact an employee, or call legal is not something to automate.</p>

<h4>Your first shift</h4>
<p>Today's lab is a full day shift at Kestrel: Thursday 2027-01-14, 07:00 to 17:00 CST, 13 alerts. Most are routine. Somewhere in the queue are real incidents that the tools did not rate highly. Use the change calendar in the lab, apply the Kestrel severity standard, and escalate what needs escalating. Then write down the procedure you actually followed: that is your SOP.</p>
<div class="callout"><strong>Exam tip:</strong> when a CySA+ question lists several alerts and asks which to handle FIRST, look for the one with confirmed impact on a privileged account, critical asset or data, not the one with the scariest tool label.</div>
` },
      lab: {
        title: 'Scenario "First shift"',
        intro: `<p>Thursday, 2027-01-14, 07:00 CST. You are the Tier 1 analyst on the day shift. Marcus Chen is the Tier 2 lead on duty. Read the overnight handoff and today's change calendar below, then work the 13 alerts in the <strong>First shift</strong> queue of the SOC Console. Some alerts matter more than their tool severity suggests. Where an alert has <strong>Investigate</strong> buttons, use them: the asset inventory in Kestrel Search and the ATT&amp;CK Navigator help you check context and mapping.</p>`,
        data: `
<h4>Overnight handoff (MDR provider, 06:55 CST)</h4>
<pre class="data">No P1 or P2 overnight. 41 alerts auto-closed (blocked scans, spam).
KST-FIN-WS-014 (Monday KST-1002) was reimaged Wednesday and returned to dlang.
Tuning request TUNE-031 (add VPN provider egress 203.0.113.77 to the trusted
named locations for impossible travel) is approved but not yet implemented.</pre>
<h4>Change calendar, Thursday 2027-01-14</h4>
<table>
<tr><th>Change</th><th>Window (CST)</th><th>Description</th><th>Owner</th></tr>
<tr><td>CHG-2231</td><td>08:00-10:00</td><td>January patching of file servers. PsExec deployment from KST-IT-WS-002 (10.10.40.12).</td><td>jsmith</td></tr>
<tr><td>CHG-2234</td><td>09:30-11:00</td><td>Quarterly network discovery scan of server VLANs for asset inventory. Nmap from KST-IT-WS-002.</td><td>jsmith</td></tr>
<tr><td>CHG-2236</td><td>13:00-14:00</td><td>DMZ firewall rule review. No outage expected.</td><td>jsmith</td></tr>
</table>`,
        console: 'w1-shift',
        steps: [
          { text: 'Read the overnight handoff and the change calendar, then scan all 13 alerts in the First shift queue. Before opening any, write down the two or three you would open first and why.', min: 6 },
          { text: 'Work KST-1101 to KST-1103: disposition, priority, technique, escalation and an analyst note for each.', min: 13 },
          { text: 'Work KST-1104 to KST-1106. For each, check the change calendar and the account baseline before deciding.', min: 14 },
          { text: 'Work KST-1107 to KST-1109. Note where your priority differs from the tool severity.', min: 13 },
          { text: 'Work KST-1110 to KST-1113.', min: 15 },
          { text: 'Compare the order you worked the queue with the order you would now choose. Write a five-line shift handoff note for the next shift: open escalations, what is still unknown, and next steps.', min: 5 }
        ]
      },
      check: { title: 'Week 1 exam', questions: [
        { q: 'A document lists the exact EDR console steps to isolate a laptop and capture a triage package. This document is a:', options: ['Playbook', 'Runbook', 'Policy', 'Risk register'], answer: 1, explain: 'A runbook gives detailed step-by-step instructions for one technical task. A playbook covers the decisions for a whole incident type.' },
        { q: 'Why would a SOC track the false-positive rate for each detection rule?', options: ['To decide which log sources to stop collecting', 'To set analyst shift sizes for the next quarter', 'To find rules that need tuning', 'To rank analysts by how many alerts they close'], answer: 2, explain: 'Rules with high false-positive rates waste analyst time, feed alert fatigue, and are candidates for tuning or retirement.' },
        { q: 'A Tier 1 analyst escalates every alert to Tier 2 "to be safe." What is the most likely effect?', options: ['Faster response, because Tier 2 sees every alert sooner', 'Fewer false negatives, because nothing is closed at Tier 1', 'Tier 2 is overloaded and real incidents wait longer', 'Lower SIEM costs, because fewer alerts stay open at Tier 1'], answer: 2, explain: 'Over-escalation buries Tier 2 and slows response to the incidents that matter.' },
        { q: 'Which metric measures how long an attacker was in the environment before being found?', options: ['Escalation rate', 'Time to triage', 'Uptime', 'Dwell time'], answer: 3, explain: 'Dwell time is the time between initial compromise and detection.' },
        { q: 'A user reports one phishing email. Tier 1 confirms nobody else received it, purges it, and finds no clicks or replies. How far up the escalation path should this go?', options: ['It ends at triage: document and close', 'Escalate to Tier 2 and the IR manager', 'Brief the CISO and the executive team', 'Notify regulators through General Counsel'], answer: 0, explain: 'A minor, contained event ends at triage. Bringing in the IR manager, executives or legal for it is over-escalation and buries the people who need to handle real incidents.' },
        { q: 'Kestrel\'s IT team runs an approved vulnerability scan that triggers 40 IDS alerts. The alerts should be closed as:', options: ['False positive', 'True positive and escalated', 'False negative', 'Benign true positive'], answer: 3, explain: 'The alerts correctly detected scan traffic, but the activity was authorized. Cite the change ticket when closing.' },
        { q: 'Data is copied from a file server and sent to an attacker-controlled site. Which Cyber Kill Chain stage is this?', options: ['Delivery', 'Installation', 'Command and Control', 'Actions on Objectives'], answer: 3, explain: 'Data theft is the attacker\'s objective, the final stage of the chain.' },
        { q: 'Kestrel\'s MDR contract says the provider must phone the on-call analyst within 15 minutes of any P1. Each month the provider reports the minutes between every P1 alert and its call. What is that monthly measurement?', options: ['An SLA', 'An SLO', 'An SLI', 'An MOU'], answer: 2, explain: 'The contract is the SLA, the 15-minute target is an SLO, and the measured minutes used to check the target are the SLI.' },
        { q: 'An attacker\'s first malicious logon is at 02:00. The SOC detects it at 08:00 and contains the host at 09:30. What is the time to respond for this incident?', options: ['6 hours', '1.5 hours', '7.5 hours', '30 minutes'], answer: 1, explain: 'Time to respond runs from detection (08:00) to containment (09:30): 1.5 hours. The 6 hours from 02:00 to 08:00 is time to detect.' },
        { q: 'Four alerts are waiting. Which should the analyst work FIRST?', options: ['High: port scan against the web server, blocked on all ports by the firewall', 'Medium: EICAR test file quarantined during an approved change window', 'Medium: phishing email to 12 users, quarantined before any delivery', 'Low: service account logon from a new host right after a spray from that host'], answer: 3, explain: 'A privileged service account logging on after a spray is a likely compromise and a P1. The other three were blocked or authorized. Tool severity does not set the order.' },
        { q: 'A threat group uses 20 techniques. The SOC has enabled detections for 5 of them and has rules in testing for 3 more. What coverage should the SOC report?', options: ['40%', '15%', '25%', '100%'], answer: 2, explain: 'Only working, enabled detections count: 5 / 20 = 25%. Rules in testing do not alert, so counting them would overstate coverage.' },
        { q: 'Plant 2\'s firewall keeps logs on the device for 7 days and does not forward them. An attacker with admin access to the firewall is suspected. What is the MAIN risk to the investigation?', options: ['The evidence may be deleted or aged out before anyone collects it', 'The firewall may run out of memory while it stores the logs', 'The logs will be in CST while the SIEM expects UTC timestamps', 'Forwarding the logs later will raise the SIEM licence cost'], answer: 0, explain: 'Logs that stay on a device can be wiped by whoever controls it and expire after 7 days. Forwarding to a central SIEM protects the evidence.' },
        { q: 'A malware family is identified on two hosts, and an analyst uses intel reports to find other command-and-control servers the same malware uses. In the Diamond Model, the malware is which vertex?', options: ['Adversary', 'Capability', 'Infrastructure', 'Victim'], answer: 1, explain: 'Malware and exploits are capability. The analyst is pivoting from capability to infrastructure.' },
        { q: 'A new mailbox rule moves messages containing "invoice" or "wire" to the RSS Subscriptions folder, marks them read, and forwards them to an outside address. Which ATT&CK technique BEST describes hiding the messages?', options: ['T1566.002 Phishing: Spearphishing Link', 'T1564.008 Hide Artifacts: Email Hiding Rules', 'T1110.003 Brute Force: Password Spraying', 'T1114.003 Email Collection: Email Forwarding Rule'], answer: 1, explain: 'Rules that move or delete mail so the real user does not see it are T1564.008. The forwarding part is T1114.003 Email Forwarding Rule. This is a classic business email compromise setup.' },
        { q: 'A DLP alert shows HR emailing a spreadsheet with 1,100 SSNs to Kestrel\'s contracted benefits broker, over an enforced-TLS connector, under an approved data sharing agreement. What should the analyst do?', options: ['Close as benign true positive and cite the data sharing agreement', 'Close as false positive and disable the DLP rule for HR', 'Escalate as P1 data theft and block the HR user\'s mailbox', 'Ask the HR user to recall the email and resend it encrypted'], answer: 0, explain: 'The sensitive data really left (the rule was right), but the transfer was authorized and documented. Benign true positive, with the agreement number in the ticket. Disabling the rule would blind the SOC to real leaks.' }
      ] },
      submit: {
        prompt: 'Write your one-page SOC Triage SOP, the procedure you followed (or now wish you had followed) in First shift. Cover: what you read before opening the queue; how you choose the next alert, including how you spot hidden highs; the checks you run on every alert, in order; how you decide disposition and priority under the Kestrel standard; when you escalate and to whom; and what every ticket must contain. Write it as short numbered steps. You will use it for the rest of the course.',
        minWords: 300,
        rubric: ['Starts before the queue: handoff note, MDR summary and change calendar.', 'Gives a concrete method for ordering the queue that does not rely on tool severity alone.', 'Per-alert checks are specific and in a sensible order, and include the two disposition questions (did it happen? was it authorized?).', 'Escalation criteria match the Kestrel standard and name who receives the escalation.', 'Lists all eight required ticket parts and is written as short imperative steps another analyst could follow.'],
        portfolio: true
      }
    }
  ]
});
