SOC_TOOLS.registerData('ircase', 'w01-first-shift', {
  title: 'Week 1 Thursday: first shift on the case desk',
  intro: 'Thursday 2027-01-14, 14:30 CST (20:30 UTC). These are the alerts from the Week 1 "First shift" queue as they reached the Kestrel IR Case Desk, plus two follow-up detections that fired later in the morning. Work the queue after you have submitted the First shift set in the SOC Console. Card times are UTC: subtract 6 hours for Kansas City (CST). The Enrichment lines are the same pivots the console\'s Investigate buttons give you. This scenario has no answer key: you decide.',
  guideTitle: 'Shift checklist',
  guide: [
    { text: 'Open Alerts and use the sort button so the oldest alert is at the top. Work the shift in order.', check: 'alerts' },
    { text: 'Assign each alert to yourself before you start on it.', check: 'assign' },
    { text: 'Open the details panel of any alert: Source content holds the raw event, and the Enrichment lines in the description hold the pivots.', check: 'detail' },
    { text: 'Escalate every alert that needs an incident case with Merge into a new case. Choose the template that fits, deselect IOCs that are not indicators (your own infrastructure, a user\'s home ISP), and write an escalation note.', check: 'merge_new' },
    { text: 'Look for later alerts about the same account, host or IP as a case you opened, and merge them into that case with Merge into existing case.', check: 'merge_existing' },
    { text: 'Close every other alert with Close with note. Pick the resolution status by the house rule (Legitimate is the benign true positive) and cite the evidence: change number, ticket, agreement or the mismatch you found.', check: 'close_note' },
    { text: 'In each case, add at least one timeline event yourself. When you copy a time from CST evidence, choose timezone -06:00.', check: 'event_tz' },
    { text: 'Open Manage on each case and set the classification and severity, then Save.', check: 'case_saved' },
    { text: 'Finish on Statistics: Queue size 0 means every alert was closed, merged or escalated.', check: 'stats' }
  ],
  now: '2027-01-14T20:30:00Z',
  customer: 'Kestrel Manufacturing',
  user: 'You',
  users: ['You', 'Marcus Chen', 'Dana Whitfield'],
  context: 1,
  cases: [
    { id: 1, name: 'Initial Demo', socId: 'soc_id_demo', customer: 'Kestrel Manufacturing', owner: 'admin', openedBy: 'admin', opened: '2026-12-01T15:00:00Z', severity: 'Medium', description: 'This is a demonstration case created when the case desk was installed. It is not a real incident.' }
  ],
  alerts: [
    { id: 1101, uuid: 'D3A0B6F1-27C4-4E9A-8B15-6F2E0C9A7D41', title: 'Impossible travel: sign-in from Amsterdam 22 minutes after Kansas City', severity: 'Medium', source: 'Entra ID Protection', sourceRef: 'KST-1101', sourceTime: '2027-01-14T13:06:00Z', created: '2027-01-14T13:06:00Z', tags: ['identity'],
      description: 'User: anovak@kestrelmfg.example (Engineering, standard user)\nDevice: KST-LT-0552 (company laptop, compliant)\nAsset criticality: Standard\nSign-in 1  06:44 CST  IP 198.51.100.196  Kansas City, US  Outlook     MFA: satisfied (Authenticator)\nSign-in 2  07:06 CST  IP 203.0.113.77    Amsterdam, NL    SharePoint  MFA: satisfied (token)\nDevice ID on both sign-ins: KST-LT-0552 (compliant, Intune-managed)\n\nEnrichment\n- IP 203.0.113.77 WHOIS: registered to the VPN provider Kestrel contracts for remote users. Same egress as Monday\'s KST-1001.\n- VPN logs: anovak connected to the corporate VPN at 07:03 CST from 198.51.100.196 (his home ISP).\n- Handoff note: TUNE-031 (trust this egress range for impossible travel) is approved but not implemented yet.',
      iocs: [
        { type: 'ip-src', value: '203.0.113.77', description: 'Sign-in 2 source', tlp: 'amber' },
        { type: 'ip-src', value: '198.51.100.196', description: 'Sign-in 1 source', tlp: 'amber' },
        { type: 'account', value: 'anovak@kestrelmfg.example', description: 'Signed-in user', tlp: 'amber' }
      ],
      assets: [{ name: 'KST-LT-0552', type: 'Windows - Computer', description: 'anovak company laptop' }, { name: 'anovak', type: 'Cloud account', description: 'Alex Novak, Engineering' }],
      content: 'Sign-in 1  06:44 CST  IP 198.51.100.196  Location: Kansas City, US   App: Outlook      MFA: satisfied (Authenticator)\nSign-in 2  07:06 CST  IP 203.0.113.77    Location: Amsterdam, NL     App: SharePoint   MFA: satisfied (token)\nDevice ID on both sign-ins: KST-LT-0552 (compliant, Intune-managed)' },
    { id: 1102, uuid: '5E91C2A7-0B4D-4F63-A8E2-1D7C3B9F6A05', title: 'Inbound port scan against VPN appliance (blocked)', severity: 'Low', source: 'Perimeter firewall', sourceRef: 'KST-1102', sourceTime: '2027-01-14T13:15:02Z', created: '2027-01-14T13:24:00Z', tags: ['firewall'],
      description: 'Target: KST-VPN-01 (DMZ, public IP 203.0.113.12)\nSource: 198.51.100.66 (internet)\nAsset criticality: High (internet-facing)\n07:15:02 to 07:22:47 CST: TCP SYN to 312 distinct ports\nAllowed: 443/tcp (VPN portal), 2 requests: GET / 200, GET /favicon.ico 200\nBlocked: all other ports by the default-deny rule\n\nEnrichment\n- IP reputation: 198.51.100.66 is listed by two threat feeds as a mass internet scanner, active against thousands of networks this week.\n- VPN appliance logs: no authentication attempts from 198.51.100.66.',
      iocs: [{ type: 'ip-src', value: '198.51.100.66', description: 'Scan source', tlp: 'green' }],
      assets: [{ name: 'KST-VPN-01', type: 'VPN', ip: '172.16.10.5', description: 'VPN appliance, public IP 203.0.113.12' }],
      content: '07:15:02 to 07:22:47  198.51.100.66 -> 203.0.113.12  TCP SYN to 312 distinct ports\nAllowed: 443/tcp (VPN portal) - 2 requests: GET / -> 200, GET /favicon.ico -> 200\nBlocked: all other ports by default-deny rule' },
    { id: 1103, uuid: '81F4D0B3-6A2E-4C7D-9E05-B3A6C1F8D274', title: 'Malicious attachment quarantined: 12 recipients', severity: 'Medium', source: 'Email security gateway', sourceRef: 'KST-1103', sourceTime: '2027-01-14T13:52:00Z', created: '2027-01-14T13:52:00Z', tags: ['email'],
      description: 'Recipients: 12 users in Purchasing and Finance\nSender: ap@supplier-invoices.example (first-time sender)\nAsset criticality: Standard\nSubject: Overdue remittance - PO 66120\nAttachment: Remittance_66120.xlsm\nVerdict: malicious (sandbox: macro launches PowerShell)\nAction: quarantined before delivery (12 of 12)\nSPF: fail  DKIM: none  DMARC: fail\n\nEnrichment\n- Message trace: 0 of 12 copies delivered. No user has requested release from quarantine.\n- Proxy logs: no Kestrel host has contacted supplier-invoices.example.',
      iocs: [
        { type: 'email-src', value: 'ap@supplier-invoices.example', description: 'Sender', tlp: 'amber', tags: ['phishing'] },
        { type: 'domain', value: 'supplier-invoices.example', description: 'Sender domain', tlp: 'amber', tags: ['phishing'] },
        { type: 'email-subject', value: 'Overdue remittance - PO 66120', description: 'Lure subject', tlp: 'amber', tags: ['phishing'] },
        { type: 'filename', value: 'Remittance_66120.xlsm', description: 'Attachment', tlp: 'amber', tags: ['phishing'] },
        { type: 'sha256', value: '4f1c9a77e2b05d3c18a6f0e94b2d7c51a9e3f8062bd4c71e5a0f93d26b8c4e17', description: 'Attachment hash', tlp: 'amber', tags: ['phishing'] }
      ],
      assets: [],
      content: 'Subject:     Overdue remittance - PO 66120\nAttachment:  Remittance_66120.xlsm\nSHA256:      4f1c9a77e2b05d3c18a6f0e94b2d7c51a9e3f8062bd4c71e5a0f93d26b8c4e17\nVerdict:     Malicious (sandbox: macro launches PowerShell)\nAction:      Quarantined before delivery (12 of 12)\nSPF: fail   DKIM: none   DMARC: fail' },
    { id: 1104, uuid: '2B7E5A90-C3F1-4D86-B0A4-7E9D2C5F1B63', title: 'PsExec service installed on file server', severity: 'Medium', source: 'EDR', sourceRef: 'KST-1104', sourceTime: '2027-01-14T14:11:40Z', created: '2027-01-14T14:15:00Z', tags: ['edr'],
      description: 'Actor: KESTREL\\adm_jsmith (IT operations admin)\nTarget: KST-FS-01 (file server, 10.20.2.20)\nAsset criticality: Critical (file server)\n08:11:40 CST  EventID 4624, logon type 3, KESTREL\\adm_jsmith from 10.10.40.12\n08:11:40 CST  EventID 7045, service installed: PSEXESVC\n08:11:41 CST  PSEXESVC.exe -> cmd.exe /c "C:\\Patch\\install-kb.cmd"\n08:14:05 CST  cmd.exe -> wusa.exe C:\\Patch\\kb-2027-01.msu /quiet /norestart\n\nEnrichment\n- Asset inventory: 10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.\n- Change calendar: CHG-2231 "January patching of file servers, PsExec deployment from KST-IT-WS-002", approved, 08:00 to 10:00 today, owner jsmith.\n- adm_jsmith sign-ins: only from KST-IT-WS-002 today, MFA satisfied.',
      iocs: [],
      assets: [
        { name: 'KST-FS-01', type: 'Windows - Server', ip: '10.20.2.20', description: 'File server' },
        { name: 'KST-IT-WS-002', type: 'Windows - Computer', ip: '10.10.40.12', description: 'Jordan Smith admin workstation' },
        { name: 'adm_jsmith', type: 'Windows Account - AD - Admin', description: 'Jordan Smith admin account' }
      ],
      content: '08:11:40  KST-FS-01  EventID 4624  Logon type 3  Account: KESTREL\\adm_jsmith  Source: 10.10.40.12\n08:11:40  KST-FS-01  EventID 7045  Service installed: PSEXESVC\n08:11:41  PSEXESVC.exe -> cmd.exe /c "C:\\Patch\\install-kb.cmd"\n08:14:05  cmd.exe -> wusa.exe C:\\Patch\\kb-2027-01.msu /quiet /norestart' },
    { id: 1105, uuid: 'A6C3E8D1-5F20-4B97-83E4-0C1B7D9A2F58', title: 'Multiple failed logons from one source', severity: 'Low', source: 'SIEM correlation (Windows Security log)', sourceRef: 'KST-1105', sourceTime: '2027-01-14T14:18:02Z', created: '2027-01-14T14:31:00Z', tags: ['windows'],
      description: 'Source: 10.40.8.15 (Plant 2 range)\nTarget: KST-DC-01 (domain controller)\nRule: DR-04, 50 or more failed logons from one source in 10 minutes\n08:18:02 to 08:27:44 CST  KST-DC-01  EventID 4625 (logon failed) x 60, source 10.40.8.15, logon type 3\n  60 distinct target accounts, 1 attempt each, status 0xC000006D / 0xC000006A (bad password)\n08:29:51 CST  EventID 4624 (logon success), KESTREL\\svc_backup from 10.40.8.15, logon type 3\n08:29:51 CST  EventID 4672 (special privileges assigned), svc_backup\n\nEnrichment\n- Account baseline: svc_backup is a member of Backup Operators. In the last 90 days it has logged on only from KST-BKP-01 (10.20.6.10), never from a workstation. Password last changed in 2023.\n- Source host: 10.40.8.15 is KST-LT-0711, a Plant 2 laptop assigned to a production planner. It is one of the Plant 2 PCs with no EDR agent.\n- Change calendar: no change today involves svc_backup, KST-BKP-01 or Plant 2.',
      iocs: [
        { type: 'ip-src', value: '10.40.8.15', description: 'Source of the failed logons (KST-LT-0711)', tlp: 'amber' },
        { type: 'account', value: 'svc_backup', description: 'Account that logged on after the failures', tlp: 'amber' }
      ],
      assets: [
        { name: 'KST-DC-01', type: 'Windows - DC', ip: '10.20.1.10', description: 'Domain controller' },
        { name: 'KST-LT-0711', type: 'Windows - Computer', ip: '10.40.8.15', description: 'Plant 2 laptop, production planner, no EDR agent' },
        { name: 'svc_backup', type: 'Windows Account - AD - Service', description: 'Backup service account (Backup Operators)' }
      ],
      content: '08:18:02 to 08:27:44  KST-DC-01  EventID 4625 (logon failed) x 60\n  Source network address: 10.40.8.15   Logon type: 3\n  60 distinct target accounts, 1 attempt each\n  Status: 0xC000006D  Sub status: 0xC000006A (bad password)\n08:29:51  KST-DC-01  EventID 4624 (logon success)  Account: KESTREL\\svc_backup  Source: 10.40.8.15  Logon type: 3\n08:29:51  KST-DC-01  EventID 4672 (special privileges assigned)  Account: svc_backup' },
    { id: 1114, uuid: 'C8E2F5A3-1D06-4B7C-9A38-E4F0B2D6C915', title: 'Service account accessed backup share from a workstation', severity: 'Medium', source: 'SIEM correlation (Windows Security log)', sourceRef: 'wineventlog-5140-KST-BKP-01', sourceTime: '2027-01-14T14:31:10Z', created: '2027-01-14T14:33:05Z', tags: ['windows'],
      description: 'Host: KST-BKP-01 (10.20.6.10)\n08:31:10 CST  EventID 5140 (a network share object was accessed)\n  Share: \\\\KST-BKP-01\\Backups$\n  Account: KESTREL\\svc_backup\n  Source address: 10.40.8.15\nCorrelation: svc_backup normally connects only from KST-BKP-01 itself; this source is a workstation range.',
      iocs: [
        { type: 'ip-src', value: '10.40.8.15', description: 'Share access source', tlp: 'amber' },
        { type: 'account', value: 'svc_backup', description: 'Account used', tlp: 'amber' }
      ],
      assets: [
        { name: 'KST-BKP-01', type: 'Windows - Server', ip: '10.20.6.10', description: 'Backup server' },
        { name: 'KST-LT-0711', type: 'Windows - Computer', ip: '10.40.8.15', description: 'Plant 2 laptop' },
        { name: 'svc_backup', type: 'Windows Account - AD - Service', description: 'Backup service account' }
      ],
      content: { EventID: 5140, Computer: 'KST-BKP-01.corp.kestrelmfg.example', TimeCreated: '2027-01-14T14:31:10Z', SubjectUserName: 'svc_backup', SubjectDomainName: 'KESTREL', ShareName: '\\\\*\\Backups$', IpAddress: '10.40.8.15' } },
    { id: 1106, uuid: '4F0A9C62-E7B3-4D18-A5C9-2B6E8D0F3A71', title: 'SSN pattern matches emailed to external domain', severity: 'Medium', source: 'DLP', sourceRef: 'KST-1106', sourceTime: '2027-01-14T14:58:00Z', created: '2027-01-14T14:58:00Z', tags: ['dlp'],
      description: 'User: kmorgan (HR, benefits coordinator)\nHost: KST-HR-WS-004\nAsset criticality: Standard\nTo: census@benefits-broker.example\nSubject: 2027 open enrollment census - Kestrel\nAttachment: Kestrel_census_2027.xlsx (1,184 rows, 1,184 SSN pattern matches)\nTransport: TLS enforced (partner connector "Benefits Broker")\nDLP policy: "PII to external", action: allow (partner exception), alert\n\nEnrichment\n- Partner register: benefits-broker.example is Kestrel\'s contracted benefits broker. Data sharing agreement DSA-019 covers the annual census, approved by HR and Legal.\n- History: kmorgan sent the same file to the same address in January 2026. Exception PEX-007 routes this partner through the enforced-TLS connector.',
      iocs: [{ type: 'email-dst', value: 'census@benefits-broker.example', description: 'Recipient', tlp: 'amber' }],
      assets: [{ name: 'KST-HR-WS-004', type: 'Windows - Computer', description: 'kmorgan workstation' }, { name: 'kmorgan', type: 'Windows Account - AD', description: 'HR benefits coordinator' }],
      content: 'To:          census@benefits-broker.example\nSubject:     2027 open enrollment census - Kestrel\nAttachment:  Kestrel_census_2027.xlsx  (1,184 rows, 1,184 SSN pattern matches)\nTransport:   TLS enforced (partner connector "Benefits Broker")\nDLP policy:  "PII to external" - action: allow (partner exception), alert' },
    { id: 1107, uuid: '9D5B1E07-3A8C-4F26-B7D0-6C2A4E9F8B13', title: 'Internal host scanning server subnets', severity: 'High', source: 'Network IDS (Suricata)', sourceRef: 'KST-1107', sourceTime: '2027-01-14T15:31:00Z', created: '2027-01-14T15:40:00Z', tags: ['ids'],
      description: 'Source: 10.10.40.12 (IT subnet)\nTargets: 10.20.0.0/16 (servers)\nAsset criticality: High (server subnet)\n09:31 to 09:39 CST  10.10.40.12 -> 10.20.0.0/16  SYN probes to 1,000 ports on 214 hosts\nService and version detection probes on 22, 80, 443, 445, 1433, 3389\n1,946 IDS alerts in 8 minutes across 14 scan signatures\n\nEnrichment\n- Asset inventory: 10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.\n- Change calendar: CHG-2234 "Quarterly network discovery scan of server VLANs for asset inventory", approved, 09:30 to 11:00 today, owner jsmith, tool Nmap from KST-IT-WS-002.',
      iocs: [{ type: 'ip-src', value: '10.10.40.12', description: 'Scan source', tlp: 'amber' }],
      assets: [{ name: 'KST-IT-WS-002', type: 'Windows - Computer', ip: '10.10.40.12', description: 'Jordan Smith admin workstation' }],
      content: '09:31 to 09:39  10.10.40.12 -> 10.20.0.0/16  SYN probes to 1,000 ports on 214 hosts\nService and version detection probes on 22, 80, 443, 445, 1433, 3389\n1,946 IDS alerts in 8 minutes across 14 scan signatures' },
    { id: 1108, uuid: '7A2F8D41-B6C0-4E95-8D13-F5A0C7E2B694', title: 'Potentially unwanted application blocked', severity: 'Low', source: 'EDR', sourceRef: 'KST-1108', sourceTime: '2027-01-14T16:12:00Z', created: '2027-01-14T16:12:00Z', tags: ['edr'],
      description: 'User: tgarcia (Purchasing)\nHost: KST-LT-0388\nAsset criticality: Standard\nDetection: PUA:Win32/BundledToolbar (potentially unwanted application)\nFile: C:\\Users\\tgarcia\\Downloads\\FreePDFConvert_setup.exe\nParent: explorer.exe (user double-clicked the download)\nAction: blocked and removed before installation completed\n\nEnrichment\n- EDR timeline: no child processes, no persistence, no network connections from the installer.\n- Proxy: downloaded at 10:09 CST from downloads.freepdf-tools.example. No further visits.',
      iocs: [
        { type: 'filename', value: 'FreePDFConvert_setup.exe', description: 'Blocked installer', tlp: 'green' },
        { type: 'domain', value: 'downloads.freepdf-tools.example', description: 'Download site', tlp: 'green' }
      ],
      assets: [{ name: 'KST-LT-0388', type: 'Windows - Computer', description: 'tgarcia laptop' }, { name: 'tgarcia', type: 'Windows Account - AD', description: 'Purchasing' }],
      content: 'Detection:  PUA:Win32/BundledToolbar (potentially unwanted application)\nFile:       C:\\Users\\tgarcia\\Downloads\\FreePDFConvert_setup.exe\nParent:     explorer.exe (user double-clicked the download)\nAction:     Blocked and removed before installation completed' },
    { id: 1109, uuid: 'E5C07B92-4D1A-4F38-A6E5-1B9D3F0C2E87', title: 'Ransomware behavior: mass file renames', severity: 'High', source: 'EDR', sourceRef: 'KST-1109', sourceTime: '2027-01-14T16:14:03Z', created: '2027-01-14T16:20:00Z', tags: ['edr'],
      description: 'User: rdiaz (Engineering, CAD designer)\nHost: KST-ENG-WS-112\nAsset criticality: High (engineering data)\n10:14:03 to 10:19:58 CST  pdmsync.exe renamed 1,412 files in C:\\PDM\\Vault\\Pump-Line-A\\\nPattern: *.SLDPRT.tmp -> *.SLDPRT, *.SLDASM.tmp -> *.SLDASM\nEntropy: unchanged before and after rename (files not encrypted)\nNo ransom note, no shadow copy deletion, no new file extensions\n\nEnrichment\n- Software inventory: pdmsync.exe is the approved CAD vault client, signed by the CAD vendor, installed on all engineering workstations.\n- IT ticket: INC-4417, Engineering IT started a full re-sync of the Pump-Line-A vault at 10:10 CST after a storage move.',
      iocs: [],
      assets: [{ name: 'KST-ENG-WS-112', type: 'Windows - Computer', description: 'rdiaz CAD workstation' }],
      content: '10:14:03 to 10:19:58  pdmsync.exe renamed 1,412 files in C:\\PDM\\Vault\\Pump-Line-A\\\nPattern:   *.SLDPRT.tmp -> *.SLDPRT    *.SLDASM.tmp -> *.SLDASM\nEntropy:   unchanged before and after rename (files not encrypted)\nNo ransom note, no shadow copy deletion, no new file extensions' },
    { id: 1110, uuid: '1B8E3C56-F2A9-4D07-9C41-8E6B0A5D7F32', title: 'New inbox rule created', severity: 'Low', source: 'Microsoft 365 alert policy', sourceRef: 'KST-1110', sourceTime: '2027-01-14T16:41:00Z', created: '2027-01-14T16:47:00Z', tags: ['m365'],
      description: 'User: mreyes@kestrelmfg.example (Purchasing; approves supplier payments)\nAsset criticality: Standard\n10:41 CST  New-InboxRule  Mailbox: mreyes@kestrelmfg.example\n  Name: "."\n  Conditions: SubjectOrBodyContainsWords "invoice", "payment", "bank", "wire"\n  Actions: MoveToFolder "RSS Subscriptions"; MarkAsRead True; ForwardTo ap.kestrel@mailbox-secure.example\n  Client IP: 203.0.113.161   Client: Outlook on the web\n\nEnrichment\n- Entra ID sign-ins: 10:36 CST mreyes signed in from 203.0.113.161 (hosting provider), Firefox on Linux, "MFA requirement satisfied by claim in the token." Her usual sign-ins are from 203.0.113.5 (Kestrel office) and 198.51.100.24 (home ISP), Edge on Windows.\n- Email gateway: yesterday at 16:52 CST mreyes clicked "Shared document: Q1 supplier price list", which led to hxxps://kestrelmfg-sso[.]example/login. The domain was unrated at the time.\n- Badge and laptop: mreyes badged into HQ at 07:55 CST and has been active on KST-LT-0442 in Kansas City all morning.',
      iocs: [
        { type: 'ip-src', value: '203.0.113.161', description: 'Client IP that created the rule (hosting provider)', tlp: 'amber' },
        { type: 'email-dst', value: 'ap.kestrel@mailbox-secure.example', description: 'Forwarding address in the rule', tlp: 'amber' },
        { type: 'url', value: 'https://kestrelmfg-sso.example/login', description: 'Page mreyes visited yesterday', tlp: 'amber' },
        { type: 'domain', value: 'kestrelmfg-sso.example', description: 'Lookalike of the Kestrel sign-in domain', tlp: 'amber' },
        { type: 'ip-src', value: '198.51.100.24', description: 'mreyes usual home ISP address', tlp: 'amber' }
      ],
      assets: [{ name: 'mreyes', type: 'Cloud account', description: 'Maria Reyes, Purchasing (approves supplier payments)' }],
      content: '10:41 CST  New-InboxRule  Mailbox: mreyes@kestrelmfg.example\n  Name:        "."\n  Conditions:  SubjectOrBodyContainsWords "invoice", "payment", "bank", "wire"\n  Actions:     MoveToFolder "RSS Subscriptions"; MarkAsRead True;\n               ForwardTo ap.kestrel@mailbox-secure.example\n  Client IP:   203.0.113.161   Client: Outlook on the web' },
    { id: 1115, uuid: '6F4A0D19-8B2E-4C75-A0D3-C9E1F7B5A246', title: 'Unfamiliar sign-in properties', severity: 'Medium', source: 'Entra ID Protection', sourceRef: 'aad-risk-20270114-1636', sourceTime: '2027-01-14T16:36:00Z', created: '2027-01-14T16:52:30Z', tags: ['identity'],
      description: 'User: mreyes@kestrelmfg.example\nSign-in: 10:36 CST from 203.0.113.161 (hosting provider), browser Firefox on Linux, app Exchange Online (Outlook on the web)\nAuthentication: "MFA requirement satisfied by claim in the token" (no MFA prompt in this sign-in)\nRisk detection: unfamiliar sign-in properties (IP, ASN, browser and operating system never seen for this user), offline detection\nUsual properties for this user: 203.0.113.5 (Kestrel office) and 198.51.100.24 (home ISP), Edge on Windows',
      iocs: [
        { type: 'ip-src', value: '203.0.113.161', description: 'Sign-in source (hosting provider)', tlp: 'amber' },
        { type: 'user-agent', value: 'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0', description: 'Sign-in browser', tlp: 'amber' },
        { type: 'account', value: 'mreyes@kestrelmfg.example', description: 'Signed-in user', tlp: 'amber' }
      ],
      assets: [{ name: 'mreyes', type: 'Cloud account', description: 'Maria Reyes, Purchasing' }],
      content: { userPrincipalName: 'mreyes@kestrelmfg.example', createdDateTime: '2027-01-14T16:36:00Z', ipAddress: '203.0.113.161', clientAppUsed: 'Browser', appDisplayName: 'Office 365 Exchange Online', deviceDetail: { operatingSystem: 'Linux', browser: 'Firefox 121.0', isCompliant: false }, authenticationRequirement: 'multiFactorAuthentication', authenticationDetails: [{ authenticationMethod: 'Previously satisfied', authenticationStepResultDetail: 'MFA requirement satisfied by claim in the token' }], riskEventTypes: ['unfamiliarFeatures'], riskLevelAggregated: 'medium', detectionTimingType: 'offline' } },
    { id: 1111, uuid: '3C9D6E28-A0F7-4B51-8E2C-D4B7A9F0E163', title: 'Unapproved USB storage device: write blocked', severity: 'Medium', source: 'Endpoint device control', sourceRef: 'KST-1111', sourceTime: '2027-01-14T17:18:44Z', created: '2027-01-14T17:20:00Z', tags: ['device-control'],
      description: 'User: bcole (Finance, budget analyst)\nHost: KST-FIN-WS-009\nAsset criticality: High (finance workstation)\n11:18:44 CST  USB mass storage connected (64 GB, serial 4C530001230816108045)\nPolicy: removable storage is read-only for Finance (writes blocked)\n11:18:50 CST  Write blocked: C:\\Users\\bcole\\Documents\\Budget_2027_draft.xlsx -> E:\\\n11:19:30 CST  Device removed\n\nEnrichment\n- Manager call: bcole\'s manager, reached by phone, says bcole wanted to work on the budget at home and did not know USB writes were blocked.\n- History: no files were written to the device. No other removable media events for bcole in 90 days.',
      iocs: [],
      assets: [{ name: 'KST-FIN-WS-009', type: 'Windows - Computer', description: 'bcole workstation' }, { name: 'bcole', type: 'Windows Account - AD', description: 'Finance, budget analyst' }],
      content: '11:18:44  USB mass storage connected (64 GB, serial 4C530001230816108045)\nPolicy:    Removable storage is read-only for Finance (writes blocked)\n11:18:50  Write blocked: C:\\Users\\bcole\\Documents\\Budget_2027_draft.xlsx -> E:\\\n11:19:30  Device removed' },
    { id: 1112, uuid: 'B7E1A4F0-5C38-4D92-B6F1-0A3E8C2D9754', title: 'Repeated requests to WordPress login page', severity: 'Medium', source: 'Web server logs (KST-WEB-01 via SIEM)', sourceRef: 'KST-1112', sourceTime: '2027-01-14T18:51:07Z', created: '2027-01-14T19:05:00Z', tags: ['web'],
      description: 'Target: KST-WEB-01 (nginx on Ubuntu, customer portal front end)\nSource: 192.0.2.213 (internet)\nAsset criticality: High (internet-facing)\n12:51:07 to 13:03:55 CST  192.0.2.213  2,410 requests\n  POST /wp-login.php -> 404 (2,180)\n  POST /xmlrpc.php -> 404 (230)\nSample (nginx access.log, UTC):\n192.0.2.213 - - [14/Jan/2027:18:51:07 +0000] "POST /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"\n\nEnrichment\n- Web server: KST-WEB-01 runs a custom portal on nginx. There is no WordPress installation; every request returned 404.\n- IP reputation: 192.0.2.213 is widely reported for automated WordPress login attacks.',
      iocs: [
        { type: 'ip-src', value: '192.0.2.213', description: 'Request source', tlp: 'green' },
        { type: 'user-agent', value: 'python-requests/2.31.0', description: 'Client user agent', tlp: 'green' }
      ],
      assets: [{ name: 'KST-WEB-01', type: 'Linux - Server', ip: '172.16.10.10', description: 'Public web server (nginx), customer portal front end' }],
      content: '192.0.2.213 - - [14/Jan/2027:18:51:07 +0000] "POST /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"\nsummary: 2,410 requests 18:51:07-19:03:55 UTC; POST /wp-login.php 404 x2180; POST /xmlrpc.php 404 x230' },
    { id: 1113, uuid: '0E6C2B85-7A4D-4F19-9D3E-B8F5A1C0D627', title: 'Interactive logon to domain controller by admin account', severity: 'Medium', source: 'Windows Security log (domain controller)', sourceRef: 'KST-1113', sourceTime: '2027-01-14T20:09:31Z', created: '2027-01-14T20:12:00Z', tags: ['windows'],
      description: 'Actor: KESTREL\\adm_jsmith (IT operations admin)\nHost: KST-DC-02\nAsset criticality: Critical (domain controller)\n14:09:31 CST  KST-DC-02  EventID 4624, logon type 10 (RemoteInteractive), KESTREL\\adm_jsmith from 10.10.40.12\n14:10:02 CST  repadmin.exe /showrepl\n14:10:40 CST  dcdiag.exe /test:replications\n\nEnrichment\n- Ticketing system: INC-4421 "AD replication warning between KST-DC-01 and KST-DC-02", opened 13:58 CST, assigned to jsmith.\n- PAM: adm_jsmith credential checked out at 14:08 CST by jsmith for INC-4421, MFA satisfied, session recorded.\n- Asset inventory: 10.10.40.12 is KST-IT-WS-002, Jordan Smith\'s admin workstation.',
      iocs: [],
      assets: [
        { name: 'KST-DC-02', type: 'Windows - DC', ip: '10.20.1.11', description: 'Domain controller' },
        { name: 'KST-IT-WS-002', type: 'Windows - Computer', ip: '10.10.40.12', description: 'Jordan Smith admin workstation' },
        { name: 'adm_jsmith', type: 'Windows Account - AD - Admin', description: 'Jordan Smith admin account' }
      ],
      content: '14:09:31  KST-DC-02  EventID 4624  Logon type 10 (RemoteInteractive)  Account: KESTREL\\adm_jsmith  Source: 10.10.40.12\n14:10:02  repadmin.exe /showrepl\n14:10:40  dcdiag.exe /test:replications' }
  ]
});
