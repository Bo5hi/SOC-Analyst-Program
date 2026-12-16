window.SOC_addTechniques([
  { id: 'T1595', name: 'T1595 Active Scanning' },
  { id: 'T1595.002', name: 'T1595.002 Active Scanning: Vulnerability Scanning' },
  { id: 'T1046', name: 'T1046 Network Service Discovery' },
  { id: 'T1071', name: 'T1071 Application Layer Protocol' },
  { id: 'T1071.001', name: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { id: 'T1071.004', name: 'T1071.004 Application Layer Protocol: DNS' },
  { id: 'T1572', name: 'T1572 Protocol Tunneling' },
  { id: 'T1048', name: 'T1048 Exfiltration Over Alternative Protocol' },
  { id: 'T1568', name: 'T1568 Dynamic Resolution' },
  { id: 'T1568.002', name: 'T1568.002 Dynamic Resolution: Domain Generation Algorithms' },
  { id: 'T1187', name: 'T1187 Forced Authentication' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1021.002', name: 'T1021.002 Remote Services: SMB/Windows Admin Shares' },
  { id: 'T1570', name: 'T1570 Lateral Tool Transfer' }
]);

window.SOC_addAlerts([
  { id: 'w5-queue', week: 5, title: 'Network queue (Wednesday lab)', note: 'Wednesday 2027-02-10, day shift (07:00 to 17:00 CST). Ten network tickets: IDS alerts, beacon detections, DNS anomalies and SMB to unusual hosts. The ticket shows the alert; the proof is in the data behind the Investigate buttons. Sensor times are UTC, ticket times CST. Model answers are shown after each submission.' }
], [
{
  id: 'KST-5101', set: 'w5-queue', time: '2027-02-10 07:25 CST', source: 'Network IDS (Suricata, KST-NSM-01)', toolSeverity: 'High',
  title: 'Web attack signatures against the DMZ web server and core servers',
  context: [['Source', '10.20.5.40'], ['Targets', '172.16.10.10 (KST-WEB-01) and servers in 10.20.0.0/16'], ['Asset criticality', 'High (internet-facing web server, core servers)']],
  evidence: `13:10:57 UTC  sid 3001012  sev 2  VENDOR SCAN Possible SSH version probe
              10.20.5.40 -> 172.16.10.10:22
13:12:05 UTC  sid 3002003  sev 1  VENDOR WEB_SERVER Directory traversal attempt in URI
              10.20.5.40 -> 172.16.10.10:443
13:12:31 UTC  sid 3001012  sev 2  VENDOR SCAN Possible SSH version probe
              10.20.5.40 -> 10.20.2.30:22
... more alerts from the same source are still arriving`,
  pivots: [['Asset inventory', '10.20.5.40 is KST-VSCAN-01, Kestrel\'s vulnerability scanner.'], ['Change calendar', 'CHG-2268: weekly authenticated vulnerability scan by KST-VSCAN-01, Wednesdays 07:00 to 13:00 CST (13:00 to 19:00 UTC), owner jsmith.']],
  links: [
    { label: 'Search every alert from 10.20.5.40', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=alert src_ip=10.20.5.40 | stats count, dc(dest_ip) AS targets, min(timestamp) AS first, max(timestamp) AS last BY alert.signature_id, alert.signature, alert.severity', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
    { label: 'Alerts by source', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=alert | stats count BY src_ip | sort - count', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1595', 'T1595.002', 'T1046'], escalate: false },
  explain: 'The signatures are real attack patterns, but every one of the 46 alerts comes from KST-VSCAN-01, inside the CHG-2268 window, across five scanner-style signatures and five targets in 40 minutes. Benign true positive, P4, cite CHG-2268. Raise a tuning request that suppresses these five sids for source 10.20.5.40 only (one line per sid, for example suppress gen_id 1, sig_id 3002003, track by_src, ip 10.20.5.40), never for the web server as destination. Severity 1 from the ruleset did not make this urgent; the source and the change ticket decided it.'
},
{
  id: 'KST-5102', set: 'w5-queue', time: '2027-02-10 07:40 CST', source: 'SIEM correlation DR-NET-07 (Zeek conn.log)', toolSeverity: 'Medium',
  title: 'Beacon detection: Plant 1 laptop to 198.51.100.73 every 5 minutes',
  context: [['Source', '10.30.8.57 (KST-LT-0388, Plant 1 planning laptop)'], ['Destination', '198.51.100.73:443'], ['Rule', 'DR-NET-07 (new, first run): 100 or more connections in 24 hours from one host to one external IP at a regular interval']],
  evidence: `Window: 2027-02-09 00:00 to 24:00 UTC (KST-NSM-01 Zeek conn.log)
10.30.8.57 -> 198.51.100.73:443   290 connections
Connections in every hour of the day, including 00:00 to 06:00 CST
Other Kestrel hosts contacting 198.51.100.73: none`,
  pivots: [['EDR', 'KST-LT-0388 has the EDR agent installed. No detection on the host in 7 days.'], ['Approved services list', 'No entry for 198.51.100.73.']],
  links: [
    { label: 'Server name and certificate (ssl.log)', tool: 'search', q: 'index=network sourcetype=zeek:ssl source=w05-d2-ssl.log id.resp_h=198.51.100.73 | stats count BY server_name, version, validation_status', datasets: ['w05-d2-ssl'], earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' },
    { label: 'Connections per hour (conn.log)', tool: 'search', q: 'index=network sourcetype=zeek:conn source=w05-d2-conn.log id.orig_h=10.30.8.57 id.resp_h=198.51.100.73 | timechart span=1h count BY conn_state', datasets: ['w05-d2-conn'], earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' },
    { label: 'Who resolved the name (dns.log)', tool: 'search', q: 'index=network sourcetype=zeek:dns source=w05-d2-dns.log query="*metricsvault*" | stats count BY id.orig_h, query', datasets: ['w05-d2-dns'], earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1071.001', 'T1071'], escalate: true },
  explain: 'This is Tuesday\'s hunt finding, now raised by the production rule. A 5-minute check-in with about 10% jitter, two payload sizes, an S0 outage at the same interval, TLS 1.2 to sync.metricsvault.test with a self-signed certificate, and no other Kestrel host resolving the name: command and control over HTTPS (T1071.001). Confirmed malware on a standard laptop is P2: escalate, recommend isolating KST-LT-0388 through EDR, blocking the IP and domain, and asking the endpoint team to look at the three large responses (tasking) by time. A clean EDR console does not clear a host that the network shows beaconing.'
},
{
  id: 'KST-5103', set: 'w5-queue', time: '2027-02-10 07:41 CST', source: 'SIEM correlation DR-NET-07 (Zeek conn.log)', toolSeverity: 'Medium',
  title: 'Beacon detection: 12 Plant 1 laptops to 198.51.100.90 every 30 minutes',
  context: [['Sources', '12 Plant 1 laptops (10.30.0.0/16)'], ['Destination', '198.51.100.90:443'], ['Rule', 'DR-NET-07 (new, first run)']],
  evidence: `Window: 2027-02-09 00:00 to 24:00 UTC (KST-NSM-01 Zeek conn.log)
12 sources x 48 connections -> 198.51.100.90:443
Median interval per source: 1,799 to 1,801 s
orig_bytes per connection: varies between about 1 KB and 28 KB`,
  pivots: [['Approved services list', 'ingest.edr-vendor.example: EDR agent telemetry (contracted EDR provider).'], ['EDR console', 'All 12 laptops report healthy agents checking in.']],
  links: [
    { label: 'Server name per source (ssl.log)', tool: 'search', q: 'index=network sourcetype=zeek:ssl source=w05-d2-ssl.log id.resp_h=198.51.100.90 | stats count, dc(id.orig_h) AS hosts, values(version) AS version BY server_name', datasets: ['w05-d2-ssl'], earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' },
    { label: 'Upload sizes per source (conn.log)', tool: 'search', q: 'index=network sourcetype=zeek:conn source=w05-d2-conn.log id.resp_h=198.51.100.90 | stats count, min(orig_bytes), max(orig_bytes) BY id.orig_h', datasets: ['w05-d2-conn'], earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.001', 'T1071'], escalate: false },
  explain: 'The regular check-ins really happen, so the rule fired correctly, but they are the authorized EDR agent heartbeat: every Plant 1 laptop does it, ssl.log shows ingest.edr-vendor.example (on the approved list) on all 576 connections, and the upload size varies with telemetry volume. Benign true positive, P4. Ask detection engineering to allowlist this destination and server name for DR-NET-07, and nothing broader: never allowlist by source host, or a real beacon from the same laptop would be hidden.'
},
{
  id: 'KST-5104', set: 'w5-queue', time: '2027-02-10 08:13 CST', source: 'Network IDS (Suricata, KST-NSM-01)', toolSeverity: 'High',
  title: 'SMB2 write of executable file to administrative share on OT jump host',
  context: [['Source', '10.10.40.12 (KST-IT-WS-002, Jordan Smith\'s admin workstation)'], ['Target', '10.50.0.5 (KST-OT-JMP-01, OT jump host)'], ['Asset criticality', 'Critical (gateway to the plant OT network)']],
  evidence: `14:12:40 UTC  sid 3005211  sev 1  VENDOR POLICY SMB2 write of executable file to administrative share
              10.10.40.12:50912 -> 10.50.0.5:445
Share: \\\\10.50.0.5\\C$
File:  Temp\\HMI-Tools\\hmi-runtime-patch-4.2.1.exe`,
  pivots: [['Change calendar', 'CHG-2302: "Install HMI runtime patch 4.2.1 on KST-OT-JMP-01 and KST-OT-JMP-02", approved by the Plant OT manager, 08:00 to 10:00 CST today, owner jsmith. Method: copy from KST-IT-WS-002 to C$ with adm_jsmith, install over RDP. Package SHA-256 6d1e4c09b7a35f28e9c0d4a1b6f7832c5e0a9d17f4b3c2e8a6d5f0b9c1e7a342.'], ['PAM', 'adm_jsmith checked out by jsmith at 08:05 CST for CHG-2302, MFA satisfied.']],
  links: [
    { label: 'Open the alert PCAP (SMB)', tool: 'packets', scenario: 'w05-queue', filter: 'smb2' },
    { label: 'Show the NTLM authentication', tool: 'packets', scenario: 'w05-queue', filter: 'ntlmssp.auth.username' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1021.002', 'T1021', 'T1570'], escalate: false },
  explain: 'Copying an executable to an admin share is how attackers move tools (T1570) over SMB admin shares (T1021.002), and the target is critical, so check every detail before closing. The packets show NTLM user KESTREL\\adm_jsmith from KST-IT-WS-002, a tree connect to C$, one create and write of hmi-runtime-patch-4.2.1.exe, and no svcctl calls. Export Objects, SMB gives a SHA-256 that matches CHG-2302 exactly, inside the change window. Benign true positive, P4, cite CHG-2302 and the hash. A different hash, account, source host or a remote service creation would make this a P1 escalation.'
},
{
  id: 'KST-5105', set: 'w5-queue', time: '2027-02-10 09:22 CST', source: 'Network IDS (Suricata, KST-NSM-01)', toolSeverity: 'High',
  title: 'Loader check-in GET to /gate.php from HR desktop',
  context: [['Source', '10.10.50.23 (KST-HR-WS-004, HR desktop)'], ['Destination', '192.0.2.120:80 (update.pumpdocs-cdn.test)'], ['Asset criticality', 'Standard (HR data)']],
  evidence: `15:21:51 UTC  sid 3004417 rev 2  sev 1  VENDOR MALWARE Loader check-in GET to /gate.php
flow_id 3195598144211489   10.10.50.23 -> 192.0.2.120:80
GET /gate.php?id=7f3a91c2&v=2.4   Host: update.pumpdocs-cdn.test
User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)
Response: 200, 412 bytes`,
  pivots: [['Asset inventory', 'KST-HR-WS-004 runs Windows 11 with Edge. No approved software uses an Internet Explorer 8 User-Agent.'], ['EDR', 'No detection on the host.']],
  links: [
    { label: 'Everything in this flow (flow_id)', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json flow_id=3195598144211489 | table timestamp, event_type, src_ip, dest_ip, http.url, http.status, flow.bytes_toserver, flow.bytes_toclient, flow.alerted', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
    { label: 'All HTTP to this host name', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=http http.hostname=update.pumpdocs-cdn.test | table timestamp, src_ip, http.http_method, http.url, http.http_user_agent, http.status', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1071.001', 'T1071'], escalate: true },
  explain: 'A specific malware rule, a fake IE 8 User-Agent on a Windows 11 desktop, a 200 response, and the flow event shows the session completed (1,876 bytes up, alerted true). The http events show the same host POSTing to /gate.php about every 15 minutes afterwards, none of which alerted. Command and control over HTTP (T1071.001), confirmed malware on a standard host: P2, escalate, recommend isolating KST-HR-WS-004 and blocking 192.0.2.120 and the domain. Check whether any other host talks to the same server (see KST-5109).'
},
{
  id: 'KST-5106', set: 'w5-queue', time: '2027-02-10 09:48 CST', source: 'Network IDS (Suricata local rule)', toolSeverity: 'Medium',
  title: 'DNS query with long base32-like label (KST LOCAL 1000201)',
  context: [['Source', '10.10.50.11 (KST-HR-WS-002, HR desktop)'], ['Resolver', '10.20.1.11 (KST-DC-02)'], ['Rule', 'sid 1000201: dns.query matches /^[a-z2-7]{40,}\\./, limit 1 alert per source per 300 s']],
  evidence: `15:47:02 UTC  sid 1000201  sev 2  KST LOCAL DNS query with long base32-like label
15:52:03 UTC  sid 1000201  sev 2  (same source, next 300 s window)
Sample query:
jr5ytwaufv3umce4yf7fygiwx5w7kfrrejhdq4qdlqmyno7w3rep.s256.rep.edr-vendor.example  A`,
  pivots: [['Approved services list', 'edr-vendor.example: contracted EDR provider (agent telemetry and cloud lookups).'], ['Service desk', 'REQ-5710: HR asked IT to let the payroll team install the payroll client update from downloads.payroll-suite.example (approved vendor) today.']],
  links: [
    { label: 'Open the alert PCAP (DNS)', tool: 'packets', scenario: 'w05-queue', filter: 'dns && ip.addr == 10.10.50.11' },
    { label: 'What the host did just before', tool: 'packets', scenario: 'w05-queue', filter: 'ip.addr == 10.10.50.11 && (dns || tls.handshake.type == 1)' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.004', 'T1071', 'T1572'], escalate: false },
  explain: 'The rule describes a DNS query with a long base32-like label, and that really happened: the packets show 14 A queries (not TXT) in about eight minutes, each a 52-character base32 label (a SHA-256 in base32) under s256.rep.edr-vendor.example, every answer 127.0.0.2 (a reputation verdict), starting seconds after a TLS download from the approved payroll vendor. It is the authorized EDR agent checking the reputation of newly installed files, so the rule fired correctly on expected activity: benign true positive, P4, the same call as the EDR heartbeat in KST-5103. It is not a false positive, because the matched queries were real and really were long base32 labels; nothing was misparsed or misattributed. Request a narrow tuning change that excludes names ending in .rep.edr-vendor.example from sid 1000201, and nothing broader. Compare KST-5107: same rule, very different traffic.'
},
{
  id: 'KST-5107', set: 'w5-queue', time: '2027-02-10 10:07 CST', source: 'Network IDS (Suricata local rule)', toolSeverity: 'Medium',
  title: 'DNS query with long base32-like label (KST LOCAL 1000201)',
  context: [['Source', '10.10.40.37 (KST-IT-WS-011, IT workstation used for server administration)'], ['Resolver', '10.20.1.10 (KST-DC-01)'], ['Rule', 'sid 1000201: limit 1 alert per source per 300 s']],
  evidence: `16:06:54 UTC  sid 1000201  sev 2  KST LOCAL DNS query with long base32-like label
16:11:54 UTC  sid 1000201  sev 2  (same source, next 300 s window)
Sample query:
lhebmimmwt5zpjunserwz2vckxdztcfnytc5u4l3qindhjtbayomrdrhv.gj6.t.qx-relay.test  TXT`,
  pivots: [['Approved services list', 'No entry for qx-relay.test.'], ['Change calendar', 'No change involves KST-IT-WS-011 today.']],
  links: [
    { label: 'DNS from 10.10.40.37 by record type', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=dns dns.type=query src_ip=10.10.40.37 | stats count, min(timestamp) AS first, max(timestamp) AS last BY dns.rrtype', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
    { label: 'Parent domains and label length', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=dns dns.type=query src_ip=10.10.40.37 | rex field=dns.rrname "^(?<label>[^.]+)\\.[^.]+\\.(?<parent>.+)$" | eval len=len(label) | stats count, dc(dns.rrname) AS unique, avg(len) AS avg_label BY parent', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1071.004', 'T1071', 'T1572', 'T1048'], escalate: true },
  explain: 'Two alerts hide 118 TXT queries in under seven minutes, each a unique 48 to 62 character base32 label under t.qx-relay.test, a domain no approved service uses. That is DNS tunneling (T1071.004, T1572), and data may be leaving through Kestrel\'s own resolvers (T1048). An IT workstation with server access makes it worse. True positive, P2, escalate: recommend isolating KST-IT-WS-011, sinkholing qx-relay.test on the internal resolvers, and hunting for the domain on every other host. Note in the ticket that the threshold made the alert count (2) understate the activity (118).'
},
{
  id: 'KST-5108', set: 'w5-queue', time: '2027-02-10 10:39 CST', source: 'Network IDS (Suricata, KST-NSM-01)', toolSeverity: 'Medium',
  title: 'Outbound SMB session attempt to an internet address',
  context: [['Source', '10.10.20.52 (KST-FIN-WS-012, Finance desktop, user tnguyen)'], ['Destination', '198.51.100.187, TCP 445 and 139'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `16:38:12 UTC  sid 3005302  sev 2  VENDOR POLICY Outbound SMB or NetBIOS session attempt to external network
              10.10.20.52:51022 -> 198.51.100.187:445
16:38:47 UTC  sid 3005302  sev 2  (repeat)  10.10.20.52:51031 -> 198.51.100.187:445`,
  pivots: [['Email gateway', 'At 16:36 UTC tnguyen opened "Statement_Feb.html", attached to a message from ar@supply-statements.example (first-time sender, delivered). The page loads an image from file://198.51.100.187/s/logo.png. Three other Finance users received the same message and have not opened it.'], ['Perimeter firewall', 'Default-deny rule drops outbound TCP 139 and 445.']],
  links: [
    { label: 'Open the alert PCAP (outbound SMB)', tool: 'packets', scenario: 'w05-queue', filter: 'ip.addr == 198.51.100.187' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1187'], escalate: false },
  explain: 'A file:// link to an internet host makes Windows try SMB to it, and if the session were set up the host would send the user\'s NTLM challenge-response, which the attacker can crack or relay: Forced Authentication (T1187). The attempt is real and malicious, so true positive. The packets show only SYNs and retransmissions on 445 and 139, never a SYN-ACK: the firewall dropped them and no NTLM left the building. No compromise, so P3 under the Kestrel standard. Purge the message from all four mailboxes, block the sender domain and 198.51.100.187, and note that a SYN-ACK followed by an NTLMSSP_AUTH would have meant a password reset and a P2.'
},
{
  id: 'KST-5109', set: 'w5-queue', time: '2027-02-10 11:05 CST', source: 'SIEM correlation DR-WEB-02 (Suricata http events)', toolSeverity: 'Low',
  title: 'Rare domain contacted by a second host: update.pumpdocs-cdn.test',
  context: [['Source', '10.10.50.29 (KST-HR-WS-007, HR desktop)'], ['Domain', 'update.pumpdocs-cdn.test (192.0.2.120), first seen at Kestrel today'], ['Rule', 'DR-WEB-02: domain first seen in the last 7 days, contacted by more than one host']],
  evidence: `17:00:14 UTC  10.10.50.29 -> 192.0.2.120:80  POST /gate.php   status 200
Host: update.pumpdocs-cdn.test
User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)
No IDS alert fired for this request.`,
  pivots: [['Open tickets', 'KST-5105 (loader check-in from KST-HR-WS-004 to the same server) is open.'], ['EDR', 'No detection on KST-HR-WS-007.']],
  links: [
    { label: 'Requests to /gate.php by host and method', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=http http.url="*/gate.php*" | stats count, min(timestamp) AS first BY src_ip, http.hostname, http.http_method, http.http_user_agent', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
    { label: 'Alerts for these hosts', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=alert src_ip IN (10.10.50.23, 10.10.50.29) | table timestamp, src_ip, alert.signature', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1071.001', 'T1071'], escalate: true },
  explain: 'Same server, same /gate.php, same fake IE 8 User-Agent as KST-5105, POSTing every 15 minutes: a second infected HR desktop. The vendor rule only matches the GET check-in, so this host never raised an IDS alert, and a Low rare-domain ticket was the only signal. True positive, P2, escalate and link it to KST-5105 so Tier 2 contains both desktops together. This is the gap today\'s local rule should close.'
},
{
  id: 'KST-5110', set: 'w5-queue', time: '2027-02-10 12:03 CST', source: 'SIEM correlation DR-DNS-03 (Suricata dns events)', toolSeverity: 'Medium',
  title: 'Burst of NXDOMAIN responses from one host',
  context: [['Source', '10.10.20.44 (KST-FIN-WS-016, Finance)'], ['Rule', 'DR-DNS-03: 50 or more NXDOMAIN answers to one host in 5 minutes'], ['Asset criticality', 'High (finance workstation)']],
  evidence: `18:02:14 to 18:03:14 UTC  10.10.20.44  57 queries, 57 NXDOMAIN
Sample names:  lwjd2iwtnhn.test   clh0sxhacjw.test   vktbbbdv3lsw.example
TLDs: .test and .example`,
  pivots: [['Change calendar', 'No change involves KST-FIN-WS-016.'], ['DNS baseline', 'The host averages 2 NXDOMAIN answers per day.']],
  links: [
    { label: 'DNS answers to 10.10.20.44 after 18:02 UTC', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=dns dns.type=answer dest_ip=10.10.20.44 earliest="02/10/2027:18:02:00" latest="02/10/2027:18:05:00" | stats count BY dns.rcode', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
    { label: 'Flows from 10.10.20.44', tool: 'search', q: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=flow src_ip=10.10.20.44 | table timestamp, dest_ip, dest_port, app_proto, flow.bytes_toserver, flow.bytes_toclient', datasets: ['w05-d3-eve'], earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1568.002', 'T1568'], escalate: true },
  explain: 'Fifty-seven random-looking names across two TLDs in one minute, all NXDOMAIN, then one name (kzv7qtrnwbx4mf.test) resolves to 203.0.113.22 and the host opens a TLS session to it within a second: a domain generation algorithm finding the domain its operator registered (T1568.002). True positive, P2, escalate. Block and hunt for 203.0.113.22 as well as the name, because tomorrow the DGA will use a different domain.'
}
]);

window.SOC_WEEKS.push({
  n: 5,
  status: 'ready',
  title: 'Network traffic analysis',
  goal: 'Find the infected host and its command-and-control channel in a day of packet and flow data.',
  objectives: ['1.2', '1.3'],
  tools: ['Kestrel Packet Analyzer', 'Kestrel Search', 'Kestrel Terminal (zeek-cut)', 'SOC Console'],
  deliverable: 'Network investigation report',
  days: [
    {
      n: 1,
      title: 'Wireshark for investigators',
      summary: 'Display filters, statistics, stream following and Export Objects on four captures in the Kestrel Packet Analyzer.',
      learn: { html: `
<p>Endpoint logs tell you what a process did. Network data tells you who talked to whom, when, for how long, and how much moved. When an attacker deletes logs, disables the EDR agent, or works from a device that has no agent at all (a printer, a plant HMI, a personal phone on guest Wi-Fi), the network is often the only witness left. This week you learn to read that witness at three levels of detail: full packets (Wireshark and tshark), connection logs (Zeek and NetFlow), and IDS alerts (Suricata).</p>

<h4>Where Kestrel's packets come from</h4>
<p>Kestrel runs one network security monitoring sensor, <strong>KST-NSM-01</strong> (10.20.3.20). It receives a copy of traffic in two ways:</p>
<ul>
<li><strong>Network TAP</strong> on the internet edge link. A TAP (test access point) is a passive device that copies every frame on a cable. It does not drop packets under load.</li>
<li><strong>SPAN port</strong> (port mirroring) on the core switch. The switch copies selected traffic to the sensor's port. SPAN is cheap and flexible, but the switch may drop mirrored frames when busy, so a SPAN capture can have gaps.</li>
</ul>
<p>The sensor runs Zeek and Suricata all the time. It also keeps a rolling full packet capture (PCAP) that holds about three days before old files are overwritten. That retention window matters: if you need the packets for an incident, request them early, before they roll off. Zeek logs are kept far longer because they are small.</p>
<table>
<tr><th>Data</th><th>Size</th><th>Kept at Kestrel</th><th>Answers</th></tr>
<tr><td>Full PCAP</td><td>Very large</td><td>About 3 days</td><td>Exactly what was sent, byte for byte</td></tr>
<tr><td>Zeek logs</td><td>Small (roughly 1-2% of PCAP)</td><td>180 days</td><td>Who, when, how long, how much, plus protocol details</td></tr>
<tr><td>NetFlow / IPFIX</td><td>Very small</td><td>1 year</td><td>Who talked to whom and how much, no content</td></tr>
<tr><td>Suricata alerts</td><td>Small</td><td>1 year in Splunk</td><td>Which traffic matched a known-bad pattern</td></tr>
</table>

<h4>TCP in one page</h4>
<p>Most of what you investigate rides on TCP. TCP is connection-oriented: before any data moves, the two sides agree to talk with the <strong>three-way handshake</strong>.</p>
<ol>
<li>Client sends <strong>SYN</strong> (synchronize) with its starting sequence number.</li>
<li>Server answers <strong>SYN, ACK</strong> if the port is open.</li>
<li>Client sends <strong>ACK</strong>. The connection is established and data can flow.</li>
</ol>
<p>A normal close is a <strong>FIN</strong> from each side, each acknowledged. An abrupt close is a <strong>RST</strong> (reset). The six classic flags:</p>
<table>
<tr><th>Flag</th><th>Meaning</th><th>Why an analyst cares</th></tr>
<tr><td>SYN</td><td>Open a connection</td><td>Many SYNs to many ports or hosts with few completed handshakes is a scan.</td></tr>
<tr><td>ACK</td><td>Acknowledge received data</td><td>Set on almost every packet after the first SYN.</td></tr>
<tr><td>FIN</td><td>Graceful close</td><td>FIN without a prior handshake is a FIN scan.</td></tr>
<tr><td>RST</td><td>Abort the connection</td><td>A closed port answers SYN with RST, ACK. A scanner may send RST to tear down a half-open probe.</td></tr>
<tr><td>PSH</td><td>Push data to the application now</td><td>Common on interactive and request/response traffic.</td></tr>
<tr><td>URG</td><td>Urgent pointer is valid</td><td>Rare in normal traffic. FIN, PSH and URG together is the Xmas scan.</td></tr>
</table>
<p><strong>Reading a port scan.</strong> In a TCP SYN scan (Nmap <code>-sS</code>, also called a half-open scan), the scanner sends SYN. An open port answers SYN, ACK, and the scanner immediately sends RST instead of completing the handshake. A closed port answers RST, ACK. A port behind a firewall that drops traffic answers nothing. So you can read the result of someone else's scan straight from the packets:</p>
<table>
<tr><th>Probe</th><th>Reply</th><th>Port state</th></tr>
<tr><td>SYN</td><td>SYN, ACK (then scanner sends RST)</td><td>Open</td></tr>
<tr><td>SYN</td><td>RST, ACK</td><td>Closed</td></tr>
<tr><td>SYN</td><td>Nothing, or ICMP unreachable</td><td>Filtered</td></tr>
</table>
<p>A <strong>connect scan</strong> (<code>-sT</code>) completes the full handshake on open ports, so it is noisier and shows up as completed connections in logs. Other tell-tale signs of a scanner: a fixed source port across many probes, a tiny TCP window such as 1024, and probes arriving a fraction of a millisecond apart.</p>
<div class="callout"><strong>Exam tip:</strong> Expect a question that shows SYN, SYN-ACK, RST and asks what happened. The answer is a half-open (SYN) scan that found an open port. SYN followed by RST, ACK is a closed port. No reply at all is a filtered port.</div>

<h4>Capture filters versus display filters</h4>
<p>Wireshark has two filter languages, and confusing them is the most common beginner mistake.</p>
<table>
<tr><th></th><th>Capture filter</th><th>Display filter</th></tr>
<tr><td>When it applies</td><td>While capturing. Packets that do not match are never saved.</td><td>After capture. Hides packets from view; nothing is lost.</td></tr>
<tr><td>Syntax</td><td>BPF (Berkeley Packet Filter), the same language tcpdump uses</td><td>Wireshark field names</td></tr>
<tr><td>Example</td><td><code>host 10.10.30.47 and port 445</code></td><td><code>ip.addr == 10.10.30.47 &amp;&amp; tcp.port == 445</code></td></tr>
<tr><td>Where you type it</td><td>Capture options, or <code>tshark -f</code></td><td>The filter bar, or <code>tshark -Y</code></td></tr>
</table>
<p>Investigators almost always work with display filters on a capture someone else saved. Use a capture filter only when you are capturing live and need to keep the file small, and accept that anything you filtered out is gone.</p>
<p><strong>Capture filter (BPF) examples:</strong></p>
<pre class="data">host 10.20.2.20                     traffic to or from the file server
net 10.10.30.0/24                   anything involving the engineering subnet
tcp port 445                        SMB only
udp port 53                         DNS only
tcp port 443 and not host 10.20.3.15
src host 10.10.30.47 and dst port 80</pre>
<p><strong>Display filter examples you will use every week:</strong></p>
<table>
<tr><th>Goal</th><th>Display filter</th></tr>
<tr><td>Everything to or from one host</td><td><code>ip.addr == 10.10.30.47</code></td></tr>
<tr><td>A whole subnet</td><td><code>ip.addr == 10.20.0.0/16</code></td></tr>
<tr><td>Exclude a host</td><td><code>!(ip.addr == 10.20.3.15)</code></td></tr>
<tr><td>Connection attempts only (scan hunting)</td><td><code>tcp.flags.syn == 1 &amp;&amp; tcp.flags.ack == 0</code></td></tr>
<tr><td>Open-port replies</td><td><code>tcp.flags.syn == 1 &amp;&amp; tcp.flags.ack == 1</code></td></tr>
<tr><td>Resets</td><td><code>tcp.flags.reset == 1</code></td></tr>
<tr><td>Web requests</td><td><code>http.request</code></td></tr>
<tr><td>POSTs to PHP pages</td><td><code>http.request.method == "POST" &amp;&amp; http.request.uri contains ".php"</code></td></tr>
<tr><td>Script-based downloads</td><td><code>http.user_agent contains "PowerShell"</code></td></tr>
<tr><td>DNS lookups for a name</td><td><code>dns.qry.name contains "pulse"</code></td></tr>
<tr><td>Failed DNS lookups (NXDOMAIN)</td><td><code>dns.flags.rcode == 3</code></td></tr>
<tr><td>TLS Client Hellos</td><td><code>tls.handshake.type == 1</code></td></tr>
<tr><td>TLS to a given server name</td><td><code>tls.handshake.extensions_server_name == "api.pulse-telemetry.test"</code></td></tr>
<tr><td>Cleartext FTP logins</td><td><code>ftp.request.command == "USER" || ftp.request.command == "PASS"</code></td></tr>
<tr><td>SMB2 file opens and creates</td><td><code>smb2.cmd == 5</code></td></tr>
<tr><td>One conversation</td><td><code>tcp.stream eq 4</code></td></tr>
<tr><td>Hide noise</td><td><code>!(arp || dns || icmp)</code></td></tr>
</table>
<div class="callout"><strong>Analyst tip:</strong> To exclude a host, write <code>!(ip.addr == x)</code>. Older Wireshark versions treated <code>ip.addr != x</code> as "either address is not x", which matches almost every packet. Newer versions changed the meaning, so the negated form is the one that works the same everywhere.</div>

<h4>Statistics: see the shape before you read packets</h4>
<p>A 2 GB capture holds millions of packets. Do not scroll. Open the <strong>Statistics</strong> menu first and let it tell you where to look.</p>
<ul>
<li><strong>Protocol Hierarchy</strong> shows every protocol in the capture as a tree with frame and byte counts. Look for things that should not be there: cleartext FTP or Telnet, IRC, SMB leaving the building, large amounts of DNS, or a "data" entry (Wireshark could not identify the protocol, often a custom or encrypted channel on an odd port).</li>
<li><strong>Conversations</strong> lists every pair of endpoints (Ethernet, IPv4, TCP, UDP tabs) with packets, bytes in each direction, start time and duration. Sort by bytes to find large transfers. Sort by duration to find long-lived sessions. Thousands of two- or three-packet conversations from one source is a scan.</li>
<li><strong>Endpoints</strong> lists every address with total packets and bytes. It is the quickest top-talker list.</li>
<li><strong>I/O Graphs</strong> plot traffic over time. A flat line of small spikes at an exact interval is a beacon.</li>
<li><strong>HTTP &gt; Requests</strong> and <strong>DNS</strong> statistics give one-screen summaries of hostnames and queries.</li>
</ul>
<p>In tshark's conversation output (<code>-z conv,tcp</code>), each row is "address A &lt;-&gt; address B". The <code>-&gt;</code> columns count frames and bytes sent from A to B, the <code>&lt;-</code> columns count B to A, then totals, relative start (seconds from the first packet in the file) and duration. In the GUI, the same data appears as Packets A to B, Bytes A to B, Packets B to A and Bytes B to A.</p>

<h4>Following a stream</h4>
<p>Right-click a packet and choose <strong>Follow &gt; TCP Stream</strong> (or HTTP, TLS, UDP). Wireshark reassembles the whole conversation into readable text, client data in one color and server data in another, and applies the filter <code>tcp.stream eq N</code>. This is how you read a cleartext session the way the application saw it: the full HTTP request with every header, an FTP login, an SMTP transaction, or a reverse shell typed in clear text.</p>
<p>Follow HTTP Stream also decompresses gzip and de-chunks the body, which Follow TCP Stream does not. Follow TLS Stream shows plaintext only if you load the session keys (for example from a browser's SSLKEYLOGFILE in a lab).</p>

<h4>Export Objects: getting the file out</h4>
<p><strong>File &gt; Export Objects</strong> rebuilds files that crossed the wire in DICOM, FTP-DATA, HTTP, IMF (email), SMB and TFTP. The dialog lists packet number, hostname, content type, size and filename. Save the object, then treat it as live malware:</p>
<ol>
<li>Hash it (<code>sha256sum</code> or <code>Get-FileHash</code>) and search the hash in your threat intelligence.</li>
<li>Check its real type by its first bytes, its <strong>magic number</strong>, not by its name. <code>MZ</code> is a Windows executable (PE), <code>PK</code> is a ZIP container (also Office documents), <code>%PDF</code> is a PDF, <code>\\x7fELF</code> is a Linux executable. The <code>file</code> command does this check for you.</li>
<li>Never double-click it. Detonation belongs in a sandbox (week 7).</li>
</ol>
<p>A name and a Content-Type header are whatever the server chose to send. A file called <code>Invoice.pdf</code> served as <code>application/pdf</code> whose body starts with <code>MZ</code> is an executable in disguise, and that mismatch is itself a strong indicator.</p>

<h4>DNS, HTTP and TLS through an investigator's eyes</h4>
<p><strong>DNS</strong> turns names into addresses. Each query has a transaction ID, a name and a type (A for IPv4, AAAA for IPv6, CNAME for an alias, MX for mail, TXT for free text). Each response has a response code: NOERROR, or NXDOMAIN when the name does not exist. Before almost every malicious connection there is a DNS lookup, so DNS tells you the attacker's domain even when the connection is encrypted. Warning signs: very long or random-looking names, bursts of NXDOMAIN, many TXT queries, and lookups that go straight to an outside resolver instead of Kestrel's domain controllers. Day 3 covers DNS tunneling and DGAs in depth.</p>
<p><strong>HTTP</strong> in cleartext still shows up for software updates, certificate revocation checks and a surprising amount of malware. Read the request line (method and URI), Host, User-Agent and Content-Type. A User-Agent is self-reported and easy to fake, but it still gives clues: <code>WindowsPowerShell/5.1</code>, <code>curl/8.5.0</code>, <code>python-requests</code> or <code>Microsoft BITS</code> on a user laptop means a script or service made the request, not the user's browser. Outdated strings such as <code>MSIE 8.0</code> on a Windows 11 fleet are common in malware.</p>
<p><strong>TLS</strong> encrypts the content but not everything. In the Client Hello, the client still sends in clear text:</p>
<ul>
<li><strong>SNI</strong> (Server Name Indication): the hostname the client wants. Wireshark field <code>tls.handshake.extensions_server_name</code>. SNI is your best clue to where encrypted traffic is going. Encrypted Client Hello (ECH) can hide it, so its absence on traffic to an unknown IP is worth a note.</li>
<li>The list of TLS versions, cipher suites, extensions and curves the client supports. These form a fingerprint of the client software.</li>
</ul>
<p>In TLS 1.2 the server's certificate is also visible, so you can see self-signed certificates, odd issuers and brand-new certificates. In TLS 1.3 the certificate is encrypted, so network tools see only the Client Hello, the Server Hello and the SNI.</p>

<h4>JA3 and JA4 client fingerprints</h4>
<p><strong>JA3</strong> builds a string from five Client Hello fields (TLS version, cipher suites, extensions, elliptic curves and point formats) and takes its MD5 hash. The same malware build tends to produce the same JA3 no matter which server it contacts, so a JA3 from threat intelligence can catch a new C2 domain. <strong>JA3S</strong> does the same for the Server Hello. Limits: many unrelated programs share a JA3, and modern browsers randomize the order of extensions, which changes the hash from one connection to the next.</p>
<p><strong>JA4</strong>, from the JA4+ suite, fixes much of that. It sorts the lists before hashing and starts with a readable prefix. In <code>t13d1516h2_8daaf6152771_02713d6af862</code>:</p>
<table>
<tr><th>Part</th><th>Meaning</th></tr>
<tr><td><code>t</code></td><td>TCP (q would be QUIC)</td></tr>
<tr><td><code>13</code></td><td>TLS 1.3</td></tr>
<tr><td><code>d</code></td><td>An SNI domain was sent (i means no SNI, connecting by IP)</td></tr>
<tr><td><code>15</code> and <code>16</code></td><td>Number of cipher suites and number of extensions</td></tr>
<tr><td><code>h2</code></td><td>First ALPN value (HTTP/2)</td></tr>
<tr><td>Second and third sections</td><td>Truncated SHA-256 hashes of the sorted cipher list and of the sorted extensions plus signature algorithms</td></tr>
</table>
<p>Wireshark 4.2 and later display both (<code>tls.handshake.ja3</code> and <code>tls.handshake.ja4</code>). Zeek and Suricata can log them too. Treat a fingerprint match as a strong pivot, not as proof: confirm it with the destination, timing and host evidence.</p>

<h4>tshark: Wireshark without the window</h4>
<p><strong>tshark</strong> is Wireshark's command-line version. It reads the same files, uses the same display filters (<code>-Y</code>) and capture filters (<code>-f</code>), and prints text you can sort, count and paste into a ticket. On a sensor with no desktop, it is the tool you have.</p>
<pre class="data">tshark -r edge.pcapng -q -z io,phs                       protocol hierarchy
tshark -r edge.pcapng -q -z conv,tcp                     TCP conversations
tshark -r edge.pcapng -q -z endpoints,ip                 top talkers
tshark -r edge.pcapng -Y "http.request" -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -e http.user_agent
tshark -r edge.pcapng -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -20
tshark -r edge.pcapng -Y "tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja4
tshark -r edge.pcapng -q -z follow,tcp,ascii,7           print TCP stream 7 as text
tshark -r edge.pcapng -q --export-objects http,./objects carve HTTP files
tshark -i ens224 -f "tcp port 445" -w smb-only.pcapng    live capture with a BPF filter</pre>
<p><code>-T fields</code> with one <code>-e</code> per field prints one line per packet, tab-separated, ready for <code>sort | uniq -c</code>. Add <code>-E separator=,</code> and <code>-E header=y</code> for CSV.</p>

<h4>NetworkMiner</h4>
<p><strong>NetworkMiner</strong> is a free network forensic tool that parses a PCAP and presents it by host instead of by packet: an inventory of hosts with operating system guesses, and tabs for extracted files, images, credentials seen in clear text, DNS and sessions. It is a fast first look at an unfamiliar capture and a good way to collect every file and cleartext credential in one pass. Wireshark remains the tool for precise, packet-level proof.</p>

<h4>An investigator's order of work for any PCAP</h4>
<ol>
<li>Note the capture's start time, end time and time zone (Statistics &gt; Capture File Properties). Write them in your ticket.</li>
<li>Protocol Hierarchy: what is in here, and what is unexpected?</li>
<li>Conversations and Endpoints: who are the top talkers, the biggest transfers, the longest sessions, the many-tiny-connection sources?</li>
<li>Display filter down to the suspect host and the suspect time window.</li>
<li>Read DNS, HTTP request lines and TLS SNI for that host to learn where it went.</li>
<li>Follow the streams that matter and export any file that crossed the wire. Hash it.</li>
<li>Record frame numbers for every piece of evidence so another analyst can find it in seconds.</li>
</ol>
<div class="callout"><strong>Exam tip:</strong> CySA+ likes to test which tool fits which job. Full content and file carving: Wireshark or NetworkMiner on a PCAP. Long-term "who talked to whom": NetFlow or Zeek conn.log. Known-bad pattern matching: an IDS such as Suricata or Snort. If a question asks how to see what was inside a cleartext session, the answer is follow the stream.</div>
` },
      lab: {
        title: 'Four captures in the Kestrel Packet Analyzer',
        intro: `<p>Monday 2027-02-08. Tier 2 lead Marcus Chen pulled four short captures from sensor KST-NSM-01 during the day and merged them into one file. Open it in the Kestrel Packet Analyzer and work it the way the lesson describes: properties and statistics first, then display filters, streams and objects. Every answer below comes from the packets. Capture times are UTC (CST is UTC-6).</p>
<p>The analyzer does not compute JA4, so the intel entry below also gives the server address the partner saw. FTP is decoded as FTP (the control channel) and FTP-DATA (the data connection): read the login with Follow TCP Stream or the filter ftp.request.command.</p>`,
        tools: [{ id: 'packets', scenario: 'w05-monday', label: 'Open the Monday capture in the Packet Analyzer' }],
        steps: [
          { text: 'Open the capture. Read Statistics, Capture File Properties, then Statistics, Conversations, IPv4. Write down the four pulls: start time, internal host, outside or target host.', min: 6 },
          { text: 'Pull 1: filter tcp.flags.syn == 1 && tcp.flags.ack == 0, then the SYN, ACK replies from 10.20.2.30. Open one probe in the details pane and read the window size and source port. Answer tasks 1 and 2.', min: 7 },
          { text: 'Pull 2: filter http.request, right-click the GET and Follow, HTTP Stream. Then open File, Export Objects, HTTP and view the object. Answer tasks 3, 4 and 5.', min: 9 },
          { text: 'Pull 3: filter tls.handshake.type == 1 and apply the server name as a column. Find the Client Hellos to the intel address, then open the matching Server Hello and read the certificate. Answer tasks 6 and 7.', min: 8 },
          { text: 'Pull 4: filter tcp.port == 21 and Follow, TCP Stream. Then find the data connection the PASV reply points to and read its byte count in Statistics, Conversations, TCP. Answer tasks 8, 9 and 10.', min: 9 },
          { text: 'Open Statistics, Protocol Hierarchy and explain to yourself every line, including the FTP and FTP-DATA lines (cleartext credentials and a file leaving the plant).', min: 3 },
          { text: 'Mark (Ctrl+M) the key frame of each pull and write one line per pull for your notes: what happened, the frame numbers, and whether it needs escalation under the Kestrel rules from week 1.', min: 8 }
        ],
        data: `<p><strong>Kestrel threat intelligence entry TI-2027-0141</strong></p>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Indicator type</td><td>JA4 TLS client fingerprint, with the server address where a partner saw it</td></tr>
<tr><td>Value</td><td><code>t12d210700_76e208dd3e22_b10138d10196</code>, server 192.0.2.45</td></tr>
<tr><td>Context</td><td>TLS client used by a commodity loader seen at two other manufacturers in January 2027. Not seen in any Kestrel-approved software.</td></tr>
</table>
<p><strong>Kestrel addresses in these captures</strong></p>
<table>
<tr><th>IP</th><th>Host</th></tr>
<tr><td>10.40.12.33</td><td>KST-LT-0733 (Plant 2, Rolla)</td></tr>
<tr><td>10.20.2.30</td><td>KST-SQL-01</td></tr>
<tr><td>10.10.20.31</td><td>KST-FIN-WS-009 (Finance)</td></tr>
<tr><td>10.20.1.10</td><td>KST-DC-01 (DNS)</td></tr>
<tr><td>10.10.40.15, .22, .31, .48</td><td>KST-IT-WS-004, -005, -010, -009 (IT department)</td></tr>
<tr><td>10.30.4.18</td><td>KST-ENG-WS-031 (Plant 1, Sedalia, line 3 engineering)</td></tr>
</table>`,
        tasks: [
          { q: 'Pull 1: what is the IP address of the scanning host?', accept: ['10.40.12.33', 'kst-lt-0733'], hint: 'Filter tcp.flags.syn == 1 && tcp.flags.ack == 0, or sort Statistics, Endpoints by packets.', explain: '10.40.12.33 (KST-LT-0733, a Plant 2 laptop) sent SYN probes from one fixed source port, 58312, to 20 ports on 10.20.2.30 within a few milliseconds, each with a 1024-byte window and only the MSS option. That is an automated half-open scan, not a user.' },
          { q: 'Pull 1: how many ports on 10.20.2.30 were open?', accept: ['5', 'five'], hint: 'Filter ip.src == 10.20.2.30 && tcp.flags.syn == 1 && tcp.flags.ack == 1 and read the Displayed count.', explain: 'Five ports answered SYN, ACK (frames 13, 20, 24, 31 and 37): 445, 3389, 139, 1433 and 135. Each time the scanner answered with RST instead of ACK, which is the half-open pattern. The other 15 ports answered RST, ACK (closed).' },
          { q: 'Pull 2: what file name does Export Objects, HTTP show for the downloaded object?', accept: ['invoice_8841.pdf'], hint: 'File, Export Objects, HTTP.', explain: 'The object is Invoice_8841.pdf, named from the URI /files/Invoice_8841.pdf and served as application/pdf. Both the name and the Content-Type are chosen by the server, so neither proves what the file is.' },
          { q: 'Pull 2: what are the first two characters of the object (its magic number)?', accept: ['mz'], hint: 'View the object in Export Objects, or read the start of the body in Follow HTTP Stream.', explain: 'The body starts with MZ, followed by This program cannot be run in DOS mode. MZ is the magic number of a Windows PE executable; a real PDF starts with %PDF. Export Objects shows the same verdict next to the SHA-256.' },
          { q: 'Pull 2: according to the User-Agent, which program made the download request?', accept: ['powershell', 'windowspowershell', 'windows powershell', 'windowspowershell/5.1', 'windowspowershell/5.1.22621.4111', 'powershell 5.1'], hint: 'Read http.user_agent in the GET request (frame details or the followed stream).', explain: 'The User-Agent ends in WindowsPowerShell/5.1.22621.4111, the default for Invoke-WebRequest. A script, not the user\'s browser, pulled an executable disguised as a PDF onto a finance workstation. That is an escalation.' },
          { q: 'Pull 3: which server name (SNI) did the client send in its Client Hellos to 192.0.2.45?', accept: ['cdn.pixel-stats.test'], hint: 'Filter ip.dst == 192.0.2.45 && tls.handshake.type == 1 and read tls.handshake.extensions_server_name.', explain: 'cdn.pixel-stats.test. The Server Hello from 192.0.2.45 uses TLS 1.2, so the certificate is visible: it is self-signed for the same name and was issued two days before the capture. Brand-new self-signed certificates are rare for real services.' },
          { q: 'Pull 3: how many Client Hellos carry exactly that server name?', accept: ['3', 'three'], hint: 'Use == with the full name, then compare with contains "pixel-stat".', explain: 'Three (frames 611, 1028 and 1319), all from 10.10.40.15 (KST-IT-WS-004). A contains filter on "pixel-stat" finds a fourth, cdn.pixel-stat.test from 10.10.40.22 to a different address with a normal browser TLS 1.3 handshake. Match indicators exactly, or a look-alike name will pull an innocent host into your ticket.' },
          { q: 'Pull 4: which account name was sent in clear text to the FTP server?', accept: ['plant1_xfer'], hint: 'Filter tcp.port == 21 and Follow, TCP Stream.', explain: 'USER plant1_xfer, followed by the password in the PASS command, both readable by anyone on the path. Cleartext credentials to an outside host are a policy violation even when the transfer itself is authorized.' },
          { q: 'Pull 4: what is the name of the file uploaded to the FTP server?', accept: ['line3_plc_backup.zip'], hint: 'STOR uploads; RETR downloads. Or File, Export Objects, FTP-DATA.', explain: 'STOR line3_plc_backup.zip uploads a file to 198.51.100.150. A PLC backup leaving the plant over cleartext FTP needs a ticket: confirm with the plant whether this vendor transfer is approved and move it to an encrypted method.' },
          { q: 'Pull 4: how many bytes did the client send on the FTP data connection?', accept: ['48213', '48,213', '48213 bytes', '48,213 bytes'], hint: 'The PASV reply gives the port (256 x 156 + 186). Statistics, Conversations, TCP, Seq bytes A to B; the SIZE reply in the control stream agrees.', explain: '48,213 bytes on TCP port 40122 (tcp.stream 50), in 34 full-size or final segments. The client\'s SIZE command after the upload got 213 48213 back, so the file arrived complete. Conversations also shows larger frame byte counts, because those include Ethernet, IP and TCP headers.' }
        ]
      },
      check: { questions: [
        { q: "An analyst sees a host send SYN to port 3389 on a server, receive SYN, ACK, and immediately send RST. What does this MOST likely show?", options: ['A failed RDP login rejected by the server\'s account policy', 'A closed port answering a connection attempt', 'A half-open SYN scan that found port 3389 open', 'A firewall dropping the connection'], answer: 2, explain: "SYN, ACK means the port is open. A scanner using a SYN (half-open) scan answers it with RST instead of completing the handshake. A closed port would have answered RST, ACK." },
        { q: "An analyst has a 4 GB PCAP from yesterday and wants to see only SMB traffic involving 10.20.2.20. What should the analyst use?", options: ['A display filter: ip.addr == 10.20.2.20 && tcp.port == 445', 'A capture filter: host 10.20.2.20 and port 445', 'Export Objects > SMB, then hash each file listed for 10.20.2.20', 'Statistics > Protocol Hierarchy'], answer: 0, explain: "The capture already exists, so a display filter is the right tool. Capture filters only apply while recording. Export Objects would carve files but not show the traffic." },
        { q: "Which display filter shows only TCP connection attempts, the first packet of each handshake?", options: ['tcp.flags.syn == 1 && tcp.flags.ack == 1', 'tcp.flags.reset == 1', 'tcp.port == 0', 'tcp.flags.syn == 1 && tcp.flags.ack == 0'], answer: 3, explain: "The first packet of a handshake has SYN set and ACK clear. SYN with ACK is the server reply." },
        { q: "A file exported from an HTTP session is named Report.pdf and was served as application/pdf. Its first bytes are MZ. What should the analyst conclude?", options: ['It is a PDF whose header was altered by a proxy in transit', 'It is a Windows executable disguised as a PDF', 'It is a ZIP archive', 'The export failed and the file is corrupted'], answer: 1, explain: "MZ is the magic number of a Windows PE executable. The file name and Content-Type come from the server and can be anything. The mismatch is a strong indicator of malicious delivery." },
        { q: "Traffic to an unknown IP on port 443 uses TLS 1.3. Which item can the analyst still read from the network without decryption?", options: ['The SNI in the Client Hello', 'The server certificate and its issuer', 'The HTTP request URI', 'The response body'], answer: 0, explain: "The Client Hello, including SNI, is sent in clear text. In TLS 1.3 the certificate is encrypted, and the HTTP content is always inside the encrypted channel." },
        { q: "An analyst wants a quick list of the hosts that sent and received the most bytes in a large capture. Which Wireshark feature is BEST?", options: ['Follow TCP Stream', 'Export Objects', 'Statistics > Endpoints', 'Analyze > Expert Information'], answer: 2, explain: "Endpoints lists every address with packet and byte totals, sortable. Conversations is the right choice for pairs, Endpoints for individual top talkers." },
        { q: "Threat intelligence provides a JA4 fingerprint. What does a match in the analyst's TLS logs show?", options: ['The destination server is confirmed malicious, so its IP can be blocked without more checks', 'The TLS client software on the host builds its Client Hello the same way as the reported malware', 'The sensor decrypted the session with the fingerprint and can read its content', 'The server presented the same self-signed certificate the malware family uses'], answer: 1, explain: "JA4 fingerprints the client's Client Hello. A match says the client software looks like the reported tool. It is a strong pivot that still needs confirmation, because unrelated software can share a fingerprint." },
        { q: "A SOC analyst on a headless Linux sensor needs to print every HTTP request's host and URI from a PCAP. Which command does this?", options: ['tcpdump -nn -w cap.pcapng "tcp port 80 and host 10.20.3.15"', 'tshark -i eth0 -f "http.request" -T fields -e http.host -e http.request.uri', 'zeek-cut -d host uri < cap.pcapng | sort | uniq -c | sort -rn', 'tshark -r cap.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri'], answer: 3, explain: "tshark -r reads the file, -Y applies a display filter, and -T fields with -e prints the chosen fields. The tshark -i option with -f \"http.request\" wrongly uses a display-filter field as a capture filter. zeek-cut works on Zeek logs, not PCAPs." },
        { q: "During triage, an analyst needs to read the full cleartext conversation of a suspicious FTP session, including commands and responses. What is the FASTEST way?", options: ['Statistics > Conversations, TCP tab sorted by bytes', 'File > Export Objects > FTP-DATA on the data connection', 'Statistics > I/O Graphs filtered to port 21', 'Follow TCP Stream on the control connection'], answer: 3, explain: "Follow TCP Stream reassembles the control channel so every command and reply is readable in order. Conversations gives counts, not content, and Export Objects FTP-DATA carves the transferred file but not the commands." },
        { q: "Kestrel's sensor keeps full PCAP for about 3 days and Zeek logs for 180 days. An incident from 5 weeks ago is reported today. Which data can the analyst use to see which hosts the attacker contacted?", options: ['Zeek conn.log and dns.log', 'Full PCAP from the sensor', 'The Wireshark display filter history', 'Nothing; the data has rolled off'], answer: 0, explain: "The PCAP has been overwritten, but Zeek logs are kept for 180 days and record every connection and DNS query. That is why metadata retention is longer than packet retention." }
      ] },
      submit: { prompt: 'Write analyst notes for the four captures, as you would paste them into a ticket. For each capture give: what happened in one sentence, the evidence with frame numbers, your disposition (true positive, benign true positive, or needs more information), and the next action. End with which capture you would escalate first and why.', minWords: 250, rubric: ['Each capture has a clear one-sentence finding backed by specific evidence (frame numbers, IPs, values)', 'Dispositions are justified, including the cleartext FTP policy issue and the disguised executable', 'Next actions are concrete (isolate, hash lookup, contact plant, request PCAP)', 'Escalation priority is argued from impact, not just from which looks scariest'] }
    },
    {
      n: 2,
      title: 'Zeek, flows and beaconing',
      summary: 'Hunt 24 hours of Zeek logs for a beacon with zeek-cut pipelines on the sensor and SPL in Kestrel Search.',
      learn: { html: `
<p>Packets are perfect evidence and terrible for hunting. A day of Kestrel's internet traffic is hundreds of gigabytes; nobody scrolls through that. Instead, the SOC works mostly from <strong>network metadata</strong>: one summary line per connection, DNS query, web request or file. Zeek produces the richest metadata, NetFlow the cheapest. Today you learn both, then use them to find the most important pattern in network threat hunting: the <strong>beacon</strong>.</p>

<h4>What Zeek is</h4>
<p><strong>Zeek</strong> (formerly Bro) is an open-source network security monitor. It watches a copy of traffic, parses each protocol it recognizes, and writes structured logs, one log file per protocol. It does not block anything and, unlike Suricata, it is not mainly a signature engine. It answers "what happened on the network" in a form you can search for months. It also has its own scripting language, and its scripts can raise <strong>notices</strong>, Zeek's version of an alert.</p>
<p>On KST-NSM-01, Zeek writes its current logs to a spool directory and rotates them every hour into a dated archive folder, compressed with gzip, such as <code>2027-02-09/conn.00:00:00-01:00:00.log.gz</code>. The logs are also forwarded to Splunk. By default Zeek writes tab-separated values (TSV) with a header that names every field and its type. It can write JSON instead, which is what most SIEMs ingest.</p>
<pre class="data">#separator \\x09
#set_separator  ,
#empty_field    (empty)
#unset_field    -
#path   conn
#fields ts  uid  id.orig_h  id.orig_p  id.resp_h  id.resp_p  proto  service  duration  orig_bytes  resp_bytes  conn_state ...
#types  time  string  addr  port  addr  port  enum  string  interval  count  count  string ...</pre>
<p>A dash (<code>-</code>) means the field was not set. <code>(empty)</code> means a set or list with nothing in it. Timestamps are Unix epoch seconds in UTC, with microseconds.</p>

<h4>The uid: one key across every log</h4>
<p>Every connection gets a unique <strong>uid</strong>, such as <code>C9JpfWdQ3LeafQc460</code>. The same uid appears in conn.log and in every protocol log for that connection: dns.log, http.log, ssl.log, smb_files.log and so on. Files get their own id, the <strong>fuid</strong>, which links files.log to the http.log or smb_files.log entry that carried the file. The core Zeek skill is the pivot: find something odd in one log, copy its uid, and search every other log for it.</p>

<h4>conn.log field by field</h4>
<table>
<tr><th>Field</th><th>Meaning</th><th>What to watch for</th></tr>
<tr><td><code>ts</code></td><td>Time the first packet was seen (epoch, UTC)</td><td>Activity at 03:00 local from a user laptop</td></tr>
<tr><td><code>uid</code></td><td>Connection id used across all logs</td><td>Your pivot key</td></tr>
<tr><td><code>id.orig_h</code> / <code>id.orig_p</code></td><td>Originator (the side that started the connection) IP and port</td><td>Originator is who connected, not who is internal. An inbound attack has an outside originator.</td></tr>
<tr><td><code>id.resp_h</code> / <code>id.resp_p</code></td><td>Responder IP and port</td><td>Unusual destination ports, internal hosts on 445 from a workstation</td></tr>
<tr><td><code>proto</code></td><td>Transport: tcp, udp or icmp</td><td>ICMP with large payloads</td></tr>
<tr><td><code>service</code></td><td>Application protocol Zeek identified (ssl, http, dns, smb...)</td><td>A protocol on the wrong port, or <code>-</code> on a busy connection to port 443 (not real TLS)</td></tr>
<tr><td><code>duration</code></td><td>Seconds from first to last packet</td><td>Very long sessions to unknown hosts</td></tr>
<tr><td><code>orig_bytes</code> / <code>resp_bytes</code></td><td>Payload bytes sent by each side (headers not included)</td><td>Upload far larger than download from a workstation or server: possible exfiltration</td></tr>
<tr><td><code>conn_state</code></td><td>How the connection started and ended (table below)</td><td>Many S0 or REJ: scanning or a dead C2 server</td></tr>
<tr><td><code>local_orig</code> / <code>local_resp</code></td><td>T if that side is inside Kestrel's configured local networks</td><td>Fast way to split inbound, outbound and internal</td></tr>
<tr><td><code>missed_bytes</code></td><td>Bytes Zeek did not see (packet loss)</td><td>Nonzero values mean the byte counts are incomplete</td></tr>
<tr><td><code>history</code></td><td>Letters for each event in the connection</td><td>See below</td></tr>
<tr><td><code>orig_pkts</code>, <code>resp_pkts</code>, <code>*_ip_bytes</code></td><td>Packet counts and bytes including IP headers</td><td>Packet counts help when payload bytes are 0</td></tr>
</table>

<h4>conn_state values</h4>
<table>
<tr><th>Value</th><th>Meaning</th><th>Typical cause</th></tr>
<tr><td>S0</td><td>Connection attempt seen, no reply</td><td>Host down, firewall drop, dead C2 server, scan of an empty address</td></tr>
<tr><td>S1</td><td>Established, not yet closed</td><td>Still open when the log rotated</td></tr>
<tr><td>SF</td><td>Normal establishment and termination</td><td>Most normal traffic</td></tr>
<tr><td>REJ</td><td>Connection attempt rejected (RST)</td><td>Closed port; scans produce many</td></tr>
<tr><td>S2 / S3</td><td>Established, then only the originator (S2) or responder (S3) tried to close</td><td>Half-closed sessions</td></tr>
<tr><td>RSTO / RSTR</td><td>Established, then the originator (RSTO) or responder (RSTR) sent a reset</td><td>Port checks that connect and abort; applications that reset instead of closing</td></tr>
<tr><td>RSTOS0</td><td>Originator sent SYN then RST, no SYN-ACK seen</td><td>Some scanners</td></tr>
<tr><td>SH</td><td>Originator sent SYN then FIN, no SYN-ACK seen</td><td>Odd or crafted traffic</td></tr>
<tr><td>OTH</td><td>No SYN seen, just midstream traffic</td><td>Connection started before capture, or asymmetric routing</td></tr>
</table>
<p>The <strong>history</strong> field records events in order. Uppercase letters are from the originator, lowercase from the responder: S or s for SYN, H or h for SYN-ACK, A or a for ACK, D or d for data, F or f for FIN, R or r for reset. <code>ShADadFf</code> is a normal connection. <code>S</code> alone is an unanswered attempt. <code>Sr</code> is a SYN answered by a reset. <code>ShAR</code> is a completed handshake that the client immediately reset.</p>

<h4>The other Zeek logs you will use</h4>
<table>
<tr><th>Log</th><th>Key fields</th><th>Typical question</th></tr>
<tr><td>dns.log</td><td>query, qtype_name, rcode_name, answers, TTLs</td><td>Which host looked up this domain, and what IP came back?</td></tr>
<tr><td>http.log</td><td>method, host, uri, user_agent, status_code, resp_mime_types, resp_fuids</td><td>What URL was requested, by what client, and was a file returned?</td></tr>
<tr><td>ssl.log</td><td>version, server_name (SNI), established, validation_status, cert_chain_fps; ja3 if the JA3 package is loaded</td><td>Where did this encrypted connection go, and was the certificate trusted?</td></tr>
<tr><td>x509.log</td><td>certificate subject, issuer, validity dates</td><td>Is this certificate self-signed or brand new?</td></tr>
<tr><td>files.log</td><td>fuid, source, mime_type, filename, total_bytes, md5, sha1, sha256</td><td>What file crossed the wire, what type is it really, and what is its hash?</td></tr>
<tr><td>notice.log</td><td>note, msg, sub, src, dst</td><td>What did Zeek's own scripts flag? For example <code>SSL::Invalid_Server_Cert</code></td></tr>
<tr><td>weird.log</td><td>name, addl</td><td>Protocol violations and oddities</td></tr>
<tr><td>smb_mapping.log, smb_files.log</td><td>share path, file name, action</td><td>Who connected to which share and wrote which file?</td></tr>
<tr><td>dce_rpc.log</td><td>endpoint, operation</td><td>Was a remote service created (svcctl CreateServiceW)?</td></tr>
<tr><td>ntlm.log, kerberos.log</td><td>username, hostname, domain, success</td><td>Which account authenticated over the network?</td></tr>
<tr><td>ssh.log, rdp.log</td><td>auth_success, client, cookie</td><td>Remote access from where, and did it succeed?</td></tr>
</table>
<p>files.log <code>mime_type</code> comes from Zeek looking at the file's content, not from the server's Content-Type header. That makes it a better witness than the URL: a download named <code>.dat</code> or <code>.pdf</code> that files.log types as <code>application/x-dosexec</code> is a Windows executable.</p>

<h4>Working with Zeek logs</h4>
<p>On the sensor, <code>zeek-cut</code> picks fields by name from TSV logs, so you never count columns. <code>-d</code> converts epoch times to readable dates.</p>
<pre class="data">zeek-cut -d ts id.orig_h id.resp_h id.resp_p service duration orig_bytes resp_bytes conn_state &lt; conn.log | head
zeek-cut id.orig_h id.resp_h &lt; conn.log | sort | uniq -c | sort -rn | head -20        top talker pairs
zeek-cut id.orig_h id.resp_h conn_state &lt; conn.log | awk '$3 == "S0"' | sort | uniq -c | sort -rn
zeek-cut id.orig_h id.resp_h orig_bytes &lt; conn.log | sort -k3 -rn | head                biggest uploads
zeek-cut query &lt; dns.log | sort | uniq -c | sort -rn | head -50
grep C9JpfWdQ3LeafQc460 *.log                                                         pivot on a uid</pre>
<p>For JSON logs, <code>jq</code> does the same job, for example <code>jq -r 'select(.conn_state=="S0") | .["id.resp_h"]' conn.json | sort | uniq -c</code>. In Splunk, the same questions become <code>stats count by id.orig_h, id.resp_h</code> searches over the Zeek index. The sourcetype name depends on which add-on ingests the logs, so check yours before you write saved searches.</p>
<p><strong>In this course</strong> you do both. Kestrel Terminal gives you a shell on KST-NSM-01 with the real text tools, so the one-liners above run as written. Kestrel Search has the same logs under <code>index=network</code>, one sourcetype per log (<code>zeek:conn</code>, <code>zeek:dns</code>, <code>zeek:ssl</code> and so on), with the Zeek field names unchanged, so <code>id.orig_h</code> in the shell is <code>id.orig_h</code> in SPL. Two SPL patterns do most beacon work: <code>stats count by id.orig_h, id.resp_h</code> to find busy pairs, and <code>sort 0 _time | streamstats current=f last(_time) AS prev | eval gap=_time-prev | stats median(gap)</code> to measure the interval for one pair.</p>

<h4>NetFlow and IPFIX</h4>
<p>A <strong>flow</strong> is a summary of packets that share the same key, classically the 5-tuple: source IP, destination IP, source port, destination port and protocol, usually with the input interface and type of service. Routers, switches and firewalls (the <strong>exporters</strong>) keep counters for each flow and send a <strong>flow record</strong> to a <strong>collector</strong> when the flow ends or times out. A record holds start and end time, packet and byte counts and, for TCP, the flags seen during the flow.</p>
<table>
<tr><th>Format</th><th>Notes</th></tr>
<tr><td>NetFlow v5</td><td>Cisco, fixed format, IPv4 only, one record per direction</td></tr>
<tr><td>NetFlow v9</td><td>Template-based, so exporters can choose fields; supports IPv6</td></tr>
<tr><td>IPFIX</td><td>IETF standard built on v9 (sometimes called v10). Supports bidirectional records and vendor fields.</td></tr>
<tr><td>sFlow</td><td>Not a flow cache: samples 1 in N packets and exports them. Good for volume trends, poor for single-connection forensics.</td></tr>
<tr><td>Cloud flow logs</td><td>AWS VPC Flow Logs and similar give flow-style records for cloud networks.</td></tr>
</table>
<p>Flow data has no payload and no application detail: no URL, no SNI, no file names. It is cheap to keep for a year, and it is collected from devices you already own, including sites where you have no sensor. That makes it the fallback for Plant 2 and the tool for questions such as "did any host talk to this IP in the last six months?" Two cautions: long connections are cut into several records by the exporter's active timeout (often a few minutes), and sampled flow (1 in 100 packets, for example) undercounts small connections and can miss a beacon entirely.</p>
<pre class="data">$ nfdump -R /data/flows/2027/02/09 -s srcip/bytes -n 5          top 5 sources by bytes
$ nfdump -R /data/flows/2027/01/26 'dst host 203.0.113.41'
Date first seen          Duration Proto      Src IP Addr:Port          Dst IP Addr:Port   Packets    Bytes Flows
2027-01-26 09:00:12.118     0.512 TCP       10.30.11.45:51302  -&gt;  203.0.113.41:443          5     1876     1
2027-01-26 09:15:40.207     0.498 TCP       10.30.11.45:51388  -&gt;  203.0.113.41:443          5     1876     1</pre>
<p>Each line is one direction of one flow. The byte count includes IP and TCP headers, so it is larger than Zeek's payload-only <code>orig_bytes</code> for the same connection.</p>

<h4>Beaconing</h4>
<div class="lesson-video" data-video="w05d2-beaconing"></div>
<p>Most malware does not hold a connection open. It sleeps, wakes up, connects to its command-and-control (C2) server to ask "anything for me?", gets an answer, and sleeps again. That repeating check-in is a <strong>beacon</strong>. Beacons are one of the most reliable network signs of compromise because the implant must call home to be useful, and it must do so over and over, all day and all night, whether or not the user is at the keyboard.</p>
<p>What makes a beacon stand out:</p>
<ul>
<li><strong>Interval regularity.</strong> The time between connections clusters around one value: every 60 seconds, every 5 minutes, every hour. People do not browse on a timer.</li>
<li><strong>Jitter.</strong> Many C2 frameworks add random variation to the sleep time so the interval is not exact. A 300-second sleep with 10% jitter produces gaps between roughly 270 and 330 seconds. Jitter widens the spread but the center stays put, so a beacon with jitter still forms a tight cluster around its sleep value.</li>
<li><strong>Data size consistency.</strong> A check-in with no new task sends and receives almost the same number of bytes every time. An occasional much larger response means the operator sent a command or a file (tasking). Larger uploads after a tasking response can be command output or stolen data.</li>
<li><strong>Persistence over time.</strong> Connections continue overnight and through lunch. Count connections per hour: a user's browsing follows the shift; a beacon is flat.</li>
<li><strong>Few destinations.</strong> One internal host, one external IP or domain, one port, often a domain nobody else at Kestrel resolves.</li>
</ul>
<p>Other C2 shapes to know: <strong>long connections</strong> (one session held open for hours, used by some remote-access tools), <strong>DNS beaconing</strong> (check-ins carried in DNS queries, covered tomorrow), and <strong>low and slow</strong> beacons with intervals of many hours, which only show up when you analyze days or weeks of logs.</p>

<h4>Finding a beacon by hand</h4>
<ol>
<li>Group conn.log by source and destination pair. Keep pairs with many connections (dozens or more in a day).</li>
<li>For a candidate pair, sort its connections by <code>ts</code> and compute the gap between each connection and the one before it.</li>
<li>Find the <strong>median</strong> gap. Use the median, not the average: one long outage would drag the average.</li>
<li>Measure the spread: the <strong>median absolute deviation</strong> (MAD) is the median of how far each gap is from the median gap. Small MAD compared to the median means regular.</li>
<li>Look at <code>orig_bytes</code> and <code>resp_bytes</code>. Find the most common value (the mode) and how many connections have it.</li>
<li>Check the hours: are there connections in every hour of the day?</li>
<li>Pivot on a few uids into ssl.log or http.log and dns.log to get the server name, certificate status and User-Agent.</li>
</ol>
<p>Worked example from an earlier hunt (not today's data): the first five connections from 10.30.11.45 to 203.0.113.41 start at 09:00:12, 09:15:40, 09:29:58, 09:45:21 and 10:00:03 UTC. The gaps are 928, 858, 923 and 882 seconds. Four gaps are not enough to judge, so you repeat this for the whole day: across all 95 gaps the median is about 900 seconds and every gap falls between 810 and 990 seconds. That is a 15-minute sleep with about 10% jitter.</p>

<h4>Benign beacons</h4>
<p>Plenty of legitimate software beacons: EDR and antivirus agents, Windows Update and other update checks, NTP time sync, monitoring agents, mail and chat clients polling for new messages. You separate them from malware with context:</p>
<table>
<tr><th>Question</th><th>Usually benign</th><th>Suspicious</th></tr>
<tr><td>How many internal hosts do it?</td><td>Every managed host (fleet software)</td><td>One or two hosts</td></tr>
<tr><td>Who owns the destination?</td><td>A vendor on the approved software list</td><td>Unknown, newly registered or only one customer</td></tr>
<tr><td>Data sizes</td><td>Vary with telemetry volume</td><td>Nearly identical each time</td></tr>
<tr><td>TLS details</td><td>Valid certificate, known client fingerprint</td><td>Self-signed certificate, rare JA3 or JA4</td></tr>
</table>
<p>When you confirm a benign beacon, document it and add it to an allowlist so the next hunt starts cleaner.</p>

<h4>RITA</h4>
<p><strong>RITA</strong> (Real Intelligence Threat Analytics, from Active Countermeasures) is an open-source tool that imports Zeek logs and scores every source and destination pair for beacon-like behavior. It also reports long connections, DNS names with unusually many subdomains (a tunneling sign) and matches against threat-intelligence feeds. Older versions used <code>rita import</code> followed by <code>rita show-beacons</code>; version 5 imports with <code>rita import --database &lt;name&gt; --logs &lt;zeek log folder&gt;</code> and shows results in a terminal view with <code>rita view &lt;name&gt;</code>.</p>
<p>RITA's beacon score runs from 0 to 1 and combines components like these:</p>
<ul>
<li><strong>Interval skew:</strong> are the gaps symmetric around the middle? RITA uses Bowley (quartile) skewness, which ignores outliers. A score near 1 means symmetric.</li>
<li><strong>Interval dispersion:</strong> the median absolute deviation of the gaps. Small dispersion means regular.</li>
<li><strong>Connection count:</strong> more connections across the observation window means more confidence.</li>
<li><strong>Data size skew and dispersion:</strong> the same two measures applied to bytes per connection, plus a bonus for small, consistent sizes.</li>
<li>Newer versions add a histogram of connections over the day, which catches beacons that keep a schedule but use heavy jitter.</li>
</ul>
<p>Exact weights and thresholds differ between versions, so treat the score as a sorting tool. Scores above about 0.8 deserve a look; you still confirm each candidate by hand and with context. Today's lab includes a beacon report built with a simplified version of these components so you can see how a beacon and a fleet agent score differently.</p>
<div class="callout"><strong>Exam tip:</strong> If a question describes a host contacting the same external IP at regular intervals with similar small payloads, including outside business hours, the answer is beaconing to a C2 server. If the same pattern appears on every managed endpoint to a known vendor, it is an agent heartbeat.</div>
<div class="callout"><strong>Analyst tip:</strong> An outage in a beacon is evidence too. A run of S0 connections at the exact interval means the implant kept trying while the C2 server was down. It proves the timer lives on the host, not in a user's habits.</div>
` },
      lab: {
        title: '24 hours of Plant 1 traffic',
        intro: `<p>Tuesday 2027-02-09, 18:30 CST. The weekly hunt covers 24 hours (2027-02-09 00:00 to 24:00 UTC) of Zeek logs for 12 laptops at Plant 1 in Sedalia (10.30.0.0/16). conn.log holds connections that left Kestrel; dns.log holds the laptops' queries to the domain controllers; ssl.log holds the TLS details. The hunt asks one question: is any of these hosts beaconing?</p>
<p>Work in two tools, as a Tier 1 analyst would. First, the shell on the sensor: Kestrel Terminal opens on KST-NSM-01 with the logs in <code>~/hunt/plant1-2027-02-09</code>, and you answer tasks 1 to 5 with <code>zeek-cut</code>, <code>sort</code>, <code>uniq</code>, <code>awk</code> and <code>grep</code>. Then the SIEM: the same three logs are in Kestrel Search (<code>index=network</code>, sourcetypes <code>zeek:conn</code>, <code>zeek:dns</code>, <code>zeek:ssl</code>), where you pivot on the TLS details and measure the interval for tasks 6 to 10.</p>`,
        tools: [{ id: 'terminal', scenario: 'w05-zeek-hunt', label: 'Open a shell on KST-NSM-01 (Kestrel Terminal)' }],
        search: { datasets: ['w05-d2-conn', 'w05-d2-dns', 'w05-d2-ssl'], query: 'index=network sourcetype=zeek:conn | stats count BY id.orig_h, id.resp_h | sort - count', earliest: '02/09/2027:00:00:00', latest: '02/10/2027:00:00:00' },
        steps: [
          { text: 'Terminal: read README.txt, then the #fields and #types lines of conn.log. Print a few rows with zeek-cut -d so ts becomes a readable UTC time.', min: 5 },
          { text: 'Terminal: count connections per id.orig_h and id.resp_h pair with zeek-cut | sort | uniq -c | sort -rn. Compare the top pairs with beacon-report.txt. Answer tasks 1 and 2.', min: 6 },
          { text: 'Terminal: for the top pair, count connections by conn_state (awk on the first two columns, then uniq -c). Note when the S0 attempts happened. Answer tasks 3 and 4.', min: 7 },
          { text: 'Terminal: for the same pair, count the orig_bytes values. Answer task 5. Then grep one uid of the pair in ssl.log.', min: 6 },
          { text: 'Search: pivot from the pair into zeek:ssl and read server_name, version and validation_status. Answer tasks 6 and 7.', min: 5 },
          { text: 'Search: measure the interval with sort 0 _time | streamstats current=f last(_time) AS prev | eval gap=_time-prev | stats median(gap), min(gap), max(gap). Answer task 8.', min: 7 },
          { text: 'Search: find the large responses (resp_bytes over 10,000) and explain the 12 pairs that go to 198.51.100.90 against the approved services list. Answer tasks 9 and 10. Check zeek:dns: did any other laptop resolve the suspect name?', min: 7 },
          { text: 'Draft your hunt finding: host, destination, interval and jitter, evidence, and the benign look-alike you ruled out.', min: 5 }
        ],
        data: `<p><strong>Plant 1 laptops in this export</strong></p>
<table>
<tr><th>IP</th><th>Host</th><th>IP</th><th>Host</th></tr>
<tr><td>10.30.2.14</td><td>KST-LT-0302</td><td>10.30.6.19</td><td>KST-LT-0364</td></tr>
<tr><td>10.30.2.27</td><td>KST-LT-0315</td><td>10.30.7.22</td><td>KST-LT-0372</td></tr>
<tr><td>10.30.3.40</td><td>KST-LT-0333</td><td>10.30.8.57</td><td>KST-LT-0388</td></tr>
<tr><td>10.30.5.33</td><td>KST-LT-0347</td><td>10.30.8.61</td><td>KST-LT-0390</td></tr>
<tr><td>10.30.5.41</td><td>KST-LT-0351</td><td>10.30.9.10</td><td>KST-LT-0395</td></tr>
<tr><td>10.30.6.12</td><td>KST-LT-0360</td><td>10.30.9.24</td><td>KST-LT-0398</td></tr>
</table>
<p><strong>Kestrel approved external services (excerpt)</strong></p>
<table>
<tr><th>Domain</th><th>Purpose</th></tr>
<tr><td>mail.collab-suite.example, teams.collab-suite.example</td><td>Email and chat</td></tr>
<tr><td>login.idp-service.example</td><td>Single sign-on</td></tr>
<tr><td>updates.osvendor.example</td><td>Operating system updates</td></tr>
<tr><td>ingest.edr-vendor.example</td><td>EDR agent telemetry (contracted EDR provider)</td></tr>
<tr><td>erp-cloud.supplier-net.example</td><td>Supplier ordering portal</td></tr>
<tr><td>cdn.pumpparts-catalog.example, static.cdn-edge.example</td><td>Parts catalog and its content delivery network</td></tr>
</table>`,
        files: [
          { name: 'w05-d2-conn.log', path: 'data/labs/w05/w05-d2-conn.log', note: 'Zeek conn.log (TSV), 1,488 connections. Also in the Terminal at ~/hunt/plant1-2027-02-09/conn.log.' },
          { name: 'w05-d2-ssl.log', path: 'data/labs/w05/w05-d2-ssl.log', note: 'Zeek ssl.log (TSV). Pivot by uid or by id.resp_h.' },
          { name: 'w05-d2-dns.log', path: 'data/labs/w05/w05-d2-dns.log', note: 'Zeek dns.log (TSV), queries from the 12 laptops.' },
          { name: 'w05-d2-beacon-summary.txt', path: 'data/labs/w05/w05-d2-beacon-summary.txt', note: 'RITA-style beacon report for pairs with 20 or more connections (beacon-report.txt in the Terminal).' }
        ],
        tasks: [
          { q: 'Terminal: which Plant 1 host is beaconing? Give its IP or host name.', accept: ['10.30.8.57', 'kst-lt-0388'], hint: 'zeek-cut id.orig_h id.resp_h < conn.log | sort | uniq -c | sort -rn | head', explain: '10.30.8.57 (KST-LT-0388) has 290 connections to one external IP across all 24 hours, more than six times any other pair, and it tops the beacon report with 0.93. No other host contacts that IP.' },
          { q: 'Terminal: what external IP is the beacon destination?', accept: ['198.51.100.73', '198.51.100.73:443'], hint: 'The second column of the busiest pair.', explain: '198.51.100.73 on port 443. The next pairs, all to 198.51.100.90, have 48 connections each and score 0.62 or lower.' },
          { q: 'Terminal: how many connection attempts did the beaconing host make to that IP in the 24 hours, including failed ones?', accept: ['290'], hint: 'The uniq -c count for the pair, or grep -c with the destination IP from task 2 on conn.log.', explain: '290 attempts: 284 completed (SF) and 6 unanswered (S0). 24 hours divided by 5 minutes is 288, which matches.' },
          { q: 'Terminal: how many of those attempts have conn_state S0?', accept: ['6', 'six'], hint: 'zeek-cut id.orig_h id.resp_h conn_state < conn.log | awk \'$2 == "DEST" {print $3}\' | sort | uniq -c, with DEST replaced by the beacon destination.', explain: 'Six S0 attempts between 03:14 and 03:38 UTC. The C2 server did not answer for about half an hour, but the implant kept knocking at the same interval. That proves an automated timer on the host.' },
          { q: 'Terminal: what is the most common orig_bytes value in the beacon connections?', accept: ['1188', '1,188', '1188 bytes', '1,188 bytes'], hint: 'Print orig_bytes for the pair, then sort | uniq -c | sort -rn.', explain: '1,188 bytes appears in 235 of the 284 completed connections and 1,204 in the other 49 (the 6 S0 rows have 0). Two sizes for 284 check-ins is machine behavior; human browsing varies by orders of magnitude.' },
          { q: 'Search: what server name (SNI) does the beacon use, according to ssl.log?', accept: ['sync.metricsvault.test'], hint: 'index=network sourcetype=zeek:ssl id.resp_h=<beacon destination> | stats count BY server_name', explain: 'server_name is sync.metricsvault.test on all 284 TLS sessions. It is not on the approved services list, and zeek:dns shows only 10.30.8.57 ever resolving it.' },
          { q: 'Search: what validation_status does ssl.log record for the beacon server certificate?', accept: ['self signed certificate', 'self-signed certificate', 'self signed', 'self-signed'], hint: 'Add validation_status and version to the same stats.', explain: 'self signed certificate, on TLS 1.2. Legitimate SaaS uses certificates from a public CA; a self-signed certificate on a server that one laptop contacts every five minutes is a strong C2 indicator.' },
          { q: 'Search: to the nearest minute, what is the beacon interval?', accept: ['5', '5 minutes', '5 min', '5m', 'five', 'five minutes', '300', '300 seconds', '300s', '300 s'], hint: 'For the pair: sort 0 _time | streamstats current=f last(_time) AS prev | eval gap=_time-prev | stats median(gap)', explain: 'The median gap is about 296 seconds and every gap falls between 270 and 330 seconds: a 5-minute sleep with roughly 10% jitter.' },
          { q: 'Search: how many beacon connections have resp_bytes greater than 10,000?', accept: ['3', 'three'], hint: 'Add resp_bytes>10000 to the base search and count.', explain: 'Three responses of about 50 to 56 KB stand out against the usual 4,116 bytes. Those are likely tasking: the operator sent commands or a payload. Note their times for the endpoint team.' },
          { q: 'Search: all 12 laptops contact 198.51.100.90 about every 30 minutes. What server name does ssl.log show for it?', accept: ['ingest.edr-vendor.example'], hint: 'index=network sourcetype=zeek:ssl id.resp_h=198.51.100.90 | stats count, dc(id.orig_h) BY server_name', explain: 'ingest.edr-vendor.example, the contracted EDR provider on the approved list, on 576 sessions from all 12 laptops. Regular timing on every host, varying upload sizes and an approved vendor: this is the agent heartbeat, a benign beacon.' }
        ]
      },
      check: { questions: [
        { q: "An analyst finds a suspicious connection in conn.log and wants to know which server name the client requested over TLS. What is the BEST next step?", options: ['Search http.log for the destination port', 'Open notice.log and filter by time', 'Search ssl.log for the connection\'s uid', 'Run nfdump on the destination IP'], answer: 2, explain: "The uid links one connection across every Zeek log. ssl.log holds server_name (SNI) for that uid. NetFlow has no SNI at all." },
        { q: "A conn.log entry shows conn_state S0 and history S. What happened?", options: ['The connection completed normally', 'The originator sent a SYN and never got a reply', 'The responder rejected the connection with a reset', 'The connection was still open when the log rotated'], answer: 1, explain: "S0 means an attempt with no reply, and history S shows only the originator's SYN. A rejected attempt would be REJ with history Sr." },
        { q: "One workstation connects to the same external IP every 60 seconds, around the clock, sending 640 bytes and receiving 312 bytes each time. No other host contacts this IP. What does this MOST likely indicate?", options: ['A user streaming video from a media site', 'A misconfigured DNS client retrying its resolver', 'Beaconing to a command-and-control server', 'A port scan against the external host'], answer: 2, explain: "Regular interval, constant small sizes, 24-hour activity and a single host are the classic beacon profile." },
        { q: "Every managed laptop at Kestrel connects to the EDR vendor's cloud every 30 minutes. The upload size varies widely. How should the hunt treat this pattern?", options: ['Document it as a benign agent heartbeat and allowlist it for future hunts', 'Escalate every laptop as compromised, because all of them beacon', 'Block the vendor domain at the firewall until the vendor explains it', 'Exclude all regular, repeating connections from future beacon hunts'], answer: 0, explain: "Fleet-wide, approved vendor, varying sizes: a benign beacon. Allowlisting this one known pattern is right; ignoring all regular traffic would hide real beacons." },
        { q: "Why do beacon analysis tools prefer the median interval and median absolute deviation over the mean and standard deviation?", options: ['They are much faster to compute on very large sets of hourly Zeek logs', 'They only work when the traffic is encrypted with TLS', 'They ignore byte counts entirely, which attackers can pad to any size they like', 'They resist distortion from outliers such as an outage or a sleeping laptop'], answer: 3, explain: "One 4-hour gap would move the mean and standard deviation a lot. Median-based measures stay put, so the beacon's true interval still shows." },
        { q: "Kestrel's Plant 2 has no Zeek sensor, but its firewall exports IPFIX. Which question can the SOC answer for Plant 2?", options: ['Which URL path a Plant 2 host requested from an external web server last week', 'Which hosts sent traffic to 198.51.100.73 last month and how many bytes', 'Which TLS server name (SNI) a Plant 2 host connected to', 'Which file name a Plant 2 host downloaded over HTTP'], answer: 1, explain: "Flow records keep IPs, ports, times and byte counts, but no application content such as URLs, SNI or file names." },
        { q: "A Zeek files.log entry shows mime_type application/x-dosexec for a file downloaded from a URI ending in .dat. What does this tell the analyst?", options: ['Zeek identified the content as a Windows executable regardless of its name', 'The web server labeled the file as a Windows executable in its headers', 'The file is a database export, as its .dat extension says', 'The sensor blocked the download before the file finished'], answer: 0, explain: "Zeek sets mime_type by inspecting the file's content (magic bytes), not from the URL or Content-Type header. A .dat that is really a PE file is a disguise." },
        { q: "Which RITA scoring component would rise the MOST for a beacon that always sends exactly the same number of bytes?", options: ['Interval skew', 'Connection count', 'Data size dispersion', 'Long connection duration'], answer: 2, explain: "Identical sizes mean almost zero dispersion in bytes per connection, which pushes the data size components of the score toward 1." },
        { q: "An analyst needs to print source IP, destination IP and bytes sent from a TSV conn.log on the sensor, without counting columns. Which tool is designed for this?", options: ['tshark -z conv,tcp', 'zeek-cut', 'nfdump -s', 'tcpdump -r'], answer: 1, explain: "zeek-cut selects Zeek log fields by name, for example zeek-cut id.orig_h id.resp_h orig_bytes < conn.log. The other tools read PCAP or flow files." },
        { q: "A beacon shows six S0 attempts in a row at its usual interval, then returns to normal SF connections. What is the MOST likely explanation?", options: ['The user logged off and the session tokens expired for half an hour before the next logon', 'The firewall allowed the traffic again after a rule change', 'The host was rebooted and reconnected to the network afterwards', 'The C2 server was unreachable for a while and the implant kept trying on its timer'], answer: 3, explain: "Attempts kept arriving at the same interval but nobody answered. The timer lives on the infected host. A logoff or reboot would usually stop the attempts rather than leave unanswered ones." }
      ] },
      submit: { prompt: 'Write the hunt finding for the Plant 1 beacon as a ticket entry for Tier 2. Include the host, the destination (IP, port, server name), the interval and jitter you measured, the data-size pattern and what the unusually large responses suggest, the outage and why it matters, and the benign beacon you ruled out and how. Finish with three recommended next steps.', minWords: 250, rubric: ['Host, destination and interval are stated precisely and match the data', 'Evidence covers timing, data sizes, certificate status and the S0 outage', 'The EDR heartbeat is explicitly ruled out with reasons', 'Next steps are specific (isolate KST-LT-0388, block the domain and IP, hunt for the domain in other sites, pull EDR process data for the tasking times)'] }
    },
    {
      n: 3,
      title: 'IDS alerts and network indicators',
      summary: 'Work a ten-ticket network queue in the SOC Console with Kestrel Search and the Packet Analyzer, then test a custom Suricata rule for a pattern the ruleset missed.',
      learn: { html: `
<p>Zeek tells you everything that happened. An intrusion detection system tells you which of those things matched a known-bad pattern. Today you learn to read and triage Suricata alerts, write and tune your own rules, and recognize the network indicators that rules often miss: DNS tunneling, domain generation algorithms, SMB lateral movement and data exfiltration.</p>

<h4>IDS, IPS and where Suricata fits</h4>
<p>An <strong>IDS</strong> (intrusion detection system) watches a copy of traffic and raises alerts. An <strong>IPS</strong> (intrusion prevention system) sits inline, in the path of the traffic, and can drop or reset what matches. The same engine can do either job. <strong>Suricata</strong> is an open-source, multi-threaded IDS/IPS that reads Snort-style signatures, parses application protocols (HTTP, TLS, DNS, SMB, SSH, FTP and more) and also writes protocol metadata, much like Zeek. Kestrel runs it in IDS mode on KST-NSM-01, next to Zeek, because a false positive in IPS mode would block production traffic.</p>
<table>
<tr><th>Tool</th><th>Main job</th><th>Output</th></tr>
<tr><td>Suricata</td><td>Signature matching plus protocol logging; IDS or IPS</td><td>eve.json (alerts and metadata)</td></tr>
<tr><td>Snort</td><td>Signature matching; IDS or IPS. Snort 3 rules are close to Suricata's but not identical.</td><td>Alert files, unified2, JSON</td></tr>
<tr><td>Zeek</td><td>Protocol logging and scripted detection</td><td>conn.log, dns.log and friends, notice.log</td></tr>
</table>

<h4>eve.json</h4>
<p>Suricata writes everything to <strong>eve.json</strong>: one JSON object per line, each with an <code>event_type</code>. The common types are <code>alert</code>, <code>flow</code>, <code>dns</code>, <code>http</code>, <code>tls</code>, <code>fileinfo</code>, <code>smb</code>, <code>ssh</code>, <code>anomaly</code> and <code>stats</code>. Every event carries the same core fields:</p>
<table>
<tr><th>Field</th><th>Meaning</th></tr>
<tr><td><code>timestamp</code></td><td>Event time with time zone offset. Kestrel's sensor runs in UTC (+0000).</td></tr>
<tr><td><code>flow_id</code></td><td>Number shared by every event from the same flow. Suricata's equivalent of Zeek's uid.</td></tr>
<tr><td><code>src_ip</code>, <code>src_port</code>, <code>dest_ip</code>, <code>dest_port</code>, <code>proto</code></td><td>The packet that triggered the event. For an alert, source is whoever sent the matching packet, which may be the server.</td></tr>
<tr><td><code>app_proto</code></td><td>Application protocol Suricata detected</td></tr>
<tr><td><code>alert</code></td><td>For alerts: <code>action</code> (allowed or blocked), <code>gid</code>, <code>signature_id</code> (sid), <code>rev</code>, <code>signature</code> (the msg text), <code>category</code>, <code>severity</code> (1 is highest)</td></tr>
</table>
<pre class="data">{"timestamp":"2027-02-10T15:21:51.520999+0000","flow_id":3195598144211489,"event_type":"alert",
 "src_ip":"10.10.50.23","src_port":54721,"dest_ip":"192.0.2.120","dest_port":80,"proto":"TCP",
 "alert":{"action":"allowed","gid":1,"signature_id":3004417,"rev":2,
          "signature":"VENDOR MALWARE Loader check-in GET to /gate.php",
          "category":"A Network Trojan was detected","severity":1},
 "app_proto":"http","http":{"hostname":"update.pumpdocs-cdn.test","url":"/gate.php?id=7f3a91c2&amp;v=2.4", ...}}</pre>
<p>A <code>flow</code> event is written when the flow ends and holds <code>pkts_toserver</code>, <code>pkts_toclient</code>, <code>bytes_toserver</code>, <code>bytes_toclient</code>, start, end, state and whether the flow <code>alerted</code>. Pivot from an alert to its flow with the flow_id to learn how much data moved after the alert fired.</p>
<p>On the sensor, <code>jq</code> is the tool for eve.json:</p>
<pre class="data">jq -r 'select(.event_type=="alert") | .alert.signature' eve.json | sort | uniq -c | sort -rn
jq -r 'select(.event_type=="alert") | .src_ip' eve.json | sort | uniq -c | sort -rn
jq -c 'select(.flow_id==3195598144211489)' eve.json
jq -r 'select(.event_type=="dns" and .dns.rcode=="NXDOMAIN") | .src_ip' eve.json | sort | uniq -c
jq -r 'select(.event_type=="http") | [.src_ip, .http.http_method, .http.hostname, .http.url] | @tsv' eve.json</pre>
<p>Both Zeek and Suricata can also write a <strong>Community ID</strong>, a standard hash of the 5-tuple, so the same connection can be matched across tools without lining up timestamps by hand.</p>

<h4>Triage an IDS alert in six questions</h4>
<ol>
<li><strong>What does the rule look for?</strong> Read the signature name and, if you can, the rule text. A rule named "possible" or "observed" is weaker than one that matches a specific malware URI.</li>
<li><strong>Which way did it go?</strong> Internal to external, external to internal, or internal to internal? Who is the client?</li>
<li><strong>Who is the source?</strong> The vulnerability scanner, a penetration tester or a monitoring server produces true but authorized matches.</li>
<li><strong>Did it work?</strong> Pivot on flow_id: HTTP status code, bytes returned, whether the session completed. A web attack that got a 404 is less urgent than one that got a 200 and 4 MB of data back.</li>
<li><strong>Is it alone?</strong> Search the same host for other alerts, beacons, odd DNS and new destinations in the hours around it.</li>
<li><strong>What is the disposition and priority?</strong> Ruleset severity is a hint, not Kestrel's priority. A severity 1 alert from the scanner during its approved window is a P4 benign true positive; a severity 3 alert on a domain controller might be a P2.</li>
</ol>

<h4>Suricata rule syntax</h4>
<p>A rule has a <strong>header</strong> and <strong>options</strong>:</p>
<pre class="data">action  proto  src_ip       src_port  -&gt;  dst_ip          dst_port  (options)
alert   http   $HOME_NET    any       -&gt;  $EXTERNAL_NET   any       (msg:"..."; flow:established,to_server; ... ; sid:1000101; rev:1;)</pre>
<table>
<tr><th>Part</th><th>Values</th></tr>
<tr><td>Action</td><td><code>alert</code>, <code>pass</code> (stop inspecting this traffic), <code>drop</code> and <code>reject</code> (IPS mode only)</td></tr>
<tr><td>Protocol</td><td><code>tcp</code>, <code>udp</code>, <code>icmp</code>, <code>ip</code>, or an application protocol such as <code>http</code>, <code>tls</code>, <code>dns</code>, <code>smb</code>, <code>ssh</code>, <code>ftp</code></td></tr>
<tr><td>Addresses and ports</td><td>IPs, CIDR ranges, lists in brackets, negation with <code>!</code>, or variables such as <code>$HOME_NET</code>, <code>$EXTERNAL_NET</code>, <code>$HTTP_PORTS</code></td></tr>
<tr><td>Direction</td><td><code>-&gt;</code> one way, <code>&lt;&gt;</code> both ways</td></tr>
</table>
<p>Options are <code>keyword:value;</code> pairs, and their order matters for content matching:</p>
<table>
<tr><th>Option</th><th>Purpose</th></tr>
<tr><td><code>msg</code></td><td>The alert text analysts will read. Make it specific.</td></tr>
<tr><td><code>flow</code></td><td>Direction and state, for example <code>established,to_server</code>. Cuts false positives and speeds matching.</td></tr>
<tr><td><code>content</code></td><td>Bytes or text to find. Hex goes between pipes: <code>content:"|4d 5a|";</code> is MZ. Add <code>nocase;</code> to ignore case.</td></tr>
<tr><td>Sticky buffers</td><td>Point the following content at one field: <code>http.method</code>, <code>http.uri</code>, <code>http.host</code>, <code>http.user_agent</code>, <code>http.request_body</code>, <code>file.data</code>, <code>tls.sni</code>, <code>dns.query</code>, <code>smb.share</code></td></tr>
<tr><td><code>startswith</code>, <code>endswith</code>, <code>depth</code>, <code>offset</code></td><td>Anchor a content match</td></tr>
<tr><td><code>pcre</code></td><td>Regular expression, used after a cheaper content match where possible</td></tr>
<tr><td><code>threshold</code></td><td>Limit or require repeats, for example <code>threshold:type limit, track by_src, count 1, seconds 300;</code></td></tr>
<tr><td><code>classtype</code></td><td>Category, which sets the default severity (for example <code>trojan-activity</code>, <code>policy-violation</code>, <code>bad-unknown</code>)</td></tr>
<tr><td><code>reference</code>, <code>metadata</code></td><td>Links and tags for analysts</td></tr>
<tr><td><code>sid</code>, <code>rev</code></td><td>Unique rule id and its revision. Local rules use sids 1000000 to 1999999. Raise <code>rev</code> every time you change the rule.</td></tr>
</table>
<p>Three local rules for patterns from this week:</p>
<pre class="data">alert http $HOME_NET any -&gt; $EXTERNAL_NET any (msg:"KST LOCAL PowerShell User-Agent downloading over HTTP"; flow:established,to_server; http.user_agent; content:"WindowsPowerShell"; classtype:policy-violation; sid:1000101; rev:1;)

alert tls $HOME_NET any -&gt; $EXTERNAL_NET any (msg:"KST LOCAL TLS SNI for Plant 1 beacon domain"; flow:established,to_server; tls.sni; content:"sync.metricsvault.test"; nocase; endswith; classtype:trojan-activity; sid:1000102; rev:1;)

alert dns $HOME_NET any -&gt; any any (msg:"KST LOCAL DNS query with long base32-like label"; dns.query; pcre:"/^[a-z2-7]{40,}\\./"; threshold:type limit, track by_src, count 1, seconds 300; classtype:bad-unknown; sid:1000201; rev:1;)</pre>
<p>Good rule writing: match on the most specific buffer (the URI, not the whole packet), require the right flow direction, start with a distinctive content string before any pcre, test against a PCAP that contains the traffic and against a day of normal traffic, and document why the rule exists. To test offline: <code>suricata -r sample.pcap -S local.rules -l ./out</code>, then read <code>./out/eve.json</code>.</p>

<h4>Tuning: suppress and threshold</h4>
<p>Noisy rules bury real alerts. Tune with the smallest change that fixes the noise, and record every change:</p>
<pre class="data"># threshold.config
suppress gen_id 1, sig_id 3002003, track by_src, ip 10.20.5.40
threshold gen_id 1, sig_id 3001040, type limit, track by_src, count 1, seconds 3600</pre>
<p>The first line stops one rule from alerting when the vulnerability scanner is the source, but keeps it for everyone else. The second keeps a rule but allows at most one alert per source per hour. Disabling a rule entirely is the last resort. Never suppress by destination for an internet-facing server; that is where the attacks go.</p>

<h4>Worked example: one alert, start to finish</h4>
<p>Two weeks ago, at 19:40:12 UTC, sid 3003871 fired: <em>VENDOR MALWARE RAT check-in POST to /api/ping</em>, severity 1, from 10.40.22.17 (KST-LT-0744, a Plant 2 laptop) to 198.51.100.205 port 8080. Here is how a Tier 1 analyst worked it.</p>
<ol>
<li><strong>The rule:</strong> it matches a POST to <code>/api/ping</code> with a fixed eight-byte body prefix tied to one remote access tool family. That is a specific rule, not a "possible" one.</li>
<li><strong>Direction:</strong> internal client to external server on port 8080. The laptop started the conversation.</li>
<li><strong>Source:</strong> a production planner's laptop, not the scanner or an IT system. No change ticket covers it.</li>
<li><strong>Did it work?</strong> The alert's http object shows status 200 and a 96-byte response. The flow event for the same flow_id shows the session closed normally with about 2.3 KB sent and 0.9 KB received. The server answered.</li>
<li><strong>Alone?</strong> Searching the http events for the same server turned up the same POST every 10 minutes from this laptop (the rule's threshold allowed one alert per source per day), and the same POSTs from a second Plant 2 laptop to port 8443, which the rule header did not cover.</li>
<li><strong>Disposition:</strong> true positive, P2 under the Kestrel standard (confirmed malware on one host, with a second host likely), escalate to Tier 2, request isolation of both laptops, and ask detection engineering to widen the rule to any port.</li>
</ol>
<p>Notice what made the difference: the alert caught one request out of dozens. The pivot through flow_id and the http events found the rest, including a host the IDS never flagged. Today's queue has the same shape more than once.</p>

<h4>Quick network indicators worth a second look</h4>
<table>
<tr><th>Indicator</th><th>Why it matters</th><th>Where you see it</th></tr>
<tr><td>Connection to an IP with no DNS lookup before it</td><td>Malware often hard-codes IPs; users almost always use names</td><td>conn.log with no matching dns.log answer</td></tr>
<tr><td>Rare or outdated User-Agent</td><td>Scripts and malware announce themselves</td><td>http.log, eve.json http events</td></tr>
<tr><td>Self-signed or brand-new certificate on an external server</td><td>Commercial services use public CAs; C2 servers often do not</td><td>ssl.log validation_status, x509.log, Zeek notice SSL::Invalid_Server_Cert</td></tr>
<tr><td>Protocol on an unexpected port</td><td>SSH on 443, HTTP on 8443 from a workstation</td><td>conn.log service versus id.resp_p</td></tr>
<tr><td>Domain first seen in the last few days</td><td>Attack infrastructure is usually new</td><td>DNS logs compared with a 30-day baseline</td></tr>
<tr><td>Internal host talking to many internal hosts on admin ports</td><td>Discovery and lateral movement</td><td>conn.log on 445, 135, 3389, 5985</td></tr>
</table>
<p>None of these proves compromise alone. Two or three on the same host within an hour usually does.</p>
<div class="callout"><strong>Exam tip:</strong> Know the parts of a rule in order: action, protocol, source, source port, direction, destination, destination port, then options in parentheses ending with sid and rev. A question that asks how to stop a known scanner from flooding the queue without losing detection for everyone else wants a suppression scoped to that source.</div>

<h4>DNS tunneling</h4>
<p><strong>DNS tunneling</strong> hides data inside DNS queries and responses. The client encodes data (often base32 or hex) into subdomain labels, such as <code>mfzwizlt...q2dm.a3f.t.qx-relay.test</code>. The attacker runs the authoritative name server for <code>qx-relay.test</code>, so every query reaches them through Kestrel's own resolvers, even when direct internet access is blocked. Replies come back in TXT, NULL or CNAME records. Tools such as iodine and dnscat2 do this.</p>
<p>Signs in dns.log or eve.json:</p>
<ul>
<li>Long labels, near the 63-character label limit, and long total names (the limit is 253 characters).</li>
<li>Random-looking, high-entropy labels with only base32 or hex characters.</li>
<li>Many unique subdomains under one parent domain from one host, often hundreds per hour.</li>
<li>High volume of TXT or NULL queries, which normal clients rarely send.</li>
<li>Steady query rate with short gaps, sometimes at night.</li>
</ul>
<p>Hunting method: group queries by host and by registered parent domain, count unique subdomains and measure average query length. RITA's DNS view does exactly this.</p>

<h4>Domain generation algorithms</h4>
<p>Hard-coded C2 domains are easy to block. With a <strong>domain generation algorithm</strong> (DGA), malware computes hundreds or thousands of pseudo-random domain names per day from a seed, often the date. The operator registers only a few of them. The infected host tries name after name until one resolves.</p>
<p>Signs: a burst of NXDOMAIN responses from one host, names that look random (long consonant runs, digits mixed in, no dictionary words), several different top-level domains, and then a single name that resolves, followed immediately by a connection to the IP it returned. That last name and IP are your highest-value indicators. Defenses include sinkholing known DGA domains, DNS response policy zones and blocking newly registered domains.</p>
<p>Related: <strong>fast flux</strong> keeps one domain but rotates its A records across many IPs with very short TTLs, so blocking one IP does nothing.</p>

<h4>SMB lateral movement</h4>
<p>After the first host, attackers move sideways, and on Windows networks that usually means SMB (TCP 445). Signs on the wire:</p>
<ul>
<li><strong>A sweep of port 445</strong> from one workstation across a subnet: many REJ and S0 entries in conn.log within a minute or two.</li>
<li><strong>Workstation-to-workstation SMB.</strong> Laptops talk to file servers and domain controllers; they rarely serve files to each other.</li>
<li><strong>Admin shares:</strong> tree connects to <code>ADMIN$</code>, <code>C$</code> or <code>IPC$</code> from a host that is not an IT admin system (Zeek smb_mapping.log).</li>
<li><strong>An executable written to a share</strong> (smb_files.log, files.log mime type application/x-dosexec), followed by <strong>remote service creation</strong> over the svcctl interface: <code>OpenSCManagerW</code>, <code>CreateServiceW</code>, <code>StartServiceW</code> in dce_rpc.log. That sequence is how PsExec and many attack frameworks run code remotely.</li>
<li><strong>Remote scheduled tasks</strong> (the atsvc or ITaskSchedulerService RPC interfaces), <strong>WMI</strong> over DCOM (TCP 135 then a high port), <strong>WinRM</strong> (5985 and 5986) and internal <strong>RDP</strong> (3389) are the other common paths.</li>
<li><strong>Which account?</strong> ntlm.log and kerberos.log show the username used for the network logon. A privileged account authenticating from an ordinary laptop is a strong signal.</li>
</ul>
<p>ATT&amp;CK mapping: T1021.002 Remote Services: SMB/Windows Admin Shares, T1570 Lateral Tool Transfer, T1569.002 System Services: Service Execution.</p>

<h4>Exfiltration</h4>
<p>Attackers usually compress and encrypt stolen data before sending it, so you rarely read the content. You catch exfiltration by volume, direction, destination and timing:</p>
<ul>
<li><strong>Upload-heavy connections:</strong> <code>orig_bytes</code> far larger than <code>resp_bytes</code> on an outbound connection. Normal browsing downloads much more than it uploads.</li>
<li><strong>Unusual source:</strong> a server that never talks to the internet suddenly sends hundreds of megabytes out.</li>
<li><strong>Rare destination:</strong> a domain or IP that no other Kestrel host contacts, often a file-sharing or cloud storage service not on the approved list.</li>
<li><strong>Chunking:</strong> several connections of nearly the same large size in a row, to stay under per-transfer limits.</li>
<li><strong>Odd hours:</strong> transfers at night when nobody is working.</li>
<li><strong>Protocol misuse:</strong> data in DNS queries or ICMP payloads, or a large transfer over the C2 channel itself.</li>
</ul>
<p>Always compare with the baseline. Backups, software builds and video uploads are large too. Kestrel's backup server sends gigabytes to a contracted cloud backup provider every night, and that is approved. ATT&amp;CK mapping: T1041 Exfiltration Over C2 Channel, T1048 Exfiltration Over Alternative Protocol, T1567.002 Exfiltration to Cloud Storage.</p>
<div class="callout"><strong>Analyst tip:</strong> IDS rules are weakest exactly where attackers are strongest: encrypted channels, new infrastructure and legitimate tools. When the alert queue is quiet, Zeek's conn.log and dns.log still show the scan, the admin share, the beacon and the upload.</div>
` },
      lab: {
        title: 'Wednesday network queue',
        intro: `<p>Wednesday 2027-02-10, day shift, 07:00 CST. Ten network tickets are waiting in the <strong>Network queue</strong> of the SOC Console: Suricata alerts, the first run of the new beacon correlation (built from Tuesday's hunt), DNS anomalies and SMB to hosts that should not see it. Wednesday is also the weekly authenticated vulnerability scan by KST-VSCAN-01.</p>
<p>A ticket shows you the alert; the proof is behind its <strong>Investigate</strong> buttons. They open Kestrel Search on the sensor's eve.json and Tuesday's Zeek logs, or the Packet Analyzer on the alert PCAPs the sensor kept. Work every ticket from that evidence, then answer the tasks below, which come from the same searches. Finally, test Marcus Chen's draft rule against the http events before it goes to detection engineering. Sensor times are UTC (CST is UTC-6); add <code>source=w05-d3-eve.json</code> to your searches so other days' data stays out.</p>`,
        console: 'w5-queue',
        search: { datasets: ['w05-d3-eve'], query: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json | stats count BY event_type', earliest: '02/10/2027:13:00:00', latest: '02/10/2027:20:00:00' },
        tools: [{ id: 'packets', scenario: 'w05-queue', label: 'Open the alert PCAPs in the Packet Analyzer' }],
        steps: [
          { text: 'Open the SOC Console, Network queue. Read all ten tickets before opening any: time, source, tool severity. Write down the three you would open first and why.', min: 4 },
          { text: 'Work KST-5101 to KST-5103 (scanner noise and the two beacon detections) with their Search buttons. Answer task 1.', min: 14 },
          { text: 'Work KST-5104 and KST-5106 in the Packet Analyzer: NTLM user, share, file and Export Objects hash for the SMB write; label length, answers and the download just before the DNS lookups.', min: 11 },
          { text: 'Work KST-5105 and KST-5109 together: pivot on the flow_id, then list every request to /gate.php. Answer task 2.', min: 10 },
          { text: 'Work KST-5107, KST-5108 and KST-5110: count the TXT queries, check the outbound SMB for any reply, and follow the NXDOMAIN burst to the one name that resolved. Answer tasks 3 and 4.', min: 15 },
          { text: 'Rule test: write the draft rule below as a Kestrel Search query over the http events (method, URI and User-Agent must all match) and count the hits. Answer task 5, then note one change you would make to the rule.', min: 7 },
          { text: 'Write a five-line handoff for the next shift: open escalations, tuning requests raised, and anything still unexplained.', min: 4 }
        ],
        data: `<p><strong>Draft local rule (Marcus Chen), for the loader traffic the vendor rule misses</strong></p>
<pre class="data">alert http $HOME_NET any -&gt; $EXTERNAL_NET any (msg:"KST LOCAL Loader POST to /gate.php with legacy IE User-Agent"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/gate.php"; http.user_agent; content:"MSIE 8.0"; classtype:trojan-activity; sid:1000301; rev:1;)</pre>
<p>In eve.json the matching fields are <code>http.http_method</code>, <code>http.url</code> and <code>http.http_user_agent</code>. A Suricata <code>content</code> match without anchors matches anywhere in the buffer, like an SPL wildcard on both sides: <code>http.url="*/gate.php*"</code>.</p>`,
        files: [{ name: 'w05-d3-eve.json', path: 'data/labs/w05/w05-d3-eve.json', note: 'Suricata eve.json from KST-NSM-01, 2027-02-10 13:00 to 20:00 UTC: 603 events (alert, http, dns, flow), one JSON object per line.' }],
        tasks: [
          { q: 'KST-5101: how many Suricata alerts did 10.20.5.40 raise in the file?', accept: ['46', 'forty-six', 'forty six'], hint: 'index=network sourcetype=suricata:eve source=w05-d3-eve.json event_type=alert | stats count BY src_ip', explain: '46 of the 58 alerts, across five signatures and five targets, all between 13:10 and 13:50 UTC, inside CHG-2268. That one source is about 80% of the day\'s alerts: the suppression you request in KST-5101 pays for itself every Wednesday.' },
          { q: 'KST-5105: pivot on the alert\'s flow_id. How many bytes did the HR desktop send to the server in that flow (flow.bytes_toserver)?', accept: ['1876', '1,876', '1876 bytes', '1,876 bytes'], hint: 'Search flow_id=3195598144211489 and read the flow event.', explain: 'The flow event for flow_id 3195598144211489 shows bytes_toserver 1876 and bytes_toclient 1203, state closed, alerted true. The check-in completed, so the loader is talking to its server.' },
          { q: 'KST-5107: how many TXT queries did 10.10.40.37 send?', accept: ['118', 'one hundred eighteen'], hint: 'event_type=dns dns.type=query src_ip=10.10.40.37 | stats count BY dns.rrtype', explain: '118 TXT queries between 16:06:56 and 16:13:34 UTC, every one a unique base32 label under t.qx-relay.test. The local rule fired only twice because its threshold allows one alert per source per 300 seconds: alert counts understate activity.' },
          { q: 'KST-5110: what IP address did the one DGA name that resolved return?', accept: ['203.0.113.22'], hint: 'DNS answers to 10.10.20.44 with dns.rcode=NOERROR right after the burst; read dns.answers{}.rdata.', explain: 'kzv7qtrnwbx4mf.test resolved to 203.0.113.22 at 18:03:15 UTC, and a flow event shows 10.10.20.44 opening a TLS session to it less than a second later. Block and hunt for the IP, not just the name: the DGA will use a new name tomorrow.' },
          { q: 'Rule test: how many http events in the file would the draft rule sid 1000301 alert on?', accept: ['10', 'ten'], hint: 'event_type=http http.http_method=POST http.url="*/gate.php*" http.http_user_agent="*MSIE 8.0*" | stats count', explain: 'Ten: six POSTs from 10.10.50.23 and four from 10.10.50.29, including every request from the host the vendor rule never alerted on. The GET check-in fails the method, the two POSTs to /portal/gate.php on the supplier portal fail the User-Agent, and the Chrome GET that returned 404 fails both. Adding http.host; content:"pumpdocs-cdn" would make it narrower; dropping the User-Agent condition would make it survive a UA change but catch the supplier portal.' }
        ]
      },
      check: { questions: [
        { q: "In the rule header 'alert tcp $EXTERNAL_NET any -> $HOME_NET 3389', what does 3389 specify?", options: ['The source port', 'The signature ID', 'The rule revision number', 'The destination port'], answer: 3, explain: "The header order is action, protocol, source, source port, direction, destination, destination port. 3389 is the destination port." },
        { q: "A Suricata alert's src_ip is an external web server and dest_ip is a Kestrel laptop. What does this tell the analyst?", options: ['The server sent the matching packet, possibly in reply to a request from the laptop', 'The external server opened the connection and was attacking the laptop directly', 'The alert is a false positive, because Suricata reversed the source and destination', 'The rule header has its source and destination variables written the wrong way round'], answer: 0, explain: "Alert source and destination describe the packet that matched. For a rule on a server response, such as a malicious file download, the server is the source even though the laptop started the connection." },
        { q: "Kestrel's vulnerability scanner triggers 40 web attack alerts every Wednesday during its approved scan. What is the BEST tuning change?", options: ['Disable the web attack rules', 'Suppress those rules for the web server as destination', 'Suppress those rules for source 10.20.5.40 only', 'Lower the severity of every web rule'], answer: 2, explain: "A source-scoped suppression removes the authorized noise and keeps detection for everyone else. Suppressing by the web server destination would hide real attacks." },
        { q: "An analyst needs every eve.json event from the same connection as an alert. Which field should the analyst search on?", options: ['signature_id', 'flow_id', 'rev', 'in_iface'], answer: 1, explain: "flow_id is shared by all events (alert, http, dns, flow, fileinfo) from one flow, like Zeek's uid." },
        { q: "One host sends 300 TXT queries in ten minutes, each with a 55-character random-looking label under the same parent domain. What is the MOST likely activity?", options: ['Fast flux', 'DNS cache poisoning', 'DNS tunneling', 'Normal email validation'], answer: 2, explain: "Long encoded labels, one parent domain, high volume and TXT records are the classic DNS tunneling profile." },
        { q: "A workstation produces 80 NXDOMAIN responses for random-looking names across several TLDs, then one name resolves and the host connects to its IP. What is this?", options: ['A domain generation algorithm finding its registered C2 domain', 'A misconfigured DNS search suffix appended to every name', 'DNS tunneling carrying data out in the query names', 'A typo-squatting phishing campaign aimed at the user'], answer: 0, explain: "Bursts of failed random names followed by one success is DGA behavior. The resolved name and IP are the indicators to block and hunt." },
        { q: "Zeek logs show a laptop connecting to a server's ADMIN$ share, writing an executable, and dce_rpc.log shows svcctl CreateServiceW and StartServiceW. Which ATT&CK technique BEST describes the code execution step?", options: ['T1021.002 SMB/Windows Admin Shares', 'T1048 Exfiltration Over Alternative Protocol', 'T1566.001 Spearphishing Attachment', 'T1569.002 Service Execution'], answer: 3, explain: "Creating and starting a service to run the copied binary is Service Execution (T1569.002). The admin share access itself is T1021.002, and the copy is T1570." },
        { q: "Which Suricata rule option helps MOST to reduce false positives for a rule that should only match requests sent by clients?", options: ['rev:2;', 'flow:established,to_server;', 'classtype:misc-activity;', 'msg:"client request";'], answer: 1, explain: "flow:established,to_server restricts matching to the client-to-server side of an established session. The other options are labels and do not change matching." },
        { q: "A file server that normally never contacts the internet sends 300 MB to an unknown cloud domain at 2 AM in three uploads of about 100 MB each. Downloads are under 10 KB per connection. What does this MOST likely indicate?", options: ['Data exfiltration', 'A scheduled backup', 'A software update', 'A DNS tunnel'], answer: 0, explain: "Upload-heavy, unusual source, rare destination, chunked transfers and night-time timing all point to exfiltration. Backups go to known providers on a schedule that is documented." },
        { q: "A Suricata local rule includes 'threshold:type limit, track by_src, count 1, seconds 300;'. A host triggers the matching traffic 120 times in 7 minutes. About how many alerts will appear?", options: ['120', '1', '2', '0'], answer: 2, explain: "Type limit allows one alert per source per 300 seconds. Seven minutes covers two windows, so about two alerts, while the activity itself continued throughout." }
      ] },
      submit: { prompt: 'Write three things for the detection engineering queue. First, a final Suricata rule for the /gate.php loader POSTs, with your reasoning for each option you kept or changed from the draft, and one way it could produce a false positive. Second, a tuning request for the scanner noise: the exact threshold.config line or lines, why that scope is safe, and what would make you remove it. Third, a tuning change for sid 1000201 based on what you found in KST-5106, as narrow as the evidence allows and written so that KST-5107 would still alert.', minWords: 250, rubric: ['The rule is syntactically valid Suricata syntax with header, flow, sticky buffers, msg, classtype, sid in the local range and rev', 'Each rule option is justified, and a realistic false positive is named, using the rule test count from the lab', 'The suppression is scoped to the scanner source and tied to CHG-2268', 'The KST-5106 tuning is narrow (the rep.edr-vendor.example names only) and explains why the qx-relay.test tunnel still matches'] }
    },
    {
      n: 4,
      title: 'Scenario "Heartbeat"',
      summary: 'Find patient zero, the C2 channel, lateral movement over SMB and the data that left the building.',
      learn: { html: `
<p>Today you put the week together. A network investigation is not a hunt for one bad packet. It is a story with a beginning, a middle and an end, and every sentence of the story needs a log line behind it. This short lesson gives you the method and the report format; the lab is the real work.</p>

<h4>The questions every network investigation answers</h4>
<table>
<tr><th>Question</th><th>Where the answer usually is</th></tr>
<tr><td>Which host was compromised first (patient zero), and when?</td><td>Earliest C2 connection; the download or connection just before it (http.log, files.log, dns.log)</td></tr>
<tr><td>How did it get in?</td><td>The delivery: a download, an email link, an exposed service. Network data shows the download; email and EDR logs show the click.</td></tr>
<tr><td>What is the C2 channel?</td><td>Beacon analysis on conn.log, server name in ssl.log, certificate fingerprint, JA3 or JA4</td></tr>
<tr><td>Did it spread?</td><td>Internal connections from patient zero on 445, 135, 3389, 5985; smb_mapping, smb_files, dce_rpc and ntlm logs; new hosts starting the same beacon</td></tr>
<tr><td>What did the attacker take or break?</td><td>Large outbound transfers, rare destinations, odd hours</td></tr>
<tr><td>How far does it reach (scope)?</td><td>Search every host, every site, for every indicator you found</td></tr>
</table>

<h4>Finding patient zero</h4>
<p>Start from the strongest lead, often an alert on a host that is not the first victim. Take its indicators (C2 IP, domain, certificate fingerprint, JA3) and search all hosts for the <strong>earliest</strong> match. Then look backwards from that first C2 connection on that host: what did it download, resolve or connect to in the minutes before? A file that files.log types as <code>application/x-dosexec</code>, fetched by a non-browser User-Agent such as BITS or PowerShell, a few minutes before the first beacon is the usual shape of initial execution.</p>
<p>Be careful with the word "first". The first host you <em>noticed</em> is rarely the first host <em>infected</em>, and your data has a start time. If the earliest C2 connection is in the first minutes of your log window, say so: patient zero may be earlier than your evidence.</p>

<h4>Scoping with pivots</h4>
<p>Every indicator becomes a search across all data:</p>
<ul>
<li>C2 IP and domain in conn.log and dns.log, at every site, back as far as retention allows.</li>
<li>The C2 certificate fingerprint (<code>cert_chain_fps</code> in ssl.log) and the client JA3 or JA4. These catch the same malware even after it moves to a new IP.</li>
<li>File hashes from files.log in EDR and email logs.</li>
<li>The account used for lateral movement in authentication logs.</li>
</ul>
<p>A host that starts beaconing to the same server minutes after an SMB session from patient zero has been infected by lateral movement. Its first beacon time is part of your timeline.</p>

<h4>Measuring exfiltration correctly</h4>
<p>Sum <code>orig_bytes</code> for every outbound connection from the source host to the destination in the time window, not just the biggest one. Attackers split uploads. State the unit: 1 MB is 1,000,000 bytes; 1 MiB is 1,048,576 bytes, so 750,000,000 bytes is 750 MB but about 715 MiB. Then rule out the look-alikes: a large transfer to an approved backup or cloud provider on a documented schedule is a baseline, not an incident. The question is not "what is the biggest upload?" but "which upload should not exist?"</p>

<h4>Network data is half the story</h4>
<p>Network logs show that a file called <code>update64.exe</code> was written to a server's ADMIN$ share and a service was created. The server's own logs show the rest: Windows System log event 7045 (a new service was installed) and Security log event 4697, a type 3 (network) logon in event 4624 for the account that connected, and EDR process data for what the service ran. In your report, list which host evidence the endpoint team should pull, with times, so they can confirm what the network suggests.</p>

<h4>Writing times</h4>
<p>Zeek and Suricata log in UTC. Kestrel's people think in Central time (CST, UTC-6 in February). Build the timeline in UTC so it lines up with the logs, and add CST in a second column for readers. Watch the date: 04:30 UTC on February 12 is 22:30 CST on February 11.</p>

<h4>The network investigation report</h4>
<p>Your portfolio piece this week follows the structure Kestrel's incident response team expects:</p>
<ol>
<li><strong>Executive summary:</strong> three to five sentences a manager can act on: what happened, which systems, what left, what to do now.</li>
<li><strong>Scope and data sources:</strong> which logs, which sensor, which time window and time zone. State what you could not see.</li>
<li><strong>Timeline:</strong> UTC and CST, one row per event, each with its evidence (log name and uid or flow_id).</li>
<li><strong>Findings by phase:</strong> initial access and execution, command and control, discovery, lateral movement, exfiltration.</li>
<li><strong>Indicators of compromise:</strong> IPs, domains, SNI, file names and hashes, certificate fingerprints, accounts.</li>
<li><strong>ATT&amp;CK mapping:</strong> technique IDs with the evidence for each.</li>
<li><strong>Impact:</strong> which data, how much, from where.</li>
<li><strong>Recommendations:</strong> containment now, eradication next, detection improvements later.</li>
<li><strong>Gaps and limitations:</strong> encrypted content you could not read, missing PCAP, sites without sensors.</li>
</ol>
<div class="callout"><strong>Analyst tip:</strong> For every sentence in your findings, ask "which log line proves this?" If you cannot point to one, either find it or label the sentence as an assessment, for example "likely" or "consistent with". Readers trust a report that is honest about what it does not know.</div>
<div class="callout"><strong>Exam tip:</strong> When a CySA+ scenario asks what to do FIRST after confirming active C2 and data leaving the network, the answer is usually containment of the affected hosts (isolate, block the C2) while preserving evidence, not a full forensic image of every disk before anything else.</div>
` },
      lab: {
        title: 'Scenario "Heartbeat"',
        intro: `<p>Thursday 2027-02-11, 07:30 CST. Overnight, Zeek raised <code>SSL::Invalid_Server_Cert</code> notices for KST-FS-01, the file server, which should never make TLS connections to unknown hosts. SOC manager Dana Whitfield has assigned the investigation to you, with Marcus Chen as your Tier 2 reviewer. You have 24 hours of Zeek logs (2027-02-10 12:00 UTC to 2027-02-11 12:00 UTC) for the engineering subnet and the server segment, plus three Suricata alerts. Find patient zero, the C2 channel, the lateral movement and what left the building.</p>
<p>You have the logs and the packets. The Zeek logs and the alerts are in Kestrel Search (<code>index=network</code>, one sourcetype per log, for example <code>zeek:conn</code>, <code>zeek:ntlm</code>, <code>suricata:eve</code>); use them to find, count and sum. Wednesday's eve.json overlaps this time range, so add <code>source=w05-d4-eve-alerts.json</code> whenever you search <code>suricata:eve</code>. The sensor's full-packet capture of the same 24 hours opens in the Packet Analyzer; use it to prove what the logs summarize: the downloaded file, the NTLM account, the share, the file written and the service calls. Long sessions in the capture are sliced, so read byte totals from Conversations (Seq bytes) or from conn.log, not from stored bytes.</p>`,
        tools: [{ id: 'packets', scenario: 'w05-heartbeat', label: 'Open the Heartbeat capture in the Packet Analyzer' }],
        search: { datasets: ['w05-d4-conn', 'w05-d4-ssl', 'w05-d4-dns', 'w05-d4-http', 'w05-d4-files', 'w05-d4-notice', 'w05-d4-smb-mapping', 'w05-d4-smb-files', 'w05-d4-dce-rpc', 'w05-d4-ntlm', 'w05-d4-eve-alerts'], query: 'index=network sourcetype=zeek:notice | stats count, min(_time) AS first BY note, src, dst | eval first=strftime(first, "%Y-%m-%d %H:%M:%S")', earliest: '02/10/2027:12:00:00', latest: '02/11/2027:12:00:01' },
        steps: [
          { text: 'Search: read notice.log and the three Suricata alerts (sourcetype=suricata:eve source=w05-d4-eve-alerts.json, so Wednesday\'s eve.json stays out). List every host and IP they mention.', min: 6 },
          { text: 'Search: for the C2 IP in notice.log, find every internal host that contacted it, its first connection time, and the median interval (streamstats as on Tuesday). Answer tasks 1, 3 and 4.', min: 9 },
          { text: 'Packet Analyzer: filter http.request around patient zero\'s first beacon, then File, Export Objects, HTTP. Read the URI, User-Agent and magic number of each object. Answer task 2.', min: 7 },
          { text: 'Search or Packet Analyzer: patient zero connecting to TCP 445. Count distinct destinations and conn_state values in the sweep. Answer task 5.', min: 6 },
          { text: 'Packet Analyzer: filter smb2 || dcerpc around 19:52 UTC. Read ntlmssp.auth.username, the tree connect, the file written and the svcctl calls; confirm in zeek:ntlm and zeek:smb_mapping. Answer tasks 6 and 7.', min: 8 },
          { text: 'Search: sum orig_bytes per outbound pair, sorted. Separate the approved backup from the transfer that should not exist; confirm with Seq bytes in the analyzer\'s Conversations, TCP. Answer tasks 8, 9 and 10.', min: 9 },
          { text: 'Build a timeline table in UTC and CST with at least eight events, each tied to a log name and uid or a frame number.', min: 9 },
          { text: 'List the indicators of compromise and the ATT&CK techniques with the evidence for each, ready for the report.', min: 4 }
        ],
        data: `<p><strong>Hosts in this data</strong></p>
<table>
<tr><th>IP</th><th>Host</th><th>Notes</th></tr>
<tr><td>10.10.30.12</td><td>KST-ENG-WS-002</td><td>Engineering desktop</td></tr>
<tr><td>10.10.30.18</td><td>KST-ENG-WS-008</td><td>Engineering desktop</td></tr>
<tr><td>10.10.30.25</td><td>KST-LT-0204</td><td>Engineering laptop</td></tr>
<tr><td>10.10.30.34</td><td>KST-LT-0209</td><td>Engineering laptop</td></tr>
<tr><td>10.10.30.40</td><td>KST-ENG-WS-030</td><td>Engineering desktop</td></tr>
<tr><td>10.10.30.52</td><td>KST-LT-0212</td><td>Engineering laptop</td></tr>
<tr><td>10.10.30.71</td><td>KST-LT-0217</td><td>Engineering laptop</td></tr>
<tr><td>10.10.30.88</td><td>KST-ENG-WS-038</td><td>Engineering desktop</td></tr>
<tr><td>10.20.1.10, 10.20.1.11</td><td>KST-DC-01, KST-DC-02</td><td>Domain controllers, internal DNS</td></tr>
<tr><td>10.20.2.20</td><td>KST-FS-01</td><td>File server (engineering drawings, pump designs). Internet access: OS updates only.</td></tr>
<tr><td>10.20.2.30</td><td>KST-SQL-01</td><td>Database server</td></tr>
<tr><td>10.20.6.10</td><td>KST-BKP-01</td><td>Backup server. Nightly upload to backup-vault.cloudbackup.example at 03:00 UTC (standing change CHG-1904).</td></tr>
</table>
<p>Kestrel policy: <code>adm_</code> accounts are used only from IT admin workstations in 10.10.40.0/24. EDR telemetry to ingest.edr-vendor.example is approved from every host.</p>
<p><strong>Suricata alerts (w05-d4-eve-alerts.json)</strong></p>
<pre class="data">2027-02-10T14:05:47 UTC  sid 3005120  sev 2  198.51.100.171:80 -&gt; 10.10.30.71   VENDOR POLICY PE executable served with non-executable extension
2027-02-10T19:41:19 UTC  sid 3001055  sev 2  10.10.30.71 -&gt; 10.10.30.34:445     VENDOR SCAN Internal host SMB port sweep (threshold)
2027-02-10T19:52:17 UTC  sid 3005210  sev 1  10.10.30.71 -&gt; 10.20.2.20:445     VENDOR POLICY SMB2 write of executable file to ADMIN$ share</pre>`,
        files: [
          { name: 'w05-d4-conn.log', path: 'data/labs/w05/w05-d4-conn.log', note: 'Zeek conn.log (TSV), 1,704 connections, engineering subnet and server segment.' },
          { name: 'w05-d4-ssl.log', path: 'data/labs/w05/w05-d4-ssl.log', note: 'Zeek ssl.log (TSV).' },
          { name: 'w05-d4-dns.log', path: 'data/labs/w05/w05-d4-dns.log', note: 'Zeek dns.log (TSV).' },
          { name: 'w05-d4-http.log', path: 'data/labs/w05/w05-d4-http.log', note: 'Zeek http.log (TSV). In Kestrel Search the requested host name is the extracted_host field (host is the sensor, KST-NSM-01).' },
          { name: 'w05-d4-files.log', path: 'data/labs/w05/w05-d4-files.log', note: 'Zeek files.log (TSV).' },
          { name: 'w05-d4-notice.log', path: 'data/labs/w05/w05-d4-notice.log', note: 'Zeek notice.log (TSV).' },
          { name: 'w05-d4-smb_mapping.log', path: 'data/labs/w05/w05-d4-smb_mapping.log', note: 'Zeek smb_mapping.log (TSV).' },
          { name: 'w05-d4-smb_files.log', path: 'data/labs/w05/w05-d4-smb_files.log', note: 'Zeek smb_files.log (TSV).' },
          { name: 'w05-d4-dce_rpc.log', path: 'data/labs/w05/w05-d4-dce_rpc.log', note: 'Zeek dce_rpc.log (TSV).' },
          { name: 'w05-d4-ntlm.log', path: 'data/labs/w05/w05-d4-ntlm.log', note: 'Zeek ntlm.log (TSV).' },
          { name: 'w05-d4-eve-alerts.json', path: 'data/labs/w05/w05-d4-eve-alerts.json', note: 'The three Suricata alerts as eve.json.' }
        ],
        tasks: [
          { q: 'Which host is patient zero? Give its host name or IP.', accept: ['kst-lt-0217', '10.10.30.71'], hint: 'sourcetype=zeek:conn id.resp_h=<C2 IP> | stats min(_time) AS first BY id.orig_h | sort first', explain: 'KST-LT-0217 (10.10.30.71, mreed) made the first C2 connection at 14:06:31 UTC on 2027-02-10, almost six hours before KST-FS-01 started. It is also the host behind all three Suricata alerts.' },
          { q: 'What file did patient zero download that Zeek identified as a Windows executable? Give the file name from the URI.', accept: ['kbupd.dat', '/dl/svc/kbupd.dat'], hint: 'Packet Analyzer: File, Export Objects, HTTP, and read the magic number. In Search: zeek:http and zeek:files, mime_type application/x-dosexec.', explain: 'At 14:05:47 UTC the host fetched /dl/svc/kbupd.dat from share.pumpspec-docs.example with User-Agent Microsoft BITS/7.8. files.log types it as application/x-dosexec, 184,832 bytes. About four minutes earlier the user had downloaded PumpSpec_RevC.zip from the same site in Edge: the zip was the lure, the .dat the payload.' },
          { q: 'What is the IP address of the C2 server?', accept: ['203.0.113.23', '203.0.113.23:443'], hint: 'notice.log dst, or the beacon destination in conn.log.', explain: '203.0.113.23 on port 443, SNI api.pulse-telemetry.test, TLS 1.2 with a self-signed certificate (CN=localhost). Both infected hosts beacon to it and share the same certificate fingerprint and JA3.' },
          { q: 'What is the beacon interval of the C2 channel, in seconds?', accept: ['180', '180 seconds', '180s', '180 s', '179', '179 seconds', '179s', '3 minutes', '3 min', 'three minutes'], hint: 'For one host and the C2 IP: sort 0 _time | streamstats current=f last(_time) AS prev | eval gap=_time-prev | stats median(gap)', explain: 'The median gap is about 179 seconds for KST-LT-0217 and 180 for KST-FS-01, with gaps between 171 and 189 seconds: a 3-minute sleep with about 5% jitter, around the clock.' },
          { q: 'How many distinct hosts did patient zero probe on TCP 445?', accept: ['40', 'forty'], hint: 'Filter conn.log on patient zero (task 1) as id.orig_h and id.resp_p=445, then stats dc(id.resp_h); or Conversations, IPv4 with Limit to display filter in the analyzer. The sweep starts at 19:41 UTC.', explain: '40 hosts in about 25 seconds starting 19:41:11 UTC: 16 REJ, 19 S0 and 5 RSTO (history ShAR: the laptop completed the handshake and reset it). The five RSTO answers (the two DCs, KST-FS-01, KST-SQL-01 and KST-BKP-01) were the open targets. An engineering laptop has no reason to sweep SMB.' },
          { q: 'Which account authenticated the SMB session from patient zero to the file server?', accept: ['adm_jsmith', 'kestrel\\adm_jsmith', 'corp\\adm_jsmith', 'adm_jsmith@corp.kestrelmfg.example'], hint: 'Packet Analyzer: ntlmssp.auth.username in the Session Setup request. Search: sourcetype=zeek:ntlm.', explain: 'ntlm.log shows adm_jsmith (Jordan Smith\'s admin account) authenticating from KST-LT-0217 with success T. Admin accounts are only allowed from IT admin workstations, so the credential is compromised. Reset it and review everywhere it was used.' },
          { q: 'Which server received the service binary over the ADMIN$ share? Give its host name or IP.', accept: ['kst-fs-01', '10.20.2.20'], hint: 'Packet Analyzer: the Tree Connect to ADMIN$ and File, Export Objects, SMB. Search: zeek:smb_mapping and zeek:smb_files.', explain: 'At 19:52 UTC KST-LT-0217 mapped \\\\10.20.2.20\\ADMIN$, wrote kbupd.exe (184,832 bytes, same SHA-1 as kbupd.dat), then called svcctl OpenSCManagerW, CreateServiceW and StartServiceW. KST-FS-01 began beaconing to 203.0.113.23 at 19:54:02 UTC.' },
          { q: 'What is the destination IP of the exfiltration?', accept: ['203.0.113.24', '203.0.113.24:443'], hint: 'sourcetype=zeek:conn local_resp=F | stats sum(orig_bytes) AS up BY id.orig_h, id.resp_h | sort - up', explain: '203.0.113.24 (upload.filedrop-mirror.example), not on any approved list and contacted by no other host. The 1.2 GB transfer from KST-BKP-01 to 198.51.100.230 is the approved nightly backup and is a decoy for anyone who only sorts by size.' },
          { q: 'How many megabytes did the server from task 7 send to that destination in total? Round to the nearest whole MB (1 MB = 1,000,000 bytes).', accept: ['304', '304 mb', '304mb', '304041984', '304,041,984'], hint: 'id.orig_h=<server IP> id.resp_h=<exfil IP> | stats sum(orig_bytes), or add up Seq bytes A to B in Conversations, TCP.', explain: 'Three uploads of 104,858,112, 104,861,184 and 94,322,688 bytes total 304,041,984 bytes, about 304 MB (290 MiB). Each response was under 10 KB. Reporting only the largest single connection would understate the loss by two thirds.' },
          { q: 'At what time (UTC, hh:mm) did the exfiltration start?', accept: ['02:13', '2:13', '02:13 utc', '0213', '02:13:05', '2027-02-11 02:13', '2027-02-11 02:13 utc', '2027-02-11 02:13:05'], hint: 'min(_time) of the connections to the exfil IP, or the first SYN in the analyzer with the UTC time format.', explain: '02:13:05 UTC on 2027-02-11, which is 20:13 CST on Wednesday evening. The three uploads ran back to back until about 02:49 UTC, after hours and before the 03:00 backup window.' }
        ]
      },
      check: { title: 'Week 5 exam', questions: [
        { q: "An analyst needs to capture only traffic to and from 10.20.2.20 on a busy link to keep the file small. Which filter should be used?", options: ['Display filter ip.addr == 10.20.2.20', 'Capture filter host 10.20.2.20', 'Display filter tcp.stream eq 0', 'Capture filter ip.addr == 10.20.2.20'], answer: 1, explain: "Capture filters use BPF syntax and decide what is saved. ip.addr is display filter syntax and is not valid as a capture filter." },
        { q: "A capture shows SYN from a client and RST, ACK from the server for port 22. What is the state of port 22?", options: ['Open', 'Filtered', 'Established', 'Closed'], answer: 3, explain: "A closed port answers SYN with RST, ACK. Open would be SYN, ACK; filtered would be no reply." },
        { q: "Which Wireshark feature rebuilds a file transferred over HTTP so it can be hashed?", options: ['Statistics > Conversations', 'Analyze > Expert Information', 'Statistics > Protocol Hierarchy', 'File > Export Objects > HTTP'], answer: 3, explain: "Export Objects carves files from HTTP, SMB, FTP-DATA, TFTP, IMF and DICOM sessions." },
        { q: "In TLS 1.3 traffic, which field remains visible to a network sensor and is MOST useful for identifying the destination service?", options: ['The SNI in the Client Hello', 'The server certificate subject', 'The HTTP Host header', 'The URI path'], answer: 0, explain: "SNI is sent in clear in the Client Hello unless Encrypted Client Hello is used. In TLS 1.3 the certificate is encrypted, and HTTP headers are always inside the tunnel." },
        { q: "What does the JA4 prefix t13d1516h2 tell an analyst?", options: ['Server certificate valid for 13 more days, issued by CA 15, HTTP/2', 'Thirteen Client Hellos in 15 seconds to 16 different servers', 'TCP, TLS 1.3, SNI present, 15 ciphers, 16 extensions, ALPN h2', 'Threat score 13 of 16, with the domain and HTTP/2 flags set'], answer: 2, explain: "The readable JA4 prefix encodes transport, TLS version, SNI presence, cipher and extension counts, and the first ALPN value." },
        { q: "Which Zeek field links a connection in conn.log to its entries in http.log, ssl.log and dns.log?", options: ['fuid', 'uid', 'flow_id', 'trans_id'], answer: 1, explain: "uid is the connection identifier shared across Zeek logs. fuid identifies files; flow_id is Suricata's equivalent." },
        { q: "A conn.log entry has conn_state REJ and history Sr. What happened?", options: ['The connection completed normally', 'No reply was received', 'The SYN was answered with a reset', 'The originator aborted an established connection'], answer: 2, explain: "REJ is a rejected attempt; history Sr is the originator's SYN followed by the responder's reset." },
        { q: "An analyst wants the bytes a workstation uploaded in each connection, as recorded by Zeek. Which field is it?", options: ['orig_bytes', 'resp_bytes', 'missed_bytes', 'resp_ip_bytes'], answer: 0, explain: "orig_bytes is the payload sent by the originator. When the workstation started the connection, that is its upload." },
        { q: "Which data source can show that a host talked to an IP six months ago, but cannot show the URL it requested?", options: ['Full PCAP kept for 3 days', 'Zeek http.log kept for 30 days', 'The browser history on a reimaged laptop', 'NetFlow or IPFIX records kept for a year'], answer: 3, explain: "Flow records keep who, when and how much for a long time, but no application content." },
        { q: "A host connects to the same external IP every 300 seconds plus or minus 30 seconds, with nearly identical byte counts, 24 hours a day. No other host contacts that IP. What BEST describes this?", options: ['Fast flux on the external domain', 'Beaconing with jitter', 'A slow SYN flood against the IP', 'DNS tunneling through the resolvers'], answer: 1, explain: "Regular interval with a small random spread, consistent sizes and one source host is a beacon with jitter." },
        { q: "RITA gives a source and destination pair a beacon score of 0.94. What should the analyst do next?", options: ['Confirm by reviewing intervals, data sizes, destination ownership and certificate details', 'Close it as a false positive, because fleet agents such as EDR always score that high', 'Block every destination IP that scored above 0.5 in the same report', 'Escalate it at once as a confirmed compromise, because any score above the 0.8 line is proof'], answer: 0, explain: "A high score is a lead for investigation, not a verdict. Fleet agents and update services can also score high." },
        { q: "Which Suricata rule header is written correctly?", options: ['alert $HOME_NET tcp any -> 4444 $EXTERNAL_NET (msg:"Outbound 4444"; sid:1000401;)', 'tcp alert $HOME_NET -> $EXTERNAL_NET:4444 (sid:1000401)', 'alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"Outbound 4444"; sid:1000401; rev:1;)', 'alert tcp any any <- any 4444 (msg:"Outbound 4444")'], answer: 2, explain: "The order is action, protocol, source address, source port, direction, destination address, destination port, then options ending with sid and rev. <- is not a valid direction." },
        { q: "In eve.json, which value of alert.severity represents the highest severity?", options: ['3', '1', '5', '10'], answer: 1, explain: "Suricata severity comes from classtype priority, and 1 is the highest." },
        { q: "A Suricata rule should catch POST requests whose User-Agent contains MSIE 8.0. Which keyword should come directly before content:\"MSIE 8.0\"?", options: ['http.uri;', 'http.request_body;', 'dns.query;', 'http.user_agent;'], answer: 3, explain: "Sticky buffers point the following content match at one field. http.user_agent targets the User-Agent header." },
        { q: "Which pattern in DNS logs MOST strongly suggests DNS tunneling?", options: ['Many A queries from many different hosts for the same popular CDN domain every few minutes', 'A short burst of NXDOMAIN answers for misspelled names after a user mistypes a URL', 'Regular MX queries from the mail server for partner domains', 'Hundreds of TXT queries with long random subdomains under one parent domain from one host'], answer: 3, explain: "Long encoded labels, one parent domain, high volume and TXT records point to data carried in DNS." },
        { q: "A laptop maps \\\\KST-FS-01\\ADMIN$, writes an executable, and dce_rpc.log shows svcctl CreateServiceW then StartServiceW. Which Windows event on KST-FS-01 should the endpoint team look for to confirm?", options: ['7045 a new service was installed', '4740 a user account was locked out', '4625 an account failed to log on', '1102 the audit log was cleared'], answer: 0, explain: "Remote service creation produces System event 7045 (and Security event 4697 when that auditing is on) on the target host." },
        { q: "Which observation BEST separates an approved nightly backup from data exfiltration?", options: ['The total size of the transfer compared with the day before', 'Whether the traffic is encrypted with TLS or sent in clear', 'Whether the destination and schedule match a documented, approved baseline', 'Whether the transfer uses TCP port 443 like the rest of the day\'s normal web traffic'], answer: 2, explain: "Both can be large, encrypted and on 443. A documented destination and schedule (a standing change) is what makes the backup normal." },
        { q: "An analyst finds 300,000,000 bytes sent to an unknown host. How should the report state the amount?", options: ['300 MiB (about 314 MB)', '300 MB (about 286 MiB)', '3 GB (about 2.8 GiB)', '30 MB (about 28.6 MiB)'], answer: 1, explain: "1 MB is 1,000,000 bytes, so it is 300 MB. In binary units it is about 286 MiB. State the unit you use." },
        { q: "During an investigation, the analyst confirms active C2 from two hosts and data leaving one of them. What should happen FIRST?", options: ['Finish and send the final report before taking any action on the hosts', 'Keep watching both hosts for 24 hours to learn more about the attacker, the tools and the data', 'Contain: isolate both hosts and block the C2 and exfil destinations, preserving evidence', 'Reimage both hosts right away so the malware is gone, skipping evidence collection to save time'], answer: 2, explain: "Active C2 and exfiltration call for containment now, with evidence preserved. Waiting lets more data leave; reimaging first destroys evidence." },
        { q: "Zeek logs show adm_jsmith authenticating over SMB from an engineering laptop. Kestrel policy allows adm_ accounts only from IT admin workstations. What is the BEST conclusion?", options: ['The adm_jsmith credential is likely compromised and must be reset and reviewed', 'Jordan Smith is probably working from a borrowed engineering laptop', 'NTLM logging on the sensor is misconfigured and shows the wrong user', 'This is normal behavior for an admin account that manages servers'], answer: 0, explain: "A privileged account used from a host that policy forbids, during an intrusion, is treated as compromised: reset it and review everywhere it authenticated." }
      ] },
      submit: { prompt: 'Write your network investigation report for Heartbeat. Use the structure from today\'s lesson: executive summary; scope and data sources (logs, sensor, time window, time zone, what you could not see); timeline in UTC and CST with the evidence for each event; findings for initial access and execution, command and control, discovery, lateral movement and exfiltration; indicators of compromise (IPs, domains, file names, hashes, certificate fingerprint, account); ATT&CK mapping with evidence; impact; recommendations for containment, eradication and detection; gaps and limitations.', minWords: 350, rubric: ['Patient zero, C2 (IP, domain, interval), lateral movement (account, target, method) and exfiltration (destination, bytes, time) are all correct and supported by named log evidence', 'Timeline is in UTC with CST, in order, and every row cites its log', 'The approved backup is explicitly ruled out and the exfiltration total is summed and stated with units', 'IOCs and ATT&CK techniques (for example T1105, T1071.001, T1046, T1021.002, T1569.002, T1078, T1041 or T1567) are listed with evidence', 'Recommendations are prioritized and gaps are stated honestly'], portfolio: true }
    }
  ]
});
