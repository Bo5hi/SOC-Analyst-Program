window.SOC_addTechniques([
  { id: 'T1133', name: 'T1133 External Remote Services' },
  { id: 'T1021.001', name: 'T1021.001 Remote Services: Remote Desktop Protocol' },
  { id: 'T1021.002', name: 'T1021.002 Remote Services: SMB/Windows Admin Shares' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' },
  { id: 'T1046', name: 'T1046 Network Service Discovery' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1210', name: 'T1210 Exploitation of Remote Services' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1595.002', name: 'T1595.002 Active Scanning: Vulnerability Scanning' }
]);

window.SOC_addAlerts([
  { id: 'w11-queue', week: 11, title: 'Vulnerability queue (Thursday scenario)', note: 'Thursday 2027-03-25, day shift. Vulnerability management tickets: some are real, some are the scanner being wrong, one was caused by the scanner. Open each ticket\'s Investigate links before you decide. Disposition: true positive = a real weakness or unauthorized activity that still needs action; benign true positive = the detection is right but the activity was authorized or expected; false positive = the finding or activity is not real. Severity = the Week 1 Kestrel severity standard; a ticket that duplicates one already open and escalated is P4 (it only needs a record and a link). Technique = what the activity is, or how an attacker would exploit the flaw (None if no technique applies). Model answers are shown after each submission.' }
], [
{
  id: 'KST-11101', set: 'w11-queue', time: '2027-03-25 07:42 CDT', source: 'Kestrel Vulnerability Scanner', toolSeverity: 'High',
  title: 'Critical finding: OpenSSH ssh-agent RCE (KCVE-2026-27702) on KST-ELASTIC-01',
  context: [['Host', 'KST-ELASTIC-01 10.20.3.16 (Ubuntu 22.04, Elastic Security)'], ['Scan', 'Q1 quarterly scan, non-credentialed, 2027-02-16'], ['Asset criticality', 'High']],
  evidence: `NVT:     OpenSSH < 9.3p2 ssh-agent Remote Code Execution (KCVE-2026-27702)
CVSS:    9.8   QoD: 80% (banner)   Port: 22/tcp
Result:  Installed version (from the service banner): OpenSSH_8.9p1 Ubuntu-3ubuntu0.13; Fixed version: 9.3p2
Owner:   "Distro backports the fix."`,
  pivots: [['Ubuntu tracker mirror', 'advisories/ubuntu-KCVE-2026-27702.txt on KST-VSCAN-01 lists the fixed package for each Ubuntu release.'], ['Credentialed re-scan, 24 March', 'Logged in to KST-ELASTIC-01 with svc_scan over SSH and read the package list.']],
  links: [
    { label: 'Check the package on KST-ELASTIC-01 (terminal)', tool: 'terminal', scenario: 'w11-pkgcheck' },
    { label: 'Compare the two scans in the scanner', tool: 'scanner', scenario: 'w11-disputed' }
  ],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1210'], escalate: false },
  explain: 'ssh kst-elastic-01 dpkg -l openssh-server shows 1:8.9p1-3ubuntu0.13, and the jammy fixed package for KCVE-2026-27702 is 1:8.9p1-3ubuntu0.6: dpkg --compare-versions says the installed package is newer. Ubuntu backported the fix without changing the upstream version in the banner, and the credentialed re-scan no longer reports it (it is Gone in the comparison). False positive, P4. Record the evidence and a scanner override scoped to this host and check, with an expiry date. Technique: None, or Exploitation of Remote Services (T1210), the attack the check was written to find.'
},
{
  id: 'KST-11102', set: 'w11-queue', time: '2027-03-25 08:05 CDT', source: 'External attack surface scan', toolSeverity: 'High',
  title: 'New internet-exposed RDP service on 203.0.113.18:3389',
  context: [['Public IP', '203.0.113.18 (Kestrel range; not on the published-services list)'], ['First seen', 'Weekly external scan, 2027-03-25 06:10 CDT'], ['Asset criticality', 'Unknown until the internal host is identified']],
  evidence: `External scan 2027-03-25 06:10 CDT (scan provider 198.51.100.252)
  203.0.113.18   3389/tcp  open  ms-wbt-server  Microsoft Terminal Services
Previous scan 2027-03-18: 203.0.113.18 no open ports
Perimeter firewall, last 6 hours: 1,412 inbound TCP/3389 sessions to 203.0.113.18 from 37 sources`,
  pivots: [['Firewall change log', 'NAT rule NAT-0412 added 2027-03-24 17:40 CDT by adm_jsmith: 203.0.113.18:3389 to an internal server. Comment: "historian vendor support, temporary".'], ['Change CHG-3187', 'Approved: vendor remote access to the plant historian through the VPN only. No NAT rule is in the plan.'], ['Windows Security log on the internal target', '1,380 events 4625 since 17:52 CDT for administrator, admin, hist_svc and other names, all from internet addresses. No 4624 from an internet address so far.']],
  links: [
    { label: 'Identify the host behind 203.0.113.18 (nmap rdp-ntlm-info)', tool: 'terminal', scenario: 'w11-thursday' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1133', 'T1110.001', 'T1110', 'T1021.001', 'T1021'], escalate: true },
  explain: 'sudo nmap -Pn -p 3389 --script rdp-ntlm-info 203.0.113.18 names the server behind the NAT rule: KST-HIST-01, the plant historian. An unapproved rule exposed RDP on a production server to the internet, and it is being password-guessed from 37 sources. There is no successful logon yet, so nothing is confirmed compromised (not P1), but an attack in progress against an exposed production server needs work within the hour. True positive, P2, escalate: remove NAT-0412 under an emergency change now, check KST-HIST-01 for any successful logon, review the targeted accounts, and give the vendor access through the VPN as CHG-3187 approved. External Remote Services (T1133) and Password Guessing (T1110.001) both fit.'
},
{
  id: 'KST-11103', set: 'w11-queue', time: '2027-03-25 08:30 CDT', source: 'Plant 1 service desk', toolSeverity: 'Medium',
  title: 'Shipping label printer froze during last night\'s scan',
  context: [['Device', 'PRN-SED-SHIP-02 10.30.4.25 (Plant 1 Sedalia, thermal label printer, dock 2)'], ['Reported by', 'Plant 1 shipping supervisor'], ['Asset criticality', 'Medium (no labels, no shipping)']],
  evidence: `Service desk: "Label printer on dock 2 froze at about 19:40 last night and printed pages of garbage.
               Power cycle fixed it. We lost about 40 minutes of shipping."
Scanner log, task "Plant 1 office - full and fast", 2027-03-24 19:00-21:31 CDT, source 10.20.5.40:
  19:38:52  10.30.4.25  vulnerability tests started (80/tcp, 515/tcp, 631/tcp, 9100/tcp)
  19:41:07  10.30.4.25  Host Stopped Responding During Scan`,
  pivots: [['Change CHG-3175', 'Approved the Plant 1 office scan for 24 March 19:00-22:00 CDT. The printer VLAN is not in its exclusion list.'], ['Printer vendor note', 'The firmware prints any raw data sent to 9100/tcp and is known to hang on malformed print-protocol probes.']],
  links: [
    { label: 'Open the scanner settings and exclusions', tool: 'scanner', scenario: 'w11-kestrel' }
  ],
  answer: { disposition: 'btp', severity: 'P3', techniques: ['none', 'T1595.002', 'T1595', 'T1046'], escalate: false },
  explain: 'The outage was real and the scanner caused it, during an approved scan from the approved source: a benign true positive, not an attack. Technique: None, or the scanning itself (Vulnerability Scanning, T1595.002, or Network Service Discovery, T1046). Authorized activity is normally P4 in the Kestrel standard; this one is P3 because a plant process stopped and it will happen again next month unless something changes. Actions: add the printer range (or at least 9100/tcp raw printing) to the scan exclusions, assess printers with a printer-safe policy or from the vendor\'s firmware list, and tell the CHG-3175 owner. This is the same lesson as the Modbus gateway on Monday: fragile devices belong on the exclusion list before the scan, not after.'
},
{
  id: 'KST-11104', set: 'w11-queue', time: '2027-03-25 09:05 CDT', source: 'Kestrel Vulnerability Scanner', toolSeverity: 'Medium',
  title: 'SSL/TLS certificate expired on KST-WSUS-01 8531/tcp',
  context: [['Host', 'KST-WSUS-01 10.20.2.60 (Windows Server Update Services)'], ['Port', '8531/tcp (WSUS over HTTPS)'], ['Asset criticality', 'Medium']],
  evidence: `NVT:     SSL/TLS: Certificate Expired   CVSS 5.0   QoD 99%
Result:  The certificate of the remote service expired on 2027-03-19 14:02:11 UTC.
         Subject: CN=kst-wsus-01.corp.kestrelmfg.example   Issuer: Kestrel Issuing CA 01`,
  pivots: [['WSUS console', 'Since 19 March, 212 servers and workstations report "last synchronization failed" with certificate errors.'], ['Owner', 'IT operations (Jordan Smith). No renewal request is open.']],
  links: [
    { label: 'Check the certificate yourself (nmap ssl-cert)', tool: 'terminal', scenario: 'w11-thursday' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none'], escalate: false },
  explain: 'sudo nmap -p 8531 --script ssl-cert 10.20.2.60 confirms "Not valid after: 2027-03-19T14:02:11". The finding is true. It is not an attack, but it matters more than its CVSS 5.0 suggests: 212 machines have not received updates for almost a week, so every patch the SOC is chasing this week is stuck. True positive, P3, a renewal request to IT operations today, and a check that clients sync again afterwards. Certificate expiry is better caught by monitoring 30 days ahead than by a vulnerability scan after the fact.'
},
{
  id: 'KST-11105', set: 'w11-queue', time: '2027-03-25 09:40 CDT', source: 'Kestrel Vulnerability Scanner', toolSeverity: 'High',
  title: 'Validated critical: Apache 2.4.49 path traversal (CVE-2021-41773) on KST-ERP-01',
  context: [['Host', 'KST-ERP-01 10.20.7.10 (ERP application server)'], ['Port', '8443/tcp, vendor-bundled web tier'], ['Asset criticality', 'Critical']],
  evidence: `NVT:     Apache HTTP Server 2.4.49 - 2.4.50 Path Traversal and RCE (CVE-2021-41773, CVE-2021-42013)
CVSS:    9.8   QoD 97% (credentialed scan)
Result:  Installed version: 2.4.49; Fixed version: 2.4.51;
         Installation path: C:\\Program Files\\KestrelERP\\web\\bin\\httpd.exe
CISA KEV: CVE-2021-41773 and CVE-2021-42013 are listed as known exploited`,
  pivots: [['Exposure', '8443/tcp is reachable from every corporate and Plant 1 user subnet (no ACL).'], ['Vendor bulletin KERP-2027-004', 'Upgrade to web tier 11.4, which bundles Apache 2.4.62.'], ['Owner', '"Windows Update keeps it patched."']],
  links: [
    { label: 'Run httpd.exe -v on KST-ERP-01 (terminal)', tool: 'terminal', scenario: 'w11-pkgcheck' },
    { label: 'Open the authenticated scan in the scanner', tool: 'scanner', scenario: 'w11-kestrel' }
  ],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1210'], escalate: true },
  explain: 'The binary on disk reports Apache/2.4.49 and Windows Update never services vendor-bundled Apache. A known-exploited path traversal and RCE on a critical server reachable from every user subnet is a true positive that cannot wait for the monthly sprint. Nothing shows it has been exploited, so it is not a confirmed compromise (P1), but a known-exploited flaw on a Critical server needs work within the hour: P2, escalate for an emergency change to web tier 11.4. Until it lands, restrict 8443/tcp to the subnets that need the ERP web tier and watch the web logs for /cgi-bin/ traversal patterns. The portal is reachable only from inside the network, so the technique is Exploitation of Remote Services (T1210), not Exploit Public-Facing Application (T1190), which ATT&CK reserves for internet-facing systems.'
},
{
  id: 'KST-11106', set: 'w11-queue', time: '2027-03-25 09:55 CDT', source: 'ERP vendor remote health check', toolSeverity: 'Medium',
  title: 'Vendor health check: outdated Apache httpd 2.4.49 on 10.20.7.10:8443',
  context: [['Host', '10.20.7.10 (KST-ERP-01)'], ['Reporter', 'KestrelERP vendor support, quarterly remote health check'], ['Asset criticality', 'Critical']],
  evidence: `KestrelERP Remote Health Check, 2027-03-25 09:31 CDT
Host 10.20.7.10  Port 8443  Finding: Apache httpd 2.4.49 is outdated (CVE-2021-41773, CVE-2021-42013)
Recommendation: upgrade the web tier to 11.4`,
  pivots: [['Ticket search: 10.20.7.10 8443', 'KST-11105, opened 09:40 today for the same host, port and CVEs, is escalated with an emergency change in progress.']],
  answer: { disposition: 'tp', severity: 'P4', techniques: ['T1210', 'none'], escalate: false },
  explain: 'The finding is true, but it is the same vulnerability on the same host and port as KST-11105, which is already escalated. Link the two tickets, attach the vendor\'s report to KST-11105 as supporting evidence (the vendor agrees on the fix), and close this one as a duplicate. P4, as the queue note says for duplicates: the risk is already rated and being worked on KST-11105, and this ticket only needs a record. No second escalation: two tickets for one problem split the evidence and double-count the metrics. Technique: the same as KST-11105 (T1210), or None for a duplicate.'
},
{
  id: 'KST-11107', set: 'w11-queue', time: '2027-03-25 10:20 CDT', source: 'Plant 1 firewall IPS', toolSeverity: 'Low',
  title: 'Port scan and service probes from 10.20.5.40 to Plant 1',
  context: [['Source', '10.20.5.40 (KST-VSCAN-01, vulnerability scanner)'], ['Destination', '10.30.0.0/16 (Plant 1 office network)'], ['Asset criticality', 'Medium']],
  evidence: `2027-03-24 19:00:41 to 21:30:58 CDT   1,246 alerts
Signatures: TCP port sweep, Nmap OS fingerprint probe, HTTP vulnerability probe (and 11 more scan signatures)
src 10.20.5.40 -> 312 hosts in 10.30.0.0/16, 1,000+ ports each`,
  pivots: [['Change CHG-3175', 'Plant 1 office scan from KST-VSCAN-01 (10.20.5.40), 24 March 19:00-22:00 CDT, approved by Priya Natarajan.'], ['Scanner task history', '"Plant 1 office - full and fast" ran 19:00-21:31 CDT.']],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['T1046', 'T1595', 'T1595.002', 'none'], escalate: false },
  explain: 'The IPS correctly saw scanning, and the scanning was the approved Plant 1 scan: right source, right range, inside the window. Benign true positive, P4; close it against CHG-3175. Do not suppress the signature for 10.20.5.40 permanently: the same alert outside the window, or from any other source, would be a real finding. A suppression scoped to the change window is fine.'
},
{
  id: 'KST-11108', set: 'w11-queue', time: '2027-03-25 10:58 CDT', source: 'SIEM correlation', toolSeverity: 'High',
  title: 'Scan service account svc_scan used from a workstation',
  context: [['Account', 'KESTREL\\svc_scan (scan credential; local administrator on servers through GPO)'], ['Source', '10.10.20.55 KST-FIN-WS-009 (Finance)'], ['Target', 'KST-FS-01 10.20.2.20']],
  evidence: `2027-03-25 10:51:14 CDT  EventCode 4624  LogonType 3  TargetUserName svc_scan  IpAddress 10.10.20.55  Computer KST-FS-01
2027-03-25 10:51:16 CDT  EventCode 5140  ShareName \\\\*\\C$  SubjectUserName svc_scan  IpAddress 10.10.20.55
Rule: svc_scan used from any source other than 10.20.5.40, or outside Mon/Tue 18:00-23:00 CDT`,
  pivots: [['Scanner', 'No scan task is running. The next scheduled scan is Monday evening.'], ['EDR, KST-FIN-WS-009', 'At 10:49 a PowerShell process ran: net use \\\\kst-fs-01\\c$ /user:KESTREL\\svc_scan'], ['Credential storage', 'The svc_scan password was last rotated in October 2026.']],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1078', 'T1078.002', 'T1021.002', 'T1021'], escalate: true },
  explain: 'The scan credential should only ever log on from 10.20.5.40 during the scan window. Here it was used from a finance workstation on a Thursday morning to open the C$ admin share on the file server. Whoever typed that command has a credential with administrator rights on every server. That is a confirmed compromise of a privileged account, which the Kestrel standard rates P1. True positive, P1, escalate: rotate svc_scan now (and update the scanner), investigate KST-FIN-WS-009 for how the password was obtained, and review every svc_scan logon in the last 30 days. Valid Accounts (T1078) and SMB/Windows Admin Shares (T1021.002) both fit.'
},
{
  id: 'KST-11109', set: 'w11-queue', time: '2027-03-25 11:30 CDT', source: 'Asset discovery (scan diff)', toolSeverity: 'Medium',
  title: 'Unmanaged host 10.20.9.201 in the server zone',
  context: [['IP', '10.20.9.201 (no CMDB record, no reverse DNS, no EDR agent)'], ['First seen', 'Discovery scan 2027-03-22'], ['Asset criticality', 'Unknown']],
  evidence: `Discovery diff, 2027-03-22 against 2027-02-15:
  NEW  10.20.9.201  22/tcp  OpenSSH 9.6p1 Ubuntu 3ubuntu13.5
                    8080/tcp Jetty 10.0.18
Switch port: KST-CORE-SW2 Gi1/0/37, server VLAN 209, static address (no DHCP lease)`,
  pivots: [['Proxy logs', '10.20.9.201 downloads Maven and npm packages every night from public repositories.'], ['EDR console', 'No agent has ever reported from this IP.']],
  links: [
    { label: 'Identify the web application (nmap http-title)', tool: 'terminal', scenario: 'w11-thursday' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['none'], escalate: false },
  explain: 'sudo nmap -p 8080 --script http-title 10.20.9.201 returns "Dashboard [Jenkins]": a build server someone set up without telling IT. Nothing here shows an attack, so no ATT&CK technique, but the detection is correct and the risk is real: build servers hold source code and deployment secrets, and this one has no EDR, no patching owner and no scan coverage. True positive, P3: find the owner (the nightly Maven and npm traffic points to a development team), then bring it into the CMDB, EDR and the scan scope, or shut it down.'
}
]);

window.SOC_WEEKS.push({
  n: 11,
  status: 'ready',
  title: 'Vulnerability management I: scanning and output analysis',
  goal: 'Run the right scan for a network, web app, container and cloud account, and separate real findings from false positives.',
  objectives: ['2.1', '2.2'],
  tools: ['Kestrel Terminal (nmap, ssh, dpkg, rpm, curl, checkov, trivy)', 'Kestrel Vulnerability Scanner', 'Kestrel Search', 'Kestrel JSON Query', 'SOC Console'],
  deliverable: 'Validated findings list',
  days: [
    {
      n: 1,
      title: 'Asset discovery and scan planning',
      learn: { html: `
<p>For ten weeks you have worked alerts: something already happened, and you decided what it meant. Vulnerability management works the other side of the clock. It finds the weaknesses an attacker would use before the attacker uses them. In the CySA+ blueprint this is Domain 2, Vulnerability Management, about a quarter of the exam. This week covers finding and validating weaknesses. Week 12 covers ranking them, fixing them and reporting on them.</p>
<p>Two terms first. A <strong>vulnerability</strong> is a weakness in software, configuration or process that a threat could exploit. A <strong>finding</strong> is one scanner result: one check, on one host, on one port. Many findings are vulnerabilities. Some are not, and Thursday is about proving which is which.</p>

<h4>The vulnerability management cycle</h4>
<ol>
<li><strong>Discover</strong> assets. You cannot scan a host you do not know exists.</li>
<li><strong>Scan</strong> them with the right tool, from the right place, with the right settings.</li>
<li><strong>Validate</strong> the results: confirm true positives and remove false positives.</li>
<li><strong>Prioritize</strong> by severity, exploitability and asset value (week 12).</li>
<li><strong>Assign</strong> each finding to the team that owns the system, with a due date.</li>
<li><strong>Remediate or mitigate</strong>: patch, reconfigure, or add a compensating control.</li>
<li><strong>Verify</strong> (retest) with a re-scan, then <strong>document and report</strong>. Then start again, because new hosts and new vulnerabilities appear every week.</li>
</ol>
<p>Exam questions may list the same cycle as Discover, Validate, Prioritize, Assign, Remediate/mitigate, Retest and Documentation. Scanning is folded into discovery and validation there; the order is what matters.</p>
<p>The SOC is involved at every step. Scans trip your IDS, so you need to know when they run. Findings feed your detections: a server with an unpatched remote code execution flaw deserves closer watching until it is fixed. And when an incident starts, the first question is often "was that host vulnerable, and since when?"</p>

<h4>Asset discovery and inventory</h4>
<p>An <strong>asset inventory</strong> is the list of every device, system and application the organization owns or runs, with the facts needed to protect it. CIS Controls v8 puts this first for a reason: Control 1 is Inventory and Control of Enterprise Assets, Control 2 is Inventory and Control of Software Assets, and Continuous Vulnerability Management only comes in at Control 7.</p>
<p>No single source is complete, so analysts reconcile several:</p>
<table>
<tr><th>Source</th><th>What it knows</th><th>Blind spot</th></tr>
<tr><td>CMDB (configuration management database)</td><td>Official asset records: owner, role, criticality</td><td>Only what someone remembered to enter; goes stale</td></tr>
<tr><td>Active Directory computer objects</td><td>Every domain-joined Windows host</td><td>Linux, appliances, cloud, unmanaged devices</td></tr>
<tr><td>DHCP leases</td><td>Which MAC had which IP and when</td><td>Statically addressed servers</td></tr>
<tr><td>EDR and MDM consoles</td><td>Every host with an agent</td><td>Everything without an agent, which is exactly what you worry about</td></tr>
<tr><td>Cloud APIs (AWS Config, EC2 describe calls)</td><td>Cloud resources in accounts you can see</td><td>Accounts nobody told you about</td></tr>
<tr><td>Active network scan</td><td>Whatever answers on the wire right now</td><td>Hosts that are off, or that drop probes</td></tr>
<tr><td>Passive discovery (Zeek conn logs, switch ARP and MAC tables, OT monitoring)</td><td>Whatever talks on the network</td><td>Silent hosts; only sees segments where a sensor listens</td></tr>
</table>
<p>Reconciling a scan against the CMDB gives three outcomes:</p>
<ul>
<li><strong>In the CMDB and seen by the scan:</strong> normal. Check that the services match the role.</li>
<li><strong>Seen by the scan, not in the CMDB:</strong> an unknown asset, often called shadow IT. It has no recorded owner, so nobody patches it, it may have no EDR, and its logs are not in the SIEM. Find the owner before you do anything else, and treat it as suspicious until you do. Attackers also add hosts: a small Linux box plugged into a server switch is a classic implant.</li>
<li><strong>In the CMDB, not seen:</strong> the host may be retired, powered off, moved to a new IP, or blocking the scanner's discovery probes. Each needs a different fix, so find out which.</li>
</ul>
<p>The attributes that make an inventory useful for security are: owner, business function, criticality, data classification, operating system, network zone, internet exposure, maintenance window, and scan policy (standard, credentialed, or excluded with a reason).</p>
<div class="callout"><strong>Analyst tip:</strong> an unknown host found by your own scan is a finding in its own right. Open a ticket for it even if it has no vulnerabilities. "Nobody owns this" is a risk.</div>

<h4>Planning a scan: scope and rules of engagement</h4>
<p>A vulnerability scan sends thousands of probes at production systems. Done carelessly it crashes devices, locks accounts and floods the SOC with alerts. Done without permission it can break policy, contracts or the law. Every scan therefore runs under a written plan, often called the <strong>rules of engagement</strong>:</p>
<table>
<tr><th>Element</th><th>What it says</th><th>Kestrel example</th></tr>
<tr><td>Authorization</td><td>Who approved the scan, in writing</td><td>CISO Priya Natarajan and each system owner sign the quarterly plan</td></tr>
<tr><td>Scope</td><td>Exact ranges, hosts and URLs in scope</td><td>Servers 10.20.0.0/16 and DMZ 172.16.10.0/24</td></tr>
<tr><td>Exclusions</td><td>What is never scanned, and why</td><td>OT network 10.50.0.0/16: passive monitoring only</td></tr>
<tr><td>Window</td><td>When the scan may run</td><td>Mondays 18:00 to 22:00 Central, ending before the 22:00 backup jobs on KST-BKP-01</td></tr>
<tr><td>Source</td><td>Which IPs the scan comes from</td><td>KST-VSCAN-01 10.20.5.40, so the SOC can tag its alerts as benign true positives</td></tr>
<tr><td>Intensity</td><td>Timing, rate limits, which checks are enabled</td><td>Safe checks only, no brute force, no denial-of-service checks</td></tr>
<tr><td>Credentials</td><td>Which accounts the scanner uses</td><td><code>svc_scan</code>, vaulted, allowed to log on only from 10.20.5.40</td></tr>
<tr><td>Contacts and stop condition</td><td>Who to call and how to halt the scan</td><td>Any owner can call the SOC to stop the scan; the SOC pauses the task on KST-VSCAN-01</td></tr>
<tr><td>Data handling</td><td>Where results are stored and who can read them</td><td>Reports are Confidential: they are a map of every weakness</td></tr>
</table>
<p>Third parties need their own permission. A SaaS provider's servers are not yours to scan, even if your data lives there. Cloud providers publish testing policies; AWS lets customers assess listed services in their own accounts without asking first, but some activities, such as denial-of-service testing, are excluded.</p>

<h4>Exclusions and fragile systems</h4>
<p>Some systems cannot take a normal scan. The worst case is <strong>operational technology (OT)</strong>: programmable logic controllers (PLCs), human-machine interfaces (HMIs) and safety systems that run physical processes. Many have small, old network stacks. A full port scan or a malformed probe can freeze a PLC, and a frozen PLC on a pump assembly line is a safety and production event, not an IT ticket. In OT, availability and safety come before confidentiality.</p>
<p>Kestrel's rule: the OT network 10.50.0.0/16 is never actively scanned from IT. Its inventory comes from passive OT monitoring, vendor documentation and assessments approved by the plant during planned downtime. The jump hosts KST-OT-JMP-01 and -02 are Windows systems and can take a careful credentialed scan in an agreed window.</p>
<p>Other fragile or sensitive systems:</p>
<ul>
<li><strong>Printers:</strong> probes sent to raw print port 9100/tcp can print pages of garbage.</li>
<li><strong>Medical devices, building controls, VoIP and other embedded or IoT devices:</strong> weak stacks, vendor support contracts that forbid scanning.</li>
<li><strong>Busy production systems:</strong> the ERP server at month-end close, a database during payroll.</li>
<li><strong>Domain controllers:</strong> robust, but brute-force checks against them lock real accounts.</li>
<li><strong>Load balancers and firewalls:</strong> a fast scan can fill connection tables.</li>
</ul>
<p>Exclude by listing ranges in the scanner (Nmap uses <code>--exclude</code> or <code>--excludefile</code>). Every exclusion needs an owner, a reason and a review date, because every exclusion is a blind spot that an attacker does not respect.</p>

<h4>Types of scan</h4>
<table>
<tr><th>Choice</th><th>Option A</th><th>Option B</th></tr>
<tr><td>Perspective</td><td><strong>External:</strong> from the internet, against public IPs (203.0.113.10, 203.0.113.12). Shows the attack surface strangers see.</td><td><strong>Internal:</strong> from inside the network. Shows what an attacker who already has a foothold, or an insider, can reach.</td></tr>
<tr><td>Where the code runs</td><td><strong>Agentless:</strong> the scanner probes over the network. Covers anything with an IP, including printers and switches.</td><td><strong>Agent-based:</strong> a small agent on the host collects data and reports in. Covers laptops that are rarely on the corporate network; adds no scan traffic.</td></tr>
<tr><td>Touching the target</td><td><strong>Active:</strong> sends probes and reads replies. Thorough, but has impact.</td><td><strong>Passive:</strong> watches existing traffic and infers software and versions. No impact, so it suits OT, but it only sees what talks.</td></tr>
<tr><td>Access level</td><td><strong>Non-credentialed:</strong> the attacker's view from the network. Relies on banners and remote behavior.</td><td><strong>Credentialed:</strong> logs in over SSH or SMB and reads installed packages, registry and configuration. Finds far more, with fewer false positives (Tuesday).</td></tr>
<tr><td>Purpose</td><td><strong>Discovery scan:</strong> which hosts and services exist.</td><td><strong>Vulnerability or compliance scan:</strong> which weaknesses exist, or how far configuration is from a standard such as a CIS Benchmark.</td></tr>
</table>

<h4>Segmentation changes what you see</h4>
<p>A scanner only sees what the network lets it reach. If a firewall sits between the scanner and a target, ports the firewall blocks show as filtered, and services behind them are never tested. That is a false negative: the vulnerability is there, the scan says nothing.</p>
<ul>
<li>Place a scan engine in each major zone, or create a documented firewall rule that lets the scanner through.</li>
<li>An intrusion prevention system may block or alter scan traffic. Allowlisting the scanner gives a true picture of the hosts, but it also means the scan no longer tests what the IPS would stop.</li>
<li>Network address translation and load balancers can put several hosts behind one IP, so one "host" in the report may be many.</li>
<li>Remote sites over thin WAN links, such as Plant 2 in Rolla, need rate limits or a local scan engine.</li>
<li>Segmentation is also a control you can test: an internal scan from the user network that reaches the OT range is itself a finding.</li>
</ul>

<h4>How often to scan</h4>
<ul>
<li><strong>Risk-based:</strong> internet-facing systems weekly or continuously; internal servers at least monthly; laptops through agents.</li>
<li><strong>Event-driven:</strong> after a significant change, after a patch cycle (to verify the patches landed), and when a new critical vulnerability is announced in a product you run.</li>
<li><strong>Compliance minimums:</strong> PCI DSS v4.0 requires internal scans at least once every three months (requirement 11.3.1), external scans by an Approved Scanning Vendor (ASV) at least once every three months (requirement 11.3.2), and rescans after significant changes. CIS Controls v8 asks for automated scans at least quarterly. NIST SP 800-53 covers scanning in control RA-5, Vulnerability Monitoring and Scanning.</li>
</ul>

<h4>Special considerations</h4>
<ul>
<li><strong>Scan impact:</strong> bandwidth, CPU on old hosts, log volume, junk records created by web form tests, and account lockouts from brute-force checks. Start slow, watch, then tune.</li>
<li><strong>Sensitive systems:</strong> agree windows with owners, use safe checks, and have the stop procedure ready.</li>
<li><strong>Regulatory requirements:</strong> PCI DSS for card data, HIPAA risk analysis for health data, contracts with customers. The regulation often sets frequency and evidence requirements.</li>
<li><strong>The SOC is a stakeholder:</strong> a scan looks like reconnaissance (ATT&amp;CK T1595 Active Scanning). If the SOC is not told, it will investigate your scanner. If it is told, an alert from 10.20.5.40 inside the window is a benign true positive, and an alert from anywhere else is not.</li>
</ul>

<h4>Nmap for discovery</h4>
<p>Nmap (Network Mapper) is the free standard for host discovery, port scanning, service version detection, OS fingerprinting and scripted checks. Vulnerability scanners run their own port scanners, but every analyst reads Nmap output, and you will often use it to check a scanner's claim by hand.</p>
<table>
<tr><th>Option</th><th>What it does</th></tr>
<tr><td><code>-sn</code></td><td>Host discovery only, no port scan (a "ping sweep"). On the local Ethernet segment Nmap uses ARP when run with privileges.</td></tr>
<tr><td><code>-sS</code></td><td>TCP SYN scan, the default with root or administrator rights. Sends SYN; SYN/ACK means open, RST means closed. It never completes the handshake, so it is called half-open.</td></tr>
<tr><td><code>-sT</code></td><td>TCP connect scan, the default without privileges. Completes the handshake through the operating system, so the target application is more likely to log it.</td></tr>
<tr><td><code>-sU</code></td><td>UDP scan. Slow, because no reply is ambiguous; many ports show <code>open|filtered</code>.</td></tr>
<tr><td><code>-sV</code></td><td>Probes open ports to identify the service and version.</td></tr>
<tr><td><code>-O</code></td><td>OS fingerprinting. Most reliable when it finds at least one open and one closed port.</td></tr>
<tr><td><code>-p 22,443</code>, <code>-p-</code></td><td>Specific ports, or all 65,535. The default is the 1,000 most common ports, so services on unusual ports are missed without <code>-p-</code>.</td></tr>
<tr><td><code>-Pn</code></td><td>Skip host discovery and treat every target as up. Use it when hosts drop ping and discovery probes. Slower, because every address gets a full scan.</td></tr>
<tr><td><code>-T0</code> to <code>-T5</code></td><td>Timing templates from paranoid to insane. <code>-T3</code> is the default. <code>-T4</code> is common on fast internal networks. <code>-T0</code> and <code>-T1</code> are very slow, used to slip under IDS thresholds.</td></tr>
<tr><td><code>-oN</code>, <code>-oG</code>, <code>-oX</code>, <code>-oA</code></td><td>Normal, greppable and XML output. <code>-oA name</code> writes all three: name.nmap, name.gnmap, name.xml.</td></tr>
<tr><td><code>--exclude</code>, <code>--excludefile</code>, <code>-iL</code></td><td>Skip hosts; read targets from a file.</td></tr>
<tr><td><code>-A</code></td><td>Shortcut for <code>-O -sV -sC --traceroute</code>.</td></tr>
</table>
<p>Nmap reports each port in one of six states:</p>
<table>
<tr><th>State</th><th>Meaning</th></tr>
<tr><td>open</td><td>An application is accepting connections.</td></tr>
<tr><td>closed</td><td>The host answered (TCP RST), but nothing listens there. The host is reachable.</td></tr>
<tr><td>filtered</td><td>No answer, or an ICMP unreachable: a firewall is dropping probes. Nmap cannot tell whether a service is there.</td></tr>
<tr><td>unfiltered</td><td>Reachable, but open or closed is unknown (seen with ACK scans).</td></tr>
<tr><td>open|filtered, closed|filtered</td><td>Nmap cannot decide between the two, common in UDP scans.</td></tr>
</table>

<h4>Reading Nmap output</h4>
<p>Here is one host from Kestrel's Monday scan, in normal (<code>.nmap</code>) format:</p>
<pre class="data">Nmap scan report for kst-app-01.corp.kestrelmfg.example (10.20.7.40)
Host is up (0.0052s latency).
Not shown: 65533 closed tcp ports (reset)
PORT    STATE SERVICE  VERSION
22/tcp  open  ssh      OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)
443/tcp open  ssl/http nginx 1.18.0 (Ubuntu)
Device type: general purpose
Running: Linux 4.X|5.X
OS details: Linux 4.15 - 5.19
Network Distance: 2 hops</pre>
<ul>
<li>The report line shows the reverse DNS name, then the IP. A host with no name is worth a second look in a server range.</li>
<li><strong>Not shown: 65533 closed tcp ports (reset)</strong> means the host sends resets for unused ports: no host firewall. A Windows server that shows <code>filtered tcp ports (no-response)</code> has its firewall on, which is good, but OS detection then warns that its results may be unreliable.</li>
<li>The VERSION column comes from <code>-sV</code>. Read it carefully. "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13" is two facts: the upstream version (8.9p1) and the Ubuntu package revision (3ubuntu0.13). Tuesday shows why the second one matters.</li>
<li>A service name ending in <code>?</code>, such as <code>microsoft-ds?</code>, is a guess from the port number, not a confirmed match.</li>
<li><strong>Service Info</strong> lines carry host names and OS hints extracted from banners.</li>
</ul>
<p>The greppable (<code>.gnmap</code>) file puts each host on one line, which makes counting easy:</p>
<pre class="data">Host: 10.20.7.40 (kst-app-01.corp.kestrelmfg.example)	Ports: 22/open/tcp//ssh//OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 (Ubuntu Linux; protocol 2.0)/, 443/open/tcp//ssl|http//nginx 1.18.0 (Ubuntu)/	Ignored State: closed (65533)	OS: Linux 4.15 - 5.19

grep "3389/open" kst-servers-2027-03-22.gnmap | cut -d" " -f2
Select-String -Path .\\kst-servers-2027-03-22.gnmap -Pattern "3389/open" | Measure-Object</pre>
<p>The first command lists every IP with RDP open; the PowerShell line counts them on a Windows workstation. Kestrel Terminal on the scanner gives you the same grep, cut and sort, and <code>-oG -</code> sends greppable output straight into a pipe: <code>sudo nmap -p 3389 --open 10.20.0.0/20 -oG - | grep -c 3389/open</code>.</p>
<div class="callout"><strong>Exam tip:</strong> know the defaults. SYN scan (<code>-sS</code>) with privileges, connect scan (<code>-sT</code>) without; top 1,000 ports unless you say <code>-p-</code>; <code>-Pn</code> when hosts ignore ping; <code>filtered</code> means a firewall, <code>closed</code> means a reachable host with nothing listening. If a question says a scan "missed" a service behind a firewall, the answer is usually scanner placement or a firewall rule, not a different scan flag.</div>
` },
      lab: {
        title: 'Discover the server range from the scanner and reconcile it against the CMDB',
        intro: `<p>Monday 2027-03-22, 21:52 Central (CDT, UTC-5). Kestrel's scanner KST-VSCAN-01 finished its full discovery scan of 10.20.0.0/20 at 21:47. You are logged on to the scanner in Kestrel Terminal: the saved scan is in <code>~/scans</code>, the CMDB extract for the server zone is <code>~/cmdb/cmdb-servers.csv</code> and the draft rules of engagement are in <code>~/roe</code>. Nmap on this host runs through Kestrel's scan guard, which refuses anything outside the approved scope, so you can experiment safely.</p>
<p>Your job: run your own discovery, reconcile what answers against the CMDB, explain every gap, and work out what must be excluded or put on hold before Tuesday's vulnerability scans. Then look at the same network through the Vulnerability Scanner's targets, policies, alive tests and exclusions.</p>`,
        tools: [
          { id: 'terminal', scenario: 'w11-nmap', label: 'Open a shell on KST-VSCAN-01' },
          { id: 'scanner', scenario: 'w11-kestrel', label: 'Open the Vulnerability Scanner' }
        ],
        steps: [
          { text: 'In the terminal, read README.txt and the draft rules of engagement, then the first and last lines of the saved .nmap file: command, options, excluded address and hosts up.', min: 5 },
          { text: 'Run nmap -sS without sudo and read the error. Then run your own ping sweep of 10.20.0.0/20 twice: once as yourself (nmap -sn) and once with sudo, both excluding the scanner, saving the sudo run with -oG (tasks 1 and 2).', min: 8 },
          { text: 'Reconcile your sudo sweep against cmdb/cmdb-servers.csv in both directions with cut, sort and grep -v -x -f: live hosts with no CMDB record, and CMDB servers that did not answer (tasks 3 and 4).', min: 10 },
          { text: 'Investigate the two unknown hosts: grep the saved .gnmap for their services, then run one targeted NSE script against the one that is not an OT device (tasks 5 and 6).', min: 8 },
          { text: 'Re-scan the CMDB server that did not answer on its license ports with -Pn, and read its CMDB note to explain the result (task 7).', min: 6 },
          { text: 'Count RDP exposure across the zone with a live scan (-p 3389 --open, -oG -) and check it against the saved file; find the ERP server\'s web port with -sV -p- (tasks 8 and 9).', min: 8 },
          { text: 'Try one scan the guard should refuse (the OT network, --script vuln, or service probes against the Modbus device) and note the reason it gives.', min: 3 },
          { text: 'In the Vulnerability Scanner, open Settings (target groups, credentials, exclusions) and Policies, then use New Scan to run Host discovery against the server zone with the default alive test and again with "Consider alive". Compare the host counts and find the extra host (task 10).', min: 8 },
          { text: 'Draft the exclusion and hold list for Tuesday\'s vulnerability scans, each entry with a reason. Keep it for the Submit step.', min: 6 }
        ],
        files: [
          { name: 'kst-servers-2027-03-22.nmap', path: 'data/labs/w11/kst-servers-2027-03-22.nmap', note: 'The saved discovery scan, normal output (also in ~/scans on KST-VSCAN-01).' },
          { name: 'kst-servers-2027-03-22.gnmap', path: 'data/labs/w11/kst-servers-2027-03-22.gnmap', note: 'The same scan in greppable format, one line per host per section.' }
        ],
        tasks: [
          { q: 'Your sudo ping sweep of 10.20.0.0/20 with --exclude 10.20.5.40: how many hosts are up?', accept: ['22', 'twenty-two', 'twenty two', '22 hosts'], hint: 'sudo nmap -sn 10.20.0.0/20 --exclude 10.20.5.40, then read the last line.', explain: '22 hosts up out of 4,095 addresses (4,096 minus the excluded scanner). The saved full scan from 19:00 reports the same 22, so nothing appeared or disappeared during the evening.' },
          { q: 'Run the same sweep without sudo (nmap -sn 10.20.0.0/20 --exclude 10.20.5.40). How many hosts are up now?', accept: ['14', 'fourteen', '14 hosts'], hint: 'Same command, no sudo. Read the last line.', explain: '14. Without root, Nmap cannot send ICMP or raw TCP probes, so its discovery falls back to TCP connections to ports 80 and 443. Windows servers whose firewalls drop both ports (the domain controllers, file, SQL, WSUS, jump, backup and ERP servers) look down. Discovery run without privileges silently undercounts; always check how a scan was run before trusting its host count.' },
          { q: 'How many live IPs in your sweep have no CMDB record?', accept: ['2', 'two', '2 hosts'], hint: 'grep Up sweep.gnmap | cut -d" " -f2 | sort > live.txt; cut -d, -f2 cmdb/cmdb-servers.csv | tail -n +2 | sort > cmdb.txt; grep -v -x -f cmdb.txt live.txt', explain: '10.20.7.77 and 10.20.9.201 answered but have no CMDB record and no reverse DNS name. Each needs an owner before anything else.' },
          { q: 'Which CMDB server did not answer the sweep, although it is neither the excluded scanner nor decommissioned? Give the asset name.', accept: ['kst-lic-01', '10.20.2.70', 'kst-lic-01 10.20.2.70', 'kst-lic-01.corp.kestrelmfg.example', 'kst-lic-01 (10.20.2.70)'], hint: 'grep -v -x -f live.txt cmdb.txt lists three IPs. Read the CMDB notes for each.', explain: 'Three CMDB IPs did not answer: 10.20.5.40 (the scanner, excluded on purpose), 10.20.2.50 (KST-PRINT-01, decommissioned under CHG-3110: retire the CMDB record) and 10.20.2.70, KST-LIC-01, which is in service but blocks ICMP and only accepts traffic from Engineering.' },
          { q: 'Which unregistered IP answers on 502/tcp (Modbus) and must go on the scan hold list?', accept: ['10.20.7.77'], hint: 'grep 502 scans/kst-servers-2027-03-22.gnmap. Do not probe it again: the guard will tell you why.', explain: '10.20.7.77 runs Modbus on 502/tcp, BusyBox telnet on 23/tcp and lighttpd on 80/tcp, with an embedded Linux OS guess and the host name GW-4ETH: an industrial protocol gateway sitting in the server range. Treat it as an OT device: discovery only, find its owner (probably plant engineering) and ask why it is outside the OT network. The scan guard already blocks service and script probes against it.' },
          { q: 'Run --script http-title against 8080/tcp on the other unregistered host. Which application does the title name?', accept: ['jenkins', 'dashboard [jenkins]', 'jenkins dashboard'], hint: 'sudo nmap -p 8080 --script http-title 10.20.9.201', explain: 'The title is "Dashboard [Jenkins]": a self-hosted Jenkins build server on Jetty, with no CMDB record, no DNS name and no EDR. Build servers hold source code and deployment credentials, which makes an unmanaged one a priority: find the owner, then bring it under management or remove it.' },
          { q: 'Scan the in-service CMDB server from task 4 with -Pn on its license ports, 27000-27010/tcp. Which state does Nmap report for those ports?', accept: ['filtered'], hint: 'sudo nmap -Pn -p 27000-27010 followed by that server\'s IP from the CMDB extract', explain: 'Filtered: no answer at all. -Pn got Nmap past host discovery, but the host firewall still drops the scanner because it only allows Engineering 10.10.30.0/24. The lasting fix is a firewall rule for 10.20.5.40 (or an agent on the host); until then every scan of KST-LIC-01 is a false negative.' },
          { q: 'How many hosts in the server zone expose RDP (3389/tcp)?', accept: ['12', 'twelve', '12 hosts'], hint: 'sudo nmap -p 3389 --open 10.20.0.0/20 --exclude 10.20.5.40 -oG - | grep -c 3389/open, then check with grep -c "3389/open" on the saved .gnmap.', explain: 'Twelve Windows servers expose 3389/tcp: KST-DC-01, KST-DC-02, KST-CA-01, KST-FS-01, KST-SQL-01, KST-EXCH-HYB-01, KST-WSUS-01, KST-JUMP-01, KST-BKP-01, KST-ERP-01, KST-MES-01 and KST-HIST-01. RDP on every server is common but worth questioning: admin access should come through KST-JUMP-01.' },
          { q: 'On which TCP port does KST-ERP-01 run Apache httpd 2.4.49?', accept: ['8443', '8443/tcp', 'tcp/8443', 'port 8443'], hint: 'sudo nmap -sV -p- 10.20.7.10', explain: '8443/tcp shows "Apache httpd 2.4.49 ((Win64) OpenSSL/1.1.1k)", the ERP vendor\'s bundled web tier. Apache 2.4.49 is the release with the path traversal flaw CVE-2021-41773, so this banner goes straight onto Tuesday\'s validation list.' },
          { q: 'In the Vulnerability Scanner, run Host discovery against the server zone with the "Consider alive" test (global exclusions on). How many hosts are up?', accept: ['23', 'twenty-three', 'twenty three', '23 hosts'], hint: 'New Scan, Host Discovery template: target group "Server zone 10.20.0.0/20"; under DISCOVERY set the alive test to Consider alive. Compare with the default alive test.', explain: '23 instead of 22. "Consider alive" skips the ping and probes every address, so KST-LIC-01 (10.20.2.70) appears, with no open ports from the scanner. It is the scanner\'s version of Nmap\'s -Pn, with the same cost: on a large range it scans every empty address.' }
        ]
      },
      check: { questions: [
        { q: 'Kestrel\'s discovery scan finds a Linux host at 10.20.9.201 that has no CMDB record, no DNS name and no EDR agent. What should the analyst do FIRST?', options: ['Run an aggressive vulnerability scan against it immediately to see what it exposes', 'Block its IP at the core firewall until someone complains that a service broke', 'Identify the owner and purpose of the host and open a ticket for an unmanaged asset', 'Add it to the scan exclusion list so it stops cluttering reports until someone claims it'], answer: 2, explain: 'An unknown asset is a finding in its own right. Find out who owns it and why it exists before acting; it may be legitimate shadow IT or an implant. Blocking it blind could break a business process, and excluding it would hide it.' },
        { q: 'The plant engineering manager asks the SOC to "include the PLC network in the weekly vulnerability scan." What is the BEST response?', options: ['Use passive monitoring and vendor-approved assessments during planned downtime instead of routine active scans', 'Scan it with -T5 so the scan finishes quickly and spends less time touching each PLC', 'Scan it with the same credentialed policy as the server range, so results can be compared across every Kestrel site', 'Scan it only with UDP during the night shift to reduce the load on the controllers'], answer: 0, explain: 'PLCs can freeze or fault under active probes, and the consequence is physical. Passive discovery and carefully planned assessments are the safe approach for OT. A faster scan makes the problem worse.' },
        { q: 'An Nmap scan reports a known server as down. The analyst knows the server blocks ICMP. Which option lets Nmap scan it anyway?', options: ['-sn', '-sU', '-O', '-Pn'], answer: 3, explain: '-Pn skips host discovery and treats the target as up. -sn does the opposite: discovery only, no port scan.' },
        { q: 'A junior analyst runs Nmap without administrator rights and asks why the target\'s web server logged full connections from the scanner. Why?', options: ['Nmap always completes the TCP handshake, whatever privileges it runs with', 'Without privileges Nmap uses a TCP connect scan (-sT), which completes the handshake', 'The -sV option was not used, so Nmap could not stop at the SYN/ACK', 'The target had a host firewall that forced Nmap to finish every connection'], answer: 1, explain: 'The SYN scan needs raw packet privileges. Without them Nmap falls back to a connect scan, which completes the three-way handshake through the OS, so applications can log it.' },
        { q: 'Nmap shows 3389/tcp as filtered on a Windows server. What does this mean?', options: ['No reply came back; a firewall is likely dropping the probes', 'RDP is running and accepting connections', 'The host answered with a reset, so nothing listens on 3389', 'The port is open but the version is unknown'], answer: 0, explain: 'Filtered means Nmap got no answer (or an ICMP unreachable), so it cannot tell whether a service is there. Closed means a reset came back from a reachable host.' },
        { q: 'Kestrel processes card payments on a system in scope for PCI DSS v4.0. Which scanning arrangement meets the external scanning requirement?', options: ['An internal credentialed scan once a year by Kestrel\'s own security team, plus a rescan after any failed result or major change', 'A passive scan of the payment network every month, with results kept for the annual assessor', 'External scans by an Approved Scanning Vendor at least once every three months, plus external scans after significant changes', 'A single external scan by any qualified employee in the month before the annual PCI audit'], answer: 2, explain: 'PCI DSS v4.0 requirement 11.3.2 calls for external ASV scans at least once every three months, and external scans are also required after significant changes. Internal scans are a separate requirement (11.3.1).' },
        { q: 'Most Kestrel sales staff work from home and rarely connect to the VPN. Which approach BEST keeps their laptops\' vulnerability data current?', options: ['Weekly agentless network scans of the VPN pool 10.60.0.0/16 during business hours', 'Agent-based scanning that reports in whenever the laptop has internet access', 'An external scan of 203.0.113.5, the egress address all remote traffic uses', 'Passive scanning at the internet edge to fingerprint each laptop\'s traffic'], answer: 1, explain: 'Agents collect data on the host and report when connected to the internet, so a laptop that is never on the corporate network is still assessed. Network scans only see a laptop while it is connected.' },
        { q: 'A vulnerability scan from the server zone shows only ports 80 and 443 on every DMZ host, while local checks on those hosts show SSH and SNMP listening. What is the MOST likely cause?', options: ['The scan used the wrong timing template, so slower services on the DMZ hosts timed out', 'SSH and SNMP cannot be detected by a vulnerability scanner, only by local checks on the host', 'The DMZ hosts run agent-based scanning, so the network scan skips their other services', 'The firewall between the server zone and the DMZ filters other ports from the scanner'], answer: 3, explain: 'Segmentation hides services from a scanner on the wrong side of a firewall. The fix is a scan engine in the DMZ or a documented firewall rule for the scanner; until then the scan has false negatives.' },
        { q: 'During a scheduled scan the SOC receives 60 IDS alerts for port scanning from 10.20.5.40 at 19:15 on a Monday. The rules of engagement name that IP and a Monday 18:00-22:00 window. How should the alerts be closed?', options: ['True positive, escalate to Tier 2 as active reconnaissance', 'False positive, and disable the IDS rule for that sensor', 'Benign true positive, referencing the approved scan plan', 'False negative, because the IDS should have blocked it'], answer: 2, explain: 'The IDS correctly saw scanning, and the scan was authorized, which makes it a benign true positive. Do not disable the rule: the same alert from any other source or outside the window would matter.' },
        { q: 'Kestrel\'s quarterly plan includes a full scan of the server zone. Which change should trigger an additional scan outside that schedule?', options: ['A new ERP web tier is deployed to production', 'A new employee joins the finance team and gets a laptop', 'The SOC changes shift times', 'An IDS signature update'], answer: 0, explain: 'Significant changes, such as new internet- or user-facing services, should be scanned when they go live. Waiting for the next quarterly scan leaves an untested system in production.' }
      ] },
      submit: {
        prompt: 'Write the scan plan (rules of engagement) for Tuesday\'s credentialed vulnerability scan of Kestrel\'s server zone. Include: authorization (who signs), scope, the exclusion list with a reason for each entry (use what you found in the lab), the scan window and why, the scan source and credentials, intensity settings, who is notified and how the scan is stopped, and how often this scan should repeat. End with the two unknown hosts and what you want done about each.',
        minWords: 250,
        rubric: ['Scope and exclusions are specific (ranges and IPs), and the OT network and 10.20.7.77 are excluded with reasons', 'Window avoids the backup jobs and names a stop procedure and contacts', 'Scan source, credentials and SOC notification are stated', 'Frequency is justified by risk or compliance', 'Both unknown hosts have a clear next action and owner search']
      }
    },
    {
      n: 2,
      title: 'Infrastructure scanners: credentialed scans and validation',
      learn: { html: `
<p>Nmap tells you what is listening. A vulnerability scanner goes further: it decides which of those services, and which software installed behind them, has a known weakness. Today you learn how the two scanners named in the CySA+ objectives, Tenable Nessus and Greenbone (OpenVAS), structure their results, why a credentialed scan finds far more than an unauthenticated one, and how to prove whether a finding is real.</p>

<h4>How a vulnerability scanner works</h4>
<ol>
<li><strong>Discovery:</strong> find live hosts, like <code>nmap -sn</code>.</li>
<li><strong>Port scan and service detection:</strong> find open ports and identify products and versions, like <code>-sV</code>.</li>
<li><strong>Checks:</strong> run the tests that apply to what was found. Nessus calls each test a <strong>plugin</strong>; Greenbone calls it an <strong>NVT</strong> (Network Vulnerability Test). Both come from a <strong>feed</strong> that the vendor updates daily, so a scanner with a stale feed misses new vulnerabilities.</li>
<li><strong>Report:</strong> one result per check, per host, per port, with severity and evidence.</li>
</ol>
<p>Checks work in different ways, and the way a check works decides how much you can trust it:</p>
<table>
<tr><th>Check type</th><th>How it decides</th><th>Trust</th></tr>
<tr><td>Version or banner check</td><td>Reads a version string (SSH banner, HTTP Server header) and compares it with the vulnerable range</td><td>Lowest. Banners can be wrong, hidden or misleading.</td></tr>
<tr><td>Remote probe (safe check)</td><td>Sends a harmless request that only a vulnerable service answers in a certain way</td><td>High, if the probe is specific</td></tr>
<tr><td>Configuration check</td><td>Asks the service what it supports: TLS versions, ciphers, SMB signing</td><td>High: it observed the behavior directly</td></tr>
<tr><td>Local (credentialed) check</td><td>Logs in and reads installed package versions, registry keys and file versions</td><td>High: it reads the real installed version</td></tr>
<tr><td>Exploit check</td><td>Actually triggers the flaw</td><td>Proof, but can crash the service. Disabled by "safe checks".</td></tr>
</table>

<h4>Nessus result structure</h4>
<p>Nessus (Tenable) is the most widely used commercial scanner. Nessus Essentials is a free edition limited to 16 IP addresses, which is enough for a home lab. Common scan templates include Host Discovery, Basic Network Scan, Advanced Scan, Credentialed Patch Audit and Web Application Tests. Every Nessus result has the same parts:</p>
<table>
<tr><th>Field</th><th>What it tells you</th></tr>
<tr><td>Plugin ID and name</td><td>Which check fired. The ID is how you look the check up, tune it or write an exception.</td></tr>
<tr><td>Plugin family</td><td>Grouping such as Ubuntu Local Security Checks, Windows : Microsoft Bulletins, Web Servers, General.</td></tr>
<tr><td>Severity</td><td>Critical, High, Medium, Low or Info. By default it comes from the CVSS base score.</td></tr>
<tr><td>CVSS score and vector</td><td>The base score (for example 9.8) and the vector string behind it.</td></tr>
<tr><td>VPR</td><td>Tenable's own Vulnerability Priority Rating, which adds threat activity. Week 12 compares this kind of score with EPSS.</td></tr>
<tr><td>CVE</td><td>The Common Vulnerabilities and Exposures identifiers the plugin covers.</td></tr>
<tr><td>Synopsis and description</td><td>What the weakness is.</td></tr>
<tr><td>Solution</td><td>The fix: upgrade, patch, configuration change.</td></tr>
<tr><td>Plugin output</td><td>The evidence: the version it saw, the file it read, the response it got. <strong>Always read this before you accept or dispute a finding.</strong></td></tr>
<tr><td>Exploit available, publication dates</td><td>Whether public exploit code exists, when the plugin and the patch were published.</td></tr>
</table>
<p>One informational plugin matters more than its severity suggests: <strong>Nessus Scan Information</strong> (plugin 19506). Its output includes a line such as <code>Credentialed checks : yes</code> or <code>Credentialed checks : no</code>. If it says no on a host you meant to scan with credentials, every result for that host is the outside view only.</p>

<h4>Greenbone and OpenVAS</h4>
<p>Greenbone is the open-source scanner family. <strong>OpenVAS</strong> is the scanner engine; the Greenbone Vulnerability Manager (gvmd) manages targets, tasks and results; the Greenbone Security Assistant is the web interface. Kestrel runs it on KST-VSCAN-01. The vocabulary:</p>
<ul>
<li><strong>Target:</strong> hosts, a port list, and the credentials to use (SSH, SMB, ESXi, SNMP).</li>
<li><strong>Scan config:</strong> which NVT families to run. "Full and fast" is the usual default.</li>
<li><strong>Task:</strong> a target plus a scan config plus a schedule. Running a task produces a <strong>report</strong>.</li>
<li><strong>Result:</strong> one NVT on one host and port, with CVSS, severity, QoD, solution type, summary, specific result (the evidence) and the NVT's OID (its unique ID).</li>
<li><strong>Override:</strong> changes a result's severity for a defined scope, including setting it to False Positive. <strong>Note:</strong> attaches a comment.</li>
</ul>
<p>Greenbone adds a field Nessus does not show: <strong>QoD</strong>, Quality of Detection, a percentage that says how reliable the detection method is.</p>
<table>
<tr><th>QoD</th><th>Detection type</th><th>Example</th></tr>
<tr><td>100%</td><td>exploit</td><td>The flaw was triggered</td></tr>
<tr><td>99% / 98%</td><td>remote_vul / remote_app</td><td>A remote probe got a vulnerable response; TLS protocol tests</td></tr>
<tr><td>97%</td><td>package, registry</td><td>Credentialed check of installed packages or registry</td></tr>
<tr><td>95%</td><td>remote_active</td><td>Active checks such as SSH algorithm negotiation</td></tr>
<tr><td>80%</td><td>remote_banner, executable_version</td><td>Version from a banner, or from a file version</td></tr>
<tr><td>70%</td><td>remote_analysis</td><td>Inference from remote behavior</td></tr>
<tr><td>30%</td><td>remote_banner_unreliable, package_unreliable</td><td>Version information known to be unreliable, such as backport-prone banners</td></tr>
</table>
<p>The default report view hides results below QoD 70%. That keeps noise down, but it also means a "clean" report may contain hidden low-QoD results worth a look.</p>
<p>Greenbone results use severity classes from the CVSS score. In the exports this week: High 7.0 to 10.0, Medium 4.0 to 6.9, Low 0.1 to 3.9, and Log for informational results (CVSS 0.0; the Kestrel console labels these Info). The CVSS v3 qualitative scale that Nessus and most reports use splits the top band further: Critical 9.0 to 10.0, High 7.0 to 8.9. The Kestrel Vulnerability Scanner console uses the CVSS v3 scale, so a 9.8 is Critical in the console but High in the Greenbone CSV export of the same scan. When you count "serious" findings across tools, count CVSS 7.0 and up, not a label.</p>

<h4>Credentialed versus non-credentialed</h4>
<div class="lesson-video" data-video="w11d2-credentialed-scans"></div>
<p>A <strong>non-credentialed</strong> scan sees what an outside attacker sees: open ports, banners, protocol behavior. A <strong>credentialed</strong> (authenticated) scan logs in, over SSH for Linux and SMB/WMI for Windows, and reads the system directly.</p>
<table>
<tr><th>Question</th><th>Non-credentialed</th><th>Credentialed</th></tr>
<tr><td>Is the installed OpenSSH package patched?</td><td>Guesses from the banner</td><td>Reads the exact package version</td></tr>
<tr><td>Is the browser, Java or 7-Zip on this server out of date?</td><td>Cannot see it: no listening port</td><td>Reads it from the registry or package list</td></tr>
<tr><td>Is the kernel vulnerable to local privilege escalation?</td><td>Cannot see it</td><td>Reads the running kernel version</td></tr>
<tr><td>Is a vulnerable library (libxml2, openssl) installed and used by apps?</td><td>Only if a network service reveals it</td><td>Yes</td></tr>
<tr><td>Is the host configured to a benchmark (password policy, audit settings)?</td><td>No</td><td>Yes (compliance audits)</td></tr>
<tr><td>What does an outside attacker see?</td><td>Yes, exactly that</td><td>Also yes, plus everything inside</td></tr>
</table>
<p>The result is predictable: a credentialed scan finds several times more true vulnerabilities and fewer false positives. Both have a place. The non-credentialed scan shows exposure; the credentialed scan shows the real patch state. Most programs run credentialed scans internally and non-credentialed scans from the outside.</p>
<p>Making credentialed scanning work:</p>
<ul>
<li><strong>Windows:</strong> an account that is a local administrator on the targets (usually through a domain group), with the Remote Registry service, administrative shares (ADMIN$) and WMI reachable from the scanner. Host firewalls must allow the scanner.</li>
<li><strong>Linux:</strong> an SSH account, ideally with a key, and sudo rights for the commands the checks need.</li>
<li><strong>Protect the credential:</strong> a dedicated account (<code>svc_scan</code> at Kestrel), stored in a vault, allowed to log on only from the scanner, never a domain admin, never used interactively.</li>
<li><strong>Check that it worked:</strong> Nessus Scan Information (<code>Credentialed checks : yes</code>), Greenbone's "Authenticated Scan / LSC Info Consolidation" result, and the absence of "login failed" results.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> the scan account is a powerful credential that touches every server. Build a detection for it: Windows logon events (4624) or failures (4625) for <code>svc_scan</code> from any source other than 10.20.5.40, or outside the scan window, deserve an alert. An attacker who steals a scanner credential has an admin key to the estate.</div>

<h4>Validating findings</h4>
<p>In scan results the outcome words from week 1 mean:</p>
<ul>
<li><strong>True positive:</strong> the scanner reports a vulnerability and it is really there.</li>
<li><strong>False positive:</strong> the scanner reports a vulnerability that is not there.</li>
<li><strong>False negative:</strong> a vulnerability is there and the scanner said nothing. Causes: failed credentials, filtered ports, a service on a non-standard port that was not scanned, a stale feed, a check disabled by safe-check settings, or a host left out of scope.</li>
<li><strong>True negative:</strong> no vulnerability, no finding.</li>
</ul>
<p>Validation methods, from cheapest to most intrusive:</p>
<ol>
<li><strong>Read the evidence</strong> in the plugin output or specific result. What exactly did the scanner see?</li>
<li><strong>Compare with the credentialed result</strong> for the same host.</li>
<li><strong>Check on the host:</strong> installed package version, file version, configuration.</li>
<li><strong>Check the vendor or distribution advisory</strong> for the fixed version on that platform.</li>
<li><strong>Re-test the one claim</strong> with a targeted tool, such as an Nmap script.</li>
<li><strong>Proof of exploitation</strong> only with explicit authorization, in a window, ideally on a non-production copy.</li>
</ol>

<h4>Backported patches: the classic false positive</h4>
<p>Enterprise Linux distributions (Ubuntu, Debian, Red Hat Enterprise Linux and its rebuilds, SUSE) promise stability within a release. Instead of upgrading OpenSSH from 8.9p1 to 9.8p1 in the middle of Ubuntu 22.04's life, Ubuntu takes the security fix from the newer version and <strong>backports</strong> it into its own 8.9p1 package. The upstream version stays 8.9p1. Only the package revision changes.</p>
<pre class="data">Banner the scanner sees:   SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13
Upstream fix:              OpenSSH 9.8p1
Ubuntu 22.04 fixed package: 1:8.9p1-3ubuntu0.10
Installed package:          1:8.9p1-3ubuntu0.13   (newer than the fixed package)</pre>
<p>A banner check compares 8.9p1 with 9.8p1 and reports the server as vulnerable. The server is patched. That is a false positive, and owners of Linux servers see it constantly, which is why they push back on scan reports.</p>
<p>How to check, on the host:</p>
<pre class="data"># Debian and Ubuntu
dpkg -l openssh-server
apt changelog openssh-server | grep -i cve
dpkg --compare-versions 1:8.9p1-3ubuntu0.13 ge 1:8.9p1-3ubuntu0.10 &amp;&amp; echo patched

# Red Hat family
rpm -q openssh-server
rpm -q --changelog openssh-server | grep CVE-</pre>
<p>Then look the CVE up in the distribution's tracker (Ubuntu CVE tracker, Debian security tracker, Red Hat CVE database). Each lists, per release, a status such as fixed in a given package version, needed, deferred, or not affected. Compare the installed version with the fixed version using the package manager's rules, not by eye: <code>0ubuntu0.10</code> is newer than <code>0ubuntu0.6</code>, even though "1" sorts before "6" as text.</p>
<p>Backporting cuts both ways. The same banner trick can hide a real problem: if the installed package is older than the distribution's fixed package, the host is vulnerable, whatever the owner believes about backports.</p>
<p>Other common false-positive causes:</p>
<ul>
<li><strong>Code not present:</strong> the vulnerable feature does not exist in the installed build. nginx gained HTTP/3 support in 1.25.0, so a flaw in the HTTP/3 module cannot affect an nginx 1.18 package, whatever its banner says. Distribution trackers mark this "not affected".</li>
<li><strong>Wrong product behind the port:</strong> a load balancer, reverse proxy or WAF answers for the server behind it.</li>
<li><strong>Feature disabled:</strong> the vulnerable module is installed but not loaded. Be careful here: many teams treat this as a true positive with lower risk, because someone can enable it later.</li>
</ul>
<p>A compensating control (a WAF rule, a firewall restriction) does <strong>not</strong> make a finding false. The vulnerability is real; the risk is lower. Record it as a valid finding with a mitigation, not as a false positive.</p>

<h4>Nmap NSE for targeted validation</h4>
<p>The Nmap Scripting Engine runs Lua scripts against targets. Scripts belong to categories: <code>default</code>, <code>safe</code>, <code>intrusive</code>, <code>vuln</code>, <code>discovery</code>, <code>auth</code>, <code>brute</code>, <code>exploit</code>, <code>dos</code> and others. <code>-sC</code> runs the default set. <code>--script vuln</code> runs every vulnerability script, and some of those are intrusive, so on production use <code>--script "vuln and safe"</code> or name the one script you need.</p>
<pre class="data">nmap -p 445 --script smb2-security-mode 10.20.2.20
Host script results:
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled but not required

nmap -p 445 --script smb-security-mode 10.20.2.20
  (SMBv1 only: reports message_signing, account_used, authentication_level)

nmap -p 22 --script ssh2-enum-algos 10.20.6.20
nmap -sV -p 443 --script ssl-enum-ciphers 172.16.10.10</pre>
<p><code>smb-security-mode</code> speaks SMBv1, so on a modern server with SMBv1 disabled it returns nothing; <code>smb2-security-mode</code> is the one that answers for SMB2 and SMB3. <code>ssl-enum-ciphers</code> lists every TLS version and cipher the server accepts and grades each cipher from A to F, with warnings such as "64-bit block cipher 3DES vulnerable to SWEET32 attack" (CVE-2016-2183). Its last line, <code>least strength</code>, is the grade of the weakest cipher offered.</p>

<h4>Beyond servers: appliances, hypervisors and network devices</h4>
<p>Servers are the easy part. Other infrastructure needs its own approach:</p>
<ul>
<li><strong>Network devices</strong> (switches, routers, firewalls, VPN appliances such as KST-VPN-01): most cannot take an SSH-based package check, but scanners can log in to many of them over SSH or read them with SNMPv3 credentials to get the exact firmware version. Without that, findings rest on banners and web-interface fingerprints. Vendor security advisories are the source of truth for which firmware is fixed.</li>
<li><strong>Hypervisors</strong> (Kestrel's three ESXi hosts): one vulnerable hypervisor exposes every virtual machine on it. Scanners support ESXi credentials; check the build number against the vendor advisory, not just the major version.</li>
<li><strong>Appliances and vendor-bundled software:</strong> the ERP web tier, backup software, printers. The OS patch process does not touch them. Each needs an owner who tracks the vendor's advisories.</li>
<li><strong>The scanner itself:</strong> KST-VSCAN-01 holds credentials to everything and a map of every weakness. Patch it, restrict who can log in to it, and forward its logs to the SIEM.</li>
</ul>
<p>Finally, keep the feed current. A scanner checks only for what its feed knows. When a major vulnerability is announced, confirm that the feed has the new check before you report "no affected hosts".</p>

<h4>Recording the decision</h4>
<p>A validation is only useful if the next analyst can see why you decided. For each disputed finding record: the finding (scanner, check ID, host, port), the verdict, the evidence (command and output, tracker entry), who validated it and when, and the action. Then record it in the scanner: a Greenbone override or a Nessus plugin rule, scoped to that host and that check, with an expiry date. A global "false positive" rule for a check hides the same flaw on the next host where it is real.</p>
<div class="callout"><strong>Exam tip:</strong> when a question says a scan report shows far fewer findings than expected on a host, or many version-based findings on a patched Linux server, think credentials first. Failed or missing credentials cause false negatives and banner-based false positives. When it asks for the BEST way to reduce false positives across the estate, the answer is usually credentialed scanning, not tuning out the checks.</div>
` },
      lab: {
        title: 'Unauthenticated vs authenticated in the scanner, then validate six findings on the hosts',
        intro: `<p>On Tuesday 2027-03-23 KST-VSCAN-01 ran two scans against six servers: once without credentials (18:02-18:58 CDT) and once with the <code>svc_scan</code> credentials (19:41-21:38 CDT). Both are in the Vulnerability Scanner's history as "KST servers - unauthenticated" and "KST servers - authenticated"; times in the console are UTC. Compare them first.</p>
<p>Then the owners pushed back. Six findings are disputed (<code>~/validation/disputes.txt</code> on KST-VSCAN-01). Validate each one yourself from the scanner host: read the installed package over SSH (<code>dpkg -l</code> on Ubuntu, <code>rpm -q</code> on Red Hat), compare versions with <code>dpkg --compare-versions</code>, check a module or binary on the host, or re-test the condition from the network with one named NSE script. Distribution and vendor advisories are in <code>~/validation/advisories</code>. Identifiers that start with K (KCVE-, KUSN-, KERP-) are fictional course identifiers; CVE-2021-41773, CVE-2021-42013 and CVE-2016-2183 are the real flaws.</p>`,
        tools: [
          { id: 'scanner', scenario: 'w11-kestrel', label: 'Open the Vulnerability Scanner' },
          { id: 'terminal', scenario: 'w11-pkgcheck', label: 'Open a shell on KST-VSCAN-01 (validation)' }
        ],
        steps: [
          { text: 'In the scanner, open "KST servers - unauthenticated", go to its Vulnerabilities tab and filter severity to Critical and High; then do the same for "KST servers - authenticated" (tasks 1 and 2).', min: 6 },
          { text: 'On the authenticated scan\'s Hosts tab, find the host with the most Critical and High results combined (task 3).', min: 4 },
          { text: 'On the Hosts tab of the authenticated scan, read the Auth column, and open the login result for the host where it failed (task 4).', min: 5 },
          { text: 'Compare the two scans on the History tab. Open one Gone banner result and one New local package result and compare their QoD and detection method (task 5).', min: 6 },
          { text: 'In the terminal, read disputes.txt and the advisory for finding 1. Read the installed openssh-server package on KST-WEB-01 over SSH and compare it with the jammy fixed version using dpkg --compare-versions (task 6).', min: 6 },
          { text: 'Validate finding 2 from the network with nmap --script smb2-security-mode (task 7).', min: 4 },
          { text: 'Validate finding 3 by running the bundled httpd.exe -v on KST-ERP-01 over SSH and reading the vendor bulletin (task 8).', min: 4 },
          { text: 'Validate finding 4 with nmap -sV --script ssl-enum-ciphers on 443/tcp (task 9).', min: 4 },
          { text: 'Validate finding 5: is the HTTP/3 module compiled into nginx on KST-WEB-01 (nginx -V), and what does the tracker say (task 10)?', min: 5 },
          { text: 'Validate finding 6 on the Red Hat host with rpm -q and rpm -q --changelog, against the Red Hat advisory list (task 11).', min: 5 },
          { text: 'Back in the scanner, mark the false positives you proved as false positives for that host only, with your evidence written in, and open the Report.', min: 5 },
          { text: 'Write one line per disputed finding: verdict, deciding evidence, action. You will use it in Submit.', min: 4 }
        ],
        files: [
          { name: 'kst-gvm-unauth-2027-03-23.csv', path: 'data/labs/w11/kst-gvm-unauth-2027-03-23.csv', note: 'Results export of the unauthenticated scan, 38 results (the same results as the scanner history). Opens as a lookup in Kestrel Search.' },
          { name: 'kst-gvm-auth-2027-03-23.csv', path: 'data/labs/w11/kst-gvm-auth-2027-03-23.csv', note: 'Results export of the authenticated scan, 77 results.' }
        ],
        tasks: [
          { q: 'How many Critical and High results (CVSS 7.0 or higher) does the unauthenticated scan report?', accept: ['8', 'eight'], hint: 'Vulnerabilities tab of "KST servers - unauthenticated", Filter: severity Critical and High only. Read the result count above the table.', explain: 'Eight: 1 Critical (the Apache path traversal on KST-ERP-01, CVSS 9.8) and 7 High. The Greenbone CSV export counts all eight as High, because Greenbone\'s High band runs 7.0 to 10.0. Five of them are banner-based version checks (QoD 80%) for OpenSSH and nginx.' },
          { q: 'How many Critical and High results (CVSS 7.0 or higher) does the authenticated scan report?', accept: ['25', 'twenty-five', 'twenty five'], hint: 'Same filter on the authenticated scan.', explain: '25: 2 Critical and 23 High, more than three times as many. The difference is mostly local package and Windows file-version checks the unauthenticated scan could not run.' },
          { q: 'Which host has the most Critical and High results combined in the authenticated scan?', accept: ['kst-erp-01', '10.20.7.10'], hint: 'Hosts tab: add the purple Critical and red High segments of each bar.', explain: 'KST-ERP-01 has 7 (1 Critical, 6 High): the Apache path traversal, two missing Windows cumulative update findings, .NET, Java, 7-Zip and Firefox ESR. The unauthenticated scan saw only one of them, the Apache banner.' },
          { q: 'On which host did the authenticated scan fail to log in? Give the IP.', accept: ['10.20.7.40', 'kst-app-01'], hint: 'Hosts tab, Auth column, or search the Vulnerabilities tab for "Login Failed".', explain: '10.20.7.40 (KST-APP-01) has "SSH Login Failed For Authenticated Checks" and no LSC Info Consolidation result. Its authenticated results are really unauthenticated: the banner findings remain and no package checks ran. From the terminal, ssh svc_scan@kst-app-01 is refused because the svc_scan key was never deployed there. Fix the key and re-scan.' },
          { q: 'What QoD does the scanner give the Ubuntu local package checks in the authenticated scan?', accept: ['97%', '97', '97 percent'], hint: 'Open any "Ubuntu: Security Advisory" result.', explain: 'Package checks carry QoD 97% because they read the installed package version over SSH. The banner-based OpenSSH and nginx checks carry 80%.' },
          { q: 'Disputed finding 1 (OpenSSH KCVE-2026-31877 on KST-WEB-01): true positive or false positive?', accept: ['false positive', 'fp', 'false'], hint: 'ssh kst-web-01 dpkg -l openssh-server, then dpkg --compare-versions INSTALLED ge FIXED && echo patched || echo vulnerable', explain: 'False positive. The banner shows upstream 8.9p1, but the installed package 1:8.9p1-3ubuntu0.13 is newer than the jammy fixed package 1:8.9p1-3ubuntu0.10: Ubuntu backported the fix. The authenticated scan agrees: it does not report KCVE-2026-31877 on KST-WEB-01. Comparing by eye is risky (0ubuntu0.13 against 0ubuntu0.10 is easy, 0ubuntu0.10 against 0ubuntu0.6 is not); dpkg --compare-versions applies the real rules.' },
          { q: 'Disputed finding 2 (SMB signing on KST-FS-01): true positive or false positive?', accept: ['true positive', 'tp', 'true'], hint: 'sudo nmap -p 445 --script smb2-security-mode 10.20.2.20', explain: 'True positive. smb2-security-mode reports "Message signing enabled but not required". Enabled is not enough: the server must require signing to stop relay attacks. The GPO may not be linked to the OU that holds KST-FS-01. The same script against a domain controller shows "enabled and required", which is what the owner thought they had.' },
          { q: 'Disputed finding 3 (Apache on KST-ERP-01): true positive or false positive?', accept: ['true positive', 'tp', 'true'], hint: 'ssh kst-erp-01 \'"C:\\Program Files\\KestrelERP\\web\\bin\\httpd.exe" -v\' and advisories/kerp-2027-004.txt', explain: 'True positive. The binary on disk reports Apache/2.4.49, and Windows Update does not service software bundled by an application vendor. The fix is the vendor\'s web tier 11.4. With CVSS 9.8 on a critical ERP server, this goes to the top of the list.' },
          { q: 'Disputed finding 4 (TLS 1.0 on KST-WEB-01): true positive or false positive?', accept: ['true positive', 'tp', 'true'], hint: 'sudo nmap -sV -p 443 --script ssl-enum-ciphers 172.16.10.10', explain: 'True positive. The server prefers TLS 1.3 when the client supports it, but it still accepts TLSv1.0, including the 3DES suite that ssl-enum-ciphers flags for SWEET32 (least strength C). Supporting a strong protocol does not remove a weak one.' },
          { q: 'Disputed finding 5 (nginx HTTP/3 KCVE-2026-44120 on KST-WEB-01): true positive or false positive?', accept: ['false positive', 'fp', 'false'], hint: 'ssh kst-web-01 nginx -V 2>&1 | grep -o http_v3_module, and advisories/ubuntu-KCVE-2026-44120.txt', explain: 'False positive. The flaw is in the HTTP/3 module, which did not exist before nginx 1.25.0. The installed 1.18.0 build has no http_v3_module (it has http_v2_module), and Ubuntu marks every release "Not affected (code not present)". Record the evidence and add a host-scoped override.' },
          { q: 'Disputed finding 6 (OpenSSH KCVE-2026-29114 on KST-SPLUNK-01, Red Hat): true positive or false positive?', accept: ['false positive', 'fp', 'false'], hint: 'ssh kst-splunk-01 rpm -q openssh-server, then compare with advisories/redhat-openssh-advisories.txt', explain: 'False positive. rpm -q shows openssh-server-8.7p1-38.el9_4.4, which is the Red Hat fixed package for KCVE-2026-29114, and rpm -q --changelog openssh-server names the backported fix. Red Hat keeps the upstream 8.7p1 version string, so the banner check can never tell. dpkg does not exist on Red Hat; the release after the hyphen is what changes.' }
        ]
      },
      check: { questions: [
        { q: 'A non-credentialed scan reports "OpenSSH < 9.8p1 remote code execution" on an Ubuntu 22.04 server. The banner reads SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13. What should the analyst do FIRST?', options: ['Open an emergency change to upgrade OpenSSH to 9.8p1 from source, since the banner proves the server is vulnerable', 'Mark the finding as a false positive, because Ubuntu always backports fixes into its packages', 'Disable SSH on the server until the vendor confirms which OpenSSH version it needs', 'Compare the installed openssh-server package version with the fixed version in the Ubuntu CVE tracker'], answer: 3, explain: 'Ubuntu backports fixes, so the banner alone proves nothing either way. Compare the installed package with the distribution\'s fixed version. Assuming a false positive without checking is as wrong as assuming a true positive, and building OpenSSH from source breaks the distribution\'s patch stream.' },
        { q: 'Kestrel re-scans the server zone with credentials. Findings rise from 38 to 77, and Critical and High results from 8 to 25. What BEST explains the increase?', options: ['The credentialed scan used a more aggressive timing template, so fewer checks timed out on the busy production servers', 'The credentialed scan read installed packages, file versions and the registry, finding software with no listening port', 'Credentialed scans report more false positives, because they trust every package version string they read', 'The feed was updated between the two scans, adding new checks that the first scan did not have'], answer: 1, explain: 'A credentialed scan sees local software (browsers, Java, libraries, kernels) and exact package versions that the network view cannot see. It typically finds more true vulnerabilities and fewer false positives.' },
        { q: 'In a Nessus report, the "Nessus Scan Information" output for KST-APP-01 includes "Credentialed checks : no", although the scan policy had SSH credentials. What does this mean for the results on that host?', options: ['They are complete and can be trusted, because the scan policy still contained the SSH credentials', 'They show only the network view; local vulnerabilities are missing and banner-based false positives are likely', 'The host is not vulnerable to anything local, because a failed login means no local packages exist', 'The scanner skipped the host entirely, so it should be removed from the report until the next scan'], answer: 1, explain: 'If credentials failed, only remote checks ran. Expect false negatives for local software and banner-based false positives. Fix the credential and re-scan before reporting on that host.' },
        { q: 'A Greenbone result has QoD 30%. Which statement is MOST accurate?', options: ['It is a confirmed exploit result that the scanner verified by safely triggering the flaw, so no validation is needed', 'It is a credentialed package check that read the installed version over SSH', 'It means the CVSS score is 3.0, so the finding is Low severity and can wait', 'It comes from an unreliable detection method, is hidden by the default QoD 70% filter, and needs validation'], answer: 3, explain: 'QoD measures detection reliability, not severity. 30% marks unreliable methods, such as banners known to be affected by backports. Default report views hide anything under 70%.' },
        { q: 'The SOC sees Windows logon event 4624 for KESTREL\\svc_scan on KST-FS-01 from 10.10.20.55, a finance workstation, at 14:10 on a Wednesday. The scanner is 10.20.5.40 and scans run Monday and Tuesday evenings. What is the BEST assessment?', options: ['Suspicious: the scan credential is in use from an unexpected source outside the window; investigate it as possible credential theft', 'Benign: the scan account logs on to every server, so a logon to KST-FS-01 is expected at any time', 'False positive: event 4624 never records the source IP of a network logon, so the 10.10.20.55 value must come from another log source', 'No action: finance workstations run inventory scans with svc_scan, so this matches a routine job'], answer: 0, explain: 'The scan account should only log on from the scanner during the window. Use from a workstation suggests the credential was stolen. Investigate the workstation and consider rotating the credential.' },
        { q: 'An analyst wants to confirm whether KST-FS-01 requires SMB signing for SMB2 and SMB3 connections. Which command fits BEST?', options: ['nmap -p 445 --script smb-security-mode 10.20.2.20', 'nmap -sU -p 445 10.20.2.20', 'nmap -p 445 --script smb2-security-mode 10.20.2.20', 'nmap -p 445 --script ssl-enum-ciphers 10.20.2.20'], answer: 2, explain: 'smb2-security-mode reports signing for SMB2 and SMB3. smb-security-mode uses SMBv1 and returns nothing useful when SMBv1 is disabled. SMB runs over TCP, and ssl-enum-ciphers tests TLS.' },
        { q: 'A new analyst plans to run "nmap --script vuln" against the production ERP server during business hours to check one finding. What is the main concern?', options: ['The vuln category is too slow to finish during business hours, so the whole category should be scheduled to run overnight', 'NSE scripts cannot run against Windows targets, so the result would be empty and misleading', 'Some vuln scripts are intrusive and could disrupt the service; run only the relevant script in an approved window', 'The vuln category only probes UDP services, so it would miss the web tier on 8443/tcp'], answer: 2, explain: 'The vuln category includes intrusive scripts. Validation should be the smallest test that answers the question, run under the scan rules of engagement.' },
        { q: 'An analyst confirms that a Greenbone result on one server is a false positive. What is the BEST way to record it in the scanner?', options: ['Create an override setting the result to False Positive for that host and NVT, with the evidence and an expiry date', 'Disable the NVT for all scans so the same false positive never appears on any host again', 'Delete the result from the report and add a note to the remediation ticket explaining the evidence that disproves it', 'Lower the scan config to "Discovery" for that server so only port and service data is collected'], answer: 0, explain: 'A scoped override with evidence and an expiry keeps the decision auditable and stops it hiding the same flaw where it is real. Disabling the check everywhere creates false negatives.' },
        { q: 'A server sits behind a firewall that allows the scanner only port 443. The scan reports one Low finding. A later incident shows the server had a vulnerable, internet-exposed management service on 8080 through a different firewall path. What was the scan result for that service?', options: ['True negative', 'False positive', 'True positive', 'False negative'], answer: 3, explain: 'The vulnerability existed and the scan did not report it: a false negative, caused by the scanner\'s firewall path. Scanner placement and rules decide what a scan can see.' },
        { q: 'A finding shows CVSS v3.1 base score 9.8. Under the CVSS v3 qualitative rating scale, what severity is this?', options: ['High', 'Critical', 'Medium', 'It depends on QoD'], answer: 1, explain: 'CVSS v3 ratings: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0. Some tools, including the Greenbone exports in this lab, group 9.0-10.0 under High, so always check which scale a report uses.' }
      ] },
      submit: {
        prompt: 'Write the validation record for the six disputed findings. For each: host, port, finding, your verdict (true or false positive), the command you ran and the output that decides it, and the action (fix, override with expiry, or re-scan). Then write a short reply to the KST-WEB-01 owner explaining, without jargon, which of their claims about the findings on their server hold and which do not, and what you need them to change.',
        minWords: 250,
        rubric: ['All six verdicts are correct and each names the command and output that decided it', 'Backport (Ubuntu and Red Hat) and code-not-present reasoning is explained correctly', 'Actions are specific (vendor web tier upgrade, GPO to require signing, disable TLS 1.0 and 3DES, scoped overrides with expiry, svc_scan key on KST-APP-01)', 'The owner reply is clear, respectful and asks for a concrete change']
      }
    },
    {
      n: 3,
      title: 'Application, container and cloud scanning',
      learn: { html: `
<p>A network scanner looks at hosts. Most of what Kestrel exposes to customers is not a host: it is the customer portal (a web application), the container image it runs in, the Terraform code that builds its AWS infrastructure, and the AWS account itself. Each has its own scanner and its own output format. Today you learn to read all four, and to confirm the two most common web findings by hand without breaking anything.</p>

<h4>Web application scanning with ZAP</h4>
<p>OWASP ZAP (Zed Attack Proxy) is a free <strong>dynamic application security testing (DAST)</strong> tool: it tests a running application from the outside, the way an attacker's browser would. ZAP sits as a proxy between a browser and the application, so it sees every request and response.</p>
<ul>
<li><strong>Spider:</strong> crawls the application to find pages and parameters. The traditional spider follows links in HTML. The <strong>AJAX spider</strong> drives a real browser, which finds routes in JavaScript-heavy applications that the traditional spider misses.</li>
<li><strong>Passive scan:</strong> inspects every request and response that passes through ZAP for problems such as missing security headers, cookies without flags, version disclosure and error messages. It sends nothing extra, so it is safe to run against anything you are allowed to browse.</li>
<li><strong>Active scan:</strong> sends attack payloads into every parameter it found: SQL injection, cross-site scripting, path traversal, command injection and more. It can create records, send emails, fill logs and lock accounts. Run it only with permission, against a staging copy with test data where possible, with test accounts.</li>
<li><strong>Contexts and authentication:</strong> tell ZAP which URLs are in scope and how to log in. An unauthenticated scan of a portal only tests the login page.</li>
<li><strong>Alerts</strong> carry a <strong>Risk</strong> (High, Medium, Low, Informational) and a <strong>Confidence</strong> (Confirmed, High, Medium, Low, or False Positive once an analyst marks it). Low confidence means "check this by hand".</li>
<li><strong>Automation:</strong> the packaged scripts run in Docker. <code>zap-baseline.py</code> spiders and passively scans, safe enough for pipelines. <code>zap-full-scan.py</code> adds the active scan. <code>zap-api-scan.py</code> tests an API from its OpenAPI definition.</li>
</ul>
<p>Other tools you will meet: <strong>Burp Suite</strong> (the commercial proxy most web testers use), <strong>Nikto</strong> (a web server scanner for dangerous files, default content and outdated servers), and <strong>sqlmap</strong> (a SQL injection exploitation tool, which goes well beyond validation and needs explicit authorization).</p>

<h4>Common web vulnerabilities: the OWASP Top 10 (2021)</h4>
<table>
<tr><th>Category</th><th>What it covers</th><th>Example at a portal</th></tr>
<tr><td>A01 Broken Access Control</td><td>Users acting outside their permissions; insecure direct object references (IDOR); path traversal</td><td>Changing <code>/api/invoices/5512</code> to <code>5513</code> shows another customer's invoice</td></tr>
<tr><td>A02 Cryptographic Failures</td><td>Sensitive data unencrypted or weakly encrypted</td><td>TLS 1.0 still accepted; passwords stored with a fast unsalted hash</td></tr>
<tr><td>A03 Injection</td><td>Untrusted input interpreted as code: SQL, OS command, LDAP; cross-site scripting is in this category in 2021</td><td>An order ID that changes a SQL query</td></tr>
<tr><td>A04 Insecure Design</td><td>Missing security controls in the design itself</td><td>Password reset with no rate limit</td></tr>
<tr><td>A05 Security Misconfiguration</td><td>Default settings, verbose errors, missing headers, XML external entities (XXE)</td><td>Stack traces shown to users</td></tr>
<tr><td>A06 Vulnerable and Outdated Components</td><td>Libraries and frameworks with known flaws</td><td>An old lodash in the container image</td></tr>
<tr><td>A07 Identification and Authentication Failures</td><td>Weak login, session handling, credential stuffing exposure</td><td>Session ID not changed after login</td></tr>
<tr><td>A08 Software and Data Integrity Failures</td><td>Untrusted updates and pipelines; <strong>insecure deserialization</strong></td><td>The app rebuilds objects from a cookie without checking them</td></tr>
<tr><td>A09 Security Logging and Monitoring Failures</td><td>Attacks not logged or not noticed</td><td>Failed logins not sent to the SIEM</td></tr>
<tr><td>A10 Server-Side Request Forgery (SSRF)</td><td>The server fetches a URL the attacker supplies</td><td>An "import from URL" feature fetching the cloud metadata service</td></tr>
</table>

<h4>Confirming web findings by hand, safely</h4>
<p>Validation is not a penetration test. The rules: written permission, staging rather than production where possible, test accounts and test data, one request at a time, harmless payloads, and stop the moment you have proof. Never extract real data, change records, or run destructive statements.</p>
<p><strong>SQL injection</strong> (input changes a database query). Three safe signs, strongest last:</p>
<ul>
<li><strong>Error-based:</strong> add a single quote (<code>1042'</code>). A database error or HTTP 500 where a normal value works suggests the quote broke the query.</li>
<li><strong>Time-based:</strong> a payload that makes the database wait (for example <code>pg_sleep(5)</code> on PostgreSQL). Repeat it several times: one slow response can be network jitter, which is a common cause of false SQL injection alerts.</li>
<li><strong>Boolean pair:</strong> send <code>1042 AND 1=1</code> and <code>1042 AND 1=2</code>. If the true condition returns the normal page and the false one returns a different page, your input is part of the query logic. This is the cleanest proof.</li>
</ul>
<p>If a parameter is converted to a number before it reaches the query, every variation returns the same page, and the alert is a false positive.</p>
<p><strong>Cross-site scripting (XSS)</strong> (input placed into a page so the victim's browser runs it). Reflected XSS bounces off one request, stored XSS is saved and shown to others, DOM-based XSS happens entirely in the page's JavaScript. To confirm reflected XSS safely, send a unique marker with a harmless HTML tag, such as <code>kst7731&lt;u&gt;test&lt;/u&gt;</code>, and view the response source:</p>
<ul>
<li>The tag comes back as real markup (<code>&lt;u&gt;test&lt;/u&gt;</code>): no output encoding, so script would run too. Confirmed.</li>
<li>It comes back encoded (<code>&amp;lt;u&amp;gt;</code>): the application encoded it. Not exploitable in that spot.</li>
</ul>
<p><strong>Missing security headers.</strong> Confirm with one request: <code>curl -sI https://portal-stg.kestrelmfg.example/</code>. Look for Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options: nosniff, X-Frame-Options or the CSP frame-ancestors directive (clickjacking), and cookie flags Secure, HttpOnly and SameSite. These are real findings but usually Low or Medium: they make other attacks easier rather than being attacks themselves.</p>
<p><strong>SSRF.</strong> Confirm with a callback to a server you control (ZAP has an out-of-band testing add-on for this). Do not point it at the cloud metadata address 169.254.169.254 on production. On AWS, requiring IMDSv2 blocks the classic SSRF-to-credentials attack, which is why posture scanners check for it.</p>
<p><strong>Broken access control and IDOR.</strong> Scanners are weak here because they do not know who should see what. Confirm with two test accounts: request account A's object with account B's session.</p>
<p><strong>Insecure deserialization and command injection.</strong> Look for signs (serialized objects in cookies or parameters, a parameter passed to a system command), but proving them means executing code. Hand them to the application security team or an authorized tester.</p>

<h4>SAST, DAST, SCA, IAST and fuzzing</h4>
<table>
<tr><th>Method</th><th>Looks at</th><th>When</th><th>Strength</th><th>Weakness</th></tr>
<tr><td>SAST (static application security testing)</td><td>Source code, without running it</td><td>While coding, in pull requests</td><td>Points at the exact line; early and cheap to fix</td><td>Many false positives; cannot see runtime configuration</td></tr>
<tr><td>DAST (dynamic)</td><td>The running application, from outside</td><td>Test or staging, before release</td><td>Finds real, reachable problems, including configuration</td><td>Cannot see code paths it does not reach</td></tr>
<tr><td>SCA (software composition analysis)</td><td>Third-party libraries and their versions</td><td>Build time and continuously</td><td>Finds known-vulnerable components (A06); produces an SBOM</td><td>Only known vulnerabilities; reachability is often unknown</td></tr>
<tr><td>IAST (interactive)</td><td>An agent inside the running app during tests</td><td>Functional testing</td><td>Sees code and runtime together; fewer false positives</td><td>Needs instrumentation per language</td></tr>
<tr><td>Fuzzing</td><td>Huge numbers of malformed or random inputs</td><td>Parsers, protocols, file formats</td><td>Finds crashes and unknown flaws</td><td>Slow; findings need triage</td></tr>
</table>
<p>A software bill of materials (SBOM) is the ingredient list of an application, in a standard format such as CycloneDX or SPDX. When a new library vulnerability is announced, an SBOM answers "do we use it, and where?" in minutes.</p>

<h4>Container image scanning with Trivy</h4>
<p>A container image is a stack of layers: a base image (for example Debian 12) with its OS packages, plus the application and its language packages (npm, pip, Maven). Trivy scans both.</p>
<pre class="data">trivy image registry.kestrelmfg.example/portal/portal-api:2.4.1
trivy image --severity HIGH,CRITICAL --ignore-unfixed portal-api:2.4.1
trivy image --format json -o trivy-portal-api.json portal-api:2.4.1
trivy image --exit-code 1 --severity CRITICAL portal-api:2.4.1
trivy image --format cyclonedx -o sbom.json portal-api:2.4.1
trivy fs ./app        trivy config ./infra</pre>
<p>The JSON report has one entry in <code>Results</code> per target: the OS packages (<code>Class: os-pkgs</code>) and each language lock file (<code>Class: lang-pkgs</code>). Each vulnerability gives <code>VulnerabilityID</code>, <code>PkgName</code>, <code>InstalledVersion</code>, <code>FixedVersion</code>, <code>Status</code>, <code>Severity</code> and <code>Title</code>. Status matters for planning: <code>fixed</code> means a fixed version exists, <code>affected</code> means no fix yet, <code>will_not_fix</code> means the distribution decided not to fix it (usually low impact), and <code>fix_deferred</code> means later. <code>--ignore-unfixed</code> hides everything without a fix, which shows what you can act on today.</p>
<p><code>--exit-code 1</code> makes Trivy fail a CI/CD pipeline when it finds the listed severities: a <strong>gate</strong> that stops a vulnerable image reaching the registry. Exceptions go in a <code>.trivyignore</code> file, with a reason and a review date.</p>
<p>Fixing a container is different from patching a server. You do not patch a running container: you rebuild the image on a current base image with updated dependencies and redeploy. Images also go stale while sitting still, because new CVEs are published against old packages, so scan the registry on a schedule, not only at build time. Prefer small base images (slim or distroless) and do not run as root: fewer packages, fewer findings, less blast radius.</p>

<h4>Beyond the image: registries, Kubernetes and serverless</h4>
<ul>
<li><strong>Registries:</strong> most container registries can scan images on push and on a schedule. Use that to find old images still being pulled.</li>
<li><strong>Kubernetes:</strong> the cluster adds its own misconfigurations: privileged pods, containers running as root, secrets in plain environment variables, an API server reachable from the internet. <code>trivy k8s</code>, kube-bench (the CIS Kubernetes Benchmark) and admission controllers that block non-compliant pods cover this layer.</li>
<li><strong>Serverless functions</strong> have no host or image to scan in the usual way. Scan the function code and its dependencies (SCA) before deployment, and check its permissions: a function with an over-broad IAM role is the cloud version of a service running as root.</li>
</ul>
<p>Special considerations for application and cloud scans: you may only test what you own or are authorized to test, so a SaaS provider's application is out of scope unless its contract allows testing; staging environments sometimes hold copies of real customer data and need the same protection as production; and the test accounts and API keys that scanners use are credentials like <code>svc_scan</code>, to be vaulted, scoped and monitored.</p>
<h4>Infrastructure as code scanning with Checkov</h4>
<p>Infrastructure as code (IaC) defines cloud resources in files such as Terraform, CloudFormation or Kubernetes manifests. Checkov reads those files and flags misconfigurations <strong>before</strong> anything is deployed.</p>
<pre class="data">checkov -d infra/portal --framework terraform
checkov -f infra/portal/storage.tf --check CKV_AWS_18,CKV_AWS_54
checkov -d infra/portal --quiet --compact        (failed checks only, no code blocks)</pre>
<p>Each result names the check ID (for example <code>CKV_AWS_24</code>, security group open to 0.0.0.0/0 on port 22), PASSED, FAILED or SKIPPED, the Terraform resource address (<code>aws_security_group.bastion</code>) and the file and line range. A developer can skip a check for one resource with an inline comment that carries a reason: <code>#checkov:skip=CKV_AWS_18:Public website assets, access logged by CloudFront</code>. Read skips during review: a skip without a good reason is a hidden finding.</p>
<p>IaC scanning has a blind spot: <strong>drift</strong>. Anything changed by hand in the console is not in the code, so Checkov never sees it. That is why you also scan the live account.</p>

<h4>Cloud posture: Prowler and CIS Benchmarks</h4>
<p><strong>Cloud security posture management (CSPM)</strong> checks the live configuration of a cloud account through the provider's APIs. Prowler is the open-source standard for AWS (it also covers Azure, Google Cloud and Kubernetes). It runs hundreds of checks and maps them to frameworks.</p>
<pre class="data">prowler aws --region us-east-2
prowler aws --services s3 iam --severity critical high
prowler aws --compliance cis_3.0_aws --output-formats csv html</pre>
<p>Each row has a <code>CHECK_ID</code> (such as <code>s3_bucket_public_access</code>), a <code>STATUS</code> of PASS, FAIL or MANUAL, a <code>SEVERITY</code>, a <code>STATUS_EXTENDED</code> sentence explaining the result, and the resource ARN. The CSV is semicolon-delimited.</p>
<p><strong>CIS Benchmarks</strong>, from the Center for Internet Security, are consensus configuration standards for operating systems, cloud providers, databases and applications. Level 1 recommendations are practical baselines with little business impact; Level 2 adds stricter settings for high-security environments. The CIS AWS Foundations Benchmark covers identity (root account MFA, no root access keys, password policy), logging (CloudTrail in all regions, log file validation), monitoring and networking (no 0.0.0.0/0 to admin ports, VPC flow logs).</p>
<p>Two habits make posture results usable. First, separate regions you use from regions you do not: a FAIL for "GuardDuty not enabled" in sa-east-1 means little if nothing runs there, though an attacker with stolen keys may start resources exactly where nobody watches, so disabling or monitoring unused regions is the real fix. Second, check intent: a public bucket tagged as public website content is a valid finding with an accepted risk; a public bucket tagged confidential is an incident.</p>

<h4>Mobile and OT considerations</h4>
<ul>
<li><strong>Mobile devices</strong> are rarely on the corporate network when you scan, and phones answer few probes. Use the MDM (mobile device management) inventory and its compliance checks instead: OS version, patch level, jailbreak or root detection, encryption. Mobile <strong>apps</strong> are tested with static and dynamic analysis (MobSF is a common free tool) against the OWASP Mobile Application Security Verification Standard (MASVS).</li>
<li><strong>OT</strong> devices follow Monday's rule: passive discovery, vendor-validated patch lists, CISA ICS advisories, and active testing only in planned outages. Industrial protocols such as Modbus have no authentication, so the finding is often the exposure itself: who can reach port 502.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> match the tool to the question. Code before it runs: SAST. Running web app: DAST (ZAP, Burp). Third-party libraries: SCA (Trivy, Dependency-Check). Infrastructure templates before deployment: IaC scanning (Checkov). Live cloud account: CSPM (Prowler, ScoutSuite). Crashes from malformed input: fuzzing. And when an active web scan is proposed against production, the BEST answer usually involves staging, test accounts and authorization.</div>
` },
      lab: {
        title: 'Confirm four scanners: ZAP, Checkov, Trivy and Prowler',
        intro: `<p>On Wednesday 2027-03-24 the portal team asked the SOC for a release decision on the customer portal. ZAP scanned the staging copy (<code>https://portal-stg.kestrelmfg.example</code>, test data only, authenticated as test customer TEST-CUST-07), Trivy scanned the API image, Checkov is ready to run on the Terraform in <code>infra/portal</code>, and Prowler scanned AWS account 111122223333.</p>
<p>Do not copy the scanners' verdicts into the release note: confirm them. On KST-VSCAN-01 you can send your own requests to the staging portal with <code>curl</code> (production is blocked), run <code>checkov</code> and query the cached <code>trivy</code> report. The same Trivy JSON is loaded in Kestrel JSON Query, and the Prowler CSV is a lookup in Kestrel Search. KCVE- identifiers are fictional course identifiers; the one CVE- identifier in the Trivy report is a real, published flaw.</p>`,
        tools: [
          { id: 'terminal', scenario: 'w11-appsec', label: 'Open a shell on KST-VSCAN-01 (portal review)' },
          { id: 'jq', scenario: 'w11-trivy', label: 'Open the Trivy report in JSON Query' }
        ],
        search: { datasets: ['w11-prowler-111122223333-2027-03-24'], query: '| inputlookup prowler_111122223333_2027_03_24 | stats count by STATUS' },
        steps: [
          { text: 'In the terminal, read README.txt and the ZAP report. Note the risk and confidence of the three High alerts.', min: 4 },
          { text: 'Test the id parameter yourself: a baseline request, the boolean pair (AND 1=1, AND 1=2) and a single quote, recording status, size and time with curl -w (task 1).', min: 7 },
          { text: 'Run the same tests on the page parameter, then send ZAP\'s pg_sleep(5) payload three times and compare the timings (task 2).', min: 7 },
          { text: 'Send the marker kst7731<u>test</u> to /search (q) and to /account/profile (display_name) and compare how it comes back in the HTML (task 3).', min: 5 },
          { text: 'Run trivy image with --severity HIGH,CRITICAL --ignore-unfixed and add up the totals; confirm the count with a filter in JSON Query (task 4).', min: 8 },
          { text: 'Find the CRITICAL vulnerabilities that have no fixed version, in the OS packages and in the npm packages (tasks 5 and 6).', min: 5 },
          { text: 'Run checkov -d infra/portal --quiet --compact, then open the Terraform for the failing database resource (tasks 7 and 8).', min: 7 },
          { text: 'In Kestrel Search, filter the Prowler lookup to FAIL results, count them by SEVERITY and REGION, then read the S3 public access rows and their RESOURCE_TAGS (tasks 9 and 10).', min: 10 },
          { text: 'List which findings block the release and which can wait, for the Submit step.', min: 5 }
        ],
        files: [
          { name: 'trivy-portal-api-2.4.1.json', path: 'data/labs/w11/trivy-portal-api-2.4.1.json', note: 'trivy image --format json output for the portal API image, 44 vulnerabilities (also in JSON Query and on KST-VSCAN-01).' },
          { name: 'prowler-111122223333-2027-03-24.csv', path: 'data/labs/w11/prowler-111122223333-2027-03-24.csv', note: 'Prowler AWS results, 135 rows, semicolon-delimited, columns trimmed. Opens as the lookup prowler_111122223333_2027_03_24.' }
        ],
        tasks: [
          { q: 'Which parameter is a confirmed SQL injection?', accept: ['id', 'id parameter', '/api/orders?id'], hint: 'Compare the status and size of id=1042, id=1042 AND 1=1, id=1042 AND 1=2 and id=1042\'.', explain: 'id. The true condition returns the same order as the baseline, the false condition returns 404 "order not found", and a single quote causes a 500 "database error". The input changes the query logic. Confirmed, High; fix with parameterized queries. Stop at proof: an OR 1=1 test returns every order the account can see, and going further would be exploitation, not validation.' },
          { q: 'Which parameter\'s SQL injection alert is a false positive?', accept: ['page', 'page parameter', '/catalog?page'], hint: 'Do any of your page tests change the status, the size or the time?', explain: 'page. Every variation (true, false, a quote, the sleep payload three times) returns the same page with the same size in about 1.2 seconds. ZAP\'s single 5.3-second response was jitter. The code converts page to an integer before the query, which explains it. Mark the alert as a false positive with this evidence.' },
          { q: 'Which parameter reflects input without output encoding (confirmed XSS)?', accept: ['q', 'q parameter', '/search?q', 'search q'], hint: 'Compare how the <u> tag comes back from /search and from /account/profile.', explain: 'q. From /search the <u> tag comes back as real markup inside the page, so a script tag would too. From /account/profile display_name comes back HTML-encoded (&lt;u&gt;), so the profile page is safe. Fix with context-aware output encoding, and add a Content-Security-Policy as a second layer.' },
          { q: 'How many HIGH or CRITICAL vulnerabilities in the Trivy report have a fix available (what --severity HIGH,CRITICAL --ignore-unfixed shows)?', accept: ['19', 'nineteen'], hint: 'Trivy prints one Total line per target: add them. In JSON Query: [.Results[].Vulnerabilities[]? | select(.Status == "fixed" and (.Severity == "HIGH" or .Severity == "CRITICAL"))] | length', explain: '19 (8 in the Debian packages and 11 in package-lock.json). These can be cleared now by rebuilding on a current Debian 12 base image and updating npm dependencies. Three more HIGH or CRITICAL (zlib1g, perl-base, node-serialize) have no fix.' },
          { q: 'Which OS package has a CRITICAL vulnerability with no fixed version?', accept: ['zlib1g', 'zlib'], hint: 'trivy image --severity CRITICAL ..., look for an empty Fixed Version in the debian table.', explain: 'zlib1g (Status affected, no FixedVersion). You cannot patch it today. Record it, check whether the application uses the vulnerable function, consider a different base image, and watch for the fix.' },
          { q: 'Which npm package in the image has a CRITICAL insecure deserialization flaw (OWASP A08)?', accept: ['node-serialize', 'node-serialize 0.0.4'], hint: 'The node-pkg table, or select(.PkgName) in the lang-pkgs result.', explain: 'node-serialize 0.0.4, CVE-2017-5941: passing untrusted data to unserialize() can execute code. There is no fixed version, so the remedy is to remove the library and use plain JSON, not to wait for a patch.' },
          { q: 'How many checks fail in the Checkov scan of infra/portal?', accept: ['7', 'seven'], hint: 'checkov -d infra/portal --quiet --compact, summary line.', explain: 'Seven failed, 41 passed and 1 skipped. Read the skip too: CKV_AWS_18 on the public static bucket carries a reason (CloudFront logs access), which is what a reviewer should expect from every skip.' },
          { q: 'Which Terraform resource would create a database reachable from the internet? Give the resource address.', accept: ['aws_db_instance.reporting', 'aws_db_instance reporting'], hint: 'CKV_AWS_17. Then grep -n publicly_accessible infra/portal/*.tf', explain: 'aws_db_instance.reporting sets publicly_accessible = true and storage_encrypted = false, and its tags say data-class confidential. It is new in release 2.5 and has not been deployed, which is the point of IaC scanning: fix it in the pull request and it never reaches AWS. Prowler cannot see it yet because it does not exist in the account.' },
          { q: 'Which S3 bucket tagged data-class=confidential is publicly accessible?', accept: ['kestrel-erp-exports', 'arn:aws:s3:::kestrel-erp-exports'], hint: '| inputlookup prowler_111122223333_2027_03_24 | search CHECK_ID=s3_bucket_public_access STATUS=FAIL | table RESOURCE_UID RESOURCE_TAGS STATUS_EXTENDED', explain: 'kestrel-erp-exports (owner finance, confidential) is public through its bucket policy. kestrel-portal-static is also public, but it is tagged data-class=public and holds website assets. The ERP exports bucket is a potential data exposure: escalate it to the SOC lead now and check S3 access logs, which are not enabled on that bucket (Checkov flagged the same gap in the code).' },
          { q: 'How many FAIL results in the Prowler report have severity critical?', accept: ['3', 'three'], hint: '| inputlookup prowler_111122223333_2027_03_24 | search STATUS=FAIL | stats count by SEVERITY', explain: 'Three: two public buckets (kestrel-erp-exports and kestrel-portal-static) and the root account using a virtual rather than a hardware MFA device. Of 103 FAIL results, 80 come from regional checks in regions Kestrel does not use, which is why you count by severity and region before reading rows.' }
        ]
      },
      check: { questions: [
        { q: 'The portal team wants to run a ZAP active scan against the production customer portal at 10:00 on a weekday "to be thorough." What is the BEST recommendation?', options: ['Run the active scan on the staging copy with test accounts; limit production to a baseline (passive) scan in an approved window', 'Run the active scan against production at 10:00 but throttle it to one request per second', 'Run it as planned, because ZAP only reads pages and cannot change data, submit forms or lock accounts on the live portal', 'Skip web scanning and rely on the network scanner, which already tests web applications for injection'], answer: 0, explain: 'Active scanning sends attack payloads that can create records, send emails and lock accounts. Staging with test data takes that risk away; a baseline (spider plus passive) scan is low-impact enough for production.' },
        { q: 'ZAP reports time-based SQL injection on a parameter with Low confidence. Repeating the sleep payload three times produces no delay, and boolean true/false pairs return identical pages. What is the MOST likely conclusion?', options: ['Blind SQL injection that only works once per session', 'Stored cross-site scripting in the same parameter', 'A false positive, probably caused by a single slow response', 'A true positive that needs sqlmap to dump the database'], answer: 2, explain: 'A real time-based injection delays reliably, and boolean pairs that change nothing show the input does not affect the query. One slow response is jitter. Dumping data with sqlmap is exploitation, not validation.' },
        { q: 'An analyst submits kst7731<u>test</u> in a search box. The response source contains kst7731&lt;u&gt;test&lt;/u&gt;. What does this show?', options: ['Reflected XSS is confirmed, because the marker came back in the response', 'The input is HTML-encoded on output, so this spot is not vulnerable to reflected XSS', 'SQL injection is likely, because the search parameter changed the response', 'The server is missing a Content-Security-Policy header, which makes reflected XSS on this page certain'], answer: 1, explain: 'The angle brackets came back as entities, so the browser displays them as text instead of treating them as markup. Unencoded markup in the response would confirm XSS.' },
        { q: 'A developer wants to find vulnerable code patterns, such as string-built SQL queries, before the code is merged. Which approach fits BEST?', options: ['DAST', 'CSPM', 'Fuzzing the production API', 'SAST'], answer: 3, explain: 'Static analysis reads source code without running it and fits into pull requests. DAST needs a running application; CSPM checks cloud configuration.' },
        { q: 'A new critical vulnerability is announced in a popular JSON parsing library. Which artifact lets Kestrel answer "which of our applications use it?" fastest?', options: ['The latest Nmap service and version scan of every server', 'The firewall rule base and the proxy allow list for each app', 'A software bill of materials (SBOM) for each application', 'The CIS AWS Foundations Benchmark results from Prowler'], answer: 2, explain: 'An SBOM lists every component and version in each application, so a lookup replaces a hunt. Trivy can generate one in CycloneDX format.' },
        { q: 'Trivy reports 30 HIGH and CRITICAL vulnerabilities in a container image, most in Debian base packages with fixed versions available. What is the BEST remediation?', options: ['Rebuild the image on a current base image, update dependencies, rescan and redeploy', 'Run apt upgrade inside each running container, then commit the change', 'Add every finding to .trivyignore so the pipeline gate passes again', 'Move the container to a patched host so the host\'s kernel and library fixes apply inside it'], answer: 0, explain: 'Containers are replaced, not patched in place. Changes made inside a running container are lost on restart and drift from the image. Rebuild, rescan, redeploy.' },
        { q: 'The platform team adds trivy image --exit-code 1 --severity CRITICAL to the build pipeline. What does this achieve?', options: ['It fixes critical vulnerabilities automatically by upgrading the affected packages', 'It hides critical vulnerabilities from the report so only HIGH findings are shown', 'It scans the production cluster at runtime and stops any running container that has a critical finding', 'It fails the build when a critical vulnerability is found, stopping the image from being published'], answer: 3, explain: 'A non-zero exit code fails the pipeline stage, which makes the scan a security gate.' },
        { q: 'Checkov passes all checks on the portal Terraform, but Prowler reports an EC2 instance in the same account with IMDSv2 not required. What BEST explains the difference?', options: ['Checkov does not support AWS resources, so it never evaluated the EC2 metadata settings', 'The instance was changed or created outside the Terraform code (drift), so only the live-account scan sees it', 'Prowler is reporting a false positive, because IMDSv2 is enforced by default on every EC2 instance', 'IMDSv2 cannot be set in Terraform, so Checkov has no way to check it before deployment'], answer: 1, explain: 'IaC scanning only sees what is in the code. Console changes and hand-built resources show up only in CSPM scans of the live account.' },
        { q: 'Prowler shows 80 FAIL results for GuardDuty, AWS Config, Security Hub and EBS default encryption in AWS regions Kestrel does not use. What is the BEST response?', options: ['Ignore them permanently, because resources in regions Kestrel does not use can never reach the account\'s workloads, identities or data', 'Treat the region gap as one finding: block unused regions (for example with a service control policy) or monitor them, then rescan', 'Open 80 separate high-priority tickets so each service owner fixes the check in every region', 'Rerun Prowler with --region us-east-2 only and delete the report that lists the other regions'], answer: 1, explain: 'Attackers with stolen keys often use regions nobody watches. One decision fixes the whole group: block unused regions or monitor them.' },
        { q: 'The plant manager asks how to assess vulnerabilities on 40 PLCs without risking production. Which approach is BEST?', options: ['A credentialed Nessus scan during a production shift, with safe checks enabled so the PLCs and HMIs on the line are not disrupted', 'An Nmap -T5 -p- scan at night, when fewer operators depend on the PLCs being responsive', 'A ZAP active scan of each PLC web interface, which avoids the industrial protocol ports entirely', 'Passive network monitoring plus vendor advisories and firmware inventories, with any active testing in a planned outage'], answer: 3, explain: 'OT devices can fail under active probing. Passive discovery, CISA ICS and vendor advisories, and controlled testing in outages are the safe pattern.' }
      ] },
      submit: {
        prompt: 'Write a release-readiness note to the portal team lead. List the findings from today\'s four scans that must be fixed before the release ships and those that can go on the backlog, with one line of evidence and one line of fix for each must-fix item. Include the ZAP false positive and how you proved it, explain why the Terraform resource you identified in task 8 is cheaper to fix now than after deployment, and flag anything that needs the SOC to act today rather than at release time.',
        minWords: 250,
        rubric: ['Must-fix list includes the confirmed SQL injection, reflected XSS, node-serialize and the public reporting database, each with evidence and fix', 'The page false positive is explained from the test evidence', 'The public confidential bucket is flagged for immediate SOC action, not left for the release', 'Backlog items (headers, unfixed packages, unused-region findings) are handled with reasons']
      }
    },
    {
      n: 4,
      title: 'Scenario "Validate"',
      learn: { html: `
<p>Every vulnerability program reaches the same moment: the report goes out, and the owners push back. Some of them are right. Today you settle 140 disputed findings with evidence, and you find what the old scan never saw. This is the work that decides whether system owners trust the scan program: report false positives as real and they stop reading; dismiss real findings because an owner sounds confident and the next incident starts there.</p>

<h4>A validation workflow at scale</h4>
<p>Six validations by hand, as on Tuesday, is detective work. A hundred and forty needs a method.</p>
<ol>
<li><strong>Check coverage first.</strong> For each host, did the credentialed checks run? A host whose login failed produces banner-based false positives and hides local findings. Fix coverage before judging results.</li>
<li><strong>Group by check and platform.</strong> The same OpenSSH banner check on six Ubuntu 22.04 servers with the same package version is one decision, not six. Pivot by check ID and operating system and decide each group once.</li>
<li><strong>Apply evidence rules, not opinions.</strong> Write the rule down, then apply it the same way to every row (table below).</li>
<li><strong>Spot-check by hand.</strong> Pick a few rows from each verdict group and verify them on the host. A rule applied to bad data gives confident wrong answers.</li>
<li><strong>Record and suppress narrowly.</strong> Each false positive gets its evidence, a scoped override in the scanner and an expiry date.</li>
<li><strong>Communicate.</strong> Owners get their valid findings with evidence, and an acknowledgment where they were right.</li>
</ol>

<h4>Evidence decides, not the dispute reason</h4>
<table>
<tr><th>Evidence</th><th>Verdict</th><th>Why</th></tr>
<tr><td>Installed distro package is at or above the distribution's fixed version</td><td>False positive</td><td>The fix was backported; the banner misled the scanner</td></tr>
<tr><td>The component the check names is not present (not installed, or the vulnerable module does not exist in that build)</td><td>False positive</td><td>Nothing to exploit</td></tr>
<tr><td>A later cumulative update that supersedes the missing one was installed before the scan</td><td>False positive</td><td>Windows cumulative updates contain every earlier month's fixes</td></tr>
<tr><td>Installed version is below the fixed version</td><td>Valid</td><td>Patch not applied</td></tr>
<tr><td>Upstream has a fix but the distribution has not released one yet</td><td>Valid</td><td>Vulnerable today; mitigate and watch for the package</td></tr>
<tr><td>Configuration condition re-tested and still present</td><td>Valid</td><td>Observed directly</td></tr>
</table>
<p>Now the common owner arguments, and what they actually change:</p>
<ul>
<li><strong>"Not internet-facing."</strong> Changes priority, not validity. Internal attackers and ransomware operators live on internal networks.</li>
<li><strong>"We have a compensating control (firewall, WAF)."</strong> Valid finding with a mitigation. Record the control and verify it.</li>
<li><strong>"The distro backports the fix."</strong> Sometimes true. Check the package version: on Thursday's data this argument is right for some rows and wrong for others.</li>
<li><strong>"Patched last month."</strong> Check the evidence. A patch for a different month, or a reboot that never happened, does not count.</li>
<li><strong>"Server scheduled for retirement."</strong> Valid until it is gone. Retirement dates slip.</li>
<li><strong>"The vendor manages this software."</strong> Valid. The vendor manages the fix, the owner manages the risk; the vendor bundle on KST-ERP-01 shows why.</li>
</ul>
<p>Also keep three outcomes separate. A <strong>false positive</strong> was never true. A <strong>remediated</strong> finding was true and has since been fixed; a re-scan closes it. An <strong>accepted risk</strong> is true and the business has formally decided to live with it for now (week 12). Mixing them up corrupts every metric that follows.</p>

<h4>Comparing an old scan with a new one</h4>
<p>When you re-scan, sort every finding into one of four groups: <strong>new</strong> (only in the new scan), <strong>persisting</strong> (in both), <strong>resolved</strong> (only in the old scan, and the fix is confirmed), and <strong>false positive</strong>. New findings in a credentialed re-scan are usually not new vulnerabilities: they are old ones the non-credentialed scan could not see. Software with no listening port (backup agents, database engines patched through cumulative updates, Exchange security updates, browsers on servers) is invisible from the network and only appears when the scanner reads the registry or file versions.</p>

<h4>Doing it in Kestrel Search</h4>
<p>The evidence IT gathered is a CSV, so it loads as a lookup and every rule becomes one <code>eval</code>. Write the rule once, then let the engine apply it to all 140 rows the same way:</p>
<pre class="data">| inputlookup kst_disputed_findings_2027_03_25
| eval verdict=if(version_check="installed &gt;= fixed" OR component_present="no" OR superseding_update_installed="yes", "False positive", "Valid")
| eval reason=case(version_check="installed &gt;= fixed", "backport", component_present="no", "component absent", superseding_update_installed="yes", "superseded update", true(), "-")
| stats count by verdict reason</pre>
<p>Change the last line to answer the next question: <code>| where verdict="Valid" | stats count by severity</code>, <code>| stats count by in_old_scan verdict</code>, or <code>| where verdict="Valid" AND severity="Critical" | stats count by host</code>. Splunk works the same way, and the same logic in PowerShell is one <code>Where-Object</code> with three conditions. Whatever the tool, keep the rule in writing with the results, so the next analyst can rerun it.</p>
<p>The scanner tells the other half of the story. Compare the February non-credentialed scan with the credentialed re-scan: results that are Gone are your false-positive candidates (the local check proved the package fixed, or found nothing to check), and New results with no listening port are the old problems the February scan could not see. Gone alone never proves a false positive; the evidence column does.</p>

<h4>The validated findings list</h4>
<p>The output of today, and the week's portfolio piece, is a validated findings list: the version of the scan results everyone agrees to work from. A good one has, for each finding: ID, host and owner, finding and check ID, severity, verdict, the evidence behind the verdict, the action (patch, configure, mitigate, override) and a target date or the reason there is none. It opens with a short summary: how many findings were reviewed, how many were false positives and why, how many valid findings remain by severity, and anything urgent.</p>
<p>Two metrics are worth adding because they improve the program, not just the report: the <strong>false-positive rate by detection method</strong> (here, almost all false positives come from banner and remote checks in the non-credentialed scan) and <strong>credentialed coverage</strong> (the share of hosts where authenticated checks succeeded). Raising coverage lowers the first number.</p>
<div class="callout"><strong>Exam tip:</strong> scenario questions often give a list of scan results plus host facts and ask which finding is a false positive, or which to validate FIRST. Look for the mismatch: a Linux distro package version that already contains the fix, a product that is not installed, a Windows update superseded by a later one, a service on the wrong port. And remember that a compensating control or "internal only" never turns a true positive into a false positive.</div>
` },
      lab: {
        title: 'Scenario "Validate": the vulnerability queue and 140 disputed findings',
        intro: `<p>Thursday 2027-03-25. The CIO, Tom Brennan, has frozen the patch sprint until the SOC settles a dispute, and the vulnerability queue filled up overnight. Start with the queue: nine tickets from the scanner, the external attack surface scan, the plant, the IDS and the SIEM. Each ticket has Investigate links into the scanner, the terminal on KST-VSCAN-01 or Kestrel Search: open them before you decide. Some tickets are real problems, some are the scanner being wrong, one is the scanner causing the problem, and one you have already seen.</p>
<p>Then settle the dispute. System owners have challenged 140 findings: 82 first reported by the February quarterly non-credentialed scan (2027-02-16) and 58 added by this week's credentialed re-scan. Both scans are in the Vulnerability Scanner. IT has gathered evidence for every row (package versions, distro tracker status, registry and hotfix data, NSE re-tests) in the lookup <code>kst_disputed_findings_2027_03_25</code>. A finding is a <strong>false positive</strong> if <code>version_check</code> is "installed &gt;= fixed", or <code>component_present</code> is "no", or <code>superseding_update_installed</code> is "yes"; every other finding is <strong>valid</strong>. Severity in the lookup uses the CVSS v3 scale (Critical 9.0-10.0). Change records confirm that none of the Linux packages named here changed between the two scans. <code>owner_dispute</code> is what the owner said; it is not evidence.</p>`,
        console: 'w11-queue',
        tools: [
          { id: 'scanner', scenario: 'w11-disputed', label: 'Open the Vulnerability Scanner (disputed scans)' },
          { id: 'terminal', scenario: 'w11-pkgcheck', label: 'Open a shell on KST-VSCAN-01 (validation)' }
        ],
        search: { datasets: ['w11-kst-disputed-findings-2027-03-25'], query: '| inputlookup kst_disputed_findings_2027_03_25 | stats count by in_old_scan detection_method' },
        steps: [
          { text: 'Work the nine tickets in the w11-queue in the SOC Console. For each, open its Investigate links, decide the disposition, severity, technique and escalation, and write a note that names your evidence.', min: 54 },
          { text: 'In the scanner, open "Credentialed re-scan" and on its History tab compare it with "Q1 quarterly scan (non-credentialed)". Count each delta group, and open three Gone results to see how each was detected (task 1).', min: 6 },
          { text: 'Show only New results, sort by CVSS and open the three at 9.0 or above: host, product and detection method (tasks 2 and 3).', min: 5 },
          { text: 'In Kestrel Search, apply the three false-positive rules to the lookup with eval, then count false positives by reason, valid findings by severity, and false positives among the February rows (tasks 4 to 6).', min: 10 }
        ],
        files: [
          { name: 'kst-disputed-findings-2027-03-25.csv', path: 'data/labs/w11/kst-disputed-findings-2027-03-25.csv', note: '140 disputed findings with evidence columns. Opens as the lookup kst_disputed_findings_2027_03_25.' }
        ],
        tasks: [
          { q: 'Compare the February scan (base) with the credentialed re-scan. How many results are Gone?', accept: ['56', 'fifty-six', 'fifty six'], hint: 'History tab: base "Q1 quarterly scan (non-credentialed)", compare with "Credentialed re-scan". The count is next to each delta group.', explain: '56 results are Gone, and they are exactly the 56 rows the evidence rules mark as false positives: 33 banner checks a local package check proved fixed, 14 checks for products that are not there, and 9 Windows updates superseded by later cumulative updates. The scanner warns that the two scans used different settings, and it is right: Gone here means "the better scan no longer reports it", not "fixed".' },
          { q: 'How many New results in that comparison have CVSS 9.0 or higher?', accept: ['3', 'three'], hint: 'Untick everything except New and sort by CVSS.', explain: 'Three: the backup agent RCE on KST-BKP-01, the missing Exchange 2019 security update on KST-EXCH-HYB-01 and the missing SQL Server 2019 update on KST-SQL-01 (F-042, F-057 and F-077 in the lookup). All three are on critical servers and all three belong in the first sprint.' },
          { q: 'Which detection method found all three of those Criticals?', accept: ['registry', 'registry (smb/wmi)', 'registry check', 'credentialed registry check'], hint: 'Open each result and read the detection method.', explain: 'Registry (SMB/WMI). Backup agents, SQL Server and Exchange updates do not reveal their patch level on the network, so only a credentialed scan that reads the registry and file versions can see them. That is the strongest argument in this dataset for credentialed scanning.' },
          { q: 'Apply the rules in Kestrel Search. How many false positives are explained by distro backports (version_check = installed >= fixed)?', accept: ['33', 'thirty-three', 'thirty three'], hint: '| inputlookup kst_disputed_findings_2027_03_25 | stats count by version_check', explain: '33 rows, all banner checks against OpenSSH and nginx on Ubuntu and Red Hat. The installed package revision already contains the fix even though the upstream version in the banner is old. With 14 absent components and 9 superseded updates, that makes 56 false positives and 84 valid findings: the owners were right about 40% of their disputes.' },
          { q: 'How many valid findings have severity Critical?', accept: ['14', 'fourteen'], hint: 'eval the verdict, then | where verdict="Valid" | stats count by severity', explain: '14 valid Criticals: OpenSSH KCVE-2026-41950 on all six Linux hosts (no distro fix released yet), two vendor-bundled Apache findings on KST-ERP-01, the ESXi flaw on three hypervisors, and the three registry findings the February scan missed. 13 more rows were rated Critical by the scanner but are false positives.' },
          { q: 'What percentage of the findings reported by the February scan (in_old_scan = yes) turned out to be false positives? Round to the nearest whole percent.', accept: ['68', '68%', '68 percent'], hint: '| stats count by in_old_scan verdict, then false positives with in_old_scan=yes divided by all in_old_scan=yes.', explain: '56 of 82, which is 68%. Every false positive came from the non-credentialed scan, and none from the credentialed re-scan. That is the credentialed coverage argument in one number.' }
        ]
      },
      check: {
        title: 'Week 11 exam',
        questions: [
          { q: 'Kestrel\'s CMDB lists 23 servers in 10.20.0.0/16. A discovery scan finds 22 live hosts, including two that are not in the CMDB. Which conclusion is correct?', options: ['At least three CMDB servers did not respond and two unknown hosts exist; each needs a separate explanation', 'The CMDB is complete: 22 live hosts against 23 records is within normal scan variance, so no follow-up is needed', 'Exactly one CMDB server was missed, so re-running the discovery scan with -T5 timing will bring the count to 23', 'The two unknown hosts should be added to the exclusion list until an owner claims them, and the CMDB left as it is'], answer: 0, explain: '22 live hosts minus 2 unknown leaves 20 CMDB matches, so 3 CMDB servers did not answer. Each missing and each unknown host has its own cause: retired, excluded, filtered, or unmanaged.' },
          { q: 'Halfway through a scan of the ERP server, the ERP team reports that users are getting timeouts. Which part of the rules of engagement should the SOC follow?', options: ['The scope section, to confirm the ERP server is in range', 'The data handling section, to protect the results', 'The stop procedure and contact list', 'The scan frequency, to move the scan to next month'], answer: 2, explain: 'The stop procedure says who can halt the scan and how. Halt first, then investigate whether the scan caused the timeouts.' },
          { q: 'Nmap output for a Windows server reads "Not shown: 65521 filtered tcp ports (no-response)". What does this tell the analyst?', options: ['The host is down and Nmap scanned an empty address', 'All ports are closed and the host sent resets', 'A host-based or network firewall is dropping probes to most ports', 'The scan used -sU, so the TCP results for this server are not reliable'], answer: 2, explain: 'Filtered with no response means probes were dropped. A Linux host with no firewall would show closed ports with resets instead.' },
          { q: 'An analyst runs nmap -oA srv-scan against a subnet. Which files are produced?', options: ['srv-scan.nmap, srv-scan.gnmap and srv-scan.xml', 'srv-scan.txt and srv-scan.log in the working folder', 'srv-scan.csv, srv-scan.json and srv-scan.html', 'srv-scan.pcap with the raw packets of the scan'], answer: 0, explain: '-oA writes normal, greppable and XML output with the given base name.' },
          { q: 'A UDP scan of a DNS server reports 161/udp as open|filtered. What is the BEST interpretation?', options: ['SNMP is definitely running, because Nmap only reports open|filtered when a service answers', 'The port is closed: the host replied with an ICMP port unreachable message', 'The host is down, so every UDP port on it is reported as open|filtered', 'Nmap received no response, so it cannot tell whether the port is open or filtered'], answer: 3, explain: 'Many UDP services do not answer an empty probe, and firewalls drop silently, so no reply is ambiguous. A service-specific probe (-sV or an NSE script) can resolve it.' },
          { q: 'A Red Hat Enterprise Linux 9 server is flagged for an OpenSSL vulnerability based on the version string 3.0.7. How should the analyst check whether Red Hat backported the fix?', options: ['Compare 3.0.7 with the upstream OpenSSL fixed version listed in the OpenSSL project\'s security advisory for the CVE', 'Run rpm -q openssl-libs and rpm -q --changelog openssl-libs | grep CVE-, and compare with the Red Hat CVE page', 'Run nmap -sV against port 443 and read the OpenSSL version in the service banner', 'Reinstall OpenSSL from the latest upstream source release so the version string is current'], answer: 1, explain: 'Red Hat keeps the upstream version and backports fixes into package releases. The installed package release and its changelog, compared with Red Hat\'s CVE page, decide it.' },
          { q: 'A finding on a Windows server reports a vulnerable Apache httpd that the ERP vendor bundled. The owner says Windows Update keeps the server current. What is the correct verdict?', options: ['Valid, because Windows Update does not patch third-party software bundled by an application vendor', 'False positive, because Windows Update patches every component and application installed on a Windows server', 'Accepted risk, because vendor-managed software is excluded from the remediation SLA', 'Remediated, because the server received the latest Windows cumulative update'], answer: 0, explain: 'Windows Update covers Microsoft components. Vendor-bundled software is patched by the vendor\'s own releases.' },
          { q: 'A valid critical finding exists on a server behind a web application firewall rule that blocks the known exploit pattern. How should it be recorded?', options: ['False positive, because the WAF stops the exploit', 'True negative, because no attack can reach the flaw', 'Valid finding with a compensating control, prioritized accordingly', 'Deleted from the report until the WAF rule is removed or stops blocking it'], answer: 2, explain: 'The vulnerability is still present. The WAF lowers likelihood, so record the control and keep the finding open until it is fixed or formally accepted.' },
          { q: 'In a Greenbone report, one finding has QoD 97% and another has QoD 80%. What does the difference MOST likely reflect?', options: ['The first is more severe, because QoD is scaled directly from the finding\'s CVSS base score', 'The first came from a credentialed package or registry check, the second from a banner or file version', 'The first was found on a Windows host, where Greenbone always reports a QoD of 97% whatever check is used', 'The second has a lower CVSS score, so the scanner trusts its result less'], answer: 1, explain: 'QoD reflects how the detection was made. Package and registry checks score 97%; banner checks score 80%.' },
          { q: 'Which statement about ZAP scanning is correct?', options: ['A passive scan sends attack payloads to every parameter it finds, while an active scan only watches the traffic proxied through ZAP', 'An active scan is safe to run against production at any time, because ZAP only sends read-only requests', 'The spider finds and confirms vulnerabilities by itself, so passive and active scans are optional', 'A passive scan only inspects traffic that passes through ZAP, while an active scan sends attacks and can change application data'], answer: 3, explain: 'Passive scanning observes; active scanning attacks. The spider only discovers pages and parameters.' },
          { q: 'A portal feature lets users enter a URL for the server to fetch a product image. A tester gets the server to request an internal admin page. Which OWASP Top 10 (2021) category is this?', options: ['A03 Injection', 'A07 Identification and Authentication Failures', 'A10 Server-Side Request Forgery', 'A02 Cryptographic Failures'], answer: 2, explain: 'The server is tricked into making requests on the attacker\'s behalf, which is SSRF. On AWS, requiring IMDSv2 limits its classic impact.' },
          { q: 'Logged in as test customer A, an analyst changes /api/invoices/5512 to /api/invoices/5513 and sees customer B\'s invoice. Which category and next step fit BEST?', options: ['A01 Broken Access Control (IDOR); report it as confirmed and stop testing further records', 'A05 Security Misconfiguration; add security headers and retest the invoice page', 'A06 Vulnerable and Outdated Components; update the API libraries and rescan', 'A09 Logging Failures; enable logging, then enumerate more invoices to measure the impact'], answer: 0, explain: 'Accessing another user\'s object by changing an identifier is an insecure direct object reference, part of broken access control. Validation stops at proof; enumerating more invoices would expose more customer data.' },
          { q: 'Trivy shows a HIGH vulnerability in perl-base with Status will_not_fix. What does this status mean?', options: ['The image is not affected, because the vulnerable code path is never used', 'A fix exists and should be applied with apt inside the running container', 'Trivy could not scan the package, so its result should be ignored', 'The distribution has decided not to release a fix for this package version'], answer: 3, explain: 'will_not_fix is the distribution\'s decision, usually for low-impact issues. The finding remains; decide whether the package is needed or another base image is better.' },
          { q: 'During code review an analyst finds #checkov:skip=CKV_AWS_17 on a database resource with no reason text. What is the BEST action?', options: ['Accept it, because developers know their own code and Checkov skips are reviewed by the tool vendor', 'Ask for the justification, because a skip without a reason hides a potentially public database from the scan', 'Remove Checkov from the pipeline, because skips show the developers no longer trust its results', 'Mark the database as compliant in the CMDB, since the skip proves the check was considered'], answer: 1, explain: 'Skips are exceptions and need reasons and review. CKV_AWS_17 is about public accessibility, which is too important to skip silently.' },
          { q: 'Kestrel adopts a CIS Benchmark for its Windows servers. What is the general difference between Level 1 and Level 2 recommendations?', options: ['Level 1 covers cloud workloads and Level 2 covers on-premises servers, so each server needs only one of the two profiles', 'Level 1 is a practical baseline with little business impact; Level 2 adds stricter defense-in-depth settings that may affect functionality', 'Level 2 is the mandatory minimum for every server, and Level 1 adds optional hardening settings for the systems that store or process sensitive data', 'Level 1 covers only account and password policy, while Level 2 covers every other area of the operating system'], answer: 1, explain: 'Level 1 is the broadly applicable baseline. Level 2 is defense in depth for sensitive systems and can break functionality if applied blindly.' },
          { q: 'A security team wants to know whether any of its applications include a library version with a newly published vulnerability. Which approach answers this MOST directly?', options: ['SAST of every repository to find insecure code patterns in the application source', 'Fuzzing each application with malformed input until something crashes', 'A DAST scan of each running application, starting from its login page', 'Software composition analysis against each application\'s dependencies or SBOM'], answer: 3, explain: 'SCA identifies third-party components and their versions and matches them to known vulnerabilities.' },
          { q: 'A credentialed scan of 40 Windows servers reports only network-level findings for 6 of them, and no missing patches at all. What should the analyst check FIRST?', options: ['Whether authentication succeeded on those 6 servers (scan information, login failure results, firewall rules for SMB/WMI)', 'Whether those 6 servers are fully patched, since a clean credentialed result usually means nothing is missing on them', 'Whether the CVSS scores on the network-level findings are correct for those 6 servers', 'Whether the scanner feed is older than a year, which would hide missing patches on every server'], answer: 0, explain: 'Missing local results on a subset of hosts is the signature of failed credentials or blocked SMB/WMI. Fix coverage before believing the clean result.' },
          { q: 'Kestrel needs to assess the HMIs and PLCs on the plant OT network. Which approach is MOST appropriate?', options: ['A lightweight vulnerability agent installed on each PLC and HMI, reporting to the corporate scanner over the plant network every night', 'A weekly full TCP and UDP scan from the corporate scanner, run at night when the lines are quieter', 'Passive monitoring of OT traffic plus vendor advisories, with active checks only on the Windows jump hosts in an agreed window', 'A ZAP active scan of each HMI web interface, followed by a credentialed scan of the PLCs'], answer: 2, explain: 'PLCs cannot run agents and may fail under active scans. Passive monitoring is safe; Windows jump hosts can take careful credentialed scans.' },
          { q: 'A re-scan shows a finding from last quarter is gone, and the change record shows the patch was installed last month. How should it be classified?', options: ['False positive', 'Accepted risk', 'Remediated', 'False negative'], answer: 2, explain: 'It was true when reported and was fixed later. Calling it a false positive would hide that the scanner was right and inflate the false-positive rate.' },
          { q: 'Which change would MOST reduce banner-based false positives across Kestrel\'s Linux servers?', options: ['Running authenticated scans so checks use installed package versions', 'Disabling all OpenSSH checks in the scan policy for Linux hosts', 'Scanning with -T5 so banner grabs finish before they time out', 'Hiding the SSH banner so scanners cannot read the version string'], answer: 0, explain: 'Authenticated package checks compare the real installed package with the distribution\'s fixed version. Disabling checks or hiding banners creates false negatives instead.' }
        ]
      },
      submit: {
        prompt: 'Write Kestrel\'s validated findings list for Dana Whitfield. Open with a summary: findings reviewed, false positives by cause, valid findings by severity, and anything urgent. Then list every valid Critical finding (ID, host, finding, the evidence that makes it valid, the action and who owns it). Explain the three Criticals the February scan missed and why it missed them. Summarize the false positives by cause with one example each and the scanner override you will create. Close with three recommendations for the scan program, using numbers from the worksheet.',
        minWords: 300,
        rubric: ['Summary counts are correct (56 false positives: 33/14/9; 84 valid; 14 valid Critical)', 'All 14 valid Criticals are listed with evidence and an owner action', 'The three missed Criticals (F-042, F-057, F-077) are explained as registry-only findings invisible to a non-credentialed scan', 'False positives are documented by cause with scoped overrides, and owner disputes are answered with evidence', 'Recommendations use worksheet numbers, such as the 68% false-positive rate of the non-credentialed scan'],
        portfolio: true
      }
    }
  ]
});
