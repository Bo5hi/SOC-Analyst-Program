window.SOC_addTechniques([
  { id: 'T1047', name: 'T1047 Windows Management Instrumentation' },
  { id: 'T1003.001', name: 'T1003.001 OS Credential Dumping: LSASS Memory' },
  { id: 'T1110.001', name: 'T1110.001 Brute Force: Password Guessing' },
  { id: 'T1036', name: 'T1036 Masquerading' },
  { id: 'T1036.005', name: 'T1036.005 Masquerading: Match Legitimate Resource Name or Location' },
  { id: 'T1078.002', name: 'T1078.002 Valid Accounts: Domain Accounts' },
  { id: 'T1059', name: 'T1059 Command and Scripting Interpreter' },
  { id: 'T1003', name: 'T1003 OS Credential Dumping' },
  { id: 'T1110', name: 'T1110 Brute Force' },
  { id: 'T1048', name: 'T1048 Exfiltration Over Alternative Protocol' },
  { id: 'T1041', name: 'T1041 Exfiltration Over C2 Channel' },
  { id: 'T1567', name: 'T1567 Exfiltration Over Web Service' }
]);

window.SOC_addAlerts([
  { id: 'w4-queue', week: 4, title: 'Elastic queue (Monday scenario)', note: 'Monday 2027-02-01, 07:00-11:00 CST. Every alert came from one of Kestrel\'s 12 Elastic rules. Most are noise; some are not. Use the Investigate buttons: they open the Monday logs-* export in Kestrel Search with ECS field names.' }
], [
{
  id: 'KST-4101', set: 'w4-queue', time: '2027-02-01 07:06 CST', source: 'Elastic Security (rule R01)', toolSeverity: 'Medium',
  title: 'R01 PowerShell encoded command on KST-ENG-WS-037',
  context: [['Rule query (KQL)', 'process.name: powershell.exe and process.command_line: (*-enc* or *-Enc* or *-ENC*)'], ['Host', 'KST-ENG-WS-037 (engineering workstation, Sysmon on)'], ['Asset criticality', 'Standard']],
  evidence: `@timestamp               2027-02-01T13:06:49Z
kibana.alert.rule.name   R01 PowerShell encoded command
host.name                KST-ENG-WS-037
user.name                SYSTEM
process.parent.name      CcmExec.exe
process.parent.executable C:\\Windows\\CCM\\CcmExec.exe
process.command_line     powershell.exe -NoLogo -NonInteractive -ExecutionPolicy Bypass -EncodedCommand KABHAGUAdAAtAEIAaQB0AEwAbwBjAGsAZQByAFYAbwBsAHUAbQBlACAALQBNAG8AdQBuAHQAUABvAGkAbgB0ACAAQwA6ACkALgBQAHIAbwB0AGUAYwB0AGkAbwBuAFMAdABhAHQAdQBzAA==`,
  pivots: [['Decoded command (UTF-16LE base64)', '(Get-BitLockerVolume -MountPoint C:).ProtectionStatus'], ['IT operations', 'The SCCM client (CcmExec.exe) runs compliance checks as encoded PowerShell under SYSTEM on every managed endpoint.']],
  links: [
    { label: 'Who launches encoded PowerShell? (Kestrel Search)', tool: 'search', q: 'index=elastic event.code IN (1, 4688) process.name=powershell.exe process.command_line="*-enc*" | stats count, dc(host.name) AS hosts BY process.parent.name, user.name | sort - count', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' },
    { label: 'Decode the command in CyberChef', tool: 'decoder' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1059.001', 'T1059'], escalate: false },
  explain: 'The rule saw exactly what it looks for, encoded PowerShell, and the activity is the SCCM client reading BitLocker status. Benign true positive, P4. The search shows CcmExec.exe behind 330 of the morning\'s encoded PowerShell events on 95 hosts: this one cause is most of R01\'s volume, which is the tuning target for Wednesday. Note it in the ticket; do not close it as a false positive, because the rule logic worked.'
},
{
  id: 'KST-4102', set: 'w4-queue', time: '2027-02-01 07:52 CST', source: 'Elastic Security (rule R01)', toolSeverity: 'Medium',
  title: 'R01 PowerShell encoded command on KST-IT-WS-006',
  context: [['Rule query (KQL)', 'process.name: powershell.exe and process.command_line: (*-enc* or *-Enc* or *-ENC*)'], ['Host', 'KST-IT-WS-006 (IT operations workstation)'], ['User', 'adm_rfoster (IT admin account)']],
  evidence: `@timestamp               2027-02-01T13:52:40Z
kibana.alert.rule.name   R01 PowerShell encoded command
host.name                KST-IT-WS-006
user.name                adm_rfoster
process.parent.name      cmd.exe
process.command_line     powershell.exe -NoProfile -Command "Get-Content C:\\Scripts\\KestrelIT\\laptops.csv -Encoding UTF8 | ConvertFrom-Csv | Measure-Object"`,
  pivots: [['IT operations', 'adm_rfoster counts the laptop inventory every Monday morning.']],
  links: [{ label: 'PowerShell on KST-IT-WS-006 (Kestrel Search)', tool: 'search', q: 'index=elastic host.name=KST-IT-WS-006 process.name=powershell.exe | table _time, user.name, process.parent.name, process.command_line', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }],
  answer: { disposition: 'fp', severity: 'P4', techniques: ['none', 'T1059.001', 'T1059'], escalate: false },
  explain: 'There is no encoded command here. The rule\'s wildcard *-Enc* (KQL wildcards are case-sensitive, which is why the rule lists three spellings) also matches the -Encoding parameter of Get-Content, so the condition the rule is meant to describe never happened: false positive, P4. File a tuning request to tighten the pattern (match -enc, -e and -EncodedCommand as whole switches) rather than excluding adm_rfoster.'
},
{
  id: 'KST-4103', set: 'w4-queue', time: '2027-02-01 07:01 CST', source: 'Elastic Security (rule R02)', toolSeverity: 'Medium',
  title: 'R02 Brute force: cbarnes from 10.10.20.57 (48 alerts this morning)',
  context: [['Rule', '10 or more failed logons for one account from one source in 5 minutes (threshold rule)'], ['Account', 'cbarnes (Finance)'], ['Source', '10.10.20.57 (KST-FIN-WS-019, cbarnes\'s desktop)']],
  evidence: `First alert @timestamp     2027-02-01T13:00:59Z
kibana.alert.rule.name     R02 Brute force: 10+ failed logons for one account from one source
user.name                  cbarnes
source.ip                  10.10.20.57
kibana.alert.threshold_result.count  11
Alerts for this group since 07:00 CST: 48 (one every 5 minutes)`,
  pivots: [['Service desk', 'cbarnes changed his password on Friday 2027-01-29 at 16:40 CST.'], ['Account status', 'Not locked out: Kestrel\'s lockout policy does not apply to this legacy mail client\'s authentication path.']],
  links: [
    { label: 'Failures over time for cbarnes (Kestrel Search)', tool: 'search', q: 'index=elastic event.code=4625 user.name=cbarnes | timechart span=15m count', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' },
    { label: 'Successes and failures by source (Kestrel Search)', tool: 'search', q: 'index=elastic user.name=cbarnes | stats count BY event.code, source.ip, event.outcome', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }
  ],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1110.001', 'T1110'], escalate: false },
  explain: 'Ten or eleven failures in every 5-minute window, flat all morning, from cbarnes\'s own desktop, right after a password change: a saved old password retrying. The rule saw real repeated failures, so this is a benign true positive, P4. The fix is a desktop support ticket to clear the saved credential. Then the 48 alerts a morning stop for good, which no exception can do as well.'
},
{
  id: 'KST-4104', set: 'w4-queue', time: '2027-02-01 07:44 CST', source: 'Elastic Security (rule R11)', toolSeverity: 'High',
  title: 'R11 Password spray: 15+ accounts failed from 203.0.113.33',
  context: [['Rule query', 'event.category: authentication and event.outcome: failure, grouped by source.ip, 15 or more distinct user.name in 10 minutes'], ['Target', 'KST-VPN-01 (VPN portal, 203.0.113.12)'], ['Source', '203.0.113.33 (internet)']],
  evidence: `@timestamp               2027-02-01T13:44:23Z
kibana.alert.rule.name   R11 Password spray: 15+ accounts failed from one source
source.ip                203.0.113.33
host.name                KST-VPN-01
event.dataset            kestrel.vpn
kibana.alert.threshold_result.cardinality  user.name: 15`,
  pivots: [['IP reputation', '203.0.113.33 appears on two feeds as a source of VPN credential attacks this month.']],
  links: [
    { label: 'Everything from 203.0.113.33 (Kestrel Search)', tool: 'search', q: 'index=elastic source.ip=203.0.113.33 | stats count, dc(user.name) AS accounts, min(_time) AS first, max(_time) AS last BY event.dataset, event.outcome', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P3', techniques: ['T1110.003', 'T1110'], escalate: false },
  explain: 'A real spray (T1110.003): 24 accounts, one attempt each, in about five minutes. The alert fired at the 15th account; the search shows the full 24 and, more importantly, zero successes from that address. True positive, P3: block the address at the perimeter, tell the affected users nothing is needed, and watch for the same accounts from new addresses. A success from the spraying address would have made this an escalation.'
},
{
  id: 'KST-4105', set: 'w4-queue', time: '2027-02-01 07:25 CST', source: 'Elastic Security (rule R06)', toolSeverity: 'High',
  title: 'R06 LSASS memory access on KST-SQL-01',
  context: [['Rule query (KQL)', 'event.code: 10 and winlog.event_data.TargetImage: *\\\\lsass.exe'], ['Host', 'KST-SQL-01 (database server)'], ['Asset criticality', 'High']],
  evidence: `@timestamp                      2027-02-01T13:25:47Z
kibana.alert.rule.name          R06 LSASS memory access
host.name                       KST-SQL-01
user.name                       SYSTEM
process.executable              C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe
winlog.event_data.TargetImage   C:\\Windows\\system32\\lsass.exe
winlog.event_data.GrantedAccess 0x101000`,
  pivots: [['Endpoint protection', 'Microsoft Defender platform 4.18.24090.11-0 is the approved version on all Kestrel servers.']],
  links: [{ label: 'Which programs open LSASS? (Kestrel Search)', tool: 'search', q: 'index=elastic event.code=10 winlog.event_data.TargetImage="*\\\\lsass.exe" | stats count, dc(host.name) AS hosts BY process.executable', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1003.001', 'T1003'], escalate: false },
  explain: 'Defender, from its real platform folder, with a limited query-and-read access mask, as it did 45 times on 27 hosts this morning. Benign true positive, P4. Run the search anyway: it lists every program that touched LSASS this morning, and one of them is not Defender even though it carries Defender\'s file name (see KST-4107).'
},
{
  id: 'KST-4106', set: 'w4-queue', time: '2027-02-01 08:39 CST', source: 'Elastic Security (rule R12)', toolSeverity: 'Medium',
  title: 'R12 Process spawned by WmiPrvSE.exe on KST-ENG-WS-017',
  context: [['Rule query (KQL)', 'process.parent.name: WmiPrvSE.exe'], ['Host', 'KST-ENG-WS-017 (engineering workstation, user rhayes)'], ['Account', 'svc_backup (backup service account; normally used only from KST-BKP-01, 10.20.6.10)']],
  evidence: `@timestamp               2027-02-01T14:39:12Z
kibana.alert.rule.name   R12 Process spawned by WmiPrvSE.exe
host.name                KST-ENG-WS-017
user.name                svc_backup
process.parent.name      WmiPrvSE.exe
process.name             cmd.exe
process.command_line     cmd.exe /Q /c cd \\ 1> \\\\127.0.0.1\\ADMIN$\\__1801495152.44 2>&1
Related: 2 more R12 alerts on this host at 08:41 and 08:43 CST.
Related: an R02 alert for svc_backup from 10.10.30.77 at 08:05 CST is still unassigned.`,
  pivots: [['Asset inventory', '10.10.30.77 is KST-ENG-WS-039, user tgrant (Engineering).'], ['Backup team', 'No backup jobs touch engineering workstations.']],
  links: [
    { label: 'Timeline of KST-ENG-WS-017 (Kestrel Search)', tool: 'search', q: 'index=elastic host.name=KST-ENG-WS-017 | sort 0 _time | table _time, event.code, user.name, source.ip, process.parent.name, process.name, process.command_line', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' },
    { label: 'Where does svc_backup log on from? (Kestrel Search)', tool: 'search', q: 'index=elastic user.name=svc_backup | stats count BY event.code, source.ip, host.name', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1047', 'T1078', 'T1078.002'], escalate: true },
  explain: 'cmd.exe /Q /c with output sent to \\\\127.0.0.1\\ADMIN$\\__<number> under WmiPrvSE.exe is the signature of Impacket-style remote execution over WMI (T1047). The account is svc_backup, logged on over the network from 10.10.30.77, an engineering workstation that failed 19 logons against five accounts half an hour earlier and then succeeded as svc_backup. A privileged service account is being used for lateral movement: true positive, P1, escalate now. The unassigned R02 alert was the first sign, lost in the noise.'
},
{
  id: 'KST-4107', set: 'w4-queue', time: '2027-02-01 08:43 CST', source: 'Elastic Security (rule R06)', toolSeverity: 'High',
  title: 'R06 LSASS memory access on KST-ENG-WS-017',
  context: [['Rule query (KQL)', 'event.code: 10 and winlog.event_data.TargetImage: *\\\\lsass.exe'], ['Host', 'KST-ENG-WS-017 (engineering workstation)'], ['Asset criticality', 'Standard']],
  evidence: `@timestamp                      2027-02-01T14:43:03Z
kibana.alert.rule.name          R06 LSASS memory access
host.name                       KST-ENG-WS-017
user.name                       svc_backup
process.name                    MsMpEng.exe
process.executable              C:\\Users\\Public\\MsMpEng.exe
winlog.event_data.TargetImage   C:\\Windows\\system32\\lsass.exe
winlog.event_data.GrantedAccess 0x1fffff`,
  pivots: [['Endpoint protection', 'Defender runs from C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\<version>\\ only.']],
  links: [
    { label: 'Every MsMpEng.exe this morning (Kestrel Search)', tool: 'search', q: 'index=elastic process.name=MsMpEng.exe | stats count BY process.executable, host.name', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' },
    { label: 'What started it? (Kestrel Search)', tool: 'search', q: 'index=elastic host.name=KST-ENG-WS-017 event.code=1 earliest="02/01/2027:14:35:00" latest="02/01/2027:14:45:00" | table _time, user.name, process.parent.name, process.command_line', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }
  ],
  answer: { disposition: 'tp', severity: 'P1', techniques: ['T1003.001', 'T1003', 'T1036', 'T1036.005'], escalate: true },
  explain: 'A file named MsMpEng.exe in C:\\Users\\Public, copied there over WMI from 10.10.30.77 and started with -accepteula -ma lsass.exe: a dumping tool wearing Defender\'s name, with full access (0x1fffff) to LSASS. True positive, P1, T1003.001, escalate with KST-4106 as one incident. Any exception keyed on process.name: MsMpEng.exe would have hidden this alert completely.'
},
{
  id: 'KST-4108', set: 'w4-queue', time: '2027-02-01 07:58 CST', source: 'Elastic Security (rule R10)', toolSeverity: 'Medium',
  title: 'R10 Large outbound transfer: 2.4 GB from KST-BKP-01',
  context: [['Rule query (KQL)', 'event.category: network and source.bytes > 104857600 and not destination.ip: 10.0.0.0/8'], ['Host', 'KST-BKP-01 (backup server, 10.20.6.10)'], ['Destination', '203.0.113.34:443']],
  evidence: `@timestamp               2027-02-01T13:58:14Z
kibana.alert.rule.name   R10 Large outbound transfer (over 100 MB)
host.name                KST-BKP-01
user.name                svc_backup
process.name             kstbackupagent.exe
source.ip                10.20.6.10
destination.ip           203.0.113.34
destination.port         443
source.bytes             2591624507`,
  pivots: [['Vendor register', '203.0.113.34 is Kestrel\'s contracted cloud backup provider (contract VR-118).'], ['Backup schedule', 'Off-site copy runs every weekday from 06:00 CST.']],
  links: [{ label: 'All transfers from KST-BKP-01 to the provider (Kestrel Search)', tool: 'search', q: 'index=elastic source.ip=10.20.6.10 destination.ip=203.0.113.34 | stats count, sum(source.bytes) AS bytes, max(source.bytes) AS biggest BY host.name, process.name', datasets: ['w04-kestrel-elastic-events-2027-02-01'], earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' }],
  answer: { disposition: 'btp', severity: 'P4', techniques: ['none', 'T1048', 'T1041', 'T1567', 'T1567.002'], escalate: false },
  explain: 'The backup agent, under the backup account, from the backup server to the contracted provider, inside the schedule: benign true positive, P4. The search shows 23 such transfers this morning. The tuning answer is a narrow exception on the source and destination pair, not a bigger threshold, because a thief can split data into pieces under any size.'
}
]);

window.SOC_WEEKS.push({
  n: 4,
  status: 'ready',
  title: 'SIEM II: Elastic, detection engineering and tuning',
  goal: 'Write a detection once in Sigma, deploy it to two SIEMs, and tune it against normal business.',
  objectives: ['1.3', '1.5'],
  tools: ['SOC Console', 'Kestrel Search (SPL over Elastic ECS exports)', 'Kestrel Terminal (sigma-cli)', 'CyberChef', 'Elastic Security, KQL and ES|QL (taught and translated)', 'Atomic Red Team (taught)'],
  deliverable: '3 Sigma rules + tuning memo',
  days: [
    {
      n: 1,
      title: 'Elastic and query portability',
      summary: 'ECS, KQL and ES|QL; work the Elastic queue and check translations in Kestrel Search.',
      learn: { html: `
<p>Kestrel runs two SIEMs. Splunk (KST-SPLUNK-01) holds the Windows, firewall and proxy logs the SOC has collected for years. Elastic Security (KST-ELASTIC-01) holds endpoint telemetry from Elastic Agent, the Sysmon logs from servers and engineering, and the detection rules the SOC added in 2026. Last week you learned SPL. This week you learn to ask the same questions in Elastic, then to write a detection once and run it in both.</p>
<p>This matters beyond Kestrel. Many SOCs run more than one SIEM after an acquisition or a migration, and job postings rarely name only one tool. CySA+ shows you queries and rules from several products and asks what they do. If you understand the ideas underneath (fields, filters, aggregation, thresholds), the syntax is a lookup.</p>

<h4>The Elastic Stack in five parts</h4>
<table>
<tr><th>Part</th><th>What it does</th><th>Splunk comparison</th></tr>
<tr><td>Elastic Agent and Beats</td><td>Collect logs and endpoint events on hosts and ship them. Elastic Agent is managed centrally through Fleet and configured with <em>integrations</em> (System, Windows, Elastic Defend, and many more).</td><td>Universal forwarder plus add-ons</td></tr>
<tr><td>Ingest pipelines</td><td>Parse and enrich events on the way in, including renaming fields to ECS.</td><td>Props and transforms, field extractions</td></tr>
<tr><td>Elasticsearch</td><td>Stores and indexes the documents (each event is a JSON document) and answers searches.</td><td>Indexers</td></tr>
<tr><td>Kibana</td><td>The web interface: Discover for searching, dashboards, and the Security app.</td><td>Search head</td></tr>
<tr><td>Elastic Security</td><td>Detection rules, the alerts queue, cases, timelines, and endpoint response.</td><td>Enterprise Security</td></tr>
</table>
<p>Data lands in <strong>data streams</strong> named <code>type-dataset-namespace</code>. At Kestrel you will see <code>logs-system.security-default</code> (the Windows Security log), <code>logs-windows.sysmon_operational-default</code> (Sysmon), and <code>logs-endpoint.events.process-default</code> (Elastic Defend process events). You search them through a <strong>data view</strong> such as <code>logs-*</code>, the Kibana name for a pattern that matches several data streams. Alerts produced by detection rules are themselves documents in <code>.alerts-security.alerts-default</code>, which is why you can search and count alerts the same way you search logs.</p>

<h4>Elastic Common Schema (ECS)</h4>
<p>The <strong>Elastic Common Schema</strong> is a published list of field names and meanings that every Elastic integration maps its data into. A failed Windows logon, a failed Linux SSH login and a failed VPN login all put the account in <code>user.name</code>, the client address in <code>source.ip</code> and the result in <code>event.outcome</code>. One query or rule can then cover all three. Splunk solves the same problem with the Common Information Model (CIM) and data models; the idea is identical, the names differ.</p>
<p>ECS fields are grouped into <strong>field sets</strong> with a dotted prefix. The ones you will use every day:</p>
<table>
<tr><th>Field set</th><th>Common fields</th><th>Holds</th></tr>
<tr><td><code>@timestamp</code></td><td>(single field)</td><td>When the event happened, stored in UTC. Kibana displays it in the browser's time zone unless you change the setting.</td></tr>
<tr><td><code>event.*</code></td><td><code>event.code</code>, <code>event.action</code>, <code>event.category</code>, <code>event.type</code>, <code>event.outcome</code>, <code>event.dataset</code></td><td>What kind of event this is. <code>event.code</code> holds the source's own ID, such as the Windows event ID <code>4625</code>.</td></tr>
<tr><td><code>host.*</code></td><td><code>host.name</code>, <code>host.ip</code>, <code>host.os.type</code></td><td>The machine that recorded the event.</td></tr>
<tr><td><code>user.*</code></td><td><code>user.name</code>, <code>user.domain</code>, <code>user.target.name</code></td><td>The account involved. <code>user.target.name</code> is the account acted on, for example the member added to a group.</td></tr>
<tr><td><code>source.*</code>, <code>destination.*</code></td><td><code>.ip</code>, <code>.port</code>, <code>.bytes</code>, <code>.domain</code></td><td>The two ends of a connection. <code>source.bytes</code> is bytes sent by the source.</td></tr>
<tr><td><code>process.*</code></td><td><code>process.name</code>, <code>process.executable</code>, <code>process.command_line</code>, <code>process.pid</code>, <code>process.parent.name</code>, <code>process.parent.executable</code>, <code>process.hash.sha256</code></td><td>The running program. <code>process.name</code> is just the file name (<code>powershell.exe</code>); <code>process.executable</code> is the full path.</td></tr>
<tr><td><code>file.*</code>, <code>registry.*</code>, <code>dns.*</code>, <code>url.*</code></td><td><code>file.path</code>, <code>registry.path</code>, <code>dns.question.name</code>, <code>url.full</code></td><td>Objects the event touched.</td></tr>
<tr><td><code>winlog.*</code></td><td><code>winlog.event_data.*</code>, <code>winlog.channel</code></td><td>Windows-specific raw fields that have no ECS home, kept under their original names.</td></tr>
</table>
<p>The <strong>categorization fields</strong> deserve special attention. <code>event.category</code> says what area the event belongs to (<code>authentication</code>, <code>process</code>, <code>network</code>, <code>file</code>, <code>registry</code>, <code>iam</code>), <code>event.type</code> says what happened within it (<code>start</code>, <code>end</code>, <code>creation</code>, <code>deletion</code>, <code>change</code>, <code>info</code>), and <code>event.outcome</code> is <code>success</code>, <code>failure</code> or <code>unknown</code>. A rule written as "category authentication, outcome failure" works on every login source Kestrel has, without listing event IDs.</p>

<h4>Splunk fields to ECS fields for Windows events</h4>
<p>Kestrel's Splunk extracts Windows event fields under their Windows XML names (the names the <code>XmlWinEventLog</code> format uses), including for the Security log sourcetype <code>WinEventLog:Security</code> you searched in week 2; the <code>kestrel:winauth</code> export you searched in week 3 uses the same names. Here is how the same data appears in both SIEMs.</p>
<table>
<tr><th>Meaning</th><th>Splunk (Windows XML field names)</th><th>Elastic (ECS)</th></tr>
<tr><td>Event ID</td><td><code>EventCode</code></td><td><code>event.code</code></td></tr>
<tr><td>Computer that logged it</td><td><code>host</code> or <code>Computer</code></td><td><code>host.name</code></td></tr>
<tr><td>Account that logged on (4624, 4625)</td><td><code>TargetUserName</code></td><td><code>user.name</code></td></tr>
<tr><td>Client IP of the logon</td><td><code>IpAddress</code></td><td><code>source.ip</code></td></tr>
<tr><td>Logon type</td><td><code>LogonType</code></td><td><code>winlog.logon.type</code> (text such as <code>Network</code>) and <code>winlog.event_data.LogonType</code> (the number)</td></tr>
<tr><td>New process full path (4688)</td><td><code>NewProcessName</code></td><td><code>process.executable</code>; file name only in <code>process.name</code></td></tr>
<tr><td>Command line (4688, Sysmon 1)</td><td><code>CommandLine</code></td><td><code>process.command_line</code></td></tr>
<tr><td>Parent process full path</td><td><code>ParentProcessName</code> (4688) or <code>ParentImage</code> (Sysmon)</td><td><code>process.parent.executable</code>; file name only in <code>process.parent.name</code></td></tr>
<tr><td>Sysmon process image</td><td><code>Image</code></td><td><code>process.executable</code></td></tr>
<tr><td>Sysmon network destination</td><td><code>DestinationIp</code>, <code>DestinationPort</code></td><td><code>destination.ip</code>, <code>destination.port</code></td></tr>
</table>
<p>Two traps catch new analysts. First, <code>event.code</code> is stored as text (a keyword), not a number, so in ES|QL you compare it to <code>"4625"</code> in quotes. Second, for logon events Elastic puts the <em>target</em> account (the one logging on) in <code>user.name</code>; the account that requested the logon, if any, sits under <code>winlog.event_data.SubjectUserName</code>. Always check one raw event before you trust a field.</p>

<h4>KQL: the Kibana Query Language</h4>
<p>KQL is the filter language in the Kibana search bar and in Elastic "custom query" detection rules. It only <em>filters</em>: it decides which documents match. It cannot count, group or sort. That is the main difference from SPL, where filtering and statistics live in one pipeline.</p>
<table>
<tr><th>Need</th><th>KQL</th></tr>
<tr><td>Field equals value</td><td><code>event.code: 4625</code></td></tr>
<tr><td>Several values (OR)</td><td><code>event.code: (4624 or 4625)</code></td></tr>
<tr><td>Combine conditions</td><td><code>event.code: 4625 and source.ip: 10.10.30.77</code></td></tr>
<tr><td>Exclude</td><td><code>process.name: powershell.exe and not user.name: SYSTEM</code></td></tr>
<tr><td>Wildcard</td><td><code>user.name: svc_*</code> or <code>process.command_line: *urlcache*</code></td></tr>
<tr><td>Field exists</td><td><code>process.parent.name: *</code></td></tr>
<tr><td>Range</td><td><code>source.bytes &gt; 104857600</code></td></tr>
<tr><td>Phrase with spaces</td><td><code>process.command_line: "-ExecutionPolicy Bypass"</code></td></tr>
<tr><td>IP range (CIDR) on an IP field</td><td><code>source.ip: "10.60.0.0/16"</code></td></tr>
</table>
<p>Rules to remember:</p>
<ul>
<li><strong>Keyword fields match exactly, including case.</strong> Most ECS identifiers (<code>process.name</code>, <code>user.name</code>, <code>host.name</code>) are keyword fields. <code>process.name: powershell.exe</code> does <em>not</em> match a document whose value is <code>PowerShell.exe</code>. Splunk search is case-insensitive for field values, so translated searches silently lose hits. Use <code>(powershell.exe or PowerShell.exe)</code>, a case-insensitive ES|QL function, or check whether your integration provides a normalized field.</li>
<li><code>and</code> binds tighter than <code>or</code>. Use parentheses whenever you mix them: <code>event.code: 4625 and (user.name: svc_backup or user.name: svc_sql)</code>.</li>
<li>KQL has no regular expressions. Lucene query syntax, which Kibana can switch to, supports <code>/regex/</code>; KQL does not.</li>
<li>The time range comes from the time picker, not from the query.</li>
</ul>
<div class="callout"><strong>Exam tip:</strong> "KQL" means two different languages. In Kibana it is the Kibana Query Language described here. In Microsoft Sentinel and Defender it is the <em>Kusto</em> Query Language, a full pipeline language: <code>SecurityEvent | where EventID == 4625 | summarize count() by IpAddress</code>. If a question shows <code>| where</code> and <code>summarize</code>, it is Kusto.</div>

<h4>ES|QL: the Elasticsearch Query Language</h4>
<p>ES|QL is Elastic's piped query language. If you can read SPL, you can read ES|QL: data flows left to right through commands separated by <code>|</code>. ES|QL can filter, compute, aggregate and sort, and Elastic Security can run an ES|QL query as a detection rule.</p>
<pre class="data">FROM logs-system.security-default
| WHERE event.code == "4625" AND @timestamp &gt; NOW() - 1 hour
| STATS failures = COUNT(*), accounts = COUNT_DISTINCT(user.name) BY source.ip
| WHERE accounts &gt;= 15
| SORT accounts DESC
| LIMIT 20</pre>
<p>Read it line by line: start from the Security log data stream; keep failed logons from the last hour; for each source IP, count the failures and the number of different accounts tried; keep sources that tried 15 or more accounts (the shape of a password spray); show the worst first; return at most 20 rows.</p>
<table>
<tr><th>ES|QL command or function</th><th>Does</th><th>SPL equivalent</th></tr>
<tr><td><code>FROM index-pattern</code></td><td>Choose the data</td><td><code>index=... sourcetype=...</code></td></tr>
<tr><td><code>WHERE</code></td><td>Filter rows. Use <code>==</code>, <code>!=</code>, <code>&lt;</code>, <code>&gt;</code>, <code>AND</code>, <code>OR</code>, <code>NOT</code>, <code>IN ("a", "b")</code>, <code>LIKE</code> (wildcards <code>*</code> and <code>?</code>), <code>RLIKE</code> (regex)</td><td>search terms, <code>where</code></td></tr>
<tr><td><code>EVAL</code></td><td>Compute a new column: <code>EVAL mb = source.bytes / 1048576</code></td><td><code>eval</code></td></tr>
<tr><td><code>STATS ... BY</code></td><td>Aggregate: <code>COUNT(*)</code>, <code>COUNT_DISTINCT()</code>, <code>SUM()</code>, <code>AVG()</code>, <code>MIN()</code>, <code>MAX()</code>, <code>VALUES()</code></td><td><code>stats count, dc(), sum() by</code></td></tr>
<tr><td><code>DATE_TRUNC(1 hour, @timestamp)</code> or <code>BUCKET()</code></td><td>Group time into slots</td><td><code>bin _time span=1h</code> or <code>timechart</code></td></tr>
<tr><td><code>SORT field DESC</code></td><td>Order rows</td><td><code>sort -field</code></td></tr>
<tr><td><code>LIMIT n</code></td><td>Keep the first n rows</td><td><code>head n</code></td></tr>
<tr><td><code>KEEP</code>, <code>DROP</code>, <code>RENAME</code></td><td>Choose, remove or rename columns</td><td><code>table</code>, <code>fields -</code>, <code>rename</code></td></tr>
<tr><td><code>DISSECT</code>, <code>GROK</code></td><td>Extract fields from a text field with a pattern</td><td><code>rex</code></td></tr>
<tr><td><code>ENRICH policy ON field</code></td><td>Add columns from an enrich index</td><td><code>lookup</code></td></tr>
<tr><td><code>TO_LOWER()</code>, <code>TO_UPPER()</code></td><td>Normalize case before comparing</td><td><code>lower()</code>, <code>upper()</code></td></tr>
</table>
<p>Like KQL, ES|QL string comparisons are case-sensitive. <code>WHERE TO_LOWER(process.name) == "powershell.exe"</code> catches every spelling. String literals use double quotes. Unlike SPL, there is no implicit search: every condition is written out in <code>WHERE</code>.</p>
<p>Elastic Security also supports <strong>EQL</strong> (Event Query Language) for ordered sequences, for example "a Word process starts, then within one minute PowerShell makes a network connection on the same host":</p>
<pre class="data">sequence by host.name with maxspan=1m
  [process where event.type == "start" and process.parent.name == "WINWORD.EXE" and process.name == "powershell.exe"]
  [network where process.name == "powershell.exe"]</pre>
<p>You will not write EQL this week, but you should recognize it in a rule.</p>

<h4>Elastic detection rule types</h4>
<table>
<tr><th>Type</th><th>Fires when</th><th>Kestrel example</th></tr>
<tr><td>Custom query</td><td>Any document matches a KQL or Lucene query</td><td>R08: certutil with <code>-urlcache</code></td></tr>
<tr><td>Threshold</td><td>A count of matching documents, grouped by fields, reaches a number (optionally a count of distinct values of another field)</td><td>R02: 10 or more failed logons for one account from one source. R11: 15 or more distinct accounts failing from one source</td></tr>
<tr><td>EQL</td><td>An event or an ordered sequence matches</td><td>Office process followed by a script interpreter</td></tr>
<tr><td>ES|QL</td><td>The ES|QL query returns rows</td><td>The spray query above saved as a rule: the same job as R11, written as a query</td></tr>
<tr><td>Indicator match</td><td>A field matches a value in a threat intel index</td><td>Connections to known command-and-control IPs</td></tr>
<tr><td>New terms</td><td>A value appears for the first time in a look-back window</td><td>A user logs on to a server they have never used</td></tr>
<tr><td>Machine learning</td><td>An anomaly job scores an event above a threshold</td><td>Unusual process for a host</td></tr>
</table>

<h4>Alerts are documents too</h4>
<p>When an Elastic rule fires, it writes an alert document that copies the ECS fields of the source event and adds its own fields under <code>kibana.alert.*</code>. You will work with these on Wednesday and Thursday, when you measure and tune a week of Kestrel alerts.</p>
<table>
<tr><th>Alert field</th><th>Holds</th></tr>
<tr><td><code>kibana.alert.rule.name</code></td><td>The rule that fired. Group by it to see which rules make the most noise.</td></tr>
<tr><td><code>kibana.alert.severity</code>, <code>kibana.alert.risk_score</code></td><td>The severity (low, medium, high, critical) and the 0-100 risk score set on the rule.</td></tr>
<tr><td><code>kibana.alert.workflow_status</code></td><td><code>open</code>, <code>acknowledged</code> or <code>closed</code>: where the alert is in the analyst's workflow.</td></tr>
<tr><td><code>kibana.alert.threshold_result.count</code></td><td>For threshold rules, the count that crossed the threshold. Threshold alerts carry only the grouped fields, not every field of every event.</td></tr>
<tr><td><code>kibana.alert.original_time</code></td><td>The time of the source event. <code>@timestamp</code> on the alert is when the rule ran.</td></tr>
</table>
<p>So the question "which rule made the most alerts last week, and for which hosts?" is an ES|QL query over the alerts index:</p>
<pre class="data">FROM .alerts-security.alerts-default
| WHERE @timestamp &gt; NOW() - 7 days
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY kibana.alert.rule.name
| SORT alerts DESC</pre>
<p>This is the first query a detection engineer runs on Monday morning. A rule that produced 8,000 alerts across 600 hosts is behaving very differently from one that produced 8,000 alerts on one host. The first probably matches normal software everywhere; the second probably has one misconfigured machine behind it.</p>

<h4>Translating SPL: three worked examples</h4>
<p><strong>1. Failed logons for one account.</strong></p>
<pre class="data">SPL:    index=wineventlog EventCode=4625 TargetUserName=svc_backup
KQL:    event.code: 4625 and user.name: svc_backup
ES|QL:  FROM logs-system.security-default | WHERE event.code == "4625" AND user.name == "svc_backup"</pre>
<p><strong>2. Top sources of failures.</strong> KQL cannot do this, because it has no aggregation. Use ES|QL, or filter with KQL and use a Kibana visualization.</p>
<pre class="data">SPL:    index=wineventlog EventCode=4625 | stats count by IpAddress | sort -count | head 5
ES|QL:  FROM logs-system.security-default
        | WHERE event.code == "4625"
        | STATS count = COUNT(*) BY source.ip
        | SORT count DESC
        | LIMIT 5</pre>
<p><strong>3. Encoded PowerShell, excluding the management agent.</strong></p>
<pre class="data">SPL:    index=wineventlog EventCode=4688 NewProcessName="*\\powershell.exe" CommandLine="*-enc*" NOT ParentProcessName="*\\CcmExec.exe"
KQL:    process.name: powershell.exe and process.command_line: *-enc* and not process.parent.name: CcmExec.exe
ES|QL:  FROM logs-*
        | WHERE TO_LOWER(process.name) == "powershell.exe"
            AND TO_LOWER(process.command_line) LIKE "*-enc*"
            AND process.parent.name != "CcmExec.exe"</pre>
<p>Notice what changed. The SPL wildcard on a full path (<code>*\\powershell.exe</code>) became an exact match on the file-name field, because ECS gives you both. The SPL search was case-insensitive; the KQL version is not, and the ES|QL version handles case with <code>TO_LOWER</code>.</p>
<p>One more ES|QL detail in example 3: a row whose <code>process.parent.name</code> is empty (null) is dropped by <code>!=</code>, because comparisons with null are neither true nor false. If parent names can be missing, write <code>AND (process.parent.name IS NULL OR process.parent.name != "CcmExec.exe")</code>.</p>

<h4>A translation checklist</h4>
<ol>
<li><strong>Fields:</strong> map every field to its ECS name and confirm on a real event. Do not assume.</li>
<li><strong>Case:</strong> SPL values are case-insensitive; KQL keyword fields and ES|QL strings are not.</li>
<li><strong>Types:</strong> <code>event.code</code> is a string; byte counts are numbers; IP fields accept CIDR.</li>
<li><strong>Aggregation:</strong> anything after <code>| stats</code> needs ES|QL (or a threshold rule), not KQL.</li>
<li><strong>Time:</strong> Splunk <code>_time</code> and Elastic <code>@timestamp</code> are both stored in UTC; the display time zone is a user setting. Kestrel is UTC-6 in winter.</li>
<li><strong>Test:</strong> run both versions over the same time range and compare the counts. If they differ, find the rows that differ before you trust either.</li>
</ol>
<h4>Checking a translation in Kestrel Search</h4>
<p>This week's labs give you exports of Kestrel's Elastic data with the ECS field names kept (<code>index=elastic</code> for Monday's <code>logs-*</code> sample, <code>index=alerts</code> for the alert exports). Kestrel Search runs SPL, not KQL or ES|QL, so you check the <em>logic</em> of a KQL or ES|QL query by writing its SPL twin over the same fields and comparing the numbers.</p>
<table>
<tr><th>KQL or ES|QL</th><th>SPL twin in Kestrel Search</th></tr>
<tr><td><code>event.code: 4625 and source.ip: 10.10.30.77</code></td><td><code>index=elastic event.code=4625 source.ip=10.10.30.77</code></td></tr>
<tr><td><code>not user.name: adm_*</code></td><td><code>NOT user.name=adm_*</code></td></tr>
<tr><td><code>STATS n = COUNT_DISTINCT(user.name) BY source.ip</code></td><td><code>| stats dc(user.name) AS n BY source.ip</code></td></tr>
<tr><td><code>SORT n DESC | LIMIT 1</code></td><td><code>| sort - n | head 1</code></td></tr>
<tr><td>Exact, case-sensitive match on a keyword field</td><td><code>| where process.name="powershell.exe"</code></td></tr>
</table>
<p>The last row matters. The SPL base search matches values without regard to case, like Splunk. <code>where</code> compares strings exactly, so it reproduces how a KQL keyword field or an ES|QL <code>==</code> behaves. Run both and the difference is the set of events a case-sensitive translation would miss.</p>
<div class="callout"><strong>Analyst tip:</strong> when a translated query returns fewer results than the original, suspect case and field mapping first. When it returns more, suspect a missing parenthesis around an <code>or</code>.</div>
<div class="callout"><strong>Exam tip:</strong> CySA+ does not expect you to memorize every vendor's syntax. It expects you to read a query, say what it finds, and spot why it misses something (wrong field, case, a filter that is too broad). Practice reading before writing.</div>
` },
      lab: {
        title: 'Monday\'s Elastic queue, then check four translations',
        intro: `<p>Monday 2027-02-01, 07:00 to 11:00 CST. Kestrel's 12 Elastic rules have filled the queue. First, work the eight tickets in the <strong>Elastic queue</strong> set of the SOC Console. Every ticket has <strong>Investigate</strong> buttons that open the Monday <code>logs-*</code> export in Kestrel Search (<code>index=elastic</code>, 1,687 events, ECS field names, times in UTC).</p>
<p>Then help Marcus Chen, the Tier 2 lead, who is moving searches into Elastic. Run each query below as written in <strong>Kestrel Explore</strong>, Kestrel's Elastic console (Discover, with the time picker on Monday 13:00 to 17:00 UTC). Then write its SPL twin over the same ECS fields in Kestrel Search and compare the two answers: where they differ, find out why.</p>`,
        tools: [{ id: 'explore', scenario: 'w04', view: 'discover', dv: 'logs', from: '2027-02-01T13:00:00.000Z', to: '2027-02-01T17:00:00.000Z', label: 'Open Monday\'s logs-* in Kestrel Explore (Elastic)' }],
        steps: [
          { text: 'Open the SOC Console, choose the Elastic queue set, and read the rule query shown on each ticket before you look at the evidence.', min: 4 },
          { text: 'Work KST-4101 to KST-4105. For each, run at least one Investigate search, then submit disposition, severity, technique, escalation and a note that cites a number from your search.', min: 26 },
          { text: 'Work KST-4106 to KST-4108. For KST-4106 and KST-4107, build the host timeline in Kestrel Search and decide whether the two tickets are one incident.', min: 18 },
          { text: 'Open Kestrel Explore (button above). Type K1 and then K2 into the KQL bar and read the hit counts. Then run the SPL twins in Kestrel Search: K2 finds one event fewer in Elastic than in Splunk-style matching. Find it (tasks 1 and 2).', min: 11 },
          { text: 'In Kestrel Explore, switch the query bar to ES|QL and run E1 and E2. Run the SPL twins with stats dc() BY source.ip, sort and head, and check they agree (tasks 3 and 4). Note why E1 and E2 give different answers.', min: 11 }
        ],
        console: 'w4-queue',
        search: { datasets: ['w04-kestrel-elastic-events-2027-02-01'], query: 'index=elastic | stats count BY event.dataset, event.code | sort - count', earliest: '02/01/2027:13:00:00', latest: '02/01/2027:17:00:00' },
        files: [{ name: 'kestrel-elastic-events-2027-02-01.csv', path: 'data/labs/w04/kestrel-elastic-events-2027-02-01.csv', note: 'Monday logs-* export from KST-ELASTIC-01, 13:00-17:00 UTC, 1,687 events with ECS field names. Opens in Kestrel Search as index=elastic.' }],
        data: `<p><strong>Queries to check</strong> (Elastic syntax: run each in Kestrel Explore, then translate it to SPL over <code>index=elastic</code>)</p>
<pre class="data">K1 (KQL):   event.code: 4625 and source.ip: 10.10.30.77

K2 (KQL):   process.name: powershell.exe and not user.name: adm_*

E1 (ES|QL): FROM logs-*
            | WHERE event.code == "4625"
            | STATS accounts = COUNT_DISTINCT(user.name) BY source.ip
            | SORT accounts DESC
            | LIMIT 1

E2 (ES|QL): FROM logs-*
            | WHERE event.category == "authentication" AND event.outcome == "failure"
            | STATS accounts = COUNT_DISTINCT(user.name) BY source.ip
            | SORT accounts DESC
            | LIMIT 1</pre>`,
        tasks: [
          { q: 'Run K1 on the Monday data (in Kestrel Explore, or its SPL twin). How many events match?', accept: ['19', 'nineteen'], hint: 'Kestrel Explore shows the hit count above the histogram. SPL: index=elastic event.code=4625 source.ip=10.10.30.77 | stats count', explain: 'Nineteen failed logons from 10.10.30.77 (KST-ENG-WS-039) between 14:02 and 14:05 UTC against svc_backup, svc_sql, svc_scan, dlang and adm_lortiz. The same source logged on successfully as svc_backup at 14:31: the start of the KST-4106 incident.' },
          { q: 'K2 is case-sensitive because process.name is a keyword field. Which host has the one non-admin PowerShell event that Splunk-style matching finds but K2 misses?', accept: ['kst-fin-ws-014', 'kst-fin-ws-014.corp.kestrelmfg.example'], hint: 'index=elastic process.name=powershell.exe NOT user.name=adm_* | where process.name!="powershell.exe" | table _time, host.name, user.name, process.name', explain: 'The base search finds 344 events and the case-sensitive where clause keeps 343. The missing one is dlang on KST-FIN-WS-014, where the process name was logged as PowerShell.exe. The POWERSHELL.EXE event on KST-IT-WS-002 is excluded anyway, by not user.name: adm_*. Fix the KQL with (powershell.exe or PowerShell.exe), or use TO_LOWER in ES|QL.' },
          { q: 'Run E1 (in Kestrel Explore, or its SPL twin). What value is in the accounts column?', accept: ['5', 'five'], hint: 'Paste E1 into the ES|QL editor in Kestrel Explore. SPL: index=elastic event.code=4625 | stats dc(user.name) AS accounts BY source.ip | sort - accounts | head 1', explain: '10.10.30.77 tried 5 distinct accounts. COUNT_DISTINCT and dc() count different values, so svc_backup counts once even though it failed 11 times. Five accounts is well under R11\'s spray threshold of 15, which is why no spray alert fired for this source.' },
          { q: 'Run E2 (in Kestrel Explore, or its SPL twin). Which source.ip does it return?', accept: ['203.0.113.33'], hint: 'Paste E2 into the ES|QL editor in Kestrel Explore. SPL: index=elastic event.category=authentication event.outcome=failure | stats dc(user.name) AS accounts BY source.ip | sort - accounts | head 1', explain: '203.0.113.33 tried 24 accounts against the VPN portal. Those failures have no Windows event.code, so E1 never sees them. E2 uses the ECS categorization fields, which every authentication source fills in: one query covers Windows, VPN and anything else mapped to ECS. That is the point of a common schema.' }
        ]
      },
      check: { questions: [
        { q: 'An analyst moves a Splunk search for EventCode=4625 to Elastic and writes the ES|QL condition WHERE event.code == 4625. The query returns an error or no rows. What is the MOST likely cause?', options: ['ES|QL cannot query the Windows Security data stream, so the search needs KQL', 'Elastic renumbers Windows event IDs at ingest, so a failed logon is stored as 4624', 'event.code is a keyword (string) field, so the value must be quoted', 'ES|QL only accepts the original Windows name, so the field must be written EventCode'], answer: 2, explain: 'ECS stores event.code as a keyword, so ES|QL needs WHERE event.code == "4625". ECS does not rename event IDs, and EventCode is the Splunk name.' },
        { q: 'A detection engineer wants one rule that catches failed logins from Windows, Linux SSH and the VPN appliance. Which approach BEST uses ECS?', options: ['Filter on event.category: authentication and event.outcome: failure', 'Write three rules, one per source, each keyed on that product\'s own event ID', 'Search the message field for "failed" so every vendor\'s wording is caught', 'Filter on host.name for every device that sends logins, joined with or'], answer: 0, explain: 'Categorization fields are the same across sources, so one condition covers all three. Message text varies by vendor and is slow to search.' },
        { q: 'In the Kibana search bar an analyst types process.name: powershell.exe. Events where the value is POWERSHELL.EXE do not appear. Why?', options: ['KQL skips values written in capitals unless the query uses a wildcard', 'The time picker excludes events ingested more than a day after they happened', 'KQL searches only the event.original text, not parsed fields such as process.name', 'process.name is a keyword field, and keyword matching is case-sensitive'], answer: 3, explain: 'Keyword fields store the exact value. KQL matches it exactly, including case. Splunk would have matched both spellings.' },
        { q: 'Which query language is shown? SecurityEvent | where EventID == 4625 | summarize count() by IpAddress', options: ['Kibana Query Language', 'Kusto Query Language', 'ES|QL', 'SPL'], answer: 1, explain: 'The SecurityEvent table, where and summarize are Kusto (Microsoft Sentinel and Defender). Kibana KQL has no pipes, and ES|QL uses WHERE and STATS.' },
        { q: 'An analyst needs the top 10 hosts by number of process starts over the last day in Elastic. Which tool fits?', options: ['A KQL query on event.type: start, with the Discover table sorted by host.name', 'A Lucene query with a regular expression on host.name', 'An ES|QL query with STATS ... BY host.name, SORT and LIMIT', 'An indicator match rule that compares host.name with a threat feed'], answer: 2, explain: 'Counting and ranking need aggregation. KQL only filters. ES|QL STATS, SORT and LIMIT do the job in one query.' },
        { q: 'Kestrel wants an alert when one source IP fails logons against 15 or more different accounts within 10 minutes. Which Elastic rule type fits BEST without writing a sequence?', options: ['Threshold or ES|QL rule that counts distinct user.name per source.ip', 'Custom query rule on event.outcome: failure, one alert per matching event', 'New terms rule on user.name, alerting the first time an account fails', 'EQL sequence of 15 failed logons joined by source.ip'], answer: 0, explain: 'This is a count of distinct values per group: a threshold rule with a cardinality condition, or an ES|QL rule with COUNT_DISTINCT. A custom query fires on single events.' },
        { q: 'A translated KQL query reads event.code: 4625 and user.name: svc_backup or user.name: svc_sql. It returns many successful logons for svc_sql. What is wrong?', options: ['KQL treats or as a search word, so it matches the literal text "or"', 'user.name holds the caller in logon events, so svc_sql is the requesting account, not the target', 'Keyword fields need a wildcard, so svc_sql matches every svc_ account', 'and binds tighter than or, so the svc_sql condition is evaluated on its own'], answer: 3, explain: 'The query is read as (4625 and svc_backup) or (svc_sql). Parentheses fix it: event.code: 4625 and (user.name: svc_backup or user.name: svc_sql).' },
        { q: 'An allowlist for a PowerShell rule excludes process.parent.name: CcmExec.exe. A reviewer suggests a stronger condition. Which is BEST?', options: ['Exclude user.name: SYSTEM, because the management agent always runs as SYSTEM', 'Exclude process.parent.executable with the full path of the management agent', 'Also exclude process.name: powershell.exe whenever the parent is CcmExec.exe', 'Lower the rule severity to low so allowlisted alerts sort to the bottom'], answer: 1, explain: 'A full path in a protected folder (the SCCM client runs from C:\\Windows\\CCM\\CcmExec.exe, which only administrators can write to) is harder for an attacker to reproduce than a file name, which anyone can copy. Excluding SYSTEM would hide any attacker running as SYSTEM.' },
        { q: 'Which ES|QL line is the equivalent of SPL | bin _time span=1h | stats count by _time?', options: ['| EVAL hour = DATE_TRUNC(1 hour, @timestamp) | KEEP hour, @timestamp', '| STATS count = COUNT(*) BY @timestamp | WHERE @timestamp > NOW() - 1 hour', '| STATS count = COUNT(*) BY hour = DATE_TRUNC(1 hour, @timestamp)', '| SORT @timestamp | LIMIT 60 | STATS count = COUNT(*)'], answer: 2, explain: 'DATE_TRUNC (or BUCKET) puts each event into an hourly slot, and STATS counts per slot. The other lines filter, sort or select columns.' },
        { q: 'A Splunk search returns 312 events. The analyst\'s Elastic translation over the same time range returns 287. What should the analyst do FIRST?', options: ['Find the events in one result but not the other, and check their case and field mapping', 'Assume Elastic dropped events at ingest and open a support case with the vendor first', 'Report the average of the two counts, since the true number is probably in between', 'Keep the Splunk count as the reference and retire the Elastic translation'], answer: 0, explain: 'A count difference is a clue. Look at the rows that differ; case-sensitive matching and a wrong field mapping are the usual causes. Blaming the pipeline first wastes time.' }
      ] },
      submit: {
        prompt: 'Translate these three Kestrel Splunk searches into both KQL (where possible) and ES|QL: (1) index=wineventlog EventCode=4720 | table _time, SubjectUserName, TargetUserName; (2) index=wineventlog EventCode=4688 CommandLine="*vssadmin*delete*shadows*"; (3) index=wineventlog EventCode=4624 LogonType=10 | stats count by TargetUserName, IpAddress | sort -count. For each one, list the ECS fields you used and why, say whether KQL can express it, and name one way the translation could silently miss events (case, field mapping, null values or types).',
        minWords: 250,
        rubric: ['All three searches translated with ECS field names, using ES|QL where aggregation is needed', 'Each field choice is justified, including where a raw winlog field is needed', 'States correctly which searches KQL cannot express and why', 'Names a specific, realistic way each translation could miss events']
      }
    },
    {
      n: 2,
      title: 'Detection engineering with Sigma',
      summary: 'Write Sigma rules, convert them to both SIEMs, and prove each fires with Atomic Red Team.',
      learn: { html: `
<p>Yesterday you translated searches by hand. That works for five searches. It does not work for the 300 rules a mature SOC maintains across two SIEMs, where every hand translation is a chance to introduce a bug. Detection engineers solve this the way software engineers do: write the logic once in a neutral format, generate the product-specific versions with a tool, keep everything in version control, and test it before it ships.</p>

<h4>What detection engineering is</h4>
<p><strong>Detection engineering</strong> is the work of designing, building, testing and maintaining the rules that turn logs into alerts. At Kestrel it belongs to Tier 3, but every analyst feeds it: the false positives you close and the misses you find are its raw material. A detection has a life cycle:</p>
<ol>
<li><strong>Requirement:</strong> a threat worth detecting, usually stated as an ATT&amp;CK technique and a reason. "Macros are the top initial access method in our phishing reports; detect Office spawning a script interpreter (T1204.002, T1059)."</li>
<li><strong>Data check:</strong> do we collect the events the rule needs, on the hosts that matter? A process-creation rule is useless on hosts without command-line logging.</li>
<li><strong>Write:</strong> express the logic, with the known false positives in mind.</li>
<li><strong>Test:</strong> prove it fires on the attack (a true-positive test) and stays quiet on normal business (a false-positive test against recent data).</li>
<li><strong>Deploy:</strong> through review, with an owner, a severity and a response playbook.</li>
<li><strong>Monitor and tune:</strong> track volume and precision; tune with documented exceptions (tomorrow's topic).</li>
<li><strong>Retire or replace:</strong> when the data source goes away or a better rule covers the technique.</li>
</ol>

<h4>Sigma: one rule format for every SIEM</h4>
<p><strong>Sigma</strong> is an open, vendor-neutral format for log detection rules, written in YAML. It is to SIEM queries what YARA is to file signatures and Snort/Suricata rules are to network traffic. The public SigmaHQ repository holds thousands of community rules, and many vendors publish Sigma alongside their threat reports. A Sigma rule describes <em>what to look for</em> in generic field names; a converter turns it into SPL, KQL, Lucene, ES|QL or another backend's query.</p>
<p>Here is a complete Kestrel rule, followed by what each part means.</p>
<pre class="data">title: Office Application Spawns Script Interpreter
id: 6f1c2b8e-3a4d-4e5f-9b7a-2c8d1e0f4a63
status: experimental
description: Detects Word, Excel or PowerPoint starting PowerShell, cmd or wscript, a common result of a malicious macro.
references:
    - https://attack.mitre.org/techniques/T1204/002/
author: Kestrel SOC
date: 2027-02-02
tags:
    - attack.execution
    - attack.t1204.002
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\\WINWORD.EXE'
            - '\\EXCEL.EXE'
            - '\\POWERPNT.EXE'
    selection_child:
        Image|endswith:
            - '\\powershell.exe'
            - '\\cmd.exe'
            - '\\wscript.exe'
    filter_finance_addin:
        ParentImage|endswith: '\\EXCEL.EXE'
        Image|endswith: '\\cmd.exe'
        CommandLine|contains: 'KST-FS-01\\finance\\recon\\refresh_rates.bat'
    condition: all of selection_* and not filter_finance_addin
falsepositives:
    - Approved finance add-in that runs a batch file from KST-FS-01 (filtered above)
    - Other line-of-business macros; document each one before excluding it
level: high</pre>
<table>
<tr><th>Key</th><th>Meaning</th></tr>
<tr><td><code>title</code></td><td>Short description of what is detected. Analysts see it in the alert queue, so make it specific.</td></tr>
<tr><td><code>id</code></td><td>A random UUID (version 4) that never changes, even when the title does. Other rules and tickets refer to the rule by id.</td></tr>
<tr><td><code>status</code></td><td>Maturity: <code>experimental</code> (new, not yet proven), <code>test</code> (being tested, few known issues), <code>stable</code> (proven in production), <code>deprecated</code> (replaced), <code>unsupported</code> (cannot be used as is).</td></tr>
<tr><td><code>description</code>, <code>references</code>, <code>author</code>, <code>date</code>, <code>modified</code></td><td>Documentation. Dates use YYYY-MM-DD.</td></tr>
<tr><td><code>tags</code></td><td>ATT&amp;CK tactics and techniques in lowercase: <code>attack.execution</code>, <code>attack.t1059.001</code>. Coverage reports are built from these tags, so wrong tags give wrong coverage.</td></tr>
<tr><td><code>logsource</code></td><td>Which logs the rule applies to: <code>category</code> (a kind of event such as <code>process_creation</code>, <code>network_connection</code>, <code>file_event</code>, <code>registry_set</code>, <code>process_access</code>, <code>dns_query</code>), <code>product</code> (<code>windows</code>, <code>linux</code>, <code>aws</code>), and <code>service</code> (a specific log such as <code>security</code>, <code>system</code>, <code>sysmon</code>, <code>powershell</code>).</td></tr>
<tr><td><code>detection</code></td><td>Named search blocks (any name you like; by convention <code>selection*</code> and <code>filter*</code>) and a <code>condition</code> that combines them.</td></tr>
<tr><td><code>falsepositives</code></td><td>Known benign causes. This is a gift to the analyst who triages the alert at 3 a.m.</td></tr>
<tr><td><code>level</code></td><td><code>informational</code>, <code>low</code>, <code>medium</code>, <code>high</code> or <code>critical</code>.</td></tr>
</table>

<h4>How the detection block is evaluated</h4>
<p>Three rules explain almost every Sigma detection:</p>
<ul>
<li><strong>Fields inside one block are ANDed.</strong> In <code>filter_finance_addin</code>, the parent, the image and the command line must all match.</li>
<li><strong>A list of values for one field is ORed.</strong> <code>ParentImage|endswith</code> with three values matches any of the three Office programs.</li>
<li><strong>The condition combines blocks</strong> with <code>and</code>, <code>or</code>, <code>not</code>, parentheses, and the shortcuts <code>1 of selection_*</code> (any block whose name starts with selection_), <code>all of selection_*</code>, <code>1 of them</code> and <code>all of them</code>.</li>
</ul>
<p>When you need a list of values that must <em>all</em> be present, add the <code>all</code> modifier: <code>CommandLine|contains|all</code> with values <code>DownloadString</code> and <code>Net.WebClient</code> matches only command lines containing both. Without <code>all</code>, either one is enough, and the rule gets much noisier.</p>
<p><strong>Value modifiers</strong> follow the field name after a pipe:</p>
<table>
<tr><th>Modifier</th><th>Matches</th></tr>
<tr><td>(none)</td><td>The whole value exactly. <code>*</code> and <code>?</code> act as wildcards.</td></tr>
<tr><td><code>contains</code>, <code>startswith</code>, <code>endswith</code></td><td>Value anywhere, at the start, or at the end</td></tr>
<tr><td><code>all</code></td><td>Every value in the list must match (changes OR to AND)</td></tr>
<tr><td><code>re</code></td><td>A regular expression</td></tr>
<tr><td><code>cidr</code></td><td>An IP inside a range, such as <code>10.60.0.0/16</code></td></tr>
<tr><td><code>base64offset</code></td><td>A string inside base64-encoded data, at any of the three possible alignments</td></tr>
<tr><td><code>windash</code></td><td>Variants of a command-line switch: <code>-enc</code> also matches <code>/enc</code> and Unicode dash characters attackers use to dodge rules</td></tr>
</table>
<p>Two details trip up beginners. First, Sigma string matching is <strong>case-insensitive</strong> by default; each backend is responsible for making that true in its own query language. Second, in Sigma values the backslash escapes wildcards, so a path such as <code>'\\EXCEL.EXE'</code> is written with single backslashes and a single-quoted YAML string.</p>

<h4>Detect behavior, not just indicators</h4>
<p>The easiest rules to write match an indicator: a file hash, an IP address, a domain. They are also the easiest for an attacker to beat, because changing a hash or renting a new server costs almost nothing. David Bianco's <strong>Pyramid of Pain</strong> ranks indicators by how much it hurts the attacker when you detect them: hashes at the bottom, then IPs, domains, network and host artifacts, tools, and at the top <strong>TTPs</strong> (tactics, techniques and procedures). A rule on behavior, such as "an Office program starts a script interpreter," keeps working when the attacker changes the payload, the server and the file name.</p>
<p>Ask three questions of every rule you write:</p>
<ul>
<li><strong>What must the attacker do?</strong> Dumping LSASS requires opening the LSASS process with memory-read rights. That is harder to avoid than a tool name.</li>
<li><strong>What can the attacker change for free?</strong> File names, command-line spelling (<code>-enc</code>, <code>-EncodedCommand</code>, <code>/enc</code>), paths, case. Do not let the rule depend on them; use <code>windash</code>, several values and <code>endswith</code> on paths.</li>
<li><strong>What does normal look like?</strong> Run the query over a week of real data before you deploy. The answer shapes the filters and the <code>falsepositives</code> section.</li>
</ul>
<p>Indicator rules still have a place: an indicator match rule against a fresh threat intel feed catches known infrastructure quickly. They are a complement to behavior rules, not a replacement.</p>
<h4>Common mistakes in new Sigma rules</h4>
<table>
<tr><th>Mistake</th><th>Effect</th></tr>
<tr><td><code>startswith</code> on a full path where <code>endswith</code> was meant</td><td>Never matches</td></tr>
<tr><td>A condition naming a block that does not exist</td><td>Conversion fails, or the rule never deploys</td></tr>
<tr><td>A list where every value is required, without <code>|all</code></td><td>Far more alerts than intended</td></tr>
<tr><td>Wrong <code>logsource</code> for the event (a Security log event under <code>process_creation</code>)</td><td>The query runs against the wrong data and matches nothing</td></tr>
<tr><td>Wrong ATT&amp;CK tag</td><td>Coverage reports are wrong</td></tr>
<tr><td>Filter on a file name or user name the attacker controls</td><td>Easy bypass</td></tr>
<tr><td>Converting without a pipeline</td><td>Valid query, wrong field names, silent failure</td></tr>
</table>

<h4>Field names and pipelines</h4>
<p>Sigma rules use the field names of the original log source. For Windows process creation that means the Sysmon names: <code>Image</code>, <code>ParentImage</code>, <code>CommandLine</code>, <code>ParentCommandLine</code>, <code>User</code>, <code>OriginalFileName</code>. For the Security log it means the event's own names: <code>EventID</code>, <code>TargetUserName</code>, <code>IpAddress</code>, <code>LogonType</code>. A <strong>processing pipeline</strong> renames them for the target SIEM and adds the conditions that select the right logs.</p>
<table>
<tr><th>Sigma field</th><th>Splunk (Sysmon / XmlWinEventLog)</th><th>Elastic (ECS)</th></tr>
<tr><td><code>Image</code></td><td><code>Image</code></td><td><code>process.executable</code></td></tr>
<tr><td><code>ParentImage</code></td><td><code>ParentImage</code></td><td><code>process.parent.executable</code></td></tr>
<tr><td><code>CommandLine</code></td><td><code>CommandLine</code></td><td><code>process.command_line</code></td></tr>
<tr><td><code>ParentCommandLine</code></td><td><code>ParentCommandLine</code></td><td><code>process.parent.command_line</code></td></tr>
<tr><td><code>OriginalFileName</code></td><td><code>OriginalFileName</code></td><td><code>process.pe.original_file_name</code></td></tr>
<tr><td><code>EventID</code></td><td><code>EventCode</code></td><td><code>event.code</code></td></tr>
</table>
<p>Without a pipeline, the converter leaves the Sigma names in place. The query is syntactically valid and returns nothing in Elastic, because there is no field called <code>Image</code>. A rule that silently matches nothing is worse than no rule, because everyone believes the technique is covered.</p>

<h4>Converting with pySigma and sigma-cli</h4>
<p><strong>pySigma</strong> is the Python library that parses Sigma rules and converts them; <strong>sigma-cli</strong> is its command-line tool. Each SIEM is a <em>backend</em> plugin, and each backend ships pipelines for common data models.</p>
<pre class="data">pip install sigma-cli
sigma plugin install splunk
sigma plugin install elasticsearch
sigma list targets
sigma list pipelines

sigma check rules/
sigma convert -t splunk -p splunk_windows rules/office_child_script.yml
sigma convert -t lucene -p ecs_windows rules/office_child_script.yml
sigma convert -t esql   -p ecs_windows rules/office_child_script.yml
sigma convert -t lucene -p ecs_windows -f siem_rule_ndjson rules/ &gt; kestrel_rules.ndjson</pre>
<p>The first three lines are how a team sets sigma-cli up on its own workstation. In today's lab it is already installed in Kestrel Terminal, on a shell on KST-ELASTIC-01, with the Splunk and Elasticsearch backends and Kestrel's own pipeline, <code>kestrel_splunk</code>, which adds Kestrel's index and sourcetype so the converted SPL runs as is in Kestrel Search.</p>
<p><code>-t</code> is the target backend, <code>-p</code> the pipeline, and <code>-f</code> an output format; <code>siem_rule_ndjson</code> produces Elastic detection rules you can import in Kibana. <code>sigma check</code> validates rules: missing fields, a condition that references a block that does not exist, invalid tags, duplicate ids.</p>
<p>Simplified output for the rule above (real output adds escaping, and the pipeline may add conditions that select the log source):</p>
<pre class="data">Splunk:
ParentImage IN ("*\\\\WINWORD.EXE", "*\\\\EXCEL.EXE", "*\\\\POWERPNT.EXE") Image IN ("*\\\\powershell.exe", "*\\\\cmd.exe", "*\\\\wscript.exe")
NOT (ParentImage="*\\\\EXCEL.EXE" Image="*\\\\cmd.exe" CommandLine="*KST-FS-01\\\\finance\\\\recon\\\\refresh_rates.bat*")

Elastic (Lucene, ecs_windows):
process.parent.executable:(*\\\\WINWORD.EXE OR *\\\\EXCEL.EXE OR *\\\\POWERPNT.EXE) AND process.executable:(*\\\\powershell.exe OR *\\\\cmd.exe OR *\\\\wscript.exe)
AND NOT (process.parent.executable:*\\\\EXCEL.EXE AND process.executable:*\\\\cmd.exe AND process.command_line:*KST-FS-01\\\\finance\\\\recon\\\\refresh_rates.bat*)</pre>
<p>Notice the doubled backslashes: both query languages treat a single backslash as an escape character, so the converter writes two. Hand-written translations get this wrong all the time.</p>
<p>Sigma also has <strong>correlation rules</strong> (Sigma 2.0) for counting: <code>event_count</code>, <code>value_count</code> and <code>temporal</code> correlations build thresholds such as "15 different accounts failing from one source in 10 minutes" on top of a base rule. Backend support is still uneven, so many teams build threshold logic natively in each SIEM and keep the single-event logic in Sigma.</p>

<h4>Detection as code</h4>
<p><strong>Detection as code</strong> means managing detections the way developers manage software: as text files in a Git repository, changed through reviewed pull requests, checked by automated tests, and deployed by a pipeline instead of by hand in a web console. Elastic publishes its own prebuilt rules this way in its open <code>detection-rules</code> repository.</p>
<pre class="data">kestrel-detections/
  rules/windows/process_creation/office_child_script.yml
  rules/windows/security/svc_account_logon_sweep.yml
  tests/office_child_script/true_positive_macro.json
  tests/office_child_script/benign_finance_addin.json
  pipelines/kestrel_ecs.yml
  ci/check_and_convert.ps1</pre>
<p>A pull request at Kestrel runs these steps automatically:</p>
<ol>
<li><code>sigma check</code> on every changed rule.</li>
<li>Convert to Splunk and Elastic. A conversion error fails the build.</li>
<li>Run the converted query against the test events: every <code>true_positive</code> file must match and every <code>benign</code> file must not.</li>
<li>Run the query against the last 30 days of real data and report the expected daily alert count. A reviewer rejects a rule that would add 2,000 alerts a day.</li>
<li>After approval and merge, deploy through the APIs (Kibana's detection engine API at <code>/api/detection_engine/rules</code>, Splunk saved searches through REST). Rollback is a Git revert.</li>
</ol>
<p>The benefits are the ones software teams already know: every change has an author, a reason and a reviewer; tests catch the broken backslash before production does; and when an auditor asks "what changed in your detections last quarter?" the answer is <code>git log</code>.</p>

<h4>Proving a rule fires: Atomic Red Team</h4>
<p>A rule that has never fired on a real attack is a hypothesis. <strong>Atomic Red Team</strong> is an open-source library of small, focused tests, each mapped to one ATT&amp;CK technique, that reproduce attacker behavior on a test machine. The PowerShell module <strong>Invoke-AtomicRedTeam</strong> runs them.</p>
<pre class="data">Invoke-AtomicTest T1059.001 -ShowDetailsBrief          # list the tests for a technique
Invoke-AtomicTest T1059.001 -TestNumbers 2 -ShowDetails # read exactly what test 2 will do
Invoke-AtomicTest T1059.001 -TestNumbers 2 -CheckPrereqs
Invoke-AtomicTest T1059.001 -TestNumbers 2 -GetPrereqs  # download or install what the test needs
Invoke-AtomicTest T1059.001 -TestNumbers 2              # run it
Invoke-AtomicTest T1059.001 -TestNumbers 2 -Cleanup     # undo its changes</pre>
<p>Each test is defined in YAML under <code>atomics/T1059.001/T1059.001.yaml</code> with a name, the supported platforms, input arguments, any dependencies, and an executor (<code>powershell</code>, <code>command_prompt</code>, <code>sh</code>, <code>bash</code>) with the command and a cleanup command. Always read a test with <code>-ShowDetails</code> before running it: some tests change security settings or download files from the internet.</p>
<p>A Kestrel validation run follows a fixed routine:</p>
<ol>
<li>Get approval through a change ticket and tell the SOC shift lead the time window and the test host, so nobody escalates your test as a real incident.</li>
<li>Use a lab or designated test host, never a production server or a user's laptop.</li>
<li>Record the exact start time in UTC, the host, the technique and the test number.</li>
<li>Run the test, then search for the alert in both SIEMs. Record the alert id, the time it fired, and how long the rule took to fire.</li>
<li>Run the cleanup command and confirm the host is back to normal.</li>
<li>If the rule did not fire, find out why: missing telemetry, a field mapping problem, a filter that is too broad, or logic that does not match how the technique really looks.</li>
</ol>
<div class="callout"><strong>Analyst tip:</strong> an atomic test is one way to perform a technique, not every way. A rule that catches the atomic for T1003.001 (LSASS memory) may still miss a different dumping tool. Use atomics to prove the pipeline works end to end, then think about variations an attacker would use.</div>
<div class="callout"><strong>Exam tip:</strong> expect questions that show a rule or query and ask why it missed an attack or why it is noisy. The usual answers are a wrong field or log source, a missing condition (OR where AND was meant), a filter keyed on something an attacker controls (a file name or a user name), or a threshold set above what the attack produced.</div>
` },
      lab: {
        title: 'Review PR #112: check, fix, convert and back-test seven Sigma rules',
        intro: `<p>Kestrel's detection repository has a pull request with seven new rules written by a new hire. CI is not set up yet, so you are the pipeline. Open a shell on KST-ELASTIC-01 in Kestrel Terminal: the rules are in <code>~/kestrel-detections/rules</code>, and <code>PR-112.txt</code> says what each one is meant to do. The folder is read-only; write fixed copies to <code>~/work</code> with <code>sed</code>.</p>
<p>A rule is not proven until it fires on the attack. On Tuesday Marcus Chen ran Atomic Red Team tests and two purple-team variants on the test host KST-ENG-WS-040 (<code>tests/atomic-run-2027-02-02.log</code>). Convert each rule to SPL with <code>-p kestrel_splunk</code> and paste it into Kestrel Search with the Tuesday Sysmon data loaded (<code>index=wineventlog</code>, 404 events, 14:00 to 18:00 UTC). Open Kestrel Search with this lab's button so the time picker is set to that window: other weeks' Sysmon data shares <code>index=wineventlog</code>.</p>`,
        steps: [
          { text: 'In Kestrel Terminal, read PR-112.txt, README.md and the atomic run log. Run sigma check on rules/ and read every line of its output (task 1).', min: 6 },
          { text: 'Rule 1: find the wrong modifier with grep, write a fixed copy to ~/work with sed, convert it with -t splunk -p kestrel_splunk, and run the SPL in Kestrel Search. Run the unfixed version too and compare (task 2).', min: 9 },
          { text: 'Rule 3: convert and run it as written and count the matches. Add |all with sed, convert again and recount; note which matches are not the atomic test (task 3).', min: 7 },
          { text: 'Rule 2: fix the condition with sed, re-run sigma check on the copy, convert and run it. Compare the matches with the encoded-command test at 16:08:12 (task 4).', min: 8 },
          { text: 'Rule 4: convert it and read the SPL the pipeline produced. Decide which logsource line it needs (task 5).', min: 5 },
          { text: 'Rules 6 and 7: convert and run each, then search the Sysmon data more widely (comsvcs on any command line, every SourceImage named MsMpEng.exe) to find the variant each rule misses (tasks 6 and 7).', min: 12 },
          { text: 'Convert your fixed rule 2 with -t esql -p ecs_windows and -t lucene -p ecs_windows, then once with --without-pipeline. Compare the field names with the SPL (task 8). Paste the ES|QL into Kestrel Explore and check it returns the same matches as your SPL.', min: 5 },
          { text: 'Save the corrected YAML of any two rules in your notes (cat your ~/work copies); you will reuse them in the submission.', min: 6 }
        ],
        tools: [{ id: 'terminal', scenario: 'w04-sigma', label: 'Open a shell on KST-ELASTIC-01 in Kestrel Terminal' }, { id: 'explore', scenario: 'w04', view: 'discover', dv: 'sysmon', from: '2027-02-02T14:00:00.000Z', to: '2027-02-02T18:00:00.000Z', label: 'Open Tuesday\'s Sysmon test run in Kestrel Explore (Elastic)' }],
        search: { datasets: ['w04-kestrel-sysmon-2027-02-02'], query: 'index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" | stats count BY EventCode', earliest: '02/02/2027:14:00:00', latest: '02/02/2027:18:00:00' },
        files: [{ name: 'kestrel-sysmon-2027-02-02.csv', path: 'data/labs/w04/kestrel-sysmon-2027-02-02.csv', note: 'Sysmon events 1 and 10 from engineering workstations and servers, Tuesday 2027-02-02 14:00-18:00 UTC, including the validation run on KST-ENG-WS-040 (404 events). Opens in Kestrel Search as index=wineventlog.' }],
        data: `<p><strong>Review workflow</strong> (from the repository README)</p>
<pre class="data">sigma check rules/
sed 's/old/new/' rules/FILE.yml &gt; ~/work/FILE.yml
sigma convert -t splunk -p kestrel_splunk ~/work/FILE.yml     # paste into Kestrel Search
sigma convert -t esql   -p ecs_windows    ~/work/FILE.yml
sigma convert -t lucene -p ecs_windows    ~/work/FILE.yml</pre>
<p>Kestrel Search runs the Splunk output only. You validate the ES|QL and Lucene versions by comparing their field names and logic with the SPL that you proved on the data.</p>`,
        tasks: [
          { q: 'Run sigma check on the rules folder. Which identifier does one rule\'s condition use that is not defined in its detection section?', accept: ['filter'], hint: 'sigma check rules/', explain: 'powershell_enc_not_sccm.yml names its block filter_sccm but its condition says not filter. sigma check stops it, and conversion fails too. The fix is selection and not filter_sccm (sed \'s/not filter$/not filter_sccm/\'). Notice what sigma check did not report: the other six rules in the PR pass, yet each still has a problem (a wrong modifier, log source, ATT&CK tag or filter, or a missed variant) that only the back-test and a reviewer catch.' },
          { q: 'After you change startswith to endswith in rule 1, its SPL matches one event in the Tuesday Sysmon data. What is its UTC time (HH:MM:SS)?', accept: ['16:02:11', '16:02:11.000', '16:02:11 utc', '2027-02-02 16:02:11', '2027-02-02 16:02:11.000', '2027-02-02t16:02:11z', '02/02/2027 16:02:11'], hint: 'sed \'s/startswith/endswith/\' rules/certutil_urlcache.yml > ~/work/certutil_urlcache.yml, then sigma convert -t splunk -p kestrel_splunk ~/work/certutil_urlcache.yml', explain: 'certutil.exe -urlcache on KST-ENG-WS-040 at 16:02:11, one second after the T1105 atomic test started. The unfixed rule converts to Image="\\\\certutil.exe*" and matches 0 events, because Image is a full path that starts with C:\\. The cmd.exe event at 16:02:10 has certutil in its command line but its Image is cmd.exe, so the fixed rule correctly ignores it.' },
          { q: 'Rule 3 as written (no |all): how many events does its SPL match in the Tuesday Sysmon data?', accept: ['15', 'fifteen'], hint: 'Convert rules/powershell_webclient.yml as it is. The SPL uses CommandLine IN (...), which is an OR.', explain: '15: the atomic cradle, 12 svc_patch jobs that call Net.WebClient DownloadFile to fetch patches from the WSUS server, and 2 PLM health checks. With CommandLine|contains|all the rule matches 3: the atomic and the two PLM health checks, which use System.Net.WebClient with DownloadString. Those two go in the falsepositives section, or into a narrow filter on the PDM parent process.' },
          { q: 'Fix rule 2\'s condition and run its SPL. How many events match?', accept: ['4', 'four'], hint: 'The SCCM events are filtered out by ParentImage. Look at what is left, then look at the atomic test at 16:08:12.', explain: 'Four admin scripts on servers started from cmd.exe with -enc. The atomic test at 16:08:12 ran powershell.exe -e, which the rule misses: it only looks for " -enc " and " -EncodedCommand ". PowerShell accepts shortened forms of -EncodedCommand such as -e and -ec, so a sound rule lists those forms and uses windash for /e. The back-test against the atomic log is what exposed it.' },
          { q: 'Convert rule 4. The SPL asks for EventCode=1 and EventCode=4625 at once, so it can never match. To fix it, replace category: process_creation with service: ____. What goes in the blank?', accept: ['security'], hint: 'Event 4625 is written to one specific Windows event log.', explain: 'The pipeline sends a process_creation rule to Sysmon event 1, so EventID 4625 can never be true there. Failed logons are in the Security log: product: windows, service: security. With that change kestrel_splunk points the query at sourcetype WinEventLog:Security. Reading the converted query is the fastest way to spot a wrong log source.' },
          { q: 'Rule 6 matches the atomic test but misses the purple-team variant at 16:20:05. What string in that variant\'s command line replaces the word MiniDump?', accept: ['#24', '24', 'ordinal 24', 'ordinal #24'], hint: 'index=wineventlog EventCode=1 CommandLine="*comsvcs*" | table _time, Image, CommandLine', explain: 'The variant calls the same MiniDump export by its ordinal, #24, so the word MiniDump never appears. A better rule matches comsvcs plus either MiniDump or #24, or catches the LSASS access itself, which Sysmon recorded at 16:20:05 as event 10 from rundll32.exe.' },
          { q: 'Rule 7\'s filter hides one LSASS access that should alert. What is that event\'s full SourceImage path?', accept: ['c:\\users\\public\\msmpeng.exe', 'c:\\\\users\\\\public\\\\msmpeng.exe'], hint: 'index=wineventlog EventCode=10 SourceImage="*\\\\MsMpEng.exe" | stats count BY SourceImage', explain: 'C:\\Users\\Public\\MsMpEng.exe opened LSASS at 16:26:44: the purple team\'s dumping tool under Defender\'s name. Rule 7 as written matches 17 events (the EDR sensor and the two rundll32 dumps) and silently drops this one. Filter on the full Defender platform path instead (SourceImage|startswith C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\).' },
          { q: 'Convert your fixed rule 2 with -t esql -p ecs_windows. Which ECS field does the ES|QL query use where the Sigma rule says ParentImage?', accept: ['process.parent.executable'], hint: 'Look inside the NOT (...) part of the ES|QL output.', explain: 'ecs_windows maps ParentImage to process.parent.executable (the full path), Image to process.executable and CommandLine to process.command_line, and the ES|QL backend wraps each in TO_LOWER because Sigma matching is case-insensitive. Without a pipeline (--without-pipeline) the output keeps ParentImage, a field Elastic does not have, and the rule silently matches nothing.' }
        ]
      },
      check: { questions: [
        { q: 'A Sigma rule has a selection block with Image|endswith: \'\\powershell.exe\' and CommandLine|contains: \'-nop\' on separate lines. How are the two conditions combined?', options: ['OR: either field may match', 'Only the first field is used', 'It depends on the level', 'AND: both fields must match'], answer: 3, explain: 'Fields inside one block (a map) are ANDed. Values in a list under one field are ORed.' },
        { q: 'A detection engineer converts a Sigma rule for Elastic and deploys it. It never fires, even during an Atomic Red Team test that should trigger it. The converted query contains the field ParentImage. What is the MOST likely cause?', options: ['Elastic keeps process events in a separate index that detection rules cannot search', 'No ECS processing pipeline was applied during conversion', 'The rule level is too low for Elastic to create an alert from a match', 'Atomic Red Team tests run outside Sysmon, so no process events are logged'], answer: 1, explain: 'ParentImage is the Sigma (Sysmon) name. Without a pipeline such as ecs_windows, it is not renamed to process.parent.executable, so the query matches nothing.' },
        { q: 'Which Sigma status value BEST describes a rule written yesterday that has not been tested against production data?', options: ['stable', 'deprecated', 'experimental', 'unsupported'], answer: 2, explain: 'experimental is for new rules that are not yet proven. stable is for rules proven in production.' },
        { q: 'An analyst wants a rule to fire only when a command line contains both "vssadmin" and "delete". Which Sigma construct does this?', options: ['CommandLine|contains|all with a list of both values', 'CommandLine|contains with a list holding both values', 'Two separate rules', 'CommandLine|re with no anchors'], answer: 0, explain: 'contains|all requires every value. A plain list is ORed and would fire on any vssadmin use.' },
        { q: 'Why does Kestrel give every Sigma rule a UUID in the id field?', options: ['So the converter can cache the rule and skip it when nothing has changed', 'Because Splunk and Elastic store alerts under the rule\'s UUID, not its title', 'So the rule file can be signed and checked for tampering before deployment', 'So tickets, tests and other rules can refer to it even if the title changes'], answer: 3, explain: 'The id is a stable identifier. Titles get edited; ids should never change.' },
        { q: 'A pull request changes a detection rule. Which automated check would BEST catch a change that floods the queue?', options: ['Running sigma check to confirm every block named in the condition exists', 'Back-testing the converted query on the last 30 days and reporting expected daily alerts', 'Converting the rule for both SIEMs and failing the build on a conversion error', 'Checking that the level and status fields follow the team\'s naming standard'], answer: 1, explain: 'A back-test against recent real data predicts volume before deployment. The other checks are useful but do not measure noise.' },
        { q: 'A tester runs an Atomic Red Team test for T1003.001 on a lab host and the rule fires. What is the BEST conclusion?', options: ['Kestrel now detects every LSASS dumping tool, since they all read the same memory', 'The rule can move to status stable and be left out of future tuning reviews', 'The telemetry, mapping and logic work end to end for this one procedure', 'No further tests are needed for T1003 or any of its other sub-techniques'], answer: 2, explain: 'An atomic proves one procedure is detected and the pipeline works. Attackers have many other ways to dump credentials.' },
        { q: 'Before running an Atomic Red Team test on a Kestrel test host, what should the engineer do FIRST?', options: ['Get change approval and tell the SOC shift lead the host and time window', 'Disable the EDR agent on the host so it cannot block the test before Sysmon logs it', 'Choose a domain controller, where the technique matters most, so results are realistic', 'Run every test for the technique at once so the whole run fits in one window'], answer: 0, explain: 'Coordination prevents a real escalation over a planned test and keeps the test inside agreed limits. Disabling EDR would defeat the purpose.' },
        { q: 'A Sigma rule filters out SourceImage|endswith: \'\\MsMpEng.exe\' to stop Defender noise on an LSASS access rule. What is the weakness?', options: ['Sigma filters cannot use endswith, so the converter drops the filter', 'Defender reads LSASS through a driver, so its access never appears in Sysmon 10', 'endswith makes the match case-sensitive, so MSMPENG.EXE would still alert', 'An attacker can name a tool MsMpEng.exe and run it from any folder'], answer: 3, explain: 'A file name is attacker-controlled. Filter on the full Defender path, ideally combined with signer information where the data has it.' },
        { q: 'Which statement about Sigma is correct?', options: ['Sigma rules run directly inside Splunk and Elastic, which both read the YAML natively', 'Sigma is a vendor-neutral YAML format that is converted into each SIEM\'s query language', 'Sigma rules collect their own logs from endpoints, so no SIEM data source is needed', 'Sigma describes network packet signatures, the same job as Snort and Suricata rules'], answer: 1, explain: 'Sigma describes log detections generically. Tools such as sigma-cli convert them for a specific backend. Network packet signatures are Snort or Suricata.' }
      ] },
      submit: {
        prompt: 'Write your first complete Sigma rule for a behavior from this week\'s Kestrel environment (for example: certutil downloading a file, a service named PSEXESVC being installed, or a member added to Domain Admins). Include every key: title, id (a real UUID v4), status, description, author, date, tags, logsource, detection with a condition, falsepositives and level. Under the rule, write a short test plan: which Atomic Red Team technique and test you would run, on which kind of host, what you expect to see in each SIEM, and one benign activity you would test to make sure it does not fire. If you build on a PR #112 rule you fixed in Kestrel Terminal, include its converted SPL and the count it returned in Kestrel Search.',
        minWords: 250,
        rubric: ['Valid Sigma structure with every required key and a condition that references existing blocks', 'Log source and field names match the data the behavior really produces', 'ATT&CK tags are correct for the behavior', 'Test plan names a true-positive test, a benign test, and what success looks like in both SIEMs']
      }
    },
    {
      n: 3,
      title: 'Tuning and alert fatigue',
      summary: 'Tune a 12-rule set from about 4,000 alerts a day without losing a hidden attack.',
      learn: { html: `
<p>Kestrel's Elastic rule set produced 23,938 alerts last week, about 4,000 on a weekday. The SOC has two analysts on most shifts. If each alert took only two minutes to triage, one weekday's queue would need more than 130 analyst-hours. So the queue is not really triaged: analysts skim, bulk-close, and trust that anything important will look different. That is <strong>alert fatigue</strong>, and it is how real attacks get closed as noise.</p>
<p>Tuning is the fix, and it is also dangerous. Every change that removes noise can remove an attack. Today you learn to measure noise, choose the right kind of tuning change, check it against known attacks, and write it down so the next person can see what you hid and why.</p>

<h4>Why alert fatigue is a security problem, not a comfort problem</h4>
<ul>
<li><strong>Real alerts are lost in volume.</strong> Post-incident reviews keep finding the same story: the tool alerted, and the alert sat unread among thousands of similar ones.</li>
<li><strong>Analysts learn to distrust rules.</strong> After closing 1,000 benign alerts from a rule, an analyst stops reading that rule's alerts carefully. The 1,001st, the real one, gets the same quick close.</li>
<li><strong>Time to triage grows.</strong> The SLAs from week 1 (15 minutes for a P1) are impossible when the P1 is buried under 600 P3s.</li>
<li><strong>People burn out and leave.</strong> SOC turnover is expensive, and a queue of meaningless alerts is one of its main causes.</li>
</ul>

<h4>Measuring a rule</h4>
<p>You cannot tune what you have not measured. For each rule, over at least a week (weekends behave differently), collect:</p>
<table>
<tr><th>Measure</th><th>How</th><th>What it tells you</th></tr>
<tr><td>Volume</td><td>Alerts per day, from the alerts index grouped by <code>kibana.alert.rule.name</code></td><td>Cost to the SOC</td></tr>
<tr><td>Precision</td><td>True positives / (true positives + false positives), from closed ticket dispositions</td><td>How often an alert from this rule is worth an analyst's time</td></tr>
<tr><td>Concentration</td><td>Top values of the fields that drive volume (host, user, parent process, source IP)</td><td>Whether a few causes explain most of the noise</td></tr>
<tr><td>Detection coverage</td><td>Which ATT&amp;CK techniques the rule covers, and whether purple-team or Atomic tests fire it</td><td>What you lose if the rule goes quiet</td></tr>
<tr><td>Triage time</td><td>Average minutes from open to close</td><td>Real cost: 500 alerts closed in 10 seconds each cost less than 50 alerts that need 20 minutes</td></tr>
</table>
<p><strong>Precision</strong> is the key number. Suppose a rule for members added to a privileged group produced 40 alerts last week and 3 were true positives: its precision is 3 / 40 = 7.5%. Suppose an encoded-PowerShell rule produced 6,000 alerts with 1 true positive: its precision is about 0.02%. Both rules found something real. The group rule is worth reading every time; the PowerShell rule, as it stands, is not, and that is exactly why its one true positive is at risk of being skimmed past.</p>
<p>For tuning purposes, count a <em>benign true positive</em> (the rule saw what it was built to see, and the activity was authorized) as noise. The vulnerability scanner really did fail enough logons to trip R02 about 150 times, but nobody needs to look at that every night.</p>
<p>Precision has a partner you cannot see in the alerts index: <strong>recall</strong>, the share of real attacks the rule catches. A rule that never fires has no false positives and is useless. That is why tuning work must always be checked against known attacks: past incidents, purple-team exercises and Atomic Red Team runs.</p>

<h4>Noise is concentrated</h4>
<p>In almost every SOC, a handful of rules make most of the alerts, and inside each noisy rule, a handful of causes make most of its volume. On a Kestrel weekday, four rules (R01, R05, R02 and R04) produce about 80% of all alerts. Inside R01, one parent process, the SCCM client <code>CcmExec.exe</code>, causes more than 90% of the volume. Start where the volume is. Removing one cause in one rule can do more than a week of small fixes elsewhere.</p>
<pre class="data">FROM .alerts-security.alerts-default
| WHERE kibana.alert.rule.name == "R01 PowerShell encoded command" AND @timestamp &gt; NOW() - 7 days
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.parent.name, user.name
| SORT alerts DESC
| LIMIT 10</pre>
<p>In this week's labs the alert exports are in Kestrel Search as <code>index=alerts</code>, with the same field names, so you run the SPL twin: <code>index=alerts kibana.alert.rule.name="R01*" | stats count AS alerts, dc(host.name) AS hosts BY process.parent.name, user.name | sort - alerts | head 10</code>. Three more commands do most of a tuning review. <code>top limit=5 source.ip</code> shows the biggest causes with their share of the total. <code>timechart span=1h count BY source.ip</code> shows the shape of each cause over the day: a flat line every five minutes is a machine, a burst is an event, and a line that starts at 06:00 sharp is a job or a shift. A search that ends in <code>NOT ( ... )</code> clauses, one per proposed exception, replays the proposals: count what is left, then add the known attacks to the search and prove they are all still there.</p>

<h4>The tuning options, best first</h4>
<table>
<tr><th>Option</th><th>What it means</th><th>Use when</th><th>Main risk</th></tr>
<tr><td>1. Fix the cause</td><td>Change the environment so the event stops happening</td><td>The noise is a real problem: a saved old password retrying every 30 seconds, a broken service, a misconfigured script</td><td>Almost none. It also fixes an operational problem.</td></tr>
<tr><td>2. Narrow exception (allowlist)</td><td>Exclude a specific, well-identified benign pattern from the rule</td><td>A known, approved tool causes the noise and can be identified by attributes an attacker cannot easily copy</td><td>Exception too broad; key on a field the attacker controls</td></tr>
<tr><td>3. Scoping</td><td>Limit where the rule runs, or split it by asset group</td><td>The behavior is normal for one group (IT admins, build servers) and abnormal for everyone else</td><td>The excluded group is exactly where an attacker goes next</td></tr>
<tr><td>4. Threshold change</td><td>Raise or lower the count that makes a threshold rule fire</td><td>Data shows benign activity just above the threshold and attacks well above the new one</td><td>An attacker who goes slower stays under it</td></tr>
<tr><td>5. Re-route or re-weight</td><td>Lower the severity, turn the rule into a building block, or feed a risk score instead of the queue</td><td>The signal is useful in combination but not alone</td><td>Nobody ever looks at the low-severity bucket</td></tr>
<tr><td>6. Suppress duplicates</td><td>Group repeated alerts for the same entity in a time window</td><td>One problem produces hundreds of identical alerts</td><td>A second, different problem on the same entity is hidden in the group</td></tr>
<tr><td>7. Disable or retire</td><td>Turn the rule off</td><td>Another rule fully covers the same technique, or the data source is gone</td><td>A technique with no detection at all</td></tr>
</table>
<p>Elastic gives you tools for most of these. <strong>Rule exceptions</strong> exclude events by field conditions (is, is not, is one of, exists, matches a wildcard, is in a value list), and shared exception lists apply one exception to several rules. <strong>Alert suppression</strong> groups alerts by chosen fields over a time window so one host produces one alert per hour instead of 288. <strong>Building block rules</strong> write alerts that are hidden from the main queue by default, so a higher-level rule can combine them. Splunk does the same with lookup-based allowlists, throttling, and risk-based alerting (RBA), where low-fidelity detections add risk to a user or host and only the accumulated score creates a notable event.</p>

<h4>Writing a good exception</h4>
<p>An exception is a statement: "events like this are always benign." Make that statement as narrow as the evidence allows.</p>
<ul>
<li><strong>Key on attributes the attacker cannot easily control.</strong> Full executable path in a protected folder, code-signing publisher, file hash, a specific host and account <em>pair</em>. Avoid file names alone (<code>process.name: MsMpEng.exe</code>), because anyone can rename a tool.</li>
<li><strong>Combine fields.</strong> "svc_scan" alone is a bad exception, because a stolen service account is a favorite attacker tool. "svc_scan <em>from</em> 10.20.5.40, the scanner" is a good one: the attacker needs both the password and the scanner.</li>
<li><strong>Never exclude a whole privileged identity.</strong> Excluding <code>user.name: SYSTEM</code> or every <code>adm_</code> account removes the accounts attackers most want to use.</li>
<li><strong>Never exclude a time window.</strong> "Ignore large transfers during the backup window" tells an attacker when to steal data.</li>
<li><strong>Be wary of thresholds as a tuning tool.</strong> Before raising a threshold, look at what real attacks of that type produced. A spray that tried 26 accounts is caught at 15 and missed at 40.</li>
<li><strong>Prefer exceptions with an expiry</strong> for temporary problems (a saved password until desktop support fixes it), and a review date for permanent ones.</li>
</ul>
<div class="callout"><strong>Analyst tip:</strong> before you approve any exception, ask "if I were the attacker and knew this exception existed, could I fit inside it?" If the answer is "yes, by renaming a file" or "yes, by using that account," the exception is too broad.</div>

<h4>Never tune out a technique entirely</h4>
<p>Rules are not the goal; coverage of techniques is. Turning off a noisy rule is acceptable only if another rule still covers the same technique. "R12 makes about 50 alerts a day and has had one true positive in 90 days" is not a reason to disable it: remote execution through WMI (T1047) is rare <em>because</em> it is an attacker technique, and the day it happens you need the alert. Monday's KST-4106 was that day. Tune R12's benign monitoring scripts out instead.</p>
<p>Before any change that reduces a rule's scope, write down which ATT&amp;CK techniques it covers and where coverage will come from afterwards. If the honest answer is "nowhere," the change is not tuning; it is creating a blind spot, and it needs the SOC manager's signed risk acceptance.</p>

<h4>Choosing a threshold</h4>
<p>Threshold rules (R02, R09, R11) need a number, and the number should come from data, not from a round figure that felt right. Look at two distributions side by side: the counts that benign activity reaches, and the counts that real or simulated attacks reach.</p>
<p>Take a password-spray rule that fires when one source fails against 15 or more accounts in 10 minutes. Suppose that on a normal weekday its only benign source is an old print-and-scan gateway whose authentication retries reach up to 22 accounts, and the last red-team spray reached 26. Raising the threshold to 40 removes the gateway noise and the spray. Raising it to 25 would catch that spray, but a slightly more patient attacker trying 20 accounts per window would slip under it. The better fix is not the threshold at all: add a narrow exception for the gateway's address, open a ticket to fix the retries that cause the bursts, and keep the threshold at 15.</p>
<p>The general rule: change a threshold only when there is a clear gap between where benign activity stops and where attacks start, and leave room below the smallest attack you know of. When the two ranges overlap, the answer is an exception on the benign source, not a new number.</p>

<h4>When Tier 1 asks for tuning</h4>
<p>Most tuning ideas come from the analysts who close the alerts. A good tuning request is short and full of evidence:</p>
<ul>
<li>The rule name and the exact pattern you keep closing (field names and values).</li>
<li>How many alerts it caused in the last 7 days, and how many hosts and users.</li>
<li>Why you believe it is benign: the owning team, a change ticket, a vendor document.</li>
<li>Your suggested condition, written as narrowly as you can.</li>
<li>What an attacker could do inside that condition, in one sentence.</li>
</ul>
<p>"R05 is too noisy, please fix" gets ignored. "R05: 781 alerts on 2027-02-02 from splwow64.exe under Office programs, on hundreds of hosts; it is the Office print helper; suggest excluding process.executable C:\\Windows\\splwow64.exe; an attacker would need admin rights to place a file there" gets approved the same day.</p>

<h4>Test the change before you trust it</h4>
<ol>
<li><strong>Replay:</strong> apply the proposed exception to the last 7 to 30 days of alerts. How many would it have removed?</li>
<li><strong>Check known attacks:</strong> list every true positive and every purple-team or Atomic test alert from the same period. Does the change remove any of them? If yes, stop and redesign.</li>
<li><strong>Look at what remains:</strong> the alerts that survive are now your rule's normal. If they are still mostly noise, there is another cause to find.</li>
<li><strong>Watch the first week:</strong> compare the real volume with the prediction.</li>
<li><strong>Re-test:</strong> run the matching Atomic Red Team test after the change to prove the rule still fires.</li>
</ol>

<h4>Documenting suppressions</h4>
<p>Every exception hides something. A suppression record makes sure somebody owns that decision and somebody reviews it. Kestrel's record:</p>
<table>
<tr><th>Field</th><th>Example</th></tr>
<tr><td>ID and rule</td><td>SUP-2027-014, R05 Office application spawned a child process</td></tr>
<tr><td>Exact condition</td><td><code>process.name: splwow64.exe and process.executable: "C:\\Windows\\splwow64.exe"</code></td></tr>
<tr><td>Evidence</td><td>4,356 alerts last week; on a weekday about 87% of R05 alerts are splwow64.exe, the Office print helper; 0 true positives in 90 days for this pattern</td></tr>
<tr><td>Expected effect</td><td>About 750 fewer alerts per weekday</td></tr>
<tr><td>What could hide</td><td>An attacker binary named splwow64.exe in C:\\Windows (needs admin rights; covered by EDR file-write rules)</td></tr>
<tr><td>Known attacks checked</td><td>Every true positive and Atomic Red Team macro test for R05 in the last 90 days (each still fires: the child was a script interpreter, never splwow64.exe)</td></tr>
<tr><td>Owner, approver</td><td>Detection engineering; Marcus Chen (Tier 2 lead)</td></tr>
<tr><td>Created, review date</td><td>2027-02-03, review 2027-05-03</td></tr>
<tr><td>Ticket</td><td>CHG-4471</td></tr>
</table>
<p>In a detection-as-code repository, this record lives next to the rule and the exception is part of the rule file, so <code>git log</code> shows who suppressed what, when, and why.</p>

<h4>Worked example: a noisy brute-force rule</h4>
<p>Take a brute-force threshold rule that fires about 520 times on a weekday. Grouping by <code>source.ip</code> shows three causes (the values here are an illustration, not Kestrel's lab data): 10.10.50.93 (about 230 alerts, one account, an HR user, every five minutes all day), 10.30.11.27 (about 160 alerts, <code>svc_timeclock</code>, every five minutes from the start of the day shift) and 10.20.5.40 (about 90 alerts, <code>svc_scan</code>, during the nightly scan).</p>
<ul>
<li>10.10.50.93 and 10.30.11.27 are <strong>fix-the-cause</strong> problems. A workstation retrying an old saved password every 30 seconds is broken, and it will lock the account out. Open tickets for desktop support. If the noise must stop before they fix it, add an exception <em>with a seven-day expiry</em>.</li>
<li>10.20.5.40 is the approved scanner. A <strong>permanent narrow exception</strong> on that source IP is reasonable, because an attacker would need to be on the scanner itself to fit inside it.</li>
<li>What you must not do: exclude <code>user.name: svc_scan</code>. That removes the scanner noise and also every brute-force attempt that uses the scanner's account from anywhere else.</li>
</ul>
<p>After those changes the rule drops from about 520 alerts a day to about 40, and every one of those 40 is a person or system failing ten times in five minutes for a reason nobody has explained yet. That is a queue an analyst can read.</p>
<div class="callout"><strong>Exam tip:</strong> when a question offers several ways to reduce false positives, prefer the answer that is narrowest and keeps the detection: an exception on a specific, verified benign attribute. Distractors usually disable the rule, exclude a whole account or host, raise a threshold above what attacks produce, or lower the logging level.</div>
` },
      lab: {
        title: 'Measure and tune Kestrel\'s 12 rules in Elastic',
        intro: `<p>Dana Whitfield, the SOC manager, wants the Elastic queue cut before next week's audit. <strong>Kestrel Explore</strong>, Kestrel's Elastic console, has every Elastic alert from Tuesday 2027-02-02 (data view <code>.alerts-security.alerts-default</code>, also under Security &gt; Alerts) and last week's volume and precision for all 12 rules (data view <code>kestrel-rule-volumes</code>). The same data is in Kestrel Search as <code>index=alerts</code> and <code>| inputlookup kestrel_rule_volumes_2027_01_25_week</code>, and the hints below are written in SPL: use whichever you prefer, or check one against the other. Times are UTC. The team has eight tuning proposals. On Tuesday the red team also ran two activities without telling the SOC. Measure the noise, replay every proposal as a search, and prove which proposals keep the red team visible.</p>`,
        tools: [{ id: 'explore', scenario: 'w04', view: 'discover', dv: 'alerts', from: '2027-02-02T00:00:00.000Z', to: '2027-02-03T00:00:00.000Z', label: 'Open Tuesday\'s alerts in Kestrel Explore (Elastic)' }],
        steps: [
          { text: 'Open Kestrel Explore (or Kestrel Search). Sort last week\'s rule volumes by precision to find the most precise rule, then count Tuesday\'s alerts as your baseline (tasks 1 and 2).', min: 6 },
          { text: 'Run the ES|QL measuring query below for R01 in Kestrel Explore (or its SPL twin) (task 3). Find the top source.ip for R02, then count R02 alerts per hour by source.ip (ES|QL DATE_TRUNC, or SPL timechart) and read the shape of each cause (tasks 4 and 5).', min: 14 },
          { text: 'Convert the red-team times from CST to UTC and find their alerts by host, source IP and time. Record each alert_id (task 6).', min: 8 },
          { text: 'Replay each proposal P1 to P8 as its own search: count what it removes and check whether any red-team alert is among them (task 7).', min: 16 },
          { text: 'Combine every safe proposal as NOT clauses in one search. Count what remains, then add the red-team filter and prove all of them survive. Work out the reduction (tasks 8 to 10).', min: 14 }
        ],
        search: { datasets: ['w04-kestrel-elastic-alerts-2027-02-02', 'w04-kestrel-rule-volumes-2027-01-25-week'], query: 'index=alerts | stats count BY kibana.alert.rule.name | sort - count', earliest: '02/02/2027:00:00:00', latest: '02/03/2027:00:00:00' },
        files: [
          { name: 'kestrel-elastic-alerts-2027-02-02.csv', path: 'data/labs/w04/kestrel-elastic-alerts-2027-02-02.csv', note: 'Every Elastic alert for Tuesday 2027-02-02 (UTC), 4,150 rows. Opens in Kestrel Search as index=alerts.' },
          { name: 'kestrel-rule-volumes-2027-01-25-week.csv', path: 'data/labs/w04/kestrel-rule-volumes-2027-01-25-week.csv', note: 'Prior week volume per rule per day, with confirmed true positives and precision. A lookup: | inputlookup kestrel_rule_volumes_2027_01_25_week' }
        ],
        data: `<p><strong>About the alerts.</strong> One row per alert. <code>@timestamp</code> is UTC. Threshold rules (R02, R09, R11) carry only their grouped fields and <code>kibana.alert.threshold_result.count</code>. For 4698 (scheduled task) and 7045 (service) alerts, Kestrel's ingest pipeline copies the task action or the service ImagePath into <code>process.command_line</code>, so one column always shows what will run.</p>
<p><strong>Measuring query</strong> from the detection engineering runbook (ES|QL; write and run its SPL twin)</p>
<pre class="data">FROM .alerts-security.alerts-default
| WHERE kibana.alert.rule.name == "R01 PowerShell encoded command"
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.parent.name
| SORT alerts DESC</pre>
<p><strong>Red-team note</strong> (sent to Dana on Wednesday morning; times are Kestrel local, CST = UTC-6)</p>
<pre class="data">Tue 2027-02-02 03:14 CST  Password spray against the VPN portal from 203.0.113.30.
                          31 accounts, one attempt each. No account compromised.
Tue 2027-02-02 09:42 CST  Test document with a macro opened by pmoore on KST-FIN-WS-011.
                          The macro launched encoded PowerShell, which used certutil
                          to download a harmless file.</pre>
<p><strong>Tuning proposals</strong></p>
<table>
<tr><th>ID</th><th>Rule</th><th>Proposal</th><th>Proposer's reason</th></tr>
<tr><td>P1</td><td>R01</td><td>Exception: <code>process.parent.name</code> is <code>CcmExec.exe</code></td><td>SCCM compliance scripts</td></tr>
<tr><td>P2</td><td>R01</td><td>Fire only when <code>process.command_line</code> is longer than 500 characters</td><td>"Real malware carries long encoded payloads"</td></tr>
<tr><td>P3</td><td>R02</td><td>Exception: <code>source.ip</code> is <code>10.20.5.40</code></td><td>KST-VSCAN-01 authenticated scans</td></tr>
<tr><td>P4</td><td>R05</td><td>Exception: <code>process.name</code> is <code>splwow64.exe</code></td><td>Office print helper</td></tr>
<tr><td>P5</td><td>R05</td><td>Disable R05</td><td>"4,356 alerts for 1 true positive last week"</td></tr>
<tr><td>P6</td><td>R04</td><td>Exception: <code>winlog.event_data.TaskName</code> starts with <code>\\GoogleUpdateTaskMachine</code>, <code>\\MicrosoftEdgeUpdateTaskMachine</code> or <code>\\OneDrive</code>, <em>and</em> the action in <code>process.command_line</code> is that vendor's own updater path (the Google or Edge folder under Program Files (x86), or the user's AppData\\Local\\Microsoft\\OneDrive folder)</td><td>Browser and OneDrive updaters</td></tr>
<tr><td>P7</td><td>R11</td><td>Raise threshold from 15 to 50 distinct accounts</td><td>"KST-EXCH-HYB-01 keeps crossing 15"</td></tr>
<tr><td>P8</td><td>R06</td><td>Exception: <code>process.executable</code> is exactly the Defender path <code>C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe</code> or the EDR sensor path <code>C:\\Program Files\\EDR Sensor\\edrsensor.exe</code></td><td>Security tools reading LSASS</td></tr>
</table>
<p>To replay a proposal, write it as a search, for example P1: <code>index=alerts kibana.alert.rule.name="R01*" process.parent.name=CcmExec.exe | stats count</code>. To apply several, put each one in its own <code>NOT ( ... )</code> clause. In Kestrel Search, a backslash inside double quotes is written twice: <code>process.command_line="C:\\\\Program Files (x86)\\\\Google\\\\GoogleUpdater\\\\*"</code>.</p>`,
        tasks: [
          { q: 'From the prior-week lookup, which rule had the highest precision? Give the rule ID (for example R03).', accept: ['r07', 'r07 member added to privileged group', 'member added to privileged group'], hint: '| inputlookup kestrel_rule_volumes_2027_01_25_week | sort - precision_pct | table rule, week_total, confirmed_true_positive_alerts, precision_pct', explain: 'R07 had 2 true positives in 35 alerts, 5.71%. R08 was next at 4.00%. Low-volume rules on rare, high-impact actions are usually the most precise; the noisy rules have precision near zero.' },
          { q: 'How many alerts are in Tuesday\'s data? This is your baseline.', accept: ['4150', '4,150'], hint: 'index=alerts | stats count, with the time picker on 2027-02-02.', explain: '4,150 alerts, close to a normal weekday last week. Every reduction you report is measured against this number.' },
          { q: 'Run the SPL twin of the measuring query. In the CcmExec.exe row, how many distinct hosts are there?', accept: ['402'], hint: 'index=alerts kibana.alert.rule.name="R01 PowerShell encoded command" | stats count AS alerts, dc(host.name) AS hosts BY process.parent.name | sort - alerts', explain: '1,192 alerts from 402 hosts. One parent process behind 91% of R01, spread across most of the fleet, is the signature of management software, not an attacker. The other rows are 114 admin scripts from cmd.exe on 15 IT hosts and 1 alert with WINWORD.EXE as the parent: the red team.' },
          { q: 'Run top on source.ip for R02. Which source produced the most R02 alerts?', accept: ['10.10.20.57'], hint: 'index=alerts kibana.alert.rule.name="R02*" | top limit=5 source.ip', explain: '10.10.20.57 (cbarnes) produced 283 alerts, 41% of R02, then 10.30.4.112 with 200 and the scanner 10.20.5.40 with 153. Three causes make up 92% of the rule\'s volume.' },
          { q: 'Run timechart span=1h count BY source.ip for R02. At what UTC hour does 10.30.4.112 start alerting? Answer as HH:00.', accept: ['06:00', '6:00', '06', '6', '0600', '06:00 utc', '06:00:00', '2027-02-02 06:00:00', '06:00:00 utc'], hint: 'Read down the 10.30.4.112 column until it stops being 0.', explain: 'Zero until 06:00 UTC (midnight CST), then about a dozen alerts every hour for the rest of the day: svc_labelprint on a Plant 1 label printer that starts with the plant\'s midnight shift and retries a stale password. Like cbarnes, it is a fix-the-cause ticket, not a permanent exception. The scanner\'s column, by contrast, starts at 02:00 and stops at 10:00: the nightly scan window.' },
          { q: 'What is the alert_id of the R01 alert caused by the red team\'s macro?', accept: ['ea-0202-01884'], hint: '09:42 CST is 15:42 UTC. index=alerts host.name=KST-FIN-WS-011 | table _time, alert_id, kibana.alert.rule.name, process.parent.name', explain: 'EA-0202-01884 at 15:42:10 UTC: powershell.exe with an encoded command, parent WINWORD.EXE, user pmoore. The same activity also fired R05 (EA-0202-01883) and R08 (EA-0202-01889). The other R01 alerts on that host are SCCM.' },
          { q: 'Which proposal (P1 to P8) would remove the password spray alert?', accept: ['p7'], hint: 'The spray fired R11. index=alerts kibana.alert.rule.name="R11*" | stats count, max(kibana.alert.threshold_result.count) AS max_accounts BY source.ip', explain: 'The spray reached 31 distinct accounts (EA-0202-00797 at 09:14:52 UTC from 203.0.113.30). Raising R11 to 50 hides it. The Exchange noise from 10.20.2.40 peaks at 28, so it is better handled with a narrow exception on that source and a ticket to stop the legacy authentication causing it.' },
          { q: 'Apply your safe set (every proposal from your replays that removes no red-team alert) as NOT clauses in one search. How many alerts remain on Tuesday?', accept: ['1391', '1,391'], hint: 'index=alerts NOT (<first safe proposal, starting with its rule name>) NOT (<next safe proposal>) ... | stats count. A proposal is safe only if its replay, combined with the red-team filter from task 9, returns 0.', explain: 'P2 removes all 1,307 R01 alerts including the macro (none is longer than 500 characters), P5 removes the macro\'s R05 alert and P7 removes the spray. P1, P3, P4, P6 and P8 together remove 2,759 alerts and leave 1,391.' },
          { q: 'Add the red-team filter to that search: (host.name=KST-FIN-WS-011 process.parent.name IN (WINWORD.EXE, powershell.exe)) OR source.ip=203.0.113.30. How many red-team alerts survive the safe proposals?', accept: ['4', 'four'], hint: 'Put the filter in parentheses at the end of the base search, before | stats count.', explain: 'All four survive: EA-0202-01883 (R05), EA-0202-01884 (R01) and EA-0202-01889 (R08) from the macro, and EA-0202-00797 (R11) from the spray. This search is the proof that goes in the change ticket: the exceptions were tested against the known attacks, not just assumed safe.' },
          { q: 'What percentage of Tuesday\'s alerts do the safe proposals remove, to the nearest whole number?', accept: ['66', '66%', '66 percent'], hint: 'Removed (4,150 minus what remained) divided by 4,150, times 100.', explain: '2,759 / 4,150 = 66.48%, which rounds to 66. Good progress, but the stale credentials in R02 (483 alerts), R09 and R10 are still untouched. Tomorrow you finish the job.' }
        ]
      },
      check: { questions: [
        { q: 'A rule produced 400 alerts last month. Closed tickets show 8 true positives, 12 benign true positives and 380 false positives. What is its precision for tuning purposes?', options: ['5%', '8%', '2%', '95%'], answer: 2, explain: 'For tuning, benign true positives count as noise. 8 / 400 = 2%. Counting them as positives (20 / 400 = 5%) overstates how often an analyst finds something worth acting on.' },
        { q: 'An LSASS access rule is noisy because of the antivirus engine. Which exception is BEST?', options: ['Exclude the full path of the antivirus binary in its protected install folder', 'Exclude process.name: MsMpEng.exe, which survives platform version updates', 'Exclude user.name: SYSTEM, the account the antivirus engine always runs as', 'Exclude every event from servers, where the antivirus scans most heavily'], answer: 0, explain: 'A full path in a protected folder is hard for an attacker to reuse. A file name can be copied, servers are prime targets, and SYSTEM is the account dumping tools usually run as.' },
        { q: 'A brute-force rule fires every five minutes for one account from one workstation, all day, every day. What should the analyst do FIRST?', options: ['Disable the rule until the account owner confirms nothing is wrong', 'Raise the threshold to 1,000 failures so only real attacks cross it', 'Exclude the account permanently, since the source never changes', 'Open a ticket to fix the saved or stale credential on that workstation'], answer: 3, explain: 'Fix the cause. A device retrying a bad password is a real problem that can lock the account. A temporary exception with an expiry is acceptable while the fix happens.' },
        { q: 'The vulnerability scanner at 10.20.5.40 uses svc_scan and trips the "one account logs on to 10+ hosts" rule every night. Which exception is BEST?', options: ['Exclude user.name: svc_scan wherever it logs on, since it is a scanner', 'Exclude user.name: svc_scan only when source.ip is 10.20.5.40', 'Exclude all logons between 20:00 and 04:00, the scan window', 'Disable the rule at night and re-enable it when the scan ends'], answer: 1, explain: 'Combining the account with the scanner\'s address means an attacker with the stolen password still alerts from any other host. Excluding the account alone or the time window gives attackers a hiding place.' },
        { q: 'A detection engineer wants to disable a WMI remote-execution rule because it had no true positives in 90 days. What is the MAIN problem?', options: ['Disabled rules keep running in the background and still use SIEM license capacity', 'WMI is used only by attackers, so every alert from the rule must be a true positive', 'A rare attacker technique rarely has true positives; disabling leaves it undetected', 'Once disabled, a rule loses its exception history and cannot be re-enabled later'], answer: 2, explain: 'Rare attacker techniques have low true-positive counts by nature. Tune out the known benign callers instead, unless another rule fully covers the technique.' },
        { q: 'Which change BEST reduces 288 identical alerts a day from one misbehaving host without hiding a different problem on another host?', options: ['Alert suppression grouped by host.name for a one-hour window', 'Disable the rule until the host is repaired, then turn it back on', 'Lower the rule\'s severity to informational for every host', 'Exclude every host in the misbehaving host\'s subnet from the rule'], answer: 0, explain: 'Suppression grouped by host keeps one alert per hour for that host and leaves every other host alerting normally. The fix-the-cause ticket still needs to be opened.' },
        { q: 'A proposal raises a password-spray rule\'s threshold from 15 to 50 accounts. What should the reviewer check FIRST?', options: ['Whether the rule\'s title and description still match the new threshold', 'Whether 50 matches the round numbers used by Kestrel\'s other threshold rules', 'How many analysts are on shift to triage the alerts that remain', 'How many accounts real and simulated sprays against Kestrel have reached'], answer: 3, explain: 'A threshold change is only safe if attacks sit well above the new value. A spray that tried 31 accounts would vanish at 50.' },
        { q: 'Which item is LEAST important in a suppression record?', options: ['The exact condition being excluded', 'The font used in the change ticket', 'What attacker activity could hide inside the exception', 'An owner and a review date'], answer: 1, explain: 'A record must show exactly what is hidden, why, what could hide in it, who owns it and when it will be reviewed. Formatting does not matter.' },
        { q: 'In Elastic Security, what is a building block rule used for?', options: ['Blocking network connections from hosts that match the rule\'s query', 'Building the dashboard panels that summarize alert volume per rule', 'Writing low-level alerts, hidden from the main queue, that other rules combine', 'Defining shared query fragments that other rules import when they run'], answer: 2, explain: 'Building block alerts are hidden from the default alerts view. A higher-level rule can query them, similar to Splunk risk-based alerting, where weak signals add up to a strong one.' },
        { q: 'After an exception is deployed, how should the team confirm the rule still detects the attack it was written for?', options: ['Re-run the matching Atomic Red Team test and confirm the alert fires', 'Wait for the next real attack and check whether the rule fires on it', 'Check that the rule shows as enabled with no errors in the console', 'Ask the SIEM vendor to confirm that the exception is safe to keep'], answer: 0, explain: 'A re-test after tuning proves the exception did not remove the true positive. "Enabled" says nothing about whether it still matches the attack.' }
      ] },
      submit: {
        prompt: 'Write suppression records for three tuning changes you would make to Tuesday\'s Kestrel alerts, using the record format from today\'s lesson. At least one must be a fix-the-cause change with an expiry, and at least one must be a proposal from P1 to P8 that you rejected, with your reasoning. For each record give the exact condition, the evidence (counts from your Kestrel Search replays), the expected reduction, what attacker activity could hide inside it, which known attacks you checked, the owner and the review date.',
        minWords: 250,
        rubric: ['Each condition is exact and as narrow as the evidence allows (combined fields, full paths, no bare user or file name exclusions)', 'Evidence and expected reduction use real counts from the Tuesday data', 'Names realistic attacker activity that could hide inside each exception', 'The rejected proposal is correctly identified as unsafe, with the red-team alert it would remove', 'Owner, review date or expiry included for every record']
      }
    },
    {
      n: 4,
      title: 'Scenario "Too loud"',
      summary: 'Cut alert volume by 80% while still catching all 6 attack chains.',
      learn: { html: `
<p>Thursday 2027-02-04. Dana Whitfield has given detection engineering a target: the Elastic queue must shrink by at least 80% before next week, and the purple team must not be able to say the SOC went blind. During the day the purple team ran six attack chains against Kestrel. Their report arrived at 17:00. The team has also collected 17 tuning proposals, some careful and some careless. Your job is to pick the set of changes that reaches the target without removing a single alert that belongs to a chain, then write the memo Dana will sign.</p>

<h4>The rule of the exercise</h4>
<p>A proposal is <strong>unsafe</strong> if it removes even one alert that belongs to a purple-team chain. That is stricter than "the chain is still caught somewhere," and deliberately so. Each alert is evidence of one technique. If a change removes the only alert for the credential dumping step, the chain may still be caught later, but Kestrel no longer detects credential dumping, and the next attacker who skips the later steps walks through. You are protecting techniques, not just chains.</p>

<h4>How to work a tuning target</h4>
<ol>
<li><strong>Baseline.</strong> Count alerts by rule. Write the numbers down; every later figure is compared with them.</li>
<li><strong>Find the chains in the data.</strong> The purple-team report uses Kestrel local time (CST, UTC-6). The alert data uses UTC. Convert every time first, then filter by host, user and source IP. Note each chain alert's <code>alert_id</code> and rule. Watch the date: a chain at 21:05 CST on Wednesday is 03:05 UTC on Thursday, inside Thursday's data.</li>
<li><strong>Evaluate each proposal on its own.</strong> For each one, record how many alerts it removes and whether any of them is a chain alert. A table in your notes with one row per proposal, next to the search that replays it, is enough.</li>
<li><strong>Assemble the safe set.</strong> Apply every safe proposal together (they may overlap) and count what remains. Compute the reduction: removed divided by baseline.</li>
<li><strong>If you are short of the target,</strong> do not reach for an unsafe proposal. Look at what remains, find its biggest cause, and design a new narrow exception or a fix-the-cause ticket.</li>
<li><strong>Write it up.</strong> Approved changes, rejected changes with the chain alert each would have removed, residual noise, coverage, and review dates.</li>
</ol>

<h4>Recognizing the careless proposal</h4>
<p>Unsafe proposals follow a small number of patterns from yesterday's lesson. The proposer's reason always sounds sensible, which is what makes them dangerous. The examples below come from other SOCs; today's proposals use their own wording, so judge each one by its replay, not by how it sounds.</p>
<table>
<tr><th>Pattern</th><th>Sounds like (another SOC)</th><th>Why an attacker loves it</th></tr>
<tr><td>Exclude a privileged identity</td><td>"The patch agent runs as root, so drop root from the rule."</td><td>Persistence (scheduled tasks, services, cron jobs) usually runs as the most privileged built-in account.</td></tr>
<tr><td>Exclude an account without its source</td><td>"svc_inventory touches every server, just ignore that account."</td><td>A stolen service account is trusted everywhere and rarely watched.</td></tr>
<tr><td>Exclude a file name</td><td>"Match svchost.exe by name; the paths differ between builds."</td><td>Renaming a tool to a trusted file name costs nothing.</td></tr>
<tr><td>Exclude by name prefix</td><td>"Adobe adds an update task on every PC; skip anything that starts with Adobe."</td><td>Masquerading as a familiar task or service name is its own ATT&amp;CK technique (T1036.004).</td></tr>
<tr><td>Raise a threshold past the attack</td><td>"Nobody steals less than 5 GB; set the floor there."</td><td>Attackers split data into smaller transfers.</td></tr>
<tr><td>Disable a low-yield rule</td><td>"It has caught nothing this year; switch it off and save the triage time."</td><td>Rare techniques are quiet until the day they are used.</td></tr>
<tr><td>Exclude a whole admin group</td><td>"Desktop support grants local admin all day; ignore their accounts."</td><td>A stolen admin account doing something far worse looks like the same event.</td></tr>
</table>
<p>A useful habit: for each proposal, ask what the attacker would need to do to fit inside it. If the answer is "rename a file," "use that account," "use that name," or "send it in pieces," reject it and design a narrower version. Often the narrow version already exists in the list, because a careful colleague proposed it.</p>

<h4>The tuning memo</h4>
<p>Your memo goes to Dana, who signs the risk, and to Marcus Chen, who will implement the changes. Keep it to one or two pages:</p>
<ol>
<li><strong>Summary:</strong> baseline alerts, alerts after tuning, reduction in percent, and the sentence "No purple-team chain alert is removed by these changes."</li>
<li><strong>Approved changes:</strong> a table with the proposal ID, the exact condition, alerts removed, and the owner and review date or expiry.</li>
<li><strong>Rejected changes:</strong> each with the chain alert (alert_id and technique) it would have removed and the safer alternative.</li>
<li><strong>Fix-the-cause actions:</strong> the tickets that will make temporary exceptions unnecessary.</li>
<li><strong>Residual noise:</strong> which rules still make the most alerts after tuning and what you would investigate next.</li>
<li><strong>Coverage statement:</strong> the ATT&amp;CK techniques the 12 rules still cover, so nobody has to ask whether tuning created a blind spot.</li>
</ol>

<h4>The three Sigma rules</h4>
<p>This week's portfolio piece pairs the memo with three Sigma rules. Choose three behaviors from today's chains that Kestrel's current rules catch only weakly, or would lose under a careless tuning change. Good candidates:</p>
<ul>
<li>The Impacket-style WMI command pattern: <code>WmiPrvSE.exe</code> starting <code>cmd.exe</code> with output redirected to <code>\\\\127.0.0.1\\ADMIN$\\</code> (process_creation, T1047).</li>
<li>A PsExec service install: event 7045 with <code>ServiceName</code> <code>PSEXESVC</code> (<code>product: windows</code>, <code>service: system</code>, T1569.002).</li>
<li>A scheduled task whose name looks like OneDrive but whose action is PowerShell (event 4698, <code>service: security</code>, T1053.005 and T1036.004).</li>
<li>LSASS access from a binary outside the Defender platform folder (process_access, T1003.001).</li>
<li>A domain group change adding a member to Domain Admins (event 4728, T1098).</li>
</ul>
<p>Each rule needs every key you learned on Tuesday, a condition that references existing blocks, false positives you actually expect at Kestrel, and a note saying which Atomic Red Team technique you would use to test it.</p>
<div class="callout"><strong>Exam tip:</strong> scenario questions about tuning nearly always have one answer that reduces noise and keeps the detection, and several that reduce noise by creating a blind spot. Ask of each option: "What could an attacker now do without an alert?"</div>
` },
      lab: {
        title: 'Too loud: cut 80%, keep all 6 chains',
        intro: `<p>Every Elastic alert Kestrel produced on Thursday 2027-02-04 is in <strong>Kestrel Explore</strong>, the Elastic console (data view <code>.alerts-security.alerts-default</code>), and in Kestrel Search as <code>index=alerts</code> (UTC). Work in either; the hints are written in SPL, and KQL with and, or and not does the same job in Explore. The purple-team report lists six chains; the proposals table lists 17 changes the team has suggested. Find each chain's alerts with searches, replay every proposal as a search against them, and build the safe set. Dana's target is a reduction of at least 80% with no chain alert removed, and your final search must show it.</p>`,
        steps: [
          { text: 'Open Thursday\'s alerts in Kestrel Explore and run Dana\'s ES|QL baseline as written (or its SPL twin in Kestrel Search). Record alerts per rule (task 1).', min: 5 },
          { text: 'Convert each purple-team time from CST to UTC. Build one search that returns every chain alert, using host, user, source IP, destination IP and parent process; check it rule by rule with stats count BY kibana.alert.rule.name (tasks 2 and 6).', min: 16 },
          { text: 'Replay all 17 proposals one at a time: for each, count the alerts it removes, then add your chain search to see which chain alerts it would remove (tasks 3, 4, 5 and 7).', min: 22 },
          { text: 'Apply all safe proposals together as NOT clauses. Count what remains, confirm every chain alert is still there, compute the reduction and find the noisiest rule left (tasks 8, 9 and 10).', min: 12 },
          { text: 'Copy your safe-set search and its counts into your notes; the memo\'s approved and rejected tables come from them.', min: 5 }
        ],
        tools: [{ id: 'explore', scenario: 'w04', view: 'discover', dv: 'alerts', from: '2027-02-04T00:00:00.000Z', to: '2027-02-05T00:00:00.000Z', label: 'Open Thursday\'s alerts in Kestrel Explore (Elastic)' }],
        search: { datasets: ['w04-kestrel-elastic-alerts-2027-02-04'], query: 'index=alerts | stats count BY kibana.alert.rule.name | sort - count', earliest: '02/04/2027:00:00:00', latest: '02/05/2027:00:00:00' },
        files: [
          { name: 'kestrel-elastic-alerts-2027-02-04.csv', path: 'data/labs/w04/kestrel-elastic-alerts-2027-02-04.csv', note: 'Every Elastic alert for Thursday 2027-02-04 (UTC), 4,109 rows, same columns as Tuesday\'s file. Opens in Kestrel Search as index=alerts.' }
        ],
        data: `<p><strong>Dana's baseline query</strong> (ES|QL; write and run its SPL twin with the time picker on 2027-02-04)</p>
<pre class="data">FROM .alerts-security.alerts-default
| WHERE @timestamp &gt;= "2027-02-04T00:00:00Z" AND @timestamp &lt; "2027-02-05T00:00:00Z"
| STATS alerts = COUNT(*) BY kibana.alert.rule.name
| SORT alerts DESC
| LIMIT 4</pre>
<p><strong>Purple-team report</strong> (Kestrel local time, CST = UTC-6)</p>
<pre class="data">Chain 1  Thu 09:12 CST  mreyes opened a macro workbook on KST-PUR-WS-004. The macro started
                        encoded PowerShell, which used certutil to download a payload.
Chain 2  Thu 03:40-03:50 CST  Password spray against the VPN portal from 203.0.113.32.
                        jwu's password was guessed. At 04:22 CST, from VPN address
                        10.60.14.88, a remote command was run on KST-ENG-WS-021 through WMI.
Chain 3  Wed 21:05 CST  svc_scan's password (taken from an old script) was used from Plant 2
                        address 10.40.12.33 to log on to many hosts, then PsExec was used
                        against KST-FS-01 at 21:18 CST.
Chain 4  Thu 13:47 CST  A renamed dumping tool read LSASS memory on KST-ENG-WS-012 (anovak).
                        At 14:31 CST the dumped adm_bnguyen credentials were used to add
                        anovak to Domain Admins.
Chain 5  Thu 10:20 CST  A scheduled task named like the OneDrive updater was created on
                        KST-HR-WS-007 in kwalsh's session. It runs encoded PowerShell as
                        SYSTEM every hour and was removed at 16:30 CST.
Chain 6  Thu 02:15 and 02:52 CST  Two uploads from KST-FS-01 to 203.0.113.31 over 443 with rclone.</pre>
<p><strong>Tuning proposals</strong></p>
<table>
<tr><th>ID</th><th>Rule</th><th>Proposal</th><th>Proposer's reason</th></tr>
<tr><td>Q1</td><td>R01</td><td>Exception: <code>process.parent.name</code> is <code>CcmExec.exe</code></td><td>SCCM compliance scripts</td></tr>
<tr><td>Q2</td><td>R01</td><td>Exception: <code>user.name</code> is <code>SYSTEM</code></td><td>"Simpler than Q1. SCCM runs as SYSTEM anyway."</td></tr>
<tr><td>Q3</td><td>R02</td><td>Temporary exception, 7-day expiry: <code>source.ip</code> is <code>10.10.20.57</code> or <code>10.30.4.112</code></td><td>Stale saved credentials; desktop support tickets open</td></tr>
<tr><td>Q4</td><td>R02</td><td>Exception: <code>source.ip</code> is <code>10.20.5.40</code></td><td>KST-VSCAN-01 authenticated scans</td></tr>
<tr><td>Q5</td><td>R04</td><td>Vendor updater exception: task name and updater path both match (same condition as Tuesday's P6)</td><td>Browser and OneDrive updaters</td></tr>
<tr><td>Q6</td><td>R04</td><td>Exception: <code>winlog.event_data.TaskName</code> starts with <code>\\OneDrive</code></td><td>"OneDrive creates tasks on every laptop."</td></tr>
<tr><td>Q7</td><td>R05</td><td>Exception: <code>process.name</code> is <code>splwow64.exe</code></td><td>Office print helper</td></tr>
<tr><td>Q8</td><td>R05</td><td>Exception: <code>process.parent.name</code> is <code>EXCEL.EXE</code></td><td>"Finance add-in and Excel printing."</td></tr>
<tr><td>Q9</td><td>R06</td><td>Exception: <code>process.executable</code> is exactly the Defender or EDR sensor path (same condition as Tuesday's P8)</td><td>Security tools reading LSASS</td></tr>
<tr><td>Q10</td><td>R06</td><td>Exception: <code>process.name</code> is <code>MsMpEng.exe</code></td><td>"Simpler than Q9, and survives Defender platform updates that change the folder."</td></tr>
<tr><td>Q11</td><td>R09</td><td>Exception: <code>user.name</code> is <code>svc_scan</code></td><td>"The scanner logs on everywhere."</td></tr>
<tr><td>Q12</td><td>R09</td><td>Exception: (<code>user.name</code> is <code>svc_scan</code> and <code>source.ip</code> is <code>10.20.5.40</code>) or (<code>user.name</code> is <code>svc_backup</code> and <code>source.ip</code> is <code>10.20.6.10</code>)</td><td>Scanner and backup server</td></tr>
<tr><td>Q13</td><td>R10</td><td>Raise threshold from 100 MB to 1 GB (1,073,741,824 bytes)</td><td>"Backups and CAD uploads are big. Real theft would be bigger."</td></tr>
<tr><td>Q14</td><td>R10</td><td>Exception: <code>source.ip</code> is <code>10.20.6.10</code> and <code>destination.ip</code> is <code>203.0.113.34</code></td><td>KST-BKP-01 to the cloud backup provider</td></tr>
<tr><td>Q15</td><td>R12</td><td>Disable R12</td><td>"About 50 alerts a day and one true positive in 90 days."</td></tr>
<tr><td>Q16</td><td>R12</td><td>Exception: <code>user.name</code> is <code>svc_monitor</code> and <code>process.command_line</code> starts with <code>cscript.exe //nologo C:\\ProgramData\\KestrelMon\\</code></td><td>Monitoring check scripts</td></tr>
<tr><td>Q17</td><td>R07</td><td>Exception: <code>user.name</code> starts with <code>adm_</code></td><td>"Help desk admins add new laptop users to local Administrators every day."</td></tr>
</table>
<p>A threshold change replays as a filter too: Q13 removes every R10 alert with <code>source.bytes&lt;1073741824</code>. Write backslashes twice inside double quotes in Kestrel Search.</p>`,
        tasks: [
          { q: 'Run the SPL twin of Dana\'s baseline query. How many alerts do the top four rules produce together?', accept: ['3288', '3,288'], hint: 'index=alerts | stats count AS alerts BY kibana.alert.rule.name | sort - alerts | head 4, then add the four numbers (or end with | stats sum(alerts)).', explain: 'R01 1,317, R05 848, R02 676 and R04 447: 3,288 of 4,109 alerts, 80%. Four rules out of twelve make most of the noise, so that is where the safe set has to work.' },
          { q: 'How many alerts in Thursday\'s data belong to the six purple-team chains in total?', accept: ['20', 'twenty'], hint: 'Chain 3 happened on Wednesday evening CST, which is Thursday morning UTC. On KST-HR-WS-007, check the parent process of every R01 alert, because SCCM runs there too. On KST-PUR-WS-004, Excel also prints.', explain: 'Chain 1: 3 (R05, R01, R08). Chain 2: 3 (two R11, one R12). Chain 3: 3 (two R09, one R03). Chain 4: 2 (R06, R07). Chain 5: 7 (one R04 and six hourly R01 runs with parent svchost.exe). Chain 6: 2 (R10). Total 20. A search keyed only on host names over-counts: KST-PUR-WS-004 also has splwow64 print alerts under EXCEL.EXE and SCCM R01 alerts.' },
          { q: 'Q11 removes alerts from which chain? Give its number.', accept: ['3', 'chain 3', 'three', 'c3'], hint: 'index=alerts kibana.alert.rule.name="R09*" user.name=svc_scan | stats count BY source.ip', explain: 'Q11 removes 96 R09 alerts, including the two for svc_scan from 10.40.12.33 (EA-0204-00157 and EA-0204-00164). Q12 removes the scanner noise and keeps them, because it requires both the account and the scanner\'s address.' },
          { q: 'Chain 4 is hit by Q10 and by one other proposal. Which one?', accept: ['q17'], hint: 'Chain 4 has two alerts. Which rule fired the second one, and which proposal touches that rule?', explain: 'Q17 excludes every adm_ account from R07, which removes EA-0204-03334: adm_bnguyen adding anovak to Domain Admins. Q10 removes the LSASS alert (EA-0204-03112) for C:\\Users\\Public\\MsMpEng.exe.' },
          { q: 'Which proposal removes the most chain alerts?', accept: ['q2'], hint: 'index=alerts kibana.alert.rule.name="R01*" user.name=SYSTEM | stats count BY process.parent.name', explain: 'Q2 removes all six of chain 5\'s hourly R01 alerts, because the persistence task runs as SYSTEM with parent svchost.exe. It removes 1,208 alerts against Q1\'s 1,202: almost no extra noise reduction for a large loss of detection.' },
          { q: 'What is the alert_id of chain 6\'s first alert?', accept: ['ea-0204-00631'], hint: '02:15 CST is 08:15 UTC. index=alerts destination.ip=203.0.113.31 | sort _time | table _time, alert_id, host.name, source.bytes', explain: 'EA-0204-00631 at 08:15:50 UTC: KST-FS-01 (10.20.2.20) sent about 640 MB to 203.0.113.31:443. The second upload, about 410 MB, is EA-0204-00711. Both are under 1 GB, so Q13 would hide them.' },
          { q: 'How many of the 17 proposals are safe (remove no chain alert)?', accept: ['9', 'nine'], hint: 'For each proposal, run its search AND your chain search together. A result above zero makes it unsafe.', explain: 'Safe: Q1, Q3, Q4, Q5, Q7, Q9, Q12, Q14, Q16. Unsafe: Q2 (chain 5), Q6 (chain 5), Q8 (chain 1), Q10 (chain 4), Q11 (chain 3), Q13 (chain 6), Q15 (chain 2), Q17 (chain 4).' },
          { q: 'Apply all the safe proposals together as NOT clauses. How many alerts remain?', accept: ['637'], hint: 'One NOT ( ... ) clause per safe proposal, each starting with its rule name, for example NOT (kibana.alert.rule.name="R0x*" field=value). Two proposals on the same rule and field can share one clause with IN (...).', explain: 'The nine safe proposals remove 3,472 alerts and none overlap, leaving 637. Add your chain search to the same query and it still returns 20: the proof Dana needs before she signs.' },
          { q: 'By what percentage do the safe proposals reduce Thursday\'s volume? Give one decimal place.', accept: ['84.5', '84.5%', '84.5 percent'], hint: 'Removed divided by 4,109, times 100.', explain: '3,472 / 4,109 = 84.5%. The target is met without any unsafe change. Leave out Q3 (484 alerts) and the result falls to 72.7%, which is why the stale-credential tickets matter.' },
          { q: 'After the safe proposals, which rule has the most remaining alerts? Give the rule ID.', accept: ['r01', 'r01 powershell encoded command'], hint: 'End your safe-set search with | stats count BY kibana.alert.rule.name | sort - count', explain: 'R01 keeps 115 alerts (108 admin scripts plus 7 chain alerts), just ahead of R05 with 112 (mostly the finance add-in) and R03 with 107 (updater service installs). Those three are the next tuning targets.' }
        ]
      },
      check: { title: 'Week 4 exam', questions: [
        { q: 'An analyst needs the ECS field that holds the full path of the process that started a suspicious process. Which field?', options: ['process.parent.name', 'process.executable', 'process.pe.original_file_name', 'process.parent.executable'], answer: 3, explain: 'process.parent.executable is the parent\'s full path. process.parent.name is only the file name, process.executable is the child itself, and process.pe.original_file_name is the name compiled into the child\'s own binary.' },
        { q: 'Which query returns failed logons for svc_backup or svc_sql only?', options: ['event.code: 4625 and user.name: svc_backup or user.name: svc_sql', 'event.code: 4625 and (user.name: svc_backup or user.name: svc_sql)', 'event.code: 4625 or user.name: (svc_backup and svc_sql)', 'not event.code: 4624 and user.name: svc_* and not user.name: svc_scan*'], answer: 1, explain: 'Parentheses make the or apply only to the account. Without them, and binds first and every svc_sql event matches. The version with not event.code: 4624 includes other event codes and almost every svc_ account.' },
        { q: 'Which ES|QL query lists source IPs that failed logons against at least 15 different accounts?', options: ['FROM logs-* | WHERE event.code == "4625" | STATS n = COUNT(*) BY source.ip | WHERE n >= 15', 'event.code: 4625 and user.name >= 15', 'FROM logs-* | WHERE event.code == "4625" | STATS n = COUNT_DISTINCT(user.name) BY source.ip | WHERE n >= 15', 'FROM logs-* | WHERE event.code == "4625" | STATS n = COUNT_DISTINCT(source.ip) BY user.name | WHERE n >= 15'], answer: 2, explain: 'COUNT_DISTINCT of user.name per source.ip measures how many accounts each source tried. COUNT(*) counts attempts, which a single locked-out user can inflate. Counting distinct source IPs per user.name finds accounts attacked from many places, which is a different pattern.' },
        { q: 'A Sentinel analyst shares SigninLogs | where ResultType != 0 | summarize count() by IPAddress. Which language is this?', options: ['Kusto Query Language', 'Kibana Query Language', 'ES|QL', 'EQL'], answer: 0, explain: 'Tables, | where and summarize are Kusto. Kibana KQL is filter-only and has no pipes.' },
        { q: 'A Sigma rule\'s condition is selection and not filter_admin, but the block under detection is named filter_admins. What happens?', options: ['The rule converts and runs, silently skipping the missing filter', 'The converter treats filter_admin as empty, so the rule matches everything', 'The converter picks the closest block name and applies filter_admins', 'sigma check reports an unknown identifier and conversion fails'], answer: 3, explain: 'The condition must reference existing block names. Tooling rejects an unknown identifier; this is exactly what CI checks catch before deployment.' },
        { q: 'Which Sigma log source is correct for a rule on Windows event 7045 (a service was installed)?', options: ['category: process_creation, product: windows', 'product: windows, service: system', 'product: windows, service: security', 'category: network_connection, product: windows'], answer: 1, explain: 'Event 7045 is written by the Service Control Manager to the System log, so service: system. 4697, a different service-install event, is in the Security log.' },
        { q: 'A rule lists CommandLine|contains with the values "-nop" and "-w hidden". The engineer wants alerts only when both appear. What is the fix?', options: ['Change contains to startswith so both values must open the line', 'Split the values into two selection blocks joined with or', 'Add the all modifier: CommandLine|contains|all', 'Add the windash modifier so both switches are required'], answer: 2, explain: 'A list of values is ORed. contains|all requires every value.' },
        { q: 'A converted Elastic query contains CommandLine:*vssadmin* and never matches anything. What was MOST likely missed?', options: ['An ECS processing pipeline such as ecs_windows during conversion', 'The |all modifier on CommandLine, which makes the wildcard match', 'The Atomic Red Team prerequisites on the test host', 'A lowercase value, because Elastic stores command lines in lowercase'], answer: 0, explain: 'Without a pipeline, Sigma field names stay unchanged. Elastic stores the command line in process.command_line, so the query silently matches nothing.' },
        { q: 'Which statement BEST describes detection as code?', options: ['Writing every detection in a general programming language such as Python instead of a SIEM query language', 'Letting the SIEM vendor write and update all rules through its managed content feed', 'Exporting every rule to a signed document so auditors can review it each quarter', 'Rules kept in version control, changed through reviewed pull requests, tested and deployed automatically'], answer: 3, explain: 'Detection as code applies software practice (version control, review, CI tests, automated deployment, rollback) to detection content.' },
        { q: 'An engineer will run an Atomic Red Team test for T1003.001 on a lab host. Which command shows exactly what test 1 will execute before running it?', options: ['Invoke-AtomicTest T1003.001 -TestNumbers 1 -Cleanup', 'Invoke-AtomicTest T1003.001 -TestNumbers 1 -ShowDetails', 'Invoke-AtomicTest T1003.001 -TestNumbers 1', 'Invoke-AtomicTest T1003.001 -TestNumbers 1 -CheckPrereqs'], answer: 1, explain: '-ShowDetails prints the commands, inputs and cleanup for the test without running it. Always read before running.' },
        { q: 'A rule fired 1,000 times last week. Tickets show 5 true positives, 45 benign true positives and 950 false positives. What precision should the tuning report use?', options: ['5%', '4.5%', '0.5%', '95%'], answer: 2, explain: 'For tuning, benign true positives are noise: 5 / 1,000 = 0.5%. Counting them as positives gives 5%, which overstates the rule\'s value to analysts.' },
        { q: 'A large-transfer rule is noisy because of nightly backups. Which change is BEST?', options: ['Exclude transfers from the backup server\'s IP to the backup provider\'s IP', 'Exclude all transfers between 00:00 and 05:00, when backups run', 'Raise the threshold to 5 GB, safely above the size of any single backup file', 'Exclude the backup service account wherever it sends data'], answer: 0, explain: 'The source-and-destination pair identifies the backup job narrowly. A time window or a higher threshold hides data theft that happens at night or in smaller pieces.' },
        { q: 'A proposal excludes user.name: SYSTEM from an encoded-PowerShell rule because a management agent runs as SYSTEM. What is the MAIN risk?', options: ['The exception makes every search on the rule noticeably slower to run', 'SYSTEM is not a valid user.name value in ECS, so the exception silently fails to apply', 'It raises alert volume, because exceptions are evaluated with or', 'Attacker persistence such as scheduled tasks and services often runs as SYSTEM'], answer: 3, explain: 'SYSTEM is where attacker persistence often runs. Exclude the management agent by its parent process path instead.' },
        { q: 'A SOC wants to stop alerting on a WMI remote execution rule that fires only for monitoring scripts. What should it do?', options: ['Disable the rule, since only the monitoring scripts have ever triggered it so far', 'Add a narrow exception for the monitoring account and script path; keep the rule', 'Lower the rule to informational and stop reviewing its alerts', 'Exclude all events from the servers where the monitoring scripts are scheduled'], answer: 1, explain: 'Remove the known benign caller and keep the technique covered. Disabling or burying the rule leaves T1047 with no detection.' },
        { q: 'Which Elastic feature groups repeated alerts on the same field values within a time window so one noisy host produces one alert per hour?', options: ['Indicator match', 'Machine learning job', 'Alert suppression', 'Data view'], answer: 2, explain: 'Alert suppression groups alerts by chosen fields over a window. It reduces duplicates without hiding other hosts.' },
        { q: 'An allowlist excludes a process by its file name only. Which attacker technique MOST directly defeats it?', options: ['T1036 Masquerading', 'T1110.003 Password Spraying', 'T1566.002 Spearphishing Link', 'T1486 Data Encrypted for Impact'], answer: 0, explain: 'Masquerading includes renaming tools to look like legitimate binaries. A name-only exception lets the renamed tool through.' },
        { q: 'Which Elastic rule type fires when a value is seen for the first time in a look-back window, such as a user logging on to a server they have never used?', options: ['Threshold', 'Indicator match', 'EQL', 'New terms'], answer: 3, explain: 'New terms rules alert on values not seen in the history window. Threshold rules count; indicator match compares with threat intel; EQL matches events and sequences.' },
        { q: 'A detection engineer replays a proposed exception against 30 days of alerts. It removes 9,000 alerts, including one alert from last month\'s confirmed incident. What should happen?', options: ['Approve it, since 9,000 fewer alerts outweighs one old alert', 'Reject or redesign it so the incident alert would still fire', 'Approve it and lower the rule\'s severity to offset the risk', 'Approve it and record the incident as an accepted exception'], answer: 1, explain: 'An exception that would have hidden a confirmed true positive is unsafe, however much noise it removes. Narrow it until the known attack still alerts.' },
        { q: 'Which of these is shown? sequence by host.name with maxspan=1m [process where process.name == "WINWORD.EXE"] [network where process.name == "powershell.exe"]', options: ['ES|QL', 'Sigma', 'EQL', 'Kibana Query Language'], answer: 2, explain: 'sequence by, maxspan and bracketed event queries are EQL, Elastic\'s Event Query Language for ordered events.' },
        { q: 'After tuning, a SOC manager asks whether any ATT&CK technique lost all detection. Which document BEST answers this?', options: ['A coverage statement mapping each technique to the rules that still detect it', 'The SIEM vendor\'s list of prebuilt rules that are enabled in the security console', 'The alert volume report for each rule, before and after the tuning changes', 'The firewall rule base, showing which ports are still monitored'], answer: 0, explain: 'A coverage statement, ideally built from rule tags, shows each technique and its remaining detections. It proves tuning did not create a blind spot.' }
      ] },
      submit: {
        prompt: 'Portfolio piece: submit three Sigma rules and a tuning memo. Rules: three complete Sigma rules for behaviors from this week\'s purple-team chains (see the list in today\'s lesson), each with title, a UUID v4 id, status, description, author, date, ATT&CK tags, logsource, detection and condition, falsepositives and level, plus one line naming the Atomic Red Team technique you would use to test it. Memo to Dana Whitfield: baseline and post-tuning alert counts and the reduction percentage; the Kestrel Search query that applies the safe set and shows every chain alert still present; the approved changes with exact conditions and review dates or expiries; the rejected changes, each with the chain alert it would have removed and a safer alternative; fix-the-cause tickets; the next tuning targets; and a coverage statement.',
        minWords: 300,
        rubric: ['Three valid Sigma rules with correct log sources, field names, conditions and ATT&CK tags', 'Each rule names realistic Kestrel false positives and an Atomic Red Team test', 'Memo numbers match the Thursday data (baseline 4,109, safe set leaves 637, 84.5% reduction) or are clearly justified if the student designed different changes', 'Every rejected proposal is tied to the specific chain alert it would remove, with a safer alternative', 'Includes fix-the-cause actions, review dates, residual noise targets and a coverage statement'],
        portfolio: true
      }
    }
  ]
});
